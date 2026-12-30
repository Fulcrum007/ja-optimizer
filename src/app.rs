//! The egui interface. Every control maps to a real Win32 operation or a
//! persisted setting; there are no decorative switches.

use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::{mpsc::Receiver, Arc};
use std::time::{Duration, Instant};

use chrono::Local;
use eframe::egui;
use egui::{
    Align, Align2, Color32, FontDefinitions, FontFamily, FontId, Layout, RichText, Stroke,
    TextStyle, Vec2,
};

use crate::appcompat::{self, GpuPreference};
use crate::appearance;
use crate::config;
use crate::debloat_apps;
use crate::engine::{Command as EngineCommand, EngineHandle};
use crate::forensics::PolicyAdvice;
use crate::model::*;
use crate::system;
use crate::system_tweaks;
use crate::tray::{self, Tray, TrayAction};
use crate::win;

// Apple-inspired light palette. One accent, neutral surfaces, no neon.
const BG: Color32 = Color32::from_rgb(245, 245, 247);
const SIDEBAR: Color32 = Color32::from_rgb(236, 237, 241);
const CARD: Color32 = Color32::from_rgb(255, 255, 255);
const CARD_ALT: Color32 = Color32::from_rgb(248, 249, 251);
const BORDER: Color32 = Color32::from_rgb(224, 226, 231);
const CYAN: Color32 = Color32::from_rgb(0, 122, 255);
const BLUE: Color32 = Color32::from_rgb(88, 86, 214);
const GREEN: Color32 = Color32::from_rgb(36, 138, 61);
const AMBER: Color32 = Color32::from_rgb(201, 52, 0);
const RED: Color32 = Color32::from_rgb(215, 0, 21);
const TEXT: Color32 = Color32::from_rgb(29, 29, 31);
const MUTED: Color32 = Color32::from_rgb(110, 110, 115);
const DIM: Color32 = Color32::from_rgb(142, 142, 147);
const SELECTED: Color32 = Color32::from_rgb(226, 238, 255);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Laptop,
    Diagnosis,
    Responsiveness,
    SystemTweaks,
    Apps,
    Gaming,
    Recovery,
    Processes,
    Rules,
    Tuning,
    Activity,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    Cpu,
    Memory,
    Name,
    Pid,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Memory => "Memory",
            Self::Name => "Name",
            Self::Pid => "PID",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Warn,
    Error,
}

struct RuleDraft {
    rule: Rule,
    is_new: bool,
    affinity_enabled: bool,
    affinity_mask: u64,
}

struct Toast {
    text: String,
    until: Instant,
    color: Color32,
}

pub struct App {
    engine: Arc<EngineHandle>,
    tray: Tray,
    rx_tray: Receiver<TrayAction>,
    cfg: Config,
    tab: Tab,
    selected_pid: Option<u32>,
    search: String,
    sort: SortMode,
    inspector_pid: Option<u32>,
    edit_priority: u32,
    edit_affinity: u64,
    edit_io: u32,
    edit_memory: u32,
    edit_eco: bool,
    thread_pid: u32,
    threads: Vec<ThreadRow>,
    threads_at: Instant,
    selected_tid: Option<u32>,
    thread_affinity: u64,
    thread_ideal: Option<u8>,
    thread_priority: i32,
    thread_group: u16,
    log_search: String,
    log_filter: LogFilter,
    show_about: bool,
    icon_texture: Option<egui::TextureHandle>,
    tweak_selection: HashSet<String>,
    tweak_status: HashMap<String, bool>,
    tweak_status_at: Instant,
    tweak_search: String,
    app_selection: HashSet<String>,
    app_search: String,
    app_all_users: bool,
    rule_draft: Option<RuleDraft>,
    rule_error: Option<String>,
    toast: Option<Toast>,
    hidden: bool,
    hidden_at: Instant,
    quitting: bool,
    shutdown_done: bool,
    exit_requested: bool,
    relaunch_requested: bool,
    logical_cores: u32,
    system_mask: u64,
    opened_laptop_once: bool,
}

impl App {
    pub fn new(
        engine: Arc<EngineHandle>,
        tray: Tray,
        rx_tray: Receiver<TrayAction>,
        start_hidden: bool,
    ) -> Self {
        let cfg = engine.config();
        let tweak_selection: HashSet<String> = cfg.system_tweaks_applied.iter().cloned().collect();
        let (hardware, laptop_detected) = {
            let snapshot = engine.snapshot();
            (snapshot.hardware.clone(), snapshot.laptop.is_nitro_v)
        };
        Self {
            engine,
            tray,
            rx_tray,
            cfg,
            tab: if laptop_detected {
                Tab::Laptop
            } else {
                Tab::Dashboard
            },
            selected_pid: None,
            search: String::new(),
            sort: SortMode::Cpu,
            inspector_pid: None,
            edit_priority: win::NORMAL_PRIORITY_CLASS,
            edit_affinity: hardware.system_mask,
            edit_io: win::IO_PRIORITY_NORMAL,
            edit_memory: win::MEMORY_PRIORITY_NORMAL,
            edit_eco: false,
            thread_pid: 0,
            threads: Vec::new(),
            threads_at: Instant::now(),
            selected_tid: None,
            thread_affinity: hardware.system_mask,
            thread_ideal: None,
            thread_priority: 0,
            thread_group: 0,
            log_search: String::new(),
            log_filter: LogFilter::All,
            show_about: false,
            icon_texture: None,
            tweak_selection,
            tweak_status: HashMap::new(),
            tweak_status_at: Instant::now() - Duration::from_secs(10),
            tweak_search: String::new(),
            app_selection: HashSet::new(),
            app_search: String::new(),
            app_all_users: false,
            rule_draft: None,
            rule_error: None,
            toast: None,
            hidden: start_hidden,
            hidden_at: Instant::now(),
            quitting: false,
            shutdown_done: false,
            exit_requested: false,
            relaunch_requested: false,
            logical_cores: hardware.logical_cores.max(1),
            system_mask: hardware.system_mask,
            opened_laptop_once: false,
        }
    }

    fn ui_data(&self) -> EngineData {
        self.engine.snapshot().clone()
    }

    fn update_cfg<F: FnOnce(&mut Config)>(&mut self, f: F) -> bool {
        let saved = self.engine.mutate_config(f);
        self.cfg = self.engine.config();
        if !saved {
            self.toast(
                "Setting applied in memory, but config.json could not be saved. See Activity/log.",
                AMBER,
            );
        }
        saved
    }

    fn toast(&mut self, text: impl Into<String>, color: Color32) {
        self.toast = Some(Toast {
            text: text.into(),
            until: Instant::now() + Duration::from_secs(5),
            color,
        });
    }

    fn poll_tray(&mut self, ctx: &egui::Context) -> bool {
        while let Ok(action) = self.rx_tray.try_recv() {
            match action {
                TrayAction::Show => self.show_window(ctx),
                TrayAction::TogglePause => {
                    let paused = self.engine.snapshot().paused;
                    self.engine.send(EngineCommand::SetPaused(!paused));
                }
                TrayAction::Exit => {
                    self.quitting = true;
                    self.shutdown(ctx);
                    return true;
                }
            }
        }
        false
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        unsafe {
            let hwnd = tray::find_eframe_hwnd();
            if hwnd != 0 {
                tray::restore_from_tray(hwnd);
            }
        }
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        self.hidden_at = Instant::now();
        unsafe {
            let hwnd = tray::find_eframe_hwnd();
            if hwnd != 0 {
                tray::hide_to_tray(hwnd);
            }
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    fn shutdown(&mut self, ctx: &egui::Context) {
        if self.shutdown_done {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.shutdown_done = true;
        self.engine.shutdown();
        tray::shutdown(&mut self.tray);
        // Governor and tray are fully stopped; let a new instance start even
        // if the window manager takes its time closing this frame.
        crate::release_instance();
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn ensure_threads(&mut self, pid: u32, force: bool) {
        if pid == 0 {
            self.thread_pid = 0;
            self.threads.clear();
            self.selected_tid = None;
            return;
        }
        let stale = self.thread_pid != pid || self.threads_at.elapsed() > Duration::from_secs(2);
        if force || stale {
            self.threads = system::list_threads(pid);
            self.thread_pid = pid;
            self.threads_at = Instant::now();
            if !self
                .threads
                .iter()
                .any(|t| Some(t.tid) == self.selected_tid)
            {
                self.selected_tid = self.threads.first().map(|t| t.tid);
                if let Some(t) = self.threads.first() {
                    self.thread_affinity = t.affinity.max(1);
                    self.thread_ideal = t.ideal_cpu;
                    self.thread_priority = t.priority.clamp(-2, 2);
                    self.thread_group = t.group;
                }
            }
        }
    }

    fn start_relaunch(&mut self, ctx: &egui::Context) {
        match crate::launch_elevated() {
            Ok(true) => {
                self.toast("Elevated instance launched. Closing this instance…", CYAN);
                self.quitting = true;
                self.engine.shutdown();
                tray::shutdown(&mut self.tray);
                crate::release_instance();
                self.shutdown_done = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Ok(false) => {
                self.toast("Elevation was cancelled.", AMBER);
            }
            Err(e) => {
                self.toast(format!("Could not elevate: {e}"), RED);
            }
        }
    }

    fn copy_diagnostic(&mut self, ctx: &egui::Context, data: &EngineData) {
        let mut text = String::new();
        text.push_str("JA PERFORMANCE SUITE 2.0 // DIAGNOSTIC\n");
        text.push_str(&format!("CPU: {}\n", data.hardware.cpu_name));
        text.push_str(&format!(
            "Topology: {} physical / {} logical / L3 {} KB / {} group(s)\n",
            data.hardware.physical_cores,
            data.hardware.logical_cores,
            data.hardware.l3_kb,
            data.hardware.groups
        ));
        text.push_str(&format!("OS: {}\n", data.hardware.windows_build));
        text.push_str(&format!("Elevated: {}\n", data.elevated));
        text.push_str(&format!(
            "CPU: {:.1}%  RAM: {:.1}%  Commit: {:.1}%\n",
            data.metrics.cpu_pct, data.metrics.mem_pct, data.metrics.commit_pct
        ));
        text.push_str(&format!(
            "Power: {} ({})\nTimer: {:.3} ms (requested {})\n",
            data.power.active_name,
            data.power.active_guid,
            data.timer.current_ms,
            data.timer.requested
        ));
        text.push_str(&format!(
            "Rules: {} enabled, {} applied\nForeground PID: {}\n",
            data.active_rules, data.rule_hits, data.foreground_pid
        ));
        text.push_str(&format!(
            "Privileges: {}\n",
            data.privileges
                .iter()
                .map(|(n, ok)| format!("{n}={}", if *ok { "on" } else { "off" }))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        text.push_str("\nRECENT LOG\n");
        for entry in data.logs.iter().rev().take(40) {
            text.push_str(&entry.line());
            text.push('\n');
        }
        text.push_str("\nCONFIG\n");
        if let Ok(json) = serde_json::to_string_pretty(&self.cfg) {
            text.push_str(&json);
        }
        ctx.copy_text(text);
        self.toast("Diagnostic copied to clipboard.", GREEN);
    }
}

// ---------------------------------------------------------------------------
// eframe entry
// ---------------------------------------------------------------------------

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.icon_texture.is_none() {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [128, 128],
                include_bytes!("../assets/icon128.rgba"),
            );
            self.icon_texture = Some(ctx.load_texture(
                "ja_performance_suite_icon",
                image,
                egui::TextureOptions::LINEAR,
            ));
        }
        if self.poll_tray(ctx) {
            return;
        }
        if self.hidden
            && !self.tray.is_available()
            && self.hidden_at.elapsed() >= Duration::from_secs(8)
        {
            // Never leave an invisible process with no tray path back.
            self.show_window(ctx);
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            if self.quitting || self.shutdown_done {
                self.shutdown(ctx);
                return;
            }
            // A session shutdown/logoff must never be cancelled by the
            // hide-to-tray policy, or Windows waits and offers "End process".
            if win::system_shutting_down() {
                self.quitting = true;
                self.shutdown(ctx);
                return;
            }
            if self.cfg.tray_on_close && self.tray.is_available() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.hide_window(ctx);
            } else {
                // No tray icon means there is nowhere to restore from.
                // Closing must exit instead of leaving an invisible resident
                // process that blocks shutdown.
                self.quitting = true;
                self.shutdown(ctx);
                return;
            }
        }

        let data = self.ui_data();
        if data.laptop.is_nitro_v && !self.opened_laptop_once {
            self.opened_laptop_once = true;
            if self.tab == Tab::Dashboard {
                self.tab = Tab::Laptop;
            }
        }
        self.sidebar(ctx, &data);
        self.status_bar(ctx, &data);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG)
                    .inner_margin(egui::Margin::same(24.0)),
            )
            .show(ctx, |ui| match self.tab {
                Tab::Dashboard => self.page_dashboard(ui, &data),
                Tab::Laptop => self.page_laptop(ui, &data),
                Tab::Diagnosis => self.page_diagnosis(ui, &data),
                Tab::Responsiveness => self.page_responsiveness(ui, &data),
                Tab::SystemTweaks => self.page_system_tweaks(ui, &data),
                Tab::Apps => self.page_debloat_apps(ui, &data),
                Tab::Gaming => self.page_performance(ui, &data),
                Tab::Recovery => self.page_recovery(ui, &data),
                Tab::Processes => self.page_processes(ui, &data),
                Tab::Rules => self.page_rules(ui, &data),
                Tab::Tuning => self.page_startup(ui, &data),
                Tab::Activity => self.page_activity(ui, &data),
            });

        self.rule_editor(ctx);
        self.about_window(ctx);
        self.draw_toast(ctx);

        if self.exit_requested {
            self.exit_requested = false;
            self.quitting = true;
            self.shutdown(ctx);
            return;
        }
        if self.relaunch_requested {
            self.relaunch_requested = false;
            self.start_relaunch(ctx);
            return;
        }

        let interval = if self.hidden { 600 } else { 280 };
        ctx.request_repaint_after(Duration::from_millis(interval));
    }
}

// ---------------------------------------------------------------------------
// Chrome
// ---------------------------------------------------------------------------

impl App {
    fn sidebar(&mut self, ctx: &egui::Context, data: &EngineData) {
        egui::SidePanel::left("governor_nav")
            .resizable(false)
            .exact_width(232.0)
            .frame(
                egui::Frame::none()
                    .fill(SIDEBAR)
                    .inner_margin(egui::Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                ui.style_mut().wrap = Some(true);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_source("sidebar_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            egui::Frame::none()
                                .fill(CYAN)
                                .rounding(10.0)
                                .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                                .show(ui, |ui| {
                                    ui.label(RichText::new("JA").color(CARD).strong().size(20.0));
                                });
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Performance").color(TEXT).strong().size(17.0),
                                );
                                ui.label(RichText::new("Suite 2.0").color(MUTED).size(12.5));
                            });
                        });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new("Resident system governor")
                                .color(DIM)
                                .size(12.0),
                        );
                        ui.add_space(20.0);

                        ui.label(RichText::new("OVERVIEW").color(DIM).size(11.0).strong());
                        ui.add_space(4.0);
                        if nav_button(ui, "◈", "Auto-Pilot", Tab::Dashboard, self.tab).clicked() {
                            self.tab = Tab::Dashboard;
                        }
                        ui.add_space(12.0);
                        ui.label(RichText::new("PERFORMANCE").color(DIM).size(11.0).strong());
                        ui.add_space(4.0);
                        if nav_button(ui, "▤", "Processes", Tab::Processes, self.tab).clicked() {
                            self.tab = Tab::Processes;
                        }
                        if nav_button(ui, "⌁", "Rules", Tab::Rules, self.tab).clicked() {
                            self.tab = Tab::Rules;
                        }
                        if nav_button(ui, "⚡", "Performance", Tab::Gaming, self.tab).clicked() {
                            self.tab = Tab::Gaming;
                        }
                        ui.add_space(12.0);
                        ui.label(RichText::new("SYSTEM").color(DIM).size(11.0).strong());
                        ui.add_space(4.0);
                        if nav_button(ui, "❖", "System Tweaks", Tab::SystemTweaks, self.tab)
                            .clicked()
                        {
                            self.tab = Tab::SystemTweaks;
                        }
                        if nav_button(ui, "▦", "Debloat Apps", Tab::Apps, self.tab).clicked() {
                            self.tab = Tab::Apps;
                        }
                        if nav_button(ui, "◐", "Visual & Input", Tab::Responsiveness, self.tab)
                            .clicked()
                        {
                            self.tab = Tab::Responsiveness;
                        }
                        if nav_button(ui, "◉", "Startup & Tray", Tab::Tuning, self.tab).clicked()
                        {
                            self.tab = Tab::Tuning;
                        }
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("HARDWARE & EVIDENCE")
                                .color(DIM)
                                .size(11.0)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        if nav_button(ui, "▣", "Laptop Guard", Tab::Laptop, self.tab).clicked() {
                            self.tab = Tab::Laptop;
                        }
                        if nav_button(ui, "⌕", "Diagnosis", Tab::Diagnosis, self.tab).clicked() {
                            self.tab = Tab::Diagnosis;
                        }
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("RECOVERY & LOGS")
                                .color(DIM)
                                .size(11.0)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        if nav_button(ui, "♻", "Legacy Recovery", Tab::Recovery, self.tab).clicked()
                        {
                            self.tab = Tab::Recovery;
                        }
                        if nav_button(ui, "≡", "Activity", Tab::Activity, self.tab).clicked() {
                            self.tab = Tab::Activity;
                        }

                        ui.add_space(16.0);

                        egui::Frame::none()
                            .fill(CARD)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(12.0)
                            .inner_margin(egui::Margin::same(12.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("AUTO-PILOT").color(DIM).size(11.0).strong(),
                                );
                                ui.add_space(5.0);
                                let auto_color = auto_mode_color(&data.auto_state.mode);
                                ui.horizontal(|ui| {
                                    status_dot(ui, auto_color);
                                    ui.label(
                                        RichText::new(&data.auto_state.mode)
                                            .color(TEXT)
                                            .size(15.0)
                                            .strong(),
                                    );
                                    if data.paused {
                                        pill(ui, "Paused", AMBER);
                                    }
                                });
                                ui.label(
                                    RichText::new(shorten(&data.auto_state.reason, 32))
                                        .color(MUTED)
                                        .size(12.0),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Tray {} · {} rules",
                                        if self.tray.is_available() {
                                            "online"
                                        } else {
                                            "offline"
                                        },
                                        data.active_rules
                                    ))
                                    .color(if self.tray.is_available() { GREEN } else { DIM })
                                    .size(12.0),
                                );
                            });

                        ui.add_space(16.0);
                        if !data.elevated {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 32.0],
                                    egui::Button::new(
                                        RichText::new("Elevate to Administrator")
                                            .color(CARD)
                                            .size(12.5)
                                            .strong(),
                                    )
                                    .fill(CYAN)
                                    .rounding(8.0),
                                )
                                .clicked()
                            {
                                self.relaunch_requested = true;
                            }
                            ui.add_space(4.0);
                        }
                        let pause_label = if data.paused {
                            "Resume Automation"
                        } else {
                            "Pause Automation"
                        };
                        if ui
                            .add_sized(
                                [ui.available_width(), 32.0],
                                egui::Button::new(
                                    RichText::new(pause_label)
                                        .color(if data.paused { GREEN } else { TEXT })
                                        .size(12.5)
                                        .strong(),
                                )
                                .fill(CARD)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(8.0),
                            )
                            .clicked()
                        {
                            self.engine.send(EngineCommand::SetPaused(!data.paused));
                        }
                        ui.add_space(6.0);
                        if ui
                            .add_sized(
                                [ui.available_width(), 30.0],
                                egui::Button::new(RichText::new("Exit").color(MUTED).size(12.5))
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::new(1.0_f32, BORDER))
                                    .rounding(8.0),
                            )
                            .clicked()
                        {
                            self.exit_requested = true;
                        }
                        ui.add_space(4.0);
                        if ui
                            .add_sized(
                                [ui.available_width(), 28.0],
                                egui::Button::new(
                                    RichText::new("Help & About").color(CYAN).size(12.0),
                                )
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(8.0),
                            )
                            .clicked()
                        {
                            self.show_about = true;
                        }
                        ui.add_space(4.0);
                        ui.label(RichText::new("v2.0.0 · win64").color(DIM).size(11.0));
                    });
            });
    }

    fn status_bar(&mut self, ctx: &egui::Context, data: &EngineData) {
        egui::TopBottomPanel::bottom("governor_status")
            .exact_height(31.0)
            .frame(
                egui::Frame::none()
                    .fill(BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(egui::Margin::symmetric(18.0, 5.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    status_dot(ui, if data.paused { AMBER } else { GREEN });
                    ui.label(
                        RichText::new(if data.paused { "Paused" } else { "Live" })
                            .color(if data.paused { AMBER } else { GREEN })
                            .size(12.5)
                            .strong(),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Auto {}  ·  {:.0}% CPU  ·  {:.0}% RAM  ·  {}  ·  timer {:.2} ms  ·  {}",
                            data.auto_state.mode,
                            data.metrics.cpu_pct,
                            data.metrics.mem_pct,
                            data.power.active_name,
                            data.timer.current_ms,
                            admin_state(data).0.to_ascii_lowercase()
                        ) + &format!("  ·  up {}", fmt_uptime(data.started.elapsed())))
                        .color(MUTED)
                        .size(12.0),
                    );

                });
            });
    }

    fn page_header(&self, ui: &mut egui::Ui, data: &EngineData, title: &str, subtitle: &str) {
        ui.label(RichText::new(title).color(TEXT).strong().size(26.0));
        ui.label(RichText::new(subtitle).color(MUTED).size(15.0));
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let (admin_label, admin_color) = admin_state(data);
            pill(ui, admin_label, admin_color);
            pill(
                ui,
                if data.paused { "Paused" } else { "Sampling" },
                if data.paused { AMBER } else { GREEN },
            );
            pill(
                ui,
                &format!("Auto: {}", data.auto_state.mode),
                auto_mode_color(&data.auto_state.mode),
            );
            if !self.tray.is_available() {
                pill(ui, "Tray offline", AMBER);
            }
        });
        ui.add_space(18.0);
    }

    // -----------------------------------------------------------------------
    // Dashboard
    // -----------------------------------------------------------------------

    fn page_dashboard(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Auto-Pilot",
            "The governor selects and applies reversible optimisations automatically.",
        );

        egui::ScrollArea::vertical()
            .id_source("dashboard_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.auto_hero(ui, data);
                ui.add_space(8.0);

                let m = &data.metrics;
                if ui.available_width() >= 980.0 {
                    let gap = 10.0;
                    let width = (ui.available_width() - gap * 3.0) / 4.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for index in 0..4 {
                            ui.allocate_ui_with_layout(
                                Vec2::new(width, 118.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_width(width);
                                    dashboard_metric(ui, index, data);
                                },
                            );
                        }
                    });
                } else {
                    ui.columns(2, |cols| {
                        dashboard_metric(&mut cols[0], 0, data);
                        dashboard_metric(&mut cols[1], 1, data);
                    });
                    ui.add_space(10.0);
                    ui.columns(2, |cols| {
                        dashboard_metric(&mut cols[0], 2, data);
                        dashboard_metric(&mut cols[1], 3, data);
                    });
                }

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    self.auto_what_card(&mut cols[0], data);
                    self.auto_feed_card(&mut cols[1], data);
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            section_title(ui, "CORE ACTIVITY", GREEN);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{}C / {}T · L3 {}",
                                        data.hardware.physical_cores,
                                        data.hardware.logical_cores,
                                        if data.hardware.l3_kb > 0 {
                                            fmt_mb(data.hardware.l3_kb / 1024)
                                        } else {
                                            "n/a".into()
                                        }
                                    ))
                                    .color(DIM)
                                    .size(10.0),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        core_grid(ui, &m.cores);
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(format!(
                                "Primary {} · SMT {}",
                                win::affinity_mask_string(data.hardware.primary_mask),
                                win::affinity_mask_string(data.hardware.secondary_mask)
                            ))
                            .color(DIM)
                            .size(10.0),
                        );
                    });

                    card(&mut cols[1], |ui| {
                        ui.horizontal(|ui| {
                            section_title(ui, "TOP PROCESSES", BLUE);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("TABLE").clicked() {
                                    self.tab = Tab::Processes;
                                }
                            });
                        });
                        ui.add_space(4.0);
                        egui::Grid::new("auto_top_proc_grid")
                            .num_columns(4)
                            .striped(true)
                            .spacing([12.0, 3.0])
                            .show(ui, |ui| {
                                table_header(ui, "PROCESS");
                                table_header(ui, "CPU");
                                table_header(ui, "RAM");
                                table_header(ui, "ROLE");
                                ui.end_row();
                                for p in data.processes.iter().take(2) {
                                    let selected = self.selected_pid == Some(p.pid);
                                    if ui
                                        .selectable_label(
                                            selected,
                                            RichText::new(shorten(&p.name, 25))
                                                .color(TEXT)
                                                .size(11.0),
                                        )
                                        .clicked()
                                    {
                                        self.selected_pid = Some(p.pid);
                                        self.tab = Tab::Processes;
                                    }
                                    ui.label(
                                        RichText::new(format!("{:.1}%", p.cpu_pct))
                                            .color(cpu_color(p.cpu_pct))
                                            .size(11.0)
                                            .monospace(),
                                    );
                                    ui.label(
                                        RichText::new(fmt_mb(p.working_set_mb))
                                            .color(MUTED)
                                            .size(11.0)
                                            .monospace(),
                                    );
                                    let role = if p.is_foreground {
                                        "focus"
                                    } else if data.auto_state.background_apps > 0
                                        && !p.protected
                                        && p.windowed
                                        && p.cpu_pct >= 2.0
                                    {
                                        "background"
                                    } else if p.protected {
                                        "system"
                                    } else {
                                        "normal"
                                    };
                                    ui.label(
                                        RichText::new(role)
                                            .color(if role == "focus" { CYAN } else { DIM })
                                            .size(10.0),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
                });
                ui.add_space(10.0);
            });
    }

    fn auto_hero(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                status_dot(ui, auto_mode_color(&data.auto_state.mode));
                ui.label(RichText::new("Auto-Pilot").color(TEXT).strong().size(17.0));
                pill(
                    ui,
                    &data.auto_state.mode,
                    auto_mode_color(&data.auto_state.mode),
                );
                if !data.elevated {
                    pill(ui, "Limited token", AMBER);
                }
            });
            ui.add_space(3.0);
            ui.label(
                RichText::new(
                    "Auto-Pilot performs no boot edits, service killing or registry cleaning. It watches the foreground app and applies reversible scheduling, timer, power, core and Game DVR decisions; System Tweaks and Legacy Recovery are explicit manual pages.",
                )
                .color(MUTED)
                .size(11.0),
            );
            ui.label(
                RichText::new(
                    "Recommended for unfamiliar users: leave this ON. Every action is logged and restored on exit.",
                )
                .color(if self.cfg.auto_pilot { GREEN } else { AMBER })
                .size(11.0),
            );
            ui.add_space(8.0);
            let on = self.cfg.auto_pilot;
            let label = if on {
                "Auto-Pilot On"
            } else {
                "Enable Auto-Pilot"
            };
            if ui
                .add_sized(
                    [190.0, 38.0],
                    egui::Button::new(
                        RichText::new(label)
                            .color(if on { CARD } else { CYAN })
                            .strong()
                            .size(12.5),
                    )
                    .fill(if on { GREEN } else { CARD_ALT })
                    .stroke(Stroke::new(1.0_f32, if on { GREEN } else { CYAN }))
                    .rounding(10.0),
                )
                .clicked()
            {
                let new_state = !on;
                self.update_cfg(|c| c.auto_pilot = new_state);
                self.engine.log(
                    LogLevel::Info,
                    "AUTO",
                    format!(
                        "Auto-Pilot {}.",
                        if new_state {
                            "enabled"
                        } else {
                            "disabled; auto overlays released"
                        }
                    ),
                );
            }
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            let enabled = self.cfg.auto_pilot;
            let mut focus = self.cfg.auto_focus;
            let mut timer = self.cfg.auto_timer;
            let mut power = self.cfg.auto_power;
            let mut background = self.cfg.auto_background;
            let mut cores = self.cfg.auto_cores;
            let mut game_dvr = self.cfg.auto_game_dvr;
            ui.columns(2, |cols| {
                auto_toggle(
                    &mut cols[0],
                    &mut focus,
                    "Focus scheduling",
                    "Priority, fast I/O and EcoQoS-off for the app you are using. Restored when you switch away.",
                    enabled,
                );
                auto_toggle(
                    &mut cols[1],
                    &mut timer,
                    "0.5 ms timer",
                    "Held while an eligible app is focused. Released when idle. Slightly higher idle power.",
                    enabled,
                );
            });
            ui.add_space(3.0);
            let power_desc = if data.laptop_power_active {
                "Suspended: Laptop Guard currently owns the AC power plan."
            } else {
                "Switches to High performance for fullscreen apps on AC power; restores your plan afterwards."
            };
            ui.columns(2, |cols| {
                auto_toggle(
                    &mut cols[0],
                    &mut power,
                    "Power plan",
                    power_desc,
                    enabled && !data.laptop_power_active,
                );
                auto_toggle(
                    &mut cols[1],
                    &mut background,
                    "Background throttle",
                    "Only during fullscreen use, heavy background window apps get lower priority and I/O.",
                    enabled,
                );
            });
            ui.add_space(3.0);
            let core_desc = if data.hardware.hybrid {
                "Hybrid CPU: fullscreen apps pin P-cores plus the CPPC preferred set and spread thread ideals; background throttle uses E-cores."
            } else if data.hardware.cppc_ranked {
                "CPPC2 ranked: fullscreen apps pin the preferred half and spread thread ideals across primary cores; background apps use the weaker half."
            } else if data.hardware.primary_mask != 0 && data.hardware.secondary_mask != 0 {
                "Keeps background apps on SMT sibling threads, away from the primary cores."
            } else {
                "Uses the preferred/weak affinity split when the topology exposes it."
            };
            ui.columns(2, |cols| {
                auto_toggle(
                    &mut cols[0],
                    &mut cores,
                    "Core IQ",
                    core_desc,
                    enabled,
                );
                auto_toggle(
                    &mut cols[1],
                    &mut game_dvr,
                    "Game DVR",
                    "Stops background game recording while Auto-Pilot is on. Original registry values are restored on exit.",
                    enabled,
                );
            });
            if self.cfg.auto_focus != focus
                || self.cfg.auto_timer != timer
                || self.cfg.auto_power != power
                || self.cfg.auto_background != background
                || self.cfg.auto_cores != cores
                || self.cfg.auto_game_dvr != game_dvr
            {
                self.update_cfg(|c| {
                    c.auto_focus = focus;
                    c.auto_timer = timer;
                    c.auto_power = power;
                    c.auto_background = background;
                    c.auto_cores = cores;
                    c.auto_game_dvr = game_dvr;
                });
                self.engine.log(
                    LogLevel::Info,
                    "AUTO",
                    "Auto-Pilot policy updated; the resident engine will re-evaluate on its next tick.",
                );
            }
            if data.laptop_power_active {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Laptop Guard is active: it owns the Balanced AC power profile, so Auto-Pilot's power overlay is suspended. Focus, timer, background, SMT and Game DVR policies continue.",
                    )
                    .color(CYAN)
                    .size(10.0),
                );
            }
            if !data.elevated {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Limited token: timer, power, Game DVR and same-user process tuning work, but system-owned processes may refuse changes. Use ELEVATE in the sidebar for full coverage.",
                    )
                    .color(AMBER)
                    .size(11.0),
                );
            }
        });
    }

    fn auto_what_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            section_title(ui, "WHAT AUTO-PILOT IS DOING", CYAN);
            ui.add_space(4.0);
            let focus = if data.auto_state.focus_pid == 0 {
                "none".to_string()
            } else {
                format!(
                    "{} · {}",
                    auto_focus_label(data),
                    if data.auto_state.fullscreen {
                        "fullscreen"
                    } else {
                        "windowed"
                    }
                )
            };
            let scheduling = if data.auto_state.focus_pid == 0 {
                "released".to_string()
            } else if data.auto_state.focus_applied {
                format!("{} · high I/O · EcoQoS off", data.auto_state.focus_priority)
            } else {
                format!(
                    "{} requested · not applied (permission)",
                    data.auto_state.focus_priority
                )
            };
            let timer_power = shorten(
                &format!(
                    "timer {} · power {}",
                    if data.auto_state.timer_auto {
                        format!("AUTO {:.2} ms", data.timer.current_ms)
                    } else if data.timer.active {
                        format!("manual {:.2} ms", data.timer.current_ms)
                    } else {
                        "released".to_string()
                    },
                    if data.laptop_power_active {
                        "Guard Balanced AC".to_string()
                    } else if data.auto_state.power_auto {
                        "AUTO High perf".to_string()
                    } else if data.power.overridden {
                        format!("manual {}", shorten(&data.power.active_name, 18))
                    } else {
                        shorten(&data.power.active_name, 20)
                    }
                ),
                30,
            );
            egui::Grid::new("auto_what_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    kv(ui, "Focus", &focus, TEXT);
                    kv(
                        ui,
                        "Scheduling",
                        &scheduling,
                        if data.auto_state.focus_pid == 0 {
                            MUTED
                        } else {
                            GREEN
                        },
                    );
                    kv(
                        ui,
                        "Timer / Power",
                        &timer_power,
                        if data.auto_state.timer_auto || data.auto_state.power_auto {
                            CYAN
                        } else {
                            TEXT
                        },
                    );
                    kv(
                        ui,
                        "Background",
                        &format!(
                            "{} app(s) · {}",
                            data.auto_state.background_apps, data.auto_state.core_policy
                        ),
                        if data.auto_state.background_apps > 0 {
                            AMBER
                        } else {
                            MUTED
                        },
                    );
                    kv(
                        ui,
                        "Game DVR",
                        &data.auto_state.game_dvr_status,
                        if data.auto_state.game_dvr_suppressed {
                            GREEN
                        } else if data.auto_state.game_dvr_status.contains("unavailable") {
                            AMBER
                        } else {
                            MUTED
                        },
                    );
                });
            ui.add_space(4.0);
            ui.separator();
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("WHY: {}", data.auto_state.reason))
                    .color(if data.auto_state.enabled { CYAN } else { AMBER })
                    .size(11.0),
            );
            ui.label(
                RichText::new(&data.auto_state.last_decision)
                    .color(MUTED)
                    .size(11.0),
            );
        });
    }

    fn auto_feed_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            section_title(ui, "DECISION FEED", GREEN);
            ui.add_space(4.0);
            let logs: Vec<&LogEntry> = data
                .logs
                .iter()
                .rev()
                .filter(|e| e.target == "AUTO")
                .take(8)
                .collect();
            if logs.is_empty() {
                ui.add_space(30.0);
                ui.label(
                    RichText::new("Waiting for the first automatic decision…")
                        .color(DIM)
                        .size(11.0),
                );
                return;
            }
            egui::ScrollArea::vertical()
                .id_source("auto_feed_scroll")
                .max_height(80.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for entry in logs {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&entry.time).color(DIM).size(10.0).monospace());
                            ui.label(
                                RichText::new(&entry.message)
                                    .color(level_color(entry.level))
                                    .size(11.0),
                            );
                        });
                    }
                });
            ui.add_space(4.0);
            ui.separator();
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Policy: fullscreen + AC → High performance · 0.5 ms timer · SMT-isolated background apps · focus state restored on exit.",
                )
                .color(DIM)
                .size(10.0),
            );
        });
    }
    // -----------------------------------------------------------------------
    // Processes
    // -----------------------------------------------------------------------

    fn page_performance(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Performance",
            "Manual scheduling, timer, power and opt-in gaming overlays. Auto-Pilot remains the recommended default.",
        );

        egui::ScrollArea::vertical()
            .id_source("performance_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                section_title(ui, "MANUAL OVERRIDES", BLUE);
                ui.add_space(4.0);
                ui.columns(2, |cols| {
                    self.foreground_card(&mut cols[0], data);
                    cols[0].add_space(8.0);
                    self.power_card(&mut cols[0], data);
                    self.timer_card(&mut cols[1], data);
                });
                ui.add_space(8.0);

                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "OPT-IN GAMING PROFILE", CYAN);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            pill(
                                ui,
                                if data.gaming_tweaks_active {
                                    "ACTIVE"
                                } else {
                                    "OFF"
                                },
                                if data.gaming_tweaks_active { GREEN } else { MUTED },
                            );
                        });
                    });
                    ui.label(
                        RichText::new(
                            "These are not Auto-Pilot defaults. They write HKLM, need administrator rights, and some need a reboot. Enable only after the machine is stable; they do not fix Kernel-Power 41, WHEA or a GPU reset.",
                        )
                        .color(MUTED)
                        .size(11.0),
                    );
                    ui.add_space(5.0);

                    let before = (
                        self.cfg.gaming_scheduler,
                        self.cfg.gaming_hags,
                        self.cfg.gaming_nic,
                    );
                    let mut scheduler = self.cfg.gaming_scheduler;
                    let mut hags = self.cfg.gaming_hags;
                    let mut nic = self.cfg.gaming_nic;
                    ui.columns(3, |cols| {
                        auto_toggle(
                            &mut cols[0],
                            &mut scheduler,
                            "Scheduler profile",
                            "Win32PrioritySeparation 0x26 + MMCSS Games High profile. May need a reboot. Mild, workload-dependent foreground bias.",
                            true,
                        );
                        auto_toggle(
                            &mut cols[1],
                            &mut hags,
                            "HAGS",
                            "Hardware-accelerated GPU scheduling (HwSchMode=2). Needs a reboot. Can improve latency/frame pacing or cause stutter; test on your driver.",
                            true,
                        );
                        auto_toggle(
                            &mut cols[2],
                            &mut nic,
                            "NIC low latency",
                            "TcpAckFrequency/TCPNoDelay = 1 on every TCP interface. Lower ACK batching; can increase CPU/network overhead. Reboot/adapter restart to take effect.",
                            true,
                        );
                    });
                    if (scheduler, hags, nic) != before {
                        self.update_cfg(|c| {
                            c.gaming_scheduler = scheduler;
                            c.gaming_hags = hags;
                            c.gaming_nic = nic;
                        });
                        self.engine.send(EngineCommand::Refresh);
                    }

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&data.gaming_tweaks_status)
                            .color(if data.gaming_tweaks_active { GREEN } else { MUTED })
                            .size(11.0),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                self.cfg.gaming_scheduler
                                    || self.cfg.gaming_hags
                                    || self.cfg.gaming_nic,
                                egui::Button::new(RichText::new("RESTORE ALL").size(11.0)),
                            )
                            .clicked()
                        {
                        let saved = self.update_cfg(|c| {
                            c.gaming_scheduler = false;
                            c.gaming_hags = false;
                            c.gaming_nic = false;
                        });
                        self.engine.send(EngineCommand::Refresh);
                        self.toast(
                            if saved {
                                "Restoring scheduler/GPU/NIC values…"
                            } else {
                                "Restore requested, but config.json could not be saved."
                            },
                            if saved { CYAN } else { AMBER },
                        );
                        }
                        ui.label(
                            RichText::new(format!(
                                "privilege: {} · HKLM writes: {}",
                                admin_state(data).0,
                                if data.elevated { "attempted" } else { "will be refused" }
                            ))
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        section_title(ui, "WHAT EACH ONE DOES", GREEN);
                        ui.label(
                            RichText::new(
                                "• 0x26 gives foreground threads a 3:1 quantum bias. MMCSS Games raises GPU/CPU scheduling categories for games that register with MMCSS.\n• HAGS moves GPU scheduling into the driver; it can reduce latency but driver quality matters more than the switch.\n• TcpAckFrequency/TCPNoDelay reduce ACK batching on TCP flows; they do nothing for offline stutter.",
                            )
                            .color(MUTED)
                            .size(10.0),
                        );
                    });
                    card(&mut cols[1], |ui| {
                        section_title(ui, "SAFETY / ROLLBACK", AMBER);
                        ui.label(
                            RichText::new(
                                "Every raw value is saved before writing. Disable a toggle or press RESTORE ALL to restore exactly. A forced kill leaves the saved snapshot in config and it is restored on the next launch. No service, VBS/HVCI, TDR, event-log or Defender change is made.",
                            )
                            .color(MUTED)
                            .size(10.0),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "HAGS and NIC changes need a reboot or adapter restart to fully apply; the app never reboots automatically.",
                            )
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                });
            });
    }

    fn page_diagnosis(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Diagnosis",
            "Evidence from Application/System logs, WER and minidumps → policy advice.",
        );

        egui::ScrollArea::vertical()
            .id_source("diagnosis_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.safety_card(ui, data);
                ui.add_space(8.0);
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "EVIDENCE SCAN", CYAN);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let button = egui::Button::new(
                                RichText::new(if data.diagnosis_running {
                                    "Scanning…"
                                } else {
                                    "Scan Evidence"
                                })
                                .color(CARD)
                                .strong()
                                .size(12.0),
                            )
                            .fill(CYAN)
                            .rounding(9.0)
                            .min_size(Vec2::new(150.0, 34.0));
                            if ui
                                .add_enabled(!data.diagnosis_running, button)
                                .clicked()
                            {
                                self.engine.send(EngineCommand::ScanDiagnosis);
                                self.toast(
                                    "Scanning logs, WER archives and minidumps; this is read-only.",
                                    CYAN,
                                );
                            }
                        });
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(
                            "Read-only, last 30 days. Application 1000/1002, Kernel-Power 41, WER 1001, Display 4101, WHEA, storage, NVIDIA and MDMP dumps. Nothing is deleted or uploaded.",
                        )
                        .color(MUTED)
                        .size(11.0),
                    );
                    if let Some(report) = &data.diagnosis {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(7.0);
                        ui.horizontal(|ui| {
                            pill(
                                ui,
                                &format!("{} records", report.total_evidence()),
                                CYAN,
                            );
                            pill(ui, &format!("{} dumps", report.dumps.len()), BLUE);
                            pill(ui, &format!("{} WER", report.wer.len()), MUTED);
                            ui.label(
                                RichText::new(format!(
                                    "Last {} days · scanned {}",
                                    report.window_days, report.scanned_at
                                ))
                                .color(DIM)
                                .size(10.0),
                            );
                        });
                        if !report.errors.is_empty() {
                            ui.add_space(5.0);
                            for error in report.errors.iter().take(3) {
                                ui.label(RichText::new(error).color(AMBER).size(10.0));
                            }
                        }
                    }
                });

                let Some(report) = &data.diagnosis else {
                    ui.add_space(10.0);
                    card(ui, |ui| {
                        ui.label(
                            RichText::new("No evidence scan has run in this session.")
                                .color(TEXT)
                                .strong()
                                .size(13.0),
                        );
                        ui.label(
                            RichText::new(
                                "Start a scan to turn crash logs and minidumps into a conservative policy recommendation. The scan does not change any setting.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                    });
                    ui.add_space(10.0);
                    ui.columns(2, |cols| {
                        card(&mut cols[0], |ui| {
                            section_title(ui, "WHAT IT READS", CYAN);
                            ui.add_space(4.0);
                            for line in [
                                "Application log: Event 1000 crash, 1002 hang",
                                "System log: 41, 1001, 4101, WHEA, disk/NVMe",
                                "WER ReportArchive/ReportQueue: AppName, module, signature",
                                "Minidumps: MDMP streams, exception, module list",
                                "Read-only: no log, dump or config mutation",
                            ] {
                                ui.label(
                                    RichText::new(format!("• {line}"))
                                        .color(MUTED)
                                        .size(10.5),
                                );
                            }
                        });
                        card(&mut cols[1], |ui| {
                            section_title(ui, "HOW IT DECIDES", GREEN);
                            ui.add_space(4.0);
                            for line in [
                                "WHEA / 41 / RAM bugcheck → Laptop Guard; Core IQ stays on",
                                "GPU TDR / nvlddmkm → driver first; Core IQ stays on",
                                "NVMe / disk / NTFS → storage checks; Core IQ stays on",
                                "Repeated hangs / DPC → Background isolation + preferred cores",
                                "App crashes only → module-specific; no single-core pin",
                            ] {
                                ui.label(
                                    RichText::new(format!("• {line}"))
                                        .color(MUTED)
                                        .size(10.5),
                                );
                            }
                        });
                    });
                    return;
                };

                ui.add_space(10.0);
                let advice = &report.advice;
                card(ui, |ui| {
                    section_title(ui, "RECOMMENDED POLICY", GREEN);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&advice.headline)
                            .color(TEXT)
                            .strong()
                            .size(16.0),
                    );
                    ui.add_space(4.0);
                    for reason in &advice.reasons {
                        ui.label(
                            RichText::new(format!("• {reason}"))
                                .color(MUTED)
                                .size(11.0),
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(&advice.core_note)
                            .color(if advice.core_iq { CYAN } else { MUTED })
                            .size(11.0),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [190.0, 34.0],
                                egui::Button::new(
                                    RichText::new("Apply Recommended Policy")
                                        .color(CARD)
                                        .strong()
                                        .size(11.0),
                                )
                                .fill(CYAN)
                                .rounding(9.0),
                            )
                            .clicked()
                        {
                            self.apply_diagnosis(advice);
                        }
                        if data.laptop.is_nitro_v
                            && ui
                                .add_sized(
                                    [150.0, 34.0],
                                    egui::Button::new(
                                        RichText::new("Open Laptop Guard")
                                            .color(TEXT)
                                            .size(11.0),
                                    )
                                    .fill(CARD_ALT)
                                    .stroke(Stroke::new(1.0_f32, BORDER))
                                    .rounding(9.0),
                                )
                                .clicked()
                        {
                            self.tab = Tab::Laptop;
                        }
                        ui.label(
                            RichText::new(if advice.core_iq {
                                "Core IQ pins the preferred half and spreads ideal CPUs; no single-core pinning."
                            } else {
                                "Core IQ is not applicable to this topology."
                            })
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                });

                ui.add_space(10.0);
                card(ui, |ui| {
                    section_title(ui, "FINDINGS", AMBER);
                    ui.add_space(5.0);
                    if report.findings.is_empty() {
                        ui.label(
                            RichText::new("No actionable findings.")
                                .color(MUTED)
                                .size(11.0),
                        );
                    }
                    for finding in &report.findings {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let color = match finding.severity {
                                3 => RED,
                                2 => AMBER,
                                _ => CYAN,
                            };
                            pill(
                                ui,
                                match finding.severity {
                                    3 => "HIGH",
                                    2 => "MEDIUM",
                                    _ => "LOW",
                                },
                                color,
                            );
                            ui.label(
                                RichText::new(finding.category.label())
                                    .color(DIM)
                                    .size(10.0),
                            );
                            ui.label(
                                RichText::new(&finding.title)
                                    .color(TEXT)
                                    .strong()
                                    .size(12.0),
                            );
                        });
                        ui.label(
                            RichText::new(&finding.evidence)
                                .color(MUTED)
                                .size(10.5),
                        );
                        ui.label(
                            RichText::new(format!("→ {}", finding.recommendation))
                                .color(if finding.severity >= 3 { AMBER } else { MUTED })
                                .size(10.5),
                        );
                    }
                });

                if !report.dumps.is_empty() {
                    ui.add_space(10.0);
                    card(ui, |ui| {
                        section_title(ui, "MINIDUMPS", BLUE);
                        ui.add_space(5.0);
                        for dump in report.dumps.iter().take(6) {
                            let name = std::path::Path::new(&dump.path)
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| dump.path.clone());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(name).color(TEXT).size(11.0).monospace());
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} · {} · {:.1} MB",
                                        dump.code,
                                        dump.description,
                                        dump.arch,
                                        dump.size_bytes as f64 / 1_048_576.0
                                    ))
                                    .color(MUTED)
                                    .size(10.0),
                                );
                            });
                            if !dump.module.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "Faulting module {} {} · {} loaded modules",
                                        dump.module, dump.offset, dump.modules
                                    ))
                                    .color(DIM)
                                    .size(9.5),
                                );
                            }
                        }
                    });
                }

                if !report.wer.is_empty() {
                    ui.add_space(10.0);
                    card(ui, |ui| {
                        section_title(ui, "WER ARCHIVES", CYAN);
                        ui.add_space(5.0);
                        for wer in report.wer.iter().take(6) {
                            let name = std::path::Path::new(&wer.path)
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| wer.path.clone());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(name)
                                        .color(TEXT)
                                        .size(10.5)
                                        .monospace(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} · {} · {}",
                                        wer.app, wer.kind, wer.module, wer.code
                                    ))
                                    .color(MUTED)
                                    .size(10.0),
                                );
                            });
                        }
                    });
                }
            });
    }

    fn apply_diagnosis(&mut self, advice: &PolicyAdvice) {
        let saved = self.update_cfg(|cfg| {
            cfg.auto_pilot = true;
            if advice.core_iq {
                cfg.auto_cores = true;
            } else if advice.avoid_core_pinning {
                cfg.auto_cores = false;
            }
            cfg.auto_background = advice.background_isolation;
            cfg.auto_timer = advice.timer;
            if advice.hags_off {
                cfg.gaming_hags = false;
            }
            cfg.laptop_guard = advice.laptop_guard;
            cfg.laptop_power_profile = advice.laptop_guard;
        });
        self.engine.send(EngineCommand::Refresh);
        if saved {
            self.toast(
                "Applied the evidence-backed policy. No destructive registry or service change was made.",
                GREEN,
            );
        }
    }

    fn page_responsiveness(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Visual & Input",
            "Visual effects and pointer behavior with exact per-user snapshots and restore.",
        );

        egui::ScrollArea::vertical()
            .id_source("visual_input_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "VISUAL EFFECTS", CYAN);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            pill(
                                ui,
                                if data.appearance_active {
                                    "PROFILE ACTIVE"
                                } else {
                                    "WINDOWS DEFAULT"
                                },
                                if data.appearance_active { GREEN } else { MUTED },
                            );
                        });
                    });
                    ui.label(
                        RichText::new(
                            "The Performance Options checkboxes are real, user-visible settings. This profile reduces menu, hover, minimize and taskbar motion while keeping font smoothing, thumbnails and “show window contents while dragging”.",
                        )
                        .color(MUTED)
                        .size(11.0),
                    );
                    ui.add_space(5.0);

                    let mut reduced = self.cfg.ui_reduced_motion;
                    if auto_toggle(
                        ui,
                        &mut reduced,
                        "Reduced motion + zero menu/hover delay",
                            "HKCU only; no administrator required. The exact menu, hover, minimize, taskbar animation and VisualFXSetting values are snapshotted and restored when disabled or on exit.",
                        true,
                    ) {
                        self.update_cfg(|c| c.ui_reduced_motion = reduced);
                        self.engine.send(EngineCommand::Refresh);
                    }
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(&data.appearance_status)
                            .color(if data.appearance_active { GREEN } else { MUTED })
                            .size(11.0),
                    );

                    ui.add_space(6.0);
                    ui.columns(2, |cols| {
                        cols[0].label(
                            RichText::new("CHANGED")
                                .color(GREEN)
                                .size(11.0)
                                .strong(),
                        );
                        for line in [
                            "MenuShowDelay = minimum (8 ms on this build)",
                            "MouseHoverTime = minimum (8 ms on this build)",
                            "MinAnimate = 0 (no minimize/maximize animation)",
                            "Taskbar animations off",
                            "Listview translucent selection off",
                            "VisualFXSetting = Custom",
                            "Transparency effects off",
                        ] {
                            cols[0].label(RichText::new(format!("• {line}")).color(MUTED).size(10.0));
                        }

                        cols[1].label(
                            RichText::new("PRESERVED")
                                .color(CYAN)
                                .size(11.0)
                                .strong(),
                        );
                        for line in [
                            "Font smoothing stays on",
                            "Thumbnails stay enabled",
                            "Window contents still render while dragging",
                            "Icon/drop shadows are not removed wholesale",
                            "No HKLM, service, VBS/HVCI or TDR changes",
                            "No reboot required",
                        ] {
                            cols[1].label(RichText::new(format!("• {line}")).color(MUTED).size(10.0));
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                self.cfg.ui_reduced_motion,
                                egui::Button::new(
                                    RichText::new("RESTORE WINDOWS DEFAULTS").size(11.0),
                                ),
                            )
                            .clicked()
                        {
                        let saved = self.update_cfg(|c| c.ui_reduced_motion = false);
                        self.engine.send(EngineCommand::Refresh);
                        self.toast(
                            if saved {
                                "Restoring the exact pre-profile visual settings…"
                            } else {
                                "Restore requested, but config.json could not be saved."
                            },
                            if saved { CYAN } else { AMBER },
                        );
                        }
                    });
                });

                ui.add_space(8.0);
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "POINTER & INPUT", GREEN);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            pill(
                                ui,
                                if data.mouse_active {
                                    "RAW INPUT ACTIVE"
                                } else {
                                    "WINDOWS DEFAULT"
                                },
                                if data.mouse_active { GREEN } else { MUTED },
                            );
                        });
                    });
                    ui.label(
                        RichText::new(
                            "Enhance Pointer Precision is Windows mouse acceleration. Disabling it gives consistent raw movement for games and precision work.",
                        )
                        .color(MUTED)
                        .size(11.0),
                    );
                    ui.add_space(5.0);
                    let mut precision_off = self.cfg.pointer_precision_off;
                    if auto_toggle(
                        ui,
                        &mut precision_off,
                        "Disable Enhance Pointer Precision",
                        "HKCU only; MouseSpeed, MouseThreshold1 and MouseThreshold2 are snapshotted exactly and applied live through SystemParametersInfo.",
                        true,
                    ) {
                        self.update_cfg(|c| c.pointer_precision_off = precision_off);
                        self.engine.send(EngineCommand::Refresh);
                    }
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(&data.mouse_status)
                            .color(if data.mouse_active { GREEN } else { MUTED })
                            .size(11.0),
                    );
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        section_title(ui, "WHY IT FEELS FASTER", GREEN);
                        ui.label(
                            RichText::new(
                                "Animations add input-to-pixel latency. Removing menu fades, hover delays, minimize transitions and taskbar motion makes the same hardware feel immediately more responsive. This is especially noticeable on an 8 GB machine or while Explorer is under memory pressure.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "macOS calls this Reduce Motion; Linux desktops expose “disable animations”. Windows exposes it through the Performance Options dialog and HKCU.",
                            )
                            .color(CYAN)
                            .size(10.0),
                        );
                    });
                    card(&mut cols[1], |ui| {
                        section_title(ui, "WHAT IT DOES NOT DO", RED);
                        ui.label(
                            RichText::new(
                                "It does not raise FPS, fix Kernel-Power 41, WHEA, TDR 4101 or a GPU driver reset. Those need BIOS/driver/RAM/thermal work and the Laptop Guard evidence scan. It also does not disable security features or system services.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "If the desktop looks too plain, disable the profile; the original values are restored exactly.",
                            )
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        section_title(ui, "CURRENT HKCU VALUES", CYAN);
                        for (name, value) in appearance::current_values() {
                            kv_line(ui, name, &value, TEXT);
                        }
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(
                                "Windows may clamp menu/hover delays to 8 ms. “VisualFXSetting 3” means Custom; the profile does not force “best performance”.",
                            )
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                    card(&mut cols[1], |ui| {
                        section_title(ui, "VERIFY / ROLLBACK", GREEN);
                        ui.label(
                            RichText::new(
                                "Open the Windows dialog and confirm it shows Custom. Toggle the profile off to compare; the app restores the raw values, not a guessed default.",
                            )
                            .color(MUTED)
                            .size(10.0),
                        );
                        ui.add_space(4.0);
                        if ui
                            .button(RichText::new("OPEN PERFORMANCE OPTIONS").size(11.0))
                            .clicked()
                        {
                            let _ = Command::new("SystemPropertiesPerformance.exe").spawn();
                            self.toast("Opened Windows Performance Options.", CYAN);
                        }
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Safety: HKCU only · snapshot before write · restore on toggle-off/exit · saved snapshot survives a forced kill · no HKLM, service, VBS/HVCI, TDR or kernel changes.",
                            )
                            .color(AMBER)
                            .size(10.0),
                        );
                    });
                });
            });
    }

    fn page_laptop(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Laptop Guard",
            "Acer Nitro V stability work: detection, crash evidence and a reversible AC profile.",
        );

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "DETECTED HARDWARE", CYAN);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if data.laptop.is_nitro_v {
                                pill(ui, "ACER NITRO V DETECTED", GREEN);
                            } else if data.laptop.is_acer {
                                pill(ui, "ACER / PROFILE NOT MATCHED", AMBER);
                            } else {
                                pill(ui, "GENERIC PC", MUTED);
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.columns(2, |cols| {
                        kv_line(
                            &mut cols[0],
                            "Model",
                            &format!(
                                "{} {}",
                                data.laptop.manufacturer.trim(),
                                data.laptop.model.trim()
                            ),
                            TEXT,
                        );
                        kv_line(
                            &mut cols[1],
                            "BIOS",
                            &format!(
                                "{} · {}",
                                data.laptop.bios_version.trim(),
                                data.laptop.bios_date.trim()
                            ),
                            TEXT,
                        );
                        kv_line(&mut cols[0], "CPU", &data.laptop.cpu, TEXT);
                        kv_line(&mut cols[1], "Windows", &data.laptop.windows_build, MUTED);
                        kv_line(
                            &mut cols[1],
                            "RAM / power",
                            &format!(
                                "{} MB · {} · {}",
                                data.laptop.ram_mb,
                                if data.laptop.battery_present {
                                    "battery"
                                } else {
                                    "no battery"
                                },
                                if data.laptop.ac_online {
                                    "AC online"
                                } else {
                                    "on battery"
                                }
                            ),
                            TEXT,
                        );
                    });
                    ui.label(
                        RichText::new(if data.hardware.hybrid {
                            format!(
                                "CPU IQ: hybrid · P {}T / E {}T · CPPC preferred {} · weak {} · Core IQ {}",
                                data.hardware.p_core_mask.count_ones(),
                                data.hardware.e_core_mask.count_ones(),
                                win::affinity_mask_string(data.hardware.strong_mask),
                                win::affinity_mask_string(data.hardware.weak_mask),
                                if self.cfg.auto_cores { "on" } else { "off" }
                            )
                        } else if data.hardware.cppc_ranked {
                            format!(
                                "CPU IQ: CPPC2 ranked · preferred {} · weak {} · ideal spread · Core IQ {}",
                                win::affinity_mask_string(data.hardware.strong_mask),
                                win::affinity_mask_string(data.hardware.weak_mask),
                                if self.cfg.auto_cores { "on" } else { "off" }
                            )
                        } else {
                            "CPU IQ: no non-uniform CPPC ranking exposed; Windows scheduler remains in charge."
                                .to_string()
                        })
                        .color(if data.hardware.hybrid { GREEN } else { MUTED })
                        .size(10.0),
                    );
                    if data.laptop.gpus.is_empty() {
                        ui.label(
                            RichText::new("GPU: not enumerated from the display class.")
                                .color(MUTED)
                                .size(11.0),
                        );
                    } else {
                        for gpu in &data.laptop.gpus {
                            ui.label(
                                RichText::new(format!(
                                    "GPU · {}   driver {}   {}",
                                    gpu.name, gpu.driver_version, gpu.driver_date
                                ))
                                .color(MUTED)
                                .size(11.0),
                            );
                        }
                    }
                    if !data.laptop.is_nitro_v {
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(
                                "No ANV15/Nitro V signature was found. The diagnostics still work, but the Nitro-only power profile will not be applied.",
                            )
                            .color(AMBER)
                            .size(10.0),
                        );
                    }
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            section_title(ui, "DAY-1 SAFE PROFILE", GREEN);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                pill(
                                    ui,
                                    if data.laptop_power_active {
                                        "PROFILE ACTIVE"
                                    } else {
                                        "PROFILE IDLE"
                                    },
                                    if data.laptop_power_active { GREEN } else { MUTED },
                                );
                            });
                        });
                        ui.label(
                            RichText::new(
                                "Designed for the ANV15-51-53DG: Balanced AC plan, EPP 50, efficient boost mode 4, 10–100% core parking and PCIe ASPM 0. Every value is snapshotted before it is written and restored when Guard is disabled or the app exits.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                        ui.add_space(5.0);

                        let mut guard = self.cfg.laptop_guard;
                        if auto_toggle(
                            ui,
                            &mut guard,
                            "Laptop Guard master",
                            "Only acts on a detected Acer Nitro V; read-only diagnostics remain available everywhere.",
                            true,
                        ) {
                            self.update_cfg(|c| c.laptop_guard = guard);
                            self.engine.send(EngineCommand::Refresh);
                        }

                        let mut profile = self.cfg.laptop_power_profile;
                        let can_profile = data.laptop.is_nitro_v && self.cfg.laptop_guard;
                        if auto_toggle(
                            ui,
                            &mut profile,
                            "Cool & stable AC power profile",
                            "Lower boost aggressiveness, keep core parking and stop PCIe link power transitions on AC. This trades a little peak performance for fewer power-state swings.",
                            can_profile,
                        ) {
                            self.update_cfg(|c| c.laptop_power_profile = profile);
                            self.engine.send(EngineCommand::Refresh);
                        }

                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(&data.laptop_power_status)
                                .color(if data.laptop_power_active { GREEN } else { MUTED })
                                .size(11.0),
                        );
                        if data.laptop_power_active {
                            ui.label(
                                RichText::new(
                                    "Auto-Pilot's high-performance plan is suspended while Guard owns system power. Focus scheduling, background throttling, SMT isolation and Game DVR still run.",
                                )
                                .color(CYAN)
                                .size(10.0),
                            );
                        }
                        if data.laptop.is_nitro_v {
                            ui.label(
                                RichText::new(
                                    "The profile is AC-only. On battery Windows keeps its DC values. Disable it if you prefer maximum boost or notice higher temperatures.",
                                )
                                .color(DIM)
                                .size(10.0),
                            );
                        }
                        ui.add_space(4.0);
                        if ui.button(RichText::new("Open Auto-Pilot").size(11.0)).clicked() {
                            self.tab = Tab::Dashboard;
                        }
                    });

                    card(&mut cols[1], |ui| {
                        ui.horizontal(|ui| {
                            section_title(ui, "CRASH EVIDENCE", AMBER);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .button(RichText::new("SCAN SYSTEM EVENTS").size(11.0))
                                    .clicked()
                                {
                                    self.engine.send(EngineCommand::ScanEvents);
                                    self.toast(
                                        "Scanning System log for shutdown, WHEA, TDR and bugcheck events…",
                                        CYAN,
                                    );
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!(
                                "Read-only scan · last run {}",
                                if data.crash_report.scanned_at.is_empty() {
                                    "not yet".to_string()
                                } else {
                                    data.crash_report.scanned_at.clone()
                                }
                            ))
                            .color(DIM)
                            .size(10.0),
                        );
                        ui.add_space(3.0);
                        if let Some(error) = &data.crash_report.error {
                            ui.label(RichText::new(error).color(RED).size(10.0));
                        } else if data.crash_report.events.is_empty() {
                            ui.label(
                                RichText::new("No matching crash events in the retained System log.")
                                    .color(GREEN)
                                    .size(11.0),
                            );
                        } else {
                            for (name, count) in &data.crash_report.counts {
                                kv_line(
                                    ui,
                                    name,
                                    &count.to_string(),
                                    if *count > 0 { AMBER } else { MUTED },
                                );
                            }
                            ui.add_space(2.0);
                            for event in data.crash_report.events.iter().take(5) {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{}  {} [{}]  {}",
                                            event.time.split('T').next().unwrap_or(""),
                                            shorten(&event.source, 24),
                                            event.id,
                                            shorten(&event.summary, 110)
                                        ))
                                        .color(MUTED)
                                        .size(10.0),
                                    )
                                    .wrap(true),
                                );
                            }
                            if data.crash_report.events.len() > 5 {
                                ui.label(
                                    RichText::new(format!(
                                        "+{} more event(s) in the Activity log.",
                                        data.crash_report.events.len() - 5
                                    ))
                                    .color(DIM)
                                    .size(10.0),
                                );
                            }
                        }
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(crash_advice(&data.crash_report))
                                .color(CYAN)
                                .size(10.0),
                        );
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(
                                "Dumps: C:\\Windows\\Minidump · full: C:\\Windows\\MEMORY.DMP · Event Viewer → Windows Logs → System.",
                            )
                            .color(DIM)
                            .size(10.0),
                        );
                    });
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        section_title(ui, "8 GB MEMORY REALITY", BLUE);
                        ui.label(
                            RichText::new(format!(
                                "{} total · {} available · commit {:.0}%",
                                fmt_mb(data.metrics.mem_total_mb),
                                fmt_mb(data.metrics.mem_total_mb.saturating_sub(data.metrics.mem_used_mb)),
                                data.metrics.commit_pct
                            ))
                            .color(TEXT)
                            .size(11.0),
                        );
                        ui.add_space(3.0);
                        let mut top: Vec<&ProcessRow> = data.processes.iter().collect();
                        top.sort_by_key(|a| std::cmp::Reverse(a.working_set_mb));
                        for p in top.iter().take(3) {
                            kv_line(ui, &p.name, &format!("{} MB", p.working_set_mb), MUTED);
                        }
                        ui.label(
                            RichText::new(
                                "Single-channel 8 GB is the most common freeze trigger on this class of laptop. The app will not purge standby memory (that causes SSD thrashing); it reduces background pressure instead. If a SO-DIMM slot is free, adding 8 GB is the single highest-value fix.",
                            )
                            .color(MUTED)
                            .size(10.0),
                        );
                    });

                    card(&mut cols[1], |ui| {
                        section_title(ui, "ACER SERVICES & NON-NEGOTIABLES", RED);
                        kv_line(
                            ui,
                            "NitroSense service",
                            if data.laptop.nitro_sense_installed {
                                "installed"
                            } else {
                                "not found"
                            },
                            if data.laptop.nitro_sense_installed { GREEN } else { MUTED },
                        );
                        kv_line(
                            ui,
                            "Acer Care service",
                            if data.laptop.acer_care_installed {
                                "installed"
                            } else {
                                "not found"
                            },
                            if data.laptop.acer_care_installed { GREEN } else { MUTED },
                        );
                        ui.label(
                            RichText::new(
                                "Keep NitroSense and Acer Care installed. They can own fan curves and EC/firmware behavior; killing them is not a stability fix and may remove thermal control.",
                            )
                            .color(AMBER)
                            .size(10.0),
                        );
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(
                                "Not part of Laptop Guard or Auto-Pilot: service trimming, event-log wiping, WER removal, blanket MSI-X/message limits, GPU/Intel registry disables, and standby-memory purging. VBS/HVCI/hypervisor off and 8-second TDR exist only as explicit actions on the separate Legacy Recovery page.",
                            )
                            .color(MUTED)
                            .size(10.0),
                        );
                    });
                });

                ui.add_space(8.0);
                card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        section_title(ui, "DAY-1 CHECKLIST", CYAN);
                        ui.label(
                            RichText::new("01 BIOS + NVIDIA driver")
                                .color(TEXT)
                                .size(10.0),
                        );
                        ui.label(RichText::new("·").color(DIM).size(10.0));
                        ui.label(
                            RichText::new("02 add RAM if the slot is free")
                                .color(TEXT)
                                .size(10.0),
                        );
                        ui.label(RichText::new("·").color(DIM).size(10.0));
                        ui.label(
                            RichText::new("03 thermals / NVMe health")
                                .color(TEXT)
                                .size(10.0),
                        );
                        ui.label(RichText::new("·").color(DIM).size(10.0));
                        ui.label(
                            RichText::new("04 keep crash evidence")
                                .color(TEXT)
                                .size(10.0),
                        );
                    });
                    ui.label(
                        RichText::new(
                            "No user-mode tool can guarantee a fix for firmware or hardware faults. The guard reduces power-state swings and gives you evidence; it does not hide a failing component.",
                        )
                        .color(DIM)
                        .size(10.0),
                    );
                });
            });
    }

    fn page_recovery(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Legacy Recovery",
            "Undo every known write left by the old standalone Acer Nitro tool.",
        );

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                card(ui, |ui| {
                    section_title(ui, "REVERSE RESTORE // NO SNAPSHOT REQUIRED", AMBER);
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(
                            "The old tool disabled services and wrote BCD, VBS/TDR, device-class, \
                             shell, privacy and network values without a complete restore path. \
                             This pass first uses HKLM\\SOFTWARE\\JA_Optimizer\\Snapshot if it still \
                             exists, then reverses every known value to a conservative Windows \
                             default. A missing service or elevated-only key is reported, not \
                             hidden.",
                        )
                        .color(MUTED)
                        .size(12.0),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                data.elevated && !data.paused,
                                egui::Button::new(
                                    RichText::new("♻ SCAN & RESTORE LEGACY DEFAULTS")
                                        .strong()
                                        .size(12.5),
                                )
                                .min_size(egui::vec2(250.0, 32.0)),
                            )
                            .clicked()
                        {
                            self.engine.send(EngineCommand::RecoverLegacy);
                            self.toast(
                                "Running legacy reverse restore. Event logs cannot be reconstructed.",
                                AMBER,
                            );
                        }
                        ui.label(
                            RichText::new(if data.elevated {
                                "administrator · full reverse pass"
                            } else {
                                "restricted · elevate to run the full reverse pass"
                            })
                            .color(if data.elevated { GREEN } else { AMBER })
                            .size(11.0),
                        );
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "The old tool mixed useful settings with placebo and harmful writes. \
                             The optional profile below applies the still-functional benchmark \
                             subset: BCD timers, VBS/HVCI off, TDR 8s, DWM MPO=5, GDI quotas, \
                             StorNVMe coalescing, audio DAC zero-sleep, NIC EEE/interrupt \
                             moderation, Pro Audio MMCSS, font gamma and browser background off. \
                             Reboot required. Use the reverse restore above to undo it.",
                        )
                        .color(MUTED)
                        .size(11.0),
                    );
                    ui.add_space(5.0);
                    if ui
                        .add_enabled(
                            data.elevated && !data.paused,
                            egui::Button::new(
                                RichText::new("APPLY LEGACY BENCHMARK SUBSET")
                                    .strong()
                                    .size(12.5),
                            )
                            .min_size(egui::vec2(230.0, 28.0)),
                        )
                        .clicked()
                    {
                        self.engine.send(EngineCommand::ApplyLegacyProfile);
                        self.toast(
                            "Applying legacy benchmark subset. Reboot for BCD/VBS/TDR/GPU changes.",
                            AMBER,
                        );
                    }
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], |ui| {
                        section_title(ui, "WHAT IS REVERSED", CYAN);
                        ui.add_space(4.0);
                        for line in [
                            "BCD: disabledynamictick, tscsyncpolicy, useplatformclock; hypervisor auto",
                            "VBS/HVCI and speculative-mitigation overrides",
                            "TDR delay/DDI/level, HAGS, DWM MPO, GDI handle quotas",
                            "NIC EEE/Green Ethernet/interrupt moderation; TCP ACK/Nagle",
                            "MSI/MSI-X limits, PCI device priority, StorNVMe coalescing",
                            "Audio DAC idle timers, Pro Audio MMCSS, font gamma",
                            "Services: 38 names, AppX dynamic services, old scheduled task",
                            "Privacy/shell policies, Explorer context-menu override",
                            "Kernel paging, prefetch, AFD/NTFS, power-throttling overrides",
                        ] {
                            ui.label(RichText::new(format!("• {line}")).color(MUTED).size(11.0));
                        }
                    });
                    card(&mut cols[1], |ui| {
                        section_title(ui, "NOT RECONSTRUCTIBLE", AMBER);
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                 "Event logs wiped by the old tool cannot be recreated. Deleted \
                                  temp/cache files and removed System Restore points are gone. \
                                  Recovered service start types are Windows-conservative defaults, \
                                  not a byte-for-byte record of the original machine state. A legacy \
                                  snapshot or the exact registry backup recorded by this app's \
                                  benchmark action is restored last and wins over those defaults.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                        ui.add_space(8.0);
                        section_title(ui, "SERVICE DEFAULT POLICY", CYAN);
                        ui.label(
                            RichText::new(
                                "Automatic: DiagTrack, MapsBroker, PcaSvc, Adobe ARM, Edge/Google \
                                 updaters, AMD External Events, NVIDIA Server Provider, Acer Care, \
                                 NitroSense and Acer support services.\n\
                                 Manual: Xbox, Phone, Fax, iSCSI, WPC, RetailDemo, Edge elevation, \
                                 diagnostics hub, WER and the remaining telemetry names.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                    });
                });

                ui.add_space(8.0);
                card(ui, |ui| {
                    section_title(ui, "LAST RECOVERY REPORT", GREEN);
                    ui.add_space(4.0);
                    match &data.legacy_report {
                        Some(report) => {
                            egui::ScrollArea::vertical()
                                .id_source("legacy_recovery_report")
                                .max_height(330.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(report).color(TEXT).monospace().size(11.0),
                                    );
                                });
                        }
                        None => {
                            ui.label(
                                RichText::new(
                                    "No recovery pass has run in this session. The report lists \
                                     each changed value, each refusal and the snapshot status.",
                                )
                                .color(MUTED)
                                .size(12.0),
                            );
                        }
                    }
                });
            });
    }

    fn page_processes(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Process Control",
            "Affinity, priority, I/O class, memory priority and per-thread placement.",
        );

        if self.selected_pid.is_none() {
            self.selected_pid = data
                .processes
                .iter()
                .find(|p| p.is_foreground)
                .or_else(|| data.processes.first())
                .map(|p| p.pid);
        }

        let mut sorted: Vec<&ProcessRow> = data
            .processes
            .iter()
            .filter(|p| {
                let needle = self.search.trim().to_ascii_lowercase();
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string() == needle
            })
            .collect();
        match self.sort {
            SortMode::Cpu => sorted.sort_by(|a, b| {
                b.cpu_pct
                    .partial_cmp(&a.cpu_pct)
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortMode::Memory => sorted.sort_by_key(|a| std::cmp::Reverse(a.working_set_mb)),
            SortMode::Name => sorted.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            }),
            SortMode::Pid => sorted.sort_by_key(|p| p.pid),
        }

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Filter by process name or PID…")
                    .desired_width(260.0),
            );
            ui.label(RichText::new("SORT").color(DIM).size(11.0).strong());
            let mut mode = self.sort;
            egui::ComboBox::from_id_source("proc_sort")
                .selected_text(mode.label())
                .width(92.0)
                .show_ui(ui, |ui| {
                    for m in [
                        SortMode::Cpu,
                        SortMode::Memory,
                        SortMode::Name,
                        SortMode::Pid,
                    ] {
                        ui.selectable_value(&mut mode, m, m.label());
                    }
                });
            if mode != self.sort {
                self.sort = mode;
            }
            ui.label(
                RichText::new(format!(
                    "{} / {} visible",
                    sorted.len(),
                    data.processes.len()
                ))
                .color(DIM)
                .size(11.0),
            );
            if ui.small_button("REFRESH").clicked() {
                self.engine.send(EngineCommand::Refresh);
            }
        });
        ui.add_space(6.0);

        let selected = self
            .selected_pid
            .and_then(|pid| data.processes.iter().find(|p| p.pid == pid).cloned());
        if let Some(p) = &selected {
            if self.inspector_pid != Some(p.pid) {
                self.inspector_pid = Some(p.pid);
                self.edit_priority = if p.priority_class == 0 {
                    win::NORMAL_PRIORITY_CLASS
                } else {
                    p.priority_class
                };
                self.edit_affinity = if p.affinity == 0 {
                    self.system_mask
                } else {
                    p.affinity
                };
                self.edit_io = win::IO_PRIORITY_NORMAL;
                self.edit_memory = win::MEMORY_PRIORITY_NORMAL;
                self.edit_eco = p.eco_qos.unwrap_or(false);
                self.selected_tid = None;
            }
            self.ensure_threads(p.pid, false);
        }

        let full_h = ui.available_height();
        ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
            let left_w = (ui.available_width() * 0.58).max(380.0);
            ui.allocate_ui_with_layout(
                Vec2::new(left_w, full_h),
                Layout::top_down(Align::Min),
                |ui| {
                    card(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_source("process_table_scroll")
                            .auto_shrink([false, false])
                            .max_height(full_h - 90.0)
                            .show(ui, |ui| {
                                egui::Grid::new("process_table")
                                    .num_columns(6)
                                    .striped(true)
                                    .spacing([10.0, 4.0])
                                    .show(ui, |ui| {
                                        table_header(ui, "PROCESS");
                                        table_header(ui, "PID");
                                        table_header(ui, "CPU");
                                        table_header(ui, "RAM");
                                        table_header(ui, "PRIORITY");
                                        table_header(ui, "CORES");
                                        ui.end_row();
                                        for p in &sorted {
                                            let is_sel = self.selected_pid == Some(p.pid);
                                            let label = if p.protected {
                                                RichText::new(format!("{}  ⌁", shorten(&p.name, 29)))
                                                    .color(MUTED)
                                                    .size(12.0)
                                            } else {
                                                RichText::new(shorten(&p.name, 31)).color(TEXT).size(12.0)
                                            };
                                            if ui.selectable_label(is_sel, label).clicked() {
                                                self.selected_pid = Some(p.pid);
                                            }
                                            ui.label(RichText::new(p.pid.to_string()).color(MUTED).size(11.0).monospace());
                                            ui.label(
                                                RichText::new(format!("{:.1}", p.cpu_pct))
                                                    .color(cpu_color(p.cpu_pct))
                                                    .size(11.0)
                                                    .monospace(),
                                            );
                                            ui.label(
                                                RichText::new(fmt_mb(p.working_set_mb))
                                                    .color(MUTED)
                                                    .size(11.0)
                                                    .monospace(),
                                            );
                                            ui.label(
                                                RichText::new(priority_class_short(p.priority_class))
                                                    .color(if p.priority_class >= win::HIGH_PRIORITY_CLASS { AMBER } else { DIM })
                                                    .size(11.0),
                                            );
                                            ui.label(
                                                RichText::new(if p.affinity == 0 {
                                                    "—".into()
                                                } else {
                                                    format!("{}T", p.affinity.count_ones())
                                                })
                                                .color(DIM)
                                                .size(11.0),
                                            );
                                            ui.end_row();
                                        }
                                    });
                            });
                    });
                },
            );
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), full_h),
                Layout::top_down(Align::Min),
                |ui| match &selected {
                    Some(p) => {
                        egui::ScrollArea::vertical()
                            .id_source("inspector_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.process_inspector(ui, p, data));
                    }
                    None => {
                        card(ui, |ui| {
                            ui.add_space(18.0);
                            ui.label(RichText::new("SELECT A PROCESS").color(MUTED).strong().size(15.0));
                            ui.label(
                                RichText::new(
                                    "Choose a row to set its scheduling class, CPU affinity, I/O and memory priority, or pin individual threads.",
                                )
                                .color(DIM)
                                .size(12.0),
                            );
                            ui.add_space(18.0);
                        });
                    }
                },
            );
        });
    }

    fn process_inspector(&mut self, ui: &mut egui::Ui, p: &ProcessRow, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(shorten(&p.name, 30))
                            .color(TEXT)
                            .strong()
                            .size(17.0),
                    );
                    ui.label(
                        RichText::new(format!("PID {} · {} threads", p.pid, p.threads))
                            .color(MUTED)
                            .size(11.0),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if p.protected {
                        pill(ui, "PROTECTED", RED);
                    } else if p.is_foreground {
                        pill(ui, "FOREGROUND", BLUE);
                    }
                });
            });
            if !p.path.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(shorten(&p.path, 70))
                        .color(DIM)
                        .size(11.0)
                        .monospace(),
                );
            }
            if p.protected {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "This is a critical system process. The governor deliberately refuses to tune it.",
                    )
                    .color(AMBER)
                    .size(12.0),
                );
                return;
            }
            if !p.path.is_empty() {
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                section_title(ui, "WINDOWS APP SETTINGS", CYAN);
                let gpu = appcompat::gpu_preference_for(&p.path);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("GPU preference")
                            .color(DIM)
                            .size(11.0)
                            .strong(),
                    );
                    for preference in [
                        GpuPreference::Auto,
                        GpuPreference::PowerSaving,
                        GpuPreference::HighPerformance,
                    ] {
                        if ui
                            .selectable_label(gpu == preference, preference.label())
                            .clicked()
                        {
                            self.engine.send(EngineCommand::SetGpuPreference {
                                exe_path: p.path.clone(),
                                preference,
                            });
                            self.toast(
                                format!(
                                    "GPU preference for {} set to {}. Restart the app to apply.",
                                    p.name,
                                    preference.label()
                                ),
                                CYAN,
                            );
                        }
                    }
                });
                let mut fs_opt = appcompat::fullscreen_optimizations_disabled(&p.path);
                if ui
                    .checkbox(
                        &mut fs_opt,
                        RichText::new("Disable fullscreen optimizations (restart app)")
                            .color(TEXT)
                            .size(11.0),
                    )
                    .changed()
                {
                    self.engine.send(EngineCommand::SetFullscreenOptimizations {
                        exe_path: p.path.clone(),
                        disabled: fs_opt,
                    });
                    self.toast(
                        format!(
                            "Fullscreen optimizations {} for {}. Restart the app to apply.",
                            if fs_opt { "disabled" } else { "enabled" },
                            p.name
                        ),
                        CYAN,
                    );
                }
                ui.horizontal(|ui| {
                    if ui.small_button("RESET APP SETTINGS").clicked() {
                        self.engine.send(EngineCommand::ResetAppCompat {
                            exe_path: p.path.clone(),
                        });
                        self.toast(
                            format!("Restored the saved Windows app settings for {}.", p.name),
                            CYAN,
                        );
                    }
                    ui.label(
                        RichText::new(
                            "HKCU only · applies after the app restarts · not part of Auto-Pilot",
                        )
                        .color(DIM)
                        .size(10.0),
                    );
                });
            }
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            ui.label(
                RichText::new("SCHEDULING CLASS")
                    .color(DIM)
                    .size(11.0)
                    .strong(),
            );
            let mut prio = self.edit_priority;
            priority_combo(ui, "insp_prio", &mut prio);
            if prio != self.edit_priority {
                self.edit_priority = prio;
            }

            ui.add_space(5.0);
            ui.label(RichText::new("CPU AFFINITY").color(DIM).size(11.0).strong());
            ui.horizontal(|ui| {
                if ui.small_button("ALL").clicked() {
                    self.edit_affinity = self.system_mask;
                }
                if ui.small_button("CLEAR").clicked() {
                    self.edit_affinity = 0;
                }
                ui.label(
                    RichText::new(format!(
                        "{} logical · mask {}",
                        self.logical_cores,
                        win::affinity_mask_string(self.edit_affinity)
                    ))
                    .color(DIM)
                    .size(11.0),
                );
            });
            core_chips(ui, &mut self.edit_affinity, self.logical_cores);
            if self.edit_affinity == 0 {
                ui.label(
                    RichText::new("At least one core is required.")
                        .color(RED)
                        .size(11.0),
                );
            }

            ui.add_space(5.0);
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("I/O PRIORITY").color(DIM).size(11.0).strong());
                let mut io = self.edit_io;
                io_combo(&mut cols[0], "insp_io", &mut io);
                self.edit_io = io;
                cols[1].label(
                    RichText::new("MEMORY PRIORITY")
                        .color(DIM)
                        .size(11.0)
                        .strong(),
                );
                let mut mem = self.edit_memory;
                memory_combo(&mut cols[1], "insp_mem", &mut mem);
                self.edit_memory = mem;
            });

            ui.add_space(3.0);
            let mut throttle = self.edit_eco;
            ui.checkbox(
                &mut throttle,
                RichText::new("Windows EcoQoS power throttling")
                    .color(MUTED)
                    .size(11.0),
            );
            self.edit_eco = throttle;

            ui.add_space(7.0);
            ui.horizontal(|ui| {
                let can_apply = self.edit_affinity != 0;
                if ui
                    .add_enabled(
                        can_apply,
                        egui::Button::new(
                            RichText::new("APPLY TUNING")
                                .color(CARD)
                                .strong()
                                .size(12.0),
                        )
                        .fill(CYAN)
                        .rounding(8.0)
                        .min_size(Vec2::new(112.0, 27.0)),
                    )
                    .clicked()
                {
                    let patch = TuningPatch {
                        priority: Some(self.edit_priority),
                        affinity: Some(self.edit_affinity),
                        io_priority: Some(self.edit_io),
                        // Page priority is an obscure memory-manager hint; 6 is
                        // rejected by NtSetInformationProcess. Leave it alone.
                        page_priority: None,
                        memory_priority: Some(self.edit_memory),
                        eco_qos_off: Some(!self.edit_eco),
                    };
                    self.engine.send(EngineCommand::ApplyProcess {
                        pid: p.pid,
                        patch,
                        label: format!("Manual tuning of {} (PID {})", p.name, p.pid),
                    });
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("RESET").color(MUTED).size(12.0))
                            .fill(CARD_ALT)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(8.0),
                    )
                    .clicked()
                {
                    self.edit_priority = win::NORMAL_PRIORITY_CLASS;
                    self.edit_affinity = self.system_mask;
                    self.edit_io = win::IO_PRIORITY_NORMAL;
                    self.edit_memory = win::MEMORY_PRIORITY_NORMAL;
                    self.edit_eco = false;
                    self.engine.send(EngineCommand::ApplyProcess {
                        pid: p.pid,
                        patch: TuningPatch {
                            priority: Some(win::NORMAL_PRIORITY_CLASS),
                            affinity: Some(self.system_mask),
                            io_priority: Some(win::IO_PRIORITY_NORMAL),
                            page_priority: None,
                            memory_priority: Some(win::MEMORY_PRIORITY_NORMAL),
                            eco_qos_off: Some(true),
                        },
                        label: format!("Reset {} to Windows defaults", p.name),
                    });
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("NEW RULE").color(CYAN).size(12.0))
                            .fill(CARD_ALT)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(8.0),
                    )
                    .clicked()
                {
                    self.rule_draft = Some(RuleDraft {
                        rule: Rule {
                            id: 0,
                            enabled: true,
                            pattern: p.name.clone(),
                            priority: Some(win::ABOVE_NORMAL_PRIORITY_CLASS),
                            affinity: None,
                            io_high: true,
                            memory_high: true,
                            eco_off: true,
                        },
                        is_new: true,
                        affinity_enabled: false,
                        affinity_mask: self.system_mask,
                    });
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("TRIM WORKING SET").color(MUTED).size(11.0),
                        )
                        .fill(CARD_ALT)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(8.0),
                    )
                    .clicked()
                {
                    self.engine.send(EngineCommand::TrimWorkingSet {
                        pid: p.pid,
                        name: p.name.clone(),
                    });
                }
                if !p.path.is_empty()
                    && ui
                        .add(
                            egui::Button::new(RichText::new("SHOW FILE").color(MUTED).size(11.0))
                                .fill(CARD_ALT)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(8.0),
                        )
                        .clicked()
                {
                    let _ = Command::new("explorer.exe")
                        .arg(format!("/select,\"{}\"", p.path))
                        .spawn();
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                section_title(ui, "THREADS", GREEN);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("REFRESH").clicked() {
                        self.ensure_threads(p.pid, true);
                    }
                });
            });
            if self.threads.is_empty() {
                ui.label(
                    RichText::new("No thread view available.")
                        .color(DIM)
                        .size(11.0),
                );
                return;
            }
            egui::ScrollArea::vertical()
                .id_source("thread_scroll")
                .max_height(116.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("thread_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([10.0, 3.0])
                        .show(ui, |ui| {
                            table_header(ui, "TID");
                            table_header(ui, "PRIO");
                            table_header(ui, "AFFINITY");
                            table_header(ui, "IDEAL");
                            ui.end_row();
                            for t in &self.threads {
                                let sel = self.selected_tid == Some(t.tid);
                                if ui
                                    .selectable_label(
                                        sel,
                                        RichText::new(t.tid.to_string())
                                            .color(TEXT)
                                            .size(11.0)
                                            .monospace(),
                                    )
                                    .clicked()
                                {
                                    self.selected_tid = Some(t.tid);
                                    self.thread_affinity =
                                        if t.affinity == 0 { 1 } else { t.affinity };
                                    self.thread_ideal = t.ideal_cpu;
                                    self.thread_priority = t.priority.clamp(-2, 2);
                                    self.thread_group = t.group;
                                }
                                ui.label(
                                    RichText::new(format!("{:+}", t.priority))
                                        .color(MUTED)
                                        .size(11.0)
                                        .monospace(),
                                );
                                ui.label(
                                    RichText::new(win::affinity_mask_string(t.affinity))
                                        .color(DIM)
                                        .size(11.0)
                                        .monospace(),
                                );
                                ui.label(
                                    RichText::new(
                                        t.ideal_cpu
                                            .map(|c| c.to_string())
                                            .unwrap_or_else(|| "—".into()),
                                    )
                                    .color(DIM)
                                    .size(11.0)
                                    .monospace(),
                                );
                                ui.end_row();
                            }
                        });
                });

            if let Some(tid) = self.selected_tid {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("SELECTED THREAD {tid}"))
                        .color(DIM)
                        .size(11.0)
                        .strong(),
                );
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Relative priority").color(MUTED).size(11.0));
                    egui::ComboBox::from_id_source("thread_prio")
                        .selected_text(format!("{:+}", self.thread_priority))
                        .width(65.0)
                        .show_ui(ui, |ui| {
                            for v in [-2, -1, 0, 1, 2] {
                                ui.selectable_value(&mut self.thread_priority, v, format!("{v:+}"));
                            }
                        });
                    if data.hardware.hybrid {
                        if ui.small_button("P-CORES").clicked() {
                            self.thread_affinity = data.hardware.p_core_mask;
                            self.thread_ideal = None;
                        }
                        if ui.small_button("E-CORES").clicked() {
                            self.thread_affinity = data.hardware.e_core_mask;
                            self.thread_ideal = None;
                        }
                    }
                    if data.hardware.cppc_ranked {
                        if ui.small_button("STRONG").clicked() {
                            self.thread_affinity = data.hardware.strong_mask;
                            self.thread_ideal = None;
                        }
                        if ui.small_button("WEAK").clicked() {
                            self.thread_affinity = data.hardware.weak_mask;
                            self.thread_ideal = None;
                        }
                    }
                    if ui.small_button("ALL").clicked() {
                        self.thread_affinity = self.system_mask;
                        self.thread_ideal = None;
                    }
                    if ui.small_button("PIN TO MASK").clicked() {
                        if self.thread_affinity == 0 {
                            self.toast("Select at least one core for the thread.", RED);
                        } else {
                            self.engine.send(EngineCommand::ApplyThread {
                                tid,
                                group: self.thread_group,
                                affinity: Some(self.thread_affinity),
                                ideal_cpu: self.thread_ideal,
                                priority: Some(self.thread_priority),
                                label: format!("Thread {tid} of {} (PID {})", p.name, p.pid),
                            });
                        }
                    }
                });
                core_chips(ui, &mut self.thread_affinity, self.logical_cores);
            }
        });
    }

    // -----------------------------------------------------------------------
    // Rules
    // -----------------------------------------------------------------------

    fn page_rules(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Rules",
            "Name-based rules reassert scheduling state while the governor stays resident.",
        );
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("+  NEW RULE").color(CARD).strong().size(12.0))
                        .fill(CYAN)
                        .rounding(8.0)
                        .min_size(Vec2::new(110.0, 28.0)),
                )
                .clicked()
            {
                self.rule_draft = Some(RuleDraft {
                    rule: Rule {
                        id: 0,
                        ..Rule::default()
                    },
                    is_new: true,
                    affinity_enabled: false,
                    affinity_mask: self.system_mask,
                });
            }
            if let Some(p) = self
                .selected_pid
                .and_then(|pid| data.processes.iter().find(|p| p.pid == pid))
            {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(format!("+  FROM {}", shorten(&p.name, 18)))
                                .color(CYAN)
                                .size(12.0),
                        )
                        .fill(CARD_ALT)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(8.0),
                    )
                    .clicked()
                {
                    self.rule_draft = Some(RuleDraft {
                        rule: Rule {
                            id: 0,
                            enabled: true,
                            pattern: p.name.clone(),
                            priority: Some(win::ABOVE_NORMAL_PRIORITY_CLASS),
                            affinity: None,
                            io_high: true,
                            memory_high: true,
                            eco_off: true,
                        },
                        is_new: true,
                        affinity_enabled: false,
                        affinity_mask: self.system_mask,
                    });
                }
            }
            ui.label(
                RichText::new(format!(
                    "{} enabled · {} rule applications since launch",
                    data.active_rules, data.rule_hits
                ))
                .color(DIM)
                .size(11.0),
            );
        });
        ui.add_space(8.0);

        if self.cfg.rules.is_empty() {
            card(ui, |ui| {
                ui.add_space(24.0);
                ui.label(
                    RichText::new("NO AUTOMATION YET")
                        .color(MUTED)
                        .strong()
                        .size(17.0),
                );
                ui.label(
                    RichText::new(
                        "Auto-Pilot already handles focus, timer, power, background and Game DVR automatically. Rules are optional per-app overrides for advanced users.",
                    )
                    .color(MUTED)
                    .size(12.0),
                );
                ui.label(
                    RichText::new(
                        "Create one here, or select a running process and press NEW RULE. Matching is case-insensitive; * and ? wildcards are supported.",
                    )
                    .color(DIM)
                    .size(12.0),
                );
                ui.add_space(24.0);
            });
            return;
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let rules = self.cfg.rules.clone();
                for rule in rules {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            let mut enabled = rule.enabled;
                            if ui.checkbox(&mut enabled, "").changed() {
                                let id = rule.id;
                                self.update_cfg(|c| {
                                    if let Some(r) = c.rules.iter_mut().find(|r| r.id == id) {
                                        r.enabled = enabled;
                                    }
                                });
                                self.engine.log(
                                    LogLevel::Info,
                                    "RULE",
                                    format!(
                                        "Rule '{}' {}.",
                                        rule.pattern,
                                        if enabled { "enabled" } else { "disabled" }
                                    ),
                                );
                            }
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&rule.pattern).color(TEXT).strong().size(13.5),
                                );
                                ui.label(RichText::new(rule.summary()).color(MUTED).size(11.0));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("DELETE").color(RED).size(11.0),
                                        )
                                        .fill(Color32::TRANSPARENT)
                                        .stroke(Stroke::new(1.0_f32, BORDER))
                                        .rounding(8.0),
                                    )
                                    .clicked()
                                {
                                    let id = rule.id;
                                    self.update_cfg(|c| c.rules.retain(|r| r.id != id));
                                    self.engine.log(
                                        LogLevel::Info,
                                        "RULE",
                                        format!(
                                            "Rule '{}' deleted; processes will be released.",
                                            rule.pattern
                                        ),
                                    );
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("EDIT").color(CYAN).size(11.0),
                                        )
                                        .fill(Color32::TRANSPARENT)
                                        .stroke(Stroke::new(1.0_f32, BORDER))
                                        .rounding(8.0),
                                    )
                                    .clicked()
                                {
                                    self.rule_draft = Some(RuleDraft {
                                        affinity_enabled: rule.affinity.is_some(),
                                        affinity_mask: rule.affinity.unwrap_or(self.system_mask),
                                        rule: rule.clone(),
                                        is_new: false,
                                    });
                                }
                                pill(
                                    ui,
                                    if rule.enabled { "ARMED" } else { "OFF" },
                                    if rule.enabled { GREEN } else { DIM },
                                );
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                ui.add_space(12.0);
            });
    }

    // -----------------------------------------------------------------------
    // Tuning
    // -----------------------------------------------------------------------

    fn page_startup(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Startup & Tray",
            "Autostart, hidden launch, close-to-tray and session residency behavior.",
        );
        egui::ScrollArea::vertical()
            .id_source("startup_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.residency_card(ui, data);
                ui.add_space(12.0);
            });
    }

    fn foreground_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "FOCUS POLICY", BLUE);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill(
                        ui,
                        if data.auto_state.enabled {
                            "AUTO-PILOT ACTIVE"
                        } else {
                            "AUTO-PILOT OFF"
                        },
                        if data.auto_state.enabled {
                            GREEN
                        } else {
                            AMBER
                        },
                    );
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Auto-Pilot owns foreground scheduling: above-normal for ordinary windows, High plus high I/O and EcoQoS-off for fullscreen apps. The previous state is restored when focus changes.",
                )
                .color(MUTED)
                .size(11.0),
            );
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Base priority").color(DIM).size(11.0));
                let mut p = self.cfg.foreground_priority;
                if priority_combo(ui, "fg_prio", &mut p) {
                    self.update_cfg(|c| c.foreground_priority = p);
                }
            });
            ui.label(
                RichText::new(
                    "Fullscreen apps are always promoted to High, regardless of this base value.",
                )
                .color(DIM)
                .size(10.0),
            );
            ui.add_space(3.0);
            kv_line(ui, "Foreground", &foreground_label(data), TEXT);
            kv_line(
                ui,
                "Current policy",
                &format!(
                    "{} / {} background app(s)",
                    data.auto_state.focus_priority, data.auto_state.background_apps
                ),
                if data.auto_state.enabled {
                    GREEN
                } else {
                    AMBER
                },
            );
            ui.label(
                RichText::new("Use the Processes tab for one-off manual tuning, or Rules for persistent per-app policy.")
                    .color(DIM)
                    .size(10.0),
            );
        });
    }

    fn timer_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "TIMER RESOLUTION", CYAN);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill(
                        ui,
                        if data.timer.active {
                            "HELD"
                        } else {
                            "RELEASED"
                        },
                        if data.timer.active { GREEN } else { MUTED },
                    );
                });
            });
            ui.add_space(4.0);
            let mut on = self.cfg.timer_resolution;
            if toggle_row(
                ui,
                &mut on,
                "Hold a 0.5 ms system timer",
                true,
                "FORCED",
                "NOT FORCED",
            ) {
                self.update_cfg(|c| c.timer_resolution = on);
                self.engine.log(
                    LogLevel::Info,
                    "TIMER",
                    format!(
                        "Timer overlay {}.",
                        if on { "requested" } else { "released" }
                    ),
                );
            }
            ui.label(
                RichText::new(
                    "Auto-Pilot normally holds this only while an eligible app is focused. This checkbox forces it all the time. It slightly increases idle power and is released automatically on exit.",
                )
                .color(MUTED)
                .size(11.0),
            );
            ui.add_space(5.0);
            kv_line(
                ui,
                "Actual",
                &format!("{:.3} ms", data.timer.current_ms),
                if data.timer.active { CYAN } else { TEXT },
            );
            kv_line(
                ui,
                "Range",
                &format!(
                    "{:.3} – {:.3} ms",
                    data.timer.maximum_ms, data.timer.minimum_ms
                ),
                DIM,
            );
            kv_line(
                ui,
                "State",
                if data.timer.active {
                    "held by governor"
                } else if data.timer.requested {
                    "requested / pending"
                } else {
                    "released"
                },
                if data.timer.active { GREEN } else { MUTED },
            );
        });
    }

    fn power_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "POWER OVERLAY", AMBER);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let manual = self.cfg.power_mode != PowerMode::LeaveAlone;
                    pill(
                        ui,
                        if manual { "MANUAL" } else { "AUTO-PILOT" },
                        if manual { AMBER } else { CYAN },
                    );
                });
            });
            ui.add_space(4.0);
            let before = self.cfg.power_mode;
            let mut mode = before;
            let guard_owns_power = data.laptop_power_active;
            ui.add_enabled_ui(!guard_owns_power, |ui| {
                for choice in [
                    PowerMode::LeaveAlone,
                    PowerMode::HighPerformance,
                    PowerMode::Ultimate,
                ] {
                    ui.radio_value(
                        &mut mode,
                        choice,
                        RichText::new(choice.label()).color(TEXT).size(12.0),
                    );
                }
            });
            if guard_owns_power {
                ui.label(
                    RichText::new(
                        "Laptop Guard currently owns system power. Disable its AC profile on the Laptop Guard page to use manual or Auto-Pilot power overlays.",
                    )
                    .color(AMBER)
                    .size(10.0),
                );
            }
            if mode != before {
                self.update_cfg(|c| c.power_mode = mode);
                self.engine.log(
                    LogLevel::Info,
                    "POWER",
                    format!("Power overlay requested: {}.", mode.label()),
                );
            }
            ui.add_space(4.0);
            kv_line(
                ui,
                "OS plan",
                &data.power.active_name,
                if data.power.overridden { AMBER } else { TEXT },
            );
            ui.label(
                RichText::new(
                    "Leave Don't change selected to let Auto-Pilot switch to High performance for fullscreen apps on AC and restore your plan afterwards. A radio choice here is a manual override. Ultimate requires an installed Ultimate plan.",
                )
                .color(MUTED)
                .size(11.0),
            );
            if self.cfg.power_mode != PowerMode::LeaveAlone
                && ui.small_button("RESTORE PREVIOUS PLAN").clicked()
            {
                self.update_cfg(|c| c.power_mode = PowerMode::LeaveAlone);
            }
        });
    }

    fn residency_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "RESIDENCY", GREEN);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill(
                        ui,
                        if self.tray.is_available() {
                            "TRAY ONLINE"
                        } else {
                            "TRAY OFFLINE"
                        },
                        if self.tray.is_available() {
                            GREEN
                        } else {
                            AMBER
                        },
                    );
                });
            });
            ui.add_space(4.0);
            let mut tray_close = self.cfg.tray_on_close;
            if toggle_row(
                ui,
                &mut tray_close,
                "Hide to tray on close",
                self.tray.is_available(),
                "ON",
                "OFF",
            ) {
                self.update_cfg(|c| c.tray_on_close = tray_close);
            }
            if !self.tray.is_available() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(
                            "Tray offline. The governor retries every 4 s and automatically re-registers after Explorer restarts.",
                        )
                        .color(AMBER)
                        .size(11.0),
                    );
                    if ui.small_button("RETRY NOW").clicked() {
                        self.tray.retry();
                        self.toast("Tray registration retry requested.", CYAN);
                    }
                });
                ui.label(
                    RichText::new(
                        "If this is a restricted/low-integrity token, Explorer blocks notification icons. Run normally or from Task Scheduler with highest privileges.",
                    )
                    .color(DIM)
                    .size(10.0),
                );
                if let Some(error) = self.tray.last_error() {
                    ui.label(
                        RichText::new(format!("Last tray error: {error}"))
                            .color(DIM)
                            .size(10.0)
                            .monospace(),
                    );
                }
            }
            let mut hidden_start = self.cfg.start_hidden;
            if toggle_row(
                ui,
                &mut hidden_start,
                "Start hidden (next launch)",
                self.tray.is_available(),
                "ON",
                "OFF",
            ) {
                self.update_cfg(|c| c.start_hidden = hidden_start);
            }
            let mut keep_awake = self.cfg.keep_display_awake;
            if toggle_row(
                ui,
                &mut keep_awake,
                "Keep display awake during fullscreen apps (Auto-Pilot)",
                true,
                "ON",
                "OFF",
            ) {
                self.update_cfg(|c| c.keep_display_awake = keep_awake);
            }
            ui.label(
                RichText::new(
                    "Uses SetThreadExecutionState only while a fullscreen app is focused; released when fullscreen ends, automation pauses, or the app exits.",
                )
                .color(MUTED)
                .size(10.0),
            );
            let status = config::startup_status();
            let mut startup = status.effective();
            if toggle_row(
                ui,
                &mut startup,
                "Start with Windows",
                true,
                "REGISTERED",
                "NOT REGISTERED",
            ) {
                let was_enabled = status.effective();
                match config::set_start_with_windows(startup) {
                    Ok(()) => {
                        let saved = self.update_cfg(|c| c.start_with_windows = startup);
                        let updated = config::startup_status();
                        if saved {
                            self.toast(
                                if startup {
                                    format!("Startup entry installed ({}).", updated.scope_label())
                                } else {
                                    "Startup entry removed.".to_string()
                                },
                                GREEN,
                            );
                        } else {
                            let rolled_back = config::set_start_with_windows(was_enabled).is_ok();
                            self.toast(
                                if rolled_back {
                                    "Startup change rolled back because config.json could not be saved."
                                } else {
                                    "Startup changed, config.json could not be saved, and rollback failed."
                                },
                                RED,
                            );
                        }
                    }
                    Err(e) => self.toast(format!("Startup change failed: {e}"), RED),
                }
            }
            let status = config::startup_status();
            let mut detail = if status.registered_machine {
                "Startup: all users (HKLM Run).".to_string()
            } else if status.registered_user {
                "Startup: current user (HKCU Run).".to_string()
            } else if !status.startup_folder_shortcuts.is_empty() {
                "Startup: a Startup folder shortcut points at this executable.".to_string()
            } else {
                "Startup: not registered.".to_string()
            };
            if status.disabled_by_windows {
                detail.push_str(
                    " Windows Startup Apps has the Run entry disabled; tick the box to re-enable it.",
                );
            }
            if !status.startup_folder_shortcuts.is_empty() {
                detail.push_str(&format!(
                    " Startup folder shortcut(s): {}.",
                    status.startup_folder_shortcuts.join(", ")
                ));
            }
            if !status.startup_folder_disabled.is_empty() {
                detail.push_str(&format!(
                    " Disabled in Startup Apps: {}.",
                    status.startup_folder_disabled.join(", ")
                ));
            }
            if status.different_account {
                detail.push_str(
                    " Elevated under a different account: the entry is registered machine-wide so the signed-in desktop user still gets autostart.",
                );
            }
            ui.label(
                RichText::new(detail)
                    .color(
                        if status.disabled_by_windows || !status.startup_folder_disabled.is_empty()
                        {
                            AMBER
                        } else {
                            MUTED
                        },
                    )
                    .size(11.0),
            );
            ui.label(
                RichText::new(format!(
                    "Tray: {}. Sampler: {:.0} ms. Governor is independent of the window state.",
                    if self.tray.is_available() {
                        "online"
                    } else {
                        "offline"
                    },
                    data.sampling_ms as f32
                ))
                .color(MUTED)
                .size(11.0),
            );
        });
    }

    fn safety_card(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        card(ui, |ui| {
            section_title(ui, "SAFETY & DIAGNOSTICS", RED);
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                cols[0].label(
                    RichText::new(
                        "• Auto-Pilot performs no BCD/boot edits, service disabling, or device interrupt/priority hacks.\n• The separate, opt-in Legacy Recovery benchmark subset can write BCD, VBS/HVCI, TDR, GPU and NIC values; it is never automatic and has its own reverse restore.\n• Power plan and timer are restored on clean exit.\n• Critical Windows processes are refused.",
                    )
                    .color(MUTED)
                    .size(11.0),
                );
                cols[1].label(RichText::new("PROCESS PRIVILEGES").color(DIM).size(11.0).strong());
                for (name, ok) in &data.privileges {
                    cols[1].label(
                        RichText::new(format!("{}  {}", if *ok { "●" } else { "○" }, name))
                            .color(if *ok { GREEN } else { DIM })
                            .size(11.0)
                            .monospace(),
                    );
                }
                if let Some(err) = &data.last_error {
                    cols[1].label(RichText::new(shorten(err, 95)).color(RED).size(11.0));
                }
            });
            if config::startup_status().different_account {
                ui.label(
                    RichText::new(
                        "Elevated under a different account: per-user HKCU features (config, appearance, Game DVR, legacy HKCU cleanup) affect the administrator profile rather than the signed-in desktop user. Run normally as the desktop user when possible.",
                    )
                    .color(AMBER)
                    .size(10.5),
                );
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.small_button("COPY DIAGNOSTIC").clicked() {
                    let ctx = ui.ctx().clone();
                    self.copy_diagnostic(&ctx, data);
                }
                if ui.small_button("OPEN CONFIG FOLDER").clicked() {
                    config::open_data_dir();
                }
                if ui.small_button("HELP & ABOUT").clicked() {
                    self.show_about = true;
                }
                if !data.elevated && ui.small_button("RESTART ELEVATED").clicked() {
                    self.relaunch_requested = true;
                }
            });
        });
    }

    // -----------------------------------------------------------------------
    // Activity
    // -----------------------------------------------------------------------

    fn page_activity(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Activity",
            "Every mutation and refusal is logged; the same lines are written to session.log.",
        );
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.log_search)
                    .hint_text("Filter log…")
                    .desired_width(250.0),
            );
            egui::ComboBox::from_id_source("log_filter")
                .selected_text(match self.log_filter {
                    LogFilter::All => "All levels",
                    LogFilter::Warn => "Warnings",
                    LogFilter::Error => "Errors",
                })
                .width(110.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.log_filter, LogFilter::All, "All levels");
                    ui.selectable_value(&mut self.log_filter, LogFilter::Warn, "Warnings");
                    ui.selectable_value(&mut self.log_filter, LogFilter::Error, "Errors");
                });
            if ui.small_button("COPY").clicked() {
                let text = data
                    .logs
                    .iter()
                    .map(|e| e.line())
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.ctx().copy_text(text);
                self.toast("Log copied to clipboard.", GREEN);
            }
            if ui.small_button("CLEAR").clicked() {
                self.engine.snapshot().logs.clear();
                config::clear_log_file();
                self.engine.log(LogLevel::Info, "LOG", "Log view cleared.");
            }
            if ui.small_button("OPEN FOLDER").clicked() {
                config::open_data_dir();
            }
            ui.label(
                RichText::new(format!(
                    "{} lines · {}",
                    data.logs.len(),
                    config::log_path()
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "session.log".into())
                ))
                .color(DIM)
                .size(11.0),
            );
        });
        ui.add_space(6.0);
        let needle = self.log_search.trim().to_ascii_lowercase();
        card(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_source("activity_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut shown = 0usize;
                    for entry in data.logs.iter().rev() {
                        let level_ok = match self.log_filter {
                            LogFilter::All => true,
                            LogFilter::Warn => {
                                matches!(entry.level, LogLevel::Warn | LogLevel::Error)
                            }
                            LogFilter::Error => entry.level == LogLevel::Error,
                        };
                        if !level_ok {
                            continue;
                        }
                        if !needle.is_empty()
                            && !entry.line().to_ascii_lowercase().contains(&needle)
                        {
                            continue;
                        }
                        shown += 1;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&entry.time).color(DIM).size(11.0).monospace());
                            ui.label(
                                RichText::new(format!("{:5}", entry.level.label()))
                                    .color(level_color(entry.level))
                                    .size(11.0)
                                    .monospace()
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!("{:<9}", entry.target))
                                    .color(BLUE)
                                    .size(11.0)
                                    .monospace(),
                            );
                            ui.label(
                                RichText::new(&entry.message)
                                    .color(TEXT)
                                    .size(11.0)
                                    .monospace(),
                            );
                        });
                    }
                    if shown == 0 {
                        ui.label(
                            RichText::new("No matching log lines.")
                                .color(DIM)
                                .size(12.0),
                        );
                    }
                });
        });
        if let Some(err) = &data.last_error {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("LAST ERROR: {err}"))
                    .color(RED)
                    .size(11.0),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Modals & overlays
    // -----------------------------------------------------------------------

    fn rule_editor(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.rule_draft.take() else {
            return;
        };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        let mut error = self.rule_error.take().unwrap_or_default();
        egui::Window::new(if draft.is_new {
            "NEW AUTOMATION RULE"
        } else {
            "EDIT AUTOMATION RULE"
        })
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(560.0)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.label(
                RichText::new("PROCESS MATCH")
                    .color(DIM)
                    .size(11.0)
                    .strong(),
            );
            ui.add(
                egui::TextEdit::singleline(&mut draft.rule.pattern)
                    .hint_text("e.g. cs2.exe, cyberpunk*, *bench*")
                    .desired_width(f32::INFINITY),
            );
            ui.label(
                RichText::new(
                    "Case-insensitive substring by default; * and ? wildcards are supported.",
                )
                .color(DIM)
                .size(11.0),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let mut enabled = draft.rule.enabled;
                if ui
                    .checkbox(
                        &mut enabled,
                        RichText::new("Enabled").color(TEXT).size(12.0),
                    )
                    .changed()
                {
                    draft.rule.enabled = enabled;
                }
                ui.label(RichText::new("Priority").color(DIM).size(11.0));
                let mut p = draft.rule.priority;
                if option_priority_combo(ui, "rule_prio", &mut p) {
                    draft.rule.priority = p;
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut draft.rule.io_high,
                    RichText::new("High I/O priority").color(TEXT).size(12.0),
                );
                ui.checkbox(
                    &mut draft.rule.memory_high,
                    RichText::new("Set memory priority to Normal (max)")
                        .color(TEXT)
                        .size(12.0),
                );
                ui.checkbox(
                    &mut draft.rule.eco_off,
                    RichText::new("Disable EcoQoS").color(TEXT).size(12.0),
                );
            });
            ui.add_space(6.0);
            ui.checkbox(
                &mut draft.affinity_enabled,
                RichText::new("Restrict CPU affinity")
                    .color(TEXT)
                    .size(12.0),
            );
            if draft.affinity_enabled {
                ui.horizontal(|ui| {
                    if ui.small_button("ALL").clicked() {
                        draft.affinity_mask = self.system_mask;
                    }
                    if ui.small_button("CLEAR").clicked() {
                        draft.affinity_mask = 0;
                    }
                    ui.label(
                        RichText::new(win::affinity_mask_string(draft.affinity_mask))
                            .color(DIM)
                            .size(11.0),
                    );
                });
                core_chips(ui, &mut draft.affinity_mask, self.logical_cores);
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("ACTION: {}", draft.rule.summary()))
                    .color(CYAN)
                    .size(11.0),
            );
            if !error.is_empty() {
                ui.label(RichText::new(&error).color(RED).size(11.0));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("SAVE RULE").color(CARD).strong().size(12.0),
                        )
                        .fill(CYAN)
                        .rounding(8.0)
                        .min_size(Vec2::new(100.0, 28.0)),
                    )
                    .clicked()
                {
                    save = true;
                }
                if ui.button(RichText::new("CANCEL").size(12.0)).clicked() {
                    cancel = true;
                }
            });
        });

        if save {
            if draft.rule.pattern.trim().is_empty() {
                error = "A process match pattern is required.".into();
            } else if draft.affinity_enabled && draft.affinity_mask == 0 {
                error = "Select at least one core, or disable affinity restriction.".into();
            } else {
                draft.rule.affinity = if draft.affinity_enabled {
                    Some(draft.affinity_mask)
                } else {
                    None
                };
                draft.rule.pattern = draft.rule.pattern.trim().to_string();
                let is_new = draft.is_new;
                if is_new {
                    draft.rule.id = Local::now().timestamp_nanos_opt().unwrap_or(0) as u64;
                    let rule = draft.rule.clone();
                    self.update_cfg(|c| c.rules.push(rule.clone()));
                    self.engine.log(
                        LogLevel::Info,
                        "RULE",
                        format!("Rule '{}' created.", rule.pattern),
                    );
                } else {
                    let rule = draft.rule.clone();
                    self.update_cfg(|c| {
                        if let Some(existing) = c.rules.iter_mut().find(|r| r.id == rule.id) {
                            *existing = rule.clone();
                        }
                    });
                    self.engine.log(
                        LogLevel::Info,
                        "RULE",
                        format!("Rule '{}' updated.", rule.pattern),
                    );
                }
                self.rule_error = None;
                return;
            }
        }

        if save || !open || cancel {
            if !error.is_empty() && save {
                self.rule_error = Some(error);
                self.rule_draft = Some(draft);
            }
            return;
        }
        self.rule_error = Some(error).filter(|e| !e.is_empty());
        self.rule_draft = Some(draft);
    }

    fn page_debloat_apps(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "Debloat Apps",
            "Remove preinstalled Microsoft and third-party apps for the current user or all users.",
        );
        card(ui, |ui| {
            ui.label(
                RichText::new(
                    "App removal is destructive: unlike System Tweaks, removed Appx packages are not restored by Revert. Reinstall removed apps from Microsoft Store if needed. Some packages are built into Windows or require elevation; failures are reported in Activity.",
                )
                .color(AMBER)
                .size(11.0),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.app_search)
                        .hint_text("Search apps...")
                        .desired_width(240.0),
                );
                if ui.button("SELECT SAFE APPS").clicked() {
                    for app in debloat_apps::apps() {
                        if app.recommendation == "safe" {
                            self.app_selection.insert(app.id.to_string());
                        }
                    }
                }
                if ui.button("SELECT RECOMMENDED").clicked() {
                    for app in debloat_apps::apps() {
                        if app.selected_by_default {
                            self.app_selection.insert(app.id.to_string());
                        }
                    }
                }
                if ui.button("SELECT SAFE + OPTIONAL").clicked() {
                    for app in debloat_apps::apps() {
                        self.app_selection.insert(app.id.to_string());
                    }
                }
                if ui.button("CLEAR SELECTION").clicked() {
                    self.app_selection.clear();
                }
                ui.checkbox(
                    &mut self.app_all_users,
                    RichText::new("Remove for all users (administrator)")
                        .color(TEXT)
                        .size(11.0),
                );
                if ui.button("REMOVE SELECTED APPS").clicked() {
                    let ids: Vec<String> = debloat_apps::apps()
                        .iter()
                        .filter(|app| self.app_selection.contains(app.id))
                        .map(|app| app.id.to_string())
                        .collect();
                    if ids.is_empty() {
                        self.toast("Select at least one app to remove.", AMBER);
                    } else {
                        self.engine.send(EngineCommand::RemoveDebloatApps {
                            ids,
                            all_users: self.app_all_users,
                        });
                        self.toast(
                            "Removing selected apps through Windows PowerShell Appx…",
                            CYAN,
                        );
                    }
                }
            });
            if self.app_all_users && !data.elevated {
                ui.label(
                    RichText::new(
                        "All-user removal requires an elevated instance. Without elevation, packages remain installed and the failure is reported.",
                    )
                    .color(AMBER)
                    .size(10.5),
                );
            }
            ui.label(
                RichText::new(format!(
                    "{} removable apps in the catalogue · {} selected. SAFE apps are generally safe to remove; OPTIONAL apps may change bundled Windows features.",
                    debloat_apps::apps().len(),
                    self.app_selection.len()
                ))
                .color(MUTED)
                .size(10.5),
            );
        });

        ui.add_space(8.0);
        let needle = self.app_search.trim().to_ascii_lowercase();
        let filtered: Vec<&crate::debloat_apps_data::DebloatApp> = debloat_apps::apps()
            .iter()
            .filter(|app| {
                needle.is_empty()
                    || app.name.to_ascii_lowercase().contains(&needle)
                    || app.id.to_ascii_lowercase().contains(&needle)
                    || app.description.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        egui::ScrollArea::vertical()
            .id_source("apps_body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if filtered.is_empty() {
                    ui.label(
                        RichText::new("No apps match this search.")
                            .color(MUTED)
                            .size(12.0),
                    );
                    return;
                }
                let safe: Vec<&crate::debloat_apps_data::DebloatApp> = filtered
                    .iter()
                    .copied()
                    .filter(|app| app.recommendation == "safe")
                    .collect();
                let optional: Vec<&crate::debloat_apps_data::DebloatApp> = filtered
                    .iter()
                    .copied()
                    .filter(|app| app.recommendation != "safe")
                    .collect();
                for (title, color, group) in [
                    ("SAFE TO REMOVE", GREEN, safe),
                    ("OPTIONAL — MAY CHANGE BUNDLED FEATURES", AMBER, optional),
                ] {
                    if group.is_empty() {
                        continue;
                    }
                    card(ui, |ui| {
                        section_title(ui, title, color);
                        ui.add_space(3.0);
                        ui.columns(2, |cols| {
                            for (index, app) in group.iter().enumerate() {
                                let col = &mut cols[index % 2];
                                let mut checked = self.app_selection.contains(app.id);
                                let response = col
                                    .horizontal_wrapped(|ui| {
                                        let response = ui.checkbox(
                                            &mut checked,
                                            RichText::new(app.name).color(TEXT).size(11.5),
                                        );
                                        pill(
                                            ui,
                                            if checked { "SELECTED" } else { "NOT SELECTED" },
                                            if checked { CYAN } else { DIM },
                                        );
                                        response
                                    })
                                    .inner;
                                let name = app.name;
                                let description = app.description;
                                let id = app.id;
                                let response = response.on_hover_ui(move |ui| {
                                    ui.set_max_width(360.0);
                                    ui.label(RichText::new(name).color(TEXT).strong().size(12.0));
                                    ui.label(RichText::new(id).color(DIM).size(10.0).monospace());
                                    if !description.is_empty() {
                                        ui.label(
                                            RichText::new(description).color(MUTED).size(11.0),
                                        );
                                    }
                                });
                                if response.changed() {
                                    if checked {
                                        self.app_selection.insert(app.id.to_string());
                                    } else {
                                        self.app_selection.remove(app.id);
                                    }
                                }
                                col.add_space(2.0);
                            }
                        });
                    });
                    ui.add_space(8.0);
                }
            });
    }

    fn page_system_tweaks(&mut self, ui: &mut egui::Ui, data: &EngineData) {
        self.page_header(
            ui,
            data,
            "System Tweaks",
            "Debloat, privacy, AI, Explorer, taskbar and Windows Update controls — explicit, reversible registry changes.",
        );
        let build = system_tweaks::current_build();
        if self.tweak_status_at.elapsed() >= Duration::from_secs(3) || self.tweak_status.is_empty()
        {
            self.tweak_status = system_tweaks::features()
                .iter()
                .filter(|feature| system_tweaks::supported(feature, build))
                .map(|feature| (feature.id.to_string(), system_tweaks::is_applied(feature)))
                .collect();
            self.tweak_status_at = Instant::now();
        }

        let supported: Vec<&system_tweaks::TweakFeature> = system_tweaks::features()
            .iter()
            .filter(|feature| system_tweaks::supported(feature, build))
            .collect();
        let applied_count = self.tweak_status.values().filter(|value| **value).count();
        let selected_admin = supported.iter().any(|feature| {
            self.tweak_selection.contains(feature.id) && system_tweaks::needs_admin(feature)
        });

        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.tweak_search)
                        .hint_text("Search tweaks...")
                        .desired_width(240.0),
                );
                if ui.button("DETECT APPLIED").clicked() {
                    self.tweak_status = supported
                        .iter()
                        .map(|feature| (feature.id.to_string(), system_tweaks::is_applied(feature)))
                        .collect();
                    self.tweak_status_at = Instant::now();
                    self.tweak_selection = self
                        .tweak_status
                        .iter()
                        .filter_map(|(id, applied)| applied.then_some(id.clone()))
                        .collect();
                    let count = self.tweak_selection.len();
                    self.toast(format!("Detected {count} applied tweak(s)."), CYAN);
                }
                if ui.button("SELECT PRIVACY + AI + BROWSERS").clicked() {
                    for feature in &supported {
                        if matches!(feature.category, "Privacy & Ads" | "AI" | "Browsers") {
                            self.tweak_selection.insert(feature.id.to_string());
                        }
                    }
                }
                if ui.button("CLEAR SELECTION").clicked() {
                    self.tweak_selection.clear();
                }
                if ui.button("REVERT ALL").clicked() {
                    self.engine.send(EngineCommand::RevertAllSystemTweaks);
                    self.toast("Reverting every saved System Tweaks value…", AMBER);
                }
                if ui.button("APPLY SELECTED").clicked() {
                    let ids: Vec<String> = supported
                        .iter()
                        .filter(|feature| self.tweak_selection.contains(feature.id))
                        .map(|feature| feature.id.to_string())
                        .collect();
                    if ids.is_empty() {
                        self.toast("Select at least one tweak to apply.", AMBER);
                    } else {
                        self.engine.send(EngineCommand::ApplySystemTweaks { ids });
                        self.toast("Applying selected System Tweaks…", CYAN);
                    }
                }
                if ui.button("REVERT SELECTED").clicked() {
                    let ids: Vec<String> = supported
                        .iter()
                        .filter(|feature| self.tweak_selection.contains(feature.id))
                        .map(|feature| feature.id.to_string())
                        .collect();
                    if ids.is_empty() {
                        self.toast("Select at least one tweak to revert.", AMBER);
                    } else {
                        self.engine.send(EngineCommand::RevertSystemTweaks { ids });
                        self.toast("Reverting selected System Tweaks…", CYAN);
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} supported tweaks · {} currently applied · {} selected. Values are snapshotted before the first change; Revert All restores the exact pre-change state.",
                    supported.len(),
                    applied_count,
                    self.tweak_selection.len()
                ))
                .color(MUTED)
                .size(10.5),
            );
            if !data.elevated && selected_admin {
                ui.label(
                    RichText::new(
                        "Some selected tweaks write HKLM/HKU values. Run elevated or those values will be reported as refused.",
                    )
                    .color(AMBER)
                    .size(10.5),
                );
            }
            ui.label(
                RichText::new(
                    "These are manual System Tweaks, separate from Auto-Pilot. Some options need a restart or Explorer restart. Features are filtered to those supported by this Windows build.",
                )
                .color(DIM)
                .size(10.0),
            );
        });

        ui.add_space(8.0);
        let needle = self.tweak_search.trim().to_ascii_lowercase();
        let mut groups: Vec<(&'static str, Vec<&system_tweaks::TweakFeature>)> = Vec::new();
        for (name, _) in system_tweaks::CATEGORIES {
            let list: Vec<&system_tweaks::TweakFeature> = supported
                .iter()
                .copied()
                .filter(|feature| {
                    feature.category == *name
                        && (needle.is_empty()
                            || feature.label.to_ascii_lowercase().contains(&needle)
                            || feature.tooltip.to_ascii_lowercase().contains(&needle)
                            || feature.id.to_ascii_lowercase().contains(&needle))
                })
                .collect();
            if !list.is_empty() {
                groups.push((name, list));
            }
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if groups.is_empty() {
                    ui.label(
                        RichText::new("No supported tweaks match this search.")
                            .color(MUTED)
                            .size(12.0),
                    );
                    return;
                }
                ui.columns(2, |cols| {
                    for (index, (name, list)) in groups.iter().enumerate() {
                        let col = &mut cols[index % 2];
                        card(col, |ui| {
                            let applied_in_group = list
                                .iter()
                                .filter(|feature| {
                                    *self.tweak_status.get(feature.id).unwrap_or(&false)
                                })
                                .count();
                            ui.horizontal(|ui| {
                                section_title(ui, name, CYAN);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    pill(
                                        ui,
                                        &format!("{applied_in_group}/{} APPLIED", list.len()),
                                        if applied_in_group > 0 { GREEN } else { DIM },
                                    );
                                });
                            });
                            for feature in list {
                                let applied = *self.tweak_status.get(feature.id).unwrap_or(&false);
                                let mut checked = self.tweak_selection.contains(feature.id);
                                let response = ui
                                    .horizontal_wrapped(|ui| {
                                        let response = ui.checkbox(
                                            &mut checked,
                                            RichText::new(feature.label).color(TEXT).size(11.5),
                                        );
                                        if applied {
                                            pill(ui, "APPLIED", GREEN);
                                        } else {
                                            pill(ui, "NOT APPLIED", DIM);
                                        }
                                        if feature.requires_reboot {
                                            pill(ui, "REBOOT", AMBER);
                                        }
                                        response
                                    })
                                    .inner;
                                let label = feature.label;
                                let tip = feature.tooltip;
                                let admin = system_tweaks::needs_admin(feature);
                                let response = response.on_hover_ui(move |ui| {
                                    ui.set_max_width(360.0);
                                    ui.label(RichText::new(label).color(TEXT).strong().size(12.0));
                                    if !tip.is_empty() {
                                        ui.label(RichText::new(tip).color(MUTED).size(11.0));
                                    }
                                    if admin {
                                        ui.label(
                                            RichText::new(
                                                "Writes HKLM/HKU; administrator rights required.",
                                            )
                                            .color(AMBER)
                                            .size(10.0),
                                        );
                                    }
                                });
                                if response.changed() {
                                    if checked {
                                        self.tweak_selection.insert(feature.id.to_string());
                                    } else {
                                        self.tweak_selection.remove(feature.id);
                                    }
                                }
                                ui.add_space(2.0);
                            }
                        });
                        col.add_space(8.0);
                    }
                });
            });
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let icon_tex = self.icon_texture.clone();
        let mut open = true;
        egui::Window::new("HELP & ABOUT — JA PERFORMANCE SUITE")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(Vec2::new(860.0, 700.0))
            .min_width(720.0)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(ui.available_height() - 8.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if let Some(texture) = &icon_tex {
                                ui.add(
                                    egui::Image::new(egui::load::SizedTexture::new(
                                        texture.id(),
                                        Vec2::splat(86.0),
                                    ))
                                    .fit_to_exact_size(Vec2::splat(86.0)),
                                );
                            }
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("JA PERFORMANCE SUITE")
                                        .color(TEXT)
                                        .strong()
                                        .size(24.0),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "Version {}  ·  Designed and built by Fulcrum007",
                                        env!("CARGO_PKG_VERSION")
                                    ))
                                    .color(CYAN)
                                    .size(12.5),
                                );
                                ui.label(
                                    RichText::new(
                                        "A resident Windows performance governor built around reversible, observable controls.",
                                    )
                                    .color(MUTED)
                                    .size(11.5),
                                );
                                ui.horizontal(|ui| {
                                    for badge in [
                                        "AUTO-PILOT",
                                        "REVERSIBLE",
                                        "LOCAL ONLY",
                                        "WINDOWS 10/11 x64",
                                    ] {
                                        pill(ui, badge, CYAN);
                                    }
                                });
                            });
                        });
                        ui.add_space(8.0);
                        ui.separator();

                        section_title(ui, "QUICK START", CYAN);
                        for line in [
                            "1. Leave Auto-Pilot enabled. It reacts to the foreground app, AC power and fullscreen state automatically.",
                            "2. Use Elevate to Administrator when you need power-plan or other-account process coverage. The UI reports anything Windows refuses.",
                            "3. Select a process under Processes to tune priority, affinity, I/O, EcoQoS, per-app GPU preference and fullscreen optimizations.",
                            "4. Use Rules for persistent per-app scheduling overrides. Nothing is applied to a protected Windows process.",
                            "5. System Tweaks and Debloat Apps provide Win11Debloat-style privacy, AI, Explorer and taskbar controls plus app removal.",
                            "6. Performance gaming tweaks and Legacy Recovery are explicit, administrator-only opt-ins. Each has its own restore path.",
                            "7. The tray icon keeps the governor resident. Closing with the tray available minimizes; Exit restores everything.",
                        ] {
                            ui.label(RichText::new(line).color(TEXT).size(11.5));
                        }

                        ui.add_space(8.0);
                        section_title(ui, "LIVE CAPABILITIES", GREEN);
                        for line in [
                            "• Per-core CPU, memory, commit, handle and thread telemetry with a 1-second sampler.",
                            "• Foreground boost, fullscreen gaming policy, background confinement and optional display keep-awake.",
                            "• CPU affinity, I/O priority, memory priority, EcoQoS and per-thread placement.",
                            "• 0.5 ms timer management and power-plan snapshots with automatic restore.",
                            "• Core IQ preferred-core placement for hybrid Intel/CPPC-ranked CPUs.",
                            "• Acer Nitro V / ANV15 AC stability profile and read-only crash-evidence scanner.",
                            "• Per-app GPU preference, fullscreen optimizations, reduced motion, transparency and raw mouse input.",
                            "• 96 System Tweaks across Privacy & Ads, AI, System, Search, Start Menu, Taskbar, Browsers, Windows Update, File Explorer, Keyboard & Mouse, Appearance, Gaming and Multitasking.",
                            "• Debloat Apps catalogue with safe/optional recommendations and current-user or all-user Appx removal.",
                            "• Legacy Acer-tool cleanup with exact snapshots for settings this app itself changes.",
                        ] {
                            ui.label(RichText::new(line).color(TEXT).size(11.5));
                        }

                        ui.add_space(8.0);
                        section_title(ui, "SAFETY MODEL", AMBER);
                        for line in [
                            "• Auto-Pilot changes process scheduling, timer state, power-plan overlays and Game DVR values only.",
                            "• Auto-Pilot performs no BCD/boot edits, service disabling, telemetry-process killing, Defender exclusions, device interrupt hacks or temp-file cleaning.",
                            "• The manual System Tweaks page can disable telemetry, ads, AI features, notifications and related policy values; every registry value it changes is snapshotted before first write.",
                            "• Debloat Apps removes selected Appx packages only when you press Remove; app removal is not snapshot-restored and may require Microsoft Store to reinstall.",
                            "• Laptop Guard only acts on a detected Nitro V signature and only on AC; every power setting is snapshotted.",
                            "• The separate Legacy Recovery page can explicitly apply a documented benchmark subset (BCD timers, VBS/HVCI off, TDR, HAGS, DWM, audio/NIC). It is never automatic and needs a restart for part of its changes.",
                            "• Per-user app preferences write HKCU only and keep exact prior values. No real-time priority preset is offered.",
                            "• No timers, cache flags or priority settings are advertised as a fixed FPS gain.",
                        ] {
                            ui.label(RichText::new(line).color(MUTED).size(11.5));
                        }

                        ui.add_space(8.0);
                        section_title(ui, "CLEANUP CONTRACT", CYAN);
                        ui.label(
                            RichText::new(
                                "On a clean exit the governor releases the timer and display keep-awake, restores the pre-overlay power plan, foreground/rule/background scheduling state, the Nitro V AC profile, appearance/mouse settings and Game DVR values. If the process is killed, Windows releases the timer; saved power-plan, laptop, Game DVR and tweak snapshots are restored on the next launch where possible. The Activity page reports any restore that was refused instead of claiming success.",
                            )
                            .color(MUTED)
                            .size(11.5),
                        );

                        ui.add_space(8.0);
                        section_title(ui, "PAGES AT A GLANCE", CYAN);
                        for (page, purpose) in [
                            ("Auto-Pilot", "Live state, Auto-Pilot policy, elevation, tray and rules."),
                            ("Processes", "Per-process scheduling, threads, GPU and fullscreen settings."),
                            ("Rules", "Persistent name/wildcard scheduling overrides."),
                            ("Performance", "Manual focus/timer/power overrides plus opt-in scheduler, HAGS and NIC tweaks."),
                            ("System Tweaks", "Win11Debloat-style privacy, AI, system, Explorer, taskbar and update toggles."),
                            ("Debloat Apps", "Searchable Appx app removal with safe/optional guidance."),
                            ("Visual & Input", "Reduced motion, transparency and pointer acceleration."),
                            ("Startup & Tray", "Autostart, hidden launch, close-to-tray and residency behavior."),
                            ("Laptop Guard", "Nitro V detection, AC stability profile and event evidence."),
                            ("Diagnosis", "Read-only Application/System/WER/minidump evidence scan plus safety diagnostics."),
                            ("Legacy Recovery", "Old-tool cleanup and the explicit benchmark subset."),
                            ("Activity", "Filterable session log and configuration report."),
                        ] {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{page}: "))
                                        .color(TEXT)
                                        .strong()
                                        .size(11.0),
                                );
                                ui.label(RichText::new(purpose).color(MUTED).size(11.0));
                            });
                        }

                        ui.add_space(8.0);
                        section_title(ui, "DATA, PRIVACY & REQUIREMENTS", AMBER);
                        for line in [
                            "• Windows 10 or 11, x64. No kernel driver, background service, network listener or telemetry.",
                            "• Config: %LOCALAPPDATA%\\JA_Performance_Suite\\config.json",
                            "• Session log: %LOCALAPPDATA%\\JA_Performance_Suite\\session.log",
                            "• Everything runs locally. The app does not upload logs, process names or hardware evidence.",
                            "• Administrator-only pages write documented HKLM/BCD values and snapshot before changing them.",
                            "• System Tweaks and app removal use the same local-only model; no PowerShell download or remote script is executed.",
                        ] {
                            ui.label(RichText::new(line).color(MUTED).size(11.0));
                        }

                        ui.add_space(8.0);
                        section_title(ui, "LICENSE & CREDITS", CYAN);
                        ui.label(
                            RichText::new(
                                "JA Performance Suite 2.0 · Copyright (C) 2026 Fulcrum007.\nLicensed under the GNU General Public License, version 3 or later. The full license text is included as LICENSE in the source and distribution packages.",
                            )
                            .color(MUTED)
                            .size(11.0),
                        );
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Project:").color(DIM).size(10.5));
                            ui.hyperlink_to(
                                "github.com/Fulcrum007/ja-optimizer",
                                "https://github.com/Fulcrum007/ja-optimizer",
                            );
                        });
                        ui.label(
                            RichText::new(
                                "Rust 2021 · eframe/egui 0.27 · direct Win32/NT FFI · Per-monitor-DPI manifest and embedded application icon. System Tweaks catalogue derived in part from Win11Debloat (MIT, Raphire).",
                            )
                            .color(DIM)
                            .size(10.0),
                        );
                    });
            });
        if !open {
            self.show_about = false;
        }
    }

    fn draw_toast(&mut self, ctx: &egui::Context) {
        let Some(toast) = &self.toast else { return };
        if Instant::now() >= toast.until {
            self.toast = None;
            return;
        }
        egui::Area::new(egui::Id::new("governor_toast"))
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -44.0))
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0_f32, toast.color))
                    .rounding(10.0)
                    .inner_margin(egui::Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(&toast.text).color(TEXT).size(12.0));
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// Widgets
// ---------------------------------------------------------------------------

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let proportional = ["SegoeUIVariable.ttf", "segoeui.ttf"]
        .iter()
        .find_map(|name| std::fs::read(format!("C:\\Windows\\Fonts\\{name}")).ok());
    if let Some(segoe) = proportional {
        fonts
            .font_data
            .insert("segoe".into(), egui::FontData::from_owned(segoe));
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.insert(0, "segoe".into());
        }
    }
    let monospace = ["CascadiaMono.ttf", "consola.ttf"]
        .iter()
        .find_map(|name| std::fs::read(format!("C:\\Windows\\Fonts\\{name}")).ok());
    if let Some(mono_font) = monospace {
        fonts
            .font_data
            .insert("mono".into(), egui::FontData::from_owned(mono_font));
        if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
            mono.insert(0, "mono".into());
        }
    }
    ctx.set_fonts(fonts);
}

pub fn configure(ctx: &egui::Context) {
    setup_fonts(ctx);
    ctx.tessellation_options_mut(|o| o.feathering = false);
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.extreme_bg_color = CARD_ALT;
    visuals.faint_bg_color = CARD_ALT;
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = CYAN;
    visuals.selection.bg_fill = SELECTED;
    visuals.selection.stroke = Stroke::new(1.0_f32, CYAN);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(247, 248, 251);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(198, 203, 212));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    visuals.widgets.active.bg_fill = SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.rounding = egui::Rounding::same(8.0);
    }
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size.y = 24.0;
        style.spacing.indent = 18.0;
        style.visuals.window_rounding = egui::Rounding::same(14.0);
        style.visuals.menu_rounding = egui::Rounding::same(10.0);
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(22.0, FontFamily::Proportional),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(12.5, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(11.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(10.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(11.0, FontFamily::Monospace),
        );
    });
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(12.0)
        .inner_margin(egui::Margin::same(16.0))
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0.0, 1.0),
            blur: 4.0,
            spread: 0.0,
            color: Color32::from_black_alpha(10),
        })
        .show(ui, |ui| {
            // Leave a real gutter between adjacent cards. egui's column
            // allocator can overlap by one item-spacing unit when children
            // claim the full column width.
            ui.set_width((ui.available_width() - 12.0).max(0.0));
            add(ui)
        })
        .inner
}

fn section_title(ui: &mut egui::Ui, text: &str, color: Color32) {
    ui.label(RichText::new(text).color(color).strong().size(12.0));
}

fn nav_button(
    ui: &mut egui::Ui,
    glyph: &str,
    text: &str,
    tab: Tab,
    current: Tab,
) -> egui::Response {
    let selected = tab == current;
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), egui::Sense::click());
    let bg = if selected {
        SELECTED
    } else if response.hovered() {
        Color32::from_rgb(228, 230, 236)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 8.0, bg);
    let color = if selected { CYAN } else { TEXT };
    ui.painter().text(
        egui::pos2(rect.left() + 14.0, rect.center().y),
        Align2::LEFT_CENTER,
        glyph,
        FontId::new(13.0, FontFamily::Proportional),
        color,
    );
    ui.painter().text(
        egui::pos2(rect.left() + 40.0, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        FontId::new(11.5, FontFamily::Proportional),
        color,
    );
    response
}

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 20);
    egui::Frame::none()
        .fill(bg)
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(12.0).strong());
        });
}

fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(6.0, 6.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.0, color);
}

fn dashboard_metric(ui: &mut egui::Ui, index: usize, data: &EngineData) {
    let m = &data.metrics;
    match index {
        0 => stat_card(
            ui,
            "CPU LOAD",
            format!("{:.0}%", m.cpu_pct),
            format!("{} logical processors", data.hardware.logical_cores),
            m.cpu_pct,
            if m.cpu_pct > 85.0 {
                RED
            } else if m.cpu_pct > 60.0 {
                AMBER
            } else {
                CYAN
            },
        ),
        1 => stat_card(
            ui,
            "PHYSICAL MEMORY",
            format!("{:.0}%", m.mem_pct),
            format!(
                "{} used of {}",
                fmt_mb(m.mem_used_mb),
                fmt_mb(m.mem_total_mb)
            ),
            m.mem_pct,
            if m.mem_pct > 88.0 { RED } else { BLUE },
        ),
        2 => stat_card(
            ui,
            "AUTO MODE",
            data.auto_state.mode.clone(),
            if data.auto_state.fullscreen {
                "fullscreen protection".into()
            } else {
                "focus policy only".into()
            },
            0.0,
            auto_mode_color(&data.auto_state.mode),
        ),
        _ => stat_card(
            ui,
            "BACKGROUND",
            format!("{}", data.auto_state.background_apps),
            format!(
                "apps confined · timer {}",
                if data.auto_state.timer_auto {
                    "auto"
                } else {
                    "off"
                }
            ),
            0.0,
            if data.auto_state.background_apps > 0 {
                AMBER
            } else {
                MUTED
            },
        ),
    }
}

fn stat_card(
    ui: &mut egui::Ui,
    label: &str,
    value: String,
    subtitle: String,
    pct: f32,
    color: Color32,
) {
    card(ui, |ui| {
        ui.label(RichText::new(label).color(MUTED).size(12.0).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(value).color(TEXT).strong().size(30.0));
        ui.label(RichText::new(subtitle).color(DIM).size(12.5));
        ui.add_space(8.0);
        meter(ui, pct, color);
    });
}

fn meter(ui: &mut egui::Ui, pct: f32, color: Color32) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 5.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, 2.5, Color32::from_rgb(233, 235, 240));
    let width = rect.width() * (pct.clamp(0.0, 100.0) / 100.0);
    if width > 0.5 {
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.min, Vec2::new(width, rect.height())),
            2.5,
            color,
        );
    }
}

fn core_grid(ui: &mut egui::Ui, cores: &[f32]) {
    if cores.is_empty() {
        ui.label(
            RichText::new("Per-core data unavailable.")
                .color(DIM)
                .size(11.0),
        );
        return;
    }
    let per_row = if cores.len() <= 12 {
        6
    } else if cores.len() <= 24 {
        8
    } else {
        12
    };
    let gap = 6.0;
    let cell_w = ((ui.available_width() - gap * (per_row as f32 - 1.0)) / per_row as f32).max(34.0);
    for (base, chunk) in cores.chunks(per_row).enumerate() {
        ui.horizontal(|ui| {
            for (i, usage) in chunk.iter().enumerate() {
                let index = base * per_row + i;
                ui.allocate_ui_with_layout(
                    Vec2::new(cell_w, 34.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(cell_w);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("C{index}"))
                                    .color(DIM)
                                    .size(11.0)
                                    .monospace(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{usage:.0}"))
                                        .color(cpu_color(*usage))
                                        .size(11.0)
                                        .monospace(),
                                );
                            });
                        });
                        meter(ui, *usage, cpu_color(*usage));
                    },
                );
            }
        });
        ui.add_space(2.0);
    }
}

fn table_header(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(DIM).size(12.0).strong());
}

fn kv(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.label(RichText::new(label).color(MUTED).size(12.0));
    ui.label(RichText::new(value).color(color).size(12.5));
    ui.end_row();
}

fn kv_line(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(MUTED).size(12.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).color(color).size(12.5));
        });
    });
}

fn priority_combo(ui: &mut egui::Ui, id: &str, value: &mut u32) -> bool {
    let before = *value;
    egui::ComboBox::from_id_source(id)
        .selected_text(priority_class_name(*value))
        .width(128.0)
        .show_ui(ui, |ui| {
            for (v, label) in priority_choices() {
                ui.selectable_value(value, v, label);
            }
            if before == win::REALTIME_PRIORITY_CLASS {
                ui.label(
                    RichText::new("Current: Real-time (not offered)")
                        .color(RED)
                        .size(11.0),
                );
            }
        });
    *value != before
}

fn option_priority_combo(ui: &mut egui::Ui, id: &str, value: &mut Option<u32>) -> bool {
    let before = *value;
    let selected = value.map(priority_class_name).unwrap_or("Leave unchanged");
    egui::ComboBox::from_id_source(id)
        .selected_text(selected)
        .width(135.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, None, "Leave unchanged");
            for (v, label) in priority_choices() {
                ui.selectable_value(value, Some(v), label);
            }
        });
    *value != before
}

fn io_combo(ui: &mut egui::Ui, id: &str, value: &mut u32) -> bool {
    let before = *value;
    egui::ComboBox::from_id_source(id)
        .selected_text(io_priority_name(*value))
        .width(105.0)
        .show_ui(ui, |ui| {
            for v in 0..=3 {
                ui.selectable_value(value, v, io_priority_name(v));
            }
        });
    *value != before
}

fn memory_combo(ui: &mut egui::Ui, id: &str, value: &mut u32) -> bool {
    let before = *value;
    egui::ComboBox::from_id_source(id)
        .selected_text(memory_priority_name(*value))
        .width(110.0)
        .show_ui(ui, |ui| {
            for v in 1..=5 {
                ui.selectable_value(value, v, memory_priority_name(v));
            }
        });
    *value != before
}

fn core_chips(ui: &mut egui::Ui, mask: &mut u64, logical: u32) {
    ui.horizontal_wrapped(|ui| {
        for i in 0..logical.min(64) {
            let bit = 1u64 << i;
            let on = *mask & bit != 0;
            let button = egui::Button::new(
                RichText::new(format!("{i:02}"))
                    .color(if on { BG } else { MUTED })
                    .size(10.0)
                    .strong(),
            )
            .fill(if on { CYAN } else { CARD_ALT })
            .stroke(if on {
                Stroke::NONE
            } else {
                Stroke::new(1.0_f32, BORDER)
            })
            .rounding(3.0)
            .min_size(Vec2::new(29.0, 20.0));
            if ui.add(button).clicked() {
                if on {
                    *mask &= !bit;
                } else {
                    *mask |= bit;
                }
            }
        }
    });
}

fn crash_advice(report: &CrashReport) -> String {
    if report.error.is_some() {
        return "Event access failed. Run elevated or open Event Viewer → Windows Logs → System and filter for Kernel-Power 41, WHEA 17/18/19, Display 4101 and BugCheck 1001.".into();
    }
    if report.events.is_empty() {
        return "No crash signature found yet. If it freezes without a bugcheck, capture a kernel dump and check temperatures, SSD firmware and RAM with the vendor tools.".into();
    }
    let mut advice = Vec::new();
    for (name, _) in &report.counts {
        if name.contains("Kernel-Power") {
            advice.push("Unexpected shutdowns point at power delivery: check the adapter/battery, update BIOS, and keep the AC ASPM profile on.");
        } else if name.contains("WHEA") {
            advice.push("WHEA is a hardware-level error: update BIOS, test RAM/SSD and check thermals before trusting any software tweak.");
        } else if name.contains("GPU") || name.contains("NVIDIA") {
            advice.push("GPU resets/driver errors: clean-install the NVIDIA driver, test stock clocks, and do not hide the problem with a longer TDR delay.");
        } else if name.contains("Bugcheck") {
            advice.push("A bugcheck was recorded: open the minidump in WinDbg and update the driver named in the stack.");
        } else if name.contains("Storage") {
            advice.push("Storage errors: check NVMe firmware/health and reseat the drive; back up important data.");
        }
    }
    if advice.is_empty() {
        advice.push("Review the event details and correlate them with the time of the freeze.");
    }
    advice.truncate(3);
    advice.join(" ")
}

fn auto_mode_color(mode: &str) -> Color32 {
    match mode {
        "GAMING" => GREEN,
        "FOCUS" => CYAN,
        "IDLE" => MUTED,
        "PAUSED" => AMBER,
        "OFF" => DIM,
        _ => MUTED,
    }
}

fn auto_focus_label(data: &EngineData) -> String {
    if data.auto_state.focus_pid == 0 {
        return "none".into();
    }
    if data.auto_state.focus_name.is_empty() {
        format!("PID {}", data.auto_state.focus_pid)
    } else {
        format!(
            "{} (PID {})",
            shorten(&data.auto_state.focus_name, 26),
            data.auto_state.focus_pid
        )
    }
}

fn toggle_row(
    ui: &mut egui::Ui,
    value: &mut bool,
    title: &str,
    enabled: bool,
    on_label: &str,
    off_label: &str,
) -> bool {
    let mut local = *value;
    let changed = ui
        .horizontal(|ui| {
            let response = ui.add_enabled(
                enabled,
                egui::Checkbox::new(&mut local, RichText::new(title).color(TEXT).size(12.0)),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if enabled {
                    if local {
                        pill(ui, on_label, GREEN);
                    } else {
                        pill(ui, off_label, MUTED);
                    }
                } else {
                    pill(ui, "DISABLED", DIM);
                }
            });
            response
        })
        .inner
        .changed();
    if changed {
        *value = local;
    }
    changed
}

fn auto_toggle(
    ui: &mut egui::Ui,
    value: &mut bool,
    title: &str,
    description: &str,
    enabled: bool,
) -> bool {
    let changed = toggle_row(ui, value, title, enabled, "ON", "OFF");
    ui.label(RichText::new(description).color(MUTED).size(10.0));
    changed
}

fn foreground_label(data: &EngineData) -> String {
    if data.foreground_pid == 0 {
        return "none".into();
    }
    data.processes
        .iter()
        .find(|p| p.pid == data.foreground_pid)
        .map(|p| format!("{} (PID {})", shorten(&p.name, 24), p.pid))
        .unwrap_or_else(|| format!("PID {} (not sampled)", data.foreground_pid))
}

fn admin_state(data: &EngineData) -> (&'static str, Color32) {
    if !data.elevated {
        return ("LIMITED", AMBER);
    }
    let core_ok = data
        .privileges
        .iter()
        .filter(|(name, _)| name == "SeDebugPrivilege" || name == "SeIncreaseBasePriorityPrivilege")
        .all(|(_, ok)| *ok);
    if core_ok {
        ("ELEVATED", GREEN)
    } else {
        ("RESTRICTED", AMBER)
    }
}

fn cpu_color(pct: f32) -> Color32 {
    if pct >= 85.0 {
        RED
    } else if pct >= 60.0 {
        AMBER
    } else if pct >= 30.0 {
        CYAN
    } else {
        GREEN
    }
}

fn level_color(level: LogLevel) -> Color32 {
    match level {
        LogLevel::Info => CYAN,
        LogLevel::Good => GREEN,
        LogLevel::Warn => AMBER,
        LogLevel::Error => RED,
    }
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut s: String = text.chars().take(max.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

fn fmt_uptime(d: Duration) -> String {
    let secs = d.as_secs();
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

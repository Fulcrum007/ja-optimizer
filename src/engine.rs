// ===========================================================================
// File: src/engine.rs
// ===========================================================================
//! The resident governor: telemetry, automation, overlay cleanup and commands.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Local;

use crate::appcompat;
use crate::appearance;
use crate::config;
use crate::debloat_apps;
use crate::forensics;
use crate::input;
use crate::laptop;
use crate::legacy;
use crate::model::*;
use crate::system::{self, Monitor};
use crate::system_tweaks;
use crate::tweaks;
use crate::win;

pub static PAUSED: AtomicBool = AtomicBool::new(false);

pub enum Command {
    SetPaused(bool),
    Refresh,
    ApplyProcess {
        pid: u32,
        patch: TuningPatch,
        label: String,
    },
    ApplyThread {
        tid: u32,
        group: u16,
        affinity: Option<u64>,
        ideal_cpu: Option<u8>,
        priority: Option<i32>,
        label: String,
    },
    TrimWorkingSet {
        pid: u32,
        name: String,
    },
    SetGpuPreference {
        exe_path: String,
        preference: appcompat::GpuPreference,
    },
    SetFullscreenOptimizations {
        exe_path: String,
        disabled: bool,
    },
    ResetAppCompat {
        exe_path: String,
    },
    ApplySystemTweaks {
        ids: Vec<String>,
    },
    RevertSystemTweaks {
        ids: Vec<String>,
    },
    RevertAllSystemTweaks,
    RemoveDebloatApps {
        ids: Vec<String>,
        all_users: bool,
    },
    Shutdown,
    ScanEvents,
    ScanDiagnosis,
    RecoverLegacy,
    ApplyLegacyProfile,
}

pub struct EngineHandle {
    pub data: Arc<Mutex<EngineData>>,
    pub cfg: Arc<Mutex<Config>>,
    tx: Sender<Command>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl EngineHandle {
    pub fn start(cfg: Config) -> Result<Arc<Self>, String> {
        let data = Arc::new(Mutex::new(EngineData::new(system::hardware_info())));
        let cfg = Arc::new(Mutex::new(cfg));
        let (tx, rx) = channel::<Command>();

        let runtime = Runtime {
            data: data.clone(),
            cfg: cfg.clone(),
            rx,
            monitor: Monitor::new(),
            foreground: None,
            fg_attempt: None,
            last_focus_failure: None,
            rule_state: HashMap::new(),
            timer_active: false,
            timer_attempt: None,
            power_initialized: false,
            last_power_mode: PowerMode::LeaveAlone,
            last_power_attempt: None,
            next_sample: Instant::now(),
            next_rules: Instant::now() + Duration::from_secs(2),
            next_settings: Instant::now(),
            next_foreground: Instant::now(),
            next_background: Instant::now(),
            next_laptop: Instant::now(),
            laptop_power_active: false,
            laptop_backup: None,
            last_laptop_reapply: None,
            laptop_error_at: None,
            next_appearance: Instant::now(),
            appearance_active: false,
            appearance_backup: None,
            last_appearance_reapply: None,
            appearance_error_at: None,
            next_mouse: Instant::now(),
            mouse_active: false,
            mouse_backup: None,
            last_mouse_reapply: None,
            mouse_error_at: None,
            next_tweaks: Instant::now(),
            applied_tweaks: (false, false, false),
            tweaks_backup: None,
            tweaks_error_at: None,
            paused: false,
            auto_timer_wanted: false,
            auto_power_wanted: false,
            auto_reason: String::new(),
            latency_until: None,
            background: HashMap::new(),
            game_dvr_applied: false,
            game_dvr_failed: false,
            game_dvr_attempt: None,
            last_auto_mode: String::new(),
            awake_active: false,
        };

        let handle = thread::Builder::new()
            .name("JA-Governor".into())
            .spawn(move || runtime.run())
            .map_err(|e| format!("failed to spawn governor thread: {e}"))?;

        Ok(Arc::new(Self {
            data,
            cfg,
            tx,
            thread: Mutex::new(Some(handle)),
        }))
    }

    #[inline]
    pub fn send(&self, cmd: Command) {
        let _ = self.tx.send(cmd);
    }

    pub fn shutdown(&self) {
        // Queue a shutdown marker behind any pending commands so settings
        // actions already clicked by the user are processed before cleanup.
        let _ = self.tx.send(Command::Shutdown);
        if let Ok(mut slot) = self.thread.lock() {
            if let Some(thread) = slot.take() {
                let _ = thread.join();
            }
        }
    }

    #[inline]
    pub fn snapshot(&self) -> std::sync::MutexGuard<'_, EngineData> {
        self.data.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    pub fn config(&self) -> Config {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn mutate_config<F: FnOnce(&mut Config)>(&self, f: F) -> bool {
        let saved = {
            let mut guard = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard);
            config::save_config(&guard)
        };
        let ok = saved.is_ok();
        if let Err(e) = saved {
            self.log(
                LogLevel::Error,
                "CFG",
                format!("Could not save config: {e}"),
            );
        }
        ok
    }

    #[inline]
    pub fn log(&self, level: LogLevel, target: &str, message: impl Into<String>) {
        log_to(&self.data, level, target, message.into());
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ForegroundRecord {
    pid: u32,
    name: String,
    captured: CapturedTuning,
    applied_priority: u32,
    applied_affinity: Option<u64>,
    threads_spread: bool,
    spread_at: Instant,
    restore_attempt_at: Option<Instant>,
    restore_warned: bool,
    restore_attempts: u32,
}

struct RuleRecord {
    rule_id: u64,
    rule_summary: String,
    process_name: String,
    captured: CapturedTuning,
    last_applied: Instant,
    last_failed: bool,
    restore_attempt_at: Option<Instant>,
    restore_warned: bool,
    restore_attempts: u32,
}

struct BackgroundRecord {
    name: String,
    captured: CapturedTuning,
    last_applied: Instant,
    last_error: bool,
    threads_spread: bool,
    restore_attempt_at: Option<Instant>,
    restore_warned: bool,
    restore_attempts: u32,
}

struct Runtime {
    data: Arc<Mutex<EngineData>>,
    cfg: Arc<Mutex<Config>>,
    rx: Receiver<Command>,
    monitor: Monitor,
    foreground: Option<ForegroundRecord>,
    fg_attempt: Option<(u32, Instant)>,
    last_focus_failure: Option<(u32, Instant)>,
    rule_state: HashMap<u32, RuleRecord>,
    timer_active: bool,
    timer_attempt: Option<Instant>,
    power_initialized: bool,
    last_power_mode: PowerMode,
    last_power_attempt: Option<Instant>,
    next_sample: Instant,
    next_rules: Instant,
    next_settings: Instant,
    next_foreground: Instant,
    next_background: Instant,
    next_laptop: Instant,
    laptop_power_active: bool,
    laptop_backup: Option<LaptopPowerBackup>,
    last_laptop_reapply: Option<Instant>,
    laptop_error_at: Option<Instant>,
    next_appearance: Instant,
    appearance_active: bool,
    appearance_backup: Option<AppearanceBackup>,
    last_appearance_reapply: Option<Instant>,
    appearance_error_at: Option<Instant>,
    next_mouse: Instant,
    mouse_active: bool,
    mouse_backup: Option<AppearanceBackup>,
    last_mouse_reapply: Option<Instant>,
    mouse_error_at: Option<Instant>,
    next_tweaks: Instant,
    applied_tweaks: (bool, bool, bool),
    tweaks_backup: Option<TweaksBackup>,
    tweaks_error_at: Option<Instant>,
    paused: bool,
    auto_timer_wanted: bool,
    auto_power_wanted: bool,
    auto_reason: String,
    latency_until: Option<Instant>,
    background: HashMap<u32, BackgroundRecord>,
    game_dvr_applied: bool,
    game_dvr_failed: bool,
    game_dvr_attempt: Option<Instant>,
    last_auto_mode: String,
    awake_active: bool,
}

impl Runtime {
    fn run(mut self) {
        self.bootstrap();

        loop {
            match self.rx.recv_timeout(Duration::from_millis(150)) {
                Ok(Command::SetPaused(paused)) => self.set_paused(paused),
                Ok(Command::Refresh) => {
                    self.next_sample = Instant::now();
                    self.next_laptop = Instant::now();
                    self.next_appearance = Instant::now();
                    self.next_mouse = Instant::now();
                    self.next_tweaks = Instant::now();
                }
                Ok(Command::ApplyProcess { pid, patch, label }) => {
                    let result = system::apply_process(pid, &patch);
                    self.report_action(&label, &result);
                }
                Ok(Command::ApplyThread {
                    tid,
                    group,
                    affinity,
                    ideal_cpu,
                    priority,
                    label,
                }) => {
                    let result = system::apply_thread(tid, group, affinity, ideal_cpu, priority);
                    self.report_action(&label, &result);
                }
                Ok(Command::ApplyLegacyProfile) => {
                    let had_backup = self.config().legacy_profile_backup.is_some();
                    let report = legacy::apply_profile();
                    if !had_backup && !report.profile_backup.is_empty() {
                        let backup = report.profile_backup.clone();
                        self.mutate_config(|c| c.legacy_profile_backup = Some(backup));
                    }
                    let summary = report.summary();
                    self.log(
                        LogLevel::Warn,
                        "LEGACY",
                        format!("Legacy benchmark profile applied: {summary}"),
                    );
                    for change in report.changes.iter().take(30) {
                        self.log(LogLevel::Info, "LEGACY", format!("applied {change}"));
                    }
                    for warning in &report.warnings {
                        self.log(LogLevel::Warn, "LEGACY", warning.clone());
                    }
                    let details = format!(
                        "{summary}\n\nAPPLIED\n{}\n\nERRORS\n{}\n\nWARNINGS\n{}",
                        if report.changes.is_empty() {
                            "none".to_string()
                        } else {
                            report.changes.join("\n")
                        },
                        if report.errors.is_empty() {
                            "none".to_string()
                        } else {
                            report.errors.join("\n")
                        },
                        report.warnings.join("\n")
                    );
                    let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                    data.legacy_report = Some(details);
                }
                Ok(Command::RecoverLegacy) => {
                    let backup = self.config().legacy_profile_backup.clone();
                    let report = legacy::recover(backup.as_deref());
                    if backup.is_some() && report.errors.is_empty() {
                        self.mutate_config(|c| c.legacy_profile_backup = None);
                    }
                    let summary = report.summary();
                    self.log(
                        if report.errors.is_empty() {
                            LogLevel::Good
                        } else {
                            LogLevel::Warn
                        },
                        "LEGACY",
                        format!("Recovery pass complete: {summary}"),
                    );
                    for change in report.changes.iter().take(30) {
                        self.log(LogLevel::Info, "LEGACY", format!("restored {change}"));
                    }
                    for error in report.errors.iter().take(10) {
                        self.log(LogLevel::Warn, "LEGACY", format!("not restored: {error}"));
                    }
                    for warning in &report.warnings {
                        self.log(LogLevel::Warn, "LEGACY", warning.clone());
                    }
                    let details = format!(
                        "{summary}\n\nCHANGES\n{}\n\nERRORS\n{}\n\nWARNINGS\n{}",
                        if report.changes.is_empty() {
                            "none".to_string()
                        } else {
                            report.changes.join("\n")
                        },
                        if report.errors.is_empty() {
                            "none".to_string()
                        } else {
                            report.errors.join("\n")
                        },
                        report.warnings.join("\n")
                    );
                    let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                    data.legacy_report = Some(details);
                }
                Ok(Command::ScanDiagnosis) => {
                    let hardware = {
                        let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                        data.hardware.clone()
                    };
                    {
                        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                        data.diagnosis_running = true;
                    }
                    self.log(
                        LogLevel::Info,
                        "DIAG",
                        "Scanning Application/System logs, WER archives and minidumps…",
                    );
                    let report = forensics::scan(&hardware);
                    let advice = &report.advice;
                    self.log(
                        LogLevel::Good,
                        "DIAG",
                        format!(
                            "Evidence: {} event(s), {} dump(s), {} WER record(s). {}",
                            report.events.len(),
                            report.dumps.len(),
                            report.wer.len(),
                            advice.headline
                        ),
                    );
                    for finding in report.findings.iter().take(6) {
                        self.log(
                            if finding.severity >= 3 {
                                LogLevel::Warn
                            } else {
                                LogLevel::Info
                            },
                            "DIAG",
                            format!(
                                "{} · {} · {}",
                                finding.category.label(),
                                finding.title,
                                finding.confidence
                            ),
                        );
                    }
                    for error in report.errors.iter().take(4) {
                        self.log(LogLevel::Warn, "DIAG", error.clone());
                    }
                    let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                    data.diagnosis = Some(report);
                    data.diagnosis_running = false;
                }
                Ok(Command::ScanEvents) => {
                    let report = laptop::scan_crashes();
                    let summary = if let Some(error) = &report.error {
                        format!("Crash scan failed: {error}")
                    } else if report.events.is_empty() {
                        "Crash scan: no matching Kernel-Power/WHEA/TDR/bugcheck/storage events found."
                            .to_string()
                    } else {
                        format!(
                            "Crash scan: {} matching event(s) in System log.",
                            report.events.len()
                        )
                    };
                    let level = if report.error.is_some() {
                        LogLevel::Warn
                    } else {
                        LogLevel::Info
                    };
                    {
                        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                        data.crash_report = report;
                    }
                    self.log(level, "STABILITY", summary);
                }
                Ok(Command::TrimWorkingSet { pid, name }) => match system::trim_working_set(pid) {
                    Ok(freed) => {
                        self.log(
                            LogLevel::Good,
                            "MEMORY",
                            format!("Trimmed {name} (PID {pid}); {freed} MB left the working set."),
                        );
                        self.next_sample = Instant::now();
                    }
                    Err(e) => {
                        self.set_error(format!("Working-set trim failed for {name}: {e}"));
                    }
                },
                Ok(Command::SetGpuPreference {
                    exe_path,
                    preference,
                }) => {
                    let mut backup = self.config().app_compat_backup;
                    match appcompat::set_gpu_preference(&exe_path, preference, &mut backup) {
                        Ok(()) => {
                            self.mutate_config(|c| c.app_compat_backup = backup);
                            self.log(
                                LogLevel::Good,
                                "APP",
                                format!(
                                    "GPU preference for {exe_path} set to {}. Restart the app to apply.",
                                    preference.label()
                                ),
                            );
                        }
                        Err(e) => {
                            self.set_error(format!("GPU preference for {exe_path} failed: {e}"))
                        }
                    }
                }
                Ok(Command::SetFullscreenOptimizations { exe_path, disabled }) => {
                    let mut backup = self.config().app_compat_backup;
                    match appcompat::set_fullscreen_optimizations(&exe_path, disabled, &mut backup)
                    {
                        Ok(()) => {
                            self.mutate_config(|c| c.app_compat_backup = backup);
                            self.log(
                                LogLevel::Good,
                                "APP",
                                format!(
                                    "Fullscreen optimizations for {exe_path} {}. Restart the app to apply.",
                                    if disabled { "disabled" } else { "enabled" }
                                ),
                            );
                        }
                        Err(e) => self.set_error(format!(
                            "Fullscreen optimization setting for {exe_path} failed: {e}"
                        )),
                    }
                }
                Ok(Command::ResetAppCompat { exe_path }) => {
                    let mut backup = self.config().app_compat_backup;
                    match appcompat::restore_for_exe(&exe_path, &mut backup) {
                        Ok(()) => {
                            self.mutate_config(|c| c.app_compat_backup = backup);
                            self.log(
                                LogLevel::Good,
                                "APP",
                                format!("Restored the saved Windows app settings for {exe_path}."),
                            );
                        }
                        Err(e) => self.set_error(format!(
                            "Restoring Windows app settings for {exe_path} failed: {e}"
                        )),
                    }
                }
                Ok(Command::ApplySystemTweaks { ids }) => self.apply_system_tweaks(ids),
                Ok(Command::RevertSystemTweaks { ids }) => self.revert_system_tweaks(ids),
                Ok(Command::RevertAllSystemTweaks) => self.revert_all_system_tweaks(),
                Ok(Command::RemoveDebloatApps { ids, all_users }) => {
                    let (removed, missing, errors) = debloat_apps::remove_apps(&ids, all_users);
                    self.log(
                        LogLevel::Good,
                        "APP",
                        format!(
                            "Debloat apps: {} removed, {} not installed, {}{}.",
                            removed,
                            missing,
                            if all_users {
                                "all-user scope"
                            } else {
                                "current-user scope"
                            },
                            if errors.is_empty() {
                                String::new()
                            } else {
                                format!(", {} failure(s)", errors.len())
                            }
                        ),
                    );
                    for error in &errors {
                        self.log(LogLevel::Warn, "APP", format!("App removal: {error}"));
                    }
                    if !errors.is_empty() {
                        self.set_error(format!(
                            "App removal completed with errors: {}",
                            errors.join("; ")
                        ));
                    }
                }
                Ok(Command::Shutdown) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }

            let now = Instant::now();
            if now >= self.next_sample {
                self.sample();
                self.next_sample = now + Duration::from_secs(1);
            }

            if !self.paused && now >= self.next_foreground {
                self.auto_pilot_tick();
                self.next_foreground = now + Duration::from_millis(250);
            }

            if now >= self.next_laptop {
                self.sync_laptop_power();
                self.next_laptop = now + Duration::from_secs(5);
            }

            if now >= self.next_appearance {
                self.sync_appearance();
                self.next_appearance = now + Duration::from_secs(5);
            }

            if now >= self.next_mouse {
                self.sync_mouse();
                self.next_mouse = now + Duration::from_secs(5);
            }

            if now >= self.next_tweaks {
                self.sync_tweaks();
                self.next_tweaks = now + Duration::from_secs(5);
            }

            if now >= self.next_settings {
                self.sync_settings();
                self.next_settings = now + Duration::from_millis(600);
            }

            if !self.paused && now >= self.next_rules {
                self.rules_tick();
                self.next_rules = now + Duration::from_secs(3);
            }
        }

        self.cleanup();
    }

    fn bootstrap(&mut self) {
        let hw = self
            .data
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hardware
            .clone();
        self.log(
            LogLevel::Info,
            "BOOT",
            format!(
                "JA Performance Suite 2.0 governor online. {} · {} physical / {} logical cores · L3 {} KB.",
                hw.cpu_name, hw.physical_cores, hw.logical_cores, hw.l3_kb
            ),
        );

        if hw.cppc_ranked {
            self.log(
                LogLevel::Good,
                "CORE",
                format!(
                    "CPPC2 SchedulingClass ranking exposed: preferred {}, weaker {}.",
                    win::affinity_mask_string(hw.strong_mask),
                    win::affinity_mask_string(hw.weak_mask)
                ),
            );
        }
        let elevated = win::is_elevated();
        {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.elevated = elevated;
            data.privileges = if elevated {
                win::privilege_report()
            } else {
                vec![
                    ("SeDebugPrivilege".into(), false),
                    ("SeIncreaseBasePriorityPrivilege".into(), false),
                    ("SeProfileSingleProcessPrivilege".into(), false),
                ]
            };
        }

        if elevated {
            let missing: Vec<String> = {
                let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                data.privileges
                    .iter()
                    .filter(|(_, ok)| !ok)
                    .map(|(n, _)| n.clone())
                    .collect()
            };
            if missing.is_empty() {
                self.log(
                    LogLevel::Good,
                    "PRIV",
                    "Elevated. Process-control privileges are armed.",
                );
            } else {
                self.log(
                    LogLevel::Warn,
                    "PRIV",
                    format!("Elevated, but unavailable: {}.", missing.join(", ")),
                );
            }
        } else {
            self.log(
                LogLevel::Warn,
                "PRIV",
                "Not elevated. Monitoring works; changing processes owned by other users or by Windows will fail.",
            );
        }

        let cfg = self.config();
        self.log(
            LogLevel::Info,
            "CFG",
            format!(
                "Auto-Pilot {} (focus={}, timer={}, power={}, background={}, SMT isolation={}, Game DVR={}); {} rule(s); manual timer={}; manual power={}.",
                if cfg.auto_pilot { "ON" } else { "OFF" },
                cfg.auto_focus,
                cfg.auto_timer,
                cfg.auto_power,
                cfg.auto_background,
                cfg.auto_cores,
                cfg.auto_game_dvr,
                cfg.rules.iter().filter(|r| r.enabled).count(),
                cfg.timer_resolution,
                cfg.power_mode.label(),
            ),
        );

        let info = laptop::detect();
        let gpu_text = info
            .gpus
            .iter()
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>()
            .join(" + ");
        self.log(
            if info.is_nitro_v {
                LogLevel::Good
            } else {
                LogLevel::Info
            },
            "LAPTOP",
            format!(
                "{} {} · {} · {} MB RAM · {}{}",
                info.manufacturer.trim(),
                info.model.trim(),
                info.cpu,
                info.ram_mb,
                if gpu_text.is_empty() {
                    "GPU not enumerated".to_string()
                } else {
                    gpu_text
                },
                if info.is_nitro_v {
                    " · Acer Nitro V stability profile available"
                } else {
                    ""
                }
            ),
        );
        {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.laptop = info;
        }

        let report = laptop::scan_crashes();
        if let Some(error) = &report.error {
            self.log(
                LogLevel::Warn,
                "STABILITY",
                format!("Crash-event scan unavailable: {error}"),
            );
        } else if !report.events.is_empty() {
            self.log(
                LogLevel::Warn,
                "STABILITY",
                format!(
                    "{} crash-related event(s) found in the System log. Open Laptop Guard for details.",
                    report.events.len()
                ),
            );
        }
        {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.crash_report = report;
        }

        self.sync_laptop_power();
        self.sample();
        self.sync_settings();
        self.log(
            LogLevel::Good,
            "AUTO",
            "Auto-Pilot starts automatically. It will apply only reversible tuning and log every decision.",
        );
    }

    #[inline]
    fn config(&self) -> Config {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn sample(&mut self) {
        let started = Instant::now();
        let fg = win::foreground_window_info();
        let (metrics, processes) = self.monitor.sample(fg.pid);
        let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.metrics = metrics;
        data.processes = processes;
        data.foreground_pid = fg.pid;
        data.foreground_fullscreen = fg.fullscreen;
        data.foreground_title = fg.title;
        data.last_sample = Some(Instant::now());
        data.samples = data.samples.saturating_add(1);
        data.sampling_ms = elapsed_ms;
    }

    fn sync_laptop_power(&mut self) {
        let cfg = self.config();
        let info = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.laptop.clone()
        };
        let wanted = cfg.laptop_guard && cfg.laptop_power_profile && info.is_nitro_v;

        if wanted && !self.laptop_power_active {
            if let Some(backup) = cfg.laptop_power_backup.clone() {
                match laptop::reapply_stability_profile(&backup) {
                    Ok(_) => {
                        self.laptop_backup = Some(backup.clone());
                        self.laptop_power_active = true;
                        self.last_laptop_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Info,
                            "LAPTOP",
                            "Nitro V power profile re-applied from the saved restore point."
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        let due = self
                            .laptop_error_at
                            .map(|t| t.elapsed() >= Duration::from_secs(30))
                            .unwrap_or(true);
                        if due {
                            self.laptop_error_at = Some(Instant::now());
                            self.log(
                                LogLevel::Warn,
                                "LAPTOP",
                                format!("Nitro V power profile re-apply failed: {e}"),
                            );
                        }
                    }
                }
            } else {
                if cfg.power_restore_guid.is_some() {
                    self.sync_power(PowerMode::LeaveAlone, "laptop guard", &cfg);
                }
                match laptop::apply_stability_profile() {
                    Ok((backup, changes)) => {
                        self.laptop_backup = Some(backup.clone());
                        self.mutate_config(|c| c.laptop_power_backup = Some(backup));
                        self.laptop_power_active = true;
                        self.last_laptop_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Good,
                            "LAPTOP",
                            format!(
                                "Acer Nitro V stability profile armed on Balanced AC: {}.",
                                changes.join(", ")
                            ),
                        );
                    }
                    Err(e) => {
                        let due = self
                            .laptop_error_at
                            .map(|t| t.elapsed() >= Duration::from_secs(30))
                            .unwrap_or(true);
                        if due {
                            self.laptop_error_at = Some(Instant::now());
                            self.log(
                                LogLevel::Warn,
                                "LAPTOP",
                                format!(
                                    "Nitro V stability profile not applied: {e}. Run elevated or disable the profile."
                                ),
                            );
                        }
                    }
                }
            }
        } else if wanted && self.laptop_power_active {
            let due = self
                .last_laptop_reapply
                .map(|t| t.elapsed() >= Duration::from_secs(60))
                .unwrap_or(true);
            if due {
                if let Some(backup) = cfg
                    .laptop_power_backup
                    .clone()
                    .or_else(|| self.laptop_backup.clone())
                {
                    if let Err(e) = laptop::reapply_stability_profile(&backup) {
                        self.log(
                            LogLevel::Warn,
                            "LAPTOP",
                            format!("Nitro V profile re-assert failed: {e}"),
                        );
                    }
                    self.last_laptop_reapply = Some(Instant::now());
                } else {
                    self.laptop_power_active = false;
                    self.log(
                        LogLevel::Error,
                        "LAPTOP",
                        "Nitro V profile was active without a restore snapshot; released ownership.",
                    );
                }
            }
        } else if !wanted && (self.laptop_power_active || cfg.laptop_power_backup.is_some()) {
            if let Some(backup) = cfg
                .laptop_power_backup
                .clone()
                .or_else(|| self.laptop_backup.clone())
            {
                match laptop::restore_stability_profile(&backup) {
                    Ok(()) => {
                        self.laptop_power_active = false;
                        self.laptop_backup = None;
                        self.last_laptop_reapply = None;
                        self.mutate_config(|c| c.laptop_power_backup = None);
                        self.log(
                            LogLevel::Info,
                            "LAPTOP",
                            "Nitro V profile released; processor/PCIe AC values and the previous power plan were restored.",
                        );
                    }
                    Err(e) => {
                        let due = self
                            .laptop_error_at
                            .map(|t| t.elapsed() >= Duration::from_secs(30))
                            .unwrap_or(true);
                        if due {
                            self.laptop_error_at = Some(Instant::now());
                            self.log(
                                LogLevel::Warn,
                                "LAPTOP",
                                format!("Nitro V profile restore failed: {e}"),
                            );
                        }
                    }
                }
            } else {
                self.laptop_power_active = false;
            }
        }

        let status = if !info.is_nitro_v {
            "Not an Acer Nitro V; no laptop profile applied.".to_string()
        } else if !cfg.laptop_guard {
            "Laptop Guard is off.".to_string()
        } else if !cfg.laptop_power_profile {
            "Guard on; power profile is off.".to_string()
        } else if self.laptop_power_active {
            "Balanced AC · EPP 50 · boost mode 4 · parking 10–100 · PCIe ASPM 0".to_string()
        } else {
            "Profile wanted but not applied; check elevation and the log.".to_string()
        };
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.laptop_power_active = self.laptop_power_active;
        data.laptop_power_status = status;
    }

    fn sync_tweaks(&mut self) {
        let cfg = self.config();
        let desired = (cfg.gaming_scheduler, cfg.gaming_hags, cfg.gaming_nic);
        let existing = cfg
            .tweaks_backup
            .clone()
            .or_else(|| self.tweaks_backup.clone());

        if existing.is_some() && desired != self.applied_tweaks {
            match tweaks::restore(&existing.clone().unwrap()) {
                Ok(()) => {
                    self.tweaks_backup = None;
                    self.applied_tweaks = (false, false, false);
                    self.mutate_config(|c| c.tweaks_backup = None);
                }
                Err(e) => {
                    self.log_tweaks_error(&format!("restore before re-apply failed: {e}"));
                    return;
                }
            }
        }

        if desired != self.applied_tweaks {
            if desired.0 || desired.1 || desired.2 {
                match tweaks::apply_selected(&cfg) {
                    Ok(backup) => {
                        self.tweaks_backup = Some(backup.clone());
                        self.mutate_config(|c| c.tweaks_backup = Some(backup));
                        self.applied_tweaks = desired;
                        let mut parts = Vec::new();
                        if desired.0 {
                            parts.push("scheduler (0x26 + MMCSS Games)");
                        }
                        if desired.1 {
                            parts.push("HAGS (reboot)");
                        }
                        if desired.2 {
                            parts.push("NIC low latency");
                        }
                        self.log(
                            LogLevel::Good,
                            "TWEAK",
                            format!(
                                "Opt-in gaming profile applied: {}. Every value is snapshotted for restore.",
                                parts.join(", ")
                            ),
                        );
                    }
                    Err(e) => {
                        self.log_tweaks_error(&format!(
                            "could not apply opt-in profile: {e}. Run elevated; no partial profile was kept."
                        ));
                    }
                }
            } else if let Some(backup) = existing {
                match tweaks::restore(&backup) {
                    Ok(()) => {
                        self.tweaks_backup = None;
                        self.applied_tweaks = (false, false, false);
                        self.mutate_config(|c| c.tweaks_backup = None);
                        self.log(
                            LogLevel::Info,
                            "TWEAK",
                            "Opt-in gaming profile cleared; original scheduler/GPU/NIC values restored.",
                        );
                    }
                    Err(e) => self.log_tweaks_error(&format!("restore failed: {e}")),
                }
            }
        }

        let active = self.tweaks_backup.is_some();
        let status = if active {
            let mut text = Vec::new();
            if self.applied_tweaks.0 {
                text.push("scheduler 0x26 + MMCSS Games");
            }
            if self.applied_tweaks.1 {
                text.push("HAGS enabled (reboot)");
            }
            if self.applied_tweaks.2 {
                text.push("NIC low latency");
            }
            format!("Active: {}.", text.join(" · "))
        } else if desired.0 || desired.1 || desired.2 {
            "Requested but not applied; HKLM write was refused. Run elevated.".to_string()
        } else {
            "Off. No scheduler, HAGS or NIC values changed.".to_string()
        };
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.gaming_tweaks_active = active;
        data.gaming_tweaks_status = status;
    }

    fn log_tweaks_error(&mut self, message: &str) {
        let due = self
            .tweaks_error_at
            .map(|t| t.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
        if due {
            self.tweaks_error_at = Some(Instant::now());
            self.log(LogLevel::Warn, "TWEAK", message.to_string());
        }
    }

    fn sync_appearance(&mut self) {
        let cfg = self.config();
        let wanted = cfg.ui_reduced_motion;

        if wanted && !self.appearance_active {
            if let Some(backup) = cfg.appearance_backup.clone() {
                match appearance::reapply_reduced_motion() {
                    Ok(()) => {
                        self.appearance_backup = Some(backup);
                        self.appearance_active = true;
                        self.last_appearance_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Info,
                            "UI",
                            "Reduced-motion profile re-applied from the saved snapshot.",
                        );
                    }
                    Err(e) => self.log_appearance_error(&format!("re-apply failed: {e}")),
                }
            } else {
                match appearance::apply_reduced_motion() {
                    Ok(backup) => {
                        self.appearance_backup = Some(backup.clone());
                        self.mutate_config(|c| c.appearance_backup = Some(backup));
                        self.appearance_active = true;
                        self.last_appearance_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Good,
                            "UI",
                            "Reduced motion + instant menus applied (HKCU). Animations, fades and taskbar motion reduced; font smoothing, thumbnails and drag contents kept.",
                        );
                    }
                    Err(e) => self.log_appearance_error(&format!("apply failed: {e}")),
                }
            }
        } else if wanted && self.appearance_active {
            let due = self
                .last_appearance_reapply
                .map(|t| t.elapsed() >= Duration::from_secs(90))
                .unwrap_or(true);
            if due {
                if let Err(e) = appearance::reapply_reduced_motion() {
                    self.log_appearance_error(&format!("re-assert failed: {e}"));
                }
                self.last_appearance_reapply = Some(Instant::now());
            }
        } else if !wanted && (self.appearance_active || cfg.appearance_backup.is_some()) {
            if let Some(backup) = cfg
                .appearance_backup
                .clone()
                .or_else(|| self.appearance_backup.clone())
            {
                match appearance::restore(&backup) {
                    Ok(()) => {
                        self.appearance_active = false;
                        self.appearance_backup = None;
                        self.mutate_config(|c| c.appearance_backup = None);
                        self.log(
                            LogLevel::Info,
                            "UI",
                            "Windows visual effects and menu/hover delays restored exactly.",
                        );
                    }
                    Err(e) => self.log_appearance_error(&format!("restore failed: {e}")),
                }
            } else {
                self.appearance_active = false;
            }
        }

        let status = if self.appearance_active {
            "Reduced motion active · menu/hover delay minimum · taskbar animation off · translucent selection off · font smoothing preserved"
                .to_string()
        } else if cfg.ui_reduced_motion {
            "Profile requested but not applied. HKCU visual-effect keys were refused; run normally or elevated and check the Activity log."
                .to_string()
        } else {
            "Windows visual preferences unchanged.".to_string()
        };
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.appearance_active = self.appearance_active;
        data.appearance_status = status;
    }

    fn sync_mouse(&mut self) {
        let cfg = self.config();
        let wanted = cfg.pointer_precision_off;

        if wanted && !self.mouse_active {
            if let Some(backup) = cfg.pointer_precision_backup.clone() {
                match input::reapply_pointer_precision_off() {
                    Ok(()) => {
                        self.mouse_backup = Some(backup);
                        self.mouse_active = true;
                        self.last_mouse_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Info,
                            "INPUT",
                            "Enhance pointer precision is re-applied as off from the saved snapshot.",
                        );
                    }
                    Err(e) => self.log_mouse_error(&format!("re-apply failed: {e}")),
                }
            } else {
                match input::apply_pointer_precision_off() {
                    Ok(backup) => {
                        self.mouse_backup = Some(backup.clone());
                        self.mutate_config(|c| c.pointer_precision_backup = Some(backup));
                        self.mouse_active = true;
                        self.last_mouse_reapply = Some(Instant::now());
                        self.log(
                            LogLevel::Good,
                            "INPUT",
                            "Enhance pointer precision disabled (raw mouse input); the previous three HKCU values are snapshotted for restore.",
                        );
                    }
                    Err(e) => self.log_mouse_error(&format!("apply failed: {e}")),
                }
            }
        } else if wanted && self.mouse_active {
            let due = self
                .last_mouse_reapply
                .map(|t| t.elapsed() >= Duration::from_secs(90))
                .unwrap_or(true);
            if due {
                if let Err(e) = input::reapply_pointer_precision_off() {
                    self.log_mouse_error(&format!("re-assert failed: {e}"));
                }
                self.last_mouse_reapply = Some(Instant::now());
            }
        } else if !wanted && (self.mouse_active || cfg.pointer_precision_backup.is_some()) {
            if let Some(backup) = cfg
                .pointer_precision_backup
                .clone()
                .or_else(|| self.mouse_backup.clone())
            {
                match input::restore(&backup) {
                    Ok(()) => {
                        self.mouse_active = false;
                        self.mouse_backup = None;
                        self.mutate_config(|c| c.pointer_precision_backup = None);
                        self.log(
                            LogLevel::Info,
                            "INPUT",
                            "Enhance pointer precision and its three HKCU values restored exactly.",
                        );
                    }
                    Err(e) => self.log_mouse_error(&format!("restore failed: {e}")),
                }
            } else {
                self.mouse_active = false;
            }
        }

        let status = if self.mouse_active {
            "Pointer acceleration off (raw mouse input) · exact HKCU values saved".to_string()
        } else if cfg.pointer_precision_off {
            "Requested but not applied; the mouse settings could not be written.".to_string()
        } else {
            "Enhance pointer precision unchanged.".to_string()
        };
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.mouse_active = self.mouse_active;
        data.mouse_status = status;
    }

    fn log_mouse_error(&mut self, message: &str) {
        let due = self
            .mouse_error_at
            .map(|t| t.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
        if due {
            self.mouse_error_at = Some(Instant::now());
            self.log(
                LogLevel::Warn,
                "INPUT",
                format!("Pointer precision profile: {message}"),
            );
        }
    }

    fn log_appearance_error(&mut self, message: &str) {
        let due = self
            .appearance_error_at
            .map(|t| t.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
        if due {
            self.appearance_error_at = Some(Instant::now());
            self.log(
                LogLevel::Warn,
                "UI",
                format!("Reduced-motion profile: {message}"),
            );
        }
    }

    fn sync_settings(&mut self) {
        let cfg = self.config();
        let manual_timer = cfg.timer_resolution;
        let auto_timer = self.auto_timer_wanted && cfg.auto_pilot && !self.paused && cfg.auto_timer;
        let requested_timer = manual_timer || auto_timer;
        let timer_source = if auto_timer {
            "auto"
        } else if manual_timer {
            "manual"
        } else {
            "off"
        };
        self.sync_timer(requested_timer, timer_source);

        let guard_owns_power = self.laptop_power_active;
        let manual_power = if guard_owns_power {
            PowerMode::LeaveAlone
        } else {
            cfg.power_mode
        };
        let auto_power = !guard_owns_power
            && self.auto_power_wanted
            && cfg.auto_pilot
            && !self.paused
            && cfg.auto_power
            && manual_power == PowerMode::LeaveAlone;
        if guard_owns_power {
            if cfg.power_restore_guid.is_some() {
                self.sync_power(PowerMode::LeaveAlone, "laptop guard", &cfg);
            }
        } else {
            let desired_power = if manual_power != PowerMode::LeaveAlone {
                manual_power
            } else if auto_power {
                PowerMode::HighPerformance
            } else {
                PowerMode::LeaveAlone
            };
            let power_source = if manual_power != PowerMode::LeaveAlone {
                "manual"
            } else if auto_power {
                "auto"
            } else {
                "off"
            };
            self.sync_power(desired_power, power_source, &cfg);
        }

        let power = system::power_view(false);
        let high_active = PowerMode::HighPerformance
            .guid()
            .map(|g| power.active_guid == g)
            .unwrap_or(false);
        let overridden = !guard_owns_power
            && (manual_power != PowerMode::LeaveAlone || (auto_power && high_active));
        let power = system::power_view(overridden);
        let timer = system::timer_view(requested_timer, self.timer_active);
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.power = power;
        data.timer = timer;
        data.active_rules = cfg.rules.iter().filter(|r| r.enabled).count();
        data.auto_state.timer_auto = auto_timer && self.timer_active;
        data.auto_state.power_auto = auto_power && high_active;
    }

    fn sync_timer(&mut self, requested: bool, source: &str) {
        if requested && !self.timer_active {
            let can_retry = self
                .timer_attempt
                .map(|t| t.elapsed() >= Duration::from_secs(20))
                .unwrap_or(true);
            if can_retry {
                self.timer_attempt = Some(Instant::now());
                match win::set_timer_resolution(5_000, true) {
                    Ok(actual) => {
                        self.timer_active = true;
                        let label = if source == "auto" {
                            "Auto-Pilot"
                        } else {
                            "Manual override"
                        };
                        self.log(
                            LogLevel::Good,
                            "TIMER",
                            format!(
                                "{label}: 0.5 ms timer acquired; actual {:.3} ms.",
                                actual as f32 / 10_000.0
                            ),
                        );
                    }
                    Err(e) => {
                        self.set_error(format!(
                            "Timer resolution request failed: {e}. The 0.5 ms overlay needs no admin but firmware/driver policy can refuse it."
                        ));
                    }
                }
            }
        } else if !requested && self.timer_active {
            win::release_timer_resolution(5_000);
            self.timer_active = false;
            self.timer_attempt = None;
            self.log(
                LogLevel::Info,
                "TIMER",
                "0.5 ms timer released; Windows is back to its normal tick.",
            );
        }
    }

    fn sync_power(&mut self, desired: PowerMode, source: &str, cfg: &Config) {
        let retry_due = self
            .last_power_attempt
            .map(|t| t.elapsed() >= Duration::from_secs(25))
            .unwrap_or(true);
        let changed = !self.power_initialized || desired != self.last_power_mode;
        if !changed && !retry_due {
            return;
        }
        self.last_power_attempt = Some(Instant::now());
        self.power_initialized = true;

        if desired == PowerMode::LeaveAlone {
            if let Some(backup) = cfg.power_restore_guid.clone() {
                let already_active = win::get_active_power_guid()
                    .map(|g| win::guid_to_string(&g) == backup)
                    .unwrap_or(false);
                if already_active {
                    self.mutate_config(|c| c.power_restore_guid = None);
                    self.log(
                        LogLevel::Info,
                        "POWER",
                        format!(
                            "{} is already the active plan; removed the stale restore point.",
                            system::power_plan_name(&backup)
                        ),
                    );
                } else {
                    match system::set_power_plan(&backup) {
                        Ok(()) => {
                            self.log(
                                LogLevel::Info,
                                "POWER",
                                format!(
                                    "Restored the previous power plan ({}); Auto-Pilot no longer needs the overlay.",
                                    system::power_plan_name(&backup)
                                ),
                            );
                            self.mutate_config(|c| c.power_restore_guid = None);
                        }
                        Err(e) => self.set_error(format!("Could not restore power plan: {e}")),
                    }
                }
            }
            self.last_power_mode = PowerMode::LeaveAlone;
            return;
        }

        let target = match desired.guid() {
            Some(g) => g,
            None => return,
        };

        let mut had_backup = cfg.power_restore_guid.is_some();
        if !had_backup {
            let Some(active) = win::get_active_power_guid() else {
                if changed {
                    self.log(
                        LogLevel::Warn,
                        "POWER",
                        format!(
                            "Could not read the active power plan; refusing to switch to {} without a restore point.",
                            desired.label()
                        ),
                    );
                }
                self.last_power_mode = desired;
                return;
            };
            let active_text = win::guid_to_string(&active);
            if active_text != target {
                self.mutate_config(|c| c.power_restore_guid = Some(active_text));
                had_backup = true;
            }
        }

        match system::set_power_plan(target) {
            Ok(()) => {
                if changed {
                    let why = if source == "auto" {
                        "Auto-Pilot: fullscreen app detected on AC power."
                    } else {
                        "Manual power override."
                    };
                    self.log(
                        LogLevel::Good,
                        "POWER",
                        format!(
                            "{} plan active. {why} Previous plan snapshotted for release.",
                            desired.label()
                        ),
                    );
                }
                self.last_power_mode = desired;
            }
            Err(e) => {
                if changed {
                    self.log(
                        LogLevel::Warn,
                        "POWER",
                        format!(
                            "{} plan could not be activated: {e}. The active plan was left unchanged.",
                            desired.label()
                        ),
                    );
                }
                if !had_backup {
                    self.mutate_config(|c| c.power_restore_guid = None);
                }
                self.last_power_mode = desired;
            }
        }
    }

    fn apply_system_tweaks(&mut self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let build = system_tweaks::current_build();
        let cfg = self.config();
        let mut backup = cfg.system_tweaks_backup;
        let mut applied = cfg.system_tweaks_applied;
        let mut succeeded = 0usize;
        let mut skipped = 0usize;
        let mut errors = Vec::new();
        let mut selected_features = Vec::new();
        for id in ids {
            let Some(feature) = system_tweaks::feature(&id) else {
                continue;
            };
            if !system_tweaks::supported(feature, build) {
                skipped += 1;
                continue;
            }
            selected_features.push((id, feature));
        }
        // Persist the exact originals before writing any registry value so a
        // crash during the apply pass cannot lose the Revert All snapshot.
        for (_, feature) in &selected_features {
            system_tweaks::record_originals(feature, &mut backup);
        }
        if !selected_features.is_empty()
            && !self.mutate_config(|c| c.system_tweaks_backup = backup.clone())
        {
            self.set_error(
                "System Tweaks were not applied because the restore snapshot could not be saved to config.json."
                    .into(),
            );
            return;
        }
        for (id, feature) in selected_features {
            match system_tweaks::apply_feature(feature, &mut backup) {
                Ok(count) => {
                    if !applied.contains(&id) {
                        applied.push(id);
                    }
                    succeeded += 1;
                    self.log(
                        LogLevel::Info,
                        "TWEAK",
                        format!(
                            "Applied \"{}\" ({} registry value(s)).",
                            feature.label, count
                        ),
                    );
                }
                Err(e) => {
                    if !applied.contains(&id) {
                        applied.push(id);
                    }
                    errors.push(format!("{}: {e}", feature.label));
                    self.log(
                        LogLevel::Warn,
                        "TWEAK",
                        format!("Partially applied or refused \"{}\": {e}", feature.label),
                    );
                }
            }
        }
        self.mutate_config(|c| {
            c.system_tweaks_backup = backup;
            c.system_tweaks_applied = applied;
        });
        if errors.is_empty() {
            self.log(
                LogLevel::Good,
                "TWEAK",
                format!(
                    "System Tweaks: {} feature(s) applied, {} skipped for this Windows build. Revert All restores the saved values.",
                    succeeded, skipped
                ),
            );
        } else {
            self.set_error(format!(
                "System Tweaks completed with errors: {}",
                errors.join("; ")
            ));
        }
    }

    fn revert_system_tweaks(&mut self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let cfg = self.config();
        let selected: HashSet<String> = ids.into_iter().collect();
        let mut backup = cfg.system_tweaks_backup;
        let mut applied = cfg.system_tweaks_applied;
        // Features applied before this app recorded a backup need their
        // upstream undo operations.
        let mut without_backup = Vec::new();
        for id in &selected {
            let Some(feature) = system_tweaks::feature(id) else {
                continue;
            };
            let had_backup = feature.ops.iter().any(|op| {
                backup.iter().any(|entry| {
                    entry.hive
                        == match op.hive {
                            crate::system_tweaks_data::Hive::Hkcu => "HKCU",
                            crate::system_tweaks_data::Hive::Hklm => "HKLM",
                            crate::system_tweaks_data::Hive::Hkcr => "HKCR",
                            crate::system_tweaks_data::Hive::Hku => "HKU",
                        }
                        && entry.path == op.path
                        && entry.name == op.name
                })
            });
            if !had_backup && !feature.undo_ops.is_empty() {
                without_backup.push(feature);
            }
        }
        applied.retain(|id| !selected.contains(id));
        let (restored, mut errors) = system_tweaks::restore_backups(&mut backup);
        for feature in without_backup {
            if let Err(e) = system_tweaks::apply_undo_ops(feature) {
                errors.push(format!("undo {}: {e}", feature.id));
            }
        }
        let build = system_tweaks::current_build();
        for id in applied.clone() {
            let Some(feature) = system_tweaks::feature(&id) else {
                continue;
            };
            if !system_tweaks::supported(feature, build) {
                continue;
            }
            if let Err(e) = system_tweaks::apply_feature(feature, &mut backup) {
                errors.push(format!("re-apply {}: {e}", feature.id));
            }
        }
        self.mutate_config(|c| {
            c.system_tweaks_backup = backup;
            c.system_tweaks_applied = applied;
        });
        if errors.is_empty() {
            self.log(
                LogLevel::Good,
                "TWEAK",
                format!(
                    "System Tweaks reverted: {} original value(s) restored; remaining selections re-applied.",
                    restored
                ),
            );
        } else {
            self.set_error(format!(
                "System Tweaks revert completed with errors: {}",
                errors.join("; ")
            ));
        }
    }

    fn revert_all_system_tweaks(&mut self) {
        let cfg = self.config();
        let mut backup = cfg.system_tweaks_backup;
        let (restored, errors) = system_tweaks::restore_backups(&mut backup);
        self.mutate_config(|c| {
            c.system_tweaks_backup = backup;
            c.system_tweaks_applied.clear();
        });
        if errors.is_empty() {
            self.log(
                LogLevel::Good,
                "TWEAK",
                format!(
                    "All System Tweaks reverted: {} saved registry value(s) restored exactly.",
                    restored
                ),
            );
        } else {
            self.set_error(format!(
                "Revert All completed with errors: {}",
                errors.join("; ")
            ));
        }
    }

    fn set_awake(&mut self, want: bool) {
        if self.awake_active == want {
            return;
        }
        let ok = win::set_keep_awake(want);
        self.awake_active = want;
        if ok {
            self.log(
                LogLevel::Info,
                "POWER",
                if want {
                    "Display and sleep keep-awake enabled while a fullscreen app is active."
                } else {
                    "Display and sleep keep-awake released."
                },
            );
        } else {
            self.log(
                LogLevel::Warn,
                "POWER",
                "Windows refused the display keep-awake request; fullscreen remains active.",
            );
        }
    }

    fn auto_pilot_tick(&mut self) {
        let cfg = self.config();
        if !cfg.auto_pilot {
            self.set_awake(false);
            self.release_foreground("Auto-Pilot is off");
            self.release_all_background("Auto-Pilot is off");
            self.auto_timer_wanted = false;
            self.auto_power_wanted = false;
            self.latency_until = None;
            self.sync_game_dvr(&cfg, false);
            self.publish_auto_state(
                &cfg,
                false,
                "OFF",
                "Auto-Pilot is off; manual controls still work.",
                win::ForegroundInfo::default(),
                String::new(),
                "Manual",
            );
            return;
        }

        let fg = win::foreground_window_info();
        let name = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.processes
                .iter()
                .find(|p| p.pid == fg.pid)
                .map(|p| p.name.clone())
                .unwrap_or_default()
        };
        let eligible = fg.pid != 0
            && fg.pid != unsafe { win::GetCurrentProcessId() }
            && !name.is_empty()
            && !is_protected_process(&name, fg.pid)
            && !is_ignored_foreground(&name);

        if eligible && cfg.auto_focus {
            self.tune_focus(&cfg, fg.pid, &name, fg.fullscreen);
        } else {
            self.release_foreground("Auto-Pilot released the focused process");
        }

        if eligible && fg.fullscreen {
            self.latency_until = Some(Instant::now() + Duration::from_secs(8));
        }
        let latency = cfg.auto_pilot
            && self
                .latency_until
                .map(|t| Instant::now() < t)
                .unwrap_or(false);
        self.set_awake(cfg.keep_display_awake && eligible && fg.fullscreen);

        let on_ac = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.metrics.on_ac
        };
        self.auto_timer_wanted = cfg.auto_timer && (eligible || latency);
        self.auto_power_wanted = cfg.auto_power && latency && on_ac;
        self.auto_reason = if latency {
            if on_ac {
                "Fullscreen app on AC power".to_string()
            } else {
                "Fullscreen app on battery".to_string()
            }
        } else if eligible {
            "Eligible app focused".to_string()
        } else {
            "No eligible focus app".to_string()
        };

        let processes = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.processes.clone()
        };
        if latency && cfg.auto_background {
            if Instant::now() >= self.next_background {
                self.background_tick(&cfg, &processes, fg.pid);
                self.next_background = Instant::now() + Duration::from_secs(2);
            }
        } else {
            self.release_all_background("Background protection is idle");
        }

        self.sync_game_dvr(&cfg, cfg.auto_game_dvr);
        let mode = if latency {
            "GAMING"
        } else if eligible {
            "FOCUS"
        } else {
            "IDLE"
        };
        let priority_label = if fg.fullscreen {
            priority_class_name(win::HIGH_PRIORITY_CLASS)
        } else {
            priority_class_name(cfg.foreground_priority)
        };
        let state_fg = if eligible {
            fg.clone()
        } else {
            win::ForegroundInfo::default()
        };
        let state_name = if eligible {
            name.clone()
        } else {
            String::new()
        };
        self.publish_auto_state(
            &cfg,
            true,
            mode,
            &self.auto_reason.clone(),
            state_fg,
            state_name,
            priority_label,
        );
    }

    fn tune_focus(&mut self, cfg: &Config, pid: u32, name: &str, fullscreen: bool) {
        let desired_priority = if fullscreen {
            win::HIGH_PRIORITY_CLASS
        } else {
            cfg.foreground_priority
        };
        let hw = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.hardware.clone()
        };
        let core_iq = cfg.auto_cores
            && hw.groups <= 1
            && ((hw.hybrid && hw.p_core_mask != 0) || (hw.cppc_ranked && hw.strong_mask != 0));

        if let Some(record) = &self.foreground {
            if record.pid == pid {
                let target_affinity =
                    if core_iq && fullscreen && record.captured.affinity == Some(hw.system_mask) {
                        if hw.hybrid && hw.p_core_mask != 0 {
                            Some(hw.p_core_mask)
                        } else {
                            Some(hw.strong_mask)
                        }
                    } else if record.applied_affinity.is_some() {
                        record.captured.affinity
                    } else {
                        None
                    };
                let affinity_changed = target_affinity != record.applied_affinity;
                let needs_spread = target_affinity.is_some()
                    && record.spread_at.elapsed() >= Duration::from_secs(15);
                if record.applied_priority != desired_priority || affinity_changed || needs_spread {
                    let patch = TuningPatch {
                        priority: Some(desired_priority),
                        affinity: target_affinity,
                        ..TuningPatch::default()
                    };
                    let result = system::apply_process(pid, &patch);
                    if result.ok() {
                        if let Some(record) = &mut self.foreground {
                            record.applied_priority = desired_priority;
                            record.applied_affinity = target_affinity;
                        }
                        if let Some(mask) = target_affinity {
                            let spread = system::spread_thread_ideals(pid, mask, hw.primary_mask);
                            if let Some(record) = &mut self.foreground {
                                record.spread_at = Instant::now();
                                record.threads_spread = true;
                            }
                            if spread.applied > 0 {
                                self.log(
                                    LogLevel::Info,
                                    "CORE",
                                    format!(
                                        "{name}: spread {} thread(s) across ideal CPUs {} (preferred half {}).",
                                        spread.applied,
                                        spread
                                            .cpus
                                            .iter()
                                            .map(|cpu| cpu.to_string())
                                            .collect::<Vec<_>>()
                                            .join(","),
                                        win::affinity_mask_string(mask)
                                    ),
                                );
                            }
                        }
                        self.log(
                            LogLevel::Good,
                            "AUTO",
                            format!(
                                "Focus policy for {name} updated: {} priority{}.",
                                priority_class_name(desired_priority),
                                target_affinity
                                    .map(|m| format!(
                                        ", preferred core mask {}",
                                        win::affinity_mask_string(m)
                                    ))
                                    .unwrap_or_default()
                            ),
                        );
                    }
                }
                return;
            }
        }

        if let Some((attempted_pid, at)) = self.fg_attempt {
            if attempted_pid == pid && at.elapsed() < Duration::from_secs(8) {
                return;
            }
        }

        self.release_foreground("Focused process changed");
        if self.foreground.is_some() {
            // Keep trying to restore the previous process before applying a
            // second override that would overwrite its saved state.
            return;
        }

        let captured = match system::capture_process(pid) {
            Some(c) => c,
            None => {
                self.fg_attempt = Some((pid, Instant::now()));
                return;
            }
        };
        let focus_affinity = if core_iq && fullscreen && captured.affinity == Some(hw.system_mask) {
            if hw.hybrid && hw.p_core_mask != 0 {
                Some(hw.p_core_mask)
            } else {
                Some(hw.strong_mask)
            }
        } else {
            None
        };
        let patch = TuningPatch {
            priority: Some(desired_priority),
            affinity: focus_affinity,
            io_priority: Some(win::IO_PRIORITY_HIGH),
            page_priority: None,
            memory_priority: Some(win::MEMORY_PRIORITY_NORMAL),
            eco_qos_off: Some(true),
        };
        let result = system::apply_process(pid, &patch);
        if !result.changes.is_empty() {
            self.last_focus_failure = None;
            self.foreground = Some(ForegroundRecord {
                pid,
                name: name.to_string(),
                captured,
                applied_priority: desired_priority,
                applied_affinity: focus_affinity,
                threads_spread: false,
                spread_at: Instant::now(),
                restore_attempt_at: None,
                restore_warned: false,
                restore_attempts: 0,
            });
            {
                let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                data.boosted_pid = Some(pid);
            }
            if result.ok() {
                self.log(
                    LogLevel::Good,
                    "AUTO",
                    format!(
                        "Focus policy → {name} (PID {pid}): {} priority, high I/O, EcoQoS off{}{}.",
                        priority_class_name(desired_priority),
                        if fullscreen { ", fullscreen" } else { "" },
                        focus_affinity
                            .map(|m| format!(
                                ", preferred core mask {}",
                                win::affinity_mask_string(m)
                            ))
                            .unwrap_or_default()
                    ),
                );
            } else {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!(
                        "Focus policy partially applied to {name}: {}",
                        result.summary()
                    ),
                );
            }
            if let Some(mask) = focus_affinity {
                let spread = system::spread_thread_ideals(pid, mask, hw.primary_mask);
                if let Some(record) = &mut self.foreground {
                    record.threads_spread = true;
                    record.spread_at = Instant::now();
                }
                if spread.applied > 0 {
                    self.log(
                        LogLevel::Info,
                        "CORE",
                        format!(
                            "{name}: preferred-half affinity {} plus ideal-CPU spread across {} thread(s).",
                            win::affinity_mask_string(mask),
                            spread.applied
                        ),
                    );
                }
            }
        } else {
            self.fg_attempt = Some((pid, Instant::now()));
            let repeated = self
                .last_focus_failure
                .map(|(p, t)| p == pid && t.elapsed() < Duration::from_secs(60))
                .unwrap_or(false);
            if !repeated {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!(
                        "Could not tune focused {name} (PID {pid}): {}. Other Auto-Pilot actions continue.",
                        result.summary()
                    ),
                );
                self.last_focus_failure = Some((pid, Instant::now()));
            }
        }
    }

    fn release_foreground(&mut self, reason: &str) {
        let Some(record) = self.foreground.as_ref() else {
            return;
        };
        let pid = record.pid;
        let name = record.name.clone();
        let patch = record.captured.restore_patch();
        if !system::process_exists(pid) {
            self.log(
                LogLevel::Info,
                "AUTO",
                format!("{name} (PID {pid}) exited before restore; nothing to undo."),
            );
            self.foreground = None;
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.boosted_pid = None;
            return;
        }
        if patch.is_empty() {
            self.foreground = None;
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.boosted_pid = None;
            return;
        }
        if let Some(record) = &self.foreground {
            if record
                .restore_attempt_at
                .map(|t| t.elapsed() < Duration::from_secs(5))
                .unwrap_or(false)
            {
                return;
            }
        }
        let result = system::apply_process(pid, &patch);
        if result.ok() {
            self.log(
                LogLevel::Info,
                "AUTO",
                format!("{reason}: restored {name} to its prior state."),
            );
            self.foreground = None;
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.boosted_pid = None;
        } else {
            let warned = self
                .foreground
                .as_ref()
                .map(|r| r.restore_warned)
                .unwrap_or(false);
            if !warned {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!(
                        "Could not fully restore {name} yet; will retry: {}",
                        result.summary()
                    ),
                );
            }
            if let Some(record) = &mut self.foreground {
                record.restore_attempt_at = Some(Instant::now());
                record.restore_warned = true;
                record.restore_attempts = record.restore_attempts.saturating_add(1);
            }
            if self
                .foreground
                .as_ref()
                .map(|r| r.restore_attempts >= 3)
                .unwrap_or(false)
            {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!("Giving up restoring {name} after repeated failures; its prior values were not fully restored."),
                );
                self.foreground = None;
                let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                data.boosted_pid = None;
            }
        }
    }

    fn background_tick(&mut self, cfg: &Config, processes: &[ProcessRow], focus_pid: u32) {
        let (
            system_mask,
            secondary_mask,
            primary_mask,
            hybrid,
            e_core_mask,
            cppc_ranked,
            weak_mask,
            groups,
        ) = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            (
                data.hardware.system_mask,
                data.hardware.secondary_mask,
                data.hardware.primary_mask,
                data.hardware.hybrid,
                data.hardware.e_core_mask,
                data.hardware.cppc_ranked,
                data.hardware.weak_mask,
                data.hardware.groups,
            )
        };
        let (target_mask, mask_label) = if hybrid && e_core_mask != 0 {
            (e_core_mask, "E-core mask")
        } else if cppc_ranked && weak_mask != 0 {
            (weak_mask, "CPPC weak mask")
        } else {
            (secondary_mask, "SMT mask")
        };
        let mut newly_applied = 0usize;
        let now = Instant::now();

        for p in processes {
            if p.pid == focus_pid
                || p.pid == unsafe { win::GetCurrentProcessId() }
                || p.protected
                || !p.windowed
                || is_ignored_foreground(&p.name)
                || is_background_exempt(&p.name)
                || self.rule_state.contains_key(&p.pid)
            {
                continue;
            }
            if p.cpu_pct < 2.0 && p.working_set_mb < 350 {
                continue;
            }

            let needs_apply = match self.background.get(&p.pid) {
                Some(record) => {
                    record.last_applied.elapsed() >= Duration::from_secs(10)
                        || record.last_error
                        || (!record.threads_spread && cfg.auto_cores)
                }
                None => true,
            };
            if !needs_apply {
                continue;
            }

            let captured = match self.background.get(&p.pid) {
                Some(record) => record.captured,
                None => match system::capture_process(p.pid) {
                    Some(c) => c,
                    None => continue,
                },
            };
            let use_affinity = cfg.auto_cores
                && groups <= 1
                && target_mask != 0
                && (p.affinity == 0 || p.affinity == system_mask);
            let patch = TuningPatch {
                priority: Some(win::BELOW_NORMAL_PRIORITY_CLASS),
                affinity: use_affinity.then_some(target_mask),
                io_priority: Some(win::IO_PRIORITY_LOW),
                page_priority: None,
                memory_priority: Some(win::MEMORY_PRIORITY_BELOW_NORMAL),
                eco_qos_off: Some(false),
            };
            let first = !self.background.contains_key(&p.pid);
            let result = system::apply_process(p.pid, &patch);
            if first {
                newly_applied += 1;
                self.log(
                    LogLevel::Info,
                    "AUTO",
                    format!(
                        "Background protection → {} (PID {}): below normal, low I/O, EcoQoS on{}. {}",
                        p.name,
                        p.pid,
                        if use_affinity {
                            format!(
                                ", {mask_label} {}",
                                win::affinity_mask_string(target_mask)
                            )
                        } else {
                            String::new()
                        },
                        if result.ok() {
                            "Applied.".to_string()
                        } else {
                            format!("Partial: {}", result.errors.join("; "))
                        }
                    ),
                );
            }
            let spread_attempted = use_affinity && result.ok();
            if use_affinity && result.ok() {
                let _ = system::spread_thread_ideals(p.pid, target_mask, primary_mask);
            }
            self.background.insert(
                p.pid,
                BackgroundRecord {
                    name: p.name.clone(),
                    captured,
                    last_applied: now,
                    last_error: !result.ok(),
                    threads_spread: spread_attempted,
                    restore_attempt_at: None,
                    restore_warned: false,
                    restore_attempts: 0,
                },
            );
        }

        let stale: Vec<u32> = self
            .background
            .keys()
            .copied()
            .filter(|pid| {
                !processes.iter().any(|p| {
                    p.pid == *pid
                        && (p.cpu_pct >= 2.0 || p.working_set_mb >= 350)
                        && p.windowed
                        && p.pid != focus_pid
                })
            })
            .collect();
        for pid in stale {
            self.release_background(pid, "no longer a heavy background app");
        }
        if newly_applied > 0 {
            self.log(
                LogLevel::Good,
                "AUTO",
                format!(
                    "Confined {} background app(s) while a fullscreen app is focused.",
                    newly_applied
                ),
            );
        }
    }

    fn release_background(&mut self, pid: u32, reason: &str) {
        let Some(record) = self.background.get(&pid) else {
            return;
        };
        let name = record.name.clone();
        let patch = record.captured.restore_patch();
        if !system::process_exists(pid) {
            self.log(
                LogLevel::Info,
                "AUTO",
                format!("{name} (PID {pid}) exited; background state was released."),
            );
            self.background.remove(&pid);
            return;
        }
        if patch.is_empty() {
            self.background.remove(&pid);
            return;
        }
        if let Some(record) = self.background.get(&pid) {
            if record
                .restore_attempt_at
                .map(|t| t.elapsed() < Duration::from_secs(5))
                .unwrap_or(false)
            {
                return;
            }
        }
        let result = system::apply_process(pid, &patch);
        if result.ok() {
            self.log(
                LogLevel::Info,
                "AUTO",
                format!("Restored {name} (PID {pid}): {reason}."),
            );
            self.background.remove(&pid);
        } else {
            let warned = self
                .background
                .get(&pid)
                .map(|r| r.restore_warned)
                .unwrap_or(false);
            if !warned {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!(
                        "Could not fully restore {name} (PID {pid}) yet; will retry: {}",
                        result.summary()
                    ),
                );
            }
            if let Some(record) = self.background.get_mut(&pid) {
                record.restore_attempt_at = Some(Instant::now());
                record.restore_warned = true;
                record.last_error = true;
                record.restore_attempts = record.restore_attempts.saturating_add(1);
            }
            if self
                .background
                .get(&pid)
                .map(|r| r.restore_attempts >= 3)
                .unwrap_or(false)
            {
                self.log(
                    LogLevel::Warn,
                    "AUTO",
                    format!("Giving up restoring {name} (PID {pid}) after repeated failures."),
                );
                self.background.remove(&pid);
            }
        }
    }

    fn release_all_background(&mut self, reason: &str) {
        let pids: Vec<u32> = self.background.keys().copied().collect();
        for pid in pids {
            self.release_background(pid, reason);
        }
    }

    fn sync_game_dvr(&mut self, cfg: &Config, enabled: bool) {
        if enabled {
            if self.game_dvr_applied {
                return;
            }
            if let Some(at) = self.game_dvr_attempt {
                if at.elapsed() < Duration::from_secs(20) {
                    return;
                }
            }
            self.game_dvr_attempt = Some(Instant::now());
            let backup = cfg
                .game_dvr_backup
                .clone()
                .unwrap_or_else(system::read_game_dvr);
            match system::suppress_game_dvr() {
                Ok(()) => {
                    if cfg.game_dvr_backup.is_none() {
                        self.mutate_config(|c| c.game_dvr_backup = Some(backup));
                    }
                    self.game_dvr_applied = true;
                    self.game_dvr_failed = false;
                    self.game_dvr_attempt = None;
                    self.log(
                        LogLevel::Good,
                        "AUTO",
                        "Game DVR background capture disabled; original values are snapshotted and restored when Auto-Pilot is off.",
                    );
                }
                Err(e) => {
                    if !self.game_dvr_failed {
                        self.log(
                            LogLevel::Warn,
                            "AUTO",
                            format!(
                                "Game DVR tweak unavailable in this token: {e}. Scheduling, timer and power automation continue."
                            ),
                        );
                    }
                    self.game_dvr_failed = true;
                }
            }
        } else if self.game_dvr_applied || cfg.game_dvr_backup.is_some() {
            if let Some(at) = self.game_dvr_attempt {
                if at.elapsed() < Duration::from_secs(20) {
                    return;
                }
            }
            self.game_dvr_attempt = Some(Instant::now());
            let backup = cfg
                .game_dvr_backup
                .clone()
                .unwrap_or_else(system::read_game_dvr);
            let current = system::read_game_dvr();
            if current.game_dvr_enabled == backup.game_dvr_enabled
                && current.app_capture_enabled == backup.app_capture_enabled
            {
                self.game_dvr_applied = false;
                self.game_dvr_failed = false;
                self.game_dvr_attempt = None;
                self.mutate_config(|c| c.game_dvr_backup = None);
                self.log(
                    LogLevel::Info,
                    "AUTO",
                    "Game DVR already matches the saved user setting; restore point cleared.",
                );
                return;
            }
            match system::restore_game_dvr(&backup) {
                Ok(()) => {
                    self.game_dvr_applied = false;
                    self.game_dvr_failed = false;
                    self.game_dvr_attempt = None;
                    self.mutate_config(|c| c.game_dvr_backup = None);
                    self.log(LogLevel::Good, "AUTO", "Game DVR settings restored.");
                }
                Err(e) => {
                    if !self.game_dvr_failed {
                        self.log(
                            LogLevel::Warn,
                            "AUTO",
                            format!("Game DVR settings could not be restored: {e}"),
                        );
                    }
                    self.game_dvr_failed = true;
                }
            }
        }
    }

    fn publish_auto_state(
        &mut self,
        cfg: &Config,
        enabled: bool,
        mode: &str,
        reason: &str,
        fg: win::ForegroundInfo,
        focus_name: String,
        priority: &str,
    ) {
        let (secondary, hybrid, e_core_mask, cppc_ranked, weak_mask, previous_power_auto) = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            (
                data.hardware.secondary_mask,
                data.hardware.hybrid,
                data.hardware.e_core_mask,
                data.hardware.cppc_ranked,
                data.hardware.weak_mask,
                data.auto_state.power_auto,
            )
        };
        let core_policy = if cfg.auto_cores && !self.background.is_empty() && mode == "GAMING" {
            if hybrid && e_core_mask != 0 {
                format!(
                    "Background → E-cores {}",
                    win::affinity_mask_string(e_core_mask)
                )
            } else if cppc_ranked && weak_mask != 0 {
                format!(
                    "Background → CPPC weak {}",
                    win::affinity_mask_string(weak_mask)
                )
            } else if secondary != 0 {
                format!("Background → SMT {}", win::affinity_mask_string(secondary))
            } else {
                "All cores shared".to_string()
            }
        } else {
            "All cores shared".to_string()
        };
        let mode_changed = self.last_auto_mode != mode;
        let decision = match mode {
            "GAMING" => "Fullscreen detected: boost focus, hold timer, high-performance plan on AC, protect the foreground.".to_string(),
            "FOCUS" => "Focus policy active; overlays stay light outside fullscreen.".to_string(),
            "IDLE" => "No eligible foreground app; overlays released.".to_string(),
            _ => "Auto-Pilot disabled.".to_string(),
        };
        {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.auto_state = AutoState {
                enabled,
                mode: mode.to_string(),
                reason: reason.to_string(),
                focus_pid: fg.pid,
                focus_name: focus_name.clone(),
                fullscreen: fg.fullscreen,
                focus_priority: priority.to_string(),
                focus_applied: self.foreground.is_some(),
                background_apps: self.background.len(),
                core_policy,
                timer_auto: if enabled {
                    self.timer_active && self.auto_timer_wanted
                } else {
                    false
                },
                power_auto: if enabled { previous_power_auto } else { false },
                game_dvr_suppressed: self.game_dvr_applied,
                game_dvr_status: if self.game_dvr_applied {
                    "background capture suppressed".to_string()
                } else if self.game_dvr_failed {
                    "unavailable in this token".to_string()
                } else {
                    "native user setting".to_string()
                },
                last_decision: decision.clone(),
            };
            data.foreground_pid = fg.pid;
            data.foreground_fullscreen = fg.fullscreen;
            data.foreground_title = if enabled && mode != "OFF" {
                fg.title.clone()
            } else {
                String::new()
            };
        }
        if mode_changed {
            self.last_auto_mode = mode.to_string();
            self.log(
                LogLevel::Info,
                "AUTO",
                format!("Mode {mode}: {reason}. {decision}"),
            );
        }
    }

    fn rules_tick(&mut self) {
        let cfg = self.config();
        if cfg.rules.is_empty() {
            if !self.rule_state.is_empty() {
                let pids: Vec<u32> = self.rule_state.keys().copied().collect();
                for pid in pids {
                    self.release_rule(pid, "rule set emptied");
                }
            }
            return;
        }

        let processes = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.processes.clone()
        };
        let foreground_pid = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.foreground_pid
        };

        let mut matched: HashMap<u32, (u64, String)> = HashMap::new();
        for p in processes.iter() {
            if p.protected || p.pid == unsafe { win::GetCurrentProcessId() } {
                continue;
            }
            if cfg.auto_pilot && cfg.auto_focus && p.pid == foreground_pid {
                continue;
            }
            if let Some(rule) = cfg
                .rules
                .iter()
                .filter(|r| r.enabled)
                .find(|r| r.matches(&p.name))
            {
                matched.insert(p.pid, (rule.id, rule.summary()));
            }
        }

        for (pid, (rule_id, summary)) in matched {
            let process = match processes.iter().find(|p| p.pid == pid) {
                Some(p) => p,
                None => continue,
            };
            let needs_apply = match self.rule_state.get(&pid) {
                Some(record) => {
                    record.rule_id != rule_id
                        || record.rule_summary != summary
                        || record.process_name != process.name
                        || record.last_applied.elapsed() >= Duration::from_secs(10)
                }
                None => true,
            };
            if !needs_apply {
                continue;
            }

            let rule = match cfg.rules.iter().find(|r| r.id == rule_id) {
                Some(r) => r,
                None => continue,
            };
            let patch = rule.patch();
            if patch.is_empty() {
                continue;
            }

            if self.background.contains_key(&pid) {
                self.release_background(pid, "manual rule takes precedence");
            }

            if let Some(record) = self.rule_state.get(&pid) {
                if record.process_name != process.name {
                    self.rule_state.remove(&pid);
                }
            }

            let captured = if let Some(record) = self.rule_state.get(&pid) {
                record.captured
            } else {
                match system::capture_process(pid) {
                    Some(c) => c,
                    None => continue,
                }
            };

            let result = system::apply_process(pid, &patch);
            let now = Instant::now();
            let first_apply = !self.rule_state.contains_key(&pid)
                || self
                    .rule_state
                    .get(&pid)
                    .map(|r| r.last_failed)
                    .unwrap_or(false);
            if result.changes.is_empty() {
                if first_apply {
                    self.log(
                        LogLevel::Warn,
                        "RULE",
                        format!(
                            "Rule '{}' could not tune {} (PID {pid}): {}",
                            rule.pattern,
                            process.name,
                            result.summary()
                        ),
                    );
                }
                self.rule_state.insert(
                    pid,
                    RuleRecord {
                        rule_id,
                        rule_summary: summary,
                        process_name: process.name.clone(),
                        captured,
                        last_applied: now,
                        last_failed: true,
                        restore_attempt_at: None,
                        restore_warned: false,
                        restore_attempts: 0,
                    },
                );
            } else {
                if first_apply {
                    self.log(
                        LogLevel::Good,
                        "RULE",
                        format!(
                            "Rule '{}' → {} (PID {pid}): {}.",
                            rule.pattern,
                            process.name,
                            result.changes.join(", ")
                        ),
                    );
                }
                if !result.ok() {
                    self.log(
                        LogLevel::Warn,
                        "RULE",
                        format!(
                            "Rule '{}' partially applied to {}: {}",
                            rule.pattern,
                            process.name,
                            result.errors.join("; ")
                        ),
                    );
                }
                let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                data.rule_hits = data.rule_hits.saturating_add(1);
                drop(data);
                self.rule_state.insert(
                    pid,
                    RuleRecord {
                        rule_id,
                        rule_summary: summary,
                        process_name: process.name.clone(),
                        captured,
                        last_applied: now,
                        last_failed: false,
                        restore_attempt_at: None,
                        restore_warned: false,
                        restore_attempts: 0,
                    },
                );
            }
        }

        let stale: Vec<u32> = self
            .rule_state
            .keys()
            .copied()
            .filter(|pid| !processes.iter().any(|p| p.pid == *pid))
            .collect();
        for pid in stale {
            self.release_rule(pid, "process no longer present");
        }

        let unmatched: Vec<u32> = self
            .rule_state
            .keys()
            .copied()
            .filter(|pid| {
                !cfg.rules.iter().filter(|r| r.enabled).any(|r| {
                    processes
                        .iter()
                        .any(|p| p.pid == *pid && r.matches(&p.name))
                })
            })
            .collect();
        for pid in unmatched {
            self.release_rule(pid, "rule disabled or no longer matching");
        }
    }

    fn release_rule(&mut self, pid: u32, reason: &str) {
        let Some(record) = self.rule_state.get(&pid) else {
            return;
        };
        let name = record.process_name.clone();
        let patch = record.captured.restore_patch();
        if !system::process_exists(pid) {
            self.rule_state.remove(&pid);
            return;
        }
        if patch.is_empty() {
            self.rule_state.remove(&pid);
            return;
        }
        if let Some(record) = self.rule_state.get(&pid) {
            if record
                .restore_attempt_at
                .map(|t| t.elapsed() < Duration::from_secs(5))
                .unwrap_or(false)
            {
                return;
            }
        }
        let result = system::apply_process(pid, &patch);
        if result.ok() {
            self.log(
                LogLevel::Info,
                "RULE",
                format!("Released {name} (PID {pid}): {reason}."),
            );
            self.rule_state.remove(&pid);
        } else {
            let warned = self
                .rule_state
                .get(&pid)
                .map(|r| r.restore_warned)
                .unwrap_or(false);
            if !warned {
                self.log(
                    LogLevel::Warn,
                    "RULE",
                    format!(
                        "Could not fully release {name} (PID {pid}) yet; will retry: {}",
                        result.summary()
                    ),
                );
            }
            if let Some(record) = self.rule_state.get_mut(&pid) {
                record.restore_attempt_at = Some(Instant::now());
                record.restore_warned = true;
                record.restore_attempts = record.restore_attempts.saturating_add(1);
            }
            if self
                .rule_state
                .get(&pid)
                .map(|r| r.restore_attempts >= 3)
                .unwrap_or(false)
            {
                self.log(
                    LogLevel::Warn,
                    "RULE",
                    format!("Giving up releasing {name} (PID {pid}) after repeated failures."),
                );
                self.rule_state.remove(&pid);
            }
        }
    }

    fn set_paused(&mut self, paused: bool) {
        if self.paused == paused {
            return;
        }
        self.paused = paused;
        PAUSED.store(paused, Ordering::SeqCst);
        {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.paused = paused;
        }
        if paused {
            self.set_awake(false);
            self.release_foreground("Automation paused");
            self.release_all_background("Automation paused");
            self.auto_timer_wanted = false;
            self.auto_power_wanted = false;
            self.latency_until = None;
            let cfg = self.config();
            self.game_dvr_attempt = None;
            self.sync_game_dvr(&cfg, false);
            {
                let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
                data.auto_state.mode = "PAUSED".to_string();
                data.auto_state.reason = "Automation is paused; monitoring continues.".to_string();
                data.auto_state.background_apps = 0;
                data.auto_state.timer_auto = false;
                data.auto_state.power_auto = false;
            }
            self.log(
                LogLevel::Warn,
                "GOV",
                "Automation paused. Auto-Pilot overlays released; manual rules stay applied.",
            );
        } else {
            self.next_rules = Instant::now();
            self.next_sample = Instant::now();
            self.next_foreground = Instant::now();
            self.log(LogLevel::Good, "GOV", "Automation resumed.");
        }
    }

    fn report_action(&mut self, label: &str, result: &system::ActionResult) {
        if result.ok() {
            self.log(
                LogLevel::Good,
                "ACTION",
                format!("{label}: {}.", result.changes.join(", ")),
            );
        } else {
            self.log(
                LogLevel::Error,
                "ACTION",
                format!("{label}: {}.", result.summary()),
            );
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.last_error = Some(result.summary());
        }
        self.next_sample = Instant::now();
    }

    fn set_error(&mut self, message: String) {
        self.log(LogLevel::Error, "ERR", message.clone());
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.last_error = Some(message);
    }

    #[inline]
    fn log(&self, level: LogLevel, target: &str, message: impl Into<String>) {
        log_to(&self.data, level, target, message.into());
    }

    fn mutate_config<F: FnOnce(&mut Config)>(&self, f: F) -> bool {
        let saved = {
            let mut guard = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard);
            config::save_config(&guard)
        };
        let ok = saved.is_ok();
        if let Err(e) = saved {
            self.log(
                LogLevel::Error,
                "CFG",
                format!("Could not save config: {e}"),
            );
        }
        ok
    }

    fn cleanup(&mut self) {
        let mut cleanup_errors: Vec<String> = Vec::new();
        self.set_awake(false);
        self.release_foreground("Governor shutting down");
        self.release_all_background("Governor shutting down");
        let pids: Vec<u32> = self.rule_state.keys().copied().collect();
        for pid in pids {
            self.release_rule(pid, "governor shutting down");
        }
        if let Some(record) = &self.foreground {
            cleanup_errors.push(format!(
                "foreground state for {} (PID {}) is still pending restore",
                record.name, record.pid
            ));
        }
        if !self.background.is_empty() {
            cleanup_errors.push(format!(
                "background state for {} process(es) is still pending restore",
                self.background.len()
            ));
        }
        if !self.rule_state.is_empty() {
            cleanup_errors.push(format!(
                "rule state for {} process(es) is still pending restore",
                self.rule_state.len()
            ));
        }
        let cfg = self.config();
        if let Some(backup) = cfg
            .tweaks_backup
            .clone()
            .or_else(|| self.tweaks_backup.clone())
        {
            match tweaks::restore(&backup) {
                Ok(()) => {
                    self.tweaks_backup = None;
                    self.applied_tweaks = (false, false, false);
                    self.mutate_config(|c| c.tweaks_backup = None);
                    self.log(
                        LogLevel::Info,
                        "TWEAK",
                        "Opt-in gaming profile restored on exit.",
                    );
                }
                Err(e) => {
                    self.log(
                        LogLevel::Warn,
                        "TWEAK",
                        format!("Opt-in gaming profile could not be restored on exit: {e}"),
                    );
                    cleanup_errors.push(format!("gaming tweaks restore failed: {e}"));
                }
            }
        }
        if let Some(backup) = cfg
            .appearance_backup
            .clone()
            .or_else(|| self.appearance_backup.clone())
        {
            match appearance::restore(&backup) {
                Ok(()) => {
                    self.appearance_active = false;
                    self.appearance_backup = None;
                    self.mutate_config(|c| c.appearance_backup = None);
                    self.log(
                        LogLevel::Info,
                        "UI",
                        "Reduced-motion profile restored on exit.",
                    );
                }
                Err(e) => {
                    self.log(
                        LogLevel::Warn,
                        "UI",
                        format!("Reduced-motion profile could not be restored on exit: {e}"),
                    );
                    cleanup_errors.push(format!("appearance restore failed: {e}"));
                }
            }
        }
        if let Some(backup) = cfg
            .pointer_precision_backup
            .clone()
            .or_else(|| self.mouse_backup.clone())
        {
            match input::restore(&backup) {
                Ok(()) => {
                    self.mouse_active = false;
                    self.mouse_backup = None;
                    self.mutate_config(|c| c.pointer_precision_backup = None);
                    self.log(
                        LogLevel::Info,
                        "INPUT",
                        "Enhance pointer precision restored on exit.",
                    );
                }
                Err(e) => {
                    self.log(
                        LogLevel::Warn,
                        "INPUT",
                        format!("Pointer precision profile could not be restored on exit: {e}"),
                    );
                    cleanup_errors.push(format!("pointer precision restore failed: {e}"));
                }
            }
        }
        if let Some(backup) = cfg
            .laptop_power_backup
            .clone()
            .or_else(|| self.laptop_backup.clone())
        {
            match laptop::restore_stability_profile(&backup) {
                Ok(()) => {
                    self.laptop_power_active = false;
                    self.laptop_backup = None;
                    self.mutate_config(|c| c.laptop_power_backup = None);
                    self.log(
                        LogLevel::Info,
                        "LAPTOP",
                        "Nitro V AC power profile restored on exit.",
                    );
                }
                Err(e) => {
                    self.log(
                        LogLevel::Warn,
                        "LAPTOP",
                        format!("Nitro V profile could not be restored on exit: {e}"),
                    );
                    cleanup_errors.push(format!("laptop profile restore failed: {e}"));
                }
            }
        }
        self.game_dvr_attempt = None;
        self.sync_game_dvr(&cfg, false);
        if self.timer_active {
            win::release_timer_resolution(5_000);
            self.timer_active = false;
            self.log(
                LogLevel::Info,
                "TIMER",
                "Timer resolution released on exit.",
            );
        }

        if let Some(backup) = cfg.power_restore_guid.clone() {
            let already_active = win::get_active_power_guid()
                .map(|g| win::guid_to_string(&g) == backup)
                .unwrap_or(false);
            if already_active || system::set_power_plan(&backup).is_ok() {
                self.log(
                    LogLevel::Info,
                    "POWER",
                    format!(
                        "Pre-overlay power plan is active on exit ({}).",
                        system::power_plan_name(&backup)
                    ),
                );
                self.mutate_config(|c| c.power_restore_guid = None);
            } else {
                self.log(
                    LogLevel::Warn,
                    "POWER",
                    format!(
                        "Pre-overlay power plan ({}) could not be restored on exit; it remains saved for the next launch.",
                        system::power_plan_name(&backup)
                    ),
                );
                cleanup_errors.push("power plan restore failed".into());
            }
        }
        if cleanup_errors.is_empty() {
            self.log(LogLevel::Info, "GOV", "Governor stopped cleanly.");
        } else {
            self.log(
                LogLevel::Warn,
                "GOV",
                format!(
                    "Governor stopped with incomplete cleanup: {}.",
                    cleanup_errors.join("; ")
                ),
            );
        }
    }
}

fn log_to(data: &Arc<Mutex<EngineData>>, level: LogLevel, target: &str, message: String) {
    let entry = LogEntry {
        time: Local::now().format("%H:%M:%S").to_string(),
        level,
        target: target.to_string(),
        message,
    };
    {
        let mut data = data.lock().unwrap_or_else(|e| e.into_inner());
        if data.logs.len() >= 800 {
            data.logs.pop_front();
        }
        if level == LogLevel::Error {
            data.last_error = Some(entry.message.clone());
        }
        data.logs.push_back(entry.clone());
    }
    config::append_log(&entry);
}

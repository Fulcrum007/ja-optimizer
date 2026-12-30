#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! JA Performance Suite 2.0 — a resident Windows performance governor.
//!
//! The rewrite replaces the original collection of one-shot registry and
//! service mutations with live, reversible process scheduling control.

mod app;
mod appcompat;
mod appearance;
mod config;
mod debloat_apps;
mod debloat_apps_data;
mod engine;
mod forensics;
mod input;
mod laptop;
mod legacy;
mod model;
mod system;
mod system_tweaks;
mod system_tweaks_data;
mod tray;
mod tweaks;
mod win;

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use eframe::egui;
use win::*;

static INSTANCE_MUTEX: AtomicIsize = AtomicIsize::new(0);
const WINDOW_TITLE: &str = "JA Performance Suite";
const INSTANCE_NAME: &str = "Local\\JA_Performance_Suite.Governor.v2";

fn main() -> Result<(), eframe::Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let force_hidden = args.iter().any(|a| a == "--hidden" || a == "--minimized");
    let relaunched = args.iter().any(|a| a == "--relaunch");
    let startup_launch = args.iter().any(|a| a == "--startup");
    // A logon/autostart launch must never get stuck behind a modal "already
    // running" dialog, and an elevated relaunch may race the old instance
    // releasing its mutex. Wait for the handshake when needed, then exit
    // quietly for background launches.
    let wait_ms = if relaunched { 30_000 } else { 0 };
    if !acquire_single_instance(wait_ms) {
        if !(force_hidden || relaunched || startup_launch) && !activate_existing_instance() {
            show_already_running();
        }
        return Ok(());
    }
    let (cfg, cfg_error) = config::load_config();
    // Never mutate startup registration from a default config produced by a
    // parse/read error; a damaged config file must not remove the user's
    // autostart entry.
    let startup_error = if cfg_error.is_none() {
        config::set_startup_from_config(&cfg)
    } else {
        None
    };

    let engine = match engine::EngineHandle::start(cfg.clone()) {
        Ok(engine) => engine,
        Err(err) => {
            let title = wide_null("JA Performance Suite");
            let text = wide_null(&format!("The governor could not start:\n\n{err}"));
            unsafe {
                MessageBoxW(
                    0,
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND,
                );
            }
            release_instance();
            return Ok(());
        }
    };
    if let Some(err) = cfg_error {
        engine.log(model::LogLevel::Error, "CFG", err);
    }
    if let Some(err) = startup_error {
        engine.log(model::LogLevel::Warn, "CFG", err);
    }

    let (tx_tray, rx_tray) = sync_channel::<tray::TrayAction>(32);
    let tray = tray::spawn(tx_tray);
    // An elevated relaunch is an explicit user action and must remain visible.
    // A logon launch may start hidden even if Explorer is still coming up; the
    // UI reveals itself if the tray does not become available shortly.
    let hidden = !relaunched && (force_hidden || cfg.start_hidden);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 880.0])
            .with_min_inner_size([1080.0, 850.0])
            .with_resizable(true)
            .with_title(WINDOW_TITLE)
            .with_icon(egui::IconData {
                rgba: include_bytes!("../assets/icon64.rgba").to_vec(),
                width: 64,
                height: 64,
            })
            .with_visible(!hidden),
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            app::configure(&cc.egui_ctx);
            Box::new(app::App::new(engine, tray, rx_tray, hidden))
        }),
    )
}

fn acquire_single_instance(wait_ms: u64) -> bool {
    let name = wide_null(INSTANCE_NAME);
    let deadline = std::time::Instant::now() + Duration::from_millis(wait_ms);
    loop {
        // CreateMutexW only sets ERROR_ALREADY_EXISTS when it already exists;
        // clear any stale thread-local error before checking it.
        unsafe { SetLastError(0) };
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle == 0 {
            // If the guard cannot be created, do not prevent startup.
            return true;
        }
        if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
            INSTANCE_MUTEX.store(handle, Ordering::SeqCst);
            return true;
        }
        unsafe {
            CloseHandle(handle);
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn show_already_running() {
    unsafe {
        let title = wide_null("JA Performance Suite");
        let text = wide_null(
            "JA Performance Suite is already running.\n\nOpen it from the notification area or close the existing instance first.",
        );
        MessageBoxW(
            0,
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
        );
    }
}

fn activate_existing_instance() -> bool {
    let title = wide_null(WINDOW_TITLE);
    let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if hwnd == 0 {
        return false;
    }
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
        SetForegroundWindow(hwnd);
    }
    true
}

pub(crate) fn release_instance() {
    let old = INSTANCE_MUTEX.swap(0, Ordering::SeqCst);
    if old != 0 {
        unsafe {
            CloseHandle(old);
        }
    }
}

pub(crate) fn launch_elevated() -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| format!("locate executable: {e}"))?;
    let operation = wide_null("runas");
    let file = wide_null(&exe.to_string_lossy());
    let params = wide_null("--relaunch");
    let result = unsafe {
        ShellExecuteW(
            0,
            operation.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(true)
    } else {
        let err = unsafe { GetLastError() };
        if err == 1223 {
            Ok(false)
        } else {
            Err(win32_error(err))
        }
    }
}

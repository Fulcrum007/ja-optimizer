//! Native notification-area icon and native hide/restore helpers.
//!
//! The icon is created before the main viewport is hidden. If Explorer is not
//! available and NIM_ADD fails, the caller keeps the window visible instead of
//! stranding the app with no way back.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::engine::PAUSED;
use crate::win::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    TogglePause,
    Exit,
}

static TRAY_SENDER: Mutex<Option<SyncSender<TrayAction>>> = Mutex::new(None);
static EFRAME_HWND: AtomicIsize = AtomicIsize::new(0);
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static TRAY_ONLINE: AtomicBool = AtomicBool::new(false);
static TRAY_NID: Mutex<Option<NOTIFYICONDATAW>> = Mutex::new(None);
static TRAY_LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
const TRAY_TIMER_ID: usize = 1;
const TRAY_RETRY_MS: u32 = 4_000;

unsafe fn app_icon() -> isize {
    let module = GetModuleHandleW(null());
    let icon = LoadIconW(module, APP_ICON_ID as *const u16);
    if icon != 0 {
        icon
    } else {
        LoadIconW(0, IDI_APPLICATION as *const u16)
    }
}

pub struct Tray {
    pub thread: Option<JoinHandle<()>>,
    pub hwnd: isize,
}

impl Tray {
    pub fn is_available(&self) -> bool {
        TRAY_ONLINE.load(Ordering::SeqCst)
    }

    pub fn retry(&self) {
        if self.hwnd != 0 {
            unsafe {
                let _ = PostMessageW(self.hwnd, WM_TRAY_RETRY, 0, 0);
            }
        }
    }

    pub fn last_error(&self) -> Option<String> {
        TRAY_LAST_ERROR.lock().ok().and_then(|slot| slot.clone())
    }
}

pub fn spawn(tx: SyncSender<TrayAction>) -> Tray {
    if let Ok(mut slot) = TRAY_SENDER.lock() {
        *slot = Some(tx);
    }
    let (init_tx, init_rx) = sync_channel::<isize>(1);
    let (ready_tx, ready_rx) = sync_channel::<()>(1);
    let handle = thread::Builder::new()
        .name("JA-Tray".into())
        .spawn(move || unsafe {
            let h_instance = GetModuleHandleW(null());
            let class_name = wide_null("JA_GOVERNOR_TRAY_CLASS");
            let window_name = wide_null("JA_GOVERNOR_TRAY");
            let taskbar_msg = RegisterWindowMessageW(wide_null("TaskbarCreated").as_ptr());
            TASKBAR_CREATED.store(taskbar_msg, Ordering::SeqCst);
            let wnd_class = WNDCLASSW {
                style: CS_DBLCLKS,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: h_instance,
                hIcon: app_icon(),
                hCursor: 0,
                hbrBackground: 0,
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            if RegisterClassW(&wnd_class) == 0 {
                eprintln!("[tray] RegisterClassW failed: {}", last_error_text());
                let _ = init_tx.send(0);
                return;
            }
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW as u32,
                class_name.as_ptr(),
                window_name.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                0,
                0,
                h_instance,
                null_mut(),
            );
            if hwnd == 0 {
                eprintln!("[tray] CreateWindowExW failed: {}", last_error_text());
                let _ = init_tx.send(0);
                let _ = ready_tx.send(());
                return;
            }
            TRAY_HWND.store(hwnd, Ordering::SeqCst);
            // Publish the window handle before contacting the shell so the UI
            // can always tear the tray thread down even if Explorer is slow.
            let _ = init_tx.send(hwnd);

            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAYICON;
            nid.hIcon = app_icon();
            let tip = "JA Performance Suite - Auto-Pilot resident governor";
            for (i, c) in tip.encode_utf16().take(127).enumerate() {
                nid.szTip[i] = c;
            }
            if let Ok(mut slot) = TRAY_NID.lock() {
                *slot = Some(nid);
            }

            // Try immediately, then keep retrying if Explorer is not ready or
            // the shell is still starting. The window stays alive either way.
            try_add_icon();
            SetTimer(hwnd, TRAY_TIMER_ID, TRAY_RETRY_MS, None);
            let _ = ready_tx.send(());

            let mut msg: MSG = zeroed();
            loop {
                let result = GetMessageW(&mut msg, 0, 0, 0);
                if result <= 0 {
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            kill_timer(hwnd, TRAY_TIMER_ID);
            remove_icon();
            if let Ok(mut slot) = TRAY_NID.lock() {
                *slot = None;
            }
            DestroyWindow(hwnd);
        })
        .ok();

    let hwnd = init_rx
        .recv_timeout(Duration::from_millis(2000))
        .unwrap_or(0);
    // Give the first icon registration a short chance to finish so startup
    // visibility reflects the real tray state. A timeout does not lose the
    // already-published window handle.
    let _ = ready_rx.recv_timeout(Duration::from_millis(2000));
    Tray {
        thread: handle,
        hwnd,
    }
}

unsafe fn kill_timer(hwnd: isize, id: usize) {
    if hwnd != 0 {
        let _ = KillTimer(hwnd, id);
    }
}

fn try_add_icon() {
    if TRAY_ONLINE.load(Ordering::SeqCst) {
        return;
    }
    let Ok(guard) = TRAY_NID.lock() else {
        return;
    };
    let Some(nid) = guard.as_ref() else {
        return;
    };
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, nid) } != 0;
    if added {
        TRAY_ONLINE.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = TRAY_LAST_ERROR.lock() {
            *slot = None;
        }
    } else {
        let error = last_error_text();
        eprintln!(
            "[tray] NIM_ADD failed: {} (cbSize={}, hwnd={}, icon={})",
            error, nid.cbSize, nid.hWnd, nid.hIcon
        );
        if let Ok(mut slot) = TRAY_LAST_ERROR.lock() {
            *slot = Some(error);
        }
        TRAY_ONLINE.store(false, Ordering::SeqCst);
    }
}

fn remove_icon() {
    if !TRAY_ONLINE.swap(false, Ordering::SeqCst) {
        return;
    }
    if let Ok(guard) = TRAY_NID.lock() {
        if let Some(nid) = guard.as_ref() {
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, nid);
            }
        }
    }
}

pub fn shutdown(tray: &mut Tray) {
    if let Ok(mut slot) = TRAY_SENDER.lock() {
        *slot = None;
    }
    let mut hwnd = tray.hwnd;
    if hwnd == 0 {
        for _ in 0..10 {
            hwnd = TRAY_HWND.load(Ordering::SeqCst);
            if hwnd != 0 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    if hwnd != 0 {
        unsafe {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            // If the window was already destroyed, WM_CLOSE cannot reach the
            // message loop. Target the thread queue directly so shutdown cannot
            // hang on JoinHandle::join and trigger Windows' "End process".
            let mut tid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut tid);
            if tid != 0 {
                let _ = PostThreadMessageW(tid, 0x0012 /* WM_QUIT */, 0, 0);
            }
        }
    }
    if let Some(handle) = tray.thread.take() {
        // If no window was ever created there is no message loop to wake; a
        // detached init-only thread must not hang application exit.
        if hwnd != 0 {
            let _ = handle.join();
        }
    }
}

fn push_action(action: TrayAction) {
    if let Ok(lock) = TRAY_SENDER.lock() {
        if let Some(sender) = lock.as_ref() {
            let _ = sender.try_send(action);
        }
    }
}

pub unsafe fn find_eframe_hwnd() -> isize {
    let cached = EFRAME_HWND.load(Ordering::Relaxed);
    if cached != 0 && IsWindow(cached) != 0 {
        return cached;
    }
    struct SearchCtx {
        pid: u32,
        title_match: isize,
        best: isize,
        best_area: i64,
    }
    unsafe extern "system" fn enum_proc(hwnd: isize, lparam: isize) -> i32 {
        let ctx = &mut *(lparam as *mut SearchCtx);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != ctx.pid {
            return 1;
        }
        let mut title = [0u16; 160];
        let n = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32).max(0) as usize;
        let title = String::from_utf16_lossy(&title[..n]);
        if title.to_ascii_lowercase().contains("ja performance suite") {
            ctx.title_match = hwnd;
            return 0;
        }
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut class = [0u16; 64];
        let cn = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
        let class = String::from_utf16_lossy(&class[..cn]);
        if class.contains("TRAY") || class == "IME" || class == "MSCTFIME UI" {
            return 1;
        }
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return 1;
        }
        let area = (rect.right - rect.left) as i64 * (rect.bottom - rect.top) as i64;
        if area > ctx.best_area {
            ctx.best_area = area;
            ctx.best = hwnd;
        }
        1
    }

    let mut search = SearchCtx {
        pid: GetCurrentProcessId(),
        title_match: 0,
        best: 0,
        best_area: 0,
    };
    EnumWindows(Some(enum_proc), &mut search as *mut _ as isize);
    let found = if search.title_match != 0 {
        search.title_match
    } else {
        search.best
    };
    if found != 0 {
        EFRAME_HWND.store(found, Ordering::Relaxed);
    }
    found
}

pub unsafe fn hide_to_tray(hwnd: isize) -> bool {
    if hwnd == 0 || IsWindow(hwnd) == 0 {
        return false;
    }
    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    SetWindowLongPtrW(
        hwnd,
        GWL_EXSTYLE,
        (ex | WS_EX_TOOLWINDOW) & !WS_EX_APPWINDOW,
    );
    ShowWindow(hwnd, SW_HIDE);
    SetWindowPos(
        hwnd,
        0,
        0,
        0,
        0,
        0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
    );
    true
}

pub unsafe fn restore_from_tray(hwnd: isize) {
    if hwnd == 0 || IsWindow(hwnd) == 0 {
        return;
    }
    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    SetWindowLongPtrW(
        hwnd,
        GWL_EXSTYLE,
        (ex | WS_EX_APPWINDOW) & !WS_EX_TOOLWINDOW,
    );
    SetWindowPos(
        hwnd,
        0,
        0,
        0,
        0,
        0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
    );
    if IsIconic(hwnd) != 0 {
        ShowWindow(hwnd, SW_RESTORE);
    } else {
        ShowWindow(hwnd, SW_SHOW);
    }
    SetForegroundWindow(hwnd);
}

pub unsafe fn show_main_window() {
    let hwnd = find_eframe_hwnd();
    if hwnd != 0 {
        restore_from_tray(hwnd);
    }
    push_action(TrayAction::Show);
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let taskbar_msg = TASKBAR_CREATED.load(Ordering::SeqCst);
    if taskbar_msg != 0 && msg == taskbar_msg {
        // Explorer restarted: the old icon is gone. Re-register it.
        TRAY_ONLINE.store(false, Ordering::SeqCst);
        try_add_icon();
        return 0;
    }
    match msg {
        WM_TIMER if wparam == TRAY_TIMER_ID => {
            try_add_icon();
            0
        }
        WM_TRAY_RETRY => {
            try_add_icon();
            0
        }
        WM_TRAYICON => {
            let event = lparam as u32;
            if event == WM_LBUTTONDBLCLK {
                show_main_window();
            } else if event == WM_RBUTTONUP {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt) == 0 {
                    return 0;
                }
                let hmenu = CreatePopupMenu();
                if hmenu == 0 {
                    return 0;
                }
                let open = wide_null("Open JA Performance Suite");
                let pause = wide_null(if PAUSED.load(Ordering::Relaxed) {
                    "Resume automation"
                } else {
                    "Pause automation"
                });
                let exit = wide_null("Exit governor");
                AppendMenuW(hmenu, MF_STRING, IDM_SHOW as usize, open.as_ptr());
                AppendMenuW(
                    hmenu,
                    MF_STRING
                        | if PAUSED.load(Ordering::Relaxed) {
                            MF_CHECKED
                        } else {
                            0
                        },
                    IDM_PAUSE as usize,
                    pause.as_ptr(),
                );
                AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                AppendMenuW(hmenu, MF_STRING, IDM_EXIT as usize, exit.as_ptr());
                SetForegroundWindow(hwnd);
                let cmd = TrackPopupMenuEx(
                    hmenu,
                    TPM_RETURNCMD | TPM_RIGHTBUTTON,
                    pt.x,
                    pt.y,
                    hwnd,
                    null(),
                );
                DestroyMenu(hmenu);
                PostMessageW(hwnd, WM_NULL, 0, 0);

                if cmd == IDM_SHOW as i32 {
                    show_main_window();
                } else if cmd == IDM_PAUSE as i32 {
                    push_action(TrayAction::TogglePause);
                } else if cmd == IDM_EXIT as i32 {
                    // The GUI thread owns teardown. Do not post WM_CLOSE to the
                    // main window: with "close to tray" enabled that would hide
                    // the app instead of exiting. The app polls this action
                    // even while its viewport is hidden.
                    push_action(TrayAction::Exit);
                }
            }
            0
        }
        WM_CLOSE => {
            // Remove the notification icon while its window handle is still
            // valid; deleting it after DestroyWindow can leave a ghost icon.
            remove_icon();
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

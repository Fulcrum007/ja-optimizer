//! Configuration, log file and startup registration.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use crate::model::{Config, LogEntry};

const APP_DIR: &str = "JA_Performance_Suite";
const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "JAPerformanceSuite";
const APPROVED_RUN_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const APPROVED_STARTUP_FOLDER_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";
const STARTUP_FOLDER: &str = "Microsoft\\Windows\\Start Menu\\Programs\\Startup";
const STARTUP_CACHE_TTL: Duration = Duration::from_secs(5);
static SAVE_BLOCKED: AtomicBool = AtomicBool::new(false);

/// A snapshot of every startup path this application may use.
///
/// Windows can keep a Run value in place while the user disables the item in
/// Settings/Task Manager. That disabled state lives under `StartupApproved` as
/// a 12-byte value whose first byte is odd when the entry is disabled, and the
/// Run value alone is therefore not enough to decide whether autostart works.
#[derive(Clone, Debug, Default)]
pub struct StartupStatus {
    pub registered_user: bool,
    pub registered_machine: bool,
    pub disabled_by_windows: bool,
    pub startup_folder_shortcuts: Vec<String>,
    pub startup_folder_disabled: Vec<String>,
    pub different_account: bool,
}

impl StartupStatus {
    fn startup_folder_effective(&self) -> bool {
        !self.startup_folder_shortcuts.is_empty()
            && self.startup_folder_disabled.len() < self.startup_folder_shortcuts.len()
    }

    /// True when at least one enabled startup path launches this executable:
    /// a matching Run entry not disabled in Startup Apps, or an enabled Startup
    /// folder shortcut.
    pub fn effective(&self) -> bool {
        ((self.registered_user || self.registered_machine) && !self.disabled_by_windows)
            || self.startup_folder_effective()
    }

    pub fn scope_label(&self) -> &'static str {
        if self.registered_machine {
            "all users"
        } else if self.registered_user {
            "current user"
        } else if self.startup_folder_effective() {
            "Startup folder"
        } else {
            "not registered"
        }
    }
}

static STARTUP_CACHE: OnceLock<Mutex<Option<(Instant, StartupStatus)>>> = OnceLock::new();

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."))
        });
    base.join(APP_DIR)
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn log_path() -> PathBuf {
    data_dir().join("session.log")
}

pub fn ensure_data_dir() -> Result<PathBuf, String> {
    let dir = data_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(dir)
}

pub fn load_config() -> (Config, Option<String>) {
    let path = config_path();
    match fs::read_to_string(&path) {
        Ok(text) => match parse_config_text(&text) {
            Ok(cfg) => (cfg, None),
            Err(e) => {
                // Keep the unreadable file for forensic recovery and refuse to
                // overwrite it during this session.
                SAVE_BLOCKED.store(true, Ordering::SeqCst);
                let backup = path.with_file_name(format!(
                    "config.json.invalid-{}",
                    chrono::Local::now().format("%Y%m%d-%H%M%S")
                ));
                let preserved = fs::copy(&path, &backup);
                let note = match &preserved {
                    Ok(_) => format!("preserved as {}", backup.display()),
                    Err(copy_err) => format!("could not preserve a copy: {copy_err}"),
                };
                (
                    Config::default(),
                    Some(format!(
                        "Config parse failed ({}): {e}; {note}. Saving is disabled until the file is repaired or removed.",
                        path.display()
                    )),
                )
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Config::default(), None),
        Err(e) => {
            SAVE_BLOCKED.store(true, Ordering::SeqCst);
            (
                Config::default(),
                Some(format!(
                    "Config read failed: {e}. Saving is disabled until the file is readable."
                )),
            )
        }
    }
}

fn parse_config_text(text: &str) -> Result<Config, serde_json::Error> {
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
}

pub fn save_config(cfg: &Config) -> Result<(), String> {
    if SAVE_BLOCKED.load(Ordering::SeqCst) {
        return Err(
            "saving is disabled because the existing config file could not be read; repair or remove config.json and restart".into(),
        );
    }
    ensure_data_dir()?;
    let path = config_path();
    let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_private(&path, &text).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn append_log(entry: &LogEntry) {
    if ensure_data_dir().is_err() {
        return;
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
    {
        let _ = writeln!(file, "{}", entry.line());
    }
}

pub fn clear_log_file() {
    let _ = fs::write(log_path(), b"");
}

pub fn startup_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    // --startup identifies a logon launch (used to suppress duplicate-instance
    // dialogs) without forcing a hidden window. Visibility follows the saved
    // "Start hidden" preference.
    Some(format!("\"{}\" --startup", exe.display()))
}

fn run_value(hive: isize) -> Option<String> {
    RegKey::predef(hive)
        .open_subkey_with_flags(RUN_KEY, KEY_READ)
        .ok()
        .and_then(|key| key.get_value::<String, _>(RUN_VALUE).ok())
}

fn approved_bytes_disabled(bytes: &[u8]) -> bool {
    bytes.first().map(|b| b & 1 != 0).unwrap_or(false)
}

fn approved_disabled(hive: isize, key_path: &str, value: &str) -> bool {
    RegKey::predef(hive)
        .open_subkey_with_flags(key_path, KEY_READ)
        .ok()
        .and_then(|key| key.get_raw_value(value).ok())
        .map(|raw| approved_bytes_disabled(&raw.bytes))
        .unwrap_or(false)
}

fn clear_approved_for_hive(hive: isize, key_path: &str, names: &[String]) -> Result<(), String> {
    if names.is_empty() {
        return Ok(());
    }
    let root = RegKey::predef(hive);
    let key = match root.open_subkey_with_flags(key_path, KEY_WRITE) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("open StartupApproved key: {e}")),
    };
    for name in names {
        match key.delete_value(name) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("re-enable startup item {name}: {e}")),
        }
    }
    Ok(())
}

fn startup_folder() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(appdata).join(STARTUP_FOLDER))
}

/// True when `bytes` contains the full executable path as ASCII or UTF-16LE
/// text. Requiring the full path prevents an old Startup-folder shortcut that
/// still points at a moved/deleted copy from being mistaken for this one.
fn bytes_reference_path(bytes: &[u8], path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let ascii = path.as_bytes();
    if ascii.len() <= bytes.len()
        && bytes
            .windows(ascii.len())
            .any(|window| window.eq_ignore_ascii_case(ascii))
    {
        return true;
    }
    for candidate in [
        path.to_string(),
        path.to_ascii_lowercase(),
        path.to_ascii_uppercase(),
    ] {
        let utf16: Vec<u8> = candidate
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        if utf16.len() <= bytes.len() && bytes.windows(utf16.len()).any(|w| w == utf16) {
            return true;
        }
    }
    false
}

fn startup_folder_entries() -> Vec<(String, bool)> {
    let Some(dir) = startup_folder() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let Some(exe_path) = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_lnk = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if !is_lnk {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if !bytes_reference_path(&bytes, &exe_path) {
            continue;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        let disabled = approved_disabled(HKEY_CURRENT_USER, APPROVED_STARTUP_FOLDER_KEY, &name)
            || approved_disabled(HKEY_LOCAL_MACHINE, APPROVED_STARTUP_FOLDER_KEY, &name);
        found.push((name, disabled));
    }
    found
}

fn compute_startup_status() -> StartupStatus {
    let expected = startup_command().unwrap_or_default();
    let user = run_value(HKEY_CURRENT_USER);
    let machine = run_value(HKEY_LOCAL_MACHINE);
    let registered_user = !expected.is_empty() && user.as_deref() == Some(expected.as_str());
    let registered_machine = !expected.is_empty() && machine.as_deref() == Some(expected.as_str());
    let any_run_entry = user.is_some() || machine.is_some();
    let disabled_by_windows = any_run_entry
        && (approved_disabled(HKEY_CURRENT_USER, APPROVED_RUN_KEY, RUN_VALUE)
            || approved_disabled(HKEY_LOCAL_MACHINE, APPROVED_RUN_KEY, RUN_VALUE));
    let different_account = crate::win::is_elevated() && !crate::win::shell_user_is_current();
    let entries = if different_account {
        Vec::new()
    } else {
        startup_folder_entries()
    };
    let mut startup_folder_shortcuts = Vec::new();
    let mut startup_folder_disabled = Vec::new();
    for (name, disabled) in entries {
        if disabled {
            startup_folder_disabled.push(name.clone());
        }
        startup_folder_shortcuts.push(name);
    }
    StartupStatus {
        registered_user,
        registered_machine,
        disabled_by_windows,
        startup_folder_shortcuts,
        startup_folder_disabled,
        different_account,
    }
}

pub fn startup_status() -> StartupStatus {
    let cache = STARTUP_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, status)) = guard.as_ref() {
        if at.elapsed() < STARTUP_CACHE_TTL {
            return status.clone();
        }
    }
    let status = compute_startup_status();
    *guard = Some((Instant::now(), status.clone()));
    status
}

fn invalidate_startup_cache() {
    if let Some(cache) = STARTUP_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
}

pub fn set_start_with_windows(enabled: bool) -> Result<(), String> {
    let result = if enabled {
        enable_startup()
    } else {
        disable_startup()
    };
    invalidate_startup_cache();
    result
}

fn enable_startup() -> Result<(), String> {
    let cmd = startup_command().ok_or("cannot locate executable")?;
    let different_account = crate::win::is_elevated() && !crate::win::shell_user_is_current();
    if !different_account {
        // If the user already has a Startup folder shortcut for this
        // executable, re-enable that shortcut instead of creating a second
        // Run entry that would launch the app twice.
        let folder_names: Vec<String> = startup_folder_entries()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        if !folder_names.is_empty() {
            clear_approved_for_hive(
                HKEY_CURRENT_USER,
                APPROVED_STARTUP_FOLDER_KEY,
                &folder_names,
            )?;
            let _ = clear_approved_for_hive(
                HKEY_LOCAL_MACHINE,
                APPROVED_STARTUP_FOLDER_KEY,
                &folder_names,
            );
            return Ok(());
        }
    }
    // HKCU belongs to the elevated token's account. When UAC was satisfied with
    // different credentials that is not the desktop user, so use the
    // machine-wide Run key so the signed-in user still gets autostart.
    let target_hive = if different_account {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let scope = if different_account {
        "machine-wide"
    } else {
        "current-user"
    };
    let root = RegKey::predef(target_hive);
    let (key, _) = root
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("open {scope} Run key: {e}"))?;
    key.set_value(RUN_VALUE, &cmd)
        .map_err(|e| format!("set startup value: {e}"))?;
    // Keep exactly one Run entry for this executable. Clean the other hive
    // when it is writable; failure to do so is not fatal.
    let other_hive = if target_hive == HKEY_LOCAL_MACHINE {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    if let Ok(other) = RegKey::predef(other_hive).open_subkey_with_flags(RUN_KEY, KEY_WRITE) {
        let _ = other.delete_value(RUN_VALUE);
    }

    // Re-enable the item if Task Manager/Settings previously disabled it.
    let names = vec![RUN_VALUE.to_string()];
    match target_hive {
        HKEY_LOCAL_MACHINE => {
            let _ = clear_approved_for_hive(HKEY_LOCAL_MACHINE, APPROVED_RUN_KEY, &names);
            let _ = clear_approved_for_hive(HKEY_CURRENT_USER, APPROVED_RUN_KEY, &names);
        }
        _ => clear_approved_for_hive(HKEY_CURRENT_USER, APPROVED_RUN_KEY, &names)?,
    }

    Ok(())
}

fn disable_startup() -> Result<(), String> {
    let mut errors = Vec::new();
    let different_account = crate::win::is_elevated() && !crate::win::shell_user_is_current();
    for (hive, label) in [
        (HKEY_CURRENT_USER, "current-user"),
        (HKEY_LOCAL_MACHINE, "machine-wide"),
    ] {
        if run_value(hive).is_none() {
            continue;
        }
        let result = RegKey::predef(hive)
            .open_subkey_with_flags(RUN_KEY, KEY_WRITE)
            .and_then(|key| key.delete_value(RUN_VALUE));
        match result {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("remove {label} startup value: {e}")),
        }
    }
    let names = vec![RUN_VALUE.to_string()];
    let _ = clear_approved_for_hive(HKEY_CURRENT_USER, APPROVED_RUN_KEY, &names);
    let _ = clear_approved_for_hive(HKEY_LOCAL_MACHINE, APPROVED_RUN_KEY, &names);
    if !different_account {
        let shortcuts: Vec<String> = startup_folder_entries()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let _ = clear_approved_for_hive(HKEY_CURRENT_USER, APPROVED_STARTUP_FOLDER_KEY, &shortcuts);
        let _ =
            clear_approved_for_hive(HKEY_LOCAL_MACHINE, APPROVED_STARTUP_FOLDER_KEY, &shortcuts);
        for name in shortcuts {
            let Some(dir) = startup_folder() else {
                break;
            };
            let path = dir.join(&name);
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    errors.push(format!("remove Startup folder shortcut {name}: {e}"));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Reconciles the registry with the persisted preference at launch. Returns an
/// error string instead of silently ignoring a failed repair.
pub fn set_startup_from_config(cfg: &Config) -> Option<String> {
    if cfg.start_with_windows {
        let status = startup_status();
        let disabled_by_windows =
            status.disabled_by_windows || !status.startup_folder_disabled.is_empty();
        // Respect a Startup Apps disable: only a missing/stale registration is
        // repaired at launch. Re-enabling a disabled item is an explicit user
        // action through the Manual page checkbox.
        if !status.effective() && !disabled_by_windows {
            if let Err(e) = set_start_with_windows(true) {
                return Some(format!("Could not repair startup entry: {e}"));
            }
        }
    }
    None
}

pub fn open_data_dir() {
    if ensure_data_dir().is_ok() {
        let _ = std::process::Command::new("explorer.exe")
            .arg(data_dir())
            .spawn();
    }
}

pub fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    crate::win::replace_file(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        std::io::Error::other(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_write_replaces_existing_file() {
        let dir =
            std::env::temp_dir().join(format!("ja-optimizer-write-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        write_private(&path, "first").unwrap();
        write_private(&path, "second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_approval_flags_parse() {
        assert!(!approved_bytes_disabled(&[
            0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]));
        assert!(approved_bytes_disabled(&[
            0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]));
        assert!(!approved_bytes_disabled(&[0x06]));
        assert!(!approved_bytes_disabled(&[]));
    }

    #[test]
    fn shortcut_target_detection_handles_ascii_and_utf16() {
        let path = r"C:\Apps\ja-optimizer.exe";
        let ascii = format!("foo {path} bar");
        assert!(bytes_reference_path(ascii.as_bytes(), path));
        let utf16: Vec<u8> = path
            .to_ascii_uppercase()
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert!(bytes_reference_path(&utf16, path));
        assert!(!bytes_reference_path(b"other.exe", path));
        assert!(!bytes_reference_path(br"C:\Old\ja-optimizer.exe", path));
    }

    #[test]
    fn startup_command_quotes_executable() {
        let command = startup_command().expect("current executable");
        assert!(command.starts_with('"'));
        assert!(command.ends_with("\" --startup"));
    }

    #[test]
    fn config_parser_accepts_utf8_bom() {
        let text = format!(
            "\u{feff}{}",
            serde_json::to_string(&Config::default()).unwrap()
        );
        assert!(parse_config_text(&text).is_ok());
    }
}

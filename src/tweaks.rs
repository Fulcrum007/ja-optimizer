//! Opt-in, documented Windows gaming tweaks.
//!
//! These are deliberately separate from Auto-Pilot: they write HKLM, need
//! administrator rights and some need a reboot. Every value is snapshotted and
//! restored exactly. No service, VBS/HVCI, TDR or event-log change is made.

use winreg::enums::{
    RegType, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_QWORD, REG_SZ,
};
use winreg::{RegKey, RegValue};

use crate::model::{Config, RegSnapshotValue, TweaksBackup};

const PRIORITY_CONTROL: &str = "SYSTEM\\CurrentControlSet\\Control\\PriorityControl";
const MMCSS_GAMES: &str =
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games";
const GRAPHICS_DRIVERS: &str = "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers";
const TCP_INTERFACES: &str = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";

fn reg_type(v: u32) -> RegType {
    match v {
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        7 => REG_MULTI_SZ,
        11 => REG_QWORD,
        _ => REG_BINARY,
    }
}

fn open_write(path: &str) -> Result<RegKey, String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_WRITE) {
        return Ok(key);
    }
    hklm.create_subkey(path)
        .map(|(key, _)| key)
        .map_err(|e| format!("open HKLM\\{path}: {e}"))
}

fn snapshot(path: &str, name: &str) -> RegSnapshotValue {
    let raw = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ)
        .ok()
        .and_then(|key| key.get_raw_value(name).ok());
    RegSnapshotValue {
        path: path.to_string(),
        name: name.to_string(),
        bytes: raw.as_ref().map(|v| v.bytes.clone()),
        vtype: raw.as_ref().map(|v| v.vtype.clone() as u32).unwrap_or(0),
    }
}

fn set_dword(path: &str, name: &str, value: u32) -> Result<(), String> {
    let key = open_write(path)?;
    key.set_value(name, &value)
        .map_err(|e| format!("write HKLM\\{path}\\{name}: {e}"))
}

fn set_string(path: &str, name: &str, value: &str) -> Result<(), String> {
    let key = open_write(path)?;
    key.set_value(name, &value.to_string())
        .map_err(|e| format!("write HKLM\\{path}\\{name}: {e}"))
}

fn write_scheduler() -> Result<Vec<RegSnapshotValue>, String> {
    let mut backup = vec![
        snapshot(PRIORITY_CONTROL, "Win32PrioritySeparation"),
        snapshot(MMCSS_GAMES, "Affinity"),
        snapshot(MMCSS_GAMES, "Background Only"),
        snapshot(MMCSS_GAMES, "Clock Rate"),
        snapshot(MMCSS_GAMES, "GPU Priority"),
        snapshot(MMCSS_GAMES, "Priority"),
        snapshot(MMCSS_GAMES, "Scheduling Category"),
        snapshot(MMCSS_GAMES, "SFIO Priority"),
    ];
    let result = (|| {
        set_dword(PRIORITY_CONTROL, "Win32PrioritySeparation", 0x26)?;
        set_dword(MMCSS_GAMES, "Affinity", 0)?;
        set_string(MMCSS_GAMES, "Background Only", "False")?;
        set_dword(MMCSS_GAMES, "Clock Rate", 10000)?;
        set_dword(MMCSS_GAMES, "GPU Priority", 8)?;
        set_dword(MMCSS_GAMES, "Priority", 6)?;
        set_string(MMCSS_GAMES, "Scheduling Category", "High")?;
        set_string(MMCSS_GAMES, "SFIO Priority", "High")?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = restore_values(&backup);
        return Err(e);
    }
    backup.shrink_to_fit();
    Ok(backup)
}

fn write_hags() -> Result<Vec<RegSnapshotValue>, String> {
    let backup = vec![snapshot(GRAPHICS_DRIVERS, "HwSchMode")];
    if let Err(e) = set_dword(GRAPHICS_DRIVERS, "HwSchMode", 2) {
        let _ = restore_values(&backup);
        return Err(e);
    }
    Ok(backup)
}

fn write_nic() -> Result<Vec<RegSnapshotValue>, String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = hklm
        .open_subkey_with_flags(TCP_INTERFACES, KEY_READ)
        .map_err(|e| format!("open TCP interfaces: {e}"))?;
    let mut backup = Vec::new();
    for name in root.enum_keys().flatten() {
        let path = format!("{TCP_INTERFACES}\\{name}");
        backup.push(snapshot(&path, "TcpAckFrequency"));
        backup.push(snapshot(&path, "TCPNoDelay"));
    }
    if backup.is_empty() {
        return Err("no TCP interfaces found".into());
    }
    for name in root.enum_keys().flatten() {
        let path = format!("{TCP_INTERFACES}\\{name}");
        if let Err(e) =
            set_dword(&path, "TcpAckFrequency", 1).and_then(|_| set_dword(&path, "TCPNoDelay", 1))
        {
            let _ = restore_values(&backup);
            return Err(e);
        }
    }
    Ok(backup)
}

pub fn apply_selected(cfg: &Config) -> Result<TweaksBackup, String> {
    let mut backup = TweaksBackup::default();
    if cfg.gaming_scheduler {
        backup.scheduler = Some(write_scheduler()?);
    }
    if cfg.gaming_hags {
        match write_hags() {
            Ok(values) => backup.hags = Some(values),
            Err(e) => {
                let _ = restore(&backup);
                return Err(e);
            }
        }
    }
    if cfg.gaming_nic {
        match write_nic() {
            Ok(values) => backup.nic = Some(values),
            Err(e) => {
                let _ = restore(&backup);
                return Err(e);
            }
        }
    }
    Ok(backup)
}

pub fn restore(backup: &TweaksBackup) -> Result<(), String> {
    let mut values = Vec::new();
    if let Some(v) = &backup.scheduler {
        values.extend(v.iter().cloned());
    }
    if let Some(v) = &backup.hags {
        values.extend(v.iter().cloned());
    }
    if let Some(v) = &backup.nic {
        values.extend(v.iter().cloned());
    }
    restore_values(&values)
}

pub fn restore_values(values: &[RegSnapshotValue]) -> Result<(), String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for value in values {
        match &value.bytes {
            Some(bytes) => {
                let key = hklm
                    .open_subkey_with_flags(&value.path, KEY_WRITE)
                    .or_else(|_| hklm.create_subkey(&value.path).map(|(key, _)| key))
                    .map_err(|e| format!("open HKLM\\{}: {e}", value.path))?;
                let raw = RegValue {
                    bytes: bytes.clone(),
                    vtype: reg_type(value.vtype),
                };
                key.set_raw_value(&value.name, &raw)
                    .map_err(|e| format!("restore HKLM\\{}\\{}: {e}", value.path, value.name))?;
            }
            None => {
                if let Ok(key) = hklm.open_subkey_with_flags(&value.path, KEY_WRITE) {
                    match key.delete_value(&value.name) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(format!(
                                "restore HKLM\\{}\\{}: {e}",
                                value.path, value.name
                            ))
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tweak_backup_roundtrips_json() {
        let backup = TweaksBackup {
            scheduler: Some(vec![RegSnapshotValue {
                path: PRIORITY_CONTROL.into(),
                name: "Win32PrioritySeparation".into(),
                bytes: Some(vec![2, 0, 0, 0]),
                vtype: 4,
            }]),
            ..TweaksBackup::default()
        };
        let json = serde_json::to_string(&backup).unwrap();
        let back: TweaksBackup = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.scheduler.as_ref().unwrap()[0].name,
            "Win32PrioritySeparation"
        );
    }
}

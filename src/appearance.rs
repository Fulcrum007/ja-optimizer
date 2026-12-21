//! Per-user reduced-motion profile.
//!
//! Windows exposes the Performance Options dialog as HKCU registry values.
//! This module snapshots the exact raw values, writes a conservative
//! reduced-motion/instant-menu preset, and restores the snapshot. It never
//! touches HKLM, services, security features or another user's profile.

use winreg::enums::{
    RegType, HKEY_CURRENT_USER, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD,
    REG_SZ,
};
use winreg::{RegKey, RegValue};

use crate::model::{AppearanceBackup, AppearanceValue};
use crate::win;

const VALUES: [(&str, &str); 10] = [
    ("Control Panel\\Desktop", "MenuShowDelay"),
    ("Control Panel\\Desktop", "DragFullWindows"),
    ("Control Panel\\Mouse", "MouseHoverTime"),
    ("Control Panel\\Desktop\\WindowMetrics", "MinAnimate"),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "TaskbarAnimations",
    ),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "ListviewAlphaSelect",
    ),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "ListviewShadow",
    ),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "IconsOnly",
    ),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects",
        "VisualFXSetting",
    ),
    (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        "EnableTransparency",
    ),
];

pub(crate) fn snapshot_for(values_spec: &[(&str, &str)]) -> AppearanceBackup {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut values = Vec::new();
    for (path, name) in values_spec {
        let raw = hkcu
            .open_subkey_with_flags(*path, winreg::enums::KEY_READ)
            .ok()
            .and_then(|key| key.get_raw_value(*name).ok());
        values.push(AppearanceValue {
            path: (*path).to_string(),
            name: (*name).to_string(),
            bytes: raw.as_ref().map(|v| v.bytes.clone()),
            vtype: raw.as_ref().map(|v| v.vtype.clone() as u32).unwrap_or(0),
        });
    }
    AppearanceBackup { values }
}

fn snapshot() -> AppearanceBackup {
    snapshot_for(&VALUES)
}

fn write_preset() -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let open_write = |path: &str| -> Result<RegKey, String> {
        if let Ok(key) = hkcu.open_subkey_with_flags(path, winreg::enums::KEY_WRITE) {
            return Ok(key);
        }
        hkcu.create_subkey(path)
            .map(|(key, _)| key)
            .map_err(|e| format!("open {path}: {e}"))
    };
    let set_string = |path: &str, name: &str, value: &str| -> Result<(), String> {
        let key = open_write(path)?;
        key.set_value(name, &value.to_string())
            .map_err(|e| format!("write {path}\\{name}: {e}"))
    };
    let set_dword = |path: &str, name: &str, value: u32| -> Result<(), String> {
        let key = open_write(path)?;
        key.set_value(name, &value)
            .map_err(|e| format!("write {path}\\{name}: {e}"))
    };

    set_string("Control Panel\\Desktop", "MenuShowDelay", "0")?;
    set_string("Control Panel\\Desktop", "DragFullWindows", "1")?;
    set_string("Control Panel\\Mouse", "MouseHoverTime", "0")?;
    set_string("Control Panel\\Desktop\\WindowMetrics", "MinAnimate", "0")?;
    let advanced = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
    set_dword(advanced, "TaskbarAnimations", 0)?;
    set_dword(advanced, "ListviewAlphaSelect", 0)?;
    set_dword(advanced, "IconsOnly", 0)?;
    set_dword(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects",
        "VisualFXSetting",
        3,
    )?;
    set_dword(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        "EnableTransparency",
        0,
    )?;
    win::broadcast_setting_change("VisualEffects");
    win::broadcast_setting_change("WindowMetrics");
    win::broadcast_setting_change("ImmersiveColorSet");
    Ok(())
}

pub fn current_values() -> Vec<(&'static str, String)> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let read = |path: &str, name: &str| -> String {
        hkcu.open_subkey_with_flags(path, winreg::enums::KEY_READ)
            .ok()
            .and_then(|key| key.get_raw_value(name).ok())
            .map(|raw| match raw.vtype {
                REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
                    let words: Vec<u16> = raw
                        .bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .take_while(|c| *c != 0)
                        .collect();
                    String::from_utf16_lossy(&words)
                }
                REG_DWORD if raw.bytes.len() >= 4 => {
                    u32::from_ne_bytes([raw.bytes[0], raw.bytes[1], raw.bytes[2], raw.bytes[3]])
                        .to_string()
                }
                _ => format!("{:?}", raw.bytes),
            })
            .unwrap_or_else(|| "not set".into())
    };
    vec![
        (
            "MenuShowDelay",
            read("Control Panel\\Desktop", "MenuShowDelay"),
        ),
        (
            "MouseHoverTime",
            read("Control Panel\\Mouse", "MouseHoverTime"),
        ),
        (
            "MinAnimate",
            read("Control Panel\\Desktop\\WindowMetrics", "MinAnimate"),
        ),
        (
            "TaskbarAnimations",
            read(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
                "TaskbarAnimations",
            ),
        ),
        (
            "ListviewAlphaSelect",
            read(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
                "ListviewAlphaSelect",
            ),
        ),
        (
            "VisualFXSetting",
            read(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects",
                "VisualFXSetting",
            ),
        ),
        (
            "EnableTransparency",
            read(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                "EnableTransparency",
            ),
        ),
    ]
}

pub fn apply_reduced_motion() -> Result<AppearanceBackup, String> {
    let backup = snapshot();
    if let Err(e) = write_preset() {
        let _ = restore(&backup);
        return Err(e);
    }
    Ok(backup)
}

pub fn reapply_reduced_motion() -> Result<(), String> {
    write_preset()
}

pub fn restore(backup: &AppearanceBackup) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for value in &backup.values {
        match &value.bytes {
            Some(bytes) => {
                let key = hkcu
                    .open_subkey_with_flags(&value.path, winreg::enums::KEY_WRITE)
                    .or_else(|_| hkcu.create_subkey(&value.path).map(|(key, _)| key))
                    .map_err(|e| format!("open {}: {e}", value.path))?;
                let vtype: RegType = match value.vtype {
                    1 => REG_SZ,
                    2 => REG_EXPAND_SZ,
                    3 => REG_BINARY,
                    4 => REG_DWORD,
                    7 => REG_MULTI_SZ,
                    11 => REG_QWORD,
                    _ => REG_BINARY,
                };
                let raw = RegValue {
                    bytes: bytes.clone(),
                    vtype,
                };
                key.set_raw_value(&value.name, &raw)
                    .map_err(|e| format!("restore {}\\{}: {e}", value.path, value.name))?;
            }
            None => {
                if let Ok(key) = hkcu.open_subkey_with_flags(&value.path, winreg::enums::KEY_WRITE)
                {
                    match key.delete_value(&value.name) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(format!("restore {}\\{}: {e}", value.path, value.name))
                        }
                    }
                }
            }
        }
    }
    win::broadcast_setting_change("VisualEffects");
    win::broadcast_setting_change("WindowMetrics");
    win::broadcast_setting_change("ImmersiveColorSet");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_backup_roundtrips_json() {
        let backup = AppearanceBackup {
            values: vec![AppearanceValue {
                path: "Control Panel\\Desktop".into(),
                name: "MenuShowDelay".into(),
                bytes: Some(vec![b'0', 0, 0, 0]),
                vtype: 1,
            }],
        };
        let json = serde_json::to_string(&backup).unwrap();
        let back: AppearanceBackup = serde_json::from_str(&json).unwrap();
        assert_eq!(back.values[0].name, "MenuShowDelay");
        assert_eq!(back.values[0].bytes.as_ref().unwrap().len(), 4);
    }
}

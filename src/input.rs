//! Per-user pointer settings that are separate from the visual profile.
//!
//! "Enhance pointer precision" is Windows mouse acceleration. Disabling it is a
//! common raw-input preference for games; the exact three HKCU strings are
//! snapshotted and restored, and the change is applied live with
//! `SystemParametersInfo`.

use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
use winreg::RegKey;

use crate::appearance;
use crate::model::AppearanceBackup;
use crate::win;

const VALUES: [(&str, &str); 3] = [
    ("Control Panel\\Mouse", "MouseSpeed"),
    ("Control Panel\\Mouse", "MouseThreshold1"),
    ("Control Panel\\Mouse", "MouseThreshold2"),
];
const DEFAULT_SETTINGS: (i32, i32, i32) = (6, 10, 1);

fn write_preset() -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags("Control Panel\\Mouse", KEY_WRITE)
        .or_else(|_| {
            hkcu.create_subkey("Control Panel\\Mouse")
                .map(|(key, _)| key)
        })
        .map_err(|e| format!("open Control Panel\\Mouse: {e}"))?;
    for (name, value) in [
        ("MouseSpeed", "0"),
        ("MouseThreshold1", "0"),
        ("MouseThreshold2", "0"),
    ] {
        key.set_value(name, &value.to_string())
            .map_err(|e| format!("write Mouse\\{name}: {e}"))?;
    }
    Ok(())
}

fn registry_settings() -> (i32, i32, i32) {
    let read = |name: &str| -> Option<i32> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Control Panel\\Mouse", winreg::enums::KEY_READ)
            .ok()
            .and_then(|key| key.get_value::<String, _>(name).ok())
            .and_then(|value| value.parse::<i32>().ok())
    };
    (
        read("MouseThreshold1").unwrap_or(DEFAULT_SETTINGS.0),
        read("MouseThreshold2").unwrap_or(DEFAULT_SETTINGS.1),
        read("MouseSpeed").unwrap_or(DEFAULT_SETTINGS.2),
    )
}

fn apply_live() {
    let (threshold1, threshold2, speed) = registry_settings();
    let _ = win::set_mouse_settings(threshold1, threshold2, speed);
}

pub fn apply_pointer_precision_off() -> Result<AppearanceBackup, String> {
    let backup = appearance::snapshot_for(&VALUES);
    if let Err(e) = write_preset() {
        let _ = appearance::restore(&backup);
        return Err(e);
    }
    apply_live();
    Ok(backup)
}

pub fn reapply_pointer_precision_off() -> Result<(), String> {
    write_preset()?;
    apply_live();
    Ok(())
}

pub fn restore(backup: &AppearanceBackup) -> Result<(), String> {
    appearance::restore(backup)?;
    apply_live();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_targets_are_the_three_acceleration_values() {
        assert_eq!(VALUES.len(), 3);
        assert!(VALUES
            .iter()
            .all(|(path, _)| *path == "Control Panel\\Mouse"));
    }
}

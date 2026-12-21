//! Per-user Windows app settings that are outside Auto-Pilot.
//!
//! These values live in HKCU and affect the next launch of an executable:
//! - DirectX GPU preference (`UserGpuPreferences`)
//! - Disable fullscreen optimizations (`AppCompatFlags\Layers`)
//!
//! The app records the exact pre-change value so a later reset can restore it,
//! while preserving unrelated directives in the same registry string.

use winreg::enums::{
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_QWORD, REG_SZ,
};
use winreg::{RegKey, RegValue};

use crate::model::RegSnapshotValue;

const GPU_KEY: &str = r"Software\Microsoft\DirectX\UserGpuPreferences";
const LAYERS_KEY: &str = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
const GPU_PREFIX: &str = "GpuPreference=";
const FULLSCREEN_OPT_TOKEN: &str = "DISABLEDXMAXIMIZEDWINDOWEDMODE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuPreference {
    Auto,
    PowerSaving,
    HighPerformance,
}

impl GpuPreference {
    pub fn label(self) -> &'static str {
        match self {
            GpuPreference::Auto => "Let Windows decide",
            GpuPreference::PowerSaving => "Power saving",
            GpuPreference::HighPerformance => "High performance",
        }
    }

    fn code(self) -> Option<u32> {
        match self {
            GpuPreference::Auto => None,
            GpuPreference::PowerSaving => Some(1),
            GpuPreference::HighPerformance => Some(2),
        }
    }
}

fn read_string(key_path: &str, name: &str) -> Option<String> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(key_path, KEY_READ)
        .ok()
        .and_then(|key| key.get_value::<String, _>(name).ok())
}

fn record_backup(backup: &mut Vec<RegSnapshotValue>, key_path: &str, name: &str) {
    if backup.iter().any(|entry| {
        entry.path.eq_ignore_ascii_case(key_path) && entry.name.eq_ignore_ascii_case(name)
    }) {
        return;
    }
    let raw = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(key_path, KEY_READ)
        .ok()
        .and_then(|key| key.get_raw_value(name).ok());
    backup.push(RegSnapshotValue {
        path: key_path.to_string(),
        name: name.to_string(),
        bytes: raw.as_ref().map(|value| value.bytes.clone()),
        vtype: raw
            .as_ref()
            .map(|value| value.vtype.clone() as u32)
            .unwrap_or(0),
    });
}

fn write_or_delete(key_path: &str, name: &str, value: Option<String>) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    match value {
        Some(text) => {
            let (key, _) = hkcu
                .create_subkey(key_path)
                .map_err(|e| format!("open HKCU\\{key_path}: {e}"))?;
            key.set_value(name, &text)
                .map_err(|e| format!("write HKCU\\{key_path}\\{name}: {e}"))
        }
        None => {
            let Ok(key) = hkcu.open_subkey_with_flags(key_path, KEY_WRITE) else {
                return Ok(());
            };
            match key.delete_value(name) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("delete HKCU\\{key_path}\\{name}: {e}")),
            }
        }
    }
}

fn with_gpu_preference(raw: &str, preference: GpuPreference) -> Option<String> {
    let parts: Vec<&str> = raw
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with(GPU_PREFIX))
        .collect();
    if let Some(code) = preference.code() {
        // Rebuild with the requested directive first while retaining every
        // unrelated directive that Windows or the user may have stored.
        let mut rebuilt = vec![format!("GpuPreference={code}")];
        rebuilt.extend(parts.into_iter().map(str::to_string));
        return Some(format!("{};", rebuilt.join(";")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("{};", parts.join(";")))
    }
}

fn with_fullscreen_optimizations(raw: &str, disabled: bool) -> Option<String> {
    let mut tokens: Vec<String> = raw
        .split_whitespace()
        .filter(|token| !token.eq_ignore_ascii_case(FULLSCREEN_OPT_TOKEN))
        .map(str::to_string)
        .collect();
    if disabled {
        if !tokens.iter().any(|token| token == "~") {
            tokens.insert(0, "~".into());
        }
        tokens.push(FULLSCREEN_OPT_TOKEN.into());
    }
    if tokens.is_empty() || (tokens.len() == 1 && tokens[0] == "~") {
        None
    } else {
        Some(tokens.join(" "))
    }
}

pub fn gpu_preference_for(exe_path: &str) -> GpuPreference {
    let raw = read_string(GPU_KEY, exe_path).unwrap_or_default();
    for token in raw.split(';') {
        let token = token.trim();
        let Some(value) = token.strip_prefix(GPU_PREFIX) else {
            continue;
        };
        match value.trim() {
            "1" => return GpuPreference::PowerSaving,
            "2" => return GpuPreference::HighPerformance,
            _ => {}
        }
    }
    GpuPreference::Auto
}

pub fn set_gpu_preference(
    exe_path: &str,
    preference: GpuPreference,
    backup: &mut Vec<RegSnapshotValue>,
) -> Result<(), String> {
    record_backup(backup, GPU_KEY, exe_path);
    let raw = read_string(GPU_KEY, exe_path).unwrap_or_default();
    write_or_delete(GPU_KEY, exe_path, with_gpu_preference(&raw, preference))
}

pub fn fullscreen_optimizations_disabled(exe_path: &str) -> bool {
    read_string(LAYERS_KEY, exe_path)
        .map(|raw| {
            raw.split_whitespace()
                .any(|token| token.eq_ignore_ascii_case(FULLSCREEN_OPT_TOKEN))
        })
        .unwrap_or(false)
}

pub fn set_fullscreen_optimizations(
    exe_path: &str,
    disabled: bool,
    backup: &mut Vec<RegSnapshotValue>,
) -> Result<(), String> {
    record_backup(backup, LAYERS_KEY, exe_path);
    let raw = read_string(LAYERS_KEY, exe_path).unwrap_or_default();
    write_or_delete(
        LAYERS_KEY,
        exe_path,
        with_fullscreen_optimizations(&raw, disabled),
    )
}

fn reg_type(value: u32) -> winreg::enums::RegType {
    match value {
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        7 => REG_MULTI_SZ,
        11 => REG_QWORD,
        _ => REG_BINARY,
    }
}

fn restore_value(value: &RegSnapshotValue) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    match &value.bytes {
        Some(bytes) => {
            let key = hkcu
                .open_subkey_with_flags(&value.path, KEY_WRITE)
                .or_else(|_| hkcu.create_subkey(&value.path).map(|(key, _)| key))
                .map_err(|e| format!("open HKCU\\{}: {e}", value.path))?;
            let raw = RegValue {
                bytes: bytes.clone(),
                vtype: reg_type(value.vtype),
            };
            key.set_raw_value(&value.name, &raw)
                .map_err(|e| format!("restore HKCU\\{}\\{}: {e}", value.path, value.name))
        }
        None => write_or_delete(&value.path, &value.name, None),
    }
}

/// Restores the exact values recorded before the first change for `exe_path`.
/// When no backup exists, only this app's directives are removed; unrelated
/// compatibility or GPU directives are preserved.
pub fn restore_for_exe(exe_path: &str, backup: &mut Vec<RegSnapshotValue>) -> Result<(), String> {
    let matching: Vec<RegSnapshotValue> = backup
        .iter()
        .filter(|entry| {
            entry.name.eq_ignore_ascii_case(exe_path)
                && (entry.path.eq_ignore_ascii_case(GPU_KEY)
                    || entry.path.eq_ignore_ascii_case(LAYERS_KEY))
        })
        .cloned()
        .collect();
    if matching.is_empty() {
        let gpu_raw = read_string(GPU_KEY, exe_path).unwrap_or_default();
        write_or_delete(
            GPU_KEY,
            exe_path,
            with_gpu_preference(&gpu_raw, GpuPreference::Auto),
        )?;
        let layers_raw = read_string(LAYERS_KEY, exe_path).unwrap_or_default();
        write_or_delete(
            LAYERS_KEY,
            exe_path,
            with_fullscreen_optimizations(&layers_raw, false),
        )?;
    } else {
        for entry in &matching {
            restore_value(entry)?;
        }
        backup.retain(|entry| {
            !(entry.name.eq_ignore_ascii_case(exe_path)
                && (entry.path.eq_ignore_ascii_case(GPU_KEY)
                    || entry.path.eq_ignore_ascii_case(LAYERS_KEY)))
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_preference_preserves_other_directives() {
        let raw = "GpuPreference=1;SwapEffectUpgradeEnable=1;";
        assert_eq!(
            with_gpu_preference(raw, GpuPreference::HighPerformance).as_deref(),
            Some("GpuPreference=2;SwapEffectUpgradeEnable=1;")
        );
        assert_eq!(
            with_gpu_preference(raw, GpuPreference::Auto).as_deref(),
            Some("SwapEffectUpgradeEnable=1;")
        );
        assert_eq!(
            with_gpu_preference("GpuPreference=2;", GpuPreference::Auto),
            None
        );
    }

    #[test]
    fn fullscreen_optimizations_preserve_other_layers() {
        assert_eq!(
            with_fullscreen_optimizations("~ WIN8RTM HIGHDPIAWARE", true).as_deref(),
            Some("~ WIN8RTM HIGHDPIAWARE DISABLEDXMAXIMIZEDWINDOWEDMODE")
        );
        assert_eq!(
            with_fullscreen_optimizations("~ DISABLEDXMAXIMIZEDWINDOWEDMODE HIGHDPIAWARE", false)
                .as_deref(),
            Some("~ HIGHDPIAWARE")
        );
        assert_eq!(
            with_fullscreen_optimizations("~ DISABLEDXMAXIMIZEDWINDOWEDMODE", false),
            None
        );
    }
}

//! Data-driven Windows debloat/system tweaks.
//!
//! The feature catalogue is generated from Win11Debloat (MIT, Raphire) and is
//! intentionally manual/opt-in. Every value changed here is recorded first so
//! "Revert all" can restore the exact pre-change state.

use winreg::enums::*;
use winreg::{RegKey, RegValue};

use crate::model::LegacyValueBackup;
use crate::system_tweaks_data::{Hive, TweakOp, TweakValue, FEATURES};
pub use crate::system_tweaks_data::{TweakFeature, CATEGORIES};

pub fn features() -> &'static [TweakFeature] {
    FEATURES
}

pub fn feature(id: &str) -> Option<&'static TweakFeature> {
    FEATURES.iter().find(|feature| feature.id == id)
}

pub fn needs_admin(feature: &TweakFeature) -> bool {
    feature
        .ops
        .iter()
        .any(|op| matches!(op.hive, Hive::Hklm | Hive::Hkcr | Hive::Hku))
}

pub fn current_build() -> u32 {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .ok()
        .and_then(|key| key.get_value::<String, _>("CurrentBuildNumber").ok())
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

pub fn supported(feature: &TweakFeature, build: u32) -> bool {
    if build == 0 {
        return true;
    }
    if let Some(min) = feature.min_build {
        if build < min {
            return false;
        }
    }
    if let Some(max) = feature.max_build {
        if build > max {
            return false;
        }
    }
    true
}

fn hive_root(hive: Hive) -> RegKey {
    match hive {
        Hive::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
        Hive::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
        Hive::Hkcr => RegKey::predef(HKEY_CLASSES_ROOT),
        Hive::Hku => RegKey::predef(HKEY_USERS),
    }
}

fn hive_label(hive: Hive) -> &'static str {
    match hive {
        Hive::Hkcu => "HKCU",
        Hive::Hklm => "HKLM",
        Hive::Hkcr => "HKCR",
        Hive::Hku => "HKU",
    }
}

fn hive_from_label(label: &str) -> Option<Hive> {
    match label {
        "HKCU" => Some(Hive::Hkcu),
        "HKLM" => Some(Hive::Hklm),
        "HKCR" => Some(Hive::Hkcr),
        "HKU" => Some(Hive::Hku),
        _ => None,
    }
}

fn raw_reg_type(value: u32) -> winreg::enums::RegType {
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

fn read_raw(hive: Hive, path: &str, name: &str) -> Option<RegValue> {
    hive_root(hive)
        .open_subkey_with_flags(path, KEY_READ)
        .ok()
        .and_then(|key| key.get_raw_value(name).ok())
}

fn op_matches(op: &TweakOp) -> bool {
    match read_raw(op.hive, op.path, op.name) {
        Some(raw) => match &op.value {
            TweakValue::Delete => false,
            TweakValue::Raw { vtype, bytes } => {
                raw.vtype.clone() as u32 == *vtype && raw.bytes.as_slice() == *bytes
            }
        },
        None => matches!(op.value, TweakValue::Delete),
    }
}

pub fn is_applied(feature: &TweakFeature) -> bool {
    !feature.ops.is_empty() && feature.ops.iter().all(op_matches)
}

fn write_raw(hive: Hive, path: &str, name: &str, vtype: u32, bytes: &[u8]) -> Result<(), String> {
    let root = hive_root(hive);
    let (key, _) = root
        .create_subkey(path)
        .map_err(|e| format!("open {}\\{path}: {e}", hive_label(hive)))?;
    let raw = RegValue {
        bytes: bytes.to_vec(),
        vtype: raw_reg_type(vtype),
    };
    key.set_raw_value(name, &raw)
        .map_err(|e| format!("write {}\\{path}\\{name}: {e}", hive_label(hive)))
}

fn delete_value(hive: Hive, path: &str, name: &str) -> Result<(), String> {
    let root = hive_root(hive);
    match root.open_subkey_with_flags(path, KEY_WRITE) {
        Ok(key) => match key.delete_value(name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("delete {}\\{path}\\{name}: {e}", hive_label(hive))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("open {}\\{path}: {e}", hive_label(hive))),
    }
}

fn apply_op(op: &TweakOp) -> Result<(), String> {
    match &op.value {
        TweakValue::Delete => delete_value(op.hive, op.path, op.name),
        TweakValue::Raw { vtype, bytes } => write_raw(op.hive, op.path, op.name, *vtype, bytes),
    }
}

fn record_original(backup: &mut Vec<LegacyValueBackup>, op: &TweakOp) {
    let hive = hive_label(op.hive);
    if backup
        .iter()
        .any(|entry| entry.hive == hive && entry.path == op.path && entry.name == op.name)
    {
        return;
    }
    let raw = read_raw(op.hive, op.path, op.name);
    backup.push(LegacyValueBackup {
        hive: hive.to_string(),
        path: op.path.to_string(),
        name: op.name.to_string(),
        bytes: raw.as_ref().map(|value| value.bytes.clone()),
        vtype: raw
            .as_ref()
            .map(|value| value.vtype.clone() as u32)
            .unwrap_or(0),
    });
}

fn restore_entry(entry: &LegacyValueBackup) -> Result<(), String> {
    let hive =
        hive_from_label(&entry.hive).ok_or_else(|| format!("unknown hive {}", entry.hive))?;
    match &entry.bytes {
        Some(bytes) => write_raw(hive, &entry.path, &entry.name, entry.vtype, bytes),
        None => delete_value(hive, &entry.path, &entry.name),
    }
}

/// Records the original values for every operation of one feature.
pub fn record_originals(feature: &TweakFeature, backup: &mut Vec<LegacyValueBackup>) {
    for op in feature.ops {
        record_original(backup, op);
    }
}

/// Applies one feature, recording original values before the first write.
pub fn apply_feature(
    feature: &TweakFeature,
    backup: &mut Vec<LegacyValueBackup>,
) -> Result<usize, String> {
    let mut errors = Vec::new();
    let mut written = 0usize;
    for op in feature.ops {
        record_original(backup, op);
        match apply_op(op) {
            Ok(()) => written += 1,
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(written)
    } else {
        Err(errors.join("; "))
    }
}

/// Restores every saved original value and removes successfully restored
/// entries from the backup list. Failed entries stay for a later retry.
pub fn restore_backups(backup: &mut Vec<LegacyValueBackup>) -> (usize, Vec<String>) {
    let mut restored = 0usize;
    let mut errors = Vec::new();
    let mut index = 0usize;
    while index < backup.len() {
        match restore_entry(&backup[index]) {
            Ok(()) => {
                backup.remove(index);
                restored += 1;
            }
            Err(e) => {
                errors.push(e);
                index += 1;
            }
        }
    }
    (restored, errors)
}

/// Applies the upstream undo .reg operations when no exact backup exists.
pub fn apply_undo_ops(feature: &TweakFeature) -> Result<usize, String> {
    let mut errors = Vec::new();
    let mut written = 0usize;
    for op in feature.undo_ops {
        match apply_op(op) {
            Ok(()) => written += 1,
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(written)
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_is_consistent() {
        let mut ids = HashSet::new();
        for feature in features() {
            assert!(ids.insert(feature.id), "duplicate feature {}", feature.id);
            assert!(!feature.ops.is_empty(), "feature {} has no ops", feature.id);
            assert!(
                CATEGORIES.iter().any(|(name, _)| *name == feature.category),
                "feature {} uses unknown category {}",
                feature.id,
                feature.category
            );
        }
        assert!(ids.len() >= 90);
    }
}

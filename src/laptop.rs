// ===========================================================================
// File: src/laptop.rs
// ===========================================================================
//! Acer Nitro V stability guard.

use std::os::windows::process::CommandExt;
use std::process::Command;

use chrono::Local;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::model::{
    CrashEvent, CrashReport, GpuInfo, LaptopInfo, LaptopPowerBackup, PowerValueBackup,
};
use crate::win::{self, CREATE_NO_WINDOW, GUID};

const BALANCED_PLAN: GUID = GUID {
    data1: 0x381b4222,
    data2: 0xf694,
    data3: 0x41f0,
    data4: [0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e],
};

const SUB_PROCESSOR: GUID = GUID {
    data1: 0x54533251,
    data2: 0x82be,
    data3: 0x4824,
    data4: [0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00],
};

const EPP: GUID = GUID {
    data1: 0x3668d466,
    data2: 0x4f4d,
    data3: 0x434b,
    data4: [0xa7, 0x33, 0x46, 0x10, 0x91, 0x7a, 0x05, 0x32],
};

const PERF_BOOST_MODE: GUID = GUID {
    data1: 0xbe337238,
    data2: 0x0d82,
    data3: 0x4146,
    data4: [0xa9, 0x60, 0x4f, 0x37, 0x49, 0xd4, 0x70, 0xc7],
};

const CORE_PARKING_MIN: GUID = GUID {
    data1: 0x0cc5b647,
    data2: 0xc1df,
    data3: 0x4637,
    data4: [0x89, 0x1a, 0xde, 0xc3, 0x5c, 0x31, 0x85, 0x83],
};

const CORE_PARKING_MAX: GUID = GUID {
    data1: 0xea062031,
    data2: 0x0e34,
    data3: 0x4ff1,
    data4: [0x9b, 0x6d, 0xeb, 0x10, 0x59, 0x33, 0x40, 0x28],
};

const SUB_PCIEXPRESS: GUID = GUID {
    data1: 0x501a4d13,
    data2: 0x42af,
    data3: 0x4429,
    data4: [0x9f, 0xd1, 0xa8, 0x21, 0x8c, 0x26, 0x8e, 0x20],
};

const ASPM: GUID = GUID {
    data1: 0xee12f906,
    data2: 0xd277,
    data3: 0x404b,
    data4: [0xb6, 0xda, 0xe5, 0xfa, 0x1a, 0x57, 0x6d, 0xf5],
};

struct SettingSpec {
    subgroup: GUID,
    setting: GUID,
    name: &'static str,
    target: u32,
}

const PROFILE: [SettingSpec; 5] = [
    SettingSpec {
        subgroup: SUB_PROCESSOR,
        setting: EPP,
        name: "EPP",
        target: 50,
    },
    SettingSpec {
        subgroup: SUB_PROCESSOR,
        setting: PERF_BOOST_MODE,
        name: "Boost mode",
        target: 4,
    },
    SettingSpec {
        subgroup: SUB_PROCESSOR,
        setting: CORE_PARKING_MIN,
        name: "Core parking min",
        target: 10,
    },
    SettingSpec {
        subgroup: SUB_PROCESSOR,
        setting: CORE_PARKING_MAX,
        name: "Core parking max",
        target: 100,
    },
    SettingSpec {
        subgroup: SUB_PCIEXPRESS,
        setting: ASPM,
        name: "PCIe ASPM",
        target: 0,
    },
];

fn reg_string(key: &RegKey, name: &str) -> String {
    key.get_value::<String, _>(name).unwrap_or_default()
}

fn service_installed(name: &str) -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            format!("SYSTEM\\CurrentControlSet\\Services\\{name}"),
            KEY_READ,
        )
        .is_ok()
}

pub fn detect() -> LaptopInfo {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let bios = hklm
        .open_subkey_with_flags("HARDWARE\\DESCRIPTION\\System\\BIOS", KEY_READ)
        .ok();
    let (manufacturer, model, bios_version, bios_date) = if let Some(key) = bios {
        (
            reg_string(&key, "SystemManufacturer"),
            reg_string(&key, "SystemProductName"),
            reg_string(&key, "BIOSVersion"),
            reg_string(&key, "BIOSReleaseDate"),
        )
    } else {
        (String::new(), String::new(), String::new(), String::new())
    };

    let cpu = win::cpu_name();
    let mut ram_mb = 0u64;
    unsafe {
        let mut status: win::MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<win::MEMORYSTATUSEX>() as u32;
        if win::GlobalMemoryStatusEx(&mut status) != 0 {
            ram_mb = status.ullTotalPhys / 1024 / 1024;
        }
    }

    let mut gpus = Vec::new();
    let display_class =
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    if let Ok(root) = hklm.open_subkey_with_flags(display_class, KEY_READ) {
        for name in root.enum_keys().flatten() {
            if name.len() != 4 || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ) {
                let desc = reg_string(&key, "DriverDesc");
                if desc.is_empty() {
                    continue;
                }
                if !gpus.iter().any(|g: &GpuInfo| g.name == desc) {
                    gpus.push(GpuInfo {
                        name: desc,
                        driver_version: reg_string(&key, "DriverVersion"),
                        driver_date: reg_string(&key, "DriverDate"),
                    });
                }
            }
        }
    }

    let is_acer = manufacturer.to_ascii_lowercase().contains("acer");
    let is_nitro_v = is_nitro_model(&manufacturer, &model);

    LaptopInfo {
        manufacturer,
        model,
        bios_version,
        bios_date,
        cpu,
        ram_mb,
        gpus,
        battery_present: win::battery_present(),
        ac_online: win::on_ac_power(),
        is_acer,
        is_nitro_v,
        nitro_sense_installed: service_installed("NitroSenseService"),
        acer_care_installed: service_installed("AcerCareService"),
        windows_build: crate::model::default_windows_build(),
    }
}

fn is_nitro_model(manufacturer: &str, model: &str) -> bool {
    let manufacturer = manufacturer.to_ascii_lowercase();
    let model = model.to_ascii_lowercase();
    manufacturer.contains("acer") && (model.contains("anv15") || model.contains("nitro v"))
}

pub fn apply_stability_profile() -> Result<(LaptopPowerBackup, Vec<String>), String> {
    let original = win::get_active_power_guid().ok_or("active power plan unavailable")?;
    win::set_active_power_guid(&BALANCED_PLAN)
        .map_err(|e| format!("activate Balanced plan: {e}"))?;

    let mut backup = LaptopPowerBackup {
        original_plan: win::guid_to_string(&original),
        target_plan: win::guid_to_string(&BALANCED_PLAN),
        values: Vec::new(),
    };
    let mut changes = Vec::new();

    for spec in &PROFILE {
        let mut current = 0u32;
        let read = unsafe {
            win::PowerReadACValueIndex(
                0,
                &BALANCED_PLAN,
                &spec.subgroup,
                &spec.setting,
                &mut current,
            )
        };
        if read != 0 {
            continue;
        }
        backup.values.push(PowerValueBackup {
            subgroup: win::guid_to_string(&spec.subgroup),
            setting: win::guid_to_string(&spec.setting),
            ac: Some(current),
        });
        let write = unsafe {
            win::PowerWriteACValueIndex(
                0,
                &BALANCED_PLAN,
                &spec.subgroup,
                &spec.setting,
                spec.target,
            )
        };
        if write != 0 {
            let _ = restore_stability_profile(&backup);
            return Err(format!(
                "write {} failed: {}",
                spec.name,
                win::win32_error(write)
            ));
        }
        changes.push(format!("{} {}→{}", spec.name, current, spec.target));
    }

    if changes.is_empty() {
        let _ = restore_stability_profile(&backup);
        return Err(
            "none of the supported AC power settings are exposed by this firmware/driver".into(),
        );
    }
    win::set_active_power_guid(&BALANCED_PLAN).map_err(|e| format!("commit Balanced plan: {e}"))?;
    Ok((backup, changes))
}

pub fn reapply_stability_profile(backup: &LaptopPowerBackup) -> Result<Vec<String>, String> {
    win::set_active_power_guid(&BALANCED_PLAN)
        .map_err(|e| format!("activate Balanced plan: {e}"))?;
    let mut changes = Vec::new();
    for spec in &PROFILE {
        let result = unsafe {
            win::PowerWriteACValueIndex(
                0,
                &BALANCED_PLAN,
                &spec.subgroup,
                &spec.setting,
                spec.target,
            )
        };
        if result != 0 {
            return Err(format!(
                "reapply {} failed: {}",
                spec.name,
                win::win32_error(result)
            ));
        }
        changes.push(format!("{}={}", spec.name, spec.target));
    }
    let _ = backup;
    Ok(changes)
}

pub fn restore_stability_profile(backup: &LaptopPowerBackup) -> Result<(), String> {
    let target = win::guid_from_string(&backup.target_plan).ok_or("invalid target plan GUID")?;
    for value in &backup.values {
        let Some(ac) = value.ac else { continue };
        let Some(subgroup) = win::guid_from_string(&value.subgroup) else {
            continue;
        };
        let Some(setting) = win::guid_from_string(&value.setting) else {
            continue;
        };
        let result = unsafe { win::PowerWriteACValueIndex(0, &target, &subgroup, &setting, ac) };
        if result != 0 {
            return Err(format!(
                "restore power value failed: {}",
                win::win32_error(result)
            ));
        }
    }
    if let Some(original) = win::guid_from_string(&backup.original_plan) {
        win::set_active_power_guid(&original)?;
    }
    Ok(())
}

pub fn scan_crashes() -> CrashReport {
    let query = "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) \
        or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=17 or EventID=18 or EventID=19)) \
        or (Provider[@Name='Display'] and EventID=4101) \
        or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) \
        or (Provider[@Name='disk'] and (EventID=7 or EventID=51)) \
        or (Provider[@Name='stornvme'] and EventID=129) \
        or (Provider[@Name='Ntfs'] and EventID=55) \
        or (Provider[@Name='nvlddmkm'] and (EventID=13 or EventID=14 or EventID=153))]]";

    let query_arg = format!("/q:{query}");
    let output = Command::new("wevtutil")
        .args(["qe", "System", &query_arg, "/f:text", "/c:30", "/rd:true"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_events(&text)
        }
        Ok(out) => CrashReport {
            scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            error: Some(format!(
                "wevtutil failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            ..CrashReport::default()
        },
        Err(e) => CrashReport {
            scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            error: Some(format!("could not run wevtutil: {e}")),
            ..CrashReport::default()
        },
    }
}

fn parse_events(text: &str) -> CrashReport {
    let mut report = CrashReport {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        ..CrashReport::default()
    };
    report.events.reserve(32);

    for block in text.split("Event[").skip(1) {
        let mut source = String::new();
        let mut time = String::new();
        let mut id = 0u32;
        let mut description = String::new();
        let mut in_description = false;

        for line in block.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("Source:") {
                source = value.trim().to_string();
            } else if let Some(value) = trimmed.strip_prefix("Date:") {
                time = value.trim().to_string();
            } else if let Some(value) = trimmed.strip_prefix("Event ID:") {
                id = value.trim().parse().unwrap_or(0);
            } else if let Some(desc_val) = trimmed.strip_prefix("Description:") {
                in_description = true;
                description.clear();
                description.push_str(desc_val.trim());
            } else if in_description && !trimmed.is_empty() {
                if !description.is_empty() {
                    description.push(' ');
                }
                description.push_str(trimmed);
            } else if trimmed.is_empty() {
                in_description = false;
            }
        }
        if source.is_empty() && id == 0 {
            continue;
        }
        let cat = category(&source, id);
        if let Some((_, count)) = report.counts.iter_mut().find(|(name, _)| name == cat) {
            *count += 1;
        } else {
            report.counts.push((cat.to_string(), 1));
        }
        report.events.push(CrashEvent {
            time,
            source,
            id,
            summary: shorten(&description, 220),
        });
    }
    report
}

fn category(source: &str, id: u32) -> &'static str {
    if source.contains("Kernel-Power") && id == 41 {
        "Unexpected shutdown (Kernel-Power 41)"
    } else if source.contains("WHEA") {
        "Hardware error (WHEA)"
    } else if source == "Display" && id == 4101 {
        "GPU reset (Display 4101)"
    } else if source.contains("WER-SystemErrorReporting") || id == 1001 {
        "Bugcheck / blue screen"
    } else if source.contains("nvlddmkm") {
        "NVIDIA driver error"
    } else {
        "Storage / other error"
    }
}

fn shorten(text: &str, limit: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= limit {
        text
    } else {
        let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

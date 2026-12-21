//! Evidence-driven diagnosis: event logs, WER reports and binary minidumps.
//!
//! The old `detective_chiyo` scanner proved the useful parts of this idea:
//! Application 1000/1002, System 41/1001/4101/WHEA, WER archives and MDMP
//! streams. This module ports those parsers without `regex`/`windows` crates,
//! fixes the Event 1001 field handling and turns the evidence into a policy
//! recommendation instead of a raw Markdown dump for offline review.

use std::collections::HashMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration as StdDuration, SystemTime};

use chrono::{DateTime, Duration, Local, Utc};

use crate::model::HardwareInfo;
use crate::win::CREATE_NO_WINDOW;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Category {
    Hardware,
    Power,
    Storage,
    Memory,
    Gpu,
    Dpc,
    #[default]
    AppCrash,
    AppHang,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Hardware => "Hardware / firmware",
            Category::Power => "Power rail / abrupt reset",
            Category::Storage => "Storage / filesystem",
            Category::Memory => "Memory / page fault",
            Category::Gpu => "GPU driver / TDR",
            Category::Dpc => "DPC / ISR latency",
            Category::AppCrash => "Application crash",
            Category::AppHang => "Application hang",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ForensicEvent {
    pub channel: String,
    pub time: String,
    pub source: String,
    pub id: u32,
    pub app: String,
    pub module: String,
    pub code: String,
    pub detail: String,
    pub level: u8,
    pub category: Category,
}

#[derive(Clone, Debug, Default)]
pub struct WerReport {
    pub path: String,
    pub app: String,
    pub module: String,
    pub code: String,
    pub kind: String,
    pub category: Category,
}

#[derive(Clone, Debug, Default)]
pub struct DumpReport {
    pub path: String,
    pub size_bytes: u64,
    pub os: String,
    pub arch: String,
    pub code: String,
    pub description: String,
    pub module: String,
    pub offset: String,
    pub modules: usize,
    pub category: Category,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: u8,
    pub category: Category,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
    pub confidence: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct PolicyAdvice {
    pub headline: String,
    pub reasons: Vec<String>,
    pub laptop_guard: bool,
    pub core_iq: bool,
    pub avoid_core_pinning: bool,
    pub background_isolation: bool,
    pub timer: bool,
    pub hags_off: bool,
    pub tdr_default: bool,
    pub investigate_hardware: bool,
    pub investigate_gpu: bool,
    pub investigate_storage: bool,
    pub preferred_mask: u64,
    pub weak_mask: u64,
    pub core_note: String,
}

#[derive(Clone, Debug, Default)]
pub struct ForensicReport {
    pub scanned_at: String,
    pub events: Vec<ForensicEvent>,
    pub dumps: Vec<DumpReport>,
    pub wer: Vec<WerReport>,
    pub findings: Vec<Finding>,
    pub advice: PolicyAdvice,
    pub errors: Vec<String>,
    pub source_counts: Vec<(String, usize)>,
    pub window_days: u32,
}

impl ForensicReport {
    pub fn total_evidence(&self) -> usize {
        self.events.len() + self.dumps.len() + self.wer.len()
    }
}

/// Scans Application/System logs, WER archives and minidumps, then derives a
/// conservative policy recommendation. Read-only: no logs or dumps are changed.
pub fn scan(hardware: &HardwareInfo) -> ForensicReport {
    let mut report = ForensicReport {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        window_days: 30,
        ..ForensicReport::default()
    };

    let app_query = "*[System[(EventID=1000 or EventID=1002)]]";
    match run_wevtutil("Application", app_query, 60) {
        Ok(xml) => {
            let before = report.events.len();
            for event in parse_events(&xml, "Application") {
                report.events.push(event);
            }
            report
                .source_counts
                .push(("Application 1000/1002".into(), report.events.len() - before));
        }
        Err(error) => report.errors.push(error),
    }

    let system_query =
        "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) \
        or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) \
        or (Provider[@Name='Display'] and EventID=4101) \
        or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID>=1 and EventID<=60)) \
        or (Provider[@Name='disk'] and (EventID=7 or EventID=51)) \
        or (Provider[@Name='stornvme'] and EventID=129) \
        or (Provider[@Name='Ntfs'] and EventID=55) \
        or (Provider[@Name='nvlddmkm'] and (EventID=13 or EventID=14 or EventID=153))]]";
    match run_wevtutil("System", system_query, 60) {
        Ok(xml) => {
            let before = report.events.len();
            for event in parse_events(&xml, "System") {
                report.events.push(event);
            }
            report.source_counts.push((
                "System crash/power/GPU".into(),
                report.events.len() - before,
            ));
        }
        Err(error) => report.errors.push(error),
    }

    scan_wer_and_dumps(&mut report);
    // Stale evidence must not drive today's policy. Keep the most recent
    // 30 days; unparseable timestamps are retained so a useful record is not
    // silently discarded.
    let cutoff = Utc::now() - Duration::days(30);
    report.events.retain(|event| {
        DateTime::parse_from_rfc3339(&event.time)
            .map(|time| time.with_timezone(&Utc) >= cutoff)
            .unwrap_or(true)
    });
    let mut app_count = 0usize;
    let mut sys_count = 0usize;
    for event in &report.events {
        if event.channel == "Application" {
            app_count += 1;
        } else {
            sys_count += 1;
        }
    }
    report.source_counts = vec![
        ("Application 1000/1002".into(), app_count),
        ("System crash/power/GPU".into(), sys_count),
    ];
    report.events.sort_by(|a, b| b.time.cmp(&a.time));
    report.events.dedup_by(|a, b| {
        a.channel == b.channel
            && a.time == b.time
            && a.source == b.source
            && a.id == b.id
            && a.detail == b.detail
    });

    report.findings = build_findings(&report);
    report.advice = build_advice(&report, hardware);
    report
}

fn run_wevtutil(channel: &str, query: &str, count: u32) -> Result<String, String> {
    let query_arg = format!("/q:{query}");
    let output = Command::new("wevtutil")
        .args([
            "qe",
            channel,
            &query_arg,
            "/f:xml",
            &format!("/c:{count}"),
            "/rd:true",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("{channel}: could not run wevtutil: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{channel}: wevtutil failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_events(xml: &str, channel: &str) -> Vec<ForensicEvent> {
    let mut events = Vec::new();
    for block in xml.split("<Event ").skip(1) {
        let Some(end) = block.find("</Event>") else {
            continue;
        };
        let event_xml = &block[..end];
        if let Some(event) = parse_event(event_xml, channel) {
            events.push(event);
        }
    }
    events
}

fn parse_event(xml: &str, channel: &str) -> Option<ForensicEvent> {
    let id: u32 = tag_value(xml, "EventID")?.parse().ok()?;
    let source = provider_name(xml).unwrap_or_else(|| "Unknown provider".into());
    let time = time_created(xml).unwrap_or_else(|| "unknown time".into());
    let level: u8 = tag_value(xml, "Level")
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let app = data_value(xml, "FaultingApplicationName")
        .or_else(|| data_value(xml, "AppName"))
        .or_else(|| data_value(xml, "Program"))
        .unwrap_or_default();

    let (module, code, detail, category) = if source == "Application Error" || id == 1000 {
        let module = data_value(xml, "FaultingModuleName").unwrap_or_default();
        let code = data_value(xml, "ExceptionCode").unwrap_or_else(|| "N/A".into());
        let offset = data_value(xml, "FaultOffset").unwrap_or_default();
        (
            module,
            code,
            format!("Fault offset {offset}"),
            Category::AppCrash,
        )
    } else if source == "Application Hang" || id == 1002 {
        (
            "UI thread / message pump".into(),
            "HANG".into(),
            format!(
                "Hang type {}",
                data_value(xml, "HangType").unwrap_or_else(|| "unknown".into())
            ),
            Category::AppHang,
        )
    } else if source.contains("Kernel-Power") && id == 41 {
        let bugcheck = data_value(xml, "BugcheckCode").unwrap_or_else(|| "0".into());
        (
            "Hardware / power rail".into(),
            bugcheck.clone(),
            if bugcheck == "0" || bugcheck == "0x0" {
                "Immediate power loss or reset; no bugcheck was written.".into()
            } else {
                format!("Kernel-Power reset after bugcheck {bugcheck}.")
            },
            Category::Power,
        )
    } else if source.contains("WER-SystemErrorReporting") && id == 1001 {
        let code = data_value(xml, "BugcheckCode")
            .or_else(|| data_value(xml, "param1"))
            .unwrap_or_else(|| "0x00000000".into());
        let category = bugcheck_category(&code);
        (
            "NTOSKRNL / HAL".into(),
            code.clone(),
            format!("Bugcheck {}", bugcheck_name(&code)),
            category,
        )
    } else if source == "Display" && id == 4101 {
        let driver = data_value(xml, "DriverName").unwrap_or_else(|| "display driver".into());
        (
            driver,
            "DXGI_ERROR_DEVICE_RESET".into(),
            "GPU stopped responding and the display driver was reset.".into(),
            Category::Gpu,
        )
    } else if source.contains("WHEA") {
        if level >= 4 {
            return None;
        }
        let error = data_value(xml, "ErrorType")
            .or_else(|| data_value(xml, "ErrorSource"))
            .unwrap_or_else(|| "architectural error".into());
        (
            "WHEA Logger".into(),
            format!("WHEA_{id}"),
            error,
            Category::Hardware,
        )
    } else if source.contains("nvlddmkm") {
        (
            "nvlddmkm.sys".into(),
            format!("NVIDIA_{id}"),
            "NVIDIA kernel driver reported an engine or page fault.".into(),
            Category::Gpu,
        )
    } else if source == "disk"
        || source == "stornvme"
        || source == "Ntfs"
        || id == 7
        || id == 51
        || id == 129
        || id == 55
    {
        (
            source.clone(),
            format!("STORAGE_{id}"),
            "Storage controller, NVMe or filesystem error.".into(),
            Category::Storage,
        )
    } else {
        return None;
    };

    Some(ForensicEvent {
        channel: channel.into(),
        time,
        source,
        id,
        app,
        module,
        code,
        detail,
        level,
        category,
    })
}

fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn provider_name(xml: &str) -> Option<String> {
    let start = xml.find("<Provider ")?;
    let end = xml[start..].find("/>")? + start;
    let provider = &xml[start..end];
    let key = "Name='";
    let name_start = provider.find(key)? + key.len();
    let name_end = provider[name_start..].find('\'')? + name_start;
    Some(provider[name_start..name_end].to_string())
}

fn time_created(xml: &str) -> Option<String> {
    let start = xml.find("SystemTime='")? + "SystemTime='".len();
    let end = xml[start..].find('\'')? + start;
    Some(xml[start..end].to_string())
}

fn data_value(xml: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let open = format!("<Data Name={quote}{name}{quote}>");
        if let Some(start) = xml.find(&open) {
            let start = start + open.len();
            if let Some(end) = xml[start..].find("</Data>") {
                return Some(xml[start..start + end].trim().to_string());
            }
        }
    }
    None
}

fn scan_wer_and_dumps(report: &mut ForensicReport) {
    let mut roots = Vec::new();
    if let Ok(program_data) = std::env::var("ProgramData") {
        let wer = PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("WER");
        roots.push(wer.join("ReportArchive"));
        roots.push(wer.join("ReportQueue"));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(&local).join("CrashDumps"));
        roots.push(
            PathBuf::from(local)
                .join("Microsoft")
                .join("Windows")
                .join("WER")
                .join("ReportArchive"),
        );
    }
    if let Ok(system_root) = std::env::var("SystemRoot") {
        roots.push(PathBuf::from(system_root).join("Minidump"));
    }

    let cutoff = SystemTime::now()
        .checked_sub(StdDuration::from_secs(30 * 24 * 60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for root in roots {
        if !root.exists() {
            continue;
        }
        walk(&root, 0, cutoff, report);
    }
}

fn walk(path: &Path, depth: usize, cutoff: SystemTime, report: &mut ForensicReport) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if entry_path.is_dir() {
            walk(&entry_path, depth + 1, cutoff, report);
            continue;
        }
        let extension = entry_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or_default();
        let is_recent = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .map(|modified| modified >= cutoff)
            .unwrap_or(true);
        if !is_recent {
            continue;
        }
        if extension.eq_ignore_ascii_case("dmp") {
            if let Some(dump) = parse_dump(&entry_path) {
                report.dumps.push(dump);
            }
        } else if entry_path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Report.wer"))
        {
            if let Ok(content) = fs::read_to_string(&entry_path) {
                if let Some(wer) = parse_wer(&content, &entry_path) {
                    report.wer.push(wer);
                }
            }
        }
    }
}

fn parse_wer(content: &str, path: &Path) -> Option<WerReport> {
    let app = wer_value(content, "AppName=").unwrap_or_else(|| "Unknown app".into());
    let module = wer_value(content, "Sig[3].Value=")
        .or_else(|| wer_value(content, "FaultingModule="))
        .unwrap_or_default();
    let code = wer_value(content, "Sig[6].Value=").unwrap_or_default();
    let event_type = wer_value(content, "EventType=").unwrap_or_else(|| "AppCrash".into());
    let category = if event_type.to_ascii_lowercase().contains("hang") {
        Category::AppHang
    } else {
        Category::AppCrash
    };
    Some(WerReport {
        path: path.to_string_lossy().into_owned(),
        app,
        module,
        code,
        kind: event_type,
        category,
    })
}

fn wer_value(content: &str, key: &str) -> Option<String> {
    content
        .lines()
        .find_map(|line| line.strip_prefix(key).map(|value| value.trim().to_string()))
}

fn parse_dump(path: &Path) -> Option<DumpReport> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() < 32 || meta.len() > 256 * 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if &bytes[0..4] != b"MDMP" {
        return None;
    }
    let stream_count = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let stream_dir = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
    let mut streams = Vec::new();
    for index in 0..stream_count as usize {
        let offset = stream_dir.checked_add(index.checked_mul(12)?)?;
        if offset + 12 > bytes.len() {
            break;
        }
        let kind = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().ok()?) as usize;
        let rva = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().ok()?) as usize;
        streams.push((kind, size, rva));
    }

    let mut report = DumpReport {
        path: path.to_string_lossy().into_owned(),
        size_bytes: bytes.len() as u64,
        ..DumpReport::default()
    };
    let mut exception_address = 0u64;
    for &(kind, size, rva) in &streams {
        if kind == 7 && rva + size <= bytes.len() && size >= 24 {
            let slice = &bytes[rva..rva + size];
            report.arch = match u16::from_le_bytes(slice[0..2].try_into().ok()?) {
                9 => "x86_64".into(),
                0 => "x86".into(),
                12 => "ARM64".into(),
                other => format!("arch {other}"),
            };
            let major = u32::from_le_bytes(slice[8..12].try_into().ok()?);
            let minor = u32::from_le_bytes(slice[12..16].try_into().ok()?);
            let build = u32::from_le_bytes(slice[16..20].try_into().ok()?);
            report.os = format!("Windows NT {major}.{minor}.{build}");
        } else if kind == 6 && rva + size <= bytes.len() && size >= 32 {
            let slice = &bytes[rva..rva + size];
            let code = u32::from_le_bytes(slice[8..12].try_into().ok()?);
            exception_address = u64::from_le_bytes(slice[24..32].try_into().ok()?);
            report.code = format!("0x{code:08X}");
            report.description = exception_name(code);
        } else if kind == 4 && rva + size <= bytes.len() && size >= 4 {
            let slice = &bytes[rva..rva + size];
            let count = u32::from_le_bytes(slice[0..4].try_into().ok()?) as usize;
            let mut offset = 4usize;
            for _ in 0..count {
                if offset + 108 > slice.len() {
                    break;
                }
                let module = &slice[offset..offset + 108];
                let base = u64::from_le_bytes(module[0..8].try_into().ok()?);
                let length = u32::from_le_bytes(module[8..12].try_into().ok()?) as u64;
                let name_rva = u32::from_le_bytes(module[20..24].try_into().ok()?) as usize;
                let name = dump_string(&bytes, name_rva).unwrap_or_default();
                if exception_address != 0
                    && base <= exception_address
                    && exception_address < base + length
                {
                    report.module = name;
                    report.offset = format!("+0x{:X}", exception_address - base);
                }
                report.modules += 1;
                offset += 108;
            }
        }
    }
    report.category = dump_category(&report.code, &report.module);
    Some(report)
}

fn dump_string(bytes: &[u8], rva: usize) -> Option<String> {
    if rva + 4 > bytes.len() {
        return None;
    }
    let length = u32::from_le_bytes(bytes[rva..rva + 4].try_into().ok()?) as usize;
    let start = rva + 4;
    if start + length > bytes.len() || length % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes[start..start + length]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn dump_category(code: &str, module: &str) -> Category {
    match code {
        "0x00000116" | "0x00000119" => Category::Gpu,
        "0x00000124" => Category::Hardware,
        "0x00000133" => Category::Dpc,
        "0x0000009F" => Category::Power,
        "0x0000001A" | "0x00000050" => Category::Memory,
        "0x0000007E" | "0x000000D1" => Category::AppCrash,
        _ if module.to_ascii_lowercase().contains("nvlddmkm") => Category::Gpu,
        _ => Category::AppCrash,
    }
}

fn exception_name(code: u32) -> String {
    match code {
        0xC000_0005 => "STATUS_ACCESS_VIOLATION",
        0xC000_001D => "STATUS_ILLEGAL_INSTRUCTION",
        0xC000_00FD => "STATUS_STACK_OVERFLOW",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0x8000_0003 => "STATUS_BREAKPOINT",
        0x0000_000A => "IRQL_NOT_LESS_OR_EQUAL",
        0x0000_001E => "KMODE_EXCEPTION_NOT_HANDLED",
        0x0000_003B => "SYSTEM_SERVICE_EXCEPTION",
        0x0000_0050 => "PAGE_FAULT_IN_NONPAGED_AREA",
        0x0000_007E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        0x0000_009F => "DRIVER_POWER_STATE_FAILURE",
        0x0000_00D1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        0x0000_0116 => "VIDEO_TDR_FAILURE",
        0x0000_0119 => "VIDEO_SCHEDULER_INTERNAL_ERROR",
        0x0000_0124 => "WHEA_UNCORRECTABLE_ERROR",
        0x0000_0133 => "DPC_WATCHDOG_VIOLATION",
        0x0000_0139 => "KERNEL_SECURITY_CHECK_FAILURE",
        _ => "unclassified exception",
    }
    .into()
}

fn bugcheck_category(code: &str) -> Category {
    let normalized = code
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    let Ok(value) = u32::from_str_radix(normalized, 16) else {
        return Category::Hardware;
    };
    match value {
        0x0000_0116 | 0x0000_0119 => Category::Gpu,
        0x0000_0133 => Category::Dpc,
        0x0000_009F => Category::Power,
        0x0000_001A | 0x0000_0050 => Category::Memory,
        _ => Category::Hardware,
    }
}

fn bugcheck_name(code: &str) -> String {
    let normalized = code
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    let Ok(value) = u32::from_str_radix(normalized, 16) else {
        return code.to_string();
    };
    match value {
        0x0000_000A => "IRQL_NOT_LESS_OR_EQUAL",
        0x0000_001E => "KMODE_EXCEPTION_NOT_HANDLED",
        0x0000_003B => "SYSTEM_SERVICE_EXCEPTION",
        0x0000_0050 => "PAGE_FAULT_IN_NONPAGED_AREA",
        0x0000_007E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        0x0000_009F => "DRIVER_POWER_STATE_FAILURE",
        0x0000_00D1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        0x0000_0116 => "VIDEO_TDR_FAILURE",
        0x0000_0119 => "VIDEO_SCHEDULER_INTERNAL_ERROR",
        0x0000_0124 => "WHEA_UNCORRECTABLE_ERROR",
        0x0000_0133 => "DPC_WATCHDOG_VIOLATION",
        0x0000_0139 => "KERNEL_SECURITY_CHECK_FAILURE",
        _ => "unclassified bugcheck",
    }
    .into()
}

fn build_findings(report: &ForensicReport) -> Vec<Finding> {
    let mut counts: HashMap<Category, usize> = HashMap::new();
    for event in &report.events {
        *counts.entry(event.category).or_insert(0) += 1;
    }
    for dump in &report.dumps {
        *counts.entry(dump.category).or_insert(0) += 1;
    }
    for wer in &report.wer {
        *counts.entry(wer.category).or_insert(0) += 1;
    }
    let mut findings = Vec::new();
    for (category, count) in counts {
        let (severity, title, recommendation) = match category {
            Category::Hardware => (
                3,
                "WHEA / hardware-architecture errors",
                "Fix the hardware/power cause with BIOS, firmware and diagnostics. Core IQ still pins the preferred half for performance; it is not the repair.",
            ),
            Category::Power => (
                3,
                "Kernel-Power 41 / abrupt resets",
                "Treat as power-delivery or firmware instability. Keep the AC stability profile, avoid aggressive power states and test adapter/battery/BIOS before tuning.",
            ),
            Category::Storage => (
                3,
                "Storage / NVMe errors",
                "Check NVMe firmware, SMART health, cable/slot seating and free space. Do not add queue-depth or power-state tweaks while errors are active.",
            ),
            Category::Memory => (
                3,
                "Memory-management / page-fault bugchecks",
                "Test RAM (including the second SO-DIMM), verify XMP/EXPO stability and run a memory diagnostic. Performance tweaks cannot fix this.",
            ),
            Category::Gpu => (
                2,
                "GPU reset / TDR / NVIDIA fault",
                "Clean-install the GPU driver and check temperatures; leave HAGS/TDR-extension off as a first response. Core IQ still pins the preferred half, but it is not a GPU fix.",
            ),
            Category::Dpc => (
                2,
                "DPC watchdog / driver latency",
                "Update the implicated driver, prefer Background isolation and avoid stacking timer/HAGS changes until the DPC source is identified.",
            ),
            Category::AppHang => (
                1,
                "Application hangs",
                "A focus/background and preferred-core policy is reasonable for repeated hangs. This is a scheduling improvement, not a crash fix.",
            ),
            Category::AppCrash => (
                1,
                "Application crashes",
                "Identify the faulting module and update/reinstall that application or driver. Core IQ still applies the preferred-half policy; it does not pin one thread based on a crash.",
            ),
        };
        let severity = if category == Category::AppCrash && count >= 3 {
            2
        } else {
            severity
        };
        let evidence = match category {
            Category::Gpu => report
                .events
                .iter()
                .find(|event| event.category == category)
                .map(|event| format!("{} · {}", event.source, event.module)),
            _ => report
                .events
                .iter()
                .find(|event| event.category == category)
                .map(|event| {
                    let app = if event.app.is_empty() {
                        String::new()
                    } else {
                        format!(" · {}", event.app)
                    };
                    format!(
                        "{} · {} · L{}{} · {} · {}",
                        event.time, event.source, event.level, app, event.code, event.detail
                    )
                })
                .or_else(|| {
                    report
                        .dumps
                        .iter()
                        .find(|dump| dump.category == category)
                        .map(|dump| format!("{} · {} · {}", dump.code, dump.module, dump.path))
                })
                .or_else(|| {
                    report
                        .wer
                        .iter()
                        .find(|wer| wer.category == category)
                        .map(|wer| format!("{} · {} · {}", wer.app, wer.module, wer.code))
                }),
        }
        .unwrap_or_else(|| format!("{count} record(s)"));
        findings.push(Finding {
            severity,
            category,
            title: format!("{title} ({count})"),
            evidence,
            recommendation: recommendation.into(),
            confidence: if count >= 3 { "strong" } else { "probable" },
        });
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.label().cmp(b.category.label()))
    });
    findings
}

fn build_advice(report: &ForensicReport, hardware: &HardwareInfo) -> PolicyAdvice {
    let mut advice = PolicyAdvice {
        preferred_mask: hardware.strong_mask,
        weak_mask: hardware.weak_mask,
        ..PolicyAdvice::default()
    };
    let has = |category: Category| report.findings.iter().any(|f| f.category == category);
    let hardware_risk = has(Category::Hardware) || has(Category::Power) || has(Category::Memory);
    let gpu_risk = has(Category::Gpu);
    let storage_risk = has(Category::Storage);
    let dpc_risk = has(Category::Dpc);
    let hang_risk = has(Category::AppHang);
    let crash_risk = has(Category::AppCrash);

    advice.investigate_hardware = hardware_risk;
    advice.investigate_gpu = gpu_risk;
    advice.investigate_storage = storage_risk;
    advice.laptop_guard = hardware_risk || storage_risk;
    advice.hags_off = gpu_risk || dpc_risk;
    advice.tdr_default = gpu_risk;
    advice.timer = !hardware_risk && !storage_risk;
    advice.background_isolation = !hardware_risk && (hang_risk || dpc_risk);
    // Core IQ is the optimizer's primary action. It pins the preferred half and
    // spreads thread ideals; it is not a claim that this repairs hardware.
    advice.core_iq = true;
    advice.avoid_core_pinning = false;

    if hardware_risk {
        advice.headline =
            "Hardware/power evidence dominates — pin the preferred half, not one core".into();
        advice.reasons.push(
            "WHEA, Kernel-Power 41 or memory bugchecks are hardware/firmware signals; Core IQ still applies the preferred-half mask and spreads thread ideals, but it cannot repair the fault.".into(),
        );
    } else if storage_risk {
        advice.headline = "Storage evidence dominates — keep Core IQ conservative".into();
        advice.reasons.push(
            "NVMe/filesystem errors need firmware and health checks. Core IQ keeps foreground on the preferred half and background on the weaker half; it does not add queue-depth or power tweaks.".into(),
        );
    } else if gpu_risk {
        advice.headline = "GPU/driver evidence dominates — fix the driver, keep Core IQ".into();
        advice.reasons.push(
            "TDRs and NVIDIA faults are not fixed by CPU affinity. Core IQ still places foreground work on the preferred half; clean the driver and leave HAGS/TDR extensions off.".into(),
        );
    } else if hang_risk || dpc_risk {
        advice.headline = "Latency evidence supports focus + preferred-core policy".into();
        advice.reasons.push(
            "Repeated hangs or DPC latency can benefit from keeping foreground work on the preferred half and background work on the weaker half.".into(),
        );
    } else if crash_risk {
        advice.headline =
            "Application crashes are module-specific — Core IQ stays preferred-half".into();
        advice.reasons.push(
            "Use the faulting module to update that application or driver. Core IQ still pins the preferred half; it does not pin one thread from a crash signature.".into(),
        );
    } else if !report.errors.is_empty() {
        advice.headline = "Evidence scan incomplete — do not treat this as a clean result".into();
        advice.reasons.push(format!(
            "Some evidence sources could not be read ({}). Fix the access and rescan before concluding that no crash evidence exists.",
            report.errors.join("; ")
        ));
        advice.core_iq = true;
        advice.laptop_guard = false;
        advice.timer = true;
        advice.background_isolation = false;
    } else {
        advice.headline = "No actionable crash evidence — keep the current policy".into();
        advice.reasons.push(
            "No Application 1000/1002, Kernel-Power 41, WHEA, TDR, storage or minidump evidence was found in the scanned locations.".into(),
        );
        advice.core_iq = true;
        advice.laptop_guard = false;
        advice.timer = true;
        advice.background_isolation = false;
    }

    if hardware.cppc_ranked || hardware.hybrid {
        advice.core_note = format!(
            "Preferred {} · weaker {} — Core IQ pins this half and spreads thread ideals; no single-core pinning.",
            crate::win::affinity_mask_string(hardware.strong_mask),
            crate::win::affinity_mask_string(hardware.weak_mask)
        );
    } else if hardware.primary_mask != 0 && hardware.secondary_mask != 0 {
        advice.core_note = format!(
            "Primary {} · SMT siblings {} — Core IQ uses the primary threads and spreads the remainder.",
            crate::win::affinity_mask_string(hardware.primary_mask),
            crate::win::affinity_mask_string(hardware.secondary_mask)
        );
    } else {
        advice.core_note =
            "No usable affinity map exposed; Core IQ will leave affinity unchanged.".into();
    }

    if advice.core_iq && advice.preferred_mask == 0 && hardware.primary_mask != 0 {
        advice.preferred_mask = hardware.primary_mask;
        advice.weak_mask = hardware.secondary_mask;
    }
    advice
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_data_and_provider_fields() {
        let xml = r#"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID><Level>2</Level><TimeCreated SystemTime='2026-01-01T00:00:00Z'/></System><EventData><Data Name='FaultingApplicationName'>demo.exe</Data><Data Name='FaultingModuleName'>demo.dll</Data><Data Name='ExceptionCode'>0xc0000005</Data><Data Name='FaultOffset'>0x10</Data></EventData></Event>"#;
        let event = parse_event(xml, "Application").expect("event");
        assert_eq!(event.category, Category::AppCrash);
        assert_eq!(event.app, "demo.exe");
        assert_eq!(event.module, "demo.dll");
        assert_eq!(event.code, "0xc0000005");
    }

    #[test]
    fn bugcheck_names_are_decoded() {
        assert_eq!(bugcheck_name("0x00000133"), "DPC_WATCHDOG_VIOLATION");
        assert_eq!(bugcheck_name("0x124"), "WHEA_UNCORRECTABLE_ERROR");
        assert_eq!(bugcheck_category("0x116"), Category::Gpu);
        assert_eq!(bugcheck_category("0x124"), Category::Hardware);
        assert_eq!(bugcheck_category("0x9F"), Category::Power);
    }

    #[test]
    fn policy_prefers_laptop_guard_for_hardware_evidence() {
        let mut report = ForensicReport::default();
        report.findings.push(Finding {
            severity: 3,
            category: Category::Hardware,
            title: "WHEA".into(),
            evidence: "x".into(),
            recommendation: "x".into(),
            confidence: "strong",
        });
        let advice = build_advice(&report, &HardwareInfo::default());
        assert!(advice.laptop_guard);
        assert!(advice.core_iq);
        assert!(!advice.avoid_core_pinning);
    }

    #[test]
    fn policy_uses_core_iq_with_latency_evidence() {
        let mut report = ForensicReport::default();
        report.findings.push(Finding {
            severity: 1,
            category: Category::AppHang,
            title: "hang".into(),
            evidence: "x".into(),
            recommendation: "x".into(),
            confidence: "probable",
        });
        let hw = HardwareInfo {
            strong_mask: 0b11,
            weak_mask: 0b1100,
            ..HardwareInfo::default()
        };
        let advice = build_advice(&report, &hw);
        assert!(advice.core_iq);
        assert!(advice.background_isolation);
        assert_eq!(advice.preferred_mask, 0b11);
    }
}

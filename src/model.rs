// ===========================================================================
// File: src/model.rs
// ===========================================================================
//! Shared data model: persisted configuration and live governor state.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use crate::win;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PowerMode {
    LeaveAlone = 0,
    HighPerformance = 1,
    Ultimate = 2,
}

impl Default for PowerMode {
    #[inline(always)]
    fn default() -> Self {
        Self::LeaveAlone
    }
}

impl PowerMode {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LeaveAlone => "Don't change",
            Self::HighPerformance => "High performance",
            Self::Ultimate => "Ultimate performance",
        }
    }

    #[inline]
    pub const fn guid(self) -> Option<&'static str> {
        match self {
            Self::LeaveAlone => None,
            Self::HighPerformance => Some("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"),
            Self::Ultimate => Some("e9a42b02-d5df-448d-aa00-03f14749eb61"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub id: u64,
    pub enabled: bool,
    pub pattern: String,
    pub priority: Option<u32>,
    pub affinity: Option<u64>,
    pub io_high: bool,
    pub memory_high: bool,
    pub eco_off: bool,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: 0,
            enabled: true,
            pattern: String::new(),
            priority: Some(win::ABOVE_NORMAL_PRIORITY_CLASS),
            affinity: None,
            io_high: true,
            memory_high: true,
            eco_off: true,
        }
    }
}

impl Rule {
    #[inline]
    pub fn matches(&self, name: &str) -> bool {
        let pattern = self.pattern.trim();
        if pattern.is_empty() {
            return false;
        }
        let name_bytes = name.as_bytes();
        let pat_bytes = pattern.as_bytes();
        if pat_bytes.contains(&b'*') || pat_bytes.contains(&b'?') {
            wildcard_match(pat_bytes, name_bytes)
        } else {
            name.to_ascii_lowercase()
                .contains(&pattern.to_ascii_lowercase())
        }
    }

    #[inline]
    pub fn patch(&self) -> TuningPatch {
        TuningPatch {
            priority: self.priority,
            affinity: self.affinity,
            io_priority: self.io_high.then_some(win::IO_PRIORITY_HIGH),
            page_priority: None,
            memory_priority: self.memory_high.then_some(win::MEMORY_PRIORITY_NORMAL),
            eco_qos_off: self.eco_off.then_some(true),
        }
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::with_capacity(5);
        if let Some(p) = self.priority {
            parts.push(priority_class_short(p).to_string());
        }
        if let Some(mask) = self.affinity {
            parts.push(format!("cores {}", win::affinity_mask_string(mask)));
        }
        if self.io_high {
            parts.push("I/O high".into());
        }
        if self.memory_high {
            parts.push("memory normal".into());
        }
        if self.eco_off {
            parts.push("EcoQoS off".into());
        }
        if parts.is_empty() {
            "observe only".into()
        } else {
            parts.join(" · ")
        }
    }
}

#[inline]
fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);

    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p].eq_ignore_ascii_case(&text[t])) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = t;
        } else if let Some(s) = star {
            p = s + 1;
            retry += 1;
            t = retry;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GameDvrBackup {
    pub game_dvr_enabled: Option<u32>,
    pub app_capture_enabled: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PowerValueBackup {
    pub subgroup: String,
    pub setting: String,
    pub ac: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LaptopPowerBackup {
    pub original_plan: String,
    pub target_plan: String,
    pub values: Vec<PowerValueBackup>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppearanceValue {
    pub path: String,
    pub name: String,
    pub bytes: Option<Vec<u8>>,
    pub vtype: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppearanceBackup {
    pub values: Vec<AppearanceValue>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RegSnapshotValue {
    pub path: String,
    pub name: String,
    pub bytes: Option<Vec<u8>>,
    pub vtype: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LegacyValueBackup {
    pub hive: String,
    pub path: String,
    pub name: String,
    pub bytes: Option<Vec<u8>>,
    pub vtype: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TweaksBackup {
    pub scheduler: Option<Vec<RegSnapshotValue>>,
    pub hags: Option<Vec<RegSnapshotValue>>,
    pub nic: Option<Vec<RegSnapshotValue>>,
}

#[derive(Clone, Debug, Default)]
pub struct GpuInfo {
    pub name: String,
    pub driver_version: String,
    pub driver_date: String,
}

#[derive(Clone, Debug, Default)]
pub struct LaptopInfo {
    pub manufacturer: String,
    pub model: String,
    pub bios_version: String,
    pub bios_date: String,
    pub cpu: String,
    pub ram_mb: u64,
    pub gpus: Vec<GpuInfo>,
    pub battery_present: bool,
    pub ac_online: bool,
    pub is_acer: bool,
    pub is_nitro_v: bool,
    pub nitro_sense_installed: bool,
    pub acer_care_installed: bool,
    pub windows_build: String,
}

#[derive(Clone, Debug, Default)]
pub struct CrashEvent {
    pub time: String,
    pub source: String,
    pub id: u32,
    pub summary: String,
}

#[derive(Clone, Debug, Default)]
pub struct CrashReport {
    pub scanned_at: String,
    pub counts: Vec<(String, u32)>,
    pub events: Vec<CrashEvent>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub version: u32,
    pub tray_on_close: bool,
    pub start_hidden: bool,
    pub start_with_windows: bool,
    pub auto_pilot: bool,
    pub auto_focus: bool,
    pub auto_timer: bool,
    pub auto_power: bool,
    pub auto_background: bool,
    pub auto_cores: bool,
    pub auto_game_dvr: bool,
    pub laptop_guard: bool,
    pub laptop_power_profile: bool,
    pub laptop_power_backup: Option<LaptopPowerBackup>,
    pub ui_reduced_motion: bool,
    pub appearance_backup: Option<AppearanceBackup>,
    pub gaming_scheduler: bool,
    pub gaming_hags: bool,
    pub gaming_nic: bool,
    pub tweaks_backup: Option<TweaksBackup>,
    pub legacy_profile_backup: Option<Vec<LegacyValueBackup>>,
    pub app_compat_backup: Vec<RegSnapshotValue>,
    pub keep_display_awake: bool,
    pub pointer_precision_off: bool,
    pub pointer_precision_backup: Option<AppearanceBackup>,
    pub system_tweaks_backup: Vec<LegacyValueBackup>,
    pub system_tweaks_applied: Vec<String>,
    pub foreground_priority: u32,
    pub timer_resolution: bool,
    pub power_mode: PowerMode,
    pub power_restore_guid: Option<String>,
    pub game_dvr_backup: Option<GameDvrBackup>,
    pub rules: Vec<Rule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 6,
            tray_on_close: true,
            start_hidden: false,
            start_with_windows: false,
            auto_pilot: true,
            auto_focus: true,
            auto_timer: true,
            auto_power: true,
            auto_background: true,
            auto_cores: true,
            auto_game_dvr: true,
            laptop_guard: true,
            laptop_power_profile: true,
            laptop_power_backup: None,
            ui_reduced_motion: false,
            appearance_backup: None,
            gaming_scheduler: false,
            gaming_hags: false,
            gaming_nic: false,
            tweaks_backup: None,
            legacy_profile_backup: None,
            app_compat_backup: Vec::new(),
            keep_display_awake: true,
            pointer_precision_off: false,
            pointer_precision_backup: None,
            system_tweaks_backup: Vec::new(),
            system_tweaks_applied: Vec::new(),
            foreground_priority: win::ABOVE_NORMAL_PRIORITY_CLASS,
            timer_resolution: false,
            power_mode: PowerMode::LeaveAlone,
            power_restore_guid: None,
            game_dvr_backup: None,
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AutoState {
    pub enabled: bool,
    pub mode: String,
    pub reason: String,
    pub focus_pid: u32,
    pub focus_name: String,
    pub fullscreen: bool,
    pub focus_priority: String,
    pub focus_applied: bool,
    pub background_apps: usize,
    pub core_policy: String,
    pub timer_auto: bool,
    pub power_auto: bool,
    pub game_dvr_suppressed: bool,
    pub game_dvr_status: String,
    pub last_decision: String,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TuningPatch {
    pub priority: Option<u32>,
    pub affinity: Option<u64>,
    pub io_priority: Option<u32>,
    pub page_priority: Option<u32>,
    pub memory_priority: Option<u32>,
    pub eco_qos_off: Option<bool>,
}

impl TuningPatch {
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.priority.is_none()
            && self.affinity.is_none()
            && self.io_priority.is_none()
            && self.page_priority.is_none()
            && self.memory_priority.is_none()
            && self.eco_qos_off.is_none()
    }
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CapturedTuning {
    pub priority: Option<u32>,
    pub affinity: Option<u64>,
    pub io_priority: Option<u32>,
    pub page_priority: Option<u32>,
    pub memory_priority: Option<u32>,
    pub eco_qos_enabled: Option<bool>,
}

impl CapturedTuning {
    #[inline]
    pub fn restore_patch(&self) -> TuningPatch {
        TuningPatch {
            priority: self.priority,
            affinity: self.affinity,
            io_priority: self.io_priority,
            // PAGE_PRIORITY is not consistent across processes: some hosts
            // (including rundll32) reject the legacy value with
            // STATUS_INVALID_PARAMETER. It is never replayed by an automatic
            // restore; memory priority and EcoQoS carry the useful intent.
            page_priority: None,
            memory_priority: self.memory_priority,
            eco_qos_off: self.eco_qos_enabled.map(|enabled| !enabled),
        }
    }
}

#[derive(Clone, Debug, Default)]
#[repr(C)]
pub struct ProcessRow {
    pub working_set_mb: u64,
    pub private_mb: u64,
    pub affinity: u64,
    pub name: String,
    pub path: String,
    pub query_error: Option<String>,
    pub pid: u32,
    pub threads: u32,
    pub priority_class: u32,
    pub cpu_pct: f32,
    pub eco_qos: Option<bool>,
    pub is_foreground: bool,
    pub windowed: bool,
    pub protected: bool,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ThreadRow {
    pub affinity: u64,
    pub tid: u32,
    pub priority: i32,
    pub group: u16,
    pub ideal_cpu: Option<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct SystemMetrics {
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub commit_used_mb: u64,
    pub commit_limit_mb: u64,
    pub cache_mb: u64,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub commit_pct: f32,
    pub handles: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub on_ac: bool,
    pub cores: Vec<f32>,
}

#[derive(Clone, Debug, Default)]
pub struct HardwareInfo {
    pub l3_kb: u64,
    pub system_mask: u64,
    pub primary_mask: u64,
    pub secondary_mask: u64,
    pub p_core_mask: u64,
    pub e_core_mask: u64,
    pub strong_mask: u64,
    pub weak_mask: u64,
    pub cpu_name: String,
    pub windows_build: String,
    pub physical_cores: u32,
    pub logical_cores: u32,
    pub groups: u16,
    pub hybrid: bool,
    pub cppc_ranked: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TimerView {
    pub current_ms: f32,
    pub minimum_ms: f32,
    pub maximum_ms: f32,
    pub requested: bool,
    pub active: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PowerView {
    pub active_guid: String,
    pub active_name: String,
    pub overridden: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LogLevel {
    Info = 0,
    Good = 1,
    Warn = 2,
    Error = 3,
}

impl LogLevel {
    #[inline(always)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Good => "OK",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub time: String,
    pub target: String,
    pub message: String,
    pub level: LogLevel,
}

impl LogEntry {
    pub fn line(&self) -> String {
        format!(
            "[{}] {:7} {:10} {}",
            self.time,
            self.level.label(),
            self.target,
            self.message
        )
    }
}

#[derive(Clone)]
pub struct EngineData {
    pub metrics: SystemMetrics,
    pub processes: Arc<[ProcessRow]>,
    pub hardware: HardwareInfo,
    pub logs: VecDeque<LogEntry>,
    pub privileges: Vec<(String, bool)>,
    pub timer: TimerView,
    pub power: PowerView,
    pub auto_state: AutoState,
    pub laptop: LaptopInfo,
    pub crash_report: CrashReport,
    pub foreground_title: String,
    pub laptop_power_status: String,
    pub appearance_status: String,
    pub mouse_status: String,
    pub gaming_tweaks_status: String,
    pub legacy_report: Option<String>,
    pub diagnosis: Option<crate::forensics::ForensicReport>,
    pub diagnosis_running: bool,
    pub last_error: Option<String>,
    pub started: Instant,
    pub last_sample: Option<Instant>,
    pub rule_hits: u64,
    pub samples: u64,
    pub foreground_pid: u32,
    pub boosted_pid: Option<u32>,
    pub active_rules: usize,
    pub sampling_ms: u32,
    pub elevated: bool,
    pub foreground_fullscreen: bool,
    pub laptop_power_active: bool,
    pub appearance_active: bool,
    pub mouse_active: bool,
    pub gaming_tweaks_active: bool,
    pub paused: bool,
}

impl Default for EngineData {
    fn default() -> Self {
        Self {
            metrics: SystemMetrics::default(),
            processes: Arc::from([]),
            hardware: HardwareInfo::default(),
            logs: VecDeque::with_capacity(800),
            privileges: Vec::new(),
            timer: TimerView::default(),
            power: PowerView::default(),
            auto_state: AutoState::default(),
            laptop: LaptopInfo::default(),
            crash_report: CrashReport::default(),
            foreground_title: String::new(),
            laptop_power_status: String::new(),
            appearance_status: String::new(),
            mouse_status: String::new(),
            gaming_tweaks_status: String::new(),
            legacy_report: None,
            diagnosis: None,
            diagnosis_running: false,
            last_error: None,
            started: Instant::now(),
            last_sample: None,
            rule_hits: 0,
            samples: 0,
            foreground_pid: 0,
            boosted_pid: None,
            active_rules: 0,
            sampling_ms: 0,
            elevated: false,
            foreground_fullscreen: false,
            laptop_power_active: false,
            appearance_active: false,
            mouse_active: false,
            gaming_tweaks_active: false,
            paused: false,
        }
    }
}

impl EngineData {
    pub fn new(hw: HardwareInfo) -> Self {
        Self {
            hardware: hw,
            elevated: win::is_elevated(),
            ..Self::default()
        }
    }
}

#[inline]
pub fn priority_class_name(class: u32) -> &'static str {
    match class {
        win::IDLE_PRIORITY_CLASS => "Idle",
        win::BELOW_NORMAL_PRIORITY_CLASS => "Below normal",
        win::NORMAL_PRIORITY_CLASS => "Normal",
        win::ABOVE_NORMAL_PRIORITY_CLASS => "Above normal",
        win::HIGH_PRIORITY_CLASS => "High",
        win::REALTIME_PRIORITY_CLASS => "Real-time",
        _ => "Unknown",
    }
}

#[inline]
pub fn priority_class_short(class: u32) -> &'static str {
    match class {
        win::IDLE_PRIORITY_CLASS => "Idle",
        win::BELOW_NORMAL_PRIORITY_CLASS => "Low",
        win::NORMAL_PRIORITY_CLASS => "Normal",
        win::ABOVE_NORMAL_PRIORITY_CLASS => "Above",
        win::HIGH_PRIORITY_CLASS => "High",
        win::REALTIME_PRIORITY_CLASS => "RT",
        _ => "?",
    }
}

#[inline]
pub const fn priority_choices() -> [(u32, &'static str); 5] {
    [
        (win::IDLE_PRIORITY_CLASS, "Idle"),
        (win::BELOW_NORMAL_PRIORITY_CLASS, "Below normal"),
        (win::NORMAL_PRIORITY_CLASS, "Normal"),
        (win::ABOVE_NORMAL_PRIORITY_CLASS, "Above normal"),
        (win::HIGH_PRIORITY_CLASS, "High"),
    ]
}

#[inline]
pub const fn io_priority_name(v: u32) -> &'static str {
    match v {
        0 => "Very low",
        1 => "Low",
        2 => "Normal",
        3 => "High",
        _ => "?",
    }
}

#[inline]
pub const fn memory_priority_name(v: u32) -> &'static str {
    match v {
        1 => "Very low",
        2 => "Low",
        3 => "Medium",
        4 => "Below normal",
        5 => "Normal",
        _ => "?",
    }
}

#[inline]
pub fn fmt_mb(mb: u64) -> String {
    if mb >= 1024 {
        format!("{:.1} GB", mb as f64 / 1024.0)
    } else {
        format!("{mb} MB")
    }
}

#[inline]
pub fn is_protected_process(name: &str, pid: u32) -> bool {
    if pid <= 4 {
        return true;
    }
    const PROTECTED: [&str; 18] = [
        "system",
        "registry",
        "memory compression",
        "memcompression",
        "secure system",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "smss.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "ctfmon.exe",
        "audiodg.exe",
        "wudfhost.exe",
        "lsaiso.exe",
    ];
    let lower = name.to_ascii_lowercase();
    PROTECTED.iter().any(|&p| p == lower)
}

#[inline]
pub fn is_ignored_foreground(name: &str) -> bool {
    const IGNORE: [&str; 8] = [
        "explorer.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "textinputhost.exe",
        "lockapp.exe",
        "applicationframehost.exe",
        "ja-optimizer.exe",
    ];
    let lower = name.to_ascii_lowercase();
    IGNORE.iter().any(|&p| p == lower)
}

#[inline]
pub fn is_background_exempt(name: &str) -> bool {
    const EXEMPT: [&str; 14] = [
        "obs64.exe",
        "obs32.exe",
        "obs.exe",
        "discord.exe",
        "teams.exe",
        "msteams.exe",
        "zoom.exe",
        "webexmta.exe",
        "ciscowebexstart.exe",
        "audiodg.exe",
        "voiceaccess.exe",
        "narrator.exe",
        "magnify.exe",
        "ja-optimizer.exe",
    ];
    let lower = name.to_ascii_lowercase();
    EXEMPT.iter().any(|&p| p == lower)
}

pub fn default_windows_build() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .map(|k| {
            let build: String = k.get_value("CurrentBuildNumber").unwrap_or_default();
            let display: String = k.get_value("DisplayVersion").unwrap_or_default();
            if display.is_empty() {
                build
            } else {
                format!("{display} · build {build}")
            }
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_does_not_replay_invalid_page_priority() {
        let captured = CapturedTuning {
            priority: Some(0x20),
            affinity: Some(0b11),
            io_priority: Some(2),
            page_priority: Some(6),
            memory_priority: Some(5),
            eco_qos_enabled: Some(false),
        };
        let patch = captured.restore_patch();
        assert!(patch.page_priority.is_none());
        assert_eq!(patch.memory_priority, Some(5));
        assert_eq!(patch.eco_qos_off, Some(true));
    }
}

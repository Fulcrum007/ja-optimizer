//! Recovery for the old standalone Acer "J.A. Performance Suite" tool.
//!
//! That tool wrote many values without keeping a complete snapshot.  This
//! module first restores any `HKLM\SOFTWARE\JA_Optimizer\Snapshot` data it can
//! still find, then reverses every known write to a conservative Windows
//! default.  The reverse table is intentionally explicit: no wildcard deletes
//! and no "optimizer" values are applied here.

use std::process::Command;
use std::ptr::null;

use winreg::enums::*;
use winreg::{RegKey, RegValue};

use crate::model::LegacyValueBackup;

const MM: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
const PREFETCH: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
const POWER_THROTTLING: &str = r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling";
const FILE_SYSTEM: &str = r"SYSTEM\CurrentControlSet\Control\FileSystem";
const DEVICE_GUARD: &str = r"SYSTEM\CurrentControlSet\Control\DeviceGuard";
const HVCI: &str =
    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
const GRAPHICS: &str = r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
const DWM: &str = r"SOFTWARE\Microsoft\Windows\Dwm";
const NT_WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
const STORNVME: &str = r"SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device";
const AFD: &str = r"SYSTEM\CurrentControlSet\Services\AFD\Parameters";
const FTH: &str = r"SOFTWARE\Microsoft\FTH";
const NV_TWEAK: &str = r"SOFTWARE\NVIDIA Corporation\Global\NVTweak";
const INTEL_TELEMETRY: &str = r"SOFTWARE\Intel\IGFX\Telemetry";
const INTEL_GMM: &str = r"SOFTWARE\Intel\GMM";
const INTEL_SHARED: &str = r"SOFTWARE\Intel\IGFX\MaxSharedMemory";
const AUDIO_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e96c-e325-11ce-bfc1-08002be10318}";
const DISPLAY_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
const NET_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
const PCI_ENUM: &str = r"SYSTEM\CurrentControlSet\Enum\PCI";
const USB_ENUM: &str = r"SYSTEM\CurrentControlSet\Enum\USB";
const USBHUB3: &str = r"SYSTEM\CurrentControlSet\Services\USBHUB3\Parameters";
const TCP_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_DEMAND_START: u32 = 0x0000_0003;
const SERVICE_START: u32 = 0x0010;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SC_MANAGER_CONNECT: u32 = 0x0001;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> isize;
    fn OpenServiceW(manager: isize, name: *const u16, access: u32) -> isize;
    fn ChangeServiceConfigW(
        service: isize,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        start_name: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn StartServiceW(service: isize, num_args: u32, args: *const *const u16) -> i32;
    fn CloseServiceHandle(handle: isize) -> i32;
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryReport {
    pub old_snapshot: bool,
    pub changes: Vec<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub profile_backup: Vec<LegacyValueBackup>,
}

impl RecoveryReport {
    pub fn summary(&self) -> String {
        format!(
            "{} change(s), {} error(s), {} warning(s){}",
            self.changes.len(),
            self.errors.len(),
            self.warnings.len(),
            if self.old_snapshot {
                "; legacy snapshot used"
            } else {
                "; no legacy snapshot, reverse defaults used"
            }
        )
    }

    fn changed(&mut self, text: String) {
        self.changes.push(text);
    }

    fn failed(&mut self, text: String) {
        if self.errors.len() < 40 {
            self.errors.push(text);
        }
    }
}

enum DefaultValue {
    Delete,
    Dword(u32),
    Sz(&'static str),
}

struct RegDefault {
    hive: &'static str,
    path: &'static str,
    name: &'static str,
    value: DefaultValue,
}

const HKCU: &str = "HKCU";
const HKLM: &str = "HKLM";

const REG_DEFAULTS: &[RegDefault] = &[
    // BCD/filesystem/kernel settings written by the old tool.
    rd(HKLM, MM, "DisablePagingExecutive", DefaultValue::Delete),
    rd(HKLM, MM, "FeatureSettingsOverride", DefaultValue::Delete),
    rd(
        HKLM,
        MM,
        "FeatureSettingsOverrideMask",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        MM,
        "SystemCacheDirtyPageThreshold",
        DefaultValue::Delete,
    ),
    rd(HKLM, MM, "ClearPageFileAtShutdown", DefaultValue::Delete),
    rd(HKLM, MM, "IoPageLockLimit", DefaultValue::Delete),
    rd(
        HKLM,
        POWER_THROTTLING,
        "PowerThrottlingOff",
        DefaultValue::Delete,
    ),
    rd(HKLM, PREFETCH, "EnablePrefetcher", DefaultValue::Dword(3)),
    rd(HKLM, PREFETCH, "EnableSuperfetch", DefaultValue::Dword(3)),
    rd(HKLM, FILE_SYSTEM, "NtfsMemoryUsage", DefaultValue::Delete),
    rd(
        HKLM,
        FILE_SYSTEM,
        "NtfsDisableLastAccessUpdate",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        DEVICE_GUARD,
        "EnableVirtualizationBasedSecurity",
        DefaultValue::Dword(1),
    ),
    rd(
        HKLM,
        DEVICE_GUARD,
        "RequirePlatformSecurityFeatures",
        DefaultValue::Dword(1),
    ),
    rd(HKLM, HVCI, "Enabled", DefaultValue::Dword(1)),
    // Graphics and shell.
    rd(HKLM, GRAPHICS, "HwSchMode", DefaultValue::Delete),
    rd(HKLM, GRAPHICS, "TdrDelay", DefaultValue::Delete),
    rd(HKLM, GRAPHICS, "TdrDdiDelay", DefaultValue::Delete),
    rd(HKLM, GRAPHICS, "TdrLevel", DefaultValue::Delete),
    rd(HKLM, DWM, "OverlayTestMode", DefaultValue::Delete),
    rd(
        HKLM,
        NT_WINDOWS,
        "GDIProcessHandleQuota",
        DefaultValue::Dword(10000),
    ),
    rd(
        HKLM,
        NT_WINDOWS,
        "USERProcessHandleQuota",
        DefaultValue::Dword(10000),
    ),
    rd(
        HKLM,
        STORNVME,
        "InterruptCoalescingTime",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        STORNVME,
        "InterruptCoalescingEntry",
        DefaultValue::Delete,
    ),
    rd(HKLM, STORNVME, "IoQueueDepth", DefaultValue::Delete),
    rd(HKLM, AFD, "DefaultReceiveWindow", DefaultValue::Delete),
    rd(HKLM, AFD, "DefaultSendWindow", DefaultValue::Delete),
    rd(HKLM, AFD, "FastSendDatagramThreshold", DefaultValue::Delete),
    rd(HKLM, AFD, "FastCopyReceiveThreshold", DefaultValue::Delete),
    rd(HKLM, FTH, "Enabled", DefaultValue::Dword(1)),
    // Desktop, mouse, shell timing.
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "MenuShowDelay",
        DefaultValue::Sz("400"),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "WaitToKillAppTimeout",
        DefaultValue::Sz("5000"),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "HungAppTimeout",
        DefaultValue::Sz("5000"),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "AutoEndTasks",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "LowLevelHooksTimeout",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "FontSmoothing",
        DefaultValue::Sz("2"),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "FontSmoothingType",
        DefaultValue::Dword(2),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "FontSmoothingGamma",
        DefaultValue::Dword(1400),
    ),
    rd(
        HKCU,
        r"Control Panel\Desktop",
        "FontSmoothingOrientation",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Control Panel\Mouse",
        "MouseHoverTime",
        DefaultValue::Sz("400"),
    ),
    rd(
        HKCU,
        r"Control Panel\Mouse",
        "MouseSpeed",
        DefaultValue::Sz("1"),
    ),
    rd(
        HKCU,
        r"Control Panel\Mouse",
        "MouseThreshold1",
        DefaultValue::Sz("6"),
    ),
    rd(
        HKCU,
        r"Control Panel\Mouse",
        "MouseThreshold2",
        DefaultValue::Sz("10"),
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control",
        "WaitToKillServiceTimeout",
        DefaultValue::Sz("5000"),
    ),
    rd(
        HKLM,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "PromptOnSecureDesktop",
        DefaultValue::Dword(1),
    ),
    rd(
        HKLM,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "Max Cached Icons",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "MultiTaskingAltTabFilter",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "TaskbarDa",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "TaskbarMn",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "ShowCopilotButton",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags\AllFolders\Shell",
        "FolderType",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Control Panel\Accessibility\StickyKeys",
        "Flags",
        DefaultValue::Sz("510"),
    ),
    rd(
        HKCU,
        r"Control Panel\Accessibility\Keyboard Response",
        "Flags",
        DefaultValue::Sz("126"),
    ),
    rd(
        HKCU,
        r"Control Panel\Accessibility\ToggleKeys",
        "Flags",
        DefaultValue::Sz("62"),
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\PriorityControl",
        "Win32PrioritySeparation",
        DefaultValue::Dword(2),
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\Print",
        "PrintDriverIsolation",
        DefaultValue::Delete,
    ),
    // Privacy and telemetry policy values written by the old tool.
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        "DisableBackoff",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        "PreventIndexingLowDiskSpaceMB",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        "AllowIndexingEncryptedStoresOrItems",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        "DisableWindowsConsumerFeatures",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        "DisableAIDataAnalysis",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Software\Policies\Microsoft\Windows\Windows Search",
        "DisableWebSearch",
        DefaultValue::Delete,
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Search",
        "BingSearchEnabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\Search",
        "CortanaConsent",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SilentInstalledAppsEnabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SystemPaneSuggestionsEnabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SoftLandingEnabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SubscribedContent-310093Enabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "SubscribedContent-338389Enabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "Enabled",
        DefaultValue::Dword(1),
    ),
    rd(
        HKCU,
        r"Software\Microsoft\Siuf\Rules",
        "NumberOfSIFInMetricFiles",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        "AllowTelemetry",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableActivityFeed",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "StartupBoostEnabled",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "BackgroundModeEnabled",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Google\Chrome",
        "BackgroundModeEnabled",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "NoAutoRebootWithLoggedOnUsers",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "AlwaysAutoRebootAtScheduledTime",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\CrashControl",
        "AutoReboot",
        DefaultValue::Dword(1),
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\CrashControl",
        "CrashDumpEnabled",
        DefaultValue::Dword(7),
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\CrashControl",
        "Overwrite",
        DefaultValue::Delete,
    ),
    // Network stack.
    rd(
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Windows\Psched",
        "NonBestEffortLimit",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "NetworkThrottlingIndex",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "SystemResponsiveness",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "NegativeCacheTime",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "NetFailureCacheTime",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "MaxCacheTtl",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters",
        "NodeType",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "EnableDeadGWDetect",
        DefaultValue::Delete,
    ),
    // Vendor settings.
    rd(HKLM, NV_TWEAK, "ShaderCacheSize", DefaultValue::Delete),
    rd(
        HKLM,
        INTEL_TELEMETRY,
        "DisableTelemetry",
        DefaultValue::Delete,
    ),
    rd(
        HKLM,
        INTEL_GMM,
        "DedicatedSegmentSize",
        DefaultValue::Delete,
    ),
    rd(HKLM, INTEL_SHARED, "MaxLimitMB", DefaultValue::Delete),
    rd(HKLM, USBHUB3, "DisableSystemOnCHPE", DefaultValue::Delete),
    rd(
        HKLM,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Audio",
        "DisableProtectedAudioDG",
        DefaultValue::Delete,
    ),
    // Old context-menu override.
    rd(
        HKCU,
        r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32",
        "",
        DefaultValue::Delete,
    ),
];

const fn rd(
    hive: &'static str,
    path: &'static str,
    name: &'static str,
    value: DefaultValue,
) -> RegDefault {
    RegDefault {
        hive,
        path,
        name,
        value,
    }
}

fn key(hive: &str) -> RegKey {
    if hive == HKLM {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    }
}

fn apply_default(report: &mut RecoveryReport, item: &RegDefault) {
    let root = key(item.hive);
    match &item.value {
        DefaultValue::Delete => match root.open_subkey_with_flags(item.path, KEY_WRITE) {
            Ok(sub) => {
                if sub.get_raw_value(item.name).is_ok() {
                    match sub.delete_value(item.name) {
                        Ok(()) => report.changed(format!(
                            "delete {}\\{}\\{}",
                            item.hive, item.path, item.name
                        )),
                        Err(e) => report.failed(format!(
                            "delete {}\\{}\\{}: {}",
                            item.hive, item.path, item.name, e
                        )),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => report.failed(format!(
                "open {}\\{} for {}: {}",
                item.hive, item.path, item.name, e
            )),
        },
        DefaultValue::Dword(value) => {
            if let Ok((sub, _)) = root.create_subkey(item.path) {
                match sub.set_value(item.name, value) {
                    Ok(()) => report.changed(format!(
                        "set {}\\{}\\{} = {}",
                        item.hive, item.path, item.name, value
                    )),
                    Err(e) => report.failed(format!(
                        "set {}\\{}\\{}: {}",
                        item.hive, item.path, item.name, e
                    )),
                }
            } else {
                report.failed(format!(
                    "open {}\\{} for {}",
                    item.hive, item.path, item.name
                ));
            }
        }
        DefaultValue::Sz(value) => {
            if let Ok((sub, _)) = root.create_subkey(item.path) {
                match sub.set_value(item.name, value) {
                    Ok(()) => report.changed(format!(
                        "set {}\\{}\\{} = {:?}",
                        item.hive, item.path, item.name, value
                    )),
                    Err(e) => report.failed(format!(
                        "set {}\\{}\\{}: {}",
                        item.hive, item.path, item.name, e
                    )),
                }
            } else {
                report.failed(format!(
                    "open {}\\{} for {}",
                    item.hive, item.path, item.name
                ));
            }
        }
    }
}

fn delete_class_values(report: &mut RecoveryReport, class: &str, names: &[&str]) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let class_key = match root.open_subkey_with_flags(class, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            report.failed(format!("open HKLM\\{class}: {e}"));
            return;
        }
    };
    for sub_name in class_key.enum_keys().flatten() {
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{class}\\{sub_name}");
        let sub = match root.open_subkey_with_flags(&path, KEY_WRITE) {
            Ok(sub) => sub,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                report.failed(format!("open HKLM\\{path}: {e}"));
                continue;
            }
        };
        for name in names {
            if sub.get_raw_value(name).is_ok() {
                match sub.delete_value(name) {
                    Ok(()) => report.changed(format!("delete HKLM\\{path}\\{name}")),
                    Err(e) => report.failed(format!("delete HKLM\\{path}\\{name}: {e}")),
                }
            }
        }
    }
}

fn delete_audio_power_values(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let class = match root.open_subkey_with_flags(AUDIO_CLASS, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            report.failed(format!("open HKLM\\{AUDIO_CLASS}: {e}"));
            return;
        }
    };
    for sub_name in class.enum_keys().flatten() {
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{AUDIO_CLASS}\\{sub_name}\\PowerSettings");
        let power = match root.open_subkey_with_flags(&path, KEY_WRITE) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                report.failed(format!("open HKLM\\{path}: {e}"));
                continue;
            }
        };
        for name in ["ConservationIdleTime", "PerformanceIdleTime"] {
            if power.get_raw_value(name).is_ok() {
                match power.delete_value(name) {
                    Ok(()) => report.changed(format!("delete HKLM\\{path}\\{name}")),
                    Err(e) => report.failed(format!("delete HKLM\\{path}\\{name}: {e}")),
                }
            }
        }
    }
}

fn delete_nic_values(report: &mut RecoveryReport) {
    let names = [
        "*InterruptModeration",
        "*EEE",
        "EEELinkAdvertisement",
        "*LsoV4IPv4",
        "*LsoV4IPv6",
        "EnableGreenEthernet",
        "GigaLite",
        "PowerSavingMode",
    ];
    delete_class_values(report, NET_CLASS, &names);
}

fn delete_gpu_values(report: &mut RecoveryReport) {
    let names = [
        "PowerMizerEnable",
        "PowerMizerLevel",
        "PowerMizerLevelAC",
        "PerfLevelSrc",
        "D3PStateRegistryOverride",
        "RMPcieLinkMode",
        "DisableZeIntelGpu",
        "MaxPreRenderedFrames",
    ];
    delete_class_values(report, DISPLAY_CLASS, &names);
}

fn delete_msi_values(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let pci = match root.open_subkey_with_flags(PCI_ENUM, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            report.failed(format!("open HKLM\\{PCI_ENUM}: {e}"));
            return;
        }
    };
    for dev in pci.enum_keys().flatten() {
        let dev_path = format!("{PCI_ENUM}\\{dev}");
        let Ok(dev_key) = root.open_subkey_with_flags(&dev_path, KEY_READ) else {
            continue;
        };
        for inst in dev_key.enum_keys().flatten() {
            let inst_path = format!("{dev_path}\\{inst}");
            let Ok(inst_key) = root.open_subkey_with_flags(&inst_path, KEY_READ) else {
                continue;
            };
            let class: String = inst_key.get_value("Class").unwrap_or_default();
            if class != "Display" && class != "Net" && class != "SCSIAdapter" {
                continue;
            }
            let msi_path = format!("{inst_path}\\Device Parameters\\Interrupt Management\\MessageSignaledInterruptProperties");
            if let Ok(msi) = root.open_subkey_with_flags(&msi_path, KEY_WRITE) {
                for name in ["MSISupported", "MessageNumberLimit"] {
                    if msi.get_raw_value(name).is_ok() && msi.delete_value(name).is_ok() {
                        report.changed(format!("delete HKLM\\{msi_path}\\{name}"));
                    }
                }
            }
            let aff_path =
                format!("{inst_path}\\Device Parameters\\Interrupt Management\\Affinity Policy");
            if let Ok(aff) = root.open_subkey_with_flags(&aff_path, KEY_WRITE) {
                if aff.get_raw_value("DevicePriority").is_ok()
                    && aff.delete_value("DevicePriority").is_ok()
                {
                    report.changed(format!("delete HKLM\\{aff_path}\\DevicePriority"));
                }
            }
        }
    }
}

fn delete_usb_values(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let usb = match root.open_subkey_with_flags(USB_ENUM, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            report.failed(format!("open HKLM\\{USB_ENUM}: {e}"));
            return;
        }
    };
    for dev in usb.enum_keys().flatten() {
        let dev_path = format!("{USB_ENUM}\\{dev}");
        let Ok(dev_key) = root.open_subkey_with_flags(&dev_path, KEY_READ) else {
            continue;
        };
        for inst in dev_key.enum_keys().flatten() {
            let path = format!("{dev_path}\\{inst}\\Device Parameters");
            let Ok(param) = root.open_subkey_with_flags(&path, KEY_WRITE) else {
                continue;
            };
            if param
                .get_raw_value("EnhancedPowerManagementEnabled")
                .is_ok()
                && param.delete_value("EnhancedPowerManagementEnabled").is_ok()
            {
                report.changed(format!(
                    "delete HKLM\\{path}\\EnhancedPowerManagementEnabled"
                ));
            }
        }
    }
}

fn delete_tcp_interface_values(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let ifaces = match root.open_subkey_with_flags(TCP_INTERFACES, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            report.failed(format!("open HKLM\\{TCP_INTERFACES}: {e}"));
            return;
        }
    };
    for iface in ifaces.enum_keys().flatten() {
        let path = format!("{TCP_INTERFACES}\\{iface}");
        let Ok(sub) = root.open_subkey_with_flags(&path, KEY_WRITE) else {
            continue;
        };
        for name in ["TcpAckFrequency", "TCPNoDelay", "TcpDelAckTicks"] {
            if sub.get_raw_value(name).is_ok() && sub.delete_value(name).is_ok() {
                report.changed(format!("delete HKLM\\{path}\\{name}"));
            }
        }
    }
}

fn delete_old_context_menu(report: &mut RecoveryReport) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let path = r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
    match hkcu.open_subkey(path) {
        Ok(_) => match hkcu.delete_subkey_all(path) {
            Ok(()) => report.changed(format!("delete HKCU\\{path}")),
            Err(e) => report.failed(format!("delete HKCU\\{path}: {e}")),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => report.failed(format!("open HKCU\\{path}: {e}")),
    }
}

fn delete_copilot_policies(report: &mut RecoveryReport) {
    for (hive, path) in [
        (HKCU, r"Software\Policies\Microsoft\Windows\WindowsCopilot"),
        (HKLM, r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot"),
        (HKLM, r"SOFTWARE\Policies\Microsoft\Dsh"),
    ] {
        let root = key(hive);
        match root.open_subkey(path) {
            Ok(_) => match root.delete_subkey_all(path) {
                Ok(()) => report.changed(format!("delete {hive}\\{path}")),
                Err(e) => report.failed(format!("delete {hive}\\{path}: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => report.failed(format!("open {hive}\\{path}: {e}")),
        }
    }
}

const SERVICE_AUTO: &[&str] = &[
    "AdobeARMservice",
    "DiagTrack",
    "MapsBroker",
    "PcaSvc",
    "gupdate",
    "AMD External Events Utility",
    "edgeupdate",
    "SteelSeriesCaptureSvc",
    "NVIDIAServerProvider",
    "AcerCareService",
    "NitroSenseService",
    "AcerUpgradeAgentService",
    "AcerQASvc",
    "AcerCollectionService",
];

const SERVICE_MANUAL: &[&str] = &[
    "diagnosticshub.standardcollector.service",
    "dmwappushservice",
    "lfsvc",
    "gupdatem",
    "TabletInputService",
    "BthAvctpSvc",
    "SEMgrSvc",
    "AUEPLauncher",
    "tbaseprovisioning",
    "XboxGipSvc",
    "XblAuthManager",
    "XblGameSave",
    "XboxNetApiSvc",
    "AJRouter",
    "PhoneSvc",
    "icssvc",
    "Fax",
    "MSiSCSI",
    "WpcMonSvc",
    "RetailDemo",
    "autotimesvc",
    "edgeupdatem",
    "MicrosoftEdgeElevationService",
    "WerSvc",
];

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_service_start(
    scm: isize,
    name: &str,
    start: u32,
    start_now: bool,
    report: &mut RecoveryReport,
) {
    let wanted = SERVICE_CHANGE_CONFIG | if start_now { SERVICE_START } else { 0 };
    let handle = unsafe {
        let w = wide(name);
        OpenServiceW(scm, w.as_ptr(), wanted)
    };
    if handle == 0 {
        // Missing services are normal on machines that never installed the vendor app.
        // Never create a ghost service key for a name that SCM does not know.
        let err = unsafe { crate::win::GetLastError() };
        if err != ERROR_SERVICE_DOES_NOT_EXIST {
            report.failed(format!(
                "open service {name}: {}",
                crate::win::win32_error(err)
            ));
        }
        return;
    }
    unsafe {
        let changed = ChangeServiceConfigW(
            handle,
            SERVICE_NO_CHANGE,
            start,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            std::ptr::null_mut(),
            null(),
            null(),
            null(),
            null(),
        );
        if changed != 0 {
            report.changed(format!("service {name} start={start}"));
            if start_now {
                let started = StartServiceW(handle, 0, std::ptr::null());
                if started != 0 {
                    report.changed(format!("service {name} started"));
                } else {
                    let err = crate::win::GetLastError();
                    if err != ERROR_SERVICE_ALREADY_RUNNING {
                        report.warnings.push(format!(
                            "service {name} was configured to start but Windows refused the start: {}",
                            crate::win::win32_error(err)
                        ));
                    }
                }
            }
        } else {
            report.failed(format!("service {name} config start={start}"));
        }
        let _ = CloseServiceHandle(handle);
    }
}

fn restore_services(report: &mut RecoveryReport) {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        report.failed("SCM open for service recovery".into());
        return;
    }
    for name in SERVICE_AUTO {
        set_service_start(scm, name, SERVICE_AUTO_START, true, report);
    }
    for name in SERVICE_MANUAL {
        set_service_start(scm, name, SERVICE_DEMAND_START, false, report);
    }
    // Per-user AppX services share a prefix and are disabled by the old tool.
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(services) =
        root.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
    {
        for name in services.enum_keys().flatten() {
            let dynamic = name.starts_with("OneSyncSvc_")
                || name.starts_with("MessagingService_")
                || name.starts_with("PimIndexMaintenanceSvc_");
            if dynamic {
                set_service_start(scm, &name, SERVICE_DEMAND_START, false, report);
            }
        }
    }
    unsafe {
        let _ = CloseServiceHandle(scm);
    }
}

fn restore_old_snapshot(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(snap) = root.open_subkey_with_flags(r"SOFTWARE\JA_Optimizer\Snapshot", KEY_READ) else {
        return;
    };
    report.old_snapshot = true;

    if let Ok(mm) = snap.open_subkey(r"Kernel\MM") {
        let mm_key = root.open_subkey_with_flags(MM, KEY_WRITE);
        if let Ok(mm_key) = mm_key {
            for (name, value) in mm.enum_values().flatten() {
                if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                    let v = u32::from_le_bytes([
                        value.bytes[0],
                        value.bytes[1],
                        value.bytes[2],
                        value.bytes[3],
                    ]);
                    if mm_key.set_value(&name, &v).is_ok() {
                        report.changed(format!("snapshot MM\\{name} = {v}"));
                    }
                }
            }
        }
    }
    if let Ok(power) = snap.open_subkey(r"Kernel\Power") {
        if let Ok(key) = root.open_subkey_with_flags(POWER_THROTTLING, KEY_WRITE) {
            for (name, value) in power.enum_values().flatten() {
                if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                    let v = u32::from_le_bytes([
                        value.bytes[0],
                        value.bytes[1],
                        value.bytes[2],
                        value.bytes[3],
                    ]);
                    if key.set_value(&name, &v).is_ok() {
                        report.changed(format!("snapshot Power\\{name} = {v}"));
                    }
                }
            }
        }
    }
    if let Ok(services) = snap.open_subkey(r"Services") {
        for (name, value) in services.enum_values().flatten() {
            if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                let v = u32::from_le_bytes([
                    value.bytes[0],
                    value.bytes[1],
                    value.bytes[2],
                    value.bytes[3],
                ]);
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
                if let Ok((key, _)) = root.create_subkey(&path) {
                    if key.set_value("Start", &v).is_ok() {
                        report.changed(format!("snapshot service {name} start={v}"));
                    }
                }
            }
        }
    }
    if let Ok(net) = snap.open_subkey(r"Net") {
        for (iface, values) in net
            .enum_keys()
            .flatten()
            .filter_map(|k| net.open_subkey(&k).ok().map(|v| (k, v)))
        {
            let path = format!(r"{TCP_INTERFACES}\{iface}");
            if let Ok((key, _)) = root.create_subkey(&path) {
                for (name, value) in values.enum_values().flatten() {
                    if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                        let v = u32::from_le_bytes([
                            value.bytes[0],
                            value.bytes[1],
                            value.bytes[2],
                            value.bytes[3],
                        ]);
                        if key.set_value(&name, &v).is_ok() {
                            report.changed(format!("snapshot Net\\{iface}\\{name} = {v}"));
                        }
                    }
                }
            }
        }
    }
    restore_snapshot_interrupts(report, &snap);
}

fn find_pci_instance(instance: &str) -> Option<String> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let pci = root.open_subkey_with_flags(PCI_ENUM, KEY_READ).ok()?;
    for dev in pci.enum_keys().flatten() {
        let dev_path = format!("{PCI_ENUM}\\{dev}");
        let dev_key = root.open_subkey_with_flags(&dev_path, KEY_READ).ok()?;
        for inst in dev_key.enum_keys().flatten() {
            if inst.eq_ignore_ascii_case(instance) {
                return Some(format!("{dev_path}\\{inst}"));
            }
        }
    }
    None
}

fn restore_snapshot_interrupts(report: &mut RecoveryReport, snap: &RegKey) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(msi) = snap.open_subkey("MSI") {
        for (instance, values) in msi
            .enum_keys()
            .flatten()
            .filter_map(|k| msi.open_subkey(&k).ok().map(|v| (k, v)))
        {
            let Some(inst_path) = find_pci_instance(&instance) else {
                report.warnings.push(format!(
                    "snapshot MSI instance {instance} is no longer present"
                ));
                continue;
            };
            let path = format!(
                "{inst_path}\\Device Parameters\\Interrupt Management\\MessageSignaledInterruptProperties"
            );
            if let Ok((key, _)) = root.create_subkey(&path) {
                for (name, value) in values.enum_values().flatten() {
                    if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                        let v = u32::from_le_bytes([
                            value.bytes[0],
                            value.bytes[1],
                            value.bytes[2],
                            value.bytes[3],
                        ]);
                        if key.set_value(&name, &v).is_ok() {
                            report.changed(format!("snapshot MSI\\{instance}\\{name} = {v}"));
                        }
                    }
                }
            }
        }
    }
    if let Ok(aff) = snap.open_subkey("Affinity") {
        for (instance, values) in aff
            .enum_keys()
            .flatten()
            .filter_map(|k| aff.open_subkey(&k).ok().map(|v| (k, v)))
        {
            let Some(inst_path) = find_pci_instance(&instance) else {
                continue;
            };
            let path =
                format!("{inst_path}\\Device Parameters\\Interrupt Management\\Affinity Policy");
            if let Ok((key, _)) = root.create_subkey(&path) {
                for (name, value) in values.enum_values().flatten() {
                    if value.vtype == REG_DWORD && value.bytes.len() >= 4 {
                        let v = u32::from_le_bytes([
                            value.bytes[0],
                            value.bytes[1],
                            value.bytes[2],
                            value.bytes[3],
                        ]);
                        if key.set_value(&name, &v).is_ok() {
                            report.changed(format!("snapshot Affinity\\{instance}\\{name} = {v}"));
                        }
                    }
                }
            }
        }
    }
}

fn run_command(report: &mut RecoveryReport, label: &str, program: &str, args: &[&str]) {
    match Command::new(program).args(args).status() {
        Ok(status) if status.success() => report.changed(label.to_string()),
        Ok(status) => report.failed(format!("{label}: exit {}", status.code().unwrap_or(-1))),
        Err(e) => report.failed(format!("{label}: {e}")),
    }
}

fn run_bcd(report: &mut RecoveryReport) {
    for key in ["disabledynamictick", "tscsyncpolicy", "useplatformclock"] {
        run_command(
            report,
            &format!("bcdedit /deletevalue {key}"),
            "bcdedit",
            &["/deletevalue", key],
        );
    }
    run_command(
        report,
        "bcdedit /set hypervisorlaunchtype auto",
        "bcdedit",
        &["/set", "hypervisorlaunchtype", "auto"],
    );
}

fn run_network_and_fs(report: &mut RecoveryReport) {
    run_command(
        report,
        "MMAgent memory compression + page combining enabled",
        "powershell",
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Enable-MMAgent -MemoryCompression -PageCombining -ErrorAction Stop",
        ],
    );
    run_command(
        report,
        "fsutil TRIM/delete-notify default enabled",
        "fsutil",
        &["behavior", "set", "DisableDeleteNotify", "0"],
    );
    run_command(
        report,
        "fsutil 8.3-name default restored",
        "fsutil",
        &["8dot3name", "set", "2"],
    );

    for args in [
        ["int", "tcp", "set", "global", "ecncapability=default"],
        ["int", "tcp", "set", "global", "timestamps=default"],
        ["int", "tcp", "set", "global", "initialRto=3000"],
        ["int", "tcp", "set", "heuristics", "enabled"],
    ] {
        run_command(report, &format!("netsh {}", args.join(" ")), "netsh", &args);
    }
    let task_exists = Command::new("schtasks")
        .args(["/query", "/tn", "JA_Performance_Suite_AutoStart"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if task_exists {
        run_command(
            report,
            "old JA_Performance_Suite_AutoStart scheduled task removed",
            "schtasks",
            &["/delete", "/tn", "JA_Performance_Suite_AutoStart", "/f"],
        );
    }
}

fn capture_value(report: &mut RecoveryReport, hive: &str, path: &str, name: &str) {
    if report.profile_backup.iter().any(|entry| {
        entry.hive.eq_ignore_ascii_case(hive)
            && entry.path.eq_ignore_ascii_case(path)
            && entry.name.eq_ignore_ascii_case(name)
    }) {
        return;
    }
    let raw = key(hive)
        .open_subkey_with_flags(path, KEY_READ)
        .ok()
        .and_then(|sub| sub.get_raw_value(name).ok());
    report.profile_backup.push(LegacyValueBackup {
        hive: hive.to_string(),
        path: path.to_string(),
        name: name.to_string(),
        bytes: raw.as_ref().map(|value| value.bytes.clone()),
        vtype: raw
            .as_ref()
            .map(|value| value.vtype.clone() as u32)
            .unwrap_or(0),
    });
}

fn write_dword(report: &mut RecoveryReport, hive: &str, path: &str, name: &str, value: u32) {
    capture_value(report, hive, path, name);
    let root = key(hive);
    match root.create_subkey(path) {
        Ok((sub, _)) => match sub.set_value(name, &value) {
            Ok(()) => report.changed(format!("set {hive}\\{path}\\{name} = {value}")),
            Err(e) => report.failed(format!("set {hive}\\{path}\\{name}: {e}")),
        },
        Err(e) => report.failed(format!("open {hive}\\{path}: {e}")),
    }
}

fn write_sz(report: &mut RecoveryReport, hive: &str, path: &str, name: &str, value: &str) {
    capture_value(report, hive, path, name);
    let root = key(hive);
    match root.create_subkey(path) {
        Ok((sub, _)) => {
            let owned = value.to_string();
            match sub.set_value(name, &owned) {
                Ok(()) => report.changed(format!("set {hive}\\{path}\\{name} = {value:?}")),
                Err(e) => report.failed(format!("set {hive}\\{path}\\{name}: {e}")),
            }
        }
        Err(e) => report.failed(format!("open {hive}\\{path}: {e}")),
    }
}

fn apply_nic_profile(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(class) = root.open_subkey_with_flags(NET_CLASS, KEY_READ) else {
        return;
    };
    for sub_name in class.enum_keys().flatten() {
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{NET_CLASS}\\{sub_name}");
        for (name, value) in [
            ("*InterruptModeration", "0"),
            ("*EEE", "0"),
            ("EEELinkAdvertisement", "0"),
            ("EnableGreenEthernet", "0"),
            ("GigaLite", "0"),
            ("PowerSavingMode", "0"),
        ] {
            write_sz(report, HKLM, &path, name, value);
        }
    }
}

fn apply_audio_profile(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(class) = root.open_subkey_with_flags(AUDIO_CLASS, KEY_READ) else {
        return;
    };
    for sub_name in class.enum_keys().flatten() {
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{AUDIO_CLASS}\\{sub_name}\\PowerSettings");
        if let Ok((power, _)) = root.create_subkey(&path) {
            capture_value(report, HKLM, &path, "ConservationIdleTime");
            capture_value(report, HKLM, &path, "PerformanceIdleTime");
            let zero = winreg::RegValue {
                bytes: vec![0, 0, 0, 0],
                vtype: REG_BINARY,
            };
            if power.set_raw_value("ConservationIdleTime", &zero).is_ok()
                && power.set_raw_value("PerformanceIdleTime", &zero).is_ok()
            {
                report.changed(format!("set audio idle timers zero: {path}"));
            }
        }
    }
}

fn apply_display_flip_queue(report: &mut RecoveryReport) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(class) = root.open_subkey_with_flags(DISPLAY_CLASS, KEY_READ) else {
        return;
    };
    for sub_name in class.enum_keys().flatten() {
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{DISPLAY_CLASS}\\{sub_name}");
        write_dword(report, HKLM, &path, "MaxPreRenderedFrames", 1);
    }
}

fn apply_pro_audio(report: &mut RecoveryReport) {
    let path =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Pro Audio";
    for (name, value) in [
        ("Affinity", 0u32),
        ("Clock Rate", 10000u32),
        ("GPU Priority", 8u32),
        ("Priority", 1u32),
    ] {
        write_dword(report, HKLM, path, name, value);
    }
    write_sz(report, HKLM, path, "Background Only", "False");
    write_sz(report, HKLM, path, "Scheduling Category", "High");
    write_sz(report, HKLM, path, "SFIO Priority", "High");
}

fn apply_legacy_bcd(report: &mut RecoveryReport) {
    run_command(
        report,
        "bcdedit /set disabledynamictick yes",
        "bcdedit",
        &["/set", "disabledynamictick", "yes"],
    );
    run_command(
        report,
        "bcdedit /deletevalue useplatformclock",
        "bcdedit",
        &["/deletevalue", "useplatformclock"],
    );
    run_command(
        report,
        "bcdedit /set tscsyncpolicy Enhanced",
        "bcdedit",
        &["/set", "tscsyncpolicy", "Enhanced"],
    );
    run_command(
        report,
        "bcdedit /set hypervisorlaunchtype off",
        "bcdedit",
        &["/set", "hypervisorlaunchtype", "off"],
    );
}

/// Applies the still-functional subset of the old Acer profile.
///
/// This deliberately excludes the old tool's placebo or harmful writes:
/// `PowerMizer*`, `DisableZeIntelGpu`, Intel VRAM clamps, LSO disable,
/// `MessageNumberLimit=2048`, prefetch disable, Defender exclusions,
/// process-mitigation removal and event-log wiping. Run `recover()` to reverse.
pub fn apply_profile() -> RecoveryReport {
    let mut report = RecoveryReport::default();
    apply_legacy_bcd(&mut report);
    write_dword(
        &mut report,
        HKLM,
        DEVICE_GUARD,
        "EnableVirtualizationBasedSecurity",
        0,
    );
    write_dword(
        &mut report,
        HKLM,
        DEVICE_GUARD,
        "RequirePlatformSecurityFeatures",
        0,
    );
    write_dword(&mut report, HKLM, HVCI, "Enabled", 0);
    write_dword(&mut report, HKLM, GRAPHICS, "HwSchMode", 2);
    write_dword(&mut report, HKLM, GRAPHICS, "TdrDelay", 8);
    write_dword(&mut report, HKLM, GRAPHICS, "TdrDdiDelay", 8);
    write_dword(&mut report, HKLM, GRAPHICS, "TdrLevel", 3);
    write_dword(&mut report, HKLM, DWM, "OverlayTestMode", 5);
    write_dword(
        &mut report,
        HKLM,
        NT_WINDOWS,
        "GDIProcessHandleQuota",
        65536,
    );
    write_dword(
        &mut report,
        HKLM,
        NT_WINDOWS,
        "USERProcessHandleQuota",
        18000,
    );
    write_dword(&mut report, HKLM, STORNVME, "InterruptCoalescingTime", 0);
    write_dword(&mut report, HKLM, STORNVME, "InterruptCoalescingEntry", 0);
    write_dword(&mut report, HKLM, STORNVME, "IoQueueDepth", 256);
    write_dword(&mut report, HKLM, FTH, "Enabled", 0);
    write_dword(
        &mut report,
        HKLM,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "NetworkThrottlingIndex",
        0xFFFF_FFFF,
    );
    write_dword(
        &mut report,
        HKLM,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "SystemResponsiveness",
        0,
    );
    apply_nic_profile(&mut report);
    apply_audio_profile(&mut report);
    apply_display_flip_queue(&mut report);
    apply_pro_audio(&mut report);
    write_dword(
        &mut report,
        HKCU,
        r"Control Panel\Desktop",
        "FontSmoothingGamma",
        1000,
    );
    write_dword(
        &mut report,
        HKLM,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "BackgroundModeEnabled",
        0,
    );
    write_dword(
        &mut report,
        HKLM,
        r"SOFTWARE\Policies\Google\Chrome",
        "BackgroundModeEnabled",
        0,
    );
    report.warnings.push(
        "Reboot is required for BCD timers, VBS/HVCI, TDR and GPU scheduling changes. \
         TDR 8s and VBS-off reduce security/diagnostic protection; this is an explicit benchmark profile. \
         Reverse restore applies conservative Windows defaults, not a byte-for-byte record of your \
         pre-profile values."
            .into(),
    );
    report
}

fn restore_profile_backup(report: &mut RecoveryReport, values: &[LegacyValueBackup]) {
    for value in values {
        let root = key(&value.hive);
        match &value.bytes {
            Some(bytes) => {
                let vtype: RegType = match value.vtype {
                    1 => REG_SZ,
                    2 => REG_EXPAND_SZ,
                    3 => REG_BINARY,
                    4 => REG_DWORD,
                    7 => REG_MULTI_SZ,
                    11 => REG_QWORD,
                    _ => REG_BINARY,
                };
                let result = root.create_subkey(&value.path).and_then(|(sub, _)| {
                    let raw = RegValue {
                        bytes: bytes.clone(),
                        vtype,
                    };
                    sub.set_raw_value(&value.name, &raw)
                });
                match result {
                    Ok(()) => report.changed(format!(
                        "restore saved {}\\{}\\{}",
                        value.hive, value.path, value.name
                    )),
                    Err(e) => report.failed(format!(
                        "restore saved {}\\{}\\{}: {}",
                        value.hive, value.path, value.name, e
                    )),
                }
            }
            None => {
                if let Ok(sub) = root.open_subkey_with_flags(&value.path, KEY_WRITE) {
                    if sub.get_raw_value(&value.name).is_ok() {
                        match sub.delete_value(&value.name) {
                            Ok(()) => report.changed(format!(
                                "delete {}\\{}\\{}",
                                value.hive, value.path, value.name
                            )),
                            Err(e) => report.failed(format!(
                                "delete {}\\{}\\{}: {}",
                                value.hive, value.path, value.name, e
                            )),
                        }
                    }
                }
            }
        }
    }
}

/// Reverses every known write made by the old standalone tool.
///
/// The old snapshot and any exact backup recorded by this application's own
/// legacy-profile action are restored last, so they win over the conservative
/// reverse defaults. Event logs and deleted temp files cannot be reconstructed.
pub fn recover(profile_backup: Option<&[LegacyValueBackup]>) -> RecoveryReport {
    let mut report = RecoveryReport::default();
    for item in REG_DEFAULTS {
        apply_default(&mut report, item);
    }
    delete_nic_values(&mut report);
    delete_gpu_values(&mut report);
    delete_audio_power_values(&mut report);
    delete_msi_values(&mut report);
    delete_usb_values(&mut report);
    delete_tcp_interface_values(&mut report);
    delete_old_context_menu(&mut report);
    delete_copilot_policies(&mut report);
    restore_services(&mut report);
    run_bcd(&mut report);
    run_network_and_fs(&mut report);
    restore_old_snapshot(&mut report);
    if let Some(backup) = profile_backup {
        if !backup.is_empty() {
            restore_profile_backup(&mut report, backup);
            report.warnings.push(
                "Values recorded before this application applied the legacy benchmark subset were restored last; BCD timer values still use conservative defaults.".into(),
            );
        }
    }
    report.warnings.push(
        "Event logs cleared by the old tool, deleted temp files and removed restore points cannot be reconstructed.".into(),
    );
    report.warnings.push(
        "VBS/HVCI and hypervisor launch are being re-enabled. If a driver is incompatible, use Safe Mode and roll back the Device Guard values; keep recovery media available.".into(),
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn reverse_table_has_no_duplicate_targets() {
        let mut seen = HashSet::new();
        for item in REG_DEFAULTS {
            let key = (item.hive, item.path, item.name);
            assert!(seen.insert(key), "duplicate reverse target {key:?}");
        }
    }

    #[test]
    fn service_default_lists_do_not_overlap() {
        let auto: HashSet<&str> = SERVICE_AUTO.iter().copied().collect();
        for name in SERVICE_MANUAL {
            assert!(!auto.contains(name), "service in both lists: {name}");
        }
    }

    #[test]
    fn summary_reports_snapshot_status() {
        let mut report = RecoveryReport::default();
        assert!(report.summary().contains("no legacy snapshot"));
        report.old_snapshot = true;
        assert!(report.summary().contains("legacy snapshot used"));
    }
}

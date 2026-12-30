//! Minimal, explicit Win32/NT bindings used by the governor.
//!
//! The original utility mixed real APIs with unchecked calls and hard-coded
//! machine assumptions. This module keeps the surface small, checks every
//! status that matters, and exposes small safe helpers to the rest of the app.

#![allow(
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals,
    dead_code
)]

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

pub type BOOL = i32;
pub type HANDLE = isize;
pub type NTSTATUS = i32;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const ALL_PROCESSOR_GROUPS: u32 = 0xFFFF;
pub const APP_ICON_ID: usize = 1;
pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
pub const ES_CONTINUOUS: u32 = 0x8000_0000;
pub const SPI_SETMOUSE: u32 = 0x0004;
pub const SPIF_UPDATEINIFILE: u32 = 0x0001;
pub const SPIF_SENDCHANGE: u32 = 0x0002;

pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
pub const INVALID_HANDLE_VALUE: HANDLE = -1;

pub const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
pub const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
pub const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
pub const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
pub const REALTIME_PRIORITY_CLASS: u32 = 0x0000_0100;

pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
pub const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
pub const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

pub const NtProcessIoPriority: u32 = 33;
pub const NtProcessPagePriority: u32 = 39;
pub const ProcessMemoryPriorityClass: u32 = 0;
pub const ProcessPowerThrottlingClass: u32 = 4;

pub const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
pub const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 1;

pub const IO_PRIORITY_VERY_LOW: u32 = 0;
pub const IO_PRIORITY_LOW: u32 = 1;
pub const IO_PRIORITY_NORMAL: u32 = 2;
pub const IO_PRIORITY_HIGH: u32 = 3;

pub const MEMORY_PRIORITY_VERY_LOW: u32 = 1;
pub const MEMORY_PRIORITY_LOW: u32 = 2;
pub const MEMORY_PRIORITY_MEDIUM: u32 = 3;
pub const MEMORY_PRIORITY_BELOW_NORMAL: u32 = 4;
pub const MEMORY_PRIORITY_NORMAL: u32 = 5;

pub const GWL_EXSTYLE: i32 = -20;
pub const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
pub const WS_EX_APPWINDOW: isize = 0x0004_0000;
pub const WS_POPUP: u32 = 0x8000_0000;
pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOMOVE: u32 = 0x0002;
pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_FRAMECHANGED: u32 = 0x0020;
pub const SW_HIDE: i32 = 0;
pub const SW_SHOW: i32 = 5;
pub const SW_RESTORE: i32 = 9;
pub const SW_SHOWNORMAL: i32 = 1;
pub const CS_DBLCLKS: u32 = 0x0008;

pub const WM_NULL: u32 = 0x0000;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_USER: u32 = 0x0400;
pub const WM_TRAYICON: u32 = WM_USER + 301;
pub const WM_TRAY_RETRY: u32 = WM_USER + 302;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const MONITOR_DEFAULTTONEAREST: u32 = 2;

pub const NIM_ADD: u32 = 0x0000_0000;
pub const NIM_DELETE: u32 = 0x0000_0002;
pub const NIF_MESSAGE: u32 = 0x0000_0001;
pub const NIF_ICON: u32 = 0x0000_0002;
pub const NIF_TIP: u32 = 0x0000_0004;
pub const IDI_APPLICATION: isize = 32512;
pub const MF_STRING: u32 = 0x0000_0000;
pub const MF_SEPARATOR: u32 = 0x0000_0800;
pub const MF_CHECKED: u32 = 0x0000_0008;
pub const TPM_RETURNCMD: u32 = 0x0100;
pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const IDM_SHOW: u32 = 3001;
pub const IDM_PAUSE: u32 = 3002;
pub const IDM_EXIT: u32 = 3003;

pub const MB_OK: u32 = 0x0000_0000;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;
pub const MB_ICONWARNING: u32 = 0x0000_0030;
pub const MB_SETFOREGROUND: u32 = 0x0001_0000;

pub const FORMAT_MESSAGE_ALLOCATE_BUFFER: u32 = 0x0000_0100;
pub const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0000_0200;
pub const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x0000_1000;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004u32 as NTSTATUS;
pub const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022u32 as NTSTATUS;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000Du32 as NTSTATUS;
pub const STATUS_PRIVILEGE_NOT_HELD: NTSTATUS = 0xC000_0061u32 as NTSTATUS;

pub const RELATION_PROCESSOR_CORE: u32 = 0;
pub const RELATION_CACHE: u32 = 2;
/// PROCESSOR_CACHE_TYPE: CacheUnified = 0, CacheInstruction = 1,
/// CacheData = 2, CacheTrace = 3.
pub const CACHE_UNIFIED: u32 = 0;

// ---------------------------------------------------------------------------
// Structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

impl FILETIME {
    pub fn ticks(self) -> u64 {
        ((self.dwHighDateTime as u64) << 32) | self.dwLowDateTime as u64
    }
}

#[repr(C)]
pub struct MEMORYSTATUSEX {
    pub dwLength: u32,
    pub dwMemoryLoad: u32,
    pub ullTotalPhys: u64,
    pub ullAvailPhys: u64,
    pub ullTotalPageFile: u64,
    pub ullAvailPageFile: u64,
    pub ullTotalVirtual: u64,
    pub ullAvailVirtual: u64,
    pub ullAvailExtendedVirtual: u64,
}

#[repr(C)]
pub struct PERFORMANCE_INFORMATION {
    pub cb: u32,
    pub CommitTotal: usize,
    pub CommitLimit: usize,
    pub CommitPeak: usize,
    pub PhysicalTotal: usize,
    pub PhysicalAvailable: usize,
    pub SystemCache: usize,
    pub KernelTotal: usize,
    pub KernelPaged: usize,
    pub KernelNonpaged: usize,
    pub PageSize: usize,
    pub HandleCount: u32,
    pub ProcessCount: u32,
    pub ThreadCount: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION {
    pub IdleTime: i64,
    pub KernelTime: i64,
    pub UserTime: i64,
    pub DpcTime: i64,
    pub InterruptTime: i64,
    pub InterruptCount: u32,
}

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ProcessID: u32,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: u32,
    pub cntThreads: u32,
    pub th32ParentProcessID: u32,
    pub pcPriClassBase: i32,
    pub dwFlags: u32,
    pub szExeFile: [u16; 260],
}

#[repr(C)]
pub struct THREADENTRY32 {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ThreadID: u32,
    pub th32OwnerProcessID: u32,
    pub tpBasePri: i32,
    pub tpDeltaPri: i32,
    pub dwFlags: u32,
}

#[repr(C)]
pub struct PROCESS_MEMORY_COUNTERS_EX {
    pub cb: u32,
    pub PageFaultCount: u32,
    pub PeakWorkingSetSize: usize,
    pub WorkingSetSize: usize,
    pub QuotaPeakPagedPoolUsage: usize,
    pub QuotaPagedPoolUsage: usize,
    pub QuotaPeakNonPagedPoolUsage: usize,
    pub QuotaNonPagedPoolUsage: usize,
    pub PagefileUsage: usize,
    pub PeakPagefileUsage: usize,
    pub PrivateUsage: usize,
}

#[repr(C)]
pub struct PROCESS_POWER_THROTTLING_STATE {
    pub Version: u32,
    pub ControlMask: u32,
    pub StateMask: u32,
}

#[repr(C)]
pub struct MEMORY_PRIORITY_INFORMATION {
    pub MemoryPriority: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct PROCESSOR_NUMBER {
    pub Group: u16,
    pub Number: u8,
    pub Reserved: u8,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct GROUP_AFFINITY {
    pub Mask: usize,
    pub Group: u16,
    pub Reserved: [u16; 3],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct LUID {
    pub LowPart: u32,
    pub HighPart: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct LUID_AND_ATTRIBUTES {
    pub Luid: LUID,
    pub Attributes: u32,
}

#[repr(C)]
pub struct TOKEN_PRIVILEGES {
    pub PrivilegeCount: u32,
    pub Privileges: [LUID_AND_ATTRIBUTES; 1],
}

#[repr(C)]
pub struct TOKEN_ELEVATION {
    pub TokenIsElevated: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HANDLE,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt: POINT,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct MONITORINFO {
    pub cbSize: u32,
    pub rcMonitor: RECT,
    pub rcWork: RECT,
    pub dwFlags: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SYSTEM_POWER_STATUS {
    pub ACLineStatus: u8,
    pub BatteryFlag: u8,
    pub BatteryLifePercent: u8,
    pub SystemStatusFlag: u8,
    pub BatteryLifeTime: u32,
    pub BatteryFullLifeTime: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ForegroundInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub fullscreen: bool,
    pub title: String,
}

#[repr(C)]
pub struct WNDCLASSW {
    pub style: u32,
    pub lpfnWndProc: Option<unsafe extern "system" fn(HANDLE, u32, usize, isize) -> isize>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HANDLE,
    pub hIcon: HANDLE,
    pub hCursor: HANDLE,
    pub hbrBackground: HANDLE,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NOTIFYICONDATAW {
    pub cbSize: u32,
    pub hWnd: HANDLE,
    pub uID: u32,
    pub uFlags: u32,
    pub uCallbackMessage: u32,
    pub hIcon: HANDLE,
    pub szTip: [u16; 128],
    pub dwState: u32,
    pub dwStateMask: u32,
    pub szInfo: [u16; 256],
    pub uTimeoutOrVersion: u32,
    pub szInfoTitle: [u16; 64],
    pub dwInfoFlags: u32,
    pub guidItem: GUID,
    pub hBalloonIcon: HANDLE,
}

#[repr(C)]
pub struct SHELLEXECUTEINFOW {
    pub cbSize: u32,
    pub fMask: u32,
    pub hwnd: HANDLE,
    pub lpVerb: *const u16,
    pub lpFile: *const u16,
    pub lpParameters: *const u16,
    pub lpDirectory: *const u16,
    pub nShow: i32,
    pub hInstApp: HANDLE,
    pub lpIDList: *mut c_void,
    pub lpClass: *const u16,
    pub hkeyClass: HANDLE,
    pub dwHotKey: u32,
    pub hIconOrMonitor: HANDLE,
    pub hProcess: HANDLE,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CACHE_DESCRIPTOR {
    pub Level: u8,
    pub Associativity: u8,
    pub LineSize: u16,
    pub CacheSize: u32,
    pub Type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESSOR_CORE {
    pub Flags: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NUMA_NODE {
    pub NodeNumber: u32,
}

#[repr(C)]
pub union SLPI_UNION {
    pub ProcessorCore: PROCESSOR_CORE,
    pub NumaNode: NUMA_NODE,
    pub Cache: CACHE_DESCRIPTOR,
    /// The native union is padded to 16 bytes / 8-byte alignment by
    /// `ULONGLONG Reserved[2]`. Omitting it makes the whole record 24 bytes
    /// instead of 32 and corrupts every topology parse.
    pub Reserved: [u64; 2],
}

#[repr(C)]
pub struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION {
    pub ProcessorMask: usize,
    pub Relationship: u32,
    pub U: SLPI_UNION,
}

#[repr(C)]
pub struct SYSTEM_INFO {
    pub wProcessorArchitecture: u16,
    pub wReserved: u16,
    pub dwPageSize: u32,
    pub lpMinimumApplicationAddress: *mut c_void,
    pub lpMaximumApplicationAddress: *mut c_void,
    pub dwActiveProcessorMask: usize,
    pub dwNumberOfProcessors: u32,
    pub dwProcessorType: u32,
    pub dwAllocationGranularity: u32,
    pub wProcessorLevel: u16,
    pub wProcessorRevision: u16,
}

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThreadId() -> u32;
    pub fn SetThreadExecutionState(esFlags: u32) -> u32;
    pub fn GetModuleHandleW(lpModuleName: *const u16) -> HANDLE;
    pub fn GetModuleFileNameW(hModule: HANDLE, lpFilename: *mut u16, nSize: u32) -> u32;
    pub fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: u32,
    ) -> BOOL;
    pub fn GetLastError() -> u32;
    pub fn SetLastError(dwErrCode: u32);
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn CreateMutexW(
        lpMutexAttributes: *const c_void,
        bInitialOwner: BOOL,
        lpName: *const u16,
    ) -> HANDLE;
    pub fn GlobalMemoryStatusEx(lpBuffer: *mut MEMORYSTATUSEX) -> BOOL;
    pub fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> BOOL;
    pub fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> HANDLE;
    pub fn OpenThread(dwDesiredAccess: u32, bInheritHandle: BOOL, dwThreadId: u32) -> HANDLE;
    pub fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
    pub fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Thread32First(hSnapshot: HANDLE, lpte: *mut THREADENTRY32) -> BOOL;
    pub fn Thread32Next(hSnapshot: HANDLE, lpte: *mut THREADENTRY32) -> BOOL;
    pub fn SetPriorityClass(hProcess: HANDLE, dwPriorityClass: u32) -> BOOL;
    pub fn GetPriorityClass(hProcess: HANDLE) -> u32;
    pub fn GetProcessAffinityMask(
        hProcess: HANDLE,
        lpProcessAffinityMask: *mut usize,
        lpSystemAffinityMask: *mut usize,
    ) -> BOOL;
    pub fn SetProcessAffinityMask(hProcess: HANDLE, dwProcessAffinityMask: usize) -> BOOL;
    pub fn GetProcessTimes(
        hProcess: HANDLE,
        lpCreationTime: *mut FILETIME,
        lpExitTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> BOOL;
    pub fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SYSTEM_POWER_STATUS) -> BOOL;
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> BOOL;
    pub fn SetProcessInformation(
        hProcess: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationSize: u32,
    ) -> BOOL;
    pub fn GetProcessInformation(
        hProcess: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationSize: u32,
    ) -> BOOL;
    pub fn SetThreadAffinityMask(hThread: HANDLE, dwThreadAffinityMask: usize) -> usize;
    pub fn SetThreadGroupAffinity(
        hThread: HANDLE,
        GroupAffinity: *const GROUP_AFFINITY,
        PreviousGroupAffinity: *mut GROUP_AFFINITY,
    ) -> BOOL;
    pub fn GetThreadGroupAffinity(hThread: HANDLE, GroupAffinity: *mut GROUP_AFFINITY) -> BOOL;
    pub fn GetThreadPriority(hThread: HANDLE) -> i32;
    pub fn SetThreadPriority(hThread: HANDLE, nPriority: i32) -> BOOL;
    pub fn GetThreadIdealProcessorEx(
        hThread: HANDLE,
        lpIdealProcessor: *mut PROCESSOR_NUMBER,
    ) -> BOOL;
    pub fn SetThreadIdealProcessorEx(
        hThread: HANDLE,
        lpIdealProcessor: *const PROCESSOR_NUMBER,
        lpPreviousIdealProcessor: *mut PROCESSOR_NUMBER,
    ) -> BOOL;
    pub fn GetActiveProcessorCount(GroupNumber: u16) -> u32;
    pub fn GetActiveProcessorGroupCount() -> u16;
    pub fn GetLogicalProcessorInformation(
        Buffer: *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
        ReturnLength: *mut u32,
    ) -> BOOL;
    pub fn GetLogicalProcessorInformationEx(
        RelationshipType: u32,
        Buffer: *mut u8,
        ReturnedLength: *mut u32,
    ) -> BOOL;
    pub fn GetSystemInfo(lpSystemInfo: *mut SYSTEM_INFO);
    pub fn LocalFree(hMem: HANDLE) -> HANDLE;
    pub fn FormatMessageW(
        dwFlags: u32,
        lpSource: *const c_void,
        dwMessageId: u32,
        dwLanguageId: u32,
        lpBuffer: *mut u16,
        nSize: u32,
        Arguments: *const *const c_void,
    ) -> u32;
}

#[link(name = "psapi")]
extern "system" {
    pub fn K32GetProcessMemoryInfo(
        Process: HANDLE,
        ppsmemCounters: *mut PROCESS_MEMORY_COUNTERS_EX,
        cb: u32,
    ) -> BOOL;
    pub fn K32GetPerformanceInfo(
        pPerformanceInformation: *mut PERFORMANCE_INFORMATION,
        cb: u32,
    ) -> BOOL;
    pub fn K32EmptyWorkingSet(hProcess: HANDLE) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: u32,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;
    pub fn GetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> BOOL;
    pub fn LookupPrivilegeValueW(
        lpSystemName: *const u16,
        lpName: *const u16,
        lpLuid: *mut LUID,
    ) -> BOOL;
    pub fn AdjustTokenPrivileges(
        TokenHandle: HANDLE,
        DisableAllPrivileges: BOOL,
        NewState: *const TOKEN_PRIVILEGES,
        BufferLength: u32,
        PreviousState: *mut TOKEN_PRIVILEGES,
        ReturnLength: *mut u32,
    ) -> BOOL;
    pub fn EqualSid(pSid1: *mut c_void, pSid2: *mut c_void) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQuerySystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut c_void,
        SystemInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> NTSTATUS;
    pub fn NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> NTSTATUS;
    pub fn NtSetInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: u32,
    ) -> NTSTATUS;
    pub fn NtSetTimerResolution(
        DesiredResolution: u32,
        SetResolution: u8,
        CurrentResolution: *mut u32,
    ) -> NTSTATUS;
    pub fn NtQueryTimerResolution(
        MinimumResolution: *mut u32,
        MaximumResolution: *mut u32,
        CurrentResolution: *mut u32,
    ) -> NTSTATUS;
}

#[link(name = "powrprof")]
extern "system" {
    pub fn PowerGetActiveScheme(UserRootPowerKey: HANDLE, ActivePolicyGuid: *mut *mut GUID) -> u32;
    pub fn PowerSetActiveScheme(UserRootPowerKey: HANDLE, SchemeGuid: *const GUID) -> u32;
    pub fn PowerReadACValueIndex(
        RootPowerKey: HANDLE,
        SchemeGuid: *const GUID,
        SubGroupOfPowerSettingsGuid: *const GUID,
        PowerSettingGuid: *const GUID,
        AcValueIndex: *mut u32,
    ) -> u32;
    pub fn PowerWriteACValueIndex(
        RootPowerKey: HANDLE,
        SchemeGuid: *const GUID,
        SubGroupOfPowerSettingsGuid: *const GUID,
        PowerSettingGuid: *const GUID,
        AcValueIndex: u32,
    ) -> u32;
}

#[link(name = "user32")]
extern "system" {
    pub fn SendMessageTimeoutW(
        hWnd: HANDLE,
        Msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    pub fn SystemParametersInfoW(
        uiAction: u32,
        uiParam: u32,
        pvParam: *mut c_void,
        fWinIni: u32,
    ) -> BOOL;
    pub fn GetForegroundWindow() -> HANDLE;
    pub fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> HANDLE;
    pub fn GetShellWindow() -> HANDLE;
    pub fn GetWindowThreadProcessId(hWnd: HANDLE, lpdwProcessId: *mut u32) -> u32;
    pub fn PostThreadMessageW(idThread: u32, Msg: u32, wParam: usize, lParam: isize) -> BOOL;
    pub fn GetWindowTextLengthW(hWnd: HANDLE) -> i32;
    pub fn GetSystemCpuSetInformation(
        Information: *mut u8,
        BufferLength: u32,
        ReturnedLength: *mut u32,
        Process: HANDLE,
        Flags: u32,
    ) -> BOOL;
    pub fn GetSystemMetrics(nIndex: i32) -> i32;
    pub fn MonitorFromWindow(hwnd: HANDLE, dwFlags: u32) -> HANDLE;
    pub fn GetMonitorInfoW(hMonitor: HANDLE, lpmi: *mut MONITORINFO) -> BOOL;
    pub fn RegisterWindowMessageW(lpString: *const u16) -> u32;
    pub fn SetTimer(
        hWnd: HANDLE,
        nIDEvent: usize,
        uElapse: u32,
        lpTimerFunc: Option<unsafe extern "system" fn(HANDLE, u32, usize, u32)>,
    ) -> usize;
    pub fn KillTimer(hWnd: HANDLE, uIDEvent: usize) -> BOOL;
    pub fn EnumWindows(
        lpEnumFunc: Option<unsafe extern "system" fn(HANDLE, isize) -> BOOL>,
        lParam: isize,
    ) -> BOOL;
    pub fn GetWindowTextW(hWnd: HANDLE, lpString: *mut u16, nMaxCount: i32) -> i32;
    pub fn GetClassNameW(hWnd: HANDLE, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    pub fn IsWindow(hWnd: HANDLE) -> BOOL;
    pub fn IsWindowVisible(hWnd: HANDLE) -> BOOL;
    pub fn IsIconic(hWnd: HANDLE) -> BOOL;
    pub fn GetWindowRect(hWnd: HANDLE, lpRect: *mut RECT) -> BOOL;
    pub fn ShowWindow(hWnd: HANDLE, nCmdShow: i32) -> BOOL;
    pub fn SetForegroundWindow(hWnd: HANDLE) -> BOOL;
    pub fn SetWindowPos(
        hWnd: HANDLE,
        hWndInsertAfter: HANDLE,
        X: i32,
        Y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> BOOL;
    pub fn GetWindowLongPtrW(hWnd: HANDLE, nIndex: i32) -> isize;
    pub fn SetWindowLongPtrW(hWnd: HANDLE, nIndex: i32, dwNewLong: isize) -> isize;
    pub fn GetCursorPos(lpPoint: *mut POINT) -> BOOL;
    pub fn CreatePopupMenu() -> HANDLE;
    pub fn AppendMenuW(
        hMenu: HANDLE,
        uFlags: u32,
        uIDNewItem: usize,
        lpNewItem: *const u16,
    ) -> BOOL;
    pub fn TrackPopupMenuEx(
        hMenu: HANDLE,
        uFlags: u32,
        x: i32,
        y: i32,
        hwnd: HANDLE,
        lptpm: *const c_void,
    ) -> i32;
    pub fn DestroyMenu(hMenu: HANDLE) -> BOOL;
    pub fn PostMessageW(hWnd: HANDLE, Msg: u32, wParam: usize, lParam: isize) -> BOOL;
    pub fn PostQuitMessage(nExitCode: i32);
    pub fn GetMessageW(
        lpMsg: *mut MSG,
        hWnd: HANDLE,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
    ) -> BOOL;
    pub fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
    pub fn DispatchMessageW(lpMsg: *const MSG) -> isize;
    pub fn DefWindowProcW(hwnd: HANDLE, Msg: u32, wParam: usize, lParam: isize) -> isize;
    pub fn RegisterClassW(lpWndClass: *const WNDCLASSW) -> u16;
    pub fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HANDLE,
        hMenu: HANDLE,
        hInstance: HANDLE,
        lpParam: *mut c_void,
    ) -> HANDLE;
    pub fn DestroyWindow(hwnd: HANDLE) -> BOOL;
    pub fn LoadIconW(hInstance: HANDLE, lpIconName: *const u16) -> HANDLE;
    pub fn MessageBoxW(hWnd: HANDLE, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn Shell_NotifyIconW(dwMessage: u32, lpData: *const NOTIFYICONDATAW) -> BOOL;
    pub fn ShellExecuteW(
        hwnd: HANDLE,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn utf16_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub fn utf16_eq_ascii_ci(utf16: &[u16], ascii: &str) -> bool {
    if utf16.len() != ascii.len() {
        return false;
    }
    utf16
        .iter()
        .zip(ascii.bytes())
        .all(|(&u, a)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&a))
}

pub fn win32_error(code: u32) -> String {
    if code == 0 {
        return "no error".to_string();
    }
    unsafe {
        let mut ptr: *mut u16 = null_mut();
        let n = FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_IGNORE_INSERTS
                | FORMAT_MESSAGE_ALLOCATE_BUFFER,
            null(),
            code,
            0,
            &mut ptr as *mut *mut u16 as *mut u16,
            0,
            null(),
        );
        if n > 0 && !ptr.is_null() {
            let mut text = utf16_to_string(std::slice::from_raw_parts(ptr, n as usize));
            LocalFree(ptr as HANDLE);
            while text.ends_with(['\r', '\n', ' ', '.']) {
                text.pop();
            }
            return format!("{text} ({code})");
        }
        if !ptr.is_null() {
            LocalFree(ptr as HANDLE);
        }
    }
    format!("Win32 error {code}")
}

pub fn ntstatus_text(status: NTSTATUS) -> String {
    match status {
        STATUS_SUCCESS => "STATUS_SUCCESS".into(),
        STATUS_ACCESS_DENIED => "STATUS_ACCESS_DENIED (run elevated?)".into(),
        STATUS_INVALID_PARAMETER => "STATUS_INVALID_PARAMETER".into(),
        STATUS_PRIVILEGE_NOT_HELD => "STATUS_PRIVILEGE_NOT_HELD (run elevated)".into(),
        STATUS_INFO_LENGTH_MISMATCH => "STATUS_INFO_LENGTH_MISMATCH".into(),
        _ => format!("NTSTATUS 0x{:08X}", status as u32),
    }
}

pub fn last_error_text() -> String {
    unsafe { win32_error(GetLastError()) }
}

pub fn last_error_code() -> u32 {
    unsafe { GetLastError() }
}

pub fn replace_file(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    let src = wide_null(&src.to_string_lossy());
    let dst = wide_null(&dst.to_string_lossy());
    unsafe {
        if MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) != 0
        {
            Ok(())
        } else {
            Err(last_error_text())
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            20, // TokenElevation
            &mut elevation as *mut _ as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Keeps the display and system awake while `enable` is true. The state is
/// per-thread, so this must be called from the thread that owns the governor.
pub fn set_keep_awake(enable: bool) -> bool {
    let flags = if enable {
        ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED
    } else {
        ES_CONTINUOUS
    };
    unsafe { SetThreadExecutionState(flags) != 0 }
}

/// Applies the mouse threshold/acceleration triple live and persists it through
/// SystemParametersInfo. The array order is threshold1, threshold2, speed.
pub fn set_mouse_settings(threshold1: i32, threshold2: i32, speed: i32) -> bool {
    let mut values = [threshold1, threshold2, speed];
    unsafe {
        SystemParametersInfoW(
            SPI_SETMOUSE,
            0,
            values.as_mut_ptr() as *mut c_void,
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        ) != 0
    }
}

fn token_user_buffer(token: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, 1, null_mut(), 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            1, // TokenUser
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        if ok == 0 {
            return None;
        }
        Some(buffer)
    }
}

fn user_sid(buffer: &[u8]) -> *mut c_void {
    if buffer.len() < std::mem::size_of::<*mut c_void>() {
        return null_mut();
    }
    // TOKEN_USER.User.Sid is the first pointer-sized field in the buffer.
    unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const *mut c_void) }
}

/// Returns true when the account that owns the desktop shell is the same
/// account that owns this process. When an elevated process was started with
/// different credentials (the UAC over-the-shoulder flow), HKCU belongs to the
/// administrator account, not the signed-in user. Callers use this to avoid
/// registering autostart in the wrong user hive.
///
/// Any failure to inspect the shell token is treated as "same user" so the
/// caller keeps its conservative default instead of showing a false warning.
pub fn shell_user_is_current() -> bool {
    unsafe {
        let shell = GetShellWindow();
        if shell == 0 {
            return true;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(shell, &mut pid);
        if pid == 0 {
            return true;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process == 0 {
            return true;
        }
        let mut shell_token: HANDLE = 0;
        if OpenProcessToken(process, TOKEN_QUERY, &mut shell_token) == 0 {
            CloseHandle(process);
            return true;
        }
        let mut current_token: HANDLE = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut current_token) == 0 {
            CloseHandle(shell_token);
            CloseHandle(process);
            return true;
        }
        let same = match (
            token_user_buffer(shell_token),
            token_user_buffer(current_token),
        ) {
            (Some(a), Some(b)) => {
                let sid_a = user_sid(&a);
                let sid_b = user_sid(&b);
                !sid_a.is_null() && !sid_b.is_null() && EqualSid(sid_a, sid_b) != 0
            }
            _ => true,
        };
        CloseHandle(current_token);
        CloseHandle(shell_token);
        CloseHandle(process);
        same
    }
}

/// Returns whether the privilege is enabled. The check is deliberately
/// two-part: AdjustTokenPrivileges reports success even when the privilege was
/// absent, and GetLastError is the documented signal.
pub fn enable_privilege(name: &str) -> Result<bool, String> {
    unsafe {
        let mut token: HANDLE = 0;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(last_error_text());
        }
        let wide = wide_null(name);
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) == 0 {
            let e = last_error_text();
            CloseHandle(token);
            return Err(e);
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = AdjustTokenPrivileges(token, 0, &state, 0, null_mut(), null_mut());
        let err = GetLastError();
        CloseHandle(token);
        if ok == 0 {
            return Err(win32_error(err));
        }
        if err == ERROR_NOT_ALL_ASSIGNED {
            return Ok(false);
        }
        Ok(true)
    }
}

pub fn privilege_report() -> Vec<(String, bool)> {
    let names = [
        "SeDebugPrivilege",
        "SeIncreaseBasePriorityPrivilege",
        "SeProfileSingleProcessPrivilege",
    ];
    names
        .iter()
        .map(|name| {
            let ok = enable_privilege(name).unwrap_or(false);
            ((*name).to_string(), ok)
        })
        .collect()
}

pub fn guid_to_string(g: &GUID) -> String {
    let d4 = g.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
    )
}

pub fn guid_from_string(s: &str) -> Option<GUID> {
    let s = s.trim();
    let mut groups = s.split('-');
    let data1 = u32::from_str_radix(groups.next()?, 16).ok()?;
    let data2 = u16::from_str_radix(groups.next()?, 16).ok()?;
    let data3 = u16::from_str_radix(groups.next()?, 16).ok()?;
    let g4 = groups.next()?;
    let g5 = groups.next()?;
    if groups.next().is_some() || g4.len() != 4 || g5.len() != 12 {
        return None;
    }
    fn hex_byte(pair: &[u8]) -> Option<u8> {
        let text = std::str::from_utf8(pair).ok()?;
        u8::from_str_radix(text, 16).ok()
    }
    let mut data4 = [0u8; 8];
    for (i, pair) in g4.as_bytes().chunks_exact(2).enumerate() {
        data4[i] = hex_byte(pair)?;
    }
    for (i, pair) in g5.as_bytes().chunks_exact(2).enumerate() {
        data4[i + 2] = hex_byte(pair)?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

pub fn get_active_power_guid() -> Option<GUID> {
    unsafe {
        let mut ptr: *mut GUID = null_mut();
        let result = PowerGetActiveScheme(0, &mut ptr);
        if result == 0 && !ptr.is_null() {
            let g = *ptr;
            LocalFree(ptr as HANDLE);
            Some(g)
        } else {
            None
        }
    }
}

pub fn set_active_power_guid(guid: &GUID) -> Result<(), String> {
    unsafe {
        let result = PowerSetActiveScheme(0, guid);
        if result == 0 {
            Ok(())
        } else {
            Err(win32_error(result))
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TimerRaw {
    pub minimum_100ns: u32,
    pub maximum_100ns: u32,
    pub current_100ns: u32,
}

pub fn query_timer_resolution() -> TimerRaw {
    unsafe {
        let mut min = 0u32;
        let mut max = 0u32;
        let mut cur = 0u32;
        let status = NtQueryTimerResolution(&mut min, &mut max, &mut cur);
        if status >= 0 {
            TimerRaw {
                minimum_100ns: min,
                maximum_100ns: max,
                current_100ns: cur,
            }
        } else {
            TimerRaw::default()
        }
    }
}

/// Requests a timer resolution in 100 ns units. Returns the actual current
/// resolution on success. Call `release_timer_resolution` before exiting.
pub fn set_timer_resolution(desired_100ns: u32, enable: bool) -> Result<u32, String> {
    unsafe {
        let mut current = 0u32;
        let status = NtSetTimerResolution(desired_100ns, if enable { 1 } else { 0 }, &mut current);
        if status < 0 {
            Err(ntstatus_text(status))
        } else {
            Ok(current)
        }
    }
}

pub fn release_timer_resolution(desired_100ns: u32) {
    unsafe {
        let mut current = 0u32;
        let _ = NtSetTimerResolution(desired_100ns, 0, &mut current);
    }
}

pub fn current_foreground_pid() -> u32 {
    foreground_window_info().pid
}

pub fn foreground_window_info() -> ForegroundInfo {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd == 0 {
            return ForegroundInfo::default();
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == GetCurrentProcessId() {
            // Never send WM_GETTEXT to our own window from the governor
            // thread: during shutdown the UI thread is joining us and is no
            // longer pumping messages. That used to deadlock the close path.
            return ForegroundInfo {
                hwnd,
                pid,
                fullscreen: false,
                title: String::new(),
            };
        }
        let n = GetWindowTextLengthW(hwnd).max(0) as usize;
        let mut title_buf = vec![0u16; n + 1];
        let written = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let title = if written > 0 {
            String::from_utf16_lossy(&title_buf[..written as usize])
        } else {
            String::new()
        };

        let mut fullscreen = false;
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect) != 0 {
            let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            if monitor != 0 {
                let mut mi = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..MONITORINFO::default()
                };
                if GetMonitorInfoW(monitor, &mut mi) != 0 {
                    let tolerance = 2;
                    fullscreen = rect.left <= mi.rcMonitor.left + tolerance
                        && rect.top <= mi.rcMonitor.top + tolerance
                        && rect.right >= mi.rcMonitor.right - tolerance
                        && rect.bottom >= mi.rcMonitor.bottom - tolerance;
                }
            }
        }
        ForegroundInfo {
            hwnd,
            pid,
            fullscreen,
            title,
        }
    }
}

pub fn visible_window_pids() -> std::collections::HashSet<u32> {
    struct Ctx {
        pids: std::collections::HashSet<u32>,
    }
    unsafe extern "system" fn enum_proc(hwnd: isize, lparam: isize) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        if GetWindowTextLengthW(hwnd) <= 0 {
            return 1;
        }
        let mut class = [0u16; 64];
        let n = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
        let class = String::from_utf16_lossy(&class[..n]);
        if matches!(
            class.as_str(),
            "Progman" | "WorkerW" | "Shell_TrayWnd" | "NotifyIconOverflowWindow" | "SysShadow"
        ) {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            ctx.pids.insert(pid);
        }
        1
    }
    let mut ctx = Ctx {
        pids: std::collections::HashSet::new(),
    };
    unsafe {
        EnumWindows(Some(enum_proc), &mut ctx as *mut _ as isize);
    }
    ctx.pids
}

pub fn system_shutting_down() -> bool {
    // SM_SHUTTINGDOWN is non-zero while the current session is ending.
    unsafe { GetSystemMetrics(0x2000) != 0 }
}

pub fn broadcast_setting_change(section: &str) {
    let wide = wide_null(section);
    let mut result = 0usize;
    unsafe {
        SendMessageTimeoutW(
            0xFFFF, // HWND_BROADCAST
            0x001A, // WM_SETTINGCHANGE
            0,
            wide.as_ptr() as isize,
            0x0002, // SMTO_ABORTIFHUNG
            250,
            &mut result,
        );
    }
}

pub fn battery_present() -> bool {
    unsafe {
        let mut status = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut status) != 0 {
            // 128 means "no system battery".
            status.BatteryFlag != 128
        } else {
            false
        }
    }
}

pub fn on_ac_power() -> bool {
    unsafe {
        let mut status = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut status) != 0 {
            // 0 = battery, 1 = AC, 255 = unknown. Treat unknown as AC.
            status.ACLineStatus != 0
        } else {
            true
        }
    }
}

pub fn affinity_mask_string(mask: u64) -> String {
    if mask == 0 {
        return "none".to_string();
    }
    let mut parts = Vec::new();
    let mut i = 0;
    while i < 64 {
        if mask & (1u64 << i) != 0 {
            let start = i;
            while i + 1 < 64 && mask & (1u64 << (i + 1)) != 0 {
                i += 1;
            }
            if start == i {
                parts.push(format!("{start}"));
            } else {
                parts.push(format!("{start}-{i}"));
            }
        }
        i += 1;
    }
    parts.join(",")
}

pub fn cpu_name() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0")
        .and_then(|k| k.get_value::<String, _>("ProcessorNameString"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "Unknown processor".to_string())
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEM_CPU_SET_INFORMATION {
    pub Size: u32,
    pub Type: u32,
    pub Id: u32,
    pub Group: u16,
    pub LogicalProcessorIndex: u8,
    pub CoreIndex: u8,
    pub LastLevelCacheIndex: u8,
    pub NumaNodeIndex: u8,
    pub EfficiencyClass: u8,
    pub AllFlags: u8,
    pub SchedulingClass: u8,
    pub Reserved: [u8; 3],
    pub AllocationTag: u64,
}

/// CPPC2 / ITBM preference classes exposed by the Windows kernel.
///
/// `SchedulingClass` is a dense 0..K-1 rank derived from `_CPC.HighestPerformance`
/// (the AMD GDC "PerformanceSchedulingClass" mechanism). It is not a raw
/// 0..255 CPPC value; ties share a class.
pub fn cpu_set_preferences() -> (bool, u64, u64) {
    unsafe {
        let mut needed = 0u32;
        let _ = GetSystemCpuSetInformation(null_mut(), 0, &mut needed, GetCurrentProcess(), 0);
        if needed == 0 {
            return (false, 0, 0);
        }
        let mut buffer = vec![0u64; (needed as usize + 7) / 8];
        if GetSystemCpuSetInformation(
            buffer.as_mut_ptr() as *mut u8,
            needed,
            &mut needed,
            GetCurrentProcess(),
            0,
        ) == 0
        {
            return (false, 0, 0);
        }

        let base = buffer.as_ptr() as *const u8;
        let total = needed as usize;
        let mut offset = 0usize;
        // core_index -> (scheduling_class, logical mask)
        let mut cores: Vec<(u8, u8, u64)> = Vec::new();
        while offset + 8 <= total {
            let size = (base.add(offset) as *const u32).read_unaligned() as usize;
            let kind = (base.add(offset + 4) as *const u32).read_unaligned();
            if size < 32 || offset + size > total {
                break;
            }
            if kind == 0 {
                let group = (base.add(offset + 12) as *const u16).read_unaligned();
                let lp = *base.add(offset + 14);
                let core = *base.add(offset + 15);
                let sched = *base.add(offset + 20);
                if group == 0 && (lp as usize) < 64 {
                    let bit = 1u64 << lp;
                    if let Some(entry) = cores.iter_mut().find(|(c, _, _)| *c == core) {
                        if sched > entry.1 {
                            entry.1 = sched;
                        }
                        entry.2 |= bit;
                    } else {
                        cores.push((core, sched, bit));
                    }
                }
            }
            offset += (size + 7) & !7;
        }
        if cores.len() < 2 {
            return (false, 0, 0);
        }
        let min_class = cores.iter().map(|(_, c, _)| *c).min().unwrap_or(0);
        let max_class = cores.iter().map(|(_, c, _)| *c).max().unwrap_or(0);
        if min_class == max_class {
            return (false, 0, 0);
        }
        cores.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let split = cores.len() / 2;
        let strong = cores[..split].iter().fold(0u64, |acc, (_, _, m)| acc | *m);
        let weak = cores[split..].iter().fold(0u64, |acc, (_, _, m)| acc | *m);
        (strong != 0 && weak != 0, strong, weak)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    pub logical: u32,
    pub physical: u32,
    pub l3_kb: u64,
    pub groups: u16,
    pub current_mask: u64,
    /// Full system affinity reported by Windows, independent of any affinity
    /// restriction placed on this process by a launcher.
    pub system_mask: u64,
    pub primary_mask: u64,
    pub secondary_mask: u64,
    /// True when Windows reports more than one CPU efficiency class.
    pub hybrid: bool,
    /// Performance-core logical mask (lower EfficiencyClass) on hybrid CPUs.
    pub p_core_mask: u64,
    /// Efficiency-core logical mask (higher EfficiencyClass) on hybrid CPUs.
    pub e_core_mask: u64,
    /// CPPC2/ITBM top-half core mask reported by the kernel.
    pub strong_mask: u64,
    /// CPPC2/ITBM bottom-half core mask reported by the kernel.
    pub weak_mask: u64,
    /// True when SchedulingClass exposed a real non-uniform ranking.
    pub cppc_ranked: bool,
}

fn split_efficiency_classes(mut classes: Vec<(u8, u64)>) -> (bool, u64, u64) {
    if classes.len() < 2 {
        return (false, 0, 0);
    }
    classes.sort_by_key(|(class, _)| *class);
    // Microsoft's PROCESSOR_RELATIONSHIP contract: a higher efficiency class
    // means *greater performance and less efficiency*. P-cores are therefore
    // the highest class and E-cores the lowest.
    let e_class = classes.first().map(|(c, _)| *c).unwrap_or(0);
    let p_class = classes.last().map(|(c, _)| *c).unwrap_or(0);
    let p_mask = classes
        .iter()
        .filter(|(c, _)| *c == p_class)
        .fold(0u64, |acc, (_, m)| acc | *m);
    let e_mask = classes
        .iter()
        .filter(|(c, _)| *c == e_class)
        .fold(0u64, |acc, (_, m)| acc | *m);
    (p_mask != 0 && e_mask != 0, p_mask, e_mask)
}

fn hybrid_masks() -> (bool, u64, u64) {
    unsafe {
        let mut needed = 0u32;
        GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, null_mut(), &mut needed);
        if needed == 0 {
            return (false, 0, 0);
        }
        let mut buffer: Vec<u64> = vec![0; (needed as usize + 7) / 8];
        if GetLogicalProcessorInformationEx(
            RELATION_PROCESSOR_CORE,
            buffer.as_mut_ptr() as *mut u8,
            &mut needed,
        ) == 0
        {
            return (false, 0, 0);
        }

        let bytes = buffer.as_ptr() as *const u8;
        let total = needed as usize;
        let mut offset = 0usize;
        let mut classes: Vec<(u8, u64)> = Vec::new();
        while offset + 8 <= total {
            let base = bytes.add(offset);
            let relationship = (base as *const u32).read_unaligned();
            let size = (base.add(4) as *const u32).read_unaligned() as usize;
            if size < 8 || offset + size > total {
                break;
            }
            if relationship == RELATION_PROCESSOR_CORE && size >= 32 {
                let efficiency = *(base.add(9));
                let group_count = (base.add(30) as *const u16).read_unaligned() as usize;
                if 32 + group_count * size_of::<GROUP_AFFINITY>() > size {
                    offset += (size + 7) & !7;
                    continue;
                }
                let mut mask = 0u64;
                for group in 0..group_count {
                    let ga =
                        base.add(32 + group * size_of::<GROUP_AFFINITY>()) as *const GROUP_AFFINITY;
                    let ga = &*ga;
                    if ga.Group == 0 {
                        mask |= ga.Mask as u64;
                    }
                }
                if mask != 0 {
                    if let Some((_, existing)) =
                        classes.iter_mut().find(|(class, _)| *class == efficiency)
                    {
                        *existing |= mask;
                    } else {
                        classes.push((efficiency, mask));
                    }
                }
            }
            offset += (size + 7) & !7;
        }

        split_efficiency_classes(classes)
    }
}

pub fn topology() -> Topology {
    let (hybrid, p_core_mask, e_core_mask) = hybrid_masks();
    let (cppc_ranked, strong_mask, weak_mask) = cpu_set_preferences();
    unsafe {
        let logical = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS as u16);
        let groups = GetActiveProcessorGroupCount();
        let mut current_mask = 0usize;
        let mut system_mask = 0usize;
        GetProcessAffinityMask(GetCurrentProcess(), &mut current_mask, &mut system_mask);
        if current_mask == 0 {
            current_mask = system_mask;
        }
        if current_mask == 0 {
            let usable = logical.clamp(1, usize::BITS);
            current_mask = if usable >= usize::BITS {
                usize::MAX
            } else {
                (1usize << usable) - 1
            };
        }
        let full_mask = if system_mask == 0 {
            current_mask
        } else {
            system_mask
        };

        let mut buffer: Vec<u64> = Vec::new();
        let mut needed = 0u32;
        GetLogicalProcessorInformation(null_mut(), &mut needed);
        if needed > 0 {
            buffer.resize((needed as usize + 7) / 8, 0);
            if GetLogicalProcessorInformation(
                buffer.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
                &mut needed,
            ) != 0
            {
                let entry_size = size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>();
                let count = needed as usize / entry_size;
                let mut physical = 0u32;
                let mut l3_kb = 0u64;
                let mut primary_mask = 0u64;
                let mut secondary_mask = 0u64;
                for i in 0..count {
                    let ptr = (buffer.as_ptr() as *const u8).add(i * entry_size)
                        as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION;
                    let entry = &*ptr;
                    if entry.Relationship == RELATION_PROCESSOR_CORE {
                        physical += 1;
                        let mask = entry.ProcessorMask as u64;
                        if mask != 0 {
                            let primary = mask & mask.wrapping_neg();
                            primary_mask |= primary;
                            secondary_mask |= mask & !primary;
                        }
                    } else if entry.Relationship == RELATION_CACHE {
                        let cache = entry.U.Cache;
                        if cache.Level == 3 && cache.Type == CACHE_UNIFIED {
                            l3_kb += cache.CacheSize as u64 / 1024;
                        }
                    }
                }
                Topology {
                    logical,
                    physical,
                    l3_kb,
                    groups,
                    current_mask: current_mask as u64,
                    system_mask: full_mask as u64,
                    primary_mask,
                    secondary_mask,
                    hybrid,
                    p_core_mask,
                    e_core_mask,
                    strong_mask,
                    weak_mask,
                    cppc_ranked,
                }
            } else {
                Topology {
                    logical,
                    physical: logical.max(1),
                    l3_kb: 0,
                    groups,
                    current_mask: current_mask as u64,
                    system_mask: full_mask as u64,
                    primary_mask: full_mask as u64,
                    secondary_mask: 0,
                    hybrid,
                    p_core_mask,
                    e_core_mask,
                    strong_mask,
                    weak_mask,
                    cppc_ranked,
                }
            }
        } else {
            Topology {
                logical,
                physical: logical.max(1),
                l3_kb: 0,
                groups,
                current_mask: current_mask as u64,
                system_mask: full_mask as u64,
                primary_mask: full_mask as u64,
                secondary_mask: 0,
                hybrid,
                p_core_mask,
                e_core_mask,
                strong_mask,
                weak_mask,
                cppc_ranked,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip() {
        let text = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        let g = guid_from_string(text).unwrap();
        assert_eq!(guid_to_string(&g), text);
    }

    #[test]
    fn affinity_formatting() {
        assert_eq!(affinity_mask_string(0b1011), "0-1,3");
        assert_eq!(affinity_mask_string(0b11_1100), "2-5");
        assert_eq!(affinity_mask_string(0), "none");
    }

    #[test]
    fn layout_sanity() {
        assert_eq!(size_of::<NOTIFYICONDATAW>(), 976);
        assert!(size_of::<PROCESS_MEMORY_COUNTERS_EX>() >= 80);
        assert_eq!(size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>(), 48);
        assert_eq!(size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>(), 32);
        assert_eq!(size_of::<SYSTEM_CPU_SET_INFORMATION>(), 32);
        assert_eq!(size_of::<PERFORMANCE_INFORMATION>(), 104);
    }

    #[test]
    fn higher_efficiency_class_is_the_performance_core() {
        let (hybrid, p, e) = split_efficiency_classes(vec![(0, 0b0011), (1, 0b1100)]);
        assert!(hybrid);
        assert_eq!(p, 0b1100);
        assert_eq!(e, 0b0011);
    }

    #[test]
    fn topology_is_plausible() {
        let t = topology();
        assert!(t.logical >= 1);
        assert!(t.physical >= 1);
        assert!(t.physical <= t.logical);
        assert_ne!(t.current_mask, 0);
        assert_eq!(t.primary_mask & t.secondary_mask, 0);
        assert_ne!(t.primary_mask, 0);
        if t.hybrid {
            assert_ne!(t.p_core_mask, 0);
            assert_ne!(t.e_core_mask, 0);
            assert_eq!(t.p_core_mask & t.e_core_mask, 0);
        }
        if t.cppc_ranked {
            assert_ne!(t.strong_mask, 0);
            assert_ne!(t.weak_mask, 0);
            assert_eq!(t.strong_mask & t.weak_mask, 0);
        }
    }
}

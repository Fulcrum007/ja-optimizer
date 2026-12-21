// ===========================================================================
// File: src/system.rs
// ===========================================================================
//! Live telemetry and the actual Win32 process/thread operations.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Instant;

use crate::model::*;
use crate::win::{self, *};

const PROCESS_SET_QUOTA: u32 = 0x0100;
const MB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct ProcCpu {
    creation: u64,
    total_100ns: u64,
}

#[derive(Clone)]
struct ProcessMetaCache {
    creation: u64,
    name: String,
    path: String,
    protected: bool,
}

pub struct Monitor {
    prev_system: Vec<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>,
    curr_system: Vec<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>,
    prev_procs: HashMap<u32, ProcCpu>,
    curr_procs: HashMap<u32, ProcCpu>,
    meta_cache: HashMap<u32, ProcessMetaCache>,
    windowed_set: HashSet<u32>,
    nt_buffer: Vec<u64>,
    row_buffer: Vec<ProcessRow>,
    last_sample: Option<Instant>,
}

impl Monitor {
    pub fn new() -> Self {
        Self {
            prev_system: Vec::with_capacity(64),
            curr_system: Vec::with_capacity(64),
            prev_procs: HashMap::with_capacity(512),
            curr_procs: HashMap::with_capacity(512),
            meta_cache: HashMap::with_capacity(512),
            windowed_set: HashSet::with_capacity(128),
            nt_buffer: Vec::with_capacity(512),
            row_buffer: Vec::with_capacity(512),
            last_sample: None,
        }
    }

    pub fn sample(&mut self, foreground_pid: u32) -> (SystemMetrics, Arc<[ProcessRow]>) {
        let now = Instant::now();
        let elapsed = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0)
            .max(0.001);
        self.last_sample = Some(now);

        let logical = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS as u16) }.max(1) as f64;
        let (cores, cpu_pct) = self.sample_cpu();
        let mut metrics = self.sample_memory();
        metrics.cpu_pct = cpu_pct;
        metrics.cores = cores;

        self.row_buffer.clear();
        self.curr_procs.clear();
        self.windowed_set = win::visible_window_pids();
        metrics.on_ac = win::on_ac_power();

        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot != INVALID_HANDLE_VALUE && snapshot != 0 {
                let mut entry: PROCESSENTRY32W = zeroed();
                entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

                if Process32FirstW(snapshot, &mut entry) != 0 {
                    loop {
                        let pid = entry.th32ProcessID;

                        let mut handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION);
                        if handle == 0 {
                            handle = open_process(pid, PROCESS_QUERY_INFORMATION);
                        }

                        let mut creation = FILETIME::default();
                        let mut exit = FILETIME::default();
                        let mut kernel = FILETIME::default();
                        let mut user = FILETIME::default();

                        let mut cpu_pct = 0.0_f32;
                        let mut creation_ticks = 0u64;

                        if handle != 0
                            && GetProcessTimes(
                                handle,
                                &mut creation,
                                &mut exit,
                                &mut kernel,
                                &mut user,
                            ) != 0
                        {
                            creation_ticks = creation.ticks();
                            let current_cpu = ProcCpu {
                                creation: creation_ticks,
                                total_100ns: kernel.ticks() + user.ticks(),
                            };

                            if let Some(prev) = self.prev_procs.get(&pid) {
                                if prev.creation == current_cpu.creation
                                    && current_cpu.total_100ns >= prev.total_100ns
                                {
                                    let delta = (current_cpu.total_100ns - prev.total_100ns) as f64;
                                    let pct = delta / (elapsed * 10_000_000.0) / logical * 100.0;
                                    cpu_pct = pct.clamp(0.0, 100.0 * logical) as f32;
                                }
                            }
                            self.curr_procs.insert(pid, current_cpu);
                        }

                        let (name, path, protected) = match self.meta_cache.get(&pid) {
                            Some(cached)
                                if cached.creation == creation_ticks && creation_ticks != 0 =>
                            {
                                (cached.name.clone(), cached.path.clone(), cached.protected)
                            }
                            _ => {
                                let decoded_name = utf16_to_string(&entry.szExeFile);
                                let decoded_path = if handle != 0 {
                                    process_path(handle).unwrap_or_default()
                                } else {
                                    String::new()
                                };
                                let is_prot = is_protected_process(&decoded_name, pid);

                                if creation_ticks != 0 {
                                    self.meta_cache.insert(
                                        pid,
                                        ProcessMetaCache {
                                            creation: creation_ticks,
                                            name: decoded_name.clone(),
                                            path: decoded_path.clone(),
                                            protected: is_prot,
                                        },
                                    );
                                }
                                (decoded_name, decoded_path, is_prot)
                            }
                        };

                        let mut row = ProcessRow {
                            working_set_mb: 0,
                            private_mb: 0,
                            affinity: 0,
                            name,
                            path,
                            query_error: None,
                            pid,
                            threads: entry.cntThreads,
                            priority_class: 0,
                            cpu_pct,
                            eco_qos: None,
                            is_foreground: pid == foreground_pid,
                            windowed: self.windowed_set.contains(&pid),
                            protected,
                        };

                        if handle != 0 {
                            row.priority_class = GetPriorityClass(handle);
                            if row.priority_class == 0 {
                                row.query_error = Some(win::last_error_text());
                            }

                            let mut pmask = 0usize;
                            let mut smask = 0usize;
                            if GetProcessAffinityMask(handle, &mut pmask, &mut smask) != 0 {
                                row.affinity = pmask as u64;
                            }

                            row.eco_qos = query_eco_qos(handle);

                            if let Some((ws, priv_mb)) = process_memory_mb(handle) {
                                row.working_set_mb = ws;
                                row.private_mb = priv_mb;
                            }
                            CloseHandle(handle);
                        } else {
                            row.query_error = Some("access denied".into());
                        }

                        self.row_buffer.push(row);

                        if Process32NextW(snapshot, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snapshot);
            }
        }

        self.row_buffer.sort_unstable_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.working_set_mb.cmp(&a.working_set_mb))
        });

        std::mem::swap(&mut self.prev_procs, &mut self.curr_procs);
        self.meta_cache
            .retain(|pid, _| self.prev_procs.contains_key(pid));

        metrics.process_count = self.row_buffer.len() as u32;
        let processes: Arc<[ProcessRow]> = Arc::from(self.row_buffer.as_slice());
        (metrics, processes)
    }

    fn sample_cpu(&mut self) -> (Vec<f32>, f32) {
        unsafe {
            if let Some(count) = self.query_processor_times_reused() {
                let mut cores = Vec::with_capacity(count);
                if self.curr_system.len() == self.prev_system.len() && !self.curr_system.is_empty()
                {
                    for (cur, prev) in self.curr_system.iter().zip(self.prev_system.iter()) {
                        let idle = cur.IdleTime.saturating_sub(prev.IdleTime).max(0) as f64;
                        let total = (cur.KernelTime.saturating_sub(prev.KernelTime)
                            + cur.UserTime.saturating_sub(prev.UserTime))
                        .max(0) as f64;

                        let usage = if total > 0.0 {
                            (1.0 - idle / total) * 100.0
                        } else {
                            0.0
                        };
                        cores.push(usage.clamp(0.0, 100.0) as f32);
                    }
                } else {
                    cores.resize(count, 0.0);
                }

                let avg = if cores.is_empty() {
                    0.0
                } else {
                    cores.iter().sum::<f32>() / cores.len() as f32
                };

                std::mem::swap(&mut self.prev_system, &mut self.curr_system);
                (cores, avg)
            } else {
                (Vec::new(), 0.0)
            }
        }
    }

    unsafe fn query_processor_times_reused(&mut self) -> Option<usize> {
        let size = size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>();
        let mut needed = 0u32;

        let status = NtQuerySystemInformation(8, null_mut(), 0, &mut needed);
        if needed == 0 || (status != STATUS_INFO_LENGTH_MISMATCH && status < 0) {
            return None;
        }

        needed = needed.max(size as u32) + (size as u32);
        let needed_u64s = (needed as usize + 7) / 8;
        if self.nt_buffer.len() < needed_u64s {
            self.nt_buffer.resize(needed_u64s, 0);
        }

        let status = NtQuerySystemInformation(
            8,
            self.nt_buffer.as_mut_ptr() as *mut c_void,
            (self.nt_buffer.len() * 8) as u32,
            &mut needed,
        );
        if status < 0 {
            return None;
        }

        let count = needed as usize / size;
        self.curr_system.clear();
        self.curr_system.reserve(count);

        let base_ptr = self.nt_buffer.as_ptr() as *const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION;
        for i in 0..count {
            self.curr_system.push(*base_ptr.add(i));
        }

        Some(count)
    }

    fn sample_memory(&self) -> SystemMetrics {
        let mut m = SystemMetrics::default();
        unsafe {
            let mut mem: MEMORYSTATUSEX = zeroed();
            mem.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut mem) != 0 {
                m.mem_total_mb = mem.ullTotalPhys / MB;
                m.mem_used_mb = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys) / MB;
                m.mem_pct = mem.dwMemoryLoad as f32;
            }

            let mut perf: PERFORMANCE_INFORMATION = zeroed();
            perf.cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
            if K32GetPerformanceInfo(&mut perf, perf.cb) != 0 {
                let page = perf.PageSize.max(1) as u64;
                m.commit_used_mb = (perf.CommitTotal as u64 * page) / MB;
                m.commit_limit_mb = (perf.CommitLimit as u64 * page) / MB;
                m.commit_pct = if perf.CommitLimit > 0 {
                    (perf.CommitTotal as f64 / perf.CommitLimit as f64 * 100.0) as f32
                } else {
                    0.0
                };
                m.cache_mb = (perf.SystemCache as u64 * page) / MB;
                m.handles = perf.HandleCount;
                m.thread_count = perf.ThreadCount;
                if m.process_count == 0 {
                    m.process_count = perf.ProcessCount;
                }
            }
        }
        m
    }
}

#[inline(always)]
fn open_process(pid: u32, access: u32) -> HANDLE {
    unsafe { OpenProcess(access, 0, pid) }
}

unsafe fn process_path(handle: HANDLE) -> Option<String> {
    let mut capacity = 1024usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut len = capacity as u32;
        if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 {
            return Some(String::from_utf16_lossy(&buf[..len as usize]));
        }
        let err = GetLastError();
        let required = len as usize;
        if (err == 122 /* ERROR_INSUFFICIENT_BUFFER */ || required > capacity)
            && required <= 32_768
            && required > 0
        {
            capacity = required;
            continue;
        }
        return None;
    }
}

unsafe fn process_memory_mb(handle: HANDLE) -> Option<(u64, u64)> {
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = zeroed();
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    if K32GetProcessMemoryInfo(
        handle,
        &mut counters,
        size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
    ) != 0
    {
        Some((
            counters.WorkingSetSize as u64 / MB,
            counters.PrivateUsage as u64 / MB,
        ))
    } else {
        None
    }
}

unsafe fn query_eco_qos(handle: HANDLE) -> Option<bool> {
    let mut state: PROCESS_POWER_THROTTLING_STATE = zeroed();
    state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    if GetProcessInformation(
        handle,
        ProcessPowerThrottlingClass,
        &mut state as *mut _ as *mut c_void,
        size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
    ) != 0
    {
        Some(state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED != 0)
    } else {
        None
    }
}

pub fn hardware_info() -> HardwareInfo {
    let topo = win::topology();
    HardwareInfo {
        cpu_name: win::cpu_name(),
        physical_cores: topo.physical,
        logical_cores: topo.logical,
        l3_kb: topo.l3_kb,
        groups: topo.groups,
        system_mask: topo.system_mask,
        primary_mask: topo.primary_mask,
        secondary_mask: topo.secondary_mask,
        hybrid: topo.hybrid,
        p_core_mask: topo.p_core_mask,
        e_core_mask: topo.e_core_mask,
        cppc_ranked: topo.cppc_ranked,
        strong_mask: topo.strong_mask,
        weak_mask: topo.weak_mask,
        windows_build: default_windows_build(),
    }
}

#[derive(Default, Debug)]
pub struct ActionResult {
    pub changes: Vec<String>,
    pub errors: Vec<String>,
}

impl ActionResult {
    #[inline(always)]
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.errors.is_empty() {
            self.changes.join(", ")
        } else if self.changes.is_empty() {
            self.errors.join("; ")
        } else {
            format!(
                "{}; errors: {}",
                self.changes.join(", "),
                self.errors.join("; ")
            )
        }
    }
}

/// Returns false when Windows says the PID is invalid; an access-denied
/// result still means the process exists.
pub fn process_exists(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            win::last_error_code() != 87
        } else {
            let _ = CloseHandle(handle);
            true
        }
    }
}

pub fn apply_process(pid: u32, patch: &TuningPatch) -> ActionResult {
    let mut result = ActionResult::default();
    if pid == 0 {
        result.errors.push("invalid PID".into());
        return result;
    }
    if patch.is_empty() {
        result.errors.push("nothing to apply".into());
        return result;
    }

    let is_self = pid == unsafe { GetCurrentProcessId() };
    unsafe {
        let handle = if is_self {
            GetCurrentProcess()
        } else {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if handle == 0 {
            result.errors.push(win::last_error_text());
            return result;
        }

        if let Some(class) = patch.priority {
            if SetPriorityClass(handle, class) != 0 {
                result
                    .changes
                    .push(format!("priority {}", priority_class_name(class)));
            } else {
                result
                    .errors
                    .push(format!("priority: {}", win::last_error_text()));
            }
        }

        if let Some(mask) = patch.affinity {
            if mask == 0 {
                result.errors.push("affinity mask cannot be zero".into());
            } else if SetProcessAffinityMask(handle, mask as usize) != 0 {
                result
                    .changes
                    .push(format!("affinity {}", win::affinity_mask_string(mask)));
            } else {
                result
                    .errors
                    .push(format!("affinity: {}", win::last_error_text()));
            }
        }

        if let Some(io) = patch.io_priority {
            let status = NtSetInformationProcess(
                handle,
                NtProcessIoPriority,
                &io as *const u32 as *mut c_void,
                4,
            );
            if status >= 0 {
                result.changes.push(format!("I/O {}", io_priority_name(io)));
            } else {
                result
                    .errors
                    .push(format!("I/O: {}", ntstatus_text(status)));
            }
        }

        if let Some(page) = patch.page_priority {
            if !(1..=5).contains(&page) {
                result
                    .errors
                    .push(format!("page priority {page} outside 1..=5"));
            } else {
                let status = NtSetInformationProcess(
                    handle,
                    NtProcessPagePriority,
                    &page as *const u32 as *mut c_void,
                    4,
                );
                if status >= 0 {
                    result.changes.push(format!("page {}", page));
                } else {
                    result
                        .errors
                        .push(format!("page: {}", ntstatus_text(status)));
                }
            }
        }

        if let Some(mem) = patch.memory_priority {
            let info = MEMORY_PRIORITY_INFORMATION {
                MemoryPriority: mem,
            };
            if SetProcessInformation(
                handle,
                ProcessMemoryPriorityClass,
                &info as *const _ as *mut c_void,
                size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
            ) != 0
            {
                result
                    .changes
                    .push(format!("memory {}", memory_priority_name(mem)));
            } else {
                result
                    .errors
                    .push(format!("memory: {}", win::last_error_text()));
            }
        }

        if let Some(off) = patch.eco_qos_off {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: if off {
                    0
                } else {
                    PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                },
            };
            if SetProcessInformation(
                handle,
                ProcessPowerThrottlingClass,
                &state as *const _ as *mut c_void,
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            ) != 0
            {
                result
                    .changes
                    .push(if off { "EcoQoS off" } else { "EcoQoS on" }.into());
            } else {
                result
                    .errors
                    .push(format!("EcoQoS: {}", win::last_error_text()));
            }
        }

        if !is_self {
            CloseHandle(handle);
        }
    }
    result
}

pub fn capture_process(pid: u32) -> Option<CapturedTuning> {
    let is_self = pid == unsafe { GetCurrentProcessId() };
    unsafe {
        let handle = if is_self {
            GetCurrentProcess()
        } else {
            let mut h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
            if h == 0 {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            }
            h
        };
        if handle == 0 {
            return None;
        }
        let mut cap = CapturedTuning::default();

        let class = GetPriorityClass(handle);
        if class != 0 {
            cap.priority = Some(class);
        }
        let mut pmask = 0usize;
        let mut smask = 0usize;
        if GetProcessAffinityMask(handle, &mut pmask, &mut smask) != 0 {
            cap.affinity = Some(pmask as u64);
        }

        let mut io = 0u32;
        let mut ret = 0u32;
        if NtQueryInformationProcess(
            handle,
            NtProcessIoPriority,
            &mut io as *mut _ as *mut c_void,
            4,
            &mut ret,
        ) >= 0
        {
            cap.io_priority = Some(io);
        }

        let mut page = 0u32;
        if NtQueryInformationProcess(
            handle,
            NtProcessPagePriority,
            &mut page as *mut _ as *mut c_void,
            4,
            &mut ret,
        ) >= 0
        {
            cap.page_priority = Some(page);
        }

        let mut mem = MEMORY_PRIORITY_INFORMATION { MemoryPriority: 0 };
        if GetProcessInformation(
            handle,
            ProcessMemoryPriorityClass,
            &mut mem as *mut _ as *mut c_void,
            size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
        ) != 0
        {
            cap.memory_priority = Some(mem.MemoryPriority);
        }

        cap.eco_qos_enabled = query_eco_qos(handle);

        if !is_self {
            CloseHandle(handle);
        }
        Some(cap)
    }
}

pub fn trim_working_set(pid: u32) -> Result<u64, String> {
    unsafe {
        let handle = OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            0,
            pid,
        );
        if handle == 0 {
            return Err(win::last_error_text());
        }
        let before = process_memory_mb(handle).map(|x| x.0).unwrap_or(0);
        let ok = K32EmptyWorkingSet(handle);
        let after = process_memory_mb(handle).map(|x| x.0).unwrap_or(0);
        CloseHandle(handle);

        if ok != 0 {
            Ok(before.saturating_sub(after))
        } else {
            Err(win::last_error_text())
        }
    }
}

pub fn list_threads(pid: u32) -> Vec<ThreadRow> {
    let mut rows = Vec::with_capacity(32);
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot == 0 {
            return rows;
        }
        let mut entry: THREADENTRY32 = zeroed();
        entry.dwSize = size_of::<THREADENTRY32>() as u32;

        if Thread32First(snapshot, &mut entry) != 0 {
            loop {
                if entry.th32OwnerProcessID == pid {
                    let mut row = ThreadRow {
                        affinity: 0,
                        tid: entry.th32ThreadID,
                        priority: 0,
                        group: 0,
                        ideal_cpu: None,
                    };
                    let handle = OpenThread(
                        THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION,
                        0,
                        entry.th32ThreadID,
                    );
                    if handle != 0 {
                        row.priority = GetThreadPriority(handle);
                        let mut ga = GROUP_AFFINITY::default();
                        if GetThreadGroupAffinity(handle, &mut ga) != 0 {
                            row.affinity = ga.Mask as u64;
                            row.group = ga.Group;
                        }
                        let mut ideal = PROCESSOR_NUMBER::default();
                        if GetThreadIdealProcessorEx(handle, &mut ideal) != 0 {
                            row.ideal_cpu = Some(ideal.Number);
                        }
                        CloseHandle(handle);
                    }
                    rows.push(row);
                }
                if Thread32Next(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    rows.sort_unstable_by_key(|r| r.tid);
    rows
}

pub fn apply_thread(
    tid: u32,
    group: u16,
    affinity: Option<u64>,
    ideal_cpu: Option<u8>,
    priority: Option<i32>,
) -> ActionResult {
    let mut result = ActionResult::default();
    unsafe {
        let handle = OpenThread(
            THREAD_SET_INFORMATION
                | THREAD_SET_LIMITED_INFORMATION
                | THREAD_QUERY_LIMITED_INFORMATION,
            0,
            tid,
        );
        if handle == 0 {
            result.errors.push(win::last_error_text());
            return result;
        }
        if let Some(mask) = affinity {
            let ga = GROUP_AFFINITY {
                Mask: mask as usize,
                Group: group,
                Reserved: [0; 3],
            };
            let ok = if group == 0 {
                SetThreadAffinityMask(handle, mask as usize) != 0
            } else {
                SetThreadGroupAffinity(handle, &ga, null_mut()) != 0
            };
            if ok {
                result
                    .changes
                    .push(format!("affinity {}", win::affinity_mask_string(mask)));
            } else {
                result
                    .errors
                    .push(format!("thread affinity: {}", win::last_error_text()));
            }
        }
        if let Some(cpu) = ideal_cpu {
            let pn = PROCESSOR_NUMBER {
                Group: group,
                Number: cpu,
                Reserved: 0,
            };
            if SetThreadIdealProcessorEx(handle, &pn, null_mut()) != 0 {
                result.changes.push(format!("ideal CPU {cpu}"));
            } else {
                result
                    .errors
                    .push(format!("ideal CPU: {}", win::last_error_text()));
            }
        }
        if let Some(p) = priority {
            if !(-15..=15).contains(&p) {
                result.errors.push("thread priority out of range".into());
            } else if SetThreadPriority(handle, p) != 0 {
                result.changes.push(format!("thread priority {p:+}"));
            } else {
                result
                    .errors
                    .push(format!("thread priority: {}", win::last_error_text()));
            }
        }
        CloseHandle(handle);
    }
    result
}

#[derive(Clone, Debug, Default)]
pub struct ThreadSpread {
    pub applied: usize,
    pub failed: usize,
    pub cpus: Vec<u8>,
}

/// Distributes a process's threads across the physical cores in `mask`.
///
/// It prefers one logical processor per physical core (`primary_mask`) before
/// using SMT siblings. This is an ideal-processor hint, not an extra hard
/// containment; the process affinity still supplies the outer mask.
pub fn ideal_cpus(mask: u64, primary_mask: u64) -> Vec<u8> {
    let preferred = primary_mask & mask;
    let source = if preferred != 0 { preferred } else { mask };
    (0..64u8)
        .filter(|cpu| source & (1u64 << cpu) != 0)
        .collect()
}

pub fn spread_thread_ideals(pid: u32, mask: u64, primary_mask: u64) -> ThreadSpread {
    let mut result = ThreadSpread::default();
    if mask == 0 {
        return result;
    }
    result.cpus = ideal_cpus(mask, primary_mask);
    if result.cpus.len() < 2 {
        return result;
    }

    let mut threads = list_threads(pid);
    threads.retain(|thread| thread.group == 0);
    threads.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.tid.cmp(&b.tid)));
    for (index, thread) in threads.iter().take(96).enumerate() {
        let cpu = result.cpus[index % result.cpus.len()];
        let applied = apply_thread(thread.tid, thread.group, None, Some(cpu), None);
        if applied.ok() {
            result.applied += 1;
        } else {
            result.failed += 1;
        }
    }
    result
}

pub fn power_view(overridden: bool) -> PowerView {
    let guid = win::get_active_power_guid();
    let text = guid.as_ref().map(win::guid_to_string).unwrap_or_default();
    PowerView {
        active_name: power_plan_name(&text).to_string(),
        active_guid: text,
        overridden,
    }
}

#[inline]
pub fn power_plan_name(guid: &str) -> &'static str {
    match guid {
        "381b4222-f694-41f0-9685-ff5bb260df2e" => "Balanced",
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => "High performance",
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => "Ultimate performance",
        "a1841308-3541-4fab-bc81-f71556f20b4a" => "Power saver",
        _ => "Custom / OEM plan",
    }
}

pub fn set_power_plan(guid_text: &str) -> Result<(), String> {
    let guid = win::guid_from_string(guid_text)
        .ok_or_else(|| format!("invalid power plan GUID: {guid_text}"))?;
    win::set_active_power_guid(&guid)
}

const GAME_DVR_KEY: &str = "System\\GameConfigStore";
const GAME_DVR_VALUE: &str = "GameDVR_Enabled";
const GAME_BAR_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR";
const APP_CAPTURE_VALUE: &str = "AppCaptureEnabled";

pub fn read_game_dvr() -> GameDvrBackup {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let game_dvr_enabled = hkcu
        .open_subkey(GAME_DVR_KEY)
        .and_then(|k| k.get_value::<u32, _>(GAME_DVR_VALUE))
        .ok();
    let app_capture_enabled = hkcu
        .open_subkey(GAME_BAR_KEY)
        .and_then(|k| k.get_value::<u32, _>(APP_CAPTURE_VALUE))
        .ok();
    GameDvrBackup {
        game_dvr_enabled,
        app_capture_enabled,
    }
}

pub fn suppress_game_dvr() -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let before = read_game_dvr();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(GAME_DVR_KEY)
        .map_err(|e| format!("open GameDVR key: {e}"))?;
    key.set_value(GAME_DVR_VALUE, &0u32)
        .map_err(|e| format!("disable Game DVR: {e}"))?;
    let (key, _) = hkcu
        .create_subkey(GAME_BAR_KEY)
        .map_err(|e| format!("open Game Bar key: {e}"))?;
    if let Err(e) = key.set_value(APP_CAPTURE_VALUE, &0u32) {
        // Never leave one of the two values changed without a saved backup.
        let rollback = restore_game_dvr(&before);
        return Err(match rollback {
            Ok(()) => format!("disable app capture: {e} (previous Game DVR values restored)"),
            Err(rollback_err) => {
                format!("disable app capture: {e}; rollback also failed: {rollback_err}")
            }
        });
    }
    Ok(())
}

pub fn restore_game_dvr(backup: &GameDvrBackup) -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let game_key = hkcu
        .create_subkey(GAME_DVR_KEY)
        .map(|(k, _)| k)
        .map_err(|e| format!("open GameDVR key: {e}"))?;
    match backup.game_dvr_enabled {
        Some(v) => game_key
            .set_value(GAME_DVR_VALUE, &v)
            .map_err(|e| format!("restore Game DVR: {e}"))?,
        None => {
            let _ = game_key.delete_value(GAME_DVR_VALUE);
        }
    }
    let bar_key = hkcu
        .create_subkey(GAME_BAR_KEY)
        .map(|(k, _)| k)
        .map_err(|e| format!("open Game Bar key: {e}"))?;
    match backup.app_capture_enabled {
        Some(v) => bar_key
            .set_value(APP_CAPTURE_VALUE, &v)
            .map_err(|e| format!("restore app capture: {e}"))?,
        None => {
            let _ = bar_key.delete_value(APP_CAPTURE_VALUE);
        }
    }
    Ok(())
}

pub fn timer_view(requested: bool, active: bool) -> TimerView {
    let raw = win::query_timer_resolution();
    TimerView {
        current_ms: raw.current_100ns as f32 / 10_000.0,
        minimum_ms: raw.minimum_100ns as f32 / 10_000.0,
        maximum_ms: raw.maximum_100ns as f32 / 10_000.0,
        requested,
        active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ideal_cpu_spread_prefers_primary_threads() {
        assert_eq!(ideal_cpus(0b1111, 0b0101), vec![0, 2]);
        assert_eq!(ideal_cpus(0b1111, 0), vec![0, 1, 2, 3]);
    }
}

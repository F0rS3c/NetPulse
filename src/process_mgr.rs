use crate::firewall::is_protected_system_process;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW,
    PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE,
};
use windows::Win32::System::SystemInformation::GetSystemInfo;
use windows::Win32::System::SystemInformation::SYSTEM_INFO;
use windows::Win32::System::Threading::{
    GetPriorityClass, OpenProcess, TerminateProcess, ABOVE_NORMAL_PRIORITY_CLASS,
    BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, REALTIME_PRIORITY_CLASS,
};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
const PDH_MORE_DATA: u32 = 0x8000_07D2;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut c_void,
        SystemInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
    fn NtSuspendProcess(ProcessHandle: HANDLE) -> i32;
    fn NtResumeProcess(ProcessHandle: HANDLE) -> i32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SafetyTier {
    Safe,
    Warning,
    System,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntryView {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub ram_mb: f64,
    pub threads: u32,
    pub priority: String,
    pub safety: SafetyTier,
    pub frozen: bool,
}

pub struct ProcessTelemetry {
    data_dir: PathBuf,
    prev_cpu: Mutex<HashMap<u32, i64>>,
    prev_sample: Mutex<Instant>,
    num_cpus: f64,
    pdh_query: Mutex<Result<PdhGpuTracker, String>>,
    latest_gpu_by_pid: Mutex<HashMap<u32, f64>>,
    last_debug_log: Mutex<Instant>,
    pub frozen_pids: Mutex<HashSet<u32>>,
}

struct PdhGpuTracker {
    query: isize,
    counter: isize,
}

unsafe impl Send for PdhGpuTracker {}
unsafe impl Sync for PdhGpuTracker {}

impl ProcessTelemetry {
    pub fn new(data_dir: PathBuf) -> Self {
        let mut sys = SYSTEM_INFO::default();
        unsafe { GetSystemInfo(&mut sys) };
        let num_cpus = (sys.dwNumberOfProcessors.max(1)) as f64;
        let pdh_query = PdhGpuTracker::new();

        Self {
            data_dir,
            prev_cpu: Mutex::new(HashMap::new()),
            prev_sample: Mutex::new(Instant::now()),
            num_cpus,
            pdh_query: Mutex::new(pdh_query),
            latest_gpu_by_pid: Mutex::new(HashMap::new()),
            last_debug_log: Mutex::new(Instant::now() - Duration::from_secs(10)),
            frozen_pids: Mutex::new(HashSet::new()),
        }
    }

    /// Lightweight 1s PDH GPU sample called on the main telemetry tick.
    pub fn sample_gpu(&self) -> (Option<f64>, Option<String>) {
        let mut guard = self.pdh_query.lock();
        match &mut *guard {
            Ok(tracker) => match tracker.sample() {
                Ok(stats) => {
                    let should_log = {
                        let mut last = self.last_debug_log.lock();
                        if stats.total > 0.5 && last.elapsed() >= Duration::from_secs(5) {
                            *last = Instant::now();
                            true
                        } else {
                            false
                        }
                    };
                    if should_log {
                        let mut top: Vec<(u32, f64)> =
                            stats.by_pid.iter().map(|(&k, &v)| (k, v)).collect();
                        top.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                        top.truncate(5);
                        crate::log_line(
                            &self.data_dir,
                            &format!(
                                "[GPU PDH] items={} nonzero={} parsed={} skipped={} total={:.2}% top5={:?} skipped_samples={:?}",
                                stats.total_items,
                                stats.nonzero_items,
                                stats.parsed_items,
                                stats.skipped_items,
                                stats.total,
                                top,
                                stats.skipped_samples
                            ),
                        );
                    }
                    let total = stats.total;
                    *self.latest_gpu_by_pid.lock() = stats.by_pid;
                    (Some(round2(total)), None)
                }
                Err(e) => (None, Some(e)),
            },
            Err(e) => (None, Some(e.clone())),
        }
    }

    pub fn sample_processes(
        &self,
        bloat_set: &HashSet<String>,
    ) -> (Vec<ProcessEntryView>, Option<f64>) {
        let now = Instant::now();
        let elapsed_100ns = {
            let mut prev_t = self.prev_sample.lock();
            let dt = now.duration_since(*prev_t).as_secs_f64();
            *prev_t = now;
            (dt * 10_000_000.0).max(1.0)
        };

        let gpu_by_pid = self.latest_gpu_by_pid.lock().clone();

        let raw = query_system_processes();
        let mut prev_cpu = self.prev_cpu.lock();
        let mut next_cpu = HashMap::with_capacity(raw.len());
        let frozen_set = self.frozen_pids.lock();

        let mut list = Vec::with_capacity(raw.len());
        let mut matched_gpu_sum = 0.0f64;
        for (pid, name, cpu_time, ram_bytes, threads) in raw {
            let gpu_pct = gpu_by_pid.get(&pid).copied().unwrap_or(0.0);
            if pid == 0 && gpu_pct <= 0.0 {
                continue;
            }
            matched_gpu_sum += gpu_pct;
            next_cpu.insert(pid, cpu_time);
            let cpu_pct = if let Some(&prev) = prev_cpu.get(&pid) {
                let delta = (cpu_time - prev).max(0) as f64;
                ((delta / elapsed_100ns) / self.num_cpus * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };

            let lower = name.to_ascii_lowercase();
            let safety = if is_protected_system_process(&lower) {
                SafetyTier::System
            } else if bloat_set.contains(&lower) {
                SafetyTier::Safe
            } else {
                SafetyTier::Warning
            };

            let gpu_pct = gpu_by_pid.get(&pid).copied().unwrap_or(0.0);
            let priority = query_priority_label(pid);

            list.push(ProcessEntryView {
                pid,
                name,
                cpu_percent: round2(cpu_pct),
                gpu_percent: round2(gpu_pct),
                ram_mb: round2(ram_bytes as f64 / (1024.0 * 1024.0)),
                threads,
                priority,
                safety,
                frozen: frozen_set.contains(&pid),
            });
        }
        *prev_cpu = next_cpu;

        list.sort_by(|a, b| {
            b.ram_mb
                .partial_cmp(&a.ram_mb)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

            let total_gpu: f64 = gpu_by_pid.values().sum::<f64>().clamp(0.0, 100.0);
            if total_gpu > 0.5 && (total_gpu - matched_gpu_sum).abs() > 1.0 {
                crate::log_line(
                    &self.data_dir,
                    &format!(
                        "[GPU MISMATCH] total_gpu={:.2}% vs matched_table_sum={:.2}% (by_pid_len={})",
                        total_gpu,
                        matched_gpu_sum,
                        gpu_by_pid.len()
                    ),
                );
            }
            (list, Some(round2(total_gpu)))
        }

    pub fn kill_process(&self, pid: u32, name: &str) -> Result<(), String> {
        if is_protected_system_process(name) || pid <= 4 {
            return Err("Blocked: critical system processes cannot be terminated.".to_string());
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
                .map_err(|_| format!("Cannot open PID {} for termination.", pid))?;
            let res = TerminateProcess(handle, 1);
            let _ = CloseHandle(handle);
            res.map_err(|_| format!("TerminateProcess failed for PID {}.", pid))?;
        }
        self.frozen_pids.lock().remove(&pid);
        Ok(())
    }

    pub fn freeze_process(&self, pid: u32, name: &str) -> Result<(), String> {
        if is_protected_system_process(name) || pid <= 4 {
            return Err("Blocked: critical system processes cannot be suspended.".to_string());
        }
        unsafe {
            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid)
                .map_err(|_| format!("Cannot open PID {} for suspension.", pid))?;
            let status = NtSuspendProcess(handle);
            let _ = CloseHandle(handle);
            if status != 0 {
                return Err(format!("NtSuspendProcess failed: 0x{:08X}", status));
            }
        }
        self.frozen_pids.lock().insert(pid);
        Ok(())
    }

    pub fn resume_process(&self, pid: u32) -> Result<(), String> {
        unsafe {
            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid)
                .map_err(|_| format!("Cannot open PID {} to resume.", pid))?;
            let status = NtResumeProcess(handle);
            let _ = CloseHandle(handle);
            if status != 0 {
                return Err(format!("NtResumeProcess failed: 0x{:08X}", status));
            }
        }
        self.frozen_pids.lock().remove(&pid);
        Ok(())
    }
}

struct PdhSampleStats {
    by_pid: HashMap<u32, f64>,
    total: f64,
    total_items: usize,
    nonzero_items: usize,
    parsed_items: usize,
    skipped_items: usize,
    skipped_samples: Vec<String>,
}

impl PdhGpuTracker {
    fn new() -> Result<Self, String> {
        unsafe {
            let mut query: isize = 0;
            let s1 = PdhOpenQueryW(None, 0, &mut query);
            if s1 != 0 {
                return Err(format!("PdhOpenQueryW failed: 0x{:08X}", s1));
            }
            let path: Vec<u16> = "\\GPU Engine(*)\\Utilization Percentage"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut counter: isize = 0;
            let s2 = PdhAddEnglishCounterW(query, PCWSTR(path.as_ptr()), 0, &mut counter);
            if s2 != 0 {
                return Err(format!("PdhAddEnglishCounterW(\\GPU Engine) failed: 0x{:08X}", s2));
            }
            let _ = PdhCollectQueryData(query);
            Ok(Self { query, counter })
        }
    }

    fn sample(&mut self) -> Result<PdhSampleStats, String> {
        let mut by_pid: HashMap<u32, f64> = HashMap::new();
        let mut total = 0.0f64;
        let total_items: usize;
        let mut nonzero_items = 0usize;
        let mut parsed_items = 0usize;
        let mut skipped_items = 0usize;
        let mut skipped_samples = Vec::new();

        unsafe {
            let s1 = PdhCollectQueryData(self.query);
            if s1 != 0 {
                return Err(format!("PdhCollectQueryData failed: 0x{:08X}", s1));
            }
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let status = PdhGetFormattedCounterArrayW(
                self.counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                None,
            );
            if status != PDH_MORE_DATA && status != 0 {
                return Err(format!("PdhGetFormattedCounterArrayW size failed: 0x{:08X}", status));
            }
            if buf_size == 0 {
                return Ok(PdhSampleStats {
                    by_pid,
                    total: 0.0,
                    total_items: 0,
                    nonzero_items: 0,
                    parsed_items: 0,
                    skipped_items: 0,
                    skipped_samples,
                });
            }
            let mut buf = vec![0u8; buf_size as usize];
            let items_ptr = buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
            let s2 = PdhGetFormattedCounterArrayW(
                self.counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                Some(items_ptr),
            );
            if s2 != 0 {
                return Err(format!("PdhGetFormattedCounterArrayW data failed: 0x{:08X}", s2));
            }

            let items = std::slice::from_raw_parts(items_ptr, item_count as usize);
            total_items = items.len();
            for item in items {
                let val = item.FmtValue.Anonymous.doubleValue;
                if val <= 0.0 || item.szName.is_null() {
                    continue;
                }
                nonzero_items += 1;
                let name = item.szName.to_string().unwrap_or_default();
                if let Some(pid) = parse_pdh_gpu_pid(&name) {
                    parsed_items += 1;
                    *by_pid.entry(pid).or_insert(0.0) += val;
                    total += val;
                } else {
                    skipped_items += 1;
                    if skipped_samples.len() < 3 {
                        skipped_samples.push(name);
                    }
                }
            }
        }

        Ok(PdhSampleStats {
            by_pid,
            total: total.clamp(0.0, 100.0),
            total_items,
            nonzero_items,
            parsed_items,
            skipped_items,
            skipped_samples,
        })
    }
}

fn parse_pdh_gpu_pid(instance_name: &str) -> Option<u32> {
    let idx = instance_name.find("pid_")?;
    let rest = &instance_name[idx + 4..];
    let end = rest.find('_').unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

fn query_system_processes() -> Vec<(u32, String, i64, usize, u32)> {
    let mut result = Vec::new();
    let mut buf_size: u32 = 512 * 1024;
    let mut buf: Vec<u8>;

    loop {
        buf = vec![0u8; buf_size as usize];
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                buf_size,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buf_size = ret_len.saturating_add(65536).max(buf_size * 2);
            continue;
        }
        if status != 0 {
            return result;
        }
        break;
    }

    let mut offset = 0usize;
    unsafe {
        while offset + std::mem::size_of::<SystemProcessInformation>() <= buf.len() {
            let entry = &*(buf.as_ptr().add(offset) as *const SystemProcessInformation);
            let pid = entry.unique_process_id as u32;
            let name = if !entry.image_name.buffer.is_null() && entry.image_name.length > 0 {
                let chars = (entry.image_name.length as usize) / 2;
                let slice = std::slice::from_raw_parts(entry.image_name.buffer, chars);
                String::from_utf16_lossy(slice)
            } else if pid == 0 {
                "System Idle".to_string()
            } else {
                format!("PID {}", pid)
            };
            let cpu_time = entry.kernel_time.saturating_add(entry.user_time);
            let ram_bytes = entry.working_set_size;
            let threads = entry.number_of_threads;
            result.push((pid, name, cpu_time, ram_bytes, threads));

            if entry.next_entry_offset == 0 {
                break;
            }
            offset += entry.next_entry_offset as usize;
        }
    }
    result
}

fn query_priority_label(pid: u32) -> String {
    if pid <= 4 {
        return "System".to_string();
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return "—".to_string();
        };
        let cls = GetPriorityClass(handle);
        let _ = CloseHandle(handle);
        match cls {
            x if x == IDLE_PRIORITY_CLASS.0 => "Low".to_string(),
            x if x == BELOW_NORMAL_PRIORITY_CLASS.0 => "Below Normal".to_string(),
            x if x == NORMAL_PRIORITY_CLASS.0 => "Normal".to_string(),
            x if x == ABOVE_NORMAL_PRIORITY_CLASS.0 => "Above Normal".to_string(),
            x if x == HIGH_PRIORITY_CLASS.0 => "High".to_string(),
            x if x == REALTIME_PRIORITY_CLASS.0 => "Realtime".to_string(),
            0 => "—".to_string(),
            _ => "Normal".to_string(),
        }
    }
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

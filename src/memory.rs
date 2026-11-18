use crate::firewall::is_protected_system_process;
use crate::state::AppState;
use serde::Serialize;
use std::ffi::c_void;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};

const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
const MEMORY_FLUSH_MODIFIED_LIST: i32 = 3;
const MEMORY_PURGE_STANDBY_LIST: i32 = 4;

#[link(name = "ntdll")]
extern "system" {
    fn NtSetSystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut c_void,
        SystemInformationLength: u32,
    ) -> i32;
}

#[derive(Debug, Clone, Serialize)]
pub struct RamBreakdown {
    pub total_gb: f64,
    pub in_use_gb: f64,
    pub standby_gb: f64,
    pub free_gb: f64,
    pub load_percent: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct RamPurgeResult {
    pub ok: bool,
    pub trimmed_processes: usize,
    pub standby_purged: bool,
    pub before_used_gb: f64,
    pub after_used_gb: f64,
    pub freed_gb: f64,
    pub message: String,
}

pub fn get_ram_breakdown() -> RamBreakdown {
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let ok_mem = unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok();
    if !ok_mem {
        return RamBreakdown {
            total_gb: 0.0,
            in_use_gb: 0.0,
            standby_gb: 0.0,
            free_gb: 0.0,
            load_percent: 0,
        };
    }

    let total_gb = mem.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let avail_gb = mem.ullAvailPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let in_use_gb = (total_gb - avail_gb).max(0.0);

    let mut perf = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    let (standby_gb, free_gb) = if unsafe { GetPerformanceInfo(&mut perf, perf.cb) }.is_ok() {
        let page_sz = perf.PageSize as f64;
        let system_cache_gb = (perf.SystemCache as f64 * page_sz) / (1024.0 * 1024.0 * 1024.0);
        let standby = system_cache_gb.min(avail_gb);
        let free = (avail_gb - standby).max(0.0);
        (standby, free)
    } else {
        (0.0, avail_gb)
    };

    RamBreakdown {
        total_gb: round2(total_gb),
        in_use_gb: round2(in_use_gb),
        standby_gb: round2(standby_gb),
        free_gb: round2(free_gb),
        load_percent: mem.dwMemoryLoad,
    }
}

pub fn purge_ram(state: &AppState) -> RamPurgeResult {
    let before = get_ram_breakdown();
    let trimmed_processes = trim_all_working_sets();
    let standby_purged = purge_standby_and_modified_lists();
    let after = get_ram_breakdown();
    let freed_gb = round2((before.in_use_gb - after.in_use_gb).max(0.0));

    let message = format!(
        "RAM Purge complete: Freed {:.2} GB (trimmed {} processes, standby purge: {})",
        freed_gb,
        trimmed_processes,
        if standby_purged { "OK" } else { "skipped/no privilege" }
    );
    state.emit_notice("info", &message);

    RamPurgeResult {
        ok: true,
        trimmed_processes,
        standby_purged,
        before_used_gb: before.in_use_gb,
        after_used_gb: after.in_use_gb,
        freed_gb,
        message,
    }
}

fn trim_all_working_sets() -> usize {
    let mut trimmed = 0usize;
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return 0;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if pid > 4 && !is_protected_system_process(&name) {
                    if let Ok(proc_handle) = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                        false,
                        pid,
                    ) {
                        if EmptyWorkingSet(proc_handle).is_ok() {
                            trimmed += 1;
                        }
                        let _ = CloseHandle(proc_handle);
                    }
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    trimmed
}

fn purge_standby_and_modified_lists() -> bool {
    if !enable_privilege("SeProfileSingleProcessPrivilege") {
        return false;
    }
    unsafe {
        let mut cmd_mod = MEMORY_FLUSH_MODIFIED_LIST;
        let _ = NtSetSystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut cmd_mod as *mut _ as *mut c_void,
            std::mem::size_of::<i32>() as u32,
        );
        let mut cmd_standby = MEMORY_PURGE_STANDBY_LIST;
        let status = NtSetSystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut cmd_standby as *mut _ as *mut c_void,
            std::mem::size_of::<i32>() as u32,
        );
        status == 0
    }
}

fn enable_privilege(priv_name: &str) -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return false;
        }
        let mut luid = LUID::default();
        let wide: Vec<u16> = priv_name.encode_utf16().chain(std::iter::once(0)).collect();
        let ok_luid = LookupPrivilegeValueW(None, PCWSTR(wide.as_ptr()), &mut luid).is_ok();
        if !ok_luid {
            let _ = CloseHandle(token);
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok();
        let _ = CloseHandle(token);
        ok
    }
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

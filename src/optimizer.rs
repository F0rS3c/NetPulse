use crate::firewall::{is_protected_system_process, kill_pid_tcp_sockets};
use crate::memory::purge_ram;
use crate::state::AppState;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

#[derive(Debug, Clone, Serialize)]
pub struct BoostSummary {
    pub ok: bool,
    pub phase: u8,
    pub killed_apps: usize,
    pub cut_apps: usize,
    pub sockets_closed: usize,
    pub freed_ram_gb: f64,
    pub ping_before_ms: Option<f64>,
    pub ping_after_ms: Option<f64>,
    pub message: String,
}

pub fn get_foreground_pid() -> Option<u32> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid > 0 {
            Some(pid)
        } else {
            None
        }
    }
}

/// Evaluates bandwidth hogs against `anti_lag_threshold_kbps` and, if Auto Anti-Lag Mode is on,
/// automatically cuts their sockets and applies dynamic WFP blocks.
pub fn evaluate_anti_lag(state: &AppState) {
    if !state.anti_lag_enabled.load(Ordering::Relaxed) {
        return;
    }

    let cfg = state.config.read().clone();
    let fg_pid = get_foreground_pid();
    let protected_set: HashSet<String> = cfg
        .protected_apps
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let snap = state.get_latest_snapshot();
    let mut hogs_to_cut = Vec::new();

    for app in &snap.apps {
        let lower_name = app.name.to_ascii_lowercase();
        if is_protected_system_process(&lower_name) || protected_set.contains(&lower_name) {
            continue;
        }
        if let Some(fg) = fg_pid {
            if app.pids.contains(&fg) {
                continue;
            }
        }
        if app.blocked_dynamic {
            continue;
        }
        if (app.down_kbps + app.up_kbps) > cfg.anti_lag_threshold_kbps && !app.exe_path.is_empty() {
            hogs_to_cut.push((app.app_key.clone(), app.name.clone(), app.exe_path.clone(), app.pids.clone()));
        }
    }

    if hogs_to_cut.is_empty() {
        return;
    }

    let mut wfp = state.wfp.write();
    for (app_key, name, exe_path, pids) in hogs_to_cut {
        let mut closed = 0usize;
        for pid in pids {
            closed += kill_pid_tcp_sockets(pid);
        }
        if wfp.block_app_dynamic(&app_key, &exe_path).is_ok() {
            state.emit_notice(
                "info",
                &format!("Anti-Lag auto-blocked {} ({} sockets closed)", name, closed),
            );
        }
    }
}

/// Phase 2 Boost PC pipeline:
/// 1. Terminate running processes on user's bloat list (never system processes).
/// 2. Cut & dynamically block non-whitelisted background bandwidth hogs.
/// 3. Emit real measured summary. (RAM reclaim joins in Phase 3.)
pub fn run_boost_pipeline(state: &AppState) -> BoostSummary {
    let cfg = state.config.read().clone();
    let fg_pid = get_foreground_pid();
    let bloat_set: HashSet<String> = cfg
        .bloat_list
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let protected_set: HashSet<String> = cfg
        .protected_apps
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // 1. Bloat process cleanup
    let mut killed_apps = 0usize;
    if !bloat_set.is_empty() {
        let pids_to_kill: Vec<u32> = {
            let procs = state.processes.read();
            procs
                .iter()
                .filter_map(|(&pid, info)| {
                    let lower = info.name.to_ascii_lowercase();
                    if bloat_set.contains(&lower) && !is_protected_system_process(&lower) {
                        Some(pid)
                    } else {
                        None
                    }
                })
                .collect()
        };

        for pid in pids_to_kill {
            if terminate_pid(pid) {
                killed_apps += 1;
                state.remove_process(pid);
            }
        }
    }

    // 2. Network cut for background hogs exceeding threshold
    let snap = state.get_latest_snapshot();
    let mut cut_apps = 0usize;
    let mut sockets_closed = 0usize;

    {
        let mut wfp = state.wfp.write();
        for app in &snap.apps {
            let lower = app.name.to_ascii_lowercase();
            if is_protected_system_process(&lower) || protected_set.contains(&lower) {
                continue;
            }
            if let Some(fg) = fg_pid {
                if app.pids.contains(&fg) {
                    continue;
                }
            }
            if (app.down_kbps + app.up_kbps) > cfg.anti_lag_threshold_kbps && !app.exe_path.is_empty() {
                for &pid in &app.pids {
                    sockets_closed += kill_pid_tcp_sockets(pid);
                }
                if wfp.block_app_dynamic(&app.app_key, &app.exe_path).is_ok() {
                    cut_apps += 1;
                }
            }
        }
    }

    // 3. Memory reclaim (working set trim + standby list purge)
    let ram_res = purge_ram(state);

    let message = format!(
        "Boost PC: Freed {:.2} GB RAM · Killed {} apps · Cut {} network hogs ({} sockets closed)",
        ram_res.freed_gb, killed_apps, cut_apps, sockets_closed
    );
    state.emit_notice("info", &message);

    BoostSummary {
        ok: true,
        phase: 3,
        killed_apps,
        cut_apps,
        sockets_closed,
        freed_ram_gb: ram_res.freed_gb,
        ping_before_ms: None,
        ping_after_ms: None,
        message,
    }
}

fn terminate_pid(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_TERMINATE, false, pid) else {
            return false;
        };
        let ok = TerminateProcess(handle, 1).is_ok();
        let _ = CloseHandle(handle);
        ok
    }
}

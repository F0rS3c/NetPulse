use crate::firewall::is_protected_system_process;
use crate::memory::purge_ram;
use crate::optimizer::get_foreground_pid;
use crate::process_mgr::SafetyTier;
use crate::state::AppState;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::{
    GetPriorityClass, OpenProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS,
    HIGH_PRIORITY_CLASS, PROCESS_CREATION_FLAGS, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_INFORMATION,
};

const MAX_LOG_ENTRIES: usize = 15;
const RAM_THRESHOLD_COOLDOWN: Duration = Duration::from_secs(60);

pub struct AutoOptState {
    cpu_history: VecDeque<f64>,
    last_ram_run: Option<Instant>,
    last_ram_threshold_try: Option<Instant>,
    pub last_run_str: Option<String>,
    pub waiting_for_idle: bool,
    lowered_priorities: HashMap<u32, (String, u32)>,
    boosted_fg_pid: Option<(u32, String, u32)>,
    pub log: VecDeque<String>,
}

impl AutoOptState {
    pub fn new() -> Self {
        Self {
            cpu_history: VecDeque::with_capacity(12),
            last_ram_run: None,
            last_ram_threshold_try: None,
            last_run_str: None,
            waiting_for_idle: false,
            lowered_priorities: HashMap::new(),
            boosted_fg_pid: None,
            log: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        }
    }

    fn push_log(&mut self, msg: String) {
        if self.log.len() >= MAX_LOG_ENTRIES {
            self.log.pop_back();
        }
        self.log.push_front(format!("{} — {}", local_hhmm(), msg));
    }
}

pub struct AutoOptManager {
    inner: Mutex<AutoOptState>,
}

impl AutoOptManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AutoOptState::new()),
        }
    }

    pub fn snapshot_ui(&self, ram_timer_enabled: bool, interval_mins: u32, enabled: bool) -> (Option<String>, String, Vec<String>) {
        let st = self.inner.lock();
        let next_str = if !enabled {
            "Disabled".to_string()
        } else if st.waiting_for_idle {
            "Waiting for CPU idle (< 10%)".to_string()
        } else if !ram_timer_enabled {
            "Threshold-only".to_string()
        } else if let Some(last) = st.last_ram_run {
            let interval = Duration::from_secs((interval_mins as u64) * 60);
            let elapsed = last.elapsed();
            if elapsed >= interval {
                "Due now".to_string()
            } else {
                let rem = (interval - elapsed).as_secs();
                format!("in {}m {:02}s", rem / 60, rem % 60)
            }
        } else {
            format!("in {}m", interval_mins)
        };
        (st.last_run_str.clone(), next_str, st.log.iter().cloned().collect())
    }

    pub fn restore_all(&self) {
        let mut st = self.inner.lock();
        restore_lowered(&mut st, None);
        restore_fg_boost(&mut st);
    }

    /// Runs once per second from `tick_and_broadcast`.
    pub fn tick(&self, state: &AppState, cpu_percent: f64, ram_used_percent: u32) {
        let cfg = state.config.read().clone();
        let opt = &cfg.auto_opt;

        if !opt.enabled {
            let mut st = self.inner.lock();
            if !st.lowered_priorities.is_empty() || st.boosted_fg_pid.is_some() {
                restore_lowered(&mut st, None);
                restore_fg_boost(&mut st);
                st.push_log("Restored all priorities (Auto Optimization turned off)".to_string());
            }
            st.waiting_for_idle = false;
            return;
        }

        let avail_pct = 100u32.saturating_sub(ram_used_percent);
        let mut should_purge_ram = false;
        let mut purge_reason = String::new();

        {
            let mut st = self.inner.lock();
            if st.cpu_history.len() >= 10 {
                st.cpu_history.pop_front();
            }
            st.cpu_history.push_back(cpu_percent);

            // 1. Check RAM triggers (available RAM < threshold OR interval timer)
            let timer_due = opt.ram_timer_enabled
                && match st.last_ram_run {
                    Some(last) => last.elapsed() >= Duration::from_secs((opt.ram_interval_mins as u64) * 60),
                    None => {
                        st.last_ram_run = Some(Instant::now());
                        false
                    }
                };

            let threshold_due = avail_pct < opt.ram_avail_threshold_pct
                && st
                    .last_ram_threshold_try
                    .map(|t| t.elapsed() >= RAM_THRESHOLD_COOLDOWN)
                    .unwrap_or(true);

            if timer_due || threshold_due || st.waiting_for_idle {
                let recent_avg_cpu = if st.cpu_history.is_empty() {
                    cpu_percent
                } else {
                    let take_n = st.cpu_history.len().min(5);
                    st.cpu_history.iter().rev().take(take_n).sum::<f64>() / (take_n as f64)
                };

                if opt.ram_only_when_cpu_idle && recent_avg_cpu >= 10.0 {
                    if !st.waiting_for_idle {
                        st.waiting_for_idle = true;
                        st.push_log(format!(
                            "RAM purge waiting for CPU idle (CPU {:.1}%, avail RAM {}%)",
                            recent_avg_cpu, avail_pct
                        ));
                    }
                } else {
                    should_purge_ram = true;
                    purge_reason = if threshold_due {
                        format!("available RAM was {}%", avail_pct)
                    } else {
                        format!("{}m schedule", opt.ram_interval_mins)
                    };
                    st.waiting_for_idle = false;
                    st.last_ram_threshold_try = Some(Instant::now());
                    st.last_ram_run = Some(Instant::now());
                }
            }
        }

        if should_purge_ram {
            let res = purge_ram(state);
            let mut st = self.inner.lock();
            let now_str = local_hhmm();
            st.last_run_str = Some(now_str);
            st.push_log(format!("Purged {:.2} GB RAM ({})", res.freed_gb, purge_reason));
        }

        // 2. CPU Auto-Optimization
        if !opt.cpu_auto_enabled {
            let mut st = self.inner.lock();
            if !st.lowered_priorities.is_empty() || st.boosted_fg_pid.is_some() {
                restore_lowered(&mut st, None);
                restore_fg_boost(&mut st);
            }
            return;
        }

        let fg_pid = get_foreground_pid();
        let protected_set: HashSet<String> = cfg
            .protected_apps
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        // 2a. Foreground protected app boost
        if opt.cpu_boost_foreground {
            let mut st = self.inner.lock();
            if let Some(fg) = fg_pid {
                let proc_name = state
                    .processes
                    .read()
                    .get(&fg)
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                let lower = proc_name.to_ascii_lowercase();
                let is_prot = !lower.is_empty()
                    && protected_set.contains(&lower)
                    && !is_protected_system_process(&lower);

                if is_prot {
                    let already_boosted = st.boosted_fg_pid.as_ref().map(|x| x.0) == Some(fg);
                    if !already_boosted {
                        restore_fg_boost(&mut st);
                        if let Some(orig) = set_pid_priority(fg, HIGH_PRIORITY_CLASS) {
                            st.boosted_fg_pid = Some((fg, proc_name.clone(), orig));
                            st.push_log(format!("Boosted foreground {} to High priority", proc_name));
                        }
                    }
                } else {
                    restore_fg_boost(&mut st);
                }
            } else {
                restore_fg_boost(&mut st);
            }
        } else {
            let mut st = self.inner.lock();
            restore_fg_boost(&mut st);
        }

        // 2b. Sustained high CPU (> threshold for 10s) -> lower background hogs
        let sustained_high = {
            let st = self.inner.lock();
            st.cpu_history.len() >= 10
                && st
                    .cpu_history
                    .iter()
                    .all(|&c| c > opt.cpu_threshold_pct as f64)
        };

        if sustained_high {
            let bloat_set: HashSet<String> = cfg
                .bloat_list
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let (mut procs, _) = state.telemetry.sample_processes(&bloat_set);
            procs.sort_by(|a, b| {
                b.cpu_percent
                    .partial_cmp(&a.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });

            let mut st = self.inner.lock();
            for p in procs.into_iter().take(8) {
                if p.cpu_percent < 5.0 {
                    break;
                }
                let lower = p.name.to_ascii_lowercase();
                if p.safety == SafetyTier::System
                    || is_protected_system_process(&lower)
                    || protected_set.contains(&lower)
                    || fg_pid == Some(p.pid)
                    || st.lowered_priorities.contains_key(&p.pid)
                {
                    continue;
                }
                if let Some(orig) = set_pid_priority(p.pid, BELOW_NORMAL_PRIORITY_CLASS) {
                    st.lowered_priorities.insert(p.pid, (p.name.clone(), orig));
                    st.last_run_str = Some(local_hhmm());
                    st.push_log(format!(
                        "Lowered priority of {} (CPU {:.0}%)",
                        p.name, cpu_percent
                    ));
                }
            }
        } else if cpu_percent < (opt.cpu_threshold_pct as f64) {
            let mut st = self.inner.lock();
            if !st.lowered_priorities.is_empty() {
                restore_lowered(&mut st, Some(cpu_percent));
            }
        }
    }
}

fn restore_lowered(st: &mut AutoOptState, cpu_opt: Option<f64>) {
    let entries: Vec<(u32, String, u32)> = st
        .lowered_priorities
        .drain()
        .map(|(pid, (name, orig))| (pid, name, orig))
        .collect();
    let count = entries.len();
    for (pid, _name, orig) in entries {
        let _ = set_pid_priority(pid, PROCESS_CREATION_FLAGS(orig));
    }
    if count > 0 {
        if let Some(cpu) = cpu_opt {
            st.push_log(format!(
                "Restored priority of {} process(es) (CPU {:.0}%)",
                count, cpu
            ));
        }
    }
}

fn restore_fg_boost(st: &mut AutoOptState) {
    if let Some((pid, name, orig)) = st.boosted_fg_pid.take() {
        let _ = set_pid_priority(pid, PROCESS_CREATION_FLAGS(orig));
        st.push_log(format!("Restored foreground {} priority", name));
    }
}

fn set_pid_priority(pid: u32, class: PROCESS_CREATION_FLAGS) -> Option<u32> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            false,
            pid,
        )
        .ok()?;
        let prev = GetPriorityClass(handle);
        let ok = if prev != 0 {
            SetPriorityClass(handle, class).is_ok()
        } else {
            false
        };
        let _ = CloseHandle(handle);
        if ok {
            Some(prev)
        } else {
            None
        }
    }
}

fn local_hhmm() -> String {
    let st = unsafe { GetLocalTime() };
    format!("{:02}:{:02}", st.wHour, st.wMinute)
}

use crate::auto_opt::AutoOptManager;
use crate::config::NetPulseConfig;
use crate::firewall::{is_protected_system_process, WfpManager};
use crate::geoip::{is_non_public_ip, GeoInfo, GeoIpService, GeoIpStatus};
use crate::icons::IconCache;
use crate::optimizer::evaluate_anti_lag;
use crate::process_mgr::ProcessTelemetry;
use crate::server::WebServerController;
use crate::speedtest::{load_history, SpeedTestResult};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetSystemTimes;

const SPARKLINE_LEN: usize = 30;
const DNS_TTL: Duration = Duration::from_secs(600);
const CONN_STALE_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Protocol {
    TCP,
    UDP,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub pid: u32,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone)]
pub struct ConnStats {
    pub bytes_sent_total: u64,
    pub bytes_recv_total: u64,
    pub bytes_sent_delta: u64,
    pub bytes_recv_delta: u64,
    pub down_kbps: f64,
    pub up_kbps: f64,
    pub last_seen: Instant,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct DnsEntry {
    pub domain: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize)]
pub struct EtwStatus {
    pub active: bool,
    pub error: Option<String>,
    pub events_received: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemStats {
    pub ram_percent: u32,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub cpu_percent: f64,
    pub gpu_percent: Option<f64>,
    pub gpu_error: Option<String>,
    pub down_kbps: f64,
    pub up_kbps: f64,
    pub active_connections: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionView {
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: Protocol,
    pub domain: Option<String>,
    pub geo: Option<GeoInfo>,
    pub is_local: bool,
    pub down_kbps: f64,
    pub up_kbps: f64,
    pub bytes_recv_total: u64,
    pub bytes_sent_total: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppNetworkView {
    pub app_key: String,
    pub name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub connection_count: usize,
    pub down_kbps: f64,
    pub up_kbps: f64,
    pub bytes_recv_total: u64,
    pub bytes_sent_total: u64,
    pub sparkline: Vec<f64>,
    pub blocked_dynamic: bool,
    pub is_hog: bool,
    pub is_protected: bool,
    pub connections: Vec<ConnectionView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkSnapshot {
    pub timestamp_ms: u64,
    pub is_elevated: bool,
    pub anti_lag_enabled: bool,
    pub wfp_ready: bool,
    pub wfp_error: Option<String>,
    pub etw: EtwStatus,
    pub geoip: GeoIpStatus,
    pub system: SystemStats,
    pub apps: Vec<AppNetworkView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum WsMessage {
    #[serde(rename = "snapshot")]
    Snapshot { data: NetworkSnapshot },
    #[serde(rename = "notice")]
    Notice { level: String, message: String },
}

pub struct AppState {
    pub is_elevated: bool,
    pub data_dir: PathBuf,
    pub config: RwLock<NetPulseConfig>,
    pub wfp: RwLock<WfpManager>,
    pub anti_lag_enabled: AtomicBool,
    pub geoip: GeoIpService,
    pub processes: RwLock<HashMap<u32, ProcessInfo>>,
    pub connections: RwLock<HashMap<ConnKey, ConnStats>>,
    pub dns_cache: RwLock<HashMap<IpAddr, DnsEntry>>,
    pub sparklines: RwLock<HashMap<String, VecDeque<f64>>>,
    pub etw_active: AtomicBool,
    pub etw_error: RwLock<Option<String>>,
    pub etw_events: AtomicU64,
    pub shutdown: AtomicBool,
    pub broadcast_tx: broadcast::Sender<String>,
    pub tokio_handle: RwLock<Option<tokio::runtime::Handle>>,
    pub web_server: Arc<WebServerController>,
    pub auto_opt: AutoOptManager,
    pub icons: IconCache,
    pub telemetry: ProcessTelemetry,
    pub speed_history: RwLock<Vec<SpeedTestResult>>,
    pub last_gpu_percent: RwLock<Option<f64>>,
    pub last_gpu_error: RwLock<Option<String>>,
    cpu_prev: RwLock<Option<(u64, u64, u64)>>,
    latest_snapshot: RwLock<Option<NetworkSnapshot>>,
}

impl AppState {
    pub fn new(
        is_elevated: bool,
        data_dir: PathBuf,
        config: NetPulseConfig,
        geoip: GeoIpService,
    ) -> Arc<Self> {
        let (broadcast_tx, _) = broadcast::channel(32);
        let anti_lag = config.auto_anti_lag;
        let mut wfp = WfpManager::new(is_elevated);
        wfp.sync_persistent_rules(&config.persistent_rules);
        let history = load_history(&data_dir);

        Arc::new(Self {
            is_elevated,
            data_dir: data_dir.clone(),
            config: RwLock::new(config),
            wfp: RwLock::new(wfp),
            anti_lag_enabled: AtomicBool::new(anti_lag),
            geoip,
            processes: RwLock::new(HashMap::new()),
            connections: RwLock::new(HashMap::new()),
            dns_cache: RwLock::new(HashMap::new()),
            sparklines: RwLock::new(HashMap::new()),
            etw_active: AtomicBool::new(false),
            etw_error: RwLock::new(None),
            etw_events: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            broadcast_tx,
            tokio_handle: RwLock::new(None),
            web_server: Arc::new(WebServerController::new()),
            auto_opt: AutoOptManager::new(),
            icons: IconCache::new(&data_dir),
            telemetry: ProcessTelemetry::new(data_dir),
            speed_history: RwLock::new(history),
            last_gpu_percent: RwLock::new(None),
            last_gpu_error: RwLock::new(None),
            cpu_prev: RwLock::new(None),
            latest_snapshot: RwLock::new(None),
        })
    }

    pub fn upsert_process(&self, pid: u32, name: String, exe_path: String) {
        self.processes.write().insert(
            pid,
            ProcessInfo {
                name,
                exe_path,
            },
        );
    }

    pub fn remove_process(&self, pid: u32) {
        self.processes.write().remove(&pid);
    }

    pub fn record_traffic(
        &self,
        pid: u32,
        remote_ip: IpAddr,
        remote_port: u16,
        protocol: Protocol,
        bytes_sent: u64,
        bytes_recv: u64,
        is_connect: bool,
        is_disconnect: bool,
    ) {
        self.etw_events.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let key = ConnKey {
            pid,
            remote_ip,
            remote_port,
            protocol,
        };
        let mut conns = self.connections.write();
        let entry = conns.entry(key).or_insert_with(|| ConnStats {
            bytes_sent_total: 0,
            bytes_recv_total: 0,
            bytes_sent_delta: 0,
            bytes_recv_delta: 0,
            down_kbps: 0.0,
            up_kbps: 0.0,
            last_seen: now,
            active: true,
        });
        entry.bytes_sent_total = entry.bytes_sent_total.saturating_add(bytes_sent);
        entry.bytes_recv_total = entry.bytes_recv_total.saturating_add(bytes_recv);
        entry.bytes_sent_delta = entry.bytes_sent_delta.saturating_add(bytes_sent);
        entry.bytes_recv_delta = entry.bytes_recv_delta.saturating_add(bytes_recv);
        entry.last_seen = now;
        if is_connect || bytes_sent > 0 || bytes_recv > 0 {
            entry.active = true;
        }
        if is_disconnect {
            entry.active = false;
        }
    }

    pub fn record_dns(&self, ip: IpAddr, domain: String) {
        if domain.is_empty() {
            return;
        }
        let mut cache = self.dns_cache.write();
        cache.insert(
            ip,
            DnsEntry {
                domain,
                expires_at: Instant::now() + DNS_TTL,
            },
        );
    }

    pub fn emit_notice(&self, level: &str, message: &str) {
        let msg = WsMessage::Notice {
            level: level.to_string(),
            message: message.to_string(),
        };
        if let Ok(json) = serde_json::to_string(&msg) {
            let _ = self.broadcast_tx.send(json);
        }
    }

    pub fn get_latest_snapshot(&self) -> NetworkSnapshot {
        if let Some(ref snap) = *self.latest_snapshot.read() {
            return snap.clone();
        }
        self.build_snapshot_only()
    }

    /// Called once per second to compute KB/s rates, prune stale connections, update sparklines,
    /// and broadcast the snapshot to connected WebSocket clients.
    pub fn tick_and_broadcast(&self) {
        let now = Instant::now();
        let mut total_down_kbps = 0.0;
        let mut total_up_kbps = 0.0;
        let mut active_connections = 0usize;

        {
            let mut conns = self.connections.write();
            conns.retain(|_, st| {
                st.active || now.duration_since(st.last_seen) < CONN_STALE_TTL
            });

            for st in conns.values_mut() {
                st.down_kbps = (st.bytes_recv_delta as f64) / 1024.0;
                st.up_kbps = (st.bytes_sent_delta as f64) / 1024.0;
                st.bytes_recv_delta = 0;
                st.bytes_sent_delta = 0;
                total_down_kbps += st.down_kbps;
                total_up_kbps += st.up_kbps;
                if st.active {
                    active_connections += 1;
                }
            }
        }

        let (gpu_pct, gpu_err) = self.telemetry.sample_gpu();
        *self.last_gpu_percent.write() = gpu_pct;
        *self.last_gpu_error.write() = gpu_err;

        let snapshot = self.assemble_snapshot(total_down_kbps, total_up_kbps, active_connections);
        let cpu_pct = snapshot.system.cpu_percent;
        let ram_pct = snapshot.system.ram_percent;
        *self.latest_snapshot.write() = Some(snapshot.clone());

        evaluate_anti_lag(self);
        self.auto_opt.tick(self, cpu_pct, ram_pct);

        if self.broadcast_tx.receiver_count() > 0 {
            let msg = WsMessage::Snapshot { data: snapshot };
            if let Ok(json) = serde_json::to_string(&msg) {
                let _ = self.broadcast_tx.send(json);
            }
        }
    }

    fn build_snapshot_only(&self) -> NetworkSnapshot {
        self.assemble_snapshot(0.0, 0.0, 0)
    }

    fn assemble_snapshot(
        &self,
        total_down_kbps: f64,
        total_up_kbps: f64,
        active_connections: usize,
    ) -> NetworkSnapshot {
        let now = Instant::now();
        let procs = self.processes.read();
        let conns = self.connections.read();
        let dns = self.dns_cache.read();

        struct AppAcc {
            name: String,
            exe_path: String,
            pids: Vec<u32>,
            down_kbps: f64,
            up_kbps: f64,
            bytes_recv_total: u64,
            bytes_sent_total: u64,
            connections: Vec<ConnectionView>,
        }

        let mut grouped: HashMap<String, AppAcc> = HashMap::new();

        for (key, st) in conns.iter() {
            let (proc_name, exe_path) = match procs.get(&key.pid) {
                Some(p) => (p.name.clone(), p.exe_path.clone()),
                None => {
                    if key.pid == 0 {
                        ("System Idle".to_string(), String::new())
                    } else if key.pid == 4 {
                        ("System (ntoskrnl)".to_string(), String::new())
                    } else {
                        (format!("PID {}", key.pid), String::new())
                    }
                }
            };

            let app_key = if !exe_path.is_empty() {
                exe_path.to_ascii_lowercase()
            } else {
                proc_name.to_ascii_lowercase()
            };

            let domain = dns
                .get(&key.remote_ip)
                .filter(|d| d.expires_at > now)
                .map(|d| d.domain.clone());

            let geo = self.geoip.lookup(key.remote_ip);
            let is_local = is_non_public_ip(key.remote_ip);

            let acc = grouped.entry(app_key).or_insert_with(|| AppAcc {
                name: proc_name,
                exe_path,
                pids: Vec::new(),
                down_kbps: 0.0,
                up_kbps: 0.0,
                bytes_recv_total: 0,
                bytes_sent_total: 0,
                connections: Vec::new(),
            });

            if !acc.pids.contains(&key.pid) {
                acc.pids.push(key.pid);
            }
            acc.down_kbps += st.down_kbps;
            acc.up_kbps += st.up_kbps;
            acc.bytes_recv_total = acc.bytes_recv_total.saturating_add(st.bytes_recv_total);
            acc.bytes_sent_total = acc.bytes_sent_total.saturating_add(st.bytes_sent_total);

            acc.connections.push(ConnectionView {
                remote_ip: key.remote_ip.to_string(),
                remote_port: key.remote_port,
                protocol: key.protocol,
                domain,
                geo,
                is_local,
                down_kbps: round2(st.down_kbps),
                up_kbps: round2(st.up_kbps),
                bytes_recv_total: st.bytes_recv_total,
                bytes_sent_total: st.bytes_sent_total,
                active: st.active,
            });
        }

        let cfg = self.config.read();
        let threshold = cfg.anti_lag_threshold_kbps;
        let protected_set: HashSet<String> = cfg
            .protected_apps
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        drop(cfg);

        let wfp = self.wfp.read();
        let wfp_ready = wfp.is_ready();
        let wfp_error = wfp.last_error.clone();

        let mut sparklines = self.sparklines.write();
        let mut apps: Vec<AppNetworkView> = grouped
            .into_iter()
            .map(|(app_key, mut acc)| {
                acc.connections.sort_by(|a, b| {
                    (b.down_kbps + b.up_kbps)
                        .partial_cmp(&(a.down_kbps + a.up_kbps))
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.bytes_recv_total.cmp(&a.bytes_recv_total))
                });

                let ring = sparklines
                    .entry(app_key.clone())
                    .or_insert_with(|| VecDeque::with_capacity(SPARKLINE_LEN));
                if ring.len() >= SPARKLINE_LEN {
                    ring.pop_front();
                }
                ring.push_back(round2(acc.down_kbps + acc.up_kbps));

                let lower_name = acc.name.to_ascii_lowercase();
                let is_protected =
                    is_protected_system_process(&lower_name) || protected_set.contains(&lower_name);
                let blocked_dynamic = wfp.dynamic_blocked_apps.contains_key(&app_key);
                let is_hog = !is_protected && (acc.down_kbps + acc.up_kbps) > threshold;

                AppNetworkView {
                    app_key,
                    name: acc.name,
                    exe_path: acc.exe_path,
                    pids: acc.pids,
                    connection_count: acc.connections.len(),
                    down_kbps: round2(acc.down_kbps),
                    up_kbps: round2(acc.up_kbps),
                    bytes_recv_total: acc.bytes_recv_total,
                    bytes_sent_total: acc.bytes_sent_total,
                    sparkline: ring.iter().copied().collect(),
                    blocked_dynamic,
                    is_hog,
                    is_protected,
                    connections: acc.connections,
                }
            })
            .collect();
        drop(wfp);

        apps.sort_by(|a, b| {
            (b.down_kbps + b.up_kbps)
                .partial_cmp(&(a.down_kbps + a.up_kbps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    (b.bytes_recv_total + b.bytes_sent_total)
                        .cmp(&(a.bytes_recv_total + a.bytes_sent_total))
                })
        });

        let (ram_percent, ram_used_gb, ram_total_gb) = sample_memory();
        let cpu_percent = self.sample_cpu();

        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        NetworkSnapshot {
            timestamp_ms,
            is_elevated: self.is_elevated,
            anti_lag_enabled: self.anti_lag_enabled.load(Ordering::Relaxed),
            wfp_ready,
            wfp_error,
            etw: EtwStatus {
                active: self.etw_active.load(Ordering::Relaxed),
                error: self.etw_error.read().clone(),
                events_received: self.etw_events.load(Ordering::Relaxed),
            },
            geoip: self.geoip.status.clone(),
            system: SystemStats {
                ram_percent,
                ram_used_gb,
                ram_total_gb,
                cpu_percent,
                gpu_percent: *self.last_gpu_percent.read(),
                gpu_error: self.last_gpu_error.read().clone(),
                down_kbps: round2(total_down_kbps),
                up_kbps: round2(total_up_kbps),
                active_connections,
            },
            apps,
        }
    }

    fn sample_cpu(&self) -> f64 {
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) };
        if ok.is_err() {
            return 0.0;
        }
        let idle_u = filetime_to_u64(idle);
        let kernel_u = filetime_to_u64(kernel);
        let user_u = filetime_to_u64(user);

        let mut prev = self.cpu_prev.write();
        let pct = if let Some((p_idle, p_kernel, p_user)) = *prev {
            let d_idle = idle_u.saturating_sub(p_idle);
            let d_kernel = kernel_u.saturating_sub(p_kernel);
            let d_user = user_u.saturating_sub(p_user);
            let total = d_kernel.saturating_add(d_user);
            if total > 0 {
                let busy = total.saturating_sub(d_idle);
                round2((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            }
        } else {
            0.0
        };
        *prev = Some((idle_u, kernel_u, user_u));
        pct
    }
}

fn sample_memory() -> (u32, f64, f64) {
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
    if ok.is_err() {
        return (0, 0.0, 0.0);
    }
    let total_gb = mem.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let avail_gb = mem.ullAvailPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_gb = (total_gb - avail_gb).max(0.0);
    (mem.dwMemoryLoad, round2(used_gb), round2(total_gb))
}

#[inline]
fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

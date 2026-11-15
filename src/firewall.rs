use crate::config::{FirewallRule, RuleAction};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::IpAddr;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPTABLE_OWNER_PID,
    MIB_TCP_STATE_DELETE_TCB, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};
use windows::Win32::Networking::WinSock::AF_INET;

const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

const ALE_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

/// Critical Windows system processes that must NEVER be killed, suspended, or blocked.
pub fn is_protected_system_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "csrss.exe"
            | "lsass.exe"
            | "wininit.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "smss.exe"
            | "services.exe"
            | "winlogon.exe"
            | "system"
            | "system idle"
            | "ntoskrnl.exe"
            | "registry"
            | "memory compression"
            | "netpulse.exe"
    )
}

pub struct WfpManager {
    persistent_engine: Option<HANDLE>,
    dynamic_engine: Option<HANDLE>,
    pub persistent_filter_ids: HashMap<String, Vec<u64>>,
    pub dynamic_blocked_apps: HashMap<String, Vec<u64>>,
    pub last_error: Option<String>,
}

// HANDLE is a raw pointer/isize wrapper; WFP engine handles are thread-safe in Windows.
unsafe impl Send for WfpManager {}
unsafe impl Sync for WfpManager {}

impl WfpManager {
    pub fn new(is_elevated: bool) -> Self {
        if !is_elevated {
            return Self {
                persistent_engine: None,
                dynamic_engine: None,
                persistent_filter_ids: HashMap::new(),
                dynamic_blocked_apps: HashMap::new(),
                last_error: Some("Administrator privileges required for WFP firewall.".to_string()),
            };
        }

        let persistent_engine = open_engine(false).ok();
        let dynamic_engine = open_engine(true).ok();
        let last_error = if persistent_engine.is_none() || dynamic_engine.is_none() {
            Some("Failed to open one or more WFP engine sessions.".to_string())
        } else {
            None
        };

        Self {
            persistent_engine,
            dynamic_engine,
            persistent_filter_ids: HashMap::new(),
            dynamic_blocked_apps: HashMap::new(),
            last_error,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.persistent_engine.is_some() && self.dynamic_engine.is_some()
    }

    pub fn sync_persistent_rules(&mut self, rules: &[FirewallRule]) {
        let Some(engine) = self.persistent_engine else {
            return;
        };
        // Remove all previously applied persistent filters and re-apply enabled ones
        for (_, ids) in self.persistent_filter_ids.drain() {
            delete_filters(engine, &ids);
        }
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if let Ok(ids) = add_rule_filters(engine, rule) {
                self.persistent_filter_ids.insert(rule.id.clone(), ids);
            }
        }
    }

    pub fn block_app_dynamic(&mut self, app_key: &str, exe_path: &str) -> Result<usize, String> {
        if exe_path.is_empty() {
            return Err("Executable path unavailable for this process.".to_string());
        }
        if self.dynamic_blocked_apps.contains_key(app_key) {
            return Ok(0);
        }
        let engine = self
            .dynamic_engine
            .ok_or_else(|| "Dynamic WFP session is not open.".to_string())?;

        let rule = FirewallRule {
            id: format!("dyn-{}", app_key),
            name: format!("NetPulse Anti-Lag Block ({})", app_key),
            action: RuleAction::Block,
            app_path: Some(exe_path.to_string()),
            remote_ip: None,
            remote_port: None,
            enabled: true,
        };
        let ids = add_rule_filters(engine, &rule)?;
        let count = ids.len();
        self.dynamic_blocked_apps.insert(app_key.to_string(), ids);
        Ok(count)
    }

    pub fn unblock_app_dynamic(&mut self, app_key: &str) {
        if let Some(ids) = self.dynamic_blocked_apps.remove(app_key) {
            if let Some(engine) = self.dynamic_engine {
                delete_filters(engine, &ids);
            }
        }
    }

    pub fn clear_all_dynamic_blocks(&mut self) {
        if let Some(engine) = self.dynamic_engine.take() {
            unsafe {
                let _ = FwpmEngineClose0(engine);
            }
        }
        self.dynamic_blocked_apps.clear();
        self.dynamic_engine = open_engine(true).ok();
    }
}

impl Drop for WfpManager {
    fn drop(&mut self) {
        unsafe {
            if let Some(engine) = self.dynamic_engine.take() {
                let _ = FwpmEngineClose0(engine);
            }
            if let Some(engine) = self.persistent_engine.take() {
                let _ = FwpmEngineClose0(engine);
            }
        }
    }
}

fn open_engine(dynamic: bool) -> Result<HANDLE, String> {
    let mut name_w = to_wide_null(if dynamic {
        "NetPulse Dynamic Anti-Lag Session"
    } else {
        "NetPulse Persistent Firewall Session"
    });
    let mut session = FWPM_SESSION0::default();
    session.displayData.name = PWSTR(name_w.as_mut_ptr());
    if dynamic {
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    }

    let mut engine = HANDLE::default();
    let status = unsafe {
        FwpmEngineOpen0(
            None,
            RPC_C_AUTHN_DEFAULT,
            None,
            Some(&session),
            &mut engine,
        )
    };
    if status == 0 {
        Ok(engine)
    } else {
        Err(format!("FwpmEngineOpen0 failed: 0x{:08X}", status))
    }
}

fn delete_filters(engine: HANDLE, ids: &[u64]) {
    unsafe {
        for &id in ids {
            let _ = FwpmFilterDeleteById0(engine, id);
        }
    }
}

fn add_rule_filters(engine: HANDLE, rule: &FirewallRule) -> Result<Vec<u64>, String> {
    let parsed_ip = match rule.remote_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(s.parse::<IpAddr>().map_err(|_| format!("Invalid IP: {}", s))?),
        None => None,
    };

    // Resolve AppId blob if app_path is specified
    let mut app_blob_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    if let Some(ref path) = rule.app_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let wide = to_wide_null(path);
        let status = unsafe { FwpmGetAppIdFromFileName0(PWSTR(wide.as_ptr() as *mut _), &mut app_blob_ptr) };
        if status != 0 || app_blob_ptr.is_null() {
            return Err(format!("FwpmGetAppIdFromFileName0 failed for '{}': 0x{:08X}", path, status));
        }
    }

    let mut filter_ids = Vec::new();
    let mut filter_name_w = to_wide_null(&rule.name);

    for &layer in &ALE_LAYERS {
        let is_v6_layer = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6
            || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;

        // If rule specifies an IP, only add to matching IPv4/IPv6 layers
        if let Some(ip) = parsed_ip {
            if ip.is_ipv4() && is_v6_layer {
                continue;
            }
            if ip.is_ipv6() && !is_v6_layer {
                continue;
            }
        }

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut v4_mask = FWP_V4_ADDR_AND_MASK::default();
        let mut v6_mask = FWP_V6_ADDR_AND_MASK::default();

        if !app_blob_ptr.is_null() {
            let mut cond = FWPM_FILTER_CONDITION0::default();
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = app_blob_ptr;
            conditions.push(cond);
        }

        if let Some(ip) = parsed_ip {
            let mut cond = FWPM_FILTER_CONDITION0::default();
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            match ip {
                IpAddr::V4(v4) => {
                    v4_mask.addr = u32::from_be_bytes(v4.octets());
                    v4_mask.mask = 0xFFFF_FFFF;
                    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = &mut v4_mask;
                }
                IpAddr::V6(v6) => {
                    v6_mask.addr = v6.octets();
                    v6_mask.prefixLength = 128;
                    cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    cond.conditionValue.Anonymous.v6AddrMask = &mut v6_mask;
                }
            }
            conditions.push(cond);
        }

        if let Some(port) = rule.remote_port {
            let mut cond = FWPM_FILTER_CONDITION0::default();
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_UINT16;
            cond.conditionValue.Anonymous.uint16 = port;
            conditions.push(cond);
        }

        if conditions.is_empty() {
            continue;
        }

        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = PWSTR(filter_name_w.as_mut_ptr());
        filter.layerKey = layer;
        filter.action.r#type = match rule.action {
            RuleAction::Allow => FWP_ACTION_PERMIT,
            RuleAction::Block => FWP_ACTION_BLOCK,
        };
        filter.weight.r#type = FWP_UINT32;
        filter.weight.Anonymous.uint32 = if rule.action == RuleAction::Allow { 100 } else { 50 };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();

        let mut id: u64 = 0;
        let status = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut id)) };
        if status == 0 {
            filter_ids.push(id);
        }
    }

    if !app_blob_ptr.is_null() {
        unsafe {
            let mut ptr = app_blob_ptr as *mut c_void;
            FwpmFreeMemory0(&mut ptr);
        }
    }

    if filter_ids.is_empty() {
        Err("No WFP filters were added (check conditions).".to_string())
    } else {
        Ok(filter_ids)
    }
}

/// Immediately terminates all active IPv4 TCP connections owned by `pid` via `SetTcpEntry`.
pub fn kill_pid_tcp_sockets(pid: u32) -> usize {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != 0 {
            return 0;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        let mut closed = 0usize;
        for row in rows {
            if row.dwOwningPid == pid {
                let del_row = MIB_TCPROW_LH {
                    Anonymous: MIB_TCPROW_LH_0 {
                        dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
                    },
                    dwLocalAddr: row.dwLocalAddr,
                    dwLocalPort: row.dwLocalPort,
                    dwRemoteAddr: row.dwRemoteAddr,
                    dwRemotePort: row.dwRemotePort,
                };
                if SetTcpEntry(&del_row) == 0 {
                    closed += 1;
                }
            }
        }
        closed
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

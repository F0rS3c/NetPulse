use crate::state::{AppState, Protocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

const SESSION_NAME: &str = "NetPulse-ETW-Session";

// Microsoft-Windows-Kernel-Network: {7DD42A49-5329-4832-8DFD-43D979153A88}
const KERNEL_NETWORK_GUID: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
// Microsoft-Windows-Kernel-Process: {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const KERNEL_PROCESS_GUID: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
// Microsoft-Windows-DNS-Client: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
const DNS_CLIENT_GUID: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

// WNODE_FLAG_TRACED_GUID
const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;

static GLOBAL_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

#[repr(C)]
struct TracePropertiesBuffer {
    props: EVENT_TRACE_PROPERTIES,
    session_name: [u16; 64],
}

pub fn seed_running_processes(state: &AppState) {
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let name = utf16_slice_to_string(&entry.szExeFile);
                let exe_path = query_process_path(pid).unwrap_or_default();
                if !name.is_empty() {
                    state.upsert_process(pid, name, exe_path);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
}

pub fn start_etw_consumer(state: Arc<AppState>) {
    let _ = GLOBAL_STATE.set(state.clone());
    seed_running_processes(&state);

    std::thread::Builder::new()
        .name("netpulse-etw".to_string())
        .spawn(move || {
            if let Err(err) = run_etw_session(&state) {
                state.etw_active.store(false, Ordering::Relaxed);
                *state.etw_error.write() = Some(err);
            }
        })
        .ok();
}

pub fn stop_etw_session() {
    let mut buf = new_trace_properties();
    let session_wide = to_wide_null(SESSION_NAME);
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_wide.as_ptr()),
            &mut buf.props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn run_etw_session(state: &AppState) -> Result<(), String> {
    if !state.is_elevated {
        return Err(
            "NetPulse is not running as Administrator. ETW kernel network tracing requires elevation."
                .to_string(),
        );
    }

    let session_wide = to_wide_null(SESSION_NAME);
    let mut buf = new_trace_properties();
    let mut trace_handle = CONTROLTRACE_HANDLE::default();

    let mut status = unsafe {
        StartTraceW(
            &mut trace_handle,
            PCWSTR(session_wide.as_ptr()),
            &mut buf.props,
        )
    };

    if status == ERROR_ALREADY_EXISTS {
        let mut stop_buf = new_trace_properties();
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(session_wide.as_ptr()),
                &mut stop_buf.props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        buf = new_trace_properties();
        status = unsafe {
            StartTraceW(
                &mut trace_handle,
                PCWSTR(session_wide.as_ptr()),
                &mut buf.props,
            )
        };
    }

    if status != ERROR_SUCCESS {
        return Err(format!("StartTraceW failed with Win32 error {}", status.0));
    }

    // Enable Microsoft-Windows-Kernel-Network
    enable_provider(trace_handle, &KERNEL_NETWORK_GUID, u64::MAX, "Kernel-Network")?;
    // Enable Microsoft-Windows-Kernel-Process (keyword 0x10 = WINEVENT_KEYWORD_PROCESS)
    enable_provider(trace_handle, &KERNEL_PROCESS_GUID, 0x10, "Kernel-Process")?;
    // Enable Microsoft-Windows-DNS-Client
    enable_provider(trace_handle, &DNS_CLIENT_GUID, u64::MAX, "DNS-Client")?;

    let mut logger_name = to_wide_null(SESSION_NAME);
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(logger_name.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);

    let consumer_handle = unsafe { OpenTraceW(&mut logfile) };
    if consumer_handle.Value == u64::MAX {
        stop_etw_session();
        return Err("OpenTraceW returned INVALID_PROCESSTRACE_HANDLE".to_string());
    }

    state.etw_active.store(true, Ordering::Relaxed);
    *state.etw_error.write() = None;

    let handles = [consumer_handle];
    let proc_status = unsafe { ProcessTrace(&handles, None, None) };
    state.etw_active.store(false, Ordering::Relaxed);

    if proc_status != ERROR_SUCCESS && !state.shutdown.load(Ordering::Relaxed) {
        return Err(format!(
            "ProcessTrace exited with Win32 error {}",
            proc_status.0
        ));
    }
    Ok(())
}

fn enable_provider(
    trace_handle: CONTROLTRACE_HANDLE,
    guid: &GUID,
    keywords: u64,
    label: &str,
) -> Result<(), String> {
    let status: WIN32_ERROR = unsafe {
        EnableTraceEx2(
            trace_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "EnableTraceEx2({}) failed with Win32 error {}",
            label, status.0
        ));
    }
    Ok(())
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let Some(state) = GLOBAL_STATE.get() else {
        return;
    };
    if state.shutdown.load(Ordering::Relaxed) {
        return;
    }

    let rec = &*record;
    let provider = rec.EventHeader.ProviderId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let header_pid = rec.EventHeader.ProcessId;
    let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
    };

    if provider == KERNEL_NETWORK_GUID {
        handle_kernel_network(state, event_id, header_pid, data);
    } else if provider == KERNEL_PROCESS_GUID {
        handle_kernel_process(state, event_id, data);
    } else if provider == DNS_CLIENT_GUID {
        handle_dns_client(state, event_id, data);
    }
}

fn handle_kernel_network(state: &AppState, event_id: u16, header_pid: u32, data: &[u8]) {
    // Event IDs in Microsoft-Windows-Kernel-Network:
    // 10-18: TCPv4 (10=Send, 11=Recv, 12=Connect, 13=Disconnect, 15=Accept)
    // 26-34: TCPv6 (26=Send, 27=Recv, 28=Connect, 29=Disconnect, 31=Accept)
    // 42-43: UDPv4 (42=Send, 43=Recv)
    // 58-59: UDPv6 (58=Send, 59=Recv)
    let is_v4_tcp = matches!(event_id, 10 | 11 | 12 | 13 | 15);
    let is_v6_tcp = matches!(event_id, 26 | 27 | 28 | 29 | 31);
    let is_v4_udp = matches!(event_id, 42 | 43);
    let is_v6_udp = matches!(event_id, 58 | 59);

    if !(is_v4_tcp || is_v6_tcp || is_v4_udp || is_v6_udp) {
        return;
    }

    let is_v6 = is_v6_tcp || is_v6_udp;
    let min_len = if is_v6 { 44 } else { 20 };
    if data.len() < min_len {
        return;
    }

    let mut pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if pid == 0 || pid == u32::MAX {
        pid = header_pid;
    }
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;

    let (remote_ip, remote_port) = if is_v6 {
        let mut ip_bytes = [0u8; 16];
        ip_bytes.copy_from_slice(&data[8..24]);
        let port = u16::from_be_bytes([data[40], data[41]]);
        (IpAddr::V6(Ipv6Addr::from(ip_bytes)), port)
    } else {
        let ip = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
        let port = u16::from_be_bytes([data[16], data[17]]);
        (IpAddr::V4(ip), port)
    };

    let protocol = if is_v4_tcp || is_v6_tcp {
        Protocol::TCP
    } else {
        Protocol::UDP
    };

    let is_send = matches!(event_id, 10 | 26 | 42 | 58);
    let is_recv = matches!(event_id, 11 | 27 | 43 | 59);
    let is_connect = matches!(event_id, 12 | 15 | 28 | 31);
    let is_disconnect = matches!(event_id, 13 | 29);

    let bytes_sent = if is_send { size } else { 0 };
    let bytes_recv = if is_recv { size } else { 0 };

    // Ensure unknown PIDs created mid-run get resolved if Kernel-Process missed them
    if pid > 4 && !state.processes.read().contains_key(&pid) {
        if let Some(path) = query_process_path(pid) {
            let name = path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&path)
                .to_string();
            state.upsert_process(pid, name, path);
        }
    }

    state.record_traffic(
        pid,
        remote_ip,
        remote_port,
        protocol,
        bytes_sent,
        bytes_recv,
        is_connect,
        is_disconnect,
    );
}

fn handle_kernel_process(state: &AppState, event_id: u16, data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if event_id == 1 {
        // ProcessStart
        if let Some(path) = query_process_path(pid) {
            let name = path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&path)
                .to_string();
            state.upsert_process(pid, name, path);
        }
    } else if event_id == 2 {
        // ProcessStop
        state.remove_process(pid);
    }
}

fn handle_dns_client(state: &AppState, event_id: u16, data: &[u8]) {
    // Event 3008: QueryCompleted, Event 3020: QueryResponse
    if event_id != 3008 && event_id != 3020 {
        return;
    }
    let Some((domain, next_offset)) = read_utf16z(data, 0) else {
        return;
    };
    let domain = domain.trim().trim_end_matches('.').to_string();
    if domain.is_empty() {
        return;
    }

    // Event 3008: QueryName (utf16z), QueryType (4), QueryOptions (8), QueryStatus (4), QueryResults (utf16z)
    // Event 3020: QueryName (utf16z), QueryType (4), QueryStatus (4), QueryResults (utf16z)
    let results_offset = if event_id == 3008 {
        next_offset + 16
    } else {
        next_offset + 8
    };
    if results_offset >= data.len() {
        return;
    }
    let Some((results, _)) = read_utf16z(data, results_offset) else {
        return;
    };

    for token in results.split([';', ' ', ',', '\r', '\n']) {
        let cleaned = token.trim();
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            state.record_dns(ip, domain.clone());
        }
    }
}

fn query_process_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return None;
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        if ok.is_ok() && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn read_utf16z(data: &[u8], offset: usize) -> Option<(String, usize)> {
    if offset >= data.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut idx = offset;
    while idx + 1 < data.len() {
        let u = u16::from_le_bytes([data[idx], data[idx + 1]]);
        idx += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), idx));
        }
        units.push(u);
    }
    None
}

fn utf16_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn new_trace_properties() -> TracePropertiesBuffer {
    let mut buf = TracePropertiesBuffer {
        props: EVENT_TRACE_PROPERTIES::default(),
        session_name: [0u16; 64],
    };
    buf.props.Wnode.BufferSize = std::mem::size_of::<TracePropertiesBuffer>() as u32;
    buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buf.props.Wnode.ClientContext = 1; // QPC
    buf.props.BufferSize = 64; // 64 KB buffers
    buf.props.MinimumBuffers = 4;
    buf.props.MaximumBuffers = 32;
    buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    buf.props.FlushTimer = 1;
    buf.props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    buf
}

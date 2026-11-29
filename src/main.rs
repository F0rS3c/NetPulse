#![windows_subsystem = "windows"]

mod auto_opt;
mod config;
mod etw;
mod firewall;
mod geoip;
mod icons;
mod memory;
mod optimizer;
mod process_mgr;
mod server;
mod speedtest;
mod state;
mod tray;
mod ui_native;

use config::NetPulseConfig;
use geoip::GeoIpService;
use state::AppState;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn log_line(data_dir: &std::path::Path, msg: &str) {
    let path = data_dir.join("netpulse.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let enable_web = args.iter().any(|a| a == "--web");
    let start_hidden = args.iter().any(|a| a == "--tray" || a == "--minimized");

    let data_dir = ensure_data_dir();
    let log_dir = data_dir.clone();
    std::panic::set_hook(Box::new(move |info| {
        log_line(&log_dir, &format!("PANIC: {}", info));
    }));

    log_line(&data_dir, "--- NetPulse starting (Phase 4 Native) ---");
    let config = NetPulseConfig::load(&data_dir);
    let geoip = GeoIpService::load_from_dir(&data_dir);
    let is_elevated = check_is_elevated();
    log_line(&data_dir, &format!("is_elevated={}, web_opt_in={}", is_elevated, enable_web));

    let state = AppState::new(is_elevated, data_dir, config, geoip);

    // Start ETW real-time network, process & DNS consumer
    etw::start_etw_consumer(state.clone());

    // Spawn lightweight Tokio runtime for 1s metrics tick, speed test, and opt-in web dashboard
    let rt_state = state.clone();
    std::thread::Builder::new()
        .name("netpulse-tokio".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("Failed to build Tokio runtime");

            *rt_state.tokio_handle.write() = Some(rt.handle().clone());

            if enable_web {
                rt_state.web_server.start(rt_state.clone());
            }

            rt.block_on(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    if rt_state.shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    rt_state.tick_and_broadcast();
                }
            });
        })
        .expect("Failed to spawn Tokio thread");

    // Spawn Win32 tray icon + global hotkey (Ctrl+Shift+B) on background thread
    tray::spawn_tray_thread(state.clone());

    // Run 100% native egui window on main thread
    ui_native::run_native_ui(state.clone(), start_hidden);

    state.shutdown.store(true, Ordering::Relaxed);
    state.auto_opt.restore_all();
    state.web_server.stop();
    etw::stop_etw_session();
}

fn ensure_data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("NetPulse");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn check_is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

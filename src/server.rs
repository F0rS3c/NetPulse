use crate::config::NetPulseConfig;
use crate::firewall::kill_pid_tcp_sockets;
use crate::memory::{get_ram_breakdown, purge_ram};
use crate::optimizer::run_boost_pipeline;
use crate::speedtest::{quick_ping_ms, run_cloudflare_speedtest, save_history};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use parking_lot::Mutex;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct UiAssets;

#[derive(Deserialize)]
struct CutAppReq {
    app_key: String,
    exe_path: String,
    pids: Vec<u32>,
}

#[derive(Deserialize)]
struct UnblockAppReq {
    app_key: String,
}

#[derive(Deserialize)]
struct AntiLagReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct ProcessActionReq {
    pid: u32,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize, Default)]
struct BoostReq {
    #[serde(default)]
    with_ping_check: bool,
}

#[derive(Deserialize)]
struct IconQuery {
    path: String,
}

pub struct WebServerController {
    running: AtomicBool,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl WebServerController {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            shutdown_tx: Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn start(&self, state: Arc<AppState>) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(handle) = state.tokio_handle.read().clone() else {
            self.running.store(false, Ordering::SeqCst);
            return;
        };
        let (tx, rx) = oneshot::channel();
        *self.shutdown_tx.lock() = Some(tx);
        handle.spawn(async move {
            run_server(state.clone(), rx).await;
            state.web_server.running.store(false, Ordering::SeqCst);
        });
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        self.running.store(false, Ordering::SeqCst);
    }
}

pub async fn run_server(state: Arc<AppState>, shutdown_rx: oneshot::Receiver<()>) {
    let app = Router::new()
        .route("/api/status", get(api_status))
        .route("/api/network", get(api_network))
        .route("/api/icon", get(api_icon))
        .route("/api/boost", post(api_boost))
        .route("/api/firewall/cut", post(api_firewall_cut))
        .route("/api/firewall/unblock", post(api_firewall_unblock))
        .route("/api/antilag", post(api_antilag))
        .route("/api/rules", get(api_get_rules).post(api_save_rules))
        .route("/api/processes", get(api_processes))
        .route("/api/processes/kill", post(api_process_kill))
        .route("/api/processes/freeze", post(api_process_freeze))
        .route("/api/processes/resume", post(api_process_resume))
        .route("/api/ram/purge", post(api_ram_purge))
        .route("/api/speedtest/history", get(api_speedtest_history))
        .route("/api/speedtest/run", post(api_speedtest_run))
        .route("/favicon.png", get(api_favicon))
        .route("/ws", get(ws_handler))
        .fallback(static_handler)
        .with_state(state.clone());

    let addr = SocketAddr::from(([127, 0, 0, 1], 3009));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => {
            crate::log_line(&state.data_dir, "Opt-in Web Dashboard bound to http://127.0.0.1:3009");
            l
        }
        Err(e) => {
            crate::log_line(&state.data_dir, &format!("Failed to bind http://{}: {}", addr, e));
            return;
        }
    };

    let graceful = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = shutdown_rx.await;
    });
    if let Err(e) = graceful.await {
        crate::log_line(&state.data_dir, &format!("HTTP server error: {}", e));
    }
    crate::log_line(&state.data_dir, "Opt-in Web Dashboard stopped (port 3009 freed)");
}

async fn api_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let snap = state.get_latest_snapshot();
    Json(serde_json::json!({
        "is_elevated": snap.is_elevated,
        "anti_lag_enabled": snap.anti_lag_enabled,
        "wfp_ready": snap.wfp_ready,
        "wfp_error": snap.wfp_error,
        "etw": snap.etw,
        "geoip": snap.geoip,
        "system": snap.system,
        "phase": 3,
    }))
}

async fn api_favicon() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/png")],
        include_bytes!("../assets/icon.png").as_slice(),
    )
        .into_response()
}

async fn api_network(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.get_latest_snapshot())
}

async fn api_icon(
    State(state): State<Arc<AppState>>,
    Query(query): Query<IconQuery>,
) -> Response {
    match state.icons.get_icon_png(&query.path) {
        Some(png) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "image/png"),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            png,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "No icon").into_response(),
    }
}

async fn api_boost(
    State(state): State<Arc<AppState>>,
    body: Option<Json<BoostReq>>,
) -> impl IntoResponse {
    let with_ping = body.map(|b| b.with_ping_check).unwrap_or(false);
    let ping_before = if with_ping { quick_ping_ms().await } else { None };
    let mut summary = run_boost_pipeline(&state);
    let ping_after = if with_ping { quick_ping_ms().await } else { None };
    summary.ping_before_ms = ping_before;
    summary.ping_after_ms = ping_after;
    if let (Some(b), Some(a)) = (ping_before, ping_after) {
        summary.message = format!("{} · Ping {:.1}ms → {:.1}ms", summary.message, b, a);
        state.emit_notice("info", &summary.message);
    }
    Json(summary)
}

async fn api_firewall_cut(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CutAppReq>,
) -> impl IntoResponse {
    let mut sockets_closed = 0usize;
    for pid in req.pids {
        sockets_closed += kill_pid_tcp_sockets(pid);
    }
    let res = state
        .wfp
        .write()
        .block_app_dynamic(&req.app_key, &req.exe_path);

    match res {
        Ok(_) => {
            let msg = format!(
                "Cut & blocked {} ({} TCP sockets closed)",
                req.app_key, sockets_closed
            );
            state.emit_notice("info", &msg);
            Json(serde_json::json!({ "ok": true, "sockets_closed": sockets_closed, "message": msg }))
        }
        Err(e) => {
            state.emit_notice("warn", &e);
            Json(serde_json::json!({ "ok": false, "sockets_closed": sockets_closed, "message": e }))
        }
    }
}

async fn api_firewall_unblock(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UnblockAppReq>,
) -> impl IntoResponse {
    state.wfp.write().unblock_app_dynamic(&req.app_key);
    let msg = format!("Unblocked {}", req.app_key);
    state.emit_notice("info", &msg);
    Json(serde_json::json!({ "ok": true, "message": msg }))
}

async fn api_antilag(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AntiLagReq>,
) -> impl IntoResponse {
    state.anti_lag_enabled.store(req.enabled, Ordering::Relaxed);
    {
        let mut cfg = state.config.write();
        cfg.auto_anti_lag = req.enabled;
        let _ = cfg.save(&state.data_dir);
    }
    if !req.enabled {
        state.wfp.write().clear_all_dynamic_blocks();
    }
    let msg = if req.enabled {
        "Anti-Lag Mode enabled: background bandwidth hogs will be cut & blocked automatically."
    } else {
        "Anti-Lag Mode disabled: dynamic WFP blocks cleared and normal connectivity restored."
    };
    state.emit_notice("info", msg);
    Json(serde_json::json!({ "ok": true, "enabled": req.enabled, "message": msg }))
}

async fn api_get_rules(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = state.config.read().clone();
    let wfp = state.wfp.read();
    Json(serde_json::json!({
        "config": cfg,
        "wfp_ready": wfp.is_ready(),
        "wfp_error": wfp.last_error,
    }))
}

async fn api_save_rules(
    State(state): State<Arc<AppState>>,
    Json(new_cfg): Json<NetPulseConfig>,
) -> impl IntoResponse {
    if let Err(e) = new_cfg.save(&state.data_dir) {
        return Json(serde_json::json!({ "ok": false, "message": e }));
    }
    state
        .anti_lag_enabled
        .store(new_cfg.auto_anti_lag, Ordering::Relaxed);
    state
        .wfp
        .write()
        .sync_persistent_rules(&new_cfg.persistent_rules);
    *state.config.write() = new_cfg;
    state.emit_notice("info", "Rules & Profiles saved and applied to WFP.");
    Json(serde_json::json!({ "ok": true, "message": "Rules saved & synced to WFP." }))
}

async fn api_processes(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let bloat_set: HashSet<String> = state
        .config
        .read()
        .bloat_list
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let (processes, total_gpu) = state.telemetry.sample_processes(&bloat_set);
    *state.last_gpu_percent.write() = total_gpu;
    let ram = get_ram_breakdown();
    Json(serde_json::json!({
        "processes": processes,
        "ram": ram,
        "gpu_percent": total_gpu,
    }))
}

async fn api_process_kill(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProcessActionReq>,
) -> impl IntoResponse {
    match state.telemetry.kill_process(req.pid, &req.name) {
        Ok(()) => {
            let msg = format!("Terminated {} (PID {})", req.name, req.pid);
            state.emit_notice("info", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "message": e })),
    }
}

async fn api_process_freeze(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProcessActionReq>,
) -> impl IntoResponse {
    match state.telemetry.freeze_process(req.pid, &req.name) {
        Ok(()) => {
            let msg = format!("Frozen {} (PID {})", req.name, req.pid);
            state.emit_notice("info", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "message": e })),
    }
}

async fn api_process_resume(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProcessActionReq>,
) -> impl IntoResponse {
    match state.telemetry.resume_process(req.pid) {
        Ok(()) => {
            let msg = format!("Resumed PID {}", req.pid);
            state.emit_notice("info", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "message": e })),
    }
}

async fn api_ram_purge(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(purge_ram(&state))
}

async fn api_speedtest_history(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let history = state.speed_history.read().clone();
    Json(serde_json::json!({ "history": history }))
}

async fn api_speedtest_run(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match run_cloudflare_speedtest().await {
        Ok(res) => {
            let mut hist = state.speed_history.write();
            hist.insert(0, res.clone());
            hist.truncate(20);
            save_history(&state.data_dir, &hist);
            state.emit_notice(
                "info",
                &format!(
                    "Speed Test: {:.1} Mbps Down · {:.1} Mbps Up · Idle {:.1}ms / Loaded {:.1}ms",
                    res.download_mbps, res.upload_mbps, res.idle_ping_ms, res.loaded_down_ping_ms
                ),
            );
            Json(serde_json::json!({ "ok": true, "result": res, "history": *hist }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "message": e })),
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let initial = crate::state::WsMessage::Snapshot {
        data: state.get_latest_snapshot(),
    };
    if let Ok(json) = serde_json::to_string(&initial) {
        if socket.send(Message::Text(json)).await.is_err() {
            return;
        }
    }

    let mut rx = state.broadcast_tx.subscribe();
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(text) => {
                        if socket.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let asset_path = if path.is_empty() { "index.html" } else { path };

    match UiAssets::get(asset_path) {
        Some(content) => {
            let mime = mime_for_path(asset_path);
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime)],
                content.data.into_owned(),
            )
                .into_response()
        }
        None => {
            if asset_path.starts_with("flags/") {
                return (StatusCode::NOT_FOUND, "Not Found").into_response();
            }
            // SPA fallback to index.html for unknown non-api paths
            match UiAssets::get("index.html") {
                Some(content) => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    content.data.into_owned(),
                )
                    .into_response(),
                None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
            }
        }
    }
}

fn mime_for_path(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else {
        "application/octet-stream"
    }
}

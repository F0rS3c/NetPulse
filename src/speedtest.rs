use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestResult {
    pub timestamp_ms: u64,
    pub idle_ping_ms: f64,
    pub jitter_ms: f64,
    pub loaded_down_ping_ms: f64,
    pub loaded_up_ping_ms: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
}

pub fn load_history(data_dir: &Path) -> Vec<SpeedTestResult> {
    let path = history_path(data_dir);
    if let Ok(bytes) = std::fs::read(path) {
        if let Ok(list) = serde_json::from_slice::<Vec<SpeedTestResult>>(&bytes) {
            return list;
        }
    }
    Vec::new()
}

pub fn save_history(data_dir: &Path, list: &[SpeedTestResult]) {
    let path = history_path(data_dir);
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = std::fs::write(path, json);
    }
}

fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("speed_history.json")
}

/// Quick 3-probe idle ping check used by Boost PC to measure latency before/after.
pub async fn quick_ping_ms() -> Option<f64> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let mut samples = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        if client
            .get("https://speed.cloudflare.com/__down?bytes=0")
            .send()
            .await
            .is_ok()
        {
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    if samples.is_empty() {
        None
    } else {
        Some(round2(samples.iter().sum::<f64>() / samples.len() as f64))
    }
}

/// Full Cloudflare edge speed test:
/// 1. 10x sequential zero-byte idle ping + jitter
/// 2. Progressive download (1MB -> 10MB -> 25MB) with concurrent loaded ping probes
/// 3. Progressive upload (1MB -> 5MB -> 10MB) with concurrent loaded ping probes
pub async fn run_cloudflare_speedtest() -> Result<SpeedTestResult, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    // 1. Idle ping & jitter (10 sequential probes)
    let mut idle_pings = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let resp = client
            .get("https://speed.cloudflare.com/__down?bytes=0")
            .send()
            .await
            .map_err(|e| format!("Ping probe failed: {}", e))?;
        let _ = resp.bytes().await;
        idle_pings.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let idle_ping_ms = idle_pings.iter().sum::<f64>() / idle_pings.len() as f64;
    let jitter_ms = if idle_pings.len() > 1 {
        let diffs: f64 = idle_pings
            .windows(2)
            .map(|w| (w[1] - w[0]).abs())
            .sum();
        diffs / (idle_pings.len() - 1) as f64
    } else {
        0.0
    };

    // 2. Download throughput + concurrent loaded latency
    let dl_stop = Arc::new(AtomicBool::new(false));
    let dl_probe_task = spawn_loaded_ping_probe(client.clone(), dl_stop.clone());

    let mut dl_total_bytes = 0usize;
    let mut dl_total_secs = 0.0f64;
    for chunk_size in [1_000_000usize, 10_000_000, 25_000_000] {
        let url = format!("https://speed.cloudflare.com/__down?bytes={}", chunk_size);
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("Download failed: {}", e))?;
        let t_first = Instant::now();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Download read failed: {}", e))?;
        let elapsed = t_first.elapsed().as_secs_f64().max(0.001);
        dl_total_bytes += bytes.len();
        dl_total_secs += elapsed;
    }
    dl_stop.store(true, Ordering::Relaxed);
    let dl_loaded_pings = dl_probe_task.await.unwrap_or_default();
    let loaded_down_ping_ms = avg_or(&dl_loaded_pings, idle_ping_ms);
    let download_mbps = (dl_total_bytes as f64 * 8.0) / (dl_total_secs * 1_000_000.0);

    // 3. Upload throughput + concurrent loaded latency
    let ul_stop = Arc::new(AtomicBool::new(false));
    let ul_probe_task = spawn_loaded_ping_probe(client.clone(), ul_stop.clone());

    let mut ul_total_bytes = 0usize;
    let mut ul_total_secs = 0.0f64;
    for chunk_size in [1_000_000usize, 5_000_000, 10_000_000] {
        let payload = vec![0x5Au8; chunk_size];
        let t0 = Instant::now();
        let resp = client
            .post("https://speed.cloudflare.com/__up")
            .body(payload)
            .send()
            .await
            .map_err(|e| format!("Upload failed: {}", e))?;
        let _ = resp.bytes().await;
        let elapsed = t0.elapsed().as_secs_f64().max(0.001);
        ul_total_bytes += chunk_size;
        ul_total_secs += elapsed;
    }
    ul_stop.store(true, Ordering::Relaxed);
    let ul_loaded_pings = ul_probe_task.await.unwrap_or_default();
    let loaded_up_ping_ms = avg_or(&ul_loaded_pings, idle_ping_ms);
    let upload_mbps = (ul_total_bytes as f64 * 8.0) / (ul_total_secs * 1_000_000.0);

    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    Ok(SpeedTestResult {
        timestamp_ms,
        idle_ping_ms: round2(idle_ping_ms),
        jitter_ms: round2(jitter_ms),
        loaded_down_ping_ms: round2(loaded_down_ping_ms),
        loaded_up_ping_ms: round2(loaded_up_ping_ms),
        download_mbps: round2(download_mbps),
        upload_mbps: round2(upload_mbps),
    })
}

fn spawn_loaded_ping_probe(
    client: reqwest::Client,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<Vec<f64>> {
    tokio::spawn(async move {
        let mut samples = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            if let Ok(resp) = client
                .get("https://speed.cloudflare.com/__down?bytes=0")
                .send()
                .await
            {
                let _ = resp.bytes().await;
                samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        samples
    })
}

fn avg_or(samples: &[f64], fallback: f64) -> f64 {
    if samples.is_empty() {
        fallback
    } else {
        samples.iter().sum::<f64>() / samples.len() as f64
    }
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

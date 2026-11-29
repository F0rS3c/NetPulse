# NetPulse

Lightweight Windows network watcher, per-app firewall & PC optimizer built in **Rust**.

- **Zero external binaries:** All features use native Windows APIs (`ETW`, `WFP`, `iphlpapi`, `ntdll`, `psapi`, `pdh`) via the `windows` crate.
- **Native Desktop UI (`egui` / `eframe`):** Single binary (`netpulse.exe`) with system tray icon, global hotkey (`Ctrl+Shift+B`), and an opt-in localhost web dashboard (`127.0.0.1:3009`, off by default).
- **Local-only & private:** No cloud accounts, no telemetry. Config and rules stay in `%APPDATA%\NetPulse\`.

## Features

- **Real-Time Network Watcher (ETW):** Per-app traffic attribution (`Microsoft-Windows-Kernel-Network` + `Kernel-Process`), live DNS `IP -> Domain` resolution (`Microsoft-Windows-DNS-Client`), 271 bundled country flags, and offline GeoIP + country-centroid World Map.
- **Per-App Firewall & Socket Killer (WFP + `SetTcpEntry`):** Persistent and dynamic WFP rules across all 4 ALE layers plus instant active TCP socket termination (`Cut & Block`).
- **Anti-Lag Mode & Boost PC (`Ctrl+Shift+B`):** Detects background bandwidth hogs, terminates bloat-list apps, cuts hog sockets, and reclaims RAM (`EmptyWorkingSet` + `NtSetSystemInformation` standby purge).
- **CPU / GPU / RAM Process Manager & Auto Optimization:** Native `NtQuerySystemInformation` + PDH GPU Engine telemetry, 3-tier safety guard (`SYSTEM` locked), Freeze/Resume/Kill, and optional idle-aware RAM & CPU auto-optimization.
- **Pure-Rust Speed Test:** Cloudflare edge download/upload, idle ping/jitter, and loaded bufferbloat latency.

## Build & Run

```bat
cargo build --release
```

Run `target\release\netpulse.exe` (prompts for Administrator via embedded UAC manifest).
Pass `--web` to also start the opt-in localhost web dashboard on `http://127.0.0.1:3009`.

---
NetPulse © 2026 F0rS3c · Your network data never leaves this PC.

use crate::config::{FirewallRule, NetPulseConfig, RuleAction};
use crate::firewall::kill_pid_tcp_sockets;
use crate::memory::{get_ram_breakdown, purge_ram, RamBreakdown};
use crate::optimizer::run_boost_pipeline;
use crate::process_mgr::{ProcessEntryView, SafetyTier};
use crate::speedtest::{run_cloudflare_speedtest, save_history, SpeedTestResult};
use crate::state::{AppNetworkView, AppState, NetworkSnapshot, Protocol};
use crate::tray::register_egui_ctx;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/flags_embedded.rs"));

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Network,
    Processes,
    Speed,
    Rules,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtoFilter {
    All,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NetSortKey {
    Name,
    Down,
    Up,
    Conns,
    Total,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcSortKey {
    Name,
    Pid,
    Cpu,
    Gpu,
    Ram,
    Safety,
}

pub fn run_native_ui(state: Arc<AppState>, start_hidden: bool) {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([720.0, 520.0])
        .with_visible(!start_hidden)
        .with_title("NetPulse — Network Watcher & PC Optimizer");

    if let Ok(img) = image::load_from_memory(include_bytes!("../assets/icon.png")) {
        let resized = img
            .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba: resized.into_raw(),
            width: 64,
            height: 64,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let _ = eframe::run_native(
        "NetPulse",
        options,
        Box::new(move |cc| {
            apply_dark_theme(&cc.egui_ctx);
            register_egui_ctx(cc.egui_ctx.clone());
            Ok(Box::new(NetPulseApp::new(state)))
        }),
    );
}

struct NetPulseApp {
    state: Arc<AppState>,
    tab: NavTab,
    search_net: String,
    proto_filter: ProtoFilter,
    show_map: bool,
    expanded_apps: HashSet<String>,
    net_sort_key: NetSortKey,
    net_paused: bool,
    frozen_net_snap: Option<NetworkSnapshot>,
    net_order: Vec<String>,
    last_net_sort: Instant,
    hovered_app_key: Option<String>,
    force_net_resort: bool,

    // Textures
    flag_textures: HashMap<String, Option<egui::TextureHandle>>,
    app_textures: HashMap<String, Option<egui::TextureHandle>>,

    // Processes & RAM
    proc_list: Vec<ProcessEntryView>,
    ram_info: RamBreakdown,
    last_proc_poll: Instant,
    proc_search: String,
    proc_sort_key: ProcSortKey,
    proc_sort_asc: bool,
    proc_paused: bool,
    proc_order: Vec<u32>,
    last_proc_sort: Instant,
    hovered_proc_pid: Option<u32>,
    force_proc_resort: bool,
    confirm_proc: Option<(u32, String, &'static str)>,

    // Speed Test
    speed_running: bool,
    speed_rx: Option<mpsc::Receiver<Result<SpeedTestResult, String>>>,

    // Rules draft
    rules_cfg: NetPulseConfig,
    new_rule_name: String,
    new_rule_action: RuleAction,
    new_rule_app: String,
    new_rule_ip: String,
    new_rule_port: String,
    new_protected: String,
    new_bloat: String,
    threshold_str: String,

    // Toast
    toast: Option<(String, Instant)>,
}

impl NetPulseApp {
    fn new(state: Arc<AppState>) -> Self {
        let rules_cfg = state.config.read().clone();
        let threshold_str = format!("{}", rules_cfg.anti_lag_threshold_kbps);
        Self {
            state,
            tab: NavTab::Network,
            search_net: String::new(),
            proto_filter: ProtoFilter::All,
            show_map: false,
            expanded_apps: HashSet::new(),
            net_sort_key: NetSortKey::Name,
            net_paused: false,
            frozen_net_snap: None,
            net_order: Vec::new(),
            last_net_sort: Instant::now() - Duration::from_secs(15),
            hovered_app_key: None,
            force_net_resort: true,
            flag_textures: HashMap::new(),
            app_textures: HashMap::new(),
            proc_list: Vec::new(),
            ram_info: get_ram_breakdown(),
            last_proc_poll: Instant::now() - Duration::from_secs(5),
            proc_search: String::new(),
            proc_sort_key: ProcSortKey::Name,
            proc_sort_asc: true,
            proc_paused: false,
            proc_order: Vec::new(),
            last_proc_sort: Instant::now() - Duration::from_secs(15),
            hovered_proc_pid: None,
            force_proc_resort: true,
            confirm_proc: None,
            speed_running: false,
            speed_rx: None,
            rules_cfg,
            new_rule_name: String::new(),
            new_rule_action: RuleAction::Block,
            new_rule_app: String::new(),
            new_rule_ip: String::new(),
            new_rule_port: String::new(),
            new_protected: String::new(),
            new_bloat: String::new(),
            threshold_str,
            toast: None,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn get_flag_tex(&mut self, ctx: &egui::Context, code: &str) -> Option<egui::TextureId> {
        let lower = code.to_ascii_lowercase();
        if let Some(entry) = self.flag_textures.get(&lower) {
            return entry.as_ref().map(|t| t.id());
        }
        let tex = get_flag_png(&lower).and_then(|png| load_png_texture(ctx, &format!("flag_{}", lower), png));
        let id = tex.as_ref().map(|t| t.id());
        self.flag_textures.insert(lower, tex);
        id
    }

    fn get_app_tex(&mut self, ctx: &egui::Context, exe_path: &str) -> Option<egui::TextureId> {
        if exe_path.is_empty() {
            return None;
        }
        let key = exe_path.to_ascii_lowercase();
        if let Some(entry) = self.app_textures.get(&key) {
            return entry.as_ref().map(|t| t.id());
        }
        let tex = self
            .state
            .icons
            .get_icon_png(exe_path)
            .and_then(|png| load_png_texture(ctx, &format!("app_{}", key), &png));
        let id = tex.as_ref().map(|t| t.id());
        self.app_textures.insert(key, tex);
        id
    }

    fn poll_processes(&mut self) {
        let bloat_set: HashSet<String> = self
            .state
            .config
            .read()
            .bloat_list
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let (list, total_gpu) = self.state.telemetry.sample_processes(&bloat_set);
        *self.state.last_gpu_percent.write() = total_gpu;
        self.proc_list = list;
        self.ram_info = get_ram_breakdown();
        self.last_proc_poll = Instant::now();
    }
}

impl eframe::App for NetPulseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Hide to tray instead of exiting when user clicks X
        if ctx.input(|i| i.viewport().close_requested()) && !self.state.shutdown.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            return;
        }

        // Check async speed test completion
        if let Some(ref rx) = self.speed_rx {
            if let Ok(res) = rx.try_recv() {
                self.speed_running = false;
                self.speed_rx = None;
                match res {
                    Ok(st) => {
                        {
                            let mut hist = self.state.speed_history.write();
                            hist.insert(0, st.clone());
                            hist.truncate(20);
                            save_history(&self.state.data_dir, &hist);
                        }
                        self.set_toast(format!(
                            "Speed Test: {:.1} Mbps Down · {:.1} Mbps Up · Idle {:.1}ms",
                            st.download_mbps, st.upload_mbps, st.idle_ping_ms
                        ));
                    }
                    Err(e) => self.set_toast(format!("Speed Test failed: {}", e)),
                }
            }
        }

        if self.tab == NavTab::Processes && !self.proc_paused && self.last_proc_poll.elapsed() >= Duration::from_secs(2) {
            self.poll_processes();
        }

        ctx.request_repaint_after(Duration::from_secs(1));
        let snap = self.state.get_latest_snapshot();

        // Left Sidebar Navigation
        egui::SidePanel::left("nav_sidebar")
            .exact_width(210.0)
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(13, 19, 32)).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(34, 211, 238), "⚡");
                    ui.heading(egui::RichText::new("NetPulse").strong().color(egui::Color32::from_rgb(241, 245, 249)));
                });
                ui.label(egui::RichText::new("by F0rS3c").size(11.0).color(egui::Color32::from_rgb(100, 116, 139)));
                ui.add_space(16.0);

                for (tab, label) in [
                    (NavTab::Network, "Network Watcher"),
                    (NavTab::Processes, "Processes & RAM"),
                    (NavTab::Speed, "Speed Test"),
                    (NavTab::Rules, "Rules & Profiles"),
                ] {
                    let selected = self.tab == tab;
                    let btn = egui::Button::new(
                        egui::RichText::new(label).color(if selected {
                            egui::Color32::from_rgb(34, 211, 238)
                        } else {
                            egui::Color32::from_rgb(148, 163, 184)
                        }),
                    )
                    .fill(if selected {
                        egui::Color32::from_rgba_unmultiplied(34, 211, 238, 28)
                    } else {
                        egui::Color32::TRANSPARENT
                    })
                    .min_size(egui::vec2(182.0, 34.0));
                    if ui.add(btn).clicked() {
                        self.tab = tab;
                        if tab == NavTab::Processes {
                            self.poll_processes();
                        }
                    }
                    ui.add_space(4.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let web_on = self.state.web_server.is_running();
                    ui.label(
                        egui::RichText::new(if web_on { "Web UI: ON (:3009)" } else { "Web UI: OFF" })
                            .size(11.0)
                            .color(if web_on {
                                egui::Color32::from_rgb(52, 211, 153)
                            } else {
                                egui::Color32::from_rgb(100, 116, 139)
                            }),
                    );
                    ui.label(
                        egui::RichText::new(if snap.etw.active {
                            format!("ETW: Active ({})", snap.etw.events_received)
                        } else {
                            "ETW: Inactive".to_string()
                        })
                        .size(11.0)
                        .color(egui::Color32::from_rgb(148, 163, 184)),
                    );
                });
            });

        // Top Bar
        egui::TopBottomPanel::top("top_bar")
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(9, 13, 22)).inner_margin(egui::Margin::symmetric(18.0, 10.0)))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                if ui.available_width() >= 1070.0 {
                    ui.horizontal(|ui| {
                        self.render_topbar_pills(ui, &snap);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            self.render_topbar_actions_rtl(ui, &snap);
                        });
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        self.render_topbar_pills(ui, &snap);
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        self.render_topbar_actions_rtl(ui, &snap);
                    });
                }
            });

        // Bottom Footer
        egui::TopBottomPanel::bottom("footer_bar")
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(9, 13, 22)).inner_margin(egui::Margin::symmetric(18.0, 8.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("NetPulse © 2026").size(11.5).color(egui::Color32::from_rgb(100, 116, 139)));
                    if let Some((ref msg, ts)) = self.toast {
                        if ts.elapsed() < Duration::from_secs(5) {
                            ui.separator();
                            ui.label(egui::RichText::new(msg).size(11.5).color(egui::Color32::from_rgb(34, 211, 238)));
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new("Your network data never leaves this PC.")
                                .size(11.5)
                                .color(egui::Color32::from_rgb(100, 116, 139)),
                        );
                    });
                });
            });

        // Central Workspace
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(9, 13, 22)).inner_margin(18.0))
            .show(ctx, |ui| {
                self.render_banners(ui, &snap);
                match self.tab {
                    NavTab::Network => self.render_network_tab(ui, ctx, &snap),
                    NavTab::Processes => self.render_processes_tab(ui),
                    NavTab::Speed => self.render_speed_tab(ui),
                    NavTab::Rules => self.render_rules_tab(ui),
                }
            });

        // Confirmation Modal for Warning-tier Process Kill/Freeze
        if let Some((pid, ref name, action)) = self.confirm_proc.clone() {
            egui::Window::new("Confirm Process Action")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("{} \"{}\" (PID {})?", action.to_uppercase(), name, pid));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Confirm").clicked() {
                            let res = if action == "kill" {
                                self.state.telemetry.kill_process(pid, name)
                            } else {
                                self.state.telemetry.freeze_process(pid, name)
                            };
                            match res {
                                Ok(()) => self.set_toast(format!("{} {} (PID {})", action, name, pid)),
                                Err(e) => self.set_toast(e),
                            }
                            self.confirm_proc = None;
                            self.poll_processes();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_proc = None;
                        }
                    });
                });
        }
    }
}

impl NetPulseApp {
    fn render_topbar_pills(&mut self, ui: &mut egui::Ui, snap: &NetworkSnapshot) {
        metric_pill(
            ui,
            "RAM",
            &format!("{}% ({:.1}/{:.0} GB)", snap.system.ram_percent, snap.system.ram_used_gb, snap.system.ram_total_gb),
            egui::Color32::WHITE,
            172.0,
        );
        metric_pill(ui, "CPU", &format!("{:.1}%", snap.system.cpu_percent), egui::Color32::WHITE, 88.0);
        let gpu_txt = snap
            .system
            .gpu_percent
            .map(|g| format!("{:.1}%", g))
            .unwrap_or_else(|| "—".to_string());
        metric_pill(ui, "GPU", &gpu_txt, egui::Color32::WHITE, 88.0);
        metric_pill(
            ui,
            "DOWN / UP",
            &format!("{} / {}", fmt_rate(snap.system.down_kbps), fmt_rate(snap.system.up_kbps)),
            egui::Color32::from_rgb(34, 211, 238),
            228.0,
        );
        metric_pill(ui, "CONNS", &snap.system.active_connections.to_string(), egui::Color32::WHITE, 96.0);
    }

    fn render_topbar_actions_rtl(&mut self, ui: &mut egui::Ui, snap: &NetworkSnapshot) {
        ui.spacing_mut().item_spacing.x = 8.0;
        let boost_btn = egui::Button::new(
            egui::RichText::new("⚡ Boost PC").strong().color(egui::Color32::from_rgb(3, 19, 26)),
        )
        .fill(egui::Color32::from_rgb(6, 182, 212))
        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgba_unmultiplied(34, 211, 238, 115)))
        .rounding(9.0_f32)
        .min_size(egui::vec2(106.0, 30.0));
        if ui.add(boost_btn).clicked() {
            let summary = run_boost_pipeline(&self.state);
            self.set_toast(summary.message);
        }

        let al_on = snap.anti_lag_enabled;
        let al_btn = egui::Button::new(
            egui::RichText::new(if al_on { "● Anti-Lag ON" } else { "○ Anti-Lag Mode" }).color(if al_on {
                egui::Color32::from_rgb(52, 211, 153)
            } else {
                egui::Color32::from_rgb(148, 163, 184)
            }),
        )
        .fill(egui::Color32::from_rgb(21, 30, 46))
        .min_size(egui::vec2(130.0, 30.0));
        if ui.add(al_btn).clicked() {
            let next = !al_on;
            self.state.anti_lag_enabled.store(next, Ordering::Relaxed);
            {
                let mut cfg = self.state.config.write();
                cfg.auto_anti_lag = next;
                let _ = cfg.save(&self.state.data_dir);
            }
            if !next {
                self.state.wfp.write().clear_all_dynamic_blocks();
            }
            self.set_toast(if next {
                "Anti-Lag Mode enabled"
            } else {
                "Anti-Lag Mode disabled"
            });
        }

        let web_on = self.state.web_server.is_running();
        let web_btn = egui::Button::new(
            egui::RichText::new(if web_on { "Web :3009 ON" } else { "Web UI OFF" }).size(11.5).color(if web_on {
                egui::Color32::from_rgb(34, 211, 238)
            } else {
                egui::Color32::from_rgb(100, 116, 139)
            }),
        )
        .fill(egui::Color32::from_rgb(17, 24, 39))
        .min_size(egui::vec2(106.0, 30.0));
        if ui.add(web_btn).clicked() {
            if web_on {
                self.state.web_server.stop();
                self.set_toast("Web Dashboard stopped (port 3009 freed)");
            } else {
                self.state.web_server.start(self.state.clone());
                self.set_toast("Web Dashboard started at http://127.0.0.1:3009");
            }
        }
    }

    fn render_banners(&self, ui: &mut egui::Ui, snap: &NetworkSnapshot) {
        if !snap.is_elevated {
            banner_box(
                ui,
                egui::Color32::from_rgb(127, 29, 29),
                "Not running as Administrator: ETW kernel network tracing cannot start. Run netpulse.exe as Administrator.",
            );
        } else if !snap.etw.active {
            let msg = snap
                .etw
                .error
                .as_deref()
                .unwrap_or("ETW session is starting or not delivering events yet.");
            banner_box(ui, egui::Color32::from_rgb(120, 53, 15), msg);
        }
        if !snap.geoip.loaded {
            banner_box(ui, egui::Color32::from_rgb(21, 30, 46), &snap.geoip.message);
        }
        if let Some(ref gerr) = snap.system.gpu_error {
            banner_box(
                ui,
                egui::Color32::from_rgb(120, 53, 15),
                &format!("GPU Telemetry error: {}", gerr),
            );
        }
    }

    fn render_network_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, live_snap: &NetworkSnapshot) {
        let snap = if self.net_paused {
            self.frozen_net_snap.get_or_insert_with(|| live_snap.clone()).clone()
        } else {
            live_snap.clone()
        };

        // 4 summary cards
        ui.columns(4, |cols| {
            stat_card(&mut cols[0], "Download Rate", &fmt_rate(snap.system.down_kbps), egui::Color32::from_rgb(34, 211, 238));
            stat_card(&mut cols[1], "Upload Rate", &fmt_rate(snap.system.up_kbps), egui::Color32::from_rgb(52, 211, 153));
            stat_card(&mut cols[2], "Active Apps", &snap.apps.len().to_string(), egui::Color32::WHITE);
            stat_card(&mut cols[3], "ETW Events", &snap.etw.events_received.to_string(), egui::Color32::WHITE);
        });
        ui.add_space(12.0);

        // Toolbar: Pause + Sort + Search + Protocol + World Map toggle
        ui.horizontal(|ui| {
            ui.heading("Live App Traffic");
            if self.net_paused {
                badge(ui, "PAUSED", egui::Color32::from_rgb(34, 211, 238));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.selectable_label(self.show_map, "World Map").clicked() {
                    self.show_map = !self.show_map;
                }
                egui::ComboBox::from_id_salt("proto_combo")
                    .selected_text(match self.proto_filter {
                        ProtoFilter::All => "All Protocols",
                        ProtoFilter::Tcp => "TCP Only",
                        ProtoFilter::Udp => "UDP Only",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.proto_filter, ProtoFilter::All, "All Protocols");
                        ui.selectable_value(&mut self.proto_filter, ProtoFilter::Tcp, "TCP Only");
                        ui.selectable_value(&mut self.proto_filter, ProtoFilter::Udp, "UDP Only");
                    });
                egui::ComboBox::from_id_salt("net_sort_combo")
                    .selected_text(match self.net_sort_key {
                        NetSortKey::Name => "Sort: Name (A-Z)",
                        NetSortKey::Down => "Sort: Down KB/s",
                        NetSortKey::Up => "Sort: Up KB/s",
                        NetSortKey::Conns => "Sort: Conns",
                        NetSortKey::Total => "Sort: Total",
                    })
                    .show_ui(ui, |ui| {
                        for (k, lbl) in [
                            (NetSortKey::Name, "Sort: Name (A-Z)"),
                            (NetSortKey::Down, "Sort: Down KB/s"),
                            (NetSortKey::Up, "Sort: Up KB/s"),
                            (NetSortKey::Conns, "Sort: Conns"),
                            (NetSortKey::Total, "Sort: Total"),
                        ] {
                            if ui.selectable_value(&mut self.net_sort_key, k, lbl).clicked() {
                                self.force_net_resort = true;
                            }
                        }
                    });
                let pause_btn = if self.net_paused {
                    egui::Button::new(egui::RichText::new("Resume").strong().color(egui::Color32::from_rgb(3, 19, 26)))
                        .fill(egui::Color32::from_rgb(34, 211, 238))
                } else {
                    egui::Button::new("Pause")
                };
                if ui.add(pause_btn).clicked() {
                    self.net_paused = !self.net_paused;
                    if self.net_paused {
                        self.frozen_net_snap = Some(live_snap.clone());
                    } else {
                        self.frozen_net_snap = None;
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.search_net)
                        .hint_text("Filter app, domain, or IP...")
                        .desired_width(190.0),
                );
            });
        });
        ui.add_space(8.0);

        if self.show_map {
            self.render_world_map(ui, &snap);
            ui.add_space(10.0);
        }

        // Filter apps
        let q = self.search_net.trim().to_ascii_lowercase();
        let mut filtered: Vec<AppNetworkView> = snap
            .apps
            .iter()
            .filter_map(|app| {
                let conns: Vec<_> = app
                    .connections
                    .iter()
                    .filter(|c| {
                        match self.proto_filter {
                            ProtoFilter::Tcp if c.protocol != Protocol::TCP => return false,
                            ProtoFilter::Udp if c.protocol != Protocol::UDP => return false,
                            _ => {}
                        }
                        if q.is_empty() {
                            return true;
                        }
                        app.name.to_ascii_lowercase().contains(&q)
                            || c.remote_ip.to_ascii_lowercase().contains(&q)
                            || c.domain
                                .as_ref()
                                .map(|d| d.to_ascii_lowercase().contains(&q))
                                .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                if conns.is_empty() && (!q.is_empty() && !app.name.to_ascii_lowercase().contains(&q)) {
                    return None;
                }
                if self.proto_filter != ProtoFilter::All && conns.is_empty() {
                    return None;
                }
                let mut cloned = app.clone();
                cloned.connections = conns;
                Some(cloned)
            })
            .collect();

        if !self.net_paused {
            let mut pinned: HashSet<String> = self.expanded_apps.clone();
            if let Some(ref hov) = self.hovered_app_key {
                pinned.insert(hov.clone());
            }
            let is_live = self.net_sort_key != NetSortKey::Name;
            let sort_key = self.net_sort_key;
            stabilize_order(
                &mut filtered,
                |a| a.app_key.clone(),
                &mut self.net_order,
                &mut self.last_net_sort,
                is_live,
                self.force_net_resort,
                &pinned,
                |a, b| match sort_key {
                    NetSortKey::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                    NetSortKey::Down => b.down_kbps.partial_cmp(&a.down_kbps).unwrap_or(std::cmp::Ordering::Equal),
                    NetSortKey::Up => b.up_kbps.partial_cmp(&a.up_kbps).unwrap_or(std::cmp::Ordering::Equal),
                    NetSortKey::Conns => b.connections.len().cmp(&a.connections.len()),
                    NetSortKey::Total => (b.bytes_recv_total + b.bytes_sent_total).cmp(&(a.bytes_recv_total + a.bytes_sent_total)),
                },
            );
            self.force_net_resort = false;
        } else if !self.net_order.is_empty() {
            let pos: HashMap<&String, usize> = self.net_order.iter().enumerate().map(|(i, k)| (k, i)).collect();
            filtered.sort_by_key(|a| pos.get(&a.app_key).copied().unwrap_or(usize::MAX));
        }

        let mut next_hovered_app: Option<String> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            if filtered.is_empty() {
                ui.label(
                    egui::RichText::new("No matching network activity yet.")
                        .color(egui::Color32::from_rgb(100, 116, 139)),
                );
                return;
            }

            for app in &filtered {
                let is_expanded = self.expanded_apps.contains(&app.app_key);
                let is_hovered = self.hovered_app_key.as_ref() == Some(&app.app_key);
                let frame = egui::Frame::none()
                    .fill(if is_hovered {
                        egui::Color32::from_rgb(26, 36, 56) // --bg-hover: #1a2438
                    } else {
                        egui::Color32::from_rgb(17, 24, 39) // --bg-panel: #111827
                    })
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        if is_hovered {
                            egui::Color32::from_rgb(44, 60, 86) // --border-strong
                        } else {
                            egui::Color32::from_rgb(31, 43, 62) // --border
                        },
                    ))
                    .rounding(8.0)
                    .inner_margin(10.0);

                let mut row_rect = egui::Rect::NOTHING;
                let mut action_btn_rect = egui::Rect::NOTHING;
                let mut action_btn_clicked = false;

                let frame_resp = frame.show(ui, |ui| {
                    row_rect = ui.horizontal(|ui| {
                        // Real .exe icon or initials fallback
                        if let Some(tex_id) = self.get_app_tex(ctx, &app.exe_path) {
                            ui.image(egui::load::SizedTexture::new(tex_id, egui::vec2(24.0, 24.0)));
                        } else {
                            draw_initials_badge(ui, &app.name);
                        }

                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(&app.name).strong());
                                if app.blocked_dynamic {
                                    badge(ui, "BLOCKED", egui::Color32::from_rgb(248, 113, 113));
                                } else if app.is_hog {
                                    badge(ui, "HOG", egui::Color32::from_rgb(251, 191, 36));
                                }
                                if app.is_protected {
                                    badge(ui, "PROTECTED", egui::Color32::from_rgb(34, 211, 238));
                                }
                            });
                            let pids_str: String = app
                                .pids
                                .iter()
                                .take(4)
                                .map(|p| p.to_string())
                                .collect::<Vec<_>>()
                                .join(", ");
                            ui.label(
                                egui::RichText::new(format!("PID {} · {} conns", pids_str, app.connections.len()))
                                    .size(11.0)
                                    .color(egui::Color32::from_rgb(100, 116, 139)),
                            );
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if app.blocked_dynamic {
                                let resp = ui.button("Unblock");
                                action_btn_rect = resp.rect;
                                if resp.clicked() {
                                    action_btn_clicked = true;
                                    self.state.wfp.write().unblock_app_dynamic(&app.app_key);
                                    self.set_toast(format!("Unblocked {}", app.name));
                                }
                            } else if app.is_protected || app.exe_path.is_empty() {
                                let resp = ui.add_enabled(false, egui::Button::new("Locked"));
                                action_btn_rect = resp.rect;
                            } else {
                                let resp = ui.button("Cut & Block");
                                action_btn_rect = resp.rect;
                                if resp.clicked() {
                                    action_btn_clicked = true;
                                    let mut closed = 0;
                                    for &pid in &app.pids {
                                        closed += kill_pid_tcp_sockets(pid);
                                    }
                                    let res = self.state.wfp.write().block_app_dynamic(&app.app_key, &app.exe_path);
                                    match res {
                                        Ok(_) => self.set_toast(format!("Cut & blocked {} ({} sockets closed)", app.name, closed)),
                                        Err(e) => self.set_toast(e),
                                    }
                                }
                            }

                            ui.label(
                                egui::RichText::new(format!("↑ {}", fmt_rate(app.up_kbps)))
                                    .monospace()
                                    .color(egui::Color32::from_rgb(52, 211, 153)),
                            );
                            ui.label(
                                egui::RichText::new(format!("↓ {}", fmt_rate(app.down_kbps)))
                                    .monospace()
                                    .color(egui::Color32::from_rgb(34, 211, 238)),
                            );
                            draw_sparkline_painter(ui, &app.sparkline);
                        });
                    }).response.rect;

                    if is_expanded {
                        ui.separator();
                        for c in &app.connections {
                            ui.horizontal(|ui| {
                                let dom = c.domain.as_deref().unwrap_or("— (no DNS cached)");
                                ui.label(egui::RichText::new(dom).strong().size(12.0));
                                ui.label(
                                    egui::RichText::new(format!("{}:{}", c.remote_ip, c.remote_port))
                                        .monospace()
                                        .size(11.5)
                                        .color(egui::Color32::from_rgb(148, 163, 184)),
                                );

                                if c.is_local {
                                    ui.label(egui::RichText::new("Local / Private").size(11.5).color(egui::Color32::from_rgb(148, 163, 184)));
                                } else if let Some(ref geo) = c.geo {
                                    if let Some(ref cc) = geo.country_code {
                                        if let Some(fid) = self.get_flag_tex(ctx, cc) {
                                            ui.image(egui::load::SizedTexture::new(fid, egui::vec2(20.0, 15.0)));
                                        }
                                        ui.label(egui::RichText::new(cc).size(11.5));
                                    }
                                    if let Some(ref org) = geo.asn_org {
                                        ui.label(egui::RichText::new(format!("· {}", org)).size(11.5).color(egui::Color32::from_rgb(148, 163, 184)));
                                    }
                                }

                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(
                                        egui::RichText::new(format!("↓{} ↑{}", fmt_rate(c.down_kbps), fmt_rate(c.up_kbps)))
                                            .monospace()
                                            .size(11.5),
                                    );
                                    ui.label(
                                        egui::RichText::new(if app.blocked_dynamic { "Blocked" } else { "Allowed" })
                                            .size(11.0)
                                            .color(if app.blocked_dynamic {
                                                egui::Color32::from_rgb(248, 113, 113)
                                            } else {
                                                egui::Color32::from_rgb(52, 211, 153)
                                            }),
                                    );
                                    ui.label(egui::RichText::new(format!("{:?}", c.protocol)).monospace().size(11.0));
                                });
                            });
                        }
                    }
                });
                let header_band = egui::Rect::from_x_y_ranges(
                    frame_resp.response.rect.x_range(),
                    row_rect.y_range().expand(6.0),
                );
                if frame_resp.response.hovered() {
                    next_hovered_app = Some(app.app_key.clone());
                }
                if let Some(pos) = ui.ctx().pointer_hover_pos() {
                    if header_band.contains(pos) && !action_btn_rect.contains(pos) {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }
                if !action_btn_clicked && ui.input(|i| i.pointer.primary_clicked()) {
                    if let Some(pos) = ui.input(|i| i.pointer.interact_pos()) {
                        if header_band.contains(pos) && !action_btn_rect.contains(pos) {
                            if is_expanded {
                                self.expanded_apps.remove(&app.app_key);
                            } else {
                                self.expanded_apps.insert(app.app_key.clone());
                            }
                        }
                    }
                }
                ui.add_space(6.0);
            }
        });
        self.hovered_app_key = next_hovered_app;
    }

    fn render_world_map(&self, ui: &mut egui::Ui, snap: &NetworkSnapshot) {
        let desired = egui::vec2(ui.available_width(), 220.0);
        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 8.0, egui::Color32::from_rgb(6, 10, 18));

        let proj = |lon: f64, lat: f64| -> egui::Pos2 {
            let x = rect.left() + ((lon as f32 + 180.0) / 360.0) * rect.width();
            let y = rect.top() + ((90.0 - lat as f32) / 180.0) * rect.height();
            egui::pos2(x, y)
        };

        let continents: &[&[(f64, f64)]] = &[
            &[(-168.0,71.0),(-140.0,70.0),(-125.0,60.0),(-95.0,62.0),(-80.0,45.0),(-75.0,35.0),(-82.0,25.0),(-95.0,28.0),(-105.0,20.0),(-85.0,10.0),(-78.0,8.0),(-92.0,15.0),(-115.0,30.0),(-125.0,48.0),(-155.0,60.0)],
            &[(-80.0,10.0),(-60.0,10.0),(-35.0,-5.0),(-40.0,-22.0),(-58.0,-38.0),(-68.0,-54.0),(-74.0,-45.0),(-78.0,-15.0),(-80.0,0.0)],
            &[(-10.0,36.0),(5.0,44.0),(15.0,54.0),(30.0,60.0),(40.0,70.0),(60.0,70.0),(60.0,50.0),(42.0,42.0),(28.0,38.0),(10.0,38.0),(-8.0,36.0)],
            &[(-17.0,15.0),(10.0,35.0),(32.0,31.0),(44.0,12.0),(50.0,10.0),(40.0,-10.0),(32.0,-26.0),(18.0,-34.0),(12.0,-15.0),(8.0,4.0),(-15.0,10.0)],
            &[(42.0,42.0),(60.0,68.0),(105.0,73.0),(145.0,68.0),(170.0,65.0),(140.0,52.0),(130.0,35.0),(120.0,22.0),(105.0,10.0),(98.0,16.0),(80.0,8.0),(72.0,20.0),(55.0,24.0)],
            &[(114.0,-22.0),(128.0,-14.0),(142.0,-11.0),(153.0,-26.0),(148.0,-38.0),(135.0,-35.0),(115.0,-34.0)],
        ];
        for poly in continents {
            let pts: Vec<egui::Pos2> = poly.iter().map(|&(lon, lat)| proj(lon, lat)).collect();
            painter.add(egui::Shape::convex_polygon(
                pts,
                egui::Color32::from_rgb(17, 27, 46),
                egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(30, 46, 74)),
            ));
        }

        let origin = proj(0.0, 35.0);
        let mut plotted = 0usize;
        for app in &snap.apps {
            for c in &app.connections {
                if !c.is_local {
                    if let Some(ref geo) = c.geo {
                        if let (Some(lat), Some(lon)) = (geo.latitude, geo.longitude) {
                            let dest = proj(lon, lat);
                            let color = if app.blocked_dynamic {
                                egui::Color32::from_rgb(248, 113, 113)
                            } else {
                                egui::Color32::from_rgb(34, 211, 238)
                            };
                            painter.line_segment([origin, dest], egui::Stroke::new(1.2_f32, color));
                            painter.circle_filled(dest, 3.5, color);
                            plotted += 1;
                        }
                    }
                }
            }
        }

        ui.label(
            egui::RichText::new(if snap.geoip.loaded {
                format!("{} geolocated connections plotted", plotted)
            } else {
                "Load a Country or City .mmdb file in %APPDATA%\\NetPulse\\ to plot connections".to_string()
            })
            .size(11.5)
            .color(egui::Color32::from_rgb(148, 163, 184)),
        );
    }

    fn render_auto_opt_card(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut opt = self.state.config.read().auto_opt.clone();

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(17, 24, 39))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(31, 43, 62)))
            .rounding(12.0_f32)
            .inner_margin(14.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(&mut opt.enabled, egui::RichText::new("Auto Optimization").strong().size(14.0))
                        .changed()
                    {
                        changed = true;
                    }
                    let (last_run, next_run, log_entries) = self.state.auto_opt.snapshot_ui(
                        opt.ram_timer_enabled,
                        opt.ram_interval_mins,
                        opt.enabled,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "Last run: {}  ·  Next: {}",
                                last_run.as_deref().unwrap_or("Never"),
                                next_run
                            ))
                            .size(11.5)
                            .color(egui::Color32::from_rgb(148, 163, 184)),
                        );
                    });
                    let _ = log_entries;
                });

                ui.add_space(6.0);
                ui.add_enabled_ui(opt.enabled, |ui| {
                    ui.columns(2, |cols| {
                        // Left: RAM Auto-Optimization
                        cols[0].label(egui::RichText::new("RAM Auto-Optimization").strong().color(egui::Color32::from_rgb(34, 211, 238)));
                        cols[0].add_space(4.0);
                        cols[0].horizontal(|ui| {
                            ui.label("When available memory is less than:");
                            if ui
                                .add(egui::Slider::new(&mut opt.ram_avail_threshold_pct, 10..=50).suffix("%"))
                                .changed()
                            {
                                changed = true;
                            }
                        });
                        cols[0].horizontal(|ui| {
                            if ui.checkbox(&mut opt.ram_timer_enabled, "Optimize memory every:").changed() {
                                changed = true;
                            }
                            egui::ComboBox::from_id_salt("auto_ram_interval")
                                .selected_text(format!("{} minutes", opt.ram_interval_mins))
                                .show_ui(ui, |ui| {
                                    for m in [5u32, 10, 15, 25, 30, 60] {
                                        if ui.selectable_value(&mut opt.ram_interval_mins, m, format!("{} minutes", m)).clicked() {
                                            changed = true;
                                        }
                                    }
                                });
                        });
                        if cols[0]
                            .checkbox(&mut opt.ram_only_when_cpu_idle, "Run when CPU is idle (Recommended)")
                            .changed()
                        {
                            changed = true;
                        }

                        // Right: CPU Auto-Optimization
                        cols[1].label(egui::RichText::new("CPU Auto-Optimization").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                        cols[1].add_space(4.0);
                        if cols[1]
                            .checkbox(&mut opt.cpu_auto_enabled, "Auto CPU optimization")
                            .changed()
                        {
                            changed = true;
                        }
                        cols[1].add_enabled_ui(opt.cpu_auto_enabled, |ui| {
                            ui.horizontal(|ui| {
                                ui.label("When CPU usage is above:");
                                if ui
                                    .add(egui::Slider::new(&mut opt.cpu_threshold_pct, 70..=95).suffix("%"))
                                    .changed()
                                {
                                    changed = true;
                                }
                            });
                            if ui
                                .checkbox(&mut opt.cpu_boost_foreground, "Boost foreground app (High priority)")
                                .changed()
                            {
                                changed = true;
                            }
                        });
                    });
                });

                let (_, _, log_entries) = self.state.auto_opt.snapshot_ui(
                    opt.ram_timer_enabled,
                    opt.ram_interval_mins,
                    opt.enabled,
                );
                if !log_entries.is_empty() {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label(egui::RichText::new("Auto Optimization log").size(11.5).strong().color(egui::Color32::from_rgb(148, 163, 184)));
                    egui::ScrollArea::vertical().id_salt("auto_opt_log_scroll").max_height(64.0).show(ui, |ui| {
                        for line in &log_entries {
                            ui.label(egui::RichText::new(line).size(11.5).monospace().color(egui::Color32::from_rgb(203, 213, 225)));
                        }
                    });
                }
            });

        if changed {
            {
                let mut cfg = self.state.config.write();
                cfg.auto_opt = opt.clone();
                let _ = cfg.save(&self.state.data_dir);
            }
            self.rules_cfg.auto_opt = opt;
        }
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        let mut action_to_run: Option<(u32, String, &'static str)> = None;
        egui::ScrollArea::vertical()
            .id_salt("processes_page_scroll")
            .show(ui, |ui| {
        // Auto Optimization Section (above Memory Breakdown)
        self.render_auto_opt_card(ui);
        ui.add_space(10.0);

        // RAM Breakdown Card
        ui.horizontal(|ui| {
            ui.heading(format!(
                "Memory: {}% used of {:.1} GB",
                self.ram_info.load_percent, self.ram_info.total_gb
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Purge RAM").clicked() {
                    let res = purge_ram(&self.state);
                    self.set_toast(res.message);
                    self.poll_processes();
                }
            });
        });
        ui.label(
            egui::RichText::new(format!(
                "In Use: {:.2} GB  |  Standby: {:.2} GB  |  Free: {:.2} GB",
                self.ram_info.in_use_gb, self.ram_info.standby_gb, self.ram_info.free_gb
            ))
            .size(12.0)
            .color(egui::Color32::from_rgb(148, 163, 184)),
        );
        ui.add_space(10.0);

        // Process Search, Pause & Sort Dropdown
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.proc_search)
                    .hint_text("Filter process...")
                    .desired_width(200.0),
            );
            let p_btn = if self.proc_paused {
                egui::Button::new(egui::RichText::new("Resume").strong().color(egui::Color32::from_rgb(3, 19, 26)))
                    .fill(egui::Color32::from_rgb(34, 211, 238))
            } else {
                egui::Button::new("Pause")
            };
            if ui.add(p_btn).clicked() {
                self.proc_paused = !self.proc_paused;
            }
            if self.proc_paused {
                badge(ui, "PAUSED", egui::Color32::from_rgb(34, 211, 238));
            }
            egui::ComboBox::from_id_salt("proc_sort_combo")
                .selected_text(match self.proc_sort_key {
                    ProcSortKey::Ram => "Sort: RAM",
                    ProcSortKey::Cpu => "Sort: CPU %",
                    ProcSortKey::Gpu => "Sort: GPU %",
                    ProcSortKey::Name => "Sort: Process",
                    ProcSortKey::Pid => "Sort: PID",
                    ProcSortKey::Safety => "Sort: Safety",
                })
                .show_ui(ui, |ui| {
                    for (k, lbl) in [
                        (ProcSortKey::Name, "Sort: Process"),
                        (ProcSortKey::Ram, "Sort: RAM"),
                        (ProcSortKey::Cpu, "Sort: CPU %"),
                        (ProcSortKey::Gpu, "Sort: GPU %"),
                        (ProcSortKey::Pid, "Sort: PID"),
                        (ProcSortKey::Safety, "Sort: Safety"),
                    ] {
                        if ui.selectable_value(&mut self.proc_sort_key, k, lbl).clicked() {
                            self.proc_sort_asc = matches!(k, ProcSortKey::Name | ProcSortKey::Safety);
                            self.force_proc_resort = true;
                        }
                    }
                });
        });
        ui.add_space(8.0);

        let q = self.proc_search.trim().to_ascii_lowercase();
        let mut rows: Vec<ProcessEntryView> = self
            .proc_list
            .iter()
            .filter(|p| q.is_empty() || p.name.to_ascii_lowercase().contains(&q) || p.pid.to_string().contains(&q))
            .cloned()
            .collect();

        if !self.proc_paused {
            let mut pinned = HashSet::new();
            if let Some(pid) = self.hovered_proc_pid {
                pinned.insert(pid);
            }
            let is_live = matches!(self.proc_sort_key, ProcSortKey::Cpu | ProcSortKey::Gpu | ProcSortKey::Ram);
            let sort_key = self.proc_sort_key;
            let dir = if self.proc_sort_asc { 1.0 } else { -1.0 };
            stabilize_order(
                &mut rows,
                |p| p.pid,
                &mut self.proc_order,
                &mut self.last_proc_sort,
                is_live,
                self.force_proc_resort,
                &pinned,
                |a, b| {
                    let ord = match sort_key {
                        ProcSortKey::Cpu => a.cpu_percent.partial_cmp(&b.cpu_percent).unwrap_or(std::cmp::Ordering::Equal),
                        ProcSortKey::Gpu => a.gpu_percent.partial_cmp(&b.gpu_percent).unwrap_or(std::cmp::Ordering::Equal),
                        ProcSortKey::Ram => a.ram_mb.partial_cmp(&b.ram_mb).unwrap_or(std::cmp::Ordering::Equal),
                        ProcSortKey::Pid => a.pid.cmp(&b.pid),
                        ProcSortKey::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                        ProcSortKey::Safety => format!("{:?}", a.safety).cmp(&format!("{:?}", b.safety)),
                    };
                    if dir < 0.0 { ord.reverse() } else { ord }
                },
            );
            self.force_proc_resort = false;
        } else if !self.proc_order.is_empty() {
            let pos: HashMap<u32, usize> = self.proc_order.iter().enumerate().map(|(i, &k)| (k, i)).collect();
            rows.sort_by_key(|p| pos.get(&p.pid).copied().unwrap_or(usize::MAX));
        }

        let mut next_hovered_pid: Option<u32> = None;

        egui::ScrollArea::horizontal()
            .id_salt("proc_table_hscroll")
            .show(ui, |ui| {
                egui::Frame::none()
                    .inner_margin(egui::Margin { left: 0.0, right: 12.0, top: 0.0, bottom: 0.0 })
                    .show(ui, |ui| {
        TableBuilder::new(ui)
            .vscroll(false)
            .striped(true)
            .column(Column::initial(170.0).at_least(140.0))
            .column(Column::exact(62.0))
            .column(Column::exact(68.0))
            .column(Column::exact(64.0))
            .column(Column::exact(84.0))
            .column(Column::exact(96.0))
            .column(Column::exact(72.0))
            .column(Column::exact(260.0))
            .header(26.0, |mut header| {
                for (key, title) in [
                    (ProcSortKey::Name, "Process"),
                    (ProcSortKey::Pid, "PID"),
                    (ProcSortKey::Cpu, "CPU %"),
                    (ProcSortKey::Gpu, "GPU %"),
                    (ProcSortKey::Ram, "RAM"),
                ] {
                    header.col(|ui| {
                        let arrow = if self.proc_sort_key == key {
                            if self.proc_sort_asc { " ▲" } else { " ▼" }
                        } else {
                            ""
                        };
                        if ui.button(format!("{}{}", title, arrow)).clicked() {
                            if self.proc_sort_key == key {
                                self.proc_sort_asc = !self.proc_sort_asc;
                            } else {
                                self.proc_sort_key = key;
                                self.proc_sort_asc = matches!(key, ProcSortKey::Name);
                            }
                            self.force_proc_resort = true;
                        }
                    });
                }
                header.col(|ui| {
                    ui.label("Priority");
                });
                header.col(|ui| {
                    let arrow = if self.proc_sort_key == ProcSortKey::Safety {
                        if self.proc_sort_asc { " ▲" } else { " ▼" }
                    } else {
                        ""
                    };
                    if ui.button(format!("Safety{}", arrow)).clicked() {
                        if self.proc_sort_key == ProcSortKey::Safety {
                            self.proc_sort_asc = !self.proc_sort_asc;
                        } else {
                            self.proc_sort_key = ProcSortKey::Safety;
                            self.proc_sort_asc = true;
                        }
                        self.force_proc_resort = true;
                    }
                });
                header.col(|ui| {
                    ui.label("Actions");
                });
            })
            .body(|body| {
                body.rows(34.0, rows.len().min(150), |mut row| {
                    let p = &rows[row.index()];
                    row.col(|ui| {
                        let resp = ui.add(egui::Label::new(&p.name).truncate());
                        if resp.hovered() {
                            resp.on_hover_text(&p.name);
                        }
                    });
                    row.col(|ui| {
                        ui.label(egui::RichText::new(p.pid.to_string()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(egui::RichText::new(format!("{:.1}%", p.cpu_percent)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(egui::RichText::new(format!("{:.1}%", p.gpu_percent)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(egui::RichText::new(format!("{:.1} MB", p.ram_mb)).monospace());
                    });
                    row.col(|ui| {
                        let pcol = match p.priority.as_str() {
                            "High" | "Realtime" => egui::Color32::from_rgb(34, 211, 238),
                            "Below Normal" | "Low" => egui::Color32::from_rgb(251, 191, 36),
                            _ => egui::Color32::from_rgb(148, 163, 184),
                        };
                        ui.colored_label(pcol, &p.priority);
                    });
                    row.col(|ui| {
                        let (lbl, col) = match p.safety {
                            SafetyTier::Safe => ("SAFE", egui::Color32::from_rgb(52, 211, 153)),
                            SafetyTier::Warning => ("WARN", egui::Color32::from_rgb(251, 191, 36)),
                            SafetyTier::System => ("SYSTEM", egui::Color32::from_rgb(248, 113, 113)),
                        };
                        ui.colored_label(col, lbl);
                    });
                    row.col(|ui| {
                        if p.safety == SafetyTier::System {
                            ui.horizontal_centered(|ui| {
                                ui.add_space(6.0);
                                ui.label(egui::RichText::new("Locked").color(egui::Color32::from_rgb(100, 116, 139)));
                            });
                        } else {
                            ui.horizontal_centered(|ui| {
                                ui.add_space(6.0);
                                ui.spacing_mut().item_spacing.x = 7.0;
                                ui.spacing_mut().button_padding = egui::vec2(10.0, 3.0);
                                if p.frozen {
                                    if ui.small_button("Resume").clicked() {
                                        action_to_run = Some((p.pid, p.name.clone(), "resume"));
                                    }
                                } else if ui.small_button("Freeze").clicked() {
                                    if p.safety == SafetyTier::Warning {
                                        self.confirm_proc = Some((p.pid, p.name.clone(), "freeze"));
                                    } else {
                                        action_to_run = Some((p.pid, p.name.clone(), "freeze"));
                                    }
                                }
                                if ui.small_button("Kill").clicked() {
                                    if p.safety == SafetyTier::Warning {
                                        self.confirm_proc = Some((p.pid, p.name.clone(), "kill"));
                                    } else {
                                        action_to_run = Some((p.pid, p.name.clone(), "kill"));
                                    }
                                }
                                if ui.small_button("+ Bloat").clicked() {
                                    action_to_run = Some((p.pid, p.name.clone(), "bloat"));
                                }
                                ui.add_space(6.0);
                            });
                        }
                    });
                    if row.response().hovered() {
                        next_hovered_pid = Some(p.pid);
                    }
                });
            });
                    });
            });
        self.hovered_proc_pid = next_hovered_pid;
            });

        if let Some((pid, name, act)) = action_to_run {
            match act {
                "resume" => {
                    let _ = self.state.telemetry.resume_process(pid);
                    self.set_toast(format!("Resumed PID {}", pid));
                }
                "freeze" => {
                    let _ = self.state.telemetry.freeze_process(pid, &name);
                    self.set_toast(format!("Frozen {} (PID {})", name, pid));
                }
                "kill" => {
                    let _ = self.state.telemetry.kill_process(pid, &name);
                    self.set_toast(format!("Terminated {} (PID {})", name, pid));
                }
                "bloat" => {
                    let added = {
                        let mut cfg = self.state.config.write();
                        if !cfg.bloat_list.contains(&name) {
                            cfg.bloat_list.push(name.clone());
                            let _ = cfg.save(&self.state.data_dir);
                            self.rules_cfg = cfg.clone();
                            true
                        } else {
                            false
                        }
                    };
                    if added {
                        self.set_toast(format!("Added {} to Boost PC Bloat List", name));
                    }
                }
                _ => {}
            }
            self.poll_processes();
        }
    }

    fn render_speed_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Pure-Rust Cloudflare Speed Test");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!self.speed_running, egui::Button::new(if self.speed_running { "Testing..." } else { "Run Speed Test" })).clicked() {
                    if let Some(handle) = self.state.tokio_handle.read().clone() {
                        let (tx, rx) = mpsc::channel();
                        self.speed_rx = Some(rx);
                        self.speed_running = true;
                        handle.spawn(async move {
                            let _ = tx.send(run_cloudflare_speedtest().await);
                        });
                    }
                }
            });
        });
        ui.add_space(10.0);

        let hist = self.state.speed_history.read().clone();
        let latest = hist.first();
        ui.columns(4, |cols| {
            stat_card(&mut cols[0], "Download", &latest.map(|l| format!("{:.1} Mbps", l.download_mbps)).unwrap_or_else(|| "— Mbps".into()), egui::Color32::from_rgb(34, 211, 238));
            stat_card(&mut cols[1], "Upload", &latest.map(|l| format!("{:.1} Mbps", l.upload_mbps)).unwrap_or_else(|| "— Mbps".into()), egui::Color32::from_rgb(52, 211, 153));
            stat_card(&mut cols[2], "Idle Ping / Jitter", &latest.map(|l| format!("{:.1} / {:.1} ms", l.idle_ping_ms, l.jitter_ms)).unwrap_or_else(|| "— ms".into()), egui::Color32::WHITE);
            stat_card(&mut cols[3], "Loaded Ping", &latest.map(|l| format!("↓{:.1} ↑{:.1} ms", l.loaded_down_ping_ms, l.loaded_up_ping_ms)).unwrap_or_else(|| "— ms".into()), egui::Color32::from_rgb(251, 191, 36));
        });
        ui.add_space(14.0);
        ui.heading("History");
        egui::ScrollArea::vertical().show(ui, |ui| {
            for item in &hist {
                ui.label(format!(
                    "Down: {:.1} Mbps  |  Up: {:.1} Mbps  |  Idle: {:.1} ms (Jitter {:.1} ms)  |  Loaded: ↓{:.1} / ↑{:.1} ms",
                    item.download_mbps, item.upload_mbps, item.idle_ping_ms, item.jitter_ms, item.loaded_down_ping_ms, item.loaded_up_ping_ms
                ));
            }
        });
    }

    fn render_rules_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Rules & Profiles");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Save & Sync WFP").clicked() {
                    if let Ok(th) = self.threshold_str.trim().parse::<f64>() {
                        self.rules_cfg.anti_lag_threshold_kbps = th.max(10.0);
                    }
                    if let Err(e) = self.rules_cfg.save(&self.state.data_dir) {
                        self.set_toast(e);
                    } else {
                        self.state.wfp.write().sync_persistent_rules(&self.rules_cfg.persistent_rules);
                        *self.state.config.write() = self.rules_cfg.clone();
                        self.set_toast("Rules saved & synced to WFP.");
                    }
                }
            });
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Opt-in Web Dashboard toggle
            let mut web_on = self.state.web_server.is_running();
            if ui.checkbox(&mut web_on, "Enable Opt-In Web Dashboard on http://127.0.0.1:3009 (OFF by default)").changed() {
                if web_on {
                    self.state.web_server.start(self.state.clone());
                    self.set_toast("Web Dashboard started on http://127.0.0.1:3009");
                } else {
                    self.state.web_server.stop();
                    self.set_toast("Web Dashboard stopped");
                }
            }
            ui.add_space(8.0);

            // Add WFP Rule Form
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_name).hint_text("Rule name").desired_width(140.0));
                egui::ComboBox::from_id_salt("rule_act_combo")
                    .selected_text(match self.new_rule_action {
                        RuleAction::Block => "Block",
                        RuleAction::Allow => "Allow",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.new_rule_action, RuleAction::Block, "Block");
                        ui.selectable_value(&mut self.new_rule_action, RuleAction::Allow, "Allow");
                    });
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_app).hint_text("App path (optional)").desired_width(180.0));
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_ip).hint_text("Remote IP (optional)").desired_width(120.0));
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_port).hint_text("Port").desired_width(60.0));
                if ui.button("+ Add Rule").clicked() && !self.new_rule_name.trim().is_empty() {
                    let port = self.new_rule_port.trim().parse::<u16>().ok();
                    self.rules_cfg.persistent_rules.push(FirewallRule {
                        id: format!("rule-{}", Instant::now().elapsed().as_nanos()),
                        name: self.new_rule_name.trim().to_string(),
                        action: self.new_rule_action,
                        app_path: non_empty(&self.new_rule_app),
                        remote_ip: non_empty(&self.new_rule_ip),
                        remote_port: port,
                        enabled: true,
                    });
                    self.new_rule_name.clear();
                    self.new_rule_app.clear();
                    self.new_rule_ip.clear();
                    self.new_rule_port.clear();
                }
            });

            let mut del_rule: Option<usize> = None;
            for (i, r) in self.rules_cfg.persistent_rules.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} [{:?}] app={} ip={} port={}",
                        r.name,
                        r.action,
                        r.app_path.as_deref().unwrap_or("—"),
                        r.remote_ip.as_deref().unwrap_or("—"),
                        r.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "—".into())
                    ));
                    if ui.small_button("Delete").clicked() {
                        del_rule = Some(i);
                    }
                });
            }
            if let Some(i) = del_rule {
                self.rules_cfg.persistent_rules.remove(i);
            }

            ui.separator();
            ui.label(egui::RichText::new("Protected Apps (Anti-Lag Whitelist)").strong());
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_protected).hint_text("e.g. obs64.exe"));
                if ui.button("Add").clicked() && !self.new_protected.trim().is_empty() {
                    let v = self.new_protected.trim().to_string();
                    if !self.rules_cfg.protected_apps.contains(&v) {
                        self.rules_cfg.protected_apps.push(v);
                    }
                    self.new_protected.clear();
                }
            });
            let mut del_prot = None;
            ui.horizontal_wrapped(|ui| {
                for (i, app) in self.rules_cfg.protected_apps.iter().enumerate() {
                    if ui.small_button(format!("{} ×", app)).clicked() {
                        del_prot = Some(i);
                    }
                }
            });
            if let Some(i) = del_prot {
                self.rules_cfg.protected_apps.remove(i);
            }

            ui.separator();
            ui.label(egui::RichText::new("Bloatware Kill List (Boost PC)").strong());
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_bloat).hint_text("e.g. EpicGamesLauncher.exe"));
                if ui.button("Add").clicked() && !self.new_bloat.trim().is_empty() {
                    let v = self.new_bloat.trim().to_string();
                    if !self.rules_cfg.bloat_list.contains(&v) {
                        self.rules_cfg.bloat_list.push(v);
                    }
                    self.new_bloat.clear();
                }
            });
            let mut del_bloat = None;
            ui.horizontal_wrapped(|ui| {
                for (i, app) in self.rules_cfg.bloat_list.iter().enumerate() {
                    if ui.small_button(format!("{} ×", app)).clicked() {
                        del_bloat = Some(i);
                    }
                }
            });
            if let Some(i) = del_bloat {
                self.rules_cfg.bloat_list.remove(i);
            }

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Anti-Lag Threshold (KB/s):");
                ui.add(egui::TextEdit::singleline(&mut self.threshold_str).desired_width(80.0));
            });
        });
    }
}

fn load_png_texture(ctx: &egui::Context, name: &str, png_bytes: &[u8]) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(png_bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture(name, color_img, egui::TextureOptions::LINEAR))
}

fn apply_dark_theme(ctx: &egui::Context) {
    let bg_root = egui::Color32::from_rgb(9, 13, 22);       // --bg-root: #090d16
    let bg_panel = egui::Color32::from_rgb(17, 24, 39);     // --bg-panel: #111827
    let bg_card = egui::Color32::from_rgb(21, 30, 46);      // --bg-card: #151e2e
    let bg_hover = egui::Color32::from_rgb(26, 36, 56);     // --bg-hover: #1a2438
    let bg_active = egui::Color32::from_rgb(13, 19, 32);    // --bg-sidebar: #0d1320
    let border = egui::Color32::from_rgb(31, 43, 62);       // --border: #1f2b3e
    let border_strong = egui::Color32::from_rgb(44, 60, 86);// --border-strong: #2c3c56
    let text_primary = egui::Color32::from_rgb(241, 245, 249); // --text-primary: #f1f5f9
    let text_muted = egui::Color32::from_rgb(100, 116, 139);   // --text-muted: #64748b
    let cyan = egui::Color32::from_rgb(34, 211, 238);       // --cyan: #22d3ee

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);

    let r_widget = egui::Rounding::same(8.0_f32); // .search-input / .select-input / buttons: 8-9px
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = bg_root;
    visuals.window_fill = bg_panel;
    visuals.extreme_bg_color = bg_root;
    visuals.faint_bg_color = bg_card;
    visuals.override_text_color = Some(text_primary);
    visuals.window_rounding = egui::Rounding::same(12.0_f32); // --radius: 12px
    visuals.window_stroke = egui::Stroke::new(1.0_f32, border);

    visuals.selection.bg_fill = egui::Color32::from_rgba_unmultiplied(34, 211, 238, 36);
    visuals.selection.stroke = egui::Stroke::new(1.5_f32, cyan);

    visuals.widgets.noninteractive.bg_fill = bg_panel;
    visuals.widgets.noninteractive.weak_bg_fill = bg_panel;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, border);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, text_muted);
    visuals.widgets.noninteractive.rounding = r_widget;

    visuals.widgets.inactive.bg_fill = bg_card;
    visuals.widgets.inactive.weak_bg_fill = bg_card;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, border_strong);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, text_primary);
    visuals.widgets.inactive.rounding = r_widget;

    visuals.widgets.hovered.bg_fill = bg_hover;
    visuals.widgets.hovered.weak_bg_fill = bg_hover;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, cyan);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, text_primary);
    visuals.widgets.hovered.rounding = r_widget;

    visuals.widgets.active.bg_fill = bg_active;
    visuals.widgets.active.weak_bg_fill = bg_active;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5_f32, cyan);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, text_primary);
    visuals.widgets.active.rounding = r_widget;

    visuals.widgets.open.bg_fill = bg_hover;
    visuals.widgets.open.weak_bg_fill = bg_hover;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, cyan);
    visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0_f32, text_primary);
    visuals.widgets.open.rounding = r_widget;

    style.visuals = visuals;
    ctx.set_style(style);
}

fn metric_pill(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32, width: f32) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(17, 24, 39))
        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(31, 43, 62)))
        .rounding(999.0_f32)
        .inner_margin(egui::Margin::symmetric(10.0, 5.0))
        .show(ui, |ui| {
            ui.set_width(width - 20.0);
            ui.set_height(20.0);
            ui.horizontal_centered(|ui| {
                ui.label(egui::RichText::new(label).size(10.0).strong().color(egui::Color32::from_rgb(100, 116, 139)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(value).size(12.0).monospace().color(color));
                });
            });
        });
}

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(17, 24, 39))
        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(31, 43, 62)))
        .rounding(10.0_f32)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).size(11.5).color(egui::Color32::from_rgb(148, 163, 184)));
            ui.label(egui::RichText::new(value).size(18.0).strong().monospace().color(color));
        });
}

fn banner_box(ui: &mut egui::Ui, bg: egui::Color32, text: &str) {
    egui::Frame::none().fill(bg).rounding(6.0).inner_margin(8.0).show(ui, |ui| {
        ui.label(egui::RichText::new(text).size(12.0).color(egui::Color32::WHITE));
    });
    ui.add_space(6.0);
}

fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    ui.label(egui::RichText::new(text).size(10.0).strong().color(color));
}

fn draw_initials_badge(ui: &mut egui::Ui, name: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.circle_filled(rect.center(), 12.0, egui::Color32::from_rgb(21, 30, 46));
    let initials: String = name.chars().take(2).collect::<String>().to_uppercase();
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initials,
        egui::FontId::proportional(10.0),
        egui::Color32::from_rgb(34, 211, 238),
    );
}

fn draw_sparkline_painter(ui: &mut egui::Ui, values: &[f64]) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(80.0, 20.0), egui::Sense::hover());
    if values.len() < 2 {
        return;
    }
    let max = values.iter().copied().fold(1.0_f64, f64::max);
    let pts: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = rect.left() + (i as f32 / (values.len() - 1) as f32) * rect.width();
            let y = rect.bottom() - 2.0 - ((v / max) as f32) * (rect.height() - 4.0);
            egui::pos2(x, y)
        })
        .collect();
    ui.painter().add(egui::Shape::line(
        pts,
        egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(34, 211, 238)),
    ));
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn stabilize_order<T, K, F, C>(
    items: &mut Vec<T>,
    get_key: F,
    order_cache: &mut Vec<K>,
    last_sort: &mut Instant,
    is_live_sort: bool,
    force_resort: bool,
    pinned: &HashSet<K>,
    mut cmp: C,
) where
    K: Eq + std::hash::Hash + Clone,
    F: Fn(&T) -> K,
    C: FnMut(&T, &T) -> std::cmp::Ordering,
{
    let should_resort = !is_live_sort
        || force_resort
        || order_cache.is_empty()
        || last_sort.elapsed() >= Duration::from_secs(10);

    if should_resort {
        if pinned.is_empty() || order_cache.is_empty() || !is_live_sort || force_resort {
            items.sort_by(|a, b| cmp(a, b));
        } else {
            let old_pos: HashMap<K, usize> = order_cache
                .iter()
                .enumerate()
                .map(|(i, k)| (k.clone(), i))
                .collect();
            let mut pinned_slots: Vec<(usize, T)> = Vec::new();
            let mut unpinned: Vec<T> = Vec::new();
            for item in items.drain(..) {
                let k = get_key(&item);
                if pinned.contains(&k) {
                    if let Some(&idx) = old_pos.get(&k) {
                        pinned_slots.push((idx, item));
                        continue;
                    }
                }
                unpinned.push(item);
            }
            unpinned.sort_by(|a, b| cmp(a, b));
            pinned_slots.sort_by_key(|(idx, _)| *idx);

            let total = pinned_slots.len() + unpinned.len();
            let mut result: Vec<Option<T>> = (0..total).map(|_| None).collect();
            for (idx, item) in pinned_slots {
                let target = idx.min(total.saturating_sub(1));
                if result[target].is_none() {
                    result[target] = Some(item);
                } else {
                    unpinned.push(item);
                }
            }
            let mut unpinned_iter = unpinned.into_iter();
            for slot in &mut result {
                if slot.is_none() {
                    *slot = unpinned_iter.next();
                }
            }
            *items = result.into_iter().flatten().collect();
        }
        *order_cache = items.iter().map(&get_key).collect();
        *last_sort = Instant::now();
    } else {
        let old_pos: HashMap<K, usize> = order_cache
            .iter()
            .enumerate()
            .map(|(i, k)| (k.clone(), i))
            .collect();
        let mut existing: Vec<(usize, T)> = Vec::new();
        let mut newcomers: Vec<T> = Vec::new();
        for item in items.drain(..) {
            let k = get_key(&item);
            if let Some(&idx) = old_pos.get(&k) {
                existing.push((idx, item));
            } else {
                newcomers.push(item);
            }
        }
        existing.sort_by_key(|(idx, _)| *idx);
        newcomers.sort_by(|a, b| cmp(a, b));
        items.extend(existing.into_iter().map(|(_, item)| item));
        items.extend(newcomers);
        *order_cache = items.iter().map(&get_key).collect();
    }
}

fn fmt_rate(kbps: f64) -> String {
    if kbps >= 1024.0 {
        format!("{:.2} MB/s", kbps / 1024.0)
    } else {
        format!("{:.1} KB/s", kbps)
    }
}

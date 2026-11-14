use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub action: RuleAction,
    pub app_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoOptConfig {
    pub enabled: bool,
    pub ram_avail_threshold_pct: u32,
    pub ram_timer_enabled: bool,
    pub ram_interval_mins: u32,
    pub ram_only_when_cpu_idle: bool,
    pub cpu_auto_enabled: bool,
    pub cpu_threshold_pct: u32,
    pub cpu_boost_foreground: bool,
}

impl Default for AutoOptConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ram_avail_threshold_pct: 30,
            ram_timer_enabled: true,
            ram_interval_mins: 25,
            ram_only_when_cpu_idle: true,
            cpu_auto_enabled: false,
            cpu_threshold_pct: 85,
            cpu_boost_foreground: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetPulseConfig {
    pub persistent_rules: Vec<FirewallRule>,
    pub protected_apps: Vec<String>,
    pub bloat_list: Vec<String>,
    pub anti_lag_threshold_kbps: f64,
    pub auto_anti_lag: bool,
    pub auto_opt: AutoOptConfig,
}

impl Default for NetPulseConfig {
    fn default() -> Self {
        Self {
            persistent_rules: Vec::new(),
            protected_apps: vec![
                "valorant.exe".to_string(),
                "valorant-win64-shipping.exe".to_string(),
                "discord.exe".to_string(),
                "chrome.exe".to_string(),
                "firefox.exe".to_string(),
                "msedge.exe".to_string(),
            ],
            bloat_list: Vec::new(),
            anti_lag_threshold_kbps: 300.0,
            auto_anti_lag: false,
            auto_opt: AutoOptConfig::default(),
        }
    }
}

impl NetPulseConfig {
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    pub fn load(data_dir: &Path) -> Self {
        let path = Self::file_path(data_dir);
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(cfg) = serde_json::from_slice::<Self>(&bytes) {
                return cfg;
            }
        }
        let def = Self::default();
        let _ = def.save(data_dir);
        def
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        let path = Self::file_path(data_dir);
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&path, json).map_err(|e| format!("Failed to save config: {}", e))
    }
}

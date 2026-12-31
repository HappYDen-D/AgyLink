use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_PROXY_PORT: u16 = 53129;
pub const FALLBACK_PROXY_PORTS: [u16; 6] = [43129, 44129, 45129, 46129, 47129, 48129];

/// Core region-gated endpoints used by Antigravity CLI, Manager, IDE and Extension.
/// Observed directly in live `language_server.log` traces (`2.37.0+`).
pub const CORE_GATE_HOSTS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
    "cloudaicompanion.googleapis.com",
];

/// Primary subset probed concurrently per SmartDNS node to score full compatibility (`4/4`).
pub const PROBE_GATE_HOSTS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
];

/// Optional extra endpoints for Gemini web / AI Studio flows.
pub const EXTRA_GEMINI_HOSTS: &[&str] = &[
    "aisandbox-pa.googleapis.com",
    "aistudio.google.com",
    "gemini.google.com",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomPaths {
    #[serde(default)]
    pub cli: Option<String>,
    #[serde(default)]
    pub manager: Option<String>,
    #[serde(default)]
    pub ide: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_proxy_port")]
    pub proxy_port: u16,
    #[serde(default = "default_true")]
    pub ipv4_only: bool,
    #[serde(default)]
    pub include_gemini_hosts: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub start_with_windows: bool,
    #[serde(default = "default_true")]
    pub auto_start_proxy: bool,
    #[serde(default = "default_true")]
    pub auto_repatch_on_update: bool,
    /// Optional anti-DPI split of the initial TLS ClientHello record into tiny TCP segments.
    #[serde(default)]
    pub dpi_split_client_hello: bool,
    /// Auto-detect running local VPN/proxy clients (v2rayN, Hiddify, Clash, WARP, Tor, Windows system proxy) as failsafe.
    #[serde(default = "default_true")]
    pub auto_detect_local_proxy: bool,
    /// Automatically harvest & Google-TLS-verify fresh multi-port public proxies (HTTP/SOCKS5/SOCKS4a) when SmartDNS & local VPN have 0 live routes.
    #[serde(default = "default_true")]
    pub auto_harvest_emergency_proxies: bool,
    /// Cute animated chibi anime mascot (Agy-chan) inside the Hero stage (toggleable to strict orb anytime).
    #[serde(default = "default_true")]
    pub anime_mascot: bool,
    /// Optional user-provided egress list (comma/newline separated): http://, socks5h://, or sni://ip[:443].
    #[serde(default)]
    pub custom_upstream: String,
    /// Optional user SmartDNS servers (DoH https://... or IPv4[:port]), separated by comma/newline.
    #[serde(default)]
    pub custom_dns: String,
    /// Optional remote JSON feed URL (e.g. GitHub Raw) to update free SmartDNS providers without rebuilding.
    #[serde(default)]
    pub providers_feed_url: String,
    #[serde(default)]
    pub disabled_providers: Vec<String>,
    #[serde(default)]
    pub custom_paths: CustomPaths,
}

fn default_proxy_port() -> u16 {
    DEFAULT_PROXY_PORT
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            proxy_port: DEFAULT_PROXY_PORT,
            ipv4_only: true,
            include_gemini_hosts: false,
            minimize_to_tray: true,
            start_with_windows: false,
            auto_start_proxy: true,
            auto_repatch_on_update: true,
            dpi_split_client_hello: false,
            auto_detect_local_proxy: true,
            auto_harvest_emergency_proxies: true,
            anime_mascot: true,
            custom_upstream: String::new(),
            custom_dns: String::new(),
            providers_feed_url: String::new(),
            disabled_providers: Vec::new(),
            custom_paths: CustomPaths::default(),
        }
    }
}

impl AppConfig {
    pub fn config_dir() -> PathBuf {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("AgyLink");
            }
        }
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AgyLinkData")
    }

    pub fn settings_path() -> PathBuf {
        Self::config_dir().join("settings.json")
    }

    pub fn load() -> Self {
        let path = Self::settings_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = Self::config_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create config dir: {e}"))?;
        let path = Self::settings_path();
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("cannot serialize settings: {e}"))?;
        fs::write(&path, json).map_err(|e| format!("cannot write settings: {e}"))
    }

    pub fn gate_hosts(&self) -> Vec<String> {
        let mut out: Vec<String> = CORE_GATE_HOSTS.iter().map(|s| (*s).to_string()).collect();
        if self.include_gemini_hosts {
            out.extend(EXTRA_GEMINI_HOSTS.iter().map(|s| (*s).to_string()));
        }
        out
    }

    pub fn is_provider_disabled(&self, name: &str) -> bool {
        self.disabled_providers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name))
    }

    pub fn set_provider_disabled(&mut self, name: &str, disabled: bool) {
        self.disabled_providers
            .retain(|p| !p.eq_ignore_ascii_case(name));
        if disabled {
            self.disabled_providers.push(name.to_string());
        }
    }
}


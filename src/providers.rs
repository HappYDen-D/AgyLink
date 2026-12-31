use crate::config::{AppConfig, CORE_GATE_HOSTS, PROBE_GATE_HOSTS};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::RwLock;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const TLS_PROBE_TIMEOUT: Duration = Duration::from_millis(3500);
const PER_HOST_PROBE_BUDGET: Duration = Duration::from_secs(7);
const PROVIDER_TOTAL_BUDGET: Duration = Duration::from_secs(10);
// Include Yandex DNS (77.88.8.8) first: answers cleanly in ~3ms on Rostelecom SPb even when UDP:53 to 8.8.8.8/1.1.1.1 is throttled.
const REFERENCE_DNS_V4: &[&str] = &["77.88.8.8:53", "8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"];
const HOST_CACHE_TTL: Duration = Duration::from_secs(300);

/// Built-in pool of independent public free SmartDNS / AI-DNS providers (zero hosting cost).
/// Supports DoH (HTTPS/HTTP2), DoT (TLS:853), and plain UDP:53.
/// Every provider is verified live against Google native ranges + reference DNS and a real TLS
/// handshake to `cloudcode-pa.googleapis.com` / `daily-cloudcode-pa.googleapis.com`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderDef {
    pub name: String,
    #[serde(default)]
    pub doh: Option<String>,
    /// Optional known IPv4 endpoints for the DoH host (used with full TLS cert validation
    /// so one stale/timed-out node in DNS does not break the whole provider).
    #[serde(default)]
    pub doh_addrs: Vec<String>,
    /// Optional DNS-over-TLS (`host:853` or `host`) endpoint — immune to transparent UDP:53 hijacking.
    #[serde(default)]
    pub dot: Option<String>,
    #[serde(default)]
    pub udp: Vec<String>,
    /// Verified SNI gateway IPv4 addresses used as direct fallback when a provider's DNS/DoH
    /// resolver is blocked or omits a host while its :443 SNI proxy handles it.
    /// Always verified with full Google TLS certificate + HTTP response checks.
    #[serde(default)]
    pub fallback_sni: Vec<String>,
    /// Reserve providers are tried after primary AI-friendly providers until proven by a model answer
    /// (prevents low-latency geo-refused proxies like GeoHide from shadowing clean AI exits on first turn).
    #[serde(default)]
    pub reserve: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvidersFeed {
    #[serde(default)]
    pub providers: Vec<ProviderDef>,
}

#[derive(Debug, Clone, Deserialize)]
struct DnsAiEndpointsFeed {
    #[serde(default)]
    v4: Vec<String>,
}

const DNS_AI_ENDPOINTS_FEED: &str =
    "https://github.com/confeden/DNS-AI/raw/refs/heads/main/endpoints.json";

pub fn builtin_providers() -> Vec<ProviderDef> {
    vec![
        // --- Primary clean full-compatibility AI exits (verified across cloudcode/daily/aicode/gemini) ---
        ProviderDef {
            name: "pereval-3".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec![
                "144.31.159.147".into(),
                "144.31.159.185".into(),
                "144.31.159.229".into(),
                "144.31.159.214".into(),
                "144.31.159.235".into(),
            ],
            reserve: false,
            note: "Перевал подсеть #3 (144.31.159.x · чистый IP · 5 резервных)".into(),
        },
        ProviderDef {
            name: "pereval-4".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["151.247.25.223".into(), "151.247.25.123".into()],
            reserve: false,
            note: "Перевал подсеть #4 (151.247.25.x · чистый IP)".into(),
        },
        ProviderDef {
            name: "xbox-dns.ru".into(),
            doh: Some("https://xbox-dns.ru/dns-query".into()),
            doh_addrs: vec!["111.88.96.54".into(), "111.88.96.55".into()],
            dot: Some("xbox-dns.ru:853".into()),
            udp: vec![
                "111.88.96.54:53".into(),
                "111.88.96.55:53".into(),
                "80.78.247.254:53".into(),
            ],
            fallback_sni: vec!["80.78.247.254".into()],
            reserve: false,
            note: "Xbox-DNS AI шлюз (DoH/UDP + чистый SNI 80.78.247.254)".into(),
        },
        ProviderDef {
            name: "pereval-5".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["162.35.51.217".into(), "162.35.51.215".into()],
            reserve: false,
            note: "Перевал подсеть #5 (162.35.51.x · чистый IP)".into(),
        },
        ProviderDef {
            name: "magicdns-1".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["217.144.190.216".into()],
            reserve: false,
            note: "MagicDNS прямой SNI-узел #1 (217.144.190.216 · чистый IP)".into(),
        },
        ProviderDef {
            name: "pereval-1".into(),
            doh: Some("https://free.pereval.top/dns-query".into()),
            doh_addrs: vec!["153.80.200.170".into()],
            dot: Some("free.pereval.top:853".into()),
            udp: vec!["153.80.200.170:53".into()],
            fallback_sni: vec!["45.91.138.24".into()],
            reserve: false,
            note: "Перевал SmartDNS узел #1 (45.91.138.24 · чистый IP)".into(),
        },
        ProviderDef {
            name: "magicdns-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["109.120.187.249".into()],
            reserve: false,
            note: "MagicDNS прямой SNI-узел #2 (109.120.187.249 · чистый IP)".into(),
        },
        ProviderDef {
            name: "pereval-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["153.80.200.170".into()],
            reserve: false,
            note: "Перевал прямой SNI-узел #2 (153.80.200.170 · чистый IP)".into(),
        },
        ProviderDef {
            name: "dns-ai.ru".into(),
            doh: Some("https://dns.dns-ai.ru/dns-query".into()),
            doh_addrs: vec!["45.15.184.29".into(), "46.29.165.153".into()],
            dot: None,
            udp: Vec::new(),
            fallback_sni: Vec::new(),
            reserve: false,
            note: "Публичный AI DoH HTTP/2 (российские узлы, дружит с Ростелеком)".into(),
        },
        ProviderDef {
            name: "comss.one".into(),
            doh: Some("https://dns.comss.one/dns-query".into()),
            doh_addrs: vec![
                "195.133.25.16".into(),
                "94.250.253.55".into(),
                "212.109.221.20".into(),
                "83.220.169.155".into(),
            ],
            dot: Some("dns.comss.one:853".into()),
            udp: vec![
                "195.133.25.16:53".into(),
                "212.109.221.20:53".into(),
                "83.220.169.155:53".into(),
            ],
            fallback_sni: Vec::new(),
            reserve: false,
            note: "Comss.one DNS (DoH/DoT/UDP, работает на РФ IP)".into(),
        },
        ProviderDef {
            name: "astracat.ru".into(),
            doh: Some("https://dns.astracat.ru/dns-query".into()),
            doh_addrs: vec!["135.106.217.200".into(), "85.209.2.112".into()],
            dot: Some("dot.dns.astracat.ru:853".into()),
            udp: vec!["135.106.217.200:53".into(), "85.209.2.112:53".into()],
            fallback_sni: Vec::new(),
            reserve: false,
            note: "AstraDNS (DoH/DoT/UDP)".into(),
        },
        // --- Reserve pool (partial-host or shared/noisy exits tried only after clean primary pool) ---
        ProviderDef {
            name: "bezmezhau-1".into(),
            doh: Some("https://dns.bezmezhau.com/dns-query".into()),
            doh_addrs: vec!["31.58.216.201".into(), "143.20.64.55".into()],
            dot: Some("dns.bezmezhau.com:853".into()),
            udp: vec!["31.58.216.201:53".into()],
            fallback_sni: vec!["31.58.216.201".into()],
            reserve: true,
            note: "Bez mezhau DoH/DoT + SNI 31.58.216.201 (резерв)".into(),
        },
        ProviderDef {
            name: "bezmezhau-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["143.20.64.55".into()],
            reserve: true,
            note: "Bez mezhau SNI #2 (143.20.64.55 · резерв)".into(),
        },
        ProviderDef {
            name: "webshift".into(),
            doh: Some("https://d.webshiftvpn.ru/dns-query".into()),
            doh_addrs: vec!["31.31.207.68".into()],
            dot: Some("d.webshiftvpn.ru:853".into()),
            udp: vec!["31.31.207.68:53".into()],
            fallback_sni: vec!["31.31.207.68".into()],
            reserve: true,
            note: "WebShift SmartDNS (31.31.207.68 · резерв)".into(),
        },
        ProviderDef {
            name: "malw.link".into(),
            doh: Some("https://dns.malw.link/dns-query".into()),
            doh_addrs: vec![
                "179.254.166.171".into(),
                "164.5.224.81".into(),
                "95.216.204.218".into(),
            ],
            dot: Some("dns.malw.link:853".into()),
            udp: vec!["179.254.166.171:53".into(), "164.5.224.81:53".into()],
            fallback_sni: vec!["48.102.233.174".into()],
            reserve: true,
            note: "ImMALWARE SmartDNS #1 (48.102.233.174 · резерв)".into(),
        },
        ProviderDef {
            name: "malw-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["217.60.179.6".into()],
            reserve: true,
            note: "ImMALWARE SNI #2 (217.60.179.6 · daily · резерв)".into(),
        },
        ProviderDef {
            name: "malw-3".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["206.223.251.18".into()],
            reserve: true,
            note: "ImMALWARE SNI #3 (206.223.251.18 · main · резерв)".into(),
        },
        // --- Reserve multi-subnet EU/US SNI fleet (each entry targets its own distinct IPv4 subnet) ---
        ProviderDef {
            name: "geohide-eu-1".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["5.175.161.40".into(), "5.175.161.3".into()],
            reserve: true,
            note: "GeoHide EU подсеть #1 (5.175.161.x · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-eu-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["143.20.64.192".into()],
            reserve: true,
            note: "GeoHide EU подсеть #2 (143.20.64.192 · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-eu-3".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["31.25.239.132".into()],
            reserve: true,
            note: "GeoHide EU подсеть #3 (31.25.239.132 · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-eu-4".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["37.221.93.128".into(), "37.221.93.141".into()],
            reserve: true,
            note: "GeoHide EU подсеть #4 (37.221.93.x · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-us-1".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["192.255.159.240".into(), "192.255.159.241".into()],
            reserve: true,
            note: "GeoHide US подсеть #1 (192.255.159.x · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-us-2".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["192.3.233.253".into()],
            reserve: true,
            note: "GeoHide US подсеть #2 (192.3.233.253 · резерв)".into(),
        },
        ProviderDef {
            name: "geohide-us-3".into(),
            doh: None,
            doh_addrs: Vec::new(),
            dot: None,
            udp: Vec::new(),
            fallback_sni: vec!["107.175.76.134".into()],
            reserve: true,
            note: "GeoHide US подсеть #3 (107.175.76.134 · резерв)".into(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderState {
    Untested,
    Checking,
    Ready {
        ip: Ipv4Addr,
        rtt_ms: u64,
        all_ips: Vec<Ipv4Addr>,
        matched_host: String,
        supported_hosts: Vec<String>,
    },
    NoSubstitution,
    Failed(String),
}

impl ProviderState {
    pub fn coverage_tag(&self) -> Option<String> {
        let ProviderState::Ready {
            matched_host,
            supported_hosts,
            ..
        } = self
        else {
            return None;
        };
        let total = PROBE_GATE_HOSTS.len();
        if supported_hosts.len() >= 2 {
            return Some(format!("{}/{total}", supported_hosts.len()));
        }
        let single = supported_hosts
            .first()
            .map(String::as_str)
            .unwrap_or(matched_host.as_str());
        let label = if single.starts_with("daily-") {
            "daily"
        } else if single.starts_with("cloudcode-") {
            "main"
        } else if single.starts_with("aicode.") {
            "aicode"
        } else if single.starts_with("generativelanguage.") {
            "gemini"
        } else {
            "1/4"
        };
        Some(label.to_string())
    }

    pub fn short_ru(&self) -> String {
        match self {
            ProviderState::Untested => "Не проверен".into(),
            ProviderState::Checking => "Проверка...".into(),
            ProviderState::Ready { ip, rtt_ms, .. } => {
                let tag = self.coverage_tag().unwrap_or_else(|| "ok".into());
                format!("Работает [{tag}] · {ip} ({rtt_ms} мс)")
            }
            ProviderState::NoSubstitution => "Не подменяет cloudcode/daily".into(),
            ProviderState::Failed(err) => format!("Ошибка: {err}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProviderRuntime {
    pub def: ProviderDef,
    pub enabled: bool,
    pub state: ProviderState,
    /// True once a real model response (`streamGenerateContent ... ResponseID:`) arrived over this provider.
    pub proven: bool,
    pub penalized_until: Option<Instant>,
    pub penalty_strikes: u32,
    pub zero_byte_drops: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedNodeEntry {
    host: String,
    ip: Ipv4Addr,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LastGoodNodesCache {
    #[serde(default)]
    saved_unix: u64,
    #[serde(default)]
    nodes: HashMap<String, Vec<CachedNodeEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamCheckState {
    NotConfigured,
    Checking,
    Ready { rtt_ms: u64, detail: String },
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct EmergencyProxyInfo {
    pub label: String,
    pub url: String,
    pub country: String,
    pub rtt_ms: u64,
}

#[derive(Debug, Clone)]
struct EmergencyProxyEntry {
    info: EmergencyProxyInfo,
    spec: crate::proxy::UpstreamSpec,
    penalized_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct DetectedLocalProxy {
    label: String,
    url: String,
    spec: crate::proxy::UpstreamSpec,
    rtt_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RouteSnapshot {
    pub checking: bool,
    pub probe_done: usize,
    pub probe_total: usize,
    pub cached_nodes_count: usize,
    pub upstream_state: UpstreamCheckState,
    /// `(friendly_label, proxy_url, rtt_ms)` when a local VPN/proxy client (v2rayN/Hiddify/Clash/WARP/Tor) was auto-detected.
    pub detected_local_proxy: Option<(String, String, u64)>,
    /// Verified multi-port public fallback proxies (HTTP/SOCKS5/SOCKS4a on ports 80/3128/8080/1080/etc.).
    pub emergency_proxies: Vec<EmergencyProxyInfo>,
    pub emergency_harvesting: bool,
    pub providers: Vec<ProviderRuntime>,
    pub active_route_label: String,
    pub active_provider: Option<(String, u64, bool)>,
    pub reference_ips: Vec<Ipv4Addr>,
}

struct HostCacheEntry {
    ips: Vec<Ipv4Addr>,
    expires_at: Instant,
}

pub struct RoutePool {
    inner: RwLock<RoutePoolInner>,
    http_client: reqwest::Client,
    tls_connector: TlsConnector,
}

struct RoutePoolInner {
    checking: bool,
    probe_done: usize,
    probe_total: usize,
    upstream_state: UpstreamCheckState,
    detected_local_proxy: Option<DetectedLocalProxy>,
    emergency_proxies: Vec<EmergencyProxyEntry>,
    emergency_harvesting: bool,
    providers: Vec<ProviderRuntime>,
    pinned_provider: Option<String>,
    cached_nodes: HashMap<String, Vec<CachedNodeEntry>>,
    reference_ips: HashMap<String, Vec<Ipv4Addr>>,
    host_cache: HashMap<(String, String), HostCacheEntry>,
    active_route_label: String,
}

impl RoutePool {
    pub fn new(cfg: &AppConfig) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(DNS_TIMEOUT)
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .expect("reqwest client");

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(tls_cfg));

        let providers = build_provider_list(cfg, &load_cached_feed());
        let known_keys: HashSet<String> = providers
            .iter()
            .map(|p| p.def.name.to_ascii_lowercase())
            .collect();
        let mut cached_nodes = load_last_good_nodes();
        cached_nodes.retain(|k, v| known_keys.contains(k) && !v.is_empty());
        let mut host_cache = HashMap::new();
        // Warm host_cache briefly (90s) from last verified working nodes so instant requests right after boot succeed.
        let warm_until = Instant::now() + Duration::from_secs(90);
        for (prov_key, entries) in &cached_nodes {
            for e in entries {
                if is_usable_public_ipv4(e.ip) && !is_google_native_ipv4(e.ip) {
                    host_cache
                        .entry((prov_key.clone(), e.host.clone()))
                        .or_insert_with(|| HostCacheEntry {
                            ips: Vec::new(),
                            expires_at: warm_until,
                        })
                        .ips
                        .push(e.ip);
                }
            }
        }
        let upstream_state = if cfg.custom_upstream.trim().is_empty() {
            UpstreamCheckState::NotConfigured
        } else {
            UpstreamCheckState::Checking
        };

        Arc::new(Self {
            inner: RwLock::new(RoutePoolInner {
                checking: false,
                probe_done: 0,
                probe_total: 0,
                upstream_state,
                detected_local_proxy: None,
                emergency_proxies: Vec::new(),
                emergency_harvesting: false,
                providers,
                pinned_provider: None,
                cached_nodes,
                reference_ips: HashMap::new(),
                host_cache,
                active_route_label: "Ожидает проверки".into(),
            }),
            http_client,
            tls_connector,
        })
    }

    pub async fn reload_config(&self, cfg: &AppConfig) {
        let cached = load_cached_feed();
        let next_defs = build_provider_list(cfg, &cached);
        let mut guard = self.inner.write().await;
        let old_map: HashMap<String, ProviderRuntime> = guard
            .providers
            .drain(..)
            .map(|p| (p.def.name.to_ascii_lowercase(), p))
            .collect();
        guard.providers = next_defs
            .into_iter()
            .map(|mut item| {
                if let Some(prev) = old_map.get(&item.def.name.to_ascii_lowercase()) {
                    if prev.def.doh == item.def.doh
                        && prev.def.dot == item.def.dot
                        && prev.def.udp == item.def.udp
                    {
                        item.state = prev.state.clone();
                        item.proven = prev.proven;
                        item.penalized_until = prev.penalized_until;
                        item.penalty_strikes = prev.penalty_strikes;
                    }
                }
                item
            })
            .collect();
        if cfg.custom_upstream.trim().is_empty() {
            guard.upstream_state = UpstreamCheckState::NotConfigured;
        }
        guard.host_cache.clear();
    }

    pub async fn snapshot(&self) -> RouteSnapshot {
        let guard = self.inner.read().await;
        let active_provider =
            pick_best_ready(&guard.providers, guard.pinned_provider.as_deref()).map(
                |(name, _ip, rtt)| {
                    let proven = guard
                        .providers
                        .iter()
                        .find(|p| p.def.name.eq_ignore_ascii_case(&name))
                        .map(|p| p.proven)
                        .unwrap_or(false);
                    (name, rtt, proven)
                },
            );
        RouteSnapshot {
            checking: guard.checking,
            probe_done: guard.probe_done,
            probe_total: guard.probe_total,
            cached_nodes_count: guard.cached_nodes.len(),
            upstream_state: guard.upstream_state.clone(),
            detected_local_proxy: guard
                .detected_local_proxy
                .as_ref()
                .map(|d| (d.label.clone(), d.url.clone(), d.rtt_ms)),
            emergency_proxies: guard
                .emergency_proxies
                .iter()
                .map(|e| e.info.clone())
                .collect(),
            emergency_harvesting: guard.emergency_harvesting,
            providers: guard.providers.clone(),
            active_route_label: guard.active_route_label.clone(),
            active_provider,
            reference_ips: guard
                .reference_ips
                .get(CORE_GATE_HOSTS[0])
                .cloned()
                .unwrap_or_default(),
        }
    }

    pub async fn detected_local_proxy(&self) -> Option<(String, crate::proxy::UpstreamSpec)> {
        let guard = self.inner.read().await;
        guard
            .detected_local_proxy
            .as_ref()
            .map(|d| (d.label.clone(), d.spec.clone()))
    }

    pub async fn clear_local_vpn_proxy(&self) {
        let mut guard = self.inner.write().await;
        if guard.detected_local_proxy.take().is_some() {
            recompute_active_label(&mut guard);
        }
    }

    pub async fn emergency_proxies(&self) -> Vec<(String, crate::proxy::UpstreamSpec)> {
        let now = Instant::now();
        let guard = self.inner.read().await;
        let mut active: Vec<&EmergencyProxyEntry> = guard
            .emergency_proxies
            .iter()
            .filter(|e| !e.penalized_until.map(|t| now < t).unwrap_or(false))
            .collect();
        if active.is_empty() {
            active = guard.emergency_proxies.iter().collect();
        }
        active
            .into_iter()
            .map(|e| (e.info.label.clone(), e.spec.clone()))
            .collect()
    }

    pub async fn penalize_emergency_proxy(&self, display_url: &str) {
        let mut guard = self.inner.write().await;
        if let Some(e) = guard
            .emergency_proxies
            .iter_mut()
            .find(|e| e.spec.display().eq_ignore_ascii_case(display_url))
        {
            e.penalized_until = Some(Instant::now() + Duration::from_secs(4 * 60));
        }
    }

    /// Harvests fresh multi-port public proxies (HTTP/SOCKS5/SOCKS4a on ports 80/3128/8080/1080/etc.)
    /// from open hourly lists and verifies each one end-to-end with a real Google TLS certificate + HTTP check.
    pub async fn harvest_emergency_proxies(self: &Arc<Self>, ipv4_only: bool) -> usize {
        {
            let mut guard = self.inner.write().await;
            if guard.emergency_harvesting {
                return guard.emergency_proxies.len();
            }
            guard.emergency_harvesting = true;
        }

        let found = harvest_public_proxies_verified(
            &self.http_client,
            &self.tls_connector,
            CORE_GATE_HOSTS[0],
            ipv4_only,
        )
        .await;
        let count = found.len();

        let mut guard = self.inner.write().await;
        if !found.is_empty() {
            guard.emergency_proxies = found;
        }
        guard.emergency_harvesting = false;
        recompute_active_label(&mut guard);
        count
    }

    pub async fn set_active_route_label(&self, label: String) {
        let mut guard = self.inner.write().await;
        guard.active_route_label = label;
    }

    pub async fn penalize_provider(&self, name: &str) {
        let mut guard = self.inner.write().await;
        if guard
            .pinned_provider
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case(name))
            .unwrap_or(false)
        {
            guard.pinned_provider = None;
        }
        if let Some(p) = guard
            .providers
            .iter_mut()
            .find(|p| p.def.name.eq_ignore_ascii_case(name))
        {
            p.proven = false;
            p.penalty_strikes = p.penalty_strikes.saturating_add(1);
            let mins = match p.penalty_strikes {
                1 => 2,
                2 => 5,
                _ => 15,
            };
            p.penalized_until = Some(Instant::now() + Duration::from_secs(mins * 60));
        }
        recompute_active_label(&mut guard);
    }

    /// Pins a specific Ready provider as the preferred exit (cleared automatically if it gets penalized).
    pub async fn pin_provider(&self, name: &str) -> Option<(Option<String>, String)> {
        let mut guard = self.inner.write().await;
        let prev = pick_best_ready(&guard.providers, guard.pinned_provider.as_deref())
            .map(|(n, _, _)| n);
        let slot = guard
            .providers
            .iter_mut()
            .find(|p| p.enabled && p.def.name.eq_ignore_ascii_case(name))?;
        if !matches!(slot.state, ProviderState::Ready { .. }) {
            return None;
        }
        slot.penalized_until = None;
        slot.penalty_strikes = 0;
        let canonical = slot.def.name.clone();
        guard.pinned_provider = Some(canonical.clone());
        recompute_active_label(&mut guard);
        Some((prev, canonical))
    }

    /// Manual failsafe rotation: briefly sidelines the current top SmartDNS node and switches to the next healthy one.
    pub async fn rotate_active_provider(&self) -> Option<(String, Option<String>)> {
        let mut guard = self.inner.write().await;
        let (old_name, _, _) =
            pick_best_ready(&guard.providers, guard.pinned_provider.as_deref())?;
        guard.pinned_provider = None;
        if let Some(p) = guard
            .providers
            .iter_mut()
            .find(|p| p.def.name.eq_ignore_ascii_case(&old_name))
        {
            p.proven = false;
            p.penalty_strikes = p.penalty_strikes.saturating_add(1);
            p.penalized_until = Some(Instant::now() + Duration::from_secs(3 * 60));
        }
        recompute_active_label(&mut guard);
        let next_name = pick_best_ready(&guard.providers, None).map(|(n, _, _)| n);
        Some((old_name, next_name))
    }

    /// Clears temporary penalties across all providers (e.g. after a transient ISP hiccup).
    pub async fn clear_all_penalties(&self) -> usize {
        let mut guard = self.inner.write().await;
        let now = Instant::now();
        let mut cleared = 0usize;
        for p in &mut guard.providers {
            if p.penalized_until.map(|t| now < t).unwrap_or(false) || p.penalty_strikes > 0 {
                p.penalized_until = None;
                p.penalty_strikes = 0;
                cleared += 1;
            }
        }
        recompute_active_label(&mut guard);
        cleared
    }

    pub async fn mark_proven(&self, name: &str) {
        let mut guard = self.inner.write().await;
        if let Some(p) = guard
            .providers
            .iter_mut()
            .find(|p| p.def.name.eq_ignore_ascii_case(name))
        {
            p.proven = true;
            p.penalty_strikes = 0;
            p.penalized_until = None;
        }
        recompute_active_label(&mut guard);
    }

    pub async fn reward_provider(&self, name: &str) {
        let mut guard = self.inner.write().await;
        if let Some(p) = guard
            .providers
            .iter_mut()
            .find(|p| p.def.name.eq_ignore_ascii_case(name))
        {
            p.penalty_strikes = 0;
            p.penalized_until = None;
            p.zero_byte_drops = 0;
        }
    }

    /// Active blackhole / DPI-RST detector called when a gate tunnel closes.
    /// Returns `true` if the provider hit repeated 0-byte server responses (DPI RST / dead SNI node)
    /// and was automatically penalized so callers can tear down sibling sockets and switch to backup.
    pub async fn record_tunnel_outcome(
        &self,
        name: &str,
        client_to_up: u64,
        up_to_client: u64,
    ) -> bool {
        if name.eq_ignore_ascii_case("direct") || name.eq_ignore_ascii_case("custom_upstream") {
            return false;
        }
        let mut guard = self.inner.write().await;
        let mut tripped = false;
        if let Some(p) = guard
            .providers
            .iter_mut()
            .find(|p| p.def.name.eq_ignore_ascii_case(name))
        {
            if up_to_client >= 256 {
                p.zero_byte_drops = 0;
                p.penalty_strikes = 0;
                return false;
            }
            if client_to_up > 0 && up_to_client == 0 {
                p.zero_byte_drops = p.zero_byte_drops.saturating_add(1);
                if p.zero_byte_drops >= 2 {
                    p.zero_byte_drops = 0;
                    p.proven = false;
                    p.penalty_strikes = p.penalty_strikes.saturating_add(1);
                    let mins = match p.penalty_strikes {
                        1 => 2,
                        2 => 5,
                        _ => 15,
                    };
                    p.penalized_until = Some(Instant::now() + Duration::from_secs(mins * 60));
                    tripped = true;
                }
            }
        }
        if tripped {
            if guard
                .pinned_provider
                .as_deref()
                .map(|pin| pin.eq_ignore_ascii_case(name))
                .unwrap_or(false)
            {
                guard.pinned_provider = None;
            }
            recompute_active_label(&mut guard);
        }
        tripped
    }

    /// Probes optional remote `providers.json` feed(s), reference DNS, optional custom upstream,
    /// and all enabled SmartDNS/DoH/DoT providers in parallel.
    /// Results stream into `RoutePool` immediately as each provider finishes (no waiting for the slowest),
    /// and already-working `Ready` routes stay active during background re-checks (zero downtime).
    pub async fn probe_all(self: &Arc<Self>, cfg: &AppConfig) {
        {
            let mut guard = self.inner.write().await;
            if guard.checking {
                return;
            }
            guard.checking = true;
            guard.probe_done = 0;
            guard.probe_total = guard.providers.iter().filter(|p| p.enabled).count();
            for p in &mut guard.providers {
                // Keep already-working Ready routes usable while re-probing in background!
                if p.enabled && !matches!(p.state, ProviderState::Ready { .. }) {
                    p.state = ProviderState::Checking;
                }
            }
            if cfg.custom_upstream.trim().is_empty() {
                guard.upstream_state = UpstreamCheckState::NotConfigured;
            } else if !matches!(guard.upstream_state, UpstreamCheckState::Ready { .. }) {
                guard.upstream_state = UpstreamCheckState::Checking;
            }
        }

        // Refresh dns-ai.ru IPv4 nodes in the background with a short timeout (never blocks probe startup).
        {
            let pool_cl = Arc::clone(self);
            let client_cl = self.http_client.clone();
            tokio::spawn(async move {
                if let Ok(Ok(resp)) = tokio::time::timeout(
                    Duration::from_secs(3),
                    client_cl.get(DNS_AI_ENDPOINTS_FEED).send(),
                )
                .await
                {
                    if resp.status().is_success() {
                        if let Ok(feed) = resp.json::<DnsAiEndpointsFeed>().await {
                            let valid_v4: Vec<String> = feed
                                .v4
                                .into_iter()
                                .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                                .collect();
                            if !valid_v4.is_empty() {
                                let mut guard = pool_cl.inner.write().await;
                                if let Some(p) = guard
                                    .providers
                                    .iter_mut()
                                    .find(|p| p.def.name.eq_ignore_ascii_case("dns-ai.ru"))
                                {
                                    p.def.doh_addrs = valid_v4;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Background refresh of malw.link SNI IP from official GitHub hosts (+ jsDelivr mirror) so future IP rotations self-heal!
        {
            let pool_cl = Arc::clone(self);
            let client_cl = self.http_client.clone();
            tokio::spawn(async move {
                let mut text_opt = None;
                for url in [
                    "https://raw.githubusercontent.com/ImMALWARE/dns.malw.link/master/hosts",
                    "https://cdn.jsdelivr.net/gh/ImMALWARE/dns.malw.link@master/hosts",
                ] {
                    if let Ok(Ok(resp)) =
                        tokio::time::timeout(Duration::from_secs(3), client_cl.get(url).send())
                            .await
                    {
                        if resp.status().is_success() {
                            if let Ok(t) = resp.text().await {
                                text_opt = Some(t);
                                break;
                            }
                        }
                    }
                }
                if let Some(text) = text_opt {
                    for line in text.lines() {
                        let mut parts = line.split_whitespace();
                        let (Some(ip_s), Some(host_s)) = (parts.next(), parts.next()) else {
                            continue;
                        };
                        if host_s.eq_ignore_ascii_case("gemini.google.com")
                            || host_s.eq_ignore_ascii_case("cloudcode-pa.googleapis.com")
                            || host_s.eq_ignore_ascii_case("daily-cloudcode-pa.googleapis.com")
                        {
                            if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                                if is_usable_public_ipv4(v4) && !is_google_native_ipv4(v4) {
                                    let mut guard = pool_cl.inner.write().await;
                                    if let Some(p) = guard
                                        .providers
                                        .iter_mut()
                                        .find(|p| p.def.name.eq_ignore_ascii_case("malw.link"))
                                    {
                                        let s = v4.to_string();
                                        if !p.def.fallback_sni.contains(&s) {
                                            p.def.fallback_sni.insert(0, s);
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Optional remote JSON feeds (comma/newline separated GitHub Raw URLs)
        let feed_urls: Vec<&str> = cfg
            .providers_feed_url
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .collect();
        if !feed_urls.is_empty() {
            let mut merged = ProvidersFeed {
                providers: Vec::new(),
            };
            for url in feed_urls {
                if let Ok(Ok(feed)) =
                    tokio::time::timeout(Duration::from_secs(4), self.fetch_remote_feed(url)).await
                {
                    merged.providers.extend(feed.providers);
                }
            }
            if !merged.providers.is_empty() {
                save_cached_feed(&merged);
                self.reload_config(cfg).await;
            }
        }

        // 1. Check reference native IPs in parallel across all 4 probed gate hosts (UDP:53 + encrypted DoH fallback)
        let probe_host = PROBE_GATE_HOSTS[0];
        let (r0, r1, r2, r3) = tokio::join!(
            query_reference_ips(&self.http_client, PROBE_GATE_HOSTS[0]),
            query_reference_ips(&self.http_client, PROBE_GATE_HOSTS[1]),
            query_reference_ips(&self.http_client, PROBE_GATE_HOSTS[2]),
            query_reference_ips(&self.http_client, PROBE_GATE_HOSTS[3]),
        );
        let ref_map: HashMap<String, Vec<Ipv4Addr>> = [
            (PROBE_GATE_HOSTS[0].to_string(), r0),
            (PROBE_GATE_HOSTS[1].to_string(), r1),
            (PROBE_GATE_HOSTS[2].to_string(), r2),
            (PROBE_GATE_HOSTS[3].to_string(), r3),
        ]
        .into_iter()
        .collect();
        {
            let mut guard = self.inner.write().await;
            for (k, v) in &ref_map {
                guard.reference_ips.insert(k.clone(), v.clone());
            }
        }

        // 2. Check custom upstream list (comma/newline separated) AND auto-detect running local VPN proxies in parallel!
        let upstream_str = cfg.custom_upstream.trim().to_string();
        let ipv4_only = cfg.ipv4_only;
        let auto_detect_local = cfg.auto_detect_local_proxy;
        let own_port = cfg.proxy_port;

        let upstream_handle = {
            let pool_cl = Arc::clone(self);
            let tls = self.tls_connector.clone();
            tokio::spawn(async move {
                let res = if upstream_str.is_empty() {
                    UpstreamCheckState::NotConfigured
                } else {
                    let parsed = crate::proxy::parse_upstream_list(&upstream_str);
                    let mut ready_list: Vec<(u64, String)> = Vec::new();
                    let mut last_err = String::from("неверный формат прокси");
                    for item in parsed {
                        match item {
                            Ok(spec) => {
                                let t0 = Instant::now();
                                match crate::proxy::dial_via_upstream(
                                    &spec,
                                    probe_host,
                                    443,
                                    TLS_PROBE_TIMEOUT,
                                    ipv4_only,
                                )
                                .await
                                {
                                    Ok(stream) => {
                                        match tls_handshake_verify(&tls, stream, probe_host).await {
                                            Ok(()) => ready_list.push((
                                                t0.elapsed().as_millis() as u64,
                                                spec.display(),
                                            )),
                                            Err(e) => last_err = format!("TLS: {e}"),
                                        }
                                    }
                                    Err(e) => last_err = e,
                                }
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    if ready_list.is_empty() {
                        UpstreamCheckState::Failed(last_err)
                    } else {
                        ready_list.sort_by_key(|(rtt, _)| *rtt);
                        let (best_rtt, best_detail) = ready_list[0].clone();
                        let suffix = if ready_list.len() > 1 {
                            format!(" (+{})", ready_list.len() - 1)
                        } else {
                            String::new()
                        };
                        UpstreamCheckState::Ready {
                            rtt_ms: best_rtt,
                            detail: format!("{best_detail}{suffix}"),
                        }
                    }
                };
                let mut guard = pool_cl.inner.write().await;
                guard.upstream_state = res;
                recompute_active_label(&mut guard);
            })
        };

        let local_vpn_handle = {
            let pool_cl = Arc::clone(self);
            let tls = self.tls_connector.clone();
            tokio::spawn(async move {
                let found = if auto_detect_local {
                    detect_local_vpn_proxy(&tls, probe_host, own_port, ipv4_only).await
                } else {
                    None
                };
                let mut guard = pool_cl.inner.write().await;
                guard.detected_local_proxy = found;
                recompute_active_label(&mut guard);
            })
        };

        // 3. Probe all enabled SmartDNS/DoH/DoT providers concurrently; each publishes as soon as it finishes!
        let (defs, cached_snapshot): (Vec<(String, ProviderDef, bool)>, HashMap<String, Vec<CachedNodeEntry>>) = {
            let mut guard = self.inner.write().await;
            guard.probe_done = 0;
            guard.probe_total = guard.providers.iter().filter(|p| p.enabled).count();
            let d = guard
                .providers
                .iter()
                .map(|p| (p.def.name.clone(), p.def.clone(), p.enabled))
                .collect();
            (d, guard.cached_nodes.clone())
        };

        let mut handles = Vec::new();
        for (name, def, enabled) in defs {
            if !enabled {
                continue;
            }
            let pool_cl = Arc::clone(self);
            let client = self.http_client.clone();
            let tls = self.tls_connector.clone();
            let refs_cl = ref_map.clone();
            let cached_for_prov = cached_snapshot
                .get(&name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            handles.push(tokio::spawn(async move {
                let probe_one = |host: &'static str| {
                    let c = client.clone();
                    let t = tls.clone();
                    let d = def.clone();
                    let r = refs_cl.get(host).cloned().unwrap_or_default();
                    async move {
                        match tokio::time::timeout(
                            PER_HOST_PROBE_BUDGET,
                            probe_single_provider(&c, &t, &d, host, &r),
                        )
                        .await
                        {
                            Ok(st) => st,
                            Err(_) => ProviderState::Failed("таймаут проверки".into()),
                        }
                    }
                };
                let (s0, s1, s2, s3) = match tokio::time::timeout(PROVIDER_TOTAL_BUDGET, async {
                    tokio::join!(
                        probe_one(PROBE_GATE_HOSTS[0]),
                        probe_one(PROBE_GATE_HOSTS[1]),
                        probe_one(PROBE_GATE_HOSTS[2]),
                        probe_one(PROBE_GATE_HOSTS[3]),
                    )
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => (
                        ProviderState::Failed("таймаут проверки".into()),
                        ProviderState::Failed("таймаут проверки".into()),
                        ProviderState::Failed("таймаут проверки".into()),
                        ProviderState::Failed("таймаут проверки".into()),
                    ),
                };

                let mut host_results: Vec<(&'static str, ProviderState)> = vec![
                    (PROBE_GATE_HOSTS[0], s0),
                    (PROBE_GATE_HOSTS[1], s1),
                    (PROBE_GATE_HOSTS[2], s2),
                    (PROBE_GATE_HOSTS[3], s3),
                ];

                // Failsafe: if this provider's DNS/DoH server is blocked or down, test its last verified
                // SNI proxy IPs directly over TLS + HTTP! Survives DNS/DoH censorship seamlessly.
                let any_ready = host_results
                    .iter()
                    .any(|(_, st)| matches!(st, ProviderState::Ready { .. }));
                if !any_ready && !cached_for_prov.is_empty() {
                    for entry in &cached_for_prov {
                        let Some((_, slot_st)) = host_results
                            .iter_mut()
                            .find(|(h, _)| h.eq_ignore_ascii_case(&entry.host))
                        else {
                            continue;
                        };
                        if matches!(slot_st, ProviderState::Ready { .. }) {
                            continue;
                        }
                        let ref_slice = refs_cl
                            .get(&entry.host)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if !is_substituted_proxy_ip(entry.ip, ref_slice) {
                            continue;
                        }
                        let t0 = Instant::now();
                        if let Ok(Ok(stream)) = tokio::time::timeout(
                            TLS_PROBE_TIMEOUT,
                            TcpStream::connect((entry.ip, 443)),
                        )
                        .await
                        {
                            if tls_handshake_verify(&tls, stream, &entry.host).await.is_ok() {
                                *slot_st = ProviderState::Ready {
                                    ip: entry.ip,
                                    rtt_ms: t0.elapsed().as_millis() as u64,
                                    all_ips: vec![entry.ip],
                                    matched_host: entry.host.clone(),
                                    supported_hosts: vec![entry.host.clone()],
                                };
                            }
                        }
                    }
                }

                let mut supported_hosts: Vec<String> = Vec::new();
                let mut primary_pick: Option<(Ipv4Addr, u64, Vec<Ipv4Addr>, String)> = None;
                let mut saw_no_sub = false;
                let mut first_err: Option<ProviderState> = None;
                let mut pos_caches: Vec<(String, Vec<Ipv4Addr>)> = Vec::new();
                let mut neg_hosts: Vec<String> = Vec::new();

                for (h, st) in host_results {
                    match st {
                        ProviderState::Ready {
                            ip,
                            rtt_ms,
                            all_ips,
                            matched_host,
                            ..
                        } => {
                            supported_hosts.push(h.to_string());
                            pos_caches.push((h.to_string(), all_ips.clone()));
                            if primary_pick.is_none() {
                                primary_pick = Some((ip, rtt_ms, all_ips, matched_host));
                            }
                        }
                        ProviderState::NoSubstitution => {
                            saw_no_sub = true;
                            neg_hosts.push(h.to_string());
                        }
                        other => {
                            if first_err.is_none() {
                                first_err = Some(other);
                            }
                            neg_hosts.push(h.to_string());
                        }
                    }
                }

                let chosen = if let Some((ip, rtt_ms, all_ips, matched_host)) = primary_pick {
                    ProviderState::Ready {
                        ip,
                        rtt_ms,
                        all_ips,
                        matched_host,
                        supported_hosts,
                    }
                } else if saw_no_sub {
                    ProviderState::NoSubstitution
                } else {
                    first_err.unwrap_or_else(|| ProviderState::Failed("нет ответа".into()))
                };

                let mut guard = pool_cl.inner.write().await;
                let name_lc = name.to_ascii_lowercase();
                let expires_at = Instant::now() + HOST_CACHE_TTL;
                if let Some(slot) = guard
                    .providers
                    .iter_mut()
                    .find(|p| p.def.name.eq_ignore_ascii_case(&name))
                {
                    slot.state = chosen;
                }
                // Record negative per-host entries so partial providers (e.g. daily-only malw.link
                // or bad-cert webshift on aicode) are NEVER picked for unsupported domains.
                for nh in neg_hosts {
                    guard.host_cache.insert(
                        (name_lc.clone(), nh),
                        HostCacheEntry {
                            ips: Vec::new(),
                            expires_at,
                        },
                    );
                }
                if !pos_caches.is_empty() {
                    let mut persist_entries = Vec::new();
                    for (k_host, ips) in pos_caches {
                        if let Some(&first_ip) = ips.first() {
                            persist_entries.push(CachedNodeEntry {
                                host: k_host.clone(),
                                ip: first_ip,
                            });
                        }
                        guard.host_cache.insert(
                            (name_lc.clone(), k_host),
                            HostCacheEntry { ips, expires_at },
                        );
                    }
                    if !persist_entries.is_empty() {
                        guard.cached_nodes.insert(name_lc, persist_entries);
                    }
                }
                guard.probe_done = guard.probe_done.saturating_add(1);
                recompute_active_label(&mut guard);
            }));
        }

        let _ = upstream_handle.await;
        let _ = local_vpn_handle.await;
        for h in handles {
            let _ = h.await;
        }

        let (snapshot_to_save, need_emergency) = {
            let mut guard = self.inner.write().await;
            guard.checking = false;
            guard.probe_done = guard.probe_total;
            // Prune obsolete provider keys so last_good_nodes.json never accumulates stale names across updates.
            let known_keys: HashSet<String> = guard
                .providers
                .iter()
                .map(|p| p.def.name.to_ascii_lowercase())
                .collect();
            guard
                .cached_nodes
                .retain(|k, v| known_keys.contains(k) && !v.is_empty());
            recompute_active_label(&mut guard);
            let ready_smart = guard
                .providers
                .iter()
                .any(|p| p.enabled && matches!(p.state, ProviderState::Ready { .. }));
            let has_primary = ready_smart
                || matches!(guard.upstream_state, UpstreamCheckState::Ready { .. })
                || guard.detected_local_proxy.is_some();
            let nodes = if guard.cached_nodes.is_empty() {
                None
            } else {
                Some(guard.cached_nodes.clone())
            };
            (
                nodes,
                cfg.auto_harvest_emergency_proxies && !has_primary && guard.emergency_proxies.is_empty(),
            )
        };
        if let Some(nodes) = snapshot_to_save {
            tokio::task::spawn_blocking(move || save_last_good_nodes(&nodes));
        }
        if need_emergency {
            let _ = self.harvest_emergency_proxies(ipv4_only).await;
        }
    }

    async fn fetch_remote_feed(&self, url: &str) -> Result<ProvidersFeed, String> {
        let resp = self
            .http_client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("feed request: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("feed HTTP {}", resp.status()));
        }
        resp.json::<ProvidersFeed>()
            .await
            .map_err(|e| format!("feed parse: {e}"))
    }

    /// Returns ordered `(provider_name, substituted_ip)` candidates for a gate host across the entire pool.
    /// Honors per-host negative caching (`ips: []`) and never returns unverified `fallback_sni` IPs on cache misses.
    pub async fn resolve_candidates(&self, host: &str) -> Vec<(String, Ipv4Addr)> {
        let host_lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();

        let ordered: Vec<(ProviderDef, Option<Vec<Ipv4Addr>>)> = {
            let guard = self.inner.read().await;
            let mut list: Vec<(u8, u64, ProviderDef, Option<Vec<Ipv4Addr>>)> = Vec::new();
            for p in &guard.providers {
                if !p.enabled {
                    continue;
                }
                let cached = guard
                    .host_cache
                    .get(&(p.def.name.to_ascii_lowercase(), host_lc.clone()))
                    .filter(|e| now < e.expires_at)
                    .map(|e| e.ips.clone());
                // Skip providers explicitly recorded as NOT supporting this specific host (even if pinned!).
                if matches!(cached.as_ref(), Some(v) if v.is_empty()) {
                    continue;
                }
                let penalized = p.penalized_until.map(|t| now < t).unwrap_or(false);
                match &p.state {
                    ProviderState::Ready {
                        rtt_ms,
                        supported_hosts,
                        ..
                    } => {
                        let is_pinned = guard
                            .pinned_provider
                            .as_deref()
                            .map(|pin| pin.eq_ignore_ascii_case(&p.def.name))
                            .unwrap_or(false);
                        let full_cov = supported_hosts.len() >= 3;
                        // 0: pinned -> 1: proven -> 2: primary full (>=3/4) -> 3: primary partial
                        // -> 4: reserve full -> 5: reserve partial -> 6: untested -> 7: penalized
                        let tier = if penalized {
                            7
                        } else if is_pinned {
                            0
                        } else if p.proven {
                            1
                        } else if !p.def.reserve && full_cov {
                            2
                        } else if !p.def.reserve {
                            3
                        } else if full_cov {
                            4
                        } else {
                            5
                        };
                        list.push((tier, *rtt_ms, p.def.clone(), cached));
                    }
                    ProviderState::Untested => {
                        let tier = if penalized { 7 } else { 6 };
                        list.push((tier, 5000, p.def.clone(), cached));
                    }
                    _ => {}
                }
            }
            list.sort_by_key(|(tier, rtt, _, _)| (*tier, *rtt));
            list.into_iter().map(|(_, _, d, ips)| (d, ips)).collect()
        };

        let mut out = Vec::new();
        let mut seen_ips = HashSet::new();
        let mut need_ref_ips: Option<Vec<Ipv4Addr>> = None;

        for (def, cached_ips) in ordered {
            if let Some(ips) = cached_ips {
                for ip in ips {
                    if seen_ips.insert(ip) {
                        out.push((def.name.clone(), ip));
                    }
                }
                continue;
            }
            // Already have plenty of verified cached candidates — don't stall on live DNS/TLS lookups.
            if out.len() >= 4 {
                break;
            }
            // Live query if host isn't cached yet (e.g. extra host like cloudaicompanion or cache TTL expiry).
            let ref_vec = match &need_ref_ips {
                Some(v) => v.clone(),
                None => {
                    let existing = {
                        let guard = self.inner.read().await;
                        guard.reference_ips.get(&host_lc).cloned()
                    };
                    let v = match existing {
                        Some(v) => v,
                        None => {
                            let v = query_reference_ips(&self.http_client, &host_lc).await;
                            let mut guard = self.inner.write().await;
                            guard.reference_ips.insert(host_lc.clone(), v.clone());
                            v
                        }
                    };
                    need_ref_ips = Some(v.clone());
                    v
                }
            };

            let mut substituted: Vec<Ipv4Addr> = match query_provider_a(
                &self.http_client,
                &self.tls_connector,
                &def,
                &host_lc,
            )
            .await
            {
                Ok(ips) => ips
                    .into_iter()
                    .filter(|ip| is_substituted_proxy_ip(*ip, &ref_vec))
                    .collect(),
                Err(_) => Vec::new(),
            };
            // Never trust blind fallback_sni on an uncached host — verify real Google TLS+HTTP first!
            if substituted.is_empty() && !def.fallback_sni.is_empty() {
                for s in &def.fallback_sni {
                    let Ok(ip) = s.parse::<Ipv4Addr>() else {
                        continue;
                    };
                    if !is_substituted_proxy_ip(ip, &ref_vec) {
                        continue;
                    }
                    if let Ok(Ok(stream)) = tokio::time::timeout(
                        Duration::from_millis(2500),
                        TcpStream::connect((ip, 443)),
                    )
                    .await
                    {
                        if tls_handshake_verify(&self.tls_connector, stream, &host_lc)
                            .await
                            .is_ok()
                        {
                            substituted.push(ip);
                            break;
                        }
                    }
                }
            }
            // Cache BOTH positive and negative outcomes for this host so failed nodes aren't retried blindly.
            {
                let mut guard = self.inner.write().await;
                guard.host_cache.insert(
                    (def.name.to_ascii_lowercase(), host_lc.clone()),
                    HostCacheEntry {
                        ips: substituted.clone(),
                        expires_at: Instant::now() + HOST_CACHE_TTL,
                    },
                );
            }
            for ip in substituted {
                if seen_ips.insert(ip) {
                    out.push((def.name.clone(), ip));
                }
            }
            if out.len() >= 4 {
                break;
            }
        }
        out
    }
}

fn recompute_active_label(guard: &mut RoutePoolInner) {
    let ready_total = guard
        .providers
        .iter()
        .filter(|p| p.enabled && matches!(p.state, ProviderState::Ready { .. }))
        .count();

    if let UpstreamCheckState::Ready { rtt_ms, ref detail } = guard.upstream_state {
        guard.active_route_label = format!("Свой выход · {detail} ({rtt_ms} мс)");
    } else if let Some((name, ip, rtt)) =
        pick_best_ready(&guard.providers, guard.pinned_provider.as_deref())
    {
        let reserve = if ready_total > 1 {
            format!(" (+{} в резерве)", ready_total - 1)
        } else {
            String::new()
        };
        guard.active_route_label = format!("SmartDNS · {name} → {ip} ({rtt} мс){reserve}");
    } else if let Some(ref local) = guard.detected_local_proxy {
        guard.active_route_label = format!("Локальный VPN · {} ({} мс)", local.label, local.rtt_ms);
    } else if let Some(em) = guard.emergency_proxies.first() {
        let extra = if guard.emergency_proxies.len() > 1 {
            format!(" (+{} в резерве)", guard.emergency_proxies.len() - 1)
        } else {
            String::new()
        };
        guard.active_route_label = format!(
            "Экстр. прокси · {} ({} мс){extra}",
            em.info.label, em.info.rtt_ms
        );
    } else if guard.emergency_harvesting {
        guard.active_route_label = "Ищем открытые прокси на разных портах...".into();
    } else if let UpstreamCheckState::Failed(ref err) = guard.upstream_state {
        guard.active_route_label = format!("Свой выход недоступен: {err}");
    } else if guard.checking {
        guard.active_route_label = "Идёт проверка пула...".into();
    } else {
        guard.active_route_label = "Пул без подмены (активен VPN или нужен свой прокси)".into();
    }
}

fn pick_best_ready(
    providers: &[ProviderRuntime],
    pinned: Option<&str>,
) -> Option<(String, Ipv4Addr, u64)> {
    let now = Instant::now();
    providers
        .iter()
        .filter(|p| p.enabled)
        .filter_map(|p| match &p.state {
            ProviderState::Ready {
                ip,
                rtt_ms,
                supported_hosts,
                ..
            } => {
                let penalized = p.penalized_until.map(|t| now < t).unwrap_or(false);
                let is_pinned = pinned
                    .map(|pin| pin.eq_ignore_ascii_case(&p.def.name))
                    .unwrap_or(false);
                let full_cov = supported_hosts.len() >= 3;
                let tier = if penalized {
                    6u8
                } else if is_pinned {
                    0u8
                } else if p.proven {
                    1u8
                } else if !p.def.reserve && full_cov {
                    2u8
                } else if !p.def.reserve {
                    3u8
                } else if full_cov {
                    4u8
                } else {
                    5u8
                };
                Some((tier, *rtt_ms, p.def.name.clone(), *ip))
            }
            _ => None,
        })
        .min_by_key(|(tier, rtt, _, _)| (*tier, *rtt))
        .map(|(_, rtt, name, ip)| (name, ip, rtt))
}

fn build_provider_list(cfg: &AppConfig, feed: &ProvidersFeed) -> Vec<ProviderRuntime> {
    let mut defs = builtin_providers();
    for ext in &feed.providers {
        if let Some(slot) = defs
            .iter_mut()
            .find(|d| d.name.eq_ignore_ascii_case(&ext.name))
        {
            *slot = ext.clone();
        } else {
            defs.push(ext.clone());
        }
    }

    // Parse user-defined SmartDNS entries: https://... (DoH), tls://... (DoT), or IPv4[:port] (UDP)
    for (idx, token) in cfg
        .custom_dns
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if let Some(sni_raw) = token.strip_prefix("sni://") {
            let ip_part = sni_raw.split(':').next().unwrap_or("").trim();
            if ip_part.parse::<Ipv4Addr>().is_ok() {
                defs.push(ProviderDef {
                    name: format!("Свой SNI ({ip_part})"),
                    doh: None,
                    doh_addrs: Vec::new(),
                    dot: None,
                    udp: Vec::new(),
                    fallback_sni: vec![ip_part.to_string()],
                    reserve: false,
                    note: token.to_string(),
                });
            }
        } else if token.starts_with("https://") {
            defs.push(ProviderDef {
                name: format!("Свой DoH #{}", idx + 1),
                doh: Some(token.to_string()),
                doh_addrs: Vec::new(),
                dot: None,
                udp: Vec::new(),
                fallback_sni: Vec::new(),
                reserve: false,
                note: token.to_string(),
            });
        } else if let Some(dot_spec) = token
            .strip_prefix("tls://")
            .or_else(|| token.strip_prefix("dot://"))
        {
            let clean = dot_spec.trim_end_matches('/');
            let endpoint = if clean.contains(':') {
                clean.to_string()
            } else {
                format!("{clean}:853")
            };
            defs.push(ProviderDef {
                name: format!("Свой DoT ({clean})"),
                doh: None,
                doh_addrs: Vec::new(),
                dot: Some(endpoint),
                udp: Vec::new(),
                fallback_sni: Vec::new(),
                reserve: false,
                note: token.to_string(),
            });
        } else {
            let addr = if token.contains(':') {
                token.to_string()
            } else {
                format!("{token}:53")
            };
            if addr.parse::<SocketAddr>().is_ok() {
                defs.push(ProviderDef {
                    name: format!("Свой DNS ({token})"),
                    doh: None,
                    doh_addrs: Vec::new(),
                    dot: None,
                    udp: vec![addr],
                    fallback_sni: Vec::new(),
                    reserve: false,
                    note: "Пользовательский UDP DNS".into(),
                });
            }
        }
    }

    defs.into_iter()
        .map(|def| {
            let enabled = !cfg.is_provider_disabled(&def.name);
            ProviderRuntime {
                def,
                enabled,
                state: ProviderState::Untested,
                proven: false,
                penalized_until: None,
                penalty_strikes: 0,
                zero_byte_drops: 0,
            }
        })
        .collect()
}

fn feed_cache_path() -> std::path::PathBuf {
    AppConfig::config_dir().join("providers_cache.json")
}

fn load_cached_feed() -> ProvidersFeed {
    let Ok(raw) = fs::read_to_string(feed_cache_path()) else {
        return ProvidersFeed {
            providers: Vec::new(),
        };
    };
    serde_json::from_str(&raw).unwrap_or(ProvidersFeed {
        providers: Vec::new(),
    })
}

fn save_cached_feed(feed: &ProvidersFeed) {
    let dir = AppConfig::config_dir();
    let _ = fs::create_dir_all(&dir);
    if let Ok(json) = serde_json::to_string_pretty(feed) {
        let _ = fs::write(feed_cache_path(), json);
    }
}

fn last_good_nodes_path() -> std::path::PathBuf {
    AppConfig::config_dir().join("last_good_nodes.json")
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_last_good_nodes() -> HashMap<String, Vec<CachedNodeEntry>> {
    let Ok(raw) = fs::read_to_string(last_good_nodes_path()) else {
        return HashMap::new();
    };
    let Ok(cache) = serde_json::from_str::<LastGoodNodesCache>(&raw) else {
        return HashMap::new();
    };
    // Expire cached SNI IPs after 72 hours
    let now = unix_now_secs();
    if now.saturating_sub(cache.saved_unix) > 72 * 3600 {
        return HashMap::new();
    }
    cache.nodes
}

fn save_last_good_nodes(nodes: &HashMap<String, Vec<CachedNodeEntry>>) {
    let dir = AppConfig::config_dir();
    let _ = fs::create_dir_all(&dir);
    let cache = LastGoodNodesCache {
        saved_unix: unix_now_secs(),
        nodes: nodes.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&cache) {
        let _ = fs::write(last_good_nodes_path(), json);
    }
}

pub fn is_usable_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_documentation()
}

/// Filters well-known Google Frontend / Edge IPv4 blocks so a non-substituting resolver
/// that returns a different genuine Google PoP is never mistaken for a SmartDNS SNI proxy.
pub fn is_google_native_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    (a == 142 && (b == 250 || b == 251)) // 142.250.0.0/15
        || (a == 172 && (b == 217 || b == 253)) // 172.217.0.0/16, 172.253.0.0/16
        || (a == 173 && b == 194) // 173.194.0.0/16
        || (a == 74 && b == 125) // 74.125.0.0/16
        || (a == 216 && b == 58 && c >= 192) // 216.58.192.0/19
        || (a == 216 && b == 239 && (32..64).contains(&c)) // 216.239.32.0/19
        || (a == 64 && b == 233 && (160..192).contains(&c)) // 64.233.160.0/19
        || (a == 108 && b == 177 && c < 128) // 108.177.0.0/17
        || (a == 209 && b == 85 && c >= 128) // 209.85.128.0/17
}

pub fn is_substituted_proxy_ip(ip: Ipv4Addr, ref_ips: &[Ipv4Addr]) -> bool {
    if !is_usable_public_ipv4(ip) || is_google_native_ipv4(ip) {
        return false;
    }
    let o = ip.octets();
    // Reject same /24 as any reference native Google IP returned by 8.8.8.8 / 1.1.1.1 / 9.9.9.9
    !ref_ips.iter().any(|r| {
        let ro = r.octets();
        ro[0] == o[0] && ro[1] == o[1] && ro[2] == o[2]
    })
}

async fn probe_single_provider(
    client: &reqwest::Client,
    tls: &TlsConnector,
    def: &ProviderDef,
    host: &str,
    ref_ips: &[Ipv4Addr],
) -> ProviderState {
    let mut dns_err: Option<String> = None;
    let mut substituted: Vec<Ipv4Addr> = Vec::new();

    match query_provider_a(client, tls, def, host).await {
        Ok(v) if !v.is_empty() => {
            for ip in v {
                if is_substituted_proxy_ip(ip, ref_ips) && !substituted.contains(&ip) {
                    substituted.push(ip);
                }
            }
        }
        Ok(_) => dns_err = Some("пустой DNS-ответ".into()),
        Err(e) => dns_err = Some(e),
    }

    // Append verified direct SNI gateway IPs as fallback if DNS/DoH was blocked or omitted this host
    for s in &def.fallback_sni {
        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            if is_substituted_proxy_ip(ip, ref_ips) && !substituted.contains(&ip) {
                substituted.push(ip);
            }
        }
    }

    if substituted.is_empty() {
        return match dns_err {
            Some(e) => ProviderState::Failed(e),
            None => ProviderState::NoSubstitution,
        };
    }

    let mut last_err = String::new();
    for &ip in &substituted {
        let t0 = Instant::now();
        match tokio::time::timeout(TLS_PROBE_TIMEOUT, TcpStream::connect((ip, 443))).await {
            Ok(Ok(stream)) => match tls_handshake_verify(tls, stream, host).await {
                Ok(()) => {
                    // Store only the TLS+HTTP-verified IP so blackholed sibling IPs
                    // are never dialed by the proxy.
                    return ProviderState::Ready {
                        ip,
                        rtt_ms: t0.elapsed().as_millis() as u64,
                        all_ips: vec![ip],
                        matched_host: host.to_string(),
                        supported_hosts: vec![host.to_string()],
                    };
                }
                Err(e) => last_err = format!("TLS {ip}: {e}"),
            },
            Ok(Err(e)) => last_err = format!("TCP {ip}: {e}"),
            Err(_) => last_err = format!("таймаут {ip}"),
        }
    }
    ProviderState::Failed(last_err)
}

/// Verifies both a valid Google TLS certificate AND a real HTTP response header inside TLS
/// so ISP DPI / TSPU nodes that allow ClientHello/ServerHello but drop/hang HTTP payloads are rejected.
pub async fn tls_handshake_verify<S>(
    tls: &TlsConnector,
    stream: S,
    host: &str,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "невалидный SNI".to_string())?;
    let mut tls_stream = tokio::time::timeout(TLS_PROBE_TIMEOUT, tls.connect(server_name, stream))
        .await
        .map_err(|_| "таймаут TLS".to_string())?
        .map_err(|e| format!("{e}"))?;

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AgyLink-Probe/1.0\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(TLS_PROBE_TIMEOUT, tls_stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "таймаут HTTP-запроса".to_string())?
        .map_err(|e| format!("HTTP write: {e}"))?;

    let mut head = [0u8; 64];
    let n = tokio::time::timeout(TLS_PROBE_TIMEOUT, tls_stream.read(&mut head))
        .await
        .map_err(|_| "таймаут HTTP-ответа (возможен DPI)".to_string())?
        .map_err(|e| format!("HTTP read: {e}"))?;
    if n < 5 || !head[..n].starts_with(b"HTTP/") {
        return Err("некорректный HTTP-ответ внутри TLS".into());
    }
    Ok(())
}

/// Fast non-intrusive detector for running local VPN/proxy clients on `127.0.0.1`
/// (Windows system proxy, env proxy, v2rayN, Nekoray, NekoBox, Hiddify, Clash/Mihomo,
/// Cloudflare WARP, Shadowsocks/Outline, Privoxy, Psiphon, v2rayA, Tor / Tor Browser).
/// Closed loopback ports fail in <1ms; open ports are verified with full TLS+HTTP to Google AI.
async fn detect_local_vpn_proxy(
    tls: &TlsConnector,
    probe_host: &str,
    own_port: u16,
    ipv4_only: bool,
) -> Option<DetectedLocalProxy> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut push_cand = |label: &str, url: String| {
        let key = url.trim().to_ascii_lowercase();
        if !key.is_empty() && seen_urls.insert(key) {
            candidates.push((label.to_string(), url));
        }
    };

    if let Some(sys_raw) = tokio::task::spawn_blocking(crate::win_env::get_windows_system_proxy)
        .await
        .ok()
        .flatten()
    {
        let url = if sys_raw.contains("://") {
            sys_raw
        } else {
            format!("http://{sys_raw}")
        };
        push_cand("Системный прокси", url);
    }
    for env_key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let url = if trimmed.contains("://") {
                    trimmed.to_string()
                } else {
                    format!("http://{trimmed}")
                };
                push_cand("Прокси среды", url);
            }
        }
    }
    for (label, url) in [
        ("v2rayN / Nekobox", "socks5h://127.0.0.1:10808"),
        ("v2rayN HTTP", "http://127.0.0.1:10809"),
        ("Nekoray / Sing-box", "socks5h://127.0.0.1:2080"),
        ("Sing-box HTTP", "http://127.0.0.1:2081"),
        ("Hiddify", "socks5h://127.0.0.1:12334"),
        ("Clash / Mihomo", "http://127.0.0.1:7890"),
        ("Clash SOCKS", "socks5h://127.0.0.1:7891"),
        ("Mihomo Mixed", "http://127.0.0.1:7893"),
        ("Clash Verge", "http://127.0.0.1:7897"),
        ("Cloudflare WARP", "socks5h://127.0.0.1:40000"),
        ("Shadowsocks / Outline", "socks5h://127.0.0.1:1080"),
        ("Outline HTTP", "http://127.0.0.1:1081"),
        ("Local SOCKS", "socks5h://127.0.0.1:10810"),
        ("VPN SOCKS", "socks5h://127.0.0.1:2334"),
        ("v2rayA SOCKS", "socks5h://127.0.0.1:20170"),
        ("v2rayA HTTP", "http://127.0.0.1:20171"),
        ("Privoxy", "http://127.0.0.1:8118"),
        ("Local HTTP :8080", "http://127.0.0.1:8080"),
        ("Local HTTP :8888", "http://127.0.0.1:8888"),
        ("Tor", "socks5h://127.0.0.1:9050"),
        ("Tor Browser", "socks5h://127.0.0.1:9150"),
    ] {
        push_cand(label, url.into());
    }

    let mut handles = Vec::new();
    for (label, url) in candidates {
        let Ok(spec) = crate::proxy::parse_upstream(&url) else {
            continue;
        };
        if spec.port == own_port
            && (spec.host == "127.0.0.1" || spec.host.eq_ignore_ascii_case("localhost"))
        {
            continue;
        }
        let tls_cl = tls.clone();
        let host_s = probe_host.to_string();
        handles.push(tokio::spawn(async move {
            // Fast port liveness check on loopback (180ms max, closed ports fail immediately)
            if spec.host == "127.0.0.1" || spec.host.eq_ignore_ascii_case("localhost") {
                if tokio::time::timeout(
                    Duration::from_millis(180),
                    TcpStream::connect(("127.0.0.1", spec.port)),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
                {
                    return None;
                }
            }
            let t0 = Instant::now();
            let stream = crate::proxy::dial_via_upstream(
                &spec,
                &host_s,
                443,
                Duration::from_secs(3),
                ipv4_only,
            )
            .await
            .ok()?;
            tls_handshake_verify(&tls_cl, stream, &host_s).await.ok()?;
            Some(DetectedLocalProxy {
                label,
                url,
                spec,
                rtt_ms: t0.elapsed().as_millis() as u64,
            })
        }));
    }

    let mut best: Option<DetectedLocalProxy> = None;
    for h in handles {
        if let Ok(Some(item)) = h.await {
            if best
                .as_ref()
                .map(|b| item.rtt_ms < b.rtt_ms)
                .unwrap_or(true)
            {
                best = Some(item);
            }
        }
    }
    best
}

#[derive(Debug, Deserialize)]
struct MonosansCountry {
    #[serde(default)]
    iso_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MonosansGeo {
    #[serde(default)]
    country: Option<MonosansCountry>,
}

#[derive(Debug, Deserialize)]
struct MonosansProxyItem {
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    timeout: f64,
    #[serde(default)]
    geolocation: Option<MonosansGeo>,
}

fn is_blocked_proxy_country(cc: &str) -> bool {
    matches!(
        cc.to_ascii_uppercase().as_str(),
        "" | "RU" | "BY" | "CN" | "IR" | "KP" | "CU" | "SY" | "HK" | "MO"
    )
}

const MONOSANS_PROXY_JSON_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
    "https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies.json",
];
const PROXIFLY_SOCKS5_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
];
const PROXIFLY_HTTP_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
];

/// Tier-4 multi-port public proxy harvester: fetches hourly-checked open HTTP/SOCKS5/SOCKS4a proxies
/// on diverse ports (`80`, `3128`, `8080`, `8007`, `1080`, `10996`, `40011`, ...) via GitHub Raw with
/// `cdn.jsdelivr.net` mirror fallbacks, and verifies each one end-to-end with Google TLS + HTTP.
async fn harvest_public_proxies_verified(
    client: &reqwest::Client,
    tls: &TlsConnector,
    probe_host: &str,
    ipv4_only: bool,
) -> Vec<EmergencyProxyEntry> {
    let mut candidates: Vec<(f64, String, String)> = Vec::new(); // (score_timeout, url, country)

    // Source 1: monosans hourly-tested JSON with country codes & latency (raw GitHub + jsDelivr mirror)
    for src_url in MONOSANS_PROXY_JSON_URLS {
        if let Ok(Ok(resp)) =
            tokio::time::timeout(Duration::from_secs(6), client.get(*src_url).send()).await
        {
            if resp.status().is_success() {
                if let Ok(items) = resp.json::<Vec<MonosansProxyItem>>().await {
                    for item in items {
                        if item.host.is_empty() || item.port == 0 {
                            continue;
                        }
                        let cc = item
                            .geolocation
                            .and_then(|g| g.country)
                            .and_then(|c| c.iso_code)
                            .unwrap_or_default();
                        if is_blocked_proxy_country(&cc) {
                            continue;
                        }
                        let scheme = match item.protocol.to_ascii_lowercase().as_str() {
                            "http" => "http",
                            "socks5" => "socks5h",
                            "socks4" => "socks4a",
                            _ => continue,
                        };
                        let url = format!("{scheme}://{}:{}", item.host, item.port);
                        let score = if item.timeout > 0.0 { item.timeout } else { 5.0 };
                        candidates.push((score, url, cc));
                    }
                    if !candidates.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    // Source 2 fallback: proxifly raw protocol lists (+ jsDelivr mirrors) if monosans was empty/unreachable
    if candidates.is_empty() {
        for (url_mirrors, default_scheme) in [
            (PROXIFLY_SOCKS5_URLS, "socks5h"),
            (PROXIFLY_HTTP_URLS, "http"),
        ] {
            for url_src in url_mirrors {
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(Duration::from_secs(5), client.get(*url_src).send()).await
                {
                    if resp.status().is_success() {
                        if let Ok(text) = resp.text().await {
                            let before = candidates.len();
                            for line in text.lines().take(35) {
                                let s = line.trim();
                                if s.is_empty() {
                                    continue;
                                }
                                let normalized = if s.contains("://") {
                                    s.replace("socks5://", "socks5h://")
                                } else {
                                    format!("{default_scheme}://{s}")
                                };
                                candidates.push((3.0, normalized, "??".into()));
                            }
                            if candidates.len() > before {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    candidates.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    // Prefer a mix of diverse ports & protocols (up to 48 fastest entries)
    candidates.truncate(48);

    let mut set: tokio::task::JoinSet<Option<EmergencyProxyEntry>> = tokio::task::JoinSet::new();
    for (_, url, cc) in candidates {
        let Ok(spec) = crate::proxy::parse_upstream(&url) else {
            continue;
        };
        let tls_cl = tls.clone();
        let host_s = probe_host.to_string();
        set.spawn(async move {
            let t0 = Instant::now();
            let stream = crate::proxy::dial_via_upstream(
                &spec,
                &host_s,
                443,
                Duration::from_millis(2800),
                ipv4_only,
            )
            .await
            .ok()?;
            tls_handshake_verify(&tls_cl, stream, &host_s).await.ok()?;
            let rtt_ms = t0.elapsed().as_millis() as u64;
            let scheme_tag = match spec.scheme {
                crate::proxy::UpstreamScheme::Http => "HTTP",
                crate::proxy::UpstreamScheme::Https => "HTTPS",
                crate::proxy::UpstreamScheme::Socks5 => "SOCKS5",
                crate::proxy::UpstreamScheme::Socks4 => "SOCKS4a",
                crate::proxy::UpstreamScheme::SniDirect => "SNI",
            };
            let label = format!("{scheme_tag} [{cc}] {}:{}", spec.host, spec.port);
            Some(EmergencyProxyEntry {
                info: EmergencyProxyInfo {
                    label,
                    url,
                    country: cc,
                    rtt_ms,
                },
                spec,
                penalized_until: None,
            })
        });
    }

    let mut live: Vec<EmergencyProxyEntry> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(7);
    while live.len() < 6 {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, set.join_next()).await {
            Ok(Some(Ok(Some(entry)))) => live.push(entry),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    live.sort_by_key(|e| e.info.rtt_ms);
    live
}

/// Queries a provider preferring encrypted transports first (DoH -> DoT -> UDP:53)
/// so transparent UDP:53 hijacking on routers/tunnels cannot mask SmartDNS substitution.
async fn query_provider_a(
    client: &reqwest::Client,
    tls: &TlsConnector,
    def: &ProviderDef,
    host: &str,
) -> Result<Vec<Ipv4Addr>, String> {
    let mut last_err = String::from("нет эндпоинтов");

    // 1. DoH (HTTPS / HTTP2)
    if let Some(doh_url) = &def.doh {
        if !def.doh_addrs.is_empty() {
            if let Some((doh_host, doh_port)) = extract_https_host_port(doh_url) {
                for addr_s in &def.doh_addrs {
                    let Ok(ip) = addr_s.parse::<Ipv4Addr>() else {
                        continue;
                    };
                    let pinned = reqwest::Client::builder()
                        .use_rustls_tls()
                        .connect_timeout(Duration::from_millis(2000))
                        .timeout(Duration::from_millis(3200))
                        .no_proxy()
                        .resolve(&doh_host, SocketAddr::new(IpAddr::V4(ip), doh_port))
                        .build();
                    if let Ok(pinned_client) = pinned {
                        match query_doh_a(&pinned_client, doh_url, host).await {
                            Ok(ips) if !ips.is_empty() => return Ok(ips),
                            Ok(_) => last_err = format!("{ip}: пустой DoH-ответ"),
                            Err(e) => last_err = format!("{ip}: {e}"),
                        }
                    }
                }
            }
        }
        match query_doh_a(client, doh_url, host).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => {
                if last_err == "нет эндпоинтов" {
                    last_err = "пустой DoH-ответ".into();
                }
            }
            Err(e) => {
                if last_err == "нет эндпоинтов" {
                    last_err = e;
                }
            }
        }
    }

    // 2. DoT (DNS-over-TLS, RFC 7858)
    if let Some(dot_spec) = &def.dot {
        match query_dot_a(tls, dot_spec, host).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => {
                if last_err == "нет эндпоинтов" {
                    last_err = "пустой DoT-ответ".into();
                }
            }
            Err(e) => {
                if last_err == "нет эндпоинтов" {
                    last_err = e;
                }
            }
        }
    }

    // 3. Plain UDP:53 fallback
    for udp_spec in &def.udp {
        if let Ok(addr) = udp_spec.parse::<SocketAddr>() {
            match query_udp_a(host, addr).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => last_err = "пустой UDP-ответ".into(),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

fn extract_https_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    if host.is_empty() {
        None
    } else {
        Some((host.to_string(), port))
    }
}

async fn query_reference_ips(client: &reqwest::Client, host: &str) -> Vec<Ipv4Addr> {
    let mut out = HashSet::new();
    let mut tasks = Vec::new();
    for spec in REFERENCE_DNS_V4 {
        if let Ok(addr) = spec.parse::<SocketAddr>() {
            let h = host.to_string();
            tasks.push(tokio::spawn(async move { query_udp_a(&h, addr).await }));
        }
    }
    for t in tasks {
        if let Ok(Ok(ips)) = t.await {
            for ip in ips {
                if is_usable_public_ipv4(ip) {
                    out.insert(ip);
                }
            }
        }
    }
    // Encrypted DoH fallback if ISP blocks/drops plain UDP:53 to public DNS resolvers
    if out.is_empty() {
        for (url, doh_host, ip) in [
            (
                "https://common.dot.dns.yandex.net/dns-query",
                "common.dot.dns.yandex.net",
                Ipv4Addr::new(77, 88, 8, 8),
            ),
            (
                "https://dns.google/dns-query",
                "dns.google",
                Ipv4Addr::new(8, 8, 8, 8),
            ),
        ] {
            let pinned = reqwest::Client::builder()
                .use_rustls_tls()
                .connect_timeout(Duration::from_millis(2000))
                .timeout(Duration::from_millis(3000))
                .no_proxy()
                .resolve(doh_host, SocketAddr::new(IpAddr::V4(ip), 443))
                .build();
            let c_ref = pinned.as_ref().unwrap_or(client);
            if let Ok(ips) = query_doh_a(c_ref, url, host).await {
                for v4 in ips {
                    if is_usable_public_ipv4(v4) {
                        out.insert(v4);
                    }
                }
                if !out.is_empty() {
                    break;
                }
            }
        }
    }
    if out.is_empty() {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, 443))).await
        {
            for sa in addrs {
                if let IpAddr::V4(v4) = sa.ip() {
                    if is_usable_public_ipv4(v4) {
                        out.insert(v4);
                    }
                }
            }
        }
    }
    let mut v: Vec<Ipv4Addr> = out.into_iter().collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// Minimal RFC 1035 / RFC 8484 (DoH) / RFC 7858 (DoT) DNS-A wire codec
// ---------------------------------------------------------------------------

pub fn build_dns_a_query(host: &str, txid: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);

    let clean = host.trim().trim_end_matches('.');
    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("invalid DNS label: {label}"));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while off < pkt.len() {
        let len = pkt[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err("truncated DNS pointer".into());
            }
            return Ok(off + 2);
        }
        off = off
            .checked_add(1 + len as usize)
            .ok_or("DNS offset overflow")?;
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name loop".into());
        }
    }
    Err("truncated DNS name".into())
}

pub fn parse_dns_a_response(pkt: &[u8], expected_txid: Option<u16>) -> Result<Vec<Ipv4Addr>, String> {
    if pkt.len() < 12 {
        return Err("short DNS response".into());
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if let Some(exp) = expected_txid {
        if txid != exp {
            return Err("DNS txid mismatch".into());
        }
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS RCODE={rcode}"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4).ok_or("DNS question overflow")?;
        if off > pkt.len() {
            return Err("truncated DNS question".into());
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return Err("truncated DNS answer".into());
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return Err("truncated DNS rdata".into());
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        }
        off += rdlen;
    }
    Ok(ips)
}

async fn query_doh_a(
    client: &reqwest::Client,
    url: &str,
    host: &str,
) -> Result<Vec<Ipv4Addr>, String> {
    let query = build_dns_a_query(host, 0)?;
    let resp = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query)
        .send()
        .await
        .map_err(|e| format!("DoH: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("DoH HTTP {}", resp.status().as_u16()));
    }
    let body = resp.bytes().await.map_err(|e| format!("DoH read: {e}"))?;
    parse_dns_a_response(&body, None)
}

async fn query_dot_a(
    tls: &TlsConnector,
    dot_spec: &str,
    host: &str,
) -> Result<Vec<Ipv4Addr>, String> {
    let (dot_host, dot_port) = crate::proxy::parse_host_port(dot_spec, 853)?;
    let tcp = tokio::time::timeout(DNS_TIMEOUT, TcpStream::connect((dot_host.as_str(), dot_port)))
        .await
        .map_err(|_| "DoT таймаут TCP".to_string())?
        .map_err(|e| format!("DoT TCP: {e}"))?;
    let sni = tokio_rustls::rustls::pki_types::ServerName::try_from(dot_host)
        .map_err(|_| "DoT невалидный SNI".to_string())?;
    let mut stream = tokio::time::timeout(DNS_TIMEOUT, tls.connect(sni, tcp))
        .await
        .map_err(|_| "DoT таймаут TLS".to_string())?
        .map_err(|e| format!("DoT TLS: {e}"))?;

    let txid = 0x4242u16;
    let query = build_dns_a_query(host, txid)?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    tokio::time::timeout(DNS_TIMEOUT, stream.write_all(&framed))
        .await
        .map_err(|_| "DoT таймаут записи".to_string())?
        .map_err(|e| format!("DoT write: {e}"))?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(DNS_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "DoT таймаут ответа".to_string())?
        .map_err(|e| format!("DoT read len: {e}"))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if resp_len < 12 || resp_len > 4096 {
        return Err(format!("DoT странный размер ответа ({resp_len})"));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(DNS_TIMEOUT, stream.read_exact(&mut resp))
        .await
        .map_err(|_| "DoT таймаут тела".to_string())?
        .map_err(|e| format!("DoT read body: {e}"))?;
    parse_dns_a_response(&resp, Some(txid))
}

async fn query_udp_a(host: &str, server: SocketAddr) -> Result<Vec<Ipv4Addr>, String> {
    let txid = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u16)
        ^ 0xA55A;
    let query = build_dns_a_query(host, txid)?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind: {e}"))?;
    sock.send_to(&query, server)
        .await
        .map_err(|e| format!("UDP send: {e}"))?;
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(DNS_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| "UDP таймаут".to_string())?
        .map_err(|e| format!("UDP recv: {e}"))?;
    parse_dns_a_response(&buf[..n], Some(txid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_a_codec_roundtrip() {
        let q = build_dns_a_query("cloudcode-pa.googleapis.com", 0x1234).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&q[12..]);
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);

        let ips = parse_dns_a_response(&resp, Some(0x1234)).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    #[test]
    fn rejects_google_native_ranges_and_same_slash24_as_substitution() {
        let refs = vec![Ipv4Addr::new(172, 217, 112, 4)];
        assert!(!is_substituted_proxy_ip(Ipv4Addr::new(172, 217, 119, 4), &refs));
        assert!(!is_substituted_proxy_ip(Ipv4Addr::new(142, 250, 74, 10), &refs));
        assert!(!is_substituted_proxy_ip(Ipv4Addr::new(142, 251, 36, 10), &refs));
        assert!(!is_substituted_proxy_ip(Ipv4Addr::new(216, 58, 210, 14), &refs));
        assert!(!is_substituted_proxy_ip(Ipv4Addr::new(127, 0, 0, 1), &refs));
        assert!(is_substituted_proxy_ip(Ipv4Addr::new(48, 102, 233, 174), &refs));
    }

    #[test]
    fn parses_custom_doh_dot_and_udp_entries() {
        let mut cfg = AppConfig::default();
        cfg.custom_dns =
            "https://dns.example.com/dns-query, tls://dot.example.org, 1.2.3.4, sni://5.6.7.8".into();
        let list = build_provider_list(&cfg, &ProvidersFeed { providers: vec![] });
        assert!(list.iter().any(|p| p.def.doh.as_deref() == Some("https://dns.example.com/dns-query")));
        assert!(list.iter().any(|p| p.def.dot.as_deref() == Some("dot.example.org:853")));
        assert!(list.iter().any(|p| p.def.udp.iter().any(|u| u == "1.2.3.4:53")));
        assert!(list.iter().any(|p| p.def.fallback_sni.iter().any(|s| s == "5.6.7.8")));
    }

    #[tokio::test]
    async fn rotate_and_clear_penalties_switches_to_backup_and_restores() {
        let cfg = AppConfig::default();
        let pool = RoutePool::new(&cfg);
        let all_four: Vec<String> = PROBE_GATE_HOSTS.iter().map(|s| (*s).to_string()).collect();
        {
            let mut guard = pool.inner.write().await;
            for p in &mut guard.providers {
                if p.def.name == "pereval-3" {
                    p.state = ProviderState::Ready {
                        ip: Ipv4Addr::new(144, 31, 159, 147),
                        rtt_ms: 120,
                        all_ips: vec![Ipv4Addr::new(144, 31, 159, 147)],
                        matched_host: CORE_GATE_HOSTS[0].into(),
                        supported_hosts: all_four.clone(),
                    };
                } else if p.def.name == "pereval-1" {
                    p.state = ProviderState::Ready {
                        ip: Ipv4Addr::new(45, 91, 138, 24),
                        rtt_ms: 210,
                        all_ips: vec![Ipv4Addr::new(45, 91, 138, 24)],
                        matched_host: CORE_GATE_HOSTS[0].into(),
                        supported_hosts: all_four.clone(),
                    };
                } else if p.def.name == "malw.link" {
                    // Faster reserve daily-only node MUST rank behind slower clean primary 4/4 nodes.
                    p.state = ProviderState::Ready {
                        ip: Ipv4Addr::new(48, 102, 233, 174),
                        rtt_ms: 60,
                        all_ips: vec![Ipv4Addr::new(48, 102, 233, 174)],
                        matched_host: CORE_GATE_HOSTS[1].into(),
                        supported_hosts: vec![CORE_GATE_HOSTS[1].into()],
                    };
                }
            }
            recompute_active_label(&mut guard);
        }

        let snap0 = pool.snapshot().await;
        assert_eq!(snap0.active_provider.as_ref().map(|x| x.0.as_str()), Some("pereval-3"));

        let rotated = pool.rotate_active_provider().await;
        assert_eq!(rotated, Some(("pereval-3".into(), Some("pereval-1".into()))));

        let snap1 = pool.snapshot().await;
        assert_eq!(snap1.active_provider.as_ref().map(|x| x.0.as_str()), Some("pereval-1"));

        let cleared = pool.clear_all_penalties().await;
        assert_eq!(cleared, 1);

        let snap2 = pool.snapshot().await;
        assert_eq!(snap2.active_provider.as_ref().map(|x| x.0.as_str()), Some("pereval-3"));

        let pinned = pool.pin_provider("pereval-1").await;
        assert_eq!(pinned, Some((Some("pereval-3".into()), "pereval-1".into())));
        let snap3 = pool.snapshot().await;
        assert_eq!(snap3.active_provider.as_ref().map(|x| x.0.as_str()), Some("pereval-1"));

        // Two consecutive 0-byte DPI/RST tunnel drops automatically sideline the pinned node to backup
        assert!(!pool.record_tunnel_outcome("pereval-1", 350, 0).await);
        assert!(pool.record_tunnel_outcome("pereval-1", 350, 0).await);
        let snap4 = pool.snapshot().await;
        assert_eq!(snap4.active_provider.as_ref().map(|x| x.0.as_str()), Some("pereval-3"));
    }

    #[tokio::test]
    async fn negative_host_cache_excludes_partial_provider_from_unsupported_hosts() {
        let cfg = AppConfig::default();
        let pool = RoutePool::new(&cfg);
        let exp = Instant::now() + Duration::from_secs(120);
        let all_four: Vec<String> = PROBE_GATE_HOSTS.iter().map(|s| (*s).to_string()).collect();
        {
            let mut guard = pool.inner.write().await;
            guard.host_cache.clear();
            for p in &mut guard.providers {
                p.enabled = false;
                if p.def.name == "malw.link" {
                    p.enabled = true;
                    p.state = ProviderState::Ready {
                        ip: Ipv4Addr::new(48, 102, 233, 174),
                        rtt_ms: 80,
                        all_ips: vec![Ipv4Addr::new(48, 102, 233, 174)],
                        matched_host: "daily-cloudcode-pa.googleapis.com".into(),
                        supported_hosts: vec!["daily-cloudcode-pa.googleapis.com".into()],
                    };
                } else if p.def.name == "pereval-3" {
                    p.enabled = true;
                    p.state = ProviderState::Ready {
                        ip: Ipv4Addr::new(144, 31, 159, 147),
                        rtt_ms: 250,
                        all_ips: vec![Ipv4Addr::new(144, 31, 159, 147)],
                        matched_host: "cloudcode-pa.googleapis.com".into(),
                        supported_hosts: all_four.clone(),
                    };
                }
            }
            guard.host_cache.insert(
                ("malw.link".into(), "daily-cloudcode-pa.googleapis.com".into()),
                HostCacheEntry {
                    ips: vec![Ipv4Addr::new(48, 102, 233, 174)],
                    expires_at: exp,
                },
            );
            for neg in ["cloudcode-pa.googleapis.com", "aicode.googleapis.com"] {
                guard.host_cache.insert(
                    ("malw.link".into(), neg.into()),
                    HostCacheEntry {
                        ips: Vec::new(),
                        expires_at: exp,
                    },
                );
            }
            for h in [
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "aicode.googleapis.com",
            ] {
                guard.host_cache.insert(
                    ("pereval-3".into(), h.into()),
                    HostCacheEntry {
                        ips: vec![Ipv4Addr::new(144, 31, 159, 147)],
                        expires_at: exp,
                    },
                );
            }
        }

        // Even if the user pins a daily-only provider, unsupported hosts MUST bypass it cleanly!
        let _ = pool.pin_provider("malw.link").await;

        let daily_cands = pool.resolve_candidates("daily-cloudcode-pa.googleapis.com").await;
        assert_eq!(daily_cands[0].0, "malw.link");
        assert_eq!(daily_cands[1].0, "pereval-3");

        let aicode_cands = pool.resolve_candidates("aicode.googleapis.com").await;
        assert_eq!(aicode_cands, vec![("pereval-3".into(), Ipv4Addr::new(144, 31, 159, 147))]);

        let main_cands = pool.resolve_candidates("cloudcode-pa.googleapis.com").await;
        assert_eq!(main_cands, vec![("pereval-3".into(), Ipv4Addr::new(144, 31, 159, 147))]);
    }
}

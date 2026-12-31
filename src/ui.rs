use crate::config::AppConfig;
use crate::log_monitor::{self, LiveVerdict, LogMonitorState};
use crate::mascot::{MascotPose, MascotTextures};
use crate::patcher::{self, GateState, ProxyVarState, TargetKind, TargetStatus};
use crate::providers::{ProviderState, RoutePool, RouteSnapshot, UpstreamCheckState};
use crate::proxy::{
    self, ActiveGateTunnels, LogEntry, LogLevel, ProxyConfigRuntime, ProxyServerHandle, ProxyStats,
};
use crate::tray::{AppTray, TrayAction, TrayStatus};
use crate::win_env;
use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, Key, Mesh,
    Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2,
};
use std::f32::consts::{FRAC_PI_2, PI, TAU};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::runtime::Runtime;
use tokio::sync::RwLock;

// Shared semantic status colors (matte graphite + mint + cyan + crimson; strictly ZERO gold/yellow!)
const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(168, 179, 197);
const TEXT_MUTED: Color32 = Color32::from_rgb(107, 120, 142);
const MINT: Color32 = Color32::from_rgb(34, 227, 161);
const EMERALD: Color32 = Color32::from_rgb(22, 196, 138);
const EMERALD_BRIGHT: Color32 = Color32::from_rgb(74, 242, 186);
const CYAN: Color32 = Color32::from_rgb(56, 189, 248);
const CRIMSON: Color32 = Color32::from_rgb(225, 29, 72);
const CRIMSON_DEEP: Color32 = Color32::from_rgb(159, 18, 57);
const ROSE_LIGHT: Color32 = Color32::from_rgb(251, 113, 133);
const SAKURA_SOFT: Color32 = Color32::from_rgb(249, 168, 212);
const SILVER: Color32 = Color32::from_rgb(203, 213, 225);
const RED: Color32 = Color32::from_rgb(244, 63, 94);
const BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const SLATE: Color32 = Color32::from_rgb(86, 98, 118);

#[derive(Debug, Clone, Copy)]
struct UiTheme {
    anime: bool,
    bg_app: Color32,
    bg_card: Color32,
    bg_card_hi: Color32,
    bg_surface: Color32,
    bg_terminal: Color32,
    bg_bottom: Color32,
    border: Color32,
    border_hi: Color32,
    accent: Color32,
    accent_soft: Color32,
    cta_left: Color32,
    cta_right: Color32,
    cta_border: Color32,
}

impl UiTheme {
    fn for_mode(anime: bool) -> Self {
        Self {
            anime,
            bg_app: Color32::from_rgb(8, 10, 15),
            bg_card: Color32::from_rgb(14, 19, 27),
            bg_card_hi: Color32::from_rgb(20, 27, 38),
            bg_surface: Color32::from_rgb(18, 24, 35),
            bg_terminal: Color32::from_rgb(7, 9, 13),
            bg_bottom: Color32::from_rgb(11, 14, 20),
            border: Color32::from_rgb(28, 37, 53),
            border_hi: Color32::from_rgb(46, 60, 84),
            accent: MINT,
            accent_soft: if anime { ROSE_LIGHT } else { CYAN },
            cta_left: Color32::from_rgb(24, 212, 152),
            cta_right: MINT,
            cta_border: EMERALD_BRIGHT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Home,
    Routes,
    Logs,
}

impl ActiveTab {
    fn index(self) -> f32 {
        match self {
            ActiveTab::Home => 0.0,
            ActiveTab::Routes => 1.0,
            ActiveTab::Logs => 2.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Routes,
    Errors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BusyOpKind {
    Enabling,
    Disabling,
    Rescanning,
}

struct BusyOpResult {
    ok: bool,
    notice: Option<String>,
    new_proxy: Option<ProxyServerHandle>,
    stopped_proxy: bool,
    targets: Vec<TargetStatus>,
    stamps: Vec<(TargetKind, PathBuf, u64, SystemTime)>,
    running_procs: Vec<String>,
    user_env_proxy: Option<String>,
    trigger_probe: bool,
}

struct BusyOpState {
    kind: BusyOpKind,
    step_label: String,
    progress: f32,
    done: Option<BusyOpResult>,
}

struct ToastNotice {
    ok: bool,
    message: String,
    created_at: Instant,
}

struct LiveUiSnapshot {
    route_snap: RouteSnapshot,
    live_verdict: LiveVerdict,
    logs: Vec<LogEntry>,
    running_procs: Vec<String>,
    user_env_proxy: Option<String>,
    initial_targets: Option<(Vec<TargetStatus>, Vec<(TargetKind, PathBuf, u64, SystemTime)>)>,
    watchdog_dirty: bool,
    watchdog_notice: Option<String>,
}

pub struct AgyLinkApp {
    rt: Arc<Runtime>,
    egui_ctx: egui::Context,
    cfg: AppConfig,
    cfg_shared: Arc<RwLock<AppConfig>>,
    runtime_cfg: Arc<RwLock<ProxyConfigRuntime>>,
    routes: Arc<RoutePool>,
    stats: Arc<ProxyStats>,
    tunnels: Arc<ActiveGateTunnels>,
    proxy_handle: Option<ProxyServerHandle>,
    proxy_running_flag: Arc<AtomicBool>,
    tray: Option<AppTray>,

    mascot_textures: Option<MascotTextures>,
    mascot_prev_pose: MascotPose,
    mascot_cur_pose: MascotPose,
    mascot_fade_t: f32,
    mascot_override: Option<(MascotPose, Instant, Duration)>,
    mascot_custom_line: Option<(String, Instant)>,
    mascot_pet_count: usize,
    mascot_hovered_now: bool,
    last_interaction_at: Instant,
    applied_anime_visuals: bool,

    tab: ActiveTab,
    log_filter: LogFilter,

    // Non-blocking shared snapshot + non-blocking async action progress (0ms GUI freezes!)
    live_shared: Arc<Mutex<LiveUiSnapshot>>,
    busy_op: Option<Arc<Mutex<BusyOpState>>>,
    busy_label: String,
    busy_target_progress: f32,
    busy_kind: Option<BusyOpKind>,
    smooth_busy_progress: f32,

    hidden_flag: Arc<AtomicBool>,
    quit_flag: Arc<AtomicBool>,

    // Cached live state
    targets: Vec<TargetStatus>,
    target_stamps: Vec<(TargetKind, PathBuf, u64, SystemTime)>,
    pending_update_targets: Vec<String>,
    running_procs: Vec<String>,
    user_env_proxy: Option<String>,
    enabled_since: Option<Instant>,
    route_snap: RouteSnapshot,
    live_verdict: LiveVerdict,
    logs: Vec<LogEntry>,
    notice: Option<ToastNotice>,

    // Smooth motion / spring animation state
    last_frame_at: Instant,
    smooth_probe_progress: f32,
    tab_pill_pos: f32,
    ambient_rgb: [f32; 3],
    orb_hover_t: f32,
    orb_press_t: f32,
    cta_hover_t: f32,
    toggle_autostart_t: f32,
    toggle_tray_t: f32,
    beam_angle: Option<f32>,
    ripple_started_at: Option<Instant>,
    last_status_for_ripple: TrayStatus,
    last_seen_gate_conns: u64,
    packet_pulse_at: Option<Instant>,

    // Editable fields
    port_input: String,
    upstream_input: String,
    custom_dns_input: String,
    feed_url_input: String,
    preview_active: bool,
    snap_out: Option<PathBuf>,
    snap_started_at: Instant,
    snap_requested: bool,
    start_minimized_pending: bool,
    hidden_in_tray: bool,
    hidden_since: Instant,
    force_exit: bool,
}

impl AgyLinkApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        rt: Arc<Runtime>,
        start_minimized: bool,
        preview_arg: Option<&str>,
        snap_out: Option<PathBuf>,
    ) -> Self {
        let preview_mode = preview_arg.is_some() || snap_out.is_some();
        let preview_sub = preview_arg
            .and_then(|s| s.strip_prefix("--ui-preview="))
            .unwrap_or("");
        let preview_active = preview_mode && (preview_sub == "active" || preview_sub == "routes" || preview_sub == "logs");
        let initial_tab = match preview_sub {
            "routes" => ActiveTab::Routes,
            "logs" => ActiveTab::Logs,
            _ => ActiveTab::Home,
        };
        let mut cfg = AppConfig::load();
        cfg.start_with_windows = win_env::is_autostart_enabled();
        configure_fonts_and_theme(&cc.egui_ctx, UiTheme::for_mode(cfg.anime_mascot));

        let mascot_textures = MascotTextures::load(&cc.egui_ctx);
        let cfg_shared = Arc::new(RwLock::new(cfg.clone()));

        let runtime_cfg = Arc::new(RwLock::new(ProxyConfigRuntime::from_config(&cfg)));
        let routes = RoutePool::new(&cfg);
        let stats = ProxyStats::new();
        let tunnels = ActiveGateTunnels::new();
        let log_monitor = LogMonitorState::new();
        let proxy_running_flag = Arc::new(AtomicBool::new(false));
        let quit_flag = Arc::new(AtomicBool::new(false));

        if !preview_mode {
            let _guard = rt.enter();
            log_monitor::spawn_log_monitor(
                routes.clone(),
                tunnels.clone(),
                stats.clone(),
                log_monitor.clone(),
            );
        }

        let mut proxy_handle = None;
        if cfg.auto_start_proxy && !preview_mode {
            let preferred = cfg.proxy_port;
            let res = rt.block_on(proxy::start_proxy_server(
                preferred,
                runtime_cfg.clone(),
                routes.clone(),
                stats.clone(),
                tunnels.clone(),
            ));
            if let Ok(handle) = res {
                let url_for_sync = handle.proxy_url();
                rt.spawn(async move {
                    let _ = tokio::task::spawn_blocking(move || {
                        if win_env::get_user_proxy_env().is_some() {
                            let _ = win_env::set_user_proxy_env(&url_for_sync);
                        }
                    })
                    .await;
                });
                proxy_running_flag.store(true, Ordering::Relaxed);
                proxy_handle = Some(handle);
            }
        }

        // Start fast streaming probe immediately in background
        {
            let r_cl = routes.clone();
            let c_cl = cfg.clone();
            rt.spawn(async move {
                r_cl.probe_all(&c_cl).await;
            });
        }

        // Keep startup instantaneous (~450ms): heavy 185MB binary scanning runs in background!
        let targets: Vec<TargetStatus> = Vec::new();
        let target_stamps: Vec<(TargetKind, PathBuf, u64, SystemTime)> = Vec::new();
        let running_procs: Vec<String> = Vec::new();
        let user_env_proxy = win_env::get_user_proxy_env();
        let route_snap = rt.block_on(routes.snapshot());
        let live_verdict = rt.block_on(log_monitor.snapshot());
        let logs = rt.block_on(stats.snapshot_logs());

        let on_recheck: Arc<dyn Fn() + Send + Sync> = {
            let rt_cl = rt.clone();
            let routes_cl = routes.clone();
            let cfg_cl = cfg_shared.clone();
            Arc::new(move || {
                let r = routes_cl.clone();
                let c = cfg_cl.clone();
                rt_cl.spawn(async move {
                    let snapshot_cfg = c.read().await.clone();
                    r.probe_all(&snapshot_cfg).await;
                });
            })
        };
        let tray = if preview_mode {
            None
        } else {
            AppTray::new(cc.egui_ctx.clone(), quit_flag.clone(), on_recheck).ok()
        };

        let pending_update_targets: Vec<String> = Vec::new();

        let live_shared = Arc::new(Mutex::new(LiveUiSnapshot {
            route_snap: route_snap.clone(),
            live_verdict: live_verdict.clone(),
            logs: logs.clone(),
            running_procs: running_procs.clone(),
            user_env_proxy: user_env_proxy.clone(),
            initial_targets: None,
            watchdog_dirty: false,
            watchdog_notice: None,
        }));
        let hidden_flag = Arc::new(AtomicBool::new(start_minimized));

        // 0. Background initial scan of local Antigravity binaries
        {
            let shared_cl = live_shared.clone();
            let paths_cl = cfg.custom_paths.clone();
            let ctx_cl = cc.egui_ctx.clone();
            rt.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    let t = patcher::inspect_all(&paths_cl);
                    let s = patcher::target_file_stamps(&paths_cl);
                    let procs = win_env::running_antigravity_processes();
                    (t, s, procs)
                })
                .await;
                if let Ok((t, s, procs)) = res {
                    if let Ok(mut guard) = shared_cl.lock() {
                        guard.initial_targets = Some((t, s));
                        guard.running_procs = procs;
                    }
                    ctx_cl.request_repaint();
                }
            });
        }

        // 1. Background UI state poller (off GUI thread)
        {
            let shared_cl = live_shared.clone();
            let routes_cl = routes.clone();
            let monitor_cl = log_monitor.clone();
            let stats_cl = stats.clone();
            let hidden_cl = hidden_flag.clone();
            let ctx_cl = cc.egui_ctx.clone();
            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(650));
                loop {
                    tick.tick().await;
                    let rs = routes_cl.snapshot().await;
                    let lv = monitor_cl.snapshot().await;
                    let lg = stats_cl.snapshot_logs().await;
                    let (procs, env_p) = tokio::task::spawn_blocking(|| {
                        (
                            win_env::running_antigravity_processes(),
                            win_env::get_user_proxy_env(),
                        )
                    })
                    .await
                    .unwrap_or_else(|_| (Vec::new(), None));
                    if let Ok(mut guard) = shared_cl.lock() {
                        guard.route_snap = rs;
                        guard.live_verdict = lv;
                        guard.logs = lg;
                        guard.running_procs = procs;
                        guard.user_env_proxy = env_p;
                    }
                    if !hidden_cl.load(Ordering::Relaxed) {
                        ctx_cl.request_repaint();
                    }
                }
            });
        }

        // 2. Background network failsafe & self-healing task (keeps working even while tucked in tray!)
        {
            let routes_cl = routes.clone();
            let cfg_cl = cfg_shared.clone();
            let stats_cl = stats.clone();
            let proxy_up_cl = proxy_running_flag.clone();
            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(15));
                let mut last_probe_at = Instant::now();
                let mut last_recovery_at = Instant::now() - Duration::from_secs(60);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    if !proxy_up_cl.load(Ordering::Relaxed) {
                        continue;
                    }
                    let snap = routes_cl.snapshot().await;
                    if snap.checking {
                        last_probe_at = Instant::now();
                        continue;
                    }

                    let custom_ready =
                        matches!(snap.upstream_state, UpstreamCheckState::Ready { .. });
                    let local_vpn_ready = snap.detected_local_proxy.is_some();
                    let emergency_ready = !snap.emergency_proxies.is_empty();
                    let ready_count = snap
                        .providers
                        .iter()
                        .filter(|p| p.enabled && matches!(p.state, ProviderState::Ready { .. }))
                        .count();
                    let now = Instant::now();
                    let unpenalized_ready = snap
                        .providers
                        .iter()
                        .filter(|p| {
                            p.enabled
                                && matches!(p.state, ProviderState::Ready { .. })
                                && !p.penalized_until.map(|t| now < t).unwrap_or(false)
                        })
                        .count();

                    if !custom_ready && ready_count > 0 && unpenalized_ready == 0 {
                        let cleared = routes_cl.clear_all_penalties().await;
                        if cleared > 0 {
                            stats_cl
                                .push_log(
                                    LogLevel::Info,
                                    format!(
                                        "Страховка: все живые узлы были в штрафе — штрафы сняты ({cleared}), пробуем заново"
                                    ),
                                )
                                .await;
                        }
                    }

                    if !custom_ready
                        && !local_vpn_ready
                        && !emergency_ready
                        && !snap.emergency_harvesting
                        && ready_count == 0
                        && last_recovery_at.elapsed() >= Duration::from_secs(25)
                    {
                        last_recovery_at = Instant::now();
                        last_probe_at = Instant::now();
                        let cur_cfg = cfg_cl.read().await.clone();
                        stats_cl
                            .push_log(
                                LogLevel::Info,
                                "Страховка: нет живых узлов — автоматический перезапуск проверки пула",
                            )
                            .await;
                        routes_cl.probe_all(&cur_cfg).await;
                        continue;
                    }

                    if stats_cl.consecutive_gate_failures.load(Ordering::Relaxed) >= 3
                        && last_recovery_at.elapsed() >= Duration::from_secs(25)
                    {
                        stats_cl.consecutive_gate_failures.store(0, Ordering::Relaxed);
                        last_recovery_at = Instant::now();
                        last_probe_at = Instant::now();
                        let cur_cfg = cfg_cl.read().await.clone();
                        stats_cl
                            .push_log(
                                LogLevel::Info,
                                "Страховка: серия сбоев TLS/API — перепроверяем пул узлов в фоне",
                            )
                            .await;
                        routes_cl.probe_all(&cur_cfg).await;
                        continue;
                    }

                    if last_probe_at.elapsed() >= Duration::from_secs(10 * 60) {
                        last_probe_at = Instant::now();
                        let cur_cfg = cfg_cl.read().await.clone();
                        routes_cl.probe_all(&cur_cfg).await;
                    }
                }
            });
        }

        // 3. Background Antigravity update watchdog (runs completely off UI thread, even in tray!)
        {
            let cfg_cl = cfg_shared.clone();
            let stats_cl = stats.clone();
            let shared_cl = live_shared.clone();
            let ctx_cl = cc.egui_ctx.clone();
            let mut prev_stamps: Vec<(TargetKind, PathBuf, u64, SystemTime)> = Vec::new();
            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(35));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let cur_cfg = cfg_cl.read().await.clone();
                    let stamps_snapshot = prev_stamps.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        if win_env::get_user_proxy_env().is_none() {
                            return None;
                        }
                        let fresh = patcher::target_file_stamps(&cur_cfg.custom_paths);
                        let changed = !stamps_snapshot.is_empty() && fresh != stamps_snapshot;
                        if stamps_snapshot.is_empty() {
                            return Some((fresh, Vec::new(), Vec::new(), Vec::new(), false));
                        }
                        if !changed {
                            return None;
                        }
                        let inspected = patcher::inspect_all(&cur_cfg.custom_paths);
                        let stale: Vec<TargetKind> = inspected
                            .iter()
                            .filter(|t| patcher::needs_repatch(t))
                            .map(|t| t.kind)
                            .collect();
                        if stale.is_empty() {
                            return Some((fresh, inspected, Vec::new(), Vec::new(), false));
                        }
                        let procs = win_env::running_antigravity_processes();
                        if cur_cfg.auto_repatch_on_update && procs.is_empty() {
                            let mut fixed = Vec::new();
                            let mut errs = Vec::new();
                            for kind in stale {
                                match patcher::patch_target(kind, &cur_cfg.custom_paths) {
                                    Ok(msg) => fixed.push((kind.short_name().to_string(), msg)),
                                    Err(err) => errs.push(err),
                                }
                            }
                            let after = patcher::target_file_stamps(&cur_cfg.custom_paths);
                            let after_targets = patcher::inspect_all(&cur_cfg.custom_paths);
                            return Some((after, after_targets, fixed, errs, true));
                        }
                        Some((fresh, inspected, Vec::new(), Vec::new(), true))
                    })
                    .await
                    .ok()
                    .flatten();

                    if let Some((new_stamps, new_targets, fixed, errs, dirty)) = outcome {
                        prev_stamps = new_stamps.clone();
                        for (_, msg) in &fixed {
                            stats_cl
                                .push_log(LogLevel::Gate, format!("Watchdog: {msg}"))
                                .await;
                        }
                        for err in &errs {
                            stats_cl
                                .push_log(LogLevel::Error, format!("Watchdog: {err}"))
                                .await;
                        }
                        if dirty {
                            if let Ok(mut guard) = shared_cl.lock() {
                                if !new_targets.is_empty() {
                                    guard.initial_targets = Some((new_targets, new_stamps));
                                } else {
                                    guard.watchdog_dirty = true;
                                }
                                if !fixed.is_empty() {
                                    let names: Vec<&str> =
                                        fixed.iter().map(|(n, _)| n.as_str()).collect();
                                    guard.watchdog_notice = Some(format!(
                                        "Antigravity обновился — патчи автоматически восстановлены ({}).",
                                        names.join(", ")
                                    ));
                                }
                            }
                            ctx_cl.request_repaint();
                        }
                    }
                }
            });
        }

        let port_input = cfg.proxy_port.to_string();
        let upstream_input = cfg.custom_upstream.clone();
        let custom_dns_input = cfg.custom_dns.clone();
        let feed_url_input = cfg.providers_feed_url.clone();
        let toggle_autostart_t = if cfg.start_with_windows { 1.0 } else { 0.0 };
        let toggle_tray_t = if cfg.minimize_to_tray { 1.0 } else { 0.0 };
        let applied_anime_visuals = cfg.anime_mascot;
        let initial_ambient = if cfg.anime_mascot {
            [225.0, 29.0, 72.0]
        } else {
            [56.0, 189.0, 248.0]
        };

        Self {
            rt,
            egui_ctx: cc.egui_ctx.clone(),
            cfg,
            cfg_shared,
            runtime_cfg,
            routes,
            stats,
            tunnels,
            proxy_handle,
            proxy_running_flag,
            tray,
            mascot_textures,
            mascot_prev_pose: MascotPose::Idle,
            mascot_cur_pose: MascotPose::Idle,
            mascot_fade_t: 1.0,
            mascot_override: None,
            mascot_custom_line: None,
            mascot_pet_count: 0,
            mascot_hovered_now: false,
            last_interaction_at: Instant::now(),
            applied_anime_visuals,
            tab: initial_tab,
            log_filter: LogFilter::All,
            live_shared,
            busy_op: None,
            busy_label: String::new(),
            busy_target_progress: 0.0,
            busy_kind: None,
            smooth_busy_progress: 0.0,
            hidden_flag,
            quit_flag,
            targets,
            target_stamps,
            pending_update_targets,
            running_procs,
            user_env_proxy,
            enabled_since: None,
            route_snap,
            live_verdict,
            logs,
            notice: None,
            last_frame_at: Instant::now(),
            smooth_probe_progress: 0.0,
            tab_pill_pos: 0.0,
            ambient_rgb: initial_ambient,
            orb_hover_t: 0.0,
            orb_press_t: 0.0,
            cta_hover_t: 0.0,
            toggle_autostart_t,
            toggle_tray_t,
            beam_angle: None,
            ripple_started_at: None,
            last_status_for_ripple: TrayStatus::Idle,
            last_seen_gate_conns: 0,
            packet_pulse_at: None,
            port_input,
            upstream_input,
            custom_dns_input,
            feed_url_input,
            preview_active,
            snap_out,
            snap_started_at: Instant::now(),
            snap_requested: false,
            start_minimized_pending: start_minimized,
            hidden_in_tray: start_minimized,
            hidden_since: Instant::now(),
            force_exit: false,
        }
    }

    fn set_notice(&mut self, ok: bool, message: impl Into<String>) {
        self.notice = Some(ToastNotice {
            ok,
            message: message.into(),
            created_at: Instant::now(),
        });
    }

    fn trigger_ripple(&mut self) {
        self.ripple_started_at = Some(Instant::now());
    }

    fn recompute_pending_updates(&mut self) {
        self.pending_update_targets = if self.user_env_proxy.is_some() {
            self.targets
                .iter()
                .filter(|item| patcher::needs_repatch(item))
                .map(|item| item.kind.short_name().to_string())
                .collect()
        } else {
            Vec::new()
        };
    }

    fn poll_busy_op(&mut self) {
        let Some(op_arc) = self.busy_op.clone() else {
            self.busy_kind = None;
            return;
        };
        let mut finished: Option<BusyOpResult> = None;
        if let Ok(mut guard) = op_arc.try_lock() {
            self.busy_kind = Some(guard.kind);
            self.busy_label = guard.step_label.clone();
            self.busy_target_progress = guard.progress;
            if let Some(res) = guard.done.take() {
                finished = Some(res);
            }
        }
        if let Some(res) = finished {
            self.busy_op = None;
            self.busy_kind = None;
            self.busy_label.clear();
            self.busy_target_progress = 0.0;
            self.smooth_busy_progress = 0.0;

            if res.stopped_proxy {
                self.stop_proxy();
            }
            if let Some(handle) = res.new_proxy {
                self.proxy_handle = Some(handle);
                self.proxy_running_flag.store(true, Ordering::Relaxed);
            }
            if !res.targets.is_empty() {
                self.targets = res.targets;
                self.target_stamps = res.stamps;
            }
            self.running_procs = res.running_procs;
            self.user_env_proxy = res.user_env_proxy;
            self.recompute_pending_updates();
            if let Some(msg) = res.notice {
                self.set_notice(res.ok, msg);
            }
            if res.trigger_probe && !self.has_any_working_route() && !self.route_snap.checking {
                self.trigger_probe();
            }
            self.trigger_ripple();
        }
    }

    fn pull_live_snapshot_nonblocking(&mut self) {
        let mut need_rescan = false;
        let mut bg_notice = None;
        let mut arrived_targets = None;
        if let Ok(mut snap) = self.live_shared.try_lock() {
            self.route_snap = snap.route_snap.clone();
            self.live_verdict = snap.live_verdict.clone();
            self.logs = snap.logs.clone();
            self.running_procs = snap.running_procs.clone();
            self.user_env_proxy = snap.user_env_proxy.clone();
            if let Some(pair) = snap.initial_targets.take() {
                arrived_targets = Some(pair);
            }
            if snap.watchdog_dirty {
                snap.watchdog_dirty = false;
                need_rescan = true;
            }
            if let Some(msg) = snap.watchdog_notice.take() {
                bg_notice = Some(msg);
            }
        }
        if let Some((t, s)) = arrived_targets {
            self.targets = t;
            self.target_stamps = s;
            self.recompute_pending_updates();
        }
        if need_rescan {
            self.rescan_targets_async();
        }
        if let Some(msg) = bg_notice {
            self.set_notice(true, msg);
            self.trigger_ripple();
        }
    }

    fn rescan_targets_async(&mut self) {
        if self.busy_op.is_some() {
            return;
        }
        let op = Arc::new(Mutex::new(BusyOpState {
            kind: BusyOpKind::Rescanning,
            step_label: "Сканируем приложения Antigravity...".into(),
            progress: 0.35,
            done: None,
        }));
        self.busy_op = Some(op.clone());
        self.smooth_busy_progress = 0.1;

        let paths = self.cfg.custom_paths.clone();
        let ctx = self.egui_ctx.clone();
        self.rt.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                let targets = patcher::inspect_all(&paths);
                let stamps = patcher::target_file_stamps(&paths);
                let running_procs = win_env::running_antigravity_processes();
                let user_env_proxy = win_env::get_user_proxy_env();
                (targets, stamps, running_procs, user_env_proxy)
            })
            .await;

            if let Ok((targets, stamps, running_procs, user_env_proxy)) = res {
                if let Ok(mut g) = op.lock() {
                    g.progress = 1.0;
                    g.done = Some(BusyOpResult {
                        ok: true,
                        notice: None,
                        new_proxy: None,
                        stopped_proxy: false,
                        targets,
                        stamps,
                        running_procs,
                        user_env_proxy,
                        trigger_probe: false,
                    });
                }
                ctx.request_repaint();
            }
        });
    }

    fn start_proxy_sync(&mut self) -> Result<String, String> {
        if let Some(h) = &self.proxy_handle {
            self.proxy_running_flag.store(true, Ordering::Relaxed);
            return Ok(h.proxy_url());
        }
        let handle = self.rt.block_on(proxy::start_proxy_server(
            self.cfg.proxy_port,
            self.runtime_cfg.clone(),
            self.routes.clone(),
            self.stats.clone(),
            self.tunnels.clone(),
        ))?;
        let url = handle.proxy_url();
        self.proxy_handle = Some(handle);
        self.proxy_running_flag.store(true, Ordering::Relaxed);
        Ok(url)
    }

    fn stop_proxy(&mut self) {
        self.proxy_running_flag.store(false, Ordering::Relaxed);
        if let Some(h) = self.proxy_handle.take() {
            h.stop();
        }
    }

    fn trigger_probe(&mut self) {
        self.last_interaction_at = Instant::now();
        self.smooth_probe_progress = 0.06;
        let r_cl = self.routes.clone();
        let c_cl = self.cfg.clone();
        self.rt.spawn(async move {
            r_cl.probe_all(&c_cl).await;
        });
    }

    fn trigger_emergency_harvest(&mut self) {
        if self.route_snap.emergency_harvesting {
            return;
        }
        self.last_interaction_at = Instant::now();
        self.set_mascot_reaction(
            MascotPose::Shield,
            Duration::from_secs(5),
            "Поднимаю барьер и ищу живые прокси на других портах...",
        );
        self.trigger_ripple();
        let r_cl = self.routes.clone();
        let stats_cl = self.stats.clone();
        let ipv4_only = self.cfg.ipv4_only;
        let ctx_cl = self.egui_ctx.clone();
        self.rt.spawn(async move {
            stats_cl
                .push_log(
                    LogLevel::Info,
                    "Экстренный поиск: проверяем зарубежные прокси на разных портах (80/3128/8080/1080/...)...",
                )
                .await;
            let count = r_cl.harvest_emergency_proxies(ipv4_only).await;
            stats_cl
                .push_log(
                    if count > 0 { LogLevel::Gate } else { LogLevel::Error },
                    if count > 0 {
                        format!("Экстренный поиск: найдено проверенных Google-TLS прокси: {count}")
                    } else {
                        "Экстренный поиск: не удалось найти живые публичные прокси".into()
                    },
                )
                .await;
            ctx_cl.request_repaint();
        });
    }

    fn set_mascot_reaction(&mut self, pose: MascotPose, duration: Duration, line: impl Into<String>) {
        let now = Instant::now();
        self.last_interaction_at = now;
        self.mascot_override = Some((pose, now, duration));
        self.mascot_custom_line = Some((line.into(), now));
    }

    fn pet_mascot(&mut self) {
        self.mascot_pet_count = self.mascot_pet_count.wrapping_add(1);
        self.trigger_ripple();
        let ready = self.ready_provider_count();
        let em_count = self.route_snap.emergency_proxies.len();
        let (pose, line) = match self.mascot_pet_count % 5 {
            1 => (
                MascotPose::Happy,
                "Хей, щекотно же! Но раз надо — держу канал на максимум ★".to_string(),
            ),
            2 => (
                MascotPose::Switch,
                format!(
                    "В запасе {} SmartDNS{} — провайдеру нас не догнать!",
                    ready,
                    if em_count > 0 {
                        format!(" и {em_count} прокси")
                    } else {
                        String::new()
                    }
                ),
            ),
            3 => (
                MascotPose::Shield,
                "Рубиновый барьер активен: логины Google напрямую, ИИ — в обход!".to_string(),
            ),
            4 => (
                MascotPose::Happy,
                "Чистое серебро, обсидиан и рубины — никакого золота, как договаривались ✦"
                    .to_string(),
            ),
            _ => (
                MascotPose::Active,
                if self.is_protection_enabled() {
                    "Всё пашет как часы! Открывай Antigravity или agy и погнали!".to_string()
                } else {
                    "Нажимай большую кнопку справа — и я мигом пробью туннель!".to_string()
                },
            ),
        };
        self.set_mascot_reaction(pose, Duration::from_millis(4200), line);
    }

    fn pin_provider_now(&mut self, name: &str) {
        if let Some((prev, chosen)) = self.rt.block_on(self.routes.pin_provider(name)) {
            let closed = if let Some(old) = prev.as_deref() {
                if !old.eq_ignore_ascii_case(&chosen) {
                    self.rt.block_on(self.tunnels.close_provider_tunnels(old))
                } else {
                    0
                }
            } else {
                0
            };
            self.push_log_sync(
                LogLevel::Gate,
                format!("Выбран узел вручную: {chosen} (сброшено старых туннелей: {closed})"),
            );
            self.set_notice(true, format!("Активный узел: {chosen}"));
            self.set_mascot_reaction(
                MascotPose::Switch,
                Duration::from_millis(4400),
                format!("Щёлк — и мы уже на {chosen}! Старые сокеты сброшены."),
            );
            self.trigger_ripple();
        }
    }

    fn rotate_route_now(&mut self) {
        let rotated = self.rt.block_on(self.routes.rotate_active_provider());
        match rotated {
            Some((old_name, Some(next_name))) if !old_name.eq_ignore_ascii_case(&next_name) => {
                let closed = self
                    .rt
                    .block_on(self.tunnels.close_provider_tunnels(&old_name));
                self.push_log_sync(
                    LogLevel::Gate,
                    format!(
                        "Ручная смена узла: {old_name} → {next_name} (разорвано туннелей: {closed})"
                    ),
                );
                self.set_notice(true, format!("Переключено на резервный узел: {next_name}"));
                self.set_mascot_reaction(
                    MascotPose::Switch,
                    Duration::from_millis(4600),
                    format!("Щёлк — перекинула с {old_name} на {next_name}!"),
                );
                self.trigger_ripple();
            }
            Some((old_name, _)) => {
                let closed = self
                    .rt
                    .block_on(self.tunnels.close_provider_tunnels(&old_name));
                self.push_log_sync(
                    LogLevel::Info,
                    format!(
                        "Сброс соединений узла {old_name} (туннелей: {closed}) и перепроверка пула"
                    ),
                );
                self.trigger_probe();
                self.set_notice(true, "Соединения обновлены — ищем альтернативный узел...");
                self.set_mascot_reaction(
                    MascotPose::Switch,
                    Duration::from_millis(4200),
                    "Сбросила старые сокеты — подбираю свежий шлюз!",
                );
                self.trigger_ripple();
            }
            None => {
                self.trigger_probe();
                self.set_notice(true, "Запущена перепроверка пула маршрутов...");
            }
        }
    }

    fn reset_penalties_and_recheck(&mut self, recheck: bool) {
        let cleared = self.rt.block_on(self.routes.clear_all_penalties());
        self.push_log_sync(
            LogLevel::Info,
            format!("Сняты временные штрафы с узлов: {cleared}"),
        );
        if recheck {
            self.trigger_probe();
            self.set_notice(true, "Штрафы сброшены — проверяем доступные маршруты...");
        } else {
            self.set_notice(true, format!("Штрафы сброшены (узлов: {cleared})."));
        }
    }

    fn apply_config_changes(&mut self, recheck: bool) {
        if let Ok(p) = self.port_input.trim().parse::<u16>() {
            if p >= 1024 {
                self.cfg.proxy_port = p;
            }
        }
        self.cfg.custom_upstream = self.upstream_input.trim().to_string();
        self.cfg.custom_dns = self.custom_dns_input.trim().to_string();
        self.cfg.providers_feed_url = self.feed_url_input.trim().to_string();

        if let Err(e) = self.cfg.save() {
            self.set_notice(false, format!("Не удалось сохранить настройки: {e}"));
        }

        let new_rt = ProxyConfigRuntime::from_config(&self.cfg);
        let cfg_clone = self.cfg.clone();
        self.rt.block_on(async {
            *self.cfg_shared.write().await = cfg_clone;
            *self.runtime_cfg.write().await = new_rt;
            self.routes.reload_config(&self.cfg).await;
        });

        if let Some(h) = &self.proxy_handle {
            if h.port != self.cfg.proxy_port {
                self.stop_proxy();
                if let Ok(url) = self.start_proxy_sync() {
                    let rt_cl = self.rt.clone();
                    rt_cl.spawn(async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            if win_env::get_user_proxy_env().is_some() {
                                let _ = win_env::set_user_proxy_env(&url);
                            }
                        })
                        .await;
                    });
                }
            }
        }

        if recheck {
            self.trigger_probe();
        }
    }

    /// Completely non-blocking async Connect & Patch pipeline (ZERO UI freezing!).
    fn enable_all_async(&mut self, close_running_first: bool) {
        if self.busy_op.is_some() {
            return;
        }
        let op = Arc::new(Mutex::new(BusyOpState {
            kind: BusyOpKind::Enabling,
            step_label: "Подготавливаем подключение...".into(),
            progress: 0.08,
            done: None,
        }));
        self.busy_op = Some(op.clone());
        self.smooth_busy_progress = 0.06;

        let existing_proxy_url = self.proxy_handle.as_ref().map(|h| h.proxy_url());
        let preferred_port = self.cfg.proxy_port;
        let paths = self.cfg.custom_paths.clone();
        let runtime_cfg = self.runtime_cfg.clone();
        let routes = self.routes.clone();
        let stats = self.stats.clone();
        let tunnels = self.tunnels.clone();
        let ctx = self.egui_ctx.clone();

        let update_step = |op: &Arc<Mutex<BusyOpState>>, ctx: &egui::Context, lbl: &str, prog: f32| {
            if let Ok(mut g) = op.lock() {
                g.step_label = lbl.to_string();
                g.progress = prog;
            }
            ctx.request_repaint();
        };

        self.rt.spawn(async move {
            if close_running_first {
                update_step(&op, &ctx, "Закрываем процессы Antigravity...", 0.16);
                let _ = tokio::task::spawn_blocking(|| {
                    if !win_env::running_antigravity_processes().is_empty() {
                        let _ = win_env::terminate_antigravity_processes();
                    }
                })
                .await;
            }

            let mut new_proxy = None;
            let proxy_url = if let Some(url) = existing_proxy_url {
                url
            } else {
                update_step(&op, &ctx, "Запускаем локальный прокси...", 0.30);
                match proxy::start_proxy_server(
                    preferred_port,
                    runtime_cfg,
                    routes,
                    stats.clone(),
                    tunnels,
                )
                .await
                {
                    Ok(h) => {
                        let u = h.proxy_url();
                        new_proxy = Some(h);
                        u
                    }
                    Err(e) => {
                        let (targets, stamps, procs, env_p) = tokio::task::spawn_blocking(move || {
                            (
                                patcher::inspect_all(&paths),
                                patcher::target_file_stamps(&paths),
                                win_env::running_antigravity_processes(),
                                win_env::get_user_proxy_env(),
                            )
                        })
                        .await
                        .unwrap_or_default();
                        if let Ok(mut g) = op.lock() {
                            g.progress = 1.0;
                            g.done = Some(BusyOpResult {
                                ok: false,
                                notice: Some(e),
                                new_proxy: None,
                                stopped_proxy: false,
                                targets,
                                stamps,
                                running_procs: procs,
                                user_env_proxy: env_p,
                                trigger_probe: false,
                            });
                        }
                        ctx.request_repaint();
                        return;
                    }
                }
            };

            update_step(&op, &ctx, "Настраиваем переменную AG_LS_PROXY...", 0.44);
            let url_cl = proxy_url.clone();
            let env_res = tokio::task::spawn_blocking(move || win_env::set_user_proxy_env(&url_cl))
                .await
                .unwrap_or_else(|e| Err(format!("{e}")));

            if let Err(e) = env_res {
                let (targets, stamps, procs, env_p) = tokio::task::spawn_blocking(move || {
                    (
                        patcher::inspect_all(&paths),
                        patcher::target_file_stamps(&paths),
                        win_env::running_antigravity_processes(),
                        win_env::get_user_proxy_env(),
                    )
                })
                .await
                .unwrap_or_default();
                if let Ok(mut g) = op.lock() {
                    g.progress = 1.0;
                    g.done = Some(BusyOpResult {
                        ok: false,
                        notice: Some(format!("Не удалось прописать AG_LS_PROXY: {e}")),
                        new_proxy,
                        stopped_proxy: false,
                        targets,
                        stamps,
                        running_procs: procs,
                        user_env_proxy: env_p,
                        trigger_probe: false,
                    });
                }
                ctx.request_repaint();
                return;
            }
            stats
                .push_log(
                    LogLevel::Info,
                    format!("Установлена переменная AG_LS_PROXY={proxy_url}"),
                )
                .await;

            let mut ok_count = 0usize;
            let mut errs = Vec::new();
            let total_kinds = TargetKind::ALL.len() as f32;
            for (idx, kind) in TargetKind::ALL.into_iter().enumerate() {
                let paths_d = paths.clone();
                let found = tokio::task::spawn_blocking(move || {
                    patcher::discover_target(kind, &paths_d).is_some()
                })
                .await
                .unwrap_or(false);
                if !found {
                    continue;
                }
                let prog = 0.52 + 0.36 * ((idx as f32 + 0.5) / total_kinds);
                update_step(&op, &ctx, &format!("Патчим {}...", kind.label()), prog);
                let paths_p = paths.clone();
                let res =
                    tokio::task::spawn_blocking(move || patcher::patch_target(kind, &paths_p))
                        .await
                        .unwrap_or_else(|e| Err(format!("{e}")));
                match res {
                    Ok(msg) => {
                        ok_count += 1;
                        stats.push_log(LogLevel::Info, msg).await;
                    }
                    Err(err) => {
                        stats.push_log(LogLevel::Error, err.clone()).await;
                        errs.push(err);
                    }
                }
            }

            update_step(&op, &ctx, "Проверяем статус клиентов...", 0.94);
            let (targets, stamps, procs, env_p) = tokio::task::spawn_blocking(move || {
                (
                    patcher::inspect_all(&paths),
                    patcher::target_file_stamps(&paths),
                    win_env::running_antigravity_processes(),
                    win_env::get_user_proxy_env(),
                )
            })
            .await
            .unwrap_or_default();

            let (ok, notice) = if errs.is_empty() {
                let msg = if ok_count > 0 {
                    "Готово! Можно открывать Antigravity (или новый терминал для agy)."
                        .to_string()
                } else {
                    "Прокси включён. Приложения не найдены — укажите путь на вкладке «Узлы»."
                        .to_string()
                };
                (true, msg)
            } else {
                (false, errs.join(" · "))
            };

            if let Ok(mut g) = op.lock() {
                g.progress = 1.0;
                g.done = Some(BusyOpResult {
                    ok,
                    notice: Some(notice),
                    new_proxy,
                    stopped_proxy: false,
                    targets,
                    stamps,
                    running_procs: procs,
                    user_env_proxy: env_p,
                    trigger_probe: true,
                });
            }
            ctx.request_repaint();
        });
    }

    /// Completely non-blocking async Disconnect & Restore pipeline (ZERO UI freezing!).
    fn disable_and_restore_all_async(&mut self) {
        if self.busy_op.is_some() {
            return;
        }
        let op = Arc::new(Mutex::new(BusyOpState {
            kind: BusyOpKind::Disabling,
            step_label: "Останавливаем Antigravity...".into(),
            progress: 0.14,
            done: None,
        }));
        self.busy_op = Some(op.clone());
        self.smooth_busy_progress = 0.08;

        let paths = self.cfg.custom_paths.clone();
        let stats = self.stats.clone();
        let ctx = self.egui_ctx.clone();

        let update_step = |op: &Arc<Mutex<BusyOpState>>, ctx: &egui::Context, lbl: &str, prog: f32| {
            if let Ok(mut g) = op.lock() {
                g.step_label = lbl.to_string();
                g.progress = prog;
            }
            ctx.request_repaint();
        };

        self.rt.spawn(async move {
            let _ = tokio::task::spawn_blocking(|| {
                if !win_env::running_antigravity_processes().is_empty() {
                    let _ = win_env::terminate_antigravity_processes();
                }
            })
            .await;

            let mut errs = Vec::new();
            let total_kinds = TargetKind::ALL.len() as f32;
            for (idx, kind) in TargetKind::ALL.into_iter().enumerate() {
                let paths_d = paths.clone();
                let found = tokio::task::spawn_blocking(move || {
                    patcher::discover_target(kind, &paths_d).is_some()
                })
                .await
                .unwrap_or(false);
                if !found {
                    continue;
                }
                let prog = 0.25 + 0.45 * ((idx as f32 + 0.5) / total_kinds);
                update_step(
                    &op,
                    &ctx,
                    &format!("Откатываем {} из бэкапа...", kind.label()),
                    prog,
                );
                let paths_r = paths.clone();
                let res =
                    tokio::task::spawn_blocking(move || patcher::restore_target(kind, &paths_r))
                        .await
                        .unwrap_or_else(|e| Err(format!("{e}")));
                match res {
                    Ok(msg) => stats.push_log(LogLevel::Info, msg).await,
                    Err(err) => {
                        stats.push_log(LogLevel::Error, err.clone()).await;
                        errs.push(err);
                    }
                }
            }

            update_step(&op, &ctx, "Удаляем AG_LS_PROXY и останавливаем прокси...", 0.82);
            let clear_res = tokio::task::spawn_blocking(win_env::clear_user_proxy_env)
                .await
                .unwrap_or_else(|e| Err(format!("{e}")));
            if let Err(e) = clear_res {
                errs.push(e);
            } else {
                stats
                    .push_log(LogLevel::Info, "Удалена переменная AG_LS_PROXY")
                    .await;
            }

            let (targets, stamps, procs, env_p) = tokio::task::spawn_blocking(move || {
                (
                    patcher::inspect_all(&paths),
                    patcher::target_file_stamps(&paths),
                    win_env::running_antigravity_processes(),
                    win_env::get_user_proxy_env(),
                )
            })
            .await
            .unwrap_or_default();

            let (ok, notice) = if errs.is_empty() {
                (
                    true,
                    "Всё отключено и возвращено в исходное состояние.".to_string(),
                )
            } else {
                (false, errs.join(" · "))
            };

            if let Ok(mut g) = op.lock() {
                g.progress = 1.0;
                g.done = Some(BusyOpResult {
                    ok,
                    notice: Some(notice),
                    new_proxy: None,
                    stopped_proxy: true,
                    targets,
                    stamps,
                    running_procs: procs,
                    user_env_proxy: env_p,
                    trigger_probe: false,
                });
            }
            ctx.request_repaint();
        });
    }

    fn patch_or_restore_single_async(&mut self, kind: TargetKind, restore: bool) {
        if self.busy_op.is_some() {
            return;
        }
        let op = Arc::new(Mutex::new(BusyOpState {
            kind: if restore {
                BusyOpKind::Disabling
            } else {
                BusyOpKind::Enabling
            },
            step_label: if restore {
                format!("Откатываем {}...", kind.label())
            } else {
                format!("Патчим {}...", kind.label())
            },
            progress: 0.4,
            done: None,
        }));
        self.busy_op = Some(op.clone());
        self.smooth_busy_progress = 0.1;

        let paths = self.cfg.custom_paths.clone();
        let stats = self.stats.clone();
        let ctx = self.egui_ctx.clone();
        self.rt.spawn(async move {
            let paths_op = paths.clone();
            let res = tokio::task::spawn_blocking(move || {
                if restore {
                    patcher::restore_target(kind, &paths_op)
                } else {
                    patcher::patch_target(kind, &paths_op)
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("{e}")));

            let (ok, msg) = match res {
                Ok(m) => {
                    stats.push_log(LogLevel::Info, m.clone()).await;
                    (true, m)
                }
                Err(e) => {
                    stats.push_log(LogLevel::Error, e.clone()).await;
                    (false, e)
                }
            };

            let (targets, stamps, procs, env_p) = tokio::task::spawn_blocking(move || {
                (
                    patcher::inspect_all(&paths),
                    patcher::target_file_stamps(&paths),
                    win_env::running_antigravity_processes(),
                    win_env::get_user_proxy_env(),
                )
            })
            .await
            .unwrap_or_default();

            if let Ok(mut g) = op.lock() {
                g.progress = 1.0;
                g.done = Some(BusyOpResult {
                    ok,
                    notice: Some(msg),
                    new_proxy: None,
                    stopped_proxy: false,
                    targets,
                    stamps,
                    running_procs: procs,
                    user_env_proxy: env_p,
                    trigger_probe: false,
                });
            }
            ctx.request_repaint();
        });
    }

    fn handle_primary_action(&mut self) {
        if self.busy_op.is_some() {
            return;
        }
        let enabled = self.is_protection_enabled();
        let needs_update = self.proxy_handle.is_some()
            && self.user_env_proxy.is_some()
            && !self.pending_update_targets.is_empty();
        let needs_first_patch = !enabled || self.any_found_needs_patch();
        if needs_update || needs_first_patch {
            self.enable_all_async(true);
        } else {
            self.disable_and_restore_all_async();
        }
    }

    fn push_log_sync(&self, level: LogLevel, msg: String) {
        self.rt.block_on(self.stats.push_log(level, msg));
    }

    fn ready_provider_count(&self) -> usize {
        self.route_snap
            .providers
            .iter()
            .filter(|p| p.enabled && matches!(p.state, ProviderState::Ready { .. }))
            .count()
    }

    fn penalized_provider_count(&self) -> usize {
        let now = Instant::now();
        self.route_snap
            .providers
            .iter()
            .filter(|p| p.enabled && p.penalized_until.map(|t| now < t).unwrap_or(false))
            .count()
    }

    fn has_any_working_route(&self) -> bool {
        matches!(self.route_snap.upstream_state, UpstreamCheckState::Ready { .. })
            || self.ready_provider_count() > 0
            || self.route_snap.detected_local_proxy.is_some()
            || !self.route_snap.emergency_proxies.is_empty()
    }

    fn resolve_mascot_pose_and_line(&self, tray_st: TrayStatus) -> (MascotPose, String) {
        // 1. Highest priority: active blocking/casting operations
        if let Some(kind) = self.busy_kind {
            return match kind {
                BusyOpKind::Enabling => (
                    MascotPose::Cast,
                    if self.busy_label.is_empty() {
                        "Разворачиваю туннель… секунду!".into()
                    } else {
                        self.busy_label.clone()
                    },
                ),
                BusyOpKind::Disabling => (
                    MascotPose::Cast,
                    "Аккуратно сворачиваю печать и возвращаю всё назад…".into(),
                ),
                BusyOpKind::Rescanning => (
                    MascotPose::Scout,
                    "Осматриваю установленные клиенты Antigravity…".into(),
                ),
            };
        }

        // 2. Temporary interactive reaction (clicking Agy, snapping a node switch, raising shield)
        if let Some((ov_pose, started, dur)) = self.mascot_override {
            if started.elapsed() < dur {
                if let Some((ref line, at)) = self.mascot_custom_line {
                    if at.elapsed() < dur {
                        return (ov_pose, line.clone());
                    }
                }
                return (ov_pose, "Готово! Держу канал под контролем ✦".into());
            }
        }

        // 3. Antigravity update detected -> Patch pose with silver wrench + scroll!
        if !self.pending_update_targets.is_empty() {
            return (
                MascotPose::Patch,
                format!(
                    "Antigravity обновился ({})! Жми кнопку — за секунду перепатчу.",
                    self.pending_update_targets.join(", ")
                ),
            );
        }

        // 4. Emergency proxy harvesting or initial pool scan
        if self.route_snap.emergency_harvesting {
            return (
                MascotPose::Shield,
                "Ищу живые зарубежные прокси на разных портах (80/3128/8080/1080)…".into(),
            );
        }
        if self.route_snap.checking && !self.is_protection_enabled() {
            let total = self.route_snap.probe_total.max(self.route_snap.providers.len());
            return (
                MascotPose::Cast,
                format!(
                    "Сканирую {total} шлюзов ({}/{}) — уже можно нажимать «Включить»!",
                    self.route_snap.probe_done, total
                ),
            );
        }

        // 5. Recent region refusal auto-switch -> Switch snap pose!
        if let LiveVerdict::RegionRefused { route, at } = &self.live_verdict {
            if at.elapsed() < Duration::from_secs(30) {
                return (
                    MascotPose::Switch,
                    format!("Узел «{route}» заупрямился — щёлк, уже перекинула на резерв!"),
                );
            }
        }

        // 6. Live model response proven -> Joyful Happy pose with crystal!
        if self.is_protection_enabled() {
            if let LiveVerdict::ModelAnswered { route, at } = &self.live_verdict {
                if at.elapsed() < Duration::from_secs(30 * 60) {
                    return (
                        MascotPose::Happy,
                        format!("ИИ ответил через {route}! Барьер пробит насквозь ★"),
                    );
                }
            }
        }

        // 7. Error / no routes
        if tray_st == TrayStatus::Error {
            return (
                MascotPose::Error,
                "Провайдер вредничает… нажми «Найти открытые прокси» или дай секунду автостраховке!".into(),
            );
        }

        // 8. Active protection (distinguish Anti-DPI / Emergency Shield vs normal Active Victory!)
        if self.is_protection_enabled() {
            let ready = self.ready_provider_count();
            if self.cfg.dpi_split_client_hello || (ready == 0 && !self.route_snap.emergency_proxies.is_empty()) {
                return (
                    MascotPose::Shield,
                    format!("Барьер активен: {}", self.route_snap.active_route_label),
                );
            }
            if let Some((ref name, rtt, _)) = self.route_snap.active_provider {
                return (
                    MascotPose::Active,
                    format!("Туннель летит через {name} ({rtt} мс) + {} в запасе. Погнали кодить!", ready.saturating_sub(1)),
                );
            }
            if let Some((ref lbl, _, rtt)) = self.route_snap.detected_local_proxy {
                return (
                    MascotPose::Active,
                    format!("Подхватила локальный VPN ({lbl}, {rtt} мс) — всё готово!"),
                );
            }
            return (
                MascotPose::Active,
                "Защита включена — трафик ИИ в обход, остальная ОС напрямую!".into(),
            );
        }

        // 9. Idle vs Cozy Sleep (after 28s of inactivity while off, wakes up instantly on hover!)
        if !self.mascot_hovered_now && self.last_interaction_at.elapsed() >= Duration::from_secs(28) {
            return (
                MascotPose::Sleep,
                "М-м… если нужен Antigravity — просто жми кнопку, я мигом проснусь…".into(),
            );
        }

        let ready = self.ready_provider_count();
        if ready > 0 {
            (
                MascotPose::Idle,
                format!("{ready} шлюзов на прицеле — жми кнопку, и пробьём барьер!"),
            )
        } else if let Some((ref lbl, _, _)) = self.route_snap.detected_local_proxy {
            (
                MascotPose::Idle,
                format!("Вижу локальный VPN ({lbl})! Нажми — подключу Antigravity."),
            )
        } else {
            (
                MascotPose::Idle,
                "Без системного VPN и прав админа — жми, и погнали ✦".into(),
            )
        }
    }

    fn launch_antigravity_now(&mut self, restart_if_running: bool) {
        let Some(proxy_url) = self.proxy_handle.as_ref().map(|h| h.proxy_url()) else {
            self.set_notice(false, "Сначала включите защиту.");
            return;
        };
        let manager_ls_path = self
            .targets
            .iter()
            .find(|t| t.kind == TargetKind::Manager)
            .and_then(|t| t.path.clone());
        self.last_interaction_at = Instant::now();
        self.set_mascot_reaction(
            MascotPose::Active,
            Duration::from_secs(4),
            if restart_if_running {
                "Перезапускаю Antigravity напрямую с AG_LS_PROXY!"
            } else {
                "Открываю Antigravity сразу с подключённым туннелем ✦"
            },
        );
        self.trigger_ripple();

        let stats = self.stats.clone();
        let shared = self.live_shared.clone();
        let ctx = self.egui_ctx.clone();
        self.rt.spawn(async move {
            let url_for_log = proxy_url.clone();
            let res = tokio::task::spawn_blocking(move || {
                if restart_if_running && !win_env::running_antigravity_processes().is_empty() {
                    let _ = win_env::terminate_antigravity_processes();
                    std::thread::sleep(Duration::from_millis(250));
                }
                win_env::launch_antigravity_with_proxy(manager_ls_path.as_deref(), &proxy_url)
            })
            .await
            .unwrap_or_else(|e| Err(format!("{e}")));

            match res {
                Ok(exe) => {
                    stats
                        .push_log(
                            LogLevel::Gate,
                            format!(
                                "Запущен {} с явным AG_LS_PROXY={url_for_log}",
                                exe.display()
                            ),
                        )
                        .await;
                    if let Ok(mut g) = shared.lock() {
                        g.watchdog_notice =
                            Some("Antigravity запущен с подключённым прокси AgyLink.".into());
                    }
                }
                Err(err) => {
                    stats.push_log(LogLevel::Error, err.clone()).await;
                    if let Ok(mut g) = shared.lock() {
                        g.watchdog_notice = Some(err);
                    }
                }
            }
            ctx.request_repaint();
        });
    }

    fn is_protection_enabled(&self) -> bool {
        if self.preview_active {
            return true;
        }
        self.proxy_handle.is_some()
            && self.user_env_proxy.is_some()
            && !self.any_found_needs_patch()
    }

    fn any_found_needs_patch(&self) -> bool {
        self.targets.iter().any(patcher::needs_repatch)
    }

    fn any_found_patched(&self) -> bool {
        self.targets
            .iter()
            .any(|t| t.path.is_some() && !patcher::needs_repatch(t))
    }

    fn has_antigravity_desktop(&self) -> bool {
        self.targets
            .iter()
            .any(|t| t.kind == TargetKind::Manager && t.path.is_some())
    }

    fn overall_status(&self) -> (TrayStatus, String, String) {
        let anime = self.cfg.anime_mascot;
        if let Some(kind) = self.busy_kind {
            let heading = match (kind, anime) {
                (BusyOpKind::Enabling, true) => "Кастуем туннель...",
                (BusyOpKind::Enabling, false) => "Подключаем Antigravity...",
                (BusyOpKind::Disabling, true) => "Сворачиваем печать...",
                (BusyOpKind::Disabling, false) => "Отключаем и откатываем...",
                (BusyOpKind::Rescanning, _) => "Обновляем статус...",
            };
            let sub = if self.busy_label.is_empty() {
                "Пожалуйста, подождите пару секунд".into()
            } else {
                self.busy_label.clone()
            };
            return (TrayStatus::Checking, heading.into(), sub);
        }

        let proxy_up = self.proxy_handle.is_some() || self.preview_active;
        let env_ok = self.user_env_proxy.is_some() || self.preview_active;
        let route_ok = self.has_any_working_route();

        if !proxy_up || !env_ok {
            let sub = if route_ok {
                if anime {
                    format!(
                        "{} узлов наготове · жми кнопку, и погнали ✦",
                        self.ready_provider_count()
                    )
                } else {
                    format!(
                        "Готово узлов в пуле: {} · нажмите для запуска",
                        self.ready_provider_count()
                    )
                }
            } else if self.route_snap.checking {
                "Ищем быстрые узлы · можно включать уже сейчас".into()
            } else {
                "Системный VPN не требуется · всё локально".into()
            };
            return (TrayStatus::Idle, "Отключено".into(), sub);
        }

        if !self.pending_update_targets.is_empty() {
            let heading = if self.any_found_patched() {
                "Antigravity обновился"
            } else {
                "Требуется патч клиентов"
            };
            return (
                TrayStatus::Checking,
                heading.into(),
                format!(
                    "Нужно пропатчить: {}",
                    self.pending_update_targets.join(", ")
                ),
            );
        }

        if !route_ok && self.route_snap.checking {
            return (
                TrayStatus::Checking,
                "Ищем рабочий выход...".into(),
                "Сканируем пул SmartDNS / DoH / SNI".into(),
            );
        }

        if !route_ok {
            return (
                TrayStatus::Error,
                "Нет доступного выхода".into(),
                "Автостраховка перепроверяет пул в фоне".into(),
            );
        }

        if let LiveVerdict::RegionRefused { route, at } = &self.live_verdict {
            if at.elapsed() < Duration::from_secs(45) {
                return (
                    TrayStatus::Checking,
                    "Переключаем маршрут...".into(),
                    format!("Узел «{route}» получил отказ — уже переключено на резерв"),
                );
            }
        }

        if let LiveVerdict::ModelAnswered { route, at } = &self.live_verdict {
            if at.elapsed() < Duration::from_secs(30 * 60) {
                return (
                    TrayStatus::Active,
                    "Работает отлично".into(),
                    format!("★ Подтверждено ответом ИИ через {route}"),
                );
            }
        }

        (
            TrayStatus::Active,
            "Защита включена".into(),
            "Трафик ИИ идёт через резерв · остальная ОС напрямую".into(),
        )
    }

    fn clean_exit(&mut self) -> ! {
        self.force_exit = true;
        self.stop_proxy();
        self.tray = None;
        std::process::exit(0);
    }

    fn poll_tray(&mut self) {
        if self.quit_flag.load(Ordering::SeqCst) {
            self.clean_exit();
        }
        while let Some(action) = self.tray.as_ref().and_then(|t| t.poll_action()) {
            match action {
                TrayAction::ShowWindow => {
                    self.hidden_in_tray = false;
                    self.hidden_flag.store(false, Ordering::Relaxed);
                }
                TrayAction::Quit => {
                    self.clean_exit();
                }
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        let mut quit_now = false;
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(Key::Q) {
                    quit_now = true;
                } else if i.key_pressed(Key::Num1) {
                    self.tab = ActiveTab::Home;
                } else if i.key_pressed(Key::Num2) {
                    self.tab = ActiveTab::Routes;
                } else if i.key_pressed(Key::Num3) {
                    self.tab = ActiveTab::Logs;
                } else if i.key_pressed(Key::R) && i.modifiers.shift {
                    self.rotate_route_now();
                } else if i.key_pressed(Key::R) && !self.route_snap.checking {
                    self.trigger_probe();
                }
            }
            if i.key_pressed(Key::Escape) && self.notice.is_some() {
                self.notice = None;
            }
        });
        if quit_now {
            self.clean_exit();
        }
    }
}

impl eframe::App for AgyLinkApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.force_exit = true;
        self.stop_proxy();
        self.tray = None;
        // Exit immediately so tokio::runtime::Runtime::drop never blocks waiting on background probes/scans.
        std::process::exit(0);
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_tray();
        self.poll_busy_op();

        if self.start_minimized_pending {
            self.start_minimized_pending = false;
            self.hidden_in_tray = true;
            self.hidden_since = Instant::now();
            self.hidden_flag.store(true, Ordering::Relaxed);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        if ctx.input(|i| i.viewport().close_requested())
            && !self.force_exit
            && !self.quit_flag.load(Ordering::SeqCst)
            && self.cfg.minimize_to_tray
            && self.proxy_handle.is_some()
            && self.tray.is_some()
        {
            self.hidden_in_tray = true;
            self.hidden_since = Instant::now();
            self.hidden_flag.store(true, Ordering::Relaxed);
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        if self.hidden_in_tray
            && self.hidden_since.elapsed() > Duration::from_millis(350)
            && win_env::is_main_window_visible()
        {
            self.hidden_in_tray = false;
            self.hidden_flag.store(false, Ordering::Relaxed);
        }

        self.pull_live_snapshot_nonblocking();

        if let Some(ref out_path) = self.snap_out {
            let mut captured: Option<Arc<egui::ColorImage>> = None;
            ctx.input(|i| {
                for ev in &i.events {
                    if let egui::Event::Screenshot { image, .. } = ev {
                        captured = Some(image.clone());
                    }
                }
            });
            if let Some(img) = captured {
                let _ = save_color_image_png(out_path, &img);
                std::process::exit(0);
            }
            let ready_for_snap = !self.snap_requested
                && self.snap_started_at.elapsed() >= Duration::from_millis(5500)
                && !self.targets.is_empty()
                && !self.route_snap.checking;
            let timeout_snap =
                !self.snap_requested && self.snap_started_at.elapsed() >= Duration::from_secs(16);
            if ready_for_snap || timeout_snap {
                self.snap_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
        }

        if let Some(n) = &self.notice {
            if n.ok && n.created_at.elapsed() >= Duration::from_secs(9) {
                self.notice = None;
            }
        }

        let theme = UiTheme::for_mode(self.cfg.anime_mascot);
        if self.applied_anime_visuals != self.cfg.anime_mascot {
            self.applied_anime_visuals = self.cfg.anime_mascot;
            apply_visuals(ctx, theme);
        }

        let (tray_st, title, subtitle) = self.overall_status();
        if let Some(tray) = &mut self.tray {
            tray.set_status(tray_st, &format!("AgyLink — {title}"));
        }

        if tray_st != self.last_status_for_ripple {
            self.last_status_for_ripple = tray_st;
            self.trigger_ripple();
        }

        let cur_gate_conns = self.stats.gate_conns.load(Ordering::Relaxed);
        if cur_gate_conns > self.last_seen_gate_conns {
            self.last_seen_gate_conns = cur_gate_conns;
            self.packet_pulse_at = Some(Instant::now());
        }
        if self.is_protection_enabled() {
            if self.enabled_since.is_none() {
                self.enabled_since = Some(Instant::now());
            }
        } else {
            self.enabled_since = None;
        }

        // Track mascot pose & live speech line across all 10 Agy illustrations
        let (target_pose, mascot_line) = self.resolve_mascot_pose_and_line(tray_st);
        if target_pose != self.mascot_cur_pose {
            self.mascot_prev_pose = self.mascot_cur_pose;
            self.mascot_cur_pose = target_pose;
            self.mascot_fade_t = 0.0;
        }

        // Zero GPU/UI render cost while tucked in the system tray!
        if self.hidden_in_tray {
            self.last_frame_at = Instant::now();
            ctx.request_repaint_after(Duration::from_secs(3));
            return;
        }

        self.handle_shortcuts(ctx);

        let now = Instant::now();
        let dt = now
            .duration_since(self.last_frame_at)
            .as_secs_f32()
            .clamp(0.001, 0.08);
        self.last_frame_at = now;

        let alpha_fast = 1.0 - (-16.0 * dt).exp();
        let alpha_med = 1.0 - (-9.0 * dt).exp();

        self.tab_pill_pos += (self.tab.index() - self.tab_pill_pos) * alpha_fast;
        if self.mascot_fade_t < 1.0 {
            self.mascot_fade_t = (self.mascot_fade_t + dt * 4.2).min(1.0);
        }

        let target_col = ambient_target_color(tray_st, theme.anime);
        self.ambient_rgb[0] += (target_col.r() as f32 - self.ambient_rgb[0]) * alpha_med;
        self.ambient_rgb[1] += (target_col.g() as f32 - self.ambient_rgb[1]) * alpha_med;
        self.ambient_rgb[2] += (target_col.b() as f32 - self.ambient_rgb[2]) * alpha_med;

        let auto_target = if self.cfg.start_with_windows { 1.0 } else { 0.0 };
        let tray_target = if self.cfg.minimize_to_tray { 1.0 } else { 0.0 };
        self.toggle_autostart_t += (auto_target - self.toggle_autostart_t) * alpha_fast;
        self.toggle_tray_t += (tray_target - self.toggle_tray_t) * alpha_fast;

        if self.busy_kind.is_some() {
            let target = self.busy_target_progress.clamp(0.06, 0.99);
            self.smooth_busy_progress += (target - self.smooth_busy_progress) * alpha_med;
        } else {
            self.smooth_busy_progress = 0.0;
        }

        if self.route_snap.checking {
            let target = if self.route_snap.probe_total > 0 {
                (self.route_snap.probe_done as f32 / self.route_snap.probe_total as f32)
                    .clamp(0.06, 0.98)
            } else {
                0.14
            };
            self.smooth_probe_progress += (target - self.smooth_probe_progress) * alpha_med;
        } else {
            self.smooth_probe_progress = 0.0;
        }

        if let Some((ref active_name, _, _)) = self.route_snap.active_provider {
            let total = self.route_snap.providers.len().max(1);
            if let Some(idx) = self
                .route_snap
                .providers
                .iter()
                .position(|p| p.def.name.eq_ignore_ascii_case(active_name))
            {
                let target_angle = -FRAC_PI_2 + TAU * (idx as f32 / total as f32);
                match self.beam_angle {
                    Some(cur) => {
                        let diff = shortest_angle_diff(cur, target_angle);
                        self.beam_angle = Some(cur + diff * alpha_med);
                    }
                    None => self.beam_angle = Some(target_angle),
                }
            }
        }

        let actively_animating = self.busy_kind.is_some()
            || self.route_snap.checking
            || self.route_snap.emergency_harvesting
            || tray_st == TrayStatus::Checking
            || self.mascot_fade_t < 0.999
            || (self.tab_pill_pos - self.tab.index()).abs() > 0.005
            || self
                .ripple_started_at
                .map(|t| t.elapsed() < Duration::from_millis(900))
                .unwrap_or(false)
            || self
                .packet_pulse_at
                .map(|t| t.elapsed() < Duration::from_millis(1200))
                .unwrap_or(false)
            || self
                .notice
                .as_ref()
                .map(|n| n.created_at.elapsed() < Duration::from_millis(300))
                .unwrap_or(false)
            || self.orb_hover_t > 0.01
            || self.cta_hover_t > 0.01;
        let repaint_ms = if actively_animating {
            16
        } else if tray_st == TrayStatus::Active || theme.anime {
            33
        } else {
            60
        };
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));

        let time_s = ctx.input(|i| i.time) as f32;
        let ambient_color = Color32::from_rgb(
            self.ambient_rgb[0].clamp(0.0, 255.0) as u8,
            self.ambient_rgb[1].clamp(0.0, 255.0) as u8,
            self.ambient_rgb[2].clamp(0.0, 255.0) as u8,
        );

        egui::TopBottomPanel::top("top_nav")
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg_bottom)
                    .stroke(Stroke::new(1.0, theme.border))
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 9,
                        bottom: 9,
                    }),
            )
            .show(ctx, |ui| {
                self.draw_top_bar(ui, theme, tray_st, ambient_color, time_s);
            });

        egui::TopBottomPanel::bottom("bottom_status")
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg_bottom)
                    .stroke(Stroke::new(1.0, theme.border))
                    .inner_margin(egui::Margin::symmetric(16, 5)),
            )
            .show(ctx, |ui| {
                self.draw_bottom_status_bar(ui, theme);
            });

        if theme.anime && self.mascot_textures.is_some() {
            egui::SidePanel::right("mascot_sidebar")
                .resizable(false)
                .exact_width(300.0)
                .frame(
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(10, 13, 19))
                        .stroke(Stroke::new(1.0, theme.border))
                        .inner_margin(egui::Margin::symmetric(14, 12)),
                )
                .show(ctx, |ui| {
                    self.draw_mascot_sidebar(
                        ui,
                        theme,
                        tray_st,
                        &mascot_line,
                        ambient_color,
                        time_s,
                        dt,
                    );
                });
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg_app)
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 12,
                        bottom: 10,
                    }),
            )
            .show(ctx, |ui| {
                let panel_rect = ui.max_rect();
                draw_radial_glow_mesh(
                    ui.painter(),
                    Pos2::new(panel_rect.left() + 180.0, panel_rect.top() + 36.0),
                    panel_rect.width() * 0.42,
                    Color32::from_rgba_unmultiplied(
                        ambient_color.r(),
                        ambient_color.g(),
                        ambient_color.b(),
                        16,
                    ),
                );

                self.draw_switchboard_hero(
                    ui,
                    theme,
                    tray_st,
                    &title,
                    &subtitle,
                    ambient_color,
                    time_s,
                    dt,
                );
                ui.add_space(12.0);
                self.draw_switchboard_tabs_and_toggles(ui, theme);
                ui.add_space(10.0);

                // Toast bar sits cleanly above tab content without inflating the Hero card
                let mut dismiss = false;
                if let Some(toast) = &self.notice {
                    let fade = (toast.created_at.elapsed().as_secs_f32() / 0.22).clamp(0.0, 1.0);
                    dismiss = draw_toast_bar(ui, toast.ok, &toast.message, fade);
                    ui.add_space(8.0);
                }
                if dismiss {
                    self.notice = None;
                }

                match self.tab {
                    ActiveTab::Home => self.draw_overview_tab(ui, theme, time_s),
                    ActiveTab::Routes => self.draw_routes_tab(ui, theme, time_s),
                    ActiveTab::Logs => self.draw_logs_tab(ui, theme, time_s),
                }
            });
    }
}

impl AgyLinkApp {
    fn draw_bottom_status_bar(&self, ui: &mut egui::Ui, theme: UiTheme) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Ctrl+R проверить  ·  Ctrl+Shift+R узел  ·  Ctrl+1/2/3 вкладки  ·  Ctrl+Q выход")
                    .monospace()
                    .size(10.3)
                    .color(TEXT_MUTED),
            );
            if let Some((ref lbl, _, _)) = self.route_snap.detected_local_proxy {
                ui.label(RichText::new("·").size(10.3).color(theme.border));
                ui.label(
                    RichText::new(format!("VPN: {lbl}"))
                        .monospace()
                        .size(10.3)
                        .color(MINT),
                );
            }
            if self.cfg.dpi_split_client_hello {
                ui.label(RichText::new("·").size(10.3).color(theme.border));
                ui.label(RichText::new("Анти-DPI").monospace().size(10.3).color(ROSE_LIGHT));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .monospace()
                        .size(10.3)
                        .color(SLATE),
                );
                let cached = self.route_snap.cached_nodes_count;
                if cached > 0 {
                    ui.label(RichText::new("·").size(10.3).color(theme.border));
                    ui.label(
                        RichText::new(format!("Кеш: {cached}"))
                            .monospace()
                            .size(10.3)
                            .color(TEXT_MUTED),
                    );
                }
                ui.label(RichText::new("·").size(10.3).color(theme.border));
                ui.label(
                    RichText::new("Автостраховка + TLS-реплей")
                        .size(10.3)
                        .color(TEXT_MUTED),
                );
            });
        });
    }

    fn draw_top_bar(
        &mut self,
        ui: &mut egui::Ui,
        theme: UiTheme,
        status: TrayStatus,
        ambient: Color32,
        time_s: f32,
    ) {
        let is_busy = self.busy_kind.is_some();
        let proxy_live = self.proxy_handle.is_some() || self.preview_active;
        let port_tag = if let Some(h) = &self.proxy_handle {
            format!("127.0.0.1:{}", h.port)
        } else if self.preview_active {
            format!("127.0.0.1:{}", self.cfg.proxy_port)
        } else {
            "прокси выкл.".into()
        };

        ui.horizontal(|ui| {
            if theme.anime {
                if let Some(textures) = &self.mascot_textures {
                    draw_emblem_brand_badge(ui, theme, &textures.emblem, ambient, time_s);
                } else {
                    draw_mini_brand_badge(ui, theme, status, ambient, time_s);
                }
            } else {
                draw_mini_brand_badge(ui, theme, status, ambient, time_s);
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("AGYLINK")
                    .strong()
                    .size(14.5)
                    .color(TEXT_PRIMARY),
            );
            ui.label(
                RichText::new("// ROUTE SWITCHBOARD")
                    .monospace()
                    .size(10.8)
                    .color(MINT),
            );
            ui.add_space(6.0);
            pill(
                ui,
                &format!("{} {port_tag}", if proxy_live { "●" } else { "○" }),
                if proxy_live { MINT } else { TEXT_MUTED },
            );
            if self.is_protection_enabled()
                && matches!(
                    &self.live_verdict,
                    LiveVerdict::ModelAnswered { at, .. } if at.elapsed() < Duration::from_secs(30 * 60)
                )
            {
                pill(ui, "★ ОТВЕТ ИИ", EMERALD_BRIGHT);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let quit_btn = egui::Button::new(
                    RichText::new("Выход").size(11.0).color(ROSE_LIGHT),
                )
                .fill(Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 18))
                .stroke(Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 95),
                ))
                .corner_radius(CornerRadius::same(5))
                .min_size(Vec2::new(0.0, 26.0));
                if ui
                    .add(quit_btn)
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text("Полностью выйти из AgyLink и остановить прокси (Ctrl+Q)")
                    .clicked()
                {
                    self.clean_exit();
                }

                let style_lbl = if self.cfg.anime_mascot { "★" } else { "◎" };
                let style_tip = if self.cfg.anime_mascot {
                    "Панель с Agy включена — нажмите для минималистичного режима"
                } else {
                    "Минималистичный режим — нажмите, чтобы вернуть панель с Agy ★"
                };
                let style_btn = egui::Button::new(
                    RichText::new(style_lbl)
                        .size(13.0)
                        .color(if self.cfg.anime_mascot { ROSE_LIGHT } else { TEXT_MUTED }),
                )
                .fill(theme.bg_surface)
                .stroke(Stroke::new(
                    1.0,
                    if self.cfg.anime_mascot {
                        Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 125)
                    } else {
                        theme.border
                    },
                ))
                .corner_radius(CornerRadius::same(5))
                .min_size(Vec2::new(28.0, 26.0));
                if ui
                    .add(style_btn)
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(style_tip)
                    .clicked()
                {
                    self.cfg.anime_mascot = !self.cfg.anime_mascot;
                    self.apply_config_changes(false);
                    self.trigger_ripple();
                }

                let check_lbl = if self.route_snap.checking {
                    "↻ Проверка..."
                } else {
                    "↻ Проверить"
                };
                if ui
                    .add_enabled(!self.route_snap.checking, subtle_button(theme, check_lbl))
                    .on_hover_text("Проверить пул узлов и клиенты (Ctrl+R)")
                    .clicked()
                {
                    self.trigger_probe();
                    self.rescan_targets_async();
                }

                if self.is_protection_enabled() && !is_busy && self.has_antigravity_desktop() {
                    let restart = !self.running_procs.is_empty();
                    let lbl = if restart {
                        "↻ Antigravity"
                    } else {
                        "▶ Antigravity"
                    };
                    let app_btn = egui::Button::new(
                        RichText::new(lbl).strong().size(11.3).color(MINT),
                    )
                    .fill(Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 20))
                    .stroke(Stroke::new(
                        1.0,
                        Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 95),
                    ))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(Vec2::new(0.0, 26.0));
                    if ui
                        .add(app_btn)
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text(
                            "Запустить / перезапустить Antigravity напрямую с AG_LS_PROXY",
                        )
                        .clicked()
                    {
                        self.launch_antigravity_now(restart);
                    }
                }
            });
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_mascot_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        theme: UiTheme,
        status: TrayStatus,
        mascot_line: &str,
        ambient: Color32,
        time_s: f32,
        dt: f32,
    ) {
        let ready = self.ready_provider_count();
        let active_rtt = self
            .route_snap
            .active_provider
            .as_ref()
            .map(|(_, r, _)| *r)
            .or_else(|| self.route_snap.detected_local_proxy.as_ref().map(|(_, _, r)| *r))
            .or_else(|| self.route_snap.emergency_proxies.first().map(|e| e.rtt_ms));
        let gate_conns = self.stats.gate_conns.load(Ordering::Relaxed);

        // Top companion header (clean, zero yellow!)
        ui.horizontal(|ui| {
            let (pose_tag, pose_col) = match self.mascot_cur_pose {
                MascotPose::Active | MascotPose::Happy => ("ONLINE", MINT),
                MascotPose::Cast => ("CASTING", ROSE_LIGHT),
                MascotPose::Shield => ("BARRIER", ROSE_LIGHT),
                MascotPose::Switch => ("SWITCH", CYAN),
                MascotPose::Patch => ("PATCH", ROSE_LIGHT),
                MascotPose::Scout => ("SCOUT", SILVER),
                MascotPose::Sleep => ("SLEEP", TEXT_MUTED),
                MascotPose::Error => ("ALERT", RED),
                MascotPose::Idle => ("READY", SILVER),
            };
            pill(ui, "● AGY", ROSE_LIGHT);
            ui.label(
                RichText::new(pose_tag)
                    .monospace()
                    .size(10.5)
                    .color(pose_col),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(rtt) = active_rtt {
                    draw_ping_bars(ui, rtt, true);
                } else {
                    let (dr, _) = ui.allocate_exact_size(Vec2::new(8.0, 8.0), Sense::hover());
                    ui.painter().circle_filled(dr.center(), 3.0, ambient);
                }
            });
        });

        ui.add_space(8.0);

        // Tall full-bleed Agy companion stage — bottom-anchored portrait like a native Switchboard!
        let stage_w = ui.available_width();
        let stage_h = (ui.available_height() - 208.0).clamp(245.0, 340.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(stage_w, stage_h), Sense::click());
        let hovered = resp.hovered();
        let pressed = resp.is_pointer_button_down_on();
        self.mascot_hovered_now = hovered;
        if hovered {
            self.last_interaction_at = Instant::now();
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }

        let alpha_snap = 1.0 - (-16.0 * dt).exp();
        self.orb_hover_t += ((if hovered { 1.0 } else { 0.0 }) - self.orb_hover_t) * alpha_snap;
        self.orb_press_t +=
            ((if pressed { 1.0 } else { 0.0 }) - self.orb_press_t) * (1.0 - (-24.0 * dt).exp());

        let center = rect.center();
        let p = ui.painter();

        p.rect_filled(rect, CornerRadius::same(6), Color32::from_rgb(12, 16, 23));
        let clipped = p.with_clip_rect(rect.shrink(1.0));

        // Subtle tactical dot grid inside portrait stage
        let mut gy = rect.top() + 14.0;
        while gy < rect.bottom() - 8.0 {
            let mut gx = rect.left() + 14.0;
            while gx < rect.right() - 8.0 {
                clipped.circle_filled(
                    Pos2::new(gx, gy),
                    0.85,
                    Color32::from_rgba_unmultiplied(148, 163, 184, 15),
                );
                gx += 16.0;
            }
            gy += 16.0;
        }
        // Subtle editorial watermark behind her silhouette (clean top-left, zero overlap!)
        clipped.text(
            Pos2::new(rect.left() + 12.0, rect.top() + 6.0),
            egui::Align2::LEFT_TOP,
            "AGY",
            egui::FontId::monospace(42.0),
            Color32::from_rgba_unmultiplied(255, 255, 255, 10),
        );

        let breath = (time_s * 1.9).sin() * 0.5 + 0.5;
        let aura_col = match self.mascot_cur_pose {
            MascotPose::Happy | MascotPose::Active => MINT,
            MascotPose::Shield | MascotPose::Switch | MascotPose::Patch => CRIMSON,
            MascotPose::Error => RED,
            MascotPose::Sleep => Color32::from_rgb(110, 82, 136),
            _ => CRIMSON,
        };
        draw_radial_glow_mesh(
            &clipped,
            Pos2::new(center.x, rect.bottom() - stage_h * 0.36),
            stage_w * (0.58 + self.orb_hover_t * 0.05 + breath * 0.025),
            Color32::from_rgba_unmultiplied(
                aura_col.r(),
                aura_col.g(),
                aura_col.b(),
                (48.0 + self.orb_hover_t * 26.0 + breath * 14.0) as u8,
            ),
        );

        // Magic circle ONLY during active casting/probing (keeps Patch & Idle silhouettes super clean!)
        let is_casting = self.busy_kind.is_some()
            || self.route_snap.checking
            || self.route_snap.emergency_harvesting
            || self.mascot_cur_pose == MascotPose::Cast;
        if is_casting {
            draw_anime_magic_circle(
                &clipped,
                Pos2::new(center.x, rect.bottom() - stage_h * 0.44),
                stage_w * 0.40,
                time_s,
                CRIMSON,
            );
        }

        if let Some(started) = self.ripple_started_at {
            let elapsed = started.elapsed().as_secs_f32();
            if elapsed < 0.85 {
                let t = elapsed / 0.85;
                let ease = 1.0 - (1.0 - t).powi(3);
                clipped.circle_stroke(
                    center,
                    44.0 + ease * 62.0,
                    Stroke::new(
                        1.5 * (1.0 - t * 0.5),
                        Color32::from_rgba_unmultiplied(
                            aura_col.r(),
                            aura_col.g(),
                            aura_col.b(),
                            ((1.0 - t) * 140.0) as u8,
                        ),
                    ),
                );
            }
        }

        let bob_speed = if self.mascot_cur_pose == MascotPose::Sleep { 1.1 } else { 1.9 };
        let bob = (time_s * bob_speed).sin() * 2.0;
        let zoom = 1.0 + self.orb_hover_t * 0.03 - self.orb_press_t * 0.015;
        // Full-bleed bottom-anchored portrait so Agy fills the stage cleanly without floating box gaps
        let art_side = stage_w.min(stage_h) * 0.99 * zoom;
        let art_rect = Rect::from_min_size(
            Pos2::new(
                center.x - art_side * 0.5,
                rect.bottom() - art_side + 4.0 + bob,
            ),
            Vec2::splat(art_side),
        );
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        if let Some(textures) = &self.mascot_textures {
            if self.mascot_fade_t < 0.999 {
                let prev_tex = textures.get(self.mascot_prev_pose);
                clipped.image(
                    prev_tex.id(),
                    art_rect,
                    uv,
                    Color32::from_rgba_unmultiplied(
                        255,
                        255,
                        255,
                        ((1.0 - self.mascot_fade_t) * 255.0) as u8,
                    ),
                );
            }
            let cur_tex = textures.get(self.mascot_cur_pose);
            clipped.image(
                cur_tex.id(),
                art_rect,
                uv,
                Color32::from_rgba_unmultiplied(255, 255, 255, (self.mascot_fade_t * 255.0) as u8),
            );
        }

        if is_casting
            || status == TrayStatus::Active
            || matches!(
                self.mascot_cur_pose,
                MascotPose::Happy | MascotPose::Switch | MascotPose::Shield
            )
        {
            draw_floating_crimson_petals(
                &clipped,
                Pos2::new(center.x, center.y + 8.0),
                stage_w * 0.42,
                time_s,
                is_casting,
            );
        }

        // Crisp subtle stage border + colored bottom hairline accent
        p.rect_stroke(
            rect,
            CornerRadius::same(6),
            Stroke::new(1.0, theme.border),
            egui::StrokeKind::Inside,
        );
        p.line_segment(
            [
                Pos2::new(rect.left() + 14.0, rect.bottom() - 0.8),
                Pos2::new(rect.right() - 14.0, rect.bottom() - 0.8),
            ],
            Stroke::new(
                1.2,
                Color32::from_rgba_unmultiplied(aura_col.r(), aura_col.g(), aura_col.b(), 110),
            ),
        );

        if resp
            .on_hover_text("Кликни по Agy, чтобы поболтать")
            .clicked()
        {
            self.pet_mascot();
        }

        ui.add_space(10.0);

        // Dialogue card with sharp 3px vertical left accent stripe
        let stripe_col = match status {
            TrayStatus::Active => MINT,
            TrayStatus::Checking => ROSE_LIGHT,
            TrayStatus::Error => RED,
            TrayStatus::Idle => CRIMSON,
        };
        let diag_resp = egui::Frame::NONE
            .fill(theme.bg_card)
            .stroke(Stroke::new(1.0, theme.border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(egui::Margin {
                left: 13,
                right: 10,
                top: 9,
                bottom: 9,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(52.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("AGY")
                            .strong()
                            .monospace()
                            .size(10.6)
                            .color(stripe_col),
                    );
                    ui.label(
                        RichText::new(match status {
                            TrayStatus::Active => "LINK ACTIVE",
                            TrayStatus::Checking => "PATCH NEEDED",
                            TrayStatus::Error => "NO ROUTE",
                            TrayStatus::Idle => "STANDBY",
                        })
                        .monospace()
                        .size(10.0)
                        .color(TEXT_MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("клик").size(9.6).color(SLATE));
                    });
                });
                ui.add_space(3.0);
                ui.label(RichText::new(mascot_line).size(11.6).color(TEXT_PRIMARY));
            })
            .response;
        draw_left_accent_stripe(ui.painter(), diag_resp.rect, stripe_col);

        ui.add_space(8.0);

        // 3 perfectly equal KPI tiles using ui.columns(3) — zero yellow!
        let ping_str = active_rtt
            .map(|r| format!("{r}ms"))
            .unwrap_or_else(|| "—".into());
        let ping_col = active_rtt
            .map(|r| ping_color(r, true))
            .unwrap_or(TEXT_MUTED);
        ui.columns(3, |cols| {
            draw_kpi_tile(
                &mut cols[0],
                theme,
                "ЖИВЫХ",
                &ready.to_string(),
                if ready >= 3 { MINT } else if ready >= 1 { ROSE_LIGHT } else { RED },
            );
            draw_kpi_tile(&mut cols[1], theme, "ПИНГ", &ping_str, ping_col);
            draw_kpi_tile(
                &mut cols[2],
                theme,
                "СЕССИЙ",
                &gate_conns.to_string(),
                if gate_conns > 0 { EMERALD_BRIGHT } else { SILVER },
            );
        });

        ui.add_space(8.0);

        // Bottom quick-action button in sidebar
        let custom_ready = matches!(
            self.route_snap.upstream_state,
            UpstreamCheckState::Ready { .. }
        );
        let stale_env_hint = self.is_protection_enabled()
            && !self.running_procs.is_empty()
            && gate_conns == 0
            && self
                .enabled_since
                .map(|t| t.elapsed() >= Duration::from_secs(10))
                .unwrap_or(false);

        if stale_env_hint && self.has_antigravity_desktop() {
            if draw_centered_sidebar_button(
                ui,
                "↻ ПЕРЕЗАПУСТИТЬ С ПРОКСИ",
                MINT,
                EMERALD_BRIGHT,
                Color32::from_rgb(8, 14, 12),
            ) {
                self.launch_antigravity_now(true);
            }
        } else {
            let lbl = if !custom_ready && ready >= 1 {
                "⚡ СМЕНИТЬ УЗЕЛ"
            } else {
                "↻ ПРОВЕРИТЬ ПУЛ"
            };
            if draw_centered_sidebar_button(
                ui,
                lbl,
                Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 20),
                Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 105),
                MINT,
            ) {
                if !custom_ready && ready >= 1 {
                    self.rotate_route_now();
                } else {
                    self.trigger_probe();
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_switchboard_hero(
        &mut self,
        ui: &mut egui::Ui,
        theme: UiTheme,
        status: TrayStatus,
        title: &str,
        subtitle: &str,
        ambient: Color32,
        time_s: f32,
        dt: f32,
    ) {
        let is_busy = self.busy_kind.is_some();
        let ready = self.ready_provider_count();
        let total_en = self
            .route_snap
            .providers
            .iter()
            .filter(|p| p.enabled)
            .count()
            .max(1);
        let custom_ready = matches!(
            self.route_snap.upstream_state,
            UpstreamCheckState::Ready { .. }
        );
        let installed_cnt = self.targets.iter().filter(|t| t.path.is_some()).count();
        let patched_cnt = self
            .targets
            .iter()
            .filter(|t| {
                t.path.is_some()
                    && !patcher::needs_repatch(t)
                    && t.gate != GateState::Unknown
                    && t.gate != GateState::Ambiguous
            })
            .count();

        let mut primary_triggered = false;
        let mut rotate_triggered = false;

        hero_card_frame(ui, theme, ambient, |ui| {
            // Top row: status badge + headline on left, action buttons cleanly on right
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        let (badge_lbl, badge_col) = match status {
                            TrayStatus::Active => ("● АКТИВЕН", MINT),
                            TrayStatus::Checking => ("● ТРЕБУЕТ ДЕЙСТВИЯ", ROSE_LIGHT),
                            TrayStatus::Error => ("● НЕТ МАРШРУТА", RED),
                            TrayStatus::Idle => ("○ ОТКЛЮЧЕНО", TEXT_MUTED),
                        };
                        pill(ui, badge_lbl, badge_col);
                        if custom_ready {
                            pill(ui, "СВОЙ ВЫХОД", CYAN);
                        } else if let Some((ref name, rtt, proven)) = self.route_snap.active_provider {
                            let tag = if proven {
                                format!("★ {name} · {rtt}мс")
                            } else {
                                format!("{name} · {rtt}мс")
                            };
                            pill(ui, &tag, ping_color(rtt, true));
                        } else if let Some((ref lbl, _, rtt)) = self.route_snap.detected_local_proxy {
                            pill(ui, &format!("{lbl} · {rtt}мс"), MINT);
                        }
                    });
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(title)
                            .strong()
                            .size(19.0)
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(RichText::new(subtitle).size(11.6).color(TEXT_SECONDARY));
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(196.0, 38.0),
                        egui::Layout::top_down(egui::Align::Center),
                        |ui| {
                            if self.draw_primary_cta(ui, theme, time_s, dt) {
                                primary_triggered = true;
                            }
                        },
                    );
                    if !custom_ready && ready >= 1 {
                        ui.add_space(4.0);
                        let rot_btn = egui::Button::new(
                            RichText::new("↻ Сменить").size(11.6).color(TEXT_PRIMARY),
                        )
                        .fill(theme.bg_surface)
                        .stroke(Stroke::new(1.0, theme.border_hi))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(88.0, 38.0));
                        if ui
                            .add(rot_btn)
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text("Переключиться на следующий живой узел (Ctrl+Shift+R)")
                            .clicked()
                        {
                            rotate_triggered = true;
                        }
                    }
                });
            });

            ui.add_space(12.0);

            // Two perfectly aligned 12-segment bars with generous 20px column gutter
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.x = 20.0;
                ui.columns(2, |cols| {
                    let frac = if custom_ready {
                        1.0
                    } else {
                        (ready as f32 / total_en as f32).clamp(0.0, 1.0)
                    };
                    let val_txt = if custom_ready {
                        "100%".to_string()
                    } else {
                        format!("{ready} / {total_en}")
                    };
                    let col = if custom_ready || ready >= 4 {
                        MINT
                    } else if ready >= 1 {
                        ROSE_LIGHT
                    } else {
                        RED
                    };
                    draw_segmented_bar(&mut cols[0], theme, "ПУЛ МАРШРУТОВ", &val_txt, frac, col, 12);

                    let c_frac = if installed_cnt == 0 {
                        0.0
                    } else {
                        (patched_cnt as f32 / installed_cnt as f32).clamp(0.0, 1.0)
                    };
                    let c_txt = if self.targets.is_empty() {
                        "...".into()
                    } else if installed_cnt == 0 {
                        "0 / 0".into()
                    } else {
                        format!("{patched_cnt} / {installed_cnt}")
                    };
                    let c_col = if installed_cnt > 0 && patched_cnt == installed_cnt {
                        MINT
                    } else if patched_cnt > 0 {
                        ROSE_LIGHT
                    } else {
                        TEXT_MUTED
                    };
                    draw_segmented_bar(&mut cols[1], theme, "КЛИЕНТЫ НА ПК", &c_txt, c_frac, c_col, 12);
                });
            });

            if is_busy {
                ui.add_space(8.0);
                draw_action_progress(
                    ui,
                    theme,
                    self.smooth_busy_progress,
                    &self.busy_label,
                    time_s,
                );
            } else if self.route_snap.checking {
                ui.add_space(8.0);
                draw_probe_progress(
                    ui,
                    theme,
                    self.smooth_probe_progress,
                    self.route_snap.probe_done,
                    self.route_snap.probe_total,
                    ready,
                    time_s,
                );
            } else if self.route_snap.emergency_harvesting {
                ui.add_space(8.0);
                draw_action_progress(
                    ui,
                    theme,
                    ((time_s * 0.35).sin() * 0.3 + 0.55).clamp(0.2, 0.9),
                    "Ищем открытые прокси на разных портах...",
                    time_s,
                );
            }
        });

        if primary_triggered {
            self.last_interaction_at = Instant::now();
            self.handle_primary_action();
        }
        if rotate_triggered {
            self.rotate_route_now();
        }
    }

    fn draw_switchboard_tabs_and_toggles(&mut self, ui: &mut egui::Ui, theme: UiTheme) {
        let ready = self.ready_provider_count();
        ui.horizontal(|ui| {
            let tabs = [
                (ActiveTab::Home, "ОБЗОР".to_string()),
                (ActiveTab::Routes, format!("УЗЛЫ [{ready}]")),
                (ActiveTab::Logs, "ЛОГ".to_string()),
            ];
            for (target, lbl) in tabs {
                let active = self.tab == target;
                let btn = egui::Button::new(
                    RichText::new(lbl)
                        .strong()
                        .monospace()
                        .size(11.2)
                        .color(if active { MINT } else { TEXT_MUTED }),
                )
                .fill(if active {
                    Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 16)
                } else {
                    theme.bg_card
                })
                .stroke(Stroke::new(
                    1.0,
                    if active {
                        Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 95)
                    } else {
                        theme.border
                    },
                ))
                .corner_radius(CornerRadius::same(5))
                .min_size(Vec2::new(0.0, 28.0));
                let resp = ui.add(btn).on_hover_cursor(CursorIcon::PointingHand);
                if active {
                    let r = resp.rect;
                    ui.painter().line_segment(
                        [
                            Pos2::new(r.left() + 6.0, r.bottom() - 1.0),
                            Pos2::new(r.right() - 6.0, r.bottom() - 1.0),
                        ],
                        Stroke::new(2.0, MINT),
                    );
                }
                if resp.clicked() {
                    self.tab = target;
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut changed = false;
                if draw_toggle_switch(
                    ui,
                    theme,
                    "В трей",
                    &mut self.cfg.minimize_to_tray,
                    self.toggle_tray_t,
                    "При закрытии крестиком сворачивать в трей, не разрывая прокси",
                ) {
                    changed = true;
                }
                ui.add_space(8.0);
                if draw_toggle_switch(
                    ui,
                    theme,
                    "Автозапуск",
                    &mut self.cfg.start_with_windows,
                    self.toggle_autostart_t,
                    "Запускать AgyLink свёрнутым в трей при входе в Windows",
                ) {
                    if let Err(e) = win_env::set_autostart(self.cfg.start_with_windows) {
                        self.set_notice(false, e);
                        self.cfg.start_with_windows = win_env::is_autostart_enabled();
                    } else {
                        changed = true;
                    }
                }
                if changed {
                    self.apply_config_changes(false);
                }
            });
        });
    }

    fn draw_overview_tab(&mut self, ui: &mut egui::Ui, theme: UiTheme, time_s: f32) {
        let is_busy = self.busy_kind.is_some();
        let gate_conns_now = self.stats.gate_conns.load(Ordering::Relaxed);
        let stale_env_hint = self.is_protection_enabled()
            && !self.running_procs.is_empty()
            && gate_conns_now == 0
            && self
                .enabled_since
                .map(|t| t.elapsed() >= Duration::from_secs(12))
                .unwrap_or(false);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Warning banner if Antigravity started before AG_LS_PROXY propagated
                if stale_env_hint && self.has_antigravity_desktop() {
                    let mut restart_now = false;
                    egui::Frame::NONE
                        .fill(Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 20))
                        .stroke(Stroke::new(
                            1.0,
                            Color32::from_rgba_unmultiplied(ROSE_LIGHT.r(), ROSE_LIGHT.g(), ROSE_LIGHT.b(), 100),
                        ))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(10, 7))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Antigravity запущен без AG_LS_PROXY — перезапустите с прокси.")
                                        .size(11.6)
                                        .color(ROSE_LIGHT),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui
                                        .add(subtle_button(theme, "↻ Перезапустить"))
                                        .clicked()
                                    {
                                        restart_now = true;
                                    }
                                });
                            });
                        });
                    if restart_now {
                        self.launch_antigravity_now(true);
                    }
                    ui.add_space(8.0);
                }

                // 1. TRUE 2x2 Tactical Client Cards Grid via ui.columns(2) — left accent bar + subtle hazard stripes!
                let env_on = self.user_env_proxy.is_some() || self.preview_active;
                let mut single_op: Option<(TargetKind, bool)> = None;
                let mut browse_kind: Option<TargetKind> = None;
                let targets_clone = self.targets.clone();
                if targets_clone.is_empty() {
                    card_frame(ui, theme, |ui| {
                        ui.label(
                            RichText::new("Определяем установленные клиенты Antigravity...")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });
                    ui.add_space(10.0);
                } else {
                    for pair in targets_clone.chunks(2) {
                        ui.columns(2, |cols| {
                            for (col_idx, item) in pair.iter().enumerate() {
                                let col_ui = &mut cols[col_idx];
                                let friendly = match item.kind {
                                    TargetKind::Cli => "Antigravity CLI (agy)",
                                    TargetKind::Manager => "Antigravity Manager",
                                    TargetKind::Ide => "Antigravity IDE",
                                    TargetKind::Extension => "Расширение VS Code",
                                };
                                let (st_label, st_col) = match item.gate {
                                    GateState::Missing => ("Не найден", TEXT_MUTED),
                                    GateState::Patched
                                        if !item.kind.supports_proxy_var()
                                            || item.proxy_var == ProxyVarState::Patched =>
                                    {
                                        if env_on {
                                            ("Подключено", MINT)
                                        } else {
                                            ("Пропатчен", SILVER)
                                        }
                                    }
                                    GateState::Patched | GateState::Unpatched => {
                                        ("Нужен патч", ROSE_LIGHT)
                                    }
                                    GateState::Unknown | GateState::Ambiguous => {
                                        ("Неизвестная сборка", RED)
                                    }
                                };
                                let needs_attention = st_col == ROSE_LIGHT || st_col == RED;
                                let stripe_col = if st_col == MINT {
                                    MINT
                                } else if needs_attention {
                                    CRIMSON
                                } else if item.path.is_some() {
                                    SILVER
                                } else {
                                    Color32::from_rgb(42, 54, 75)
                                };
                                let frame_stroke = if st_col == MINT {
                                    Color32::from_rgba_unmultiplied(MINT.r(), MINT.g(), MINT.b(), 68)
                                } else if needs_attention {
                                    Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 115)
                                } else {
                                    theme.border
                                };
                                let bg_fill = if needs_attention {
                                    Color32::from_rgb(19, 15, 22)
                                } else {
                                    theme.bg_card
                                };
                                let resp = egui::Frame::NONE
                                    .fill(bg_fill)
                                    .stroke(Stroke::new(1.0, frame_stroke))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(egui::Margin {
                                        left: 14,
                                        right: 11,
                                        top: 10,
                                        bottom: 9,
                                    })
                                    .show(col_ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.set_min_height(88.0);
                                        ui.vertical(|ui| {
                                            // Row 1: Client title + sharp status badge
                                            ui.horizontal(|ui| {
                                                let (dr, _) = ui.allocate_exact_size(
                                                    Vec2::new(7.0, 7.0),
                                                    Sense::hover(),
                                                );
                                                ui.painter().circle_filled(dr.center(), 3.0, st_col);
                                                ui.label(
                                                    RichText::new(friendly)
                                                        .strong()
                                                        .size(13.0)
                                                        .color(if item.path.is_some() {
                                                            TEXT_PRIMARY
                                                        } else {
                                                            TEXT_MUTED
                                                        }),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        pill(ui, st_label, st_col);
                                                    },
                                                );
                                            });
                                            ui.add_space(5.0);
                                            // Row 2: Clean detail summary on its own line
                                            let detail_txt = if item.path.is_some() {
                                                shorten_end(&item.detail, 45)
                                            } else {
                                                "Приложение не обнаружено на этом ПК".into()
                                            };
                                            ui.label(
                                                RichText::new(detail_txt)
                                                    .size(11.2)
                                                    .color(if item.path.is_some() {
                                                        TEXT_SECONDARY
                                                    } else {
                                                        TEXT_MUTED
                                                    }),
                                            );
                                            ui.add_space(8.0);
                                            // Subtle hairline divider before card footer
                                            let sep_w = ui.available_width();
                                            let (sr, _) = ui.allocate_exact_size(
                                                Vec2::new(sep_w, 1.0),
                                                Sense::hover(),
                                            );
                                            ui.painter().line_segment(
                                                [sr.left_center(), sr.right_center()],
                                                Stroke::new(
                                                    1.0,
                                                    Color32::from_rgba_unmultiplied(148, 163, 184, 24),
                                                ),
                                            );
                                            ui.add_space(6.0);
                                            // Row 3: Short path left + crisp action buttons right
                                            ui.horizontal(|ui| {
                                                let need_patch_btn = item.path.is_some()
                                                    && patcher::needs_repatch(item);
                                                let max_chars = if need_patch_btn && item.has_backup {
                                                    18
                                                } else if need_patch_btn || item.has_backup || item.path.is_none() {
                                                    24
                                                } else {
                                                    38
                                                };
                                                let ptxt = item
                                                    .path
                                                    .as_ref()
                                                    .map(|p| {
                                                        shorten_path(
                                                            &p.display().to_string(),
                                                            max_chars,
                                                        )
                                                    })
                                                    .unwrap_or_else(|| "не установлен".into());
                                                ui.label(
                                                    RichText::new(ptxt)
                                                        .monospace()
                                                        .size(10.2)
                                                        .color(SLATE),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        if need_patch_btn {
                                                            let pbtn = egui::Button::new(
                                                                RichText::new("⚡ ПАТЧ")
                                                                    .strong()
                                                                    .size(10.8)
                                                                    .color(Color32::WHITE),
                                                            )
                                                            .fill(CRIMSON)
                                                            .stroke(Stroke::new(1.0, ROSE_LIGHT))
                                                            .corner_radius(CornerRadius::same(4))
                                                            .min_size(Vec2::new(66.0, 23.0));
                                                            if ui
                                                                .add_enabled(!is_busy, pbtn)
                                                                .on_hover_cursor(CursorIcon::PointingHand)
                                                                .clicked()
                                                            {
                                                                single_op = Some((item.kind, false));
                                                            }
                                                        }
                                                        if item.has_backup
                                                            && ui
                                                                .add_enabled(
                                                                    !is_busy,
                                                                    subtle_button(theme, "Откат"),
                                                                )
                                                                .on_hover_cursor(CursorIcon::PointingHand)
                                                                .clicked()
                                                        {
                                                            single_op = Some((item.kind, true));
                                                        }
                                                        if item.path.is_none()
                                                            && ui
                                                                .add(subtle_button(theme, "Указать…"))
                                                                .on_hover_cursor(CursorIcon::PointingHand)
                                                                .on_hover_text("Выбрать исполняемый файл вручную")
                                                                .clicked()
                                                        {
                                                            browse_kind = Some(item.kind);
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                    })
                                    .response;
                                if needs_attention {
                                    draw_diagonal_stripes(
                                        col_ui.painter(),
                                        resp.rect.shrink(1.0),
                                        Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 14),
                                    );
                                }
                                draw_left_accent_stripe(col_ui.painter(), resp.rect, stripe_col);
                                if let Some(p) = &item.path {
                                    resp.on_hover_text(format!("{}\n{}", p.display(), item.detail));
                                }
                            }
                        });
                        ui.add_space(9.0);
                    }
                }
                if let Some(kind) = browse_kind {
                    if let Some(chosen) = rfd::FileDialog::new()
                        .set_title(format!("Выберите {}", kind.label()))
                        .pick_file()
                    {
                        let s = chosen.display().to_string();
                        match kind {
                            TargetKind::Cli => self.cfg.custom_paths.cli = Some(s),
                            TargetKind::Manager => self.cfg.custom_paths.manager = Some(s),
                            TargetKind::Ide => self.cfg.custom_paths.ide = Some(s),
                            TargetKind::Extension => self.cfg.custom_paths.extension = Some(s),
                        }
                        let _ = self.cfg.save();
                        self.rescan_targets_async();
                    }
                }
                if let Some((kind, restore)) = single_op {
                    self.patch_or_restore_single_async(kind, restore);
                }

                // 2. Clean 4-Column Failover Strip + Interactive 24-Node Constellation
                let mut pinned_node: Option<String> = None;
                let mut start_em_harvest = false;
                card_frame(ui, theme, |ui| {
                    let ready = self.ready_provider_count();
                    let total_en = self
                        .route_snap
                        .providers
                        .iter()
                        .filter(|p| p.enabled)
                        .count();
                    let custom_ready = matches!(
                        self.route_snap.upstream_state,
                        UpstreamCheckState::Ready { .. }
                    );
                    let vpn_on = self.route_snap.detected_local_proxy.is_some();
                    let em_n = self.route_snap.emergency_proxies.len();

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("4-УРОВНЕВАЯ СТРАХОВКА")
                                .strong()
                                .monospace()
                                .size(10.8)
                                .color(TEXT_SECONDARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Все узлы →").size(11.3).color(MINT),
                                    )
                                    .frame(false),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.tab = ActiveTab::Routes;
                            }
                        });
                    });

                    ui.add_space(8.0);
                    ui.columns(4, |cols| {
                        draw_tier_slot(
                            &mut cols[0],
                            theme,
                            "01 · СВОИ",
                            if custom_ready { "Активен" } else { "Не заданы" },
                            if custom_ready { MINT } else { TEXT_MUTED },
                            "Свои http/https/socks5h/socks4a/sni прокси (вкладка «Узлы»)",
                            false,
                        );
                        draw_tier_slot(
                            &mut cols[1],
                            theme,
                            "02 · SMARTDNS",
                            &format!("{ready} / {total_en} живых"),
                            if ready > 0 { MINT } else { RED },
                            "24 независимых SmartDNS / DoH / DoT / SNI шлюза",
                            false,
                        );
                        draw_tier_slot(
                            &mut cols[2],
                            theme,
                            "03 · ЛОК. VPN",
                            if vpn_on { "Подхвачен" } else { "Не найден" },
                            if vpn_on { MINT } else { TEXT_MUTED },
                            "Автопоиск 20 портов (v2rayN, Hiddify, Clash, WARP, Tor)",
                            false,
                        );
                        let em_sub = if self.route_snap.emergency_harvesting {
                            "Поиск...".to_string()
                        } else if em_n > 0 {
                            format!("{em_n} живых")
                        } else {
                            "↻ Найти порты".to_string()
                        };
                        if draw_tier_slot(
                            &mut cols[3],
                            theme,
                            "04 · ПОРТЫ",
                            &em_sub,
                            if em_n > 0 {
                                MINT
                            } else if self.route_snap.emergency_harvesting {
                                ROSE_LIGHT
                            } else {
                                CYAN
                            },
                            "Нажмите, чтобы найти открытые зарубежные HTTP/SOCKS прокси с проверкой TLS Google",
                            true,
                        ) {
                            start_em_harvest = true;
                        }
                    });

                    ui.add_space(8.0);
                    if let Some(clicked_name) =
                        self.draw_node_constellation_bar(ui, theme, custom_ready, time_s)
                    {
                        pinned_node = Some(clicked_name);
                    }
                });

                if start_em_harvest {
                    self.trigger_emergency_harvest();
                }
                if let Some(node_name) = pinned_node {
                    self.pin_provider_now(&node_name);
                }
            });
    }

    fn draw_primary_cta(&mut self, ui: &mut egui::Ui, theme: UiTheme, time_s: f32, dt: f32) -> bool {
        let is_busy = self.busy_kind.is_some();
        let enabled = self.is_protection_enabled();
        let needs_update = self.proxy_handle.is_some()
            && self.user_env_proxy.is_some()
            && !self.pending_update_targets.is_empty()
            && self.any_found_patched();
        let needs_first_patch = !enabled || self.any_found_needs_patch();

        let (cta_label, c_left, c_right, border_c, text_c) = if let Some(kind) = self.busy_kind {
            let dots = match ((time_s * 3.0) as usize) % 4 {
                0 => "",
                1 => ".",
                2 => "..",
                _ => "...",
            };
            let lbl = match kind {
                BusyOpKind::Enabling => format!("ПОДКЛЮЧАЕМ{dots}"),
                BusyOpKind::Disabling => format!("ОТКЛЮЧАЕМ{dots}"),
                BusyOpKind::Rescanning => format!("СКАНИРУЕМ{dots}"),
            };
            (
                lbl,
                theme.bg_card_hi,
                theme.bg_surface,
                theme.border_hi,
                TEXT_SECONDARY,
            )
        } else if needs_update {
            let lbl = if self.running_procs.is_empty() {
                "↻ ВОССТАНОВИТЬ".to_string()
            } else {
                "↻ ЗАКРЫТЬ И ПАТЧ".to_string()
            };
            (lbl, CRIMSON_DEEP, CRIMSON, ROSE_LIGHT, Color32::WHITE)
        } else if needs_first_patch {
            let lbl = if self.running_procs.is_empty() {
                "⚡ ВКЛЮЧИТЬ".to_string()
            } else {
                "⚡ ЗАКРЫТЬ И ВКЛЮЧИТЬ".to_string()
            };
            (
                lbl,
                theme.cta_left,
                theme.cta_right,
                theme.cta_border,
                Color32::from_rgb(8, 15, 13),
            )
        } else {
            (
                "■ ОТКЛЮЧИТЬ".to_string(),
                Color32::from_rgb(46, 18, 28),
                Color32::from_rgb(36, 14, 22),
                Color32::from_rgb(168, 42, 68),
                Color32::from_rgb(254, 205, 211),
            )
        };

        draw_gradient_cta_button(
            ui,
            &cta_label,
            c_left,
            c_right,
            border_c,
            text_c,
            !is_busy,
            &mut self.cta_hover_t,
            time_s,
            dt,
        ) && !is_busy
    }

    /// Compact interactive constellation strip showing all 24 real pool nodes (click any green node to switch!).
    fn draw_node_constellation_bar(
        &self,
        ui: &mut egui::Ui,
        theme: UiTheme,
        custom_ready: bool,
        time_s: f32,
    ) -> Option<String> {
        let providers = &self.route_snap.providers;
        if providers.is_empty() {
            return None;
        }
        let w = ui.available_width();
        let h = 22.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
        let n = providers.len();
        let step = w / (n as f32);
        let active_name = self
            .route_snap
            .active_provider
            .as_ref()
            .map(|(nm, _, _)| nm.as_str());
        let now_inst = Instant::now();
        let mut clicked = None;

        for (idx, prov) in providers.iter().enumerate() {
            let cx = rect.left() + step * (idx as f32 + 0.5);
            let cy = rect.center().y;
            let pos = Pos2::new(cx, cy);
            let hit = Rect::from_center_size(pos, Vec2::new(step.max(16.0), h));
            let is_ready = prov.enabled && matches!(prov.state, ProviderState::Ready { .. });
            let is_active = !custom_ready
                && active_name
                    .map(|a| a.eq_ignore_ascii_case(&prov.def.name))
                    .unwrap_or(false);
            let penalized = prov.penalized_until.map(|t| now_inst < t).unwrap_or(false);

            let resp = ui.interact(
                hit,
                ui.id().with(("node_bar", idx)),
                if is_ready { Sense::click() } else { Sense::hover() },
            );
            if resp.hovered() && is_ready {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if resp.clicked() && is_ready && !is_active {
                clicked = Some(prov.def.name.clone());
            }

            let hov = if resp.hovered() { 1.6 } else { 0.0 };
            let p = ui.painter();

            if is_active {
                let pulse = (time_s * 3.0).sin() * 0.5 + 0.5;
                let glow_c = if theme.anime { CRIMSON } else { EMERALD };
                p.circle_filled(
                    pos,
                    7.2 + pulse * 2.0 + hov,
                    Color32::from_rgba_unmultiplied(glow_c.r(), glow_c.g(), glow_c.b(), 65),
                );
                draw_four_point_star(p, pos, 5.2 + hov * 0.5, Color32::WHITE);
            } else if is_ready {
                let col = if penalized {
                    ROSE_LIGHT
                } else if prov.proven {
                    SILVER
                } else {
                    EMERALD
                };
                p.circle_filled(
                    pos,
                    5.2 + hov,
                    Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 38),
                );
                p.circle_filled(pos, 3.1 + hov * 0.4, col);
            } else if matches!(prov.state, ProviderState::Checking) {
                let tw = ((time_s * 5.0 + idx as f32 * 0.6).sin() * 0.5 + 0.5) as f32;
                p.circle_filled(
                    pos,
                    2.6,
                    Color32::from_rgba_unmultiplied(
                        theme.accent_soft.r(),
                        theme.accent_soft.g(),
                        theme.accent_soft.b(),
                        (90.0 + tw * 140.0) as u8,
                    ),
                );
            } else {
                p.circle_filled(
                    pos,
                    2.0 + hov * 0.3,
                    Color32::from_rgba_unmultiplied(120, 126, 146, 70),
                );
            }

            let tip = if is_active {
                format!("{} (активный узел)\n{}", prov.def.name, prov.state.short_ru())
            } else if is_ready {
                format!(
                    "{}\n{}\nКликните, чтобы переключиться на этот узел",
                    prov.def.name,
                    prov.state.short_ru()
                )
            } else {
                format!("{}\n{}", prov.def.name, prov.state.short_ru())
            };
            resp.on_hover_text(tip);
        }
        clicked
    }

    fn draw_routes_tab(&mut self, ui: &mut egui::Ui, theme: UiTheme, time_s: f32) {
        let is_busy = self.busy_kind.is_some();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // 1. Free SmartDNS / DoH / SNI pool (24 nodes in a crisp 2-column grid — top of tab!)
                let mut pin_requested: Option<String> = None;
                card_frame(ui, theme, |ui| {
                    let mut providers = self.route_snap.providers.clone();
                    let ready = self.ready_provider_count();
                    let penalized = self.penalized_provider_count();
                    let total_en = providers.iter().filter(|p| p.enabled).count();
                    let active_name = self
                        .route_snap
                        .active_provider
                        .as_ref()
                        .map(|(n, _, _)| n.clone());

                    // Sort for instant scanning: Active #1 -> Ready by fastest RTT -> Checking -> Offline
                    providers.sort_by_key(|p| {
                        let is_act = active_name
                            .as_deref()
                            .map(|a| a.eq_ignore_ascii_case(&p.def.name))
                            .unwrap_or(false);
                        if is_act {
                            return (0u8, 0u64);
                        }
                        if !p.enabled {
                            return (4, u64::MAX);
                        }
                        match p.state {
                            ProviderState::Ready { rtt_ms, .. } => (1, rtt_ms),
                            ProviderState::Checking | ProviderState::Untested => (2, u64::MAX),
                            ProviderState::NoSubstitution | ProviderState::Failed(_) => {
                                (3, u64::MAX)
                            }
                        }
                    });

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Пул SmartDNS / DoH / SNI")
                                .strong()
                                .size(13.2)
                                .color(TEXT_PRIMARY),
                        );
                        let bcol = if ready >= 2 {
                            MINT
                        } else if ready == 1 {
                            ROSE_LIGHT
                        } else {
                            TEXT_MUTED
                        };
                        pill(ui, &format!("Живых: {ready}/{total_en}"), bcol);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let lbl = if self.route_snap.checking {
                                "Проверка..."
                            } else {
                                "↻ Проверить все"
                            };
                            if ui
                                .add_enabled(!self.route_snap.checking, subtle_button(theme, lbl))
                                .clicked()
                            {
                                self.trigger_probe();
                            }
                            if penalized > 0
                                && ui.add(subtle_button(theme, "Снять штрафы")).clicked()
                            {
                                self.reset_penalties_and_recheck(false);
                            }
                        });
                    });

                    ui.label(
                        RichText::new("Нажмите на любой живой узел, чтобы переключиться именно на него.")
                            .size(11.1)
                            .color(TEXT_MUTED),
                    );

                    if self.route_snap.checking {
                        ui.add_space(7.0);
                        draw_probe_progress(
                            ui,
                            theme,
                            self.smooth_probe_progress,
                            self.route_snap.probe_done,
                            self.route_snap.probe_total,
                            ready,
                            time_s,
                        );
                    }

                    ui.add_space(7.0);

                    let mut toggled: Option<(String, bool)> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("routes_pool_scroll")
                        .max_height(215.0)
                        .show(ui, |ui| {
                            for pair in providers.chunks(2) {
                                ui.columns(2, |cols| {
                                    for (c_idx, p) in pair.iter().enumerate() {
                                        let col_ui = &mut cols[c_idx];
                                        let is_active = active_name
                                            .as_deref()
                                            .map(|a| a.eq_ignore_ascii_case(&p.def.name))
                                            .unwrap_or(false);
                                        let is_ready = p.enabled
                                            && matches!(p.state, ProviderState::Ready { .. });
                                        let row_id = col_ui.id().with(("prov_row", &p.def.name));
                                        let hovered = col_ui
                                            .ctx()
                                            .memory(|m| m.data.get_temp::<bool>(row_id))
                                            .unwrap_or(false);
                                        let act_col = theme.accent;
                                        let row_fill = if is_active {
                                            Color32::from_rgba_unmultiplied(
                                                act_col.r(),
                                                act_col.g(),
                                                act_col.b(),
                                                22,
                                            )
                                        } else if hovered {
                                            theme.bg_card_hi
                                        } else {
                                            theme.bg_surface
                                        };
                                        let row_stroke = if is_active {
                                            Stroke::new(
                                                1.0,
                                                Color32::from_rgba_unmultiplied(
                                                    act_col.r(),
                                                    act_col.g(),
                                                    act_col.b(),
                                                    105,
                                                ),
                                            )
                                        } else {
                                            Stroke::new(1.0, theme.border)
                                        };

                                        let row_resp = egui::Frame::NONE
                                            .fill(row_fill)
                                            .stroke(row_stroke)
                                            .corner_radius(CornerRadius::same(5))
                                            .inner_margin(egui::Margin {
                                                left: 10,
                                                right: 8,
                                                top: 5,
                                                bottom: 5,
                                            })
                                            .show(col_ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.horizontal(|ui| {
                                                    let mut en = p.enabled;
                                                    if ui.checkbox(&mut en, "").changed() {
                                                        toggled = Some((p.def.name.clone(), en));
                                                    }
                                                    let name_display = if p.proven {
                                                        format!("★ {}", p.def.name)
                                                    } else {
                                                        p.def.name.clone()
                                                    };
                                                    let hover = p
                                                        .def
                                                        .doh
                                                        .as_deref()
                                                        .or(p.def.dot.as_deref())
                                                        .or_else(|| {
                                                            p.def.udp.first().map(|s| s.as_str())
                                                        })
                                                        .or_else(|| {
                                                            p.def
                                                                .fallback_sni
                                                                .first()
                                                                .map(|s| s.as_str())
                                                        })
                                                        .unwrap_or(&p.def.note);

                                                    let name_btn = egui::Button::new(
                                                        RichText::new(name_display)
                                                            .strong()
                                                            .size(11.8)
                                                            .color(if p.proven {
                                                                EMERALD_BRIGHT
                                                            } else if is_active {
                                                                MINT
                                                            } else if is_ready {
                                                                TEXT_PRIMARY
                                                            } else {
                                                                TEXT_MUTED
                                                            }),
                                                    )
                                                    .frame(false);
                                                    let mut resp = ui.add(name_btn);
                                                    if is_ready && !is_active {
                                                        resp = resp.on_hover_cursor(
                                                            CursorIcon::PointingHand,
                                                        );
                                                    }
                                                    if resp.clicked() && is_ready && !is_active {
                                                        pin_requested = Some(p.def.name.clone());
                                                    }
                                                    resp.on_hover_text(if is_ready && !is_active {
                                                        format!(
                                                            "{}\n{}\nКликните, чтобы выбрать этот узел",
                                                            p.def.note, hover
                                                        )
                                                    } else {
                                                        format!("{}\n{}", p.def.note, hover)
                                                    });

                                                    let penalized_now = p
                                                        .penalized_until
                                                        .map(|t| Instant::now() < t)
                                                        .unwrap_or(false);

                                                    ui.with_layout(
                                                        egui::Layout::right_to_left(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            if !p.enabled {
                                                                ui.label(
                                                                    RichText::new("выкл")
                                                                        .monospace()
                                                                        .size(10.5)
                                                                        .color(TEXT_MUTED),
                                                                );
                                                            } else if let ProviderState::Ready {
                                                                rtt_ms,
                                                                ..
                                                            } = &p.state
                                                            {
                                                                let tag = p
                                                                    .state
                                                                    .coverage_tag()
                                                                    .unwrap_or_else(|| "ok".into());
                                                                draw_ping_bars(
                                                                    ui,
                                                                    *rtt_ms,
                                                                    theme.anime,
                                                                );
                                                                let col = if penalized_now {
                                                                    ROSE_LIGHT
                                                                } else {
                                                                    ping_color(*rtt_ms, theme.anime)
                                                                };
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "[{tag}] {rtt_ms}мс"
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.5)
                                                                    .color(col),
                                                                );
                                                            } else {
                                                                let (st_text, st_color) =
                                                                    match &p.state {
                                                                        ProviderState::Checking
                                                                        | ProviderState::Untested => {
                                                                            (
                                                                                "...".into(),
                                                                                theme.accent_soft,
                                                                            )
                                                                        }
                                                                        ProviderState::NoSubstitution => {
                                                                            (
                                                                                "нет подмены".into(),
                                                                                TEXT_MUTED,
                                                                            )
                                                                        }
                                                                        ProviderState::Failed(
                                                                            err,
                                                                        ) => (
                                                                            shorten_end(err, 16),
                                                                            RED,
                                                                        ),
                                                                        ProviderState::Ready {
                                                                            ..
                                                                        } => unreachable!(),
                                                                    };
                                                                ui.label(
                                                                    RichText::new(st_text)
                                                                        .monospace()
                                                                        .size(10.3)
                                                                        .color(st_color),
                                                                );
                                                            }
                                                        },
                                                    );
                                                });
                                            })
                                            .response;
                                        if is_active {
                                            draw_left_accent_stripe(
                                                col_ui.painter(),
                                                row_resp.rect,
                                                MINT,
                                            );
                                        }
                                        let is_hov = row_resp.hovered();
                                        col_ui
                                            .ctx()
                                            .memory_mut(|m| m.data.insert_temp(row_id, is_hov));
                                    }
                                });
                                ui.add_space(5.0);
                            }
                        });
                    if let Some((name, en)) = toggled {
                        self.cfg.set_provider_disabled(&name, !en);
                        self.apply_config_changes(true);
                    }
                });

                if let Some(name) = pin_requested {
                    self.pin_provider_now(&name);
                }

                ui.add_space(9.0);

                // 2. Custom upstream proxy / SNI list + Auto-detected local VPN (20 ports!)
                card_frame(ui, theme, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Свои прокси или SNI (приоритет · Tier 1)")
                                .strong()
                                .size(12.8)
                                .color(TEXT_PRIMARY),
                        );
                        match &self.route_snap.upstream_state {
                            UpstreamCheckState::Ready { rtt_ms, .. } => {
                                pill(ui, &format!("Работает ({rtt_ms} мс)"), MINT);
                            }
                            UpstreamCheckState::Checking => {
                                pill(ui, "Проверка...", theme.accent_soft)
                            }
                            UpstreamCheckState::Failed(err) => {
                                pill(ui, &format!("Ошибка: {err}"), RED);
                            }
                            UpstreamCheckState::NotConfigured => {}
                        }
                    });
                    ui.add_space(5.0);
                    ui.horizontal(|ui| {
                        let edit = egui::TextEdit::singleline(&mut self.upstream_input)
                            .hint_text(
                                "https://host:8443, socks5h://127.0.0.1:10808, socks4a://ip:1080, sni://ip:443",
                            )
                            .desired_width(ui.available_width() - 96.0);
                        ui.add(edit);
                        if ui.add(subtle_button(theme, "Применить")).clicked() {
                            self.apply_config_changes(true);
                        }
                    });
                    if let Some((lbl, url, rtt)) = self.route_snap.detected_local_proxy.clone() {
                        ui.add_space(7.0);
                        egui::Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(32, 227, 162, 16))
                            .stroke(Stroke::new(
                                1.0,
                                Color32::from_rgba_unmultiplied(32, 227, 162, 85),
                            ))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(egui::Margin::symmetric(9, 5))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Найден локальный VPN: {lbl} ({rtt} мс) — работает как авто-резерв"
                                        ))
                                        .size(11.2)
                                        .color(EMERALD_BRIGHT),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(subtle_button(theme, "Сделать основным"))
                                                .clicked()
                                            {
                                                self.upstream_input = url.clone();
                                                self.apply_config_changes(true);
                                                self.set_notice(
                                                    true,
                                                    format!("Приоритетный выход: {lbl} ({url})"),
                                                );
                                            }
                                        },
                                    );
                                });
                            });
                    }
                });

                ui.add_space(9.0);

                // 3. Tier-4 Multi-port Emergency Proxies Card
                {
                    let em_list = self.route_snap.emergency_proxies.clone();
                    let harvesting = self.route_snap.emergency_harvesting;
                    let mut run_harvest = false;
                    let mut promote_url: Option<(String, String)> = None;
                    card_frame(ui, theme, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Экстренный резерв (разные порты · Tier 4)")
                                    .strong()
                                    .size(12.8)
                                    .color(TEXT_PRIMARY),
                            );
                            if !em_list.is_empty() {
                                pill(ui, &format!("Живых: {}", em_list.len()), MINT);
                            } else if harvesting {
                                pill(ui, "Сканируем...", ROSE_LIGHT);
                            } else {
                                pill(ui, "По запросу / авто", SILVER);
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add_enabled(
                                        !harvesting,
                                        subtle_button(
                                            theme,
                                            if harvesting { "Поиск..." } else { "↻ Найти" },
                                        ),
                                    )
                                    .clicked()
                                {
                                    run_harvest = true;
                                }
                            });
                        });
                        ui.label(
                            RichText::new(
                                "Открытые зарубежные HTTP/SOCKS прокси (80, 3128, 8080, 1080 и др.) с проверкой TLS Google.",
                            )
                            .size(11.0)
                            .color(TEXT_MUTED),
                        );

                        if !em_list.is_empty() {
                            ui.add_space(6.0);
                            for em in &em_list {
                                ui.horizontal(|ui| {
                                    pill(ui, &em.country, SILVER);
                                    ui.label(
                                        RichText::new(&em.label)
                                            .monospace()
                                            .size(11.4)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.add(subtle_button(theme, "Сделать основным")).clicked() {
                                            promote_url = Some((em.label.clone(), em.url.clone()));
                                        }
                                        draw_ping_bars(ui, em.rtt_ms, theme.anime);
                                        ui.label(
                                            RichText::new(format!("{} мс", em.rtt_ms))
                                                .monospace()
                                                .size(11.2)
                                                .color(ping_color(em.rtt_ms, theme.anime)),
                                        );
                                    });
                                });
                                ui.add_space(2.0);
                            }
                        }
                    });
                    if run_harvest {
                        self.trigger_emergency_harvest();
                    }
                    if let Some((lbl, url)) = promote_url {
                        self.upstream_input = url.clone();
                        self.apply_config_changes(true);
                        self.set_notice(true, format!("Приоритетный выход: {lbl}"));
                    }
                }

                ui.add_space(9.0);

                // 3. Advanced settings, anti-DPI & manual paths
                card_frame(ui, theme, |ui| {
                    egui::CollapsingHeader::new(
                        RichText::new("Дополнительно: анти-DPI, пути, порт, DNS-фиды")
                            .strong()
                            .size(12.8)
                            .color(TEXT_PRIMARY),
                    )
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.add_space(6.0);
                        let mut changed = false;
                        let mut changed_reprobe = false;
                        if ui
                            .checkbox(
                                &mut self.cfg.auto_detect_local_proxy,
                                "Автопоиск локального VPN/прокси (20 портов: v2rayN, Hiddify, Clash, WARP, Tor)",
                            )
                            .on_hover_text(
                                "Если на ПК запущен локальный VPN-клиент, AgyLink автоматически подхватит его как резервный канал.",
                            )
                            .changed()
                        {
                            changed = true;
                            changed_reprobe = true;
                        }
                        if ui
                            .checkbox(
                                &mut self.cfg.auto_harvest_emergency_proxies,
                                "Автопоиск открытых прокси на разных портах (если SmartDNS и VPN недоступны)",
                            )
                            .on_hover_text(
                                "Когда все SmartDNS-шлюзы недоступны, автоматически находит живые зарубежные HTTP/SOCKS5/SOCKS4a прокси на разных портах.",
                            )
                            .changed()
                        {
                            changed = true;
                        }
                        if ui
                            .checkbox(
                                &mut self.cfg.dpi_split_client_hello,
                                "Анти-DPI фрагментация TLS ClientHello (при жёстком ТСПУ)",
                            )
                            .changed()
                        {
                            changed = true;
                        }
                        if ui
                            .checkbox(
                                &mut self.cfg.auto_repatch_on_update,
                                "Автоматически восстанавливать патчи после обновлений Antigravity",
                            )
                            .changed()
                        {
                            changed = true;
                        }
                        if ui
                            .checkbox(
                                &mut self.cfg.ipv4_only,
                                "Только IPv4 (стабильнее на домашних провайдерах)",
                            )
                            .changed()
                        {
                            changed = true;
                        }

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Локальный порт:").size(12.0).color(TEXT_MUTED));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.port_input)
                                    .desired_width(72.0),
                            );
                            if ui.add(subtle_button(theme, "Сохранить")).clicked() {
                                self.apply_config_changes(false);
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(subtle_button(theme, "Папка настроек")).clicked() {
                                    let dir = AppConfig::config_dir();
                                    let _ = std::fs::create_dir_all(&dir);
                                    #[cfg(windows)]
                                    let _ = std::process::Command::new("explorer").arg(&dir).spawn();
                                }
                            });
                        });

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Свои SmartDNS / DoH / DoT / прямые SNI (через запятую):")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.custom_dns_input)
                                    .hint_text("https://dns.example/dns-query, sni://1.2.3.4, 1.2.3.4:53")
                                    .desired_width(ui.available_width() - 92.0),
                            );
                            if ui.add(subtle_button(theme, "Обновить")).clicked() {
                                self.apply_config_changes(true);
                            }
                        });

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Удалённый JSON-фид провайдеров:")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.feed_url_input)
                                    .hint_text("https://raw.githubusercontent.com/.../providers.json")
                                    .desired_width(ui.available_width() - 92.0),
                            );
                            if ui.add(subtle_button(theme, "Загрузить")).clicked() {
                                self.apply_config_changes(true);
                            }
                        });

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Ручной патч / откат / выбор файла:")
                                .strong()
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(4.0);

                        let targets_clone = self.targets.clone();
                        for item in &targets_clone {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(item.kind.short_name())
                                        .strong()
                                        .size(12.0)
                                        .color(TEXT_PRIMARY),
                                );
                                let ptxt = item
                                    .path
                                    .as_ref()
                                    .map(|p| shorten_path(&p.display().to_string(), 30))
                                    .unwrap_or_else(|| "не найден".into());
                                ui.label(RichText::new(ptxt).size(11.3).color(TEXT_MUTED));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.add(subtle_button(theme, "Обзор...")).clicked() {
                                            if let Some(chosen) = rfd::FileDialog::new()
                                                .set_title(format!("Выберите {}", item.kind.label()))
                                                .pick_file()
                                            {
                                                let s = chosen.display().to_string();
                                                match item.kind {
                                                    TargetKind::Cli => {
                                                        self.cfg.custom_paths.cli = Some(s)
                                                    }
                                                    TargetKind::Manager => {
                                                        self.cfg.custom_paths.manager = Some(s)
                                                    }
                                                    TargetKind::Ide => {
                                                        self.cfg.custom_paths.ide = Some(s)
                                                    }
                                                    TargetKind::Extension => {
                                                        self.cfg.custom_paths.extension = Some(s)
                                                    }
                                                }
                                                let _ = self.cfg.save();
                                                self.rescan_targets_async();
                                            }
                                        }
                                        if item.has_backup
                                            && ui
                                                .add_enabled(!is_busy, subtle_button(theme, "Откат"))
                                                .clicked()
                                        {
                                            self.patch_or_restore_single_async(item.kind, true);
                                        }
                                        if item.path.is_some()
                                            && ui
                                                .add_enabled(!is_busy, subtle_button(theme, "Патч"))
                                                .clicked()
                                        {
                                            self.patch_or_restore_single_async(item.kind, false);
                                        }
                                    },
                                );
                            });
                        }

                        if changed {
                            self.apply_config_changes(changed_reprobe);
                        }
                    });
                });
            });
    }

    fn draw_logs_tab(&mut self, ui: &mut egui::Ui, theme: UiTheme, time_s: f32) {
        card_frame(ui, theme, |ui| {
            let gate_ok = self.stats.gate_conns.load(Ordering::Relaxed);
            let gate_err = self.stats.gate_errors.load(Ordering::Relaxed);
            let total = self.stats.total_conns.load(Ordering::Relaxed);

            ui.horizontal_wrapped(|ui| {
                if let Some(v) = &self.user_env_proxy {
                    pill(ui, &format!("AG_LS_PROXY: {v}"), EMERALD);
                } else {
                    pill(ui, "AG_LS_PROXY: не задана", TEXT_MUTED);
                }
                pill(ui, &format!("API: {gate_ok}"), if theme.anime { ROSE_LIGHT } else { BLUE });
                if gate_err > 0 {
                    pill(ui, &format!("Ошибок: {gate_err}"), RED);
                }
                pill(ui, &format!("Всего: {total}"), TEXT_MUTED);
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                filter_chip(ui, theme, &mut self.log_filter, LogFilter::All, "Все");
                filter_chip(ui, theme, &mut self.log_filter, LogFilter::Routes, "Маршруты");
                filter_chip(ui, theme, &mut self.log_filter, LogFilter::Errors, "Ошибки");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(subtle_button(theme, "Очистить")).clicked() {
                        self.rt.block_on(self.stats.clear_logs());
                        self.logs.clear();
                    }
                    if ui.add(subtle_button(theme, "Копировать")).clicked() {
                        let text: String = self
                            .logs
                            .iter()
                            .map(|l| format!("[{}] {}", l.time, l.message))
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(text);
                        self.set_notice(true, "Лог скопирован в буфер обмена.");
                    }
                    if ui
                        .add(subtle_button(theme, "Файл лога"))
                        .on_hover_text("Открыть постоянный файл agylink.log в Проводнике")
                        .clicked()
                    {
                        let log_path = proxy::log_file_path();
                        #[cfg(windows)]
                        {
                            if log_path.is_file() {
                                let _ = std::process::Command::new("explorer")
                                    .arg(format!("/select,{}", log_path.display()))
                                    .spawn();
                            } else {
                                let dir = AppConfig::config_dir();
                                let _ = std::fs::create_dir_all(&dir);
                                let _ = std::process::Command::new("explorer").arg(&dir).spawn();
                            }
                        }
                    }
                    if let Some(h) = &self.proxy_handle {
                        if ui
                            .add(subtle_button(theme, "CLI"))
                            .on_hover_text("Скопировать команду запуска agy в PowerShell")
                            .clicked()
                        {
                            let cmd = format!(
                                "$env:HTTPS_PROXY='{}'; $env:NO_PROXY='localhost,127.0.0.1,::1'; agy",
                                h.proxy_url()
                            );
                            ui.ctx().copy_text(cmd);
                            self.set_notice(true, "Команда PowerShell скопирована.");
                        }
                    }
                });
            });

            ui.add_space(8.0);

            egui::Frame::NONE
                .fill(theme.bg_terminal)
                .stroke(Stroke::new(1.0, theme.border))
                .corner_radius(CornerRadius::same(11))
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("full_logs_scroll")
                        .stick_to_bottom(true)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let filtered: Vec<&LogEntry> = self
                                .logs
                                .iter()
                                .filter(|e| match self.log_filter {
                                    LogFilter::All => true,
                                    LogFilter::Routes => e.level == LogLevel::Gate,
                                    LogFilter::Errors => e.level == LogLevel::Error,
                                })
                                .collect();
                            if filtered.is_empty() {
                                if theme.anime {
                                    if let Some(sleep_tex) = self
                                        .mascot_textures
                                        .as_ref()
                                        .map(|t| t.get(MascotPose::Sleep).id())
                                    {
                                        ui.add_space(26.0);
                                        ui.vertical_centered(|ui| {
                                            let bob = (time_s * 1.2).sin() * 2.0;
                                            let (r, _) = ui.allocate_exact_size(
                                                Vec2::splat(146.0),
                                                Sense::hover(),
                                            );
                                            draw_radial_glow_mesh(
                                                ui.painter(),
                                                r.center(),
                                                78.0,
                                                Color32::from_rgba_unmultiplied(
                                                    159, 18, 57, 36,
                                                ),
                                            );
                                            let draw_r = Rect::from_center_size(
                                                Pos2::new(r.center().x, r.center().y + bob),
                                                Vec2::splat(146.0),
                                            );
                                            ui.painter().image(
                                                sleep_tex,
                                                draw_r,
                                                Rect::from_min_max(
                                                    Pos2::ZERO,
                                                    Pos2::new(1.0, 1.0),
                                                ),
                                                Color32::WHITE,
                                            );
                                            ui.add_space(6.0);
                                            ui.label(
                                                RichText::new("Пока тихо… открой Antigravity или agy, и я сразу поймаю соединения ✦")
                                                    .size(12.2)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        });
                                    }
                                } else {
                                    ui.label(
                                        RichText::new("Событий пока нет — откройте Antigravity или agy.")
                                            .size(12.0)
                                            .color(TEXT_MUTED),
                                    );
                                }
                            }
                            for entry in filtered {
                                let (dot_col, text_col) = match entry.level {
                                    LogLevel::Gate => (EMERALD, Color32::from_rgb(167, 243, 208)),
                                    LogLevel::Error => (RED, Color32::from_rgb(254, 202, 202)),
                                    LogLevel::Info => (SLATE, TEXT_MUTED),
                                };
                                ui.horizontal_top(|ui| {
                                    let (dr, _) =
                                        ui.allocate_exact_size(Vec2::new(7.0, 14.0), Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 2.4, dot_col);
                                    ui.label(
                                        RichText::new(&entry.time)
                                            .monospace()
                                            .size(11.0)
                                            .color(SLATE),
                                    );
                                    ui.label(
                                        RichText::new(&entry.message)
                                            .monospace()
                                            .size(11.2)
                                            .color(text_col),
                                    );
                                });
                            }
                        });
                });
        });
    }
}

fn ambient_target_color(status: TrayStatus, anime: bool) -> Color32 {
    if anime {
        // Strictly obsidian + mint + crimson + silver (ZERO yellow/gold!)
        match status {
            TrayStatus::Active => MINT,
            TrayStatus::Checking => ROSE_LIGHT,
            TrayStatus::Error => RED,
            TrayStatus::Idle => CRIMSON,
        }
    } else {
        match status {
            TrayStatus::Active => MINT,
            TrayStatus::Checking => CYAN,
            TrayStatus::Error => RED,
            TrayStatus::Idle => CYAN,
        }
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8,
        (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8,
        (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8,
        (a.a() as f32 + (b.a() as f32 - a.a() as f32) * t) as u8,
    )
}

fn shortest_angle_diff(from: f32, to: f32) -> f32 {
    let mut diff = (to - from) % TAU;
    if diff > PI {
        diff -= TAU;
    } else if diff < -PI {
        diff += TAU;
    }
    diff
}

fn ping_color(rtt_ms: u64, _anime: bool) -> Color32 {
    if rtt_ms <= 450 {
        MINT
    } else if rtt_ms <= 900 {
        SILVER
    } else {
        ROSE_LIGHT
    }
}

fn subtle_button(theme: UiTheme, label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(11.2).color(TEXT_PRIMARY))
        .fill(theme.bg_surface)
        .stroke(Stroke::new(1.0, theme.border_hi))
        .corner_radius(CornerRadius::same(4))
        .min_size(Vec2::new(0.0, 24.0))
}

fn draw_left_accent_stripe(painter: &egui::Painter, rect: Rect, color: Color32) {
    painter.rect_filled(
        Rect::from_min_max(
            Pos2::new(rect.left() + 0.5, rect.top() + 2.0),
            Pos2::new(rect.left() + 3.5, rect.bottom() - 2.0),
        ),
        CornerRadius::same(1),
        color,
    );
}

fn draw_diagonal_stripes(painter: &egui::Painter, rect: Rect, color: Color32) {
    let clipped = painter.with_clip_rect(rect);
    let step = 14.0;
    let h = rect.height();
    let mut x = rect.left() - h;
    while x < rect.right() + h {
        clipped.line_segment(
            [Pos2::new(x, rect.bottom()), Pos2::new(x + h, rect.top())],
            Stroke::new(4.5, color),
        );
        x += step;
    }
}

fn filter_chip(
    ui: &mut egui::Ui,
    theme: UiTheme,
    current: &mut LogFilter,
    target: LogFilter,
    label: &str,
) {
    let active = *current == target;
    let btn = egui::Button::new(
        RichText::new(label)
            .size(11.4)
            .color(if active { TEXT_PRIMARY } else { TEXT_MUTED }),
    )
    .fill(if active { theme.bg_card_hi } else { Color32::TRANSPARENT })
    .stroke(Stroke::new(
        1.0,
        if active { theme.border_hi } else { theme.border },
    ))
    .corner_radius(CornerRadius::same(7))
    .min_size(Vec2::new(0.0, 24.0));
    if ui.add(btn).clicked() {
        *current = target;
    }
}

fn draw_radial_glow_mesh(painter: &egui::Painter, center: Pos2, radius: f32, center_color: Color32) {
    let segs = 40u32;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, center_color);
    let edge_color = Color32::from_rgba_unmultiplied(
        center_color.r(),
        center_color.g(),
        center_color.b(),
        0,
    );
    for i in 0..=segs {
        let a = TAU * (i as f32 / segs as f32);
        mesh.colored_vertex(
            Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin()),
            edge_color,
        );
    }
    for i in 0..segs {
        mesh.add_triangle(0, i + 1, i + 2);
    }
    painter.add(Shape::mesh(mesh));
}

/// Rotating crimson + silver geometric magic circle (strictly no gold) behind Agy while casting/loading.
fn draw_anime_magic_circle(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    time_s: f32,
    accent: Color32,
) {
    let ring_col = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 140);
    let silver_col = Color32::from_rgba_unmultiplied(SILVER.r(), SILVER.g(), SILVER.b(), 105);
    painter.circle_stroke(center, radius, Stroke::new(1.3, ring_col));
    painter.circle_stroke(center, radius - 6.0, Stroke::new(0.9, silver_col));

    let rot_a = time_s * 1.15;
    let rot_b = rot_a + PI / 3.0;
    let hex_r = radius - 7.0;
    for (rot, col) in [(rot_a, ring_col), (rot_b, silver_col)] {
        let mut pts = Vec::with_capacity(4);
        for k in 0..4 {
            let a = rot + (k as f32) * (TAU / 3.0);
            pts.push(Pos2::new(center.x + hex_r * a.cos(), center.y + hex_r * a.sin()));
        }
        painter.add(Shape::line(pts, Stroke::new(1.1, col)));
    }

    for i in 0..12 {
        let a = -time_s * 0.95 + (i as f32) * (TAU / 12.0);
        let p = Pos2::new(
            center.x + (radius - 3.0) * a.cos(),
            center.y + (radius - 3.0) * a.sin(),
        );
        let twinkle = ((time_s * 4.5 + i as f32).sin() * 0.5 + 0.5) as f32;
        painter.circle_filled(
            p,
            1.4 + twinkle * 1.0,
            Color32::from_rgba_unmultiplied(
                ROSE_LIGHT.r(),
                ROSE_LIGHT.g(),
                ROSE_LIGHT.b(),
                (110.0 + twinkle * 130.0) as u8,
            ),
        );
    }
}

/// Drifting crimson petals & silver sparkles orbiting softly around Agy (no gold).
fn draw_floating_crimson_petals(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    time_s: f32,
    energetic: bool,
) {
    let count = if energetic { 8 } else { 5 };
    let speed = if energetic { 0.85 } else { 0.34 };
    for i in 0..count {
        let seed = i as f32 * 1.43;
        let angle = time_s * speed + (i as f32) * (TAU / count as f32);
        let r = radius + (time_s * 1.8 + seed).sin() * 6.5;
        let px = center.x + r * angle.cos();
        let py = center.y + r * angle.sin();
        let pos = Pos2::new(px, py);

        if i % 2 == 0 {
            let pa = time_s * 2.2 + seed;
            let dx = pa.cos() * 4.2;
            let dy = pa.sin() * 4.2;
            let nx = -pa.sin() * 2.0;
            let ny = pa.cos() * 2.0;
            let mut mesh = Mesh::default();
            let col_a = Color32::from_rgba_unmultiplied(
                SAKURA_SOFT.r(),
                SAKURA_SOFT.g(),
                SAKURA_SOFT.b(),
                185,
            );
            let col_b = Color32::from_rgba_unmultiplied(CRIMSON.r(), CRIMSON.g(), CRIMSON.b(), 155);
            mesh.colored_vertex(Pos2::new(px + dx, py + dy), col_a);
            mesh.colored_vertex(Pos2::new(px + nx, py + ny), col_b);
            mesh.colored_vertex(Pos2::new(px - dx * 0.7, py - dy * 0.7), col_b);
            mesh.colored_vertex(Pos2::new(px - nx, py - ny), col_a);
            mesh.add_triangle(0, 1, 2);
            mesh.add_triangle(0, 2, 3);
            painter.add(Shape::mesh(mesh));
        } else {
            let scale = 2.6 + ((time_s * 3.8 + seed).sin() * 0.5 + 0.5) * 2.2;
            draw_four_point_star(
                painter,
                pos,
                scale,
                Color32::from_rgba_unmultiplied(SILVER.r(), SILVER.g(), SILVER.b(), 205),
            );
        }
    }
}

fn draw_four_point_star(painter: &egui::Painter, c: Pos2, size: f32, color: Color32) {
    let inner = size * 0.28;
    let pts = [
        Pos2::new(c.x, c.y - size),
        Pos2::new(c.x + inner, c.y - inner),
        Pos2::new(c.x + size, c.y),
        Pos2::new(c.x + inner, c.y + inner),
        Pos2::new(c.x, c.y + size),
        Pos2::new(c.x - inner, c.y + inner),
        Pos2::new(c.x - size, c.y),
        Pos2::new(c.x - inner, c.y - inner),
    ];
    let mut mesh = Mesh::default();
    mesh.colored_vertex(c, color);
    for pt in pts {
        mesh.colored_vertex(
            pt,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 170),
        );
    }
    for i in 0..8u32 {
        let next = if i + 1 < 8 { i + 1 } else { 0 };
        mesh.add_triangle(0, i + 1, next + 1);
    }
    painter.add(Shape::mesh(mesh));
}

fn draw_rounded_gradient_rect(
    painter: &egui::Painter,
    rect: Rect,
    radius: f32,
    left_col: Color32,
    right_col: Color32,
) {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let corner_segs = 6usize;
    let mut outline: Vec<Pos2> = Vec::with_capacity((corner_segs + 1) * 4);

    let corners = [
        (Pos2::new(rect.max.x - r, rect.min.y + r), -FRAC_PI_2, 0.0),
        (Pos2::new(rect.max.x - r, rect.max.y - r), 0.0, FRAC_PI_2),
        (Pos2::new(rect.min.x + r, rect.max.y - r), FRAC_PI_2, PI),
        (Pos2::new(rect.min.x + r, rect.min.y + r), PI, PI + FRAC_PI_2),
    ];
    for (c, a0, a1) in corners {
        for i in 0..=corner_segs {
            let t = i as f32 / corner_segs as f32;
            let a = a0 + (a1 - a0) * t;
            outline.push(Pos2::new(c.x + r * a.cos(), c.y + r * a.sin()));
        }
    }

    let mut mesh = Mesh::default();
    let mid_col = lerp_color(left_col, right_col, 0.5);
    mesh.colored_vertex(rect.center(), mid_col);
    let w = rect.width().max(1.0);
    for pt in &outline {
        let fx = ((pt.x - rect.min.x) / w).clamp(0.0, 1.0);
        mesh.colored_vertex(*pt, lerp_color(left_col, right_col, fx));
    }
    let n = outline.len() as u32;
    for i in 0..n {
        let next = if i + 1 < n { i + 1 } else { 0 };
        mesh.add_triangle(0, i + 1, next + 1);
    }
    painter.add(Shape::mesh(mesh));
}

#[allow(clippy::too_many_arguments)]
fn draw_gradient_cta_button(
    ui: &mut egui::Ui,
    label: &str,
    left_col: Color32,
    right_col: Color32,
    border_col: Color32,
    text_col: Color32,
    enabled: bool,
    hover_t: &mut f32,
    time_s: f32,
    dt: f32,
) -> bool {
    let h = ui.available_height().clamp(34.0, 42.0);
    let desired = Vec2::new(ui.available_width(), h);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);
    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    let target = if hovered { 1.0 } else { 0.0 };
    *hover_t += (target - *hover_t) * (1.0 - (-16.0 * dt).exp());

    let visual_rect = if pressed { rect.shrink(1.0) } else { rect };
    let c_l = lerp_color(left_col, Color32::WHITE, *hover_t * 0.12);
    let c_r = lerp_color(right_col, Color32::WHITE, *hover_t * 0.12);

    let p = ui.painter();
    if *hover_t > 0.02 {
        p.rect_filled(
            visual_rect.expand(2.0),
            CornerRadius::same(7),
            Color32::from_rgba_unmultiplied(
                border_col.r(),
                border_col.g(),
                border_col.b(),
                (*hover_t * 40.0) as u8,
            ),
        );
    }

    draw_rounded_gradient_rect(p, visual_rect, 5.0, c_l, c_r);

    if *hover_t > 0.05 || !enabled {
        let phase = (time_s * 0.95).fract();
        let sheen_w = 72.0;
        let sx = visual_rect.min.x + (visual_rect.width() - sheen_w).max(0.0) * phase;
        let sheen_rect = Rect::from_min_size(
            Pos2::new(sx, visual_rect.min.y + 1.0),
            Vec2::new(sheen_w, visual_rect.height() - 2.0),
        );
        let alpha = if enabled { *hover_t * 28.0 } else { 18.0 } as u8;
        draw_rounded_gradient_rect(
            p,
            sheen_rect,
            4.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 0),
            Color32::from_rgba_unmultiplied(255, 255, 255, alpha),
        );
    }

    p.rect_stroke(
        visual_rect,
        CornerRadius::same(5),
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(
                border_col.r(),
                border_col.g(),
                border_col.b(),
                (145.0 + *hover_t * 95.0) as u8,
            ),
        ),
        egui::StrokeKind::Inside,
    );

    let font_size = if label.chars().count() > 16 { 11.6 } else { 12.6 };
    p.text(
        visual_rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(font_size),
        text_col,
    );

    enabled && resp.clicked()
}

fn draw_centered_sidebar_button(
    ui: &mut egui::Ui,
    label: &str,
    fill: Color32,
    border: Color32,
    text_col: Color32,
) -> bool {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 36.0), Sense::click());
    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let visual = if pressed { rect.shrink(1.0) } else { rect };
    let bg = if hovered {
        lerp_color(fill, Color32::WHITE, 0.08)
    } else {
        fill
    };
    let brd = if hovered {
        lerp_color(border, Color32::WHITE, 0.22)
    } else {
        border
    };
    let p = ui.painter();
    p.rect_filled(visual, CornerRadius::same(5), bg);
    p.rect_stroke(
        visual,
        CornerRadius::same(5),
        Stroke::new(1.0, brd),
        egui::StrokeKind::Inside,
    );
    p.text(
        visual.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.8),
        text_col,
    );
    resp.clicked()
}

fn draw_kpi_tile(
    ui: &mut egui::Ui,
    theme: UiTheme,
    label: &str,
    value: &str,
    value_col: Color32,
) {
    egui::Frame::NONE
        .fill(theme.bg_card)
        .stroke(Stroke::new(1.0, theme.border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(6, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(label)
                        .monospace()
                        .size(9.4)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                ui.label(
                    RichText::new(value)
                        .strong()
                        .monospace()
                        .size(15.0)
                        .color(value_col),
                );
            });
        });
}

fn draw_tier_slot(
    ui: &mut egui::Ui,
    theme: UiTheme,
    title: &str,
    value: &str,
    accent: Color32,
    tip: &str,
    clickable: bool,
) -> bool {
    let resp = egui::Frame::NONE
        .fill(theme.bg_surface)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 65),
        ))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(9, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(title)
                        .monospace()
                        .size(9.4)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    let (dr, _) = ui.allocate_exact_size(Vec2::new(6.0, 6.0), Sense::hover());
                    ui.painter().circle_filled(dr.center(), 2.6, accent);
                    ui.label(
                        RichText::new(value)
                            .strong()
                            .size(11.3)
                            .color(accent),
                    );
                });
            });
        })
        .response;
    let inter = if clickable {
        let r = ui.interact(resp.rect, ui.id().with(("tier_slot", title)), Sense::click());
        if r.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        r.on_hover_text(tip).clicked()
    } else {
        resp.on_hover_text(tip);
        false
    };
    inter
}

fn draw_segmented_bar(
    ui: &mut egui::Ui,
    theme: UiTheme,
    label: &str,
    value_text: &str,
    frac: f32,
    color: Color32,
    segments: usize,
) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(label)
                    .monospace()
                    .size(10.0)
                    .color(TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(value_text)
                        .strong()
                        .monospace()
                        .size(12.8)
                        .color(color),
                );
            });
        });
        let w = ui.available_width();
        let h = 9.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
        let p = ui.painter();
        let gap = 3.0;
        let segs = segments.max(1);
        let seg_w = ((w - gap * (segs - 1) as f32) / segs as f32).max(4.0);
        let lit = ((frac.clamp(0.0, 1.0)) * segs as f32).round() as usize;
        let empty_fill = Color32::from_rgb(24, 30, 42);
        let empty_stroke = Stroke::new(1.0, theme.border);
        for i in 0..segs {
            let x = rect.left() + i as f32 * (seg_w + gap);
            let r = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(seg_w, h));
            if i < lit {
                p.rect_filled(r, CornerRadius::same(2), color);
            } else {
                p.rect_filled(r, CornerRadius::same(2), empty_fill);
                p.rect_stroke(r, CornerRadius::same(2), empty_stroke, egui::StrokeKind::Inside);
            }
        }
    });
}

fn draw_toggle_switch(
    ui: &mut egui::Ui,
    theme: UiTheme,
    label: &str,
    value: &mut bool,
    anim_t: f32,
    tooltip: &str,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 19.0), Sense::click());
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.clicked() {
            *value = !*value;
            changed = true;
        }
        let t = anim_t.clamp(0.0, 1.0);
        let track_col = lerp_color(theme.bg_surface, theme.accent, t);
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(10), track_col);
        p.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, lerp_color(theme.border, theme.accent_soft, t * 0.7)),
            egui::StrokeKind::Inside,
        );
        let knob_x = rect.left() + 9.5 + t * (rect.width() - 19.0);
        p.circle_filled(Pos2::new(knob_x, rect.center().y), 6.8, Color32::WHITE);

        let lbl_resp = ui.add(
            egui::Label::new(RichText::new(label).size(12.0).color(TEXT_SECONDARY))
                .sense(Sense::click()),
        );
        if lbl_resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if lbl_resp.clicked() {
            *value = !*value;
            changed = true;
        }
        resp.on_hover_text(tooltip);
        lbl_resp.on_hover_text(tooltip);
    });
    changed
}

fn draw_emblem_brand_badge(
    ui: &mut egui::Ui,
    theme: UiTheme,
    emblem: &egui::TextureHandle,
    ambient: Color32,
    time_s: f32,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(28.0, 28.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(5), theme.bg_card);
    let breath = (time_s * 2.2).sin() * 0.5 + 0.5;
    draw_radial_glow_mesh(
        p,
        rect.center(),
        16.0,
        Color32::from_rgba_unmultiplied(
            ambient.r(),
            ambient.g(),
            ambient.b(),
            (32.0 + breath * 18.0) as u8,
        ),
    );
    p.rect_stroke(
        rect,
        CornerRadius::same(5),
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(ambient.r(), ambient.g(), ambient.b(), 140),
        ),
        egui::StrokeKind::Inside,
    );
    let icon_rect = rect.shrink(2.0);
    p.image(
        emblem.id(),
        icon_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
}

fn draw_mini_brand_badge(
    ui: &mut egui::Ui,
    theme: UiTheme,
    status: TrayStatus,
    ambient: Color32,
    time_s: f32,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(34.0, 34.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(10), theme.bg_card);
    draw_radial_glow_mesh(
        p,
        rect.center(),
        18.0,
        Color32::from_rgba_unmultiplied(ambient.r(), ambient.g(), ambient.b(), 38),
    );
    p.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(
            1.2,
            Color32::from_rgba_unmultiplied(ambient.r(), ambient.g(), ambient.b(), 145),
        ),
        egui::StrokeKind::Inside,
    );

    let c = rect.center();
    let top = Pos2::new(c.x, c.y - 7.8);
    let left = Pos2::new(c.x - 7.0, c.y + 7.2);
    let right = Pos2::new(c.x + 7.0, c.y + 7.2);
    let right_col = if theme.anime {
        ROSE_LIGHT
    } else if status == TrayStatus::Active {
        CYAN
    } else {
        ambient
    };
    p.line_segment([left, top], Stroke::new(2.2, ambient));
    p.line_segment([top, right], Stroke::new(2.2, right_col));
    p.line_segment(
        [Pos2::new(c.x - 3.8, c.y + 2.3), Pos2::new(c.x + 3.8, c.y + 2.3)],
        Stroke::new(1.8, ambient),
    );
    let apex_r = if status == TrayStatus::Active {
        2.1 + 0.35 * (time_s * 2.5).sin()
    } else {
        2.0
    };
    p.circle_filled(top, apex_r, Color32::WHITE);
}

fn draw_action_progress(
    ui: &mut egui::Ui,
    theme: UiTheme,
    smooth_frac: f32,
    caption: &str,
    time_s: f32,
) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 7.0), Sense::hover());
    let p = ui.painter();

    p.rect_filled(rect, CornerRadius::same(4), theme.bg_surface);

    let frac = smooth_frac.clamp(0.08, 1.0);
    let fill_w = (rect.width() * frac).max(20.0);
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
    draw_rounded_gradient_rect(p, fill_rect, 4.0, theme.accent, theme.accent_soft);

    let phase = (time_s * 1.4).fract();
    let shimmer_w = (fill_w * 0.38).clamp(20.0, 72.0);
    let sx = fill_rect.min.x + (fill_w - shimmer_w).max(0.0) * phase;
    let shimmer_rect =
        Rect::from_min_size(Pos2::new(sx, rect.min.y), Vec2::new(shimmer_w, rect.height()));
    p.rect_filled(
        shimmer_rect,
        CornerRadius::same(4),
        Color32::from_rgba_unmultiplied(255, 255, 255, 92),
    );

    if !caption.is_empty() {
        ui.add_space(4.0);
        let pct = (frac * 100.0).round() as u32;
        ui.label(
            RichText::new(format!("{caption} ({pct}%)"))
                .size(11.0)
                .color(TEXT_MUTED),
        );
    }
}

fn draw_probe_progress(
    ui: &mut egui::Ui,
    theme: UiTheme,
    smooth_frac: f32,
    done: usize,
    total: usize,
    ready: usize,
    time_s: f32,
) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 7.0), Sense::hover());
    let p = ui.painter();

    p.rect_filled(rect, CornerRadius::same(4), theme.bg_surface);

    let frac = smooth_frac.clamp(0.06, 1.0);
    let fill_w = (rect.width() * frac).max(18.0);
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
    draw_rounded_gradient_rect(p, fill_rect, 4.0, theme.accent, theme.accent_soft);

    let phase = (time_s * 1.2).fract();
    let shimmer_w = (fill_w * 0.35).clamp(18.0, 66.0);
    let sx = fill_rect.min.x + (fill_w - shimmer_w).max(0.0) * phase;
    let shimmer_rect =
        Rect::from_min_size(Pos2::new(sx, rect.min.y), Vec2::new(shimmer_w, rect.height()));
    p.rect_filled(
        shimmer_rect,
        CornerRadius::same(4),
        Color32::from_rgba_unmultiplied(255, 255, 255, 76),
    );

    ui.add_space(4.0);
    let caption = if total > 0 {
        format!("Узлов: {done}/{total} · живых: {ready}")
    } else {
        "Сканируем пул узлов...".into()
    };
    ui.label(RichText::new(caption).size(11.0).color(TEXT_MUTED));
}

fn draw_ping_bars(ui: &mut egui::Ui, rtt_ms: u64, anime: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(15.0, 12.0), Sense::hover());
    let p = ui.painter();
    let lit = if rtt_ms <= 380 {
        3
    } else if rtt_ms <= 750 {
        2
    } else {
        1
    };
    let active_col = ping_color(rtt_ms, anime);
    let off_col = Color32::from_rgb(50, 46, 62);
    for i in 0..3 {
        let h = 4.0 + i as f32 * 3.5;
        let x = rect.min.x + i as f32 * 5.0;
        let bar = Rect::from_min_size(Pos2::new(x, rect.max.y - h), Vec2::new(3.2, h));
        p.rect_filled(
            bar,
            CornerRadius::same(1),
            if i < lit { active_col } else { off_col },
        );
    }
}

fn draw_toast_bar(ui: &mut egui::Ui, ok: bool, message: &str, fade: f32) -> bool {
    let accent = if ok { EMERALD } else { RED };
    let f = fade.clamp(0.0, 1.0);
    let bg = if ok {
        Color32::from_rgba_unmultiplied(16, 185, 129, (22.0 * f) as u8)
    } else {
        Color32::from_rgba_unmultiplied(239, 68, 68, (22.0 * f) as u8)
    };
    let text_col = if ok {
        Color32::from_rgba_unmultiplied(167, 243, 208, (255.0 * f) as u8)
    } else {
        Color32::from_rgba_unmultiplied(254, 202, 202, (255.0 * f) as u8)
    };
    let mut dismissed = false;
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), (85.0 * f) as u8),
        ))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::new(6.0, 6.0), Sense::hover());
                ui.painter().circle_filled(
                    dot_r.center(),
                    3.0,
                    Color32::from_rgba_unmultiplied(
                        accent.r(),
                        accent.g(),
                        accent.b(),
                        (255.0 * f) as u8,
                    ),
                );
                ui.label(RichText::new(message).size(11.6).color(text_col));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("×").size(13.0).color(TEXT_MUTED))
                                .frame(false),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        dismissed = true;
                    }
                });
            });
        });
    dismissed
}

fn hero_card_frame(
    ui: &mut egui::Ui,
    theme: UiTheme,
    accent: Color32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let border = Color32::from_rgba_unmultiplied(
        ((theme.border.r() as u16 * 3 + accent.r() as u16) / 4) as u8,
        ((theme.border.g() as u16 * 3 + accent.g() as u16) / 4) as u8,
        ((theme.border.b() as u16 * 3 + accent.b() as u16) / 4) as u8,
        255,
    );
    let resp = egui::Frame::NONE
        .fill(theme.bg_card)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin {
            left: 15,
            right: 13,
            top: 12,
            bottom: 12,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
    let r = resp.response.rect;
    draw_left_accent_stripe(ui.painter(), r, accent);
    ui.painter().line_segment(
        [
            Pos2::new(r.min.x + 12.0, r.min.y + 0.8),
            Pos2::new(r.max.x - 12.0, r.min.y + 0.8),
        ],
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 80),
        ),
    );
}

fn card_frame(ui: &mut egui::Ui, theme: UiTheme, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::NONE
        .fill(theme.bg_card)
        .stroke(Stroke::new(1.0, theme.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(11.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90),
        ))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            ui.label(RichText::new(text).monospace().size(10.4).color(color));
        });
}

fn shorten_path(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars {
        return path.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("...{tail}")
}

fn shorten_end(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let head: String = chars[..keep].iter().collect();
    format!("{head}…")
}

fn apply_visuals(ctx: &egui::Context, theme: UiTheme) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = theme.bg_app;
    visuals.panel_fill = theme.bg_app;
    visuals.widgets.noninteractive.bg_fill = theme.bg_card;
    visuals.widgets.inactive.bg_fill = theme.bg_surface;
    visuals.widgets.hovered.bg_fill = theme.bg_card_hi;
    visuals.widgets.active.bg_fill = theme.border_hi;
    visuals.selection.bg_fill =
        Color32::from_rgba_unmultiplied(theme.accent.r(), theme.accent.g(), theme.accent.b(), 75);
    visuals.selection.stroke = Stroke::new(1.0, theme.accent);
    ctx.set_visuals(visuals);
}

fn configure_fonts_and_theme(ctx: &egui::Context, theme: UiTheme) {
    apply_visuals(ctx, theme);

    let mut fonts = FontDefinitions::default();
    if let Ok(segoe) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(segoe)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_ui".to_owned());
    }
    if let Ok(sym) = std::fs::read(r"C:\Windows\Fonts\seguisym.ttf") {
        fonts
            .font_data
            .insert("segoe_sym".to_owned(), Arc::new(FontData::from_owned(sym)));
        let fam = fonts.families.entry(FontFamily::Proportional).or_default();
        let pos = usize::from(fam.first().map(|s| s == "segoe_ui").unwrap_or(false));
        fam.insert(pos, "segoe_sym".to_owned());
    }
    if let Ok(consola) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".to_owned(), Arc::new(FontData::from_owned(consola)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".to_owned());
    }
    ctx.set_fonts(fonts);
}

fn save_color_image_png(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let w = std::io::BufWriter::new(file);
    let mut enc = png::Encoder::new(w, image.size[0] as u32, image.size[1] as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().map_err(|e| e.to_string())?;
    let mut raw = Vec::with_capacity(image.pixels.len() * 4);
    for px in &image.pixels {
        raw.extend_from_slice(&px.to_array());
    }
    writer.write_image_data(&raw).map_err(|e| e.to_string())
}

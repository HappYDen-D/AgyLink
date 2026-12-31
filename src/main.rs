#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod log_monitor;
mod mascot;
mod patcher;
mod providers;
mod proxy;
mod tray;
mod ui;
mod win_env;

use eframe::egui;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::RwLock;

#[cfg(windows)]
fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

fn run_cli_check(include_emergency: bool) -> ExitCode {
    attach_parent_console();
    let cfg = config::AppConfig::load();

    println!("=== AgyLink: локальные клиенты Antigravity ===");
    for t in patcher::inspect_all(&cfg.custom_paths) {
        let path_s = t
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<не найден>".into());
        println!(
            "  {:<10} gate={:<18} proxy_var={:<12} path={} ({})",
            t.kind.short_name(),
            t.gate.ru_label(),
            t.proxy_var.ru_label(),
            path_s,
            t.detail
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let routes = providers::RoutePool::new(&cfg);
    println!("\n=== AgyLink: проверка SmartDNS / DoH / SNI / VPN и TLS ===");
    rt.block_on(routes.probe_all(&cfg));
    if include_emergency {
        println!("  Сканируем экстренные открытые прокси на разных портах...");
        let _ = rt.block_on(routes.harvest_emergency_proxies(cfg.ipv4_only));
    }
    let snap = rt.block_on(routes.snapshot());

    if !snap.reference_ips.is_empty() {
        let refs: Vec<String> = snap.reference_ips.iter().map(|i| i.to_string()).collect();
        println!("  Эталон Google (77.88.8.8/8.8.8.8/1.1.1.1): {}", refs.join(", "));
    }
    let mut ready_count = 0usize;
    for p in &snap.providers {
        if matches!(p.state, providers::ProviderState::Ready { .. }) {
            ready_count += 1;
        }
        println!("  {:<14} [{}] {}", p.def.name, if p.enabled { "on " } else { "off" }, p.state.short_ru());
    }
    if let Some((lbl, url, rtt)) = &snap.detected_local_proxy {
        println!("  Локальный VPN  [on ] Работает · {lbl} ({url}, {rtt} мс)");
    }
    for em in &snap.emergency_proxies {
        println!("  Экстр. прокси  [on ] Работает · {} ({} мс)", em.label, em.rtt_ms);
    }
    println!("  Активный маршрут: {}", snap.active_route_label);

    if ready_count > 0
        || matches!(snap.upstream_state, providers::UpstreamCheckState::Ready { .. })
        || snap.detected_local_proxy.is_some()
        || !snap.emergency_proxies.is_empty()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_cli_scoped(cmd: &[String]) -> ExitCode {
    attach_parent_console();
    let cmd = if cmd.first().map(|s| s.as_str()) == Some("--") {
        &cmd[1..]
    } else {
        cmd
    };
    if cmd.is_empty() {
        eprintln!("Usage: agy-link --run -- <command> [args...]");
        return ExitCode::from(2);
    }

    let cfg = config::AppConfig::load();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let routes = providers::RoutePool::new(&cfg);
    let runtime_cfg = Arc::new(RwLock::new(proxy::ProxyConfigRuntime::from_config(&cfg)));
    let stats = proxy::ProxyStats::new();
    let tunnels = proxy::ActiveGateTunnels::new();
    let monitor_state = log_monitor::LogMonitorState::new();
    {
        let _guard = rt.enter();
        log_monitor::spawn_log_monitor(
            routes.clone(),
            tunnels.clone(),
            stats.clone(),
            monitor_state,
        );
    }

    eprintln!("[agy-link] Проверка маршрутов...");
    rt.block_on(routes.probe_all(&cfg));
    let snap = rt.block_on(routes.snapshot());
    eprintln!("[agy-link] Маршрут: {}", snap.active_route_label);

    let handle = match rt.block_on(proxy::start_proxy_server(
        0,
        runtime_cfg,
        routes,
        stats.clone(),
        tunnels,
    )) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[agy-link] Ошибка запуска прокси: {e}");
            return ExitCode::from(1);
        }
    };
    let proxy_url = handle.proxy_url();
    eprintln!("[agy-link] Прокси: {proxy_url} -> запуск: {}", cmd.join(" "));

    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .env("HTTPS_PROXY", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("AG_LS_PROXY", &proxy_url)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("no_proxy", "localhost,127.0.0.1,::1")
        .status();

    handle.stop();

    let logs = rt.block_on(stats.snapshot_logs());
    eprintln!("[agy-link] Журнал маршрутизации:");
    for entry in logs {
        eprintln!("  [{}] {}", entry.time, entry.message);
    }

    match status {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("[agy-link] Не удалось запустить {}: {e}", cmd[0]);
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check") {
        let with_em = args.iter().any(|a| a == "--emergency");
        return run_cli_check(with_em);
    }
    if let Some(pos) = args.iter().position(|a| a == "--run") {
        return run_cli_scoped(&args[pos + 1..]);
    }

    let preview_arg = args
        .iter()
        .find(|a| *a == "--ui-preview" || a.starts_with("--ui-preview="))
        .cloned();
    let snap_out = args
        .iter()
        .find_map(|a| a.strip_prefix("--ui-snap="))
        .map(std::path::PathBuf::from);
    let preview_mode = preview_arg.is_some() || snap_out.is_some();
    let _single_instance = if preview_mode {
        None
    } else {
        match win_env::acquire_single_instance() {
            Some(guard) => Some(guard),
            None => return ExitCode::SUCCESS,
        }
    };

    let start_minimized = !preview_mode && args.iter().any(|a| a == "--minimized");

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime"),
    );

    let (rgba, width, height) = tray::make_window_icon_rgba();
    let viewport = egui::ViewportBuilder::default()
        .with_title("AgyLink // Route Switchboard")
        .with_inner_size([1080.0, 680.0])
        .with_min_inner_size([940.0, 610.0])
        .with_icon(egui::IconData {
            rgba,
            width,
            height,
        });

    let options = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    match eframe::run_native(
        "AgyLink",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ui::AgyLinkApp::new(
                cc,
                rt,
                start_minimized,
                preview_arg.as_deref(),
                snap_out,
            )))
        }),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            attach_parent_console();
            eprintln!("GUI error: {e}");
            ExitCode::from(1)
        }
    }
}

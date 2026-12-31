use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Idle,
    Checking,
    Active,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    Quit,
}

pub struct AppTray {
    tray: TrayIcon,
    rx: Receiver<TrayAction>,
    last_status: TrayStatus,
    last_tooltip: String,
}

impl AppTray {
    pub fn new(
        ctx: egui::Context,
        quit_flag: Arc<AtomicBool>,
        on_recheck: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, String> {
        let menu = Menu::new();
        let item_show = MenuItem::new("Открыть AgyLink", true, None);
        let item_check = MenuItem::new("Проверить маршруты", true, None);
        let item_quit = MenuItem::new("Выход", true, None);

        let id_show = item_show.id().clone();
        let id_check = item_check.id().clone();
        let id_quit = item_quit.id().clone();

        menu.append(&item_show).map_err(|e| format!("{e}"))?;
        menu.append(&item_check).map_err(|e| format!("{e}"))?;
        menu.append(&item_quit).map_err(|e| format!("{e}"))?;

        let initial_tooltip = "AgyLink — локальный роутер Antigravity".to_string();
        let icon = build_status_icon(TrayStatus::Idle)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(&initial_tooltip)
            .with_icon(icon)
            .build()
            .map_err(|e| format!("tray build: {e}"))?;

        let (tx, rx) = mpsc::channel();

        // Dedicated listener wakes the window cleanly even when hidden (`Visible(false)`).
        let tx_click = tx.clone();
        let ctx_click = ctx.clone();
        std::thread::spawn(move || {
            let receiver = TrayIconEvent::receiver();
            while let Ok(ev) = receiver.recv() {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = ev
                {
                    wake_window(&ctx_click);
                    let _ = tx_click.send(TrayAction::ShowWindow);
                }
            }
        });

        let tx_menu = tx;
        let ctx_menu = ctx;
        std::thread::spawn(move || {
            let receiver = MenuEvent::receiver();
            while let Ok(ev) = receiver.recv() {
                let action = if ev.id == id_show {
                    wake_window(&ctx_menu);
                    Some(TrayAction::ShowWindow)
                } else if ev.id == id_check {
                    // Run probe directly on background runtime so it works even while window is hidden.
                    on_recheck();
                    ctx_menu.request_repaint();
                    None
                } else if ev.id == id_quit {
                    // Mark quit flag and wake the Win32 event loop immediately so TrayIcon drops cleanly.
                    quit_flag.store(true, Ordering::SeqCst);
                    ctx_menu.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx_menu.send_viewport_cmd(egui::ViewportCommand::Close);
                    ctx_menu.request_repaint();
                    Some(TrayAction::Quit)
                } else {
                    None
                };
                if let Some(a) = action {
                    let _ = tx_menu.send(a);
                }
            }
        });

        Ok(Self {
            tray,
            rx,
            last_status: TrayStatus::Idle,
            last_tooltip: initial_tooltip,
        })
    }

    /// Updates tray icon and tooltip ONLY when they actually changed — avoids flooding
    /// `explorer.exe` with `Shell_NotifyIconW(NIM_MODIFY)` on every rendered frame!
    pub fn set_status(&mut self, status: TrayStatus, tooltip: &str) {
        if status != self.last_status {
            if let Ok(icon) = build_status_icon(status) {
                let _ = self.tray.set_icon(Some(icon));
            }
            self.last_status = status;
        }
        if tooltip != self.last_tooltip {
            let _ = self.tray.set_tooltip(Some(tooltip));
            self.last_tooltip = tooltip.to_string();
        }
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        self.rx.try_recv().ok()
    }
}

fn wake_window(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
        };
        let wide: Vec<u16> = OsStr::new("AgyLink")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
    }
}

/// Crisp RGBA brand emblem for the application window titlebar / taskbar (matches embedded `.ico`).
pub fn make_window_icon_rgba() -> (Vec<u8>, u32, u32) {
    crate::mascot::decode_emblem_rgba()
        .unwrap_or_else(|| (render_brand_icon(64, TrayStatus::Active), 64, 64))
}

fn build_status_icon(status: TrayStatus) -> Result<Icon, String> {
    let rgba = render_brand_icon(32, status);
    Icon::from_rgba(rgba, 32, 32).map_err(|e| format!("icon rgba: {e}"))
}

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-6);
    let h = ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0);
    (pax - bax * h).hypot(pay - bay * h)
}

/// 2x2 supersampled squircle badge with stylized "A" chevron matching the embedded `.exe` icon.
fn render_brand_icon(size: usize, status: TrayStatus) -> Vec<u8> {
    let (c1, c2, glow_col) = match status {
        TrayStatus::Active => ([0.08f32, 0.84, 0.54], [0.22, 0.76, 0.98], [0.04, 0.26, 0.20]),
        TrayStatus::Checking => ([0.88, 0.14, 0.34], [0.98, 0.44, 0.54], [0.28, 0.05, 0.12]),
        TrayStatus::Error => ([0.94, 0.27, 0.27], [0.99, 0.52, 0.42], [0.28, 0.06, 0.06]),
        TrayStatus::Idle => ([0.58, 0.64, 0.72], [0.75, 0.80, 0.88], [0.10, 0.12, 0.16]),
    };

    let mut out = vec![0u8; size * size * 4];
    let inv = 1.0 / (size as f32);

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in 0..2 {
                for sx in 0..2 {
                    let u = ((x as f32 + 0.25 + 0.5 * sx as f32) * inv) * 2.0 - 1.0;
                    let v = ((y as f32 + 0.25 + 0.5 * sy as f32) * inv) * 2.0 - 1.0;

                    let d_box = sd_rounded_box(u, v, 0.90, 0.90, 0.36);
                    if d_box > 0.04 {
                        continue;
                    }
                    let alpha = ((0.04 - d_box) / 0.08).clamp(0.0, 1.0);
                    let grad = ((v + 1.0) * 0.5).clamp(0.0, 1.0);
                    let mut r = 0.07 + 0.05 * (1.0 - grad);
                    let mut g = 0.10 + 0.06 * (1.0 - grad);
                    let mut b = 0.17 + 0.08 * (1.0 - grad);

                    let glow = (1.0 - u.hypot(v + 0.05) * 1.15).clamp(0.0, 1.0).powf(2.0);
                    r += glow_col[0] * glow;
                    g += glow_col[1] * glow;
                    b += glow_col[2] * glow;

                    if d_box > -0.065 {
                        let rim = ((d_box + 0.065) / 0.065).clamp(0.0, 1.0);
                        r = r * (1.0 - 0.45 * rim) + c1[0] * 0.45 * rim;
                        g = g * (1.0 - 0.45 * rim) + c1[1] * 0.45 * rim;
                        b = b * (1.0 - 0.45 * rim) + c1[2] * 0.45 * rim;
                    }

                    let left_leg = sd_segment(u, v, 0.0, -0.48, -0.42, 0.42);
                    let right_leg = sd_segment(u, v, 0.0, -0.48, 0.42, 0.42);
                    let crossbar = sd_segment(u, v, -0.22, 0.12, 0.22, 0.12);
                    let d_a = left_leg.min(right_leg).min(crossbar) - 0.115;
                    let d_dot = u.hypot(v + 0.48) - 0.12;
                    let d_sym = d_a.min(d_dot);

                    if d_sym < 0.045 {
                        let cov = ((0.045 - d_sym) / 0.09).clamp(0.0, 1.0);
                        let t = ((u + 0.45) / 0.90).clamp(0.0, 1.0);
                        let sr = c1[0] * (1.0 - t) + c2[0] * t;
                        let sg = c1[1] * (1.0 - t) + c2[1] * t;
                        let sb = c1[2] * (1.0 - t) + c2[2] * t;
                        r = r * (1.0 - cov) + sr * cov;
                        g = g * (1.0 - cov) + sg * cov;
                        b = b * (1.0 - cov) + sb * cov;
                    }

                    acc[0] += r.clamp(0.0, 1.0) * alpha;
                    acc[1] += g.clamp(0.0, 1.0) * alpha;
                    acc[2] += b.clamp(0.0, 1.0) * alpha;
                    acc[3] += alpha;
                }
            }
            let a = (acc[3] * 0.25).clamp(0.0, 1.0);
            let idx = (y * size + x) * 4;
            if a > 1e-4 {
                out[idx] = ((acc[0] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 1] = ((acc[1] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 2] = ((acc[2] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 3] = (a * 255.0).clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

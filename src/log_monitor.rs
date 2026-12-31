//! Tails Antigravity client logs (`language_server.log`, `ls-main.log`, `cli-*.log`)
//! to observe real region verdicts that no unauthenticated TLS probe can see:
//! - Region refusal (`User location is not supported` / `"reason": "unsupported_location"`)
//!   -> penalizes the active provider and immediately closes its keep-alive tunnels so the
//!      next turn switches to a backup provider from the pool.
//! - Confirmed model response (`streamGenerateContent` + `ResponseID:`)
//!   -> marks the active provider as `proven` (top priority over untested/faster routes).

use crate::providers::RoutePool;
use crate::proxy::{ActiveGateTunnels, LogLevel, ProxyStats};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::RwLock;

const POLL_INTERVAL: Duration = Duration::from_millis(1500);
const MAX_READ_PER_TICK: usize = 256 * 1024;
const ATTRIBUTION_WINDOW: Duration = Duration::from_secs(120);

const REGION_PATTERNS: &[&str] = &[
    "user location is not supported",
    "unsupported_location",
    "not currently available in your location",
    "not available in your location",
    "not available in your country",
    "location is not supported for the api",
    "region is not supported",
];
const ANSWER_CALL: &str = "streamgeneratecontent";
const ANSWER_ID: &str = "responseid:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSignal {
    RegionRefused,
    ModelAnswered,
}

#[derive(Debug, Clone)]
pub enum LiveVerdict {
    None,
    ModelAnswered { route: String, at: Instant },
    RegionRefused { route: String, at: Instant },
}

pub struct LogMonitorState {
    verdict: RwLock<LiveVerdict>,
}

impl LogMonitorState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            verdict: RwLock::new(LiveVerdict::None),
        })
    }

    pub async fn snapshot(&self) -> LiveVerdict {
        self.verdict.read().await.clone()
    }

    async fn set_verdict(&self, v: LiveVerdict) {
        *self.verdict.write().await = v;
    }
}

pub fn classify_log_line(line: &str) -> Option<LogSignal> {
    let lower = line.to_ascii_lowercase();
    if REGION_PATTERNS.iter().any(|p| lower.contains(p)) {
        return Some(LogSignal::RegionRefused);
    }
    if lower.contains(ANSWER_CALL) && lower.contains(ANSWER_ID) {
        return Some(LogSignal::ModelAnswered);
    }
    None
}

/// Discovers active log files written by Antigravity Desktop/Manager, IDE, CLI, and Extension.
pub fn discover_log_files() -> Vec<PathBuf> {
    let mut out = Vec::new();

    // 1. Desktop / Manager & IDE logs under %APPDATA%\Antigravity*\logs\
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata);
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten().take(128) {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !name.starts_with("antigravity") {
                    continue;
                }
                let logs = entry.path().join("logs");
                let desktop = logs.join("language_server.log");
                if desktop.is_file() {
                    out.push(desktop);
                }
                if let Some(session_dir) = newest_subdir(&logs) {
                    let ide_log = session_dir.join("ls-main.log");
                    if ide_log.is_file() {
                        out.push(ide_log);
                    }
                }
            }
        }
    }

    // 2. CLI (`agy`) & Extension (`agy --hub`) logs under %USERPROFILE%\.gemini\<dir>\log\cli-*.log
    if let Ok(home) = std::env::var("USERPROFILE") {
        let gemini = PathBuf::from(home).join(".gemini");
        for sub in ["antigravity-cli", "antigravity"] {
            let log_dir = gemini.join(sub).join("log");
            if let Some(newest_cli) = newest_matching_file(&log_dir, "cli-", ".log") {
                out.push(newest_cli);
            }
        }
    }

    out
}

fn newest_subdir(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .max_by_key(|e| {
            e.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH)
        })
        .map(|e| e.path())
}

fn newest_matching_file(dir: &Path, prefix: &str, suffix: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    entries
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            n.starts_with(prefix) && n.ends_with(suffix) && e.path().is_file()
        })
        .max_by_key(|e| {
            e.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH)
        })
        .map(|e| e.path())
}

struct FileTailer {
    primed: bool,
    offsets: HashMap<PathBuf, u64>,
    partials: HashMap<PathBuf, String>,
}

impl FileTailer {
    fn new() -> Self {
        Self {
            primed: false,
            offsets: HashMap::new(),
            partials: HashMap::new(),
        }
    }

    fn poll_signals(&mut self, files: &[PathBuf]) -> Vec<LogSignal> {
        let mut signals = Vec::new();
        for path in files {
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            let len = meta.len();
            let prev_off = match self.offsets.get(path) {
                Some(&off) => off,
                None if !self.primed => {
                    // Initial startup pass: seek to EOF so historical refusals are ignored.
                    self.offsets.insert(path.clone(), len);
                    continue;
                }
                None => {
                    // Brand-new session log (e.g. freshly created `cli-*.log` or `ls-main.log`):
                    // read from offset 0 so early refusals are never missed.
                    0
                }
            };
            let start = if len < prev_off { 0 } else { prev_off };
            if len == start {
                self.offsets.entry(path.clone()).or_insert(len);
                continue;
            }
            let to_read = ((len - start) as usize).min(MAX_READ_PER_TICK);
            let read_from = len - to_read as u64;
            let Ok(mut f) = File::open(path) else {
                continue;
            };
            if f.seek(SeekFrom::Start(read_from)).is_err() {
                continue;
            }
            let mut buf = vec![0u8; to_read];
            let Ok(n) = f.read(&mut buf) else {
                continue;
            };
            self.offsets.insert(path.clone(), read_from + n as u64);

            let chunk = String::from_utf8_lossy(&buf[..n]);
            let mut combined = self.partials.remove(path).unwrap_or_default();
            combined.push_str(&chunk);

            // Process complete lines; retain trailing partial line if not newline-terminated.
            let ends_nl = combined.ends_with('\n');
            let mut lines: Vec<&str> = combined.split('\n').collect();
            if !ends_nl {
                if let Some(tail) = lines.pop() {
                    if tail.len() < 4096 {
                        self.partials.insert(path.clone(), tail.to_string());
                    }
                }
            }
            for line in lines {
                if let Some(sig) = classify_log_line(line) {
                    signals.push(sig);
                }
            }
        }
        self.primed = true;
        signals
    }
}

/// Spawns the background Antigravity log tailer wired into `RoutePool` and `ActiveGateTunnels`.
pub fn spawn_log_monitor(
    routes: Arc<RoutePool>,
    tunnels: Arc<ActiveGateTunnels>,
    stats: Arc<ProxyStats>,
    state: Arc<LogMonitorState>,
) {
    tokio::spawn(async move {
        let mut tailer = FileTailer::new();
        // Prime initial offsets immediately so existing log content is skipped.
        let _ = tailer.poll_signals(&discover_log_files());

        let mut interval = tokio::time::interval(POLL_INTERVAL);
        loop {
            interval.tick().await;
            let files = discover_log_files();
            let mut signals = tailer.poll_signals(&files);
            if signals.is_empty() {
                continue;
            }
            // Collapse duplicate lines from the same error/turn within one poll tick.
            signals.dedup();

            let last_route = tunnels.last_gate_route().await;
            for sig in signals {
                match sig {
                    LogSignal::RegionRefused => {
                        if let Some((provider_name, at)) = &last_route {
                            if at.elapsed() <= ATTRIBUTION_WINDOW {
                                if provider_name == "direct" {
                                    stats
                                        .push_log(
                                            LogLevel::Error,
                                            "Отказ по региону на прямом соединении (живой SmartDNS для этого хоста не найден — проверьте пул или включите экстренные прокси)",
                                        )
                                        .await;
                                } else if let Some(em_url) = provider_name.strip_prefix("emergency:") {
                                    routes.penalize_emergency_proxy(em_url).await;
                                    let closed = tunnels.close_provider_tunnels(provider_name).await;
                                    stats
                                        .push_log(
                                            LogLevel::Error,
                                            format!(
                                                "Отказ по региону на экстренном прокси {em_url} → оштрафован, разорвано туннелей: {closed}, переключение"
                                            ),
                                        )
                                        .await;
                                } else if provider_name == "local_vpn" {
                                    let closed = tunnels.close_provider_tunnels(provider_name).await;
                                    stats
                                        .push_log(
                                            LogLevel::Error,
                                            format!(
                                                "Отказ по региону через локальный VPN (разорвано туннелей: {closed}) — проверьте регион VPN или SmartDNS"
                                            ),
                                        )
                                        .await;
                                } else {
                                    routes.penalize_provider(provider_name).await;
                                    let closed = tunnels.close_provider_tunnels(provider_name).await;
                                    stats
                                        .push_log(
                                            LogLevel::Error,
                                            format!(
                                                "Отказ по региону в логе Antigravity → «{provider_name}» оштрафован, разорвано туннелей: {closed}, переключение на резерв"
                                            ),
                                        )
                                        .await;
                                }
                                state
                                    .set_verdict(LiveVerdict::RegionRefused {
                                        route: provider_name.clone(),
                                        at: Instant::now(),
                                    })
                                    .await;
                                continue;
                            }
                        }
                        stats
                            .push_log(
                                LogLevel::Error,
                                "Отказ по региону в логе Antigravity (вне активного маршрута прокси — проверьте AG_LS_PROXY)",
                            )
                            .await;
                        state
                            .set_verdict(LiveVerdict::RegionRefused {
                                route: "неизвестный маршрут".into(),
                                at: Instant::now(),
                            })
                            .await;
                    }
                    LogSignal::ModelAnswered => {
                        let route_label = if let Some((provider_name, at)) = &last_route {
                            if at.elapsed() <= ATTRIBUTION_WINDOW {
                                routes.mark_proven(provider_name).await;
                                provider_name.clone()
                            } else {
                                "активный маршрут".into()
                            }
                        } else {
                            "активный маршрут".into()
                        };
                        stats
                            .push_log(
                                LogLevel::Gate,
                                format!("Подтверждён ответ модели в логе Antigravity ({route_label})"),
                            )
                            .await;
                        state
                            .set_verdict(LiveVerdict::ModelAnswered {
                                route: route_label,
                                at: Instant::now(),
                            })
                            .await;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_region_refusal_and_model_answer_accurately() {
        assert_eq!(
            classify_log_line(
                "E0912 FAILED_PRECONDITION (code 400): User location is not supported for the API use"
            ),
            Some(LogSignal::RegionRefused)
        );
        assert_eq!(
            classify_log_line(r#"onboardUser 403 {"reason": "UNSUPPORTED_LOCATION"}"#),
            Some(LogSignal::RegionRefused)
        );
        assert_eq!(
            classify_log_line(
                "Eligibility check failed: Your current account is not eligible for Antigravity, because it is not currently available in your location."
            ),
            Some(LogSignal::RegionRefused)
        );
        assert_eq!(
            classify_log_line(
                "I0912 POST .../v1internal:streamGenerateContent?alt=sse Trace: 0x1a ResponseID: resp_123"
            ),
            Some(LogSignal::ModelAnswered)
        );
        // loadCodeAssist with ResponseID is NOT a model answer!
        assert_eq!(
            classify_log_line("I0912 POST .../v1internal:loadCodeAssist ResponseID: resp_000"),
            None
        );
    }

    #[test]
    fn tailer_skips_historical_content_and_reads_new_lines_and_rotation() {
        let tmp = std::env::temp_dir().join(format!("agylink_log_{}.log", std::process::id()));
        let _ = fs::remove_file(&tmp);
        fs::write(&tmp, "old: User location is not supported\n").unwrap();

        let mut tailer = FileTailer::new();
        let files = vec![tmp.clone()];
        // First poll primes offset at EOF -> old refusal ignored
        assert!(tailer.poll_signals(&files).is_empty());

        // Append a new refusal -> detected
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tmp).unwrap();
            use std::io::Write;
            writeln!(f, "new: User location is not supported for the API use").unwrap();
        }
        assert_eq!(tailer.poll_signals(&files), vec![LogSignal::RegionRefused]);

        // Truncate/rotate file with a confirmed model answer -> detected from offset 0
        fs::write(&tmp, "streamGenerateContent?alt=sse ResponseID: ok_1\n").unwrap();
        assert_eq!(tailer.poll_signals(&files), vec![LogSignal::ModelAnswered]);

        // Brand-new session file created after initial prime -> read from offset 0
        let tmp2 = std::env::temp_dir().join(format!("agylink_log2_{}.log", std::process::id()));
        fs::write(&tmp2, "not currently available in your location\n").unwrap();
        assert_eq!(
            tailer.poll_signals(&[tmp.clone(), tmp2.clone()]),
            vec![LogSignal::RegionRefused]
        );

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&tmp2);
    }
}

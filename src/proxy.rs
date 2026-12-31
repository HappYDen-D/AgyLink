use crate::config::{AppConfig, FALLBACK_PROXY_PORTS};
use crate::providers::RoutePool;
use base64::Engine;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinSet;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const CLIENT_HELLO_READ_TIMEOUT: Duration = Duration::from_secs(2);
const SERVER_HELLO_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_CLIENT_HELLO_ATTEMPTS: usize = 4;
const MAX_TLS_RECORD_BUFFER: usize = 16384;
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(1200);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEADER_BYTES: usize = 65536;
const MAX_LOG_LINES: usize = 250;
const MAX_LOG_FILE_BYTES: u64 = 256 * 1024;

pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl UpstreamStream {
    pub fn set_nodelay(&self, nodelay: bool) {
        match self {
            UpstreamStream::Plain(s) => {
                let _ = s.set_nodelay(nodelay);
            }
            UpstreamStream::Tls(s) => {
                let _ = s.get_ref().0.set_nodelay(nodelay);
            }
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

fn shared_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamScheme {
    Http,
    Https,
    Socks5,
    Socks4,
    SniDirect,
}

#[derive(Debug, Clone)]
pub struct UpstreamSpec {
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl UpstreamSpec {
    pub fn display(&self) -> String {
        let s = match self.scheme {
            UpstreamScheme::Http => "http",
            UpstreamScheme::Https => "https",
            UpstreamScheme::Socks5 => "socks5h",
            UpstreamScheme::Socks4 => "socks4a",
            UpstreamScheme::SniDirect => "sni",
        };
        let auth = if self.username.is_some() { "***@" } else { "" };
        format!("{s}://{auth}{}:{}", self.host, self.port)
    }
}

pub fn parse_upstream(raw: &str) -> Result<UpstreamSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("пустой адрес прокси".into());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let (scheme_str, rest) = with_scheme
        .split_once("://")
        .ok_or("неверный формат URL")?;
    let scheme = match scheme_str.to_ascii_lowercase().as_str() {
        "http" => UpstreamScheme::Http,
        "https" => UpstreamScheme::Https,
        "socks5" | "socks5h" => UpstreamScheme::Socks5,
        "socks4" | "socks4a" => UpstreamScheme::Socks4,
        "sni" | "direct" => UpstreamScheme::SniDirect,
        other => {
            return Err(format!(
                "неподдерживаемая схема `{other}` (поддерживаются http://, https://, socks5h://, socks4a://, sni://)"
            ))
        }
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (auth_part, host_port) = match authority.rsplit_once('@') {
        Some((a, hp)) => (Some(a), hp),
        None => (None, authority),
    };
    let (username, password) = match auth_part {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(a.to_string()), Some(String::new())),
        },
        None => (None, None),
    };
    let default_port = match scheme {
        UpstreamScheme::Http => 8080,
        UpstreamScheme::Https => 443,
        UpstreamScheme::Socks5 | UpstreamScheme::Socks4 => 1080,
        UpstreamScheme::SniDirect => 443,
    };
    let (host, port) = parse_host_port(host_port, default_port)?;
    Ok(UpstreamSpec {
        scheme,
        host,
        port,
        username,
        password,
    })
}

pub fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = authority.trim();
    if s.is_empty() {
        return Err("пустой хост".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or("незакрытый IPv6 адрес")?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "неверный порт")?
        } else {
            return Err("неверный формат порта IPv6".into());
        };
        if host.is_empty() || port == 0 {
            return Err("невалидный хост/порт".into());
        }
        return Ok((host, port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "неверный порт")?;
        if h.is_empty() || port == 0 {
            return Err("невалидный хост/порт".into());
        }
        Ok((h.to_string(), port))
    } else {
        Ok((s.to_string(), default_port))
    }
}

pub fn normalize_host(host: &str) -> String {
    let mut h = host.trim().to_ascii_lowercase();
    if h.starts_with('[') && h.ends_with(']') {
        h = h[1..h.len() - 1].to_string();
    }
    h.trim_end_matches('.').to_string()
}

pub fn is_local_or_private(host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
    }
    !h.contains('.')
}

pub fn is_gate_host(host: &str, gate_hosts: &[String]) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || is_local_or_private(&h) {
        return false;
    }
    gate_hosts.iter().any(|rule| {
        if let Some(suffix) = rule.strip_prefix('.') {
            h == suffix || h.ends_with(rule)
        } else {
            h == *rule
        }
    })
}

async fn dial_tcp(host: &str, port: u16, timeout: Duration, ipv4_only: bool) -> Result<TcpStream, String> {
    if let Ok(ip) = normalize_host(host).parse::<IpAddr>() {
        return tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(ip, port)))
            .await
            .map_err(|_| format!("таймаут подключения к {ip}:{port}"))?
            .map_err(|e| format!("{e}"));
    }

    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| format!("таймаут DNS для {host}"))?
        .map_err(|e| format!("DNS {host}: {e}"))?
        .filter(|sa| !ipv4_only || sa.is_ipv4())
        .collect();

    if addrs.is_empty() {
        return Err(format!("не найдены адреса для {host}"));
    }

    let mut last_err = String::from("не удалось подключиться");
    for sa in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = format!("{sa}: {e}"),
            Err(_) => last_err = format!("таймаут {sa}"),
        }
    }
    Err(last_err)
}

pub async fn dial_via_upstream(
    spec: &UpstreamSpec,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    ipv4_only: bool,
) -> Result<UpstreamStream, String> {
    match spec.scheme {
        UpstreamScheme::SniDirect => dial_tcp(&spec.host, spec.port, timeout, ipv4_only)
            .await
            .map(UpstreamStream::Plain),
        UpstreamScheme::Http => {
            let mut stream = dial_tcp(&spec.host, spec.port, timeout, ipv4_only).await?;
            http_connect_handshake(&mut stream, spec, target_host, target_port, timeout).await?;
            Ok(UpstreamStream::Plain(stream))
        }
        UpstreamScheme::Https => {
            let tcp = dial_tcp(&spec.host, spec.port, timeout, ipv4_only).await?;
            let _ = tcp.set_nodelay(true);
            let sni = tokio_rustls::rustls::pki_types::ServerName::try_from(spec.host.clone())
                .map_err(|_| "невалидный SNI HTTPS-прокси".to_string())?;
            let mut tls_stream = tokio::time::timeout(
                timeout,
                shared_tls_connector().connect(sni, tcp),
            )
            .await
            .map_err(|_| "таймаут TLS HTTPS-прокси".to_string())?
            .map_err(|e| format!("HTTPS-прокси TLS: {e}"))?;
            http_connect_handshake(&mut tls_stream, spec, target_host, target_port, timeout)
                .await?;
            Ok(UpstreamStream::Tls(Box::new(tls_stream)))
        }
        UpstreamScheme::Socks4 => {
            let mut stream = dial_tcp(&spec.host, spec.port, timeout, ipv4_only).await?;
            let clean = normalize_host(target_host);
            let mut req = Vec::with_capacity(16 + clean.len());
            req.push(0x04); // SOCKS4
            req.push(0x01); // CONNECT
            req.extend_from_slice(&target_port.to_be_bytes());
            if let Ok(IpAddr::V4(v4)) = clean.parse::<IpAddr>() {
                req.extend_from_slice(&v4.octets());
                if let Some(u) = &spec.username {
                    req.extend_from_slice(u.as_bytes());
                }
                req.push(0x00);
            } else {
                // SOCKS4a: 0.0.0.1 + userid\0 + domain\0 (remote DNS resolution!)
                req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                if let Some(u) = &spec.username {
                    req.extend_from_slice(u.as_bytes());
                }
                req.push(0x00);
                req.extend_from_slice(clean.as_bytes());
                req.push(0x00);
            }
            tokio::time::timeout(timeout, stream.write_all(&req))
                .await
                .map_err(|_| "таймаут SOCKS4a CONNECT".to_string())?
                .map_err(|e| format!("SOCKS4a write: {e}"))?;

            let mut resp = [0u8; 8];
            tokio::time::timeout(timeout, stream.read_exact(&mut resp))
                .await
                .map_err(|_| "таймаут SOCKS4a reply".to_string())?
                .map_err(|e| format!("SOCKS4a read: {e}"))?;
            if resp[1] != 0x5A {
                return Err(format!("SOCKS4a CONNECT отказ (код 0x{:02x})", resp[1]));
            }
            Ok(UpstreamStream::Plain(stream))
        }
        UpstreamScheme::Socks5 => {
            let mut stream = dial_tcp(&spec.host, spec.port, timeout, ipv4_only).await?;
            let greeting: Vec<u8> = if spec.username.is_some() {
                vec![0x05, 0x02, 0x00, 0x02]
            } else {
                vec![0x05, 0x01, 0x00]
            };
            tokio::time::timeout(timeout, stream.write_all(&greeting))
                .await
                .map_err(|_| "таймаут SOCKS5 greeting".to_string())?
                .map_err(|e| format!("SOCKS5 write: {e}"))?;

            let mut choice = [0u8; 2];
            tokio::time::timeout(timeout, stream.read_exact(&mut choice))
                .await
                .map_err(|_| "таймаут SOCKS5 method".to_string())?
                .map_err(|e| format!("SOCKS5 read: {e}"))?;
            if choice[0] != 0x05 || choice[1] == 0xFF {
                return Err(format!("SOCKS5 отклонил рукопожатие (0x{:02x})", choice[1]));
            }
            if choice[1] == 0x02 {
                let u = spec.username.as_deref().unwrap_or("").as_bytes();
                let p = spec.password.as_deref().unwrap_or("").as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    return Err("логин/пароль SOCKS5 > 255 байт".into());
                }
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u);
                auth.push(p.len() as u8);
                auth.extend_from_slice(p);
                tokio::time::timeout(timeout, stream.write_all(&auth))
                    .await
                    .map_err(|_| "таймаут SOCKS5 auth".to_string())?
                    .map_err(|e| format!("SOCKS5 auth write: {e}"))?;
                let mut aresp = [0u8; 2];
                tokio::time::timeout(timeout, stream.read_exact(&mut aresp))
                    .await
                    .map_err(|_| "таймаут SOCKS5 auth resp".to_string())?
                    .map_err(|e| format!("SOCKS5 auth read: {e}"))?;
                if aresp[1] != 0x00 {
                    return Err("SOCKS5 неверный логин или пароль".into());
                }
            } else if choice[1] != 0x00 {
                return Err(format!("неподдерживаемый метод SOCKS5 0x{:02x}", choice[1]));
            }

            // Always send domain name (ATYP=0x03) so DNS resolves remotely on the SOCKS5 server.
            let clean = normalize_host(target_host);
            let mut req = vec![0x05, 0x01, 0x00];
            if let Ok(ip) = clean.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let b = clean.as_bytes();
                if b.len() > 255 {
                    return Err("слишком длинное имя хоста".into());
                }
                req.push(0x03);
                req.push(b.len() as u8);
                req.extend_from_slice(b);
            }
            req.extend_from_slice(&target_port.to_be_bytes());
            tokio::time::timeout(timeout, stream.write_all(&req))
                .await
                .map_err(|_| "таймаут SOCKS5 CONNECT".to_string())?
                .map_err(|e| format!("SOCKS5 CONNECT write: {e}"))?;

            let mut head = [0u8; 4];
            tokio::time::timeout(timeout, stream.read_exact(&mut head))
                .await
                .map_err(|_| "таймаут SOCKS5 reply".to_string())?
                .map_err(|e| format!("SOCKS5 reply read: {e}"))?;
            if head[0] != 0x05 || head[1] != 0x00 {
                return Err(format!("SOCKS5 CONNECT отказ (код 0x{:02x})", head[1]));
            }
            let tail_len = match head[3] {
                0x01 => 6,
                0x04 => 18,
                0x03 => {
                    let mut len_b = [0u8; 1];
                    tokio::time::timeout(timeout, stream.read_exact(&mut len_b))
                        .await
                        .map_err(|_| "таймаут SOCKS5 atyp".to_string())?
                        .map_err(|e| format!("SOCKS5 atyp: {e}"))?;
                    len_b[0] as usize + 2
                }
                other => return Err(format!("неизвестный SOCKS5 ATYP 0x{:02x}", other)),
            };
            let mut discard = vec![0u8; tail_len];
            tokio::time::timeout(timeout, stream.read_exact(&mut discard))
                .await
                .map_err(|_| "таймаут SOCKS5 bind addr".to_string())?
                .map_err(|e| format!("SOCKS5 tail: {e}"))?;
            Ok(UpstreamStream::Plain(stream))
        }
    }
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    spec: &UpstreamSpec,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(), String> {
    let host_fmt = if target_host.contains(':') {
        format!("[{target_host}]")
    } else {
        target_host.to_string()
    };
    let mut req = format!(
        "CONNECT {host_fmt}:{target_port} HTTP/1.1\r\nHost: {host_fmt}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(u) = &spec.username {
        let raw = format!("{}:{}", u, spec.password.as_deref().unwrap_or(""));
        let token = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "таймаут отправки CONNECT".to_string())?
        .map_err(|e| format!("write CONNECT: {e}"))?;

    let head = read_http_head(stream, timeout).await?;
    let status_line = head
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .unwrap_or_default();
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(format!("upstream отклонил CONNECT ({status_line})"));
    }
    Ok(())
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 2048];
    loop {
        let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| "таймаут чтения заголовка".to_string())?
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("соединение закрыто до конца заголовка".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("слишком большой HTTP-заголовок".into());
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub time: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Gate,
    Error,
}

pub struct ProxyStats {
    pub total_conns: AtomicU64,
    pub gate_conns: AtomicU64,
    pub gate_errors: AtomicU64,
    pub consecutive_gate_failures: AtomicU64,
    logs: RwLock<VecDeque<LogEntry>>,
}

pub fn log_file_path() -> std::path::PathBuf {
    AppConfig::config_dir().join("agylink.log")
}

fn enqueue_persistent_log(line: String) {
    if cfg!(test) {
        return;
    }
    static LOG_TX: OnceLock<std::sync::mpsc::Sender<String>> = OnceLock::new();
    let tx = LOG_TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let _ = std::thread::Builder::new()
            .name("agylink-log-writer".into())
            .spawn(move || {
                use std::io::Write;
                let path = log_file_path();
                let old_path = AppConfig::config_dir().join("agylink.log.old");
                while let Ok(entry) = rx.recv() {
                    if let Some(dir) = path.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    if let Ok(meta) = std::fs::metadata(&path) {
                        if meta.len() >= MAX_LOG_FILE_BYTES {
                            let _ = std::fs::remove_file(&old_path);
                            let _ = std::fs::rename(&path, &old_path);
                        }
                    }
                    if let Ok(mut file) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                    {
                        let _ = writeln!(file, "{entry}");
                    }
                }
            });
        tx
    });
    let _ = tx.send(line);
}

impl ProxyStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            total_conns: AtomicU64::new(0),
            gate_conns: AtomicU64::new(0),
            gate_errors: AtomicU64::new(0),
            consecutive_gate_failures: AtomicU64::new(0),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOG_LINES)),
        })
    }

    pub async fn push_log(&self, level: LogLevel, message: impl Into<String>) {
        let now = chrono_free_hms();
        let msg = message.into();
        let tag = match level {
            LogLevel::Info => "I",
            LogLevel::Gate => "G",
            LogLevel::Error => "E",
        };
        enqueue_persistent_log(format!("[{now}] [{tag}] {msg}"));
        let mut logs = self.logs.write().await;
        if logs.len() >= MAX_LOG_LINES {
            logs.pop_front();
        }
        logs.push_back(LogEntry {
            time: now,
            level,
            message: msg,
        });
    }

    pub async fn snapshot_logs(&self) -> Vec<LogEntry> {
        self.logs.read().await.iter().cloned().collect()
    }

    pub async fn clear_logs(&self) {
        self.logs.write().await.clear();
    }
}

fn chrono_free_hms() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    format!("{h:02}:{m:02}:{s:02}Z")
}

pub fn parse_upstream_list(raw: &str) -> Vec<Result<UpstreamSpec, String>> {
    raw.split(|c: char| c == ',' || c == ';' || c == '\n' || c == '\r')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_upstream)
        .collect()
}

pub struct ProxyConfigRuntime {
    pub gate_hosts: Vec<String>,
    pub ipv4_only: bool,
    pub dpi_split_client_hello: bool,
    pub custom_upstreams: Vec<UpstreamSpec>,
}

impl ProxyConfigRuntime {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let custom_upstreams = parse_upstream_list(&cfg.custom_upstream)
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        Self {
            gate_hosts: cfg.gate_hosts(),
            ipv4_only: cfg.ipv4_only,
            dpi_split_client_hello: cfg.dpi_split_client_hello,
            custom_upstreams,
        }
    }
}

pub struct ProxyServerHandle {
    pub port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl ProxyServerHandle {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

struct OpenTunnel {
    id: u64,
    provider: String,
    cancel_tx: watch::Sender<bool>,
}

/// Tracks open gate keep-alive tunnels so a region refusal seen in Antigravity's log
/// can immediately tear down pooled sockets on the refused provider and force reconnect via backup.
pub struct ActiveGateTunnels {
    next_id: AtomicU64,
    open: Mutex<Vec<OpenTunnel>>,
    last_route: RwLock<Option<(String, Instant)>>,
}

impl ActiveGateTunnels {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            open: Mutex::new(Vec::new()),
            last_route: RwLock::new(None),
        })
    }

    pub async fn note_gate_route(&self, provider: String) {
        *self.last_route.write().await = Some((provider, Instant::now()));
    }

    pub async fn last_gate_route(&self) -> Option<(String, Instant)> {
        self.last_route.read().await.clone()
    }

    pub async fn register(self: &Arc<Self>, provider: String) -> (TunnelRegistration, watch::Receiver<bool>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(false);
        self.open.lock().await.push(OpenTunnel {
            id,
            provider,
            cancel_tx: tx,
        });
        (
            TunnelRegistration {
                tunnels: Arc::clone(self),
                id,
            },
            rx,
        )
    }

    pub async fn unregister(&self, id: u64) {
        self.open.lock().await.retain(|t| t.id != id);
    }

    pub async fn close_provider_tunnels(&self, provider: &str) -> usize {
        let mut guard = self.open.lock().await;
        let mut closed = 0usize;
        guard.retain(|t| {
            if t.provider.eq_ignore_ascii_case(provider) {
                let _ = t.cancel_tx.send(true);
                closed += 1;
                false
            } else {
                true
            }
        });
        closed
    }
}

pub struct TunnelRegistration {
    tunnels: Arc<ActiveGateTunnels>,
    id: u64,
}

impl TunnelRegistration {
    pub async fn finish(self) {
        self.tunnels.unregister(self.id).await;
    }
}

pub async fn start_proxy_server(
    preferred_port: u16,
    runtime_cfg: Arc<RwLock<ProxyConfigRuntime>>,
    routes: Arc<RoutePool>,
    stats: Arc<ProxyStats>,
    tunnels: Arc<ActiveGateTunnels>,
) -> Result<ProxyServerHandle, String> {
    let mut ports = vec![preferred_port];
    for p in FALLBACK_PROXY_PORTS {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }

    let mut listener_opt = None;
    let mut bound_port = 0u16;
    let mut last_err = String::new();
    for p in ports {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, p)).await {
            Ok(l) => {
                bound_port = l.local_addr().map(|a| a.port()).unwrap_or(p);
                listener_opt = Some(l);
                break;
            }
            Err(e) => last_err = format!("127.0.0.1:{p}: {e}"),
        }
    }
    let listener = listener_opt.ok_or_else(|| format!("не удалось занять локальный порт ({last_err})"))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    stats
        .push_log(
            LogLevel::Info,
            format!("Локальный прокси запущен на http://127.0.0.1:{bound_port}"),
        )
        .await;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        continue;
                    };
                    let cfg_cl = runtime_cfg.clone();
                    let routes_cl = routes.clone();
                    let stats_cl = stats.clone();
                    let tunnels_cl = tunnels.clone();
                    tokio::spawn(async move {
                        let _ = handle_client(stream, bound_port, cfg_cl, routes_cl, stats_cl, tunnels_cl).await;
                    });
                }
            }
        }
        stats
            .push_log(LogLevel::Info, format!("Локальный прокси на порту {bound_port} остановлен"))
            .await;
    });

    Ok(ProxyServerHandle {
        port: bound_port,
        shutdown_tx,
    })
}

async fn handle_client(
    mut client: TcpStream,
    listen_port: u16,
    runtime_cfg: Arc<RwLock<ProxyConfigRuntime>>,
    routes: Arc<RoutePool>,
    stats: Arc<ProxyStats>,
    tunnels: Arc<ActiveGateTunnels>,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let raw = read_http_head(&mut client, HEADER_TIMEOUT).await?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP")?;
    let head = &raw[..sep];
    let extra = &raw[sep + 4..];

    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let req_line = String::from_utf8_lossy(&head[..first_line_end]);
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    stats.total_conns.fetch_add(1, Ordering::Relaxed);

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(target, 443) {
            Ok(v) => v,
            Err(e) => {
                let _ = client
                    .write_all(format!("HTTP/1.1 400 Bad Request\r\n\r\n{e}\n").as_bytes())
                    .await;
                return Ok(());
            }
        };

        if port == listen_port && is_local_or_private(&host) {
            let err = format!("обнаружена петля прокси на {host}:{port}");
            stats
                .push_log(LogLevel::Error, format!("FAIL CONNECT {host}:{port} -> {err}"))
                .await;
            let _ = client
                .write_all(
                    format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n{err}\n")
                        .as_bytes(),
                )
                .await;
            return Ok(());
        }

        let (is_gate, ipv4_only, dpi_split_cfg) = {
            let cfg = runtime_cfg.read().await;
            (
                is_gate_host(&host, &cfg.gate_hosts),
                cfg.ipv4_only,
                cfg.dpi_split_client_hello,
            )
        };

        if !is_gate {
            let mut upstream = match dial_tcp(&host, port, CONNECT_TIMEOUT, ipv4_only).await {
                Ok(s) => s,
                Err(err) => {
                    stats
                        .push_log(LogLevel::Error, format!("FAIL CONNECT {host}:{port} -> {err}"))
                        .await;
                    let _ = client
                        .write_all(
                            format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n{err}\n")
                                .as_bytes(),
                        )
                        .await;
                    return Ok(());
                }
            };
            stats
                .push_log(LogLevel::Info, format!("CONNECT {host}:{port} -> DIRECT"))
                .await;
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| format!("{e}"))?;
            let _ = upstream.set_nodelay(true);
            if !extra.is_empty() {
                upstream
                    .write_all(extra)
                    .await
                    .map_err(|e| format!("{e}"))?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        // Gate CONNECT: lazy Tier 1->2->3->4 candidate dialer with transparent TLS ClientHello replay
        // (zero MITM — raw ClientHello bytes are replayed to the next healthy node on EOF/RST/timeout/TLS alert).
        let mut dialer = GateDialer::new(&runtime_cfg, listen_port).await;
        let mut dial_errors = Vec::new();
        let first_connected = dialer
            .dial_next(&host, port, ipv4_only, &routes, &mut dial_errors)
            .await;

        let (mut upstream, mut route_desc, mut provider_key) = match first_connected {
            Some(v) => v,
            None => {
                stats.gate_errors.fetch_add(1, Ordering::Relaxed);
                stats
                    .consecutive_gate_failures
                    .fetch_add(1, Ordering::Relaxed);
                let err = if dial_errors.is_empty() {
                    "нет доступных маршрутов".to_string()
                } else {
                    dial_errors.join("; ")
                };
                stats
                    .push_log(LogLevel::Error, format!("FAIL CONNECT {host}:{port} -> {err}"))
                    .await;
                let _ = client
                    .write_all(
                        format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n{err}\n")
                            .as_bytes(),
                    )
                    .await;
                return Ok(());
            }
        };

        stats.gate_conns.fetch_add(1, Ordering::Relaxed);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("{e}"))?;
        let _ = upstream.set_nodelay(true);

        let first_chunk = read_initial_client_payload(&mut client, extra).await?;
        let mut initial_c2u = first_chunk.len() as u64;
        let mut initial_u2c = 0u64;

        if is_tls_client_hello(&first_chunk) {
            let mut attempt = 1usize;
            let mut last_tls_alert: Option<Vec<u8>> = None;
            let mut established = false;

            loop {
                let use_dpi_split = dpi_split_cfg && provider_key != "custom_upstream";
                let probe_res =
                    send_client_hello_and_peek(&mut upstream, &first_chunk, use_dpi_split).await;
                let last_fail_reason = match probe_res {
                    Ok(first_resp) => {
                        if first_resp.len() >= 2 && first_resp[0] == 0x15 && first_resp[1] == 0x03 {
                            let alert_code = first_resp.get(6).copied().unwrap_or(0);
                            last_tls_alert = Some(first_resp);
                            format!("TLS alert (0x{alert_code:02x})")
                        } else {
                            // Genuine ServerHello / TLS response received!
                            reward_gate_provider(&routes, &provider_key).await;
                            stats.consecutive_gate_failures.store(0, Ordering::Relaxed);
                            routes.set_active_route_label(route_desc.clone()).await;
                            tunnels.note_gate_route(provider_key.clone()).await;
                            let suffix = if attempt > 1 {
                                format!(" (автоповтор #{attempt})")
                            } else {
                                String::new()
                            };
                            stats
                                .push_log(
                                    LogLevel::Gate,
                                    format!("CONNECT {host}:{port} -> {route_desc}{suffix}"),
                                )
                                .await;
                            client
                                .write_all(&first_resp)
                                .await
                                .map_err(|e| format!("{e}"))?;
                            initial_u2c = first_resp.len() as u64;
                            established = true;
                            break;
                        }
                    }
                    Err(reason) => reason,
                };

                // Handshake failed before any data reached the client — sideline node & replay ClientHello!
                let failed_key = provider_key.clone();
                let failed_desc = route_desc.clone();
                penalize_gate_provider(&routes, &failed_key).await;

                if attempt >= MAX_CLIENT_HELLO_ATTEMPTS {
                    stats
                        .push_log(
                            LogLevel::Error,
                            format!(
                                "FAIL TLS {host}:{port} ({failed_desc}: {last_fail_reason}; попыток: {attempt})"
                            ),
                        )
                        .await;
                    break;
                }

                match dialer
                    .dial_next(&host, port, ipv4_only, &routes, &mut dial_errors)
                    .await
                {
                    Some((next_up, next_desc, next_key)) => {
                        let _ = next_up.set_nodelay(true);
                        stats
                            .push_log(
                                LogLevel::Error,
                                format!(
                                    "Сбой TLS на «{failed_key}» ({host}: {last_fail_reason}) → повтор через {next_desc}"
                                ),
                            )
                            .await;
                        upstream = next_up;
                        route_desc = next_desc;
                        provider_key = next_key;
                        attempt += 1;
                    }
                    None => {
                        stats
                            .push_log(
                                LogLevel::Error,
                                format!(
                                    "FAIL TLS {host}:{port} ({failed_desc}: {last_fail_reason}; резерв исчерпан)"
                                ),
                            )
                            .await;
                        break;
                    }
                }
            }

            if !established {
                stats.gate_errors.fetch_add(1, Ordering::Relaxed);
                stats
                    .consecutive_gate_failures
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(alert_bytes) = last_tls_alert {
                    let _ = client.write_all(&alert_bytes).await;
                }
                return Ok(());
            }
        } else {
            // Non-TLS or delayed first payload (backward-compatible direct stream mode)
            routes.set_active_route_label(route_desc.clone()).await;
            tunnels.note_gate_route(provider_key.clone()).await;
            stats
                .push_log(LogLevel::Gate, format!("CONNECT {host}:{port} -> {route_desc}"))
                .await;
            if !first_chunk.is_empty() {
                upstream
                    .write_all(&first_chunk)
                    .await
                    .map_err(|e| format!("{e}"))?;
            } else {
                initial_c2u = 0;
            }
        }

        let (reg, mut cancel_rx) = tunnels.register(provider_key.clone()).await;
        let mut canceled = false;
        let mut copy_res: Option<std::io::Result<(u64, u64)>> = None;
        tokio::select! {
            res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
                copy_res = Some(res);
            }
            _ = cancel_rx.changed() => {
                canceled = true;
            }
        }
        reg.finish().await;

        // Active blackhole / DPI-RST detection on subsequent tunnel traffic
        if !canceled {
            if let Some(Ok((c2u, u2c))) = copy_res {
                let total_c2u = initial_c2u.saturating_add(c2u);
                let total_u2c = initial_u2c.saturating_add(u2c);
                if total_u2c > 0 {
                    stats.consecutive_gate_failures.store(0, Ordering::Relaxed);
                }
                if routes
                    .record_tunnel_outcome(&provider_key, total_c2u, total_u2c)
                    .await
                {
                    let closed = tunnels.close_provider_tunnels(&provider_key).await;
                    stats
                        .push_log(
                            LogLevel::Error,
                            format!(
                                "DPI/сбой на узле «{provider_key}» (0 байт ответа) → автосмена на резерв (сброшено туннелей: {closed})"
                            ),
                        )
                        .await;
                }
            }
        }
        return Ok(());
    }

    // Minimal plain HTTP forwarding (for non-TLS requests if any client sends them)
    if let Some(after_scheme) = target.strip_prefix("http://") {
        let (authority, path) = match after_scheme.find('/') {
            Some(i) => (&after_scheme[..i], &after_scheme[i..]),
            None => (after_scheme, "/"),
        };
        let (host, port) = parse_host_port(authority, 80)?;
        let (mut upstream, route_desc, is_gate, _provider_key) =
            match dial_routed(&host, port, listen_port, &runtime_cfg, &routes).await {
                Ok(v) => v,
                Err((err, _)) => {
                    let _ = client
                        .write_all(format!("HTTP/1.1 502 Bad Gateway\r\n\r\n{err}\n").as_bytes())
                        .await;
                    return Ok(());
                }
            };
        stats
            .push_log(
                if is_gate { LogLevel::Gate } else { LogLevel::Info },
                format!("{method} {host}:{port}{path} -> {route_desc}"),
            )
            .await;

        let mut rebuilt = format!("{method} {path} {version}\r\n").into_bytes();
        let headers_raw = if first_line_end + 2 <= head.len() {
            &head[first_line_end + 2..]
        } else {
            &[]
        };
        for line in headers_raw.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let lower = String::from_utf8_lossy(line).to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                continue;
            }
            rebuilt.extend_from_slice(line);
            rebuilt.extend_from_slice(b"\r\n");
        }
        rebuilt.extend_from_slice(b"\r\n");
        rebuilt.extend_from_slice(extra);
        upstream.write_all(&rebuilt).await.map_err(|e| format!("{e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    let _ = client
        .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\nOnly CONNECT and http:// are supported\n")
        .await;
    Ok(())
}

async fn dial_routed(
    host: &str,
    port: u16,
    listen_port: u16,
    runtime_cfg: &Arc<RwLock<ProxyConfigRuntime>>,
    routes: &Arc<RoutePool>,
) -> Result<(UpstreamStream, String, bool, Option<String>), (String, bool)> {
    if port == listen_port && is_local_or_private(host) {
        return Err((format!("обнаружена петля прокси на {host}:{port}"), false));
    }

    let (is_gate, ipv4_only, custom_upstreams) = {
        let cfg = runtime_cfg.read().await;
        (
            is_gate_host(host, &cfg.gate_hosts),
            cfg.ipv4_only,
            cfg.custom_upstreams.clone(),
        )
    };

    if !is_gate {
        return dial_tcp(host, port, CONNECT_TIMEOUT, ipv4_only)
            .await
            .map(|s| (UpstreamStream::Plain(s), "DIRECT".to_string(), false, None))
            .map_err(|e| (e, false));
    }

    let mut errors = Vec::new();

    // 1. User's custom proxy / SNI list has top priority (automatic failover across multiple entries!).
    for spec in custom_upstreams {
        if spec.port == listen_port && is_local_or_private(&spec.host) {
            continue;
        }
        match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
            Ok(stream) => {
                let label = format!("Свой выход ({})", spec.display());
                return Ok((stream, label, true, Some("custom_upstream".to_string())));
            }
            Err(e) => errors.push(format!("{}: {e}", spec.display())),
        }
    }

    // 2. Built-in free SmartDNS / DoH / DoT pool using Happy Eyeballs (staggered parallel dial):
    //    Starts the top candidate immediately; if it stalls >1.2s (e.g. TSPU blackhole), races backups in parallel!
    let candidates = routes.resolve_candidates(host).await;
    if !candidates.is_empty() {
        let mut set: JoinSet<(String, Ipv4Addr, Result<TcpStream, String>)> = JoinSet::new();
        let mut iter = candidates.into_iter().take(4);

        let spawn_next = |set: &mut JoinSet<_>, prov_name: String, ip: Ipv4Addr| {
            set.spawn(async move {
                let res = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port))).await {
                    Ok(Ok(s)) => Ok(s),
                    Ok(Err(e)) => Err(format!("{e}")),
                    Err(_) => Err("таймаут".into()),
                };
                (prov_name, ip, res)
            });
        };

        if let Some((p0, ip0)) = iter.next() {
            spawn_next(&mut set, p0, ip0);
        }

        let mut remaining_exhausted = false;
        while !set.is_empty() || !remaining_exhausted {
            if !remaining_exhausted {
                match tokio::time::timeout(HAPPY_EYEBALLS_STAGGER, set.join_next()).await {
                    Ok(Some(Ok((prov_name, ip, Ok(stream))))) => {
                        set.abort_all();
                        routes.reward_provider(&prov_name).await;
                        return Ok((
                            UpstreamStream::Plain(stream),
                            format!("SmartDNS · {prov_name} → {ip}"),
                            true,
                            Some(prov_name),
                        ));
                    }
                    Ok(Some(Ok((prov_name, ip, Err(e))))) => {
                        routes.penalize_provider(&prov_name).await;
                        errors.push(format!("{prov_name}({ip}): {e}"));
                        if let Some((pn, ipn)) = iter.next() {
                            spawn_next(&mut set, pn, ipn);
                        } else {
                            remaining_exhausted = true;
                        }
                    }
                    Ok(Some(Err(_))) => {}
                    Ok(None) => {
                        if let Some((pn, ipn)) = iter.next() {
                            spawn_next(&mut set, pn, ipn);
                        } else {
                            remaining_exhausted = true;
                        }
                    }
                    Err(_) => {
                        // Primary hasn't connected in 1.2s — launch next backup candidate concurrently!
                        if let Some((pn, ipn)) = iter.next() {
                            spawn_next(&mut set, pn, ipn);
                        } else {
                            remaining_exhausted = true;
                        }
                    }
                }
            } else {
                match set.join_next().await {
                    Some(Ok((prov_name, ip, Ok(stream)))) => {
                        set.abort_all();
                        routes.reward_provider(&prov_name).await;
                        return Ok((
                            UpstreamStream::Plain(stream),
                            format!("SmartDNS · {prov_name} → {ip}"),
                            true,
                            Some(prov_name),
                        ));
                    }
                    Some(Ok((prov_name, ip, Err(e)))) => {
                        routes.penalize_provider(&prov_name).await;
                        errors.push(format!("{prov_name}({ip}): {e}"));
                    }
                    Some(Err(_)) => {}
                    None => break,
                }
            }
        }
    }

    // 3. Auto-detected local VPN / proxy failsafe (v2rayN, Hiddify, Clash, Nekoray, Tor, Windows system proxy)
    if let Some((label, spec)) = routes.detected_local_proxy().await {
        if !(spec.port == listen_port && is_local_or_private(&spec.host)) {
            match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
                Ok(stream) => {
                    return Ok((
                        stream,
                        format!("Локальный VPN · {label} ({})", spec.display()),
                        true,
                        Some("local_vpn".to_string()),
                    ));
                }
                Err(e) => {
                    routes.clear_local_vpn_proxy().await;
                    errors.push(format!("{label}: {e}"));
                }
            }
        }
    }

    // 4. Tier-4 Emergency multi-port public proxies (HTTP/SOCKS5/SOCKS4a verified with Google TLS)
    for (label, spec) in routes.emergency_proxies().await {
        if spec.port == listen_port && is_local_or_private(&spec.host) {
            continue;
        }
        match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
            Ok(stream) => {
                return Ok((
                    stream,
                    format!("Экстр. прокси · {label}"),
                    true,
                    Some(format!("emergency:{}", spec.display())),
                ));
            }
            Err(e) => {
                routes.penalize_emergency_proxy(&spec.display()).await;
                errors.push(format!("{label}: {e}"));
            }
        }
    }

    // 5. Direct fallback when no custom upstream failed and SmartDNS did not substitute
    //    (e.g. user already has a TUN VPN active or is in a supported region — never break connectivity!).
    if errors.is_empty() {
        return dial_tcp(host, port, CONNECT_TIMEOUT, ipv4_only)
            .await
            .map(|s| {
                (
                    UpstreamStream::Plain(s),
                    "DIRECT (SmartDNS не подменяет / активен VPN или прямой доступ)".to_string(),
                    true,
                    Some("direct".to_string()),
                )
            })
            .map_err(|e| (e, true));
    }

    Err((errors.join("; "), true))
}

enum GateCandidate {
    Custom(UpstreamSpec),
    SmartDns { provider: String, ip: Ipv4Addr },
    LocalVpn { label: String, spec: UpstreamSpec },
    Emergency { label: String, spec: UpstreamSpec },
    DirectFallback,
}

/// Lazy Tier 1 -> 2 -> 3 -> 4 -> 5 gate candidate dialer.
/// Avoids touching SmartDNS DNS/TLS resolution when Tier 1 (`custom_upstream`) already succeeds!
struct GateDialer {
    listen_port: u16,
    next_tier: u8,
    had_routed_candidate: bool,
    queue: VecDeque<GateCandidate>,
}

impl GateDialer {
    async fn new(runtime_cfg: &Arc<RwLock<ProxyConfigRuntime>>, listen_port: u16) -> Self {
        let custom_upstreams = runtime_cfg.read().await.custom_upstreams.clone();
        let mut queue = VecDeque::new();
        for spec in custom_upstreams {
            if !(spec.port == listen_port && is_local_or_private(&spec.host)) {
                queue.push_back(GateCandidate::Custom(spec));
            }
        }
        let had_routed_candidate = !queue.is_empty();
        Self {
            listen_port,
            next_tier: 2,
            had_routed_candidate,
            queue,
        }
    }

    async fn refill(&mut self, host: &str, routes: &Arc<RoutePool>) -> bool {
        while self.queue.is_empty() {
            match self.next_tier {
                2 => {
                    self.next_tier = 3;
                    for (provider, ip) in routes.resolve_candidates(host).await.into_iter().take(6) {
                        self.queue
                            .push_back(GateCandidate::SmartDns { provider, ip });
                    }
                    if !self.queue.is_empty() {
                        self.had_routed_candidate = true;
                        return true;
                    }
                }
                3 => {
                    self.next_tier = 4;
                    if let Some((label, spec)) = routes.detected_local_proxy().await {
                        if !(spec.port == self.listen_port && is_local_or_private(&spec.host)) {
                            self.queue.push_back(GateCandidate::LocalVpn { label, spec });
                            self.had_routed_candidate = true;
                            return true;
                        }
                    }
                }
                4 => {
                    self.next_tier = 5;
                    for (label, spec) in routes.emergency_proxies().await.into_iter().take(4) {
                        if !(spec.port == self.listen_port && is_local_or_private(&spec.host)) {
                            self.queue
                                .push_back(GateCandidate::Emergency { label, spec });
                        }
                    }
                    if !self.queue.is_empty() {
                        self.had_routed_candidate = true;
                        return true;
                    }
                }
                5 => {
                    self.next_tier = 6;
                    if !self.had_routed_candidate {
                        self.queue.push_back(GateCandidate::DirectFallback);
                        return true;
                    }
                }
                _ => return false,
            }
        }
        true
    }

    async fn dial_next(
        &mut self,
        host: &str,
        port: u16,
        ipv4_only: bool,
        routes: &Arc<RoutePool>,
        errors: &mut Vec<String>,
    ) -> Option<(UpstreamStream, String, String)> {
        loop {
            if self.queue.is_empty() && !self.refill(host, routes).await {
                return None;
            }
            let Some(cand) = self.queue.pop_front() else {
                continue;
            };
            match cand {
                GateCandidate::Custom(spec) => {
                    match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
                        Ok(stream) => {
                            return Some((
                                stream,
                                format!("Свой выход ({})", spec.display()),
                                "custom_upstream".to_string(),
                            ));
                        }
                        Err(e) => errors.push(format!("{}: {e}", spec.display())),
                    }
                }
                GateCandidate::SmartDns { provider, ip } => {
                    let mut batch = vec![(provider, ip)];
                    while batch.len() < 4 {
                        if matches!(self.queue.front(), Some(GateCandidate::SmartDns { .. })) {
                            if let Some(GateCandidate::SmartDns { provider: p, ip: i }) =
                                self.queue.pop_front()
                            {
                                batch.push((p, i));
                            }
                        } else {
                            break;
                        }
                    }
                    if let Some((win_stream, win_prov, win_ip, leftovers)) =
                        happy_eyeballs_smartdns(batch, port, routes, errors).await
                    {
                        for (lp, lip) in leftovers.into_iter().rev() {
                            self.queue.push_front(GateCandidate::SmartDns {
                                provider: lp,
                                ip: lip,
                            });
                        }
                        return Some((
                            UpstreamStream::Plain(win_stream),
                            format!("SmartDNS · {win_prov} → {win_ip}"),
                            win_prov,
                        ));
                    }
                }
                GateCandidate::LocalVpn { label, spec } => {
                    match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
                        Ok(stream) => {
                            return Some((
                                stream,
                                format!("Локальный VPN · {label} ({})", spec.display()),
                                "local_vpn".to_string(),
                            ));
                        }
                        Err(e) => {
                            routes.clear_local_vpn_proxy().await;
                            errors.push(format!("{label}: {e}"));
                        }
                    }
                }
                GateCandidate::Emergency { label, spec } => {
                    match dial_via_upstream(&spec, host, port, CONNECT_TIMEOUT, ipv4_only).await {
                        Ok(stream) => {
                            return Some((
                                stream,
                                format!("Экстр. прокси · {label}"),
                                format!("emergency:{}", spec.display()),
                            ));
                        }
                        Err(e) => {
                            routes.penalize_emergency_proxy(&spec.display()).await;
                            errors.push(format!("{label}: {e}"));
                        }
                    }
                }
                GateCandidate::DirectFallback => {
                    match dial_tcp(host, port, CONNECT_TIMEOUT, ipv4_only).await {
                        Ok(stream) => {
                            return Some((
                                UpstreamStream::Plain(stream),
                                "DIRECT (SmartDNS не подменяет / активен VPN или прямой доступ)"
                                    .to_string(),
                                "direct".to_string(),
                            ));
                        }
                        Err(e) => errors.push(format!("direct: {e}")),
                    }
                }
            }
        }
    }
}

async fn happy_eyeballs_smartdns(
    batch: Vec<(String, Ipv4Addr)>,
    port: u16,
    routes: &Arc<RoutePool>,
    errors: &mut Vec<String>,
) -> Option<(TcpStream, String, Ipv4Addr, Vec<(String, Ipv4Addr)>)> {
    let mut set: JoinSet<(String, Ipv4Addr, Result<TcpStream, String>)> = JoinSet::new();
    let mut pending: VecDeque<(String, Ipv4Addr)> = batch.into();
    let mut in_flight: Vec<(String, Ipv4Addr)> = Vec::new();

    let spawn_one = |set: &mut JoinSet<_>,
                     in_flight: &mut Vec<(String, Ipv4Addr)>,
                     prov_name: String,
                     ip: Ipv4Addr| {
        in_flight.push((prov_name.clone(), ip));
        set.spawn(async move {
            let res =
                match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port))).await {
                    Ok(Ok(s)) => Ok(s),
                    Ok(Err(e)) => Err(format!("{e}")),
                    Err(_) => Err("таймаут".into()),
                };
            (prov_name, ip, res)
        });
    };

    if let Some((p0, ip0)) = pending.pop_front() {
        spawn_one(&mut set, &mut in_flight, p0, ip0);
    }

    while !set.is_empty() || !pending.is_empty() {
        let step = if !pending.is_empty() {
            tokio::time::timeout(HAPPY_EYEBALLS_STAGGER, set.join_next()).await
        } else {
            Ok(set.join_next().await)
        };
        match step {
            Ok(Some(Ok((prov_name, ip, Ok(stream))))) => {
                set.abort_all();
                // Keep any in-flight losers + unstarted entries available if TLS ClientHello later fails.
                let mut leftovers: Vec<(String, Ipv4Addr)> = in_flight
                    .into_iter()
                    .filter(|(_, candidate_ip)| *candidate_ip != ip)
                    .collect();
                leftovers.extend(pending);
                return Some((stream, prov_name, ip, leftovers));
            }
            Ok(Some(Ok((prov_name, ip, Err(e))))) => {
                in_flight.retain(|(_, candidate_ip)| *candidate_ip != ip);
                routes.penalize_provider(&prov_name).await;
                errors.push(format!("{prov_name}({ip}): {e}"));
                if let Some((pn, ipn)) = pending.pop_front() {
                    spawn_one(&mut set, &mut in_flight, pn, ipn);
                }
            }
            Ok(Some(Err(_))) => {}
            Ok(None) | Err(_) => {
                if let Some((pn, ipn)) = pending.pop_front() {
                    spawn_one(&mut set, &mut in_flight, pn, ipn);
                }
            }
        }
    }
    None
}

async fn penalize_gate_provider(routes: &Arc<RoutePool>, provider_key: &str) {
    if let Some(em_url) = provider_key.strip_prefix("emergency:") {
        routes.penalize_emergency_proxy(em_url).await;
    } else if provider_key == "local_vpn" {
        routes.clear_local_vpn_proxy().await;
    } else if provider_key != "custom_upstream" && provider_key != "direct" {
        routes.penalize_provider(provider_key).await;
    }
}

async fn reward_gate_provider(routes: &Arc<RoutePool>, provider_key: &str) {
    if !provider_key.starts_with("emergency:")
        && provider_key != "local_vpn"
        && provider_key != "custom_upstream"
        && provider_key != "direct"
    {
        routes.reward_provider(provider_key).await;
    }
}

fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() > 5 && buf[0] == 0x16 && buf[1] == 0x03
}

/// Reads the initial payload sent by the client right after `200 Connection Established`.
/// If it begins a TLS record (including large post-quantum Go ClientHello >1460B), reads
/// the complete TLS record frame up to 16 KiB so replay sends an intact ClientHello.
async fn read_initial_client_payload(
    client: &mut TcpStream,
    extra: &[u8],
) -> Result<Vec<u8>, String> {
    let mut first = Vec::new();
    if !extra.is_empty() {
        first.extend_from_slice(extra);
    } else {
        let mut buf = [0u8; 8192];
        match tokio::time::timeout(CLIENT_HELLO_READ_TIMEOUT, client.read(&mut buf)).await {
            Ok(Ok(0)) => return Ok(first),
            Ok(Ok(n)) => first.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(format!("{e}")),
            Err(_) => return Ok(first),
        }
    }

    if is_tls_client_hello(&first) {
        let record_len = u16::from_be_bytes([first[3], first[4]]) as usize;
        let target_len = 5usize.saturating_add(record_len);
        if target_len <= MAX_TLS_RECORD_BUFFER {
            let mut chunk = [0u8; 4096];
            while first.len() < target_len {
                let want = (target_len - first.len()).min(chunk.len());
                match tokio::time::timeout(
                    Duration::from_millis(500),
                    client.read(&mut chunk[..want]),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => first.extend_from_slice(&chunk[..n]),
                    Ok(Err(e)) => return Err(format!("{e}")),
                }
            }
        }
    }
    Ok(first)
}

async fn write_payload_maybe_dpi_split<W: AsyncWrite + Unpin>(
    upstream: &mut W,
    first: &[u8],
    dpi_split: bool,
) -> Result<(), String> {
    if dpi_split && first.len() > 12 && first[0] == 0x16 && first[1] == 0x03 {
        upstream
            .write_all(&first[..2])
            .await
            .map_err(|e| format!("write CH1: {e}"))?;
        let _ = upstream.flush().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        upstream
            .write_all(&first[2..5])
            .await
            .map_err(|e| format!("write CH2: {e}"))?;
        let _ = upstream.flush().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        upstream
            .write_all(&first[5..])
            .await
            .map_err(|e| format!("write CH3: {e}"))?;
        let _ = upstream.flush().await;
    } else {
        upstream
            .write_all(first)
            .await
            .map_err(|e| format!("write CH: {e}"))?;
        let _ = upstream.flush().await;
    }
    Ok(())
}

async fn send_client_hello_and_peek<S: AsyncRead + AsyncWrite + Unpin>(
    upstream: &mut S,
    client_hello: &[u8],
    dpi_split: bool,
) -> Result<Vec<u8>, String> {
    write_payload_maybe_dpi_split(upstream, client_hello, dpi_split).await?;
    let mut resp = vec![0u8; 8192];
    let n = tokio::time::timeout(SERVER_HELLO_TIMEOUT, upstream.read(&mut resp))
        .await
        .map_err(|_| "таймаут ServerHello".to_string())?
        .map_err(|e| format!("RST/read: {e}"))?;
    if n == 0 {
        return Err("EOF (0 байт)".into());
    }
    resp.truncate(n);
    Ok(resp)
}

/// Optional anti-DPI ClientHello fragmentation helper (kept for targeted unit testing).
#[cfg(test)]
async fn forward_initial_with_dpi_split<W: AsyncWrite + Unpin>(
    client: &mut TcpStream,
    upstream: &mut W,
    extra: &[u8],
) -> Result<u64, String> {
    let first = read_initial_client_payload(client, extra).await?;
    if first.is_empty() {
        return Ok(0);
    }
    write_payload_maybe_dpi_split(upstream, &first, true).await?;
    Ok(first.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_socks5_and_sni_upstreams() {
        let u1 = parse_upstream("http://alice:pw@1.2.3.4:8888").unwrap();
        assert_eq!(u1.scheme, UpstreamScheme::Http);
        assert_eq!(u1.display(), "http://***@1.2.3.4:8888");

        let u2 = parse_upstream("socks5h://127.0.0.1:10808").unwrap();
        assert_eq!(u2.scheme, UpstreamScheme::Socks5);
        assert_eq!(u2.port, 10808);

        let u3 = parse_upstream("sni://45.151.184.29").unwrap();
        assert_eq!(u3.scheme, UpstreamScheme::SniDirect);
        assert_eq!(u3.port, 443);

        let list = parse_upstream_list(
            "socks5h://127.0.0.1:10808, https://proxy.example.com:8443, socks4a://1.2.3.4:1080; http://alice:pw@1.2.3.4:8888; sni://45.151.184.29\n",
        );
        assert_eq!(list.len(), 5);
        assert_eq!(list[0].as_ref().unwrap().scheme, UpstreamScheme::Socks5);
        assert_eq!(list[1].as_ref().unwrap().scheme, UpstreamScheme::Https);
        assert_eq!(list[1].as_ref().unwrap().port, 8443);
        assert_eq!(list[2].as_ref().unwrap().scheme, UpstreamScheme::Socks4);
        assert_eq!(list[3].as_ref().unwrap().scheme, UpstreamScheme::Http);
        assert_eq!(list[4].as_ref().unwrap().scheme, UpstreamScheme::SniDirect);
    }

    #[test]
    fn gate_host_matching_excludes_private_and_oauth() {
        let gates = vec![
            "cloudcode-pa.googleapis.com".to_string(),
            "daily-cloudcode-pa.googleapis.com".to_string(),
        ];
        assert!(is_gate_host("CloudCode-PA.googleapis.com.", &gates));
        assert!(!is_gate_host("accounts.google.com", &gates));
        assert!(!is_gate_host("oauth2.googleapis.com", &gates));
        assert!(!is_gate_host("localhost", &gates));
        assert!(!is_gate_host("127.0.0.1", &gates));
    }

    #[tokio::test]
    async fn proxy_routes_direct_and_gate_over_http_and_socks5_loopback() {
        // 1. Local echo server (DIRECT)
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_l.accept().await {
                let mut b = [0u8; 64];
                let n = s.read(&mut b).await.unwrap();
                let mut out = b"ECHO:".to_vec();
                out.extend_from_slice(&b[..n]);
                let _ = s.write_all(&out).await;
            }
        });

        // 2. Local mock SOCKS5H upstream (verifies ATYP=0x03 domain & user/pass auth)
        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = socks_l.accept().await {
                let mut g = [0u8; 4];
                s.read_exact(&mut g).await.unwrap();
                assert_eq!(&g[..2], &[5, 2]);
                s.write_all(&[5, 2]).await.unwrap();
                let mut av = [0u8; 2];
                s.read_exact(&mut av).await.unwrap();
                let mut u = vec![0u8; av[1] as usize];
                s.read_exact(&mut u).await.unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).await.unwrap();
                let mut p = vec![0u8; pl[0] as usize];
                s.read_exact(&mut p).await.unwrap();
                assert_eq!((u.as_slice(), p.as_slice()), (&b"bob"[..], &b"sec"[..]));
                s.write_all(&[1, 0]).await.unwrap();

                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.unwrap();
                assert_eq!((req[0], req[1], req[3]), (5, 1, 3));
                let mut dl = [0u8; 1];
                s.read_exact(&mut dl).await.unwrap();
                let mut dom = vec![0u8; dl[0] as usize + 2];
                s.read_exact(&mut dom).await.unwrap();
                assert_eq!(&dom[..dl[0] as usize], b"cloudcode-pa.googleapis.com");
                s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();

                let mut payload = [0u8; 64];
                let n = s.read(&mut payload).await.unwrap();
                let mut out = b"SOCKS:".to_vec();
                out.extend_from_slice(&payload[..n]);
                let _ = s.write_all(&out).await;
            }
        });

        let mut cfg = AppConfig::default();
        cfg.custom_upstream = format!("socks5h://bob:sec@127.0.0.1:{socks_port}");
        let routes = RoutePool::new(&cfg);
        let rt_cfg = Arc::new(RwLock::new(ProxyConfigRuntime::from_config(&cfg)));
        let stats = ProxyStats::new();
        let tunnels = ActiveGateTunnels::new();

        let handle = start_proxy_server(0, rt_cfg, routes, stats, tunnels.clone()).await.unwrap();

        // DIRECT test
        let mut c1 = TcpStream::connect(("127.0.0.1", handle.port)).await.unwrap();
        c1.write_all(
            format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let h1 = read_http_head(&mut c1, Duration::from_secs(3)).await.unwrap();
        assert!(String::from_utf8_lossy(&h1).contains("200"));
        c1.write_all(b"ping").await.unwrap();
        let mut r1 = [0u8; 32];
        let n1 = c1.read(&mut r1).await.unwrap();
        assert_eq!(&r1[..n1], b"ECHO:ping");

        // Gate -> SOCKS5H test
        let mut c2 = TcpStream::connect(("127.0.0.1", handle.port)).await.unwrap();
        c2.write_all(
            b"CONNECT cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com:443\r\n\r\n",
        )
        .await
        .unwrap();
        let h2 = read_http_head(&mut c2, Duration::from_secs(3)).await.unwrap();
        assert!(String::from_utf8_lossy(&h2).contains("200"));
        c2.write_all(b"model-req").await.unwrap();
        let mut r2 = [0u8; 32];
        let n2 = c2.read(&mut r2).await.unwrap();
        assert_eq!(&r2[..n2], b"SOCKS:model-req");

        // Loop protection test
        let mut c3 = TcpStream::connect(("127.0.0.1", handle.port)).await.unwrap();
        c3.write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                handle.port, handle.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let h3 = read_http_head(&mut c3, Duration::from_secs(3)).await.unwrap();
        assert!(String::from_utf8_lossy(&h3).contains("502"));

        handle.stop();
    }

    #[tokio::test]
    async fn active_tunnels_close_only_penalized_provider() {
        let tunnels = ActiveGateTunnels::new();
        let (reg_a, mut rx_a) = tunnels.register("geohide-eu".into()).await;
        let (reg_b, rx_b) = tunnels.register("malw.link".into()).await;

        let closed = tunnels.close_provider_tunnels("geohide-eu").await;
        assert_eq!(closed, 1);
        assert!(rx_a.changed().await.is_ok() && *rx_a.borrow());
        assert!(!*rx_b.borrow());

        reg_a.finish().await;
        reg_b.finish().await;
    }

    #[tokio::test]
    async fn dpi_split_forwards_tls_client_hello_intact() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();

        let sample_ch = b"\x16\x03\x01\x00\x14hello-client-sni-test";
        let expected = sample_ch.to_vec();

        let srv = tokio::spawn(async move {
            let (mut s, _) = up_listener.accept().await.unwrap();
            let mut got = vec![0u8; expected.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
        });

        let cli = tokio::spawn(async move {
            let mut s = TcpStream::connect(client_addr).await.unwrap();
            s.write_all(sample_ch).await.unwrap();
        });

        let (mut in_stream, _) = client_listener.accept().await.unwrap();
        let mut out_stream = TcpStream::connect(up_addr).await.unwrap();
        let sent = forward_initial_with_dpi_split(&mut in_stream, &mut out_stream, &[])
            .await
            .unwrap();
        assert_eq!(sent as usize, sample_ch.len());
        srv.await.unwrap();
        cli.await.unwrap();
    }

    #[tokio::test]
    async fn transparent_client_hello_failover_replays_after_eof_and_tls_alert() {
        let sample_ch = b"\x16\x03\x01\x00\x11\x01client-hello-body";
        let expected_sh = b"\x16\x03\x03\x00\x05OKSRV";

        // Upstream 1: accepts TCP, reads ClientHello, drops with 0-byte EOF (simulates DPI/RST or dead SNI)
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = l1.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l1.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                drop(s);
            }
        });

        // Upstream 2: accepts TCP, reads ClientHello, replies with TLS fatal handshake_failure alert (0x15 0x03)
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = l2.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l2.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).await;
            }
        });

        // Upstream 3: verifies exact ClientHello replay, replies with ServerHello, and echoes follow-up data
        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p3 = l3.local_addr().unwrap().port();
        let exp_ch = sample_ch.to_vec();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l3.accept().await {
                let mut got = vec![0u8; exp_ch.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, exp_ch);
                s.write_all(expected_sh).await.unwrap();
                let mut tail = [0u8; 16];
                let n = s.read(&mut tail).await.unwrap();
                s.write_all(&tail[..n]).await.unwrap();
            }
        });

        let mut cfg = AppConfig::default();
        cfg.custom_upstream = format!("sni://127.0.0.1:{p1}, sni://127.0.0.1:{p2}, sni://127.0.0.1:{p3}");
        let routes = RoutePool::new(&cfg);
        let rt_cfg = Arc::new(RwLock::new(ProxyConfigRuntime::from_config(&cfg)));
        let stats = ProxyStats::new();
        let tunnels = ActiveGateTunnels::new();
        let handle = start_proxy_server(0, rt_cfg, routes, stats.clone(), tunnels)
            .await
            .unwrap();

        let mut cli = TcpStream::connect(("127.0.0.1", handle.port)).await.unwrap();
        cli.write_all(
            b"CONNECT aicode.googleapis.com:443 HTTP/1.1\r\nHost: aicode.googleapis.com:443\r\n\r\n",
        )
        .await
        .unwrap();
        let head = read_http_head(&mut cli, Duration::from_secs(3)).await.unwrap();
        assert!(String::from_utf8_lossy(&head).contains("200"));

        cli.write_all(sample_ch).await.unwrap();
        let mut sh_buf = vec![0u8; expected_sh.len()];
        cli.read_exact(&mut sh_buf).await.unwrap();
        assert_eq!(sh_buf.as_slice(), expected_sh);

        cli.write_all(b"app-data").await.unwrap();
        let mut echo_buf = [0u8; 8];
        cli.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"app-data");
        assert_eq!(stats.consecutive_gate_failures.load(Ordering::Relaxed), 0);

        handle.stop();
    }
}

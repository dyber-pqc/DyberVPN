// DyberVPN Desktop Client — Tauri Backend
// Copyright 2026 Dyber, Inc.
//
// This backend wraps the dybervpn CLI binary to provide
// a native desktop experience for managing VPN tunnels.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod protection;

use protection::{LockdownStatus, ProtectionRequest, ReadyReport};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::Instant;

// ─── Types ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub name: Option<String>,
    pub endpoint: Option<String>,
    pub mode: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Running,
    Starting,
    Stopped,
    Stale,
    Error,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub connected: bool,
    pub state: TunnelState,
    pub rx: u64,
    pub tx: u64,
    pub uptime_secs: u64,
    pub latency_ms: Option<f64>,
    pub interface_name: String,
}

/// Payload emitted on the `tunnel-stats` event
#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatsEvent {
    pub tunnels: HashMap<String, TunnelStatus>,
}

/// Payload emitted on `tunnel-log` for each line the tunnel process prints
#[derive(Debug, Clone, Serialize)]
pub struct TunnelLogEvent {
    pub tunnel_id: String,
    pub stream: &'static str,
    pub line: String,
}

/// Payload emitted on `tunnel-exited` when a tunnel process stops on its own
#[derive(Debug, Clone, Serialize)]
pub struct TunnelExitedEvent {
    pub tunnel_id: String,
    pub reason: String,
    /// The tunnel's kill switch or DNS leak protection is still in force
    /// (fail closed) until the user disconnects or it reconnects.
    pub blocking: bool,
}

/// Payload emitted on `tunnel-reconnecting` before each always-on attempt
#[derive(Debug, Clone, Serialize)]
pub struct TunnelReconnectingEvent {
    pub tunnel_id: String,
    pub attempt: u32,
    pub delay_secs: u64,
    pub reason: String,
    pub blocking: bool,
}

/// Payload emitted on `tunnel-reconnected` when always-on brought a tunnel back
#[derive(Debug, Clone, Serialize)]
pub struct TunnelReconnectedEvent {
    pub tunnel_id: String,
    pub protection: ReadyReport,
}

/// Lines of tunnel output kept per tunnel for error reporting
const LOG_TAIL_LINES: usize = 20;

type LogTail = Arc<std::sync::Mutex<VecDeque<String>>>;

/// JSON output from `dybervpn status --json`
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CliStatusOutput {
    #[serde(default)]
    interface: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    pid: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub index: usize,
    pub public_key: String,
    /// The peer's ML-DSA-65 public key (pq-only mode).
    pub mldsa_public_key: Option<String>,
    pub allowed_ips: String,
    pub endpoint: Option<String>,
    pub keepalive: u16,
}

// ─── App State ────────────────────────────────────────────

struct AppState {
    /// Running tunnel processes keyed by tunnel ID
    processes: Mutex<HashMap<String, Child>>,
    /// Time each tunnel was connected, for uptime calculation
    connect_times: Mutex<HashMap<String, Instant>>,
    /// Interface name for each connected tunnel
    interface_names: Mutex<HashMap<String, String>>,
    /// Recent output of each tunnel process (for error messages)
    log_tails: Mutex<HashMap<String, LogTail>>,
    /// What `dybervpn up` confirmed for each tunnel. Kept after an
    /// unexpected exit while the protections still hold, until `down`.
    protections: Mutex<HashMap<String, ReadyReport>>,
    /// Config of each tunnel the user connected and has not disconnected
    /// (used by always-on to reconnect).
    config_paths: Mutex<HashMap<String, PathBuf>>,
    /// Cancel flags of running always-on reconnect loops.
    reconnects: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Serialises connect / disconnect / reconnect of one tunnel.
    tunnel_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Serialises read-modify-write of the settings file.
    settings_lock: Mutex<()>,
    /// Path to the dybervpn binary
    dybervpn_bin: PathBuf,
}

impl AppState {
    fn new() -> Self {
        let bin = find_dybervpn_binary();
        eprintln!("[info] Using DyberVPN binary: {}", bin.display());
        Self {
            processes: Mutex::new(HashMap::new()),
            connect_times: Mutex::new(HashMap::new()),
            interface_names: Mutex::new(HashMap::new()),
            log_tails: Mutex::new(HashMap::new()),
            protections: Mutex::new(HashMap::new()),
            config_paths: Mutex::new(HashMap::new()),
            reconnects: Mutex::new(HashMap::new()),
            tunnel_locks: Mutex::new(HashMap::new()),
            settings_lock: Mutex::new(()),
            dybervpn_bin: bin,
        }
    }

    async fn tunnel_lock(&self, tunnel_id: &str) -> Arc<Mutex<()>> {
        self.tunnel_locks
            .lock()
            .await
            .entry(tunnel_id.to_string())
            .or_default()
            .clone()
    }

    /// Stop an always-on reconnect loop for this tunnel, if one runs.
    async fn cancel_reconnect(&self, tunnel_id: &str) {
        if let Some(flag) = self.reconnects.lock().await.remove(tunnel_id) {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// The tunnel's protections hold without a running process.
    async fn holds_traffic(&self, tunnel_id: &str) -> bool {
        self.protections
            .lock()
            .await
            .get(tunnel_id)
            .is_some_and(ReadyReport::holds_traffic)
    }
}

/// Verify the DyberVPN binary is executable and log its version.
async fn verify_binary(bin: &PathBuf) {
    match Command::new(bin).args(["version"]).output().await {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout);
            eprintln!("[info] DyberVPN CLI version: {}", ver.trim());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            eprintln!(
                "[warn] dybervpn version exited with {}: {}",
                out.status,
                stderr.trim()
            );
        }
        Err(e) => eprintln!(
            "[error] Cannot execute dybervpn binary at {}: {}",
            bin.display(),
            e
        ),
    }
}

fn find_dybervpn_binary() -> PathBuf {
    let exe_name = if cfg!(windows) {
        "dybervpn.exe"
    } else {
        "dybervpn"
    };
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    // Release builds run elevated, so they only ever use the sidecar bundled
    // next to the app binary. Searching fixed drive paths or PATH would let
    // anyone who can write there plant a binary that runs as admin/root
    // (security audit DESK-8).
    if !cfg!(debug_assertions) {
        return exe_dir
            .map(|d| d.join(exe_name))
            .unwrap_or_else(|| PathBuf::from(exe_name));
    }

    // Development builds: the sidecar next to the dev binary, then the CLI
    // built from this workspace (desktop/src-tauri -> ../../target).
    let mut candidates: Vec<PathBuf> = vec![];
    if let Some(ref dir) = exe_dir {
        candidates.push(dir.join(exe_name));
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["release", "debug"] {
        candidates.push(
            manifest_dir
                .join("../../target")
                .join(profile)
                .join(exe_name),
        );
    }

    for path in &candidates {
        if path.is_file() {
            eprintln!("[info] DyberVPN binary found: {}", path.display());
            return path.clone();
        }
    }

    eprintln!("[warn] DyberVPN binary not found next to the app or in ../../target; using PATH (debug build only)");
    PathBuf::from(exe_name)
}

// ─── Interface Name Validation ────────────────────────────

/// Validate a network interface name before it is used to build any OS
/// command or filesystem path.
///
/// Interface names come from imported (untrusted) TOML configs. Without this
/// check, a crafted `interface.name` such as `dvpn0'; calc.exe #` is
/// string-interpolated into a PowerShell `-Command` and executed — a remote
/// code-execution vector triggered simply by importing a config and clicking
/// Connect (security audit finding C5).
///
/// We restrict to a conservative allowlist (`[A-Za-z0-9_-]`, 1..=32 chars)
/// that covers every legitimate OS interface name while making shell /
/// PowerShell metacharacters impossible.
fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Reject a webview-supplied file path whose extension is not allowed, so the
/// file-reading commands can't be abused (e.g. by a compromised renderer) to
/// read arbitrary files such as SSH keys (security audit M1).
fn validate_readable_path(path: &str, allowed_exts: &[&str]) -> Result<(), String> {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if allowed_exts.iter().any(|a| a.eq_ignore_ascii_case(ext)) {
        Ok(())
    } else {
        Err(format!(
            "refusing to read '{}': only {} files are permitted",
            path,
            allowed_exts.join(", ")
        ))
    }
}

/// Largest config file the app will read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Top-level sections a *client* config may contain. Server-side sections
/// ([enrollment], [audit], [security], [access_control], [connector], ...) make
/// the elevated CLI open listeners or write to paths named in the file, so a
/// config carrying them is refused for import/connect (security audit DESK-3).
const CLIENT_CONFIG_SECTIONS: &[&str] = &["interface", "peer", "hardware", "entropy", "protection"];

fn is_unc_path(p: &str) -> bool {
    p.starts_with(r"\\") || p.starts_with("//")
}

/// Turn `\\?\C:\x` (what `canonicalize` returns on Windows) back into `C:\x`,
/// refusing network shares (`\\?\UNC\...`).
fn strip_verbatim_prefix(p: PathBuf) -> Result<PathBuf, String> {
    let s = p.to_string_lossy().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(r"UNC\") {
            return Err("network (UNC) paths are not allowed".to_string());
        }
        return Ok(PathBuf::from(rest));
    }
    if is_unc_path(&s) {
        return Err("network (UNC) paths are not allowed".to_string());
    }
    Ok(p)
}

/// Validate a webview-supplied config path and resolve it to a canonical,
/// existing, local `.toml` file no larger than [`MAX_CONFIG_BYTES`]. The
/// canonical path is what gets passed to the CLI, so a symlink cannot swap in
/// a different target between the check and the use (DESK-3).
async fn resolve_config_path(path: &str) -> Result<PathBuf, String> {
    if path.is_empty() {
        return Err("no config file given".to_string());
    }
    if path.starts_with('-') || path.chars().any(char::is_control) {
        return Err(format!("invalid config path {:?}", path));
    }
    validate_readable_path(path, &["toml"])?;
    if is_unc_path(path) {
        return Err("network (UNC) paths are not allowed".to_string());
    }
    let canonical = tokio::fs::canonicalize(path)
        .await
        .map_err(|e| format!("Cannot open {}: {}", path, e))?;
    let canonical = strip_verbatim_prefix(canonical)?;
    validate_readable_path(&canonical.to_string_lossy(), &["toml"])?;
    let meta = tokio::fs::metadata(&canonical)
        .await
        .map_err(|e| format!("Cannot open {}: {}", canonical.display(), e))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", canonical.display()));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "{} is too large to be a DyberVPN config",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Refuse configs with sections a client config never needs.
fn check_client_sections(table: &toml::Table) -> Result<(), String> {
    let extra: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !CLIENT_CONFIG_SECTIONS.contains(k))
        .collect();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "This looks like a server config (it has [{}]). The desktop app only imports and connects client configs with [interface] and [[peer]]; run server configs with the dybervpn CLI.",
            extra.join("], [")
        ))
    }
}

/// Read a client config, check its sections and interface name.
async fn read_client_config(path: &Path) -> Result<toml::Table, String> {
    let content = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let table: toml::Table = content
        .parse()
        .map_err(|e| format!("Invalid TOML: {}", e))?;
    check_client_sections(&table)?;
    if let Some(name) = table
        .get("interface")
        .and_then(|i| i.get("name"))
        .and_then(|v| v.as_str())
    {
        // C5: the name is later used in OS commands.
        if !valid_interface_name(name) {
            return Err(format!(
                "Invalid interface name {:?}: must be 1-32 characters of [A-Za-z0-9_-]",
                name
            ));
        }
    }
    Ok(table)
}

/// Validate free text from the webview before it becomes a CLI argument.
fn validate_cli_arg(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.len() > max_len {
        return Err(format!(
            "{} is too long (max {} characters)",
            label, max_len
        ));
    }
    if value.starts_with('-') || value.chars().any(char::is_control) {
        return Err(format!(
            "{} contains characters that are not allowed",
            label
        ));
    }
    Ok(())
}

/// AWS's IPv6 instance-metadata address (fd00:ec2::254).
const AWS_IMDS_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Refuse addresses the app must never be pointed at from the webview:
/// link-local / cloud-metadata, unspecified, multicast and broadcast
/// (IPv4-mapped IPv6 is unwrapped first). With `loopback_only`, anything but
/// loopback is refused (DESK-9 / M12).
fn check_ip_allowed(ip: IpAddr, loopback_only: bool) -> Result<(), String> {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if loopback_only && !ip.is_loopback() {
        return Err(format!("only localhost may be contacted, not {}", ip));
    }
    let blocked = match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6 == AWS_IMDS_V6
        }
    };
    if blocked {
        return Err(format!("refusing to connect to {}", ip));
    }
    Ok(())
}

/// A parsed `http(s)://host[:port][/...]` URL.
struct ServerUrl {
    https: bool,
    host: String,
    port: u16,
}

fn parse_server_url(url: &str) -> Result<ServerUrl, String> {
    let url = url.trim();
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("server URL must start with https:// (or http://)".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid server URL".to_string());
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or("invalid IPv6 address in URL")?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "invalid port in URL")?,
            None if after.is_empty() => default_port,
            None => return Err("invalid server URL".to_string()),
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| "invalid port in URL")?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("invalid host in server URL".to_string());
    }
    Ok(ServerUrl { https, host, port })
}

/// Resolve a host and check *every* address, then return one to connect to.
/// Connecting to the vetted address (not the name) means a second DNS answer
/// cannot rebind the request to a forbidden address.
async fn resolve_safe_target(
    host: &str,
    port: u16,
    loopback_only: bool,
) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup for {} timed out", host))?
    .map_err(|e| format!("Cannot resolve {}: {}", host, e))?
    .collect();
    let first = *addrs
        .first()
        .ok_or_else(|| format!("{} did not resolve to any address", host))?;
    for a in &addrs {
        check_ip_allowed(a.ip(), loopback_only)?;
    }
    Ok(first)
}

/// Split an HTTP/1.0 response into (status code, body).
fn split_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or("malformed HTTP response")?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or("malformed HTTP status line")?;
    Ok((status, body.to_string()))
}

const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Plain-HTTP GET with a total timeout and a response size cap. HTTP/1.0 is
/// used so the server never answers with chunked encoding.
async fn http_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
    max: usize,
) -> Result<(u16, String), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: DyberVPN-Desktop\r\nConnection: close\r\n\r\n",
        path, host
    );
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("Cannot connect to {}: {}", addr, e))?;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("Failed to send request: {}", e))?;
        let mut raw = Vec::new();
        stream
            .take(max as u64 + 1)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("Failed to read response: {}", e))?;
        if raw.len() > max {
            return Err("response too large".to_string());
        }
        split_http_response(&raw)
    };
    tokio::time::timeout(HTTP_TIMEOUT, fut)
        .await
        .map_err(|_| format!("request to {} timed out", addr))?
}

/// HTTPS GET (certificate and host name verified against the Mozilla root
/// store) with timeouts and a response size cap.
async fn https_get(
    addr: SocketAddr,
    host: String,
    path: &str,
    max: usize,
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: DyberVPN-Desktop\r\nConnection: close\r\n\r\n",
        path, host
    );
    tauri::async_runtime::spawn_blocking(move || {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup failed: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS server name {:?}", host))?;
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS setup failed: {}", e))?;
        let tcp = std::net::TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)
            .map_err(|e| format!("Cannot connect to {}: {}", addr, e))?;
        tcp.set_read_timeout(Some(HTTP_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(HTTP_TIMEOUT)).ok();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("TLS request to {} failed: {}", host, e))?;
        let mut raw = Vec::new();
        match (&mut tls).take(max as u64 + 1).read_to_end(&mut raw) {
            Ok(_) => {}
            // Servers that close without close_notify: keep what we read.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
            Err(e) => return Err(format!("TLS read from {} failed: {}", host, e)),
        }
        if raw.len() > max {
            return Err("response too large".to_string());
        }
        split_http_response(&raw)
    })
    .await
    .map_err(|e| format!("request task failed: {}", e))?
}

// ─── OS Traffic Counters ──────────────────────────────────

/// Read rx/tx bytes from OS network interface counters.
/// Returns (rx_bytes, tx_bytes).
async fn read_interface_traffic(iface: &str) -> (u64, u64) {
    // Defense-in-depth: never build an OS command or path from an interface
    // name that is not on the strict allowlist (security audit C5). This is
    // the authoritative barrier even if an unvalidated name reaches here.
    if !valid_interface_name(iface) {
        return (0, 0);
    }

    #[cfg(target_os = "linux")]
    {
        let rx_path = format!("/sys/class/net/{}/statistics/rx_bytes", iface);
        let tx_path = format!("/sys/class/net/{}/statistics/tx_bytes", iface);
        let rx = tokio::fs::read_to_string(&rx_path)
            .await
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let tx = tokio::fs::read_to_string(&tx_path)
            .await
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        (rx, tx)
    }

    #[cfg(target_os = "windows")]
    {
        // Use PowerShell to query network adapter statistics
        let script = format!(
            "Get-NetAdapterStatistics -Name '{}' | Select-Object -Property ReceivedBytes,SentBytes | ConvertTo-Json",
            iface
        );
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .await;

        if let Ok(out) = output {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                // Parse JSON: { "ReceivedBytes": N, "SentBytes": N }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    let rx = val["ReceivedBytes"].as_u64().unwrap_or(0);
                    let tx = val["SentBytes"].as_u64().unwrap_or(0);
                    return (rx, tx);
                }
            }
        }
        (0, 0)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = iface;
        (0, 0)
    }
}

// ─── Ping Helper ──────────────────────────────────────────

/// Ping a host and return RTT in milliseconds.
async fn ping_host(host: &str) -> Option<f64> {
    #[cfg(target_os = "windows")]
    let output = Command::new("ping")
        .args(["-n", "1", "-w", "2000", host])
        .output()
        .await;

    #[cfg(not(target_os = "windows"))]
    let output = Command::new("ping")
        .args(["-c", "1", "-W", "2", host])
        .output()
        .await;

    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            // Parse "time=12.3 ms" or "time=12.3ms" or "time<1ms"
            for part in text.split_whitespace() {
                if part.starts_with("time=") || part.starts_with("time<") {
                    let num_str = part
                        .trim_start_matches("time=")
                        .trim_start_matches("time<")
                        .trim_end_matches("ms");
                    if let Ok(ms) = num_str.parse::<f64>() {
                        return Some(ms);
                    }
                }
            }
        }
    }
    None
}

// ─── CLI State Parsing ───────────────────────────────────

/// Map CLI state strings to TunnelState enum.
/// CLI outputs: "running", "running (foreground)", "stale (process not found)",
///              "not running", "unknown"
fn parse_cli_state(s: &str) -> TunnelState {
    let lower = s.to_lowercase();
    if lower.starts_with("running") {
        TunnelState::Running
    } else if lower.contains("starting") {
        TunnelState::Starting
    } else if lower.starts_with("not running") || lower == "stopped" {
        TunnelState::Stopped
    } else if lower.contains("stale") {
        TunnelState::Stale
    } else if lower.contains("error") {
        TunnelState::Error
    } else {
        TunnelState::Unknown
    }
}

/// Query the CLI for tunnel state, properly mapping all possible state strings.
async fn query_tunnel_state(bin: &PathBuf) -> TunnelState {
    let output = match Command::new(bin).args(["status", "--json"]).output().await {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[warn] query_tunnel_state: CLI execution failed: {}", e);
            return TunnelState::Unknown;
        }
    };

    if !output.status.success() {
        eprintln!(
            "[warn] query_tunnel_state: CLI exited with status {}",
            output.status
        );
        return TunnelState::Unknown;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<CliStatusOutput>(&text) {
        Ok(status) => parse_cli_state(&status.state),
        Err(e) => {
            eprintln!("[warn] query_tunnel_state: JSON parse failed: {}", e);
            TunnelState::Unknown
        }
    }
}

// ─── OS Interface Detection ─────────────────────────────

/// Try to detect a DyberVPN interface from the OS.
/// Returns the first `dvpn*` interface found, or None.
async fn detect_dybervpn_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["link", "show", "type", "tun"])
            .output()
            .await
            .ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if line.contains("dvpn") {
                if let Some(name) = line.split(':').nth(1) {
                    let name = name.trim().split('@').next().unwrap_or("").trim();
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        let output = Command::new("powershell")
            .args([
                "-NoProfile", "-Command",
                "Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*DyberVPN*' -or $_.Name -like 'dvpn*' } | Select-Object -First 1 -ExpandProperty Name"
            ])
            .output()
            .await
            .ok()?;
        if output.status.success() {
            let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

// ─── Tauri Commands ───────────────────────────────────────

/// Import and parse a TOML config file
#[tauri::command]
async fn import_config(path: String) -> Result<TunnelConfig, String> {
    let path = resolve_config_path(&path).await?;
    let table = read_client_config(&path).await?;

    // Extract interface settings
    let iface = table.get("interface");
    let mode = iface
        .and_then(|i| i.get("mode"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let name = iface
        .and_then(|i| i.get("name"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let address = iface
        .and_then(|i| i.get("address"))
        .and_then(|v| v.as_str())
        .map(String::from);

    // Extract first peer endpoint
    let endpoint = table
        .get("peer")
        .and_then(|p| p.as_array())
        .and_then(|arr| arr.first())
        .or_else(|| table.get("peer"))
        .and_then(|p| p.get("endpoint"))
        .and_then(|v| v.as_str())
        .map(String::from);

    Ok(TunnelConfig {
        name,
        endpoint,
        mode,
        address,
    })
}

/// Strip ANSI escape sequences (colour codes) from a log line.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                // CSI: parameters/intermediates until a final byte in @..~
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Forward a tunnel process's output to the UI and keep a short tail of it.
///
/// The process's stdout/stderr are pipes; they must be drained continuously or
/// the tunnel blocks once the OS pipe buffer fills. The `dybervpn up` ready
/// line (see [`protection::READY_MARKER`]) goes to `ready` instead of the log.
fn spawn_output_forwarder<R>(
    handle: AppHandle,
    tunnel_id: String,
    stream: &'static str,
    reader: R,
    tail: LogTail,
    mut ready: Option<tokio::sync::oneshot::Sender<String>>,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tauri::async_runtime::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(raw)) = lines.next_line().await {
            let line = strip_ansi(&raw).trim_end().to_string();
            if line.is_empty() {
                continue;
            }
            if ready.is_some() && protection::parse_ready_line(&line).is_some() {
                if let Some(tx) = ready.take() {
                    let _ = tx.send(line);
                }
                continue;
            }
            if let Ok(mut t) = tail.lock() {
                if t.len() >= LOG_TAIL_LINES {
                    t.pop_front();
                }
                t.push_back(line.clone());
            }
            let _ = handle.emit(
                "tunnel-log",
                TunnelLogEvent {
                    tunnel_id: tunnel_id.clone(),
                    stream,
                    line,
                },
            );
        }
    });
}

/// Describe why a tunnel process exited, using the end of its output.
fn exit_reason(status: std::process::ExitStatus, tail: Option<&LogTail>) -> String {
    let last = tail
        .and_then(|t| {
            t.lock()
                .ok()
                .map(|t| t.iter().rev().take(3).rev().cloned().collect::<Vec<_>>())
        })
        .unwrap_or_default();
    if last.is_empty() {
        format!("dybervpn exited ({})", status)
    } else {
        format!("dybervpn exited ({}): {}", status, last.join(" | "))
    }
}

/// Interface name of a client config (`[interface] name`, default `dvpn0`).
fn config_interface_name(table: &toml::Table) -> String {
    table
        .get("interface")
        .and_then(|i| i.get("name"))
        .and_then(|v| v.as_str())
        // Only trust names on the strict allowlist; otherwise fall back to
        // the safe default rather than storing an injectable value (C5).
        .filter(|n| valid_interface_name(n))
        .unwrap_or("dvpn0")
        .to_string()
}

/// Run `dybervpn down <iface>`: stops the tunnel and removes its kill switch
/// and DNS changes, also when its process is already gone.
async fn run_down(bin: &Path, iface: &str) -> Result<(), String> {
    if !valid_interface_name(iface) {
        return Err(format!("invalid interface name {:?}", iface));
    }
    let out = Command::new(bin)
        .args(["down", iface])
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("Failed to run dybervpn down: {}", e))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    let last: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    Err(format!(
        "dybervpn down {} failed ({}): {}",
        iface,
        out.status,
        last.iter()
            .rev()
            .take(3)
            .rev()
            .copied()
            .collect::<Vec<_>>()
            .join(" | ")
    ))
}

/// The CLI has a protection record for `iface` whose process is gone (its
/// kill switch / DNS lock is holding). False if the status cannot be read.
async fn cli_holds_traffic(bin: &Path, iface: &str) -> bool {
    run_lockdown_status(bin).await.is_ok_and(|st| {
        st.tunnels
            .iter()
            .any(|t| t.interface == iface && !t.running && (t.kill_switch || t.dns_leak_protection))
    })
}

/// Start `dybervpn up -c <config> -f` with the requested protections and
/// wait until it confirms them.
///
/// Succeeds only once the CLI printed its ready line and that line confirms
/// every requested protection; otherwise the process is stopped and an error
/// returned, so the UI never shows a tunnel (or a protection) that is not up.
/// The caller holds the tunnel's lock.
async fn start_tunnel(
    app: &AppHandle,
    state: &AppState,
    tunnel_id: &str,
    config_path: &Path,
    request: ProtectionRequest,
) -> Result<ReadyReport, String> {
    let table = read_client_config(config_path).await?;
    let config_iface = config_interface_name(&table);
    // A tunnel whose protections hold after a crash (in this app session or
    // an earlier one) keeps them if this start fails: the new process
    // inherits the record, and a failed start must not reopen the leak.
    let running = state.processes.lock().await.contains_key(tunnel_id);
    let held = (!running && state.holds_traffic(tunnel_id).await)
        || cli_holds_traffic(&state.dybervpn_bin, &config_iface).await;

    // Stop any existing process for this tunnel first.
    if let Some(mut child) = state.processes.lock().await.remove(tunnel_id) {
        let _ = child.kill().await;
    }

    let mut child = Command::new(&state.dybervpn_bin)
        .arg("up")
        .arg("-c")
        .arg(config_path)
        .arg("-f")
        .args(request.cli_args())
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to start dybervpn: {}", e))?;

    let tail: LogTail = Arc::new(std::sync::Mutex::new(VecDeque::new()));
    let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<String>();
    if let Some(out) = child.stdout.take() {
        spawn_output_forwarder(
            app.clone(),
            tunnel_id.to_string(),
            "stdout",
            out,
            tail.clone(),
            Some(ready_tx),
        );
    }
    if let Some(err) = child.stderr.take() {
        spawn_output_forwarder(
            app.clone(),
            tunnel_id.to_string(),
            "stderr",
            err,
            tail.clone(),
            None,
        );
    }

    // Wait for the ready line, an exit, or the timeout.
    let deadline = Instant::now() + protection::READY_TIMEOUT;
    let outcome: Result<ReadyReport, String> = loop {
        if let Ok(line) = ready_rx.try_recv() {
            break match protection::parse_ready_line(&line) {
                Some(Ok(report)) => protection::verify(&request, &report).map(|_| report),
                Some(Err(e)) => Err(e),
                None => Err("dybervpn printed an unexpected ready line".to_string()),
            };
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // Give the forwarders a moment to collect the final lines.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                // The process is gone and cleaned up after itself (or kept
                // a crashed predecessor's protections, which `held` covers).
                return Err(exit_reason(status, Some(&tail)));
            }
            Ok(None) => {}
            Err(e) => break Err(format!("Failed to monitor dybervpn: {}", e)),
        }
        if Instant::now() >= deadline {
            break Err(format!(
                "dybervpn did not confirm the tunnel within {} s, so it was stopped",
                protection::READY_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };

    let report = match outcome {
        Ok(report) => report,
        Err(e) => {
            let _ = child.kill().await;
            if !held {
                // Remove whatever the process managed to install.
                if let Err(down_err) = run_down(&state.dybervpn_bin, &config_iface).await {
                    eprintln!("[warn] cleanup after failed connect: {}", down_err);
                    return Err(format!("{}. Cleanup also failed: {}", e, down_err));
                }
            }
            return Err(e);
        }
    };

    let iface = if valid_interface_name(&report.interface) {
        report.interface.clone()
    } else {
        config_iface
    };
    state
        .processes
        .lock()
        .await
        .insert(tunnel_id.to_string(), child);
    state
        .log_tails
        .lock()
        .await
        .insert(tunnel_id.to_string(), tail);
    state
        .connect_times
        .lock()
        .await
        .insert(tunnel_id.to_string(), Instant::now());
    state
        .interface_names
        .lock()
        .await
        .insert(tunnel_id.to_string(), iface);
    state
        .config_paths
        .lock()
        .await
        .insert(tunnel_id.to_string(), config_path.to_path_buf());
    state
        .protections
        .lock()
        .await
        .insert(tunnel_id.to_string(), report.clone());
    Ok(report)
}

/// Connect a tunnel by spawning `dybervpn up -c <config> -f`, passing the
/// kill switch / DNS leak protection settings, and return the protections
/// the CLI confirmed.
///
/// Returns an error if the process cannot be started, exits, does not
/// confirm within [`protection::READY_TIMEOUT`], or does not confirm a
/// requested protection, so the UI never reports a tunnel as up or
/// protected when it is not.
#[tauri::command]
async fn connect_tunnel(
    app: AppHandle,
    tunnel_id: String,
    config_path: String,
    protection: Option<ProtectionRequest>,
    state: State<'_, Arc<AppState>>,
) -> Result<ReadyReport, String> {
    if tunnel_id.is_empty() || tunnel_id.len() > 128 {
        return Err("invalid tunnel id".to_string());
    }
    if config_path.is_empty() {
        return Err("this tunnel has no config file; import one first".to_string());
    }
    let config_path = resolve_config_path(&config_path).await?;
    read_client_config(&config_path).await?;

    // A manual connect replaces any always-on reconnect in progress.
    state.cancel_reconnect(&tunnel_id).await;
    let lock = state.tunnel_lock(&tunnel_id).await;
    let _guard = lock.lock().await;
    start_tunnel(
        &app,
        &state,
        &tunnel_id,
        &config_path,
        protection.unwrap_or_default(),
    )
    .await
}

/// Disconnect a tunnel: stop its process, or its always-on reconnect, and
/// run `dybervpn down`, which also removes its kill switch and DNS changes.
///
/// If `down` fails the tunnel is kept as known (its protections may still
/// be in force) and the error is returned so the user can retry.
#[tauri::command]
async fn disconnect_tunnel(
    tunnel_id: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    state.cancel_reconnect(&tunnel_id).await;
    let lock = state.tunnel_lock(&tunnel_id).await;
    let _guard = lock.lock().await;

    let had_process = match state.processes.lock().await.remove(&tunnel_id) {
        Some(mut child) => {
            let _ = child.kill().await;
            true
        }
        None => false,
    };

    // Get the interface name — do not silently fall back
    let known = state.interface_names.lock().await.get(&tunnel_id).cloned();
    let iface = match known {
        Some(name) => Some(name),
        None if had_process => {
            eprintln!(
                "[warn] disconnect_tunnel: no interface name for '{}', attempting OS detection",
                tunnel_id
            );
            Some(detect_dybervpn_interface().await.unwrap_or_else(|| {
                eprintln!(
                    "[warn] disconnect_tunnel: OS detection failed for '{}', falling back to 'dvpn0'",
                    tunnel_id
                );
                "dvpn0".to_string()
            }))
        }
        // Nothing running and nothing held for this tunnel.
        None => None,
    };

    if let Some(iface) = iface {
        run_down(&state.dybervpn_bin, &iface).await?;
    }

    state.interface_names.lock().await.remove(&tunnel_id);
    state.protections.lock().await.remove(&tunnel_id);
    state.config_paths.lock().await.remove(&tunnel_id);
    state.connect_times.lock().await.remove(&tunnel_id);
    state.log_tails.lock().await.remove(&tunnel_id);

    Ok(())
}

/// Always-on: reconnect a tunnel that went down unexpectedly, with
/// exponential backoff (1 s doubling to 60 s), for as long as always-on stays
/// on in the settings and the user does not disconnect. Each attempt uses the
/// protection settings current at that moment.
async fn reconnect_loop(
    handle: AppHandle,
    state: Arc<AppState>,
    tunnel_id: String,
    config_path: PathBuf,
    cancel: Arc<AtomicBool>,
    mut reason: String,
) {
    let mut attempt: u32 = 0;
    loop {
        let blocking = state.holds_traffic(&tunnel_id).await;
        let delay = protection::reconnect_delay(attempt);
        attempt = attempt.saturating_add(1);
        let _ = handle.emit(
            "tunnel-reconnecting",
            TunnelReconnectingEvent {
                tunnel_id: tunnel_id.clone(),
                attempt,
                delay_secs: delay.as_secs(),
                reason: reason.clone(),
                blocking,
            },
        );
        tokio::time::sleep(delay).await;
        if cancel.load(Ordering::SeqCst) {
            return;
        }

        let settings = read_settings_value(&handle).await;
        if !protection::setting_bool(settings.as_ref(), "alwaysOn") {
            stop_reconnecting(&state, &tunnel_id, &cancel).await;
            let _ = handle.emit(
                "tunnel-exited",
                TunnelExitedEvent {
                    tunnel_id: tunnel_id.clone(),
                    reason: format!("{} (always-on was turned off, not reconnecting)", reason),
                    blocking: state.holds_traffic(&tunnel_id).await,
                },
            );
            return;
        }
        let request = ProtectionRequest::from_settings(settings.as_ref());

        let lock = state.tunnel_lock(&tunnel_id).await;
        let _guard = lock.lock().await;
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        match start_tunnel(&handle, &state, &tunnel_id, &config_path, request).await {
            Ok(report) => {
                stop_reconnecting(&state, &tunnel_id, &cancel).await;
                let _ = handle.emit(
                    "tunnel-reconnected",
                    TunnelReconnectedEvent {
                        tunnel_id: tunnel_id.clone(),
                        protection: report,
                    },
                );
                return;
            }
            Err(e) => {
                eprintln!(
                    "[warn] always-on: reconnecting '{}' failed: {}",
                    tunnel_id, e
                );
                reason = e;
            }
        }
    }
}

/// Remove this loop's cancel flag (only if it is still the registered one).
async fn stop_reconnecting(state: &AppState, tunnel_id: &str, cancel: &Arc<AtomicBool>) {
    let mut reconnects = state.reconnects.lock().await;
    if reconnects
        .get(tunnel_id)
        .is_some_and(|f| Arc::ptr_eq(f, cancel))
    {
        reconnects.remove(tunnel_id);
    }
}

// ─── Lockdown, start at login, held protections ──────────

async fn run_lockdown_status(bin: &Path) -> Result<LockdownStatus, String> {
    let out = Command::new(bin)
        .args(["lockdown", "status", "--json"])
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("Failed to run dybervpn: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "dybervpn lockdown status failed: {}",
            strip_ansi(String::from_utf8_lossy(&out.stderr).trim())
        ));
    }
    protection::parse_lockdown_status(&String::from_utf8_lossy(&out.stdout))
}

/// Lockdown mode and the recorded protections, from `dybervpn lockdown
/// status --json`.
#[tauri::command]
async fn get_lockdown_status(state: State<'_, Arc<AppState>>) -> Result<LockdownStatus, String> {
    run_lockdown_status(&state.dybervpn_bin).await
}

/// Turn lockdown mode on or off with `dybervpn lockdown enable|disable`, and
/// return the resulting status. The status is read back from the CLI, so the
/// UI shows what is in force rather than what was asked for.
#[tauri::command]
async fn set_lockdown(
    enabled: bool,
    allow_lan: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<LockdownStatus, String> {
    let out = Command::new(&state.dybervpn_bin)
        .args(protection::lockdown_args(enabled, allow_lan))
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("Failed to run dybervpn: {}", e))?;
    if !out.status.success() {
        let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
        return Err(format!(
            "dybervpn lockdown {} failed: {}",
            if enabled { "enable" } else { "disable" },
            stderr.trim()
        ));
    }
    let status = run_lockdown_status(&state.dybervpn_bin).await?;
    if status.enabled != enabled {
        return Err(format!(
            "dybervpn reports lockdown mode {} after turning it {}",
            if status.enabled { "on" } else { "off" },
            if enabled { "on" } else { "off" }
        ));
    }
    Ok(status)
}

/// Remove the kill switch / DNS changes a tunnel left behind (it crashed, or
/// the app was closed without disconnecting it) with `dybervpn down`.
#[tauri::command]
async fn release_protection(
    interface: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    if !valid_interface_name(&interface) {
        return Err(format!("invalid interface name {:?}", interface));
    }
    let running: Vec<String> = {
        let processes = state.processes.lock().await;
        let names = state.interface_names.lock().await;
        processes
            .keys()
            .filter_map(|id| names.get(id).cloned())
            .collect()
    };
    if running.contains(&interface) {
        return Err(format!(
            "Tunnel {} is connected; disconnect it instead",
            interface
        ));
    }
    run_down(&state.dybervpn_bin, &interface).await
}

/// Whether the app starts at sign-in (Windows; always false elsewhere).
#[tauri::command]
async fn get_start_at_login() -> Result<bool, String> {
    protection::start_at_login_enabled().await
}

/// Turn start at sign-in on or off (Windows only). Returns the new state.
#[tauri::command]
async fn set_start_at_login(enabled: bool) -> Result<bool, String> {
    protection::set_start_at_login(enabled).await
}

/// Get tunnel status with real traffic data
#[tauri::command]
async fn get_status(
    tunnel_id: String,
    state: State<'_, Arc<AppState>>,
) -> Result<Option<TunnelStatus>, String> {
    let processes = state.processes.lock().await;

    if !processes.contains_key(&tunnel_id) {
        return Ok(None);
    }
    drop(processes);

    // Get interface name with warning on fallback
    let iface = state
        .interface_names
        .lock()
        .await
        .get(&tunnel_id)
        .cloned()
        .unwrap_or_else(|| {
            eprintln!(
                "[warn] get_status: no interface name for tunnel '{}'",
                tunnel_id
            );
            "dvpn0".to_string()
        });

    // Query CLI for real state differentiation
    let tunnel_state = query_tunnel_state(&state.dybervpn_bin).await;
    let connected = matches!(tunnel_state, TunnelState::Running);

    // Read real traffic from OS counters
    let (rx, tx) = read_interface_traffic(&iface).await;

    // Compute uptime from connect time
    let uptime_secs = state
        .connect_times
        .lock()
        .await
        .get(&tunnel_id)
        .map(|t| t.elapsed().as_secs())
        .unwrap_or(0);

    Ok(Some(TunnelStatus {
        connected,
        state: tunnel_state,
        rx,
        tx,
        uptime_secs,
        latency_ms: None, // Latency is fetched separately via ping_endpoint
        interface_name: iface,
    }))
}

/// Get peers from a tunnel config file
#[tauri::command]
async fn get_peers(
    config_path: String,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<PeerInfo>, String> {
    if config_path.is_empty() {
        return Ok(vec![]);
    }
    let config_path = resolve_config_path(&config_path).await?;

    let output = Command::new(&state.dybervpn_bin)
        .arg("list-peers")
        .arg("-c")
        .arg(&config_path)
        .arg("--json")
        .output()
        .await
        .map_err(|e| format!("list-peers failed: {}", e))?;

    if output.status.success() {
        let text = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<Vec<PeerInfo>>(&text)
            .map_err(|e| format!("Failed to parse peer list: {}", e))
    } else {
        // Fallback: parse TOML config directly for peer info
        let content = tokio::fs::read_to_string(&config_path)
            .await
            .map_err(|e| format!("Cannot read config: {}", e))?;

        let table: toml::Table = content
            .parse()
            .map_err(|e| format!("Invalid TOML: {}", e))?;

        let mut peers = Vec::new();
        if let Some(peer_val) = table.get("peer") {
            let peer_list = if let Some(arr) = peer_val.as_array() {
                arr.clone()
            } else {
                vec![peer_val.clone()]
            };
            for (i, p) in peer_list.iter().enumerate() {
                peers.push(PeerInfo {
                    index: i,
                    public_key: p
                        .get("public_key")
                        .and_then(|v| v.as_str())
                        .unwrap_or("—")
                        .to_string(),
                    mldsa_public_key: p
                        .get("mldsa_public_key")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    allowed_ips: p
                        .get("allowed_ips")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0.0/0")
                        .to_string(),
                    endpoint: p.get("endpoint").and_then(|v| v.as_str()).map(String::from),
                    keepalive: p
                        .get("persistent_keepalive")
                        .and_then(|v| v.as_integer())
                        .unwrap_or(25) as u16,
                });
            }
        }
        Ok(peers)
    }
}

/// Ping an endpoint and return latency in ms
#[tauri::command]
async fn ping_endpoint(host: String) -> Result<Option<f64>, String> {
    // Strip port if present (ping only works with host/IP)
    let host_only = host.split(':').next().unwrap_or(&host);
    Ok(ping_host(host_only).await)
}

/// Generate keys via dybervpn genkey
#[tauri::command]
async fn generate_keys(mode: String, state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let output = Command::new(&state.dybervpn_bin)
        .args(["genkey", "-m", &mode])
        .output()
        .await
        .map_err(|e| format!("Key generation failed: {}", e))?;

    if output.status.success() {
        String::from_utf8(output.stdout).map_err(|e| format!("Invalid output: {}", e))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

/// Validate a config file via dybervpn check
#[tauri::command]
async fn check_config(path: String, state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let path = resolve_config_path(&path).await?;
    let output = Command::new(&state.dybervpn_bin)
        .arg("check")
        .arg("-c")
        .arg(&path)
        .output()
        .await
        .map_err(|e| format!("Config check failed: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if output.status.success() {
        Ok(stdout)
    } else {
        Err(format!("{}\n{}", stdout, stderr))
    }
}

/// Open a file picker dialog for config files
#[tauri::command]
async fn pick_config_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    let file = app
        .dialog()
        .file()
        .add_filter("TOML Config", &["toml"])
        .add_filter("All Files", &["*"])
        .blocking_pick_file();

    Ok(file.map(|f| f.to_string()))
}

/// Get version info
#[tauri::command]
async fn get_version(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let output = Command::new(&state.dybervpn_bin)
        .args(["version"])
        .output()
        .await
        .map_err(|e| format!("Version check failed: {}", e))?;

    String::from_utf8(output.stdout).map_err(|e| format!("Invalid output: {}", e))
}

// ─── Fleet Management Commands ───────────────────────────

// ─── Settings persistence ────────────────────────────────

/// Keys the webview may persist. This replaces the store plugin, whose
/// load/save accept arbitrary paths from the webview (security audit DESK-6).
/// The file name and location match what the plugin used, so existing
/// settings carry over.
const SETTINGS_KEYS: &[&str] = &["settings", "tunnels"];
const MAX_SETTINGS_BYTES: usize = 1024 * 1024;

fn settings_file(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Cannot resolve app data directory: {}", e))?
        .join("dybervpn-settings.json"))
}

async fn read_settings_map(path: &Path) -> serde_json::Map<String, serde_json::Value> {
    match tokio::fs::read(path).await {
        Ok(bytes) if bytes.len() <= MAX_SETTINGS_BYTES * SETTINGS_KEYS.len() => {
            serde_json::from_slice(&bytes).unwrap_or_default()
        }
        _ => serde_json::Map::new(),
    }
}

/// The persisted `settings` object, for the backend's own use (always-on).
/// The file is replaced by rename, so a read never sees a torn write.
async fn read_settings_value(app: &AppHandle) -> Option<serde_json::Value> {
    let path = settings_file(app).ok()?;
    read_settings_map(&path).await.remove("settings")
}

#[tauri::command]
async fn settings_get(
    app: AppHandle,
    key: String,
    state: State<'_, Arc<AppState>>,
) -> Result<Option<serde_json::Value>, String> {
    if !SETTINGS_KEYS.contains(&key.as_str()) {
        return Err(format!("unknown settings key {:?}", key));
    }
    let _guard = state.settings_lock.lock().await;
    let map = read_settings_map(&settings_file(&app)?).await;
    Ok(map.get(&key).cloned())
}

#[tauri::command]
async fn settings_set(
    app: AppHandle,
    key: String,
    value: serde_json::Value,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    if !SETTINGS_KEYS.contains(&key.as_str()) {
        return Err(format!("unknown settings key {:?}", key));
    }
    let size = serde_json::to_vec(&value)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > MAX_SETTINGS_BYTES {
        return Err("settings value too large".to_string());
    }
    let _guard = state.settings_lock.lock().await;
    let path = settings_file(&app)?;
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| format!("Cannot create {}: {}", dir.display(), e))?;
    }
    let mut map = read_settings_map(&path).await;
    map.insert(key, value);
    let bytes = serde_json::to_vec_pretty(&map).map_err(|e| e.to_string())?;
    // Write to a temp file and rename so a crash never leaves a torn file.
    let tmp = path.with_extension("json.tmp");
    tokio::fs::write(&tmp, &bytes)
        .await
        .map_err(|e| format!("Cannot write settings: {}", e))?;
    tokio::fs::rename(&tmp, &path)
        .await
        .map_err(|e| format!("Cannot write settings: {}", e))?;
    Ok(())
}

/// Directory where enrolled configs (which contain private keys) are written:
/// the app's per-user config directory, never a webview-chosen path.
fn enrollment_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|e| format!("Cannot resolve app config directory: {}", e))?
        .join("enrolled");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {}", dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

/// Result of `dybervpn enroll --json`, returned to the UI.
#[derive(Debug, Serialize, Deserialize)]
struct EnrollResult {
    name: String,
    assigned_ip: String,
    config_path: String,
    mode: String,
}

/// Check the enrollment server URL. The CLI verifies the server certificate
/// for https://; plaintext http:// sends the token and the issued config in
/// the clear, so it needs the caller's explicit `insecure` opt-in.
fn check_enroll_server(server: &str, insecure: bool) -> Result<(), String> {
    if server.is_empty()
        || server.len() > 2048
        || server.starts_with('-')
        || server.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid server URL".to_string());
    }
    let lower = server.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if lower.starts_with("http://") {
        if insecure {
            return Ok(());
        }
        return Err(
            "This server URL uses plaintext http://, which would send the enrollment \
                    token and the issued configuration unencrypted. Use an https:// URL, or \
                    explicitly allow plaintext HTTP for a server on a trusted network."
                .to_string(),
        );
    }
    Err("Server URL must start with https://".to_string())
}

/// Enroll this device with a DyberVPN Management Server
#[tauri::command]
async fn enroll_device(
    app: AppHandle,
    server: String,
    token: String,
    name: String,
    mode: String,
    insecure: Option<bool>,
    state: State<'_, Arc<AppState>>,
) -> Result<EnrollResult, String> {
    // The device name becomes the config file name and a TOML value.
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || name.starts_with('.')
    {
        return Err("Device name must be 1-64 characters of [A-Za-z0-9._-]".to_string());
    }
    if !matches!(mode.as_str(), "hybrid" | "pqonly" | "pq-only" | "classic") {
        return Err(format!("Unknown mode '{}'", mode));
    }
    let insecure = insecure.unwrap_or(false);
    check_enroll_server(&server, insecure)?;
    if token.is_empty() || token.len() > 1024 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("The enrollment token must be printable text without spaces".to_string());
    }
    let output_dir = enrollment_dir(&app)?;

    // `--opt=value` keeps user input from being parsed as another flag, and the
    // token goes through the environment, not argv, so other local users can't
    // read it from the process list (M11).
    let mut cmd = Command::new(&state.dybervpn_bin);
    cmd.arg("enroll")
        .arg(format!("--server={}", server))
        .arg(format!("--name={}", name))
        .arg(format!("--mode={}", mode))
        .arg("--output")
        .arg(&output_dir)
        .arg("--json");
    if insecure {
        cmd.arg("--insecure");
    }
    let output = cmd
        .env("DYBERVPN_ENROLL_TOKEN", &token)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("Enrollment failed: {}", e))?;

    let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(format!("{}\n{}", stderr.trim(), stdout.trim())
            .trim()
            .to_string());
    }

    let line = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with('{'))
        .ok_or_else(|| "Enrollment finished but the CLI returned no result".to_string())?;
    let mut result: EnrollResult = serde_json::from_str(line)
        .map_err(|e| format!("Unexpected enrollment result from the CLI: {}", e))?;

    // The config must be the file the CLI wrote into our private directory.
    let dir = tokio::fs::canonicalize(&output_dir)
        .await
        .map_err(|e| format!("Cannot resolve {}: {}", output_dir.display(), e))?;
    let written = tokio::fs::canonicalize(&result.config_path)
        .await
        .map_err(|e| format!("Enrolled config not found: {}", e))?;
    if !written.starts_with(&dir) {
        return Err("The enrolled config was written outside the app's config directory".into());
    }
    result.config_path = strip_verbatim_prefix(written)?
        .to_string_lossy()
        .to_string();
    Ok(result)
}

/// Run a key-lifecycle CLI command and return its output.
async fn run_key_command(
    bin: &Path,
    args: Vec<std::ffi::OsString>,
    what: &str,
) -> Result<String, String> {
    let output = Command::new(bin)
        .args(&args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("{} failed: {}", what, e))?;

    let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(stdout)
    } else {
        Err(format!("{}\n{}", stderr.trim(), stdout.trim())
            .trim()
            .to_string())
    }
}

/// Revoke a peer's key permanently
#[tauri::command]
async fn revoke_peer(
    config_path: String,
    peer: String,
    reason: String,
    revoked_by: String,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let config_path = resolve_config_path(&config_path).await?;
    validate_cli_arg("peer", &peer, 256)?;
    validate_cli_arg("reason", &reason, 256)?;
    validate_cli_arg("revoked by", &revoked_by, 128)?;
    if peer.is_empty() {
        return Err("peer is required".to_string());
    }
    let mut args: Vec<std::ffi::OsString> =
        vec!["revoke-key".into(), "-c".into(), config_path.into()];
    args.push(format!("--peer={}", peer).into());
    if !reason.is_empty() {
        args.push(format!("--reason={}", reason).into());
    }
    if !revoked_by.is_empty() {
        args.push(format!("--revoked-by={}", revoked_by).into());
    }
    args.push("--yes".into());
    run_key_command(&state.dybervpn_bin, args, "Revocation").await
}

/// Temporarily suspend a peer's key
#[tauri::command]
async fn suspend_peer(
    config_path: String,
    peer: String,
    expires: String,
    revoked_by: String,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let config_path = resolve_config_path(&config_path).await?;
    validate_cli_arg("peer", &peer, 256)?;
    validate_cli_arg("expiry", &expires, 64)?;
    validate_cli_arg("revoked by", &revoked_by, 128)?;
    if peer.is_empty() {
        return Err("peer is required".to_string());
    }
    let mut args: Vec<std::ffi::OsString> =
        vec!["suspend-key".into(), "-c".into(), config_path.into()];
    args.push(format!("--peer={}", peer).into());
    if !expires.is_empty() {
        args.push(format!("--expires={}", expires).into());
    }
    if !revoked_by.is_empty() {
        args.push(format!("--revoked-by={}", revoked_by).into());
    }
    run_key_command(&state.dybervpn_bin, args, "Suspension").await
}

/// Reinstate a previously revoked or suspended key. The user already
/// confirmed in the app, so `--yes` is passed: without it the CLI waits for a
/// terminal answer it never gets and reports success without doing anything
/// (security audit DESK-10).
#[tauri::command]
async fn reinstate_peer(
    config_path: String,
    peer: String,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let config_path = resolve_config_path(&config_path).await?;
    validate_cli_arg("peer", &peer, 256)?;
    if peer.is_empty() {
        return Err("peer is required".to_string());
    }
    let args: Vec<std::ffi::OsString> = vec![
        "reinstate-key".into(),
        "-c".into(),
        config_path.into(),
        format!("--peer={}", peer).into(),
        "--yes".into(),
    ];
    run_key_command(&state.dybervpn_bin, args, "Reinstatement").await
}

/// List all revoked and suspended keys (JSON)
#[tauri::command]
async fn list_revoked(
    config_path: String,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let config_path = resolve_config_path(&config_path).await?;
    let args: Vec<std::ffi::OsString> = vec![
        "list-revoked".into(),
        "-c".into(),
        config_path.into(),
        "--json".into(),
    ];
    run_key_command(&state.dybervpn_bin, args, "List revoked").await
}

/// Check enrollment server health via GET /health. HTTPS is verified with
/// rustls; every resolved address is vetted first (DESK-9).
#[tauri::command]
async fn check_server_health(server_url: String) -> Result<String, String> {
    let url = parse_server_url(&server_url)?;
    let addr = resolve_safe_target(&url.host, url.port, false).await?;
    let host_header = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let (status, body) = if url.https {
        https_get(addr, url.host.clone(), "/health", 64 * 1024).await?
    } else {
        http_get(addr, &host_header, "/health", 64 * 1024).await?
    };
    if status != 200 {
        return Err(format!("server answered HTTP {}", status));
    }
    // Hand the webview well-formed JSON only.
    let parsed: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|_| "server did not return JSON from /health".to_string())?;
    Ok(parsed.to_string())
}

// ─── Policy, Audit, Metrics & Posture Commands ──────────

/// Read the NDJSON audit log file and return the last N entries as JSON array
#[tauri::command]
async fn read_audit_log(config_path: String, max_entries: Option<usize>) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    // Only the tail of the log is read: it can grow to hundreds of MB.
    const MAX_TAIL_BYTES: u64 = 8 * 1024 * 1024;

    let config_path = resolve_config_path(&config_path).await?;
    let config_dir = config_path.parent().unwrap_or(Path::new("."));
    let audit_path = config_dir.join("audit.ndjson");

    if !audit_path.is_file() {
        return Ok("[]".to_string());
    }

    let mut file = tokio::fs::File::open(&audit_path)
        .await
        .map_err(|e| format!("Failed to read audit log: {}", e))?;
    let len = file
        .metadata()
        .await
        .map_err(|e| format!("Failed to read audit log: {}", e))?
        .len();
    let start = len.saturating_sub(MAX_TAIL_BYTES);
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|e| format!("Failed to read audit log: {}", e))?;
    let mut raw = Vec::new();
    file.take(MAX_TAIL_BYTES)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("Failed to read audit log: {}", e))?;
    let mut content = String::from_utf8_lossy(&raw).to_string();
    if start > 0 {
        // Drop the partial first line.
        content = content
            .split_once('\n')
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_default();
    }

    let limit = max_entries.unwrap_or(200).min(5000);
    let lines: Vec<&str> = content.lines().rev().take(limit).collect();

    let mut entries = Vec::new();
    for line in lines.iter().rev() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            entries.push(val);
        }
    }

    serde_json::to_string(&entries).map_err(|e| format!("JSON serialization error: {}", e))
}

/// Read policy configuration from a tunnel config file
#[tauri::command]
async fn get_policy_config(config_path: String) -> Result<String, String> {
    let config_path = resolve_config_path(&config_path).await?;
    let content = tokio::fs::read_to_string(&config_path)
        .await
        .map_err(|e| format!("Failed to read config: {}", e))?;

    let table: toml::Table = content
        .parse()
        .map_err(|e| format!("Invalid TOML: {}", e))?;

    let policy = table
        .get("policy")
        .cloned()
        .unwrap_or(toml::Value::Table(toml::Table::new()));
    let security = table
        .get("security")
        .cloned()
        .unwrap_or(toml::Value::Table(toml::Table::new()));

    let result = serde_json::json!({
        "policy": toml_to_json(&policy),
        "security": toml_to_json(&security),
    });

    Ok(result.to_string())
}

fn toml_to_json(val: &toml::Value) -> serde_json::Value {
    match val {
        toml::Value::String(s) => serde_json::Value::String(s.clone()),
        toml::Value::Integer(i) => serde_json::json!(*i),
        toml::Value::Float(f) => serde_json::json!(*f),
        toml::Value::Boolean(b) => serde_json::Value::Bool(*b),
        toml::Value::Array(arr) => serde_json::Value::Array(arr.iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => {
            let mut map = serde_json::Map::new();
            for (k, v) in t {
                map.insert(k.clone(), toml_to_json(v));
            }
            serde_json::Value::Object(map)
        }
        toml::Value::Datetime(d) => serde_json::Value::String(d.to_string()),
    }
}

/// Run device posture assessment (local OS-level checks)
#[tauri::command]
async fn run_posture_check() -> Result<String, String> {
    let mut checks = Vec::new();

    // 1. OS Version check
    {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "[System.Environment]::OSVersion.Version | ConvertTo-Json",
            ])
            .output()
            .await;

        let (passed, detail) = match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    let major = val["Major"].as_u64().unwrap_or(0);
                    let build = val["Build"].as_u64().unwrap_or(0);
                    let supported = (major == 10 && build >= 19041) || major > 10;
                    (
                        supported,
                        format!(
                            "Windows {}.{} — {}",
                            major,
                            build,
                            if supported {
                                "supported"
                            } else {
                                "below minimum"
                            }
                        ),
                    )
                } else {
                    (false, "Could not parse OS version".to_string())
                }
            }
            _ => (false, "Failed to query OS version".to_string()),
        };
        checks.push(serde_json::json!({"name": "OS Version", "category": "operating_system", "passed": passed, "weight": 20, "detail": detail}));
    }

    // 2. Firewall check
    {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-NetFirewallProfile -Profile Domain,Public,Private).Enabled | ConvertTo-Json",
            ])
            .output()
            .await;

        let (passed, detail) = match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let all_enabled = text.contains("true") && !text.contains("false");
                (
                    all_enabled,
                    format!(
                        "Windows Firewall: {}",
                        if all_enabled {
                            "all profiles enabled"
                        } else {
                            "some profiles disabled"
                        }
                    ),
                )
            }
            _ => (false, "Could not query firewall status".to_string()),
        };
        checks.push(serde_json::json!({"name": "Firewall", "category": "security", "passed": passed, "weight": 25, "detail": detail}));
    }

    // 3. Disk encryption check
    {
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", "(Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue).ProtectionStatus"])
            .output()
            .await;

        let (passed, detail) = match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let encrypted = text.contains('1');
                (
                    encrypted,
                    format!(
                        "BitLocker C: {}",
                        if encrypted {
                            "protected"
                        } else {
                            "not protected"
                        }
                    ),
                )
            }
            _ => (false, "Could not query BitLocker status".to_string()),
        };
        checks.push(serde_json::json!({"name": "Disk Encryption", "category": "encryption", "passed": passed, "weight": 25, "detail": detail}));
    }

    // 4. Antivirus check
    {
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-MpComputerStatus | Select-Object -Property AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json"])
            .output()
            .await;

        let (passed, detail) = match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    let av = val["AntivirusEnabled"].as_bool().unwrap_or(false);
                    let rtp = val["RealTimeProtectionEnabled"].as_bool().unwrap_or(false);
                    (
                        av && rtp,
                        format!("Windows Defender: AV={}, RealTime={}", av, rtp),
                    )
                } else {
                    (false, "Could not parse Defender status".to_string())
                }
            }
            _ => (false, "Could not query antivirus status".to_string()),
        };
        checks.push(serde_json::json!({"name": "Antivirus", "category": "security", "passed": passed, "weight": 15, "detail": detail}));
    }

    // 5. Screen lock
    checks.push(serde_json::json!({"name": "Screen Lock", "category": "security", "passed": true, "weight": 15, "detail": "Screen lock: using system defaults"}));

    let total_weight: u32 = checks
        .iter()
        .map(|c| c["weight"].as_u64().unwrap_or(0) as u32)
        .sum();
    let earned: u32 = checks
        .iter()
        .filter(|c| c["passed"].as_bool().unwrap_or(false))
        .map(|c| c["weight"].as_u64().unwrap_or(0) as u32)
        .sum();
    let score = (earned * 100).checked_div(total_weight).unwrap_or(100);

    let result = serde_json::json!({
        "score": score,
        "compliant": score >= 60,
        "threshold": 60,
        "checks": checks,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });

    Ok(result.to_string())
}

/// Query the local metrics endpoint (loopback only, M12 / DESK-9).
#[tauri::command]
async fn get_metrics(metrics_url: Option<String>) -> Result<String, String> {
    let raw = metrics_url.unwrap_or_else(|| "127.0.0.1:9090".to_string());
    let url = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw
    } else {
        format!("http://{}", raw)
    };
    let url = parse_server_url(&url)?;
    if url.https {
        return Err("the local metrics endpoint is plain HTTP; use http://".to_string());
    }
    let addr = resolve_safe_target(&url.host, url.port, true).await?;

    let host_header = format!("{}:{}", url.host, url.port);
    match http_get(addr, &host_header, "/metrics", 4 * 1024 * 1024).await {
        Ok((200, body)) => Ok(serde_json::json!({ "available": true, "data": body }).to_string()),
        Ok((status, _)) => Ok(serde_json::json!({
            "available": false,
            "message": format!("Metrics server answered HTTP {}", status),
        })
        .to_string()),
        Err(_) => Ok(serde_json::json!({
            "available": false,
            "message": "Metrics server not running. Start the DyberVPN daemon with --metrics flag.",
        })
        .to_string()),
    }
}

// ─── Unexpected exits ───────────────────────────────────

/// A tunnel process stopped without the user disconnecting it.
///
/// With its kill switch or DNS leak protection on, those stay in force (the
/// CLI fails closed): `dybervpn down` is not run, so traffic stays blocked
/// until always-on reconnects the tunnel or the user disconnects it. Without
/// them the interface is cleaned up as before. Then, if always-on is on, a
/// reconnect loop starts.
async fn handle_unexpected_exit(
    handle: AppHandle,
    state: Arc<AppState>,
    tunnel_id: String,
    status: std::process::ExitStatus,
) {
    let lock = state.tunnel_lock(&tunnel_id).await;
    let _guard = lock.lock().await;
    let tail = state.log_tails.lock().await.remove(&tunnel_id);
    let reason = exit_reason(status, tail.as_ref());
    eprintln!("[warn] tunnel '{}' stopped: {}", tunnel_id, reason);
    state.connect_times.lock().await.remove(&tunnel_id);
    let Some(config_path) = state.config_paths.lock().await.get(&tunnel_id).cloned() else {
        // Disconnected meanwhile.
        return;
    };

    let holds = state.holds_traffic(&tunnel_id).await;
    if !holds {
        state.protections.lock().await.remove(&tunnel_id);
        // Best-effort cleanup of the interface the process left behind.
        let iface = state.interface_names.lock().await.get(&tunnel_id).cloned();
        if let Some(iface) = iface {
            if let Err(e) = run_down(&state.dybervpn_bin, &iface).await {
                eprintln!("[warn] cleanup of '{}': {}", tunnel_id, e);
            }
        }
    }

    let settings = read_settings_value(&handle).await;
    if protection::setting_bool(settings.as_ref(), "alwaysOn") {
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(old) = state
            .reconnects
            .lock()
            .await
            .insert(tunnel_id.clone(), cancel.clone())
        {
            old.store(true, Ordering::SeqCst);
        }
        tauri::async_runtime::spawn(reconnect_loop(
            handle,
            state.clone(),
            tunnel_id,
            config_path,
            cancel,
            reason,
        ));
        return;
    }

    if !holds {
        state.interface_names.lock().await.remove(&tunnel_id);
        state.config_paths.lock().await.remove(&tunnel_id);
    }
    let _ = handle.emit(
        "tunnel-exited",
        TunnelExitedEvent {
            tunnel_id,
            reason,
            blocking: holds,
        },
    );
}

// ─── Background Stats Emitter ────────────────────────────

/// Background loop that emits tunnel stats every 2 seconds via Tauri events.
async fn stats_emitter_loop(handle: AppHandle, state: Arc<AppState>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));

    loop {
        interval.tick().await;

        // Reap tunnel processes that exited on their own, and snapshot the
        // IDs of the ones still running (minimize lock time).
        let (tunnel_ids, exited) = {
            let mut processes = state.processes.lock().await;
            let mut exited = Vec::new();
            processes.retain(|id, child| match child.try_wait() {
                Ok(Some(status)) => {
                    exited.push((id.clone(), status));
                    false
                }
                _ => true,
            });
            (processes.keys().cloned().collect::<Vec<String>>(), exited)
        };

        for (tunnel_id, status) in exited {
            // Off the stats loop: it waits for the tunnel's lock, which a
            // connect can hold for up to READY_TIMEOUT.
            tauri::async_runtime::spawn(handle_unexpected_exit(
                handle.clone(),
                state.clone(),
                tunnel_id,
                status,
            ));
        }

        if tunnel_ids.is_empty() {
            continue;
        }

        let mut stats_map: HashMap<String, TunnelStatus> = HashMap::new();

        // Query CLI state once (shared across all tunnels)
        let cli_state = query_tunnel_state(&state.dybervpn_bin).await;
        let connected = matches!(cli_state, TunnelState::Running);

        for tunnel_id in &tunnel_ids {
            let iface = state
                .interface_names
                .lock()
                .await
                .get(tunnel_id)
                .cloned()
                .unwrap_or_else(|| "dvpn0".to_string());

            let (rx, tx) = read_interface_traffic(&iface).await;

            let uptime_secs = state
                .connect_times
                .lock()
                .await
                .get(tunnel_id)
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0);

            stats_map.insert(
                tunnel_id.clone(),
                TunnelStatus {
                    connected,
                    state: cli_state.clone(),
                    rx,
                    tx,
                    uptime_secs,
                    latency_ms: None,
                    interface_name: iface,
                },
            );
        }

        let _ = handle.emit("tunnel-stats", TunnelStatsEvent { tunnels: stats_map });
    }
}

// ─── Graceful Shutdown ──────────────────────────────────

/// Tear down all tunnels before the app exits: a clean disconnect, so their
/// kill switches and DNS changes are removed too, including those of tunnels
/// that went down and were still blocking or reconnecting.
async fn shutdown_all_tunnels(state: &Arc<AppState>) {
    for (_, flag) in state.reconnects.lock().await.drain() {
        flag.store(true, Ordering::SeqCst);
    }
    let mut processes = state.processes.lock().await;
    let ifaces = state.interface_names.lock().await;

    for (id, mut child) in processes.drain() {
        eprintln!("[info] Shutting down tunnel '{}'", id);
        let _ = child.kill().await;
    }
    // Clean up the OS interfaces and protections.
    for (id, iface) in ifaces.iter() {
        if let Err(e) = run_down(&state.dybervpn_bin, iface).await {
            eprintln!("[warn] Shutting down tunnel '{}': {}", id, e);
        }
    }
    drop(ifaces);
    drop(processes);
    state.connect_times.lock().await.clear();
    state.interface_names.lock().await.clear();
    state.log_tails.lock().await.clear();
    state.protections.lock().await.clear();
    state.config_paths.lock().await.clear();
}

// ─── System Tray ────────────────────────────────────────

fn build_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let show = MenuItemBuilder::with_id("show", "Show DyberVPN").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Quit").build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&show)
        .separator()
        .item(&quit)
        .build()?;

    let _tray = TrayIconBuilder::new()
        .icon(app.default_window_icon().cloned().expect("no icon"))
        .menu(&menu)
        .tooltip("DyberVPN")
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "show" => {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
            "quit" => {
                // Shutdown tunnels then exit
                let state: tauri::State<Arc<AppState>> = app.state();
                let state = state.inner().clone();
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    shutdown_all_tunnels(&state).await;
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                if let Some(win) = tray.app_handle().get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
        })
        .build(app)?;

    Ok(())
}

// ─── Main ─────────────────────────────────────────────────

fn main() {
    let app_state = Arc::new(AppState::new());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // Focus the existing window when a second instance is launched
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .manage(app_state)
        .setup(|app| {
            let handle = app.handle().clone();
            let state: tauri::State<Arc<AppState>> = app.state();
            let state = state.inner().clone();

            // Verify the CLI binary is reachable at startup
            let bin = state.dybervpn_bin.clone();
            tauri::async_runtime::spawn(async move {
                verify_binary(&bin).await;
            });

            // System tray
            build_system_tray(app)?;

            // Started by the start-at-login task: stay in the tray.
            if std::env::args().any(|a| a == protection::AUTOSTART_ARG) {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            // Background stats emitter
            tauri::async_runtime::spawn(stats_emitter_loop(handle, state));
            Ok(())
        })
        .on_window_event(|window, event| {
            // Minimize to tray on close (instead of quitting)
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            import_config,
            connect_tunnel,
            disconnect_tunnel,
            get_status,
            get_peers,
            ping_endpoint,
            generate_keys,
            check_config,
            pick_config_file,
            get_version,
            // Fleet management
            enroll_device,
            revoke_peer,
            suspend_peer,
            reinstate_peer,
            list_revoked,
            check_server_health,
            // Policy, audit, metrics & posture
            read_audit_log,
            get_policy_config,
            run_posture_check,
            get_metrics,
            // Settings persistence
            settings_get,
            settings_set,
            // Network protection (enforced by the dybervpn CLI)
            get_lockdown_status,
            set_lockdown,
            release_protection,
            get_start_at_login,
            set_start_at_login,
        ])
        .run(tauri::generate_context!())
        .expect("error while running DyberVPN");
}

#[cfg(test)]
mod tests {
    use super::{
        check_client_sections, check_enroll_server, check_ip_allowed, parse_server_url,
        split_http_response, strip_verbatim_prefix, valid_interface_name, validate_cli_arg,
        validate_readable_path,
    };
    use std::path::PathBuf;

    #[test]
    fn client_configs_only() {
        let client: toml::Table = "[interface]\nname = \"dvpn0\"\n[[peer]]\npublic_key = \"x\"\n"
            .parse()
            .unwrap();
        assert!(check_client_sections(&client).is_ok());
        // The kill switch / DNS section is a client setting.
        let protected: toml::Table =
            "[interface]\n[protection]\nkill_switch = true\n[[peer]]\npublic_key = \"x\"\n"
                .parse()
                .unwrap();
        assert!(check_client_sections(&protected).is_ok());
        for section in [
            "enrollment",
            "audit",
            "security",
            "access_control",
            "connector",
        ] {
            let server: toml::Table = format!("[interface]\n[{}]\nx = 1\n", section)
                .parse()
                .unwrap();
            assert!(
                check_client_sections(&server).is_err(),
                "{section} must be refused"
            );
        }
    }

    #[test]
    fn unc_paths_refused() {
        assert!(strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\a.toml")).is_err());
        assert!(strip_verbatim_prefix(PathBuf::from(r"\\server\share\a.toml")).is_err());
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\C:\cfg\a.toml")).unwrap(),
            PathBuf::from(r"C:\cfg\a.toml")
        );
    }

    #[test]
    fn enroll_server_needs_https_or_explicit_opt_in() {
        assert!(check_enroll_server("https://vpn.example.com:8443", false).is_ok());
        assert!(check_enroll_server("HTTPS://vpn.example.com", false).is_ok());
        assert!(check_enroll_server("http://10.0.0.1:8443", false).is_err());
        assert!(check_enroll_server("http://10.0.0.1:8443", true).is_ok());
        assert!(check_enroll_server("vpn.example.com:8443", true).is_err());
        assert!(check_enroll_server("--insecure", true).is_err());
        assert!(check_enroll_server("https://a b", false).is_err());
        assert!(check_enroll_server("", false).is_err());
    }

    #[test]
    fn cli_args_cannot_become_flags() {
        assert!(validate_cli_arg("peer", "alice", 64).is_ok());
        assert!(validate_cli_arg("peer", "--config=/etc/shadow", 64).is_err());
        assert!(validate_cli_arg("peer", "a\nb", 64).is_err());
        assert!(validate_cli_arg("peer", &"x".repeat(65), 64).is_err());
    }

    #[test]
    fn ip_checks_unwrap_mapped_addresses() {
        assert!(check_ip_allowed("169.254.169.254".parse().unwrap(), false).is_err());
        assert!(check_ip_allowed("::ffff:169.254.169.254".parse().unwrap(), false).is_err());
        assert!(check_ip_allowed("fd00:ec2::254".parse().unwrap(), false).is_err());
        assert!(check_ip_allowed("0.0.0.0".parse().unwrap(), false).is_err());
        assert!(check_ip_allowed("10.1.2.3".parse().unwrap(), false).is_ok());
        assert!(check_ip_allowed("127.0.0.1".parse().unwrap(), true).is_ok());
        assert!(check_ip_allowed("::ffff:127.0.0.1".parse().unwrap(), true).is_ok());
        assert!(check_ip_allowed("10.1.2.3".parse().unwrap(), true).is_err());
    }

    #[test]
    fn server_url_parsing() {
        let u = parse_server_url("https://vpn.example.com:8443/enroll").unwrap();
        assert!(u.https && u.host == "vpn.example.com" && u.port == 8443);
        let u = parse_server_url("http://[fd00::1]:8080").unwrap();
        assert!(!u.https && u.host == "fd00::1" && u.port == 8080);
        assert_eq!(
            parse_server_url("https://vpn.example.com").unwrap().port,
            443
        );
        assert!(parse_server_url("vpn.example.com:8443").is_err());
        assert!(parse_server_url("https://user@evil.example:443").is_err());
        assert!(parse_server_url("https://a b").is_err());
    }

    #[test]
    fn http_response_split() {
        let (code, body) =
            split_http_response(b"HTTP/1.0 200 OK\r\nA: b\r\n\r\n{\"status\":\"ok\"}").unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, "{\"status\":\"ok\"}");
        assert!(split_http_response(b"garbage").is_err());
    }

    #[test]
    fn readable_path_extension_allowlist() {
        // M1: only allowed extensions may be read.
        assert!(validate_readable_path("C:/cfg/server.toml", &["toml"]).is_ok());
        assert!(validate_readable_path("/home/u/.ssh/id_rsa", &["toml"]).is_err());
        assert!(validate_readable_path("/etc/passwd", &["toml"]).is_err());
        assert!(validate_readable_path("audit.ndjson", &["toml"]).is_err());
    }

    #[test]
    fn accepts_legitimate_interface_names() {
        for ok in [
            "dvpn0",
            "wg0",
            "eth0",
            "tun-1",
            "my_iface",
            "A",
            &"x".repeat(32),
        ] {
            assert!(valid_interface_name(ok), "should accept {ok:?}");
        }
    }

    #[test]
    fn rejects_injection_and_malformed_names() {
        // The C5 exploit payload and other unsafe inputs must all be rejected.
        for bad in [
            "",
            "dvpn0'; Start-Process calc.exe; Write-Output 'x",
            "dvpn0'; calc.exe #",
            "name with spaces",
            "back`tick",
            "$(whoami)",
            "a/b",
            "..",
            "../etc",
            &"x".repeat(33),
        ] {
            assert!(!valid_interface_name(bad), "should reject {bad:?}");
        }
    }
}

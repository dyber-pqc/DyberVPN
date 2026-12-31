//! Enrollment API — lightweight HTTP endpoint for automated peer provisioning.
//!
//! Instead of running `dybervpn add-peer` manually for each client, the server
//! can expose an enrollment endpoint. Clients POST their public keys and receive
//! a complete configuration in response.
//!
//! Security: The enrollment endpoint is protected by a pre-shared enrollment token
//! (PSK). In production, this should be replaced with certificate-based auth or
//! LDAP/SAML/OIDC integration (Phase 3).
//!
//! Transport security (security audit BRK-3 / DESK-2, server side):
//! - With a PEM certificate chain and private key ([`EnrollmentTls`],
//!   `[enrollment] tls_cert` / `tls_key`) the API speaks HTTPS (rustls with
//!   the *ring* provider, TLS 1.2/1.3), matching the `dybervpn enroll` client.
//! - Without TLS it speaks plaintext HTTP, which [`check_transport_security`]
//!   allows only on a loopback address (e.g. behind a TLS-terminating reverse
//!   proxy) unless cleartext is explicitly allowed (`[enrollment] insecure =
//!   true` or `dybervpn up --insecure`).
//!
//! Hardening (security audit TUN-5/TUN-6):
//! - Request line and header lines are capped at 8 KiB, at most 64 headers,
//!   the body at 64 KiB, and each connection has an absolute 10 s deadline
//!   for the whole request (not per `read()`, and including the TLS
//!   handshake), plus write timeouts.
//! - Connections are served by at most 8 concurrent workers; excess
//!   connections get an immediate 503.
//! - The bearer token is compared in constant time and checked as soon as
//!   the `Authorization` header arrives, before any body is read. After 5
//!   failures in 60 s a source IP (IPv6: its /64) gets 429 for 5 minutes.
//! - Enrollment re-reads the current server config under a lock file
//!   (`<config>.lock`, see [`ConfigLock`]), rejects duplicate keys/names,
//!   revoked keys and requests that miss the PQ keys the server mode needs,
//!   enforces a quota, validates the resulting config with the protocol
//!   crate's parser, and replaces the file atomically.
//!
//! Usage:
//!   Server config:
//!     [enrollment]
//!     enabled = true
//!     listen = "0.0.0.0:8443"
//!     token = "your-secret-enrollment-token"
//!     tls_cert = "/etc/dybervpn/enroll-fullchain.pem"
//!     tls_key = "/etc/dybervpn/enroll-key.pem"
//!
//!   Client request:
//!     curl -X POST https://server:8443/enroll \
//!       -H "Authorization: Bearer your-secret-enrollment-token" \
//!       -H "Content-Type: application/json" \
//!       -d '{"name": "laptop", "public_key": "base64...", "pq_public_key": "base64..."}'

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dybervpn_protocol::types::{mldsa65, mlkem768};
use dybervpn_protocol::OperatingMode;
use serde::{Deserialize, Serialize};

// ─── Limits ─────────────────────────────────────────────────────────────────

/// Maximum length of the request line or of one header line (bytes).
const MAX_LINE_LEN: usize = 8 * 1024;
/// Maximum number of request headers.
const MAX_HEADERS: usize = 64;
/// Maximum request body. A real enrollment request is ~5 KB.
const MAX_BODY_LEN: usize = 64 * 1024;
/// Absolute deadline for receiving a whole request.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(10);
/// Timeout for each response write.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for the client to close after the response.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum bytes discarded after the response before closing.
const MAX_DRAIN: usize = MAX_BODY_LEN + MAX_HEADERS * MAX_LINE_LEN;
/// Maximum concurrently handled connections.
const MAX_CONCURRENT_CONNECTIONS: usize = 8;
/// Auth failures per source allowed within [`AUTH_FAIL_WINDOW`].
const AUTH_FAIL_LIMIT: u32 = 5;
/// Window in which auth failures are counted.
const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
/// How long a source is rejected with 429 after too many failures.
const AUTH_LOCKOUT: Duration = Duration::from_secs(300);
/// Upper bound on sources tracked by the auth-failure limiter.
const MAX_TRACKED_SOURCES: usize = 4096;
/// How long to wait for the config lock file.
const CONFIG_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// A lock file older than this is considered left behind by a crashed
/// process and is removed.
const CONFIG_LOCK_STALE_AFTER: Duration = Duration::from_secs(60);

/// Default maximum number of peers enrolled through the API that may be
/// present in the server config (see [`EnrollmentServer::set_max_enrollments`]).
pub const DEFAULT_MAX_ENROLLMENTS: usize = 1000;

/// Size of `dk_PKE` (384·k, k = 3) at the start of an ML-KEM-768
/// decapsulation key (FIPS 203 §7.1).
const MLKEM768_DK_PKE_SIZE: usize = 1152;

/// Placeholder line for the client's X25519 private key in the returned
/// client config template.
pub const X25519_PRIVATE_KEY_PLACEHOLDER: &str = "# private_key = \"YOUR_X25519_PRIVATE_KEY\"";
/// Placeholder line for the client's ML-KEM-768 private key (hybrid and
/// pq-only modes).
pub const MLKEM_PRIVATE_KEY_PLACEHOLDER: &str = "# pq_private_key = \"YOUR_MLKEM_PRIVATE_KEY\"";
/// Placeholder line for the client's ML-DSA-65 private key (pq-only mode).
pub const MLDSA_PRIVATE_KEY_PLACEHOLDER: &str = "# mldsa_private_key = \"YOUR_MLDSA_PRIVATE_KEY\"";

// ─── Wire types ─────────────────────────────────────────────────────────────

/// Enrollment request from client
#[derive(Debug, Deserialize)]
pub struct EnrollRequest {
    /// Client name (human-readable identifier)
    pub name: String,
    /// Client's X25519 public key (base64)
    pub public_key: String,
    /// Client's ML-KEM-768 public key (base64, required for hybrid/pq-only)
    #[serde(default)]
    pub pq_public_key: Option<String>,
    /// Client's ML-DSA-65 public key (base64, required for pq-only)
    #[serde(default)]
    pub mldsa_public_key: Option<String>,
}

/// Enrollment response to client
#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Whether enrollment succeeded
    pub success: bool,
    /// Assigned VPN IP address
    pub assigned_ip: String,
    /// Server's X25519 public key (base64)
    pub server_public_key: String,
    /// Server's ML-KEM-768 public key (base64)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_pq_public_key: Option<String>,
    /// Server's ML-DSA-65 public key (base64, pq-only mode)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_mldsa_public_key: Option<String>,
    /// Complete TOML client config
    pub client_config: String,
    /// Operating mode
    pub mode: String,
    /// Error message (if success=false)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Enrollment server configuration
#[derive(Clone)]
pub struct EnrollmentConfig {
    /// Listen address for the enrollment API
    pub listen_addr: SocketAddr,
    /// Pre-shared enrollment token
    pub token: String,
    /// Path to server config file (to append new peers)
    pub server_config_path: PathBuf,
    /// Server endpoint (IP:port) for client configs
    pub server_endpoint: String,
    /// Reload flag to signal the daemon to reload after enrollment
    pub reload_flag: Arc<AtomicBool>,
}

impl std::fmt::Debug for EnrollmentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the token (security audit H5).
        f.debug_struct("EnrollmentConfig")
            .field("listen_addr", &self.listen_addr)
            .field("token", &"<redacted>")
            .field("server_config_path", &self.server_config_path)
            .field("server_endpoint", &self.server_endpoint)
            .field("reload_flag", &self.reload_flag)
            .finish()
    }
}

// ─── Validation helpers ─────────────────────────────────────────────────────

/// Constant-time string equality, used for the enrollment bearer-token check
/// so an attacker cannot recover the token byte-by-byte via a timing side
/// channel (security audit M2). The length is allowed to leak (standard).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate an enrolled peer name.
///
/// The name is written verbatim into the server's TOML config, so it must not
/// contain characters that could break out of the generated `[[peer]]` block
/// (quotes, newlines). Restricting to a conservative allowlist closes the
/// enrollment config-injection vector (security audit C6).
fn is_valid_peer_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate that `s` is standard base64 decoding to exactly `expected_len`
/// bytes.
///
/// The raw string (not the decoded bytes) is what gets written into the TOML
/// config, so we first reject any character outside the base64 alphabet — this
/// keeps out TOML metacharacters (quotes, newlines) regardless of decoder
/// leniency — and then require the exact key length. Together these guarantee
/// a submitted key cannot inject additional config (security audit C6).
fn is_valid_b64_key(s: &str, expected_len: usize) -> bool {
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    matches!(dybervpn_protocol::b64::decode(s), Ok(bytes) if bytes.len() == expected_len)
}

/// Derive the ML-KEM-768 encapsulation (public) key from a decapsulation key.
///
/// FIPS 203 §7.1 lays the decapsulation key out as
/// `dk_PKE (1152) ‖ ek (1184) ‖ H(ek) (32) ‖ z (32)`, so the public key is
/// `dk[1152..2336]`. Taking the *last* 1184 bytes instead (the old code)
/// yields `ek[64..] ‖ H(ek) ‖ z` — a broken key that also leaks the secret
/// implicit-rejection seed `z` (security audit TUN-16).
///
/// Returns `None` unless `dk` is exactly 2400 bytes.
pub fn mlkem768_public_key_from_secret(dk: &[u8]) -> Option<Vec<u8>> {
    if dk.len() != mlkem768::SECRET_KEY_SIZE {
        return None;
    }
    Some(dk[MLKEM768_DK_PKE_SIZE..MLKEM768_DK_PKE_SIZE + mlkem768::PUBLIC_KEY_SIZE].to_vec())
}

/// Check that an ML-KEM public key belongs to a secret key with an
/// encapsulate/decapsulate round trip.
fn mlkem_pair_matches(pk: &[u8], sk: &[u8]) -> bool {
    let (Ok(pk), Ok(sk)) = (
        dybervpn_protocol::MlKemPublicKey::from_bytes(pk),
        dybervpn_protocol::MlKemSecretKey::from_bytes(sk),
    ) else {
        return false;
    };
    let backend = dybervpn_protocol::select_backend();
    match backend.mlkem_encaps(&pk) {
        Ok((ct, ss)) => {
            matches!(backend.mlkem_decaps(&sk, &ct), Ok(ss2) if ss2.as_bytes() == ss.as_bytes())
        }
        Err(_) => false,
    }
}

/// Check that an ML-DSA public key belongs to a secret key by signing and
/// verifying a test message.
fn mldsa_pair_matches(pk: &[u8], sk: &[u8]) -> bool {
    let (Ok(pk), Ok(sk)) = (
        dybervpn_protocol::MlDsaPublicKey::from_bytes(pk),
        dybervpn_protocol::MlDsaSecretKey::from_bytes(sk),
    ) else {
        return false;
    };
    let backend = dybervpn_protocol::select_backend();
    let msg = b"dybervpn enrollment: ML-DSA key consistency check";
    let ctx = dybervpn_protocol::mldsa_context::KEY_CHECK;
    match backend.mldsa_sign(&sk, msg, ctx) {
        Ok(sig) => matches!(backend.mldsa_verify(&pk, msg, ctx, &sig), Ok(true)),
        Err(_) => false,
    }
}

/// Find a `# mldsa_public_key = "<base64>"` comment (as printed by
/// `dybervpn genkey --mode pq-only`) in the `[interface]` section.
fn find_commented_mldsa_public_key(config_text: &str) -> Option<String> {
    let mut in_interface = false;
    for line in config_text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_interface = t == "[interface]";
            continue;
        }
        if !in_interface {
            continue;
        }
        let Some(comment) = t.strip_prefix('#') else {
            continue;
        };
        let Some((key, value)) = comment.split_once('=') else {
            continue;
        };
        if key.trim() != "mldsa_public_key" {
            continue;
        }
        let value = value.trim().trim_matches('"');
        if is_valid_b64_key(value, mldsa65::PUBLIC_KEY_SIZE) {
            return Some(value.to_string());
        }
    }
    None
}

/// Names already used in the server config: `name = "..."` fields and
/// `# Peer: <name> (...)` comments (written by `add-peer` and enrollment).
fn existing_peer_names(config_text: &str, config: &dybervpn_protocol::Config) -> Vec<String> {
    let mut names: Vec<String> = config.peer.iter().filter_map(|p| p.name.clone()).collect();
    for line in config_text.lines() {
        if let Some(rest) = line.trim().strip_prefix("# Peer:") {
            let name = rest.trim().split('(').next().unwrap_or("").trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// Number of peers in the config that were added through the enrollment API.
fn count_api_enrollments(config_text: &str) -> usize {
    config_text
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("# Peer:") && t.contains("(enrolled ")
        })
        .count()
}

/// Whether `key` is revoked or suspended in the CRL at `crl_path`.
///
/// A missing CRL file means nothing is revoked. An unreadable or
/// unparseable CRL is an error, so enrollment fails closed.
fn key_is_revoked(crl_path: &str, key: &[u8; 32]) -> Result<bool, String> {
    let path = Path::new(crl_path);
    if !path.exists() {
        return Ok(false);
    }
    let text = fs::read_to_string(path).map_err(|e| format!("read CRL {}: {}", crl_path, e))?;
    serde_json::from_str::<crate::revocation::RevocationList>(&text)
        .map_err(|e| format!("parse CRL {}: {}", crl_path, e))?;
    let engine = crate::revocation::RevocationEngine::new(crate::revocation::SecurityConfig {
        crl_path: Some(crl_path.to_string()),
        ..Default::default()
    });
    Ok(engine.is_revoked(key))
}

/// Simple CIDR parser (doesn't pull in full anyhow)
fn parse_cidr_simple(s: &str) -> Option<(IpAddr, u8)> {
    // Handle comma-separated (take first)
    let s = s.split(',').next()?.trim();
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 2 {
        return None;
    }
    let ip: IpAddr = parts[0].parse().ok()?;
    let prefix: u8 = parts[1].parse().ok()?;
    Some((ip, prefix))
}

/// Parse one IPv4 CIDR (a bare address counts as /32).
fn parse_v4_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let s = s.trim();
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim().parse().ok()?, p.trim().parse().ok()?),
        None => (s.parse().ok()?, 32),
    };
    (prefix <= 32).then_some((ip, prefix))
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix.min(32)))
    }
}

/// Pick the next free client address in the server's IPv4 subnet.
///
/// Returns `(client_ip, prefix, subnet_cidr)`. Addresses inside any peer's
/// `allowed_ips` range that is no wider than the VPN subnet are taken.
fn allocate_client_ip(
    config: &dybervpn_protocol::Config,
) -> Result<(Ipv4Addr, u8, String), (u16, String)> {
    let (server_ip, prefix) = parse_cidr_simple(&config.interface.address)
        .ok_or((500, "invalid server interface address".to_string()))?;
    let server_v4 = match server_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => {
            return Err((
                500,
                "only IPv4 server addresses are supported for enrollment".to_string(),
            ))
        }
    };
    if prefix > 32 {
        return Err((500, "invalid server address prefix".to_string()));
    }

    let mask = v4_mask(prefix);
    let server_bits = u32::from(server_v4);
    let network = server_bits & mask;
    let broadcast = network | !mask;

    let reserved: Vec<(u32, u32)> = config
        .peer
        .iter()
        .flat_map(|p| p.allowed_ips.split(','))
        .filter_map(parse_v4_cidr)
        .filter(|(_, p)| *p >= prefix)
        .map(|(ip, p)| (u32::from(ip) & v4_mask(p), v4_mask(p)))
        .collect();

    // Scan the last octet, starting after the server's own address.
    let base = server_bits & 0xFFFF_FF00;
    let server_last = server_bits & 0xFF;
    let candidates = (server_last + 1..=254).chain(1..server_last);
    for last in candidates {
        let cand = base | last;
        if cand == server_bits || cand & mask != network || cand == network || cand == broadcast {
            continue;
        }
        if reserved.iter().any(|(net, m)| cand & m == *net) {
            continue;
        }
        return Ok((
            Ipv4Addr::from(cand),
            prefix,
            format!("{}/{}", Ipv4Addr::from(network), prefix),
        ));
    }
    Err((507, "no free IPs".to_string()))
}

/// JSON error body `{"success":false,"error":msg}` (properly escaped).
fn error_body(msg: &str) -> String {
    serde_json::json!({ "success": false, "error": msg }).to_string()
}

/// Lock a mutex, recovering from poisoning (a panicked worker must not take
/// the whole enrollment API down).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── Config file locking and atomic replacement ─────────────────────────────

/// Path of the advisory lock file that serializes read-modify-write cycles of
/// a server config: `<config path>.lock` (e.g. `server.toml.lock`).
///
/// Every writer of the server config (the enrollment API, `dybervpn
/// add-peer`, `remove-peer`, ...) should hold it via [`ConfigLock::acquire`]
/// while it reads, modifies and replaces the file.
pub fn config_lock_path(config_path: &Path) -> PathBuf {
    let mut os = config_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Advisory cross-process lock on a server config file.
///
/// Acquired by creating [`config_lock_path`] with `create_new` (it contains
/// the holder's PID) and released by deleting it on drop. A lock file older
/// than 60 s is treated as left behind by a crashed process and removed.
#[derive(Debug)]
pub struct ConfigLock {
    path: PathBuf,
}

impl ConfigLock {
    /// Acquire the lock for `config_path`, retrying for up to `timeout`.
    pub fn acquire(config_path: &Path, timeout: Duration) -> io::Result<Self> {
        let path = config_lock_path(config_path);
        let start = Instant::now();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists || path.exists() => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > CONFIG_LOCK_STALE_AFTER);
                    if stale && fs::remove_file(&path).is_ok() {
                        tracing::warn!("Removed stale config lock {}", path.display());
                        continue;
                    }
                    if start.elapsed() >= timeout {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{} is held by another process", path.display()),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Atomically replace `path` with `contents`: write a temp file in the same
/// directory (mode 0600 on Unix), fsync it, rename it over `path`, and fsync
/// the directory. Readers see either the old or the new file, never a torn
/// one.
pub fn write_config_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    if let Err(e) = write_synced_and_rename(&opts, &tmp, path, contents) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(unix)]
    {
        if let Ok(d) = fs::File::open(&dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn write_synced_and_rename(
    opts: &OpenOptions,
    tmp: &Path,
    path: &Path,
    contents: &[u8],
) -> io::Result<()> {
    let mut f = opts.open(tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)
}

// ─── Auth-failure rate limiting ─────────────────────────────────────────────

/// Key for rate limiting: IPv4 address, or the /64 of an IPv6 address (one
/// host usually controls a whole /64).
fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

#[derive(Debug)]
struct FailureWindow {
    window_start: Instant,
    failures: u32,
    locked_until: Option<Instant>,
}

/// Per-source auth-failure counter: after [`AUTH_FAIL_LIMIT`] failures within
/// [`AUTH_FAIL_WINDOW`] the source is locked out for [`AUTH_LOCKOUT`].
#[derive(Debug, Default)]
struct AuthLimiter {
    entries: HashMap<IpAddr, FailureWindow>,
}

impl AuthLimiter {
    /// Remaining lockout for `ip`, if it is locked out.
    fn locked_for(&mut self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let entry = self.entries.get_mut(&limiter_key(ip))?;
        match entry.locked_until {
            Some(until) if until > now => Some(until - now),
            Some(_) => {
                entry.locked_until = None;
                entry.failures = 0;
                None
            }
            None => None,
        }
    }

    /// Record a failure. Returns true if this failure started a lockout.
    fn record_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = limiter_key(ip);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_TRACKED_SOURCES {
            self.prune(now);
            if self.entries.len() >= MAX_TRACKED_SOURCES {
                tracing::warn!("Enrollment auth limiter table full; not tracking {}", key);
                return false;
            }
        }
        let e = self.entries.entry(key).or_insert(FailureWindow {
            window_start: now,
            failures: 0,
            locked_until: None,
        });
        if now.saturating_duration_since(e.window_start) > AUTH_FAIL_WINDOW {
            e.window_start = now;
            e.failures = 0;
        }
        e.failures += 1;
        if e.failures >= AUTH_FAIL_LIMIT {
            e.locked_until = Some(now + AUTH_LOCKOUT);
            e.failures = 0;
            e.window_start = now;
            return true;
        }
        false
    }

    /// Forget past failures of a source that just authenticated.
    fn record_success(&mut self, ip: IpAddr) {
        let key = limiter_key(ip);
        if self
            .entries
            .get(&key)
            .is_some_and(|e| e.locked_until.is_none())
        {
            self.entries.remove(&key);
        }
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, e| {
            e.locked_until.is_some_and(|u| u > now)
                || now.saturating_duration_since(e.window_start) <= AUTH_FAIL_WINDOW
        });
    }
}

// ─── HTTP plumbing ──────────────────────────────────────────────────────────

/// Server limits (overridable in tests).
#[derive(Debug, Clone, Copy)]
struct Limits {
    deadline: Duration,
    max_concurrent: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            deadline: CONNECTION_DEADLINE,
            max_concurrent: MAX_CONCURRENT_CONNECTIONS,
        }
    }
}

/// A socket enforcing an absolute deadline across all reads (a per-`read()`
/// timeout lets a slowloris client trickle bytes forever). TLS reads go
/// through it too, so the deadline covers the handshake.
struct DeadlineSocket {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// One client connection: plaintext HTTP, or HTTPS.
enum Transport {
    Plain(DeadlineSocket),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, DeadlineSocket>>),
}

impl Transport {
    fn socket_mut(&mut self) -> &mut DeadlineSocket {
        match self {
            Transport::Plain(s) => s,
            Transport::Tls(t) => &mut t.sock,
        }
    }

    /// End the response: TLS `close_notify`, then a TCP half-close.
    fn finish(&mut self) {
        if let Transport::Tls(t) = self {
            t.conn.send_close_notify();
            let _ = t.flush();
        }
        let _ = self.socket_mut().stream.shutdown(Shutdown::Write);
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(s) => s.read(buf),
            Transport::Tls(t) => t.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(s) => s.write(buf),
            Transport::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Plain(s) => s.flush(),
            Transport::Tls(t) => t.flush(),
        }
    }
}

// ─── TLS ────────────────────────────────────────────────────────────────────

/// Largest certificate-chain or private-key PEM file accepted.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// TLS server identity of the enrollment API: a certificate chain and its
/// private key, both PEM.
#[derive(Clone)]
pub struct EnrollmentTls {
    config: Arc<rustls::ServerConfig>,
}

impl std::fmt::Debug for EnrollmentTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrollmentTls { .. }")
    }
}

impl EnrollmentTls {
    /// Build from PEM data: `cert_chain_pem` holds the server certificate
    /// first, then any intermediates; `private_key_pem` its key (PKCS#8,
    /// PKCS#1 or SEC1). Fails if the key does not match the certificate.
    pub fn from_pem(cert_chain_pem: &[u8], private_key_pem: &[u8]) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let certs = CertificateDer::pem_slice_iter(cert_chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid PEM in the certificate chain: {:?}", e))?;
        if certs.is_empty() {
            return Err(
                "no PEM certificate (-----BEGIN CERTIFICATE-----) in the certificate chain"
                    .to_string(),
            );
        }
        let key = PrivateKeyDer::from_pem_slice(private_key_pem)
            .map_err(|e| format!("no usable PEM private key: {:?}", e))?;

        // The same provider as the `dybervpn enroll` client: *ring* is
        // deprecated upstream only because it lacks the hybrid X25519MLKEM768
        // key exchange, and the aws-lc-rs provider that has it breaks the
        // musl / aarch64 cross builds. The channel carries the bearer token
        // and public keys (client private keys never leave the client).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol versions: {}", e))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("the certificate and private key cannot be used: {}", e))?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Load the certificate chain and private key from PEM files.
    pub fn from_pem_files(cert_chain: &Path, private_key: &Path) -> Result<Self, String> {
        let certs = read_pem_file(cert_chain)?;
        let key = read_pem_file(private_key)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(private_key) {
                if meta.permissions().mode() & 0o077 != 0 {
                    tracing::warn!(
                        "Enrollment TLS private key {} is readable by other users; \
                         chmod 600 it",
                        private_key.display()
                    );
                }
            }
        }
        Self::from_pem(&certs, &key).map_err(|e| {
            format!(
                "{} / {}: {}",
                cert_chain.display(),
                private_key.display(),
                e
            )
        })
    }
}

fn read_pem_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_PEM_FILE_BYTES + 1).read_to_end(&mut data))
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    if data.len() as u64 > MAX_PEM_FILE_BYTES {
        return Err(format!("{} is too large for a PEM file", path.display()));
    }
    Ok(data)
}

/// Whether `ip` is a loopback address (including `::ffff:127.0.0.0/104`).
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    }
}

/// Refuse plaintext HTTP on anything but a loopback address unless the
/// operator allowed it explicitly: the bearer token and the issued configs
/// would cross the network unencrypted (BRK-3 / DESK-2).
pub fn check_transport_security(
    listen: SocketAddr,
    tls: bool,
    allow_insecure: bool,
) -> Result<(), String> {
    if tls || allow_insecure || is_loopback(listen.ip()) {
        return Ok(());
    }
    Err(format!(
        "refusing to serve the enrollment API over plaintext HTTP on {}: the token and the \
         issued configs would be sent in the clear. Set tls_cert and tls_key (PEM) in \
         [enrollment], or listen on a loopback address behind a TLS-terminating reverse \
         proxy, or allow cleartext explicitly with `insecure = true` in [enrollment] (or \
         `dybervpn up --insecure`)",
        listen
    ))
}

/// Why reading a request stopped.
#[derive(Debug)]
enum ReqError {
    /// Send this status and message, then close.
    Respond(u16, String),
    /// Close without a response.
    Close(String),
}

impl From<io::Error> for ReqError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                ReqError::Respond(408, "request timeout".to_string())
            }
            io::ErrorKind::UnexpectedEof => ReqError::Close("client closed connection".to_string()),
            _ => ReqError::Close(e.to_string()),
        }
    }
}

/// Read one CRLF/LF-terminated line of at most `max` bytes (excluding the
/// terminator). A longer line yields `too_long_status`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max: usize,
    too_long_status: u16,
) -> Result<String, ReqError> {
    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let n = reader.by_ref().take(limit).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Err(ReqError::Close("connection closed".to_string()));
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > max {
            return Err(ReqError::Respond(
                too_long_status,
                format!("line too long (max {} bytes)", max),
            ));
        }
        return Err(ReqError::Close("connection closed mid-line".to_string()));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| ReqError::Respond(400, "request is not valid UTF-8".into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Enroll,
    Status,
    Health,
    NotFound,
    MethodNotAllowed,
}

impl Route {
    fn needs_auth(self) -> bool {
        matches!(self, Route::Enroll | Route::Status)
    }
}

fn parse_request_line(line: &str) -> Result<Route, ReqError> {
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReqError::Respond(400, "malformed request line".into()));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(ReqError::Respond(400, "unsupported HTTP version".into()));
    }
    let path = target.split('?').next().unwrap_or(target);
    Ok(match (method, path) {
        ("POST", "/enroll") => Route::Enroll,
        ("GET", "/status") => Route::Status,
        ("GET", "/health") => Route::Health,
        (_, "/enroll" | "/status" | "/health") => Route::MethodNotAllowed,
        _ => Route::NotFound,
    })
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

/// Write a complete HTTP response.
fn write_response<W: Write>(
    stream: &mut W,
    status: u16,
    body: &str,
    retry_after: Option<u64>,
) -> io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        status,
        status_text(status),
        body.len(),
    );
    if let Some(secs) = retry_after {
        response.push_str(&format!("Retry-After: {}\r\n", secs));
    }
    response.push_str("\r\n");
    response.push_str(body);
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

/// Reject a connection straight from the accept loop, without reading the
/// request and without blocking. A TLS listener just closes it: a plaintext
/// answer would only confuse a TLS client.
fn reject_fast(mut stream: TcpStream, tls: bool, status: u16, msg: &str, retry_after: Option<u64>) {
    if tls {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = write_response(&mut stream, status, &error_body(msg), retry_after);
    let _ = stream.shutdown(Shutdown::Write);
    // Discard request bytes that already arrived (without blocking), so that
    // closing with unread data doesn't reset the connection under our reply.
    if stream.set_nonblocking(true).is_ok() {
        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            match stream.read(&mut buf) {
                Ok(n) if n > 0 => continue,
                _ => break,
            }
        }
    }
}

/// Decrements the active-connection counter when a worker ends (even by
/// panic).
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

// ─── Enrollment server ──────────────────────────────────────────────────────

/// Enrollment server — runs in a separate thread
pub struct EnrollmentServer {
    config: EnrollmentConfig,
    shutdown: Arc<AtomicBool>,
    /// Names enrolled since process start (reported by `/status`).
    enrolled_names: Arc<Mutex<Vec<String>>>,
    /// Structured audit logger (disabled by default; set via `set_audit`).
    audit: crate::audit::AuditLogger,
    /// The server's ML-DSA-65 public key (base64), needed for pq-only mode.
    server_mldsa_public_key: Option<String>,
    /// Maximum number of API-enrolled peers in the server config.
    max_enrollments: usize,
    limits: Limits,
    /// HTTPS identity; `None` serves plaintext HTTP
    tls: Option<EnrollmentTls>,
    /// Serve plaintext HTTP on a non-loopback address
    allow_insecure: bool,
}

impl EnrollmentServer {
    /// Create a new enrollment server
    pub fn new(config: EnrollmentConfig, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            config,
            shutdown,
            enrolled_names: Arc::new(Mutex::new(Vec::new())),
            audit: crate::audit::AuditLogger::disabled(),
            server_mldsa_public_key: None,
            max_enrollments: DEFAULT_MAX_ENROLLMENTS,
            limits: Limits::default(),
            tls: None,
            allow_insecure: false,
        }
    }

    /// Serve HTTPS with this certificate chain and key (`None`: plaintext
    /// HTTP, see [`check_transport_security`]).
    pub fn set_tls(&mut self, tls: Option<EnrollmentTls>) {
        self.tls = tls;
    }

    /// Allow plaintext HTTP on a non-loopback listen address. The token and
    /// the issued configs then cross the network unencrypted.
    pub fn set_allow_insecure(&mut self, allow: bool) {
        self.allow_insecure = allow;
    }

    /// Attach an audit logger so enrollment decisions are recorded (M5).
    pub fn set_audit(&mut self, audit: crate::audit::AuditLogger) {
        self.audit = audit;
    }

    /// Set the server's ML-DSA-65 public key (base64).
    ///
    /// Required to enroll clients when the server runs in pq-only mode: it is
    /// written into the client config as the peer's `mldsa_public_key`. The
    /// key is checked against the server's `mldsa_private_key` (sign/verify)
    /// on every enrollment. If unset, the server falls back to a
    /// `# mldsa_public_key = "..."` comment in the config's `[interface]`
    /// section (as printed by `dybervpn genkey`); if neither is present,
    /// pq-only enrollment is refused.
    pub fn set_server_mldsa_public_key(&mut self, key: Option<String>) {
        self.server_mldsa_public_key = key;
    }

    /// Set the maximum number of peers enrolled through this API that may be
    /// present in the server config (default [`DEFAULT_MAX_ENROLLMENTS`]).
    pub fn set_max_enrollments(&mut self, max: usize) {
        self.max_enrollments = max;
    }

    #[cfg(test)]
    fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Run the enrollment server (blocking — call from a dedicated thread).
    /// Errors that stop it from starting are logged; see [`Self::try_run`].
    pub fn run(&mut self) {
        if let Err(e) = self.try_run() {
            tracing::error!("Enrollment API not started: {}", e);
        }
    }

    /// Run the enrollment server until the shutdown flag is set (blocking).
    ///
    /// Fails without binding if the server would speak plaintext HTTP on a
    /// non-loopback address without [`Self::set_allow_insecure`], or if the
    /// listen address cannot be bound.
    pub fn try_run(&mut self) -> Result<(), String> {
        let addr = self.config.listen_addr;
        check_transport_security(addr, self.tls.is_some(), self.allow_insecure)?;
        let listener = TcpListener::bind(addr)
            .map_err(|e| format!("cannot bind the enrollment API to {}: {}", addr, e))?;
        if self.tls.is_some() {
            tracing::info!("Enrollment API listening on https://{}", addr);
        } else if is_loopback(addr.ip()) {
            tracing::info!(
                "Enrollment API listening on http://{} (plaintext, loopback only)",
                addr
            );
        } else {
            tracing::warn!(
                "Enrollment API listening on http://{} over PLAINTEXT HTTP (insecure = true): \
                 the token and issued configs are sent in the clear",
                addr
            );
        }

        // Non-blocking so we can check the shutdown flag
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot set a non-blocking listener: {}", e))?;

        if self.config.token.is_empty() {
            tracing::error!("Enrollment token is empty — all authenticated requests will fail");
        } else if self.config.token.len() < 16 {
            tracing::warn!(
                "Enrollment token is shorter than 16 characters; use a long random token"
            );
        }

        let inner = Arc::new(Inner {
            config: self.config.clone(),
            audit: self.audit.clone(),
            enrolled_names: Arc::clone(&self.enrolled_names),
            server_mldsa_public_key: self.server_mldsa_public_key.clone(),
            max_enrollments: self.max_enrollments,
            limits: self.limits,
            limiter: Mutex::new(AuthLimiter::default()),
            config_mutex: Mutex::new(()),
            tls: self.tls.clone(),
        });
        let tls = inner.tls.is_some();
        let active = Arc::new(AtomicUsize::new(0));

        while !self.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, addr)) => {
                    tracing::debug!("Enrollment connection from {}", addr);

                    // Locked-out sources are rejected before any parsing.
                    let locked = lock(&inner.limiter).locked_for(addr.ip(), Instant::now());
                    if let Some(remaining) = locked {
                        reject_fast(
                            stream,
                            tls,
                            429,
                            "too many failed authentication attempts",
                            Some(remaining.as_secs().max(1)),
                        );
                        continue;
                    }

                    // Bounded worker pool: excess connections get 503 now.
                    if active.load(Ordering::Acquire) >= inner.limits.max_concurrent {
                        tracing::warn!("Enrollment API busy; rejecting connection from {}", addr);
                        reject_fast(stream, tls, 503, "server busy, retry later", Some(1));
                        continue;
                    }
                    active.fetch_add(1, Ordering::AcqRel);
                    let guard = ActiveGuard(Arc::clone(&active));
                    let worker_inner = Arc::clone(&inner);
                    let spawned = std::thread::Builder::new()
                        .name("dvpn-enroll".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            worker_inner.handle_connection(stream, addr);
                        });
                    if let Err(e) = spawned {
                        // The closure (and with it the guard and the stream)
                        // has been dropped.
                        tracing::warn!("Enrollment API: cannot spawn worker: {}", e);
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    tracing::warn!("Enrollment accept error: {}", e);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }

        tracing::info!("Enrollment API shutting down");
        Ok(())
    }
}

/// State shared by the enrollment workers.
struct Inner {
    config: EnrollmentConfig,
    audit: crate::audit::AuditLogger,
    enrolled_names: Arc<Mutex<Vec<String>>>,
    server_mldsa_public_key: Option<String>,
    max_enrollments: usize,
    limits: Limits,
    limiter: Mutex<AuthLimiter>,
    /// Serializes config modifications within this process (the lock file
    /// serializes them across processes).
    config_mutex: Mutex<()>,
    /// HTTPS identity; `None` serves plaintext HTTP
    tls: Option<EnrollmentTls>,
}

/// Parameters of the client config template.
struct ClientTemplate<'a> {
    name: &'a str,
    endpoint: &'a str,
    client_ip: Ipv4Addr,
    prefix: u8,
    subnet: &'a str,
    mode: OperatingMode,
    server_public_key: &'a str,
    server_pq_public_key: Option<&'a str>,
    server_mldsa_public_key: Option<&'a str>,
}

/// Mode name as used in config files (serde form, e.g. "pqonly").
fn mode_name(mode: OperatingMode) -> String {
    format!("{:?}", mode).to_lowercase()
}

/// Build the client config returned to the enrolling client.
///
/// The client fills in the commented private-key placeholder lines
/// ([`X25519_PRIVATE_KEY_PLACEHOLDER`], [`MLKEM_PRIVATE_KEY_PLACEHOLDER`],
/// [`MLDSA_PRIVATE_KEY_PLACEHOLDER`]).
fn build_client_config(t: &ClientTemplate<'_>) -> String {
    let mut c = format!(
        "# DyberVPN Client Configuration — {}\n\
         # Enrolled: {}\n\
         # Server: {}\n\n\
         [interface]\n\
         name = \"dvpn0\"\n\
         address = \"{}/{}\"\n\
         mode = \"{}\"\n\
         # IMPORTANT: Add your private keys below\n\
         {}\n",
        t.name,
        chrono::Utc::now().to_rfc3339(),
        t.endpoint,
        t.client_ip,
        t.prefix,
        mode_name(t.mode),
        X25519_PRIVATE_KEY_PLACEHOLDER,
    );
    if t.mode.uses_pq_kex() {
        c.push_str(MLKEM_PRIVATE_KEY_PLACEHOLDER);
        c.push('\n');
    }
    if t.mode.uses_pq_auth() {
        c.push_str(MLDSA_PRIVATE_KEY_PLACEHOLDER);
        c.push('\n');
    }

    c.push_str(&format!(
        "\n[[peer]]\npublic_key = \"{}\"\n",
        t.server_public_key
    ));
    if let Some(pq) = t.server_pq_public_key {
        c.push_str(&format!("pq_public_key = \"{}\"\n", pq));
    }
    if let Some(mldsa) = t.server_mldsa_public_key {
        c.push_str(&format!("mldsa_public_key = \"{}\"\n", mldsa));
    }
    c.push_str(&format!(
        "allowed_ips = \"{}\"\nendpoint = \"{}\"\npersistent_keepalive = 25\n",
        t.subnet, t.endpoint,
    ));
    c
}

/// Check that a client template becomes a valid config once the client has
/// filled in its private keys (using dummy keys of the right sizes).
fn check_client_template(template: &str, mode: OperatingMode) -> Result<(), String> {
    let mut filled = template.replace(
        X25519_PRIVATE_KEY_PLACEHOLDER,
        &format!(
            "private_key = \"{}\"",
            dybervpn_protocol::b64::encode([0x11u8; 32])
        ),
    );
    if mode.uses_pq_kex() {
        filled = filled.replace(
            MLKEM_PRIVATE_KEY_PLACEHOLDER,
            &format!(
                "pq_private_key = \"{}\"",
                dybervpn_protocol::b64::encode(vec![0u8; mlkem768::SECRET_KEY_SIZE])
            ),
        );
    }
    if mode.uses_pq_auth() {
        filled = filled.replace(
            MLDSA_PRIVATE_KEY_PLACEHOLDER,
            &format!(
                "mldsa_private_key = \"{}\"",
                dybervpn_protocol::b64::encode(vec![0u8; mldsa65::SECRET_KEY_SIZE])
            ),
        );
    }
    dybervpn_protocol::Config::from_str(&filled)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

impl Inner {
    /// Handle a single HTTP connection (worker thread).
    fn handle_connection(&self, stream: TcpStream, addr: SocketAddr) {
        // An accepted socket may inherit non-blocking mode (Windows).
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        if let Err(e) = stream.set_write_timeout(Some(WRITE_TIMEOUT)) {
            tracing::warn!("Enrollment: set write timeout for {}: {}", addr, e);
            return;
        }
        let deadline = Instant::now() + self.limits.deadline;
        let socket = DeadlineSocket { stream, deadline };
        let transport = match &self.tls {
            None => Transport::Plain(socket),
            Some(tls) => match rustls::ServerConnection::new(Arc::clone(&tls.config)) {
                Ok(conn) => Transport::Tls(Box::new(rustls::StreamOwned::new(conn, socket))),
                Err(e) => {
                    tracing::warn!("Enrollment: TLS setup for {}: {}", addr, e);
                    return;
                }
            },
        };
        // The TLS handshake runs on the first read, under the deadline.
        let mut reader = BufReader::new(transport);

        let (status, body, retry_after) = match self.read_request(&mut reader, addr) {
            Ok((route, body)) => {
                let (status, body) = self.dispatch(route, &body, addr);
                (status, body, None)
            }
            Err(ReqError::Respond(status, msg)) => {
                tracing::debug!(
                    "Enrollment request from {} rejected: {} {}",
                    addr,
                    status,
                    msg
                );
                let retry = (status == 429).then_some(AUTH_LOCKOUT.as_secs());
                (status, error_body(&msg), retry)
            }
            Err(ReqError::Close(reason)) => {
                tracing::debug!("Enrollment connection from {} closed: {}", addr, reason);
                return;
            }
        };

        if let Err(e) = write_response(reader.get_mut(), status, &body, retry_after) {
            tracing::debug!("Enrollment: write response to {}: {}", addr, e);
        }

        // Half-close, then discard whatever the client still sends (bounded
        // in time and size) so the close doesn't reset the reply.
        reader.get_mut().finish();
        let drain_deadline = deadline.min(Instant::now() + DRAIN_TIMEOUT);
        reader.get_mut().socket_mut().deadline = drain_deadline;
        let mut sink = [0u8; 4096];
        let mut drained = 0usize;
        while drained < MAX_DRAIN {
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }

    fn token_matches(&self, header_value: &str) -> bool {
        if self.config.token.is_empty() {
            return false;
        }
        let expected = format!("Bearer {}", self.config.token);
        constant_time_eq(header_value, &expected)
    }

    /// Record and audit a failed authentication; returns the 401 to send.
    fn auth_failure(&self, addr: SocketAddr, route: Route) -> ReqError {
        let locked = lock(&self.limiter).record_failure(addr.ip(), Instant::now());
        tracing::warn!("Enrollment auth failed from {} ({:?})", addr, route);
        if locked {
            tracing::warn!(
                "Enrollment: {} exceeded {} auth failures in {:?}; locked out for {:?}",
                limiter_key(addr.ip()),
                AUTH_FAIL_LIMIT,
                AUTH_FAIL_WINDOW,
                AUTH_LOCKOUT
            );
        }
        self.audit.log_enrollment(
            "<unauthenticated>",
            addr.ip(),
            crate::audit::EventType::EnrollmentDenied,
            crate::audit::EventOutcome::Denied,
            "invalid enrollment token",
        );
        ReqError::Respond(401, "unauthorized".to_string())
    }

    /// Read and authenticate a request. Returns the route and the body
    /// (empty except for POST /enroll).
    fn read_request<R: BufRead>(
        &self,
        reader: &mut R,
        addr: SocketAddr,
    ) -> Result<(Route, Vec<u8>), ReqError> {
        // A connection accepted just before its source got locked out.
        if lock(&self.limiter)
            .locked_for(addr.ip(), Instant::now())
            .is_some()
        {
            return Err(ReqError::Respond(
                429,
                "too many failed authentication attempts".into(),
            ));
        }

        let request_line = read_line_bounded(reader, MAX_LINE_LEN, 414)?;
        let route = parse_request_line(&request_line)?;
        let needs_auth = route.needs_auth();

        let mut content_length: Option<usize> = None;
        let mut authorized = false;
        let mut header_count = 0usize;
        loop {
            let line = read_line_bounded(reader, MAX_LINE_LEN, 431)?;
            if line.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADERS {
                return Err(ReqError::Respond(
                    431,
                    format!("too many headers (max {})", MAX_HEADERS),
                ));
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(ReqError::Respond(
                    400,
                    "folded header lines are not supported".into(),
                ));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| ReqError::Respond(400, "malformed header".into()))?;
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    if content_length.is_some() {
                        return Err(ReqError::Respond(400, "duplicate Content-Length".into()));
                    }
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ReqError::Respond(400, "invalid content length".into()));
                    }
                    content_length = Some(value.parse().unwrap_or(usize::MAX));
                }
                "transfer-encoding" => {
                    return Err(ReqError::Respond(
                        501,
                        "Transfer-Encoding is not supported; send Content-Length".into(),
                    ));
                }
                // Check the token as soon as it arrives (TUN-5).
                "authorization" if needs_auth => {
                    if authorized {
                        return Err(ReqError::Respond(
                            400,
                            "duplicate Authorization header".into(),
                        ));
                    }
                    if !self.token_matches(value) {
                        return Err(self.auth_failure(addr, route));
                    }
                    authorized = true;
                }
                _ => {}
            }
        }

        if needs_auth {
            if !authorized {
                return Err(self.auth_failure(addr, route));
            }
            lock(&self.limiter).record_success(addr.ip());
        }

        let mut body = Vec::new();
        if route == Route::Enroll {
            let len = content_length
                .ok_or_else(|| ReqError::Respond(411, "Content-Length required".into()))?;
            if len == 0 {
                return Err(ReqError::Respond(400, "invalid content length".into()));
            }
            if len > MAX_BODY_LEN {
                return Err(ReqError::Respond(
                    413,
                    format!("request body too large (max {} bytes)", MAX_BODY_LEN),
                ));
            }
            body = vec![0u8; len];
            reader.read_exact(&mut body)?;
        }
        Ok((route, body))
    }

    fn dispatch(&self, route: Route, body: &[u8], addr: SocketAddr) -> (u16, String) {
        match route {
            Route::Health => (200, r#"{"status":"ok"}"#.to_string()),
            Route::Status => {
                let names = lock(&self.enrolled_names).clone();
                let status = serde_json::json!({
                    "enrolled_peers": names.len(),
                    "peer_names": names,
                });
                (200, status.to_string())
            }
            Route::Enroll => self.handle_enroll(body, addr),
            Route::NotFound => (404, r#"{"error":"not found"}"#.to_string()),
            Route::MethodNotAllowed => (405, r#"{"error":"method not allowed"}"#.to_string()),
        }
    }

    /// Handle POST /enroll (already authenticated).
    fn handle_enroll(&self, body: &[u8], addr: SocketAddr) -> (u16, String) {
        let request: EnrollRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return (400, error_body(&format!("invalid JSON: {}", e))),
        };

        match self.enroll(&request, addr) {
            Ok(response) => match serde_json::to_string_pretty(&response) {
                Ok(json) => (200, json),
                Err(e) => (500, error_body(&format!("serialize: {}", e))),
            },
            Err((status, msg)) => {
                tracing::warn!("Enrollment from {} refused ({}): {}", addr, status, msg);
                let name = if is_valid_peer_name(&request.name) {
                    request.name.as_str()
                } else {
                    "<invalid>"
                };
                self.audit.log_enrollment(
                    name,
                    addr.ip(),
                    crate::audit::EventType::EnrollmentDenied,
                    crate::audit::EventOutcome::Denied,
                    &msg,
                );
                (status, error_body(&msg))
            }
        }
    }

    /// The server's ML-DSA public key for pq-only client configs, checked
    /// against the server's ML-DSA private key.
    fn server_mldsa_public_key(
        &self,
        config: &dybervpn_protocol::Config,
        config_text: &str,
    ) -> Result<String, (u16, String)> {
        let (source, pk_b64) = match (
            &self.server_mldsa_public_key,
            find_commented_mldsa_public_key(config_text),
        ) {
            (Some(k), _) => ("configured", k.clone()),
            (None, Some(k)) => ("[interface] comment", k),
            (None, None) => {
                return Err((
                    500,
                    "pq-only enrollment unavailable: the server's ML-DSA public key is not \
                     configured on the enrollment server"
                        .to_string(),
                ))
            }
        };
        if !is_valid_b64_key(&pk_b64, mldsa65::PUBLIC_KEY_SIZE) {
            return Err((
                500,
                format!("server ML-DSA public key ({}) is malformed", source),
            ));
        }
        let sk = config
            .interface
            .mldsa_private_key
            .as_deref()
            .and_then(|k| dybervpn_protocol::b64::decode(k).ok())
            .ok_or((500, "server has no valid mldsa_private_key".to_string()))?;
        let pk = dybervpn_protocol::b64::decode(&pk_b64).unwrap_or_default();
        if !mldsa_pair_matches(&pk, &sk) {
            return Err((
                500,
                format!(
                    "server ML-DSA public key ({}) does not match the server's mldsa_private_key",
                    source
                ),
            ));
        }
        Ok(pk_b64)
    }

    /// Validate an enrollment and append the peer to the server config.
    fn enroll(
        &self,
        request: &EnrollRequest,
        addr: SocketAddr,
    ) -> Result<EnrollResponse, (u16, String)> {
        let bad = |msg: &str| (400u16, msg.to_string());

        // Validate — strict, because these fields are written into the server's
        // TOML config below. Without this, a token holder could inject
        // arbitrary config (e.g. allowed_ips = "0.0.0.0/0", extra [[peer]]
        // blocks, or a relocated crl_path) via crafted name/key values
        // (security audit C6).
        if !is_valid_peer_name(&request.name) {
            return Err(bad("name must be 1-64 chars of [A-Za-z0-9._-]"));
        }
        let client_key: [u8; 32] = if is_valid_b64_key(&request.public_key, 32) {
            dybervpn_protocol::b64::decode(&request.public_key)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| bad("public_key must be base64 of 32 bytes"))?
        } else {
            return Err(bad("public_key must be base64 of 32 bytes"));
        };
        if client_key == [0u8; 32] {
            return Err(bad("public_key must not be all zeros"));
        }
        if let Some(ref pq) = request.pq_public_key {
            if !is_valid_b64_key(pq, mlkem768::PUBLIC_KEY_SIZE) {
                return Err(bad(
                    "pq_public_key must be base64 of a 1184-byte ML-KEM key",
                ));
            }
        }
        if let Some(ref md) = request.mldsa_public_key {
            if !is_valid_b64_key(md, mldsa65::PUBLIC_KEY_SIZE) {
                return Err(bad(
                    "mldsa_public_key must be base64 of a 1952-byte ML-DSA key",
                ));
            }
        }
        // A key published in the project's git history (CICD-5) would also
        // make the server config unloadable on the next reload or restart.
        let pq = request
            .pq_public_key
            .as_deref()
            .and_then(|k| dybervpn_protocol::b64::decode(k).ok());
        let md = request
            .mldsa_public_key
            .as_deref()
            .and_then(|k| dybervpn_protocol::b64::decode(k).ok());
        crate::leaked_keys::check_peer_keys(
            "enrolling client",
            &client_key,
            pq.as_deref(),
            md.as_deref(),
        )
        .map_err(|e| bad(&e))?;

        tracing::info!("Enrollment request: name='{}' from {}", request.name, addr);

        // Serialize the read-modify-write of the config: in-process mutex,
        // plus the lock file shared with the CLI (TUN-6).
        let _serial = lock(&self.config_mutex);
        let config_path = &self.config.server_config_path;
        let file_lock = ConfigLock::acquire(config_path, CONFIG_LOCK_TIMEOUT)
            .map_err(|e| (503u16, format!("server config is busy: {}", e)))?;

        // Work from the CURRENT config on disk, not from process-start state.
        let current = fs::read_to_string(config_path)
            .map_err(|e| (500u16, format!("cannot read server config: {}", e)))?;
        let server_config = dybervpn_protocol::Config::from_str(&current)
            .map_err(|e| (500u16, format!("server config is invalid: {}", e)))?;
        let mode = server_config.interface.mode;

        // The keys the server's mode requires (TUN-6).
        if mode.uses_pq_kex() && request.pq_public_key.is_none() {
            return Err(bad(&format!(
                "pq_public_key (ML-KEM-768) is required: server mode is {}",
                mode_name(mode)
            )));
        }
        if mode.uses_pq_auth() && request.mldsa_public_key.is_none() {
            return Err(bad(
                "mldsa_public_key (ML-DSA-65) is required: server mode is pqonly",
            ));
        }

        // Server public keys for the client config. Refuse rather than emit
        // a client config that cannot work.
        let server_priv = dybervpn_protocol::b64::decode(&server_config.interface.private_key)
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or((500u16, "invalid server private key".to_string()))?;
        let mut sk_arr = [0u8; 32];
        sk_arr.copy_from_slice(&server_priv);
        let server_secret = x25519_dalek::StaticSecret::from(sk_arr);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let server_public_b64 = dybervpn_protocol::b64::encode(server_public.as_bytes());

        let server_pq_public_b64 = match server_config.interface.pq_private_key.as_deref() {
            Some(pq_priv) => {
                let dk = dybervpn_protocol::b64::decode(pq_priv).unwrap_or_default();
                match mlkem768_public_key_from_secret(&dk) {
                    Some(ek) if !mode.uses_pq_kex() || mlkem_pair_matches(&ek, &dk) => {
                        Some(dybervpn_protocol::b64::encode(ek))
                    }
                    _ => None,
                }
            }
            None => None,
        };
        if mode.uses_pq_kex() && server_pq_public_b64.is_none() {
            return Err((
                500,
                "cannot derive the server's ML-KEM public key from pq_private_key".to_string(),
            ));
        }
        let server_mldsa_public_b64 = if mode.uses_pq_auth() {
            Some(self.server_mldsa_public_key(&server_config, &current)?)
        } else {
            None
        };

        // Duplicates, checked against the current file (TUN-6).
        if client_key == *server_public.as_bytes() {
            return Err((409, "public_key is the server's own key".to_string()));
        }
        let key_taken = server_config.peer.iter().any(|p| {
            dybervpn_protocol::b64::decode(&p.public_key)
                .is_ok_and(|k| k.as_slice() == client_key.as_slice())
        });
        if key_taken {
            return Err((409, "public key already enrolled".to_string()));
        }
        if existing_peer_names(&current, &server_config)
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&request.name))
        {
            return Err((409, format!("peer '{}' already enrolled", request.name)));
        }

        // Revoked keys may not come back through enrollment.
        if let Some(ref crl_path) = server_config.security.crl_path {
            match key_is_revoked(crl_path, &client_key) {
                Ok(true) => return Err((403, "public key is revoked".to_string())),
                Ok(false) => {}
                Err(e) => return Err((500, format!("cannot check revocation list: {}", e))),
            }
        }

        // Quota.
        let enrolled = count_api_enrollments(&current);
        if enrolled >= self.max_enrollments {
            return Err((
                403,
                format!("enrollment quota reached ({} peers)", self.max_enrollments),
            ));
        }

        let (client_ip, prefix, subnet) = allocate_client_ip(&server_config)?;

        // Build the [[peer]] block and the candidate config.
        let mut peer_block = format!(
            "\n# Peer: {} (enrolled {} from {})\n[[peer]]\npublic_key = \"{}\"\n",
            request.name,
            chrono::Utc::now().format("%Y-%m-%d %H:%M"),
            addr.ip(),
            request.public_key,
        );
        if let Some(ref pq_pk) = request.pq_public_key {
            peer_block.push_str(&format!("pq_public_key = \"{}\"\n", pq_pk));
        }
        if let Some(ref mldsa_pk) = request.mldsa_public_key {
            peer_block.push_str(&format!("mldsa_public_key = \"{}\"\n", mldsa_pk));
        }
        peer_block.push_str(&format!("allowed_ips = \"{}/32\"\n", client_ip));
        peer_block.push_str("persistent_keepalive = 25\n");

        let mut candidate = current.clone();
        if !candidate.is_empty() && !candidate.ends_with('\n') {
            candidate.push('\n');
        }
        candidate.push_str(&peer_block);

        // The candidate must pass the same validation `dybervpn up` applies.
        let parsed = dybervpn_protocol::Config::from_str(&candidate).map_err(|e| {
            (
                400u16,
                format!("enrollment would make the server config invalid: {}", e),
            )
        })?;
        let appended_ok = parsed.peer.len() == server_config.peer.len() + 1
            && parsed
                .peer
                .last()
                .is_some_and(|p| p.public_key == request.public_key);
        if !appended_ok {
            return Err((
                500,
                "internal error: unexpected candidate config".to_string(),
            ));
        }

        // Build and check the client config before committing anything.
        let client_config = build_client_config(&ClientTemplate {
            name: &request.name,
            endpoint: &self.config.server_endpoint,
            client_ip,
            prefix,
            subnet: &subnet,
            mode,
            server_public_key: &server_public_b64,
            server_pq_public_key: server_pq_public_b64.as_deref(),
            server_mldsa_public_key: server_mldsa_public_b64.as_deref(),
        });
        check_client_template(&client_config, mode).map_err(|e| {
            (
                500u16,
                format!("generated client config would be invalid: {}", e),
            )
        })?;

        write_config_atomic(config_path, candidate.as_bytes())
            .map_err(|e| (500u16, format!("write config: {}", e)))?;
        drop(file_lock);

        // Signal daemon to reload
        self.config.reload_flag.store(true, Ordering::Relaxed);
        lock(&self.enrolled_names).push(request.name.clone());

        // M5: record the approved enrollment in the audit log.
        self.audit.log_enrollment(
            &request.name,
            addr.ip(),
            crate::audit::EventType::EnrollmentApproved,
            crate::audit::EventOutcome::Success,
            &format!("assigned {}", client_ip),
        );

        tracing::info!(
            "Enrolled peer '{}' with IP {} (requested from {})",
            request.name,
            client_ip,
            addr
        );

        Ok(EnrollResponse {
            success: true,
            assigned_ip: client_ip.to_string(),
            server_public_key: server_public_b64,
            server_pq_public_key: server_pq_public_b64,
            server_mldsa_public_key: server_mldsa_public_b64,
            client_config,
            mode: mode_name(mode),
            error: None,
        })
    }
}

/// Fuzzing entry point (feature `fuzzing`, used by `fuzz/`; not a stable API).
///
/// Runs one raw HTTP request through the code a worker thread runs for a
/// connection — [`Inner::read_request`] and [`Inner::dispatch`] — but reads
/// from memory instead of a socket and uses a fresh auth-failure limiter, so
/// every call is independent. Returns the status and body a worker would
/// send, or `None` where it would close the connection without a response.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_handle_request(
    config: &EnrollmentConfig,
    server_mldsa_public_key: Option<String>,
    max_enrollments: usize,
    request: &[u8],
    peer: SocketAddr,
) -> Option<(u16, String)> {
    let inner = Inner {
        config: config.clone(),
        audit: crate::audit::AuditLogger::disabled(),
        enrolled_names: Arc::new(Mutex::new(Vec::new())),
        server_mldsa_public_key,
        max_enrollments,
        limits: Limits::default(),
        limiter: Mutex::new(AuthLimiter::default()),
        config_mutex: Mutex::new(()),
        tls: None,
    };
    let mut reader = io::Cursor::new(request);
    match inner.read_request(&mut reader, peer) {
        Ok((route, body)) => Some(inner.dispatch(route, &body, peer)),
        Err(ReqError::Respond(status, msg)) => Some((status, error_body(&msg))),
        Err(ReqError::Close(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cidr_simple() {
        let (ip, prefix) = parse_cidr_simple("10.200.200.1/24").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(10, 200, 200, 1)));
        assert_eq!(prefix, 24);
    }

    #[test]
    fn test_parse_cidr_with_comma() {
        let (ip, prefix) = parse_cidr_simple("10.200.200.2/32, 10.200.200.0/24").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(10, 200, 200, 2)));
        assert_eq!(prefix, 32);
    }

    #[test]
    fn test_enroll_request_deserialize() {
        let json = r#"{"name":"laptop","public_key":"abc123","pq_public_key":"def456"}"#;
        let req: EnrollRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "laptop");
        assert_eq!(req.public_key, "abc123");
        assert_eq!(req.pq_public_key, Some("def456".to_string()));
    }

    // ─── C6 regression: enrollment field validation ──────────────────────────

    #[test]
    fn constant_time_eq_semantics() {
        assert!(constant_time_eq("token-abc", "token-abc"));
        assert!(!constant_time_eq("token-abc", "token-abd"));
        assert!(!constant_time_eq("token-abc", "token-ab"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn peer_name_validation_blocks_injection() {
        assert!(is_valid_peer_name("laptop-01"));
        assert!(is_valid_peer_name("host.example_1"));
        assert!(!is_valid_peer_name(""));
        assert!(!is_valid_peer_name(&"x".repeat(65)));
        assert!(!is_valid_peer_name("has space"));
        assert!(!is_valid_peer_name("quote\"here"));
        // The audit's TOML-injection payload
        assert!(!is_valid_peer_name("evil\"\nallowed_ips = \"0.0.0.0/0"));
    }

    #[test]
    fn b64_key_validation_blocks_injection() {
        assert!(is_valid_b64_key(
            &dybervpn_protocol::b64::encode([7u8; 32]),
            32
        ));
        // Wrong lengths
        assert!(!is_valid_b64_key(
            &dybervpn_protocol::b64::encode([7u8; 16]),
            32
        ));
        assert!(!is_valid_b64_key("dGVzdA==", 32)); // 4 bytes
                                                    // Injection attempts (non-base64 characters)
        assert!(!is_valid_b64_key("AAAA\"\nallowed_ips = \"0.0.0.0/0\"", 32));
        assert!(!is_valid_b64_key("has space", 32));
    }

    // ─── TUN-16: ML-KEM public key derivation ────────────────────────────────

    #[test]
    fn mlkem_public_key_derivation_matches_keypair() {
        let backend = dybervpn_protocol::select_backend();
        let (pk, sk) = backend.mlkem_keygen().unwrap();
        let derived = mlkem768_public_key_from_secret(sk.as_bytes()).unwrap();
        assert_eq!(derived, pk.as_bytes(), "derived key must equal the real ek");
        // The old slice (last 1184 bytes) is wrong and contains the seed z.
        let old = &sk.as_bytes()[sk.as_bytes().len() - mlkem768::PUBLIC_KEY_SIZE..];
        assert_ne!(old, pk.as_bytes());
        assert!(mlkem_pair_matches(&derived, sk.as_bytes()));
        assert!(!mlkem_pair_matches(old, sk.as_bytes()));
        assert!(mlkem768_public_key_from_secret(&sk.as_bytes()[1..]).is_none());
    }

    #[test]
    fn mldsa_pair_check() {
        let backend = dybervpn_protocol::select_backend();
        let (pk, sk) = backend.mldsa_keygen().unwrap();
        let (pk2, _) = backend.mldsa_keygen().unwrap();
        assert!(mldsa_pair_matches(pk.as_bytes(), sk.as_bytes()));
        assert!(!mldsa_pair_matches(pk2.as_bytes(), sk.as_bytes()));
    }

    // ─── TUN-5: limiter and HTTP parsing units ───────────────────────────────

    #[test]
    fn auth_limiter_locks_out_after_five_failures() {
        let mut l = AuthLimiter::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..4 {
            assert!(!l.record_failure(ip, t0 + Duration::from_secs(i)));
            assert!(l.locked_for(ip, t0 + Duration::from_secs(i)).is_none());
        }
        assert!(l.record_failure(ip, t0 + Duration::from_secs(5)));
        assert!(l.locked_for(ip, t0 + Duration::from_secs(6)).is_some());
        assert!(l
            .locked_for(
                ip,
                t0 + Duration::from_secs(5) + AUTH_LOCKOUT + Duration::from_secs(1)
            )
            .is_none());

        // Failures spread beyond the window don't accumulate.
        let ip2: IpAddr = "192.0.2.8".parse().unwrap();
        for i in 0..10u64 {
            assert!(!l.record_failure(ip2, t0 + Duration::from_secs(i * 61)));
        }

        // IPv6 sources are grouped by /64.
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        for _ in 0..4 {
            l.record_failure(a, t0);
        }
        assert!(l.record_failure(b, t0));
        assert!(l.locked_for(a, t0).is_some());
    }

    #[test]
    fn bounded_line_reader() {
        let mut r = BufReader::new(&b"GET / HTTP/1.1\r\nrest"[..]);
        assert_eq!(
            read_line_bounded(&mut r, 64, 414).unwrap(),
            "GET / HTTP/1.1"
        );
        let long = [b'a'; 100];
        let mut r = BufReader::new(&long[..]);
        assert!(matches!(
            read_line_bounded(&mut r, 64, 431),
            Err(ReqError::Respond(431, _))
        ));
        let mut r = BufReader::new(&b"no newline"[..]);
        assert!(matches!(
            read_line_bounded(&mut r, 64, 431),
            Err(ReqError::Close(_))
        ));
        assert_eq!(
            parse_request_line("POST /enroll HTTP/1.1").unwrap(),
            Route::Enroll
        );
        assert_eq!(
            parse_request_line("POST /enrollx HTTP/1.1").unwrap(),
            Route::NotFound
        );
        assert_eq!(
            parse_request_line("GET /enroll HTTP/1.1").unwrap(),
            Route::MethodNotAllowed
        );
        assert!(parse_request_line("GET /health").is_err());
    }

    #[test]
    fn config_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("dybervpn-lock-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("server.toml");
        let l1 = ConfigLock::acquire(&cfg, Duration::from_millis(100)).unwrap();
        assert_eq!(l1.path(), dir.join("server.toml.lock"));
        assert!(ConfigLock::acquire(&cfg, Duration::from_millis(100)).is_err());
        drop(l1);
        let l2 = ConfigLock::acquire(&cfg, Duration::from_millis(100)).unwrap();
        drop(l2);
        assert!(!dir.join("server.toml.lock").exists());

        write_config_atomic(&cfg, b"a = 1\n").unwrap();
        write_config_atomic(&cfg, b"a = 2\n").unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "a = 2\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // Integration tests — full enrollment server HTTP round-trip
    // =========================================================================

    /// Server key material generated for a test config.
    struct TestKeys {
        mlkem_pk: Option<Vec<u8>>,
        mldsa_pk: Option<Vec<u8>>,
    }

    /// Create a temp server config and EnrollmentConfig for tests.
    /// Returns (config, config_path) where config_path is a temp file.
    fn create_test_enrollment_config(token: &str) -> (EnrollmentConfig, std::path::PathBuf) {
        let (config, path, _) = create_test_enrollment_config_mode(token, "classic", "");
        (config, path)
    }

    /// Like `create_test_enrollment_config`, for any mode. `extra` is
    /// appended to the config (e.g. pre-existing peers).
    fn create_test_enrollment_config_mode(
        token: &str,
        mode: &str,
        extra: &str,
    ) -> (EnrollmentConfig, std::path::PathBuf, TestKeys) {
        let backend = dybervpn_protocol::select_backend();
        // Generate a real X25519 private key
        let server_secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
        let server_private_b64 = dybervpn_protocol::b64::encode(server_secret.to_bytes());

        let mut keys = TestKeys {
            mlkem_pk: None,
            mldsa_pk: None,
        };
        let mut pq_lines = String::new();
        if mode == "hybrid" || mode == "pqonly" {
            let (pk, sk) = backend.mlkem_keygen().unwrap();
            pq_lines.push_str(&format!(
                "pq_private_key = \"{}\"\n",
                dybervpn_protocol::b64::encode(sk.as_bytes())
            ));
            keys.mlkem_pk = Some(pk.as_bytes().to_vec());
        }
        if mode == "pqonly" {
            let (pk, sk) = backend.mldsa_keygen().unwrap();
            pq_lines.push_str(&format!(
                "mldsa_private_key = \"{}\"\n",
                dybervpn_protocol::b64::encode(sk.as_bytes())
            ));
            keys.mldsa_pk = Some(pk.as_bytes().to_vec());
        }

        // Write a minimal valid server config
        let config_content = format!(
            "[interface]\n\
             private_key = \"{}\"\n\
             {}\
             listen_port = 51820\n\
             address = \"10.200.200.1/24\"\n\
             mode = \"{}\"\n\
             {}",
            server_private_b64, pq_lines, mode, extra,
        );

        // Bind to port 0 to get a random available port
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener); // Free the port for the enrollment server

        // Use a per-test directory (keyed by the unique port) so concurrently
        // running enrollment tests don't share a config file — and so one
        // test's cleanup can't delete another's config mid-run.
        let dir = std::env::temp_dir().join(format!(
            "dybervpn-test-{}-{}",
            std::process::id(),
            addr.port()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("server.toml");
        std::fs::write(&config_path, &config_content).unwrap();

        let config = EnrollmentConfig {
            listen_addr: addr,
            token: token.to_string(),
            server_config_path: config_path.clone(),
            server_endpoint: "10.200.200.1:51820".to_string(),
            reload_flag: Arc::new(AtomicBool::new(false)),
        };

        (config, config_path, keys)
    }

    /// A running enrollment server, shut down and cleaned up on drop.
    struct TestServer {
        addr: SocketAddr,
        config_path: PathBuf,
        keys: TestKeys,
        shutdown: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl TestServer {
        fn start(
            token: &str,
            mode: &str,
            extra: &str,
            setup: impl FnOnce(&mut EnrollmentServer) + Send + 'static,
        ) -> Self {
            let (config, config_path, keys) =
                create_test_enrollment_config_mode(token, mode, extra);
            let addr = config.listen_addr;
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_clone = Arc::clone(&shutdown);
            let handle = std::thread::spawn(move || {
                let mut server = EnrollmentServer::new(config, shutdown_clone);
                setup(&mut server);
                server.run();
            });
            std::thread::sleep(Duration::from_millis(300));
            Self {
                addr,
                config_path,
                keys,
                shutdown,
                handle: Some(handle),
            }
        }

        fn config_text(&self) -> String {
            fs::read_to_string(&self.config_path).unwrap()
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                h.join().ok();
            }
            let _ = fs::remove_dir_all(self.config_path.parent().unwrap());
        }
    }

    /// Send a raw HTTP request to the enrollment server
    fn http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect to enrollment server");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .ok();

        let body_bytes = body.unwrap_or("");
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n",
            method,
            path,
            addr,
            body_bytes.len(),
        );
        if let Some(t) = token {
            request.push_str(&format!("Authorization: Bearer {}\r\n", t));
        }
        request.push_str("Content-Type: application/json\r\n\r\n");
        request.push_str(body_bytes);

        stream.write_all(request.as_bytes()).expect("send request");
        stream.flush().ok();

        read_http_response(&mut stream)
    }

    fn read_http_response(stream: &mut TcpStream) -> (u16, String) {
        let mut response = String::new();
        stream.read_to_string(&mut response).ok();

        // Parse status code
        let status = response
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0u16);

        // Extract body (after \r\n\r\n)
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();

        (status, body)
    }

    fn x25519_public_b64() -> String {
        let secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
        dybervpn_protocol::b64::encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
    }

    fn enroll_body(name: &str, pk: &str, pq: Option<&[u8]>, mldsa: Option<&[u8]>) -> String {
        let mut v = serde_json::json!({ "name": name, "public_key": pk });
        if let Some(pq) = pq {
            v["pq_public_key"] = dybervpn_protocol::b64::encode(pq).into();
        }
        if let Some(md) = mldsa {
            v["mldsa_public_key"] = dybervpn_protocol::b64::encode(md).into();
        }
        v.to_string()
    }

    /// Fill the template's private-key placeholders like `dybervpn enroll`
    /// does and parse the result with the protocol crate's validator.
    fn assert_client_config_valid(client_config: &str, mode: OperatingMode) {
        check_client_template(client_config, mode)
            .unwrap_or_else(|e| panic!("client config invalid: {}\n{}", e, client_config));
    }

    #[test]
    fn test_enrollment_rejects_config_injection() {
        let token = "test-token-injection";
        let srv = TestServer::start(token, "classic", "", |_| {});

        // Valid 32-byte key, but a name carrying a TOML-injection payload.
        // serde escapes it on the wire and reconstructs the literal newline/
        // quote server-side — exactly the real attack path.
        let key = dybervpn_protocol::b64::encode([9u8; 32]);
        let evil_name_body = serde_json::json!({
            "name": "evil\"\nallowed_ips = \"0.0.0.0/0",
            "public_key": key,
        })
        .to_string();
        let (status, body) = http_request(
            srv.addr,
            "POST",
            "/enroll",
            Some(token),
            Some(&evil_name_body),
        );
        assert_eq!(
            status, 400,
            "injected name must be rejected, body: {}",
            body
        );

        // Valid name, but a public_key carrying an injection payload.
        let evil_key_body = serde_json::json!({
            "name": "ok-name",
            "public_key": "AAAA\"\nallowed_ips = \"0.0.0.0/0\"",
        })
        .to_string();
        let (status2, body2) = http_request(
            srv.addr,
            "POST",
            "/enroll",
            Some(token),
            Some(&evil_key_body),
        );
        assert_eq!(
            status2, 400,
            "injected key must be rejected, body: {}",
            body2
        );

        // The injected route must never have reached the server config.
        assert!(
            !srv.config_text().contains("0.0.0.0/0"),
            "injection payload must not be written to the server config"
        );
    }

    #[test]
    fn test_enrollment_server_health_check() {
        let token = "test-token-health";
        let (config, config_path) = create_test_enrollment_config(token);
        let addr = config.listen_addr;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);

        // Start server in background thread
        let handle = std::thread::spawn(move || {
            let mut server = EnrollmentServer::new(config, shutdown_clone);
            server.run();
        });

        // Give server time to bind
        std::thread::sleep(std::time::Duration::from_millis(300));

        // Test GET /health (no auth required)
        let (status, body) = http_request(addr, "GET", "/health", None, None);
        assert_eq!(status, 200, "health check should return 200");
        assert!(body.contains("ok"), "health check body: {}", body);

        // Test 404 for unknown path
        let (status, _body) = http_request(addr, "GET", "/nonexistent", None, None);
        assert_eq!(status, 404);

        // Shutdown
        shutdown.store(true, Ordering::Relaxed);
        handle.join().ok();
        let _ = std::fs::remove_dir_all(config_path.parent().unwrap());
    }

    #[test]
    fn test_enrollment_server_auth_required() {
        let token = "test-token-auth";
        let srv = TestServer::start(token, "classic", "", |_| {});

        // POST /enroll without auth → 401
        let body = r#"{"name":"laptop","public_key":"dGVzdA=="}"#;
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", None, Some(body));
        assert_eq!(status, 401, "no auth should be 401, got body: {}", resp);

        // POST /enroll with wrong token → 401
        let (status, _) =
            http_request(srv.addr, "POST", "/enroll", Some("wrong-token"), Some(body));
        assert_eq!(status, 401);

        // GET /status without auth → 401
        let (status, _) = http_request(srv.addr, "GET", "/status", None, None);
        assert_eq!(status, 401);
    }

    #[test]
    fn test_enrollment_server_full_enroll() {
        let token = "test-token-enroll";
        let (config, config_path) = create_test_enrollment_config(token);
        let addr = config.listen_addr;
        let reload_flag = Arc::clone(&config.reload_flag);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);

        let handle = std::thread::spawn(move || {
            let mut server = EnrollmentServer::new(config, shutdown_clone);
            server.run();
        });

        std::thread::sleep(std::time::Duration::from_millis(300));

        // Generate a real client keypair
        let client_public_b64 = x25519_public_b64();

        // Enroll a peer
        let enroll_body = format!(
            r#"{{"name":"test-laptop","public_key":"{}"}}"#,
            client_public_b64,
        );
        let (status, resp_body) =
            http_request(addr, "POST", "/enroll", Some(token), Some(&enroll_body));
        assert_eq!(status, 200, "enrollment should succeed, got: {}", resp_body);

        let resp: EnrollResponse =
            serde_json::from_str(&resp_body).expect("enrollment response should be valid JSON");
        assert!(resp.success, "enrollment should be successful");
        assert_eq!(resp.assigned_ip, "10.200.200.2", "first client gets .2");
        assert!(
            !resp.server_public_key.is_empty(),
            "server public key should be present"
        );
        assert_eq!(resp.mode, "classic");
        assert!(
            resp.client_config.contains("test-laptop"),
            "config should contain peer name"
        );
        assert!(
            resp.client_config.contains("10.200.200.2"),
            "config should contain assigned IP"
        );
        assert_client_config_valid(&resp.client_config, OperatingMode::Classic);

        // Verify reload flag was set
        assert!(
            reload_flag.load(Ordering::Relaxed),
            "reload flag should be set after enrollment"
        );

        // Verify peer was appended to server config file
        let updated_config = std::fs::read_to_string(&config_path).unwrap();
        assert!(
            updated_config.contains(&client_public_b64),
            "server config should contain client key"
        );
        assert!(
            updated_config.contains("test-laptop"),
            "server config should contain peer name"
        );
        assert!(
            updated_config.contains("10.200.200.2/32"),
            "server config should contain assigned IP"
        );
        dybervpn_protocol::Config::from_str(&updated_config).expect("server config stays valid");
        assert!(
            !config_lock_path(&config_path).exists(),
            "lock file must be released"
        );

        // Enroll a second peer — should get .3
        let enroll_body2 = format!(
            r#"{{"name":"test-phone","public_key":"{}"}}"#,
            x25519_public_b64(),
        );
        let (status2, resp_body2) =
            http_request(addr, "POST", "/enroll", Some(token), Some(&enroll_body2));
        assert_eq!(status2, 200);
        let resp2: EnrollResponse = serde_json::from_str(&resp_body2).unwrap();
        assert_eq!(resp2.assigned_ip, "10.200.200.3", "second client gets .3");

        // Duplicate name → 409
        let (status_dup, _) =
            http_request(addr, "POST", "/enroll", Some(token), Some(&enroll_body));
        assert_eq!(status_dup, 409, "duplicate name should be 409");

        // GET /status should show 2 enrolled peers
        let (status_s, status_body) = http_request(addr, "GET", "/status", Some(token), None);
        assert_eq!(status_s, 200);
        assert!(
            status_body.contains("\"enrolled_peers\":2"),
            "status: {}",
            status_body
        );

        shutdown.store(true, Ordering::Relaxed);
        handle.join().ok();
        let _ = std::fs::remove_dir_all(config_path.parent().unwrap());
    }

    #[test]
    fn test_enrollment_server_validation() {
        let token = "test-token-validate";
        let srv = TestServer::start(token, "classic", "", |_| {});

        // Empty name → 400
        let (status, _) = http_request(
            srv.addr,
            "POST",
            "/enroll",
            Some(token),
            Some(r#"{"name":"","public_key":"dGVzdA=="}"#),
        );
        assert_eq!(status, 400);

        // Missing public_key → 400
        let (status, _) = http_request(
            srv.addr,
            "POST",
            "/enroll",
            Some(token),
            Some(r#"{"name":"test","public_key":""}"#),
        );
        assert_eq!(status, 400);

        // Invalid JSON → 400
        let (status, _) = http_request(
            srv.addr,
            "POST",
            "/enroll",
            Some(token),
            Some(r#"not json at all"#),
        );
        assert_eq!(status, 400);

        // All-zero X25519 key → 400
        let body = enroll_body(
            "zero",
            &dybervpn_protocol::b64::encode([0u8; 32]),
            None,
            None,
        );
        let (status, _) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 400);
    }

    // ─── TUN-6: state checked against the current config ─────────────────────

    #[test]
    fn enrollment_rejects_duplicates_in_current_config() {
        let token = "test-token-dups";
        let existing_key = x25519_public_b64();
        // A peer added earlier by `dybervpn add-peer` (only a comment name).
        let extra = format!(
            "\n# Peer: Alice (added 2026-01-01 00:00)\n[[peer]]\npublic_key = \"{}\"\n\
             allowed_ips = \"10.200.200.2/32\"\n",
            existing_key
        );
        let srv = TestServer::start(token, "classic", &extra, |_| {});

        // Same name (case-insensitive) as the comment → 409.
        let body = enroll_body("alice", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 409, "{}", resp);

        // Same key under a new name → 409.
        let body = enroll_body("alice2", &existing_key, None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 409, "{}", resp);

        // A fresh peer skips the taken .2 address.
        let body = enroll_body("bob", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);
        let resp: EnrollResponse = serde_json::from_str(&resp).unwrap();
        assert_eq!(resp.assigned_ip, "10.200.200.3");
    }

    #[test]
    fn enrollment_enforces_quota() {
        let token = "test-token-quota";
        let srv = TestServer::start(token, "classic", "", |s| s.set_max_enrollments(1));
        let body = enroll_body("one", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);
        let body = enroll_body("two", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 403, "{}", resp);
        assert!(resp.contains("quota"));
    }

    #[test]
    fn enrollment_rejects_revoked_key() {
        let token = "test-token-revoked";
        let dir = std::env::temp_dir().join(format!(
            "dybervpn-test-crl-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let crl_path = dir.join("crl.json");

        let revoked_b64 = x25519_public_b64();
        let mut revoked = [0u8; 32];
        revoked.copy_from_slice(&dybervpn_protocol::b64::decode(&revoked_b64).unwrap());
        let mut engine =
            crate::revocation::RevocationEngine::new(crate::revocation::SecurityConfig {
                crl_path: Some(crl_path.to_string_lossy().to_string()),
                ..Default::default()
            });
        engine
            .revoke_key(
                &revoked,
                Some("old-laptop"),
                crate::revocation::RevocationReason::KeyCompromised,
                None,
            )
            .unwrap();

        let extra = format!(
            "\n[security]\ncrl_path = \"{}\"\n",
            crl_path.to_string_lossy().replace('\\', "/")
        );
        let srv = TestServer::start(token, "classic", &extra, |_| {});

        let body = enroll_body("new-laptop", &revoked_b64, None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 403, "{}", resp);
        assert!(!srv.config_text().contains(&revoked_b64));

        let body = enroll_body("other-laptop", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hybrid_enrollment_requires_pq_key_and_returns_real_server_key() {
        let token = "test-token-hybrid";
        let srv = TestServer::start(token, "hybrid", "", |_| {});
        let backend = dybervpn_protocol::select_backend();
        let before = srv.config_text();

        // Missing pq_public_key → 400, config untouched.
        let body = enroll_body("h1", &x25519_public_b64(), None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 400, "{}", resp);
        assert!(resp.contains("pq_public_key"));

        // Wrong-size pq_public_key → 400.
        let body = enroll_body("h1", &x25519_public_b64(), Some(&[1u8; 1000]), None);
        let (status, _) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 400);
        assert_eq!(srv.config_text(), before);

        // Correct request → 200 with the server's REAL ML-KEM public key.
        let (client_pq, _) = backend.mlkem_keygen().unwrap();
        let body = enroll_body("h1", &x25519_public_b64(), Some(client_pq.as_bytes()), None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);
        let resp: EnrollResponse = serde_json::from_str(&resp).unwrap();
        let server_pq =
            dybervpn_protocol::b64::decode(resp.server_pq_public_key.as_ref().unwrap()).unwrap();
        assert_eq!(Some(server_pq), srv.keys.mlkem_pk, "TUN-16: real ek");
        assert!(resp.client_config.contains(MLKEM_PRIVATE_KEY_PLACEHOLDER));
        assert!(!resp.client_config.contains("mldsa"));
        assert_client_config_valid(&resp.client_config, OperatingMode::Hybrid);
        dybervpn_protocol::Config::from_str(&srv.config_text()).expect("server config valid");
    }

    #[test]
    fn pqonly_enrollment_without_server_mldsa_key_is_refused() {
        let token = "test-token-pqonly-nokey";
        let srv = TestServer::start(token, "pqonly", "", |_| {});
        let backend = dybervpn_protocol::select_backend();
        let before = srv.config_text();

        let (pq, _) = backend.mlkem_keygen().unwrap();
        let (md, _) = backend.mldsa_keygen().unwrap();

        // Missing client ML-DSA key → 400.
        let body = enroll_body("p1", &x25519_public_b64(), Some(pq.as_bytes()), None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 400, "{}", resp);
        assert!(resp.contains("mldsa_public_key"));

        // Server ML-DSA key unknown → refused with a clear error.
        let body = enroll_body(
            "p1",
            &x25519_public_b64(),
            Some(pq.as_bytes()),
            Some(md.as_bytes()),
        );
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 500, "{}", resp);
        assert!(
            resp.contains("ML-DSA public key is not configured"),
            "{}",
            resp
        );
        assert_eq!(srv.config_text(), before, "nothing may be written");
    }

    #[test]
    fn pqonly_enrollment_with_wrong_server_mldsa_key_is_refused() {
        let token = "test-token-pqonly-wrong";
        let backend = dybervpn_protocol::select_backend();
        let (wrong, _) = backend.mldsa_keygen().unwrap();
        let wrong_b64 = dybervpn_protocol::b64::encode(wrong.as_bytes());
        let srv = TestServer::start(token, "pqonly", "", move |s| {
            s.set_server_mldsa_public_key(Some(wrong_b64))
        });
        let (pq, _) = backend.mlkem_keygen().unwrap();
        let (md, _) = backend.mldsa_keygen().unwrap();
        let body = enroll_body(
            "p1",
            &x25519_public_b64(),
            Some(pq.as_bytes()),
            Some(md.as_bytes()),
        );
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 500, "{}", resp);
        assert!(resp.contains("does not match"), "{}", resp);
    }

    #[test]
    fn pqonly_enrollment_emits_mldsa_slots() {
        let token = "test-token-pqonly";
        // Set up by hand: the setter needs the generated server key.
        let (config, config_path, keys) = create_test_enrollment_config_mode(token, "pqonly", "");
        let server_mldsa_b64 = dybervpn_protocol::b64::encode(keys.mldsa_pk.as_ref().unwrap());
        let addr = config.listen_addr;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let key_for_server = server_mldsa_b64.clone();
        let handle = std::thread::spawn(move || {
            let mut server = EnrollmentServer::new(config, shutdown_clone);
            server.set_server_mldsa_public_key(Some(key_for_server));
            server.run();
        });
        std::thread::sleep(Duration::from_millis(300));

        let backend = dybervpn_protocol::select_backend();
        let (pq, _) = backend.mlkem_keygen().unwrap();
        let (md, _) = backend.mldsa_keygen().unwrap();
        let body = enroll_body(
            "pq-laptop",
            &x25519_public_b64(),
            Some(pq.as_bytes()),
            Some(md.as_bytes()),
        );
        let (status, resp) = http_request(addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);
        let resp: EnrollResponse = serde_json::from_str(&resp).unwrap();
        assert_eq!(resp.mode, "pqonly");
        assert_eq!(
            resp.server_mldsa_public_key.as_deref(),
            Some(server_mldsa_b64.as_str())
        );

        // [interface]: the ML-DSA placeholder directly follows the ML-KEM one.
        let expected = format!(
            "{}\n{}\n",
            MLKEM_PRIVATE_KEY_PLACEHOLDER, MLDSA_PRIVATE_KEY_PLACEHOLDER
        );
        assert!(
            resp.client_config.contains(&expected),
            "{}",
            resp.client_config
        );
        // [[peer]]: the server's ML-DSA public key.
        let peer_section = resp.client_config.split("[[peer]]").nth(1).unwrap();
        assert!(peer_section.contains(&format!("mldsa_public_key = \"{}\"", server_mldsa_b64)));
        assert_client_config_valid(&resp.client_config, OperatingMode::PqOnly);

        let server_cfg = fs::read_to_string(&config_path).unwrap();
        let parsed = dybervpn_protocol::Config::from_str(&server_cfg).unwrap();
        assert_eq!(
            parsed.peer[0].mldsa_public_key.as_deref(),
            Some(dybervpn_protocol::b64::encode(md.as_bytes()).as_str())
        );

        shutdown.store(true, Ordering::Relaxed);
        handle.join().ok();
        let _ = fs::remove_dir_all(config_path.parent().unwrap());
    }

    #[test]
    fn pqonly_enrollment_uses_commented_server_key() {
        let token = "test-token-pqonly-comment";
        let (config, config_path, keys) = create_test_enrollment_config_mode(token, "pqonly", "");
        // Insert the genkey-style comment into [interface].
        let text = fs::read_to_string(&config_path).unwrap().replacen(
            "listen_port",
            &format!(
                "# mldsa_public_key = \"{}\"\nlisten_port",
                dybervpn_protocol::b64::encode(keys.mldsa_pk.as_ref().unwrap())
            ),
            1,
        );
        fs::write(&config_path, text).unwrap();
        let addr = config.listen_addr;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            EnrollmentServer::new(config, shutdown_clone).run();
        });
        std::thread::sleep(Duration::from_millis(300));

        let backend = dybervpn_protocol::select_backend();
        let (pq, _) = backend.mlkem_keygen().unwrap();
        let (md, _) = backend.mldsa_keygen().unwrap();
        let body = enroll_body(
            "pq-phone",
            &x25519_public_b64(),
            Some(pq.as_bytes()),
            Some(md.as_bytes()),
        );
        let (status, resp) = http_request(addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 200, "{}", resp);
        let resp: EnrollResponse = serde_json::from_str(&resp).unwrap();
        assert_client_config_valid(&resp.client_config, OperatingMode::PqOnly);

        shutdown.store(true, Ordering::Relaxed);
        handle.join().ok();
        let _ = fs::remove_dir_all(config_path.parent().unwrap());
    }

    #[test]
    fn concurrent_enrollments_do_not_lose_peers() {
        let token = "test-token-concurrent";
        let srv = TestServer::start(token, "classic", "", |_| {});
        let addr = srv.addr;
        let handles: Vec<_> = (0..6)
            .map(|i| {
                std::thread::spawn(move || {
                    let body = enroll_body(&format!("c{}", i), &x25519_public_b64(), None, None);
                    http_request(addr, "POST", "/enroll", Some(token), Some(&body)).0
                })
            })
            .collect();
        let statuses: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(statuses.iter().all(|s| *s == 200), "{:?}", statuses);
        let parsed = dybervpn_protocol::Config::from_str(&srv.config_text()).unwrap();
        assert_eq!(parsed.peer.len(), 6);
        let mut ips: Vec<&str> = parsed.peer.iter().map(|p| p.allowed_ips.as_str()).collect();
        ips.sort();
        ips.dedup();
        assert_eq!(ips.len(), 6, "every peer gets a distinct IP");
    }

    // ─── TUN-5: resource limits ──────────────────────────────────────────────

    #[test]
    fn oversized_request_line_and_headers_are_rejected() {
        let token = "test-token-limits";
        let srv = TestServer::start(token, "classic", "", |_| {});

        // Request line over 8 KiB.
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).ok();
        let line = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9000));
        s.write_all(line.as_bytes()).unwrap();
        assert_eq!(read_http_response(&mut s).0, 414);

        // A single header over 8 KiB.
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).ok();
        let req = format!(
            "GET /health HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            "b".repeat(9000)
        );
        s.write_all(req.as_bytes()).unwrap();
        assert_eq!(read_http_response(&mut s).0, 431);

        // More than 64 headers.
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).ok();
        let mut req = String::from("GET /health HTTP/1.1\r\n");
        for i in 0..65 {
            req.push_str(&format!("X-H{}: v\r\n", i));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        assert_eq!(read_http_response(&mut s).0, 431);

        // Body over 64 KiB is refused before it is read.
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).ok();
        let req = format!(
            "POST /enroll HTTP/1.1\r\nAuthorization: Bearer {}\r\nContent-Length: 1000000\r\n\r\n",
            token
        );
        s.write_all(req.as_bytes()).unwrap();
        assert_eq!(read_http_response(&mut s).0, 413);

        // The server still works.
        assert_eq!(http_request(srv.addr, "GET", "/health", None, None).0, 200);
    }

    #[test]
    fn slowloris_hits_absolute_deadline() {
        let srv = TestServer::start("test-token-slow", "classic", "", |s| {
            s.set_limits(Limits {
                deadline: Duration::from_secs(2),
                max_concurrent: MAX_CONCURRENT_CONNECTIONS,
            })
        });
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(200))).ok();
        let start = Instant::now();
        s.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
        // Trickle a header byte every 300 ms: each read() is fast, but the
        // whole request never completes.
        let mut response = Vec::new();
        let mut buf = [0u8; 1024];
        while start.elapsed() < Duration::from_secs(8) {
            if s.write_all(b"X").is_err() {
                break;
            }
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => response.extend_from_slice(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(6),
            "connection must be cut at the deadline, took {:?}",
            elapsed
        );
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.is_empty() || text.starts_with("HTTP/1.1 408"),
            "{}",
            text
        );
    }

    #[test]
    fn excess_connections_get_503() {
        let srv = TestServer::start("test-token-busy", "classic", "", |s| {
            s.set_limits(Limits {
                deadline: Duration::from_secs(3),
                max_concurrent: 1,
            })
        });
        // Occupy the only worker with an idle connection.
        let idle = TcpStream::connect(srv.addr).unwrap();
        std::thread::sleep(Duration::from_millis(300));

        let (status, _) = http_request(srv.addr, "GET", "/health", None, None);
        assert_eq!(status, 503);

        // Once the idle connection goes away, service resumes.
        drop(idle);
        std::thread::sleep(Duration::from_millis(500));
        let (status, _) = http_request(srv.addr, "GET", "/health", None, None);
        assert_eq!(status, 200);
    }

    #[test]
    fn repeated_auth_failures_are_rate_limited() {
        let token = "test-token-ratelimit";
        let srv = TestServer::start(token, "classic", "", |_| {});
        let body = enroll_body("x", &x25519_public_b64(), None, None);
        for _ in 0..AUTH_FAIL_LIMIT {
            let (status, _) = http_request(srv.addr, "POST", "/enroll", Some("wrong"), Some(&body));
            assert_eq!(status, 401);
        }
        // Locked out: even the right token gets 429 now.
        let (status, _) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 429);
        let (status, _) = http_request(srv.addr, "GET", "/health", None, None);
        assert_eq!(status, 429);
    }

    /// CICD-5: a key published in the git history is refused and nothing
    /// is written.
    #[test]
    fn enrollment_refuses_published_key() {
        let leaked = include_str!("../testdata/cicd5-leaked-keys.txt")
            .lines()
            .find_map(|l| l.strip_prefix("x25519-public "))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .unwrap()
            .to_string();
        let token = "test-token-leaked";
        let srv = TestServer::start(token, "classic", "", |_| {});
        let before = srv.config_text();
        let body = enroll_body("reused", &leaked, None, None);
        let (status, resp) = http_request(srv.addr, "POST", "/enroll", Some(token), Some(&body));
        assert_eq!(status, 400, "{}", resp);
        assert!(resp.contains("git history"), "{}", resp);
        assert_eq!(srv.config_text(), before);
    }

    // ─── TLS (BRK-3 / DESK-2) ───────────────────────────────────────────

    /// Self-signed test certificate for localhost / 127.0.0.1 / ::1.
    const TEST_CERT_PEM: &[u8] = include_bytes!("../testdata/enroll-test-cert.pem");
    const TEST_KEY_PEM: &[u8] = include_bytes!("../testdata/enroll-test-key.pem");

    fn test_tls() -> EnrollmentTls {
        EnrollmentTls::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap()
    }

    /// An HTTPS request that trusts only the test certificate.
    fn https_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> io::Result<(u16, String)> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, ServerName};

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(TEST_CERT_PEM) {
            roots.add(cert.unwrap()).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(15)))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        let body = body.unwrap_or("");
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            method,
            path,
            body.len()
        );
        if let Some(t) = token {
            request.push_str(&format!("Authorization: Bearer {}\r\n", t));
        }
        request.push_str("Content-Type: application/json\r\n\r\n");
        request.push_str(body);
        tls.write_all(request.as_bytes())?;
        tls.flush()?;

        let mut response = Vec::new();
        tls.read_to_end(&mut response)?;
        let response = String::from_utf8_lossy(&response).into_owned();
        let status = response
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        Ok((status, body))
    }

    #[test]
    fn enrollment_over_tls() {
        let token = "test-token-tls";
        let srv = TestServer::start(token, "classic", "", |s| s.set_tls(Some(test_tls())));

        let (status, body) = https_request(srv.addr, "GET", "/health", None, None).unwrap();
        assert_eq!(status, 200, "{}", body);

        let (status, _) =
            https_request(srv.addr, "POST", "/enroll", Some("wrong"), Some("{}")).unwrap();
        assert_eq!(status, 401);

        let request = enroll_body("tls-client", &x25519_public_b64(), None, None);
        let (status, body) =
            https_request(srv.addr, "POST", "/enroll", Some(token), Some(&request)).unwrap();
        assert_eq!(status, 200, "{}", body);
        assert!(srv.config_text().contains("tls-client"));
    }

    #[test]
    fn tls_listener_does_not_speak_plaintext() {
        let srv = TestServer::start("test-token-tls-plain", "classic", "", |s| {
            s.set_tls(Some(test_tls()))
        });
        let (status, body) = http_request(srv.addr, "GET", "/health", None, None);
        assert_eq!(status, 0, "plaintext got an HTTP answer: {}", body);
        // The listener keeps serving TLS clients.
        let (status, _) = https_request(srv.addr, "GET", "/health", None, None).unwrap();
        assert_eq!(status, 200);
    }

    #[test]
    fn stalled_tls_handshake_is_cut_at_the_deadline() {
        let srv = TestServer::start("test-token-tls-slow", "classic", "", |s| {
            s.set_tls(Some(test_tls()));
            s.set_limits(Limits {
                deadline: Duration::from_secs(1),
                max_concurrent: 4,
            })
        });
        let mut stream = TcpStream::connect(srv.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let start = Instant::now();
        // No ClientHello: the server must give up on its own (at most a TLS
        // alert record, never a plaintext HTTP answer).
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got);
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "{:?}",
            start.elapsed()
        );
        assert!(!got.starts_with(b"HTTP"), "{:?}", got);
        assert!(
            got.is_empty() || got[0] == 0x15,
            "not a TLS alert: {:?}",
            got
        );
    }

    #[test]
    fn non_loopback_cleartext_bind_is_refused() {
        let (mut config, config_path) = create_test_enrollment_config("test-token-refuse");
        let port = config.listen_addr.port();
        for ip in ["0.0.0.0", "::", "192.0.2.10"] {
            config.listen_addr = SocketAddr::new(ip.parse().unwrap(), port);
            let mut server = EnrollmentServer::new(config.clone(), Arc::new(AtomicBool::new(true)));
            let err = server.try_run().unwrap_err();
            assert!(err.contains("refusing"), "{}", err);
            assert!(err.contains("insecure = true"), "{}", err);
            assert!(err.contains("tls_cert"), "{}", err);
        }

        // Nothing was bound: the port is still free.
        TcpListener::bind(("0.0.0.0", port)).unwrap();
        let _ = std::fs::remove_dir_all(config_path.parent().unwrap());
    }

    #[test]
    fn transport_security_policy() {
        let any: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        let lan: SocketAddr = "10.0.0.5:8443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
        for addr in [any, lan, v6] {
            assert!(
                check_transport_security(addr, false, false).is_err(),
                "{}",
                addr
            );
            assert!(check_transport_security(addr, true, false).is_ok());
            assert!(check_transport_security(addr, false, true).is_ok());
        }
        for lo in [
            "127.0.0.1:8443",
            "127.1.2.3:8443",
            "[::1]:8443",
            "[::ffff:127.0.0.1]:8443",
        ] {
            let addr: SocketAddr = lo.parse().unwrap();
            assert!(
                check_transport_security(addr, false, false).is_ok(),
                "{}",
                lo
            );
        }
    }

    #[test]
    fn tls_identity_errors_are_clear() {
        let err = EnrollmentTls::from_pem(b"", TEST_KEY_PEM).unwrap_err();
        assert!(err.contains("no PEM certificate"), "{}", err);
        let err = EnrollmentTls::from_pem(TEST_CERT_PEM, b"").unwrap_err();
        assert!(err.contains("private key"), "{}", err);
        // A key that does not belong to the certificate.
        let other = unrelated_test_key();
        let err = EnrollmentTls::from_pem(TEST_CERT_PEM, other.as_bytes()).unwrap_err();
        assert!(err.contains("cannot be used"), "{}", err);

        let missing = std::env::temp_dir().join("dybervpn-no-such-cert.pem");
        let err = EnrollmentTls::from_pem_files(&missing, &missing).unwrap_err();
        assert!(err.contains("cannot read"), "{}", err);
    }

    /// A P-256 PKCS#8 private key unrelated to the test certificate.
    fn unrelated_test_key() -> String {
        "-----BEGIN PRIVATE KEY-----\n\
         MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3rxkAP640UAYKqpV\n\
         LDIeb7fRwiyzeER8E/89AMexhCahRANCAAQiI25EdYEsmRX3++dF7DixH7SBXhjY\n\
         P7szey+2/2ck9VSc3nrXg5BDANiW8JpdFCGkifZwHS9GvcxXlHmHi8H7\n\
         -----END PRIVATE KEY-----\n"
            .to_string()
    }
}

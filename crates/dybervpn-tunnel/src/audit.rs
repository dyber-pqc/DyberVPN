//! Structured Audit Logging for Enterprise Compliance
//!
//! Emits machine-parseable JSON audit events to file and/or syslog.
//! Designed for SOC 2, FedRAMP, HIPAA, and CMMC compliance.
//!
//! Every security-relevant action produces an audit record with:
//! - RFC 3339 timestamp (UTC)
//! - Unique event ID
//! - Event category and type
//! - Peer identity (public key fingerprint + name)
//! - Source/destination IPs
//! - Action and outcome
//! - Session metadata
//!
//! Events are append-only and written atomically (one JSON object per line,
//! newline-delimited JSON / NDJSON format) for safe concurrent reads and
//! SIEM ingestion.
//!
//! The log file is created with mode 0600 on Unix. Repetitive records that a
//! single peer can trigger at packet rate (policy denials, spoofed sources,
//! handshake rejections, endpoint changes) are rate-limited per peer: at most
//! [`THROTTLE_MAX_PER_WINDOW`] per [`THROTTLE_WINDOW`], followed by one
//! `audit_records_suppressed` record that counts what was dropped.
//!
//! # Hash chain (security audit TUN-12)
//!
//! Every record carries two extra fields: `seq`, a sequence number that
//! increases by one per record, and `prev_hash`, the SHA-256 (hex) of the
//! exact bytes of the previous record's line (without the newline). The first
//! record of a new log links to [`GENESIS_HASH`]. Editing, deleting,
//! reordering or inserting a line therefore breaks the link of the record
//! after it, which [`verify_chain`] (`dybervpn audit verify`) reports.
//!
//! * On startup the logger continues the chain from the last valid record of
//!   the existing file. If the tail after it is truncated or corrupt (a crash
//!   mid-write), an `audit_chain_restarted` record links past it and records
//!   the size and SHA-256 of the skipped bytes, so they cannot change later.
//! * On rotation the first record of the new file is an `audit_log_rotated`
//!   record that links to the last record of the rotated file, so the chain
//!   runs across `audit.jsonl.N … audit.jsonl.1, audit.jsonl`.
//! * Writers in other processes (`dybervpn revoke-key` and friends) take an
//!   exclusive lock on `<log>.lock` for every append and pick the chain up
//!   from the file, so concurrent writers extend one chain instead of forking.
//!
//! A hash chain has no secret: someone who can rewrite the whole file can
//! recompute it, and removing records from the very end leaves no trace.
//! Ship records off the host (SIEM, remote syslog) or note the head hash that
//! `dybervpn audit verify` prints to anchor the chain.
//!
//! # Configuration
//!
//! ```toml
//! [audit]
//! enabled = true
//! path = "/var/log/dybervpn/audit.jsonl"
//! max_size_mb = 100
//! rotate_count = 10
//! log_data_packets = false   # true = log every packet (high volume)
//! events = ["all"]           # or specific: ["connection", "policy_violation"]
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// `prev_hash` of the first record of a new hash chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// First bytes read when looking for the last record of an existing log; the
/// window grows until a record is found or the whole file has been read.
const TAIL_SCAN_WINDOW: u64 = 64 * 1024;

/// Length of the window over which repetitive per-peer records are counted.
pub const THROTTLE_WINDOW: Duration = Duration::from_secs(60);

/// Repetitive records of one kind written per peer per [`THROTTLE_WINDOW`];
/// further ones are counted and reported in one summary record.
pub const THROTTLE_MAX_PER_WINDOW: u32 = 10;

/// Upper bound on the number of (kind, peer) pairs tracked for throttling.
const THROTTLE_MAX_KEYS: usize = 4096;

// ─── Event Types ─────────────────────────────────────────────────────────────

/// All audit event categories
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    /// Peer connection/disconnection lifecycle
    Connection,
    /// Cryptographic handshake events
    Handshake,
    /// Access control policy decisions
    Policy,
    /// Key management (rotation, revocation, generation)
    KeyManagement,
    /// Administrative actions (add/remove peer, config reload)
    Admin,
    /// Enrollment API events
    Enrollment,
    /// Data plane events (packet forwarding — high volume, off by default)
    DataPlane,
    /// System events (startup, shutdown, errors)
    System,
}

/// Specific event types within each category
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// A new peer connected to the VPN
    PeerConnected,
    /// A peer disconnected from the VPN
    PeerDisconnected,
    /// An encrypted session was established with a peer
    SessionEstablished,
    /// A session exceeded its maximum age and was expired
    SessionExpired,
    /// A peer's UDP endpoint address changed (NAT traversal / roaming)
    EndpointChanged,

    /// A handshake initiation was sent to a peer
    HandshakeInitiated,
    /// A handshake completed successfully
    HandshakeCompleted,
    /// A handshake failed (timeout, crypto error)
    HandshakeFailed,
    /// A handshake was rejected (revoked key, policy denial)
    HandshakeRejected,

    /// A packet was allowed by the policy engine
    PacketAllowed,
    /// A packet was denied by the policy engine
    PacketDenied,
    /// Access control policy was loaded from file
    PolicyLoaded,
    /// Access control policy was reloaded (SIGHUP)
    PolicyReloaded,
    /// A policy violation was detected
    PolicyViolation,

    /// Key rotation was initiated for a peer
    KeyRotationInitiated,
    /// Key rotation completed successfully
    KeyRotationCompleted,
    /// A peer's key was revoked
    KeyRevoked,
    /// A peer's key was suspended (temporarily)
    KeySuspended,
    /// A previously revoked/suspended key was reinstated
    KeyReinstated,
    /// A peer's key expired (exceeded max age)
    KeyExpired,
    /// The certificate revocation list was loaded from disk
    RevocationListLoaded,
    /// The certificate revocation list was updated
    RevocationListUpdated,

    /// A peer was added to the configuration
    PeerAdded,
    /// A peer was removed from the configuration
    PeerRemoved,
    /// A configured peer's settings were changed (config reload)
    PeerUpdated,
    /// The daemon configuration was reloaded (SIGHUP)
    ConfigReloaded,
    /// The DyberVPN daemon started
    DaemonStarted,
    /// The DyberVPN daemon stopped
    DaemonStopped,

    /// A peer enrollment was requested via the enrollment API
    EnrollmentRequested,
    /// A peer enrollment was approved
    EnrollmentApproved,
    /// A peer enrollment was denied
    EnrollmentDenied,

    /// A packet was forwarded between peers (server mode)
    PacketForwarded,

    /// A system-level error occurred
    SystemError,
    /// A system-level warning was raised
    SystemWarning,

    /// Repetitive audit records were rate-limited; the record counts them
    AuditRecordsSuppressed,
    /// The audit log was rotated; the first record of the new file links to
    /// the last record of the rotated one
    AuditLogRotated,
    /// The hash chain was continued past a truncated or corrupt tail, or
    /// started in a log written by an older version
    AuditChainRestarted,
}

/// Outcome of the event
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOutcome {
    /// The action completed successfully
    Success,
    /// The action failed (non-security failure)
    Failure,
    /// The action was denied by policy or revocation
    Denied,
    /// An error occurred during the action
    Error,
}

/// A single audit event record (one line of NDJSON)
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    /// RFC 3339 UTC timestamp
    pub timestamp: String,
    /// Unique event ID (monotonically increasing per process)
    pub event_id: u64,
    /// Event category
    pub category: EventCategory,
    /// Specific event type
    pub event_type: EventType,
    /// Outcome
    pub outcome: EventOutcome,
    /// Peer identity — public key fingerprint (first 8 hex chars)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Peer human-readable name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// Source IP address (of the peer's UDP endpoint, or packet source)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// Destination IP address (of the packet or connection target)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_ip: Option<String>,
    /// Destination port (for policy events)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_port: Option<u16>,
    /// IP protocol number (6=TCP, 17=UDP, 1=ICMP)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u8>,
    /// VPN interface name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Human-readable description
    pub message: String,
    /// Bytes transferred (for data plane events)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Policy rule that matched (for policy events)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_rule: Option<String>,
    /// Operating mode at time of event
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Session duration in seconds (for disconnect events)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_duration_secs: Option<u64>,
    /// Reason for failure/denial
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Server hostname
    pub hostname: String,
    /// DyberVPN version
    pub version: String,
}

// ─── Audit Logger ────────────────────────────────────────────────────────────

/// Configuration for the audit logger
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Whether audit logging is enabled
    pub enabled: bool,
    /// Path to the audit log file (NDJSON format)
    pub path: PathBuf,
    /// Maximum size in bytes before rotation
    pub max_size_bytes: u64,
    /// Number of rotated log files to keep
    pub rotate_count: u32,
    /// Whether to log data plane (per-packet) events
    pub log_data_packets: bool,
    /// Which event categories to log (empty = all)
    pub categories: Vec<EventCategory>,
    /// VPN interface name (set at init)
    pub interface_name: String,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("/var/log/dybervpn/audit.jsonl"),
            max_size_bytes: 100 * 1024 * 1024, // 100 MB
            rotate_count: 10,
            log_data_packets: false,
            categories: Vec::new(), // empty = all
            interface_name: "dvpn0".to_string(),
        }
    }
}

/// Thread-safe audit logger
///
/// Designed for hot-path use — the `log()` method is cheap when audit is
/// disabled and uses a single mutex on the file handle otherwise.
#[derive(Clone)]
pub struct AuditLogger {
    inner: Arc<AuditLoggerInner>,
}

struct AuditLoggerInner {
    config: AuditConfig,
    /// Hash-chained writer (`None` when disabled or the log is unusable)
    writer: Mutex<Option<ChainWriter>>,
    event_counter: std::sync::atomic::AtomicU64,
    hostname: String,
    /// Per (kind, peer) counters for rate-limited records
    throttle: Mutex<HashMap<String, ThrottleState>>,
}

/// Rate-limit state of one kind of record for one peer.
struct ThrottleState {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
    category: EventCategory,
    event_type: EventType,
    outcome: EventOutcome,
    peer_id: Option<String>,
    peer_name: Option<String>,
}

/// What a throttled record is about (used for its throttle key and summary).
struct ThrottleSubject<'a> {
    kind: &'static str,
    category: EventCategory,
    event_type: EventType,
    outcome: EventOutcome,
    peer_key: &'a [u8; 32],
    peer_name: Option<&'a str>,
}

/// A summary of suppressed records, written once their window ends.
struct SuppressedSummary {
    count: u64,
    category: EventCategory,
    event_type: EventType,
    outcome: EventOutcome,
    peer_id: Option<String>,
    peer_name: Option<String>,
}

/// Create the audit log directory (0750 on Unix when it is created here).
fn create_audit_dir(dir: &Path) {
    if dir.as_os_str().is_empty() {
        return;
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o750);
    }
    let _ = builder.create(dir);
}

/// Open a private (0600 on Unix) file with the given options. An existing
/// file readable by group or others is tightened to 0600 (TUN-12).
fn open_private(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// Open the audit log for appending (and reading its tail).
fn open_audit_file(path: &Path) -> io::Result<File> {
    open_private(
        path,
        OpenOptions::new().read(true).append(true).create(true),
    )
}

// ─── Hash chain ──────────────────────────────────────────────────────────────

/// SHA-256 (lowercase hex) of one log line: its exact bytes, without the
/// terminating newline.
pub fn line_hash(line: &[u8]) -> String {
    hex::encode(Sha256::digest(line))
}

/// Path of the lock file that serializes appends across processes.
pub fn lock_path(log_path: &Path) -> PathBuf {
    let mut name = log_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    log_path.with_file_name(name)
}

/// Path of the `n`-th rotated file (`audit.jsonl.1` is the newest).
pub fn rotated_path(log_path: &Path, n: u32) -> PathBuf {
    let mut name = log_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{}", n));
    log_path.with_file_name(name)
}

/// The rotated files of `log_path` that exist, oldest first, followed by
/// `log_path` itself: the order in which the chain runs.
pub fn chain_files(log_path: &Path) -> Vec<PathBuf> {
    let mut rotated = Vec::new();
    let mut n = 1;
    while rotated_path(log_path, n).is_file() {
        rotated.push(rotated_path(log_path, n));
        n += 1;
    }
    rotated.reverse();
    rotated.push(log_path.to_path_buf());
    rotated
}

/// A record line, with the hash-chain fields added to the event.
#[derive(Serialize)]
struct ChainedRecord<'a> {
    #[serde(flatten)]
    event: &'a AuditEvent,
    /// Position in the chain (+1 per record, across rotation)
    seq: u64,
    /// SHA-256 of the previous record's line, or [`GENESIS_HASH`]
    prev_hash: &'a str,
    /// Chain-restart records: size of the skipped (corrupt) bytes before them
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_bytes: Option<u64>,
    /// Chain-restart records: SHA-256 of the skipped bytes
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_sha256: Option<String>,
}

/// The hash-chain fields of a record line, as read back.
#[derive(Debug, Clone, Deserialize)]
struct ChainFields {
    seq: u64,
    prev_hash: String,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    skipped_bytes: Option<u64>,
    #[serde(default)]
    skipped_sha256: Option<String>,
}

impl ChainFields {
    fn is_marker(&self, event_type: &str) -> bool {
        self.event_type.as_deref() == Some(event_type)
    }

    /// Whether this record declares exactly `gap` as skipped bytes.
    fn acknowledges(&self, gap: &[u8]) -> bool {
        (self.is_marker("audit_chain_restarted") || self.is_marker("audit_log_rotated"))
            && self.skipped_bytes == Some(gap.len() as u64)
            && self.skipped_sha256.as_deref() == Some(line_hash(gap).as_str())
    }
}

/// What a log line is.
enum LineKind {
    /// A hash-chained record
    Chained(ChainFields),
    /// A JSON record without chain fields (written by DyberVPN < 0.4)
    Legacy,
    /// Anything else (truncated write, garbage, a broken chain field)
    Invalid,
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn classify(line: &[u8]) -> LineKind {
    let value: serde_json::Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => return LineKind::Invalid,
    };
    let Some(obj) = value.as_object() else {
        return LineKind::Invalid;
    };
    if !obj.contains_key("seq") && !obj.contains_key("prev_hash") {
        return LineKind::Legacy;
    }
    match serde_json::from_value::<ChainFields>(value) {
        Ok(f) if is_hex_sha256(&f.prev_hash) => LineKind::Chained(f),
        _ => LineKind::Invalid,
    }
}

fn read_at(file: &mut File, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    Read::take(&mut *file, len).read_to_end(&mut buf)?;
    if (buf.len() as u64) < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "audit log shrank while being read",
        ));
    }
    Ok(buf)
}

/// The last complete line of a log file that is a chained record.
struct LastRecord {
    /// The line, without its newline
    line: Vec<u8>,
    fields: ChainFields,
    /// Offset just past the line's newline
    end: u64,
}

/// Find the last complete (newline-terminated) chained record in the first
/// `len` bytes of `file`, reading backwards in growing windows.
fn find_last_record(file: &mut File, len: u64) -> io::Result<Option<LastRecord>> {
    let mut window = TAIL_SCAN_WINDOW.min(len);
    loop {
        let start = len - window;
        let buf = read_at(file, start, window)?;
        // Line ends ('\n' positions + 1), from the back.
        let mut end = match buf.iter().rposition(|&b| b == b'\n') {
            Some(i) => i + 1,
            None if start == 0 => return Ok(None),
            None => {
                window = (window * 4).min(len);
                continue;
            }
        };
        loop {
            let line_start = buf[..end - 1]
                .iter()
                .rposition(|&b| b == b'\n')
                .map(|i| i + 1);
            let line_start = match line_start {
                Some(s) => s,
                // The first line of the window may have been cut off.
                None if start > 0 => break,
                None => 0,
            };
            let line = &buf[line_start..end - 1];
            if let LineKind::Chained(fields) = classify(line) {
                return Ok(Some(LastRecord {
                    line: line.to_vec(),
                    fields,
                    end: start + end as u64,
                }));
            }
            if line_start == 0 {
                return Ok(None);
            }
            end = line_start;
        }
        if start == 0 {
            return Ok(None);
        }
        window = (window * 4).min(len);
    }
}

/// Where the chain stands, as far as this writer knows.
struct ChainState {
    next_seq: u64,
    prev_hash: String,
    /// Exact bytes of the last line in the file (empty: the file is empty)
    last_line: Vec<u8>,
}

impl ChainState {
    fn genesis() -> Self {
        Self {
            next_seq: 1,
            prev_hash: GENESIS_HASH.to_string(),
            last_line: Vec::new(),
        }
    }

    fn after(record: &LastRecord) -> Self {
        Self {
            next_seq: record.fields.seq.saturating_add(1),
            prev_hash: line_hash(&record.line),
            last_line: record.line.clone(),
        }
    }
}

/// Bytes a chain-restart or rotation record declares as skipped.
struct Skipped {
    bytes: u64,
    sha256: String,
}

impl Skipped {
    fn of(gap: &[u8]) -> Option<Self> {
        (!gap.is_empty()).then(|| Self {
            bytes: gap.len() as u64,
            sha256: line_hash(gap),
        })
    }
}

/// Holds the cross-process append lock until dropped.
struct AppendLock<'a>(&'a File);

impl<'a> AppendLock<'a> {
    fn acquire(file: &'a File) -> io::Result<Self> {
        file.lock()?;
        Ok(Self(file))
    }
}

impl Drop for AppendLock<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Appends hash-chained records to the log file.
struct ChainWriter {
    path: PathBuf,
    /// `<log>.lock`, locked exclusively for every append
    lock: Arc<File>,
    /// `None` until the chain has been read from the file
    state: Option<ChainState>,
}

impl ChainWriter {
    fn open(path: &Path) -> io::Result<Self> {
        let lock = open_private(
            &lock_path(path),
            OpenOptions::new().read(true).write(true).create(true),
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Arc::new(lock),
            state: None,
        })
    }

    /// Bring the chain state in line with the file (and record a restart or
    /// a continuation if needed) without appending an event.
    fn sync_now(&mut self, inner: &AuditLoggerInner) -> io::Result<()> {
        let lock = Arc::clone(&self.lock);
        let _guard = AppendLock::acquire(&lock)?;
        let mut file = open_audit_file(&self.path)?;
        self.sync(inner, &mut file)
    }

    /// Append one event under the cross-process lock, rotating afterwards if
    /// the file has grown past the limit.
    fn append(&mut self, inner: &AuditLoggerInner, event: &AuditEvent) -> io::Result<()> {
        let lock = Arc::clone(&self.lock);
        let _guard = AppendLock::acquire(&lock)?;
        let mut file = open_audit_file(&self.path)?;
        self.sync(inner, &mut file)?;
        self.write_record(&mut file, event, None)?;
        let len = file.metadata()?.len();
        drop(file);
        if len > inner.config.max_size_bytes {
            self.rotate(inner)?;
        }
        Ok(())
    }

    /// Check that the file still ends with the line this writer knows as
    /// the last one; otherwise (another process wrote, the file was rotated,
    /// truncated or damaged) re-read the chain from the file.
    fn sync(&mut self, inner: &AuditLoggerInner, file: &mut File) -> io::Result<()> {
        let len = file.metadata()?.len();
        if let Some(state) = &self.state {
            let n = state.last_line.len() as u64 + 1;
            let current = if state.last_line.is_empty() {
                len == 0
            } else if len >= n {
                let tail = read_at(file, len - n, n)?;
                tail[..tail.len() - 1] == state.last_line[..] && tail[tail.len() - 1] == b'\n'
            } else {
                false
            };
            if current {
                return Ok(());
            }
        }
        self.recover(inner, file, len)
    }

    /// Pick the chain up from the file (see the module documentation).
    fn recover(&mut self, inner: &AuditLoggerInner, file: &mut File, len: u64) -> io::Result<()> {
        if len == 0 {
            // A new file: continue from the newest rotated file, if any.
            let previous = rotated_path(&self.path, 1);
            let found = match File::open(&previous) {
                Ok(mut prev) => {
                    let prev_len = prev.metadata()?.len();
                    match find_last_record(&mut prev, prev_len)? {
                        Some(record) => {
                            let gap = read_at(&mut prev, record.end, prev_len - record.end)?;
                            Some((record, gap))
                        }
                        None => None,
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            match found {
                Some((record, gap)) => {
                    self.state = Some(ChainState::after(&record));
                    let ev = inner.make_event(
                        EventCategory::System,
                        EventType::AuditLogRotated,
                        EventOutcome::Success,
                        format!(
                            "Audit log chain continues from {} (last seq {})",
                            previous.display(),
                            record.fields.seq
                        ),
                    );
                    self.write_record(file, &ev, Skipped::of(&gap))?;
                }
                None => self.state = Some(ChainState::genesis()),
            }
            return Ok(());
        }

        let last = find_last_record(file, len)?;
        let gap_start = last.as_ref().map(|r| r.end).unwrap_or(len);
        let mut gap = read_at(file, gap_start, len - gap_start)?;
        // Never append to a partial line.
        if gap_start < len && gap.last() != Some(&b'\n') {
            file.write_all(b"\n")?;
            gap.push(b'\n');
        } else if last.is_none() && len > 0 {
            let end = read_at(file, len - 1, 1)?;
            if end[0] != b'\n' {
                file.write_all(b"\n")?;
            }
        }

        match last {
            Some(record) => {
                self.state = Some(ChainState::after(&record));
                if !gap.is_empty() {
                    tracing::warn!(
                        "Audit log {}: {} bytes after record seq {} are truncated or corrupt; \
                         the chain continues past them",
                        self.path.display(),
                        gap.len(),
                        record.fields.seq
                    );
                    let mut ev = inner.make_event(
                        EventCategory::System,
                        EventType::AuditChainRestarted,
                        EventOutcome::Error,
                        format!(
                            "Audit log tail after record seq {} was truncated or corrupt ({} \
                             bytes); the hash chain continues past it",
                            record.fields.seq,
                            gap.len()
                        ),
                    );
                    ev.reason = Some("tail_truncated_or_corrupt".to_string());
                    self.write_record(file, &ev, Skipped::of(&gap))?;
                }
            }
            None => {
                tracing::warn!(
                    "Audit log {} has no hash-chained records (older version or unreadable); \
                     a new chain starts after them",
                    self.path.display()
                );
                self.state = Some(ChainState::genesis());
                let mut ev = inner.make_event(
                    EventCategory::System,
                    EventType::AuditChainRestarted,
                    EventOutcome::Success,
                    "The existing audit log has no hash-chained records (written by an older \
                     version, or unreadable); a new hash chain starts here",
                );
                ev.reason = Some("no_chained_records".to_string());
                self.write_record(file, &ev, None)?;
            }
        }
        Ok(())
    }

    /// Serialize `event` with the next chain fields and append it.
    fn write_record(
        &mut self,
        file: &mut File,
        event: &AuditEvent,
        skipped: Option<Skipped>,
    ) -> io::Result<()> {
        let state = self.state.get_or_insert_with(ChainState::genesis);
        let (skipped_bytes, skipped_sha256) = match skipped {
            Some(s) => (Some(s.bytes), Some(s.sha256)),
            None => (None, None),
        };
        let record = ChainedRecord {
            event,
            seq: state.next_seq,
            prev_hash: &state.prev_hash,
            skipped_bytes,
            skipped_sha256,
        };
        let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
        line.push(b'\n');
        file.write_all(&line)?;
        line.pop();
        state.prev_hash = line_hash(&line);
        state.next_seq = state.next_seq.saturating_add(1);
        state.last_line = line;
        Ok(())
    }

    /// Rotate: audit.jsonl.(N-1) -> .N, …, audit.jsonl -> .1, then start the
    /// new file with a record that links to the last one of the old file.
    fn rotate(&mut self, inner: &AuditLoggerInner) -> io::Result<()> {
        let path = self.path.clone();
        let count = inner.config.rotate_count;
        for i in (1..count).rev() {
            let _ = fs::rename(rotated_path(&path, i), rotated_path(&path, i + 1));
        }
        let rotated = rotated_path(&path, 1);
        if let Err(e) = fs::rename(&path, &rotated) {
            tracing::warn!("Audit log rotation of {} failed: {}", path.display(), e);
            return Ok(());
        }
        let last_seq = self
            .state
            .as_ref()
            .map(|s| s.next_seq.saturating_sub(1))
            .unwrap_or(0);
        let mut file = open_audit_file(&path)?;
        let ev = inner.make_event(
            EventCategory::System,
            EventType::AuditLogRotated,
            EventOutcome::Success,
            format!(
                "Audit log rotated to {}; the hash chain continues from seq {}",
                rotated.display(),
                last_seq
            ),
        );
        self.write_record(&mut file, &ev, None)?;
        tracing::info!(
            "Audit log rotated: {} -> {}",
            path.display(),
            rotated.display()
        );
        Ok(())
    }
}

// ─── Chain verification ──────────────────────────────────────────────────────

/// Where and why a hash chain is broken.
#[derive(Debug, Clone, Serialize)]
pub struct ChainBreak {
    /// File containing the first broken record
    pub file: String,
    /// 1-based line number in that file
    pub line: u64,
    /// Sequence number of the broken record, if it has one
    pub seq: Option<u64>,
    /// What is wrong
    pub reason: String,
}

/// Result of [`verify_chain`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct ChainReport {
    /// Files checked, in chain order
    pub files: Vec<String>,
    /// Lines read
    pub lines: u64,
    /// Hash-chained records checked
    pub records: u64,
    /// Lines before the start of the chain (older version, or unreadable);
    /// the chain says nothing about them
    pub uncovered_lines: u64,
    /// Sequence number of the first chained record
    pub first_seq: Option<u64>,
    /// Sequence number of the last chained record
    pub last_seq: Option<u64>,
    /// SHA-256 of the last chained record's line (anchor it off-host to
    /// detect later truncation)
    pub head_hash: Option<String>,
    /// Things worth knowing that do not break the chain
    pub notes: Vec<String>,
    /// The first broken record, if any
    pub error: Option<ChainBreak>,
}

impl ChainReport {
    /// Whether the whole chain verified.
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// Check the hash chain of one or more audit log files, given oldest first
/// (e.g. `audit.jsonl.2, audit.jsonl.1, audit.jsonl`; see [`chain_files`]).
///
/// Reports the first broken record: a line that is not a valid record, a
/// record whose `prev_hash` is not the SHA-256 of the line before it, or a
/// sequence number that does not follow the previous one. Corrupt bytes that
/// a chain-restart record declares (size and SHA-256) are accepted, as are
/// unchained records before the start of the chain; both are noted. An I/O
/// error reading a file is returned as `Err`.
pub fn verify_chain(files: &[PathBuf]) -> io::Result<ChainReport> {
    let mut report = ChainReport {
        files: files.iter().map(|p| p.display().to_string()).collect(),
        ..ChainReport::default()
    };
    // (seq, hash) of the last chained record
    let mut last: Option<(u64, String)> = None;
    // Invalid lines since the last chained record, and where they started
    let mut gap: Vec<u8> = Vec::new();
    let mut gap_at: Option<(String, u64, bool)> = None;

    for path in files {
        let name = path.display().to_string();
        let mut reader = BufReader::new(File::open(path)?);
        let mut lineno = 0u64;
        loop {
            let mut segment = Vec::new();
            if reader.read_until(b'\n', &mut segment)? == 0 {
                break;
            }
            lineno += 1;
            report.lines += 1;
            let complete = segment.last() == Some(&b'\n');
            let line = if complete {
                &segment[..segment.len() - 1]
            } else {
                &segment[..]
            };
            let kind = if complete {
                classify(line)
            } else {
                LineKind::Invalid
            };
            let fields = match kind {
                LineKind::Chained(f) => f,
                other => {
                    if last.is_none() {
                        report.uncovered_lines += 1;
                    } else {
                        if gap.is_empty() {
                            let legacy = matches!(other, LineKind::Legacy);
                            gap_at = Some((name.clone(), lineno, legacy));
                        }
                        gap.extend_from_slice(&segment);
                    }
                    continue;
                }
            };

            let broken = |reason: String| ChainBreak {
                file: name.clone(),
                line: lineno,
                seq: Some(fields.seq),
                reason,
            };
            match &last {
                None => {
                    if fields.prev_hash == GENESIS_HASH {
                        if fields.seq != 1 {
                            report.error = Some(broken(format!(
                                "the first record links to the genesis value but has seq {} \
                                 instead of 1",
                                fields.seq
                            )));
                            return Ok(report);
                        }
                    } else if lineno == 1 && fields.is_marker("audit_log_rotated") {
                        report.notes.push(format!(
                            "{} starts with a rotation record (seq {}) that links to an earlier \
                             file that was not given; that link was not checked (pass the \
                             rotated files too, oldest first)",
                            name, fields.seq
                        ));
                    } else {
                        report.error = Some(broken(
                            "the first hash-chained record does not link to the genesis value: \
                             records before it are missing"
                                .to_string(),
                        ));
                        return Ok(report);
                    }
                    if report.uncovered_lines > 0 {
                        report.notes.push(format!(
                            "{} line(s) before the start of the chain (written by an older \
                             version, or unreadable) are not covered by it",
                            report.uncovered_lines
                        ));
                    }
                }
                Some((prev_seq, prev_hash)) => {
                    let links =
                        fields.prev_hash == *prev_hash && fields.seq == prev_seq.saturating_add(1);
                    if !gap.is_empty() {
                        let (gap_file, gap_line, legacy) =
                            gap_at.take().expect("gap start is recorded");
                        if links && fields.acknowledges(&gap) {
                            report.notes.push(format!(
                                "{} truncated or corrupt byte(s) at {} line {} are declared by \
                                 the chain-restart record seq {} ({} line {})",
                                gap.len(),
                                gap_file,
                                gap_line,
                                fields.seq,
                                name,
                                lineno
                            ));
                            gap.clear();
                        } else {
                            report.error = Some(ChainBreak {
                                file: gap_file,
                                line: gap_line,
                                seq: None,
                                reason: if legacy {
                                    "a record without hash-chain fields inside the chain \
                                     (inserted, or its chain fields were removed)"
                                        .to_string()
                                } else {
                                    "not a valid audit record (edited, inserted or truncated)"
                                        .to_string()
                                },
                            });
                            return Ok(report);
                        }
                    } else if fields.prev_hash != *prev_hash {
                        report.error = Some(broken(format!(
                            "prev_hash does not match the SHA-256 of the previous record (seq \
                             {}): that record was modified, or records were deleted, inserted \
                             or reordered here",
                            prev_seq
                        )));
                        return Ok(report);
                    } else if fields.seq != prev_seq.saturating_add(1) {
                        report.error = Some(broken(format!(
                            "sequence number {} does not follow {}: records were deleted, \
                             inserted or reordered here",
                            fields.seq, prev_seq
                        )));
                        return Ok(report);
                    }
                }
            }

            report.records += 1;
            report.first_seq.get_or_insert(fields.seq);
            report.last_seq = Some(fields.seq);
            last = Some((fields.seq, line_hash(line)));
        }
    }

    if let Some((file, line, legacy)) = gap_at {
        report.error = Some(ChainBreak {
            file,
            line,
            seq: None,
            reason: if legacy {
                "a record without hash-chain fields after the chain (inserted, or its chain \
                 fields were removed)"
                    .to_string()
            } else {
                "not a valid audit record at the end of the log (truncated write or tampering; \
                 if the daemon crashed, its next start records a chain restart)"
                    .to_string()
            },
        });
        return Ok(report);
    }
    if last.is_none() && report.lines > 0 {
        report.error = Some(ChainBreak {
            file: report.files.last().cloned().unwrap_or_default(),
            line: report.lines,
            seq: None,
            reason: "no hash-chained records found (log written by DyberVPN < 0.4?)".to_string(),
        });
    } else if report.lines == 0 {
        report.notes.push("the log is empty".to_string());
    }
    report.head_hash = last.map(|(_, hash)| hash);
    Ok(report)
}

impl AuditLogger {
    /// Create a new audit logger
    ///
    /// When enabled, the existing log (if any) is read to continue its hash
    /// chain; a truncated or corrupt tail is recorded with an
    /// `audit_chain_restarted` record right away.
    pub fn new(config: AuditConfig) -> Self {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let writer = if config.enabled {
            // Ensure parent directory exists
            if let Some(parent) = config.path.parent() {
                create_audit_dir(parent);
            }
            match ChainWriter::open(&config.path) {
                Ok(w) => Some(w),
                Err(e) => {
                    tracing::error!(
                        "Failed to open audit log {}: {} — audit logging disabled",
                        config.path.display(),
                        e
                    );
                    None
                }
            }
        } else {
            None
        };

        let logger = Self {
            inner: Arc::new(AuditLoggerInner {
                config,
                writer: Mutex::new(writer),
                event_counter: std::sync::atomic::AtomicU64::new(1),
                hostname,
                throttle: Mutex::new(HashMap::new()),
            }),
        };

        let inner = &logger.inner;
        let mut guard = match inner.writer.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(writer) = guard.as_mut() {
            match writer.sync_now(inner) {
                Ok(()) => tracing::info!("Audit log opened: {}", inner.config.path.display()),
                Err(e) => {
                    tracing::error!(
                        "Failed to open audit log {}: {} — audit logging disabled",
                        inner.config.path.display(),
                        e
                    );
                    *guard = None;
                }
            }
        }
        drop(guard);
        logger
    }

    /// Whether a record of this category would be written at all.
    fn would_log(&self, category: EventCategory) -> bool {
        let config = &self.inner.config;
        config.enabled
            && (config.categories.is_empty() || config.categories.contains(&category))
            && (category != EventCategory::DataPlane || config.log_data_packets)
    }

    /// Decide whether a rate-limited record may be written now.
    ///
    /// Call this *before* building the event, so suppressed records do not
    /// consume event IDs. Summaries of windows that have ended are written
    /// from here and from [`flush_suppressed`](Self::flush_suppressed).
    fn admit(&self, subject: ThrottleSubject<'_>) -> bool {
        if !self.would_log(subject.category) {
            return false;
        }

        let now = Instant::now();
        let peer_id = hex::encode(&subject.peer_key[..8]);
        let mut key = format!("{}:{}", subject.kind, peer_id);
        let mut summaries = Vec::new();

        let admitted = {
            let mut map = match self.inner.throttle.lock() {
                Ok(m) => m,
                Err(poisoned) => poisoned.into_inner(),
            };

            if !map.contains_key(&key) && map.len() >= THROTTLE_MAX_KEYS {
                Self::drain_expired(&mut map, now, &mut summaries);
                if map.len() >= THROTTLE_MAX_KEYS {
                    // Still full: account this record to one shared bucket.
                    key = format!("{}:overflow", subject.kind);
                }
            }

            let state = map.entry(key).or_insert_with(|| ThrottleState {
                window_start: now,
                emitted: 0,
                suppressed: 0,
                category: subject.category,
                event_type: subject.event_type,
                outcome: subject.outcome,
                peer_id: Some(peer_id),
                peer_name: subject.peer_name.map(String::from),
            });

            if now.duration_since(state.window_start) >= THROTTLE_WINDOW {
                if state.suppressed > 0 {
                    summaries.push(Self::summary_parts(state));
                }
                state.window_start = now;
                state.emitted = 0;
                state.suppressed = 0;
            }

            if state.emitted < THROTTLE_MAX_PER_WINDOW {
                state.emitted += 1;
                true
            } else {
                state.suppressed += 1;
                false
            }
        };

        for summary in summaries {
            self.log_summary(summary);
        }
        admitted
    }

    /// Remove throttle entries whose window has ended, collecting a summary
    /// for each one that suppressed records.
    fn drain_expired(
        map: &mut HashMap<String, ThrottleState>,
        now: Instant,
        summaries: &mut Vec<SuppressedSummary>,
    ) {
        map.retain(|_, state| {
            if now.duration_since(state.window_start) < THROTTLE_WINDOW {
                return true;
            }
            if state.suppressed > 0 {
                summaries.push(Self::summary_parts(state));
            }
            false
        });
    }

    fn summary_parts(state: &ThrottleState) -> SuppressedSummary {
        SuppressedSummary {
            count: state.suppressed,
            category: state.category,
            event_type: state.event_type,
            outcome: state.outcome,
            peer_id: state.peer_id.clone(),
            peer_name: state.peer_name.clone(),
        }
    }

    fn log_summary(&self, summary: SuppressedSummary) {
        let mut ev = self.build_event(
            summary.category,
            EventType::AuditRecordsSuppressed,
            summary.outcome,
            format!(
                "Suppressed {} repetitive {:?} audit records for peer {} in the last {}s",
                summary.count,
                summary.event_type,
                summary
                    .peer_name
                    .as_deref()
                    .or(summary.peer_id.as_deref())
                    .unwrap_or("unknown"),
                THROTTLE_WINDOW.as_secs(),
            ),
        );
        ev.peer_id = summary.peer_id;
        ev.peer_name = summary.peer_name;
        ev.reason = Some(format!(
            "rate_limited: {} x {:?}",
            summary.count, summary.event_type
        ));
        self.log(ev);
    }

    /// Write "suppressed N records" summaries for rate-limit windows that have
    /// ended, and forget idle peers. The daemon calls this periodically.
    pub fn flush_suppressed(&self) {
        if !self.inner.config.enabled {
            return;
        }
        let mut summaries = Vec::new();
        {
            let mut map = match self.inner.throttle.lock() {
                Ok(m) => m,
                Err(poisoned) => poisoned.into_inner(),
            };
            Self::drain_expired(&mut map, Instant::now(), &mut summaries);
        }
        for summary in summaries {
            self.log_summary(summary);
        }
    }

    /// Create a disabled audit logger (no-op)
    pub fn disabled() -> Self {
        Self::new(AuditConfig::default())
    }

    /// Check if audit logging is enabled
    pub fn is_enabled(&self) -> bool {
        self.inner.config.enabled
    }

    /// Log an audit event. Returns immediately if disabled or if the
    /// event category is filtered out.
    pub fn log(&self, event: AuditEvent) {
        if !self.inner.config.enabled {
            return;
        }

        // Check category filter
        if !self.inner.config.categories.is_empty()
            && !self.inner.config.categories.contains(&event.category)
        {
            return;
        }

        // Skip data plane events unless explicitly enabled
        if event.category == EventCategory::DataPlane && !self.inner.config.log_data_packets {
            return;
        }

        // One NDJSON line with the hash-chain fields, appended under the
        // in-process mutex and the cross-process lock file.
        let inner = &*self.inner;
        let mut guard = match inner.writer.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("Audit log lock poisoned: {}", e);
                return;
            }
        };
        if let Some(writer) = guard.as_mut() {
            if let Err(e) = writer.append(inner, &event) {
                tracing::warn!("Failed to write audit event: {}", e);
            }
        }
        drop(guard);

        // Also emit to tracing at debug level for console visibility
        tracing::debug!(
            audit_category = ?event.category,
            audit_type = ?event.event_type,
            audit_outcome = ?event.outcome,
            peer = ?event.peer_id,
            "{}",
            event.message
        );
    }

    /// Build an event with common fields pre-filled
    pub fn build_event(
        &self,
        category: EventCategory,
        event_type: EventType,
        outcome: EventOutcome,
        message: impl Into<String>,
    ) -> AuditEvent {
        self.inner
            .make_event(category, event_type, outcome, message)
    }

    // ─── Convenience methods ─────────────────────────────────────────────

    /// Log daemon startup
    pub fn log_daemon_started(&self, mode: &str, peer_count: usize) {
        let mut ev = self.build_event(
            EventCategory::System,
            EventType::DaemonStarted,
            EventOutcome::Success,
            format!(
                "DyberVPN daemon started in {} mode with {} peers",
                mode, peer_count
            ),
        );
        ev.mode = Some(mode.to_string());
        self.log(ev);
    }

    /// Log daemon shutdown
    pub fn log_daemon_stopped(&self, reason: &str) {
        let ev = self.build_event(
            EventCategory::System,
            EventType::DaemonStopped,
            EventOutcome::Success,
            format!("DyberVPN daemon stopped: {}", reason),
        );
        self.log(ev);
    }

    /// Log peer session established
    pub fn log_session_established(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        endpoint: SocketAddr,
    ) {
        let mut ev = self.build_event(
            EventCategory::Connection,
            EventType::SessionEstablished,
            EventOutcome::Success,
            format!(
                "Session established with peer {} from {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                endpoint
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.source_ip = Some(endpoint.ip().to_string());
        self.log(ev);
    }

    /// Log peer disconnected
    pub fn log_peer_disconnected(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        reason: &str,
        duration_secs: Option<u64>,
        tx_bytes: u64,
        rx_bytes: u64,
    ) {
        let mut ev = self.build_event(
            EventCategory::Connection,
            EventType::PeerDisconnected,
            EventOutcome::Success,
            format!(
                "Peer {} disconnected: {} (tx={}, rx={})",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                reason,
                tx_bytes,
                rx_bytes,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.session_duration_secs = duration_secs;
        ev.bytes = Some(tx_bytes + rx_bytes);
        ev.reason = Some(reason.to_string());
        self.log(ev);
    }

    /// Log handshake event
    pub fn log_handshake(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        endpoint: SocketAddr,
        event_type: EventType,
        outcome: EventOutcome,
        detail: &str,
    ) {
        if !self.would_log(EventCategory::Handshake) {
            return;
        }
        if matches!(
            event_type,
            EventType::HandshakeRejected | EventType::HandshakeFailed
        ) && !self.admit(ThrottleSubject {
            kind: "handshake-rejected",
            category: EventCategory::Handshake,
            event_type,
            outcome,
            peer_key,
            peer_name,
        }) {
            return;
        }
        let mut ev = self.build_event(
            EventCategory::Handshake,
            event_type,
            outcome,
            format!(
                "Handshake {} for peer {} from {}: {}",
                match event_type {
                    EventType::HandshakeInitiated => "initiated",
                    EventType::HandshakeCompleted => "completed",
                    EventType::HandshakeFailed => "failed",
                    EventType::HandshakeRejected => "rejected",
                    _ => "event",
                },
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                endpoint,
                detail,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.source_ip = Some(endpoint.ip().to_string());
        self.log(ev);
    }

    /// Log a policy decision (allow/deny)
    #[allow(clippy::too_many_arguments)]
    pub fn log_policy_decision(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        protocol: Option<u8>,
        allowed: bool,
        rule_name: &str,
    ) {
        if !self.would_log(EventCategory::Policy) {
            return;
        }
        let outcome = if allowed {
            EventOutcome::Success
        } else {
            EventOutcome::Denied
        };
        let event_type = if allowed {
            EventType::PacketAllowed
        } else {
            EventType::PacketDenied
        };
        // A peer can trigger denials at packet rate: rate-limit them.
        if !allowed
            && !self.admit(ThrottleSubject {
                kind: "policy-deny",
                category: EventCategory::Policy,
                event_type,
                outcome,
                peer_key,
                peer_name,
            })
        {
            return;
        }

        let proto_str = match protocol {
            Some(6) => "TCP",
            Some(17) => "UDP",
            Some(1) => "ICMP",
            Some(n) => &format!("proto:{}", n),
            None => "unknown",
        };

        let mut ev = self.build_event(
            EventCategory::Policy,
            event_type,
            outcome,
            format!(
                "Policy {}: peer {} {} -> {}:{} ({}) rule={}",
                if allowed { "ALLOW" } else { "DENY" },
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                src_ip,
                dst_ip,
                dst_port.map(|p| p.to_string()).unwrap_or_default(),
                proto_str,
                rule_name,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.source_ip = Some(src_ip.to_string());
        ev.dest_ip = Some(dst_ip.to_string());
        ev.dest_port = dst_port;
        ev.protocol = protocol;
        ev.policy_rule = Some(rule_name.to_string());
        self.log(ev);
    }

    /// Log key revocation
    pub fn log_key_revoked(&self, peer_key: &[u8; 32], peer_name: Option<&str>, reason: &str) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::KeyRevoked,
            EventOutcome::Success,
            format!(
                "Key revoked for peer {}: {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                reason,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.reason = Some(reason.to_string());
        self.log(ev);
    }

    /// Log key suspension
    pub fn log_key_suspended(&self, peer_key: &[u8; 32], peer_name: Option<&str>, reason: &str) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::KeySuspended,
            EventOutcome::Success,
            format!(
                "Key suspended for peer {}: {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                reason,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.reason = Some(reason.to_string());
        self.log(ev);
    }

    /// Log a peer removed because its key exceeded the maximum key age
    pub fn log_key_expired(&self, peer_key: &[u8; 32], peer_name: Option<&str>, detail: &str) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::KeyExpired,
            EventOutcome::Success,
            format!(
                "Key expired for peer {}: {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                detail,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.reason = Some(detail.to_string());
        self.log(ev);
    }

    /// Log a (re)load of the certificate revocation list
    pub fn log_crl_loaded(&self, entries: usize, trigger: &str) {
        let ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::RevocationListLoaded,
            EventOutcome::Success,
            format!("Revocation list loaded ({}): {} entries", trigger, entries),
        );
        self.log(ev);
    }

    /// Log a failed reload of the certificate revocation list
    pub fn log_crl_load_failed(&self, trigger: &str, error: &str) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::RevocationListLoaded,
            EventOutcome::Error,
            format!(
                "Revocation list reload failed ({}); previous list kept: {}",
                trigger, error
            ),
        );
        ev.reason = Some(error.to_string());
        self.log(ev);
    }

    /// Log key reinstatement (a revocation rollback)
    pub fn log_key_reinstated(&self, peer_key: &[u8; 32], peer_name: Option<&str>) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            EventType::KeyReinstated,
            EventOutcome::Success,
            format!(
                "Key reinstated for peer {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        self.log(ev);
    }

    /// Log key rotation event
    pub fn log_key_rotation(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        event_type: EventType,
    ) {
        let mut ev = self.build_event(
            EventCategory::KeyManagement,
            event_type,
            EventOutcome::Success,
            format!(
                "Key rotation {} for peer {}",
                match event_type {
                    EventType::KeyRotationInitiated => "initiated",
                    EventType::KeyRotationCompleted => "completed",
                    _ => "event",
                },
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        self.log(ev);
    }

    /// Log admin action
    pub fn log_admin_action(&self, event_type: EventType, detail: &str) {
        let ev = self.build_event(
            EventCategory::Admin,
            event_type,
            EventOutcome::Success,
            detail.to_string(),
        );
        self.log(ev);
    }

    /// Log enrollment event
    pub fn log_enrollment(
        &self,
        name: &str,
        source_ip: IpAddr,
        event_type: EventType,
        outcome: EventOutcome,
        detail: &str,
    ) {
        let mut ev = self.build_event(
            EventCategory::Enrollment,
            event_type,
            outcome,
            format!("Enrollment {}: {} from {}", name, detail, source_ip),
        );
        ev.source_ip = Some(source_ip.to_string());
        ev.peer_name = Some(name.to_string());
        self.log(ev);
    }

    /// Log config reload
    pub fn log_config_reload(&self, added: usize, removed: usize, total: usize) {
        let ev = self.build_event(
            EventCategory::Admin,
            EventType::ConfigReloaded,
            EventOutcome::Success,
            format!(
                "Configuration reloaded: {} added, {} removed, {} total peers",
                added, removed, total
            ),
        );
        self.log(ev);
    }

    /// Log a config reload with per-peer change counts
    pub fn log_config_reload_changes(
        &self,
        added: usize,
        removed: usize,
        updated: usize,
        total: usize,
    ) {
        let ev = self.build_event(
            EventCategory::Admin,
            EventType::ConfigReloaded,
            EventOutcome::Success,
            format!(
                "Configuration reloaded: {} added, {} removed, {} updated, {} total peers",
                added, removed, updated, total
            ),
        );
        self.log(ev);
    }

    /// Log a config reload that was rejected (the running config is kept)
    pub fn log_config_reload_rejected(&self, error: &str) {
        let mut ev = self.build_event(
            EventCategory::Admin,
            EventType::ConfigReloaded,
            EventOutcome::Failure,
            format!(
                "Configuration reload rejected; running configuration kept: {}",
                error
            ),
        );
        ev.reason = Some(error.to_string());
        self.log(ev);
    }

    /// Log session expiry / forced re-key
    pub fn log_session_expired(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        age_hours: u64,
    ) {
        let mut ev = self.build_event(
            EventCategory::Connection,
            EventType::SessionExpired,
            EventOutcome::Success,
            format!(
                "Session expired for peer {} after {} hours — forcing re-key",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                age_hours,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.session_duration_secs = Some(age_hours * 3600);
        self.log(ev);
    }

    /// Log endpoint change (potential NAT traversal or IP roaming)
    pub fn log_endpoint_changed(
        &self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        old_endpoint: Option<SocketAddr>,
        new_endpoint: SocketAddr,
    ) {
        if !self.admit(ThrottleSubject {
            kind: "endpoint-changed",
            category: EventCategory::Connection,
            event_type: EventType::EndpointChanged,
            outcome: EventOutcome::Success,
            peer_key,
            peer_name,
        }) {
            return;
        }
        let mut ev = self.build_event(
            EventCategory::Connection,
            EventType::EndpointChanged,
            EventOutcome::Success,
            format!(
                "Peer {} endpoint changed: {:?} -> {}",
                peer_name.unwrap_or(&hex::encode(&peer_key[..4])),
                old_endpoint,
                new_endpoint,
            ),
        );
        ev.peer_id = Some(hex::encode(&peer_key[..8]));
        ev.peer_name = peer_name.map(String::from);
        ev.source_ip = Some(new_endpoint.ip().to_string());
        self.log(ev);
    }
}

impl AuditLoggerInner {
    /// Build an event with the common fields filled in (and a new event ID).
    fn make_event(
        &self,
        category: EventCategory,
        event_type: EventType,
        outcome: EventOutcome,
        message: impl Into<String>,
    ) -> AuditEvent {
        let id = self
            .event_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let now = SystemTime::now();
        let timestamp = humantime::format_rfc3339_millis(now).to_string();

        AuditEvent {
            timestamp,
            event_id: id,
            category,
            event_type,
            outcome,
            peer_id: None,
            peer_name: None,
            source_ip: None,
            dest_ip: None,
            dest_port: None,
            protocol: None,
            interface: Some(self.config.interface_name.clone()),
            message: message.into(),
            bytes: None,
            policy_rule: None,
            mode: None,
            session_duration_secs: None,
            reason: None,
            hostname: self.hostname.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_disabled_logger_is_noop() {
        let logger = AuditLogger::disabled();
        assert!(!logger.is_enabled());
        // This should not panic or do anything
        logger.log_daemon_started("hybrid", 5);
    }

    #[test]
    fn test_event_serialization() {
        let logger = AuditLogger::disabled();
        let mut ev = logger.build_event(
            EventCategory::Connection,
            EventType::SessionEstablished,
            EventOutcome::Success,
            "Test session",
        );
        ev.peer_id = Some("aabbccdd".to_string());
        ev.source_ip = Some("192.168.1.1".to_string());

        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("session_established"));
        assert!(json.contains("aabbccdd"));
        assert!(json.contains("connection"));
    }

    #[test]
    fn test_audit_log_to_file() {
        let dir = std::env::temp_dir().join("dybervpn-audit-test");
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("test-audit.jsonl");
        let _ = fs::remove_file(&log_path);

        let config = AuditConfig {
            enabled: true,
            path: log_path.clone(),
            max_size_bytes: 10 * 1024 * 1024,
            rotate_count: 3,
            log_data_packets: false,
            categories: vec![],
            interface_name: "dvpn-test".to_string(),
        };

        let logger = AuditLogger::new(config);
        logger.log_daemon_started("hybrid", 3);
        logger.log_policy_decision(
            &[0xAA; 32],
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 100, 0, 5)),
            Some(443),
            Some(6),
            true,
            "engineering-allow-https",
        );
        logger.log_key_revoked(&[0xBB; 32], Some("bob"), "employee departed");

        // Read back and verify
        let contents = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 3);

        // Each line should be valid JSON
        for line in &lines {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }

        // Verify content
        assert!(contents.contains("daemon_started"));
        assert!(contents.contains("packet_allowed"));
        assert!(contents.contains("key_revoked"));
        assert!(contents.contains("engineering-allow-https"));
        assert!(contents.contains("employee departed"));

        // Cleanup
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_logger(name: &str) -> (AuditLogger, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("dybervpn-audit-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("audit.jsonl");
        let logger = AuditLogger::new(AuditConfig {
            enabled: true,
            path: log_path.clone(),
            max_size_bytes: 10 * 1024 * 1024,
            rotate_count: 3,
            log_data_packets: false,
            categories: vec![],
            interface_name: "dvpn-test".to_string(),
        });
        (logger, dir)
    }

    #[test]
    fn repetitive_denials_are_rate_limited_per_peer() {
        let (logger, dir) = temp_logger("throttle");
        let deny = |key: [u8; 32]| {
            logger.log_policy_decision(
                &key,
                None,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
                Some(22),
                Some(6),
                false,
                "deny-ssh",
            )
        };
        for _ in 0..1000 {
            deny([0xAA; 32]);
        }
        // A different peer has its own budget.
        deny([0xBB; 32]);

        let contents = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        let lines = contents.lines().count() as u32;
        assert_eq!(lines, THROTTLE_MAX_PER_WINDOW + 1);

        // Pretend the window ended: the summary record reports the rest.
        {
            let mut map = logger.inner.throttle.lock().unwrap();
            for state in map.values_mut() {
                state.window_start = state
                    .window_start
                    .checked_sub(THROTTLE_WINDOW)
                    .expect("monotonic clock is older than the throttle window");
            }
        }
        logger.flush_suppressed();
        let contents = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        let summary = contents
            .lines()
            .find(|l| l.contains("audit_records_suppressed"))
            .expect("summary record");
        let suppressed = 1000 - THROTTLE_MAX_PER_WINDOW;
        assert!(summary.contains(&format!("Suppressed {} ", suppressed)));
        assert!(logger.inner.throttle.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn suppressed_records_do_not_consume_event_ids() {
        let (logger, dir) = temp_logger("ids");
        for _ in 0..50 {
            logger.log_endpoint_changed(
                &[0xCC; 32],
                None,
                None,
                "192.0.2.1:51820".parse().unwrap(),
            );
        }
        logger.log_daemon_started("hybrid", 1);
        let contents = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        let last: serde_json::Value =
            serde_json::from_str(contents.lines().last().unwrap()).unwrap();
        assert_eq!(
            last["event_id"].as_u64().unwrap(),
            u64::from(THROTTLE_MAX_PER_WINDOW) + 1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn audit_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let (logger, dir) = temp_logger("perms");
        logger.log_daemon_started("hybrid", 1);
        let path = dir.join("audit.jsonl");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // An existing world-readable log is tightened when reopened.
        drop(logger);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let _reopened = AuditLogger::new(AuditConfig {
            enabled: true,
            path: path.clone(),
            ..AuditConfig::default()
        });
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_category_filtering() {
        let dir = std::env::temp_dir().join("dybervpn-audit-filter-test");
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("filtered-audit.jsonl");
        let _ = fs::remove_file(&log_path);

        let config = AuditConfig {
            enabled: true,
            path: log_path.clone(),
            max_size_bytes: 10 * 1024 * 1024,
            rotate_count: 3,
            log_data_packets: false,
            categories: vec![EventCategory::Policy], // Only policy events
            interface_name: "dvpn-test".to_string(),
        };

        let logger = AuditLogger::new(config);

        // This should be filtered out (System category)
        logger.log_daemon_started("hybrid", 3);

        // This should pass through (Policy category)
        logger.log_policy_decision(
            &[0xAA; 32],
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 100, 0, 5)),
            Some(443),
            Some(6),
            false,
            "deny-all",
        );

        let contents = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 1); // Only the policy event
        assert!(contents.contains("packet_denied"));

        let _ = fs::remove_dir_all(&dir);
    }

    // ─── Hash chain (TUN-12) ─────────────────────────────────────────────

    fn chain_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dybervpn-chain-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn chain_logger(path: &Path, max_size_bytes: u64) -> AuditLogger {
        AuditLogger::new(AuditConfig {
            enabled: true,
            path: path.to_path_buf(),
            max_size_bytes,
            rotate_count: 5,
            log_data_packets: false,
            categories: vec![],
            interface_name: "dvpn-test".to_string(),
        })
    }

    fn write_n(logger: &AuditLogger, n: usize) {
        for i in 0..n {
            logger.log_admin_action(EventType::PeerAdded, &format!("record {}", i));
        }
    }

    fn lines_of(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn write_lines(path: &Path, lines: &[String]) {
        let mut text = lines.join("\n");
        text.push('\n');
        fs::write(path, text).unwrap();
    }

    fn verify(path: &Path) -> ChainReport {
        verify_chain(&[path.to_path_buf()]).unwrap()
    }

    fn json(line: &str) -> serde_json::Value {
        serde_json::from_str(line).unwrap()
    }

    #[test]
    fn intact_chain_verifies() {
        let dir = chain_dir("intact");
        let path = dir.join("audit.jsonl");
        let logger = chain_logger(&path, 10 * 1024 * 1024);
        write_n(&logger, 5);

        let lines = lines_of(&path);
        assert_eq!(lines.len(), 5);
        let first = json(&lines[0]);
        assert_eq!(first["seq"], 1);
        assert_eq!(first["prev_hash"], GENESIS_HASH);
        for i in 1..lines.len() {
            let rec = json(&lines[i]);
            assert_eq!(rec["seq"], (i + 1) as u64);
            assert_eq!(rec["prev_hash"], line_hash(lines[i - 1].as_bytes()));
        }
        // Only fields were added: the viewer's fields are all still there.
        for key in ["timestamp", "event_id", "category", "event_type", "outcome"] {
            assert!(first.get(key).is_some(), "missing {}", key);
        }

        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 5);
        assert_eq!((report.first_seq, report.last_seq), (Some(1), Some(5)));
        assert_eq!(
            report.head_hash.as_deref(),
            Some(line_hash(lines[4].as_bytes()).as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn edited_record_is_detected() {
        let dir = chain_dir("edited");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 5);

        let mut lines = lines_of(&path);
        lines[2] = lines[2].replace("record 2", "record X");
        write_lines(&path, &lines);

        let err = verify(&path).error.expect("edit must be detected");
        // The record after the edited one no longer links to it.
        assert_eq!((err.line, err.seq), (4, Some(4)));
        assert!(err.reason.contains("prev_hash"), "{}", err.reason);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_record_is_detected() {
        let dir = chain_dir("deleted");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 5);

        let mut lines = lines_of(&path);
        lines.remove(1);
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("deletion must be detected");
        assert_eq!((err.line, err.seq), (2, Some(3)));

        // Deleting the first record breaks the link to the genesis value.
        let mut lines = lines_of(&path);
        lines.remove(0);
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("deletion must be detected");
        assert_eq!(err.line, 1);
        assert!(err.reason.contains("genesis"), "{}", err.reason);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reordered_records_are_detected() {
        let dir = chain_dir("reordered");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 5);

        let mut lines = lines_of(&path);
        lines.swap(2, 3);
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("reordering must be detected");
        assert_eq!((err.line, err.seq), (3, Some(4)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inserted_records_are_detected() {
        let dir = chain_dir("inserted");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 4);
        let original = lines_of(&path);

        // A forged record that links correctly to its predecessor still
        // breaks the link of the record after it.
        let mut forged = json(&original[1]);
        forged["message"] = "forged".into();
        forged["seq"] = 3.into();
        forged["prev_hash"] = line_hash(original[1].as_bytes()).into();
        let mut lines = original.clone();
        lines.insert(2, forged.to_string());
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("insertion must be detected");
        assert_eq!((err.line, err.seq), (4, Some(3)));

        // An inserted record without chain fields (old format).
        let mut legacy = json(&original[1]);
        legacy.as_object_mut().unwrap().remove("seq");
        legacy.as_object_mut().unwrap().remove("prev_hash");
        let mut lines = original.clone();
        lines.insert(2, legacy.to_string());
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("insertion must be detected");
        assert_eq!((err.line, err.seq), (3, None));

        // Garbage.
        let mut lines = original;
        lines.insert(3, "not json".to_string());
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("insertion must be detected");
        assert_eq!(err.line, 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_continues_the_chain() {
        let dir = chain_dir("restart");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 3);
        // A new process (daemon restart) continues where the file ends.
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 2);

        let lines = lines_of(&path);
        assert_eq!(lines.len(), 5, "a clean restart adds no record");
        assert_eq!(json(&lines[3])["seq"], 4);
        assert_eq!(json(&lines[3])["prev_hash"], line_hash(lines[2].as_bytes()));
        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_tail_is_recorded_and_skipped() {
        let dir = chain_dir("truncated");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 3);

        // A crash in the middle of writing the last record.
        let text = fs::read(&path).unwrap();
        fs::write(&path, &text[..text.len() - 20]).unwrap();
        assert!(verify(&path).error.is_some(), "a partial line is broken");

        let logger = chain_logger(&path, 10 * 1024 * 1024);
        write_n(&logger, 1);
        let lines = lines_of(&path);
        assert_eq!(lines.len(), 5);
        let restart = json(&lines[3]);
        assert_eq!(restart["event_type"], "audit_chain_restarted");
        assert_eq!(restart["seq"], 3);
        assert_eq!(restart["prev_hash"], line_hash(lines[1].as_bytes()));
        assert_eq!(
            restart["skipped_bytes"].as_u64().unwrap(),
            lines[2].len() as u64 + 1
        );

        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 4);
        assert!(
            report.notes.iter().any(|n| n.contains("chain-restart")),
            "{:?}",
            report.notes
        );

        // The skipped bytes are fixed by the restart record's hash.
        let mut lines = lines_of(&path);
        lines[2] = "tampered".to_string();
        write_lines(&path, &lines);
        let err = verify(&path).error.expect("changed skipped bytes");
        assert_eq!(err.line, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_tail_lines_are_skipped_on_restart() {
        let dir = chain_dir("corrupt");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 2);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"garbage line\n{\"also\":\"bad\"\n").unwrap();
        drop(f);

        write_n(&chain_logger(&path, 10 * 1024 * 1024), 1);
        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 4); // 2 + restart + 1
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_runs_across_rotation() {
        let dir = chain_dir("rotation");
        let path = dir.join("audit.jsonl");
        let logger = chain_logger(&path, 2048);
        write_n(&logger, 20);

        let files = chain_files(&path);
        assert!(files.len() >= 3, "expected rotations: {:?}", files);
        let report = verify_chain(&files).unwrap();
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(report.records));
        assert!(
            report.records > 20,
            "rotation records are part of the chain"
        );

        // Each rotated-in file starts with a record linking to the last
        // record of the previous file.
        let newest_rotated = lines_of(&rotated_path(&path, 1));
        let first = json(&lines_of(&path)[0]);
        assert_eq!(first["event_type"], "audit_log_rotated");
        assert_eq!(
            first["prev_hash"],
            line_hash(newest_rotated.last().unwrap().as_bytes())
        );

        // The current file on its own verifies, noting the unchecked link.
        let alone = verify(&path);
        assert!(alone.is_ok(), "{:?}", alone.error);
        assert!(!alone.notes.is_empty());

        // A missing file in the middle of the chain is detected.
        let mut gappy = files.clone();
        gappy.remove(1);
        let err = verify_chain(&gappy).unwrap().error.expect("missing file");
        assert!(err.reason.contains("prev_hash"), "{}", err.reason);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotated_file_without_marker_is_continued() {
        // The process died after renaming the log, before writing the new
        // file: the next start continues from audit.jsonl.1.
        let dir = chain_dir("rotated-continue");
        let path = dir.join("audit.jsonl");
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 3);
        fs::rename(&path, rotated_path(&path, 1)).unwrap();
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 1);

        let first = json(&lines_of(&path)[0]);
        assert_eq!(first["event_type"], "audit_log_rotated");
        assert_eq!(first["seq"], 4);
        let report = verify_chain(&chain_files(&path)).unwrap();
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_writers_extend_one_chain() {
        // The daemon and a `dybervpn revoke-key` process write to the same
        // log; each picks up the other's records.
        let dir = chain_dir("concurrent");
        let path = dir.join("audit.jsonl");
        let daemon = chain_logger(&path, 10 * 1024 * 1024);
        let cli = chain_logger(&path, 10 * 1024 * 1024);
        for _ in 0..3 {
            write_n(&daemon, 2);
            write_n(&cli, 1);
        }
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let logger = chain_logger(&path, 10 * 1024 * 1024);
                std::thread::spawn(move || write_n(&logger, 10))
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.records, 9 + 40);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_starts_after_legacy_records() {
        let dir = chain_dir("legacy");
        let path = dir.join("audit.jsonl");
        fs::write(
            &path,
            "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"event_type\":\"daemon_started\"}\n",
        )
        .unwrap();
        write_n(&chain_logger(&path, 10 * 1024 * 1024), 2);

        let lines = lines_of(&path);
        assert_eq!(json(&lines[1])["event_type"], "audit_chain_restarted");
        assert_eq!(json(&lines[1])["prev_hash"], GENESIS_HASH);
        let report = verify(&path);
        assert!(report.is_ok(), "{:?}", report.error);
        assert_eq!(report.uncovered_lines, 1);
        assert_eq!(report.records, 3);

        // A log with no chained records at all does not verify.
        fs::write(&path, &lines[0]).unwrap();
        assert!(verify(&path).error.is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}

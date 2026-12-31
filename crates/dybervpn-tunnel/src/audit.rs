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

use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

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
    file: Mutex<Option<File>>,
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

/// Open the audit log for appending. On Unix the file is created with mode
/// 0600, and an existing file readable by group or others is tightened to
/// 0600 (security audit TUN-12).
fn open_audit_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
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

impl AuditLogger {
    /// Create a new audit logger
    pub fn new(config: AuditConfig) -> Self {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let file = if config.enabled {
            // Ensure parent directory exists
            if let Some(parent) = config.path.parent() {
                create_audit_dir(parent);
            }

            match open_audit_file(&config.path) {
                Ok(f) => {
                    tracing::info!("Audit log opened: {}", config.path.display());
                    Some(f)
                }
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

        Self {
            inner: Arc::new(AuditLoggerInner {
                config,
                file: Mutex::new(file),
                event_counter: std::sync::atomic::AtomicU64::new(1),
                hostname,
                throttle: Mutex::new(HashMap::new()),
            }),
        }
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

        // Serialize to NDJSON (one line)
        let json = match serde_json::to_string(&event) {
            Ok(j) => j,
            Err(e) => {
                tracing::warn!("Failed to serialize audit event: {}", e);
                return;
            }
        };

        // Write atomically
        let mut guard = match self.inner.file.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("Audit log lock poisoned: {}", e);
                return;
            }
        };

        if let Some(ref mut file) = *guard {
            if writeln!(file, "{}", json).is_err() {
                tracing::warn!("Failed to write audit event");
            }

            // Check for rotation
            if let Ok(meta) = file.metadata() {
                if meta.len() > self.inner.config.max_size_bytes {
                    drop(guard); // release lock before rotating
                    self.rotate_log();
                }
            }
        }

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
        let id = self
            .inner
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
            interface: Some(self.inner.config.interface_name.clone()),
            message: message.into(),
            bytes: None,
            policy_rule: None,
            mode: None,
            session_duration_secs: None,
            reason: None,
            hostname: self.inner.hostname.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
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

    // ─── Log rotation ────────────────────────────────────────────────────

    fn rotate_log(&self) {
        let path = &self.inner.config.path;
        let count = self.inner.config.rotate_count;

        // Rotate: audit.jsonl.9 -> audit.jsonl.10, ... audit.jsonl -> audit.jsonl.1
        for i in (1..count).rev() {
            let from = format!("{}.{}", path.display(), i);
            let to = format!("{}.{}", path.display(), i + 1);
            let _ = fs::rename(&from, &to);
        }

        let rotated = format!("{}.1", path.display());
        let _ = fs::rename(path, &rotated);

        // Re-open
        let mut guard = match self.inner.file.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = open_audit_file(path).ok();

        tracing::info!("Audit log rotated: {} -> {}", path.display(), rotated);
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
}

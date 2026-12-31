//! Control Plane — TCP server for Connector registration and heartbeat
//!
//! Connectors connect to the Broker via TCP and exchange NDJSON messages
//! for registration, heartbeat, and graceful disconnect, using control
//! protocol version 2 (see [`dybervpn_tunnel::connector`]): `Hello` →
//! `Challenge` → `Register` → `RegisterAck`, then heartbeats.
//!
//! Hardening (security audit BRK-2 / BRK-5 / BRK-8):
//! - every `Register` must answer a challenge: 32 random bytes from the OS
//!   CSPRNG, issued on `Hello`, valid only on the connection that asked for
//!   it, only once (any `Register` consumes it) and only for 10 seconds
//!   (`CHALLENGE_LIFETIME`). The connector's ML-DSA signature covers the
//!   domain tag, that nonce and every registration field, so a captured
//!   `Register` cannot be replayed on another connection or a second time;
//! - a version 1 `Register` (DyberVPN 0.3, no nonce) or a `Hello` for
//!   another version is answered with a `RegisterAck` error that names the
//!   version mismatch, and the connection is closed;
//! - every connection gets a unique id; a registration is owned by the
//!   connection that made it, and only that connection can update or tear it
//!   down — a second connection cannot hijack or unregister a live connector;
//! - line reads are bounded *while reading* (no unbounded buffering);
//! - concurrent connections are capped globally and per source IP;
//! - the first message must be `Hello` (or a `Register`, to report a
//!   version mismatch), and registration must succeed within 10 seconds;
//! - revoked, suspended and expired keys cannot register, and a heartbeat
//!   from one ends its registration;
//! - accept errors back off instead of hot-looping.

use crate::config::validate_service_name;
use crate::error::BrokerError;
use crate::peer::{BrokerPeer, PeerRole};
use crate::state::BrokerState;

use dashmap::DashMap;
use dybervpn_tunnel::connector::{
    ControlMessage, RegistrationFields, CHALLENGE_NONCE_LEN, CONTROL_PROTOCOL_VERSION,
};
use rand_core::{OsRng, RngCore};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Maximum length of a single control-plane NDJSON line. Registration is a few
/// KB; larger lines are rejected to bound per-connection memory (audit M9).
pub(crate) const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;
/// Maximum routes a single connector may advertise (bounds registry growth and
/// the per-packet longest-prefix scan).
const MAX_ADVERTISED_ROUTES: usize = 256;
/// Idle read timeout for a registered control connection — a connection that
/// sends nothing within this window is closed.
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(120);
/// A connection must complete a successful `Register` within this time of
/// being accepted (BRK-5).
pub(crate) const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent control connections (BRK-5).
pub(crate) const MAX_CONTROL_CONNECTIONS: usize = 256;
/// Maximum concurrent control connections from a single source IP (BRK-5).
pub(crate) const MAX_CONTROL_CONNECTIONS_PER_IP: usize = 8;
/// How long a registration challenge stays valid after it was issued
/// (BRK-2). A connector answers within one round trip.
pub(crate) const CHALLENGE_LIFETIME: Duration = Duration::from_secs(10);
/// Back-off after an accept error (doubles up to the max).
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Global and per-IP admission control for control connections.
pub(crate) struct ControlConnLimits {
    semaphore: Arc<Semaphore>,
    per_ip: Arc<DashMap<IpAddr, usize>>,
    max_per_ip: usize,
}

/// Held for the lifetime of an admitted control connection.
pub(crate) struct ControlConnPermit {
    _permit: OwnedSemaphorePermit,
    ip: IpAddr,
    per_ip: Arc<DashMap<IpAddr, usize>>,
}

impl ControlConnLimits {
    pub(crate) fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_total)),
            per_ip: Arc::new(DashMap::new()),
            max_per_ip,
        }
    }

    /// Admit a connection from `ip`, or `None` if a limit is reached.
    pub(crate) fn try_admit(&self, ip: IpAddr) -> Option<ControlConnPermit> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().ok()?;
        {
            let mut count = self.per_ip.entry(ip).or_insert(0);
            if *count >= self.max_per_ip {
                return None;
            }
            *count += 1;
        }
        Some(ControlConnPermit {
            _permit: permit,
            ip,
            per_ip: Arc::clone(&self.per_ip),
        })
    }
}

impl Drop for ControlConnPermit {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut e) = self.per_ip.entry(self.ip) {
            if *e.get() <= 1 {
                e.remove();
            } else {
                *e.get_mut() -= 1;
            }
        }
    }
}

/// Run the control plane TCP server on an already-bound listener.
///
/// Accepts connections from Connectors, handles registration,
/// heartbeat, and disconnect messages.
pub(crate) async fn run_control_plane(
    state: Arc<BrokerState>,
    listener: TcpListener,
) -> Result<(), BrokerError> {
    if let Ok(addr) = listener.local_addr() {
        tracing::info!("Control plane listening on {}", addr);
    }

    let limits = ControlConnLimits::new(MAX_CONTROL_CONNECTIONS, MAX_CONTROL_CONNECTIONS_PER_IP);
    let mut backoff = ACCEPT_BACKOFF_MIN;

    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                backoff = ACCEPT_BACKOFF_MIN;
                let permit = match limits.try_admit(addr.ip()) {
                    Some(p) => p,
                    None => {
                        tracing::warn!(
                            "Rejecting control connection from {}: connection limit reached",
                            addr
                        );
                        drop(stream);
                        continue;
                    }
                };
                let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
                tracing::info!("Control connection #{} from {}", conn_id, addr);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle_connector(stream, addr, conn_id, state).await {
                        tracing::warn!("Control connection #{} ({}) error: {}", conn_id, addr, e);
                    }
                });
            }
            Err(e) => {
                tracing::error!(
                    "Control plane accept error: {} (backing off {:?})",
                    e,
                    backoff
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// Result of a bounded line read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LineRead {
    /// A complete line (without the trailing newline) is in the buffer.
    Line,
    /// Clean end of stream (or a truncated final line).
    Eof,
    /// The line exceeded the limit; the connection must be closed.
    TooLong,
}

/// Read one `\n`-terminated line into `buf`, never buffering more than
/// `max + 1` bytes (BRK-5: the cap is enforced while reading, not after).
pub(crate) async fn read_bounded_line<R>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<LineRead>
where
    R: AsyncBufRead + Unpin,
{
    buf.clear();
    let mut limited = (&mut *reader).take(max as u64 + 1);
    let n = limited.read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }
    if buf.last() != Some(&b'\n') {
        return Ok(if buf.len() > max {
            LineRead::TooLong
        } else {
            LineRead::Eof
        });
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > max {
        return Ok(LineRead::TooLong);
    }
    Ok(LineRead::Line)
}

/// The fields of a `Register` message.
struct RegisterRequest {
    public_key: String,
    pq_public_key: Option<String>,
    mldsa_signature: Option<String>,
    advertised_routes: Vec<String>,
    service_name: String,
    timestamp: u64,
    nonce: Option<String>,
}

/// A registration challenge issued on one control connection (BRK-2).
///
/// It lives in that connection's handler only, so it can never be answered
/// on another connection; any `Register` takes it, so it is answered at most
/// once; and it expires after [`CHALLENGE_LIFETIME`].
pub(crate) struct IssuedChallenge {
    nonce: [u8; CHALLENGE_NONCE_LEN],
    issued_at: Instant,
}

impl IssuedChallenge {
    /// A fresh challenge: 32 bytes from the operating system's CSPRNG.
    pub(crate) fn new() -> Result<Self, BrokerError> {
        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| BrokerError::Protocol(format!("no randomness for a challenge: {}", e)))?;
        Ok(Self {
            nonce,
            issued_at: Instant::now(),
        })
    }

    /// The `Challenge` message announcing this nonce.
    fn message(&self) -> ControlMessage {
        ControlMessage::Challenge {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            nonce: dybervpn_protocol::b64::encode(self.nonce),
        }
    }

    /// Check that `answer`, the nonce a `Register` carries, answers this
    /// challenge in time, and return the nonce its signature must cover.
    pub(crate) fn redeem(
        self,
        answer: &str,
        now: Instant,
    ) -> Result<[u8; CHALLENGE_NONCE_LEN], String> {
        if now.saturating_duration_since(self.issued_at) > CHALLENGE_LIFETIME {
            return Err(format!(
                "registration challenge expired (valid for {} s): send Hello for a new one",
                CHALLENGE_LIFETIME.as_secs()
            ));
        }
        match dybervpn_protocol::b64::decode(answer) {
            Ok(bytes) if bytes.as_slice() == self.nonce.as_slice() => Ok(self.nonce),
            _ => Err(
                "nonce does not match the registration challenge issued on this \
                      connection"
                    .into(),
            ),
        }
    }
}

/// The `RegisterAck` error for a control protocol version 1 `Register`.
fn v1_register_reason() -> String {
    format!(
        "control protocol version mismatch: this Register answers no challenge, so the \
         connector speaks control protocol version 1 (DyberVPN 0.3 or older); this Broker \
         (DyberVPN {}) requires version {} — upgrade the connector",
        env!("CARGO_PKG_VERSION"),
        CONTROL_PROTOCOL_VERSION
    )
}

/// The `RegisterAck` error for a `Hello` naming another protocol version.
fn hello_version_reason(version: u32) -> String {
    format!(
        "control protocol version mismatch: the connector speaks version {}, this Broker \
         (DyberVPN {}) speaks version {} — run matching DyberVPN releases",
        version,
        env!("CARGO_PKG_VERSION"),
        CONTROL_PROTOCOL_VERSION
    )
}

/// The `RegisterAck` error for a `Register` with no outstanding challenge.
const NO_CHALLENGE: &str = "no registration challenge is outstanding on this connection: \
                            send Hello, then sign the Register over the Challenge nonce (each \
                            nonce is valid once)";

/// Validate a `Register`'s answer to the connection's challenge (BRK-2).
fn check_challenge(
    challenge: Option<IssuedChallenge>,
    answer: Option<&str>,
    now: Instant,
) -> Result<[u8; CHALLENGE_NONCE_LEN], String> {
    let Some(answer) = answer else {
        return Err(v1_register_reason());
    };
    match challenge {
        Some(c) => c.redeem(answer, now),
        None => Err(NO_CHALLENGE.into()),
    }
}

/// A rejected registration: (decoded key if any, reason)
type RegisterRejection = (Option<[u8; 32]>, String);

/// Handle a single Connector TCP connection
async fn handle_connector(
    stream: TcpStream,
    addr: SocketAddr,
    conn_id: u64,
    state: Arc<BrokerState>,
) -> Result<(), BrokerError> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = Vec::with_capacity(1024);

    let mut registered_key: Option<[u8; 32]> = None;
    // BRK-2: the challenge this connection may answer next, if any.
    let mut challenge: Option<IssuedChallenge> = None;
    let register_deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;

    let result: Result<(), BrokerError> = async {
        loop {
            // BRK-5: unregistered connections must register within
            // REGISTER_TIMEOUT of being accepted; registered ones are closed
            // after CONTROL_READ_TIMEOUT of silence.
            let read = read_bounded_line(&mut reader, &mut line, MAX_CONTROL_LINE_BYTES);
            let read = if registered_key.is_none() {
                tokio::time::timeout_at(register_deadline, read).await
            } else {
                tokio::time::timeout(CONTROL_READ_TIMEOUT, read).await
            };
            match read {
                Err(_) => {
                    tracing::debug!("Control connection #{} ({}) timed out", conn_id, addr);
                    return Ok(());
                }
                Ok(Err(e)) => return Err(BrokerError::Io(e)),
                Ok(Ok(LineRead::Eof)) => return Ok(()),
                Ok(Ok(LineRead::TooLong)) => {
                    tracing::warn!(
                        "Control connection #{} ({}) sent a line over {} bytes — closing",
                        conn_id,
                        addr,
                        MAX_CONTROL_LINE_BYTES
                    );
                    return Ok(());
                }
                Ok(Ok(LineRead::Line)) => {}
            }

            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }

            let msg: ControlMessage = serde_json::from_slice(&line)
                .map_err(|e| BrokerError::Protocol(format!("invalid JSON: {}", e)))?;

            match msg {
                ControlMessage::Hello { protocol_version } => {
                    if protocol_version != CONTROL_PROTOCOL_VERSION {
                        let reason = hello_version_reason(protocol_version);
                        tracing::warn!("Control connection #{} ({}): {}", conn_id, addr, reason);
                        state.audit_registration(None, None, addr, false, &reason);
                        send_register_ack(&mut writer, false, &reason).await?;
                        return Ok(());
                    }
                    // A new Hello replaces any outstanding challenge.
                    let issued = IssuedChallenge::new()?;
                    send_message(&mut writer, &issued.message()).await?;
                    challenge = Some(issued);
                }

                ControlMessage::Register {
                    public_key,
                    pq_public_key,
                    mldsa_signature,
                    advertised_routes,
                    service_name,
                    timestamp,
                    nonce,
                } => {
                    let req = RegisterRequest {
                        public_key,
                        pq_public_key,
                        mldsa_signature,
                        advertised_routes,
                        service_name,
                        timestamp,
                        nonce,
                    };
                    let name = req.service_name.clone();
                    // BRK-2: every Register uses up the outstanding challenge.
                    let issued = challenge.take();
                    match process_register(&state, conn_id, addr, registered_key, issued, req) {
                        Ok((pk, route_count)) => {
                            registered_key = Some(pk);
                            // BRK-8: the key's age counts from its first
                            // admission.
                            state.note_key_admitted(&pk);
                            tracing::info!(
                                "Connector {} registered on connection #{}: service={}, routes={}",
                                hex::encode(&pk[..4]),
                                conn_id,
                                name,
                                route_count,
                            );
                            state.audit_registration(
                                Some(&pk),
                                Some(&name),
                                addr,
                                true,
                                &format!("{} routes", route_count),
                            );
                            send_register_ack(&mut writer, true, "").await?;
                        }
                        Err((pk, reason)) => {
                            tracing::warn!(
                                "Connector registration on connection #{} ({}) rejected: {}",
                                conn_id,
                                addr,
                                reason
                            );
                            state.audit_registration(
                                pk.as_ref(),
                                Some(&name),
                                addr,
                                false,
                                &reason,
                            );
                            send_register_ack(&mut writer, false, &reason).await?;
                            if registered_key.is_none() {
                                // BRK-5: an unregistered connection gets one
                                // attempt; close on failure.
                                return Ok(());
                            }
                        }
                    }
                }

                _ if registered_key.is_none() => {
                    tracing::warn!(
                        "Control connection #{} ({}): must register first (Hello, then Register) — closing",
                        conn_id,
                        addr
                    );
                    return Ok(());
                }

                ControlMessage::Heartbeat { timestamp } => {
                    // Only the owning connection's registration is touched. If
                    // it has been reaped or evicted, or its key is now
                    // revoked or expired (BRK-8), close the connection so the
                    // connector re-registers (or is refused).
                    let mut blocked = false;
                    let alive = registered_key
                        .and_then(|k| {
                            state.peers.get_mut(&k).map(|mut p| {
                                if p.role != PeerRole::Connector
                                    || p.control_conn_id != Some(conn_id)
                                {
                                    false
                                } else if state.peer_is_blocked(&mut p) {
                                    blocked = true;
                                    false
                                } else {
                                    p.touch();
                                    true
                                }
                            })
                        })
                        .unwrap_or(false);
                    if !alive {
                        let mut reason = "registration no longer active".to_string();
                        if let Some(key) = registered_key.filter(|_| blocked) {
                            if let Some(why) = state.key_block_reason(&key) {
                                state.evict_peer(&key, &why);
                                reason = why;
                            }
                        }
                        tracing::info!("Control connection #{}: {} — closing", conn_id, reason);
                        let _ =
                            send_message(&mut writer, &ControlMessage::Disconnect { reason }).await;
                        return Ok(());
                    }
                    send_message(&mut writer, &ControlMessage::HeartbeatAck { timestamp }).await?;
                }

                ControlMessage::Disconnect { reason } => {
                    tracing::info!(
                        "Connector on connection #{} disconnecting: {}",
                        conn_id,
                        reason.chars().take(128).collect::<String>()
                    );
                    return Ok(());
                }

                other => {
                    tracing::debug!(
                        "Unexpected control message on connection #{}: {:?}",
                        conn_id,
                        other
                    );
                }
            }
        }
    }
    .await;

    // BRK-2: clean up only what this connection owns.
    if let Some(key) = registered_key {
        cleanup_owned_registration(&state, &key, conn_id);
    }

    result
}

/// Remove the peer entry and routes for `key` **only** if they are owned by
/// control connection `conn_id`.
fn cleanup_owned_registration(state: &BrokerState, key: &[u8; 32], conn_id: u64) {
    let removed = state.peers.remove_if(key, |_, p| {
        p.role == PeerRole::Connector && p.control_conn_id == Some(conn_id)
    });
    // Routes are owner-tagged, so this never touches another connection's
    // registration of the same key.
    state.registry.unregister_owned(key, conn_id);
    if let Some((_, peer)) = removed {
        crate::state::cleanup_peer_indexes(
            &state.endpoint_map,
            &state.client_ip_map,
            &state.registry,
            key,
            &peer,
        );
        state.audit_disconnect(key, &peer, "control connection closed");
        tracing::info!("Connector {} cleaned up", hex::encode(&key[..4]));
    }
}

/// Validate and commit a registration. Synchronous: no lock is held across an
/// await. `challenge` is the connection's outstanding challenge, which this
/// call uses up. Returns the registered key and the number of accepted
/// routes.
fn process_register(
    state: &BrokerState,
    conn_id: u64,
    addr: SocketAddr,
    current: Option<[u8; 32]>,
    challenge: Option<IssuedChallenge>,
    req: RegisterRequest,
) -> Result<([u8; 32], usize), RegisterRejection> {
    let config = &state.config;

    // A version 1 Register is a version mismatch, whatever else is in it.
    if req.nonce.is_none() {
        return Err((None, v1_register_reason()));
    }

    // Decode the Connector's public key
    let pk = match dybervpn_protocol::b64::decode(&req.public_key) {
        Ok(b) if b.len() == 32 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&b);
            pk
        }
        _ => return Err((None, "public key must be 32 bytes of base64".into())),
    };
    let reject = |reason: &str| -> RegisterRejection { (Some(pk), reason.to_string()) };

    // BRK-2: the Register must answer this connection's live challenge.
    let nonce = check_challenge(challenge, req.nonce.as_deref(), Instant::now())
        .map_err(|reason| reject(&reason))?;

    // BRK-2: a connection registers exactly one key.
    if let Some(cur) = current {
        if cur != pk {
            return Err(reject(
                "this control connection already registered a different key",
            ));
        }
    }

    // BRK-9: the connector-chosen name is restricted to a safe charset.
    if !validate_service_name(&req.service_name) {
        return Err(reject(
            "invalid service_name (must match [A-Za-z0-9._-]{1,64})",
        ));
    }

    // BRK-8: revoked, suspended and expired keys cannot register.
    if let Some(reason) = state.key_block_reason(&pk) {
        return Err(reject(&reason));
    }

    // M9: bound the number of advertised routes to protect the registry (and
    // the per-packet longest-prefix-match scan).
    if req.advertised_routes.len() > MAX_ADVERTISED_ROUTES {
        return Err(reject("too many advertised routes"));
    }

    // Authorization: the connector must be on the fail-closed allowlist
    // (security audit C3).
    let authz = match state.connector_entry(&pk) {
        Some(c) => c,
        None => {
            if config.authorized_connectors.is_empty() {
                tracing::error!(
                    "Rejecting connector {}: no [[authorized_connector]] entries are \
                     configured — the Broker is fail-closed. Add the connector's \
                     X25519 (and ML-DSA) public key to the broker config to allow it.",
                    hex::encode(&pk[..4])
                );
            }
            return Err(reject("connector not authorized"));
        }
    };

    // Verify the ML-DSA registration signature against the connector's
    // pre-registered ML-DSA public key (security audit C3). It covers the
    // domain tag, this connection's challenge nonce and every field (BRK-2).
    if let Some(ref mldsa_pk) = authz.mldsa_public_key {
        let sig_b64 = match req.mldsa_signature {
            Some(ref s) => s,
            None => return Err(reject("ML-DSA signature required")),
        };
        let sig_bytes = match dybervpn_protocol::b64::decode(sig_b64) {
            Ok(b) => b,
            Err(_) => return Err(reject("invalid signature base64")),
        };
        let fields = RegistrationFields {
            nonce: &nonce,
            public_key: &pk,
            pq_public_key: req.pq_public_key.as_deref(),
            advertised_routes: &req.advertised_routes,
            service_name: &req.service_name,
            timestamp: req.timestamp,
        };
        match crate::auth::verify_registration(mldsa_pk, &fields, &sig_bytes) {
            Ok(true) => {}
            Ok(false) => return Err(reject("ML-DSA verification failed")),
            Err(e) => {
                tracing::warn!("Connector {} auth error: {}", hex::encode(&pk[..4]), e);
                return Err(reject("ML-DSA verification error"));
            }
        }
    } else if config.mode.uses_pq_auth() {
        // pq-only mode mandates post-quantum connector authentication.
        return Err(reject(
            "connector has no ML-DSA key configured for pq-only mode",
        ));
    }

    // Authorize advertised routes: each must be covered by one of the
    // connector's allowed CIDRs (security audit C4).
    let mut routes: Vec<(IpAddr, u8)> = Vec::new();
    for r in &req.advertised_routes {
        match crate::config::parse_cidr(r) {
            Ok(route) => {
                if route_is_authorized(route, &authz.allowed_routes) {
                    routes.push(route);
                } else {
                    tracing::warn!(
                        "Connector {} advertised unauthorized route {} — dropping",
                        hex::encode(&pk[..4]),
                        r.chars().take(64).collect::<String>()
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    "Connector {} sent invalid route: {}",
                    hex::encode(&pk[..4]),
                    e
                );
            }
        }
    }
    if routes.is_empty() {
        return Err(reject("no authorized routes"));
    }

    // Commit. Serialized so the ownership and capacity checks cannot race
    // another registration.
    let _guard = state.registration_guard();

    let existing = state.peers.get(&pk).map(|p| (p.role, p.control_conn_id));
    match existing {
        Some((PeerRole::Connector, Some(owner))) if owner == conn_id => {
            // Re-registration on the owning connection: update in place and
            // keep the live WireGuard session.
            match state.peers.get_mut(&pk) {
                Some(mut p) => {
                    p.advertised_routes = routes.clone();
                    p.service_name = Some(req.service_name.clone());
                    p.touch();
                }
                None => return Err(reject("registration vanished; reconnect")),
            }
        }
        Some((PeerRole::Connector, _)) => {
            // BRK-2: never let another connection replace a live
            // registration (it could hijack the routes, or unregister the
            // victim by disconnecting).
            return Err(reject(
                "connector key is registered by another live control connection",
            ));
        }
        Some((PeerRole::Client, _)) => {
            return Err(reject("key is in use by a client session"));
        }
        None => {
            // BRK-1: connectors are counted against their own limit.
            if state.count_role(PeerRole::Connector) >= config.max_connectors {
                return Err(reject("broker at connector capacity"));
            }
            let tunn = state
                .new_tunn(&pk, authz.mldsa_public_key.as_deref())
                .map_err(|e| reject(&e))?;
            let mut peer = BrokerPeer::new(tunn, PeerRole::Connector, addr, pk);
            peer.advertised_routes = routes.clone();
            peer.service_name = Some(req.service_name.clone());
            peer.authenticated = true;
            peer.control_conn_id = Some(conn_id);
            match state.peers.entry(pk) {
                dashmap::mapref::entry::Entry::Vacant(v) => {
                    v.insert(peer);
                }
                dashmap::mapref::entry::Entry::Occupied(_) => {
                    return Err(reject("concurrent session for this key; retry"));
                }
            }
        }
    }

    state.registry.register_owned(pk, &routes, conn_id);
    Ok((pk, routes.len()))
}

/// Send one NDJSON control message
async fn send_message(
    writer: &mut OwnedWriteHalf,
    msg: &ControlMessage,
) -> Result<(), BrokerError> {
    let json = serde_json::to_string(msg)
        .map_err(|e| BrokerError::Protocol(format!("serialize: {}", e)))?;
    writer
        .write_all(json.as_bytes())
        .await
        .map_err(BrokerError::Io)?;
    writer.write_all(b"\n").await.map_err(BrokerError::Io)?;
    writer.flush().await.map_err(BrokerError::Io)?;
    Ok(())
}

/// Send a RegisterAck response
async fn send_register_ack(
    writer: &mut OwnedWriteHalf,
    success: bool,
    error: &str,
) -> Result<(), BrokerError> {
    let ack = ControlMessage::RegisterAck {
        success,
        error: if error.is_empty() {
            None
        } else {
            Some(error.to_string())
        },
    };
    send_message(writer, &ack).await
}

/// Testable entry point for a single control connection.
#[cfg(test)]
pub(crate) async fn handle_connector_for_test(
    stream: TcpStream,
    addr: SocketAddr,
    state: Arc<BrokerState>,
) -> Result<(), BrokerError> {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    handle_connector(stream, addr, conn_id, state).await
}

/// Returns true if `route` is covered by one of the connector's `allowed`
/// CIDRs — i.e. the advertised route is equal to, or more specific than, an
/// allowed CIDR (same network bits and a prefix at least as long).
fn route_is_authorized(route: (IpAddr, u8), allowed: &[(IpAddr, u8)]) -> bool {
    let (net, prefix) = route;
    allowed.iter().any(|&(allowed_net, allowed_prefix)| {
        prefix >= allowed_prefix && crate::config::cidr_contains(allowed_net, allowed_prefix, net)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn route_authorization_enforces_subset() {
        // Connector is allowed only 10.1.0.0/16.
        let allowed = vec![(v4(10, 1, 0, 0), 16)];

        // Equal route: authorized.
        assert!(route_is_authorized((v4(10, 1, 0, 0), 16), &allowed));
        // More specific (subset): authorized.
        assert!(route_is_authorized((v4(10, 1, 5, 0), 24), &allowed));
        // Broader (superset /8): NOT authorized — this is the route-hijack case.
        assert!(!route_is_authorized((v4(10, 0, 0, 0), 8), &allowed));
        // A default route grab: NOT authorized.
        assert!(!route_is_authorized((v4(0, 0, 0, 0), 0), &allowed));
        // Different network: NOT authorized.
        assert!(!route_is_authorized((v4(192, 168, 1, 0), 24), &allowed));
    }

    /// BRK-5: the line cap is enforced while reading.
    #[tokio::test]
    async fn bounded_line_reader() {
        let data = b"short\r\nexactly10!\n0123456789X\ntail".to_vec();
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).await.unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"short");
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).await.unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"exactly10!");
        // 11 content bytes: over the limit, detected after reading max+1.
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).await.unwrap(),
            LineRead::TooLong
        );
        assert!(buf.len() <= 11);

        // A huge line never buffers more than max+1 bytes.
        let huge = vec![b'a'; 1 << 20];
        let mut reader = BufReader::new(&huge[..]);
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            LineRead::TooLong
        );
        assert_eq!(buf.len(), 1025);

        // Truncated final line → EOF; empty stream → EOF.
        let mut reader = BufReader::new(&b"tail"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).await.unwrap(),
            LineRead::Eof
        );
        let mut reader = BufReader::new(&b""[..]);
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).await.unwrap(),
            LineRead::Eof
        );
    }

    /// BRK-2: a challenge is redeemed only with its own nonce and only while
    /// it is fresh; a version 1 Register (no nonce) is a version mismatch.
    #[test]
    fn challenge_redemption() {
        let now = Instant::now();
        let a = IssuedChallenge::new().unwrap();
        let b = IssuedChallenge::new().unwrap();
        assert_ne!(a.nonce, b.nonce, "fresh random nonces");
        let a_nonce = dybervpn_protocol::b64::encode(a.nonce);
        let b_nonce = dybervpn_protocol::b64::encode(b.nonce);

        // Another connection's nonce does not redeem this challenge.
        let err = b.redeem(&a_nonce, now).unwrap_err();
        assert!(err.contains("does not match"), "{}", err);
        // Its own does, within the lifetime.
        assert_eq!(a.redeem(&a_nonce, now).unwrap().len(), CHALLENGE_NONCE_LEN);

        // Expired.
        let c = IssuedChallenge::new().unwrap();
        let c_nonce = dybervpn_protocol::b64::encode(c.nonce);
        let later = c.issued_at + CHALLENGE_LIFETIME + Duration::from_millis(1);
        assert!(c.redeem(&c_nonce, later).unwrap_err().contains("expired"));

        // No challenge outstanding (never issued, or already used).
        let err = check_challenge(None, Some(&b_nonce), now).unwrap_err();
        assert!(err.contains("no registration challenge"), "{}", err);
        // No nonce at all: a version 1 connector.
        let err = check_challenge(None, None, now).unwrap_err();
        assert!(err.contains("version mismatch"), "{}", err);
        assert!(err.contains("version 1"), "{}", err);
    }

    /// BRK-5: global and per-IP admission limits, released on drop.
    #[test]
    fn connection_limits() {
        let limits = ControlConnLimits::new(3, 2);
        let a = v4(192, 0, 2, 1);
        let b = v4(192, 0, 2, 2);

        let p1 = limits.try_admit(a).expect("first");
        let p2 = limits.try_admit(a).expect("second");
        assert!(limits.try_admit(a).is_none(), "per-IP cap");
        let p3 = limits.try_admit(b).expect("other ip");
        assert!(limits.try_admit(b).is_none(), "global cap");

        drop(p1);
        let p4 = limits.try_admit(a).expect("slot released");
        drop((p2, p3, p4));
        assert!(limits.per_ip.is_empty(), "per-IP counters cleaned up");
    }
}

//! Control Plane — TCP server for Connector registration and heartbeat
//!
//! Connectors connect to the Broker via TCP and exchange NDJSON messages
//! for registration, heartbeat, and graceful disconnect.
//!
//! Hardening (security audit BRK-2 / BRK-5):
//! - every connection gets a unique id; a registration is owned by the
//!   connection that made it, and only that connection can update or tear it
//!   down — a second connection cannot hijack or unregister a live connector;
//! - line reads are bounded *while reading* (no unbounded buffering);
//! - concurrent connections are capped globally and per source IP;
//! - the first message must be a `Register`, within 10 seconds;
//! - accept errors back off instead of hot-looping.

use crate::config::validate_service_name;
use crate::error::BrokerError;
use crate::peer::{BrokerPeer, PeerRole};
use crate::state::BrokerState;

use dashmap::DashMap;
use dybervpn_tunnel::connector::ControlMessage;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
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
    mldsa_signature: Option<String>,
    advertised_routes: Vec<String>,
    service_name: String,
    timestamp: u64,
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
                ControlMessage::Register {
                    public_key,
                    pq_public_key: _,
                    mldsa_signature,
                    advertised_routes,
                    service_name,
                    timestamp,
                } => {
                    let req = RegisterRequest {
                        public_key,
                        mldsa_signature,
                        advertised_routes,
                        service_name,
                        timestamp,
                    };
                    let name = req.service_name.clone();
                    match process_register(&state, conn_id, addr, registered_key, req) {
                        Ok((pk, route_count)) => {
                            registered_key = Some(pk);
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
                        "Control connection #{} ({}): first message must be Register — closing",
                        conn_id,
                        addr
                    );
                    return Ok(());
                }

                ControlMessage::Heartbeat { timestamp } => {
                    // Only the owning connection's registration is touched. If
                    // it has been reaped or evicted (e.g. revoked), close the
                    // connection so the connector re-registers (or is refused).
                    let alive = registered_key
                        .and_then(|k| {
                            state.peers.get_mut(&k).map(|mut p| {
                                if p.role == PeerRole::Connector
                                    && p.control_conn_id == Some(conn_id)
                                {
                                    p.touch();
                                    true
                                } else {
                                    false
                                }
                            })
                        })
                        .unwrap_or(false);
                    if !alive {
                        tracing::info!(
                            "Control connection #{}: registration no longer active — closing",
                            conn_id
                        );
                        let _ = send_message(
                            &mut writer,
                            &ControlMessage::Disconnect {
                                reason: "registration no longer active".into(),
                            },
                        )
                        .await;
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
/// await. Returns the registered key and the number of accepted routes.
fn process_register(
    state: &BrokerState,
    conn_id: u64,
    addr: SocketAddr,
    current: Option<[u8; 32]>,
    req: RegisterRequest,
) -> Result<([u8; 32], usize), RegisterRejection> {
    let config = &state.config;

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

    // Check revocation
    if state.is_revoked(&pk) {
        return Err(reject("key revoked"));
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
    // pre-registered ML-DSA public key (security audit C3).
    if let Some(ref mldsa_pk) = authz.mldsa_public_key {
        let sig_b64 = match req.mldsa_signature {
            Some(ref s) => s,
            None => return Err(reject("ML-DSA signature required")),
        };
        let sig_bytes = match dybervpn_protocol::b64::decode(sig_b64) {
            Ok(b) => b,
            Err(_) => return Err(reject("invalid signature base64")),
        };
        match crate::auth::verify_mldsa_auth(mldsa_pk, &pk, req.timestamp, &sig_bytes) {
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

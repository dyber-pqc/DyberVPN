//! Main Broker event loop
//!
//! The Broker runs an async tokio loop that:
//! 1. Receives UDP packets from Clients and Connectors
//! 2. Filters them by message type against the configured operating mode
//!    (1/2 classic, 5/6 hybrid, 7/8 pq-only; 3/4 always) — no downgrade path
//! 3. Routes handshake initiations by the initiator's *static key* (so an
//!    existing session's `Tunn`, with its replay protection, is always used)
//!    and everything else by endpoint
//! 4. For data packets: revocation check → decrypt → anti-spoofing → policy
//!    → revocation check of the destination → re-encrypt
//! 5. Spawns the control plane TCP server for Connector registration, a CRL
//!    watcher (every 5 s) and a maintenance task (rate-limiter reset,
//!    stale-peer reaping, revocation)
//!
//! Revocation (security audit BRK-8): a key that is revoked or suspended in
//! the CRL, or older than `key_max_age_hours`, is refused at handshake and
//! registration, and every packet from or to it is dropped as soon as the
//! revocation state says so; its peer is then evicted. The per-packet check
//! is a per-peer flag cached against a revocation epoch, so it costs one
//! atomic load per packet.

use crate::config::{ip_in_any, BrokerConfig};
use crate::control;
use crate::error::{BrokerError, BrokerResult};
use crate::peer::{BrokerPeer, PeerRole};
use crate::registry::ServiceRegistry;
use crate::state::{cleanup_peer_indexes, BrokerState};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{
    Packet, Tunn, TunnResult, HANDSHAKE_INIT_PQ, HANDSHAKE_INIT_PQ_AUTH, HANDSHAKE_RESP_PQ,
    HANDSHAKE_RESP_PQ_AUTH,
};
use dashmap::DashMap;
use dybervpn_protocol::OperatingMode;
use dybervpn_tunnel::audit::AuditLogger;
use dybervpn_tunnel::policy::{PolicyAction, PolicyEngine};
use dybervpn_tunnel::revocation::RevocationEngine;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};

/// WireGuard message types (boringtun keeps its constants private).
pub const MSG_HANDSHAKE_INIT: u32 = 1;
/// Classic handshake response.
pub const MSG_HANDSHAKE_RESP: u32 = 2;
/// Cookie reply (always allowed).
pub const MSG_COOKIE_REPLY: u32 = 3;
/// Transport data (always allowed).
pub const MSG_DATA: u32 = 4;

/// Size of a classic WireGuard handshake initiation. PQ initiations
/// (types 5/7) start with exactly this classic message (MAC1 computed over
/// the type-1 header) followed by the PQ extension.
const CLASSIC_HANDSHAKE_INIT_SZ: usize = 148;
/// Size of a cookie reply message.
const COOKIE_REPLY_SZ: usize = 64;
/// Scratch buffer size for decapsulation (max UDP payload).
const BUF_SZ: usize = 65535;
/// Minimum scratch buffer for encapsulation: large enough for the biggest
/// handshake initiation `encapsulate` may emit (pq-only, 4641 bytes).
const MIN_ENCAP_BUF_SZ: usize = 8192;

/// How often the stale-peer reaper and revocation sweep run.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);
/// How often the CRL file is checked for changes (as the tunnel daemon does).
const CRL_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// How often the shared rate limiter's counter is reset (boringtun expects
/// the owner of a shared limiter to drive this, ~1 s).
const RATE_LIMITER_RESET_INTERVAL: Duration = Duration::from_secs(1);

/// Policy identity namespace for connectors. A connector chooses its own
/// `service_name`, so it is only consulted (namespaced, after the key) when
/// no key-based policy exists — it can never collide with an operator-defined
/// client name (security audit BRK-9).
pub const CONNECTOR_POLICY_PREFIX: &str = "connector:";
/// Reason string `PolicyEngine::evaluate` returns when no policy exists for
/// the peer at all.
const NO_POLICY_REASON: &str = "no-policy:default";

/// A datagram to send: (destination, payload)
pub type Outgoing = (SocketAddr, Vec<u8>);

/// The handshake-initiation message type accepted in `mode`.
pub fn handshake_init_type(mode: OperatingMode) -> u32 {
    match mode {
        OperatingMode::Classic => MSG_HANDSHAKE_INIT,
        OperatingMode::Hybrid => HANDSHAKE_INIT_PQ,
        OperatingMode::PqOnly => HANDSHAKE_INIT_PQ_AUTH,
    }
}

/// The handshake-response message type accepted in `mode`.
pub fn handshake_resp_type(mode: OperatingMode) -> u32 {
    match mode {
        OperatingMode::Classic => MSG_HANDSHAKE_RESP,
        OperatingMode::Hybrid => HANDSHAKE_RESP_PQ,
        OperatingMode::PqOnly => HANDSHAKE_RESP_PQ_AUTH,
    }
}

/// Whether a message of type `msg_type` may be processed at all in `mode`
/// (security audit BRK-10: never feed e.g. a classic type-1 init to a hybrid
/// tunnel — that would be a silent PQ downgrade).
pub fn message_type_allowed(mode: OperatingMode, msg_type: u32) -> bool {
    msg_type == MSG_COOKIE_REPLY
        || msg_type == MSG_DATA
        || msg_type == handshake_init_type(mode)
        || msg_type == handshake_resp_type(mode)
}

fn message_type(packet: &[u8]) -> Option<u32> {
    packet
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Recover the initiator's static public key from a handshake initiation of
/// any mode. For PQ variants the first 148 bytes are a classic initiation
/// whose type field was overwritten after MAC computation, so the classic
/// prefix with its type restored to 1 is parsed.
fn identify_initiator(
    secret: &StaticSecret,
    public: &PublicKey,
    packet: &[u8],
) -> Option<[u8; 32]> {
    if packet.len() < CLASSIC_HANDSHAKE_INIT_SZ {
        return None;
    }
    let mut classic = [0u8; CLASSIC_HANDSHAKE_INIT_SZ];
    classic.copy_from_slice(&packet[..CLASSIC_HANDSHAKE_INIT_SZ]);
    classic[0..4].copy_from_slice(&MSG_HANDSHAKE_INIT.to_le_bytes());
    match Tunn::parse_incoming_packet(&classic) {
        Ok(Packet::HandshakeInit(init)) => parse_handshake_anon(secret, public, &init)
            .ok()
            .map(|h| h.peer_static_public),
        _ => None,
    }
}

/// Owned copy of a `TunnResult`, so the scratch buffer can be reused.
enum Decap {
    Plain(Vec<u8>),
    Network(Vec<u8>),
    Done,
    Err(boringtun::noise::errors::WireGuardError),
}

fn decap_owned(r: TunnResult<'_>) -> Decap {
    match r {
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            Decap::Plain(p.to_vec())
        }
        TunnResult::WriteToNetwork(d) => Decap::Network(d.to_vec()),
        TunnResult::Done => Decap::Done,
        TunnResult::Err(e) => Decap::Err(e),
    }
}

/// Drain packets queued in a `Tunn` after a handshake completed.
fn flush_queued(tunn: &mut Tunn, dst: SocketAddr, buf: &mut [u8], out: &mut Vec<Outgoing>) {
    while let TunnResult::WriteToNetwork(p) = tunn.decapsulate(None, &[], buf) {
        out.push((dst, p.to_vec()));
    }
}

/// Aborts spawned background tasks when the run loop exits.
struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// The ZTNA Broker
pub struct Broker {
    /// Async UDP socket for data plane
    socket: UdpSocket,
    /// Control plane listener (taken by `run`)
    control_listener: Mutex<Option<TcpListener>>,
    /// Bound control plane address
    control_addr: SocketAddr,
    /// Shared state
    state: Arc<BrokerState>,
}

impl Broker {
    /// Create a new Broker instance.
    ///
    /// Fails closed (security audit BRK-1) if no client allowlist is
    /// configured and `allow_any_client` is not set, or if the keys required
    /// by the operating mode are missing.
    pub async fn new(config: BrokerConfig) -> BrokerResult<Self> {
        config.validate_client_access()?;
        let state = BrokerState::new(config)?;

        let socket = UdpSocket::bind(state.config.listen_udp)
            .await
            .map_err(BrokerError::Io)?;
        let listener = TcpListener::bind(state.config.listen_control)
            .await
            .map_err(BrokerError::Io)?;
        let control_addr = listener.local_addr().map_err(BrokerError::Io)?;

        tracing::info!(
            "Broker UDP socket bound to {}, control plane to {}",
            socket.local_addr().map_err(BrokerError::Io)?,
            control_addr
        );

        Ok(Self {
            socket,
            control_listener: Mutex::new(Some(listener)),
            control_addr,
            state: Arc::new(state),
        })
    }

    /// Set the policy engine
    pub fn set_policy(&mut self, engine: PolicyEngine) {
        *self.state.policy_write() = engine;
    }

    /// Set the revocation engine: the CRL, and the key-age limit with its
    /// first-seen store. Build it from
    /// [`BrokerConfig::revocation_config`] so that `key_max_age_hours`
    /// applies; the engine's own settings are what the broker enforces.
    /// Packets from peers whose keys the new engine blocks are dropped from
    /// the next packet on.
    pub fn set_revocation(&mut self, engine: RevocationEngine) {
        *self.state.revocation_write() = engine;
    }

    /// Set the audit logger
    pub fn set_audit(&mut self, logger: AuditLogger) {
        *self.state.audit.write().unwrap_or_else(|p| p.into_inner()) = logger;
    }

    /// Local UDP (data plane) address
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Local TCP (control plane) address
    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Number of connected peers (clients + connectors)
    pub fn peer_count(&self) -> usize {
        self.state.peers.len()
    }

    /// Number of connected clients
    pub fn client_count(&self) -> usize {
        self.state.count_role(PeerRole::Client)
    }

    /// Number of registered connectors
    pub fn connector_count(&self) -> usize {
        self.state.count_role(PeerRole::Connector)
    }

    /// Role of the peer with this key, if connected
    pub fn peer_role(&self, key: &[u8; 32]) -> Option<PeerRole> {
        self.state.peers.get(key).map(|p| p.role)
    }

    /// Current UDP endpoint of the peer with this key, if connected
    pub fn peer_endpoint(&self, key: &[u8; 32]) -> Option<SocketAddr> {
        self.state.peers.get(key).map(|p| p.endpoint)
    }

    /// Shared state (tests only)
    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<BrokerState> {
        &self.state
    }

    /// Run one maintenance pass: reap stale peers, reload the CRL and evict
    /// peers whose key is now revoked, suspended or older than
    /// `key_max_age_hours` (security audit BRK-8). Runs automatically every
    /// 30 s while [`Broker::run`] is active.
    pub fn run_maintenance(&self) {
        maintenance_pass(&self.state);
    }

    /// Run the Broker (async, blocks until shutdown)
    pub async fn run(&self) -> BrokerResult<()> {
        let config = &self.state.config;

        // BRK-1: fail closed — never run as an unrestricted relay by accident.
        if !self.state.policy_read().is_enabled() && !config.allow_all_traffic {
            return Err(BrokerError::Config(
                "no access-control policy engine is enabled: configure a policy, or \
                 explicitly set allow_all_traffic = true"
                    .into(),
            ));
        }

        let listener = self
            .control_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or_else(|| BrokerError::Config("Broker::run called more than once".into()))?;

        tracing::info!(
            "Starting ZTNA Broker (mode={:?}, max_clients={}, max_connectors={}, udp={}, control={})",
            config.mode,
            config.max_clients,
            config.max_connectors,
            self.local_addr().map_err(BrokerError::Io)?,
            self.control_addr,
        );
        self.state
            .audit()
            .log_daemon_started(&format!("broker-{:?}", config.mode).to_lowercase(), 0);

        let mut tasks = AbortOnDrop(Vec::new());

        // Control plane
        let ctrl_state = Arc::clone(&self.state);
        tasks.0.push(tokio::spawn(async move {
            if let Err(e) = control::run_control_plane(ctrl_state, listener).await {
                tracing::error!("Control plane error: {}", e);
            }
        }));

        // Shared rate limiter reset (BRK-6): with a shared limiter boringtun's
        // per-Tunn timers do not reset it, so the owner must.
        let rl_state = Arc::clone(&self.state);
        tasks.0.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(RATE_LIMITER_RESET_INTERVAL);
            loop {
                tick.tick().await;
                rl_state.rate_limiter.reset_count();
            }
        }));

        // CRL watcher (BRK-8): a changed CRL file takes effect within
        // CRL_POLL_INTERVAL, from each peer's next packet; blocked peers are
        // then evicted.
        let crl_state = Arc::clone(&self.state);
        tasks.0.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(CRL_POLL_INTERVAL);
            loop {
                tick.tick().await;
                if crl_state.poll_crl() {
                    evict_blocked(&crl_state);
                }
            }
        }));

        // Maintenance: stale-peer reaper + revocation sweep (BRK-8)
        let mt_state = Arc::clone(&self.state);
        tasks.0.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(MAINTENANCE_INTERVAL);
            tick.tick().await; // first tick fires immediately
            loop {
                tick.tick().await;
                maintenance_pass(&mt_state);
            }
        }));

        // Main UDP receive loop
        let mut buf = vec![0u8; BUF_SZ];
        loop {
            let (n, src) = match self.socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(BrokerError::Io(e)),
            };

            for (dst, pkt) in self.process_datagram(src, &buf[..n]) {
                let _ = self.socket.send_to(&pkt, dst).await;
            }
        }
    }

    /// Process one received datagram and return the datagrams to send.
    ///
    /// Synchronous so that no peer-map lock is ever held across an await.
    #[doc(hidden)]
    pub fn process_datagram(&self, src: SocketAddr, packet: &[u8]) -> Vec<Outgoing> {
        let mode = self.state.config.mode;
        let msg_type = match message_type(packet) {
            Some(t) => t,
            None => return Vec::new(),
        };

        // BRK-10: per-mode message-type allowlist, before any processing.
        if !message_type_allowed(mode, msg_type) {
            tracing::debug!(
                "Dropping message type {} from {}: not valid in {:?} mode",
                msg_type,
                src,
                mode
            );
            return Vec::new();
        }

        // Handshake initiations are routed by the initiator's static key,
        // never by endpoint (BRK-7).
        if msg_type == handshake_init_type(mode) {
            return self.handle_handshake_init(src, packet);
        }

        let peer_key = self.state.endpoint_map.get(&src).map(|e| *e.value());
        match peer_key {
            Some(pk) => self.handle_known_peer_packet(pk, src, packet, msg_type),
            None => {
                tracing::debug!(
                    "Ignoring type-{} packet from unknown endpoint {}",
                    msg_type,
                    src
                );
                Vec::new()
            }
        }
    }

    /// Handle a non-initiation packet from a known endpoint.
    fn handle_known_peer_packet(
        &self,
        peer_key: [u8; 32],
        src: SocketAddr,
        packet: &[u8],
        msg_type: u32,
    ) -> Vec<Outgoing> {
        let st = &self.state;
        let mode = st.config.mode;
        let mut out = Vec::new();
        let mut buf = vec![0u8; BUF_SZ];

        // (plaintext, inspected header, role, service name, connector-source-ok)
        type PlainCtx = (
            Vec<u8>,
            Option<(IpAddr, IpAddr, Option<u16>, u8)>,
            PeerRole,
            Option<String>,
            bool,
        );

        let mut old_endpoint = None;
        let plain: Option<PlainCtx> = {
            let mut peer = match st.peers.get_mut(&peer_key) {
                Some(p) => p,
                None => {
                    // Stale mapping for a removed peer.
                    st.endpoint_map.remove_if(&src, |_, v| *v == peer_key);
                    return out;
                }
            };

            // BRK-8: nothing from a revoked, suspended or expired key is
            // processed, from the first packet after the revocation state
            // changed (not only once the maintenance pass evicts the peer).
            if st.peer_is_blocked(&mut peer) {
                drop(peer);
                tracing::debug!(
                    "Dropping type-{} packet from blocked key {}",
                    msg_type,
                    hex::encode(&peer_key[..4])
                );
                if let Some(reason) = st.key_block_reason(&peer_key) {
                    st.evict_peer(&peer_key, &reason);
                }
                return out;
            }

            let result = decap_owned(peer.tunn.decapsulate(Some(src.ip()), packet, &mut buf));
            let mut authenticated = false;
            let mut plain = None;
            match result {
                Decap::Plain(p) => {
                    authenticated = true;
                    plain = Some(p);
                }
                Decap::Network(d) => {
                    let is_cookie = message_type(&d) == Some(MSG_COOKIE_REPLY);
                    out.push((src, d));
                    // A verified handshake response to our initiation; a
                    // cookie reply generated under load proves nothing.
                    if !is_cookie && msg_type == handshake_resp_type(mode) {
                        authenticated = true;
                        flush_queued(&mut peer.tunn, src, &mut buf, &mut out);
                    }
                }
                Decap::Done => {
                    // Authenticated keepalive (cookie replies also yield
                    // Done but are not proof of peer identity).
                    authenticated = msg_type == MSG_DATA;
                }
                Decap::Err(e) => {
                    tracing::debug!("Decapsulate error from {}: {:?}", src, e);
                }
            }

            // BRK-7: liveness and endpoint are only updated after the packet
            // authenticated.
            if authenticated {
                peer.touch();
                peer.rx_bytes += packet.len() as u64;
                if peer.endpoint != src {
                    old_endpoint = Some(peer.endpoint);
                    peer.endpoint = src;
                }
            }

            plain.map(|p| {
                let info = dybervpn_tunnel::policy::inspect_packet(&p);
                let connector_src_ok = match (peer.role, info) {
                    (PeerRole::Connector, Some((s, ..))) => ip_in_any(&peer.advertised_routes, s),
                    _ => true,
                };
                (
                    p,
                    info,
                    peer.role,
                    peer.service_name.clone(),
                    connector_src_ok,
                )
            })
        };

        if old_endpoint.is_some() {
            st.update_endpoint_mapping(&peer_key, old_endpoint, src);
        }

        let (plaintext, info, role, name, connector_src_ok) = match plain {
            Some(p) => p,
            None => return out,
        };
        let (src_ip, dst_ip, dst_port, proto) = match info {
            Some(i) => i,
            None => return out,
        };

        // BRK-4: source-address authorization (no binding yet).
        let mut already_bound = false;
        match role {
            PeerRole::Connector => {
                if !connector_src_ok {
                    tracing::warn!(
                        "Dropping packet from connector {}: source {} outside its advertised routes",
                        hex::encode(&peer_key[..4]),
                        src_ip
                    );
                    self.audit_denied(
                        &peer_key,
                        name.as_deref(),
                        src_ip,
                        dst_ip,
                        dst_port,
                        proto,
                        "src-ip-not-in-advertised-routes",
                    );
                    return out;
                }
            }
            PeerRole::Client => {
                match st.client_ip_map.get(&src_ip).map(|e| *e.value()) {
                    Some(owner) if owner != peer_key => {
                        tracing::warn!(
                            "Dropping spoofed packet: source {} is bound to {} but arrived from {}",
                            src_ip,
                            hex::encode(&owner[..4]),
                            hex::encode(&peer_key[..4]),
                        );
                        self.audit_denied(
                            &peer_key,
                            None,
                            src_ip,
                            dst_ip,
                            dst_port,
                            proto,
                            "src-ip-bound-to-other-peer",
                        );
                        return out;
                    }
                    Some(_) => already_bound = true,
                    None => {}
                }
                if let Some(entry) = st.client_entry(&peer_key) {
                    if !entry.allowed_ips.is_empty() && !ip_in_any(&entry.allowed_ips, src_ip) {
                        tracing::warn!(
                            "Dropping packet from client {}: source {} outside its allowed_ips",
                            hex::encode(&peer_key[..4]),
                            src_ip
                        );
                        self.audit_denied(
                            &peer_key,
                            None,
                            src_ip,
                            dst_ip,
                            dst_port,
                            proto,
                            "src-ip-not-in-allowed-ips",
                        );
                        return out;
                    }
                }
            }
        }

        // C2: enforce the access-control policy on the live data path.
        if !self.policy_allows(
            &peer_key,
            role,
            name.as_deref(),
            src_ip,
            dst_ip,
            dst_port,
            proto,
        ) {
            return out;
        }

        // BRK-4: only now — after the policy allowed the packet — bind a new
        // client source IP for reverse routing (capped).
        if role == PeerRole::Client && !already_bound && !st.bind_client_ip(&peer_key, src_ip) {
            return out;
        }

        out.extend(self.route_plaintext(&peer_key, dst_ip, &plaintext));
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_denied(
        &self,
        peer_key: &[u8; 32],
        name: Option<&str>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        proto: u8,
        rule: &str,
    ) {
        self.state.audit().log_policy_decision(
            peer_key,
            name,
            src_ip,
            dst_ip,
            dst_port,
            Some(proto),
            false,
            rule,
        );
    }

    /// C2: Evaluate the access-control policy for a decrypted packet. Returns
    /// `false` (drop) if the policy denies it.
    ///
    /// Fail-closed (BRK-1): with no enabled policy engine, traffic is only
    /// forwarded if `allow_all_traffic` was explicitly configured.
    ///
    /// Identity (BRK-9): clients are identified by key only. Connectors are
    /// identified by key first; only if no key-based policy exists is their
    /// (self-chosen) service name consulted, namespaced as
    /// `connector:<name>` so it can never match an operator-defined client
    /// name.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn policy_allows(
        &self,
        peer_key: &[u8; 32],
        role: PeerRole,
        service_name: Option<&str>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        proto: u8,
    ) -> bool {
        let (action, rule) = {
            let mut policy = self.state.policy_write();
            if !policy.is_enabled() {
                if self.state.config.allow_all_traffic {
                    return true;
                }
                (PolicyAction::Deny, "no-policy-configured".to_string())
            } else {
                let (action, rule) = policy.evaluate(peer_key, None, dst_ip, dst_port, Some(proto));
                match (role, service_name) {
                    (PeerRole::Connector, Some(name)) if rule == NO_POLICY_REASON => {
                        let namespaced = format!("{}{}", CONNECTOR_POLICY_PREFIX, name);
                        policy.evaluate(peer_key, Some(&namespaced), dst_ip, dst_port, Some(proto))
                    }
                    _ => (action, rule),
                }
            }
        };

        match action {
            PolicyAction::Allow => true,
            PolicyAction::Deny => {
                tracing::debug!(
                    "Policy denied {} -> {} port={:?} proto={} ({})",
                    hex::encode(&peer_key[..4]),
                    dst_ip,
                    dst_port,
                    proto,
                    rule
                );
                // BRK-19: audit policy denials.
                self.audit_denied(
                    peer_key,
                    service_name,
                    src_ip,
                    dst_ip,
                    dst_port,
                    proto,
                    &rule,
                );
                false
            }
        }
    }

    /// Route a decrypted plaintext packet to the appropriate destination peer
    fn route_plaintext(
        &self,
        src_key: &[u8; 32],
        dst_ip: IpAddr,
        plaintext: &[u8],
    ) -> Vec<Outgoing> {
        let st = &self.state;
        let mut out = Vec::new();

        // Connector routes first (longest-prefix match), then learned client
        // tunnel IPs (reverse traffic from a Connector back to a Client).
        let dst_key = match st.registry.lookup(dst_ip) {
            Some(key) => key,
            None => match st.client_ip_map.get(&dst_ip).map(|e| *e.value()) {
                Some(key) => key,
                None => {
                    tracing::debug!("No route for destination {}", dst_ip);
                    return out;
                }
            },
        };

        if &dst_key == src_key {
            // Don't route back to sender
            return out;
        }

        let mut buf = vec![0u8; (plaintext.len() + 64).max(MIN_ENCAP_BUF_SZ)];
        let mut dst_peer = match st.peers.get_mut(&dst_key) {
            Some(p) => p,
            None => {
                tracing::debug!("Destination peer {} gone", hex::encode(&dst_key[..4]));
                return out;
            }
        };
        // BRK-8: never forward to a revoked, suspended or expired key.
        if st.peer_is_blocked(&mut dst_peer) {
            drop(dst_peer);
            tracing::debug!(
                "Dropping packet to blocked key {}",
                hex::encode(&dst_key[..4])
            );
            if let Some(reason) = st.key_block_reason(&dst_key) {
                st.evict_peer(&dst_key, &reason);
            }
            return out;
        }
        let endpoint = dst_peer.endpoint;
        match dst_peer.tunn.encapsulate(plaintext, &mut buf) {
            TunnResult::WriteToNetwork(data) => {
                out.push((endpoint, data.to_vec()));
                dst_peer.tx_bytes += plaintext.len() as u64;
                dst_peer.stitched_packets += 1;
            }
            TunnResult::Done => {
                tracing::debug!(
                    "Encapsulate to {} returned Done (session not established?)",
                    hex::encode(&dst_key[..4])
                );
            }
            TunnResult::Err(e) => {
                tracing::warn!(
                    "Re-encrypt to {} failed: {:?}",
                    hex::encode(&dst_key[..4]),
                    e
                );
            }
            _ => {}
        }
        out
    }

    /// Handle a handshake initiation (from any endpoint).
    fn handle_handshake_init(&self, src: SocketAddr, packet: &[u8]) -> Vec<Outgoing> {
        let st = &self.state;

        // BRK-6: cheap MAC1 check (and cookie demand under load) before any
        // Diffie-Hellman work.
        let mut cookie_buf = [0u8; COOKIE_REPLY_SZ];
        match st
            .rate_limiter
            .verify_packet(Some(src.ip()), packet, &mut cookie_buf)
        {
            Ok(_) => {}
            Err(TunnResult::WriteToNetwork(cookie)) => {
                return vec![(src, cookie.to_vec())];
            }
            Err(e) => {
                tracing::debug!("Dropping handshake from {}: {:?}", src, e);
                return Vec::new();
            }
        }

        // BRK-10: learn the initiator's static key from the classic prefix.
        let peer_key = match identify_initiator(&st.static_secret, &st.static_public, packet) {
            Some(k) => k,
            None => {
                tracing::debug!("Could not identify handshake initiator from {}", src);
                return Vec::new();
            }
        };

        // BRK-8: revocation and key age are checked on every handshake; a
        // live peer whose key has since been revoked or expired is evicted.
        if let Some(reason) = st.key_block_reason(&peer_key) {
            tracing::warn!(
                "Rejected handshake from {}: {}",
                hex::encode(&peer_key[..4]),
                reason
            );
            st.evict_peer(&peer_key, &reason);
            st.audit_handshake(&peer_key, None, src, false, &reason);
            return Vec::new();
        }

        if st.peers.contains_key(&peer_key) {
            self.handshake_existing_peer(peer_key, src, packet)
        } else {
            self.handshake_new_client(peer_key, src, packet)
        }
    }

    /// BRK-7 / BRK-9: a handshake for a key that already has a peer entry is
    /// processed by that peer's existing `Tunn` (so its TAI64N replay check
    /// applies), keeps the peer's role (a Connector stays a Connector), and
    /// only moves the endpoint after the handshake verified.
    fn handshake_existing_peer(
        &self,
        peer_key: [u8; 32],
        src: SocketAddr,
        packet: &[u8],
    ) -> Vec<Outgoing> {
        let st = &self.state;
        let mut out = Vec::new();
        let mut buf = vec![0u8; BUF_SZ];

        let (old_endpoint, role, name) = {
            let mut peer = match st.peers.get_mut(&peer_key) {
                Some(p) => p,
                None => return out,
            };
            match decap_owned(peer.tunn.decapsulate(Some(src.ip()), packet, &mut buf)) {
                Decap::Network(resp) => {
                    if message_type(&resp) == Some(MSG_COOKIE_REPLY) {
                        // Under load: cookie only, no state change.
                        out.push((src, resp));
                        return out;
                    }
                    out.push((src, resp));
                    flush_queued(&mut peer.tunn, src, &mut buf, &mut out);
                }
                Decap::Err(e) => {
                    // Replayed / stale / forged init: the live session is
                    // left completely untouched.
                    tracing::debug!(
                        "Handshake for existing peer {} from {} failed: {:?}",
                        hex::encode(&peer_key[..4]),
                        src,
                        e
                    );
                    return out;
                }
                _ => return out,
            }
            peer.touch();
            peer.authenticated = true;
            let old = peer.endpoint;
            peer.endpoint = src;
            (old, peer.role, peer.service_name.clone())
        };

        // Endpoint index is updated only after a verified handshake.
        let endpoint_changed = old_endpoint != src || !st.endpoint_map.contains_key(&src);
        st.update_endpoint_mapping(&peer_key, Some(old_endpoint), src);
        if endpoint_changed {
            tracing::info!(
                "{:?} {} handshake from {} (was {})",
                role,
                hex::encode(&peer_key[..4]),
                src,
                old_endpoint
            );
            st.audit_handshake(&peer_key, name.as_deref(), src, true, "session established");
        }
        out
    }

    /// A handshake from a key with no peer entry: a prospective new Client.
    fn handshake_new_client(
        &self,
        peer_key: [u8; 32],
        src: SocketAddr,
        packet: &[u8],
    ) -> Vec<Outgoing> {
        let st = &self.state;
        let config = &st.config;
        let short = hex::encode(&peer_key[..4]);

        let reject = |detail: &str| -> Vec<Outgoing> {
            tracing::warn!("Rejected handshake from {} ({}): {}", short, src, detail);
            st.audit_handshake(&peer_key, None, src, false, detail);
            Vec::new()
        };

        // BRK-9: connector keys must register on the control plane first;
        // they are never admitted (or re-roled) through the client path.
        if st.connector_entry(&peer_key).is_some() {
            return reject("connector key is not registered on the control plane");
        }

        // BRK-1: fail-closed client allowlist.
        if !st.is_client_authorized(&peer_key) {
            return reject("client key not authorized");
        }

        let peer_mldsa = st
            .client_entry(&peer_key)
            .and_then(|e| e.mldsa_public_key.clone());
        if config.mode.uses_pq_auth() && peer_mldsa.is_none() {
            return reject("no ML-DSA public key configured for client (pq-only mode)");
        }

        // BRK-1: clients are counted separately from connectors.
        if st.count_role(PeerRole::Client) >= config.max_clients {
            return reject("broker at client capacity");
        }

        let mut tunn = match st.new_tunn(&peer_key, peer_mldsa.as_deref()) {
            Ok(t) => t,
            Err(e) => return reject(&e),
        };

        let mut buf = vec![0u8; BUF_SZ];
        let resp = match decap_owned(tunn.decapsulate(Some(src.ip()), packet, &mut buf)) {
            Decap::Network(resp) => resp,
            Decap::Err(e) => {
                tracing::debug!("Failed to process handshake from {}: {:?}", src, e);
                return Vec::new();
            }
            _ => {
                tracing::debug!("Unexpected decapsulate result for handshake from {}", src);
                return Vec::new();
            }
        };
        if message_type(&resp) == Some(MSG_COOKIE_REPLY) {
            return vec![(src, resp)];
        }

        let mut peer = BrokerPeer::new(tunn, PeerRole::Client, src, peer_key);
        peer.authenticated = true;
        match st.peers.entry(peer_key) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(peer);
            }
            dashmap::mapref::entry::Entry::Occupied(_) => {
                // A registration for this key raced in; never replace it.
                return Vec::new();
            }
        }
        st.update_endpoint_mapping(&peer_key, None, src);
        // BRK-8: the key's age counts from its first admission.
        st.note_key_admitted(&peer_key);

        tracing::info!(
            "Client {} registered from {} (handshake response sent)",
            short,
            src
        );
        st.audit_handshake(&peer_key, None, src, true, "client session established");
        vec![(src, resp)]
    }
}

/// One maintenance pass: reap stale peers, then reload the CRL and evict
/// peers whose key is revoked, suspended or expired.
fn maintenance_pass(state: &BrokerState) {
    for (key, peer) in reap_stale_peers(
        &state.peers,
        &state.registry,
        &state.endpoint_map,
        &state.client_ip_map,
        state.config.heartbeat_timeout,
        state.config.session_timeout,
    ) {
        state.audit_disconnect(&key, &peer, "idle timeout");
    }
    evict_blocked_peers(state);
}

/// BRK-8: reload the CRL from disk (if configured) and evict every peer whose
/// key is now revoked, suspended or older than `key_max_age_hours`.
///
/// The write access moves the revocation epoch on even when the CRL did not
/// change, so every peer's cached status (and with it key-age expiry) is
/// re-evaluated at least once per pass.
fn evict_blocked_peers(state: &BrokerState) {
    if let Err(e) = state.revocation_write().reload() {
        tracing::warn!("CRL reload failed (keeping previous list): {}", e);
    }
    evict_blocked(state);
}

/// Evict every peer whose key is revoked, suspended or expired.
fn evict_blocked(state: &BrokerState) {
    // Collect first: no revocation lock is held while touching the peer map.
    let keys: Vec<[u8; 32]> = state.peers.iter().map(|e| *e.key()).collect();
    for key in keys {
        if let Some(reason) = state.key_block_reason(&key) {
            state.evict_peer(&key, &reason);
        }
    }
}

/// Remove peers that have been idle too long. Returns the removed peers.
pub fn reap_stale_peers(
    peers: &DashMap<[u8; 32], BrokerPeer>,
    registry: &ServiceRegistry,
    endpoint_map: &DashMap<SocketAddr, [u8; 32]>,
    client_ip_map: &DashMap<IpAddr, [u8; 32]>,
    heartbeat_timeout: Duration,
    session_timeout: Duration,
) -> Vec<([u8; 32], BrokerPeer)> {
    let mut to_remove = Vec::new();

    for entry in peers.iter() {
        let peer = entry.value();
        let timeout = match peer.role {
            PeerRole::Connector => heartbeat_timeout,
            PeerRole::Client => session_timeout,
        };

        if peer.is_idle(timeout) {
            to_remove.push(*entry.key());
        }
    }

    let mut removed = Vec::new();
    for key in to_remove {
        // Re-check under the removal lock: the peer may have become active.
        let timeout_for = |p: &BrokerPeer| match p.role {
            PeerRole::Connector => heartbeat_timeout,
            PeerRole::Client => session_timeout,
        };
        if let Some((_, peer)) = peers.remove_if(&key, |_, p| p.is_idle(timeout_for(p))) {
            // Release the endpoint mapping, tunnel-IP bindings and routes
            // owned by this peer so nothing stale lingers.
            cleanup_peer_indexes(endpoint_map, client_ip_map, registry, &key, &peer);
            tracing::info!(
                "Reaped stale {:?} {} (idle {:?})",
                peer.role,
                hex::encode(&key[..4]),
                peer.last_activity.elapsed(),
            );
            removed.push((key, peer));
        }
    }
    removed
}

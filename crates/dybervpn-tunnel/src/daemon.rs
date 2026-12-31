//! VPN Daemon - Event loop for tunnel management
//!
//! This module implements the main event loop that:
//! - Reads packets from the TUN device and encrypts them for the network
//! - Reads packets from the UDP socket and decrypts them for the TUN
//! - Handles handshake initiation and response
//! - Manages timer-based events (keepalive, rekey)
//! - Supports peer-to-peer routing through the server
//! - Hot-reloads configuration on SIGHUP
//! - **Enforces per-peer access control policies**
//! - **Checks key revocation and expiry on every handshake and packet**
//! - **Emits structured audit events for compliance**
//!
//! # Receive path
//!
//! Every datagram is checked once by the shared [`RateLimiter`] (MAC1, and
//! MAC2/cookie when under load), then routed to exactly one peer: handshake
//! initiations by the initiator's static key (decrypted with
//! [`parse_handshake_anon`]), everything else by its receiver index. Peer state
//! (endpoint, activity, counters) and audit records are only updated after the
//! peer's tunnel has authenticated the message.

use crate::audit::{AuditConfig, AuditLogger, EventOutcome, EventType};
use crate::config::{PeerConfig, TunnelConfig};
use crate::connector::ConnectorAgent;
use crate::device::DeviceHandle;
use crate::error::{TunnelError, TunnelResult};
use crate::policy::{self, PolicyAction, PolicyConfig, PolicyEngine};
use crate::revocation::{KeyStatus, RevocationEngine, SecurityConfig};
use crate::tunnel::{self, PeerTunnBuilder, MAX_PEER_INDEX};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{MlDsaKeyPair, Packet, Tunn, TunnResult as WgResult};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

/// Maximum packet size for UDP
const MAX_UDP_SIZE: usize = 65535;

/// Maximum packet size for TUN (MTU + headers)
const MAX_TUN_SIZE: usize = 1500;

/// Timer check interval in milliseconds (also poll timeout)
const TIMER_TICK_MS: i32 = 250;

/// Length of a classic handshake initiation. Every post-quantum initiation
/// starts with one (its MACs at the classic offsets), followed by PQ data.
const HANDSHAKE_INIT_LEN: usize = 148;

/// Message type of a classic handshake initiation
const HANDSHAKE_INIT_TYPE: u32 = 1;

/// Length of a cookie reply message
const COOKIE_REPLY_LEN: usize = 64;

/// How often the shared handshake rate limiter's counter is reset
const RATE_LIMITER_RESET_INTERVAL: Duration = Duration::from_secs(1);

/// How often the CRL file is checked for changes
const CRL_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How often summaries of rate-limited audit records are written
const AUDIT_FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// Default location of the key first-seen sidecar when no CRL path is set:
/// next to the config file, e.g. `/etc/dybervpn/server.toml` →
/// `/etc/dybervpn/server.key-seen.json` (security audit TUN-11).
pub fn default_key_seen_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("key-seen.json")
}

/// Peer state for the daemon
struct PeerState {
    /// WireGuard tunnel
    tunn: Tunn,
    /// Configuration the tunnel was built from (compared on reload)
    config: PeerConfig,
    /// Tunnel index of this peer (`receiver_idx >> 8` of its messages)
    index: u32,
    /// Current endpoint
    endpoint: Option<SocketAddr>,
    /// Allowed IPs (for routing)
    allowed_ips: Vec<(IpAddr, u8)>,
    /// Last activity time
    last_activity: Instant,
    /// Peer name (from config comment, if available)
    name: Option<String>,
    /// Bytes sent
    tx_bytes: u64,
    /// Bytes received
    rx_bytes: u64,
    /// Packets forwarded (peer-to-peer through this server)
    forwarded_packets: u64,
    /// Packets denied by policy
    policy_denied_packets: u64,
    /// Time of last successful handshake
    last_handshake: Option<Instant>,
    /// Whether this peer has an active session
    session_established: bool,
    /// Number of handshake attempts since last success
    handshake_attempts: u32,
    /// Time this peer was first seen (for key age tracking)
    first_seen: Instant,
}

/// VPN Daemon
pub struct Daemon {
    /// Configuration
    config: TunnelConfig,
    /// Path to the config file (for hot-reload)
    config_path: Option<PathBuf>,
    /// TUN device handle
    tun: Option<DeviceHandle>,
    /// UDP socket
    socket: Option<UdpSocket>,
    /// Active peers indexed by public key (blocked peers are not in here)
    peers: HashMap<[u8; 32], PeerState>,
    /// Index to peer mapping (for incoming packets)
    index_map: HashMap<u32, [u8; 32]>,
    /// Shutdown flag
    shutdown: Arc<AtomicBool>,
    /// Reload flag (set by SIGHUP handler)
    reload: Arc<AtomicBool>,
    /// Our private key
    private_key: StaticSecret,
    /// Our public key
    public_key: PublicKey,
    /// Our ML-DSA signing key pair (mandatory in pq-only mode)
    mldsa_keypair: Option<MlDsaKeyPair>,
    /// Handshake rate limiter shared by every peer tunnel
    rate_limiter: Arc<RateLimiter>,
    /// Next peer index to try (for newly added peers)
    next_peer_index: u32,
    /// Is this a server (has listen_port and multiple peers)?
    is_server: bool,
    /// Running in connector mode (ZTNA — no TUN device)
    connector_mode: bool,
    /// Connector agent for control plane (when in connector mode)
    connector_agent: Option<ConnectorAgent>,
    /// Kernel routes installed for the peers' allowed IPs
    installed_routes: HashSet<(IpAddr, u8)>,

    // ── Enterprise subsystems ────────────────────────────────────────
    /// Access control policy engine
    policy: PolicyEngine,
    /// Key revocation engine
    revocation: RevocationEngine,
    /// Structured audit logger
    audit: AuditLogger,
    /// Last time we ran the revocation/expiry check
    last_revocation_check: Instant,
    /// Last time we looked at the CRL file
    last_crl_check: Instant,
    /// Last time the shared rate limiter was reset
    last_rate_limiter_reset: Instant,
    /// Last time suppressed-audit summaries were flushed
    last_audit_flush: Instant,
    /// Last time we ran the FIPS 140-3 CRNGT (continuous entropy health check)
    last_crngt_check: Instant,
}

/// Which handshake/transport message a verified datagram carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireKind {
    /// Handshake initiation (type 1, 5 or 7)
    Init,
    /// Handshake response (type 2, 6 or 8)
    Response,
    /// Cookie reply (type 3)
    CookieReply,
    /// Transport data or keepalive (type 4)
    Data,
}

/// What a peer's tunnel made of a verified datagram.
enum Delivery {
    /// Nothing that authenticates the sender (an error, or a cookie reply)
    Nothing,
    /// An authenticated handshake message, already answered
    Handshake,
    /// An authenticated keepalive
    Keepalive,
    /// An authenticated, decrypted IP packet
    Data(Vec<u8>),
}

/// Outcome of applying a reloaded peer list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ReloadSummary {
    added: usize,
    removed: usize,
    updated: usize,
    unchanged: usize,
}

impl Daemon {
    /// Create a new daemon
    ///
    /// Fails if the configuration is invalid, including (in pq-only mode) a
    /// missing or unusable ML-DSA private key.
    pub fn new(config: TunnelConfig) -> TunnelResult<Self> {
        config.validate().map_err(TunnelError::Config)?;

        let private_key = StaticSecret::from(config.private_key);
        let public_key = PublicKey::from(&private_key);
        let mldsa_keypair = tunnel::load_mldsa_keypair(&config)?;
        let rate_limiter = tunnel::new_rate_limiter(&private_key);
        let is_server = config.listen_addr.port() != 0 && !config.peers.is_empty();
        let connector_mode = config.connector.is_some();

        Ok(Self {
            config,
            config_path: None,
            tun: None,
            socket: None,
            peers: HashMap::new(),
            index_map: HashMap::new(),
            shutdown: Arc::new(AtomicBool::new(false)),
            reload: Arc::new(AtomicBool::new(false)),
            private_key,
            public_key,
            mldsa_keypair,
            rate_limiter,
            next_peer_index: 0,
            is_server,
            connector_mode,
            connector_agent: None,
            installed_routes: HashSet::new(),
            policy: PolicyEngine::disabled(),
            revocation: RevocationEngine::disabled(),
            audit: AuditLogger::disabled(),
            last_revocation_check: Instant::now(),
            last_crl_check: Instant::now(),
            last_rate_limiter_reset: Instant::now(),
            last_audit_flush: Instant::now(),
            last_crngt_check: Instant::now(),
        })
    }

    /// Configure the policy engine from protocol config
    pub fn set_policy(&mut self, config: PolicyConfig) {
        self.policy = PolicyEngine::new(&config);
        if config.enabled {
            tracing::info!(
                "Access control policy engine enabled (default: {})",
                config.default_action
            );
        }
        self.warn_unmatched_policy_bindings();
    }

    /// Warn about role bindings that match no configured peer (TUN-9): a
    /// binding by a name or key that no peer has silently grants nothing.
    fn warn_unmatched_policy_bindings(&self) {
        if !self.policy.is_enabled() {
            return;
        }
        let known: Vec<(Option<String>, String)> = self
            .config
            .peers
            .iter()
            .map(|p| (p.name.clone(), dybervpn_protocol::b64::encode(p.public_key)))
            .collect();
        self.policy.warn_unmatched_role_bindings(&known);
    }

    /// Configure the revocation engine from protocol config.
    ///
    /// A CRL file that exists but cannot be loaded makes [`init`](Self::init)
    /// fail. Without a CRL path, key first-seen times are persisted to
    /// [`default_key_seen_path`] next to the config file.
    pub fn set_revocation(&mut self, config: SecurityConfig) {
        self.revocation = RevocationEngine::new(config);
        if let Some(err) = self.revocation.startup_error() {
            tracing::error!("Revocation list is unusable: {}", err);
        }
        self.apply_default_seen_path();
    }

    /// Configure the audit logger
    pub fn set_audit(&mut self, config: AuditConfig) {
        self.audit = AuditLogger::new(config);
    }

    /// Set the config file path (enables hot-reload)
    pub fn set_config_path(&mut self, path: PathBuf) {
        self.config_path = Some(path);
        self.apply_default_seen_path();
    }

    /// Persist key first-seen times next to the config file when the
    /// revocation engine has no place of its own (no CRL path).
    fn apply_default_seen_path(&mut self) {
        if self.revocation.seen_path().is_some() {
            return;
        }
        if let Some(ref config_path) = self.config_path {
            self.revocation
                .set_seen_path(default_key_seen_path(config_path));
        }
    }

    /// Get the reload flag (for signal handler setup)
    pub fn reload_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.reload)
    }

    /// Get a reference to the audit logger (for enrollment server, etc.)
    pub fn audit_logger(&self) -> &AuditLogger {
        &self.audit
    }

    /// Initialize the daemon (create devices and sockets)
    pub fn init(&mut self) -> TunnelResult<()> {
        tracing::info!("Initializing DyberVPN daemon");
        if let Some(path) = self.revocation.seen_path() {
            tracing::info!("Key first-seen times are kept in {}", path.display());
        }

        // Fail closed: never run with a CRL we could not read (TUN-17).
        if let Some(err) = self.revocation.startup_error() {
            return Err(TunnelError::Config(format!(
                "refusing to start: the certificate revocation list could not be loaded: {}",
                err
            )));
        }

        // ================================================================
        // Power-on self-tests, before any crypto operation
        // ================================================================
        // Runs once per process; select_backend() shares the same result.
        let fips_report = dybervpn_protocol::fips::ensure_power_on_self_tests();
        if !fips_report.passed {
            tracing::error!("cryptographic self-tests FAILED — refusing to start");
            for result in &fips_report.results {
                if !result.passed {
                    tracing::error!("  FAILED: {} — {:?}", result.name, result.error);
                }
            }
            return Err(TunnelError::Config(
                "cryptographic self-tests failed; refusing to start".to_string(),
            ));
        }
        tracing::info!(
            "cryptographic self-tests passed ({} tests in {:.2?})",
            fips_report.results.len(),
            fips_report.duration
        );
        self.audit.log_admin_action(
            EventType::DaemonStarted,
            &format!(
                "cryptographic self-tests passed: {} tests in {:.2?}",
                fips_report.results.len(),
                fips_report.duration
            ),
        );

        self.log_forwarding_state();

        if self.connector_mode {
            // ── Connector mode: no TUN device, ephemeral UDP port ──
            tracing::info!("Running in ZTNA connector mode");
            let connector_cfg = self.config.connector.clone().unwrap();

            // Auto-create Broker as the sole peer (if not already in config)
            if self.config.peers.is_empty() {
                let mut broker_peer = PeerConfig::new(connector_cfg.broker_public_key);
                broker_peer.endpoint = Some(connector_cfg.broker_endpoint);
                // Connector allows all IPs through the Broker (0.0.0.0/0)
                broker_peer.allowed_ips = vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)];
                broker_peer.persistent_keepalive = Some(25);
                broker_peer.pq_public_key = connector_cfg.broker_pq_public_key.clone();
                broker_peer.mldsa_public_key = connector_cfg.broker_mldsa_public_key.clone();
                self.config.peers.push(broker_peer);
            }

            // Ephemeral UDP port (port 0)
            let socket = Self::create_udp_socket(0)?;
            let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
            tracing::info!(
                "Connector UDP socket bound to ephemeral port {}",
                local_port
            );
            self.socket = Some(socket);

            self.init_peers()?;

            // Connect control plane to Broker
            match ConnectorAgent::new(&connector_cfg) {
                Ok(agent) => {
                    tracing::info!("Control plane connected to Broker");
                    self.connector_agent = Some(agent);
                }
                Err(e) => {
                    tracing::error!("Failed to connect control plane: {}", e);
                    return Err(TunnelError::Other(format!(
                        "Broker control plane connection failed: {}",
                        e
                    )));
                }
            }

            // Register with the Broker, proving possession of our ML-DSA key
            // when we have one (TUN-15).
            if let Some(ref mut agent) = self.connector_agent {
                let our_public_key = self.public_key;
                if let Err(e) =
                    agent.register(our_public_key.as_bytes(), self.mldsa_keypair.as_ref())
                {
                    tracing::error!("Broker registration failed: {}", e);
                    return Err(TunnelError::Other(format!(
                        "Broker registration failed: {}",
                        e
                    )));
                }
            }

            let mode = format!("{:?}", self.config.mode).to_lowercase();
            self.audit.log_admin_action(
                EventType::DaemonStarted,
                &format!(
                    "Connector mode started (mode={}, broker={})",
                    mode, connector_cfg.broker_endpoint
                ),
            );
        } else {
            // ── Normal mode: create TUN device and bind listen port ──
            let tun = DeviceHandle::create(&self.config.device_name)?;
            tun.configure(self.config.address, self.config.netmask, self.config.mtu)?;
            tracing::info!(
                "TUN device {} configured with {}/{}",
                tun.name(),
                self.config.address,
                self.config.netmask
            );
            self.tun = Some(tun);

            let listen_port = self.config.listen_addr.port();
            let socket = Self::create_udp_socket(listen_port)?;
            tracing::info!("UDP socket bound to port {}", listen_port);
            self.socket = Some(socket);

            self.init_peers()?;
            self.sync_routes();
        }

        // Audit: daemon started
        let mode = format!("{:?}", self.config.mode).to_lowercase();
        self.audit.log_daemon_started(&mode, self.peers.len());

        Ok(())
    }

    /// Whether decrypted packets not addressed to this node are dropped:
    /// a server (or any listening node) with `forwarding = false` (TUN-17).
    fn routing_disabled(&self) -> bool {
        !self.config.forwarding
            && !self.connector_mode
            && (self.is_server || self.config.listen_addr.port() != 0)
    }

    /// Log the routing state at startup; touch the IP-forwarding sysctl only
    /// when the config asks for forwarding (TUN-17).
    fn log_forwarding_state(&self) {
        if self.config.forwarding {
            if self.is_server {
                self.check_ip_forwarding();
            }
            if !self.policy.is_enabled() {
                tracing::warn!(
                    "forwarding = true and no access policy: every client can reach every \
                     other client and every network this host routes to. Restrict it with \
                     an [access_control] policy."
                );
            }
        } else if self.routing_disabled() {
            tracing::info!(
                "Routing is off (forwarding = false): client-to-client and client-to-LAN \
                 traffic is dropped; clients reach only {}. Set forwarding = true in \
                 [interface] to route.",
                self.config.address
            );
            #[cfg(target_os = "linux")]
            if let Ok(val) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
                if val.trim() == "1" {
                    tracing::info!(
                        "net.ipv4.ip_forward is enabled on this host (not by DyberVPN); \
                         tunnel traffic is still not routed because forwarding = false"
                    );
                }
            }
        }
    }

    fn check_ip_forwarding(&self) {
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
                Ok(val) => {
                    if val.trim() != "1" {
                        tracing::warn!(
                            "IP forwarding is disabled. Peer-to-peer routing will not work."
                        );
                        if let Err(e) = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1") {
                            tracing::warn!("Failed to auto-enable IP forwarding: {}", e);
                        } else {
                            tracing::info!("Auto-enabled IP forwarding for peer-to-peer routing");
                        }
                    }
                }
                Err(e) => tracing::warn!("Could not check IP forwarding status: {}", e),
            }
        }
    }

    // ─── Routes ──────────────────────────────────────────────────────────

    /// Routes the active peers need: their allowed IPs, minus the tunnel's own
    /// subnet (which the interface address already covers).
    fn desired_routes(&self) -> HashSet<(IpAddr, u8)> {
        self.peers
            .values()
            .flat_map(|peer| peer.allowed_ips.iter().copied())
            .filter(|(ip, prefix)| !self.is_tun_subnet(*ip, *prefix))
            .collect()
    }

    /// Bring the kernel routes in line with the active peers: withdraw routes
    /// of removed or blocked peers and add routes of new ones (TUN-4/TUN-14).
    fn sync_routes(&mut self) {
        let desired = self.desired_routes();

        let stale: Vec<(IpAddr, u8)> = self
            .installed_routes
            .difference(&desired)
            .copied()
            .collect();
        for route in stale {
            self.route_command("del", route);
            self.installed_routes.remove(&route);
        }

        let missing: Vec<(IpAddr, u8)> = desired
            .difference(&self.installed_routes)
            .copied()
            .collect();
        for route in missing {
            if self.route_command("add", route) {
                self.installed_routes.insert(route);
            }
        }
    }

    /// Run `ip route <action> <cidr> dev <tun>`. Returns true if this call
    /// added the route (`add`), or if the route is gone (`del`). A route that
    /// already existed is not counted as ours, so it is never withdrawn.
    fn route_command(&self, action: &str, route: (IpAddr, u8)) -> bool {
        #[cfg(target_os = "linux")]
        {
            let device_name = match self.tun {
                Some(ref tun) => tun.name().to_string(),
                None => return false,
            };
            let cidr = format!("{}/{}", route.0, route.1);
            let output = std::process::Command::new("ip")
                .args(["route", action, &cidr, "dev", &device_name])
                .output();
            match output {
                Ok(o) if o.status.success() => {
                    tracing::info!("Route {}: {} via {}", action, cidr, device_name);
                    true
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    match action {
                        "add" if stderr.contains("File exists") => false,
                        "del" if stderr.contains("No such process") => true,
                        _ => {
                            tracing::warn!(
                                "Failed to {} route {}: {}",
                                action,
                                cidr,
                                stderr.trim()
                            );
                            false
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Failed to run ip route: {}", e);
                    false
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (action, route);
            false
        }
    }

    #[allow(dead_code)]
    fn is_tun_subnet(&self, ip: IpAddr, prefix: u8) -> bool {
        if prefix != self.config.netmask {
            return false;
        }
        match (ip, self.config.address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from_be_bytes(a.octets()) & mask) == (u32::from_be_bytes(b.octets()) & mask)
            }
            _ => false,
        }
    }

    fn create_udp_socket(port: u16) -> TunnelResult<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| TunnelError::Other(format!("Failed to create socket: {}", e)))?;
        socket
            .set_reuse_address(true)
            .map_err(|e| TunnelError::Other(format!("set reuse_address: {}", e)))?;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        socket
            .bind(&addr.into())
            .map_err(|e| TunnelError::Other(format!("bind: {}", e)))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| TunnelError::Other(format!("set nonblocking: {}", e)))?;
        Ok(socket.into())
    }

    // ─── Peer lifecycle ──────────────────────────────────────────────────

    /// Initialize peer tunnels
    ///
    /// In pq-only mode every configured peer must carry a valid ML-DSA public
    /// key; otherwise the daemon refuses to start (TUN-1).
    fn init_peers(&mut self) -> TunnelResult<()> {
        for (i, peer_config) in self.config.peers.iter().enumerate() {
            tunnel::peer_mldsa_public_key(self.config.mode, peer_config)
                .map_err(|e| TunnelError::Config(format!("peer[{}]: {}", i, e)))?;
        }

        let peer_configs = self.config.peers.clone();
        for peer_config in &peer_configs {
            self.activate_peer(peer_config)?;
        }

        tracing::info!("Initialized {} peers", self.peers.len());
        Ok(())
    }

    /// Build the per-peer state. Startup, config reload and reinstatement all
    /// go through here and [`tunnel::build_peer_tunn`], so every peer gets its
    /// preshared key, keepalive, ML-DSA keys and the shared rate limiter.
    fn build_peer_state(&self, peer_config: &PeerConfig, index: u32) -> TunnelResult<PeerState> {
        let builder = PeerTunnBuilder {
            private_key: &self.private_key,
            mode: self.config.mode,
            mldsa_keypair: self.mldsa_keypair.as_ref(),
            rate_limiter: &self.rate_limiter,
        };
        let tunn = tunnel::build_peer_tunn(&builder, peer_config, index)?;
        let now = Instant::now();
        Ok(PeerState {
            tunn,
            config: peer_config.clone(),
            index,
            endpoint: peer_config.endpoint,
            allowed_ips: peer_config.allowed_ips.clone(),
            last_activity: now,
            name: peer_config.name.clone(),
            tx_bytes: 0,
            rx_bytes: 0,
            forwarded_packets: 0,
            policy_denied_packets: 0,
            last_handshake: None,
            session_established: false,
            handshake_attempts: 0,
            first_seen: now,
        })
    }

    /// Pick an unused peer index.
    fn allocate_index(&mut self) -> u32 {
        loop {
            let index = self.next_peer_index % MAX_PEER_INDEX;
            self.next_peer_index = (index + 1) % MAX_PEER_INDEX;
            if !self.index_map.contains_key(&index) {
                return index;
            }
        }
    }

    /// Make a configured peer active. Returns `Ok(false)` if the peer is
    /// already active or its key is revoked, suspended or expired.
    fn activate_peer(&mut self, peer_config: &PeerConfig) -> TunnelResult<bool> {
        let key = peer_config.public_key;
        if self.peers.contains_key(&key) {
            return Ok(false);
        }

        let status = self.revocation.check_key(&key, peer_config.name.as_deref());
        if status != KeyStatus::Valid {
            tracing::warn!(
                "Not activating peer {} ({}) — {:?}",
                hex::encode(&key[..4]),
                peer_config.name.as_deref().unwrap_or("unnamed"),
                status
            );
            return Ok(false);
        }

        let index = self.allocate_index();
        let state = self.build_peer_state(peer_config, index)?;

        // Register peer for key age tracking
        self.revocation.register_peer(&key);
        self.peers.insert(key, state);
        self.index_map.insert(index, key);
        Ok(true)
    }

    /// Remove an active peer: its sessions are dropped with its tunnel. The
    /// caller re-syncs routes.
    fn deactivate_peer(&mut self, key: &[u8; 32], reason: &str) -> Option<PeerState> {
        let state = self.peers.remove(key)?;
        self.index_map.remove(&state.index);
        self.audit.log_peer_disconnected(
            key,
            state.name.as_deref(),
            reason,
            Some(state.first_seen.elapsed().as_secs()),
            state.tx_bytes,
            state.rx_bytes,
        );
        Some(state)
    }

    // ─── Event loops ─────────────────────────────────────────────────────

    /// Run the daemon (blocking)
    pub fn run(&mut self) -> TunnelResult<()> {
        if self.connector_mode {
            // Connector mode: no TUN, only UDP + control plane
            if self.socket.is_none() {
                return Err(TunnelError::NotRunning);
            }
            self.run_connector_loop()
        } else {
            if self.tun.is_none() || self.socket.is_none() {
                return Err(TunnelError::NotRunning);
            }
            #[cfg(unix)]
            {
                self.run_poll_loop()
            }
            #[cfg(not(unix))]
            {
                self.run_busy_loop()
            }
        }
    }

    /// Connector mode event loop — UDP only, no TUN device
    fn run_connector_loop(&mut self) -> TunnelResult<()> {
        tracing::info!("Starting DyberVPN connector event loop");
        let mut udp_buf = vec![0u8; MAX_UDP_SIZE];
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        let mut last_timer = Instant::now();
        let timer_interval = Duration::from_millis(TIMER_TICK_MS as u64);

        self.initiate_handshakes(&mut out_buf);

        tracing::info!(
            "Connector loop running: {} peers, policy={}, audit={}",
            self.peers.len(),
            if self.policy.is_enabled() {
                "on"
            } else {
                "off"
            },
            if self.audit.is_enabled() { "on" } else { "off" },
        );

        while !self.shutdown.load(Ordering::Relaxed) {
            if last_timer.elapsed() >= timer_interval {
                self.handle_timers(&mut out_buf);
                last_timer = Instant::now();
            }

            // Process UDP packets from the Broker
            match self.socket.as_ref().unwrap().recv_from(&mut udp_buf) {
                Ok((n, src)) => self.handle_udp_packet(&udp_buf[..n], src, &mut out_buf),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    tracing::warn!("UDP read error: {}", e);
                }
            }

            // Service the control plane (heartbeat, Broker commands)
            if let Some(ref mut agent) = self.connector_agent {
                if let Err(e) = agent.maybe_heartbeat() {
                    tracing::error!("Heartbeat failed: {}", e);
                }
                if let Err(e) = agent.poll() {
                    tracing::error!("Control plane error: {}", e);
                    // Broker disconnected — shut down
                    break;
                }
            }

            std::thread::sleep(Duration::from_micros(100));
        }

        // Graceful disconnect
        if let Some(ref mut agent) = self.connector_agent {
            let _ = agent.disconnect("connector shutting down");
        }

        self.audit.log_daemon_stopped("connector shutdown");
        tracing::info!("Connector shutting down");
        self.log_peer_stats();
        Ok(())
    }

    #[cfg(unix)]
    fn run_poll_loop(&mut self) -> TunnelResult<()> {
        tracing::info!("Starting DyberVPN event loop (poll-based)");

        let tun_fd = self.tun.as_ref().unwrap().raw_fd();
        let udp_fd = self.socket.as_ref().unwrap().as_raw_fd();

        let mut tun_buf = vec![0u8; MAX_TUN_SIZE];
        let mut udp_buf = vec![0u8; MAX_UDP_SIZE];
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];

        let mut last_timer = Instant::now();
        let timer_interval = Duration::from_millis(TIMER_TICK_MS as u64);

        self.initiate_handshakes(&mut out_buf);

        tracing::info!(
            "Event loop running: {} peers, policy={}, audit={}, revocation={}",
            self.peers.len(),
            if self.policy.is_enabled() {
                "on"
            } else {
                "off"
            },
            if self.audit.is_enabled() { "on" } else { "off" },
            if self.revocation.auto_disconnect() {
                "on"
            } else {
                "off"
            },
        );

        while !self.shutdown.load(Ordering::Relaxed) {
            if self.reload.load(Ordering::Relaxed) {
                self.reload.store(false, Ordering::Relaxed);
                self.handle_reload(&mut out_buf);
            }

            let mut pollfds = [
                libc::pollfd {
                    fd: tun_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: udp_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            let ret = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, TIMER_TICK_MS) };

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                tracing::warn!("poll() error: {}", err);
                continue;
            }

            if last_timer.elapsed() >= timer_interval {
                self.handle_timers(&mut out_buf);
                last_timer = Instant::now();
            }

            if pollfds[0].revents & libc::POLLIN != 0 {
                for _ in 0..64 {
                    match self.tun.as_ref().unwrap().read_packet(&mut tun_buf) {
                        Ok(n) if n > 0 => self.handle_tun_packet(&tun_buf[..n], &mut out_buf),
                        Err(TunnelError::Io(ref e))
                            if e.kind() == std::io::ErrorKind::WouldBlock =>
                        {
                            break
                        }
                        Err(e) => {
                            tracing::warn!("TUN read error: {}", e);
                            break;
                        }
                        _ => break,
                    }
                }
            }

            if pollfds[1].revents & libc::POLLIN != 0 {
                for _ in 0..64 {
                    match self.socket.as_ref().unwrap().recv_from(&mut udp_buf) {
                        Ok((n, src)) => self.handle_udp_packet(&udp_buf[..n], src, &mut out_buf),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            tracing::warn!("UDP read error: {}", e);
                            break;
                        }
                    }
                }
            }
        }

        // Audit: daemon stopping
        self.audit.log_daemon_stopped("shutdown signal received");
        tracing::info!("Daemon shutting down");
        self.log_peer_stats();
        Ok(())
    }

    #[cfg(not(unix))]
    fn run_busy_loop(&mut self) -> TunnelResult<()> {
        tracing::info!("Starting DyberVPN event loop (fallback)");
        let mut tun_buf = vec![0u8; MAX_TUN_SIZE];
        let mut udp_buf = vec![0u8; MAX_UDP_SIZE];
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        let mut last_timer = Instant::now();
        let timer_interval = Duration::from_millis(TIMER_TICK_MS as u64);
        self.initiate_handshakes(&mut out_buf);
        while !self.shutdown.load(Ordering::Relaxed) {
            // The enrollment API requests reloads through this flag too.
            if self.reload.load(Ordering::Relaxed) {
                self.reload.store(false, Ordering::Relaxed);
                self.handle_reload(&mut out_buf);
            }
            if last_timer.elapsed() >= timer_interval {
                self.handle_timers(&mut out_buf);
                last_timer = Instant::now();
            }
            match self.tun.as_ref().unwrap().read_packet(&mut tun_buf) {
                Ok(n) if n > 0 => self.handle_tun_packet(&tun_buf[..n], &mut out_buf),
                _ => {}
            }
            if let Ok((n, src)) = self.socket.as_ref().unwrap().recv_from(&mut udp_buf) {
                self.handle_udp_packet(&udp_buf[..n], src, &mut out_buf);
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        self.audit.log_daemon_stopped("shutdown signal received");
        tracing::info!("Daemon shutting down");
        Ok(())
    }

    fn log_peer_stats(&self) {
        for (pk, peer) in &self.peers {
            let name = peer.name.as_deref().unwrap_or("unnamed");
            tracing::info!(
                "Peer {} ({}): tx={} rx={} fwd={} denied={} endpoint={:?}",
                hex::encode(&pk[..4]),
                name,
                peer.tx_bytes,
                peer.rx_bytes,
                peer.forwarded_packets,
                peer.policy_denied_packets,
                peer.endpoint,
            );
            // Audit: peer disconnect on shutdown
            let duration = Some(peer.first_seen.elapsed().as_secs());
            self.audit.log_peer_disconnected(
                pk,
                peer.name.as_deref(),
                "daemon shutdown",
                duration,
                peer.tx_bytes,
                peer.rx_bytes,
            );
        }
        let (allowed, denied) = self.policy.stats();
        if self.policy.is_enabled() {
            tracing::info!("Policy stats: {} allowed, {} denied", allowed, denied);
        }
    }

    // ─── Config Reload ──────────────────────────────────────────────────

    /// Reload the CRL, the policy and the peer configuration (SIGHUP or
    /// enrollment).
    ///
    /// The new config is validated before anything changes; if it is invalid
    /// the running configuration is kept. Peers whose settings changed are
    /// updated (or rebuilt when their keys or keepalive changed), unchanged
    /// peers keep their sessions, and routes follow the new peer set (TUN-14).
    fn handle_reload(&mut self, out_buf: &mut [u8]) {
        tracing::info!("Reload requested");

        // The CRL and the policy are reloaded even if the config is rejected.
        self.reload_crl("SIGHUP");
        if let Err(e) = self.policy.reload() {
            tracing::warn!("Policy reload failed: {}", e);
        }

        if self.connector_mode {
            tracing::warn!(
                "Peer configuration reload is not supported in connector mode; \
                 only the revocation list and the policy were reloaded"
            );
        } else if let Some(config_path) = self.config_path.clone() {
            tracing::info!("Reloading configuration from {}", config_path.display());
            let result = std::fs::read_to_string(&config_path)
                .map_err(|e| TunnelError::Config(format!("read {}: {}", config_path.display(), e)))
                .and_then(|text| self.reload_from_str(&text, out_buf));
            if let Err(e) = result {
                tracing::error!(
                    "Config reload rejected, keeping the running configuration: {}",
                    e
                );
                self.audit.log_config_reload_rejected(&e.to_string());
            }
        } else {
            tracing::warn!("Reload requested but no config path set");
        }
        self.warn_unmatched_policy_bindings();

        // Every CRL reload removes blocked peers at once (TUN-4).
        self.enforce_revocation("SIGHUP", true, out_buf);
    }

    /// Validate and apply a config file's peer list.
    fn reload_from_str(&mut self, text: &str, out_buf: &mut [u8]) -> TunnelResult<ReloadSummary> {
        let proto: dybervpn_protocol::Config =
            toml::from_str(text).map_err(|e| TunnelError::Config(format!("parse: {}", e)))?;
        let peers = self.validate_reload_config(&proto)?;
        let summary = self.apply_peer_config(peers, out_buf);
        tracing::info!(
            "Reload: {} added, {} removed, {} updated, {} unchanged, {} active",
            summary.added,
            summary.removed,
            summary.updated,
            summary.unchanged,
            self.peers.len()
        );
        self.audit.log_config_reload_changes(
            summary.added,
            summary.removed,
            summary.updated,
            self.peers.len(),
        );
        Ok(summary)
    }

    /// Check a reloaded config the same way as at startup and convert its
    /// peers. Nothing is changed if this fails.
    fn validate_reload_config(
        &self,
        proto: &dybervpn_protocol::Config,
    ) -> TunnelResult<Vec<PeerConfig>> {
        proto
            .validate()
            .map_err(|e| TunnelError::Config(format!("invalid config: {}", e)))?;

        // Interface identity and mode cannot change at runtime.
        let private_key = decode_key32(&proto.interface.private_key, "interface.private_key")
            .map_err(TunnelError::Config)?;
        if private_key != self.config.private_key {
            return Err(TunnelError::Config(
                "interface.private_key changed; restart the daemon to apply it".into(),
            ));
        }
        if proto.interface.mode != self.config.mode {
            return Err(TunnelError::Config(format!(
                "interface.mode changed ({:?} -> {:?}); restart the daemon to apply it",
                self.config.mode, proto.interface.mode
            )));
        }
        if proto.interface.address != format!("{}/{}", self.config.address, self.config.netmask)
            || proto.interface.mtu != self.config.mtu
            || proto.interface.forwarding != self.config.forwarding
        {
            tracing::warn!(
                "Interface address/MTU/forwarding changes are ignored until the daemon is \
                 restarted"
            );
        }

        let mut peers = Vec::with_capacity(proto.peer.len());
        for (i, peer) in proto.peer.iter().enumerate() {
            let converted = peer_from_proto(peer)
                .map_err(|e| TunnelError::Config(format!("peer[{}]: {}", i, e)))?;
            tunnel::peer_mldsa_public_key(self.config.mode, &converted)
                .map_err(|e| TunnelError::Config(format!("peer[{}]: {}", i, e)))?;
            peers.push(converted);
        }

        let mut candidate = self.config.clone();
        candidate.peers = peers;
        candidate.validate_peers().map_err(TunnelError::Config)?;
        Ok(candidate.peers)
    }

    /// Make the active peers match `new_peers` (already validated).
    fn apply_peer_config(
        &mut self,
        new_peers: Vec<PeerConfig>,
        out_buf: &mut [u8],
    ) -> ReloadSummary {
        let mut summary = ReloadSummary::default();
        let new_keys: HashSet<[u8; 32]> = new_peers.iter().map(|p| p.public_key).collect();

        // Peers no longer in the config
        let gone: Vec<[u8; 32]> = self
            .peers
            .keys()
            .filter(|k| !new_keys.contains(*k))
            .copied()
            .collect();
        for key in gone {
            if let Some(state) = self.deactivate_peer(&key, "removed from configuration") {
                tracing::info!("Removing peer {}", hex::encode(&key[..4]));
                self.audit.log_admin_action(
                    EventType::PeerRemoved,
                    &format!(
                        "Peer {} ({}) removed via config reload",
                        hex::encode(&key[..4]),
                        state.name.as_deref().unwrap_or("unnamed")
                    ),
                );
                summary.removed += 1;
            }
        }

        let mut activated = Vec::new();
        for peer_config in &new_peers {
            let key = peer_config.public_key;
            let fingerprint = hex::encode(&key[..4]);
            let name = peer_config.name.as_deref().unwrap_or("unnamed").to_string();

            let rebuild = match self.peers.get_mut(&key) {
                Some(state) if state.config == *peer_config => {
                    summary.unchanged += 1;
                    continue;
                }
                Some(state) if !needs_rebuild(&state.config, peer_config) => {
                    // Routing/naming changes only: keep the sessions.
                    if state.config.endpoint != peer_config.endpoint {
                        state.endpoint = peer_config.endpoint;
                    }
                    state.allowed_ips = peer_config.allowed_ips.clone();
                    state.name = peer_config.name.clone();
                    state.config = peer_config.clone();
                    summary.updated += 1;
                    self.audit.log_admin_action(
                        EventType::PeerUpdated,
                        &format!(
                            "Peer {} ({}) allowed IPs/endpoint/name updated via config reload",
                            fingerprint, name
                        ),
                    );
                    continue;
                }
                Some(_) => true,
                None => false,
            };

            if rebuild {
                // Keys or keepalive changed: drop the old sessions.
                self.deactivate_peer(&key, "peer settings changed");
            }
            match self.activate_peer(peer_config) {
                Ok(true) => {
                    activated.push(key);
                    if rebuild {
                        summary.updated += 1;
                        self.audit.log_admin_action(
                            EventType::PeerUpdated,
                            &format!(
                                "Peer {} ({}) rebuilt via config reload (keys or keepalive changed)",
                                fingerprint, name
                            ),
                        );
                    } else {
                        summary.added += 1;
                        self.audit.log_admin_action(
                            EventType::PeerAdded,
                            &format!("Peer {} ({}) added via config reload", fingerprint, name),
                        );
                    }
                }
                Ok(false) => {
                    if rebuild {
                        summary.removed += 1;
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to activate peer {}: {}", fingerprint, e);
                }
            }
        }

        self.config.peers = new_peers;
        self.sync_routes();
        self.initiate_handshakes_for(&activated, out_buf);
        summary
    }

    // ─── Revocation ─────────────────────────────────────────────────────

    /// Reload the CRL from disk. On failure the previous list stays in force.
    fn reload_crl(&mut self, trigger: &str) {
        if self.revocation.crl_path().is_none() {
            return;
        }
        match self.revocation.reload() {
            Ok(count) => self.audit.log_crl_loaded(count, trigger),
            Err(e) => {
                tracing::error!(
                    "CRL reload ({}) failed, keeping the previous list: {}",
                    trigger,
                    e
                );
                self.audit.log_crl_load_failed(trigger, &e);
            }
        }
    }

    /// Reload the CRL if its file changed, and apply it at once (TUN-4).
    fn check_crl_file(&mut self, out_buf: &mut [u8]) {
        match self.revocation.reload_if_changed() {
            Ok(Some(count)) => {
                self.audit.log_crl_loaded(count, "file changed");
                self.enforce_revocation("CRL file changed", true, out_buf);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("CRL reload failed, keeping the previous list: {}", e);
                self.audit.log_crl_load_failed("file changed", &e);
            }
        }
    }

    /// Apply the CRL and the key-age limit to the active peers.
    ///
    /// With `remove`, revoked, suspended and expired peers are removed at
    /// once: their sessions are dropped, their routes withdrawn and audit
    /// records written. Configured peers that are no longer blocked (for
    /// example reinstated) are brought back in either case.
    fn enforce_revocation(&mut self, trigger: &str, remove: bool, out_buf: &mut [u8]) {
        let mut removed = 0usize;
        if remove {
            let active: Vec<[u8; 32]> = self.peers.keys().copied().collect();
            for key in active {
                let name = self.peers.get(&key).and_then(|p| p.name.clone());
                let reason = match self.revocation.check_key(&key, name.as_deref()) {
                    KeyStatus::Valid => continue,
                    KeyStatus::Revoked(reason) => {
                        self.audit.log_key_revoked(&key, name.as_deref(), &reason);
                        format!("key revoked: {}", reason)
                    }
                    KeyStatus::Suspended(detail) => {
                        self.audit.log_key_suspended(&key, name.as_deref(), &detail);
                        format!("key suspended: {}", detail)
                    }
                    KeyStatus::Expired(detail) => {
                        self.audit.log_key_expired(&key, name.as_deref(), &detail);
                        format!("key expired: {}", detail)
                    }
                };
                tracing::warn!(
                    "Disconnecting peer {} ({}) — {} [{}]",
                    hex::encode(&key[..4]),
                    name.as_deref().unwrap_or("unnamed"),
                    reason,
                    trigger
                );
                self.deactivate_peer(&key, &reason);
                self.audit.log_admin_action(
                    EventType::PeerRemoved,
                    &format!(
                        "Peer {} ({}) removed: {} ({})",
                        hex::encode(&key[..4]),
                        name.as_deref().unwrap_or("unnamed"),
                        reason,
                        trigger
                    ),
                );
                removed += 1;
            }
        }

        // Bring back configured peers that are no longer blocked.
        let returning: Vec<PeerConfig> = self
            .config
            .peers
            .iter()
            .filter(|p| {
                !self.peers.contains_key(&p.public_key)
                    && !self.revocation.is_blocked(&p.public_key)
            })
            .cloned()
            .collect();
        let mut activated = Vec::new();
        for peer_config in &returning {
            match self.activate_peer(peer_config) {
                Ok(true) => {
                    tracing::info!(
                        "Peer {} reinstated",
                        hex::encode(&peer_config.public_key[..4])
                    );
                    self.audit
                        .log_key_reinstated(&peer_config.public_key, peer_config.name.as_deref());
                    activated.push(peer_config.public_key);
                }
                Ok(false) => {}
                Err(e) => tracing::error!(
                    "Failed to reinstate peer {}: {}",
                    hex::encode(&peer_config.public_key[..4]),
                    e
                ),
            }
        }

        if removed > 0 || !activated.is_empty() {
            self.sync_routes();
            tracing::info!(
                "Revocation check ({}): {} removed, {} reinstated, {} active",
                trigger,
                removed,
                activated.len(),
                self.peers.len()
            );
        }
        self.initiate_handshakes_for(&activated, out_buf);
    }

    // ─── Handshake initiation ────────────────────────────────────────────

    fn initiate_handshakes(&mut self, out_buf: &mut [u8]) {
        let keys: Vec<[u8; 32]> = self.peers.keys().copied().collect();
        self.initiate_handshakes_for(&keys, out_buf);
    }

    fn initiate_handshakes_for(&mut self, keys: &[[u8; 32]], out_buf: &mut [u8]) {
        for key in keys {
            let Some(peer) = self.peers.get_mut(key) else {
                continue;
            };
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            match peer.tunn.format_handshake_initiation(out_buf, false) {
                WgResult::WriteToNetwork(packet) => {
                    if let Some(ref socket) = self.socket {
                        let _ = socket.send_to(packet, endpoint);
                    }
                    self.audit.log_handshake(
                        key,
                        peer.name.as_deref(),
                        endpoint,
                        EventType::HandshakeInitiated,
                        EventOutcome::Success,
                        "initiator",
                    );
                }
                WgResult::Err(e) => tracing::error!(
                    "Cannot initiate a handshake with peer {}: {:?}",
                    hex::encode(&key[..4]),
                    e
                ),
                _ => {}
            }
        }
    }

    // ─── Packet Handling with Policy + Audit ─────────────────────────────

    /// Handle outgoing TUN packet — encrypt and send to peer
    fn handle_tun_packet(&mut self, packet: &[u8], out_buf: &mut [u8]) {
        let dst_ip = match Self::get_dst_ip(packet) {
            Ok(ip) => ip,
            Err(_) => return,
        };

        let Some(key) = self.find_peer_for_ip(dst_ip) else {
            return;
        };

        // Never send to a revoked, suspended or expired peer (TUN-4/TUN-11).
        if self.revocation.is_blocked(&key) {
            tracing::debug!("Dropping packet to blocked peer {}", hex::encode(&key[..4]));
            return;
        }

        // ── Policy check on outgoing traffic ──
        if self.policy.is_enabled() {
            // A packet the policy cannot inspect (truncated, or a malformed
            // IPv6 extension-header chain) is dropped, never let through (TUN-7).
            let Some((_src, dst, dst_port, proto)) = policy::inspect_packet(packet) else {
                tracing::debug!("Dropping uninspectable outgoing packet");
                return;
            };
            {
                let peer_name = self.peers.get(&key).and_then(|p| p.name.as_deref());
                let (action, rule_name) =
                    self.policy
                        .evaluate(&key, peer_name, dst, dst_port, Some(proto));
                if action == PolicyAction::Deny {
                    self.audit.log_policy_decision(
                        &key,
                        peer_name,
                        self.config.address,
                        dst,
                        dst_port,
                        Some(proto),
                        false,
                        &rule_name,
                    );
                    if let Some(peer) = self.peers.get_mut(&key) {
                        peer.policy_denied_packets += 1;
                    }
                    return; // DROP
                }
            }
        }

        if let Some(peer) = self.peers.get_mut(&key) {
            if let Some(ep) = peer.endpoint {
                match peer.tunn.encapsulate(packet, out_buf) {
                    WgResult::WriteToNetwork(encrypted) => {
                        if let Some(ref socket) = self.socket {
                            let _ = socket.send_to(encrypted, ep);
                            peer.tx_bytes += encrypted.len() as u64;
                        }
                    }
                    WgResult::Err(e) => tracing::debug!("Encap error: {:?}", e),
                    _ => {}
                }
            }
        }
    }

    /// Handle an incoming UDP datagram.
    ///
    /// MAC1 (and, under load, MAC2) is verified once with the shared rate
    /// limiter; a cookie reply is sent without touching any peer. The packet
    /// then goes to exactly one peer's tunnel, and only an authenticated
    /// result updates that peer's endpoint, counters and audit trail
    /// (TUN-2/TUN-3).
    fn handle_udp_packet(&mut self, datagram: &[u8], src: SocketAddr, out_buf: &mut [u8]) {
        let mut cookie = [0u8; COOKIE_REPLY_LEN];
        let packet = match self
            .rate_limiter
            .verify_packet(Some(src.ip()), datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(WgResult::WriteToNetwork(reply)) => {
                // Under load: ask the sender to prove its address first.
                if let Some(ref socket) = self.socket {
                    let _ = socket.send_to(reply, src);
                }
                return;
            }
            Err(_) => return,
        };

        let Some((key, kind)) = self.route_verified_packet(&packet, datagram) else {
            tracing::trace!("No peer for {:?} datagram from {}", datagram.first(), src);
            return;
        };

        // Revoked, suspended or expired peers get nothing (TUN-4/TUN-11). The
        // sender is not authenticated yet, so this is not audited.
        if self.revocation.is_blocked(&key) {
            tracing::debug!(
                "Dropping {:?} from blocked peer {} ({})",
                kind,
                hex::encode(&key[..4]),
                src
            );
            return;
        }

        let delivery = {
            let Some(peer) = self.peers.get_mut(&key) else {
                return;
            };
            match peer.tunn.handle_verified_packet(packet, out_buf) {
                WgResult::WriteToTunnelV4(decrypted, _)
                | WgResult::WriteToTunnelV6(decrypted, _) => Delivery::Data(decrypted.to_vec()),
                WgResult::Done if kind == WireKind::Data => Delivery::Keepalive,
                // A processed cookie reply: it proves nothing about the sender.
                WgResult::Done => Delivery::Nothing,
                WgResult::WriteToNetwork(response) => match kind {
                    WireKind::Init | WireKind::Response => {
                        if let Some(ref socket) = self.socket {
                            let _ = socket.send_to(response, src);
                        }
                        Delivery::Handshake
                    }
                    WireKind::CookieReply | WireKind::Data => Delivery::Nothing,
                },
                WgResult::Err(e) => {
                    tracing::debug!(
                        "Tunnel error for {} ({:?} from {}): {:?}",
                        hex::encode(&key[..4]),
                        kind,
                        src,
                        e
                    );
                    Delivery::Nothing
                }
            }
        };

        match delivery {
            Delivery::Nothing => {}
            Delivery::Handshake => {
                self.note_authenticated(&key, src, datagram.len());
                let mut newly_established = false;
                if let Some(peer) = self.peers.get_mut(&key) {
                    peer.last_handshake = Some(Instant::now());
                    peer.handshake_attempts = 0;
                    if kind == WireKind::Response {
                        newly_established = !peer.session_established;
                        peer.session_established = true;
                    }
                }
                let name = self.peers.get(&key).and_then(|p| p.name.as_deref());
                self.audit.log_handshake(
                    &key,
                    name,
                    src,
                    EventType::HandshakeCompleted,
                    EventOutcome::Success,
                    if kind == WireKind::Init {
                        "responder"
                    } else {
                        "initiator"
                    },
                );
                if newly_established {
                    self.audit.log_session_established(&key, name, src);
                }
                self.process_queued_packets(&key, src, out_buf);
            }
            Delivery::Keepalive => {
                self.note_authenticated(&key, src, datagram.len());
                self.mark_session_established(&key, src);
            }
            Delivery::Data(decrypted) => {
                self.note_authenticated(&key, src, datagram.len());
                self.mark_session_established(&key, src);
                self.deliver_decrypted(&key, &decrypted, out_buf);
            }
        }
    }

    /// Find the peer a verified packet belongs to.
    ///
    /// Initiations (types 1, 5 and 7) are routed by the initiator's static
    /// key, looked up in O(1); responses, cookie replies and data by their
    /// receiver index.
    fn route_verified_packet(
        &self,
        packet: &Packet<'_>,
        datagram: &[u8],
    ) -> Option<([u8; 32], WireKind)> {
        let by_index = |receiver_idx: u32| self.index_map.get(&(receiver_idx >> 8)).copied();
        match packet {
            Packet::HandshakeInit(_)
            | Packet::HandshakeInitPq(_)
            | Packet::HandshakeInitPqAuth(_) => self
                .peer_for_handshake_init(datagram)
                .map(|key| (key, WireKind::Init)),
            Packet::HandshakeResponse(p) => {
                by_index(p.receiver_idx).map(|k| (k, WireKind::Response))
            }
            Packet::HandshakeResponsePq(p) => {
                by_index(p.receiver_idx).map(|k| (k, WireKind::Response))
            }
            Packet::HandshakeResponsePqAuth(p) => {
                by_index(p.receiver_idx).map(|k| (k, WireKind::Response))
            }
            Packet::PacketCookieReply(p) => {
                by_index(p.receiver_idx).map(|k| (k, WireKind::CookieReply))
            }
            Packet::PacketData(p) => by_index(p.receiver_idx).map(|k| (k, WireKind::Data)),
        }
    }

    /// Identify the initiator of a handshake initiation of any mode.
    ///
    /// Every initiation starts with a classic 148-byte initiation. Its type is
    /// set back to 1 so it parses as one, and the initiator's static key is
    /// decrypted from it. The key is not authenticated yet — the peer's tunnel
    /// does that — it only selects which tunnel gets the packet.
    fn peer_for_handshake_init(&self, datagram: &[u8]) -> Option<[u8; 32]> {
        let mut classic = [0u8; HANDSHAKE_INIT_LEN];
        classic.copy_from_slice(datagram.get(..HANDSHAKE_INIT_LEN)?);
        classic[..4].copy_from_slice(&HANDSHAKE_INIT_TYPE.to_le_bytes());

        let Ok(Packet::HandshakeInit(init)) = Tunn::parse_incoming_packet(&classic) else {
            return None;
        };
        let half = parse_handshake_anon(&self.private_key, &self.public_key, &init).ok()?;
        let key = half.peer_static_public;
        self.peers.contains_key(&key).then_some(key)
    }

    /// Record an authenticated message from `src`: learn the endpoint (with an
    /// audit record when it changes) and count the bytes.
    fn note_authenticated(&mut self, key: &[u8; 32], src: SocketAddr, len: usize) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        peer.last_activity = Instant::now();
        peer.rx_bytes += len as u64;
        if peer.endpoint != Some(src) {
            let old = peer.endpoint;
            peer.endpoint = Some(src);
            self.audit
                .log_endpoint_changed(key, peer.name.as_deref(), old, src);
        }
    }

    /// The first authenticated transport message of a session confirms it.
    fn mark_session_established(&mut self, key: &[u8; 32], src: SocketAddr) {
        if let Some(peer) = self.peers.get_mut(key) {
            if !peer.session_established {
                peer.session_established = true;
                peer.handshake_attempts = 0;
                if peer.last_handshake.is_none() {
                    peer.last_handshake = Some(Instant::now());
                }
                self.audit
                    .log_session_established(key, peer.name.as_deref(), src);
            }
        }
    }

    /// Check, filter and deliver a decrypted packet from peer `key`.
    fn deliver_decrypted(&mut self, key: &[u8; 32], decrypted: &[u8], out_buf: &mut [u8]) {
        // Parse the inner IP header once, for both the anti-spoofing check and
        // the policy check below. A packet whose header can't be parsed is
        // dropped (fail closed).
        let Some((src_ip, dst_ip, dst_port, proto)) = policy::inspect_packet(decrypted) else {
            return;
        };

        // ── Cryptokey routing / anti-spoofing (H2, TUN-10) ──
        // The inner source must be routed to this very peer (longest-prefix
        // match over all peers), and may not be the server's own address.
        // Runs whether or not the policy engine is enabled.
        if !self.src_ip_allowed_for_peer(key, src_ip) {
            let peer_name = self.peers.get(key).and_then(|p| p.name.as_deref());
            tracing::debug!(
                "Dropping spoofed packet from peer {}: inner source {} is not routed to it",
                hex::encode(&key[..4]),
                src_ip
            );
            self.audit.log_policy_decision(
                key,
                peer_name,
                src_ip,
                dst_ip,
                dst_port,
                Some(proto),
                false,
                "src-ip-not-in-allowed-ips",
            );
            if let Some(peer) = self.peers.get_mut(key) {
                peer.policy_denied_packets += 1;
            }
            return;
        }

        // ── Routing off (TUN-17): only traffic addressed to this node ──
        if dst_ip != self.config.address && self.routing_disabled() {
            let peer_name = self.peers.get(key).and_then(|p| p.name.as_deref());
            self.audit.log_policy_decision(
                key,
                peer_name,
                src_ip,
                dst_ip,
                dst_port,
                Some(proto),
                false,
                "forwarding-disabled",
            );
            if let Some(peer) = self.peers.get_mut(key) {
                peer.policy_denied_packets += 1;
            }
            return;
        }

        // ── Policy check on decrypted incoming traffic ──
        if self.policy.is_enabled() {
            let peer_name = self.peers.get(key).and_then(|p| p.name.as_deref());
            let (action, rule_name) =
                self.policy
                    .evaluate(key, peer_name, dst_ip, dst_port, Some(proto));
            if action == PolicyAction::Deny {
                self.audit.log_policy_decision(
                    key,
                    peer_name,
                    src_ip,
                    dst_ip,
                    dst_port,
                    Some(proto),
                    false,
                    &rule_name,
                );
                if let Some(peer) = self.peers.get_mut(key) {
                    peer.policy_denied_packets += 1;
                }
                return;
            }
        }

        if !self.try_forward_to_peer(decrypted, key, out_buf) {
            if let Some(ref tun) = self.tun {
                let _ = tun.write_packet(decrypted);
            }
        }
    }

    /// Forward a decrypted packet to another peer (server mode). Returns true
    /// if the packet was handled (sent or dropped) and must not go to the TUN.
    fn try_forward_to_peer(
        &mut self,
        decrypted_packet: &[u8],
        source_peer_key: &[u8; 32],
        out_buf: &mut [u8],
    ) -> bool {
        if !self.is_server {
            return false;
        }

        let dst_ip = match Self::get_dst_ip(decrypted_packet) {
            Ok(ip) => ip,
            Err(_) => return false,
        };

        let dest_peer_key = match self.find_peer_for_ip(dst_ip) {
            Some(key) if &key != source_peer_key => key,
            _ => return false,
        };

        // Never forward to a revoked, suspended or expired peer (TUN-4).
        if self.revocation.is_blocked(&dest_peer_key) {
            tracing::debug!(
                "Dropping forwarded packet to blocked peer {}",
                hex::encode(&dest_peer_key[..4])
            );
            return true; // "handled" (dropped)
        }

        // Policy check: does source peer have access to the destination?
        if self.policy.is_enabled() {
            let Some((_src_ip, dst, dst_port, proto)) = policy::inspect_packet(decrypted_packet)
            else {
                tracing::debug!("Dropping uninspectable peer-to-peer packet");
                return true; // "handled" (dropped)
            };
            {
                let peer_name = self
                    .peers
                    .get(source_peer_key)
                    .and_then(|p| p.name.as_deref());
                let (action, rule_name) =
                    self.policy
                        .evaluate(source_peer_key, peer_name, dst, dst_port, Some(proto));
                if action == PolicyAction::Deny {
                    self.audit.log_policy_decision(
                        source_peer_key,
                        peer_name,
                        _src_ip,
                        dst,
                        dst_port,
                        Some(proto),
                        false,
                        &rule_name,
                    );
                    if let Some(peer) = self.peers.get_mut(source_peer_key) {
                        peer.policy_denied_packets += 1;
                    }
                    return true; // "handled" (dropped)
                }
            }
        }

        let dest_endpoint = match self.peers.get(&dest_peer_key).and_then(|p| p.endpoint) {
            Some(ep) => ep,
            None => return false,
        };

        if let Some(dest_peer) = self.peers.get_mut(&dest_peer_key) {
            let result = dest_peer.tunn.encapsulate(decrypted_packet, out_buf);
            match result {
                WgResult::WriteToNetwork(encrypted) => {
                    if let Some(ref socket) = self.socket {
                        let _ = socket.send_to(encrypted, dest_endpoint);
                        dest_peer.tx_bytes += encrypted.len() as u64;
                        dest_peer.forwarded_packets += 1;
                    }
                    return true;
                }
                WgResult::Err(e) => {
                    tracing::debug!(
                        "Forward failed to {}: {:?}",
                        hex::encode(&dest_peer_key[..4]),
                        e
                    );
                    return false;
                }
                _ => return false,
            }
        }
        false
    }

    fn process_queued_packets(
        &mut self,
        peer_key: &[u8; 32],
        endpoint: SocketAddr,
        out_buf: &mut [u8],
    ) {
        loop {
            let result = if let Some(peer) = self.peers.get_mut(peer_key) {
                peer.tunn.decapsulate(None, &[], out_buf)
            } else {
                return;
            };
            match result {
                WgResult::WriteToNetwork(packet) => {
                    if let Some(ref socket) = self.socket {
                        let _ = socket.send_to(packet, endpoint);
                    }
                }
                WgResult::WriteToTunnelV4(packet, _) | WgResult::WriteToTunnelV6(packet, _) => {
                    if let Some(ref tun) = self.tun {
                        let _ = tun.write_packet(packet);
                    }
                }
                WgResult::Done | WgResult::Err(_) => break,
            }
        }
    }

    // ─── Timers ──────────────────────────────────────────────────────────

    fn handle_timers(&mut self, out_buf: &mut [u8]) {
        let now = Instant::now();

        // One rate limiter serves every peer; reset its counter once per
        // second (TUN-3). Peer tunnels do not reset a shared limiter.
        if now.duration_since(self.last_rate_limiter_reset) >= RATE_LIMITER_RESET_INTERVAL {
            self.rate_limiter.reset_count();
            self.last_rate_limiter_reset = now;
        }

        // Pick up CRL changes within seconds, without waiting for SIGHUP (TUN-4).
        if now.duration_since(self.last_crl_check) >= CRL_POLL_INTERVAL {
            self.last_crl_check = now;
            self.check_crl_file(out_buf);
        }

        // Summaries of rate-limited audit records (TUN-12).
        if now.duration_since(self.last_audit_flush) >= AUDIT_FLUSH_INTERVAL {
            self.last_audit_flush = now;
            self.audit.flush_suppressed();
        }

        let session_max_age = self.revocation.session_max_age_secs();

        // Periodic revocation/expiry scan (every check_interval_secs)
        let revocation_interval = Duration::from_secs(self.revocation.check_interval_secs());
        if now.duration_since(self.last_revocation_check) >= revocation_interval {
            self.last_revocation_check = now;
            let remove = self.revocation.auto_disconnect();
            self.enforce_revocation("periodic check", remove, out_buf);
        }

        // FIPS 140-3 CRNGT: periodic entropy source health check (every 5 minutes)
        const CRNGT_INTERVAL: Duration = Duration::from_secs(300);
        if now.duration_since(self.last_crngt_check) >= CRNGT_INTERVAL {
            let backend = dybervpn_protocol::select_backend();
            if let Err(e) = dybervpn_protocol::fips::crngt_runtime_check(backend.as_ref()) {
                tracing::error!(
                    "FIPS 140-3 CRNGT runtime failure: {}. Initiating shutdown.",
                    e
                );
                self.audit.log_admin_action(
                    EventType::DaemonStopped,
                    &format!("FIPS 140-3 CRNGT failure: {}", e),
                );
                self.shutdown.store(true, Ordering::SeqCst);
            }
            self.last_crngt_check = now;
        }

        #[allow(clippy::type_complexity)]
        let peer_data: Vec<([u8; 32], Option<SocketAddr>, Option<Instant>, bool)> = self
            .peers
            .iter()
            .map(|(pk, peer)| {
                (
                    *pk,
                    peer.endpoint,
                    peer.last_handshake,
                    peer.session_established,
                )
            })
            .collect();

        for (pk, endpoint, last_hs, session_ok) in peer_data {
            // Session expiry → forced re-key
            if session_ok {
                if let Some(hs_time) = last_hs {
                    let age = now.duration_since(hs_time).as_secs();
                    if age > session_max_age {
                        let age_hours = age / 3600;
                        tracing::info!(
                            "Peer {} session expired after {} hours",
                            hex::encode(&pk[..4]),
                            age_hours
                        );
                        self.audit.log_session_expired(
                            &pk,
                            self.peers.get(&pk).and_then(|p| p.name.as_deref()),
                            age_hours,
                        );

                        if let Some(ep) = endpoint {
                            if let Some(peer) = self.peers.get_mut(&pk) {
                                peer.session_established = false;
                                peer.handshake_attempts += 1;
                                let result = peer.tunn.format_handshake_initiation(out_buf, false);
                                if let WgResult::WriteToNetwork(packet) = result {
                                    if let Some(ref socket) = self.socket {
                                        let _ = socket.send_to(packet, ep);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }

            if let Some(ep) = endpoint {
                if let Some(peer) = self.peers.get_mut(&pk) {
                    let result = peer.tunn.update_timers(out_buf);
                    match result {
                        WgResult::WriteToNetwork(packet) => {
                            if let Some(ref socket) = self.socket {
                                let _ = socket.send_to(packet, ep);
                            }
                        }
                        WgResult::Err(e) => tracing::debug!("Timer error: {:?}", e),
                        _ => {}
                    }
                }
            }
        }
    }

    // ─── Helpers ──────────────────────────────────────────────────────────

    fn get_dst_ip(packet: &[u8]) -> TunnelResult<IpAddr> {
        if packet.is_empty() {
            return Err(TunnelError::InvalidPacket("Empty".into()));
        }
        let version = packet[0] >> 4;
        match version {
            4 if packet.len() >= 20 => Ok(IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ))),
            6 if packet.len() >= 40 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&packet[24..40]);
                Ok(IpAddr::V6(bytes.into()))
            }
            _ => Err(TunnelError::InvalidPacket("Unknown IP version".into())),
        }
    }

    /// Longest-prefix match of `ip` over the active peers' allowed IPs. Equal
    /// prefixes on two peers (a misconfiguration) resolve to the smaller key,
    /// so the answer does not depend on hash-map order.
    fn find_peer_for_ip(&self, ip: IpAddr) -> Option<[u8; 32]> {
        let mut best_match: Option<([u8; 32], u8)> = None;
        for (key, peer) in &self.peers {
            for (net, prefix) in &peer.allowed_ips {
                if Self::ip_in_network(ip, *net, *prefix) {
                    let better = match best_match {
                        None => true,
                        Some((best_key, best_prefix)) => {
                            *prefix > best_prefix || (*prefix == best_prefix && *key < best_key)
                        }
                    };
                    if better {
                        best_match = Some((*key, *prefix));
                    }
                }
            }
        }
        best_match.map(|(key, _)| key)
    }

    /// H2 / TUN-10: returns true if `src_ip` may be the inner source of a
    /// packet from peer `key`. This is WireGuard cryptokey routing: the
    /// address must route back to this very peer (longest-prefix match over
    /// all peers), so a peer whose range overlaps a more specific range of
    /// another peer cannot use that peer's addresses. The server's own tunnel
    /// address is never a valid source. boringtun does not enforce this.
    fn src_ip_allowed_for_peer(&self, key: &[u8; 32], src_ip: IpAddr) -> bool {
        if src_ip == self.config.address {
            return false;
        }
        self.find_peer_for_ip(src_ip) == Some(*key)
    }

    fn ip_in_network(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
        match (ip, network) {
            (IpAddr::V4(ip), IpAddr::V4(net)) => {
                if prefix > 32 {
                    return false; // M6: avoid shift overflow on a malformed prefix
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from_be_bytes(ip.octets()) & mask)
                    == (u32::from_be_bytes(net.octets()) & mask)
            }
            (IpAddr::V6(ip), IpAddr::V6(net)) => {
                if prefix > 128 {
                    return false; // M6: avoid shift overflow on a malformed prefix
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from_be_bytes(ip.octets()) & mask)
                    == (u128::from_be_bytes(net.octets()) & mask)
            }
            _ => false,
        }
    }

    /// Get the number of connected peers
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Get the number of peers with active endpoints
    pub fn active_peer_count(&self) -> usize {
        self.peers.values().filter(|p| p.endpoint.is_some()).count()
    }

    /// Signal shutdown
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    /// Get shutdown flag for external use
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// OS name of the TUN device once [`Daemon::init`] has created it (on
    /// macOS the kernel picks the `utunN` name).
    pub fn interface_name(&self) -> Option<&str> {
        self.tun.as_ref().map(|t| t.name())
    }
}

/// Fuzzing entry points (feature `fuzzing`, used by `fuzz/`; not a stable
/// API). They call the same code as the event loop, but there is never a TUN
/// device, so no route or other OS command is run.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
impl Daemon {
    /// Bind the UDP socket to `127.0.0.1` on an ephemeral port and activate
    /// the configured peers: [`init`](Self::init) without the TUN device,
    /// routes and IP forwarding. Returns the socket's address.
    pub fn fuzz_init_loopback(&mut self) -> TunnelResult<SocketAddr> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let addr = socket.local_addr()?;
        self.socket = Some(socket);
        self.init_peers()?;
        Ok(addr)
    }

    /// Process one datagram as if it had been received from `src`.
    pub fn fuzz_handle_udp_packet(&mut self, datagram: &[u8], src: SocketAddr) {
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        self.handle_udp_packet(datagram, src, &mut out_buf);
    }

    /// Send a handshake initiation to every peer, as the event loop does at
    /// startup.
    pub fn fuzz_initiate_handshakes(&mut self) {
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        self.initiate_handshakes(&mut out_buf);
    }

    /// Run one timer pass of the event loop.
    pub fn fuzz_handle_timers(&mut self) {
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        self.handle_timers(&mut out_buf);
    }

    /// Apply a config file's text as a SIGHUP reload does (parse, validate,
    /// then add/remove/rebuild peers). The socket is detached meanwhile, so
    /// handshakes to endpoints named in the text are never sent.
    pub fn fuzz_reload_from_str(&mut self, text: &str) -> TunnelResult<()> {
        let mut out_buf = vec![0u8; MAX_UDP_SIZE];
        let socket = self.socket.take();
        let result = self.reload_from_str(text, &mut out_buf).map(|_| ());
        self.socket = socket;
        result
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(ref tun) = self.tun {
            let _ = tun.shutdown();
        }
    }
}

/// Settings whose change needs a new tunnel (and so new sessions): the keys
/// and the keepalive are fixed when a [`Tunn`] is built.
fn needs_rebuild(old: &PeerConfig, new: &PeerConfig) -> bool {
    old.preshared_key != new.preshared_key
        || old.persistent_keepalive != new.persistent_keepalive
        || old.pq_public_key != new.pq_public_key
        || old.mldsa_public_key != new.mldsa_public_key
}

/// Decode a base64 32-byte key.
fn decode_key32(b64: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes =
        dybervpn_protocol::b64::decode(b64).map_err(|_| format!("{} is not valid base64", what))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| format!("{} must be 32 bytes, got {}", what, b.len()))
}

/// Parse `addr/prefix` strictly (same rules as the CLI's `parse_cidr`).
fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, prefix) = s
        .split_once('/')
        .ok_or_else(|| format!("allowed IP {:?} is not in CIDR notation", s))?;
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("allowed IP {:?} has an invalid address", s))?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("allowed IP {:?} has an invalid prefix", s));
    }
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("allowed IP {:?} has an invalid prefix", s))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!(
            "allowed IP {:?} has a prefix longer than {}",
            s, max
        ));
    }
    Ok((ip, prefix))
}

/// Convert a peer from the config file into the tunnel's peer config. Unlike
/// the startup conversion, every field is checked: a bad value rejects the
/// reload instead of being dropped silently.
fn peer_from_proto(peer: &dybervpn_protocol::config::PeerConfig) -> Result<PeerConfig, String> {
    let public_key = decode_key32(&peer.public_key, "public_key")?;
    let preshared_key = peer
        .preshared_key
        .as_deref()
        .map(|k| decode_key32(k, "preshared_key"))
        .transpose()?;
    let pq_public_key = peer
        .pq_public_key
        .as_deref()
        .map(|k| {
            dybervpn_protocol::b64::decode(k)
                .map_err(|_| "pq_public_key is not valid base64".to_string())
        })
        .transpose()?;
    let mldsa_public_key = peer
        .mldsa_public_key
        .as_deref()
        .map(|k| {
            dybervpn_protocol::b64::decode(k)
                .map_err(|_| "mldsa_public_key is not valid base64".to_string())
        })
        .transpose()?;
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(|e| {
            e.parse::<SocketAddr>()
                .map_err(|e| format!("bad endpoint: {}", e))
        })
        .transpose()?;
    let allowed_ips = peer
        .allowed_ips
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_cidr)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(PeerConfig {
        name: peer.name.clone(),
        public_key,
        pq_public_key,
        mldsa_public_key,
        endpoint,
        allowed_ips,
        persistent_keepalive: (peer.persistent_keepalive > 0).then_some(peer.persistent_keepalive),
        preshared_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon with no peers, for unit tests of the routing helpers.
    fn bare_daemon(address: Ipv4Addr, netmask: u8) -> Daemon {
        let config = TunnelConfig::new("test", [1u8; 32])
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(address), netmask)
            .with_mode(dybervpn_protocol::OperatingMode::Classic);
        Daemon::new(config).unwrap()
    }

    /// Activate a peer with the given key and allowed IPs.
    fn insert_peer(daemon: &mut Daemon, key: [u8; 32], allowed_ips: Vec<(IpAddr, u8)>) {
        let mut cfg = PeerConfig::new(key);
        cfg.allowed_ips = allowed_ips;
        assert!(daemon.activate_peer(&cfg).unwrap());
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn test_ip_in_network() {
        assert!(Daemon::ip_in_network(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            24
        ));
        assert!(!Daemon::ip_in_network(
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            24
        ));
        assert!(Daemon::ip_in_network(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            0
        ));
    }

    #[test]
    fn test_get_dst_ip() {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&[192, 168, 1, 1]);
        assert_eq!(
            Daemon::get_dst_ip(&packet).unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn test_is_tun_subnet() {
        let daemon = bare_daemon(Ipv4Addr::new(10, 200, 200, 1), 24);
        assert!(daemon.is_tun_subnet(IpAddr::V4(Ipv4Addr::new(10, 200, 200, 0)), 24));
        assert!(!daemon.is_tun_subnet(IpAddr::V4(Ipv4Addr::new(10, 200, 200, 2)), 32));
        assert!(!daemon.is_tun_subnet(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24));
    }

    /// H2 regression: a decrypted packet's inner source IP is accepted only if
    /// it is routed to the sending peer (cryptokey routing).
    #[test]
    fn src_ip_allowed_for_peer_blocks_spoofing() {
        let mut daemon = bare_daemon(Ipv4Addr::new(10, 0, 0, 1), 24);

        // Peer A is authorized only for 10.0.0.2/32.
        let key_a = [0xAAu8; 32];
        insert_peer(&mut daemon, key_a, vec![(v4(10, 0, 0, 2), 32)]);

        // Its own address is accepted; a spoofed source is rejected.
        assert!(daemon.src_ip_allowed_for_peer(&key_a, v4(10, 0, 0, 2)));
        assert!(!daemon.src_ip_allowed_for_peer(&key_a, v4(10, 0, 0, 3)));
        assert!(!daemon.src_ip_allowed_for_peer(&key_a, v4(192, 168, 1, 1)));

        // An unknown peer key is rejected.
        assert!(!daemon.src_ip_allowed_for_peer(&[0xBBu8; 32], v4(10, 0, 0, 2)));

        // A gateway peer allowed 0.0.0.0/0 accepts any source not routed elsewhere.
        let key_gw = [0xCCu8; 32];
        insert_peer(
            &mut daemon,
            key_gw,
            vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
        );
        assert!(daemon.src_ip_allowed_for_peer(&key_gw, v4(8, 8, 8, 8)));
        // ...but not A's address, which routes to A.
        assert!(!daemon.src_ip_allowed_for_peer(&key_gw, v4(10, 0, 0, 2)));
    }

    /// TUN-10: with overlapping prefixes the source check is longest-prefix
    /// match, exactly like routing, and the server's own address is refused.
    #[test]
    fn src_check_uses_longest_prefix_match() {
        let mut daemon = bare_daemon(Ipv4Addr::new(10, 0, 0, 1), 24);
        let wide = [0xA1u8; 32];
        let narrow = [0xB2u8; 32];
        insert_peer(&mut daemon, wide, vec![(v4(10, 0, 0, 0), 24)]);
        insert_peer(&mut daemon, narrow, vec![(v4(10, 0, 0, 5), 32)]);

        assert_eq!(daemon.find_peer_for_ip(v4(10, 0, 0, 5)), Some(narrow));
        assert!(daemon.src_ip_allowed_for_peer(&narrow, v4(10, 0, 0, 5)));
        // The /24 peer may not use the address that routes to the /32 peer.
        assert!(!daemon.src_ip_allowed_for_peer(&wide, v4(10, 0, 0, 5)));
        assert!(daemon.src_ip_allowed_for_peer(&wide, v4(10, 0, 0, 6)));
        assert!(!daemon.src_ip_allowed_for_peer(&narrow, v4(10, 0, 0, 6)));
        // The server's own tunnel address is inside the /24 but never valid.
        assert!(!daemon.src_ip_allowed_for_peer(&wide, v4(10, 0, 0, 1)));
    }

    // ─── Two-Daemon Integration Tests ───────────────────────────────────
    //
    // These tests spin up two Daemon instances with real UDP sockets on
    // localhost and verify the full handshake and data-plane path without
    // needing TUN devices (which require admin/root privileges).

    use crate::config::PeerConfig;
    use rand_core::OsRng;

    /// Build a minimal IPv4 ICMP echo-request packet.
    /// src_ip → dst_ip, total length = 28 bytes.
    fn build_ipv4_icmp(src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        // Version + IHL
        pkt[0] = 0x45;
        // Total length = 28
        pkt[2] = 0;
        pkt[3] = 28;
        // TTL
        pkt[8] = 64;
        // Protocol: ICMP = 1
        pkt[9] = 1;
        // Source IP
        pkt[12..16].copy_from_slice(&src_ip);
        // Destination IP
        pkt[16..20].copy_from_slice(&dst_ip);
        // IP header checksum
        let cksum = ip_checksum(&pkt[..20]);
        pkt[10] = (cksum >> 8) as u8;
        pkt[11] = (cksum & 0xff) as u8;
        // ICMP type 8 (echo request), code 0
        pkt[20] = 8;
        pkt[21] = 0;
        // ICMP checksum (over ICMP portion)
        let icmp_cksum = ip_checksum(&pkt[20..]);
        pkt[22] = (icmp_cksum >> 8) as u8;
        pkt[23] = (icmp_cksum & 0xff) as u8;
        pkt
    }

    fn ip_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += ((data[i] as u32) << 8) | (data[i + 1] as u32);
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !sum as u16
    }

    /// Initialize a daemon for testing: bind a UDP socket and init peers, but
    /// skip TUN device creation (no admin privileges needed).
    /// Returns the localhost-reachable address (127.0.0.1:port).
    fn init_daemon_test_mode(daemon: &mut Daemon) -> SocketAddr {
        let socket = Daemon::create_udp_socket(0).expect("bind UDP");
        // Switch to blocking mode for deterministic test reads.
        // The daemon's event loop uses non-blocking, but for tests we need
        // blocking recv_from with a timeout.
        socket.set_nonblocking(false).expect("set blocking");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        // local_addr() returns 0.0.0.0:port — rewrite to 127.0.0.1:port
        // so the other daemon can actually send to us.
        let port = socket.local_addr().unwrap().port();
        let reachable = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        daemon.socket = Some(socket);
        daemon.init_peers().expect("init peers");
        reachable
    }

    /// Drive the WireGuard handshake between two daemons over real UDP.
    /// Returns once both sides have session_established == true.
    fn drive_handshake(client: &mut Daemon, server: &mut Daemon) {
        let mut out_buf = vec![0u8; 8192];
        let mut recv_buf = vec![0u8; 8192];

        // 1. Client initiates handshake → packet goes to server via UDP
        client.initiate_handshakes(&mut out_buf);

        // 2. Server reads the handshake init
        let (n, src) = server
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("server: recv handshake init");
        server.handle_udp_packet(&recv_buf[..n], src, &mut out_buf);

        // 3. Client reads the handshake response
        let (n, src) = client
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("client: recv handshake response");
        client.handle_udp_packet(&recv_buf[..n], src, &mut out_buf);

        // 4. Server reads the transport keepalive
        if let Ok((n, src)) = server.socket.as_ref().unwrap().recv_from(&mut recv_buf) {
            server.handle_udp_packet(&recv_buf[..n], src, &mut out_buf);
        }
    }

    /// Receive one datagram on a daemon's socket and feed it to the daemon.
    fn pump_one(daemon: &mut Daemon) {
        let mut recv_buf = vec![0u8; 8192];
        let mut out_buf = vec![0u8; 8192];
        let (n, src) = daemon
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("recv datagram");
        daemon.handle_udp_packet(&recv_buf[..n], src, &mut out_buf);
    }

    /// Assert that nothing arrives on `socket` for a short while.
    fn assert_silent(socket: &UdpSocket, what: &str) {
        let mut buf = vec![0u8; 8192];
        let previous = socket.read_timeout().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let got = socket.recv_from(&mut buf);
        socket.set_read_timeout(previous).unwrap();
        assert!(
            got.is_err(),
            "{}: unexpected datagram {:?}",
            what,
            got.map(|r| r.0)
        );
    }

    fn classic_server_config(
        server_sk: &StaticSecret,
        net: u8,
        peers: Vec<PeerConfig>,
    ) -> TunnelConfig {
        let mut config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, net, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic);
        config.peers = peers;
        config
    }

    fn classic_client_config(
        client_sk: &StaticSecret,
        net: u8,
        host: u8,
        server_pk: &PublicKey,
        server_addr: SocketAddr,
    ) -> TunnelConfig {
        TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, net, 0, host)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, net, 0, 0)), 24),
            )
    }

    /// Classic mode: two daemons complete a WireGuard handshake over real UDP,
    /// then exchange an encrypted IP packet and verify it decrypts correctly.
    #[test]
    fn test_two_daemons_classic_handshake_and_data() {
        // ── Key generation ─────────────────────────────────────────────
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        // ── Server config ──────────────────────────────────────────────
        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_name("test-client".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)), 32),
            );

        let mut server = Daemon::new(server_config).unwrap();
        let server_addr = init_daemon_test_mode(&mut server);

        // ── Client config (needs server's actual port) ─────────────────
        let client_config = TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_name("test-server".to_string())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1)), 32),
            );

        let mut client = Daemon::new(client_config).unwrap();
        init_daemon_test_mode(&mut client);

        // ── Handshake ──────────────────────────────────────────────────
        drive_handshake(&mut client, &mut server);

        // After the handshake, both sides have established crypto sessions
        // but session_established is only set on the first data packet.
        // Verify the handshake completed by sending actual data.

        // ── Data traffic: client → server ──────────────────────────────
        // Build a real IPv4 ICMP echo-request: 10.100.0.2 → 10.100.0.1
        let original_packet = build_ipv4_icmp([10, 100, 0, 2], [10, 100, 0, 1]);

        // Client encrypts + sends (using handle_tun_packet which routes by dst IP)
        let mut out_buf = vec![0u8; 8192];
        client.handle_tun_packet(&original_packet, &mut out_buf);

        // Verify client transmitted bytes
        let client_peer = client.peers.values().next().unwrap();
        assert!(
            client_peer.tx_bytes > 0,
            "Client should have transmitted bytes"
        );

        // Server reads the encrypted packet from UDP
        let mut recv_buf = vec![0u8; 8192];
        let (n, src) = server
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("server: recv data packet");

        // Decapsulate directly to verify the plaintext round-trips correctly.
        let server_peer_key = *server.peers.keys().next().expect("server has peer");
        let server_peer = server.peers.get_mut(&server_peer_key).unwrap();
        let mut decrypt_buf = vec![0u8; 8192];
        let result = server_peer
            .tunn
            .decapsulate(Some(src.ip()), &recv_buf[..n], &mut decrypt_buf);

        match result {
            WgResult::WriteToTunnelV4(decrypted, _) => {
                assert_eq!(
                    decrypted,
                    &original_packet[..],
                    "Decrypted packet must match the original ICMP echo-request"
                );
            }
            other => panic!(
                "Expected WriteToTunnelV4 with decrypted data, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    /// Hybrid mode (X25519 + ML-KEM-768): two daemons complete a post-quantum
    /// handshake over real UDP, then exchange encrypted traffic.
    #[test]
    fn test_two_daemons_hybrid_handshake_and_data() {
        // ── Key generation ─────────────────────────────────────────────
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        // For hybrid mode, TunnelConfig::validate() requires pq_private_key
        // and peer.pq_public_key. These are not actually consumed by init_peers
        // (the handshake generates ephemeral ML-KEM keys), but we need them to
        // pass validation. Use placeholder bytes of the correct length.
        let dummy_pq_key = vec![0xAB; 2400]; // ML-KEM-768 private key size

        // ── Server config ──────────────────────────────────────────────
        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Hybrid)
            .with_pq_private_key(dummy_pq_key.clone())
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_name("hybrid-client".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)), 32)
                    .with_pq_public_key(vec![0xCD; 1184]),
            );

        let mut server = Daemon::new(server_config).unwrap();
        let server_addr = init_daemon_test_mode(&mut server);

        // ── Client config ──────────────────────────────────────────────
        let client_config = TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Hybrid)
            .with_pq_private_key(dummy_pq_key)
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_name("hybrid-server".to_string())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)), 32)
                    .with_pq_public_key(vec![0xCD; 1184]),
            );

        let mut client = Daemon::new(client_config).unwrap();
        init_daemon_test_mode(&mut client);

        // Verify hybrid mode is active
        assert!(
            client.peers.values().next().unwrap().tunn.is_hybrid(),
            "Client tunnel should be in hybrid mode"
        );
        assert!(
            server.peers.values().next().unwrap().tunn.is_hybrid(),
            "Server tunnel should be in hybrid mode"
        );

        // ── Handshake (ML-KEM + X25519) ────────────────────────────────
        drive_handshake(&mut client, &mut server);

        // ── Data traffic: client → server ──────────────────────────────
        let original_packet = build_ipv4_icmp([10, 200, 0, 2], [10, 200, 0, 1]);
        let mut out_buf = vec![0u8; 8192];
        client.handle_tun_packet(&original_packet, &mut out_buf);

        let mut recv_buf = vec![0u8; 8192];
        let (n, src) = server
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("server: recv hybrid data packet");

        let server_peer_key = *server.peers.keys().next().unwrap();
        let server_peer = server.peers.get_mut(&server_peer_key).unwrap();
        let mut decrypt_buf = vec![0u8; 8192];
        let result = server_peer
            .tunn
            .decapsulate(Some(src.ip()), &recv_buf[..n], &mut decrypt_buf);

        match result {
            WgResult::WriteToTunnelV4(decrypted, _) => {
                assert_eq!(
                    decrypted,
                    &original_packet[..],
                    "Hybrid-encrypted packet must decrypt to original"
                );
            }
            other => panic!(
                "Expected WriteToTunnelV4, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    /// TUN-1: two pq-only daemons (ML-KEM + ML-DSA, message types 7/8) built
    /// through the daemon's peer construction complete a handshake through the
    /// new dispatch, and data then flows through the full receive path.
    #[test]
    fn test_two_daemons_pq_only_handshake_and_data() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);
        let server_mldsa = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let client_mldsa = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let dummy_pq_key = vec![0xAB; 2400];

        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::PqOnly)
            .with_pq_private_key(dummy_pq_key.clone())
            .with_mldsa_private_key(server_mldsa.secret_key.as_bytes().to_vec())
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_name("pq-client".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 2)), 32)
                    .with_pq_public_key(vec![0xCD; 1184])
                    .with_mldsa_public_key(client_mldsa.public_key.as_bytes().to_vec()),
            );
        let mut server = Daemon::new(server_config).unwrap();
        let server_addr = init_daemon_test_mode(&mut server);

        let client_config = TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 2)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::PqOnly)
            .with_pq_private_key(dummy_pq_key)
            .with_mldsa_private_key(client_mldsa.secret_key.as_bytes().to_vec())
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_name("pq-server".to_string())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 1)), 32)
                    .with_pq_public_key(vec![0xCD; 1184])
                    .with_mldsa_public_key(server_mldsa.public_key.as_bytes().to_vec()),
            );
        let mut client = Daemon::new(client_config).unwrap();
        let client_addr = init_daemon_test_mode(&mut client);

        for daemon in [&client, &server] {
            let peer = daemon.peers.values().next().unwrap();
            assert_eq!(peer.tunn.mode(), dybervpn_protocol::OperatingMode::PqOnly);
            assert!(peer.tunn.is_pq_auth_ready());
        }

        drive_handshake(&mut client, &mut server);

        let client_key = client_pk.to_bytes();
        let server_peer = server.peers.get(&client_key).unwrap();
        assert_eq!(server_peer.endpoint, Some(client_addr));
        assert!(server_peer.last_handshake.is_some());
        assert!(
            server_peer.session_established,
            "server must have authenticated the client's keepalive"
        );
        assert!(client.peers.values().next().unwrap().session_established);

        // Data through the daemon's receive path (H2 check included).
        let rx_before = server.peers[&client_key].rx_bytes;
        let packet = build_ipv4_icmp([10, 70, 0, 2], [10, 70, 0, 1]);
        let mut out_buf = vec![0u8; 8192];
        client.handle_tun_packet(&packet, &mut out_buf);
        pump_one(&mut server);
        let server_peer = &server.peers[&client_key];
        assert!(server_peer.rx_bytes > rx_before);
        assert_eq!(server_peer.policy_denied_packets, 0);
    }

    /// TUN-1 negative: a classic (type 1) initiation from a configured peer's
    /// key is dropped by a hybrid daemon — no response, no peer state change.
    #[test]
    fn classic_init_to_hybrid_daemon_is_dropped() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 210, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Hybrid)
            .with_pq_private_key(vec![0xAB; 2400])
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 210, 0, 2)), 32)
                    .with_pq_public_key(vec![0xCD; 1184]),
            );
        let mut server = Daemon::new(server_config).unwrap();
        init_daemon_test_mode(&mut server);

        // A classic initiation with the client's real key and a valid MAC1.
        let mut classic = Tunn::new(client_sk, server_pk, None, None, 3, None);
        let mut buf = vec![0u8; 2048];
        let init = match classic.format_handshake_initiation(&mut buf, false) {
            WgResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("no initiation: {:?}", std::mem::discriminant(&other)),
        };
        assert_eq!(init.len(), HANDSHAKE_INIT_LEN);

        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut out_buf = vec![0u8; 8192];
        server.handle_udp_packet(&init, probe.local_addr().unwrap(), &mut out_buf);

        assert_silent(&probe, "hybrid daemon answered a classic initiation");
        let peer = &server.peers[&client_pk.to_bytes()];
        assert_eq!(peer.endpoint, None);
        assert!(peer.last_handshake.is_none());
        assert_eq!(peer.rx_bytes, 0);
    }

    /// TUN-1: pq-only refuses to start when a peer (here one added outside the
    /// validated config, as connector mode does) has no ML-DSA key.
    #[test]
    fn pq_only_peer_without_mldsa_key_is_fatal() {
        let own = MlDsaKeyPair::generate().unwrap();
        let config = TunnelConfig::new("t", StaticSecret::random_from_rng(OsRng).to_bytes())
            .with_mode(dybervpn_protocol::OperatingMode::PqOnly)
            .with_pq_private_key(vec![0xAB; 2400])
            .with_mldsa_private_key(own.secret_key.as_bytes().to_vec());
        let mut daemon = Daemon::new(config).unwrap();
        daemon.config.peers.push(
            PeerConfig::new(PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes())
                .with_pq_public_key(vec![0xCD; 1184]),
        );
        assert!(daemon.init_peers().is_err());
        assert!(daemon.peers.is_empty());

        // And an unusable own key is rejected when the daemon is created.
        let bad = TunnelConfig::new("t", StaticSecret::random_from_rng(OsRng).to_bytes())
            .with_mode(dybervpn_protocol::OperatingMode::PqOnly)
            .with_pq_private_key(vec![0xAB; 2400])
            .with_mldsa_private_key(vec![0u8; 12]);
        assert!(Daemon::new(bad).is_err());
    }

    /// TUN-2: a forged data packet from another address does not move the
    /// peer's endpoint, count bytes, or write audit records.
    #[test]
    fn forged_data_packet_does_not_move_endpoint() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        let dir = std::env::temp_dir().join(format!("dybervpn-forge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let audit_path = dir.join("audit.jsonl");

        let mut server = Daemon::new(classic_server_config(
            &server_sk,
            110,
            vec![PeerConfig::new(client_pk.to_bytes())
                .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 110, 0, 2)), 32)],
        ))
        .unwrap();
        server.set_audit(AuditConfig {
            enabled: true,
            path: audit_path.clone(),
            ..AuditConfig::default()
        });
        let server_addr = init_daemon_test_mode(&mut server);
        let mut client = Daemon::new(classic_client_config(
            &client_sk,
            110,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        let client_addr = init_daemon_test_mode(&mut client);
        drive_handshake(&mut client, &mut server);

        let key = client_pk.to_bytes();
        assert_eq!(server.peers[&key].endpoint, Some(client_addr));
        let rx_before = server.peers[&key].rx_bytes;
        let audit_before = std::fs::read_to_string(&audit_path).unwrap();

        // 32-byte type-4 packets aimed at every session slot of peer index 0.
        let attacker: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut out_buf = vec![0u8; 8192];
        for slot in 0..8u32 {
            let mut forged = [0u8; 32];
            forged[..4].copy_from_slice(&4u32.to_le_bytes());
            forged[4..8].copy_from_slice(&slot.to_le_bytes());
            server.handle_udp_packet(&forged, attacker, &mut out_buf);
        }

        assert_eq!(server.peers[&key].endpoint, Some(client_addr));
        assert_eq!(server.peers[&key].rx_bytes, rx_before);
        assert_eq!(
            std::fs::read_to_string(&audit_path).unwrap(),
            audit_before,
            "unauthenticated packets must not produce audit records"
        );

        // A genuine packet from a new address (roaming) does move it.
        let packet = build_ipv4_icmp([10, 110, 0, 2], [10, 110, 0, 1]);
        client.handle_tun_packet(&packet, &mut out_buf);
        let mut recv_buf = vec![0u8; 8192];
        let (n, _) = server
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .unwrap();
        let roamed: SocketAddr = "127.0.0.2:4242".parse().unwrap();
        server.handle_udp_packet(&recv_buf[..n], roamed, &mut out_buf);
        assert_eq!(server.peers[&key].endpoint, Some(roamed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TUN-3: under load the shared rate limiter answers with a cookie reply,
    /// which touches no peer state on either side; the initiator then retries
    /// with the cookie and succeeds.
    #[test]
    fn cookie_reply_under_load_does_not_touch_peer_state() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        let mut server = Daemon::new(classic_server_config(
            &server_sk,
            120,
            vec![PeerConfig::new(client_pk.to_bytes())
                .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 120, 0, 2)), 32)],
        ))
        .unwrap();
        // A limiter with no budget: every handshake needs a cookie.
        server.rate_limiter = Arc::new(RateLimiter::new(&server.public_key, 0));
        let server_addr = init_daemon_test_mode(&mut server);
        let mut client = Daemon::new(classic_client_config(
            &client_sk,
            120,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        let client_addr = init_daemon_test_mode(&mut client);

        let mut out_buf = vec![0u8; 8192];
        client.initiate_handshakes(&mut out_buf);
        pump_one(&mut server); // → cookie reply

        let key = client_pk.to_bytes();
        assert_eq!(server.peers[&key].endpoint, None);
        assert!(server.peers[&key].last_handshake.is_none());

        // The client consumes the cookie reply without any state change.
        let server_key = server_pk.to_bytes();
        let mut recv_buf = vec![0u8; 8192];
        let (n, src) = client
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .unwrap();
        assert_eq!(n, COOKIE_REPLY_LEN);
        client.handle_udp_packet(&recv_buf[..n], src, &mut out_buf);
        let client_peer = &client.peers[&server_key];
        assert_eq!(client_peer.rx_bytes, 0);
        assert!(!client_peer.session_established);
        assert_eq!(client_peer.endpoint, Some(server_addr));

        // Retrying with the cookie (MAC2) gets through.
        let peer = client.peers.get_mut(&server_key).unwrap();
        let init = match peer.tunn.format_handshake_initiation(&mut out_buf, true) {
            WgResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("no initiation"),
        };
        client
            .socket
            .as_ref()
            .unwrap()
            .send_to(&init, server_addr)
            .unwrap();
        pump_one(&mut server);
        assert_eq!(server.peers[&key].endpoint, Some(client_addr));
        assert!(server.peers[&key].last_handshake.is_some());
    }

    /// TUN-4: a CRL change on disk removes the peer within one timer check —
    /// even with auto_disconnect off — and reinstating brings it back.
    #[test]
    fn crl_change_disconnects_and_reinstates_peer() {
        let dir = std::env::temp_dir().join(format!("dybervpn-crlwatch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rev_config = SecurityConfig {
            crl_path: Some(dir.join("revoked-keys.json").to_string_lossy().to_string()),
            auto_disconnect_revoked: false,
            ..SecurityConfig::default()
        };

        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);
        let key = client_pk.to_bytes();

        let mut server =
            Daemon::new(classic_server_config(
                &server_sk,
                130,
                vec![PeerConfig::new(key)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 130, 0, 2)), 32)],
            ))
            .unwrap();
        server.set_revocation(rev_config.clone());
        let server_addr = init_daemon_test_mode(&mut server);
        let mut client = Daemon::new(classic_client_config(
            &client_sk,
            130,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut client);
        drive_handshake(&mut client, &mut server);
        assert!(server.peers.contains_key(&key));

        // An administrator revokes the key with the CLI (another process).
        let mut admin = RevocationEngine::new(rev_config);
        admin
            .revoke_key(
                &key,
                Some("client"),
                crate::revocation::RevocationReason::DeviceLost,
                None,
            )
            .unwrap();

        let mut out_buf = vec![0u8; 8192];
        server.check_crl_file(&mut out_buf);
        assert!(
            !server.peers.contains_key(&key),
            "revoked peer must be removed"
        );
        assert!(server.index_map.is_empty());

        // Its traffic is now dropped.
        let packet = build_ipv4_icmp([10, 130, 0, 2], [10, 130, 0, 1]);
        client.handle_tun_packet(&packet, &mut out_buf);
        pump_one(&mut server);
        assert!(server.peers.is_empty());

        admin.reinstate_key(&key).unwrap();
        server.check_crl_file(&mut out_buf);
        assert!(
            server.peers.contains_key(&key),
            "reinstated peer comes back"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TUN-4: a blocked destination gets nothing, on the TUN path and on the
    /// peer-to-peer forwarding path, even before the peer is removed.
    #[test]
    fn blocked_destination_is_not_sent_to() {
        let dir = std::env::temp_dir().join(format!("dybervpn-dstblock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rev_config = SecurityConfig {
            crl_path: Some(dir.join("revoked-keys.json").to_string_lossy().to_string()),
            auto_disconnect_revoked: false,
            ..SecurityConfig::default()
        };

        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let a_sk = StaticSecret::random_from_rng(OsRng);
        let b_sk = StaticSecret::random_from_rng(OsRng);
        let a_key = PublicKey::from(&a_sk).to_bytes();
        let b_key = PublicKey::from(&b_sk).to_bytes();

        let mut server = Daemon::new(
            classic_server_config(
                &server_sk,
                140,
                vec![
                    PeerConfig::new(a_key)
                        .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 140, 0, 2)), 32),
                    PeerConfig::new(b_key)
                        .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 140, 0, 3)), 32),
                ],
            )
            .with_forwarding(true),
        )
        .unwrap();
        server.set_revocation(rev_config.clone());
        server.is_server = true;
        let server_addr = init_daemon_test_mode(&mut server);

        let mut a = Daemon::new(classic_client_config(
            &a_sk,
            140,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut a);
        let mut b = Daemon::new(classic_client_config(
            &b_sk,
            140,
            3,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut b);
        drive_handshake(&mut a, &mut server);
        drive_handshake(&mut b, &mut server);

        let mut out_buf = vec![0u8; 8192];
        let a_to_b = build_ipv4_icmp([10, 140, 0, 2], [10, 140, 0, 3]);

        // Before revocation, A → B is forwarded through the server.
        a.handle_tun_packet(&a_to_b, &mut out_buf);
        pump_one(&mut server);
        let mut recv_buf = vec![0u8; 8192];
        b.socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("B receives the forwarded packet");
        assert_eq!(server.peers[&b_key].forwarded_packets, 1);

        // Revoke B; the CRL is loaded but the peer is not removed yet.
        RevocationEngine::new(rev_config)
            .revoke_key(
                &b_key,
                None,
                crate::revocation::RevocationReason::KeyCompromised,
                None,
            )
            .unwrap();
        server.revocation.reload().unwrap();
        assert!(server.peers.contains_key(&b_key));

        // Forward path
        a.handle_tun_packet(&a_to_b, &mut out_buf);
        pump_one(&mut server);
        assert_silent(b.socket.as_ref().unwrap(), "forwarded to a revoked peer");
        assert_eq!(server.peers[&b_key].forwarded_packets, 1);

        // TUN path
        let tx_before = server.peers[&b_key].tx_bytes;
        let to_b = build_ipv4_icmp([10, 140, 0, 1], [10, 140, 0, 3]);
        server.handle_tun_packet(&to_b, &mut out_buf);
        assert_silent(
            b.socket.as_ref().unwrap(),
            "sent from the TUN to a revoked peer",
        );
        assert_eq!(server.peers[&b_key].tx_bytes, tx_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TUN-11: a key older than key_max_age_hours (first-seen time persisted
    /// from an earlier run) is not activated, so its handshake goes nowhere.
    #[test]
    fn expired_key_is_not_activated() {
        let dir = std::env::temp_dir().join(format!("dybervpn-expired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let client_key = PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes();
        let three_hours_ago = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 3 * 3600;
        let config_path = dir.join("server.toml");
        std::fs::write(
            default_key_seen_path(&config_path),
            format!("{{\"{}\": {}}}", hex::encode(client_key), three_hours_ago),
        )
        .unwrap();

        let mut server = Daemon::new(classic_server_config(
            &StaticSecret::random_from_rng(OsRng),
            150,
            vec![PeerConfig::new(client_key)
                .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 150, 0, 2)), 32)],
        ))
        .unwrap();
        server.set_config_path(config_path);
        server.set_revocation(SecurityConfig {
            key_max_age_hours: 1,
            ..SecurityConfig::default()
        });
        init_daemon_test_mode(&mut server);
        assert!(server.peers.is_empty(), "expired key must not be activated");
        assert!(server.revocation.is_blocked(&client_key));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TUN-17: a corrupt CRL makes startup fail.
    #[test]
    fn corrupt_crl_refuses_to_start() {
        let dir = std::env::temp_dir().join(format!("dybervpn-badcrl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let crl = dir.join("revoked-keys.json");
        std::fs::write(&crl, "not json").unwrap();

        let mut daemon = bare_daemon(Ipv4Addr::new(10, 160, 0, 1), 24);
        daemon.set_revocation(SecurityConfig {
            crl_path: Some(crl.to_string_lossy().to_string()),
            ..SecurityConfig::default()
        });
        let err = daemon.init().unwrap_err();
        assert!(err.to_string().contains("revocation list"), "{}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn toml_peer(key: &[u8; 32], name: &str, allowed: &str, extra: &str) -> String {
        format!(
            "[[peer]]\nname = \"{}\"\npublic_key = \"{}\"\nallowed_ips = \"{}\"\n{}\n",
            name,
            dybervpn_protocol::b64::encode(key),
            allowed,
            extra
        )
    }

    /// CICD-5: a reload that adds a peer whose key was published in the git
    /// history is refused as a whole; startup refuses the same config.
    #[test]
    fn reload_refuses_published_peer_key() {
        let leaked: [u8; 32] = include_str!("../testdata/cicd5-leaked-keys.txt")
            .lines()
            .find_map(|l| l.strip_prefix("x25519-public "))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .map(|b64| {
                dybervpn_protocol::b64::decode(b64)
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .unwrap();
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let a_key = PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes();
        let mut server = Daemon::new(classic_server_config(
            &server_sk,
            92,
            vec![PeerConfig::new(a_key)
                .with_name("a".to_string())
                .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 92, 0, 2)), 32)],
        ))
        .unwrap();
        init_daemon_test_mode(&mut server);

        let text = format!(
            "[interface]\nprivate_key = \"{}\"\naddress = \"10.92.0.1/24\"\nmode = \"classic\"\n\n{}{}",
            dybervpn_protocol::b64::encode(server_sk.to_bytes()),
            toml_peer(&a_key, "a", "10.92.0.2/32", ""),
            toml_peer(&leaked, "leaked", "10.92.0.3/32", ""),
        );
        let mut out_buf = vec![0u8; 8192];
        let err = server.reload_from_str(&text, &mut out_buf).unwrap_err();
        assert!(err.to_string().contains("git history"), "{}", err);
        assert_eq!(server.peers.len(), 1, "nothing applied");

        let err = Daemon::new(classic_server_config(
            &server_sk,
            92,
            vec![PeerConfig::new(leaked)],
        ))
        .err()
        .expect("startup must refuse a published peer key");
        assert!(err.to_string().contains("CICD-5"), "{}", err);
    }

    /// TUN-14: reload validates first, updates changed peers (rebuilding them
    /// when keys or keepalive change), keeps sessions of unchanged peers and
    /// installs new peers with their preshared key.
    #[test]
    fn reload_applies_peer_changes_and_keeps_unchanged_sessions() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let a_key = PublicKey::from(&client_sk).to_bytes();
        let b_key = PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes();
        let c_key = PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes();
        let psk = [0x5Au8; 32];

        let mut server = Daemon::new(classic_server_config(
            &server_sk,
            90,
            vec![
                PeerConfig::new(a_key)
                    .with_name("a".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)), 32),
                PeerConfig::new(b_key)
                    .with_name("b".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 3)), 32),
            ],
        ))
        .unwrap();
        let server_addr = init_daemon_test_mode(&mut server);
        let mut client = Daemon::new(classic_client_config(
            &client_sk,
            90,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut client);
        drive_handshake(&mut client, &mut server);
        let a_index = server.peers[&a_key].index;

        let interface = format!(
            "[interface]\nprivate_key = \"{}\"\naddress = \"10.90.0.1/24\"\nmode = \"classic\"\n\n",
            dybervpn_protocol::b64::encode(server_sk.to_bytes())
        );
        let mut out_buf = vec![0u8; 8192];

        // A unchanged, B gets another range, C is new with a preshared key.
        let text = format!(
            "{}{}{}{}",
            interface,
            toml_peer(&a_key, "a", "10.90.0.2/32", ""),
            toml_peer(&b_key, "b", "10.90.0.3/32, 10.91.0.0/16", ""),
            toml_peer(
                &c_key,
                "c",
                "10.90.0.4/32",
                &format!(
                    "preshared_key = \"{}\"\npersistent_keepalive = 25",
                    dybervpn_protocol::b64::encode(psk)
                )
            ),
        );
        let summary = server.reload_from_str(&text, &mut out_buf).unwrap();
        assert_eq!(
            summary,
            ReloadSummary {
                added: 1,
                removed: 0,
                updated: 1,
                unchanged: 1
            }
        );
        assert_eq!(server.peers[&a_key].index, a_index, "unchanged peer kept");
        assert_eq!(server.find_peer_for_ip(v4(10, 91, 7, 7)), Some(b_key));
        assert_eq!(server.peers[&c_key].config.preshared_key, Some(psk));
        assert_eq!(server.peers[&c_key].config.persistent_keepalive, Some(25));
        assert_eq!(server.config.peers.len(), 3);

        // A's session survived: its data still decrypts through the daemon.
        let rx_before = server.peers[&a_key].rx_bytes;
        client.handle_tun_packet(
            &build_ipv4_icmp([10, 90, 0, 2], [10, 90, 0, 1]),
            &mut out_buf,
        );
        pump_one(&mut server);
        assert!(server.peers[&a_key].rx_bytes > rx_before);

        // B removed; A's keepalive changed, so A is rebuilt (new sessions).
        let text = format!(
            "{}{}{}",
            interface,
            toml_peer(&a_key, "a", "10.90.0.2/32", "persistent_keepalive = 10"),
            toml_peer(
                &c_key,
                "c",
                "10.90.0.4/32",
                &format!(
                    "preshared_key = \"{}\"\npersistent_keepalive = 25",
                    dybervpn_protocol::b64::encode(psk)
                )
            ),
        );
        let summary = server.reload_from_str(&text, &mut out_buf).unwrap();
        assert_eq!(summary.removed, 1);
        assert_eq!(summary.updated, 1);
        assert!(!server.peers.contains_key(&b_key));
        assert_ne!(server.peers[&a_key].index, a_index, "rebuilt peer");
        assert_eq!(server.find_peer_for_ip(v4(10, 91, 7, 7)), None);

        // Invalid configs are rejected and change nothing.
        let before: Vec<[u8; 32]> = {
            let mut keys: Vec<_> = server.peers.keys().copied().collect();
            keys.sort();
            keys
        };
        let bad_mode = text.replace("mode = \"classic\"", "mode = \"hybrid\"");
        assert!(server.reload_from_str(&bad_mode, &mut out_buf).is_err());
        let bad_cidr = text.replace("10.90.0.4/32", "10.90.0.4/40");
        assert!(server.reload_from_str(&bad_cidr, &mut out_buf).is_err());
        let dup = format!("{}{}", text, toml_peer(&a_key, "a2", "10.90.0.9/32", ""));
        assert!(server.reload_from_str(&dup, &mut out_buf).is_err());
        let mut after: Vec<_> = server.peers.keys().copied().collect();
        after.sort();
        assert_eq!(before, after);
        assert_eq!(server.config.peers.len(), 2);
    }

    /// Bidirectional traffic: after handshake, both client and server can send
    /// encrypted packets to each other and successfully decrypt them.
    #[test]
    fn test_two_daemons_bidirectional_traffic() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_name("bidir-client".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 32),
            );

        let mut server = Daemon::new(server_config).unwrap();
        let server_addr = init_daemon_test_mode(&mut server);

        let client_config = TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_name("bidir-server".to_string())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 32),
            );

        let mut client = Daemon::new(client_config).unwrap();
        init_daemon_test_mode(&mut client);

        // Complete handshake
        drive_handshake(&mut client, &mut server);

        let mut out_buf = vec![0u8; 8192];
        let mut recv_buf = vec![0u8; 8192];
        let mut decrypt_buf = vec![0u8; 8192];

        // ── Direction 1: client → server ───────────────────────────────
        let pkt_c2s = build_ipv4_icmp([10, 50, 0, 2], [10, 50, 0, 1]);
        client.handle_tun_packet(&pkt_c2s, &mut out_buf);

        let (n, src) = server
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("server: recv c2s");

        let sk = *server.peers.keys().next().unwrap();
        let sp = server.peers.get_mut(&sk).unwrap();
        let result = sp
            .tunn
            .decapsulate(Some(src.ip()), &recv_buf[..n], &mut decrypt_buf);
        match result {
            WgResult::WriteToTunnelV4(d, _) => assert_eq!(d, &pkt_c2s[..]),
            other => panic!(
                "c→s: expected WriteToTunnelV4, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        // ── Direction 2: server → client ───────────────────────────────
        // Server needs the client's endpoint. After the handshake, the server
        // learned it from the authenticated handshake initiation.
        let pkt_s2c = build_ipv4_icmp([10, 50, 0, 1], [10, 50, 0, 2]);
        server.handle_tun_packet(&pkt_s2c, &mut out_buf);

        let (n, src) = client
            .socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("client: recv s2c");

        let ck = *client.peers.keys().next().unwrap();
        let cp = client.peers.get_mut(&ck).unwrap();
        let result = cp
            .tunn
            .decapsulate(Some(src.ip()), &recv_buf[..n], &mut decrypt_buf);
        match result {
            WgResult::WriteToTunnelV4(d, _) => assert_eq!(d, &pkt_s2c[..]),
            other => panic!(
                "s→c: expected WriteToTunnelV4, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    /// Multiple packets: verify the tunnel handles a burst of traffic correctly,
    /// with each packet decrypting to its original content (sequence counters,
    /// nonce rotation, etc. all work across multiple encrypt/decrypt cycles).
    #[test]
    fn test_two_daemons_multi_packet_burst() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);

        let server_config = TunnelConfig::new("test-svr", server_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 1)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(client_pk.to_bytes())
                    .with_name("burst-client".to_string())
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2)), 32),
            );

        let mut server = Daemon::new(server_config).unwrap();
        let server_addr = init_daemon_test_mode(&mut server);

        let client_config = TunnelConfig::new("test-cli", client_sk.to_bytes())
            .with_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_address(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2)), 24)
            .with_mode(dybervpn_protocol::OperatingMode::Classic)
            .with_peer(
                PeerConfig::new(server_pk.to_bytes())
                    .with_name("burst-server".to_string())
                    .with_endpoint(server_addr)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 1)), 32),
            );

        let mut client = Daemon::new(client_config).unwrap();
        init_daemon_test_mode(&mut client);

        drive_handshake(&mut client, &mut server);

        // Send 20 packets, each with a unique payload byte in the ICMP data
        let mut out_buf = vec![0u8; 8192];
        let mut recv_buf = vec![0u8; 8192];
        let mut decrypt_buf = vec![0u8; 8192];
        let packet_count = 20;

        for i in 0..packet_count {
            let mut pkt = build_ipv4_icmp([10, 60, 0, 2], [10, 60, 0, 1]);
            // Put sequence number in the ICMP identifier field (bytes 24-25)
            pkt.push(i as u8);
            // Fix the total length in the IP header
            let total_len = pkt.len() as u16;
            pkt[2] = (total_len >> 8) as u8;
            pkt[3] = (total_len & 0xff) as u8;
            // Recompute IP header checksum
            pkt[10] = 0;
            pkt[11] = 0;
            let cksum = ip_checksum(&pkt[..20]);
            pkt[10] = (cksum >> 8) as u8;
            pkt[11] = (cksum & 0xff) as u8;

            client.handle_tun_packet(&pkt, &mut out_buf);

            let (n, src) = server
                .socket
                .as_ref()
                .unwrap()
                .recv_from(&mut recv_buf)
                .expect("server: recv burst packet");

            let sk = *server.peers.keys().next().unwrap();
            let sp = server.peers.get_mut(&sk).unwrap();
            let result = sp
                .tunn
                .decapsulate(Some(src.ip()), &recv_buf[..n], &mut decrypt_buf);
            match result {
                WgResult::WriteToTunnelV4(d, _) => {
                    assert_eq!(d, &pkt[..], "Packet {} must decrypt correctly", i);
                }
                other => panic!(
                    "Packet {}: expected WriteToTunnelV4, got {:?}",
                    i,
                    std::mem::discriminant(&other)
                ),
            }
        }

        // Verify byte counters
        let client_peer = client.peers.values().next().unwrap();
        assert!(
            client_peer.tx_bytes > 0,
            "Client should show transmitted bytes after burst"
        );
    }

    /// TUN-17: with `forwarding = false` (the default) a server drops
    /// client-to-client and client-to-LAN packets and delivers only those
    /// addressed to itself.
    #[test]
    fn routing_is_off_without_forwarding() {
        let server_sk = StaticSecret::random_from_rng(OsRng);
        let server_pk = PublicKey::from(&server_sk);
        let a_sk = StaticSecret::random_from_rng(OsRng);
        let b_sk = StaticSecret::random_from_rng(OsRng);
        let a_key = PublicKey::from(&a_sk).to_bytes();
        let b_key = PublicKey::from(&b_sk).to_bytes();

        let server_config = classic_server_config(
            &server_sk,
            141,
            vec![
                PeerConfig::new(a_key)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 141, 0, 2)), 32),
                PeerConfig::new(b_key)
                    .with_allowed_ip(IpAddr::V4(Ipv4Addr::new(10, 141, 0, 3)), 32),
            ],
        );
        assert!(!server_config.forwarding, "forwarding is off by default");
        let mut server = Daemon::new(server_config).unwrap();
        server.is_server = true;
        assert!(server.routing_disabled());
        let server_addr = init_daemon_test_mode(&mut server);

        let mut a = Daemon::new(classic_client_config(
            &a_sk,
            141,
            2,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut a);
        let mut b = Daemon::new(classic_client_config(
            &b_sk,
            141,
            3,
            &server_pk,
            server_addr,
        ))
        .unwrap();
        init_daemon_test_mode(&mut b);
        drive_handshake(&mut a, &mut server);
        drive_handshake(&mut b, &mut server);

        let mut out_buf = vec![0u8; 8192];

        // Client to client: dropped, not forwarded.
        a.handle_tun_packet(
            &build_ipv4_icmp([10, 141, 0, 2], [10, 141, 0, 3]),
            &mut out_buf,
        );
        pump_one(&mut server);
        assert_silent(
            b.socket.as_ref().unwrap(),
            "client-to-client without forwarding",
        );
        assert_eq!(server.peers[&b_key].forwarded_packets, 0);
        assert_eq!(server.peers[&a_key].policy_denied_packets, 1);

        // Client to the server itself: delivered (to the TUN), not counted
        // as denied.
        a.handle_tun_packet(
            &build_ipv4_icmp([10, 141, 0, 2], [10, 141, 0, 1]),
            &mut out_buf,
        );
        pump_one(&mut server);
        assert_eq!(server.peers[&a_key].policy_denied_packets, 1);

        // Client to a network behind the server: dropped too. (Route the
        // LAN through the tunnel on the client side first.)
        a.peers
            .values_mut()
            .next()
            .unwrap()
            .allowed_ips
            .push((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24));
        a.handle_tun_packet(
            &build_ipv4_icmp([10, 141, 0, 2], [192, 168, 1, 10]),
            &mut out_buf,
        );
        pump_one(&mut server);
        assert_eq!(server.peers[&a_key].policy_denied_packets, 2);

        // With forwarding = true the same server routes A -> B.
        server.config.forwarding = true;
        assert!(!server.routing_disabled());
        a.handle_tun_packet(
            &build_ipv4_icmp([10, 141, 0, 2], [10, 141, 0, 3]),
            &mut out_buf,
        );
        pump_one(&mut server);
        let mut recv_buf = vec![0u8; 8192];
        b.socket
            .as_ref()
            .unwrap()
            .recv_from(&mut recv_buf)
            .expect("B receives the forwarded packet");
        assert_eq!(server.peers[&b_key].forwarded_packets, 1);
    }
}

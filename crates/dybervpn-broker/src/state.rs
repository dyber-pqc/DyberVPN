//! Shared Broker state
//!
//! Everything the UDP data plane, the TCP control plane and the maintenance
//! task need lives in one [`BrokerState`] behind an `Arc`, so that ownership,
//! capacity and revocation checks are made against a single source of truth.

use crate::config::{AuthorizedClient, AuthorizedConnector, BrokerConfig};
use crate::error::{BrokerError, BrokerResult};
use crate::peer::{BrokerPeer, PeerRole};
use crate::registry::ServiceRegistry;

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HybridHandshakeState, MlDsaKeyPair, Tunn};
use dashmap::DashMap;
use dybervpn_protocol::{MlDsaPublicKey, OperatingMode};
use dybervpn_tunnel::audit::{AuditLogger, EventCategory, EventOutcome, EventType};
use dybervpn_tunnel::policy::PolicyEngine;
use dybervpn_tunnel::revocation::{KeyStatus, RevocationEngine, SecurityConfig};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use x25519_dalek::{PublicKey, StaticSecret};

/// Broker-wide handshake rate (per reset period of 1 s) above which the
/// shared rate limiter demands a valid cookie (MAC2) before doing any DH work
/// (security audit BRK-6). Note that handshakes from new endpoints are
/// verified twice (once before identifying the initiator, once inside the
/// `Tunn`), so they consume two units each.
pub(crate) const HANDSHAKE_RATE_LIMIT: u64 = 200;

/// Maximum tunnel source IPs a single client may bind in the reverse-routing
/// map (security audit BRK-4).
pub(crate) const MAX_BOUND_IPS_PER_CLIENT: usize = 16;

/// Maximum total tunnel source IP bindings across all clients (BRK-4).
pub(crate) const MAX_BOUND_IPS_TOTAL: usize = 65_536;

/// Persistent keepalive configured on broker-side tunnels.
const BROKER_PERSISTENT_KEEPALIVE: Option<u16> = Some(25);

/// State shared between the data plane, control plane and maintenance task.
pub(crate) struct BrokerState {
    /// Immutable configuration
    pub(crate) config: BrokerConfig,

    /// Broker static X25519 secret (computed once)
    pub(crate) static_secret: StaticSecret,
    /// Broker static X25519 public key (computed once)
    pub(crate) static_public: PublicKey,
    /// Broker ML-DSA signing keypair (pq-only mode)
    pub(crate) mldsa_keypair: Option<MlDsaKeyPair>,

    /// Broker-wide MAC1/cookie rate limiter shared by every `Tunn`
    /// (security audit BRK-6).
    pub(crate) rate_limiter: Arc<RateLimiter>,

    /// All connected peers (keyed by X25519 public key)
    pub(crate) peers: DashMap<[u8; 32], BrokerPeer>,
    /// UDP endpoint → public key reverse index
    pub(crate) endpoint_map: DashMap<SocketAddr, [u8; 32]>,
    /// Client tunnel-IP → public key mapping (for reverse routing)
    pub(crate) client_ip_map: DashMap<IpAddr, [u8; 32]>,
    /// Service registry (CIDR → Connector mapping)
    pub(crate) registry: ServiceRegistry,

    /// Access control policy engine
    pub(crate) policy: RwLock<PolicyEngine>,
    /// Key revocation engine: the CRL and key-age expiry (reloaded
    /// periodically, BRK-8). Write it only through
    /// [`BrokerState::revocation_write`], which moves `revocation_epoch` on.
    revocation: RwLock<RevocationEngine>,
    /// Moves on after every change to `revocation` and on every maintenance
    /// pass (so key-age expiry is re-evaluated as time passes). Each peer
    /// caches its key's status per epoch, which makes the per-packet check
    /// one atomic load (BRK-8).
    revocation_epoch: AtomicU64,
    /// Structured audit logger
    pub(crate) audit: RwLock<AuditLogger>,

    /// Union of `authorized_clients` and `authorized_client_entries` keys
    authorized_clients: HashSet<[u8; 32]>,
    /// Per-client details (ML-DSA key, allowed source prefixes)
    client_entries: HashMap<[u8; 32], AuthorizedClient>,

    /// Monotonic counter for `Tunn` local indices
    next_peer_idx: AtomicU32,
    /// Monotonic counter for control-plane connection ids (BRK-2)
    pub(crate) next_conn_id: AtomicU64,
    /// Serializes connector registration commits so capacity and ownership
    /// checks cannot race each other.
    registration_lock: Mutex<()>,
}

impl BrokerState {
    /// Build the shared state. Validates the keys required by the operating
    /// mode (the client-allowlist check is done by [`crate::broker::Broker::new`]).
    pub(crate) fn new(config: BrokerConfig) -> BrokerResult<Self> {
        config.validate_mode_keys()?;

        let static_secret = StaticSecret::from(config.private_key);
        let static_public = PublicKey::from(&static_secret);

        let mldsa_keypair =
            if config.mode.uses_pq_auth() {
                let sk = config.mldsa_private_key.as_ref().ok_or_else(|| {
                    BrokerError::Config("pq-only mode requires mldsa_private_key".into())
                })?;
                Some(MlDsaKeyPair::from_secret_key_bytes(sk).map_err(|e| {
                    BrokerError::Config(format!("invalid mldsa_private_key: {}", e))
                })?)
            } else {
                None
            };

        let rate_limiter = Arc::new(RateLimiter::new(&static_public, HANDSHAKE_RATE_LIMIT));

        let mut authorized_clients: HashSet<[u8; 32]> =
            config.authorized_clients.iter().copied().collect();
        let mut client_entries = HashMap::new();
        for entry in &config.authorized_client_entries {
            authorized_clients.insert(entry.public_key);
            client_entries.insert(entry.public_key, entry.clone());
        }

        // Key-age expiry applies even before a CRL engine is installed (the
        // first-seen times then stay in memory until an engine with a
        // persistence path is set with `Broker::set_revocation`).
        let revocation = RevocationEngine::new(SecurityConfig {
            crl_path: None,
            key_max_age_hours: config.key_max_age_hours,
            ..SecurityConfig::default()
        });

        Ok(Self {
            config,
            static_secret,
            static_public,
            mldsa_keypair,
            rate_limiter,
            peers: DashMap::new(),
            endpoint_map: DashMap::new(),
            client_ip_map: DashMap::new(),
            registry: ServiceRegistry::new(),
            policy: RwLock::new(PolicyEngine::disabled()),
            revocation: RwLock::new(revocation),
            // Peers start at epoch 0, so their first packet evaluates the key.
            revocation_epoch: AtomicU64::new(1),
            audit: RwLock::new(AuditLogger::disabled()),
            authorized_clients,
            client_entries,
            next_peer_idx: AtomicU32::new(1),
            next_conn_id: AtomicU64::new(1),
            registration_lock: Mutex::new(()),
        })
    }

    // ─── Lock helpers (recover from poisoning rather than panicking) ──────

    pub(crate) fn policy_write(&self) -> RwLockWriteGuard<'_, PolicyEngine> {
        self.policy.write().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn policy_read(&self) -> RwLockReadGuard<'_, PolicyEngine> {
        self.policy.read().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn revocation_read(&self) -> RwLockReadGuard<'_, RevocationEngine> {
        self.revocation.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Write access to the revocation engine. When the guard is dropped the
    /// revocation epoch moves on, so every peer's cached key status is
    /// re-evaluated on its next packet.
    pub(crate) fn revocation_write(&self) -> RevocationWriteGuard<'_> {
        RevocationWriteGuard {
            guard: self.revocation.write().unwrap_or_else(|p| p.into_inner()),
            epoch: &self.revocation_epoch,
        }
    }

    pub(crate) fn audit(&self) -> AuditLogger {
        self.audit.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn registration_guard(&self) -> MutexGuard<'_, ()> {
        self.registration_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    // ─── Identity / authorization ───────────────────────────────────────

    /// Why `key` must not be used right now — revoked or suspended in the
    /// CRL, or older than `key_max_age_hours` — or `None` if it may.
    pub(crate) fn key_block_reason(&self, key: &[u8; 32]) -> Option<String> {
        match self.revocation_read().check_key(key, None) {
            KeyStatus::Valid => None,
            KeyStatus::Revoked(reason) => Some(format!("key revoked ({})", reason)),
            KeyStatus::Suspended(detail) => Some(format!("key suspended ({})", detail)),
            KeyStatus::Expired(detail) => Some(format!("key expired ({})", detail)),
        }
    }

    /// The per-packet revocation check (BRK-8): whether `peer`'s key is
    /// revoked, suspended or expired. The answer is cached on the peer and
    /// re-evaluated only when the revocation epoch has moved on, so the usual
    /// cost is one atomic load: no lock and no allocation.
    ///
    /// The caller holds `peer` (a peer-map guard); this may briefly take the
    /// revocation read lock. Nothing ever acquires a peer-map guard while
    /// holding a revocation lock, so the order is deadlock-free.
    pub(crate) fn peer_is_blocked(&self, peer: &mut BrokerPeer) -> bool {
        let epoch = self.revocation_epoch.load(Ordering::Acquire);
        if peer.revocation_epoch != epoch {
            // Read under the lock after loading the epoch: a writer moves the
            // epoch on while it still holds the write lock, so either this
            // read sees its change or the next packet re-evaluates.
            peer.key_blocked = self.revocation_read().is_blocked(&peer.public_key);
            peer.revocation_epoch = epoch;
        }
        peer.key_blocked
    }

    /// Reload the CRL if its file changed since it was last examined (one
    /// metadata read when it did not). Returns whether a new list was loaded;
    /// the revocation epoch then moves on, so every peer's next packet
    /// re-checks its key. A changed file that cannot be loaded keeps the
    /// previous list.
    pub(crate) fn poll_crl(&self) -> bool {
        let mut engine = self.revocation.write().unwrap_or_else(|p| p.into_inner());
        match engine.reload_if_changed() {
            Ok(Some(_)) => {
                // Still under the write lock, as in `RevocationWriteGuard`.
                self.revocation_epoch.fetch_add(1, Ordering::AcqRel);
                true
            }
            Ok(None) => false,
            Err(e) => {
                tracing::warn!("{}", e);
                false
            }
        }
    }

    /// Record that `key` was admitted (client handshake or connector
    /// registration), so its age counts from now if it was never seen
    /// before. The engine persists first-seen times when it has a path for
    /// them. This cannot change any key's status, so the epoch stays.
    pub(crate) fn note_key_admitted(&self, key: &[u8; 32]) {
        self.revocation
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .register_peer(key);
    }

    /// Remove a peer whose key may no longer be used and audit why. Returns
    /// whether a peer was removed.
    pub(crate) fn evict_peer(&self, key: &[u8; 32], reason: &str) -> bool {
        match self.remove_peer(key) {
            Some(peer) => {
                tracing::warn!(
                    "Evicted {:?} {}: {}",
                    peer.role,
                    hex::encode(&key[..4]),
                    reason
                );
                self.audit_disconnect(key, &peer, reason);
                true
            }
            None => false,
        }
    }

    /// Whether `key` may connect as a client (BRK-1: fail-closed unless
    /// `allow_any_client`).
    pub(crate) fn is_client_authorized(&self, key: &[u8; 32]) -> bool {
        self.config.allow_any_client || self.authorized_clients.contains(key)
    }

    /// Per-client details, if configured.
    pub(crate) fn client_entry(&self, key: &[u8; 32]) -> Option<&AuthorizedClient> {
        self.client_entries.get(key)
    }

    /// The connector allowlist entry for `key`, if any.
    pub(crate) fn connector_entry(&self, key: &[u8; 32]) -> Option<&AuthorizedConnector> {
        self.config
            .authorized_connectors
            .iter()
            .find(|c| c.public_key == *key)
    }

    /// Number of live peers with the given role.
    ///
    /// Must not be called while holding a reference into `peers`.
    pub(crate) fn count_role(&self, role: PeerRole) -> usize {
        self.peers.iter().filter(|p| p.role == role).count()
    }

    // ─── Tunnel construction ────────────────────────────────────────────

    /// Create a broker-side `Tunn` for `peer_key` matching the configured
    /// operating mode, wired to the broker-wide rate limiter.
    ///
    /// In pq-only mode the peer's ML-DSA public key is mandatory: a pq-only
    /// tunnel without both ML-DSA keys would not authenticate the peer.
    pub(crate) fn new_tunn(
        &self,
        peer_key: &[u8; 32],
        peer_mldsa_public_key: Option<&[u8]>,
    ) -> Result<Tunn, String> {
        // Tunn uses `index << 8` as its local session index; keep 24 bits.
        let idx = self.next_peer_idx.fetch_add(1, Ordering::Relaxed) & 0x00FF_FFFF;
        let secret = self.static_secret.clone();
        let peer_public = PublicKey::from(*peer_key);
        let rate_limiter = Some(Arc::clone(&self.rate_limiter));

        let tunn = match self.config.mode {
            OperatingMode::Classic => Tunn::new(
                secret,
                peer_public,
                None,
                BROKER_PERSISTENT_KEEPALIVE,
                idx,
                rate_limiter,
            ),
            OperatingMode::Hybrid => Tunn::new_hybrid(
                secret,
                peer_public,
                None,
                BROKER_PERSISTENT_KEEPALIVE,
                idx,
                rate_limiter,
                HybridHandshakeState::new(OperatingMode::Hybrid),
            ),
            OperatingMode::PqOnly => {
                let own = self
                    .mldsa_keypair
                    .clone()
                    .ok_or_else(|| "broker has no ML-DSA keypair".to_string())?;
                let peer_pk = peer_mldsa_public_key
                    .ok_or_else(|| "peer has no ML-DSA public key configured".to_string())?;
                let peer_pk = MlDsaPublicKey::from_bytes(peer_pk)
                    .map_err(|e| format!("invalid peer ML-DSA public key: {}", e))?;
                let mut hs = HybridHandshakeState::new(OperatingMode::PqOnly);
                hs.mldsa_keypair = Some(own);
                hs.peer_mldsa_public_key = Some(peer_pk);
                Tunn::new_hybrid(
                    secret,
                    peer_public,
                    None,
                    BROKER_PERSISTENT_KEEPALIVE,
                    idx,
                    rate_limiter,
                    hs,
                )
            }
        };
        Ok(tunn)
    }

    // ─── Peer removal ───────────────────────────────────────────────────

    /// Remove a peer and every index entry it owns (endpoint mapping, bound
    /// tunnel IPs, connector routes). Returns the removed peer.
    pub(crate) fn remove_peer(&self, key: &[u8; 32]) -> Option<BrokerPeer> {
        let (_, peer) = self.peers.remove(key)?;
        cleanup_peer_indexes(
            &self.endpoint_map,
            &self.client_ip_map,
            &self.registry,
            key,
            &peer,
        );
        Some(peer)
    }

    /// Point `endpoint` at `key`, removing `key`'s previous mapping (if it
    /// was different) so stale endpoints never keep routing to the peer
    /// (security audit BRK-7).
    pub(crate) fn update_endpoint_mapping(
        &self,
        key: &[u8; 32],
        old: Option<SocketAddr>,
        new: SocketAddr,
    ) {
        if let Some(old) = old {
            if old != new {
                self.endpoint_map.remove_if(&old, |_, v| v == key);
            }
        }
        self.endpoint_map.insert(new, *key);
    }

    /// Bind `ip` to client `key` in the reverse-routing map, subject to the
    /// per-client and global caps (BRK-4). Returns `true` if `ip` is (now)
    /// bound to `key`.
    pub(crate) fn bind_client_ip(&self, key: &[u8; 32], ip: IpAddr) -> bool {
        if self.client_ip_map.len() >= MAX_BOUND_IPS_TOTAL {
            tracing::warn!(
                "Refusing tunnel-IP binding {} for {}: global binding cap reached",
                ip,
                hex::encode(&key[..4])
            );
            return false;
        }
        match self.peers.get(key) {
            Some(p) if p.bound_ips.len() < MAX_BOUND_IPS_PER_CLIENT => {}
            Some(_) => {
                tracing::warn!(
                    "Refusing tunnel-IP binding {} for {}: per-client cap ({}) reached",
                    ip,
                    hex::encode(&key[..4]),
                    MAX_BOUND_IPS_PER_CLIENT
                );
                return false;
            }
            None => return false,
        }
        match self.client_ip_map.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(o) => return *o.get() == *key,
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(*key);
            }
        }
        match self.peers.get_mut(key) {
            Some(mut p) => {
                p.bound_ips.push(ip);
                true
            }
            None => {
                // Peer vanished (reaped/evicted) in between — undo.
                self.client_ip_map.remove_if(&ip, |_, v| v == key);
                false
            }
        }
    }

    // ─── Audit helpers (BRK-19) ─────────────────────────────────────────

    /// Audit a client/connector UDP handshake decision.
    pub(crate) fn audit_handshake(
        &self,
        key: &[u8; 32],
        name: Option<&str>,
        endpoint: SocketAddr,
        accepted: bool,
        detail: &str,
    ) {
        let (event_type, outcome) = if accepted {
            (EventType::HandshakeCompleted, EventOutcome::Success)
        } else {
            (EventType::HandshakeRejected, EventOutcome::Denied)
        };
        self.audit()
            .log_handshake(key, name, endpoint, event_type, outcome, detail);
    }

    /// Audit a connector control-plane registration decision.
    pub(crate) fn audit_registration(
        &self,
        key: Option<&[u8; 32]>,
        service_name: Option<&str>,
        addr: SocketAddr,
        accepted: bool,
        detail: &str,
    ) {
        let audit = self.audit();
        if !audit.is_enabled() {
            return;
        }
        let who = key
            .map(|k| hex::encode(&k[..4]))
            .unwrap_or_else(|| "<invalid key>".into());
        let (event_type, outcome, verb) = if accepted {
            (EventType::PeerConnected, EventOutcome::Success, "accepted")
        } else {
            (
                EventType::HandshakeRejected,
                EventOutcome::Denied,
                "rejected",
            )
        };
        let mut ev = audit.build_event(
            EventCategory::Connection,
            event_type,
            outcome,
            format!(
                "Connector registration {} for {} from {}: {}",
                verb, who, addr, detail
            ),
        );
        ev.peer_id = key.map(|k| hex::encode(&k[..8]));
        // Only log names that passed validation (BRK-9) to keep the audit
        // trail free of attacker-controlled control characters.
        ev.peer_name = service_name
            .filter(|n| crate::config::validate_service_name(n))
            .map(String::from);
        ev.source_ip = Some(addr.ip().to_string());
        ev.mode = Some(format!("{:?}", self.config.mode).to_lowercase());
        if !accepted {
            ev.reason = Some(detail.to_string());
        }
        audit.log(ev);
    }

    /// Audit a peer removal.
    pub(crate) fn audit_disconnect(&self, key: &[u8; 32], peer: &BrokerPeer, reason: &str) {
        self.audit().log_peer_disconnected(
            key,
            peer.service_name.as_deref(),
            reason,
            None,
            peer.tx_bytes,
            peer.rx_bytes,
        );
    }
}

/// Write guard of the revocation engine that moves the revocation epoch on
/// when it is dropped (see [`BrokerState::revocation_write`]).
pub(crate) struct RevocationWriteGuard<'a> {
    guard: RwLockWriteGuard<'a, RevocationEngine>,
    epoch: &'a AtomicU64,
}

impl Deref for RevocationWriteGuard<'_> {
    type Target = RevocationEngine;

    fn deref(&self) -> &RevocationEngine {
        &self.guard
    }
}

impl DerefMut for RevocationWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut RevocationEngine {
        &mut self.guard
    }
}

impl Drop for RevocationWriteGuard<'_> {
    fn drop(&mut self) {
        // This runs before the inner guard is released, so a reader that sees
        // the new epoch waits for the lock and then reads the new state.
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

/// Remove the index entries owned by a peer that has just been removed from
/// the peer map.
pub(crate) fn cleanup_peer_indexes(
    endpoint_map: &DashMap<SocketAddr, [u8; 32]>,
    client_ip_map: &DashMap<IpAddr, [u8; 32]>,
    registry: &ServiceRegistry,
    key: &[u8; 32],
    peer: &BrokerPeer,
) {
    endpoint_map.remove_if(&peer.endpoint, |_, v| v == key);
    for ip in &peer.bound_ips {
        client_ip_map.remove_if(ip, |_, v| v == key);
    }
    if peer.role == PeerRole::Connector {
        // Only remove the routes this registration owns, so a registration
        // that raced in for the same key (on another connection) survives.
        match peer.control_conn_id {
            Some(owner) => {
                registry.unregister_owned(key, owner);
            }
            None => registry.unregister(key),
        }
    }
}

//! VPN Tunnel implementation
//!
//! This module implements the main VPN tunnel logic, and the one place where
//! a peer's [`Tunn`] is built ([`build_peer_tunn`]), shared by [`VpnTunnel`]
//! and the daemon (startup and config reload).

use crate::config::{PeerConfig, TunnelConfig};
use crate::error::{TunnelError, TunnelResult};

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HybridHandshakeState, MlDsaKeyPair, Tunn};
use dybervpn_protocol::{MlDsaPublicKey, OperatingMode};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{atomic::AtomicBool, Arc, RwLock};
use std::time::Instant;

use x25519_dalek::{PublicKey, StaticSecret};

/// Maximum packet size
#[allow(dead_code)]
const MAX_PACKET_SIZE: usize = 2048;

/// Handshake messages per second the shared rate limiter accepts before it
/// answers with cookie replies (WireGuard's MAC2 mechanism). Same value as
/// upstream boringtun's device implementation.
pub const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// Peer tunnel indices are shifted left by 8 bits inside boringtun, so they
/// must fit in 24 bits.
pub(crate) const MAX_PEER_INDEX: u32 = 1 << 24;

/// Create the rate limiter shared by every peer tunnel of one local identity.
///
/// All peers must share one limiter: MAC1/MAC2 are verified once per datagram
/// before the packet is routed, and the daemon resets the counter once per
/// second (security audit TUN-3).
pub(crate) fn new_rate_limiter(private_key: &StaticSecret) -> Arc<RateLimiter> {
    Arc::new(RateLimiter::new(
        &PublicKey::from(private_key),
        HANDSHAKE_RATE_LIMIT,
    ))
}

/// Load our ML-DSA signing key pair.
///
/// In pq-only mode the key is mandatory and must be usable: a missing,
/// malformed or non-signing key is a fatal error, because a pq-only tunnel
/// cannot authenticate without it (security audit TUN-1). In other modes a
/// bad key is only logged.
pub(crate) fn load_mldsa_keypair(config: &TunnelConfig) -> TunnelResult<Option<MlDsaKeyPair>> {
    let pq_only = config.mode.uses_pq_auth();
    let bytes = match config.mldsa_private_key {
        Some(ref bytes) => bytes,
        None if pq_only => {
            return Err(TunnelError::Config(
                "pq-only mode requires an ML-DSA private key (mldsa_private_key)".into(),
            ));
        }
        None => return Ok(None),
    };

    match MlDsaKeyPair::from_secret_key_bytes(bytes) {
        Ok(keypair) => {
            if pq_only {
                // Prove the key can sign before we rely on it for every handshake.
                keypair
                    .sign(
                        b"DyberVPN ML-DSA key self-check",
                        dybervpn_protocol::mldsa_context::KEY_CHECK,
                    )
                    .map_err(|e| {
                        TunnelError::Config(format!("ML-DSA private key cannot sign: {}", e))
                    })?;
            }
            tracing::info!("Loaded ML-DSA signing keypair");
            Ok(Some(keypair))
        }
        Err(e) if pq_only => Err(TunnelError::Config(format!(
            "invalid ML-DSA private key for pq-only mode: {}",
            e
        ))),
        Err(e) => {
            tracing::warn!("Ignoring invalid ML-DSA private key: {}", e);
            Ok(None)
        }
    }
}

/// Decode a peer's ML-DSA public key.
///
/// In pq-only mode the key is mandatory: a missing or malformed key is an
/// error (security audit TUN-1). In other modes a bad key is only logged.
pub(crate) fn peer_mldsa_public_key(
    mode: OperatingMode,
    peer: &PeerConfig,
) -> TunnelResult<Option<MlDsaPublicKey>> {
    let pq_only = mode.uses_pq_auth();
    let fingerprint = hex::encode(&peer.public_key[..4]);
    match peer.mldsa_public_key {
        Some(ref bytes) => match MlDsaPublicKey::from_bytes(bytes) {
            Ok(pk) => Ok(Some(pk)),
            Err(e) if pq_only => Err(TunnelError::Config(format!(
                "peer {} has an invalid ML-DSA public key: {}",
                fingerprint, e
            ))),
            Err(e) => {
                tracing::warn!(
                    "Ignoring invalid ML-DSA public key of peer {}: {}",
                    fingerprint,
                    e
                );
                Ok(None)
            }
        },
        None if pq_only => Err(TunnelError::Config(format!(
            "peer {} has no ML-DSA public key, which pq-only mode requires",
            fingerprint
        ))),
        None => Ok(None),
    }
}

/// Local key material every peer tunnel is built from.
pub(crate) struct PeerTunnBuilder<'a> {
    /// Our X25519 static private key
    pub private_key: &'a StaticSecret,
    /// Operating mode of the interface
    pub mode: OperatingMode,
    /// Our ML-DSA signing key pair (required in pq-only mode)
    pub mldsa_keypair: Option<&'a MlDsaKeyPair>,
    /// Rate limiter shared by every peer of this identity
    pub rate_limiter: &'a Arc<RateLimiter>,
}

/// Build the WireGuard tunnel for one peer.
///
/// This is the only place a peer's [`Tunn`] is constructed, so startup, config
/// reload and [`VpnTunnel`] all get the preshared key, keepalive, ML-DSA keys
/// and the shared rate limiter in the same way (security audit TUN-1/TUN-3/TUN-14).
pub(crate) fn build_peer_tunn(
    builder: &PeerTunnBuilder<'_>,
    peer: &PeerConfig,
    index: u32,
) -> TunnelResult<Tunn> {
    if index >= MAX_PEER_INDEX {
        return Err(TunnelError::Config(format!(
            "peer index {} out of range",
            index
        )));
    }

    let peer_mldsa = peer_mldsa_public_key(builder.mode, peer)?;
    if builder.mode.uses_pq_auth() && builder.mldsa_keypair.is_none() {
        return Err(TunnelError::Config(
            "pq-only mode requires our ML-DSA key pair".into(),
        ));
    }

    let peer_public = PublicKey::from(peer.public_key);
    let rate_limiter = Some(Arc::clone(builder.rate_limiter));

    let tunn = if builder.mode.uses_pq_kex() {
        let mut hybrid_state = HybridHandshakeState::new(builder.mode);
        hybrid_state.mldsa_keypair = builder.mldsa_keypair.cloned();
        hybrid_state.peer_mldsa_public_key = peer_mldsa;
        Tunn::new_hybrid(
            builder.private_key.clone(),
            peer_public,
            peer.preshared_key,
            peer.persistent_keepalive,
            index,
            rate_limiter,
            hybrid_state,
        )
    } else {
        Tunn::new(
            builder.private_key.clone(),
            peer_public,
            peer.preshared_key,
            peer.persistent_keepalive,
            index,
            rate_limiter,
        )
    };

    if builder.mode.uses_pq_auth() && !tunn.is_pq_auth_ready() {
        return Err(TunnelError::Config(format!(
            "peer {}: pq-only tunnel is missing ML-DSA keys",
            hex::encode(&peer.public_key[..4])
        )));
    }

    Ok(tunn)
}

/// VPN tunnel state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    /// Tunnel is stopped
    Stopped,
    /// Tunnel is starting up
    Starting,
    /// Tunnel is running
    Running,
    /// Tunnel is stopping
    Stopping,
    /// Tunnel encountered an error
    Error,
}

/// Statistics for a peer
#[derive(Debug, Clone, Default)]
pub struct PeerStats {
    /// Bytes sent
    pub tx_bytes: u64,
    /// Bytes received
    pub rx_bytes: u64,
    /// Packets sent
    pub tx_packets: u64,
    /// Packets received
    pub rx_packets: u64,
    /// Last handshake time
    pub last_handshake: Option<Instant>,
    /// Current endpoint
    pub endpoint: Option<SocketAddr>,
    /// Estimated loss rate
    pub loss: f32,
    /// Round-trip time (ms)
    pub rtt: Option<u32>,
}

/// Active peer connection
#[allow(dead_code)]
struct PeerConnection {
    /// WireGuard tunnel for this peer
    tunn: Tunn,
    /// Peer configuration
    #[allow(dead_code)]
    config: PeerConfig,
    /// Current endpoint
    #[allow(dead_code)]
    endpoint: Option<SocketAddr>,
    /// Statistics
    stats: PeerStats,
}

/// VPN Tunnel
pub struct VpnTunnel {
    /// Configuration
    config: TunnelConfig,
    /// Peer connections indexed by public key
    peers: HashMap<[u8; 32], PeerConnection>,
    /// Current state
    state: Arc<RwLock<TunnelState>>,
    /// Shutdown flag
    #[allow(dead_code)]
    shutdown: Arc<AtomicBool>,
}

impl VpnTunnel {
    /// Create a new VPN tunnel
    pub fn new(config: TunnelConfig) -> TunnelResult<Self> {
        config.validate().map_err(TunnelError::Config)?;

        Ok(Self {
            config,
            peers: HashMap::new(),
            state: Arc::new(RwLock::new(TunnelState::Stopped)),
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Get current state
    pub fn state(&self) -> TunnelState {
        *self.state.read().unwrap()
    }

    /// Initialize peer connections
    pub fn init_peers(&mut self) -> TunnelResult<()> {
        let private_key = StaticSecret::from(self.config.private_key);
        let mldsa_keypair = load_mldsa_keypair(&self.config)?;
        let rate_limiter = new_rate_limiter(&private_key);
        let builder = PeerTunnBuilder {
            private_key: &private_key,
            mode: self.config.mode,
            mldsa_keypair: mldsa_keypair.as_ref(),
            rate_limiter: &rate_limiter,
        };

        let mut peers = HashMap::new();
        for (idx, peer_config) in self.config.peers.iter().enumerate() {
            let tunn = build_peer_tunn(&builder, peer_config, idx as u32)?;

            let connection = PeerConnection {
                tunn,
                config: peer_config.clone(),
                endpoint: peer_config.endpoint,
                stats: PeerStats::default(),
            };

            peers.insert(peer_config.public_key, connection);

            tracing::debug!(
                "Initialized peer {} with endpoint {:?}",
                hex::encode(&peer_config.public_key[..4]),
                peer_config.endpoint
            );
        }

        self.peers = peers;
        Ok(())
    }

    /// Get statistics for all peers
    pub fn get_stats(&self) -> Vec<PeerStats> {
        self.peers.values().map(|p| p.stats.clone()).collect()
    }
}

impl Drop for VpnTunnel {
    fn drop(&mut self) {
        if self.state() == TunnelState::Running {
            tracing::info!("Shutting down tunnel");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn pq_only_config(with_peer_mldsa: bool) -> TunnelConfig {
        let own = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let peer = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let peer_sk = StaticSecret::random_from_rng(OsRng);
        let mut peer_cfg = PeerConfig::new(PublicKey::from(&peer_sk).to_bytes())
            .with_pq_public_key(vec![0xCD; 1184]);
        if with_peer_mldsa {
            peer_cfg = peer_cfg.with_mldsa_public_key(peer.public_key.as_bytes().to_vec());
        }
        TunnelConfig::new("t", StaticSecret::random_from_rng(OsRng).to_bytes())
            .with_mode(OperatingMode::PqOnly)
            .with_pq_private_key(vec![0xAB; 2400])
            .with_mldsa_private_key(own.secret_key.as_bytes().to_vec())
            .with_peer(peer_cfg)
    }

    #[test]
    fn vpn_tunnel_pq_only_peers_get_mldsa_keys() {
        let mut tunnel = VpnTunnel::new(pq_only_config(true)).unwrap();
        tunnel.init_peers().unwrap();
        let conn = tunnel.peers.values().next().unwrap();
        assert!(conn.tunn.is_pq_auth_ready());
    }

    #[test]
    fn pq_only_peer_without_mldsa_key_is_rejected() {
        let mut config = pq_only_config(false);
        // TunnelConfig::validate catches it first...
        assert!(config.validate().is_err());
        // ...and the shared builder refuses as well.
        let private_key = StaticSecret::from(config.private_key);
        let keypair = load_mldsa_keypair(&config).unwrap();
        let limiter = new_rate_limiter(&private_key);
        let builder = PeerTunnBuilder {
            private_key: &private_key,
            mode: config.mode,
            mldsa_keypair: keypair.as_ref(),
            rate_limiter: &limiter,
        };
        let peer = config.peers.remove(0);
        assert!(build_peer_tunn(&builder, &peer, 0).is_err());
    }

    #[test]
    fn pq_only_requires_usable_own_mldsa_key() {
        let mut config = pq_only_config(true);
        config.mldsa_private_key = None;
        assert!(load_mldsa_keypair(&config).is_err());
        config.mldsa_private_key = Some(vec![0u8; 10]);
        assert!(load_mldsa_keypair(&config).is_err());
    }
}

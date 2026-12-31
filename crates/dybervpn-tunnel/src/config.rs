//! Tunnel configuration

use dybervpn_protocol::OperatingMode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// Configuration for a VPN tunnel
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    /// Device name (e.g., "dvpn0")
    pub device_name: String,

    /// Private key (X25519)
    pub private_key: [u8; 32],

    /// Post-quantum private key (ML-KEM-768)
    pub pq_private_key: Option<Vec<u8>>,

    /// ML-DSA-65 signing private key (for pq-only mode authentication)
    pub mldsa_private_key: Option<Vec<u8>>,

    /// Listen address and port
    pub listen_addr: SocketAddr,

    /// Tunnel IP address
    pub address: IpAddr,

    /// Tunnel netmask (CIDR prefix length)
    pub netmask: u8,

    /// MTU
    pub mtu: u16,

    /// Operating mode
    pub mode: OperatingMode,

    /// Peers
    pub peers: Vec<PeerConfig>,

    /// DNS servers to use
    pub dns: Vec<IpAddr>,

    /// Keepalive interval
    pub keepalive_interval: Option<Duration>,

    /// Handshake timeout
    pub handshake_timeout: Duration,

    /// Enable logging
    pub verbose: bool,

    /// Connector mode configuration (ZTNA)
    pub connector: Option<ConnectorConfig>,

    /// Route between peers and to other networks (`[interface] forwarding`,
    /// security audit TUN-17). When false, a server delivers only packets
    /// addressed to its own tunnel address and never touches the host's
    /// IP-forwarding sysctl.
    pub forwarding: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            device_name: "dvpn0".to_string(),
            private_key: [0u8; 32],
            pq_private_key: None,
            mldsa_private_key: None,
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51820),
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            netmask: 24,
            mtu: crate::DEFAULT_MTU,
            mode: OperatingMode::default(),
            peers: Vec::new(),
            dns: Vec::new(),
            keepalive_interval: Some(Duration::from_secs(25)),
            handshake_timeout: Duration::from_secs(5),
            verbose: false,
            connector: None,
            forwarding: false,
        }
    }
}

/// Configuration for a peer
///
/// `PartialEq` lets a config reload tell which peers changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    /// Human-readable peer name (from config comments or enrollment)
    pub name: Option<String>,

    /// Peer's public key (X25519)
    pub public_key: [u8; 32],

    /// Peer's post-quantum public key (ML-KEM-768)
    pub pq_public_key: Option<Vec<u8>>,

    /// Peer's ML-DSA-65 verification public key (for pq-only mode)
    pub mldsa_public_key: Option<Vec<u8>>,

    /// Peer's endpoint (address:port)
    pub endpoint: Option<SocketAddr>,

    /// Allowed IPs for this peer
    pub allowed_ips: Vec<(IpAddr, u8)>,

    /// Persistent keepalive interval
    pub persistent_keepalive: Option<u16>,

    /// Preshared key (optional additional security)
    pub preshared_key: Option<[u8; 32]>,
}

impl PeerConfig {
    /// Create a new peer config with just a public key
    pub fn new(public_key: [u8; 32]) -> Self {
        Self {
            name: None,
            public_key,
            pq_public_key: None,
            mldsa_public_key: None,
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive: None,
            preshared_key: None,
        }
    }

    /// Set the peer name
    pub fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }

    /// Set the endpoint
    pub fn with_endpoint(mut self, endpoint: SocketAddr) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Add an allowed IP
    pub fn with_allowed_ip(mut self, ip: IpAddr, prefix: u8) -> Self {
        self.allowed_ips.push((ip, prefix));
        self
    }

    /// Set persistent keepalive
    pub fn with_keepalive(mut self, seconds: u16) -> Self {
        self.persistent_keepalive = Some(seconds);
        self
    }

    /// Set PQ public key
    pub fn with_pq_public_key(mut self, key: Vec<u8>) -> Self {
        self.pq_public_key = Some(key);
        self
    }

    /// Set ML-DSA public key (for pq-only mode)
    pub fn with_mldsa_public_key(mut self, key: Vec<u8>) -> Self {
        self.mldsa_public_key = Some(key);
        self
    }
}

/// Configuration for connector mode (ZTNA)
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    /// Broker's UDP endpoint (data plane)
    pub broker_endpoint: SocketAddr,

    /// Broker's control plane TCP address
    pub broker_control: SocketAddr,

    /// Broker's X25519 public key
    pub broker_public_key: [u8; 32],

    /// Broker's ML-KEM-768 public key (for hybrid/pq-only modes)
    pub broker_pq_public_key: Option<Vec<u8>>,

    /// Broker's ML-DSA-65 public key (for pq-only mode)
    pub broker_mldsa_public_key: Option<Vec<u8>>,

    /// CIDRs this connector exposes to the Broker
    pub advertised_routes: Vec<(IpAddr, u8)>,

    /// Human-readable service name
    pub service_name: String,

    /// Heartbeat interval for control plane
    pub heartbeat_interval: Duration,

    /// Pre-shared enrollment token (for initial registration)
    pub auth_token: Option<String>,
}

impl Default for ConnectorConfig {
    fn default() -> Self {
        Self {
            broker_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51820),
            broker_control: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51821),
            broker_public_key: [0u8; 32],
            broker_pq_public_key: None,
            broker_mldsa_public_key: None,
            advertised_routes: Vec::new(),
            service_name: "default".to_string(),
            heartbeat_interval: Duration::from_secs(30),
            auth_token: None,
        }
    }
}

impl TunnelConfig {
    /// Create a new tunnel config
    pub fn new(device_name: &str, private_key: [u8; 32]) -> Self {
        Self {
            device_name: device_name.to_string(),
            private_key,
            ..Default::default()
        }
    }

    /// Set the listen address
    pub fn with_listen_addr(mut self, addr: SocketAddr) -> Self {
        self.listen_addr = addr;
        self
    }

    /// Set the tunnel address
    pub fn with_address(mut self, addr: IpAddr, prefix: u8) -> Self {
        self.address = addr;
        self.netmask = prefix;
        self
    }

    /// Set MTU
    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set operating mode
    pub fn with_mode(mut self, mode: OperatingMode) -> Self {
        self.mode = mode;
        self
    }

    /// Route between peers and to other networks (TUN-17)
    pub fn with_forwarding(mut self, forwarding: bool) -> Self {
        self.forwarding = forwarding;
        self
    }

    /// Add a peer
    pub fn with_peer(mut self, peer: PeerConfig) -> Self {
        self.peers.push(peer);
        self
    }

    /// Set PQ private key
    pub fn with_pq_private_key(mut self, key: Vec<u8>) -> Self {
        self.pq_private_key = Some(key);
        self
    }

    /// Set ML-DSA private key (for pq-only mode)
    pub fn with_mldsa_private_key(mut self, key: Vec<u8>) -> Self {
        self.mldsa_private_key = Some(key);
        self
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), String> {
        // Check private key is not all zeros
        if self.private_key.iter().all(|&b| b == 0) {
            return Err("Private key is all zeros".into());
        }

        // Check MTU is reasonable
        if self.mtu < 576 || self.mtu > 9000 {
            return Err(format!("MTU {} is out of range (576-9000)", self.mtu));
        }

        // Check PQ key if hybrid mode
        if self.mode.uses_pq_kex() && self.pq_private_key.is_none() {
            return Err("PQ private key required for hybrid/pq-only mode".into());
        }

        // Check ML-DSA key if pq-only mode
        if self.mode.uses_pq_auth() {
            match self.mldsa_private_key {
                None => {
                    return Err(format!(
                        "ML-DSA private key required for pq-only mode ({})",
                        dybervpn_protocol::types::PQ_ONLY_DEFAULT_HINT
                    ))
                }
                Some(ref key)
                    if key.len() != dybervpn_protocol::types::mldsa65::SECRET_KEY_SIZE =>
                {
                    return Err(format!(
                        "ML-DSA private key has wrong size: {} (expected {})",
                        key.len(),
                        dybervpn_protocol::types::mldsa65::SECRET_KEY_SIZE
                    ));
                }
                Some(_) => {}
            }
        }

        // Keys published in the project's git history (CICD-5).
        crate::leaked_keys::check_private_keys(
            &self.private_key,
            self.pq_private_key.as_deref(),
            self.mldsa_private_key.as_deref(),
        )?;
        if let Some(ref connector) = self.connector {
            crate::leaked_keys::check_peer_keys(
                "connector broker",
                &connector.broker_public_key,
                connector.broker_pq_public_key.as_deref(),
                connector.broker_mldsa_public_key.as_deref(),
            )?;
        }

        self.validate_peers()
    }

    /// Validate the peer list against the interface settings.
    ///
    /// Used at startup and for every config reload, so a reload cannot
    /// install a peer set the daemon would refuse at startup.
    pub fn validate_peers(&self) -> Result<(), String> {
        let mut seen = std::collections::HashSet::new();
        for (i, peer) in self.peers.iter().enumerate() {
            if peer.public_key.iter().all(|&b| b == 0) {
                return Err(format!("Peer {} has all-zero public key", i));
            }

            if !seen.insert(peer.public_key) {
                return Err(format!(
                    "Peer {} duplicates the public key of an earlier peer",
                    i
                ));
            }

            if self.mode.uses_pq_kex() && peer.pq_public_key.is_none() {
                return Err(format!(
                    "Peer {} requires PQ public key for hybrid/pq-only mode",
                    i
                ));
            }

            if self.mode.uses_pq_auth() {
                match peer.mldsa_public_key {
                    None => {
                        return Err(format!(
                            "Peer {} requires ML-DSA public key for pq-only mode ({})",
                            i,
                            dybervpn_protocol::types::PQ_ONLY_DEFAULT_HINT
                        ));
                    }
                    Some(ref key)
                        if key.len() != dybervpn_protocol::types::mldsa65::PUBLIC_KEY_SIZE =>
                    {
                        return Err(format!(
                            "Peer {} ML-DSA public key has wrong size: {} (expected {})",
                            i,
                            key.len(),
                            dybervpn_protocol::types::mldsa65::PUBLIC_KEY_SIZE
                        ));
                    }
                    Some(_) => {}
                }
            }

            for (ip, prefix) in &peer.allowed_ips {
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if *prefix > max {
                    return Err(format!(
                        "Peer {} has invalid allowed IP {}/{} (prefix longer than {})",
                        i, ip, prefix, max
                    ));
                }
            }

            // Keys published in the project's git history (CICD-5).
            let role = match peer.name {
                Some(ref name) => format!("peer {} ({})", i, name),
                None => format!("peer {}", i),
            };
            crate::leaked_keys::check_peer_keys(
                &role,
                &peer.public_key,
                peer.pq_public_key.as_deref(),
                peer.mldsa_public_key.as_deref(),
            )?;
        }

        Ok(())
    }
}

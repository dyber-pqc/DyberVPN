//! Broker configuration

use crate::error::{BrokerError, BrokerResult};
use dybervpn_protocol::OperatingMode;
use dybervpn_tunnel::revocation::SecurityConfig;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// Default cap on concurrently registered Connectors (counted separately from
/// `max_clients`, security audit BRK-1).
pub const DEFAULT_MAX_CONNECTORS: usize = 100;

/// Maximum length of a connector `service_name`.
pub const MAX_SERVICE_NAME_LEN: usize = 64;

/// The Broker's operating mode when the config does not set `mode`:
/// pq-only since DyberVPN 0.4, so every handshake and connector registration
/// is authenticated with ML-DSA-65 unless the operator explicitly chooses
/// `mode = "hybrid"` (or `"classic"`).
pub const DEFAULT_MODE: OperatingMode = OperatingMode::PqOnly;

/// Default `key_max_age_hours`: 720 hours (30 days), the same limit and the
/// same setting name as the daemon's `[security] key_max_age_hours`.
pub const DEFAULT_KEY_MAX_AGE_HOURS: u64 = 720;

/// How many offending keys a config error lists before summarizing.
const MAX_LISTED_KEYS: usize = 5;

/// Configuration for the ZTNA Broker
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// UDP listen address for data plane (default: 0.0.0.0:51820)
    pub listen_udp: SocketAddr,

    /// TCP listen address for control plane (default: 0.0.0.0:51821)
    pub listen_control: SocketAddr,

    /// Broker's X25519 private key
    pub private_key: [u8; 32],

    /// Broker's ML-DSA-65 private key (required in pq-only mode: it signs the
    /// broker's handshake responses)
    pub mldsa_private_key: Option<Vec<u8>>,

    /// Operating mode (default [`DEFAULT_MODE`], pq-only). The broker only
    /// accepts the handshake message types of this mode (1/2 classic, 5/6
    /// hybrid, 7/8 pq-only) — there is no downgrade path. pq-only needs the
    /// broker's `mldsa_private_key` and an ML-DSA public key for every
    /// authorized client and connector.
    pub mode: OperatingMode,

    /// Path to access control policy file
    pub policy_file: Option<PathBuf>,

    /// Path to CRL file. The CLI loads it into the revocation engine it
    /// passes to [`crate::broker::Broker::set_revocation`] (see
    /// [`BrokerConfig::revocation_config`]).
    pub crl_file: Option<PathBuf>,

    /// Maximum age of a peer's static key in hours; 0 disables the limit
    /// (default [`DEFAULT_KEY_MAX_AGE_HOURS`]). Same name and meaning as the
    /// daemon's `[security] key_max_age_hours`: a key's age counts from the
    /// first time the broker admitted it (client handshake or connector
    /// registration), that time is persisted, and an older key is refused
    /// and its live session dropped, exactly like a revoked one.
    pub key_max_age_hours: u64,

    /// Path to audit log directory
    pub audit_dir: Option<PathBuf>,

    /// Maximum number of concurrent **clients**. Connectors are counted
    /// against `max_connectors` instead.
    pub max_clients: usize,

    /// Maximum number of concurrently registered connectors.
    pub max_connectors: usize,

    /// Session timeout (idle peers are removed)
    pub session_timeout: Duration,

    /// Heartbeat timeout for connectors (remove if no heartbeat)
    pub heartbeat_timeout: Duration,

    /// Allowlist of connectors permitted to register (fail-closed).
    ///
    /// If empty, no connector may register — the Broker refuses all connector
    /// registrations until at least one authorized connector is configured.
    /// This closes the pre-auth registration bypass (security audit C3/C4).
    pub authorized_connectors: Vec<AuthorizedConnector>,

    /// Allowlist of client X25519 public keys permitted to establish a tunnel.
    ///
    /// Fail-closed (security audit BRK-1): if this list *and*
    /// `authorized_client_entries` are both empty, the Broker refuses to start
    /// unless `allow_any_client` is explicitly set.
    pub authorized_clients: Vec<[u8; 32]>,

    /// Detailed client allowlist entries (`[[broker.authorized_client]]`).
    /// Every key listed here is authorized exactly like `authorized_clients`;
    /// the entry additionally carries the client's ML-DSA public key
    /// (required in pq-only mode) and optional source-address restrictions.
    pub authorized_client_entries: Vec<AuthorizedClient>,

    /// Explicit opt-out of the client allowlist: accept *any* non-revoked
    /// client key. Default `false` (fail-closed).
    pub allow_any_client: bool,

    /// Explicit opt-out of policy enforcement: if no access-control policy is
    /// configured, forward all traffic. Default `false` — without a policy and
    /// without this flag the Broker refuses to start and drops all traffic.
    pub allow_all_traffic: bool,
}

/// A connector explicitly authorized to register with the Broker.
///
/// Registration is gated on this allowlist: the registering X25519 key must
/// match an entry, its advertised routes must be covered by `allowed_routes`,
/// and — when `mldsa_public_key` is present (required in pq-only mode) — its
/// ML-DSA registration signature must verify.
#[derive(Debug, Clone)]
pub struct AuthorizedConnector {
    /// Connector's X25519 public key
    pub public_key: [u8; 32],
    /// Connector's ML-DSA-65 public key (used to verify the registration
    /// signature). Required in pq-only mode; recommended otherwise.
    pub mldsa_public_key: Option<Vec<u8>>,
    /// CIDRs this connector may advertise. An advertised route is accepted only
    /// if it is equal to or more specific than one of these.
    pub allowed_routes: Vec<(IpAddr, u8)>,
}

/// A client explicitly authorized to connect, with optional per-client
/// parameters.
#[derive(Debug, Clone)]
pub struct AuthorizedClient {
    /// Client's X25519 public key
    pub public_key: [u8; 32],
    /// Client's ML-DSA-65 public key. Required for the client to complete a
    /// pq-only (type 7/8) handshake; ignored in other modes.
    pub mldsa_public_key: Option<Vec<u8>>,
    /// Tunnel source prefixes this client may use. When non-empty, a decrypted
    /// packet from this client whose source IP is outside every prefix is
    /// dropped (anti-spoofing, security audit BRK-4). When empty, any source
    /// address may be bound (first-come, capped per client).
    pub allowed_ips: Vec<(IpAddr, u8)>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            listen_udp: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51820),
            listen_control: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51821),
            private_key: [0u8; 32],
            mldsa_private_key: None,
            mode: DEFAULT_MODE,
            policy_file: None,
            crl_file: None,
            key_max_age_hours: DEFAULT_KEY_MAX_AGE_HOURS,
            audit_dir: None,
            max_clients: 1000,
            max_connectors: DEFAULT_MAX_CONNECTORS,
            session_timeout: Duration::from_secs(300),
            heartbeat_timeout: Duration::from_secs(120),
            authorized_connectors: Vec::new(),
            authorized_clients: Vec::new(),
            authorized_client_entries: Vec::new(),
            allow_any_client: false,
            allow_all_traffic: false,
        }
    }
}

impl BrokerConfig {
    /// Full fail-closed startup validation (security audit BRK-1).
    ///
    /// Callers that build the Broker from a config file (the CLI) should call
    /// this before constructing any subsystem. It checks:
    /// - a client allowlist is configured, or `allow_any_client` is set;
    /// - an access-control policy file is configured, or `allow_all_traffic`
    ///   is set;
    /// - the keys required by the operating mode are present and parse.
    ///
    /// [`crate::broker::Broker::new`] re-checks the client and key parts, and
    /// [`crate::broker::Broker::run`] refuses to start with a disabled policy
    /// engine unless `allow_all_traffic` is set.
    pub fn validate(&self) -> BrokerResult<()> {
        self.validate_client_access()?;
        self.validate_policy_presence()?;
        self.validate_mode_keys()?;
        Ok(())
    }

    /// Fail closed unless a client allowlist is configured or the operator
    /// explicitly opted into accepting any client.
    pub fn validate_client_access(&self) -> BrokerResult<()> {
        if self.allow_any_client {
            tracing::warn!(
                "allow_any_client = true — the Broker accepts ANY non-revoked client key \
                 (open relay for authenticated WireGuard keys)"
            );
            return Ok(());
        }
        if self.authorized_clients.is_empty() && self.authorized_client_entries.is_empty() {
            return Err(BrokerError::Config(
                "no authorized clients configured: set `authorized_clients` or \
                 `[[broker.authorized_client]]`, or explicitly set `allow_any_client = true`"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Fail closed unless an access-control policy is configured or the
    /// operator explicitly opted into forwarding all traffic.
    pub fn validate_policy_presence(&self) -> BrokerResult<()> {
        if self.policy_file.is_none() && !self.allow_all_traffic {
            return Err(BrokerError::Config(
                "no access-control policy configured: set `policy_file`, or explicitly set \
                 `allow_all_traffic = true`"
                    .into(),
            ));
        }
        if self.policy_file.is_none() {
            tracing::warn!(
                "allow_all_traffic = true and no policy_file — the Broker forwards ALL traffic \
                 between authenticated peers"
            );
        }
        Ok(())
    }

    /// Check that the keys the operating mode needs are present and parse.
    ///
    /// pq-only mode (the default) authenticates every handshake and connector
    /// registration with ML-DSA-65, so it needs the broker's
    /// `mldsa_private_key` and an `mldsa_public_key` for every listed client
    /// and connector. A pq-only config without them is an error that tells
    /// the operator to add the keys or to set `mode = "hybrid"` explicitly.
    pub fn validate_mode_keys(&self) -> BrokerResult<()> {
        for c in &self.authorized_client_entries {
            if let Some(ref pk) = c.mldsa_public_key {
                dybervpn_protocol::MlDsaPublicKey::from_bytes(pk).map_err(|e| {
                    BrokerError::Config(format!(
                        "authorized_client {} has an invalid mldsa_public_key: {}",
                        hex::encode(&c.public_key[..4]),
                        e
                    ))
                })?;
            }
        }
        for c in &self.authorized_connectors {
            if let Some(ref pk) = c.mldsa_public_key {
                dybervpn_protocol::MlDsaPublicKey::from_bytes(pk).map_err(|e| {
                    BrokerError::Config(format!(
                        "authorized_connector {} has an invalid mldsa_public_key: {}",
                        hex::encode(&c.public_key[..4]),
                        e
                    ))
                })?;
            }
        }

        if !self.mode.uses_pq_auth() {
            for c in &self.authorized_connectors {
                if c.mldsa_public_key.is_none() {
                    tracing::warn!(
                        "authorized_connector {} has no mldsa_public_key: its control-plane \
                         registration is only allowlisted, not authenticated",
                        hex::encode(&c.public_key[..4])
                    );
                }
            }
            return Ok(());
        }

        let mut missing = Vec::new();
        match self.mldsa_private_key {
            None => missing.push("the broker's `mldsa_private_key`".to_string()),
            Some(ref sk) => {
                boringtun::noise::MlDsaKeyPair::from_secret_key_bytes(sk).map_err(|e| {
                    BrokerError::Config(format!("invalid mldsa_private_key: {}", e))
                })?;
            }
        }
        let clients: Vec<[u8; 32]> = self
            .authorized_client_entries
            .iter()
            .filter(|c| c.mldsa_public_key.is_none())
            .map(|c| c.public_key)
            .collect();
        if !clients.is_empty() {
            missing.push(format!(
                "`mldsa_public_key` for [[broker.authorized_client]] {}",
                list_keys(&clients)
            ));
        }
        let connectors: Vec<[u8; 32]> = self
            .authorized_connectors
            .iter()
            .filter(|c| c.mldsa_public_key.is_none())
            .map(|c| c.public_key)
            .collect();
        if !connectors.is_empty() {
            missing.push(format!(
                "`mldsa_public_key` for [[broker.authorized_connector]] {}",
                list_keys(&connectors)
            ));
        }
        if !self.authorized_clients.is_empty() {
            missing.push(format!(
                "ML-DSA public keys for the {} key(s) in `authorized_clients` (that list cannot \
                 carry them: use [[broker.authorized_client]] entries with `mldsa_public_key`)",
                self.authorized_clients.len()
            ));
        }
        if !missing.is_empty() {
            return Err(BrokerError::Config(format!(
                "pq-only mode (the default since DyberVPN 0.4) authenticates every handshake \
                 and connector registration with ML-DSA-65, but this config is missing {}. Add \
                 the ML-DSA keys, or set `mode = \"hybrid\"` under [broker] explicitly to run \
                 without post-quantum authentication.",
                missing.join("; ")
            )));
        }
        if self.allow_any_client {
            tracing::warn!(
                "pq-only mode with allow_any_client = true: only clients listed in \
                 [[broker.authorized_client]] with an mldsa_public_key can connect"
            );
        }
        Ok(())
    }

    /// The revocation-engine settings this config implies: the CRL file and
    /// the key-age limit. The CLI builds the broker's
    /// [`RevocationEngine`](dybervpn_tunnel::revocation::RevocationEngine)
    /// from it.
    pub fn revocation_config(&self) -> SecurityConfig {
        SecurityConfig {
            crl_path: self
                .crl_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            key_max_age_hours: self.key_max_age_hours,
            ..SecurityConfig::default()
        }
    }

    /// Build a runtime config from a parsed `[broker]` section, decoding and
    /// validating every key and address. Invalid base64 / key lengths are
    /// errors (never silently ignored).
    ///
    /// This does **not** call [`BrokerConfig::validate`]; callers should do so
    /// afterwards.
    pub fn from_section(section: &BrokerSection) -> BrokerResult<Self> {
        let private_key = decode_key32(&section.private_key, "private_key")?;
        if section.legacy_pq_private_key.is_some() {
            tracing::warn!(
                "{}: [broker] pq_private_key",
                dybervpn_protocol::config::UNUSED_MLKEM_KEYS_WARNING
            );
        }

        let listen_udp: SocketAddr = section
            .listen_udp
            .parse()
            .map_err(|e| BrokerError::Config(format!("invalid listen_udp: {}", e)))?;
        let listen_control: SocketAddr = section
            .listen_control
            .parse()
            .map_err(|e| BrokerError::Config(format!("invalid listen_control: {}", e)))?;

        let decode_opt = |v: &Option<String>, what: &str| -> BrokerResult<Option<Vec<u8>>> {
            match v {
                Some(s) => dybervpn_protocol::b64::decode(s)
                    .map(Some)
                    .map_err(|_| BrokerError::Config(format!("{} is not valid base64", what))),
                None => Ok(None),
            }
        };

        let authorized_connectors = section
            .authorized_connector
            .iter()
            .map(|c| c.resolve())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                BrokerError::Config(format!("invalid [[authorized_connector]] entry: {}", e))
            })?;

        let authorized_clients = resolve_authorized_clients(&section.authorized_clients)
            .map_err(|e| BrokerError::Config(format!("invalid authorized_clients entry: {}", e)))?;

        let authorized_client_entries = section
            .authorized_client
            .iter()
            .map(|c| c.resolve())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                BrokerError::Config(format!("invalid [[authorized_client]] entry: {}", e))
            })?;

        Ok(Self {
            listen_udp,
            listen_control,
            private_key,
            mldsa_private_key: decode_opt(&section.mldsa_private_key, "mldsa_private_key")?,
            mode: section.mode,
            policy_file: section.policy_file.as_ref().map(PathBuf::from),
            crl_file: section.crl_file.as_ref().map(PathBuf::from),
            key_max_age_hours: section.key_max_age_hours,
            audit_dir: section.audit_dir.as_ref().map(PathBuf::from),
            max_clients: section.max_clients,
            max_connectors: section.max_connectors,
            session_timeout: Duration::from_secs(section.session_timeout),
            heartbeat_timeout: Duration::from_secs(section.heartbeat_timeout),
            authorized_connectors,
            authorized_clients,
            authorized_client_entries,
            allow_any_client: section.allow_any_client,
            allow_all_traffic: section.allow_all_traffic,
        })
    }
}

/// Short fingerprints of up to [`MAX_LISTED_KEYS`] keys, for config errors.
fn list_keys(keys: &[[u8; 32]]) -> String {
    let mut out: Vec<String> = keys
        .iter()
        .take(MAX_LISTED_KEYS)
        .map(|k| hex::encode(&k[..4]))
        .collect();
    if keys.len() > MAX_LISTED_KEYS {
        out.push(format!("and {} more", keys.len() - MAX_LISTED_KEYS));
    }
    out.join(", ")
}

fn decode_key32(s: &str, what: &str) -> BrokerResult<[u8; 32]> {
    let bytes = dybervpn_protocol::b64::decode(s)
        .map_err(|_| BrokerError::Config(format!("{} is not valid base64", what)))?;
    if bytes.len() != 32 {
        return Err(BrokerError::Config(format!(
            "{} must be 32 bytes, got {}",
            what,
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Validate a connector-supplied `service_name`: `[A-Za-z0-9._-]{1,64}`
/// (security audit BRK-9). The name is attacker-influenced (chosen by the
/// connector), so it is restricted to a safe charset before it is logged,
/// audited or used as a (namespaced) policy identity.
pub fn validate_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Parse a CIDR string like "10.1.0.0/16", validating the prefix length.
///
/// Rejects prefixes greater than 32 (IPv4) / 128 (IPv6), which would otherwise
/// cause shift overflow and let a connector advertise a malformed route
/// (security audit C4/M6).
pub(crate) fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR: {}", s))?;
    let ip: IpAddr = ip_str.parse().map_err(|e| format!("invalid IP: {}", e))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| format!("invalid prefix: {}", e))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("prefix /{} exceeds maximum /{}", prefix, max));
    }
    Ok((ip, prefix))
}

/// Returns true if `ip` falls within the network `net/prefix`.
pub(crate) fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = !0u32 << (32 - prefix);
            (u32::from_be_bytes(net.octets()) & mask) == (u32::from_be_bytes(ip.octets()) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = !0u128 << (128 - prefix);
            (u128::from_be_bytes(net.octets()) & mask) == (u128::from_be_bytes(ip.octets()) & mask)
        }
        _ => false,
    }
}

/// Returns true if `ip` is inside any of the given prefixes.
pub(crate) fn ip_in_any(prefixes: &[(IpAddr, u8)], ip: IpAddr) -> bool {
    prefixes
        .iter()
        .any(|&(net, prefix)| cidr_contains(net, prefix, ip))
}

impl AuthorizedConnectorFile {
    /// Resolve a config-file entry into a runtime [`AuthorizedConnector`],
    /// decoding keys and validating CIDRs.
    pub fn resolve(&self) -> Result<AuthorizedConnector, String> {
        let pk_bytes = dybervpn_protocol::b64::decode(&self.public_key)
            .map_err(|_| "authorized_connector.public_key is not valid base64".to_string())?;
        if pk_bytes.len() != 32 {
            return Err(format!(
                "authorized_connector.public_key must be 32 bytes, got {}",
                pk_bytes.len()
            ));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&pk_bytes);

        let mldsa_public_key = match &self.mldsa_public_key {
            Some(s) => Some(dybervpn_protocol::b64::decode(s).map_err(|_| {
                "authorized_connector.mldsa_public_key is not valid base64".to_string()
            })?),
            None => None,
        };

        let mut allowed_routes = Vec::with_capacity(self.allowed_routes.len());
        for r in &self.allowed_routes {
            allowed_routes.push(parse_cidr(r)?);
        }

        Ok(AuthorizedConnector {
            public_key,
            mldsa_public_key,
            allowed_routes,
        })
    }
}

impl AuthorizedClientFile {
    /// Resolve a config-file entry into a runtime [`AuthorizedClient`].
    pub fn resolve(&self) -> Result<AuthorizedClient, String> {
        let pk_bytes = dybervpn_protocol::b64::decode(&self.public_key)
            .map_err(|_| "authorized_client.public_key is not valid base64".to_string())?;
        if pk_bytes.len() != 32 {
            return Err(format!(
                "authorized_client.public_key must be 32 bytes, got {}",
                pk_bytes.len()
            ));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&pk_bytes);

        let mldsa_public_key = match &self.mldsa_public_key {
            Some(s) => Some(dybervpn_protocol::b64::decode(s).map_err(|_| {
                "authorized_client.mldsa_public_key is not valid base64".to_string()
            })?),
            None => None,
        };

        let mut allowed_ips = Vec::with_capacity(self.allowed_ips.len());
        for r in &self.allowed_ips {
            allowed_ips.push(parse_cidr(r)?);
        }

        Ok(AuthorizedClient {
            public_key,
            mldsa_public_key,
            allowed_ips,
        })
    }
}

/// TOML-deserializable broker configuration file format
#[derive(Debug, Clone, Deserialize)]
pub struct BrokerConfigFile {
    pub broker: BrokerSection,
}

/// The `[broker]` section of the config file
#[derive(Debug, Clone, Deserialize)]
pub struct BrokerSection {
    /// UDP listen address (default: "0.0.0.0:51820")
    #[serde(default = "default_udp_listen")]
    pub listen_udp: String,

    /// TCP listen address for control plane (default: "0.0.0.0:51821")
    #[serde(default = "default_control_listen")]
    pub listen_control: String,

    /// X25519 private key (base64)
    pub private_key: String,

    /// A DyberVPN 0.3 `pq_private_key` (static ML-KEM key). Unused and
    /// ignored: ML-KEM keys are generated per handshake (audit CRYPTO-9).
    /// Only its presence is kept, for the warning in
    /// [`BrokerConfig::from_section`].
    #[serde(default, rename = "pq_private_key")]
    pub legacy_pq_private_key: Option<serde::de::IgnoredAny>,

    /// ML-DSA-65 private key (base64; required in pq-only mode)
    #[serde(default)]
    pub mldsa_private_key: Option<String>,

    /// Operating mode: "pqonly" (the default since DyberVPN 0.4), "hybrid"
    /// or "classic". pq-only needs ML-DSA keys for the broker and for every
    /// listed client and connector.
    #[serde(default = "default_mode")]
    pub mode: OperatingMode,

    /// Path to policy file
    #[serde(default)]
    pub policy_file: Option<String>,

    /// Path to CRL file
    #[serde(default)]
    pub crl_file: Option<String>,

    /// Maximum age of a peer's static key in hours, 0 = no limit (default:
    /// 720). Same setting as the daemon's `[security] key_max_age_hours`.
    #[serde(default = "default_key_max_age_hours")]
    pub key_max_age_hours: u64,

    /// Path to audit log directory
    #[serde(default)]
    pub audit_dir: Option<String>,

    /// Max clients (default: 1000). Connectors do not count against this.
    #[serde(default = "default_max_clients")]
    pub max_clients: usize,

    /// Max registered connectors (default: 100).
    #[serde(default = "default_max_connectors")]
    pub max_connectors: usize,

    /// Session timeout in seconds (default: 300)
    #[serde(default = "default_session_timeout")]
    pub session_timeout: u64,

    /// Heartbeat timeout in seconds (default: 120)
    #[serde(default = "default_heartbeat_timeout")]
    pub heartbeat_timeout: u64,

    /// Allowlist of connectors permitted to register (`[[authorized_connector]]`).
    /// Registration is fail-closed: if this list is empty, no connector may
    /// register.
    #[serde(default)]
    pub authorized_connector: Vec<AuthorizedConnectorFile>,

    /// Allowlist of client X25519 public keys (base64). Fail-closed: if this
    /// and `authorized_client` are empty, the broker refuses to start unless
    /// `allow_any_client = true`.
    #[serde(default)]
    pub authorized_clients: Vec<String>,

    /// Detailed client allowlist entries (`[[broker.authorized_client]]`),
    /// carrying an optional ML-DSA public key (needed in pq-only mode) and
    /// optional allowed tunnel source prefixes.
    #[serde(default)]
    pub authorized_client: Vec<AuthorizedClientFile>,

    /// Explicitly accept any non-revoked client key (default: false).
    #[serde(default)]
    pub allow_any_client: bool,

    /// Explicitly forward all traffic when no policy is configured
    /// (default: false).
    #[serde(default)]
    pub allow_all_traffic: bool,
}

/// Decode a list of base64 X25519 public keys into 32-byte arrays.
pub fn resolve_authorized_clients(keys: &[String]) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let bytes = dybervpn_protocol::b64::decode(k)
            .map_err(|_| "authorized_clients entry is not valid base64".to_string())?;
        if bytes.len() != 32 {
            return Err(format!(
                "authorized_clients entry must be 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        out.push(arr);
    }
    Ok(out)
}

/// A `[[authorized_connector]]` entry in the broker config file.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizedConnectorFile {
    /// Connector's X25519 public key (base64)
    pub public_key: String,

    /// Connector's ML-DSA-65 public key (base64, optional). Required in
    /// pq-only mode to verify the registration signature.
    #[serde(default)]
    pub mldsa_public_key: Option<String>,

    /// CIDRs this connector is permitted to advertise.
    #[serde(default)]
    pub allowed_routes: Vec<String>,
}

/// A `[[authorized_client]]` entry in the broker config file.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizedClientFile {
    /// Client's X25519 public key (base64)
    pub public_key: String,

    /// Client's ML-DSA-65 public key (base64). Required for pq-only mode.
    #[serde(default)]
    pub mldsa_public_key: Option<String>,

    /// Tunnel source prefixes (CIDR) this client may send from.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

fn default_mode() -> OperatingMode {
    DEFAULT_MODE
}
fn default_key_max_age_hours() -> u64 {
    DEFAULT_KEY_MAX_AGE_HOURS
}
fn default_udp_listen() -> String {
    "0.0.0.0:51820".to_string()
}
fn default_control_listen() -> String {
    "0.0.0.0:51821".to_string()
}
fn default_max_clients() -> usize {
    1000
}
fn default_max_connectors() -> usize {
    DEFAULT_MAX_CONNECTORS
}
fn default_session_timeout() -> u64 {
    300
}
fn default_heartbeat_timeout() -> u64 {
    120
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn parse_cidr_rejects_out_of_range_prefix() {
        // Security audit C4/M6: prefixes beyond the address width must be
        // rejected rather than causing shift overflow / malformed routes.
        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("10.0.0.0/40").is_err());
        assert!(parse_cidr("::/129").is_err());
        assert!(parse_cidr("10.0.0.0/24").is_ok());
        assert!(parse_cidr("::/0").is_ok());
        assert!(parse_cidr("not-a-cidr").is_err());
    }

    #[test]
    fn resolve_authorized_clients_validates_keys() {
        let good = dybervpn_protocol::b64::encode([7u8; 32]);
        assert_eq!(
            resolve_authorized_clients(&[good]).unwrap(),
            vec![[7u8; 32]]
        );
        // Wrong length and bad base64 are rejected.
        assert!(resolve_authorized_clients(&[dybervpn_protocol::b64::encode([7u8; 16])]).is_err());
        assert!(resolve_authorized_clients(&["not base64!!".to_string()]).is_err());
        // Empty list resolves fine (validation of emptiness is separate).
        assert!(resolve_authorized_clients(&[]).unwrap().is_empty());
    }

    #[test]
    fn cidr_contains_matches_subnets() {
        let net = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0));
        assert!(cidr_contains(
            net,
            16,
            IpAddr::V4(Ipv4Addr::new(10, 1, 5, 9))
        ));
        assert!(!cidr_contains(
            net,
            16,
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))
        ));
        // prefix 0 matches everything
        assert!(cidr_contains(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
        ));
    }

    /// BRK-9: connector service names are restricted to `[A-Za-z0-9._-]{1,64}`.
    #[test]
    fn service_name_validation() {
        assert!(validate_service_name("db-primary.internal_1"));
        assert!(validate_service_name(&"a".repeat(64)));
        assert!(!validate_service_name(""));
        assert!(!validate_service_name(&"a".repeat(65)));
        assert!(!validate_service_name("connector:db"));
        assert!(!validate_service_name("has space"));
        assert!(!validate_service_name("new\nline"));
        assert!(!validate_service_name("ünicode"));
    }

    /// BRK-1: the broker config is fail-closed — no client allowlist and no
    /// policy are errors unless explicitly opted out of.
    #[test]
    fn validate_is_fail_closed() {
        let cfg = BrokerConfig {
            mode: OperatingMode::Classic,
            ..BrokerConfig::default()
        };
        assert!(!cfg.allow_any_client && !cfg.allow_all_traffic);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("allow_any_client"), "{}", err);

        // Allowlisted client but no policy → still an error.
        let cfg = BrokerConfig {
            authorized_clients: vec![[1u8; 32]],
            ..cfg
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("allow_all_traffic"), "{}", err);

        // Policy file configured → ok.
        let ok = BrokerConfig {
            policy_file: Some(PathBuf::from("/etc/dybervpn/policy.json")),
            ..cfg.clone()
        };
        ok.validate().unwrap();

        // Explicit opt-outs → ok.
        let opt_out = BrokerConfig {
            authorized_clients: Vec::new(),
            allow_any_client: true,
            allow_all_traffic: true,
            ..cfg
        };
        opt_out.validate().unwrap();

        // An [[authorized_client]] entry alone satisfies the allowlist.
        let entries = BrokerConfig {
            mode: OperatingMode::Classic,
            allow_all_traffic: true,
            authorized_client_entries: vec![AuthorizedClient {
                public_key: [2u8; 32],
                mldsa_public_key: None,
                allowed_ips: Vec::new(),
            }],
            ..BrokerConfig::default()
        };
        entries.validate().unwrap();
    }

    /// pq-only mode requires the broker's ML-DSA private key.
    #[test]
    fn validate_pq_only_requires_mldsa_key() {
        let cfg = BrokerConfig {
            mode: OperatingMode::PqOnly,
            allow_any_client: true,
            allow_all_traffic: true,
            ..BrokerConfig::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("mldsa_private_key"), "{}", err);

        let kp = boringtun::noise::MlDsaKeyPair::generate().unwrap();
        let cfg = BrokerConfig {
            mldsa_private_key: Some(kp.secret_key.as_bytes().to_vec()),
            ..cfg
        };
        cfg.validate().unwrap();
    }

    /// v0.4: the default mode is pq-only, and a config that ends up pq-only
    /// without the ML-DSA keys fails with a message naming what is missing
    /// and the explicit `mode = "hybrid"` way out.
    #[test]
    fn default_mode_is_pq_only_and_needs_mldsa_keys() {
        assert_eq!(BrokerConfig::default().mode, OperatingMode::PqOnly);
        let section: BrokerConfigFile = toml::from_str(
            "[broker]\nprivate_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n",
        )
        .unwrap();
        assert_eq!(section.broker.mode, OperatingMode::PqOnly);

        let open = BrokerConfig {
            allow_any_client: true,
            allow_all_traffic: true,
            ..BrokerConfig::default()
        };
        let err = open.validate().unwrap_err().to_string();
        assert!(err.contains("mldsa_private_key"), "{}", err);
        assert!(err.contains("mode = \"hybrid\""), "{}", err);

        // Explicit hybrid runs without ML-DSA keys.
        BrokerConfig {
            mode: OperatingMode::Hybrid,
            ..open
        }
        .validate()
        .unwrap();
    }

    /// pq-only also needs an ML-DSA public key for every listed client and
    /// connector; bare `authorized_clients` cannot carry one.
    #[test]
    fn pq_only_requires_mldsa_keys_for_listed_peers() {
        let broker_kp = boringtun::noise::MlDsaKeyPair::generate().unwrap();
        let peer_kp = boringtun::noise::MlDsaKeyPair::generate().unwrap();
        let peer_pk = peer_kp.public_key.as_bytes().to_vec();
        let base = BrokerConfig {
            mldsa_private_key: Some(broker_kp.secret_key.as_bytes().to_vec()),
            allow_all_traffic: true,
            ..BrokerConfig::default()
        };
        let client = |key: u8, mldsa: Option<Vec<u8>>| AuthorizedClient {
            public_key: [key; 32],
            mldsa_public_key: mldsa,
            allowed_ips: Vec::new(),
        };
        let connector = |key: u8, mldsa: Option<Vec<u8>>| AuthorizedConnector {
            public_key: [key; 32],
            mldsa_public_key: mldsa,
            allowed_routes: Vec::new(),
        };

        // Every listed peer has its key: ok.
        let good = BrokerConfig {
            authorized_client_entries: vec![client(1, Some(peer_pk.clone()))],
            authorized_connectors: vec![connector(2, Some(peer_pk.clone()))],
            ..base.clone()
        };
        good.validate().unwrap();

        // A client entry, a connector, a bare allowlist key without one.
        let bad = BrokerConfig {
            authorized_clients: vec![[5u8; 32]],
            authorized_client_entries: vec![client(1, Some(peer_pk.clone())), client(3, None)],
            authorized_connectors: vec![connector(4, None)],
            ..base.clone()
        };
        let err = bad.validate().unwrap_err().to_string();
        assert!(
            err.contains("[[broker.authorized_client]] 03030303"),
            "{}",
            err
        );
        assert!(
            err.contains("[[broker.authorized_connector]] 04040404"),
            "{}",
            err
        );
        assert!(err.contains("`authorized_clients`"), "{}", err);
        assert!(!err.contains("01010101"), "{}", err);
        assert!(err.contains("mode = \"hybrid\""), "{}", err);

        // The same peers are fine in an explicit hybrid config.
        BrokerConfig {
            mode: OperatingMode::Hybrid,
            mldsa_private_key: None,
            ..bad
        }
        .validate()
        .unwrap();

        // An invalid ML-DSA public key is an error in every mode.
        let invalid = BrokerConfig {
            mode: OperatingMode::Classic,
            allow_any_client: true,
            authorized_connectors: vec![connector(6, Some(vec![0u8; 7]))],
            ..base
        };
        let err = invalid.validate().unwrap_err().to_string();
        assert!(err.contains("invalid mldsa_public_key"), "{}", err);
    }

    /// `key_max_age_hours` has the daemon's name, default (720) and meaning
    /// (0 = no limit), and reaches the revocation engine settings.
    #[test]
    fn key_max_age_hours_setting() {
        assert_eq!(BrokerConfig::default().key_max_age_hours, 720);
        assert_eq!(
            DEFAULT_KEY_MAX_AGE_HOURS,
            SecurityConfig::default().key_max_age_hours
        );
        let file: BrokerConfigFile = toml::from_str(
            "[broker]\nprivate_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n\
             mode = \"classic\"\ncrl_file = \"/etc/dybervpn/crl.json\"\n\
             key_max_age_hours = 0\nallow_any_client = true\nallow_all_traffic = true\n",
        )
        .unwrap();
        assert_eq!(file.broker.key_max_age_hours, 0);
        let cfg = BrokerConfig::from_section(&file.broker).unwrap();
        assert_eq!(cfg.key_max_age_hours, 0);
        let rev = cfg.revocation_config();
        assert_eq!(rev.key_max_age_hours, 0);
        assert_eq!(rev.crl_path.as_deref(), Some("/etc/dybervpn/crl.json"));

        let cfg = BrokerConfig {
            key_max_age_hours: 24,
            crl_file: None,
            ..BrokerConfig::default()
        };
        let rev = cfg.revocation_config();
        assert_eq!(rev.key_max_age_hours, 24);
        assert_eq!(rev.crl_path, None);
    }

    /// CRYPTO-9: a DyberVPN 0.3 broker config with its unused static ML-KEM
    /// key (even a malformed one) still loads; the key is ignored.
    #[test]
    fn v0_3_pq_private_key_is_ignored() {
        let toml_str = format!(
            "[broker]\nprivate_key = \"{}\"\npq_private_key = \"not a key\"\nmode = \"classic\"\n",
            dybervpn_protocol::b64::encode([9u8; 32]),
        );
        let file: BrokerConfigFile = toml::from_str(&toml_str).unwrap();
        assert!(file.broker.legacy_pq_private_key.is_some());
        let cfg = BrokerConfig::from_section(&file.broker).unwrap();
        assert_eq!(cfg.private_key, [9u8; 32]);

        let without = toml_str.replace("pq_private_key = \"not a key\"\n", "");
        let file: BrokerConfigFile = toml::from_str(&without).unwrap();
        assert!(file.broker.legacy_pq_private_key.is_none());
    }

    #[test]
    fn from_section_decodes_new_fields() {
        let toml_str = format!(
            r#"
[broker]
private_key = "{pk}"
mode = "classic"
policy_file = "/etc/dybervpn/policy.json"
max_clients = 10
max_connectors = 3
authorized_clients = ["{c1}"]

[[broker.authorized_client]]
public_key = "{c2}"
allowed_ips = ["10.200.0.2/32"]

[[broker.authorized_connector]]
public_key = "{k1}"
allowed_routes = ["10.1.0.0/16"]
"#,
            pk = dybervpn_protocol::b64::encode([9u8; 32]),
            c1 = dybervpn_protocol::b64::encode([1u8; 32]),
            c2 = dybervpn_protocol::b64::encode([2u8; 32]),
            k1 = dybervpn_protocol::b64::encode([3u8; 32]),
        );
        let file: BrokerConfigFile = toml::from_str(&toml_str).unwrap();
        assert!(!file.broker.allow_any_client);
        assert!(!file.broker.allow_all_traffic);
        let cfg = BrokerConfig::from_section(&file.broker).unwrap();
        assert_eq!(cfg.private_key, [9u8; 32]);
        assert_eq!(cfg.max_clients, 10);
        assert_eq!(cfg.max_connectors, 3);
        assert_eq!(cfg.authorized_clients, vec![[1u8; 32]]);
        assert_eq!(cfg.authorized_client_entries.len(), 1);
        assert_eq!(cfg.authorized_client_entries[0].public_key, [2u8; 32]);
        assert_eq!(
            cfg.authorized_client_entries[0].allowed_ips,
            vec![(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)), 32)]
        );
        assert_eq!(cfg.authorized_connectors.len(), 1);
        cfg.validate().unwrap();

        // Bad base64 in an optional key is an error, not silently ignored.
        let mut bad = file.broker.clone();
        bad.mldsa_private_key = Some("not base64!!".into());
        assert!(BrokerConfig::from_section(&bad).is_err());
    }
}

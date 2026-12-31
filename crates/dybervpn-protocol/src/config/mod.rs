//! Configuration parsing for DyberVPN
//!
//! Supports WireGuard-compatible configuration with PQ extensions.

use crate::types::OperatingMode;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

/// Warning logged when a config still holds the static ML-KEM keys that
/// DyberVPN 0.3 generated and required (audit CRYPTO-9).
pub const UNUSED_MLKEM_KEYS_WARNING: &str = "static ML-KEM keys are unused since DyberVPN v0.4 \
     (ML-KEM keys are ephemeral, generated for each handshake) and can be deleted from the config";

/// Top-level DyberVPN configuration
///
/// There are no static ML-KEM keys: hybrid and pq-only handshakes generate a
/// fresh ML-KEM-768 key pair every time. The `pq_private_key`,
/// `pq_public_key` and `broker_pq_public_key` entries of a DyberVPN 0.3
/// config are ignored; `dybervpn up`, `check`, `connect` and a reload log
/// one warning about them (see [`warn_unused_static_mlkem_keys`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Interface configuration
    pub interface: InterfaceConfig,

    /// Hardware acceleration settings (optional)
    #[serde(default)]
    pub hardware: HardwareConfig,

    /// Entropy source settings (optional)
    #[serde(default)]
    pub entropy: EntropyConfig,

    /// Enrollment API settings (optional, server only)
    #[serde(default)]
    pub enrollment: EnrollmentConfig,

    /// Security / key lifecycle settings (optional)
    #[serde(default)]
    pub security: SecurityConfig,

    /// Access control policy (optional, server only)
    #[serde(default)]
    pub access_control: AccessControlConfig,

    /// Audit logging (optional)
    #[serde(default)]
    pub audit: AuditLogConfig,

    /// Connector mode configuration (ZTNA, optional)
    #[serde(default)]
    pub connector: Option<ConnectorSection>,

    /// Peer configurations
    #[serde(default)]
    pub peer: Vec<PeerConfig>,

    /// Kill switch / DNS leak protection (optional, clients only)
    #[serde(default)]
    pub protection: ProtectionConfig,
}

/// Network protections a client tunnel turns on while it is up
/// (`[protection]`). Each can also be enabled with the matching `dybervpn up`
/// flag; the flag and the config key are OR'ed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionConfig {
    /// Block all traffic that does not go through the tunnel while it is up
    /// or reconnecting (and after a crash, until `dybervpn down`).
    #[serde(default)]
    pub kill_switch: bool,

    /// Use the `[interface] dns` servers as the system resolvers while the
    /// tunnel is up and block DNS (port 53) to any other server.
    #[serde(default)]
    pub dns_leak_protection: bool,

    /// With the kill switch, still allow traffic to and from local networks
    /// (RFC 1918, link-local, local multicast).
    #[serde(default)]
    pub allow_lan: bool,
}

/// Interface (local) configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceConfig {
    /// Classical WireGuard private key (base64)
    pub private_key: String,

    /// ML-DSA-65 signing private key (base64) - required for pq-only mode
    #[serde(default)]
    pub mldsa_private_key: Option<String>,

    /// UDP port to listen on (server only)
    #[serde(default)]
    pub listen_port: Option<u16>,

    /// VPN interface address (CIDR notation)
    pub address: String,

    /// Operating mode
    #[serde(default)]
    pub mode: OperatingMode,

    /// DNS servers (optional)
    #[serde(default)]
    pub dns: Vec<String>,

    /// MTU (optional, default 1420)
    #[serde(default = "default_mtu")]
    pub mtu: u16,

    /// Interface name (optional, default "dvpn0")
    #[serde(default = "default_interface_name")]
    pub name: String,

    /// Route traffic between clients, and from clients to other networks
    /// (server only; security audit TUN-17). Off by default since v0.4:
    /// clients then reach only this node's tunnel address, and the daemon
    /// leaves the host's IP-forwarding sysctl alone. When on, the daemon
    /// forwards client-to-client traffic and enables `net.ipv4.ip_forward`
    /// on Linux; restrict it with an `[access_control]` policy.
    #[serde(default)]
    pub forwarding: bool,
}

fn default_mtu() -> u16 {
    1420
}

fn default_interface_name() -> String {
    "dvpn0".to_string()
}

/// Returns true if `name` is an acceptable network interface name:
/// 1–15 characters of `[A-Za-z0-9_-]` (the Linux `IFNAMSIZ` limit).
///
/// The name ends up in PID-file paths, `ip`/`netsh` arguments and log
/// lines, so anything else (path separators, `..`, spaces, control
/// characters) is rejected (security audit BRK-16).
pub fn is_valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Hardware acceleration configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HardwareConfig {
    /// Backend selection: "auto", "software", "quac100"
    #[serde(default = "default_backend")]
    pub backend: String,

    /// QUAC 100 device path (auto-detected if "auto")
    #[serde(default)]
    pub device: Option<String>,
}

fn default_backend() -> String {
    "auto".to_string()
}

/// Entropy source configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EntropyConfig {
    /// Entropy source: "auto", "os", "qrng"
    #[serde(default = "default_entropy_source")]
    pub source: String,
}

fn default_entropy_source() -> String {
    "auto".to_string()
}

/// Enrollment API configuration (server only)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnrollmentConfig {
    /// Enable enrollment API
    #[serde(default)]
    pub enabled: bool,

    /// Listen address for enrollment API (default: 0.0.0.0:8443)
    #[serde(default = "default_enrollment_listen")]
    pub listen: String,

    /// Pre-shared enrollment token (required if enabled)
    #[serde(default)]
    pub token: Option<String>,

    /// Server endpoint (IP:port) for generated client configs
    #[serde(default)]
    pub server_endpoint: Option<String>,

    /// PEM certificate chain (server certificate first) for serving the
    /// enrollment API over HTTPS. Set together with `tls_key`.
    #[serde(default)]
    pub tls_cert: Option<String>,

    /// PEM private key (PKCS#8, PKCS#1 or SEC1) for `tls_cert`
    #[serde(default)]
    pub tls_key: Option<String>,

    /// Allow plaintext HTTP on a non-loopback `listen` address. Without TLS
    /// the daemon otherwise refuses to start: the token and the issued
    /// configs would cross the network in the clear. Same as
    /// `dybervpn up --insecure`.
    #[serde(default)]
    pub insecure: bool,
}

fn default_enrollment_listen() -> String {
    "0.0.0.0:8443".to_string()
}

/// Security / key lifecycle configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Path to CRL (revoked keys) JSON file
    #[serde(default)]
    pub crl_path: Option<String>,

    /// Maximum static key age in hours (0 = no limit, default: 720 = 30 days)
    #[serde(default = "default_key_max_age")]
    pub key_max_age_hours: u64,

    /// Maximum session age in hours before forced re-handshake (default: 24)
    #[serde(default = "default_session_max_age")]
    pub session_max_age_hours: u64,

    /// How often to check for expired/revoked peers in seconds (default: 300)
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,

    /// Automatically disconnect peers with revoked keys (default: true)
    #[serde(default = "default_true")]
    pub auto_disconnect_revoked: bool,
}

fn default_key_max_age() -> u64 {
    720
}
fn default_session_max_age() -> u64 {
    24
}
fn default_check_interval() -> u64 {
    300
}
fn default_true() -> bool {
    true
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            crl_path: None,
            key_max_age_hours: default_key_max_age(),
            session_max_age_hours: default_session_max_age(),
            check_interval_secs: default_check_interval(),
            auto_disconnect_revoked: default_true(),
        }
    }
}

/// Access control policy configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccessControlConfig {
    /// Enable access control enforcement
    #[serde(default)]
    pub enabled: bool,

    /// Default action: "deny" (Zero Trust) or "allow"
    #[serde(default = "default_deny")]
    pub default_action: String,

    /// Path to external policy JSON file (hot-reloadable)
    #[serde(default)]
    pub policy_path: Option<String>,

    /// Inline role definitions
    #[serde(default)]
    pub role: Vec<AccessRoleConfig>,
}

fn default_deny() -> String {
    "deny".to_string()
}

/// A role in the access control policy
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRoleConfig {
    /// Role name
    pub name: String,
    /// Peer names assigned to this role
    #[serde(default)]
    pub peers: Vec<String>,
    /// Peer key fingerprints assigned to this role
    #[serde(default)]
    pub peer_keys: Vec<String>,
    /// Access rules for this role
    #[serde(default)]
    pub rule: Vec<AccessRuleConfig>,
}

/// A single access control rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRuleConfig {
    /// "allow" or "deny"
    pub action: String,
    /// Target network in CIDR notation
    pub network: String,
    /// Ports (comma-separated, ranges allowed: "443,8080-8090")
    #[serde(default)]
    pub ports: Option<String>,
    /// Protocol: "tcp", "udp", "icmp", "any"
    #[serde(default = "default_any")]
    pub protocol: String,
    /// Description
    #[serde(default)]
    pub description: Option<String>,
}

fn default_any() -> String {
    "any".to_string()
}

/// Audit logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogConfig {
    /// Enable audit logging
    #[serde(default)]
    pub enabled: bool,

    /// Path to audit log file (NDJSON format)
    #[serde(default = "default_audit_path")]
    pub path: String,

    /// Maximum log file size in MB before rotation (default: 100)
    #[serde(default = "default_audit_max_mb")]
    pub max_size_mb: u64,

    /// Number of rotated files to keep (default: 10)
    #[serde(default = "default_rotate_count")]
    pub rotate_count: u32,

    /// Log per-packet data plane events (high volume, default: false)
    #[serde(default)]
    pub log_data_packets: bool,

    /// Event categories to log (empty = all)
    /// Options: connection, handshake, policy, key_management, admin, enrollment, system
    #[serde(default)]
    pub events: Vec<String>,
}

fn default_audit_path() -> String {
    "/var/log/dybervpn/audit.jsonl".to_string()
}
fn default_audit_max_mb() -> u64 {
    100
}

fn default_rotate_count() -> u32 {
    10
}

impl Default for AuditLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: default_audit_path(),
            max_size_mb: default_audit_max_mb(),
            rotate_count: default_rotate_count(),
            log_data_packets: false,
            events: Vec::new(),
        }
    }
}

/// Connector mode configuration (ZTNA)
///
/// When present, the daemon runs as a Connector — it establishes an outbound
/// WireGuard tunnel to a Broker and advertises local network routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorSection {
    /// Broker's UDP endpoint for data plane (host:port)
    pub broker_endpoint: String,

    /// Broker's TCP endpoint for control plane (host:port)
    pub broker_control: String,

    /// Broker's X25519 public key (base64)
    pub broker_public_key: String,

    /// Broker's ML-DSA-65 public key (base64, for pq-only mode)
    #[serde(default)]
    pub broker_mldsa_public_key: Option<String>,

    /// CIDRs this connector advertises (e.g., ["10.1.0.0/16", "192.168.1.0/24"])
    #[serde(default)]
    pub advertised_routes: Vec<String>,

    /// Human-readable service name
    #[serde(default = "default_service_name")]
    pub service_name: String,

    /// Heartbeat interval in seconds (default: 30)
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval: u64,

    /// Pre-shared enrollment token (for initial registration)
    #[serde(default)]
    pub auth_token: Option<String>,
}

fn default_service_name() -> String {
    "default".to_string()
}
fn default_heartbeat_interval() -> u64 {
    30
}

/// Peer configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfig {
    /// Human-readable peer name (for policy matching and audit logs)
    #[serde(default)]
    pub name: Option<String>,

    /// Peer's classical public key (base64)
    pub public_key: String,

    /// Peer's ML-DSA-65 verification public key (base64) - required for pq-only mode
    #[serde(default)]
    pub mldsa_public_key: Option<String>,

    /// Allowed IP ranges for this peer (CIDR notation)
    pub allowed_ips: String,

    /// Peer endpoint (host:port) - optional for server config
    #[serde(default)]
    pub endpoint: Option<String>,

    /// Persistent keepalive interval in seconds (0 = disabled)
    #[serde(default)]
    pub persistent_keepalive: u16,

    /// Pre-shared key (optional, base64)
    #[serde(default)]
    pub preshared_key: Option<String>,
}

/// Configuration errors
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Failed to read configuration file
    #[error("Failed to read config file: {0}")]
    IoError(#[from] std::io::Error),

    /// Failed to parse TOML
    #[error("Failed to parse TOML: {0}")]
    ParseError(#[from] toml::de::Error),

    /// Invalid configuration
    #[error("Invalid configuration: {0}")]
    ValidationError(String),

    /// Missing required field
    #[error("Missing required field: {0}")]
    MissingField(String),

    /// Invalid key encoding
    #[error("Invalid key encoding: {0}")]
    InvalidKey(String),
}

/// Where a config still holds a static ML-KEM key from DyberVPN 0.3
/// (`[interface] pq_private_key`, `peer[N].pq_public_key`,
/// `[connector] broker_pq_public_key`). Nothing reads these keys any more;
/// parsing ignores them.
pub fn unused_static_mlkem_keys(content: &str) -> Vec<String> {
    let Ok(table) = toml::from_str::<toml::Table>(content) else {
        return Vec::new();
    };
    let has = |section: &str, key: &str| table.get(section).and_then(|s| s.get(key)).is_some();
    let mut found = Vec::new();
    if has("interface", "pq_private_key") {
        found.push("[interface] pq_private_key".to_string());
    }
    if let Some(peers) = table.get("peer").and_then(|p| p.as_array()) {
        for (i, peer) in peers.iter().enumerate() {
            if peer.get("pq_public_key").is_some() {
                found.push(format!("peer[{}].pq_public_key", i));
            }
        }
    }
    if has("connector", "broker_pq_public_key") {
        found.push("[connector] broker_pq_public_key".to_string());
    }
    found
}

/// Log [`UNUSED_MLKEM_KEYS_WARNING`] once, naming every static ML-KEM key
/// the config text `content` still has. Returns whether it had any.
///
/// Called where a daemon or connector loads its config, not in
/// [`Config::from_str`], which the enrollment API runs on every request.
pub fn warn_unused_static_mlkem_keys(content: &str) -> bool {
    let unused = unused_static_mlkem_keys(content);
    if unused.is_empty() {
        return false;
    }
    tracing::warn!("{}: {}", UNUSED_MLKEM_KEYS_WARNING, unused.join(", "));
    true
}

impl Config {
    /// Load configuration from a TOML file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_str(&content)
    }

    /// Parse configuration from a TOML string
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(content: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(content)?;
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Interface name is used in file paths and command arguments.
        if !is_valid_interface_name(&self.interface.name) {
            return Err(ConfigError::ValidationError(format!(
                "interface name {:?} is invalid: must be 1-15 characters of [A-Za-z0-9_-]",
                self.interface.name
            )));
        }

        // Check that private key is valid base64 and correct length
        let private_bytes = crate::b64::decode(&self.interface.private_key)
            .map_err(|_| ConfigError::InvalidKey("private_key is not valid base64".into()))?;

        if private_bytes.len() != 32 {
            return Err(ConfigError::InvalidKey(format!(
                "private_key has wrong size: {} (expected 32)",
                private_bytes.len()
            )));
        }

        // Appended to pq-only "key missing" errors: a pre-0.4 config without
        // `mode` was hybrid and is pq-only now.
        let pq_only_hint = if self.interface.mode.uses_pq_auth() {
            format!(" ({})", crate::types::PQ_ONLY_DEFAULT_HINT)
        } else {
            String::new()
        };

        // For pq-only mode, ML-DSA signing key is required
        if self.interface.mode.uses_pq_auth() {
            if self.interface.mldsa_private_key.is_none() {
                return Err(ConfigError::MissingField(format!(
                    "mldsa_private_key is required for pq-only mode{}",
                    pq_only_hint
                )));
            }

            // Validate ML-DSA private key
            if let Some(ref mldsa_key) = self.interface.mldsa_private_key {
                let bytes = crate::b64::decode(mldsa_key).map_err(|_| {
                    ConfigError::InvalidKey("mldsa_private_key is not valid base64".into())
                })?;
                if bytes.len() != crate::types::mldsa65::SECRET_KEY_SIZE {
                    return Err(ConfigError::InvalidKey(format!(
                        "mldsa_private_key has wrong size: {} (expected {})",
                        bytes.len(),
                        crate::types::mldsa65::SECRET_KEY_SIZE
                    )));
                }
            }
        }

        // Validate peers
        for (i, peer) in self.peer.iter().enumerate() {
            let peer_bytes = crate::b64::decode(&peer.public_key).map_err(|_| {
                ConfigError::InvalidKey(format!("peer[{}].public_key is not valid base64", i))
            })?;

            if peer_bytes.len() != 32 {
                return Err(ConfigError::InvalidKey(format!(
                    "peer[{}].public_key has wrong size: {} (expected 32)",
                    i,
                    peer_bytes.len()
                )));
            }

            // For pq-only mode, peer ML-DSA public key is required
            if self.interface.mode.uses_pq_auth() {
                if peer.mldsa_public_key.is_none() {
                    return Err(ConfigError::MissingField(format!(
                        "peer[{}].mldsa_public_key is required for pq-only mode{}",
                        i, pq_only_hint
                    )));
                }

                if let Some(ref mldsa_pk) = peer.mldsa_public_key {
                    let bytes = crate::b64::decode(mldsa_pk).map_err(|_| {
                        ConfigError::InvalidKey(format!(
                            "peer[{}].mldsa_public_key is not valid base64",
                            i
                        ))
                    })?;
                    if bytes.len() != crate::types::mldsa65::PUBLIC_KEY_SIZE {
                        return Err(ConfigError::InvalidKey(format!(
                            "peer[{}].mldsa_public_key has wrong size: {} (expected {})",
                            i,
                            bytes.len(),
                            crate::types::mldsa65::PUBLIC_KEY_SIZE
                        )));
                    }
                }
            }
        }

        if self.enrollment.enabled
            && self.enrollment.tls_cert.is_some() != self.enrollment.tls_key.is_some()
        {
            return Err(ConfigError::MissingField(
                "[enrollment] tls_cert and tls_key must be set together".into(),
            ));
        }

        Ok(())
    }

    /// Check if this is a server configuration (has listen_port)
    pub fn is_server(&self) -> bool {
        self.interface.listen_port.is_some()
    }

    /// Get the listen address for server mode
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.interface
            .listen_port
            .map(|port| SocketAddr::from(([0, 0, 0, 0], port)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Valid 32-byte key encoded as base64
    const TEST_PRIVATE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const TEST_PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn test_parse_server_config_classic() {
        let config_str = format!(
            r#"
[interface]
private_key = "{}"
listen_port = 51820
address = "10.0.0.1/24"
mode = "classic"

[[peer]]
public_key = "{}"
allowed_ips = "10.0.0.2/32"
persistent_keepalive = 25
"#,
            TEST_PRIVATE_KEY, TEST_PUBLIC_KEY
        );

        let config = Config::from_str(&config_str).unwrap();

        assert!(config.is_server());
        assert_eq!(config.interface.listen_port, Some(51820));
        assert_eq!(config.interface.mode, OperatingMode::Classic);
        assert_eq!(config.peer.len(), 1);
        assert_eq!(config.peer[0].persistent_keepalive, 25);
    }

    #[test]
    fn test_default_values_classic() {
        // Use classic mode to avoid needing PQ keys
        let config_str = format!(
            r#"
[interface]
private_key = "{}"
address = "10.0.0.1/24"
mode = "classic"
"#,
            TEST_PRIVATE_KEY
        );

        let config = Config::from_str(&config_str).unwrap();

        assert_eq!(config.interface.mode, OperatingMode::Classic);
        assert_eq!(config.interface.mtu, 1420);
        assert_eq!(config.interface.name, "dvpn0");
        assert_eq!(config.protection, ProtectionConfig::default());
        // When [hardware] section is omitted, we get Default which has empty string
        // This is fine - the application treats empty as "auto"
    }

    /// CRYPTO-9: hybrid mode needs no static ML-KEM key.
    #[test]
    fn test_protection_section() {
        let config_str = format!(
            r#"
[interface]
private_key = "{}"
address = "10.0.0.2/24"
mode = "classic"
dns = ["10.0.0.1"]

[protection]
kill_switch = true
dns_leak_protection = true
"#,
            TEST_PRIVATE_KEY
        );
        let config = Config::from_str(&config_str).unwrap();
        assert!(config.protection.kill_switch);
        assert!(config.protection.dns_leak_protection);
        assert!(!config.protection.allow_lan);
    }

    #[test]
    fn test_hybrid_needs_no_static_mlkem_key() {
        let config_str = format!(
            r#"
[interface]
private_key = "{}"
address = "10.0.0.1/24"
mode = "hybrid"

[[peer]]
public_key = "{}"
allowed_ips = "10.0.0.2/32"
"#,
            TEST_PRIVATE_KEY, TEST_PUBLIC_KEY
        );
        let config = Config::from_str(&config_str).unwrap();
        assert_eq!(config.interface.mode, OperatingMode::Hybrid);
        assert!(unused_static_mlkem_keys(&config_str).is_empty());
        assert!(!warn_unused_static_mlkem_keys(&config_str));
    }

    /// CRYPTO-9: a DyberVPN 0.3 hybrid config, with the static ML-KEM keys
    /// 0.3 required, still loads. The keys are ignored (even malformed
    /// ones) and reported for the warning.
    #[test]
    fn test_v0_3_hybrid_config_with_static_mlkem_keys_still_loads() {
        let pq_sk = crate::b64::encode(vec![1u8; crate::types::mlkem768::SECRET_KEY_SIZE]);
        let pq_pk = crate::b64::encode(vec![2u8; crate::types::mlkem768::PUBLIC_KEY_SIZE]);
        let v0_3 = format!(
            r#"
[interface]
private_key = "{key}"
pq_private_key = "{pq_sk}"
address = "10.0.0.1/24"
listen_port = 51820
mode = "hybrid"

[[peer]]
public_key = "{key}"
pq_public_key = "{pq_pk}"
allowed_ips = "10.0.0.2/32"

[[peer]]
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
allowed_ips = "10.0.0.3/32"

[[peer]]
public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
pq_public_key = "not base64!"
allowed_ips = "10.0.0.4/32"
"#,
            key = TEST_PRIVATE_KEY,
        );
        let config = Config::from_str(&v0_3).unwrap();
        assert_eq!(config.interface.mode, OperatingMode::Hybrid);
        assert_eq!(config.peer.len(), 3);
        assert_eq!(
            unused_static_mlkem_keys(&v0_3),
            [
                "[interface] pq_private_key",
                "peer[0].pq_public_key",
                "peer[2].pq_public_key"
            ]
        );
        assert!(warn_unused_static_mlkem_keys(&v0_3));
        // Re-serializing drops them.
        let out = toml::to_string(&config).unwrap();
        assert!(!out.contains("pq_private_key") && !out.contains("pq_public_key"));
    }

    #[test]
    fn test_interface_name_validation() {
        for ok in ["dvpn0", "wg-0", "a", "tun_1", "abcdefghijklmno"] {
            assert!(is_valid_interface_name(ok), "{} should be valid", ok);
        }
        for bad in [
            "",
            "abcdefghijklmnop", // 16 chars
            "../etc",
            "dvpn/0",
            "dvpn 0",
            "dvpn0\n",
            "dvpn.0",
            "dvpn0;rm",
            "ünï",
        ] {
            assert!(!is_valid_interface_name(bad), "{:?} should be invalid", bad);
        }

        let good = format!(
            "[interface]\nname = \"wg-test_1\"\nprivate_key = \"{}\"\naddress = \"10.0.0.1/24\"\nmode = \"classic\"\n",
            TEST_PRIVATE_KEY
        );
        assert!(Config::from_str(&good).is_ok());

        for name in ["../../tmp/x", "a b", "this-name-is-too-long", ""] {
            let cfg = format!(
                "[interface]\nname = \"{}\"\nprivate_key = \"{}\"\naddress = \"10.0.0.1/24\"\nmode = \"classic\"\n",
                name, TEST_PRIVATE_KEY
            );
            let err = Config::from_str(&cfg).unwrap_err();
            assert!(
                matches!(err, ConfigError::ValidationError(_)),
                "{:?}: {:?}",
                name,
                err
            );
        }
    }

    #[test]
    fn test_invalid_key_length() {
        let config_str = r#"
[interface]
private_key = "dG9vX3Nob3J0"
address = "10.0.0.1/24"
mode = "classic"
"#;

        let result = Config::from_str(config_str);
        assert!(result.is_err());
    }

    /// v0.4: a config without `mode` is pq-only and needs ML-DSA keys; the
    /// error says so and names the fix.
    #[test]
    fn test_default_mode_is_pq_only_with_clear_error() {
        let pq_sk = crate::b64::encode(vec![1u8; crate::types::mlkem768::SECRET_KEY_SIZE]);
        let config_str = format!(
            "[interface]\nprivate_key = \"{}\"\npq_private_key = \"{}\"\n\
             address = \"10.0.0.1/24\"\n",
            TEST_PRIVATE_KEY, pq_sk
        );
        let err = Config::from_str(&config_str).unwrap_err().to_string();
        assert!(err.contains("mldsa_private_key is required"), "{}", err);
        assert!(
            err.contains("since v0.4 the default mode is pq-only"),
            "{}",
            err
        );
        assert!(err.contains("dybervpn genkey -m pqonly"), "{}", err);
        assert!(err.contains("mode = \"hybrid\""), "{}", err);

        // An explicit hybrid config without ML-DSA keys still loads.
        let hybrid = format!("{}mode = \"hybrid\"\n", config_str);
        assert_eq!(
            Config::from_str(&hybrid).unwrap().interface.mode,
            OperatingMode::Hybrid
        );

        // With ML-DSA keys the default-mode config loads, and a peer without
        // an ML-DSA public key gets the same hint.
        let mldsa_sk = crate::b64::encode(vec![2u8; crate::types::mldsa65::SECRET_KEY_SIZE]);
        let mlkem_pk = crate::b64::encode(vec![3u8; crate::types::mlkem768::PUBLIC_KEY_SIZE]);
        let with_mldsa = format!("{}mldsa_private_key = \"{}\"\n", config_str, mldsa_sk);
        let config = Config::from_str(&with_mldsa).unwrap();
        assert_eq!(config.interface.mode, OperatingMode::PqOnly);
        let with_peer = format!(
            "{}[[peer]]\npublic_key = \"{}\"\npq_public_key = \"{}\"\n\
             allowed_ips = \"10.0.0.2/32\"\n",
            with_mldsa, TEST_PUBLIC_KEY, mlkem_pk
        );
        let err = Config::from_str(&with_peer).unwrap_err().to_string();
        assert!(
            err.contains("peer[0].mldsa_public_key is required"),
            "{}",
            err
        );
        assert!(err.contains("since v0.4"), "{}", err);
    }

    #[test]
    fn test_forwarding_is_opt_in() {
        let base = format!(
            "[interface]\nprivate_key = \"{}\"\naddress = \"10.0.0.1/24\"\n\
             mode = \"classic\"\nlisten_port = 51820\n",
            TEST_PRIVATE_KEY
        );
        assert!(!Config::from_str(&base).unwrap().interface.forwarding);
        let on = format!("{}forwarding = true\n", base);
        assert!(Config::from_str(&on).unwrap().interface.forwarding);
    }

    #[test]
    fn test_enrollment_tls_keys_come_in_pairs() {
        let base = format!(
            "[interface]\nprivate_key = \"{}\"\naddress = \"10.0.0.1/24\"\n\
             mode = \"classic\"\nlisten_port = 51820\n[enrollment]\nenabled = true\n",
            TEST_PRIVATE_KEY
        );
        let config = Config::from_str(&base).unwrap();
        assert!(config.enrollment.tls_cert.is_none() && !config.enrollment.insecure);
        let both = format!(
            "{}tls_cert = \"c.pem\"\ntls_key = \"k.pem\"\ninsecure = true\n",
            base
        );
        let config = Config::from_str(&both).unwrap();
        assert_eq!(config.enrollment.tls_cert.as_deref(), Some("c.pem"));
        assert!(config.enrollment.insecure);
        let half = format!("{}tls_cert = \"c.pem\"\n", base);
        let err = Config::from_str(&half).unwrap_err().to_string();
        assert!(err.contains("tls_cert and tls_key"), "{}", err);
    }
}

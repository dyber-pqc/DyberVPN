//! Access Control Policy Engine — Zero Trust Network Enforcement
//!
//! Enforces per-peer access control policies at the packet level.
//! Every packet transiting the VPN server is checked against the policy
//! before being forwarded to the TUN device or to another peer.
//!
//! # Policy Model
//!
//! - **Roles**: Named groups of access rules (e.g., "engineering", "finance")
//! - **Rules**: Individual allow/deny entries with network, port, and protocol
//! - **Peer assignment**: Each peer is assigned one or more roles
//! - **Default action**: deny-all unless explicitly allowed (Zero Trust)
//!
//! # Configuration
//!
//! ```toml
//! [access_control]
//! enabled = true
//! default_action = "deny"                    # deny | allow
//! policy_path = "/etc/dybervpn/policy.json"  # hot-reloadable policy file
//!
//! # Inline policies (alternative to policy_path):
//! [[access_control.role]]
//! name = "engineering"
//! peers = ["alice", "<base64 full public key>"]       # by name or full key
//! peer_keys = ["<base64-or-64-hex full public key>"]  # by full public key
//!
//! [[access_control.role.rule]]
//! action = "allow"
//! network = "10.100.0.0/16"
//! ports = "443,8080-8090"
//! protocol = "tcp"
//!
//! [[access_control.role.rule]]
//! action = "deny"
//! network = "10.100.50.0/24"    # explicit deny of sensitive subnet
//! ```
//!
//! # Binding roles to peers
//!
//! - `peer_keys` entries bind by the peer's **full** 32-byte public key
//!   (base64 or 64-char hex). This is the recommended binding: it is tied to
//!   the key the peer authenticates with.
//! - `peers` entries are either a full public key (treated exactly like a
//!   `peer_keys` entry) or a peer *name*. A name matches only the
//!   `name = "..."` field of a `[[peer]]` block in the server config. The
//!   `# Peer: <name>` comment written by `dybervpn add-peer` and by the
//!   enrollment API is **not** a name: it is chosen at enrollment time and is
//!   never trusted for authorization. Bind such peers by public key.
//!
//! Use [`PolicyEngine::unmatched_role_bindings`] at startup to find bindings
//! that match no configured peer (security audit TUN-9).
//!
//! # Fail-closed behaviour
//!
//! - A rule that fails to parse (bad CIDR, port list, protocol, or action)
//!   makes its whole role deny-all (M8, TUN-8).
//! - If `policy_path` is configured but cannot be loaded, the engine denies
//!   all traffic until a later [`PolicyEngine::reload`] succeeds (TUN-8).
//! - When a TCP/UDP-like packet's destination port is unknown (non-first
//!   fragment, truncated L4 header), a port-restricted `deny` rule matches and
//!   a port-restricted `allow` rule does not (TUN-7). The same applies to a
//!   protocol-restricted rule when the protocol is unknown.
//! - IPv6 extension headers are walked to find the real upper-layer protocol
//!   and port; packets with a malformed header chain are rejected by
//!   [`inspect_packet`] (TUN-7).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

// ─── Policy Data Model ──────────────────────────────────────────────────────

/// Top-level policy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Whether access control is enabled
    #[serde(default)]
    pub enabled: bool,

    /// Default action when no rule matches: "deny" (Zero Trust) or "allow"
    #[serde(default = "default_action")]
    pub default_action: String,

    /// Optional path to external policy JSON file (hot-reloadable).
    ///
    /// When set, the file replaces the inline roles. If it cannot be loaded
    /// the engine denies all traffic (fail closed) rather than falling back
    /// to the inline roles.
    #[serde(default)]
    pub policy_path: Option<String>,

    /// Inline role definitions
    #[serde(default)]
    pub role: Vec<RoleConfig>,
}

fn default_action() -> String {
    "deny".to_string()
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_action: "deny".to_string(),
            policy_path: None,
            role: Vec::new(),
        }
    }
}

/// A named role with a set of access rules and assigned peers
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleConfig {
    /// Role name (e.g., "engineering", "admin", "contractor")
    pub name: String,

    /// Peers assigned to this role.
    ///
    /// Each entry is either a full public key (base64, or 64-char hex — same
    /// as `peer_keys`) or a peer name. A name matches the `name = "..."`
    /// field of a `[[peer]]` block only, never the `# Peer:` comment written
    /// by `add-peer`/enrollment (security audit TUN-9).
    #[serde(default)]
    pub peers: Vec<String>,

    /// Full peer public keys assigned to this role (base64, or 64-char hex).
    ///
    /// Matched against the peer's complete 32-byte key. Truncated fingerprints
    /// are intentionally not accepted: a short prefix is brute-forceable, so an
    /// attacker could grind a key colliding with a privileged role's prefix and
    /// inherit it (security audit H7).
    #[serde(default)]
    pub peer_keys: Vec<String>,

    /// Access rules for this role (evaluated in order, first match wins)
    #[serde(default)]
    pub rule: Vec<RuleConfig>,
}

/// A single access control rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    /// "allow" or "deny" (anything else is a malformed rule)
    pub action: String,

    /// Target network in CIDR notation (e.g., "10.100.0.0/16")
    pub network: String,

    /// Comma-separated ports or port ranges (e.g., "443,8080-8090").
    /// Empty, "*" or absent means all ports. Any invalid entry, empty list
    /// element, reversed range or out-of-range port makes the rule malformed.
    #[serde(default)]
    pub ports: Option<String>,

    /// Protocol: "tcp", "udp", "icmp" (ICMP and ICMPv6), "icmpv6", "any",
    /// or an IP protocol number 0-255 (default: "any")
    #[serde(default = "default_protocol")]
    pub protocol: String,

    /// Human-readable description
    #[serde(default)]
    pub description: Option<String>,
}

fn default_protocol() -> String {
    "any".to_string()
}

// ─── Protocol constants ─────────────────────────────────────────────────────

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_DCCP: u8 = 33;
const PROTO_ICMPV6: u8 = 58;
const PROTO_SCTP: u8 = 132;
const PROTO_UDPLITE: u8 = 136;

/// Upper-layer protocols whose header starts with 16-bit source and
/// destination ports.
const PORT_PROTOCOLS: [u8; 5] = [PROTO_TCP, PROTO_UDP, PROTO_DCCP, PROTO_SCTP, PROTO_UDPLITE];

fn protocol_has_ports(proto: u8) -> bool {
    PORT_PROTOCOLS.contains(&proto)
}

const IPV6_HEADER_LEN: usize = 40;
const EXT_HOP_BY_HOP: u8 = 0;
const EXT_ROUTING: u8 = 43;
const EXT_FRAGMENT: u8 = 44;
const EXT_AH: u8 = 51;
const EXT_DEST_OPTS: u8 = 60;
const EXT_MOBILITY: u8 = 135;
const EXT_HIP: u8 = 139;
const EXT_SHIM6: u8 = 140;
const EXT_EXPERIMENTAL_1: u8 = 253;
const EXT_EXPERIMENTAL_2: u8 = 254;
/// Upper bound on extension headers walked per packet; longer chains are
/// treated as malformed and dropped.
const MAX_EXT_HEADERS: usize = 16;

// ─── Compiled Policy Engine ─────────────────────────────────────────────────

/// Action to take on a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    /// Allow the packet to pass through
    Allow,
    /// Deny (drop) the packet
    Deny,
}

/// A compiled (parsed + optimized) access rule ready for fast evaluation
#[derive(Debug, Clone)]
struct CompiledRule {
    action: PolicyAction,
    network: IpAddr,
    prefix: u8,
    /// Flattened set of allowed/denied ports. None = all ports.
    ports: Option<Vec<PortRange>>,
    /// IP protocol numbers the rule applies to. None = any.
    protocols: Option<Vec<u8>>,
    /// Full rule name for audit logging: "role:rule-index"
    rule_name: String,
}

/// A port range (inclusive)
#[derive(Debug, Clone, Copy)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

/// Compiled policy for a single peer
#[derive(Debug, Clone)]
struct PeerPolicy {
    rules: Vec<CompiledRule>,
    role_names: Vec<String>,
}

/// One `peers` / `peer_keys` entry of a role, kept for startup diagnostics.
#[derive(Debug, Clone)]
struct RoleBinding {
    role: String,
    /// "peers" or "peer_keys"
    field: &'static str,
    entry: String,
    /// The entry as a normalized full key, if it is one.
    key_hex: Option<String>,
}

/// The policy engine — precompiled for fast per-packet evaluation
pub struct PolicyEngine {
    /// Whether the engine is enabled
    enabled: bool,
    /// Default action when no rule matches
    default_action: PolicyAction,
    /// Compiled per-peer policies indexed by the full public key (64 hex)
    peer_policies_by_key: HashMap<String, PeerPolicy>,
    /// Compiled per-peer policies indexed by peer name
    peer_policies_by_name: HashMap<String, PeerPolicy>,
    /// External policy file path (for hot-reload)
    policy_path: Option<PathBuf>,
    /// Set while the configured policy file cannot be loaded. Every packet is
    /// denied until a reload succeeds (fail closed, TUN-8).
    load_error: Option<String>,
    /// Malformed rules found by the last compile (their roles are deny-all).
    compile_errors: Vec<String>,
    /// Role-to-peer bindings, for `unmatched_role_bindings`.
    bindings: Vec<RoleBinding>,
    /// Stats
    packets_allowed: u64,
    packets_denied: u64,
}

/// Normalize a configured peer-key string to the lowercase 64-char hex of the
/// full 32-byte public key.
///
/// Accepts a base64-encoded 32-byte key or a 64-char hex string. Anything that
/// does not resolve to exactly 32 bytes — including short "fingerprints" — is
/// rejected (returns `None`), because matching on a truncated key is
/// brute-forceable and would allow privilege escalation (security audit H7).
fn normalize_peer_key(s: &str) -> Option<String> {
    let s = s.trim();

    // Try full hex first (64 chars → 32 bytes).
    if s.len() == 64 {
        if let Ok(bytes) = hex::decode(s) {
            if bytes.len() == 32 {
                return Some(hex::encode(bytes));
            }
        }
    }

    // Otherwise try base64 (must decode to exactly 32 bytes).
    if let Ok(bytes) = dybervpn_protocol::b64::decode(s) {
        if bytes.len() == 32 {
            return Some(hex::encode(bytes));
        }
    }

    None
}

/// Parse the configured default action. Anything other than "allow" is
/// treated as "deny" (fail closed).
fn parse_default_action(s: &str) -> PolicyAction {
    match s.trim().to_ascii_lowercase().as_str() {
        "allow" => PolicyAction::Allow,
        "deny" => PolicyAction::Deny,
        other => {
            tracing::warn!(
                "Unknown access_control.default_action '{}' — using 'deny'",
                other
            );
            PolicyAction::Deny
        }
    }
}

/// Add `policy` to the entry for `key` in `map`, merging with existing roles.
fn index_policy(map: &mut HashMap<String, PeerPolicy>, key: String, policy: &PeerPolicy) {
    map.entry(key)
        .and_modify(|existing| {
            existing.rules.extend(policy.rules.iter().cloned());
            existing
                .role_names
                .extend(policy.role_names.iter().cloned());
        })
        .or_insert_with(|| policy.clone());
}

impl PolicyEngine {
    /// Create a new policy engine from configuration.
    ///
    /// Never fails: if `policy_path` is configured but cannot be loaded, the
    /// returned engine denies all traffic (and logs an error) until a later
    /// [`reload`](Self::reload) succeeds. Use [`try_new`](Self::try_new) to
    /// get an error instead.
    pub fn new(config: &PolicyConfig) -> Self {
        let mut engine = Self {
            enabled: config.enabled,
            default_action: parse_default_action(&config.default_action),
            peer_policies_by_key: HashMap::new(),
            peer_policies_by_name: HashMap::new(),
            policy_path: config.policy_path.as_ref().map(PathBuf::from),
            load_error: None,
            compile_errors: Vec::new(),
            bindings: Vec::new(),
            packets_allowed: 0,
            packets_denied: 0,
        };

        if !config.enabled {
            return engine;
        }

        match config.policy_path {
            Some(ref path) => {
                if !config.role.is_empty() {
                    tracing::warn!(
                        "access_control.policy_path is set; the {} inline role(s) are ignored",
                        config.role.len()
                    );
                }
                match Self::load_policy_file(Path::new(path)) {
                    Ok(roles) => {
                        tracing::info!("Loaded {} roles from policy file: {}", roles.len(), path);
                        engine.compile_roles(&roles);
                    }
                    Err(e) => {
                        // TUN-8: never fall back to a different (possibly more
                        // permissive) policy. Deny everything until fixed.
                        tracing::error!(
                            "Failed to load policy file {}: {} — DENYING ALL traffic until the \
                             file is fixed and the policy is reloaded (fail closed)",
                            path,
                            e
                        );
                        engine.load_error = Some(e);
                    }
                }
            }
            None => engine.compile_roles(&config.role),
        }

        engine
    }

    /// Like [`new`](Self::new), but returns an error when the configured
    /// policy file cannot be loaded or any rule is malformed, instead of
    /// building a fail-closed engine. Suitable for startup / `check` paths
    /// that prefer to refuse to start.
    pub fn try_new(config: &PolicyConfig) -> Result<Self, String> {
        let engine = Self::new(config);
        if let Some(ref e) = engine.load_error {
            return Err(format!("policy file could not be loaded: {}", e));
        }
        if !engine.compile_errors.is_empty() {
            return Err(format!(
                "malformed policy rules: {}",
                engine.compile_errors.join("; ")
            ));
        }
        Ok(engine)
    }

    /// Create a disabled (pass-through) policy engine
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            default_action: PolicyAction::Allow,
            peer_policies_by_key: HashMap::new(),
            peer_policies_by_name: HashMap::new(),
            policy_path: None,
            load_error: None,
            compile_errors: Vec::new(),
            bindings: Vec::new(),
            packets_allowed: 0,
            packets_denied: 0,
        }
    }

    /// Check if policy enforcement is enabled
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The error that put the engine into deny-all mode because the
    /// configured policy file could not be loaded, if any.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Evaluate a packet against the policy for a given peer.
    ///
    /// Returns `(PolicyAction, &str)` — the action and the name of the
    /// matching rule (for audit logging). If no rule matches, the default
    /// action and "default" are returned.
    ///
    /// # Arguments
    /// - `peer_key`: The peer's public key (full 32 bytes)
    /// - `peer_name`: Optional peer name (the `name =` field of the peer's
    ///   config block — never a client-supplied value)
    /// - `dst_ip`: Destination IP from the decrypted packet
    /// - `dst_port`: Destination port (from TCP/UDP header), if available
    /// - `protocol`: Upper-layer IP protocol number (6=TCP, 17=UDP, 1=ICMP,
    ///   58=ICMPv6), as returned by [`inspect_packet`]
    pub fn evaluate(
        &mut self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        protocol: Option<u8>,
    ) -> (PolicyAction, String) {
        if !self.enabled {
            self.packets_allowed += 1;
            return (PolicyAction::Allow, "disabled".to_string());
        }

        // TUN-8: the configured policy file could not be loaded — deny all.
        if self.load_error.is_some() {
            self.packets_denied += 1;
            return (
                PolicyAction::Deny,
                "fail-closed:policy-load-error".to_string(),
            );
        }

        // Look up by name first, then by the FULL public key (H7). Matching on
        // a truncated fingerprint would let an attacker brute-force a colliding
        // key and inherit a privileged role.
        let key_hex = hex::encode(peer_key);
        let policy = peer_name
            .and_then(|n| self.peer_policies_by_name.get(n))
            .or_else(|| self.peer_policies_by_key.get(&key_hex));

        let rules = match policy {
            Some(p) => &p.rules,
            None => {
                // No policy for this peer — use default
                match self.default_action {
                    PolicyAction::Allow => self.packets_allowed += 1,
                    PolicyAction::Deny => self.packets_denied += 1,
                }
                return (self.default_action, "no-policy:default".to_string());
            }
        };

        // Evaluate rules in order — first match wins
        for rule in rules {
            if !ip_in_network(dst_ip, rule.network, rule.prefix) {
                continue;
            }
            if !rule_matches_l4(rule, dst_port, protocol) {
                continue;
            }

            // Match!
            match rule.action {
                PolicyAction::Allow => self.packets_allowed += 1,
                PolicyAction::Deny => self.packets_denied += 1,
            }
            return (rule.action, rule.rule_name.clone());
        }

        // No rule matched — use default
        match self.default_action {
            PolicyAction::Allow => self.packets_allowed += 1,
            PolicyAction::Deny => self.packets_denied += 1,
        }
        (self.default_action, "default".to_string())
    }

    /// Hot-reload the policy from the external file (if configured).
    ///
    /// On failure the current policy is kept (and an engine that is in
    /// deny-all mode because the file could not be loaded stays in it). On
    /// success a previous load error is cleared.
    pub fn reload(&mut self) -> Result<(), String> {
        let path = match &self.policy_path {
            Some(p) => p.clone(),
            None => return Ok(()), // No external file, nothing to reload
        };

        let roles = Self::load_policy_file(&path)?;
        tracing::info!("Reloading {} roles from {}", roles.len(), path.display());

        self.peer_policies_by_key.clear();
        self.peer_policies_by_name.clear();
        self.bindings.clear();
        self.compile_errors.clear();
        self.compile_roles(&roles);

        if self.load_error.take().is_some() {
            tracing::info!(
                "Policy file {} loaded; leaving deny-all (fail-closed) mode",
                path.display()
            );
        }

        Ok(())
    }

    /// Get stats
    pub fn stats(&self) -> (u64, u64) {
        (self.packets_allowed, self.packets_denied)
    }

    /// List the role bindings (`peers` / `peer_keys` entries) that match none
    /// of the configured peers.
    ///
    /// `known` lists every configured peer as `(name, public_key)`, where
    /// `name` is the `name = "..."` field of its `[[peer]]` block (`None` if
    /// absent) and `public_key` is its public key (base64 or 64-char hex).
    ///
    /// A `peers = ["alice"]` binding only matches a peer whose config block
    /// has `name = "alice"`. Peers added with `dybervpn add-peer` or the
    /// enrollment API carry the name only in a `# Peer:` comment, so such a
    /// binding silently grants or restricts nothing. Bind those peers by full
    /// public key instead (`peer_keys`, or a full key in `peers`). The daemon
    /// should call this at startup and after a policy reload and warn about
    /// every returned entry (security audit TUN-9).
    pub fn unmatched_role_bindings(&self, known: &[(Option<String>, String)]) -> Vec<String> {
        let known_names: HashSet<&str> = known.iter().filter_map(|(n, _)| n.as_deref()).collect();
        let known_keys: HashSet<String> = known
            .iter()
            .filter_map(|(_, k)| normalize_peer_key(k))
            .collect();

        self.bindings
            .iter()
            .filter(|b| {
                let by_key = b.key_hex.as_ref().is_some_and(|k| known_keys.contains(k));
                let by_name = b.field == "peers" && known_names.contains(b.entry.as_str());
                !(by_key || by_name)
            })
            .map(|b| {
                format!(
                    "role '{}': {} entry \"{}\" matches no configured peer",
                    b.role, b.field, b.entry
                )
            })
            .collect()
    }

    /// Log a warning for every entry returned by
    /// [`unmatched_role_bindings`](Self::unmatched_role_bindings) and return
    /// how many there were.
    pub fn warn_unmatched_role_bindings(&self, known: &[(Option<String>, String)]) -> usize {
        let unmatched = self.unmatched_role_bindings(known);
        for entry in &unmatched {
            tracing::warn!(
                "Access policy: {} — names match only the `name =` field of a [[peer]] block \
                 (not the `# Peer:` comment); bind by full public key via `peer_keys`",
                entry
            );
        }
        unmatched.len()
    }

    // ─── Internal ────────────────────────────────────────────────────────

    /// Load roles from a JSON policy file
    fn load_policy_file(path: &Path) -> Result<Vec<RoleConfig>, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
        let roles: Vec<RoleConfig> = serde_json::from_str(&content)
            .map_err(|e| format!("parse {}: {}", path.display(), e))?;
        Ok(roles)
    }

    /// Compile role configs into per-peer lookup tables
    fn compile_roles(&mut self, roles: &[RoleConfig]) {
        for role in roles {
            let mut compiled_rules: Vec<CompiledRule> = Vec::with_capacity(role.rule.len());
            let mut had_error = false;
            for (idx, r) in role.rule.iter().enumerate() {
                match Self::compile_rule(r, &role.name, idx) {
                    Ok(cr) => compiled_rules.push(cr),
                    Err(e) => {
                        had_error = true;
                        tracing::error!(
                            "Policy role '{}': rule {} is malformed ({}) — the role will DENY all \
                             traffic until fixed (fail-closed, security audit M8/TUN-8)",
                            role.name,
                            idx,
                            e
                        );
                        self.compile_errors
                            .push(format!("role '{}' rule {}: {}", role.name, idx, e));
                    }
                }
            }

            // M8: a rule that fails to compile must not simply disappear — a
            // dropped `deny` rule would expose the subnet it was meant to
            // protect. Fail closed: replace the role's rules with deny-all,
            // for both address families.
            if had_error {
                let deny_all = |network: IpAddr| CompiledRule {
                    action: PolicyAction::Deny,
                    network,
                    prefix: 0,
                    ports: None,
                    protocols: None,
                    rule_name: format!("{}:fail-closed", role.name),
                };
                compiled_rules = vec![
                    deny_all(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    deny_all(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
                ];
            }

            let policy = PeerPolicy {
                rules: compiled_rules,
                role_names: vec![role.name.clone()],
            };

            // Keys this role has already been indexed under, so an entry
            // listed in both `peers` and `peer_keys` isn't merged twice.
            let mut indexed_keys: HashSet<String> = HashSet::new();

            // `peers`: a full public key binds by key; anything else is a
            // name matched against the peer's configured `name =` field.
            for entry in &role.peers {
                let key_hex = normalize_peer_key(entry);
                index_policy(&mut self.peer_policies_by_name, entry.clone(), &policy);
                if let Some(ref k) = key_hex {
                    if indexed_keys.insert(k.clone()) {
                        index_policy(&mut self.peer_policies_by_key, k.clone(), &policy);
                    }
                }
                self.bindings.push(RoleBinding {
                    role: role.name.clone(),
                    field: "peers",
                    entry: entry.clone(),
                    key_hex,
                });
            }

            // Index by the full public key (H7). Each entry is normalized to
            // the 64-char hex of the complete 32-byte key; truncated
            // fingerprints are rejected so they cannot be brute-forced into a
            // privileged role.
            for key_entry in &role.peer_keys {
                let key_hex = normalize_peer_key(key_entry);
                match key_hex {
                    Some(ref k) => {
                        if indexed_keys.insert(k.clone()) {
                            index_policy(&mut self.peer_policies_by_key, k.clone(), &policy);
                        }
                    }
                    None => {
                        tracing::warn!(
                            "Policy role '{}': ignoring peer_keys entry '{}' — must be a full \
                             32-byte public key (base64 or 64-char hex), not a truncated \
                             fingerprint (security audit H7)",
                            role.name,
                            key_entry
                        );
                    }
                }
                self.bindings.push(RoleBinding {
                    role: role.name.clone(),
                    field: "peer_keys",
                    entry: key_entry.clone(),
                    key_hex,
                });
            }

            tracing::info!(
                "Policy role '{}': {} rules, {} peers entries, {} peer_keys entries",
                role.name,
                role.rule.len(),
                role.peers.len(),
                role.peer_keys.len(),
            );
        }
    }

    /// Compile a single rule. Any malformed field is an error (TUN-8): the
    /// caller then makes the whole role deny-all (M8).
    fn compile_rule(
        rule: &RuleConfig,
        role_name: &str,
        index: usize,
    ) -> Result<CompiledRule, String> {
        let action = parse_action(&rule.action)?;

        let (network, prefix) = parse_cidr(&rule.network)
            .ok_or_else(|| format!("invalid network '{}'", rule.network))?;

        let ports = match rule.ports.as_deref().map(str::trim) {
            None | Some("") | Some("*") => None,
            Some(spec) => Some(parse_port_spec(spec)?),
        };

        let protocols = parse_protocol(&rule.protocol)?;

        // A port list on a protocol without ports can never match anything;
        // reject it rather than silently ignoring the operator's intent.
        if let (Some(_), Some(protos)) = (&ports, &protocols) {
            if !protos.iter().any(|p| protocol_has_ports(*p)) {
                return Err(format!(
                    "ports given for protocol '{}', which has no ports",
                    rule.protocol
                ));
            }
        }

        let rule_name = format!("{}:rule-{}", role_name, index);
        if let Some(ref desc) = rule.description {
            tracing::debug!(
                "  Rule {}: {} {} {} ({})",
                rule_name,
                rule.action,
                rule.network,
                rule.protocol,
                desc
            );
        }

        Ok(CompiledRule {
            action,
            network,
            prefix,
            ports,
            protocols,
            rule_name,
        })
    }
}

/// Check the protocol and port constraints of `rule` against a packet.
///
/// Unknown values fail closed by rule type (TUN-7): when the protocol is
/// unknown, or the packet is TCP/UDP-like but its port is unknown (non-first
/// fragment, truncated header), a constrained `deny` rule matches and a
/// constrained `allow` rule does not. A protocol that has no ports at all
/// (ICMP, ...) simply never matches a port-restricted rule.
fn rule_matches_l4(rule: &CompiledRule, dst_port: Option<u16>, protocol: Option<u8>) -> bool {
    let is_deny = rule.action == PolicyAction::Deny;

    if let Some(ref protos) = rule.protocols {
        match protocol {
            Some(p) => {
                if !protos.contains(&p) {
                    return false;
                }
            }
            None => {
                if !is_deny {
                    return false;
                }
            }
        }
    }

    if let Some(ref ranges) = rule.ports {
        match dst_port {
            Some(port) => {
                if !ranges.iter().any(|r| r.contains(port)) {
                    return false;
                }
            }
            None => {
                let port_unknown = match protocol {
                    None => true,
                    Some(p) => protocol_has_ports(p),
                };
                // M7/TUN-7: an unknown port must never let traffic slip past
                // a deny rule, nor match a port-restricted allow rule.
                if !(is_deny && port_unknown) {
                    return false;
                }
            }
        }
    }

    true
}

// ─── Packet Inspection Helpers ──────────────────────────────────────────────

/// Extract L4 info from a decrypted IP packet:
/// `(src_ip, dst_ip, dst_port, upper_layer_protocol)`.
///
/// For IPv6 the extension-header chain is walked (hop-by-hop, routing,
/// fragment, destination options, AH, mobility, HIP, shim6, experimental) to
/// find the real upper-layer protocol and port. Returns `None` for packets
/// that cannot be parsed — including a truncated or malformed header chain —
/// and callers must drop those. For non-first fragments the port is `None`
/// (unknown).
pub fn inspect_packet(packet: &[u8]) -> Option<(IpAddr, IpAddr, Option<u16>, u8)> {
    if packet.is_empty() {
        return None;
    }

    let version = packet[0] >> 4;

    match version {
        4 if packet.len() >= 20 => {
            let ihl = (packet[0] & 0x0F) as usize * 4;
            // M7: reject malformed header lengths — IHL must be 20..=len, or
            // the L4 port would be read from the wrong offset.
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let protocol = packet[9];
            let src = IpAddr::V4(std::net::Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(std::net::Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            // M7: only the first fragment (fragment offset == 0) carries the L4
            // header. For later fragments the port is unknown, so it is left as
            // None and port-restricted rules fail closed.
            let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
            if frag_off != 0 {
                return Some((src, dst, None, protocol));
            }
            // Skip an IPsec AH header so the real upper-layer protocol is used.
            let (protocol, l4) = walk_ext_headers(packet, protocol, ihl, false)?;
            let dst_port = l4.and_then(|off| extract_dst_port(packet, off, protocol));
            Some((src, dst, dst_port, protocol))
        }
        6 if packet.len() >= IPV6_HEADER_LEN => {
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);
            let src = IpAddr::V6(src_bytes.into());
            let dst = IpAddr::V6(dst_bytes.into());
            // TUN-7: the Next Header field may name an extension header, not
            // the transport protocol; walk the chain (dropping malformed ones).
            let (protocol, l4) = walk_ext_headers(packet, packet[6], IPV6_HEADER_LEN, true)?;
            let dst_port = l4.and_then(|off| extract_dst_port(packet, off, protocol));
            Some((src, dst, dst_port, protocol))
        }
        _ => None,
    }
}

/// Walk an extension-header chain that starts at `off` with next-header value
/// `next`.
///
/// Returns `(upper_layer_protocol, l4_offset)`. `l4_offset` is `None` when the
/// packet does not carry the upper-layer header (a non-first IPv6 fragment).
/// Returns `None` when the chain is truncated, malformed, or longer than
/// [`MAX_EXT_HEADERS`]. For IPv4 (`ipv6 == false`) only AH is skipped.
fn walk_ext_headers(
    packet: &[u8],
    mut next: u8,
    mut off: usize,
    ipv6: bool,
) -> Option<(u8, Option<usize>)> {
    for _ in 0..MAX_EXT_HEADERS {
        match next {
            EXT_AH => {
                // Payload Len is the AH length in 4-octet units, minus 2.
                let hdr = packet.get(off..off + 2)?;
                let len = (usize::from(hdr[1]) + 2) * 4;
                packet.get(off..off + len)?;
                next = hdr[0];
                off += len;
            }
            EXT_HOP_BY_HOP if ipv6 => {
                // Hop-by-Hop Options may only directly follow the IPv6 header
                // (RFC 8200 §4.1).
                if off != IPV6_HEADER_LEN {
                    return None;
                }
                (next, off) = generic_ext_header(packet, off)?;
            }
            EXT_ROUTING | EXT_DEST_OPTS | EXT_MOBILITY | EXT_HIP | EXT_SHIM6
            | EXT_EXPERIMENTAL_1 | EXT_EXPERIMENTAL_2
                if ipv6 =>
            {
                (next, off) = generic_ext_header(packet, off)?;
            }
            EXT_FRAGMENT if ipv6 => {
                let hdr = packet.get(off..off + 8)?;
                let frag_offset = u16::from_be_bytes([hdr[2], hdr[3]]) >> 3;
                next = hdr[0];
                off += 8;
                if frag_offset != 0 {
                    // Non-first fragment: the rest is opaque payload, so the
                    // port (and any later header) is unknown.
                    return Some((next, None));
                }
            }
            _ => return Some((next, Some(off))),
        }
    }
    None
}

/// Parse an extension header in the generic RFC 8200 format (Next Header,
/// Hdr Ext Len in 8-octet units not counting the first 8). Returns the next
/// header value and the offset just past this header.
fn generic_ext_header(packet: &[u8], off: usize) -> Option<(u8, usize)> {
    let hdr = packet.get(off..off + 2)?;
    let len = (usize::from(hdr[1]) + 1) * 8;
    packet.get(off..off + len)?;
    Some((hdr[0], off + len))
}

/// Extract the destination port of a TCP, UDP, DCCP, SCTP or UDP-Lite header
/// (all carry it at bytes 2-3). `None` for other protocols or a truncated
/// header.
fn extract_dst_port(packet: &[u8], l4_offset: usize, protocol: u8) -> Option<u16> {
    if !protocol_has_ports(protocol) {
        return None;
    }
    let bytes = packet.get(l4_offset + 2..l4_offset + 4)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

// ─── Parsing helpers ────────────────────────────────────────────────────────

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip_str, prefix_str) = s.split_once('/')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    // M6: reject prefixes wider than the address, which would otherwise cause
    // a shift overflow (debug panic / wrong mask in release) during matching.
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return None;
    }
    Some((ip, prefix))
}

/// Parse a rule action. Only "allow" and "deny" are accepted (TUN-8).
fn parse_action(s: &str) -> Result<PolicyAction, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(PolicyAction::Allow),
        "deny" => Ok(PolicyAction::Deny),
        _ => Err(format!("unknown action '{}' (expected allow or deny)", s)),
    }
}

/// Parse a rule protocol into the set of IP protocol numbers it matches.
/// `Ok(None)` means any protocol. Unknown names are an error (TUN-8).
fn parse_protocol(s: &str) -> Result<Option<Vec<u8>>, String> {
    let lower = s.trim().to_ascii_lowercase();
    let protos = match lower.as_str() {
        "any" | "" => return Ok(None),
        "tcp" => vec![PROTO_TCP],
        "udp" => vec![PROTO_UDP],
        // "icmp" covers ICMPv6 too, so an ICMP rule can't be sidestepped by
        // using IPv6 (TUN-7).
        "icmp" => vec![PROTO_ICMP, PROTO_ICMPV6],
        "icmpv6" | "ipv6-icmp" => vec![PROTO_ICMPV6],
        other if !other.is_empty() && other.bytes().all(|b| b.is_ascii_digit()) => {
            let n: u8 = other
                .parse()
                .map_err(|_| format!("protocol number '{}' out of range 0-255", s))?;
            vec![n]
        }
        _ => return Err(format!("unknown protocol '{}'", s)),
    };
    Ok(Some(protos))
}

/// Parse a single port number strictly (digits only, 0-65535).
fn parse_port(s: &str) -> Result<u16, String> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{}'", s));
    }
    s.parse::<u16>()
        .map_err(|_| format!("port '{}' out of range 0-65535", s))
}

/// Parse a port list such as "80, 443, 8000-8999". Every element must be a
/// valid port or an ascending range; anything else is an error (TUN-8).
fn parse_port_spec(spec: &str) -> Result<Vec<PortRange>, String> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("empty element in port list '{}'", spec));
        }
        let range = match part.split_once('-') {
            Some((start_s, end_s)) => {
                let start = parse_port(start_s)?;
                let end = parse_port(end_s)?;
                if start > end {
                    return Err(format!("reversed port range '{}'", part));
                }
                PortRange { start, end }
            }
            None => {
                let port = parse_port(part)?;
                PortRange {
                    start: port,
                    end: port,
                }
            }
        };
        ranges.push(range);
    }
    if ranges.is_empty() {
        return Err("empty port list".to_string());
    }
    Ok(ranges)
}

fn ip_in_network(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false; // M6: avoid shift overflow on a malformed prefix
            }
            let ip_bits = u32::from_be_bytes(ip.octets());
            let net_bits = u32::from_be_bytes(net.octets());
            let mask = !0u32 << (32 - prefix);
            (ip_bits & mask) == (net_bits & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false; // M6: avoid shift overflow on a malformed prefix
            }
            let ip_bits = u128::from_be_bytes(ip.octets());
            let net_bits = u128::from_be_bytes(net.octets());
            let mask = !0u128 << (128 - prefix);
            (ip_bits & mask) == (net_bits & mask)
        }
        _ => false,
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_test_policy() -> PolicyConfig {
        PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: None,
            role: vec![
                RoleConfig {
                    name: "engineering".to_string(),
                    peers: vec!["alice".to_string(), "bob".to_string()],
                    peer_keys: vec![],
                    rule: vec![
                        RuleConfig {
                            action: "allow".to_string(),
                            network: "10.100.0.0/16".to_string(),
                            ports: Some("443,8080-8090".to_string()),
                            protocol: "tcp".to_string(),
                            description: Some("Allow HTTPS and dev ports".to_string()),
                        },
                        RuleConfig {
                            action: "deny".to_string(),
                            network: "10.100.50.0/24".to_string(),
                            ports: None,
                            protocol: "any".to_string(),
                            description: Some("Block sensitive subnet".to_string()),
                        },
                        RuleConfig {
                            action: "allow".to_string(),
                            network: "10.200.200.0/24".to_string(),
                            ports: None,
                            protocol: "any".to_string(),
                            description: Some("Allow VPN mesh".to_string()),
                        },
                    ],
                },
                RoleConfig {
                    name: "admin".to_string(),
                    peers: vec!["charlie".to_string()],
                    peer_keys: vec![],
                    rule: vec![RuleConfig {
                        action: "allow".to_string(),
                        network: "0.0.0.0/0".to_string(),
                        ports: None,
                        protocol: "any".to_string(),
                        description: Some("Full access".to_string()),
                    }],
                },
            ],
        }
    }

    fn rule(action: &str, network: &str, ports: Option<&str>, protocol: &str) -> RuleConfig {
        RuleConfig {
            action: action.to_string(),
            network: network.to_string(),
            ports: ports.map(str::to_string),
            protocol: protocol.to_string(),
            description: None,
        }
    }

    /// A single role bound to peer name "alice" with the given rules.
    fn single_role(default_action: &str, rules: Vec<RuleConfig>) -> PolicyConfig {
        PolicyConfig {
            enabled: true,
            default_action: default_action.to_string(),
            policy_path: None,
            role: vec![RoleConfig {
                name: "r".to_string(),
                peers: vec!["alice".to_string()],
                peer_keys: vec![],
                rule: rules,
            }],
        }
    }

    const ALICE: [u8; 32] = [1u8; 32];

    fn eval(
        engine: &mut PolicyEngine,
        dst: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
    ) -> PolicyAction {
        engine.evaluate(&ALICE, Some("alice"), dst, port, proto).0
    }

    // ── IPv6 packet builders ──

    fn ipv6_packet(first_next: u8, ext: &[u8], l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        let payload_len = (ext.len() + l4.len()) as u16;
        p[4..6].copy_from_slice(&payload_len.to_be_bytes());
        p[6] = first_next;
        p[7] = 64;
        p[8..24].copy_from_slice(&"fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        p[24..40].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(ext);
        p.extend_from_slice(l4);
        p
    }

    fn tcp_header(dst_port: u16) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[12] = 0x50;
        t
    }

    /// 8-byte extension header in the generic format (PadN filler).
    fn generic_ext(next: u8) -> Vec<u8> {
        vec![next, 0, 1, 4, 0, 0, 0, 0]
    }

    fn fragment_ext(next: u8, offset_units: u16, more: bool) -> Vec<u8> {
        let field = (offset_units << 3) | u16::from(more);
        let f = field.to_be_bytes();
        vec![next, 0, f[0], f[1], 0xde, 0xad, 0xbe, 0xef]
    }

    /// Policy denying TCP/22 to fd00::/16, allowing everything else there.
    fn ssh_deny_policy() -> PolicyEngine {
        PolicyEngine::new(&single_role(
            "deny",
            vec![
                rule("deny", "fd00::/16", Some("22"), "tcp"),
                rule("allow", "fd00::/16", None, "any"),
            ],
        ))
    }

    fn eval_packet(engine: &mut PolicyEngine, pkt: &[u8]) -> PolicyAction {
        let (_, dst, port, proto) = inspect_packet(pkt).expect("packet should parse");
        engine
            .evaluate(&ALICE, Some("alice"), dst, port, Some(proto))
            .0
    }

    #[test]
    fn normalize_peer_key_requires_full_key() {
        let full = [0xABu8; 32];
        let hex64 = hex::encode(full);
        assert_eq!(
            normalize_peer_key(&dybervpn_protocol::b64::encode(full)),
            Some(hex64.clone())
        );
        assert_eq!(normalize_peer_key(&hex64), Some(hex64));
        // Truncated fingerprints and short keys are rejected (H7).
        assert_eq!(normalize_peer_key("aabbccdd"), None); // 4 bytes
        assert_eq!(normalize_peer_key(&hex::encode([0u8; 16])), None); // 16 bytes
        assert_eq!(normalize_peer_key(""), None);
    }

    #[test]
    fn policy_binds_to_full_key_not_fingerprint() {
        let priv_key = [0x11u8; 32];
        let config = PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: None,
            role: vec![RoleConfig {
                name: "admin".to_string(),
                peers: vec![],
                peer_keys: vec![dybervpn_protocol::b64::encode(priv_key)],
                rule: vec![rule("allow", "0.0.0.0/0", None, "any")],
            }],
        };
        let mut engine = PolicyEngine::new(&config);
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        // Exact full key → allowed.
        let (action, _) = engine.evaluate(&priv_key, None, dst, Some(443), Some(6));
        assert!(matches!(action, PolicyAction::Allow));

        // Same first 4 bytes but differing tail → must NOT match (the exact
        // brute-force collision the old 4-byte fingerprint match permitted).
        let mut collision = priv_key;
        collision[31] ^= 0xFF;
        let (action, _) = engine.evaluate(&collision, None, dst, Some(443), Some(6));
        assert!(matches!(action, PolicyAction::Deny));
    }

    #[test]
    fn policy_rejects_truncated_fingerprint_entries() {
        // An old-style 8-hex fingerprint entry must be ignored, not matched.
        let config = PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: None,
            role: vec![RoleConfig {
                name: "admin".to_string(),
                peers: vec![],
                peer_keys: vec!["11111111".to_string()],
                rule: vec![rule("allow", "0.0.0.0/0", None, "any")],
            }],
        };
        let mut engine = PolicyEngine::new(&config);
        let key = [0x11u8; 32];
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let (action, _) = engine.evaluate(&key, None, dst, Some(443), Some(6));
        assert!(matches!(action, PolicyAction::Deny));
    }

    #[test]
    fn parse_cidr_rejects_oversized_prefix() {
        assert!(parse_cidr("10.0.0.0/33").is_none()); // M6
        assert!(parse_cidr("::/129").is_none());
        assert!(parse_cidr("10.0.0.0/24").is_some());
    }

    #[test]
    fn inspect_packet_rejects_bad_ihl_and_fragments() {
        // Minimal IPv4/TCP packet: IHL=5, dst port 443.
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        pkt[22] = 0x01;
        pkt[23] = 0xBB; // dst port 443
        let (_, _, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!(proto, 6);
        assert_eq!(port, Some(443));

        // M7: a malformed IHL (< 5) is rejected entirely.
        let mut bad = pkt.clone();
        bad[0] = 0x40;
        assert!(inspect_packet(&bad).is_none());

        // M7: a non-first fragment (fragment offset != 0) has no L4 header, so
        // the port must be reported as unknown.
        let mut frag = pkt.clone();
        frag[7] = 0x10; // fragment offset = 16
        let (_, _, port, _) = inspect_packet(&frag).unwrap();
        assert_eq!(port, None);
    }

    #[test]
    fn port_restricted_rule_denies_unknown_port() {
        let mut engine = PolicyEngine::new(&single_role(
            "deny",
            vec![rule("allow", "10.0.0.0/8", Some("443"), "tcp")],
        ));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(
            eval(&mut engine, dst, Some(443), Some(6)),
            PolicyAction::Allow
        );
        // M7: unknown port must not match the port-restricted allow rule.
        assert_eq!(eval(&mut engine, dst, None, Some(6)), PolicyAction::Deny);
    }

    #[test]
    fn malformed_rule_fails_closed() {
        let config = single_role(
            "allow",                                       // permissive default
            vec![rule("deny", "not-a-cidr", None, "any")], // malformed
        );
        let mut engine = PolicyEngine::new(&config);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        // M8: the malformed rule turns the whole role deny-all, so alice is
        // denied despite the permissive default.
        assert_eq!(
            eval(&mut engine, dst, Some(80), Some(6)),
            PolicyAction::Deny
        );
        // ...for IPv6 destinations too.
        let dst6 = IpAddr::V6("2001:db8::1".parse().unwrap());
        assert_eq!(
            eval(&mut engine, dst6, Some(80), Some(6)),
            PolicyAction::Deny
        );
        assert!(PolicyEngine::try_new(&config).is_err());
    }

    #[test]
    fn test_engineering_allowed_https() {
        let config = make_test_policy();
        let mut engine = PolicyEngine::new(&config);

        let peer_key = [0xAA; 32];
        let (action, rule) = engine.evaluate(
            &peer_key,
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(443),
            Some(6), // TCP
        );
        assert_eq!(action, PolicyAction::Allow);
        assert!(rule.contains("engineering"));
    }

    #[test]
    fn test_engineering_denied_ssh() {
        let config = make_test_policy();
        let mut engine = PolicyEngine::new(&config);

        let peer_key = [0xAA; 32];
        // SSH (port 22) not in allowed ports for engineering
        let (action, _rule) = engine.evaluate(
            &peer_key,
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(22),
            Some(6),
        );
        // Rule won't match (port 22 not in 443,8080-8090), falls to deny rule for subnet,
        // then to VPN mesh rule (wrong subnet), then to default deny
        assert_eq!(action, PolicyAction::Deny);
    }

    #[test]
    fn test_admin_full_access() {
        let config = make_test_policy();
        let mut engine = PolicyEngine::new(&config);

        let peer_key = [0xCC; 32];
        let (action, rule) = engine.evaluate(
            &peer_key,
            Some("charlie"),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            Some(22),
            Some(6),
        );
        assert_eq!(action, PolicyAction::Allow);
        assert!(rule.contains("admin"));
    }

    #[test]
    fn test_unknown_peer_default_deny() {
        let config = make_test_policy();
        let mut engine = PolicyEngine::new(&config);

        let peer_key = [0xFF; 32];
        let (action, rule) = engine.evaluate(
            &peer_key,
            Some("mallory"),
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(443),
            Some(6),
        );
        assert_eq!(action, PolicyAction::Deny);
        assert!(rule.contains("default"));
    }

    #[test]
    fn test_disabled_engine_allows_all() {
        let mut engine = PolicyEngine::disabled();

        let peer_key = [0xFF; 32];
        let (action, _) = engine.evaluate(
            &peer_key,
            None,
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(443),
            Some(6),
        );
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_port_range_parsing() {
        let ranges = parse_port_spec("80, 443, 8000-8999").unwrap();
        assert_eq!(ranges.len(), 3);
        assert!(ranges[0].contains(80));
        assert!(!ranges[0].contains(81));
        assert!(ranges[1].contains(443));
        assert!(ranges[2].contains(8000));
        assert!(ranges[2].contains(8500));
        assert!(ranges[2].contains(8999));
        assert!(!ranges[2].contains(9000));
        let full = parse_port_spec("0-65535").unwrap();
        assert!(full[0].contains(0) && full[0].contains(65535));
    }

    #[test]
    fn test_packet_inspection_ipv4_tcp() {
        // Minimal IPv4 + TCP packet
        let mut pkt = vec![0u8; 44]; // 20 (IP) + 20 (TCP) + 4 (data)
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]); // src
        pkt[16..20].copy_from_slice(&[10, 100, 5, 10]); // dst
                                                        // TCP dst port at offset 22-23
        pkt[22] = 0x01;
        pkt[23] = 0xBB; // port 443

        let (src, dst, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(dst, IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)));
        assert_eq!(port, Some(443));
        assert_eq!(proto, 6);
    }

    #[test]
    fn test_policy_from_json_file() {
        let dir =
            std::env::temp_dir().join(format!("dybervpn-policy-test-{}-json", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let policy_path = dir.join("policy.json");

        let roles = vec![RoleConfig {
            name: "test-role".to_string(),
            peers: vec!["testuser".to_string()],
            peer_keys: vec![],
            rule: vec![rule("allow", "10.0.0.0/8", None, "any")],
        }];

        let json = serde_json::to_string_pretty(&roles).unwrap();
        fs::write(&policy_path, &json).unwrap();

        let config = PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: Some(policy_path.to_string_lossy().to_string()),
            role: vec![],
        };

        let mut engine = PolicyEngine::new(&config);

        let peer_key = [0x11; 32];
        let (action, _) = engine.evaluate(
            &peer_key,
            Some("testuser"),
            IpAddr::V4(Ipv4Addr::new(10, 5, 5, 5)),
            Some(80),
            Some(6),
        );
        assert_eq!(action, PolicyAction::Allow);

        let (action, _) = engine.evaluate(
            &peer_key,
            Some("testuser"),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            Some(80),
            Some(6),
        );
        assert_eq!(action, PolicyAction::Deny); // Outside 10.0.0.0/8

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stats_tracking() {
        let config = make_test_policy();
        let mut engine = PolicyEngine::new(&config);

        let pk = [0xAA; 32];
        engine.evaluate(
            &pk,
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(443),
            Some(6),
        );
        engine.evaluate(
            &pk,
            Some("alice"),
            IpAddr::V4(Ipv4Addr::new(10, 100, 5, 10)),
            Some(22),
            Some(6),
        );

        let (allowed, denied) = engine.stats();
        assert_eq!(allowed, 1);
        assert_eq!(denied, 1);
    }

    // ─── TUN-7: IPv6 extension headers and unknown ports ─────────────────────

    #[test]
    fn ipv6_plain_tcp_ssh_is_denied() {
        let mut engine = ssh_deny_policy();
        let pkt = ipv6_packet(PROTO_TCP, &[], &tcp_header(22));
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Deny);
        let pkt = ipv6_packet(PROTO_TCP, &[], &tcp_header(443));
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Allow);
    }

    #[test]
    fn ipv6_destination_options_header_does_not_bypass_deny() {
        let mut engine = ssh_deny_policy();
        let pkt = ipv6_packet(EXT_DEST_OPTS, &generic_ext(PROTO_TCP), &tcp_header(22));
        let (_, _, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!(proto, PROTO_TCP, "upper-layer protocol, not Next Header");
        assert_eq!(port, Some(22));
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Deny);
    }

    #[test]
    fn ipv6_fragment_header_does_not_bypass_deny() {
        let mut engine = ssh_deny_policy();

        // First fragment (offset 0, more fragments): the TCP header is present.
        let first = ipv6_packet(
            EXT_FRAGMENT,
            &fragment_ext(PROTO_TCP, 0, true),
            &tcp_header(22),
        );
        let (_, _, port, proto) = inspect_packet(&first).unwrap();
        assert_eq!((proto, port), (PROTO_TCP, Some(22)));
        assert_eq!(eval_packet(&mut engine, &first), PolicyAction::Deny);

        // Non-first fragment: port unknown → the port-restricted deny matches.
        let later = ipv6_packet(EXT_FRAGMENT, &fragment_ext(PROTO_TCP, 3, false), &[0u8; 24]);
        let (_, _, port, proto) = inspect_packet(&later).unwrap();
        assert_eq!((proto, port), (PROTO_TCP, None));
        assert_eq!(eval_packet(&mut engine, &later), PolicyAction::Deny);
    }

    #[test]
    fn ipv6_long_extension_chain_is_walked() {
        let mut engine = ssh_deny_policy();
        let mut ext = generic_ext(EXT_ROUTING); // hop-by-hop
        ext.extend(generic_ext(EXT_FRAGMENT)); // routing
        ext.extend(fragment_ext(EXT_AH, 0, false)); // atomic fragment
        ext.extend([EXT_DEST_OPTS, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // AH, 12 bytes
        ext.extend(generic_ext(PROTO_TCP)); // destination options
        let pkt = ipv6_packet(EXT_HOP_BY_HOP, &ext, &tcp_header(22));
        let (_, _, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!((proto, port), (PROTO_TCP, Some(22)));
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Deny);
    }

    #[test]
    fn ipv6_malformed_header_chain_is_dropped() {
        // Extension header length runs past the end of the packet.
        let mut ext = generic_ext(PROTO_TCP);
        ext[1] = 10; // claims 88 bytes
        let pkt = ipv6_packet(EXT_DEST_OPTS, &ext, &tcp_header(22));
        assert!(inspect_packet(&pkt).is_none());

        // Truncated: Next Header says Destination Options but nothing follows.
        let pkt = ipv6_packet(EXT_DEST_OPTS, &[], &[]);
        assert!(inspect_packet(&pkt).is_none());

        // Hop-by-hop anywhere but first is invalid (RFC 8200).
        let pkt = ipv6_packet(
            EXT_DEST_OPTS,
            &[generic_ext(EXT_HOP_BY_HOP), generic_ext(PROTO_TCP)].concat(),
            &tcp_header(22),
        );
        assert!(inspect_packet(&pkt).is_none());

        // An absurdly long chain is rejected.
        let ext: Vec<u8> = (0..MAX_EXT_HEADERS + 1)
            .flat_map(|_| generic_ext(EXT_DEST_OPTS))
            .collect();
        let pkt = ipv6_packet(EXT_DEST_OPTS, &ext, &tcp_header(22));
        assert!(inspect_packet(&pkt).is_none());
    }

    #[test]
    fn ipv6_truncated_tcp_header_has_unknown_port() {
        let mut engine = ssh_deny_policy();
        let pkt = ipv6_packet(PROTO_TCP, &[], &[0x9c, 0x40]); // 2 bytes of TCP
        let (_, _, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!((proto, port), (PROTO_TCP, None));
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Deny);
    }

    #[test]
    fn ipv4_ah_header_is_skipped() {
        // IPv4 | AH (12 bytes) | TCP dport 22
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[9] = EXT_AH;
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        pkt.extend([PROTO_TCP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        pkt.extend(tcp_header(22));
        let (_, _, port, proto) = inspect_packet(&pkt).unwrap();
        assert_eq!((proto, port), (PROTO_TCP, Some(22)));
    }

    #[test]
    fn unknown_port_fails_closed_by_rule_type() {
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        // Deny rule with a port restriction MATCHES when the port is unknown.
        let mut engine = PolicyEngine::new(&single_role(
            "allow",
            vec![rule("deny", "10.0.0.0/8", Some("22"), "tcp")],
        ));
        assert_eq!(eval(&mut engine, dst, None, Some(6)), PolicyAction::Deny);
        assert_eq!(
            eval(&mut engine, dst, Some(80), Some(6)),
            PolicyAction::Allow
        );

        // ...also with protocol "any" for port-bearing protocols, but ICMP
        // (no ports at all) does not match a port rule.
        let mut engine = PolicyEngine::new(&single_role(
            "allow",
            vec![rule("deny", "10.0.0.0/8", Some("22"), "any")],
        ));
        assert_eq!(eval(&mut engine, dst, None, Some(17)), PolicyAction::Deny);
        assert_eq!(eval(&mut engine, dst, None, Some(1)), PolicyAction::Allow);
        assert_eq!(eval(&mut engine, dst, None, None), PolicyAction::Deny);

        // Allow rule with a port restriction does NOT match an unknown port.
        let mut engine = PolicyEngine::new(&single_role(
            "deny",
            vec![rule("allow", "10.0.0.0/8", Some("22"), "tcp")],
        ));
        assert_eq!(eval(&mut engine, dst, None, Some(6)), PolicyAction::Deny);
        assert_eq!(
            eval(&mut engine, dst, Some(22), Some(6)),
            PolicyAction::Allow
        );
    }

    #[test]
    fn unknown_protocol_fails_closed_by_rule_type() {
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut engine = PolicyEngine::new(&single_role(
            "allow",
            vec![rule("deny", "10.0.0.0/8", None, "udp")],
        ));
        assert_eq!(eval(&mut engine, dst, Some(53), None), PolicyAction::Deny);

        let mut engine = PolicyEngine::new(&single_role(
            "deny",
            vec![rule("allow", "10.0.0.0/8", None, "udp")],
        ));
        assert_eq!(eval(&mut engine, dst, Some(53), None), PolicyAction::Deny);
        assert_eq!(
            eval(&mut engine, dst, Some(53), Some(17)),
            PolicyAction::Allow
        );
    }

    #[test]
    fn icmp_rule_matches_icmpv6() {
        let mut engine = PolicyEngine::new(&single_role(
            "allow",
            vec![
                rule("deny", "::/0", None, "icmp"),
                rule("deny", "0.0.0.0/0", None, "icmp"),
            ],
        ));
        let dst6 = IpAddr::V6("fd00::1".parse().unwrap());
        let dst4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(
            eval(&mut engine, dst6, None, Some(PROTO_ICMPV6)),
            PolicyAction::Deny
        );
        assert_eq!(
            eval(&mut engine, dst4, None, Some(PROTO_ICMP)),
            PolicyAction::Deny
        );
        assert_eq!(
            eval(&mut engine, dst6, Some(443), Some(PROTO_TCP)),
            PolicyAction::Allow
        );

        // End to end: an ICMPv6 echo request parsed from the wire.
        let pkt = ipv6_packet(PROTO_ICMPV6, &[], &[128, 0, 0, 0, 0, 1, 0, 1]);
        assert_eq!(eval_packet(&mut engine, &pkt), PolicyAction::Deny);
    }

    // ─── TUN-8: strict parsing, fail closed ──────────────────────────────────

    #[test]
    fn port_spec_parsing_is_strict() {
        for bad in [
            "", ",", "443,", ",443", "abc", "22x", "+22", "-5", "5-", "90-80", "70000", "1-70000",
            "1-2-3", "80 443",
        ] {
            assert!(parse_port_spec(bad).is_err(), "'{}' must be rejected", bad);
        }
        assert!(parse_port_spec(" 22 , 80-81 ").is_ok());
    }

    #[test]
    fn protocol_parsing_is_strict() {
        assert_eq!(parse_protocol("any").unwrap(), None);
        assert_eq!(parse_protocol("TCP").unwrap(), Some(vec![6]));
        assert_eq!(parse_protocol("icmp").unwrap(), Some(vec![1, 58]));
        assert_eq!(parse_protocol("47").unwrap(), Some(vec![47]));
        for bad in ["tcpp", "256", "-1", "icmp6x", "6,17"] {
            assert!(parse_protocol(bad).is_err(), "'{}' must be rejected", bad);
        }
        assert!(parse_action("allow").is_ok());
        assert!(parse_action("alow").is_err());
    }

    #[test]
    fn malformed_ports_protocol_or_action_make_role_deny_all() {
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let bad_rules = [
            // A typo'd port list on a deny rule used to become "deny nothing".
            rule("deny", "10.0.0.0/8", Some("2x2"), "tcp"),
            // A reversed range used to never match.
            rule("deny", "10.0.0.0/8", Some("90-80"), "tcp"),
            // An unknown protocol used to become "any protocol".
            rule("allow", "10.0.0.0/8", None, "tcpp"),
            // An unknown action used to be treated as deny silently.
            rule("alow", "10.0.0.0/8", None, "any"),
            // Ports on a port-less protocol can never match.
            rule("deny", "10.0.0.0/8", Some("22"), "icmp"),
        ];
        for bad in bad_rules {
            let config = single_role(
                "allow",
                vec![bad.clone(), rule("allow", "0.0.0.0/0", None, "any")],
            );
            let mut engine = PolicyEngine::new(&config);
            assert_eq!(
                eval(&mut engine, dst, Some(22), Some(6)),
                PolicyAction::Deny,
                "rule {:?} must make the role deny-all",
                bad
            );
            assert!(PolicyEngine::try_new(&config).is_err());
        }
    }

    #[test]
    fn unloadable_policy_file_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "dybervpn-policy-test-{}-failclosed",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.json");

        let config = PolicyConfig {
            enabled: true,
            default_action: "allow".to_string(),
            policy_path: Some(policy_path.to_string_lossy().to_string()),
            // Permissive inline roles must NOT be used as a fallback.
            role: vec![RoleConfig {
                name: "inline".to_string(),
                peers: vec!["alice".to_string()],
                peer_keys: vec![],
                rule: vec![rule("allow", "0.0.0.0/0", None, "any")],
            }],
        };

        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut engine = PolicyEngine::new(&config);
        assert!(engine.load_error().is_some());
        let (action, name) = engine.evaluate(&ALICE, Some("alice"), dst, Some(80), Some(6));
        assert_eq!(action, PolicyAction::Deny);
        assert!(name.contains("fail-closed"));
        // Unknown peers too, despite default_action = "allow".
        let (action, _) = engine.evaluate(&[9u8; 32], None, dst, Some(80), Some(6));
        assert_eq!(action, PolicyAction::Deny);
        assert!(PolicyEngine::try_new(&config).is_err());

        // Unparseable file: still deny-all after a failed reload.
        fs::write(&policy_path, "{ not json").unwrap();
        assert!(engine.reload().is_err());
        assert_eq!(
            eval(&mut engine, dst, Some(80), Some(6)),
            PolicyAction::Deny
        );

        // Once the file is fixed, a reload restores normal evaluation.
        let roles = vec![RoleConfig {
            name: "file".to_string(),
            peers: vec!["alice".to_string()],
            peer_keys: vec![],
            rule: vec![rule("deny", "10.0.0.0/24", None, "any")],
        }];
        fs::write(&policy_path, serde_json::to_string(&roles).unwrap()).unwrap();
        engine.reload().unwrap();
        assert!(engine.load_error().is_none());
        assert_eq!(
            eval(&mut engine, dst, Some(80), Some(6)),
            PolicyAction::Deny
        );
        let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(
            eval(&mut engine, other, Some(80), Some(6)),
            PolicyAction::Allow,
            "configured default_action applies again after recovery"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // ─── TUN-9: role bindings ────────────────────────────────────────────────

    #[test]
    fn role_binding_by_full_key_in_peers_list() {
        let bob = [0xB0u8; 32];
        let config = PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: None,
            role: vec![RoleConfig {
                name: "eng".to_string(),
                peers: vec![dybervpn_protocol::b64::encode(bob)],
                peer_keys: vec![hex::encode(bob)], // duplicate binding is harmless
                rule: vec![rule("allow", "10.0.0.0/8", None, "any")],
            }],
        };
        let mut engine = PolicyEngine::new(&config);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        // A peer with no `name =` field is matched by its full key.
        let (action, rule_name) = engine.evaluate(&bob, None, dst, Some(80), Some(6));
        assert_eq!(action, PolicyAction::Allow);
        assert_eq!(rule_name, "eng:rule-0");
        let (action, _) = engine.evaluate(&[0xB1u8; 32], None, dst, Some(80), Some(6));
        assert_eq!(action, PolicyAction::Deny);
    }

    #[test]
    fn unmatched_role_bindings_reports_dead_entries() {
        let alice = [0xA1u8; 32];
        let bob = [0xB0u8; 32];
        let carol = [0xC0u8; 32];
        let config = PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: None,
            role: vec![RoleConfig {
                name: "eng".to_string(),
                peers: vec![
                    "alice".to_string(),                 // only a `# Peer: alice` comment → no match
                    dybervpn_protocol::b64::encode(bob), // full key → matches bob
                    "dave".to_string(),                  // name = "dave" → matches
                ],
                peer_keys: vec![hex::encode(carol), "deadbeef".to_string()],
                rule: vec![rule("allow", "10.0.0.0/8", None, "any")],
            }],
        };
        let engine = PolicyEngine::new(&config);
        let known = vec![
            (None, dybervpn_protocol::b64::encode(alice)),
            (None, dybervpn_protocol::b64::encode(bob)),
            (
                Some("dave".to_string()),
                dybervpn_protocol::b64::encode(carol),
            ),
        ];
        let unmatched = engine.unmatched_role_bindings(&known);
        assert_eq!(unmatched.len(), 2, "{:?}", unmatched);
        assert!(unmatched[0].contains("\"alice\""));
        assert!(unmatched[1].contains("\"deadbeef\""));
        assert_eq!(engine.warn_unmatched_role_bindings(&known), 2);

        // Hex-encoded known keys are accepted too.
        let known_hex = vec![
            (Some("alice".to_string()), hex::encode(alice)),
            (None, hex::encode(bob)),
            (Some("dave".to_string()), hex::encode(carol)),
        ];
        assert_eq!(engine.unmatched_role_bindings(&known_hex).len(), 1);
    }
}

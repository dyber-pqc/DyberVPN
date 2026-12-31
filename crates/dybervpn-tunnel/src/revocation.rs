//! Key Revocation & Rotation — Enterprise Key Lifecycle Management
//!
//! Provides:
//! - **CRL (Certificate Revocation List)**: A JSON file listing revoked public keys.
//!   Checked on every handshake attempt and periodically scanned for existing sessions.
//! - **Key expiry**: Peers can have a `valid_until` timestamp; after expiry they are
//!   treated as revoked.
//! - **Automatic rotation**: Configurable session key max age. When exceeded, the
//!   daemon forces a re-handshake (already in timer loop — this module adds CRL support).
//! - **Hot-reload**: The CRL file is re-read on SIGHUP alongside the main config,
//!   and the daemon also reloads it within seconds when the file changes.
//! - **Fail closed**: a CRL file that exists but cannot be read or parsed is a
//!   startup error (see [`RevocationEngine::startup_error`]); a failed reload
//!   keeps the previously loaded list in force.
//!
//! # Revocation File Format
//!
//! ```json
//! {
//!   "version": 1,
//!   "updated_at": "2026-02-24T12:00:00Z",
//!   "revoked_keys": [
//!     {
//!       "public_key_fingerprint": "aabbccdd",
//!       "name": "bob-laptop",
//!       "revoked_at": "2026-02-24T11:00:00Z",
//!       "reason": "employee_departed",
//!       "revoked_by": "admin@dyber.com"
//!     }
//!   ]
//! }
//! ```
//!
//! # Configuration
//!
//! ```toml
//! [security]
//! crl_path = "/etc/dybervpn/revoked-keys.json"
//! key_max_age_hours = 720          # 30 days — force full key rotation
//! session_max_age_hours = 24       # Force re-handshake every 24h
//! check_interval_secs = 300        # How often to scan for expired/revoked peers
//! auto_disconnect_revoked = true   # Drop sessions for revoked keys immediately
//! ```

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Current wall-clock time in seconds since the Unix epoch.
fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ─── Data Structures ─────────────────────────────────────────────────────────

/// Top-level CRL file structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationList {
    /// File format version (currently 1)
    pub version: u32,
    /// When this CRL was last updated (RFC 3339)
    pub updated_at: String,
    /// List of revoked key entries
    pub revoked_keys: Vec<RevokedKeyEntry>,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at: chrono::Utc::now().to_rfc3339(),
            revoked_keys: Vec::new(),
        }
    }
}

/// A single revoked key entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedKeyEntry {
    /// First 8+ hex characters of the public key (fingerprint)
    pub public_key_fingerprint: String,
    /// Full public key in base64 (optional — fingerprint is usually enough)
    #[serde(default)]
    pub public_key_full: Option<String>,
    /// Human-readable peer name
    #[serde(default)]
    pub name: Option<String>,
    /// RFC 3339 timestamp of revocation
    pub revoked_at: String,
    /// Reason for revocation
    pub reason: RevocationReason,
    /// Who performed the revocation (admin email/ID)
    #[serde(default)]
    pub revoked_by: Option<String>,
    /// Optional expiry for the revocation (for temporary suspensions)
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Standard revocation reasons
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// Employee left the organization
    EmployeeDeparted,
    /// Key suspected compromised
    KeyCompromised,
    /// Device lost or stolen
    DeviceLost,
    /// Replaced by a new key
    KeySuperseded,
    /// Policy violation
    PolicyViolation,
    /// Administrative action
    Administrative,
    /// Temporary suspension
    Suspended,
    /// Other (freeform)
    Other(String),
}

impl std::fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmployeeDeparted => write!(f, "employee_departed"),
            Self::KeyCompromised => write!(f, "key_compromised"),
            Self::DeviceLost => write!(f, "device_lost"),
            Self::KeySuperseded => write!(f, "key_superseded"),
            Self::PolicyViolation => write!(f, "policy_violation"),
            Self::Administrative => write!(f, "administrative"),
            Self::Suspended => write!(f, "suspended"),
            Self::Other(s) => write!(f, "other: {}", s),
        }
    }
}

/// Configuration for key lifecycle management
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Path to the CRL file
    #[serde(default)]
    pub crl_path: Option<String>,

    /// Maximum age of a peer's static key in hours (0 = no limit)
    #[serde(default = "default_key_max_age")]
    pub key_max_age_hours: u64,

    /// Maximum session age in hours before forced re-handshake
    #[serde(default = "default_session_max_age")]
    pub session_max_age_hours: u64,

    /// How often (in seconds) to check for expired/revoked peers
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,

    /// Whether to immediately disconnect peers with revoked keys
    #[serde(default = "default_true")]
    pub auto_disconnect_revoked: bool,
}

fn default_key_max_age() -> u64 {
    720
} // 30 days
fn default_session_max_age() -> u64 {
    24
}
fn default_check_interval() -> u64 {
    300
} // 5 minutes
fn default_true() -> bool {
    true
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            crl_path: None,
            key_max_age_hours: 720,
            session_max_age_hours: 24,
            check_interval_secs: 300,
            auto_disconnect_revoked: true,
        }
    }
}

// ─── Revocation Engine ──────────────────────────────────────────────────────

/// Action to take for a revoked/expired peer
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatus {
    /// Key is valid, proceed normally
    Valid,
    /// Key has been explicitly revoked
    Revoked(String), // reason
    /// Key has expired (past valid_until or key_max_age)
    Expired(String), // detail
    /// Key is temporarily suspended
    Suspended(String),
}

/// Identity of the CRL file on disk, used to notice when it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrlFileState {
    /// No file at `crl_path`
    Missing,
    /// The file's metadata could not be read
    Unreadable,
    /// File present with this modification time, size and (on Unix) inode
    Present {
        modified: Option<SystemTime>,
        len: u64,
        inode: u64,
    },
}

impl CrlFileState {
    fn of(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => {
                #[cfg(unix)]
                let inode = {
                    use std::os::unix::fs::MetadataExt;
                    meta.ino()
                };
                #[cfg(not(unix))]
                let inode = 0;
                Self::Present {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                    inode,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::Missing,
            Err(_) => Self::Unreadable,
        }
    }
}

/// A temp-file name next to `path` that no other writer uses: it carries the
/// process id and a random suffix (security audit TUN-17).
fn unique_tmp_path(path: &Path) -> PathBuf {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    // RandomState is seeded from the OS RNG; mix in a counter and the clock so
    // two temp names from one process never repeat.
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    let suffix = hasher.finish();

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    path.with_file_name(format!(
        ".{}.{}.{:016x}.tmp",
        file_name,
        std::process::id(),
        suffix
    ))
}

/// Replace `path` atomically: write a uniquely named temp file next to it
/// (created exclusively, so it can never be another writer's file or a
/// pre-placed link), flush it to disk, then rename it over `path`.
fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    let tmp = unique_tmp_path(path);
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();

    result.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("write {}: {}", path.display(), e)
    })
}

/// The revocation engine — checks keys against the CRL
pub struct RevocationEngine {
    /// Path to the CRL file
    crl_path: Option<PathBuf>,
    /// In-memory CRL indexed by fingerprint
    revoked: HashMap<String, RevokedKeyEntry>,
    /// When the CRL was last loaded
    last_loaded: Option<Instant>,
    /// Security config
    config: SecurityConfig,
    /// Peer provisioning timestamps: public key → wall-clock unix seconds when
    /// the key was first seen. Persisted to `seen_path` so key-age expiry
    /// survives daemon restarts (security audit M4 / TUN-11).
    peer_first_seen: HashMap<[u8; 32], u64>,
    /// Where `peer_first_seen` is persisted (`<crl_path>.seen.json` by
    /// default; the daemon sets a sidecar next to its config when no CRL is
    /// configured).
    seen_path: Option<PathBuf>,
    /// Why the CRL could not be loaded when the engine was created. The
    /// daemon refuses to start while this is set (security audit TUN-17).
    load_error: Option<String>,
    /// State of the CRL file the last time it was examined
    crl_file_state: Option<CrlFileState>,
}

impl RevocationEngine {
    /// Create a new revocation engine from config.
    ///
    /// A CRL file that exists but cannot be read or parsed does not make this
    /// fail; the error is kept in [`startup_error`](Self::startup_error), the
    /// engine refuses to overwrite that file, and the daemon refuses to start.
    /// Use [`try_new`](Self::try_new) to get the error directly.
    pub fn new(config: SecurityConfig) -> Self {
        let crl_path = config.crl_path.as_ref().map(PathBuf::from);
        let mut engine = Self {
            seen_path: crl_path.as_ref().map(|p| p.with_extension("seen.json")),
            crl_path,
            revoked: HashMap::new(),
            last_loaded: None,
            config,
            peer_first_seen: HashMap::new(),
            load_error: None,
            crl_file_state: None,
        };

        // Load CRL if path is configured
        if let Some(path) = engine.crl_path.clone() {
            let state = CrlFileState::of(&path);
            engine.crl_file_state = Some(state);
            if state == CrlFileState::Missing {
                tracing::info!(
                    "CRL file {} does not exist yet (will be created on first revocation)",
                    path.display()
                );
            } else {
                match engine.load_crl(&path) {
                    Ok(count) => {
                        tracing::info!(
                            "Loaded CRL with {} revoked keys from {}",
                            count,
                            path.display()
                        );
                    }
                    Err(e) => {
                        // Fail closed: an unreadable or corrupt CRL must not
                        // silently become an empty one (TUN-17).
                        tracing::error!("Failed to load CRL from {}: {}", path.display(), e);
                        engine.load_error = Some(e);
                    }
                }
            }
        }

        // Load persisted first-seen timestamps so key-age expiry survives a
        // restart (M4). Best-effort: absence just means we start fresh.
        engine.peer_first_seen = engine.load_seen();

        engine
    }

    /// Create a new revocation engine, failing if a configured CRL file exists
    /// but cannot be read or parsed.
    pub fn try_new(config: SecurityConfig) -> Result<Self, String> {
        let engine = Self::new(config);
        match engine.load_error {
            Some(ref e) => Err(e.clone()),
            None => Ok(engine),
        }
    }

    /// Why the CRL could not be loaded at startup, if it could not.
    pub fn startup_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Path of the CRL file, if one is configured.
    pub fn crl_path(&self) -> Option<&Path> {
        self.crl_path.as_deref()
    }

    /// Path to the sidecar file holding first-seen timestamps.
    pub fn seen_path(&self) -> Option<&Path> {
        self.seen_path.as_deref()
    }

    /// Persist first-seen timestamps to `path` (used when no CRL path is
    /// configured, so key-age expiry still survives restarts — TUN-11).
    ///
    /// Timestamps already on disk are merged with the ones in memory; the
    /// earlier time wins for a key known to both.
    pub fn set_seen_path(&mut self, path: PathBuf) {
        self.seen_path = Some(path);
        let on_disk = self.load_seen();
        let mut merged = on_disk.clone();
        for (key, seen) in &self.peer_first_seen {
            merged
                .entry(*key)
                .and_modify(|v| *v = (*v).min(*seen))
                .or_insert(*seen);
        }
        self.peer_first_seen = merged;
        if self.peer_first_seen != on_disk {
            self.save_seen();
        }
    }

    /// Load the persisted first-seen map (full-key hex → unix seconds).
    fn load_seen(&self) -> HashMap<[u8; 32], u64> {
        let Some(path) = self.seen_path.as_ref() else {
            return HashMap::new();
        };
        let raw: HashMap<String, u64> = match fs::read_to_string(path) {
            Ok(s) => match serde_json::from_str(&s) {
                Ok(map) => map,
                Err(e) => {
                    tracing::warn!(
                        "Ignoring unreadable key first-seen file {}: {}",
                        path.display(),
                        e
                    );
                    HashMap::new()
                }
            },
            Err(_) => HashMap::new(),
        };
        raw.into_iter()
            .filter_map(|(hex_key, seen)| {
                let bytes = hex::decode(hex_key).ok()?;
                let key: [u8; 32] = bytes.try_into().ok()?;
                Some((key, seen))
            })
            .collect()
    }

    /// Persist the first-seen map atomically (best-effort).
    fn save_seen(&self) {
        let Some(path) = self.seen_path.as_ref() else {
            return;
        };
        let raw: HashMap<String, u64> = self
            .peer_first_seen
            .iter()
            .map(|(key, seen)| (hex::encode(key), *seen))
            .collect();
        match serde_json::to_string(&raw) {
            Ok(json) => {
                if let Err(e) = atomic_write(path, json.as_bytes()) {
                    tracing::warn!("Failed to persist key first-seen times: {}", e);
                }
            }
            Err(e) => tracing::warn!("Failed to serialize key first-seen times: {}", e),
        }
    }

    /// Create a disabled revocation engine
    pub fn disabled() -> Self {
        Self {
            crl_path: None,
            revoked: HashMap::new(),
            last_loaded: None,
            config: SecurityConfig::default(),
            peer_first_seen: HashMap::new(),
            seen_path: None,
            load_error: None,
            crl_file_state: None,
        }
    }

    /// Check the status of a peer's key
    pub fn check_key(&self, peer_key: &[u8; 32], _peer_name: Option<&str>) -> KeyStatus {
        if !self.revoked.is_empty() {
            let fingerprint = hex::encode(&peer_key[..4]);
            let fingerprint_long = hex::encode(&peer_key[..8]);

            // Check CRL — try short and long fingerprints
            for fp in &[&fingerprint, &fingerprint_long] {
                if let Some(entry) = self.revoked.get(*fp) {
                    // M3: when the full key is recorded, require an exact match so
                    // two distinct keys sharing a short fingerprint prefix aren't
                    // conflated (a collision could falsely revoke a legitimate key,
                    // or be ground out deliberately to lock a target out).
                    if let Some(ref full) = entry.public_key_full {
                        if full != &dybervpn_protocol::b64::encode(peer_key) {
                            continue;
                        }
                    }

                    // Check if suspension has expired
                    if entry.reason == RevocationReason::Suspended {
                        if let Some(ref expires) = entry.expires_at {
                            if let Ok(exp) = chrono::DateTime::parse_from_rfc3339(expires) {
                                if exp > chrono::Utc::now() {
                                    return KeyStatus::Suspended(format!(
                                        "suspended until {}",
                                        expires
                                    ));
                                }
                                // Suspension expired — key is valid again
                                continue;
                            }
                        }
                        return KeyStatus::Suspended("suspended indefinitely".to_string());
                    }

                    return KeyStatus::Revoked(entry.reason.to_string());
                }
            }
        }

        // Check key age if key_max_age is configured. Age is measured from the
        // persisted wall-clock first-seen time (M4), so it is not reset by a
        // daemon restart.
        if self.config.key_max_age_hours > 0 {
            if let Some(first_seen) = self.peer_first_seen.get(peer_key) {
                let age_hours = now_unix_secs().saturating_sub(*first_seen) / 3600;
                if age_hours > self.config.key_max_age_hours {
                    return KeyStatus::Expired(format!(
                        "key age {} hours exceeds max {} hours",
                        age_hours, self.config.key_max_age_hours
                    ));
                }
            }
        }

        KeyStatus::Valid
    }

    /// Register a peer as "first seen" for key age tracking
    pub fn register_peer(&mut self, peer_key: &[u8; 32]) {
        use std::collections::hash_map::Entry;
        let inserted = match self.peer_first_seen.entry(*peer_key) {
            Entry::Vacant(e) => {
                e.insert(now_unix_secs());
                true
            }
            Entry::Occupied(_) => false,
        };
        if inserted {
            // Persist so the key's age is measured from its true first-seen
            // time, not from when the current process started (M4).
            self.save_seen();
        }
    }

    /// Check if a key is on the CRL (revoked, or suspended right now).
    ///
    /// This does not cover key-age expiry; use [`is_blocked`](Self::is_blocked)
    /// to decide whether a peer may handshake or exchange traffic.
    pub fn is_revoked(&self, peer_key: &[u8; 32]) -> bool {
        matches!(
            self.check_key(peer_key, None),
            KeyStatus::Revoked(_) | KeyStatus::Suspended(_)
        )
    }

    /// Check if a key must not be used: revoked, suspended, or expired
    /// (older than `key_max_age_hours`). This is the check for the handshake
    /// and per-packet paths (security audit TUN-11).
    pub fn is_blocked(&self, peer_key: &[u8; 32]) -> bool {
        self.check_key(peer_key, None) != KeyStatus::Valid
    }

    /// Revoke a key and write to CRL file
    pub fn revoke_key(
        &mut self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        reason: RevocationReason,
        revoked_by: Option<&str>,
    ) -> Result<(), String> {
        self.ensure_writable()?;
        let fingerprint = hex::encode(&peer_key[..4]);
        let fingerprint_long = hex::encode(&peer_key[..8]);

        let entry = RevokedKeyEntry {
            public_key_fingerprint: fingerprint_long.clone(),
            public_key_full: Some(dybervpn_protocol::b64::encode(peer_key)),
            name: peer_name.map(String::from),
            revoked_at: chrono::Utc::now().to_rfc3339(),
            reason: reason.clone(),
            revoked_by: revoked_by.map(String::from),
            expires_at: None,
        };

        self.revoked.insert(fingerprint.clone(), entry.clone());
        self.revoked.insert(fingerprint_long, entry);

        // Persist to file
        self.save_crl()?;

        tracing::info!(
            "Key revoked: {} ({}) reason: {}",
            fingerprint,
            peer_name.unwrap_or("unnamed"),
            reason,
        );

        Ok(())
    }

    /// Suspend a key temporarily
    pub fn suspend_key(
        &mut self,
        peer_key: &[u8; 32],
        peer_name: Option<&str>,
        expires_at: Option<&str>,
        revoked_by: Option<&str>,
    ) -> Result<(), String> {
        self.ensure_writable()?;
        let fingerprint = hex::encode(&peer_key[..4]);
        let fingerprint_long = hex::encode(&peer_key[..8]);

        let entry = RevokedKeyEntry {
            public_key_fingerprint: fingerprint_long.clone(),
            public_key_full: Some(dybervpn_protocol::b64::encode(peer_key)),
            name: peer_name.map(String::from),
            revoked_at: chrono::Utc::now().to_rfc3339(),
            reason: RevocationReason::Suspended,
            revoked_by: revoked_by.map(String::from),
            expires_at: expires_at.map(String::from),
        };

        self.revoked.insert(fingerprint, entry.clone());
        self.revoked.insert(fingerprint_long, entry);
        self.save_crl()?;

        Ok(())
    }

    /// Un-revoke / un-suspend a key
    pub fn reinstate_key(&mut self, peer_key: &[u8; 32]) -> Result<(), String> {
        self.ensure_writable()?;
        let fingerprint = hex::encode(&peer_key[..4]);
        let fingerprint_long = hex::encode(&peer_key[..8]);

        self.revoked.remove(&fingerprint);
        self.revoked.remove(&fingerprint_long);
        self.save_crl()?;

        tracing::info!("Key reinstated: {}", fingerprint);
        Ok(())
    }

    /// Reload CRL from disk (called on SIGHUP).
    ///
    /// On failure the previously loaded CRL stays in force and the error is
    /// returned (fail closed — TUN-17).
    pub fn reload(&mut self) -> Result<usize, String> {
        let Some(path) = self.crl_path.clone() else {
            return Ok(0);
        };
        let state = CrlFileState::of(&path);
        self.crl_file_state = Some(state);
        // Nothing was ever loaded and nothing is there: still no CRL.
        if state == CrlFileState::Missing && self.last_loaded.is_none() && self.revoked.is_empty() {
            return Ok(0);
        }
        let count = self.load_crl(&path)?;
        tracing::info!("CRL reloaded: {} revoked keys", count);
        Ok(count)
    }

    /// Reload the CRL if the file changed since it was last examined (new
    /// modification time, size or inode).
    ///
    /// Returns `Ok(Some(count))` after a successful reload, `Ok(None)` if
    /// nothing changed (or no CRL is configured), and `Err` if the file
    /// changed but could not be loaded — the previous CRL then stays in force.
    /// A given change is reported once; the next call returns `Ok(None)` until
    /// the file changes again.
    pub fn reload_if_changed(&mut self) -> Result<Option<usize>, String> {
        let Some(path) = self.crl_path.clone() else {
            return Ok(None);
        };
        let state = CrlFileState::of(&path);
        if self.crl_file_state == Some(state) {
            return Ok(None);
        }
        self.crl_file_state = Some(state);

        match state {
            // Nothing was ever loaded and nothing is there: still no CRL.
            CrlFileState::Missing if self.last_loaded.is_none() && self.revoked.is_empty() => {
                return Ok(None)
            }
            CrlFileState::Missing => {
                return Err(format!(
                    "CRL file {} disappeared; keeping the previously loaded list",
                    path.display()
                ));
            }
            CrlFileState::Unreadable => {
                return Err(format!(
                    "cannot read the metadata of CRL file {}; keeping the previously loaded list",
                    path.display()
                ));
            }
            CrlFileState::Present { .. } => {}
        }

        let count = self.load_crl(&path)?;
        tracing::info!(
            "CRL file {} changed: {} revoked keys loaded",
            path.display(),
            count
        );
        Ok(Some(count))
    }

    /// Get all revoked entries
    pub fn list_revoked(&self) -> Vec<&RevokedKeyEntry> {
        // Deduplicate (we store both short and long fingerprints)
        let mut seen = std::collections::HashSet::new();
        self.revoked
            .values()
            .filter(|e| seen.insert(e.public_key_fingerprint.clone()))
            .collect()
    }

    /// Get the session max age from config (in seconds)
    pub fn session_max_age_secs(&self) -> u64 {
        self.config.session_max_age_hours * 3600
    }

    /// Whether to auto-disconnect revoked peers
    pub fn auto_disconnect(&self) -> bool {
        self.config.auto_disconnect_revoked
    }

    /// Check interval in seconds
    pub fn check_interval_secs(&self) -> u64 {
        self.config.check_interval_secs
    }

    // ─── Internal ────────────────────────────────────────────────────────

    /// Refuse to rewrite a CRL file that exists but could not be loaded:
    /// writing would replace its (unknown) entries with ours.
    fn ensure_writable(&self) -> Result<(), String> {
        match self.load_error {
            Some(ref e) => Err(format!(
                "refusing to modify the CRL because the existing file could not be loaded ({}); \
                 fix or remove it first",
                e
            )),
            None => Ok(()),
        }
    }

    fn load_crl(&mut self, path: &Path) -> Result<usize, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;

        let crl: RevocationList = serde_json::from_str(&content)
            .map_err(|e| format!("parse {}: {}", path.display(), e))?;

        // Build the new index completely before replacing the old one, so a
        // failure can never leave a partial CRL in force.
        let mut revoked = HashMap::new();
        for entry in &crl.revoked_keys {
            let fp = &entry.public_key_fingerprint;
            revoked.insert(fp.clone(), entry.clone());
            // Also index by short fingerprint (first 8 chars)
            if let Some(short) = fp.get(..8) {
                revoked.insert(short.to_string(), entry.clone());
            }
        }

        self.revoked = revoked;
        self.load_error = None;
        self.last_loaded = Some(Instant::now());
        Ok(crl.revoked_keys.len())
    }

    fn save_crl(&self) -> Result<(), String> {
        let path = match &self.crl_path {
            Some(p) => p.clone(),
            None => return Err("No CRL path configured".to_string()),
        };

        // Deduplicate entries for serialization
        let mut seen = std::collections::HashSet::new();
        let entries: Vec<RevokedKeyEntry> = self
            .revoked
            .values()
            .filter(|e| seen.insert(e.public_key_fingerprint.clone()))
            .cloned()
            .collect();

        let crl = RevocationList {
            version: 1,
            updated_at: chrono::Utc::now().to_rfc3339(),
            revoked_keys: entries,
        };

        let json =
            serde_json::to_string_pretty(&crl).map_err(|e| format!("serialize CRL: {}", e))?;

        // Atomic write with a per-writer temp file, then rename (TUN-17).
        atomic_write(&path, json.as_bytes())?;

        tracing::debug!("CRL saved to {}", path.display());
        Ok(())
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a test engine with a unique temp CRL path so save_crl() works.
    /// Each call gets its own directory to avoid parallel test interference.
    fn test_engine(name: &str) -> (RevocationEngine, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("dybervpn-rev-{}-{}", name, std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let crl_path = dir.join("test-crl.json");
        let config = SecurityConfig {
            crl_path: Some(crl_path.to_string_lossy().to_string()),
            ..Default::default()
        };
        (RevocationEngine::new(config), dir)
    }

    #[test]
    fn test_check_clean_key() {
        let engine = RevocationEngine::disabled();
        let key = [0xAA; 32];
        assert_eq!(engine.check_key(&key, Some("test")), KeyStatus::Valid);
    }

    #[test]
    fn test_revoke_and_check() {
        let (mut engine, dir) = test_engine("revoke");
        let key = [0xBB; 32];

        assert!(!engine.is_revoked(&key));

        engine
            .revoke_key(
                &key,
                Some("bob"),
                RevocationReason::EmployeeDeparted,
                Some("admin"),
            )
            .unwrap();

        assert!(engine.is_revoked(&key));
        match engine.check_key(&key, Some("bob")) {
            KeyStatus::Revoked(reason) => assert!(reason.contains("employee_departed")),
            other => panic!("Expected Revoked, got {:?}", other),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_age_expiry_persists_across_restart() {
        // M4: a key older than key_max_age_hours must stay expired after a
        // daemon restart — age is measured from persisted wall-clock time, not
        // from an in-memory Instant that resets on restart.
        let (mut engine, dir) = test_engine("age");
        engine.config.key_max_age_hours = 1;
        let key = [0x5Au8; 32];

        // Simulate the key having first been seen 2 hours ago.
        engine
            .peer_first_seen
            .insert(key, now_unix_secs().saturating_sub(2 * 3600));
        engine.save_seen();

        // A fresh engine (as if the daemon restarted) loads the persisted time.
        let config = SecurityConfig {
            crl_path: engine
                .crl_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            key_max_age_hours: 1,
            ..Default::default()
        };
        let engine2 = RevocationEngine::new(config);
        match engine2.check_key(&key, None) {
            KeyStatus::Expired(_) => {}
            other => panic!("expected Expired after restart, got {:?}", other),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocation_requires_full_key_match() {
        // M3: revoking one key must not revoke a different key that shares the
        // same short fingerprint prefix.
        let (mut engine, dir) = test_engine("collision");
        let victim = [0xABu8; 32];
        engine
            .revoke_key(
                &victim,
                Some("real"),
                RevocationReason::KeyCompromised,
                None,
            )
            .unwrap();
        assert!(engine.is_revoked(&victim));

        let mut collision = victim;
        collision[31] ^= 0xFF; // same prefix, different key
        assert!(
            !engine.is_revoked(&collision),
            "a key sharing only the fingerprint prefix must not be revoked"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_suspend_and_reinstate() {
        let (mut engine, dir) = test_engine("suspend");
        let key = [0xCC; 32];

        engine
            .suspend_key(&key, Some("charlie"), None, Some("admin"))
            .unwrap();

        assert!(engine.is_revoked(&key));
        assert!(matches!(
            engine.check_key(&key, None),
            KeyStatus::Suspended(_)
        ));

        engine.reinstate_key(&key).unwrap();
        assert!(!engine.is_revoked(&key));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_crl_file_roundtrip() {
        let dir = std::env::temp_dir().join("dybervpn-crl-test");
        let _ = fs::create_dir_all(&dir);
        let crl_path = dir.join("test-crl.json");

        let config = SecurityConfig {
            crl_path: Some(crl_path.to_string_lossy().to_string()),
            ..Default::default()
        };

        let mut engine = RevocationEngine::new(config.clone());

        let key1 = [0x11; 32];
        let key2 = [0x22; 32];

        engine
            .revoke_key(&key1, Some("alice"), RevocationReason::KeyCompromised, None)
            .unwrap();
        engine
            .revoke_key(
                &key2,
                Some("bob"),
                RevocationReason::DeviceLost,
                Some("admin"),
            )
            .unwrap();

        // Verify file exists and is valid JSON
        let content = fs::read_to_string(&crl_path).unwrap();
        let crl: RevocationList = serde_json::from_str(&content).unwrap();
        assert_eq!(crl.version, 1);
        assert_eq!(crl.revoked_keys.len(), 2);

        // Create a new engine from the same file — should load the CRL
        let engine2 = RevocationEngine::new(config);
        assert!(engine2.is_revoked(&key1));
        assert!(engine2.is_revoked(&key2));
        assert!(!engine2.is_revoked(&[0x33; 32]));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_crl_is_a_startup_error_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("dybervpn-rev-corrupt-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let crl_path = dir.join("crl.json");
        fs::write(&crl_path, b"{ this is not json").unwrap();
        let config = SecurityConfig {
            crl_path: Some(crl_path.to_string_lossy().to_string()),
            ..Default::default()
        };

        assert!(RevocationEngine::try_new(config.clone()).is_err());
        let mut engine = RevocationEngine::new(config);
        assert!(engine.startup_error().is_some());

        // Writing would silently replace the unreadable entries: refuse.
        assert!(engine
            .revoke_key(&[0x44; 32], None, RevocationReason::Administrative, None)
            .is_err());
        assert_eq!(fs::read_to_string(&crl_path).unwrap(), "{ this is not json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_crl_file_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("dybervpn-rev-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let config = SecurityConfig {
            crl_path: Some(dir.join("crl.json").to_string_lossy().to_string()),
            ..Default::default()
        };
        assert!(RevocationEngine::try_new(config).is_ok());
    }

    #[test]
    fn failed_reload_keeps_previous_crl() {
        let (mut engine, dir) = test_engine("keep-prev");
        let key = [0x66; 32];
        engine
            .revoke_key(&key, None, RevocationReason::KeyCompromised, None)
            .unwrap();
        let crl_path = engine.crl_path().unwrap().to_path_buf();

        fs::write(&crl_path, b"garbage").unwrap();
        assert!(engine.reload().is_err());
        assert!(engine.is_revoked(&key), "previous CRL must stay in force");

        // A changed-but-broken file is reported once, then not again.
        fs::write(&crl_path, b"more garbage!").unwrap();
        assert!(engine.reload_if_changed().is_err());
        assert!(matches!(engine.reload_if_changed(), Ok(None)));
        assert!(engine.is_revoked(&key));

        // Deleting the file also keeps the previous list.
        fs::remove_file(&crl_path).unwrap();
        assert!(engine.reload_if_changed().is_err());
        assert!(engine.is_revoked(&key));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_if_changed_picks_up_external_writes() {
        let (mut engine, dir) = test_engine("watch");
        let key = [0x77; 32];
        assert!(matches!(engine.reload_if_changed(), Ok(None)));

        // Another process (e.g. `dybervpn revoke-key`) writes the CRL.
        let config = SecurityConfig {
            crl_path: engine.crl_path().map(|p| p.to_string_lossy().to_string()),
            ..Default::default()
        };
        let mut writer = RevocationEngine::new(config);
        writer
            .revoke_key(&key, Some("x"), RevocationReason::DeviceLost, None)
            .unwrap();

        assert!(matches!(engine.reload_if_changed(), Ok(Some(1))));
        assert!(engine.is_blocked(&key));
        assert!(matches!(engine.reload_if_changed(), Ok(None)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_key_is_blocked_but_not_revoked() {
        let mut engine = RevocationEngine::disabled();
        engine.config.key_max_age_hours = 1;
        let key = [0x88; 32];
        engine
            .peer_first_seen
            .insert(key, now_unix_secs().saturating_sub(3 * 3600));
        assert!(!engine.is_revoked(&key));
        assert!(engine.is_blocked(&key));
        assert!(!engine.is_blocked(&[0x89; 32]));
    }

    #[test]
    fn first_seen_persists_without_crl_path() {
        let dir = std::env::temp_dir().join(format!("dybervpn-rev-seen-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let seen = dir.join("server.key-seen.json");
        let _ = fs::remove_file(&seen);
        let key = [0x99; 32];

        let mut engine = RevocationEngine::new(SecurityConfig::default());
        assert!(engine.seen_path().is_none());
        engine.set_seen_path(seen.clone());
        engine.register_peer(&key);
        assert!(seen.exists());

        let mut restarted = RevocationEngine::new(SecurityConfig::default());
        restarted.set_seen_path(seen.clone());
        assert!(restarted.peer_first_seen.contains_key(&key));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_uses_unique_temp_files() {
        let dir = std::env::temp_dir().join(format!("dybervpn-rev-tmp-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let target = dir.join("revoked-keys.json");
        assert_ne!(unique_tmp_path(&target), unique_tmp_path(&target));

        atomic_write(&target, b"one").unwrap();
        atomic_write(&target, b"two").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "two");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be renamed away");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_list_revoked() {
        let (mut engine, dir) = test_engine("list");
        engine
            .revoke_key(
                &[0x11; 32],
                Some("a"),
                RevocationReason::Administrative,
                None,
            )
            .unwrap();
        engine
            .revoke_key(
                &[0x22; 32],
                Some("b"),
                RevocationReason::PolicyViolation,
                None,
            )
            .unwrap();

        let list = engine.list_revoked();
        assert_eq!(list.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_revocation_list_serialization() {
        let crl = RevocationList {
            version: 1,
            updated_at: "2026-02-24T12:00:00Z".to_string(),
            revoked_keys: vec![RevokedKeyEntry {
                public_key_fingerprint: "aabbccdd".to_string(),
                public_key_full: None,
                name: Some("bob".to_string()),
                revoked_at: "2026-02-24T11:00:00Z".to_string(),
                reason: RevocationReason::EmployeeDeparted,
                revoked_by: Some("admin@dyber.com".to_string()),
                expires_at: None,
            }],
        };

        let json = serde_json::to_string_pretty(&crl).unwrap();
        assert!(json.contains("employee_departed"));
        assert!(json.contains("aabbccdd"));

        // Roundtrip
        let parsed: RevocationList = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.revoked_keys.len(), 1);
        assert_eq!(
            parsed.revoked_keys[0].reason,
            RevocationReason::EmployeeDeparted
        );
    }
}

//! Post-quantum cryptographic types for DyberVPN

use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Size constants for ML-KEM-768 (NIST Security Level 3)
pub mod mlkem768 {
    /// Public key size in bytes
    pub const PUBLIC_KEY_SIZE: usize = 1184;
    /// Secret key (decapsulation key) size in bytes
    pub const SECRET_KEY_SIZE: usize = 2400;
    /// Ciphertext size in bytes
    pub const CIPHERTEXT_SIZE: usize = 1088;
    /// Shared secret size in bytes
    pub const SHARED_SECRET_SIZE: usize = 32;
}

/// Size constants for ML-DSA-65 (NIST Security Level 3)
/// FIPS 204 (formerly Dilithium-3)
pub mod mldsa65 {
    /// Public key size in bytes
    pub const PUBLIC_KEY_SIZE: usize = 1952;
    /// Secret key size in bytes
    pub const SECRET_KEY_SIZE: usize = 4032;
    /// Signature size in bytes
    pub const SIGNATURE_SIZE: usize = 3309;
}

/// Size constants for X25519
pub mod x25519 {
    /// Public key size in bytes
    pub const PUBLIC_KEY_SIZE: usize = 32;
    /// Secret key size in bytes
    pub const SECRET_KEY_SIZE: usize = 32;
    /// Shared secret size in bytes
    pub const SHARED_SECRET_SIZE: usize = 32;
}

/// Size constants for Ed25519
pub mod ed25519 {
    /// Public key size in bytes
    pub const PUBLIC_KEY_SIZE: usize = 32;
    /// Secret key size in bytes
    pub const SECRET_KEY_SIZE: usize = 32;
    /// Signature size in bytes
    pub const SIGNATURE_SIZE: usize = 64;
}

// ============================================================================
// ML-KEM (Post-Quantum Key Encapsulation)
// ============================================================================

/// ML-KEM-768 public key (encapsulation key)
#[derive(Clone)]
pub struct MlKemPublicKey(pub Vec<u8>);

impl MlKemPublicKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mlkem768::PUBLIC_KEY_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mlkem768::PUBLIC_KEY_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode as base64
    pub fn to_base64(&self) -> String {
        crate::b64::encode(&self.0)
    }

    /// Decode from base64
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        let bytes = crate::b64::decode(s).map_err(|_| KeyError::InvalidEncoding)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for MlKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKemPublicKey([{}...])",
            hex::encode(&self.0[..8.min(self.0.len())])
        )
    }
}

/// ML-KEM-768 secret key (decapsulation key, zeroized on drop)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKemSecretKey(pub Vec<u8>);

impl MlKemSecretKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mlkem768::SECRET_KEY_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mlkem768::SECRET_KEY_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MlKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlKemSecretKey([REDACTED])")
    }
}

/// ML-KEM-768 ciphertext
#[derive(Clone)]
pub struct MlKemCiphertext(pub Vec<u8>);

impl MlKemCiphertext {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mlkem768::CIPHERTEXT_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mlkem768::CIPHERTEXT_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MlKemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKemCiphertext([{}...])",
            hex::encode(&self.0[..8.min(self.0.len())])
        )
    }
}

// ============================================================================
// ML-DSA (Post-Quantum Digital Signatures)
// ============================================================================

/// ML-DSA-65 public key (verification key)
#[derive(Clone)]
pub struct MlDsaPublicKey(pub Vec<u8>);

impl MlDsaPublicKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mldsa65::PUBLIC_KEY_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mldsa65::PUBLIC_KEY_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode as base64
    pub fn to_base64(&self) -> String {
        crate::b64::encode(&self.0)
    }

    /// Decode from base64
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        let bytes = crate::b64::decode(s).map_err(|_| KeyError::InvalidEncoding)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlDsaPublicKey([{}...])",
            hex::encode(&self.0[..8.min(self.0.len())])
        )
    }
}

/// ML-DSA-65 secret key (signing key, zeroized on drop)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsaSecretKey(pub Vec<u8>);

impl MlDsaSecretKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mldsa65::SECRET_KEY_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mldsa65::SECRET_KEY_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MlDsaSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaSecretKey([REDACTED])")
    }
}

/// ML-DSA-65 signature
#[derive(Clone)]
pub struct MlDsaSignature(pub Vec<u8>);

impl MlDsaSignature {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != mldsa65::SIGNATURE_SIZE {
            return Err(KeyError::InvalidLength {
                expected: mldsa65::SIGNATURE_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MlDsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlDsaSignature([{}...])",
            hex::encode(&self.0[..8.min(self.0.len())])
        )
    }
}

// ============================================================================
// Shared Secret
// ============================================================================

/// A shared secret derived from key exchange (zeroized on drop)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub [u8; 32]);

impl SharedSecret {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != 32 {
            return Err(KeyError::InvalidLength {
                expected: 32,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedSecret([REDACTED])")
    }
}

// ============================================================================
// Operating Modes
// ============================================================================

/// DyberVPN operating mode
///
/// Since v0.4 the default is [`OperatingMode::PqOnly`]: a config that does
/// not set `mode` needs ML-DSA keys (see [`PQ_ONLY_DEFAULT_HINT`]). In config
/// files it is written `"pqonly"`; `"pq-only"` is accepted too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OperatingMode {
    /// Hybrid ML-KEM-768 + X25519 key exchange, Ed25519 auth
    Hybrid,
    /// Pure post-quantum: ML-KEM-768 key exchange, ML-DSA-65 auth
    #[default]
    #[serde(alias = "pq-only")]
    PqOnly,
    /// Standard WireGuard: X25519 key exchange, Ed25519 auth
    Classic,
}

/// Appended to "ML-DSA key missing" errors: configs written before v0.4
/// that never set `mode` were hybrid and now resolve to pq-only.
pub const PQ_ONLY_DEFAULT_HINT: &str = "since v0.4 the default mode is pq-only: add ML-DSA \
    keys (generate them with `dybervpn genkey -m pqonly`) or set mode = \"hybrid\" explicitly";

impl OperatingMode {
    /// Returns true if post-quantum key exchange is enabled
    pub fn uses_pq_kex(&self) -> bool {
        matches!(self, Self::Hybrid | Self::PqOnly)
    }

    /// Returns true if post-quantum authentication is enabled
    pub fn uses_pq_auth(&self) -> bool {
        matches!(self, Self::PqOnly)
    }
}

impl std::str::FromStr for OperatingMode {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "hybrid" => Ok(Self::Hybrid),
            "pq-only" | "pqonly" => Ok(Self::PqOnly),
            "classic" => Ok(Self::Classic),
            _ => Err(KeyError::InvalidEncoding),
        }
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Key-related errors
#[derive(Debug, Clone, thiserror::Error)]
pub enum KeyError {
    /// Invalid key length
    #[error("Invalid key length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Expected length in bytes
        expected: usize,
        /// Actual length in bytes
        actual: usize,
    },

    /// Invalid encoding
    #[error("Invalid key encoding")]
    InvalidEncoding,

    /// Cryptographic operation failed
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_operating_mode_default() {
        // v0.4: pq-only by default.
        assert_eq!(OperatingMode::default(), OperatingMode::PqOnly);
    }

    #[test]
    fn test_operating_mode_serde_names() {
        #[derive(Deserialize, Serialize)]
        struct W {
            #[serde(default)]
            mode: OperatingMode,
        }
        for (text, mode) in [
            ("mode = \"pqonly\"", OperatingMode::PqOnly),
            ("mode = \"pq-only\"", OperatingMode::PqOnly),
            ("mode = \"hybrid\"", OperatingMode::Hybrid),
            ("mode = \"classic\"", OperatingMode::Classic),
            ("", OperatingMode::PqOnly),
        ] {
            assert_eq!(toml::from_str::<W>(text).unwrap().mode, mode, "{}", text);
        }
        let out = toml::to_string(&W {
            mode: OperatingMode::PqOnly,
        })
        .unwrap();
        assert_eq!(out.trim(), "mode = \"pqonly\"");
    }

    #[test]
    fn test_operating_mode_pq_features() {
        assert!(OperatingMode::Hybrid.uses_pq_kex());
        assert!(!OperatingMode::Hybrid.uses_pq_auth());

        assert!(OperatingMode::PqOnly.uses_pq_kex());
        assert!(OperatingMode::PqOnly.uses_pq_auth());

        assert!(!OperatingMode::Classic.uses_pq_kex());
        assert!(!OperatingMode::Classic.uses_pq_auth());
    }

    #[test]
    fn test_operating_mode_from_str() {
        assert_eq!(
            "hybrid".parse::<OperatingMode>().unwrap(),
            OperatingMode::Hybrid
        );
        assert_eq!(
            "pq-only".parse::<OperatingMode>().unwrap(),
            OperatingMode::PqOnly
        );
        assert_eq!(
            "classic".parse::<OperatingMode>().unwrap(),
            OperatingMode::Classic
        );
    }

    #[test]
    fn test_mldsa_key_sizes() {
        // Verify ML-DSA-65 sizes match FIPS 204 spec
        assert_eq!(mldsa65::PUBLIC_KEY_SIZE, 1952);
        assert_eq!(mldsa65::SECRET_KEY_SIZE, 4032);
        assert_eq!(mldsa65::SIGNATURE_SIZE, 3309);
    }
}

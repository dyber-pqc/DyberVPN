//! DyberVPN Protocol — Post-Quantum Cryptographic Core
//!
//! This crate implements the cryptographic protocol layer for DyberVPN,
//! including hybrid post-quantum key exchange (ML-KEM-768 + X25519).
//!
//! # Features
//!
//! - **Hybrid PQ Key Exchange**: Combines ML-KEM-768 (NIST FIPS 203) with X25519
//!   for defense-in-depth against both classical and quantum attacks.
//! - **PQ Authentication**: ML-DSA-65 (NIST FIPS 204) signatures for pq-only mode.
//! - **Pluggable Backends**: Abstract `CryptoBackend` trait allows swapping
//!   between software and hardware (QUAC 100) implementations.
//! - **Not CNSA 2.0**: the suite is NIST Level 3 (ML-KEM-768, ML-DSA-65); CNSA 2.0
//!   requires ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512.
//!
//! # Operating Modes
//!
//! - `Hybrid`: ML-KEM-768 + X25519 key exchange; peers are authenticated by
//!   their static X25519 keys (WireGuard's Noise IK)
//! - `PqOnly`: hybrid key exchange plus ML-DSA-65 signatures over the
//!   handshake transcript
//! - `Classic`: standard WireGuard (X25519 only)
//!
//! The ML-KEM keys are ephemeral, generated for every handshake; there are no
//! static ML-KEM keys and no Ed25519 keys in the handshake.
//!
//! # Example
//!
//! ```
//! use dybervpn_protocol::{select_backend, CryptoBackend};
//!
//! let backend = select_backend();
//! println!("Using crypto backend: {}", backend.name());
//!
//! // Generate hybrid key pair
//! let (mlkem_pk, mlkem_sk) = backend.mlkem_keygen().unwrap();
//! let (x25519_pk, x25519_sk) = backend.x25519_keygen().unwrap();
//! ```

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod acvp;
pub mod b64;
pub mod config;
pub mod crypto;
pub mod fips;
pub mod fips203;
pub mod mldsa_context;
pub mod software;
pub mod types;

// Re-exports
pub use config::{Config, ConfigError, InterfaceConfig, PeerConfig};
pub use crypto::{select_backend, CryptoBackend, CryptoError, CryptoResult};
pub use software::SoftwareBackend;
pub use types::{
    KeyError, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlKemCiphertext, MlKemPublicKey,
    MlKemSecretKey, OperatingMode, SharedSecret,
};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol identifier
pub const PROTOCOL_ID: &[u8] = b"DyberVPN v1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_select_backend() {
        let backend = select_backend();
        assert_eq!(backend.name(), "software (ml-kem + dalek)");
    }
}

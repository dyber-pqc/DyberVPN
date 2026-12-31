//! Cryptographic backend abstraction for DyberVPN
//!
//! This module provides a pluggable interface for cryptographic operations,
//! allowing both software implementations and hardware acceleration (QUAC 100)
//! to be used interchangeably.

use crate::types::{
    KeyError, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlKemCiphertext, MlKemPublicKey,
    MlKemSecretKey, SharedSecret,
};

/// Result type for crypto operations
pub type CryptoResult<T> = Result<T, CryptoError>;

/// Errors that can occur during cryptographic operations
#[derive(Debug, Clone, thiserror::Error)]
pub enum CryptoError {
    /// Key generation failed
    #[error("Key generation failed: {0}")]
    KeyGeneration(String),

    /// Encapsulation failed
    #[error("Encapsulation failed: {0}")]
    Encapsulation(String),

    /// Decapsulation failed
    #[error("Decapsulation failed: {0}")]
    Decapsulation(String),

    /// Signing failed
    #[error("Signing failed: {0}")]
    Signing(String),

    /// Verification failed
    #[error("Signature verification failed: {0}")]
    Verification(String),

    /// Random number generation failed
    #[error("Random number generation failed: {0}")]
    RandomGeneration(String),

    /// Key error
    #[error("Key error: {0}")]
    Key(#[from] KeyError),

    /// Backend not available
    #[error("Crypto backend not available: {0}")]
    BackendUnavailable(String),

    /// Generic internal error
    #[error("Internal crypto error: {0}")]
    Internal(String),
}

/// Trait for pluggable cryptographic backends
///
/// This trait abstracts all post-quantum and classical cryptographic operations,
/// allowing DyberVPN to switch between software and hardware implementations.
pub trait CryptoBackend: Send + Sync {
    /// Returns the name of this backend
    fn name(&self) -> &'static str;

    // ========================================================================
    // ML-KEM-768 (Post-Quantum Key Encapsulation)
    // ========================================================================

    /// Generate an ML-KEM-768 key pair
    fn mlkem_keygen(&self) -> CryptoResult<(MlKemPublicKey, MlKemSecretKey)>;

    /// Encapsulate a shared secret using an ML-KEM-768 public key
    fn mlkem_encaps(&self, pk: &MlKemPublicKey) -> CryptoResult<(MlKemCiphertext, SharedSecret)>;

    /// Decapsulate a shared secret using an ML-KEM-768 secret key
    fn mlkem_decaps(&self, sk: &MlKemSecretKey, ct: &MlKemCiphertext)
        -> CryptoResult<SharedSecret>;

    // ========================================================================
    // X25519 (Classical Key Exchange)
    // ========================================================================

    /// Generate an X25519 key pair
    fn x25519_keygen(&self) -> CryptoResult<([u8; 32], [u8; 32])>;

    /// Perform X25519 Diffie-Hellman
    fn x25519_diffie_hellman(
        &self,
        our_secret: &[u8; 32],
        their_public: &[u8; 32],
    ) -> CryptoResult<SharedSecret>;

    // ========================================================================
    // Ed25519 (Classical Signatures)
    // ========================================================================

    /// Generate an Ed25519 key pair
    fn ed25519_keygen(&self) -> CryptoResult<([u8; 32], [u8; 64])>;

    /// Sign a message using Ed25519
    fn ed25519_sign(&self, secret_key: &[u8; 64], msg: &[u8]) -> CryptoResult<[u8; 64]>;

    /// Verify an Ed25519 signature
    fn ed25519_verify(
        &self,
        public_key: &[u8; 32],
        msg: &[u8],
        signature: &[u8; 64],
    ) -> CryptoResult<bool>;

    // ========================================================================
    // ML-DSA-65 (Post-Quantum Signatures)
    // ========================================================================

    /// Generate an ML-DSA-65 key pair
    fn mldsa_keygen(&self) -> CryptoResult<(MlDsaPublicKey, MlDsaSecretKey)>;

    /// Sign a message with ML-DSA-65 (FIPS 204 ML-DSA.Sign, pure, deterministic
    /// variant) under the context string `ctx`.
    ///
    /// The context separates signing purposes: a signature made under one
    /// context does not verify under another. DyberVPN's contexts are in
    /// [`crate::mldsa_context`]. A context longer than
    /// [`crate::mldsa_context::MAX_LEN`] bytes is an error.
    fn mldsa_sign(
        &self,
        secret_key: &MlDsaSecretKey,
        msg: &[u8],
        ctx: &[u8],
    ) -> CryptoResult<MlDsaSignature>;

    /// Verify an ML-DSA-65 signature (FIPS 204 ML-DSA.Verify, pure) made
    /// under the context string `ctx`.
    ///
    /// Returns `Ok(false)` for a signature that does not verify, including one
    /// made under a different context, and an error for malformed inputs or a
    /// context longer than [`crate::mldsa_context::MAX_LEN`] bytes.
    fn mldsa_verify(
        &self,
        public_key: &MlDsaPublicKey,
        msg: &[u8],
        ctx: &[u8],
        signature: &MlDsaSignature,
    ) -> CryptoResult<bool>;

    /// Derive the ML-DSA-65 public key that belongs to a secret key.
    ///
    /// The expanded FIPS 204 secret key (rho, K, tr, s1, s2, t0) does not
    /// contain the public key, so it has to be recomputed (audit CRYPTO-5).
    fn mldsa_public_from_secret(
        &self,
        secret_key: &MlDsaSecretKey,
    ) -> CryptoResult<MlDsaPublicKey> {
        let _ = secret_key;
        Err(CryptoError::KeyGeneration(format!(
            "{} cannot derive an ML-DSA public key from a secret key",
            self.name()
        )))
    }

    // ========================================================================
    // Entropy
    // ========================================================================

    /// Fill a buffer with random bytes
    fn random_bytes(&self, buf: &mut [u8]) -> CryptoResult<()>;

    // ========================================================================
    // Key Derivation
    // ========================================================================

    /// HKDF-SHA256 extract and expand
    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8])
        -> CryptoResult<()>;

    // ========================================================================
    // Hybrid Operations
    // ========================================================================

    /// Combine ML-KEM and X25519 shared secrets using HKDF
    fn combine_shared_secrets(
        &self,
        mlkem_ss: &SharedSecret,
        x25519_ss: &SharedSecret,
        context: &[u8],
    ) -> CryptoResult<SharedSecret> {
        let mut combined = zeroize::Zeroizing::new([0u8; 64]);
        combined[..32].copy_from_slice(mlkem_ss.as_bytes());
        combined[32..].copy_from_slice(x25519_ss.as_bytes());

        let mut output = SharedSecret([0u8; 32]);
        self.hkdf_sha256(
            b"DyberVPN-Hybrid-KEM",
            &combined[..],
            context,
            &mut output.0,
        )?;

        Ok(output)
    }
}

/// Selects the best available crypto backend.
///
/// The first call in a process runs the power-on self-tests
/// ([`crate::fips::ensure_power_on_self_tests`]). The returned backend refuses
/// every operation while the module is in the error state, i.e. if those
/// tests failed or a later runtime check (entropy) failed.
pub fn select_backend() -> Box<dyn CryptoBackend> {
    #[cfg(feature = "software-backend")]
    {
        crate::fips::ensure_power_on_self_tests();
        Box::new(GatedBackend(super::software::SoftwareBackend::new()))
    }

    #[cfg(not(feature = "software-backend"))]
    {
        compile_error!("At least one crypto backend must be enabled");
    }
}

/// A backend that refuses to work unless the self-tests have passed.
struct GatedBackend<B: CryptoBackend>(B);

impl<B: CryptoBackend> GatedBackend<B> {
    fn gate(&self) -> CryptoResult<&B> {
        if crate::fips::is_usable() {
            Ok(&self.0)
        } else {
            Err(CryptoError::BackendUnavailable(format!(
                "crypto module state is {}; the self-tests failed or an entropy check failed",
                crate::fips::module_state()
            )))
        }
    }
}

impl<B: CryptoBackend> CryptoBackend for GatedBackend<B> {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn mlkem_keygen(&self) -> CryptoResult<(MlKemPublicKey, MlKemSecretKey)> {
        self.gate()?.mlkem_keygen()
    }
    fn mlkem_encaps(&self, pk: &MlKemPublicKey) -> CryptoResult<(MlKemCiphertext, SharedSecret)> {
        self.gate()?.mlkem_encaps(pk)
    }
    fn mlkem_decaps(
        &self,
        sk: &MlKemSecretKey,
        ct: &MlKemCiphertext,
    ) -> CryptoResult<SharedSecret> {
        self.gate()?.mlkem_decaps(sk, ct)
    }
    fn x25519_keygen(&self) -> CryptoResult<([u8; 32], [u8; 32])> {
        self.gate()?.x25519_keygen()
    }
    fn x25519_diffie_hellman(
        &self,
        our_secret: &[u8; 32],
        their_public: &[u8; 32],
    ) -> CryptoResult<SharedSecret> {
        self.gate()?.x25519_diffie_hellman(our_secret, their_public)
    }
    fn ed25519_keygen(&self) -> CryptoResult<([u8; 32], [u8; 64])> {
        self.gate()?.ed25519_keygen()
    }
    fn ed25519_sign(&self, secret_key: &[u8; 64], msg: &[u8]) -> CryptoResult<[u8; 64]> {
        self.gate()?.ed25519_sign(secret_key, msg)
    }
    fn ed25519_verify(
        &self,
        public_key: &[u8; 32],
        msg: &[u8],
        signature: &[u8; 64],
    ) -> CryptoResult<bool> {
        self.gate()?.ed25519_verify(public_key, msg, signature)
    }
    fn mldsa_keygen(&self) -> CryptoResult<(MlDsaPublicKey, MlDsaSecretKey)> {
        self.gate()?.mldsa_keygen()
    }
    fn mldsa_sign(
        &self,
        secret_key: &MlDsaSecretKey,
        msg: &[u8],
        ctx: &[u8],
    ) -> CryptoResult<MlDsaSignature> {
        self.gate()?.mldsa_sign(secret_key, msg, ctx)
    }
    fn mldsa_verify(
        &self,
        public_key: &MlDsaPublicKey,
        msg: &[u8],
        ctx: &[u8],
        signature: &MlDsaSignature,
    ) -> CryptoResult<bool> {
        self.gate()?.mldsa_verify(public_key, msg, ctx, signature)
    }
    fn mldsa_public_from_secret(
        &self,
        secret_key: &MlDsaSecretKey,
    ) -> CryptoResult<MlDsaPublicKey> {
        self.gate()?.mldsa_public_from_secret(secret_key)
    }
    fn random_bytes(&self, buf: &mut [u8]) -> CryptoResult<()> {
        self.gate()?.random_bytes(buf)
    }
    fn hkdf_sha256(
        &self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        okm: &mut [u8],
    ) -> CryptoResult<()> {
        self.gate()?.hkdf_sha256(salt, ikm, info, okm)
    }
    fn combine_shared_secrets(
        &self,
        mlkem_ss: &SharedSecret,
        x25519_ss: &SharedSecret,
        context: &[u8],
    ) -> CryptoResult<SharedSecret> {
        self.gate()?
            .combine_shared_secrets(mlkem_ss, x25519_ss, context)
    }
}

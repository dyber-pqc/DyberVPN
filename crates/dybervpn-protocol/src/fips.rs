//! Cryptographic self-tests, modelled on the FIPS 140-3 requirements.
//!
//! DyberVPN is **not** a FIPS 140-3 validated module; these tests follow the
//! same structure so that a corrupted build or a broken platform is caught
//! before any key is used. [`crate::select_backend`] runs them once per process
//! and refuses every crypto operation if they fail. Tests include:
//!
//! - **Power-On Self-Tests (POST)**: Known-Answer Tests (KATs) for every
//!   algorithm, run once at module initialization. ML-KEM-768 and ML-DSA-65
//!   use vectors from the NIST ACVP test files (`kat/cast-vectors.json`).
//! - **Pairwise Consistency Tests**: Verify freshly generated keypairs work
//!   correctly (keygen → use → verify roundtrip).
//! - **Continuous Random Number Generator Test (CRNGT)**: Verify the entropy
//!   source never produces consecutive identical blocks.
//!
//! If any self-test fails, the module enters an error state and refuses to
//! perform cryptographic operations until the failure is resolved.
//!
//! # Reference
//!
//! - FIPS 140-3: <https://csrc.nist.gov/pubs/fips/140-3/final>
//! - FIPS 140-3 IG: <https://csrc.nist.gov/projects/cryptographic-module-validation-program>
//! - FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
//! - FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>

use crate::crypto::{CryptoBackend, CryptoResult};
use crate::types::{
    MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlKemCiphertext, MlKemPublicKey, MlKemSecretKey,
};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Module health state
///
/// FIPS 140-3 requires the module to track its operational state.
/// If any self-test fails, the module must enter an error state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ModuleState {
    /// Module has not been initialized — no crypto operations allowed
    Uninitialized = 0,
    /// Power-on self-tests are currently running
    SelfTesting = 1,
    /// All self-tests passed — module is operational
    Operational = 2,
    /// A self-test failed — module is in error state, no crypto operations allowed
    Error = 3,
}

impl ModuleState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Uninitialized,
            1 => Self::SelfTesting,
            2 => Self::Operational,
            3 => Self::Error,
            _ => Self::Error,
        }
    }
}

impl std::fmt::Display for ModuleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Uninitialized => write!(f, "UNINITIALIZED"),
            Self::SelfTesting => write!(f, "SELF-TESTING"),
            Self::Operational => write!(f, "OPERATIONAL"),
            Self::Error => write!(f, "ERROR"),
        }
    }
}

/// Individual self-test result
#[derive(Debug, Clone)]
pub struct SelfTestResult {
    /// Name of the algorithm or test
    pub name: String,
    /// Whether the test passed
    pub passed: bool,
    /// Duration of the test
    pub duration: Duration,
    /// Error details if the test failed
    pub error: Option<String>,
}

impl std::fmt::Display for SelfTestResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = if self.passed { "PASS" } else { "FAIL" };
        write!(f, "[{}] {} ({:.2?})", status, self.name, self.duration)?;
        if let Some(ref err) = self.error {
            write!(f, " — {}", err)?;
        }
        Ok(())
    }
}

/// Complete self-test report
#[derive(Debug, Clone)]
pub struct SelfTestReport {
    /// Individual test results
    pub results: Vec<SelfTestResult>,
    /// Overall pass/fail
    pub passed: bool,
    /// Total duration
    pub duration: Duration,
    /// Module state after tests
    pub module_state: ModuleState,
    /// Timestamp (ISO 8601)
    pub timestamp: String,
    /// Backend name
    pub backend: String,
}

impl std::fmt::Display for SelfTestReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const W: usize = 76;
        let rule = |f: &mut std::fmt::Formatter<'_>, l: &str, r: &str| {
            writeln!(f, "{}{}{}", l, "═".repeat(W + 2), r)
        };
        let row = |f: &mut std::fmt::Formatter<'_>, text: &str| writeln!(f, "║ {:<W$} ║", text);

        rule(f, "╔", "╗")?;
        row(f, "DyberVPN Cryptographic Self-Test Report")?;
        rule(f, "╠", "╣")?;
        row(f, &format!("Backend:  {}", self.backend))?;
        row(f, &format!("Time:     {}", self.timestamp))?;
        row(f, &format!("Duration: {:.2?}", self.duration))?;
        rule(f, "╠", "╣")?;
        for result in &self.results {
            let icon = if result.passed { "✓" } else { "✗" };
            row(
                f,
                &format!("{} {} ({:.2?})", icon, result.name, result.duration),
            )?;
            if let Some(ref err) = result.error {
                row(f, &format!("  ERROR: {}", err))?;
            }
        }
        rule(f, "╠", "╣")?;
        row(
            f,
            if self.passed {
                "ALL TESTS PASSED"
            } else {
                "SELF-TEST FAILURE"
            },
        )?;
        row(f, &format!("Module state: {}", self.module_state))?;
        rule(f, "╚", "╝")
    }
}

/// Global module state — shared across threads
static MODULE_STATE: AtomicU8 = AtomicU8::new(0); // Uninitialized
static CRNGT_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Get the current module state
pub fn module_state() -> ModuleState {
    ModuleState::from_u8(MODULE_STATE.load(Ordering::SeqCst))
}

/// Check if the module is operational (self-tests passed)
pub fn is_operational() -> bool {
    module_state() == ModuleState::Operational
}

/// Run all FIPS 140-3 power-on self-tests.
///
/// This must be called before ANY cryptographic operation. If any test fails,
/// the module enters an error state and all crypto operations will be refused.
///
/// # FIPS 140-3 Requirements Addressed
///
/// - **AS09.25**: Power-on self-tests for all approved algorithms
/// - **AS09.26**: Pairwise consistency tests for key generation
/// - **AS09.39**: Continuous random number generator test
/// - **AS09.41**: Module enters error state on self-test failure
pub fn run_power_on_self_tests(backend: &dyn CryptoBackend) -> SelfTestReport {
    let start = Instant::now();
    MODULE_STATE.store(ModuleState::SelfTesting as u8, Ordering::SeqCst);

    tracing::info!(
        "cryptographic power-on self-tests starting (backend: {})",
        backend.name()
    );

    let results = all_self_tests(backend);

    // Determine overall result
    let all_passed = results.iter().all(|r| r.passed);
    let duration = start.elapsed();

    let final_state = if all_passed {
        MODULE_STATE.store(ModuleState::Operational as u8, Ordering::SeqCst);
        tracing::info!(
            "cryptographic self-tests passed ({}/{} tests, {:.2?})",
            results.len(),
            results.len(),
            duration
        );
        ModuleState::Operational
    } else {
        MODULE_STATE.store(ModuleState::Error as u8, Ordering::SeqCst);
        let failed: Vec<_> = results.iter().filter(|r| !r.passed).collect();
        tracing::error!(
            "cryptographic self-tests FAILED — {} of {} tests failed. Module entering error state.",
            failed.len(),
            results.len()
        );
        for f in &failed {
            tracing::error!("  FAILED: {} — {:?}", f.name, f.error);
        }
        ModuleState::Error
    };

    SelfTestReport {
        results,
        passed: all_passed,
        duration,
        module_state: final_state,
        timestamp: iso8601_now(),
        backend: backend.name().to_string(),
    }
}

/// Generate an ISO 8601 timestamp without pulling in chrono
fn iso8601_now() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs();
    // Simple UTC timestamp: seconds since epoch
    // For a full ISO 8601 date we'd need chrono, but epoch seconds
    // is unambiguous and machine-parseable for audit purposes
    format!("{}Z", secs)
}

// ============================================================================
// Known-Answer Tests (KATs)
//
// ML-KEM-768 and ML-DSA-65: single vectors taken verbatim from the NIST ACVP
// test files (kat/cast-vectors.json records the ACVP-Server commit and test
// case ids). Large outputs are compared by SHA-256 digest.
//
// Data plane: ChaCha20-Poly1305 (RFC 8439 2.8.2), BLAKE2s (RFC 7693 App. B),
// and the WireGuard HMAC-BLAKE2s / keyed BLAKE2s constructions. The last two
// expected values were computed with Python's hashlib/hmac, an independent
// implementation.
//
// Classical: X25519 (RFC 7748), Ed25519 (RFC 8032), HKDF-SHA256 (RFC 5869).
//
// The full ACVP suites run in `crate::acvp`.
// ============================================================================

static CAST_VECTORS_JSON: &str = include_str!("../kat/cast-vectors.json");

fn cast_vector(name: &str) -> Result<&'static serde_json::Value, String> {
    static PARSED: std::sync::OnceLock<Option<serde_json::Value>> = std::sync::OnceLock::new();
    PARSED
        .get_or_init(|| serde_json::from_str(CAST_VECTORS_JSON).ok())
        .as_ref()
        .and_then(|v| v.get(name))
        .ok_or_else(|| format!("self-test vector {name} missing"))
}

fn cast_hex(v: &serde_json::Value, key: &str) -> Result<Vec<u8>, String> {
    let s = v
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("self-test vector field {key} missing"))?;
    hex::decode(s).map_err(|e| format!("self-test vector field {key}: {e}"))
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

fn check(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what} does not match the known answer"))
    }
}

fn run_kat(name: &str, f: impl FnOnce() -> Result<(), String>) -> SelfTestResult {
    let start = Instant::now();
    let result = f();
    SelfTestResult {
        name: name.to_string(),
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// ML-KEM-768 KeyGen_internal(d, z) against NIST ACVP.
fn kat_mlkem768_keygen() -> SelfTestResult {
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
    run_kat("ML-KEM-768 KeyGen KAT (FIPS 203, NIST ACVP)", || {
        let v = cast_vector("mlkem768_keygen")?;
        let d = ml_kem::B32::try_from(cast_hex(v, "d")?.as_slice()).map_err(|_| "d length")?;
        let z = ml_kem::B32::try_from(cast_hex(v, "z")?.as_slice()).map_err(|_| "z length")?;
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        check(
            "ek",
            &sha256(ek.as_bytes().as_slice()),
            &cast_hex(v, "ek_sha256")?,
        )?;
        check(
            "dk",
            &sha256(dk.as_bytes().as_slice()),
            &cast_hex(v, "dk_sha256")?,
        )
    })
}

/// ML-KEM-768 Encaps_internal(ek, m) against NIST ACVP, then the backend
/// decapsulates NIST's ciphertext.
fn kat_mlkem768_encaps(backend: &dyn CryptoBackend) -> SelfTestResult {
    use ml_kem::kem::EncapsulationKey;
    use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, MlKem768Params};
    run_kat("ML-KEM-768 Encaps KAT (FIPS 203, NIST ACVP)", || {
        let v = cast_vector("mlkem768_encap")?;
        let ek_bytes = cast_hex(v, "ek")?;
        let enc =
            ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek_bytes.as_slice())
                .map_err(|_| "ek length")?;
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&enc);
        let m = ml_kem::B32::try_from(cast_hex(v, "m")?.as_slice()).map_err(|_| "m length")?;
        let (c, k) = ek
            .encapsulate_deterministic(&m)
            .map_err(|_| "encapsulation failed")?;
        let want_k = cast_hex(v, "k")?;
        check(
            "ciphertext",
            &sha256(c.as_slice()),
            &cast_hex(v, "c_sha256")?,
        )?;
        check("shared key", k.as_slice(), &want_k)?;
        let ss = backend
            .mlkem_decaps(
                &MlKemSecretKey(cast_hex(v, "dk")?),
                &MlKemCiphertext(c.to_vec()),
            )
            .map_err(|e| format!("backend decaps: {e}"))?;
        check("backend shared key", ss.as_bytes(), &want_k)
    })
}

/// ML-KEM-768 decapsulation through the backend: a valid ciphertext and a
/// modified one (implicit rejection), both against NIST ACVP.
fn kat_mlkem768_decaps(backend: &dyn CryptoBackend) -> SelfTestResult {
    run_kat(
        "ML-KEM-768 Decaps KAT incl. implicit rejection (NIST ACVP)",
        || {
            for name in ["mlkem768_decap_valid", "mlkem768_decap_implicit_reject"] {
                let v = cast_vector(name)?;
                let ss = backend
                    .mlkem_decaps(
                        &MlKemSecretKey(cast_hex(v, "dk")?),
                        &MlKemCiphertext(cast_hex(v, "c")?),
                    )
                    .map_err(|e| format!("{name}: backend decaps: {e}"))?;
                check(name, ss.as_bytes(), &cast_hex(v, "k")?)?;
            }
            Ok(())
        },
    )
}

/// FIPS 203 sections 7.2 / 7.3: the backend refuses NIST's invalid keys.
fn kat_mlkem768_input_checks(backend: &dyn CryptoBackend) -> SelfTestResult {
    run_kat(
        "ML-KEM-768 key input checks (FIPS 203 7.2/7.3, NIST ACVP)",
        || {
            let v = cast_vector("mlkem768_ek_check_invalid")?;
            if backend
                .mlkem_encaps(&MlKemPublicKey(cast_hex(v, "ek")?))
                .is_ok()
            {
                return Err(
                    "backend accepted an encapsulation key with unreduced coefficients".into(),
                );
            }
            let v = cast_vector("mlkem768_dk_check_invalid")?;
            let ct = MlKemCiphertext(vec![0u8; crate::types::mlkem768::CIPHERTEXT_SIZE]);
            if backend
                .mlkem_decaps(&MlKemSecretKey(cast_hex(v, "dk")?), &ct)
                .is_ok()
            {
                return Err("backend accepted a decapsulation key with a modified hash".into());
            }
            Ok(())
        },
    )
}

/// ML-DSA-65 KeyGen_internal(seed) against NIST ACVP.
fn kat_mldsa65_keygen(backend: &dyn CryptoBackend) -> SelfTestResult {
    run_kat("ML-DSA-65 KeyGen KAT (FIPS 204, NIST ACVP)", || {
        let v = cast_vector("mldsa65_keygen")?;
        let seed =
            ml_dsa::B32::try_from(cast_hex(v, "seed")?.as_slice()).map_err(|_| "seed length")?;
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        #[allow(deprecated)]
        let expanded = sk.to_expanded();
        check(
            "pk",
            &sha256(sk.verifying_key().encode().as_slice()),
            &cast_hex(v, "pk_sha256")?,
        )?;
        check(
            "sk",
            &sha256(expanded.as_slice()),
            &cast_hex(v, "sk_sha256")?,
        )?;
        // The backend derives the same public key from the expanded key.
        let pk = backend
            .mldsa_public_from_secret(&MlDsaSecretKey(expanded.to_vec()))
            .map_err(|e| format!("backend public-from-secret: {e}"))?;
        check(
            "backend pk",
            &sha256(pk.as_bytes()),
            &cast_hex(v, "pk_sha256")?,
        )
    })
}

/// ML-DSA-65 deterministic signing through the backend (pure ML-DSA, the
/// way DyberVPN signs), against NIST ACVP. The vector has an empty context,
/// which is also the context of detached file signatures.
fn kat_mldsa65_sign(backend: &dyn CryptoBackend) -> SelfTestResult {
    run_kat("ML-DSA-65 Sign KAT (FIPS 204, NIST ACVP)", || {
        let v = cast_vector("mldsa65_sign")?;
        let msg = cast_hex(v, "message")?;
        let want = cast_hex(v, "signature")?;
        let ctx: &[u8] = b"";
        let sig = backend
            .mldsa_sign(&MlDsaSecretKey(cast_hex(v, "sk")?), &msg, ctx)
            .map_err(|e| format!("backend sign: {e}"))?;
        check("signature", sig.as_bytes(), &want)?;
        let pk = MlDsaPublicKey(cast_hex(v, "pk")?);
        let ok = backend
            .mldsa_verify(&pk, &msg, ctx, &sig)
            .map_err(|e| format!("backend verify: {e}"))?;
        if !ok {
            return Err("backend rejected NIST's signature".into());
        }
        // The context is bound into the signature: the same signature must
        // not verify under a handshake context (audit CRYPTO-6).
        let other = backend
            .mldsa_verify(&pk, &msg, crate::mldsa_context::HANDSHAKE_INIT, &sig)
            .map_err(|e| format!("backend verify: {e}"))?;
        if other {
            return Err("backend accepted a signature under the wrong context".into());
        }
        Ok(())
    })
}

/// ML-DSA-65 verification must reject NIST's invalid signature and a
/// modified message.
fn kat_mldsa65_verify(backend: &dyn CryptoBackend) -> SelfTestResult {
    run_kat("ML-DSA-65 Verify KAT, invalid inputs (NIST ACVP)", || {
        let v = cast_vector("mldsa65_verify_invalid")?;
        let accepted = backend
            .mldsa_verify(
                &MlDsaPublicKey(cast_hex(v, "pk")?),
                &cast_hex(v, "message")?,
                b"",
                &MlDsaSignature(cast_hex(v, "signature")?),
            )
            .unwrap_or(false);
        if accepted {
            return Err("backend accepted NIST's invalid signature".into());
        }
        let v = cast_vector("mldsa65_sign")?;
        let mut msg = cast_hex(v, "message")?;
        msg[0] ^= 1;
        let accepted = backend
            .mldsa_verify(
                &MlDsaPublicKey(cast_hex(v, "pk")?),
                &msg,
                b"",
                &MlDsaSignature(cast_hex(v, "signature")?),
            )
            .unwrap_or(false);
        if accepted {
            return Err("backend accepted a signature over a modified message".into());
        }
        Ok(())
    })
}

/// ChaCha20-Poly1305 (the data-plane AEAD) against RFC 8439 section 2.8.2.
fn kat_chacha20poly1305() -> SelfTestResult {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::ChaCha20Poly1305;
    run_kat("ChaCha20-Poly1305 KAT (RFC 8439)", || {
        let key: Vec<u8> = (0x80u8..=0x9f).collect();
        let nonce = hex::decode("070000004041424344454647").map_err(|e| e.to_string())?;
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").map_err(|e| e.to_string())?;
        let pt: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let want = hex::decode(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691"
        ))
        .map_err(|e| e.to_string())?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "key length")?;
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);
        let ct = cipher
            .encrypt(nonce, Payload { msg: pt, aad: &aad })
            .map_err(|_| "encrypt failed")?;
        check("ciphertext and tag", &ct, &want)?;
        let back = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| "decrypt of the RFC ciphertext failed")?;
        check("decrypted plaintext", &back, pt)?;
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        if cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &tampered,
                    aad: &aad,
                },
            )
            .is_ok()
        {
            return Err("AEAD accepted a modified ciphertext".into());
        }
        Ok(())
    })
}

/// BLAKE2s and the two WireGuard constructions built on it: HMAC-BLAKE2s
/// (the handshake KDF, which also mixes in the ML-KEM secret) and keyed
/// BLAKE2s-128 (MAC1/MAC2).
fn kat_blake2s() -> SelfTestResult {
    use blake2::digest::{FixedOutput, KeyInit, Mac, Update};
    use blake2::{Blake2s256, Blake2sMac, Digest};
    run_kat(
        "BLAKE2s / HMAC-BLAKE2s KAT (RFC 7693, WireGuard KDF)",
        || {
            let h = Blake2s256::digest(b"abc");
            check(
                "BLAKE2s-256(\"abc\")",
                h.as_slice(),
                &hex::decode("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
                    .map_err(|e| e.to_string())?,
            )?;

            let key: Vec<u8> = (0u8..32).collect();
            let msg: &[u8] = b"DyberVPN HMAC-BLAKE2s KAT";
            let mut hmac = <hmac::SimpleHmac<Blake2s256> as KeyInit>::new_from_slice(&key)
                .map_err(|_| "hmac key length")?;
            Mac::update(&mut hmac, msg);
            check(
                "HMAC-BLAKE2s",
                hmac.finalize().into_bytes().as_slice(),
                &hex::decode("31bb893e248addc3cbef6d139b8ec7ecb058e9b22618b18794e655b9f7ddb33a")
                    .map_err(|e| e.to_string())?,
            )?;

            let mut mac =
                <Blake2sMac<blake2::digest::consts::U16> as KeyInit>::new_from_slice(&key)
                    .map_err(|_| "mac key length")?;
            Update::update(&mut mac, msg);
            check(
                "keyed BLAKE2s-128",
                mac.finalize_fixed().as_slice(),
                &hex::decode("b59c13dbb3316e022647c48395ebae80").map_err(|e| e.to_string())?,
            )
        },
    )
}

/// X25519 KAT using RFC 7748 Section 6.1 test vector
fn kat_x25519(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "X25519 KAT (RFC 7748)".to_string();

    let result = (|| -> Result<(), String> {
        // RFC 7748 Section 6.1 test vector
        let alice_private: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_public: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let expected_shared: [u8; 32] = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ];

        let shared = backend
            .x25519_diffie_hellman(&alice_private, &bob_public)
            .map_err(|e| format!("DH failed: {}", e))?;

        if shared.as_bytes() != expected_shared {
            return Err(format!(
                "shared secret mismatch: got {:02x?}, expected {:02x?}",
                &shared.as_bytes()[..8],
                &expected_shared[..8]
            ));
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// Ed25519 KAT using RFC 8032 Section 7.1 test vector (TEST 2)
fn kat_ed25519(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "Ed25519 KAT (RFC 8032)".to_string();

    let result = (|| -> Result<(), String> {
        // RFC 8032 Section 7.1, TEST 2 (one-byte message 0x72)
        // Secret key (seed): 4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
        let secret_seed: [u8; 32] = [
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11,
            0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed,
            0x4f, 0xb8, 0xa6, 0xfb,
        ];
        // Public key: 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
        let expected_public: [u8; 32] = [
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b,
            0x7e, 0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1,
            0x2a, 0xf4, 0x66, 0x0c,
        ];
        let message: [u8; 1] = [0x72];
        // Expected signature
        let expected_sig: [u8; 64] = [
            0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64,
            0x25, 0x40, 0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23,
            0xeb, 0xdb, 0x69, 0xda, 0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f,
            0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c, 0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
            0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
        ];

        // Build the 64-byte secret key ed25519-dalek expects: seed || public
        let mut secret_key = [0u8; 64];
        secret_key[..32].copy_from_slice(&secret_seed);
        secret_key[32..].copy_from_slice(&expected_public);

        // Step 1: Sign with known key
        let sig = backend
            .ed25519_sign(&secret_key, &message)
            .map_err(|e| format!("sign failed: {}", e))?;

        if sig != expected_sig {
            return Err(format!(
                "signature mismatch: got {:02x?}..., expected {:02x?}...",
                &sig[..8],
                &expected_sig[..8]
            ));
        }

        // Step 2: Verify
        let valid = backend
            .ed25519_verify(&expected_public, &message, &sig)
            .map_err(|e| format!("verify failed: {}", e))?;

        if !valid {
            return Err("verification failed on known-good signature".to_string());
        }

        // Step 3: Verify with wrong message — must fail
        let invalid = backend
            .ed25519_verify(&expected_public, b"wrong", &sig)
            .map_err(|e| format!("verify-wrong failed: {}", e))?;

        if invalid {
            return Err("verification passed on wrong message".to_string());
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// HKDF-SHA256 KAT using RFC 5869 Appendix A, Test Case 1
fn kat_hkdf_sha256(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "HKDF-SHA256 KAT (RFC 5869)".to_string();

    let result = (|| -> Result<(), String> {
        // RFC 5869 Test Case 1
        let ikm: [u8; 22] = [0x0b; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expected_okm: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];

        let mut okm = [0u8; 42];
        backend
            .hkdf_sha256(&salt, &ikm, &info, &mut okm)
            .map_err(|e| format!("HKDF failed: {}", e))?;

        if okm != expected_okm {
            return Err(format!(
                "OKM mismatch: got {:02x?}..., expected {:02x?}...",
                &okm[..8],
                &expected_okm[..8]
            ));
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

// ============================================================================
// Continuous Random Number Generator Test (CRNGT)
//
// FIPS 140-3 AS09.39: The module must test the output of the RNG.
// Implementation: Generate two consecutive 32-byte blocks and verify
// they are not identical. This must also be called during operation.
// ============================================================================

/// CRNGT initial test — run at power-on
fn crngt_initial(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "CRNGT (Entropy Source)".to_string();

    let result = (|| -> Result<(), String> {
        // Generate multiple blocks and verify none are identical to the previous
        let mut prev = [0u8; 32];
        backend
            .random_bytes(&mut prev)
            .map_err(|e| format!("first random_bytes failed: {}", e))?;

        // All zeros is suspicious but not impossible — check multiple times
        let mut all_zeros = prev.iter().all(|&b| b == 0);

        for i in 1..10 {
            let mut current = [0u8; 32];
            backend
                .random_bytes(&mut current)
                .map_err(|e| format!("random_bytes iteration {} failed: {}", i, e))?;

            if current == prev {
                return Err(format!(
                    "CRNGT failure: consecutive 32-byte blocks identical at iteration {}",
                    i
                ));
            }

            if !current.iter().all(|&b| b == 0) {
                all_zeros = false;
            }

            prev = current;
        }

        if all_zeros {
            return Err("CRNGT failure: all random blocks were zeros".to_string());
        }

        CRNGT_INITIALIZED.store(true, Ordering::SeqCst);
        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// Runtime CRNGT check — call this periodically or before critical operations.
///
/// Returns `Ok(())` if the entropy source is healthy, `Err` if it fails.
pub fn crngt_runtime_check(backend: &dyn CryptoBackend) -> CryptoResult<()> {
    let mut block_a = [0u8; 32];
    let mut block_b = [0u8; 32];

    backend.random_bytes(&mut block_a)?;
    backend.random_bytes(&mut block_b)?;

    if block_a == block_b {
        MODULE_STATE.store(ModuleState::Error as u8, Ordering::SeqCst);
        tracing::error!("CRNGT runtime failure: consecutive random blocks identical. Module entering error state.");
        return Err(crate::crypto::CryptoError::Internal(
            "CRNGT failure: entropy source produced identical consecutive blocks".to_string(),
        ));
    }

    Ok(())
}

// ============================================================================
// Pairwise Consistency Tests (PCTs)
//
// FIPS 140-3 AS09.26: After generating a key pair, verify that the
// public and private keys are consistent by performing a full operation.
//
// These tests generate fresh keypairs (separate from KATs) and verify
// they work end-to-end.
// ============================================================================

/// ML-KEM-768 Pairwise Consistency Test
fn pct_mlkem768(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "ML-KEM-768 PCT (keygen consistency)".to_string();

    let result = (|| -> Result<(), String> {
        let (pk, sk) = backend
            .mlkem_keygen()
            .map_err(|e| format!("keygen failed: {}", e))?;

        let (ct, ss_enc) = backend
            .mlkem_encaps(&pk)
            .map_err(|e| format!("encaps failed: {}", e))?;

        let ss_dec = backend
            .mlkem_decaps(&sk, &ct)
            .map_err(|e| format!("decaps failed: {}", e))?;

        if ss_enc.as_bytes() != ss_dec.as_bytes() {
            return Err("PCT failure: shared secrets don't match after keygen".to_string());
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// ML-DSA-65 Pairwise Consistency Test
fn pct_mldsa65(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "ML-DSA-65 PCT (keygen consistency)".to_string();

    const PCT_MESSAGE: &[u8] = b"DyberVPN FIPS 140-3 ML-DSA-65 PCT";

    let result = (|| -> Result<(), String> {
        let (pk, sk) = backend
            .mldsa_keygen()
            .map_err(|e| format!("keygen failed: {}", e))?;

        let ctx = crate::mldsa_context::KEY_CHECK;
        let sig = backend
            .mldsa_sign(&sk, PCT_MESSAGE, ctx)
            .map_err(|e| format!("sign failed: {}", e))?;

        let valid = backend
            .mldsa_verify(&pk, PCT_MESSAGE, ctx, &sig)
            .map_err(|e| format!("verify failed: {}", e))?;

        if !valid {
            return Err("PCT failure: signature invalid after keygen".to_string());
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

/// Ed25519 Pairwise Consistency Test
fn pct_ed25519(backend: &dyn CryptoBackend) -> SelfTestResult {
    let start = Instant::now();
    let name = "Ed25519 PCT (keygen consistency)".to_string();

    const PCT_MESSAGE: &[u8] = b"DyberVPN FIPS 140-3 Ed25519 PCT";

    let result = (|| -> Result<(), String> {
        let (pk, sk) = backend
            .ed25519_keygen()
            .map_err(|e| format!("keygen failed: {}", e))?;

        let sig = backend
            .ed25519_sign(&sk, PCT_MESSAGE)
            .map_err(|e| format!("sign failed: {}", e))?;

        let valid = backend
            .ed25519_verify(&pk, PCT_MESSAGE, &sig)
            .map_err(|e| format!("verify failed: {}", e))?;

        if !valid {
            return Err("PCT failure: signature invalid after keygen".to_string());
        }

        Ok(())
    })();

    SelfTestResult {
        name,
        passed: result.is_ok(),
        duration: start.elapsed(),
        error: result.err(),
    }
}

// ============================================================================
// On-Demand Self-Tests
//
// Can be triggered via CLI (`dybervpn self-test`) or API for compliance
// verification during operation.
// ============================================================================

/// Number of tests in one power-on or on-demand self-test run.
pub const SELF_TEST_COUNT: usize = 16;

/// Every self-test, in the order they run.
fn all_self_tests(backend: &dyn CryptoBackend) -> Vec<SelfTestResult> {
    vec![
        // Post-quantum KATs against NIST ACVP vectors
        kat_mlkem768_keygen(),
        kat_mlkem768_encaps(backend),
        kat_mlkem768_decaps(backend),
        kat_mlkem768_input_checks(backend),
        kat_mldsa65_keygen(backend),
        kat_mldsa65_sign(backend),
        kat_mldsa65_verify(backend),
        // Classical and data-plane KATs
        kat_x25519(backend),
        kat_ed25519(backend),
        kat_hkdf_sha256(backend),
        kat_chacha20poly1305(),
        kat_blake2s(),
        // Entropy and pairwise consistency
        crngt_initial(backend),
        pct_mlkem768(backend),
        pct_mldsa65(backend),
        pct_ed25519(backend),
    ]
}

/// Run the power-on self-tests once per process, before the first backend
/// is handed out by [`crate::select_backend`].
pub fn ensure_power_on_self_tests() -> &'static SelfTestReport {
    static POST: std::sync::OnceLock<SelfTestReport> = std::sync::OnceLock::new();
    POST.get_or_init(|| {
        let backend = crate::software::SoftwareBackend::new();
        let report = run_power_on_self_tests(&backend);
        if !report.passed {
            tracing::error!(
                "cryptographic self-tests failed; every crypto operation will be refused"
            );
        }
        report
    })
}

/// True if crypto operations may proceed: the self-tests have passed and no
/// later check (e.g. the runtime entropy test) has put the module into the
/// error state. A re-run of the self-tests (`SelfTesting`) does not block
/// callers, because the module already passed once.
pub fn is_usable() -> bool {
    matches!(
        module_state(),
        ModuleState::Operational | ModuleState::SelfTesting
    )
}

/// Run self-tests on demand (e.g., from CLI or management API).
///
/// Unlike power-on self-tests, this does NOT change the module state on
/// failure — it only reports results. Use `run_power_on_self_tests` at
/// startup for state management.
pub fn run_on_demand_self_tests(backend: &dyn CryptoBackend) -> SelfTestReport {
    let start = Instant::now();
    tracing::debug!("on-demand cryptographic self-tests starting");

    let results = all_self_tests(backend);

    let all_passed = results.iter().all(|r| r.passed);

    SelfTestReport {
        results,
        passed: all_passed,
        duration: start.elapsed(),
        module_state: module_state(),
        timestamp: iso8601_now(),
        backend: backend.name().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::SoftwareBackend;

    fn backend() -> SoftwareBackend {
        SoftwareBackend::new()
    }

    /// Serialises the tests that run the power-on self-tests.
    ///
    /// `run_power_on_self_tests` moves the process-wide module state through
    /// `SelfTesting`, so a test that checks the state afterwards would race
    /// with another test starting a run. The one-time run behind
    /// `ensure_power_on_self_tests` (which other tests reach through the
    /// default backend) is finished first, so it cannot overlap either.
    fn post_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ensure_power_on_self_tests();
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn test_power_on_self_tests_pass() {
        let _guard = post_lock();
        let b = backend();
        let report = run_power_on_self_tests(&b);

        println!("{}", report);

        assert!(
            report.passed,
            "Self-tests should pass: {:?}",
            report
                .results
                .iter()
                .filter(|r| !r.passed)
                .collect::<Vec<_>>()
        );
        assert_eq!(report.module_state, ModuleState::Operational);
        assert!(is_operational());
    }

    #[test]
    fn test_all_self_tests_run() {
        let _guard = post_lock();
        let b = backend();
        let report = run_power_on_self_tests(&b);

        assert_eq!(report.results.len(), SELF_TEST_COUNT);

        let names: Vec<&str> = report.results.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"ML-KEM-768 KeyGen KAT (FIPS 203, NIST ACVP)"));
        assert!(names.contains(&"ML-KEM-768 Encaps KAT (FIPS 203, NIST ACVP)"));
        assert!(names.contains(&"ML-KEM-768 Decaps KAT incl. implicit rejection (NIST ACVP)"));
        assert!(names.contains(&"ML-KEM-768 key input checks (FIPS 203 7.2/7.3, NIST ACVP)"));
        assert!(names.contains(&"ML-DSA-65 KeyGen KAT (FIPS 204, NIST ACVP)"));
        assert!(names.contains(&"ML-DSA-65 Sign KAT (FIPS 204, NIST ACVP)"));
        assert!(names.contains(&"ML-DSA-65 Verify KAT, invalid inputs (NIST ACVP)"));
        assert!(names.contains(&"ChaCha20-Poly1305 KAT (RFC 8439)"));
        assert!(names.contains(&"BLAKE2s / HMAC-BLAKE2s KAT (RFC 7693, WireGuard KDF)"));
        assert!(names.contains(&"X25519 KAT (RFC 7748)"));
        assert!(names.contains(&"Ed25519 KAT (RFC 8032)"));
        assert!(names.contains(&"HKDF-SHA256 KAT (RFC 5869)"));
        assert!(names.contains(&"CRNGT (Entropy Source)"));
        assert!(names.contains(&"ML-KEM-768 PCT (keygen consistency)"));
        assert!(names.contains(&"ML-DSA-65 PCT (keygen consistency)"));
        assert!(names.contains(&"Ed25519 PCT (keygen consistency)"));
    }

    #[test]
    fn test_x25519_kat_vector() {
        let b = backend();
        let result = kat_x25519(&b);
        assert!(result.passed, "X25519 KAT failed: {:?}", result.error);
    }

    #[test]
    fn test_ed25519_kat_vector() {
        let b = backend();
        let result = kat_ed25519(&b);
        assert!(result.passed, "Ed25519 KAT failed: {:?}", result.error);
    }

    #[test]
    fn test_hkdf_kat_vector() {
        let b = backend();
        let result = kat_hkdf_sha256(&b);
        assert!(result.passed, "HKDF KAT failed: {:?}", result.error);
    }

    #[test]
    fn test_crngt() {
        let b = backend();
        let result = crngt_initial(&b);
        assert!(result.passed, "CRNGT failed: {:?}", result.error);
    }

    #[test]
    fn test_crngt_runtime() {
        let b = backend();
        crngt_runtime_check(&b).expect("CRNGT runtime check failed");
    }

    #[test]
    fn test_on_demand_self_tests() {
        let b = backend();
        let report = run_on_demand_self_tests(&b);
        assert!(report.passed, "{report}");
        assert_eq!(report.results.len(), SELF_TEST_COUNT);
    }

    #[test]
    fn test_module_state_display() {
        assert_eq!(format!("{}", ModuleState::Uninitialized), "UNINITIALIZED");
        assert_eq!(format!("{}", ModuleState::SelfTesting), "SELF-TESTING");
        assert_eq!(format!("{}", ModuleState::Operational), "OPERATIONAL");
        assert_eq!(format!("{}", ModuleState::Error), "ERROR");
    }

    #[test]
    fn test_self_test_report_display() {
        let _guard = post_lock();
        let b = backend();
        let report = run_power_on_self_tests(&b);
        let display = format!("{}", report);
        assert!(display.contains("DyberVPN Cryptographic Self-Test Report"));
        assert!(display.contains("ALL TESTS PASSED"));
    }
}

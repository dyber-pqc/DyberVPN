//! ML-DSA-65 authentication of connector registrations (control protocol
//! version 2)
//!
//! A connector proves possession of its pre-registered ML-DSA-65 key by
//! signing [`registration_signing_message`]: the domain tag
//! `dybervpn/v2/connector-register`, the challenge nonce the Broker issued on
//! that control connection, and every field of the `Register` message. The
//! nonce makes a signed registration single-use (security audit BRK-2); the
//! control plane checks that it is the live challenge of the connection
//! before calling [`verify_registration`]. The signature is made under the
//! FIPS 204 context
//! [`CONNECTOR_REGISTER`](dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER)
//! (CRYPTO-6), so it cannot be valid for any other purpose.
//!
//! The registration timestamp must also be within [`MAX_CLOCK_SKEW`] seconds
//! of the Broker's clock.

use crate::error::{BrokerError, BrokerResult};
use dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER;
use dybervpn_protocol::{select_backend, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature};
use std::time::{SystemTime, UNIX_EPOCH};

pub use dybervpn_tunnel::connector::{registration_signing_message, RegistrationFields};

/// Maximum allowed clock skew for registration timestamps (5 minutes)
pub const MAX_CLOCK_SKEW: u64 = 300;

/// Check that a timestamp is within acceptable bounds
fn check_timestamp(timestamp: u64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let skew = now.abs_diff(timestamp);

    skew <= MAX_CLOCK_SKEW
}

/// Verify a connector's ML-DSA-65 registration signature over `fields`.
///
/// Returns `Ok(true)` if the signature is valid and the timestamp is fresh,
/// `Ok(false)` if not, and `Err` for a malformed key or signature.
pub fn verify_registration(
    mldsa_public_key_bytes: &[u8],
    fields: &RegistrationFields<'_>,
    signature_bytes: &[u8],
) -> BrokerResult<bool> {
    if !check_timestamp(fields.timestamp) {
        tracing::warn!(
            "Registration timestamp outside acceptable window (max skew={}s)",
            MAX_CLOCK_SKEW
        );
        return Ok(false);
    }

    let mldsa_pk = MlDsaPublicKey::from_bytes(mldsa_public_key_bytes)
        .map_err(|e| BrokerError::AuthFailed(format!("invalid ML-DSA public key: {}", e)))?;
    let signature = MlDsaSignature::from_bytes(signature_bytes)
        .map_err(|e| BrokerError::AuthFailed(format!("invalid ML-DSA signature: {}", e)))?;

    let message = registration_signing_message(fields);
    select_backend()
        .mldsa_verify(&mldsa_pk, &message, CONNECTOR_REGISTER, &signature)
        .map_err(|e| BrokerError::AuthFailed(format!("ML-DSA verify error: {}", e)))
}

/// Create the ML-DSA-65 registration signature over `fields` (what a
/// connector sends; used by tests and tools).
pub fn sign_registration(
    mldsa_secret_key_bytes: &[u8],
    fields: &RegistrationFields<'_>,
) -> BrokerResult<Vec<u8>> {
    let mldsa_sk = MlDsaSecretKey::from_bytes(mldsa_secret_key_bytes)
        .map_err(|e| BrokerError::AuthFailed(format!("invalid ML-DSA secret key: {}", e)))?;

    let message = registration_signing_message(fields);
    let signature = select_backend()
        .mldsa_sign(&mldsa_sk, &message, CONNECTOR_REGISTER)
        .map_err(|e| BrokerError::AuthFailed(format!("ML-DSA sign error: {}", e)))?;

    Ok(signature.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn fields<'a>(
        nonce: &'a [u8; 32],
        key: &'a [u8; 32],
        routes: &'a [String],
    ) -> RegistrationFields<'a> {
        RegistrationFields {
            nonce,
            public_key: key,
            pq_public_key: None,
            advertised_routes: routes,
            service_name: "svc",
            timestamp: now(),
        }
    }

    #[test]
    fn test_timestamp_freshness_valid() {
        let now = now();
        assert!(check_timestamp(now));
        assert!(check_timestamp(now - 100));
        assert!(check_timestamp(now + 100));
    }

    #[test]
    fn test_timestamp_freshness_expired() {
        let now = now();
        assert!(!check_timestamp(now - MAX_CLOCK_SKEW - 1));
        assert!(!check_timestamp(now + MAX_CLOCK_SKEW + 1));
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let (pk, sk) = select_backend().mldsa_keygen().expect("keygen");
        let routes = vec!["10.0.0.0/8".to_string()];
        let f = fields(&[1u8; 32], &[42u8; 32], &routes);

        let sig = sign_registration(sk.as_bytes(), &f).expect("sign");
        assert!(verify_registration(pk.as_bytes(), &f, &sig).expect("verify"));

        // Any other nonce, route list or stale timestamp fails.
        let other_routes = vec!["0.0.0.0/0".to_string()];
        for bad in [
            RegistrationFields {
                nonce: &[2u8; 32],
                ..f
            },
            RegistrationFields {
                advertised_routes: &other_routes,
                ..f
            },
            RegistrationFields {
                timestamp: f.timestamp - MAX_CLOCK_SKEW - 1,
                ..f
            },
        ] {
            assert!(!verify_registration(pk.as_bytes(), &bad, &sig).unwrap_or(false));
        }
    }

    #[test]
    fn test_wrong_key_fails_verification() {
        let backend = select_backend();
        let (_pk1, sk1) = backend.mldsa_keygen().expect("keygen1");
        let (pk2, _sk2) = backend.mldsa_keygen().expect("keygen2");
        let f = fields(&[1u8; 32], &[42u8; 32], &[]);

        let sig = sign_registration(sk1.as_bytes(), &f).expect("sign");
        let valid = verify_registration(pk2.as_bytes(), &f, &sig).expect("verify");
        assert!(!valid, "signature should NOT verify with wrong key");
    }
}

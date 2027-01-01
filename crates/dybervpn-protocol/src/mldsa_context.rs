//! ML-DSA signing contexts (FIPS 204 domain separation, audit CRYPTO-6).
//!
//! FIPS 204 ML-DSA signs `M' = 0x00 || len(ctx) || ctx || M`, where `ctx` is a
//! context string of at most 255 bytes. Every purpose for which DyberVPN signs
//! with ML-DSA has its own context below, so a signature made for one purpose
//! never verifies for another, even under the same key and over the same
//! bytes. Each string carries a protocol version: when what is signed for a
//! purpose changes, that purpose gets a new string rather than reusing the
//! old one.
//!
//! [`CryptoBackend::mldsa_sign`](crate::CryptoBackend::mldsa_sign) and
//! [`CryptoBackend::mldsa_verify`](crate::CryptoBackend::mldsa_verify) take the
//! context explicitly; callers pass one of these constants.
//!
//! DyberVPN v0.3 and earlier signed handshakes and connector registrations
//! with the empty context, so a v0.4 peer rejects their signatures (and they
//! reject v0.4's). Detached file signatures keep the empty context
//! ([`DETACHED_FILE`]) so that release signatures made by v0.3 still verify.

/// The longest context FIPS 204 allows.
pub const MAX_LEN: usize = 255;

/// pq-only handshake initiation (message type 7): the initiator signs the
/// initiation transcript (the message with zeroed MACs plus its ML-KEM
/// ephemeral key).
pub const HANDSHAKE_INIT: &[u8] = b"dybervpn/v2/handshake-init";

/// pq-only handshake response (message type 8): the responder signs the
/// initiation transcript followed by the response with zeroed MACs and the
/// ML-KEM ciphertext.
pub const HANDSHAKE_RESP: &[u8] = b"dybervpn/v2/handshake-resp";

/// A Connector's proof of possession when it registers with the Broker:
/// a signature over `SHA-256(x25519_public_key || timestamp_be)`.
pub const CONNECTOR_REGISTER: &[u8] = b"dybervpn/v2/connector-register";

/// Local key-pair consistency checks: a fixed message is signed with a secret
/// key and verified with the public key that is supposed to belong to it
/// (enrollment, key loading, the FIPS pairwise consistency test). These
/// signatures never leave the process.
pub const KEY_CHECK: &[u8] = b"dybervpn/v2/key-check";

/// Detached file signatures (`dybervpn sign` / `dybervpn verify`, the
/// `*.sig.mldsa` files published with each release). Deliberately the empty
/// context, unchanged from v0.3, so existing release signatures keep
/// verifying; the signed message starts with its own magic (`DYBERSIG\x01`).
pub const DETACHED_FILE: &[u8] = b"";

/// Every context DyberVPN uses, with a name for diagnostics.
pub const ALL: &[(&str, &[u8])] = &[
    ("handshake-init", HANDSHAKE_INIT),
    ("handshake-resp", HANDSHAKE_RESP),
    ("connector-register", CONNECTOR_REGISTER),
    ("key-check", KEY_CHECK),
    ("detached-file", DETACHED_FILE),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::select_backend;

    #[test]
    fn contexts_are_distinct_and_within_the_fips_204_limit() {
        for (i, (name, ctx)) in ALL.iter().enumerate() {
            assert!(
                ctx.len() <= MAX_LEN,
                "{name} is longer than {MAX_LEN} bytes"
            );
            for (other_name, other) in &ALL[i + 1..] {
                assert_ne!(ctx, other, "{name} and {other_name} share a context");
            }
        }
    }

    #[test]
    fn non_file_contexts_carry_a_protocol_version() {
        for (name, ctx) in ALL {
            if *ctx != DETACHED_FILE {
                assert!(
                    ctx.starts_with(b"dybervpn/v2/"),
                    "{name} does not carry the protocol version"
                );
            }
        }
    }

    /// A signature made for one purpose must not verify for any other,
    /// under the same key and over the same message.
    #[test]
    fn signature_for_one_purpose_fails_for_every_other() {
        let backend = select_backend();
        let (pk, sk) = backend.mldsa_keygen().unwrap();
        let msg = b"the same bytes, signed for different purposes";
        for (name, ctx) in ALL {
            let sig = backend.mldsa_sign(&sk, msg, ctx).unwrap();
            for (other_name, other) in ALL {
                let ok = backend.mldsa_verify(&pk, msg, other, &sig).unwrap();
                assert_eq!(
                    ok,
                    name == other_name,
                    "signature for {name} checked as {other_name}"
                );
            }
        }
    }

    /// Detached file signatures stay on the empty context: a signature made
    /// the way v0.3 made them (ml-dsa's `Signer`, which always uses the empty
    /// context) verifies as a file signature and as nothing else.
    #[test]
    fn detached_file_context_matches_v0_3_signatures() {
        use ml_dsa::signature::Signer;

        let backend = select_backend();
        let (pk, sk) = backend.mldsa_keygen().unwrap();
        let expanded: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65> =
            sk.as_bytes().try_into().unwrap();
        #[allow(deprecated)]
        let legacy_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_expanded(&expanded);
        let msg = b"DYBERSIG\x01 and the rest of a v0.3 signature file";
        let legacy = crate::MlDsaSignature(legacy_key.sign(msg).encode().to_vec());

        assert!(backend
            .mldsa_verify(&pk, msg, DETACHED_FILE, &legacy)
            .unwrap());
        assert_eq!(
            backend
                .mldsa_sign(&sk, msg, DETACHED_FILE)
                .unwrap()
                .as_bytes(),
            legacy.as_bytes(),
            "deterministic signing with the empty context must match v0.3"
        );
        for ctx in [
            HANDSHAKE_INIT,
            HANDSHAKE_RESP,
            CONNECTOR_REGISTER,
            KEY_CHECK,
        ] {
            assert!(!backend.mldsa_verify(&pk, msg, ctx, &legacy).unwrap());
        }
    }

    #[test]
    fn overlong_context_is_an_error() {
        let backend = select_backend();
        let (pk, sk) = backend.mldsa_keygen().unwrap();
        let ok_ctx = [0x5a; MAX_LEN];
        let sig = backend.mldsa_sign(&sk, b"m", &ok_ctx).unwrap();
        assert!(backend.mldsa_verify(&pk, b"m", &ok_ctx, &sig).unwrap());

        let long = [0x5a; MAX_LEN + 1];
        assert!(backend.mldsa_sign(&sk, b"m", &long).is_err());
        assert!(backend.mldsa_verify(&pk, b"m", &long, &sig).is_err());
    }
}

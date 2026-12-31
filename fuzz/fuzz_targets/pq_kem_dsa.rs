//! The post-quantum primitives on attacker-controlled bytes, through the
//! code paths the handshake uses:
//!   0  ML-KEM-768 encapsulation to an initiator's ephemeral key
//!      (`HybridResponderState::new`, what a responder does with the 1184
//!      key bytes of a type 5/7 initiation)
//!   1  ML-KEM-768 decapsulation of a responder's ciphertext
//!      (`HybridInitiatorState::process_response`, the 1088 bytes of a type
//!      6/8 response)
//!   2  ML-DSA-65 verification of an arbitrary signature with a fixed key
//!      (`mldsa_verify`, the 3309 signature bytes of a type 7/8 message;
//!      selector bit 0x40 picks the response context instead of the
//!      initiation context)
//!   3  ML-DSA-65 verification with an arbitrary public key (a configured
//!      peer key or a connector key from a config file)
//!   4  the Broker's connector-registration check
//!      (`dybervpn_broker::auth::verify_registration`)
//!   5  an ML-DSA-65 secret key from a config file
//!      (`MlDsaKeyPair::from_secret_key_bytes` + `sign`)
//!
//! Input: one selector byte, then the operand bytes (padded with zeros or
//! truncated to the exact size), then the message for 2-4.

#![no_main]

use boringtun::noise::hybrid_handshake::mldsa_verify;
use boringtun::noise::hybrid_integration::{HybridInitiatorState, HybridResponderState};
use boringtun::noise::{
    MlDsaKeyPair, MLDSA_PUBLIC_KEY_SIZE, MLDSA_SECRET_KEY_SIZE, MLDSA_SIGNATURE_SIZE,
    MLKEM_CIPHERTEXT_SIZE, MLKEM_PUBLIC_KEY_SIZE,
};
use dybervpn_fuzz::*;
use dybervpn_protocol::mldsa_context::{HANDSHAKE_INIT, HANDSHAKE_RESP, KEY_CHECK};
use dybervpn_protocol::{MlDsaPublicKey, MlDsaSignature, OperatingMode};
use libfuzzer_sys::fuzz_target;

fn exact(bytes: &[u8], n: usize) -> Vec<u8> {
    let mut v = bytes[..bytes.len().min(n)].to_vec();
    v.resize(n, 0);
    v
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let mode = if selector & 0x80 != 0 {
        OperatingMode::PqOnly
    } else {
        OperatingMode::Hybrid
    };
    let ctx = if selector & 0x40 != 0 {
        HANDSHAKE_RESP
    } else {
        HANDSHAKE_INIT
    };
    match selector & 0x0F {
        0 => {
            let ek = exact(rest, MLKEM_PUBLIC_KEY_SIZE);
            if let Ok(responder) = HybridResponderState::new(mode, &ek) {
                assert_eq!(responder.pq_ciphertext.len(), MLKEM_CIPHERTEXT_SIZE);
            }
            // A wrong length must be an error, never a panic.
            let _ = HybridResponderState::new(mode, rest);
        }
        1 => {
            let ct = exact(rest, MLKEM_CIPHERTEXT_SIZE);
            if let Ok(mut initiator) = HybridInitiatorState::new(mode) {
                // ML-KEM decapsulation never fails on a well-sized
                // ciphertext (implicit rejection).
                assert!(initiator.process_response(&ct).is_ok());
                let _ = initiator.process_response(rest);
            }
        }
        2 => {
            let (sig, msg) = rest.split_at(rest.len().min(MLDSA_SIGNATURE_SIZE));
            let sig = MlDsaSignature::from_bytes(&exact(sig, MLDSA_SIGNATURE_SIZE)).unwrap();
            let pk = identity(CLIENT_A).mldsa.public_key.clone();
            let _ = mldsa_verify(&pk, msg, ctx, &sig);
        }
        3 => {
            let (pk, msg) = rest.split_at(rest.len().min(MLDSA_PUBLIC_KEY_SIZE));
            let pk = MlDsaPublicKey::from_bytes(&exact(pk, MLDSA_PUBLIC_KEY_SIZE)).unwrap();
            let signer = &identity(CLIENT_A).mldsa;
            let sig = signer.sign(b"fixed message", HANDSHAKE_INIT).unwrap();
            let ok = mldsa_verify(&pk, msg, ctx, &sig);
            if pk.as_bytes() == signer.public_key.as_bytes() && msg == b"fixed message" {
                // Valid exactly under the context it was made with (CRYPTO-6).
                assert_eq!(ok, Ok(ctx == HANDSHAKE_INIT));
            }
        }
        4 => {
            let mut input = Input::new(rest);
            // Near the current time, so the timestamp check passes.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let ts = now.wrapping_add_signed(i64::from(input.u16() as i16));
            let nonce: [u8; 32] = exact(input.bytes(32), 32).try_into().unwrap();
            let key: [u8; 32] = exact(input.bytes(32), 32).try_into().unwrap();
            let service_name = String::from_utf8_lossy(input.chunk()).into_owned();
            let routes = vec![String::from_utf8_lossy(input.chunk()).into_owned()];
            let pk = input.chunk().to_vec();
            let sig = input.rest();
            let fields = dybervpn_broker::auth::RegistrationFields {
                nonce: &nonce,
                public_key: &key,
                pq_public_key: None,
                advertised_routes: &routes,
                service_name: &service_name,
                timestamp: ts,
            };
            let _ = dybervpn_broker::auth::verify_registration(&pk, &fields, sig);
        }
        _ => {
            let sk = exact(rest, MLDSA_SECRET_KEY_SIZE);
            if let Ok(pair) = MlDsaKeyPair::from_secret_key_bytes(&sk) {
                let _ = pair.sign(b"DyberVPN ML-DSA key self-check", KEY_CHECK);
            }
        }
    }
});

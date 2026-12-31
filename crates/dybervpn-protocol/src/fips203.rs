//! FIPS 203 input checks for ML-KEM-768.
//!
//! FIPS 203 requires these checks before a key that came from outside the
//! module is used:
//!
//! - **Encapsulation key check** (section 7.2): every 12-bit coefficient of
//!   the encoded vector `t_hat` must already be reduced modulo `q = 3329`,
//!   so that `ByteEncode12(ByteDecode12(ek)) == ek`.
//! - **Decapsulation key check** (section 7.3): the hash stored in the key
//!   must match the encapsulation key embedded in it, so that
//!   `H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64]`, with `H` = SHA3-256.
//!
//! The `ml-kem` crate (0.2) does not perform either check, so the software
//! backend calls these functions before every encapsulation and decapsulation.
//! In the handshake this matters because the responder encapsulates to an
//! ephemeral key received from the network.
//!
//! The NIST ACVP `encapsulationKeyCheck` and `decapsulationKeyCheck` test groups
//! exercise both functions (see `crate::acvp`).

use sha3::{Digest, Sha3_256};

use crate::types::mlkem768;

/// ML-KEM-768 module rank `k`.
const K: usize = 3;
/// Bytes of one encoded polynomial (256 coefficients * 12 bits).
const POLY_BYTES: usize = 384;
/// Bytes of the encoded vector `t_hat` (or `s_hat`).
const VEC_BYTES: usize = K * POLY_BYTES;
/// ML-KEM modulus.
const Q: u16 = 3329;

/// FIPS 203 section 7.2 encapsulation key check for ML-KEM-768.
///
/// Returns `true` only if `ek` has the right length and every coefficient of
/// `t_hat` is below `q`.
pub fn mlkem768_encapsulation_key_check(ek: &[u8]) -> bool {
    if ek.len() != mlkem768::PUBLIC_KEY_SIZE {
        return false;
    }
    coefficients_reduced(&ek[..VEC_BYTES])
}

/// FIPS 203 section 7.3 decapsulation key check for ML-KEM-768.
///
/// Returns `true` only if `dk` has the right length and its stored hash
/// `h` equals `SHA3-256` of the encapsulation key embedded in it.
pub fn mlkem768_decapsulation_key_check(dk: &[u8]) -> bool {
    if dk.len() != mlkem768::SECRET_KEY_SIZE {
        return false;
    }
    // dk = dk_pke (384k) || ek (384k + 32) || h (32) || z (32)
    let ek_start = VEC_BYTES;
    let ek_end = ek_start + mlkem768::PUBLIC_KEY_SIZE;
    let h_end = ek_end + 32;
    let digest = Sha3_256::digest(&dk[ek_start..ek_end]);
    constant_time_eq(digest.as_slice(), &dk[ek_end..h_end])
}

/// Every 12-bit little-endian coefficient in `bytes` is `< q`.
fn coefficients_reduced(bytes: &[u8]) -> bool {
    // ByteDecode12 packs two 12-bit values into three bytes.
    let mut ok = true;
    for i in (0..bytes.len() / 3 * 3).step_by(3) {
        let (b0, b1, b2) = (bytes[i], bytes[i + 1], bytes[i + 2]);
        let d1 = u16::from(b0) | (u16::from(b1 & 0x0f) << 8);
        let d2 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        ok &= d1 < Q;
        ok &= d2 < Q;
    }
    ok
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CryptoBackend;
    use crate::software::SoftwareBackend;

    #[test]
    fn generated_keys_pass_both_checks() {
        let (pk, sk) = SoftwareBackend::new().mlkem_keygen().unwrap();
        assert!(mlkem768_encapsulation_key_check(pk.as_bytes()));
        assert!(mlkem768_decapsulation_key_check(sk.as_bytes()));
    }

    #[test]
    fn unreduced_coefficient_fails_ek_check() {
        let (pk, _) = SoftwareBackend::new().mlkem_keygen().unwrap();
        let mut ek = pk.as_bytes().to_vec();
        // Force the first coefficient to 0xFFF (4095 >= q).
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        assert!(!mlkem768_encapsulation_key_check(&ek));
        // The seed rho is not range-checked.
        let mut ek = pk.as_bytes().to_vec();
        let last = ek.len() - 1;
        ek[last] ^= 0xff;
        assert!(mlkem768_encapsulation_key_check(&ek));
    }

    #[test]
    fn modified_hash_fails_dk_check() {
        let (_, sk) = SoftwareBackend::new().mlkem_keygen().unwrap();
        let mut dk = sk.as_bytes().to_vec();
        dk[VEC_BYTES + mlkem768::PUBLIC_KEY_SIZE] ^= 1;
        assert!(!mlkem768_decapsulation_key_check(&dk));
    }

    /// Evidence for why the backend runs its own check: on NIST's invalid
    /// encapsulation key (ACVP tc 136) the `ml-kem` crate encapsulates
    /// without complaint, while the backend refuses. If a future `ml-kem`
    /// starts rejecting the key, this test fails and the note can go.
    #[test]
    fn ml_kem_crate_alone_accepts_nist_invalid_ek() {
        use ml_kem::kem::{Encapsulate, EncapsulationKey};
        use ml_kem::{EncodedSizeUser, MlKem768Params};

        let all: serde_json::Value =
            serde_json::from_str(include_str!("../kat/cast-vectors.json")).unwrap();
        let ek = hex::decode(all["mlkem768_ek_check_invalid"]["ek"].as_str().unwrap()).unwrap();
        assert!(!mlkem768_encapsulation_key_check(&ek));

        let enc =
            ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek.as_slice()).unwrap();
        let raw = EncapsulationKey::<MlKem768Params>::from_bytes(&enc);
        assert!(raw.encapsulate(&mut rand_core::OsRng).is_ok());

        let backend = SoftwareBackend::new();
        assert!(backend
            .mlkem_encaps(&crate::types::MlKemPublicKey(ek))
            .is_err());
    }

    #[test]
    fn wrong_lengths_fail() {
        assert!(!mlkem768_encapsulation_key_check(&[0u8; 10]));
        assert!(!mlkem768_decapsulation_key_check(&[0u8; 10]));
    }
}

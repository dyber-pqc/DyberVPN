//! Base64 as DyberVPN reads and writes it.
//!
//! Keys, signatures and enrollment fields are standard base64 (RFC 4648,
//! section 4). Output is always padded. Input may be padded or unpadded:
//! base64 0.13, which DyberVPN used through 0.3.1, accepted both, and newer
//! base64 releases reject unpadded input by default, which would break
//! configs and peers that work today. Everything else that 0.13 rejected is
//! still rejected: URL-safe characters, whitespace, extra padding and
//! non-zero trailing bits.

use base64::alphabet;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
use base64::Engine as _;

pub use base64::DecodeError;

const ENGINE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Encode as padded standard base64.
pub fn encode<T: AsRef<[u8]>>(input: T) -> String {
    ENGINE.encode(input)
}

/// Decode standard base64, padded or unpadded.
pub fn decode<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>, DecodeError> {
    ENGINE.decode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4648, section 10.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn rfc4648_vectors() {
        for (plain, coded) in VECTORS {
            assert_eq!(encode(plain), coded);
            assert_eq!(decode(coded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn unpadded_input_is_accepted() {
        for (plain, coded) in VECTORS {
            assert_eq!(
                decode(coded.trim_end_matches('=')).unwrap(),
                plain.as_bytes()
            );
        }
        let key = encode([7u8; 32]);
        assert!(key.ends_with('='));
        assert_eq!(decode(key.trim_end_matches('=')).unwrap(), [7u8; 32]);
    }

    #[test]
    fn malformed_input_is_rejected() {
        let key = encode([7u8; 32]);
        let mut trailing_bits = key.clone().into_bytes();
        trailing_bits[42] = b'9';
        for bad in [
            format!("{key}="),                         // extra padding
            String::from_utf8(trailing_bits).unwrap(), // non-zero trailing bits
            format!("{} {}", &key[..10], &key[10..]),  // whitespace
            format!("{key}\n"),
            key.replace('H', "-"), // URL-safe alphabet
            "A".to_string(),       // impossible length
        ] {
            assert!(decode(&bad).is_err(), "accepted {bad:?}");
        }
    }
}

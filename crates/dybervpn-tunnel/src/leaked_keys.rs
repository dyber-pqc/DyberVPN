//! Refuse keys that were published in the project's git history.
//!
//! Commits `6598606`, `067e0ee`, `4d6c2c5` and `e8bdb1a` committed real key
//! material (example configs and `*_keys.txt` files, removed again in
//! `7606481`; security audit CICD-5). Anyone with a clone of the repository
//! has those private keys, so a deployment that still uses one of them, as
//! its own key or as a peer's, has no authentication at all.
//!
//! This module embeds the SHA-256 fingerprints of every public key from those
//! commits: the public keys that were committed, and those derived from the
//! committed private keys (X25519 by scalar multiplication, ML-KEM-768 from
//! the encapsulation key embedded in the decapsulation key, ML-DSA-65 from
//! the secret key). The daemon ([`crate::TunnelConfig::validate`]), config
//! reloads, the broker (`dybervpn broker`) and the enrollment API refuse them.
//! (The Ed25519 "signing" keys in those commits are not used by any
//! handshake, so they are not listed.)

use sha2::{Digest, Sha256};

/// The kind of a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// X25519 static key
    X25519,
    /// ML-KEM-768 encapsulation key
    MlKem768,
    /// ML-DSA-65 verification key
    MlDsa65,
}

impl KeyKind {
    fn name(self) -> &'static str {
        match self {
            KeyKind::X25519 => "X25519",
            KeyKind::MlKem768 => "ML-KEM-768",
            KeyKind::MlDsa65 => "ML-DSA-65",
        }
    }
}

struct Leaked {
    kind: KeyKind,
    /// SHA-256 of the raw public key, lowercase hex
    sha256: &'static str,
    /// Commit and files the key (or its private key) appeared in
    source: &'static str,
}

#[rustfmt::skip]
const LEAKED: &[Leaked] = &[
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "01d592a9d96780f116fb8fd061c625d656d04ff4997f6f2ae2237905526c486d",
        source: "6598606: config/test-server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "c43e5245ec88f5d4392354af55934ddcac1c390e39bb811b33af6a50dac2e379",
        source: "6598606: config/test-server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "254968ea1a11079b1692bcd5ff82952708b23fcf4316a05303c6c7acd0f3d506",
        source: "067e0ee: server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "33e235087bb164c41ff169e58aab600818dd93ce3d22e9a1e025478f8c9534d9",
        source: "067e0ee: client.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "9f486f43bd605d758e4ff138c1535b1d45001d19e887c3741091cb2a1626707d",
        source: "067e0ee: server_keys.txt, test_client.toml, test_server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "e3096cb95a7140b82f0620b18a10e3565dafb7c71e758f03bb27a9f159df493e",
        source: "067e0ee: client_keys.txt, test_client.toml, test_server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "4b34e142b1ce81748111c7da028f1c1dc289b4517419da499c447d9c298c0b10",
        source: "067e0ee: server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "6fec7cbc1ab410d9ed8b98f7c817e315ada804eb957664b6923432e621970869",
        source: "067e0ee: client_keys.txt, test_client.toml, test_server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "74bbc2ec1ed4cebcb7ab60fe11efdbc0d87a14c27205b3151ac00e530ed1640d",
        source: "067e0ee: client.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "ee8566bbc9eb3e09e768164a01a678054ba3a9ecf4c3d5cf1eb51439037effa5",
        source: "067e0ee: server_keys.txt, test_client.toml, test_server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "074354b2ffcf979d8239423f2c13dfca397b0bd6de6ed12e6ad08f1303de7b78",
        source: "4d6c2c5: test-configs/client-keys.txt, test-configs/client.toml, test-configs/server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "1350b9a7cf871fb7cb33f9a3cecd28a72cd9b635e3c3d6b9ca58437d0efa81e1",
        source: "4d6c2c5: test-configs/client.toml, test-configs/server-keys.txt, test-configs/server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "7f59eb32b2c4c14b28ca9f41db370570a29d3c56050c2aaef1bc6d17f8fc94a0",
        source: "4d6c2c5: test-configs/client-keys.txt, test-configs/client.toml, test-configs/server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "9493ebf6b89b2b33bdfe5f8c70878323dc3a4a09c9ba6348ef86e0970ddd227c",
        source: "4d6c2c5: test-configs/client.toml, test-configs/server-keys.txt, test-configs/server.toml",
    },
    Leaked {
        kind: KeyKind::MlDsa65,
        sha256: "25ffdb9d912e2006bf00b3ca36182460013433628d9a0d126ecc1bfb34413f77",
        source: "e8bdb1a: test-configs/pqonly-client.toml",
    },
    Leaked {
        kind: KeyKind::MlDsa65,
        sha256: "e6adf4bf45d88483a291a18202b5c4d83c167c5765d67ff56e177d37e3d8fd64",
        source: "e8bdb1a: test-configs/pqonly-server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "1abac74f7d54f511af32f83f1e6e52157371dd8d1eb6ef3178057457a72c4184",
        source: "e8bdb1a: test-configs/pqonly-client.toml, test-configs/pqonly-server.toml",
    },
    Leaked {
        kind: KeyKind::MlKem768,
        sha256: "b1b2cacdf68209bc2a0c038b234d5ae624f4ac2f95f882eab0d9daac33e3ba0e",
        source: "e8bdb1a: test-configs/pqonly-client.toml, test-configs/pqonly-server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "01c7bb4c5ff3cfaf64e1216fef3031692e716ef5913037de96c93d530bbd1551",
        source: "e8bdb1a: test-configs/pqonly-client.toml, test-configs/pqonly-server.toml",
    },
    Leaked {
        kind: KeyKind::X25519,
        sha256: "258aece6d158c29aa39abb9bf7473cdc89762cc7a99d6b9e00c99fabf2978299",
        source: "e8bdb1a: test-configs/pqonly-client.toml, test-configs/pqonly-server.toml",
    },
];

/// Byte range of the encapsulation key inside an ML-KEM-768 decapsulation
/// key (FIPS 203: `dk = dk_pke || ek || H(ek) || z`).
const MLKEM768_EK_IN_DK: std::ops::Range<usize> = 1152..1152 + 1184;

/// Where `public_key` was published, if it is on the denylist.
pub fn leaked_source(kind: KeyKind, public_key: &[u8]) -> Option<&'static str> {
    let fingerprint = hex::encode(Sha256::digest(public_key));
    LEAKED
        .iter()
        .find(|l| l.kind == kind && l.sha256 == fingerprint)
        .map(|l| l.source)
}

/// `Err` with an explanation if `public_key` is on the denylist. `role`
/// names the key in the message, e.g. "interface private key" or "peer 3".
pub fn check_public_key(kind: KeyKind, public_key: &[u8], role: &str) -> Result<(), String> {
    match leaked_source(kind, public_key) {
        None => Ok(()),
        Some(source) => Err(format!(
            "the {} {} key (public key SHA-256 {}) was published in the DyberVPN git history \
             (commit {}; security audit CICD-5): anyone can impersonate it. Replace it: \
             generate new keys with `dybervpn genkey -m pqonly` and give the new public keys \
             to every peer",
            role,
            kind.name(),
            &hex::encode(Sha256::digest(public_key))[..16],
            source
        )),
    }
}

/// Check our own keys: the public keys derived from the X25519, ML-KEM-768
/// and (if any) ML-DSA-65 private keys.
pub fn check_private_keys(
    x25519_private: &[u8; 32],
    mlkem_private: Option<&[u8]>,
    mldsa_private: Option<&[u8]>,
) -> Result<(), String> {
    let secret = x25519_dalek::StaticSecret::from(*x25519_private);
    let public = x25519_dalek::PublicKey::from(&secret);
    check_public_key(KeyKind::X25519, public.as_bytes(), "interface private_key")?;

    if let Some(ek) = mlkem_private.and_then(|dk| dk.get(MLKEM768_EK_IN_DK)) {
        check_public_key(KeyKind::MlKem768, ek, "interface pq_private_key")?;
    }

    // A malformed ML-DSA key is reported by the regular validation.
    if let Some(pk) = mldsa_private.and_then(mldsa_public_from_secret) {
        check_public_key(KeyKind::MlDsa65, &pk, "interface mldsa_private_key")?;
    }
    Ok(())
}

/// The ML-DSA-65 public key of a secret key, or `None` if it is malformed.
fn mldsa_public_from_secret(sk: &[u8]) -> Option<Vec<u8>> {
    let sk = dybervpn_protocol::MlDsaSecretKey::from_bytes(sk).ok()?;
    let pk = dybervpn_protocol::select_backend()
        .mldsa_public_from_secret(&sk)
        .ok()?;
    Some(pk.as_bytes().to_vec())
}

/// Check a peer's public keys. `role` names the peer, e.g. "peer 2".
pub fn check_peer_keys(
    role: &str,
    x25519_public: &[u8],
    mlkem_public: Option<&[u8]>,
    mldsa_public: Option<&[u8]>,
) -> Result<(), String> {
    check_public_key(
        KeyKind::X25519,
        x25519_public,
        &format!("{} public_key", role),
    )?;
    if let Some(ek) = mlkem_public {
        check_public_key(KeyKind::MlKem768, ek, &format!("{} pq_public_key", role))?;
    }
    if let Some(pk) = mldsa_public {
        check_public_key(KeyKind::MlDsa65, pk, &format!("{} mldsa_public_key", role))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published keys themselves: 20 public keys, and one X25519 private
    /// key to exercise the derivation of our own public key.
    const FIXTURE: &str = include_str!("../testdata/cicd5-leaked-keys.txt");

    fn fixture() -> Vec<(String, String, Vec<u8>)> {
        FIXTURE
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let mut it = l.split_whitespace();
                let kind = it.next().unwrap().to_string();
                let commit = it.next().unwrap().to_string();
                let key = dybervpn_protocol::b64::decode(it.next().unwrap()).unwrap();
                (kind, commit, key)
            })
            .collect()
    }

    fn kind_of(name: &str) -> KeyKind {
        match name {
            "x25519-public" => KeyKind::X25519,
            "mlkem768-public" => KeyKind::MlKem768,
            "mldsa65-public" => KeyKind::MlDsa65,
            other => panic!("unknown kind {}", other),
        }
    }

    #[test]
    fn every_published_public_key_is_refused() {
        let keys: Vec<_> = fixture()
            .into_iter()
            .filter(|(k, _, _)| k.ends_with("-public"))
            .collect();
        assert_eq!(keys.len(), LEAKED.len());
        for (kind, commit, key) in &keys {
            let source = leaked_source(kind_of(kind), key)
                .unwrap_or_else(|| panic!("{} from {} is not on the denylist", kind, commit));
            assert!(source.contains(commit.as_str()), "{} vs {}", source, commit);
            // Kinds are not interchangeable.
            if kind_of(kind) == KeyKind::X25519 {
                assert!(leaked_source(KeyKind::MlKem768, key).is_none());
            }
        }
        // Every table entry is distinct.
        let mut fps: Vec<_> = LEAKED.iter().map(|l| l.sha256).collect();
        fps.sort_unstable();
        fps.dedup();
        assert_eq!(fps.len(), LEAKED.len());
    }

    #[test]
    fn published_private_key_is_refused_as_our_own() {
        let (_, _, sk) = fixture()
            .into_iter()
            .find(|(k, _, _)| k == "x25519-private")
            .unwrap();
        let sk: [u8; 32] = sk.try_into().unwrap();
        let err = check_private_keys(&sk, None, None).unwrap_err();
        assert!(err.contains("interface private_key"), "{}", err);
        assert!(
            err.contains("published in the DyberVPN git history"),
            "{}",
            err
        );
        assert!(err.contains("4d6c2c5"), "{}", err);
        assert!(err.contains("must") || err.contains("Replace"), "{}", err);
    }

    #[test]
    fn mlkem_encapsulation_key_is_taken_from_the_decapsulation_key() {
        let (_, _, ek) = fixture()
            .into_iter()
            .find(|(k, c, _)| k == "mlkem768-public" && c == "e8bdb1a")
            .unwrap();
        let fresh = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng).to_bytes();
        let mut dk = vec![7u8; 2400];
        dk[MLKEM768_EK_IN_DK].copy_from_slice(&ek);
        let err = check_private_keys(&fresh, Some(&dk), None).unwrap_err();
        assert!(err.contains("pq_private_key"), "{}", err);

        // A real fresh key pair passes, and its ek is where we look.
        let (ek, dk) = dybervpn_protocol::select_backend().mlkem_keygen().unwrap();
        assert_eq!(&dk.as_bytes()[MLKEM768_EK_IN_DK], ek.as_bytes());
        check_private_keys(&fresh, Some(dk.as_bytes()), None).unwrap();
    }

    #[test]
    fn mldsa_public_key_is_derived_from_the_secret_key() {
        let (pk, sk) = dybervpn_protocol::select_backend().mldsa_keygen().unwrap();
        assert_eq!(
            mldsa_public_from_secret(sk.as_bytes()).as_deref(),
            Some(pk.as_bytes())
        );
        assert!(mldsa_public_from_secret(&[0u8; 10]).is_none());
    }

    /// Startup (`Daemon::new` runs `TunnelConfig::validate`) and reloads
    /// (`validate_peers`) refuse the published keys.
    #[test]
    fn tunnel_config_refuses_published_keys() {
        use crate::{PeerConfig, TunnelConfig};
        use dybervpn_protocol::OperatingMode;

        let keys = fixture();
        let get = |kind: &str| {
            keys.iter()
                .find(|(k, _, _)| k == kind)
                .map(|(_, _, key)| key.clone())
                .unwrap()
        };
        let leaked_sk: [u8; 32] = get("x25519-private").try_into().unwrap();
        let fresh_sk = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng).to_bytes();

        let err = TunnelConfig::new("t", leaked_sk)
            .with_mode(OperatingMode::Classic)
            .validate()
            .unwrap_err();
        assert!(err.contains("git history"), "{}", err);

        let leaked_pub: [u8; 32] = get("x25519-public").try_into().unwrap();
        let mut peer = PeerConfig::new(leaked_pub);
        peer.name = Some("old-laptop".into());
        let config = TunnelConfig::new("t", fresh_sk)
            .with_mode(OperatingMode::Classic)
            .with_peer(peer);
        let err = config.validate().unwrap_err();
        assert!(err.contains("peer 0 (old-laptop) public_key"), "{}", err);
        assert_eq!(config.validate_peers().unwrap_err(), err);

        TunnelConfig::new("t", fresh_sk)
            .with_mode(OperatingMode::Classic)
            .with_peer(PeerConfig::new(
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(
                    rand_core::OsRng,
                ))
                .to_bytes(),
            ))
            .validate()
            .unwrap();
    }

    #[test]
    fn fresh_keys_pass() {
        let backend = dybervpn_protocol::select_backend();
        let (_, x) = backend.x25519_keygen().unwrap();
        let (mlkem_pk, mlkem_sk) = backend.mlkem_keygen().unwrap();
        let (mldsa_pk, mldsa_sk) = backend.mldsa_keygen().unwrap();
        check_private_keys(&x, Some(mlkem_sk.as_bytes()), Some(mldsa_sk.as_bytes())).unwrap();
        let (x_pub, _) = backend.x25519_keygen().unwrap();
        check_peer_keys(
            "peer 0",
            &x_pub,
            Some(mlkem_pk.as_bytes()),
            Some(mldsa_pk.as_bytes()),
        )
        .unwrap();
    }

    #[test]
    fn published_peer_keys_are_refused() {
        let keys = fixture();
        let get = |kind: &str| {
            keys.iter()
                .find(|(k, _, _)| k == kind)
                .map(|(_, _, key)| key.clone())
                .unwrap()
        };
        let fresh_x = dybervpn_protocol::select_backend()
            .x25519_keygen()
            .unwrap()
            .0;
        let err = check_peer_keys("peer 1", &get("x25519-public"), None, None).unwrap_err();
        assert!(err.contains("peer 1 public_key"), "{}", err);
        let err =
            check_peer_keys("peer 1", &fresh_x, Some(&get("mlkem768-public")), None).unwrap_err();
        assert!(err.contains("peer 1 pq_public_key"), "{}", err);
        let err =
            check_peer_keys("peer 1", &fresh_x, None, Some(&get("mldsa65-public"))).unwrap_err();
        assert!(err.contains("peer 1 mldsa_public_key"), "{}", err);
    }
}

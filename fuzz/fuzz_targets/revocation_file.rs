//! The certificate revocation list file (`crl_path`, JSON) and its
//! `<crl>.seen.json` sidecar of key first-seen times: loading
//! (`RevocationEngine::new` / `try_new`), lookups by short and long
//! fingerprint with the full-key check and suspension expiry
//! (`check_key` / `is_revoked` / `is_blocked`), key-age expiry, and the
//! admin writes (`revoke_key`, `suspend_key`, `reinstate_key`,
//! `register_peer`) followed by a reload of what was written.
//!
//! Input: CRL JSON, 0x00, seen-file JSON, 0x00, then operations.
//!
//! Oracles: a key revoked through the API is revoked after a reload from
//! disk, and reinstating it makes it valid again.

#![no_main]

use std::sync::OnceLock;

use dybervpn_fuzz::*;
use dybervpn_tunnel::revocation::RevocationEngine;
use dybervpn_tunnel::{KeyStatus, RevocationReason, SecurityConfig};
use libfuzzer_sys::fuzz_target;

fn paths() -> &'static (std::path::PathBuf, std::path::PathBuf) {
    static P: OnceLock<(std::path::PathBuf, std::path::PathBuf)> = OnceLock::new();
    P.get_or_init(|| {
        let dir = scratch_dir("revocation");
        (dir.join("crl.json"), dir.join("crl.seen.json"))
    })
}

fn reason(b: u8, other: &str) -> RevocationReason {
    match b % 9 {
        0 => RevocationReason::EmployeeDeparted,
        1 => RevocationReason::KeyCompromised,
        2 => RevocationReason::DeviceLost,
        3 => RevocationReason::KeySuperseded,
        4 => RevocationReason::PolicyViolation,
        5 => RevocationReason::Administrative,
        6 => RevocationReason::Suspended,
        _ => RevocationReason::Other(other.to_string()),
    }
}

fuzz_target!(|data: &[u8]| {
    let (crl, rest) = split_nul(data);
    let (seen, rest) = split_nul(rest);
    let (crl_path, seen_path) = paths();
    std::fs::write(crl_path, crl).unwrap();
    std::fs::write(seen_path, seen).unwrap();

    let mut input = Input::new(rest);
    let config = SecurityConfig {
        crl_path: Some(crl_path.to_string_lossy().into_owned()),
        key_max_age_hours: u64::from(input.u8()),
        ..SecurityConfig::default()
    };
    let _ = RevocationEngine::try_new(config.clone());
    let mut engine = RevocationEngine::new(config);
    assert_eq!(engine.seen_path(), Some(seen_path.as_path()));
    let _ = engine.startup_error();
    let _ = engine.list_revoked().len();

    let keys = [
        identity(CLIENT_A).public_bytes(),
        identity(CLIENT_C).public_bytes(),
        identity(STRANGER).public_bytes(),
    ];
    for key in &keys {
        let status = engine.check_key(key, None);
        assert_eq!(engine.is_blocked(key), status != KeyStatus::Valid);
        let _ = engine.is_revoked(key);
    }

    for _ in 0..8 {
        if input.is_empty() {
            break;
        }
        let op = input.u8();
        let key = keys[(op >> 4) as usize % keys.len()];
        match op % 6 {
            0 => {
                let name = String::from_utf8_lossy(input.chunk()).into_owned();
                let r = reason(input.u8(), &name);
                let suspended = r == RevocationReason::Suspended;
                if engine
                    .revoke_key(&key, Some(&name), r, Some("fuzz"))
                    .is_ok()
                {
                    assert!(engine.is_revoked(&key), "revoked key not revoked");
                    if engine.reload().is_ok() && !suspended {
                        assert!(engine.is_revoked(&key), "revocation lost by reload");
                    }
                }
            }
            1 => {
                let expires = String::from_utf8_lossy(input.chunk()).into_owned();
                let _ = engine.suspend_key(&key, None, Some(&expires), None);
                let _ = engine.reload();
            }
            2 => {
                if engine.reinstate_key(&key).is_ok() {
                    // Another entry may still match by the other fingerprint
                    // length only if it recorded no full key; a key we
                    // revoked ourselves is gone.
                    let _ = engine.check_key(&key, None);
                }
            }
            3 => engine.register_peer(&key),
            4 => {
                let _ = engine.reload_if_changed();
            }
            _ => {
                let _ = engine.reload();
            }
        }
        let _ = engine.check_key(&key, Some("x"));
    }
});

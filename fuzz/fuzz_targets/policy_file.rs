//! The access-control policy file (`policy_path`, JSON list of roles): the
//! loader and rule compiler (`PolicyEngine::new` / `try_new` / `reload`:
//! CIDRs, port lists and ranges, protocol names, peer names and base64 keys)
//! and rule evaluation on inspected packets.
//!
//! Input: the policy JSON, a 0x00 byte, then length-prefixed packets that
//! are inspected and evaluated for client A (bound by key), client C (bound
//! by name) and an unknown key.
//!
//! Oracles: an engine whose file did not load denies everything (fail
//! closed), and a default-deny engine denies peers no role names.

#![no_main]

use std::sync::OnceLock;

use dybervpn_fuzz::*;
use dybervpn_tunnel::policy::inspect_packet;
use dybervpn_tunnel::{PolicyAction, PolicyConfig, PolicyEngine};
use libfuzzer_sys::fuzz_target;

fn policy_path() -> &'static std::path::PathBuf {
    static P: OnceLock<std::path::PathBuf> = OnceLock::new();
    P.get_or_init(|| scratch_dir("policy").join("policy.json"))
}

fuzz_target!(|data: &[u8]| {
    let (json, rest) = split_nul(data);
    let path = policy_path();
    std::fs::write(path, json).unwrap();

    let mut input = Input::new(rest);
    let default_allow = input.bool();
    let config = PolicyConfig {
        enabled: true,
        default_action: if default_allow { "allow" } else { "deny" }.into(),
        policy_path: Some(path.to_string_lossy().into_owned()),
        role: Vec::new(),
    };
    let mut engine = PolicyEngine::new(&config);
    let strict = PolicyEngine::try_new(&config);
    let load_failed = engine.load_error().is_some();
    assert_eq!(engine.reload().is_ok(), !load_failed);

    let known = [
        (
            Some("client-a".to_string()),
            identity(CLIENT_A).public_b64(),
        ),
        (
            Some("client-c".to_string()),
            identity(CLIENT_C).public_b64(),
        ),
    ];
    let _ = engine.unmatched_role_bindings(&known);

    let peers: [([u8; 32], Option<&str>); 3] = [
        (identity(CLIENT_A).public_bytes(), None),
        (identity(CLIENT_C).public_bytes(), Some("client-c")),
        (identity(STRANGER).public_bytes(), Some("not-in-any-role")),
    ];
    for _ in 0..16 {
        if input.is_empty() {
            break;
        }
        let packet = input.chunk();
        let Some((_src, dst, port, proto)) = inspect_packet(packet) else {
            continue;
        };
        for (key, name) in &peers {
            let (action, reason) = engine.evaluate(key, *name, dst, port, Some(proto));
            if load_failed {
                assert_eq!(action, PolicyAction::Deny, "fail-open after a load error");
            }
            if reason == "no-policy:default" {
                let expected = if default_allow {
                    PolicyAction::Allow
                } else {
                    PolicyAction::Deny
                };
                assert_eq!(action, expected);
            }
            if let Ok(ref strict) = strict {
                let _ = strict.is_enabled();
            }
        }
    }
    let _ = engine.stats();
});

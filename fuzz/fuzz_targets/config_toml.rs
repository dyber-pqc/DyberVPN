//! The tunnel config file (`dybervpn.toml`): TOML parsing and validation in
//! `dybervpn_protocol::Config::from_str` (what `dybervpn up` and the
//! enrollment server run), and the daemon's SIGHUP reload of the same text
//! (`Daemon::reload_from_str` via the `fuzzing` hook): reload validation,
//! peer conversion (base64 keys, CIDRs, endpoints, keepalive, preshared
//! key) and adding / removing / rebuilding live peers.
//!
//! The daemon has no socket during the reload, so endpoints named in the
//! text are never contacted. It runs in the mode the text asks for, as the
//! server identity with address 10.0.0.1/24 and client A configured, which
//! is what the seed configs describe.
//!
//! Oracle: a config that parses re-serializes and parses again.

#![no_main]

use std::net::IpAddr;

use dybervpn_fuzz::*;
use dybervpn_protocol::OperatingMode;
use dybervpn_tunnel::{Daemon, PeerConfig, TunnelConfig};
use libfuzzer_sys::fuzz_target;

fn daemon_for(mode: OperatingMode) -> Daemon {
    let server = identity(SERVER);
    let a = identity(CLIENT_A);
    let mut tc = TunnelConfig::new("dvpn0", server.secret_bytes)
        .with_mode(mode)
        .with_listen_addr("127.0.0.1:51820".parse().unwrap())
        .with_address(IpAddr::V4(SERVER_IP), 24);
    let mut peer = PeerConfig::new(a.public_bytes()).with_allowed_ip(IpAddr::V4(CLIENT_A_IP), 32);
    if mode != OperatingMode::Classic {
        tc = tc.with_pq_private_key(server.mlkem_secret.clone());
        peer = peer.with_pq_public_key(a.mlkem_public.clone());
    }
    if mode == OperatingMode::PqOnly {
        tc = tc.with_mldsa_private_key(server.mldsa_secret());
        peer = peer.with_mldsa_public_key(a.mldsa_public());
    }
    Daemon::new(tc.with_peer(peer)).expect("daemon config")
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let validated = dybervpn_protocol::Config::from_str(text);
    let Ok(raw) = toml::from_str::<dybervpn_protocol::Config>(text) else {
        assert!(validated.is_err());
        return;
    };
    let again = toml::to_string(&raw).expect("serialize a parsed config");
    let reparsed = toml::from_str::<dybervpn_protocol::Config>(&again)
        .unwrap_or_else(|e| panic!("re-serialized config does not parse: {}\n{}", e, again));
    assert_eq!(
        raw.validate().is_ok(),
        reparsed.validate().is_ok(),
        "validation changed after a round trip"
    );

    let mut daemon = daemon_for(raw.interface.mode);
    if daemon.fuzz_reload_from_str(text).is_ok() {
        // A reload that applied must be idempotent.
        daemon
            .fuzz_reload_from_str(text)
            .expect("the same config reloaded twice");
    }
});

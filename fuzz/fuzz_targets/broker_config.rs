//! The Broker config file: TOML parsing into `BrokerConfigFile`, then
//! `BrokerConfig::from_section` (base64 keys, socket addresses, CIDRs of
//! authorized connectors and clients) and the fail-closed
//! `BrokerConfig::validate` (client allowlist, policy presence, mode keys
//! — including decoding the ML-DSA secret key in pq-only mode). This is what
//! `dybervpn broker` runs on its config file before binding anything.

#![no_main]

use dybervpn_broker::config::{BrokerConfig, BrokerConfigFile};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(file) = toml::from_str::<BrokerConfigFile>(text) else {
        return;
    };
    let Ok(config) = BrokerConfig::from_section(&file.broker) else {
        return;
    };
    let _ = config.validate();
    let _ = config.validate_client_access();
    let _ = config.validate_mode_keys();
});

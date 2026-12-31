//! In-memory `ControlMessage` (control-plane NDJSON) parsing, both
//! directions' message set, plus the registration signing message. Fast and
//! deterministic; `broker_control` and `connector_control` cover the same
//! parser behind the real sockets.
//!
//! Oracle: whatever parses re-serializes, and the serialized form parses to
//! the same message.

#![no_main]

use dybervpn_tunnel::connector::{registration_auth_message, ControlMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for line in data.split(|&b| b == b'\n') {
        let Ok(msg) = serde_json::from_slice::<ControlMessage>(line) else {
            continue;
        };
        let json = serde_json::to_string(&msg).expect("serialize ControlMessage");
        let again: ControlMessage = serde_json::from_str(&json).expect("re-parse ControlMessage");
        assert_eq!(format!("{:?}", msg), format!("{:?}", again));

        if let ControlMessage::Register {
            public_key,
            timestamp,
            ..
        } = &msg
        {
            if let Ok(key) = base64::decode(public_key) {
                if let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) {
                    let _ = registration_auth_message(&key, *timestamp);
                }
            }
        }
    }
});

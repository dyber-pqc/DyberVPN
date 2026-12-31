//! In-memory `ControlMessage` (control-plane NDJSON) parsing, both
//! directions' message set, plus the registration signing message. Fast and
//! deterministic; `broker_control` and `connector_control` cover the same
//! parser behind the real sockets.
//!
//! Oracle: whatever parses re-serializes, and the serialized form parses to
//! the same message.

#![no_main]

use dybervpn_tunnel::connector::{
    registration_signing_message, ControlMessage, RegistrationFields,
};
use libfuzzer_sys::fuzz_target;

fn bytes32(b64: &str) -> Option<[u8; 32]> {
    base64::decode(b64)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
}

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
            pq_public_key,
            advertised_routes,
            service_name,
            timestamp,
            nonce,
            ..
        } = &msg
        {
            if let Some(key) = bytes32(public_key) {
                let nonce = nonce.as_deref().and_then(bytes32).unwrap_or([0u8; 32]);
                let fields = RegistrationFields {
                    nonce: &nonce,
                    public_key: &key,
                    pq_public_key: pq_public_key.as_deref(),
                    advertised_routes,
                    service_name,
                    timestamp: *timestamp,
                };
                let signed = registration_signing_message(&fields);
                // The message starts with the domain tag and is a function
                // of the fields only.
                assert!(signed.starts_with(b"dybervpn/v2/connector-register\0"));
                assert_eq!(signed, registration_signing_message(&fields));
            }
        }
    }
});

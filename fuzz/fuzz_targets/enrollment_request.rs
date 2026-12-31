//! The enrollment HTTP API (`dybervpn-tunnel/src/enrollment.rs`), network
//! facing and unauthenticated up to the bearer token: request-line and
//! header parsing with its limits, Content-Length handling, the token check
//! and failure lockout, routing, and `POST /enroll` — JSON body parsing, key
//! and name validation, quota, duplicate and revocation checks, IP
//! allocation, and the read-modify-write of the server config file that a
//! malicious request must not be able to inject into.
//!
//! Each input is one connection's bytes, run through the worker's
//! `read_request` + `dispatch` from memory (`fuzz_handle_request`, feature
//! `fuzzing`) against one of four server configs in a scratch directory.
//! The config is restored after every successful enrollment.
//!
//! Input: one selector byte, then the raw request.
//!   bits 0-1  server config: 0 classic, 1 hybrid, 2 pq-only, 3 classic with
//!             a CRL that revokes one key
//!   bit 2     pq-only: server ML-DSA key configured (else only the
//!             `# mldsa_public_key` comment in the config)
//!   bit 3     quota of one API enrollment (else 1000)
//!
//! Oracle: after a 200 the response parses as an `EnrollResponse` whose
//! client config, with the client's keys filled in, is valid and has the
//! server as its only peer, and the server config on disk is still valid
//! with exactly one more peer.

#![no_main]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use dybervpn_fuzz::*;
use dybervpn_protocol::OperatingMode;
use dybervpn_tunnel::enrollment::{
    fuzz_handle_request, EnrollResponse, EnrollmentConfig, MLDSA_PRIVATE_KEY_PLACEHOLDER,
    MLKEM_PRIVATE_KEY_PLACEHOLDER, X25519_PRIVATE_KEY_PLACEHOLDER,
};
use libfuzzer_sys::fuzz_target;

pub const TOKEN: &str = "fuzz-enrollment-token-0123456789";

struct Server {
    config: EnrollmentConfig,
    path: PathBuf,
    text: String,
    mldsa_public: Option<String>,
}

fn server_config_text(mode: OperatingMode, crl: Option<&str>) -> String {
    let s = identity(SERVER);
    let a = identity(CLIENT_A);
    let mut t = String::from("[interface]\nname = \"dvpn0\"\n");
    t += &format!("private_key = \"{}\"\n", s.secret_b64());
    if mode != OperatingMode::Classic {
        t += &format!("pq_private_key = \"{}\"\n", base64::encode(&s.mlkem_secret));
    }
    if mode == OperatingMode::PqOnly {
        t += &format!(
            "mldsa_private_key = \"{}\"\n",
            base64::encode(s.mldsa_secret())
        );
        t += &format!(
            "# mldsa_public_key = \"{}\"\n",
            base64::encode(s.mldsa_public())
        );
    }
    t += &format!(
        "listen_port = 51820\naddress = \"10.8.0.1/24\"\nmode = \"{}\"\n",
        mode_name(mode)
    );
    if let Some(crl) = crl {
        t += &format!("\n[security]\ncrl_path = \"{}\"\n", crl);
    }
    t += "\n# Peer: alice\n[[peer]]\n";
    t += &format!("public_key = \"{}\"\n", a.public_b64());
    if mode != OperatingMode::Classic {
        t += &format!("pq_public_key = \"{}\"\n", base64::encode(&a.mlkem_public));
    }
    if mode == OperatingMode::PqOnly {
        t += &format!(
            "mldsa_public_key = \"{}\"\n",
            base64::encode(a.mldsa_public())
        );
    }
    t += "allowed_ips = \"10.8.0.2/32\"\n";
    t
}

fn servers() -> &'static [Server; 4] {
    static SERVERS: OnceLock<[Server; 4]> = OnceLock::new();
    SERVERS.get_or_init(|| {
        let dir = scratch_dir("enrollment");
        let crl = dir.join("revoked.json");
        let stranger = identity(STRANGER).public_bytes();
        std::fs::write(
            &crl,
            format!(
                r#"{{"version":1,"updated_at":"2026-01-01T00:00:00Z","revoked_keys":[{{"public_key_fingerprint":"{}","public_key_full":"{}","name":"mallory","revoked_at":"2026-01-01T00:00:00Z","reason":"compromised"}}]}}"#,
                hex::encode(&stranger[..8]),
                base64::encode(stranger)
            ),
        )
        .unwrap();
        let crl = crl.to_string_lossy().into_owned();
        let variants = [
            (OperatingMode::Classic, None),
            (OperatingMode::Hybrid, None),
            (OperatingMode::PqOnly, None),
            (OperatingMode::Classic, Some(crl.as_str())),
        ];
        let mut i = 0;
        variants.map(|(mode, crl)| {
            i += 1;
            let path = dir.join(format!("server-{}.toml", i));
            let text = server_config_text(mode, crl);
            dybervpn_protocol::Config::from_str(&text).expect("seed server config is valid");
            std::fs::write(&path, &text).unwrap();
            Server {
                config: EnrollmentConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    token: TOKEN.into(),
                    server_config_path: path.clone(),
                    server_endpoint: "vpn.example.test:51820".into(),
                    reload_flag: Arc::new(AtomicBool::new(false)),
                },
                path,
                text,
                mldsa_public: (mode == OperatingMode::PqOnly)
                    .then(|| base64::encode(identity(SERVER).mldsa_public())),
            }
        })
    })
}

fn fill_client_template(template: &str) -> String {
    let mut t = template.replace(
        X25519_PRIVATE_KEY_PLACEHOLDER,
        &format!("private_key = \"{}\"", identity(CLIENT_C).secret_b64()),
    );
    t = t.replace(
        MLKEM_PRIVATE_KEY_PLACEHOLDER,
        &format!(
            "pq_private_key = \"{}\"",
            base64::encode(&identity(CLIENT_C).mlkem_secret)
        ),
    );
    t.replace(
        MLDSA_PRIVATE_KEY_PLACEHOLDER,
        &format!(
            "mldsa_private_key = \"{}\"",
            base64::encode(identity(CLIENT_C).mldsa_secret())
        ),
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, request)) = data.split_first() else {
        return;
    };
    let server = &servers()[selector as usize & 3];
    let mldsa = if selector & 0x04 != 0 {
        server.mldsa_public.clone()
    } else {
        None
    };
    let quota = if selector & 0x08 != 0 { 1 } else { 1000 };
    let peer: SocketAddr = "192.0.2.44:40000".parse().unwrap();

    let before = dybervpn_protocol::Config::from_str(&server.text)
        .unwrap()
        .peer
        .len();
    let result = fuzz_handle_request(&server.config, mldsa, quota, request, peer);

    if server.config.reload_flag.swap(false, Ordering::SeqCst) {
        // A peer was enrolled: the config must still be valid, one peer more.
        let on_disk = std::fs::read_to_string(&server.path).unwrap();
        let parsed = dybervpn_protocol::Config::from_str(&on_disk)
            .unwrap_or_else(|e| panic!("enrollment left an invalid server config: {}", e));
        assert_eq!(
            parsed.peer.len(),
            before + 1,
            "enrollment added more than one peer"
        );
        let (status, body) = result.as_ref().expect("enrolled without a response");
        assert_eq!(*status, 200);
        let resp: EnrollResponse = serde_json::from_str(body).expect("EnrollResponse JSON");
        assert!(resp.success);
        // The client fills in its private keys; the result must be a valid
        // config whose only peer is this server.
        let filled = fill_client_template(&resp.client_config);
        let client = dybervpn_protocol::Config::from_str(&filled)
            .unwrap_or_else(|e| panic!("enrollment returned an invalid client config: {}", e));
        assert_eq!(client.peer.len(), 1, "client config has extra peers");
        assert_eq!(client.peer[0].public_key, identity(SERVER).public_b64());
        std::fs::write(&server.path, &server.text).unwrap();
    } else if let Some((200, body)) = &result {
        // Only /health and /status succeed without enrolling.
        assert!(
            !body.contains("client_config"),
            "200 enrollment without a config change"
        );
    }
});

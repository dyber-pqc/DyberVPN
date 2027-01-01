//! Writes the seed corpora under `fuzz/corpus/<target>/`.
//!
//!     cd fuzz && cargo run --example gen_corpus
//!
//! Handshake messages are captured from real in-memory handshakes between
//! the deterministic test identities in `src/lib.rs`, so they decrypt and
//! verify in the fuzz targets. Configs are generated for the same
//! identities, and the sample configs shipped in the repository are added.
//! Output is not byte-for-byte reproducible (ephemeral keys and timestamps),
//! but every seed is valid for its target.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use boringtun::noise::rate_limiter::RateLimiter;
use dybervpn_fuzz::*;
use dybervpn_protocol::OperatingMode;
use std::sync::Arc;

struct Corpus {
    root: PathBuf,
    count: usize,
}

impl Corpus {
    fn put(&mut self, target: &str, name: &str, data: &[u8]) {
        let dir = self.root.join(target);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("seed-{}", name)), data).unwrap();
        self.count += 1;
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn chunk(data: &[u8]) -> Vec<u8> {
    let mut v = (data.len() as u16).to_le_bytes().to_vec();
    v.extend_from_slice(data);
    v
}

/// An `inner_packet` encoding: kind, destination selector, payload chunk.
fn inner(kind: u8, dst_sel: u8, body: &[u8]) -> Vec<u8> {
    cat(&[&[kind, dst_sel], &chunk(body)])
}

fn ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))
}

/// Messages of one real handshake plus a data packet each way and a
/// cookie reply, captured between client A (index 7) and the server.
struct Capture {
    init: Vec<u8>,
    resp: Vec<u8>,
    keepalive: Vec<u8>,
    data_a: Vec<u8>,
    data_s: Vec<u8>,
    cookie: Vec<u8>,
}

fn capture(mode: OperatingMode) -> Capture {
    let a = identity(CLIENT_A);
    let s = identity(SERVER);
    let mut buf = vec![0u8; BUF];
    let mut ta = new_tunn(a, s, mode, None, None, 7, None);
    let mut ts = new_tunn(s, a, mode, None, None, 2, None);
    let [init, resp, keepalive] =
        complete_handshake(&mut ta, ip(), &mut ts, ip(), &mut buf).unwrap();
    let ping = ipv4_packet(
        CLIENT_A_IP,
        SERVER_IP,
        1,
        b"\x08\x00\xf7\xff\x00\x01\x00\x01ping",
    );
    let data_a = match own(ta.encapsulate(&ping, &mut buf)) {
        Out::Network(p) => p,
        o => panic!("{:?}", o),
    };
    let pong = ipv4_packet(
        SERVER_IP,
        CLIENT_A_IP,
        1,
        b"\x00\x00\xff\xff\x00\x01\x00\x01pong",
    );
    let data_s = match own(ts.encapsulate(&pong, &mut buf)) {
        Out::Network(p) => p,
        o => panic!("{:?}", o),
    };
    // Under load the server answers a fresh initiation with a cookie reply.
    let loaded = Arc::new(RateLimiter::new(&s.public, 0));
    let mut tl = new_tunn(s, a, mode, None, None, 2, Some(loaded));
    let mut tb = new_tunn(a, s, mode, None, None, 7, None);
    let init2 = match own(tb.format_handshake_initiation(&mut buf, true)) {
        Out::Network(p) => p,
        o => panic!("{:?}", o),
    };
    let cookie = match own(tl.decapsulate(Some(ip()), &init2, &mut buf)) {
        Out::Network(p) => p,
        o => panic!("{:?}", o),
    };
    Capture {
        init,
        resp,
        keepalive,
        data_a,
        data_s,
        cookie,
    }
}

fn mode_bits(mode: OperatingMode) -> u8 {
    match mode {
        OperatingMode::Classic => 0,
        OperatingMode::Hybrid => 1,
        OperatingMode::PqOnly => 2,
    }
}

fn b64(b: &[u8]) -> String {
    base64::encode(b)
}

/// A daemon config for the `config_toml` target (server, 10.0.0.1/24).
fn daemon_toml(mode: OperatingMode, extra: &str) -> String {
    let s = identity(SERVER);
    let mut t = format!(
        "[interface]\nname = \"dvpn0\"\nprivate_key = \"{}\"\n",
        s.secret_b64()
    );
    if mode == OperatingMode::PqOnly {
        t += &format!("mldsa_private_key = \"{}\"\n", b64(&s.mldsa_secret()));
    }
    t += &format!(
        "listen_port = 51820\naddress = \"10.0.0.1/24\"\nmode = \"{}\"\nmtu = 1420\ndns = [\"10.0.0.53\"]\n",
        mode_name(mode)
    );
    t += extra;
    for (id, ip, ep) in [
        (CLIENT_A, "10.0.0.2/32", Some("127.0.0.1:9")),
        (CLIENT_C, "10.0.0.3/32, 10.9.0.0/16", None),
    ] {
        let c = identity(id);
        t += &format!("\n[[peer]]\npublic_key = \"{}\"\n", c.public_b64());
        if mode == OperatingMode::PqOnly {
            t += &format!("mldsa_public_key = \"{}\"\n", b64(&c.mldsa_public()));
        }
        t += &format!("allowed_ips = \"{}\"\n", ip);
        if let Some(ep) = ep {
            t += &format!("endpoint = \"{}\"\npersistent_keepalive = 25\n", ep);
        }
    }
    t
}

fn broker_toml(mode: OperatingMode) -> String {
    let s = identity(SERVER);
    let mut t = format!(
        "[broker]\nlisten_udp = \"127.0.0.1:0\"\nlisten_control = \"127.0.0.1:0\"\nprivate_key = \"{}\"\nmode = \"{}\"\n",
        s.secret_b64(),
        mode_name(mode)
    );
    if mode == OperatingMode::PqOnly {
        t += &format!("mldsa_private_key = \"{}\"\n", b64(&s.mldsa_secret()));
    }
    t += "max_clients = 100\nsession_timeout = 300\nheartbeat_timeout = 120\nallow_all_traffic = true\n";
    t += "key_max_age_hours = 720\n";
    // pq-only needs an ML-DSA key for every listed client, which the bare
    // list cannot carry.
    if mode != OperatingMode::PqOnly {
        t += &format!(
            "authorized_clients = [\"{}\"]\n",
            identity(CLIENT_C).public_b64()
        );
    }
    t += &format!(
        "\n[[broker.authorized_client]]\npublic_key = \"{}\"\nmldsa_public_key = \"{}\"\nallowed_ips = [\"10.0.0.2/32\"]\n",
        identity(CLIENT_A).public_b64(),
        b64(&identity(CLIENT_A).mldsa_public())
    );
    t += &format!(
        "\n[[broker.authorized_connector]]\npublic_key = \"{}\"\nmldsa_public_key = \"{}\"\nallowed_routes = [\"192.168.0.0/16\", \"fd00::/8\"]\n",
        identity(CONNECTOR).public_b64(),
        b64(&identity(CONNECTOR).mldsa_public())
    );
    t
}

fn http(method_path: &str, token: Option<&str>, body: Option<&str>) -> Vec<u8> {
    let mut r = format!("{} HTTP/1.1\r\nHost: vpn.example.test\r\n", method_path);
    if let Some(t) = token {
        r += &format!("Authorization: Bearer {}\r\n", t);
    }
    if let Some(b) = body {
        r += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            b.len(),
            b
        );
    } else {
        r += "\r\n";
    }
    r.into_bytes()
}

fn main() {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus"));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut c = Corpus { root, count: 0 };

    let captures: Vec<(OperatingMode, Capture)> = MODES.iter().map(|&m| (m, capture(m))).collect();

    // ── boringtun ────────────────────────────────────────────────────────
    for (mode, cap) in &captures {
        let m = mode_bits(*mode);
        let n = mode_name(*mode);
        c.put(
            "tunn_decapsulate",
            &format!("{}-init", n),
            &cat(&[&[m], &cap.init]),
        );
        c.put(
            "tunn_decapsulate",
            &format!("{}-init-underload", n),
            &cat(&[&[m | 0x08], &cap.init]),
        );
        c.put(
            "tunn_decapsulate",
            &format!("{}-init-auto-fixmac", n),
            &cat(&[&[3 | 0x04], &cap.init]),
        );
        c.put(
            "tunn_decapsulate",
            &format!("{}-resp", n),
            &cat(&[&[m | 0x60], &cap.resp]),
        );
        c.put(
            "tunn_decapsulate",
            &format!("{}-cookie", n),
            &cat(&[&[m | 0x60], &cap.cookie]),
        );
        c.put(
            "tunn_decapsulate",
            &format!("{}-data", n),
            &cat(&[&[m], &cap.data_a]),
        );

        for (name, msg) in [
            ("init", &cap.init),
            ("resp", &cap.resp),
            ("keepalive", &cap.keepalive),
            ("data", &cap.data_s),
            ("cookie", &cap.cookie),
        ] {
            c.put(
                "handshake_messages",
                &format!("{}-{}", n, name),
                &cat(&[&[0], msg]),
            );
        }
    }
    for t in 1..=8u8 {
        c.put(
            "handshake_messages",
            &format!("forced-type{}", t),
            &[t | 0x10, 1, 0, 0, 0],
        );
    }

    // tunn_session programs: data both ways, handshakes, replay, timers.
    for (i, &mode) in MODES.iter().enumerate() {
        let m = mode_bits(mode);
        let ping = inner(0, 0, b"\x08\x00\xf7\xff\x00\x01\x00\x01");
        let tcp = inner(
            0,
            0,
            &[
                0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
            ],
        );
        let basic = cat(&[
            &[m],
            &[0],
            &ping,
            &[0], // A -> server
            &[1],
            &tcp,
            &[0],             // server -> A
            &[3, 1, 0, 0, 0], // A re-handshakes (clean)
            &[0],
            &ping,
            &[0],
            &[4, 1, 0, 0, 0], // server re-handshakes
            &[1],
            &ping,
            &[0],
            &[7],       // timers
            &[5, 0, 0], // replay the first initiation
            &[5, 3, 1], // replay a data packet to the other side
        ]);
        c.put(
            "tunn_session",
            &format!("{}-basic", mode_name(mode)),
            &basic,
        );
        // Corrupt the PQ part of a re-handshake with MAC1 recomputed:
        // initiation byte 600 (ML-KEM key), then the response byte 300.
        let corrupt = cat(&[
            &[m],
            &[3, 1, 0x83],
            &600u16.to_le_bytes(),
            &[0x40],
            &[0x83],
            &300u16.to_le_bytes(),
            &[0x01],
            &[0],
            &ping,
            &[0],
            &[6, 1, 0x86],
            &116u16.to_le_bytes(),
            &chunk(&[0xAA; 8]),
            &[2, 1, 1],
            &chunk(&cat(&[&[1, 0, 0, 0], &[0u8; 144]])),
        ]);
        c.put(
            "tunn_session",
            &format!("{}-corrupt", mode_name(mode)),
            &corrupt,
        );
        // Small rate limit and PSK: cookie replies on re-handshakes.
        let cookies = cat(&[
            &[m | 0x0C],
            &[3, 1, 0, 0, 0],
            &[3, 1, 0, 0, 0],
            &[3, 1, 0, 0, 0],
            &[0],
            &ping,
            &[0],
        ]);
        c.put(
            "tunn_session",
            &format!("{}-cookies", mode_name(mode)),
            &cookies,
        );
        let _ = i;
    }

    // ── PQ primitives ────────────────────────────────────────────────────
    let a = identity(CLIENT_A);
    c.put(
        "pq_kem_dsa",
        "encaps-real-key",
        &cat(&[&[0], &a.mlkem_public]),
    );
    c.put("pq_kem_dsa", "decaps-zero", &cat(&[&[1], &[0u8; 1088]]));
    if let Some(ct) = captures
        .iter()
        .find(|(m, _)| *m == OperatingMode::Hybrid)
        .map(|(_, cap)| cap.resp[92..92 + 1088].to_vec())
    {
        c.put("pq_kem_dsa", "decaps-real-ct", &cat(&[&[1], &ct]));
    }
    let sig = a
        .mldsa
        .sign(b"hello", dybervpn_protocol::mldsa_context::HANDSHAKE_INIT)
        .unwrap();
    c.put(
        "pq_kem_dsa",
        "verify-real-sig",
        &cat(&[&[2], sig.as_bytes(), b"hello"]),
    );
    c.put(
        "pq_kem_dsa",
        "verify-real-pk",
        &cat(&[&[3], &a.mldsa_public(), b"fixed message"]),
    );
    c.put(
        "pq_kem_dsa",
        "broker-auth",
        &cat(&[
            &[4, 0, 0],
            &[7u8; 32],
            &identity(CONNECTOR).public_bytes(),
            &chunk(b"intranet"),
            &chunk(b"192.168.1.0/24"),
            &chunk(&identity(CONNECTOR).mldsa_public()),
            sig.as_bytes(),
        ]),
    );
    c.put("pq_kem_dsa", "secret-key", &cat(&[&[5], &a.mldsa_secret()]));

    // ── daemon ───────────────────────────────────────────────────────────
    for &mode in &MODES {
        let m = mode_bits(mode);
        let n = mode_name(mode);
        let to_server = inner(0, 0, b"\x08\x00\xf7\xff\x00\x01\x00\x01");
        let to_c = inner(0, 2, b"\x08\x00\xf7\xff\x00\x01\x00\x01");
        let https = inner(
            0,
            2,
            &[
                0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
            ],
        );
        let spoofed = inner(0x20, 0, &cat(&[&[10, 0, 0, 3], &[0u8; 8]]));
        c.put(
            "daemon_udp",
            &format!("{}-forward", n),
            &cat(&[
                &[m | 0x38],
                &[0],
                &to_server,
                &[0],
                &[0],
                &to_c,
                &[0],
                &[1],
                &to_c,
                &[0],
                &[6],
                &[7],
            ]),
        );
        c.put(
            "daemon_udp",
            &format!("{}-policy", n),
            &cat(&[
                &[m | 0x3C],
                &[0],
                &https,
                &[0],
                &[1],
                &https,
                &[0],
                &[0],
                &to_c,
                &[0],
            ]),
        );
        c.put(
            "daemon_udp",
            &format!("{}-roam", n),
            &cat(&[
                &[m | 0x10],
                &[9, 0],
                &[0],
                &to_server,
                &[0],
                &[5, 1, 3],
                &[3, 1, 0],
                &[9, 0],
                &[0],
                &spoofed,
                &[0],
            ]),
        );
        c.put(
            "daemon_udp",
            &format!("{}-cold", n),
            &cat(&[
                &[m | 0x08],
                &[7],
                &[3, 0, 0],
                &[2, 2, 1],
                &chunk(&[1, 0, 0, 0]),
            ]),
        );
    }

    // ── Broker data plane ────────────────────────────────────────────────
    for &mode in &MODES {
        let m = mode_bits(mode);
        let n = mode_name(mode);
        let to_conn = inner(
            0,
            0,
            &[
                0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
            ],
        );
        let to_c = inner(0, 2, b"\x08\x00\xf7\xff\x00\x01\x00\x01");
        let to_a = inner(0, 1, b"\x08\x00\xf7\xff\x00\x01\x00\x01");
        let back = inner(
            0,
            1,
            &[
                0x01, 0xbb, 0x30, 0x39, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0,
            ],
        );
        c.put(
            "broker_datagram",
            &format!("{}-clients", n),
            &cat(&[
                &[m | 0x30],
                &[1],
                &to_a,
                &[0],
                &[0],
                &to_c,
                &[0],
                &[10, 0],
                &[0],
                &to_c,
                &[0],
                &[8],
            ]),
        );
        c.put(
            "broker_datagram",
            &format!("{}-connector", n),
            &cat(&[
                &[m | 0x78],
                &[0],
                &to_conn,
                &[0],
                &[2],
                &back,
                &[0],
                &[7, 0, 3],
                &[8],
            ]),
        );
        c.put(
            "broker_datagram",
            &format!("{}-policy", n),
            &cat(&[
                &[m | 0x7C],
                &[0],
                &to_conn,
                &[0],
                &[0],
                &to_c,
                &[0],
                &[1],
                &to_a,
                &[0],
            ]),
        );
        c.put(
            "broker_datagram",
            &format!("{}-strangers", n),
            &cat(&[
                &[m],
                &[6, 3, 1],
                &chunk(&[1, 0, 0, 0]),
                &[3, 1, 0],
                &[5, 1, 0],
            ]),
        );
    }

    // ── control plane (protocol v2) ──────────────────────────────────────
    // `@NONCE@` makes the broker_control harness ask for a challenge first;
    // `@SIG@` becomes the connector's signature over its Register line.
    let conn = identity(CONNECTOR);
    let reg = format!(
        r#"{{"type":"Register","public_key":"{}","mldsa_signature":"@SIG@","advertised_routes":["192.168.1.0/24","10.0.0.0/8"],"service_name":"intranet","timestamp":@TS@,"nonce":"@NONCE@"}}"#,
        conn.public_b64()
    );
    let reg_nopq = format!(
        r#"{{"type":"Register","public_key":"{}","advertised_routes":["172.16.5.0/24"],"service_name":"legacy-app","timestamp":@TS@,"nonce":"@NONCE@"}}"#,
        identity(CONNECTOR_NO_PQ).public_b64()
    );
    // What a DyberVPN 0.3 connector sends first: no Hello, no nonce.
    let reg_v1 = format!(
        r#"{{"type":"Register","public_key":"{}","mldsa_signature":"AAAA","advertised_routes":["192.168.1.0/24"],"service_name":"intranet","timestamp":@TS@}}"#,
        conn.public_b64()
    );
    let hello = r#"{"type":"Hello","protocol_version":2}"#;
    let hb = r#"{"type":"Heartbeat","timestamp":@TS@}"#;
    let bye = r#"{"type":"Disconnect","reason":"maintenance"}"#;
    for (i, sel) in [0u8, 1, 2].iter().enumerate() {
        let n = mode_name(MODES[i]);
        let sel = *sel as char;
        c.put(
            "broker_control",
            &format!("{}-register", n),
            format!("{}{}\n{}\n{}\n", sel, reg, hb, bye).as_bytes(),
        );
        c.put(
            "broker_control",
            &format!("{}-register-replay", n),
            format!("{}{}\n{}\n{}\n{}\n", sel, reg, hb, hello, reg).as_bytes(),
        );
        c.put(
            "broker_control",
            &format!("{}-register-nopq", n),
            format!("{}{}\n{}\n", sel, reg_nopq, hb).as_bytes(),
        );
    }
    c.put(
        "broker_control",
        "v1-register",
        format!("\x02{}\n", reg_v1).as_bytes(),
    );
    c.put(
        "broker_control",
        "hello-only",
        format!("\x01{}\n", hello).as_bytes(),
    );
    c.put(
        "broker_control",
        "hello-wrong-version",
        b"\x00{\"type\":\"Hello\",\"protocol_version\":1}\n",
    );
    c.put(
        "broker_control",
        "heartbeat-first",
        format!("\x00{}\n", hb).as_bytes(),
    );
    c.put(
        "broker_control",
        "garbage",
        b"\x01{\"type\":\"Register\",\"public_key\":1}\n",
    );

    let challenge = format!(
        r#"{{"type":"Challenge","protocol_version":2,"nonce":"{}"}}"#,
        b64(&[7u8; 32])
    );
    let lines = [
        r#"{"type":"RegisterAck","success":true}"#.to_string(),
        r#"{"type":"RegisterAck","success":false,"error":"connector not authorized"}"#.to_string(),
        r#"{"type":"Heartbeat","timestamp":1767225600}"#.to_string(),
        r#"{"type":"HeartbeatAck","timestamp":1767225600}"#.to_string(),
        r#"{"type":"Disconnect","reason":"registration no longer active"}"#.to_string(),
        reg.replace("@TS@", "1767225600")
            .replace("@SIG@", "AAAA")
            .replace("@NONCE@", &b64(&[7u8; 32])),
        hello.to_string(),
        challenge.clone(),
        reg_v1.replace("@TS@", "1767225600"),
    ];
    for (i, l) in lines.iter().enumerate() {
        c.put("control_message", &format!("msg{}", i), l.as_bytes());
    }
    c.put("control_message", "all", lines.join("\n").as_bytes());
    c.put(
        "connector_control",
        "register-ok",
        format!(
            "\x03{}\n{}\n{}\n{}\n",
            challenge, lines[0], lines[2], lines[3]
        )
        .as_bytes(),
    );
    c.put(
        "connector_control",
        "register-rejected",
        format!("\x01{}\n{}\n", challenge, lines[1]).as_bytes(),
    );
    c.put(
        "connector_control",
        "hello-refused",
        b"\x01{\"type\":\"RegisterAck\",\"success\":false,\"error\":\"control protocol version mismatch\"}\n",
    );
    c.put(
        "connector_control",
        "challenge-wrong-version",
        format!(
            "\x03{}\n",
            challenge.replace("\"protocol_version\":2", "\"protocol_version\":3")
        )
        .as_bytes(),
    );
    // A 0.3 Broker cannot parse Hello and closes the connection.
    c.put("connector_control", "v1-broker", b"\x01");
    c.put(
        "connector_control",
        "poll",
        format!("\x04{}\n\n{}\n{}\n", lines[2], lines[3], lines[4]).as_bytes(),
    );

    // ── enrollment ───────────────────────────────────────────────────────
    let token = "fuzz-enrollment-token-0123456789";
    let cc = identity(CLIENT_C);
    // `legacy_pq`: also send the static ML-KEM key a DyberVPN 0.3 client
    // sends, which the server ignores.
    let enroll = |legacy_pq: bool, dsa: bool, name: &str, key: &str| {
        let mut j = format!(r#"{{"name":"{}","public_key":"{}""#, name, key);
        if legacy_pq {
            j += &format!(r#","pq_public_key":"{}""#, b64(&cc.mlkem_public));
        }
        if dsa {
            j += &format!(r#","mldsa_public_key":"{}""#, b64(&cc.mldsa_public()));
        }
        j + "}"
    };
    let ck = cc.public_b64();
    c.put(
        "enrollment_request",
        "health",
        &cat(&[&[0], &http("GET /health", None, None)]),
    );
    c.put(
        "enrollment_request",
        "status",
        &cat(&[&[0], &http("GET /status", Some(token), None)]),
    );
    c.put(
        "enrollment_request",
        "classic",
        &cat(&[
            &[0],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(false, false, "bob-laptop", &ck)),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "hybrid",
        &cat(&[
            &[1],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(false, false, "bob-laptop", &ck)),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "hybrid-v0.3-client",
        &cat(&[
            &[1],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(true, false, "bob-laptop", &ck)),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "pqonly-comment-key",
        &cat(&[
            &[2],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(false, true, "bob.laptop", &ck)),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "pqonly-configured-key",
        &cat(&[
            &[6],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(false, true, "bob_2", &ck)),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "revoked",
        &cat(&[
            &[3],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(
                    false,
                    false,
                    "mallory",
                    &identity(STRANGER).public_b64(),
                )),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "duplicate",
        &cat(&[
            &[0x08],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(
                    false,
                    false,
                    "alice",
                    &identity(CLIENT_A).public_b64(),
                )),
            ),
        ]),
    );
    c.put(
        "enrollment_request",
        "bad-token",
        &cat(&[&[0], &http("POST /enroll", Some("wrong"), Some("{}"))]),
    );
    c.put(
        "enrollment_request",
        "injection",
        &cat(&[
            &[0],
            &http(
                "POST /enroll",
                Some(token),
                Some(&enroll(false, false, "x\\\"\\n[[peer]]", &ck)),
            ),
        ]),
    );

    // ── configs ──────────────────────────────────────────────────────────
    for &mode in &MODES {
        let n = mode_name(mode);
        c.put(
            "config_toml",
            &format!("daemon-{}", n),
            daemon_toml(mode, "").as_bytes(),
        );
        c.put(
            "broker_config",
            &format!("broker-{}", n),
            broker_toml(mode).as_bytes(),
        );
    }
    // DyberVPN 0.3 configs carried static ML-KEM keys; they still load (the
    // keys are ignored).
    let s = identity(SERVER);
    let legacy = |text: String| {
        text.replacen(
            "\nlisten_port",
            &format!(
                "\npq_private_key = \"{}\"\nlisten_port",
                b64(&s.mlkem_secret)
            ),
            1,
        )
        .replace(
            "\nallowed_ips",
            &format!(
                "\npq_public_key = \"{}\"\nallowed_ips",
                b64(&s.mlkem_public)
            ),
        )
    };
    c.put(
        "config_toml",
        "daemon-hybrid-v0.3",
        legacy(daemon_toml(OperatingMode::Hybrid, "")).as_bytes(),
    );
    c.put(
        "broker_config",
        "broker-hybrid-v0.3",
        broker_toml(OperatingMode::Hybrid)
            .replacen(
                "\nmax_clients",
                &format!(
                    "\npq_private_key = \"{}\"\nmax_clients",
                    b64(&s.mlkem_secret)
                ),
                1,
            )
            .as_bytes(),
    );
    c.put(
        "config_toml",
        "daemon-enterprise",
        daemon_toml(
            OperatingMode::Hybrid,
            "\n[security]\ncrl_path = \"/nonexistent/crl.json\"\nkey_max_age_hours = 720\n\n[access_control]\nenabled = true\ndefault_action = \"deny\"\n\n[[access_control.role]]\nname = \"eng\"\npeers = [\"alice\"]\n\n[[access_control.role.rule]]\naction = \"allow\"\nnetwork = \"10.0.0.0/24\"\nports = \"443,8080-8090\"\nprotocol = \"tcp\"\n\n[audit]\nenabled = false\n\n[enrollment]\nenabled = true\ntoken = \"t\"\n",
        )
        .as_bytes(),
    );
    for dir in ["config", "test-configs", "deploy"] {
        let Ok(entries) = std::fs::read_dir(repo.join(dir)) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let data = std::fs::read(&p).unwrap();
            if name.ends_with(".toml") || name.ends_with(".toml.example") {
                c.put("config_toml", &format!("{}-{}", dir, name), &data);
            } else if name.ends_with(".json") {
                c.put(
                    "revocation_file",
                    &format!("{}-{}", dir, name),
                    &cat(&[&data, &[0], b"{}", &[0], &[24]]),
                );
            }
        }
    }

    // ── policy, packets, CRL ─────────────────────────────────────────────
    let tcp443 = ipv4_packet(
        CLIENT_A_IP,
        CLIENT_C_IP,
        6,
        &[
            0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ],
    );
    let udp53 = ipv4_packet(
        CLIENT_C_IP,
        SERVER_IP,
        17,
        &[0x30, 0x39, 0x00, 0x35, 0, 8, 0, 0],
    );
    let icmp = ipv4_packet(CLIENT_A_IP, SERVER_IP, 1, &[8, 0, 0xf7, 0xff, 0, 1, 0, 1]);
    let v6 = |next: u8, body: &[u8]| {
        ipv6_packet(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            next,
            body,
        )
    };
    let v6_tcp = v6(6, &[0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1]);
    // hop-by-hop, routing, fragment (first), destination options, then UDP
    let v6_chain = v6(
        0,
        &cat(&[
            &[43, 0, 1, 4, 0, 0, 0, 0],
            &[44, 0, 0, 0, 0, 0, 0, 0],
            &[60, 0, 0, 0, 0, 0, 0, 1],
            &[17, 0, 1, 4, 0, 0, 0, 0],
            &[0x30, 0x39, 0x00, 0x35, 0, 8, 0, 0],
        ]),
    );
    let v6_frag = v6(44, &[6, 0, 0, 0x08, 0, 0, 0, 2, 1, 2, 3, 4]);
    let v4_frag = {
        let mut p = tcp443.clone();
        p[6] = 0x00;
        p[7] = 0x10;
        p
    };
    let v4_ah = ipv4_packet(
        CLIENT_A_IP,
        SERVER_IP,
        51,
        &cat(&[&[6, 1, 0, 0], &[0u8; 8], &[0x30, 0x39, 0x00, 0x16]]),
    );
    let packets = [
        ("tcp443", &tcp443),
        ("udp53", &udp53),
        ("icmp", &icmp),
        ("v6-tcp", &v6_tcp),
        ("v6-chain", &v6_chain),
        ("v6-frag", &v6_frag),
        ("v4-frag", &v4_frag),
        ("v4-ah", &v4_ah),
    ];
    for (name, p) in packets {
        c.put("ip_packet", name, p);
    }
    let all_packets: Vec<u8> = packets.iter().flat_map(|(_, p)| chunk(p)).collect();
    c.put(
        "policy_file",
        "roles",
        &cat(&[policy_roles_json().as_bytes(), &[0, 0], &all_packets]),
    );
    c.put(
        "policy_file",
        "roles-default-allow",
        &cat(&[policy_roles_json().as_bytes(), &[0, 1], &all_packets]),
    );
    c.put(
        "policy_file",
        "empty",
        &cat(&[b"[]", &[0, 0], &chunk(&tcp443)]),
    );
    c.put(
        "policy_file",
        "invalid",
        &cat(&[b"[{\"name\": 5}]", &[0, 0], &chunk(&tcp443)]),
    );

    let crl = |entries: &str| {
        format!(
            r#"{{"version":1,"updated_at":"2026-12-01T00:00:00Z","revoked_keys":[{}]}}"#,
            entries
        )
    };
    let entry = |id: usize, reason: &str, expires: Option<&str>, full: bool| {
        let k = identity(id).public_bytes();
        let mut e = format!(
            r#"{{"public_key_fingerprint":"{}","name":"n{}","revoked_at":"2026-12-01T00:00:00Z","reason":"{}","revoked_by":"admin""#,
            hex::encode(&k[..8]),
            id,
            reason
        );
        if full {
            e += &format!(r#","public_key_full":"{}""#, b64(&k));
        }
        if let Some(x) = expires {
            e += &format!(r#","expires_at":"{}""#, x);
        }
        e + "}"
    };
    let seen = format!(
        r#"{{"{}":1700000000,"{}":4000000000}}"#,
        hex::encode(identity(CLIENT_A).public_bytes()),
        hex::encode(identity(CLIENT_C).public_bytes())
    );
    let full_crl = crl(&[
        entry(CLIENT_A, "key_compromised", None, true),
        entry(CLIENT_C, "suspended", Some("2099-01-01T00:00:00Z"), false),
        entry(
            STRANGER,
            "suspended",
            Some("2000-01-01T00:00:00+00:00"),
            true,
        ),
    ]
    .join(","));
    c.put(
        "revocation_file",
        "full",
        &cat(&[
            full_crl.as_bytes(),
            &[0],
            seen.as_bytes(),
            &[0],
            &[
                24, 0x00, 4, b'b', b'o', b'b', 1, 0x12, 0x15, 0x02, 0x23, 0x04, 0x05,
            ],
        ]),
    );
    c.put(
        "revocation_file",
        "empty-ops",
        &cat(&[
            crl("").as_bytes(),
            &[0],
            b"{}",
            &[0],
            &[
                0, 0x10, 2, b'h', b'i', 6, 0x21, 3, 0, b'2', b'4', b'h', 0x02, 0x05,
            ],
        ]),
    );

    println!("wrote {} seed inputs to {}", c.count, c.root.display());
}

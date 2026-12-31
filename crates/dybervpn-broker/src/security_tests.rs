//! Regression tests for the broker security fixes (audit findings BRK-1 …
//! BRK-19). The data plane is driven synchronously through
//! [`Broker::process_datagram`] with real client/connector `Tunn`s on the
//! other side; the control plane is exercised over real TCP sockets.

use crate::broker::{Broker, Outgoing, CONNECTOR_POLICY_PREFIX, MSG_COOKIE_REPLY};
use crate::config::{AuthorizedClient, AuthorizedConnector, BrokerConfig};
use crate::peer::PeerRole;
use crate::state::{BrokerState, MAX_BOUND_IPS_PER_CLIENT};

use boringtun::noise::{
    HybridHandshakeState, MlDsaKeyPair, Tunn, TunnResult, HANDSHAKE_INIT_PQ,
    HANDSHAKE_INIT_PQ_AUTH, HANDSHAKE_INIT_PQ_AUTH_SZ, HANDSHAKE_INIT_PQ_SZ, HANDSHAKE_RESP_PQ,
    HANDSHAKE_RESP_PQ_AUTH, HANDSHAKE_RESP_PQ_AUTH_SZ, HANDSHAKE_RESP_PQ_SZ,
};
use dybervpn_protocol::{MlDsaPublicKey, OperatingMode};
use dybervpn_tunnel::audit::{AuditConfig, AuditLogger};
use dybervpn_tunnel::connector::ControlMessage;
use dybervpn_tunnel::policy::{PolicyConfig, PolicyEngine, RoleConfig, RuleConfig};
use dybervpn_tunnel::revocation::{RevocationEngine, RevocationReason, SecurityConfig};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

// ─── helpers ────────────────────────────────────────────────────────────────

fn keypair() -> (StaticSecret, PublicKey) {
    let s = StaticSecret::random_from_rng(rand_core::OsRng);
    let p = PublicKey::from(&s);
    (s, p)
}

fn ep(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), port)
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn base_config(secret: &StaticSecret, mode: OperatingMode) -> BrokerConfig {
    BrokerConfig {
        listen_udp: "127.0.0.1:0".parse().unwrap(),
        listen_control: "127.0.0.1:0".parse().unwrap(),
        private_key: secret.to_bytes(),
        mode,
        allow_all_traffic: true,
        ..BrokerConfig::default()
    }
}

fn client_entry(pk: [u8; 32]) -> AuthorizedClient {
    AuthorizedClient {
        public_key: pk,
        mldsa_public_key: None,
        allowed_ips: Vec::new(),
    }
}

fn connector_entry(pk: [u8; 32], routes: &[(IpAddr, u8)]) -> AuthorizedConnector {
    AuthorizedConnector {
        public_key: pk,
        mldsa_public_key: None,
        allowed_routes: routes.to_vec(),
    }
}

fn msg_type(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn peer_tunn(
    mode: OperatingMode,
    secret: StaticSecret,
    broker_public: PublicKey,
    mldsa: Option<(MlDsaKeyPair, MlDsaPublicKey)>,
) -> Tunn {
    match mode {
        OperatingMode::Classic => Tunn::new(secret, broker_public, None, None, 7, None),
        _ => {
            let mut hs = HybridHandshakeState::new(mode);
            if let Some((own, peer)) = mldsa {
                hs.mldsa_keypair = Some(own);
                hs.peer_mldsa_public_key = Some(peer);
            }
            Tunn::new_hybrid(secret, broker_public, None, None, 7, None, hs)
        }
    }
}

fn initiation(t: &mut Tunn, force: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    match t.format_handshake_initiation(&mut buf, force) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("expected a handshake initiation, got {:?}", other),
    }
}

/// Feed the broker's output addressed to `to` into `t`; returns everything
/// `t` wants to send back (and any decrypted plaintext).
fn deliver(t: &mut Tunn, pkts: &[Outgoing], to: SocketAddr) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut replies = Vec::new();
    let mut plain = Vec::new();
    let mut buf = vec![0u8; 65535];
    for (dst, p) in pkts {
        if *dst != to {
            continue;
        }
        match t.decapsulate(None, p, &mut buf) {
            TunnResult::WriteToNetwork(r) => {
                replies.push(r.to_vec());
                while let TunnResult::WriteToNetwork(q) = t.decapsulate(None, &[], &mut buf) {
                    replies.push(q.to_vec());
                }
            }
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                plain.push(p.to_vec())
            }
            _ => {}
        }
    }
    (replies, plain)
}

/// Run a full handshake from `from`; returns true if it completed.
fn connect(broker: &Broker, t: &mut Tunn, from: SocketAddr, force: bool) -> bool {
    let init = initiation(t, force);
    let out = broker.process_datagram(from, &init);
    if out.is_empty() {
        return false;
    }
    let (replies, _) = deliver(t, &out, from);
    if replies.is_empty() {
        return false;
    }
    for r in replies {
        // Keepalive confirming the session on the broker side.
        assert!(broker.process_datagram(from, &r).is_empty());
    }
    true
}

/// Minimal IPv4/UDP packet.
fn ipv4_udp(src: IpAddr, dst: IpAddr, dport: u16) -> Vec<u8> {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
        panic!("v4 only")
    };
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&s.octets());
    p[16..20].copy_from_slice(&d.octets());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

fn send_ip(broker: &Broker, t: &mut Tunn, from: SocketAddr, ip: &[u8]) -> Vec<Outgoing> {
    let mut buf = vec![0u8; 65535];
    match t.encapsulate(ip, &mut buf) {
        TunnResult::WriteToNetwork(d) => {
            let d = d.to_vec();
            broker.process_datagram(from, &d)
        }
        other => panic!("encapsulate failed: {:?}", other),
    }
}

fn policy(roles: Vec<RoleConfig>) -> PolicyEngine {
    PolicyEngine::new(&PolicyConfig {
        enabled: true,
        default_action: "deny".into(),
        policy_path: None,
        role: roles,
    })
}

fn role(name: &str, peers: &[&str], keys: &[[u8; 32]], action: &str, net: &str) -> RoleConfig {
    RoleConfig {
        name: name.into(),
        peers: peers.iter().map(|s| s.to_string()).collect(),
        peer_keys: keys.iter().map(dybervpn_protocol::b64::encode).collect(),
        rule: vec![RuleConfig {
            action: action.into(),
            network: net.into(),
            ports: None,
            protocol: "any".into(),
            description: None,
        }],
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn register_msg(pk: [u8; 32], routes: &[&str], name: &str) -> ControlMessage {
    ControlMessage::Register {
        public_key: dybervpn_protocol::b64::encode(pk),
        pq_public_key: None,
        mldsa_signature: None,
        advertised_routes: routes.iter().map(|s| s.to_string()).collect(),
        service_name: name.into(),
        timestamp: now_secs(),
    }
}

async fn spawn_control(state: Arc<BrokerState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = crate::control::run_control_plane(state, listener).await;
    });
    addr
}

struct Ctl {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Ctl {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        Self {
            reader: BufReader::new(r),
            writer: w,
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await
    }

    async fn send(&mut self, msg: &ControlMessage) {
        let mut json = serde_json::to_vec(msg).unwrap();
        json.push(b'\n');
        self.send_raw(&json).await.unwrap();
    }

    /// Next message, or None on EOF / timeout.
    async fn recv(&mut self) -> Option<ControlMessage> {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => Some(serde_json::from_str(line.trim()).unwrap()),
            _ => None,
        }
    }

    /// True if the broker closed the connection (EOF) within `wait`.
    async fn closed_within(&mut self, wait: Duration) -> bool {
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(wait, self.reader.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => continue, // drain e.g. a RegisterAck / Disconnect
                Err(_) => return false,
            }
        }
    }

    async fn register(&mut self, pk: [u8; 32], routes: &[&str], name: &str) -> (bool, String) {
        self.send(&register_msg(pk, routes, name)).await;
        match self.recv().await {
            Some(ControlMessage::RegisterAck { success, error }) => {
                (success, error.unwrap_or_default())
            }
            other => panic!("expected RegisterAck, got {:?}", other),
        }
    }
}

// ─── BRK-10: per-mode handshake routing ─────────────────────────────────────

/// A hybrid client completes a type-5/6 handshake through the unknown-endpoint
/// path and can then send authenticated data.
#[tokio::test]
async fn brk10_hybrid_client_handshake_via_unknown_endpoint() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let ck = cp.to_bytes();
    let mut cfg = base_config(&bs, OperatingMode::Hybrid);
    cfg.authorized_clients = vec![ck];
    let broker = Broker::new(cfg).await.unwrap();

    let mut client = peer_tunn(OperatingMode::Hybrid, cs, bp, None);
    let init = initiation(&mut client, false);
    assert_eq!(msg_type(&init), HANDSHAKE_INIT_PQ);
    assert_eq!(init.len(), HANDSHAKE_INIT_PQ_SZ);

    let from = ep(1, 40001);
    let out = broker.process_datagram(from, &init);
    assert_eq!(out.len(), 1, "exactly one PQ handshake response");
    assert_eq!(out[0].0, from);
    assert_eq!(msg_type(&out[0].1), HANDSHAKE_RESP_PQ);
    assert_eq!(out[0].1.len(), HANDSHAKE_RESP_PQ_SZ);

    let (replies, _) = deliver(&mut client, &out, from);
    assert_eq!(replies.len(), 1, "client completes and sends a keepalive");
    assert!(broker.process_datagram(from, &replies[0]).is_empty());

    assert_eq!(broker.peer_role(&ck), Some(PeerRole::Client));
    assert_eq!(broker.peer_endpoint(&ck), Some(from));

    // Authenticated data from the client is accepted on the hybrid session.
    let before = broker.state().peers.get(&ck).unwrap().rx_bytes;
    send_ip(
        &broker,
        &mut client,
        from,
        &ipv4_udp(v4(10, 200, 0, 2), v4(10, 1, 0, 1), 53),
    );
    assert!(broker.state().peers.get(&ck).unwrap().rx_bytes > before);
}

/// A hybrid broker never feeds a classic type-1 init to a tunnel (no silent
/// PQ downgrade), and a classic broker rejects PQ inits.
#[tokio::test]
async fn brk10_mode_mismatched_inits_rejected() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let ck = cp.to_bytes();

    // Hybrid broker, classic client.
    let mut cfg = base_config(&bs, OperatingMode::Hybrid);
    cfg.authorized_clients = vec![ck];
    let hybrid = Broker::new(cfg).await.unwrap();
    let mut classic_client = peer_tunn(OperatingMode::Classic, cs.clone(), bp, None);
    let init = initiation(&mut classic_client, false);
    assert_eq!(msg_type(&init), 1);
    assert!(hybrid.process_datagram(ep(2, 1), &init).is_empty());
    assert_eq!(hybrid.peer_count(), 0, "type-1 init must not create a peer");

    // Same client key, hybrid init: accepted (the key itself is fine).
    let mut hybrid_client = peer_tunn(OperatingMode::Hybrid, cs.clone(), bp, None);
    assert!(connect(&hybrid, &mut hybrid_client, ep(2, 2), false));

    // A type-1 init for the now-existing peer is still dropped and does not
    // touch the live session.
    let mut classic_again = peer_tunn(OperatingMode::Classic, cs.clone(), bp, None);
    let init = initiation(&mut classic_again, false);
    assert!(hybrid.process_datagram(ep(2, 3), &init).is_empty());
    assert_eq!(hybrid.peer_endpoint(&ck), Some(ep(2, 2)));

    // Classic broker, hybrid client.
    let (bs2, bp2) = keypair();
    let mut cfg = base_config(&bs2, OperatingMode::Classic);
    cfg.authorized_clients = vec![ck];
    let classic = Broker::new(cfg).await.unwrap();
    let mut hybrid_client = peer_tunn(OperatingMode::Hybrid, cs, bp2, None);
    let init = initiation(&mut hybrid_client, false);
    assert_eq!(msg_type(&init), HANDSHAKE_INIT_PQ);
    assert!(classic.process_datagram(ep(3, 1), &init).is_empty());
    assert_eq!(classic.peer_count(), 0);
}

/// pq-only: a client with a configured ML-DSA key completes a type-7/8
/// handshake; a client without one is refused.
#[tokio::test]
async fn brk10_pq_only_client_handshake() {
    let (bs, bp) = keypair();
    let broker_mldsa = MlDsaKeyPair::generate().unwrap();
    let client_mldsa = MlDsaKeyPair::generate().unwrap();
    let (cs, cp) = keypair();
    let ck = cp.to_bytes();
    let (os, op) = keypair(); // authorized, but no ML-DSA key configured

    let mut cfg = base_config(&bs, OperatingMode::PqOnly);
    cfg.mldsa_private_key = Some(broker_mldsa.secret_key.as_bytes().to_vec());
    cfg.authorized_client_entries = vec![
        AuthorizedClient {
            public_key: ck,
            mldsa_public_key: Some(client_mldsa.public_key.as_bytes().to_vec()),
            allowed_ips: Vec::new(),
        },
        client_entry(op.to_bytes()),
    ];
    let broker = Broker::new(cfg).await.unwrap();

    let mut client = peer_tunn(
        OperatingMode::PqOnly,
        cs,
        bp,
        Some((client_mldsa, broker_mldsa.public_key.clone())),
    );
    let init = initiation(&mut client, false);
    assert_eq!(msg_type(&init), HANDSHAKE_INIT_PQ_AUTH);
    assert_eq!(init.len(), HANDSHAKE_INIT_PQ_AUTH_SZ);

    let from = ep(4, 1);
    let out = broker.process_datagram(from, &init);
    assert_eq!(out.len(), 1);
    assert_eq!(msg_type(&out[0].1), HANDSHAKE_RESP_PQ_AUTH);
    assert_eq!(out[0].1.len(), HANDSHAKE_RESP_PQ_AUTH_SZ);
    let (replies, _) = deliver(&mut client, &out, from);
    assert_eq!(
        replies.len(),
        1,
        "broker's ML-DSA signature verified by client"
    );
    assert_eq!(broker.peer_role(&ck), Some(PeerRole::Client));

    // The other client has no ML-DSA key on file → refused.
    let other_mldsa = MlDsaKeyPair::generate().unwrap();
    let mut other = peer_tunn(
        OperatingMode::PqOnly,
        os,
        bp,
        Some((other_mldsa, broker_mldsa.public_key.clone())),
    );
    assert!(!connect(&broker, &mut other, ep(4, 2), false));
    assert_eq!(broker.peer_role(&op.to_bytes()), None);
}

// ─── BRK-6: MAC1 / cookie before DH ────────────────────────────────────────

#[tokio::test]
async fn brk6_mac1_checked_and_cookie_under_load() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.authorized_clients = vec![cp.to_bytes()];
    let broker = Broker::new(cfg).await.unwrap();

    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    let init = initiation(&mut client, false);

    // Corrupted MAC1 → dropped, nothing learned or created.
    let mut bad = init.clone();
    bad[116] ^= 0xFF;
    assert!(broker.process_datagram(ep(5, 1), &bad).is_empty());
    assert_eq!(broker.peer_count(), 0);

    // Valid init → accepted.
    let first = broker.process_datagram(ep(5, 1), &init);
    assert_eq!(first.len(), 1);
    assert_eq!(msg_type(&first[0].1), 2);

    // Flood replays: once the shared limiter is over its budget it answers
    // with a cookie reply instead of doing DH.
    let mut saw_cookie = false;
    for _ in 0..400 {
        let out = broker.process_datagram(ep(5, 1), &init);
        if let Some((dst, p)) = out.first() {
            if msg_type(p) == MSG_COOKIE_REPLY && p.len() == 64 && *dst == ep(5, 1) {
                saw_cookie = true;
                break;
            }
        }
    }
    assert!(saw_cookie, "rate limiter must demand cookies under load");
    // The replays never replaced or moved the live session.
    assert_eq!(broker.peer_count(), 1);
    assert_eq!(broker.peer_endpoint(&cp.to_bytes()), Some(ep(5, 1)));
}

// ─── BRK-7: replay can't knock a live session offline ──────────────────────

#[tokio::test]
async fn brk7_replayed_init_does_not_replace_session() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let ck = cp.to_bytes();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.authorized_clients = vec![ck];
    let broker = Broker::new(cfg).await.unwrap();

    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    let home = ep(6, 1);
    let attacker = ep(66, 6666);

    let init = initiation(&mut client, false);
    let out = broker.process_datagram(home, &init);
    let (replies, _) = deliver(&mut client, &out, home);
    for r in &replies {
        broker.process_datagram(home, r);
    }
    assert_eq!(broker.peer_endpoint(&ck), Some(home));

    // Attacker replays the captured init from another address.
    assert!(broker.process_datagram(attacker, &init).is_empty());
    assert_eq!(
        broker.peer_endpoint(&ck),
        Some(home),
        "endpoint not hijacked"
    );
    assert!(!broker.state().endpoint_map.contains_key(&attacker));

    // Data from the attacker's address is not attributed to anyone.
    let mut buf = vec![0u8; 2048];
    let data = match client.encapsulate(&ipv4_udp(v4(10, 200, 0, 2), v4(10, 1, 0, 1), 53), &mut buf)
    {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("{:?}", other),
    };
    assert!(broker.process_datagram(attacker, &data).is_empty());
    assert_eq!(broker.peer_endpoint(&ck), Some(home));

    // The original session is intact: the same data from home decrypts.
    let before = broker.state().peers.get(&ck).unwrap().rx_bytes;
    broker.process_datagram(home, &data);
    assert!(broker.state().peers.get(&ck).unwrap().rx_bytes > before);

    // Legitimate roaming: a *fresh* handshake from a new address moves the
    // endpoint and removes the stale mapping.
    let roam = ep(6, 2);
    assert!(connect(&broker, &mut client, roam, true));
    assert_eq!(broker.peer_endpoint(&ck), Some(roam));
    assert!(broker.state().endpoint_map.contains_key(&roam));
    assert!(!broker.state().endpoint_map.contains_key(&home));
    assert_eq!(broker.peer_count(), 1);
}

// ─── BRK-1: fail-closed defaults and separate limits ───────────────────────

#[tokio::test]
async fn brk1_broker_fails_closed() {
    let (bs, _) = keypair();

    // No client allowlist and no explicit opt-out → construction fails.
    let cfg = base_config(&bs, OperatingMode::Classic);
    assert!(Broker::new(cfg.clone()).await.is_err());

    // Explicit opt-out → ok.
    let ok = BrokerConfig {
        allow_any_client: true,
        ..cfg.clone()
    };
    Broker::new(ok).await.unwrap();

    // No policy engine and no allow_all_traffic → run() refuses to start.
    let no_policy = BrokerConfig {
        allow_any_client: true,
        allow_all_traffic: false,
        ..cfg.clone()
    };
    let broker = Broker::new(no_policy).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), broker.run()).await;
    assert!(matches!(res, Ok(Err(_))), "run must fail closed");

    // With an enabled policy engine it starts (and keeps running).
    let mut broker = Broker::new(BrokerConfig {
        allow_any_client: true,
        allow_all_traffic: false,
        ..cfg
    })
    .await
    .unwrap();
    broker.set_policy(policy(Vec::new()));
    let res = tokio::time::timeout(Duration::from_millis(200), broker.run()).await;
    assert!(res.is_err(), "run should still be running");
}

/// Without a policy engine and without `allow_all_traffic`, data is dropped
/// even if `run()`'s startup check was bypassed.
#[tokio::test]
async fn brk1_data_plane_fails_closed_without_policy() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let (_ks, kp) = keypair();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_all_traffic = false;
    cfg.authorized_clients = vec![cp.to_bytes()];
    let broker = Broker::new(cfg).await.unwrap();
    // A connector route so the packet would otherwise be routable.
    broker
        .state()
        .registry
        .register(kp.to_bytes(), &[(v4(10, 1, 0, 0), 16)]);

    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    let from = ep(7, 1);
    assert!(connect(&broker, &mut client, from, false));
    let out = send_ip(
        &broker,
        &mut client,
        from,
        &ipv4_udp(v4(10, 200, 0, 2), v4(10, 1, 0, 1), 53),
    );
    assert!(out.is_empty());
    assert!(broker.state().client_ip_map.is_empty());
}

#[tokio::test]
async fn brk1_clients_and_connectors_have_separate_limits() {
    let (bs, bp) = keypair();
    let (c1s, c1p) = keypair();
    let (c2s, c2p) = keypair();
    let (_k1s, k1p) = keypair();
    let (_k2s, k2p) = keypair();

    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.max_clients = 1;
    cfg.max_connectors = 1;
    cfg.authorized_clients = vec![c1p.to_bytes(), c2p.to_bytes()];
    cfg.authorized_connectors = vec![
        connector_entry(k1p.to_bytes(), &[(v4(10, 1, 0, 0), 16)]),
        connector_entry(k2p.to_bytes(), &[(v4(10, 2, 0, 0), 16)]),
    ];
    let broker = Broker::new(cfg).await.unwrap();
    let ctl_addr = spawn_control(Arc::clone(broker.state())).await;

    let mut k1 = Ctl::connect(ctl_addr).await;
    assert!(
        k1.register(k1p.to_bytes(), &["10.1.0.0/16"], "svc1")
            .await
            .0
    );

    // The connector does not consume the single client slot.
    let mut c1 = peer_tunn(OperatingMode::Classic, c1s, bp, None);
    assert!(connect(&broker, &mut c1, ep(8, 1), false));
    // But a second client is refused.
    let mut c2 = peer_tunn(OperatingMode::Classic, c2s, bp, None);
    assert!(!connect(&broker, &mut c2, ep(8, 2), false));
    // And a second connector is refused by the connector limit.
    let mut k2 = Ctl::connect(ctl_addr).await;
    let (ok, err) = k2.register(k2p.to_bytes(), &["10.2.0.0/16"], "svc2").await;
    assert!(!ok);
    assert!(err.contains("connector capacity"), "{}", err);
    assert_eq!(broker.client_count(), 1);
    assert_eq!(broker.connector_count(), 1);
}

// ─── BRK-2: registration ownership ─────────────────────────────────────────

#[tokio::test]
async fn brk2_registration_owned_by_connection() {
    let (bs, _) = keypair();
    let (_ks, kp) = keypair();
    let (_k2s, k2p) = keypair();
    let k = kp.to_bytes();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_any_client = true;
    cfg.authorized_connectors = vec![
        connector_entry(k, &[(v4(10, 1, 0, 0), 16)]),
        connector_entry(k2p.to_bytes(), &[(v4(10, 2, 0, 0), 16)]),
    ];
    let broker = Broker::new(cfg).await.unwrap();
    let state = Arc::clone(broker.state());
    let ctl_addr = spawn_control(Arc::clone(&state)).await;

    // Victim registers.
    let mut victim = Ctl::connect(ctl_addr).await;
    assert!(victim.register(k, &["10.1.0.0/16"], "victim").await.0);

    // Attacker knows the public key and tries to register as the victim.
    let mut attacker = Ctl::connect(ctl_addr).await;
    let (ok, err) = attacker.register(k, &["10.1.5.0/24"], "evil").await;
    assert!(!ok);
    assert!(err.contains("another live control connection"), "{}", err);
    // ...and disconnects, hoping to unregister the victim.
    drop(attacker);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(broker.peer_role(&k), Some(PeerRole::Connector));
    assert_eq!(state.registry.lookup(v4(10, 1, 9, 9)), Some(k));
    assert_eq!(
        state.peers.get(&k).unwrap().service_name.as_deref(),
        Some("victim")
    );

    // The owner may re-register (update) on its own connection...
    assert!(victim.register(k, &["10.1.7.0/24"], "victim").await.0);
    assert_eq!(state.registry.lookup(v4(10, 1, 9, 9)), None);
    assert_eq!(state.registry.lookup(v4(10, 1, 7, 7)), Some(k));
    // ...but not switch to a different key on the same connection.
    let (ok, err) = victim.register(k2p.to_bytes(), &["10.2.0.0/16"], "x").await;
    assert!(!ok);
    assert!(err.contains("different key"), "{}", err);
    assert_eq!(broker.peer_role(&k2p.to_bytes()), None);

    // Heartbeats still work on the owning connection.
    victim
        .send(&ControlMessage::Heartbeat {
            timestamp: now_secs(),
        })
        .await;
    assert!(matches!(
        victim.recv().await,
        Some(ControlMessage::HeartbeatAck { .. })
    ));

    // Owner disconnects → cleaned up.
    drop(victim);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(broker.peer_role(&k), None);
    assert_eq!(state.registry.route_count(), 0);
}

// ─── BRK-5: control-plane hardening ────────────────────────────────────────

#[tokio::test]
async fn brk5_control_plane_limits() {
    let (bs, _) = keypair();
    let (_ks, kp) = keypair();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_any_client = true;
    cfg.authorized_connectors = vec![connector_entry(kp.to_bytes(), &[(v4(10, 1, 0, 0), 16)])];
    let broker = Broker::new(cfg).await.unwrap();
    let ctl_addr = spawn_control(Arc::clone(broker.state())).await;

    // First message must be Register.
    let mut c = Ctl::connect(ctl_addr).await;
    c.send(&ControlMessage::Heartbeat {
        timestamp: now_secs(),
    })
    .await;
    assert!(c.closed_within(Duration::from_secs(2)).await);

    // Oversized line (no newline) → closed without buffering it all.
    let mut c = Ctl::connect(ctl_addr).await;
    let big = vec![b'x'; crate::control::MAX_CONTROL_LINE_BYTES + 4096];
    let _ = c.send_raw(&big).await;
    assert!(c.closed_within(Duration::from_secs(2)).await);

    // A failed registration closes an unregistered connection.
    let mut c = Ctl::connect(ctl_addr).await;
    let (ok, err) = c
        .register(kp.to_bytes(), &["10.1.0.0/16"], "bad name!")
        .await;
    assert!(!ok);
    assert!(err.contains("service_name"), "{}", err);
    assert!(c.closed_within(Duration::from_secs(2)).await);

    // Per-IP connection cap (let the closed connections release their
    // permits first).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = Vec::new();
    for _ in 0..crate::control::MAX_CONTROL_CONNECTIONS_PER_IP {
        held.push(Ctl::connect(ctl_addr).await);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut extra = Ctl::connect(ctl_addr).await;
    assert!(
        extra.closed_within(Duration::from_secs(2)).await,
        "connection over the per-IP cap must be dropped"
    );
    assert!(
        !held[0].closed_within(Duration::from_millis(100)).await,
        "admitted connections stay open (until the register deadline)"
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut again = Ctl::connect(ctl_addr).await;
    assert!(
        again
            .register(kp.to_bytes(), &["10.1.0.0/16"], "svc")
            .await
            .0
    );
}

// ─── BRK-9: connector UDP handshake keeps its role ─────────────────────────

#[tokio::test]
async fn brk9_connector_udp_handshake_keeps_role_and_routes() {
    let (bs, bp) = keypair();
    let (ks, kp) = keypair();
    let (_os, op) = keypair();
    let k = kp.to_bytes();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    // The connector key is deliberately NOT an authorized client.
    cfg.authorized_clients = vec![op.to_bytes()];
    cfg.authorized_connectors = vec![connector_entry(k, &[(v4(10, 1, 0, 0), 16)])];
    let broker = Broker::new(cfg).await.unwrap();
    let state = Arc::clone(broker.state());
    let ctl_addr = spawn_control(Arc::clone(&state)).await;

    let mut conn_tunn = peer_tunn(OperatingMode::Classic, ks, bp, None);
    let udp = ep(9, 1);

    // Before registering, the connector key is never admitted as a client.
    assert!(!connect(&broker, &mut conn_tunn, udp, false));
    assert_eq!(broker.peer_role(&k), None);

    let mut ctl = Ctl::connect(ctl_addr).await;
    assert!(ctl.register(k, &["10.1.0.0/16"], "db").await.0);

    assert!(connect(&broker, &mut conn_tunn, udp, true));
    assert_eq!(broker.peer_role(&k), Some(PeerRole::Connector));
    assert_eq!(broker.peer_endpoint(&k), Some(udp));
    assert_eq!(state.registry.lookup(v4(10, 1, 2, 3)), Some(k));
    let p = state.peers.get(&k).unwrap();
    assert_eq!(p.service_name.as_deref(), Some("db"));
    assert_eq!(p.advertised_routes, vec![(v4(10, 1, 0, 0), 16)]);
}

/// BRK-9: a connector's self-chosen service name can never select a client's
/// policy; it is only consulted (namespaced) after the connector's key.
#[tokio::test]
async fn brk9_connector_policy_identity() {
    let (bs, _) = keypair();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_any_client = true;
    let mut broker = Broker::new(cfg).await.unwrap();
    let conn_key = [0x42u8; 32];
    let other_key = [0x43u8; 32];
    let dst = v4(10, 5, 5, 5);
    let src = v4(10, 1, 0, 1);

    // A client named "alice" may reach 10.0.0.0/8.
    broker.set_policy(policy(vec![role(
        "alice",
        &["alice"],
        &[],
        "allow",
        "10.0.0.0/8",
    )]));
    assert!(
        !broker.policy_allows(
            &conn_key,
            PeerRole::Connector,
            Some("alice"),
            src,
            dst,
            Some(80),
            6
        ),
        "connector named 'alice' must not inherit the client's policy"
    );

    // The namespaced connector identity works when no key policy exists.
    let ns = format!("{}db", CONNECTOR_POLICY_PREFIX);
    broker.set_policy(policy(vec![role("db", &[&ns], &[], "allow", "10.0.0.0/8")]));
    assert!(broker.policy_allows(
        &conn_key,
        PeerRole::Connector,
        Some("db"),
        src,
        dst,
        Some(80),
        6
    ));

    // A key-based policy takes precedence over the self-chosen name.
    broker.set_policy(policy(vec![
        role("db", &[&ns], &[], "allow", "10.0.0.0/8"),
        role("pinned", &[], &[conn_key], "deny", "0.0.0.0/0"),
    ]));
    assert!(!broker.policy_allows(
        &conn_key,
        PeerRole::Connector,
        Some("db"),
        src,
        dst,
        Some(80),
        6
    ));
    // Another connector claiming the same name still gets the name policy
    // (names are not identities; operators should prefer peer_keys).
    assert!(broker.policy_allows(
        &other_key,
        PeerRole::Connector,
        Some("db"),
        src,
        dst,
        Some(80),
        6
    ));
    // Clients are identified by key only.
    assert!(!broker.policy_allows(
        &other_key,
        PeerRole::Client,
        Some("db"),
        src,
        dst,
        Some(80),
        6
    ));
}

// ─── BRK-4: source-IP binding ──────────────────────────────────────────────

#[tokio::test]
async fn brk4_source_binding_after_policy_and_connector_routes() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let (ks, kp) = keypair();
    let ck = cp.to_bytes();
    let k = kp.to_bytes();

    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_all_traffic = false;
    cfg.authorized_clients = vec![ck];
    cfg.authorized_connectors = vec![connector_entry(k, &[(v4(10, 1, 0, 0), 16)])];
    let mut broker = Broker::new(cfg).await.unwrap();
    broker.set_policy(policy(vec![
        role("client", &[], &[ck], "allow", "10.1.0.0/16"),
        role("connector", &[], &[k], "allow", "10.200.0.0/16"),
    ]));
    let state = Arc::clone(broker.state());
    let ctl_addr = spawn_control(Arc::clone(&state)).await;

    // Connector: register + UDP session.
    let mut ctl = Ctl::connect(ctl_addr).await;
    assert!(ctl.register(k, &["10.1.0.0/16"], "svc").await.0);
    let mut conn = peer_tunn(OperatingMode::Classic, ks, bp, None);
    let kep = ep(10, 1);
    assert!(connect(&broker, &mut conn, kep, false));

    // Client session.
    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    let cep = ep(10, 2);
    assert!(connect(&broker, &mut client, cep, false));
    let csrc = v4(10, 200, 0, 2);

    // Policy-denied packet: dropped and does NOT create a binding.
    let out = send_ip(
        &broker,
        &mut client,
        cep,
        &ipv4_udp(csrc, v4(10, 9, 9, 9), 80),
    );
    assert!(out.is_empty());
    assert!(
        state.client_ip_map.get(&csrc).is_none(),
        "no binding before policy"
    );

    // Allowed packet: forwarded to the connector and now bound.
    let pkt = ipv4_udp(csrc, v4(10, 1, 0, 5), 80);
    let out = send_ip(&broker, &mut client, cep, &pkt);
    let (_, plain) = deliver(&mut conn, &out, kep);
    assert_eq!(plain, vec![pkt]);
    assert_eq!(state.client_ip_map.get(&csrc).map(|e| *e.value()), Some(ck));

    // Connector reply from inside its routes reaches the client.
    let reply = ipv4_udp(v4(10, 1, 0, 5), csrc, 40000);
    let out = send_ip(&broker, &mut conn, kep, &reply);
    let (_, plain) = deliver(&mut client, &out, cep);
    assert_eq!(plain, vec![reply]);

    // Connector packet sourced outside its advertised routes: dropped.
    let spoof = ipv4_udp(v4(10, 66, 0, 1), csrc, 40000);
    assert!(send_ip(&broker, &mut conn, kep, &spoof).is_empty());
    // Connectors never create reverse-routing bindings.
    assert!(state
        .client_ip_map
        .iter()
        .all(|e| *e.value() == ck && e.key().to_string().starts_with("10.200.")));

    // Per-client binding cap.
    for i in 0..(MAX_BOUND_IPS_PER_CLIENT as u8 + 4) {
        let src = v4(10, 200, 1, i);
        send_ip(
            &broker,
            &mut client,
            cep,
            &ipv4_udp(src, v4(10, 1, 0, 5), 80),
        );
    }
    assert_eq!(
        state.peers.get(&ck).unwrap().bound_ips.len(),
        MAX_BOUND_IPS_PER_CLIENT
    );
    assert_eq!(state.client_ip_map.len(), MAX_BOUND_IPS_PER_CLIENT);
    let over = v4(10, 200, 1, MAX_BOUND_IPS_PER_CLIENT as u8 + 1);
    assert!(state.client_ip_map.get(&over).is_none());
    assert!(
        send_ip(
            &broker,
            &mut client,
            cep,
            &ipv4_udp(over, v4(10, 1, 0, 5), 80)
        )
        .is_empty(),
        "packets from unbindable sources are dropped"
    );
}

/// BRK-4: a configured per-client prefix is enforced.
#[tokio::test]
async fn brk4_client_allowed_ips_enforced() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let (_ks, kp) = keypair();
    let ck = cp.to_bytes();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.authorized_client_entries = vec![AuthorizedClient {
        public_key: ck,
        mldsa_public_key: None,
        allowed_ips: vec![(v4(10, 200, 0, 2), 32)],
    }];
    let broker = Broker::new(cfg).await.unwrap();
    let state = Arc::clone(broker.state());
    state
        .registry
        .register(kp.to_bytes(), &[(v4(10, 1, 0, 0), 16)]);

    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    let cep = ep(11, 1);
    assert!(connect(&broker, &mut client, cep, false));

    send_ip(
        &broker,
        &mut client,
        cep,
        &ipv4_udp(v4(10, 200, 0, 3), v4(10, 1, 0, 5), 80),
    );
    assert!(state.client_ip_map.get(&v4(10, 200, 0, 3)).is_none());
    send_ip(
        &broker,
        &mut client,
        cep,
        &ipv4_udp(v4(10, 200, 0, 2), v4(10, 1, 0, 5), 80),
    );
    assert_eq!(
        state
            .client_ip_map
            .get(&v4(10, 200, 0, 2))
            .map(|e| *e.value()),
        Some(ck)
    );
}

// ─── BRK-8: revocation re-checked and live peers evicted ───────────────────

#[tokio::test]
async fn brk8_revoked_peers_evicted() {
    let (bs, bp) = keypair();
    let (c1s, c1p) = keypair();
    let (c2s, c2p) = keypair();
    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.authorized_clients = vec![c1p.to_bytes(), c2p.to_bytes()];
    let mut broker = Broker::new(cfg).await.unwrap();

    let dir = std::env::temp_dir().join(format!(
        "dybervpn-broker-brk8-{}-{}",
        std::process::id(),
        hex::encode(&c1p.to_bytes()[..4])
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let crl = dir.join("crl.json");
    let rev_cfg = SecurityConfig {
        crl_path: Some(crl.to_string_lossy().to_string()),
        ..SecurityConfig::default()
    };
    broker.set_revocation(RevocationEngine::new(rev_cfg.clone()));

    let mut c1 = peer_tunn(OperatingMode::Classic, c1s, bp, None);
    let mut c2 = peer_tunn(OperatingMode::Classic, c2s, bp, None);
    assert!(connect(&broker, &mut c1, ep(12, 1), false));
    assert!(connect(&broker, &mut c2, ep(12, 2), false));
    assert_eq!(broker.client_count(), 2);

    // An operator revokes c1 out-of-band (another process writes the CRL).
    let mut admin = RevocationEngine::new(rev_cfg);
    admin
        .revoke_key(
            &c1p.to_bytes(),
            Some("c1"),
            RevocationReason::KeyCompromised,
            Some("test"),
        )
        .unwrap();

    // The periodic sweep reloads the CRL and evicts the live peer.
    broker.run_maintenance();
    assert_eq!(broker.peer_role(&c1p.to_bytes()), None);
    assert!(!broker.state().endpoint_map.contains_key(&ep(12, 1)));
    assert_eq!(broker.peer_role(&c2p.to_bytes()), Some(PeerRole::Client));

    // And it can't come back with a new handshake.
    assert!(!connect(&broker, &mut c1, ep(12, 3), true));
    assert_eq!(broker.peer_role(&c1p.to_bytes()), None);

    // Revocation is also checked on every handshake of a live peer.
    admin
        .revoke_key(
            &c2p.to_bytes(),
            Some("c2"),
            RevocationReason::Administrative,
            Some("test"),
        )
        .unwrap();
    broker
        .state()
        .revocation_write()
        .reload()
        .expect("reload CRL");
    assert!(!connect(&broker, &mut c2, ep(12, 2), true));
    assert_eq!(
        broker.peer_role(&c2p.to_bytes()),
        None,
        "evicted on handshake"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ─── BRK-19: audit events ──────────────────────────────────────────────────

#[tokio::test]
async fn brk19_audit_events_emitted() {
    let (bs, bp) = keypair();
    let (cs, cp) = keypair();
    let (us, _up) = keypair(); // unauthorized client
    let (_ks, kp) = keypair();
    let ck = cp.to_bytes();
    let k = kp.to_bytes();

    let mut cfg = base_config(&bs, OperatingMode::Classic);
    cfg.allow_all_traffic = false;
    cfg.authorized_clients = vec![ck];
    cfg.authorized_connectors = vec![connector_entry(k, &[(v4(10, 1, 0, 0), 16)])];
    let mut broker = Broker::new(cfg).await.unwrap();

    let dir = std::env::temp_dir().join(format!(
        "dybervpn-broker-audit-{}-{}",
        std::process::id(),
        hex::encode(&ck[..4])
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.ndjson");
    broker.set_audit(AuditLogger::new(AuditConfig {
        enabled: true,
        path: path.clone(),
        ..AuditConfig::default()
    }));
    broker.set_policy(policy(Vec::new())); // default deny

    let ctl_addr = spawn_control(Arc::clone(broker.state())).await;
    let mut ok = Ctl::connect(ctl_addr).await;
    assert!(ok.register(k, &["10.1.0.0/16"], "svc").await.0);
    let mut bad = Ctl::connect(ctl_addr).await;
    assert!(!bad.register([9u8; 32], &["10.1.0.0/16"], "rogue").await.0);

    let mut client = peer_tunn(OperatingMode::Classic, cs, bp, None);
    assert!(connect(&broker, &mut client, ep(13, 1), false));
    let mut unauth = peer_tunn(OperatingMode::Classic, us, bp, None);
    assert!(!connect(&broker, &mut unauth, ep(13, 2), false));
    send_ip(
        &broker,
        &mut client,
        ep(13, 1),
        &ipv4_udp(v4(10, 200, 0, 2), v4(10, 1, 0, 5), 80),
    );

    let log = std::fs::read_to_string(&path).unwrap();
    assert!(log.contains("Connector registration accepted"), "{}", log);
    assert!(log.contains("Connector registration rejected"), "{}", log);
    assert!(log.contains("\"handshake_completed\""), "{}", log);
    assert!(log.contains("\"handshake_rejected\""), "{}", log);
    assert!(log.contains("\"packet_denied\""), "{}", log);

    let _ = std::fs::remove_dir_all(&dir);
}

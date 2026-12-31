//! Shared helpers for the DyberVPN fuzz targets.
//!
//! Everything here is deterministic: the test identities are derived from
//! fixed seeds, so a handshake message captured once (see
//! `examples/gen_corpus.rs`) still decrypts and verifies in every later run,
//! and a crash reproduces from its input file alone.

#![allow(clippy::new_without_default)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HybridHandshakeState, MlDsaKeyPair, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use dybervpn_protocol::OperatingMode;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

pub use dybervpn_protocol;

/// Scratch-buffer size for every `Tunn` call. Larger than any datagram a
/// target feeds in (`-max_len` is 16 KiB) plus the AEAD overhead, and than
/// the largest handshake message (4641 bytes).
pub const BUF: usize = 64 * 1024;

/// How many queued packets are drained after one datagram.
const MAX_DRAIN: usize = 64;

// ─── Input reader ───────────────────────────────────────────────────────────

/// A cursor over the fuzz input. Reads past the end return zeros / empty
/// slices, so every input is a valid program.
pub struct Input<'a> {
    data: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn u8(&mut self) -> u8 {
        match self.data.split_first() {
            Some((&b, rest)) => {
                self.data = rest;
                b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub fn bool(&mut self) -> bool {
        self.u8() & 1 == 1
    }

    /// Up to `n` bytes.
    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.data.len());
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        head
    }

    /// A length-prefixed (u16, little endian) byte string.
    pub fn chunk(&mut self) -> &'a [u8] {
        let n = self.u16() as usize;
        self.bytes(n)
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let rest = self.data;
        self.data = &[];
        rest
    }
}

/// Split `data` at the first `0x00` byte: `(before, after)`.
pub fn split_nul(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[]),
    }
}

// ─── Deterministic identities ───────────────────────────────────────────────

/// The responder: a server, the Broker or the enrollment server.
pub const SERVER: usize = 0;
/// First client / initiator.
pub const CLIENT_A: usize = 1;
/// Second client.
pub const CLIENT_C: usize = 2;
/// A ZTNA connector with an ML-DSA key.
pub const CONNECTOR: usize = 3;
/// A ZTNA connector without an ML-DSA key (classic / hybrid only).
pub const CONNECTOR_NO_PQ: usize = 4;
/// A key nobody has configured.
pub const STRANGER: usize = 5;
const IDENTITIES: usize = 6;

/// The tunnel addresses the targets give the identities.
pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const CLIENT_A_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
pub const CLIENT_C_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

/// A test identity: X25519, ML-DSA-65 and ML-KEM-768 key pairs.
pub struct Identity {
    pub secret_bytes: [u8; 32],
    pub secret: StaticSecret,
    pub public: PublicKey,
    pub mldsa: MlDsaKeyPair,
    pub mlkem_public: Vec<u8>,
    pub mlkem_secret: Vec<u8>,
}

impl Identity {
    pub fn public_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    pub fn public_b64(&self) -> String {
        base64::encode(self.public.as_bytes())
    }

    pub fn secret_b64(&self) -> String {
        base64::encode(self.secret_bytes)
    }

    pub fn mldsa_public(&self) -> Vec<u8> {
        self.mldsa.public_key.as_bytes().to_vec()
    }

    pub fn mldsa_secret(&self) -> Vec<u8> {
        self.mldsa.secret_key.as_bytes().to_vec()
    }
}

/// A deterministic `CryptoRng` (BLAKE2s in counter mode). Only for deriving
/// test keys.
struct SeededRng {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl SeededRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }
}

impl rand_core::RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.used == 32 {
                let mut h = Blake2s256::new();
                Digest::update(&mut h, self.seed);
                Digest::update(&mut h, self.counter.to_le_bytes());
                self.block = h.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for SeededRng {}

fn make_identity(n: usize) -> Identity {
    let tag = n as u8;

    let mut secret_bytes = [0u8; 32];
    for (i, b) in secret_bytes.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(i as u8).wrapping_add(1);
    }
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);

    let seed = [0xD0 ^ tag; 32];
    let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
    #[allow(deprecated)]
    let expanded = signing_key.to_expanded();
    let mldsa = MlDsaKeyPair::from_secret_key_bytes(expanded.as_slice())
        .expect("deterministic ML-DSA key pair");

    let mut rng = SeededRng::new([0x4B ^ tag; 32]);
    let (dk, ek) = MlKem768::generate(&mut rng);

    Identity {
        secret_bytes,
        secret,
        public,
        mldsa,
        mlkem_public: ek.as_bytes().to_vec(),
        mlkem_secret: dk.as_bytes().to_vec(),
    }
}

/// Test identity number `n` (see [`SERVER`], [`CLIENT_A`], ...).
pub fn identity(n: usize) -> &'static Identity {
    static IDS: OnceLock<Vec<Identity>> = OnceLock::new();
    &IDS.get_or_init(|| (0..IDENTITIES).map(make_identity).collect())[n]
}

// ─── Modes and tunnels ──────────────────────────────────────────────────────

pub const MODES: [OperatingMode; 3] = [
    OperatingMode::Classic,
    OperatingMode::Hybrid,
    OperatingMode::PqOnly,
];

pub fn mode_from(b: u8) -> OperatingMode {
    MODES[(b % 3) as usize]
}

pub fn mode_name(mode: OperatingMode) -> &'static str {
    match mode {
        OperatingMode::Classic => "classic",
        OperatingMode::Hybrid => "hybrid",
        OperatingMode::PqOnly => "pqonly",
    }
}

/// The mode whose handshake family a datagram's type field belongs to.
pub fn mode_for_datagram(datagram: &[u8]) -> OperatingMode {
    match message_type(datagram) {
        Some(5 | 6) => OperatingMode::Hybrid,
        Some(7 | 8) => OperatingMode::PqOnly,
        _ => OperatingMode::Classic,
    }
}

pub fn message_type(datagram: &[u8]) -> Option<u32> {
    datagram
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A tunnel from `local` to `peer`, configured the way the daemon and the
/// Broker do it (`build_peer_tunn`, `BrokerState::new_tunn`).
pub fn new_tunn(
    local: &Identity,
    peer: &Identity,
    mode: OperatingMode,
    preshared_key: Option<[u8; 32]>,
    persistent_keepalive: Option<u16>,
    index: u32,
    rate_limiter: Option<Arc<RateLimiter>>,
) -> Tunn {
    if mode == OperatingMode::Classic {
        return Tunn::new(
            local.secret.clone(),
            peer.public,
            preshared_key,
            persistent_keepalive,
            index,
            rate_limiter,
        );
    }
    let mut state = HybridHandshakeState::new(mode);
    if mode == OperatingMode::PqOnly {
        state.set_mldsa_keypair(local.mldsa.clone());
        state.set_peer_mldsa_public_key(peer.mldsa.public_key.clone());
    }
    Tunn::new_hybrid(
        local.secret.clone(),
        peer.public,
        preshared_key,
        persistent_keepalive,
        index,
        rate_limiter,
        state,
    )
}

// ─── MAC1 ───────────────────────────────────────────────────────────────────

/// `HASH(LABEL_MAC1 || receiver_static_public)`.
pub fn mac1_key(receiver: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    Digest::update(&mut h, b"mac1----");
    Digest::update(&mut h, receiver);
    h.finalize().into()
}

/// Recompute MAC1 of a handshake message (types 1, 2, 5, 6, 7 and 8) for
/// `receiver`, so a mutated message gets past the cheap MAC1 check in
/// `RateLimiter::verify_packet` and reaches the handshake code. MAC1 of a PQ
/// message covers the classic header with the classic type (1 or 2) in bytes
/// 0..4. MAC2 is left alone. Returns false (and changes nothing) for other
/// messages.
pub fn fix_mac1(packet: &mut [u8], receiver: &[u8; 32]) -> bool {
    let (off, classic_type) = match message_type(packet) {
        Some(1 | 5 | 7) => (116, 1u32),
        Some(2 | 6 | 8) => (60, 2u32),
        _ => return false,
    };
    if packet.len() < off + 32 {
        return false;
    }
    let mut header = [0u8; 116];
    header[..off].copy_from_slice(&packet[..off]);
    header[..4].copy_from_slice(&classic_type.to_le_bytes());
    let mut mac =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(&mac1_key(receiver)).expect("32-byte key");
    Update::update(&mut mac, &header[..off]);
    let tag: [u8; 16] = mac.finalize_fixed().into();
    packet[off..off + 16].copy_from_slice(&tag);
    true
}

// ─── Tunnel results ─────────────────────────────────────────────────────────

/// An owned copy of a [`TunnResult`], so the scratch buffer can be reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Network(Vec<u8>),
    Tunnel(Vec<u8>),
    Done,
    Err,
}

pub fn own(result: TunnResult<'_>) -> Out {
    match result {
        TunnResult::WriteToNetwork(p) => Out::Network(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            Out::Tunnel(p.to_vec())
        }
        TunnResult::Done => Out::Done,
        TunnResult::Err(_) => Out::Err,
    }
}

/// What one datagram did to a tunnel.
pub struct Delivery {
    /// The direct result of `decapsulate`.
    pub result: Out,
    /// Datagrams to send back: the result if it was one, then every queued
    /// packet drained afterwards.
    pub sends: Vec<Vec<u8>>,
}

/// Feed one datagram to `tunn` and drain its queue the way callers must
/// (repeated `decapsulate` with an empty datagram after `WriteToNetwork`).
pub fn deliver(tunn: &mut Tunn, src: Option<IpAddr>, datagram: &[u8], buf: &mut [u8]) -> Delivery {
    let result = own(tunn.decapsulate(src, datagram, buf));
    let mut sends = Vec::new();
    if let Out::Network(ref p) = result {
        sends.push(p.clone());
        sends.extend(drain(tunn, buf));
    }
    Delivery { result, sends }
}

/// Drain the packets a tunnel queued while it had no session.
pub fn drain(tunn: &mut Tunn, buf: &mut [u8]) -> Vec<Vec<u8>> {
    let mut sends = Vec::new();
    for _ in 0..MAX_DRAIN {
        match tunn.decapsulate(None, &[], buf) {
            TunnResult::WriteToNetwork(p) => sends.push(p.to_vec()),
            _ => break,
        }
    }
    sends
}

/// Run a complete handshake from `initiator` to `responder` (initiation,
/// response, confirming keepalive). Returns the three messages, or `None` if
/// any step did not produce what the protocol requires.
pub fn complete_handshake(
    initiator: &mut Tunn,
    initiator_ip: IpAddr,
    responder: &mut Tunn,
    responder_ip: IpAddr,
    buf: &mut [u8],
) -> Option<[Vec<u8>; 3]> {
    let init = match own(initiator.format_handshake_initiation(buf, true)) {
        Out::Network(p) => p,
        _ => return None,
    };
    let resp = match own(responder.decapsulate(Some(initiator_ip), &init, buf)) {
        Out::Network(p) => p,
        _ => return None,
    };
    let keepalive = match own(initiator.decapsulate(Some(responder_ip), &resp, buf)) {
        Out::Network(p) => p,
        _ => return None,
    };
    match own(responder.decapsulate(Some(initiator_ip), &keepalive, buf)) {
        Out::Done => Some([init, resp, keepalive]),
        _ => None,
    }
}

// ─── Packet mutation ────────────────────────────────────────────────────────

/// Optionally corrupt a datagram in flight, driven by the input. Returns true
/// if the datagram was changed. With the top bit of the selector set, MAC1 is
/// recomputed for `receiver` afterwards, so the change reaches the handshake
/// code instead of stopping at the MAC1 check.
pub fn mutate_in_flight(packet: &mut Vec<u8>, input: &mut Input, receiver: &[u8; 32]) -> bool {
    let selector = input.u8();
    match selector & 0x07 {
        // Most deliveries are clean so that sessions make progress.
        0..=2 => return false,
        3 => {
            let off = input.u16() as usize;
            let mask = input.u8() | 1;
            if !packet.is_empty() {
                let i = off % packet.len();
                packet[i] ^= mask;
            }
        }
        4 => {
            let len = input.u16() as usize;
            packet.truncate(len % (packet.len() + 1));
        }
        5 => packet.extend_from_slice(input.chunk()),
        6 => {
            let off = input.u16() as usize;
            let patch = input.chunk();
            if !packet.is_empty() {
                let start = off % packet.len();
                for (i, b) in patch.iter().enumerate() {
                    match packet.get_mut(start + i) {
                        Some(slot) => *slot = *b,
                        None => break,
                    }
                }
            }
        }
        _ => *packet = input.chunk().to_vec(),
    }
    if selector & 0x80 != 0 {
        fix_mac1(packet, receiver);
    }
    true
}

/// A bounded store of datagrams seen in a run, for replay and splicing.
pub struct History {
    items: VecDeque<(usize, Vec<u8>)>,
}

impl History {
    const CAP: usize = 64;

    pub fn new() -> Self {
        Self {
            items: VecDeque::new(),
        }
    }

    /// Remember a datagram that was sent to party `to`.
    pub fn push(&mut self, to: usize, datagram: &[u8]) {
        if self.items.len() == Self::CAP {
            self.items.pop_front();
        }
        self.items.push_back((to, datagram.to_vec()));
    }

    pub fn pick(&self, selector: u8) -> Option<&(usize, Vec<u8>)> {
        if self.items.is_empty() {
            return None;
        }
        self.items.get(selector as usize % self.items.len())
    }
}

// ─── Inner IP packets ───────────────────────────────────────────────────────

/// An IPv4 packet with a well-formed 20-byte header around `payload`.
pub fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let payload = &payload[..payload.len().min(65535 - 20)];
    let total = (20 + payload.len()) as u16;
    let mut p = Vec::with_capacity(total as usize);
    p.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8]);
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

/// An IPv6 packet with a well-formed 40-byte header around `payload`
/// (`next_header` may name an extension header that `payload` starts with).
pub fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let payload = &payload[..payload.len().min(65535)];
    let len = payload.len() as u16;
    let mut p = Vec::with_capacity(40 + payload.len());
    p.extend_from_slice(&[0x60, 0, 0, 0, (len >> 8) as u8, len as u8, next_header, 64]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

/// An inner packet from `src` to one of `dsts`, shaped by the input: raw
/// bytes, IPv4 or IPv6 around a payload, or empty (a keepalive).
pub fn inner_packet(input: &mut Input, src: Ipv4Addr, dsts: &[Ipv4Addr]) -> Vec<u8> {
    let kind = input.u8();
    let dst_sel = input.u8();
    let proto = match kind >> 3 & 3 {
        0 => 6,
        1 => 17,
        2 => 1,
        _ => input.u8(),
    };
    let dst = if dsts.is_empty() || dst_sel == 0xFF {
        Ipv4Addr::from(
            input
                .bytes(4)
                .iter()
                .fold(0u32, |a, &b| a << 8 | u32::from(b)),
        )
    } else {
        dsts[dst_sel as usize % dsts.len()]
    };
    let src = if kind & 0x20 != 0 {
        Ipv4Addr::from(
            input
                .bytes(4)
                .iter()
                .fold(0u32, |a, &b| a << 8 | u32::from(b)),
        )
    } else {
        src
    };
    let body = input.chunk();
    match kind & 0x07 {
        0 | 1 => ipv4_packet(src, dst, proto, body),
        2 => ipv6_packet(src.to_ipv6_mapped(), dst.to_ipv6_mapped(), proto, body),
        3 => Vec::new(),
        _ => body.to_vec(),
    }
}

// ─── Policy ─────────────────────────────────────────────────────────────────

/// The access-control roles the data-plane targets enable: client A (by key)
/// may reach TCP 22/443/8000-8100 and ICMP in the tunnel subnet and the
/// connector networks, never client C; anything else is denied.
pub fn policy_roles_json() -> String {
    format!(
        r#"[
  {{"name": "staff", "peer_keys": ["{a}"], "rule": [
    {{"action": "deny",  "network": "10.0.0.3/32"}},
    {{"action": "allow", "network": "10.0.0.0/24", "ports": "22,443,8000-8100", "protocol": "tcp"}},
    {{"action": "allow", "network": "10.0.0.0/24", "protocol": "icmp"}},
    {{"action": "allow", "network": "192.168.0.0/16", "protocol": "any"}}
  ]}},
  {{"name": "contractors", "peers": ["client-c"], "rule": [
    {{"action": "allow", "network": "10.0.0.1/32", "ports": "53", "protocol": "udp"}}
  ]}}
]"#,
        a = identity(CLIENT_A).public_b64()
    )
}

pub fn policy_config() -> dybervpn_tunnel::PolicyConfig {
    dybervpn_tunnel::PolicyConfig {
        enabled: true,
        default_action: "deny".into(),
        policy_path: None,
        role: serde_json::from_str(&policy_roles_json()).expect("policy roles"),
    }
}

// ─── Broker ─────────────────────────────────────────────────────────────────

/// The network the connector may advertise, and its address in it.
pub const CONNECTOR_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 168, 0, 0), 16);
pub const CONNECTOR_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
/// The network the connector without an ML-DSA key may advertise.
pub const CONNECTOR_NO_PQ_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(172, 16, 0, 0), 12);

/// A Broker config on loopback ephemeral ports: clients A (allowed source
/// 10.0.0.2/32) and C (any source), the connector with an ML-DSA key
/// (192.168.0.0/16) and, except in pq-only mode (which requires ML-DSA keys
/// for every listed peer), one without (172.16.0.0/12).
pub fn broker_config(
    mode: OperatingMode,
    allow_all_traffic: bool,
) -> dybervpn_broker::config::BrokerConfig {
    use dybervpn_broker::config::{AuthorizedClient, AuthorizedConnector, BrokerConfig};
    let server = identity(SERVER);
    let client = |id: usize, allowed: Vec<(IpAddr, u8)>| AuthorizedClient {
        public_key: identity(id).public_bytes(),
        mldsa_public_key: Some(identity(id).mldsa_public()),
        allowed_ips: allowed,
    };
    BrokerConfig {
        listen_udp: "127.0.0.1:0".parse().unwrap(),
        listen_control: "127.0.0.1:0".parse().unwrap(),
        private_key: server.secret_bytes,
        pq_private_key: (mode != OperatingMode::Classic).then(|| server.mlkem_secret.clone()),
        mldsa_private_key: (mode == OperatingMode::PqOnly).then(|| server.mldsa_secret()),
        mode,
        authorized_connectors: [
            AuthorizedConnector {
                public_key: identity(CONNECTOR).public_bytes(),
                mldsa_public_key: Some(identity(CONNECTOR).mldsa_public()),
                allowed_routes: vec![(IpAddr::V4(CONNECTOR_NET.0), CONNECTOR_NET.1)],
            },
            AuthorizedConnector {
                public_key: identity(CONNECTOR_NO_PQ).public_bytes(),
                mldsa_public_key: None,
                allowed_routes: vec![(IpAddr::V4(CONNECTOR_NO_PQ_NET.0), CONNECTOR_NO_PQ_NET.1)],
            },
        ]
        .into_iter()
        .filter(|c| mode != OperatingMode::PqOnly || c.mldsa_public_key.is_some())
        .collect(),
        authorized_client_entries: vec![
            client(CLIENT_A, vec![(IpAddr::V4(CLIENT_A_IP), 32)]),
            client(CLIENT_C, Vec::new()),
        ],
        allow_all_traffic,
        ..BrokerConfig::default()
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The connector's ML-DSA signature (base64) over a registration answering
/// `nonce` (control protocol v2: domain tag, nonce and every field).
pub fn connector_registration_signature(
    nonce: &[u8; 32],
    public_key: &[u8; 32],
    pq_public_key: Option<&str>,
    advertised_routes: &[String],
    service_name: &str,
    timestamp: u64,
) -> String {
    use dybervpn_tunnel::connector::{registration_signing_message, RegistrationFields};
    let msg = registration_signing_message(&RegistrationFields {
        nonce,
        public_key,
        pq_public_key,
        advertised_routes,
        service_name,
        timestamp,
    });
    let sig = identity(CONNECTOR)
        .mldsa
        .sign(&msg, dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER)
        .expect("sign registration");
    base64::encode(sig.as_bytes())
}

/// The NDJSON Register line a real connector sends in answer to the
/// challenge `nonce`.
pub fn connector_register_line(nonce: &[u8; 32], with_signature: bool) -> String {
    use dybervpn_tunnel::connector::ControlMessage;
    let public_key = identity(CONNECTOR).public_bytes();
    let advertised_routes: Vec<String> =
        vec!["192.168.1.0/24".into(), "192.168.200.0/24".into()];
    let service_name = "intranet";
    let timestamp = now_unix();
    let signature = with_signature.then(|| {
        connector_registration_signature(
            nonce,
            &public_key,
            None,
            &advertised_routes,
            service_name,
            timestamp,
        )
    });
    let msg = ControlMessage::Register {
        public_key: base64::encode(public_key),
        pq_public_key: None,
        mldsa_signature: signature,
        advertised_routes,
        service_name: service_name.into(),
        timestamp,
        nonce: Some(base64::encode(nonce)),
    };
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    line
}

/// Send `Hello` on a fresh control connection and read the Broker's
/// `Challenge` line, byte by byte so that nothing after it is consumed.
/// Returns the challenge nonce.
pub fn request_challenge(conn: &mut std::net::TcpStream) -> std::io::Result<[u8; 32]> {
    use dybervpn_tunnel::connector::{ControlMessage, CONTROL_PROTOCOL_VERSION};
    use std::io::{Error, ErrorKind, Read, Write};
    let hello = ControlMessage::Hello {
        protocol_version: CONTROL_PROTOCOL_VERSION,
    };
    conn.write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 4096 {
        match conn.read(&mut byte)? {
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ => line.push(byte[0]),
        }
    }
    match serde_json::from_slice::<ControlMessage>(&line) {
        Ok(ControlMessage::Challenge {
            protocol_version,
            nonce,
        }) if protocol_version == CONTROL_PROTOCOL_VERSION => base64::decode(nonce)
            .ok()
            .and_then(|n| <[u8; 32]>::try_from(n.as_slice()).ok())
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "challenge nonce is not 32 bytes")),
        _ => Err(Error::new(
            ErrorKind::InvalidData,
            format!("expected a Challenge, got {}", String::from_utf8_lossy(&line)),
        )),
    }
}

/// Whether a control-plane input uses the challenge placeholders (see
/// [`substitute_registration`]).
pub fn wants_challenge(data: &[u8]) -> bool {
    contains(data, b"@NONCE@") || contains(data, b"@SIG@")
}

/// Fill in the placeholders of a control-plane input so stored inputs keep
/// registering: `@TS@` becomes a current unix timestamp, `@NONCE@` the
/// challenge nonce the harness obtained on this connection (base64), and
/// `@SIG@` the connector's valid signature over the Register line it is in
/// (over the line's own nonce, key, routes, service name and timestamp; a
/// line that does not parse as a Register gets an invalid signature).
pub fn substitute_registration(data: &[u8], nonce: &[u8; 32]) -> Vec<u8> {
    use dybervpn_tunnel::connector::ControlMessage;
    let data = replace_all(data, b"@TS@", now_unix().to_string().as_bytes());
    let data = replace_all(&data, b"@NONCE@", base64::encode(nonce).as_bytes());
    if !contains(&data, b"@SIG@") {
        return data;
    }
    let mut out = Vec::with_capacity(data.len() + 4500);
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        if !contains(line, b"@SIG@") {
            out.extend_from_slice(line);
            continue;
        }
        let key32 = |b64: &str| {
            base64::decode(b64)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        };
        let sig = match serde_json::from_slice::<ControlMessage>(line) {
            Ok(ControlMessage::Register {
                public_key,
                pq_public_key,
                advertised_routes,
                service_name,
                timestamp,
                nonce: line_nonce,
                ..
            }) => key32(&public_key).map(|pk| {
                let n = line_nonce.as_deref().and_then(key32).unwrap_or(*nonce);
                connector_registration_signature(
                    &n,
                    &pk,
                    pq_public_key.as_deref(),
                    &advertised_routes,
                    &service_name,
                    timestamp,
                )
            }),
            _ => None,
        };
        out.extend_from_slice(&replace_all(
            line,
            b"@SIG@",
            sig.as_deref().unwrap_or("AAAA").as_bytes(),
        ));
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn replace_all(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// A tokio runtime shared by every input of a target.
pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

// ─── Environment ────────────────────────────────────────────────────────────

/// A fresh scratch directory for targets that need files (tmpfs if there is
/// one). Removed at exit is not attempted; libFuzzer exits via `_exit`.
pub fn scratch_dir(name: &str) -> PathBuf {
    let base = if std::path::Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("dybervpn-fuzz-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// One-time process setup shared by the targets that use sockets.
pub fn init_process() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // libFuzzer's `main` runs instead of Rust's, which would normally
        // ignore SIGPIPE; a write to a closed TCP socket must be an error,
        // not a kill.
        #[cfg(unix)]
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_handshake_in_every_mode() {
        let mut buf = vec![0u8; BUF];
        for mode in MODES {
            let a = identity(CLIENT_A);
            let b = identity(SERVER);
            let mut ta = new_tunn(a, b, mode, None, None, 1, None);
            let mut tb = new_tunn(b, a, mode, None, None, 2, None);
            let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            assert!(complete_handshake(&mut ta, ip, &mut tb, ip, &mut buf).is_some());
        }
    }

    #[test]
    fn fix_mac1_matches_tunn() {
        let mut buf = vec![0u8; BUF];
        for mode in MODES {
            let a = identity(CLIENT_A);
            let b = identity(SERVER);
            let mut ta = new_tunn(a, b, mode, None, None, 1, None);
            let init = match own(ta.format_handshake_initiation(&mut buf, true)) {
                Out::Network(p) => p,
                other => panic!("{:?}", other),
            };
            let mut fixed = init.clone();
            assert!(fix_mac1(&mut fixed, &b.public_bytes()));
            assert_eq!(init, fixed, "{:?}", mode);
        }
    }
}

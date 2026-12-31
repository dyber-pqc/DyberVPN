//! In-memory handshake self-test.
//!
//! Runs real DyberVPN handshakes between two [`Tunn`] instances in every
//! operating mode, sends data both ways, and checks that downgrade and
//! tampering attempts fail. Nothing touches the network; the messages are the
//! exact bytes that would go on the wire. `dybervpn self-test` prints the
//! result so a security researcher can check a built binary without setting
//! up a tunnel.

use super::errors::WireGuardError;
use super::{
    HybridHandshakeState, MlDsaKeyPair, Tunn, TunnResult, DATA, HANDSHAKE_INIT, HANDSHAKE_INIT_PQ,
    HANDSHAKE_INIT_PQ_AUTH, HANDSHAKE_INIT_PQ_AUTH_SZ, HANDSHAKE_INIT_PQ_SZ, HANDSHAKE_INIT_SZ,
    HANDSHAKE_RESP, HANDSHAKE_RESP_PQ, HANDSHAKE_RESP_PQ_AUTH, HANDSHAKE_RESP_PQ_AUTH_SZ,
    HANDSHAKE_RESP_PQ_SZ, HANDSHAKE_RESP_SZ,
};
use crate::x25519::{PublicKey, StaticSecret};
use dybervpn_protocol::OperatingMode;
use rand_core::OsRng;

/// Large enough for a PQ-only initiation (4641 bytes).
const BUF: usize = 8192;
/// Data packets are type 4 with a 32-byte overhead (16 header + 16 tag).
const KEEPALIVE_SZ: usize = 32;

/// One wire message seen during a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireMessage {
    /// Message type (first four bytes, little-endian)
    pub msg_type: u32,
    /// Length in bytes
    pub len: usize,
}

/// Result of one handshake check.
#[derive(Debug, Clone)]
pub struct HandshakeCheck {
    /// What was checked
    pub name: &'static str,
    /// Whether it behaved as expected
    pub passed: bool,
    /// What happened
    pub detail: String,
    /// Messages exchanged, in order
    pub messages: Vec<WireMessage>,
}

/// Run every handshake check.
pub fn run_handshake_checks() -> Vec<HandshakeCheck> {
    vec![
        check_mode(
            "Classic handshake (X25519, WireGuard-compatible)",
            Mode::Classic,
        ),
        check_mode("Hybrid handshake (ML-KEM-768 + X25519)", Mode::Hybrid),
        check_mode(
            "PQ-only handshake (ML-KEM-768 + X25519, ML-DSA-65 signatures)",
            Mode::PqOnly,
        ),
        check_hybrid_rejects_stripped_init(),
        check_pqonly_rejects_weaker_inits(),
        check_pqonly_rejects_wrong_signer(),
        check_hybrid_tampered_ciphertext(),
        check_pqonly_tampered_ciphertext(),
    ]
}

#[derive(Clone, Copy)]
enum Mode {
    Classic,
    Hybrid,
    PqOnly,
}

struct Peer {
    sk: StaticSecret,
    pk: PublicKey,
    mldsa: MlDsaKeyPair,
}

impl Peer {
    fn new() -> Result<Self, String> {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk);
        Ok(Peer {
            sk,
            pk,
            mldsa: MlDsaKeyPair::generate()?,
        })
    }
}

/// Build a tunnel for `me` talking to `them`. In PQ-only mode `them_mldsa`
/// is the ML-DSA public key `me` expects the peer to sign with.
fn tunnel(me: &Peer, them: &Peer, mode: Mode, index: u32) -> Tunn {
    match mode {
        Mode::Classic => Tunn::new(me.sk.clone(), them.pk, None, None, index, None),
        Mode::Hybrid => Tunn::new_hybrid(
            me.sk.clone(),
            them.pk,
            None,
            None,
            index,
            None,
            HybridHandshakeState::new(OperatingMode::Hybrid),
        ),
        Mode::PqOnly => {
            let mut hs = HybridHandshakeState::new(OperatingMode::PqOnly);
            hs.mldsa_keypair = Some(me.mldsa.clone());
            hs.peer_mldsa_public_key = Some(them.mldsa.public_key().clone());
            Tunn::new_hybrid(me.sk.clone(), them.pk, None, None, index, None, hs)
        }
    }
}

fn wire(msg: &[u8]) -> WireMessage {
    let msg_type = msg
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0);
    WireMessage {
        msg_type,
        len: msg.len(),
    }
}

enum Fed {
    Reply(Vec<u8>),
    Data(Vec<u8>),
    Done,
    Rejected(WireGuardError),
}

fn feed(t: &mut Tunn, msg: &[u8]) -> Fed {
    let mut dst = vec![0u8; BUF];
    match t.decapsulate(None, msg, &mut dst) {
        TunnResult::WriteToNetwork(p) => Fed::Reply(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            Fed::Data(p.to_vec())
        }
        TunnResult::Done => Fed::Done,
        TunnResult::Err(e) => Fed::Rejected(e),
    }
}

fn initiation(t: &mut Tunn) -> Result<Vec<u8>, String> {
    let mut dst = vec![0u8; BUF];
    match t.format_handshake_initiation(&mut dst, false) {
        TunnResult::WriteToNetwork(p) => Ok(p.to_vec()),
        other => Err(format!("no initiation produced: {other:?}")),
    }
}

/// A minimal IPv4/UDP packet (valid header checksum).
fn ipv4_packet(payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 200, 0, 2]);
    p[16..20].copy_from_slice(&[10, 200, 0, 1]);
    let mut sum: u32 = p[..20]
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p[20..22].copy_from_slice(&5555u16.to_be_bytes());
    p[22..24].copy_from_slice(&5556u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// Encrypt a packet on `from` and decrypt it on `to`.
fn send_data(from: &mut Tunn, to: &mut Tunn, log: &mut Vec<WireMessage>) -> Result<(), String> {
    let pkt = ipv4_packet(b"DyberVPN self-test payload");
    let mut dst = vec![0u8; BUF];
    let enc = match from.encapsulate(&pkt, &mut dst) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => return Err(format!("encapsulate: {other:?}")),
    };
    log.push(wire(&enc));
    match feed(to, &enc) {
        Fed::Data(d) if d == pkt => Ok(()),
        Fed::Data(_) => Err("decrypted data differs from what was sent".into()),
        Fed::Rejected(e) => Err(format!("data packet rejected: {e:?}")),
        _ => Err("data packet produced no plaintext".into()),
    }
}

/// Initiation, response and keepalive. Returns `Err` with the step that failed.
fn handshake(i: &mut Tunn, r: &mut Tunn, log: &mut Vec<WireMessage>) -> Result<(), String> {
    let init = initiation(i)?;
    log.push(wire(&init));
    let resp = match feed(r, &init) {
        Fed::Reply(p) => p,
        Fed::Rejected(e) => return Err(format!("responder rejected the initiation: {e:?}")),
        _ => return Err("responder did not answer".into()),
    };
    log.push(wire(&resp));
    let keepalive = match feed(i, &resp) {
        Fed::Reply(p) => p,
        Fed::Rejected(e) => return Err(format!("initiator rejected the response: {e:?}")),
        _ => return Err("initiator sent no keepalive".into()),
    };
    log.push(wire(&keepalive));
    match feed(r, &keepalive) {
        Fed::Done => Ok(()),
        Fed::Rejected(e) => Err(format!("responder rejected the keepalive: {e:?}")),
        _ => Err("unexpected reply to the keepalive".into()),
    }
}

fn result(
    name: &'static str,
    messages: Vec<WireMessage>,
    outcome: Result<String, String>,
) -> HandshakeCheck {
    match outcome {
        Ok(detail) => HandshakeCheck {
            name,
            passed: true,
            detail,
            messages,
        },
        Err(detail) => HandshakeCheck {
            name,
            passed: false,
            detail,
            messages,
        },
    }
}

fn check_mode(name: &'static str, mode: Mode) -> HandshakeCheck {
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut i = tunnel(&a, &b, mode, 1);
        let mut r = tunnel(&b, &a, mode, 2);
        handshake(&mut i, &mut r, &mut log)?;
        let (want_init, want_resp) = match mode {
            Mode::Classic => (
                (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ),
                (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ),
            ),
            Mode::Hybrid => (
                (HANDSHAKE_INIT_PQ, HANDSHAKE_INIT_PQ_SZ),
                (HANDSHAKE_RESP_PQ, HANDSHAKE_RESP_PQ_SZ),
            ),
            Mode::PqOnly => (
                (HANDSHAKE_INIT_PQ_AUTH, HANDSHAKE_INIT_PQ_AUTH_SZ),
                (HANDSHAKE_RESP_PQ_AUTH, HANDSHAKE_RESP_PQ_AUTH_SZ),
            ),
        };
        let expected = [
            WireMessage {
                msg_type: want_init.0,
                len: want_init.1,
            },
            WireMessage {
                msg_type: want_resp.0,
                len: want_resp.1,
            },
            WireMessage {
                msg_type: DATA,
                len: KEEPALIVE_SZ,
            },
        ];
        if log[..] != expected[..] {
            return Err(format!(
                "unexpected wire messages {:?}, want {:?}",
                log, expected
            ));
        }
        send_data(&mut i, &mut r, &mut log)?;
        send_data(&mut r, &mut i, &mut log)?;
        Ok(format!(
            "initiation type {} ({} B), response type {} ({} B), data both ways OK",
            want_init.0, want_init.1, want_resp.0, want_resp.1
        ))
    })();
    result(name, log, outcome)
}

/// An on-path attacker removes the ML-KEM key from a hybrid initiation and
/// relabels it as a classic one (MAC1 still verifies). The responder must
/// refuse it.
fn check_hybrid_rejects_stripped_init() -> HandshakeCheck {
    let name = "Downgrade: hybrid responder rejects an initiation stripped to classic";
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut i = tunnel(&a, &b, Mode::Hybrid, 1);
        let mut r = tunnel(&b, &a, Mode::Hybrid, 2);
        let init = initiation(&mut i)?;
        let mut stripped = init[..HANDSHAKE_INIT_SZ].to_vec();
        stripped[0..4].copy_from_slice(&HANDSHAKE_INIT.to_le_bytes());
        log.push(wire(&stripped));
        match feed(&mut r, &stripped) {
            Fed::Rejected(e) => Ok(format!("rejected ({e:?})")),
            Fed::Reply(p) => {
                log.push(wire(&p));
                Err("responder answered a classic initiation".into())
            }
            _ => Err("responder did not reject the initiation".into()),
        }
    })();
    result(name, log, outcome)
}

/// A PQ-only responder must refuse classic (type 1) and hybrid (type 5)
/// initiations from a peer holding the right X25519 key.
fn check_pqonly_rejects_weaker_inits() -> HandshakeCheck {
    let name = "Downgrade: PQ-only responder rejects classic and hybrid initiations";
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut r = tunnel(&b, &a, Mode::PqOnly, 2);
        let mut seen = Vec::new();
        for mode in [Mode::Classic, Mode::Hybrid] {
            let mut i = tunnel(&a, &b, mode, 1);
            let init = initiation(&mut i)?;
            log.push(wire(&init));
            match feed(&mut r, &init) {
                Fed::Rejected(e) => {
                    seen.push(format!("type {} rejected ({e:?})", wire(&init).msg_type))
                }
                Fed::Reply(_) => {
                    return Err(format!(
                        "PQ-only responder answered a type {} initiation",
                        wire(&init).msg_type
                    ))
                }
                _ => return Err("responder did not reject the initiation".into()),
            }
        }
        Ok(seen.join("; "))
    })();
    result(name, log, outcome)
}

/// PQ-only: the initiator signs with an ML-DSA key the responder does not
/// expect. The responder must refuse to answer.
fn check_pqonly_rejects_wrong_signer() -> HandshakeCheck {
    let name = "PQ-only: initiation signed with the wrong ML-DSA key is rejected";
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut impostor = Peer::new()?;
        // Same X25519 key as `a`, different ML-DSA key.
        impostor.sk = a.sk.clone();
        impostor.pk = a.pk;
        let mut i = tunnel(&impostor, &b, Mode::PqOnly, 1);
        let mut r = tunnel(&b, &a, Mode::PqOnly, 2);
        let init = initiation(&mut i)?;
        log.push(wire(&init));
        match feed(&mut r, &init) {
            Fed::Rejected(e) => Ok(format!("rejected ({e:?})")),
            Fed::Reply(_) => Err("responder accepted a signature from the wrong key".into()),
            _ => Err("responder did not reject the initiation".into()),
        }
    })();
    result(name, log, outcome)
}

/// Flip one bit of the ML-KEM ciphertext in a response.
fn tamper_ciphertext(resp: &mut [u8]) {
    // Responses are the 92-byte classic response followed by the ciphertext.
    resp[HANDSHAKE_RESP_SZ + 100] ^= 0x01;
}

/// Hybrid: a modified ML-KEM ciphertext must not produce a working session.
/// The hybrid response is not signed, so the initiator cannot tell; ML-KEM
/// implicit rejection gives it a different shared secret, and the
/// responder then rejects its first packet.
fn check_hybrid_tampered_ciphertext() -> HandshakeCheck {
    let name = "Hybrid: modified ML-KEM ciphertext gives no usable session";
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut i = tunnel(&a, &b, Mode::Hybrid, 1);
        let mut r = tunnel(&b, &a, Mode::Hybrid, 2);
        let init = initiation(&mut i)?;
        log.push(wire(&init));
        let mut resp = match feed(&mut r, &init) {
            Fed::Reply(p) => p,
            _ => return Err("responder did not answer".into()),
        };
        tamper_ciphertext(&mut resp);
        log.push(wire(&resp));
        match feed(&mut i, &resp) {
            Fed::Rejected(e) => Ok(format!("initiator rejected the response ({e:?})")),
            Fed::Reply(keepalive) => {
                log.push(wire(&keepalive));
                match feed(&mut r, &keepalive) {
                    Fed::Rejected(e) => Ok(format!(
                        "keys differ; responder rejected the first packet ({e:?})"
                    )),
                    _ => Err("a session was established from a modified ciphertext".into()),
                }
            }
            _ => Err("unexpected result from the initiator".into()),
        }
    })();
    result(name, log, outcome)
}

/// PQ-only: the response signature covers the ciphertext, so the initiator
/// must reject a modified one during the handshake.
fn check_pqonly_tampered_ciphertext() -> HandshakeCheck {
    let name = "PQ-only: modified ML-KEM ciphertext is rejected by the signature";
    let mut log = Vec::new();
    let outcome = (|| {
        let (a, b) = (Peer::new()?, Peer::new()?);
        let mut i = tunnel(&a, &b, Mode::PqOnly, 1);
        let mut r = tunnel(&b, &a, Mode::PqOnly, 2);
        let init = initiation(&mut i)?;
        log.push(wire(&init));
        let mut resp = match feed(&mut r, &init) {
            Fed::Reply(p) => p,
            _ => return Err("responder did not answer".into()),
        };
        tamper_ciphertext(&mut resp);
        log.push(wire(&resp));
        match feed(&mut i, &resp) {
            Fed::Rejected(e) => Ok(format!("initiator rejected the response ({e:?})")),
            Fed::Reply(_) => Err("initiator accepted a response with a modified ciphertext".into()),
            _ => Err("unexpected result from the initiator".into()),
        }
    })();
    result(name, log, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_handshake_checks_pass() {
        for check in run_handshake_checks() {
            assert!(check.passed, "{}: {}", check.name, check.detail);
        }
    }
}

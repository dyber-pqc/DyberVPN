//! Connector Mode for ZTNA
//!
//! When running in connector mode, the daemon establishes an outbound connection
//! to a Broker and advertises local network routes. The Broker relays traffic
//! from authenticated Clients to the Connector's advertised networks.
//!
//! The control plane uses newline-delimited JSON (NDJSON) over TCP.
//! The data plane reuses the standard WireGuard UDP tunnel (the Broker
//! is just another peer from the daemon's perspective).
//!
//! Incoming control lines are capped at [`MAX_CONTROL_LINE_BYTES`]. When the
//! connector has an ML-DSA key pair, its registration carries an ML-DSA-65
//! signature over `SHA-256(x25519_public_key || timestamp_be)`, which is what
//! the Broker verifies against the connector's pre-registered ML-DSA key.

use crate::config::ConnectorConfig;
use boringtun::noise::MlDsaKeyPair;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Longest control-plane line accepted from the Broker (security audit TUN-15).
pub const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;

/// Control plane messages exchanged between Connector and Broker
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
#[allow(missing_docs)]
pub enum ControlMessage {
    /// Connector → Broker: register with advertised routes
    Register {
        public_key: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pq_public_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mldsa_signature: Option<String>,
        advertised_routes: Vec<String>,
        service_name: String,
        timestamp: u64,
    },

    /// Broker → Connector: registration acknowledgment
    RegisterAck {
        success: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },

    /// Bidirectional: keepalive heartbeat
    Heartbeat { timestamp: u64 },

    /// Bidirectional: heartbeat acknowledgment
    HeartbeatAck { timestamp: u64 },

    /// Either side: graceful disconnect
    Disconnect { reason: String },
}

/// Connector agent — manages the TCP control plane to the Broker
pub struct ConnectorAgent {
    /// TCP connection to the Broker's control plane
    stream: TcpStream,
    /// Buffered reader for NDJSON parsing
    reader: BufReader<TcpStream>,
    /// Bytes of a control line received so far (kept across read timeouts)
    partial: Vec<u8>,
    /// Configuration
    config: ConnectorConfig,
    /// Last heartbeat sent
    last_heartbeat: Instant,
    /// Whether registration was acknowledged
    registered: bool,
}

impl ConnectorAgent {
    /// Connect to the Broker's control plane
    pub fn new(config: &ConnectorConfig) -> io::Result<Self> {
        tracing::info!(
            "Connecting to Broker control plane at {}",
            config.broker_control
        );

        let stream = TcpStream::connect_timeout(&config.broker_control, Duration::from_secs(10))?;

        // Set TCP keepalive and read timeout
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;

        let reader = BufReader::new(stream.try_clone()?);

        Ok(Self {
            stream,
            reader,
            partial: Vec::new(),
            config: config.clone(),
            last_heartbeat: Instant::now(),
            registered: false,
        })
    }

    /// Send a control message (NDJSON — one JSON object per line)
    fn send(&mut self, msg: &ControlMessage) -> io::Result<()> {
        let json = serde_json::to_string(msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.stream.write_all(json.as_bytes())?;
        self.stream.write_all(b"\n")?;
        self.stream.flush()?;
        Ok(())
    }

    /// Try to read one control message (non-blocking due to read timeout)
    fn try_recv(&mut self) -> io::Result<Option<ControlMessage>> {
        parse_next_message(&mut self.reader, &mut self.partial)
    }

    /// Current unix timestamp
    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Register this Connector with the Broker
    ///
    /// Sends a Register message with our public key and advertised routes.
    /// With an ML-DSA key pair the message also carries a proof of
    /// possession: an ML-DSA-65 signature over
    /// [`registration_auth_message`]`(public_key, timestamp)`, using the same
    /// timestamp that is sent in the message.
    pub fn register(
        &mut self,
        public_key: &[u8; 32],
        mldsa_keypair: Option<&MlDsaKeyPair>,
    ) -> io::Result<()> {
        let timestamp = Self::now_unix();
        let mldsa_signature = match mldsa_keypair {
            Some(keypair) => Some(sign_registration(keypair, public_key, timestamp)?),
            None => None,
        };

        let routes: Vec<String> = self
            .config
            .advertised_routes
            .iter()
            .map(|(ip, prefix)| format!("{}/{}", ip, prefix))
            .collect();

        let msg = ControlMessage::Register {
            public_key: dybervpn_protocol::b64::encode(public_key),
            pq_public_key: self
                .config
                .broker_pq_public_key
                .as_ref()
                .map(dybervpn_protocol::b64::encode),
            mldsa_signature: mldsa_signature.map(|s| dybervpn_protocol::b64::encode(&s)),
            advertised_routes: routes,
            service_name: self.config.service_name.clone(),
            timestamp,
        };

        tracing::info!(
            "Registering with Broker: service={}, routes={}",
            self.config.service_name,
            self.config.advertised_routes.len()
        );

        self.send(&msg)?;

        // Wait for RegisterAck (with timeout)
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(reply) = self.try_recv()? {
                match reply {
                    ControlMessage::RegisterAck { success, error } => {
                        if success {
                            tracing::info!("Broker accepted registration");
                            self.registered = true;
                            return Ok(());
                        } else {
                            let err_msg = error.unwrap_or_else(|| "unknown".into());
                            tracing::error!("Broker rejected registration: {}", err_msg);
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("registration rejected: {}", err_msg),
                            ));
                        }
                    }
                    other => {
                        tracing::warn!("Unexpected message during registration: {:?}", other);
                    }
                }
            }
        }

        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Broker did not respond to registration",
        ))
    }

    /// Send a heartbeat if the interval has elapsed.
    /// Returns true if a heartbeat was sent.
    pub fn maybe_heartbeat(&mut self) -> io::Result<bool> {
        if self.last_heartbeat.elapsed() < self.config.heartbeat_interval {
            return Ok(false);
        }

        let msg = ControlMessage::Heartbeat {
            timestamp: Self::now_unix(),
        };
        self.send(&msg)?;
        self.last_heartbeat = Instant::now();
        Ok(true)
    }

    /// Process any incoming control messages from the Broker.
    /// Returns `Err` if the connection is lost.
    pub fn poll(&mut self) -> io::Result<()> {
        while let Some(msg) = self.try_recv()? {
            match msg {
                ControlMessage::HeartbeatAck { timestamp } => {
                    let rtt_ms = Self::now_unix().saturating_sub(timestamp) * 1000;
                    tracing::trace!("Heartbeat ACK (rtt ~{}ms)", rtt_ms);
                }
                ControlMessage::Disconnect { reason } => {
                    tracing::warn!("Broker requested disconnect: {}", reason);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("broker disconnect: {}", reason),
                    ));
                }
                ControlMessage::Heartbeat { timestamp } => {
                    // Broker sent us a heartbeat — reply
                    self.send(&ControlMessage::HeartbeatAck { timestamp })?;
                }
                other => {
                    tracing::debug!("Unhandled control message: {:?}", other);
                }
            }
        }
        Ok(())
    }

    /// Send a graceful disconnect and close the connection
    pub fn disconnect(&mut self, reason: &str) -> io::Result<()> {
        let msg = ControlMessage::Disconnect {
            reason: reason.to_string(),
        };
        let _ = self.send(&msg); // Best-effort
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        self.registered = false;
        Ok(())
    }

    /// Whether the Broker acknowledged our registration
    pub fn is_registered(&self) -> bool {
        self.registered
    }
}

impl Drop for ConnectorAgent {
    fn drop(&mut self) {
        let _ = self.disconnect("connector shutting down");
    }
}

/// Read control lines until one holds a message, a read times out, or the
/// connection fails.
fn parse_next_message<R: BufRead>(
    reader: &mut R,
    partial: &mut Vec<u8>,
) -> io::Result<Option<ControlMessage>> {
    loop {
        let line = match read_bounded_line(reader, partial, MAX_CONTROL_LINE_BYTES)? {
            Some(line) => line,
            None => return Ok(None),
        };
        let text = std::str::from_utf8(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            .trim();
        if text.is_empty() {
            continue;
        }
        let msg: ControlMessage = serde_json::from_str(text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok(Some(msg));
    }
}

/// Read one `\n`-terminated line of at most `max` bytes (without the newline).
///
/// Bytes of an unfinished line are kept in `partial`, so a read timeout in the
/// middle of a line loses nothing: `Ok(None)` means "no complete line yet".
/// A line longer than `max` is an `InvalidData` error and end of stream is a
/// `ConnectionReset` error, so memory use stays bounded whatever the peer sends.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    partial: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Broker closed connection",
            ));
        }

        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(available.len());
        if partial.len() + take > max {
            partial.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("control-plane line longer than {} bytes", max),
            ));
        }
        partial.extend_from_slice(&available[..take]);
        let consumed = if newline.is_some() { take + 1 } else { take };
        reader.consume(consumed);

        if newline.is_some() {
            return Ok(Some(std::mem::take(partial)));
        }
    }
}

/// The message a connector signs to register: `SHA-256(public_key ||
/// timestamp as big-endian u64)`, exactly what the Broker verifies.
pub fn registration_auth_message(public_key: &[u8; 32], timestamp: u64) -> [u8; 32] {
    let mut data = [0u8; 40];
    data[..32].copy_from_slice(public_key);
    data[32..].copy_from_slice(&timestamp.to_be_bytes());
    sha256(&data)
}

/// Sign the registration message with the connector's ML-DSA key pair,
/// under the [`CONNECTOR_REGISTER`](dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER)
/// context the Broker verifies with.
fn sign_registration(
    keypair: &MlDsaKeyPair,
    public_key: &[u8; 32],
    timestamp: u64,
) -> io::Result<Vec<u8>> {
    let message = registration_auth_message(public_key, timestamp);
    keypair
        .sign(
            &message,
            dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER,
        )
        .map(|sig| sig.as_bytes().to_vec())
        .map_err(|e| io::Error::other(format!("ML-DSA registration signature failed: {}", e)))
}

/// SHA-256 (FIPS 180-4).
///
/// The tunnel crate has no hash dependency, and only this public, non-secret
/// registration message needs it; it is checked against the FIPS 180-4
/// example vectors in the tests below.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Padding: 0x80, zeros to 56 mod 64, then the bit length (big-endian).
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for start in (0..message.len()).step_by(64) {
        let block = &message[start..start + 64];
        let mut w = [0u32; 64];
        for (t, word) in w.iter_mut().take(16).enumerate() {
            let i = 4 * t;
            *word = u32::from_be_bytes([block[i], block[i + 1], block[i + 2], block[i + 3]]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }

        let mut v = h;
        for (k, wt) in K.iter().zip(w.iter()) {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wt);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (hi, vi) in h.iter_mut().zip(v.iter()) {
            *hi = hi.wrapping_add(*vi);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    #[test]
    fn sha256_matches_fips_180_4_examples() {
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block message (1,000,000 x 'a' from FIPS 180-4 is slow; use
        // the 896-bit two-block example instead).
        assert_eq!(
            hex::encode(sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn registration_signature_verifies_over_broker_message() {
        let keypair = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let public_key = [7u8; 32];
        let timestamp = 1_700_000_000u64;

        let sig = sign_registration(&keypair, &public_key, timestamp).unwrap();

        // The Broker verifies SHA-256(public_key || timestamp_be).
        let mut data = public_key.to_vec();
        data.extend_from_slice(&timestamp.to_be_bytes());
        let message = sha256(&data);
        assert_eq!(message, registration_auth_message(&public_key, timestamp));

        let signature = dybervpn_protocol::MlDsaSignature::from_bytes(&sig).unwrap();
        let backend = dybervpn_protocol::select_backend();
        let ctx = dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER;
        assert!(backend
            .mldsa_verify(&keypair.public_key, &message, ctx, &signature)
            .unwrap());
        // A different timestamp must not verify.
        let other = registration_auth_message(&public_key, timestamp + 1);
        assert!(!backend
            .mldsa_verify(&keypair.public_key, &other, ctx, &signature)
            .unwrap_or(false));
        // Nor does the signature verify for any other purpose (CRYPTO-6).
        for (_, other_ctx) in dybervpn_protocol::mldsa_context::ALL {
            if *other_ctx != ctx {
                assert!(!backend
                    .mldsa_verify(&keypair.public_key, &message, other_ctx, &signature)
                    .unwrap_or(false));
            }
        }
    }

    #[test]
    fn control_lines_are_parsed() {
        let mut input = Cursor::new(
            b"\n{\"type\":\"Heartbeat\",\"timestamp\":5}\n{\"type\":\"HeartbeatAck\",\"timestamp\":6}\n"
                .to_vec(),
        );
        let mut partial = Vec::new();
        assert!(matches!(
            parse_next_message(&mut input, &mut partial).unwrap(),
            Some(ControlMessage::Heartbeat { timestamp: 5 })
        ));
        assert!(matches!(
            parse_next_message(&mut input, &mut partial).unwrap(),
            Some(ControlMessage::HeartbeatAck { timestamp: 6 })
        ));
        // End of stream is reported as a closed connection.
        assert_eq!(
            parse_next_message(&mut input, &mut partial)
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn oversized_control_line_is_rejected() {
        let mut data = vec![b'x'; MAX_CONTROL_LINE_BYTES + 1];
        data.push(b'\n');
        let mut input = std::io::BufReader::with_capacity(1024, Cursor::new(data));
        let mut partial = Vec::new();
        let err = read_bounded_line(&mut input, &mut partial, MAX_CONTROL_LINE_BYTES).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(partial.is_empty());

        // A line of exactly the limit is fine.
        let mut data = vec![b'y'; MAX_CONTROL_LINE_BYTES];
        data.push(b'\n');
        let mut input = std::io::BufReader::with_capacity(1024, Cursor::new(data));
        let line = read_bounded_line(&mut input, &mut partial, MAX_CONTROL_LINE_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(line.len(), MAX_CONTROL_LINE_BYTES);
    }

    /// A reader that delivers its data in pieces and times out in between.
    struct Trickle {
        pieces: Vec<Vec<u8>>,
        timed_out: bool,
    }

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.timed_out {
                self.timed_out = true;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "timeout"));
            }
            self.timed_out = false;
            if self.pieces.is_empty() {
                return Ok(0);
            }
            let piece = self.pieces.remove(0);
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    #[test]
    fn partial_line_survives_read_timeouts() {
        let reader = Trickle {
            pieces: vec![
                b"{\"type\":\"Heart".to_vec(),
                b"beat\",\"timestamp\":9}\n".to_vec(),
            ],
            timed_out: false,
        };
        let mut input = std::io::BufReader::new(reader);
        let mut partial = Vec::new();
        let mut got = None;
        for _ in 0..10 {
            if let Some(msg) = parse_next_message(&mut input, &mut partial).unwrap() {
                got = Some(msg);
                break;
            }
        }
        assert!(matches!(
            got,
            Some(ControlMessage::Heartbeat { timestamp: 9 })
        ));
    }
}

//! Connector Mode for ZTNA
//!
//! When running in connector mode, the daemon establishes an outbound connection
//! to a Broker and advertises local network routes. The Broker relays traffic
//! from authenticated Clients to the Connector's advertised networks.
//!
//! The data plane reuses the standard WireGuard UDP tunnel (the Broker is just
//! another peer from the daemon's perspective). The control plane is
//! newline-delimited JSON (NDJSON) over TCP, one [`ControlMessage`] per line;
//! incoming lines are capped at [`MAX_CONTROL_LINE_BYTES`].
//!
//! # Control protocol version 2 (DyberVPN 0.4)
//!
//! 1. Connector → Broker: `Hello { protocol_version: 2 }`, the first line.
//! 2. Broker → Connector: `Challenge { protocol_version: 2, nonce }`, where
//!    `nonce` is 32 fresh random bytes (base64). The Broker accepts the nonce
//!    once, only on this connection, and only for a few seconds.
//! 3. Connector → Broker: `Register { .., nonce, mldsa_signature }`. With an
//!    ML-DSA key pair the signature is ML-DSA-65 over
//!    [`registration_signing_message`]: the domain tag
//!    [`REGISTRATION_SIGNATURE_DOMAIN`], the nonce and every registration
//!    field. The Broker verifies it against the connector's pre-registered
//!    ML-DSA public key.
//! 4. Broker → Connector: `RegisterAck`; then `Heartbeat` / `HeartbeatAck`
//!    and `Disconnect`.
//!
//! Version 1 (DyberVPN 0.3 and older) had no `Hello` or `Challenge`, and the
//! signature covered only `SHA-256(public_key || timestamp)`, so a captured
//! `Register` could be replayed for five minutes (security audit BRK-2). The
//! versions do not interoperate, and each side names the mismatch instead of
//! hanging: a version 2 Broker answers a version 1 `Register` with a
//! `RegisterAck` error, and a version 2 connector reports a Broker that
//! closes the connection on `Hello`, or never sends a `Challenge`.

use crate::config::ConnectorConfig;
use boringtun::noise::MlDsaKeyPair;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Longest control-plane line accepted from the Broker (security audit TUN-15).
pub const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;

/// The control protocol version this release speaks (see the module docs).
pub const CONTROL_PROTOCOL_VERSION: u32 = 2;

/// Length of a registration challenge nonce, in bytes.
pub const CHALLENGE_NONCE_LEN: usize = 32;

/// Domain-separation tag at the start of every registration signing message,
/// so the connector's ML-DSA key never signs a message that could be mistaken
/// for one from another protocol or purpose.
pub const REGISTRATION_SIGNATURE_DOMAIN: &str = "dybervpn/v2/connector-register";

/// How long the connector waits for the Broker's `Challenge`, and then for
/// its `RegisterAck`.
const REGISTRATION_STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Control plane messages exchanged between Connector and Broker
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
#[allow(missing_docs)]
pub enum ControlMessage {
    /// Connector → Broker, first message of a connection: the control
    /// protocol version the connector speaks. The Broker answers with a
    /// `Challenge`, or with a failed `RegisterAck` naming the mismatch.
    Hello { protocol_version: u32 },

    /// Broker → Connector: a fresh random nonce (base64, 32 bytes) that the
    /// next `Register` on this connection must answer and be signed over.
    Challenge {
        protocol_version: u32,
        nonce: String,
    },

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
        /// The `Challenge` nonce this registration answers (base64). Absent
        /// in a control protocol version 1 `Register`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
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

/// The fields of a `Register` that its ML-DSA signature covers, as they
/// appear on the wire (the public key decoded, everything else verbatim).
#[derive(Debug, Clone, Copy)]
pub struct RegistrationFields<'a> {
    /// The `Challenge` nonce issued on this connection
    pub nonce: &'a [u8; CHALLENGE_NONCE_LEN],
    /// The connector's X25519 public key
    pub public_key: &'a [u8; 32],
    /// The `pq_public_key` field, exactly as sent (base64), if present
    pub pq_public_key: Option<&'a str>,
    /// The `advertised_routes` field, exactly as sent
    pub advertised_routes: &'a [String],
    /// The `service_name` field, exactly as sent
    pub service_name: &'a str,
    /// The `timestamp` field
    pub timestamp: u64,
}

/// The message a connector signs to register (control protocol version 2),
/// and exactly what the Broker verifies:
///
/// ```text
/// "dybervpn/v2/connector-register" 0x00
/// nonce (32 bytes) || public_key (32 bytes) || timestamp (u64 BE)
/// len(service_name) (u64 BE) || service_name
/// 0x00, or 0x01 || len(pq_public_key) (u64 BE) || pq_public_key
/// route count (u64 BE) || for each route: len (u64 BE) || route
/// ```
///
/// Every variable-length field is length-prefixed, so two different
/// registrations never produce the same message.
pub fn registration_signing_message(fields: &RegistrationFields<'_>) -> Vec<u8> {
    fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    let routes_len: usize = fields.advertised_routes.iter().map(|r| 8 + r.len()).sum();
    let mut out = Vec::with_capacity(
        REGISTRATION_SIGNATURE_DOMAIN.len()
            + 1
            + CHALLENGE_NONCE_LEN
            + 32
            + 8
            + 8
            + fields.service_name.len()
            + 9
            + fields.pq_public_key.map_or(0, str::len)
            + 8
            + routes_len,
    );
    out.extend_from_slice(REGISTRATION_SIGNATURE_DOMAIN.as_bytes());
    out.push(0);
    out.extend_from_slice(fields.nonce);
    out.extend_from_slice(fields.public_key);
    out.extend_from_slice(&fields.timestamp.to_be_bytes());
    put_bytes(&mut out, fields.service_name.as_bytes());
    match fields.pq_public_key {
        Some(pq) => {
            out.push(1);
            put_bytes(&mut out, pq.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(fields.advertised_routes.len() as u64).to_be_bytes());
    for route in fields.advertised_routes {
        put_bytes(&mut out, route.as_bytes());
    }
    out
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

    /// Register this Connector with the Broker (control protocol version 2).
    ///
    /// Sends `Hello`, waits for the Broker's `Challenge`, then sends a
    /// `Register` with our public key and advertised routes that answers the
    /// challenge nonce. With an ML-DSA key pair the message also carries a
    /// proof of possession: an ML-DSA-65 signature over
    /// [`registration_signing_message`] for exactly the fields sent.
    ///
    /// A Broker that speaks another control protocol version (DyberVPN 0.3
    /// and older speak version 1) makes this fail with an error that says so.
    pub fn register(
        &mut self,
        public_key: &[u8; 32],
        mldsa_keypair: Option<&MlDsaKeyPair>,
    ) -> io::Result<()> {
        self.send(&ControlMessage::Hello {
            protocol_version: CONTROL_PROTOCOL_VERSION,
        })?;
        let nonce = self.await_challenge(Instant::now() + REGISTRATION_STEP_TIMEOUT)?;

        let timestamp = Self::now_unix();
        let routes: Vec<String> = self
            .config
            .advertised_routes
            .iter()
            .map(|(ip, prefix)| format!("{}/{}", ip, prefix))
            .collect();
        let pq_public_key = self
            .config
            .broker_pq_public_key
            .as_ref()
            .map(dybervpn_protocol::b64::encode);
        let service_name = self.config.service_name.clone();

        let mldsa_signature = match mldsa_keypair {
            Some(keypair) => Some(sign_registration(
                keypair,
                &RegistrationFields {
                    nonce: &nonce,
                    public_key,
                    pq_public_key: pq_public_key.as_deref(),
                    advertised_routes: &routes,
                    service_name: &service_name,
                    timestamp,
                },
            )?),
            None => None,
        };

        let msg = ControlMessage::Register {
            public_key: dybervpn_protocol::b64::encode(public_key),
            pq_public_key,
            mldsa_signature: mldsa_signature.map(|s| dybervpn_protocol::b64::encode(&s)),
            advertised_routes: routes,
            service_name,
            timestamp,
            nonce: Some(dybervpn_protocol::b64::encode(nonce)),
        };

        tracing::info!(
            "Registering with Broker: service={}, routes={}",
            self.config.service_name,
            self.config.advertised_routes.len()
        );

        self.send(&msg)?;

        // Wait for RegisterAck (with timeout)
        let deadline = Instant::now() + REGISTRATION_STEP_TIMEOUT;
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

    /// Wait for the Broker's answer to `Hello` and return the challenge nonce.
    fn await_challenge(&mut self, deadline: Instant) -> io::Result<[u8; CHALLENGE_NONCE_LEN]> {
        while Instant::now() < deadline {
            let msg = match self.try_recv() {
                Ok(Some(msg)) => msg,
                Ok(None) => continue,
                Err(e) => return Err(challenge_read_error(e)),
            };
            match msg {
                ControlMessage::Challenge {
                    protocol_version,
                    nonce,
                } => {
                    if protocol_version != CONTROL_PROTOCOL_VERSION {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            format!(
                                "control protocol version mismatch: the Broker speaks version {}, \
                                 this connector speaks version {} (DyberVPN {}); run matching \
                                 DyberVPN releases",
                                protocol_version,
                                CONTROL_PROTOCOL_VERSION,
                                env!("CARGO_PKG_VERSION")
                            ),
                        ));
                    }
                    return decode_nonce(&nonce);
                }
                ControlMessage::RegisterAck { error, .. } => {
                    let err_msg = error.unwrap_or_else(|| "unknown".into());
                    tracing::error!("Broker refused the connection: {}", err_msg);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("registration rejected: {}", err_msg),
                    ));
                }
                ControlMessage::Disconnect { reason } => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("broker disconnect: {}", reason),
                    ));
                }
                other => {
                    tracing::warn!(
                        "Unexpected message while waiting for the registration challenge: {:?}",
                        other
                    );
                }
            }
        }

        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "control protocol version mismatch: the Broker sent no registration challenge \
                 within {} s; this connector speaks control protocol version {} (DyberVPN {}), \
                 which a Broker from DyberVPN 0.3 or older does not support — upgrade the Broker",
                REGISTRATION_STEP_TIMEOUT.as_secs(),
                CONTROL_PROTOCOL_VERSION,
                env!("CARGO_PKG_VERSION")
            ),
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

/// Explain a failure to read the Broker's answer to `Hello`. A Broker from
/// DyberVPN 0.3 or older cannot parse `Hello` and closes the connection; an
/// unknown reply also means the two sides speak different protocols.
fn challenge_read_error(e: io::Error) -> io::Error {
    let closed = matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
    );
    let what = if closed {
        "the Broker closed the control connection without sending a registration challenge"
    } else if e.kind() == io::ErrorKind::InvalidData {
        "the Broker answered Hello with a message this connector does not understand"
    } else {
        return e;
    };
    io::Error::new(
        e.kind(),
        format!(
            "control protocol version mismatch: {} ({}); this connector speaks control protocol \
             version {} (DyberVPN {}), which a Broker from DyberVPN 0.3 or older does not \
             support — upgrade the Broker",
            what,
            e,
            CONTROL_PROTOCOL_VERSION,
            env!("CARGO_PKG_VERSION")
        ),
    )
}

/// Decode a base64 challenge nonce of exactly [`CHALLENGE_NONCE_LEN`] bytes.
fn decode_nonce(nonce: &str) -> io::Result<[u8; CHALLENGE_NONCE_LEN]> {
    dybervpn_protocol::b64::decode(nonce)
        .ok()
        .and_then(|bytes| <[u8; CHALLENGE_NONCE_LEN]>::try_from(bytes.as_slice()).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the Broker's registration challenge is not {} bytes of base64",
                    CHALLENGE_NONCE_LEN
                ),
            )
        })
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

/// Sign the registration fields with the connector's ML-DSA key pair, under
/// the [`CONNECTOR_REGISTER`](dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER)
/// context the Broker verifies with.
fn sign_registration(
    keypair: &MlDsaKeyPair,
    fields: &RegistrationFields<'_>,
) -> io::Result<Vec<u8>> {
    let message = registration_signing_message(fields);
    keypair
        .sign(
            &message,
            dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER,
        )
        .map(|sig| sig.as_bytes().to_vec())
        .map_err(|e| io::Error::other(format!("ML-DSA registration signature failed: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};
    use std::net::TcpListener;

    fn fields<'a>(
        nonce: &'a [u8; 32],
        key: &'a [u8; 32],
        routes: &'a [String],
        name: &'a str,
    ) -> RegistrationFields<'a> {
        RegistrationFields {
            nonce,
            public_key: key,
            pq_public_key: None,
            advertised_routes: routes,
            service_name: name,
            timestamp: 1_700_000_000,
        }
    }

    #[test]
    fn registration_message_is_domain_tagged_and_unambiguous() {
        let nonce = [1u8; 32];
        let key = [7u8; 32];
        let routes = vec!["10.1.0.0/16".to_string(), "10.2.0.0/16".to_string()];
        let base = registration_signing_message(&fields(&nonce, &key, &routes, "db"));
        assert!(base.starts_with(b"dybervpn/v2/connector-register\0"));

        // Every field changes the message.
        let other_nonce = [2u8; 32];
        let other_key = [8u8; 32];
        let fewer = vec!["10.1.0.0/16".to_string()];
        let variants = [
            registration_signing_message(&fields(&other_nonce, &key, &routes, "db")),
            registration_signing_message(&fields(&nonce, &other_key, &routes, "db")),
            registration_signing_message(&fields(&nonce, &key, &fewer, "db")),
            registration_signing_message(&fields(&nonce, &key, &routes, "dc")),
            registration_signing_message(&RegistrationFields {
                timestamp: 1_700_000_001,
                ..fields(&nonce, &key, &routes, "db")
            }),
            registration_signing_message(&RegistrationFields {
                pq_public_key: Some("AAAA"),
                ..fields(&nonce, &key, &routes, "db")
            }),
        ];
        for v in &variants {
            assert_ne!(v, &base);
        }

        // Length prefixes: moving bytes between fields changes the message.
        let a = vec!["10.1.0.0/1".to_string(), "6".to_string()];
        let b = vec!["10.1.0.0/16".to_string()];
        assert_ne!(
            registration_signing_message(&fields(&nonce, &key, &a, "x")),
            registration_signing_message(&fields(&nonce, &key, &b, "x"))
        );
        assert_ne!(
            registration_signing_message(&fields(&nonce, &key, &[], "ab")),
            registration_signing_message(&RegistrationFields {
                pq_public_key: Some("b"),
                ..fields(&nonce, &key, &[], "a")
            })
        );
    }

    #[test]
    fn registration_signature_verifies_over_the_signing_message() {
        let keypair = MlDsaKeyPair::generate().expect("ML-DSA keygen");
        let nonce = [3u8; 32];
        let key = [7u8; 32];
        let routes = vec!["10.1.0.0/16".to_string()];
        let f = fields(&nonce, &key, &routes, "db");

        let sig = sign_registration(&keypair, &f).unwrap();
        let message = registration_signing_message(&f);
        let signature = dybervpn_protocol::MlDsaSignature::from_bytes(&sig).unwrap();
        let backend = dybervpn_protocol::select_backend();
        let ctx = dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER;
        assert!(backend
            .mldsa_verify(&keypair.public_key, &message, ctx, &signature)
            .unwrap());
        // The same registration over another connection's nonce does not.
        let other_nonce = [4u8; 32];
        let other = registration_signing_message(&RegistrationFields {
            nonce: &other_nonce,
            ..f
        });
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

    /// The wire names of the version 2 messages.
    #[test]
    fn hello_and_challenge_wire_format() {
        let hello = serde_json::to_string(&ControlMessage::Hello {
            protocol_version: CONTROL_PROTOCOL_VERSION,
        })
        .unwrap();
        assert_eq!(hello, r#"{"type":"Hello","protocol_version":2}"#);
        let challenge: ControlMessage =
            serde_json::from_str(r#"{"type":"Challenge","protocol_version":2,"nonce":"AAAA"}"#)
                .unwrap();
        assert!(matches!(
            challenge,
            ControlMessage::Challenge {
                protocol_version: 2,
                ..
            }
        ));
        // A version 1 Register still parses (so the Broker can name the
        // mismatch); it has no nonce.
        let v1: ControlMessage = serde_json::from_str(
            r#"{"type":"Register","public_key":"AAAA","advertised_routes":[],"service_name":"x","timestamp":1}"#,
        )
        .unwrap();
        assert!(matches!(v1, ControlMessage::Register { nonce: None, .. }));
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

    // ─── The registration exchange against scripted brokers ──────────────

    /// A connector config pointing at a scripted broker on loopback, and the
    /// broker side of the accepted connection.
    fn scripted_broker() -> (ConnectorAgent, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = ConnectorConfig {
            broker_control: listener.local_addr().unwrap(),
            advertised_routes: vec![("10.1.0.0".parse().unwrap(), 16)],
            service_name: "db".into(),
            ..ConnectorConfig::default()
        };
        let agent = ConnectorAgent::new(&config).unwrap();
        (agent, listener)
    }

    fn read_message(reader: &mut BufReader<TcpStream>) -> ControlMessage {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    fn write_message(stream: &mut TcpStream, msg: &ControlMessage) {
        let mut json = serde_json::to_vec(msg).unwrap();
        json.push(b'\n');
        stream.write_all(&json).unwrap();
    }

    /// The normal version 2 exchange: Hello, Challenge, a Register signed
    /// over that nonce, RegisterAck.
    #[test]
    fn register_answers_the_broker_challenge() {
        let keypair = MlDsaKeyPair::generate().unwrap();
        let public = keypair.public_key.clone();
        let (mut agent, listener) = scripted_broker();
        let broker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            assert!(matches!(
                read_message(&mut reader),
                ControlMessage::Hello {
                    protocol_version: CONTROL_PROTOCOL_VERSION
                }
            ));
            let nonce = [0x5Au8; 32];
            write_message(
                &mut stream,
                &ControlMessage::Challenge {
                    protocol_version: CONTROL_PROTOCOL_VERSION,
                    nonce: dybervpn_protocol::b64::encode(nonce),
                },
            );
            let ControlMessage::Register {
                public_key,
                pq_public_key,
                mldsa_signature,
                advertised_routes,
                service_name,
                timestamp,
                nonce: echoed,
            } = read_message(&mut reader)
            else {
                panic!("expected Register");
            };
            assert_eq!(echoed, Some(dybervpn_protocol::b64::encode(nonce)));
            let key: [u8; 32] = dybervpn_protocol::b64::decode(&public_key)
                .unwrap()
                .try_into()
                .unwrap();
            let message = registration_signing_message(&RegistrationFields {
                nonce: &nonce,
                public_key: &key,
                pq_public_key: pq_public_key.as_deref(),
                advertised_routes: &advertised_routes,
                service_name: &service_name,
                timestamp,
            });
            let sig = dybervpn_protocol::b64::decode(&mldsa_signature.unwrap()).unwrap();
            let sig = dybervpn_protocol::MlDsaSignature::from_bytes(&sig).unwrap();
            assert!(dybervpn_protocol::select_backend()
                .mldsa_verify(
                    &public,
                    &message,
                    dybervpn_protocol::mldsa_context::CONNECTOR_REGISTER,
                    &sig
                )
                .unwrap());
            write_message(
                &mut stream,
                &ControlMessage::RegisterAck {
                    success: true,
                    error: None,
                },
            );
            stream
        });

        agent.register(&[9u8; 32], Some(&keypair)).unwrap();
        assert!(agent.is_registered());
        drop(broker.join().unwrap());
    }

    /// A DyberVPN 0.3 Broker cannot parse Hello and drops the connection: the
    /// connector names the version mismatch at once instead of hanging.
    #[test]
    fn register_with_a_v1_broker_names_the_version_mismatch() {
        let (mut agent, listener) = scripted_broker();
        let broker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            // What a 0.3 Broker does with a line it cannot parse.
            drop(stream);
            line
        });

        let started = Instant::now();
        let err = agent.register(&[9u8; 32], None).unwrap_err();
        assert!(broker.join().unwrap().contains("\"Hello\""));
        let text = err.to_string();
        assert!(text.contains("version mismatch"), "{}", text);
        assert!(text.contains("upgrade the Broker"), "{}", text);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!agent.is_registered());
    }

    /// A Broker that speaks another version, or refuses ours, is reported.
    #[test]
    fn challenge_version_and_refusals_are_reported() {
        for (reply, expect) in [
            (
                ControlMessage::Challenge {
                    protocol_version: 3,
                    nonce: dybervpn_protocol::b64::encode([0u8; 32]),
                },
                "version mismatch",
            ),
            (
                ControlMessage::Challenge {
                    protocol_version: CONTROL_PROTOCOL_VERSION,
                    nonce: dybervpn_protocol::b64::encode([0u8; 16]),
                },
                "32 bytes",
            ),
            (
                ControlMessage::RegisterAck {
                    success: false,
                    error: Some("control protocol version mismatch: test".into()),
                },
                "version mismatch: test",
            ),
        ] {
            let (mut agent, listener) = scripted_broker();
            let broker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let _hello = read_message(&mut reader);
                write_message(&mut stream, &reply);
                stream
            });
            let err = agent.register(&[9u8; 32], None).unwrap_err();
            assert!(err.to_string().contains(expect), "{}", err);
            drop(broker.join().unwrap());
        }
    }
}

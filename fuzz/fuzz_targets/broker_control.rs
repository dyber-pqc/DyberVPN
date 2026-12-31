//! The Broker's TCP control plane, unauthenticated and network-facing:
//! bounded NDJSON line reading, `ControlMessage` parsing, the registration
//! challenge (control protocol v2: `Hello` → `Challenge`, single-use
//! per-connection nonces, version-mismatch answers to v1 `Register`s),
//! connector registration (key decoding, service-name validation,
//! revocation and key-age checks, the connector allowlist, the ML-DSA
//! signature over the challenge and every field, route parsing and
//! authorization), heartbeats and disconnects.
//!
//! Three Brokers (classic, hybrid, pq-only) run for the whole session
//! (`Broker::run`); every input is one TCP connection: the bytes are sent,
//! the write side is shut down, and the reply is read to the end. The
//! Broker must close the connection once it has seen the end of the input.
//!
//! Input: one byte selecting the Broker, then the stream. If the stream
//! contains `@NONCE@` or `@SIG@`, the harness first sends a `Hello` itself
//! and reads the `Challenge`; then `@TS@` becomes a current timestamp,
//! `@NONCE@` that challenge's nonce and `@SIG@` the connector's valid
//! signature over the Register line it is in, so stored inputs keep
//! registering.

#![no_main]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dybervpn_broker::broker::Broker;
use dybervpn_fuzz::*;
use libfuzzer_sys::fuzz_target;

fn control_addrs() -> &'static [SocketAddr; 3] {
    static ADDRS: OnceLock<[SocketAddr; 3]> = OnceLock::new();
    ADDRS.get_or_init(|| {
        init_process();
        let rt = runtime();
        MODES.map(|mode| {
            let broker = rt
                .block_on(Broker::new(broker_config(mode, true)))
                .expect("broker");
            let broker = Arc::new(broker);
            let addr = broker.control_addr();
            rt.spawn(async move {
                if let Err(e) = broker.run().await {
                    panic!("broker stopped: {}", e);
                }
            });
            addr
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, stream)) = data.split_first() else {
        return;
    };
    let addr = control_addrs()[selector as usize % 3];

    let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let payload = if wants_challenge(stream) {
        let nonce =
            request_challenge(&mut conn).expect("the Broker answers Hello with a Challenge");
        substitute_registration(stream, &nonce)
    } else {
        substitute_registration(stream, &[0u8; 32])
    };
    // The Broker may close early (bad first message); then writing fails.
    let _ = conn.write_all(&payload);
    let _ = conn.shutdown(Shutdown::Write);

    let mut reply = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                panic!("control connection still open 30 s after the client's EOF");
            }
            Err(_) => break, // reset: the Broker closed with unread input
        }
    }

    // Every line the Broker writes is a ControlMessage.
    for line in reply.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        assert!(
            serde_json::from_slice::<dybervpn_tunnel::connector::ControlMessage>(line).is_ok(),
            "Broker sent an unparsable control line: {}",
            String::from_utf8_lossy(line)
        );
    }
});

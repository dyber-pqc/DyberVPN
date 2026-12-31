//! The connector's side of the control plane (`ConnectorAgent`): what a
//! connector does with the bytes it receives from "the Broker" over plain
//! TCP — the bounded line reader, `ControlMessage` parsing, the
//! registration exchange, heartbeats and disconnects.
//!
//! The harness is the Broker: it accepts the agent's connection on
//! loopback, sends the input and closes. The agent must return an error,
//! not hang or panic, whatever arrives.
//!
//! Input: one flag byte, then the stream.
//!   bit 0  register first (`ConnectorAgent::register`) — with bit 1 using
//!          the connector's ML-DSA key — then poll
//!   bit 2  send a heartbeat before polling

#![no_main]

use std::io::Write;
use std::net::{Shutdown, TcpListener};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dybervpn_fuzz::*;
use dybervpn_tunnel::connector::ConnectorAgent;
use dybervpn_tunnel::ConnectorConfig;
use libfuzzer_sys::fuzz_target;

fn listener() -> &'static TcpListener {
    static L: OnceLock<TcpListener> = OnceLock::new();
    L.get_or_init(|| {
        init_process();
        TcpListener::bind("127.0.0.1:0").expect("bind")
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, stream)) = data.split_first() else {
        return;
    };
    let listener = listener();
    let config = ConnectorConfig {
        broker_control: listener.local_addr().unwrap(),
        broker_public_key: identity(SERVER).public_bytes(),
        advertised_routes: vec![(std::net::IpAddr::V4(CONNECTOR_IP), 32)],
        service_name: "intranet".into(),
        heartbeat_interval: Duration::ZERO,
        ..ConnectorConfig::default()
    };

    let mut agent = ConnectorAgent::new(&config).expect("connect");
    let (mut broker_side, _) = listener.accept().expect("accept");
    let _ = broker_side.write_all(stream);
    let _ = broker_side.shutdown(Shutdown::Write);

    let started = Instant::now();
    let identity = identity(CONNECTOR);
    if flags & 1 != 0 {
        let keypair = (flags & 2 != 0).then_some(&identity.mldsa);
        let _ = agent.register(&identity.public_bytes(), keypair);
    }
    if flags & 4 != 0 {
        let _ = agent.maybe_heartbeat();
    }
    // Reads past the end of the stream fail, so this ends.
    for _ in 0..1024 {
        if agent.poll().is_err() {
            break;
        }
    }
    let _ = agent.is_registered();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "connector took {:?} on a closed stream",
        started.elapsed()
    );
    drop(agent);
});

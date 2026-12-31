//! End-to-end (real UDP sockets) tests of the Broker's unknown-endpoint
//! handshake path per operating mode (security audit BRK-10).

use boringtun::noise::{
    HybridHandshakeState, Tunn, TunnResult, HANDSHAKE_INIT_PQ, HANDSHAKE_RESP_PQ,
    HANDSHAKE_RESP_PQ_SZ,
};
use dybervpn_broker::broker::Broker;
use dybervpn_broker::config::BrokerConfig;
use dybervpn_broker::peer::PeerRole;
use dybervpn_protocol::OperatingMode;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

fn keypair() -> (StaticSecret, PublicKey) {
    let s = StaticSecret::random_from_rng(rand_core::OsRng);
    let p = PublicKey::from(&s);
    (s, p)
}

/// Start a broker in `mode` that authorizes `client`; returns the broker,
/// its UDP address and its static public key.
async fn start_broker(
    mode: OperatingMode,
    client: [u8; 32],
) -> (Arc<Broker>, SocketAddr, PublicKey) {
    let (bs, bp) = keypair();
    let config = BrokerConfig {
        listen_udp: "127.0.0.1:0".parse().unwrap(),
        listen_control: "127.0.0.1:0".parse().unwrap(),
        private_key: bs.to_bytes(),
        mode,
        authorized_clients: vec![client],
        allow_all_traffic: true,
        ..BrokerConfig::default()
    };
    let broker = Arc::new(Broker::new(config).await.expect("broker"));
    let addr = broker.local_addr().unwrap();
    let runner = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = runner.run().await;
    });
    (broker, addr, bp)
}

async fn recv_timeout(sock: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65535];
    match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

#[tokio::test]
async fn hybrid_client_completes_handshake_through_broker() {
    let (cs, cp) = keypair();
    let (broker, broker_addr, bp) = start_broker(OperatingMode::Hybrid, cp.to_bytes()).await;

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = sock.local_addr().unwrap();
    let mut client = Tunn::new_hybrid(
        cs,
        bp,
        None,
        None,
        1,
        None,
        HybridHandshakeState::new(OperatingMode::Hybrid),
    );

    let mut buf = vec![0u8; 65535];
    let init = match client.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("{:?}", other),
    };
    assert_eq!(
        u32::from_le_bytes([init[0], init[1], init[2], init[3]]),
        HANDSHAKE_INIT_PQ
    );
    sock.send_to(&init, broker_addr).await.unwrap();

    let resp = recv_timeout(&sock, Duration::from_secs(10))
        .await
        .expect("PQ handshake response from broker");
    assert_eq!(
        u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]),
        HANDSHAKE_RESP_PQ
    );
    assert_eq!(resp.len(), HANDSHAKE_RESP_PQ_SZ);

    let keepalive = match client.decapsulate(None, &resp, &mut buf) {
        TunnResult::WriteToNetwork(k) => k.to_vec(),
        other => panic!(
            "client failed to complete the hybrid handshake: {:?}",
            other
        ),
    };
    sock.send_to(&keepalive, broker_addr).await.unwrap();

    // The broker registered the client at its real endpoint.
    let ck = cp.to_bytes();
    let mut registered = false;
    for _ in 0..50 {
        if broker.peer_role(&ck) == Some(PeerRole::Client)
            && broker.peer_endpoint(&ck) == Some(client_addr)
        {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(registered, "client should be registered at {}", client_addr);
    assert_eq!(broker.client_count(), 1);
}

#[tokio::test]
async fn hybrid_broker_ignores_classic_init() {
    let (cs, cp) = keypair();
    let (broker, broker_addr, bp) = start_broker(OperatingMode::Hybrid, cp.to_bytes()).await;

    // A correctly keyed (valid MAC1) classic init from an authorized client
    // key: dropped purely because type 1 is not a hybrid-mode message.
    let mut classic = Tunn::new(cs, bp, None, None, 1, None);
    let mut buf = vec![0u8; 2048];
    let init = match classic.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("{:?}", other),
    };
    assert_eq!(u32::from_le_bytes([init[0], init[1], init[2], init[3]]), 1);

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&init, broker_addr).await.unwrap();
    assert!(
        recv_timeout(&sock, Duration::from_millis(500))
            .await
            .is_none(),
        "hybrid broker must not answer a classic init"
    );
    assert_eq!(broker.peer_count(), 0);
}

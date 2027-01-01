//! The ZTNA Broker's data plane (`Broker::process_datagram`): the per-mode
//! message-type allowlist, MAC1 / cookie check, initiator identification,
//! the client allowlist, handshakes for new and existing peers, endpoint
//! roaming, source-address binding and anti-spoofing, the access-control
//! policy, and stitching decrypted packets between clients and connectors.
//!
//! The harness plays client A, client C and (optionally) the connector with
//! real `Tunn`s; the Broker's answers are delivered back to whoever owns the
//! destination address, so sessions are real. With config bit 3 the Broker
//! also runs (`Broker::run`) and the connector registers on the TCP control
//! plane first, which is the only way a connector gets a tunnel.
//!   config bits 0-1  mode (0 classic, 1 hybrid, 2/3 pq-only)
//!   config bit 2     access-control policy (else allow_all_traffic)
//!   config bit 3     connector registers on the control plane
//!   config bit 4/5   client A / client C handshake at the start
//!   config bit 6     connector handshakes at the start (needs bit 3)

#![no_main]

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::Tunn;
use dybervpn_broker::broker::Broker;
use dybervpn_fuzz::*;
use dybervpn_tunnel::PolicyEngine;
use libfuzzer_sys::fuzz_target;

const PARTIES: [usize; 3] = [CLIENT_A, CLIENT_C, CONNECTOR];
const TUNNEL_IPS: [Ipv4Addr; 3] = [CLIENT_A_IP, CLIENT_C_IP, CONNECTOR_IP];
const DSTS: [Ipv4Addr; 5] = [
    CONNECTOR_IP,
    CLIENT_A_IP,
    CLIENT_C_IP,
    SERVER_IP,
    Ipv4Addr::new(192, 168, 200, 1),
];

fn home(k: usize) -> SocketAddr {
    format!("192.0.2.{}:{}", k + 1, 1001 + k).parse().unwrap()
}

fn broker_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
}

fn away() -> SocketAddr {
    "198.51.100.66:4444".parse().unwrap()
}

struct Harness {
    broker: Arc<Broker>,
    run_task: Option<tokio::task::JoinHandle<()>>,
    _control: Option<TcpStream>,
    parties: [Tunn; 3],
    endpoints: [SocketAddr; 3],
    history: History,
    buf: Vec<u8>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(task) = self.run_task.take() {
            task.abort();
        }
    }
}

impl Harness {
    fn new(config: u8) -> Self {
        init_process();
        let mode = mode_from((config & 3).min(2));
        let with_policy = config & 0x04 != 0;
        let rt = runtime();
        let mut broker = rt
            .block_on(Broker::new(broker_config(mode, !with_policy)))
            .expect("broker");
        if with_policy {
            broker.set_policy(PolicyEngine::new(&policy_config()));
        }
        let broker = Arc::new(broker);

        let mut run_task = None;
        let mut control = None;
        if config & 0x08 != 0 {
            let b = Arc::clone(&broker);
            run_task = Some(rt.spawn(async move {
                let _ = b.run().await;
            }));
            control = Some(register_connector(broker.control_addr()));
        }

        let server = identity(SERVER);
        let parties =
            PARTIES.map(|id| new_tunn(identity(id), server, mode, None, None, id as u32, None));
        Harness {
            broker,
            run_task,
            _control: control,
            parties,
            endpoints: [home(0), home(1), home(2)],
            history: History::new(),
            buf: vec![0u8; BUF],
        }
    }

    /// Send a datagram to the Broker and play out what follows.
    fn send_to_broker(&mut self, from: SocketAddr, datagram: &[u8]) {
        let mut queue = std::collections::VecDeque::from([(from, datagram.to_vec())]);
        let mut budget = 24;
        while let Some((src, d)) = queue.pop_front() {
            if budget == 0 {
                return;
            }
            budget -= 1;
            self.history.push(0, &d);
            for (dst, out) in self.broker.process_datagram(src, &d) {
                let Some(k) = self.endpoints.iter().position(|e| *e == dst) else {
                    continue;
                };
                let reply = deliver(&mut self.parties[k], Some(broker_ip()), &out, &mut self.buf);
                for s in reply.sends {
                    queue.push_back((self.endpoints[k], s));
                }
            }
        }
    }

    fn handshake(&mut self, k: usize, input: &mut Input) {
        let force = input.bool();
        if let Out::Network(mut init) =
            own(self.parties[k].format_handshake_initiation(&mut self.buf, force))
        {
            mutate_in_flight(&mut init, input, &identity(SERVER).public_bytes());
            self.send_to_broker(self.endpoints[k], &init);
        }
    }

    fn data(&mut self, k: usize, input: &mut Input) {
        let payload = inner_packet(input, TUNNEL_IPS[k], &DSTS);
        if let Out::Network(mut packet) = own(self.parties[k].encapsulate(&payload, &mut self.buf))
        {
            mutate_in_flight(&mut packet, input, &identity(SERVER).public_bytes());
            self.send_to_broker(self.endpoints[k], &packet);
        }
    }
}

/// Register the connector over TCP like `ConnectorAgent::register` (Hello,
/// Challenge, signed Register) and keep the connection open (closing it
/// removes the registration).
fn register_connector(control: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect_timeout(&control, Duration::from_secs(5))
        .expect("connect control plane");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let nonce = request_challenge(&mut stream).expect("registration challenge");
    stream
        .write_all(connector_register_line(&nonce, true).as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream.try_clone().unwrap())
        .read_line(&mut line)
        .expect("RegisterAck");
    assert!(
        line.contains("\"success\":true"),
        "connector registration failed: {}",
        line
    );
    stream
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let config = input.u8();
    let mut h = Harness::new(config);
    for (bit, k) in [(0x10, 0), (0x20, 1), (0x40, 2)] {
        if config & bit != 0 {
            h.handshake(k, &mut Input::new(&[1]));
        }
    }

    for _ in 0..48 {
        if input.is_empty() {
            break;
        }
        match input.u8() % 12 {
            op @ 0..=2 => h.data(op as usize, &mut input),
            op @ 3..=5 => h.handshake(op as usize - 3, &mut input),
            6 => {
                // Raw datagram from a party's address or a stranger's.
                let sel = input.u8() as usize % 4;
                let fix = input.bool();
                let mut datagram = input.chunk().to_vec();
                if fix {
                    fix_mac1(&mut datagram, &identity(SERVER).public_bytes());
                }
                let from = if sel == 3 { away() } else { h.endpoints[sel] };
                h.send_to_broker(from, &datagram);
            }
            7 => {
                let sel = input.u8();
                let from = input.u8() as usize % 4;
                if let Some((_, datagram)) = h.history.pick(sel).cloned() {
                    let from = if from == 3 { away() } else { h.endpoints[from] };
                    h.send_to_broker(from, &datagram);
                }
            }
            8 => h.broker.run_maintenance(),
            9 => {
                let k = input.u8() as usize % 3;
                if let Out::Network(p) = own(h.parties[k].update_timers(&mut h.buf)) {
                    h.send_to_broker(h.endpoints[k], &p);
                }
            }
            10 => {
                // A party moves to the stranger's address, or back home.
                let k = input.u8() as usize % 3;
                h.endpoints[k] = if h.endpoints[k] == away() {
                    home(k)
                } else {
                    away()
                };
                if h.endpoints.iter().filter(|e| **e == away()).count() > 1 {
                    h.endpoints[k] = home(k);
                }
            }
            _ => {
                let sel = input.u8();
                let from = input.u8() as usize % 3;
                if let Some((_, datagram)) = h.history.pick(sel).cloned() {
                    let mut datagram = datagram;
                    mutate_in_flight(&mut datagram, &mut input, &identity(SERVER).public_bytes());
                    h.send_to_broker(h.endpoints[from], &datagram);
                }
            }
        }
    }

    // Only configured identities can ever hold a peer entry.
    assert!(h.broker.peer_count() <= 3);
    assert!(h.broker.client_count() <= 2);
});

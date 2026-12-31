//! The VPN server daemon's UDP receive path (`Daemon::handle_udp_packet`
//! through the `fuzzing` hooks): shared rate limiter and cookie replies,
//! initiator lookup by decrypted static key (`parse_handshake_anon`),
//! routing by receiver index, endpoint roaming (only after authentication),
//! anti-spoofing of the inner source address, the access-control policy,
//! peer-to-peer forwarding, and the timers.
//!
//! A real daemon runs on 127.0.0.1 with two configured peers, client A and
//! client C, which the harness plays with real `Tunn`s on their own loopback
//! sockets; whatever the daemon sends is read back and answered, so whole
//! handshakes and forwarded sessions happen. The input is a config byte,
//! then a program of operations (see the match below).
//!   config bits 0-1  mode (0 classic, 1 hybrid, 2/3 pq-only)
//!   config bit 2     access-control policy enabled
//!   config bit 3     peers configured with their endpoints
//!   config bit 4/5   client A / C handshakes at the start
//!   config bit 6     client A uses a preshared key

#![no_main]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::OnceLock;

use boringtun::noise::Tunn;
use dybervpn_fuzz::*;
use dybervpn_protocol::OperatingMode;
use dybervpn_tunnel::{Daemon, PeerConfig, TunnelConfig};
use libfuzzer_sys::fuzz_target;

/// Client A, client C and a third address (an attacker, or where a client
/// roams to).
fn sockets() -> &'static [UdpSocket; 3] {
    static SOCKETS: OnceLock<[UdpSocket; 3]> = OnceLock::new();
    SOCKETS.get_or_init(|| {
        init_process();
        let bind = || {
            let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            s.set_nonblocking(true).unwrap();
            s
        };
        [bind(), bind(), bind()]
    })
}

fn addr(k: usize) -> SocketAddr {
    sockets()[k].local_addr().unwrap()
}

const PSK: [u8; 32] = [0x77; 32];

struct Harness {
    daemon: Daemon,
    daemon_ip: IpAddr,
    clients: [Tunn; 2],
    /// Which client the third socket belongs to, after a client roamed there.
    roamed: Option<usize>,
    history: History,
    buf: Vec<u8>,
    rbuf: Vec<u8>,
}

impl Harness {
    fn new(config: u8) -> Self {
        let mode = mode_from((config & 3).min(2));
        let server = identity(SERVER);
        let mut tc = TunnelConfig::new("dvpnfz0", server.secret_bytes)
            .with_mode(mode)
            .with_listen_addr("127.0.0.1:51820".parse().unwrap())
            .with_address(IpAddr::V4(SERVER_IP), 24);
        if mode != OperatingMode::Classic {
            tc = tc.with_pq_private_key(server.mlkem_secret.clone());
        }
        if mode == OperatingMode::PqOnly {
            tc = tc.with_mldsa_private_key(server.mldsa_secret());
        }
        for (k, (id, ip, name)) in [
            (CLIENT_A, CLIENT_A_IP, "client-a"),
            (CLIENT_C, CLIENT_C_IP, "client-c"),
        ]
        .into_iter()
        .enumerate()
        {
            let c = identity(id);
            let mut peer = PeerConfig::new(c.public_bytes())
                .with_name(name.into())
                .with_allowed_ip(IpAddr::V4(ip), 32);
            if mode != OperatingMode::Classic {
                peer = peer.with_pq_public_key(c.mlkem_public.clone());
            }
            if mode == OperatingMode::PqOnly {
                peer = peer.with_mldsa_public_key(c.mldsa_public());
            }
            if config & 0x08 != 0 {
                peer = peer.with_endpoint(addr(k));
            }
            if k == 0 && config & 0x40 != 0 {
                peer.preshared_key = Some(PSK);
            }
            tc = tc.with_peer(peer);
        }

        let mut daemon = Daemon::new(tc).expect("daemon config");
        if config & 0x04 != 0 {
            daemon.set_policy(policy_config());
        }
        let daemon_addr = daemon.fuzz_init_loopback().expect("daemon init");

        let psk_a = (config & 0x40 != 0).then_some(PSK);
        let clients = [
            new_tunn(identity(CLIENT_A), server, mode, psk_a, None, 1, None),
            new_tunn(identity(CLIENT_C), server, mode, None, None, 2, None),
        ];
        let mut h = Harness {
            daemon,
            daemon_ip: daemon_addr.ip(),
            clients,
            roamed: None,
            history: History::new(),
            buf: vec![0u8; BUF],
            rbuf: vec![0u8; BUF],
        };
        h.flush_sockets();
        h
    }

    /// Drop datagrams left over from an earlier input.
    fn flush_sockets(&mut self) {
        for s in sockets() {
            while s.recv_from(&mut self.rbuf).is_ok() {}
        }
    }

    fn send_to_daemon(&mut self, from: usize, datagram: &[u8]) {
        self.history.push(from, datagram);
        self.daemon.fuzz_handle_udp_packet(datagram, addr(from));
    }

    /// Read what the daemon sent and let the clients answer, until quiet.
    fn settle(&mut self) {
        let mut budget = 32;
        loop {
            let mut any = false;
            for k in 0..3 {
                while let Ok((n, _)) = sockets()[k].recv_from(&mut self.rbuf) {
                    any = true;
                    let owner = if k == 2 { self.roamed } else { Some(k) };
                    let Some(c) = owner else { continue };
                    let datagram = self.rbuf[..n].to_vec();
                    let d = deliver(
                        &mut self.clients[c],
                        Some(self.daemon_ip),
                        &datagram,
                        &mut self.buf,
                    );
                    for s in d.sends {
                        if budget == 0 {
                            return;
                        }
                        budget -= 1;
                        self.send_to_daemon(k, &s);
                    }
                }
            }
            if !any || budget == 0 {
                return;
            }
        }
    }

    /// The socket client `c` currently sends from.
    fn socket_of(&self, c: usize) -> usize {
        if self.roamed == Some(c) {
            2
        } else {
            c
        }
    }

    fn client_handshake(&mut self, c: usize, input: &mut Input) {
        let force = input.bool();
        if let Out::Network(mut init) =
            own(self.clients[c].format_handshake_initiation(&mut self.buf, force))
        {
            mutate_in_flight(&mut init, input, &identity(SERVER).public_bytes());
            let from = self.socket_of(c);
            self.send_to_daemon(from, &init);
        }
        self.settle();
    }

    fn client_data(&mut self, c: usize, input: &mut Input) {
        let src = [CLIENT_A_IP, CLIENT_C_IP][c];
        let payload = inner_packet(input, src, &[SERVER_IP, CLIENT_A_IP, CLIENT_C_IP]);
        if let Out::Network(mut packet) = own(self.clients[c].encapsulate(&payload, &mut self.buf))
        {
            mutate_in_flight(&mut packet, input, &identity(SERVER).public_bytes());
            let from = self.socket_of(c);
            self.send_to_daemon(from, &packet);
        }
        self.settle();
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let config = input.u8();
    let mut h = Harness::new(config);
    if config & 0x10 != 0 {
        h.client_handshake(0, &mut Input::new(&[1]));
    }
    if config & 0x20 != 0 {
        h.client_handshake(1, &mut Input::new(&[1]));
    }

    for _ in 0..48 {
        if input.is_empty() {
            break;
        }
        match input.u8() % 11 {
            0 => h.client_data(0, &mut input),
            1 => h.client_data(1, &mut input),
            2 => {
                // Raw datagram from any of the three addresses.
                let from = input.u8() as usize % 3;
                let fix = input.bool();
                let mut datagram = input.chunk().to_vec();
                if fix {
                    fix_mac1(&mut datagram, &identity(SERVER).public_bytes());
                }
                h.send_to_daemon(from, &datagram);
                h.settle();
            }
            3 => h.client_handshake(0, &mut input),
            4 => h.client_handshake(1, &mut input),
            5 => {
                // Replay an earlier datagram, from its sender or elsewhere.
                let sel = input.u8();
                let from = input.u8() as usize % 4;
                if let Some((orig, datagram)) = h.history.pick(sel).cloned() {
                    let from = if from == 3 { orig } else { from };
                    h.send_to_daemon(from, &datagram);
                    h.settle();
                }
            }
            6 => {
                h.daemon.fuzz_handle_timers();
                h.settle();
            }
            7 => {
                h.daemon.fuzz_initiate_handshakes();
                h.settle();
            }
            8 => {
                let c = input.u8() as usize & 1;
                if let Out::Network(p) = own(h.clients[c].update_timers(&mut h.buf)) {
                    let from = h.socket_of(c);
                    h.send_to_daemon(from, &p);
                }
                h.settle();
            }
            9 => {
                // Client roams to the third address (or back).
                let c = input.u8() as usize & 1;
                h.roamed = if h.roamed == Some(c) { None } else { Some(c) };
            }
            _ => {
                // Splice: corrupt an earlier datagram, MAC1 optionally fixed.
                let sel = input.u8();
                if let Some((from, datagram)) = h.history.pick(sel).cloned() {
                    let mut datagram = datagram;
                    mutate_in_flight(&mut datagram, &mut input, &identity(SERVER).public_bytes());
                    h.send_to_daemon(from, &datagram);
                    h.settle();
                }
            }
        }
    }
});

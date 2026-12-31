//! Stateful two-party `Tunn` session. Client A and the server first complete
//! a real handshake in the selected mode, then the input is a program of
//! operations: data both ways with in-flight corruption, raw datagrams,
//! re-handshakes in either direction whose initiation and response
//! (types 1/2, 5/6 incl. the ML-KEM ciphertext, 7/8 incl. the ML-DSA
//! signature) can be corrupted with MAC1 recomputed, replays and splices of
//! earlier datagrams, timer ticks, and cookie replies (small rate limit).
//!
//! Input: one config byte, then operations.
//!   config bits 0-1  mode (0 classic, 1 hybrid, 2/3 pq-only)
//!   config bit 2     preshared key on both sides
//!   config bit 3     rate limit of 3 handshakes per tunnel (cookie path)
//!   config bit 4     persistent keepalive
//!
//! Oracles besides crashes: the initial handshake must succeed, every
//! datagram a tunnel emits must parse, and an uncorrupted data packet must
//! decrypt to (a prefix of) what was sent.

#![no_main]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::Tunn;
use dybervpn_fuzz::*;
use libfuzzer_sys::fuzz_target;

/// Party 0 is client A, party 1 the server.
struct World {
    tunns: [Tunn; 2],
    pubs: [[u8; 32]; 2],
    addrs: [IpAddr; 2],
    tunnel_ips: [Ipv4Addr; 2],
    history: History,
    buf: Vec<u8>,
}

impl World {
    fn check_emitted(sends: &[Vec<u8>]) {
        for s in sends {
            assert!(
                Tunn::parse_incoming_packet(s).is_ok(),
                "tunnel emitted an unparsable datagram: {}",
                hex::encode(&s[..s.len().min(64)])
            );
        }
    }

    fn deliver(&mut self, to: usize, datagram: &[u8]) -> Delivery {
        self.history.push(to, datagram);
        let src = Some(self.addrs[1 - to]);
        let d = deliver(&mut self.tunns[to], src, datagram, &mut self.buf);
        Self::check_emitted(&d.sends);
        d
    }

    /// Deliver datagrams and whatever they trigger, back and forth.
    fn pump(&mut self, mut queue: VecDeque<(usize, Vec<u8>)>) {
        let mut budget = 16;
        while let Some((to, datagram)) = queue.pop_front() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let d = self.deliver(to, &datagram);
            queue.extend(d.sends.into_iter().map(|s| (1 - to, s)));
        }
    }

    fn send_data(&mut self, from: usize, input: &mut Input) {
        let to = 1 - from;
        let payload = inner_packet(input, self.tunnel_ips[from], &[self.tunnel_ips[to]]);
        let packet = match own(self.tunns[from].encapsulate(&payload, &mut self.buf)) {
            Out::Network(p) => p,
            _ => return,
        };
        let is_data = message_type(&packet) == Some(4);
        let mut packet = packet;
        let corrupted = mutate_in_flight(&mut packet, input, &self.pubs[to]);
        let d = self.deliver(to, &packet);
        if is_data && !corrupted {
            if let Out::Tunnel(ref plain) = d.result {
                // validate_decapsulated_packet trims to the IP length field;
                // anything past the payload can only be zero padding.
                let n = plain.len().min(payload.len());
                assert_eq!(&plain[..n], &payload[..n], "data packet decrypted wrongly");
                assert!(plain[n..].iter().all(|&b| b == 0), "garbage after payload");
            }
        }
        self.pump(d.sends.into_iter().map(|s| (from, s)).collect());
    }

    fn handshake(&mut self, initiator: usize, input: &mut Input) {
        let responder = 1 - initiator;
        let force = input.bool();
        let mut init =
            match own(self.tunns[initiator].format_handshake_initiation(&mut self.buf, force)) {
                Out::Network(p) => p,
                _ => return,
            };
        mutate_in_flight(&mut init, input, &self.pubs[responder]);
        let d = self.deliver(responder, &init);
        let mut queue = VecDeque::new();
        for mut s in d.sends {
            mutate_in_flight(&mut s, input, &self.pubs[initiator]);
            queue.push_back((initiator, s));
        }
        self.pump(queue);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let config = input.u8();
    let mode = mode_from((config & 3).min(2));
    let psk = (config & 0x04 != 0).then_some([0x33; 32]);
    let limit = if config & 0x08 != 0 { 3 } else { u64::MAX };
    let keepalive = (config & 0x10 != 0).then_some(1);

    let a = identity(CLIENT_A);
    let s = identity(SERVER);
    let la = Arc::new(RateLimiter::new(&a.public, limit));
    let ls = Arc::new(RateLimiter::new(&s.public, limit));
    let mut world = World {
        tunns: [
            new_tunn(a, s, mode, psk, keepalive, 1, Some(la)),
            new_tunn(s, a, mode, psk, keepalive, 2, Some(ls)),
        ],
        pubs: [a.public_bytes(), s.public_bytes()],
        addrs: [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        ],
        tunnel_ips: [CLIENT_A_IP, SERVER_IP],
        history: History::new(),
        buf: vec![0u8; BUF],
    };

    let [t0, t1] = &mut world.tunns;
    let msgs = complete_handshake(t0, world.addrs[0], t1, world.addrs[1], &mut world.buf)
        .unwrap_or_else(|| panic!("initial {:?} handshake failed", mode));
    world.history.push(1, &msgs[0]);
    world.history.push(0, &msgs[1]);
    world.history.push(1, &msgs[2]);

    for _ in 0..48 {
        if input.is_empty() {
            break;
        }
        match input.u8() % 10 {
            0 => world.send_data(0, &mut input),
            1 => world.send_data(1, &mut input),
            2 => {
                // Raw datagram from the network to either party.
                let to = input.u8() as usize & 1;
                let fix = input.bool();
                let mut datagram = input.chunk().to_vec();
                if fix {
                    fix_mac1(&mut datagram, &world.pubs[to]);
                }
                let d = world.deliver(to, &datagram);
                world.pump(d.sends.into_iter().map(|s| (1 - to, s)).collect());
            }
            3 => world.handshake(0, &mut input),
            4 => world.handshake(1, &mut input),
            5 => {
                // Replay an earlier datagram to its receiver or the other party.
                let sel = input.u8();
                let swap = input.bool();
                if let Some((to, datagram)) = world.history.pick(sel).cloned() {
                    let to = if swap { 1 - to } else { to };
                    let d = world.deliver(to, &datagram);
                    world.pump(d.sends.into_iter().map(|s| (1 - to, s)).collect());
                }
            }
            6 => {
                // Splice: corrupt an earlier datagram and deliver it again.
                let sel = input.u8();
                if let Some((to, datagram)) = world.history.pick(sel).cloned() {
                    let mut datagram = datagram;
                    mutate_in_flight(&mut datagram, &mut input, &world.pubs[to]);
                    let d = world.deliver(to, &datagram);
                    world.pump(d.sends.into_iter().map(|s| (1 - to, s)).collect());
                }
            }
            7 => {
                let mut queue = VecDeque::new();
                for who in 0..2 {
                    if let Out::Network(p) = own(world.tunns[who].update_timers(&mut world.buf)) {
                        queue.push_back((1 - who, p));
                    }
                }
                world.pump(queue);
            }
            8 => {
                let who = input.u8() as usize & 1;
                let sends = drain(&mut world.tunns[who], &mut world.buf);
                World::check_emitted(&sends);
                world.pump(sends.into_iter().map(|s| (1 - who, s)).collect());
            }
            _ => {
                let who = input.u8() as usize & 1;
                let _ = world.tunns[who].stats();
                let _ = world.tunns[who].is_expired();
            }
        }
    }
});

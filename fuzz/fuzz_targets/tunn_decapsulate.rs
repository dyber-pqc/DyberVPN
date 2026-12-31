//! One datagram from the network into a fresh `boringtun::noise::Tunn`:
//! `Tunn::decapsulate` (rate limiter / MAC1 / MAC2 / cookie reply, packet
//! parsing, mode gating, handshake initiation and response processing for
//! classic, hybrid ML-KEM and PQ-only ML-DSA messages, data packets).
//!
//! Input: one flag byte, then the datagram.
//!   bits 0-1  mode: 0 classic, 1 hybrid, 2 pq-only, 3 = by message type
//!   bit 2     recompute MAC1 for the receiver (reach the handshake code)
//!   bit 3     rate limiter under load (MAC2 / cookie reply path)
//!   bit 4     no source address (under load: UnderLoad error)
//!   bit 5     the tunnel sent an initiation first (InitSent state)
//!   bit 6     the tunnel is the initiator side (key pair A -> server)
//!   bit 7     use a preshared key
//!
//! The tunnel is the server (or, with bit 6, client A) with deterministic
//! keys, so handshake initiations captured by `gen_corpus` decrypt and
//! verify.

#![no_main]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use boringtun::noise::rate_limiter::RateLimiter;
use dybervpn_fuzz::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, datagram)) = data.split_first() else {
        return;
    };
    let mode = match flags & 3 {
        3 => mode_for_datagram(datagram),
        m => mode_from(m),
    };
    let (local, peer) = if flags & 0x40 != 0 {
        (identity(CLIENT_A), identity(SERVER))
    } else {
        (identity(SERVER), identity(CLIENT_A))
    };
    let limit = if flags & 0x08 != 0 { 0 } else { u64::MAX };
    let limiter = Arc::new(RateLimiter::new(&local.public, limit));
    let psk = (flags & 0x80 != 0).then_some([0x5A; 32]);
    let mut tunn = new_tunn(local, peer, mode, psk, None, 7, Some(limiter));

    let mut buf = vec![0u8; BUF];
    if flags & 0x20 != 0 {
        let _ = tunn.format_handshake_initiation(&mut buf, false);
    }

    let mut packet = datagram.to_vec();
    if flags & 0x04 != 0 {
        fix_mac1(&mut packet, &local.public_bytes());
    }
    let src = (flags & 0x10 == 0).then_some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));

    let delivery = deliver(&mut tunn, src, &packet, &mut buf);
    // Whatever the tunnel answers must itself be a well-formed message.
    for send in &delivery.sends {
        assert!(
            boringtun::noise::Tunn::parse_incoming_packet(send).is_ok(),
            "tunnel emitted an unparsable datagram: {}",
            hex::encode(&send[..send.len().min(64)])
        );
    }
    let _ = tunn.update_timers(&mut buf);
    let _ = tunn.stats();
});

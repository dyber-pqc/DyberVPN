//! The stateless handshake-message parsers, each called directly:
//! `Tunn::parse_incoming_packet` (types 1-8), the PQ parsers
//! `HandshakeInitPq` / `HandshakeResponsePq` / `HandshakeInitPqAuth` /
//! `HandshakeResponsePqAuth::parse`, `RateLimiter::verify_packet` (MAC1,
//! MAC2, cookie reply), `Tunn::dst_address`, and
//! `handshake::parse_handshake_anon` — the unauthenticated initiator lookup
//! that the daemon and the Broker run on the classic prefix of every
//! initiation (types 1, 5 and 7) before choosing a tunnel.
//!
//! Input: one selector byte, then the message.
//!   selector 0       the message as is
//!   selector 1-8     force type N: set bytes 0..4 and pad/truncate the
//!                    message to that type's exact size
//!   bit 4 (0x10)     recompute MAC1 for the server key
//!   bit 5 (0x20)     rate limiter under load

#![no_main]

use std::net::{IpAddr, Ipv6Addr};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::hybrid_handshake::{
    HandshakeInitPq, HandshakeInitPqAuth, HandshakeResponsePq, HandshakeResponsePqAuth,
};
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{
    Packet, Tunn, HANDSHAKE_INIT_PQ_AUTH_SZ, HANDSHAKE_INIT_PQ_SZ, HANDSHAKE_RESP_PQ_AUTH_SZ,
    HANDSHAKE_RESP_PQ_SZ,
};
use dybervpn_fuzz::*;
use libfuzzer_sys::fuzz_target;

fn size_of_type(t: u8) -> usize {
    match t {
        1 => 148,
        2 => 92,
        3 => 64,
        4 => 32,
        5 => HANDSHAKE_INIT_PQ_SZ,
        6 => HANDSHAKE_RESP_PQ_SZ,
        7 => HANDSHAKE_INIT_PQ_AUTH_SZ,
        _ => HANDSHAKE_RESP_PQ_AUTH_SZ,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let mut msg = body.to_vec();
    let forced = selector & 0x0F;
    if (1..=8).contains(&forced) {
        let size = size_of_type(forced);
        msg.resize(size.max(4), 0);
        msg[0..4].copy_from_slice(&u32::from(forced).to_le_bytes());
        if forced == 4 {
            // Data packets have a minimum, not an exact size: keep the body.
            msg.extend_from_slice(body.get(32..).unwrap_or_default());
        }
    }
    let server = identity(SERVER);
    if selector & 0x10 != 0 {
        fix_mac1(&mut msg, &server.public_bytes());
    }

    // Exact-size parsers. Each must agree with parse_incoming_packet.
    let init_pq = HandshakeInitPq::parse(&msg).is_ok();
    let resp_pq = HandshakeResponsePq::parse(&msg).is_ok();
    let init_auth = HandshakeInitPqAuth::parse(&msg).is_ok();
    let resp_auth = HandshakeResponsePqAuth::parse(&msg).is_ok();

    let parsed = Tunn::parse_incoming_packet(&msg);
    match &parsed {
        Ok(Packet::HandshakeInit(init)) => {
            let _ = parse_handshake_anon(&server.secret, &server.public, init);
        }
        Ok(Packet::HandshakeInitPq(_)) => assert!(init_pq),
        Ok(Packet::HandshakeResponsePq(_)) => assert!(resp_pq),
        Ok(Packet::HandshakeInitPqAuth(_)) => assert!(init_auth),
        Ok(Packet::HandshakeResponsePqAuth(_)) => assert!(resp_auth),
        _ => {}
    }
    if init_pq || resp_pq || init_auth || resp_auth {
        assert!(
            parsed.is_ok(),
            "PQ parser accepted what parse_incoming_packet rejects"
        );
    }

    // The initiator lookup on the classic prefix, as the daemon and Broker do.
    if msg.len() >= 148 {
        let mut classic = [0u8; 148];
        classic.copy_from_slice(&msg[..148]);
        classic[..4].copy_from_slice(&1u32.to_le_bytes());
        if let Ok(Packet::HandshakeInit(init)) = Tunn::parse_incoming_packet(&classic) {
            let _ = parse_handshake_anon(&server.secret, &server.public, &init);
        }
    }

    let limit = if selector & 0x20 != 0 { 0 } else { u64::MAX };
    let limiter = RateLimiter::new(&server.public, limit);
    let mut cookie = [0u8; 64];
    let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));
    if let Err(boringtun::noise::TunnResult::WriteToNetwork(reply)) =
        limiter.verify_packet(Some(src), &msg, &mut cookie)
    {
        assert_eq!(
            message_type(reply),
            Some(3),
            "rate limiter replied with a non-cookie"
        );
        assert_eq!(reply.len(), 64);
    }
    let _ = limiter.verify_packet(None, &msg, &mut cookie);

    let _ = Tunn::dst_address(body);
});

use super::handshake::{b2s_hash, b2s_keyed_mac_16, b2s_keyed_mac_16_2, b2s_mac_24};
use crate::noise::handshake::{LABEL_COOKIE, LABEL_MAC1};
use crate::noise::{HandshakeInit, HandshakeResponse, Packet, Tunn, TunnResult, WireGuardError};

#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

use aead::generic_array::GenericArray;
use aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305};
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};

const COOKIE_REFRESH: u64 = 128; // Use 128 and not 120 so the compiler can optimize out the division
const COOKIE_SIZE: usize = 16;
const COOKIE_NONCE_SIZE: usize = 24;

/// How often should reset count in seconds
const RESET_PERIOD: u64 = 1;

type Cookie = [u8; COOKIE_SIZE];

/// Constant-time comparison of two slices
/// Returns Ok(()) if slices are equal, Err(()) if not
#[inline(never)]
fn constant_time_compare(a: &[u8], b: &[u8]) -> Result<(), ()> {
    if a.len() != b.len() {
        return Err(());
    }

    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }

    // Use volatile read to prevent compiler from optimizing
    let result = std::hint::black_box(result);

    if result == 0 {
        Ok(())
    } else {
        Err(())
    }
}

/// There are two places where WireGuard requires "randomness" for cookies
/// * The 24 byte nonce in the cookie massage - here the only goal is to avoid nonce reuse
/// * A secret value that changes every two minutes
///
/// Because the main goal of the cookie is simply for a party to prove ownership of an IP address
/// we can relax the randomness definition a bit, in order to avoid locking, because using less
/// resources is the main goal of any DoS prevention mechanism.
/// In order to avoid locking and calls to rand we derive pseudo random values using the AEAD and
/// some counters.
pub struct RateLimiter {
    /// The key we use to derive the nonce
    nonce_key: [u8; 32],
    /// The key we use to derive the cookie
    secret_key: [u8; 16],
    start_time: Instant,
    /// A single 64 bit counter (should suffice for many years)
    nonce_ctr: AtomicU64,
    mac1_key: [u8; 32],
    cookie_key: Key,
    limit: u64,
    /// The counter since last reset
    count: AtomicU64,
    /// The time last reset was performed on this rate limiter
    last_reset: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(public_key: &crate::x25519::PublicKey, limit: u64) -> Self {
        let mut secret_key = [0u8; 16];
        OsRng.fill_bytes(&mut secret_key);
        RateLimiter {
            nonce_key: Self::rand_bytes(),
            secret_key,
            start_time: Instant::now(),
            nonce_ctr: AtomicU64::new(0),
            mac1_key: b2s_hash(LABEL_MAC1, public_key.as_bytes()),
            cookie_key: b2s_hash(LABEL_COOKIE, public_key.as_bytes()).into(),
            limit,
            count: AtomicU64::new(0),
            last_reset: Mutex::new(Instant::now()),
        }
    }

    fn rand_bytes() -> [u8; 32] {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    }

    /// Reset packet count (ideally should be called with a period of 1 second)
    pub fn reset_count(&self) {
        // The rate limiter is not very accurate, but at the scale we care about it doesn't matter much
        let current_time = Instant::now();
        let mut last_reset_time = self.last_reset.lock();
        if current_time.duration_since(*last_reset_time).as_secs() >= RESET_PERIOD {
            self.count.store(0, Ordering::SeqCst);
            *last_reset_time = current_time;
        }
    }

    /// Compute the correct cookie value based on the current secret value and the source IP
    fn current_cookie(&self, addr: IpAddr) -> Cookie {
        let mut addr_bytes = [0u8; 16];

        match addr {
            IpAddr::V4(a) => addr_bytes[..4].copy_from_slice(&a.octets()[..]),
            IpAddr::V6(a) => addr_bytes[..].copy_from_slice(&a.octets()[..]),
        }

        // The current cookie for a given IP is the MAC(responder.changing_secret_every_two_minutes, initiator.ip_address)
        // First we derive the secret from the current time, the value of cur_counter would change with time.
        let cur_counter = Instant::now().duration_since(self.start_time).as_secs() / COOKIE_REFRESH;

        // Next we derive the cookie
        b2s_keyed_mac_16_2(&self.secret_key, &cur_counter.to_le_bytes(), &addr_bytes)
    }

    fn nonce(&self) -> [u8; COOKIE_NONCE_SIZE] {
        let ctr = self.nonce_ctr.fetch_add(1, Ordering::Relaxed);

        b2s_mac_24(&self.nonce_key, &ctr.to_le_bytes())
    }

    fn is_under_load(&self) -> bool {
        self.count.fetch_add(1, Ordering::SeqCst) >= self.limit
    }

    pub(crate) fn format_cookie_reply<'a>(
        &self,
        idx: u32,
        cookie: Cookie,
        mac1: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < super::COOKIE_REPLY_SZ {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (nonce, rest) = rest.split_at_mut(24);
        let (encrypted_cookie, _) = rest.split_at_mut(16 + 16);

        // msg.message_type = 3
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&super::COOKIE_REPLY.to_le_bytes());
        // msg.receiver_index = little_endian(initiator.sender_index)
        receiver_index.copy_from_slice(&idx.to_le_bytes());
        nonce.copy_from_slice(&self.nonce()[..]);

        let cipher = XChaCha20Poly1305::new(&self.cookie_key);

        let iv = GenericArray::from_slice(nonce);

        encrypted_cookie[..16].copy_from_slice(&cookie);
        let tag = cipher
            .encrypt_in_place_detached(iv, mac1, &mut encrypted_cookie[..16])
            .map_err(|_| WireGuardError::DestinationBufferTooSmall)?;

        encrypted_cookie[16..].copy_from_slice(&tag);

        Ok(&mut dst[..super::COOKIE_REPLY_SZ])
    }

    /// Verify the MAC fields on the datagram, and apply rate limiting if needed
    pub fn verify_packet<'a, 'b>(
        &self,
        src_addr: Option<IpAddr>,
        src: &'a [u8],
        dst: &'b mut [u8],
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let packet = Tunn::parse_incoming_packet(src)?;

        // Determine MAC1/MAC2 parameters for every handshake message type —
        // classic AND post-quantum (security audit H1). Previously only the
        // two classic types were MAC1-verified and rate-limited; the PQ types
        // fell straight through, letting an off-path attacker flood expensive
        // ML-KEM/ML-DSA handshakes with no cheap MAC1 gate and no cookie/rate
        // limiting (CPU-exhaustion DoS + amplification).
        //
        // For classic messages MAC1/MAC2 are the trailing 32 bytes. For PQ
        // messages the ML-KEM material is appended *after* the MACs, so the
        // MACs sit at the fixed classic-message offset. Crucially, PQ messages
        // compute their MACs over the classic header carrying the *original*
        // message type (1 or 2) and only afterwards overwrite bytes 0..4 with
        // the PQ type — so we reconstruct the original type before verifying.
        //
        // Returns (mac1_offset, classic_message_type, sender_idx).
        let mac_params: Option<(usize, u32, u32)> = match &packet {
            Packet::HandshakeInit(HandshakeInit { sender_idx, .. }) => Some((
                super::HANDSHAKE_INIT_SZ - 32,
                super::HANDSHAKE_INIT,
                *sender_idx,
            )),
            Packet::HandshakeResponse(HandshakeResponse { sender_idx, .. }) => Some((
                super::HANDSHAKE_RESP_SZ - 32,
                super::HANDSHAKE_RESP,
                *sender_idx,
            )),
            Packet::HandshakeInitPq(p) => Some((
                super::HANDSHAKE_INIT_SZ - 32,
                super::HANDSHAKE_INIT,
                p.sender_idx,
            )),
            Packet::HandshakeInitPqAuth(p) => Some((
                super::HANDSHAKE_INIT_SZ - 32,
                super::HANDSHAKE_INIT,
                p.sender_idx,
            )),
            Packet::HandshakeResponsePq(p) => Some((
                super::HANDSHAKE_RESP_SZ - 32,
                super::HANDSHAKE_RESP,
                p.sender_idx,
            )),
            Packet::HandshakeResponsePqAuth(p) => Some((
                super::HANDSHAKE_RESP_SZ - 32,
                super::HANDSHAKE_RESP,
                p.sender_idx,
            )),
            _ => None,
        };

        if let Some((mac1_off, classic_type, sender_idx)) = mac_params {
            if src.len() < mac1_off + 32 {
                return Err(TunnResult::Err(WireGuardError::InvalidPacket));
            }

            // Reconstruct the classic header (bytes preceding MAC1) with the
            // original message type. For classic packets this leaves the bytes
            // unchanged; for PQ packets it restores type 1/2 so the MAC matches
            // what the sender computed. Max header length is 116 (init).
            let mut header_buf = [0u8; super::HANDSHAKE_INIT_SZ - 32];
            let header = &mut header_buf[..mac1_off];
            header.copy_from_slice(&src[..mac1_off]);
            header[0..4].copy_from_slice(&classic_type.to_le_bytes());

            let mac1 = &src[mac1_off..mac1_off + 16];
            let mac2 = &src[mac1_off + 16..mac1_off + 32];

            let computed_mac1 = b2s_keyed_mac_16(&self.mac1_key, header);
            constant_time_compare(&computed_mac1[..16], mac1)
                .map_err(|_| TunnResult::Err(WireGuardError::InvalidMac))?;

            if self.is_under_load() {
                let addr = match src_addr {
                    None => return Err(TunnResult::Err(WireGuardError::UnderLoad)),
                    Some(addr) => addr,
                };

                // Only given an address can we validate mac2
                let cookie = self.current_cookie(addr);
                let computed_mac2 = b2s_keyed_mac_16_2(&cookie, header, mac1);

                if constant_time_compare(&computed_mac2[..16], mac2).is_err() {
                    let cookie_packet = self
                        .format_cookie_reply(sender_idx, cookie, mac1, dst)
                        .map_err(TunnResult::Err)?;
                    return Err(TunnResult::WriteToNetwork(cookie_packet));
                }
            }
        }

        Ok(packet)
    }
}

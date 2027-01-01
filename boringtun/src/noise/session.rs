// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::errors::WireGuardError;
use parking_lot::Mutex;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroize;

/// A data-plane session: the two ChaCha20-Poly1305 keys of one handshake.
///
/// The keys are wiped when the session is dropped (audit CRYPTO-8), and the
/// chaining key as soon as it is no longer needed. Nothing here allocates or
/// does extra work per packet.
pub struct Session {
    pub(crate) receiving_index: u32,
    sending_index: u32,
    receiver: LessSafeKey,
    sender: LessSafeKey,
    sending_key_counter: AtomicUsize,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
    /// Post-Noise chaining key, kept only until the hybrid session keys are
    /// derived from it (see [`Session::forget_chaining_key`]).
    chaining_key: [u8; 32],
}

// `wipe_aead_key` overwrites a `LessSafeKey` in place without running its
// destructor; that is only sound while the key owns no heap memory or other
// resources. ring 0.17 keeps the expanded key inline; fail the build if a
// later version changes that.
const _: () = assert!(!std::mem::needs_drop::<LessSafeKey>());

/// Overwrite a ring AEAD key with the all-zero key.
///
/// ring's `LessSafeKey` has no `Zeroize` support, so the key schedule is
/// replaced in place by the one for a zero key. The write is volatile so the
/// compiler cannot drop it as a dead store before the memory is freed.
fn wipe_aead_key(key: &mut LessSafeKey) {
    let zero_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &[0u8; 32]).unwrap());
    // SAFETY: `key` is a valid, aligned, exclusive reference, and the old
    // value needs no drop (checked at compile time above), so overwriting it
    // without dropping it leaks nothing.
    unsafe { std::ptr::write_volatile(key, zero_key) };
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

impl Drop for Session {
    fn drop(&mut self) {
        wipe_aead_key(&mut self.receiver);
        wipe_aead_key(&mut self.sender);
        self.chaining_key.zeroize();
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.receiving_index, self.sending_index
        )
    }
}

/// Where encrypted data resides in a data packet
const DATA_OFFSET: usize = 16;
/// The overhead of the AEAD
const AEAD_SIZE: usize = 16;

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 16; // Suffice to reorder 64*16 = 1024 packets; can be increased at will
const N_BITS: u64 = WORD_SIZE * N_WORDS;

#[derive(Debug, Clone, Default)]
struct ReceivingKeyCounterValidator {
    /// In order to avoid replays while allowing for some reordering of the packets, we keep a
    /// bitmap of received packets, and the value of the highest counter
    next: u64,
    /// Used to estimate packet loss
    receive_cnt: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl ReceivingKeyCounterValidator {
    #[inline(always)]
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] |= 1 << bit;
    }

    #[inline(always)]
    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Clear the word that contains idx
    #[inline(always)]
    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        self.bitmap[word] = 0;
    }

    /// Returns true if bit is set, false otherwise
    #[inline(always)]
    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        ((self.bitmap[word] >> bit) & 1) == 1
    }

    /// Returns true if the counter was not yet received, and is not too far back
    #[inline(always)]
    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= self.next {
            // As long as the counter is growing no replay took place for sure
            return Ok(());
        }
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if !self.check_bit(counter) {
            Ok(())
        } else {
            Err(WireGuardError::DuplicateCounter)
        }
    }

    /// Marks the counter as received, and returns true if it is still good (in case during
    /// decryption something changed)
    #[inline(always)]
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if counter == self.next {
            // Usually the packets arrive in order, in that case we simply mark the bit and
            // increment the counter
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            // A packet arrived out of order, check if it is valid, and mark
            if self.check_bit(counter) {
                return Err(WireGuardError::InvalidCounter);
            }
            self.set_bit(counter);
            return Ok(());
        }
        // Packets where dropped, or maybe reordered, skip them and mark unused
        if counter - self.next >= N_BITS {
            // Too far ahead, clear all the bits
            for c in self.bitmap.iter_mut() {
                *c = 0;
            }
        } else {
            let mut i = self.next;
            while !i.is_multiple_of(WORD_SIZE) && i < counter {
                // Clear until i aligned to word size
                self.clear_bit(i);
                i += 1;
            }
            while i + WORD_SIZE < counter {
                // Clear whole word at a time
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                // Clear any remaining bits
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

impl Session {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        receiving_key: &[u8; 32],
        sending_key: &[u8; 32],
        chaining_key: &[u8; 32],
    ) -> Session {
        Session {
            receiving_index: local_index,
            sending_index: peer_index,
            receiver: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, receiving_key).unwrap()),
            sender: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, sending_key).unwrap()),
            sending_key_counter: AtomicUsize::new(0),
            receiving_key_counter: Mutex::new(Default::default()),
            // Store the genuine post-Noise chaining key so hybrid/PQ key
            // derivation mixes in the classical (X25519) secret. Passing a
            // zero key here silently drops the classical contribution and
            // voids the hybrid security guarantee (see security audit C1).
            chaining_key: *chaining_key,
        }
    }

    /// Get the chaining key (for hybrid key derivation)
    pub(super) fn chaining_key(&self) -> &[u8; 32] {
        &self.chaining_key
    }

    /// Wipe the chaining key once nothing more is derived from it. Classic
    /// sessions never need it; hybrid sessions need it only until
    /// [`Session::set_hybrid_keys`], which calls this.
    pub(super) fn forget_chaining_key(&mut self) {
        self.chaining_key.zeroize();
    }

    /// Set hybrid session keys (after PQ key exchange). The classic keys they
    /// replace are overwritten, and the chaining key is wiped.
    pub(super) fn set_hybrid_keys(&mut self, sending_key: &[u8; 32], receiving_key: &[u8; 32]) {
        self.sender = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, sending_key).unwrap());
        self.receiver =
            LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, receiving_key).unwrap());
        self.forget_chaining_key();
        // Reset counters for new keys
        self.sending_key_counter.store(0, Ordering::Relaxed);
        *self.receiving_key_counter.lock() = Default::default();
    }

    pub(super) fn local_index(&self) -> usize {
        self.receiving_index as usize
    }

    /// Returns true if receiving counter is good to use
    fn receiving_counter_quick_check(&self, counter: u64) -> Result<(), WireGuardError> {
        let counter_validator = self.receiving_key_counter.lock();
        counter_validator.will_accept(counter)
    }

    /// Returns true if receiving counter is good to use, and marks it as used {
    fn receiving_counter_mark(&self, counter: u64) -> Result<(), WireGuardError> {
        let mut counter_validator = self.receiving_key_counter.lock();
        let ret = counter_validator.mark_did_receive(counter);
        if ret.is_ok() {
            counter_validator.receive_cnt += 1;
        }
        ret
    }

    /// src - an IP packet from the interface
    /// dst - pre-allocated space to hold the encapsulating UDP packet to send over the network
    /// returns the size of the formatted packet
    pub(super) fn format_packet_data<'a>(&self, src: &[u8], dst: &'a mut [u8]) -> &'a mut [u8] {
        if dst.len() < src.len() + super::DATA_OVERHEAD_SZ {
            panic!("The destination buffer is too small");
        }

        let sending_key_counter = self.sending_key_counter.fetch_add(1, Ordering::Relaxed) as u64;

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&super::DATA.to_le_bytes());
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter.copy_from_slice(&sending_key_counter.to_le_bytes());

        // TODO: spec requires padding to 16 bytes, but actually works fine without it
        let n = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&sending_key_counter.to_le_bytes());
            data[..src.len()].copy_from_slice(src);
            self.sender
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    &mut data[..src.len()],
                )
                .map(|tag| {
                    data[src.len()..src.len() + AEAD_SIZE].copy_from_slice(tag.as_ref());
                    src.len() + AEAD_SIZE
                })
                .unwrap()
        };

        &mut dst[..DATA_OFFSET + n]
    }

    /// packet - a data packet we received from the network
    /// dst - pre-allocated space to hold the encapsulated IP packet, to send to the interface
    ///       dst will always take less space than src
    /// return the size of the encapsulated packet on success
    pub(super) fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let ct_len = packet.encrypted_encapsulated_packet.len();
        if dst.len() < ct_len {
            // This is a very incorrect use of the library, therefore panic and not error
            panic!("The destination buffer is too small");
        }
        if packet.receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        // Don't reuse counters, in case this is a replay attack we want to quickly check the counter without running expensive decryption
        self.receiving_counter_quick_check(packet.counter)?;

        let ret = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&packet.counter.to_le_bytes());
            dst[..ct_len].copy_from_slice(packet.encrypted_encapsulated_packet);
            self.receiver
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    &mut dst[..ct_len],
                )
                .map_err(|_| WireGuardError::InvalidAeadTag)?
        };

        // After decryption is done, check counter again, and mark as received
        self.receiving_counter_mark(packet.counter)?;
        Ok(ret)
    }

    /// Returns the estimated downstream packet loss for this session
    pub(super) fn current_packet_cnt(&self) -> (u64, u64) {
        let counter_validator = self.receiving_key_counter.lock();
        (counter_validator.next, counter_validator.receive_cnt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_replay_counter() {
        let mut c: ReceivingKeyCounterValidator = Default::default();

        assert!(c.mark_did_receive(0).is_ok());
        assert!(c.mark_did_receive(0).is_err());
        assert!(c.mark_did_receive(1).is_ok());
        assert!(c.mark_did_receive(1).is_err());
        assert!(c.mark_did_receive(63).is_ok());
        assert!(c.mark_did_receive(63).is_err());
        assert!(c.mark_did_receive(15).is_ok());
        assert!(c.mark_did_receive(15).is_err());

        for i in 64..N_BITS + 128 {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3).is_ok());
        for i in 0..=N_BITS * 2 {
            assert!(matches!(
                c.will_accept(i),
                Err(WireGuardError::InvalidCounter)
            ));
            assert!(c.mark_did_receive(i).is_err());
        }
        for i in N_BITS * 2 + 1..N_BITS * 3 {
            assert!(c.will_accept(i).is_ok());
        }
        assert!(matches!(
            c.will_accept(N_BITS * 3),
            Err(WireGuardError::DuplicateCounter)
        ));

        for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72 + 125).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 63).is_ok());

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_err());
    }

    /// Regression test for security audit finding C1: `Session::new` must
    /// persist the genuine post-Noise chaining key so that hybrid/PQ key
    /// derivation mixes in the classical (X25519) secret. Previously the
    /// chaining key was hard-coded to zero, silently dropping the classical
    /// contribution and voiding the hybrid security guarantee.
    #[test]
    fn test_session_stores_chaining_key() {
        let ck = [7u8; 32];
        let session = Session::new(1, 2, &[3u8; 32], &[4u8; 32], &ck);
        assert_eq!(
            session.chaining_key(),
            &ck,
            "Session must store the chaining key passed to new(), not zero"
        );
        assert_ne!(
            session.chaining_key(),
            &[0u8; 32],
            "chaining key must not be the all-zero placeholder"
        );
    }

    /// CRYPTO-8: the chaining key is wiped once the hybrid keys are set.
    #[test]
    fn test_hybrid_keys_wipe_the_chaining_key() {
        let mut session = Session::new(1, 2, &[3u8; 32], &[4u8; 32], &[7u8; 32]);
        session.set_hybrid_keys(&[5u8; 32], &[6u8; 32]);
        assert_eq!(session.chaining_key(), &[0u8; 32]);
    }

    /// CRYPTO-8: wiping a key replaces it with the all-zero key. A packet
    /// sealed under the original key no longer opens with the wiped one,
    /// and one sealed under the zero key does.
    #[test]
    fn test_wipe_aead_key_replaces_the_key() {
        let seal = |key: &LessSafeKey| {
            let mut buf = b"payload".to_vec();
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key([0u8; 12]),
                    Aad::empty(),
                    &mut buf,
                )
                .unwrap();
            buf.extend_from_slice(tag.as_ref());
            buf
        };
        let opens = |key: &LessSafeKey, mut buf: Vec<u8>| {
            key.open_in_place(
                Nonce::assume_unique_for_key([0u8; 12]),
                Aad::empty(),
                &mut buf,
            )
            .is_ok()
        };
        let new_key =
            |k: [u8; 32]| LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).unwrap());

        let mut key = new_key([0x42; 32]);
        let under_original = seal(&key);
        assert!(opens(&key, under_original.clone()));

        wipe_aead_key(&mut key);
        assert!(!opens(&key, under_original));
        assert!(opens(&key, seal(&new_key([0u8; 32]))));
    }
}

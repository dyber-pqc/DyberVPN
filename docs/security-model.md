# DyberVPN Security Model

## Overview

DyberVPN implements a hybrid post-quantum cryptographic model designed to provide security against both current classical attacks and future quantum computer attacks.

## Threat Model

### What DyberVPN Protects Against

1. **Harvest Now, Decrypt Later (HNDL)**
   - Adversaries recording encrypted traffic today to decrypt with future quantum computers
   - Mitigated by ML-KEM-768 post-quantum key encapsulation

2. **Man-in-the-Middle Attacks**
   - Active attackers intercepting and modifying traffic
   - Mitigated by authenticated key exchange and AEAD encryption

3. **Traffic Analysis**
   - Minimal metadata leakage due to WireGuard's design
   - Fixed packet sizes and timing

4. **Key Compromise**
   - Forward secrecy through ephemeral keys
   - Session keys rotated every 2 minutes

### What DyberVPN Does NOT Protect Against

1. **Endpoint Compromise**
   - If your device is compromised, VPN cannot help
   - Use endpoint security in addition to VPN

2. **Traffic Correlation**
   - Timing attacks by global adversaries
   - Consider Tor for anonymity requirements

3. **Quantum Attacks on Symmetric Crypto**
   - ChaCha20's 256-bit keys provide 128-bit post-quantum security
   - Sufficient for current threat models

## Cryptographic Algorithms

How to check each of these yourself is described in [verifying-cryptography.md](verifying-cryptography.md).

### Key Exchange

| Algorithm | Type | Security Level | Standard | Modes |
|-----------|------|----------------|----------|-------|
| X25519 | Classical ECDH (Noise_IKpsk2) | 128-bit | RFC 7748 | all |
| ML-KEM-768 | Post-Quantum KEM | NIST Level 3 | FIPS 203 | hybrid, pq-only |

In hybrid and PQ-only mode the initiator sends a fresh ML-KEM-768 encapsulation key with every handshake, and the responder encapsulates to it. The ML-KEM shared secret is mixed into the Noise chaining key after the classical handshake, with WireGuard's HMAC-BLAKE2s KDF: `ck' = HMAC(HMAC(ck, ss_pq), 0x01)`. Session keys are derived from `ck'`, so an attacker needs both the X25519 and the ML-KEM secrets to recover traffic keys.

### Authentication

| Algorithm | Type | Security Level | Standard | Modes |
|-----------|------|----------------|----------|-------|
| X25519 static keys | Classical (Noise_IK) | 128-bit | RFC 7748 | all |
| ML-DSA-65 | Post-Quantum Signature | NIST Level 3 | FIPS 204 | pq-only |

In classic and hybrid mode, peers authenticate with their X25519 static keys only. Hybrid mode therefore protects recorded traffic against a future quantum computer ("harvest now, decrypt later"), but not against an active attacker who can already break X25519. PQ-only mode adds ML-DSA-65 signatures over the handshake transcript in both directions. Signatures are pure and deterministic, and each signing purpose has its own FIPS 204 context string that names the protocol version, so a signature made for one purpose never verifies for another (CRYPTO-6 in the [audit report](security-audit-2026-12.md)):

| Purpose | Context string |
|---|---|
| Handshake initiation (type 7), signed by the initiator | `dybervpn/v2/handshake-init` |
| Handshake response (type 8), signed by the responder | `dybervpn/v2/handshake-resp` |
| Connector registration with the Broker | `dybervpn/v2/connector-register` |
| Key-pair consistency checks (config load, enrollment, self-test) | `dybervpn/v2/key-check` |
| Detached file signatures (`dybervpn sign` / `verify`, release `*.sig.mldsa`) | empty, as in v0.3 |

The contexts are defined in `crates/dybervpn-protocol/src/mldsa_context.rs`. DyberVPN v0.3 and earlier signed handshakes and connector registrations with the empty context, so v0.3 and v0.4 peers do not interoperate in PQ-only mode; the verification failure is logged with a hint that the peer may be running an older version. File signatures kept the empty context, so v0.3 release signatures still verify.

No mode uses Ed25519: `dybervpn genkey` and `dybervpn init` no longer generate an Ed25519 key, and a `signing_private_key` line in an old config is ignored. ML-KEM-768 keys are ephemeral, generated for each handshake, so there are no static ML-KEM keys either (CRYPTO-9): nothing generates, requires or uses `pq_private_key` / `pq_public_key` since v0.4. A DyberVPN 0.3 config that still has them loads, with a warning that they can be deleted, and the enrollment API ignores the `pq_public_key` a 0.3 client sends.

### Symmetric Encryption

| Algorithm | Purpose | Key Size | Standard |
|-----------|---------|----------|----------|
| ChaCha20-Poly1305 | AEAD (handshake and data) | 256-bit | RFC 8439 |
| BLAKE2s / HMAC-BLAKE2s | Hash, MAC and KDF (Noise / WireGuard) | 256-bit | RFC 7693 |

HKDF-SHA256 exists in `dybervpn-protocol` but is not used by the handshake.

## Key Sizes

| Key Type | Size | Base64 Length |
|----------|------|---------------|
| X25519 Private | 32 bytes | 44 chars |
| X25519 Public | 32 bytes | 44 chars |
| ML-KEM-768 Decapsulation key | 2400 bytes | 3200 chars |
| ML-KEM-768 Encapsulation key | 1184 bytes | 1580 chars |
| ML-KEM-768 Ciphertext | 1088 bytes | 1452 chars |
| ML-DSA-65 Public key | 1952 bytes | 2604 chars |
| ML-DSA-65 Signature | 3309 bytes | 4412 chars |

## Protocol Security

### Handshake

1. **Initiator → Responder** (type 1 classic, 5 hybrid, 7 PQ-only)
   - WireGuard initiation: ephemeral X25519 key, encrypted static key, encrypted timestamp (replay protection), MAC1/MAC2
   - Hybrid and PQ-only: ephemeral ML-KEM-768 encapsulation key
   - PQ-only: ML-DSA-65 signature over the above

2. **Responder → Initiator** (type 2, 6 or 8)
   - WireGuard response: ephemeral X25519 key, encrypted empty payload, MAC1/MAC2
   - Hybrid and PQ-only: ML-KEM-768 ciphertext
   - PQ-only: ML-DSA-65 signature over the initiation and the response

3. **Session Established**
   - Sending and receiving keys derived from the final chaining key
   - Counter-based nonces with a replay window
   - Automatic rekeying

Each side accepts only the message types of its configured mode. A hybrid or PQ-only peer rejects a classic handshake, so an attacker cannot silently downgrade a tunnel.

### Session Management

- **Rekey Interval**: 2 minutes or 2^64 messages
- **Handshake Timeout**: 5 seconds
- **Keepalive**: Configurable (default: disabled)

### Key Material in Memory

Secrets are overwritten with zeros when they are dropped (CRYPTO-8): static X25519 private keys, ML-DSA-65 secret keys, ML-KEM-768 decapsulation keys and the per-handshake ML-KEM state, ML-KEM and combined shared secrets, Noise chaining keys and intermediate handshake keys, preshared keys, and the ChaCha20-Poly1305 session keys (wiped when a session is dropped; the chaining key a session keeps for hybrid key derivation is wiped as soon as the session keys are final). This uses the `zeroize` crate and the `zeroize` features of `x25519-dalek`, `ml-kem` and `ml-dsa`.

Zeroization limits how long secrets stay in memory; it is not a guarantee that no copy remains. Values the compiler moves or copies on the stack, values in swap or core dumps, and some internal state of the upstream crates (for example the NTT-domain copies `ml-dsa` keeps inside a signing key) can survive. Run the daemon with swap encrypted or disabled and core dumps off if that matters in your threat model.

## CNSA 2.0 Gap Analysis

DyberVPN does **not** meet NSA's Commercial National Security Algorithm Suite 2.0 today. It uses NIST Level 3 post-quantum algorithms and the WireGuard symmetric suite:

| CNSA 2.0 requirement | DyberVPN today | Met? |
|---|---|---|
| Key establishment: ML-KEM-1024 | ML-KEM-768 (Level 3), hybrid with X25519 | No |
| Signatures: ML-DSA-87 | ML-DSA-65 (Level 3), pq-only mode only | No |
| Symmetric: AES-256 | ChaCha20-Poly1305 (256-bit key) | No |
| Hashing: SHA-384 or SHA-512 | BLAKE2s (Noise handshake KDF), SHA-256 | No |

Meeting CNSA 2.0 would need a new protocol suite (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 KDF), which is a wire-format change.

## Security Recommendations

### Key Management

1. **Generate keys on secure systems**
   - Use `dybervpn genkey` on trusted hardware
   - Never share private keys

2. **Rotate keys periodically**
   - Recommended: Every 90 days for static keys
   - Session keys rotate automatically

3. **Backup keys securely**
   - Encrypted storage only
   - Consider hardware security modules for enterprise

### Deployment

1. **Use hybrid mode for production**
   - Defense-in-depth against unknown vulnerabilities
   - Classic mode only for legacy compatibility

2. **Enable persistent keepalive for mobile**
   - Prevents NAT timeout
   - 25 seconds recommended

3. **Restrict allowed IPs**
   - Principle of least privilege
   - Only allow necessary subnets

## Responsible Disclosure

Report security vulnerabilities to: **security@dyber.org**

We follow coordinated disclosure practices and will credit researchers.
See [SECURITY.md](../SECURITY.md) for full details.

---

*Copyright 2026 Dyber, Inc.*

# Verifying DyberVPN's Cryptography

This guide is for security researchers and reviewers. It explains how to check, on your own machine and without trusting this project's CI, that:

1. ML-KEM-768 and ML-DSA-65 give the answers NIST publishes;
2. the binary runs those same checks on itself before it handles traffic;
3. every handshake mode puts the expected messages on the wire, and downgrade and tampering attempts fail;
4. the claims in the README hold, and which claims DyberVPN does **not** make.

Everything below runs with a stock Rust toolchain. No Linux root is needed except for the live-tunnel capture.

## What is claimed, and what is not

| Claim | Status | How to check |
|---|---|---|
| ML-KEM-768 matches FIPS 203 | Checked against all 80 NIST ACVP ML-KEM-768 cases | [NIST ACVP vectors](#1-nist-acvp-vectors) |
| ML-DSA-65 matches FIPS 204 | Checked against all 145 NIST ACVP ML-DSA-65 pure-signature cases | [NIST ACVP vectors](#1-nist-acvp-vectors) |
| FIPS 203 §7.2 / §7.3 input checks are enforced | Yes, in DyberVPN's backend (the `ml-kem` crate alone does not do them) | [Input checks](#3-fips-203-input-checks) |
| The binary self-tests before use | Yes; the daemon refuses to start and the crypto backend refuses calls if a test fails | [Self-test](#2-self-test-of-a-built-binary) |
| Downgrade from hybrid / PQ-only to classic is rejected | Yes | [Handshakes](#4-handshakes-in-memory) |
| FIPS 140-3 validated | **No.** The self-tests follow FIPS 140-3 structure, but no CMVP validation exists | — |
| CNSA 2.0 compliant | **No.** CNSA 2.0 needs ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384; see [security-model.md](security-model.md#cnsa-20-gap-analysis) | — |
| Post-quantum authentication in hybrid mode | **No.** Hybrid mode authenticates with X25519 static keys only. It protects recorded traffic against a future quantum computer, but not against an active quantum attacker. Use PQ-only mode for ML-DSA authentication | [Handshakes](#4-handshakes-in-memory) |

## Where the cryptography lives

| Function | Algorithm | Code |
|---|---|---|
| Post-quantum KEM | ML-KEM-768 (`ml-kem` 0.2) | `crates/dybervpn-protocol/src/software.rs` |
| Post-quantum signatures (PQ-only mode) | ML-DSA-65 (`ml-dsa` 0.1), pure, deterministic, one FIPS 204 context string per purpose | `crates/dybervpn-protocol/src/software.rs`, `mldsa_context.rs` |
| Classical key exchange and authentication | Noise_IKpsk2 with X25519 (WireGuard) | `boringtun/src/noise/handshake.rs` |
| Key schedule | HMAC-BLAKE2s. The ML-KEM shared secret is mixed into the Noise chaining key: `ck' = HMAC(HMAC(ck, ss_pq), 0x01)` | `boringtun/src/noise/hybrid_integration.rs` |
| Data plane | ChaCha20-Poly1305 with counter nonces | `boringtun/src/noise/session.rs` |
| Self-tests and ACVP runner | — | `crates/dybervpn-protocol/src/fips.rs`, `acvp.rs`, `fips203.rs` |
| Handshake self-test | — | `boringtun/src/noise/selftest.rs` |

The handshake calls the crypto backend only through `dybervpn_protocol::select_backend()`. The ACVP runner and the self-test use the same function, so the tests exercise the code path that handles real traffic.

## 1. NIST ACVP vectors

The [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) repository publishes test vectors with expected answers for FIPS 203 and FIPS 204. DyberVPN runs them unchanged.

```sh
scripts/fetch-acvp-vectors.sh          # downloads into target/acvp-vectors/
cargo test --release -p dybervpn-protocol --test nist_acvp -- --nocapture
```

The script downloads five files from one pinned commit and checks the SHA-256 of each before writing it. To confirm the pins yourself, download the same files from GitHub at commit `3adf0837732eab0f801b387692b2db2166687208` and compare `sha256sum` output with the hashes in the script. Files from a newer commit also work: save each `internalProjection.json` as `<name>.json` in one directory and point `DYBERVPN_ACVP_DIR` (or `--acvp-dir`) at it.

Expected output, 225 cases:

| File | Test groups run | Cases |
|---|---|---|
| ML-KEM-keyGen-FIPS203 | ML-KEM-768 | 25 |
| ML-KEM-encapDecap-FIPS203 | ML-KEM-768 encapsulation, decapsulation, encapsulation-key check, decapsulation-key check | 25 + 10 + 10 + 10 |
| ML-DSA-keyGen-FIPS204 | ML-DSA-65 | 25 |
| ML-DSA-sigGen-FIPS204 | ML-DSA-65: external/pure deterministic and hedged, internal deterministic and hedged, external-mu deterministic | 5 × 15 |
| ML-DSA-sigVer-FIPS204 | ML-DSA-65: external/pure, internal, external-mu | 3 × 15 |

The runner reports the other 630 cases as skipped, each with a reason. They cover parameter sets DyberVPN does not use (ML-KEM-512/1024, ML-DSA-44/87), HashML-DSA (pre-hash), which DyberVPN does not use, and hedged external-mu signing, which the `ml-dsa` crate has no interface for.

135 of the 225 cases go through DyberVPN's own `CryptoBackend` trait, not only the underlying crates: all ML-KEM cases, ML-DSA key generation, and every external (pure) deterministic signing and external verification case, with the context string each vector carries. These use the interface DyberVPN signs with, which takes the context as an argument. The others call the `ml-dsa` crate directly, because the backend has no interface for the internal interface, a pre-computed `mu`, or external randomness.

The test fails when a file is missing, when any case fails, or when a file runs no cases at all, for example after an ACVP format change. With `DYBERVPN_ACVP_REQUIRED=1`, as set in CI, a missing vector directory is also a failure rather than a skip.

To read the runner, start at `run_file` in `crates/dybervpn-protocol/src/acvp.rs`. Each test type is a short function that reads the NIST inputs, calls the implementation and compares every output byte.

## 2. Self-test of a built binary

```sh
cargo build --release --bin dybervpn
./target/release/dybervpn self-test --acvp-dir target/acvp-vectors
./target/release/dybervpn self-test --json --acvp-dir target/acvp-vectors > report.json
```

`self-test` runs three sets of checks and exits non-zero if any fails.

**Known-answer tests**, which are also the power-on self-test the daemon runs at startup:

| Test | Source of the expected answer |
|---|---|
| ML-KEM-768 key generation, encapsulation, decapsulation, implicit rejection | NIST ACVP test cases 26, 26, 86 and 87 |
| ML-KEM-768 encapsulation-key and decapsulation-key checks | NIST ACVP test cases 136 and 126 (both invalid keys) |
| ML-DSA-65 key generation, signing, rejection of a modified signature | NIST ACVP test cases 26, 45 and 40 |
| X25519 | RFC 7748 §6.1 |
| Ed25519 | RFC 8032 §7.1 |
| HKDF-SHA256 | RFC 5869 A.1 |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 |
| BLAKE2s, HMAC-BLAKE2s and keyed BLAKE2s-128 (the WireGuard KDF and MAC) | RFC 7693 Appendix B; computed with Python `hashlib` for the HMAC and keyed cases |
| Entropy health check and pair-wise consistency tests for new keys | — |

The NIST cases are compiled into the binary from `crates/dybervpn-protocol/kat/cast-vectors.json`. The test `embedded_self_test_vectors_are_nist_test_cases` in `tests/nist_acvp.rs` compares every value in that file with the NIST test case it names, so you do not have to trust how the file was made.

**Gating:** the first call to `select_backend()` runs the power-on self-test. If it fails, every later backend call returns `BackendUnavailable`. The daemon also runs the tests before it opens a socket and exits if one fails.

**Handshake checks** are described in [section 4](#4-handshakes-in-memory).

**NIST ACVP vectors** run only when you pass `--acvp-dir`; this is the same runner as in section 1.

The JSON report has the fields `passed`, `self_tests`, `handshake_checks` and `nist_acvp`. CI keeps it as a build artifact for each platform.

## 3. FIPS 203 input checks

FIPS 203 requires two checks before a key from outside the module is used:

- §7.2: every coefficient of an encapsulation key must already be reduced mod q (3329);
- §7.3: the hash stored inside a decapsulation key must equal SHA3-256 of the encapsulation key it contains.

The `ml-kem` 0.2 crate does neither. DyberVPN's backend performs both (`crates/dybervpn-protocol/src/fips203.rs`) and refuses the key if a check fails. This matters because the responder encapsulates to an ML-KEM key received from the network. The unit test `ml_kem_crate_alone_accepts_nist_invalid_ek` shows the gap: the crate accepts NIST's invalid key (test case 136) and the backend refuses it. ACVP's 20 key-check cases go through the backend.

## 4. Handshakes, in memory

`dybervpn self-test` builds two tunnel endpoints in memory and runs real handshakes between them. The messages are the exact bytes that would go on the wire; only the network is missing.

| Check | Expected result |
|---|---|
| Classic | type 1 (148 B), type 2 (92 B), keepalive, data both ways |
| Hybrid | type 5 (1332 B), type 6 (1180 B), keepalive, data both ways |
| PQ-only | type 7 (4641 B), type 8 (4489 B), keepalive, data both ways |
| Hybrid initiation stripped to a classic type 1 | responder rejects it (`WrongPacketType`) |
| Classic or hybrid initiation sent to a PQ-only responder | rejected (`WrongPacketType`) |
| PQ-only initiation signed with an ML-DSA key the responder does not expect | rejected (`InvalidPacket`) |
| Hybrid response with one bit of the ML-KEM ciphertext flipped | no usable session; the responder rejects the first packet (`InvalidAeadTag`) |
| PQ-only response with one bit of the ML-KEM ciphertext flipped | initiator rejects it; the signature does not verify (`InvalidPacket`) |

The hybrid tamper case shows the limit of hybrid mode. The response carries no signature, so the initiator cannot detect the change during the handshake. ML-KEM implicit rejection gives the two sides different keys, and the session fails on its first packet. An attacker who could also break X25519 could take part in both halves of the exchange, which is why hybrid mode makes no post-quantum authentication claim.

Wire format, all integers little-endian:

| Type | Message | Layout | Size |
|---|---|---|---|
| 1 | Classic initiation | WireGuard | 148 |
| 2 | Classic response | WireGuard | 92 |
| 3 | Cookie reply | WireGuard | 64 |
| 4 | Data | 16-byte header, ChaCha20-Poly1305 ciphertext and tag | 32 + padded payload |
| 5 | Hybrid initiation | classic initiation, then ML-KEM-768 ephemeral encapsulation key (1184) | 1332 |
| 6 | Hybrid response | classic response, then ML-KEM-768 ciphertext (1088) | 1180 |
| 7 | PQ-only initiation | type 5 layout, then ML-DSA-65 signature (3309) | 4641 |
| 8 | PQ-only response | type 6 layout, then ML-DSA-65 signature (3309) | 4489 |

MAC1 and MAC2 cover the classic part of the message, as in WireGuard. In PQ-only mode the initiator signs the classic initiation (with type 1 and zeroed MACs) followed by its ML-KEM key. The responder signs that same transcript followed by its classic response (MACs zeroed) and the ciphertext. Signatures are ML-DSA-65, pure, deterministic, with a FIPS 204 context string per purpose (CRYPTO-6 in the [audit report](security-audit-2026-12.md)): `dybervpn/v2/handshake-init` for the initiator and `dybervpn/v2/handshake-resp` for the responder (`crates/dybervpn-protocol/src/mldsa_context.rs`).

More handshake tests, including delayed and forged responses and missing ML-DSA keys, are in `boringtun/src/noise/mod.rs`. Two full daemons over loopback are tested in `crates/dybervpn-tunnel` (`test_two_daemons_pq_only_handshake_and_data`):

```sh
cargo test --release -p boringtun --lib noise
cargo test --release -p dybervpn-tunnel
```

## 5. On the wire

`tests/e2e/run.sh` brings up real tunnels between two Linux network namespaces in every mode, pings across them and captures the UDP traffic with tcpdump. `tests/e2e/pcap_check.py` reads the capture, which needs only the Python standard library. It checks that:

- each mode sends only its own handshake types, at the sizes above (PQ-only messages arrive as four IPv4 fragments and are reassembled first);
- data packets follow the handshake in both directions;
- every ML-KEM-768 key passes the FIPS 203 modulus check and is fresh;
- every ML-DSA-65 signature verifies under the right public key over the transcript described above. The check uses `tests/e2e/mldsa65.py`, a separate FIPS 204 implementation, and also OpenSSL 3.5 or later when it is installed.

Negative cases must get no tunnel and no data: a classic or hybrid client against a PQ-only server, a wrong ML-DSA key on either side, and a client revoked with `dybervpn revoke-key`. The revoked client is checked both while connected and after a restart.

```sh
tests/e2e/run.sh                      # Linux; re-runs itself with sudo
```

To run it in Docker, see [tests/e2e/README.md](../tests/e2e/README.md). The test keeps the captures, the exported signatures and transcripts, and an `openssl-verify.sh` script, so you can verify them offline. `tests/e2e/dybervpn.lua` is a Wireshark dissector for message types 5 to 8; Wireshark's own WireGuard dissector handles 1 to 4.

A capture cannot show that the ML-KEM shared secret goes into the session keys, because the secrets never leave the process. The tamper checks in section 4 cover that: a modified ciphertext gives keys that do not work.

For a quick manual look at any tunnel:

```sh
sudo tcpdump -i any -w dybervpn.pcap udp port 51820
python3 tests/e2e/pcap_check.py --help
```

## 6. Fuzzing

`fuzz/` holds 15 libFuzzer targets for everything that parses untrusted input:
- every handshake and data message type, in every mode, including stateful sessions with replays and re-handshakes;
- ML-KEM keys and ciphertexts, ML-DSA keys and signatures;
- the daemon's UDP path;
- the broker's control plane and datagrams;
- the connector client;
- enrollment HTTP requests;
- configuration, policy and CRL files, and IP packet inspection.

Several targets check results as well as crashes. A decrypted packet must match what was sent, and a successful enrollment must leave a valid server and client configuration.

```sh
cd fuzz
cargo +nightly fuzz build
scripts/run-target.sh tunn_decapsulate 60
```

The `Fuzz` workflow runs every target for 60 seconds on pull requests and for 15 minutes nightly. It keeps the grown corpus between runs and uploads any crash with a minimized copy. One bug has been found so far, a panic on a malformed ML-DSA secret key in a local configuration file; it is fixed (CRYPTO-6 in the [audit report](security-audit-2026-12.md)). [fuzz/README.md](../fuzz/README.md) explains how to reproduce a crash.

## 7. In CI

| Workflow | What it runs |
|---|---|
| `crypto-verification.yml` | Sections 1 to 4 on Linux, Windows and macOS: ACVP vectors, self-test unit tests, handshake tests, and `dybervpn self-test` on the built binary, with the report kept as an artifact and shown in the job summary |
| `fuzz.yml` | Section 6: every fuzz target, 60 s per pull request and 15 minutes nightly |
| `e2e-tunnel.yml` | Section 5 on Linux: real tunnels in network namespaces, packet captures checked as above, and the negative cases. The captures and reports are kept as an artifact for 30 days |
| `security-audit.yml` | cargo-audit, npm audit, cargo-deny, CodeQL, key-generation and configuration checks |
| `ci.yml` | Format, clippy with warnings as errors, and the full test suite |

Each workflow runs on pull requests, on pushes to `main` and on a schedule. Actions are pinned by commit SHA and workflows have read-only tokens.

## Reporting problems

If any check fails on your machine, or you find a way around one, please report it privately as described in [SECURITY.md](../SECURITY.md). Include the `self-test --json` report and your platform.

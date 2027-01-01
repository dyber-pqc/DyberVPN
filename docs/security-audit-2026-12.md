# DyberVPN security audit — December 2026

| | |
|---|---|
| **Scope** | `main` at `943cf50` (v0.2.0): the `boringtun` handshake fork, `dybervpn-protocol`, `dybervpn-tunnel` (daemon, enrollment, policy, revocation, audit, connector), `dybervpn-broker`, `dybervpn-cli`, the Tauri desktop app, and the CI/CD and deployment files |
| **Method** | Manual review in five areas (handshake cryptography, data plane and daemon, broker and CLI, desktop app, CI/CD and deployment). Every finding marked **Fixed** has a regression test or a check that reproduces the attack, run before the fix was accepted. |
| **Verification** | Linux CI replica (Rust 1.101 in Docker): `fmt`, `clippy` with the CI flags, release build, all tests, doctests, docs. Windows: native build and tests. Desktop: `clippy -D warnings`, unit tests, `vite build`, `npm audit` and a browser check of the UI. Cryptography: all 225 NIST ACVP ML-KEM-768 and ML-DSA-65 cases, in-memory handshake, downgrade and tamper checks, an end-to-end tunnel test in Linux network namespaces with packet-capture checks, and 15 fuzz targets (see [verifying-cryptography.md](verifying-cryptography.md)). |
| **Status** | Fixes released in v0.3.0 ([PR #25](https://github.com/dyber-pqc/DyberVPN/pull/25)); the findings v0.3 left open are fixed in v0.4.0. |

Earlier fixes (`C*`, `H*`, `M*` IDs) are from the previous audit. Where this audit found one incomplete, the finding below says so.

## Summary

| Severity | Found | Fixed | Partly fixed | Open |
|---|---|---|---|---|
| Critical | 2 | 2 | – | – |
| High | 14 | 13 | 1 | – |
| Medium | 26 | 26 | – | – |
| Low | 20 | 20 | – | – |
| Info | 4 | 3 | – | 1 |
| **Total** | **66** | **64** | **1** | **1** |

"Low/Med" findings are counted as Low. These counts include v0.4.0, which fixed the findings that v0.3 left open (see "v0.4.0 update" below). Still open: BRK-4 is partly fixed, and BRK-20 is informational.

Counts are per reported ID. These issues were reported independently by two reviewers, so they appear twice:

| Same issue | IDs |
|---|---|
| Handshake downgrade | CRYPTO-1 / TUN-1 |
| Endpoint hijack | X-1 / TUN-2 |
| Cleartext enrollment | BRK-3 / DESK-2 |
| PID files in `/tmp` | BRK-13 / TUN-13 |

The most serious problems, all fixed except where noted:

1. **Silent downgrade from post-quantum to classic WireGuard (CRYPTO-1, CRYPTO-2).** An on-path attacker could rewrite a hybrid or PQ-only handshake into a classic one. Both ends would accept it, so the "quantum-secure" tunnel ran on X25519 alone, and ML-DSA authentication could be skipped entirely.
2. **The broker was an open relay by default.** Its connector control plane accepted anyone, which allowed registration hijack (BRK-1, fixed; BRK-2, fixed in v0.4 with a single-use challenge).
3. **Enrollment had no transport security, even over `https://`.** The token and the issued configuration crossed the network in the clear (BRK-3, DESK-2).
4. **Endpoints and revocation were not enforced.** A peer's address could be moved by unauthenticated packets (X-1), and revoked keys kept working (TUN-4).
5. **The desktop UI claimed protection that did not exist (DESK-1).** It reported "Quantum-Secure Tunnel Active" when no tunnel existed, and its kill-switch and DNS toggles did nothing.

### v0.4.0 update

v0.4.0 fixes the findings that were still open or partly fixed in v0.3: CRYPTO-6 (ML-DSA purpose contexts), CRYPTO-8 (zeroization), CRYPTO-9 (unused static keys), TUN-12 (hash-chained audit log), TUN-17 (forwarding opt-in), BRK-2 (registration challenge), BRK-8 (per-packet revocation and Broker key age) and CICD-5 (published keys refused). It also makes pq-only the default mode, gives the enrollment API built-in TLS, and enforces the desktop kill switch, DNS leak protection, always-on and lockdown that DESK-1 found were only labels. The control protocol and handshake signatures changed, so 0.3 and 0.4 nodes do not interoperate; the CHANGELOG lists the upgrade steps.

How the v0.4 changes were verified: `fmt`, `clippy` with the CI flags and all tests on Windows and in a Linux container; fuzz targets built and every seed replayed; the network protections in a real nftables container test and an end-to-end two-container test. The Windows Filtering Platform and macOS pf code is unit-tested but has not been run on a live system as part of this audit.

## Handshake cryptography (`boringtun`, `dybervpn-protocol`)

| ID | Sev. | Finding | Status | Fix |
|---|---|---|---|---|
| CRYPTO-1 | Critical | Hybrid → classic downgrade. MAC1 covers only the classic header and both ends accepted any message type. | **Fixed** | `Tunn::handshake_allowed`: classic accepts only types 1/2, hybrid only 5/6, PQ-only only 7/8, checked on every packet before any state changes. Tests: `hybrid_responder_rejects_init_stripped_to_classic`, `hybrid_initiator_rejects_classic_response`, `classic_responder_rejects_pq_init`. |
| CRYPTO-2 | High | ML-DSA authentication could be bypassed: PQ-only "fell back to hybrid" when a key was missing, and `unwrap()` was called on optional keys. | **Fixed** | No fallback: a PQ-only tunnel without both ML-DSA keys refuses to initiate or respond (`WrongKey`). Tests: `pqonly_responder_rejects_init_with_mldsa_stripped`, `pqonly_responder_rejects_classic_impersonation`, `pqonly_responder_without_peer_mldsa_key_rejects_auth_init`, `pqonly_without_mldsa_keys_refuses_to_initiate`. |
| CRYPTO-3 | Medium | PQ-only mode could not work: the daemon dropped types 7/8, and enrollment produced no ML-DSA keys. | **Fixed** | The daemon routes types 5/7 by static key (TUN-3). The enrollment template has ML-DSA slots, and the server checks its ML-DSA public key by test signature before handing it out. `dybervpn enroll` writes the client's ML-DSA key. An end-to-end PQ-only enrollment test runs over loopback. |
| CRYPTO-4 | Low/Med | A delayed response to the previous initiation installed a broken PQ session. | **Fixed** | Pending ML-KEM states are kept per initiation index (at most 2) and removed only after the classic response authenticates. A forged response no longer consumes them. Tests: `*_delayed_response_to_previous_init_completes`, `forged_pq_response_does_not_consume_pending_state`. |
| CRYPTO-5 | Low | `MlDsaKeyPair::from_secret_key_bytes` returned the wrong public key: the tail of the secret key. | **Fixed** | The public key is now recomputed from the FIPS 204 expanded key (`CryptoBackend::mldsa_public_from_secret`). Test: `test_mldsa_public_key_derived_from_secret_key`. |
| CRYPTO-6 | Low | ML-DSA uses an empty context string for every purpose, and `from_expanded` may panic on a malformed key. | **Fixed** (v0.4) | A malformed secret key is rejected with an error when the config loads instead of panicking in `from_expanded` (test `test_mldsa_malformed_secret_key_is_an_error`). v0.4 binds every ML-DSA signature to its purpose with a FIPS 204 context string: `dybervpn/v2/handshake-init`, `dybervpn/v2/handshake-resp`, `dybervpn/v2/connector-register` and `dybervpn/v2/key-check` (`dybervpn-protocol/src/mldsa_context.rs`). Release and `dybervpn sign` signatures keep the empty context. |
| CRYPTO-7 | Low | The FIPS self-tests are largely decorative: round-trips instead of KATs, module state never checked, no data-plane algorithm coverage. | **Fixed** | The self-test now runs known-answer tests taken from NIST ACVP test cases (ML-KEM-768, ML-DSA-65) and from RFCs (X25519, Ed25519, HKDF, ChaCha20-Poly1305, BLAKE2s/HMAC-BLAKE2s). `select_backend()` runs it once and its backend refuses every call while the module is in the error state. `dybervpn self-test --acvp-dir` and the `nist_acvp` test run all 225 relevant NIST ACVP cases; CI runs them on three platforms (`crypto-verification.yml`). Test `embedded_self_test_vectors_are_nist_test_cases` proves the compiled-in vectors are NIST's. The module is still not FIPS 140-3 validated. |
| CRYPTO-8 | Low | Secrets in `Debug` output, no zeroization, ephemeral ML-KEM state outliving `clear_all`. | **Fixed** (v0.4) | `Debug` output redacts chaining keys, hashes, PSKs and PQ shared secrets (test `debug_output_redacts_secrets`), and `clear_all` drops pending PQ state. v0.4 zeroizes X25519, ML-DSA and ML-KEM secret keys, shared secrets, Noise chaining keys, preshared keys and the data-plane keys when they are dropped. |
| CRYPTO-9 | Info | Unused static `pq_private_key` and Ed25519 key, and misleading documentation. | **Fixed** (v0.4) | The unused static ML-KEM keys (`pq_private_key`, `pq_public_key`, `broker_pq_public_key`, `[broker] pq_private_key`) and the Ed25519 key are no longer generated or required; configs that still have them load with a warning. The documentation no longer describes them. |
| CRYPTO-10 | Low | The FIPS 203 input checks were missing: `ml-kem` 0.2 does not check that an encapsulation key's coefficients are reduced (§7.2) or that a decapsulation key's embedded hash matches (§7.3). The responder encapsulates to a key taken from the network. | **Fixed** | Both checks run in the backend before `mlkem_encaps` and `mlkem_decaps` (`fips203.rs`). Tests: NIST ACVP key-check cases through the backend; `ml_kem_crate_alone_accepts_nist_invalid_ek` shows the crate alone accepts NIST's invalid key. |
| CRYPTO-11 | Medium | False compliance claims. The README, desktop app, `dybervpn version` and docs called DyberVPN "CNSA 2.0 aligned" and said its KDF was HKDF-SHA256 (FIPS 198-1), its self-tests "FIPS 140-3", and its hybrid mode Ed25519-authenticated. The handshake KDF is HMAC-BLAKE2s, hybrid mode authenticates with X25519 static keys only, and CNSA 2.0 needs ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384. | **Fixed** | Claims corrected everywhere. The desktop app shows a CNSA 2.0 gap analysis; `security-model.md` has a gap table and a correct handshake description; `verifying-cryptography.md` lists what is and is not claimed. |
| X-1 | High | Unauthenticated endpoint hijack. | **Fixed** | See TUN-2. |

**Remaining design limitation.** In hybrid mode the ML-KEM ephemeral key is not authenticated. Hybrid mode therefore protects against *passive* "harvest now, decrypt later" attackers. An *active* attacker with a quantum computer could still impersonate a peer. Only PQ-only mode with ML-DSA covers that case, and it now works end to end.

## Data plane and daemon (`dybervpn-tunnel`)

| ID | Sev. | Finding | Status | Fix |
|---|---|---|---|---|
| TUN-1 | Critical | Same as CRYPTO-1/2, seen from the daemon: types 7/8 dropped, ML-DSA never configured. | **Fixed** | One shared peer builder (`build_peer_tunn`) sets ML-KEM and ML-DSA keys and the shared rate limiter. A PQ-only peer without a valid ML-DSA key is fatal at startup and on reload. Tests: `test_two_daemons_pq_only_handshake_and_data`, `classic_init_to_hybrid_daemon_is_dropped`. |
| TUN-2 | High | A peer's endpoint, activity time and audit trail were updated before the packet was authenticated. | **Fixed** | These are updated only after the peer's tunnel authenticates the packet. Test: `forged_data_packet_does_not_move_endpoint`. |
| TUN-3 | High | Per-peer rate limiters were never reset, cookie replies counted as a match, and initiations were matched by trial decryption. | **Fixed** | One shared limiter, reset every second, and MAC1 checked once per datagram. Under load the daemon replies with a cookie without touching any peer state. Initiations are routed by static-key lookup and everything else by receiver index. Test: `cookie_reply_under_load_does_not_touch_peer_state`. |
| TUN-4 | High | Revocation was not enforced: the CRL was never re-read, and the CLI and daemon used different default paths. | **Fixed** | The CRL is re-read within 5 s of a change. Revoked, suspended or expired peers are removed at once and reinstated ones restored. Traffic to blocked peers is dropped. The CLI key commands require `[security] crl_path`, the same file the daemon watches. Tests: `crl_change_disconnects_and_reinstates_peer`, `blocked_destination_is_not_sent_to`. |
| TUN-5 | High | The enrollment API read headers without limit (could exhaust the daemon's memory) and was open to slowloris. | **Fixed** | At most 8 workers (503 when full); one 10 s deadline per request; size limits on lines, headers (64) and body (64 KiB); token checked as soon as its header arrives; 5 failures lock a source out for 5 min. Tests include `slowloris_hits_absolute_deadline` and `excess_connections_get_503`. |
| TUN-6 | Medium | A token holder could poison the server config, re-enroll other people's keys and exhaust the IP pool. | **Fixed** | Mode-specific key checks; duplicate keys and names rejected (409); revoked keys rejected (403); quota of 1000 enrollments. The config is locked, re-read, validated and written atomically. The CLI's `add-peer` and `remove-peer` take the same lock. Test: `concurrent_enrollments_do_not_lose_peers`. |
| TUN-7 | Medium | Deny rules could be evaded with IPv6 extension headers or an unknown port. | **Fixed** | Extension headers are walked; malformed chains are dropped on every path, including outgoing and peer-to-peer traffic. An unknown port or protocol makes a restricted deny rule match and a restricted allow rule miss. |
| TUN-8 | Medium | Malformed port or protocol specs silently weakened rules. | **Fixed** | Strict parsing; a malformed rule makes its role deny-all (now also for IPv6); an unloadable policy file denies all traffic. |
| TUN-9 | Medium | Name-based role bindings never matched. | **Fixed** | A full public key in `peers` binds by key. Bindings that match no configured peer are logged at startup and on reload. |
| TUN-10 | Medium | The source-address check used "any allowed prefix", so peers with overlapping ranges could impersonate each other. | **Fixed** | Longest-prefix match must route the source back to the sending peer, with deterministic tie-breaking. Test: `src_check_uses_longest_prefix_match`. |
| TUN-11 | Medium | Key-age expiry (M4) was not enforced, and restarts reset it. | **Fixed** | Expired keys are blocked on every path. First-seen times persist across restarts. **See the upgrade notes.** |
| TUN-12 | Medium | Audit history could be flooded away, and the log was created world-readable. | **Fixed** (v0.4) | Nothing unauthenticated is audited; repeated records are capped at 10 per peer per minute with a "suppressed" summary; the file is created `0600`. v0.4 hash-chains the records (`seq`, `prev_hash`, SHA-256) across restarts and rotation, and `dybervpn audit verify` reports the first edited, deleted, inserted or reordered record. |
| TUN-13 | Medium | `/tmp` PID-file fallback (same as BRK-13). | **Fixed** | See BRK-13. |
| TUN-14 | Low/Med | SIGHUP reload ignored changes to existing peers and dropped PSK and ML-DSA keys. | **Fixed** | Reload validates first and keeps the running config if the new one is invalid. Changed peers are rebuilt and unchanged sessions kept; routes follow the peer set. Test: `reload_applies_peer_changes_and_keeps_unchanged_sessions`. |
| TUN-15 | Low | Connector control plane: unbounded lines, no proof of key possession. | **Fixed** | Lines capped at 64 KiB; `Register` is signed with ML-DSA over the message the broker verifies. |
| TUN-16 | Info | Enrollment published the wrong ML-KEM key slice, which included the secret seed `z`. | **Fixed** | The public key is bytes `[1152..2336]`, checked by an encapsulate/decapsulate round trip. The same bug in `add-peer` is also fixed. |
| TUN-17 | Info | A corrupt CRL failed open; IP forwarding is on by default while the policy is off; the `boringtun` `device` feature does not compile. | **Fixed** (v0.4) | A corrupt CRL refuses startup and is never overwritten. v0.4 makes forwarding opt-in: without `[interface] forwarding = true` the daemon drops client-to-client and routed traffic (audited as `forwarding-disabled`) and leaves `ip_forward` alone. The `device` feature is unused and unshipped. |

## Broker and CLI (`dybervpn-broker`, `dybervpn-cli`)

| ID | Sev. | Finding | Status | Fix |
|---|---|---|---|---|
| BRK-1 | High | The broker was an open relay by default. | **Fixed** | Fails closed. It refuses to start without a client allowlist (or explicit `allow_any_client = true`) or without a policy file (or explicit `allow_all_traffic = true`). Clients and connectors have separate limits. |
| BRK-2 | High | Connector control plane: registration hijack and route manipulation. | **Fixed** (v0.4) | Registrations and routes are owned by the control connection that created them. v0.4 (control protocol v2) has the Broker send a single-use 32-byte challenge, valid 10 s, on each control connection; the connector's ML-DSA signature covers it and every registration field, so a captured `Register` cannot be replayed. |
| BRK-3 | High | `dybervpn enroll` sent the token in cleartext even with `https://`. | **Fixed** | Real TLS (rustls, certificate and host-name checks), with `--ca-cert` for private PKI. `http://` is refused without `--insecure`. Responses are size- and time-limited, and the returned config is validated before it is saved. |
| BRK-4 | High | First-come source-IP binding let any client squat on addresses. | Partly fixed | Addresses are bound only after the policy allows the packet; at most 16 per client; connectors are limited to their advertised routes; `allowed_ips` is enforced when configured. **Open:** clients without `allowed_ips` can still claim up to 16 addresses. |
| BRK-5 | Medium | Control-plane bounds were ineffective, allowing pre-auth memory and file-descriptor exhaustion. | **Fixed** | 64 KiB lines; 256 connections in total and 8 per IP; `Register` required within 10 s; 120 s idle timeout. |
| BRK-6 | Medium | Elliptic-curve work on unauthenticated handshakes, with no MAC1 or cookie check. | **Fixed** | One shared rate limiter; MAC1 checked before any Diffie-Hellman; cookie replies under load. |
| BRK-7 | Medium | Replayed initiations and pre-authentication roaming could knock clients offline. | **Fixed** | A live session is never replaced by a failed initiation; endpoints move only after authentication. |
| BRK-8 | Medium | Revocation was not enforced in common setups. | **Fixed** (v0.4) | Checked on every handshake. v0.4 also checks every data packet against a revocation epoch, watches the CRL file every 5 s, and applies `[broker] key_max_age_hours` (default 720). |
| BRK-9 | Medium | Connector/client role confusion and self-asserted policy identity. | **Fixed** | Connectors keep their role; names are restricted and namespaced as `connector:<name>`; a key-based policy always wins. |
| BRK-10 | Medium | The broker dropped every hybrid and PQ-only handshake. | **Fixed** | Initiations are routed by static key to a tunnel of the broker's mode. Test: real UDP sockets in `tests/handshake_modes.rs`. |
| BRK-11 | Medium | `remove-peer` deleted every section after the removed peer. | **Fixed** | A peer block ends at any section header; exact matches first; the result must parse before it is written. |
| BRK-12 | Medium | Secret-file hardening incomplete (H3). | **Fixed** | Atomic temp file + fsync + rename. Unix: `0600`, exclusive create, no symlink following. Windows: inheritance removed and only SYSTEM, Administrators and the user granted, before any bytes are written. |
| BRK-13 | Medium (local) | PID files in world-writable `/tmp`; unvalidated PIDs allowed `kill(-1)` as root. | **Fixed** | No `/tmp` fallback; the run directory and PID files are ownership- and permission-checked; the target is confirmed to be `dybervpn` before any signal. |
| BRK-14 | Low | `add-peer` built TOML with `format!` from unvalidated input. | **Fixed** | Names, endpoints and keys are validated; values are escaped; IP allocation considers every CIDR. |
| BRK-15 | Low | An invalid enrollment listen address fell back to `0.0.0.0:8443`. | **Fixed** | Hard error. |
| BRK-16 | Low | Interface name and prefix lengths were not validated. | **Fixed** | Interface name is 1–15 characters of `[A-Za-z0-9_-]`; prefixes at most 32 or 128. |
| BRK-17 | Low | SIGTERM not handled. | **Fixed** | ctrlc `termination` feature. |
| BRK-18 | Low | The enrollment token's fingerprint was logged and could be cracked offline. | **Fixed** | Nothing derived from the token is logged. |
| BRK-19 | Low | The broker audit logger was never used. | **Fixed** | Registrations, handshakes, policy denials and evictions are audited. |
| BRK-20 | Info | `dybervpn-metrics` is not wired into any binary. | Open | Informational. |

## Desktop app (`desktop/`)

| ID | Sev. | Finding | Status | Fix |
|---|---|---|---|---|
| DESK-1 | High | The UI claimed "Quantum-Secure Tunnel Active" with no tunnel, and the security toggles did nothing. | **Fixed** | Status reflects the real tunnel process. Since v0.4 the kill switch, DNS leak protection, always-on and lockdown are enforced through the OS firewall (nftables, WFP, pf); a tunnel is shown connected only once the CLI confirms each protection (see [network-protection.md](network-protection.md)). |
| DESK-2 | High | Cleartext enrollment, and the token visible on the command line. | **Fixed** | Uses `enroll --json` over verified TLS. `http://` needs an explicit, warned opt-in. The token is passed in an environment variable. The result is parsed as JSON and the config path checked against the app's private directory. |
| DESK-3 | High | The elevated CLI was given unvalidated paths and server-style configs from the webview. | **Fixed** | Paths are canonicalised: `.toml` only, regular files only, size-capped, no UNC or flag-like paths. Only client configs (`interface`/`peer`/`hardware`/`entropy`) can be imported or connected. CLI arguments cannot become flags. |
| DESK-4 | Medium | The default tunnels pointed at drive-root paths any user can create. | **Fixed** | The sample tunnels exist only in browser demo mode; ones persisted by earlier versions are removed on load. |
| DESK-5 | Medium | The enrolled config (with private keys) was written to the working directory with inherited ACLs. | **Fixed** | Written to the app's private config directory with owner-only permissions (BRK-12). |
| DESK-6 | Medium | A compromised webview could reach admin-level primitives. | **Fixed** | The shell, dialog and store plugins are removed. Settings use two narrow commands. There is a strict CSP with no remote origins, and fonts are bundled locally. |
| DESK-7 | Medium | The daemon's stdout/stderr were piped but never read, so it could block. | **Fixed** | Both streams are drained into a bounded log buffer, and exit is reported to the UI. |
| DESK-8 | Low | Binary planting through fallback CLI paths. | **Fixed** | Release builds run only the bundled sidecar. |
| DESK-9 | Low | The SSRF blocklist could be bypassed, and connects had no timeout. | **Fixed** | Every resolved address is vetted and the vetted address is the one connected to; IPv4-mapped addresses are unwrapped; timeouts everywhere. HTTPS uses rustls with the post-quantum key exchange preferred. |
| DESK-10 | Low | "Reinstate key" silently did nothing. | **Fixed** | Passes `--yes`; the CLI now exits non-zero on cancel. |

The frontend was moved to Vite 7 (`npm audit`: 0 vulnerabilities). The app version is now 0.2.0 throughout.

## CI/CD and deployment

| ID | Sev. | Finding | Status | Fix |
|---|---|---|---|---|
| CICD-1 | High | Releases could ship unsigned without any warning, and desktop installers were never signed. | **Fixed** | `release.yml` runs verify → build (no secrets) → sign → publish → docker. The sign job is the only one with the key and compiles nothing. It writes `SHA256SUMS.txt`, signs every artifact with ML-DSA-65 and checks each signature against the committed `release-signing.mldsa.pub`. A missing key or a failed check fails the release. Publish refuses missing artifacts and runs `sha256sum -c`. Desktop installers are signed when the Windows/Apple secrets exist, verified after signing, and labelled **UNSIGNED** in the release notes when not. `:latest` is pushed only for tags without a `-`. |
| CICD-2 | Medium | Signing keys and write tokens were exposed to unpinned actions and to dependency code. | **Fixed** | Every workflow is read-only by default, with per-job permissions. Every action is pinned to a full commit SHA, `persist-credentials: false` is set everywhere, and tools come from a pinned installer instead of `cargo install`. The signing jobs run in deployment environments (`release-signing`, `desktop-signing`). actionlint and zizmor report nothing. |
| CICD-3 | Medium | The shipped systemd hardening silently blocked the daemon's own security writes. | **Fixed** | Managed runtime, log, state and config directories; `ReadWritePaths=/etc/dybervpn`; `UMask=0077`; device access limited to `/dev/net/tun`; plus a system-call filter. `systemd-analyze verify` passes; the offline exposure score went from 6.0 to 2.6. Tested in a real systemd container: start, audit log, SIGHUP reload, stop. |
| CICD-4 | Medium | The security gates could not fail, and desktop dependencies were not monitored. | **Fixed** | Removed every `\|\| true` and `continue-on-error` from security jobs; `npm ci` only. `cargo audit` runs on both lockfiles and `cargo deny` against a real `deny.toml`. Releases require tests and clippy. Dependabot now covers `desktop/`, `desktop/src-tauri/` and `deploy/`. The remaining ignores are listed below. |
| CICD-5 | Low/Med | Real private keys remain in git history. | **Fixed** (v0.4) | Since v0.4 the daemon, Broker, `dybervpn check` and the enrollment API refuse the published keys (`dybervpn-tunnel/src/leaked_keys.rs`), so they cannot be deployed by mistake. They remain in the history; rotating any deployed copy is still a maintainer action. |
| CICD-6 | Low | `.cargo/config.toml` ran every test with `sudo -E`. | **Fixed** | Removed; the whole test suite passes as an unprivileged user. |
| CICD-7 | Low | Container and installer hardening. | **Fixed** | Docker: `--locked`, base images pinned by digest, no OpenSSL, a `.dockerignore`. Compose: only NET_ADMIN, `/dev/net/tun`, `no-new-privileges`, read-only root. `install.sh`: HTTPS-only `curl`, checksum-verified `rustup-init` (no `curl \| sh`), optional release download checked against `SHA256SUMS.txt`. |

Lockfiles were updated to patched versions of `serde_json`, `anyhow`, `crossbeam-epoch`, `tokio`, `url`, `cookie` and `quick-xml`. The musl static build, which had failed on an `ioctl` type mismatch, builds again. The advisories still ignored, each with a recorded reason:

| Lockfile | Advisory | Crate | Why it is acceptable |
|---|---|---|---|
| root | RUSTSEC-2024-0375, RUSTSEC-2021-0145, RUSTSEC-2021-0127 | atty, serde_cbor | Development-only, via `criterion` 0.3 in the benchmarks. Moving to criterion 0.5 removes them. |
| root | RUSTSEC-2026-0620 | curve25519-dalek 4 | The affected AVX-512 backend is only compiled on nightly Rust. |
| root | RUSTSEC-2026-0543, -0542, -0441 | chrono, humantime, pin-utils | Unmaintained, with no known vulnerability. |
| desktop | RUSTSEC-2026-0724 | zbus 5 | Linux only, used by the single-instance plugin on the per-user session bus. Only same-user processes can reach it, and the worst effect is that the single-instance check stops. Waits for a plugin release on zbus ≥ 6.9. |

## Actions for maintainers

1. **Rotate the keys in git history (CICD-5).** Real private keys were committed in `067e0ee`, `4d6c2c5`, `e8bdb1a` and `6598606`; they are still in the history and in every clone. Treat them as compromised and rotate any deployed copy. Since v0.4 DyberVPN refuses to run with them. Rewriting history is optional and disruptive; it does not help clones that already exist.
2. **Give the enrollment API a certificate.** Since v0.4 it serves HTTPS itself (`[enrollment] tls_cert` / `tls_key`) and refuses plaintext on a non-loopback address unless `insecure = true`.
3. **IP forwarding is decided:** opt-in since v0.4 (`[interface] forwarding = true`, TUN-17). Servers that route for clients need it set.
4. **Re-enable the CI workflows.** GitHub disabled `CI`, `Security Audit` and `Security Scan` for inactivity.
5. **Add the release secrets.** `MLDSA_SIGNING_KEY` is now required for every release. For signed desktop installers, also add the optional Windows (`WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`) and Apple signing and notarization secrets. Create the `release-signing` and `desktop-signing` environments, restricted to `v*` tags, and keep the signing secrets there. Also needed: `CODECOV_TOKEN`; `SEMGREP_APP_TOKEN` with the `SEMGREP_ENABLED` variable; and the Dependabot labels `ci`, `docker`, `desktop` and `javascript`.
6. **Review the open dependabot PRs.** PRs #8, #11, #18, #19 and #21 (GitHub Actions) are superseded by the new SHA pins. Several others upgrade cryptographic crates (`chacha20poly1305` 0.11-rc, `sha2` 0.11, `aead` 0.6-rc); review those separately. Do not run a bare `cargo update`: it pulls `ml-dsa` 0.1.3, which breaks `dybervpn-protocol`.

## Upgrade notes (behaviour changes)

| Area | Change | What operators must do |
|---|---|---|
| Handshakes | A classic initiation to a hybrid or PQ-only peer is dropped. PQ-only refuses to run without ML-DSA keys. | Make sure both ends use the same mode; give PQ-only peers ML-DSA keys. |
| Key age | `key_max_age_hours` (default 720 = 30 days) is now enforced. The first-seen time persists in `<crl>.seen.json`, or `<config>.key-seen.json` without a CRL. | Rotate keys within 30 days, or set `key_max_age_hours = 0` under `[security]` to disable expiry. |
| Revocation | `revoke-key`, `suspend-key` and `reinstate-key` require `[security] crl_path`. Revocation takes effect within 5 s. A corrupt CRL refuses startup. | Set `crl_path` to an absolute path. |
| Broker | Refuses to start without a client allowlist and a policy, unless `allow_any_client` / `allow_all_traffic` are set. Connectors must register within 10 s. | Add `authorized_clients` and `policy_file`. |
| Enrollment | `https://` required (`--insecure` for plain HTTP); `--ca-cert` for private CAs. Stricter HTTP handling; duplicate, revoked or over-quota enrollments refused. | Put the API behind TLS. |
| Policy | Malformed rules now make their role deny-all; an unloadable policy file denies everything. | Check existing policies before upgrading. |
| Reload | An invalid config is rejected and the running one kept. Private-key, mode, address, MTU and port changes need a restart. | — |
| Audit | Log file `0600`, directory `0750`; repeated records capped at 10 per peer per minute. | — |
| PID files | No `/tmp` fallback. Non-root use needs `XDG_RUNTIME_DIR`. | — |
| `add-peer` | Endpoints must be `IP:port`. PQ-only peers get ML-DSA keys and the server's ML-DSA public key. | — |
| systemd | The unit can no longer change kernel settings. | Set `net.ipv4.ip_forward = 1` in `/etc/sysctl.d/99-dybervpn.conf` on servers. |
| Releases | Publishing fails without `MLDSA_SIGNING_KEY`. | Add the secret before the next tag. |

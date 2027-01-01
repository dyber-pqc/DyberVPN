# Changelog

All notable changes to DyberVPN will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-31

This release closes the open findings of the December 2026 security audit
(docs/security-audit-2026-12.md). It changes the wire protocol and several
defaults, so read "Upgrading from 0.3" first.

### Upgrading from 0.3

- **Upgrade every node together.** pq-only handshakes, and connector
  registration with the Broker, do not work between 0.3 and 0.4. The logs say
  the other side may be running an older DyberVPN.
- **pq-only is the default mode.** A config without a `mode` line now needs
  ML-DSA keys (`dybervpn genkey -m pqonly`) or `mode = "hybrid"`; it fails to
  load with a message saying so. The same applies to the Broker, which also
  needs an `mldsa_public_key` on every `[[broker.authorized_client]]` and
  `[[broker.authorized_connector]]` in pq-only mode.
- **Servers no longer route by default.** Without `[interface] forwarding =
  true`, a server only accepts traffic addressed to itself and leaves
  `net.ipv4.ip_forward` alone. Set it on servers that connect clients to each
  other or to a LAN, or that act as a full-tunnel gateway. A full-tunnel
  gateway also needs a masquerade (NAT) rule, which DyberVPN does not add;
  docs/configuration.md has nftables, iptables and firewalld examples.
- **The enrollment API needs TLS on a network.** `dybervpn up` refuses to serve
  it as plaintext HTTP on a non-loopback address. Set `[enrollment] tls_cert`
  and `tls_key`, put it behind a TLS proxy on a loopback address, or opt into
  cleartext with `insecure = true` / `--insecure`.
- **Keys published in this repository's git history are refused.** Replace any
  deployed key that came from commits 067e0ee, 4d6c2c5, e8bdb1a or 6598606.
- **The Broker expires keys after 720 hours** (`[broker] key_max_age_hours`,
  0 disables), like the tunnel daemon.
- `dybervpn genkey` and `init` no longer print an Ed25519 key pair; no mode
  ever used it.
- **Static ML-KEM keys are gone** (CRYPTO-9). Hybrid and pq-only handshakes
  have always generated a fresh ML-KEM-768 key pair per handshake, so
  `pq_private_key`, `pq_public_key`, `broker_pq_public_key` and `[broker]
  pq_private_key` were never used. 0.4 no longer generates or needs them.
  Configs that still have them load; `up`, `check`, `connect` and reload log
  one warning naming the lines you can delete. A 0.3 node cannot be
  configured for a 0.4 peer (0.3 requires the peer's `pq_public_key`), and
  enrollment between 0.3 and 0.4 fails, which is one more reason to upgrade
  every node together.

### Security

- ML-DSA-65 signatures are bound to their purpose with FIPS 204 context
  strings (`dybervpn/v2/handshake-init`, `dybervpn/v2/handshake-resp`,
  `dybervpn/v2/connector-register`, `dybervpn/v2/key-check`), so a signature
  made for one purpose never verifies for another (CRYPTO-6). Release and
  `dybervpn sign` signatures keep the empty context, so 0.3 release signatures
  still verify.
- Secret keys and intermediate secrets are wiped from memory when no longer
  needed: X25519, ML-DSA and ML-KEM secret keys, shared secrets, Noise chaining
  keys, preshared keys and the data-plane ChaCha20-Poly1305 keys (CRYPTO-8).
  There is no per-packet cost.
- Connector registration can no longer be replayed (BRK-2). The Broker sends a
  single-use 32-byte challenge on each control connection, and the
  connector's ML-DSA signature covers it together with every registration
  field (control protocol v2).
- The Broker drops packets from and to a revoked, suspended or expired key from
  the first packet after the revocation state changes, and checks the CRL file
  every 5 seconds (BRK-8).
- The audit log is tamper-evident (TUN-12). Records are hash-chained (`seq`,
  `prev_hash`) across restarts and log rotation, and `dybervpn audit verify`
  names the first edited, deleted, inserted or reordered record.
- The enrollment API serves HTTPS itself (rustls), so enrollment tokens and
  issued configs no longer need a separate proxy to be protected.
- IP forwarding is opt-in (TUN-17); see "Upgrading from 0.3".
- The daemon, `dybervpn broker`, `dybervpn check` and the enrollment API refuse
  the keys that were published in the project's git history (CICD-5).
- The desktop app's kill switch, DNS leak protection, always-on and lockdown
  settings are enforced (DESK-1). Before, they were saved but did nothing.
  The CLI enforces them through the OS firewall: an nftables table on Linux,
  Windows Filtering Platform filters on Windows and a pf anchor on macOS. A
  tunnel is shown as connected only once the CLI confirms every requested
  protection. A tunnel that crashes keeps blocking (fail closed) until it
  reconnects or is disconnected. See docs/network-protection.md.
- Desktop app on Linux: update zbus 5.19.2 to 5.19.3 for
  [RUSTSEC-2026-0752](https://rustsec.org/advisories/RUSTSEC-2026-0752), a
  deadlock that can stop a D-Bus service from answering calls. As in 0.3.1,
  only the Linux build includes zbus, to keep a single instance of the app
  running.

### Added

- `dybervpn audit verify [--rotated] [--json] <FILE>...`.
- `[enrollment] tls_cert`, `tls_key` and `insecure`; `dybervpn up --insecure`.
- `[interface] forwarding`.
- `[broker] key_max_age_hours`.
- Network protection for client tunnels: `dybervpn up --kill-switch
  --dns-leak-protection --allow-lan`, the matching `[protection]` config
  section, and `dybervpn lockdown enable|disable|status|restore`, which blocks
  all traffic outside DyberVPN tunnels even with no tunnel connected, across
  reboots. `dybervpn up` prints a `DYBERVPN_READY` line listing the
  protections in force.
- Routes for `allowed_ips` are installed on Windows (IP Helper API) and macOS
  (`route`) as well as Linux, and removed when a peer is removed or revoked and
  on a clean shutdown. Only routes DyberVPN added are ever removed.
- Full tunnel works (`allowed_ips = "0.0.0.0/0, ::/0"`). The default route is
  installed as two half routes, so the existing default route is left alone,
  and each VPN server endpoint gets a host route via the previous next hop so
  the encrypted traffic does not loop into the tunnel. That bypass route
  follows a roaming endpoint and is put back if it disappears. Bypass routes
  left by a crashed daemon are removed by the next `dybervpn up` or by
  `dybervpn down`. The kill switch works with full tunnel.
- Desktop: an Allow LAN setting; always-on reconnects a dropped tunnel with
  backoff, connects the last-used tunnel at launch and, on Windows, starts the
  app at sign-in; protections left by a crashed tunnel are listed in Settings
  with a button to remove them.
- `"pq-only"` is accepted as a spelling of `"pqonly"`.
- Windows installers can be Authenticode-signed with an EV certificate on a
  YubiKey: `scripts/windows-sign.ps1` and `scripts/build-desktop-windows.ps1`.
  The release process is in docs/releasing.md.

### Changed

- `dybervpn genkey`, `init` and `enroll` produce pq-only configurations, and
  the example configs are pq-only. The desktop app defaults to pq-only too, and
  its peer details show the peer's ML-DSA key.
- Enrollment API: a `pq_public_key` in the request is ignored (0.3 clients
  still send it), and the response no longer has `server_pq_public_key`.
- Connector control protocol v2: `Register` no longer carries
  `pq_public_key`. A Broker ignores the field from a 0.3 connector.
- The NIST ACVP runner sends ML-DSA vectors with non-empty contexts through
  DyberVPN's own crypto backend as well.
- Documentation no longer says that classic and hybrid mode authenticate with
  Ed25519 (they use X25519 static keys) or that the handshake KDF is
  HKDF-SHA256 (it is HMAC-BLAKE2s).
- Dependency updates, including thiserror 2, toml 1, nix 0.31, socket2 0.6,
  axum 0.8, prometheus-client 0.26, dashmap 6, etherparse 0.21 and base64
  0.23. Base64 input is still accepted with or without `=` padding, as before.

### Fixed

- Metrics: counters were exported with a doubled suffix, for example
  `dybervpn_handshakes_total_total`. They are now exported under the names in
  docs/deployment.md (`dybervpn_handshakes_total`, `dybervpn_bytes_sent_total`
  and so on). Update dashboards or alerts that used the doubled names.
- `dybervpn init` wrote `allowed_ips` as a list, which the config parser
  rejected.
- `dybervpn status` always said `mode: hybrid`. It now shows the mode the
  tunnel was started with, or `unknown` for a tunnel started by 0.3.
- macOS: the tunnel's utun name is read from the kernel instead of computed,
  which went wrong for unit 0.
- CI runs the network-protection and full-tunnel tests in Docker, and the
  unit tests on Windows and macOS as well as Linux.
- The fuzz workflow's `cargo fetch --locked` failed because `fuzz/Cargo.lock`
  lacked the rustls packages.

### Known limitations

- The kill switch, DNS leak protection, lockdown and routes are tested end to
  end on Linux only. On Windows (WFP, IP Helper, netsh) and macOS (pf, route,
  networksetup) the generated rules and commands are unit-tested, but they
  have not yet been run against a live tunnel. Test them on your own systems
  before relying on them.
- DNS leak protection blocks plain DNS (port 53) only, not DNS over HTTPS or
  TLS. The tunnel carries IPv4 only: with `::/0` IPv6 is sent into the tunnel
  and dropped, so it does not leak but does not work either.
- Broker clients without `allowed_ips` can claim up to 16 tunnel addresses
  (audit BRK-4, partly fixed).
- Not FIPS 140-3 validated; not CNSA 2.0 compliant. No independent third-party
  audit yet.

### Planned

- QUAC 100 hardware acceleration
- FIPS 140-3 validated crypto module
- iOS/Android mobile clients
- Enterprise fleet management
- Certificate-based authentication

## [0.3.1] - 2026-12-31

### Security

- Desktop app on Linux: update zbus 5.14.0 to 5.19.2 and zvariant 5.10.0 to
  5.15.2 for [RUSTSEC-2026-0740](https://rustsec.org/advisories/RUSTSEC-2026-0740)
  and [RUSTSEC-2026-0741](https://rustsec.org/advisories/RUSTSEC-2026-0741)
  (GHSA-v9rf-3vmw-55xv, denial of service). A program in the user's login
  session could send a D-Bus message that made the app use gigabytes of
  memory, drop its D-Bus connection or panic. zbus is used only by the Linux
  build, to keep a single instance of the app running; the Windows and macOS
  installers, the CLI, the daemon, the broker and the container image do not
  include it. Upgrade the Linux `.deb` or `.AppImage` from 0.3.0.

### Fixed

- Container images: a release now also moves the rolling tags `:X.Y`, `:X`
  and `:latest`, each only when it is the newest final release that tag
  covers. Before this, `:0` and `:0.1` had pointed at 0.1.3 since that
  release. The new Container Tags workflow repairs the tags of a release
  that is already published.
- CI can be started by hand (`workflow_dispatch`).

## [0.3.0] - 2026-12-31

Security release. It fixes the findings of the December 2026 audit ([docs/security-audit-2026-12.md](docs/security-audit-2026-12.md)): 66 findings, 56 fixed, 7 partly fixed, 3 open (all Low or Info). Read **Upgrade notes** below before upgrading: several defaults now fail closed.

### Security

- **Post-quantum downgrade fixed (Critical).** An on-path attacker could turn a hybrid or PQ-only handshake into classic WireGuard, and ML-DSA authentication could be skipped. Each mode now accepts only its own handshake types (classic 1/2, hybrid 5/6, PQ-only 7/8), and PQ-only refuses to run without ML-DSA keys.
- **PQ-only mode works end to end**: the daemon routes types 7/8 and enrollment issues ML-DSA keys.
- **Broker fails closed**: it requires an authorized-client list and an access policy. Connector registration is signed and bounded.
- **Enrollment over verified TLS** (`--ca-cert` for private CAs); plain HTTP needs `--insecure`.
- **Revocation and key expiry enforced.** Revoked keys are disconnected within about 5 seconds. Unauthenticated packets can no longer move a peer's endpoint.
- **FIPS 203 input checks.** Encapsulation and decapsulation keys are checked (§7.2 / §7.3) before use; the `ml-kem` crate does neither.
- **Malformed ML-DSA secret keys are rejected** instead of panicking (found by fuzzing).
- **Desktop app** shows the real connection state; settings that do nothing yet are labelled "Not yet enforced".
- **Compliance claims corrected.** DyberVPN is not FIPS 140-3 validated and does not meet CNSA 2.0; the handshake KDF is HMAC-BLAKE2s, not HKDF-SHA256. See the CNSA 2.0 gap analysis in [docs/security-model.md](docs/security-model.md).
- **CI/CD hardened**: actions pinned by SHA, least-privilege tokens, blocking security jobs, ML-DSA-signed releases, cargo-deny and cargo-audit policies, hardened Docker image and systemd unit.

### Added

- **NIST ACVP verification**: all 225 ML-KEM-768 and ML-DSA-65 test cases from NIST's ACVP-Server (`scripts/fetch-acvp-vectors.sh`, `tests/nist_acvp.rs`).
- **`dybervpn self-test`**:
  - known-answer tests from NIST ACVP and RFCs;
  - in-memory handshakes in every mode, with downgrade and tamper checks;
  - `--acvp-dir` for the full NIST files and `--json` for a report.
  The daemon and the crypto backend refuse to run if the self-test fails.
- **End-to-end tunnel test** (`tests/e2e/`): real tunnels in Linux network namespaces with packet-capture checks. A separate FIPS 204 implementation verifies every ML-DSA signature. Negative cases cover downgrades, wrong keys and revoked keys.
- **Continuous fuzzing** (`fuzz/`): 15 libFuzzer targets for every untrusted-input parser.
- **Workflows**: Crypto Verification (Linux, Windows, macOS), E2E Tunnel and Fuzz.
- **[docs/verifying-cryptography.md](docs/verifying-cryptography.md)**: how to check each cryptographic claim yourself.
- Desktop screenshots in the README.

### Upgrade notes

- `key_max_age_hours` (default 720 = 30 days) is now enforced. Rotate keys, or set it to `0` under `[security]`.
- `revoke-key`, `suspend-key` and `reinstate-key` need `[security] crl_path`. A corrupt CRL now prevents startup.
- The broker refuses to start without `authorized_clients` and a policy, unless `allow_any_client` / `allow_all_traffic` are set.
- Enrollment needs `https://`, or `--insecure` for plain HTTP.
- A classic initiation to a hybrid or PQ-only peer is dropped. Both ends must use the same mode.
- Malformed policy rules make their role deny-all.
- The systemd unit no longer changes kernel settings: set `net.ipv4.ip_forward = 1` in `/etc/sysctl.d/99-dybervpn.conf` on servers.
- CLI log lines go to stderr.

The full list is in the audit report under "Upgrade notes".

### Known limitations

- Not FIPS 140-3 validated; not CNSA 2.0 compliant.
- Hybrid mode authenticates with X25519 static keys only; use PQ-only mode for post-quantum authentication.
- ML-DSA signatures use an empty context string (CRYPTO-6), and secrets are not zeroized (CRYPTO-8).
- No independent third-party audit yet.

## [0.1.4] - 2026-04-05

### Added

- **Tauri Desktop Client**: Full-featured cross-platform GUI for Windows, macOS, and Linux
  - Tunnel management: import TOML configs, connect/disconnect with real-time traffic stats
  - Key generation UI for hybrid, PQ-only, and classic modes
  - Settings dashboard: kill switch, DNS leak protection, split tunneling, crypto mode selection
  - Fleet management: device enrollment, key revocation/suspension, audit log viewer
  - Device posture assessment: OS version, firewall, disk encryption, antivirus checks
  - System tray: minimize to tray, double-click restore, quick connect/disconnect
  - Single instance guard: prevents duplicate app launches
  - Auto-connect on launch: optionally connect first tunnel on startup
  - Graceful shutdown: all tunnels torn down cleanly on exit
  - Error boundary: branded crash recovery screen with reload button
  - Demo mode: full UI runs in any browser without Tauri backend
- **GitHub Actions Workflows**:
  - `desktop-ci.yml`: Frontend build + Tauri cross-platform compilation + Clippy linting
  - `desktop-release.yml`: Automated installer generation (.exe, .msi, .dmg, .deb, .AppImage)
  - `benchmarks.yml`: PQ crypto benchmarks with PR comparison via critcmp
  - `security-audit.yml`: cargo-audit, npm audit, supply chain checks, crypto validation, CodeQL SAST
- **Device Posture Assessment**: Real OS-level checks (Windows: PowerShell queries for firewall, BitLocker, Defender)
- **README**: Updated with desktop client documentation, CI badges, and updated roadmap

## [0.1.3] - 2026-02-25

### Added

- **Peer-to-peer forwarding**: Server routes packets directly between connected peers
  in-process, bypassing TUN device and kernel routing for lower latency
- **Hot-reload via SIGHUP**: `dybervpn reload <interface>` or `kill -HUP` reloads
  config, adds/removes peers without dropping existing sessions
- **`remove-peer` command**: Remove peers by name, public key prefix, or VPN IP
  with confirmation prompt (`-y` to skip)
- **`list-peers` command**: Show all configured peers with details; `--json` for
  machine-readable output
- **Enrollment API**: HTTP endpoint for automated client provisioning
  - Server: `[enrollment]` config section with token-based auth
  - Client: `dybervpn enroll -s server:8443 -t token -n name` generates keys,
    enrolls with server, receives complete config
  - `GET /health`, `GET /status`, `POST /enroll` endpoints
  - Auto-triggers config reload after enrollment
- **Daemonization**: Proper double-fork with PID file management
  - PID files in `/var/run/dybervpn/` (fallback `/tmp/`)
  - Stale PID detection and cleanup
  - `dybervpn up` without `-f` runs as background daemon
- **Key rotation/expiry**: Sessions older than 24 hours force re-key automatically
- **IP forwarding auto-enable**: Server auto-enables `net.ipv4.ip_forward` for
  peer-to-peer routing
- **Route management**: Auto-adds `ip route` entries for peer `allowed_ips` through
  TUN device
- **Peer statistics**: Track tx/rx bytes, forwarded packets, handshake times per peer;
  logged on shutdown
- **Multi-peer handshake routing**: Handshake init packets tried against all peers
  (O(n) scan) instead of always picking the first peer
- **`add-peer` command**: One-command peer provisioning — generates client keys,
  appends to server config, outputs complete client config with auto-assigned IP

### Changed

- TUN file descriptor set to non-blocking (`O_NONBLOCK`) — fixes event loop deadlock
  that starved UDP socket reads
- `add-peer` now prints `dybervpn reload` hint instead of suggesting server restart
- Poll-based event loop processes up to 64 packets per fd per iteration

## [0.1.1] - 2026-02-24

### Added

- **ML-DSA-65 Artifact Signing**: Post-quantum code signing for release binaries
  - `dybervpn sign-keygen`: Generate ML-DSA-65 signing keypairs (FIPS 204)
  - `dybervpn sign`: Sign any file with ML-DSA-65 detached signatures
  - `dybervpn verify`: Verify ML-DSA-65 signatures on files
  - Custom binary signature format (`.sig.mldsa`, 3,358 bytes)
  - SHA-256 file hash + Unix timestamp + ML-DSA-65 signature
  - Tamper detection with clear error messages
- **Release signing public key** (`release-signing.mldsa.pub`) included in repo
- **CI/CD PQ signing**: Release workflow automatically signs all artifacts with ML-DSA-65

### Changed

- Release workflow now includes post-quantum signature verification instructions
- Updated `.gitignore` to protect signing keys while allowing public key distribution

## [0.1.0] - 2026-02-24

### Added

- **Post-Quantum Key Exchange**: ML-KEM-768 + X25519 hybrid key exchange (NIST FIPS 203)
- **Post-Quantum Authentication**: ML-DSA-65 signatures for `pqonly` mode (NIST FIPS 204)
- **Three Operating Modes**:
  - `hybrid` (default): ML-KEM-768 + X25519 key exchange, Ed25519 authentication
  - `pqonly`: ML-KEM-768 + X25519 key exchange, ML-DSA-65 mutual authentication
  - `classic`: Standard WireGuard (X25519 + Ed25519)
- **CLI Commands**:
  - `genkey`: Generate key pairs for all modes
  - `up`: Start VPN tunnel (foreground or daemon)
  - `down`: Stop VPN tunnel
  - `status`: Show running tunnels
  - `check`: Validate configuration files
  - `version`: Display version and crypto info
  - `benchmark`: Run cryptographic benchmarks
- **Configuration**: TOML-based configuration with ML-KEM and ML-DSA key fields
- **Deployment**:
  - Docker support with multi-stage builds
  - systemd service file
  - docker-compose for quick deployment
- **Documentation**: README, SECURITY, CONTRIBUTING, and full API documentation
- **Testing**: 58 tests covering protocol, crypto, and tunnel operations

### Security

- CNSA 2.0 aligned algorithm selection
- Hybrid cryptography for defense-in-depth
- Forward secrecy with ephemeral keys
- ChaCha20-Poly1305 AEAD for data plane

### Performance

- ML-KEM-768: ~88 µs keygen, ~77 µs encaps, ~91 µs decaps
- ML-DSA-65: ~291 µs keygen, ~328 µs sign, ~166 µs verify
- Full hybrid handshake: ~250-300 µs
- Full PQ-only handshake: ~2-3 ms

## Version History

| Version | Date | Highlights |
|---------|------|------------|
| 0.1.0 | 2026-02-24 | Initial release with PQ crypto |

---

Copyright 2026 Dyber, Inc.

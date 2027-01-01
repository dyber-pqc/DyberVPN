# Fuzzing DyberVPN

Coverage-guided fuzz targets (cargo-fuzz / libFuzzer, built with
AddressSanitizer) for the code that parses untrusted input. CI runs every
target for 60 s on each pull request and push to `main`, and for 15 minutes
nightly (`.github/workflows/fuzz.yml`).

This directory is its own Cargo workspace with its own `Cargo.lock`. It is
excluded from the main workspace because it needs a nightly toolchain.

## Targets

Network-facing targets come first.

| Target | What it feeds | Reachable by |
|---|---|---|
| `tunn_decapsulate` | One datagram into `Tunn::decapsulate` (with or without source address, MAC1 fixed or not, under load, after sending an initiation) in each mode | anyone who can send UDP |
| `tunn_session` | Two `Tunn`s that complete a real handshake, then a program of data, re-handshakes with in-flight mutation (MAC1 recomputed), replays, splices, raw datagrams and timer ticks; checks that clean data packets decrypt to what was sent | anyone who can send UDP; peers |
| `handshake_messages` | Message types 1 to 8 at their exact sizes into the PQ parsers, `parse_incoming_packet`, `parse_handshake_anon`, `RateLimiter::verify_packet` (cookie replies) and `Tunn::dst_address` | anyone who can send UDP |
| `pq_kem_dsa` | ML-KEM encapsulation keys and ciphertexts, ML-DSA signatures and public keys, broker connector authentication, ML-DSA secret keys from config | peers (keys, signatures); config |
| `daemon_udp` | A server `Daemon` without a TUN device (loopback UDP, policy on or off, PSK) driven by two real clients and a stranger: data, raw datagrams, handshakes, replays, roaming, timers | anyone who can send UDP; peers |
| `broker_datagram` | `Broker::process_datagram` with two clients and a connector that registers over the real TCP control plane | anyone who can send UDP; peers |
| `broker_control` | NDJSON lines into a running broker's TCP control listener (one broker per mode), control protocol v2; if the input contains `@NONCE@` or `@SIG@` the harness first sends `Hello` and reads the `Challenge`, then `@TS@`, `@NONCE@` and `@SIG@` become a fresh timestamp, that challenge nonce and a valid connector signature over the Register line | anyone who can reach the control port |
| `connector_control` | Broker replies (Challenge, RegisterAck, heartbeats, garbage, an early close) into a connector's control client | a broker, or whoever sits on the path |
| `control_message` | `ControlMessage` JSON parsing, round-trip and the registration signing message | (shared by the two above) |
| `enrollment_request` | Raw HTTP requests into the enrollment server's request handler for classic, hybrid, pq-only and CRL-enabled servers; a successful enrollment must leave a valid server config and return a valid client config | anyone who can reach the enrollment port (most paths need the token) |
| `config_toml` | `dybervpn_protocol::Config` from TOML (parse, validate, re-serialize) and a live daemon config reload | local config |
| `broker_config` | Broker TOML: parse, `from_section`, all validations including ML-DSA key loading | local config |
| `policy_file` | Access-control policy JSON, then packet evaluation for known and unknown peers | local config |
| `ip_packet` | IPv4/IPv6 header and extension-header inspection used by policy and routing | anyone who can send through the tunnel |
| `revocation_file` | CRL JSON and the seen-key file, then revoke, suspend, reinstate, register and reload operations | local config |

Product code needed one feature-gated hook. The `fuzzing` feature of
`dybervpn-tunnel` adds `enrollment::fuzz_handle_request` and
`Daemon::fuzz_*`, so the targets can drive the enrollment handler from
memory and the daemon without a TUN device or root. The shipped binaries
never enable it. All other targets use the public API.

## Running locally

You need Linux (or WSL2, or Docker), a nightly toolchain and cargo-fuzz. CI
pins both:

```sh
rustup toolchain install nightly-2026-12-28
cargo +nightly-2026-12-28 install cargo-fuzz --version 0.13.2 --locked
cd fuzz
cargo +nightly-2026-12-28 fuzz build          # builds all targets
cargo +nightly-2026-12-28 fuzz list
cargo +nightly-2026-12-28 fuzz run tunn_session -- -max_total_time=300
```

`cargo fuzz run` writes new inputs into `corpus/<target>/`, which holds the
committed seeds. To run as CI does, without touching the seeds, use the
script. It writes to `corpus-cache/<target>/` and `artifacts/<target>/`, and
on a failure prints the input in hex and writes a minimized copy:

```sh
cargo +nightly-2026-12-28 fuzz build
scripts/run-target.sh tunn_session 300
scripts/run-target.sh daemon_udp 60 -jobs=4 -workers=4   # extra libFuzzer flags
```

On Windows or macOS, run it in a container:

```sh
docker run --rm -it -v "$PWD/..:/repo" -w /repo/fuzz rust:latest bash -c '
  rustup toolchain install nightly-2026-12-28 --profile minimal &&
  cargo +nightly-2026-12-28 install cargo-fuzz --version 0.13.2 --locked &&
  cargo +nightly-2026-12-28 fuzz build &&
  FUZZ_WORK_DIR=/tmp/corpus scripts/run-target.sh tunn_decapsulate 60'
```

Keep the working corpus on the container's own filesystem
(`FUZZ_WORK_DIR=/tmp/...`): libFuzzer on a host-mounted directory can be
hundreds of times slower.

Speeds differ widely. `ip_packet` and `control_message` run at tens or
hundreds of thousands of executions per second. Targets that do ML-KEM or
ML-DSA work for every input (`tunn_*`, `pq_kem_dsa`) run at hundreds. The
stateful ones that complete real handshakes over loopback UDP
(`tunn_session`, `daemon_udp`, `broker_datagram`) run at tens. Give those
longer runs, or `-jobs=N -workers=N`. Scratch files go under `/dev/shm`
when it exists.

### Regenerating the seeds

```sh
cargo +nightly-2026-12-28 run --release --example gen_corpus
```

This captures real handshake messages per mode, writes configs, enrollment
requests and control-plane messages for the test identities in `src/lib.rs`,
and adds the sample configs and CRLs from `config/`, `deploy/` and
`test-configs/`. Ephemeral keys and timestamps make the output differ from
run to run, so regenerate only when an input format changes. Seeds whose
names start with `regression-` are past crashes. Keep them.

The private keys in the seeds belong to the fixed test identities in
`src/lib.rs`, which are derived from constants. They are not secrets and
must never be used outside the fuzz targets.

## Reproducing a crash

When a CI fuzz job fails, its log shows the input in hex and the panic or
sanitizer report. The `fuzz-artifacts-<target>` artifact of the run holds
`crash-<sha1>` (or `timeout-`, `leak-`, `oom-`), its `.minimized` copy and
`fuzz.log`.

```sh
cd fuzz
cargo +nightly-2026-12-28 fuzz build <target>
# run one input; prints the panic message and stack trace
cargo +nightly-2026-12-28 fuzz run <target> path/to/crash-<sha1>
RUST_BACKTRACE=1 target/x86_64-unknown-linux-gnu/release/<target> path/to/crash-<sha1>
# shrink it further
cargo +nightly-2026-12-28 fuzz tmin <target> path/to/crash-<sha1>
# print it as hex
od -An -tx1 path/to/crash-<sha1>
```

`cargo fuzz fmt <target> <input>` does not help here, because the targets
take raw bytes, not `Arbitrary` structures. The comment at the top of each
target in `fuzz_targets/` describes its input layout.

Once it is fixed, add a unit test next to the fixed code and copy the input
to `corpus/<target>/regression-<short-name>`, so that every later run
replays it.

## Findings

| Target | Finding | Fix |
|---|---|---|
| `pq_kem_dsa` | An ML-DSA-65 secret key whose s1/s2 nibbles are above 8 panicked in ml-dsa's `SigningKey::from_expanded` (assertion in `BitPack::unpack`). Reachable only through a local config or key file (audit CRYPTO-6). | `dybervpn-protocol` rejects such keys before `from_expanded` (test `test_mldsa_malformed_secret_key_is_an_error`; seed `regression-crypto6-malformed-mldsa-sk`). |

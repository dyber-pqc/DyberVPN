# End-to-end tunnel test

`run.sh` brings up real DyberVPN tunnels on a Linux network stack in every operating mode, pings across them, and records the UDP traffic between the two ends with `tcpdump`. It then checks in the capture that the handshake on the wire is the one the mode promises. Negative cases check that downgrade attempts, a wrong ML-DSA key and a revoked key get **no** tunnel.

The [`E2E Tunnel`](../../.github/workflows/e2e-tunnel.yml) workflow runs it on every pull request, on pushes to `main`, weekly, and on demand. It uploads the captures, logs and reports as the `dybervpn-e2e-attempt-<n>` artifact, kept for 30 days, and writes a summary table to the job page.

## What it checks

```
  netns dve2e-srv                                         netns dve2e-cli
  ┌───────────────────────────────┐                ┌───────────────────────────────┐
  │ dybervpn up (server)          │                │ dybervpn up (client)          │
  │ TUN dvpn-srv 10.200.200.1/24  │                │ TUN dvpn-cli 10.200.200.2/24  │
  │ veth-srv 192.0.2.1/24 :51820  │◄══ veth pair ══►│ veth-cli 192.0.2.2/24         │
  │      ▲ tcpdump -w capture.pcap│   MTU 1500     │                               │
  └───────────────────────────────┘                └───────────────────────────────┘
```

Each case generates fresh keys with `dybervpn genkey -m <mode>`, writes both configs, validates them with `dybervpn check`, and starts `dybervpn up -f` in each namespace.

| Case | Setup | Must happen |
|---|---|---|
| `classic` | both ends `classic` | tunnel up; handshake types **1/2** (148 / 92 B) |
| `hybrid` | both ends `hybrid` | tunnel up; types **5/6** (1332 / 1180 B) |
| `pqonly` | both ends `pqonly` | tunnel up; types **7/8** (4641 / 4489 B, IP-fragmented) |
| `downgrade-classic` | (a) pq-only server; the client uses its enrolled identity in `classic` mode | server answers nothing; the log shows "possible downgrade attempt" |
| `downgrade-hybrid` | (b) the same with a `hybrid` client | server answers nothing; same log line |
| `wrong-server-mldsa` | (c) pq-only client configured with someone else's ML-DSA key for the server | server answers (type 8); client rejects the signature; no data |
| `wrong-client-mldsa` | (c2) pq-only server configured with the wrong ML-DSA key for the client | server rejects the signature and answers nothing |
| `revoked-client` | (d) hybrid server with `[security] crl_path`; tunnel up; then `dybervpn revoke-key -p client` | the running server drops the peer within 5 s without a reload, and traffic stops; after a restart the server refuses the client's handshake |

The bash part checks that the daemons come up, that ping does or does not get through in both directions, and that the daemon logs give the expected reason.

`pcap_check.py` then checks the capture. It uses only the Python standard library and reassembles IPv4 fragments itself. It checks that:

- every DyberVPN message has a known type (the first 4 bytes, a little-endian u32) and exactly the size the code defines. The derivation of every size is in the comment at the top of `pcap_check.py`. The UDP length field must match the reassembled datagram.
- the client sends only its own mode's initiation type, and the server only that mode's response type, or nothing at all.
- every response's receiver index matches an initiation's sender index. Type-4 data follows in both directions and is addressed to the handshake's indexes. In negative cases there is no type-4 data at all.
- hybrid and pq-only: bytes 148..1332 of every initiation pass the FIPS 203 encapsulation-key modulus check, so they really are an ML-KEM-768 key. Random bytes pass with probability about 10⁻⁶⁹. Every initiation carries a fresh key, and every response a distinct ciphertext.
- pq-only: every ML-DSA-65 signature is well formed and **verifies** under the right public key, over the transcript the code signs. `mldsa65.py` does this; it is an independent FIPS 204 implementation that shares no code with DyberVPN, which uses the RustCrypto `ml-dsa` crate. No signature may verify under the wrong key a negative case configured. A one-bit change to the transcript must break verification. With OpenSSL 3.5 or later installed, `run.sh` also verifies every captured signature with OpenSSL, a third implementation. Ubuntu 24.04 ships OpenSSL 3.0, so CI skips this step and logs an `[INFO]` line.

### What a capture cannot show

- **Whether the session keys include the ML-KEM shared secret.** Decapsulating needs the initiator's ephemeral ML-KEM secret key, which never leaves the process. The capture shows a fresh, well-formed ML-KEM-768 key and a 1088-byte ciphertext in every handshake. Mixing the secret into the keys is code (`hybrid_integration::derive_hybrid_session_keys`), covered by the unit tests.
- **Authentication of the ML-KEM key in hybrid mode.** In hybrid mode the ML-KEM ephemeral key is not authenticated; only pq-only mode signs it with ML-DSA. See "Remaining design limitation" in [`docs/security-audit-2026-12.md`](../../docs/security-audit-2026-12.md).
- **An on-path rewrite.** Cases (a) and (b) are a weaker client using a legitimate identity. An on-path attacker who strips the PQ material from a real handshake is covered by unit tests: `hybrid_responder_rejects_init_stripped_to_classic` and `pqonly_responder_rejects_init_with_mldsa_stripped` in `boringtun/src/noise/mod.rs`, and `classic_init_to_hybrid_daemon_is_dropped` in `daemon.rs`.

The test uses IPv4 only.

## Running it locally

You need Linux, root (the script re-runs itself with `sudo`), `iproute2`, `tcpdump`, `iputils-ping`, `python3` and `/dev/net/tun`:

```bash
sudo apt-get install -y iproute2 tcpdump iputils-ping python3

tests/e2e/run.sh                     # builds target/release/dybervpn, then runs every case
tests/e2e/run.sh --bin ./target/release/dybervpn --out /tmp/e2e
tests/e2e/run.sh --only pqonly,downgrade-classic
tests/e2e/run.sh --list
```

Results go to `./e2e-results` unless you pass `--out`; under `sudo` they are handed back to your user. The run takes about 90 seconds and exits 0 when every case passes, 1 when a case fails, and 2 on a setup error. The script creates the namespaces `dve2e-srv` and `dve2e-cli` and deletes them again, even when it fails.

On macOS or Windows, run it in a privileged Linux container from the repository root. This command is the one used to verify the test:

```bash
mkdir -p e2e-results
docker run --rm --privileged \
  -v "$PWD:/src:ro" -v "$PWD/e2e-results:/out" \
  -v dybervpn-e2e-target:/target -e CARGO_TARGET_DIR=/target -w /src \
  rust:latest bash -c 'apt-get update -qq &&
    apt-get install -y -qq --no-install-recommends iproute2 tcpdump iputils-ping python3 >/dev/null &&
    tests/e2e/run.sh --out /out'
```

The image's OpenSSL 3.5 adds the OpenSSL signature cross-check. On Docker Desktop for Windows with Git Bash, set `MSYS_NO_PATHCONV=1` first.

## What is in the results

```
e2e-results/
  summary.md  summary.txt  environment.txt    one line per case; binary hash, kernel, tool versions
  <case>/
    report.txt                 every check of the case, then the capture report(s)
    capture.pcap               tcpdump on veth-srv: all IPv4, full packets (revoked-client has two)
    capture.report.txt/.json   the pcap_check.py report; the JSON lists every message
    capture.signatures/        pq-only: each signed transcript (.msg), signature (.sig),
                               the ML-DSA-65 public keys as PEM, openssl-verify.sh
    server.log  client.log     daemon logs at debug level (revoked-client: -1 before, -2 after restart)
    server.toml  client.toml   the configs, with throwaway keys generated for this run
    *.keys  public-keys.txt    `dybervpn genkey` output; every public key
    ping-*.txt  tcpdump*.log   raw ping and tcpdump output
    *.check.txt                `dybervpn check` output for each config
    *.key-seen.json            key first-seen times, written by the daemon next to its config
    revoke-key.txt  revoked-keys.json   revoked-client: the CLI output and the CRL it wrote
```

The private keys in the artifact were generated for this run, used only between the two namespaces, and then discarded. They protect nothing.

## Reading the captures

### Re-run the checker

```bash
python3 tests/e2e/pcap_check.py e2e-results/pqonly/capture.pcap --mode pqonly --expect connect \
  --client-mldsa-pk "$(sed -n 's/^client.mldsa_public_key = //p' e2e-results/pqonly/public-keys.txt)" \
  --server-mldsa-pk "$(sed -n 's/^server.mldsa_public_key = //p' e2e-results/pqonly/public-keys.txt)"
```

It reads pcap and pcapng, including captures you take yourself. Give `--server-ip`, `--client-ip` and `--port` for other addresses.

### Wireshark

- **Fragments.** A pq-only handshake does not fit a 1500-byte MTU, so each one appears as three `Fragmented IP protocol` frames, then one frame carrying the reassembled datagram (`[4 IPv4 Fragments (4649 bytes)]`). Wireshark reassembles by default (Preferences › Protocols › IPv4 › *Reassemble fragmented IPv4 datagrams*).
- **Types 1–4** (classic handshake, cookie reply, transport data) are decoded by Wireshark's built-in WireGuard dissector.
- **Types 5–8** are unknown to Wireshark and show as bare UDP (`Len=1332`). Load the dissector in this directory to see every field:

  ```bash
  wireshark -X lua_script:tests/e2e/dybervpn.lua e2e-results/pqonly/capture.pcap
  tshark -X lua_script:tests/e2e/dybervpn.lua -r e2e-results/pqonly/capture.pcap -Y dybervpn
  ```

  To load it permanently, copy it to your personal Lua plugins folder (Help › About Wireshark › Folders). Wireshark does not run Lua plugins as root.

Display filters that work without the plugin (`udp.length` is the payload plus 8):

| Type | Message | UDP payload | Filter |
|---|---|---|---|
| 1 | classic initiation | 148 | `udp.payload[0:4] == 01:00:00:00` |
| 2 | classic response | 92 | `udp.payload[0:4] == 02:00:00:00` |
| 4 | transport data | 32 + inner packet | `udp.payload[0:4] == 04:00:00:00` |
| 5 | hybrid initiation | 1332 | `udp.payload[0:4] == 05:00:00:00 && udp.length == 1340` |
| 6 | hybrid response | 1180 | `udp.payload[0:4] == 06:00:00:00 && udp.length == 1188` |
| 7 | pq-only initiation | 4641 | `udp.payload[0:4] == 07:00:00:00 && udp.length == 4649` |
| 8 | pq-only response | 4489 | `udp.payload[0:4] == 08:00:00:00 && udp.length == 4497` |

With the plugin, use `dybervpn`, `dybervpn.type == 7`, `dybervpn.mlkem_ek`, `dybervpn.mldsa_sig` and so on.

### Byte layout (offsets into the UDP payload)

| Bytes | Initiation (5, 7) | Bytes | Response (6, 8) |
|---|---|---|---|
| 0..4 | type (LE u32) | 0..4 | type |
| 4..8 | sender index | 4..8 | sender index |
| 8..40 | X25519 ephemeral | 8..12 | receiver index |
| 40..88 | encrypted static (32 + 16 tag) | 12..44 | X25519 ephemeral |
| 88..116 | encrypted timestamp (12 + 16 tag) | 44..60 | encrypted empty (16 tag) |
| 116..132 / 132..148 | mac1 / mac2 | 60..76 / 76..92 | mac1 / mac2 |
| 148..1332 | ML-KEM-768 encapsulation key (1184) | 92..1180 | ML-KEM-768 ciphertext (1088) |
| 1332..4641 | type 7 only: ML-DSA-65 signature (3309) | 1180..4489 | type 8 only: ML-DSA-65 signature (3309) |

The first 148 / 92 bytes are a standard WireGuard message whose type was rewritten after the MACs were computed. A receiver therefore checks mac1 with type 1 / 2 restored (`rate_limiter.rs`).

### Verifying the ML-DSA-65 signatures yourself

The signatures are pure ML-DSA-65 (FIPS 204) with an empty context string. They are computed before the type is rewritten and with the MACs zeroed, over:

```
init transcript = 01 00 00 00 ‖ init[4:116] ‖ 32 zero bytes ‖ init[148:1332]          signed by the client
resp transcript = init transcript ‖ 02 00 00 00 ‖ resp[4:60] ‖ 32 zero bytes ‖ resp[92:1180]   signed by the server
```

`capture.signatures/` holds each transcript (`NN-type7-init.msg`), its signature from the wire (`.sig`), and the public keys in PEM. With OpenSSL 3.5 or later:

```bash
sh e2e-results/pqonly/capture.signatures/openssl-verify.sh
# or a single one:
openssl pkeyutl -verify -pubin -inkey client-mldsa65.pub.pem -rawin -in 01-type7-init.msg -sigfile 01-type7-init.sig
```

Without OpenSSL 3.5, use the verifier in this directory, which needs only Python:

```bash
cd e2e-results/pqonly/capture.signatures
python3 ../../../tests/e2e/mldsa65.py client-mldsa65.pub.pem 01-type7-init.msg 01-type7-init.sig
```

Any other FIPS 204 implementation works too: verify `.sig` over `.msg` with the raw key from `public-keys.txt` and an empty context.

## Troubleshooting

- **`/dev/net/tun is missing`**, or **`ip netns add` fails**: the container needs `--privileged`. Network namespaces need `CAP_SYS_ADMIN` as well as `CAP_NET_ADMIN`.
- **A case fails**: read `<case>/report.txt` first, then `server.log` / `client.log`. Open the pcap with the Lua dissector to see what was on the wire.
- **Namespaces left over after a hard kill**: run `sudo ip netns del dve2e-srv; sudo ip netns del dve2e-cli`.

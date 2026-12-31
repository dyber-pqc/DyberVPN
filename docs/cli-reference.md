# CLI Reference

Complete reference for all DyberVPN commands.

## Global Options

```
-v, --verbose    Enable verbose logging
-h, --help       Print help
-V, --version    Print version
```

## Commands

### genkey

Generate cryptographic key pairs.

```bash
dybervpn genkey [OPTIONS]
```

**Options:**

| Option | Short | Values | Default | Description |
|--------|-------|--------|---------|-------------|
| `--mode` | `-m` | `pqonly` (or `pq-only`), `hybrid`, `classic` | `pq-only` | Key generation mode; pq-only (the default since v0.4) adds ML-DSA-65 keys |
| `--format` | `-f` | `toml`, `wg` | `toml` | Output format (`wg` prints only the X25519 private key) |

**Examples:**

```bash
# Generate PQ-only keys (ML-KEM + X25519 + ML-DSA), the default
dybervpn genkey

# Generate hybrid keys (ML-KEM + X25519)
dybervpn genkey -m hybrid

# Generate classic WireGuard keys
dybervpn genkey -m classic

# Save to file
dybervpn genkey > server_keys.txt
```

**Output:**

```toml
# DyberVPN Key Pair
# Mode: PqOnly
# Generated: 2026-12-31T12:00:00Z

[interface]
mode = "pqonly"
private_key = "BASE64..."
# public_key = "BASE64..."

# Post-Quantum Keys (ML-KEM-768)
pq_private_key = "BASE64..."
# pq_public_key = "BASE64..."

# Post-Quantum Signing Keys (ML-DSA-65)
mldsa_private_key = "BASE64..."
# mldsa_public_key = "BASE64..."
```

---

### up

Start a VPN tunnel.

```bash
dybervpn up [OPTIONS]
```

**Options:**

| Option | Short | Required | Default | Description |
|--------|-------|----------|---------|-------------|
| `--config` | `-c` | Yes | - | Path to configuration file |
| `--foreground` | `-f` | No | false | Run in foreground |
| `--insecure` | | No | false | Allow the enrollment API to serve plaintext HTTP on a non-loopback address (same as `[enrollment] insecure = true`). Without it, and without `tls_cert` / `tls_key`, `up` refuses to start |
| `--kill-switch` | | No | false | Block all traffic outside the tunnel while it runs and after it drops, until `dybervpn down` (also `[protection] kill_switch`) |
| `--dns-leak-protection` | | No | false | Use `[interface] dns` as the system resolvers and block DNS to other servers (also `[protection] dns_leak_protection`) |
| `--allow-lan` | | No | false | Let local-network traffic through the kill switch (also `[protection] allow_lan`) |

**Examples:**

```bash
# Start as daemon
sudo dybervpn up -c /etc/dybervpn/server.toml

# Start in foreground (for debugging)
sudo dybervpn up -c /etc/dybervpn/server.toml -f

# Start with verbose logging
sudo dybervpn up -c /etc/dybervpn/server.toml -f -v
```

**Notes:**

- Requires root or CAP_NET_ADMIN capability
- Creates TUN interface specified in config
- PID file written to `/var/run/dybervpn/{interface}.pid`
- Adds a route into the tunnel for each peer's `allowed_ips` (Linux, Windows, macOS); `0.0.0.0/0` becomes `0.0.0.0/1` + `128.0.0.0/1`, with a host route that keeps the server endpoint outside the tunnel (see [Routes and full tunnel](network-protection.md#routes-and-full-tunnel))
- Once the tunnel and its protections are up, prints `DYBERVPN_READY {json}` on stdout
- See [Network Protection](network-protection.md) for the kill switch and DNS leak protection

---

### down

Stop a VPN tunnel.

```bash
dybervpn down <INTERFACE>
```

**Arguments:**

| Argument | Required | Description |
|----------|----------|-------------|
| `INTERFACE` | Yes | Interface name to stop |

Also removes what a tunnel that crashed or was killed left behind: its kill
switch and DNS changes, and the endpoint host routes of any full-tunnel
daemon that is no longer running.

**Examples:**

```bash
# Stop tunnel
sudo dybervpn down dvpn0

# Stop all tunnels
for iface in $(dybervpn status --json | jq -r '.interfaces[]'); do
  sudo dybervpn down $iface
done
```

---

### lockdown

Block all traffic outside DyberVPN tunnels, also while no tunnel is connected,
until turned off. Survives reboots (Linux: systemd unit; macOS: LaunchDaemon;
Windows: persistent WFP filters).

```bash
dybervpn lockdown enable [--allow-lan]
dybervpn lockdown disable
dybervpn lockdown status [--json]
```

`status` also lists the tunnels whose protections are recorded, including
ones whose process is gone (`"running": false`), whose kill switch holds
until `dybervpn down <interface>`. See [Network Protection](network-protection.md).

---

### status

Show running tunnel status.

```bash
dybervpn status [OPTIONS]
```

**Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--json` | `-j` | Output as JSON |

**Examples:**

```bash
# Show status
dybervpn status

# JSON output
dybervpn status --json
```

**Output:**

```
DyberVPN Status
===============

Interface: dvpn0
  Status: running
  PID: 12345
  Mode: hybrid
  Address: 10.200.200.1/24
  Listen Port: 51820
  Peers: 1
```

---

### check

Validate a configuration file.

```bash
dybervpn check [OPTIONS]
```

**Options:**

| Option | Short | Required | Description |
|--------|-------|----------|-------------|
| `--config` | `-c` | Yes | Path to configuration file |

**Examples:**

```bash
# Validate config
dybervpn check -c server.toml

# Validate all configs
for f in /etc/dybervpn/*.toml; do
  echo "Checking $f..."
  dybervpn check -c "$f"
done
```

**Output (valid):**

```
✓ Configuration is valid
Summary:
  Device: dvpn0
  Mode: Hybrid
  Address: 10.200.200.1/24
  Listen Port: 51820
  Peers: 1
```

**Output (invalid):**

```
✗ Configuration is invalid
Error: Missing required field 'pq_private_key' for hybrid mode
```

---

### enroll

Register this client with a server's enrollment API and write a client config.
Keys are generated locally; only public keys are sent.

```bash
dybervpn enroll --server <URL> --name <NAME> [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--server` | `-s` | - | Enrollment URL, e.g. `https://vpn.example.com:8443`. The certificate and host name are verified |
| `--name` | `-n` | - | Client name (1-64 characters of `[A-Za-z0-9._-]`; also the output file name) |
| `--token` | `-t` | `$DYBERVPN_ENROLL_TOKEN` | Enrollment token. Prefer the environment variable: command-line arguments are visible to other local users |
| `--mode` | `-m` | `pq-only` | Operating mode (`pq-only`, `hybrid`, `classic`); must match the server's |
| `--output` | `-o` | `.` | Output directory |
| `--ca-cert` | | public web roots | PEM file with the CA certificate(s) to trust instead (private CA or self-signed server certificate) |
| `--insecure` | | off | Allow a plaintext `http://` URL. Never disables certificate verification for `https://` |
| `--json` | | off | Print `{name, assigned_ip, config_path, mode}` as JSON |

**Examples:**

```bash
export DYBERVPN_ENROLL_TOKEN=...
dybervpn enroll --server https://vpn.example.com:8443 --name laptop
dybervpn enroll --server https://10.0.0.1:8443 --name laptop --ca-cert enroll-cert.pem
```

See [deployment.md](deployment.md#enrollment-api-over-tls) for the server side.

---

### version

Show version and cryptographic information.

```bash
dybervpn version
```

**Output:**

```
DyberVPN 0.1.0

Protocol: DyberVPN v1 (WireGuard-compatible)
Crypto Backend: software (ml-kem + dalek)

Algorithms:
  Key Exchange: ML-KEM-768 + X25519 (hybrid)
  Authentication: X25519 static key (classic, hybrid), ML-DSA-65 (pq-only)
  AEAD: ChaCha20-Poly1305
  Hash / KDF: BLAKE2s (Noise handshake), SHA-256

Compliance:
  NIST FIPS 203 (ML-KEM)
  NIST FIPS 204 (ML-DSA) - pq-only mode
  Not FIPS 140-3 validated; not CNSA 2.0 compliant (see docs/security-model.md)

License: Apache-2.0 (new code), BSD-3-Clause (BoringTun-derived)
```

---

### benchmark

Run cryptographic performance benchmarks.

```bash
dybervpn benchmark [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--iterations` | `-i` | 100 | Number of iterations |

**Examples:**

```bash
# Default benchmark
dybervpn benchmark

# Quick benchmark
dybervpn benchmark -i 50

# Detailed benchmark
dybervpn benchmark -i 1000
```

**Output:**

```
DyberVPN Cryptographic Benchmarks
==================================
Backend: software (ml-kem + dalek)
Iterations: 100

ML-KEM-768 keygen:     88.00 µs/op
ML-KEM-768 encaps:     77.00 µs/op
ML-KEM-768 decaps:     91.00 µs/op
X25519 keygen:         64.00 µs/op
X25519 DH:             45.00 µs/op
Ed25519 sign:          29.00 µs/op
Ed25519 verify:        31.00 µs/op

Post-Quantum Signatures (ML-DSA-65):
ML-DSA-65 keygen:     291.00 µs/op
ML-DSA-65 sign:       328.00 µs/op
ML-DSA-65 verify:     166.00 µs/op

Full hybrid handshake estimate: ~250-300 µs
Full PQ-only handshake estimate: ~2-3 ms (includes ML-DSA)
```

---

### self-test

Run the cryptographic self-tests and exit non-zero if any fails. See [verifying-cryptography.md](verifying-cryptography.md) for what each check proves.

```bash
dybervpn self-test [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--json` | `-j` | off | Print a machine-readable report |
| `--acvp-dir <DIR>` | | none | Also run the NIST ACVP test files in `DIR` (fetch them with `scripts/fetch-acvp-vectors.sh`) |

It runs:

1. Known-answer tests from NIST ACVP (ML-KEM-768, ML-DSA-65) and from RFCs (X25519, Ed25519, HKDF-SHA256, ChaCha20-Poly1305, BLAKE2s), plus key-generation consistency checks. The daemon runs the same tests at startup and refuses to start if one fails.
2. In-memory handshakes in classic, hybrid and PQ-only mode, checking message types and sizes and sending data both ways, then downgrade, wrong-key and tampered-ciphertext attempts, which must fail.
3. With `--acvp-dir`, all 225 NIST ACVP ML-KEM-768 and ML-DSA-65 cases.

**Examples:**

```bash
dybervpn self-test
scripts/fetch-acvp-vectors.sh && dybervpn self-test --acvp-dir target/acvp-vectors
dybervpn self-test --json --acvp-dir target/acvp-vectors > self-test.json
```

Log lines go to stderr, so `--json` output on stdout can be piped directly.

---

### audit verify

Check the hash chain of an audit log (see [enterprise-features.md](enterprise-features.md#hash-chain-tamper-evidence)). Exits non-zero and names the first broken record if a record was edited, or records were deleted, inserted or reordered.

```bash
dybervpn audit verify [OPTIONS] <FILE>...
```

Give several files in chain order, oldest first (`audit.jsonl.2 audit.jsonl.1 audit.jsonl`).

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--rotated` | | off | Also check the rotated files `FILE.N` … `FILE.1` before `FILE` (give one `FILE`) |
| `--json` | `-j` | off | Print a machine-readable report |

**Examples:**

```bash
dybervpn audit verify --rotated /var/log/dybervpn/audit.jsonl
```

```
✓ Audit log hash chain intact: 1042 record(s) (seq 1..1042) in 3 file(s)
  head: seq 1042  sha256 5f0c…9a1e
```

```
✗ Audit log hash chain BROKEN
  55 record(s) (seq 1..55) verified before the break
Error: first broken record: /var/log/dybervpn/audit.jsonl line 57 (seq 56): prev_hash does not match the SHA-256 of the previous record (seq 55): that record was modified, or records were deleted, inserted or reordered here
```

Records removed from the very end of a log leave no trace in the chain; keep the printed head hash off the server to detect that.

---

### init (Planned)

Interactive setup wizard.

```bash
dybervpn init [OPTIONS]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--server` | Initialize as server |
| `--client` | Initialize as client |

*Note: This command is planned for a future release.*

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Configuration error |
| 3 | Permission denied |
| 4 | Interface already exists |
| 5 | Interface not found |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `DYBERVPN_CONFIG` | Default configuration file path |
| `DYBERVPN_LOG` | Log level (trace, debug, info, warn, error) |
| `RUST_LOG` | Alternative log level setting |

## See Also

- [Configuration Guide](configuration.md)
- [Deployment Guide](deployment.md)
- [Troubleshooting](troubleshooting.md)

---

*Copyright 2026 Dyber, Inc.*

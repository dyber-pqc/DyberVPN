# Configuration Guide

DyberVPN uses TOML configuration files. This guide covers all configuration options.

## Configuration File Location

Default locations:
- `/etc/dybervpn/config.toml`
- `./config.toml` (current directory)
- Custom path via `-c` flag

## Basic Configuration

### Server Configuration

```toml
# /etc/dybervpn/server.toml

[interface]
# Interface name (dvpn0, dvpn1, etc.)
name = "dvpn0"

# UDP port to listen on
listen_port = 51820

# VPN IP address for this endpoint
address = "10.200.200.1/24"

# Operating mode: pqonly (the default since v0.4), hybrid, or classic
mode = "pqonly"

# Private keys (generate with: dybervpn genkey -m pqonly)
private_key = "BASE64_X25519_PRIVATE_KEY"
pq_private_key = "BASE64_MLKEM_PRIVATE_KEY"
mldsa_private_key = "BASE64_MLDSA_PRIVATE_KEY"   # pqonly only

# Route between clients and to networks behind the server (off by default)
# forwarding = true

# Peers
[[peer]]
# Peer's public keys
public_key = "BASE64_X25519_PUBLIC_KEY"
pq_public_key = "BASE64_MLKEM_PUBLIC_KEY"
mldsa_public_key = "BASE64_MLDSA_PUBLIC_KEY"     # pqonly only

# Allowed IP ranges for this peer
allowed_ips = "10.200.200.2/32"

# Optional: peer endpoint (for server, usually not needed)
# endpoint = "peer.example.com:51820"
```

### Client Configuration

```toml
# /etc/dybervpn/client.toml

[interface]
name = "dvpn0"
address = "10.200.200.2/24"
mode = "pqonly"

private_key = "BASE64_X25519_PRIVATE_KEY"
pq_private_key = "BASE64_MLKEM_PRIVATE_KEY"
mldsa_private_key = "BASE64_MLDSA_PRIVATE_KEY"

[[peer]]
public_key = "BASE64_SERVER_X25519_PUBLIC_KEY"
pq_public_key = "BASE64_SERVER_MLKEM_PUBLIC_KEY"
mldsa_public_key = "BASE64_SERVER_MLDSA_PUBLIC_KEY"

# Server endpoint (required for client)
endpoint = "vpn.example.com:51820"

# IP ranges to route through VPN
allowed_ips = "10.200.200.0/24"

# Optional: all traffic through VPN
# allowed_ips = "0.0.0.0/0, ::/0"

# Keep connection alive (seconds)
persistent_keepalive = 25
```

## Configuration Reference

### [interface] Section

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | Yes | - | TUN interface name |
| `listen_port` | integer | Server only | - | UDP port to listen on |
| `address` | string | Yes | - | VPN IP address (CIDR notation) |
| `mode` | string | No | `pqonly` | Operating mode: `pqonly` (also `pq-only`), `hybrid` or `classic` |
| `private_key` | string | Yes | - | X25519 private key (base64) |
| `pq_private_key` | string | Yes* | - | ML-KEM private key (base64) |
| `mldsa_private_key` | string | pqonly | - | ML-DSA private key (base64) |
| `forwarding` | bool | No | `false` | Route between clients and to other networks (see [Routing](#routing-and-ip-forwarding)) |

*Required for `hybrid` and `pqonly` modes.

`dns` (list of IP addresses, optional) names the tunnel's DNS servers; DNS
leak protection makes them the system resolvers.

> **Since v0.4 the default mode is `pqonly`.** A config that does not set
> `mode` and has no ML-DSA keys fails to load with
> `mldsa_private_key is required for pq-only mode (since v0.4 the default
> mode is pq-only: …)`. Add ML-DSA keys (`dybervpn genkey -m pqonly` prints a
> new set; peers then need your `mldsa_public_key`) or set `mode = "hybrid"`
> explicitly to keep the old behaviour.

### Routing and IP forwarding

`forwarding` (in `[interface]`, default `false`, since v0.4) decides whether a
server routes:

- **`forwarding = false`**: clients reach only the server's own tunnel
  address. The daemon drops client-to-client packets and packets for other
  networks (each drop is an audit `packet_denied` event with rule
  `forwarding-disabled`), and it does not touch `net.ipv4.ip_forward`. The
  startup log says routing is off.
- **`forwarding = true`**: the daemon forwards client-to-client traffic
  itself, and on Linux turns on `net.ipv4.ip_forward` if it is off (for
  client-to-LAN and internet traffic; a hardened systemd unit cannot, so set
  it in `/etc/sysctl.d/`). Without an `[access_control]` policy every client
  can then reach every other client and every routed network; the daemon logs
  a warning at startup. Changing `forwarding` takes a restart.

Set `forwarding = true` for site-to-site links, full-tunnel (`0.0.0.0/0`)
clients, and any server that gives clients access to a LAN.

**Full tunnel.** A client with `allowed_ips = "0.0.0.0/0"` sends all its
traffic through the server. The client installs the routes itself (two
halves of the default route plus a host route that keeps the server endpoint
outside the tunnel; see
[Routes and full tunnel](network-protection.md#routes-and-full-tunnel)).
The server needs `forwarding = true` and NAT for the tunnel subnet towards
its uplink. DyberVPN does not add NAT rules; for a `10.200.200.0/24` tunnel
and uplink `eth0`:

```bash
# nftables
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; }'
nft add rule ip nat postrouting ip saddr 10.200.200.0/24 oifname "eth0" masquerade

# or iptables
iptables -t nat -A POSTROUTING -s 10.200.200.0/24 -o eth0 -j MASQUERADE
```

To keep the rules across reboots, and for hosts whose firewall drops
forwarded traffic, see
[Full-tunnel clients (NAT)](deployment.md#full-tunnel-clients-nat).

### [protection] Section

Client tunnels only. Each value can also be turned on with the matching
`dybervpn up` flag. See [Network Protection](network-protection.md).

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `kill_switch` | bool | No | false | Block all traffic outside the tunnel while it runs and after it drops, until `dybervpn down` |
| `dns_leak_protection` | bool | No | false | Use `[interface] dns` as the system resolvers and block DNS to any other server |
| `allow_lan` | bool | No | false | Let local-network traffic through the kill switch |

### [[peer]] Section

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `public_key` | string | Yes | - | Peer's X25519 public key |
| `pq_public_key` | string | Yes* | - | Peer's ML-KEM public key |
| `mldsa_public_key` | string | pqonly | - | Peer's ML-DSA public key |
| `allowed_ips` | string | Yes | - | Comma-separated CIDR ranges |
| `endpoint` | string | Client | - | Peer's endpoint (host:port) |
| `persistent_keepalive` | integer | No | 0 | Keepalive interval (seconds) |

### [enrollment] Section (server only)

The enrollment API lets clients register themselves with `dybervpn enroll`.
It receives a bearer token and returns the server's public keys and the
client's address, so it must not run over plaintext HTTP on a network.

```toml
[enrollment]
enabled = true
listen = "0.0.0.0:8443"
token = "64-hex-characters-from-openssl-rand-hex-32"   # or omit to generate one
server_endpoint = "vpn.example.com:51820"             # written into client configs
tls_cert = "/etc/dybervpn/enroll-fullchain.pem"       # PEM chain, server certificate first
tls_key = "/etc/dybervpn/enroll-key.pem"              # PEM private key (chmod 600)
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | bool | No | `false` | Start the enrollment API with the daemon |
| `listen` | string | No | `0.0.0.0:8443` | `IP:port` to listen on |
| `token` | string | No | generated | Bearer token; when omitted, a random 256-bit token is written to `<config>.enroll-token` |
| `server_endpoint` | string | No | `0.0.0.0:<listen_port>` | Endpoint written into issued client configs |
| `tls_cert` | string | With `tls_key` | - | PEM certificate chain for HTTPS (relative paths are relative to the config file) |
| `tls_key` | string | With `tls_cert` | - | PEM private key for `tls_cert` (PKCS#8, PKCS#1 or SEC1) |
| `insecure` | bool | No | `false` | Allow plaintext HTTP on a non-loopback `listen` address (same as `dybervpn up --insecure`) |

Transport rules (since v0.4):

- With `tls_cert` and `tls_key` the API speaks HTTPS (TLS 1.2/1.3).
- Without them it speaks plaintext HTTP, and **`dybervpn up` refuses to
  start** unless `listen` is a loopback address (`127.0.0.1`, `::1`) or
  `insecure = true` / `--insecure` is given. Use a loopback address when a
  TLS-terminating reverse proxy forwards to the API.
- Clients verify the certificate: `dybervpn enroll --server https://…` trusts
  the public web roots, or only the CAs in `--ca-cert <pem>` (for a private
  CA or a self-signed certificate). See
  [deployment.md](deployment.md#enrollment-api-over-tls).

### Operating Modes

#### PQ-Only Mode (Default since v0.4)

```toml
mode = "pqonly"
```

- Key exchange: ML-KEM-768 + X25519
- Authentication: ML-DSA-65
- Best for: Maximum quantum resistance; the default
- Requires: `mldsa_private_key` and `mldsa_public_key`

#### Hybrid Mode

```toml
mode = "hybrid"
```

- Key exchange: ML-KEM-768 + X25519
- Authentication: X25519 static keys (no post-quantum authentication)
- Best for: Existing deployments without ML-DSA keys (the default before v0.4)

#### Classic Mode

```toml
mode = "classic"
```

- Key exchange: X25519
- Authentication: X25519 static keys
- Best for: WireGuard compatibility
- Note: No post-quantum protection

## Key Generation

### Generate PQ-Only Keys (default)

```bash
dybervpn genkey            # same as: dybervpn genkey -m pqonly
```

Output (includes ML-DSA keys):
```toml
[interface]
mode = "pqonly"
private_key = "..."
pq_private_key = "..."
mldsa_private_key = "..."
```

### Generate Hybrid Keys

```bash
dybervpn genkey -m hybrid
```

Output:
```toml
[interface]
mode = "hybrid"
private_key = "..."
# public_key = "..."
pq_private_key = "..."
# pq_public_key = "..."
```

## Validation

`dybervpn up` (and `dybervpn check`, config reloads, `dybervpn broker` and
the enrollment API) refuse keys that were published in the project's git
history (security audit CICD-5): example configs and key files from early
development contained real keys. The error names the key and the commit; the
only fix is new keys (`dybervpn genkey -m pqonly`) and handing the new public
keys to every peer.

Validate configuration before starting:

```bash
dybervpn check -c /etc/dybervpn/server.toml
```

Output:
```
✓ Configuration is valid
Summary:
  Device: dvpn0
  Mode: PqOnly
  Address: 10.200.200.1/24
  Listen Port: 51820
  Peers: 1
```

## Example Configurations

### Site-to-Site VPN

Both sites route the network behind the other one, so both set
`forwarding = true` (and need `net.ipv4.ip_forward = 1`).

**Site A (Server):**
```toml
[interface]
name = "dvpn0"
listen_port = 51820
address = "10.0.0.1/24"
mode = "pqonly"
forwarding = true
private_key = "SITE_A_PRIVATE"
pq_private_key = "SITE_A_PQ_PRIVATE"
mldsa_private_key = "SITE_A_MLDSA_PRIVATE"

[[peer]]
public_key = "SITE_B_PUBLIC"
pq_public_key = "SITE_B_PQ_PUBLIC"
mldsa_public_key = "SITE_B_MLDSA_PUBLIC"
allowed_ips = "10.0.0.2/32, 192.168.2.0/24"
```

**Site B (Client):**
```toml
[interface]
name = "dvpn0"
address = "10.0.0.2/24"
mode = "pqonly"
forwarding = true
private_key = "SITE_B_PRIVATE"
pq_private_key = "SITE_B_PQ_PRIVATE"
mldsa_private_key = "SITE_B_MLDSA_PRIVATE"

[[peer]]
public_key = "SITE_A_PUBLIC"
pq_public_key = "SITE_A_PQ_PUBLIC"
mldsa_public_key = "SITE_A_MLDSA_PUBLIC"
endpoint = "site-a.example.com:51820"
allowed_ips = "10.0.0.1/32, 192.168.1.0/24"
persistent_keepalive = 25
```

### Road Warrior (Mobile Client)

Routing all traffic through the server needs `forwarding = true` (and NAT) on
the server.

```toml
[interface]
name = "dvpn0"
address = "10.200.200.50/24"
mode = "pqonly"
private_key = "..."
pq_private_key = "..."
mldsa_private_key = "..."

[[peer]]
public_key = "..."
pq_public_key = "..."
mldsa_public_key = "..."
endpoint = "vpn.company.com:51820"
allowed_ips = "0.0.0.0/0"  # Route all traffic
persistent_keepalive = 25
```

## Troubleshooting

### Common Issues

1. **Invalid base64 key**: Ensure keys are properly base64 encoded
2. **Mode mismatch**: Both endpoints must use the same mode
3. **Missing PQ keys**: `hybrid` and `pqonly` modes require PQ keys; `pqonly`
   (the default since v0.4) also requires ML-DSA keys
5. **Clients cannot reach each other or the LAN**: set `forwarding = true`
   (off by default since v0.4)
4. **Port in use**: Check if another process is using the port

### Debug Mode

```bash
dybervpn up -c config.toml -f -v
```

The `-v` flag enables verbose logging.

---

*Copyright 2026 Dyber, Inc.*

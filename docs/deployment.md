# Deployment Guide

This guide covers various deployment options for DyberVPN.

## Table of Contents

1. [systemd Service](#systemd-service)
2. [Docker](#docker)
3. [Docker Compose](#docker-compose)
4. [Kubernetes](#kubernetes)
5. [Cloud Deployments](#cloud-deployments)
6. [Enrollment API over TLS](#enrollment-api-over-tls)

## systemd Service

### Installation

```bash
# Copy service file
sudo cp deploy/dybervpn.service /etc/systemd/system/

# Create configuration directory
sudo mkdir -p /etc/dybervpn

# Copy your configuration
sudo cp your-config.toml /etc/dybervpn/config.toml

# Reload systemd
sudo systemctl daemon-reload

# Enable and start
sudo systemctl enable dybervpn
sudo systemctl start dybervpn
```

### Service File

Install the hardened unit shipped in [`deploy/dybervpn.service`](../deploy/dybervpn.service)
(`deploy/dybervpn@.service` for several interfaces). It sandboxes the daemon
(`ProtectSystem=strict`, `ProtectKernelTunables`, a system-call filter, access
to `/dev/net/tun` only) and gives it the directories it writes to: the audit
log, the CRL and its first-seen file, and the server config that enrollment
appends to. The daemon cannot change kernel settings under this unit, so on a
server that routes (`forwarding = true`, see
[configuration.md](configuration.md#routing-and-ip-forwarding)) set IP
forwarding persistently instead:

```bash
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-dybervpn.conf
sudo sysctl --system
```

A shortened version of the unit:

```ini
# /etc/systemd/system/dybervpn.service

[Unit]
Description=DyberVPN Post-Quantum VPN
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/dybervpn up -c /etc/dybervpn/config.toml -f
ExecStop=/usr/local/bin/dybervpn down dvpn0
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

# Directories the daemon writes to
RuntimeDirectory=dybervpn
LogsDirectory=dybervpn
StateDirectory=dybervpn
ConfigurationDirectory=dybervpn
ReadWritePaths=/etc/dybervpn
UMask=0077

# Capabilities
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW

# Sandboxing (see deploy/dybervpn.service for the full list)
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
ProtectKernelTunables=yes
ProtectKernelModules=yes
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

### Management

```bash
# Status
sudo systemctl status dybervpn

# Logs
sudo journalctl -u dybervpn -f

# Restart
sudo systemctl restart dybervpn

# Stop
sudo systemctl stop dybervpn
```

## Docker

### Pull Image

```bash
docker pull ghcr.io/dyber-pqc/dybervpn:latest
```

Tags: `:0.3.1` is one exact release; `:0.3` and `:0` follow the newest release
in that line; `:latest` is the newest release. Pre-releases only get their exact
tag. Pin an exact version in production.

### Run Container

```bash
docker run -d \
  --name dybervpn \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  --security-opt no-new-privileges \
  --read-only --tmpfs /run --tmpfs /tmp \
  --sysctl net.ipv4.ip_forward=1 \
  -v /path/to/config.toml:/etc/dybervpn/config.toml:ro \
  -p 51820:51820/udp \
  --restart unless-stopped \
  ghcr.io/dyber-pqc/dybervpn:latest
```

The root filesystem is read-only. The daemon keeps revocation and key-age state
next to its CRL, so to keep that state across restarts mount a writable volume
(for example `-v dybervpn-state:/var/lib/dybervpn`) and set
`crl_path = "/var/lib/dybervpn/revoked-keys.json"` under `[security]`.

### Custom Commands

```bash
# Generate keys
docker run --rm ghcr.io/dyber-pqc/dybervpn:latest genkey -m pqonly

# Check configuration
docker run --rm \
  -v /path/to/config.toml:/etc/dybervpn/config.toml:ro \
  ghcr.io/dyber-pqc/dybervpn:latest check -c /etc/dybervpn/config.toml

# Run benchmarks
docker run --rm ghcr.io/dyber-pqc/dybervpn:latest benchmark -i 100
```

### Build Custom Image

```bash
# Clone repository
git clone https://github.com/dyber-pqc/DyberVPN.git
cd DyberVPN

# Build image
docker build -t my-dybervpn:latest -f deploy/Dockerfile .
```

## Docker Compose

### Basic Setup

```yaml
# docker-compose.yml
services:
  dybervpn:
    image: ghcr.io/dyber-pqc/dybervpn:latest
    container_name: dybervpn
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /run
      - /tmp
    sysctls:
      - net.ipv4.ip_forward=1
    volumes:
      - ./config.toml:/etc/dybervpn/config.toml:ro
    ports:
      - "51820:51820/udp"
    restart: unless-stopped
```

### Start

```bash
docker-compose up -d
```

### With Multiple Interfaces

```yaml
services:
  dybervpn-site1:
    image: ghcr.io/dyber-pqc/dybervpn:latest
    container_name: dybervpn-site1
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /run
      - /tmp
    sysctls:
      - net.ipv4.ip_forward=1
    volumes:
      - ./site1.toml:/etc/dybervpn/config.toml:ro
    ports:
      - "51820:51820/udp"
    restart: unless-stopped

  dybervpn-site2:
    image: ghcr.io/dyber-pqc/dybervpn:latest
    container_name: dybervpn-site2
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /run
      - /tmp
    sysctls:
      - net.ipv4.ip_forward=1
    volumes:
      - ./site2.toml:/etc/dybervpn/config.toml:ro
    ports:
      - "51821:51820/udp"
    restart: unless-stopped
```

## Kubernetes

### ConfigMap

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: dybervpn-config
data:
  config.toml: |
    [interface]
    name = "dvpn0"
    listen_port = 51820
    address = "10.200.200.1/24"
    mode = "pqonly"
    private_key = "${PRIVATE_KEY}"
    pq_private_key = "${PQ_PRIVATE_KEY}"
    mldsa_private_key = "${MLDSA_PRIVATE_KEY}"
    
    [[peer]]
    public_key = "${PEER_PUBLIC_KEY}"
    pq_public_key = "${PEER_PQ_PUBLIC_KEY}"
    mldsa_public_key = "${PEER_MLDSA_PUBLIC_KEY}"
    allowed_ips = "10.200.200.2/32"
```

### Secret

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: dybervpn-keys
type: Opaque
stringData:
  private_key: "BASE64_PRIVATE_KEY"
  pq_private_key: "BASE64_PQ_PRIVATE_KEY"
  mldsa_private_key: "BASE64_MLDSA_PRIVATE_KEY"
```

### Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dybervpn
spec:
  replicas: 1
  selector:
    matchLabels:
      app: dybervpn
  template:
    metadata:
      labels:
        app: dybervpn
    spec:
      containers:
      - name: dybervpn
        image: ghcr.io/dyber-pqc/dybervpn:latest
        ports:
        - containerPort: 51820
          protocol: UDP
        securityContext:
          capabilities:
            drop:
            - ALL
            add:
            - NET_ADMIN
        volumeMounts:
        - name: config
          mountPath: /etc/dybervpn
          readOnly: true
      volumes:
      - name: config
        configMap:
          name: dybervpn-config
```

### Service

```yaml
apiVersion: v1
kind: Service
metadata:
  name: dybervpn
spec:
  type: LoadBalancer
  ports:
  - port: 51820
    targetPort: 51820
    protocol: UDP
  selector:
    app: dybervpn
```

## Cloud Deployments

### AWS EC2

```bash
# Launch instance
aws ec2 run-instances \
  --image-id ami-0c55b159cbfafe1f0 \
  --instance-type t3.micro \
  --key-name your-key \
  --security-group-ids sg-xxxxxx \
  --user-data file://user-data.sh

# user-data.sh
#!/bin/bash
curl -LO https://github.com/dyber-pqc/DyberVPN/releases/latest/download/dybervpn-linux-x86_64.tar.gz
tar -xzf dybervpn-linux-x86_64.tar.gz
mv dybervpn /usr/local/bin/
# Configure and start...
```

### Google Cloud

```bash
gcloud compute instances create dybervpn-server \
  --machine-type=e2-micro \
  --image-family=ubuntu-2404-lts \
  --image-project=ubuntu-os-cloud \
  --tags=dybervpn \
  --metadata-from-file=startup-script=startup.sh
```

### Azure

```bash
az vm create \
  --resource-group myResourceGroup \
  --name dybervpn-server \
  --image Ubuntu2204 \
  --size Standard_B1s \
  --admin-username azureuser \
  --custom-data cloud-init.yaml
```

## Enrollment API over TLS

The enrollment API (`[enrollment]`, see
[configuration.md](configuration.md#enrollment-section-server-only)) carries
the enrollment token and the issued client configs. Since v0.4 the daemon
serves it over HTTPS itself, and refuses to start with a plaintext API on a
non-loopback address.

**Certificate from a public or internal CA** — point the config at the PEM
chain (server certificate first, then intermediates) and its key:

```toml
[enrollment]
enabled = true
listen = "0.0.0.0:8443"
server_endpoint = "vpn.example.com:51820"
tls_cert = "/etc/dybervpn/enroll-fullchain.pem"
tls_key = "/etc/dybervpn/enroll-key.pem"
```

```bash
sudo chmod 600 /etc/dybervpn/enroll-key.pem
# Clients (public CA):
dybervpn enroll --server https://vpn.example.com:8443 --name laptop
# Clients (private CA): trust only that CA
dybervpn enroll --server https://vpn.example.com:8443 --name laptop --ca-cert corp-ca.pem
```

**Self-signed certificate** — distribute the certificate itself to clients and
pass it with `--ca-cert`:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
  -keyout /etc/dybervpn/enroll-key.pem -out /etc/dybervpn/enroll-cert.pem \
  -subj "/CN=vpn.example.com" \
  -addext "subjectAltName=DNS:vpn.example.com" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "extendedKeyUsage=serverAuth"
sudo chmod 600 /etc/dybervpn/enroll-key.pem

dybervpn enroll --server https://vpn.example.com:8443 --name laptop \
  --ca-cert enroll-cert.pem
```

The host name in the `--server` URL must match a `subjectAltName` of the
certificate (an IP address URL needs an `IP:` entry).

**Behind a reverse proxy** — terminate TLS in the proxy and bind the API to
loopback (`listen = "127.0.0.1:8443"`); a loopback listener may stay
plaintext.

**Plaintext on a trusted network** — only if you accept that the token and
the issued configs cross the network in the clear: set `insecure = true` in
`[enrollment]` or start with `dybervpn up --insecure`. Clients then need
`dybervpn enroll --insecure --server http://…`.

## Firewall Configuration

### iptables

```bash
# Allow UDP traffic
iptables -A INPUT -p udp --dport 51820 -j ACCEPT

# Allow forwarding (for routing)
iptables -A FORWARD -i dvpn0 -j ACCEPT
iptables -A FORWARD -o dvpn0 -j ACCEPT

# NAT (if routing to internet)
iptables -t nat -A POSTROUTING -s 10.200.200.0/24 -o eth0 -j MASQUERADE
```

### ufw

```bash
ufw allow 51820/udp
ufw allow in on dvpn0
ufw allow out on dvpn0
```

### firewalld

```bash
firewall-cmd --permanent --add-port=51820/udp
firewall-cmd --permanent --add-interface=dvpn0 --zone=trusted
firewall-cmd --reload
```

### Full-tunnel clients (NAT)

Clients with `allowed_ips = "0.0.0.0/0"` send all their traffic to the
server (the client side sets up its routes itself, see
[Routes and full tunnel](network-protection.md#routes-and-full-tunnel)).
The server must forward it and hide the tunnel addresses behind its own
address. DyberVPN turns on `net.ipv4.ip_forward` when `forwarding = true`
(see [Routing and IP forwarding](configuration.md#routing-and-ip-forwarding))
but never adds NAT rules. The examples assume the tunnel subnet
`10.200.200.0/24`, tunnel interface `dvpn0` and uplink `eth0`.

```toml
# /etc/dybervpn/server.toml
[interface]
forwarding = true
```

```bash
# Forwarding at boot (a hardened systemd unit cannot write the sysctl)
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-dybervpn.conf
sysctl --system
```

**nftables** (`/etc/nftables.conf`, loaded by `nftables.service`):

```
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.200.200.0/24 oifname "eth0" masquerade
    }
}
```

If the host has a `forward` chain with `policy drop`, also allow the tunnel
traffic through it:

```
iifname "dvpn0" oifname "eth0" accept
iifname "eth0" oifname "dvpn0" ct state established,related accept
```

**iptables** (saved with `iptables-save > /etc/iptables/rules.v4` and the
`iptables-persistent` package, or your distribution's equivalent):

```bash
iptables -t nat -A POSTROUTING -s 10.200.200.0/24 -o eth0 -j MASQUERADE
iptables -A FORWARD -i dvpn0 -o eth0 -j ACCEPT
iptables -A FORWARD -i eth0 -o dvpn0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

**firewalld:** `firewall-cmd --permanent --zone=public --add-masquerade`
(the zone of the uplink), then `firewall-cmd --reload`.

Without an `[access_control]` policy, full-tunnel clients can reach
everything the server can reach, including its LAN. `tests/e2e/full-tunnel.sh`
runs this setup end to end in containers.

## Monitoring

### Prometheus Metrics

DyberVPN exposes Prometheus metrics on `/metrics` (when enabled):

```
# Handshake metrics
dybervpn_handshakes_total{mode="hybrid"} 42
dybervpn_handshake_duration_seconds{quantile="0.99"} 0.003

# Traffic metrics
dybervpn_bytes_received_total 1234567
dybervpn_bytes_sent_total 7654321

# Peer metrics
dybervpn_peers_active 5
```

### Logging

```bash
# journalctl (systemd)
journalctl -u dybervpn -f

# Docker logs
docker logs -f dybervpn

# Verbose mode
dybervpn up -c config.toml -f -v
```

---

*Copyright 2026 Dyber, Inc.*

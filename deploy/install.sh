#!/bin/bash
# DyberVPN Installation Script
# Post-Quantum VPN for Infrastructure You Control
#
# Usage (from the repository root or an extracted release directory):
#   sudo ./deploy/install.sh
#       Installs ./target/release/dybervpn or ./dybervpn if present,
#       otherwise builds from source (installing Rust with rustup if needed).
#   sudo DYBERVPN_VERSION=v0.3.1 ./deploy/install.sh
#       Downloads that release for this architecture from GitHub and installs
#       it after verifying its SHA-256 checksum against the release's
#       SHA256SUMS.txt.
#
# Nothing downloaded is piped into a shell: every download goes to a file,
# over HTTPS only, and is checksum-verified before it is executed or installed.

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Defaults
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/dybervpn"
SYSTEMD_DIR="/etc/systemd/system"
REPO="dyber-pqc/DyberVPN"
DYBERVPN_VERSION="${DYBERVPN_VERSION:-}"

# curl hardened: HTTPS only (also on redirects), TLS >= 1.2, fail on HTTP errors
CURL=(curl --proto '=https' --tlsv1.2 -fsSL)

die() {
    echo -e "${RED}$*${NC}" >&2
    exit 1
}

# verify_sha256 <file> <expected hex digest>
verify_sha256() {
    local file="$1" expected="$2" actual
    actual=$(sha256sum "$file" | cut -d' ' -f1)
    if [ "$actual" != "$expected" ]; then
        die "Checksum mismatch for $(basename "$file"): expected $expected, got $actual"
    fi
}

echo -e "${GREEN}"
echo "╔══════════════════════════════════════════════════════════╗"
echo "║           DyberVPN Installation Script                    ║"
echo "║        Post-Quantum VPN with ML-KEM-768 + X25519          ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check root
if [ "$EUID" -ne 0 ]; then
    die "Please run as root (use sudo)"
fi

# Detect OS
if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS=${NAME:-$(uname -s)}
else
    OS=$(uname -s)
fi

echo -e "${YELLOW}Detected OS: $OS${NC}"

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

# Download a release tarball and verify it against SHA256SUMS.txt
download_release() {
    local version="$1" arch target tarball expected
    case "$version" in
        v*) ;;
        *) version="v$version" ;;
    esac
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) target="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
        *) die "No prebuilt release for architecture $arch; build from source instead" ;;
    esac
    tarball="dybervpn-${version#v}-${target}.tar.gz"
    local base="https://github.com/${REPO}/releases/download/${version}"

    echo -e "${GREEN}Downloading ${tarball} (${version})${NC}"
    "${CURL[@]}" -o "$WORKDIR/$tarball" "$base/$tarball"
    "${CURL[@]}" -o "$WORKDIR/SHA256SUMS.txt" "$base/SHA256SUMS.txt"

    expected=$(awk -v f="$tarball" '$2 == f || $2 == "*"f { print $1 }' "$WORKDIR/SHA256SUMS.txt")
    [ -n "$expected" ] || die "$tarball is not listed in SHA256SUMS.txt"
    verify_sha256 "$WORKDIR/$tarball" "$expected"
    echo -e "${GREEN}Checksum OK${NC}"

    mkdir -p "$WORKDIR/release"
    tar -xzf "$WORKDIR/$tarball" -C "$WORKDIR/release" dybervpn
    BINARY="$WORKDIR/release/dybervpn"
    echo -e "${YELLOW}Tip: also check the ML-DSA-65 signature with an already trusted dybervpn:${NC}"
    echo "  curl --proto '=https' --tlsv1.2 -fsSLO $base/SHA256SUMS.txt"
    echo "  curl --proto '=https' --tlsv1.2 -fsSLO $base/SHA256SUMS.txt.sig.mldsa"
    echo "  dybervpn verify SHA256SUMS.txt --key release-signing.mldsa.pub"
}

# Install Rust via rustup-init, verified against its published SHA-256
install_rust() {
    local arch triple url expected
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) triple="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) triple="aarch64-unknown-linux-gnu" ;;
        *) die "Unsupported architecture for automatic Rust install: $arch. Install Rust from https://rustup.rs and re-run." ;;
    esac
    url="https://static.rust-lang.org/rustup/dist/${triple}/rustup-init"
    echo -e "${YELLOW}Rust not found. Installing Rust with rustup-init...${NC}"
    "${CURL[@]}" -o "$WORKDIR/rustup-init" "$url"
    "${CURL[@]}" -o "$WORKDIR/rustup-init.sha256" "${url}.sha256"
    expected=$(cut -d' ' -f1 "$WORKDIR/rustup-init.sha256")
    [ -n "$expected" ] || die "Could not read rustup-init checksum"
    verify_sha256 "$WORKDIR/rustup-init" "$expected"
    chmod +x "$WORKDIR/rustup-init"
    "$WORKDIR/rustup-init" -y --profile minimal
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
}

# Pick a binary: explicit release download, local build, local binary, or build
if [ -n "$DYBERVPN_VERSION" ]; then
    download_release "$DYBERVPN_VERSION"
elif [ -f "./target/release/dybervpn" ]; then
    BINARY="./target/release/dybervpn"
    echo -e "${GREEN}Found pre-built binary${NC}"
elif [ -f "./dybervpn" ]; then
    BINARY="./dybervpn"
    echo -e "${GREEN}Found binary in current directory${NC}"
else
    echo -e "${YELLOW}No binary found. Building from source...${NC}"

    # Check for Rust
    if ! command -v cargo &> /dev/null; then
        install_rust
    fi

    # Build
    echo "Building DyberVPN (this may take a few minutes)..."
    cargo build --release --locked
    BINARY="./target/release/dybervpn"
fi

# Install binary
echo -e "${GREEN}Installing binary to $INSTALL_DIR${NC}"
install -m 755 "$BINARY" "$INSTALL_DIR/dybervpn"

# Create config directory
echo -e "${GREEN}Creating config directory at $CONFIG_DIR${NC}"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

# Install systemd service
if [ -d "$SYSTEMD_DIR" ]; then
    if [ -f deploy/dybervpn.service ]; then
        echo -e "${GREEN}Installing systemd service${NC}"
        install -m 644 deploy/dybervpn.service "$SYSTEMD_DIR/dybervpn.service"
        if [ -f deploy/dybervpn@.service ]; then
            install -m 644 deploy/dybervpn@.service "$SYSTEMD_DIR/dybervpn@.service"
        fi
        if command -v systemctl &> /dev/null; then
            systemctl daemon-reload
        fi
    else
        echo -e "${YELLOW}deploy/dybervpn.service not found (run from the repository root to install the systemd unit)${NC}"
    fi
fi

# Create example config if none exists
if [ ! -f "$CONFIG_DIR/config.toml" ]; then
    echo -e "${GREEN}Creating example configuration${NC}"
    cat > "$CONFIG_DIR/config.toml.example" << 'EOF'
# DyberVPN Server Configuration Example
# Copy to config.toml and customize

[interface]
name = "dvpn0"
# Generate with: dybervpn genkey -m pqonly
private_key = "YOUR_PRIVATE_KEY_HERE"
pq_private_key = "YOUR_PQ_PRIVATE_KEY_HERE"
mldsa_private_key = "YOUR_MLDSA_PRIVATE_KEY_HERE"
listen_port = 51820
address = "10.0.0.1/24"
mode = "pqonly"  # pqonly (default since v0.4), hybrid, or classic
# Route between clients and to other networks (off by default):
# forwarding = true

# Add peers below
# [[peer]]
# public_key = "PEER_PUBLIC_KEY"
# pq_public_key = "PEER_PQ_PUBLIC_KEY"
# mldsa_public_key = "PEER_MLDSA_PUBLIC_KEY"
# allowed_ips = "10.0.0.2/32"
# endpoint = "peer.example.com:51820"  # optional for clients
# persistent_keepalive = 25
EOF
fi

# Verify installation
echo ""
echo -e "${GREEN}Verifying installation...${NC}"
"$INSTALL_DIR/dybervpn" version

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║           Installation Complete!                         ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo "Next steps:"
echo "  1. Generate keys:      dybervpn genkey -m pqonly > keys.txt"
echo "  2. Create config:      cp $CONFIG_DIR/config.toml.example $CONFIG_DIR/config.toml"
echo "  3. Edit config:        nano $CONFIG_DIR/config.toml"
echo "  4. Start manually:     dybervpn up -c $CONFIG_DIR/config.toml"
echo "  5. Or enable service:  systemctl enable --now dybervpn"
echo "  (on a server with forwarding = true, enable IP forwarding persistently:"
echo "   net.ipv4.ip_forward = 1 in /etc/sysctl.d/99-dybervpn.conf; the hardened"
echo "   unit cannot change it)"
echo ""
echo -e "${YELLOW}For more info: https://github.com/dyber-pqc/DyberVPN${NC}"

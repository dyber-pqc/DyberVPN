# DyberVPN Docker Image
# Post-Quantum VPN with ML-KEM-768 + ML-DSA-65
#
# Base images are pinned by digest (multi-arch index); Dependabot's docker
# ecosystem bumps the tag and digest together.

# Build stage
FROM rust:1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder

WORKDIR /build

# No extra build dependencies: nothing in the dependency tree links OpenSSL
# or other system libraries (`cargo tree -i openssl-sys` is empty), and the
# image already ships the C toolchain that ring needs.

# Copy source (see .dockerignore for what is excluded from the context)
COPY . .

# Build release binary exactly as locked in Cargo.lock
RUN cargo build --release --locked --bin dybervpn

# Runtime stage
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

# Install runtime dependencies. Package versions are not pinned: the base
# image is digest-pinned and Debian point releases remove old versions.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iptables \
    ca-certificates \
    libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from builder
COPY --from=builder /build/target/release/dybervpn /usr/local/bin/dybervpn

# Config, PID and audit-log directories
RUN mkdir -p /etc/dybervpn /var/run/dybervpn /var/log/dybervpn \
    && chmod 0700 /etc/dybervpn /var/log/dybervpn

# The container intentionally runs as root. The data plane opens /dev/net/tun
# and configures the interface, addresses and routes by running `ip`, which
# needs CAP_NET_ADMIN in the container's network namespace; a non-root user
# would need file capabilities on both dybervpn and ip. Contain it at runtime
# instead: give it only what it needs, e.g.
#
#   docker run --cap-drop ALL --cap-add NET_ADMIN --device /dev/net/tun \
#     --security-opt no-new-privileges --read-only \
#     --tmpfs /run --tmpfs /tmp -v dybervpn-logs:/var/log/dybervpn \
#     -v /path/to/config.toml:/etc/dybervpn/config.toml:ro ...
#
# See deploy/docker-compose.yml.

EXPOSE 51820/udp
EXPOSE 51821/tcp

# Runs as root on purpose (see above), hence no USER instruction.
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["/usr/local/bin/dybervpn"]
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["up", "-c", "/etc/dybervpn/config.toml", "-f"]

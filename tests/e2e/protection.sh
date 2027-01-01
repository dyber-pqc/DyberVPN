#!/usr/bin/env bash
# DyberVPN network protection end-to-end test: the kill switch, DNS leak
# protection and lockdown mode, enforced by a real `dybervpn up` / `down` /
# `lockdown` on a real Linux network stack.
#
# Runs in two Docker containers on their own bridge network. Each container
# has its own network namespace and only CAP_NET_ADMIN plus /dev/net/tun, so
# the firewall rules and resolver changes never reach the host.
#
#   container dybervpn-prot-srv                 container dybervpn-prot-cli
#   dybervpn up (server)                        dybervpn up --kill-switch ...
#   TUN dvpn-srv 10.200.200.1/24                TUN dvpn-cli 10.200.200.2/24
#   eth0 172.31.250.2 :51820  <== bridge ==>    eth0 172.31.250.3
#
# Usage, from the repository root (needs Docker):
#   tests/e2e/protection.sh
# Environment: DYBERVPN_PROT_TARGET_VOLUME / DYBERVPN_PROT_REGISTRY_VOLUME
# name the Docker volumes used as the cargo target dir and registry cache.
#
# Exit status: 0 all checks passed, 1 a check failed, 2 setup error.
# Copyright 2026 Dyber, Inc.
set -uo pipefail
export MSYS_NO_PATHCONV=1

IMAGE=dybervpn-protection-e2e
NET=dybervpn-prot
SUBNET=172.31.250.0/24
SRV_IP=172.31.250.2
CLI_IP=172.31.250.3
GATEWAY=172.31.250.1
SRV=dybervpn-prot-srv
CLI=dybervpn-prot-cli
WORK_VOLUME=dybervpn-prot-work
TARGET_VOLUME=${DYBERVPN_PROT_TARGET_VOLUME:-dybervpn-prot-target}
REGISTRY_VOLUME=${DYBERVPN_PROT_REGISTRY_VOLUME:-dybervpn-prot-registry}
BIN=/target/release/dybervpn
TUN_CLI=dvpn-cli
TUNNEL_SRV=10.200.200.1
# Addresses used only as destinations of probe datagrams: TEST-NET-2 is not
# routed anywhere, so nothing leaves even if a check fails.
OUTSIDE=198.51.100.1

log() { printf '[protection %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 2; }

# ---------------------------------------------------------------------------
# Inside the client container
# ---------------------------------------------------------------------------

FAILED=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILED=1; }
check() { # check <description> <command...>
    local what=$1
    shift
    if "$@"; then pass "$what"; else fail "$what"; fi
}
check_not() {
    local what=$1
    shift
    if "$@"; then fail "$what"; else pass "$what"; fi
}

# udp_ok <host> <port>: true if a datagram can be sent (the firewall rejects
# blocked ones locally with EPERM).
udp_ok() { (exec 3<>"/dev/udp/$1/$2" && printf x >&3) 2>/dev/null; }
table_present() { nft list table inet dybervpn >/dev/null 2>&1; }
resolv_is_tunnel() { grep -q "^nameserver $TUNNEL_SRV\$" /etc/resolv.conf; }
resolv_is_original() { cmp -s /etc/resolv.conf /work/resolv.conf.orig; }
tunnel_ping() {
    for _ in $(seq 1 20); do
        ping -n -q -c 1 -W 1 "$TUNNEL_SRV" >/dev/null 2>&1 && return 0
    done
    return 1
}

CLIENT_PID=""
# client_up <flags...>: start `dybervpn up -f` and wait for the ready line.
client_up() {
    : >/work/cli.out
    "$BIN" up -c /work/cli.toml -f "$@" >/work/cli.out 2>>/work/cli.log &
    CLIENT_PID=$!
    for _ in $(seq 1 100); do
        grep -q '^DYBERVPN_READY ' /work/cli.out && return 0
        kill -0 "$CLIENT_PID" 2>/dev/null || break
        sleep 0.1
    done
    log "client did not become ready; log:"
    tail -20 /work/cli.log >&2
    return 1
}
ready_has() { grep '^DYBERVPN_READY ' /work/cli.out | grep -q "\"$1\":$2"; }
client_kill() { # client_kill <signal>
    kill "-$1" "$CLIENT_PID" 2>/dev/null
    wait "$CLIENT_PID" 2>/dev/null
    CLIENT_PID=""
}
status_has() { "$BIN" lockdown status --json | tr -d ' \n' | grep -q "$1"; }

inside_setup() {
    DYBERVPN=$BIN
    # shellcheck source=tests/e2e/lib.sh
    . tests/e2e/lib.sh
    rm -rf /work/*
    keygen /work srv classic
    keygen /work cli classic
    write_config /work/srv.toml classic dvpn-srv 10.200.200.1/24 51820 /work/srv.keys \
        client /work/cli.keys 10.200.200.2/32 "" 0
    write_config /work/cli.toml classic "$TUN_CLI" 10.200.200.2/24 "" /work/cli.keys \
        server /work/srv.keys 10.200.200.0/24 "$SRV_IP:51820" 5
    sed -i "s/^\\[interface\\]\$/[interface]\\ndns = [\"$TUNNEL_SRV\"]/" /work/cli.toml
    "$BIN" check -c /work/cli.toml >/dev/null || die "client config invalid"
    "$BIN" check -c /work/srv.toml >/dev/null || die "server config invalid"
}

inside_checks() {
    cp /etc/resolv.conf /work/resolv.conf.orig
    check "baseline: traffic outside the tunnel goes out" udp_ok "$OUTSIDE" 443

    # A server config has no endpoint: the kill switch must be refused
    # before anything is set up.
    check_not "kill switch refused for a config without endpoints" \
        "$BIN" up -c /work/srv.toml -f --kill-switch
    check_not "...and left no rules behind" table_present

    log "kill switch + DNS leak protection"
    client_up --kill-switch --dns-leak-protection || die "client up failed"
    check "ready line reports the kill switch" ready_has kill_switch true
    check "ready line reports DNS leak protection" ready_has dns_leak_protection true
    check "tunnel works under the kill switch" tunnel_ping
    check "nftables table installed" table_present
    check_not "traffic outside the tunnel blocked" udp_ok "$OUTSIDE" 443
    check "server endpoint allowed" udp_ok "$SRV_IP" 51820
    check_not "other ports on the server blocked" udp_ok "$SRV_IP" 22
    check_not "LAN blocked (allow_lan off)" udp_ok "$GATEWAY" 80
    check "DNS to the tunnel DNS server allowed" udp_ok "$TUNNEL_SRV" 53
    check_not "DNS to another server through the tunnel blocked" udp_ok 10.200.200.9 53
    check_not "DNS outside the tunnel blocked" udp_ok "$GATEWAY" 53
    check "resolv.conf points at the tunnel DNS server" resolv_is_tunnel
    check "status: tunnel running with kill switch" status_has '"kill_switch":true,"dns_leak_protection":true,"allow_lan":false,"running":true'

    log "crash (SIGKILL): protections must stay"
    client_kill KILL
    check "table still installed after a crash" table_present
    check_not "traffic still blocked after a crash" udp_ok "$OUTSIDE" 443
    check "resolver still the tunnel's after a crash" resolv_is_tunnel
    check "status: tunnel not running, still holding" status_has '"running":false'

    log "restart after the crash (what always-on does), then crash again"
    client_up --kill-switch --dns-leak-protection || die "client restart failed"
    check "tunnel works after the restart" tunnel_ping
    client_kill KILL

    log "dybervpn down after the crash"
    check "dybervpn down succeeds" "$BIN" down "$TUN_CLI"
    check_not "table removed by down" table_present
    check "traffic allowed again" udp_ok "$OUTSIDE" 443
    check "original resolv.conf restored" resolv_is_original

    log "clean stop (SIGTERM) removes the kill switch"
    client_up --kill-switch || die "client up failed"
    check "tunnel works" tunnel_ping
    check "DNS protection off: resolv.conf untouched" resolv_is_original
    check_not "traffic outside blocked" udp_ok "$OUTSIDE" 443
    client_kill TERM
    check_not "table removed on a clean stop" table_present
    check "traffic allowed after a clean stop" udp_ok "$OUTSIDE" 443

    log "kill switch with allow LAN"
    client_up --kill-switch --allow-lan || die "client up failed"
    check "ready line reports allow_lan" ready_has allow_lan true
    check "LAN allowed" udp_ok "$GATEWAY" 80
    check_not "internet still blocked" udp_ok "$OUTSIDE" 443
    client_kill TERM
    check_not "table removed" table_present

    log "lockdown mode"
    check "lockdown enable" "$BIN" lockdown enable
    check "status: lockdown enabled" status_has '"enabled":true'
    check "status: no systemd, so rules last until reboot" status_has '"survives_reboot":false'
    check_not "lockdown with no tunnel: traffic blocked" udp_ok "$OUTSIDE" 443
    check_not "lockdown with no tunnel: even the server endpoint" udp_ok "$SRV_IP" 51820
    client_up || die "client up under lockdown failed"
    check "ready line reports lockdown" ready_has lockdown true
    check "a tunnel without its own kill switch connects under lockdown" tunnel_ping
    check_not "traffic outside still blocked" udp_ok "$OUTSIDE" 443
    client_kill TERM
    "$BIN" down "$TUN_CLI" >/dev/null 2>&1
    check "rules kept after the tunnel disconnects" table_present
    check_not "traffic still blocked after the disconnect" udp_ok "$OUTSIDE" 443
    check "lockdown restore (boot hook) succeeds" "$BIN" lockdown restore
    check "lockdown disable" "$BIN" lockdown disable
    check_not "table removed by lockdown disable" table_present
    check "traffic allowed after lockdown disable" udp_ok "$OUTSIDE" 443
    check "original resolv.conf still in place" resolv_is_original

    if [ "$FAILED" -ne 0 ]; then
        log "client log:"
        tail -40 /work/cli.log >&2
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# On the Docker host
# ---------------------------------------------------------------------------

cleanup() {
    docker rm -f "$SRV" "$CLI" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker volume rm "$WORK_VOLUME" >/dev/null 2>&1
}

host_main() {
    command -v docker >/dev/null || die "docker is required"
    local src
    src=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
    trap cleanup EXIT
    cleanup

    log "building the test image"
    printf 'FROM rust:latest\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables iproute2 iputils-ping >/dev/null && rm -rf /var/lib/apt/lists/*\n' |
        docker build -q -t "$IMAGE" - >/dev/null || die "docker build failed"

    log "building dybervpn"
    docker run --rm -v "$src:/src:ro" -v "$TARGET_VOLUME:/target" \
        -v "$REGISTRY_VOLUME:/usr/local/cargo/registry" -e CARGO_TARGET_DIR=/target \
        -w /src "$IMAGE" cargo build --release --locked -q -p dybervpn-cli \
        || die "cargo build failed"

    docker network create --subnet "$SUBNET" "$NET" >/dev/null || die "network create failed"
    docker volume create "$WORK_VOLUME" >/dev/null || die "volume create failed"
    local name ip
    for name in "$SRV" "$CLI"; do
        ip=$SRV_IP
        [ "$name" = "$CLI" ] && ip=$CLI_IP
        docker run -d --name "$name" --network "$NET" --ip "$ip" \
            --cap-add NET_ADMIN --device /dev/net/tun \
            -v "$src:/src:ro" -v "$TARGET_VOLUME:/target:ro" -v "$WORK_VOLUME:/work" \
            -w /src "$IMAGE" sleep infinity >/dev/null || die "starting $name failed"
    done

    docker exec "$CLI" bash tests/e2e/protection.sh --inside setup || die "setup failed"
    docker exec -d "$SRV" sh -c "$BIN -v up -c /work/srv.toml -f >/work/srv.log 2>&1"
    sleep 1
    docker exec "$CLI" bash tests/e2e/protection.sh --inside checks
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        log "server log:"
        docker exec "$SRV" tail -20 /work/srv.log >&2
    fi
    return "$rc"
}

if [ "${1:-}" = "--inside" ]; then
    case "${2:-}" in
        setup) inside_setup ;;
        checks) inside_checks ;;
        *) die "unknown --inside step ${2:-}" ;;
    esac
    exit $?
fi
host_main

#!/usr/bin/env bash
# DyberVPN full-tunnel end-to-end test: a client with allowed_ips 0.0.0.0/0
# reaches a host that only the server can reach, through the tunnel, with
# the kill switch off and on. Checks the split routes, the endpoint bypass
# route, their cleanup on a clean stop, after a crash and by `dybervpn down`,
# and that a bypass route removed by hand is put back.
#
# Four Docker containers on three bridge networks, each in its own network
# namespace with CAP_NET_ADMIN (and /dev/net/tun for the tunnel ends), so no
# route or firewall rule reaches the host:
#
#   client ──── net A ──── router ──── net B ──── server ──── net C ──── outside
#   .252.3                 .252.254    .253.254   .253.2      .254.2     .254.3
#   TUN dvpn-cli 10.200.200.2           (no route to   TUN dvpn-srv 10.200.200.1
#   default via the router               net C)        forwarding = true + NAT
#
# The client reaches the server endpoint only through its default gateway
# (the router), so without the bypass route the encrypted UDP would loop into
# the tunnel. The router has a black-hole route for net C: the outside host is
# reachable only through the tunnel and the server's masquerade.
#
# Usage, from the repository root (needs Docker):
#   tests/e2e/full-tunnel.sh
# Environment: DYBERVPN_PROT_TARGET_VOLUME / DYBERVPN_PROT_REGISTRY_VOLUME
# name the Docker volumes used as the cargo target dir and registry cache
# (shared with protection.sh).
#
# Exit status: 0 all checks passed, 1 a check failed, 2 setup error.
# Copyright 2026 Dyber, Inc.
set -uo pipefail
export MSYS_NO_PATHCONV=1

IMAGE=dybervpn-protection-e2e
NET_A=dybervpn-ft-a
NET_B=dybervpn-ft-b
NET_C=dybervpn-ft-c
SUBNET_A=172.31.252.0/24
SUBNET_B=172.31.253.0/24
SUBNET_C=172.31.254.0/24
CLI_IP=172.31.252.3
ROUTER_A=172.31.252.254
ROUTER_B=172.31.253.254
SRV_IP=172.31.253.2
SRV_C=172.31.254.2
OUTSIDE_IP=172.31.254.3
CLI=dybervpn-ft-cli
ROUTER=dybervpn-ft-router
SRV=dybervpn-ft-srv
OUTSIDE=dybervpn-ft-outside
WORK_VOLUME=dybervpn-ft-work
TARGET_VOLUME=${DYBERVPN_PROT_TARGET_VOLUME:-dybervpn-prot-target}
REGISTRY_VOLUME=${DYBERVPN_PROT_REGISTRY_VOLUME:-dybervpn-prot-registry}
BIN=/target/release/dybervpn
TUN_CLI=dvpn-cli
TUN_SRV=dvpn-srv
TUNNEL_SRV=10.200.200.1
STATE_DIR=/run/dybervpn/routes

log() { printf '[full-tunnel %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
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

udp_ok() { (exec 3<>"/dev/udp/$1/$2" && printf x >&3) 2>/dev/null; }
table_present() { nft list table inet dybervpn >/dev/null 2>&1; }
ping_ok() { # ping_ok <host> [tries]
    for _ in $(seq 1 "${2:-15}"); do
        ping -n -q -c 1 -W 1 "$1" >/dev/null 2>&1 && return 0
    done
    return 1
}
ping_once() { ping -n -q -c 2 -W 1 "$1" >/dev/null 2>&1; }
route_dev() { ip -4 route get "$1" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1; }
via_tunnel() { [ "$(route_dev "$1")" = "$TUN_CLI" ]; }
via_eth() { [ "$(route_dev "$1")" != "$TUN_CLI" ]; }
split_routes() {
    ip -4 route show proto 86 | grep -q "^0.0.0.0/1 dev $TUN_CLI" &&
        ip -4 route show proto 86 | grep -q "^128.0.0.0/1 dev $TUN_CLI"
}
bypass_route() { ip -4 route show proto 86 | grep -q "^$SRV_IP via $ROUTER_A dev "; }
no_tagged_routes() { [ -z "$(ip -4 route show proto 86)" ]; }
default_route_kept() { ip -4 route show default | grep -q "^default via $ROUTER_A "; }
state_files() { ls "$STATE_DIR" 2>/dev/null | grep -c '\.json$'; }
state_for() { [ -f "$STATE_DIR/$1.json" ]; }
no_state() { [ "$(state_files)" = 0 ]; }

CLIENT_PID=""
client_up() {
    : >/work/cli.out
    "$BIN" -v up -c /work/cli.toml -f "$@" >/work/cli.out 2>>/work/cli.log &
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
client_kill() {
    kill "-$1" "$CLIENT_PID" 2>/dev/null
    wait "$CLIENT_PID" 2>/dev/null
    CLIENT_PID=""
}
wait_for() { # wait_for <seconds> <command...>
    local n=$1
    shift
    for _ in $(seq 1 "$((n * 4))"); do
        "$@" && return 0
        sleep 0.25
    done
    return 1
}

inside_setup() {
    DYBERVPN=$BIN
    # shellcheck source=tests/e2e/lib.sh
    . tests/e2e/lib.sh
    rm -rf /work/*
    keygen /work srv classic
    keygen /work cli classic
    write_config /work/srv.toml classic "$TUN_SRV" 10.200.200.1/24 51820 /work/srv.keys \
        client /work/cli.keys 10.200.200.2/32 "" 0
    sed -i 's/^\[interface\]$/[interface]\nforwarding = true/' /work/srv.toml
    write_config /work/cli.toml classic "$TUN_CLI" 10.200.200.2/24 "" /work/cli.keys \
        server /work/srv.keys 0.0.0.0/0 "$SRV_IP:51820" 5
    "$BIN" check -c /work/cli.toml >/dev/null || die "client config invalid"
    "$BIN" check -c /work/srv.toml >/dev/null || die "server config invalid"
}

# Checks shared by both runs, with the tunnel up.
full_tunnel_checks() {
    local tag=$1
    check "$tag: split routes 0.0.0.0/1 + 128.0.0.0/1 on the tunnel" split_routes
    check_not "$tag: no 0.0.0.0/0 route on the tunnel" sh -c "ip -4 route show dev $TUN_CLI | grep -q '^default'"
    check "$tag: default route left in place" default_route_kept
    check "$tag: endpoint bypass via the router" bypass_route
    check "$tag: endpoint routed outside the tunnel" via_eth "$SRV_IP"
    check "$tag: outside host routed into the tunnel" via_tunnel "$OUTSIDE_IP"
    check "$tag: router address routed into the tunnel" via_tunnel "$ROUTER_B"
    check "$tag: tunnel ping" ping_ok "$TUNNEL_SRV"
    check "$tag: outside host reachable through the tunnel" ping_ok "$OUTSIDE_IP"
    check "$tag: bypass recorded for this process" state_for "$CLIENT_PID"
}

inside_checks() {
    log "baseline"
    check "baseline: server endpoint reachable via the router" ping_ok "$SRV_IP" 5
    check_not "baseline: outside host not reachable without the tunnel" ping_once "$OUTSIDE_IP"
    check "baseline: no DyberVPN routes" no_tagged_routes

    log "full tunnel, kill switch off"
    client_up || die "client up failed"
    full_tunnel_checks "no kill switch"

    log "bypass route removed by hand: put back"
    ip -4 route del "$SRV_IP/32" proto 86
    check "bypass route restored within seconds" wait_for 10 bypass_route
    check "tunnel still works" ping_ok "$OUTSIDE_IP"

    log "clean stop (SIGTERM)"
    client_kill TERM
    check "all DyberVPN routes removed" no_tagged_routes
    check "route state removed" no_state
    check "default route intact" default_route_kept
    check_not "outside host unreachable again" ping_once "$OUTSIDE_IP"

    log "full tunnel, kill switch on"
    client_up --kill-switch || die "client up with kill switch failed"
    check "kill switch installed" table_present
    full_tunnel_checks "kill switch"
    check "kill switch: endpoint allowed" udp_ok "$SRV_IP" 51820
    check_not "kill switch: LAN outside the tunnel blocked" udp_ok "$ROUTER_A" 80

    log "crash (SIGKILL): bypass route stays, kill switch holds"
    local old=$CLIENT_PID
    client_kill KILL
    check "kill switch still installed" table_present
    check "split routes gone with the tunnel device" sh -c "! ip -4 route show proto 86 | grep -q /1"
    check "stale bypass route still there" bypass_route
    check "stale route state still there" state_for "$old"
    check_not "nothing leaks while the tunnel is down" udp_ok "$OUTSIDE_IP" 443

    log "restart after the crash: the stale bypass is taken over"
    client_up --kill-switch || die "client restart failed"
    check "stale record of the crashed run removed" sh -c "! [ -f $STATE_DIR/$old.json ]"
    check "one record, of the new process" sh -c "[ \"\$(ls $STATE_DIR | grep -c json)\" = 1 ] && [ -f $STATE_DIR/$CLIENT_PID.json ]"
    full_tunnel_checks "after restart"

    log "crash again, then dybervpn down"
    client_kill KILL
    check "bypass route left by the crash" bypass_route
    check "dybervpn down succeeds" "$BIN" down "$TUN_CLI"
    check "down removed the stale bypass route" no_tagged_routes
    check "down removed the route state" no_state
    check_not "down removed the kill switch" table_present
    check "default route intact" default_route_kept
    check "server endpoint reachable directly again" ping_ok "$SRV_IP" 5

    if [ "$FAILED" -ne 0 ]; then
        log "client log:"
        tail -60 /work/cli.log >&2
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# On the Docker host
# ---------------------------------------------------------------------------

cleanup() {
    docker rm -f "$CLI" "$ROUTER" "$SRV" "$OUTSIDE" >/dev/null 2>&1
    docker network rm "$NET_A" "$NET_B" "$NET_C" >/dev/null 2>&1
    docker volume rm "$WORK_VOLUME" >/dev/null 2>&1
}

start() { # start <name> <network> <ip> [docker run options...]
    local name=$1 net=$2 ip=$3
    shift 3
    docker run -d --name "$name" --network "$net" --ip "$ip" --cap-add NET_ADMIN "$@" \
        -v "$SRC:/src:ro" -v "$TARGET_VOLUME:/target:ro" -v "$WORK_VOLUME:/work" \
        -w /src "$IMAGE" sleep infinity >/dev/null || die "starting $name failed"
}

host_main() {
    command -v docker >/dev/null || die "docker is required"
    SRC=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
    trap cleanup EXIT
    cleanup

    log "building the test image"
    printf 'FROM rust:latest\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables iproute2 iputils-ping >/dev/null && rm -rf /var/lib/apt/lists/*\n' |
        docker build -q -t "$IMAGE" - >/dev/null || die "docker build failed"

    log "building dybervpn"
    docker run --rm -v "$SRC:/src:ro" -v "$TARGET_VOLUME:/target" \
        -v "$REGISTRY_VOLUME:/usr/local/cargo/registry" -e CARGO_TARGET_DIR=/target \
        -w /src "$IMAGE" cargo build --release --locked -q -p dybervpn-cli \
        || die "cargo build failed"

    docker network create --subnet "$SUBNET_A" "$NET_A" >/dev/null || die "network create failed"
    docker network create --subnet "$SUBNET_B" "$NET_B" >/dev/null || die "network create failed"
    docker network create --subnet "$SUBNET_C" "$NET_C" >/dev/null || die "network create failed"
    docker volume create "$WORK_VOLUME" >/dev/null || die "volume create failed"

    start "$ROUTER" "$NET_A" "$ROUTER_A" --sysctl net.ipv4.ip_forward=1
    docker network connect --ip "$ROUTER_B" "$NET_B" "$ROUTER" || die "router net B failed"
    start "$SRV" "$NET_B" "$SRV_IP" --device /dev/net/tun --sysctl net.ipv4.ip_forward=1
    docker network connect --ip "$SRV_C" "$NET_C" "$SRV" || die "server net C failed"
    start "$CLI" "$NET_A" "$CLI_IP" --device /dev/net/tun
    start "$OUTSIDE" "$NET_C" "$OUTSIDE_IP"

    # The router forwards A <-> B but has no way to net C.
    docker exec "$ROUTER" ip route add blackhole "$SUBNET_C" || die "router blackhole failed"
    # The client's only way out is the router; the server returns to net A
    # through it.
    docker exec "$CLI" ip route replace default via "$ROUTER_A" || die "client default failed"
    docker exec "$SRV" ip route add "$SUBNET_A" via "$ROUTER_B" || die "server route failed"
    # Full tunnel on the server side: forwarding = true (in the config) plus
    # NAT for the tunnel subnet, which DyberVPN does not set up itself.
    docker exec "$SRV" sh -c "nft add table ip nat && \
        nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; }' && \
        nft add rule ip nat postrouting ip saddr 10.200.200.0/24 oifname != \"$TUN_SRV\" masquerade" \
        || die "server masquerade failed"

    docker exec "$CLI" bash tests/e2e/full-tunnel.sh --inside setup || die "setup failed"
    docker exec -d "$SRV" sh -c "$BIN -v up -c /work/srv.toml -f >/work/srv.log 2>&1"
    sleep 1
    docker exec "$CLI" bash tests/e2e/full-tunnel.sh --inside checks
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        log "server log:"
        docker exec "$SRV" tail -30 /work/srv.log >&2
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

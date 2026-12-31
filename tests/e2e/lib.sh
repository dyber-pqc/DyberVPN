# shellcheck shell=bash disable=SC2034  # the topology variables are used by run.sh
# DyberVPN end-to-end test helpers: network namespaces, keys, configs,
# daemons and packet capture. Sourced by run.sh; needs root.
# Copyright 2026 Dyber, Inc.

# Topology: two network namespaces joined by one veth pair.
#
#   [ns dve2e-srv]                                  [ns dve2e-cli]
#   dvpn-srv 10.200.200.1/24 (TUN)                  dvpn-cli 10.200.200.2/24 (TUN)
#   veth-srv 192.0.2.1/24  <======== veth ========>  veth-cli 192.0.2.2/24
#   UDP 51820 (server)            tcpdump here       UDP 51820 (client)
NS_SRV=dve2e-srv
NS_CLI=dve2e-cli
VETH_SRV=veth-srv
VETH_CLI=veth-cli
UNDERLAY_SRV=192.0.2.1
UNDERLAY_CLI=192.0.2.2
TUN_SRV=dvpn-srv
TUN_CLI=dvpn-cli
TUNNEL_SRV=10.200.200.1
TUNNEL_CLI=10.200.200.2
PORT=51820

SERVER_PID=""
CLIENT_PID=""
TCPDUMP_PID=""

log() { printf '[e2e %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 2; }

# ---------------------------------------------------------------------------
# Network namespaces
# ---------------------------------------------------------------------------

netns_down() {
    ip netns del "$NS_SRV" 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    # Deleting a namespace removes the veth and TUN devices inside it.
}

netns_up() {
    netns_down
    ip netns add "$NS_SRV"
    ip netns add "$NS_CLI"
    ip link add "$VETH_SRV" type veth peer name "$VETH_CLI"
    ip link set "$VETH_SRV" netns "$NS_SRV"
    ip link set "$VETH_CLI" netns "$NS_CLI"
    ip -n "$NS_SRV" addr add "$UNDERLAY_SRV/24" dev "$VETH_SRV"
    ip -n "$NS_CLI" addr add "$UNDERLAY_CLI/24" dev "$VETH_CLI"
    # A real 1500-byte Ethernet MTU, so the pq-only handshakes (4641 and
    # 4489 bytes) are IP-fragmented the way they are on most networks.
    ip -n "$NS_SRV" link set "$VETH_SRV" mtu 1500 up
    ip -n "$NS_CLI" link set "$VETH_CLI" mtu 1500 up
    ip -n "$NS_SRV" link set lo up
    ip -n "$NS_CLI" link set lo up
    ip netns exec "$NS_CLI" ping -n -q -c 1 -W 2 "$UNDERLAY_SRV" >/dev/null \
        || die "underlay ping $UNDERLAY_CLI -> $UNDERLAY_SRV failed"
}

# ---------------------------------------------------------------------------
# Keys and configs
# ---------------------------------------------------------------------------

# keygen <dir> <name> <mode>: run `dybervpn genkey -m <mode>` and keep its output.
keygen() {
    "$DYBERVPN" genkey -m "$3" >"$1/$2.keys" 2>/dev/null \
        || die "dybervpn genkey -m $3 failed"
}

# key_field <keys file> <field>: value of `field = "..."` (public keys are
# printed as comments, `# field = "..."`).
key_field() {
    local v
    v=$(sed -n -E "s/^(# )?$2 = \"([^\"]*)\"\$/\\2/p; T; q" "$1")
    [ -n "$v" ] || die "no $2 in $1"
    printf '%s' "$v"
}

uses_pq_kex() { [ "$1" = hybrid ] || [ "$1" = pqonly ]; }
uses_pq_auth() { [ "$1" = pqonly ]; }

# strongest <mode> <mode>: the mode whose keys are a superset of both.
strongest() {
    if [ "$1" = pqonly ] || [ "$2" = pqonly ]; then echo pqonly
    elif [ "$1" = hybrid ] || [ "$2" = hybrid ]; then echo hybrid
    else echo classic; fi
}

# write_config <file> <mode> <iface> <address> <listen_port|""> <own keys file>
#              <peer name> <peer keys file> <allowed_ips> <endpoint|""> <keepalive>
#              [peer mldsa_public_key override] [extra TOML]
#
# Only the keys the mode needs are written, so a classic config holds no PQ
# keys and a hybrid config no ML-DSA keys.
write_config() {
    local file=$1 mode=$2 iface=$3 addr=$4 port=$5 own=$6
    local pname=$7 peer=$8 allowed=$9 endpoint=${10} keepalive=${11}
    local mldsa_override=${12:-} extra=${13:-}
    {
        echo "# DyberVPN e2e test config ($mode). Throwaway keys generated for this run only."
        echo "[interface]"
        echo "name = \"$iface\""
        echo "mode = \"$mode\""
        echo "address = \"$addr\""
        [ -z "$port" ] || echo "listen_port = $port"
        echo "private_key = \"$(key_field "$own" private_key)\""
        if uses_pq_kex "$mode"; then
            echo "pq_private_key = \"$(key_field "$own" pq_private_key)\""
        fi
        if uses_pq_auth "$mode"; then
            echo "mldsa_private_key = \"$(key_field "$own" mldsa_private_key)\""
        fi
        echo
        echo "[[peer]]"
        echo "name = \"$pname\""
        echo "public_key = \"$(key_field "$peer" public_key)\""
        if uses_pq_kex "$mode"; then
            echo "pq_public_key = \"$(key_field "$peer" pq_public_key)\""
        fi
        if uses_pq_auth "$mode"; then
            echo "mldsa_public_key = \"${mldsa_override:-$(key_field "$peer" mldsa_public_key)}\""
        fi
        echo "allowed_ips = \"$allowed\""
        [ -z "$endpoint" ] || echo "endpoint = \"$endpoint\""
        [ "$keepalive" = 0 ] || echo "persistent_keepalive = $keepalive"
        if [ -n "$extra" ]; then
            echo
            printf '%s\n' "$extra"
        fi
    } >"$file"
    chmod 600 "$file"
}

# public_keys <out file> <name> <keys file>...: a list of every public key,
# for anyone who wants to check the ML-DSA signatures in the capture.
public_keys() {
    local out=$1 name keys field
    shift
    : >"$out"
    while [ $# -ge 2 ]; do
        name=$1 keys=$2
        shift 2
        for field in public_key pq_public_key mldsa_public_key; do
            if grep -Eq "^(# )?$field = " "$keys"; then
                printf '%s.%s = %s\n' "$name" "$field" "$(key_field "$keys" "$field")" >>"$out"
            fi
        done
    done
}

# ---------------------------------------------------------------------------
# Packet capture
# ---------------------------------------------------------------------------

# capture_start <pcap file> <log file>: tcpdump on the server's veth, all
# IPv4 (UDP, every IP fragment and any ICMP errors), full packets.
capture_start() {
    ip netns exec "$NS_SRV" tcpdump -i "$VETH_SRV" -n -U -s 0 -Z root -w "$1" ip \
        >"$2" 2>&1 &
    TCPDUMP_PID=$!
    for _ in $(seq 1 100); do
        grep -q "listening on" "$2" 2>/dev/null && return 0
        alive "$TCPDUMP_PID" || break
        sleep 0.1
    done
    cat "$2" >&2
    die "tcpdump did not start"
}

capture_stop() {
    [ -n "$TCPDUMP_PID" ] || return 0
    sleep 0.5 # let the last packets land
    kill -INT "$TCPDUMP_PID" 2>/dev/null || true
    wait "$TCPDUMP_PID" 2>/dev/null || true
    TCPDUMP_PID=""
}

# ---------------------------------------------------------------------------
# Daemons
# ---------------------------------------------------------------------------

# daemon_start <pid variable> <ns> <config> <log>: `dybervpn up -f` in the
# namespace, in the background, with debug logging. `ip netns exec` execs
# the binary, so $! is the daemon's own PID.
daemon_start() {
    NO_COLOR=1 ip netns exec "$2" "$DYBERVPN" -v up -c "$3" -f >"$4" 2>&1 &
    printf -v "$1" '%s' "$!"
}

# daemon_wait_ready <pid> <ns> <iface> <log>: wait for the TUN interface and
# the event loop.
daemon_wait_ready() {
    local pid=$1 ns=$2 iface=$3 logf=$4
    for _ in $(seq 1 150); do
        if ! alive "$pid"; then
            log "daemon in $ns exited early; log:"
            sed 's/^/    /' "$logf" >&2
            return 1
        fi
        if ip -n "$ns" link show "$iface" >/dev/null 2>&1 && grep -q "Event loop running" "$logf"; then
            return 0
        fi
        sleep 0.1
    done
    log "daemon in $ns not ready after 15 s; log:"
    sed 's/^/    /' "$logf" >&2
    return 1
}

daemon_stop() {
    local pid=$1
    [ -n "$pid" ] || return 0
    kill -TERM "$pid" 2>/dev/null || return 0
    for _ in $(seq 1 50); do
        alive "$pid" || break
        sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

stop_all() {
    daemon_stop "$CLIENT_PID"
    CLIENT_PID=""
    daemon_stop "$SERVER_PID"
    SERVER_PID=""
    capture_stop
}

# alive <pid>: the process exists and is not a zombie waiting to be reaped.
alive() {
    [ -n "$1" ] && [ -r "/proc/$1/status" ] \
        && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Tunnel probes
# ---------------------------------------------------------------------------

# wait_tunnel <ns> <target> <seconds>: until one ping gets through.
wait_tunnel() {
    local deadline=$((SECONDS + $3))
    while [ "$SECONDS" -lt "$deadline" ]; do
        ip netns exec "$1" ping -n -q -c 1 -W 1 "$2" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    return 1
}

# ping_count <ns> <target> <count> <out file> [interval]: prints how many
# replies came back, or nothing if ping printed no statistics (for example
# "Network is unreachable" because the TUN route is missing). ping's output
# is saved.
ping_count() {
    ip netns exec "$1" ping -n -c "$3" -i "${5:-0.2}" -W 1 "$2" >"$4" 2>&1 || true
    sed -n -E 's/.* ([0-9]+) (packets )?received.*/\1/p; T; q' "$4"
}

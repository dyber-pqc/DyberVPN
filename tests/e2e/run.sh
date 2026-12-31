#!/usr/bin/env bash
# DyberVPN end-to-end tunnel test on a real Linux network stack.
# Copyright 2026 Dyber, Inc.
#
# Brings up a DyberVPN tunnel between two network namespaces in every
# operating mode, pings across it, captures the UDP traffic on the veth link
# and checks the handshake messages in the capture (pcap_check.py). Negative
# cases check that downgrades, a wrong ML-DSA key and a revoked key do NOT
# produce a tunnel. See tests/e2e/README.md.
#
# Usage: tests/e2e/run.sh [--bin PATH] [--out DIR] [--only CASE[,CASE...]] [--list]
#
# Needs Linux, root (re-runs itself with sudo), iproute2, tcpdump, ping and
# python3. Without --bin it builds target/release/dybervpn with cargo first.
# Exit status: 0 = every case passed, 1 = a case failed, 2 = setup error.

set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=tests/e2e/lib.sh
. "$HERE/lib.sh"

# name|description, in run order.
CASES=(
    "classic|classic mode tunnel (X25519, WireGuard handshake types 1/2)"
    "hybrid|hybrid mode tunnel (ML-KEM-768 + X25519, handshake types 5/6)"
    "pqonly|pq-only mode tunnel (ML-KEM-768 + X25519, ML-DSA-65 auth, handshake types 7/8)"
    "downgrade-classic|negative (a): classic client against a pq-only server (downgrade attempt)"
    "downgrade-hybrid|negative (b): hybrid client against a pq-only server (downgrade attempt)"
    "wrong-server-mldsa|negative (c): pq-only client configured with the wrong server ML-DSA public key"
    "wrong-client-mldsa|negative (c2): pq-only server configured with the wrong client ML-DSA public key"
    "revoked-client|negative (d): client key revoked with 'dybervpn revoke-key' and [security] crl_path"
)

usage() {
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    echo
    echo "Cases:"
    local c
    for c in "${CASES[@]}"; do printf '  %-20s %s\n' "${c%%|*}" "${c#*|}"; done
}

ORIG_ARGS=("$@")
DYBERVPN=${DYBERVPN_BIN:-}
OUT=${E2E_OUT:-}
ONLY=""
while [ $# -gt 0 ]; do
    case $1 in
        --bin) DYBERVPN=${2:?--bin needs a path}; shift 2 ;;
        --out) OUT=${2:?--out needs a directory}; shift 2 ;;
        --only) ONLY=${2:?--only needs case names}; shift 2 ;;
        --list) for c in "${CASES[@]}"; do echo "${c%%|*}"; done; exit 0 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

[ "$(uname -s)" = Linux ] || die "this test needs Linux network namespaces"

if [ -z "$DYBERVPN" ]; then
    command -v cargo >/dev/null || die "cargo not found; build dybervpn or pass --bin"
    log "building dybervpn (cargo build --release --locked --bin dybervpn)"
    (cd "$REPO" && cargo build --release --locked --bin dybervpn)
    DYBERVPN=${CARGO_TARGET_DIR:-$REPO/target}/release/dybervpn
fi
[ -x "$DYBERVPN" ] || die "dybervpn binary not found or not executable: $DYBERVPN"
DYBERVPN=$(cd "$(dirname "$DYBERVPN")" && pwd)/$(basename "$DYBERVPN")
OUT=${OUT:-$PWD/e2e-results}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null || die "must run as root (no sudo found)"
    log "re-running as root with sudo"
    exec sudo -- "${BASH:-bash}" "$0" "${ORIG_ARGS[@]}" --bin "$DYBERVPN" --out "$OUT"
fi

for tool in ip tcpdump ping python3 sed grep; do
    command -v "$tool" >/dev/null || die "missing tool: $tool (apt-get install iproute2 tcpdump iputils-ping python3)"
done
if [ ! -c /dev/net/tun ]; then
    modprobe tun 2>/dev/null || true
    [ -c /dev/net/tun ] || die "/dev/net/tun is missing (container without --privileged?)"
fi

# ---------------------------------------------------------------------------
# Per-case bookkeeping
# ---------------------------------------------------------------------------

CASE_NAME=""
CASE_DIR=""
CASE_FAILED=0
RESULTS=()

cleanup() {
    stop_all
    netns_down
    if [ -n "${SUDO_UID:-}" ] && [ -d "$OUT" ]; then
        chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
trap 'log "command failed (exit $?) at line $LINENO: $BASH_COMMAND"' ERR

case_begin() {
    CASE_NAME=$1
    CASE_DIR=$OUT/$1
    CASE_FAILED=0
    rm -rf "$CASE_DIR"
    mkdir -p "$CASE_DIR"
    : >"$CASE_DIR/checks.txt"
    log "=== $1: $2"
}

# record PASS|FAIL <text>
record() {
    printf '  [%s] %s\n' "$1" "$2" >>"$CASE_DIR/checks.txt"
    if [ "$1" = PASS ]; then log "  ok   $2"; else log "  FAIL $2"; CASE_FAILED=1; fi
}

# expect <text> <command...>: PASS if the command succeeds.
expect() {
    local text=$1
    shift
    if "$@"; then record PASS "$text"; else record FAIL "$text"; fi
}

# log_has <log file> <ERE>: the daemon log (ANSI colours stripped) matches.
# (No grep -q: under pipefail its early exit could SIGPIPE sed.)
log_has() { sed 's/\x1b\[[0-9;]*m//g' "$1" | grep -E "$2" >/dev/null; }

both_alive() { alive "$SERVER_PID" && alive "$CLIENT_PID"; }

# note <text>: informational line, does not affect the result.
note() {
    printf '  [INFO] %s\n' "$1" >>"$CASE_DIR/checks.txt"
    log "  info $1"
}

# OpenSSL 3.5+ implements ML-DSA; when present it re-verifies the captured
# signatures as a third, independent implementation.
OPENSSL_MLDSA=0
if command -v openssl >/dev/null \
    && openssl list -signature-algorithms 2>/dev/null | grep ML-DSA-65 >/dev/null; then
    OPENSSL_MLDSA=1
fi

# analyse <pcap> <client mode> <expect> <title> [pcap_check options...]:
# run the capture checker; for pq-only captures also verify the exported
# ML-DSA-65 signatures with OpenSSL when it can.
analyse() {
    local pcap=$1 mode=$2 expectation=$3 title=$4 base sigdir
    shift 4
    base=${pcap%.pcap}
    sigdir=$base.signatures
    if python3 "$HERE/pcap_check.py" "$pcap" --mode "$mode" --expect "$expectation" --title "$title" \
        --server-ip "$UNDERLAY_SRV" --client-ip "$UNDERLAY_CLI" --port "$PORT" \
        --report "$base.report.txt" --json "$base.report.json" \
        --export-signatures "$sigdir" "$@"; then
        record PASS "capture check: $(basename "$pcap") (see $(basename "$base").report.txt)"
    else
        record FAIL "capture check: $(basename "$pcap") (see $(basename "$base").report.txt)"
    fi
    [ ! -f "$base.report.txt" ] || sed 's/^/    /' "$base.report.txt" >&2
    [ -f "$sigdir/openssl-verify.sh" ] || return 0
    if [ "$OPENSSL_MLDSA" -eq 1 ]; then
        local n
        n=$(grep -c '^openssl ' "$sigdir/openssl-verify.sh")
        if sh "$sigdir/openssl-verify.sh" >"$sigdir/openssl-verify.txt" 2>&1; then
            record PASS "OpenSSL ($(openssl version | cut -d' ' -f2)) also verifies all $n captured ML-DSA-65 signatures ($(basename "$sigdir")/openssl-verify.txt)"
        else
            record FAIL "OpenSSL verification of the captured ML-DSA-65 signatures ($(basename "$sigdir")/openssl-verify.txt)"
        fi
    else
        note "OpenSSL cross-check of the ML-DSA-65 signatures skipped: needs OpenSSL >= 3.5 (have: $(openssl version 2>/dev/null || echo none)); run $(basename "$sigdir")/openssl-verify.sh elsewhere"
    fi
}

case_end() {
    local status=PASS wire="" r
    [ "$CASE_FAILED" -eq 0 ] || status=FAIL
    for r in "$CASE_DIR"/*.report.json; do
        [ -e "$r" ] || continue
        wire+="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["oneline"])' "$r" 2>/dev/null || echo '?') "
    done
    {
        echo "Case:   $CASE_NAME"
        echo "About:  $1"
        echo "Result: $status"
        echo
        echo "Checks:"
        cat "$CASE_DIR/checks.txt"
        for r in "$CASE_DIR"/*.report.txt; do
            [ -e "$r" ] || continue
            echo
            cat "$r"
        done
    } >"$CASE_DIR/report.txt"
    RESULTS+=("$CASE_NAME|$status|$1|${wire% }")
    log "=== $CASE_NAME: $status"
}

check_config() {
    if "$DYBERVPN" check -c "$1" >"${1%.toml}.check.txt" 2>&1; then
        record PASS "dybervpn check accepts $(basename "$1")"
    else
        record FAIL "dybervpn check accepts $(basename "$1") (see $(basename "${1%.toml}").check.txt)"
    fi
}

start_server() {
    daemon_start SERVER_PID "$NS_SRV" "$CASE_DIR/server.toml" "$1"
    expect "server daemon up ($TUN_SRV in $NS_SRV)" daemon_wait_ready "$SERVER_PID" "$NS_SRV" "$TUN_SRV" "$1"
}

start_client() {
    daemon_start CLIENT_PID "$NS_CLI" "$CASE_DIR/client.toml" "$1"
    expect "client daemon up ($TUN_CLI in $NS_CLI)" daemon_wait_ready "$CLIENT_PID" "$NS_CLI" "$TUN_CLI" "$1"
}

probe_connect() {
    local n t0=$SECONDS
    if wait_tunnel "$NS_CLI" "$TUNNEL_SRV" 30; then
        record PASS "tunnel up: ping $TUNNEL_CLI -> $TUNNEL_SRV answered after $((SECONDS - t0)) s"
    else
        record FAIL "tunnel up: no ping answered within 30 s"
        return 0
    fi
    n=$(ping_count "$NS_CLI" "$TUNNEL_SRV" 5 "$CASE_DIR/ping-client-to-server.txt")
    expect "ping client -> server through the tunnel: ${n:-0}/5 replies" [ "${n:-0}" = 5 ]
    n=$(ping_count "$NS_SRV" "$TUNNEL_CLI" 5 "$CASE_DIR/ping-server-to-client.txt")
    expect "ping server -> client through the tunnel: ${n:-0}/5 replies" [ "${n:-0}" = 5 ]
}

# probe_reject <ping output file>: ten pings, one a second, must all go unanswered.
probe_reject() {
    local n
    n=$(ping_count "$NS_CLI" "$TUNNEL_SRV" 10 "$1" 1)
    expect "no ping answered in 10 s (${n:-?}/10 replies): no tunnel" [ "${n:-x}" = 0 ]
    expect "both daemons still running (the handshake was refused, nothing crashed)" both_alive
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

# tunnel_case <name> <server mode> <client mode> <connect|reject-server|reject-client>
#             <tweak|""> <evidence...>
# Evidence items are "server:ERE" or "client:ERE"; each must match that log.
tunnel_case() {
    local name=$1 srv_mode=$2 cli_mode=$3 expectation=$4 tweak=$5 desc keymode
    shift 5
    desc=$(case_desc "$name")
    case_begin "$name" "$desc"
    local d=$CASE_DIR srv_mldsa="" cli_mldsa=""

    # Both sides get keys of the stronger mode: a pq-only server needs the
    # client's ML-KEM and ML-DSA public keys even when the client is
    # configured for a weaker mode (that is the downgrade attempt).
    keymode=$(strongest "$srv_mode" "$cli_mode")
    keygen "$d" server "$keymode"
    keygen "$d" client "$keymode"
    case $tweak in
        wrong-server-mldsa)
            keygen "$d" rogue pqonly
            cli_mldsa=$(key_field "$d/rogue.keys" mldsa_public_key)
            ;;
        wrong-client-mldsa)
            keygen "$d" rogue pqonly
            srv_mldsa=$(key_field "$d/rogue.keys" mldsa_public_key)
            ;;
    esac
    write_config "$d/server.toml" "$srv_mode" "$TUN_SRV" "$TUNNEL_SRV/24" "$PORT" \
        "$d/server.keys" client "$d/client.keys" "$TUNNEL_CLI/32" "" 0 "$srv_mldsa"
    write_config "$d/client.toml" "$cli_mode" "$TUN_CLI" "$TUNNEL_CLI/24" "" \
        "$d/client.keys" server "$d/server.keys" "10.200.200.0/24" "$UNDERLAY_SRV:$PORT" 25 "$cli_mldsa"
    if [ -n "$tweak" ]; then
        public_keys "$d/public-keys.txt" server "$d/server.keys" client "$d/client.keys" rogue "$d/rogue.keys"
    else
        public_keys "$d/public-keys.txt" server "$d/server.keys" client "$d/client.keys"
    fi
    check_config "$d/server.toml"
    check_config "$d/client.toml"

    netns_up
    capture_start "$d/capture.pcap" "$d/tcpdump.log"
    start_server "$d/server.log"
    start_client "$d/client.log"
    if [ "$CASE_FAILED" -eq 0 ]; then
        if [ "$expectation" = connect ]; then
            probe_connect
        else
            probe_reject "$d/ping-client-to-server.txt"
        fi
    fi
    stop_all
    netns_down

    local item who re
    for item in "$@"; do
        who=${item%%:*} re=${item#*:}
        expect "$who log shows: $re" log_has "$d/$who.log" "$re"
    done

    # pq-only: let the checker verify the captured ML-DSA-65 signatures
    # under the real keys, and make sure none verifies under the wrong key.
    local sigkeys=()
    if [ "$keymode" = pqonly ]; then
        sigkeys=(--client-mldsa-pk "$(key_field "$d/client.keys" mldsa_public_key)"
            --server-mldsa-pk "$(key_field "$d/server.keys" mldsa_public_key)")
        [ -z "$tweak" ] || sigkeys+=(--rogue-mldsa-pk "$(key_field "$d/rogue.keys" mldsa_public_key)")
    fi
    analyse "$d/capture.pcap" "$cli_mode" "$expectation" "$name: $desc" "${sigkeys[@]}"
    case_end "$desc"
}

revoked_case() {
    local name=revoked-client mode=hybrid desc
    desc=$(case_desc "$name")
    case_begin "$name" "$desc"
    local d=$CASE_DIR crl client_pub n
    crl=$d/revoked-keys.json

    keygen "$d" server "$mode"
    keygen "$d" client "$mode"
    client_pub=$(key_field "$d/client.keys" public_key)
    write_config "$d/server.toml" "$mode" "$TUN_SRV" "$TUNNEL_SRV/24" "$PORT" \
        "$d/server.keys" client "$d/client.keys" "$TUNNEL_CLI/32" "" 0 "" \
        "$(printf '[security]\ncrl_path = "%s"' "$crl")"
    write_config "$d/client.toml" "$mode" "$TUN_CLI" "$TUNNEL_CLI/24" "" \
        "$d/client.keys" server "$d/server.keys" "10.200.200.0/24" "$UNDERLAY_SRV:$PORT" 25
    public_keys "$d/public-keys.txt" server "$d/server.keys" client "$d/client.keys"
    check_config "$d/server.toml"
    check_config "$d/client.toml"

    # Phase 1: the tunnel works with the CRL configured, then the key is
    # revoked while it is running.
    netns_up
    capture_start "$d/capture-1-live-revocation.pcap" "$d/tcpdump-1.log"
    start_server "$d/server-1.log"
    start_client "$d/client-1.log"
    if [ "$CASE_FAILED" -eq 0 ]; then
        probe_connect
        if "$DYBERVPN" revoke-key -c "$d/server.toml" -p client -r key_compromised \
            -b e2e-test -y >"$d/revoke-key.txt" 2>&1; then
            record PASS "dybervpn revoke-key -p client succeeded"
        else
            record FAIL "dybervpn revoke-key -p client succeeded (see revoke-key.txt)"
        fi
        expect "CRL $(basename "$crl") lists the client's public key" grep -qF "$client_pub" "$crl"
        local deadline=$((SECONDS + 15))
        until log_has "$d/server-1.log" "Disconnecting peer .*key revoked" || [ "$SECONDS" -ge "$deadline" ]; do
            sleep 0.5
        done
        expect "running server dropped the peer on its own (CRL file watch, no reload)" \
            log_has "$d/server-1.log" "Disconnecting peer .*key revoked"
        n=$(ping_count "$NS_CLI" "$TUNNEL_SRV" 5 "$d/ping-after-revocation.txt" 1)
        expect "established tunnel stopped carrying traffic: ${n:-?}/5 replies after revocation" \
            [ "${n:-x}" = 0 ]
    fi
    stop_all
    netns_down
    analyse "$d/capture-1-live-revocation.pcap" "$mode" connect \
        "$name phase 1: tunnel up, then the key is revoked while it runs"

    # Phase 2: both daemons restart; the revoked client must not get a
    # handshake at all.
    netns_up
    capture_start "$d/capture-2-after-revocation.pcap" "$d/tcpdump-2.log"
    start_server "$d/server-2.log"
    start_client "$d/client-2.log"
    if [ "$CASE_FAILED" -eq 0 ]; then
        probe_reject "$d/ping-restart.txt"
    fi
    stop_all
    netns_down
    expect "restarted server refuses to activate the revoked peer" \
        log_has "$d/server-2.log" "Not activating peer .*Revoked"
    analyse "$d/capture-2-after-revocation.pcap" "$mode" reject-server \
        "$name phase 2: fresh handshake from the revoked client after a restart"
    case_end "$desc"
}

case_desc() {
    local c
    for c in "${CASES[@]}"; do
        [ "${c%%|*}" = "$1" ] && { printf '%s' "${c#*|}"; return 0; }
    done
    die "unknown case $1"
}

run_case() {
    case $1 in
        classic)
            tunnel_case classic classic classic connect "" \
                "client:Received handshake_response" ;;
        hybrid)
            tunnel_case hybrid hybrid hybrid connect "" \
                "server:Sending PQ handshake_response" "client:PQ handshake complete" ;;
        pqonly)
            tunnel_case pqonly pqonly pqonly connect "" \
                "server:ML-DSA signature verified for PQ-auth init" \
                "client:ML-DSA signature verified for PQ-auth response" \
                "client:PQ-auth handshake complete" ;;
        downgrade-classic)
            tunnel_case downgrade-classic pqonly classic reject-server "" \
                "server:possible downgrade attempt" ;;
        downgrade-hybrid)
            tunnel_case downgrade-hybrid pqonly hybrid reject-server "" \
                "server:possible downgrade attempt" ;;
        wrong-server-mldsa)
            tunnel_case wrong-server-mldsa pqonly pqonly reject-client wrong-server-mldsa \
                "server:ML-DSA signature verified for PQ-auth init" \
                "client:ML-DSA (signature )?verification failed" ;;
        wrong-client-mldsa)
            tunnel_case wrong-client-mldsa pqonly pqonly reject-server wrong-client-mldsa \
                "server:ML-DSA (signature )?verification failed" ;;
        revoked-client)
            revoked_case ;;
        *) die "unknown case $1 (see --list)" ;;
    esac
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

SELECTED=()
if [ -n "$ONLY" ]; then
    IFS=, read -r -a SELECTED <<<"$ONLY"
    for c in "${SELECTED[@]}"; do case_desc "$c" >/dev/null; done
else
    for c in "${CASES[@]}"; do SELECTED+=("${c%%|*}"); done
fi

log "dybervpn: $DYBERVPN ($("$DYBERVPN" --version 2>/dev/null || echo unknown version))"
log "results:  $OUT"
{
    echo "dybervpn binary: $DYBERVPN"
    "$DYBERVPN" --version 2>&1 || true
    echo "sha256: $(sha256sum "$DYBERVPN" | cut -d' ' -f1)"
    echo "kernel: $(uname -srm)"
    echo "tcpdump: $(tcpdump --version 2>&1 | head -n 1)"
    echo "python: $(python3 --version 2>&1)"
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$OUT/environment.txt"

for c in "${SELECTED[@]}"; do
    run_case "$c"
done

FAILED=0
{
    echo "# DyberVPN end-to-end tunnel test"
    echo
    echo "| Case | Expectation | Result | On the wire (C=client, S=server) |"
    echo "|---|---|---|---|"
    for r in "${RESULTS[@]}"; do
        IFS='|' read -r name status about wire <<<"$r"
        [ "$status" = PASS ] || FAILED=1
        echo "| \`$name\` | $about | **$status** | $wire |"
    done
    echo
    echo "Per-case reports, pcaps, daemon logs, configs (throwaway keys) and the"
    echo "captured ML-DSA-65 transcripts and signatures are in the \`dybervpn-e2e-attempt-*\`"
    echo "artifact of this run. tests/e2e/README.md explains how to read the captures."
} >"$OUT/summary.md"
{
    printf '%-20s %-6s %s\n' CASE RESULT "ON THE WIRE"
    for r in "${RESULTS[@]}"; do
        IFS='|' read -r name status about wire <<<"$r"
        printf '%-20s %-6s %s\n' "$name" "$status" "$wire"
    done
} >"$OUT/summary.txt"

echo
cat "$OUT/summary.txt"
if [ "$FAILED" -ne 0 ]; then
    log "some cases FAILED; see $OUT/<case>/report.txt"
    exit 1
fi
log "all ${#RESULTS[@]} cases passed"

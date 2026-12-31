//! The kill switch / DNS leak protection rules, installed for real with
//! nftables, checked by sending traffic.
//!
//! This CHANGES THE FIREWALL AND INTERFACES of the network namespace it runs
//! in, so it is `#[ignore]`d and refuses to run unless it is inside a
//! container and `DYBERVPN_FIREWALL_TEST=container` is set. Run it in Docker
//! (the container has its own network namespace; nothing on the host
//! changes):
//!
//! ```sh
//! docker run --rm --cap-add NET_ADMIN -v "$PWD:/src" -w /src rust:latest sh -c '
//!   apt-get update -qq && apt-get install -y -qq nftables iproute2 >/dev/null &&
//!   DYBERVPN_FIREWALL_TEST=container cargo test -p dybervpn-tunnel \
//!     --test firewall_linux -- --ignored --test-threads=1'
//! ```
//!
//! Two dummy interfaces stand in for the physical uplink and the tunnel. A
//! UDP `send_to` that the output chain rejects fails with EPERM, one it lets
//! through succeeds (the dummy driver then discards the packet), so each
//! rule can be checked without a peer.
#![cfg(target_os = "linux")]

use dybervpn_tunnel::firewall::{self, BackendState, FirewallPolicy, TunnelPermit};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const UPLINK: &str = "dvtuplink0";
const TUN: &str = "dvttun0";

fn enabled() -> bool {
    let in_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let asked = std::env::var("DYBERVPN_FIREWALL_TEST").as_deref() == Ok("container");
    if !(asked && in_container) {
        eprintln!(
            "skipped: set DYBERVPN_FIREWALL_TEST=container and run inside a container \
             (this test changes the firewall)"
        );
    }
    asked && in_container
}

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    assert!(
        out.status.success(),
        "`{}` failed: {}",
        cmd,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn setup() {
    for (iface, addrs) in [
        (UPLINK, &["192.0.2.10/24", "192.168.50.10/24"][..]),
        (TUN, &["10.200.200.2/24"][..]),
    ] {
        sh(&format!(
            "ip link del {i} 2>/dev/null; ip link add {i} type dummy && ip link set {i} up",
            i = iface
        ));
        for a in addrs {
            sh(&format!("ip addr add {} dev {}", a, iface));
        }
    }
    // Something else's table, which DyberVPN must never touch.
    sh(
        "nft add table inet othertest && nft add chain inet othertest out \
        '{ type filter hook output priority 10; policy accept; }'",
    );
}

fn teardown() {
    let mut state = BackendState::default();
    let _ = firewall::apply(&FirewallPolicy::default(), &mut state);
    let _ = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ip link del {} 2>/dev/null; ip link del {} 2>/dev/null; nft delete table inet othertest 2>/dev/null",
            UPLINK, TUN
        ))
        .status();
}

fn udp_ok(dst: &str) -> bool {
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    let dst: SocketAddr = dst.parse().unwrap();
    match sock.send_to(b"probe", dst) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(e) => panic!("unexpected error sending to {}: {}", dst, e),
    }
}

/// True if a TCP connect is let through (it then times out: the dummy
/// interface never answers); false if it is rejected at once.
fn tcp_ok(dst: &str) -> bool {
    let dst: SocketAddr = dst.parse().unwrap();
    match TcpStream::connect_timeout(&dst, Duration::from_millis(300)) {
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => true,
        Err(_) => false,
        Ok(_) => true,
    }
}

fn policy(block_all: bool, allow_lan: bool, block_dns: bool) -> FirewallPolicy {
    FirewallPolicy {
        block_all,
        allow_lan,
        block_dns,
        persistent: false,
        tunnels: vec![TunnelPermit {
            interface: TUN.into(),
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            dns_servers: vec!["10.200.200.1".parse().unwrap()],
        }],
    }
}

fn apply(p: &FirewallPolicy) {
    let mut state = BackendState::default();
    firewall::apply(p, &mut state).expect("nft apply");
}

#[test]
#[ignore = "changes the firewall; run in a container (see the file header)"]
fn nftables_rules_enforce_the_policy() {
    if !enabled() {
        return;
    }
    teardown();
    setup();
    let result = std::panic::catch_unwind(run_checks);
    teardown();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

fn run_checks() {
    // Baseline: everything goes out.
    assert!(udp_ok("192.0.2.99:443"));
    assert!(udp_ok("192.0.2.50:53"));

    // ── Kill switch ─────────────────────────────────────────────────────
    apply(&policy(true, false, false));
    let ruleset = sh("nft list ruleset");
    assert!(ruleset.contains("table inet dybervpn"));
    assert!(
        ruleset.contains("table inet othertest"),
        "other tables kept"
    );
    assert!(udp_ok("192.0.2.1:51820"), "server endpoint allowed");
    assert!(
        !udp_ok("192.0.2.1:51821"),
        "other port on the server blocked"
    );
    assert!(!udp_ok("192.0.2.99:443"), "internet via uplink blocked");
    assert!(!udp_ok("192.168.50.20:80"), "LAN blocked without allow_lan");
    assert!(udp_ok("10.200.200.7:9"), "tunnel interface allowed");
    assert!(udp_ok("10.200.200.1:53"), "DNS over the tunnel allowed");
    assert!(udp_ok("127.0.0.1:9"), "loopback allowed");
    assert!(!tcp_ok("192.0.2.99:443"), "TCP outside the tunnel rejected");
    assert!(tcp_ok("10.200.200.7:443"), "TCP over the tunnel allowed");

    // ── + allow LAN ─────────────────────────────────────────────────────
    apply(&policy(true, true, false));
    assert!(udp_ok("192.168.50.20:80"), "LAN allowed with allow_lan");
    assert!(
        udp_ok("192.168.50.1:53"),
        "LAN DNS allowed without DNS protection"
    );
    assert!(!udp_ok("192.0.2.99:443"), "internet still blocked");

    // ── + DNS leak protection ───────────────────────────────────────────
    apply(&policy(true, true, true));
    assert!(udp_ok("10.200.200.1:53"), "tunnel DNS server allowed");
    assert!(tcp_ok("10.200.200.1:53"), "tunnel DNS server allowed (TCP)");
    assert!(
        !udp_ok("10.200.200.9:53"),
        "other DNS server over the tunnel blocked"
    );
    assert!(!udp_ok("192.168.50.1:53"), "LAN DNS blocked");
    assert!(!tcp_ok("192.168.50.1:53"), "LAN DNS blocked (TCP)");
    assert!(
        udp_ok("192.168.50.20:80"),
        "other LAN traffic still allowed"
    );
    assert!(udp_ok("127.0.0.53:53"), "local stub resolver allowed");

    // ── DNS protection alone ────────────────────────────────────────────
    apply(&policy(false, false, true));
    assert!(udp_ok("192.0.2.99:443"), "no kill switch: internet allowed");
    assert!(!udp_ok("192.0.2.50:53"), "DNS outside the tunnel blocked");
    assert!(udp_ok("10.200.200.1:53"), "tunnel DNS allowed");

    // ── Lockdown with no tunnel ─────────────────────────────────────────
    apply(&FirewallPolicy {
        block_all: true,
        persistent: true,
        ..Default::default()
    });
    assert!(
        !udp_ok("192.0.2.1:51820"),
        "no tunnel registered: endpoint blocked too"
    );
    assert!(!udp_ok("10.200.200.7:9"));
    assert!(udp_ok("127.0.0.1:9"));

    // ── Removal ─────────────────────────────────────────────────────────
    apply(&FirewallPolicy::default());
    let ruleset = sh("nft list ruleset");
    assert!(!ruleset.contains("table inet dybervpn"), "table removed");
    assert!(
        ruleset.contains("table inet othertest"),
        "other tables kept"
    );
    assert!(udp_ok("192.0.2.99:443"));
    assert!(udp_ok("192.0.2.50:53"));
    // Removing again is a no-op, not an error.
    apply(&FirewallPolicy::default());
}

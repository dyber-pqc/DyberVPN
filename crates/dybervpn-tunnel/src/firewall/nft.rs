//! nftables rules (Linux).
//!
//! DyberVPN owns one table, `inet dybervpn`, and replaces it as a whole in a
//! single `nft -f` transaction, so the rules are never half-installed and
//! nothing outside the table is touched. A drop or reject in any base chain
//! is final in nftables, so the table's blocks hold whatever other tables
//! (firewalld, ufw, Docker) accept; its accepts only end its own chains and
//! never override a block elsewhere.

use super::{FirewallPolicy, DNS_PORT, LAN_V4, LAN_V6};
use std::fmt::Write;
use std::net::IpAddr;

/// The table DyberVPN owns, in the `inet` family.
pub const TABLE: &str = "dybervpn";

/// Script that deletes the table if it exists and does nothing otherwise
/// (declaring an empty table first makes the delete always succeed).
pub fn remove_script() -> String {
    format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\n")
}

/// Script that atomically replaces the table with the rules for `policy`, or
/// only removes it if the policy is empty.
pub fn apply_script(policy: &FirewallPolicy) -> String {
    let mut s = remove_script();
    if !policy.is_empty() {
        s.push_str(&render_table(policy));
    }
    s
}

fn quoted_set(names: &[&str]) -> String {
    if names.len() == 1 {
        format!("\"{}\"", names[0])
    } else {
        let items: Vec<String> = names.iter().map(|n| format!("\"{}\"", n)).collect();
        format!("{{ {} }}", items.join(", "))
    }
}

fn addr_set(addrs: &[IpAddr]) -> String {
    if addrs.len() == 1 {
        addrs[0].to_string()
    } else {
        let items: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
        format!("{{ {} }}", items.join(", "))
    }
}

fn lan_v4_set() -> String {
    let items: Vec<String> = LAN_V4.iter().map(|(a, p)| format!("{}/{}", a, p)).collect();
    format!("{{ {} }}", items.join(", "))
}

fn lan_v6_set() -> String {
    let items: Vec<String> = LAN_V6.iter().map(|(a, p)| format!("{}/{}", a, p)).collect();
    format!("{{ {} }}", items.join(", "))
}

fn family(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "ip"
    } else {
        "ip6"
    }
}

/// DNS rules shared by the output and forward chains: port 53 to a tunnel's
/// DNS servers over that tunnel is accepted, any other port 53 is rejected.
fn dns_rules(out: &mut String, policy: &FirewallPolicy) {
    for t in &policy.tunnels {
        for fam in ["ip", "ip6"] {
            let servers: Vec<IpAddr> = t
                .dns_servers
                .iter()
                .copied()
                .filter(|a| family(a) == fam)
                .collect();
            if servers.is_empty() {
                continue;
            }
            for proto in ["udp", "tcp"] {
                let _ = writeln!(
                    out,
                    "\t\toifname \"{}\" {} daddr {} {} dport {} accept",
                    t.interface,
                    fam,
                    addr_set(&servers),
                    proto,
                    DNS_PORT
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "\t\tudp dport {} counter reject with icmpx type admin-prohibited",
        DNS_PORT
    );
    let _ = writeln!(
        out,
        "\t\ttcp dport {} counter reject with tcp reset",
        DNS_PORT
    );
}

/// Render the `table inet dybervpn { ... }` definition for `policy`.
pub fn render_table(policy: &FirewallPolicy) -> String {
    let ifaces = policy.interfaces();
    let endpoints = policy.endpoints();
    let mut out = String::new();
    let _ = writeln!(out, "table inet {TABLE} {{");

    // ── output ──────────────────────────────────────────────────────────
    out.push_str("\tchain output {\n");
    out.push_str("\t\ttype filter hook output priority filter; policy accept;\n");
    out.push_str("\t\toifname \"lo\" accept\n");
    for ep in &endpoints {
        let _ = writeln!(
            out,
            "\t\t{} daddr {} udp dport {} accept",
            family(&ep.ip()),
            ep.ip(),
            ep.port()
        );
    }
    if policy.block_dns {
        dns_rules(&mut out, policy);
    }
    if policy.block_all {
        if !ifaces.is_empty() {
            let _ = writeln!(out, "\t\toifname {} accept", quoted_set(&ifaces));
        }
        out.push_str("\t\tmeta nfproto ipv4 udp sport 68 udp dport 67 accept\n");
        out.push_str("\t\tip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept\n");
        out.push_str(
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n",
        );
        if policy.allow_lan {
            let _ = writeln!(out, "\t\tip daddr {} accept", lan_v4_set());
            let _ = writeln!(out, "\t\tip6 daddr {} accept", lan_v6_set());
        }
        out.push_str("\t\tcounter reject with icmpx type admin-prohibited\n");
    }
    out.push_str("\t}\n");

    if policy.block_all {
        // ── input ───────────────────────────────────────────────────────
        out.push_str("\tchain input {\n");
        out.push_str("\t\ttype filter hook input priority filter; policy accept;\n");
        out.push_str("\t\tiifname \"lo\" accept\n");
        // Replies to flows the output chain let through (and ICMP errors
        // about them); connections it rejected are never confirmed.
        out.push_str("\t\tct state established,related accept\n");
        for ep in &endpoints {
            let _ = writeln!(
                out,
                "\t\t{} saddr {} udp sport {} accept",
                family(&ep.ip()),
                ep.ip(),
                ep.port()
            );
        }
        if !ifaces.is_empty() {
            let _ = writeln!(out, "\t\tiifname {} accept", quoted_set(&ifaces));
        }
        out.push_str("\t\tmeta nfproto ipv4 udp sport 67 udp dport 68 accept\n");
        out.push_str("\t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n");
        out.push_str(
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept\n",
        );
        if policy.allow_lan {
            let _ = writeln!(out, "\t\tip saddr {} accept", lan_v4_set());
            let _ = writeln!(out, "\t\tip6 saddr {} accept", lan_v6_set());
        }
        out.push_str("\t\tcounter drop\n");
        out.push_str("\t}\n");
    }

    if policy.block_all || policy.block_dns {
        // ── forward ─────────────────────────────────────────────────────
        // Containers and VMs behind this host must not bypass the tunnel.
        out.push_str("\tchain forward {\n");
        out.push_str("\t\ttype filter hook forward priority filter; policy accept;\n");
        if policy.block_dns {
            dns_rules(&mut out, policy);
        }
        if policy.block_all {
            out.push_str("\t\tct state established,related accept\n");
            if !ifaces.is_empty() {
                let _ = writeln!(out, "\t\toifname {} accept", quoted_set(&ifaces));
            }
            if policy.allow_lan {
                let _ = writeln!(
                    out,
                    "\t\tip saddr {} ip daddr {} accept",
                    lan_v4_set(),
                    lan_v4_set()
                );
                let _ = writeln!(
                    out,
                    "\t\tip6 saddr {} ip6 daddr {} accept",
                    lan_v6_set(),
                    lan_v6_set()
                );
            }
            out.push_str("\t\tcounter drop\n");
        }
        out.push_str("\t}\n");
    }

    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        s.lines().map(|l| l.trim().to_string()).collect()
    }

    fn pos(lines: &[String], needle: &str) -> usize {
        lines
            .iter()
            .position(|l| l == needle)
            .unwrap_or_else(|| panic!("missing rule {:?} in:\n{}", needle, lines.join("\n")))
    }

    #[test]
    fn empty_policy_only_removes_the_table() {
        let s = apply_script(&FirewallPolicy::default());
        assert_eq!(s, "table inet dybervpn {}\ndelete table inet dybervpn\n");
        assert_eq!(s, remove_script());
        assert!(!s.contains("flush ruleset"));
    }

    #[test]
    fn kill_switch_rules() {
        let s = apply_script(&kill_switch());
        assert!(s.starts_with("table inet dybervpn {}\ndelete table inet dybervpn\n"));
        let l = lines(&s);
        // output: loopback, endpoint, tunnel, DHCP, NDP, then reject.
        let out_start = pos(&l, "chain output {");
        let lo = pos(&l, "oifname \"lo\" accept");
        let ep = pos(&l, "ip daddr 192.0.2.1 udp dport 51820 accept");
        let tun = pos(&l, "oifname \"dvpn0\" accept");
        let dhcp = pos(&l, "meta nfproto ipv4 udp sport 68 udp dport 67 accept");
        let reject = pos(&l, "counter reject with icmpx type admin-prohibited");
        assert!(out_start < lo && lo < ep && ep < tun && tun < dhcp && dhcp < reject);
        // input: endpoint replies and tunnel, then drop.
        let in_start = pos(&l, "chain input {");
        assert!(in_start > reject);
        pos(&l, "ip saddr 192.0.2.1 udp sport 51820 accept");
        pos(&l, "iifname \"dvpn0\" accept");
        pos(&l, "meta nfproto ipv4 udp sport 67 udp dport 68 accept");
        let in_drop = l.iter().rposition(|x| x == "counter drop").unwrap();
        assert!(in_drop > in_start);
        // forward: only via the tunnel.
        pos(&l, "chain forward {");
        // No LAN and no DNS rules without those options.
        assert!(!s.contains("192.168.0.0/16"));
        assert!(!s.contains("dport 53"));
        // Every base chain keeps policy accept: the block is an explicit
        // last rule, so deleting the table can never leave a dangling drop
        // policy behind.
        assert_eq!(s.matches("policy accept;").count(), 3);
        assert!(!s.contains("policy drop"));
    }

    #[test]
    fn allow_lan_adds_local_networks_before_the_block() {
        let mut p = kill_switch();
        p.allow_lan = true;
        let s = apply_script(&p);
        let l = lines(&s);
        let lan = pos(
            &l,
            "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, 239.255.255.250/32, 255.255.255.255/32 } accept",
        );
        pos(&l, "ip6 daddr { fe80::/10, fc00::/7, ff02::/16 } accept");
        let reject = pos(&l, "counter reject with icmpx type admin-prohibited");
        assert!(lan < reject);
        pos(
            &l,
            "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, 239.255.255.250/32, 255.255.255.255/32 } accept",
        );
    }

    #[test]
    fn dns_protection_blocks_port_53_except_tunnel_servers() {
        let mut p = kill_switch();
        p.block_dns = true;
        p.allow_lan = true;
        p.tunnels[0]
            .dns_servers
            .push("fd00:200::1".parse().unwrap());
        let s = apply_script(&p);
        let l = lines(&s);
        let ep = pos(&l, "ip daddr 192.0.2.1 udp dport 51820 accept");
        let allow4 = pos(
            &l,
            "oifname \"dvpn0\" ip daddr 10.200.200.1 udp dport 53 accept",
        );
        pos(
            &l,
            "oifname \"dvpn0\" ip daddr 10.200.200.1 tcp dport 53 accept",
        );
        pos(
            &l,
            "oifname \"dvpn0\" ip6 daddr fd00:200::1 udp dport 53 accept",
        );
        let block_udp = pos(
            &l,
            "udp dport 53 counter reject with icmpx type admin-prohibited",
        );
        let block_tcp = pos(&l, "tcp dport 53 counter reject with tcp reset");
        let tun = pos(&l, "oifname \"dvpn0\" accept");
        let lan = l
            .iter()
            .position(|x| x.starts_with("ip daddr { 10.0.0.0/8"))
            .unwrap();
        // Endpoint first (it may itself use port 53), then the DNS allow,
        // then the DNS block, and only then the tunnel and LAN accepts, so
        // DNS to other servers is blocked even over the tunnel or the LAN.
        assert!(ep < allow4 && allow4 < block_udp && block_udp < block_tcp);
        assert!(block_tcp < tun && block_tcp < lan);
    }

    #[test]
    fn dns_only_policy_has_no_block_all() {
        let mut p = kill_switch();
        p.block_all = false;
        p.block_dns = true;
        let s = apply_script(&p);
        assert!(s.contains("udp dport 53 counter reject"));
        assert!(!s.contains("chain input"));
        assert!(!s.contains("counter reject with icmpx type admin-prohibited\n\t}"));
        assert!(!s.contains("counter drop"));
        assert!(!s.contains("oifname \"dvpn0\" accept"));
    }

    #[test]
    fn lockdown_without_tunnels_still_blocks() {
        let p = FirewallPolicy {
            block_all: true,
            persistent: true,
            ..Default::default()
        };
        let s = apply_script(&p);
        let l = lines(&s);
        pos(&l, "oifname \"lo\" accept");
        pos(&l, "counter reject with icmpx type admin-prohibited");
        assert!(!s.contains("oifname {"));
        assert!(!s.contains("udp dport 51820"));
    }

    #[test]
    fn multiple_tunnels_and_ipv6_endpoints() {
        let mut p = kill_switch();
        let mut t2 = tunnel("dvpn1");
        t2.endpoints = vec!["[2001:db8::1]:443".parse().unwrap()];
        p.tunnels.push(t2);
        let s = apply_script(&p);
        let l = lines(&s);
        pos(&l, "oifname { \"dvpn0\", \"dvpn1\" } accept");
        pos(&l, "ip6 daddr 2001:db8::1 udp dport 443 accept");
        pos(&l, "ip6 saddr 2001:db8::1 udp sport 443 accept");
    }
}

//! pf rules (macOS).
//!
//! The rules are loaded into the anchor `com.apple/dybervpn`. macOS's stock
//! `/etc/pf.conf` evaluates every `com.apple/*` anchor from the main ruleset,
//! so no change to the user's pf.conf is needed; the applier checks that the
//! main ruleset really references `com.apple/*` and refuses to claim
//! protection otherwise. Every rule is `quick`, so the first match inside the
//! anchor ends evaluation of the whole ruleset.

use super::{FirewallPolicy, DNS_PORT, LAN_V4, LAN_V6};
use std::fmt::Write;
use std::net::IpAddr;

/// The anchor DyberVPN loads its rules into.
pub const ANCHOR: &str = "com.apple/dybervpn";

/// Text the main ruleset (`pfctl -sr`) has to contain for [`ANCHOR`] to be
/// evaluated.
pub const PARENT_ANCHOR_RULE: &str = "anchor \"com.apple/*\"";

fn list<T: std::fmt::Display>(items: &[T]) -> String {
    if items.len() == 1 {
        items[0].to_string()
    } else {
        let v: Vec<String> = items.iter().map(|i| i.to_string()).collect();
        format!("{{ {} }}", v.join(" "))
    }
}

fn af(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "inet"
    } else {
        "inet6"
    }
}

/// Render the anchor's rules for `policy` (empty for an empty policy).
pub fn render_anchor(policy: &FirewallPolicy) -> String {
    let mut out = String::new();
    if policy.is_empty() {
        return out;
    }
    let ifaces = policy.interfaces();
    out.push_str("# DyberVPN network protection. Replaced as a whole on every change.\n");
    if policy.block_all && policy.allow_lan {
        let mut nets: Vec<String> = LAN_V4.iter().map(|(a, p)| format!("{}/{}", a, p)).collect();
        nets.extend(LAN_V6.iter().map(|(a, p)| format!("{}/{}", a, p)));
        let _ = writeln!(out, "table <dybervpn_lan> const {{ {} }}", nets.join(" "));
    }
    out.push_str("pass quick on lo0 all\n");
    for ep in policy.endpoints() {
        let _ = writeln!(
            out,
            "pass out quick {} proto udp from any to {} port {}",
            af(&ep.ip()),
            ep.ip(),
            ep.port()
        );
        let _ = writeln!(
            out,
            "pass in quick {} proto udp from {} port {} to any",
            af(&ep.ip()),
            ep.ip(),
            ep.port()
        );
    }
    if policy.block_dns {
        for t in &policy.tunnels {
            for fam in ["inet", "inet6"] {
                let servers: Vec<IpAddr> = t
                    .dns_servers
                    .iter()
                    .copied()
                    .filter(|a| af(a) == fam)
                    .collect();
                if servers.is_empty() {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "pass out quick on {} {} proto {{ udp tcp }} from any to {} port {}",
                    t.interface,
                    fam,
                    list(&servers),
                    DNS_PORT
                );
            }
        }
        let _ = writeln!(
            out,
            "block return out quick proto {{ udp tcp }} from any to any port {}",
            DNS_PORT
        );
    }
    if policy.block_all {
        for iface in &ifaces {
            let _ = writeln!(out, "pass quick on {} all", iface);
        }
        out.push_str("pass out quick inet proto udp from any port 68 to any port 67\n");
        out.push_str("pass in quick inet proto udp from any port 67 to any port 68\n");
        out.push_str(
            "pass out quick inet6 proto udp from any port 546 to { ff02::1:2 fe80::/10 } port 547\n",
        );
        out.push_str("pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546\n");
        out.push_str(
            "pass quick inet6 proto icmp6 icmp6-type { routersol routeradv neighbrsol neighbradv redir }\n",
        );
        if policy.allow_lan {
            out.push_str("pass out quick from any to <dybervpn_lan>\n");
            out.push_str("pass in quick from <dybervpn_lan> to any\n");
        }
        out.push_str("block return out quick all\n");
        out.push_str("block drop in quick all\n");
    }
    out
}

/// Parse the reference token `pfctl -E` prints ("Token : 123456").
pub fn parse_enable_token(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case("token") {
            let v = value.trim();
            (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).then(|| v.to_string())
        } else {
            None
        }
    })
}

/// True if the main ruleset listing (`pfctl -sr`) evaluates the
/// `com.apple/*` anchors, which is what makes [`ANCHOR`] effective.
pub fn main_ruleset_evaluates_anchor(rules: &str) -> bool {
    rules
        .lines()
        .any(|l| l.trim_start().starts_with(PARENT_ANCHOR_RULE))
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    fn lines(s: &str) -> Vec<&str> {
        s.lines().collect()
    }

    fn pos(lines: &[&str], needle: &str) -> usize {
        lines
            .iter()
            .position(|l| *l == needle)
            .unwrap_or_else(|| panic!("missing rule {:?} in:\n{}", needle, lines.join("\n")))
    }

    #[test]
    fn empty_policy_renders_nothing() {
        assert_eq!(render_anchor(&FirewallPolicy::default()), "");
    }

    #[test]
    fn kill_switch_anchor() {
        let s = render_anchor(&kill_switch());
        let l = lines(&s);
        let lo = pos(&l, "pass quick on lo0 all");
        let ep = pos(
            &l,
            "pass out quick inet proto udp from any to 192.0.2.1 port 51820",
        );
        pos(
            &l,
            "pass in quick inet proto udp from 192.0.2.1 port 51820 to any",
        );
        let tun = pos(&l, "pass quick on dvpn0 all");
        let dhcp = pos(
            &l,
            "pass out quick inet proto udp from any port 68 to any port 67",
        );
        let block_out = pos(&l, "block return out quick all");
        let block_in = pos(&l, "block drop in quick all");
        assert!(lo < ep && ep < tun && tun < dhcp && dhcp < block_out && block_out < block_in);
        assert!(!s.contains("dybervpn_lan"));
        assert!(!s.contains("port 53"));
        // Every pass/block rule is quick, so nothing later in the main
        // ruleset can undo it.
        for rule in l
            .iter()
            .filter(|r| r.starts_with("pass") || r.starts_with("block"))
        {
            assert!(rule.contains(" quick "), "rule without quick: {}", rule);
        }
    }

    #[test]
    fn allow_lan_uses_a_table() {
        let mut p = kill_switch();
        p.allow_lan = true;
        let s = render_anchor(&p);
        let l = lines(&s);
        pos(
            &l,
            "table <dybervpn_lan> const { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/24 239.255.255.250/32 255.255.255.255/32 fe80::/10 fc00::/7 ff02::/16 }",
        );
        let lan = pos(&l, "pass out quick from any to <dybervpn_lan>");
        let block = pos(&l, "block return out quick all");
        assert!(lan < block);
    }

    #[test]
    fn dns_protection_order() {
        let mut p = kill_switch();
        p.block_dns = true;
        p.allow_lan = true;
        p.tunnels[0]
            .dns_servers
            .push("10.200.200.2".parse().unwrap());
        let s = render_anchor(&p);
        let l = lines(&s);
        let ep = pos(
            &l,
            "pass out quick inet proto udp from any to 192.0.2.1 port 51820",
        );
        let allow = pos(
            &l,
            "pass out quick on dvpn0 inet proto { udp tcp } from any to { 10.200.200.1 10.200.200.2 } port 53",
        );
        let block = pos(
            &l,
            "block return out quick proto { udp tcp } from any to any port 53",
        );
        let tun = pos(&l, "pass quick on dvpn0 all");
        let lan = pos(&l, "pass out quick from any to <dybervpn_lan>");
        assert!(ep < allow && allow < block && block < tun && block < lan);
    }

    #[test]
    fn dns_only_anchor_does_not_block_everything() {
        let mut p = kill_switch();
        p.block_all = false;
        p.block_dns = true;
        let s = render_anchor(&p);
        assert!(s.contains("port 53"));
        assert!(!s.contains("block return out quick all"));
        assert!(!s.contains("pass quick on dvpn0 all"));
    }

    #[test]
    fn enable_token_parsing() {
        let out = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13897263846328\n";
        assert_eq!(parse_enable_token(out).as_deref(), Some("13897263846328"));
        assert_eq!(parse_enable_token("pf enabled\n"), None);
        assert_eq!(parse_enable_token("Token : ; rm -rf /\n"), None);
    }

    #[test]
    fn parent_anchor_detection() {
        let stock =
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
        assert!(main_ruleset_evaluates_anchor(stock));
        assert!(!main_ruleset_evaluates_anchor("pass all\n"));
        assert!(!main_ruleset_evaluates_anchor(
            "scrub-anchor \"com.apple/*\" all\n"
        ));
    }
}

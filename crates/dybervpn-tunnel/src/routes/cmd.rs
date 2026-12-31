//! Command lines for `ip` (Linux) and `route` / `netstat` (macOS), and
//! parsers for their output. Plain data, so they are tested on every
//! platform.

use super::{host_len, Cidr, NextHop, LINUX_ROUTE_PROTO};
use std::net::IpAddr;

/// `addr/len`.
pub fn cidr_str((ip, len): Cidr) -> String {
    format!("{}/{}", ip, len)
}

fn family_flag(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "-4"
    } else {
        "-6"
    }
}

// ── Linux: ip route ─────────────────────────────────────────────────────

/// `ip -4|-6 route add|del <cidr> dev <tun> proto 86`. The protocol tag
/// also makes `del` remove only a route this code added.
pub fn linux_tunnel(action: &str, cidr: Cidr, tun: &str) -> Vec<String> {
    vec![
        family_flag(cidr.0).into(),
        "route".into(),
        action.into(),
        cidr_str(cidr),
        "dev".into(),
        tun.into(),
        "proto".into(),
        LINUX_ROUTE_PROTO.to_string(),
    ]
}

/// `ip -4|-6 route add|del <dst>/32 [via <gw>] dev <dev> proto 86`.
pub fn linux_bypass(action: &str, dst: IpAddr, hop: &NextHop) -> Vec<String> {
    let mut v = vec![
        family_flag(dst).into(),
        "route".into(),
        action.into(),
        cidr_str((dst, host_len(dst))),
    ];
    if let Some(gw) = hop.gateway {
        v.push("via".into());
        if gw.is_ipv4() != dst.is_ipv4() {
            v.push(if gw.is_ipv4() { "inet" } else { "inet6" }.into());
        }
        v.push(gw.to_string());
    }
    v.extend([
        "dev".into(),
        hop.device.clone(),
        "proto".into(),
        LINUX_ROUTE_PROTO.to_string(),
    ]);
    v
}

/// `ip -4|-6 route get <dst>`.
pub fn linux_get(dst: IpAddr) -> Vec<String> {
    vec![
        family_flag(dst).into(),
        "route".into(),
        "get".into(),
        dst.to_string(),
    ]
}

/// `ip -4|-6 route show default`.
pub fn linux_defaults(ipv6: bool) -> Vec<String> {
    vec![
        if ipv6 { "-6" } else { "-4" }.into(),
        "route".into(),
        "show".into(),
        "default".into(),
    ]
}

fn word_after<'a>(words: &[&'a str], key: &str) -> Option<&'a str> {
    words
        .iter()
        .position(|w| *w == key)
        .and_then(|i| words.get(i + 1).copied())
}

/// Route types that do not lead anywhere.
const LINUX_DEAD_TYPES: &[&str] = &[
    "local",
    "unreachable",
    "blackhole",
    "prohibit",
    "throw",
    "broadcast",
    "multicast",
];

/// Parse `ip route get`: `203.0.113.5 via 192.168.1.1 dev eth0 src ...`,
/// or `192.168.1.7 dev eth0 src ...` (on-link). `None` for local and dead
/// routes.
pub fn parse_linux_get(out: &str) -> Option<NextHop> {
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let words: Vec<&str> = line.split_whitespace().collect();
    if LINUX_DEAD_TYPES.contains(words.first()?) {
        return None;
    }
    let device = word_after(&words, "dev")?;
    if device == "lo" {
        return None;
    }
    let gateway = match words.iter().position(|w| *w == "via") {
        Some(i) => {
            let mut g = *words.get(i + 1)?;
            // `via inet6 fe80::1`: a next hop of the other family.
            if g == "inet" || g == "inet6" {
                g = words.get(i + 2)?;
            }
            Some(g.parse().ok()?)
        }
        None => None,
    };
    Some(NextHop {
        gateway,
        device: device.to_string(),
    })
}

/// The device `ip route get` reports.
pub fn parse_linux_get_dev(out: &str) -> Option<String> {
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let words: Vec<&str> = line.split_whitespace().collect();
    word_after(&words, "dev").map(str::to_string)
}

/// Pick the default route with the lowest metric that does not use
/// `exclude_dev`, from `ip route show default`.
pub fn parse_linux_defaults(out: &str, exclude_dev: &str) -> Option<NextHop> {
    let mut best: Option<(u64, NextHop)> = None;
    for line in out.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() != Some(&"default") {
            continue;
        }
        let Some(device) = word_after(&words, "dev") else {
            continue;
        };
        if device == exclude_dev {
            continue;
        }
        let gateway = match word_after(&words, "via") {
            Some(g) => match g.parse() {
                Ok(g) => Some(g),
                Err(_) => continue,
            },
            None => None,
        };
        let metric = word_after(&words, "metric")
            .and_then(|m| m.parse().ok())
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((
                metric,
                NextHop {
                    gateway,
                    device: device.to_string(),
                },
            ));
        }
    }
    best.map(|(_, hop)| hop)
}

/// `ip route add` failed because the route exists.
pub fn linux_exists(stderr: &str) -> bool {
    stderr.contains("File exists")
}

/// `ip route del` failed because the route is already gone (with its
/// device, or never matched our tag).
pub fn linux_gone(stderr: &str) -> bool {
    stderr.contains("No such process")
        || stderr.contains("Cannot find device")
        || stderr.contains("No such device")
}

// ── macOS: route / netstat ──────────────────────────────────────────────

fn mac_family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "-inet"
    } else {
        "-inet6"
    }
}

/// `route -n add|delete -inet|-inet6 -net <cidr> -interface <tun>`.
pub fn mac_tunnel(action: &str, cidr: Cidr, tun: &str) -> Vec<String> {
    vec![
        "-n".into(),
        action.into(),
        mac_family(cidr.0).into(),
        "-net".into(),
        cidr_str(cidr),
        "-interface".into(),
        tun.into(),
    ]
}

fn is_v6_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
}

/// `route -n add|delete -inet|-inet6 -host <dst> <gw> [-proto2]`, or
/// `-interface <dev>` for an on-link destination. `-proto2` (`RTF_PROTO2`)
/// tags the routes this code adds.
pub fn mac_bypass(action: &str, dst: IpAddr, hop: &NextHop) -> Vec<String> {
    let mut v = vec![
        "-n".into(),
        action.into(),
        mac_family(dst).into(),
        "-host".into(),
        dst.to_string(),
    ];
    match hop.gateway {
        Some(gw) if is_v6_link_local(gw) => v.push(format!("{}%{}", gw, hop.device)),
        Some(gw) => v.push(gw.to_string()),
        None => {
            v.push("-interface".into());
            v.push(hop.device.clone());
        }
    }
    if action == "add" {
        v.push("-proto2".into());
    }
    v
}

/// `route -n get -inet|-inet6 <dst>`.
pub fn mac_get(dst: IpAddr) -> Vec<String> {
    vec![
        "-n".into(),
        "get".into(),
        mac_family(dst).into(),
        dst.to_string(),
    ]
}

/// What `route -n get` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacRoute {
    /// The matched route's destination (`default`, a network, a host).
    pub destination: String,
    /// Gateway as printed (may carry a `%scope`).
    pub gateway: Option<String>,
    /// Outgoing interface.
    pub interface: Option<String>,
    /// Route flags (`UP`, `GATEWAY`, `HOST`, `PROTO2`, ...).
    pub flags: Vec<String>,
}

impl MacRoute {
    /// The route has flag `f`.
    pub fn has_flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }

    /// The next hop, `None` for local, rejected and black-hole routes.
    pub fn hop(&self) -> Option<NextHop> {
        let device = self.interface.clone()?;
        if device.starts_with("lo") || self.has_flag("REJECT") || self.has_flag("BLACKHOLE") {
            return None;
        }
        let gateway = if self.has_flag("GATEWAY") {
            let g = self.gateway.as_deref()?;
            Some(g.split('%').next()?.parse().ok()?)
        } else {
            None
        };
        Some(NextHop { gateway, device })
    }
}

/// Parse `route -n get`:
///
/// ```text
///    route to: 203.0.113.5
/// destination: default
///        mask: default
///     gateway: 192.168.1.1
///   interface: en0
///       flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
/// ```
pub fn parse_mac_get(out: &str) -> Option<MacRoute> {
    let mut r = MacRoute {
        destination: String::new(),
        gateway: None,
        interface: None,
        flags: Vec::new(),
    };
    for line in out.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "destination" => r.destination = v.to_string(),
            "gateway" => r.gateway = Some(v.to_string()),
            "interface" => r.interface = Some(v.to_string()),
            "flags" => {
                r.flags = v
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .split(',')
                    .map(|f| f.trim().to_string())
                    .filter(|f| !f.is_empty())
                    .collect()
            }
            _ => {}
        }
    }
    r.interface.as_ref()?;
    Some(r)
}

/// `netstat -rn -f inet|inet6`.
pub fn mac_netstat(ipv6: bool) -> Vec<String> {
    vec![
        "-rn".into(),
        "-f".into(),
        if ipv6 { "inet6" } else { "inet" }.into(),
    ]
}

/// The first unscoped default route in `netstat -rn` that does not use
/// `exclude_if`.
pub fn parse_mac_netstat_default(out: &str, exclude_if: &str) -> Option<NextHop> {
    let mut netif_col = 3;
    let mut flags_col = 2;
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first() == Some(&"Destination") {
            if let Some(i) = cols.iter().position(|c| *c == "Netif") {
                netif_col = i;
            }
            if let Some(i) = cols.iter().position(|c| *c == "Flags") {
                flags_col = i;
            }
            continue;
        }
        if cols.first() != Some(&"default") {
            continue;
        }
        let (Some(gw), Some(flags), Some(netif)) =
            (cols.get(1), cols.get(flags_col), cols.get(netif_col))
        else {
            continue;
        };
        // `I`: scoped to one interface, not the system default.
        if flags.contains('I') || *netif == exclude_if || netif.starts_with("lo") {
            continue;
        }
        let gateway = if gw.starts_with("link#") {
            None
        } else {
            match gw.split('%').next().and_then(|g| g.parse().ok()) {
                Some(g) => Some(g),
                None => continue,
            }
        };
        return Some(NextHop {
            gateway,
            device: netif.to_string(),
        });
    }
    None
}

/// `route add` failed because the route exists.
pub fn mac_exists(out: &str) -> bool {
    out.contains("File exists")
}

/// `route delete` failed because the route is gone.
pub fn mac_gone(out: &str) -> bool {
    out.contains("not in table")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn hop(gw: Option<&str>, dev: &str) -> NextHop {
        NextHop {
            gateway: gw.map(ip),
            device: dev.into(),
        }
    }

    #[test]
    fn linux_command_lines() {
        assert_eq!(
            linux_tunnel("add", (ip("0.0.0.0"), 1), "dvpn0").join(" "),
            "-4 route add 0.0.0.0/1 dev dvpn0 proto 86"
        );
        assert_eq!(
            linux_tunnel("del", (ip("8000::"), 1), "dvpn0").join(" "),
            "-6 route del 8000::/1 dev dvpn0 proto 86"
        );
        assert_eq!(
            linux_bypass("add", ip("203.0.113.5"), &hop(Some("192.168.1.1"), "eth0")).join(" "),
            "-4 route add 203.0.113.5/32 via 192.168.1.1 dev eth0 proto 86"
        );
        assert_eq!(
            linux_bypass("del", ip("2001:db8::5"), &hop(None, "eth0")).join(" "),
            "-6 route del 2001:db8::5/128 dev eth0 proto 86"
        );
        assert_eq!(
            linux_get(ip("203.0.113.5")).join(" "),
            "-4 route get 203.0.113.5"
        );
        assert_eq!(linux_defaults(true).join(" "), "-6 route show default");
    }

    #[test]
    fn parses_ip_route_get() {
        assert_eq!(
            parse_linux_get(
                "203.0.113.5 via 172.31.251.254 dev eth0 src 172.31.251.3 uid 0 \n    cache \n"
            ),
            Some(hop(Some("172.31.251.254"), "eth0"))
        );
        assert_eq!(
            parse_linux_get("172.31.250.2 dev eth0 src 172.31.250.3 uid 0 \n    cache \n"),
            Some(hop(None, "eth0"))
        );
        assert_eq!(
            parse_linux_get("2001:db8::5 from :: via fe80::1 dev wlan0 proto ra src 2001:db8::9 metric 600 pref medium\n"),
            Some(hop(Some("fe80::1"), "wlan0"))
        );
        assert_eq!(
            parse_linux_get("local 127.0.0.1 dev lo src 127.0.0.1 uid 0 \n"),
            None
        );
        assert_eq!(parse_linux_get("unreachable 10.9.9.9 uid 0\n"), None);
        let mixed = parse_linux_get("203.0.113.5 via inet6 fe80::1 dev eth0 src 10.0.0.2 uid 0\n");
        assert_eq!(mixed, Some(hop(Some("fe80::1"), "eth0")));
        assert_eq!(
            linux_bypass("add", ip("203.0.113.5"), &mixed.unwrap()).join(" "),
            "-4 route add 203.0.113.5/32 via inet6 fe80::1 dev eth0 proto 86"
        );
        assert_eq!(parse_linux_get(""), None);
        assert_eq!(
            parse_linux_get_dev("203.0.113.5 dev dvpn0 src 10.200.200.2 uid 0\n").as_deref(),
            Some("dvpn0")
        );
    }

    #[test]
    fn picks_the_best_default_outside_the_tunnel() {
        let out = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600 \n\
                   default via 10.0.0.1 dev eth0 proto dhcp metric 100 \n\
                   default dev dvpn0 scope link \n";
        assert_eq!(
            parse_linux_defaults(out, "dvpn0"),
            Some(hop(Some("10.0.0.1"), "eth0"))
        );
        assert_eq!(
            parse_linux_defaults("default dev dvpn0 scope link\n", "dvpn0"),
            None
        );
        assert_eq!(
            parse_linux_defaults("default via 172.31.251.254 dev eth0 \n", "dvpn0"),
            Some(hop(Some("172.31.251.254"), "eth0"))
        );
    }

    #[test]
    fn linux_error_classes() {
        assert!(linux_exists("RTNETLINK answers: File exists"));
        assert!(linux_gone("RTNETLINK answers: No such process"));
        assert!(linux_gone("Cannot find device \"dvpn0\""));
        assert!(!linux_gone("RTNETLINK answers: Operation not permitted"));
    }

    #[test]
    fn macos_command_lines() {
        assert_eq!(
            mac_tunnel("add", (ip("128.0.0.0"), 1), "utun5").join(" "),
            "-n add -inet -net 128.0.0.0/1 -interface utun5"
        );
        assert_eq!(
            mac_tunnel("delete", (ip("::"), 1), "utun5").join(" "),
            "-n delete -inet6 -net ::/1 -interface utun5"
        );
        assert_eq!(
            mac_bypass("add", ip("203.0.113.5"), &hop(Some("192.168.1.1"), "en0")).join(" "),
            "-n add -inet -host 203.0.113.5 192.168.1.1 -proto2"
        );
        assert_eq!(
            mac_bypass("delete", ip("203.0.113.5"), &hop(None, "en0")).join(" "),
            "-n delete -inet -host 203.0.113.5 -interface en0"
        );
        assert_eq!(
            mac_bypass("add", ip("2001:db8::5"), &hop(Some("fe80::1"), "en0")).join(" "),
            "-n add -inet6 -host 2001:db8::5 fe80::1%en0 -proto2"
        );
        assert_eq!(
            mac_get(ip("203.0.113.5")).join(" "),
            "-n get -inet 203.0.113.5"
        );
        assert_eq!(mac_netstat(false).join(" "), "-rn -f inet");
    }

    #[test]
    fn parses_route_get() {
        let out = "   route to: 203.0.113.5\n\
                   destination: default\n       mask: default\n    gateway: 192.168.1.1\n\
                   interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n \
                   recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n \
                   0         0         0         0         0         0      1500         0 \n";
        let r = parse_mac_get(out).unwrap();
        assert_eq!(r.destination, "default");
        assert_eq!(r.hop(), Some(hop(Some("192.168.1.1"), "en0")));

        let tagged =
            "   route to: 203.0.113.5\ndestination: 203.0.113.5\n    gateway: 192.168.1.1\n\
                      interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,STATIC,PROTO2>\n";
        assert!(parse_mac_get(tagged).unwrap().has_flag("PROTO2"));

        let onlink =
            "   route to: 192.168.1.7\ndestination: 192.168.1.0\n       mask: 255.255.255.0\n\
                      interface: en0\n      flags: <UP,DONE,CLONING>\n";
        assert_eq!(parse_mac_get(onlink).unwrap().hop(), Some(hop(None, "en0")));

        let v6 = "   route to: 2001:db8::5\ndestination: default\n    gateway: fe80::1%en0\n\
                  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n";
        assert_eq!(
            parse_mac_get(v6).unwrap().hop(),
            Some(hop(Some("fe80::1"), "en0"))
        );

        let local = "   route to: 127.0.0.1\ndestination: 127.0.0.1\n    gateway: 127.0.0.1\n\
                     interface: lo0\n      flags: <UP,HOST,DONE,LOCAL>\n";
        assert_eq!(parse_mac_get(local).unwrap().hop(), None);
        assert_eq!(
            parse_mac_get("route: writing to routing socket: not in table\n"),
            None
        );
    }

    #[test]
    fn parses_netstat_defaults() {
        let out = "Routing tables\n\nInternet:\n\
                   Destination        Gateway            Flags               Netif Expire\n\
                   default            10.200.200.1       UGScg               utun5\n\
                   default            192.168.1.1        UGScIg                en1\n\
                   default            192.168.1.1        UGScg                 en0\n\
                   127                127.0.0.1          UCS                   lo0\n";
        assert_eq!(
            parse_mac_netstat_default(out, "utun5"),
            Some(hop(Some("192.168.1.1"), "en0"))
        );
        let link = "Destination        Gateway            Flags               Netif Expire\n\
                    default            link#14            UCSg                utun2\n";
        assert_eq!(
            parse_mac_netstat_default(link, "utun5"),
            Some(hop(None, "utun2"))
        );
        assert_eq!(parse_mac_netstat_default(link, "utun2"), None);
    }
}

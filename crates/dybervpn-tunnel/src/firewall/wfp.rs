//! Windows Filtering Platform rules, as data.
//!
//! [`render`] turns a policy into a list of [`Filter`]s; the Windows applier
//! installs them in DyberVPN's own WFP sublayer at the ALE connect and
//! receive/accept layers. Within one sublayer the highest-weight matching
//! filter decides, so the order of the rules is expressed with weights:
//!
//! | weight | filters |
//! |-------:|---------|
//! | 15 | permit loopback, server endpoints, DNS to the tunnel's DNS servers over the tunnel |
//! | 14 | block DNS (TCP/UDP port 53) |
//! | 12 | permit the tunnel interfaces, DHCP, IPv6 neighbour discovery |
//! | 10 | permit local networks (`allow_lan`) |
//! |  0 | block everything |
//!
//! Across sublayers a block always beats a permit, so DyberVPN's blocks hold
//! whatever the Windows Firewall or other software permits, and its permits
//! never override someone else's block. Conditions on the same field are
//! OR'ed by WFP and conditions on different fields are AND'ed.

use super::{FirewallPolicy, DNS_PORT, LAN_V4, LAN_V6};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Weight of the loopback, endpoint and DNS-server permits.
pub const WEIGHT_PERMIT_HIGH: u8 = 15;
/// Weight of the DNS block.
pub const WEIGHT_BLOCK_DNS: u8 = 14;
/// Weight of the tunnel interface, DHCP and neighbour discovery permits.
pub const WEIGHT_PERMIT: u8 = 12;
/// Weight of the local network permits.
pub const WEIGHT_PERMIT_LAN: u8 = 10;
/// Weight of the block-everything filter.
pub const WEIGHT_BLOCK_ALL: u8 = 0;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

/// WFP layer a filter is added to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (outbound connections, IPv4).
    ConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
    ConnectV6,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` (inbound connections, IPv4).
    RecvAcceptV4,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`.
    RecvAcceptV6,
}

impl Layer {
    /// All layers DyberVPN uses.
    pub const ALL: [Layer; 4] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
    ];

    /// True for the IPv6 layers.
    pub fn is_v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::RecvAcceptV6)
    }

    fn label(self) -> &'static str {
        match self {
            Layer::ConnectV4 => "out, IPv4",
            Layer::ConnectV6 => "out, IPv6",
            Layer::RecvAcceptV4 => "in, IPv4",
            Layer::RecvAcceptV6 => "in, IPv6",
        }
    }
}

/// What a filter does with matching traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `FWP_ACTION_PERMIT`.
    Permit,
    /// `FWP_ACTION_BLOCK`.
    Block,
}

/// One match condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// The local interface is the named adapter (resolved to its LUID when
    /// the filter is installed).
    LocalInterface(String),
    /// Loopback traffic (`FWP_CONDITION_FLAG_IS_LOOPBACK`).
    Loopback,
    /// The remote address is inside the prefix.
    RemoteAddress(IpAddr, u8),
    /// The remote port.
    RemotePort(u16),
    /// The local port.
    LocalPort(u16),
    /// The IP protocol number.
    Protocol(u8),
}

/// One WFP filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Display name (shown by `netsh wfp show filters`).
    pub name: String,
    /// Layer the filter is added to.
    pub layer: Layer,
    /// Permit or block.
    pub action: Action,
    /// Weight within DyberVPN's sublayer (higher wins).
    pub weight: u8,
    /// Add with `FWPM_FILTER_FLAG_PERSISTENT` (survives a reboot).
    pub persistent: bool,
    /// Match conditions.
    pub conditions: Vec<Condition>,
}

struct Builder {
    filters: Vec<Filter>,
}

impl Builder {
    fn add(
        &mut self,
        name: &str,
        layer: Layer,
        action: Action,
        weight: u8,
        persistent: bool,
        conditions: Vec<Condition>,
    ) {
        self.filters.push(Filter {
            name: format!("DyberVPN: {} ({})", name, layer.label()),
            layer,
            action,
            weight,
            persistent,
            conditions,
        });
    }
}

fn host_prefix(ip: IpAddr) -> Condition {
    Condition::RemoteAddress(ip, if ip.is_ipv4() { 32 } else { 128 })
}

/// Render `policy` as the WFP filters to install (none for an empty policy).
pub fn render(policy: &FirewallPolicy) -> Vec<Filter> {
    let mut b = Builder {
        filters: Vec::new(),
    };
    if policy.is_empty() {
        return b.filters;
    }
    let base_persistent = policy.persistent;
    let ifaces = policy.interfaces();

    for layer in Layer::ALL {
        b.add(
            "permit loopback",
            layer,
            Action::Permit,
            WEIGHT_PERMIT_HIGH,
            base_persistent,
            vec![Condition::Loopback],
        );
    }

    for ep in policy.endpoints() {
        let (connect, recv) = if ep.is_ipv4() {
            (Layer::ConnectV4, Layer::RecvAcceptV4)
        } else {
            (Layer::ConnectV6, Layer::RecvAcceptV6)
        };
        for layer in [connect, recv] {
            b.add(
                &format!("permit server endpoint {}", ep),
                layer,
                Action::Permit,
                WEIGHT_PERMIT_HIGH,
                false,
                vec![
                    host_prefix(ep.ip()),
                    Condition::RemotePort(ep.port()),
                    Condition::Protocol(PROTO_UDP),
                ],
            );
        }
    }

    if policy.block_dns {
        for t in &policy.tunnels {
            for layer in Layer::ALL {
                let servers: Vec<Condition> = t
                    .dns_servers
                    .iter()
                    .filter(|s| s.is_ipv6() == layer.is_v6())
                    .map(|s| host_prefix(*s))
                    .collect();
                if servers.is_empty() {
                    continue;
                }
                let mut conds = vec![Condition::LocalInterface(t.interface.clone())];
                conds.extend(servers);
                conds.push(Condition::RemotePort(DNS_PORT));
                conds.push(Condition::Protocol(PROTO_UDP));
                conds.push(Condition::Protocol(PROTO_TCP));
                b.add(
                    &format!("permit DNS over {}", t.interface),
                    layer,
                    Action::Permit,
                    WEIGHT_PERMIT_HIGH,
                    false,
                    conds,
                );
            }
        }
        for layer in Layer::ALL {
            b.add(
                "block DNS",
                layer,
                Action::Block,
                WEIGHT_BLOCK_DNS,
                false,
                vec![
                    Condition::RemotePort(DNS_PORT),
                    Condition::Protocol(PROTO_UDP),
                    Condition::Protocol(PROTO_TCP),
                ],
            );
        }
    }

    if policy.block_all {
        if !ifaces.is_empty() {
            for layer in Layer::ALL {
                b.add(
                    "permit tunnel interface",
                    layer,
                    Action::Permit,
                    WEIGHT_PERMIT,
                    false,
                    ifaces
                        .iter()
                        .map(|i| Condition::LocalInterface(i.to_string()))
                        .collect(),
                );
            }
        }

        // DHCPv4 (client port 68, server port 67).
        for layer in [Layer::ConnectV4, Layer::RecvAcceptV4] {
            b.add(
                "permit DHCP",
                layer,
                Action::Permit,
                WEIGHT_PERMIT,
                base_persistent,
                vec![
                    Condition::Protocol(PROTO_UDP),
                    Condition::LocalPort(68),
                    Condition::RemotePort(67),
                ],
            );
        }
        // DHCPv6 (client port 546, server port 547), link-local only.
        let fe80 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0));
        let all_dhcp = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2));
        b.add(
            "permit DHCPv6",
            Layer::ConnectV6,
            Action::Permit,
            WEIGHT_PERMIT,
            base_persistent,
            vec![
                Condition::Protocol(PROTO_UDP),
                Condition::LocalPort(546),
                Condition::RemotePort(547),
                Condition::RemoteAddress(all_dhcp, 128),
                Condition::RemoteAddress(fe80, 10),
            ],
        );
        b.add(
            "permit DHCPv6",
            Layer::RecvAcceptV6,
            Action::Permit,
            WEIGHT_PERMIT,
            base_persistent,
            vec![
                Condition::Protocol(PROTO_UDP),
                Condition::LocalPort(546),
                Condition::RemotePort(547),
                Condition::RemoteAddress(fe80, 10),
            ],
        );
        // IPv6 neighbour/router discovery: ICMPv6 with link-local or
        // link-local multicast peers.
        let ff02 = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0));
        for layer in [Layer::ConnectV6, Layer::RecvAcceptV6] {
            b.add(
                "permit neighbour discovery",
                layer,
                Action::Permit,
                WEIGHT_PERMIT,
                base_persistent,
                vec![
                    Condition::Protocol(PROTO_ICMPV6),
                    Condition::RemoteAddress(fe80, 10),
                    Condition::RemoteAddress(ff02, 16),
                ],
            );
        }

        if policy.allow_lan {
            let v4: Vec<Condition> = LAN_V4
                .iter()
                .map(|(a, p)| Condition::RemoteAddress(IpAddr::V4(*a), *p))
                .collect();
            let v6: Vec<Condition> = LAN_V6
                .iter()
                .map(|(a, p)| Condition::RemoteAddress(IpAddr::V6(*a), *p))
                .collect();
            for layer in Layer::ALL {
                b.add(
                    "permit local network",
                    layer,
                    Action::Permit,
                    WEIGHT_PERMIT_LAN,
                    base_persistent,
                    if layer.is_v6() {
                        v6.clone()
                    } else {
                        v4.clone()
                    },
                );
            }
        }

        for layer in Layer::ALL {
            b.add(
                "block all",
                layer,
                Action::Block,
                WEIGHT_BLOCK_ALL,
                base_persistent,
                Vec::new(),
            );
        }
    }

    b.filters
}

/// IPv4 address and mask in host byte order, as `FWP_V4_ADDR_AND_MASK`
/// wants them.
pub fn v4_addr_and_mask(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    (u32::from(addr) & mask, mask)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    fn find<'a>(filters: &'a [Filter], name: &str, layer: Layer) -> &'a Filter {
        filters
            .iter()
            .find(|f| f.name.contains(name) && f.layer == layer)
            .unwrap_or_else(|| panic!("no filter {:?} at {:?} in {:#?}", name, layer, filters))
    }

    #[test]
    fn empty_policy_has_no_filters() {
        assert!(render(&FirewallPolicy::default()).is_empty());
    }

    #[test]
    fn kill_switch_filters() {
        let f = render(&kill_switch());
        for layer in Layer::ALL {
            let block = find(&f, "block all", layer);
            assert_eq!(block.action, Action::Block);
            assert_eq!(block.weight, WEIGHT_BLOCK_ALL);
            assert!(block.conditions.is_empty());
            assert!(
                !block.persistent,
                "kill switch rules must not outlive a reboot"
            );
            let lo = find(&f, "permit loopback", layer);
            assert_eq!(lo.conditions, vec![Condition::Loopback]);
            let tun = find(&f, "permit tunnel interface", layer);
            assert_eq!(
                tun.conditions,
                vec![Condition::LocalInterface("dvpn0".into())]
            );
            assert!(tun.weight > block.weight);
        }
        let ep = find(
            &f,
            "permit server endpoint 192.0.2.1:51820",
            Layer::ConnectV4,
        );
        assert_eq!(
            ep.conditions,
            vec![
                Condition::RemoteAddress("192.0.2.1".parse().unwrap(), 32),
                Condition::RemotePort(51820),
                Condition::Protocol(17),
            ]
        );
        find(&f, "permit server endpoint", Layer::RecvAcceptV4);
        assert!(!f
            .iter()
            .any(|x| x.name.contains("server endpoint") && x.layer.is_v6()));
        find(&f, "permit DHCP", Layer::ConnectV4);
        find(&f, "permit DHCPv6", Layer::ConnectV6);
        find(&f, "permit neighbour discovery", Layer::RecvAcceptV6);
        assert!(!f.iter().any(|x| x.name.contains("DNS")));
        assert!(!f.iter().any(|x| x.name.contains("local network")));
    }

    #[test]
    fn dns_filters_outrank_tunnel_and_lan_permits() {
        let mut p = kill_switch();
        p.block_dns = true;
        p.allow_lan = true;
        let f = render(&p);
        let allow = find(&f, "permit DNS over dvpn0", Layer::ConnectV4);
        assert_eq!(allow.weight, WEIGHT_PERMIT_HIGH);
        assert_eq!(
            allow.conditions,
            vec![
                Condition::LocalInterface("dvpn0".into()),
                Condition::RemoteAddress("10.200.200.1".parse().unwrap(), 32),
                Condition::RemotePort(53),
                Condition::Protocol(17),
                Condition::Protocol(6),
            ]
        );
        // The tunnel has no IPv6 DNS server, so no IPv6 DNS permit.
        assert!(!f
            .iter()
            .any(|x| x.name.contains("permit DNS") && x.layer.is_v6()));
        let block = find(&f, "block DNS", Layer::ConnectV6);
        assert_eq!(block.action, Action::Block);
        let tun = find(&f, "permit tunnel interface", Layer::ConnectV4);
        let lan = find(&f, "permit local network", Layer::ConnectV4);
        let ep = find(&f, "permit server endpoint", Layer::ConnectV4);
        assert!(allow.weight > block.weight);
        assert!(
            ep.weight > block.weight,
            "an endpoint on port 53 must still work"
        );
        assert!(block.weight > tun.weight && block.weight > lan.weight);
        assert_eq!(lan.conditions.len(), LAN_V4.len());
        assert_eq!(
            find(&f, "permit local network", Layer::RecvAcceptV6)
                .conditions
                .len(),
            3
        );
    }

    #[test]
    fn dns_only_has_no_block_all() {
        let mut p = kill_switch();
        p.block_all = false;
        p.block_dns = true;
        let f = render(&p);
        assert!(f.iter().any(|x| x.name.contains("block DNS")));
        assert!(!f.iter().any(|x| x.name.contains("block all")));
        assert!(!f.iter().any(|x| x.name.contains("tunnel interface")));
    }

    #[test]
    fn lockdown_base_filters_are_persistent_tunnel_permits_are_not() {
        let mut p = kill_switch();
        p.persistent = true;
        p.block_dns = true;
        let f = render(&p);
        for x in &f {
            let base = [
                "block all",
                "loopback",
                "DHCP",
                "neighbour",
                "local network",
            ]
            .iter()
            .any(|n| x.name.contains(n));
            assert_eq!(x.persistent, base, "{}", x.name);
        }
        // Lockdown with no tunnel connected: block all + base exceptions only.
        let idle = render(&FirewallPolicy {
            block_all: true,
            persistent: true,
            ..Default::default()
        });
        assert!(idle.iter().all(|x| x.persistent));
        assert!(!idle.iter().any(|x| x.name.contains("tunnel interface")));
        assert_eq!(
            idle.iter().filter(|x| x.name.contains("block all")).count(),
            4
        );
    }

    #[test]
    fn multiple_tunnels_share_one_interface_permit() {
        let mut p = kill_switch();
        p.tunnels.push(tunnel("dvpn1"));
        let f = render(&p);
        let tun = find(&f, "permit tunnel interface", Layer::RecvAcceptV4);
        assert_eq!(
            tun.conditions,
            vec![
                Condition::LocalInterface("dvpn0".into()),
                Condition::LocalInterface("dvpn1".into())
            ]
        );
    }

    #[test]
    fn v4_masks() {
        assert_eq!(
            v4_addr_and_mask(Ipv4Addr::new(10, 1, 2, 3), 8),
            (0x0a00_0000, 0xff00_0000)
        );
        assert_eq!(
            v4_addr_and_mask(Ipv4Addr::new(192, 0, 2, 1), 32),
            (0xc000_0201, 0xffff_ffff)
        );
        assert_eq!(v4_addr_and_mask(Ipv4Addr::new(1, 2, 3, 4), 0), (0, 0));
    }
}

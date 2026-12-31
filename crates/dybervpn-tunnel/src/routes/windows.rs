//! Windows: IP Helper (`CreateIpForwardEntry2`, `DeleteIpForwardEntry2`,
//! `GetBestRoute2`). Routes are added to the active store only, so none of
//! them survives a reboot.

use super::{host_len, Cidr, NextHop, RouteOps, BYPASS_METRIC};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_HOST_UNREACHABLE, ERROR_NETWORK_UNREACHABLE, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetBestRoute2, GetIpForwardEntry2, GetIpForwardTable2, InitializeIpForwardEntry,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
};

#[derive(Default)]
pub struct WindowsOps {
    /// Interface alias -> LUID.
    luids: HashMap<String, u64>,
}

fn err(op: &str, code: WIN32_ERROR) -> String {
    format!(
        "{} failed: {}",
        op,
        std::io::Error::from_raw_os_error(code as i32)
    )
}

pub(crate) fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            }
        }
        IpAddr::V6(v6) => {
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: Default::default(),
            }
        }
    }
    sa
}

pub(crate) fn ip_of(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family field is shared by all variants and says which
    // one is valid.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn unspecified(like: IpAddr) -> IpAddr {
    if like.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    }
}

fn luid_of(row: &MIB_IPFORWARD_ROW2) -> u64 {
    // SAFETY: every bit pattern is a valid u64.
    unsafe { row.InterfaceLuid.Value }
}

/// `IF_TYPE_SOFTWARE_LOOPBACK`, in the top 16 bits of a LUID.
const IF_TYPE_SOFTWARE_LOOPBACK: u64 = 24;

/// The route uses the loopback interface (the destination is local). The
/// row's `Loopback` member is not that: it defaults to true.
fn on_loopback(row: &MIB_IPFORWARD_ROW2) -> bool {
    luid_of(row) >> 48 == IF_TYPE_SOFTWARE_LOOPBACK
}

/// A route row: `dst` on interface `luid`, through `gateway` (on-link if
/// `None`).
pub(crate) fn route_row(
    luid: u64,
    dst: Cidr,
    gateway: Option<IpAddr>,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: fills the row with defaults (infinite lifetimes, ...); no
    // system change.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix.Prefix = sockaddr(dst.0);
    row.DestinationPrefix.PrefixLength = dst.1;
    row.NextHop = sockaddr(gateway.unwrap_or_else(|| unspecified(dst.0)));
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// The next hop a route row describes.
pub(crate) fn hop_of(row: &MIB_IPFORWARD_ROW2) -> NextHop {
    NextHop {
        gateway: ip_of(&row.NextHop).filter(|ip| !ip.is_unspecified()),
        device: luid_of(row).to_string(),
    }
}

fn best_route(dst: IpAddr) -> Result<Option<MIB_IPFORWARD_ROW2>, String> {
    let dest = sockaddr(dst);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    // SAFETY: valid pointers to initialised structs; a null LUID and index 0
    // mean "any interface".
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dest,
            0,
            &mut row,
            &mut src,
        )
    };
    match rc {
        NO_ERROR => Ok(Some(row)),
        ERROR_NOT_FOUND | ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE => Ok(None),
        code => Err(err("GetBestRoute2", code)),
    }
}

/// Of `rows`, the route to `dst` that does not use interface `exclude`:
/// longest prefix, then lowest route metric.
pub(crate) fn pick_outside(
    rows: &[MIB_IPFORWARD_ROW2],
    dst: IpAddr,
    exclude: u64,
) -> Option<&MIB_IPFORWARD_ROW2> {
    rows.iter()
        .filter(|r| luid_of(r) != exclude && !on_loopback(r))
        .filter(|r| {
            ip_of(&r.DestinationPrefix.Prefix)
                .is_some_and(|net| super::covers((net, r.DestinationPrefix.PrefixLength), dst))
        })
        .max_by(|a, b| {
            a.DestinationPrefix
                .PrefixLength
                .cmp(&b.DestinationPrefix.PrefixLength)
                .then(b.Metric.cmp(&a.Metric))
        })
}

fn route_table(ipv6: bool) -> Result<Vec<MIB_IPFORWARD_ROW2>, String> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: the table is allocated by the call and freed below.
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != NO_ERROR {
        return Err(err("GetIpForwardTable2", rc));
    }
    // SAFETY: `Table` holds `NumEntries` rows.
    let rows = unsafe {
        let n = (*table).NumEntries as usize;
        std::slice::from_raw_parts((*table).Table.as_ptr(), n).to_vec()
    };
    // SAFETY: allocated by GetIpForwardTable2.
    unsafe { FreeMibTable(table as *const _) };
    Ok(rows)
}

impl WindowsOps {
    fn tun_luid(&mut self, tun: &str) -> Result<u64, String> {
        if let Some(l) = self.luids.get(tun) {
            return Ok(*l);
        }
        let wide: Vec<u16> = tun.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: NUL-terminated UTF-16 alias, valid out pointer.
        let rc = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if rc != NO_ERROR {
            return Err(err(&format!("Looking up adapter '{}'", tun), rc));
        }
        // SAFETY: written by the call.
        let v = unsafe { luid.Value };
        self.luids.insert(tun.to_string(), v);
        Ok(v)
    }
}

fn create(row: &MIB_IPFORWARD_ROW2) -> Result<bool, String> {
    // SAFETY: a fully initialised row.
    match unsafe { CreateIpForwardEntry2(row) } {
        NO_ERROR => Ok(true),
        ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
        code => Err(err("CreateIpForwardEntry2", code)),
    }
}

fn delete(row: &MIB_IPFORWARD_ROW2) -> Result<(), String> {
    // SAFETY: a fully initialised row.
    match unsafe { DeleteIpForwardEntry2(row) } {
        NO_ERROR | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => Err(err("DeleteIpForwardEntry2", code)),
    }
}

fn device_luid(hop: &NextHop) -> Result<u64, String> {
    hop.device
        .parse()
        .map_err(|_| format!("bad interface LUID '{}'", hop.device))
}

impl RouteOps for WindowsOps {
    fn add_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<bool, String> {
        let luid = self.tun_luid(tun)?;
        create(&route_row(luid, cidr, None, 0))
    }

    fn del_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<(), String> {
        let luid = match self.tun_luid(tun) {
            Ok(l) => l,
            // The adapter is gone, and its routes with it.
            Err(_) => return Ok(()),
        };
        delete(&route_row(luid, cidr, None, 0))
    }

    fn underlying_hop(&mut self, dst: IpAddr, tun: &str) -> Result<Option<NextHop>, String> {
        let tun_luid = self.tun_luid(tun)?;
        let Some(best) = best_route(dst)? else {
            return Ok(None);
        };
        if on_loopback(&best) {
            return Ok(None);
        }
        if luid_of(&best) != tun_luid {
            return Ok(Some(hop_of(&best)));
        }
        let rows = route_table(dst.is_ipv6())?;
        Ok(pick_outside(&rows, dst, tun_luid).map(hop_of))
    }

    fn uses_tunnel(&mut self, dst: IpAddr, tun: &str) -> Result<bool, String> {
        let tun_luid = self.tun_luid(tun)?;
        Ok(best_route(dst)?.is_some_and(|r| luid_of(&r) == tun_luid))
    }

    fn add_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<bool, String> {
        let row = route_row(
            device_luid(hop)?,
            (dst, host_len(dst)),
            hop.gateway,
            BYPASS_METRIC,
        );
        create(&row)
    }

    fn del_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<(), String> {
        let mut row = route_row(
            device_luid(hop)?,
            (dst, host_len(dst)),
            hop.gateway,
            BYPASS_METRIC,
        );
        // Read the route back; remove it only if it carries our metric.
        // SAFETY: the key fields (LUID, prefix, next hop) are set.
        match unsafe { GetIpForwardEntry2(&mut row) } {
            NO_ERROR => {}
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => return Ok(()),
            code => return Err(err("GetIpForwardEntry2", code)),
        }
        if row.Metric != BYPASS_METRIC {
            return Ok(());
        }
        delete(&row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn sockaddr_round_trip() {
        for a in ["203.0.113.5", "0.0.0.0", "2001:db8::5", "::"] {
            assert_eq!(ip_of(&sockaddr(ip(a))), Some(ip(a)));
        }
    }

    #[test]
    fn rows_for_tunnel_and_bypass_routes() {
        let r = route_row(77, (ip("128.0.0.0"), 1), None, 0);
        assert_eq!(luid_of(&r), 77);
        assert_eq!(ip_of(&r.DestinationPrefix.Prefix), Some(ip("128.0.0.0")));
        assert_eq!(r.DestinationPrefix.PrefixLength, 1);
        assert_eq!(ip_of(&r.NextHop), Some(ip("0.0.0.0")), "on-link");
        assert_eq!(r.Protocol, MIB_IPPROTO_NETMGMT);
        assert_eq!(r.ValidLifetime, u32::MAX, "no expiry");

        let b = route_row(
            9,
            (ip("203.0.113.5"), 32),
            Some(ip("192.168.1.1")),
            BYPASS_METRIC,
        );
        assert_eq!(b.Metric, BYPASS_METRIC);
        assert_eq!(
            hop_of(&b),
            NextHop {
                gateway: Some(ip("192.168.1.1")),
                device: "9".into()
            }
        );
        let v6 = route_row(9, (ip("8000::"), 1), None, 0);
        assert_eq!(ip_of(&v6.NextHop), Some(ip("::")));
    }

    #[test]
    fn picks_the_route_outside_the_tunnel() {
        let tun = 77;
        let rows = vec![
            route_row(tun, (ip("128.0.0.0"), 1), None, 0),
            route_row(5, (ip("0.0.0.0"), 0), Some(ip("192.168.1.1")), 25),
            route_row(6, (ip("0.0.0.0"), 0), Some(ip("10.0.0.1")), 10),
            route_row(5, (ip("192.168.1.0"), 24), None, 256),
        ];
        let best = pick_outside(&rows, ip("203.0.113.5"), tun).unwrap();
        assert_eq!(hop_of(best).gateway, Some(ip("10.0.0.1")), "lowest metric");
        let lan = pick_outside(&rows, ip("192.168.1.7"), tun).unwrap();
        assert_eq!(hop_of(lan).device, "5", "longest prefix");
        assert!(pick_outside(&rows[..1], ip("203.0.113.5"), tun).is_none());
        let lo = route_row(24 << 48, (ip("0.0.0.0"), 0), None, 0);
        assert!(pick_outside(&[lo], ip("203.0.113.5"), tun).is_none());
    }
}

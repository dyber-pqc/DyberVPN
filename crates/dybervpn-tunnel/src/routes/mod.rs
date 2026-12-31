//! Kernel routes for the peers' allowed IPs, on Linux, Windows and macOS.
//!
//! [`RouteTable`] keeps the routes in line with the active peers:
//!
//! - every allowed-IP range gets a route through the tunnel; a default route
//!   (`0.0.0.0/0`, `::/0`) becomes its two halves (`0.0.0.0/1` +
//!   `128.0.0.0/1`, `::/1` + `8000::/1`), which win over the existing default
//!   route by prefix length without replacing it;
//! - every peer endpoint that one of those routes would capture gets a host
//!   route through the next hop it had before (the *bypass*), so the
//!   encrypted UDP does not loop into the tunnel. The bypass goes in before
//!   the routes that cover the endpoint; while it cannot be set up (no route
//!   to the endpoint yet), those routes are held back and retried;
//! - when an endpoint changes (roaming), its bypass is moved; bypass routes
//!   that disappear (the uplink went down) are put back;
//! - only routes this table added are ever removed, on peer removal and when
//!   the table is dropped (clean shutdown).
//!
//! Bypass routes are tagged (Linux: `proto 86`; Windows: route metric
//! [`BYPASS_METRIC`]; macOS: the `RTF_PROTO2` flag) and recorded per process
//! ([`state`]). Routes through the tunnel go away with the tunnel interface;
//! bypass routes do not, so the ones a crashed (killed) run left behind are
//! removed at the next start and by `dybervpn down` ([`sweep_stale`]): only
//! routes recorded by a process that is gone, and only if they still carry
//! the tag.
//!
//! Planning, command lines and output parsing are plain functions, unit-tested
//! as data on every platform; only the small `*Ops` backends touch the system.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub mod cmd;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod state;
#[cfg(windows)]
mod windows;

/// An address prefix: network address and prefix length.
pub type Cidr = (IpAddr, u8);

/// rtnetlink protocol number that tags DyberVPN routes on Linux
/// (`ip route ... proto 86`).
pub const LINUX_ROUTE_PROTO: u8 = 86;

/// Route metric that tags DyberVPN bypass routes on Windows. Host routes win
/// by prefix length, so the unusual value costs nothing.
pub const BYPASS_METRIC: u32 = 17494;

/// How often an unforced [`RouteTable::sync`] looks at the peers again
/// (endpoint roaming).
pub const CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// How often the bypass routes are checked to still be in place.
pub const VERIFY_INTERVAL: Duration = Duration::from_secs(5);

/// How a destination is reached outside the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NextHop {
    /// Gateway, or `None` when the destination is on-link.
    pub gateway: Option<IpAddr>,
    /// Interface: its name on Linux and macOS, its LUID (decimal) on
    /// Windows.
    pub device: String,
}

/// Mask the host bits of a prefix; `None` if the length is out of range.
pub fn normalize((ip, len): Cidr) -> Option<Cidr> {
    match ip {
        IpAddr::V4(v4) if len <= 32 => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            Some((IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)), len))
        }
        IpAddr::V6(v6) if len <= 128 => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            Some((IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)), len))
        }
        _ => None,
    }
}

/// `route` contains `ip`.
pub fn covers((net, len): Cidr, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
            normalize((ip, len)) == normalize((net, len))
        }
        _ => false,
    }
}

/// The two halves that replace a default route.
pub fn split_default(ip: IpAddr) -> [Cidr; 2] {
    match ip {
        IpAddr::V4(_) => [
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
            (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
        ],
        IpAddr::V6(_) => [
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
            (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
        ],
    }
}

/// Routes to install through the tunnel for these allowed-IP ranges: host
/// bits masked, duplicates removed, default routes split in two halves.
pub fn tunnel_routes(allowed: impl IntoIterator<Item = Cidr>) -> BTreeSet<Cidr> {
    let mut out = BTreeSet::new();
    for c in allowed.into_iter().filter_map(normalize) {
        if c.1 == 0 {
            out.extend(split_default(c.0));
        } else {
            out.insert(c);
        }
    }
    out
}

/// Endpoints that one of `routes` would send into the tunnel, and so need a
/// bypass host route.
pub fn bypass_needed(
    endpoints: impl IntoIterator<Item = IpAddr>,
    routes: &BTreeSet<Cidr>,
) -> BTreeSet<IpAddr> {
    // Routes are normalized, so a lookup per prefix length is enough (a
    // server can have thousands of peers).
    let lens: BTreeSet<(bool, u8)> = routes.iter().map(|r| (r.0.is_ipv4(), r.1)).collect();
    endpoints
        .into_iter()
        .map(canonical)
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
        .filter(|ip| {
            lens.iter()
                .filter(|(v4, _)| *v4 == ip.is_ipv4())
                .any(|(_, len)| normalize((*ip, *len)).is_some_and(|c| routes.contains(&c)))
        })
        .collect()
}

/// IPv4-mapped IPv6 addresses (from a dual-stack socket) as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Host prefix length of an address family.
pub fn host_len(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

/// What a backend does to the system. `tun` is the tunnel interface name.
pub trait RouteOps: Send {
    /// Add a route to `cidr` through the tunnel. `Ok(true)`: added by this
    /// call; `Ok(false)`: it already existed, so it is not ours.
    fn add_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<bool, String>;
    /// Remove a route through the tunnel; also `Ok` when it is already gone.
    fn del_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<(), String>;
    /// How `dst` is reached outside the tunnel: the route the system picks,
    /// or, if that goes through the tunnel, the best default route that does
    /// not. `Ok(None)`: no such route (or `dst` is local).
    fn underlying_hop(&mut self, dst: IpAddr, tun: &str) -> Result<Option<NextHop>, String>;
    /// The route the system picks for `dst` goes through the tunnel.
    fn uses_tunnel(&mut self, dst: IpAddr, tun: &str) -> Result<bool, String>;
    /// Add a tagged host route to `dst`. `Ok(false)`: a route to `dst`
    /// already existed (not ours).
    fn add_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<bool, String>;
    /// Remove the host route to `dst` via `hop`, only if it carries the
    /// DyberVPN tag; also `Ok` when there is no such route.
    fn del_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<(), String>;
}

/// The routing backend of this OS.
pub fn system_ops() -> Option<Box<dyn RouteOps>> {
    #[cfg(target_os = "linux")]
    {
        Some(Box::new(linux::LinuxOps))
    }
    #[cfg(target_os = "macos")]
    {
        Some(Box::new(macos::MacOps))
    }
    #[cfg(windows)]
    {
        Some(Box::new(windows::WindowsOps::default()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Remove the bypass routes of earlier runs that ended without cleaning
/// up (killed, crashed), on this system. Returns how many were removed.
pub fn sweep_stale() -> usize {
    match (system_ops(), state::default_dir()) {
        (Some(mut ops), Some(dir)) => {
            sweep(ops.as_mut(), &dir, std::process::id(), state::pid_alive)
        }
        _ => 0,
    }
}

fn sweep(ops: &mut dyn RouteOps, dir: &Path, own_pid: u32, alive: fn(u32) -> bool) -> usize {
    let mut removed = 0;
    for st in state::stale(dir, own_pid, &crate::firewall::boot_id(), alive) {
        let mut left = Vec::new();
        for b in st.bypass.iter() {
            match ops.del_bypass(b.dst, &b.hop) {
                Ok(()) => {
                    removed += 1;
                    tracing::info!(
                        "Removed bypass route to {} left by an earlier run (pid {})",
                        b.dst,
                        st.pid
                    );
                }
                Err(e) => {
                    tracing::warn!("Could not remove stale bypass route to {}: {}", b.dst, e);
                    left.push(b.clone());
                }
            }
        }
        let rest = state::RouteState {
            bypass: left,
            ..st.clone()
        };
        if let Err(e) = state::save(dir, &rest) {
            tracing::debug!("Updating route state of pid {}: {}", st.pid, e);
        }
    }
    removed
}

/// The routes one tunnel added, kept in line with its peers.
pub struct RouteTable {
    ops: Option<Box<dyn RouteOps>>,
    /// Use [`system_ops`] on the first sync (not in tests).
    system: bool,
    /// Where the bypass routes are recorded (see [`state`]).
    state_dir: Option<PathBuf>,
    boot: String,
    tun: Option<String>,
    /// Routes through the tunnel that this table added.
    tunnel: BTreeSet<Cidr>,
    /// Bypass host routes that this table added.
    bypass: BTreeMap<IpAddr, NextHop>,
    /// Endpoints whose bypass exists but is not ours (it was there before).
    foreign: BTreeSet<IpAddr>,
    /// Endpoints without a bypass yet (logged once, retried every check).
    unresolved: BTreeSet<IpAddr>,
    /// Tunnel routes the system refused (e.g. `::/1` without IPv6 on the
    /// interface); retried after the next peer change, not every check.
    refused: BTreeSet<Cidr>,
    /// Stale bypass routes of an earlier run are removed on the first sync.
    swept: bool,
    last_check: Option<Instant>,
    last_verify: Option<Instant>,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for RouteTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteTable")
            .field("tun", &self.tun)
            .field("tunnel", &self.tunnel)
            .field("bypass", &self.bypass)
            .finish()
    }
}

impl RouteTable {
    /// A table that uses the system's routing backend once it is synced
    /// with a tunnel interface.
    pub fn new() -> Self {
        Self::build(None, true, state::default_dir())
    }

    /// A table driving `ops`, recording its bypass routes in `state_dir`
    /// (tests).
    pub fn with_ops(ops: Box<dyn RouteOps>, state_dir: Option<PathBuf>) -> Self {
        Self::build(Some(ops), false, state_dir)
    }

    fn build(ops: Option<Box<dyn RouteOps>>, system: bool, state_dir: Option<PathBuf>) -> Self {
        Self {
            ops,
            system,
            state_dir,
            boot: String::new(),
            tun: None,
            tunnel: BTreeSet::new(),
            bypass: BTreeMap::new(),
            foreign: BTreeSet::new(),
            unresolved: BTreeSet::new(),
            refused: BTreeSet::new(),
            swept: false,
            last_check: None,
            last_verify: None,
        }
    }

    /// Routes through the tunnel this table added.
    pub fn tunnel_routes(&self) -> &BTreeSet<Cidr> {
        &self.tunnel
    }

    /// Bypass host routes this table added.
    pub fn bypass_routes(&self) -> &BTreeMap<IpAddr, NextHop> {
        &self.bypass
    }

    /// An unforced [`sync`](Self::sync) would do something now.
    pub fn due(&self) -> bool {
        self.last_check
            .is_none_or(|t| t.elapsed() >= CHECK_INTERVAL)
    }

    /// Bring the routes in line with `allowed` (the allowed-IP ranges that
    /// need a route) and the peers' current `endpoints`.
    ///
    /// `force`: after a peer change. Otherwise (the periodic call) it runs
    /// at most every [`CHECK_INTERVAL`], to follow roaming endpoints.
    pub fn sync(
        &mut self,
        tun: &str,
        allowed: impl IntoIterator<Item = Cidr>,
        endpoints: impl IntoIterator<Item = IpAddr>,
        force: bool,
    ) {
        let now = Instant::now();
        if !force
            && self
                .last_check
                .is_some_and(|t| now.duration_since(t) < CHECK_INTERVAL)
        {
            return;
        }
        self.last_check = Some(now);
        if self.ops.is_none() && self.system {
            self.ops = system_ops();
        }
        if self.ops.is_none() {
            return;
        }
        if self.tun.as_deref() != Some(tun) {
            self.clear();
            self.tun = Some(tun.to_string());
            self.swept = false;
        }

        let desired = tunnel_routes(allowed);
        let wanted = bypass_needed(endpoints, &desired);
        if force {
            self.refused.clear();
        }
        let verify = force
            || self
                .last_verify
                .is_none_or(|t| now.duration_since(t) >= VERIFY_INTERVAL);
        if verify {
            self.last_verify = Some(now);
        }
        let Some(ops) = self.ops.as_mut() else {
            return;
        };

        // Bypass routes that crashed earlier runs left behind.
        if !self.swept {
            self.swept = true;
            self.boot = crate::firewall::boot_id();
            if let Some(dir) = self.state_dir.as_deref() {
                sweep(ops.as_mut(), dir, std::process::id(), state::pid_alive);
            }
        }
        let before = self.bypass.clone();

        // 1. Routes through the tunnel that are no longer needed.
        let stale: Vec<Cidr> = self.tunnel.difference(&desired).copied().collect();
        for c in stale {
            match ops.del_tunnel(tun, c) {
                Ok(()) => {
                    tracing::info!("Route removed: {}/{} via {}", c.0, c.1, tun);
                    self.tunnel.remove(&c);
                }
                Err(e) => tracing::warn!("Failed to remove route {}/{}: {}", c.0, c.1, e),
            }
        }

        // 2. Bypass routes of endpoints that moved or went away.
        self.foreign.retain(|ip| wanted.contains(ip));
        let gone: Vec<(IpAddr, NextHop)> = self
            .bypass
            .iter()
            .filter(|(ip, _)| !wanted.contains(ip))
            .map(|(ip, hop)| (*ip, hop.clone()))
            .collect();
        for (ip, hop) in gone {
            match ops.del_bypass(ip, &hop) {
                Ok(()) => {
                    tracing::info!("Bypass route removed: {}", ip);
                    self.bypass.remove(&ip);
                }
                Err(e) => tracing::warn!("Failed to remove bypass route to {}: {}", ip, e),
            }
        }

        // 3. Bypass routes that vanished (the uplink went down, ...).
        if verify {
            let ours: Vec<IpAddr> = self
                .bypass
                .keys()
                .chain(self.foreign.iter())
                .copied()
                .collect();
            for ip in ours {
                if let Ok(true) = ops.uses_tunnel(ip, tun) {
                    tracing::warn!("Bypass route to {} is gone; setting it up again", ip);
                    if let Some(hop) = self.bypass.remove(&ip) {
                        let _ = ops.del_bypass(ip, &hop);
                    }
                    self.foreign.remove(&ip);
                }
            }
        }

        // 4. Missing bypass routes, before the routes that cover them.
        let mut unresolved = BTreeSet::new();
        for ip in wanted.iter().copied() {
            if self.bypass.contains_key(&ip) || self.foreign.contains(&ip) {
                continue;
            }
            let first = !self.unresolved.contains(&ip);
            let problem = match ops.underlying_hop(ip, tun) {
                Ok(Some(hop)) => match ops.add_bypass(ip, &hop) {
                    Ok(true) => {
                        tracing::info!(
                            "Bypass route added: {} via {} on {}",
                            ip,
                            hop.gateway
                                .map(|g| g.to_string())
                                .unwrap_or_else(|| "link".into()),
                            hop.device
                        );
                        self.bypass.insert(ip, hop);
                        None
                    }
                    Ok(false) => {
                        tracing::info!("A host route to {} already exists; using it", ip);
                        self.foreign.insert(ip);
                        None
                    }
                    Err(e) => Some(format!("cannot add a bypass route to {}: {}", ip, e)),
                },
                Ok(None) => Some(format!("no route to endpoint {} outside the tunnel", ip)),
                Err(e) => Some(format!("cannot look up the route to {}: {}", ip, e)),
            };
            if let Some(p) = problem {
                if first {
                    tracing::warn!(
                        "Routes: {}; routes that cover it are held back until it can be set up",
                        p
                    );
                } else {
                    tracing::debug!("Routes: {}", p);
                }
                unresolved.insert(ip);
            } else if !first {
                tracing::info!("Endpoint {} is reachable outside the tunnel again", ip);
            }
        }
        self.unresolved = unresolved;

        // 5. Missing routes through the tunnel, except those that would
        //    capture an endpoint without a bypass.
        let missing: Vec<Cidr> = desired.difference(&self.tunnel).copied().collect();
        for c in missing {
            if self.refused.contains(&c) || self.unresolved.iter().any(|ip| covers(c, *ip)) {
                continue;
            }
            match ops.add_tunnel(tun, c) {
                Ok(true) => {
                    tracing::info!("Route added: {}/{} via {}", c.0, c.1, tun);
                    self.tunnel.insert(c);
                }
                Ok(false) => {
                    tracing::info!(
                        "Route {}/{} already exists; leaving it (not ours)",
                        c.0,
                        c.1
                    );
                    self.refused.insert(c);
                }
                Err(e) => {
                    tracing::warn!("Failed to add route {}/{}: {}", c.0, c.1, e);
                    self.refused.insert(c);
                }
            }
        }
        if self.bypass != before {
            self.save_state();
        }
    }

    fn save_state(&self) {
        let (Some(dir), Some(tun)) = (self.state_dir.as_deref(), self.tun.as_deref()) else {
            return;
        };
        let st = state::RouteState {
            pid: std::process::id(),
            boot: self.boot.clone(),
            tun: tun.to_string(),
            bypass: self
                .bypass
                .iter()
                .map(|(dst, hop)| state::Bypass {
                    dst: *dst,
                    hop: hop.clone(),
                })
                .collect(),
        };
        if let Err(e) = state::save(dir, &st) {
            tracing::warn!(
                "Could not record the bypass routes in {}: {} (if this process is killed, \
                 remove them by hand)",
                dir.display(),
                e
            );
        }
    }

    /// Remove every route this table added: routes through the tunnel first,
    /// then the bypass routes.
    pub fn clear(&mut self) {
        let (Some(ops), Some(tun)) = (self.ops.as_mut(), self.tun.as_deref()) else {
            return;
        };
        for c in std::mem::take(&mut self.tunnel) {
            if let Err(e) = ops.del_tunnel(tun, c) {
                tracing::debug!("Removing route {}/{}: {}", c.0, c.1, e);
            }
        }
        let mut left = BTreeMap::new();
        for (ip, hop) in std::mem::take(&mut self.bypass) {
            match ops.del_bypass(ip, &hop) {
                Ok(()) => tracing::info!("Bypass route removed: {}", ip),
                Err(e) => {
                    tracing::warn!("Failed to remove bypass route to {}: {}", ip, e);
                    left.insert(ip, hop);
                }
            }
        }
        self.foreign.clear();
        self.unresolved.clear();
        self.refused.clear();
        // What could not be removed stays recorded for a later sweep.
        self.bypass = left;
        self.save_state();
        self.bypass.clear();
    }
}

impl Drop for RouteTable {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn c(s: &str) -> Cidr {
        let (a, l) = s.split_once('/').unwrap();
        (a.parse().unwrap(), l.parse().unwrap())
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_routes_are_split() {
        let r = tunnel_routes([c("0.0.0.0/0"), c("::/0")]);
        assert_eq!(
            r,
            BTreeSet::from([c("0.0.0.0/1"), c("128.0.0.0/1"), c("::/1"), c("8000::/1")])
        );
    }

    #[test]
    fn routes_are_normalized_and_deduplicated() {
        let r = tunnel_routes([
            c("10.1.2.3/8"),
            c("10.0.0.0/8"),
            c("192.168.1.7/32"),
            c("2001:db8::1/32"),
            c("10.0.0.0/33"),
        ]);
        assert_eq!(
            r,
            BTreeSet::from([c("10.0.0.0/8"), c("192.168.1.7/32"), c("2001:db8::/32")])
        );
    }

    #[test]
    fn bypass_only_for_captured_endpoints() {
        let full = tunnel_routes([c("0.0.0.0/0")]);
        assert_eq!(
            bypass_needed([ip("203.0.113.5"), ip("2001:db8::5")], &full),
            BTreeSet::from([ip("203.0.113.5")]),
            "an IPv4 full tunnel does not capture an IPv6 endpoint"
        );
        let split = tunnel_routes([c("10.0.0.0/8")]);
        assert!(bypass_needed([ip("203.0.113.5")], &split).is_empty());
        assert_eq!(
            bypass_needed([ip("10.9.9.9")], &split),
            BTreeSet::from([ip("10.9.9.9")]),
            "an endpoint inside a routed range needs a bypass too"
        );
        let both = tunnel_routes([c("0.0.0.0/0"), c("::/0")]);
        assert_eq!(
            bypass_needed(
                [
                    ip("::ffff:203.0.113.5"),
                    ip("2001:db8::5"),
                    ip("127.0.0.1"),
                    ip("0.0.0.0")
                ],
                &both
            ),
            BTreeSet::from([ip("203.0.113.5"), ip("2001:db8::5")])
        );
    }

    #[test]
    fn covers_checks_family_and_prefix() {
        assert!(covers(c("128.0.0.0/1"), ip("203.0.113.5")));
        assert!(!covers(c("0.0.0.0/1"), ip("203.0.113.5")));
        assert!(!covers(c("::/1"), ip("10.0.0.1")));
        assert!(covers(c("8000::/1"), ip("fe80::1")));
    }

    // ── RouteTable against a fake system ────────────────────────────────

    #[derive(Default)]
    struct World {
        /// Routes through the tunnel.
        tunnel: BTreeSet<Cidr>,
        /// Host routes outside the tunnel: dst -> (hop, tagged).
        host: BTreeMap<IpAddr, (NextHop, bool)>,
        /// Default next hop outside the tunnel.
        default_hop: Option<NextHop>,
        /// Tunnel routes the system refuses.
        refuse: BTreeSet<Cidr>,
        log: Vec<String>,
    }

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<World>>);

    impl RouteOps for Fake {
        fn add_tunnel(&mut self, _tun: &str, cidr: Cidr) -> Result<bool, String> {
            let mut w = self.0.lock().unwrap();
            w.log.push(format!("add {}/{}", cidr.0, cidr.1));
            if w.refuse.contains(&cidr) {
                return Err("Permission denied".into());
            }
            Ok(w.tunnel.insert(cidr))
        }
        fn del_tunnel(&mut self, _tun: &str, cidr: Cidr) -> Result<(), String> {
            let mut w = self.0.lock().unwrap();
            w.log.push(format!("del {}/{}", cidr.0, cidr.1));
            w.tunnel.remove(&cidr);
            Ok(())
        }
        fn underlying_hop(&mut self, dst: IpAddr, _tun: &str) -> Result<Option<NextHop>, String> {
            let w = self.0.lock().unwrap();
            if let Some((hop, _)) = w.host.get(&dst) {
                return Ok(Some(hop.clone()));
            }
            Ok(w.default_hop.clone())
        }
        fn uses_tunnel(&mut self, dst: IpAddr, _tun: &str) -> Result<bool, String> {
            let w = self.0.lock().unwrap();
            Ok(!w.host.contains_key(&dst) && w.tunnel.iter().any(|r| covers(*r, dst)))
        }
        fn add_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<bool, String> {
            let mut w = self.0.lock().unwrap();
            w.log.push(format!("bypass {}", dst));
            if w.host.contains_key(&dst) {
                return Ok(false);
            }
            w.host.insert(dst, (hop.clone(), true));
            Ok(true)
        }
        fn del_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<(), String> {
            let mut w = self.0.lock().unwrap();
            w.log.push(format!("unbypass {}", dst));
            if w.host
                .get(&dst)
                .is_some_and(|(h, tagged)| h == hop && *tagged)
            {
                w.host.remove(&dst);
            }
            Ok(())
        }
    }

    fn hop(gw: &str, dev: &str) -> NextHop {
        NextHop {
            gateway: Some(ip(gw)),
            device: dev.into(),
        }
    }

    fn world() -> (Fake, RouteTable) {
        let fake = Fake::default();
        fake.0.lock().unwrap().default_hop = Some(hop("192.168.1.1", "eth0"));
        let table = RouteTable::with_ops(Box::new(fake.clone()), None);
        (fake, table)
    }

    #[test]
    fn full_tunnel_adds_bypass_before_split_routes() {
        let (fake, mut t) = world();
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        let w = fake.0.lock().unwrap();
        assert_eq!(
            w.log,
            ["bypass 203.0.113.5", "add 0.0.0.0/1", "add 128.0.0.0/1"]
        );
        assert_eq!(w.host[&ip("203.0.113.5")].0, hop("192.168.1.1", "eth0"));
        drop(w);
        assert_eq!(t.bypass_routes().len(), 1);
        assert_eq!(t.tunnel_routes().len(), 2);
    }

    #[test]
    fn clean_shutdown_removes_only_our_routes() {
        let (fake, mut t) = world();
        // A route that was there before: not ours.
        fake.0.lock().unwrap().tunnel.insert(c("10.0.0.0/8"));
        t.sync(
            "tun0",
            [c("0.0.0.0/0"), c("10.0.0.0/8")],
            [ip("203.0.113.5")],
            true,
        );
        drop(t);
        let w = fake.0.lock().unwrap();
        assert_eq!(w.tunnel, BTreeSet::from([c("10.0.0.0/8")]));
        assert!(w.host.is_empty());
        // Split routes go before the bypass on the way out.
        let order: Vec<&str> = w.log.iter().map(String::as_str).collect();
        let first_unbypass = order
            .iter()
            .position(|l| l.starts_with("unbypass"))
            .unwrap();
        let last_del = order.iter().rposition(|l| l.starts_with("del")).unwrap();
        assert!(last_del < first_unbypass, "{order:?}");
    }

    #[test]
    fn existing_bypass_is_used_but_not_removed() {
        let (fake, mut t) = world();
        fake.0
            .lock()
            .unwrap()
            .host
            .insert(ip("203.0.113.5"), (hop("10.1.1.1", "wlan0"), false));
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        assert!(t.bypass_routes().is_empty());
        assert_eq!(t.tunnel_routes().len(), 2);
        drop(t);
        assert!(fake.0.lock().unwrap().host.contains_key(&ip("203.0.113.5")));
    }

    #[test]
    fn split_routes_wait_for_the_bypass() {
        let (fake, mut t) = world();
        fake.0.lock().unwrap().default_hop = None; // offline
        t.sync(
            "tun0",
            [c("0.0.0.0/0"), c("10.0.0.0/8")],
            [ip("203.0.113.5")],
            true,
        );
        assert_eq!(
            t.tunnel_routes(),
            &BTreeSet::from([c("0.0.0.0/1"), c("10.0.0.0/8")]),
            "128.0.0.0/1 would capture the endpoint; 0.0.0.0/1 and 10/8 do not"
        );
        // Network comes up: the next periodic sync finishes the job.
        fake.0.lock().unwrap().default_hop = Some(hop("192.168.1.1", "eth0"));
        t.last_check = None; // skip the rate limit
        t.sync(
            "tun0",
            [c("0.0.0.0/0"), c("10.0.0.0/8")],
            [ip("203.0.113.5")],
            false,
        );
        assert_eq!(t.tunnel_routes().len(), 3);
        assert_eq!(t.bypass_routes().len(), 1);
    }

    #[test]
    fn roaming_moves_the_bypass() {
        let (fake, mut t) = world();
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        t.last_check = None; // skip the rate limit
        t.sync("tun0", [c("0.0.0.0/0")], [ip("198.51.100.7")], false);
        let w = fake.0.lock().unwrap();
        assert!(!w.host.contains_key(&ip("203.0.113.5")));
        assert_eq!(w.host[&ip("198.51.100.7")].0, hop("192.168.1.1", "eth0"));
        assert_eq!(w.tunnel.len(), 2, "the split routes stay");
    }

    #[test]
    fn unforced_sync_is_rate_limited() {
        let (fake, mut t) = world();
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        let before = fake.0.lock().unwrap().log.len();
        t.sync("tun0", [c("0.0.0.0/0")], [ip("198.51.100.7")], false);
        assert_eq!(fake.0.lock().unwrap().log.len(), before);
    }

    #[test]
    fn vanished_bypass_is_restored() {
        let (fake, mut t) = world();
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        // The uplink went down and took the host route with it.
        fake.0.lock().unwrap().host.clear();
        fake.0.lock().unwrap().default_hop = Some(hop("10.1.1.1", "wlan0"));
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        assert_eq!(
            fake.0.lock().unwrap().host[&ip("203.0.113.5")].0,
            hop("10.1.1.1", "wlan0")
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "dybervpn-rt-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn stale_record(dir: &Path, pid: u32, dst: &str, h: NextHop) {
        state::save(
            dir,
            &state::RouteState {
                pid,
                boot: crate::firewall::boot_id(),
                tun: "dvpn0".into(),
                bypass: vec![state::Bypass {
                    dst: ip(dst),
                    hop: h,
                }],
            },
        )
        .unwrap();
    }

    #[test]
    fn stale_bypass_of_a_crashed_run_is_removed() {
        let dir = temp_dir("sweep");
        let fake = Fake::default();
        {
            let mut w = fake.0.lock().unwrap();
            w.default_hop = Some(hop("192.168.1.1", "eth0"));
            // Left by a crashed run (pid 1 << 30: no such process), via the
            // old uplink; plus a user's own host route that the record
            // claims but that has no tag.
            w.host
                .insert(ip("203.0.113.5"), (hop("10.9.9.1", "old0"), true));
            w.host
                .insert(ip("198.51.100.1"), (hop("10.9.9.1", "old0"), false));
        }
        stale_record(&dir, 1 << 30, "203.0.113.5", hop("10.9.9.1", "old0"));
        stale_record(&dir, (1 << 30) + 1, "198.51.100.1", hop("10.9.9.1", "old0"));

        let mut t = RouteTable::with_ops(Box::new(fake.clone()), Some(dir.clone()));
        t.sync("tun0", [c("0.0.0.0/0")], [ip("203.0.113.5")], true);
        {
            let w = fake.0.lock().unwrap();
            assert_eq!(
                w.host[&ip("203.0.113.5")].0,
                hop("192.168.1.1", "eth0"),
                "replaced by a bypass via the current uplink"
            );
            assert!(
                w.host.contains_key(&ip("198.51.100.1")),
                "an untagged route is never removed"
            );
        }
        assert!(!dir.join(format!("{}.json", 1u32 << 30)).exists());
        // Our own record.
        let own = dir.join(format!("{}.json", std::process::id()));
        assert!(own.exists());
        drop(t);
        assert!(!own.exists(), "clean shutdown drops the record");
        assert!(!fake.0.lock().unwrap().host.contains_key(&ip("203.0.113.5")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_process_routes_are_left_alone() {
        let dir = temp_dir("live");
        let fake = Fake::default();
        fake.0
            .lock()
            .unwrap()
            .host
            .insert(ip("203.0.113.5"), (hop("192.168.1.1", "eth0"), true));
        stale_record(&dir, 4242, "203.0.113.5", hop("192.168.1.1", "eth0"));
        let mut ops = fake.clone();
        assert_eq!(sweep(&mut ops, &dir, std::process::id(), |_| true), 0);
        assert!(fake.0.lock().unwrap().host.contains_key(&ip("203.0.113.5")));
        assert_eq!(sweep(&mut ops, &dir, std::process::id(), |_| false), 1);
        assert!(fake.0.lock().unwrap().host.is_empty());
        assert!(!dir.join("4242.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refused_routes_wait_for_a_peer_change() {
        let (fake, mut t) = world();
        fake.0.lock().unwrap().refuse.insert(c("::/1"));
        let allowed = [c("0.0.0.0/0"), c("::/0")];
        t.sync("tun0", allowed, [ip("203.0.113.5")], true);
        assert_eq!(t.tunnel_routes().len(), 3, "everything but ::/1");
        let tries = |f: &Fake| {
            f.0.lock()
                .unwrap()
                .log
                .iter()
                .filter(|l| *l == "add ::/1")
                .count()
        };
        assert_eq!(tries(&fake), 1);
        t.last_check = None;
        t.sync("tun0", allowed, [ip("203.0.113.5")], false);
        assert_eq!(tries(&fake), 1, "not retried by the periodic check");
        fake.0.lock().unwrap().refuse.clear();
        t.sync("tun0", allowed, [ip("203.0.113.5")], true);
        assert_eq!(tries(&fake), 2);
        assert_eq!(t.tunnel_routes().len(), 4);
    }

    #[test]
    fn peer_removal_withdraws_its_routes() {
        let (fake, mut t) = world();
        t.sync(
            "tun0",
            [c("0.0.0.0/0"), c("172.16.0.0/12")],
            [ip("203.0.113.5")],
            true,
        );
        t.sync("tun0", [c("172.16.0.0/12")], [], true);
        let w = fake.0.lock().unwrap();
        assert_eq!(w.tunnel, BTreeSet::from([c("172.16.0.0/12")]));
        assert!(w.host.is_empty());
    }

    #[test]
    fn system_table_without_backend_does_nothing() {
        // `with_ops` is the only way tests touch routing; a plain table that
        // is never synced must not reach for the system.
        let t = RouteTable::new();
        assert!(t.ops.is_none());
        drop(t);
    }
}

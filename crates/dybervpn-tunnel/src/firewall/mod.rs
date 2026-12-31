//! Host firewall rules for the kill switch, DNS leak protection and lockdown
//! mode.
//!
//! [`FirewallPolicy`] says what to allow in platform-neutral terms. Each OS
//! has a pure renderer that turns it into data (an nftables script in
//! [`nft`], a pf anchor in [`pf`], a list of WFP filters in [`wfp`]) and
//! [`apply`] installs the rules for the OS it runs on. The renderers are
//! compiled everywhere, so the generated rules are unit-tested on every host.
//!
//! The rules are evaluated in the same order on every OS (first match wins):
//!
//! 1. loopback traffic is allowed;
//! 2. the UDP flow to each tunnel's server endpoint is allowed;
//! 3. with DNS protection ([`FirewallPolicy::block_dns`]), DNS (TCP and UDP
//!    port 53) to a tunnel's own DNS servers over that tunnel's interface is
//!    allowed and all other DNS is blocked;
//! 4. with a block ([`FirewallPolicy::block_all`]: kill switch or lockdown),
//!    traffic on the tunnel interfaces, DHCP and IPv6 neighbour discovery is
//!    allowed, local networks too if [`FirewallPolicy::allow_lan`] is set, and
//!    everything else is blocked.
//!
//! The rules only ever add restrictions: they live in DyberVPN's own nftables
//! table, pf anchor or WFP sublayer, so a block elsewhere in the host's
//! firewall still applies and removing DyberVPN's rules leaves the rest of
//! the host's firewall as it was.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub mod nft;
pub mod pf;
pub mod wfp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// Local networks allowed by [`FirewallPolicy::allow_lan`] (IPv4): the
/// RFC 1918 ranges, link-local, local multicast (mDNS and friends), SSDP and
/// broadcast.
pub const LAN_V4: [(Ipv4Addr, u8); 7] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 24),
    (Ipv4Addr::new(239, 255, 255, 250), 32),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

/// Local networks allowed by [`FirewallPolicy::allow_lan`] (IPv6):
/// link-local, unique local and link-local multicast.
pub const LAN_V6: [(Ipv6Addr, u8); 3] = [
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16),
];

/// DNS port blocked by DNS leak protection (TCP and UDP).
pub const DNS_PORT: u16 = 53;

/// Errors from installing or removing network protections.
#[derive(Debug, thiserror::Error)]
pub enum ProtectionError {
    /// The policy or its input is not acceptable.
    #[error("{0}")]
    Invalid(String),
    /// A system tool failed.
    #[error("{tool} failed: {detail}")]
    Command {
        /// Program (and subcommand) that failed.
        tool: String,
        /// Its error output, or why it could not run.
        detail: String,
    },
    /// An OS API call failed.
    #[error("{call} failed: {detail}")]
    Os {
        /// API function.
        call: String,
        /// Error code or message.
        detail: String,
    },
    /// Not available on this platform or host.
    #[error("{0}")]
    Unsupported(String),
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Traffic one tunnel needs while protections are on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelPermit {
    /// OS name of the tunnel interface (e.g. `dvpn0`, `utun5`).
    pub interface: String,
    /// Server endpoints the tunnel's encrypted UDP traffic goes to.
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
    /// DNS servers reachable over this tunnel while DNS (port 53) is
    /// otherwise blocked. Only used when [`FirewallPolicy::block_dns`] is set.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
}

/// What the host firewall should allow. An empty policy (nothing blocked)
/// means "no DyberVPN rules installed".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPolicy {
    /// Block everything that is not explicitly allowed (kill switch or
    /// lockdown).
    #[serde(default)]
    pub block_all: bool,
    /// With `block_all`, still allow traffic to and from local networks
    /// ([`LAN_V4`], [`LAN_V6`]). DNS stays blocked if `block_dns` is set.
    #[serde(default)]
    pub allow_lan: bool,
    /// Block DNS except to the tunnels' DNS servers over the tunnels.
    #[serde(default)]
    pub block_dns: bool,
    /// Make the base rules (the block itself and the loopback, DHCP,
    /// neighbour discovery and LAN exceptions) survive a reboot where the OS
    /// supports it (Windows persistent WFP filters). Used by lockdown mode.
    #[serde(default)]
    pub persistent: bool,
    /// Tunnels whose traffic is allowed.
    #[serde(default)]
    pub tunnels: Vec<TunnelPermit>,
}

impl FirewallPolicy {
    /// True if the policy blocks nothing, so no rules need to be installed.
    pub fn is_empty(&self) -> bool {
        !self.block_all && !self.block_dns
    }

    /// Check everything that ends up in generated rules: interface names are
    /// short and alphanumeric (they are interpolated into nft and pf rule
    /// text) and endpoints are real unicast addresses.
    pub fn validate(&self) -> Result<(), ProtectionError> {
        for t in &self.tunnels {
            if !is_safe_interface_name(&t.interface) {
                return Err(ProtectionError::Invalid(format!(
                    "interface name {:?} is not 1-15 characters of [A-Za-z0-9_-]",
                    t.interface
                )));
            }
            for ep in &t.endpoints {
                if ep.port() == 0 || ep.ip().is_unspecified() || ep.ip().is_multicast() {
                    return Err(ProtectionError::Invalid(format!(
                        "endpoint {} is not a unicast address and port",
                        ep
                    )));
                }
            }
            for dns in &t.dns_servers {
                if dns.is_unspecified() || dns.is_multicast() {
                    return Err(ProtectionError::Invalid(format!(
                        "DNS server {} is not a unicast address",
                        dns
                    )));
                }
            }
        }
        Ok(())
    }

    /// Distinct tunnel interface names, in policy order.
    pub fn interfaces(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for t in &self.tunnels {
            if !out.contains(&t.interface.as_str()) {
                out.push(&t.interface);
            }
        }
        out
    }

    /// All endpoints of all tunnels, deduplicated, in policy order.
    pub fn endpoints(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for t in &self.tunnels {
            for ep in &t.endpoints {
                if !out.contains(ep) {
                    out.push(*ep);
                }
            }
        }
        out
    }
}

/// True if `name` is safe to interpolate into generated firewall rules:
/// 1 to 15 characters of `[A-Za-z0-9_-]` (the rule DyberVPN interface names
/// already follow; macOS `utunN` names fit too).
pub fn is_safe_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Firewall state that has to be kept between calls to [`apply`] (by the
/// caller, e.g. in a state file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendState {
    /// macOS: the pf enable reference returned by `pfctl -E` while DyberVPN
    /// rules are installed; released with `pfctl -X` when they are removed,
    /// so pf goes back to the state the user had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pf_token: Option<String>,
}

/// Install the rules for `policy` on this host, atomically replacing any
/// DyberVPN rules already installed. An empty policy removes them.
pub fn apply(policy: &FirewallPolicy, state: &mut BackendState) -> Result<(), ProtectionError> {
    policy.validate()?;
    #[cfg(target_os = "linux")]
    {
        let _ = state;
        linux::apply(policy)
    }
    #[cfg(target_os = "macos")]
    {
        macos::apply(policy, state)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = state;
        windows::apply(policy)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = state;
        if policy.is_empty() {
            Ok(())
        } else {
            Err(ProtectionError::Unsupported(
                "the kill switch and DNS leak protection are not supported on this OS".into(),
            ))
        }
    }
}

/// Identifies the current boot of this host, so state written before a
/// reboot can be recognised (its firewall rules and tunnels are gone).
///
/// Linux: the kernel's random boot ID. macOS: `kern.boottime`. Windows: the
/// boot time derived from the uptime counter (compare with [`same_boot`],
/// which allows for clock adjustments).
pub fn boot_id() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| format!("linux:{}", s.trim()))
            .unwrap_or_else(|_| "linux:unknown".into())
    }
    #[cfg(target_os = "macos")]
    {
        // "{ sec = 1700000000, usec = 123456 } Tue Nov 14 ..."
        run_command("sysctl", &["-n", "kern.boottime"], None)
            .ok()
            .and_then(|out| {
                let rest = out.split("sec =").nth(1)?;
                let digits: String = rest
                    .trim_start()
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                (!digits.is_empty()).then(|| format!("macos:{}", digits))
            })
            .unwrap_or_else(|| "macos:unknown".into())
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        // SAFETY: no preconditions.
        let uptime_ms = unsafe { GetTickCount64() };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("windows:{}", now.saturating_sub(uptime_ms / 1000))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "unknown".into()
    }
}

/// True if two [`boot_id`] values are from the same boot. Windows boot
/// times are derived from the clock, so they match within two minutes.
pub fn same_boot(a: &str, b: &str) -> bool {
    if a.ends_with(":unknown") || b.ends_with(":unknown") {
        // Cannot tell: assume the same boot, which keeps protections on.
        return a.split(':').next() == b.split(':').next();
    }
    match (a.strip_prefix("windows:"), b.strip_prefix("windows:")) {
        (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.abs_diff(y) <= 120,
            _ => a == b,
        },
        _ => a == b,
    }
}

/// Run `program args...`, feeding `stdin` if given. Returns stdout; a
/// non-zero exit becomes [`ProtectionError::Command`] carrying stderr.
#[allow(dead_code)]
pub(crate) fn run_command(
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<String, ProtectionError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let tool = match args.first() {
        Some(a) => format!("{} {}", program, a),
        None => program.to_string(),
    };
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().map_err(|e| ProtectionError::Command {
        tool: tool.clone(),
        detail: format!("could not run {}: {}", program, e),
    })?;
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(input.as_bytes())
                .map_err(|e| ProtectionError::Command {
                    tool: tool.clone(),
                    detail: format!("could not write to {}: {}", program, e),
                })?;
        }
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let mut detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if detail.is_empty() {
            detail = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        if detail.is_empty() {
            detail = format!("exit status {}", out.status);
        }
        Err(ProtectionError::Command { tool, detail })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A client tunnel with one IPv4 endpoint and one DNS server.
    pub fn tunnel(iface: &str) -> TunnelPermit {
        TunnelPermit {
            interface: iface.to_string(),
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            dns_servers: vec!["10.200.200.1".parse().unwrap()],
        }
    }

    pub fn kill_switch() -> FirewallPolicy {
        FirewallPolicy {
            block_all: true,
            tunnels: vec![tunnel("dvpn0")],
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn empty_policy_blocks_nothing() {
        assert!(FirewallPolicy::default().is_empty());
        let mut p = FirewallPolicy {
            allow_lan: true,
            tunnels: vec![tunnel("dvpn0")],
            ..Default::default()
        };
        assert!(p.is_empty(), "permits alone do not need rules");
        p.block_dns = true;
        assert!(!p.is_empty());
    }

    #[test]
    fn validate_rejects_unsafe_interface_names() {
        for bad in [
            "",
            "dvpn0\"; flush",
            "a b",
            "eth0\n",
            "sixteen-chars-xx",
            "utun*",
        ] {
            let mut p = kill_switch();
            p.tunnels[0].interface = bad.to_string();
            assert!(p.validate().is_err(), "{:?} should be rejected", bad);
        }
        for good in ["dvpn0", "utun12", "wg_corp-1"] {
            let mut p = kill_switch();
            p.tunnels[0].interface = good.to_string();
            assert!(p.validate().is_ok(), "{:?} should be accepted", good);
        }
    }

    #[test]
    fn validate_rejects_bad_endpoints_and_dns() {
        let mut p = kill_switch();
        p.tunnels[0].endpoints = vec!["0.0.0.0:51820".parse().unwrap()];
        assert!(p.validate().is_err());
        let mut p = kill_switch();
        p.tunnels[0].endpoints = vec!["192.0.2.1:0".parse().unwrap()];
        assert!(p.validate().is_err());
        let mut p = kill_switch();
        p.tunnels[0].dns_servers = vec!["224.0.0.251".parse().unwrap()];
        assert!(p.validate().is_err());
    }

    #[test]
    fn interfaces_and_endpoints_are_deduplicated() {
        let mut p = kill_switch();
        p.tunnels.push(tunnel("dvpn0"));
        p.tunnels.push(tunnel("dvpn1"));
        assert_eq!(p.interfaces(), vec!["dvpn0", "dvpn1"]);
        assert_eq!(p.endpoints().len(), 1);
    }

    #[test]
    fn boot_ids() {
        let id = boot_id();
        assert!(!id.is_empty());
        assert!(same_boot(&id, &id));
        assert!(same_boot("linux:abc", "linux:abc"));
        assert!(!same_boot("linux:abc", "linux:abd"));
        assert!(same_boot("windows:1000", "windows:1100"));
        assert!(!same_boot("windows:1000", "windows:1500"));
        assert!(same_boot("linux:unknown", "linux:abc"));
        assert!(!same_boot("macos:1", "linux:1"));
    }

    #[test]
    fn policy_round_trips_through_json() {
        let mut p = kill_switch();
        p.block_dns = true;
        p.persistent = true;
        let json = serde_json::to_string(&p).unwrap();
        let back: FirewallPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(p, back);
        // Older/smaller state files still parse.
        let minimal: FirewallPolicy = serde_json::from_str("{\"block_all\":true}").unwrap();
        assert!(minimal.block_all && minimal.tunnels.is_empty());
    }
}

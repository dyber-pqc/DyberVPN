//! System resolver configuration for DNS leak protection.
//!
//! [`set_tunnel_dns`] points the system resolver at the tunnel's DNS servers
//! and returns a [`DnsBackup`] that [`restore_dns`] uses to put the previous
//! configuration back. The backup is serialisable so the caller can keep it
//! on disk: a tunnel that crashed can still be cleaned up by
//! `dybervpn down`, and a backup left from before a reboot can be restored.
//!
//! Configuring the resolver is only half of the protection: the firewall
//! ([`crate::firewall`]) blocks DNS to every other server, so a program that
//! ignores the system resolver still cannot leak queries.
//!
//! | OS | method |
//! |----|--------|
//! | Linux, systemd-resolved in use | per-link DNS on the tunnel (`resolvectl dns/domain ~./default-route`), reverted with `resolvectl revert` |
//! | Linux, otherwise | `/etc/resolv.conf` replaced; the previous file (or symlink) restored afterwards |
//! | macOS | `networksetup -setdnsservers` on every network service; the previous servers restored afterwards |
//! | Windows | static DNS servers on the tunnel adapter (`netsh`) |

use crate::firewall::ProtectionError;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// The default resolver configuration file on Unix.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// What `/etc/resolv.conf` was before DyberVPN replaced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolvConfOriginal {
    /// A symlink (e.g. to a file managed by NetworkManager or resolvconf).
    Symlink {
        /// Link target.
        target: String,
    },
    /// A regular file.
    File {
        /// Its contents.
        contents: String,
    },
    /// There was no file.
    Missing,
}

/// DNS servers a macOS network service had before DyberVPN changed them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDns {
    /// Network service name (as `networksetup -listallnetworkservices`
    /// prints it).
    pub service: String,
    /// Its manually set DNS servers; empty means none were set (the
    /// DHCP-provided servers were in use).
    pub servers: Vec<String>,
}

/// How to undo [`set_tunnel_dns`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum DnsBackup {
    /// systemd-resolved per-link settings on the tunnel interface.
    Resolved {
        /// Tunnel interface.
        interface: String,
    },
    /// `/etc/resolv.conf` was replaced.
    ResolvConf {
        /// What was there before.
        original: ResolvConfOriginal,
    },
    /// macOS network services were given the tunnel's DNS servers.
    NetworkSetup {
        /// Their previous DNS servers.
        services: Vec<ServiceDns>,
    },
    /// Windows: static DNS servers on the tunnel adapter.
    Netsh {
        /// Tunnel adapter.
        interface: String,
    },
}

impl DnsBackup {
    /// True if the change is system-wide (not tied to the tunnel interface),
    /// so only one tunnel at a time can own it.
    pub fn is_global(&self) -> bool {
        matches!(
            self,
            DnsBackup::ResolvConf { .. } | DnsBackup::NetworkSetup { .. }
        )
    }
}

/// Point the system resolver at `servers` for the tunnel `interface`.
///
/// `inherited` is the backup of an earlier call for the same tunnel that was
/// never undone (the daemon crashed). A system-wide backup is reused rather
/// than taken again, so that what is eventually restored is the
/// configuration from before DyberVPN, not the tunnel's.
pub fn set_tunnel_dns(
    interface: &str,
    servers: &[IpAddr],
    inherited: Option<DnsBackup>,
) -> Result<DnsBackup, ProtectionError> {
    if servers.is_empty() {
        return Err(ProtectionError::Invalid(
            "DNS leak protection needs at least one DNS server ([interface] dns)".into(),
        ));
    }
    if !crate::firewall::is_safe_interface_name(interface) {
        return Err(ProtectionError::Invalid(format!(
            "invalid interface name {:?}",
            interface
        )));
    }
    #[cfg(target_os = "linux")]
    {
        linux::set(interface, servers, inherited)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = interface;
        macos::set(servers, inherited)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = inherited;
        windows::set(interface, servers)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = inherited;
        Err(ProtectionError::Unsupported(
            "DNS leak protection is not supported on this OS".into(),
        ))
    }
}

/// Undo [`set_tunnel_dns`].
pub fn restore_dns(backup: &DnsBackup) -> Result<(), ProtectionError> {
    #[cfg(target_os = "linux")]
    {
        linux::restore(backup)
    }
    #[cfg(target_os = "macos")]
    {
        macos::restore(backup)
    }
    #[cfg(target_os = "windows")]
    {
        windows::restore(backup)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = backup;
        Ok(())
    }
}

// ─── Pure helpers (compiled everywhere, unit-tested) ────────────────────────

/// Contents DyberVPN writes to `/etc/resolv.conf`.
pub fn render_resolv_conf(servers: &[IpAddr]) -> String {
    let mut s = String::from(
        "# Written by DyberVPN while DNS leak protection is on; the previous\n\
         # file is restored when the tunnel is disconnected (dybervpn down).\n",
    );
    for srv in servers {
        s.push_str(&format!("nameserver {}\n", srv));
    }
    s
}

/// True if a resolv.conf (given its symlink target and/or contents) sends
/// queries to systemd-resolved's stub resolver.
pub fn resolv_conf_uses_resolved(link_target: Option<&str>, contents: Option<&str>) -> bool {
    if link_target.is_some_and(|t| t.contains("systemd/resolve")) {
        return true;
    }
    contents.is_some_and(|c| {
        c.lines().any(|l| {
            let mut words = l.split_whitespace();
            words.next() == Some("nameserver")
                && matches!(words.next(), Some("127.0.0.53") | Some("127.0.0.54"))
        })
    })
}

/// Arguments of the `resolvectl` calls that give `interface` the tunnel's
/// DNS servers and make it the default route for all queries.
pub fn resolvectl_commands(interface: &str, servers: &[IpAddr]) -> Vec<Vec<String>> {
    let mut dns = vec!["dns".to_string(), interface.to_string()];
    dns.extend(servers.iter().map(|s| s.to_string()));
    vec![
        dns,
        vec!["domain".into(), interface.into(), "~.".into()],
        vec!["default-route".into(), interface.into(), "yes".into()],
    ]
}

/// Network services in `networksetup -listallnetworkservices` output
/// (disabled services are listed with a leading `*`).
pub fn parse_network_services(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| !l.contains("asterisk (*)"))
        .map(|l| l.trim().trim_start_matches('*').trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// DNS servers in `networksetup -getdnsservers <service>` output (empty if
/// none are set).
pub fn parse_service_dns(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

/// Arguments of the `netsh` calls that set `servers` as the static DNS
/// servers of the adapter `interface`.
pub fn netsh_set_commands(interface: &str, servers: &[IpAddr]) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for (fam, v6) in [("ipv4", false), ("ipv6", true)] {
        let fam_servers: Vec<&IpAddr> = servers.iter().filter(|s| s.is_ipv6() == v6).collect();
        for (i, s) in fam_servers.iter().enumerate() {
            let mut c: Vec<String> = vec!["interface".into(), fam.into()];
            if i == 0 {
                c.extend([
                    "set".into(),
                    "dnsservers".into(),
                    format!("name={}", interface),
                    "source=static".into(),
                    format!("address={}", s),
                    "register=none".into(),
                    "validate=no".into(),
                ]);
            } else {
                c.extend([
                    "add".into(),
                    "dnsservers".into(),
                    format!("name={}", interface),
                    format!("address={}", s),
                    format!("index={}", i + 1),
                    "validate=no".into(),
                ]);
            }
            cmds.push(c);
        }
    }
    cmds
}

/// Arguments of the `netsh` calls that clear the static DNS servers of
/// `interface`.
pub fn netsh_clear_commands(interface: &str) -> Vec<Vec<String>> {
    ["ipv4", "ipv6"]
        .iter()
        .map(|fam| {
            vec![
                "interface".into(),
                (*fam).into(),
                "set".into(),
                "dnsservers".into(),
                format!("name={}", interface),
                "source=static".into(),
                "address=none".into(),
                "register=none".into(),
                "validate=no".into(),
            ]
        })
        .collect()
}

/// Record what `path` is now (symlink, file or nothing).
pub fn backup_resolv_conf(path: &Path) -> Result<ResolvConfOriginal, ProtectionError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ResolvConfOriginal::Missing),
        Err(e) => Err(e.into()),
        Ok(md) if md.file_type().is_symlink() => Ok(ResolvConfOriginal::Symlink {
            target: std::fs::read_link(path)?.to_string_lossy().into_owned(),
        }),
        Ok(_) => Ok(ResolvConfOriginal::File {
            contents: std::fs::read_to_string(path)?,
        }),
    }
}

fn temp_sibling(path: &Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "resolv.conf".into());
    path.with_file_name(format!(".{}.dybervpn-{}", name, std::process::id()))
}

/// Atomically replace `path` (file or symlink) with a regular file.
///
/// If `path` is a mount point (containers bind-mount `/etc/resolv.conf`)
/// it cannot be renamed over, so it is rewritten in place instead.
pub fn write_resolv_conf(path: &Path, contents: &str) -> Result<(), ProtectionError> {
    use std::io::Write;
    let tmp = temp_sibling(path);
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
        }
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    match result {
        // EBUSY: `path` is a mount point.
        Err(e) if e.raw_os_error() == Some(16) => {
            let is_file = std::fs::symlink_metadata(path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if !is_file {
                return Err(e.into());
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)?;
            f.write_all(contents.as_bytes())?;
            f.sync_all()?;
            Ok(())
        }
        other => other.map_err(Into::into),
    }
}

/// Put `path` back the way [`backup_resolv_conf`] found it.
pub fn restore_resolv_conf(
    path: &Path,
    original: &ResolvConfOriginal,
) -> Result<(), ProtectionError> {
    match original {
        ResolvConfOriginal::File { contents } => write_resolv_conf(path, contents),
        ResolvConfOriginal::Missing => match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        },
        ResolvConfOriginal::Symlink { target } => {
            #[cfg(unix)]
            {
                let tmp = temp_sibling(path);
                let _ = std::fs::remove_file(&tmp);
                std::os::unix::fs::symlink(target, &tmp)?;
                if let Err(e) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = target;
                Err(ProtectionError::Unsupported(
                    "restoring a symlinked resolv.conf needs a Unix host".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn resolv_conf_rendering() {
        let s = render_resolv_conf(&ips(&["10.0.0.1", "fd00::1"]));
        assert!(s.starts_with('#'));
        assert!(s.contains("\nnameserver 10.0.0.1\nnameserver fd00::1\n"));
        assert!(!s.contains("search"));
    }

    #[test]
    fn detects_resolved_stub() {
        assert!(resolv_conf_uses_resolved(
            Some("../run/systemd/resolve/stub-resolv.conf"),
            None
        ));
        assert!(resolv_conf_uses_resolved(
            None,
            Some("# managed\nnameserver 127.0.0.53\noptions edns0 trust-ad\n")
        ));
        assert!(!resolv_conf_uses_resolved(
            Some("/run/NetworkManager/resolv.conf"),
            Some("nameserver 192.168.1.1\n")
        ));
        assert!(!resolv_conf_uses_resolved(
            None,
            Some("# nameserver 127.0.0.53\n")
        ));
        assert!(!resolv_conf_uses_resolved(None, None));
    }

    #[test]
    fn resolvectl_arguments() {
        let c = resolvectl_commands("dvpn0", &ips(&["10.0.0.1", "10.0.0.2"]));
        assert_eq!(c[0], ["dns", "dvpn0", "10.0.0.1", "10.0.0.2"]);
        assert_eq!(c[1], ["domain", "dvpn0", "~."]);
        assert_eq!(c[2], ["default-route", "dvpn0", "yes"]);
    }

    #[test]
    fn networksetup_parsing() {
        let services = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nThunderbolt Bridge\nUSB 10/100/1000 LAN\n\n";
        assert_eq!(
            parse_network_services(services),
            [
                "Wi-Fi",
                "Bluetooth PAN",
                "Thunderbolt Bridge",
                "USB 10/100/1000 LAN"
            ]
        );
        assert!(parse_service_dns("There aren't any DNS Servers set on Wi-Fi.\n").is_empty());
        assert_eq!(
            parse_service_dns("1.1.1.1\n2606:4700:4700::1111\n"),
            ["1.1.1.1", "2606:4700:4700::1111"]
        );
    }

    #[test]
    fn netsh_arguments() {
        let c = netsh_set_commands("dvpn0", &ips(&["10.0.0.1", "fd00::1", "10.0.0.2"]));
        assert_eq!(c.len(), 3);
        assert_eq!(
            c[0],
            [
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=dvpn0",
                "source=static",
                "address=10.0.0.1",
                "register=none",
                "validate=no"
            ]
        );
        assert_eq!(c[1][2], "add");
        assert!(c[1].contains(&"address=10.0.0.2".to_string()));
        assert!(c[1].contains(&"index=2".to_string()));
        assert_eq!(c[2][1], "ipv6");
        assert!(c[2].contains(&"address=fd00::1".to_string()));
        let clear = netsh_clear_commands("dvpn0");
        assert_eq!(clear.len(), 2);
        assert!(clear[0].contains(&"address=none".to_string()));
    }

    #[test]
    fn backup_kinds_serialise() {
        let b = DnsBackup::ResolvConf {
            original: ResolvConfOriginal::Symlink {
                target: "/run/NetworkManager/resolv.conf".into(),
            },
        };
        let json = serde_json::to_string(&b).unwrap();
        assert!(json.contains("\"method\":\"resolv_conf\""));
        assert_eq!(serde_json::from_str::<DnsBackup>(&json).unwrap(), b);
        assert!(b.is_global());
        assert!(!DnsBackup::Resolved {
            interface: "dvpn0".into()
        }
        .is_global());
        assert!(!DnsBackup::Netsh {
            interface: "dvpn0".into()
        }
        .is_global());
    }

    #[test]
    fn resolv_conf_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("dybervpn-dns-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");

        // Missing → written → removed again.
        let orig = backup_resolv_conf(&path).unwrap();
        assert_eq!(orig, ResolvConfOriginal::Missing);
        write_resolv_conf(&path, &render_resolv_conf(&ips(&["10.0.0.1"]))).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("nameserver 10.0.0.1"));
        restore_resolv_conf(&path, &orig).unwrap();
        assert!(!path.exists());

        // Regular file → replaced → original contents back.
        std::fs::write(&path, "nameserver 192.168.1.1\n").unwrap();
        let orig = backup_resolv_conf(&path).unwrap();
        write_resolv_conf(&path, &render_resolv_conf(&ips(&["10.0.0.1"]))).unwrap();
        restore_resolv_conf(&path, &orig).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "nameserver 192.168.1.1\n"
        );

        // Symlink → replaced by a file → symlink back.
        #[cfg(unix)]
        {
            let target = dir.join("real-resolv.conf");
            std::fs::write(&target, "nameserver 192.168.1.1\n").unwrap();
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let orig = backup_resolv_conf(&path).unwrap();
            assert!(matches!(orig, ResolvConfOriginal::Symlink { .. }));
            write_resolv_conf(&path, "nameserver 10.0.0.1\n").unwrap();
            assert!(!std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                "nameserver 192.168.1.1\n",
                "the symlink target must not be modified"
            );
            restore_resolv_conf(&path, &orig).unwrap();
            assert!(std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(std::fs::read_link(&path).unwrap(), target);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

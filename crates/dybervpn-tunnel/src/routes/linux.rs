//! Linux: `ip route` (iproute2).

use super::cmd;
use super::{Cidr, NextHop, RouteOps};
use std::net::IpAddr;
use std::process::Command;

pub struct LinuxOps;

/// Run `ip args...`: (success, stdout, stderr).
fn ip(args: &[String]) -> Result<(bool, String, String), String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("could not run ip: {}", e))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    ))
}

impl LinuxOps {
    fn get(&self, dst: IpAddr) -> Result<Option<String>, String> {
        let (ok, out, err) = ip(&cmd::linux_get(dst))?;
        if ok {
            Ok(Some(out))
        } else if err.contains("unreachable") || err.contains("No route") {
            Ok(None)
        } else {
            Err(err)
        }
    }
}

impl RouteOps for LinuxOps {
    fn add_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<bool, String> {
        match ip(&cmd::linux_tunnel("add", cidr, tun))? {
            (true, _, _) => Ok(true),
            (false, _, err) if cmd::linux_exists(&err) => Ok(false),
            (false, _, err) => Err(err),
        }
    }

    fn del_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<(), String> {
        match ip(&cmd::linux_tunnel("del", cidr, tun))? {
            (true, _, _) => Ok(()),
            (false, _, err) if cmd::linux_gone(&err) => Ok(()),
            (false, _, err) => Err(err),
        }
    }

    fn underlying_hop(&mut self, dst: IpAddr, tun: &str) -> Result<Option<NextHop>, String> {
        let Some(out) = self.get(dst)? else {
            return Ok(None);
        };
        match cmd::parse_linux_get(&out) {
            Some(hop) if hop.device != tun => Ok(Some(hop)),
            Some(_) => {
                // Already captured by the tunnel: the best default route
                // that does not use it.
                let (ok, out, err) = ip(&cmd::linux_defaults(dst.is_ipv6()))?;
                if !ok {
                    return Err(err);
                }
                Ok(cmd::parse_linux_defaults(&out, tun))
            }
            None => Ok(None),
        }
    }

    fn uses_tunnel(&mut self, dst: IpAddr, tun: &str) -> Result<bool, String> {
        Ok(self
            .get(dst)?
            .and_then(|out| cmd::parse_linux_get_dev(&out))
            .is_some_and(|dev| dev == tun))
    }

    fn add_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<bool, String> {
        match ip(&cmd::linux_bypass("add", dst, hop))? {
            (true, _, _) => Ok(true),
            (false, _, err) if cmd::linux_exists(&err) => Ok(false),
            (false, _, err) => Err(err),
        }
    }

    fn del_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<(), String> {
        // `proto 86` in the delete: the kernel matches it, so an untagged
        // route is never removed.
        match ip(&cmd::linux_bypass("del", dst, hop))? {
            (true, _, _) => Ok(()),
            (false, _, err) if cmd::linux_gone(&err) => Ok(()),
            (false, _, err) => Err(err),
        }
    }
}

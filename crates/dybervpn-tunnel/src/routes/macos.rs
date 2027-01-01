//! macOS: `route` and `netstat`. Not executed in CI or in testing here;
//! the command lines and parsers are unit-tested in [`super::cmd`].

use super::cmd;
use super::{Cidr, NextHop, RouteOps};
use std::net::IpAddr;
use std::process::Command;

pub struct MacOps;

/// Run `program args...`: (success, stdout + stderr).
fn run(program: &str, args: &[String]) -> Result<(bool, String), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("could not run {}: {}", program, e))?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), text))
}

fn get(dst: IpAddr) -> Result<Option<cmd::MacRoute>, String> {
    let (ok, out) = run("/sbin/route", &cmd::mac_get(dst))?;
    if !ok {
        // "route: writing to routing socket: not in table"
        return Ok(None);
    }
    Ok(cmd::parse_mac_get(&out))
}

impl RouteOps for MacOps {
    fn add_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<bool, String> {
        match run("/sbin/route", &cmd::mac_tunnel("add", cidr, tun))? {
            (true, _) => Ok(true),
            (false, out) if cmd::mac_exists(&out) => Ok(false),
            (false, out) => Err(out.trim().to_string()),
        }
    }

    fn del_tunnel(&mut self, tun: &str, cidr: Cidr) -> Result<(), String> {
        match run("/sbin/route", &cmd::mac_tunnel("delete", cidr, tun))? {
            (true, _) => Ok(()),
            (false, out) if cmd::mac_gone(&out) => Ok(()),
            (false, out) => Err(out.trim().to_string()),
        }
    }

    fn underlying_hop(&mut self, dst: IpAddr, tun: &str) -> Result<Option<NextHop>, String> {
        let Some(route) = get(dst)? else {
            return Ok(None);
        };
        if route.interface.as_deref() != Some(tun) {
            return Ok(route.hop());
        }
        let (ok, out) = run("/usr/sbin/netstat", &cmd::mac_netstat(dst.is_ipv6()))?;
        if !ok {
            return Err(out.trim().to_string());
        }
        Ok(cmd::parse_mac_netstat_default(&out, tun))
    }

    fn uses_tunnel(&mut self, dst: IpAddr, tun: &str) -> Result<bool, String> {
        Ok(get(dst)?.is_some_and(|r| r.interface.as_deref() == Some(tun)))
    }

    fn add_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<bool, String> {
        match run("/sbin/route", &cmd::mac_bypass("add", dst, hop))? {
            (true, _) => Ok(true),
            (false, out) if cmd::mac_exists(&out) => Ok(false),
            (false, out) => Err(out.trim().to_string()),
        }
    }

    fn del_bypass(&mut self, dst: IpAddr, hop: &NextHop) -> Result<(), String> {
        // Only a host route to `dst` that carries our PROTO2 tag.
        let ours = get(dst)?.is_some_and(|r| {
            r.has_flag("HOST") && r.has_flag("PROTO2") && r.destination == dst.to_string()
        });
        if !ours {
            return Ok(());
        }
        match run("/sbin/route", &cmd::mac_bypass("delete", dst, hop))? {
            (true, _) => Ok(()),
            (false, out) if cmd::mac_gone(&out) => Ok(()),
            (false, out) => Err(out.trim().to_string()),
        }
    }
}

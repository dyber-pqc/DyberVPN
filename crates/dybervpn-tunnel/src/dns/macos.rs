//! macOS: set the tunnel's DNS servers on every network service with
//! `networksetup`, and put the previous servers back afterwards.
//!
//! NOTE: this code was type-checked for macOS but has not been run on a Mac.

use super::{parse_network_services, parse_service_dns, DnsBackup, ServiceDns};
use crate::firewall::{run_command, ProtectionError};
use std::net::IpAddr;

fn flush_cache() {
    let _ = run_command("dscacheutil", &["-flushcache"], None);
    let _ = run_command("killall", &["-HUP", "mDNSResponder"], None);
}

fn set_servers(service: &str, servers: &[String]) -> Result<(), ProtectionError> {
    let mut args: Vec<&str> = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        args.extend(servers.iter().map(String::as_str));
    }
    run_command("networksetup", &args, None).map(|_| ())
}

pub(super) fn set(
    servers: &[IpAddr],
    inherited: Option<DnsBackup>,
) -> Result<DnsBackup, ProtectionError> {
    let services = parse_network_services(&run_command(
        "networksetup",
        &["-listallnetworkservices"],
        None,
    )?);
    if services.is_empty() {
        return Err(ProtectionError::Command {
            tool: "networksetup -listallnetworkservices".into(),
            detail: "no network services found".into(),
        });
    }
    let previous: Vec<ServiceDns> = match inherited {
        Some(DnsBackup::NetworkSetup { services }) => services,
        _ => {
            let mut v = Vec::new();
            for s in &services {
                let out = run_command("networksetup", &["-getdnsservers", s], None)?;
                v.push(ServiceDns {
                    service: s.clone(),
                    servers: parse_service_dns(&out),
                });
            }
            v
        }
    };
    let wanted: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
    for s in &services {
        if let Err(e) = set_servers(s, &wanted) {
            // Put back what was already changed before reporting.
            let backup = DnsBackup::NetworkSetup {
                services: previous.clone(),
            };
            let _ = restore(&backup);
            return Err(e);
        }
    }
    flush_cache();
    Ok(DnsBackup::NetworkSetup { services: previous })
}

pub(super) fn restore(backup: &DnsBackup) -> Result<(), ProtectionError> {
    match backup {
        DnsBackup::NetworkSetup { services } => {
            let mut first_err = None;
            for s in services {
                if let Err(e) = set_servers(&s.service, &s.servers) {
                    tracing::warn!("Could not restore DNS servers of {}: {}", s.service, e);
                    first_err.get_or_insert(e);
                }
            }
            flush_cache();
            first_err.map_or(Ok(()), Err)
        }
        other => Err(ProtectionError::Invalid(format!(
            "cannot restore a {:?} DNS backup on macOS",
            other
        ))),
    }
}

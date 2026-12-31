//! Windows: static DNS servers on the tunnel adapter.
//!
//! Windows sends queries to the DNS servers of every adapter; the WFP DNS
//! block makes everything except the tunnel's servers fail, and the tunnel
//! adapter gets the lowest interface metric so its servers are tried first.
//! The adapter belongs to DyberVPN, so nothing else needs to be restored.

use super::{netsh_clear_commands, netsh_set_commands, DnsBackup};
use crate::firewall::{run_command, ProtectionError};
use std::net::IpAddr;

fn netsh(args: &[String]) -> Result<String, ProtectionError> {
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    run_command("netsh", &argv, None)
}

pub(super) fn set(interface: &str, servers: &[IpAddr]) -> Result<DnsBackup, ProtectionError> {
    for cmd in netsh_set_commands(interface, servers) {
        if let Err(e) = netsh(&cmd) {
            for clear in netsh_clear_commands(interface) {
                let _ = netsh(&clear);
            }
            return Err(e);
        }
    }
    for fam in ["ipv4", "ipv6"] {
        let _ = run_command(
            "netsh",
            &[
                "interface",
                fam,
                "set",
                "interface",
                &format!("interface={}", interface),
                "metric=1",
            ],
            None,
        );
    }
    let _ = run_command("ipconfig", &["/flushdns"], None);
    Ok(DnsBackup::Netsh {
        interface: interface.to_string(),
    })
}

pub(super) fn restore(backup: &DnsBackup) -> Result<(), ProtectionError> {
    match backup {
        DnsBackup::Netsh { interface } => {
            // The adapter is normally gone once the tunnel has stopped.
            for clear in netsh_clear_commands(interface) {
                if let Err(e) = netsh(&clear) {
                    tracing::debug!("netsh clear DNS on {}: {}", interface, e);
                }
            }
            let _ = run_command("ipconfig", &["/flushdns"], None);
            Ok(())
        }
        other => Err(ProtectionError::Invalid(format!(
            "cannot restore a {:?} DNS backup on Windows",
            other
        ))),
    }
}

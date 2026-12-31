//! Linux: systemd-resolved when the system uses it, `/etc/resolv.conf`
//! otherwise.

use super::{
    backup_resolv_conf, render_resolv_conf, resolv_conf_uses_resolved, resolvectl_commands,
    restore_resolv_conf, write_resolv_conf, DnsBackup, ResolvConfOriginal, RESOLV_CONF,
};
use crate::firewall::{run_command, ProtectionError};
use std::net::IpAddr;
use std::path::Path;

fn resolved_in_use() -> bool {
    let path = Path::new(RESOLV_CONF);
    let link = std::fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let contents = std::fs::read_to_string(path).ok();
    resolv_conf_uses_resolved(link.as_deref(), contents.as_deref())
        && run_command("resolvectl", &["dns"], None).is_ok()
}

pub(super) fn set(
    interface: &str,
    servers: &[IpAddr],
    inherited: Option<DnsBackup>,
) -> Result<DnsBackup, ProtectionError> {
    if resolved_in_use() {
        for (i, args) in resolvectl_commands(interface, servers).iter().enumerate() {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            match run_command("resolvectl", &argv, None) {
                Ok(_) => {}
                // `default-route` only exists in systemd >= 240; `~.` alone
                // already makes the link the preferred route there.
                Err(e) if i == 2 => tracing::debug!("resolvectl default-route: {}", e),
                Err(e) => {
                    let _ = run_command("resolvectl", &["revert", interface], None);
                    return Err(e);
                }
            }
        }
        let _ = run_command("resolvectl", &["flush-caches"], None);
        // A crashed tunnel that used the resolv.conf fallback left that file
        // replaced; put it back now that resolved is handling DNS.
        if let Some(DnsBackup::ResolvConf { original }) = inherited {
            restore_resolv_conf(Path::new(RESOLV_CONF), &original)?;
        }
        return Ok(DnsBackup::Resolved {
            interface: interface.to_string(),
        });
    }

    let path = Path::new(RESOLV_CONF);
    let original: ResolvConfOriginal = match inherited {
        Some(DnsBackup::ResolvConf { original }) => original,
        _ => backup_resolv_conf(path)?,
    };
    write_resolv_conf(path, &render_resolv_conf(servers)).map_err(|e| {
        ProtectionError::Command {
            tool: format!("write {}", RESOLV_CONF),
            detail: e.to_string(),
        }
    })?;
    Ok(DnsBackup::ResolvConf { original })
}

pub(super) fn restore(backup: &DnsBackup) -> Result<(), ProtectionError> {
    match backup {
        DnsBackup::Resolved { interface } => {
            // The link is usually gone already (its settings go with it).
            if let Err(e) = run_command("resolvectl", &["revert", interface], None) {
                tracing::debug!("resolvectl revert {}: {}", interface, e);
            }
            let _ = run_command("resolvectl", &["flush-caches"], None);
            Ok(())
        }
        DnsBackup::ResolvConf { original } => restore_resolv_conf(Path::new(RESOLV_CONF), original),
        other => Err(ProtectionError::Invalid(format!(
            "cannot restore a {:?} DNS backup on Linux",
            other
        ))),
    }
}

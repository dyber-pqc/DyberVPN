//! Installs the nftables rules ([`super::nft`]) with `nft -f -`.

use super::{nft, run_command, FirewallPolicy, ProtectionError};

pub(super) fn apply(policy: &FirewallPolicy) -> Result<(), ProtectionError> {
    let script = nft::apply_script(policy);
    run_command("nft", &["-f", "-"], Some(&script)).map_err(|e| match e {
        ProtectionError::Command { detail, .. } if detail.contains("could not run") => {
            ProtectionError::Unsupported(format!(
                "nftables is required for the kill switch and DNS leak protection: {} \
                 (install the 'nftables' package)",
                detail
            ))
        }
        other => other,
    })?;
    if !policy.is_empty() {
        // Read the table back so a silently ignored script is never
        // reported as protection.
        let listing = run_command("nft", &["list", "table", "inet", nft::TABLE], None)?;
        if !listing.contains("chain output") {
            return Err(ProtectionError::Command {
                tool: "nft list table".into(),
                detail: format!("table inet {} is missing its rules", nft::TABLE),
            });
        }
    }
    Ok(())
}

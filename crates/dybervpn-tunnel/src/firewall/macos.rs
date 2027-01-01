//! Installs the pf rules ([`super::pf`]) with `pfctl`.
//!
//! pf is enabled with a reference (`pfctl -E`, which returns a token) rather
//! than `pfctl -e`, and the reference is released with `pfctl -X <token>`
//! when the rules are removed: pf stays enabled if the user (or another
//! program) had enabled it and goes back to disabled otherwise.
//!
//! NOTE: this code was type-checked for macOS but has not been run on a Mac.

use super::{pf, run_command, BackendState, FirewallPolicy, ProtectionError};
use std::process::{Command, Stdio};

const PF_CONF: &str = "/etc/pf.conf";

/// Run pfctl and return stdout and stderr together (pfctl prints the enable
/// token and most status lines on stderr).
fn pfctl_combined(args: &[&str]) -> Result<String, ProtectionError> {
    let out = Command::new("pfctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ProtectionError::Command {
            tool: format!("pfctl {}", args.join(" ")),
            detail: format!("could not run pfctl: {}", e),
        })?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(ProtectionError::Command {
            tool: format!("pfctl {}", args.join(" ")),
            detail: text.trim().to_string(),
        })
    }
}

fn pf_enabled() -> Result<bool, ProtectionError> {
    let info = pfctl_combined(&["-s", "info"])?;
    Ok(info.lines().any(|l| l.contains("Status: Enabled")))
}

fn ensure_parent_anchor() -> Result<(), ProtectionError> {
    let rules = run_command("pfctl", &["-s", "rules"], None)?;
    if pf::main_ruleset_evaluates_anchor(&rules) {
        return Ok(());
    }
    // The main ruleset is empty or custom. Reload the system's own
    // /etc/pf.conf (what macOS loads at boot) only if it evaluates the
    // com.apple anchors; never write to it.
    let conf = std::fs::read_to_string(PF_CONF).unwrap_or_default();
    if pf::main_ruleset_evaluates_anchor(&conf) {
        run_command("pfctl", &["-f", PF_CONF], None)?;
        let rules = run_command("pfctl", &["-s", "rules"], None)?;
        if pf::main_ruleset_evaluates_anchor(&rules) {
            return Ok(());
        }
    }
    Err(ProtectionError::Unsupported(format!(
        "pf's main ruleset does not evaluate the {} anchors, so DyberVPN's rules would have \
         no effect. Restore the stock /etc/pf.conf (it contains `anchor \"com.apple/*\"`).",
        pf::PARENT_ANCHOR_RULE
    )))
}

pub(super) fn apply(
    policy: &FirewallPolicy,
    state: &mut BackendState,
) -> Result<(), ProtectionError> {
    if policy.is_empty() {
        let flushed = run_command("pfctl", &["-a", pf::ANCHOR, "-F", "all"], None);
        if let Some(token) = state.pf_token.take() {
            if let Err(e) = pfctl_combined(&["-X", &token]) {
                tracing::warn!("Could not release the pf reference {}: {}", token, e);
            }
        }
        return flushed.map(|_| ());
    }

    ensure_parent_anchor()?;
    run_command(
        "pfctl",
        &["-a", pf::ANCHOR, "-f", "-"],
        Some(&pf::render_anchor(policy)),
    )?;

    if state.pf_token.is_none() || !pf_enabled()? {
        let out = pfctl_combined(&["-E"])?;
        let token = pf::parse_enable_token(&out).ok_or_else(|| ProtectionError::Command {
            tool: "pfctl -E".into(),
            detail: format!("no reference token in output: {}", out.trim()),
        })?;
        if let Some(old) = state.pf_token.replace(token) {
            let _ = pfctl_combined(&["-X", &old]);
        }
    }

    if !pf_enabled()? {
        return Err(ProtectionError::Command {
            tool: "pfctl -E".into(),
            detail: "pf is still disabled".into(),
        });
    }
    let loaded = run_command("pfctl", &["-a", pf::ANCHOR, "-s", "rules"], None)?;
    if !loaded.contains("quick") {
        return Err(ProtectionError::Command {
            tool: "pfctl -a".into(),
            detail: format!("anchor {} has no rules after loading", pf::ANCHOR),
        });
    }
    Ok(())
}

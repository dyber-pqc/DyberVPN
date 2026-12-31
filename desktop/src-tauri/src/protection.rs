// DyberVPN Desktop Client — network protection settings
// Copyright 2026 Dyber, Inc.
//
//! What the desktop app does for the kill switch, DNS leak protection,
//! always-on and lockdown settings.
//!
//! The app enforces nothing itself. It passes the settings to the privileged
//! `dybervpn` CLI (`up --kill-switch --dns-leak-protection --allow-lan`,
//! `dybervpn lockdown ...`), which installs the firewall rules and resolver
//! changes (crates/dybervpn-cli/src/protect.rs). This module builds those
//! arguments, parses what the CLI reports it enforced and checks that against
//! what was asked for, so the UI only shows a protection the CLI confirmed.
//! It also holds the always-on reconnect backoff and the Windows
//! start-at-login task.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

/// Start of the line `dybervpn up` prints on stdout once the tunnel interface
/// exists and its protections are in force: the marker, a space and a JSON
/// [`ReadyReport`]. Must match `READY_MARKER` in
/// crates/dybervpn-cli/src/protect.rs (checked by a test).
pub const READY_MARKER: &str = "DYBERVPN_READY";

/// How long `connect_tunnel` waits for the ready line before giving up and
/// stopping the process.
pub const READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest wait between two always-on reconnect attempts.
pub const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);

/// Protections the UI asks `dybervpn up` for (from the Security settings).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProtectionRequest {
    pub kill_switch: bool,
    pub dns_leak_protection: bool,
    pub allow_lan: bool,
}

impl ProtectionRequest {
    /// Read the request from the persisted settings object (camelCase keys,
    /// as written by the frontend).
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Self {
        Self {
            kill_switch: setting_bool(settings, "killSwitch"),
            dns_leak_protection: setting_bool(settings, "dnsLeakProtection"),
            allow_lan: setting_bool(settings, "allowLan"),
        }
    }

    /// Flags for `dybervpn up`.
    pub fn cli_args(&self) -> Vec<&'static str> {
        let mut args = Vec::new();
        if self.kill_switch {
            args.push("--kill-switch");
        }
        if self.dns_leak_protection {
            args.push("--dns-leak-protection");
        }
        // Allow LAN only loosens the kill switch; without one it means
        // nothing, so it is only passed alongside it.
        if self.kill_switch && self.allow_lan {
            args.push("--allow-lan");
        }
        args
    }
}

/// What `dybervpn up` reports it enforces (the JSON after [`READY_MARKER`]).
/// The config's own `[protection]` section can turn on more than the UI
/// asked for, so the UI shows this, not the request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadyReport {
    /// Config interface name (what `dybervpn down` is given).
    pub interface: String,
    /// OS name of the TUN device.
    pub os_interface: String,
    pub kill_switch: bool,
    pub dns_leak_protection: bool,
    pub allow_lan: bool,
    /// Lockdown mode is on.
    pub lockdown: bool,
    /// Traffic outside the tunnels is blocked (this tunnel's kill switch,
    /// another tunnel's, or lockdown).
    pub blocking: bool,
    pub dns_servers: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl ReadyReport {
    /// This tunnel's protections stay in force when its process dies without
    /// a clean disconnect (the CLI fails closed): traffic stays blocked, or
    /// DNS stays on the tunnel's servers, until `dybervpn down`.
    pub fn holds_traffic(&self) -> bool {
        self.kill_switch || self.dns_leak_protection
    }
}

/// If `line` is the ready line, parse its report.
pub fn parse_ready_line(line: &str) -> Option<Result<ReadyReport, String>> {
    let json = line.trim().strip_prefix(READY_MARKER)?;
    if !json.starts_with(' ') {
        return None;
    }
    Some(
        serde_json::from_str::<ReadyReport>(json.trim())
            .map_err(|e| format!("dybervpn printed an unreadable ready report: {}", e)),
    )
}

/// Check that every protection that was asked for is in force. A tunnel
/// whose protection could not be confirmed must not be shown as protected.
pub fn verify(requested: &ProtectionRequest, report: &ReadyReport) -> Result<(), String> {
    let mut missing = Vec::new();
    if requested.kill_switch && !(report.kill_switch && report.blocking) {
        missing.push("the kill switch");
    }
    if requested.dns_leak_protection
        && (!report.dns_leak_protection || report.dns_servers.is_empty())
    {
        missing.push("DNS leak protection");
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "dybervpn did not confirm {} for this tunnel, so it was stopped{}",
            missing.join(" and "),
            report
                .warning
                .as_deref()
                .map(|w| format!(": {}", w))
                .unwrap_or_default()
        ))
    }
}

/// `dybervpn lockdown status --json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockdownStatus {
    pub enabled: bool,
    pub allow_lan: bool,
    /// The lockdown rules come back after a reboot.
    pub survives_reboot: bool,
    /// How they come back, or why not.
    pub persistence: String,
    /// DyberVPN firewall rules are installed now.
    pub firewall_active: bool,
    /// Traffic outside the tunnels is blocked now.
    pub blocking: bool,
    /// Tunnels whose protections are recorded.
    pub tunnels: Vec<HeldTunnel>,
}

/// One tunnel in [`LockdownStatus`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeldTunnel {
    pub interface: String,
    pub kill_switch: bool,
    pub dns_leak_protection: bool,
    pub allow_lan: bool,
    /// False: its process is gone and its protections hold until
    /// `dybervpn down`.
    pub running: bool,
}

pub fn parse_lockdown_status(stdout: &str) -> Result<LockdownStatus, String> {
    serde_json::from_str(stdout.trim())
        .map_err(|e| format!("Unreadable output from dybervpn lockdown status: {}", e))
}

/// Arguments for `dybervpn lockdown` to turn lockdown on or off.
pub fn lockdown_args(enabled: bool, allow_lan: bool) -> Vec<&'static str> {
    match (enabled, allow_lan) {
        (true, true) => vec!["lockdown", "enable", "--allow-lan"],
        (true, false) => vec!["lockdown", "enable"],
        (false, _) => vec!["lockdown", "disable"],
    }
}

/// Wait before always-on reconnect attempt `attempt` (0-based):
/// 1, 2, 4, 8, 16, 32, then 60 seconds.
pub fn reconnect_delay(attempt: u32) -> Duration {
    Duration::from_secs(1u64 << attempt.min(6)).min(MAX_RECONNECT_DELAY)
}

/// A boolean from the persisted settings object; missing means false.
pub fn setting_bool(settings: Option<&serde_json::Value>, key: &str) -> bool {
    settings
        .and_then(|s| s.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

// ─── Start at login (Windows) ─────────────────────────────

/// Name of the Task Scheduler task that starts the app at sign-in.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub const LOGIN_TASK_NAME: &str = "DyberVPN Desktop";

/// Argument the login task starts the app with: start hidden in the tray.
pub const AUTOSTART_ARG: &str = "--autostart";

#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// A Windows security identifier as printed by `whoami /user`.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn is_sid(s: &str) -> bool {
    s.len() <= 184
        && s.starts_with("S-1-")
        && s[4..]
            .split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse the SID from `whoami /user /fo csv /nh` (`"domain\user","S-1-..."`).
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn parse_whoami_sid(stdout: &str) -> Option<String> {
    let line = stdout.lines().find(|l| !l.trim().is_empty())?;
    let sid = line.trim().rsplit(',').next()?.trim().trim_matches('"');
    is_sid(sid).then(|| sid.to_string())
}

/// Task Scheduler definition that starts the app when `user_sid` signs in.
///
/// A task rather than a Run key: the app has to run elevated to manage
/// tunnels, and Windows does not elevate programs started from Run keys.
/// `HighestAvailable` starts it elevated without a UAC prompt for an
/// administrator. `ExecutionTimeLimit` is `PT0S` because the default (72
/// hours) would stop the app.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn login_task_xml(exe: &str, user_sid: &str) -> String {
    let exe = xml_escape(exe);
    let sid = xml_escape(user_sid);
    format!(
        r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts DyberVPN at sign-in so Always-On VPN can reconnect the last tunnel.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{arg}</Arguments>
    </Exec>
  </Actions>
</Task>"#,
        arg = AUTOSTART_ARG,
    )
}

/// PowerShell script that registers the login task. The XML goes inline as a
/// single-quoted string, so nothing is written to a file another process
/// could swap before Task Scheduler reads it.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn register_task_script(xml: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; Register-ScheduledTask -TaskName '{}' -Xml '{}' -Force | Out-Null",
        LOGIN_TASK_NAME.replace('\'', "''"),
        xml.replace('\'', "''")
    )
}

/// Standard base64 (for PowerShell `-EncodedCommand`).
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// `-EncodedCommand` payload: base64 of the UTF-16LE script.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows login task (and tests)
pub fn powershell_encoded(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

#[cfg(windows)]
mod login {
    use super::*;
    use std::path::PathBuf;
    use tokio::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// A tool from System32, by absolute path: the app runs elevated, so a
    /// PATH lookup could run a planted binary (security audit DESK-8).
    fn system32(exe: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(exe)
    }

    async fn run(exe: PathBuf, args: &[&str]) -> Result<std::process::Output, String> {
        Command::new(&exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .await
            .map_err(|e| format!("Cannot run {}: {}", exe.display(), e))
    }

    fn failure(what: &str, out: &std::process::Output) -> String {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        format!("{} failed ({}): {}", what, out.status, detail)
    }

    pub async fn enabled() -> Result<bool, String> {
        let out = run(
            system32("schtasks.exe"),
            &["/Query", "/TN", LOGIN_TASK_NAME],
        )
        .await?;
        Ok(out.status.success())
    }

    pub async fn set(enabled: bool) -> Result<bool, String> {
        if !enabled {
            if super::login::enabled().await? {
                let out = run(
                    system32("schtasks.exe"),
                    &["/Delete", "/TN", LOGIN_TASK_NAME, "/F"],
                )
                .await?;
                if !out.status.success() {
                    return Err(failure("Removing the start-at-login task", &out));
                }
            }
            return Ok(false);
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("Cannot find the DyberVPN executable: {}", e))?;
        let exe = exe
            .to_str()
            .ok_or("The DyberVPN executable path is not valid Unicode")?
            .to_string();
        let who = run(system32("whoami.exe"), &["/user", "/fo", "csv", "/nh"]).await?;
        let sid = parse_whoami_sid(&String::from_utf8_lossy(&who.stdout))
            .ok_or("Cannot determine the current user's SID")?;
        let script = register_task_script(&login_task_xml(&exe, &sid));
        let out = run(
            system32(r"WindowsPowerShell\v1.0\powershell.exe"),
            &[
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &powershell_encoded(&script),
            ],
        )
        .await?;
        if !out.status.success() {
            return Err(failure(
                "Creating the start-at-login task (the app must run as administrator)",
                &out,
            ));
        }
        Ok(true)
    }
}

/// Whether the app starts at sign-in. Windows only.
pub async fn start_at_login_enabled() -> Result<bool, String> {
    #[cfg(windows)]
    {
        login::enabled().await
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Turn start at sign-in on or off. Windows only: on Linux and macOS the app
/// runs as root and cannot be started from the user's login session; run the
/// tunnel as a system service instead (`dybervpn@.service`, launchd).
pub async fn set_start_at_login(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        login::set(enabled).await
    }
    #[cfg(not(windows))]
    {
        if enabled {
            Err(
                "Start at login is only available on Windows. On Linux and macOS, run the \
                 tunnel as a system service (dybervpn@.service or a launchd job) to have it \
                 up at boot."
                    .to_string(),
            )
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> ReadyReport {
        ReadyReport {
            interface: "dvpn0".into(),
            os_interface: "dvpn0".into(),
            kill_switch: true,
            dns_leak_protection: true,
            allow_lan: false,
            lockdown: false,
            blocking: true,
            dns_servers: vec!["10.200.200.1".parse().unwrap()],
            warning: None,
        }
    }

    #[test]
    fn cli_flags_follow_the_request() {
        let all = ProtectionRequest {
            kill_switch: true,
            dns_leak_protection: true,
            allow_lan: true,
        };
        assert_eq!(
            all.cli_args(),
            ["--kill-switch", "--dns-leak-protection", "--allow-lan"]
        );
        let lan_only = ProtectionRequest {
            allow_lan: true,
            ..Default::default()
        };
        assert!(lan_only.cli_args().is_empty());
        assert!(ProtectionRequest::default().cli_args().is_empty());
    }

    #[test]
    fn request_from_settings() {
        let s = serde_json::json!({"killSwitch": true, "dnsLeakProtection": false, "allowLan": true, "alwaysOn": "yes"});
        let r = ProtectionRequest::from_settings(Some(&s));
        assert!(r.kill_switch && !r.dns_leak_protection && r.allow_lan);
        assert!(
            !setting_bool(Some(&s), "alwaysOn"),
            "only real booleans count"
        );
        assert_eq!(
            ProtectionRequest::from_settings(None),
            ProtectionRequest::default()
        );
        // The frontend sends camelCase.
        let r: ProtectionRequest =
            serde_json::from_str(r#"{"killSwitch":true,"dnsLeakProtection":true}"#).unwrap();
        assert!(r.kill_switch && r.dns_leak_protection && !r.allow_lan);
    }

    #[test]
    fn ready_line_parsing() {
        let json = serde_json::to_string(&report()).unwrap();
        let line = format!("{} {}", READY_MARKER, json);
        assert_eq!(parse_ready_line(&line).unwrap().unwrap(), report());
        assert_eq!(
            parse_ready_line(&format!("{}\r\n", line)).unwrap().unwrap(),
            report()
        );
        assert!(parse_ready_line("Tunnel 'dvpn0' started").is_none());
        assert!(parse_ready_line("INFO DYBERVPN_READY in a log line").is_none());
        assert!(parse_ready_line("DYBERVPN_READYNESS {}").is_none());
        assert!(parse_ready_line("DYBERVPN_READY {not json")
            .unwrap()
            .is_err());
        // Fields added later must not break older apps, and missing ones
        // default to "off".
        let r = parse_ready_line(r#"DYBERVPN_READY {"interface":"x","future":1}"#)
            .unwrap()
            .unwrap();
        assert!(!r.kill_switch && !r.blocking && r.interface == "x");
    }

    #[test]
    fn verify_refuses_unconfirmed_protection() {
        let all = ProtectionRequest {
            kill_switch: true,
            dns_leak_protection: true,
            allow_lan: false,
        };
        assert!(verify(&all, &report()).is_ok());

        let mut r = report();
        r.kill_switch = false;
        let e = verify(&all, &r).unwrap_err();
        assert!(e.contains("kill switch") && !e.contains("DNS"), "{e}");

        let mut r = report();
        r.blocking = false;
        assert!(verify(&all, &r).is_err());

        let mut r = report();
        r.dns_servers.clear();
        assert!(verify(&all, &r)
            .unwrap_err()
            .contains("DNS leak protection"));

        let mut r = report();
        r.dns_leak_protection = false;
        r.warning = Some("state dir not writable".into());
        let e = verify(&all, &r).unwrap_err();
        assert!(
            e.contains("DNS leak protection") && e.contains("state dir"),
            "{e}"
        );

        // Nothing asked for: any report is fine, including more protection
        // than asked (from the config's [protection] section).
        assert!(verify(&ProtectionRequest::default(), &report()).is_ok());
        assert!(verify(&ProtectionRequest::default(), &ReadyReport::default()).is_ok());
    }

    #[test]
    fn holds_traffic() {
        assert!(report().holds_traffic());
        let mut r = report();
        r.kill_switch = false;
        assert!(r.holds_traffic(), "DNS protection alone also holds");
        r.dns_leak_protection = false;
        r.blocking = true; // lockdown: not this tunnel's to hold
        assert!(!r.holds_traffic());
    }

    #[test]
    fn lockdown_status_parsing() {
        let out = r#"{
          "enabled": true, "allow_lan": true, "survives_reboot": true,
          "persistence": "systemd unit dybervpn-lockdown.service",
          "firewall_active": true, "blocking": true,
          "tunnels": [{"interface": "dvpn0", "kill_switch": true,
                       "dns_leak_protection": false, "allow_lan": false, "running": false}]
        }"#;
        let st = parse_lockdown_status(out).unwrap();
        assert!(st.enabled && st.allow_lan && st.survives_reboot && st.blocking);
        assert_eq!(st.tunnels.len(), 1);
        assert!(st.tunnels[0].kill_switch && !st.tunnels[0].running);
        assert!(parse_lockdown_status("Lockdown mode: on").is_err());
        assert_eq!(
            lockdown_args(true, true),
            ["lockdown", "enable", "--allow-lan"]
        );
        assert_eq!(lockdown_args(true, false), ["lockdown", "enable"]);
        assert_eq!(lockdown_args(false, true), ["lockdown", "disable"]);
    }

    #[test]
    fn reconnect_backoff() {
        let secs: Vec<u64> = (0..10).map(|a| reconnect_delay(a).as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
        assert_eq!(reconnect_delay(u32::MAX), MAX_RECONNECT_DELAY);
    }

    #[test]
    fn login_task_definition() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-512";
        let xml = login_task_xml(r"C:\Program Files\DyberVPN\dybervpn-app.exe", sid);
        assert!(xml.contains(r"<Command>C:\Program Files\DyberVPN\dybervpn-app.exe</Command>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert_eq!(xml.matches(&format!("<UserId>{sid}</UserId>")).count(), 2);

        // Paths are escaped for XML, and quotes for PowerShell.
        let xml = login_task_xml(r"C:\Users\O'Neil & Co\<app>.exe", sid);
        assert!(xml.contains(r"<Command>C:\Users\O&apos;Neil &amp; Co\&lt;app&gt;.exe</Command>"));
        let script = register_task_script("<a b='c'/>");
        assert!(script.contains("-TaskName 'DyberVPN Desktop'"));
        assert!(script.contains("-Xml '<a b=''c''/>'"));
        assert!(script.starts_with("$ErrorActionPreference = 'Stop'"));
    }

    #[test]
    fn whoami_sid() {
        assert_eq!(
            parse_whoami_sid("\"azuread\\someone\",\"S-1-12-1-111-222-333-444\"\r\n").as_deref(),
            Some("S-1-12-1-111-222-333-444")
        );
        assert_eq!(parse_whoami_sid(""), None);
        assert_eq!(parse_whoami_sid("\"x\",\"S-1-5-21-1'; calc\""), None);
        assert!(is_sid("S-1-5-18"));
        assert!(!is_sid("S-1-"));
        assert!(!is_sid("S-1-5--18"));
    }

    #[test]
    fn base64_and_encoded_command() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // UTF-16LE "ab" = 61 00 62 00
        assert_eq!(powershell_encoded("ab"), "YQBiAA==");
    }

    /// The ready line and the JSON field names are a contract with the CLI;
    /// check them against its source so the two cannot drift apart.
    #[test]
    fn matches_the_cli() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/dybervpn-cli/src/protect.rs");
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
        assert!(
            src.contains(&format!(
                "pub const READY_MARKER: &str = \"{}\";",
                READY_MARKER
            )),
            "READY_MARKER differs from the CLI's"
        );
        let fields_of = |name: &str| -> Vec<String> {
            let start = src
                .find(&format!("pub struct {} {{", name))
                .unwrap_or_else(|| panic!("CLI has no struct {}", name));
            let body = &src[start..start + src[start..].find("\n}").unwrap()];
            body.lines()
                .filter_map(|l| l.trim().strip_prefix("pub "))
                .filter_map(|l| l.split(':').next())
                .filter(|f| !f.starts_with("struct"))
                .map(str::to_string)
                .collect()
        };
        let keys = |v: serde_json::Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };
        let ready = ReadyReport {
            warning: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(
            keys(serde_json::to_value(&ready).unwrap()),
            sorted(fields_of("ReadyReport"))
        );
        assert_eq!(
            keys(serde_json::to_value(LockdownStatus::default()).unwrap()),
            sorted(fields_of("LockdownStatus"))
        );
        assert_eq!(
            keys(serde_json::to_value(HeldTunnel::default()).unwrap()),
            sorted(fields_of("TunnelStatus"))
        );
    }
}

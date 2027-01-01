//! Kill switch, DNS leak protection and lockdown mode.
//!
//! `dybervpn up --kill-switch / --dns-leak-protection / --allow-lan` (or the
//! `[protection]` config section) and `dybervpn lockdown` are enforced here,
//! in the privileged dybervpn process, with the host firewall
//! ([`dybervpn_tunnel::firewall`]) and the system resolver
//! ([`dybervpn_tunnel::dns`]).
//!
//! Every running tunnel, and lockdown mode, leaves a small JSON record in the
//! protection state directory. The firewall policy is always computed from
//! all records together, so tunnels and lockdown can come and go
//! independently:
//!
//! * traffic outside the tunnels is blocked if lockdown is on or any tunnel
//!   has the kill switch;
//! * local-network traffic is allowed only if every source of the block
//!   allows it (the stricter setting wins);
//! * DNS is restricted if any tunnel has DNS leak protection;
//! * every tunnel's interface and server endpoints are allowed.
//!
//! A clean stop (`dybervpn down`, SIGTERM, Ctrl+C) removes the tunnel's
//! record and restores its DNS settings. A daemon that crashes or is killed
//! leaves its record behind, so its kill switch stays on (fail closed) until
//! `dybervpn down <iface>` or the next `dybervpn up` of the same tunnel.
//! Records written before a reboot no longer count (their tunnel and rules
//! are gone); only a system-wide DNS change they made is undone.

use crate::peers::parse_cidr;
use crate::pidfile;
use crate::secure_fs::{self, Visibility};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use dybervpn_protocol::Config;
use dybervpn_tunnel::dns::{self, DnsBackup};
use dybervpn_tunnel::firewall::{self, BackendState, FirewallPolicy, TunnelPermit};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Prefix of the line `dybervpn up` prints on stdout once the tunnel is
/// initialised and its protections are in place, followed by a JSON
/// [`ReadyReport`]. The desktop app waits for it.
pub const READY_MARKER: &str = "DYBERVPN_READY";

/// Systemd unit that re-installs the lockdown rules at boot (Linux).
#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/dybervpn-lockdown.service";
#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_NAME: &str = "dybervpn-lockdown.service";
/// LaunchDaemon that re-installs the lockdown rules at boot (macOS).
#[cfg(target_os = "macos")]
const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/org.dyber.vpn.lockdown.plist";
#[cfg(target_os = "macos")]
const LAUNCHD_LABEL: &str = "org.dyber.vpn.lockdown";

// ─── CLI arguments ───────────────────────────────────────────────────────────

/// `dybervpn up` protection flags. Each is OR'ed with the matching
/// `[protection]` config key.
#[derive(Args, Debug, Clone, Copy, Default)]
pub struct ProtectionArgs {
    /// Kill switch: block all traffic outside the tunnel while it is up or
    /// reconnecting, and after a crash until `dybervpn down` (also
    /// `[protection] kill_switch = true`)
    #[arg(long)]
    pub kill_switch: bool,

    /// Use the `[interface] dns` servers as the system resolvers and block
    /// DNS to any other server while the tunnel is up (also
    /// `[protection] dns_leak_protection = true`)
    #[arg(long)]
    pub dns_leak_protection: bool,

    /// With the kill switch, still allow traffic to and from local networks
    /// (also `[protection] allow_lan = true`)
    #[arg(long)]
    pub allow_lan: bool,
}

/// `dybervpn lockdown` subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum LockdownAction {
    /// Block all traffic outside DyberVPN tunnels, also while no tunnel is
    /// connected and after a reboot, until `dybervpn lockdown disable`
    Enable {
        /// Still allow traffic to and from local networks
        #[arg(long)]
        allow_lan: bool,
    },
    /// Turn lockdown mode off
    Disable,
    /// Show lockdown mode and the protections of running tunnels
    Status {
        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },
    /// Re-install the lockdown rules (run at boot by the lockdown service)
    #[command(hide = true)]
    Restore,
}

// ─── State records ───────────────────────────────────────────────────────────

/// What one tunnel asked for, kept while it runs (and after a crash).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelRecord {
    /// Config interface name (what `dybervpn down` is given).
    pub interface: String,
    /// OS name of the TUN device (differs on macOS: `utunN`).
    pub os_interface: String,
    /// PID of the daemon.
    pub pid: u32,
    /// [`firewall::boot_id`] when the record was written.
    pub boot_id: String,
    /// Kill switch requested.
    #[serde(default)]
    pub kill_switch: bool,
    /// LAN allowed by this tunnel's kill switch.
    #[serde(default)]
    pub allow_lan: bool,
    /// DNS leak protection requested.
    #[serde(default)]
    pub dns_leak_protection: bool,
    /// DNS servers of the tunnel.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// Server endpoints of the tunnel.
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
    /// How to undo the resolver change, if one was made.
    #[serde(default)]
    pub dns_backup: Option<DnsBackup>,
    /// RFC 3339 time the record was written.
    #[serde(default)]
    pub started_at: String,
}

/// Lockdown mode is on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockdownRecord {
    /// Local networks allowed.
    #[serde(default)]
    pub allow_lan: bool,
    /// RFC 3339 time it was enabled.
    #[serde(default)]
    pub enabled_at: String,
    /// How the rules are restored after a reboot (human-readable), or why
    /// they are not.
    #[serde(default)]
    pub persistence: String,
    /// True if the rules come back after a reboot.
    #[serde(default)]
    pub survives_reboot: bool,
}

/// The rules currently installed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct FirewallRecord {
    boot_id: String,
    policy: FirewallPolicy,
    #[serde(default)]
    backend: BackendState,
}

/// Printed after [`READY_MARKER`] by `dybervpn up`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadyReport {
    /// Config interface name.
    pub interface: String,
    /// OS interface name.
    pub os_interface: String,
    /// This tunnel's kill switch is on.
    pub kill_switch: bool,
    /// This tunnel's DNS leak protection is on.
    pub dns_leak_protection: bool,
    /// Local networks are reachable while traffic outside the tunnel is
    /// blocked.
    pub allow_lan: bool,
    /// Lockdown mode is on.
    pub lockdown: bool,
    /// Traffic outside the tunnels is blocked (kill switch of this or another
    /// tunnel, or lockdown).
    pub blocking: bool,
    /// DNS servers in use with DNS leak protection.
    pub dns_servers: Vec<IpAddr>,
    /// Set if the tunnel could not be registered with the protection state
    /// (only possible when it asked for no protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

// ─── Planning (before daemonizing) ──────────────────────────────────────────

/// Protections one `dybervpn up` will install, checked against the config
/// before the tunnel starts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpPlan {
    /// Config interface name.
    pub interface: String,
    /// Kill switch.
    pub kill_switch: bool,
    /// DNS leak protection.
    pub dns_leak_protection: bool,
    /// Allow LAN with the kill switch.
    pub allow_lan: bool,
    /// Server endpoints.
    pub endpoints: Vec<SocketAddr>,
    /// DNS servers (with DNS leak protection).
    pub dns_servers: Vec<IpAddr>,
}

impl UpPlan {
    fn requested(&self) -> bool {
        self.kill_switch || self.dns_leak_protection
    }
}

fn in_prefix(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let p = u32::from(prefix.min(32));
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let p = u32::from(prefix.min(128));
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Work out (and sanity-check) the protections for `config`.
pub fn plan_up(config: &Config, args: ProtectionArgs) -> Result<UpPlan> {
    let p = &config.protection;
    let kill_switch = args.kill_switch || p.kill_switch;
    let dns_leak_protection = args.dns_leak_protection || p.dns_leak_protection;
    let allow_lan = args.allow_lan || p.allow_lan;

    let mut endpoints: Vec<SocketAddr> = Vec::new();
    for peer in &config.peer {
        if let Some(ep) = peer.endpoint.as_deref() {
            if let Ok(ep) = ep.trim().parse::<SocketAddr>() {
                if !endpoints.contains(&ep) {
                    endpoints.push(ep);
                }
            }
        }
    }

    if (kill_switch || dns_leak_protection) && config.connector.is_some() {
        bail!(
            "The kill switch and DNS leak protection are for client tunnels; this is a \
             connector config ([connector])"
        );
    }
    if kill_switch && endpoints.is_empty() {
        bail!(
            "The kill switch needs at least one [[peer]] with an endpoint (it is meant for \
             client tunnels): without one, only the tunnel interface would be allowed and \
             the tunnel itself could never connect"
        );
    }

    let mut dns_servers = Vec::new();
    if dns_leak_protection {
        for s in &config.interface.dns {
            let ip: IpAddr = s
                .trim()
                .parse()
                .with_context(|| format!("[interface] dns entry {:?} is not an IP address", s))?;
            if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
                bail!(
                    "[interface] dns entry {} cannot be used as a tunnel DNS server",
                    ip
                );
            }
            if !dns_servers.contains(&ip) {
                dns_servers.push(ip);
            }
        }
        if dns_servers.is_empty() {
            bail!(
                "DNS leak protection needs the tunnel's DNS servers: set [interface] dns = \
                 [\"<server inside the tunnel>\"] in the config"
            );
        }
        let mut nets: Vec<(IpAddr, u8)> = Vec::new();
        if let Ok(net) = parse_cidr(&config.interface.address) {
            nets.push(net);
        }
        for peer in &config.peer {
            for s in peer
                .allowed_ips
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(net) = parse_cidr(s) {
                    nets.push(net);
                }
            }
        }
        for ip in &dns_servers {
            if !nets.iter().any(|(n, len)| in_prefix(*ip, *n, *len)) {
                bail!(
                    "DNS server {} is not inside the tunnel (the interface address or any \
                     peer's allowed_ips): with DNS leak protection all DNS outside the tunnel \
                     is blocked, so it could never answer",
                    ip
                );
            }
        }
    }

    Ok(UpPlan {
        interface: config.interface.name.clone(),
        kill_switch,
        dns_leak_protection,
        allow_lan,
        endpoints,
        dns_servers,
    })
}

// ─── Policy ─────────────────────────────────────────────────────────────────

/// The firewall policy for a set of records (see the module docs).
pub fn effective_policy(
    records: &[TunnelRecord],
    lockdown: Option<&LockdownRecord>,
) -> FirewallPolicy {
    let mut sorted: Vec<&TunnelRecord> = records.iter().collect();
    sorted.sort_by(|a, b| a.interface.cmp(&b.interface));

    let mut blockers: Vec<bool> = Vec::new();
    if let Some(l) = lockdown {
        blockers.push(l.allow_lan);
    }
    for r in &sorted {
        if r.kill_switch {
            blockers.push(r.allow_lan);
        }
    }
    FirewallPolicy {
        block_all: !blockers.is_empty(),
        allow_lan: !blockers.is_empty() && blockers.iter().all(|a| *a),
        block_dns: sorted.iter().any(|r| r.dns_leak_protection),
        persistent: lockdown.is_some(),
        tunnels: sorted
            .iter()
            .filter(|r| !r.os_interface.is_empty())
            .map(|r| TunnelPermit {
                interface: r.os_interface.clone(),
                endpoints: r.endpoints.clone(),
                dns_servers: if r.dns_leak_protection {
                    r.dns_servers.clone()
                } else {
                    Vec::new()
                },
            })
            .collect(),
    }
}

// ─── Backend (system calls; faked in tests) ─────────────────────────────────

/// Whether lockdown rules come back after a reboot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootPersistence {
    /// They do.
    pub survives_reboot: bool,
    /// How, or why not.
    pub description: String,
}

/// Everything that touches the host.
pub trait Backend {
    /// Current [`firewall::boot_id`].
    fn boot_id(&self) -> String;
    /// [`firewall::same_boot`].
    fn same_boot(&self, a: &str, b: &str) -> bool {
        firewall::same_boot(a, b)
    }
    /// Install `policy` ([`firewall::apply`]).
    fn apply_firewall(&mut self, policy: &FirewallPolicy, state: &mut BackendState) -> Result<()>;
    /// [`dns::set_tunnel_dns`].
    fn set_dns(
        &mut self,
        os_interface: &str,
        servers: &[IpAddr],
        inherited: Option<DnsBackup>,
    ) -> Result<DnsBackup>;
    /// [`dns::restore_dns`].
    fn restore_dns(&mut self, backup: &DnsBackup) -> Result<()>;
    /// True if `pid` is (or may be) a running dybervpn process.
    fn process_running(&self, pid: u32) -> bool;
    /// True if persistent rules survive a reboot without a boot hook
    /// (Windows persistent WFP filters).
    fn persistent_rules_survive_reboot(&self) -> bool;
    /// Make the lockdown rules come back at boot.
    fn install_boot_hook(&mut self) -> BootPersistence;
    /// Undo [`Backend::install_boot_hook`].
    fn remove_boot_hook(&mut self) -> Result<()>;
}

/// The real host.
pub struct SystemBackend;

impl Backend for SystemBackend {
    fn boot_id(&self) -> String {
        firewall::boot_id()
    }

    fn apply_firewall(&mut self, policy: &FirewallPolicy, state: &mut BackendState) -> Result<()> {
        firewall::apply(policy, state).map_err(|e| anyhow::anyhow!(e))
    }

    fn set_dns(
        &mut self,
        os_interface: &str,
        servers: &[IpAddr],
        inherited: Option<DnsBackup>,
    ) -> Result<DnsBackup> {
        dns::set_tunnel_dns(os_interface, servers, inherited).map_err(|e| anyhow::anyhow!(e))
    }

    fn restore_dns(&mut self, backup: &DnsBackup) -> Result<()> {
        dns::restore_dns(backup).map_err(|e| anyhow::anyhow!(e))
    }

    fn process_running(&self, pid: u32) -> bool {
        if pid == std::process::id() {
            return true;
        }
        match i32::try_from(pid) {
            Ok(p) => matches!(
                pidfile::process_state(p),
                pidfile::ProcessState::Dybervpn | pidfile::ProcessState::Unknown
            ),
            Err(_) => false,
        }
    }

    fn persistent_rules_survive_reboot(&self) -> bool {
        cfg!(windows)
    }

    fn install_boot_hook(&mut self) -> BootPersistence {
        install_boot_hook_impl()
    }

    fn remove_boot_hook(&mut self) -> Result<()> {
        remove_boot_hook_impl()
    }
}

/// systemd unit that runs `<exe> lockdown restore` early at boot.
pub fn systemd_unit(exe: &Path) -> Option<String> {
    let exe = exe.to_str()?;
    if exe.is_empty()
        || !exe.starts_with('/')
        || exe
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '%' | '\''))
    {
        return None;
    }
    Some(format!(
        "# Installed by `dybervpn lockdown enable`; removed by `dybervpn lockdown disable`.\n\
         [Unit]\n\
         Description=DyberVPN lockdown mode (block traffic outside DyberVPN tunnels)\n\
         Documentation=https://github.com/dyber-pqc/DyberVPN/blob/main/docs/network-protection.md\n\
         DefaultDependencies=no\n\
         Wants=network-pre.target\n\
         Before=network-pre.target shutdown.target\n\
         After=local-fs.target\n\
         Conflicts=shutdown.target\n\
         RequiresMountsFor=/var/lib/dybervpn\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart=\"{exe}\" lockdown restore\n\
         \n\
         [Install]\n\
         WantedBy=sysinit.target\n"
    ))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// launchd plist that runs `<exe> lockdown restore` at boot.
pub fn launchd_plist(exe: &Path) -> Option<String> {
    let exe = exe.to_str()?;
    if !exe.starts_with('/') || exe.chars().any(char::is_control) {
        return None;
    }
    Some(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>org.dyber.vpn.lockdown</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         \t\t<string>{}</string>\n\
         \t\t<string>lockdown</string>\n\
         \t\t<string>restore</string>\n\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         </dict>\n\
         </plist>\n",
        xml_escape(exe)
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_quiet(program: &str, args: &[&str]) -> Result<()> {
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("Could not run {}", program))?;
    if !out.status.success() {
        bail!(
            "{} {} failed: {}",
            program,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_boot_hook_impl() -> BootPersistence {
    let not = |why: String| BootPersistence {
        survives_reboot: false,
        description: format!("rules last until reboot: {}", why),
    };
    if !Path::new("/run/systemd/system").exists() {
        return not("systemd is not running, so no boot service was installed".into());
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return not(format!("cannot find the dybervpn binary ({})", e)),
    };
    let Some(unit) = systemd_unit(&exe) else {
        return not(format!(
            "the binary path {} cannot be used in a systemd unit",
            exe.display()
        ));
    };
    let result = secure_fs::write_atomic(
        Path::new(SYSTEMD_UNIT_PATH),
        unit.as_bytes(),
        Visibility::Public,
    )
    .context("Could not write the systemd unit")
    .and_then(|()| run_quiet("systemctl", &["daemon-reload"]))
    .and_then(|()| run_quiet("systemctl", &["enable", SYSTEMD_UNIT_NAME]));
    match result {
        Ok(()) => BootPersistence {
            survives_reboot: true,
            description: format!("restored at boot by {}", SYSTEMD_UNIT_NAME),
        },
        Err(e) => not(format!("{:#}", e)),
    }
}

#[cfg(target_os = "linux")]
fn remove_boot_hook_impl() -> Result<()> {
    if !Path::new(SYSTEMD_UNIT_PATH).exists() {
        return Ok(());
    }
    let _ = run_quiet("systemctl", &["disable", SYSTEMD_UNIT_NAME]);
    fs::remove_file(SYSTEMD_UNIT_PATH)
        .with_context(|| format!("Could not remove {}", SYSTEMD_UNIT_PATH))?;
    let _ = run_quiet("systemctl", &["daemon-reload"]);
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_boot_hook_impl() -> BootPersistence {
    let not = |why: String| BootPersistence {
        survives_reboot: false,
        description: format!("rules last until reboot: {}", why),
    };
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return not(format!("cannot find the dybervpn binary ({})", e)),
    };
    let Some(plist) = launchd_plist(&exe) else {
        return not(format!("unusable binary path {}", exe.display()));
    };
    match secure_fs::write_atomic(
        Path::new(LAUNCHD_PLIST_PATH),
        plist.as_bytes(),
        Visibility::Public,
    ) {
        Ok(()) => BootPersistence {
            survives_reboot: true,
            description: format!(
                "restored at boot by the LaunchDaemon {} (traffic may flow briefly at boot \
                 before launchd starts it)",
                LAUNCHD_LABEL
            ),
        },
        Err(e) => not(format!("could not write {}: {}", LAUNCHD_PLIST_PATH, e)),
    }
}

#[cfg(target_os = "macos")]
fn remove_boot_hook_impl() -> Result<()> {
    if !Path::new(LAUNCHD_PLIST_PATH).exists() {
        return Ok(());
    }
    let _ = run_quiet(
        "launchctl",
        &["bootout", &format!("system/{}", LAUNCHD_LABEL)],
    );
    fs::remove_file(LAUNCHD_PLIST_PATH)
        .with_context(|| format!("Could not remove {}", LAUNCHD_PLIST_PATH))
}

#[cfg(windows)]
fn install_boot_hook_impl() -> BootPersistence {
    BootPersistence {
        survives_reboot: true,
        description: "persistent WFP filters, restored by Windows at boot".into(),
    }
}

#[cfg(windows)]
fn remove_boot_hook_impl() -> Result<()> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install_boot_hook_impl() -> BootPersistence {
    BootPersistence {
        survives_reboot: false,
        description: "rules last until reboot".into(),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn remove_boot_hook_impl() -> Result<()> {
    Ok(())
}

// ─── State directory ────────────────────────────────────────────────────────

/// Where the records live.
pub fn state_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/var/lib/dybervpn/protection")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/DyberVPN/protection")
    }
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("DyberVPN")
            .join("protection")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        PathBuf::from("/var/db/dybervpn/protection")
    }
}

/// The record files.
pub struct Store {
    dir: PathBuf,
}

/// Exclusive access to the store (a lock file), released on drop.
struct StoreLock {
    path: PathBuf,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn check_dir_secure(dir: &Path) -> Result<()> {
    let md = fs::symlink_metadata(dir)
        .with_context(|| format!("Cannot stat state directory {}", dir.display()))?;
    if !md.file_type().is_dir() {
        bail!(
            "State directory {} is not a directory (symlink?) — refusing to use it",
            dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() cannot fail.
        let me = unsafe { libc::geteuid() };
        if md.uid() != 0 && md.uid() != me {
            bail!(
                "State directory {} is owned by uid {} — refusing to use it",
                dir.display(),
                md.uid()
            );
        }
        if md.mode() & 0o022 != 0 {
            bail!(
                "State directory {} is group/world-writable — refusing to use it",
                dir.display()
            );
        }
    }
    Ok(())
}

impl Store {
    /// The system store, created if needed.
    pub fn system() -> Result<Self> {
        let dir = state_dir();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(parent) = dir.parent() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(parent)
                    .with_context(|| format!("Cannot create {}", parent.display()))?;
            }
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "Cannot create the protection state directory {} (run as root)",
                            dir.display()
                        )
                    })
                }
            }
        }
        #[cfg(windows)]
        {
            let existed = dir.exists();
            fs::create_dir_all(&dir).with_context(|| {
                format!("Cannot create {} (run as Administrator)", dir.display())
            })?;
            if !existed {
                secure_fs::windows_acl::restrict_admin_dir(&dir).with_context(|| {
                    format!("Cannot secure {} (run as Administrator)", dir.display())
                })?;
            }
        }
        check_dir_secure(&dir)?;
        Ok(Self { dir })
    }

    /// The system store if it exists (nothing was ever recorded otherwise).
    pub fn system_if_exists() -> Result<Option<Self>> {
        let dir = state_dir();
        if !dir.exists() {
            return Ok(None);
        }
        check_dir_secure(&dir)?;
        Ok(Some(Self { dir }))
    }

    #[cfg(test)]
    fn at(dir: &Path) -> Self {
        fs::create_dir_all(dir).unwrap();
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn lock(&self) -> Result<StoreLock> {
        let path = self.dir.join(".lock");
        let start = Instant::now();
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(StoreLock { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder: Option<i32> = fs::read_to_string(&path)
                        .ok()
                        .and_then(|s| s.trim().parse().ok());
                    let old = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(60));
                    let dead = holder.is_some_and(|pid| {
                        pid as u32 != std::process::id()
                            && pidfile::process_state(pid) == pidfile::ProcessState::NotRunning
                    });
                    if (old || dead) && fs::remove_file(&path).is_ok() {
                        continue;
                    }
                    if start.elapsed() > Duration::from_secs(30) {
                        bail!(
                            "{} is held by another dybervpn process (PID {:?})",
                            path.display(),
                            holder
                        );
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(e).with_context(|| format!("Cannot create {}", path.display()))
                }
            }
        }
    }

    fn read<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
        let path = self.dir.join(name);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!("Cannot read {}: {}", path.display(), e);
                return None;
            }
        };
        match serde_json::from_str(&text) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("Ignoring unreadable state file {}: {}", path.display(), e);
                None
            }
        }
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let path = self.dir.join(name);
        let json = serde_json::to_vec_pretty(value)?;
        secure_fs::write_atomic(&path, &json, Visibility::Public)
            .with_context(|| format!("Cannot write {}", path.display()))
    }

    fn remove(&self, name: &str) -> Result<()> {
        let path = self.dir.join(name);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("Cannot remove {}", path.display()))
            }
            _ => Ok(()),
        }
    }

    fn record_name(interface: &str) -> String {
        format!("tunnel-{}.json", interface)
    }

    fn records(&self) -> Vec<TunnelRecord> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("tunnel-") && name.ends_with(".json") {
                if let Some(r) = self.read::<TunnelRecord>(&name) {
                    if Store::record_name(&r.interface) == name {
                        out.push(r);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.interface.cmp(&b.interface));
        out
    }

    fn write_record(&self, r: &TunnelRecord) -> Result<()> {
        self.write(&Store::record_name(&r.interface), r)
    }

    fn remove_record(&self, interface: &str) -> Result<()> {
        self.remove(&Store::record_name(interface))
    }

    fn lockdown(&self) -> Option<LockdownRecord> {
        self.read("lockdown.json")
    }

    fn firewall(&self) -> Option<FirewallRecord> {
        self.read("firewall.json")
    }
}

// ─── Operations ─────────────────────────────────────────────────────────────

/// Drop records from before a reboot (restoring a system-wide DNS change
/// they made) and return the ones from this boot.
fn sweep(store: &Store, backend: &mut dyn Backend) -> Vec<TunnelRecord> {
    let boot = backend.boot_id();
    let mut live = Vec::new();
    for r in store.records() {
        if backend.same_boot(&r.boot_id, &boot) {
            live.push(r);
            continue;
        }
        if let Some(b) = r.dns_backup.as_ref().filter(|b| b.is_global()) {
            if let Err(e) = backend.restore_dns(b) {
                tracing::warn!(
                    "Could not restore the DNS settings tunnel '{}' changed before the last \
                     reboot: {:#}",
                    r.interface,
                    e
                );
                continue;
            }
        }
        tracing::info!(
            "Removing protection state of tunnel '{}' from before the last reboot",
            r.interface
        );
        let _ = store.remove_record(&r.interface);
    }
    live
}

/// Bring the installed rules in line with `records` + `lockdown`. Without
/// `force`, nothing is done if the rules are already what they should be.
fn sync_firewall(
    store: &Store,
    backend: &mut dyn Backend,
    records: &[TunnelRecord],
    lockdown: Option<&LockdownRecord>,
    force: bool,
) -> Result<FirewallPolicy> {
    let policy = effective_policy(records, lockdown);
    let boot = backend.boot_id();
    let prev = store.firewall();
    let (installed, mut state) = match prev {
        Some(p) if backend.same_boot(&p.boot_id, &boot) => (Some(p.policy), p.backend),
        Some(p) if p.policy.persistent && backend.persistent_rules_survive_reboot() => {
            (Some(p.policy), BackendState::default())
        }
        _ => (None, BackendState::default()),
    };
    let nothing_installed = installed.as_ref().is_none_or(FirewallPolicy::is_empty);
    if policy.is_empty() && nothing_installed {
        store.remove("firewall.json")?;
        return Ok(policy);
    }
    if !force && installed.as_ref() == Some(&policy) {
        return Ok(policy);
    }
    backend.apply_firewall(&policy, &mut state)?;
    if policy.is_empty() {
        store.remove("firewall.json")?;
    } else {
        store.write(
            "firewall.json",
            &FirewallRecord {
                boot_id: boot,
                policy: policy.clone(),
                backend: state,
            },
        )?;
    }
    Ok(policy)
}

fn take_record(records: &mut Vec<TunnelRecord>, interface: &str) -> Option<TunnelRecord> {
    let i = records.iter().position(|r| r.interface == interface)?;
    Some(records.remove(i))
}

/// Undo a failed [`activate`]: put the previous record (of a crashed run)
/// back and re-sync the firewall.
fn rollback(
    store: &Store,
    backend: &mut dyn Backend,
    records: &mut Vec<TunnelRecord>,
    interface: &str,
    previous: Option<TunnelRecord>,
    lockdown: Option<&LockdownRecord>,
) {
    let _ = take_record(records, interface);
    let _ = store.remove_record(interface);
    if let Some(prev) = previous {
        let _ = store.write_record(&prev);
        records.push(prev);
    }
    if let Err(e) = sync_firewall(store, backend, records, lockdown, false) {
        tracing::warn!("Could not restore the previous firewall rules: {:#}", e);
    }
}

/// Register a tunnel that has just come up and install its protections.
fn activate(
    store: &Store,
    backend: &mut dyn Backend,
    plan: &UpPlan,
    os_interface: &str,
    pid: u32,
) -> Result<ReadyReport> {
    let _lock = store.lock()?;
    let mut records = sweep(store, backend);
    let lockdown = store.lockdown();
    let previous = take_record(&mut records, &plan.interface);
    if let Some(p) = &previous {
        if p.pid != pid && backend.process_running(p.pid) {
            bail!(
                "Tunnel '{}' is already registered by running process {}",
                plan.interface,
                p.pid
            );
        }
    }

    if plan.dns_leak_protection {
        if let Some(other) = records
            .iter()
            .find(|r| r.dns_backup.as_ref().is_some_and(DnsBackup::is_global))
        {
            bail!(
                "DNS leak protection is already active for tunnel '{}', and on this system \
                 it changes the system-wide resolver, which only one tunnel can own at a time. \
                 Disconnect '{}' first.",
                other.interface,
                other.interface
            );
        }
    }

    // Keep a crashed run's DNS backup until it has been used or restored.
    let inherited_dns = previous.as_ref().and_then(|p| p.dns_backup.clone());
    let mut record = TunnelRecord {
        interface: plan.interface.clone(),
        os_interface: os_interface.to_string(),
        pid,
        boot_id: backend.boot_id(),
        kill_switch: plan.kill_switch,
        allow_lan: plan.allow_lan,
        dns_leak_protection: plan.dns_leak_protection,
        dns_servers: plan.dns_servers.clone(),
        endpoints: plan.endpoints.clone(),
        dns_backup: inherited_dns.clone(),
        started_at: chrono::Utc::now().to_rfc3339(),
    };
    store.write_record(&record)?;
    records.push(record.clone());

    // Firewall first, so nothing leaks while the resolver changes.
    let policy = match sync_firewall(
        store,
        backend,
        &records,
        lockdown.as_ref(),
        plan.requested(),
    ) {
        Ok(p) => p,
        Err(e) => {
            rollback(
                store,
                backend,
                &mut records,
                &plan.interface,
                previous,
                lockdown.as_ref(),
            );
            return Err(e.context("Could not install the firewall rules"));
        }
    };

    if plan.dns_leak_protection {
        match backend.set_dns(os_interface, &plan.dns_servers, inherited_dns) {
            Ok(b) => {
                record.dns_backup = Some(b);
                if let Err(e) = store.write_record(&record) {
                    if let Some(b) = &record.dns_backup {
                        let _ = backend.restore_dns(b);
                    }
                    rollback(
                        store,
                        backend,
                        &mut records,
                        &plan.interface,
                        previous,
                        lockdown.as_ref(),
                    );
                    return Err(e);
                }
            }
            Err(e) => {
                rollback(
                    store,
                    backend,
                    &mut records,
                    &plan.interface,
                    previous,
                    lockdown.as_ref(),
                );
                return Err(e.context("Could not set the tunnel's DNS servers"));
            }
        }
    } else if let Some(old) = inherited_dns {
        // The crashed run had DNS protection and this one does not.
        if let Err(e) = backend.restore_dns(&old) {
            tracing::warn!(
                "Could not restore DNS settings of the previous run: {:#}",
                e
            );
        } else {
            record.dns_backup = None;
            store.write_record(&record)?;
        }
    }

    Ok(ReadyReport {
        interface: plan.interface.clone(),
        os_interface: os_interface.to_string(),
        kill_switch: plan.kill_switch && policy.block_all,
        dns_leak_protection: plan.dns_leak_protection && policy.block_dns,
        allow_lan: policy.block_all && policy.allow_lan,
        lockdown: lockdown.is_some(),
        blocking: policy.block_all,
        dns_servers: if plan.dns_leak_protection {
            plan.dns_servers.clone()
        } else {
            Vec::new()
        },
        warning: None,
    })
}

/// Remove a tunnel's record: restore its DNS settings and re-sync the
/// firewall. Returns false if there was no record. Refuses while the
/// tunnel's daemon (other than this process) is still running.
fn release(store: &Store, backend: &mut dyn Backend, interface: &str) -> Result<bool> {
    let _lock = store.lock()?;
    let mut records = sweep(store, backend);
    let lockdown = store.lockdown();
    let Some(rec) = take_record(&mut records, interface) else {
        sync_firewall(store, backend, &records, lockdown.as_ref(), false)?;
        return Ok(false);
    };
    if rec.pid != std::process::id() && backend.process_running(rec.pid) {
        bail!(
            "Tunnel '{}' is still running (PID {}); its protections stay on until it stops",
            interface,
            rec.pid
        );
    }

    let mut dns_error = None;
    if let Some(b) = &rec.dns_backup {
        if let Err(e) = backend.restore_dns(b) {
            dns_error = Some(e);
        }
    }
    match &dns_error {
        None => store.remove_record(interface)?,
        Some(_) => {
            // Keep the backup for a later retry, but stop enforcing.
            let pending = TunnelRecord {
                kill_switch: false,
                dns_leak_protection: false,
                ..rec.clone()
            };
            store.write_record(&pending)?;
        }
    }
    let fw = sync_firewall(store, backend, &records, lockdown.as_ref(), false);
    if let Some(e) = dns_error {
        return Err(e.context(format!(
            "Could not restore the DNS settings changed by tunnel '{}' (run `dybervpn down {}` \
             again to retry)",
            interface, interface
        )));
    }
    fw.context("Could not update the firewall rules")?;
    Ok(true)
}

fn lockdown_enable(
    store: &Store,
    backend: &mut dyn Backend,
    allow_lan: bool,
) -> Result<LockdownRecord> {
    let _lock = store.lock()?;
    let records = sweep(store, backend);
    let prev = store.lockdown();
    let mut rec = LockdownRecord {
        allow_lan,
        enabled_at: chrono::Utc::now().to_rfc3339(),
        persistence: String::new(),
        survives_reboot: false,
    };
    store.write("lockdown.json", &rec)?;
    if let Err(e) = sync_firewall(store, backend, &records, Some(&rec), true) {
        match &prev {
            Some(p) => {
                let _ = store.write("lockdown.json", p);
            }
            None => {
                let _ = store.remove("lockdown.json");
            }
        }
        let _ = sync_firewall(store, backend, &records, prev.as_ref(), false);
        return Err(e.context("Could not install the lockdown rules"));
    }
    let hook = backend.install_boot_hook();
    rec.persistence = hook.description;
    rec.survives_reboot = hook.survives_reboot;
    store.write("lockdown.json", &rec)?;
    Ok(rec)
}

fn lockdown_disable(store: &Store, backend: &mut dyn Backend) -> Result<bool> {
    let _lock = store.lock()?;
    let records = sweep(store, backend);
    let Some(prev) = store.lockdown() else {
        // Not on; still make sure no stale rules or boot hook remain.
        sync_firewall(store, backend, &records, None, false)?;
        backend.remove_boot_hook()?;
        return Ok(false);
    };
    store.remove("lockdown.json")?;
    if let Err(e) = sync_firewall(store, backend, &records, None, false) {
        let _ = store.write("lockdown.json", &prev);
        return Err(e.context("Could not remove the lockdown rules"));
    }
    backend.remove_boot_hook()?;
    Ok(true)
}

fn lockdown_restore(store: &Store, backend: &mut dyn Backend) -> Result<FirewallPolicy> {
    let _lock = store.lock()?;
    let records = sweep(store, backend);
    let lockdown = store.lockdown();
    let force = lockdown.is_some();
    sync_firewall(store, backend, &records, lockdown.as_ref(), force)
}

/// `dybervpn lockdown status --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockdownStatus {
    /// Lockdown mode is on.
    pub enabled: bool,
    /// Local networks allowed in lockdown mode.
    pub allow_lan: bool,
    /// The lockdown rules come back after a reboot.
    pub survives_reboot: bool,
    /// How they come back, or why not.
    pub persistence: String,
    /// DyberVPN firewall rules are installed now.
    pub firewall_active: bool,
    /// Traffic outside the tunnels is blocked now.
    pub blocking: bool,
    /// Tunnels with recorded protections.
    pub tunnels: Vec<TunnelStatus>,
}

/// One tunnel in [`LockdownStatus`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    /// Config interface name.
    pub interface: String,
    /// Kill switch on.
    pub kill_switch: bool,
    /// DNS leak protection on.
    pub dns_leak_protection: bool,
    /// LAN allowed by its kill switch.
    pub allow_lan: bool,
    /// Its daemon is running (false: it crashed or was killed and its kill
    /// switch is holding until `dybervpn down`).
    pub running: bool,
}

fn status(store: &Store, backend: &mut dyn Backend) -> LockdownStatus {
    let boot = backend.boot_id();
    let records: Vec<TunnelRecord> = store
        .records()
        .into_iter()
        .filter(|r| backend.same_boot(&r.boot_id, &boot))
        .collect();
    let lockdown = store.lockdown();
    let installed = store.firewall().filter(|f| {
        backend.same_boot(&f.boot_id, &boot)
            || (f.policy.persistent && backend.persistent_rules_survive_reboot())
    });
    LockdownStatus {
        enabled: lockdown.is_some(),
        allow_lan: lockdown.as_ref().is_some_and(|l| l.allow_lan),
        survives_reboot: lockdown.as_ref().is_some_and(|l| l.survives_reboot),
        persistence: lockdown
            .as_ref()
            .map(|l| l.persistence.clone())
            .unwrap_or_default(),
        firewall_active: installed.as_ref().is_some_and(|f| !f.policy.is_empty()),
        blocking: installed.as_ref().is_some_and(|f| f.policy.block_all),
        tunnels: records
            .iter()
            .map(|r| TunnelStatus {
                interface: r.interface.clone(),
                kill_switch: r.kill_switch,
                dns_leak_protection: r.dns_leak_protection,
                allow_lan: r.allow_lan,
                running: backend.process_running(r.pid),
            })
            .collect(),
    }
}

// ─── Entry points used by main.rs ───────────────────────────────────────────

fn print_ready(report: &ReadyReport) {
    let json = serde_json::to_string(report).unwrap_or_else(|_| "{}".into());
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{} {}", READY_MARKER, json);
    let _ = out.flush();
}

/// After `Daemon::init`: install this tunnel's protections and print the
/// ready line. An error means a requested protection is not in place and
/// the tunnel must not run.
pub fn on_tunnel_up(plan: &UpPlan, os_interface: Option<&str>) -> Result<()> {
    let os_interface = os_interface.unwrap_or(&plan.interface).to_string();
    let attempt = Store::system().and_then(|store| {
        activate(
            &store,
            &mut SystemBackend,
            plan,
            &os_interface,
            std::process::id(),
        )
    });
    let report = match attempt {
        Ok(r) => r,
        Err(e) if !plan.requested() => {
            // Nothing was asked for; the tunnel works unless lockdown is on.
            let warning = format!(
                "Could not register the tunnel with network protection (needed only under \
                 lockdown mode or another tunnel's kill switch): {:#}",
                e
            );
            tracing::warn!("{}", warning);
            ReadyReport {
                interface: plan.interface.clone(),
                os_interface,
                kill_switch: false,
                dns_leak_protection: false,
                allow_lan: false,
                lockdown: false,
                blocking: false,
                dns_servers: Vec::new(),
                warning: Some(warning),
            }
        }
        Err(e) => return Err(e),
    };
    if report.kill_switch {
        tracing::info!(
            "Kill switch on: traffic outside '{}' is blocked{}",
            report.os_interface,
            if report.allow_lan {
                " (local networks allowed)"
            } else {
                ""
            }
        );
    } else if report.blocking {
        tracing::info!("Traffic outside DyberVPN tunnels is blocked (lockdown or another tunnel)");
    }
    if report.dns_leak_protection {
        tracing::info!(
            "DNS leak protection on: resolvers set to {:?}, other DNS blocked",
            report.dns_servers
        );
    }
    print_ready(&report);
    Ok(())
}

/// After the daemon stopped cleanly: remove its protections.
pub fn on_tunnel_stopped(interface: &str) {
    let result = Store::system_if_exists().and_then(|store| match store {
        Some(store) => release(&store, &mut SystemBackend, interface),
        None => Ok(false),
    });
    match result {
        Ok(true) => tracing::info!("Network protections of '{}' removed", interface),
        Ok(false) => {}
        Err(e) => tracing::warn!(
            "Could not remove network protections of '{}': {:#}",
            interface,
            e
        ),
    }
}

/// `dybervpn down`: remove what the tunnel left behind (its kill switch and
/// DNS changes stay in place after a crash until this runs, and so do the
/// endpoint bypass routes of a killed full-tunnel daemon).
pub fn on_down(interface: &str) -> Result<()> {
    let swept = dybervpn_tunnel::routes::sweep_stale();
    if swept > 0 {
        println!(
            "Removed {} endpoint route(s) left by a tunnel that did not stop cleanly",
            swept
        );
    }
    let Some(store) = Store::system_if_exists()? else {
        return Ok(());
    };
    if release(&store, &mut SystemBackend, interface)? {
        println!(
            "Removed the network protections (kill switch / DNS) of tunnel '{}'",
            interface
        );
    }
    Ok(())
}

/// `dybervpn lockdown ...`
pub fn cmd_lockdown(action: LockdownAction) -> Result<()> {
    let mut backend = SystemBackend;
    match action {
        LockdownAction::Enable { allow_lan } => {
            let store = Store::system()?;
            let rec = lockdown_enable(&store, &mut backend, allow_lan)?;
            println!(
                "Lockdown mode is on: traffic outside DyberVPN tunnels is blocked{}, also \
                 while no tunnel is connected.",
                if allow_lan {
                    " (local networks allowed)"
                } else {
                    ""
                }
            );
            println!("Persistence: {}", rec.persistence);
            println!("Turn it off with: dybervpn lockdown disable");
        }
        LockdownAction::Disable => {
            let Some(store) = Store::system_if_exists()? else {
                println!("Lockdown mode is off.");
                return Ok(());
            };
            if lockdown_disable(&store, &mut backend)? {
                println!("Lockdown mode is off.");
            } else {
                println!("Lockdown mode was not on.");
            }
            let st = status(&store, &mut backend);
            if st.blocking {
                println!(
                    "Traffic outside the tunnels is still blocked by the kill switch of: {}",
                    st.tunnels
                        .iter()
                        .filter(|t| t.kill_switch)
                        .map(|t| t.interface.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        LockdownAction::Status { json } => {
            let st = match Store::system_if_exists()? {
                Some(store) => status(&store, &mut backend),
                None => LockdownStatus {
                    enabled: false,
                    allow_lan: false,
                    survives_reboot: false,
                    persistence: String::new(),
                    firewall_active: false,
                    blocking: false,
                    tunnels: Vec::new(),
                },
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "Lockdown mode: {}",
                    if st.enabled {
                        if st.allow_lan {
                            "on (local networks allowed)"
                        } else {
                            "on"
                        }
                    } else {
                        "off"
                    }
                );
                if st.enabled {
                    println!("  {}", st.persistence);
                }
                println!(
                    "Traffic outside tunnels: {}",
                    if st.blocking { "blocked" } else { "allowed" }
                );
                for t in &st.tunnels {
                    println!(
                        "  {}: kill switch {}, DNS leak protection {}{}",
                        t.interface,
                        if t.kill_switch { "on" } else { "off" },
                        if t.dns_leak_protection { "on" } else { "off" },
                        if t.running {
                            ""
                        } else {
                            " (not running: holding until `dybervpn down`)"
                        }
                    );
                }
            }
        }
        LockdownAction::Restore => {
            let Some(store) = Store::system_if_exists()? else {
                return Ok(());
            };
            let policy = lockdown_restore(&store, &mut backend)?;
            if policy.block_all {
                tracing::info!("Lockdown rules re-installed");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[derive(Default)]
    struct Fake {
        boot: String,
        applied: Vec<FirewallPolicy>,
        fail_firewall: bool,
        fail_dns: bool,
        dns_set: Vec<(String, Vec<IpAddr>, Option<DnsBackup>)>,
        dns_restored: Vec<DnsBackup>,
        global_dns: bool,
        running: HashSet<u32>,
        hook_installed: bool,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                boot: "linux:boot-1".into(),
                ..Default::default()
            }
        }
        fn last(&self) -> &FirewallPolicy {
            self.applied.last().expect("firewall applied")
        }
    }

    impl Backend for Fake {
        fn boot_id(&self) -> String {
            self.boot.clone()
        }
        fn apply_firewall(
            &mut self,
            policy: &FirewallPolicy,
            state: &mut BackendState,
        ) -> Result<()> {
            if self.fail_firewall {
                bail!("nft: permission denied");
            }
            state.pf_token = (!policy.is_empty()).then(|| "42".into());
            self.applied.push(policy.clone());
            Ok(())
        }
        fn set_dns(
            &mut self,
            iface: &str,
            servers: &[IpAddr],
            inherited: Option<DnsBackup>,
        ) -> Result<DnsBackup> {
            if self.fail_dns {
                bail!("resolvectl failed");
            }
            self.dns_set
                .push((iface.to_string(), servers.to_vec(), inherited.clone()));
            Ok(match inherited {
                Some(b) if b.is_global() => b,
                _ if self.global_dns => DnsBackup::ResolvConf {
                    original: dns::ResolvConfOriginal::File {
                        contents: "nameserver 192.168.1.1\n".into(),
                    },
                },
                _ => DnsBackup::Resolved {
                    interface: iface.to_string(),
                },
            })
        }
        fn restore_dns(&mut self, backup: &DnsBackup) -> Result<()> {
            self.dns_restored.push(backup.clone());
            Ok(())
        }
        fn process_running(&self, pid: u32) -> bool {
            self.running.contains(&pid)
        }
        fn persistent_rules_survive_reboot(&self) -> bool {
            false
        }
        fn install_boot_hook(&mut self) -> BootPersistence {
            self.hook_installed = true;
            BootPersistence {
                survives_reboot: true,
                description: "test hook".into(),
            }
        }
        fn remove_boot_hook(&mut self) -> Result<()> {
            self.hook_installed = false;
            Ok(())
        }
    }

    fn temp_store(name: &str) -> (Store, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("dybervpn-protect-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        (Store::at(&dir), dir)
    }

    fn plan(iface: &str, ks: bool, dns: bool) -> UpPlan {
        UpPlan {
            interface: iface.into(),
            kill_switch: ks,
            dns_leak_protection: dns,
            allow_lan: false,
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            dns_servers: if dns {
                vec!["10.200.200.1".parse().unwrap()]
            } else {
                Vec::new()
            },
        }
    }

    const PID_A: u32 = 4001;
    const PID_B: u32 = 4002;

    fn client_config(extra: &str) -> Config {
        let text = format!(
            r#"
[interface]
private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
address = "10.200.200.2/24"
mode = "classic"
dns = ["10.200.200.1"]
{extra}

[[peer]]
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
endpoint = "192.0.2.1:51820"
allowed_ips = "0.0.0.0/0, 172.20.0.0/16"
"#
        );
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn plan_merges_flags_and_config() {
        let c = client_config("");
        let p = plan_up(&c, ProtectionArgs::default()).unwrap();
        assert!(!p.requested());
        assert_eq!(p.endpoints, vec!["192.0.2.1:51820".parse().unwrap()]);

        let p = plan_up(
            &c,
            ProtectionArgs {
                kill_switch: true,
                dns_leak_protection: true,
                allow_lan: true,
            },
        )
        .unwrap();
        assert!(p.kill_switch && p.dns_leak_protection && p.allow_lan);
        assert_eq!(
            p.dns_servers,
            vec!["10.200.200.1".parse::<IpAddr>().unwrap()]
        );

        let mut c = client_config("");
        c.protection.kill_switch = true;
        assert!(plan_up(&c, ProtectionArgs::default()).unwrap().kill_switch);
    }

    /// Full tunnel with the kill switch: every endpoint that gets a bypass
    /// route (outside the tunnel) is one the firewall lets through, on any
    /// interface.
    #[test]
    fn kill_switch_permits_the_bypassed_endpoints() {
        use dybervpn_tunnel::routes;
        let mut c = client_config("");
        c.protection.kill_switch = true;
        let plan = plan_up(&c, ProtectionArgs::default()).unwrap();

        // What the daemon routes (convert_config parses the same strings).
        let allowed: Vec<(IpAddr, u8)> = c
            .peer
            .iter()
            .flat_map(|p| p.allowed_ips.split(','))
            .map(|s| parse_cidr(s).unwrap())
            .collect();
        let endpoints: Vec<IpAddr> = c
            .peer
            .iter()
            .filter_map(|p| p.endpoint.as_deref())
            .map(|e| e.parse::<SocketAddr>().unwrap().ip())
            .collect();
        let bypassed = routes::bypass_needed(endpoints, &routes::tunnel_routes(allowed));
        assert!(!bypassed.is_empty(), "a full tunnel captures the endpoint");

        let permitted: Vec<IpAddr> = plan.endpoints.iter().map(|e| e.ip()).collect();
        for ip in &bypassed {
            assert!(permitted.contains(ip), "{} is bypassed but blocked", ip);
        }

        // The firewall exceptions name the endpoint only, not an interface,
        // so they hold whichever uplink the bypass route uses.
        let rec = TunnelRecord {
            interface: "dvpn0".into(),
            os_interface: "dvpn0".into(),
            pid: 1,
            boot_id: "b".into(),
            kill_switch: true,
            allow_lan: false,
            dns_leak_protection: false,
            dns_servers: Vec::new(),
            endpoints: plan.endpoints.clone(),
            dns_backup: None,
            started_at: String::new(),
        };
        let policy = effective_policy(&[rec], None);
        let nft = firewall::nft::render_table(&policy);
        let line = nft
            .lines()
            .find(|l| l.contains("daddr 192.0.2.1"))
            .expect("endpoint exception");
        assert!(!line.contains("ifname"), "{}", line);
        let pf = firewall::pf::render_anchor(&policy);
        let line = pf
            .lines()
            .find(|l| l.contains("to 192.0.2.1"))
            .expect("endpoint exception");
        assert!(!line.contains(" on "), "{}", line);
    }

    #[test]
    fn plan_rejects_unusable_configs() {
        // Kill switch without any endpoint (a server config).
        let mut c = client_config("");
        c.peer[0].endpoint = None;
        let args = ProtectionArgs {
            kill_switch: true,
            ..Default::default()
        };
        assert!(plan_up(&c, args)
            .unwrap_err()
            .to_string()
            .contains("endpoint"));

        // DNS protection without DNS servers.
        let mut c = client_config("");
        c.interface.dns.clear();
        let args = ProtectionArgs {
            dns_leak_protection: true,
            ..Default::default()
        };
        assert!(plan_up(&c, args)
            .unwrap_err()
            .to_string()
            .contains("[interface] dns"));

        // A DNS server outside the tunnel would never answer.
        let mut c = client_config("");
        c.peer[0].allowed_ips = "10.200.200.0/24".into();
        c.interface.dns = vec!["1.1.1.1".into()];
        assert!(plan_up(&c, args)
            .unwrap_err()
            .to_string()
            .contains("not inside"));
        // ...unless the peer routes it.
        c.peer[0].allowed_ips = "0.0.0.0/0".into();
        assert!(plan_up(&c, args).is_ok());

        // Garbage DNS entries are errors, not silently dropped.
        c.interface.dns = vec!["dns.example".into()];
        assert!(plan_up(&c, args).is_err());
    }

    #[test]
    fn policy_is_the_union_of_records() {
        let rec = |iface: &str, ks: bool, lan: bool, dns: bool| TunnelRecord {
            interface: iface.into(),
            os_interface: iface.into(),
            pid: 1,
            boot_id: "b".into(),
            kill_switch: ks,
            allow_lan: lan,
            dns_leak_protection: dns,
            dns_servers: vec!["10.0.0.1".parse().unwrap()],
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            dns_backup: None,
            started_at: String::new(),
        };
        assert!(effective_policy(&[], None).is_empty());
        assert!(effective_policy(&[rec("a", false, false, false)], None).is_empty());

        let p = effective_policy(
            &[rec("a", true, true, false), rec("b", false, false, true)],
            None,
        );
        assert!(p.block_all && p.allow_lan && p.block_dns && !p.persistent);
        assert_eq!(p.tunnels.len(), 2);
        assert!(
            p.tunnels[0].dns_servers.is_empty(),
            "a has no DNS protection"
        );
        assert_eq!(p.tunnels[1].dns_servers.len(), 1);

        // The stricter LAN setting wins.
        let p = effective_policy(
            &[rec("a", true, true, false), rec("b", true, false, false)],
            None,
        );
        assert!(p.block_all && !p.allow_lan);
        let lockdown = LockdownRecord {
            allow_lan: false,
            enabled_at: String::new(),
            persistence: String::new(),
            survives_reboot: true,
        };
        let p = effective_policy(&[rec("a", true, true, false)], Some(&lockdown));
        assert!(p.block_all && !p.allow_lan && p.persistent);
        let p = effective_policy(&[], Some(&lockdown));
        assert!(p.block_all && p.tunnels.is_empty());
    }

    #[test]
    fn kill_switch_lifecycle() {
        let (store, dir) = temp_store("lifecycle");
        let mut fake = Fake::new();
        let r = activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        assert!(r.kill_switch && r.dns_leak_protection && r.blocking && !r.lockdown);
        assert!(fake.last().block_all && fake.last().block_dns);
        assert_eq!(fake.dns_set.len(), 1);
        assert_eq!(store.records().len(), 1);
        assert!(store.firewall().is_some());

        // Clean stop (by the daemon itself).
        fake.running.insert(PID_A);
        let err = release(&store, &mut fake, "dvpn0").unwrap_err();
        assert!(err.to_string().contains("still running"), "{}", err);
        fake.running.clear();
        assert!(release(&store, &mut fake, "dvpn0").unwrap());
        assert!(fake.last().is_empty(), "rules removed on a clean stop");
        assert_eq!(fake.dns_restored.len(), 1);
        assert!(store.records().is_empty());
        assert!(store.firewall().is_none());
        // Releasing again is a no-op.
        assert!(!release(&store, &mut fake, "dvpn0").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_protection_and_nothing_installed_touches_nothing() {
        let (store, dir) = temp_store("noop");
        let mut fake = Fake::new();
        let r = activate(
            &store,
            &mut fake,
            &plan("dvpn0", false, false),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        assert!(!r.kill_switch && !r.blocking);
        assert!(
            fake.applied.is_empty(),
            "no firewall call without protections"
        );
        assert!(fake.dns_set.is_empty());
        assert!(release(&store, &mut fake, "dvpn0").unwrap());
        assert!(fake.applied.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn firewall_failure_is_an_error_and_leaves_nothing_behind() {
        let (store, dir) = temp_store("fwfail");
        let mut fake = Fake::new();
        fake.fail_firewall = true;
        let err = activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, false),
            "dvpn0",
            PID_A,
        )
        .unwrap_err();
        assert!(format!("{:#}", err).contains("firewall"));
        assert!(store.records().is_empty());
        assert!(
            fake.dns_set.is_empty(),
            "DNS untouched when the firewall failed"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dns_failure_rolls_back_the_firewall() {
        let (store, dir) = temp_store("dnsfail");
        let mut fake = Fake::new();
        fake.fail_dns = true;
        let err = activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A,
        )
        .unwrap_err();
        assert!(format!("{:#}", err).contains("DNS"));
        assert!(store.records().is_empty());
        assert!(fake.last().is_empty(), "kill switch removed again");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn crashed_tunnel_keeps_blocking_until_down_or_restart() {
        let (store, dir) = temp_store("crash");
        let mut fake = Fake::new();
        fake.global_dns = true;
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        // PID_A dies without cleaning up. Another tunnel starts: the
        // crashed tunnel's kill switch must still be part of the policy.
        activate(
            &store,
            &mut fake,
            &plan("dvpn1", false, false),
            "dvpn1",
            PID_B,
        )
        .unwrap();
        assert!(fake.last().block_all);
        assert_eq!(fake.last().tunnels.len(), 2);

        // The same tunnel restarts (always-on reconnect): the original DNS
        // backup is inherited, not replaced by the tunnel's own settings.
        let original = store.records()[0].dns_backup.clone().unwrap();
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A + 10,
        )
        .unwrap();
        let (_, _, inherited) = fake.dns_set.last().unwrap();
        assert_eq!(inherited.as_ref(), Some(&original));
        assert_eq!(store.records()[0].dns_backup.as_ref(), Some(&original));

        // `down` after a crash restores DNS and drops the kill switch.
        assert!(release(&store, &mut fake, "dvpn0").unwrap());
        assert_eq!(fake.dns_restored.last(), Some(&original));
        assert!(!fake.last().block_all);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_without_dns_protection_restores_inherited_dns() {
        let (store, dir) = temp_store("inherit");
        let mut fake = Fake::new();
        fake.global_dns = true;
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, false),
            "dvpn0",
            PID_B,
        )
        .unwrap();
        assert_eq!(fake.dns_restored.len(), 1);
        assert!(store.records()[0].dns_backup.is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_one_tunnel_owns_a_global_dns_change() {
        let (store, dir) = temp_store("dnsowner");
        let mut fake = Fake::new();
        fake.global_dns = true;
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", false, true),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        let err = activate(
            &store,
            &mut fake,
            &plan("dvpn1", false, true),
            "dvpn1",
            PID_B,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("already active for tunnel 'dvpn0'"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_from_a_previous_boot_are_dropped() {
        let (store, dir) = temp_store("reboot");
        let mut fake = Fake::new();
        fake.global_dns = true;
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, true),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        fake.boot = "linux:boot-2".into();
        // Nothing is installed after a reboot and nothing should be now.
        let st = status(&store, &mut fake);
        assert!(!st.firewall_active && st.tunnels.is_empty());
        let applied_before = fake.applied.len();
        activate(
            &store,
            &mut fake,
            &plan("dvpn1", false, false),
            "dvpn1",
            PID_B,
        )
        .unwrap();
        assert_eq!(fake.applied.len(), applied_before, "no rules needed");
        assert_eq!(
            fake.dns_restored.len(),
            1,
            "resolv.conf put back after the reboot"
        );
        assert_eq!(store.records().len(), 1);
        assert_eq!(store.records()[0].interface, "dvpn1");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lockdown_blocks_without_tunnels_and_permits_each_tunnel() {
        let (store, dir) = temp_store("lockdown");
        let mut fake = Fake::new();
        let rec = lockdown_enable(&store, &mut fake, false).unwrap();
        assert!(rec.survives_reboot && fake.hook_installed);
        let p = fake.last().clone();
        assert!(p.block_all && p.persistent && p.tunnels.is_empty());

        // A tunnel without its own protections is still let through.
        let r = activate(
            &store,
            &mut fake,
            &plan("dvpn0", false, false),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        assert!(r.lockdown && r.blocking && !r.kill_switch);
        assert_eq!(fake.last().tunnels[0].interface, "dvpn0");
        assert_eq!(fake.last().tunnels[0].endpoints.len(), 1);

        // Disconnecting keeps the block.
        release(&store, &mut fake, "dvpn0").unwrap();
        assert!(fake.last().block_all && fake.last().tunnels.is_empty());

        // After a reboot, restore re-installs it (Linux/macOS boot hook).
        fake.boot = "linux:boot-2".into();
        let p = lockdown_restore(&store, &mut fake).unwrap();
        assert!(p.block_all);
        assert!(status(&store, &mut fake).blocking);

        assert!(lockdown_disable(&store, &mut fake).unwrap());
        assert!(fake.last().is_empty() && !fake.hook_installed);
        assert!(!status(&store, &mut fake).enabled);
        assert!(!lockdown_disable(&store, &mut fake).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lockdown_enable_failure_is_reported_and_not_recorded() {
        let (store, dir) = temp_store("lockfail");
        let mut fake = Fake::new();
        fake.fail_firewall = true;
        assert!(lockdown_enable(&store, &mut fake, true).is_err());
        assert!(store.lockdown().is_none());
        assert!(!fake.hook_installed);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabling_lockdown_keeps_a_kill_switch() {
        let (store, dir) = temp_store("lockks");
        let mut fake = Fake::new();
        lockdown_enable(&store, &mut fake, true).unwrap();
        activate(
            &store,
            &mut fake,
            &plan("dvpn0", true, false),
            "dvpn0",
            PID_A,
        )
        .unwrap();
        assert!(
            !fake.last().allow_lan,
            "the tunnel's stricter LAN setting wins"
        );
        lockdown_disable(&store, &mut fake).unwrap();
        let p = fake.last();
        assert!(p.block_all && !p.persistent);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn boot_hook_files() {
        let unit = systemd_unit(Path::new("/usr/bin/dybervpn")).unwrap();
        assert!(unit.contains("ExecStart=\"/usr/bin/dybervpn\" lockdown restore\n"));
        assert!(unit.contains("Before=network-pre.target"));
        assert!(unit.contains("DefaultDependencies=no"));
        assert!(unit.contains("WantedBy=sysinit.target"));
        assert!(systemd_unit(Path::new("/opt/x%n/dybervpn")).is_none());
        assert!(systemd_unit(Path::new("relative/dybervpn")).is_none());
        assert!(systemd_unit(Path::new("/opt/a\"b")).is_none());

        let plist = launchd_plist(Path::new(
            "/Applications/DyberVPN.app/Contents/MacOS/dybervpn",
        ))
        .unwrap();
        assert!(plist.contains("<string>org.dyber.vpn.lockdown</string>"));
        assert!(
            plist.contains("<string>/Applications/DyberVPN.app/Contents/MacOS/dybervpn</string>")
        );
        assert!(plist.contains("<key>RunAtLoad</key>"));
        let odd = launchd_plist(Path::new("/opt/a&b<c>/dybervpn")).unwrap();
        assert!(odd.contains("/opt/a&amp;b&lt;c&gt;/dybervpn"));
    }

    #[test]
    fn ready_report_format() {
        let r = ReadyReport {
            interface: "dvpn0".into(),
            os_interface: "utun5".into(),
            kill_switch: true,
            dns_leak_protection: false,
            allow_lan: false,
            lockdown: false,
            blocking: true,
            dns_servers: Vec::new(),
            warning: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("warning"));
        assert!(json.contains("\"kill_switch\":true"));
        assert_eq!(serde_json::from_str::<ReadyReport>(&json).unwrap(), r);
    }

    #[test]
    fn prefix_matching() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_prefix(ip("10.0.0.53"), ip("10.0.0.0"), 24));
        assert!(!in_prefix(ip("10.0.1.53"), ip("10.0.0.0"), 24));
        assert!(in_prefix(ip("1.1.1.1"), ip("0.0.0.0"), 0));
        assert!(in_prefix(ip("fd00::53"), ip("fd00::"), 64));
        assert!(!in_prefix(ip("fd00::53"), ip("10.0.0.0"), 0));
    }
}

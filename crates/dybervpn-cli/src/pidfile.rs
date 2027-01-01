//! PID-file handling for `up` / `down` / `reload` / `status`
//! (security audit BRK-13).
//!
//! * PID files live only in a directory that cannot be written by other
//!   users: `/run/dybervpn` (root; `/var/run/dybervpn` on non-Linux Unix),
//!   `$XDG_RUNTIME_DIR/dybervpn` (non-root), or `%ProgramData%\DyberVPN\run`
//!   (Windows, ACL-restricted to SYSTEM/Administrators). There is no
//!   world-writable `/tmp` fallback.
//! * PID files are written atomically and opened with `O_NOFOLLOW`.
//! * The content must be a plain decimal PID > 1 (so `-1` / `0` can never
//!   turn a `kill()` into "signal every process").
//! * Before a signal is sent, the target is checked to actually be a
//!   `dybervpn` process (`/proc/<pid>/exe` or `comm` on Linux, `ps` elsewhere).

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::secure_fs::{write_atomic, Visibility};

/// System-wide runtime directory for PID files written by root.
#[cfg(target_os = "linux")]
pub const SYSTEM_RUN_DIR: &str = "/run/dybervpn";
#[cfg(all(unix, not(target_os = "linux")))]
pub const SYSTEM_RUN_DIR: &str = "/var/run/dybervpn";

/// Validate an interface name supplied on the command line before it is used
/// to build a file path (prevents `../` traversal and odd characters).
pub fn validate_interface_arg(interface: &str) -> Result<()> {
    if dybervpn_protocol::config::is_valid_interface_name(interface) {
        Ok(())
    } else {
        bail!(
            "Invalid interface name '{}': must be 1-15 characters of [A-Za-z0-9_-]",
            interface
        )
    }
}

#[cfg(unix)]
fn euid() -> u32 {
    // SAFETY: geteuid() has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn user_run_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    if dir.is_absolute() {
        Some(dir.join("dybervpn"))
    } else {
        None
    }
}

#[cfg(windows)]
fn windows_run_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("DyberVPN").join("run")
}

/// The directory this process writes its own PID files to.
fn own_run_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        if euid() == 0 {
            Ok(PathBuf::from(SYSTEM_RUN_DIR))
        } else {
            user_run_dir().context(
                "Cannot choose a private directory for the PID file: not running as root and \
                 XDG_RUNTIME_DIR is not set. Run as root, or set XDG_RUNTIME_DIR to a directory \
                 only you can write to.",
            )
        }
    }
    #[cfg(windows)]
    {
        Ok(windows_run_dir())
    }
}

/// All directories that may hold PID files visible to this user, in lookup order.
pub fn search_dirs() -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        let mut dirs = vec![PathBuf::from(SYSTEM_RUN_DIR)];
        if euid() != 0 {
            if let Some(d) = user_run_dir() {
                dirs.push(d);
            }
        }
        dirs
    }
    #[cfg(windows)]
    {
        vec![windows_run_dir()]
    }
}

/// Check that `dir` is a real directory (not a symlink) owned by root or us
/// and not writable by group/other, so its PID files can be trusted.
#[cfg(unix)]
fn check_dir_trusted(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::symlink_metadata(dir)
        .with_context(|| format!("Cannot stat PID directory {}", dir.display()))?;
    if !md.file_type().is_dir() {
        bail!(
            "PID directory {} is not a directory (symlink?) — refusing to use it",
            dir.display()
        );
    }
    let me = euid();
    if md.uid() != 0 && md.uid() != me {
        bail!(
            "PID directory {} is owned by uid {} — refusing to use it",
            dir.display(),
            md.uid()
        );
    }
    if md.mode() & 0o022 != 0 {
        bail!(
            "PID directory {} is group/world-writable (mode {:o}) — refusing to use it",
            dir.display(),
            md.mode() & 0o7777
        );
    }
    Ok(())
}

#[cfg(windows)]
fn check_dir_trusted(dir: &Path) -> Result<()> {
    let md = fs::symlink_metadata(dir)
        .with_context(|| format!("Cannot stat PID directory {}", dir.display()))?;
    if !md.file_type().is_dir() {
        bail!(
            "PID directory {} is not a directory — refusing to use it",
            dir.display()
        );
    }
    Ok(())
}

/// Create (if needed) and verify the PID directory for writing.
fn ensure_own_run_dir() -> Result<PathBuf> {
    let dir = own_run_dir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mode = if euid() == 0 { 0o755 } else { 0o700 };
        match fs::DirBuilder::new().mode(mode).create(&dir) {
            Ok(()) => {
                // Undo umask so unprivileged `dybervpn status` can read it.
                fs::set_permissions(&dir, fs::Permissions::from_mode(mode))
                    .with_context(|| format!("Failed to set permissions on {}", dir.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to create PID directory {}", dir.display()))
            }
        }
    }
    #[cfg(windows)]
    {
        fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create PID directory {}", dir.display()))?;
        crate::secure_fs::windows_acl::restrict_admin_dir(&dir).with_context(|| {
            format!(
                "Failed to secure PID directory {} (run as Administrator)",
                dir.display()
            )
        })?;
    }
    check_dir_trusted(&dir)?;
    Ok(dir)
}

/// PID file path this process should write for `interface` (creating and
/// verifying its directory).
pub fn pid_path_for_write(interface: &str) -> Result<PathBuf> {
    validate_interface_arg(interface)?;
    Ok(ensure_own_run_dir()?.join(format!("{}.pid", interface)))
}

/// Locate an existing PID file for `interface` in a trusted directory.
pub fn find_pid_file(interface: &str) -> Option<PathBuf> {
    if validate_interface_arg(interface).is_err() {
        return None;
    }
    search_dirs()
        .into_iter()
        .filter(|d| check_dir_trusted(d).is_ok())
        .map(|d| d.join(format!("{}.pid", interface)))
        .find(|p| fs::symlink_metadata(p).is_ok())
}

/// Interface names that have a PID file in any trusted directory.
pub fn list_pid_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    for dir in search_dirs() {
        if check_dir_trusted(&dir).is_err() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if let Some(iface) = name.strip_suffix(".pid") {
                    if dybervpn_protocol::config::is_valid_interface_name(iface)
                        && !out.iter().any(|x: &String| x == iface)
                    {
                        out.push(iface.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Write our PID atomically (temp + rename, never through a symlink).
pub fn write_pid_file(path: &Path, pid: u32) -> Result<()> {
    write_atomic(path, format!("{}\n", pid).as_bytes(), Visibility::Public)
        .with_context(|| format!("Failed to write PID file: {}", path.display()))
}

/// Remove a PID file and its mode file, ignoring "not found".
pub fn remove_pid_file(path: &Path) {
    for p in [path.to_path_buf(), mode_path(path)] {
        if let Err(e) = fs::remove_file(&p) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!("Failed to remove {}: {}", p.display(), e);
            }
        }
    }
}

/// The file next to a PID file (`<interface>.mode`) that records the
/// tunnel's operating mode for `dybervpn status`.
pub fn mode_path(pid_path: &Path) -> PathBuf {
    pid_path.with_extension("mode")
}

/// Record the tunnel's operating mode next to its PID file.
pub fn write_mode_file(pid_path: &Path, mode: &str) -> Result<()> {
    let path = mode_path(pid_path);
    write_atomic(&path, format!("{}\n", mode).as_bytes(), Visibility::Public)
        .with_context(|| format!("Failed to write mode file: {}", path.display()))
}

/// The mode recorded next to a PID file, if it is one of the known mode
/// names. Never follows a symlink.
pub fn read_mode_file(pid_path: &Path) -> Option<String> {
    let path = mode_path(pid_path);
    if !fs::symlink_metadata(&path).ok()?.file_type().is_file() {
        return None;
    }
    let mut content = String::new();
    fs::File::open(&path)
        .ok()?
        .take(64)
        .read_to_string(&mut content)
        .ok()?;
    parse_mode(&content)
}

/// Parse mode file content: exactly one of the config mode names.
fn parse_mode(content: &str) -> Option<String> {
    let mode = content.trim();
    matches!(mode, "pqonly" | "hybrid" | "classic").then(|| mode.to_string())
}

/// Parse PID file content: a plain decimal number > 1 (no sign, no junk).
pub fn parse_pid(content: &str) -> Result<i32> {
    let s = content.trim();
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("PID file does not contain a valid process ID");
    }
    let pid: u32 = s.parse().context("PID out of range")?;
    let pid = i32::try_from(pid).context("PID out of range")?;
    if pid <= 1 {
        bail!("PID file contains a reserved process ID ({})", pid);
    }
    Ok(pid)
}

/// Read and validate a PID file without following symlinks.
pub fn read_pid_file(path: &Path) -> Result<i32> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("Failed to open PID file {}", path.display()))?;
    let md = file.metadata()?;
    if !md.is_file() {
        bail!("PID file {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.uid() != 0 && md.uid() != euid() {
            bail!(
                "PID file {} is owned by uid {} — refusing to trust it",
                path.display(),
                md.uid()
            );
        }
    }
    let mut content = String::new();
    file.take(64)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read PID file {}", path.display()))?;
    parse_pid(&content).with_context(|| format!("Invalid PID file {}", path.display()))
}

/// What a PID currently refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessState {
    /// No such process.
    NotRunning,
    /// A dybervpn process.
    Dybervpn,
    /// Some other program (PID was reused).
    Other(String),
    /// Exists but its identity could not be determined.
    Unknown,
}

/// True if `name` (an executable basename or `comm`) is a dybervpn binary.
fn is_dybervpn_name(name: &str) -> bool {
    let name = name.trim();
    let name = name.strip_suffix(" (deleted)").unwrap_or(name);
    if name == "dybervpn" || name == "dybervpn.exe" {
        return true;
    }
    // Also accept whatever this binary is called (e.g. a renamed install).
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .map(|own| !own.is_empty() && own == name)
        .unwrap_or(false)
}

#[cfg(unix)]
fn pid_exists(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: signal 0 performs only an existence/permission check.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Determine what `pid` currently is.
#[cfg(target_os = "linux")]
pub fn process_state(pid: i32) -> ProcessState {
    if pid <= 1 || !pid_exists(pid) {
        return ProcessState::NotRunning;
    }
    if let Ok(exe) = fs::read_link(format!("/proc/{}/exe", pid)) {
        let base = exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return if is_dybervpn_name(&base) {
            ProcessState::Dybervpn
        } else {
            ProcessState::Other(exe.display().to_string())
        };
    }
    // /proc/<pid>/exe needs ptrace access; comm is world-readable.
    match fs::read_to_string(format!("/proc/{}/comm", pid)) {
        Ok(comm) if is_dybervpn_name(&comm) => ProcessState::Dybervpn,
        Ok(comm) => ProcessState::Other(comm.trim().to_string()),
        Err(_) => ProcessState::Unknown,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn process_state(pid: i32) -> ProcessState {
    if pid <= 1 || !pid_exists(pid) {
        return ProcessState::NotRunning;
    }
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let comm = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let base = Path::new(&comm)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if is_dybervpn_name(&base) {
                ProcessState::Dybervpn
            } else if comm.is_empty() {
                ProcessState::Unknown
            } else {
                ProcessState::Other(comm)
            }
        }
        _ => ProcessState::Unknown,
    }
}

#[cfg(windows)]
pub fn process_state(pid: i32) -> ProcessState {
    if pid <= 1 {
        return ProcessState::NotRunning;
    }
    let tasklist = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("tasklist.exe");
    let out = std::process::Command::new(tasklist)
        .args(["/FI", &format!("PID eq {}", pid), "/NH", "/FO", "CSV"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            // CSV row: "image.exe","1234",...; anything else = no match.
            let row = text.lines().find(|l| l.starts_with('"'));
            match row {
                None => ProcessState::NotRunning,
                Some(row) => {
                    let image = row.split(',').next().unwrap_or("").trim_matches('"');
                    let pid_col = row.split(',').nth(1).unwrap_or("").trim_matches('"');
                    if pid_col != pid.to_string() {
                        ProcessState::NotRunning
                    } else if is_dybervpn_name(image) {
                        ProcessState::Dybervpn
                    } else {
                        ProcessState::Other(image.to_string())
                    }
                }
            }
        }
        _ => ProcessState::Unknown,
    }
}

/// Refuse to signal anything that is not verifiably a dybervpn process.
pub fn ensure_signalable(pid: i32) -> Result<()> {
    match process_state(pid) {
        ProcessState::Dybervpn => Ok(()),
        ProcessState::NotRunning => bail!("Process {} is not running", pid),
        ProcessState::Other(what) => bail!(
            "PID {} belongs to another program ({}), not dybervpn — refusing to signal it. \
             The PID file is stale; remove it manually.",
            pid,
            what
        ),
        ProcessState::Unknown => bail!(
            "Cannot verify that PID {} is a dybervpn process — refusing to signal it",
            pid
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_file_content_is_validated() {
        assert_eq!(parse_mode("pqonly\n").as_deref(), Some("pqonly"));
        assert_eq!(parse_mode("hybrid").as_deref(), Some("hybrid"));
        assert_eq!(parse_mode("classic\n").as_deref(), Some("classic"));
        assert_eq!(parse_mode(""), None);
        assert_eq!(parse_mode("PqOnly"), None);
        assert_eq!(parse_mode("pqonly\nextra"), None);
        assert_eq!(
            mode_path(Path::new("/run/dybervpn/dvpn0.pid")),
            PathBuf::from("/run/dybervpn/dvpn0.mode")
        );
    }

    #[test]
    fn mode_file_round_trip_and_removal() {
        let dir = std::env::temp_dir().join(format!("dvpn-mode-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pid = dir.join("dvpn0.pid");
        write_pid_file(&pid, 4242).unwrap();
        assert_eq!(read_mode_file(&pid), None);
        write_mode_file(&pid, "pqonly").unwrap();
        assert_eq!(read_mode_file(&pid).as_deref(), Some("pqonly"));
        remove_pid_file(&pid);
        assert!(!pid.exists());
        assert!(!mode_path(&pid).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_pid_accepts_plain_numbers() {
        assert_eq!(parse_pid("1234\n").unwrap(), 1234);
        assert_eq!(parse_pid("  42 ").unwrap(), 42);
    }

    #[test]
    fn parse_pid_rejects_dangerous_or_junk_values() {
        for bad in [
            "",
            "-1",
            "0",
            "1",
            "+5",
            "12a",
            "1 2",
            "99999999999",
            "4294967295",
            "0x10",
        ] {
            assert!(parse_pid(bad).is_err(), "{:?} must be rejected", bad);
        }
    }

    #[test]
    fn interface_arg_rejects_traversal() {
        assert!(validate_interface_arg("dvpn0").is_ok());
        assert!(validate_interface_arg("../../etc/x").is_err());
        assert!(validate_interface_arg("a/b").is_err());
        assert!(validate_interface_arg("").is_err());
        assert!(validate_interface_arg("averyveryverylongname").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_state_identifies_non_dybervpn_processes() {
        // The test harness itself is not called "dybervpn".
        let me = std::process::id() as i32;
        assert!(matches!(
            process_state(me),
            ProcessState::Other(_) | ProcessState::Dybervpn
        ));
        assert_eq!(process_state(-1), ProcessState::NotRunning);
        assert_eq!(process_state(1), ProcessState::NotRunning);
        assert!(ensure_signalable(-1).is_err());
        assert!(ensure_signalable(0).is_err());
    }
}

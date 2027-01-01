//! Which bypass routes a running daemon added, so that the ones a crashed
//! run left behind can be removed later.
//!
//! One file per process, `<pid>.json`, in [`default_dir`]. A file is stale
//! when its boot is over (the routes went with it) or, in the same boot,
//! when its process is gone. Routes of a stale file are removed with the
//! exact route plus the DyberVPN tag, so nothing else can be removed through
//! it.

use super::NextHop;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// One bypass host route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bypass {
    /// The endpoint the host route is for.
    pub dst: IpAddr,
    /// Where it leads.
    pub hop: NextHop,
}

/// The routes one daemon process added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteState {
    /// The daemon process.
    pub pid: u32,
    /// [`crate::firewall::boot_id`] when the file was written.
    pub boot: String,
    /// Its tunnel interface (for the log).
    pub tun: String,
    /// The bypass routes it added.
    pub bypass: Vec<Bypass>,
}

/// Where the files live: `/run/dybervpn/routes` (Linux),
/// `/var/run/dybervpn/routes` (macOS), `%ProgramData%\DyberVPN\routes`
/// (Windows).
pub fn default_dir() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("/run/dybervpn/routes"))
    }
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from("/var/run/dybervpn/routes"))
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Some(base.join("DyberVPN").join("routes"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

fn file_for(dir: &Path, pid: u32) -> PathBuf {
    dir.join(format!("{}.json", pid))
}

/// The directory is ours alone: owned by this user (root) and not writable
/// by anyone else. Files in any other directory are not trusted.
#[cfg(unix)]
pub fn dir_trusted(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(dir) {
        // SAFETY: geteuid has no preconditions.
        Ok(m) => m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0,
        Err(_) => false,
    }
}

/// Windows: the files only ever name DyberVPN-tagged routes, which is what
/// keeps a planted file harmless; see [`super::RouteOps::del_bypass`].
#[cfg(not(unix))]
pub fn dir_trusted(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
}

fn ensure_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Some(parent) = dir.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    if dir_trusted(dir) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not private to this user", dir.display()),
        ))
    }
}

/// Record `state` (replacing the file of its process); an empty bypass
/// list removes the file.
pub fn save(dir: &Path, state: &RouteState) -> io::Result<()> {
    let path = file_for(dir, state.pid);
    if state.bypass.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    ensure_dir(dir)?;
    let tmp = dir.join(format!("{}.json.tmp", state.pid));
    let json = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)
}

/// Forget the file of `pid`.
pub fn remove(dir: &Path, pid: u32) {
    let _ = std::fs::remove_file(file_for(dir, pid));
}

/// Files of earlier runs whose routes may still be in place: same boot,
/// process gone. Files of an earlier boot are deleted on the way (their
/// routes are gone); files of live processes are left alone.
pub fn stale(
    dir: &Path,
    own_pid: u32,
    boot_now: &str,
    alive: impl Fn(u32) -> bool,
) -> Vec<RouteState> {
    if !dir_trusted(dir) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(pid) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".json"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == own_pid {
            continue;
        }
        let state: Option<RouteState> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        match state {
            Some(s) if s.pid == pid => {
                if !crate::firewall::same_boot(&s.boot, boot_now) {
                    let _ = std::fs::remove_file(&path);
                } else if !alive(pid) {
                    out.push(s);
                }
            }
            // Unreadable: leave it for a human.
            _ => {}
        }
    }
    out
}

/// The process exists (a reused PID counts as alive: its routes are left).
pub fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only checks that the process exists.
        let r = unsafe { libc::kill(pid, 0) };
        r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, STILL_ACTIVE,
        };
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: plain Win32 calls; the handle is closed below.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return GetLastError() != ERROR_INVALID_PARAMETER;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok == 0 || code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dybervpn-routes-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        d
    }

    fn state(pid: u32, boot: &str) -> RouteState {
        RouteState {
            pid,
            boot: boot.into(),
            tun: "dvpn0".into(),
            bypass: vec![Bypass {
                dst: "203.0.113.5".parse().unwrap(),
                hop: NextHop {
                    gateway: Some("192.168.1.1".parse().unwrap()),
                    device: "eth0".into(),
                },
            }],
        }
    }

    #[test]
    fn save_and_find_stale() {
        let dir = temp_dir("stale");
        save(&dir, &state(101, "linux:b1")).unwrap();
        save(&dir, &state(102, "linux:b1")).unwrap();
        save(&dir, &state(103, "linux:b0")).unwrap();
        save(&dir, &state(104, "linux:b1")).unwrap();
        std::fs::write(dir.join("105.json"), b"garbage").unwrap();

        // 101 crashed, 102 is running, 103 is from the last boot, 104 is us.
        let found = stale(&dir, 104, "linux:b1", |pid| pid == 102);
        assert_eq!(found, vec![state(101, "linux:b1")]);
        assert!(!dir.join("103.json").exists(), "old boot: dropped");
        assert!(dir.join("102.json").exists(), "live process: kept");
        assert!(dir.join("105.json").exists(), "unreadable: kept");

        // An empty list removes the file.
        let mut s = state(101, "linux:b1");
        s.bypass.clear();
        save(&dir, &s).unwrap();
        assert!(!dir.join("101.json").exists());
        remove(&dir, 102);
        assert!(!dir.join("102.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_must_name_its_own_pid() {
        let dir = temp_dir("pid");
        save(&dir, &state(201, "linux:b1")).unwrap();
        std::fs::rename(dir.join("201.json"), dir.join("202.json")).unwrap();
        assert!(stale(&dir, 1, "linux:b1", |_| false).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_dir_is_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perm");
        save(&dir, &state(301, "linux:b1")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(stale(&dir, 1, "linux:b1", |_| false).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_process_is_alive() {
        assert!(pid_alive(std::process::id()));
    }
}

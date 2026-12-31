//! Secure file-writing helpers (security audit H3 / BRK-12 / BRK-13).
//!
//! Every file is written to a fresh temporary file in the destination
//! directory and then atomically renamed over the target:
//!
//! * On Unix the temporary file is created with `O_CREAT | O_EXCL |
//!   O_NOFOLLOW` and its final mode (0600 for secrets) from the very first
//!   instant, so a secret is never world-readable, a pre-planted symlink is
//!   never followed, and an interrupted write never leaves a truncated file.
//! * On Windows a secret file's ACL is replaced (inheritance removed; only
//!   SYSTEM, BUILTIN\Administrators and the current user) *before* any secret
//!   byte is written to it; failure to restrict the ACL is a hard error.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Who may read a file written by [`write_atomic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    /// Owner-only: mode 0600 on Unix; SYSTEM + Administrators + current user
    /// on Windows. Use for anything containing a private key or token.
    Secret,
    /// Owner-writable, world-readable: mode 0644 on Unix; inherited ACL on
    /// Windows. Used for PID files.
    Public,
}

/// Write `contents` to `path` so that only the owner (and, on Windows, SYSTEM
/// and Administrators) can read it. Use for any file that contains a private
/// key or a token.
pub fn write_secret_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic(path, contents, Visibility::Secret)
}

/// Atomically replace `path` with `contents` (temp file + fsync + rename).
pub fn write_atomic(path: &Path, contents: &[u8], visibility: Visibility) -> io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    let dir: PathBuf = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };

    let mut last_err = None;
    for _ in 0..32 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".{}.{}.{:08x}.tmp", std::process::id(), n, nanos));
        let tmp = dir.join(tmp_name);

        match create_new_file(&tmp, visibility) {
            Ok(file) => {
                let result = fill_and_rename(file, &tmp, path, contents, visibility);
                if result.is_err() {
                    let _ = fs::remove_file(&tmp);
                }
                result?;
                sync_dir(&dir);
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("could not create a temporary file")))
}

fn fill_and_rename(
    mut file: fs::File,
    tmp: &Path,
    dest: &Path,
    contents: &[u8],
    visibility: Visibility,
) -> io::Result<()> {
    // Windows: lock the ACL down before a single secret byte is written.
    #[cfg(windows)]
    if visibility == Visibility::Secret {
        windows_acl::restrict_file(tmp)?;
    }
    #[cfg(not(windows))]
    let _ = visibility;

    // Unix: when root rewrites an existing file (e.g. a server config owned
    // by a service account), keep its owner/group so the service can still
    // read it; the mode stays owner-only.
    #[cfg(unix)]
    preserve_owner(&file, dest);

    file.write_all(contents)?;
    file.sync_all()?;
    drop(file); // must be closed before rename on Windows
    fs::rename(tmp, dest)
}

#[cfg(unix)]
fn preserve_owner(file: &fs::File, dest: &Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid() has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(md) = fs::symlink_metadata(dest) {
        if md.file_type().is_file() {
            let _ = std::os::unix::fs::fchown(file, Some(md.uid()), Some(md.gid()));
        }
    }
}

#[cfg(unix)]
fn create_new_file(path: &Path, visibility: Visibility) -> io::Result<fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mode = match visibility {
        Visibility::Secret => 0o600,
        Visibility::Public => 0o644,
    };
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true) // O_CREAT | O_EXCL
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // The umask may have removed bits from a Public file; pin the exact mode.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(file)
}

#[cfg(not(unix))]
fn create_new_file(path: &Path, _visibility: Visibility) -> io::Result<fs::File> {
    // CREATE_NEW fails if anything (including a link) already has this name.
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

/// Windows ACL helpers built on `icacls.exe` (invoked directly, no shell).
#[cfg(windows)]
pub mod windows_acl {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    const SID_SYSTEM: &str = "*S-1-5-18";
    const SID_ADMINISTRATORS: &str = "*S-1-5-32-544";
    const SID_USERS: &str = "*S-1-5-32-545";

    fn system32_tool(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    /// The current user as an icacls principal: `*<SID>` when `whoami` can
    /// tell us, otherwise `DOMAIN\user` from the environment.
    fn current_user_principal() -> io::Result<String> {
        if let Ok(out) = Command::new(system32_tool("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(sid) = text
                    .trim()
                    .rsplit(',')
                    .next()
                    .map(|s| s.trim().trim_matches('"'))
                    .filter(|s| {
                        s.starts_with("S-1-")
                            && s.bytes()
                                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
                    })
                {
                    return Ok(format!("*{}", sid));
                }
            }
        }
        match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(d), Ok(u)) if !d.is_empty() && !u.is_empty() => Ok(format!("{}\\{}", d, u)),
            (_, Ok(u)) if !u.is_empty() => Ok(u),
            _ => Err(io::Error::other(
                "cannot determine the current Windows user to restrict file permissions",
            )),
        }
    }

    fn icacls(path: &Path, args: &[String]) -> io::Result<()> {
        let out = Command::new(system32_tool("icacls.exe"))
            .arg(path)
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "icacls failed to restrict permissions on {} ({}): {}",
                path.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    /// Replace the file's ACL with: no inheritance; full control for SYSTEM,
    /// BUILTIN\Administrators and the current user only.
    pub fn restrict_file(path: &Path) -> io::Result<()> {
        let user = current_user_principal()?;
        icacls(
            path,
            &[
                "/inheritance:r".into(),
                "/grant:r".into(),
                format!("{}:F", SID_SYSTEM),
                format!("{}:F", SID_ADMINISTRATORS),
                format!("{}:F", user),
            ],
        )
    }

    /// Lock a directory down to SYSTEM + Administrators (full control,
    /// inherited by children) and BUILTIN\Users (read/execute only), so
    /// unprivileged users can read but not plant or replace files in it.
    pub fn restrict_admin_dir(path: &Path) -> io::Result<()> {
        icacls(
            path,
            &[
                "/inheritance:r".into(),
                "/grant:r".into(),
                format!("{}:(OI)(CI)F", SID_SYSTEM),
                format!("{}:(OI)(CI)F", SID_ADMINISTRATORS),
                format!("{}:(OI)(CI)RX", SID_USERS),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dybervpn-securefs-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_contents_and_restricts_perms() {
        let dir = temp_dir("perm");
        let path = dir.join("secret.toml");

        write_secret_file(&path, b"private_key = \"x\"\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "private_key = \"x\"\n");

        // Overwrite an existing, world-readable file: result must be 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            write_secret_file(&path, b"second").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), "second");
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "secret file must be 0600");
        }

        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlink_at_destination() {
        let dir = temp_dir("symlink");
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"original").unwrap();
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        write_secret_file(&link, b"secret").unwrap();

        // The symlink itself was replaced; its old target is untouched.
        assert_eq!(fs::read(&victim).unwrap(), b"original");
        assert!(!fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"secret");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn public_files_are_0644_even_with_strict_umask_bits_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("public");
        let path = dir.join("x.pid");
        write_atomic(&path, b"1234\n", Visibility::Public).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        let _ = fs::remove_dir_all(&dir);
    }
}

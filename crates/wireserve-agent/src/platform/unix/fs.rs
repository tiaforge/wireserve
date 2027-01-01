//! Files on Unix: modes set as files are created, the directories the
//! state lives in, and the rename-based updates of shared files (see
//! `crate::fsutil`, `crate::hosts`).

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::fsutil::{lock_timeout, lock_until, HOSTS_LOCK, HOSTS_LOCK_WAIT};

/// `EBUSY`/`EXDEV` come from a bind-mounted target (every container
/// runtime's `/etc/hosts`). `EROFS`/`EACCES`/`EPERM` come from the
/// opposite direction: a read-only or non-writable *directory* with a
/// writable file bind-mounted into it, which is exactly what
/// `ProtectSystem=strict` plus `ReadWritePaths=/etc/hosts` produces.
pub const RENAME_FALLBACK_ERRORS: [i32; 5] = [
    1,  // EPERM
    13, // EACCES
    16, // EBUSY
    18, // EXDEV
    30, // EROFS
];

/// The file `options` creates gets exactly `mode` from the moment it
/// exists.
pub fn create_with_mode(options: &mut OpenOptions, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(mode);
}

/// `0700`: the directory the state (keys, token) lives in.
pub fn make_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// How long to wait for the lock on the hosts file itself. Short: anyone
/// may be holding it, and [`HOSTS_LOCK`] is there when it can't be had.
const HOSTS_FILE_WAIT: Duration = Duration::from_secs(1);

/// Runs a read-modify-write of `path`, the hosts file, so that two agent
/// instances rewriting their own blocks at the same moment can't each write
/// back a copy missing the other's change. Two locks do that (PLAN.md M55):
///
/// - [`HOSTS_LOCK`] in the state root, which only root can open. Every
///   instance on the same state root shares it: the systemd units, and
///   containers on one state volume.
/// - An `flock` on the hosts file itself, which also reaches the agents that
///   only share that file: a container beside a unit, or an older version.
///   But any local user can open the file and hold this one for ever.
///
/// So each wait has an end, and the edit goes ahead without the second lock
/// as long as it has the first. With neither it is an error, and the next
/// poll tries again: under the units the file is written in place, and a
/// reader in the middle of that would write back a truncated copy.
pub fn lock_for_update<T>(path: &Path, f: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    lock_for_update_in(&super::paths::state_root(), path, f)
}

fn lock_for_update_in<T>(
    state_root: &Path,
    path: &Path,
    f: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    // The one anyone can hold comes first, so that nobody waits for it while
    // holding the other.
    let on_file = match lock_hosts_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::TimedOut => return Err(e),
        on_file => on_file,
    };
    let lock_path = state_root.join(HOSTS_LOCK);
    let own = open_lock_file(&lock_path);
    match (&on_file, &own) {
        (Err(e), Ok(_)) => tracing::warn!(error = %e, "updating the hosts file without the lock on the file itself"),
        (Err(e), Err(_)) => return Err(std::io::Error::new(e.kind(), e.to_string())),
        // No state root here, or a unit that may not write to it and nobody
        // has made the file yet: the lock on the hosts file has to do.
        (Ok(_), Err(e)) => tracing::debug!(path = %lock_path.display(), error = %e, "no lock file for the hosts file"),
        (Ok(_), Ok(_)) => {}
    }
    if let Ok(own) = &own {
        lock_until(own, &lock_path, Instant::now() + HOSTS_LOCK_WAIT)?;
    }
    // Both are held until `on_file` and `own` go out of scope.
    f()
}

/// Opened read-only: a named instance's unit sees the state root mounted
/// read-only, where a file that exists can still be opened and locked. Made
/// at `0600` from the start, so that no one else ever gets a descriptor.
fn open_lock_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_CREAT as a custom flag, as `create(true)` insists on write access.
    OpenOptions::new().read(true).mode(0o600).custom_flags(libc::O_CREAT | libc::O_NOFOLLOW).open(path)
}

/// The `flock` on the hosts file itself. `atomic_write` replaces the file by
/// renaming a new one over it, so a lock taken while waiting may end up on
/// the replaced file rather than the current one. Checked after locking,
/// by comparing the locked descriptor's inode with the path's, and retried
/// until the two agree — the usual protocol for locking a file that is
/// updated by rename. `None` for a missing file, which has nothing to lock.
fn lock_hosts_file(path: &Path) -> std::io::Result<Option<File>> {
    use std::os::unix::fs::MetadataExt;

    let deadline = Instant::now() + HOSTS_FILE_WAIT;
    loop {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        lock_until(&file, path, deadline)?;
        let locked = file.metadata()?;
        match std::fs::metadata(path) {
            Ok(now) if now.dev() == locked.dev() && now.ino() == locked.ino() => return Ok(Some(file)),
            Ok(_) if Instant::now() < deadline => continue,
            Ok(_) => return Err(lock_timeout(path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
}

/// Replaces `path` with `contents` atomically, keeping the mode it had.
pub fn replace_keeping_mode(path: &Path, contents: &str) -> std::io::Result<()> {
    let mode = std::fs::metadata(path)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o777
        })
        .unwrap_or(0o644);

    crate::fsutil::atomic_write(path, contents.as_bytes(), mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::path::PathBuf;

    /// A state root and a hosts file, and the lock any local user can take on
    /// the latter and never let go of.
    fn held_hosts_file() -> (tempfile::TempDir, PathBuf, File) {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "0").unwrap();
        let holder = File::open(&hosts).unwrap();
        holder.lock_shared().unwrap();
        (dir, hosts, holder)
    }

    /// `lock_for_update_in` on a thread, so that waiting for ever fails the
    /// test rather than hangs it. Says whether the edit ran.
    fn edit(state_root: &Path, hosts: &Path) -> std::io::Result<()> {
        let (state_root, hosts) = (state_root.to_path_buf(), hosts.to_path_buf());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(lock_for_update_in(&state_root, &hosts, || Ok(()))));
        rx.recv_timeout(Duration::from_secs(20)).expect("still waiting for a lock")
    }

    #[test]
    fn a_hosts_file_someone_keeps_locked_is_updated_all_the_same() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, hosts, _holder) = held_hosts_file();
        edit(dir.path(), &hosts).unwrap();
        let mode = std::fs::metadata(dir.path().join(HOSTS_LOCK)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "nobody else may be able to open, and so hold, the lock file");
    }

    #[test]
    fn with_neither_lock_the_update_fails_rather_than_waits_or_races() {
        let (dir, hosts, _holder) = held_hosts_file();
        let e = edit(&dir.path().join("missing"), &hosts).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
    }

    #[test]
    fn an_agent_that_hangs_on_the_lock_file_does_not_hang_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "").unwrap();
        let hung = open_lock_file(&dir.path().join(HOSTS_LOCK)).unwrap();
        hung.lock().unwrap();
        let e = edit(dir.path(), &hosts).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
        drop(hung);
        edit(dir.path(), &hosts).unwrap();
    }

    /// The lock on the hosts file alone, as between a container and a unit.
    #[test]
    fn without_a_lock_file_the_lock_on_the_hosts_file_excludes() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "0").unwrap();
        count_together(&dir.path().join("missing"), &hosts);
    }

    /// The point of the lock file: whoever holds the hosts file can't bring
    /// back the lost edits either.
    #[test]
    fn instances_exclude_each_other_while_someone_keeps_the_hosts_file_locked() {
        let (dir, hosts, _holder) = held_hosts_file();
        count_together(dir.path(), &hosts);
    }

    /// Instances each adding to the number in the file, written in place as
    /// under the units: one lost or torn update and the sum is off.
    fn count_together(state_root: &Path, hosts: &Path) {
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..3 {
                        lock_for_update_in(state_root, hosts, || {
                            let n: u32 = std::fs::read_to_string(hosts)?.parse().unwrap();
                            std::thread::sleep(Duration::from_millis(5));
                            std::fs::write(hosts, (n + 1).to_string())
                        })
                        .unwrap();
                    }
                });
            }
        });
        assert_eq!(std::fs::read_to_string(hosts).unwrap(), "12");
    }
}

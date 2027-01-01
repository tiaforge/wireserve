//! Files on Windows: no modes, as what protects a file is the ACL its
//! directory passes on (the state directory's own is set by
//! [`super::security`]), and the updates of shared files (see
//! `crate::fsutil`, `crate::hosts`).

use std::fs::OpenOptions;
use std::path::Path;
use std::time::Instant;

use crate::fsutil::{lock_until, HOSTS_LOCK, HOSTS_LOCK_WAIT};

/// The Windows counterparts of Unix's (these are Win32 error codes, not
/// errnos): a file another process has open without delete sharing — the
/// DNS Client reading the hosts file, say — can't be renamed over.
pub const RENAME_FALLBACK_ERRORS: [i32; 4] = [
    5,  // ERROR_ACCESS_DENIED
    17, // ERROR_NOT_SAME_DEVICE
    19, // ERROR_WRITE_PROTECT
    32, // ERROR_SHARING_VIOLATION
];

/// Nothing: the new file takes its directory's ACL.
pub fn create_with_mode(_options: &mut OpenOptions, _mode: u32) {}

/// The Windows counterpart of `0700`: SYSTEM and Administrators only, and
/// every folder from the state root down to it checked (see
/// [`super::security::ensure_private_dir`]).
pub fn make_private_dir(path: &Path) -> std::io::Result<()> {
    super::security::ensure_private_dir(path)
}

/// Runs a read-modify-write of the hosts file under an exclusive lock (see
/// the Unix version). On Windows that is only the lock file in the state
/// root, which SYSTEM and Administrators alone can open (PLAN.md M55); one
/// in `drivers\etc` would be readable by everyone, and a handle that can
/// read a file can lock it. Released by the kernel when the handle closes,
/// the holder dying included. The file stays behind, empty: removing it
/// would race the next writer opening it.
pub fn lock_for_update<T>(
    state_root: &Path,
    _path: &Path,
    f: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    super::security::ensure_private_dir(state_root)?;
    let lock_path = state_root.join(HOSTS_LOCK);
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path)?;
    lock_until(&lock, &lock_path, Instant::now() + HOSTS_LOCK_WAIT)?;
    f()
}

/// Replaces `path` with `contents` atomically.
pub fn replace_keeping_mode(path: &Path, contents: &str) -> std::io::Result<()> {
    // No mode to preserve: the new file takes the `etc` directory's ACL,
    // which is what the hosts file it replaces had.
    crate::fsutil::atomic_write(path, contents.as_bytes(), 0o644)
}

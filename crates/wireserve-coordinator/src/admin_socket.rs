//! The admin listener on a Unix socket (PLAN.md M56): binding it so that only
//! the coordinator's user can ever connect, telling a dead socket from a live
//! one, and removing it again on a clean stop.

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixSocket, UnixStream};

/// As many as tokio and the standard library ask for on their own.
const BACKLOG: u32 = 1024;

/// The socket file as we made it, to remove it only if it still is that one.
#[derive(Debug)]
pub struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// Binds the admin socket at `path`, mode 0600.
///
/// The mode is set between `bind` and `listen`: `bind` makes the file with
/// whatever the umask leaves, but the kernel refuses every connection until
/// `listen`, so nobody can use the socket before it is 0600. The umask itself
/// belongs to the whole process, and changing it would race with every other
/// thread that creates a file.
///
/// A socket file outlives the process that made it, so one nobody answers on
/// is replaced. Two coordinators starting at the same moment could both find
/// it dead, and the second would take the first one's place; they would be
/// sharing a database by mistake already, and only a lock file left beside
/// the socket would prevent it.
///
/// The directory is the operator's: neither created nor changed.
pub async fn bind(path: &Path) -> Result<(UnixListener, SocketFile), String> {
    let failed = |what: &str, e: io::Error| format!("could not {what} {}: {e}", path.display());
    clear_the_way(path).await?;
    let socket = UnixSocket::new_stream().map_err(|e| failed("make a socket for", e))?;
    socket.bind(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("could not create {}: its directory does not exist", path.display()),
        _ => failed("create", e),
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| failed("set the mode of", e))?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| failed("look at", e))?;
    let listener = socket.listen(BACKLOG).map_err(|e| failed("listen on", e))?;
    Ok((listener, SocketFile { path: path.to_path_buf(), dev: meta.dev(), ino: meta.ino() }))
}

/// Removes a dead socket at `path`. Anything else there is an error, and is
/// left alone.
async fn clear_the_way(path: &Path) -> Result<(), String> {
    let shown = path.display();
    // Not following a link: one is not a socket we made.
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("could not look at {shown}: {e}")),
    };
    if !meta.file_type().is_socket() {
        return Err(format!("{shown} exists and is not a socket; not replacing it"));
    }
    match UnixStream::connect(path).await {
        Ok(_) => Err(format!("something already answers on {shown}; is another coordinator running?")),
        // What the kernel says when no process has the socket open.
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("could not remove the old socket {shown}: {e}")),
            _ => Ok(()),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        // Not allowed to connect, or its queue is full: it may well be in use.
        Err(e) => Err(format!("{shown} exists, and whether it is in use can't be told: {e}")),
    }
}

impl SocketFile {
    /// Removes the file, unless another has taken its place.
    ///
    /// Call it while the listener is still open: until then the file's inode
    /// number can't be given to another file, so comparing it is enough.
    pub fn remove(&self) {
        let ours = std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino));
        if !ours {
            return;
        }
        if let Err(err) = std::fs::remove_file(&self.path) {
            tracing::warn!(path = %self.path.display(), error = %err, "could not remove the admin socket; the next start replaces it");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[tokio::test]
    async fn the_socket_is_the_owners_alone_and_the_directory_stays_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("admin.sock");
        let (_listener, file) = bind(&path).await.unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(dir.path()), 0o755);
        UnixStream::connect(&path).await.unwrap();
        file.remove();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_dead_socket_is_replaced_and_a_live_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let first = bind(&path).await.unwrap();
        let err = bind(&path).await.unwrap_err();
        assert!(err.contains("already answers"), "{err}");
        UnixStream::connect(&path).await.expect("the first one is untouched");

        // Dropped without a clean stop, as a kill leaves it.
        drop(first);
        assert!(path.exists());
        let _second = bind(&path).await.unwrap();
        UnixStream::connect(&path).await.unwrap();
    }

    #[tokio::test]
    async fn what_is_not_a_socket_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "mine").unwrap();
        // Nor is a link followed, not even to a dead socket.
        let dead = dir.path().join("dead.sock");
        drop(bind(&dead).await.unwrap());
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&dead, &link).unwrap();
        for path in [file.as_path(), link.as_path(), dir.path()] {
            let err = bind(path).await.unwrap_err();
            assert!(err.contains("not a socket"), "{err}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
        assert!(dead.exists() && link.is_symlink());
    }

    #[tokio::test]
    async fn a_missing_directory_is_said_and_not_made() {
        let dir = tempfile::tempdir().unwrap();
        let err = bind(&dir.path().join("run/admin.sock")).await.unwrap_err();
        assert!(err.contains("directory does not exist"), "{err}");
        assert!(!dir.path().join("run").exists());
    }

    #[tokio::test]
    async fn a_socket_that_took_our_place_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let (_ours, ours) = bind(&path).await.unwrap();
        std::fs::remove_file(&path).unwrap();
        let (_theirs, _) = bind(&path).await.unwrap();
        ours.remove();
        UnixStream::connect(&path).await.expect("theirs is still there");
    }
}

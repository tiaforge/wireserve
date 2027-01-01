//! The coordinator itself, started with its admin API on a Unix socket
//! (PLAN.md M56): who gets in, and what becomes of the socket file when it
//! stops, is killed, or finds something in its place.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "the-admin-token";

/// A running coordinator, killed when the test is done with it.
struct Coordinator(Child);

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(state: &Path, admin: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wireserve-coordinator"));
    c.env_clear()
        .env("WIRESERVE_DB_PATH", state.join("coordinator.db"))
        .env("WIRESERVE_LISTEN_ADDR", "127.0.0.1:0")
        .env("WIRESERVE_ADMIN_LISTEN_ADDR", admin)
        .env("WIRESERVE_ADMIN_TOKEN", TOKEN)
        .stdin(Stdio::null());
    c
}

/// Starts one and waits until it answers on `socket`.
fn start(state: &Path, socket: &Path) -> Coordinator {
    let child = command(state, &format!("unix:{}", socket.display())).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let running = Coordinator(child.unwrap());
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "the coordinator never listened on {}", socket.display());
        std::thread::sleep(Duration::from_millis(20));
    }
    running
}

/// Starts one that must refuse, and gives back what it said.
fn refused(state: &Path, admin: &str) -> String {
    let out = command(state, admin).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8(out.stderr).unwrap()
}

fn status(socket: &Path, token: &str) -> u16 {
    let http = reqwest::blocking::Client::builder().no_proxy().unix_socket(socket).build().unwrap();
    http.get("http://localhost/admin/peers").bearer_auth(token).send().unwrap().status().as_u16()
}

fn dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(dir.path().join("run")).unwrap();
    let socket = dir.path().join("run/admin.sock");
    (dir, state, socket)
}

#[test]
fn the_admin_api_is_on_the_socket_behind_the_token() {
    let (_dir, state, socket) = dirs();
    let mut running = start(&state, &socket);
    let meta = std::fs::symlink_metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(status(&socket, TOKEN), 200);
    // Well past the per-address budget (10): there is no address to block, so
    // it stays 401, and the right token keeps working.
    for _ in 0..12 {
        assert_eq!(status(&socket, "wrong"), 401);
    }
    assert_eq!(status(&socket, TOKEN), 200);

    // The `setup` verbs look at the mesh through it too.
    let env_text = format!(
        "WIRESERVE_ADMIN_TOKEN={TOKEN}\nWIRESERVE_ADMIN_LISTEN_ADDR=unix:{}\n",
        socket.display()
    );
    let ctx = wireserve_coordinator::setup::Ctx { interactive: false, env_text };
    assert_eq!(ctx.admin().unwrap().nodes(), Some(Vec::new()));

    // A second one finds it answering.
    let said = refused(&state, &format!("unix:{}", socket.display()));
    assert!(said.contains("already answers"), "{said}");
    assert_eq!(status(&socket, TOKEN), 200);

    // A clean stop takes the socket along.
    unsafe { libc::kill(running.0.id().try_into().unwrap(), libc::SIGTERM) };
    assert!(running.0.wait().unwrap().success());
    assert!(!socket.exists());
}

#[test]
fn a_killed_coordinators_socket_is_replaced_at_the_next_start() {
    let (_dir, state, socket) = dirs();
    drop(start(&state, &socket));
    assert!(socket.exists(), "SIGKILL leaves it behind");
    let _running = start(&state, &socket);
    assert_eq!(status(&socket, TOKEN), 200);
}

#[test]
fn what_is_not_a_socket_path_is_refused() {
    let (dir, state, socket) = dirs();
    std::fs::write(&socket, "mine").unwrap();
    let said = refused(&state, &format!("unix:{}", socket.display()));
    assert!(said.contains("not a socket"), "{said}");
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), "mine");

    let long = format!("unix:{}/{}", dir.path().display(), "a".repeat(120));
    for (admin, want) in [("unix:", "has no path"), ("unix:admin.sock", "not an absolute path"), (long.as_str(), "at most")] {
        let said = refused(&state, admin);
        assert!(said.contains("configuration error") && said.contains(want), "{said}");
    }
}

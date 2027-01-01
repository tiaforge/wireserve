//! Integration tests against a real (mock) HTTP server — see
//! `tests/common/mod.rs`. These exercise the actual network-facing paths,
//! complementing the pure unit tests in `src/export_config.rs` and
//! `src/config.rs`.

mod common;

use common::MockCoordinator;
use wireserve_admin::client::AdminClient;
use wireserve_types::{NodeKind, PeerInfo};

const TOKEN: &str = "test-admin-token";

#[test]
fn export_config_end_to_end_and_private_key_never_leaves_process() {
    let mock = MockCoordinator::start(TOKEN);
    mock.set_peers(vec![PeerInfo {
        name: "homeserver".into(),
        pubkey: "existingpeerpubkey".into(),
        ip4: "100.90.0.3".into(),
        ip6: "fd00:90::3".into(),
        endpoint_addr: Some("duckdns.example.com:51820".into()),
        endpoint_addr_v4: None,
        endpoint_addr_v6: None,
        lan_addr: None,
        reflexive_addr: None,
        last_handshake: None,
        relay: Default::default(),
    }]);

    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    // The mock coordinator serves both the admin routes and /register from
    // the same router (unlike the real coordinator, which binds them on
    // two separate listeners — see PLAN.md decisions log), so the same
    // base URL is valid for both parameters here.
    let conf = wireserve_admin::export_config::run(&client, mock.base_url.as_str(), "phone", &Default::default()).unwrap().conf;

    assert!(conf.contains("[Interface]"));
    assert!(conf.contains("[Peer]"));
    assert!(conf.contains("existingpeerpubkey"));
    assert!(conf.contains("AllowedIPs = 100.90.0.3/32, fd00:90::3/128"));
    assert!(conf.contains("Endpoint = duckdns.example.com:51820"));

    // node list, relay-plan, node create, register, service list (for the
    // service addresses each peer owns), record-export — exactly six
    // requests, no more. node list and the relay plan come *first*, so the
    // exit and every relay port are checked before anything is created;
    // record-export tells the exit and carriers what the config relies on.
    assert_eq!(mock.request_count(), 6);
    assert_eq!(
        mock.paths().first().map(String::as_str),
        Some("/admin/peers"),
        "the directory must be read before anything is mutated: {:?}",
        mock.paths()
    );

    let private_key = conf
        .lines()
        .find(|l| l.starts_with("PrivateKey = "))
        .unwrap()
        .trim_start_matches("PrivateKey = ")
        .trim()
        .to_string();
    for body in mock.bodies() {
        assert!(
            !body.contains(&private_key),
            "private key leaked into a request body sent to the coordinator: {body}"
        );
    }
}

#[test]
fn export_config_refresh_rejoins_instead_of_creating_and_keeps_the_same_call_count() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    let conf =
        wireserve_admin::export_config::run_refresh(&client, mock.base_url.as_str(), "phone", &Default::default())
            .unwrap()
            .conf;
    assert!(conf.contains("[Interface]"));

    // The same six as the create path, with rejoin standing in for
    // node create — and the directory read first, which matters more here:
    // rejoin is destructive, so an exit or relay port that cannot be
    // satisfied must fail before the device's pubkey is nulled.
    assert_eq!(mock.request_count(), 6);
    let paths = mock.paths();
    assert_eq!(
        paths.first().map(String::as_str),
        Some("/admin/peers"),
        "the directory must be read before the rejoin mutates anything: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p == "/admin/nodes/:name/rejoin"),
        "refresh must rejoin the existing node: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p == "/admin/nodes"),
        "refresh must never create a node — that would mint a second one \
         and burn the name: {paths:?}"
    );
}

#[test]
fn export_config_refresh_asserts_the_node_is_static_before_anything_is_mutated() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::export_config::run_refresh(&client, mock.base_url.as_str(), "phone", &Default::default()).unwrap();

    // The `kind` must ride along on the rejoin request itself. The
    // coordinator checks it before `reissue_join_token`, which is the whole
    // point: a rejoin nulls the pubkey, so discovering the mismatch at
    // /register instead would already have dropped a live agent node off
    // every other node's directory.
    let rejoin_body = mock
        .bodies()
        .into_iter()
        .find(|b| b.contains("kind"))
        .expect("the rejoin request must carry a kind expectation");
    assert!(rejoin_body.contains("static"), "{rejoin_body}");
}

#[test]
fn a_private_key_never_leaves_the_process_on_the_refresh_path_either() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    let conf =
        wireserve_admin::export_config::run_refresh(&client, mock.base_url.as_str(), "phone", &Default::default())
            .unwrap()
            .conf;
    let private_key = conf
        .lines()
        .find(|l| l.starts_with("PrivateKey = "))
        .unwrap()
        .trim_start_matches("PrivateKey = ")
        .trim()
        .to_string();
    for body in mock.bodies() {
        assert!(!body.contains(&private_key), "private key leaked: {body}");
    }
}

#[test]
fn invalid_name_makes_zero_network_calls_for_every_name_taking_command() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    assert!(wireserve_admin::cmd_create_node(&client, "Bad_Name", NodeKind::Agent, None).is_err());
    assert!(wireserve_admin::cmd_revoke(&client, "Bad_Name").is_err());
    assert!(wireserve_admin::cmd_rejoin(&client, "Bad_Name", None).is_err());
    assert!(wireserve_admin::cmd_delete_node(&client, "Bad_Name").is_err());
    assert!(wireserve_admin::cmd_clear_endpoint(&client, "Bad_Name", None).is_err());
    // Both path segments are user input here, and a valid DNS label
    // cannot contain `/` or `..` — so both are validated, and a bad one
    // in either position must stop before the network.
    assert!(wireserve_admin::cmd_approve_service(&client, "Bad_Name", "plex").is_err());
    assert!(wireserve_admin::cmd_approve_service(&client, "homeserver", "Bad_Service").is_err());
    assert!(wireserve_admin::cmd_deny_service(&client, "Bad_Name", "plex", None).is_err());
    assert!(wireserve_admin::cmd_deny_service(&client, "homeserver", "Bad_Service", None).is_err());
    assert!(wireserve_admin::cmd_approve_service(&client, "homeserver", "../../etc/passwd").is_err());
    assert!(wireserve_admin::cmd_export_config(&client, mock.base_url.as_str(), "Bad_Name", &Default::default()).is_err());
    assert!(
        wireserve_admin::cmd_export_config_refresh(&client, mock.base_url.as_str(), "Bad_Name", &Default::default())
            .is_err()
    );

    assert_eq!(
        mock.request_count(),
        0,
        "an invalid name must never reach the network"
    );
}

#[test]
fn clear_endpoint_hits_the_endpoint_subpath_not_the_node_path() {
    // The two DELETEs differ by one path segment and mean very different
    // things: /admin/nodes/{name} destroys the node record,
    // /admin/nodes/{name}/endpoint only drops a routing hint. Pin which
    // one the client actually calls.
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::cmd_clear_endpoint(&client, "homeserver", None).unwrap();

    assert_eq!(mock.request_count(), 1);
    let paths = mock.paths();
    assert_eq!(paths, vec!["/admin/nodes/:name/endpoint".to_string()]);
}

#[test]
fn approve_service_puts_both_names_in_the_path() {
    // Approval binds to (name, node). If the node name were dropped from
    // the path the server would be approving "whoever holds this name",
    // which is the exact thing the design refuses to offer.
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::cmd_approve_service(&client, "homeserver", "plex").unwrap();

    assert_eq!(
        mock.paths(),
        vec!["/admin/nodes/homeserver/services/plex/approve".to_string()]
    );
}

#[test]
fn transit_approval_targets_the_named_node() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::cmd_approve_transit(&client, "relay").unwrap();
    wireserve_admin::cmd_deny_transit(&client, "relay").unwrap();
    assert!(wireserve_admin::cmd_approve_transit(&client, "../peers").is_err());

    assert_eq!(
        mock.paths(),
        vec![
            "/admin/nodes/relay/transit/approve".to_string(),
            "/admin/nodes/relay/transit/deny".to_string(),
        ]
    );
}

#[test]
fn an_export_records_its_relays_and_exit_under_the_devices_name() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    wireserve_admin::export_config::run(&client, mock.base_url.as_str(), "phone", &Default::default()).unwrap();
    let paths = mock.paths();
    assert_eq!(paths.last().map(String::as_str), Some("/admin/nodes/phone/export"), "{paths:?}");
    let plan_at = paths.iter().position(|p| p == "/admin/relays/plan").unwrap();
    let create_at = paths.iter().position(|p| p == "/admin/nodes").unwrap();
    assert!(plan_at < create_at, "relay ports are checked before anything is created: {paths:?}");
}

#[test]
fn deny_service_sends_the_reason_in_the_body() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::cmd_deny_service(&client, "homeserver", "plex", Some("build box owns this"))
        .unwrap();

    assert_eq!(
        mock.paths(),
        vec!["/admin/nodes/homeserver/services/plex/deny".to_string()]
    );
    assert!(
        mock.bodies()[0].contains("build box owns this"),
        "got {:?}",
        mock.bodies()
    );
}

#[test]
fn deny_service_without_a_reason_still_sends_a_json_object() {
    // The handler takes an optional Json body; an empty body with no
    // content-type would be a different code path on the server.
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    wireserve_admin::cmd_deny_service(&client, "homeserver", "plex", None).unwrap();

    assert_eq!(mock.bodies(), vec!["{}".to_string()]);
}

#[test]
fn an_over_long_denial_reason_makes_zero_network_calls() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    let too_long = "x".repeat(wireserve_types::MAX_DENY_REASON_LEN + 1);

    assert!(
        wireserve_admin::cmd_deny_service(&client, "homeserver", "plex", Some(&too_long)).is_err()
    );
    assert_eq!(mock.request_count(), 0);
}

#[test]
fn create_node_sends_admin_bearer_token_and_reaches_server() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    let resp = wireserve_admin::cmd_create_node(&client, "homeserver", NodeKind::Agent, None).unwrap();
    assert_eq!(resp.name, "homeserver");
    assert_eq!(mock.request_count(), 1);
}

#[test]
fn wrong_admin_token_is_rejected_by_server() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), "wrong-token");

    let err = wireserve_admin::cmd_create_node(&client, "homeserver", NodeKind::Agent, None);
    assert!(err.is_err());
}

// ---- Regression coverage: admin and node-facing listeners are separate ----
//
// The real coordinator binds /admin/* and /register on two independently
// configured listeners (spec §4.0). export_config::run must use its
// register_url parameter for /register and never fall back to the admin
// client's base URL for it — these two tests pin that down against mock
// servers that only serve one half each, the way the real deployment does.

#[test]
fn export_config_succeeds_against_two_genuinely_separate_listeners() {
    let admin_mock = MockCoordinator::start_admin_only(TOKEN);
    let register_mock = MockCoordinator::start_register_only(TOKEN);
    let client = AdminClient::new(admin_mock.base_url.as_str(), TOKEN);

    let conf = wireserve_admin::export_config::run(&client, register_mock.base_url.as_str(), "phone", &Default::default())
        .expect("device create must work when admin and register URLs point at different listeners")
        .conf;
    assert!(conf.contains("[Interface]"));
}

#[test]
fn export_config_fails_cleanly_if_register_url_points_at_the_admin_only_listener() {
    let admin_mock = MockCoordinator::start_admin_only(TOKEN);
    let client = AdminClient::new(admin_mock.base_url.as_str(), TOKEN);

    // Pointing register_url at a listener with no /register route must be
    // a clean error, not a panic and not a silently-wrong success.
    let result = wireserve_admin::export_config::run(&client, admin_mock.base_url.as_str(), "phone", &Default::default());
    assert!(result.is_err());
}

#[test]
fn list_peers_reflects_mock_directory() {
    let mock = MockCoordinator::start(TOKEN);
    mock.set_peers(vec![PeerInfo {
        name: "homeserver".into(),
        pubkey: "pk".into(),
        ip4: "100.90.0.3".into(),
        ip6: "fd00:90::3".into(),
        endpoint_addr: None,
        endpoint_addr_v4: None,
        endpoint_addr_v6: None,
        lan_addr: None,
        reflexive_addr: None,
        last_handshake: None,
        relay: Default::default(),
    }]);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    let resp = wireserve_admin::cmd_list_peers(&client).unwrap();
    assert_eq!(resp.peers.len(), 1);
    assert_eq!(resp.peers[0].name, "homeserver");
}

#[test]
fn tags_by_tag_inverts_the_per_node_map() {
    let mock = MockCoordinator::start(TOKEN);
    mock.set_tags(&[("web", &["ops", "tv"]), ("db", &["ops"])]);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    let resp = wireserve_admin::cmd_list_peers(&client).unwrap();
    let by_tag = wireserve_admin::tags_by_tag(&resp);
    assert_eq!(by_tag["ops"], vec!["db", "web"]);
    assert_eq!(by_tag["tv"], vec!["web"]);
    assert_eq!(by_tag.len(), 2);
}

#[test]
fn tags_by_tag_is_empty_without_tags() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);
    let resp = wireserve_admin::cmd_list_peers(&client).unwrap();
    assert!(wireserve_admin::tags_by_tag(&resp).is_empty());
}

// ---- F8: node delete ----

#[test]
fn delete_node_sends_delete_with_admin_token_and_validates_name_first() {
    let mock = MockCoordinator::start(TOKEN);
    let client = AdminClient::new(mock.base_url.as_str(), TOKEN);

    assert!(wireserve_admin::cmd_delete_node(&client, "Bad_Name").is_err());
    assert_eq!(mock.request_count(), 0);

    wireserve_admin::cmd_delete_node(&client, "orphan").unwrap();
    assert_eq!(mock.request_count(), 1);

    let wrong = AdminClient::new(mock.base_url.as_str(), "wrong-token");
    assert!(wireserve_admin::cmd_delete_node(&wrong, "orphan").is_err());
}

// ---- the admin API on a Unix socket (PLAN.md M56) ----

/// The real `wireserve-admin`, with nothing of this machine's own settings
/// and a proxy that would fail anything sent through it.
fn admin_command(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_wireserve-admin"))
        .args(args)
        .env_clear()
        .env("HOME", "/nonexistent/path/for/test")
        .env("http_proxy", "http://127.0.0.1:9")
        .env("all_proxy", "http://127.0.0.1:9")
        .env("no_proxy", "127.0.0.1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn the_cli_works_through_a_socket_and_registers_a_device_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let admin = MockCoordinator::start_admin_on_socket(TOKEN, &dir.path().join("admin.sock"));
    let nodes = MockCoordinator::start_register_only(TOKEN);

    let out = admin_command(&["--coordinator-url", &admin.base_url, "--admin-token", TOKEN, "node", "create", "laptop"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("jtk_mock"));
    assert!(!stderr.contains("warning"), "nothing crosses a network: {stderr}");

    let conf = dir.path().join("phone.conf");
    let args = ["--coordinator-url", &admin.base_url, "--admin-token", TOKEN, "--register-url", &nodes.base_url];
    let out = admin_command(&[&args[..], &["device", "create", "phone", "--out", conf.to_str().unwrap()]].concat());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(conf.exists());
    assert_eq!(nodes.paths(), ["/register"], "the node-facing listener is still its own, over HTTP");
}

#[test]
fn a_wrong_token_or_path_is_an_error_through_a_socket_too() {
    let dir = tempfile::tempdir().unwrap();
    let admin = MockCoordinator::start_admin_on_socket(TOKEN, &dir.path().join("admin.sock"));
    let gone = format!("unix:{}/gone.sock", dir.path().display());
    for (url, token, want) in [
        (admin.base_url.as_str(), "wrong", "401"),
        (gone.as_str(), TOKEN, "is the coordinator running?"),
        ("unix:admin.sock", TOKEN, "unix:/absolute/path"),
    ] {
        let out = admin_command(&["--coordinator-url", url, "--admin-token", token, "node", "list"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains(want), "{url}: {stderr}");
    }
}

#[test]
fn a_redirect_is_not_followed_from_a_socket() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admin.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let served = std::thread::spawn(move || {
        // The first connection is the client's look at whether anyone is there.
        drop(listener.accept().unwrap());
        let (mut conn, _) = listener.accept().unwrap();
        let _ = conn.read(&mut [0; 4096]).unwrap();
        conn.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let client = AdminClient::for_url(&format!("unix:{}", path.display()), TOKEN).unwrap();
    let err = client.list_peers().unwrap_err();
    assert!(matches!(err, wireserve_admin::client::ClientError::Api { status, .. } if status == 307), "{err}");
    served.join().unwrap();
}

//! A device claimed end to end (PLAN.md M38), and a person signed in to a
//! service (PLAN.md M48), against an identity provider running in this
//! process: discovery, PKCE, the ID token's signature and nonce, the
//! confirmation or the ticket, and refreshing the groups afterwards.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Form, State};
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use openidconnect::core::{
    CoreGenderClaim, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreResponseType, CoreRsaPrivateSigningKey, CoreSubjectIdentifierType,
};
use openidconnect::{
    AdditionalClaims, Audience, AuthUrl, EmptyAdditionalProviderMetadata, EndUserEmail, IdToken, IdTokenClaims,
    IssuerUrl, JsonWebKeySetUrl, Nonce, PrivateSigningKey, ResponseTypes, StandardClaims, SubjectIdentifier, TokenUrl,
    UserInfoUrl,
};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;
use wireserve_coordinator::{build_state, db::Db, routes, AppState, Config};

const KEY: &str = include_str!("fixtures/oidc-test-key.pem");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Groups {
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
}
impl AdditionalClaims for Groups {}

/// What the provider knows: codes it handed out, and the groups a refresh
/// reports now.
#[derive(Default)]
struct Idp {
    issuer: String,
    /// code -> (nonce, PKCE challenge, sub, groups)
    codes: HashMap<String, (String, String, String, Vec<String>)>,
    groups_now: Vec<String>,
    refuse_refresh: bool,
    /// The email in its tokens is not marked verified (PLAN.md #275).
    unverified_email: bool,
    /// How many requests reached the token endpoint.
    token_hits: usize,
    /// Each refresh token presented, in order; each refresh hands out a new
    /// one.
    presented: Vec<String>,
    /// The userinfo endpoint fails, and a refreshed ID token carries no
    /// groups, so a refresh must ask it.
    userinfo_down: bool,
    /// Whom a refreshed ID token names, if not alice.
    refresh_sub: Option<String>,
}

type Shared = Arc<Mutex<Idp>>;

fn id_token(issuer: &str, sub: &str, groups: Option<&[String]>, nonce: Option<&str>, verified: bool) -> String {
    let key = CoreRsaPrivateSigningKey::from_pem(KEY, None).unwrap();
    let now = chrono::Utc::now();
    let mut claims = IdTokenClaims::<Groups, CoreGenderClaim>::new(
        IssuerUrl::new(issuer.into()).unwrap(),
        vec![Audience::new("wireserve".into())],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(sub.into()))
            .set_email(Some(EndUserEmail::new(format!("{sub}@example.com"))))
            .set_email_verified(Some(verified)),
        Groups { groups: groups.map(<[String]>::to_vec) },
    );
    if let Some(n) = nonce {
        claims = claims.set_nonce(Some(Nonce::new(n.into())));
    }
    IdToken::<Groups, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>::new(
        claims,
        &key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap()
    .to_string()
}

async fn discovery(State(idp): State<Shared>) -> impl IntoResponse {
    let issuer = idp.lock().unwrap().issuer.clone();
    let metadata = CoreProviderMetadata::new(
        IssuerUrl::new(issuer.clone()).unwrap(),
        AuthUrl::new(format!("{issuer}/authorize")).unwrap(),
        JsonWebKeySetUrl::new(format!("{issuer}/jwks")).unwrap(),
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Public],
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(TokenUrl::new(format!("{issuer}/token")).unwrap()))
    .set_userinfo_endpoint(Some(UserInfoUrl::new(format!("{issuer}/userinfo")).unwrap()));
    axum::Json(serde_json::to_value(metadata).unwrap())
}

/// Asked only when a refreshed ID token carries no groups, which it does
/// only while `userinfo_down`: it times out, as far as the caller can tell.
async fn userinfo() -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

async fn jwks() -> impl IntoResponse {
    let key = CoreRsaPrivateSigningKey::from_pem(KEY, None).unwrap();
    axum::Json(serde_json::to_value(CoreJsonWebKeySet::new(vec![key.as_verification_key()])).unwrap())
}

async fn token(State(idp): State<Shared>, Form(form): Form<HashMap<String, String>>) -> axum::response::Response {
    use base64::Engine as _;
    use sha2::Digest as _;
    let mut idp = idp.lock().unwrap();
    idp.token_hits += 1;
    let issuer = idp.issuer.clone();
    let tokens = |id: String, refresh: &str| {
        axum::Json(serde_json::json!({
            "access_token": "at", "token_type": "Bearer", "expires_in": 300,
            "refresh_token": refresh, "id_token": id,
        }))
        .into_response()
    };
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some((nonce, challenge, sub, groups)) = form.get("code").and_then(|c| idp.codes.remove(c)) else {
                return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "invalid_grant"}))).into_response();
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()));
            if digest != challenge {
                return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "invalid_grant"}))).into_response();
            }
            tokens(id_token(&issuer, &sub, Some(&groups), Some(&nonce), !idp.unverified_email), "rt-1")
        }
        Some("refresh_token") if idp.refuse_refresh => {
            (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "invalid_grant"}))).into_response()
        }
        Some("refresh_token") => {
            idp.presented.push(form.get("refresh_token").cloned().unwrap_or_default());
            let rotated = format!("rt-{}", idp.presented.len() + 1);
            let sub = idp.refresh_sub.clone().unwrap_or_else(|| "alice".into());
            let groups = (!idp.userinfo_down).then(|| idp.groups_now.clone());
            tokens(id_token(&issuer, &sub, groups.as_deref(), None, !idp.unverified_email), &rotated)
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn start_idp() -> Shared {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp: Shared = Arc::new(Mutex::new(Idp { issuer, ..Idp::default() }));
    let app = Router::new()
        .route("/.well-known/openid-configuration", axum::routing::get(discovery))
        .route("/jwks", axum::routing::get(jwks))
        .route("/token", axum::routing::post(token))
        .route("/userinfo", axum::routing::get(userinfo))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    idp
}

struct App {
    router: Router,
    state: AppState,
    _db: tempfile::NamedTempFile,
}

fn app(issuer: &str) -> App {
    let db_file = tempfile::NamedTempFile::new().unwrap();
    let config = config(issuer, &db_file);
    let db = Db::open(db_file.path()).unwrap();
    let state = build_state(config, db);
    let router = routes::node_router(state.clone()).merge(routes::admin_router(state.clone()));
    App { router, state, _db: db_file }
}

fn config(issuer: &str, db_file: &tempfile::NamedTempFile) -> Config {
    Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_token: "admin".into(),
        db_path: db_file.path().to_str().unwrap().into(),
        net_v4_cidr: "100.90.0.0/24".into(),
        net_v6_prefix: "fd00:90::/64".into(),
        service_domain: None,
        identity_headers: Default::default(),
        public_url: Some("http://mesh.test".into()),
        oidc: Some(wireserve_coordinator::config::OidcConfig {
            issuer: issuer.into(),
            client_id: "wireserve".into(),
            client_secret: "s3cret".into(),
            scopes: vec!["openid".into(), "groups".into(), "offline_access".into()],
            groups_claim: "groups".into(),
            refresh_interval: std::time::Duration::from_secs(900),
            token_key: [7; 32],
            sign_in_key: [9; 32],
            redirect_url: "http://mesh.test/oidc/callback".into(),
        }),
        dns: None,
        acme: wireserve_coordinator::config::acme_from_lookup(|_| None).unwrap(),
        online_threshold_secs: 180,
        relay_port_base: wireserve_types::DEFAULT_RELAY_PORT_BASE,
        rate_limit_max: 1000,
        rate_limit_window_secs: 60,
        trust_proxy_headers: false,
        trusted_proxy: None,
        join_token_ttl_secs: 1800,
        global_auth_failure_max: u32::MAX,
        global_auth_failure_window_secs: 60,
        require_service_approval: false,
        reflexive_rate_limit_max: 1000,
        reflexive_rate_limit_window_secs: 60,
        poll_rate_burst: 20,
        poll_rate_per_min: 0,
        reserved_service_names: Vec::new(),
        strip_headers: Vec::new(),
        forwarding_nodes: Vec::new(),
        cross_site_services: Vec::new(),
    }
}

async fn call(router: &Router, method: &str, uri: &str, cookie: Option<&str>, form: Option<&str>) -> axum::response::Response {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if uri.starts_with("/admin") {
        b = b.header(header::AUTHORIZATION, "Bearer admin").header(header::CONTENT_TYPE, "application/json");
    }
    if form.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let body = match (form, uri.starts_with("/admin/nodes") && method == "POST" && !uri.contains("claim")) {
        (Some(f), _) => Body::from(f.to_string()),
        (None, true) => Body::from(r#"{"name":"laptop"}"#),
        _ => Body::empty(),
    };
    let mut req = b.body(body).unwrap();
    req.extensions_mut().insert(ConnectInfo("203.0.113.10:1234".parse::<SocketAddr>().unwrap()));
    router.clone().oneshot(req).await.unwrap()
}

async fn text(resp: axum::response::Response) -> String {
    String::from_utf8_lossy(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).into_owned()
}

fn query(url: &str, key: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .map(percent_decode)
        .unwrap_or_else(|| panic!("{key} not in {url}"))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Starts a claim for `laptop` and plays the provider's part: the browser
/// is sent to sign in, and `sub` does. Returns (cookie, callback path).
async fn signed_in(app: &App, idp: &Shared, sub: &str, groups: &[&str]) -> (String, String) {
    let resp = call(&app.router, "POST", "/admin/nodes/laptop/claim", None, None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let link: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    let path = link["url"].as_str().unwrap().trim_start_matches("http://mesh.test").to_string();

    let resp = call(&app.router, "GET", &path, None, None).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers()[header::LOCATION].to_str().unwrap().to_string();
    let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    assert!(location.starts_with(&format!("{}/authorize?", idp.lock().unwrap().issuer)), "{location}");
    assert_eq!(query(&location, "redirect_uri"), "http://mesh.test/oidc/callback");
    assert_eq!(query(&location, "code_challenge_method"), "S256");

    let code = format!("code-{sub}");
    idp.lock().unwrap().codes.insert(
        code.clone(),
        (
            query(&location, "nonce"),
            query(&location, "code_challenge"),
            sub.to_string(),
            groups.iter().map(|g| (*g).to_string()).collect(),
        ),
    );
    (cookie, format!("/oidc/callback?code={code}&state={}", query(&location, "state")))
}

#[tokio::test]
async fn a_device_is_claimed_confirmed_and_its_owners_groups_kept_current() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    call(&app.router, "POST", "/admin/nodes", None, None).await;

    let (cookie, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let resp = call(&app.router, "GET", &callback, Some(&cookie), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-frame-options"], "DENY");
    let page = text(resp).await;
    assert!(page.contains("<strong>laptop</strong>") && page.contains("alice@example.com") && page.contains("family"), "{page}");
    // The page is served at /oidc/callback: a relative action would post to /oidc/confirm.
    assert!(page.contains("<form method=\"post\" action=\"/claim/confirm\">"), "{page}");
    let token = page.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();

    // Not without the browser that started it, nor without its token.
    let resp = call(&app.router, "POST", "/claim/confirm", None, Some(&format!("token={token}"))).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = call(&app.router, "POST", "/claim/confirm", Some(&cookie), Some("token=wrong")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // Neither spent it: the person's own answer still goes through.
    let resp = call(&app.router, "POST", "/claim/confirm", Some(&cookie), Some(&format!("token={token}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(text(resp).await.contains("is yours now"));

    let oidc = app.state.oidc.clone().unwrap();
    let owner = {
        let conn = app.state.db.conn.lock().await;
        let node = wireserve_coordinator::db::nodes::find_by_name(&conn, "laptop").unwrap().unwrap();
        wireserve_coordinator::db::owners::of(&conn, node.id).unwrap().expect("laptop has an owner")
    };
    assert_eq!((owner.sub.as_str(), owner.groups.as_slice()), ("alice", &["family".to_string()][..]));
    assert_eq!(owner.email.as_deref(), Some("alice@example.com"), "verified, so kept");
    assert_eq!(oidc.open(owner.node_id, &owner.refresh_token_enc).as_deref(), Some("rt-1"));
    assert!(!owner.refresh_token_enc.contains("rt-1"), "sealed at rest");

    // Once only.
    let resp = call(&app.router, "POST", "/claim/confirm", Some(&cookie), Some(&format!("token={token}"))).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // The groups follow the provider, and the rotated token is kept.
    idp.lock().unwrap().groups_now = vec!["admins".into()];
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    let owner = wireserve_coordinator::db::owners::of(&*app.state.db.conn.lock().await, owner.node_id).unwrap().unwrap();
    assert_eq!(owner.groups, ["admins"]);
    assert_eq!(oidc.open(owner.node_id, &owner.refresh_token_enc).as_deref(), Some("rt-2"));

    // A provider refusing the token ends the ownership.
    idp.lock().unwrap().refuse_refresh = true;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    assert!(wireserve_coordinator::db::owners::of(&*app.state.db.conn.lock().await, owner.node_id).unwrap().is_none());
}

#[tokio::test]
async fn a_return_that_does_not_match_its_start_is_refused() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    call(&app.router, "POST", "/admin/nodes", None, None).await;

    let (cookie, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let forged = callback.split("&state=").next().unwrap().to_string() + "&state=forged";
    assert_eq!(call(&app.router, "GET", &forged, Some(&cookie), None).await.status(), StatusCode::BAD_REQUEST);
    // And that sign-in cannot be finished afterwards either.
    assert_eq!(call(&app.router, "GET", &callback, Some(&cookie), None).await.status(), StatusCode::BAD_REQUEST);

    // Another browser's cookie does not carry someone else's sign-in.
    let (_, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let (other_cookie, _) = signed_in(&app, &idp, "mallory", &["family"]).await;
    assert_eq!(call(&app.router, "GET", &callback, Some(&other_cookie), None).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_an_email_the_provider_verified_is_kept() {
    // PLAN.md #275: the owner's email reaches backends as an identity
    // header; an unverified one is whatever the person typed.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    call(&app.router, "POST", "/admin/nodes", None, None).await;
    idp.lock().unwrap().unverified_email = true;

    let (cookie, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let page = text(call(&app.router, "GET", &callback, Some(&cookie), None).await).await;
    assert!(!page.contains("alice@example.com"), "not even shown: {page}");
    let token = page.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let resp = call(&app.router, "POST", "/claim/confirm", Some(&cookie), Some(&format!("token={token}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let owner = || async {
        let conn = app.state.db.conn.lock().await;
        let node = wireserve_coordinator::db::nodes::find_by_name(&conn, "laptop").unwrap().unwrap();
        wireserve_coordinator::db::owners::of(&conn, node.id).unwrap().expect("laptop has an owner")
    };
    assert_eq!(owner().await.email, None, "claimed, but the email is not kept");

    // Verified later: a refresh brings it.
    let oidc = app.state.oidc.clone().unwrap();
    idp.lock().unwrap().unverified_email = false;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    assert_eq!(owner().await.email.as_deref(), Some("alice@example.com"));
    // No longer verified (changed at the provider): a refresh clears it.
    idp.lock().unwrap().unverified_email = true;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    assert_eq!(owner().await.email, None);
}

#[tokio::test]
async fn an_issuer_differing_only_in_a_trailing_slash_is_found() {
    // Authentik's issuers end in a slash and Keycloak's do not; whichever
    // way it was typed, the claim reaches the provider's sign-in.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&format!("{issuer}/"));
    call(&app.router, "POST", "/admin/nodes", None, None).await;
    let (cookie, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let resp = call(&app.router, "GET", &callback, Some(&cookie), None).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", text(resp).await);
}

// ---- PLAN.md M48: the sign-in ----

/// A DNS provider that takes everything: the sign-in needs DNS records to
/// exist, not to be anywhere.
struct NoDns;

impl wireserve_coordinator::dns::provider::DnsWriter for NoDns {
    fn existing<'a>(&'a self, _: &'a str) -> wireserve_coordinator::dns::provider::ReadFuture<'a> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn set_a<'a>(&'a self, _: &'a str, _: std::net::Ipv4Addr) -> wireserve_coordinator::dns::provider::WriteFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn delete_a<'a>(&'a self, _: &'a str) -> wireserve_coordinator::dns::provider::WriteFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn add_txt<'a>(&'a self, _: &'a str, _: &'a str) -> wireserve_coordinator::dns::provider::WriteFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn remove_txt<'a>(&'a self, _: &'a str, _: &'a str) -> wireserve_coordinator::dns::provider::WriteFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

fn signing_app(issuer: &str) -> App {
    let db_file = tempfile::NamedTempFile::new().unwrap();
    let mut config = config(issuer, &db_file);
    config.service_domain = Some("int.test".into());
    config.dns = Some(wireserve_coordinator::dns::DnsConfig {
        provider: wireserve_coordinator::dns::config::DnsProvider::Cloudflare { token: "t".into() },
        zone: "int.test".into(),
        ttl: 300,
    });
    let db = Db::open(db_file.path()).unwrap();
    let state = wireserve_coordinator::build_state_with_dns(config, db, Some(Arc::new(NoDns)));
    let router = routes::node_router(state.clone()).merge(routes::admin_router(state.clone()));
    App { router, state, _db: db_file }
}

async fn json(router: &Router, method: &str, uri: &str, bearer: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo("203.0.113.10:1234".parse::<SocketAddr>().unwrap()));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    (status, serde_json::from_str(&text(resp).await).unwrap_or(serde_json::Value::Null))
}

/// A node joined, its bearer token.
async fn join(app: &App, name: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let (_, created) = json(&app.router, "POST", "/admin/nodes", "admin", serde_json::json!({ "name": name })).await;
    let pubkey = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(name.as_bytes()));
    let body = serde_json::json!({ "join_token": created["join_token"], "pubkey": pubkey, "listen_port": 51820 });
    let (status, joined) = json(&app.router, "POST", "/register", "", body).await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    joined["bearer_token"].as_str().unwrap().to_string()
}

/// `home` serving `grafana` on 443 with TLS, in a group only `oidc:family`
/// is granted. Returns home's and another node's bearer tokens, and the
/// coordinator's public key as nodes are told it.
async fn grafana(app: &App) -> (String, String, wireserve_types::session::VerifyingKey) {
    let home = join(app, "home").await;
    let other = join(app, "other").await;
    let poll = serde_json::json!({
        "services": [{"name": "grafana", "ports": [{"public": 443, "target": 3000, "proto": "tcp"}]}],
        "tls_ready": ["grafana"],
        "capabilities": [wireserve_types::CAP_SIGN_IN],
    });
    json(&app.router, "POST", "/poll", &home, poll.clone()).await;
    json(&app.router, "POST", "/admin/groups", "admin", serde_json::json!({"name": "ops"})).await;
    json(&app.router, "PUT", "/admin/groups/ops/services/grafana", "admin", serde_json::Value::Null).await;
    json(&app.router, "POST", "/admin/grants", "admin", serde_json::json!({"source": "oidc:family", "group": "ops"})).await;
    let (_, body) = json(&app.router, "POST", "/poll", &home, poll).await;
    let access = body["access"].as_array().unwrap().iter().find(|a| a["name"] == "grafana").unwrap().clone();
    assert_eq!((&access["sign_in"], &access["sign_in_groups"]), (&serde_json::json!(true), &serde_json::json!(["family"])), "{body}");
    let si = &body["naming"]["sign_in"];
    assert_eq!(si["login_url"], "http://mesh.test", "{body}");
    let key = wireserve_types::session::parse_public_key(si["public_key"].as_str().unwrap()).unwrap();
    (home, other, key)
}

/// A browser sent to sign in to grafana, signing in at the provider as
/// `sub`: the coordinator's last answer, and the cookies it set.
/// The hash of the browser's bind cookie, as its terminator passes it on.
const BIND: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";

async fn sign_in_as(app: &App, idp: &Shared, sub: &str, groups: &[&str]) -> (axum::response::Response, Vec<String>) {
    let (flow, callback) = start_sign_in(app, idp, sub, groups).await;
    let resp = call(&app.router, "GET", &callback, Some(&flow), None).await;
    let cookies = resp.headers().get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string()).collect();
    (resp, cookies)
}

/// A browser sent to sign in to grafana, and the provider ready to sign
/// `sub` in: the flow cookie, and the callback the provider would send the
/// browser back to.
async fn start_sign_in(app: &App, idp: &Shared, sub: &str, groups: &[&str]) -> (String, String) {
    let resp = call(&app.router, "GET", &format!("/sign-in?service=grafana.int.test&to=%2Fd%3Fx%3D1&bind={BIND}"), None, None).await;
    assert_eq!(resp.status(), StatusCode::FOUND, "{}", text(resp).await);
    let location = resp.headers()[header::LOCATION].to_str().unwrap().to_string();
    let flow = resp.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    assert_eq!(query(&location, "redirect_uri"), "http://mesh.test/oidc/callback", "the one callback, shared with claims");
    let code = format!("code-{sub}-{}-{}", groups.join("-"), query(&location, "state"));
    let entry = (query(&location, "nonce"), query(&location, "code_challenge"), sub.to_string(), groups.iter().map(|g| (*g).to_string()).collect());
    idp.lock().unwrap().codes.insert(code.clone(), entry);
    (flow, format!("/oidc/callback?code={code}&state={}", query(&location, "state")))
}

fn ticket_of(resp: &axum::response::Response) -> String {
    let location = resp.headers()[header::LOCATION].to_str().unwrap();
    assert!(location.starts_with("https://grafana.int.test/.wireserve/callback?ticket="), "{location}");
    query(location, "ticket")
}

#[tokio::test]
async fn a_person_signs_in_to_a_service_and_only_its_own_node_learns_who() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, other, key) = grafana(&app).await;

    let (resp, cookies) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let ticket = ticket_of(&resp);
    let login = cookies.iter().find(|c| c.starts_with("wireserve-login=")).expect("the coordinator's own login").clone();

    // Another node can't redeem it, and trying does not spend it.
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket, "bind": BIND});
    let (status, _) = json(&app.router, "POST", "/sign-in/redeem", &other, redeem.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["to"], "/d?x=1");
    let token = answer["token"].as_str().unwrap().to_string();
    let s = wireserve_types::session::verify(&key, &token).expect("signed by the coordinator");
    assert_eq!((s.sub.as_str(), s.aud.as_str(), s.groups.as_slice()), ("alice", "grafana.int.test", &["family".to_string()][..]));
    assert!(s.exp > chrono::Utc::now().timestamp() + 800, "good until the groups are due again");
    assert_eq!(json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await.0, StatusCode::GONE, "once only");

    // Signed in already: the next visit goes straight back with a ticket.
    let resp = call(&app.router, "GET", &format!("/sign-in?service=grafana.int.test&to=%2F&bind={BIND}"), Some(&login), None).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    ticket_of(&resp);

    // Renewing: only by its own node, only for its own service.
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": token});
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &other, renew.clone()).await.0, StatusCode::FORBIDDEN);
    let elsewhere = serde_json::json!({"fqdn": "vault.int.test", "token": token});
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, elsewhere).await.0, StatusCode::FORBIDDEN);
    let (status, answer) = json(&app.router, "POST", "/sign-in/renew", &home, renew.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    // Due: the provider is asked, the groups follow it, the token rotates.
    let backdate = || async {
        app.state.db.conn.lock().await
            .execute("UPDATE sign_in_sessions SET refreshed_at = '2020-01-01T00:00:00+00:00'", [])
            .unwrap();
    };
    backdate().await;
    idp.lock().unwrap().groups_now = vec!["admins".into(), "family".into()];
    let (_, answer) = json(&app.router, "POST", "/sign-in/renew", &home, renew.clone()).await;
    let s = wireserve_types::session::verify(&key, answer["token"].as_str().unwrap()).unwrap();
    assert_eq!(s.groups, ["admins", "family"]);
    let status = text(call(&app.router, "GET", "/admin/owners", None, None).await).await;
    assert!(status.contains("\"sign_in\":true") && status.contains("alice@example.com"), "{status}");

    // The provider refusing the refresh token ends the session.
    backdate().await;
    idp.lock().unwrap().refuse_refresh = true;
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, renew).await.0, StatusCode::GONE);
}

/// `bearer`'s node declaring grafana and serving it with TLS, as
/// [`grafana`]'s `home` does: the id of its declaration, as the answer has it.
async fn declares_grafana(app: &App, bearer: &str) -> String {
    let poll = serde_json::json!({
        "services": [{"name": "grafana", "ports": [{"public": 443, "target": 3000, "proto": "tcp"}]}],
        "tls_ready": ["grafana"],
        "capabilities": [wireserve_types::CAP_SIGN_IN],
    });
    let (status, body) = json(&app.router, "POST", "/poll", bearer, poll).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["access"].as_array().unwrap().iter().find(|a| a["name"] == "grafana").unwrap();
    access["declaration"].as_str().unwrap_or_default().to_string()
}

/// `token`, changed by `change` and signed again by the coordinator's key
/// ([`config`]'s).
fn signed_again(token: &str, change: impl Fn(&mut wireserve_types::session::Session)) -> String {
    let key = wireserve_types::session::signing_key(&[9; 32]);
    let mut claims = wireserve_types::session::verify(&key.verifying_key(), token).unwrap();
    change(&mut claims);
    wireserve_types::session::sign(&key, &claims)
}

#[tokio::test]
async fn a_service_that_moves_to_another_node_takes_no_sessions_with_it() {
    // PLAN.md M55: whoever ran the service saw its visitors' tokens, and
    // must not be let in with them where the name goes next.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, other, _) = grafana(&app).await;
    let (resp, cookies) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let login = cookies.iter().find(|c| c.starts_with("wireserve-login=")).unwrap().clone();
    let redeem = |ticket: &str| serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket, "bind": BIND});
    let held = |token: &str| serde_json::json!({"fqdn": "grafana.int.test", "token": token});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem(&ticket_of(&resp))).await;
    let fresh = answer["token"].as_str().unwrap().to_string();
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, held(&fresh)).await.0, StatusCode::OK);
    // A ticket home saw in its callback, and kept.
    let again = format!("/sign-in?service=grafana.int.test&bind={BIND}");
    let kept = ticket_of(&call(&app.router, "GET", &again, Some(&login), None).await);

    let (status, _) = json(&app.router, "POST", "/admin/nodes/home/revoke", "admin", serde_json::Value::Null).await;
    assert!(status.is_success(), "{status}");
    declares_grafana(&app, &other).await;

    let expired = signed_again(&fresh, |s| s.exp = 1);
    let from_before = signed_again(&fresh, |s| s.decl = None);
    for (what, token) in [("fresh", &fresh), ("expired", &expired), ("from before tokens named a declaration", &from_before)] {
        assert_eq!(json(&app.router, "POST", "/sign-in/renew", &other, held(token)).await.0, StatusCode::GONE, "{what}");
        assert_eq!(json(&app.router, "POST", "/sign-in/end", &other, held(token)).await.0, StatusCode::GONE, "{what}");
    }
    assert_eq!(json(&app.router, "POST", "/sign-in/redeem", &other, redeem(&kept)).await.0, StatusCode::GONE, "nor its tickets");
    let live = wireserve_coordinator::db::sessions::all(&*app.state.db.conn.lock().await).unwrap();
    assert_eq!(live.len(), 1, "the person's session itself goes on");

    // So the person is signed in at the new node without the provider.
    let resp = call(&app.router, "GET", &again, Some(&login), None).await;
    let (status, answer) = json(&app.router, "POST", "/sign-in/redeem", &other, redeem(&ticket_of(&resp))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _) = json(&app.router, "POST", "/sign-in/renew", &other, held(answer["token"].as_str().unwrap())).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_node_that_rejoins_starts_its_services_sessions_afresh() {
    // PLAN.md M55: whoever held its old key may hold its visitors' tokens.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, other, key) = grafana(&app).await;
    let before = declares_grafana(&app, &home).await;
    assert_eq!(declares_grafana(&app, &home).await, before, "kept from poll to poll");
    let (resp, _) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    let token = answer["token"].as_str().unwrap();
    assert_eq!(wireserve_types::session::verify(&key, token).unwrap().decl.as_deref(), Some(before.as_str()));
    let (_, polled) = json(&app.router, "POST", "/poll", &other, serde_json::json!({"services": []})).await;
    assert!(!polled.to_string().contains(&before), "told to the service's own node only");

    let (_, created) = json(&app.router, "POST", "/admin/nodes/home/rejoin", "admin", serde_json::json!({})).await;
    let body = serde_json::json!({ "join_token": created["join_token"], "pubkey": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "listen_port": 51820 });
    let (status, joined) = json(&app.router, "POST", "/register", "", body).await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    let home = joined["bearer_token"].as_str().unwrap();
    let after = declares_grafana(&app, home).await;
    assert!(after.len() == 32 && after != before, "{before} {after}");
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": token});
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", home, renew).await.0, StatusCode::GONE);
}

#[tokio::test]
async fn someone_the_service_does_not_admit_gets_no_ticket() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "mallory", &["guests"]).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().get(header::LOCATION).is_none());
    assert!(
        !resp.headers().get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().starts_with("wireserve-login=")),
        "no login cookie"
    );
    assert!(text(resp).await.contains("not for any of your groups"));
    let kept = wireserve_coordinator::db::sessions::all(&*app.state.db.conn.lock().await).unwrap();
    assert!(kept.is_empty(), "nothing kept for someone not admitted (PLAN.md #313): {kept:?}");

    // Nor is anywhere but a path on the service somewhere to go back to.
    for bad in ["//evil.example/", "https%3A%2F%2Fevil.example%2F"] {
        let resp = call(&app.router, "GET", &format!("/sign-in?service=grafana.int.test&to={bad}&bind={BIND}"), None, None).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let resp = call(&app.router, "GET", &format!("/sign-in?service=nothing.int.test&bind={BIND}"), None, None).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = call(&app.router, "GET", "/sign-in?service=grafana.int.test", None, None).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "not from a service's terminator: no bind");
}

#[tokio::test]
async fn signing_out_at_a_service_ends_the_session_everywhere() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, cookies) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    let body = serde_json::json!({"fqdn": "grafana.int.test", "token": answer["token"]});
    assert_eq!(json(&app.router, "POST", "/sign-in/end", &home, body.clone()).await.0, StatusCode::NO_CONTENT);
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, body).await.0, StatusCode::GONE);

    // The coordinator's own login is gone with it: back to the provider.
    let login = cookies.iter().find(|c| c.starts_with("wireserve-login=")).unwrap();
    let resp = call(&app.router, "GET", &format!("/sign-in?service=grafana.int.test&bind={BIND}"), Some(login), None).await;
    assert!(resp.headers()[header::LOCATION].to_str().unwrap().starts_with(&issuer), "asked again");
    let resp = call(&app.router, "GET", "/signed-out", Some(login), None).await;
    assert!(resp.headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
}

#[tokio::test]
async fn a_ticket_works_only_in_the_browser_that_asked_for_it() {
    // PLAN.md #312: someone who signs in and hands their ticket over must
    // not get the other person signed in as them.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "mallory", &["family"]).await;
    let ticket = ticket_of(&resp);
    let elsewhere = "c2".repeat(32);
    let redeem = |bind: &str| serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket, "bind": bind});
    assert_eq!(json(&app.router, "POST", "/sign-in/redeem", &home, redeem(&elsewhere)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(json(&app.router, "POST", "/sign-in/redeem", &home, redeem("")).await.0, StatusCode::GONE, "and it is used up");
}

#[tokio::test]
async fn one_address_starts_only_so_many_sign_ins() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    let uri = format!("/sign-in?service=grafana.int.test&bind={BIND}");
    for _ in 0..wireserve_coordinator::oidc::sign_in::STARTS_PER_MIN {
        assert_eq!(call(&app.router, "GET", &uri, None, None).await.status(), StatusCode::FOUND);
    }
    assert_eq!(call(&app.router, "GET", &uri, None, None).await.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn only_the_coordinators_own_page_signs_a_browser_out() {
    // PLAN.md #313: a link any page can send a browser to must not end its
    // session.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    let (_, cookies) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let login = cookies.iter().find(|c| c.starts_with("wireserve-login=")).unwrap().clone();
    let live = || async { !wireserve_coordinator::db::sessions::all(&*app.state.db.conn.lock().await).unwrap().is_empty() };

    let resp = call(&app.router, "GET", "/signed-out", Some(&login), None).await;
    assert!(text(resp).await.contains("<form method=\"post\" action=\"/signed-out\">"), "a button, not a sign-out");
    assert!(live().await);

    let post = |site: &'static str, origin: &'static str| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/signed-out")
            .header(header::COOKIE, login.clone())
            .header("sec-fetch-site", site)
            .header(header::ORIGIN, origin)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo("203.0.113.10:1234".parse::<SocketAddr>().unwrap()));
        app.router.clone().oneshot(req)
    };
    assert_eq!(post("same-site", "https://evil.int.test").await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(post("same-origin", "https://evil.int.test").await.unwrap().status(), StatusCode::FORBIDDEN);
    assert!(live().await, "neither ended it");
    let resp = post("same-origin", "http://mesh.test").await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
    assert!(!live().await, "the button did");
}

#[tokio::test]
async fn a_sign_in_under_way_outlasts_any_number_started_elsewhere() {
    // Security audit 2026-10-11: the coordinator kept 1,024 sign-ins under
    // way and pushed out the oldest, so starting them from enough addresses
    // made everyone else's start over. It keeps none now.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    let (flow, callback) = start_sign_in(&app, &idp, "alice", &["family"]).await;
    for i in 0..1100u32 {
        let from = format!("2001:db8:{:x}::1", i / 20 + 1);
        let req = || {
            let mut r = Request::builder().uri(format!("/sign-in?service=grafana.int.test&bind={BIND}")).body(Body::empty()).unwrap();
            r.extensions_mut().insert(ConnectInfo(SocketAddr::new(from.parse().unwrap(), 1234)));
            r
        };
        assert_eq!(app.router.clone().oneshot(req()).await.unwrap().status(), StatusCode::FOUND, "start {i}");
    }
    let resp = call(&app.router, "GET", &callback, Some(&flow), None).await;
    ticket_of(&resp);
    assert!(
        resp.headers().get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().starts_with("wireserve-sign-in=; ")),
        "the flow is forgotten once back"
    );
}

#[tokio::test]
async fn a_sign_in_comes_back_only_with_its_own_untouched_cookie() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    let (flow, callback) = start_sign_in(&app, &idp, "alice", &["family"]).await;
    let (other_flow, _) = start_sign_in(&app, &idp, "mallory", &["family"]).await;

    // Another browser's flow, or this one's altered, is no flow at all.
    assert_eq!(call(&app.router, "GET", &callback, Some(&other_flow), None).await.status(), StatusCode::BAD_REQUEST);
    let (name, value) = flow.split_once('=').unwrap();
    let flipped = if value.starts_with('A') { "B" } else { "A" };
    let altered = format!("{name}={flipped}{}", &value[1..]);
    assert_eq!(call(&app.router, "GET", &callback, Some(&altered), None).await.status(), StatusCode::BAD_REQUEST);
    // A sealed owner's token is not a flow either.
    let foreign = format!("{name}={}", app.state.oidc.as_ref().unwrap().seal(1, "{}"));
    assert_eq!(call(&app.router, "GET", &callback, Some(&foreign), None).await.status(), StatusCode::BAD_REQUEST);

    assert_eq!(call(&app.router, "GET", &callback, Some(&flow), None).await.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn a_claim_and_a_sign_in_run_side_by_side_in_one_browser() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;
    call(&app.router, "POST", "/admin/nodes", None, None).await;
    let (claim_cookie, claim_callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    let (flow, callback) = start_sign_in(&app, &idp, "alice", &["family"]).await;
    let both = format!("{claim_cookie}; {flow}");

    let resp = call(&app.router, "GET", &callback, Some(&both), None).await;
    ticket_of(&resp);
    let resp = call(&app.router, "GET", &claim_callback, Some(&both), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(text(resp).await.contains("Yes, this is my device"));
}

/// laptop claimed by alice in the family group, and its owner as stored.
async fn claimed(app: &App, idp: &Shared) -> wireserve_coordinator::db::owners::Owner {
    call(&app.router, "POST", "/admin/nodes", None, None).await;
    let (cookie, callback) = signed_in(app, idp, "alice", &["family"]).await;
    let page = text(call(&app.router, "GET", &callback, Some(&cookie), None).await).await;
    let token = page.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let resp = call(&app.router, "POST", "/claim/confirm", Some(&cookie), Some(&format!("token={token}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let conn = app.state.db.conn.lock().await;
    let node = wireserve_coordinator::db::nodes::find_by_name(&conn, "laptop").unwrap().unwrap();
    wireserve_coordinator::db::owners::of(&conn, node.id).unwrap().unwrap()
}

#[tokio::test]
async fn a_token_rotated_before_a_later_step_failed_is_the_one_used_next() {
    // A provider that rotates refresh tokens has spent the old one by the
    // time it answers, and many revoke the whole family when a spent one
    // comes back: keeping the old one after a userinfo timeout lost the
    // owner at the next refresh.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    let oidc = app.state.oidc.clone().unwrap();
    let owner = claimed(&app, &idp).await;
    let stored = || async {
        wireserve_coordinator::db::owners::of(&*app.state.db.conn.lock().await, owner.node_id).unwrap().unwrap()
    };

    idp.lock().unwrap().groups_now = vec!["family".into()];
    idp.lock().unwrap().userinfo_down = true;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    let o = stored().await;
    assert!(o.stale_since.is_some(), "the groups could not be read: stale");
    assert_eq!(oidc.open(o.node_id, &o.refresh_token_enc).as_deref(), Some("rt-2"), "the rotated token is kept");

    idp.lock().unwrap().userinfo_down = false;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    assert_eq!(idp.lock().unwrap().presented, ["rt-1", "rt-2"], "the next refresh presents the new token");
    let o = stored().await;
    assert!(o.stale_since.is_none());
    assert_eq!(oidc.open(o.node_id, &o.refresh_token_enc).as_deref(), Some("rt-3"));

    // An answer for someone else is not believed, but the token it came
    // with is the one the provider will take next: the old one is spent.
    idp.lock().unwrap().refresh_sub = Some("mallory".into());
    idp.lock().unwrap().groups_now = vec!["admins".into()];
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    let o = stored().await;
    assert_eq!((o.groups.as_slice(), o.stale_since.is_some()), (&["family".to_string()][..], true), "nobody else's groups");
    assert_eq!(oidc.open(o.node_id, &o.refresh_token_enc).as_deref(), Some("rt-4"));
}

#[tokio::test]
async fn a_sessions_token_rotated_before_a_later_step_failed_is_the_one_used_next() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": answer["token"]});
    let backdate = || async {
        app.state.db.conn.lock().await
            .execute("UPDATE sign_in_sessions SET refreshed_at = '2020-01-01T00:00:00+00:00'", [])
            .unwrap();
    };

    backdate().await;
    idp.lock().unwrap().userinfo_down = true;
    let (status, _) = json(&app.router, "POST", "/sign-in/renew", &home, renew.clone()).await;
    assert_eq!(status, StatusCode::OK, "stale, and still counting for now");
    idp.lock().unwrap().userinfo_down = false;
    backdate().await;
    let (status, _) = json(&app.router, "POST", "/sign-in/renew", &home, renew).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(idp.lock().unwrap().presented, ["rt-1", "rt-2"], "the next refresh presents the new token");
}

#[tokio::test]
async fn a_wrong_token_key_makes_owners_stale_and_the_right_one_brings_them_back() {
    // A secrets file not mounted has the key generated afresh: deleting
    // every owner whose token did not open took each device's ownership
    // for good, though the right key would have opened them all again.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    let oidc = app.state.oidc.clone().unwrap();
    let owner = claimed(&app, &idp).await;
    idp.lock().unwrap().groups_now = vec!["family".into()];
    let mut other = app.state.config.oidc.clone().unwrap();
    other.token_key = [8; 32];
    let wrong = wireserve_coordinator::oidc::Oidc::new(other).seal(owner.node_id, "rt-1");
    let db = &app.state.db;
    let set_token = |sealed: String| async move {
        db.conn.lock().await
            .execute("UPDATE node_owners SET refresh_token_enc = ?1", [sealed])
            .unwrap();
    };
    set_token(wrong).await;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    let o = wireserve_coordinator::db::owners::of(&*app.state.db.conn.lock().await, owner.node_id).unwrap();
    let o = o.expect("kept");
    assert!(o.stale_since.is_some(), "stale, as when the provider cannot be asked");
    assert!(idp.lock().unwrap().presented.is_empty(), "nothing to present");

    set_token(owner.refresh_token_enc.clone()).await;
    wireserve_coordinator::oidc::refresh::pass(&app.state, &oidc).await;
    let o = wireserve_coordinator::db::owners::of(&*app.state.db.conn.lock().await, owner.node_id).unwrap().unwrap();
    assert!(o.stale_since.is_none(), "back with the right key");
}

#[tokio::test]
async fn a_session_whose_token_does_not_open_goes_stale_and_its_browser_can_sign_in_again() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, cookies) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let login = cookies.iter().find(|c| c.starts_with("wireserve-login=")).unwrap().clone();
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    app.state.db.conn.lock().await
        .execute("UPDATE sign_in_sessions SET refresh_token_enc = 'sealed-with-another-key', refreshed_at = '2020-01-01T00:00:00+00:00'", [])
        .unwrap();
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": answer["token"]});
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, renew).await.0, StatusCode::OK, "stale, still counting for now");
    let kept = wireserve_coordinator::db::sessions::all(&*app.state.db.conn.lock().await).unwrap();
    assert!(kept.len() == 1 && kept[0].stale_since.is_some(), "kept, stale: {kept:?}");

    let resp = call(&app.router, "GET", &format!("/sign-in?service=grafana.int.test&bind={BIND}"), Some(&login), None).await;
    assert!(resp.headers()[header::LOCATION].to_str().unwrap().starts_with(&issuer), "to the provider, not stuck on it");
}

#[tokio::test]
async fn idle_sessions_and_spent_tickets_go_without_anyone_signing_in_afresh() {
    // Only a new session swept them, so an idle session stayed renewable
    // and tickets piled up for as long as nobody new signed in.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    ticket_of(&resp);
    let (resp, _) = sign_in_as(&app, &idp, "bob", &["family"]).await;
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    let db = &app.state.db;
    let count = |table: &'static str| async move {
        db.conn.lock().await.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).unwrap()
    };
    assert_eq!(count("sign_in_tickets").await, 1, "alice's, never redeemed");

    {
        let conn = app.state.db.conn.lock().await;
        conn.execute("UPDATE sign_in_tickets SET expires_at = '2020-01-01T00:00:00+00:00'", []).unwrap();
        conn.execute("UPDATE sign_in_sessions SET last_used_at = '2020-01-01T00:00:00+00:00' WHERE sub = 'bob'", []).unwrap();
    }
    // Idle past the limit: not renewable, swept or not.
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": answer["token"]});
    assert_eq!(json(&app.router, "POST", "/sign-in/renew", &home, renew).await.0, StatusCode::GONE);

    wireserve_coordinator::oidc::refresh::pass(&app.state, app.state.oidc.as_ref().unwrap()).await;
    assert_eq!(count("sign_in_tickets").await, 0);
    let left = wireserve_coordinator::db::sessions::all(&*app.state.db.conn.lock().await).unwrap();
    assert_eq!(left.iter().map(|s| s.sub.as_str()).collect::<Vec<_>>(), ["alice"]);
}

/// `bearer`'s JSON request whose body goes out only once the test sends it;
/// `read` fires when the handler starts reading it, its token found good.
fn held_request(uri: &str, bearer: &str) -> (Request<Body>, tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<serde_json::Value>) {
    let (reading, read) = tokio::sync::oneshot::channel::<()>();
    let (send, body) = tokio::sync::oneshot::channel::<serde_json::Value>();
    let body = Body::from_stream(futures_util::stream::once(async move {
        let _ = reading.send(());
        Ok::<_, std::io::Error>(axum::body::Bytes::from(body.await.unwrap_or_default().to_string()))
    }));
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap();
    req.extensions_mut().insert(ConnectInfo("203.0.113.10:1234".parse::<SocketAddr>().unwrap()));
    (req, read, send)
}

/// `uri` from `bearer`, with its node rejoined while the body is on the way:
/// what it was answered.
async fn sent_across_a_rejoin(app: &App, uri: &str, bearer: &str, body: serde_json::Value) -> StatusCode {
    let (req, read, send) = held_request(uri, bearer);
    let router = app.router.clone();
    let asked = tokio::spawn(async move { router.oneshot(req).await.unwrap() });
    read.await.unwrap();
    let (status, _) = json(&app.router, "POST", "/admin/nodes/home/rejoin", "admin", serde_json::json!({})).await;
    assert!(status.is_success(), "{status}");
    send.send(body).unwrap();
    asked.await.unwrap().status()
}

#[tokio::test(flavor = "multi_thread")]
async fn no_ticket_is_redeemed_for_a_node_that_rejoined_while_the_request_was_on_the_way() {
    // A rejoin keeps the node's services, so the service check alone let
    // the old token's request through.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let ticket = ticket_of(&resp);
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket, "bind": BIND});
    assert_eq!(sent_across_a_rejoin(&app, "/sign-in/redeem", &home, redeem).await, StatusCode::UNAUTHORIZED);
    let left: i64 = app.state.db.conn.lock().await.query_row("SELECT COUNT(*) FROM sign_in_tickets", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 1, "nor is it spent");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_session_is_renewed_for_a_node_that_rejoined_while_the_request_was_on_the_way() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let (home, _, _) = grafana(&app).await;
    let (resp, _) = sign_in_as(&app, &idp, "alice", &["family"]).await;
    let redeem = serde_json::json!({"fqdn": "grafana.int.test", "ticket": ticket_of(&resp), "bind": BIND});
    let (_, answer) = json(&app.router, "POST", "/sign-in/redeem", &home, redeem).await;
    let renew = serde_json::json!({"fqdn": "grafana.int.test", "token": answer["token"]});
    assert_eq!(sent_across_a_rejoin(&app, "/sign-in/renew", &home, renew).await, StatusCode::UNAUTHORIZED);
}

fn token_hits(idp: &Shared) -> usize {
    idp.lock().unwrap().token_hits
}

#[tokio::test]
async fn a_sign_in_comes_back_once_and_a_kept_cookie_cannot_make_the_coordinator_ask_again() {
    // Whoever kept a flow cookie and its state could send the callback at
    // any rate, and each one had the coordinator post to the provider's
    // token endpoint with the client secret.
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    grafana(&app).await;

    let (flow, callback) = start_sign_in(&app, &idp, "alice", &["family"]).await;
    let state = callback.split("&state=").nth(1).unwrap().to_string();
    let made_up = format!("/oidc/callback?code=x&state={state}");
    let before = token_hits(&idp);
    assert_eq!(call(&app.router, "GET", &made_up, Some(&flow), None).await.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(token_hits(&idp), before + 1, "the first return is taken to the provider");
    for _ in 0..5 {
        assert_eq!(call(&app.router, "GET", &made_up, Some(&flow), None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(call(&app.router, "GET", &callback, Some(&flow), None).await.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(token_hits(&idp), before + 1, "the same flow again never is");

    // A sign-in that finished does not come back either.
    let (flow, callback) = start_sign_in(&app, &idp, "alice", &["family"]).await;
    ticket_of(&call(&app.router, "GET", &callback, Some(&flow), None).await);
    let before = token_hits(&idp);
    assert_eq!(call(&app.router, "GET", &callback, Some(&flow), None).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(token_hits(&idp), before);
}

#[tokio::test]
async fn a_claim_comes_back_once() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = app(&issuer);
    call(&app.router, "POST", "/admin/nodes", None, None).await;
    let (cookie, callback) = signed_in(&app, &idp, "alice", &["family"]).await;
    assert_eq!(call(&app.router, "GET", &callback, Some(&cookie), None).await.status(), StatusCode::OK);
    let before = token_hits(&idp);
    for _ in 0..5 {
        assert_eq!(call(&app.router, "GET", &callback, Some(&cookie), None).await.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(token_hits(&idp), before, "the provider is not asked again");
}

#[tokio::test]
async fn one_address_comes_back_from_the_provider_only_so_often() {
    let idp = start_idp().await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let app = signing_app(&issuer);
    let uri = "/oidc/callback?code=x&state=y";
    for i in 0..wireserve_coordinator::oidc::sign_in::CALLBACKS_PER_MIN {
        assert_eq!(call(&app.router, "GET", uri, None, None).await.status(), StatusCode::BAD_REQUEST, "{i}");
    }
    assert_eq!(call(&app.router, "GET", uri, None, None).await.status(), StatusCode::TOO_MANY_REQUESTS);
    let mut req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo("[2001:db8:1::1]:1234".parse::<SocketAddr>().unwrap()));
    assert_eq!(app.router.clone().oneshot(req).await.unwrap().status(), StatusCode::BAD_REQUEST, "another address is not held up");
}

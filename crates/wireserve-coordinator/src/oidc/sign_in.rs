//! The sign-in (PLAN.md M48): the coordinator signs people in to restricted
//! services through its own client of the identity provider, and each
//! service's terminator checks the session tokens it signs.
//!
//! A browser goes through it like this:
//! 1. A terminator sends it to `GET /sign-in?service=<fqdn>&to=<path>`.
//!    With this coordinator's login cookie for a live session, the provider
//!    is not asked again; otherwise the code flow runs, and the browser
//!    comes back on the shared `/oidc/callback` ([`signed_in`]).
//! 2. Only someone the service admits gets further: their groups must
//!    include one its grants name. Anyone else gets a page saying so, and
//!    the service learns nothing about them.
//! 3. A ticket — single use, a minute, for that service only — goes back
//!    to the service: `https://<fqdn>/.wireserve/callback?ticket=…`.
//! 4. The service's node redeems it (`POST /sign-in/redeem`), and only the
//!    node that owns the service can, and only for the browser that started
//!    the sign-in: the terminator set that browser a bind cookie before
//!    sending it here, and the ticket carries its hash. The answer is a
//!    session token for that service, which its terminator keeps in a
//!    cookie of its own.
//!
//! Ticket and token name the service's declaration too (PLAN.md M55), so
//! neither is good once the name is another node's.
//!
//! A token lasts until the person's groups are due to be fetched again
//! (`WIRESERVE_OIDC_REFRESH_SECS`, as for device owners); then the
//! terminator renews it (`POST /sign-in/renew`), and the coordinator asks
//! the provider. A provider refusing the refresh token ends the session.
//! `POST /sign-in/end` ends it from a service's sign-out.

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use wireserve_types::session::{self, CALLBACK_PATH};
use wireserve_types::GrantSource;

use super::claim;
use super::pages::{self, escape};
use super::{Identity, Oidc, Pending, RefreshError};
use crate::auth::BearerNode;
use crate::db::{services, sessions, DbError};
use crate::error::AppError;
use crate::state::AppState;

/// This coordinator's own cookie for a signed-in browser.
const LOGIN_COOKIE: &str = "wireserve-login";

/// What one node may ask of the renew and end calls: each active session
/// renews once per refresh interval and service.
pub const SIGN_IN_BURST: u32 = 60;
pub const SIGN_INS_PER_MIN: u32 = 120;

/// What one node may redeem: a ticket per person signing in.
pub const REDEEM_BURST: u32 = 30;
pub const REDEEMS_PER_MIN: u32 = 60;

/// Sign-ins one address may start a minute. A person signing in to a few
/// services in a row starts one each; a browser that already is signed in
/// starts none at the provider.
pub const STARTS_PER_MIN: u32 = 20;

/// The IPv6 prefix sign-in starts are counted by. The limiter turns new
/// sources away once it tracks 65,536, and a /64 each let anyone with a
/// routed /48 — free from a tunnel broker — fill it and stop every sign-in
/// (security audit 2026-10-11).
pub const STARTS_V6_PREFIX: u8 = 48;

/// Returns from the identity provider one address may bring a minute,
/// counted as starts are. Each can have this process post to the
/// provider's token endpoint with the client secret, and a provider that
/// throttles the client for it fails every real sign-in and refresh.
pub const CALLBACKS_PER_MIN: u32 = 20;

/// The cookie that carries a sign-in through the identity provider and
/// back: what the return must match and where it goes on to, sealed. It is
/// kept in the browser, not here, so no number of sign-ins started
/// elsewhere can push out this one (security audit 2026-10-11).
const FLOW_COOKIE: &str = "wireserve-sign-in";

/// How long a started sign-in waits for the person.
const FLOW_TTL_SECS: i64 = 600;

/// What the flow cookie is sealed for, which no node id's eight bytes and
/// no session's `s:<id>` can be.
const FLOW_AAD: &[u8] = b"sign-in-flow";

/// Past this, a flow cookie's way back is `/`: a browser keeps a cookie of
/// at most 4096 bytes, name and attributes included.
const MAX_FLOW_COOKIE: usize = 3600;

/// A sign-in on its way through the identity provider, as its cookie holds
/// it.
#[derive(Serialize, Deserialize)]
struct SealedFlow {
    fqdn: String,
    to: String,
    bind: String,
    csrf: String,
    nonce: String,
    pkce: String,
    /// Unix seconds after which it is not taken back.
    until: i64,
}

impl SealedFlow {
    fn seal(&self, oidc: &Oidc) -> String {
        oidc.seal_for(FLOW_AAD, &serde_json::to_string(self).expect("strings serialize"))
    }
}

/// A sign-in coming back from the identity provider.
pub(super) struct Returning {
    pub fqdn: String,
    pub to: String,
    pub bind: String,
    pub pending: Pending,
    /// Unix seconds after which its cookie is not taken back.
    pub until: i64,
}

/// The sign-in this browser's flow cookie holds, if it opens, is not too
/// old, and is the one the provider answered (`returned_state`): a claim
/// may be under way in the same browser, and the state says which of the
/// two came back.
pub(super) fn returning(state: &AppState, oidc: &Oidc, headers: &HeaderMap, returned_state: Option<&str>) -> Option<Returning> {
    let sealed = claim::named_cookie(state, FLOW_COOKIE, headers)?;
    let flow: SealedFlow = serde_json::from_str(&oidc.open_for(FLOW_AAD, &sealed)?).ok()?;
    if flow.until < Utc::now().timestamp() || !returned_state.is_some_and(|s| claim::same(s, &flow.csrf)) {
        return None;
    }
    Some(Returning {
        fqdn: flow.fqdn,
        to: flow.to,
        bind: flow.bind,
        pending: Pending {
            csrf: openidconnect::CsrfToken::new(flow.csrf),
            nonce: openidconnect::Nonce::new(flow.nonce),
            pkce: openidconnect::PkceCodeVerifier::new(flow.pkce),
        },
        until: flow.until,
    })
}

/// Forgets this browser's sign-in flow.
pub(super) fn clear_flow(state: &AppState) -> String {
    claim::set_named_cookie(state, FLOW_COOKIE, "", 0)
}

/// The associated data a session's refresh token is sealed with.
fn aad(id: &str) -> Vec<u8> {
    [b"s:".as_slice(), id.as_bytes()].concat()
}

#[derive(Deserialize)]
pub struct StartQuery {
    service: String,
    to: Option<String>,
    /// The hash of the browser's bind cookie for that service, which the
    /// ticket will be redeemed for only.
    bind: Option<String>,
}

/// A service a sign-in can be for.
struct SignInService {
    name: String,
    /// Which declaration of the name (PLAN.md M55).
    declaration: String,
    /// The identity provider's groups its grants name.
    groups: Vec<String>,
}

/// The service a sign-in to `fqdn` is for: `fqdn` names it under the service
/// domain, and it is approved and served with TLS now.
async fn sign_in_service(state: &AppState, fqdn: &str) -> Result<Option<SignInService>, DbError> {
    let Some(domain) = state.config.service_domain.as_deref() else {
        return Ok(None);
    };
    let Some(name) = fqdn
        .strip_suffix(domain)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|label| wireserve_types::is_valid_dns_label(label))
    else {
        return Ok(None);
    };
    let conn = state.db.conn.lock().await;
    let Some(service) = services::find_by_name(&conn, name)?.filter(services::ServiceRow::is_approved) else {
        return Ok(None);
    };
    let ready = crate::db::tls::ready(&conn)?;
    if !state.directory_context(&ready).terminates(&service) {
        return Ok(None);
    }
    let groups = crate::access::read_rules(&conn)?
        .granted(&service.name)
        .into_iter()
        .filter_map(|s| match s {
            GrantSource::Oidc(g) => Some(g),
            _ => None,
        })
        .collect();
    Ok(Some(SignInService { name: service.name, declaration: service.declaration_id, groups }))
}

fn admitted(person: &[String], service: &[String]) -> bool {
    person.iter().any(|g| service.contains(g))
}

/// `GET /sign-in`.
pub async fn start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<StartQuery>,
) -> Response {
    let (Some(oidc), Some(_)) = (state.oidc.clone(), state.config.sign_in()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let client_ip =
        crate::client_ip::resolve_client(&headers, peer.ip(), state.config.trusts_forwarded_from(peer.ip())).ip;
    if state.sign_in_start_limiter.is_blocked(client_ip) || !state.sign_in_start_limiter.record(client_ip) {
        tracing::warn!(event = "sign_in_rate_limited", client_ip = %client_ip, "starting sign-ins faster than the per-address limit");
        return pages::problem(StatusCode::TOO_MANY_REQUESTS, "Too many sign-ins from here just now. Try again in a minute.");
    }
    let fqdn = q.service.trim().trim_end_matches('.').to_ascii_lowercase();
    let to = q.to.unwrap_or_else(|| "/".into());
    if !session::is_local_path(&to) {
        return pages::problem(StatusCode::BAD_REQUEST, "That is not a page to come back to.");
    }
    let Some(bind) = q.bind.filter(|b| session::is_token_of(b, "")) else {
        return pages::problem(StatusCode::BAD_REQUEST, "Open the service's page to sign in to it.");
    };
    let service = match sign_in_service(&state, &fqdn).await {
        Ok(Some(s)) => s,
        Ok(None) => return pages::problem(StatusCode::NOT_FOUND, "There is no service by that name to sign in to."),
        Err(e) => {
            tracing::error!(error = %e, "sign-in: could not read the service");
            return pages::problem(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on our side. Try again.");
        }
    };
    // Signed in already, in this browser: the provider is not asked again.
    let login = claim::named_cookie(&state, LOGIN_COOKIE, &headers).map(|c| wireserve_types::hash_token(&c));
    let known = match login {
        Some(hash) => sessions::find_by_login(&*state.db.conn.lock().await, &hash).ok().flatten(),
        None => None,
    };
    // A session whose token does not open (the token key changed) is kept,
    // but signing in through it would only ever find it stale: the person
    // signs in at the provider again, into a session of their own.
    let known = known.filter(|k| oidc.open_for(&aad(&k.id), &k.refresh_token_enc).is_some());
    if let Some(known) = known {
        match freshen(&state, &oidc, &known.id).await {
            Ok(Fresh::Live(s)) => return go_back(&state, &s, &fqdn, &service, &to, &bind, None).await,
            Ok(Fresh::Unavailable) => {
                return pages::problem(StatusCode::BAD_GATEWAY, "The sign-in cannot be reached right now. Try again shortly.");
            }
            Ok(Fresh::Ended) => {}
            Err(e) => tracing::error!(error = %e, "sign-in: could not read the session"),
        }
    }
    let (url, pending) = match oidc.begin().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sign-in: could not start at the identity provider");
            return pages::problem(StatusCode::BAD_GATEWAY, "The sign-in cannot be reached right now. Try again shortly.");
        }
    };
    let mut flow = SealedFlow {
        fqdn: fqdn.clone(),
        to,
        bind,
        csrf: pending.csrf.secret().clone(),
        nonce: pending.nonce.secret().clone(),
        pkce: pending.pkce.secret().clone(),
        until: Utc::now().timestamp() + FLOW_TTL_SECS,
    };
    let mut sealed = flow.seal(&oidc);
    if sealed.len() > MAX_FLOW_COOKIE {
        flow.to = "/".into();
        sealed = flow.seal(&oidc);
    }
    tracing::info!(event = "sign_in_started", service = %fqdn, client_ip = %client_ip);
    let cookie = claim::set_named_cookie(&state, FLOW_COOKIE, &sealed, FLOW_TTL_SECS.unsigned_abs());
    claim::to_provider(url, &cookie)
}

/// Back from the identity provider, signed in, for a sign-in to `fqdn`:
/// the session is made, and the browser goes back to the service.
pub(super) async fn signed_in(state: &AppState, oidc: &Oidc, identity: Identity, fqdn: &str, to: &str, bind: &str) -> Response {
    let flow_cookie = clear_flow(state);
    let service = match sign_in_service(state, fqdn).await {
        Ok(Some(service)) => service,
        Ok(None) => {
            return with_cookies(
                pages::problem(StatusCode::NOT_FOUND, "There is no service by that name to sign in to any more."),
                &[flow_cookie],
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "sign-in: could not read the service");
            return pages::problem(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on our side. Try again.");
        }
    };
    // Nothing is kept for someone the service does not admit (PLAN.md
    // #313): no session, no refresh token, no login cookie.
    if !admitted(&identity.groups, &service.groups) {
        let who = identity.email.as_deref().or(identity.name.as_deref()).unwrap_or(&identity.sub);
        let hint = "To use another account, sign out at your login server first, then open the service again.";
        return with_cookies(not_admitted(fqdn, &identity.sub, who, &service.name, hint), &[flow_cookie]);
    }
    let now = Utc::now();
    let id = crate::tokengen::generate("");
    let login = crate::tokengen::generate("");
    let s = sessions::Session {
        id: id.clone(),
        sub: identity.sub,
        email: identity.email,
        name: identity.name,
        groups: identity.groups,
        refresh_token_enc: oidc.seal_for(&aad(&id), &identity.refresh_token),
        created_at: now,
        refreshed_at: now,
        stale_since: None,
        last_used_at: now,
    };
    if let Err(e) = sessions::create(&*state.db.conn.lock().await, &s, &wireserve_types::hash_token(&login)) {
        tracing::error!(error = %e, "sign-in: could not store the session");
        return pages::problem(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on our side. Try again.");
    }
    tracing::info!(event = "signed_in", sub = %s.sub, groups = %s.groups.join(","), service = %fqdn);
    let login_cookie = claim::set_named_cookie(state, LOGIN_COOKIE, &login, sessions::IDLE_TTL.num_seconds().unsigned_abs());
    go_back(state, &s, fqdn, &service, to, bind, Some(login_cookie)).await
}

/// "Signed in as `who`, but `service` is not for any of your groups."
fn not_admitted(fqdn: &str, sub: &str, who: &str, service: &str, hint: &str) -> Response {
    tracing::info!(event = "sign_in_not_admitted", sub = %sub, service = %fqdn);
    let body = format!(
        "<p>You are signed in as <strong>{}</strong>, but <strong>{}</strong> is not for any of your groups.</p>\
         <p class=\"note\">Ask whoever runs it to grant one of your groups. {hint}</p>",
        escape(who),
        escape(service),
    );
    pages::html(StatusCode::FORBIDDEN, "Not for you", &body, None)
}

/// To the service with a ticket, if the person is someone it admits;
/// otherwise a page saying they are not.
async fn go_back(
    state: &AppState,
    s: &sessions::Session,
    fqdn: &str,
    service: &SignInService,
    to: &str,
    bind: &str,
    login_cookie: Option<String>,
) -> Response {
    let mut cookies: Vec<String> = login_cookie.into_iter().collect();
    cookies.push(clear_flow(state));
    if !admitted(&s.groups, &service.groups) {
        let who = s.email.as_deref().or(s.name.as_deref()).unwrap_or(&s.sub);
        let hint = "To use another account: <a href=\"signed-out\">sign out here</a>, and at your login server.";
        return with_cookies(not_admitted(fqdn, &s.sub, who, &service.name, hint), &cookies);
    }
    let ticket = crate::tokengen::generate(session::TICKET_PREFIX);
    let hash = wireserve_types::hash_token(&ticket);
    let stored = sessions::create_ticket(&*state.db.conn.lock().await, &hash, &s.id, (fqdn, &service.declaration), to, bind);
    if let Err(e) = stored {
        tracing::error!(error = %e, "sign-in: could not store the ticket");
        return pages::problem(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on our side. Try again.");
    }
    let url = format!("https://{fqdn}{CALLBACK_PATH}?ticket={ticket}");
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, url)]).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    with_cookies(resp, &cookies)
}

pub(super) fn with_cookies(mut resp: Response, cookies: &[String]) -> Response {
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

/// This browser's session, by its login cookie.
async fn login_session(state: &AppState, headers: &HeaderMap) -> Option<sessions::Session> {
    let login = claim::named_cookie(state, LOGIN_COOKIE, headers)?;
    sessions::find_by_login(&*state.db.conn.lock().await, &wireserve_types::hash_token(&login)).ok().flatten()
}

/// `GET /signed-out`: where a service's sign-out ends up, with the session
/// already over — this browser forgets its login. A browser whose session
/// is still on gets a button instead (PLAN.md #313): a link any page can
/// send a browser to must not sign anyone out.
pub async fn signed_out(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.oidc.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if login_session(&state, &headers).await.is_some() {
        let body = "<p>Sign out of every service, in this browser?</p>\
                    <form method=\"post\" action=\"/signed-out\"><button type=\"submit\">Sign out</button></form>";
        return pages::html(StatusCode::OK, "Sign out", body, None);
    }
    let body = "<p>You are signed out. Every service you were signed in to asks again within a few minutes.</p>\
                <p class=\"note\">You can close this page.</p>";
    let cookie = claim::set_named_cookie(&state, LOGIN_COOKIE, "", 0);
    pages::html(StatusCode::OK, "Signed out", body, Some(cookie))
}

/// `POST /signed-out`: the button. Only from the coordinator's own page:
/// the login cookie is `SameSite=Lax`, which still goes with a POST from a
/// service under the same parent domain, so the browser's own word on
/// where the form came from must be this site's too.
pub async fn sign_out(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.oidc.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_ascii_lowercase);
    let site_ok = header("sec-fetch-site").is_none_or(|s| s == "same-origin" || s == "none");
    let own = state.config.public_url.as_deref().map(str::to_ascii_lowercase);
    let origin_ok = header("origin").is_none_or(|o| own.as_deref() == Some(o.as_str()));
    if !site_ok || !origin_ok {
        return pages::problem(StatusCode::FORBIDDEN, "Sign out from this site's own page.");
    }
    if let Some(s) = login_session(&state, &headers).await {
        let _ = sessions::remove(&*state.db.conn.lock().await, &s.id);
        tracing::info!(event = "signed_out", sub = %s.sub);
    }
    let body = "<p>You are signed out. Every service you were signed in to asks again within a few minutes.</p>\
                <p class=\"note\">You can close this page.</p>";
    let cookie = claim::set_named_cookie(&state, LOGIN_COOKIE, "", 0);
    pages::html(StatusCode::OK, "Signed out", body, Some(cookie))
}

/// A session as of now.
enum Fresh {
    Live(sessions::Session),
    /// Gone, or the provider refused its refresh token.
    Ended,
    /// The provider could not be asked for too long: the groups don't
    /// count now, but the session may yet recover.
    Unavailable,
}

/// The session `id`, its groups fetched again first when they are due —
/// one refresh per session at a time.
async fn freshen(state: &AppState, oidc: &Oidc, id: &str) -> Result<Fresh, DbError> {
    let lock = {
        let mut all = oidc.renewing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        all.retain(|_, l| std::sync::Arc::strong_count(l) > 1);
        all.entry(id.to_string()).or_default().clone()
    };
    let _held = lock.lock().await;
    let Some(s) = sessions::find(&*state.db.conn.lock().await, id)? else {
        return Ok(Fresh::Ended);
    };
    let now = Utc::now();
    let interval = chrono::Duration::from_std(oidc.config.refresh_interval).unwrap_or(chrono::Duration::minutes(15));
    if now - s.refreshed_at < interval {
        sessions::touch(&*state.db.conn.lock().await, id)?;
        return Ok(if s.groups_count(now) { Fresh::Live(s) } else { Fresh::Unavailable });
    }
    let Some(token) = oidc.open_for(&aad(id), &s.refresh_token_enc) else {
        // As for an owner (`refresh::pass`): most likely the token key
        // changed, which may yet be undone, so the session goes stale
        // rather than being ended.
        tracing::warn!(
            event = "session_token_unreadable",
            sub = %s.sub,
            "a session's refresh token does not open with this token key, so its groups go stale; \
             WIRESERVE_OIDC_TOKEN_KEY has most likely changed (is coordinator-secrets.env mounted?)"
        );
        let conn = state.db.conn.lock().await;
        sessions::refresh_failed(&conn, id, None)?;
        sessions::touch(&conn, id)?;
        let Some(s) = sessions::find(&conn, id)? else {
            return Ok(Fresh::Ended);
        };
        return Ok(if s.groups_count(now) { Fresh::Live(s) } else { Fresh::Unavailable });
    };
    let outcome = oidc.refresh(&token, &s.sub).await;
    let conn = state.db.conn.lock().await;
    match outcome {
        Ok(r) => {
            if r.groups != s.groups {
                tracing::info!(event = "session_groups_changed", sub = %s.sub, groups = %r.groups.join(","));
            }
            let email = r.email.map(|e| e.unwrap_or_default());
            sessions::refreshed(&conn, id, &r.groups, &oidc.seal_for(&aad(id), &r.refresh_token), email.as_deref())?;
        }
        Err(RefreshError::Refused) => {
            tracing::info!(event = "session_ended", sub = %s.sub, reason = "refused");
            sessions::remove(&conn, id)?;
            return Ok(Fresh::Ended);
        }
        Err(RefreshError::Failed { error, rotated }) => {
            tracing::warn!(sub = %s.sub, error = %error, "session refresh failed; its groups go stale");
            let sealed = rotated.map(|t| oidc.seal_for(&aad(id), &t));
            sessions::refresh_failed(&conn, id, sealed.as_deref())?;
            sessions::touch(&conn, id)?;
        }
    }
    let Some(s) = sessions::find(&conn, id)? else {
        return Ok(Fresh::Ended);
    };
    Ok(if s.groups_count(now) { Fresh::Live(s) } else { Fresh::Unavailable })
}

/// Until when a token for `s` is good: until its groups are due again, or —
/// while the provider cannot be asked — until they stop counting.
fn expires(oidc: &Oidc, s: &sessions::Session, now: DateTime<Utc>) -> DateTime<Utc> {
    let interval = chrono::Duration::from_std(oidc.config.refresh_interval).unwrap_or(chrono::Duration::minutes(15));
    match s.stale_since {
        None => s.refreshed_at + interval,
        Some(since) => (now + interval).min(since + crate::db::owners::STALE_AFTER),
    }
}

/// A session token for `s` at this `declaration` of `fqdn`. Kept under the
/// size a browser keeps: past it, only the groups some grant names go in,
/// then only the ones this service's grants name.
async fn token(
    state: &AppState,
    oidc: &Oidc,
    s: &sessions::Session,
    fqdn: &str,
    declaration: String,
    granted: Option<&[String]>,
) -> Result<String, DbError> {
    let mut claims = session::Session {
        sid: s.id.clone(),
        sub: s.sub.clone(),
        email: s.email.clone(),
        groups: s.groups.clone(),
        aud: fqdn.to_string(),
        decl: Some(declaration),
        exp: expires(oidc, s, Utc::now()).timestamp(),
    };
    let mut signed = session::sign(&oidc.signing_key, &claims);
    if signed.len() > session::MAX_TOKEN_LEN {
        let named: std::collections::BTreeSet<String> = crate::access::read_rules(&*state.db.conn.lock().await)?
            .grants
            .iter()
            .filter_map(|g| match &g.source {
                GrantSource::Oidc(name) => Some(name.clone()),
                _ => None,
            })
            .collect();
        claims.groups.retain(|g| named.contains(g));
        signed = session::sign(&oidc.signing_key, &claims);
        if signed.len() > session::MAX_TOKEN_LEN {
            claims.groups.retain(|g| granted.is_some_and(|ok| ok.contains(g)));
            signed = session::sign(&oidc.signing_key, &claims);
        }
        tracing::info!(sub = %s.sub, "too many groups for a cookie; the token names only those grants use");
    }
    Ok(signed)
}

/// The service `fqdn`, if it is `node`'s own and approved — the only node
/// whose terminator may redeem, renew or end a session there. Answers with
/// the id of its declaration, the only one those sessions may name.
async fn own_service(state: &AppState, node: &crate::db::nodes::NodeRow, fqdn: &str) -> Result<String, AppError> {
    let domain = state.config.service_domain.as_deref().ok_or_else(|| AppError::Conflict("no service domain is set".into()))?;
    let name = fqdn
        .strip_suffix(domain)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|label| wireserve_types::is_valid_dns_label(label))
        .ok_or_else(|| AppError::Forbidden(format!("{fqdn} is not a service name under {domain}")))?;
    let service = services::find_by_name(&*state.db.conn.lock().await, name)?;
    match service {
        Some(s) if s.node_id == node.id && s.is_approved() => Ok(s.declaration_id),
        _ => {
            tracing::warn!(event = "sign_in_refused", node_name = %node.name, fqdn = %fqdn, "a node asked about a service that is not its own");
            Err(AppError::Forbidden(format!("{fqdn}: that service is not this node's")))
        }
    }
}

fn limit(limiter: &crate::rate_limit::TokenBuckets, node: &crate::db::nodes::NodeRow) -> Result<(), AppError> {
    if let crate::rate_limit::Take::Refused { log } = limiter.take(node.id) {
        if log {
            tracing::warn!(event = "sign_in_rate_limited", node_name = %node.name, "asking about sessions faster than the per-node limit");
        }
        return Err(AppError::TooManyRequests);
    }
    Ok(())
}

fn enabled(state: &AppState) -> Result<std::sync::Arc<Oidc>, AppError> {
    match (state.oidc.clone(), state.config.sign_in()) {
        (Some(oidc), Some(_)) => Ok(oidc),
        _ => Err(AppError::Conflict("this coordinator has no sign-in".into())),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemBody {
    pub fqdn: String,
    pub ticket: String,
    /// The hash of the bind cookie the redeeming browser sent.
    pub bind: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionAnswer {
    pub token: String,
    /// Where on the service the browser goes next (redeem only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// `POST /sign-in/redeem`.
pub async fn redeem(
    State(state): State<AppState>,
    BearerNode { node }: BearerNode,
    headers: HeaderMap,
    Json(body): Json<RedeemBody>,
) -> Result<Response, AppError> {
    let oidc = enabled(&state)?;
    limit(&state.redeem_limiter, &node)?;
    let fqdn = body.fqdn.to_ascii_lowercase();
    // Read before the node is looked at again below, so a rejoin in between
    // is noticed there: a token made for the new id never goes to the old key.
    let declaration = own_service(&state, &node, &fqdn).await?;
    let taken = {
        // The node as it stands now, under the lock the ticket is taken
        // under: the row `BearerNode` read is from before the body came,
        // and a rejoin in between keeps the services `own_service` checks.
        let conn = state.db.conn.lock().await;
        if BearerNode::recheck(&conn, &headers, &node)?.is_none() {
            return Ok(outlived(&node));
        }
        sessions::take_ticket(&conn, &wireserve_types::hash_token(&body.ticket), &fqdn, &declaration)?
    };
    let Some(sessions::Ticket { session_id: id, to, bind }) = taken else {
        return Err(AppError::Gone("this sign-in link was used already, or is too old".into()));
    };
    // Only in the browser that started the sign-in (PLAN.md #312): a ticket
    // someone handed over would sign the other person in as them. It is
    // used up either way.
    if bind.is_empty() || !claim::same(&bind, &body.bind) {
        tracing::warn!(event = "sign_in_ticket_elsewhere", node_name = %node.name, service = %fqdn, "a ticket was brought back by another browser than the one that asked for it");
        return Err(AppError::Forbidden("this sign-in was started in another browser".into()));
    }
    let s = match freshen(&state, &oidc, &id).await? {
        Fresh::Live(s) => s,
        Fresh::Ended => return Err(AppError::Gone("signed out".into())),
        Fresh::Unavailable => return Err(AppError::Unavailable("the identity provider cannot be reached".into())),
    };
    tracing::info!(event = "session_redeemed", node_name = %node.name, service = %fqdn, sub = %s.sub);
    let granted = sign_in_service(&state, &fqdn).await?.map(|s| s.groups);
    Ok(Json(SessionAnswer { token: token(&state, &oidc, &s, &fqdn, declaration, granted.as_deref()).await?, to: Some(to) }).into_response())
}

/// The answer to a request whose node token was revoked or replaced while
/// its body was on the way, as `routes::poll` gives it.
fn outlived(node: &crate::db::nodes::NodeRow) -> Response {
    tracing::info!(event = "sign_in_outlived_its_token", node_name = %node.name, "a sign-in request's token was revoked or replaced while its body was on the way");
    crate::auth::AuthError::Unauthorized.into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenBody {
    pub fqdn: String,
    pub token: String,
}

/// A session a node holds a token for, at its own service.
struct Held {
    fqdn: String,
    declaration: String,
    id: String,
}

/// The session a token a node holds names, if the coordinator signed it for
/// that node's own service `fqdn` — expired or not. One naming another
/// declaration is over there (PLAN.md M55): another node's, from before the
/// name was this one's, or this node's own from before it rejoined. Only
/// there: the person's session itself goes on.
async fn held_session(state: &AppState, oidc: &Oidc, node: &crate::db::nodes::NodeRow, body: &TokenBody) -> Result<Held, AppError> {
    let fqdn = body.fqdn.to_ascii_lowercase();
    let declaration = own_service(state, node, &fqdn).await?;
    let claims = session::verify(&oidc.signing_key.verifying_key(), &body.token)
        .map_err(|e| AppError::Forbidden(format!("not a session token of this coordinator's: {e}")))?;
    if claims.aud != fqdn {
        tracing::warn!(event = "sign_in_refused", node_name = %node.name, fqdn = %fqdn, aud = %claims.aud, "a node presented another service's session token");
        return Err(AppError::Forbidden("that token is for another service".into()));
    }
    if !claims.is_for(&fqdn, Some(&declaration)) {
        tracing::info!(event = "sign_in_of_another_declaration", node_name = %node.name, service = %fqdn, sub = %claims.sub);
        return Err(AppError::Gone("signed out".into()));
    }
    Ok(Held { fqdn, declaration, id: claims.sid })
}

/// `POST /sign-in/renew`.
pub async fn renew(
    State(state): State<AppState>,
    BearerNode { node }: BearerNode,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> Result<Response, AppError> {
    let oidc = enabled(&state)?;
    limit(&state.sign_in_limiter, &node)?;
    // As in `redeem`, before the session is touched or refreshed for it. A
    // rejoin after this gives the service a new id, which its token lacks.
    if BearerNode::recheck(&*state.db.conn.lock().await, &headers, &node)?.is_none() {
        return Ok(outlived(&node));
    }
    let Held { fqdn, declaration, id } = held_session(&state, &oidc, &node, &body).await?;
    let s = match freshen(&state, &oidc, &id).await? {
        Fresh::Live(s) => s,
        Fresh::Ended => return Err(AppError::Gone("signed out".into())),
        Fresh::Unavailable => return Err(AppError::Unavailable("the identity provider cannot be reached".into())),
    };
    let granted = sign_in_service(&state, &fqdn).await?.map(|s| s.groups);
    Ok(Json(SessionAnswer { token: token(&state, &oidc, &s, &fqdn, declaration, granted.as_deref()).await?, to: None }).into_response())
}

/// `POST /sign-in/end`: a service's sign-out ends the whole session.
pub async fn end(
    State(state): State<AppState>,
    BearerNode { node }: BearerNode,
    Json(body): Json<TokenBody>,
) -> Result<StatusCode, AppError> {
    let oidc = enabled(&state)?;
    limit(&state.sign_in_limiter, &node)?;
    let Held { fqdn, id, .. } = held_session(&state, &oidc, &node, &body).await?;
    let conn = state.db.conn.lock().await;
    if let Some(s) = sessions::find(&conn, &id)? {
        sessions::remove(&conn, &id)?;
        tracing::info!(event = "signed_out", sub = %s.sub, service = %fqdn);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_someone_in_a_granted_group_is_admitted() {
        let granted = vec!["family".to_string()];
        assert!(admitted(&["admins".into(), "family".into()], &granted));
        assert!(!admitted(&["admins".into()], &granted));
        assert!(!admitted(&["family".into()], &[]), "a service no group is granted is for nobody signing in");
    }

    #[test]
    fn a_token_lasts_until_the_groups_are_due_or_stop_counting() {
        let oidc = Oidc::new(super::super::test_config());
        let now = Utc::now();
        let mut s = sessions::Session {
            id: "s".into(),
            sub: "anna".into(),
            email: None,
            name: None,
            groups: vec![],
            refresh_token_enc: String::new(),
            created_at: now,
            refreshed_at: now - chrono::Duration::minutes(5),
            stale_since: None,
            last_used_at: now,
        };
        assert_eq!(expires(&oidc, &s, now), now + chrono::Duration::minutes(10));
        s.stale_since = Some(now - chrono::Duration::minutes(55));
        assert_eq!(expires(&oidc, &s, now), now + chrono::Duration::minutes(5), "the stale hour runs out first");
        s.stale_since = Some(now);
        assert_eq!(expires(&oidc, &s, now), now + chrono::Duration::minutes(15));
    }

    #[test]
    fn a_session_token_is_sealed_apart_from_any_nodes() {
        let oidc = Oidc::new(super::super::test_config());
        let sealed = oidc.seal_for(&aad("abc"), "refresh");
        assert_eq!(oidc.open_for(&aad("abc"), &sealed).as_deref(), Some("refresh"));
        assert_eq!(oidc.open_for(&aad("abd"), &sealed), None);
    }
}

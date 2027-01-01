//! Two deliberately separate auth extractors. Spec §4.0 is explicit that
//! the admin trust surface and the per-node bearer-token surface must
//! never blur together in code — so `AdminAuth` and `BearerNode` do not
//! share a "check either token type" helper, even though the header
//! parsing looks superficially similar.

use std::net::{IpAddr, SocketAddr};

use axum::extract::connect_info::ConnectInfo;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wireserve_types::hash_token;

use crate::state::AppState;

pub enum AuthError {
    Unauthorized,
    RateLimited,
    /// The token could not be checked at all (the database errored), as
    /// opposed to being checked and found wrong. Kept distinct so a
    /// transient storage failure is not laundered into "your credential
    /// is bad": reporting 401 there would burn the caller's
    /// failed-attempt budget for something it did not do, and a handful
    /// of such cycles would rate-limit every legitimately-polling node
    /// off the mesh while the real fault stayed invisible in the logs.
    Internal,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> axum::response::Response {
        match self {
            AuthError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(wireserve_types::ErrorBody::new("unauthorized")),
            )
                .into_response(),
            AuthError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(wireserve_types::ErrorBody::new("too many requests")),
            )
                .into_response(),
            AuthError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(wireserve_types::ErrorBody::new("internal error")),
            )
                .into_response(),
        }
    }
}

fn extract_bearer(parts: &Parts) -> Option<&str> {
    bearer_of(&parts.headers)
}

fn bearer_of(headers: &axum::http::HeaderMap) -> Option<&str> {
    let header = headers.get(axum::http::header::AUTHORIZATION)?;
    let value = header.to_str().ok()?;
    value.strip_prefix("Bearer ").filter(|t| !t.is_empty())
}

/// The IP to key rate limiting on — the raw TCP peer by default, or (if
/// `state.config.trust_proxy_headers` is set) the reverse proxy's own
/// `X-Forwarded-For` value, since spec §7 puts a proxy in front of the
/// coordinator and `ConnectInfo` would otherwise always just be that
/// proxy's own address for every request from every node (S4).
///
/// `None` for a request over the admin socket (PLAN.md M56), which comes from
/// no address, whatever its headers say.
fn source_ip(state: &AppState, parts: &Parts) -> Option<IpAddr> {
    let connect_ip = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())?;
    Some(crate::client_ip::resolve(
        &parts.headers,
        connect_ip,
        state.config.trusts_forwarded_from(connect_ip),
    ))
}

/// Whether this request's source has already spent its failed-attempt
/// budget.
///
/// Consulted before any comparison work, so a source that is over budget
/// and presents a *bad* credential is rejected without the caller having
/// paid for a full verification (security review S3).
///
/// **It does not by itself reject the request**, and that is the
/// correction to S3. The limiter is keyed on a source address, and spec
/// §7 mandates a TLS-terminating reverse proxy in front of this
/// coordinator, so in the deployment the spec actually describes every
/// node shares one key: the proxy's own address. Rejecting purely on the
/// budget therefore meant that ten bad guesses from anyone who could
/// reach the coordinator took *every* node off the mesh until the window
/// expired, because the check ran ahead of authentication and did not
/// care that the credential was perfectly good. Nodes behind one NAT
/// share a key the same way. A brute-force guard that can be turned into
/// a mesh-wide outage by an unauthenticated stranger is worse than the
/// thing it guards against, particularly when the thing it guards against
/// is guessing a 256-bit token.
///
/// So a request that is over budget still gets its credential checked,
/// and is allowed through if the credential is genuinely valid. What an
/// over-budget source cannot do is keep *failing*. The cost of that check
/// is one SHA-256 and one indexed lookup, which is bounded and small; the
/// cost of the alternative is an availability failure in the default
/// topology.
fn over_budget(state: &AppState, parts: &Parts) -> bool {
    source_ip(state, parts).is_some_and(|ip| state.rate_limiter.is_blocked(ip))
}

/// Records a failed attempt (spec §7: "basic rate limiting on /register
/// and on failed-auth responses from any endpoint") — call only once an
/// attempt has actually failed; successful auth never touches the
/// limiter.
///
/// Also emits the `auth_failure` audit event. That event is the
/// coordinator's entire contribution to blocking an abusive source: it
/// runs unprivileged with an empty `CapabilityBoundingSet=` and never
/// touches the host firewall (spec §8), and behind spec §7's mandated
/// proxy the only address it can see is the proxy's own — so a block
/// applied here would take the whole mesh off at once. The proxy host
/// sees the real client and already holds the privilege to drop it; this
/// log line is what tells it to. See `deploy/fail2ban/`.
///
/// `reason` is deliberately coarse and never contains any part of the
/// presented credential — this line goes to a log that gets shipped,
/// grepped and pasted into support threads.
/// The node route a failed bearer check was for, as a fixed label: the
/// log line feeds fail2ban, and an arbitrary request path does not belong
/// in it.
fn node_endpoint(parts: &Parts) -> &'static str {
    match parts.uri.path() {
        "/tls/challenge" => "/tls/challenge",
        _ => "/poll",
    }
}

fn record_failed_auth(state: &AppState, parts: &Parts, endpoint: &str, reason: &str) -> AuthError {
    let ip = source_ip(state, parts);
    match ip {
        Some(ip) => state.rate_limiter.record_failure(ip),
        None => state.rate_limiter.record_failure_from_nowhere(),
    }
    // Over the admin socket there is no `client_ip` at all, rather than a
    // word in its place: fail2ban's <HOST> matches names too, and looks them
    // up to ban what they resolve to.
    tracing::warn!(
        event = "auth_failure",
        client_ip = ip.map(tracing::field::display),
        via = ip.is_none().then_some("unix socket"),
        endpoint = endpoint,
        reason = reason,
    );
    AuthError::Unauthorized
}

/// Authenticates a request against the single static admin token. Compared
/// by hashing both sides with SHA256 first and then comparing digests in
/// constant time — this sidesteps a length-based timing signal from
/// comparing raw strings of different lengths (a `subtle::ConstantTimeEq`
/// on unequal-length byte slices isn't meaningfully constant-time; hashing
/// first fixes both sides at 32 bytes regardless of input length).
pub struct AdminAuth;

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // A correct admin token is honoured even when the source is over
        // budget, as a node's is in `BearerNode`; being over budget only
        // stops a source from going on failing. The admin surface once
        // rejected on the budget alone, on the grounds that it binds to
        // loopback or an internal address (§4.0) with one credential and one
        // operator, so nobody innocent shared its key. That does not hold:
        // the limiter is shared with the node listener, and the operator's
        // source key is shared with every other process on loopback — and,
        // without trusted proxy headers, with everyone the reverse proxy
        // forwards, all seen as 127.0.0.1. Ten bad requests a minute to
        // either listener then locked `wireserve-admin` out with 429, `node
        // revoke` included, at the moment it is most likely to be needed.
        //
        // So the token is compared before the budget is consulted. That
        // costs an over-budget source the two SHA-256s below, which S3's
        // check-first order spared it; that is a bounded, small price
        // against the lockout. A missing or wrong token is treated exactly
        // as before: counted, delayed, and 429 rather than 401 once over.
        let blocked = over_budget(state, parts);
        let reject = |reason: &str| {
            record_failed_auth(state, parts, "admin", reason);
            if blocked {
                AuthError::RateLimited
            } else {
                AuthError::Unauthorized
            }
        };
        let Some(candidate) = extract_bearer(parts) else {
            let err = reject("missing_header");
            state.rate_limiter.apply_failure_delay().await;
            return Err(err);
        };
        let candidate_digest = Sha256::digest(candidate.as_bytes());
        let expected_digest = Sha256::digest(state.config.admin_token.as_bytes());
        let matches: bool = candidate_digest.ct_eq(&expected_digest).into();
        if matches {
            Ok(AdminAuth)
        } else {
            let err = reject("bad_admin_token");
            state.rate_limiter.apply_failure_delay().await;
            Err(err)
        }
    }
}

/// Authenticates a request against a node's own bearer token. Unlike the
/// admin token, this is not a fixed in-process secret being compared —
/// it's a hash lookup against an indexed DB column, so `subtle`'s
/// constant-time comparison doesn't apply the same way here (there's no
/// single secret value whose comparison time could leak anything; every
/// candidate gets exactly one hash + one indexed lookup regardless of
/// whether it matches).
pub struct BearerNode {
    pub node: crate::db::nodes::NodeRow,
}

impl BearerNode {
    /// `node` as it stands now, if the token this request presented (in
    /// `headers`) still belongs to it, under the same key; `None` if it was
    /// revoked or rejoined since.
    ///
    /// The row [`BearerNode`] hands over was read when the request came in,
    /// and the database lock was let go of then: a handler that waits for
    /// anything after that (a poll waits up to `poll::BODY_WITHIN` for its
    /// body) must call this under the lock it writes under, before it
    /// writes, and use the row it returns. Otherwise a revoke in between is
    /// undone by the write, and the token did not stop working when the
    /// admin was told it did.
    ///
    /// Not a failed attempt for the rate limiter: the token was good when
    /// it was presented.
    pub fn recheck(
        conn: &rusqlite::Connection,
        headers: &axum::http::HeaderMap,
        node: &crate::db::nodes::NodeRow,
    ) -> Result<Option<crate::db::nodes::NodeRow>, crate::db::DbError> {
        let Some(candidate) = bearer_of(headers) else { return Ok(None) };
        // `find_by_bearer_hash` matches unrevoked rows only, and revoke and
        // rejoin both clear the hash, as a new registration replaces it.
        Ok(crate::db::nodes::find_by_bearer_hash(conn, &hash_token(candidate))?
            .filter(|now| now.id == node.id && now.pubkey == node.pubkey))
    }
}

/// A request's place among those in hand at once (`routes::polls_at_once`),
/// given back early by a request whose credential is wrong.
#[derive(Clone)]
pub struct InHand(std::sync::Arc<std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>);

impl InHand {
    #[must_use]
    pub fn new(place: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(Some(place))))
    }

    /// Gives back the place of the request `parts` belongs to, if it has one.
    fn give_back(parts: &Parts) {
        if let Some(in_hand) = parts.extensions.get::<InHand>() {
            in_hand.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        }
    }
}

impl FromRequestParts<AppState> for BearerNode {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let blocked = over_budget(state, parts);
        let Some(candidate) = extract_bearer(parts) else {
            record_failed_auth(state, parts, node_endpoint(parts), "missing_header");
            InHand::give_back(parts);
            state.rate_limiter.apply_failure_delay().await;
            return Err(if blocked {
                AuthError::RateLimited
            } else {
                AuthError::Unauthorized
            });
        };
        let hash = hash_token(candidate);
        let conn = state.db.conn.lock().await;
        let looked_up = crate::db::nodes::find_by_bearer_hash(&conn, &hash);
        drop(conn);
        match looked_up {
            // A valid token is honoured even when the source is over
            // budget: this node has done nothing wrong, and it is very
            // likely sharing a key with whoever did.
            Ok(Some(node)) => Ok(BearerNode { node }),
            Ok(None) => {
                // The database lock was released above, before this
                // point, which is what makes the delay safe to await
                // here — see `RateLimiter::failure_delay`.
                record_failed_auth(state, parts, node_endpoint(parts), "unknown_token");
                InHand::give_back(parts);
                state.rate_limiter.apply_failure_delay().await;
                Err(if blocked {
                    AuthError::RateLimited
                } else {
                    AuthError::Unauthorized
                })
            }
            Err(err) => {
                // Distinguish "checked, and wrong" from "could not
                // check" — see `AuthError::Internal`.
                tracing::error!(error = %err, "bearer token lookup failed");
                Err(AuthError::Internal)
            }
        }
    }
}

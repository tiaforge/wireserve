use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::body::Bytes;
use axum::Json;
use wireserve_types::{PollRequest, PollResponse};

use crate::auth::BearerNode;
use crate::db::{nodes, services};
use crate::directory;
use crate::error::AppError;
use crate::state::AppState;

/// Re-exported from `wireserve-types`, which is where the number now
/// lives so the agent can enforce the identical limit locally before it
/// ever queues a declaration the coordinator would reject. See that
/// constant's own doc comment for why a coordinator-only limit was a
/// wedge waiting to happen.
pub use wireserve_types::MAX_SERVICES_PER_NODE;

/// How many polls one node may have in hand at once. An agent polls one at a
/// time; the second is room for one it gave up on that is still being answered.
pub const POLLS_IN_HAND_PER_NODE: usize = 2;

/// How long a poll's body may take to arrive once its node is known. An
/// agent's is a few kilobytes, sent at once.
pub const BODY_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// `POST /poll` (spec §4.3): the agent's single call that both reports its
/// own state and pulls the current mesh + service directory.
///
/// The body is read only once the node has a place of its own and its
/// allowance let it in, and only for [`BODY_WITHIN`]: a node whose token is
/// good could otherwise hold every one of the coordinator's places
/// (`routes::polls_at_once`) by sending its bodies a byte at a time, and
/// turn every other node away (security review 2026-10-10).
pub async fn poll(
    State(state): State<AppState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    BearerNode { node }: BearerNode,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::extract::FromRequest;
    use axum::response::IntoResponse;
    let _own = match OwnPlace::take(&state, node.id) {
        Ok(place) => place,
        Err(e) => return e.into_response(),
    };
    if let crate::rate_limit::Take::Refused { log } = state.poll_limiter.take(node.id) {
        if log {
            tracing::warn!(event = "poll_rate_limited", node_name = %node.name, "polling faster than the per-node limit");
        }
        return AppError::TooManyRequests.into_response();
    }
    let req = match tokio::time::timeout(BODY_WITHIN, Json::<PollRequest>::from_request(request, &state)).await {
        Ok(Ok(Json(req))) => req,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => {
            tracing::warn!(event = "poll_body_timeout", node_name = %node.name, "a poll's body did not arrive in time");
            return (
                axum::http::StatusCode::REQUEST_TIMEOUT,
                Json(wireserve_types::ErrorBody::new("the request body did not arrive in time".to_string())),
            )
                .into_response();
        }
    };
    match answer(state, peer_addr, headers, node, req).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

/// One of a node's [`POLLS_IN_HAND_PER_NODE`], given back when dropped.
struct OwnPlace {
    node: i64,
    in_hand: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<i64, usize>>>,
}

impl OwnPlace {
    fn take(state: &AppState, node: i64) -> Result<Self, AppError> {
        let in_hand = std::sync::Arc::clone(&state.polls_in_hand);
        {
            let mut map = in_hand.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = map.entry(node).or_insert(0);
            if *n >= POLLS_IN_HAND_PER_NODE {
                return Err(AppError::TooManyRequests);
            }
            *n += 1;
        }
        Ok(Self { node, in_hand })
    }
}

impl Drop for OwnPlace {
    fn drop(&mut self) {
        let mut map = self.in_hand.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.node) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.node);
            }
        }
    }
}

/// The poll, once its body is in hand.
async fn answer(
    state: AppState,
    peer_addr: SocketAddr,
    headers: axum::http::HeaderMap,
    node: crate::db::nodes::NodeRow,
    req: PollRequest,
) -> Result<axum::response::Response, AppError> {
    // Spec §9: a `kind=static` node "never polls" and its `endpoint_addr`
    // "stays NULL forever" — it is a consumer-only device running an
    // official WireGuard client, with no agent to do the polling. Nothing
    // legitimately reaches this line with a static node's bearer token:
    // `device create` generates that token during registration and drops
    // it on the floor without ever printing or storing it. Enforce the
    // invariant anyway rather than leave it resting on that accident,
    // since `update_poll_state` below would otherwise happily write an
    // `endpoint_addr` onto a static node and every exported `.conf`
    // afterwards would carry an `Endpoint =` line for a peer that is
    // never meant to be dialed into.
    if node.kind == wireserve_types::NodeKind::Static {
        return Err(AppError::Forbidden(
            "this node is registered as kind=static, which never polls".into(),
        ));
    }

    if req.services.len() > MAX_SERVICES_PER_NODE {
        return Err(AppError::BadRequest(format!(
            "too many services declared ({}); the limit is {MAX_SERVICES_PER_NODE} per node",
            req.services.len()
        )));
    }
    // Each refusal names its declaration (`AppError::BadService`), so the
    // agent sets that one aside and polls on: a rule tightened in a newer
    // coordinator must not cut a node off for a service it declared before.
    let bad = |decl: &wireserve_types::ServiceDecl, message: String| AppError::BadService { name: decl.name.clone(), message };
    for decl in &req.services {
        if !wireserve_types::is_valid_dns_label(&decl.name) {
            return Err(bad(decl, format!("invalid service name: {}", decl.name)));
        }
        // The same per-service check the agent's `serve` makes (no empty
        // list, no port 0). The per-node one (a target port mapped once) is
        // left to the agent: it concerns only its own firewall.
        if let Err(e) = wireserve_types::validate_service_ports(&decl.ports) {
            return Err(bad(decl, format!("service '{}': {e}", decl.name)));
        }
        // A target address inside the mesh (PLAN.md M26) — the agent's
        // `serve` refuses it too, against the ranges it pinned from here.
        let ranges = wireserve_types::MeshRanges::parse(&state.config.mesh_info());
        if let Some(m) = decl.ports.iter().find(|m| m.addr.is_some_and(|a| ranges.is_some_and(|r| r.contains4(a)))) {
            return Err(bad(decl, format!("service '{}': {m} forwards to an address inside the mesh", decl.name)));
        }
    }
    // S2 (security review): endpoint_addr is redistributed verbatim to
    // every other node's /poll response and into rendered .conf files —
    // same validation as /register, applied here too since a node can
    // change its reported endpoint_addr on every poll (spec §4.3).
    for endpoint in [
        req.endpoint_addr.as_deref(),
        req.endpoint_addr_v4.as_deref(),
        req.endpoint_addr_v6.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !wireserve_types::is_valid_endpoint_addr(endpoint) {
            return Err(AppError::BadRequest(
                "endpoint_addr must be a valid host:port".into(),
            ));
        }
    }
    if let Some(lan) = req.lan_addr.as_deref() {
        if !wireserve_types::is_valid_lan_addr(lan) {
            return Err(AppError::BadRequest(
                "lan_addr must be a private-range (RFC1918) IPv4 address".into(),
            ));
        }
    }
    if let Some(reflexive) = req.reflexive_addr.as_deref() {
        if !wireserve_types::is_valid_reflexive_addr(reflexive) {
            return Err(AppError::BadRequest(
                "reflexive_addr must be a valid IPv4 ip:port".into(),
            ));
        }
    }

    // Everything from here on is written under the database lock, and only
    // for the node as it stands now. The row `BearerNode` read is from before
    // the body arrived, which can be seconds: a revoke, rejoin or transit
    // deny in between would otherwise be undone by this very poll (its
    // services back, its carrier's offer back, its token in effect not
    // stopped). The in-memory transit reports are written under this lock
    // too, as revoke and rejoin forget them under it.
    let mut conn = state.db.conn.lock().await;
    let Some(node) = BearerNode::recheck(&conn, &headers, &node)? else {
        drop(conn);
        tracing::info!(event = "poll_outlived_its_token", node_name = %node.name, "a poll's token was revoked or replaced while its body was on the way");
        return Ok(axum::response::IntoResponse::into_response(crate::auth::AuthError::Unauthorized));
    };

    // Transit self-report (PLAN.md M23): hints, not identity/addressing
    // facts, so a malformed entry is dropped silently rather than
    // rejecting the whole poll the way an invalid endpoint_addr does —
    // the same posture `transit_wanted`/`transit_reachable`'s own doc
    // comments describe.
    //
    // No longer than the agent sends them (`MAX_TRANSIT_REACHABLE_PER_POLL`,
    // `MAX_TRANSIT_WANTED_PER_POLL`): the cap must not rest on the agent
    // alone. And only pubkeys of nodes in the directory: anything else is
    // nobody to carry for, and would be kept in `TransitState` for as long
    // as the node that named it. An honest agent names only peers it was
    // given from the directory. Read in full first if it is due, so that a
    // node just revoked is not still taken for one.
    let self_pubkey = node.pubkey.clone().unwrap_or_default();
    state.directory.ensure(&conn, &state)?;
    let (transit_reachable, transit_wanted) = {
        let dir = state.directory.read();
        let keep = |list: &[String], cap: usize| -> Vec<String> {
            list.iter()
                .filter(|pk| wireserve_types::is_valid_wg_pubkey(pk))
                .take(cap)
                .filter(|pk| dir.id_of(pk).is_some())
                .cloned()
                .collect()
        };
        (
            keep(&req.transit_reachable, wireserve_types::MAX_TRANSIT_REACHABLE_PER_POLL),
            keep(&req.transit_wanted, wireserve_types::MAX_TRANSIT_WANTED_PER_POLL),
        )
    };
    // Only an admin makes a node a carrier (security review finding #1).
    // A carrier sees what it relays in the clear, and the two ends put
    // the other end's addresses in its `AllowedIPs`, so it can also send
    // packets as either of them. Everything a node reports about itself —
    // that it is willing, which peers it reaches — is unverified, so the
    // offer alone would let any one compromised node volunteer for every
    // pair in the mesh (and win the lowest-pubkey tie-break with a ground
    // key). Unapproved, the offer is recorded as no offer at all.
    let transit_capable = req.transit_capable && node.transit_approved;
    let transit_awaiting_approval = req.transit_capable && !node.transit_approved;
    state.transit.report(&self_pubkey, transit_capable, &transit_reachable, &transit_wanted);
    // Recorded as offered, approved or not: the export checks the transit
    // approval itself, and names whichever half is missing (PLAN.md M27).
    state.transit.report_exit(&self_pubkey, req.exit_capable);
    let capabilities: Vec<String> = req
        .capabilities
        .iter()
        .take(wireserve_types::MAX_CAPABILITIES_PER_POLL)
        .filter(|c| c.len() <= 64)
        .cloned()
        .collect();
    state.transit.report_capabilities(&self_pubkey, &capabilities);
    state.transit.report_carry_port(&self_pubkey, req.carry_port);
    state.transit.report_dialable(&self_pubkey, req.dialable_v4);
    // The reflexive answer on this node's WireGuard port (PLAN.md M50): asked
    // of the one node an admin named, and only while it says it can. Its
    // port goes into `/probe` only once its own poll confirms the answer is
    // in place, and leaves again with the first poll that doesn't.
    let answer_reflexive =
        node.reflexive_responder && capabilities.iter().any(|c| c == wireserve_types::CAP_REFLEXIVE);
    let reflexive_port = node.listen_port.and_then(|p| u16::try_from(p).ok());
    state
        .transit
        .report_reflexive_answering(&self_pubkey, reflexive_port.filter(|_| answer_reflexive && req.reflexive_answering));
    // Where this carrier sees its peers' traffic come from, which follows a
    // NAT mapping that changed after a node's startup probe (see
    // `PollRequest::transit_observed`). Taken from an approved carrier only,
    // already trusted with who talks to whom, and for a peer it says it
    // reaches right now, which makes it a node in the directory (see
    // `transit_reachable` above). A public IPv4 `ip:port` outside the mesh only: a
    // carrier on a node's own LAN sees an address only that LAN can dial,
    // and the node's own probe says better.
    let observed: Vec<(String, String)> = if transit_capable {
        let ranges = wireserve_types::MeshRanges::parse(&state.config.mesh_info());
        req.transit_observed
            .iter()
            .take(wireserve_types::MAX_TRANSIT_REACHABLE_PER_POLL)
            .filter(|o| o.pubkey != self_pubkey && transit_reachable.contains(&o.pubkey))
            .filter(|o| wireserve_types::is_valid_reflexive_addr(&o.addr) && wireserve_types::is_globally_routable_endpoint(&o.addr))
            .filter(|o| {
                let ip = o.addr.rsplit_once(':').and_then(|(ip, _)| ip.parse().ok());
                ip.is_some_and(|ip| !ranges.is_some_and(|r| r.contains4(ip)))
            })
            .map(|o| (o.pubkey.clone(), o.addr.clone()))
            .collect()
    } else {
        Vec::new()
    };
    let observed_changed = state.transit.report_observed(&self_pubkey, &observed, state.config.online_threshold_secs);
    // A node's own probe changing means its agent just restarted and probed
    // afresh: newer than anything a carrier saw before, until one sees it
    // again.
    if req.reflexive_addr.as_deref().is_some_and(|v| node.reflexive_addr.as_deref() != Some(v)) {
        state.transit.forget_observed(&self_pubkey);
    }

    // Same observed-source-address fallback as `/register` (spec §4.2),
    // re-applied on every poll rather than frozen at join time — see
    // `client_ip::endpoint_fallback`'s doc comment for why (an operator's
    // own explicit --endpoint, sent every poll, still always wins).
    //
    // But never when an admin has explicitly cleared this node's endpoint
    // (`node.endpoint_cleared`) — self-healing would otherwise undo that
    // clear on the very next poll, which is the one guarantee
    // `clear_endpoint` exists to make. An explicit report from the node
    // itself is exempt from that gate (and resets it): the node asserting
    // its own address is not the coordinator guessing again.
    //
    // This column is family-blind by design (a dual-stack node's poll can
    // arrive over either family depending on nothing more than routing on
    // that one request) — `wg::choose_peer_endpoint` is responsible for
    // not handing an IPv6 value out of it to a peer that can't use v6,
    // falling back to the actively-probed `endpoint_addr_v4`/`_v6` pair
    // instead when that happens. Do not duplicate that family check here.
    let explicit = req.endpoint_addr.as_deref();
    let endpoint_addr = if explicit.is_some() {
        explicit.map(str::to_string)
    } else if node.endpoint_cleared {
        None
    } else {
        let client = crate::client_ip::resolve_client(
            &headers,
            peer_addr.ip(),
            state.config.trusts_forwarded_from(peer_addr.ip()),
        );
        let listen_port = node.listen_port.and_then(|p| u16::try_from(p).ok());
        crate::client_ip::endpoint_fallback(
            None,
            &client,
            listen_port,
            state.config.trusts_forwarded_from(peer_addr.ip()),
        )
    };

    // Whether anything this poll writes shows in the directory every node
    // shares (`DirectorySnapshot`); `last_seen` does not, the snapshot's TTL
    // covers it. Told below, before the snapshot is read, so the node sees
    // its own change in this very response.
    let mut changed = explicit.is_some_and(|e| node.endpoint_addr.as_deref() != Some(e) || node.endpoint_cleared)
        || req.endpoint_addr_v4.as_deref().is_some_and(|v| node.endpoint_addr_v4.as_deref() != Some(v))
        || req.endpoint_addr_v6.as_deref().is_some_and(|v| node.endpoint_addr_v6.as_deref() != Some(v))
        || req.lan_addr.as_deref().is_some_and(|v| node.lan_addr.as_deref() != Some(v))
        || req.reflexive_addr.as_deref().is_some_and(|v| node.reflexive_addr.as_deref() != Some(v))
        || (endpoint_addr.is_some() && endpoint_addr != node.endpoint_addr);

    nodes::update_poll_state(
        &conn,
        node.id,
        &nodes::EndpointUpdate {
            explicit: endpoint_addr.as_deref(),
            reset_cleared: explicit.is_some(),
            v4: req.endpoint_addr_v4.as_deref(),
            v6: req.endpoint_addr_v6.as_deref(),
            lan: req.lan_addr.as_deref(),
            reflexive: req.reflexive_addr.as_deref(),
            // Told to the admin only, so one that makes no sense is left out
            // rather than failing the poll.
            version: req.version.as_deref().filter(|v| wireserve_types::is_valid_version(v)),
        },
    )?;

    let previous = services::list_for_node(&conn, node.id)?;
    let previous_names: std::collections::HashSet<&str> =
        previous.iter().map(|s| s.name.as_str()).collect();
    // A name nobody may newly take: reserved, or another node's own name — a
    // node may have a service called after itself, and nobody else may. One
    // the node already has is left alone; it is not the declaration that is
    // new. Told to the node as a notice, never a failed poll.
    let mut refused: Vec<wireserve_types::ServiceNotice> = Vec::new();
    let mut desired_owned: Vec<wireserve_types::ServiceDecl> = Vec::with_capacity(req.services.len());
    for d in &req.services {
        if !previous_names.contains(d.name.as_str()) {
            // Asked of the database for the names that are new only: listing
            // every node's name on every poll grew with the mesh.
            let why = match state.config.reserved_reason(&d.name) {
                Some(why) => Some(why.to_string()),
                None if nodes::name_taken_by_another(&conn, &d.name, node.id)? => {
                    Some("another node's name; only that node may have a service by it".to_string())
                }
                None => None,
            };
            if let Some(why) = why {
                refused.push(wireserve_types::ServiceNotice { name: d.name.clone(), reason: format!("not published: {why}") });
                continue;
            }
        }
        desired_owned.push(d.clone());
    }
    let desired = &desired_owned;
    let desired_names: std::collections::HashSet<&str> =
        desired.iter().map(|d| d.name.as_str()).collect();

    let mode = if state.config.require_service_approval {
        services::ApprovalMode::RequireApproval
    } else {
        services::ApprovalMode::AutoApprove
    };
    let mut outcome = services::upsert_for_node(&mut conn, node.id, desired, mode, &state.config.net_v4_cidr)?;
    outcome.notices.extend(refused);
    // A group a declaration named lives in the rules, which only a full read
    // brings in: read them before this poll's own directory, or the service
    // sits in default, open to every device, until the next one.
    if outcome.grouped {
        state.directory_changed();
    }
    for review in &outcome.reviews {
        match review {
            services::Review::Again { name, why } => {
                tracing::info!(event = "service_pending_approval", node_name = %node.name, service = %name, reason = %why);
            }
            services::Review::Restored { name } => {
                tracing::info!(event = "service_approval_restored", node_name = %node.name, service = %name);
            }
        }
    }
    // Which of its services this node serves with TLS right now (PLAN.md
    // M33). Replaced wholesale, so a name left out stops being terminated
    // on this very poll; only names the node owns are kept.
    let tls_ready: Vec<String> = req
        .tls_ready
        .iter()
        .take(wireserve_types::MAX_TLS_READY_PER_POLL)
        .filter(|n| wireserve_types::is_valid_dns_label(n))
        .cloned()
        .collect();
    changed |= crate::db::tls::set_ready(&mut conn, node.id, &tls_ready)?;
    // A declaration, withdrawal or address change on any poll moves the
    // public names; the loop spaces its passes, so poking every time is
    // cheaper than working out whether anything changed.
    state.poke_dns();

    for name in desired_names.difference(&previous_names) {
        tracing::info!(event = "service_declared", node_name = %node.name, service = %name);
    }
    for name in previous_names.difference(&desired_names) {
        tracing::info!(event = "service_withdrawn", node_name = %node.name, service = %name);
    }
    // Gated on *newly* declared names: a service can sit pending for days,
    // and logging it on every 20-second cycle would bury the audit trail
    // it belongs to.
    for row in &outcome.pending {
        if desired_names.difference(&previous_names).any(|n| *n == row.name) {
            tracing::info!(
                event = "service_pending_approval",
                node_name = %node.name,
                service = %row.name,
                ports = %row.ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            );
        }
    }

    // This node's own services as they stand now, pending and denied ones
    // included.
    let own_rows = services::list_for_node(&conn, node.id)?;
    changed |= own_rows != previous;

    // The mesh as every node sees it, kept in memory between polls
    // (`directory_state`). Everything below that needs the database is read
    // here, so the lock is let go before the work that grows with the mesh.
    state.directory.ensure(&conn, &state)?;
    let fresh = state.config.online_threshold_secs;
    // This node's own relay and sign-in reports were made a moment ago. If
    // the directory does not yet agree with them (the node just came up, or
    // lost its carry port), its peers would be told the wrong thing until the
    // next full read: read the node again, as for any other change of its own.
    let own_carry_port = state.transit.carry_port(&self_pubkey, fresh);
    let self_relayable =
        wireserve_types::relay_port(state.config.relay_port_base, node.relay_slot).is_some() && own_carry_port.is_some();
    let self_sign_in = state.transit.has_capability(&self_pubkey, wireserve_types::CAP_SIGN_IN, fresh);
    {
        let dir = state.directory.read();
        changed |= dir.relayable(&self_pubkey) != self_relayable || dir.sign_in_capable(&self_pubkey) != self_sign_in;
    }
    if changed {
        state.directory.refresh_node(&conn, &state, node.id)?;
    }
    // Each node a carrier now sees somewhere new, so its peers hear of it in
    // their next poll.
    for pk in &observed_changed {
        let id = state.directory.read().id_of(pk);
        if let Some(id) = id {
            state.directory.refresh_node(&conn, &state, id)?;
        }
    }
    let have = req.directory;
    // A whole directory is the expensive answer. Only so many at once: a
    // fleet that restarts together, or a coordinator that does, would
    // otherwise ask for every node's directory in the same moment. The rest
    // are told to come back, which an agent does after a backoff.
    // The turn is kept until the last of the response is sent, or the
    // connection is closed (a stalled one is, see `stall`); and a node has
    // one at a time, so that no one node can take them all.
    let full_permit = if have.is_some_and(|h| state.directory.read().can_serve(&h)) {
        None
    } else {
        Some(FullTurn::take(&state, node.id)?)
    };
    drop(conn);
    let building = build_permit(&state).await?;

    // What is left is CPU, and grows with the mesh: the response is built and
    // written out on a thread of its own. On the runtime's workers, a few
    // hundred of these at once kept the next poll in line for the database
    // lock from running, so the lock was handed on at the pace of the
    // slowest of them, however briefly it was held.
    let (body, full_permit) = tokio::task::spawn_blocking(move || {
        let full_permit = full_permit;
        let _building = building;
        let env = crate::directory_state::Env::of(&state);
        // The directory itself: what changed since the version this node holds
        // when the log can say, otherwise all of it.
        let (shared, mut delta, dir) = directory_for(&state.directory, have)?;
        let ctx = dir.context(&env);

        // End-to-end relaying (PLAN.md M39). A node takes part only while its
        // own latest poll says it can: a carry port, and the capability. The
        // directory says so of the others, up to its last read ago; this
        // node's own report was made a moment ago, and is read as it stands.
        let relayable = |pk: &str| if pk == self_pubkey { self_relayable } else { dir.relayable(pk) };
        let can_carry = |pk: &str| state.transit.has_capability(pk, wireserve_types::CAP_RELAY, fresh);
        // The carrier for a pair that can't reach each other directly: only
        // ever one relaying end to end. There is no fallback to forwarding the
        // pair's traffic in the clear — every node upgrades together.
        let relay_carrier = |a: &str, c: &str| -> Option<String> {
            if !relayable(a) || !relayable(c) || !state.transit.either_wants(a, c) {
                return None;
            }
            state.transit.select_where(a, c, fresh, &can_carry)
        };

        // Only a pair somebody asked to have relayed can have a carrier
        // (`either_wants`), so what follows walks those, never every pair of
        // nodes in the mesh.
        let wanted = state.transit.wanted_pairs();
        let mut relay_via: Vec<wireserve_types::PeerVia> = Vec::new();
        for (x, y) in &wanted {
            let other = if *x == self_pubkey {
                y
            } else if *y == self_pubkey {
                x
            } else {
                continue;
            };
            if dir.id_of(other).is_some() && *other != self_pubkey {
                if let Some(via) = relay_carrier(&self_pubkey, other).filter(|via| via != &self_pubkey) {
                    if !relay_via.iter().any(|v| v.pubkey == *other) {
                        relay_via.push(wireserve_types::PeerVia { pubkey: other.clone(), via });
                    }
                }
            }
        }

        // This requester's own carrier role this cycle (PLAN.md M39): every
        // OTHER pair (x, y) — neither of them this requester — for which
        // `relay_carrier` names this requester. A carrier learns its role from
        // this list alone: its own entries for x and y never carry a `via`,
        // since it is only ever chosen when it reaches both directly. A node
        // that is not offering to carry cannot be chosen for any pair.
        let mut relay_carrying = Vec::new();
        if state.transit.is_offering(&self_pubkey, fresh) && can_carry(&self_pubkey) {
            // In the directory's order, first end first, each pair once.
            let mut pairs: Vec<(i64, i64, &str, &str)> = wanted
                .iter()
                .filter(|(x, y)| x != y && *x != self_pubkey && *y != self_pubkey)
                .filter_map(|(x, y)| {
                    let (i, j) = (dir.id_of(x)?, dir.id_of(y)?);
                    Some(if i < j { (i, j, x.as_str(), y.as_str()) } else { (j, i, y.as_str(), x.as_str()) })
                })
                .collect();
            pairs.sort_unstable();
            pairs.dedup();
            for (_, _, x, y) in pairs {
                if relay_carrier(x, y).as_deref() == Some(self_pubkey.as_str()) {
                    relay_carrying.push(wireserve_types::TransitPair { a: x.to_string(), c: y.to_string() });
                }
            }
        }

        // This requester's exit role (PLAN.md M27): the devices whose last export
        // named it as their exit, while it is still approved — withdrawing the
        // approval ends the exit on the same poll — and a revoked device leaves
        // the directory. Whether the node itself still offers is its own
        // business: the agent acts on this only while `exit on`.
        let exit_clients: Vec<String> = if node.transit_approved {
            dir.nodes
                .values()
                .filter(|n| n.exit_enabled && n.exit_node_id == Some(node.id))
                .filter_map(|n| n.pubkey.clone())
                .collect()
        } else {
            Vec::new()
        };

        // This requester's phone relays (PLAN.md M40, M49): the nodes devices
        // reach through it, and those devices, from their exports — only while
        // it is approved to carry, and only nodes and devices still in the
        // directory.
        let (relay_public, relay_devices): (Vec<String>, Vec<String>) = if node.transit_approved {
            let mine: Vec<&(i64, i64, i64)> = dir
                .static_relays
                .iter()
                .filter(|(device, _, carrier)| *carrier == node.id && dir.nodes.contains_key(device))
                .collect();
            let pubkeys = |ids: &mut dyn Iterator<Item = i64>| {
                let mut out: Vec<String> = ids.filter_map(|id| dir.nodes.get(&id)?.pubkey.clone()).collect();
                out.sort();
                out.dedup();
                out
            };
            (pubkeys(&mut mine.iter().map(|(_, peer, _)| *peer)), pubkeys(&mut mine.iter().map(|(device, _, _)| *device)))
        } else {
            (Vec::new(), Vec::new())
        };

        let available = state.config.sign_in().is_some();
        let sign_in_capable = |owner: &nodes::NodeRow| {
            owner.pubkey.as_deref().is_some_and(|pk| {
                state.transit.has_capability(pk, wireserve_types::CAP_SIGN_IN, state.config.online_threshold_secs)
            })
        };

        let stamp = dir.stamp();
        delta.relay_via = relay_via;

        // Who may reach each of this node's own services (PLAN.md M36), pending
        // ones included, so its firewall is ready the moment approval publishes
        // them. Sent to this node alone. Not one waiting for an admin again
        // (PLAN.md #315): its address is in phone configs exported while it was
        // approved, and the node's firewall is what keeps them from the change.
        let owner_capable = sign_in_capable(&node);
        let mut notices = outcome.notices;
        let access: Vec<wireserve_types::ServiceAccess> = own_rows
            .iter()
            .filter(|s| (s.denied_at.is_none() || s.approved_at.is_some()) && !s.is_awaiting_review())
            .map(|s| {
                let facts = crate::access::SignInFacts { available, owner_capable, terminated: ctx.terminates(s) };
                let access = dir.access_for(s, &node, &facts);
                if let Some(reason) = crate::access::always_sign_in_notice(&access, &facts).filter(|_| s.is_approved()) {
                    notices.push(wireserve_types::ServiceNotice { name: s.name.clone(), reason });
                }
                access
            })
            .collect();

        let response = PollResponse {
            stamp: Some(stamp),
            delta: Some(delta),
            full: shared.is_some(),
            peers: Vec::new(),
            services: Vec::new(),
            pending_services: outcome.pending.iter().map(directory::pending_service).collect(),
            denied_services: outcome.denied.iter().map(directory::denied_service).collect(),
            relay_carrying,
            relay_public,
            relay_devices,
            answer_reflexive,
            relay_port_base: Some(state.config.relay_port_base),
            transit_awaiting_approval,
            exit_clients,
            mesh: Some(state.config.mesh_info()),
            naming: state.config.service_naming(),
            access,
            service_notices: notices,
        };
        let rest = serde_json::to_vec(&response)?;
        Ok::<_, serde_json::Error>((match shared {
            None => vec![Bytes::from(rest)],
            // `rest` is an object without `peers` and `services` (empty, so
            // left out), which the shared arrays are put at the front of.
            Some(shared) => {
                let tail = if rest.len() > 2 { [b",", &rest[1..]].concat() } else { b"}".to_vec() };
                vec![
                    Bytes::from_static(b"{\"peers\":"),
                    shared.peers.clone(),
                    Bytes::from_static(b",\"services\":"),
                    shared.services.clone(),
                    Bytes::from(tail),
                ]
            }
        }, full_permit))
    })
    .await
    .map_err(|e| AppError::Unavailable(format!("building the directory failed: {e}")))?
    .map_err(|e| AppError::Unavailable(format!("encoding the directory failed: {e}")))?;
    let length = body.iter().map(Bytes::len).sum::<usize>();
    let body = if body.len() == 1 {
        axum::body::Body::from(body.into_iter().next().unwrap_or_default())
    } else {
        // Sent a piece at a time, from the shared buffers, with the turn
        // held until the stream is done or dropped.
        axum::body::Body::from_stream(futures_util::stream::iter(body.into_iter().map(move |chunk| {
            let _in_flight = &full_permit;
            Ok::<_, std::convert::Infallible>(chunk)
        })))
    };
    let mut response = axum::response::Response::new(body);
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("application/json"));
    headers.insert(axum::http::header::CONTENT_LENGTH, axum::http::HeaderValue::from(length));
    Ok(response)
}

/// A turn to be sent the whole directory: one of the few at once, and the
/// one this node may have.
struct FullTurn {
    _permit: tokio::sync::OwnedSemaphorePermit,
    node: i64,
    in_flight: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<i64>>>,
}

impl FullTurn {
    fn take(state: &AppState, node: i64) -> Result<Self, AppError> {
        let in_flight = std::sync::Arc::clone(&state.full_in_flight);
        if !in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(node) {
            return Err(AppError::Unavailable("a whole directory is already on its way to this node".into()));
        }
        match std::sync::Arc::clone(&state.full_directory_limit).try_acquire_owned() {
            Ok(permit) => Ok(Self { _permit: permit, node, in_flight }),
            // This node's place is let go of again.
            Err(_) => {
                in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&node);
                Err(AppError::Unavailable("the coordinator is sending a lot of full directories; try again shortly".into()))
            }
        }
    }
}

impl Drop for FullTurn {
    fn drop(&mut self) {
        self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.node);
    }
}

/// A turn to build a response on a thread of its own (see
/// [`crate::state::response_builds`]).
async fn build_permit(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
    std::sync::Arc::clone(&state.response_builds)
        .acquire_owned()
        .await
        .map_err(|_| AppError::Unavailable("the coordinator is stopping".into()))
}

/// What [`directory_for`] hands back: the shared whole directory when one is
/// sent, the delta, and the read lock they were taken under.
type ForNode<'a> = (
    Option<std::sync::Arc<crate::directory_state::SharedFull>>,
    wireserve_types::DirectoryDelta,
    std::sync::RwLockReadGuard<'a, crate::directory_state::DirectoryState>,
);

/// The directory for a node that holds `have`: what changed since, or, when
/// the log cannot say, the whole directory as serialised for every node that
/// needs it with what changed since that was built. The read lock comes back
/// with it, for the rest of the response to be built against the same version.
fn directory_for(
    cache: &crate::directory_state::DirectoryCache,
    have: Option<wireserve_types::DirectoryStamp>,
) -> Result<ForNode<'_>, serde_json::Error> {
    let mut shared = None;
    if !have.is_some_and(|h| cache.read().can_serve(&h)) {
        // Built, if it must be, with the directory not locked.
        shared = Some(cache.shared_full()?);
    }
    for _ in 0..3 {
        let dir = cache.read();
        let delta = match &shared {
            None => have.and_then(|h| dir.delta_since(&h)),
            Some(s) => dir.delta_from(s.version),
        };
        if let Some(delta) = delta {
            return Ok((shared, delta, dir));
        }
        // The log was trimmed past it in between: all of it, afresh.
        drop(dir);
        shared = Some(cache.shared_full()?);
    }
    Err(<serde_json::Error as serde::ser::Error>::custom("the directory kept moving past the version being sent"))
}

/// What one node may ask of `/reach`: a `status` asks once, and a script
/// that runs it in a loop is not far above one a second.
pub const REACH_BURST: u32 = 60;
pub const REACHES_PER_MIN: u32 = 120;

/// `GET /reach` (PLAN.md M45): what the asking node gets at each service, for
/// its `status` to show. Asked for when `status` runs, not carried by every
/// poll: it differs from node to node, so it could not be sent as a change,
/// and working it out for every service on every poll grew with the mesh.
pub async fn reach(
    State(state): State<AppState>,
    BearerNode { node }: BearerNode,
) -> Result<Json<wireserve_types::ReachResponse>, AppError> {
    if let crate::rate_limit::Take::Refused { .. } = state.reach_limiter.take(node.id) {
        return Err(AppError::TooManyRequests);
    }
    {
        let conn = state.db.conn.lock().await;
        state.directory.ensure(&conn, &state)?;
    }
    let building = build_permit(&state).await?;
    let reach = tokio::task::spawn_blocking(move || {
        let _building = building;
        let dir = state.directory.read();
        let available = state.config.sign_in().is_some();
        dir.all_services()
            .into_iter()
            .filter_map(|e| {
                let owner = dir.nodes.get(&e.row.node_id)?;
                let facts = crate::access::SignInFacts {
                    available,
                    owner_capable: owner.pubkey.as_deref().is_some_and(|pk| dir.sign_in_capable(pk)),
                    terminated: e.info.terminated,
                };
                Some((e.row.name.clone(), crate::access::reach(&e.row, owner, &node, &dir.rules, &facts)))
            })
            .collect()
    })
    .await
    .map_err(|e| AppError::Unavailable(format!("working out access failed: {e}")))?;
    Ok(Json(wireserve_types::ReachResponse { reach }))
}

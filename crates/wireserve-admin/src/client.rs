//! HTTP client for the coordinator's `/admin/*` and `/register` endpoints.
//!
//! Deliberately separate from `wireserve-agent`'s own HTTP client, which
//! talks to `/poll` with a per-node bearer token. Spec is explicit that the
//! admin trust surface and the per-node surface must never blur together in
//! code (the same reasoning that gave the coordinator its two separate auth
//! extractors) — so this crate does not import or share an "authenticated
//! coordinator client" helper with `wireserve-agent`, even though the two
//! look superficially similar. A little duplicated HTTP boilerplate between
//! the two crates is the intended shape here, not an oversight.

use reqwest::blocking::{Client, ClientBuilder, Response};
use reqwest::StatusCode;
use wireserve_types::{
    AdminPeersResponse, AdminServicesResponse, CreateNodeRequest, CreateNodeResponse,
    DenyServiceRequest, ErrorBody, ExportRecord, NodeKind, RegisterRequest, RegisterResponse, RejoinRequest,
    RejoinResponse, RelayPlan, RelayPlanRequest,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("HTTP error talking to coordinator: {0}")]
    Http(#[from] reqwest::Error),
    #[error("coordinator returned {status}: {message}")]
    Api {
        status: StatusCode,
        message: String,
    },
    /// A `unix:` coordinator URL that leads nowhere (PLAN.md M56).
    #[error("{0}")]
    Socket(String),
}

pub struct AdminClient {
    http: Client,
    base_url: String,
    admin_token: String,
}

/// Builds the blocking client with a bounded timeout, so a hung coordinator
/// fails the command instead of leaving the operator's terminal stuck.
/// Panics only where `Client::new()` would have (reqwest cannot construct
/// a client without a system trust store — see the coordinator Dockerfile
/// note on `ca-certificates`).
fn http_client() -> Client {
    build(Client::builder())
}

fn build(builder: ClientBuilder) -> Client {
    builder
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("failed to build HTTP client (is a system CA trust store installed?)")
}

impl AdminClient {
    #[must_use]
    pub fn new(base_url: impl Into<String>, admin_token: impl Into<String>) -> Self {
        Self {
            http: http_client(),
            base_url: base_url.into(),
            admin_token: admin_token.into(),
        }
    }

    /// The client for a coordinator URL as the user gives it: `http(s)://…`,
    /// or `unix:/path` for a coordinator with its admin API on a socket.
    pub fn for_url(url: &str, admin_token: &str) -> Result<Self, ClientError> {
        match wireserve_types::unix_socket_path(url) {
            None => Ok(Self::new(url, admin_token)),
            Some(Ok(path)) => Self::on_socket(path, admin_token),
            Some(Err(e)) => Err(ClientError::Socket(e)),
        }
    }

    #[cfg(unix)]
    fn on_socket(path: &std::path::Path, admin_token: &str) -> Result<Self, ClientError> {
        // Tried once here, because reqwest would name only the made-up URL
        // below, and not being allowed to open it is the likely mistake.
        std::os::unix::net::UnixStream::connect(path).map_err(|e| {
            let hint = match e.kind() {
                std::io::ErrorKind::PermissionDenied => {
                    " — only root and the user the coordinator runs as can open it; try sudo"
                }
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => " — is the coordinator running?",
                _ => "",
            };
            ClientError::Socket(format!("could not connect to the coordinator's admin socket {}: {e}{hint}", path.display()))
        })?;
        // Neither a proxy nor another address has any business here: the token
        // goes to the socket and nowhere else.
        let builder = Client::builder().unix_socket(path).no_proxy().redirect(reqwest::redirect::Policy::none());
        Ok(Self {
            http: build(builder),
            // Only fills the Host header; the connection is the socket's.
            base_url: "http://localhost".into(),
            admin_token: admin_token.into(),
        })
    }

    #[cfg(not(unix))]
    fn on_socket(path: &std::path::Path, _admin_token: &str) -> Result<Self, ClientError> {
        Err(ClientError::Socket(format!(
            "can't use the admin socket {}: wireserve-admin has no Unix sockets on this system; \
             give an http:// or https:// URL",
            path.display()
        )))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url.trim_end_matches('/'), path)
    }

    fn check_status(resp: Response) -> Result<Response, ClientError> {
        if resp.status().is_success() {
            Ok(resp)
        } else {
            let status = resp.status();
            let message = resp
                .json::<ErrorBody>()
                .map(|b| b.error)
                .unwrap_or_else(|_| status.to_string());
            Err(ClientError::Api { status, message })
        }
    }

    /// `POST /admin/nodes` (spec §4.1).
    pub fn create_node(
        &self,
        name: &str,
        kind: NodeKind,
        ttl_secs: Option<u64>,
    ) -> Result<CreateNodeResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/admin/nodes"))
            .bearer_auth(&self.admin_token)
            .json(&CreateNodeRequest {
                name: name.to_string(),
                kind,
                ttl_secs,
            })
            .send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST /admin/nodes/{name}/revoke` (spec §4.4).
    pub fn revoke(&self, name: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{name}/revoke")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `DELETE /admin/nodes/{name}` (security review F8). The coordinator
    /// refuses with 409 while the node is still active.
    pub fn delete_node(&self, name: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .delete(self.url(&format!("/admin/nodes/{name}")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `DELETE /admin/nodes/{name}/endpoint` (unqualified) or
    /// `.../endpoint/{family}` (`family` = `Some("v4")`/`Some("v6")`).
    /// Unqualified clears the explicit override plus both actively-probed
    /// candidates; a family clears only that one probed candidate,
    /// leaving the explicit override and the other family untouched. The
    /// node re-reports whatever it clears if it still has that value
    /// configured/reachable on its next poll.
    pub fn clear_endpoint(&self, name: &str, family: Option<&str>) -> Result<(), ClientError> {
        let path = match family {
            Some(family) => format!("/admin/nodes/{name}/endpoint/{family}"),
            None => format!("/admin/nodes/{name}/endpoint"),
        };
        let resp = self
            .http
            .delete(self.url(&path))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `POST /admin/nodes/{name}/rejoin` (spec §4.5).
    ///
    /// `expect_kind` is checked by the coordinator *before* it mutates
    /// anything (PLAN.md M24) — pass it whenever the caller knows what it is
    /// aiming at, so a rejoin can never null a live agent node's pubkey on
    /// the way to discovering it was the wrong kind.
    pub fn rejoin(
        &self,
        name: &str,
        ttl_secs: Option<u64>,
        expect_kind: Option<NodeKind>,
    ) -> Result<RejoinResponse, ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{name}/rejoin")))
            .bearer_auth(&self.admin_token)
            .json(&RejoinRequest { ttl_secs, kind: expect_kind })
            .send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `PUT /admin/nodes/{name}/export` (PLAN.md M40, M41) — records how a
    /// static peer's `.conf` is shaped: its exit and its relays, which the
    /// exit and the carriers then act on.
    pub fn record_export(&self, name: &str, record: &ExportRecord) -> Result<(), ClientError> {
        let resp = self
            .http
            .put(self.url(&format!("/admin/nodes/{name}/export")))
            .bearer_auth(&self.admin_token)
            .json(record)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `POST /admin/relays/plan` (PLAN.md M40, M49) — how a device reaches
    /// each node.
    pub fn relay_plan(&self) -> Result<RelayPlan, ClientError> {
        let resp = self
            .http
            .post(self.url("/admin/relays/plan"))
            .bearer_auth(&self.admin_token)
            .json(&RelayPlanRequest {})
            .send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `GET /admin/services` — every declared service and its approval
    /// state.
    pub fn list_services(&self) -> Result<AdminServicesResponse, ClientError> {
        let resp = self
            .http
            .get(self.url("/admin/services"))
            .bearer_auth(&self.admin_token)
            .send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST /admin/nodes/{node}/services/{service}/approve`.
    ///
    /// Both names are in the path because approval binds to the pair —
    /// there is no "approve whoever holds this name" call.
    pub fn approve_service(&self, node: &str, service: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{node}/services/{service}/approve")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `GET /admin/groups` (PLAN.md M36).
    pub fn list_groups(&self) -> Result<wireserve_types::GroupsResponse, ClientError> {
        let resp = self.http.get(self.url("/admin/groups")).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST /admin/groups`. `true` when it was created, `false` when it
    /// already existed.
    pub fn create_group(&self, name: &str) -> Result<bool, ClientError> {
        let resp = self
            .http
            .post(self.url("/admin/groups"))
            .bearer_auth(&self.admin_token)
            .json(&wireserve_types::CreateGroupRequest { name: name.to_string() })
            .send()?;
        Ok(Self::check_status(resp)?.status() == StatusCode::CREATED)
    }

    /// `DELETE /admin/groups/{group}`.
    pub fn delete_group(&self, name: &str) -> Result<(), ClientError> {
        let resp = self.http.delete(self.url(&format!("/admin/groups/{name}"))).bearer_auth(&self.admin_token).send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `PUT` (`add`) or `DELETE` `/admin/groups/{group}/services/{service}`:
    /// the service's groups afterwards.
    pub fn set_member(
        &self,
        group: &str,
        service: &str,
        add: bool,
    ) -> Result<wireserve_types::MembershipResponse, ClientError> {
        let url = self.url(&format!("/admin/groups/{group}/services/{service}"));
        let req = if add { self.http.put(url) } else { self.http.delete(url) };
        let resp = req.bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `GET /admin/grants`.
    pub fn list_grants(&self) -> Result<wireserve_types::GrantsResponse, ClientError> {
        let resp = self.http.get(self.url("/admin/grants")).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST` (`add`) or `DELETE` `/admin/grants`. `true` when something
    /// changed.
    pub fn set_grant(&self, grant: &wireserve_types::GrantInfo, add: bool) -> Result<bool, ClientError> {
        let url = self.url("/admin/grants");
        let req = if add { self.http.post(url) } else { self.http.delete(url) };
        let resp = req.bearer_auth(&self.admin_token).json(grant).send()?;
        let status = Self::check_status(resp)?.status();
        Ok(!add || status == StatusCode::CREATED)
    }

    /// `PUT` (`add`) or `DELETE` `/admin/nodes/{name}/tags/{tag}`. `true`
    /// when something changed.
    pub fn set_tag(&self, node: &str, tag: &str, add: bool) -> Result<bool, ClientError> {
        let url = self.url(&format!("/admin/nodes/{node}/tags/{tag}"));
        let req = if add { self.http.put(url) } else { self.http.delete(url) };
        let status = Self::check_status(req.bearer_auth(&self.admin_token).send()?)?.status();
        Ok(!add || status == StatusCode::CREATED)
    }

    /// `GET /admin/access/services/{name}`.
    pub fn service_access(&self, service: &str) -> Result<wireserve_types::ServiceAccessReport, ClientError> {
        let resp =
            self.http.get(self.url(&format!("/admin/access/services/{service}"))).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST /admin/nodes/{name}/claim` (PLAN.md M38).
    pub fn claim_link(&self, node: &str) -> Result<wireserve_types::ClaimLink, ClientError> {
        let resp = self.http.post(self.url(&format!("/admin/nodes/{node}/claim"))).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `GET /admin/owners` (PLAN.md M47).
    pub fn owners_status(&self) -> Result<wireserve_types::OwnersStatus, ClientError> {
        let resp = self.http.get(self.url("/admin/owners")).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `DELETE /admin/sessions/{person}` (PLAN.md M48).
    pub fn end_sessions(&self, person: &str) -> Result<wireserve_types::SessionsEnded, ClientError> {
        // An e-mail address or a provider's subject: anything but the
        // characters a path segment may hold as they are goes encoded.
        let segment: String = person
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' | b'+' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect();
        let resp = self.http.delete(self.url(&format!("/admin/sessions/{segment}"))).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `DELETE /admin/nodes/{name}/owner`.
    pub fn remove_owner(&self, node: &str) -> Result<(), ClientError> {
        let resp = self.http.delete(self.url(&format!("/admin/nodes/{node}/owner"))).bearer_auth(&self.admin_token).send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `GET /admin/access/nodes/{name}`.
    pub fn node_access(&self, node: &str) -> Result<wireserve_types::NodeAccessReport, ClientError> {
        let resp = self.http.get(self.url(&format!("/admin/access/nodes/{node}"))).bearer_auth(&self.admin_token).send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

    /// `POST /admin/nodes/{name}/transit/approve`.
    pub fn approve_transit(&self, name: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{name}/transit/approve")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `PUT /admin/reflexive-responder/{name}` (PLAN.md M50).
    pub fn set_reflexive_responder(&self, name: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .put(self.url(&format!("/admin/reflexive-responder/{name}")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `DELETE /admin/reflexive-responder` (PLAN.md M50).
    pub fn clear_reflexive_responder(&self) -> Result<(), ClientError> {
        let resp = self.http.delete(self.url("/admin/reflexive-responder")).bearer_auth(&self.admin_token).send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `POST /admin/nodes/{name}/transit/deny`.
    pub fn deny_transit(&self, name: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{name}/transit/deny")))
            .bearer_auth(&self.admin_token)
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `POST /admin/nodes/{node}/services/{service}/deny`.
    pub fn deny_service(
        &self,
        node: &str,
        service: &str,
        reason: Option<&str>,
    ) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/admin/nodes/{node}/services/{service}/deny")))
            .bearer_auth(&self.admin_token)
            .json(&DenyServiceRequest {
                reason: reason.map(str::to_string),
            })
            .send()?;
        Self::check_status(resp)?;
        Ok(())
    }

    /// `GET /admin/peers` (spec §4.5.1).
    pub fn list_peers(&self) -> Result<AdminPeersResponse, ClientError> {
        let resp = self
            .http
            .get(self.url("/admin/peers"))
            .bearer_auth(&self.admin_token)
            .send()?;
        Ok(Self::check_status(resp)?.json()?)
    }

}

/// `POST /register` (spec §4.2), sent to the coordinator's **node-facing**
/// listener — a different address/port from every other call in this
/// module, which talk to the admin listener (spec §4.0 mandates the two
/// be bound separately, e.g. different ports, so they can't be reached
/// the same way). Deliberately not an `AdminClient` method for that
/// reason: bundling it in would make "one base URL" look like it's
/// enough for every call this crate makes, which it isn't. Also
/// deliberately unauthenticated — no admin-token header — since the join
/// token in the body is itself the credential for this endpoint.
pub fn register(
    node_facing_base_url: &str,
    req: &RegisterRequest,
) -> Result<RegisterResponse, ClientError> {
    let url = format!("{}/register", node_facing_base_url.trim_end_matches('/'));
    let resp = http_client().post(url).json(req).send()?;
    Ok(AdminClient::check_status(resp)?.json()?)
}

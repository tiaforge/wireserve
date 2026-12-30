//! `wireserve set-address` (PLAN.md M54): the coordinator of this node's
//! mesh answers at another address now. Same mesh, so the node keeps its
//! keys, name, addresses and services; only where it asks changes.
//!
//! The new address is asked first whether it knows this node. Without that,
//! a typo would leave a node polling nothing, or someone else, and a wrong
//! database behind the right address would answer 401 until the daemon
//! took itself for revoked and tore the mesh down.

use std::time::Duration;

use crate::state::AgentState;

/// How long the new address may take for each answer.
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("{0:?} is not a coordinator's address: it looks like https://mesh.example.com")]
    NotAnAddress(String),
    #[error("this node has not joined a mesh; run `wireserve join` first")]
    NotJoined,
    #[error(transparent)]
    Transport(#[from] crate::register::JoinError),
    #[error("{0}")]
    InsideMesh(String),
    #[error("{url} does not answer: {source}")]
    Unreachable { url: String, source: reqwest::Error },
    #[error("{url} does not answer as a wireserve coordinator ({why})")]
    NotACoordinator { url: String, why: String },
    #[error(
        "the coordinator at {0} does not know this node: it is another mesh's, or it runs on a \
         database without this node. To move this node to another mesh, use `wireserve join`"
    )]
    Unknown(String),
}

/// `raw` as the address to keep, without a trailing slash.
pub fn parse(raw: &str) -> Result<String, AddressError> {
    let bad = || AddressError::NotAnAddress(raw.to_string());
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| bad())?;
    let plain = url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none();
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() || !plain {
        return Err(bad());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Whether the coordinator at `url` (as [`parse`] gives it) is one this node
/// can ask from now on: reached the way a poll would be, a coordinator, and
/// one that knows this node. Changes nothing, on either side.
pub async fn check(url: &str, state: &AgentState) -> Result<(), AddressError> {
    let bearer = state.bearer_token.as_deref().ok_or(AddressError::NotJoined)?;
    crate::register::check_coordinator_transport(url, state.allow_plaintext_http)?;
    if let Some(mesh) = &state.mesh {
        crate::mesh::check_coordinator_outside(mesh, url).await.map_err(AddressError::InsideMesh)?;
    }
    // No redirects: a poll is a POST, which would not survive most of them,
    // so an address that only redirects would pass here and fail after.
    let unreachable = |source| AddressError::Unreachable { url: url.to_string(), source };
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(unreachable)?;
    // First what any coordinator tells anyone, so that this node's token
    // goes to a coordinator and not to whatever a typo names.
    let probe = client.get(format!("{url}/probe")).send().await.map_err(unreachable)?;
    answer::<wireserve_types::ProbeResponse>(url, probe).await?;
    let reach = client.get(format!("{url}/reach")).bearer_auth(bearer).send().await.map_err(unreachable)?;
    if reach.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(AddressError::Unknown(url.to_string()));
    }
    answer::<wireserve_types::ReachResponse>(url, reach).await?;
    Ok(())
}

async fn answer<T: serde::de::DeserializeOwned>(url: &str, resp: reqwest::Response) -> Result<T, AddressError> {
    let not = |why: String| AddressError::NotACoordinator { url: url.to_string(), why };
    let status = resp.status();
    if status.is_redirection() {
        let to = resp.headers().get(reqwest::header::LOCATION).and_then(|l| l.to_str().ok()).unwrap_or("elsewhere");
        return Err(not(format!("it redirects to {}", to.escape_debug())));
    }
    if !status.is_success() {
        return Err(not(format!("it answered {status}")));
    }
    resp.json().await.map_err(|_| not("its answer is not one".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server answering `/probe` and `/reach` with these status lines and
    /// bodies, and the requests it got.
    async fn serve(
        probe: (&'static str, &'static str),
        reach: (&'static str, &'static str),
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, body) = if req.starts_with("GET /probe ") { probe } else { reach };
                log.lock().unwrap().push(req);
                let out = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(out.as_bytes()).await;
            }
        });
        (url, seen)
    }

    const PROBE: (&str, &str) = ("200 OK", r#"{"addr":"127.0.0.1","reflexive_port":47820}"#);
    const REACH: (&str, &str) = ("200 OK", r#"{"reach":{}}"#);

    fn joined() -> AgentState {
        AgentState { bearer_token: Some("the-token".into()), ..Default::default() }
    }

    #[test]
    fn an_address_is_a_url_and_nothing_more() {
        assert_eq!(parse("https://mesh.example.com/").unwrap(), "https://mesh.example.com");
        assert_eq!(parse(" HTTPS://Mesh.example.com:8443/ws/ ").unwrap(), "https://mesh.example.com:8443/ws");
        for bad in ["mesh.example.com", "ftp://a", "https://", "https://a@b", "https://a/?x=1", "https://a/#x", ""] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_coordinator_that_knows_this_node_is_taken() {
        let (url, seen) = serve(PROBE, REACH).await;
        check(&url, &joined()).await.unwrap();
        let seen = seen.lock().unwrap();
        assert!(!seen[0].contains("the-token"), "asked without the token first: {}", seen[0]);
        assert!(seen[1].contains("Bearer the-token"), "{}", seen[1]);
    }

    #[tokio::test]
    async fn one_that_does_not_know_it_is_refused() {
        let (url, _) = serve(PROBE, ("401 Unauthorized", "{}")).await;
        assert!(matches!(check(&url, &joined()).await, Err(AddressError::Unknown(_))));
    }

    #[tokio::test]
    async fn what_is_no_coordinator_is_refused_and_never_sees_the_token() {
        for probe in [("200 OK", "<html>"), ("404 Not Found", "{}"), ("200 OK", "{}"), ("301 Moved\r\nlocation: https://b", "")] {
            let (url, seen) = serve(probe, REACH).await;
            let e = check(&url, &joined()).await.unwrap_err();
            assert!(matches!(e, AddressError::NotACoordinator { .. }), "{probe:?}: {e}");
            assert!(seen.lock().unwrap().iter().all(|r| !r.contains("the-token")), "{probe:?}");
        }
    }

    #[tokio::test]
    async fn refused_before_anything_is_asked() {
        let plain = check("http://mesh.example.com", &joined()).await;
        assert!(matches!(plain, Err(AddressError::Transport(_))), "{plain:?}");
        let mesh = wireserve_types::MeshInfo { net_v4_cidr: "10.9.0.0/16".into(), net_v6_prefix: "fd00:9::/64".into() };
        let inside = check("https://10.9.0.5", &AgentState { mesh: Some(mesh), ..joined() }).await;
        assert!(matches!(inside, Err(AddressError::InsideMesh(_))), "{inside:?}");
        assert!(matches!(check("https://a", &AgentState::default()).await, Err(AddressError::NotJoined)));
    }
}

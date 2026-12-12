//! Fetching credentials from umpio-vault and placing them on requests. The gate keeps only
//! short-lived values in memory; root secrets stay in the vault. Its own copies of a value
//! (and of the forms it is placed in) are wiped as they go; the request's headers and URI
//! hold theirs in hyper's buffers.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::Utc;
use http::{HeaderName, HeaderValue, request::Parts};
use http_body_util::BodyExt;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::api::AgentMessage;
use shared::creds::{
    AgentRequest, CredentialError, CredentialRequest, CredentialValue, Injection, Placement,
    VAULT_AGENT_PATH, VAULT_CREDENTIAL_PATH,
};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::body::{Body, full};
use crate::state::lock;

/// How long a static value is reused before re-asking the vault (so revocation and
/// `umpio vault lock` take effect quickly).
const STATIC_TTL: Duration = Duration::from_secs(120);
/// Refresh expiring values this long before they expire.
const EXPIRY_MARGIN: chrono::TimeDelta = chrono::TimeDelta::seconds(120);

struct Cached {
    value: CredentialValue,
    fetched: Instant,
}

/// A fetch of one binding's value under way, which every request that misses meanwhile waits
/// on instead of asking the vault again.
type Flight = Arc<tokio::sync::OnceCell<Result<Zeroizing<String>, CredentialError>>>;

/// Connections to the vault kept between calls. On Apple each holds one of the few links the
/// host keeps open to the gate (`uplink.rs`).
const KEPT: usize = 2;

pub struct VaultClient {
    socket: PathBuf,
    token: Zeroizing<String>,
    cache: Mutex<HashMap<String, Cached>>,
    /// Bumped by every flush: a fetch that started before one isn't cached after it, so a
    /// changed credential can't come back from a request that was in flight.
    generation: AtomicU64,
    /// By binding; a flush drops them, so a request after it asks anew.
    fetching: Mutex<HashMap<String, Flight>>,
    kept: Mutex<Vec<SendRequest<Body>>>,
}

impl VaultClient {
    pub fn new(socket: PathBuf, token: String) -> Self {
        VaultClient {
            socket,
            token: Zeroizing::new(token),
            cache: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            fetching: Mutex::new(HashMap::new()),
            kept: Mutex::new(Vec::new()),
        }
    }

    pub fn flush(&self) {
        let mut cache = lock(&self.cache);
        self.generation.fetch_add(1, Ordering::SeqCst);
        cache.clear();
        lock(&self.fetching).clear();
    }

    pub async fn get(&self, binding: &str) -> Result<Zeroizing<String>, CredentialError> {
        {
            let cache = lock(&self.cache);
            if let Some(c) = cache.get(binding) {
                let fresh = match c.value.expires_at {
                    Some(exp) => exp - Utc::now() > EXPIRY_MARGIN,
                    None => c.fetched.elapsed() < STATIC_TTL,
                };
                if fresh {
                    return Ok(Zeroizing::new(c.value.value.clone()));
                }
            }
        }
        let flight = lock(&self.fetching)
            .entry(binding.to_string())
            .or_default()
            .clone();
        // A request that gives up hands the fetch to one still waiting.
        let got = flight.get_or_init(|| self.fetch(binding)).await.clone();
        let mut fetching = lock(&self.fetching);
        if fetching
            .get(binding)
            .is_some_and(|f| Arc::ptr_eq(f, &flight))
        {
            fetching.remove(binding);
        }
        got
    }

    async fn fetch(&self, binding: &str) -> Result<Zeroizing<String>, CredentialError> {
        let started = self.generation.load(Ordering::SeqCst);
        let request = CredentialRequest {
            binding: binding.to_string(),
        };
        let value: CredentialValue = self.call(VAULT_CREDENTIAL_PATH, &request).await?;
        let secret = Zeroizing::new(value.value.clone());
        let mut cache = lock(&self.cache);
        if self.generation.load(Ordering::SeqCst) == started {
            cache.insert(
                binding.to_string(),
                Cached {
                    value,
                    fetched: Instant::now(),
                },
            );
        }
        Ok(secret)
    }

    /// Pass one ssh-agent message to the vault, which holds the env's key under `binding`.
    pub async fn agent(
        &self,
        binding: &str,
        message: AgentMessage,
    ) -> Result<AgentMessage, CredentialError> {
        let request = AgentRequest {
            binding: binding.to_string(),
            message,
        };
        self.call(VAULT_AGENT_PATH, &request).await
    }

    /// POST `req` to the vault's `path` as this env; its answer, or why there is none. A kept
    /// connection the vault has closed since fails before any answer, and the call goes again
    /// on another.
    async fn call<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
    ) -> Result<Resp, CredentialError> {
        let failed = CredentialError::Failed;
        let body = serde_json::to_vec(req).unwrap_or_default();
        let mut auth = HeaderValue::from_str(&joined(&["Bearer ", &self.token]))
            .map_err(|_| failed("the vault token is not a valid header value".into()))?;
        auth.set_sensitive(true);
        let mut tries = 0;
        let resp = loop {
            let kept = (tries < KEPT).then(|| self.take_kept()).flatten();
            tries += 1;
            let reused = kept.is_some();
            let mut sender = match kept {
                Some(s) => s,
                None => self.connect().await?,
            };
            let req = http::Request::post(path)
                .header(http::header::HOST, "vault")
                .header(http::header::AUTHORIZATION, auth.clone())
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(full(body.clone()))
                .map_err(|e| failed(e.to_string()))?;
            // A kept connection takes a request only once hyper has finished the last answer
            // on it, which may not have happened yet.
            let sent = async {
                if reused {
                    sender.ready().await?;
                }
                sender.send_request(req).await
            };
            match tokio::time::timeout(Duration::from_secs(20), sent).await {
                Err(_) => return Err(failed("vault request timed out".into())),
                Ok(Err(_)) if reused => {}
                Ok(Err(e)) => return Err(failed(format!("no answer from the vault: {e}"))),
                Ok(Ok(resp)) => break (resp, sender),
            }
        };
        let (resp, sender) = resp;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| failed(e.to_string()))?
            .to_bytes();
        // Read to its end, the connection carries the next call.
        self.keep(sender);
        if status != 200 {
            return Err(CredentialError::from_status(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| failed(format!("bad vault response: {e}")))
    }

    /// A new connection to the vault's socket for this env.
    async fn connect(&self) -> Result<SendRequest<Body>, CredentialError> {
        let failed = CredentialError::Failed;
        let stream =
            tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&self.socket))
                .await
                .map_err(|_| failed("vault connect timed out".into()))?
                .map_err(|e| match e.kind() {
                    // The vault serves the env's socket once it is bound: it restarted since.
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                        CredentialError::NotBound
                    }
                    _ => failed(format!("vault unreachable: {e}")),
                })?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| failed(e.to_string()))?;
        tokio::spawn(conn);
        Ok(sender)
    }

    /// The newest kept connection still open.
    fn take_kept(&self) -> Option<SendRequest<Body>> {
        let mut kept = lock(&self.kept);
        while let Some(s) = kept.pop() {
            if !s.is_closed() {
                return Some(s);
            }
        }
        None
    }

    fn keep(&self, sender: SendRequest<Body>) {
        let mut kept = lock(&self.kept);
        if !sender.is_closed() && kept.len() < KEPT {
            kept.push(sender);
        }
    }
}

/// Place `secret` on the request as the injection says. Returns the forms it can come back
/// in (the secret, and the value as placed), which the response must not carry
/// ([`crate::handler`] screens it).
pub fn apply(
    parts: &mut Parts,
    inj: &Injection,
    secret: &str,
) -> Result<Vec<Zeroizing<String>>, String> {
    let mut placed = vec![joined(&[secret])];
    match &inj.place {
        Placement::Header { name, format } => {
            let name = HeaderName::try_from(name.as_str()).map_err(|e| e.to_string())?;
            let mut pieces = Vec::new();
            for (i, piece) in format.split("{secret}").enumerate() {
                if i > 0 {
                    pieces.push(secret);
                }
                pieces.push(piece);
            }
            let formatted = joined(&pieces);
            let mut value = HeaderValue::from_str(&formatted)
                .map_err(|_| "credential is not a valid header value".to_string())?;
            value.set_sensitive(true);
            parts.headers.insert(name, value);
            placed.push(formatted);
        }
        Placement::Basic { username } => {
            let pair = joined(&[username, ":", secret]);
            let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*pair));
            let mut value = HeaderValue::from_str(&joined(&["Basic ", &encoded]))
                .map_err(|_| "credential is not a valid header value".to_string())?;
            value.set_sensitive(true);
            parts.headers.insert(http::header::AUTHORIZATION, value);
            placed.push(encoded);
        }
        Placement::Query { param } => {
            let path = parts.uri.path().to_string();
            let query = parts.uri.query().unwrap_or("");
            // The client's own, in any spelling the server reads as `param`, goes first.
            let kept = shared::creds::strip_query(query, &[param.as_str()])
                .unwrap_or_else(|| query.to_string());
            let encoded = urlencode(secret);
            let uri = if kept.is_empty() {
                joined(&[&path, "?", param, "=", &encoded])
            } else {
                joined(&[&path, "?", &kept, "&", param, "=", &encoded])
            };
            placed.push(encoded);
            parts.uri = uri
                .parse()
                .map_err(|e: http::uri::InvalidUri| e.to_string())?;
        }
    }
    Ok(placed)
}

/// `pieces` end to end, in a buffer sized for them: one that grew would leave its earlier
/// copies unwiped.
fn joined(pieces: &[&str]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(pieces.iter().map(|p| p.len()).sum()));
    pieces.iter().for_each(|p| s.push_str(p));
    s
}

fn urlencode(s: &str) -> Zeroizing<String> {
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
    let len = s.bytes().map(|b| if unreserved(b) { 1 } else { 3 }).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    for b in s.bytes() {
        if unreserved(b) {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 15)] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(uri: &str) -> Parts {
        http::Request::get(uri).body(()).unwrap().into_parts().0
    }

    #[test]
    fn header_basic_and_query_placements() {
        let mut p = parts("/v1/messages");
        let inj = Injection {
            binding: "a".into(),
            host: "api.anthropic.com".into(),
            port: None,
            paths: vec![],
            methods: Vec::new(),
            ignore_case: false,
            place: Placement::Header {
                name: "x-api-key".into(),
                format: "{secret}".into(),
            },
        };
        apply(&mut p, &inj, "sk-real").unwrap();
        assert_eq!(p.headers["x-api-key"], "sk-real");

        let mut p = parts("/o/r.git/info/refs?service=git-receive-pack");
        let inj = Injection {
            binding: "g".into(),
            host: "github.com".into(),
            port: None,
            paths: vec![],
            methods: Vec::new(),
            ignore_case: false,
            place: Placement::Basic {
                username: "x-access-token".into(),
            },
        };
        apply(&mut p, &inj, "ghs_x").unwrap();
        assert!(
            p.headers["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );

        let mut p = parts("/v1beta/models?key=PLACEHOLDER&alt=sse");
        let inj = Injection {
            binding: "gem".into(),
            host: "generativelanguage.googleapis.com".into(),
            port: None,
            paths: vec![],
            methods: Vec::new(),
            ignore_case: false,
            place: Placement::Query {
                param: "key".into(),
            },
        };
        apply(&mut p, &inj, "AIza real").unwrap();
        assert_eq!(p.uri.query(), Some("alt=sse&key=AIza%20real"));
        // The client's own key, in spellings the server reads as `key`, never goes with it.
        let mut p = parts("/v1beta/models?KEY=a&k%65y=b&alt=sse");
        apply(&mut p, &inj, "real").unwrap();
        assert_eq!(p.uri.query(), Some("alt=sse&key=real"));
        let mut p = parts("/v1beta/models");
        apply(&mut p, &inj, "real").unwrap();
        assert_eq!(p.uri.query(), Some("key=real"));
    }

    #[test]
    fn each_form_of_a_credential_is_built_in_a_buffer_its_size() {
        let placements = [
            Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}, {secret}".into(),
            },
            Placement::Basic {
                username: "dev".into(),
            },
            Placement::Query {
                param: "key".into(),
            },
        ];
        for place in placements {
            let inj = Injection {
                binding: "b".into(),
                host: "h".into(),
                port: None,
                paths: vec![],
                methods: Vec::new(),
                ignore_case: false,
                place,
            };
            let forms = apply(&mut parts("/p?a=1"), &inj, "s3cr+t/tok=en é").unwrap();
            for form in forms {
                // One that grew moved, leaving its earlier copy unwiped.
                assert_eq!(form.capacity(), form.len(), "{}", *form);
            }
        }
    }

    /// A vault answering value `v<n>` to the nth request, the first held until `release` is
    /// notified; how many requests it has had.
    fn slow_vault(
        sock: &std::path::Path,
        release: std::sync::Arc<tokio::sync::Notify>,
    ) -> std::sync::Arc<AtomicU64> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        let asked = std::sync::Arc::new(AtomicU64::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let (count, release) = (count.clone(), release.clone());
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.ends_with(b"}") {
                        let n = s.read(&mut buf).await.unwrap();
                        assert!(n > 0, "the request ended early");
                        req.extend_from_slice(&buf[..n]);
                    }
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        release.notified().await;
                    }
                    let body = format!(r#"{{"value":"v{n}"}}"#);
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    s.write_all(answer.as_bytes()).await.unwrap();
                });
            }
        });
        asked
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_credential_fetched_across_a_flush_is_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vault.sock");
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let asked = slow_vault(&sock, release.clone());
        let client = std::sync::Arc::new(VaultClient::new(sock, "t".into()));
        let c = client.clone();
        let first = tokio::spawn(async move { c.get("b").await });
        let start = Instant::now();
        while asked.load(Ordering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(10), "never asked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        client.flush();
        release.notify_one();
        assert_eq!(first.await.unwrap().unwrap().as_str(), "v1");
        assert_eq!(client.get("b").await.unwrap().as_str(), "v2");
        assert_eq!(client.get("b").await.unwrap().as_str(), "v2", "cached");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    /// A vault that keeps connections open, answering value `v<n>` to the nth request, the
    /// first held until `release` is notified; how many requests and connections it has had.
    fn kept_alive_vault(
        sock: &std::path::Path,
        release: Arc<tokio::sync::Notify>,
    ) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        let (asked, conns) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (count, opened) = (asked.clone(), conns.clone());
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                opened.fetch_add(1, Ordering::SeqCst);
                let (count, release) = (count.clone(), release.clone());
                let svc = hyper::service::service_fn(move |req: http::Request<_>| {
                    let (count, release) = (count.clone(), release.clone());
                    async move {
                        let _ = BodyExt::collect(req.into_body()).await;
                        let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                        if n == 1 {
                            release.notified().await;
                        }
                        let body = bytes::Bytes::from(format!(r#"{{"value":"v{n}"}}"#));
                        Ok::<_, std::convert::Infallible>(http::Response::new(
                            http_body_util::Full::new(body),
                        ))
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc),
                );
            }
        });
        (asked, conns)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn misses_for_one_binding_at_once_ask_the_vault_once() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vault.sock");
        let release = Arc::new(tokio::sync::Notify::new());
        let (asked, _) = kept_alive_vault(&sock, release.clone());
        let client = Arc::new(VaultClient::new(sock, "t".into()));
        let gets: Vec<_> = (0..8)
            .map(|_| {
                let c = client.clone();
                tokio::spawn(async move { c.get("b").await })
            })
            .collect();
        let start = Instant::now();
        while asked.load(Ordering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(10), "never asked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Time for the others to miss too.
        tokio::time::sleep(Duration::from_millis(200)).await;
        release.notify_one();
        for g in gets {
            assert_eq!(g.await.unwrap().unwrap().as_str(), "v1");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn calls_go_on_a_kept_connection() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vault.sock");
        let release = Arc::new(tokio::sync::Notify::new());
        release.notify_one();
        let (asked, conns) = kept_alive_vault(&sock, release);
        let client = VaultClient::new(sock, "t".into());
        assert_eq!(client.get("a").await.unwrap().as_str(), "v1");
        assert_eq!(client.get("b").await.unwrap().as_str(), "v2");
        client.flush();
        assert_eq!(client.get("a").await.unwrap().as_str(), "v3");
        // Back to back, each call finds the connection the last one left.
        for n in 4..=200 {
            client.flush();
            assert_eq!(client.get("a").await.unwrap().as_str(), format!("v{n}"));
        }
        let counts = (asked.load(Ordering::SeqCst), conns.load(Ordering::SeqCst));
        assert_eq!(counts, (200, 1));
    }

    #[test]
    fn strips_token_parameters_in_any_spelling() {
        use shared::creds::strip_query;
        let names = ["access_token", "key"];
        assert_eq!(
            strip_query("a=1&ACCESS_TOKEN=x&access%5Ftoken=y&b=2&k%65y=z", &names).as_deref(),
            Some("a=1&b=2")
        );
        assert_eq!(strip_query("access_token=x", &names).as_deref(), Some(""));
        assert_eq!(strip_query("a=1&keys=2", &names), None);
    }
}

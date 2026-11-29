//! Fetching credentials from luoto-vault and placing them on requests. The gate keeps only
//! short-lived values in memory; root secrets stay in the vault.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::Utc;
use http::{HeaderName, HeaderValue, request::Parts};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use luoto_shared::api::AgentMessage;
use luoto_shared::creds::{
    AgentRequest, CredentialError, CredentialRequest, CredentialValue, Injection, Placement,
    VAULT_AGENT_PATH, VAULT_CREDENTIAL_PATH,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::UnixStream;

use crate::body::full;
use crate::state::lock;

/// How long a static value is reused before re-asking the vault (so revocation and
/// `luoto vault lock` take effect quickly).
const STATIC_TTL: Duration = Duration::from_secs(120);
/// Refresh expiring values this long before they expire.
const EXPIRY_MARGIN: chrono::TimeDelta = chrono::TimeDelta::seconds(120);

struct Cached {
    value: CredentialValue,
    fetched: Instant,
}

pub struct VaultClient {
    socket: PathBuf,
    token: String,
    cache: Mutex<HashMap<String, Cached>>,
    /// Bumped by every flush: a fetch that started before one isn't cached after it, so a
    /// changed credential can't come back from a request that was in flight.
    generation: AtomicU64,
}

impl VaultClient {
    pub fn new(socket: PathBuf, token: String) -> Self {
        VaultClient {
            socket,
            token,
            cache: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    pub fn flush(&self) {
        let mut cache = lock(&self.cache);
        self.generation.fetch_add(1, Ordering::SeqCst);
        cache.clear();
    }

    pub async fn get(&self, binding: &str) -> Result<String, CredentialError> {
        {
            let cache = lock(&self.cache);
            if let Some(c) = cache.get(binding) {
                let fresh = match c.value.expires_at {
                    Some(exp) => exp - Utc::now() > EXPIRY_MARGIN,
                    None => c.fetched.elapsed() < STATIC_TTL,
                };
                if fresh {
                    return Ok(c.value.value.clone());
                }
            }
        }
        let started = self.generation.load(Ordering::SeqCst);
        let request = CredentialRequest {
            binding: binding.to_string(),
        };
        let value: CredentialValue = self.call(VAULT_CREDENTIAL_PATH, &request).await?;
        let secret = value.value.clone();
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

    /// POST `req` to the vault's `path` as this env; its answer, or why there is none.
    async fn call<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
    ) -> Result<Resp, CredentialError> {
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
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| failed(e.to_string()))?;
        tokio::spawn(conn);
        let body = serde_json::to_vec(req).unwrap_or_default();
        let req = http::Request::post(path)
            .header(http::header::HOST, "vault")
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {}", self.token),
            )
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(full(body))
            .map_err(|e| failed(e.to_string()))?;
        let resp = tokio::time::timeout(Duration::from_secs(20), sender.send_request(req))
            .await
            .map_err(|_| failed("vault request timed out".into()))?
            .map_err(|e| failed(format!("no answer from the vault: {e}")))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| failed(e.to_string()))?
            .to_bytes();
        if status != 200 {
            return Err(CredentialError::from_status(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| failed(format!("bad vault response: {e}")))
    }
}

/// Place `secret` on the request as the injection says. Returns the forms it can come back
/// in (the secret, and the value as placed), which the response must not carry
/// ([`crate::handler`] screens it).
pub fn apply(parts: &mut Parts, inj: &Injection, secret: &str) -> Result<Vec<String>, String> {
    let mut placed = vec![secret.to_string()];
    match &inj.place {
        Placement::Header { name, format } => {
            let name = HeaderName::try_from(name.as_str()).map_err(|e| e.to_string())?;
            let formatted = format.replace("{secret}", secret);
            let mut value = HeaderValue::from_str(&formatted)
                .map_err(|_| "credential is not a valid header value".to_string())?;
            value.set_sensitive(true);
            parts.headers.insert(name, value);
            placed.push(formatted);
        }
        Placement::Basic { username } => {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{secret}"));
            let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
                .map_err(|_| "credential is not a valid header value".to_string())?;
            value.set_sensitive(true);
            parts.headers.insert(http::header::AUTHORIZATION, value);
            placed.push(encoded);
        }
        Placement::Query { param } => {
            let path = parts.uri.path().to_string();
            let query = parts.uri.query().unwrap_or("");
            // The client's own, in any spelling the server reads as `param`, goes first.
            let kept = luoto_shared::creds::strip_query(query, &[param.as_str()])
                .unwrap_or_else(|| query.to_string());
            let ours = format!("{param}={}", urlencode(secret));
            let query = if kept.is_empty() {
                ours
            } else {
                format!("{kept}&{ours}")
            };
            placed.push(urlencode(secret));
            parts.uri = format!("{path}?{query}")
                .parse()
                .map_err(|e: http::uri::InvalidUri| e.to_string())?;
        }
    }
    Ok(placed)
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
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
        assert_eq!(first.await.unwrap().unwrap(), "v1");
        assert_eq!(client.get("b").await.unwrap(), "v2");
        assert_eq!(client.get("b").await.unwrap(), "v2", "cached");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn strips_token_parameters_in_any_spelling() {
        use luoto_shared::creds::strip_query;
        let names = ["access_token", "key"];
        assert_eq!(
            strip_query("a=1&ACCESS_TOKEN=x&access%5Ftoken=y&b=2&k%65y=z", &names).as_deref(),
            Some("a=1&b=2")
        );
        assert_eq!(strip_query("access_token=x", &names).as_deref(), Some(""));
        assert_eq!(strip_query("a=1&keys=2", &names), None);
    }
}

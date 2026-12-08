//! `umpio ui`: the local web UI. One process, bound to 127.0.0.1, serving the embedded SPA
//! and a JSON API over the same core functions as the CLI.
//!
//! The UI can grant network access and open a shell in an env, so it is guarded like a
//! credential: a per-run random token (delivered in the URL fragment, never sent in a request
//! line) on every API call, a Host check against DNS rebinding, an Origin check on writes and
//! on a terminal's WebSocket, and a strict CSP.

mod api;
mod cache;
mod live;

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;
use shared::events::Event;
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::history;
use crate::paths::Paths;

#[derive(RustEmbed)]
#[folder = "../frontend/dist"]
#[allow_missing = true]
struct Spa;

#[derive(Clone)]
pub struct Ui {
    token: Arc<String>,
    port: u16,
    /// The event store the watcher writes.
    pub store: history::Store,
    /// Each event as it is stored, for `/api/stream`.
    pub events: broadcast::Sender<Event>,
    pub cache: Arc<cache::Cache>,
    pub terminals: crate::terminal::Terminals,
}

pub fn serve(port: u16, open_browser: bool) -> Result<ExitCode> {
    // What the UI starts (an `up`) must not wait on this terminal.
    crate::prompt::never_ask();
    crate::progress::off();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let done = rt.block_on(run(port, open_browser));
    // A call into the runtime still under way (an `up`) isn't waited for.
    rt.shutdown_background();
    done?;
    Ok(ExitCode::SUCCESS)
}

/// Ctrl-C, or SIGTERM where there is one.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn run(port: u16, open_browser: bool) -> Result<()> {
    let paths = Paths::get()?;
    let store = history::Store::open(&paths.events_db())?;
    let cache = Arc::new(cache::Cache::default());
    let (events, _) = broadcast::channel(1024);
    live::spawn(store.clone(), cache.clone(), events.clone(), paths);
    let ui = Ui {
        token: Arc::new(hex::encode(rand::random::<[u8; 24]>())),
        port,
        store,
        events,
        cache,
        terminals: crate::terminal::Terminals::new(Paths::get()?),
    };
    if Spa::get("index.html").is_none() {
        crate::progress::note(
            "the UI bundle is not built into this binary (`just ui-build`); the API still works",
        );
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("bind 127.0.0.1:{port} (is `umpio ui` already running?)"))?;
    let url = format!("http://127.0.0.1:{port}/#token={}", ui.token);
    println!(
        "umpio ui: {url}\n(the token in the link is required; keep it to yourself — Ctrl-C to stop)"
    );
    if open_browser {
        let _ = open::that_detached(&url);
    }
    let terminals = ui.terminals.clone();
    tokio::select! {
        served = axum::serve(listener, app(ui)) => served?,
        // Each terminal's attach ends in its env; the shells live on for the next UI.
        () = stopped() => terminals.detach_all(std::time::Duration::from_secs(2)).await,
    }
    Ok(())
}

fn app(ui: Ui) -> Router {
    Router::new()
        .nest("/api", api::routes())
        .fallback(spa)
        .layer(middleware::from_fn_with_state(ui.clone(), guard))
        .layer(csp_layer())
        .with_state(ui)
}

/// A terminal's WebSocket: a GET upgrading `/api/envs/{name}/terminals/{id}`.
fn terminal_upgrade(req: &Request) -> bool {
    let path: Vec<&str> = req.uri().path().split('/').collect();
    req.method() == Method::GET
        && matches!(path[..], ["", "api", "envs", env, "terminals", id] if !env.is_empty() && !id.is_empty())
        && req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// The token a browser's WebSocket carries: it can't set `Authorization`, so it offers the
/// protocol `bearer.<token>` beside `umpio`, which is the one the server answers.
fn protocol_token(req: &Request) -> &str {
    req.headers()
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .find_map(|p| p.trim().strip_prefix("bearer."))
        .unwrap_or("")
}

/// Host check on everything, bearer token on /api, same-origin on writes and on a terminal's
/// WebSocket.
async fn guard(State(ui): State<Ui>, req: Request, next: Next) -> Response {
    let allowed_hosts = [
        format!("127.0.0.1:{}", ui.port),
        format!("localhost:{}", ui.port),
    ];
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !allowed_hosts.iter().any(|h| h == host) {
        return (StatusCode::MISDIRECTED_REQUEST, "unexpected Host").into_response();
    }
    if req.uri().path().starts_with("/api") {
        let upgrade = terminal_upgrade(&req);
        let token = if upgrade {
            protocol_token(&req)
        } else {
            req.headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("")
        };
        if !bool::from(token.as_bytes().ct_eq(ui.token.as_bytes())) {
            return (
                StatusCode::UNAUTHORIZED,
                "missing or wrong token — open the link printed by `umpio ui`",
            )
                .into_response();
        }
        // A page anywhere can open a WebSocket here: only the UI's own may, and must say so.
        if upgrade {
            let own = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|o| allowed_hosts.iter().any(|h| o == format!("http://{h}")));
            if !own {
                return (StatusCode::FORBIDDEN, "cross-origin request refused").into_response();
            }
        }
        if req.method() != Method::GET {
            if let Some(origin) = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                && !allowed_hosts
                    .iter()
                    .any(|h| origin == format!("http://{h}"))
            {
                return (StatusCode::FORBIDDEN, "cross-origin request refused").into_response();
            }
            let json = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/json"));
            if !json && req.method() != Method::DELETE {
                return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON only").into_response();
            }
        }
    }
    next.run(req).await
}

async fn spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if !path.is_empty()
        && let Some(f) = Spa::get(path)
    {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return (
            [(header::CONTENT_TYPE, mime.as_ref().to_string())],
            f.data.into_owned(),
        )
            .into_response();
    }
    match Spa::get("index.html") {
        Some(f) => (
            page_status(path),
            [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string())],
            f.data.into_owned(),
        )
            .into_response(),
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from(
                "UI bundle not built; run `just ui-build` and rebuild umpio",
            ))
            .unwrap_or_default(),
    }
}

/// The page's one route is `/`: any other address (`path` without its leading `/`) gets the
/// page as a 404, which shows it.
fn page_status(path: &str) -> StatusCode {
    if path.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

/// Same-origin CSP with a hash for each inline script in the served shell (SvelteKit boots
/// from an inline script whose content changes per build).
fn csp_layer() -> SetResponseHeaderLayer<HeaderValue> {
    let hashes: String = Spa::get("index.html")
        .map(|f| inline_scripts(&String::from_utf8_lossy(&f.data)))
        .unwrap_or_default()
        .iter()
        .map(|body| format!(" '{}'", sha256_b64(body)))
        .collect();
    let csp = format!(
        "default-src 'self'; script-src 'self'{hashes}; style-src 'self' 'unsafe-inline'; \
         font-src 'self' data:; img-src 'self' data:; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"
    );
    SetResponseHeaderLayer::if_not_present(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp)
            .unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'")),
    )
}

fn inline_scripts(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut cursor = 0;
    while let Some(found) = lower[cursor..].find("<script") {
        let open = cursor + found;
        let Some(rel) = lower[open..].find('>') else {
            break;
        };
        let body_start = open + rel + 1;
        let Some(rel_end) = lower[body_start..].find("</script") else {
            break;
        };
        let body_end = body_start + rel_end;
        if !lower[open..body_start].contains(" src=") {
            out.push(html[body_start..body_end].to_string());
        }
        cursor = body_end;
    }
    out
}

fn sha256_b64(s: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(s.as_bytes()))
    )
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::{HeaderMap, HeaderName};
    use tower::ServiceExt;

    use super::*;

    const PORT: u16 = 7878;
    const HOST: &str = "127.0.0.1:7878";
    const ORIGIN: &str = "http://127.0.0.1:7878";
    const BEARER: &str = "Bearer 0123456789abcdef";
    /// A write route that answers 400 before its handler runs: the request id isn't a number.
    /// Passing the guard, a write here touches nothing.
    const WRITE: &str = "/api/envs/e/requests/x/approve";

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn csp(&self) -> &str {
            self.headers
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
        }
    }

    fn test_ui(dir: &tempfile::TempDir) -> Ui {
        Ui {
            token: Arc::new(BEARER.trim_start_matches("Bearer ").into()),
            port: PORT,
            store: history::Store::open(&dir.path().join("events.db")).unwrap(),
            events: broadcast::channel(1).0,
            cache: Arc::default(),
            terminals: crate::terminal::Terminals::new(Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            }),
        }
    }

    async fn respond(method: Method, path: &str, headers: &[(HeaderName, &str)]) -> Response {
        let dir = tempfile::tempdir().unwrap();
        let ui = test_ui(&dir);
        let mut req = axum::http::Request::builder().method(method).uri(path);
        for (name, value) in headers {
            req = req.header(name, *value);
        }
        app(ui)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn send(method: Method, path: &str, headers: &[(HeaderName, &str)]) -> Reply {
        let resp = respond(method, path, headers).await;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        Reply {
            status,
            headers,
            body: body.to_vec(),
        }
    }

    async fn get(path: &str, headers: &[(HeaderName, &str)]) -> Reply {
        send(Method::GET, path, headers).await
    }

    /// A JSON write with the token and `origin`.
    async fn write_from(origin: Option<&str>) -> Reply {
        let mut headers = vec![
            (header::HOST, HOST),
            (header::AUTHORIZATION, BEARER),
            (header::CONTENT_TYPE, "application/json"),
        ];
        headers.extend(origin.map(|o| (header::ORIGIN, o)));
        send(Method::POST, WRITE, &headers).await
    }

    #[tokio::test]
    async fn another_host_is_refused_on_every_route() {
        // A DNS-rebound page reaches the port under its own name.
        for host in [
            "evil.example:7878",
            "127.0.0.1:7879",
            "127.0.0.1",
            "localhost",
        ] {
            for path in ["/", "/index.html", "/api/meta"] {
                let r = get(
                    path,
                    &[(header::HOST, host), (header::AUTHORIZATION, BEARER)],
                )
                .await;
                assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST, "{host}{path}");
            }
        }
        let r = get("/api/meta", &[(header::AUTHORIZATION, BEARER)]).await;
        assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST, "no Host");
        for host in [HOST, "localhost:7878"] {
            let r = get(
                "/api/meta",
                &[(header::HOST, host), (header::AUTHORIZATION, BEARER)],
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{host}");
        }
    }

    #[tokio::test]
    async fn api_reads_need_the_token_and_no_origin() {
        let token = BEARER.trim_start_matches("Bearer ");
        let wrong = [
            None,
            Some("Bearer 0123456789abcdee"),
            Some("Bearer "),
            Some(token),
            Some("Basic MDEyMzQ1Njc4OWFiY2RlZg=="),
        ];
        for auth in wrong {
            let mut headers = vec![(header::HOST, HOST)];
            headers.extend(auth.map(|a| (header::AUTHORIZATION, a)));
            let r = get("/api/meta", &headers).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
        let r = get(
            "/api/meta",
            &[(header::HOST, HOST), (header::AUTHORIZATION, BEARER)],
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        let meta: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert!(meta["presets"].is_array(), "{meta}");
        // The page itself is public: the token reaches it in the URL fragment.
        let r = get("/", &[(header::HOST, HOST)]).await;
        assert_ne!(r.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_api_path_with_no_route_is_a_json_404_not_the_page() {
        let r = get(
            "/api/nowhere",
            &[(header::HOST, HOST), (header::AUTHORIZATION, BEARER)],
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["error"], "no such API route");
    }

    #[tokio::test]
    async fn writes_are_refused_from_another_origin() {
        for origin in [
            "http://evil.example",
            "null",
            "http://127.0.0.1:7879",
            "https://127.0.0.1:7878",
            "http://127.0.0.1:7878.evil.example",
            "http://localhost",
        ] {
            let r = write_from(Some(origin)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin}");
        }
        // The page's own origin, under either name, and clients that send none (curl).
        for origin in [Some(ORIGIN), Some("http://localhost:7878"), None] {
            let r = write_from(origin).await;
            assert_eq!(
                r.status,
                StatusCode::BAD_REQUEST,
                "{origin:?} reaches the route"
            );
        }
    }

    #[tokio::test]
    async fn every_write_route_and_the_event_stream_need_the_token() {
        let token = BEARER.trim_start_matches("Bearer ");
        // The stream too: a token in its URL would land in logs and history.
        let in_query = format!("/api/stream?token={token}");
        for (method, path) in [
            (Method::POST, WRITE),
            (Method::DELETE, "/api/envs/e/rules/x"),
            (Method::PUT, "/api/envs/e/rules/x"),
            (Method::GET, "/api/stream"),
            (Method::GET, in_query.as_str()),
        ] {
            for auth in [None, Some("Bearer 0123456789abcdee")] {
                let mut headers = vec![
                    (header::HOST, HOST),
                    (header::ORIGIN, ORIGIN),
                    (header::CONTENT_TYPE, "application/json"),
                ];
                headers.extend(auth.map(|a| (header::AUTHORIZATION, a)));
                // The status alone: a stream let through never ends.
                let status = respond(method.clone(), path, &headers).await.status();
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path} {auth:?}");
            }
        }
    }

    #[tokio::test]
    async fn deletes_and_replaces_are_refused_from_another_origin() {
        // A DELETE the router refuses itself and a PUT without a body: passing the guard,
        // neither reaches a handler.
        for (method, path, passed) in [
            (
                Method::DELETE,
                "/api/envs/e/rules",
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (Method::PUT, "/api/envs/e/rules/x", StatusCode::BAD_REQUEST),
        ] {
            let from = |origin| {
                vec![
                    (header::HOST, HOST),
                    (header::AUTHORIZATION, BEARER),
                    (header::CONTENT_TYPE, "application/json"),
                    (header::ORIGIN, origin),
                ]
            };
            let r = send(method.clone(), path, &from("http://evil.example")).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {path}");
            let r = send(method.clone(), path, &from(ORIGIN)).await;
            assert_eq!(r.status, passed, "{method} {path} reaches the route");
        }
    }

    #[tokio::test]
    async fn writes_a_plain_form_could_send_are_refused() {
        for content_type in [
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
            None,
        ] {
            let mut headers = vec![
                (header::HOST, HOST),
                (header::AUTHORIZATION, BEARER),
                (header::ORIGIN, ORIGIN),
            ];
            headers.extend(content_type.map(|c| (header::CONTENT_TYPE, c)));
            let r = send(Method::POST, WRITE, &headers).await;
            assert_eq!(
                r.status,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?}"
            );
        }
    }

    const TERMINAL: &str = "/api/envs/e/terminals/0123?cols=80&rows=24";

    /// A browser's WebSocket upgrade to `path`, offering `protocols`, from `origin`.
    async fn upgrade(path: &str, protocols: Option<&str>, origin: Option<&str>) -> StatusCode {
        let mut headers = vec![
            (header::HOST, HOST),
            (header::UPGRADE, "websocket"),
            (header::CONNECTION, "upgrade"),
            (header::SEC_WEBSOCKET_VERSION, "13"),
            (header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        headers.extend(protocols.map(|p| (header::SEC_WEBSOCKET_PROTOCOL, p)));
        headers.extend(origin.map(|o| (header::ORIGIN, o)));
        respond(Method::GET, path, &headers).await.status()
    }

    #[tokio::test]
    async fn a_terminals_websocket_carries_its_token_as_a_protocol_from_the_uis_own_origin() {
        let token = BEARER.trim_start_matches("Bearer ");
        let ours = format!("umpio, bearer.{token}");
        // Past the guard, an upgrade without a connection to upgrade stops at the extractor.
        let passed = StatusCode::UPGRADE_REQUIRED;
        assert_eq!(upgrade(TERMINAL, Some(&ours), Some(ORIGIN)).await, passed);
        assert_eq!(
            upgrade(TERMINAL, Some(&ours), Some("http://localhost:7878")).await,
            passed
        );
        for wrong in [
            None,
            Some("umpio".to_string()),
            Some("umpio, bearer.0123456789abcdee".to_string()),
            Some(format!("umpio, {token}")),
        ] {
            let s = upgrade(TERMINAL, wrong.as_deref(), Some(ORIGIN)).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{wrong:?}");
        }
        for origin in [None, Some("http://evil.example"), Some("null")] {
            let s = upgrade(TERMINAL, Some(&ours), origin).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{origin:?}");
        }
        // The protocol is a token only for a terminal's upgrade.
        let r = get(
            "/api/meta",
            &[
                (header::HOST, HOST),
                (header::SEC_WEBSOCKET_PROTOCOL, ours.as_str()),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            upgrade("/api/stream", Some(&ours), Some(ORIGIN)).await,
            StatusCode::UNAUTHORIZED
        );
        // An `Authorization` header doesn't open a terminal's socket.
        let r = get(
            TERMINAL,
            &[
                (header::HOST, HOST),
                (header::AUTHORIZATION, BEARER),
                (header::ORIGIN, ORIGIN),
                (header::UPGRADE, "websocket"),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let s = respond(
            Method::GET,
            TERMINAL,
            &[
                (header::HOST, "evil.example:7878"),
                (header::SEC_WEBSOCKET_PROTOCOL, ours.as_str()),
                (header::ORIGIN, ORIGIN),
                (header::UPGRADE, "websocket"),
            ],
        )
        .await
        .status();
        assert_eq!(s, StatusCode::MISDIRECTED_REQUEST);
    }

    #[tokio::test]
    async fn a_terminals_socket_answers_the_protocol_umpio_and_never_the_token() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let ui = Ui {
            port,
            ..test_ui(&dir)
        };
        let id = ui.terminals.admit("e").unwrap().id;
        tokio::spawn(async move { axum::serve(listener, app(ui)).await });

        let token = BEARER.trim_start_matches("Bearer ");
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req = format!(
            "GET /api/envs/e/terminals/{id}?cols=80&rows=24 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: umpio, bearer.{token}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut byte).await.unwrap(), 1, "{head:?}");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(head.contains("sec-websocket-protocol: umpio\r\n"), "{head}");
        assert!(!head.contains(token), "{head}");
    }

    #[tokio::test]
    async fn every_response_carries_the_csp() {
        let replies = [
            get("/", &[(header::HOST, HOST)]).await,
            get("/", &[(header::HOST, "evil.example")]).await,
            get(
                "/api/meta",
                &[(header::HOST, HOST), (header::AUTHORIZATION, BEARER)],
            )
            .await,
            get("/api/meta", &[(header::HOST, HOST)]).await,
        ];
        for r in &replies {
            let csp = r.csp();
            for directive in [
                "default-src 'self'",
                "connect-src 'self'",
                "frame-ancestors 'none'",
                "object-src 'none'",
                "base-uri 'self'",
                "form-action 'self'",
            ] {
                assert!(csp.contains(directive), "{}: {csp}", r.status);
            }
        }
    }

    /// What the terminal and the egress view show never reaches another server through the
    /// page: its CSP admits no source off this machine, fonts included.
    #[tokio::test]
    async fn the_page_loads_nothing_from_off_this_machine() {
        let csp = get("/", &[(header::HOST, HOST)]).await.csp().to_string();
        for source in csp.split(';').flat_map(str::split_whitespace) {
            assert!(
                !source.contains("://") && !source.contains('*') && !source.starts_with("http"),
                "{source} in {csp}"
            );
        }
    }

    #[tokio::test]
    async fn the_page_and_its_assets_are_served_under_a_csp_that_admits_only_their_scripts() {
        let Some(index) = Spa::get("index.html") else {
            // A build without the UI bundle (CI's Rust jobs) says so.
            assert_eq!(
                get("/", &[(header::HOST, HOST)]).await.status,
                StatusCode::NOT_FOUND
            );
            return;
        };
        let r = get("/", &[(header::HOST, HOST)]).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(r.body, index.data.as_ref());
        let script_src = r
            .csp()
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("script-src "))
            .unwrap()
            .to_string();
        assert!(!script_src.contains("unsafe"), "{script_src}");
        // SvelteKit boots from an inline script: the CSP admits it by its hash.
        let inline = inline_scripts(&String::from_utf8_lossy(&index.data));
        assert!(!inline.is_empty());
        for body in inline {
            assert!(
                script_src.contains(&format!("'{}'", sha256_b64(&body))),
                "{script_src}"
            );
        }

        let asset = Spa::iter().find(|p| p.ends_with(".js")).unwrap();
        let r = get(&format!("/{asset}"), &[(header::HOST, HOST)]).await;
        assert_eq!(r.status, StatusCode::OK, "{asset}");
        assert_eq!(r.headers[header::CONTENT_TYPE], "text/javascript");
        assert_eq!(r.body, Spa::get(&asset).unwrap().data.as_ref());
        assert!(r.csp().contains("default-src 'self'"));
    }

    #[test]
    fn the_page_is_found_only_at_its_root() {
        assert_eq!(page_status(""), StatusCode::OK);
        assert_eq!(page_status("envs/nowhere"), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_address_the_page_lacks_is_the_page_under_a_404() {
        // A build without the UI bundle (CI's Rust jobs) has no page to serve.
        let Some(index) = Spa::get("index.html") else {
            return;
        };
        let r = get("/envs/nowhere", &[(header::HOST, HOST)]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(r.body, index.data.as_ref());
        assert!(r.csp().contains("default-src 'self'"));
        assert_eq!(
            get("/", &[(header::HOST, HOST)]).await.status,
            StatusCode::OK
        );
    }
}

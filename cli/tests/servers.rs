//! Servers end to end, against the container runtime this build's instance uses (`luoto-dev`),
//! with its images built (`just images`): `just e2e`. It runs small HTTP servers on this
//! machine, makes one env there, `e2e-srv-<pid>`, and removes it again.
//!
//! What only a real env shows: the gate reaching this machine as `host.docker.internal` on each
//! server's own port, adding each one's token (in a header, or the query) to its own requests
//! only, opening only its paths, methods and (with `ws`) websockets, an API's endpoints from
//! `shared/apis`, the placeholder variable in the env's shell, no token anywhere in the env,
//! and a removed server closed at once.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LUOTO: &str = env!("CARGO_BIN_EXE_luoto");

/// The variables the servers' tokens are read from (`env:<name>`), named for this run: the
/// vault keeps a ref's value until it is locked, so a name another run used would bring that
/// run's value.
fn tokens() -> [(String, String); 2] {
    let pid = std::process::id();
    [
        (format!("E2E_SRV_A_{pid}"), format!("e2e-token-a-{pid}")),
        (format!("E2E_SRV_B_{pid}"), format!("e2e-token-b-{pid}")),
    ]
}

fn luoto(args: &[&str]) -> Output {
    Command::new(LUOTO)
        .args(args)
        .envs(tokens())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// stdout and stderr of a luoto that must have exited with `code`.
fn said(args: &[&str], code: i32) -> String {
    let out = luoto(args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "luoto {args:?}:\n{text}");
    text
}

/// What `script` prints in `env`, however it exits.
fn peek(env: &str, script: &str) -> String {
    let out = luoto(&["shell", "-e", env, "--", "sh", "-c", script]);
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Poll `check` until it holds, or fail with what it last saw.
fn eventually(what: &str, mut check: impl FnMut() -> Option<String>) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < Duration::from_secs(60) {
        match check() {
            None => return,
            Some(seen) => last = seen,
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{what}: still {last}");
}

/// Removes the env however the test ends.
struct Env(String);

impl Drop for Env {
    fn drop(&mut self) {
        let _ = luoto(&["rm", "-e", &self.0, "--yes"]);
    }
}

/// One request a server got.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn text(&self) -> String {
        format!("{} {} {:?}", self.method, self.target, self.headers)
    }
}

/// A server on this machine that records each request and answers it: a websocket upgrade
/// with RFC 6455's sample handshake and one frame, anything else with `ok <method> <path>`
/// (`/echo…` with its whole target, a token in the query included).
struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn start() -> Server {
        // On Linux the env reaches this machine's address, not its loopback.
        let at = if cfg!(target_os = "linux") {
            "0.0.0.0:0"
        } else {
            "127.0.0.1:0"
        };
        let listener = TcpListener::bind(at).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || answer(conn, &log));
            }
        });
        Server { port, seen }
    }

    fn url(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// How the env calls it.
    fn in_env(&self, path: &str) -> String {
        format!("http://host.docker.internal:{}{path}", self.port)
    }

    fn all(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn got(&self, target: &str) -> Option<Seen> {
        self.all().into_iter().rev().find(|s| s.target == target)
    }
}

fn answer(mut conn: TcpStream, log: &Mutex<Vec<Seen>>) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_string();
    let target = first.next().unwrap_or_default().to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let seen = Seen {
        method: method.clone(),
        target: target.clone(),
        headers,
    };
    let upgrade = seen
        .header("upgrade")
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    let length: usize = seen
        .header("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    log.lock().unwrap().push(seen);
    if upgrade {
        let _ = conn.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02hi",
        );
        return;
    }
    // `/echo` says the whole target back, a query token included; the rest only the path.
    let said = if target.starts_with("/echo") {
        target.clone()
    } else {
        target.split('?').next().unwrap_or_default().to_string()
    };
    let text = format!("ok {method} {said}");
    let _ = conn.write_all(
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{text}",
            text.len()
        )
        .as_bytes(),
    );
}

/// The status code `curl <args>` gets in `env`.
fn code(env: &str, args: &str) -> String {
    peek(
        env,
        &format!("curl -s -m 10 -o /dev/null -w '%{{http_code}}' {args}"),
    )
}

const UPGRADE: &str = "-H 'Connection: Upgrade' -H 'Upgrade: websocket' \
                       -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='";

#[test]
#[ignore = "needs a container runtime and luoto's images; run with `just e2e`"]
fn servers_on_this_machine_get_their_own_token_paths_methods_and_websockets() {
    let [(var_a, token_a), (var_b, token_b)] = tokens();
    let (ref_a, ref_b) = (format!("env:{var_a}"), format!("env:{var_b}"));
    let env = Env(format!("e2e-srv-{}", std::process::id()));
    let e = env.0.as_str();
    let (api, query, plain, speech) = (
        Server::start(),
        Server::start(),
        Server::start(),
        Server::start(),
    );
    said(&["init", "--virtual", "--name", e, "--yes"], 0);
    let added = said(
        &[
            "server",
            "add",
            "-e",
            e,
            &api.url(),
            "--name",
            "api",
            "--path",
            "/v1/**",
            "--token",
            &ref_a,
            "--placeholder-env",
            "API_KEY=placeholder",
        ],
        0,
    );
    assert!(
        added.contains("added by the gate") && added.contains("now"),
        "{added}"
    );
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            &query.url(),
            "--name",
            "query",
            "--param",
            "key",
            "--token",
            &ref_b,
            "--ws",
        ],
        0,
    );
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            &plain.url(),
            "--name",
            "plain",
            "--method",
            "GET",
        ],
        0,
    );
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            &speech.url(),
            "--name",
            "speech",
            "--api",
            "openai",
        ],
        0,
    );

    // A header token, over the placeholder the client sent, on its paths and every method.
    let body = peek(
        e,
        &format!(
            "curl -s -m 10 -H 'authorization: Bearer placeholder' {}",
            api.in_env("/v1/items")
        ),
    );
    assert_eq!(body, "ok GET /v1/items");
    let got = api.got("/v1/items").expect("the server got it");
    assert_eq!(
        got.header("authorization"),
        Some(format!("Bearer {token_a}").as_str())
    );
    assert_eq!(
        code(e, &format!("-X PUT {}", api.in_env("/v1/items/1"))),
        "200"
    );
    assert_eq!(code(e, &api.in_env("/admin")), "403");
    assert!(api.got("/admin").is_none(), "refused at the gate");
    assert_eq!(
        code(e, &format!("{UPGRADE} {}", api.in_env("/v1/ws"))),
        "403"
    );
    assert!(api.got("/v1/ws").is_none(), "no websockets without ws");

    // A query token, websockets too, and nothing of the other server's.
    assert_eq!(code(e, &query.in_env("/stream?x=1")), "200");
    let got = query
        .all()
        .into_iter()
        .find(|s| s.target.starts_with("/stream?"))
        .expect("the server got it");
    assert!(
        got.target.contains(&format!("key={token_b}")),
        "{}",
        got.text()
    );
    assert!(got.target.contains("x=1"), "{}", got.text());
    assert!(got.header("authorization").is_none(), "{}", got.text());
    let ws = peek(
        e,
        &format!(
            "curl -s -m 5 -o /dev/null -w '%{{http_code}}' {UPGRADE} {}",
            query.in_env("/ws")
        ),
    );
    assert!(ws.starts_with("101"), "websocket upgrade: {ws}");
    let upgrade = query
        .all()
        .into_iter()
        .find(|s| s.target.starts_with("/ws?"))
        .expect("the upgrade reached the server");
    assert!(
        upgrade.target.contains(&format!("key={token_b}")),
        "{}",
        upgrade.text()
    );
    // A server that says the token back: it never reaches the env.
    let echoed = peek(e, &format!("curl -s -m 10 '{}'", query.in_env("/echo?x=1")));
    assert!(query.all().iter().any(|s| s.target.starts_with("/echo?")));
    assert!(!echoed.contains(&token_b), "the token came back: {echoed}");

    // A keyless server: its methods only, and no one's token.
    assert_eq!(code(e, &plain.in_env("/anything/at/all")), "200");
    assert_eq!(
        code(e, &format!("-X POST {}", plain.in_env("/anything"))),
        "403"
    );

    // An API from shared/apis: its inference endpoints, speech among them; not another API's,
    // nor what stores data.
    let post = |path: &str| code(e, &format!("-X POST -d '{{}}' {}", speech.in_env(path)));
    assert_eq!(post("/v1/audio/transcriptions"), "200");
    assert_eq!(post("/v1/chat/completions"), "200");
    assert_eq!(post("/v1/messages"), "403");
    assert_eq!(post("/v1/files"), "403");
    // Ollama's native API on the same server: chat, never its model management.
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            &speech.url(),
            "--name",
            "speech",
            "--api",
            "openai",
            "--api",
            "ollama",
        ],
        0,
    );
    assert_eq!(post("/api/chat"), "200");
    assert_eq!(post("/api/pull"), "403");
    assert_eq!(
        code(e, &format!("-X DELETE {}", speech.in_env("/api/delete"))),
        "403"
    );

    // Each token reached its own server only.
    for (server, foreign) in [
        (&api, vec![&token_b]),
        (&query, vec![&token_a]),
        (&plain, vec![&token_a, &token_b]),
        (&speech, vec![&token_a, &token_b]),
    ] {
        for s in server.all() {
            for t in &foreign {
                assert!(!s.text().contains(t.as_str()), "{}", s.text());
            }
        }
    }

    // In the env: the placeholder, never a token.
    assert_eq!(peek(e, "printenv API_KEY"), "placeholder");
    let inside = peek(e, "env; cat /run/luoto/* 2>/dev/null");
    assert!(!inside.contains(&token_a) && !inside.contains(&token_b));

    let st = said(&["status", "-e", e], 0);
    assert!(st.contains("servers") && st.contains(&api.url()), "{st}");

    // Removed: closed at once.
    said(&["server", "rm", "-e", e, "api"], 0);
    eventually("a removed server is closed", || {
        let c = code(e, &api.in_env("/v1/items"));
        (c != "403").then_some(c)
    });
}

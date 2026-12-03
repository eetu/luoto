//! The UI's terminal end to end, against the container runtime this build's instance uses
//! (`luoto-dev`), with its images built (`just images`): `just e2e`. It makes one env there,
//! `e2e-term-<pid>`, and removes it again.
//!
//! What only a real env shows: `sandbox pty` holds a login shell as the dev user past any one
//! socket, a resize reaches it, output past the credit window flows as the client acknowledges
//! it, a socket that comes back gets the same shell and its screen, a second takes it over,
//! the shell outlives a `luoto ui` stopped with Ctrl-C for the next to attach to, and closing
//! it ends it in the env.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use tungstenite::Message;
use tungstenite::client::IntoClientRequest;

const LUOTO: &str = env!("CARGO_BIN_EXE_luoto");

fn luoto(args: &[&str]) -> Output {
    Command::new(LUOTO)
        .args(args)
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

/// Removes the env however the test ends.
struct Env(String);

impl Drop for Env {
    fn drop(&mut self) {
        let _ = luoto(&["rm", "-e", &self.0, "--yes"]);
    }
}

/// A running `luoto ui`, killed when dropped.
struct Ui {
    child: Child,
    port: u16,
    token: String,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ui() -> Ui {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(LUOTO)
        .args(["ui", "--port", &port.to_string(), "--no-open"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // What went wrong in it shows beside the test's own failure.
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let token = loop {
        let line = lines
            .next()
            .expect("luoto ui ended before its link")
            .unwrap();
        if let Some((_, t)) = line.split_once("#token=") {
            break t.trim().to_string();
        }
    };
    // What it prints later is read, so it never waits on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    Ui { child, port, token }
}

impl Ui {
    /// `method path` with this UI's token and origin: the status and body.
    fn send(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let port = self.port;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\
             Authorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            self.token,
            body.len()
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status = raw.split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string());
        (status, body.unwrap_or_default())
    }

    /// A terminal opened in `env`: its id.
    fn open(&self, env: &str) -> String {
        let (code, body) = self.send(
            "POST",
            &format!("/api/envs/{env}/terminals"),
            r#"{"cols":80,"rows":24}"#,
        );
        assert_eq!(code, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Terminal `id` of `env` attached as the page does, at 80 by 24.
    fn attach(&self, env: &str, id: &str) -> tungstenite::WebSocket<TcpStream> {
        let port = self.port;
        let mut req =
            format!("ws://127.0.0.1:{port}/api/envs/{env}/terminals/{id}?cols=80&rows=24")
                .into_client_request()
                .unwrap();
        let h = req.headers_mut();
        h.insert(
            "origin",
            format!("http://127.0.0.1:{port}").parse().unwrap(),
        );
        h.insert(
            "sec-websocket-protocol",
            format!("luoto, bearer.{}", self.token).parse().unwrap(),
        );
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        tungstenite::client(req, stream).unwrap().0
    }

    /// The ids `GET …/terminals` lists for `env`.
    fn listed(&self, env: &str) -> Vec<String> {
        let (code, body) = self.send("GET", &format!("/api/envs/{env}/terminals"), "");
        assert_eq!(code, 200, "{body}");
        serde_json::from_str::<Vec<serde_json::Value>>(&body)
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap().to_string())
            .collect()
    }
}

/// Output (the screen after a reset, then as it comes) until it holds `want`, each piece
/// acknowledged as the page does once it is drawn.
fn read_until(ws: &mut tungstenite::WebSocket<TcpStream>, want: &str) -> String {
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < Duration::from_secs(60) {
        match ws.read().unwrap() {
            Message::Binary(b) => {
                seen.extend_from_slice(&b);
                ws.send(Message::text(format!(r#"{{"ack":{}}}"#, b.len())))
                    .unwrap();
                if String::from_utf8_lossy(&seen).contains(want) {
                    return String::from_utf8_lossy(&seen).into_owned();
                }
            }
            Message::Text(t) if t.as_str() == r#"{"reset":true}"# => {}
            Message::Text(t) => panic!("the terminal ended: {t}"),
            Message::Close(c) => panic!("the terminal closed: {c:?}"),
            _ => {}
        }
    }
    panic!(
        "no {want:?} in a minute of output:\n{}",
        String::from_utf8_lossy(&seen)
    );
}

/// The text message `ws` ends with.
fn told(ws: &mut tungstenite::WebSocket<TcpStream>) -> String {
    loop {
        match ws.read().unwrap() {
            Message::Text(t) if t.as_str() != r#"{"reset":true}"# => return t.to_string(),
            Message::Close(c) => panic!("closed without a word: {c:?}"),
            _ => {}
        }
    }
}

/// `line` typed into the shell, run by `sh` whatever the env's shell is (fish reads no
/// `$((…))`).
fn run(ws: &mut tungstenite::WebSocket<TcpStream>, line: &str) {
    ws.send(Message::binary(format!("sh -c '{line}'\r").into_bytes()))
        .unwrap();
}

/// The sessions `sandbox pty list` reports in `env`.
fn sessions(env: &str) -> Vec<String> {
    said(
        &[
            "shell",
            "-e",
            env,
            "--",
            "/opt/luoto/bin/sandbox",
            "pty",
            "list",
        ],
        0,
    )
    .lines()
    .filter_map(|l| l.split(' ').next())
    .filter(|id| id.len() == 32)
    .map(str::to_string)
    .collect()
}

#[test]
#[ignore = "needs a container runtime and `just images`: `just e2e`"]
fn a_terminal_runs_as_the_dev_user_and_its_shell_outlives_its_sockets_until_closed() {
    let name = format!("e2e-term-{}", std::process::id());
    said(&["init", "--virtual", "--name", &name, "--yes"], 0);
    let _env = Env(name.clone());
    let user = said(&["shell", "-e", &name, "--", "id", "-un"], 0)
        .trim()
        .lines()
        .last()
        .unwrap()
        .to_string();

    // The login shell as the dev user, its size as the page sets it.
    eprintln!("step: first attach");
    let mut ui1 = ui();
    let id = ui1.open(&name);
    let mut ws = ui1.attach(&name, &id);
    ws.send(Message::text(r#"{"resize":[100,30]}"#)).unwrap();
    run(
        &mut ws,
        r#"printf "who:%s size:%s\n" "$(id -un)" "$(stty size)""#,
    );
    read_until(&mut ws, &format!("who:{user} size:30 100"));

    // More output than one window of credit, as the client acknowledges it.
    eprintln!("step: big output");
    run(
        &mut ws,
        "seq 1 300000 | tail -c 7000000; echo done-$((6*7))",
    );
    read_until(&mut ws, "done-42");
    // The shell's pid, in output its typed line, as the terminal echoes it, doesn't hold.
    run(&mut ws, r#"printf "%s-%s\n" shell $PPID"#);
    let mut seen = read_until(&mut ws, "shell-");
    let pid = |s: &str| {
        let digits: String = s
            .rsplit("shell-")
            .next()
            .unwrap_or("")
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        (!digits.is_empty()).then_some(digits)
    };
    while pid(&seen).is_none() {
        seen.push_str(&read_until(&mut ws, "\n"));
    }
    let shell = pid(&seen).unwrap();

    // The socket gone, the shell stays; the next gets its screen, then the same shell.
    eprintln!("step: reattach");
    ws.close(None).unwrap();
    drop(ws);
    assert_eq!(sessions(&name), [id.as_str()]);
    let mut ws = ui1.attach(&name, &id);
    read_until(&mut ws, "done-42");
    run(&mut ws, "echo again-$PPID");
    read_until(&mut ws, &format!("again-{shell}"));

    // A second socket takes it over; the first is told.
    eprintln!("step: takeover");
    let mut other = ui1.attach(&name, &id);
    assert_eq!(told(&mut ws), r#"{"detached":"elsewhere"}"#);
    run(&mut other, "echo here-$PPID");
    read_until(&mut other, &format!("here-{shell}"));

    // `luoto ui` stopped with Ctrl-C lets its sockets go and leaves the shell for the next.
    eprintln!("step: ctrl-c");
    let pid = ui1.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    let start = Instant::now();
    let exited = loop {
        if let Some(status) = ui1.child.try_wait().unwrap() {
            break Some(status);
        }
        if start.elapsed() > Duration::from_secs(5) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        exited.and_then(|s| s.code()),
        Some(0),
        "luoto ui after Ctrl-C: {exited:?}"
    );
    drop(other);
    drop(ui1);
    let ui2 = ui();
    assert_eq!(ui2.listed(&name), [id.as_str()]);
    let mut ws = ui2.attach(&name, &id);
    read_until(&mut ws, &format!("here-{shell}"));

    // Closed, it ends in the env.
    eprintln!("step: close");
    let (code, _) = ui2.send("DELETE", &format!("/api/envs/{name}/terminals/{id}"), "");
    assert_eq!(code, 204);
    assert!(sessions(&name).is_empty());
    assert!(ui2.listed(&name).is_empty());
}

//! The UI's terminal end to end, against the container runtime this build's instance uses
//! (`luoto-dev`), with its images built (`just images`): `just e2e`. It makes one env there,
//! `e2e-term-<pid>`, and removes it again.
//!
//! What only a real env shows: `sandbox pty` holds a login shell as the dev user, a resize
//! reaches it, output past the credit window flows as the client acknowledges it, and no shell
//! outlives its socket, a `luoto ui` stopped with Ctrl-C, or one killed outright (the env hangs
//! up once the pings stop).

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

    /// A terminal in `env`, opened and attached as the page does.
    fn terminal(&self, env: &str) -> tungstenite::WebSocket<TcpStream> {
        let (code, body) = self.send(
            "POST",
            &format!("/api/envs/{env}/terminals"),
            r#"{"cols":80,"rows":24}"#,
        );
        assert_eq!(code, 200, "{body}");
        let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let port = self.port;
        let mut req = format!("ws://127.0.0.1:{port}/api/envs/{env}/terminals/{id}")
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
}

/// Output until it holds `want`, each piece acknowledged as the page does once it is drawn.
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

/// How many `sandbox pty` run in `env`.
fn ptys(env: &str) -> usize {
    let script = r#"for p in /proc/[0-9]*; do tr '\0' ' ' <"$p/cmdline" 2>/dev/null; echo; done | grep -c '^/opt/luoto/bin/sandbox pty' || true"#;
    said(&["shell", "-e", env, "--", "sh", "-c", script], 0)
        .trim()
        .lines()
        .last()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

/// Wait until no `sandbox pty` runs in `env`, at most `within`.
fn none_left(env: &str, within: Duration, after: &str) {
    let start = Instant::now();
    while ptys(env) > 0 {
        assert!(
            start.elapsed() < within,
            "a shell outlived {after} by {within:?}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[test]
#[ignore = "needs a container runtime and `just images`: `just e2e`"]
fn a_terminal_runs_as_the_dev_user_and_no_shell_outlives_its_session() {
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
    let mut ui1 = ui();
    let mut ws = ui1.terminal(&name);
    ws.send(Message::text(r#"{"resize":[100,30]}"#)).unwrap();
    ws.send(Message::binary(
        b"printf 'who:%s size:%s\\n' \"$(id -un)\" \"$(stty size)\"\r".to_vec(),
    ))
    .unwrap();
    read_until(&mut ws, &format!("who:{user} size:30 100"));

    // More output than one window of credit, as the client acknowledges it.
    ws.send(Message::binary(
        b"seq 1 300000 | tail -c 7000000; echo done-$((6*7))\r".to_vec(),
    ))
    .unwrap();
    read_until(&mut ws, "done-42");

    // The socket closed: the env hangs up at once.
    ws.close(None).unwrap();
    drop(ws);
    none_left(&name, Duration::from_secs(15), "its socket");

    // `luoto ui` stopped with Ctrl-C ends its sessions as it goes.
    let mut ws = ui1.terminal(&name);
    ws.send(Message::binary(b"echo up-$((1+1))\r".to_vec()))
        .unwrap();
    read_until(&mut ws, "up-2");
    let pid = ui1.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    none_left(
        &name,
        Duration::from_secs(15),
        "a `luoto ui` stopped with Ctrl-C",
    );
    let start = std::time::Instant::now();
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
    drop(ws);
    drop(ui1);

    // Killed outright, it ends nothing: the env hangs up once the pings stop.
    let ui2 = ui();
    let mut ws = ui2.terminal(&name);
    ws.send(Message::binary(b"echo up-$((2+1))\r".to_vec()))
        .unwrap();
    read_until(&mut ws, "up-3");
    let pid = ui2.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-KILL", &pid])
            .status()
            .unwrap()
            .success()
    );
    let silence = luoto_shared::pty::HANGUP_AFTER + Duration::from_secs(20);
    none_left(&name, silence, "a `luoto ui` killed outright");
}

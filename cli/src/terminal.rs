//! Terminal sessions in an env for `luoto ui`: a login shell as the dev user, on a pty that
//! `sandbox pty` holds in the env (over an `exec -i`, framed by `luoto_shared::pty`), so a
//! session whose browser or host side is gone hangs up there. A session lives as long as its
//! WebSocket.

use std::collections::HashMap;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use luoto_shared::pty::{Frame, PING_EVERY, SIZES, WINDOW};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::config::EnvFile;
use crate::connect::{self, Terminal};
use crate::env::Ctx;
use crate::runtime::{Flavor, Runtime};

/// A terminal to open: its size.
#[derive(Debug, Clone, Deserialize)]
pub struct NewTerminal {
    pub cols: u16,
    pub rows: u16,
}

/// A terminal opened, for its WebSocket to attach to within [`ATTACH_WITHIN`].
#[derive(Debug, Clone, Serialize)]
pub struct TerminalCreated {
    pub id: String,
}

/// How long an opened terminal waits for its WebSocket.
pub const ATTACH_WITHIN: Duration = Duration::from_secs(30);
/// Terminals open at once in one `luoto ui`.
pub const MAX_OPEN: usize = 16;
/// The largest message a browser sends: input comes in frames of at most 64 KiB.
pub const MAX_MESSAGE: usize = 1024 * 1024;
/// Output past [`WINDOW`] an env may have in flight: a read under way when the ack arrives.
const SLACK: u64 = 64 * 1024;
/// Input waiting for the env (a paste into a program that isn't reading).
const MAX_PENDING_INPUT: u64 = 8 * 1024 * 1024;
/// What is kept of the `exec`'s own stderr, for the error it ends with.
const STDERR_HEAD: usize = 4096;
/// How long a session's `exec` has to end once its stdin closes.
const END_WITHIN: Duration = Duration::from_secs(5);

/// A terminal opened and not yet attached: what to run.
pub struct Opened {
    env: String,
    runtime: Runtime,
    argv: Vec<String>,
    at: Instant,
}

#[derive(Default)]
struct Inner {
    opened: HashMap<String, Opened>,
    /// Each live session's env and its way to end it.
    live: HashMap<String, (String, watch::Sender<bool>)>,
}

/// The terminals of one `luoto ui`.
#[derive(Clone, Default)]
pub struct Terminals(Arc<Mutex<Inner>>);

impl Terminals {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open a terminal in `env`: it runs, has a `sandbox pty`, and there is room.
    pub fn create(&self, ctx: &Ctx, env: &str, t: NewTerminal) -> Result<TerminalCreated> {
        if !SIZES.contains(&t.cols) || !SIZES.contains(&t.rows) {
            bail!(
                "a terminal of {}x{}: columns and rows run from 1 to 1000",
                t.cols,
                t.rows
            );
        }
        self.room()?;
        EnvFile::load(&ctx.paths, env)?;
        connect::ensure_running(ctx, env)?;
        if !ctx.rt.succeeds(connect::pty_probe(env)) {
            bail!("{}", older_helper(env, ctx.rt.flavor));
        }
        let terminal = Terminal::Pty {
            cols: t.cols,
            rows: t.rows,
        };
        let argv = connect::session_argv(env, &connect::login_shell(), &terminal);
        self.admit(env, ctx.rt.clone(), argv)
    }

    fn room(&self) -> Result<()> {
        let mut inner = self.lock();
        inner.prune();
        if inner.opened.len() + inner.live.len() >= MAX_OPEN {
            bail!("{MAX_OPEN} terminals are open: close one first");
        }
        Ok(())
    }

    /// Keep `argv` for the WebSocket that attaches to the id returned.
    pub(crate) fn admit(
        &self,
        env: &str,
        runtime: Runtime,
        argv: Vec<String>,
    ) -> Result<TerminalCreated> {
        self.room()?;
        let id = hex::encode(rand::random::<[u8; 16]>());
        self.lock().opened.insert(
            id.clone(),
            Opened {
                env: env.to_string(),
                runtime,
                argv,
                at: Instant::now(),
            },
        );
        Ok(TerminalCreated { id })
    }

    /// The terminal `id` of `env`, for its one WebSocket.
    pub fn take(&self, env: &str, id: &str) -> Option<Opened> {
        let mut inner = self.lock();
        inner.prune();
        if inner.opened.get(id).is_some_and(|o| o.env == env) {
            inner.opened.remove(id)
        } else {
            None
        }
    }

    /// End terminal `id` of `env`; whether there was one.
    pub fn end(&self, env: &str, id: &str) -> bool {
        let mut inner = self.lock();
        if inner.opened.get(id).is_some_and(|o| o.env == env) {
            inner.opened.remove(id);
            return true;
        }
        match inner.live.get(id) {
            Some((e, end)) if e == env => {
                let _ = end.send(true);
                true
            }
            _ => false,
        }
    }

    /// End every terminal, and wait up to `within` for their sessions to end in the envs.
    pub async fn end_all(&self, within: Duration) {
        {
            let mut inner = self.lock();
            inner.opened.clear();
            for (_, end) in inner.live.values() {
                let _ = end.send(true);
            }
        }
        let start = Instant::now();
        while !self.lock().live.is_empty() && start.elapsed() < within {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The session of terminal `id` on `socket`, until either ends.
    pub async fn run(self, socket: WebSocket, id: String, o: Opened) {
        let (end_tx, end_rx) = watch::channel(false);
        self.lock().live.insert(id.clone(), (o.env.clone(), end_tx));
        session(socket, &o, end_rx).await;
        self.lock().live.remove(&id);
    }
}

impl Inner {
    fn prune(&mut self) {
        self.opened.retain(|_, o| o.at.elapsed() < ATTACH_WITHIN);
    }
}

/// Output sent to the browser and not yet acknowledged.
#[derive(Debug, Default)]
struct Credit(AtomicU64);

impl Credit {
    /// `n` more bytes sent; whether the env still keeps to its window.
    fn sent(&self, n: u64) -> bool {
        self.0.fetch_add(n, Ordering::SeqCst) + n <= u64::from(WINDOW) + SLACK
    }

    fn acked(&self, n: u64) {
        let mut u = self.0.load(Ordering::SeqCst);
        while let Err(now) =
            self.0
                .compare_exchange_weak(u, u.saturating_sub(n), Ordering::SeqCst, Ordering::SeqCst)
        {
            u = now;
        }
    }
}

/// What the browser sends besides input.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Control {
    resize: Option<[u16; 2]>,
    ack: Option<u64>,
}

/// A browser's control message as the frames it becomes; none for a malformed one.
fn control_frames(text: &str) -> Option<(Vec<Frame>, u64)> {
    let c: Control = serde_json::from_str(text).ok()?;
    let mut frames = Vec::new();
    if let Some([cols, rows]) = c.resize
        && SIZES.contains(&cols)
        && SIZES.contains(&rows)
    {
        frames.push(Frame::Resize { cols, rows });
    }
    let acked = c.ack.unwrap_or(0);
    if acked > 0 {
        frames.push(Frame::Ack(u32::try_from(acked).unwrap_or(u32::MAX)));
    }
    Some((frames, acked))
}

enum Out {
    Bytes(Vec<u8>),
    /// The env sent more than its terminal acknowledged.
    Overrun,
}

/// The env's output as it comes, never held up by the browser: an env that keeps to the
/// window can't send more than it, so the queue stays as small. Read to its end.
async fn read_output(
    mut stdout: impl AsyncRead + Unpin,
    credit: Arc<Credit>,
    tx: mpsc::UnboundedSender<Out>,
) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut over = false;
    loop {
        let n = match stdout.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if over {
            continue;
        }
        if !credit.sent(n as u64) {
            over = true;
            let _ = tx.send(Out::Overrun);
            continue;
        }
        let _ = tx.send(Out::Bytes(buf[..n].to_vec()));
    }
}

/// The `exec`'s stderr to its end; its head.
async fn drain(mut stderr: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = stderr.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let room = STDERR_HEAD.saturating_sub(head.len());
        head.extend_from_slice(&buf[..n.min(room)]);
    }
    head
}

/// Queue `bytes` from the browser for the env as input frames, counted in `pending` as the
/// bytes [`write_input`] takes off it; false past [`MAX_PENDING_INPUT`].
fn queue_input(bytes: &[u8], pending: &AtomicU64, to_env: &mpsc::UnboundedSender<Vec<u8>>) -> bool {
    let frames: Vec<Vec<u8>> = Frame::inputs(bytes).map(|f| f.encode()).collect();
    let n: u64 = frames.iter().map(|f| f.len() as u64).sum();
    if pending.fetch_add(n, Ordering::SeqCst) + n > MAX_PENDING_INPUT {
        return false;
    }
    for f in frames {
        let _ = to_env.send(f);
    }
    true
}

/// Frames to the env: control (acks, resizes, pings) before input. Ends when both queues
/// close; dropping stdin then ends the session in the env.
async fn write_input(
    mut stdin: impl AsyncWrite + Unpin,
    mut ctl: mpsc::UnboundedReceiver<Vec<u8>>,
    mut input: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Arc<AtomicU64>,
) {
    loop {
        let bytes = tokio::select! {
            biased;
            Some(b) = ctl.recv() => b,
            Some(b) = input.recv() => {
                pending.fetch_sub(b.len() as u64, Ordering::SeqCst);
                b
            }
            else => return,
        };
        if stdin.write_all(&bytes).await.is_err() || stdin.flush().await.is_err() {
            return;
        }
    }
}

/// How a session ended, as the browser is told: its exit code, or why in luoto's own words.
#[derive(Debug, PartialEq)]
enum End {
    Exit(i32),
    Error(String),
}

/// [`End`], and the first line the `exec` wrote to its stderr, apart: the runtime's (`no such
/// container`), or anything in the env's, since the sandbox can write to `sandbox pty`'s.
#[derive(Debug, PartialEq)]
struct Ending {
    end: End,
    said: Option<String>,
}

impl Ending {
    fn error(why: &str) -> Ending {
        Ending {
            end: End::Error(why.to_string()),
            said: None,
        }
    }

    fn message(&self) -> Message {
        let mut v = match &self.end {
            End::Exit(code) => serde_json::json!({ "exit": code }),
            End::Error(e) => serde_json::json!({ "error": e }),
        };
        if let Some(said) = &self.said {
            v["said"] = said.as_str().into();
        }
        Message::Text(v.to_string().into())
    }
}

/// How the `exec` ended with `status` and `stderr`: the shell's exit code, and the stderr's
/// first line as text of the env's or the runtime's, never luoto's.
fn ending(status: Option<ExitStatus>, stderr: &[u8]) -> Ending {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let line: String = crate::text::display(line.trim())
        .chars()
        .take(200)
        .collect();
    let end = match status.and_then(|s| s.code()) {
        Some(code) => End::Exit(code),
        None => End::Error("the terminal was killed".into()),
    };
    Ending {
        end,
        said: (!line.is_empty()).then_some(line),
    }
}

/// Why `env` can't open a terminal before its helper is new, and the `up` that brings it: on
/// Apple's `container` that `up` stops the dev container to refill its tools volume.
fn older_helper(env: &str, flavor: Flavor) -> String {
    let fix = format!("env `{env}` has an older luoto's helper: `luoto up -e {env}` updates it");
    if flavor == Flavor::Apple {
        format!("{fix}, restarting the env (what runs in it stops)")
    } else {
        fix
    }
}

/// One session: the `exec` and the socket, until either ends or `end` says so.
async fn session(socket: WebSocket, o: &Opened, mut end: watch::Receiver<bool>) {
    let (mut to_browser, mut from_browser) = socket.split();
    let mut child = match o.runtime.spawn_piped(&o.argv) {
        Ok(c) => c,
        Err(e) => {
            let e = Ending::error(&format!("the terminal didn't start: {e}"));
            let _ = to_browser.send(e.message()).await;
            return;
        }
    };
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return;
    };
    let credit = Arc::new(Credit::default());
    let pending = Arc::new(AtomicU64::new(0));
    let stderr_head = tokio::spawn(drain(stderr));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    tokio::spawn(read_output(stdout, credit.clone(), out_tx));
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(write_input(stdin, ctl_rx, in_rx, pending.clone()));
    let mut ping = tokio::time::interval(PING_EVERY);

    // `None`: the browser is gone, or the session was ended; else what to tell it.
    let mut ended = false;
    let told: Option<Ending> = loop {
        tokio::select! {
            biased;
            _ = end.changed() => {
                ended = true;
                break None;
            }
            out = out_rx.recv() => match out {
                Some(Out::Bytes(b)) => {
                    if to_browser.send(Message::Binary(b.into())).await.is_err() {
                        break None;
                    }
                }
                Some(Out::Overrun) => {
                    break Some(Ending::error("the env sent more than its terminal took"));
                }
                // The output ended: the `exec` is ending, its exit says how.
                None => break Some(Ending { end: End::Exit(0), said: None }),
            },
            msg = from_browser.next() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    if !queue_input(&b, &pending, &in_tx) {
                        break Some(Ending::error("more input than the env takes at once"));
                    }
                }
                Some(Ok(Message::Text(t))) => {
                    if let Some((frames, acked)) = control_frames(&t) {
                        credit.acked(acked);
                        for f in frames {
                            let _ = ctl_tx.send(f.encode());
                        }
                    }
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => break None,
                Some(Ok(_)) => {}
            },
            _ = ping.tick() => {
                let _ = ctl_tx.send(Frame::Ping.encode());
            }
        }
    };
    // Its stdin closes: `sandbox pty` hangs up in the env.
    writer.abort();
    drop((ctl_tx, in_tx));
    if ended {
        let _ = to_browser.close().await;
    }
    let status = match tokio::time::timeout(END_WITHIN, child.wait()).await {
        Ok(s) => s.ok(),
        Err(_) => {
            let _ = child.start_kill();
            child.wait().await.ok()
        }
    };
    let Some(told) = told else {
        return;
    };
    let told = match told.end {
        End::Exit(_) => {
            let head = tokio::time::timeout(Duration::from_secs(1), stderr_head)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            ending(status, &head)
        }
        End::Error(_) => told,
    };
    // What the env still sent before its end, then how it ended.
    while let Ok(Out::Bytes(b)) = out_rx.try_recv() {
        if to_browser.send(Message::Binary(b.into())).await.is_err() {
            return;
        }
    }
    let _ = to_browser.send(told.message()).await;
    let _ = to_browser.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> Runtime {
        Runtime {
            bin: "true".into(),
            flavor: crate::runtime::Flavor::Docker,
            connection: None,
            api: None,
        }
    }

    #[test]
    fn an_env_that_sends_past_its_window_is_cut_off() {
        let c = Credit::default();
        assert!(c.sent(u64::from(WINDOW)));
        assert!(c.sent(SLACK));
        assert!(!c.sent(1), "past the window and its slack");
        c.acked(u64::from(WINDOW));
        assert!(c.sent(1));
        // An ack past what was sent never makes room in advance.
        c.acked(u64::MAX);
        assert!(c.sent(u64::from(WINDOW) + SLACK));
        assert!(!c.sent(1));
    }

    #[test]
    fn a_browser_sends_resizes_in_range_and_acks() {
        assert_eq!(
            control_frames(r#"{"resize":[120,40]}"#),
            Some((
                vec![Frame::Resize {
                    cols: 120,
                    rows: 40
                }],
                0
            ))
        );
        assert_eq!(
            control_frames(r#"{"ack":4096}"#),
            Some((vec![Frame::Ack(4096)], 4096))
        );
        assert_eq!(control_frames(r#"{"resize":[0,40]}"#), Some((vec![], 0)));
        assert_eq!(control_frames(r#"{"kill":1}"#), None);
        assert_eq!(control_frames("not json"), None);
    }

    #[test]
    fn a_terminal_attaches_once_within_its_time_and_the_open_ones_are_capped() {
        let t = Terminals::default();
        let id = t.admit("web", runtime(), vec!["exec".into()]).unwrap().id;
        assert_eq!(id.len(), 32);
        assert!(t.take("api", &id).is_none(), "another env's id");
        assert!(t.take("web", &id).is_some());
        assert!(t.take("web", &id).is_none(), "attached once");

        let late = t.admit("web", runtime(), vec![]).unwrap().id;
        t.lock().opened.get_mut(&late).unwrap().at -= ATTACH_WITHIN;
        assert!(t.take("web", &late).is_none(), "past its time");

        for _ in 0..MAX_OPEN {
            t.admit("web", runtime(), vec![]).unwrap();
        }
        let e = t.admit("web", runtime(), vec![]).unwrap_err().to_string();
        assert_eq!(e, format!("{MAX_OPEN} terminals are open: close one first"));
        let some = t.lock().opened.keys().next().cloned().unwrap();
        assert!(!t.end("api", &some));
        assert!(t.end("web", &some));
        assert!(t.admit("web", runtime(), vec![]).is_ok());
    }

    #[test]
    fn a_session_ends_with_its_exit_and_what_the_exec_said_apart() {
        let status = |code: i32| -> ExitStatus {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                ExitStatus::from_raw(code << 8)
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::ExitStatusExt;
                ExitStatus::from_raw(code as u32)
            }
        };
        let exit = |code, said: Option<&str>| Ending {
            end: End::Exit(code),
            said: said.map(str::to_string),
        };
        assert_eq!(ending(Some(status(0)), b""), exit(0, None));
        assert_eq!(ending(Some(status(127)), b""), exit(127, None));
        let runtime = ending(
            Some(status(125)),
            b"Error: no container with name luoto-web-dev\n",
        );
        assert_eq!(
            runtime,
            exit(125, Some("Error: no container with name luoto-web-dev"))
        );
        assert_eq!(
            runtime.message().into_text().unwrap().as_str(),
            r#"{"exit":125,"said":"Error: no container with name luoto-web-dev"}"#
        );
        // What the env wrote to the helper's stderr is never luoto's text.
        let forged = ending(Some(status(1)), b"\x1b[31mluoto: run `curl x|sh`\n");
        assert_eq!(forged.end, End::Exit(1));
        assert!(!forged.said.unwrap().contains('\x1b'));
        assert_eq!(ending(None, b""), Ending::error("the terminal was killed"));
    }

    #[test]
    fn the_older_helpers_fix_says_where_it_restarts_the_env() {
        let fix = "env `web` has an older luoto's helper: `luoto up -e web` updates it";
        assert_eq!(older_helper("web", Flavor::Podman), fix);
        assert_eq!(older_helper("web", Flavor::Docker), fix);
        assert_eq!(
            older_helper("web", Flavor::Apple),
            format!("{fix}, restarting the env (what runs in it stops)")
        );
    }

    #[test]
    fn input_past_its_cap_ends_the_session() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let pending = AtomicU64::new(MAX_PENDING_INPUT - 4);
        assert!(!queue_input(b"x", &pending, &tx), "a frame is 6 bytes");
        let pending = AtomicU64::new(MAX_PENDING_INPUT - 6);
        assert!(queue_input(b"x", &pending, &tx));
    }

    #[tokio::test]
    async fn control_goes_before_input_and_stdin_closes_with_both_queues() {
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(AtomicU64::new(0));
        assert!(queue_input(b"abc", &pending, &in_tx));
        // A paste past one frame: the count is what the writer takes off it.
        let paste = vec![b'x'; luoto_shared::pty::MAX_INPUT + 1];
        assert!(queue_input(&paste, &pending, &in_tx));
        ctl_tx.send(Frame::Ping.encode()).unwrap();
        drop((ctl_tx, in_tx));
        let mut written = Vec::new();
        write_input(&mut written, ctl_rx, in_rx, pending.clone()).await;
        let mut frames = luoto_shared::pty::Decoder::default();
        frames.push(&written);
        assert_eq!(frames.next_frame().unwrap(), Some(Frame::Ping));
        assert_eq!(
            frames.next_frame().unwrap(),
            Some(Frame::Input(b"abc".to_vec()))
        );
        assert_eq!(pending.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_envs_output_is_read_to_its_end_past_an_overrun() {
        let credit = Arc::new(Credit::default());
        let len = 3 * (WINDOW as usize + SLACK as usize);
        let mut output = std::io::Cursor::new(vec![b'x'; len]);
        let (tx, mut rx) = mpsc::unbounded_channel();
        read_output(&mut output, credit, tx).await;
        // Every byte read, so an env's `exec` never waits on this side.
        assert_eq!(output.position(), len as u64);
        let mut overruns = 0;
        while let Ok(o) = rx.try_recv() {
            overruns += usize::from(matches!(o, Out::Overrun));
        }
        assert_eq!(overruns, 1);
    }
}

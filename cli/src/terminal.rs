//! Terminal sessions in an env for `luoto ui`: a login shell as the dev user that `sandbox pty`
//! holds in the env past any one viewer (`luoto_shared::pty`). luoto records the sessions it
//! started (`terminals.json` in the env's state) and attaches only to those, through an
//! `exec … sandbox pty attach` per WebSocket, as often as the browser comes back. A reload, a
//! dropped socket or a restart of `luoto ui` only detaches; closing the tab, the shell exiting,
//! a long while with nobody viewing and no job running, or the env stopping ends a session.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use luoto_shared::pty::{Decoder, Detached, Frame, PING_EVERY, PROTOCOL, SIZES, WINDOW};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::config::EnvFile;
use crate::connect::{self, Terminal};
use crate::env::Ctx;
use crate::names;
use crate::paths::Paths;
use crate::runtime::{Flavor, Runtime};

/// A terminal to open: its size.
#[derive(Debug, Clone, Deserialize)]
pub struct NewTerminal {
    pub cols: u16,
    pub rows: u16,
}

/// A terminal opened: its id, and its number among the env's for its tab.
#[derive(Debug, Clone, Serialize)]
pub struct TerminalCreated {
    pub id: String,
    pub n: u32,
}

/// A session of an env, as the dock lists it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TerminalInfo {
    pub id: String,
    pub n: u32,
    /// A job runs in it (an agent, a build), which closing it ends too.
    pub busy: bool,
    /// A tab shows it.
    pub viewed: bool,
    /// How its shell exited, once it has.
    pub exited: Option<i32>,
}

/// The size a WebSocket attaches at.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

/// Sessions open at once in one env.
pub const MAX_OPEN: usize = 16;
/// The largest message a browser sends: input comes in frames of at most 64 KiB.
pub const MAX_MESSAGE: usize = 1024 * 1024;
/// Output past [`WINDOW`] an env may have in flight: a read under way when the ack arrives.
const SLACK: u64 = 64 * 1024;
/// Input waiting for the env (a paste into a program that isn't reading).
const MAX_PENDING_INPUT: u64 = 8 * 1024 * 1024;
/// How long an attach's `exec` has to end once its stdin closes.
const END_WITHIN: Duration = Duration::from_secs(5);
/// How long a session made here waits for the attach that starts it.
const START_WITHIN: Duration = Duration::from_secs(60);
/// What `sandbox pty list`, `close` and `check` may take, and print.
const ASK_WITHIN: Duration = Duration::from_secs(15);
/// How often, and how far apart, a close looks again for a session still starting.
const CLOSE_TRIES: usize = 6;
const CLOSE_RETRY: Duration = Duration::from_millis(500);
const ASK_CAP: usize = 64 * 1024;

/// A session luoto made, in the env's `terminals.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Record {
    id: String,
    n: u32,
    /// Seconds since the epoch.
    made: u64,
    /// An attach has started it in the env.
    started: bool,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn record_path(paths: &Paths, env: &str) -> PathBuf {
    paths.env_state(env).join("terminals.json")
}

fn load(path: &Path) -> Vec<Record> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The sessions recorded for `env`, as (id, number): what a later version must still read.
#[cfg(test)]
pub(crate) fn recorded(paths: &Paths, env: &str) -> Vec<(String, u32)> {
    load(&record_path(paths, env))
        .into_iter()
        .map(|r| (r.id, r.n))
        .collect()
}

fn save(path: &Path, records: &[Record]) -> Result<()> {
    if records.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    crate::paths::write_private(path, &serde_json::to_vec(records)?)
}

/// What `sandbox pty list` printed, by id: the env's own text, so only well-formed lines of
/// session ids count (`<id> <busy> <viewed> <exit status or ->`).
fn parse_list(out: &str) -> HashMap<String, (bool, bool, Option<i32>)> {
    let flag = |s: &str| match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    out.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            let [id, busy, viewed, exited] = f[..] else {
                return None;
            };
            let hex = id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            let exited = match exited {
                "-" => None,
                code => Some(code.parse().ok()?),
            };
            hex.then_some((id.to_string(), (flag(busy)?, flag(viewed)?, exited)))
        })
        .collect()
}

fn check_size(cols: u16, rows: u16) -> Result<()> {
    if !SIZES.contains(&cols) || !SIZES.contains(&rows) {
        bail!("a terminal of {cols}x{rows}: columns and rows run from 1 to 1000");
    }
    Ok(())
}

/// The WebSockets attached now, each with its env, session and way to end it.
#[derive(Default)]
struct Live {
    next: u64,
    attached: HashMap<u64, (String, String, watch::Sender<bool>)>,
}

/// The terminals of one `luoto ui`.
#[derive(Clone)]
pub struct Terminals {
    paths: Arc<Paths>,
    live: Arc<Mutex<Live>>,
    /// Held while an env's record is read and written.
    records: Arc<Mutex<()>>,
}

impl Terminals {
    pub fn new(paths: Paths) -> Terminals {
        Terminals {
            paths: Arc::new(paths),
            live: Arc::default(),
            records: Arc::default(),
        }
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn records(&self) -> MutexGuard<'_, ()> {
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `change` applied to `env`'s record, read again under the lock so another writer's change
    /// in between is kept (two `luoto ui`s can still interleave in that moment); what it holds
    /// after.
    fn update(&self, env: &str, change: impl FnOnce(&mut Vec<Record>)) -> Result<Vec<Record>> {
        let path = record_path(&self.paths, env);
        let _held = self.records();
        let mut records = load(&path);
        change(&mut records);
        save(&path, &records)?;
        Ok(records)
    }

    /// The sessions of `env` luoto made that live: those `sandbox pty list` reports, and one
    /// made a moment ago whose first attach may not have started it yet. The rest leave the
    /// record. No lock is held across the `exec`.
    pub fn list(&self, ctx: &Ctx, env: &str) -> Result<Vec<TerminalInfo>> {
        EnvFile::load(&ctx.paths, env)?;
        if load(&record_path(&self.paths, env)).is_empty() {
            return Ok(Vec::new());
        }
        // A stopped dev container took its sessions with it.
        if !ctx.rt.is_running(&names::dev(env)) {
            self.update(env, Vec::clear)?;
            return Ok(Vec::new());
        }
        let out = ctx
            .rt
            .run_limited(connect::pty_argv(env, &["list"]), ASK_WITHIN, ASK_CAP)
            .context("list the env's terminals")?;
        let alive = parse_list(&out);
        let now = now_secs();
        let records = self.update(env, |records| {
            records.retain(|r| {
                alive.contains_key(&r.id) || now.saturating_sub(r.made) < START_WITHIN.as_secs()
            });
        })?;
        Ok(records
            .iter()
            .map(|r| {
                let (busy, viewed, exited) = alive.get(&r.id).copied().unwrap_or_default();
                TerminalInfo {
                    id: r.id.clone(),
                    n: r.n,
                    busy,
                    viewed,
                    exited,
                }
            })
            .collect())
    }

    /// Make a session in `env`, which runs, has a helper of this protocol, and room: the
    /// first attach starts it there.
    pub fn create(&self, ctx: &Ctx, env: &str, t: NewTerminal) -> Result<TerminalCreated> {
        check_size(t.cols, t.rows)?;
        EnvFile::load(&ctx.paths, env)?;
        connect::ensure_running(ctx, env)?;
        let protocol = ctx
            .rt
            .run_limited(connect::pty_argv(env, &["check"]), ASK_WITHIN, 64)
            .unwrap_or_default();
        if protocol.trim() != PROTOCOL.to_string() {
            bail!("{}", older_helper(env, ctx.rt.flavor));
        }
        self.admit(env)
    }

    pub(crate) fn admit(&self, env: &str) -> Result<TerminalCreated> {
        let path = record_path(&self.paths, env);
        let _held = self.records();
        let mut records = load(&path);
        if records.len() >= MAX_OPEN {
            bail!("{MAX_OPEN} terminals are open in env `{env}`: close one first");
        }
        let id = hex::encode(rand::random::<[u8; 16]>());
        let n = records.iter().map(|r| r.n).max().unwrap_or(0) + 1;
        records.push(Record {
            id: id.clone(),
            n,
            made: now_secs(),
            started: false,
        });
        save(&path, &records)?;
        Ok(TerminalCreated { id, n })
    }

    /// The `exec` that attaches a WebSocket to session `id` of `env` at `size`, or none for a
    /// session luoto didn't make: the first starts the login shell in the env, the rest attach.
    fn attach_argv(&self, env: &str, id: &str, size: Size) -> Result<Option<Vec<String>>> {
        check_size(size.cols, size.rows)?;
        let path = record_path(&self.paths, env);
        let _held = self.records();
        let mut records = load(&path);
        let Some(r) = records.iter_mut().find(|r| r.id == id) else {
            return Ok(None);
        };
        let argv = if r.started {
            connect::pty_argv(env, &["attach", "--id", id])
        } else {
            r.started = true;
            connect::session_argv(
                env,
                &connect::login_shell(),
                &Terminal::Pty {
                    id: id.to_string(),
                    cols: size.cols,
                    rows: size.rows,
                },
            )
        };
        save(&path, &records)?;
        Ok(Some(argv))
    }

    /// Whether luoto made session `id` of `env`.
    pub fn known(&self, env: &str, id: &str) -> bool {
        let _held = self.records();
        load(&record_path(&self.paths, env))
            .iter()
            .any(|r| r.id == id)
    }

    /// End session `id` of `env`: its shell is hung up in the env; whether luoto had made it.
    /// A session whose first attach is still starting it is waited for a moment, so it can't
    /// come up after its record is gone. No lock is held across the `exec`s.
    pub fn close(&self, ctx: &Ctx, env: &str, id: &str) -> Result<bool> {
        let Some(record) = ({
            let _held = self.records();
            load(&record_path(&self.paths, env))
                .into_iter()
                .find(|r| r.id == id)
        }) else {
            return Ok(false);
        };
        self.detach(id);
        if record.started && ctx.rt.is_running(&names::dev(env)) {
            let young = now_secs().saturating_sub(record.made) < START_WITHIN.as_secs();
            let close = || {
                ctx.rt.run_limited(
                    connect::pty_argv(env, &["close", "--id", id]),
                    ASK_WITHIN,
                    ASK_CAP,
                )
            };
            let mut closed = close();
            for _ in 0..CLOSE_TRIES {
                let Err(e) = closed else {
                    break;
                };
                let listed =
                    ctx.rt
                        .run_limited(connect::pty_argv(env, &["list"]), ASK_WITHIN, ASK_CAP)?;
                if parse_list(&listed).contains_key(id) {
                    return Err(e.context("close the terminal"));
                }
                // Gone (its shell exited long ago), or not up yet.
                if !young {
                    break;
                }
                std::thread::sleep(CLOSE_RETRY);
                closed = close();
            }
        }
        self.update(env, |records| records.retain(|r| r.id != id))?;
        Ok(true)
    }

    /// Let every WebSocket attached to session `id` go; the session lives on.
    fn detach(&self, id: &str) {
        for (_, session, end) in self.live().attached.values() {
            if session == id {
                let _ = end.send(true);
            }
        }
    }

    /// Let every WebSocket go, and wait up to `within` for their attaches to end in the envs.
    /// The sessions live on.
    pub async fn detach_all(&self, within: Duration) {
        for (_, _, end) in self.live().attached.values() {
            let _ = end.send(true);
        }
        let start = std::time::Instant::now();
        while !self.live().attached.is_empty() && start.elapsed() < within {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Session `id` of `env` on `socket` at `size`, until either ends or luoto lets it go.
    pub async fn run(self, socket: WebSocket, env: String, id: String, size: Size) {
        let prepared = {
            let (t, env, id) = (self.clone(), env.clone(), id.clone());
            tokio::task::spawn_blocking(move || -> Result<(Runtime, Vec<String>)> {
                let ctx = Ctx::load()?;
                let argv = t
                    .attach_argv(&env, &id, size)?
                    .context("no such terminal: open another")?;
                Ok((ctx.rt.clone(), argv))
            })
            .await
        };
        let (runtime, argv) = match prepared {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return refuse(socket, &format!("{e:#}")).await,
            Err(e) => return refuse(socket, &e.to_string()).await,
        };
        let (end_tx, end_rx) = watch::channel(false);
        let key = {
            let mut live = self.live();
            live.next += 1;
            let key = live.next;
            live.attached.insert(key, (env.clone(), id.clone(), end_tx));
            key
        };
        session(socket, &runtime, &env, &id, &argv, size, end_rx).await;
        self.live().attached.remove(&key);
    }
}

/// Tell the browser why its terminal didn't attach, and close.
async fn refuse(mut socket: WebSocket, why: &str) {
    let said = serde_json::json!({ "error": why }).to_string();
    let _ = socket.send(Message::Text(said.into())).await;
    let _ = socket.close().await;
}

/// Output sent to the browser and not yet acknowledged.
#[derive(Debug, Default)]
struct Credit(AtomicU64);

impl Credit {
    /// `n` more bytes sent; whether the env still keeps to its window.
    fn sent(&self, n: u64) -> bool {
        self.0.fetch_add(n, Ordering::SeqCst) + n <= u64::from(WINDOW) + SLACK
    }

    /// Nothing sent waits for an acknowledgement.
    fn idle(&self) -> bool {
        self.0.load(Ordering::SeqCst) == 0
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

/// What the env's side of an attach said.
#[derive(Debug, PartialEq)]
enum FromEnv {
    Frame(Frame),
    /// It sent more than its terminal acknowledged.
    Overrun,
    /// A frame out of step, or one only a viewer sends.
    OutOfStep,
}

/// The attach's frames as they come, never held up by the browser: an env that keeps to the
/// window can't send more than it, so the queue stays as small. A reset comes only with
/// nothing in flight and never twice in a row, or its frames too could fill the queue. Read
/// to its end, past an overrun or a frame out of step.
async fn read_frames(
    mut stdout: impl AsyncRead + Unpin,
    credit: Arc<Credit>,
    tx: mpsc::UnboundedSender<FromEnv>,
) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut decoder = Decoder::default();
    let mut stopped = false;
    let mut reset_last = false;
    loop {
        let n = match stdout.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if stopped {
            continue;
        }
        decoder.push(&buf[..n]);
        loop {
            let out = match decoder.next_frame() {
                Ok(None) => break,
                Ok(Some(Frame::Output(b))) => {
                    if credit.sent(b.len() as u64) {
                        FromEnv::Frame(Frame::Output(b))
                    } else {
                        FromEnv::Overrun
                    }
                }
                Ok(Some(Frame::Reset)) if credit.idle() && !reset_last => {
                    FromEnv::Frame(Frame::Reset)
                }
                Ok(Some(f @ (Frame::Exit(_) | Frame::Detached(_)))) => FromEnv::Frame(f),
                Ok(Some(_)) | Err(_) => FromEnv::OutOfStep,
            };
            reset_last = out == FromEnv::Frame(Frame::Reset);
            stopped = matches!(out, FromEnv::Overrun | FromEnv::OutOfStep);
            let _ = tx.send(out);
            if stopped {
                break;
            }
        }
    }
}

/// The `exec`'s stderr to its end: what `sandbox` writes there is the env's, never shown.
async fn drain(mut stderr: impl AsyncRead + Unpin) {
    let mut buf = [0u8; 4096];
    while let Ok(n) = stderr.read(&mut buf).await {
        if n == 0 {
            break;
        }
    }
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

/// Frames to the env: control (the hello, acks, resizes, pings) before input. Ends when both
/// queues close; dropping stdin then ends the attach in the env.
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

/// How an attach ended, as the browser is told: a JSON message, then the socket closes.
fn told(out: &FromEnv) -> Option<serde_json::Value> {
    use serde_json::json;
    Some(match out {
        FromEnv::Frame(Frame::Exit(code)) => json!({ "exit": code }),
        FromEnv::Frame(Frame::Detached(Detached::Elsewhere)) => json!({ "detached": "elsewhere" }),
        FromEnv::Frame(Frame::Detached(Detached::Version)) => json!({
            "error": "this shell was started by another luoto: close it to open another"
        }),
        FromEnv::Overrun => json!({ "error": "the env sent more than its terminal took" }),
        FromEnv::OutOfStep => json!({ "error": "the env's terminal fell out of step" }),
        FromEnv::Frame(_) => return None,
    })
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

/// One attach: the `exec` and the socket, until either ends or `end` says so.
async fn session(
    socket: WebSocket,
    runtime: &Runtime,
    env: &str,
    id: &str,
    argv: &[String],
    size: Size,
    mut end: watch::Receiver<bool>,
) {
    use serde_json::json;
    let (mut to_browser, mut from_browser) = socket.split();
    let text = |v: serde_json::Value| Message::Text(v.to_string().into());
    let mut child = match runtime.spawn_piped(argv) {
        Ok(c) => c,
        Err(e) => {
            let e = json!({ "error": format!("the terminal didn't start: {e}") });
            let _ = to_browser.send(text(e)).await;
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
    tokio::spawn(drain(stderr));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    tokio::spawn(read_frames(stdout, credit.clone(), out_tx));
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let _ = ctl_tx.send(
        Frame::Hello {
            protocol: PROTOCOL,
            cols: size.cols,
            rows: size.rows,
        }
        .encode(),
    );
    let writer = tokio::spawn(write_input(stdin, ctl_rx, in_rx, pending.clone()));
    let mut ping = tokio::time::interval(PING_EVERY);

    // `Some(None)`: the attach ended without a word from the env; `None`: the browser left or
    // luoto let it go.
    let ended: Option<Option<serde_json::Value>> = loop {
        tokio::select! {
            biased;
            _ = end.changed() => break None,
            out = out_rx.recv() => match out {
                Some(FromEnv::Frame(Frame::Output(b))) => {
                    if to_browser.send(Message::Binary(b.into())).await.is_err() {
                        break None;
                    }
                }
                Some(FromEnv::Frame(Frame::Reset)) => {
                    if to_browser.send(text(json!({ "reset": true }))).await.is_err() {
                        break None;
                    }
                }
                Some(out) => match told(&out) {
                    Some(v) => break Some(Some(v)),
                    None => break Some(Some(json!({ "error": "the env's terminal fell out of step" }))),
                },
                None => break Some(None),
            },
            msg = from_browser.next() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    if !queue_input(&b, &pending, &in_tx) {
                        break Some(Some(json!({ "error": "more input than the env takes at once" })));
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
    // Its stdin closes: the attach ends in the env; the session lives on.
    writer.abort();
    drop((ctl_tx, in_tx));
    if tokio::time::timeout(END_WITHIN, child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
    let Some(said) = ended else {
        let _ = to_browser.close().await;
        return;
    };
    let said = match said {
        Some(v) => v,
        // Lost on the way (the `exec` broke) and back on the next attach, or gone with the
        // env or its holder.
        None => {
            let (runtime, argv) = (runtime.clone(), connect::pty_argv(env, &["list"]));
            let listed =
                tokio::task::spawn_blocking(move || runtime.run_limited(argv, ASK_WITHIN, ASK_CAP))
                    .await;
            match listed {
                Ok(Ok(out)) if parse_list(&out).contains_key(id) => json!({ "lost": true }),
                _ => json!({ "gone": true }),
            }
        }
    };
    let _ = to_browser.send(text(said)).await;
    let _ = to_browser.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Paths {
        fn for_test(dir: &Path) -> Paths {
            Paths {
                config: dir.join("config"),
                data: dir.join("data"),
            }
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
    fn the_env_list_counts_only_well_formed_lines() {
        let id = "0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210";
        let out = format!(
            "{id} 1 0 -\n{other} 0 1 129\nnot a line\n{} 1 1 -\n../../x 0 0 -\n{id}x 0 0 -\n",
            id.to_uppercase()
        );
        let got = parse_list(&out);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[id], (true, false, None));
        assert_eq!(got[other], (false, true, Some(129)));
        assert!(parse_list(&format!("{id} 2 0 -")).is_empty());
    }

    #[test]
    fn a_session_is_made_numbered_and_capped_per_env() {
        let dir = tempfile::tempdir().unwrap();
        let t = Terminals::new(Paths::for_test(dir.path()));
        let first = t.admit("web").unwrap();
        assert_eq!((first.id.len(), first.n), (32, 1));
        assert_eq!(t.admit("web").unwrap().n, 2);
        assert_eq!(t.admit("api").unwrap().n, 1, "numbered per env");
        for _ in 2..MAX_OPEN {
            t.admit("web").unwrap();
        }
        let e = t.admit("web").unwrap_err().to_string();
        assert_eq!(
            e,
            format!("{MAX_OPEN} terminals are open in env `web`: close one first")
        );
    }

    #[test]
    fn the_first_attach_starts_the_session_and_the_rest_attach() {
        let dir = tempfile::tempdir().unwrap();
        let t = Terminals::new(Paths::for_test(dir.path()));
        let id = t.admit("web").unwrap().id;
        assert!(t.known("web", &id) && !t.known("api", &id));
        let size = Size {
            cols: 100,
            rows: 30,
        };
        let first = t.attach_argv("web", &id, size).unwrap().unwrap();
        assert!(first.windows(2).any(|w| w == ["pty", "start"]), "{first:?}");
        assert!(first.windows(2).any(|w| w[0] == "--cols" && w[1] == "100"));
        let next = t.attach_argv("web", &id, size).unwrap().unwrap();
        assert!(
            next.windows(4)
                .any(|w| w == ["pty", "attach", "--id", id.as_str()]),
            "{next:?}"
        );
        assert!(
            t.attach_argv("api", &id, size).unwrap().is_none(),
            "another env's"
        );
        let other = "0123456789abcdef0123456789abcdef";
        assert!(
            t.attach_argv("web", other, size).unwrap().is_none(),
            "not luoto's"
        );
        let tiny = Size { cols: 0, rows: 30 };
        assert!(t.attach_argv("web", &id, tiny).is_err());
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
        let mut frames = Decoder::default();
        frames.push(&written);
        assert_eq!(frames.next_frame().unwrap(), Some(Frame::Ping));
        assert_eq!(
            frames.next_frame().unwrap(),
            Some(Frame::Input(b"abc".to_vec()))
        );
        assert_eq!(pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn input_past_its_cap_ends_the_attach() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let pending = AtomicU64::new(MAX_PENDING_INPUT - 4);
        assert!(!queue_input(b"x", &pending, &tx), "a frame is 6 bytes");
        let pending = AtomicU64::new(MAX_PENDING_INPUT - 6);
        assert!(queue_input(b"x", &pending, &tx));
    }

    #[tokio::test]
    async fn the_envs_frames_are_read_to_their_end_past_an_overrun() {
        let credit = Arc::new(Credit::default());
        let mut wire = Frame::Reset.encode();
        for f in Frame::outputs(&vec![b'x'; 3 * (WINDOW as usize + SLACK as usize)]) {
            wire.extend(f.encode());
        }
        wire.extend(Frame::Exit(0).encode());
        let len = wire.len() as u64;
        let mut stdout = std::io::Cursor::new(wire);
        let (tx, mut rx) = mpsc::unbounded_channel();
        read_frames(&mut stdout, credit, tx).await;
        // Every byte read, so an env's `exec` never waits on this side.
        assert_eq!(stdout.position(), len);
        let mut got = Vec::new();
        while let Ok(o) = rx.try_recv() {
            got.push(o);
        }
        assert_eq!(got.first(), Some(&FromEnv::Frame(Frame::Reset)));
        assert_eq!(
            got.last(),
            Some(&FromEnv::Overrun),
            "nothing after the overrun"
        );
    }

    /// Resets fill no queue: one with output unacknowledged, or one after another, is out of
    /// step.
    #[tokio::test]
    async fn a_reset_comes_only_with_nothing_in_flight_and_never_twice_in_a_row() {
        let read = |wire: Vec<u8>| async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            read_frames(std::io::Cursor::new(wire), Arc::new(Credit::default()), tx).await;
            std::iter::from_fn(move || rx.try_recv().ok()).collect::<Vec<_>>()
        };
        let reset = Frame::Reset.encode();
        let out = Frame::Output(b"x".to_vec()).encode();
        let got = read([reset.clone(), out.clone(), reset.clone()].concat()).await;
        assert_eq!(got.last(), Some(&FromEnv::OutOfStep), "output in flight");
        let got = read([reset.clone(), reset.clone()].concat()).await;
        assert_eq!(got, [FromEnv::Frame(Frame::Reset), FromEnv::OutOfStep]);
    }

    #[tokio::test]
    async fn a_frame_only_a_viewer_sends_is_out_of_step() {
        let wire = [Frame::Reset.encode(), Frame::Input(b"x".to_vec()).encode()].concat();
        let (tx, mut rx) = mpsc::unbounded_channel();
        read_frames(std::io::Cursor::new(wire), Arc::new(Credit::default()), tx).await;
        assert_eq!(rx.try_recv().unwrap(), FromEnv::Frame(Frame::Reset));
        assert_eq!(rx.try_recv().unwrap(), FromEnv::OutOfStep);
    }

    #[test]
    fn how_an_attach_ended_is_luotos_words() {
        let said = |o: FromEnv| told(&o).unwrap().to_string();
        assert_eq!(said(FromEnv::Frame(Frame::Exit(7))), r#"{"exit":7}"#);
        assert_eq!(
            said(FromEnv::Frame(Frame::Detached(Detached::Elsewhere))),
            r#"{"detached":"elsewhere"}"#
        );
        assert!(said(FromEnv::Frame(Frame::Detached(Detached::Version))).contains("another luoto"));
        assert!(told(&FromEnv::Frame(Frame::Reset)).is_none());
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
}

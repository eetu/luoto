//! The background watcher's relay of live shares (`shares.rs`). For each share whose two ends
//! run: `sandbox live-watch` in the source env and `sandbox live-apply` in the receiving env,
//! each one long-lived `exec`, joined here. Every frame from the watching side is checked
//! (`Check`) before it crosses; a file's bytes stay in memory, never on disk or in a log.
//!
//! Never one env waits on the other: the watching side sends no more than the credit granted
//! here, which comes back only as the receiving side takes the bytes, so what is read from it
//! is always taken at once; what goes back to it (credit, requests) has a thread of its own.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use luoto_shared::frame::{Decoder, MAX_FRAME};
use luoto_shared::live::source::{Caps, Filter, Source as Watched};
use luoto_shared::live::{self, Entry, Frame, Msg, check_entry, check_path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::env::{Ctx, UID};
use crate::paths::Paths;
use crate::runtime::{Runtime, exec};
use crate::shares::Source;

/// The bytes the watching side may send ahead of what the receiving side has taken.
const WINDOW: u64 = 4 << 20;
/// The most of a helper's error output read.
const ERR_CAP: u64 = 4 << 10;
/// The most paths a status lists of what was skipped or failed.
const LIST_CAP: usize = 20;

/// One live share as the watcher runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// The receiving env.
    pub env: String,
    pub name: String,
    pub source: Source,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

/// Where a live share is, for `luoto status` and the UI.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Starting,
    /// Listing the folder (the first time, or again).
    Listing,
    Live,
    /// The source env isn't running.
    Waiting,
    /// The receiving env's dev container predates its first share: it has no writable `/shares`.
    NeedsRecreate,
    /// A side ended; the watcher starts it again.
    Ended,
}

/// A live share's state, as the watcher last saw it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LiveStatus {
    pub name: String,
    /// The source as people read it: `api`, `api:/workspace/app`, `~/dev/app`.
    pub from: String,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_change: Option<DateTime<Utc>>,
    /// Files written in the receiving env since the relay started.
    #[serde(default)]
    pub written: u64,
    /// Files the receiving env had changed itself, written over.
    #[serde(default)]
    pub overwritten: u64,
    /// What the share leaves out (past its size, a name that isn't UTF-8), a few of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    #[serde(default)]
    pub skipped_total: u64,
    /// What couldn't be written, a few of them, with why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    #[serde(default)]
    pub failed_total: u64,
    /// Why a side ended, as it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What [`Check`] makes of a frame from the watching side.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Forward,
    /// A file's bytes didn't match: the receiving side drops what it has of them.
    Abort,
    Drop,
    Skipped(String),
    Listing,
    Listed,
    Idle,
    Bad(String),
}

/// The host's check of what the watching side sends: plain paths, a file's bytes only between
/// its `Bytes` and `Sent`, never more than it listed, and a hash that matches.
#[derive(Default)]
pub struct Check {
    receiving: Option<(Entry, u64, Sha256)>,
}

impl Check {
    pub fn frame(&mut self, f: &Frame) -> Verdict {
        match f {
            Frame::Data(bytes) => match self.receiving.as_mut() {
                Some((e, written, h)) if *written + bytes.len() as u64 <= e.size => {
                    *written += bytes.len() as u64;
                    h.update(bytes);
                    Verdict::Forward
                }
                Some(_) => {
                    self.receiving = None;
                    Verdict::Abort
                }
                None => Verdict::Drop,
            },
            Frame::Msg(m) => match m {
                Msg::Entry(e) => match check_entry(e) {
                    Ok(()) => Verdict::Forward,
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Gone { path } => match check_path(path) {
                    Ok(()) => Verdict::Forward,
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Bytes(e) => match check_entry(e) {
                    Ok(()) => {
                        self.receiving = Some((e.clone(), 0, Sha256::new()));
                        Verdict::Forward
                    }
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Sent { sha256 } => match self.receiving.take() {
                    Some((e, written, h)) => {
                        let whole = written == e.size && e.sha256 == *sha256;
                        if whole && hex::encode(h.finalize()) == *sha256 {
                            Verdict::Forward
                        } else {
                            Verdict::Abort
                        }
                    }
                    None => Verdict::Drop,
                },
                Msg::Abort => match self.receiving.take() {
                    Some(_) => Verdict::Forward,
                    None => Verdict::Drop,
                },
                Msg::Skipped { path, why } => Verdict::Skipped(format!("{path} ({why})")),
                Msg::Begin { .. } => Verdict::Listing,
                Msg::End { .. } => Verdict::Listed,
                Msg::Idle { .. } => Verdict::Idle,
                _ => Verdict::Drop,
            },
        }
    }
}

/// Why a live share didn't start: the state status shows, and what was said.
#[derive(Debug)]
pub struct NotStarted {
    pub state: State,
    pub error: Option<String>,
}

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.state)
    }
}

impl std::error::Error for NotStarted {}

impl NotStarted {
    fn ended(e: impl std::fmt::Display) -> Self {
        NotStarted {
            state: State::Ended,
            error: Some(crate::text::display(&format!("{e:#}"))),
        }
    }
}

/// One running live share: its two helpers and the threads joining them.
pub struct Relay {
    ended: Arc<AtomicBool>,
    children: Arc<Mutex<Vec<Child>>>,
    status: Arc<Mutex<LiveStatus>>,
    control: mpsc::Sender<Msg>,
}

/// Ending a relay kills its helpers; its threads end as their pipes close, never waited on
/// here, so a helper that hangs never holds up the watcher.
impl Drop for Relay {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Relaxed);
        if let Ok(mut cs) = self.children.lock() {
            for c in cs.iter_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

fn spawn(rt: &Runtime, container: &str, argv: &[String]) -> Result<Child> {
    rt.command()
        .args(
            exec(container)
                .stdin()
                .user(UID)
                .env(crate::idle::PROBE)
                .argv(argv),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("start a live share's helper in {container}"))
}

fn encode(msg: &Msg) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = live::encode(msg, &mut out);
    out
}

impl LiveStatus {
    fn skip(&mut self, item: String) {
        self.skipped_total += 1;
        if self.skipped.len() < LIST_CAP {
            self.skipped.push(crate::text::display(&item));
        }
    }

    fn fail(&mut self, item: String) {
        self.failed_total += 1;
        if self.failed.len() < LIST_CAP {
            self.failed.push(crate::text::display(&item));
        }
    }
}

impl Relay {
    pub fn start(rt: &Runtime, spec: &Spec) -> std::result::Result<Relay, NotStarted> {
        Self::try_start(rt, spec).map_err(|e| match e.downcast::<NotStarted>() {
            Ok(n) => n,
            Err(e) => NotStarted::ended(e),
        })
    }

    fn try_start(rt: &Runtime, spec: &Spec) -> Result<Relay> {
        let from = spec.source.shown();
        let status = Arc::new(Mutex::new(LiveStatus {
            name: spec.name.clone(),
            from,
            ..LiveStatus::default()
        }));
        let receiver = crate::names::dev(&spec.env);
        let target = crate::shares::in_env(&spec.name);
        if !rt.exec_sh(&receiver, UID, "test -d /shares -a -w /shares") {
            return Err(NotStarted {
                state: State::NeedsRecreate,
                error: None,
            }
            .into());
        }
        // The watching side: a helper in the source env, or this machine's folder read here.
        let mut children = Vec::new();
        let (mut a_out, a_in, a_err): (Box<dyn Read + Send>, Box<dyn Write + Send>, _) =
            match &spec.source {
                Source::Env { env: src, path } => {
                    let mut argv: Vec<String> =
                        vec!["sandbox".into(), "live-watch".into(), path.clone()];
                    for g in &spec.exclude {
                        argv.extend(["--exclude".into(), g.clone()]);
                    }
                    for g in &spec.include {
                        argv.extend(["--include".into(), g.clone()]);
                    }
                    let mut a = spawn(rt, &crate::names::dev(src), &argv)?;
                    let out = a.stdout.take().context("stdout")?;
                    let inp = a.stdin.take().context("stdin")?;
                    let err = a.stderr.take().context("stderr")?;
                    children.push(a);
                    (Box::new(out), Box::new(inp), Some(err))
                }
                Source::Folder(root) => {
                    let filter = Filter {
                        exclude: spec.exclude.clone(),
                        include: spec.include.clone(),
                        never: crate::shares::KEYS.iter().map(|k| k.to_string()).collect(),
                    };
                    let (out, inp) = folder_source(root.clone(), filter)?;
                    (Box::new(out), Box::new(inp), None)
                }
            };
        let mut b = match spawn(
            rt,
            &receiver,
            &["sandbox".into(), "live-apply".into(), target],
        ) {
            Ok(b) => b,
            Err(e) => {
                for mut c in children {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                return Err(e);
            }
        };
        let (mut b_out, mut b_in, b_err) = (
            b.stdout.take().context("stdout")?,
            b.stdin.take().context("stdin")?,
            b.stderr.take().context("stderr")?,
        );
        let ended = Arc::new(AtomicBool::new(false));
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let (control, control_rx) = mpsc::channel::<Msg>();
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>();
        // Path -> the hash last sent for it, to tell a file the receiving env changed itself.
        let inflight: Arc<Mutex<HashMap<String, String>>> = Arc::default();
        let delivered: Arc<Mutex<HashMap<String, String>>> = Arc::default();

        let end = {
            let (ended, status, errors) = (ended.clone(), status.clone(), errors.clone());
            move || {
                if !ended.swap(true, Ordering::Relaxed)
                    && let Ok(mut s) = status.lock()
                {
                    s.state = State::Ended;
                    let errs = errors.lock().map(|e| e.join("; ")).unwrap_or_default();
                    s.error = (!errs.is_empty()).then_some(errs);
                }
            }
        };

        // Credit and requests to the watching side.
        let _ = control.send(Msg::Credit { bytes: WINDOW });
        std::thread::spawn({
            let mut a_in = a_in;
            let end = end.clone();
            move || {
                for msg in control_rx {
                    if a_in.write_all(&encode(&msg)).is_err() || a_in.flush().is_err() {
                        break;
                    }
                }
                end();
            }
        });

        // The watching side's frames, checked, to the receiving side's writer.
        std::thread::spawn({
            let (status, end, inflight) = (status.clone(), end.clone(), inflight.clone());
            move || {
                let mut dec = Decoder::new(MAX_FRAME);
                let mut check = Check::default();
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = match a_out.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    dec.push(&buf[..n]);
                    let mut out = Vec::new();
                    loop {
                        let body = match dec.next_frame() {
                            Ok(Some(b)) => b.to_vec(),
                            Ok(None) => break,
                            Err(_) => {
                                end();
                                return;
                            }
                        };
                        let Ok(frame) = live::decode(&body) else {
                            end();
                            return;
                        };
                        let verdict = check.frame(&frame);
                        let Ok(mut s) = status.lock() else { return };
                        match verdict {
                            Verdict::Forward => {
                                if let Frame::Msg(Msg::Bytes(e)) = &frame
                                    && let Ok(mut inf) = inflight.lock()
                                {
                                    inf.insert(e.path.clone(), e.sha256.clone());
                                }
                                let _ = luoto_shared::frame::encode(&body, &mut out);
                            }
                            Verdict::Abort => out.extend(encode(&Msg::Abort)),
                            Verdict::Drop => {}
                            Verdict::Skipped(what) => s.skip(what),
                            Verdict::Listing => s.state = State::Listing,
                            Verdict::Listed | Verdict::Idle => s.state = State::Live,
                            Verdict::Bad(why) => s.fail(why),
                        }
                    }
                    if !out.is_empty() && data_tx.send(out).is_err() {
                        break;
                    }
                }
                end();
            }
        });

        // Into the receiving side; credit back as it takes the bytes.
        std::thread::spawn({
            let (control, end) = (control.clone(), end.clone());
            move || {
                for chunk in data_rx {
                    if b_in.write_all(&chunk).is_err() || b_in.flush().is_err() {
                        break;
                    }
                    let _ = control.send(Msg::Credit {
                        bytes: chunk.len() as u64,
                    });
                }
                end();
            }
        });

        // What the receiving side answers: requests on to the watching side, results to status.
        std::thread::spawn({
            let (control, status, end) = (control.clone(), status.clone(), end.clone());
            move || {
                let mut dec = Decoder::new(MAX_FRAME);
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = match b_out.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    dec.push(&buf[..n]);
                    while let Ok(Some(body)) = dec.next_frame() {
                        let Ok(Frame::Msg(m)) = live::decode(body) else {
                            continue;
                        };
                        match m {
                            Msg::Need { path, sha256 } if check_path(&path).is_ok() => {
                                let _ = control.send(Msg::Want { path, sha256 });
                            }
                            Msg::Done { path, was } => {
                                let sent = inflight.lock().ok().and_then(|mut i| i.remove(&path));
                                let Ok(mut s) = status.lock() else { return };
                                s.written += 1;
                                s.last_change = Some(Utc::now());
                                if let (Some(was), Ok(mut d)) = (was, delivered.lock()) {
                                    if d.get(&path).is_some_and(|last| *last != was) {
                                        s.overwritten += 1;
                                    }
                                    if let Some(sent) = sent {
                                        d.insert(path, sent);
                                    }
                                } else if let (Some(sent), Ok(mut d)) = (sent, delivered.lock()) {
                                    d.insert(path, sent);
                                }
                            }
                            Msg::Failed { path, error } => {
                                if let Ok(mut s) = status.lock() {
                                    s.fail(format!("{path}: {error}"));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                end();
            }
        });

        let a_err = a_err.map(|e| -> Box<dyn Read + Send> { Box::new(e) });
        let b_err: Option<Box<dyn Read + Send>> = Some(Box::new(b_err));
        for (side, err) in [("source", a_err), ("receiver", b_err)] {
            let Some(mut err) = err else { continue };
            let errors = errors.clone();
            std::thread::spawn(move || {
                let mut text = Vec::new();
                let _ = (&mut err).take(ERR_CAP).read_to_end(&mut text);
                let text = String::from_utf8_lossy(&text);
                let text = text.trim().trim_start_matches("sandbox: ");
                if !text.is_empty()
                    && let Ok(mut e) = errors.lock()
                {
                    e.push(format!("{side}: {}", crate::text::display(text)));
                }
                // Whatever more it writes is read and dropped, so it never waits on this.
                let _ = std::io::copy(&mut err, &mut std::io::sink());
            });
        }

        children.push(b);
        Ok(Relay {
            ended,
            children: Arc::new(Mutex::new(children)),
            status,
            control,
        })
    }

    /// Whether both sides still run.
    pub fn alive(&self) -> bool {
        !self.ended.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> LiveStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// List the source folder again (`luoto share sync`).
    pub fn rescan(&self) {
        let _ = self.control.send(Msg::Rescan);
    }
}

/// What the thread reading a folder of this machine is told.
enum In {
    Changed(std::path::PathBuf),
    Lost,
    Control(Msg),
    End,
}

/// A folder of this machine as a share's watching side: the `Source` the helper runs in an
/// env, fed by this machine's file events, its frames read from a pipe as a helper's stdout
/// is, and what the relay sends it written to another. Both pipes closing ends it.
fn folder_source(
    root: std::path::PathBuf,
    filter: Filter,
) -> Result<(std::io::PipeReader, std::io::PipeWriter)> {
    use notify::Watcher;
    let (frames_r, mut frames_w) = std::io::pipe()?;
    let (control_r, control_w) = std::io::pipe()?;
    let (tx, rx) = mpsc::channel::<In>();
    let events = tx.clone();
    let mut watcher =
        notify::recommended_watcher(move |res: notify::Result<notify::Event>| match res {
            Ok(ev) => {
                if ev.need_rescan() {
                    let _ = events.send(In::Lost);
                }
                for p in ev.paths {
                    let _ = events.send(In::Changed(p));
                }
            }
            Err(_) => {
                let _ = events.send(In::Lost);
            }
        })
        .context("watch the folder")?;
    watcher
        .watch(&root, notify::RecursiveMode::Recursive)
        .with_context(|| format!("watch {}", root.display()))?;
    std::thread::spawn(move || {
        let mut control_r = control_r;
        let mut dec = Decoder::new(MAX_FRAME);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match control_r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    dec.push(&buf[..n]);
                    while let Ok(Some(body)) = dec.next_frame() {
                        if let Ok(Frame::Msg(m)) = live::decode(body) {
                            let _ = tx.send(In::Control(m));
                        }
                    }
                }
            }
        }
        let _ = tx.send(In::End);
    });
    std::thread::spawn(move || {
        // Held for the thread's life: dropping it stops the events.
        let _watcher = watcher;
        let mut src = Watched::new(root.clone(), filter, Caps::default());
        let rel = |p: &std::path::Path| -> Option<String> {
            let r = p.strip_prefix(&root).ok()?;
            let parts: Option<Vec<&str>> = r.components().map(|c| c.as_os_str().to_str()).collect();
            Some(parts?.join("/"))
        };
        loop {
            let mut out = Vec::new();
            src.pump(std::time::Instant::now(), &mut out);
            if !out.is_empty() && frames_w.write_all(&out).is_err() {
                return;
            }
            let wait = src
                .next_due()
                .map_or(std::time::Duration::from_millis(500), |d| {
                    d.saturating_duration_since(std::time::Instant::now())
                })
                .min(std::time::Duration::from_millis(500));
            let first = match rx.recv_timeout(wait) {
                Ok(m) => Some(m),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            };
            for m in first
                .into_iter()
                .chain(std::iter::from_fn(|| rx.try_recv().ok()))
            {
                match m {
                    In::Changed(p) => {
                        if let Some(r) = rel(&p) {
                            src.changed(&r, std::time::Instant::now());
                        }
                    }
                    In::Lost => src.lost_track(),
                    In::Control(Msg::Credit { bytes }) => src.grant(bytes),
                    In::Control(Msg::Want { path, sha256 }) => src.want(path, sha256),
                    In::Control(Msg::Rescan) => src.request_rescan(),
                    In::Control(_) => {}
                    In::End => return,
                }
            }
        }
    });
    Ok((frames_r, control_w))
}

/// How long a live share that ended or couldn't start waits before the next try.
const RETRY: std::time::Duration = std::time::Duration::from_secs(10);

/// The watcher's live shares: started as their envs run, stopped and started again as they
/// stop, change or end, and recorded for `status` and the UI.
#[derive(Default)]
pub struct Relays {
    running: HashMap<(String, String), (Spec, Relay)>,
    /// Shares that wait (their source isn't running, a side ended): what status shows, and
    /// when to try again.
    waiting: HashMap<(String, String), (Spec, LiveStatus, std::time::Instant)>,
    saved: Option<BTreeMap<String, Vec<LiveStatus>>>,
}

impl Relays {
    /// Stop every share (the watcher hands over, or no env runs).
    pub fn clear(&mut self) {
        self.running.clear();
        self.waiting.clear();
    }

    pub fn keep(&mut self, ctx: &Ctx, running: &[String]) {
        let now = std::time::Instant::now();
        let specs = wanted(ctx, running);
        for (env, name) in take_rescans(&ctx.paths) {
            if let Some((_, r)) = self.running.get(&(env, name)) {
                r.rescan();
            }
        }
        // A share that ended, changed or is no longer wanted stops; one that ended says why.
        let ended: Vec<(String, String)> = self
            .running
            .iter()
            .filter(|(_, (spec, r))| {
                !r.alive() || !specs.iter().any(|(s, b)| b.is_none() && s == spec)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in ended {
            if let Some((spec, r)) = self.running.remove(&k)
                && !r.alive()
            {
                let mut st = r.status();
                st.state = State::Ended;
                self.waiting.insert(k, (spec, st, now + RETRY));
            }
        }
        self.waiting.retain(|k, _| {
            specs
                .iter()
                .any(|(s, _)| (s.env.clone(), s.name.clone()) == *k)
        });
        for (spec, blocked) in &specs {
            let key = (spec.env.clone(), spec.name.clone());
            let base = LiveStatus {
                name: spec.name.clone(),
                from: spec.source.shown(),
                ..LiveStatus::default()
            };
            if let Some((state, error)) = blocked {
                let st = LiveStatus {
                    state: *state,
                    error: error.clone(),
                    ..base
                };
                self.waiting.insert(key, (spec.clone(), st, now));
                continue;
            }
            if self.running.contains_key(&key)
                || self
                    .waiting
                    .get(&key)
                    .is_some_and(|(s, _, at)| s == spec && *at > now)
            {
                continue;
            }
            match Relay::start(&ctx.rt, spec) {
                Ok(r) => {
                    out!(
                        "{} share `{}` of `{}` started",
                        Utc::now(),
                        spec.name,
                        spec.env
                    );
                    self.waiting.remove(&key);
                    self.running.insert(key, (spec.clone(), r));
                }
                Err(n) => {
                    let st = LiveStatus {
                        state: n.state,
                        error: n.error,
                        ..base
                    };
                    self.waiting.insert(key, (spec.clone(), st, now + RETRY));
                }
            }
        }
        let mut by_env: BTreeMap<String, Vec<LiveStatus>> = BTreeMap::new();
        for ((env, _), (_, r)) in &self.running {
            by_env.entry(env.clone()).or_default().push(r.status());
        }
        for ((env, _), (_, st, _)) in &self.waiting {
            by_env.entry(env.clone()).or_default().push(st.clone());
        }
        for list in by_env.values_mut() {
            list.sort_by(|a, b| a.name.cmp(&b.name));
        }
        if self.saved.as_ref() != Some(&by_env) {
            let _ = save(&ctx.paths, &by_env);
            self.saved = Some(by_env);
        }
    }
}

/// The live shares the running envs receive: each with the reason it can't run yet, if any.
/// Why a wanted share can't run yet: the state status shows, and what was said.
pub type Blocked = Option<(State, Option<String>)>;

pub fn wanted(ctx: &Ctx, running: &[String]) -> Vec<(Spec, Blocked)> {
    let mut out = Vec::new();
    for env in running {
        let Ok(f) = crate::config::EnvFile::load(&ctx.paths, env) else {
            continue;
        };
        for (name, share) in &f.cfg.shares {
            let Ok(mut source) = share.source() else {
                continue;
            };
            let blocked = match &source {
                Source::Env { env: src, .. } if src == env => continue,
                Source::Env { env: src, .. } if !running.contains(src) => {
                    Some((State::Waiting, None))
                }
                Source::Env { .. } => None,
                // Checked at every start as a share is: inside home, never a key folder.
                Source::Folder(p) => {
                    match crate::shares::checked(&ctx.paths, name, &p.to_string_lossy()) {
                        Ok(real) => {
                            source = Source::Folder(real);
                            None
                        }
                        Err(e) => {
                            Some((State::Ended, Some(crate::text::display(&format!("{e:#}")))))
                        }
                    }
                }
            };
            out.push((
                Spec {
                    env: env.clone(),
                    name: name.clone(),
                    source,
                    include: share.include.clone(),
                    exclude: share.exclude.clone(),
                },
                blocked,
            ));
        }
    }
    out
}

fn status_path(paths: &Paths) -> std::path::PathBuf {
    paths.data.join("live.json")
}

fn rescan_path(paths: &Paths) -> std::path::PathBuf {
    paths.data.join("live-rescan")
}

/// Record what the watcher's live shares are doing, by receiving env.
pub fn save(paths: &Paths, by_env: &BTreeMap<String, Vec<LiveStatus>>) -> Result<()> {
    crate::paths::write_private(&status_path(paths), &serde_json::to_vec(by_env)?)
}

/// The live shares env `env` receives, as the running watcher last recorded them; none when
/// no watcher runs, as the file outlives one that was killed.
pub fn statuses(paths: &Paths, env: &str) -> Vec<LiveStatus> {
    if !crate::watch::running(paths) {
        return Vec::new();
    }
    std::fs::read(status_path(paths))
        .ok()
        .and_then(|b| serde_json::from_slice::<BTreeMap<String, Vec<LiveStatus>>>(&b).ok())
        .and_then(|mut m| m.remove(env))
        .unwrap_or_default()
}

/// Ask the watcher to list share `name` of `env` again.
pub fn request_rescan(paths: &Paths, env: &str, name: &str) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(rescan_path(paths))
        .context("ask the watcher to list again")?;
    writeln!(f, "{env}/{name}")?;
    Ok(())
}

/// The rescans asked for since the last call, as (env, name).
pub fn take_rescans(paths: &Paths) -> Vec<(String, String)> {
    let p = rescan_path(paths);
    let Ok(text) = std::fs::read_to_string(&p) else {
        return Vec::new();
    };
    let _ = std::fs::remove_file(&p);
    text.lines()
        .filter_map(|l| l.split_once('/'))
        .map(|(e, n)| (e.to_string(), n.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use luoto_shared::live::Kind;

    fn file(body: &[u8]) -> Entry {
        Entry {
            path: "a.py".into(),
            kind: Kind::File,
            mode: 0o644,
            size: body.len() as u64,
            mtime_ns: 0,
            sha256: hex::encode(Sha256::digest(body)),
            target: String::new(),
        }
    }

    #[test]
    fn bytes_cross_only_as_listed_and_hashed() {
        let mut c = Check::default();
        let e = file(b"print(1)");
        assert_eq!(c.frame(&Frame::Data(b"stray")), Verdict::Drop);
        assert_eq!(
            c.frame(&Frame::Msg(Msg::Bytes(e.clone()))),
            Verdict::Forward
        );
        assert_eq!(c.frame(&Frame::Data(b"print(1)")), Verdict::Forward);
        let ok = Msg::Sent {
            sha256: e.sha256.clone(),
        };
        assert_eq!(c.frame(&Frame::Msg(ok.clone())), Verdict::Forward);

        assert_eq!(
            c.frame(&Frame::Msg(Msg::Bytes(e.clone()))),
            Verdict::Forward
        );
        assert_eq!(c.frame(&Frame::Data(b"print(2)")), Verdict::Forward);
        assert_eq!(
            c.frame(&Frame::Msg(ok)),
            Verdict::Abort,
            "the bytes didn't hash"
        );

        assert_eq!(
            c.frame(&Frame::Msg(Msg::Bytes(e.clone()))),
            Verdict::Forward
        );
        assert_eq!(
            c.frame(&Frame::Data(b"print(1) and more")),
            Verdict::Abort,
            "more than listed"
        );
    }

    #[test]
    fn paths_out_of_the_share_never_cross() {
        let mut c = Check::default();
        let bad = Entry {
            path: "../escape".into(),
            ..file(b"x")
        };
        assert!(matches!(
            c.frame(&Frame::Msg(Msg::Entry(bad))),
            Verdict::Bad(_)
        ));
        assert!(matches!(
            c.frame(&Frame::Msg(Msg::Gone {
                path: "/etc/passwd".into()
            })),
            Verdict::Bad(_)
        ));
        assert_eq!(
            c.frame(&Frame::Msg(Msg::Want {
                path: "a".into(),
                sha256: String::new()
            })),
            Verdict::Drop,
            "a watching side never sends a request on"
        );
    }

    #[test]
    fn a_rescan_is_asked_for_through_a_file_the_watcher_takes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        std::fs::create_dir_all(&paths.data).unwrap();
        request_rescan(&paths, "prod", "code").unwrap();
        request_rescan(&paths, "prod", "docs").unwrap();
        assert_eq!(
            take_rescans(&paths),
            [
                ("prod".to_string(), "code".to_string()),
                ("prod".to_string(), "docs".to_string())
            ]
        );
        assert!(take_rescans(&paths).is_empty());
    }
}

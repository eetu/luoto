//! The background watcher's relay of live shares (`shares.rs`). For each share whose two ends
//! run: `sandbox live-watch` in the source env and `sandbox live-apply` in the receiving env,
//! each one long-lived `exec`, joined here. Every frame from the watching side is checked
//! (`Check`) before it crosses; a file's bytes stay in memory, never on disk or in a log.
//!
//! Never one env waits on the other: the watching side sends no more than the credit granted
//! here, which comes back for every byte it sent once the receiving side has taken what of it
//! goes on, so what is read from it is always taken at once; what goes back to it (credit,
//! requests) has a thread of its own. Nothing here trusts the watching side to keep to that: a
//! side that sends past its credit, or past the share's caps, is ended or refused here.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared::frame::{Decoder, MAX_FRAME};
use shared::live::source::{Caps, Filter, Source as Watched};
use shared::live::{self, Entry, Frame, Msg, check_entry, check_path};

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
/// The longest one of those, in characters.
const ITEM_MAX: usize = 200;
/// The most requests waiting for the watching side: one per file a listing holds, and some.
/// A side that lets more pile up isn't reading them, and is ended.
const BACKLOG_MAX: usize = 200_000 + 1024;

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

/// Where a live share is, for `umpio status` and the UI.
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
    /// When a mount was last found ended: `up` waits past an end from before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<DateTime<Utc>>,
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

/// The host's check of what the watching side sends: plain paths, no more entries or bytes
/// than the share's caps, a file's bytes only between its `Bytes` and `Sent`, only for a file
/// as it was listed and still is, never more than it listed, and a hash that matches.
///
/// The caps bound what the receiving side may hold, which is more than what is listed: the
/// folders it makes above an entry, a folder said gone that still holds something, and a
/// file's bytes as last written until another is or it is said gone.
#[derive(Default)]
pub struct Check {
    receiving: Option<(Entry, u64, Sha256)>,
    /// What the receiving side may hold, by path: what the watching side listed and hasn't
    /// said gone, and the folders above each.
    listed: BTreeMap<String, Listed>,
    /// The bytes it may hold.
    total: u64,
    caps: Caps,
}

/// What the receiving side may hold at a path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Listed {
    /// A file's size and hash as listed; none for a folder or link.
    size: u64,
    sha256: String,
    /// The bytes of the file last written there.
    held: u64,
}

impl Listed {
    fn counted(&self) -> u64 {
        self.size.max(self.held)
    }
}

/// The folders above `path`, outermost first.
fn above(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(i, _)| &path[..i])
}

impl Check {
    /// `e` as listed, with the folders above it, unless that takes the share past its caps.
    fn list(&mut self, e: &Entry) -> Verdict {
        let was = self.listed.get(&e.path).cloned();
        let new = above(&e.path)
            .filter(|f| !self.listed.contains_key(*f))
            .count()
            + usize::from(was.is_none());
        if new > 0 && self.listed.len() + new > self.caps.files {
            return Verdict::Skipped(format!("{} (past the share's file count)", e.path));
        }
        let now = Listed {
            size: if e.kind == live::Kind::File {
                e.size
            } else {
                0
            },
            sha256: e.sha256.clone(),
            held: was.as_ref().map_or(0, |w| w.held),
        };
        let total = self
            .total
            .saturating_sub(was.as_ref().map_or(0, Listed::counted))
            + now.counted();
        if total > self.caps.bytes {
            return Verdict::Skipped(format!("{} (past the share's size)", e.path));
        }
        for f in above(&e.path) {
            self.listed.entry(f.to_string()).or_default();
        }
        self.listed.insert(e.path.clone(), now);
        self.total = total;
        Verdict::Forward
    }

    /// `path` no longer listed, unless it is a folder still holding something listed: the
    /// receiving side removes a folder only once it is empty.
    fn unlist(&mut self, path: &str) {
        let prefix = format!("{path}/");
        let holds = self
            .listed
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix));
        if !holds && let Some(l) = self.listed.remove(path) {
            self.total = self.total.saturating_sub(l.counted());
        }
    }

    /// Whether file `e` is listed so.
    fn as_listed(&self, e: &Entry) -> bool {
        self.listed
            .get(&e.path)
            .is_some_and(|l| l.size == e.size && l.sha256 == e.sha256)
    }

    /// The receiving side now holds `size` bytes at `path`.
    fn hold(&mut self, path: &str, size: u64) {
        if let Some(l) = self.listed.get_mut(path) {
            let before = l.counted();
            l.held = size;
            self.total = self.total.saturating_sub(before) + l.counted();
        }
    }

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
                    Ok(()) => self.list(e),
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Gone { path } => match check_path(path) {
                    Ok(()) => {
                        self.unlist(path);
                        Verdict::Forward
                    }
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Bytes(e) => match check_entry(e) {
                    Ok(()) => {
                        let as_listed = e.kind == live::Kind::File && self.as_listed(e);
                        if !as_listed {
                            return Verdict::Bad(format!(
                                "{}: bytes of a file not listed so",
                                e.path
                            ));
                        }
                        self.receiving = Some((e.clone(), 0, Sha256::new()));
                        Verdict::Forward
                    }
                    Err(why) => Verdict::Bad(why),
                },
                Msg::Sent { sha256 } => match self.receiving.take() {
                    // Still as listed: one said gone or listed anew since its `Bytes` lands no
                    // file.
                    Some((e, written, h)) => {
                        let whole = written == e.size && e.sha256 == *sha256;
                        if whole && self.as_listed(&e) && hex::encode(h.finalize()) == *sha256 {
                            self.hold(&e.path, e.size);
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
    control: Control,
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

/// `item` as a status lists it: shown safely, and no longer than [`ITEM_MAX`] characters.
fn item(item: &str) -> String {
    let shown = crate::text::display(item);
    if shown.chars().count() <= ITEM_MAX {
        return shown;
    }
    let mut short: String = shown.chars().take(ITEM_MAX).collect();
    short.push('…');
    short
}

impl LiveStatus {
    fn skip(&mut self, what: String) {
        self.skipped_total += 1;
        if self.skipped.len() < LIST_CAP {
            self.skipped.push(item(&what));
        }
    }

    fn fail(&mut self, what: String) {
        self.failed_total += 1;
        if self.failed.len() < LIST_CAP {
            self.failed.push(item(&what));
        }
    }
}

/// What goes back to the watching side: the credit owed so far, or a message.
enum Back {
    Credit,
    Msg(Msg),
}

/// The way back to the watching side. Credit gathers into one message however often it is
/// returned; requests queue, and past [`BACKLOG_MAX`] of them the side isn't reading and the
/// relay ends.
#[derive(Clone)]
struct Control {
    tx: mpsc::Sender<Back>,
    queued: Arc<AtomicUsize>,
    owed: Arc<AtomicU64>,
    credit_sent: Arc<AtomicBool>,
}

impl Control {
    fn new() -> (Control, mpsc::Receiver<Back>) {
        let (tx, rx) = mpsc::channel();
        let c = Control {
            tx,
            queued: Arc::default(),
            owed: Arc::default(),
            credit_sent: Arc::default(),
        };
        (c, rx)
    }

    /// Return `bytes` of credit; whether the way back is still open.
    fn credit(&self, bytes: u64) -> bool {
        self.owed.fetch_add(bytes, Ordering::SeqCst);
        self.credit_sent.swap(true, Ordering::SeqCst) || self.tx.send(Back::Credit).is_ok()
    }

    /// Send `msg`; false when the way back is closed or the side has left too much unread.
    fn send(&self, msg: Msg) -> bool {
        if self.queued.fetch_add(1, Ordering::SeqCst) >= BACKLOG_MAX {
            return false;
        }
        self.tx.send(Back::Msg(msg)).is_ok()
    }

    /// The message `back` stands for, as it is written: none for credit already sent.
    fn take(&self, back: Back) -> Option<Msg> {
        match back {
            Back::Credit => {
                self.credit_sent.store(false, Ordering::SeqCst);
                let bytes = self.owed.swap(0, Ordering::SeqCst);
                (bytes > 0).then_some(Msg::Credit { bytes })
            }
            Back::Msg(m) => {
                self.queued.fetch_sub(1, Ordering::SeqCst);
                Some(m)
            }
        }
    }
}

/// Spend `spent` bytes of what the watching side may still send (`allowed`); false when it sent
/// past what it was granted, which ends the relay.
fn spend(allowed: &Mutex<u64>, spent: u64) -> bool {
    allowed.lock().is_ok_and(|mut a| {
        let ok = spent <= *a;
        *a = a.saturating_sub(spent);
        ok
    })
}

/// `spent` bytes of credit back to the watching side, once what they carried was taken; false
/// when the way back is closed.
fn give_back(allowed: &Mutex<u64>, control: &Control, spent: u64) -> bool {
    if let Ok(mut a) = allowed.lock() {
        *a = a.saturating_add(spent);
    }
    control.credit(spent)
}

/// Where files' bytes stand, by path: on their way to the receiving side (the hash sent), and
/// last written there, to tell a file the receiving env changed itself. Only paths still
/// listed: one said gone leaves both, so neither outgrows the share.
#[derive(Default)]
struct Delivery {
    inflight: HashMap<String, String>,
    delivered: HashMap<String, String>,
}

impl Delivery {
    fn gone(&mut self, path: &str) {
        self.inflight.remove(path);
        self.delivered.remove(path);
    }

    /// The receiving side wrote `path` over a file whose hash was `was`: whether that file was
    /// one the receiving env had changed itself.
    fn done(&mut self, path: String, was: Option<String>) -> bool {
        let sent = self.inflight.remove(&path);
        let overwritten =
            was.is_some_and(|was| self.delivered.get(&path).is_some_and(|last| *last != was));
        if let Some(sent) = sent {
            self.delivered.insert(path, sent);
        }
        overwritten
    }
}

/// What the receiving side answered: a request on to the watching side, a result to status.
/// False when the relay ends: the watching side left too many requests unread.
fn on_receiver(
    m: Msg,
    control: &Control,
    status: &Mutex<LiveStatus>,
    delivery: &Mutex<Delivery>,
) -> bool {
    match m {
        Msg::Need { path, sha256 } if check_path(&path).is_ok() => {
            return control.send(Msg::Want { path, sha256 });
        }
        Msg::Done { path, was } => {
            let overwritten = delivery.lock().is_ok_and(|mut d| d.done(path, was));
            if let Ok(mut s) = status.lock() {
                s.written += 1;
                s.overwritten += u64::from(overwritten);
                s.last_change = Some(Utc::now());
            }
        }
        Msg::Failed { path, error } => {
            if let Ok(mut d) = delivery.lock() {
                d.inflight.remove(&path);
            }
            if let Ok(mut s) = status.lock() {
                s.fail(format!("{path}: {error}"));
            }
        }
        _ => {}
    }
    true
}

/// What the watching side sent that `dec` holds, checked: the frames to pass on to the
/// receiving side, with what goes to status as it is read; `Err` for a stream that isn't one.
fn from_source(
    dec: &mut Decoder,
    check: &mut Check,
    status: &Mutex<LiveStatus>,
    delivery: &Mutex<Delivery>,
) -> std::result::Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let body = match dec.next_frame() {
            Ok(Some(b)) => b.to_vec(),
            Ok(None) => return Ok(out),
            Err(_) => return Err(()),
        };
        let frame = live::decode(&body).map_err(|_| ())?;
        let receiving = check.receiving.as_ref().map(|(e, _, _)| e.path.clone());
        let verdict = check.frame(&frame);
        let mut s = status.lock().map_err(|_| ())?;
        let mut d = delivery.lock().map_err(|_| ())?;
        // A file whose bytes are dropped is no longer on its way.
        let dropped = |d: &mut Delivery| {
            if let Some(p) = &receiving {
                d.inflight.remove(p);
            }
        };
        match verdict {
            Verdict::Forward => {
                match &frame {
                    Frame::Msg(Msg::Bytes(e)) => {
                        d.inflight.insert(e.path.clone(), e.sha256.clone());
                    }
                    Frame::Msg(Msg::Gone { path }) if !check.listed.contains_key(path) => {
                        d.gone(path);
                    }
                    Frame::Msg(Msg::Abort) => dropped(&mut d),
                    _ => {}
                }
                let _ = shared::frame::encode(&body, &mut out);
            }
            Verdict::Abort => {
                dropped(&mut d);
                out.extend(encode(&Msg::Abort));
            }
            Verdict::Drop => {}
            Verdict::Skipped(what) => s.skip(what),
            Verdict::Listing => s.state = State::Listing,
            Verdict::Listed | Verdict::Idle => s.state = State::Live,
            Verdict::Bad(why) => s.fail(why),
        }
    }
}

/// What the receiving side answered that `dec` holds; `Err` for a stream that isn't one.
fn from_receiver(dec: &mut Decoder) -> std::result::Result<Vec<Msg>, ()> {
    let mut out = Vec::new();
    loop {
        match dec.next_frame() {
            Ok(Some(body)) => {
                if let Ok(Frame::Msg(m)) = live::decode(body) {
                    out.push(m);
                }
            }
            Ok(None) => return Ok(out),
            Err(_) => return Err(()),
        }
    }
}

/// One read of the watching side's stream, as the relay takes it: the checked frames to pass
/// on and the credit the read spent; `Err` with why for a side that sent past its credit or a
/// stream that isn't one, which ends the relay.
fn take_read(
    bytes: &[u8],
    allowed: &Mutex<u64>,
    dec: &mut Decoder,
    check: &mut Check,
    status: &Mutex<LiveStatus>,
    delivery: &Mutex<Delivery>,
) -> std::result::Result<(Vec<u8>, u64), &'static str> {
    let spent = bytes.len() as u64;
    if !spend(allowed, spent) {
        return Err("sent past its credit");
    }
    dec.push(bytes);
    let out = from_source(dec, check, status, delivery).map_err(|()| "a stream that isn't one")?;
    Ok((out, spent))
}

/// One read of the receiving side's answers, as the relay takes it; `Err` with why for a
/// stream that isn't one, or a watching side that leaves its requests unread, which ends the
/// relay.
fn take_answers(
    bytes: &[u8],
    dec: &mut Decoder,
    control: &Control,
    status: &Mutex<LiveStatus>,
    delivery: &Mutex<Delivery>,
) -> std::result::Result<(), &'static str> {
    dec.push(bytes);
    let replies = from_receiver(dec).map_err(|()| "the receiving side's stream isn't one")?;
    if replies
        .into_iter()
        .all(|m| on_receiver(m, control, status, delivery))
    {
        Ok(())
    } else {
        Err("requests left unread")
    }
}

/// Join a watching side (its frames read from `a_out`, credit and requests written to `a_in`)
/// to a receiving side (frames written to `b_in`, its answers read from `b_out`), a thread for
/// each. The first to end ends the relay (`ended`), what the sides said (`errors`) its status's
/// error. The way back to the watching side.
fn join(
    mut a_out: impl Read + Send + 'static,
    mut a_in: impl Write + Send + 'static,
    mut b_out: impl Read + Send + 'static,
    mut b_in: impl Write + Send + 'static,
    ended: Arc<AtomicBool>,
    status: Arc<Mutex<LiveStatus>>,
    errors: Arc<Mutex<Vec<String>>>,
) -> Control {
    let (control, control_rx) = Control::new();
    // Each read's frames to pass on, and how many bytes of credit the read spent.
    let (data_tx, data_rx) = mpsc::channel::<(Vec<u8>, u64)>();
    // What the watching side may still send: credit granted and not yet spent.
    let allowed = Arc::new(Mutex::new(WINDOW));
    let delivery: Arc<Mutex<Delivery>> = Arc::default();

    let end = {
        let status = status.clone();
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
    let _ = control.credit(WINDOW);
    std::thread::spawn({
        let (end, control) = (end.clone(), control.clone());
        move || {
            for back in control_rx {
                let Some(msg) = control.take(back) else {
                    continue;
                };
                if a_in.write_all(&encode(&msg)).is_err() || a_in.flush().is_err() {
                    break;
                }
            }
            end();
        }
    });

    // The watching side's frames, checked, to the receiving side's writer. Every byte it
    // sends spends credit; one that sends past what it was granted is ended.
    std::thread::spawn({
        let (status, end, delivery, allowed) = (
            status.clone(),
            end.clone(),
            delivery.clone(),
            allowed.clone(),
        );
        move || {
            let mut dec = Decoder::new(MAX_FRAME);
            let mut check = Check::default();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = match a_out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let Ok(chunk) = take_read(
                    &buf[..n],
                    &allowed,
                    &mut dec,
                    &mut check,
                    &status,
                    &delivery,
                ) else {
                    break;
                };
                if data_tx.send(chunk).is_err() {
                    break;
                }
            }
            end();
        }
    });

    // Into the receiving side; each read's credit back once what of it goes on is taken.
    std::thread::spawn({
        let (control, end) = (control.clone(), end.clone());
        move || {
            for (chunk, spent) in data_rx {
                if !chunk.is_empty() && (b_in.write_all(&chunk).is_err() || b_in.flush().is_err()) {
                    break;
                }
                if !give_back(&allowed, &control, spent) {
                    break;
                }
            }
            end();
        }
    });

    // What the receiving side answers: requests on to the watching side, results to status.
    std::thread::spawn({
        let control = control.clone();
        move || {
            let mut dec = Decoder::new(MAX_FRAME);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match b_out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if take_answers(&buf[..n], &mut dec, &control, &status, &delivery).is_err() {
                    break;
                }
            }
            end();
        }
    });
    control
}

/// What the watching side of a folder of this machine leaves out: the share's globs, and every
/// key folder wherever it is.
fn folder_filter(spec: &Spec) -> Filter {
    Filter {
        exclude: spec.exclude.clone(),
        include: spec.include.clone(),
        never: crate::shares::KEYS.iter().map(|k| k.to_string()).collect(),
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
        let ended = Arc::new(AtomicBool::new(false));
        let mut children = Vec::new();
        let (a_out, a_in, a_err): (Box<dyn Read + Send>, Box<dyn Write + Send>, _) = match &spec
            .source
        {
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
                let (out, inp) = folder_source(root.clone(), folder_filter(spec), ended.clone())?;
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
                ended.store(true, Ordering::Relaxed);
                for mut c in children {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                return Err(e);
            }
        };
        let (b_out, b_in, b_err) = (
            b.stdout.take().context("stdout")?,
            b.stdin.take().context("stdin")?,
            b.stderr.take().context("stderr")?,
        );
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let control = join(
            a_out,
            a_in,
            b_out,
            b_in,
            ended.clone(),
            status.clone(),
            errors.clone(),
        );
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

    /// List the source folder again (`umpio share sync`).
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
/// is, and what the relay sends it written to another. Both pipes closing ends it, and so does
/// the relay ending (`ended`), which a quiet folder would otherwise never notice.
fn folder_source(
    root: std::path::PathBuf,
    filter: Filter,
    ended: Arc<AtomicBool>,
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
                    let Ok(msgs) = from_receiver(&mut dec) else {
                        break;
                    };
                    for m in msgs {
                        let _ = tx.send(In::Control(m));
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
            if ended.load(Ordering::Relaxed) {
                return;
            }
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
                    In::Control(m) => src.from_host(m),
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

    /// Run the shares `running` envs' configs (`cfgs`, read for this look) name, but none
    /// whose folder a mount holds (`mounts.busy`), and record how each share is doing,
    /// mounts' included.
    pub fn keep(
        &mut self,
        ctx: &Ctx,
        running: &[String],
        cfgs: &crate::config::Configs,
        mounts: &crate::mounts::Seen,
    ) {
        let now = std::time::Instant::now();
        let mut wanted = wanted(&ctx.paths, running, cfgs);
        wanted
            .specs
            .retain(|(s, _)| !mounts.busy.contains(&(s.env.clone(), s.name.clone())));
        for (env, name) in take_rescans(&ctx.paths) {
            if let Some((_, r)) = self.running.get(&(env, name)) {
                r.rescan();
            }
        }
        // A share removed from its env's config: its relay stops first (its helpers killed),
        // so nothing writes its folder after the folder goes.
        for (env, name) in self.drop_removed(&wanted, running) {
            // Removed in the env, it would go from this machine through the mount.
            if mounts.busy.contains(&(env.clone(), name.clone())) {
                continue;
            }
            let target = crate::shares::in_env(&name);
            let _ = ctx.rt.run(
                exec(&crate::names::dev(&env))
                    .user(UID)
                    .argv(["rm", "-rf", "--", &target]),
            );
            out!("{} share `{name}` of `{env}` removed", Utc::now());
        }
        for spec in self.due(&wanted, now) {
            let key = (spec.env.clone(), spec.name.clone());
            match Relay::start(&ctx.rt, &spec) {
                Ok(r) => {
                    out!(
                        "{} share `{}` of `{}` started",
                        Utc::now(),
                        spec.name,
                        spec.env
                    );
                    self.waiting.remove(&key);
                    self.running.insert(key, (spec, r));
                }
                Err(n) => {
                    let st = LiveStatus {
                        state: n.state,
                        error: n.error,
                        ..base_status(&spec)
                    };
                    self.waiting.insert(key, (spec, st, now + RETRY));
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
        for (env, st) in &mounts.statuses {
            by_env.entry(env.clone()).or_default().push(st.clone());
        }
        for list in by_env.values_mut() {
            list.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.record(&ctx.paths, by_env);
    }

    /// Save the shares' status when it changed; one that didn't save is tried again next time.
    fn record(&mut self, paths: &Paths, by_env: BTreeMap<String, Vec<LiveStatus>>) {
        if self.saved.as_ref() == Some(&by_env) {
            return;
        }
        match save(paths, &by_env) {
            Ok(()) => self.saved = Some(by_env),
            Err(e) => out!("{} live shares' status not recorded: {e:#}", Utc::now()),
        }
    }

    /// Forget the shares [`removed`] names, their relays stopped: what the caller removes
    /// from the receiving envs.
    fn drop_removed(&mut self, wanted: &Wanted, running: &[String]) -> Vec<(String, String)> {
        let had: Vec<(String, String, Source)> = self
            .running
            .values()
            .map(|(s, _)| s)
            .chain(self.waiting.values().map(|(s, _, _)| s))
            .map(|s| (s.env.clone(), s.name.clone(), s.source.clone()))
            .collect();
        let gone = removed(&had, wanted, running);
        for key in &gone {
            self.running.remove(key);
            self.waiting.remove(key);
        }
        gone
    }

    /// Stop the relays that ended, changed or are no longer wanted (one that ended waits
    /// [`RETRY`], saying why), record the shares that can't run yet, and give the shares to
    /// start now. An env whose file couldn't be read keeps its relays as they are.
    fn due(&mut self, wanted: &Wanted, now: std::time::Instant) -> Vec<Spec> {
        let unread = |env: &str| wanted.unread.iter().any(|e| e == env);
        let ended: Vec<(String, String)> = self
            .running
            .iter()
            .filter(|((env, _), (spec, r))| {
                !r.alive()
                    || (!unread(env) && !wanted.specs.iter().any(|(s, b)| b.is_none() && s == spec))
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
        self.waiting.retain(|(env, name), _| {
            unread(env)
                || wanted
                    .specs
                    .iter()
                    .any(|(s, _)| s.env == *env && s.name == *name)
        });
        let mut due = Vec::new();
        for (spec, blocked) in &wanted.specs {
            let key = (spec.env.clone(), spec.name.clone());
            if let Some((state, error)) = blocked {
                let st = LiveStatus {
                    state: *state,
                    error: error.clone(),
                    ..base_status(spec)
                };
                self.waiting.insert(key, (spec.clone(), st, now));
                continue;
            }
            let retry_later = self
                .waiting
                .get(&key)
                .is_some_and(|(s, _, at)| s == spec && *at > now);
            if !self.running.contains_key(&key) && !retry_later {
                due.push(spec.clone());
            }
        }
        due
    }
}

/// A share's status before anything is known of it.
fn base_status(spec: &Spec) -> LiveStatus {
    LiveStatus {
        name: spec.name.clone(),
        from: spec.source.shown(),
        ..LiveStatus::default()
    }
}

/// Why a wanted share can't run yet: the state status shows, and what was said.
pub type Blocked = Option<(State, Option<String>)>;

/// The live shares the running envs receive, each with why it can't run yet, if it can't; and
/// the running envs whose file couldn't be read (a typo, a save in progress), whose shares are
/// left as they are.
#[derive(Debug, Default)]
pub struct Wanted {
    pub specs: Vec<(Spec, Blocked)>,
    pub unread: Vec<String>,
}

pub fn wanted(paths: &Paths, running: &[String], cfgs: &crate::config::Configs) -> Wanted {
    let mut out = Wanted::default();
    for env in running {
        let Some(Some(cfg)) = cfgs.get(env) else {
            out.unread.push(env.clone());
            continue;
        };
        for (name, share) in cfg.shares.iter().filter(|(_, s)| !s.mount) {
            out.specs
                .extend(wanted_share(paths, running, env, name, share));
        }
    }
    out
}

/// Share `name` of env `env` as the watcher runs it, with why it can't run yet; none when it
/// names no folder to read (a source that doesn't parse, or the env itself).
fn wanted_share(
    paths: &Paths,
    running: &[String],
    env: &str,
    name: &str,
    share: &crate::shares::Share,
) -> Option<(Spec, Blocked)> {
    let mut source = share.source().ok()?;
    let blocked = match &source {
        Source::Env { env: src, .. } if src == env => return None,
        Source::Env { env: src, .. } => env_source_blocked(paths, running, src),
        // Checked at every start as a share is: inside home, never a key folder.
        Source::Folder(p) => match crate::shares::checked(paths, name, &p.to_string_lossy()) {
            Ok(real) => {
                source = Source::Folder(real);
                None
            }
            Err(e) => Some((State::Ended, Some(crate::text::display(&format!("{e:#}"))))),
        },
    };
    let spec = Spec {
        env: env.to_string(),
        name: name.to_string(),
        source,
        include: share.include.clone(),
        exclude: share.exclude.clone(),
    };
    Some((spec, blocked))
}

/// Why a share from env `src` can't run yet, if it can't: there is no such env (its `error`
/// says so, for status to name), or it isn't running.
fn env_source_blocked(paths: &Paths, running: &[String], src: &str) -> Blocked {
    if !paths.env_config(src).exists() {
        Some((State::Waiting, Some(format!("no env `{src}`"))))
    } else if !running.iter().any(|r| r == src) {
        Some((State::Waiting, None))
    } else {
        None
    }
}

/// The shares of running envs (`running`) the watcher had (`had`) that their env's config no
/// longer names, or names from elsewhere now: their folder goes from the receiving env. An env
/// whose file couldn't be read keeps every share.
fn removed(
    had: &[(String, String, Source)],
    wanted: &Wanted,
    running: &[String],
) -> Vec<(String, String)> {
    // A folder of this machine is the same share however its path is written (checked, it is
    // the real one); another env's folder is the same only as written.
    let same = |a: &Source, b: &Source| match (a, b) {
        (Source::Folder(_), Source::Folder(_)) => true,
        _ => a == b,
    };
    had.iter()
        .filter(|(env, _, _)| running.contains(env) && !wanted.unread.contains(env))
        .filter(|(env, name, source)| {
            !wanted
                .specs
                .iter()
                .any(|(s, _)| s.env == *env && s.name == *name && same(&s.source, source))
        })
        .map(|(env, name, _)| (env.clone(), name.clone()))
        .collect()
}

/// The script that removes from a folder (its first argument) every entry but `keep`'s: a
/// share's name is lowercase letters, digits, `-` and `_`, so each is safe as a pattern. Links
/// go as links; nothing is followed.
fn prune_script(keep: &[&str]) -> String {
    let skip = if keep.is_empty() {
        String::new()
    } else {
        format!(r#"case "$d" in {}) continue ;; esac; "#, keep.join("|"))
    };
    // A folder goes by a name of its own: a mount point the env's kernel sees can't be renamed,
    // so a share mounted since `held` was read stays, and one mounted later is made on a new
    // folder. gVisor sees none: there a helper prunes (`mounts::prune`).
    format!(
        r#"cd "$1" 2>/dev/null && [ -w . ] || exit 0; n=0; for d in * .[!.]* ..?*; do [ -e "$d" ] || [ -L "$d" ] || continue; {skip}n=$((n+1)); t=".pruned-$$-$n"; mv -- "$d" "$t" 2>/dev/null && rm -rf -- "$t"; done"#
    )
}

/// The step that removes the folders in an env's `/shares` its config `cfg` doesn't name (shares
/// removed while it was stopped, or while no watcher ran), as the env's user. `up` runs it
/// best effort.
pub fn prune_step(
    cfg: &crate::config::EnvConfig,
    mounted: &std::collections::BTreeSet<String>,
) -> shared::provision::Step {
    let keep = pruned_but(cfg, mounted);
    shared::provision::Step::user(
        UID,
        shared::provision::sh_with(&prune_script(&keep), [crate::shares::IN_ENV]),
    )
}

/// The folders of `/shares` that stay: the config's shares and those `mounted`.
pub fn pruned_but<'a>(
    cfg: &'a crate::config::EnvConfig,
    mounted: &'a std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    cfg.shares
        .keys()
        .chain(mounted)
        .map(String::as_str)
        .filter(|n| crate::shares::valid_name(n))
        .collect()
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

#[cfg(all(test, unix))]
#[path = "relay_sim.rs"]
mod sim;

#[cfg(test)]
mod tests {
    use super::*;
    use shared::live::Kind;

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
            c.frame(&Frame::Msg(Msg::Entry(e.clone()))),
            Verdict::Forward
        );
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

        assert_eq!(c.frame(&Frame::Msg(Msg::Bytes(e))), Verdict::Forward);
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
    fn the_share_caps_hold_whatever_the_watching_side_sends() {
        let mut c = Check {
            caps: Caps {
                files: 2,
                bytes: 10,
            },
            ..Check::default()
        };
        let named = |path: &str, body: &[u8]| Entry {
            path: path.into(),
            ..file(body)
        };
        let entry = |e: &Entry| Frame::Msg(Msg::Entry(e.clone()));
        let (a, b, big) = (
            named("a", b"12345"),
            named("b", b"1234"),
            named("c", b"123456"),
        );
        assert_eq!(c.frame(&entry(&a)), Verdict::Forward);
        assert_eq!(c.frame(&entry(&b)), Verdict::Forward);
        assert!(
            matches!(c.frame(&entry(&named("d", b""))), Verdict::Skipped(_)),
            "count"
        );
        let gone = Frame::Msg(Msg::Gone { path: "b".into() });
        assert_eq!(c.frame(&gone), Verdict::Forward);
        assert!(matches!(c.frame(&entry(&big)), Verdict::Skipped(_)), "size");
        // Bytes only of a file as it was listed.
        assert!(matches!(
            c.frame(&Frame::Msg(Msg::Bytes(named("never", b"x")))),
            Verdict::Bad(_)
        ));
        let mut bigger = a.clone();
        bigger.size = 1 << 40;
        assert!(matches!(
            c.frame(&Frame::Msg(Msg::Bytes(bigger))),
            Verdict::Bad(_)
        ));
        assert_eq!(c.frame(&Frame::Msg(Msg::Bytes(a))), Verdict::Forward);
    }

    fn capped(files: usize, bytes: u64) -> Check {
        Check {
            caps: Caps { files, bytes },
            ..Check::default()
        }
    }

    fn named(path: &str, body: &[u8]) -> Entry {
        Entry {
            path: path.into(),
            ..file(body)
        }
    }

    fn folder(path: &str) -> Entry {
        Entry {
            kind: Kind::Dir,
            size: 0,
            sha256: String::new(),
            ..named(path, b"")
        }
    }

    /// `e`'s bytes, as the watching side sends them: the verdict on `Sent`.
    fn deliver(c: &mut Check, e: &Entry, body: &[u8]) -> Verdict {
        assert_eq!(
            c.frame(&Frame::Msg(Msg::Bytes(e.clone()))),
            Verdict::Forward
        );
        assert_eq!(c.frame(&Frame::Data(body)), Verdict::Forward);
        c.frame(&Frame::Msg(Msg::Sent {
            sha256: e.sha256.clone(),
        }))
    }

    #[test]
    fn folders_made_above_an_entry_count_toward_the_caps() {
        let deep = Frame::Msg(Msg::Entry(named("a/b/c", b"x")));
        assert!(matches!(capped(2, 100).frame(&deep), Verdict::Skipped(_)));
        let mut c = capped(3, 100);
        assert_eq!(c.frame(&deep), Verdict::Forward);
        assert_eq!(c.listed.keys().collect::<Vec<_>>(), ["a", "a/b", "a/b/c"]);
        let gone = |p: &str| Frame::Msg(Msg::Gone { path: p.into() });
        c.frame(&gone("a/b/c"));
        let other = Frame::Msg(Msg::Entry(named("x/y", b"")));
        assert!(
            matches!(c.frame(&other), Verdict::Skipped(_)),
            "the folders stay until said gone, as the receiving side keeps them"
        );
        c.frame(&gone("a/b"));
        c.frame(&gone("a"));
        assert!(c.listed.is_empty());
        assert_eq!(c.frame(&other), Verdict::Forward);
    }

    #[test]
    fn a_folder_said_gone_keeps_counting_what_it_still_holds() {
        let mut c = capped(10, 100);
        let f = named("a/f", b"12345");
        c.frame(&Frame::Msg(Msg::Entry(folder("a"))));
        c.frame(&Frame::Msg(Msg::Entry(f.clone())));
        assert_eq!(deliver(&mut c, &f, b"12345"), Verdict::Forward);
        c.frame(&Frame::Msg(Msg::Gone { path: "a".into() }));
        assert!(c.listed.contains_key("a") && c.listed.contains_key("a/f"));
        assert_eq!(c.total, 5);
    }

    #[test]
    fn bytes_written_count_until_another_file_or_gone() {
        let mut c = capped(10, 10);
        let a = named("a", b"12345678");
        c.frame(&Frame::Msg(Msg::Entry(a.clone())));
        assert_eq!(deliver(&mut c, &a, b"12345678"), Verdict::Forward);
        let smaller = Frame::Msg(Msg::Entry(named("a", b"1")));
        assert_eq!(c.frame(&smaller), Verdict::Forward);
        let b = Frame::Msg(Msg::Entry(named("b", b"12345")));
        assert!(
            matches!(c.frame(&b), Verdict::Skipped(_)),
            "the receiving side still holds a's 8 bytes"
        );
        c.frame(&Frame::Msg(Msg::Gone { path: "a".into() }));
        assert_eq!(c.frame(&b), Verdict::Forward);
    }

    #[test]
    fn a_file_said_gone_or_listed_anew_while_its_bytes_cross_lands_nothing() {
        for between in [
            Msg::Gone { path: "a".into() },
            Msg::Entry(named("a", b"other")),
        ] {
            let mut c = Check::default();
            let a = named("a", b"12345");
            c.frame(&Frame::Msg(Msg::Entry(a.clone())));
            c.frame(&Frame::Msg(Msg::Bytes(a.clone())));
            c.frame(&Frame::Data(b"12345"));
            c.frame(&Frame::Msg(between));
            let sent = Frame::Msg(Msg::Sent { sha256: a.sha256 });
            assert_eq!(c.frame(&sent), Verdict::Abort);
        }
    }

    #[test]
    fn a_path_said_gone_leaves_the_relays_records() {
        let (control, _rx) = Control::new();
        let (status, delivery) = (Mutex::default(), Mutex::<Delivery>::default());
        let mut check = Check::default();
        let mut dec = Decoder::new(MAX_FRAME);
        let e = file(b"x");
        let mut stream = framed(&[Msg::Entry(e.clone()), Msg::Bytes(e.clone())]);
        let _ = live::encode_data(b"x", &mut stream);
        stream.extend(encode(&Msg::Sent {
            sha256: e.sha256.clone(),
        }));
        dec.push(&stream);
        from_source(&mut dec, &mut check, &status, &delivery).unwrap();
        let done = Msg::Done {
            path: e.path.clone(),
            was: None,
        };
        assert!(on_receiver(done, &control, &status, &delivery));
        assert_eq!(delivery.lock().unwrap().delivered.len(), 1);
        dec.push(&encode(&Msg::Gone { path: e.path }));
        from_source(&mut dec, &mut check, &status, &delivery).unwrap();
        let d = delivery.lock().unwrap();
        assert!(d.delivered.is_empty() && d.inflight.is_empty());
    }

    fn framed(msgs: &[Msg]) -> Vec<u8> {
        msgs.iter().flat_map(encode).collect()
    }

    #[test]
    fn only_what_goes_on_is_passed_and_status_hears_the_rest() {
        let mut dec = Decoder::new(MAX_FRAME);
        let (status, delivery) = (Mutex::default(), Mutex::default());
        let e = file(b"x");
        dec.push(&framed(&[
            Msg::Hello { v: live::VERSION },
            Msg::Begin { scan: 1 },
            Msg::Skipped {
                path: "big".into(),
                why: "past".into(),
            },
            Msg::Entry(e.clone()),
            Msg::End { scan: 1 },
            Msg::Idle { seq: 1 },
        ]));
        let out = from_source(&mut dec, &mut Check::default(), &status, &delivery).unwrap();
        assert_eq!(out, framed(&[Msg::Entry(e)]));
        let s = status.lock().unwrap();
        assert_eq!((s.state, s.skipped_total), (State::Live, 1));
    }

    #[test]
    fn credit_gathers_into_one_message_and_requests_left_unread_end_it() {
        let (c, rx) = Control::new();
        assert!(c.credit(10) && c.credit(20));
        let backs: Vec<Back> = rx.try_iter().collect();
        assert_eq!(
            backs.len(),
            1,
            "one message however often credit comes back"
        );
        let msgs: Vec<Msg> = backs.into_iter().filter_map(|b| c.take(b)).collect();
        assert_eq!(msgs, [Msg::Credit { bytes: 30 }]);
        let want = || Msg::Want {
            path: "a".into(),
            sha256: String::new(),
        };
        assert!((0..BACKLOG_MAX).all(|_| c.send(want())));
        assert!(!c.send(want()), "a side that reads none of them");
    }

    #[test]
    fn a_frame_from_the_receiving_side_that_isnt_one_ends_it() {
        let mut dec = Decoder::new(MAX_FRAME);
        dec.push(&framed(&[Msg::Need {
            path: "a".into(),
            sha256: String::new(),
        }]));
        assert_eq!(from_receiver(&mut dec).unwrap().len(), 1);
        dec.push(&[0, 0, 1, 2, 3]);
        assert!(from_receiver(&mut dec).is_err());
    }

    #[test]
    fn a_folder_relay_stops_when_ended_even_when_the_folder_is_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        let (mut frames, _control) =
            folder_source(dir.path().to_path_buf(), Filter::default(), ended.clone()).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = frames.read_to_end(&mut buf);
            let _ = tx.send(());
        });
        ended.store(true, Ordering::Relaxed);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn a_status_item_is_kept_short() {
        let mut s = LiveStatus::default();
        s.skip("x".repeat(64 * 1024));
        assert!(s.skipped[0].chars().count() <= ITEM_MAX + 1);
    }

    #[test]
    fn a_share_from_an_env_that_is_gone_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        std::fs::create_dir_all(paths.envs_dir()).unwrap();
        std::fs::write(paths.env_config("api"), "").unwrap();
        let running = vec!["prod".to_string()];
        assert_eq!(
            env_source_blocked(&paths, &running, "gone"),
            Some((State::Waiting, Some("no env `gone`".into())))
        );
        assert_eq!(
            env_source_blocked(&paths, &running, "api"),
            Some((State::Waiting, None))
        );
        assert_eq!(env_source_blocked(&paths, &["api".into()], "api"), None);
    }

    #[test]
    fn a_share_removed_from_a_running_env_has_its_folder_go() {
        let env_src = |e: &str| Source::Env {
            env: e.into(),
            path: "/workspace".into(),
        };
        let had = vec![
            ("prod".to_string(), "code".to_string(), env_src("pipeline")),
            ("prod".into(), "docs".into(), Source::Folder("/a".into())),
            ("prod".into(), "moved".into(), env_src("old")),
            ("stopped".into(), "x".into(), env_src("pipeline")),
        ];
        let spec = |name: &str, source: Source| Spec {
            env: "prod".into(),
            name: name.into(),
            source,
            include: Vec::new(),
            exclude: Vec::new(),
        };
        let wanted = Wanted {
            specs: vec![
                (spec("docs", Source::Folder("/real/a".into())), None),
                (spec("moved", env_src("new")), Some((State::Waiting, None))),
            ],
            unread: Vec::new(),
        };
        assert_eq!(
            removed(&had, &wanted, &["prod".into()]),
            [
                ("prod".to_string(), "code".to_string()),
                ("prod".into(), "moved".into())
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn up_prunes_only_the_folders_the_config_doesnt_name() {
        let shares = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), "x").unwrap();
        let s = shares.path();
        std::fs::create_dir_all(s.join("code/src")).unwrap();
        std::fs::create_dir_all(s.join("gone/deep")).unwrap();
        std::fs::create_dir_all(s.join(".hidden")).unwrap();
        std::fs::write(s.join("stray"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path(), s.join("link")).unwrap();
        let ok = std::process::Command::new("sh")
            .args(["-c", &prune_script(&["code"]), "sh"])
            .arg(s)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let mut left: Vec<String> = std::fs::read_dir(s)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["code"]);
        assert!(s.join("code/src").exists());
        assert!(
            outside.path().join("keep.txt").exists(),
            "a link goes, not what it points to"
        );
    }

    fn temp_paths(dir: &std::path::Path) -> Paths {
        let paths = Paths {
            config: dir.join("config"),
            data: dir.join("data"),
        };
        std::fs::create_dir_all(paths.envs_dir()).unwrap();
        paths
    }

    #[test]
    fn a_folder_of_this_machine_is_checked_each_time_its_share_starts() {
        let umpio = tempfile::tempdir().unwrap();
        let paths = temp_paths(umpio.path());
        let home = directories::BaseDirs::new()
            .unwrap()
            .home_dir()
            .to_path_buf();
        let mine = tempfile::Builder::new()
            .prefix("umpio-test-")
            .tempdir_in(&home)
            .unwrap();
        let keys = mine.path().join("backup/.aws");
        std::fs::create_dir_all(&keys).unwrap();
        let share = |from: &str| crate::shares::Share {
            from: from.into(),
            ..Default::default()
        };
        for refused in ["~", &keys.to_string_lossy()] {
            let (spec, blocked) =
                wanted_share(&paths, &[], "web", "data", &share(refused)).unwrap();
            assert!(
                matches!(&blocked, Some((State::Ended, Some(why))) if !why.is_empty()),
                "{spec:?}: {blocked:?}"
            );
        }
        let ok = share(&mine.path().to_string_lossy());
        let (spec, blocked) = wanted_share(&paths, &[], "web", "data", &ok).unwrap();
        assert_eq!(blocked, None);
        assert_eq!(
            spec.source,
            Source::Folder(mine.path().canonicalize().unwrap())
        );
    }

    /// Every message `frames` carries, decoded on a thread of its own.
    fn messages(mut frames: impl Read + Send + 'static) -> mpsc::Receiver<Msg> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut dec = Decoder::new(MAX_FRAME);
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = frames.read(&mut buf)
                && n > 0
            {
                dec.push(&buf[..n]);
                for m in from_receiver(&mut dec).unwrap() {
                    if tx.send(m).is_err() {
                        return;
                    }
                }
            }
        });
        rx
    }

    /// The messages up to and with the first `last` picks, within 5 s.
    fn until(rx: &mpsc::Receiver<Msg>, last: impl Fn(&Msg) -> bool) -> Vec<Msg> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut seen = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(m) => {
                    let done = last(&m);
                    seen.push(m);
                    if done {
                        return seen;
                    }
                }
                Err(_) => panic!("not within 5 s; saw {seen:?}"),
            }
        }
    }

    #[test]
    fn a_folder_of_this_machine_sends_its_changes_and_never_a_key_folder() {
        let dir = tempfile::tempdir().unwrap();
        // As a share's folder is: checked, so the real path the OS's events name.
        let root = dir.path().canonicalize().unwrap();
        for keys in [".ssh", "app/.aws"] {
            std::fs::create_dir_all(root.join(keys)).unwrap();
            std::fs::write(root.join(keys).join("id"), "key").unwrap();
        }
        let spec = Spec {
            env: "web".into(),
            name: "data".into(),
            source: Source::Folder(root.clone()),
            include: Vec::new(),
            exclude: Vec::new(),
        };
        let ended = Arc::new(AtomicBool::new(false));
        let (frames, mut control) =
            folder_source(root.clone(), folder_filter(&spec), ended.clone()).unwrap();
        control
            .write_all(&encode(&Msg::Credit { bytes: 1 << 20 }))
            .unwrap();
        let rx = messages(frames);
        let mut seen = until(&rx, |m| matches!(m, Msg::End { .. }));
        std::fs::write(root.join("a.txt"), "a").unwrap();
        seen.extend(until(
            &rx,
            |m| matches!(m, Msg::Entry(e) if e.path == "a.txt"),
        ));
        ended.store(true, Ordering::Relaxed);
        let key = |e: &Entry| e.path.split('/').any(|n| crate::shares::KEYS.contains(&n));
        assert!(
            !seen.iter().any(|m| matches!(m, Msg::Entry(e) if key(e))),
            "{seen:?}"
        );
    }

    /// A relay of these pipes, as `Relay::start` joins a helper's.
    fn joined(
        a_out: impl Read + Send + 'static,
        a_in: impl Write + Send + 'static,
        b_out: impl Read + Send + 'static,
        b_in: impl Write + Send + 'static,
    ) -> Relay {
        let ended = Arc::new(AtomicBool::new(false));
        let status: Arc<Mutex<LiveStatus>> = Arc::default();
        let control = join(
            a_out,
            a_in,
            b_out,
            b_in,
            ended.clone(),
            status.clone(),
            Arc::default(),
        );
        Relay {
            ended,
            children: Arc::default(),
            status,
            control,
        }
    }

    /// A file of `size` bytes, listed then sent: its `Entry` and `Bytes`.
    fn big_file(size: u64) -> Vec<u8> {
        let e = Entry {
            path: "big.bin".into(),
            size,
            ..file(b"")
        };
        framed(&[Msg::Entry(e.clone()), Msg::Bytes(e)])
    }

    fn data_frame() -> Vec<u8> {
        let mut out = Vec::new();
        live::encode_data(&[0u8; live::DATA_MAX], &mut out).unwrap();
        out
    }

    #[test]
    fn a_watching_side_that_sends_past_its_credit_is_ended() {
        let (a_out, mut source) = std::io::pipe().unwrap();
        let (_control, a_in) = std::io::pipe().unwrap();
        let (b_out, _answers) = std::io::pipe().unwrap();
        // The receiving side never reads what it is sent.
        let (_unread, b_in) = std::io::pipe().unwrap();
        let relay = joined(a_out, a_in, b_out, b_in);
        // Its stream stays open once written, so only the relay can end it.
        let (_open, hold) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut sent = source.write_all(&big_file(3 * WINDOW)).map(|()| 0);
            let data = data_frame();
            while let Ok(n) = sent
                && n < 3 * WINDOW
            {
                sent = source.write_all(&data).map(|()| n + data.len() as u64);
            }
            let _ = hold.recv();
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while relay.alive() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!relay.alive());
    }

    /// A receiving side that takes nothing: a write waits until the test is over.
    struct Stuck(mpsc::Receiver<()>);

    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.recv();
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn credit_comes_back_only_for_what_the_receiving_side_took() {
        let (a_out, mut source) = std::io::pipe().unwrap();
        let (to_source, a_in) = std::io::pipe().unwrap();
        let (b_out, _answers) = std::io::pipe().unwrap();
        let (_release, stuck) = mpsc::channel();
        let relay = joined(a_out, a_in, b_out, Stuck(stuck));
        let granted = Arc::new(AtomicU64::new(0));
        let credits = messages(to_source);
        std::thread::spawn({
            let granted = granted.clone();
            move || {
                for m in credits {
                    if let Msg::Credit { bytes } = m {
                        granted.fetch_add(bytes, Ordering::SeqCst);
                    }
                }
            }
        });
        // A watching side that keeps to its credit, until none comes for a while.
        let (data, mut next) = (data_frame(), big_file(2 * WINDOW));
        let mut sent = 0u64;
        let mut since = std::time::Instant::now();
        let quiet = std::time::Duration::from_millis(500);
        while granted.load(Ordering::SeqCst) == 0 || since.elapsed() < quiet {
            if sent + next.len() as u64 <= granted.load(Ordering::SeqCst) {
                source.write_all(&next).unwrap();
                sent += next.len() as u64;
                next.clone_from(&data);
                since = std::time::Instant::now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(since.elapsed() < std::time::Duration::from_secs(5));
        }
        assert_eq!(granted.load(Ordering::SeqCst), WINDOW);
        assert!(sent + data.len() as u64 > WINDOW, "it spent its credit");
        assert!(relay.alive(), "a side that keeps to its credit runs on");
    }

    fn env_src(e: &str) -> Source {
        Source::Env {
            env: e.into(),
            path: "/workspace".into(),
        }
    }

    fn spec_of(env: &str, name: &str, source: Source) -> Spec {
        Spec {
            env: env.into(),
            name: name.into(),
            source,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }

    fn key(env: &str, name: &str) -> (String, String) {
        (env.into(), name.into())
    }

    /// A relay whose sides run, or one of which ended.
    fn relay(alive: bool) -> Relay {
        Relay {
            ended: Arc::new(AtomicBool::new(!alive)),
            children: Arc::default(),
            status: Arc::default(),
            control: Control::new().0,
        }
    }

    #[test]
    fn a_mounted_share_is_never_relayed_nor_pruned_while_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let paths = temp_paths(dir.path());
        let text = "[shares.code]\nfrom = \"/tmp/code\"\nmount = true\n";
        std::fs::write(paths.env_config("web"), text).unwrap();
        let running = vec!["web".to_string()];
        let cfgs = crate::config::configs(&paths, &running);
        let w = wanted(&paths, &running, &cfgs);
        assert!(w.specs.is_empty() && w.unread.is_empty());
        let Some(Some(cfg)) = cfgs.get("web") else {
            panic!("web reads")
        };
        let mounted = ["gone".to_string()].into();
        assert_eq!(pruned_but(cfg, &mounted), ["code", "gone"]);
    }

    #[test]
    fn a_running_env_whose_file_doesnt_read_keeps_every_share_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let paths = temp_paths(dir.path());
        std::fs::write(paths.env_config("api"), "").unwrap();
        let typo = "[shares.code]\nfrom = \"api\"\n\n[shares.docs\nfrom = \"api\"\n";
        std::fs::write(paths.env_config("prod"), typo).unwrap();
        let running = vec!["api".to_string(), "prod".to_string()];
        let w = wanted(&paths, &running, &crate::config::configs(&paths, &running));
        assert_eq!(w.unread, ["prod"]);
        assert!(w.specs.is_empty());

        let (code, docs) = (
            spec_of("prod", "code", env_src("api")),
            spec_of("prod", "docs", env_src("api")),
        );
        let had = vec![
            ("prod".to_string(), "code".to_string(), code.source.clone()),
            ("prod".into(), "docs".into(), docs.source.clone()),
        ];
        assert!(removed(&had, &w, &running).is_empty());

        let now = std::time::Instant::now();
        let mut relays = Relays::default();
        relays
            .running
            .insert(key("prod", "code"), (code, relay(true)));
        let waiting = (docs, LiveStatus::default(), now + RETRY);
        relays.waiting.insert(key("prod", "docs"), waiting);
        assert!(relays.drop_removed(&w, &running).is_empty());
        assert!(relays.due(&w, now).is_empty());
        assert!(relays.running.contains_key(&key("prod", "code")));
        assert!(relays.waiting.contains_key(&key("prod", "docs")));
    }

    #[test]
    fn a_share_whose_side_ended_starts_again_after_a_pause_and_at_once_when_changed() {
        let spec = spec_of("prod", "code", env_src("api"));
        let changed = Spec {
            exclude: vec!["*.log".into()],
            ..spec.clone()
        };
        let wants = |s: &Spec| Wanted {
            specs: vec![(s.clone(), None)],
            unread: Vec::new(),
        };
        let now = std::time::Instant::now();
        let mut relays = Relays::default();
        relays
            .running
            .insert(key("prod", "code"), (spec.clone(), relay(false)));
        assert!(relays.due(&wants(&spec), now).is_empty());
        assert!(relays.running.is_empty());
        assert_eq!(relays.waiting[&key("prod", "code")].1.state, State::Ended);
        let before = now + RETRY - std::time::Duration::from_millis(1);
        assert!(relays.due(&wants(&spec), before).is_empty());
        assert_eq!(
            relays.due(&wants(&spec), now + RETRY),
            std::slice::from_ref(&spec)
        );
        assert_eq!(
            relays.due(&wants(&changed), now),
            std::slice::from_ref(&changed)
        );

        let mut relays = Relays::default();
        relays
            .running
            .insert(key("prod", "code"), (spec.clone(), relay(true)));
        assert!(relays.due(&wants(&spec), now).is_empty(), "it runs");
        assert_eq!(relays.due(&wants(&changed), now), [changed]);
        assert!(relays.running.is_empty(), "the one before stopped");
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

    #[test]
    fn a_status_that_didnt_save_is_saved_at_the_next_look() {
        let dir = tempfile::tempdir().unwrap();
        // Its data folder can't be made: a file holds its place.
        std::fs::write(dir.path().join("data"), "").unwrap();
        let mut paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data/umpio"),
        };
        let by_env = BTreeMap::from([("prod".to_string(), vec![LiveStatus::default()])]);
        let mut relays = Relays::default();
        relays.record(&paths, by_env.clone());
        assert_eq!(relays.saved, None);
        paths.data = dir.path().join("writable");
        relays.record(&paths, by_env.clone());
        assert_eq!(relays.saved, Some(by_env));
        assert!(status_path(&paths).exists());
    }
}

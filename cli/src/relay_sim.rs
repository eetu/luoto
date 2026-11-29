//! A live share run in one thread, for property tests: the real watching side ([`Watched`])
//! over a temporary folder, the relay's own checks, credit and bookkeeping ([`Check`],
//! [`from_source`], [`Control`], [`spend`], [`give_back`], [`on_receiver`]), and a model of
//! `sandbox live-apply` (`tools/src/live.rs`) writing a second folder by its rules: never
//! through a link, nothing deleted by its absence, a folder removed only once empty, a file
//! landed by rename once its bytes match their hash, a link written as a link.
//!
//! proptest drives changes to the folder, the events that report them, pumps, reads in any
//! chunks and credit coming back in any order; then everything settles and what arrived is
//! checked against the folder. A second property feeds the relay frames no watching side
//! should send. Both run a fixed seed, so a run is the same on every machine; failures aren't
//! persisted, as the seed finds them again, and each one fixed is a named test.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use luoto_shared::ignore::Ignore;
use luoto_shared::live::{Kind, TEMP_PREFIX, permissions};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

use super::*;

/// The names paths are made of: few, so that changes meet.
const NAMES: [&str; 4] = ["a", "b", "c.log", ".ssh"];
/// What a `.gitignore` holds, line by line.
const PATTERNS: [&str; 10] = [
    "a", "a/", "/a", "b/", "*.log", "!c.log", "a/b", "**/b", "a/**", "[ab]",
];
const EXCLUDES: [&str; 2] = ["b/", "*.log"];
const INCLUDES: [&str; 3] = ["a/b/**", "*.log", "b"];
/// A key beside the share (and in its `.ssh` when the share is a folder of this machine), under
/// the names the share's paths take too. As rules its last line leaves everything out, so a
/// `.gitignore` read through a link to it shows.
const KEY: &[u8] = b"SECRET-KEY-0c0ffee\n*\n";
const MARK: &[u8] = b"SECRET-KEY-0c0ffee";

/// `cases` from a fixed seed; `LUOTO_SIM_CASES` and `LUOTO_SIM_SEED` search further.
fn config(cases: u32) -> Config {
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse().ok());
    Config {
        cases: env("LUOTO_SIM_CASES").map_or(cases, |n: u64| n as u32),
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(env("LUOTO_SIM_SEED").unwrap_or(0x006c_756f_746f)),
        ..Config::default()
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn abs(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// What a path holds, as compared between the two sides.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Dir,
    File {
        sha256: String,
        size: u64,
        mode: u32,
        mtime_ns: i64,
    },
    Link(String),
}

impl Node {
    fn of(e: &Entry) -> Node {
        match e.kind {
            Kind::Dir => Node::Dir,
            Kind::Link => Node::Link(e.target.clone()),
            Kind::File => Node::File {
                sha256: e.sha256.clone(),
                size: e.size,
                mode: e.mode,
                mtime_ns: e.mtime_ns,
            },
        }
    }
}

fn mtime_ns(m: &fs::Metadata) -> i64 {
    m.mtime() * 1_000_000_000 + m.mtime_nsec()
}

fn file_node(p: &Path, m: &fs::Metadata) -> Node {
    let bytes = fs::read(p).unwrap_or_default();
    Node::File {
        sha256: sha(&bytes),
        size: m.len(),
        mode: permissions(m.permissions().mode()),
        mtime_ns: mtime_ns(m),
    }
}

/// Everything under `root`, never through a link.
fn tree(root: &Path) -> BTreeMap<String, Node> {
    fn walk(root: &Path, rel: &str, out: &mut BTreeMap<String, Node>) {
        let Ok(rd) = fs::read_dir(abs(root, rel)) else {
            return;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = join(rel, &name);
            let p = abs(root, &path);
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                out.insert(path.clone(), Node::Dir);
                walk(root, &path, out);
            } else if m.file_type().is_symlink() {
                let t = fs::read_link(&p).unwrap_or_default();
                out.insert(path, Node::Link(t.to_string_lossy().into_owned()));
            } else {
                out.insert(path, file_node(&p, &m));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

/// Whether every folder above `rel` under `root` is a folder, not a link.
fn real_above(root: &Path, rel: &str) -> bool {
    let mut at = String::new();
    let names: Vec<&str> = rel.split('/').collect();
    for name in &names[..names.len().saturating_sub(1)] {
        at = join(&at, name);
        if !fs::symlink_metadata(abs(root, &at)).is_ok_and(|m| m.is_dir()) {
            return false;
        }
    }
    true
}

fn real_folder(root: &Path, rel: &str) -> bool {
    rel.is_empty()
        || (real_above(root, rel) && fs::symlink_metadata(abs(root, rel)).is_ok_and(|m| m.is_dir()))
}

/// What the receiving side should hold of the folder at `root`: what a listing of it finds,
/// as git's rules and the share's globs leave it, links as links, never a name in `never`.
fn projection(root: &Path, filter: &Filter) -> BTreeMap<String, Node> {
    fn walk(
        root: &Path,
        rel: &str,
        filter: &Filter,
        ig: &mut Ignore,
        out: &mut BTreeMap<String, Node>,
    ) {
        let dir = abs(root, rel);
        let rules = dir.join(".gitignore");
        if fs::symlink_metadata(&rules).is_ok_and(|m| m.is_file())
            && let Ok(text) = fs::read_to_string(&rules)
        {
            ig.add_file(rel, &text);
        }
        let Ok(rd) = fs::read_dir(&dir) else { return };
        let mut names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            if filter.never.contains(&name) || name.starts_with(TEMP_PREFIX) {
                continue;
            }
            let path = join(rel, &name);
            let p = abs(root, &path);
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if ig.is_ignored(&path, m.is_dir()) {
                if m.is_dir() && ig.includes_under(&path) {
                    walk(root, &path, filter, ig, out);
                }
                continue;
            }
            if m.is_dir() {
                out.insert(path.clone(), Node::Dir);
                walk(root, &path, filter, ig, out);
            } else if m.file_type().is_symlink() {
                let t = fs::read_link(&p).unwrap_or_default();
                out.insert(path, Node::Link(t.to_string_lossy().into_owned()));
            } else {
                out.insert(path, file_node(&p, &m));
            }
        }
    }
    let mut ig = Ignore::new();
    ig.add_excludes(&filter.exclude);
    ig.add_includes(&filter.include);
    let mut out = BTreeMap::new();
    walk(root, "", filter, &mut ig, &mut out);
    out
}

/// What differs between two trees, for a failure's message.
fn diff(want: &BTreeMap<String, Node>, got: &BTreeMap<String, Node>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in want {
        match got.get(k) {
            None => out.push(format!("missing {k}: {v:?}")),
            Some(g) if g != v => out.push(format!("{k}: want {v:?}, got {g:?}")),
            _ => {}
        }
    }
    for (k, v) in got {
        if !want.contains_key(k) {
            out.push(format!("extra {k}: {v:?}"));
        }
    }
    out
}

// ----- the receiving side -----

/// A file being received: its temporary file in its folder, and the hash so far.
struct Incoming {
    entry: Entry,
    dir: PathBuf,
    name: String,
    temp: PathBuf,
    file: fs::File,
    hasher: Sha256,
    written: u64,
}

/// `sandbox live-apply`'s rules, on a folder of this machine.
struct Receiver {
    root: PathBuf,
    dec: Decoder,
    incoming: Option<Incoming>,
    replies: Vec<u8>,
    temps: u64,
    /// A frame it couldn't read, which ends the helper.
    ended: Option<String>,
    log: Vec<String>,
}

impl Receiver {
    fn new(root: PathBuf) -> Receiver {
        let mut r = Receiver {
            root,
            dec: Decoder::new(MAX_FRAME),
            incoming: None,
            replies: Vec::new(),
            temps: 0,
            ended: None,
            log: Vec::new(),
        };
        r.reply(Msg::Hello { v: live::VERSION });
        r
    }

    fn reply(&mut self, m: Msg) {
        self.log.push(format!("answered {m:?}"));
        let _ = live::encode(&m, &mut self.replies);
    }

    fn failed(&mut self, path: &str, error: impl std::fmt::Display) {
        self.reply(Msg::Failed {
            path: path.into(),
            error: error.to_string(),
        });
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.ended.is_some() {
            return;
        }
        self.dec.push(bytes);
        loop {
            let body = match self.dec.next_frame() {
                Ok(Some(b)) => b.to_vec(),
                Ok(None) => return,
                Err(e) => {
                    self.ended = Some(e.to_string());
                    return;
                }
            };
            match live::decode(&body) {
                Ok(Frame::Data(b)) => self.data(b),
                Ok(Frame::Msg(m)) => self.on_msg(m),
                Err(e) => {
                    self.ended = Some(e.to_string());
                    return;
                }
            }
        }
    }

    fn on_msg(&mut self, m: Msg) {
        match m {
            Msg::Entry(e) => {
                if let Err(err) = check_entry(&e).and_then(|()| self.entry(&e)) {
                    self.failed(&e.path, err);
                }
            }
            Msg::Gone { path } => {
                if let Err(err) = check_path(&path).and_then(|()| self.remove(&path)) {
                    self.failed(&path, err);
                }
            }
            Msg::Bytes(e) => {
                self.abort();
                match check_entry(&e).and_then(|()| self.start(e.clone())) {
                    Ok(inc) => self.incoming = Some(inc),
                    Err(err) => self.failed(&e.path, err),
                }
            }
            Msg::Sent { sha256 } => self.finish(&sha256),
            Msg::Abort => self.abort(),
            _ => {}
        }
    }

    /// The folder `rel`'s last name is in, made where missing when `create`, and that name.
    /// Never through a link.
    fn parent(&self, rel: &str, create: bool) -> Result<(PathBuf, String), String> {
        let mut names: Vec<&str> = rel.split('/').collect();
        let last = names.pop().ok_or("an empty path")?;
        let mut dir = self.root.clone();
        for name in names {
            let next = dir.join(name);
            match fs::symlink_metadata(&next) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(format!("{name} in the path is a link or a file")),
                Err(_) if create => {
                    fs::DirBuilder::new()
                        .mode(0o755)
                        .create(&next)
                        .map_err(|e| format!("can't make folder {name}: {e}"))?;
                }
                Err(_) => return Err(format!("{name} isn't there")),
            }
            dir = next;
        }
        Ok((dir, last.to_string()))
    }

    fn temp_name(&mut self) -> String {
        self.temps += 1;
        format!("{TEMP_PREFIX}{:016x}", self.temps)
    }

    fn entry(&mut self, e: &Entry) -> Result<(), String> {
        let (dir, name) = self.parent(&e.path, true)?;
        let p = dir.join(&name);
        let mode = permissions(e.mode) | 0o700;
        match e.kind {
            Kind::Dir => {
                match fs::symlink_metadata(&p) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => {
                        let _ = fs::remove_file(&p);
                        mkdir(&p, mode)?;
                    }
                    Err(_) => mkdir(&p, mode)?,
                }
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
            }
            Kind::Link => {
                let same = fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink())
                    && fs::read_link(&p).is_ok_and(|t| t.to_str() == Some(e.target.as_str()));
                if same {
                    return Ok(());
                }
                clear_folder(&p)?;
                let temp = dir.join(self.temp_name());
                std::os::unix::fs::symlink(&e.target, &temp)
                    .map_err(|err| format!("symlink: {err}"))?;
                if let Err(err) = fs::rename(&temp, &p) {
                    let _ = fs::remove_file(&temp);
                    return Err(format!("rename: {err}"));
                }
                self.reply(Msg::Done {
                    path: e.path.clone(),
                    was: None,
                });
            }
            Kind::File => {
                if hash_at(&p).as_deref() == Some(e.sha256.as_str()) {
                    set_mode_time(&p, e);
                    return Ok(());
                }
                self.reply(Msg::Need {
                    path: e.path.clone(),
                    sha256: e.sha256.clone(),
                });
            }
        }
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), String> {
        let Ok((dir, name)) = self.parent(path, false) else {
            return Ok(());
        };
        let p = dir.join(name);
        let Ok(m) = fs::symlink_metadata(&p) else {
            return Ok(());
        };
        if m.is_dir() {
            let _ = fs::remove_dir(&p);
        } else {
            fs::remove_file(&p).map_err(|e| format!("remove: {e}"))?;
        }
        Ok(())
    }

    fn start(&mut self, entry: Entry) -> Result<Incoming, String> {
        let (dir, name) = self.parent(&entry.path, true)?;
        let temp = dir.join(self.temp_name());
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| format!("create: {e}"))?;
        Ok(Incoming {
            entry,
            dir,
            name,
            temp,
            file,
            hasher: Sha256::new(),
            written: 0,
        })
    }

    fn data(&mut self, bytes: &[u8]) {
        let Some(inc) = self.incoming.as_mut() else {
            return;
        };
        inc.written += bytes.len() as u64;
        inc.hasher.update(bytes);
        if inc.written > inc.entry.size || inc.file.write_all(bytes).is_err() {
            let path = inc.entry.path.clone();
            self.abort();
            self.failed(&path, "more bytes than listed, or a write that failed");
        }
    }

    fn finish(&mut self, sha256: &str) {
        let Some(inc) = self.incoming.take() else {
            return;
        };
        let path = inc.entry.path.clone();
        let got = hex::encode(inc.hasher.clone().finalize());
        if got != sha256 || got != inc.entry.sha256 || inc.written != inc.entry.size {
            let _ = fs::remove_file(&inc.temp);
            return self.failed(&path, "the bytes didn't match their hash");
        }
        let p = inc.dir.join(&inc.name);
        let was = hash_at(&p);
        let _ = inc
            .file
            .set_permissions(fs::Permissions::from_mode(permissions(inc.entry.mode)));
        set_times(&inc.file, inc.entry.mtime_ns);
        if let Err(err) = clear_folder(&p) {
            let _ = fs::remove_file(&inc.temp);
            return self.failed(&path, err);
        }
        if let Err(err) = fs::rename(&inc.temp, &p) {
            let _ = fs::remove_file(&inc.temp);
            return self.failed(&path, format!("rename: {err}"));
        }
        self.reply(Msg::Done { path, was });
    }

    fn abort(&mut self) {
        if let Some(inc) = self.incoming.take() {
            let _ = fs::remove_file(&inc.temp);
        }
    }
}

fn mkdir(p: &Path, mode: u32) -> Result<(), String> {
    match fs::DirBuilder::new().mode(mode).create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("mkdir: {e}")),
    }
}

/// Make room for a file or link at `p`: an empty folder there goes; one holding anything
/// stays, and the write fails.
fn clear_folder(p: &Path) -> Result<(), String> {
    if fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) && fs::remove_dir(p).is_err() {
        return Err("a folder with files of this env's is in the way".into());
    }
    Ok(())
}

fn hash_at(p: &Path) -> Option<String> {
    fs::symlink_metadata(p)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|_| fs::read(p).ok())
        .map(|b| sha(&b))
}

fn system_time(mtime_ns: i64) -> SystemTime {
    if mtime_ns >= 0 {
        UNIX_EPOCH + Duration::from_nanos(mtime_ns as u64)
    } else {
        UNIX_EPOCH - Duration::from_nanos(mtime_ns.unsigned_abs())
    }
}

fn set_times(f: &fs::File, mtime_ns: i64) {
    let t = system_time(mtime_ns);
    let _ = f.set_times(fs::FileTimes::new().set_accessed(t).set_modified(t));
}

fn set_mode_time(p: &Path, e: &Entry) {
    if !fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) {
        return;
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(permissions(e.mode)));
    if let Ok(f) = fs::File::open(p) {
        set_times(&f, e.mtime_ns);
    }
}

// ----- the host, as the relay's threads run it -----

struct Host {
    window: u64,
    allowed: Mutex<u64>,
    control: Control,
    backs: mpsc::Receiver<Back>,
    dec: Decoder,
    check: Check,
    status: Mutex<LiveStatus>,
    delivery: Mutex<Delivery>,
    /// Each read's checked frames and the credit it spent, waiting for the writer.
    chunks: VecDeque<(Vec<u8>, u64)>,
    replies: Decoder,
    ended: Option<String>,
}

impl Host {
    fn new(window: u64, caps: Caps) -> Host {
        let (control, backs) = Control::new();
        let _ = control.credit(window);
        Host {
            window,
            allowed: Mutex::new(window),
            control,
            backs,
            dec: Decoder::new(MAX_FRAME),
            check: Check {
                caps,
                ..Check::default()
            },
            status: Mutex::default(),
            delivery: Mutex::default(),
            chunks: VecDeque::new(),
            replies: Decoder::new(MAX_FRAME),
            ended: None,
        }
    }

    fn end(&mut self, why: &str) {
        self.ended.get_or_insert_with(|| why.to_string());
    }

    /// One read of what the watching side wrote, as the relay's reader takes it.
    fn read(&mut self, bytes: &[u8]) {
        if self.ended.is_some() || bytes.is_empty() {
            return;
        }
        let read = take_read(
            bytes,
            &self.allowed,
            &mut self.dec,
            &mut self.check,
            &self.status,
            &self.delivery,
        );
        match read {
            Ok(chunk) => self.chunks.push_back(chunk),
            Err(why) => self.end(why),
        }
    }

    /// The relay's writer: up to `n` reads' frames into the receiving side, each read's credit
    /// back. What was read before the relay ended still goes, as the writer's thread drains it.
    fn pass(&mut self, n: usize, rx: &mut Receiver) -> bool {
        let mut any = false;
        for _ in 0..n {
            let Some((chunk, spent)) = self.chunks.pop_front() else {
                break;
            };
            rx.feed(&chunk);
            if !give_back(&self.allowed, &self.control, spent) {
                self.end("the way back closed");
            }
            any = true;
        }
        any
    }

    /// What the receiving side answered, as the relay's reply reader takes it.
    fn answers(&mut self, bytes: &[u8]) {
        if self.ended.is_some() || bytes.is_empty() {
            return;
        }
        let answered = take_answers(
            bytes,
            &mut self.replies,
            &self.control,
            &self.status,
            &self.delivery,
        );
        if let Err(why) = answered {
            self.end(why);
        }
    }

    /// Up to `n` of what goes back to the watching side, framed as the control writer does.
    fn backs(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for back in self.backs.try_iter().take(n) {
            if let Some(m) = self.control.take(back) {
                out.extend(encode(&m));
            }
        }
        out
    }

    /// What the host holds for the receiving side, in bytes.
    fn buffered(&self) -> usize {
        self.chunks.iter().map(|(c, _)| c.len()).sum()
    }
}

// ----- the share -----

/// A change to the watched folder.
#[derive(Debug, Clone)]
enum Change {
    Write(String, Body),
    Append(String, Body),
    /// A file or link, or a folder with what it holds.
    Remove(String),
    Mkdir(String),
    /// Whatever is there replaced by a link (`Link::target`).
    Link(String, u8),
    /// Whatever is there replaced by a file, a folder holding one, or a link out of the share.
    Swap(String, u8),
    Rename(String, String),
    Chmod(String, bool),
    /// A folder's `.gitignore` written with these rules, or removed.
    Ignore(String, Option<Vec<usize>>),
}

#[derive(Debug, Clone)]
enum Body {
    Small(Vec<u8>),
    /// Larger than a data frame, so that credit runs out mid-file.
    Big(usize),
}

#[derive(Debug, Clone)]
enum Step {
    Change(Change),
    /// Events reach the watching side.
    Deliver(usize),
    /// The event source loses track: the events not yet delivered are lost.
    Lose,
    /// `luoto share sync`.
    Rescan,
    Pump,
    Read(usize),
    Pass(usize),
    Reply(usize),
    Control(usize),
    Tick(u64),
}

#[derive(Debug, Clone)]
struct Setup {
    /// A folder of this machine (keys never sent) rather than another env's.
    host: bool,
    /// Events as inotify gives them (only from folders being watched) rather than for any path.
    inotify: bool,
    exclude: Vec<usize>,
    include: Vec<usize>,
    caps: Option<Caps>,
    window: u64,
    before: Vec<Change>,
}

struct Sim {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    src: PathBuf,
    dst: PathBuf,
    outside: PathBuf,
    outside_before: BTreeMap<String, Node>,
    filter: Filter,
    caps: Option<Caps>,
    inotify: bool,
    watched: BTreeSet<String>,
    source: Watched,
    events: VecDeque<String>,
    /// What the host sends the watching side, as its control reader decodes it.
    from_host: Decoder,
    /// What the watching side wrote and the host hasn't read.
    pipe: VecDeque<u8>,
    /// What the watching side said: every entry not since said gone.
    told: BTreeMap<String, Node>,
    tap: Decoder,
    sending: Vec<u8>,
    /// What each side said, for a failure's message.
    log: Vec<String>,
    marked: Option<String>,
    host: Host,
    rx: Receiver,
    replies: VecDeque<u8>,
    now: Instant,
    mtime: u64,
}

impl Sim {
    fn new(setup: &Setup) -> Sim {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (src, dst, outside) = (base.join("src"), base.join("dst"), base.join("outside"));
        for d in [&src, &dst, &outside] {
            fs::create_dir(d).unwrap();
        }
        // Under every name a path through a link to it may take, so a read through one shows.
        for name in ["id_ed25519", "a", "b", "c.log"] {
            fs::write(outside.join(name), KEY).unwrap();
        }
        if setup.host {
            fs::create_dir(src.join(".ssh")).unwrap();
            fs::write(src.join(".ssh/id_ed25519"), KEY).unwrap();
        }
        let filter = Filter {
            exclude: setup.exclude.iter().map(|&i| EXCLUDES[i].into()).collect(),
            include: setup.include.iter().map(|&i| INCLUDES[i].into()).collect(),
            never: if setup.host {
                crate::shares::KEYS.iter().map(|k| k.to_string()).collect()
            } else {
                Vec::new()
            },
        };
        let caps = setup.caps.unwrap_or_default();
        let mut sim = Sim {
            outside_before: tree(&outside),
            source: Watched::new(src.clone(), filter.clone(), caps),
            _tmp: tmp,
            base,
            rx: Receiver::new(dst.clone()),
            src,
            dst,
            outside,
            filter,
            caps: setup.caps,
            inotify: setup.inotify,
            watched: BTreeSet::new(),
            events: VecDeque::new(),
            from_host: Decoder::new(MAX_FRAME),
            pipe: VecDeque::new(),
            told: BTreeMap::new(),
            tap: Decoder::new(MAX_FRAME),
            sending: Vec::new(),
            log: Vec::new(),
            marked: None,
            host: Host::new(setup.window, caps),
            replies: VecDeque::new(),
            now: Instant::now(),
            mtime: 0,
        };
        for c in &setup.before {
            sim.change(c);
        }
        sim.events.clear();
        sim
    }

    /// A time for the next write: later than every one before, as a filesystem with fine
    /// timestamps gives.
    fn next_mtime(&mut self) -> SystemTime {
        self.mtime += 1;
        UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_micros(self.mtime)
    }

    fn event(&mut self, rel: &str) {
        let parent = rel.rsplit_once('/').map_or("", |(p, _)| p);
        if !self.inotify || self.watched.contains(parent) {
            self.events.push_back(rel.to_string());
        }
    }

    /// Make the folders above `rel` that are missing; false when one is a file or a link.
    fn parents(&mut self, rel: &str) -> bool {
        let names: Vec<&str> = rel.split('/').collect();
        let mut at = String::new();
        for name in &names[..names.len() - 1] {
            at = join(&at, name);
            match fs::symlink_metadata(abs(&self.src, &at)) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return false,
                Err(_) => {
                    fs::create_dir(abs(&self.src, &at)).unwrap();
                    self.event(&at);
                }
            }
        }
        true
    }

    fn write_file(&mut self, rel: &str, bytes: &[u8]) {
        let p = abs(&self.src, rel);
        let t = self.next_mtime();
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(bytes).unwrap();
        f.set_modified(t).unwrap();
        self.event(rel);
    }

    fn body(&mut self, b: &Body) -> Vec<u8> {
        match b {
            Body::Small(v) => v.clone(),
            Body::Big(n) => {
                let salt = self.mtime as usize;
                (0..*n).map(|i| b"xyz"[(i / 7 + salt) % 3]).collect()
            }
        }
    }

    /// Remove whatever is at `rel`, with what a folder holds; the events for each.
    fn remove(&mut self, rel: &str) {
        let p = abs(&self.src, rel);
        let Ok(m) = fs::symlink_metadata(&p) else {
            return;
        };
        if m.is_dir() {
            let mut under: Vec<String> = tree(&p).into_keys().map(|k| join(rel, &k)).collect();
            under.reverse();
            fs::remove_dir_all(&p).unwrap();
            for u in under {
                self.event(&u);
            }
        } else {
            fs::remove_file(&p).unwrap();
        }
        self.event(rel);
    }

    fn target(&self, t: u8) -> String {
        match t % 6 {
            0 => "a".into(),
            1 => "../b".into(),
            2 => "../outside/id_ed25519".into(),
            3 => self
                .outside
                .join("id_ed25519")
                .to_string_lossy()
                .into_owned(),
            4 => self.outside.to_string_lossy().into_owned(),
            _ => "nowhere".into(),
        }
    }

    fn change(&mut self, c: &Change) {
        match c {
            Change::Write(rel, body) => {
                if !self.parents(rel) {
                    return;
                }
                let p = abs(&self.src, rel);
                match fs::symlink_metadata(&p) {
                    Ok(m) if m.is_dir() => return,
                    Ok(m) if m.file_type().is_symlink() => fs::remove_file(&p).unwrap(),
                    _ => {}
                }
                let bytes = self.body(body);
                self.write_file(rel, &bytes);
            }
            Change::Append(rel, body) => {
                let p = abs(&self.src, rel);
                if !real_above(&self.src, rel)
                    || !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
                {
                    return;
                }
                let bytes = self.body(body);
                let t = self.next_mtime();
                let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
                f.write_all(&bytes).unwrap();
                f.set_modified(t).unwrap();
                self.event(rel);
            }
            Change::Remove(rel) => {
                if real_above(&self.src, rel) {
                    self.remove(rel);
                }
            }
            Change::Mkdir(rel) => {
                if self.parents(rel) && fs::create_dir(abs(&self.src, rel)).is_ok() {
                    self.event(rel);
                }
            }
            Change::Link(rel, t) => {
                if !self.parents(rel) {
                    return;
                }
                self.remove(rel);
                let target = self.target(*t);
                std::os::unix::fs::symlink(target, abs(&self.src, rel)).unwrap();
                self.event(rel);
            }
            Change::Swap(rel, to) => {
                if !self.parents(rel) {
                    return;
                }
                self.remove(rel);
                match to % 3 {
                    0 => self.write_file(rel, b"swapped"),
                    1 => {
                        fs::create_dir(abs(&self.src, rel)).unwrap();
                        self.event(rel);
                        self.write_file(&join(rel, "a"), b"inside");
                    }
                    _ => {
                        let target = self.target(4);
                        std::os::unix::fs::symlink(target, abs(&self.src, rel)).unwrap();
                        self.event(rel);
                    }
                }
            }
            Change::Rename(from, to) => {
                let into_itself = to.starts_with(&format!("{from}/"));
                // A key folder moved into the share is the user's own doing.
                let key = from
                    .split('/')
                    .any(|n| self.filter.never.iter().any(|k| k == n));
                if from == to
                    || into_itself
                    || key
                    || !real_above(&self.src, from)
                    || !real_above(&self.src, to)
                    || fs::symlink_metadata(abs(&self.src, from)).is_err()
                {
                    return;
                }
                if fs::rename(abs(&self.src, from), abs(&self.src, to)).is_ok() {
                    self.event(from);
                    self.event(to);
                }
            }
            Change::Chmod(rel, exec) => {
                let p = abs(&self.src, rel);
                if real_above(&self.src, rel) && fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
                {
                    let mode = if *exec { 0o755 } else { 0o644 };
                    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
                    self.event(rel);
                }
            }
            Change::Ignore(dir, rules) => {
                if !real_folder(&self.src, dir) {
                    return;
                }
                let rel = join(dir, ".gitignore");
                let p = abs(&self.src, &rel);
                match fs::symlink_metadata(&p) {
                    Ok(m) if m.is_dir() => return,
                    Ok(_) => {
                        fs::remove_file(&p).unwrap();
                        self.event(&rel);
                    }
                    Err(_) => {}
                }
                if let Some(lines) = rules {
                    let text: String = lines
                        .iter()
                        .map(|&i| format!("{}\n", PATTERNS[i]))
                        .collect();
                    self.write_file(&rel, text.as_bytes());
                }
            }
        }
    }

    fn deliver(&mut self, n: usize) -> bool {
        let mut any = false;
        for _ in 0..n {
            let Some(rel) = self.events.pop_front() else {
                break;
            };
            self.source.changed(&rel, self.now);
            any = true;
        }
        any
    }

    /// The watches a folder that changed needs, as `sandbox live-watch` keeps them: each new
    /// folder's names said changed as its watch is added.
    fn sync_watches(&mut self) {
        let want: BTreeSet<String> = self.source.folders().map(str::to_string).collect();
        self.watched.retain(|d| want.contains(d));
        for d in &want {
            if self.watched.contains(d) || !real_folder(&self.src, d) {
                continue;
            }
            self.watched.insert(d.clone());
            if let Ok(rd) = fs::read_dir(abs(&self.src, d)) {
                for e in rd.flatten() {
                    if let Some(name) = e.file_name().to_str() {
                        self.source.changed(&join(d, name), self.now);
                    }
                }
            }
        }
    }

    /// What the watching side said, kept as the receiving side should come to hold it.
    fn listen(&mut self, out: &[u8]) {
        self.tap.push(out);
        while let Some(body) = self.tap.next_frame().unwrap() {
            if contains(body, MARK) {
                self.marked = Some("a frame".into());
            }
            let frame = live::decode(body).unwrap();
            if let Frame::Msg(m) = &frame {
                self.log.push(format!("said {m:?}"));
            }
            match frame {
                Frame::Data(b) => self.sending.extend_from_slice(b),
                Frame::Msg(Msg::Entry(e)) => {
                    self.told.insert(e.path.clone(), Node::of(&e));
                }
                Frame::Msg(Msg::Gone { path }) => {
                    self.told.remove(&path);
                }
                Frame::Msg(Msg::Sent { .. } | Msg::Abort | Msg::Bytes(_)) => {
                    if contains(&self.sending, MARK) {
                        self.marked = Some("a file's bytes".into());
                    }
                    self.sending.clear();
                }
                Frame::Msg(_) => {}
            }
        }
    }

    fn pump(&mut self) -> bool {
        let mut out = Vec::new();
        self.source.pump(self.now, &mut out);
        if self.inotify && self.source.take_folders_changed() {
            self.sync_watches();
            self.source.pump(self.now, &mut out);
        }
        self.listen(&out);
        let any = !out.is_empty();
        self.pipe.extend(out);
        any
    }

    fn read(&mut self, n: usize) -> bool {
        let n = n.min(self.pipe.len());
        let bytes: Vec<u8> = self.pipe.drain(..n).collect();
        self.host.read(&bytes);
        n > 0
    }

    fn pass(&mut self, n: usize) -> bool {
        let any = self.host.pass(n, &mut self.rx);
        self.replies.extend(self.rx.replies.drain(..));
        self.log.append(&mut self.rx.log);
        any
    }

    fn reply(&mut self, n: usize) -> bool {
        let n = n.min(self.replies.len());
        let bytes: Vec<u8> = self.replies.drain(..n).collect();
        self.host.answers(&bytes);
        n > 0
    }

    fn control(&mut self, n: usize) -> bool {
        let bytes = self.host.backs(n);
        self.from_host.push(&bytes);
        for m in from_receiver(&mut self.from_host).expect("the host's own frames") {
            self.source.from_host(m);
        }
        !bytes.is_empty()
    }

    fn step(&mut self, s: &Step) {
        match s {
            Step::Change(c) => self.change(c),
            Step::Deliver(n) => {
                self.deliver(*n);
            }
            Step::Lose => {
                self.events.clear();
                self.source.lost_track();
            }
            Step::Rescan => {
                let _ = self.host.control.send(Msg::Rescan);
            }
            Step::Pump => {
                self.pump();
            }
            Step::Read(n) => {
                self.read(*n);
            }
            Step::Pass(n) => {
                self.pass(*n);
            }
            Step::Reply(n) => {
                self.reply(*n);
            }
            Step::Control(n) => {
                self.control(*n);
            }
            Step::Tick(ms) => self.now += Duration::from_millis(*ms),
        }
    }

    /// Every event delivered, and every side run, until nothing moves.
    fn settle(&mut self) -> Result<(), String> {
        for _ in 0..5_000 {
            let mut any = self.deliver(usize::MAX);
            if let Some(due) = self.source.next_due() {
                self.now = self.now.max(due);
            }
            any |= self.control(usize::MAX);
            any |= self.pump();
            any |= self.read(usize::MAX);
            any |= self.pass(usize::MAX);
            any |= self.reply(usize::MAX);
            if let Some(why) = &self.host.ended {
                return Err(format!("the relay ended: {why}"));
            }
            if let Some(why) = &self.rx.ended {
                return Err(format!("the receiving side ended: {why}"));
            }
            if !any && self.source.next_due().is_none() && self.events.is_empty() {
                return Ok(());
            }
        }
        Err("no quiet moment: the share stalled".into())
    }

    fn ensure(cond: bool, what: impl FnOnce() -> String) -> Result<(), String> {
        if cond { Ok(()) } else { Err(what()) }
    }

    /// The invariants, once the share settled.
    fn check(&self) -> Result<(), String> {
        let got = tree(&self.dst);
        let want = projection(&self.src, &self.filter);
        // What the watching side said is the folder as a listing sees it; under caps, a part of it.
        match self.caps {
            None => {
                let d = diff(&want, &self.told);
                Self::ensure(d.is_empty(), || format!("said is not the folder: {d:#?}"))?;
            }
            Some(caps) => {
                for (k, v) in &self.told {
                    Self::ensure(want.get(k) == Some(v), || {
                        format!("said {k}: {v:?}, the folder has {:?}", want.get(k))
                    })?;
                }
                let files = self
                    .told
                    .values()
                    .filter(|n| matches!(n, Node::File { .. }));
                Self::ensure(files.count() <= caps.files, || {
                    "said past the file count".into()
                })?;
            }
        }
        // The receiving side holds what was said: its files and links exactly, its folders
        // and those it made for what it wrote that are still folders in the share.
        let leaves = |t: &BTreeMap<String, Node>| -> BTreeMap<String, Node> {
            t.iter()
                .filter(|(_, n)| !matches!(n, Node::Dir))
                .map(|(k, n)| (k.clone(), n.clone()))
                .collect()
        };
        let d = diff(&leaves(&self.told), &leaves(&got));
        if self.caps.is_none() {
            Self::ensure(d.is_empty(), || {
                format!("arrived is not what was said: {d:#?}")
            })?;
        } else {
            let extra: Vec<&String> = d.iter().filter(|l| !l.starts_with("missing")).collect();
            Self::ensure(extra.is_empty(), || {
                format!("arrived but not said: {extra:#?}")
            })?;
        }
        for (k, n) in &self.told {
            if *n == Node::Dir && self.caps.is_none() {
                Self::ensure(got.get(k) == Some(&Node::Dir), || {
                    format!("folder {k} missing")
                })?;
            }
        }
        for (k, n) in &got {
            if *n != Node::Dir || self.told.get(k) == Some(&Node::Dir) {
                continue;
            }
            let prefix = format!("{k}/");
            let holds = self.told.keys().any(|t| t.starts_with(&prefix));
            Self::ensure(holds || real_folder(&self.src, k), || {
                format!("folder {k} arrived, and is neither said nor in the share")
            })?;
        }
        // The key never crosses, and nothing is read through a link.
        Self::ensure(self.marked.is_none(), || {
            format!("the key's bytes in {:?}", self.marked)
        })?;
        for (k, n) in &got {
            if let Node::File { .. } = n {
                let bytes = fs::read(abs(&self.dst, k)).unwrap_or_default();
                Self::ensure(!contains(&bytes, MARK), || {
                    format!("the key's bytes in {k}")
                })?;
            }
            Self::ensure(
                !k.split('/')
                    .any(|c| self.filter.never.iter().any(|n| n == c)),
                || format!("{k} from a key folder"),
            )?;
        }
        // Nothing is written outside the receiving side's folder.
        Self::ensure(tree(&self.outside) == self.outside_before, || {
            "the folder beside the share changed".into()
        })?;
        let mut names: Vec<String> = fs::read_dir(&self.base)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Self::ensure(names == ["dst", "outside", "src"], || {
            format!("written beside the share: {names:?}")
        })?;
        // Credit balances: all of it back, nothing owed or waiting.
        let allowed = *self.host.allowed.lock().unwrap();
        Self::ensure(allowed == self.host.window, || {
            format!("credit {allowed} of {}", self.host.window)
        })?;
        Self::ensure(
            self.host.control.owed.load(Ordering::SeqCst) == 0
                && self.host.control.queued.load(Ordering::SeqCst) == 0,
            || "credit or requests left on the way back".into(),
        )?;
        let status = self.host.status.lock().unwrap();
        Self::ensure(status.state == State::Live, || {
            format!("the share is {:?}, not live", status.state)
        })?;
        // The caps hold, and the relay keeps no more than what is listed.
        self.bounded(&got)
    }

    /// What the receiving side holds and the relay keeps is no more than the host's check
    /// lists, which its caps bound.
    fn bounded(&self, got: &BTreeMap<String, Node>) -> Result<(), String> {
        bounded(&self.host, got)
    }
}

fn bounded(host: &Host, got: &BTreeMap<String, Node>) -> Result<(), String> {
    let listed = &host.check.listed;
    let caps = host.check.caps;
    // A write in progress: one file, no larger than the share.
    let (temps, got): (BTreeMap<_, _>, BTreeMap<_, _>) = got
        .iter()
        .partition(|(k, _)| k.rsplit('/').next().unwrap_or(k).starts_with(TEMP_PREFIX));
    let temp_bytes = |n: &Node| match n {
        Node::File { size, .. } => *size,
        _ => u64::MAX,
    };
    if temps.len() > 1 || temps.values().any(|n| temp_bytes(n) > caps.bytes) {
        return Err(format!("writes in progress: {temps:?}"));
    }
    for k in got.keys() {
        if !listed.contains_key(*k) {
            return Err(format!("{k} arrived and isn't listed"));
        }
    }
    let leaves = got.len();
    let bytes: u64 = got
        .values()
        .map(|n| match n {
            Node::File { size, .. } => *size,
            _ => 0,
        })
        .sum();
    if leaves > caps.files || bytes > caps.bytes {
        return Err(format!(
            "the receiving side holds {leaves} files of {} and {bytes} bytes of {}",
            caps.files, caps.bytes
        ));
    }
    let d = host.delivery.lock().unwrap();
    for k in d.inflight.keys().chain(d.delivered.keys()) {
        if !listed.contains_key(k) {
            return Err(format!("the relay keeps {k}, which isn't listed"));
        }
    }
    if host.buffered() as u64 > host.window + host.window / 4 {
        return Err(format!("the relay holds {} bytes", host.buffered()));
    }
    Ok(())
}

// ----- strategies -----

fn rel_path() -> impl Strategy<Value = String> {
    prop::collection::vec(0..NAMES.len(), 1..=3)
        .prop_map(|v| v.iter().map(|&i| NAMES[i]).collect::<Vec<_>>().join("/"))
}

fn folder() -> impl Strategy<Value = String> {
    prop::collection::vec(0..NAMES.len(), 0..=2)
        .prop_map(|v| v.iter().map(|&i| NAMES[i]).collect::<Vec<_>>().join("/"))
}

/// A path whose last name may be `.gitignore`, for a link.
fn link_path() -> impl Strategy<Value = String> {
    (folder(), 0..=NAMES.len()).prop_map(|(dir, i)| {
        join(
            &dir,
            if i == NAMES.len() {
                ".gitignore"
            } else {
                NAMES[i]
            },
        )
    })
}

fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        9 => prop::collection::vec(prop::sample::select(b"xyz\n".to_vec()), 0..40)
            .prop_map(Body::Small),
        1 => (live::DATA_MAX..live::DATA_MAX * 3).prop_map(Body::Big),
    ]
}

fn change() -> impl Strategy<Value = Change> {
    prop_oneof![
        6 => (rel_path(), body()).prop_map(|(p, b)| Change::Write(p, b)),
        2 => (rel_path(), body()).prop_map(|(p, b)| Change::Append(p, b)),
        3 => rel_path().prop_map(Change::Remove),
        2 => rel_path().prop_map(Change::Mkdir),
        2 => (link_path(), any::<u8>()).prop_map(|(p, t)| Change::Link(p, t)),
        2 => (rel_path(), any::<u8>()).prop_map(|(p, t)| Change::Swap(p, t)),
        2 => (rel_path(), rel_path()).prop_map(|(a, b)| Change::Rename(a, b)),
        1 => (rel_path(), any::<bool>()).prop_map(|(p, x)| Change::Chmod(p, x)),
        2 => (
            folder(),
            prop::option::weighted(0.8, prop::collection::vec(0..PATTERNS.len(), 1..4))
        )
            .prop_map(|(d, r)| Change::Ignore(d, r)),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        10 => change().prop_map(Step::Change),
        4 => (1usize..8).prop_map(Step::Deliver),
        1 => Just(Step::Lose),
        1 => Just(Step::Rescan),
        4 => Just(Step::Pump),
        4 => prop_oneof![1usize..64, 64usize..4096, 4096usize..300_000].prop_map(Step::Read),
        3 => (1usize..4).prop_map(Step::Pass),
        3 => prop_oneof![1usize..16, 16usize..4096].prop_map(Step::Reply),
        3 => (1usize..4).prop_map(Step::Control),
        2 => (0u64..300).prop_map(Step::Tick),
    ]
}

fn setup() -> impl Strategy<Value = Setup> {
    (
        any::<bool>(),
        any::<bool>(),
        prop::sample::subsequence(vec![0usize, 1], 0..=2),
        prop::sample::subsequence(vec![0usize, 1, 2], 0..=3),
        prop::option::weighted(0.25, (2usize..10, 32u64..400)),
        prop::sample::select(vec![64 << 10, 100 << 10, 256 << 10, WINDOW]),
        prop::collection::vec(change(), 0..12),
    )
        .prop_map(
            |(host, inotify, exclude, include, caps, window, before)| Setup {
                host,
                inotify,
                exclude,
                include,
                caps: caps.map(|(files, bytes)| Caps { files, bytes }),
                window,
                before,
            },
        )
}

fn run(setup: &Setup, steps: &[Step]) -> Result<(), String> {
    let mut sim = Sim::new(setup);
    let mut result = Ok(());
    for s in steps {
        sim.step(s);
        if let Some(why) = &sim.host.ended {
            result = Err(format!("the relay ended mid-run: {why}"));
            break;
        }
    }
    result = result
        .and_then(|()| sim.settle())
        .and_then(|()| sim.check());
    result.map_err(|why| {
        let tail = sim.log.len().saturating_sub(60);
        format!("{why}\nlast said:\n{}", sim.log[tail..].join("\n"))
    })
}

proptest! {
    #![proptest_config(config(128))]

    #[test]
    fn a_share_arrives_as_its_folder_is_whatever_happens_on_the_way(
        setup in setup(),
        steps in prop::collection::vec(step(), 1..80),
    ) {
        if let Err(why) = run(&setup, &steps) {
            return Err(TestCaseError::fail(why));
        }
    }
}

/// A share with no rules: `before` in it, and its credit as the relay's.
fn plain(window: u64, before: Vec<Change>) -> Setup {
    Setup {
        host: false,
        inotify: false,
        exclude: Vec::new(),
        include: Vec::new(),
        caps: None,
        window,
        before,
    }
}

#[test]
fn a_folder_removed_while_a_file_in_it_crosses_is_removed_there_too() {
    let setup = plain(
        64 << 10,
        vec![Change::Write("a/b".into(), Body::Big(150_000))],
    );
    let all = usize::MAX;
    let steps = [
        Step::Control(all),
        Step::Pump,
        Step::Read(all),
        Step::Pass(all),
        Step::Reply(all),
        Step::Control(all),
        // The file's bytes begin, and the credit runs out mid-file.
        Step::Pump,
        Step::Change(Change::Remove("a".into())),
        Step::Deliver(all),
        Step::Tick(300),
        Step::Pump,
    ];
    if let Err(why) = run(&setup, &steps) {
        panic!("{why}");
    }
}

#[test]
fn a_change_under_a_folder_turned_link_reads_nothing_through_it() {
    let setup = plain(
        WINDOW,
        vec![Change::Write("a/b".into(), Body::Small(b"x".to_vec()))],
    );
    let all = usize::MAX;
    let round = [
        Step::Control(all),
        Step::Pump,
        Step::Read(all),
        Step::Pass(all),
        Step::Reply(all),
    ];
    let mut steps = vec![];
    steps.extend(round.iter().cloned());
    steps.extend(round.iter().cloned());
    // `a` becomes a link out of the share; only the event for what it held arrives, and the
    // file is asked for before the one for `a` does.
    steps.extend([
        Step::Change(Change::Link("a".into(), 4)),
        Step::Deliver(1),
        Step::Tick(300),
    ]);
    steps.extend(round.iter().cloned());
    steps.extend(round.iter().cloned());
    if let Err(why) = run(&setup, &steps) {
        panic!("{why}");
    }
}

// ----- a watching side that sends anything -----

/// Paths a watching side may name: plain ones, deep ones, and ones that must never cross.
fn hostile_path(i: usize) -> String {
    match i % 13 {
        0 => "a".into(),
        1 => "b".into(),
        2 => "a/f".into(),
        3 => "a/b/c".into(),
        4 => "d/e/f/g".into(),
        5 => "../x".into(),
        6 => "/etc/passwd".into(),
        7 => "a//b".into(),
        8 => format!("{TEMP_PREFIX}1"),
        9 => "a/../../x".into(),
        10 => "x\0y".into(),
        11 => "n".repeat(live::NAME_MAX + 1),
        _ => (0..30)
            .map(|i| format!("deep{i}"))
            .collect::<Vec<_>>()
            .join("/"),
    }
}

fn hostile_body(i: usize) -> Vec<u8> {
    match i % 5 {
        0 => Vec::new(),
        1 => b"x".to_vec(),
        2 => vec![b'y'; 40],
        3 => vec![b'z'; 100],
        _ => vec![b'w'; 300],
    }
}

#[derive(Debug, Clone)]
enum Bad {
    /// An entry: a file with these bytes, a folder, or a link to one of a few targets.
    List(usize, u8, usize),
    Gone(usize),
    /// A file as this side listed it: `Bytes`, its data cut one way or another, then `Sent`.
    Deliver(usize, u8),
    /// `Bytes` of a file, listed so or not.
    Bytes(usize, usize),
    Data(usize),
    Sent(bool),
    Abort,
    /// A message of the stream other than these.
    Other(u8),
    /// Bytes as they come, framed or not.
    Raw(Vec<u8>),
    /// One frame holding anything.
    Body(Vec<u8>),
    /// Data frames past any credit.
    Flood(usize),
    Pass(usize),
    /// What the receiving side answers, read back.
    Reply(usize),
    /// The receiving side answering anything.
    Answer(u8),
    /// Everything read so far written, and the answers read back.
    Drain,
}

/// Mostly the plain paths, so that what is listed, sent and said gone meets.
fn bad_path() -> impl Strategy<Value = usize> {
    prop_oneof![8 => 0usize..5, 2 => 5usize..13]
}

fn bad() -> impl Strategy<Value = Bad> {
    prop_oneof![
        6 => (bad_path(), 0u8..3, 0usize..5).prop_map(|(p, k, b)| Bad::List(p, k, b)),
        3 => bad_path().prop_map(Bad::Gone),
        6 => (bad_path(), prop_oneof![3 => Just(0u8), 1 => Just(4u8), 2 => 0u8..6])
            .prop_map(|(p, c)| Bad::Deliver(p, c)),
        1 => (bad_path(), 0usize..5).prop_map(|(p, b)| Bad::Bytes(p, b)),
        1 => (0usize..70_000).prop_map(Bad::Data),
        1 => any::<bool>().prop_map(Bad::Sent),
        1 => Just(Bad::Abort),
        1 => any::<u8>().prop_map(Bad::Other),
        1 => prop::collection::vec(any::<u8>(), 0..64).prop_map(Bad::Raw),
        1 => prop::collection::vec(any::<u8>(), 0..64).prop_map(Bad::Body),
        1 => (1usize..8).prop_map(Bad::Flood),
        4 => (1usize..4).prop_map(Bad::Pass),
        3 => (1usize..4096).prop_map(Bad::Reply),
        1 => any::<u8>().prop_map(Bad::Answer),
        3 => Just(Bad::Drain),
    ]
}

/// A watching side that sends what it likes into the relay's real checks, and a receiving side
/// that keeps the rules.
struct Hostile {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    dst: PathBuf,
    outside: PathBuf,
    outside_before: BTreeMap<String, Node>,
    host: Host,
    rx: Receiver,
    replies: VecDeque<u8>,
    /// What this side listed, by path, to send bytes the check lets through.
    mine: BTreeMap<String, (Entry, Vec<u8>)>,
    /// The bytes last sent as a file's.
    last: Vec<u8>,
}

impl Hostile {
    fn new(window: u64) -> Hostile {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (dst, outside) = (base.join("dst"), base.join("outside"));
        fs::create_dir(&dst).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("id_ed25519"), KEY).unwrap();
        let caps = Caps {
            files: 6,
            bytes: 200,
        };
        Hostile {
            outside_before: tree(&outside),
            _tmp: tmp,
            base,
            rx: Receiver::new(dst.clone()),
            dst,
            outside,
            host: Host::new(window, caps),
            replies: VecDeque::new(),
            mine: BTreeMap::new(),
            last: Vec::new(),
        }
    }

    fn entry(&self, path: String, kind: u8, body: usize) -> (Entry, Vec<u8>) {
        let bytes = hostile_body(body);
        let e = match kind % 3 {
            0 => Entry {
                path,
                kind: Kind::File,
                mode: 0o644,
                size: bytes.len() as u64,
                mtime_ns: 1,
                sha256: sha(&bytes),
                target: String::new(),
            },
            1 => Entry {
                path,
                kind: Kind::Dir,
                mode: 0o755,
                size: 0,
                mtime_ns: 0,
                sha256: String::new(),
                target: String::new(),
            },
            _ => Entry {
                path,
                kind: Kind::Link,
                mode: 0,
                size: 0,
                mtime_ns: 0,
                sha256: String::new(),
                target: match body % 3 {
                    0 => self.outside.to_string_lossy().into_owned(),
                    1 => "../../outside/id_ed25519".into(),
                    _ => String::new(),
                },
            },
        };
        (e, bytes)
    }

    fn frames(&mut self, b: &Bad) -> Vec<u8> {
        let mut out = Vec::new();
        let msg = |m: &Msg, out: &mut Vec<u8>| {
            let _ = live::encode(m, out);
        };
        let data = |d: &[u8], out: &mut Vec<u8>| {
            let _ = live::encode_data(d, out);
        };
        match b {
            Bad::List(p, k, body) => {
                let (e, bytes) = self.entry(hostile_path(*p), *k, *body);
                msg(&Msg::Entry(e.clone()), &mut out);
                self.mine.insert(e.path.clone(), (e, bytes));
            }
            Bad::Gone(p) => {
                let path = hostile_path(*p);
                msg(&Msg::Gone { path: path.clone() }, &mut out);
                self.mine.remove(&path);
            }
            Bad::Deliver(p, cut) => {
                let Some((e, bytes)) = self.mine.get(&hostile_path(*p)).cloned() else {
                    return out;
                };
                msg(&Msg::Bytes(e.clone()), &mut out);
                let mut sent = bytes.clone();
                match cut % 6 {
                    0 => {}
                    1 => {
                        sent.pop();
                    }
                    2 => sent.push(b'!'),
                    3 => sent.iter_mut().for_each(|b| *b = b'q'),
                    _ => {}
                }
                if cut % 6 == 4 && sent.len() > 1 {
                    let (a, b) = sent.split_at(sent.len() / 2);
                    data(a, &mut out);
                    data(b, &mut out);
                } else if cut % 6 != 5 {
                    data(&sent, &mut out);
                }
                msg(&Msg::Sent { sha256: sha(&sent) }, &mut out);
                self.last = sent;
            }
            Bad::Bytes(p, body) => {
                let (e, bytes) = self.entry(hostile_path(*p), 0, *body);
                msg(&Msg::Bytes(e), &mut out);
                self.last = bytes;
            }
            Bad::Data(n) => {
                let d = vec![b'd'; *n];
                if live::encode_data(&d, &mut out).is_err() {
                    // Too long to frame: a header claiming the most, then the bytes.
                    out.extend_from_slice(&[0xff, 0xff, 1]);
                    out.extend_from_slice(&d);
                }
                self.last.extend_from_slice(&d);
            }
            Bad::Sent(right) => msg(
                &Msg::Sent {
                    sha256: if *right {
                        sha(&self.last)
                    } else {
                        "0".repeat(64)
                    },
                },
                &mut out,
            ),
            Bad::Abort => msg(&Msg::Abort, &mut out),
            Bad::Other(k) => {
                let path = hostile_path(*k as usize);
                let m = match k % 10 {
                    0 => Msg::Hello { v: 99 },
                    1 => Msg::Begin { scan: 1 },
                    2 => Msg::End { scan: 1 },
                    3 => Msg::Idle { seq: 1 },
                    4 => Msg::Credit { bytes: u64::MAX },
                    5 => Msg::Want {
                        path,
                        sha256: String::new(),
                    },
                    6 => Msg::Rescan,
                    7 => Msg::Need {
                        path,
                        sha256: String::new(),
                    },
                    8 => Msg::Done { path, was: None },
                    _ => Msg::Skipped {
                        path,
                        why: "w".repeat(1000),
                    },
                };
                msg(&m, &mut out);
            }
            Bad::Raw(bytes) => out.extend_from_slice(bytes),
            Bad::Body(body) => {
                if luoto_shared::frame::encode(body, &mut out).is_err() {
                    out.extend_from_slice(&[0, 0]);
                }
            }
            Bad::Flood(n) => {
                for _ in 0..*n {
                    data(&[b'f'; live::DATA_MAX], &mut out);
                }
            }
            Bad::Pass(_) | Bad::Reply(_) | Bad::Answer(_) | Bad::Drain => {}
        }
        out
    }

    fn answer(&self, k: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let path = hostile_path(k as usize);
        let m = match k % 4 {
            0 => Msg::Need {
                path,
                sha256: "a".repeat(64),
            },
            1 => Msg::Done {
                path,
                was: Some("b".repeat(64)),
            },
            2 => Msg::Failed {
                path,
                error: "e".repeat(5000),
            },
            _ => {
                out.extend_from_slice(&[0, 0]);
                return out;
            }
        };
        let _ = live::encode(&m, &mut out);
        out
    }

    fn step(&mut self, b: &Bad) {
        match b {
            Bad::Pass(n) => {
                self.host.pass(*n, &mut self.rx);
                self.replies.extend(self.rx.replies.drain(..));
            }
            Bad::Reply(n) => {
                let n = (*n).min(self.replies.len());
                let bytes: Vec<u8> = self.replies.drain(..n).collect();
                self.host.answers(&bytes);
            }
            Bad::Answer(k) => {
                let bytes = self.answer(*k);
                self.host.answers(&bytes);
            }
            Bad::Drain => {
                self.host.pass(usize::MAX, &mut self.rx);
                let bytes = std::mem::take(&mut self.rx.replies);
                self.host.answers(&bytes);
            }
            _ => {
                let bytes = self.frames(b);
                self.host.read(&bytes);
            }
        }
        let _ = self.host.backs(usize::MAX);
    }

    fn check(&mut self) -> Result<(), String> {
        self.host.pass(usize::MAX, &mut self.rx);
        if let Some(why) = &self.rx.ended {
            return Err(format!(
                "the relay passed a frame the receiving side can't read: {why}"
            ));
        }
        if tree(&self.outside) != self.outside_before {
            return Err("the folder beside the share changed".into());
        }
        let mut names: Vec<String> = fs::read_dir(&self.base)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        if names != ["dst", "outside"] {
            return Err(format!("written beside the share: {names:?}"));
        }
        bounded(&self.host, &tree(&self.dst))
    }
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn a_watching_side_that_sends_anything_is_refused_or_ended_and_bounded(
        window in prop::sample::select(vec![4u64 << 10, 64 << 10, 256 << 10]),
        bads in prop::collection::vec(bad(), 1..60),
    ) {
        let mut h = Hostile::new(window);
        for b in &bads {
            h.step(b);
            // What the receiving side holds trails the check by what waits to be written.
            if h.host.chunks.is_empty()
                && let Err(why) = bounded(&h.host, &tree(&h.dst))
            {
                return Err(TestCaseError::fail(why));
            }
        }
        if let Err(why) = h.check() {
            return Err(TestCaseError::fail(why));
        }
    }
}

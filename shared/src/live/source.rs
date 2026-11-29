//! The watching side of a live share: lists a folder, turns the changes it is told of into
//! entries once they settle, and sends a file's bytes when asked, within the credit the host
//! grants. The event source is the caller's (inotify in an env, the OS's watcher on this
//! machine): it only says which paths changed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{DATA_MAX, Entry, Kind, Msg, TEMP_PREFIX, VERSION, encode, encode_data, permissions};
use crate::ignore::Ignore;

/// A change waits this long for the next before it is looked at.
pub const SETTLE: Duration = Duration::from_millis(20);
/// A path that keeps changing is looked at after this long anyway.
pub const SETTLE_MAX: Duration = Duration::from_millis(200);

/// How much one share may carry; past either, files are skipped and listed.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub files: usize,
    pub bytes: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Caps {
            files: 200_000,
            bytes: 10 << 30,
        }
    }
}

/// What a share leaves out besides its ignore rules.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    /// Names never sent wherever they are (a folder of this machine's keys).
    pub never: Vec<String>,
}

/// A file being sent in data frames.
struct Sending {
    file: File,
    left: u64,
    hasher: Sha256,
    path: String,
    stamp: Stamp,
}

/// What identifies a file's contents between two looks without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    size: u64,
    mtime_ns: i64,
    id: (u64, u64),
}

pub struct Source {
    root: PathBuf,
    filter: Filter,
    caps: Caps,
    ignore: Ignore,
    /// What the other side was told is there.
    known: BTreeMap<String, Entry>,
    skipped: BTreeSet<String>,
    total: u64,
    /// Paths to look at, with when they first and last changed.
    dirty: BTreeMap<String, (Instant, Instant)>,
    queue: VecDeque<Msg>,
    wants: VecDeque<(String, String)>,
    sending: Option<Sending>,
    credit: u64,
    scan: u64,
    idle_seq: u64,
    idle_sent: bool,
    rescan: bool,
    /// The set of folders changed since the event source last asked.
    folders_changed: bool,
}

impl Source {
    pub fn new(root: PathBuf, filter: Filter, caps: Caps) -> Self {
        Source {
            root,
            filter,
            caps,
            ignore: Ignore::new(),
            known: BTreeMap::new(),
            skipped: BTreeSet::new(),
            total: 0,
            dirty: BTreeMap::new(),
            queue: VecDeque::from([Msg::Hello { v: VERSION }]),
            wants: VecDeque::new(),
            sending: None,
            credit: 0,
            scan: 0,
            idle_seq: 0,
            idle_sent: false,
            rescan: true,
            folders_changed: true,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The folders being listed, for the event source to watch (relative, "" for the root).
    pub fn folders(&self) -> impl Iterator<Item = &str> {
        std::iter::once("").chain(
            self.known
                .values()
                .filter(|e| e.kind == Kind::Dir)
                .map(|e| e.path.as_str()),
        )
    }

    /// Whether the folders to watch changed since the last call.
    pub fn take_folders_changed(&mut self) -> bool {
        std::mem::take(&mut self.folders_changed)
    }

    /// List the whole folder again before anything else is sent.
    pub fn request_rescan(&mut self) {
        self.rescan = true;
    }

    /// The host's grant of `bytes` more.
    pub fn grant(&mut self, bytes: u64) {
        self.credit = self.credit.saturating_add(bytes);
    }

    /// The other side asks for `path`'s bytes, as listed with `sha256`.
    pub fn want(&mut self, path: String, sha256: String) {
        self.wants.push_back((path, sha256));
        self.idle_sent = false;
    }

    /// The event source saw `rel` change (created, written, moved, deleted).
    pub fn changed(&mut self, rel: &str, now: Instant) {
        if rel.split('/').any(|n| n.starts_with(TEMP_PREFIX)) {
            return;
        }
        self.dirty
            .entry(rel.to_string())
            .and_modify(|(_, last)| *last = now)
            .or_insert((now, now));
        self.idle_sent = false;
    }

    /// The event source lost track (an overflow, a watch it couldn't add).
    pub fn lost_track(&mut self) {
        self.rescan = true;
    }

    /// When the next settled change is due, for the caller's wait.
    pub fn next_due(&self) -> Option<Instant> {
        self.dirty
            .values()
            .map(|(first, last)| (*last + SETTLE).min(*first + SETTLE_MAX))
            .min()
    }

    /// Look at what changed and settled, list the folder if asked, and frame what credit
    /// allows into `out`. Whether anything is left to send.
    pub fn pump(&mut self, now: Instant, out: &mut Vec<u8>) -> bool {
        if self.rescan {
            self.rescan = false;
            self.list();
        }
        self.settle(now);
        loop {
            if let Some(msg) = self.queue.pop_front() {
                if !self.spend_on(&msg, out) {
                    self.queue.push_front(msg);
                    return true;
                }
                continue;
            }
            if self.sending.is_some() || !self.wants.is_empty() {
                if !self.send_bytes(out) {
                    return true;
                }
                continue;
            }
            break;
        }
        if self.dirty.is_empty() && !self.idle_sent {
            self.idle_seq += 1;
            let idle = Msg::Idle { seq: self.idle_seq };
            if self.spend_on(&idle, out) {
                self.idle_sent = true;
            }
        }
        !self.dirty.is_empty()
    }

    /// Frame `msg` if credit allows; whether it did.
    fn spend_on(&mut self, msg: &Msg, out: &mut Vec<u8>) -> bool {
        let mut buf = Vec::new();
        if encode(msg, &mut buf).is_err() {
            return true; // too large to frame: dropped (its path was checked to fit)
        }
        let len = buf.len() as u64;
        if len > self.credit {
            return false;
        }
        self.credit -= len;
        out.extend(buf);
        true
    }

    fn list(&mut self) {
        self.scan += 1;
        self.ignore = Ignore::new();
        self.ignore.add_excludes(&self.filter.exclude);
        self.ignore.add_includes(&self.filter.include);
        if let Ok(text) = fs::read_to_string(self.root.join(".git/info/exclude")) {
            self.ignore.add_file("", &text);
        }
        let told = std::mem::take(&mut self.known);
        self.skipped.clear();
        self.total = 0;
        self.folders_changed = true;
        self.dirty.clear();
        self.queue.retain(|m| matches!(m, Msg::Hello { .. }));
        self.queue.push_back(Msg::Begin { scan: self.scan });
        let mut found = Vec::new();
        self.walk("", &mut found);
        for e in found {
            self.queue.push_back(Msg::Entry(e));
        }
        self.queue.push_back(Msg::End { scan: self.scan });
        // What the other side was told of and the listing no longer holds (left out by a rule
        // that changed, or gone unseen) is said gone, deepest first: a child path sorts after
        // its folder's.
        for path in told.into_keys().rev() {
            if !self.known.contains_key(&path) {
                self.queue.push_back(Msg::Gone { path });
            }
        }
        self.idle_sent = false;
    }

    /// Entries under folder `rel`, depth first, its `.gitignore` read before its names.
    fn walk(&mut self, rel: &str, found: &mut Vec<Entry>) {
        let dir = self.abs(rel);
        if let Ok(text) = fs::read_to_string(dir.join(".gitignore")) {
            self.ignore.add_file(rel, &text);
        }
        let Ok(rd) = fs::read_dir(&dir) else { return };
        let mut names: Vec<_> = rd.flatten().map(|d| d.file_name()).collect();
        names.sort();
        for name in names {
            let Some(name) = name.to_str().map(str::to_string) else {
                self.skip(format!("{rel}/?"), "a name that isn't UTF-8");
                continue;
            };
            let path = join(rel, &name);
            match self.look(&path) {
                Look::Entry(e) if e.kind == Kind::Dir => {
                    self.known.insert(path.clone(), e.clone());
                    found.push(e);
                    self.walk(&path, found);
                }
                Look::Entry(e) => {
                    self.known.insert(path, e.clone());
                    found.push(e);
                }
                Look::Walk => self.walk(&path, found),
                Look::Busy => {
                    let now = Instant::now();
                    self.dirty.insert(path, (now, now));
                }
                Look::Out | Look::Gone => {}
                Look::Skip(why) => self.skip(path, why),
            }
        }
    }

    fn skip(&mut self, path: String, why: &str) {
        if self.skipped.insert(path.clone()) {
            self.queue.push_back(Msg::Skipped {
                path,
                why: why.into(),
            });
        }
    }

    /// What `path` is now, as the share sees it.
    fn look(&mut self, path: &str) -> Look {
        let name = path.rsplit('/').next().unwrap_or(path);
        if name.starts_with(TEMP_PREFIX) || self.filter.never.iter().any(|n| n == name) {
            return Look::Out;
        }
        if super::check_path(path).is_err() {
            return Look::Skip("a path too long or not plain");
        }
        let abs = self.abs(path);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            return Look::Gone;
        };
        let ft = meta.file_type();
        let is_dir = ft.is_dir();
        if self.ignore.is_ignored(path, is_dir) {
            return if is_dir && self.ignore.includes_under(path) {
                Look::Walk
            } else {
                Look::Out
            };
        }
        let mode = mode_of(&meta);
        if is_dir {
            return Look::Entry(Entry {
                path: path.into(),
                kind: Kind::Dir,
                mode,
                size: 0,
                mtime_ns: 0,
                sha256: String::new(),
                target: String::new(),
            });
        }
        if ft.is_symlink() {
            let Ok(target) = fs::read_link(&abs) else {
                return Look::Gone;
            };
            let Some(target) = target.to_str().map(str::to_string) else {
                return Look::Skip("a link target that isn't UTF-8");
            };
            return Look::Entry(Entry {
                path: path.into(),
                kind: Kind::Link,
                mode: 0,
                size: 0,
                mtime_ns: 0,
                sha256: String::new(),
                target,
            });
        }
        if !ft.is_file() {
            return Look::Skip("not a file, folder or link");
        }
        let was = self.known.get(path);
        let stamp = stamp_of(&meta);
        // Unchanged since it was hashed: keep its hash.
        if let Some(w) = was
            && w.kind == Kind::File
            && w.size == stamp.size
            && w.mtime_ns == stamp.mtime_ns
            && w.mode == mode
        {
            return Look::Entry(w.clone());
        }
        let grown = (self.total - was.map_or(0, |w| w.size).min(self.total)) + stamp.size;
        if grown > self.caps.bytes || (was.is_none() && self.known.len() >= self.caps.files) {
            return Look::Skip("past the share's size or file count");
        }
        match hash_file(&abs, stamp) {
            Some(sha256) => {
                self.total = grown;
                Look::Entry(Entry {
                    path: path.into(),
                    kind: Kind::File,
                    mode,
                    size: stamp.size,
                    mtime_ns: stamp.mtime_ns,
                    sha256,
                    target: String::new(),
                })
            }
            // It changed while read: looked at again once it settles.
            None => Look::Busy,
        }
    }

    /// Turn the changes that settled into entries and deletes.
    fn settle(&mut self, now: Instant) {
        let due: Vec<String> = self
            .dirty
            .iter()
            .filter(|(_, (first, last))| now >= *last + SETTLE || now >= *first + SETTLE_MAX)
            .map(|(p, _)| p.clone())
            .collect();
        for path in due {
            self.dirty.remove(&path);
            if path.rsplit('/').next() == Some(".gitignore")
                || path == ".git/info/exclude"
                || path == ".git/info"
            {
                self.rescan = true;
                continue;
            }
            if path.is_empty() {
                continue;
            }
            // Under a folder the share leaves out or doesn't hold: nothing to say.
            if let Some((parent, _)) = path.rsplit_once('/')
                && !self.known.contains_key(parent)
                && !self.ignore.includes_under(parent)
            {
                continue;
            }
            match self.look(&path) {
                Look::Entry(e) => {
                    let new_dir = e.kind == Kind::Dir && !self.known.contains_key(&path);
                    self.folders_changed |= new_dir;
                    if self.known.get(&path) != Some(&e) {
                        self.known.insert(path.clone(), e.clone());
                        self.queue.push_back(Msg::Entry(e));
                    }
                    if new_dir {
                        // Moved in with contents: no event comes for what it holds.
                        let mut found = Vec::new();
                        self.walk(&path, &mut found);
                        self.queue.extend(found.into_iter().map(Msg::Entry));
                    }
                }
                Look::Gone | Look::Out => self.forget(&path),
                Look::Walk => {}
                Look::Busy => {
                    self.dirty.insert(path, (now, now));
                }
                Look::Skip(why) => {
                    self.forget(&path);
                    self.skip(path, why);
                }
            }
        }
        if self.rescan {
            self.rescan = false;
            self.list();
        }
    }

    /// `path` and anything under it are no longer there.
    fn forget(&mut self, path: &str) {
        // What is under it sorts together from `path/`; a sibling such as `path.json` sorts
        // between `path` and that, so the two are gathered apart.
        let prefix = format!("{path}/");
        let under: Vec<String> = self
            .known
            .get_key_value(path)
            .map(|(k, _)| k.clone())
            .into_iter()
            .chain(
                self.known
                    .range(prefix.clone()..)
                    .take_while(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, _)| k.clone()),
            )
            .collect();
        if under.is_empty() {
            return;
        }
        // Deepest first, so a folder goes once it is empty.
        for k in under.iter().rev() {
            if let Some(e) = self.known.remove(k) {
                self.total = self.total.saturating_sub(e.size);
                self.folders_changed |= e.kind == Kind::Dir;
            }
            self.queue.push_back(Msg::Gone { path: k.clone() });
        }
    }

    /// Frame the next wanted file's bytes within credit; whether credit allowed progress.
    fn send_bytes(&mut self, out: &mut Vec<u8>) -> bool {
        if self.sending.is_none() {
            let Some((path, sha256)) = self.wants.pop_front() else {
                return true;
            };
            // Only what is still as listed: a newer entry was sent, and is asked for anew.
            let Some(entry) = self
                .known
                .get(&path)
                .filter(|e| e.sha256 == sha256)
                .cloned()
            else {
                return true;
            };
            let abs = self.abs(&path);
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                return true;
            };
            let stamp = stamp_of(&meta);
            let Some(file) = open_same(&abs, stamp) else {
                return true;
            };
            if !self.spend_on(&Msg::Bytes(entry), out) {
                // No credit yet: ask again next time.
                self.wants.push_front((path, sha256));
                return false;
            }
            self.sending = Some(Sending {
                file,
                left: stamp.size,
                hasher: Sha256::new(),
                path,
                stamp,
            });
        }
        let Some(s) = self.sending.as_mut() else {
            return true;
        };
        while s.left > 0 {
            let n = (s.left as usize).min(DATA_MAX);
            if (n as u64 + 3) > self.credit {
                return false;
            }
            let mut chunk = vec![0u8; n];
            if s.file.read_exact(&mut chunk).is_err() {
                self.sending = None;
                self.queue.push_back(Msg::Abort);
                return true;
            }
            s.hasher.update(&chunk);
            s.left -= n as u64;
            let before = out.len();
            let _ = encode_data(&chunk, out);
            self.credit = self.credit.saturating_sub((out.len() - before) as u64);
        }
        let Some(s) = self.sending.take() else {
            return true;
        };
        let still = fs::symlink_metadata(self.abs(&s.path))
            .map(|m| stamp_of(&m))
            .ok();
        let msg = if still == Some(s.stamp) {
            Msg::Sent {
                sha256: hex::encode(s.hasher.finalize()),
            }
        } else {
            // Changed while read: what was sent is dropped; its event brings the new one.
            self.dirty
                .entry(s.path.clone())
                .or_insert((Instant::now(), Instant::now()));
            Msg::Abort
        };
        self.queue.push_back(msg);
        true
    }

    fn abs(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }
}

enum Look {
    Entry(Entry),
    /// Left out, but walked for what an include takes back.
    Walk,
    Out,
    Gone,
    /// A file that changed while it was read.
    Busy,
    Skip(&'static str),
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn stamp_of(meta: &fs::Metadata) -> Stamp {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos() as i64);
    Stamp {
        size: meta.len(),
        mtime_ns,
        id: id_of(meta),
    }
}

#[cfg(unix)]
fn id_of(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn id_of(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    permissions(meta.permissions().mode())
}

#[cfg(not(unix))]
fn mode_of(meta: &fs::Metadata) -> u32 {
    if meta.is_dir() { 0o755 } else { 0o644 }
}

/// `abs` opened for reading only if it is still the regular file `stamp` describes: never
/// through a link swapped in since it was looked at.
fn open_same(abs: &Path, stamp: Stamp) -> Option<File> {
    let file = File::open(abs).ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file() && stamp_of(&meta) == stamp).then_some(file)
}

/// The SHA-256 of the file `stamp` describes, or none if it changed while read.
fn hash_file(abs: &Path, stamp: Stamp) -> Option<String> {
    let mut file = open_same(abs, stamp)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let after = fs::symlink_metadata(abs).map(|m| stamp_of(&m)).ok()?;
    (after == stamp).then(|| hex::encode(h.finalize()))
}

/// The SHA-256 of `bytes`, as entries carry it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Decoder, MAX_FRAME};
    use crate::live::{Frame, decode};

    fn drain(src: &mut Source, now: Instant) -> Vec<Msg> {
        let mut out = Vec::new();
        src.pump(now, &mut out);
        let mut d = Decoder::new(MAX_FRAME);
        d.push(&out);
        let mut msgs = Vec::new();
        while let Some(body) = d.next_frame().unwrap() {
            if let Frame::Msg(m) = decode(body).unwrap() {
                msgs.push(m);
            }
        }
        msgs
    }

    fn paths(msgs: &[Msg]) -> Vec<String> {
        msgs.iter()
            .filter_map(|m| match m {
                Msg::Entry(e) => Some(e.path.clone()),
                _ => None,
            })
            .collect()
    }

    fn source(dir: &Path) -> Source {
        let mut s = Source::new(
            dir.to_path_buf(),
            Filter {
                never: vec![".ssh".into()],
                ..Filter::default()
            },
            Caps::default(),
        );
        s.grant(1 << 30);
        s
    }

    #[test]
    fn a_listing_follows_gitignore_and_leaves_keys_out() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join(".gitignore"), "target/\n*.pyc\n").unwrap();
        fs::create_dir_all(d.join("src/pkg")).unwrap();
        fs::write(d.join("src/pkg/a.py"), "print(1)").unwrap();
        fs::write(d.join("src/pkg/a.pyc"), "x").unwrap();
        fs::create_dir_all(d.join("target/debug")).unwrap();
        fs::write(d.join("target/debug/bin"), "x").unwrap();
        fs::create_dir_all(d.join(".ssh")).unwrap();
        fs::write(d.join(".ssh/id"), "key").unwrap();
        let mut s = source(d);
        let msgs = drain(&mut s, Instant::now());
        assert_eq!(msgs[0], Msg::Hello { v: VERSION });
        assert_eq!(msgs[1], Msg::Begin { scan: 1 });
        assert_eq!(
            paths(&msgs),
            [".gitignore", "src", "src/pkg", "src/pkg/a.py"]
        );
        assert!(matches!(msgs.last(), Some(Msg::Idle { .. })));
        let a = msgs
            .iter()
            .find_map(|m| match m {
                Msg::Entry(e) if e.path == "src/pkg/a.py" => Some(e.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(a.sha256, sha256_hex(b"print(1)"));
    }

    fn gone(msgs: &[Msg]) -> Vec<String> {
        msgs.iter()
            .filter_map(|m| match m {
                Msg::Gone { path } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn what_a_new_gitignore_leaves_out_is_said_gone_after_it_was_sent() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("dist")).unwrap();
        fs::write(d.join("dist/out.js"), "built").unwrap();
        fs::write(d.join("job.py"), "print(1)").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        assert_eq!(
            paths(&drain(&mut s, now)),
            ["dist", "dist/out.js", "job.py"]
        );
        fs::write(d.join(".gitignore"), "dist/\n").unwrap();
        s.changed(".gitignore", now);
        let later = now + SETTLE_MAX;
        let msgs = drain(&mut s, later);
        assert_eq!(paths(&msgs), [".gitignore", "job.py"]);
        assert_eq!(gone(&msgs), ["dist/out.js", "dist"]);
    }

    #[test]
    fn a_folder_gone_takes_what_it_held_whatever_sorts_beside_it() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("pkg/a.py"), "a").unwrap();
        fs::write(d.join("pkg.json"), "{}").unwrap();
        fs::write(d.join("pkg-lock"), "x").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::remove_dir_all(d.join("pkg")).unwrap();
        s.changed("pkg", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["pkg/a.py", "pkg"]);
    }

    #[test]
    fn changes_settle_then_send_entries_and_deletes() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("a.txt"), "1").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::write(d.join("a.txt"), "two").unwrap();
        fs::create_dir_all(d.join("moved/in")).unwrap();
        fs::write(d.join("moved/in/b.txt"), "b").unwrap();
        s.changed("a.txt", now);
        s.changed("moved", now);
        assert!(paths(&drain(&mut s, now)).is_empty(), "not settled yet");
        let later = now + SETTLE + Duration::from_millis(1);
        let msgs = drain(&mut s, later);
        assert_eq!(
            paths(&msgs),
            ["a.txt", "moved", "moved/in", "moved/in/b.txt"]
        );
        fs::remove_dir_all(d.join("moved")).unwrap();
        s.changed("moved", later);
        let msgs = drain(&mut s, later + SETTLE * 2);
        let gone: Vec<&Msg> = msgs
            .iter()
            .filter(|m| matches!(m, Msg::Gone { .. }))
            .collect();
        assert_eq!(
            gone,
            [
                &Msg::Gone {
                    path: "moved/in/b.txt".into()
                },
                &Msg::Gone {
                    path: "moved/in".into()
                },
                &Msg::Gone {
                    path: "moved".into()
                },
            ],
            "deepest first"
        );
    }

    #[test]
    fn bytes_go_only_when_asked_and_within_credit() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let body = vec![b'x'; DATA_MAX * 2 + 10];
        fs::write(d.join("big.bin"), &body).unwrap();
        let mut s = Source::new(d.to_path_buf(), Filter::default(), Caps::default());
        s.grant(64 * 1024);
        let now = Instant::now();
        let mut out = Vec::new();
        s.pump(now, &mut out);
        s.want("big.bin".into(), sha256_hex(&body));
        let mut got = Vec::new();
        let mut sent = None;
        for _ in 0..10 {
            let mut buf = Vec::new();
            s.pump(now, &mut buf);
            assert!(buf.len() <= 64 * 1024, "never past the credit granted");
            let mut dec = Decoder::new(MAX_FRAME);
            dec.push(&buf);
            while let Some(f) = dec.next_frame().unwrap() {
                match decode(f).unwrap() {
                    Frame::Data(b) => got.extend_from_slice(b),
                    Frame::Msg(Msg::Sent { sha256 }) => sent = Some(sha256),
                    Frame::Msg(_) => {}
                }
            }
            s.grant(64 * 1024);
        }
        assert_eq!(got, body);
        assert_eq!(sent, Some(sha256_hex(&body)));
    }

    #[test]
    fn a_share_past_its_caps_lists_what_it_skips() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("a"), "12345").unwrap();
        fs::write(d.join("b"), "12345").unwrap();
        let mut s = Source::new(
            d.to_path_buf(),
            Filter::default(),
            Caps {
                files: 10,
                bytes: 7,
            },
        );
        s.grant(1 << 20);
        let msgs = drain(&mut s, Instant::now());
        assert_eq!(paths(&msgs), ["a"]);
        assert!(
            msgs.iter()
                .any(|m| matches!(m, Msg::Skipped { path, .. } if path == "b"))
        );
    }
}

//! The watching side of a live share: lists a folder, turns the changes it is told of into
//! entries once they settle, and sends a file's bytes when asked, within the credit the host
//! grants. The event source is the caller's (inotify in an env, the OS's watcher on this
//! machine): it only says which paths changed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{DATA_MAX, Entry, Kind, Msg, TEMP_PREFIX, VERSION, encode, encode_data};
use crate::ignore::Ignore;

/// A change waits this long for the next before it is looked at.
pub const SETTLE: Duration = Duration::from_millis(20);
/// A path that keeps changing is looked at after this long anyway.
pub const SETTLE_MAX: Duration = Duration::from_millis(200);
/// The longest a file that changes as it is read waits before the next look.
const BUSY_MAX: Duration = Duration::from_secs(5);
/// The most of a rules file (`.gitignore`) read.
const RULES_MAX: u64 = 1 << 20;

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
    /// During a listing, what the other side was told before it: an unchanged file keeps its
    /// hash, and what the listing no longer holds is said gone.
    prior: BTreeMap<String, Entry>,
    /// Folders the ignore rules leave out but that are walked for what an include takes back.
    walked: BTreeSet<String>,
    /// Which folder each listed or walked one is (device, inode), to tell one moved or made
    /// over it.
    folder_ids: HashMap<String, (u64, u64)>,
    skipped: BTreeSet<String>,
    total: u64,
    /// Paths to look at, with when they first and last changed.
    dirty: BTreeMap<String, (Instant, Instant)>,
    /// How many looks in a row found each of these files changing as it was read.
    busy: HashMap<String, u32>,
    queue: VecDeque<Msg>,
    wants: VecDeque<(String, String)>,
    /// What `wants` holds, so each file is asked for once.
    wanted: HashSet<(String, String)>,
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
            prior: BTreeMap::new(),
            walked: BTreeSet::new(),
            folder_ids: HashMap::new(),
            skipped: BTreeSet::new(),
            total: 0,
            dirty: BTreeMap::new(),
            busy: HashMap::new(),
            queue: VecDeque::from([Msg::Hello { v: VERSION }]),
            wants: VecDeque::new(),
            wanted: HashSet::new(),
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

    /// The folders being listed, for the event source to watch (relative, "" for the root):
    /// the share's own and the left-out ones walked for an include.
    pub fn folders(&self) -> impl Iterator<Item = &str> {
        std::iter::once("")
            .chain(
                self.known
                    .values()
                    .filter(|e| e.kind == Kind::Dir)
                    .map(|e| e.path.as_str()),
            )
            .chain(self.walked.iter().map(String::as_str))
    }

    /// Folder `rel` can't be watched (the event source ran out of watches): said once, and its
    /// changes arrive with the next listing.
    pub fn unwatched(&mut self, rel: &str) {
        let path = if rel.is_empty() { "." } else { rel };
        self.skip(
            path.to_string(),
            "no watch left for this folder: its changes arrive with the next listing",
        );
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

    /// What the host sent: credit, a file wanted, a listing again. Anything else is no message
    /// for this side.
    pub fn from_host(&mut self, msg: Msg) {
        match msg {
            Msg::Credit { bytes } => self.grant(bytes),
            Msg::Want { path, sha256 } => self.want(path, sha256),
            Msg::Rescan => self.request_rescan(),
            _ => {}
        }
    }

    /// The other side asks for `path`'s bytes, as listed with `sha256`. Only what is listed so,
    /// and once: however much the other side asks, this side holds no more than its listing.
    pub fn want(&mut self, path: String, sha256: String) {
        if self.known.get(&path).is_none_or(|e| e.sha256 != sha256) {
            return;
        }
        if self.wanted.insert((path.clone(), sha256.clone())) {
            self.wants.push_back((path, sha256));
            self.idle_sent = false;
        }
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
            // A file's bytes, once begun, go before anything else, and what ends them right
            // after: what came between could remove or take the place they land in.
            if self.sending.is_some() {
                if !self.send_bytes(out) {
                    return true;
                }
                continue;
            }
            if let Some(msg) = self.queue.pop_front() {
                if !self.spend_on(&msg, out) {
                    self.queue.push_front(msg);
                    return true;
                }
                continue;
            }
            if !self.wants.is_empty() {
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
        if let Some(text) = self.rules(".git/info/exclude") {
            self.ignore.add_file("", &text);
        }
        self.prior = std::mem::take(&mut self.known);
        // Deletes still queued were never said: said again below, from what the listing lacks.
        let mut entries: BTreeSet<String> = self.prior.keys().cloned().collect();
        for m in &self.queue {
            if let Msg::Gone { path } = m {
                entries.insert(path.clone());
            }
        }
        let walked = std::mem::take(&mut self.walked);
        self.folder_ids.clear();
        self.skipped.clear();
        self.total = 0;
        self.folders_changed = true;
        self.dirty.clear();
        // What ends a file whose bytes went out stays, in its place before everything else.
        self.queue
            .retain(|m| matches!(m, Msg::Hello { .. } | Msg::Sent { .. } | Msg::Abort));
        let mut found = Vec::new();
        self.walk("", &mut found);
        // What is gone goes first: a folder a link or file replaced is empty by its entry.
        for path in self.gone_after_listing(entries, walked) {
            self.queue.push_back(Msg::Gone { path });
        }
        self.queue.push_back(Msg::Begin { scan: self.scan });
        for e in found {
            self.queue.push_back(Msg::Entry(e));
        }
        self.queue.push_back(Msg::End { scan: self.scan });
        self.idle_sent = false;
    }

    /// What the other side was told of (`entries`, and the folders `walked` for an include,
    /// which it made to hold what the include took back) and the listing no longer holds,
    /// left out by a rule that changed or gone unseen, deepest first (a child path sorts after
    /// its folder's). A file that was changing as it was read isn't gone: it keeps what was
    /// said of it until it settles and is looked at again.
    fn gone_after_listing(
        &mut self,
        entries: BTreeSet<String>,
        walked: BTreeSet<String>,
    ) -> Vec<String> {
        let prior = std::mem::take(&mut self.prior);
        let told: BTreeSet<&String> = entries.union(&walked).collect();
        let mut gone = Vec::new();
        for path in told.into_iter().rev() {
            // Walked before and still: the other side may hold it as before.
            let still_walked = self.walked.contains(path) && !entries.contains(path);
            if self.known.contains_key(path) || still_walked {
                continue;
            }
            let path = path.clone();
            if self.dirty.contains_key(&path) {
                if let Some(e) = prior.get(&path) {
                    self.record(e.clone());
                }
                continue;
            }
            gone.push(path);
        }
        gone
    }

    fn folder_id(&self, rel: &str) -> Option<(u64, u64)> {
        fs::symlink_metadata(self.abs(rel))
            .ok()
            .filter(|m| m.is_dir())
            .map(|m| id_of(&m))
    }

    fn note_folder(&mut self, rel: &str) {
        if let Some(id) = self.folder_id(rel) {
            self.folder_ids.insert(rel.to_string(), id);
        }
    }

    /// Whether folder `rel` is another than the one listed or walked there: one moved or made
    /// over it since.
    fn other_folder(&self, rel: &str) -> bool {
        self.folder_ids
            .get(rel)
            .is_some_and(|id| self.folder_id(rel) != Some(*id))
    }

    /// Folder `rel` is another than the one there before: what that one held and this one
    /// doesn't is said gone, then this one is listed, an unchanged file keeping its hash.
    fn relist_folder(&mut self, rel: &str) {
        let prefix = format!("{rel}/");
        let before: Vec<String> = self
            .known
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        let walked_before: Vec<String> = self
            .walked
            .range(prefix.clone()..)
            .take_while(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for k in &before {
            if let Some(e) = self.known.remove(k) {
                self.total = self.total.saturating_sub(e.size);
                self.prior.insert(k.clone(), e);
            }
        }
        for k in &walked_before {
            self.walked.remove(k);
        }
        self.folder_ids.retain(|k, _| !k.starts_with(&prefix));
        self.note_folder(rel);
        self.folders_changed = true;
        let mut found = Vec::new();
        self.walk(rel, &mut found);
        self.prior.clear();
        // An entry is gone once it isn't one, though a folder walked there now; a folder
        // walked before, once neither.
        let gone: BTreeSet<String> = before
            .into_iter()
            .filter(|k| !self.known.contains_key(k))
            .chain(
                walked_before
                    .into_iter()
                    .filter(|k| !self.known.contains_key(k) && !self.walked.contains(k)),
            )
            .collect();
        for path in gone.into_iter().rev() {
            self.queue.push_back(Msg::Gone { path });
        }
        self.queue.extend(found.into_iter().map(Msg::Entry));
    }

    /// `e` as what the other side is told is there, its size counted in the share's.
    fn record(&mut self, e: Entry) {
        let size = e.size;
        let was = self.known.insert(e.path.clone(), e).map_or(0, |w| w.size);
        self.total = self.total.saturating_sub(was).saturating_add(size);
    }

    /// Entries under folder `rel`, depth first, its `.gitignore` read before its names. Never
    /// through a link: a folder swapped for one since it was looked at isn't read.
    fn walk(&mut self, rel: &str, found: &mut Vec<Entry>) {
        if !self.real_folder(rel) {
            return;
        }
        let dir = self.abs(rel);
        if let Some(text) = self.rules(&join(rel, ".gitignore")) {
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
            // The folder it is in was found a folder just above.
            match self.look(&path, true) {
                Look::Entry(e) if e.kind == Kind::Dir => {
                    self.record(e.clone());
                    found.push(e);
                    self.note_folder(&path);
                    self.walk(&path, found);
                }
                Look::Entry(e) => {
                    self.record(e.clone());
                    found.push(e);
                }
                Look::Walk => {
                    self.walked.insert(path.clone());
                    self.note_folder(&path);
                    self.walk(&path, found);
                }
                Look::Busy => {
                    let now = Instant::now();
                    self.dirty.insert(path, (now, now));
                }
                Look::Out | Look::Gone => {}
                Look::Skip(why) => self.skip(path, why),
            }
        }
    }

    /// The text of rules file `rel`: only a file, never one reached through a link (whose
    /// rules would tell which files cross), and no more than [`RULES_MAX`].
    fn rules(&self, rel: &str) -> Option<String> {
        if !self.real_above(rel) {
            return None;
        }
        let abs = self.abs(rel);
        let meta = fs::symlink_metadata(&abs).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mut text = String::new();
        open_same(&abs, stamp_of(&meta))?
            .take(RULES_MAX)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }

    /// Whether every folder above `path` is a folder, not a link to one: nothing is read
    /// through a link, whatever it points to.
    fn real_above(&self, path: &str) -> bool {
        let mut at = 0;
        while let Some(i) = path[at..].find('/') {
            let folder = &path[..at + i];
            match fs::symlink_metadata(self.abs(folder)) {
                Ok(m) if m.file_type().is_dir() => {}
                _ => return false,
            }
            at += i + 1;
        }
        true
    }

    /// Whether `rel` is a folder, and every folder above it too ("" is the root).
    fn real_folder(&self, rel: &str) -> bool {
        rel.is_empty()
            || (self.real_above(rel)
                && fs::symlink_metadata(self.abs(rel)).is_ok_and(|m| m.file_type().is_dir()))
    }

    fn skip(&mut self, path: String, why: &str) {
        if self.skipped.insert(path.clone()) {
            self.queue.push_back(Msg::Skipped {
                path,
                why: why.into(),
            });
        }
    }

    /// What `path` is now, as the share sees it; `above_checked` when the folders above it were
    /// just found folders (a walk of them).
    fn look(&mut self, path: &str, above_checked: bool) -> Look {
        let name = path.rsplit('/').next().unwrap_or(path);
        // A name never sent is never sent from anywhere under it either.
        let never = path
            .split('/')
            .any(|n| self.filter.never.iter().any(|k| k == n));
        if name.starts_with(TEMP_PREFIX) || never {
            return Look::Out;
        }
        if super::check_path(path).is_err() {
            return Look::Skip("a path too long or not plain");
        }
        // Under a folder that is now a link: no longer in the share.
        if !above_checked && !self.real_above(path) {
            return Look::Gone;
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
        // Past the share's count nothing new is listed, of any kind, as the host counts
        // (with what is walked for an include, which the other side makes to hold it).
        let held = self.known.get(path).map(|w| w.size);
        if held.is_none() && self.known.len() + self.walked.len() >= self.caps.files {
            return Look::Skip("past the share's size or file count");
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
        let stamp = stamp_of(&meta);
        let grown = self.total.saturating_sub(held.unwrap_or(0)) + stamp.size;
        if grown > self.caps.bytes {
            return Look::Skip("past the share's size or file count");
        }
        // Unchanged since it was hashed (as told, or before this listing): keep its hash.
        let was = self.known.get(path).or_else(|| self.prior.get(path));
        if let Some(w) = was
            && w.kind == Kind::File
            && w.size == stamp.size
            && w.mtime_ns == stamp.mtime_ns
            && w.mode == mode
        {
            return Look::Entry(w.clone());
        }
        match hash_file(&abs, stamp) {
            Hashed::Done(sha256) => Look::Entry(Entry {
                path: path.into(),
                kind: Kind::File,
                mode,
                size: stamp.size,
                mtime_ns: stamp.mtime_ns,
                sha256,
                target: String::new(),
            }),
            // It changed while read: looked at again once it settles.
            Hashed::Changed => Look::Busy,
            Hashed::Unreadable => Look::Skip("can't be read"),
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
            // Under a folder the share leaves out or doesn't hold (or holds as a link or a
            // file): nothing to say.
            if let Some((parent, _)) = path.rsplit_once('/') {
                let held = match self.known.get(parent) {
                    Some(e) => e.kind == Kind::Dir,
                    None => self.walked.contains(parent) || self.ignore.includes_under(parent),
                };
                if !held {
                    continue;
                }
            }
            match self.look(&path, false) {
                Look::Entry(e) => {
                    self.busy.remove(&path);
                    let was_dir = self.known.get(&path).is_some_and(|k| k.kind == Kind::Dir)
                        || self.walked.contains(&path);
                    if was_dir && e.kind != Kind::Dir {
                        // A folder replaced by a file or link: what it held goes first.
                        self.forget(&path);
                    }
                    let new_dir = e.kind == Kind::Dir && !was_dir;
                    let other = e.kind == Kind::Dir && was_dir && self.other_folder(&path);
                    self.folders_changed |= new_dir;
                    if self.known.get(&path) != Some(&e) {
                        self.record(e.clone());
                        self.queue.push_back(Msg::Entry(e));
                    }
                    if new_dir {
                        // Moved in with contents: no event comes for what it holds.
                        self.note_folder(&path);
                        let mut found = Vec::new();
                        self.walk(&path, &mut found);
                        self.queue.extend(found.into_iter().map(Msg::Entry));
                    } else if other {
                        self.relist_folder(&path);
                    }
                }
                Look::Gone | Look::Out => {
                    self.busy.remove(&path);
                    self.forget(&path);
                }
                Look::Walk => {
                    // A file or link replaced by a folder the rules leave out.
                    if self.known.contains_key(&path) {
                        self.forget(&path);
                    }
                    if self.walked.insert(path.clone()) {
                        // Moved in with contents: what an include takes back from it comes now.
                        self.folders_changed = true;
                        self.note_folder(&path);
                        let mut found = Vec::new();
                        self.walk(&path, &mut found);
                        self.queue.extend(found.into_iter().map(Msg::Entry));
                    } else if self.other_folder(&path) {
                        self.relist_folder(&path);
                    }
                }
                Look::Busy => {
                    // Each look in a row that finds it changing waits twice as long.
                    let n = self.busy.entry(path.clone()).or_insert(0);
                    *n = n.saturating_add(1);
                    let wait = SETTLE.saturating_mul(1 << (*n).min(8)).min(BUSY_MAX);
                    let at = now + wait;
                    self.dirty.insert(path, (at, at));
                }
                Look::Skip(why) => {
                    self.busy.remove(&path);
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
        // between `path` and that, so the two are gathered apart. A folder walked for an
        // include goes too: the other side made it to hold what the include took back.
        let prefix = format!("{path}/");
        let mut under: BTreeSet<String> = BTreeSet::new();
        under.extend(self.known.get_key_value(path).map(|(k, _)| k.clone()));
        under.extend(
            self.known
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, _)| k.clone()),
        );
        under.extend(self.walked.get(path).cloned());
        under.extend(
            self.walked
                .range(prefix.clone()..)
                .take_while(|k| k.starts_with(&prefix))
                .cloned(),
        );
        // Deepest first, so a folder goes once it is empty.
        for k in under.into_iter().rev() {
            if let Some(e) = self.known.remove(&k) {
                self.total = self.total.saturating_sub(e.size);
                self.folders_changed |= e.kind == Kind::Dir;
            }
            self.folders_changed |= self.walked.remove(&k);
            self.folder_ids.remove(&k);
            self.queue.push_back(Msg::Gone { path: k });
        }
    }

    /// Frame the next wanted file's bytes within credit; whether credit allowed progress.
    fn send_bytes(&mut self, out: &mut Vec<u8>) -> bool {
        if self.sending.is_none() {
            let Some((path, sha256)) = self.wants.pop_front() else {
                return true;
            };
            let key = (path, sha256);
            self.wanted.remove(&key);
            let (path, sha256) = key;
            // Only what is still as listed: a newer entry was sent, and is asked for anew.
            let Some(entry) = self
                .known
                .get(&path)
                .filter(|e| e.sha256 == sha256)
                .cloned()
            else {
                return true;
            };
            // Never through a link that took a folder's place since it was listed.
            if !self.real_above(&path) {
                return true;
            }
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
                self.wanted.insert((path.clone(), sha256.clone()));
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
        self.queue.push_front(msg);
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
    super::permissions(meta.permissions().mode())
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

/// What hashing a file came to.
enum Hashed {
    Done(String),
    /// It changed while it was read, or went: looked at again once it settles.
    Changed,
    /// It can't be opened (its permissions, or the OS's privacy rules): skipped, not retried.
    Unreadable,
}

/// The SHA-256 of the file `stamp` describes.
fn hash_file(abs: &Path, stamp: Stamp) -> Hashed {
    let mut file = match File::open(abs) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Hashed::Changed,
        Err(_) => return Hashed::Unreadable,
    };
    let same = file
        .metadata()
        .is_ok_and(|m| m.is_file() && stamp_of(&m) == stamp);
    if !same {
        return Hashed::Changed;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return Hashed::Changed,
        }
    }
    match fs::symlink_metadata(abs).map(|m| stamp_of(&m)) {
        Ok(after) if after == stamp => Hashed::Done(hex::encode(h.finalize())),
        _ => Hashed::Changed,
    }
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

    fn capped(d: &Path, files: usize) -> Source {
        let caps = Caps {
            files,
            bytes: 1 << 20,
        };
        let mut s = Source::new(d.to_path_buf(), Filter::default(), caps);
        s.grant(1 << 20);
        s
    }

    #[test]
    fn a_listing_again_holds_the_caps_for_files_it_knew() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("a"), "a").unwrap();
        fs::write(d.join("b"), "b").unwrap();
        let mut s = capped(d, 2);
        let now = Instant::now();
        assert_eq!(paths(&drain(&mut s, now)), ["a", "b"]);
        fs::write(d.join("0"), "new, and first in a listing").unwrap();
        s.lost_track();
        let msgs = drain(&mut s, now);
        assert_eq!(paths(&msgs), ["0", "a"]);
        assert_eq!(gone(&msgs), ["b"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_count_cap_takes_folders_and_links_as_the_host_does() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir(d.join("d")).unwrap();
        std::os::unix::fs::symlink("d", d.join("l")).unwrap();
        fs::write(d.join("f"), "f").unwrap();
        let msgs = drain(&mut capped(d, 2), Instant::now());
        assert_eq!(paths(&msgs), ["d", "f"]);
        assert!(
            msgs.iter()
                .any(|m| matches!(m, Msg::Skipped { path, .. } if path == "l"))
        );
    }

    fn entry<'a>(msgs: &'a [Msg], path: &str) -> &'a Entry {
        msgs.iter()
            .find_map(|m| match m {
                Msg::Entry(e) if e.path == path => Some(e),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no entry {path}"))
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_turned_into_a_link_never_leads_out_of_the_share() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("id_ed25519"), "secret key").unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/id_ed25519"), "public").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::remove_dir_all(d.join("a")).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.join("a")).unwrap();
        s.changed("a", now);
        s.changed("a/id_ed25519", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["a/id_ed25519", "a"]);
        assert_eq!(
            paths(&msgs),
            ["a"],
            "only the link, nothing read through it"
        );
        assert_eq!(entry(&msgs, "a").kind, Kind::Link);
        s.want("a/id_ed25519".into(), sha256_hex(b"secret key"));
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert!(!msgs.iter().any(|m| matches!(m, Msg::Bytes(_))));
        s.request_rescan();
        assert_eq!(paths(&drain(&mut s, now + SETTLE_MAX)), ["a"]);
    }

    /// A share listing `a/id` ("public"), then `a` swapped for a link to a folder holding an
    /// `id` of its own, before any event says so.
    #[cfg(unix)]
    fn swapped_for_a_link(d: &Path, outside: &Path) -> Source {
        fs::write(outside.join("id"), "secret key").unwrap();
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/id"), "public").unwrap();
        let mut s = source(d);
        assert_eq!(paths(&drain(&mut s, Instant::now())), ["a", "a/id"]);
        fs::remove_dir_all(d.join("a")).unwrap();
        std::os::unix::fs::symlink(outside, d.join("a")).unwrap();
        s
    }

    #[cfg(unix)]
    #[test]
    fn a_file_asked_for_is_never_read_through_a_folder_turned_link() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut s = swapped_for_a_link(t.path(), outside.path());
        s.want("a/id".into(), sha256_hex(b"public"));
        let mut out = Vec::new();
        s.pump(Instant::now(), &mut out);
        let mut d = Decoder::new(MAX_FRAME);
        d.push(&out);
        while let Some(body) = d.next_frame().unwrap() {
            let f = decode(body).unwrap();
            assert!(
                !matches!(f, Frame::Data(_) | Frame::Msg(Msg::Bytes(_))),
                "{f:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_change_under_a_folder_turned_link_says_the_file_gone_never_whats_beyond() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut s = swapped_for_a_link(t.path(), outside.path());
        let now = Instant::now();
        s.changed("a/id", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["a/id"]);
        let secret = sha256_hex(b"secret key");
        assert!(
            !msgs
                .iter()
                .any(|m| matches!(m, Msg::Entry(e) if e.sha256 == secret)),
            "{msgs:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_gitignore_is_read_only_as_a_file_never_through_a_link() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("id_ed25519"), "secret key\n*\n").unwrap();
        let d = t.path();
        fs::write(d.join("a.txt"), "a").unwrap();
        std::os::unix::fs::symlink(outside.path().join("id_ed25519"), d.join(".gitignore"))
            .unwrap();
        let mut s = source(d);
        let msgs = drain(&mut s, Instant::now());
        assert_eq!(
            paths(&msgs),
            [".gitignore", "a.txt"],
            "its rules aren't read"
        );
        assert_eq!(entry(&msgs, ".gitignore").kind, Kind::Link);
    }

    #[test]
    fn deletes_not_yet_sent_survive_a_listing_again() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("pkg/a.py"), "a").unwrap();
        fs::write(d.join("pkg/.gitignore"), "*.log\n").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        // No credit: what settles waits in the queue, then a .gitignore change lists again.
        s.credit = 0;
        fs::remove_dir_all(d.join("pkg")).unwrap();
        s.changed("pkg", now);
        s.changed("pkg/.gitignore", now);
        let mut out = Vec::new();
        s.pump(now + SETTLE_MAX, &mut out);
        assert!(out.is_empty());
        s.grant(1 << 20);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["pkg/a.py", "pkg/.gitignore", "pkg"]);
    }

    #[test]
    fn an_include_takes_back_only_what_it_names_and_never_a_key_folder() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join(".gitignore"), "dist/\n").unwrap();
        fs::create_dir_all(d.join("dist/client")).unwrap();
        fs::create_dir_all(d.join("dist/server")).unwrap();
        fs::write(d.join("dist/client/api.ts"), "x").unwrap();
        fs::write(d.join("dist/server/main.js"), "x").unwrap();
        fs::create_dir_all(d.join("proj/.ssh")).unwrap();
        fs::write(d.join("proj/.ssh/keys.txt"), "key").unwrap();
        fs::write(d.join("proj/notes.txt"), "n").unwrap();
        let filter = Filter {
            include: vec!["dist/client/**".into(), "*.txt".into()],
            never: vec![".ssh".into()],
            ..Filter::default()
        };
        let mut s = Source::new(d.to_path_buf(), filter, Caps::default());
        s.grant(1 << 30);
        let now = Instant::now();
        let msgs = drain(&mut s, now);
        assert_eq!(
            paths(&msgs),
            [".gitignore", "dist/client/api.ts", "proj", "proj/notes.txt"]
        );
        // A change in a key folder, under an include of any name, isn't sent either.
        fs::write(d.join("proj/.ssh/keys.txt"), "new key").unwrap();
        s.changed("proj/.ssh/keys.txt", now);
        assert!(paths(&drain(&mut s, now + SETTLE_MAX)).is_empty());
    }

    /// `dist/` left out, `dist/client/**` taken back: `dist` and `dist/client` are walked, and
    /// the other side makes them to hold `dist/client/api.ts`.
    fn walked(d: &Path) -> Source {
        fs::write(d.join(".gitignore"), "dist/\n").unwrap();
        fs::create_dir_all(d.join("dist/client")).unwrap();
        fs::write(d.join("dist/client/api.ts"), "x").unwrap();
        let filter = Filter {
            include: vec!["dist/client/**".into()],
            ..Filter::default()
        };
        let mut s = Source::new(d.to_path_buf(), filter, Caps::default());
        s.grant(1 << 30);
        assert_eq!(
            paths(&drain(&mut s, Instant::now())),
            [".gitignore", "dist/client/api.ts"]
        );
        s
    }

    #[test]
    fn a_folder_walked_for_an_include_is_said_gone_with_what_it_held() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let mut s = walked(d);
        let now = Instant::now();
        fs::remove_dir_all(d.join("dist")).unwrap();
        s.changed("dist", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["dist/client/api.ts", "dist/client", "dist"]);
        assert_eq!(s.folders().collect::<Vec<_>>(), [""], "no longer watched");
    }

    #[test]
    fn a_folder_walked_for_an_include_and_replaced_by_a_file_goes_first() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let mut s = walked(d);
        let now = Instant::now();
        fs::remove_dir_all(d.join("dist")).unwrap();
        fs::write(d.join("dist"), "a file the rule for folders leaves in").unwrap();
        s.changed("dist", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["dist/client/api.ts", "dist/client", "dist"]);
        assert_eq!(entry(&msgs, "dist").kind, Kind::File);
        // And back: the file goes before the folder is walked.
        fs::remove_file(d.join("dist")).unwrap();
        fs::create_dir_all(d.join("dist/client")).unwrap();
        fs::write(d.join("dist/client/api.ts"), "x").unwrap();
        s.changed("dist", now);
        let msgs = drain(&mut s, now + SETTLE_MAX * 2);
        assert_eq!(gone(&msgs), ["dist"]);
        assert_eq!(paths(&msgs), ["dist/client/api.ts"]);
    }

    #[test]
    fn a_folder_walked_for_an_include_gone_unseen_is_said_gone_by_a_listing() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let mut s = walked(d);
        fs::remove_dir_all(d.join("dist")).unwrap();
        s.lost_track();
        let msgs = drain(&mut s, Instant::now());
        assert_eq!(gone(&msgs), ["dist/client/api.ts", "dist/client", "dist"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_replaced_unseen_is_emptied_before_its_listing_says_what_took_its_place() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("p/q")).unwrap();
        fs::write(d.join("p/q/x"), "x").unwrap();
        let mut s = source(d);
        drain(&mut s, Instant::now());
        fs::remove_dir_all(d.join("p")).unwrap();
        std::os::unix::fs::symlink("elsewhere", d.join("p")).unwrap();
        s.lost_track();
        let msgs = drain(&mut s, Instant::now());
        let at = |want: &Msg| msgs.iter().position(|m| m == want).unwrap();
        let link = msgs
            .iter()
            .position(|m| matches!(m, Msg::Entry(e) if e.path == "p"))
            .unwrap();
        assert_eq!(gone(&msgs), ["p/q/x", "p/q"]);
        assert!(at(&Msg::Gone { path: "p/q".into() }) < link);
    }

    #[test]
    fn a_folder_said_as_one_then_left_out_but_walked_is_said_gone() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/a"), "").unwrap();
        let filter = Filter {
            include: vec!["*.log".into()],
            ..Filter::default()
        };
        let mut s = Source::new(d.to_path_buf(), filter, Caps::default());
        s.grant(1 << 30);
        let now = Instant::now();
        assert_eq!(paths(&drain(&mut s, now)), ["a", "a/a"]);
        fs::write(d.join(".gitignore"), "a\n").unwrap();
        s.changed(".gitignore", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(
            gone(&msgs),
            ["a/a", "a"],
            "the other side makes it again if it must"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_moved_over_another_is_listed_with_what_it_holds() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("a/c")).unwrap();
        fs::create_dir_all(d.join("b")).unwrap();
        fs::write(d.join("b/x"), "x").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::rename(d.join("b"), d.join("a/c")).unwrap();
        s.changed("b", now);
        s.changed("a/c", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["b/x", "b"]);
        assert_eq!(paths(&msgs), ["a/c/x"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_made_again_in_place_says_what_the_one_before_held_gone() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("b")).unwrap();
        fs::write(d.join("b/x"), "x").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::rename(d.join("b"), d.join("a")).unwrap();
        fs::create_dir_all(d.join("b/y")).unwrap();
        for p in ["b", "a", "b/y"] {
            s.changed(p, now);
        }
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["b/x"]);
        assert_eq!(paths(&msgs), ["a", "a/x", "b/y"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_made_again_with_a_walked_folder_where_a_file_was_says_the_file_gone() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/b"), "").unwrap();
        let filter = Filter {
            exclude: vec!["b/".into()],
            include: vec!["*.log".into()],
            ..Filter::default()
        };
        let mut s = Source::new(d.to_path_buf(), filter, Caps::default());
        s.grant(1 << 20);
        let now = Instant::now();
        assert_eq!(paths(&drain(&mut s, now)), ["a", "a/b"]);
        // Out of the share rather than deleted: the old folder keeps its inode, which ext4
        // would otherwise give the new `a`.
        let away = tempfile::tempdir().unwrap();
        fs::rename(d.join("a"), away.path().join("a")).unwrap();
        fs::create_dir_all(d.join("a/b")).unwrap();
        s.changed("a", now);
        assert_eq!(gone(&drain(&mut s, now + SETTLE_MAX)), ["a/b"]);
    }

    #[test]
    fn a_file_turned_into_a_walked_folder_is_said_gone_through_a_listing() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("b"), "a file").unwrap();
        let filter = Filter {
            exclude: vec!["b/".into()],
            include: vec!["*.log".into()],
            ..Filter::default()
        };
        let mut s = Source::new(d.to_path_buf(), filter, Caps::default());
        s.grant(1 << 20);
        let now = Instant::now();
        assert_eq!(paths(&drain(&mut s, now)), ["b"]);
        // No credit: its delete waits in the queue, then a .gitignore change lists again.
        s.credit = 0;
        fs::remove_file(d.join("b")).unwrap();
        fs::create_dir(d.join("b")).unwrap();
        fs::write(d.join(".gitignore"), "a\n").unwrap();
        s.changed("b", now);
        s.changed(".gitignore", now);
        let mut out = Vec::new();
        s.pump(now + SETTLE_MAX, &mut out);
        s.grant(1 << 20);
        assert_eq!(gone(&drain(&mut s, now + SETTLE_MAX)), ["b"]);
    }

    #[test]
    fn a_file_changing_during_a_listing_is_never_said_gone() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("log.txt"), "1").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        // A listing that found it changing as it was read: it waits to settle, still told.
        s.prior = std::mem::take(&mut s.known);
        let told: BTreeSet<String> = s.prior.keys().cloned().collect();
        s.dirty.insert("log.txt".into(), (now, now));
        assert!(s.gone_after_listing(told, BTreeSet::new()).is_empty());
        assert!(s.known.contains_key("log.txt"));
        assert!(gone(&drain(&mut s, now + SETTLE_MAX)).is_empty());
    }

    #[test]
    fn a_folder_replaced_by_a_file_says_what_it_held_gone_and_back_again() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::create_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("pkg/m.py"), "m").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        fs::remove_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("pkg"), "now a file").unwrap();
        s.changed("pkg", now);
        let msgs = drain(&mut s, now + SETTLE_MAX);
        assert_eq!(gone(&msgs), ["pkg/m.py", "pkg"]);
        assert_eq!(entry(&msgs, "pkg").kind, Kind::File);
        fs::remove_file(d.join("pkg")).unwrap();
        fs::create_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("pkg/n.py"), "n").unwrap();
        s.changed("pkg", now);
        let msgs = drain(&mut s, now + SETTLE_MAX * 2);
        assert_eq!(
            paths(&msgs),
            ["pkg", "pkg/n.py"],
            "a file turned folder is walked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cant_be_read_is_skipped_not_retried() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let p = d.join("secret");
        fs::write(&p, "x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = File::open(&p).is_ok(); // root reads anything
        let mut s = source(d);
        let msgs = drain(&mut s, Instant::now());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        if readable {
            return;
        }
        assert!(msgs.iter().any(
            |m| matches!(m, Msg::Skipped { path, why } if path == "secret" && why.contains("read"))
        ));
        assert!(s.dirty.is_empty(), "not looked at again and again");
    }

    #[test]
    fn a_file_is_asked_for_once_and_only_as_listed() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("a.txt"), "1").unwrap();
        let mut s = source(d);
        drain(&mut s, Instant::now());
        let sha = sha256_hex(b"1");
        for _ in 0..3 {
            s.want("a.txt".into(), sha.clone());
        }
        s.want("a.txt".into(), "f".repeat(64));
        s.want("unlisted.txt".into(), sha.clone());
        assert_eq!(s.wants.len(), 1);
    }

    #[test]
    fn a_listing_again_keeps_an_unchanged_files_hash() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let p = d.join("a.txt");
        fs::write(&p, "aaaa").unwrap();
        let mut s = source(d);
        let now = Instant::now();
        drain(&mut s, now);
        let mtime = fs::metadata(&p).unwrap().modified().unwrap();
        // The same size and time: taken as unchanged, so not read again.
        fs::write(&p, "bbbb").unwrap();
        File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        s.request_rescan();
        let msgs = drain(&mut s, now);
        assert_eq!(entry(&msgs, "a.txt").sha256, sha256_hex(b"aaaa"));
    }

    #[test]
    fn a_folder_without_a_watch_is_said_once() {
        let t = tempfile::tempdir().unwrap();
        let mut s = source(t.path());
        let now = Instant::now();
        drain(&mut s, now);
        s.unwatched("pkg");
        s.unwatched("pkg");
        let skipped = drain(&mut s, now)
            .into_iter()
            .filter(|m| matches!(m, Msg::Skipped { path, .. } if path == "pkg"))
            .count();
        assert_eq!(skipped, 1);
    }
}

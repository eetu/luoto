//! umpio's file server for a served mount: one folder of this machine, answered to the FUSE
//! client beside an env (`sandbox mount`) over the stream [`shared::mount`] describes.
//!
//! It is confined to the folder: every path is walked from the folder's descriptor a name at a
//! time, each folder opened without following a link, and the last name reached only by calls
//! that don't follow one, so a link is only ever text. Owner changes never reach it. A request
//! is answered on one of [`WORKERS`] threads while the stream keeps being read: the env is never
//! left waiting for this side to read. What changes in the folder on this side is told to the
//! client as it is seen, so it may keep what it was told until then.
//!
//! What a request means is decided here; the system calls are this system's own (`unix.rs`,
//! `windows.rs`, as [`sys`]). The tests talk to [`Server`] only through [`Op`] and [`Reply`],
//! so CI runs them as one suite on Linux, macOS and Windows.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use shared::mount::{
    self, Access, Attr, Entry, Errno, IN_FLIGHT_MAX, IO_MAX, Kind, Op, PAGE_MAX, Reply, Request,
    Response, SetTime, Time,
};

#[cfg_attr(not(windows), allow(dead_code))]
mod ntfs;
#[cfg(unix)]
#[path = "unix.rs"]
mod sys;
#[cfg(windows)]
#[path = "windows.rs"]
mod sys;
#[cfg(test)]
mod tests;

use sys::{Dir, How, Make, Name};

/// The most files and folders the env holds open here at once. gVisor keeps a file open for as
/// long as it keeps the file's dentry, long after the program in the env closed it.
const OPEN_MAX: usize = 1 << 18;

/// The most descriptors one folder's open files hold here: past it, the least recently used
/// are closed, and opened again by their path when next used.
const FD_BUDGET: usize = 256;

/// Threads answering requests.
const WORKERS: usize = 8;

/// How long changes seen after a first one wait to go in its notice.
const GATHER: Duration = Duration::from_millis(10);

/// How often a client is told it lost track once a folder went unwatched: what it keeps lasts
/// no longer than what a server that can't watch lets it keep.
const BLIND_EVERY: Duration = Duration::from_secs(1);

/// The most paths told at once, past which the client is told it lost track instead.
const TOLD_MAX: usize = 16 * mount::CHANGED_MAX;

/// How long what the env's own change left at a path is kept, to know its file event when it
/// comes (within milliseconds on inotify and FSEvents alike).
const OWN_FOR: Duration = Duration::from_secs(5);

/// The most paths kept so, past which the env's changes are told back to it as before.
const OWN_MAX: usize = 1 << 14;

/// One folder served.
pub struct Server {
    root: Dir,
    /// The folder as file events name it, links resolved.
    at: Option<PathBuf>,
    read_only: bool,
    open: Mutex<Handles>,
    /// What the env's own changes left, by path ([`Server::news`]).
    own: Mutex<HashMap<String, (Instant, Option<Attr>)>>,
}

#[derive(Default)]
struct Handles {
    next: u64,
    tick: u64,
    held: HashMap<u64, Held>,
    /// Open files by the path they are at, as far as renames through here tell.
    by_path: HashMap<String, Vec<u64>>,
    /// Open files holding a descriptor (a handle, on Windows).
    fds: usize,
}

enum Held {
    File(OpenFile),
    /// A folder's entries as it was opened.
    Dir(Arc<Vec<Entry>>),
}

struct OpenFile {
    path: String,
    ino: u64,
    /// What tells it from a file made later under its `ino` (`sys::identity`).
    id: Option<Vec<u8>>,
    /// How it opens again: never a truncate or a create.
    how: How,
    fd: Option<Arc<File>>,
    /// No name leads to it any more: its descriptor is all there is, never closed early.
    pinned: bool,
    used: u64,
}

impl Handles {
    fn insert(&mut self, held: Held) -> std::result::Result<u64, Errno> {
        if self.held.len() >= OPEN_MAX {
            return Err(Errno::MFile);
        }
        self.next += 1;
        let h = self.next;
        if let Held::File(f) = &held {
            self.by_path.entry(f.path.clone()).or_default().push(h);
            self.fds += usize::from(f.fd.is_some());
        }
        self.held.insert(h, held);
        self.trim();
        Ok(h)
    }

    fn remove(&mut self, h: u64) -> Option<Held> {
        let held = self.held.remove(&h)?;
        if let Held::File(f) = &held {
            self.fds -= usize::from(f.fd.is_some());
            self.unindex(&f.path, h);
        }
        Some(held)
    }

    fn unindex(&mut self, path: &str, h: u64) {
        if let Some(hs) = self.by_path.get_mut(path) {
            hs.retain(|x| *x != h);
            if hs.is_empty() {
                self.by_path.remove(path);
            }
        }
    }

    /// Close the least recently used descriptors past the budget.
    fn trim(&mut self) {
        if self.fds <= FD_BUDGET {
            return;
        }
        let mut idle: Vec<(u64, u64)> = self
            .held
            .iter()
            .filter_map(|(h, held)| match held {
                Held::File(f) if f.fd.is_some() && !f.pinned => Some((f.used, *h)),
                _ => None,
            })
            .collect();
        idle.sort_unstable();
        for (_, h) in idle {
            if self.fds <= FD_BUDGET * 3 / 4 {
                break;
            }
            if let Some(Held::File(f)) = self.held.get_mut(&h) {
                f.fd = None;
                self.fds -= 1;
            }
        }
    }

    /// The files open at `path`, which no name will lead to: they keep their descriptors.
    fn detach(&mut self, path: &str) {
        for h in self.by_path.remove(path).unwrap_or_default() {
            if let Some(Held::File(f)) = self.held.get_mut(&h) {
                f.pinned = true;
            }
        }
    }

    /// Files open at `from`, or under it, are now at `to`.
    fn moved(&mut self, from: &str, to: &str) {
        let under = format!("{from}/");
        let paths: Vec<String> = self
            .by_path
            .keys()
            .filter(|p| *p == from || p.starts_with(&under))
            .cloned()
            .collect();
        for old in paths {
            let new = format!("{to}{}", &old[from.len()..]);
            let hs = self.by_path.remove(&old).unwrap_or_default();
            for h in &hs {
                if let Some(Held::File(f)) = self.held.get_mut(h) {
                    f.path.clone_from(&new);
                }
            }
            self.by_path.entry(new).or_default().extend(hs);
        }
    }
}

type Answer = std::result::Result<Reply, Errno>;

impl Server {
    /// Serve folder `root` (a real path, its links resolved, as `shares::checked` gives).
    pub fn open(root: &Path, read_only: bool) -> Result<Server> {
        let dir = Dir::root(root).with_context(|| format!("can't open {}", root.display()))?;
        Ok(Server {
            root: dir,
            at: root.canonicalize().ok(),
            read_only,
            open: Mutex::new(Handles::default()),
            own: Mutex::new(HashMap::new()),
        })
    }

    /// The answer to `op`, and the bytes it carries (what a read gave).
    pub fn answer(&self, op: &Op, data: &[u8]) -> (Reply, Vec<u8>) {
        if op.paths().into_iter().any(|p| !mount::path_ok(p)) {
            return (Errno::Inval.into(), Vec::new());
        }
        if self.read_only && op.changes() {
            return (Errno::RoFs.into(), Vec::new());
        }
        let mut bytes = Vec::new();
        let reply = match op {
            Op::Hello { .. } => Err(Errno::Inval),
            Op::Stat { path } => self.stat(path).map(|attr| Reply::Attr { attr }),
            Op::FStat { h } => self
                .file(*h)
                .and_then(|f| sys::file_attr(&f))
                .map(|attr| Reply::Attr { attr }),
            Op::OpenDir { path } => self.open_dir(path),
            Op::ReadDir { h, from } => self.read_dir(*h, *from),
            Op::Open {
                path,
                access,
                append,
                truncate,
            } => self.open_file(path, *access, *append, *truncate),
            Op::Create {
                path,
                mode,
                access,
                exclusive,
                append,
                truncate,
            } => self.create(path, *mode, *access, *exclusive, *append, *truncate),
            Op::Read { h, offset, len } => self.read(*h, *offset, *len).map(|b| {
                bytes = b;
                Reply::Data
            }),
            Op::Write { h, offset } => self.write(*h, *offset, data),
            Op::Sync { h } => self
                .file(*h)
                .and_then(|f| sys::sync(&f))
                .map(|()| Reply::Done),
            Op::Close { h } => self.close(*h),
            Op::SetAttr {
                path,
                h,
                mode,
                size,
                atime,
                mtime,
            } => self.set_attr(path, *h, *mode, *size, *atime, *mtime),
            Op::Mkdir { path, mode } => self.mkdir(path, *mode),
            Op::Unlink { path } => self.remove(path, false),
            Op::Rmdir { path } => self.remove(path, true),
            Op::Rename {
                from,
                to,
                noreplace,
            } => self.rename(from, to, *noreplace),
            Op::Symlink { path, target } => self.symlink(path, target),
            Op::Readlink { path } => self.readlink(path),
            Op::Link { from, to } => self.link(from, to),
            Op::StatFs => self.root.fs_stat().map(|fs| Reply::StatFs { fs }),
        };
        if reply.is_ok() && op.changes() {
            self.left(op);
        }
        (reply.unwrap_or_else(Reply::from), bytes)
    }

    // ----- the env's own changes -----

    /// Keep what `op`, a change the env just made, left at each path it changed: the file
    /// events it causes tell the client nothing it doesn't know, and only make the env look
    /// again. A change here between the two goes untold, a window of a few system calls.
    fn left(&self, op: &Op) {
        let with_parent = |p: &str| [p.to_string(), parent_of(p).to_string()];
        let paths: Vec<String> = match op {
            Op::Create { path, .. }
            | Op::Mkdir { path, .. }
            | Op::Unlink { path }
            | Op::Rmdir { path }
            | Op::Symlink { path, .. } => with_parent(path).into(),
            Op::Open { path, .. } => vec![path.clone()],
            Op::SetAttr { path, h, .. } => {
                let mut v = vec![path.clone()];
                v.extend(h.and_then(|h| self.path_of(h)));
                v
            }
            Op::Write { h, .. } => self.path_of(*h).into_iter().collect(),
            Op::Rename { from, to, .. } => [with_parent(from), with_parent(to)].concat(),
            Op::Link { from, to } => [vec![from.clone()], with_parent(to).into()].concat(),
            _ => Vec::new(),
        };
        let now = Instant::now();
        let left: Vec<(String, Option<Attr>)> = paths
            .into_iter()
            .map(|p| {
                let a = self.stat(&p).ok().map(comparable);
                (p, a)
            })
            .collect();
        let mut own = self.own.lock().unwrap_or_else(|e| e.into_inner());
        if own.len() + left.len() > OWN_MAX {
            own.retain(|_, (at, _)| at.elapsed() < OWN_FOR);
            if own.len() + left.len() > OWN_MAX {
                return;
            }
        }
        own.extend(left.into_iter().map(|(p, a)| (p, (now, a))));
    }

    /// Whether a change seen at `path` may be news to the client: anything but what the env's
    /// own last change there left.
    fn news(&self, path: &str) -> bool {
        let kept = {
            let own = self.own.lock().unwrap_or_else(|e| e.into_inner());
            match own.get(path) {
                Some((at, a)) if at.elapsed() < OWN_FOR => *a,
                _ => return true,
            }
        };
        self.stat(path).ok().map(comparable) != kept
    }

    /// Where open file `h` is, while a name leads to it.
    fn path_of(&self, h: u64) -> Option<String> {
        match self.handles().held.get(&h) {
            Some(Held::File(f)) if !f.pinned => Some(f.path.clone()),
            _ => None,
        }
    }

    // ----- walking -----

    /// Folder `path`, each folder on the way opened without following a link.
    fn dir(&self, path: &str) -> std::result::Result<Dir, Errno> {
        let mut dir = self.root.try_clone()?;
        if path.is_empty() {
            return Ok(dir);
        }
        for name in path.split('/') {
            dir = dir.dir(&sys::name(name)?)?;
        }
        Ok(dir)
    }

    /// The folder `path`'s last name is in, and that name. The served folder has none.
    fn parent(&self, path: &str) -> std::result::Result<(Dir, Name), Errno> {
        match path.rsplit_once('/') {
            _ if path.is_empty() => Err(Errno::Busy),
            Some((dir, name)) => Ok((self.dir(dir)?, sys::name(name)?)),
            None => Ok((self.root.try_clone()?, sys::name(path)?)),
        }
    }

    /// As [`Server::parent`], for a name about to be made: never one this system's own tools
    /// can't open ([`sys::may_make`]).
    fn parent_new(&self, path: &str) -> std::result::Result<(Dir, Name), Errno> {
        let last = path.rsplit_once('/').map_or(path, |(_, name)| name);
        if !sys::may_make(last) {
            return Err(Errno::Inval);
        }
        self.parent(path)
    }

    fn stat(&self, path: &str) -> std::result::Result<Attr, Errno> {
        if path.is_empty() {
            return self.root.attr();
        }
        let (dir, name) = self.parent(path)?;
        dir.attr_at(&name)
    }

    // ----- handles -----

    fn handles(&self) -> std::sync::MutexGuard<'_, Handles> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hold file `file`, opened at `path` as `how` says.
    fn hold(
        &self,
        path: &str,
        how: How,
        file: File,
        attr: &Attr,
    ) -> std::result::Result<u64, Errno> {
        let mut open = self.handles();
        open.tick += 1;
        let used = open.tick;
        let id = sys::identity(&file);
        open.insert(Held::File(OpenFile {
            path: path.to_string(),
            ino: attr.ino,
            id,
            how,
            fd: Some(Arc::new(file)),
            pinned: false,
            used,
        }))
    }

    /// Open file `h`'s descriptor, opened again by its path if it was closed to keep within
    /// [`FD_BUDGET`], and only if that path still leads to the same file.
    fn file(&self, h: u64) -> std::result::Result<Arc<File>, Errno> {
        let (path, ino, id, how) = {
            let mut open = self.handles();
            open.tick += 1;
            let used = open.tick;
            match open.held.get_mut(&h) {
                Some(Held::File(f)) => {
                    f.used = used;
                    if let Some(fd) = &f.fd {
                        return Ok(fd.clone());
                    }
                    (f.path.clone(), f.ino, f.id.clone(), f.how)
                }
                Some(Held::Dir(_)) => return Err(Errno::IsDir),
                None => return Err(Errno::BadF),
            }
        };
        let (dir, name) = self.parent(&path)?;
        let attr = dir.attr_at(&name)?;
        if attr.ino != ino || attr.kind != Kind::File {
            return Err(Errno::Stale);
        }
        let reopened = dir.open(&name, how, false, None)?;
        if sys::file_attr(&reopened)?.ino != ino || sys::identity(&reopened) != id {
            return Err(Errno::Stale);
        }
        let file = Arc::new(reopened);
        let mut open = self.handles();
        let Some(Held::File(f)) = open.held.get_mut(&h) else {
            return Err(Errno::BadF);
        };
        if let Some(fd) = &f.fd {
            return Ok(fd.clone());
        }
        f.fd = Some(file.clone());
        open.fds += 1;
        open.trim();
        Ok(file)
    }

    fn entries(&self, h: u64) -> std::result::Result<Arc<Vec<Entry>>, Errno> {
        match self.handles().held.get(&h) {
            Some(Held::Dir(entries)) => Ok(entries.clone()),
            Some(Held::File(_)) => Err(Errno::NotDir),
            None => Err(Errno::BadF),
        }
    }

    fn close(&self, h: u64) -> Answer {
        self.handles()
            .remove(h)
            .map(|_| Reply::Done)
            .ok_or(Errno::BadF)
    }

    /// Keep the descriptors of the files open at `path` (or under it), which a change is
    /// about to leave no name leading to.
    fn keep_open(&self, path: &str) {
        for h in self.open_under(path) {
            // A file that no longer opens has nothing left to keep.
            if self.file(h).is_ok()
                && let Some(Held::File(f)) = self.handles().held.get_mut(&h)
            {
                f.pinned = true;
            }
        }
    }

    /// The files open at `path`, or under it.
    fn open_under(&self, path: &str) -> Vec<u64> {
        let under = format!("{path}/");
        let open = self.handles();
        open.by_path
            .iter()
            .filter(|(p, _)| *p == path || p.starts_with(&under))
            .flat_map(|(_, hs)| hs.iter().copied())
            .collect()
    }

    /// Close the descriptors of the files open under folder `path` that a name still leads
    /// to: Windows won't move a folder while a file in it is open. Each opens again by its
    /// path when next used.
    fn let_go_under(&self, path: &str) {
        let hs = self.open_under(path);
        let mut open = self.handles();
        for h in hs {
            if let Some(Held::File(f)) = open.held.get_mut(&h)
                && !f.pinned
                && f.fd.take().is_some()
            {
                open.fds -= 1;
            }
        }
    }

    // ----- folders -----

    fn open_dir(&self, path: &str) -> Answer {
        let dir = self.dir(path)?;
        let attr = dir.attr()?;
        // A name that isn't UTF-8, or that the stream couldn't name, stays out.
        let entries: Vec<Entry> = dir
            .entries()?
            .into_iter()
            .filter(|e| mount::name_ok(&e.name))
            .collect();
        let h = self.handles().insert(Held::Dir(Arc::new(entries)))?;
        Ok(Reply::Opened { h, attr })
    }

    fn read_dir(&self, h: u64, from: u64) -> Answer {
        let entries = self.entries(h)?;
        let from = usize::try_from(from)
            .unwrap_or(usize::MAX)
            .min(entries.len());
        let to = from.saturating_add(PAGE_MAX).min(entries.len());
        Ok(Reply::Entries {
            entries: entries[from..to].to_vec(),
            end: to == entries.len(),
        })
    }

    fn mkdir(&self, path: &str, mode: u32) -> Answer {
        let (dir, name) = self.parent_new(path)?;
        dir.mkdir(&name, perm(mode))?;
        dir.attr_at(&name).map(|attr| Reply::Attr { attr })
    }

    fn remove(&self, path: &str, folder: bool) -> Answer {
        let (dir, name) = self.parent(path)?;
        self.keep_open(path);
        dir.remove(&name, folder)?;
        self.handles().detach(path);
        Ok(Reply::Done)
    }

    fn rename(&self, from: &str, to: &str, noreplace: bool) -> Answer {
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent_new(to)?;
        if from != to {
            self.keep_open(to);
        }
        match from_dir.rename(&from_name, &to_dir, &to_name, noreplace) {
            Err(Errno::Access) if from_dir.attr_at(&from_name)?.kind == Kind::Dir => {
                self.let_go_under(from);
                from_dir.rename(&from_name, &to_dir, &to_name, noreplace)?;
            }
            r => r?,
        }
        if from != to {
            let mut open = self.handles();
            open.detach(to);
            open.moved(from, to);
        }
        Ok(Reply::Done)
    }

    // ----- links -----

    fn symlink(&self, path: &str, target: &str) -> Answer {
        if !mount::target_ok(target) {
            return Err(Errno::Inval);
        }
        let (dir, name) = self.parent_new(path)?;
        dir.symlink(&name, target)?;
        dir.attr_at(&name).map(|attr| Reply::Attr { attr })
    }

    fn readlink(&self, path: &str) -> Answer {
        let (dir, name) = self.parent(path)?;
        let target = dir.readlink(&name)?;
        if target.len() > mount::TARGET_MAX {
            return Err(Errno::NameTooLong);
        }
        let target = String::from_utf8(target).map_err(|_| Errno::Inval)?;
        Ok(Reply::Target { target })
    }

    fn link(&self, from: &str, to: &str) -> Answer {
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent_new(to)?;
        from_dir.link(&from_name, &to_dir, &to_name)?;
        to_dir.attr_at(&to_name).map(|attr| Reply::Attr { attr })
    }

    // ----- files -----

    fn open_file(&self, path: &str, access: Access, append: bool, truncate: bool) -> Answer {
        let (dir, name) = self.parent(path)?;
        let was = dir.attr_at(&name)?;
        match was.kind {
            Kind::File => {}
            Kind::Dir => return Err(Errno::IsDir),
            Kind::Link => return Err(Errno::Loop),
            Kind::Fifo | Kind::Socket | Kind::Other => return Err(Errno::Access),
        }
        let how = How { access, append };
        let file = dir.open(&name, how, truncate, None)?;
        let now = sys::file_attr(&file)?;
        if now.ino != was.ino || now.kind != Kind::File {
            return Err(Errno::Stale);
        }
        let h = self.hold(path, how, file, &now)?;
        Ok(Reply::Opened { h, attr: now })
    }

    fn create(
        &self,
        path: &str,
        mode: u32,
        access: Access,
        exclusive: bool,
        append: bool,
        truncate: bool,
    ) -> Answer {
        let (dir, name) = self.parent_new(path)?;
        let how = How { access, append };
        let make = Make {
            perm: perm(mode),
            exclusive,
        };
        let file = dir.open(&name, how, truncate, Some(make))?;
        let attr = sys::file_attr(&file)?;
        if attr.kind != Kind::File {
            return Err(Errno::Access);
        }
        let h = self.hold(path, how, file, &attr)?;
        Ok(Reply::Opened { h, attr })
    }

    fn read(&self, h: u64, offset: u64, len: u32) -> std::result::Result<Vec<u8>, Errno> {
        let file = self.file(h)?;
        let len = len.min(IO_MAX) as usize;
        let mut buf = vec![0u8; len];
        let mut got = 0;
        while got < len {
            match sys::read_at(&file, &mut buf[got..], offset + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(sys::io_errno(e)),
            }
        }
        buf.truncate(got);
        Ok(buf)
    }

    fn write(&self, h: u64, offset: u64, data: &[u8]) -> Answer {
        let file = self.file(h)?;
        sys::write_all_at(&file, data, offset).map_err(sys::io_errno)?;
        let n = u32::try_from(data.len()).map_err(|_| Errno::FBig)?;
        Ok(Reply::Written { n })
    }

    fn set_attr(
        &self,
        path: &str,
        h: Option<u64>,
        mode: Option<u32>,
        size: Option<u64>,
        atime: Option<SetTime>,
        mtime: Option<SetTime>,
    ) -> Answer {
        let open = h.map(|h| self.file(h)).transpose()?;
        let at = if open.is_some() || path.is_empty() {
            None
        } else {
            Some(self.parent(path)?)
        };
        // What the change applies to without a name: the open file, or the served folder.
        if let Some(mode) = mode {
            match (&open, &at) {
                (Some(f), _) => sys::set_file_perm(f, perm(mode))?,
                (None, Some((dir, name))) => dir.set_perm_at(name, perm(mode))?,
                (None, None) => self.root.set_perm(perm(mode))?,
            }
        }
        if let Some(size) = size {
            match (&open, &at) {
                (Some(f), _) => f.set_len(size).map_err(sys::io_errno)?,
                (None, Some((dir, name))) => {
                    let was = dir.attr_at(name)?;
                    if was.kind != Kind::File {
                        return Err(if was.kind == Kind::Dir {
                            Errno::IsDir
                        } else {
                            Errno::Inval
                        });
                    }
                    let how = How {
                        access: Access::Write,
                        append: false,
                    };
                    let f = dir.open(name, how, false, None)?;
                    if sys::file_attr(&f)?.ino != was.ino {
                        return Err(Errno::Stale);
                    }
                    f.set_len(size).map_err(sys::io_errno)?;
                }
                (None, None) => return Err(Errno::IsDir),
            }
        }
        if atime.is_some() || mtime.is_some() {
            match (&open, &at) {
                (Some(f), _) => sys::set_file_times(f, atime, mtime)?,
                (None, Some((dir, name))) => dir.set_times_at(name, atime, mtime)?,
                (None, None) => self.root.set_times(atime, mtime)?,
            }
        }
        let attr = match (&open, &at) {
            (Some(f), _) => sys::file_attr(f)?,
            (None, Some((dir, name))) => dir.attr_at(name)?,
            (None, None) => self.root.attr()?,
        };
        Ok(Reply::Attr { attr })
    }
}

/// Permission bits only: setuid, setgid and sticky never reach this machine.
fn perm(mode: u32) -> u32 {
    mode & 0o777
}

/// Serve `server` to the client on the other end of `from` and `to` until it ends the stream.
pub fn serve(server: &Server, mut from: impl Read, to: impl Write + Send) -> Result<()> {
    let mut buf = Vec::new();
    let frame = mount::read_frame(&mut from, &mut buf)?.context("the client said nothing")?;
    let hello = frame.request()?;
    let Op::Hello { v } = hello.op else {
        bail!("the client didn't start with hello");
    };
    if v == 0 {
        bail!("the client speaks no version of the stream");
    }
    let to = Mutex::new(to);
    let say = |id: u64, reply: Reply, data: &[u8]| -> std::io::Result<()> {
        let mut w = to.lock().map_err(|_| std::io::Error::other("poisoned"))?;
        mount::write_frame(&mut *w, &Response { id, reply }, data)
    };
    // Watching before the hello's answer: no change after it goes untold.
    let watch = server.at.as_deref().and_then(|at| Watch::start(at).ok());
    say(
        hello.id,
        Reply::Hello {
            v: v.min(mount::VERSION),
            watching: watch.is_some(),
        },
        &[],
    )?;
    let waiting = AtomicUsize::new(0);
    let ended = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<(Request, Vec<u8>)>();
    let rx = Mutex::new(rx);
    std::thread::scope(|s| -> Result<()> {
        if let Some(w) = watch {
            let (ended, say) = (&ended, &say);
            s.spawn(move || {
                w.tell(
                    ended,
                    |p| server.news(p),
                    |reply| say(mount::NOTICE, reply, &[]),
                )
            });
        }
        for _ in 0..WORKERS {
            s.spawn(|| {
                loop {
                    let job = rx.lock().ok().and_then(|rx| rx.recv().ok());
                    let Some((req, data)) = job else { break };
                    let (reply, bytes) = server.answer(&req.op, &data);
                    waiting.fetch_sub(1, Ordering::SeqCst);
                    // A client gone ends the stream, which the reader sees.
                    let _ = say(req.id, reply, &bytes);
                }
            });
        }
        let read = (|| -> Result<()> {
            while let Some(frame) = mount::read_frame(&mut from, &mut buf)? {
                let req = frame.request()?;
                if waiting.fetch_add(1, Ordering::SeqCst) >= IN_FLIGHT_MAX {
                    bail!("the client sent more than {IN_FLIGHT_MAX} requests at once");
                }
                let data = frame.data.to_vec();
                if tx.send((req, data)).is_err() {
                    break;
                }
            }
            Ok(())
        })();
        drop(tx);
        ended.store(true, Ordering::SeqCst);
        read
    })
}

/// File events of the served folder, as they come.
struct Watch {
    at: PathBuf,
    seen: mpsc::Receiver<Seen>,
    /// Held while the folder is watched: dropping it ends the events.
    _watcher: notify::RecommendedWatcher,
}

enum Seen {
    Changed(PathBuf),
    /// Events went untold (the watcher's queue overflowed): what changed is unknown, once.
    Lost,
    /// A folder went unwatched (on Linux, one made past inotify's `max_user_watches`): what
    /// changes in it goes untold for the rest of the stream.
    Blind,
}

impl Watch {
    fn start(at: &Path) -> Result<Watch> {
        use notify::Watcher;
        let (tx, seen) = mpsc::channel();
        let mut watcher =
            notify::recommended_watcher(move |res: notify::Result<notify::Event>| match res {
                Ok(ev) => {
                    if ev.need_rescan() {
                        let _ = tx.send(Seen::Lost);
                    }
                    for p in ev.paths {
                        let _ = tx.send(Seen::Changed(p));
                    }
                }
                Err(_) => {
                    let _ = tx.send(Seen::Blind);
                }
            })
            .context("watch the folder")?;
        watcher
            .watch(at, notify::RecursiveMode::Recursive)
            .with_context(|| format!("watch {}", at.display()))?;
        Ok(Watch {
            at: at.to_path_buf(),
            seen,
            _watcher: watcher,
        })
    }

    fn tell(
        &self,
        ended: &AtomicBool,
        news: impl Fn(&str) -> bool,
        say: impl Fn(Reply) -> std::io::Result<()>,
    ) {
        tell(&self.at, &self.seen, ended, news, say);
    }
}

/// Tell `say` what `seen` says changed under `at` and `news` says may be news, a notice per
/// moment, until `ended`. Once a folder went unwatched, the client is told it lost track every
/// [`BLIND_EVERY`] as well.
fn tell(
    at: &Path,
    seen: &mpsc::Receiver<Seen>,
    ended: &AtomicBool,
    news: impl Fn(&str) -> bool,
    say: impl Fn(Reply) -> std::io::Result<()>,
) {
    let mut blind: Option<Instant> = None;
    loop {
        if blind.is_some_and(|told| told.elapsed() >= BLIND_EVERY) {
            if say(Reply::LostTrack).is_err() {
                return;
            }
            blind = Some(Instant::now());
        }
        let first = match seen.recv_timeout(Duration::from_millis(250)) {
            Ok(s) => s,
            Err(mpsc::RecvTimeoutError::Timeout) if !ended.load(Ordering::SeqCst) => continue,
            Err(_) => return,
        };
        let mut gathered = vec![first];
        let until = Instant::now() + GATHER;
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            match seen.recv_timeout(left) {
                Ok(s) => gathered.push(s),
                Err(_) => break,
            }
        }
        let mut paths = BTreeSet::new();
        let mut lost = false;
        for s in gathered {
            match s {
                Seen::Changed(p) => paths.extend(relative(at, &p)),
                Seen::Lost => lost = true,
                Seen::Blind => {
                    lost = true;
                    blind = Some(Instant::now());
                }
            }
        }
        if !lost && paths.len() <= 4 * TOLD_MAX {
            paths.retain(|p| news(p));
            if paths.is_empty() {
                continue;
            }
        }
        let sent = if lost || paths.len() > TOLD_MAX {
            say(Reply::LostTrack)
        } else {
            let paths: Vec<String> = paths.into_iter().collect();
            paths
                .chunks(mount::CHANGED_MAX)
                .try_for_each(|c| say(Reply::Changed { paths: c.to_vec() }))
        };
        if sent.is_err() {
            return;
        }
    }
}

/// The folder `path` is in: `""` for the served folder.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// What a change made: an attribute reading or writing it changes later (its access time, the
/// blocks a disk allocates as it gets to it) left out.
fn comparable(a: Attr) -> Attr {
    Attr {
        atime: Time::default(),
        blocks: 0,
        ..a
    }
}

/// `p`, under the folder at `at`, as the stream names it.
fn relative(at: &Path, p: &Path) -> Option<String> {
    let parts: Option<Vec<&str>> = p
        .strip_prefix(at)
        .ok()?
        .components()
        .map(|c| match c {
            Component::Normal(n) => n.to_str(),
            _ => None,
        })
        .collect();
    Some(parts?.join("/")).filter(|p| mount::path_ok(p))
}

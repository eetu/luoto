//! umpio's file server for a served mount: one folder of this machine, answered to the FUSE
//! client beside an env (`sandbox mount`) over the stream [`shared::mount`] describes.
//!
//! It is confined to the folder: every path is walked from the folder's descriptor a name at a
//! time, each folder opened without following a link, and the last name reached only by calls
//! that don't follow one, so a link is only ever text. Owner changes never reach it. A request
//! is answered on one of [`WORKERS`] threads while the stream keeps being read: the env is never
//! left waiting for this side to read. What changes in the folder on this side is told to the
//! client as it is seen, so it may keep what it was told until then.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use shared::mount::{
    self, Access, Attr, Entry, Errno, FsStat, IN_FLIGHT_MAX, IO_MAX, Kind, Op, PAGE_MAX, Reply,
    Request, Response, SetTime, Time,
};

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

/// The most paths told at once, past which the client is told it lost track instead.
const TOLD_MAX: usize = 16 * mount::CHANGED_MAX;

/// One folder served.
pub struct Server {
    root: OwnedFd,
    /// The folder as file events name it, links resolved.
    at: Option<PathBuf>,
    read_only: bool,
    open: Mutex<Handles>,
}

#[derive(Default)]
struct Handles {
    next: u64,
    tick: u64,
    held: HashMap<u64, Held>,
    /// Open files by the path they are at, as far as renames through here tell.
    by_path: HashMap<String, Vec<u64>>,
    /// Open files holding a descriptor.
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
    /// How it opens again: its access and append, never a truncate or a create.
    flags: libc::c_int,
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
        let c = CString::new(root.as_os_str().as_bytes())?;
        // SAFETY: a valid C string; the result checked below.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            bail!(
                "can't open {}: {}",
                root.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(Server {
            // SAFETY: a new, valid fd.
            root: unsafe { OwnedFd::from_raw_fd(fd) },
            at: root.canonicalize().ok(),
            read_only,
            open: Mutex::new(Handles::default()),
        })
    }

    /// The answer to `op`, and the bytes it carries (what a read gave).
    pub fn answer(&self, op: &Op, data: &[u8]) -> (Reply, Vec<u8>) {
        if op.paths().into_iter().any(|p| !mount::path_ok(p)) {
            return (Errno::Inval.into(), Vec::new());
        }
        if self.read_only && writes(op) {
            return (Errno::RoFs.into(), Vec::new());
        }
        let mut bytes = Vec::new();
        let reply = match op {
            Op::Hello { .. } => Err(Errno::Inval),
            Op::Stat { path } => self.stat(path).map(|attr| Reply::Attr { attr }),
            Op::FStat { h } => self
                .file(*h)
                .and_then(|f| fstat(f.as_raw_fd()))
                .map(|st| Reply::Attr { attr: attr_of(&st) }),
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
                .and_then(|f| f.sync_all().map_err(io_errno))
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
            Op::Unlink { path } => self.remove(path, 0),
            Op::Rmdir { path } => self.remove(path, libc::AT_REMOVEDIR),
            Op::Rename {
                from,
                to,
                noreplace,
            } => self.rename(from, to, *noreplace),
            Op::Symlink { path, target } => self.symlink(path, target),
            Op::Readlink { path } => self.readlink(path),
            Op::Link { from, to } => self.link(from, to),
            Op::StatFs => self.statfs(),
        };
        (reply.unwrap_or_else(Reply::from), bytes)
    }

    // ----- walking -----

    /// Folder `path`, each folder on the way opened without following a link.
    fn dir(&self, path: &str) -> std::result::Result<OwnedFd, Errno> {
        let mut dir = self.root.try_clone().map_err(io_errno)?;
        if path.is_empty() {
            return Ok(dir);
        }
        for name in path.split('/') {
            dir = open_at(
                dir.as_raw_fd(),
                &cstr(name)?,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
        }
        Ok(dir)
    }

    /// The folder `path`'s last name is in, and that name. The served folder has none.
    fn parent(&self, path: &str) -> std::result::Result<(OwnedFd, CString), Errno> {
        match path.rsplit_once('/') {
            _ if path.is_empty() => Err(Errno::Busy),
            Some((dir, name)) => Ok((self.dir(dir)?, cstr(name)?)),
            None => Ok((self.root.try_clone().map_err(io_errno)?, cstr(path)?)),
        }
    }

    fn stat(&self, path: &str) -> std::result::Result<Attr, Errno> {
        if path.is_empty() {
            return fstat(self.root.as_raw_fd()).map(|st| attr_of(&st));
        }
        let (dir, name) = self.parent(path)?;
        stat_at(dir.as_raw_fd(), &name).map(|st| attr_of(&st))
    }

    // ----- handles -----

    fn handles(&self) -> std::sync::MutexGuard<'_, Handles> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hold file `file`, opened at `path` with `flags`.
    fn hold(
        &self,
        path: &str,
        flags: libc::c_int,
        file: File,
        st: &libc::stat,
    ) -> std::result::Result<u64, Errno> {
        let mut open = self.handles();
        open.tick += 1;
        let used = open.tick;
        open.insert(Held::File(OpenFile {
            path: path.to_string(),
            ino: attr_of(st).ino,
            flags: flags & (libc::O_ACCMODE | libc::O_APPEND),
            fd: Some(Arc::new(file)),
            pinned: false,
            used,
        }))
    }

    /// Open file `h`'s descriptor, opened again by its path if it was closed to keep within
    /// [`FD_BUDGET`], and only if that path still leads to the same file.
    fn file(&self, h: u64) -> std::result::Result<Arc<File>, Errno> {
        let (path, ino, flags) = {
            let mut open = self.handles();
            open.tick += 1;
            let used = open.tick;
            match open.held.get_mut(&h) {
                Some(Held::File(f)) => {
                    f.used = used;
                    if let Some(fd) = &f.fd {
                        return Ok(fd.clone());
                    }
                    (f.path.clone(), f.ino, f.flags)
                }
                Some(Held::Dir(_)) => return Err(Errno::IsDir),
                None => return Err(Errno::BadF),
            }
        };
        let (dir, name) = self.parent(&path)?;
        let st = stat_at(dir.as_raw_fd(), &name)?;
        if attr_of(&st).ino != ino || kind_of(&st) != Kind::File {
            return Err(Errno::Stale);
        }
        let fd = open_at(dir.as_raw_fd(), &name, flags, 0)?;
        if attr_of(&fstat(fd.as_raw_fd())?).ino != ino {
            return Err(Errno::Stale);
        }
        let file = Arc::new(File::from(fd));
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
        let under = format!("{path}/");
        let hs: Vec<u64> = {
            let open = self.handles();
            open.by_path
                .iter()
                .filter(|(p, _)| *p == path || p.starts_with(&under))
                .flat_map(|(_, hs)| hs.iter().copied())
                .collect()
        };
        for h in hs {
            // A file that no longer opens has nothing left to keep.
            if self.file(h).is_ok()
                && let Some(Held::File(f)) = self.handles().held.get_mut(&h)
            {
                f.pinned = true;
            }
        }
    }

    // ----- folders -----

    fn open_dir(&self, path: &str) -> Answer {
        let dir = self.dir(path)?;
        let attr = attr_of(&fstat(dir.as_raw_fd())?);
        let mut entries = Vec::new();
        for name in names_in(dir.as_raw_fd())? {
            // A name that isn't UTF-8, or that the stream couldn't name, stays out.
            let Some(text) = name.to_str().ok().filter(|n| mount::name_ok(n)) else {
                continue;
            };
            if let Ok(st) = stat_at(dir.as_raw_fd(), &name) {
                entries.push(Entry {
                    name: text.to_string(),
                    attr: attr_of(&st),
                });
            }
        }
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
        let (dir, name) = self.parent(path)?;
        // SAFETY: a valid fd and C string.
        check(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), perm(mode)) })?;
        stat_at(dir.as_raw_fd(), &name).map(|st| Reply::Attr { attr: attr_of(&st) })
    }

    fn remove(&self, path: &str, flags: libc::c_int) -> Answer {
        let (dir, name) = self.parent(path)?;
        self.keep_open(path);
        // SAFETY: a valid fd and C string.
        check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) })?;
        self.handles().detach(path);
        Ok(Reply::Done)
    }

    fn rename(&self, from: &str, to: &str, noreplace: bool) -> Answer {
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent(to)?;
        let (a, b) = (from_dir.as_raw_fd(), to_dir.as_raw_fd());
        if from != to {
            self.keep_open(to);
        }
        let r = if noreplace {
            rename_noreplace(a, &from_name, b, &to_name)
        } else {
            // SAFETY: valid fds and C strings.
            unsafe { libc::renameat(a, from_name.as_ptr(), b, to_name.as_ptr()) }
        };
        check(r)?;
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
        let (dir, name) = self.parent(path)?;
        let target = cstr(target)?;
        // SAFETY: a valid fd and C strings.
        check(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) })?;
        stat_at(dir.as_raw_fd(), &name).map(|st| Reply::Attr { attr: attr_of(&st) })
    }

    fn readlink(&self, path: &str) -> Answer {
        let (dir, name) = self.parent(path)?;
        let mut buf = vec![0u8; mount::TARGET_MAX + 1];
        // SAFETY: a valid fd and C string, into a buffer of its own length.
        let n = unsafe {
            libc::readlinkat(
                dir.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let n = usize::try_from(n).map_err(|_| last_errno())?;
        if n > mount::TARGET_MAX {
            return Err(Errno::NameTooLong);
        }
        buf.truncate(n);
        let target = String::from_utf8(buf).map_err(|_| Errno::Inval)?;
        Ok(Reply::Target { target })
    }

    fn link(&self, from: &str, to: &str) -> Answer {
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent(to)?;
        // SAFETY: valid fds and C strings; flags 0 links a symlink itself, never its target.
        check(unsafe {
            libc::linkat(
                from_dir.as_raw_fd(),
                from_name.as_ptr(),
                to_dir.as_raw_fd(),
                to_name.as_ptr(),
                0,
            )
        })?;
        stat_at(to_dir.as_raw_fd(), &to_name).map(|st| Reply::Attr { attr: attr_of(&st) })
    }

    // ----- files -----

    fn open_file(&self, path: &str, access: Access, append: bool, truncate: bool) -> Answer {
        let (dir, name) = self.parent(path)?;
        let st = stat_at(dir.as_raw_fd(), &name)?;
        match kind_of(&st) {
            Kind::File => {}
            Kind::Dir => return Err(Errno::IsDir),
            Kind::Link => return Err(Errno::Loop),
            Kind::Fifo | Kind::Socket | Kind::Other => return Err(Errno::Access),
        }
        let mut flags = access_flags(access);
        if append {
            flags |= libc::O_APPEND;
        }
        if truncate {
            flags |= libc::O_TRUNC;
        }
        let fd = open_at(dir.as_raw_fd(), &name, flags, 0)?;
        let now = fstat(fd.as_raw_fd())?;
        if now.st_ino != st.st_ino || kind_of(&now) != Kind::File {
            return Err(Errno::Stale);
        }
        let h = self.hold(path, flags, File::from(fd), &now)?;
        Ok(Reply::Opened {
            h,
            attr: attr_of(&now),
        })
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
        let (dir, name) = self.parent(path)?;
        let mut flags = access_flags(access) | libc::O_CREAT;
        for (on, flag) in [
            (exclusive, libc::O_EXCL),
            (append, libc::O_APPEND),
            (truncate, libc::O_TRUNC),
        ] {
            if on {
                flags |= flag;
            }
        }
        let fd = open_at(dir.as_raw_fd(), &name, flags, perm(mode))?;
        let st = fstat(fd.as_raw_fd())?;
        if kind_of(&st) != Kind::File {
            return Err(Errno::Access);
        }
        let h = self.hold(path, flags, File::from(fd), &st)?;
        Ok(Reply::Opened {
            h,
            attr: attr_of(&st),
        })
    }

    fn read(&self, h: u64, offset: u64, len: u32) -> std::result::Result<Vec<u8>, Errno> {
        let file = self.file(h)?;
        let len = len.min(IO_MAX) as usize;
        let mut buf = vec![0u8; len];
        let mut got = 0;
        while got < len {
            match file.read_at(&mut buf[got..], offset + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_errno(e)),
            }
        }
        buf.truncate(got);
        Ok(buf)
    }

    fn write(&self, h: u64, offset: u64, data: &[u8]) -> Answer {
        let file = self.file(h)?;
        file.write_all_at(data, offset).map_err(io_errno)?;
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
        let fd = || -> RawFd {
            open.as_ref()
                .map_or(self.root.as_raw_fd(), |f| f.as_raw_fd())
        };
        if let Some(mode) = mode {
            match &at {
                Some((dir, name)) => chmod_at(dir.as_raw_fd(), name, perm(mode))?,
                // SAFETY: a valid fd.
                None => check(unsafe { libc::fchmod(fd(), perm(mode)) })?,
            }
        }
        if let Some(size) = size {
            match (&open, &at) {
                (Some(f), _) => f.set_len(size).map_err(io_errno)?,
                (None, Some((dir, name))) => {
                    let st = stat_at(dir.as_raw_fd(), name)?;
                    if kind_of(&st) != Kind::File {
                        return Err(if kind_of(&st) == Kind::Dir {
                            Errno::IsDir
                        } else {
                            Errno::Inval
                        });
                    }
                    let f = File::from(open_at(dir.as_raw_fd(), name, libc::O_WRONLY, 0)?);
                    if fstat(f.as_raw_fd())?.st_ino != st.st_ino {
                        return Err(Errno::Stale);
                    }
                    f.set_len(size).map_err(io_errno)?;
                }
                (None, None) => return Err(Errno::IsDir),
            }
        }
        if atime.is_some() || mtime.is_some() {
            let times = [timespec(atime), timespec(mtime)];
            match &at {
                Some((dir, name)) => check(
                    // SAFETY: a valid fd, C string and two timespecs.
                    unsafe {
                        libc::utimensat(
                            dir.as_raw_fd(),
                            name.as_ptr(),
                            times.as_ptr(),
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    },
                )?,
                // SAFETY: a valid fd and two timespecs.
                None => check(unsafe { libc::futimens(fd(), times.as_ptr()) })?,
            }
        }
        let st = match &at {
            Some((dir, name)) => stat_at(dir.as_raw_fd(), name)?,
            None => fstat(fd())?,
        };
        Ok(Reply::Attr { attr: attr_of(&st) })
    }

    fn statfs(&self) -> Answer {
        // SAFETY: a zeroed statvfs filled by the call.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: a valid fd.
        check(unsafe { libc::fstatvfs(self.root.as_raw_fd(), &mut s) })?;
        Ok(Reply::StatFs { fs: fs_stat(&s) })
    }
}

/// Whether `op` changes anything.
fn writes(op: &Op) -> bool {
    match op {
        Op::Open {
            access, truncate, ..
        } => access.writes() || *truncate,
        Op::Create { .. }
        | Op::Write { .. }
        | Op::SetAttr { .. }
        | Op::Mkdir { .. }
        | Op::Unlink { .. }
        | Op::Rmdir { .. }
        | Op::Rename { .. }
        | Op::Symlink { .. }
        | Op::Link { .. } => true,
        Op::Hello { .. }
        | Op::Stat { .. }
        | Op::FStat { .. }
        | Op::OpenDir { .. }
        | Op::ReadDir { .. }
        | Op::Read { .. }
        | Op::Sync { .. }
        | Op::Close { .. }
        | Op::Readlink { .. }
        | Op::StatFs => false,
    }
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
            s.spawn(move || w.tell(ended, |reply| say(mount::NOTICE, reply, &[])));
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
    Lost,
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
                    let _ = tx.send(Seen::Lost);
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

    /// Tell `say` what changes, a notice per moment, until `ended`.
    fn tell(&self, ended: &AtomicBool, say: impl Fn(Reply) -> std::io::Result<()>) {
        loop {
            let first = match self.seen.recv_timeout(Duration::from_millis(250)) {
                Ok(s) => s,
                Err(mpsc::RecvTimeoutError::Timeout) if !ended.load(Ordering::SeqCst) => continue,
                Err(_) => return,
            };
            let mut seen = vec![first];
            let until = Instant::now() + GATHER;
            while let Some(left) = until.checked_duration_since(Instant::now()) {
                match self.seen.recv_timeout(left) {
                    Ok(s) => seen.push(s),
                    Err(_) => break,
                }
            }
            let mut paths = BTreeSet::new();
            let mut lost = false;
            for s in seen {
                match s {
                    Seen::Changed(p) => paths.extend(relative(&self.at, &p)),
                    Seen::Lost => lost = true,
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

// ----- system calls -----

fn cstr(name: &str) -> std::result::Result<CString, Errno> {
    CString::new(name).map_err(|_| Errno::Inval)
}

fn last_errno() -> Errno {
    io_errno(std::io::Error::last_os_error())
}

fn io_errno(e: std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::Io, from_os)
}

/// The error a call returning `r` ended with, if it did.
fn check(r: libc::c_int) -> std::result::Result<(), Errno> {
    if r < 0 { Err(last_errno()) } else { Ok(()) }
}

/// This system's error number, by name.
fn from_os(n: i32) -> Errno {
    match n {
        libc::EPERM => Errno::Perm,
        libc::ENOENT => Errno::NoEnt,
        libc::EBADF => Errno::BadF,
        libc::EACCES => Errno::Access,
        libc::EBUSY => Errno::Busy,
        libc::EEXIST => Errno::Exist,
        libc::EXDEV => Errno::XDev,
        libc::ENOTDIR => Errno::NotDir,
        libc::EISDIR => Errno::IsDir,
        libc::EINVAL => Errno::Inval,
        libc::EMFILE | libc::ENFILE => Errno::MFile,
        libc::ETXTBSY => Errno::TxtBsy,
        libc::EFBIG => Errno::FBig,
        libc::ENOSPC => Errno::NoSpc,
        libc::EROFS => Errno::RoFs,
        libc::EMLINK => Errno::MLink,
        libc::ENAMETOOLONG => Errno::NameTooLong,
        libc::ENOTEMPTY => Errno::NotEmpty,
        libc::ELOOP => Errno::Loop,
        libc::ENXIO => Errno::NxIo,
        libc::EOVERFLOW => Errno::Overflow,
        libc::EDQUOT => Errno::DQuot,
        libc::EAGAIN => Errno::Again,
        libc::ESTALE => Errno::Stale,
        libc::ETIMEDOUT => Errno::TimedOut,
        n if n == libc::ENOTSUP || n == libc::EOPNOTSUPP => Errno::NotSup,
        _ => Errno::Io,
    }
}

/// `name` in `dir`, opened without following a link, and never blocking on a FIFO or a device.
fn open_at(
    dir: RawFd,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> std::result::Result<OwnedFd, Errno> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: a valid fd and C string; the result checked below.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, libc::c_uint::from(mode)) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a new, valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn stat_at(dir: RawFd, name: &CStr) -> std::result::Result<libc::stat, Errno> {
    // SAFETY: a zeroed stat filled by the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd, C string and stat.
    check(unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

fn fstat(fd: RawFd) -> std::result::Result<libc::stat, Errno> {
    // SAFETY: as above.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd and stat.
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

/// The names in folder `dir`, but `.` and `..`.
fn names_in(dir: RawFd) -> std::result::Result<Vec<CString>, Errno> {
    // SAFETY: duplicating a valid fd; `fdopendir` takes the copy and `closedir` closes it.
    let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(last_errno());
    }
    // SAFETY: a valid fd of a folder.
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = last_errno();
        // SAFETY: the copy, not taken.
        unsafe { libc::close(dup) };
        return Err(e);
    }
    // SAFETY: an open DIR; the copy shares the folder's offset, so it starts at the top.
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    loop {
        // SAFETY: an open DIR; each entry is read before the next call.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` holds a NUL-terminated name.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            out.push(name.to_owned());
        }
    }
    // SAFETY: an open DIR, closed once.
    unsafe { libc::closedir(d) };
    Ok(out)
}

/// Change `name`'s permission bits, never through a link.
#[cfg(target_os = "macos")]
fn chmod_at(dir: RawFd, name: &CStr, mode: libc::mode_t) -> std::result::Result<(), Errno> {
    // SAFETY: a valid fd and C string.
    check(unsafe { libc::fchmodat(dir, name.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) })
}

/// Change `name`'s permission bits, never through a link: Linux's `fchmodat` has no flag for
/// that, so it goes through the descriptor of what the name is now.
#[cfg(not(target_os = "macos"))]
fn chmod_at(dir: RawFd, name: &CStr, mode: libc::mode_t) -> std::result::Result<(), Errno> {
    let fd = open_path(dir, name)?;
    if kind_of(&fstat(fd.as_raw_fd())?) == Kind::Link {
        return Err(Errno::NotSup);
    }
    let proc = cstr(&format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    // SAFETY: a valid C string naming the descriptor above.
    check(unsafe { libc::fchmodat(libc::AT_FDCWD, proc.as_ptr(), mode, 0) })
}

#[cfg(not(target_os = "macos"))]
fn open_path(dir: RawFd, name: &CStr) -> std::result::Result<OwnedFd, Errno> {
    // SAFETY: a valid fd and C string; the result checked below.
    let fd = unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a new, valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "macos")]
fn rename_noreplace(a: RawFd, from: &CStr, b: RawFd, to: &CStr) -> libc::c_int {
    // SAFETY: valid fds and C strings.
    unsafe { libc::renameatx_np(a, from.as_ptr(), b, to.as_ptr(), libc::RENAME_EXCL) }
}

#[cfg(not(target_os = "macos"))]
fn rename_noreplace(a: RawFd, from: &CStr, b: RawFd, to: &CStr) -> libc::c_int {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    // SAFETY: valid fds and C strings; the syscall, as the C library may not wrap it.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            a,
            from.as_ptr(),
            b,
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    libc::c_int::try_from(r).unwrap_or(-1)
}

fn access_flags(access: Access) -> libc::c_int {
    match access {
        Access::Read => libc::O_RDONLY,
        Access::Write => libc::O_WRONLY,
        Access::ReadWrite => libc::O_RDWR,
    }
}

/// Permission bits only, as this system takes them.
#[allow(clippy::cast_possible_truncation, clippy::unnecessary_cast)]
fn perm(mode: u32) -> libc::mode_t {
    (mode & 0o7777) as libc::mode_t
}

fn timespec(t: Option<SetTime>) -> libc::timespec {
    let (tv_sec, tv_nsec) = match t {
        None => (0, libc::UTIME_OMIT),
        Some(SetTime::Now) => (0, libc::UTIME_NOW),
        Some(SetTime::At(t)) => (t.s, libc::c_long::from(t.ns.min(999_999_999))),
    };
    libc::timespec { tv_sec, tv_nsec }
}

fn kind_of(st: &libc::stat) -> Kind {
    let fmt = u32::from(st.st_mode) & u32::from(libc::S_IFMT);
    match fmt {
        f if f == u32::from(libc::S_IFREG) => Kind::File,
        f if f == u32::from(libc::S_IFDIR) => Kind::Dir,
        f if f == u32::from(libc::S_IFLNK) => Kind::Link,
        f if f == u32::from(libc::S_IFIFO) => Kind::Fifo,
        f if f == u32::from(libc::S_IFSOCK) => Kind::Socket,
        _ => Kind::Other,
    }
}

/// What `st` says, the stream's way. The fields' types differ between systems.
#[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
fn attr_of(st: &libc::stat) -> Attr {
    let time = |s: libc::time_t, ns: libc::c_long| Time {
        s: s as i64,
        ns: u32::try_from(ns).unwrap_or(0),
    };
    Attr {
        ino: st.st_ino as u64,
        kind: kind_of(st),
        perm: u32::from(st.st_mode) & 0o7777,
        size: u64::try_from(st.st_size).unwrap_or(0),
        blocks: u64::try_from(st.st_blocks).unwrap_or(0),
        nlink: st.st_nlink as u32,
        atime: time(st.st_atime, st.st_atime_nsec),
        mtime: time(st.st_mtime, st.st_mtime_nsec),
        ctime: time(st.st_ctime, st.st_ctime_nsec),
    }
}

#[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
fn fs_stat(s: &libc::statvfs) -> FsStat {
    FsStat {
        blocks: s.f_blocks as u64,
        bfree: s.f_bfree as u64,
        bavail: s.f_bavail as u64,
        files: s.f_files as u64,
        ffree: s.f_ffree as u64,
        bsize: s.f_bsize as u32,
        frsize: s.f_frsize as u32,
        namelen: s.f_namemax as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    struct Fixture {
        _home: tempfile::TempDir,
        root: std::path::PathBuf,
        outside: std::path::PathBuf,
        server: Server,
    }

    /// A served folder holding `a.txt` and `sub/b.txt`, beside a folder it must never reach.
    fn fixture(read_only: bool) -> Fixture {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().canonicalize().unwrap();
        let root = base.join("served");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.txt"), "hello").unwrap();
        std::fs::write(root.join("sub/b.txt"), "b").unwrap();
        std::fs::write(outside.join("secret"), "keep out").unwrap();
        let server = Server::open(&root, read_only).unwrap();
        Fixture {
            _home: home,
            root,
            outside,
            server,
        }
    }

    fn ask(s: &Server, op: Op) -> Reply {
        s.answer(&op, &[]).0
    }

    fn failed(s: &Server, op: Op) -> Errno {
        match ask(s, op.clone()) {
            Reply::Failed { e } => e,
            other => panic!("{op:?} answered {other:?}"),
        }
    }

    fn attr(s: &Server, path: &str) -> Attr {
        match ask(s, Op::Stat { path: path.into() }) {
            Reply::Attr { attr } => attr,
            other => panic!("{path}: {other:?}"),
        }
    }

    fn opened(reply: Reply) -> u64 {
        match reply {
            Reply::Opened { h, .. } => h,
            other => panic!("not opened: {other:?}"),
        }
    }

    fn read_all(s: &Server, path: &str) -> Vec<u8> {
        let h = opened(ask(
            s,
            Op::Open {
                path: path.into(),
                access: Access::Read,
                append: false,
                truncate: false,
            },
        ));
        let (reply, bytes) = s.answer(
            &Op::Read {
                h,
                offset: 0,
                len: IO_MAX,
            },
            &[],
        );
        assert_eq!(reply, Reply::Data);
        assert_eq!(ask(s, Op::Close { h }), Reply::Done);
        bytes
    }

    fn list(s: &Server, path: &str) -> Vec<String> {
        let h = opened(ask(s, Op::OpenDir { path: path.into() }));
        let Reply::Entries { entries, end } = ask(s, Op::ReadDir { h, from: 0 }) else {
            panic!("no entries");
        };
        assert!(end);
        ask(s, Op::Close { h });
        let mut names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
        names.sort();
        names
    }

    #[test]
    fn files_are_read_written_made_and_moved_as_on_disk() {
        let f = fixture(false);
        let s = &f.server;
        assert_eq!(read_all(s, "a.txt"), b"hello");
        assert_eq!(list(s, ""), ["a.txt", "sub"]);
        let h = opened(ask(
            s,
            Op::Create {
                path: "sub/new.txt".into(),
                mode: 0o640,
                access: Access::ReadWrite,
                exclusive: true,
                append: false,
                truncate: false,
            },
        ));
        let (reply, _) = s.answer(&Op::Write { h, offset: 2 }, b"xy");
        assert_eq!(reply, Reply::Written { n: 2 });
        ask(s, Op::Close { h });
        assert_eq!(
            std::fs::read(f.root.join("sub/new.txt")).unwrap(),
            b"\0\0xy"
        );
        let meta = std::fs::metadata(f.root.join("sub/new.txt")).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o640);
        assert_eq!(
            failed(
                s,
                Op::Create {
                    path: "sub/new.txt".into(),
                    mode: 0o600,
                    access: Access::Write,
                    exclusive: true,
                    append: false,
                    truncate: false,
                }
            ),
            Errno::Exist
        );
        assert_eq!(
            ask(
                s,
                Op::Rename {
                    from: "sub/new.txt".into(),
                    to: "moved.txt".into(),
                    noreplace: true,
                }
            ),
            Reply::Done
        );
        assert_eq!(
            failed(
                s,
                Op::Rename {
                    from: "moved.txt".into(),
                    to: "a.txt".into(),
                    noreplace: true,
                }
            ),
            Errno::Exist
        );
        assert!(matches!(
            ask(
                s,
                Op::Mkdir {
                    path: "d".into(),
                    mode: 0o755
                }
            ),
            Reply::Attr { attr } if attr.kind == Kind::Dir
        ));
        assert_eq!(failed(s, Op::Rmdir { path: "sub".into() }), Errno::NotEmpty);
        assert_eq!(ask(s, Op::Rmdir { path: "d".into() }), Reply::Done);
        assert_eq!(
            ask(
                s,
                Op::Unlink {
                    path: "moved.txt".into()
                }
            ),
            Reply::Done
        );
        assert_eq!(
            failed(
                s,
                Op::Stat {
                    path: "moved.txt".into()
                }
            ),
            Errno::NoEnt
        );
        assert!(matches!(ask(s, Op::StatFs), Reply::StatFs { fs } if fs.blocks > 0));
    }

    #[test]
    fn a_link_is_text_and_never_a_way_out() {
        let f = fixture(false);
        let s = &f.server;
        std::os::unix::fs::symlink(&f.outside, f.root.join("out")).unwrap();
        std::os::unix::fs::symlink(f.outside.join("secret"), f.root.join("secret")).unwrap();
        assert_eq!(attr(s, "out").kind, Kind::Link);
        assert_eq!(
            ask(
                s,
                Op::Readlink {
                    path: "secret".into()
                }
            ),
            Reply::Target {
                target: f.outside.join("secret").to_string_lossy().into_owned()
            }
        );
        // Through a link, nothing is read, listed, written, made or removed.
        for op in [
            Op::Stat {
                path: "out/secret".into(),
            },
            Op::OpenDir { path: "out".into() },
            Op::Open {
                path: "secret".into(),
                access: Access::Read,
                append: false,
                truncate: false,
            },
            Op::Open {
                path: "out/secret".into(),
                access: Access::Write,
                append: false,
                truncate: true,
            },
            Op::Create {
                path: "out/planted".into(),
                mode: 0o644,
                access: Access::Write,
                exclusive: false,
                append: false,
                truncate: false,
            },
            Op::Create {
                path: "secret".into(),
                mode: 0o644,
                access: Access::Write,
                exclusive: false,
                append: false,
                truncate: true,
            },
            Op::Unlink {
                path: "out/secret".into(),
            },
            Op::SetAttr {
                path: "secret".into(),
                h: None,
                mode: None,
                size: Some(0),
                atime: None,
                mtime: None,
            },
        ] {
            let reply = ask(s, op.clone());
            assert!(matches!(reply, Reply::Failed { .. }), "{op:?}: {reply:?}");
        }
        assert_eq!(
            std::fs::read(f.outside.join("secret")).unwrap(),
            b"keep out"
        );
        assert!(!f.outside.join("planted").exists());
        // The link itself goes, not what it names.
        assert_eq!(
            ask(
                s,
                Op::Unlink {
                    path: "secret".into()
                }
            ),
            Reply::Done
        );
        assert!(f.outside.join("secret").exists());
        // A link made in the env is text too, whatever it names.
        assert!(matches!(
            ask(
                s,
                Op::Symlink {
                    path: "etc".into(),
                    target: "/etc/hosts".into()
                }
            ),
            Reply::Attr { attr } if attr.kind == Kind::Link
        ));
        assert_eq!(
            std::fs::read_link(f.root.join("etc")).unwrap(),
            Path::new("/etc/hosts")
        );
    }

    #[test]
    fn a_path_names_only_what_is_under_the_folder() {
        let f = fixture(false);
        let s = &f.server;
        for path in [
            "..",
            "../outside/secret",
            "/etc/hosts",
            "sub/../a.txt",
            "a//b",
        ] {
            assert_eq!(
                failed(s, Op::Stat { path: path.into() }),
                Errno::Inval,
                "{path}"
            );
        }
        assert_eq!(
            failed(
                s,
                Op::Rename {
                    from: "a.txt".into(),
                    to: "../outside/a.txt".into(),
                    noreplace: false,
                }
            ),
            Errno::Inval
        );
        assert_eq!(
            failed(
                s,
                Op::Unlink {
                    path: String::new()
                }
            ),
            Errno::Busy
        );
        assert_eq!(attr(s, "").kind, Kind::Dir);
    }

    #[test]
    fn times_keep_their_nanoseconds_and_inodes_stay() {
        let f = fixture(false);
        let s = &f.server;
        let at = Time {
            s: 1_700_000_000,
            ns: 123_456_789,
        };
        let Reply::Attr { attr: set } = ask(
            s,
            Op::SetAttr {
                path: "a.txt".into(),
                h: None,
                mode: Some(0o755),
                size: None,
                atime: None,
                mtime: Some(SetTime::At(at)),
            },
        ) else {
            panic!("no attr");
        };
        assert_eq!(set.mtime, at);
        assert_eq!(set.perm, 0o755);
        let meta = std::fs::symlink_metadata(f.root.join("a.txt")).unwrap();
        assert_eq!(meta.mtime_nsec(), 123_456_789);
        assert_eq!(set.ino, meta.ino());
        assert_eq!(attr(s, "a.txt").ino, meta.ino());
        let Reply::Attr { attr: cut } = ask(
            s,
            Op::SetAttr {
                path: "a.txt".into(),
                h: None,
                mode: None,
                size: Some(2),
                atime: None,
                mtime: None,
            },
        ) else {
            panic!("no attr");
        };
        assert_eq!(cut.size, 2);
        assert_eq!(read_all(s, "a.txt"), b"he");
    }

    #[test]
    fn an_open_file_answers_once_no_name_leads_to_it() {
        let f = fixture(false);
        let s = &f.server;
        let h = opened(ask(
            s,
            Op::Open {
                path: "a.txt".into(),
                access: Access::Read,
                append: false,
                truncate: false,
            },
        ));
        assert_eq!(
            ask(
                s,
                Op::Unlink {
                    path: "a.txt".into()
                }
            ),
            Reply::Done
        );
        assert!(matches!(ask(s, Op::FStat { h }), Reply::Attr { attr } if attr.size == 5));
        let (_, bytes) = s.answer(
            &Op::Read {
                h,
                offset: 1,
                len: 2,
            },
            &[],
        );
        assert_eq!(bytes, b"el");
    }

    #[test]
    fn descriptors_stay_within_budget_and_open_again_where_the_file_went() {
        let f = fixture(false);
        let s = &f.server;
        let n = FD_BUDGET + 50;
        for i in 0..n {
            std::fs::write(f.root.join(format!("sub/f{i}")), i.to_string()).unwrap();
        }
        let hs: Vec<u64> = (0..n)
            .map(|i| {
                opened(ask(
                    s,
                    Op::Open {
                        path: format!("sub/f{i}"),
                        access: Access::Read,
                        append: false,
                        truncate: false,
                    },
                ))
            })
            .collect();
        assert!(s.handles().fds <= FD_BUDGET);
        let read = |h: u64| {
            let (reply, bytes) = s.answer(
                &Op::Read {
                    h,
                    offset: 0,
                    len: 16,
                },
                &[],
            );
            assert_eq!(reply, Reply::Data, "{h}");
            String::from_utf8(bytes).unwrap()
        };
        // The first ones were closed to keep within the budget: each opens again.
        assert_eq!(read(hs[0]), "0");
        let rename = Op::Rename {
            from: "sub".into(),
            to: "moved".into(),
            noreplace: false,
        };
        assert_eq!(ask(s, rename), Reply::Done);
        assert_eq!(read(hs[1]), "1");
        assert_eq!(
            ask(
                s,
                Op::Unlink {
                    path: "moved/f2".into()
                }
            ),
            Reply::Done
        );
        assert_eq!(read(hs[2]), "2");
        // Another file put where one was is never taken for it.
        std::fs::remove_file(f.root.join("moved/f3")).unwrap();
        std::fs::write(f.root.join("moved/f3"), "planted").unwrap();
        let (reply, _) = s.answer(
            &Op::Read {
                h: hs[3],
                offset: 0,
                len: 16,
            },
            &[],
        );
        assert_eq!(reply, Errno::Stale.into());
        assert!(s.handles().fds <= FD_BUDGET);
    }

    #[test]
    fn a_read_only_folder_answers_reads_and_refuses_the_rest() {
        let f = fixture(true);
        let s = &f.server;
        assert_eq!(read_all(s, "a.txt"), b"hello");
        assert_eq!(list(s, "sub"), ["b.txt"]);
        for op in [
            Op::Open {
                path: "a.txt".into(),
                access: Access::ReadWrite,
                append: false,
                truncate: false,
            },
            Op::Unlink {
                path: "a.txt".into(),
            },
            Op::Mkdir {
                path: "d".into(),
                mode: 0o755,
            },
        ] {
            assert_eq!(failed(s, op), Errno::RoFs);
        }
        assert_eq!(std::fs::read(f.root.join("a.txt")).unwrap(), b"hello");
    }

    #[test]
    fn a_long_listing_comes_in_pages() {
        let f = fixture(false);
        for i in 0..PAGE_MAX + 5 {
            std::fs::write(f.root.join(format!("sub/{i}")), "").unwrap();
        }
        let s = &f.server;
        let h = opened(ask(s, Op::OpenDir { path: "sub".into() }));
        let Reply::Entries { entries, end } = ask(s, Op::ReadDir { h, from: 0 }) else {
            panic!()
        };
        assert_eq!((entries.len(), end), (PAGE_MAX, false));
        let Reply::Entries { entries, end } = ask(
            s,
            Op::ReadDir {
                h,
                from: PAGE_MAX as u64,
            },
        ) else {
            panic!()
        };
        assert_eq!((entries.len(), end), (6, true));
        ask(s, Op::Close { h });
        assert_eq!(failed(s, Op::ReadDir { h, from: 0 }), Errno::BadF);
    }

    #[test]
    fn the_stream_answers_each_request_by_id_and_ends_with_the_client() {
        let f = fixture(false);
        let mut asked = Vec::new();
        mount::write_frame(
            &mut asked,
            &Request {
                id: 1,
                op: Op::Hello { v: 7 },
            },
            &[],
        )
        .unwrap();
        for id in 2..20 {
            let op = Op::Stat {
                path: if id % 2 == 0 { "a.txt" } else { "nope" }.into(),
            };
            mount::write_frame(&mut asked, &Request { id, op }, &[]).unwrap();
        }
        let answered = Arc::new(Mutex::new(Vec::new()));
        struct Out(Arc<Mutex<Vec<u8>>>);
        impl Write for Out {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        serve(&f.server, &asked[..], Out(answered.clone())).unwrap();
        let out = answered.lock().unwrap().clone();
        let mut r = &out[..];
        let mut buf = Vec::new();
        let mut got = HashMap::new();
        while let Some(frame) = mount::read_frame(&mut r, &mut buf).unwrap() {
            let resp = frame.response().unwrap();
            got.insert(resp.id, resp.reply);
        }
        assert!(matches!(got[&1], Reply::Hello { v, .. } if v == mount::VERSION));
        for id in 2..20 {
            let ok = matches!(got[&id], Reply::Attr { .. });
            assert_eq!(ok, id % 2 == 0, "{id}");
        }
    }

    #[test]
    fn a_change_made_here_is_told_to_the_client() {
        let f = fixture(false);
        let (from, mut asked) = std::io::pipe().unwrap();
        let (mut answers, to) = std::io::pipe().unwrap();
        let (done, quit) = mpsc::channel::<()>();
        std::thread::scope(|s| {
            s.spawn(|| serve(&f.server, from, to).unwrap());
            let hello = Request {
                id: 1,
                op: Op::Hello { v: 1 },
            };
            mount::write_frame(&mut asked, &hello, &[]).unwrap();
            // The client leaves when the notice came, or after long enough without it.
            s.spawn(move || {
                let _ = quit.recv_timeout(Duration::from_secs(20));
                drop(asked);
            });
            let mut buf = Vec::new();
            let mut next = || {
                let frame = mount::read_frame(&mut answers, &mut buf).unwrap()?;
                Some(frame.response().unwrap())
            };
            let first = next().unwrap();
            assert_eq!(
                first.reply,
                Reply::Hello {
                    v: 1,
                    watching: true
                }
            );
            std::fs::write(f.root.join("sub/new.txt"), "n").unwrap();
            let told = std::iter::from_fn(&mut next).find(|r| {
                matches!(&r.reply, Reply::Changed { paths } if paths.iter().any(|p| p == "sub/new.txt"))
            });
            done.send(()).unwrap();
            let told = told.expect("the change was told");
            assert_eq!(told.id, mount::NOTICE);
            while next().is_some() {}
        });
    }

    #[test]
    fn a_path_seen_is_told_only_as_one_under_the_folder() {
        let at = Path::new("/home/u/served");
        let rel = |p: &str| relative(at, Path::new(p));
        assert_eq!(rel("/home/u/served/a/b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(rel("/home/u/served").as_deref(), Some(""));
        assert_eq!(rel("/home/u/other/a"), None);
        assert_eq!(rel("/home/u/served/a/..namedfork/rsrc"), None);
    }
}

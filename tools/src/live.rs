//! `sandbox live-watch` and `sandbox live-apply`: the two ends of a live share inside envs,
//! joined by luoto's background watcher over `exec` (`luoto_shared::live` has the stream).
//!
//! The watching end lists a folder and sends what changes, told by inotify, within the
//! credit the host grants on stdin; stdin's end ends it. The applying end writes what it is
//! sent under its folder as the env's user, never through a link: each folder of a path is
//! checked with `fstatat(AT_SYMLINK_NOFOLLOW)` and opened only if it is still what was checked
//! (gVisor opens a link to a folder despite `O_NOFOLLOW`), and a file lands by rename once
//! its bytes match their hash.

#[cfg(target_os = "linux")]
pub use linux::{apply, watch};

#[cfg(not(target_os = "linux"))]
pub fn watch(
    _root: &std::path::Path,
    _exclude: &[String],
    _include: &[String],
) -> anyhow::Result<()> {
    anyhow::bail!("live shares run only on Linux")
}

#[cfg(not(target_os = "linux"))]
pub fn apply(_root: &std::path::Path) -> anyhow::Result<()> {
    anyhow::bail!("live shares run only on Linux")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::mem::ManuallyDrop;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use luoto_shared::frame::{Decoder, MAX_FRAME};
    use luoto_shared::live::source::{Caps, Filter, Source};
    use luoto_shared::live::{
        self, Entry, Frame, Kind, Msg, TEMP_PREFIX, check_entry, check_path, permissions,
    };
    use sha2::{Digest, Sha256};

    /// stdout as a plain file: the standard one is line-buffered, and the stream is binary.
    fn stdout() -> ManuallyDrop<File> {
        // SAFETY: fd 1 is open for the process's life; ManuallyDrop never closes it.
        ManuallyDrop::new(unsafe { File::from_raw_fd(1) })
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn cstr(s: &str) -> Result<CString> {
        CString::new(s).context("a NUL in a name")
    }

    // ----- watching -----

    const MASK: u32 = libc::IN_CREATE
        | libc::IN_CLOSE_WRITE
        | libc::IN_MODIFY
        | libc::IN_ATTRIB
        | libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF
        | libc::IN_ONLYDIR
        | libc::IN_DONT_FOLLOW
        | libc::IN_EXCL_UNLINK;

    struct Inotify {
        fd: OwnedFd,
        by_wd: HashMap<i32, String>,
        by_dir: HashMap<String, i32>,
    }

    impl Inotify {
        fn new() -> Result<Self> {
            // SAFETY: plain syscall; the fd is owned from here.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                bail!("inotify: errno {}", errno());
            }
            Ok(Inotify {
                // SAFETY: a new, valid fd.
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
                by_wd: HashMap::new(),
                by_dir: HashMap::new(),
            })
        }

        /// Watch folder `rel` under `root`; false when it can't (no folder, no watches left).
        fn add(&mut self, root: &Path, rel: &str) -> bool {
            if self.by_dir.contains_key(rel) {
                return true;
            }
            let path = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: a valid fd and C string.
            let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), MASK) };
            if wd < 0 {
                return false;
            }
            self.by_wd.insert(wd, rel.to_string());
            self.by_dir.insert(rel.to_string(), wd);
            true
        }

        fn remove(&mut self, rel: &str) {
            if let Some(wd) = self.by_dir.remove(rel) {
                self.by_wd.remove(&wd);
                // SAFETY: a valid fd; a stale wd only returns an error.
                unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            }
        }

        /// Stop watching `dir` and the folders under it.
        fn remove_under(&mut self, dir: &str) {
            let prefix = format!("{dir}/");
            let under: Vec<String> = self
                .by_dir
                .keys()
                .filter(|d| *d == dir || d.starts_with(&prefix))
                .cloned()
                .collect();
            for d in under {
                self.remove(&d);
            }
        }

        /// The paths events named since the last read, said changed; whether a watch ended, so
        /// the watches are to be made again: its folder was removed (one made again in its
        /// place, which may even have its inode, has none), or moved (its events, and those of
        /// the folders under it, would come under names they no longer have). `Err` when the
        /// root itself went.
        fn read(&mut self, src: &mut Source, now: Instant) -> std::result::Result<bool, ()> {
            let mut buf = [0u8; 64 * 1024];
            let mut ended = false;
            loop {
                // SAFETY: reading into a buffer of its own length.
                let n =
                    unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    return Ok(ended);
                }
                let mut i = 0;
                let n = n as usize;
                while i + 16 <= n {
                    let wd = i32::from_ne_bytes(buf[i..i + 4].try_into().unwrap_or_default());
                    let mask = u32::from_ne_bytes(buf[i + 4..i + 8].try_into().unwrap_or_default());
                    let len = u32::from_ne_bytes(buf[i + 12..i + 16].try_into().unwrap_or_default())
                        as usize;
                    let name_bytes = &buf[i + 16..(i + 16 + len).min(n)];
                    let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(len);
                    let name = &name_bytes[..name_end];
                    i += 16 + len;
                    if mask & libc::IN_Q_OVERFLOW != 0 {
                        src.lost_track();
                        continue;
                    }
                    let Some(dir) = self.by_wd.get(&wd).cloned() else {
                        continue; // after IN_IGNORED, or a watch already removed
                    };
                    if mask & libc::IN_IGNORED != 0 {
                        self.by_wd.remove(&wd);
                        self.by_dir.remove(&dir);
                        ended = true;
                        continue;
                    }
                    if mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 {
                        if dir.is_empty() {
                            return Err(());
                        }
                        if mask & libc::IN_MOVE_SELF != 0 {
                            self.remove_under(&dir);
                            ended = true;
                        }
                        src.changed(&dir, now);
                        continue;
                    }
                    if name.is_empty() {
                        continue;
                    }
                    let Ok(name) = std::str::from_utf8(name) else {
                        src.lost_track();
                        continue;
                    };
                    let rel = if dir.is_empty() {
                        name.to_string()
                    } else {
                        format!("{dir}/{name}")
                    };
                    src.changed(&rel, now);
                }
            }
        }
    }

    /// How often a share with folders it couldn't watch is listed again, for their changes.
    const RELIST: Duration = Duration::from_secs(60);

    /// Keep a watch on every folder the share holds, and catch up on what changed in a folder
    /// before its watch was in place. Whether a folder still there couldn't be watched (no
    /// watches left): it is said, and its changes come with the next listing.
    fn sync_watches(ino: &mut Inotify, src: &mut Source, now: Instant) -> bool {
        let mut unwatched = false;
        let root = src.root().to_path_buf();
        let want: Vec<String> = src.folders().map(str::to_string).collect();
        let wanted: std::collections::HashSet<&str> = want.iter().map(String::as_str).collect();
        let stale: Vec<String> = ino
            .by_dir
            .keys()
            .filter(|d| !wanted.contains(d.as_str()))
            .cloned()
            .collect();
        for d in stale {
            ino.remove(&d);
        }
        for d in &want {
            if ino.by_dir.contains_key(d) {
                continue;
            }
            let dir = if d.is_empty() {
                root.clone()
            } else {
                root.join(d)
            };
            if !ino.add(&root, d) {
                // Gone already (its event says so), or no watches left.
                if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                    src.unwatched(d);
                    unwatched = true;
                }
                continue;
            }
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for entry in rd.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        let rel = if d.is_empty() {
                            name.to_string()
                        } else {
                            format!("{d}/{name}")
                        };
                        src.changed(&rel, now);
                    }
                }
            }
        }
        unwatched
    }

    pub fn watch(root: &Path, exclude: &[String], include: &[String]) -> Result<()> {
        let meta = std::fs::symlink_metadata(root)
            .with_context(|| format!("{} isn't there", root.display()))?;
        if !meta.is_dir() {
            bail!("{} isn't a folder", root.display());
        }
        let filter = Filter {
            exclude: exclude.to_vec(),
            include: include.to_vec(),
            never: Vec::new(),
        };
        let mut src = Source::new(root.to_path_buf(), filter, Caps::default());
        let mut ino = Inotify::new()?;
        let mut out = stdout();
        let mut dec = Decoder::new(MAX_FRAME);
        let mut stdin_buf = [0u8; 64 * 1024];
        set_nonblocking(0)?;
        let (mut unwatched, mut listed_at, mut resync) = (false, Instant::now(), false);
        loop {
            let now = Instant::now();
            if unwatched && now.duration_since(listed_at) >= RELIST {
                src.request_rescan();
                listed_at = now;
            }
            let mut frames = Vec::new();
            src.pump(now, &mut frames);
            if src.take_folders_changed() || std::mem::take(&mut resync) {
                unwatched = sync_watches(&mut ino, &mut src, now);
                src.pump(now, &mut frames);
            }
            if !frames.is_empty() {
                out.write_all(&frames).context("stdout")?;
                out.flush().context("stdout")?;
            }
            let wait = src
                .next_due()
                .map_or(Duration::from_millis(500), |due| {
                    due.saturating_duration_since(Instant::now())
                })
                .min(Duration::from_millis(500));
            let mut fds = [
                libc::pollfd {
                    fd: 0,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: ino.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: two valid pollfds.
            unsafe { libc::poll(fds.as_mut_ptr(), 2, wait.as_millis() as i32) };
            if fds[1].revents & libc::POLLIN != 0 {
                match ino.read(&mut src, Instant::now()) {
                    Ok(ended) => resync |= ended,
                    Err(()) => bail!("the shared folder itself was removed or moved"),
                }
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                // SAFETY: reading into a buffer of its own length.
                let n = unsafe { libc::read(0, stdin_buf.as_mut_ptr().cast(), stdin_buf.len()) };
                if n == 0 {
                    return Ok(()); // the host is gone: so is this end
                }
                if n > 0 {
                    dec.push(&stdin_buf[..n as usize]);
                    while let Some(body) = dec.next_frame().context("stdin")? {
                        if let Frame::Msg(m) = live::decode(body).context("stdin")? {
                            src.from_host(m);
                        }
                    }
                }
            }
        }
    }

    fn set_nonblocking(fd: RawFd) -> Result<()> {
        // SAFETY: fcntl on a valid fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            bail!("fcntl: errno {}", errno());
        }
        Ok(())
    }

    // ----- applying -----

    fn stat_at(dir: RawFd, name: &CString) -> Option<libc::stat> {
        // SAFETY: a zeroed stat filled by the call.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        (r == 0).then_some(st)
    }

    fn stat_fd(fd: RawFd) -> Option<libc::stat> {
        // SAFETY: as above.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st)
    }

    fn is(st: &libc::stat, kind: libc::mode_t) -> bool {
        st.st_mode & libc::S_IFMT == kind
    }

    /// The folder holding a share's files, opened once; every path is resolved under it.
    struct Root {
        fd: OwnedFd,
    }

    impl Root {
        fn open(path: &Path) -> Result<Root> {
            let meta = std::fs::symlink_metadata(path)
                .with_context(|| format!("{} isn't there", path.display()))?;
            if !meta.is_dir() {
                bail!("{} is a link or a file, not a folder", path.display());
            }
            let c = CString::new(path.as_os_str().as_bytes())?;
            // SAFETY: a valid C string.
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                bail!("open {}: errno {}", path.display(), errno());
            }
            Ok(Root {
                // SAFETY: a new, valid fd.
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            })
        }

        /// The folder `rel`'s last name is in, made where missing when `create`, and that name.
        /// Never through a link: each folder is checked, then opened only if it is still it.
        fn parent(&self, rel: &str, create: bool) -> Result<(OwnedFd, CString)> {
            let mut names: Vec<&str> = rel.split('/').collect();
            let last = names.pop().context("an empty path")?;
            // SAFETY: duplicating a valid fd; the result checked before use.
            let dup = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                bail!("dup: errno {}", errno());
            }
            // SAFETY: a new, valid fd.
            let mut dir = unsafe { OwnedFd::from_raw_fd(dup) };
            for name in names {
                let c = cstr(name)?;
                let st = match stat_at(dir.as_raw_fd(), &c) {
                    Some(st) => st,
                    None if create => {
                        // SAFETY: a valid fd and C string.
                        if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) } != 0
                            && errno() != libc::EEXIST
                        {
                            bail!("can't make folder {name}: errno {}", errno());
                        }
                        stat_at(dir.as_raw_fd(), &c).context("a folder made and gone")?
                    }
                    None => bail!("{name} isn't there"),
                };
                if !is(&st, libc::S_IFDIR) {
                    bail!("{name} in the path is a link or a file");
                }
                // SAFETY: a valid fd and C string; the result checked below.
                let fd = unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    bail!("open {name}: errno {}", errno());
                }
                // SAFETY: a new, valid fd.
                let next = unsafe { OwnedFd::from_raw_fd(fd) };
                let opened = stat_fd(next.as_raw_fd()).context("fstat")?;
                if opened.st_dev != st.st_dev || opened.st_ino != st.st_ino {
                    bail!("{name} changed while it was opened");
                }
                dir = next;
            }
            Ok((dir, cstr(last)?))
        }
    }

    /// The SHA-256 of the regular file `name` in `dir`, if that is what it is.
    fn hash_at(dir: RawFd, name: &CString) -> Option<String> {
        let st = stat_at(dir, name)?;
        if !is(&st, libc::S_IFREG) {
            return None;
        }
        // SAFETY: a valid fd and C string; the result checked below.
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: a new, valid fd.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let opened = stat_fd(file.as_raw_fd())?;
        if opened.st_ino != st.st_ino || !is(&opened, libc::S_IFREG) {
            return None;
        }
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Some(hex::encode(h.finalize()))
    }

    /// Make room for a file or link at `name`: an empty folder there goes; a folder with
    /// files of the env's own stays, and the write fails.
    fn clear_folder(dir: RawFd, name: &CString) -> Result<()> {
        if let Some(st) = stat_at(dir, name)
            && is(&st, libc::S_IFDIR)
        {
            // SAFETY: a valid fd and C string.
            if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                bail!("a folder with files of this env's is in the way");
            }
        }
        Ok(())
    }

    fn temp_name() -> CString {
        let n: u64 = rand::random();
        // A temp name never holds a NUL.
        CString::new(format!("{TEMP_PREFIX}{n:016x}")).unwrap_or_default()
    }

    /// A file being received: its temporary file in its folder, and the hash so far.
    struct Incoming {
        entry: Entry,
        dir: OwnedFd,
        name: CString,
        temp: CString,
        file: File,
        hasher: Sha256,
        written: u64,
    }

    impl Incoming {
        fn drop_temp(&self) {
            // SAFETY: a valid fd and C string.
            unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.temp.as_ptr(), 0) };
        }
    }

    struct Applier {
        root: Root,
        incoming: Option<Incoming>,
        replies: Vec<u8>,
    }

    impl Applier {
        fn reply(&mut self, msg: Msg) {
            let _ = live::encode(&msg, &mut self.replies);
        }

        fn failed(&mut self, path: &str, error: impl std::fmt::Display) {
            self.reply(Msg::Failed {
                path: path.into(),
                error: error.to_string(),
            });
        }

        fn on_msg(&mut self, msg: Msg) {
            match msg {
                Msg::Entry(e) => {
                    if let Err(err) = check_entry(&e) {
                        return self.failed(&e.path, err);
                    }
                    if let Err(err) = self.entry(&e) {
                        self.failed(&e.path, err);
                    }
                }
                Msg::Gone { path } => {
                    if let Err(err) = check_path(&path).map_err(anyhow::Error::msg) {
                        return self.failed(&path, err);
                    }
                    if let Err(err) = self.remove(&path) {
                        self.failed(&path, err);
                    }
                }
                Msg::Bytes(e) => {
                    self.abort();
                    if let Err(err) = check_entry(&e) {
                        return self.failed(&e.path, err);
                    }
                    match self.start(e.clone()) {
                        Ok(inc) => self.incoming = Some(inc),
                        Err(err) => self.failed(&e.path, err),
                    }
                }
                Msg::Sent { sha256 } => self.finish(&sha256),
                Msg::Abort => self.abort(),
                _ => {}
            }
        }

        fn entry(&mut self, e: &Entry) -> Result<()> {
            let (dir, name) = self.root.parent(&e.path, true)?;
            let d = dir.as_raw_fd();
            match e.kind {
                Kind::Dir => {
                    match stat_at(d, &name) {
                        Some(st) if is(&st, libc::S_IFDIR) => {}
                        Some(_) => {
                            // A file or link where a folder goes now.
                            // SAFETY: a valid fd and C string.
                            unsafe { libc::unlinkat(d, name.as_ptr(), 0) };
                            mkdir(d, &name, e.mode)?;
                        }
                        None => mkdir(d, &name, e.mode)?,
                    }
                    // SAFETY: a valid fd and C string; checked a folder just above.
                    unsafe { libc::fchmodat(d, name.as_ptr(), permissions(e.mode) | 0o700, 0) };
                }
                Kind::Link => {
                    let target = stat_at(d, &name).and_then(|st| {
                        is(&st, libc::S_IFLNK)
                            .then(|| read_link(d, &name))
                            .flatten()
                    });
                    if target.as_deref() == Some(e.target.as_str()) {
                        return Ok(());
                    }
                    clear_folder(d, &name)?;
                    let temp = temp_name();
                    let t = cstr(&e.target)?;
                    // SAFETY: valid C strings and fd.
                    if unsafe { libc::symlinkat(t.as_ptr(), d, temp.as_ptr()) } != 0 {
                        bail!("symlink: errno {}", errno());
                    }
                    // SAFETY: renaming within one folder fd.
                    if unsafe { libc::renameat(d, temp.as_ptr(), d, name.as_ptr()) } != 0 {
                        let e = errno();
                        unsafe { libc::unlinkat(d, temp.as_ptr(), 0) };
                        bail!("rename: errno {e}");
                    }
                    self.reply(Msg::Done {
                        path: e.path.clone(),
                        was: None,
                    });
                }
                Kind::File => {
                    if hash_at(d, &name).as_deref() == Some(e.sha256.as_str()) {
                        set_mode_time(d, &name, e);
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

        fn remove(&mut self, path: &str) -> Result<()> {
            let Ok((dir, name)) = self.root.parent(path, false) else {
                return Ok(()); // its folder is gone already
            };
            let d = dir.as_raw_fd();
            let Some(st) = stat_at(d, &name) else {
                return Ok(());
            };
            if is(&st, libc::S_IFDIR) {
                // Only once empty: what the env made there itself stays.
                // SAFETY: a valid fd and C string.
                unsafe { libc::unlinkat(d, name.as_ptr(), libc::AT_REMOVEDIR) };
            } else {
                // SAFETY: a valid fd and C string.
                if unsafe { libc::unlinkat(d, name.as_ptr(), 0) } != 0 {
                    bail!("remove: errno {}", errno());
                }
            }
            Ok(())
        }

        fn start(&mut self, entry: Entry) -> Result<Incoming> {
            let (dir, name) = self.root.parent(&entry.path, true)?;
            let temp = temp_name();
            // SAFETY: a valid fd and C string; a new file only (O_EXCL), never a link.
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    temp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                bail!("create: errno {}", errno());
            }
            Ok(Incoming {
                entry,
                dir,
                name,
                temp,
                // SAFETY: a new, valid fd.
                file: unsafe { File::from_raw_fd(fd) },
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
                inc.drop_temp();
                return self.failed(&path, "the bytes didn't match their hash");
            }
            let d = inc.dir.as_raw_fd();
            let was = hash_at(d, &inc.name);
            let fd = inc.file.as_raw_fd();
            // SAFETY: a valid fd.
            unsafe { libc::fchmod(fd, permissions(inc.entry.mode)) };
            set_times_fd(fd, inc.entry.mtime_ns);
            if let Err(err) = clear_folder(d, &inc.name) {
                inc.drop_temp();
                return self.failed(&path, err);
            }
            // SAFETY: renaming within one folder fd.
            if unsafe { libc::renameat(d, inc.temp.as_ptr(), d, inc.name.as_ptr()) } != 0 {
                let e = errno();
                inc.drop_temp();
                return self.failed(&path, format!("rename: errno {e}"));
            }
            self.reply(Msg::Done { path, was });
        }

        fn abort(&mut self) {
            if let Some(inc) = self.incoming.take() {
                inc.drop_temp();
            }
        }
    }

    fn mkdir(dir: RawFd, name: &CString, mode: u32) -> Result<()> {
        // SAFETY: a valid fd and C string.
        if unsafe { libc::mkdirat(dir, name.as_ptr(), permissions(mode) | 0o700) } != 0
            && errno() != libc::EEXIST
        {
            bail!("mkdir: errno {}", errno());
        }
        Ok(())
    }

    fn read_link(dir: RawFd, name: &CString) -> Option<String> {
        let mut buf = vec![0u8; live::TARGET_MAX + 1];
        // SAFETY: reading into a buffer of its own length.
        let n = unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return None;
        }
        buf.truncate(n as usize);
        String::from_utf8(buf).ok()
    }

    fn set_times_fd(fd: RawFd, mtime_ns: i64) {
        let ts = libc::timespec {
            tv_sec: mtime_ns.div_euclid(1_000_000_000),
            tv_nsec: mtime_ns.rem_euclid(1_000_000_000),
        };
        let times = [ts, ts];
        // SAFETY: a valid fd and two timespecs.
        unsafe { libc::futimens(fd, times.as_ptr()) };
    }

    /// An unchanged file's mode and time, as sent.
    fn set_mode_time(dir: RawFd, name: &CString, e: &Entry) {
        // SAFETY: a valid fd and C string; a link would fail with O_NOFOLLOW.
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return;
        }
        // SAFETY: a new, valid fd.
        let file = unsafe { File::from_raw_fd(fd) };
        // SAFETY: a valid fd.
        unsafe { libc::fchmod(file.as_raw_fd(), permissions(e.mode)) };
        set_times_fd(file.as_raw_fd(), e.mtime_ns);
    }

    /// Remove the temporary files writes cut short left under the share (a helper killed
    /// mid-file, as when the env stopped). A link is never followed: one named as a temporary
    /// file goes itself, and one to a folder isn't entered.
    fn sweep_temps(dir: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let temp = entry
                .file_name()
                .as_bytes()
                .starts_with(TEMP_PREFIX.as_bytes());
            if meta.is_dir() {
                sweep_temps(&path);
            } else if temp {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    pub fn apply(root: &Path) -> Result<()> {
        std::fs::create_dir_all(root).ok();
        sweep_temps(root);
        let mut a = Applier {
            root: Root::open(root)?,
            incoming: None,
            replies: Vec::new(),
        };
        let mut out = stdout();
        let mut dec = Decoder::new(MAX_FRAME);
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 256 * 1024];
        a.reply(Msg::Hello { v: live::VERSION });
        loop {
            if !a.replies.is_empty() {
                out.write_all(&a.replies).context("stdout")?;
                out.flush().context("stdout")?;
                a.replies.clear();
            }
            let n = stdin.read(&mut buf).context("stdin")?;
            if n == 0 {
                a.abort();
                return Ok(());
            }
            dec.push(&buf[..n]);
            while let Some(body) = dec.next_frame().context("stdin")? {
                match live::decode(body).context("stdin")? {
                    Frame::Data(bytes) => {
                        let bytes = bytes.to_vec();
                        a.data(&bytes);
                    }
                    Frame::Msg(m) => a.on_msg(m),
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sha(b: &[u8]) -> String {
            hex::encode(Sha256::digest(b))
        }

        fn applier(dir: &Path) -> Applier {
            Applier {
                root: Root::open(dir).unwrap(),
                incoming: None,
                replies: Vec::new(),
            }
        }

        fn replies(a: &mut Applier) -> Vec<Msg> {
            let mut d = Decoder::new(MAX_FRAME);
            d.push(&a.replies);
            let mut out = Vec::new();
            while let Some(b) = d.next_frame().unwrap() {
                if let Frame::Msg(m) = live::decode(b).unwrap() {
                    out.push(m);
                }
            }
            a.replies.clear();
            out
        }

        fn file(path: &str, body: &[u8]) -> Entry {
            Entry {
                path: path.into(),
                kind: Kind::File,
                mode: 0o755,
                size: body.len() as u64,
                mtime_ns: 1_700_000_000_000_000_000,
                sha256: sha(body),
                target: String::new(),
            }
        }

        fn send(a: &mut Applier, e: &Entry, body: &[u8]) {
            a.on_msg(Msg::Bytes(e.clone()));
            a.data(body);
            a.on_msg(Msg::Sent { sha256: sha(body) });
        }

        #[test]
        fn a_file_is_asked_for_written_by_rename_and_left_alone_when_the_same() {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            let e = file("src/run.sh", b"echo hi\n");
            a.on_msg(Msg::Entry(e.clone()));
            assert_eq!(
                replies(&mut a),
                [Msg::Need {
                    path: e.path.clone(),
                    sha256: e.sha256.clone()
                }]
            );
            send(&mut a, &e, b"echo hi\n");
            assert_eq!(
                replies(&mut a),
                [Msg::Done {
                    path: e.path.clone(),
                    was: None
                }]
            );
            let p = t.path().join("src/run.sh");
            assert_eq!(std::fs::read(&p).unwrap(), b"echo hi\n");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o755
            );
            a.on_msg(Msg::Entry(e));
            assert!(
                replies(&mut a).is_empty(),
                "the same bytes are never asked for again"
            );
        }

        #[test]
        fn a_write_never_goes_through_a_link() {
            let t = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), t.path().join("evil")).unwrap();
            let mut a = applier(t.path());
            let e = file("evil/planted", b"x");
            a.on_msg(Msg::Bytes(e.clone()));
            assert!(matches!(replies(&mut a).as_slice(), [Msg::Failed { .. }]));
            a.on_msg(Msg::Entry(Entry {
                kind: Kind::Dir,
                ..file("evil/sub", b"")
            }));
            assert!(matches!(replies(&mut a).as_slice(), [Msg::Failed { .. }]));
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        }

        #[test]
        fn bad_bytes_leave_nothing_and_a_link_is_written_as_text() {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            let e = file("a.txt", b"good");
            a.on_msg(Msg::Bytes(e.clone()));
            a.data(b"evil");
            a.on_msg(Msg::Sent {
                sha256: sha(b"evil"),
            });
            assert!(matches!(replies(&mut a).as_slice(), [Msg::Failed { .. }]));
            assert_eq!(
                std::fs::read_dir(t.path()).unwrap().count(),
                0,
                "no temp left"
            );
            a.on_msg(Msg::Entry(Entry {
                kind: Kind::Link,
                target: "/etc/passwd".into(),
                sha256: String::new(),
                ..file("leak", b"")
            }));
            replies(&mut a);
            assert_eq!(
                std::fs::read_link(t.path().join("leak")).unwrap(),
                Path::new("/etc/passwd")
            );
        }

        #[test]
        fn a_folder_goes_only_once_the_env_has_nothing_of_its_own_in_it() {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            std::fs::create_dir_all(t.path().join("pkg/__pycache__")).unwrap();
            std::fs::write(t.path().join("pkg/__pycache__/m.pyc"), "x").unwrap();
            std::fs::write(t.path().join("pkg/m.py"), "x").unwrap();
            a.on_msg(Msg::Gone {
                path: "pkg/m.py".into(),
            });
            a.on_msg(Msg::Gone { path: "pkg".into() });
            assert!(replies(&mut a).is_empty());
            assert!(!t.path().join("pkg/m.py").exists());
            assert!(t.path().join("pkg/__pycache__/m.pyc").exists());
        }

        #[test]
        fn a_write_cut_short_leaves_nothing_once_the_next_starts() {
            let t = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let left = format!("{TEMP_PREFIX}0000000000000001");
            std::fs::create_dir_all(t.path().join("src")).unwrap();
            std::fs::write(t.path().join("src").join(&left), "partial").unwrap();
            std::fs::write(t.path().join(&left), "partial").unwrap();
            std::fs::write(t.path().join("src/kept.py"), "x").unwrap();
            std::fs::write(outside.path().join(&left), "not the share's").unwrap();
            std::os::unix::fs::symlink(outside.path(), t.path().join("link")).unwrap();
            sweep_temps(t.path());
            assert!(!t.path().join(&left).exists());
            assert!(!t.path().join("src").join(&left).exists());
            assert!(t.path().join("src/kept.py").exists());
            assert!(outside.path().join(&left).exists(), "never through a link");
        }

        /// A share of `root` listed and watched, as `watch` starts one.
        fn watched(root: &Path) -> (Source, Inotify) {
            let mut src = Source::new(root.to_path_buf(), Filter::default(), Caps::default());
            src.grant(1 << 30);
            let mut ino = Inotify::new().unwrap();
            let now = Instant::now();
            src.pump(now, &mut Vec::new());
            assert!(src.take_folders_changed());
            sync_watches(&mut ino, &mut src, now);
            (src, ino)
        }

        /// The entries the share sends once what its watches saw settles, the watches made
        /// again first where one ended, as `watch` does.
        fn settle(src: &mut Source, ino: &mut Inotify) -> Vec<String> {
            let now = Instant::now();
            let ended = ino.read(src, now).unwrap();
            if src.take_folders_changed() | ended {
                sync_watches(ino, src, now);
            }
            let mut out = Vec::new();
            src.pump(now + Duration::from_secs(1), &mut out);
            let mut d = Decoder::new(MAX_FRAME);
            d.push(&out);
            let mut paths = Vec::new();
            while let Some(b) = d.next_frame().unwrap() {
                if let Frame::Msg(Msg::Entry(e)) = live::decode(b).unwrap() {
                    paths.push(e.path);
                }
            }
            paths
        }

        #[test]
        fn a_folder_made_again_in_place_is_watched_again() {
            let t = tempfile::tempdir().unwrap();
            let d = t.path();
            std::fs::create_dir(d.join("build")).unwrap();
            std::fs::write(d.join("build/x"), "x").unwrap();
            let (mut src, mut ino) = watched(d);
            std::fs::remove_dir_all(d.join("build")).unwrap();
            std::fs::create_dir(d.join("build")).unwrap();
            settle(&mut src, &mut ino);
            std::fs::write(d.join("build/y"), "y").unwrap();
            assert_eq!(settle(&mut src, &mut ino), ["build/y"]);
        }

        #[test]
        fn a_folder_moved_away_is_watched_by_its_new_name_and_its_old_one_anew() {
            let t = tempfile::tempdir().unwrap();
            let d = t.path();
            std::fs::create_dir(d.join("build")).unwrap();
            std::fs::write(d.join("build/x"), "x").unwrap();
            let (mut src, mut ino) = watched(d);
            std::fs::rename(d.join("build"), d.join("old")).unwrap();
            std::fs::create_dir(d.join("build")).unwrap();
            settle(&mut src, &mut ino);
            std::fs::write(d.join("build/y"), "y").unwrap();
            std::fs::write(d.join("old/z"), "z").unwrap();
            let mut got = settle(&mut src, &mut ino);
            got.sort();
            assert_eq!(got, ["build/y", "old/z"]);
        }

        #[test]
        fn a_path_out_of_the_share_is_refused() {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            a.on_msg(Msg::Gone {
                path: "../x".into(),
            });
            a.on_msg(Msg::Entry(file("/etc/x", b"")));
            assert_eq!(replies(&mut a).len(), 2);
        }
    }
}

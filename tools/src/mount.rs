//! `sandbox mount`: the FUSE client of a served mount, run by umpio beside an env. It mounts a
//! folder of the user's machine at a folder here and asks umpio's server there, over stdin and
//! stdout ([`shared::mount`]), for what the kernel asks of it.
//!
//! Every file shows as `--uid`/`--gid`'s and an owner change is taken as done. Inode numbers are
//! the server's own, so they stay as long as the file does. When the server tells what changes
//! on its side, the kernel keeps names (those that aren't there too), attributes, listings and
//! file contents for [`WATCHED_TTL`] and drops each as its change is told; otherwise it keeps
//! names and attributes for [`TTL`] and nothing else. A file opened only to be read is opened
//! on the server at its first read (gVisor opens each file it looks at, and reads few), and
//! before a name of it is removed or replaced here. Every request waits at most [`DEADLINE`]
//! for a stream and as long for its answer.
//!
//! The mount outlives any one stream, so a new watcher (umpio upgraded, rebuilt) takes it over
//! and nothing using the folder sees it go: the client is a process in a session of its own
//! (`--serve`), and each `sandbox mount` hands it its stdin and stdout, the latest in place of
//! the one before. A file open on an ended stream is opened again on the new one.

use std::path::Path;

use anyhow::Result;

/// Mount the folder the server on stdin and stdout serves at `mountpoint`, or hand the
/// stream to the client mounted there already, until the stream ends. With `serve`, be that
/// client.
#[cfg(target_os = "linux")]
pub fn run(mountpoint: &Path, uid: u32, gid: u32, read_only: bool, serve: bool) -> Result<()> {
    if serve {
        linux::serve(mountpoint, uid, gid, read_only)
    } else {
        linux::run(mountpoint, uid, gid, read_only)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run(_mountpoint: &Path, _uid: u32, _gid: u32, _read_only: bool, _serve: bool) -> Result<()> {
    anyhow::bail!("a served mount is Linux's only")
}

/// `sandbox mounts`: the name of each mount right under `dir`, a line each.
#[cfg(target_os = "linux")]
pub fn list(dir: &Path) -> Result<()> {
    for name in linux::mounted(dir)? {
        println!("{name}");
    }
    Ok(())
}

/// `sandbox unmount`: detach every mount under `dir`, or under `dir/<name>` for each of
/// `names`, deepest first; each named folder left empty goes too.
#[cfg(target_os = "linux")]
pub fn unmount(dir: &Path, names: &[String]) -> Result<()> {
    linux::unmount(dir, names)
}

/// `sandbox prune`: remove what is right under `dir` but the names in `keep`.
#[cfg(target_os = "linux")]
pub fn prune(dir: &Path, keep: &[String]) -> Result<()> {
    linux::prune(dir, keep)
}

#[cfg(not(target_os = "linux"))]
pub fn prune(_dir: &Path, _keep: &[String]) -> Result<()> {
    anyhow::bail!("mounts are Linux's only")
}

#[cfg(not(target_os = "linux"))]
pub fn list(_dir: &Path) -> Result<()> {
    anyhow::bail!("mounts are Linux's only")
}

#[cfg(not(target_os = "linux"))]
pub fn unmount(_dir: &Path, _names: &[String]) -> Result<()> {
    anyhow::bail!("mounts are Linux's only")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CString, OsStr};
    use std::io::{BufReader, Read as _};
    use std::net::Shutdown;
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    use std::path::Path;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use anyhow::{Context, Result, bail};
    use fuser::{
        Config, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
        InitFlags, KernelConfig, MountOption, Notifier, OpenAccMode, OpenFlags, RenameFlags,
        ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty,
        ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SessionACL, TimeOrNow, WriteFlags,
    };
    use shared::mount::{self, Access, Attr, Entry, Kind, Op, Reply, SetTime, Time};

    type Errno = fuser::Errno;

    /// How long the kernel keeps what it was told of a name or a file when nothing tells of
    /// changes: an edit on the user's machine shows within it.
    const TTL: Duration = Duration::from_secs(1);

    /// How long the kernel keeps what it was told when the server tells of changes: what shows
    /// a change the server missed telling.
    const WATCHED_TTL: Duration = Duration::from_secs(60);

    /// The most names kept as not there: past it, one isn't kept.
    const NEGATIVES_MAX: usize = 1 << 16;

    /// How long an answer is given again here when the kernel asks again ([`Recent`]).
    const RECENT_FOR: Duration = Duration::from_secs(1);

    /// The most answers [`Recent`] keeps.
    const RECENT_MAX: usize = 4096;

    /// How long a folder's listing answers lookups in it ([`Recent::listed`]), and how close
    /// two missed names in a folder must come for the second to list it.
    const LISTED_FOR: Duration = Duration::from_secs(5);

    /// The most entries a folder is listed with to answer lookups: past it, each goes to the
    /// server.
    const LISTED_ENTRIES: usize = 8 * mount::PAGE_MAX;

    /// The most entries [`Recent`] keeps of listings.
    const LISTED_MAX: usize = 1 << 17;

    /// How long a request waits for a stream to the server, and then for its answer, before
    /// the env gets an error.
    const DEADLINE: Duration = Duration::from_secs(30);

    /// Threads taking the kernel's requests, each waiting on at most one answer.
    const THREADS: usize = 16;

    // Each thread waits on one answer, and `opendir` reads its listing on one of them.
    const _: () = assert!(THREADS < mount::IN_FLIGHT_MAX);

    /// What the client says on stdout once it has mounted, before it closes it.
    const READY: &str = "ready";

    /// Whether a mount of type `kind` from `source`, as mountinfo names them, is one of this
    /// client's: the kernel types a mount fuser makes `fuse`, its source the name it was
    /// given (`fuse.<name>` comes only through fusermount).
    fn ours(kind: &str, source: &str) -> bool {
        let name = shared::identity::NAME;
        kind.strip_prefix("fuse.") == Some(name) || (kind == "fuse" && source == name)
    }

    /// The abstract socket the client of `mountpoint` takes streams on: it needs no folder,
    /// and goes with the client.
    fn socket(mountpoint: &Path) -> Result<SocketAddr> {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(mountpoint.as_os_str().as_bytes());
        let name = format!(
            "{}-mount-{}",
            shared::identity::NAME,
            hex::encode(&digest[..16])
        );
        SocketAddr::from_abstract_name(name).context("can't name the mount's socket")
    }

    pub fn run(mountpoint: &Path, uid: u32, gid: u32, read_only: bool) -> Result<()> {
        let at = socket(mountpoint)?;
        let conn = match UnixStream::connect_addr(&at) {
            Ok(c) => c,
            Err(_) => {
                start(mountpoint, uid, gid, read_only)?;
                UnixStream::connect_addr(&at).context("the mount's client took no stream")?
            }
        };
        eprintln!("{}", mount::MOUNTED);
        relay(&conn)
    }

    /// Start the client of `mountpoint` in a session of its own, so it outlives this stream,
    /// and wait until it has mounted.
    fn start(mountpoint: &Path, uid: u32, gid: u32, read_only: bool) -> Result<()> {
        use std::os::unix::process::CommandExt as _;
        let mut c = std::process::Command::new(std::env::current_exe()?);
        c.arg("mount")
            .arg(mountpoint)
            .args([
                "--uid",
                &uid.to_string(),
                "--gid",
                &gid.to_string(),
                "--serve",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if read_only {
            c.arg("--read-only");
        }
        // SAFETY: only setsid, between fork and exec.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = c.spawn().context("can't start the mount's client")?;
        let mut said = String::new();
        if let Some(mut out) = child.stdout.take() {
            // Until it closes its stdout, once it has mounted, or ends.
            let _ = out.read_to_string(&mut said);
        }
        match said.trim() {
            READY => Ok(()),
            "" => bail!("the mount's client ended ({})", child.wait()?),
            why => {
                let _ = child.wait();
                bail!("{why}")
            }
        }
    }

    /// Join stdin and stdout to `conn` until the client ends this stream: once the server's
    /// side ends, or the client takes another.
    fn relay(conn: &UnixStream) -> Result<()> {
        let up = conn.try_clone()?;
        let stdin = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
        std::thread::spawn(move || {
            let _ = pump(stdin, &up);
            let _ = up.shutdown(Shutdown::Write);
        });
        let stdout = std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
        let _ = pump(conn, stdout);
        Ok(())
    }

    /// `from` into `to` until `from` ends, by reads and writes. Not `std::io::copy`: it
    /// splices, and a splice from the stream's socket in a `podman exec`'s first second
    /// gave 0, which it takes for the end, while the client still held the other end.
    fn pump(mut from: impl std::io::Read, mut to: impl std::io::Write) -> std::io::Result<()> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            to.write_all(&buf[..n])?;
        }
    }

    /// `sandbox mount --serve`: mount, say so on stdout and close it, then take each stream
    /// to the server that `run` hands over, until the folder is unmounted.
    pub fn serve(mountpoint: &Path, uid: u32, gid: u32, read_only: bool) -> Result<()> {
        let session = match mount_at(mountpoint, uid, gid, read_only) {
            Ok(s) => s,
            Err(e) => {
                println!("{e:#}");
                return Err(e);
            }
        };
        println!("{READY}");
        // The process that started this one reads until stdout closes.
        if let Ok(null) = std::fs::File::open("/dev/null") {
            // SAFETY: two open descriptors.
            unsafe { libc::dup2(null.as_raw_fd(), 1) };
        }
        match session {
            Some(s) => s.run().context("the mount ended"),
            // Another client took the mount point's socket first: that one serves it.
            None => Ok(()),
        }
    }

    /// The mount at `mountpoint`, with its socket taking streams; none when another client
    /// holds that socket.
    fn mount_at(
        mountpoint: &Path,
        uid: u32,
        gid: u32,
        read_only: bool,
    ) -> Result<Option<fuser::Session<Fs>>> {
        let listener = match UnixListener::bind_addr(&socket(mountpoint)?) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => return Ok(None),
            Err(e) => return Err(e).context("can't take streams for the mount"),
        };
        // What an ended client left there answers nothing: this one takes its place. Only a
        // mount of this client's kind: the folder may be a volume's own mount point.
        for _ in 0..8 {
            if !ours_at(mountpoint) || !detach(mountpoint) {
                break;
            }
        }
        let at = mount_point(mountpoint)?;
        let (notices, told) = mpsc::channel();
        let rpc = Arc::new(Rpc::new(notices));
        let nodes = Arc::new(Mutex::new(Nodes::default()));
        let fs = Fs {
            rpc: rpc.clone(),
            uid,
            gid,
            nodes: nodes.clone(),
            dirs: Mutex::new(HashMap::new()),
            next_dir: AtomicU64::new(1),
            files: Mutex::new(Files::default()),
            recent: Mutex::new(Recent::default()),
        };
        let fuse = mount_fuse(&at, read_only)
            .with_context(|| format!("can't mount at {}", mountpoint.display()))?;
        let mut config = Config::default();
        // What the kernel was told, which fuser reads to offer the kernel's capabilities.
        config.mount_options = vec![MountOption::DefaultPermissions];
        config.n_threads = Some(THREADS);
        config.clone_fd = true;
        let session = fuser::Session::from_fd(fs, fuse, SessionACL::All, config)
            .with_context(|| format!("can't serve the mount at {}", mountpoint.display()))?;
        let notifier = session.notifier();
        // Its own thread: an invalidation may wait on a request a stream's reader completes.
        std::thread::spawn(move || drop_changed(&nodes, &notifier, &told));
        std::thread::spawn(move || take_streams(&rpc, &listener));
        Ok(Some(session))
    }

    /// The folder at `path`, made if missing, reached from `/` without following a link: the
    /// env owns the folder a share's mount point is made in, and may have put a link there.
    fn mount_point(path: &Path) -> Result<OwnedFd> {
        use std::path::Component;
        let mut names = Vec::new();
        for (i, c) in path.components().enumerate() {
            match c {
                Component::RootDir if i == 0 => {}
                Component::Normal(n) => names.push(n),
                _ => bail!("{} is not a plain absolute path", path.display()),
            }
        }
        let Some((last, above)) = names.split_last() else {
            bail!("can't mount over /");
        };
        // SAFETY: a C string; the result checked below.
        let root = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root < 0 {
            return Err(std::io::Error::last_os_error()).context("can't open /");
        }
        // SAFETY: a new, valid fd.
        let mut dir = unsafe { OwnedFd::from_raw_fd(root) };
        for name in above {
            dir = folder_at(&dir, name, path)?;
        }
        let c = CString::new(last.as_bytes())?;
        // SAFETY: a valid fd and C string.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(e).with_context(|| format!("can't make {}", path.display()));
            }
        }
        folder_at(&dir, last, path)
    }

    /// Folder `name` in `dir`, opened only if it is a folder and still the one checked: never
    /// a link, which gVisor opens despite `O_NOFOLLOW` with `O_DIRECTORY`.
    fn folder_at(dir: &OwnedFd, name: &OsStr, path: &Path) -> Result<OwnedFd> {
        let c = CString::new(name.as_bytes())?;
        let stat = |fd: libc::c_int, name: &std::ffi::CStr, flags: libc::c_int| {
            // SAFETY: a zeroed stat the call fills.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: a valid fd and C string.
            let r = unsafe { libc::fstatat(fd, name.as_ptr(), &mut st, flags) };
            if r == 0 {
                Ok(st)
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
        let before = stat(dir.as_raw_fd(), &c, libc::AT_SYMLINK_NOFOLLOW)
            .with_context(|| format!("can't reach {}", path.display()))?;
        if before.st_mode & libc::S_IFMT != libc::S_IFDIR {
            bail!("{} is a link or a file, not a folder", path.display());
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
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("can't open {}", path.display()));
        }
        // SAFETY: a new, valid fd.
        let opened = unsafe { OwnedFd::from_raw_fd(fd) };
        let now = stat(opened.as_raw_fd(), c"", libc::AT_EMPTY_PATH)?;
        if (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino) {
            bail!("{} changed while it was opened", path.display());
        }
        Ok(opened)
    }

    /// Mount a FUSE file system on the folder `at` is open on, as fuser would (typed `fuse`,
    /// its source the client's name, which `ours` reads), and the descriptor that serves it.
    fn mount_fuse(at: &OwnedFd, read_only: bool) -> Result<OwnedFd> {
        // SAFETY: a zeroed stat the call fills.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid fd.
        if unsafe { libc::fstat(at.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let fuse = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .context("can't open /dev/fuse")?;
        // SAFETY: takes nothing, can't fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let data = CString::new(format!(
            "fd={},rootmode={:o},user_id={uid},group_id={gid},default_permissions,allow_other",
            fuse.as_raw_fd(),
            st.st_mode,
        ))?;
        let mut flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOATIME;
        if read_only {
            flags |= libc::MS_RDONLY;
        }
        // The kernel takes the descriptor's link to the folder it was opened on.
        let target = CString::new(format!("/proc/self/fd/{}", at.as_raw_fd()))?;
        let source = CString::new(shared::identity::NAME)?;
        // SAFETY: valid C strings.
        let r = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                c"fuse".as_ptr(),
                flags,
                data.as_ptr().cast(),
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(fuse.into())
    }

    /// Each stream `run` hands over from a process of this client's own user, in place of
    /// the one before.
    fn take_streams(rpc: &Arc<Rpc>, listener: &UnixListener) {
        // SAFETY: takes nothing, can't fail.
        let me = unsafe { libc::geteuid() };
        for conn in listener.incoming().flatten() {
            if peer_uid(&conn) == Some(me) {
                let rpc = rpc.clone();
                std::thread::spawn(move || rpc.link(conn));
            }
        }
    }

    /// The user of the process at the other end of `conn`.
    fn peer_uid(conn: &UnixStream) -> Option<u32> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` is a ucred and `len` its size.
        let r = unsafe {
            libc::getsockopt(
                conn.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        (r == 0).then_some(cred.uid)
    }

    /// What the server tells changed, dropped from what the kernel keeps.
    fn drop_changed(nodes: &Mutex<Nodes>, notifier: &Notifier, told: &mpsc::Receiver<Reply>) {
        for notice in told {
            let drops = {
                let mut nodes = lock(nodes);
                match notice {
                    Reply::Changed { paths } => {
                        paths.iter().flat_map(|p| nodes.changed(p)).collect()
                    }
                    Reply::LostTrack => nodes.lost_track(),
                    _ => Vec::new(),
                }
            };
            for d in drops {
                // What the kernel no longer keeps needs no dropping.
                let _ = match d {
                    Stale::Entry { parent, name, dir } => notifier
                        .expire_entry(INodeNo(parent), OsStr::new(&name))
                        .or_else(|e| match e.raw_os_error() {
                            // Without expiring, a folder's name is left to its TTL: dropping
                            // it would leave a shell inside it in a deleted folder.
                            Some(libc::ENOTSUP) if !dir => {
                                notifier.inval_entry(INodeNo(parent), OsStr::new(&name))
                            }
                            _ => Err(e),
                        }),
                    Stale::Inode(id) => notifier.inval_inode(INodeNo(id), 0, 0),
                };
            }
        }
    }

    // ----- the streams -----

    type Answer = (Reply, Vec<u8>);

    /// A stream to the server, numbered in the order it came.
    struct Link {
        id: u64,
        out: UnixStream,
    }

    struct Waiting {
        link: u64,
        tx: mpsc::SyncSender<Answer>,
    }

    /// A handle the server on stream `link` gave: no other stream's server knows it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Handle {
        link: u64,
        h: u64,
    }

    /// Why a request has no answer.
    #[derive(Debug)]
    enum Fail {
        Errno(Errno),
        /// Not sent: the stream its handle is of has ended.
        Moved,
        /// Sent, and its stream ended before the answer came.
        Lost,
    }

    impl From<Errno> for Fail {
        fn from(e: Errno) -> Fail {
            Fail::Errno(e)
        }
    }

    impl From<Fail> for Errno {
        fn from(f: Fail) -> Errno {
            match f {
                Fail::Errno(e) => e,
                Fail::Moved | Fail::Lost => Errno::EIO,
            }
        }
    }

    /// Whether `op` may go again once the stream it went on ended before its answer: it
    /// changes nothing that answer would tell of.
    fn repeatable(op: &Op) -> bool {
        matches!(
            op,
            Op::Stat { .. }
                | Op::FStat { .. }
                | Op::Readlink { .. }
                | Op::StatFs
                | Op::OpenDir { .. }
                | Op::ReadDir { .. }
                | Op::Read { .. }
                | Op::Open {
                    access: Access::Read,
                    truncate: false,
                    ..
                }
        )
    }

    struct Rpc {
        /// The stream requests go on, the latest handed over.
        link: Mutex<Option<Link>>,
        /// Told when a stream is taken.
        linked: Condvar,
        waiting: Mutex<HashMap<u64, Waiting>>,
        next: AtomicU64,
        links: AtomicU64,
        /// The latest stream's server tells what changes on its side.
        watched: AtomicBool,
        notices: mpsc::Sender<Reply>,
        /// Counts what may have changed the folder: each request that may, as it goes and as
        /// it is answered, each notice and each new stream ([`Recent`]).
        era: AtomicU64,
    }

    impl Rpc {
        fn new(notices: mpsc::Sender<Reply>) -> Rpc {
            Rpc {
                link: Mutex::new(None),
                linked: Condvar::new(),
                waiting: Mutex::new(HashMap::new()),
                next: AtomicU64::new(0),
                links: AtomicU64::new(0),
                watched: AtomicBool::new(false),
                notices,
                era: AtomicU64::new(0),
            }
        }

        fn era(&self) -> u64 {
            self.era.load(Ordering::SeqCst)
        }

        fn changed(&self) {
            self.era.fetch_add(1, Ordering::SeqCst);
        }

        fn watched(&self) -> bool {
            self.watched.load(Ordering::SeqCst)
        }

        /// Whether stream `link` is the one requests go on.
        fn current(&self, link: u64) -> bool {
            lock(&self.link).as_ref().is_some_and(|l| l.id == link)
        }

        /// `op`'s answer, a failure as its errno.
        fn call(&self, op: Op, data: &[u8]) -> Result<Answer, Errno> {
            self.call_link(op, data).map(|(a, _)| a)
        }

        /// [`Rpc::call`], and the stream that answered.
        fn call_link(&self, op: Op, data: &[u8]) -> Result<(Answer, u64), Errno> {
            let again = repeatable(&op).then(|| op.clone());
            match (self.send(None, op, data), again) {
                (Err(Fail::Lost), Some(op)) => self.send(None, op, data),
                (r, _) => r,
            }
            .map_err(Errno::from)
        }

        /// `op` on `h`'s stream: [`Fail::Moved`] once that has ended.
        fn call_on(&self, h: Handle, op: Op, data: &[u8]) -> Result<Answer, Fail> {
            self.send(Some(h.link), op, data).map(|(a, _)| a)
        }

        /// Send `op` on the stream requests go on (only if that is `on`), waiting for one if
        /// there is none, and wait for its answer.
        fn send(&self, on: Option<u64>, op: Op, data: &[u8]) -> Result<(Answer, u64), Fail> {
            let changes = op.changes();
            if changes {
                self.changed();
            }
            let answer = self.send_now(on, op, data);
            if changes {
                self.changed();
            }
            answer
        }

        fn send_now(&self, on: Option<u64>, op: Op, data: &[u8]) -> Result<(Answer, u64), Fail> {
            // From 1: id 0 is a notice's.
            let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
            let (tx, rx) = mpsc::sync_channel(1);
            let link = {
                let deadline = Instant::now() + DEADLINE;
                let mut held = lock(&self.link);
                while held.is_none() && on.is_none() {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(Fail::Errno(Errno::ENOTCONN));
                    }
                    held = self
                        .linked
                        .wait_timeout(held, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                let Some(l) = held.as_mut().filter(|l| on.is_none_or(|o| o == l.id)) else {
                    return Err(Fail::Moved);
                };
                lock(&self.waiting).insert(id, Waiting { link: l.id, tx });
                if mount::write_frame(&mut l.out, &mount::Request { id, op }, data).is_err() {
                    lock(&self.waiting).remove(&id);
                    // A stream that takes nothing ends, as its reader then sees.
                    let _ = l.out.shutdown(Shutdown::Both);
                    return Err(Fail::Lost);
                }
                l.id
            };
            match rx.recv_timeout(DEADLINE) {
                Ok((Reply::Failed { e }, _)) => Err(Fail::Errno(errno(e))),
                Ok(answer) => Ok((answer, link)),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    lock(&self.waiting).remove(&id);
                    Err(Fail::Errno(Errno::ETIMEDOUT))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(Fail::Lost),
            }
        }

        /// Take `conn` as the stream requests go on, once its server answered hello, in place
        /// of the one before (unless a later one was taken meanwhile). What the kernel keeps
        /// is dropped: changes between the two went untold.
        fn link(self: Arc<Self>, conn: UnixStream) {
            let id = self.links.fetch_add(1, Ordering::SeqCst) + 1;
            let Ok(reader) = conn.try_clone() else {
                return;
            };
            if conn.set_write_timeout(Some(DEADLINE)).is_err() {
                return;
            }
            {
                let rpc = self.clone();
                std::thread::spawn(move || rpc.read(id, reader));
            }
            let mut out = conn;
            let hello = self.next.fetch_add(1, Ordering::SeqCst) + 1;
            let (tx, rx) = mpsc::sync_channel(1);
            lock(&self.waiting).insert(hello, Waiting { link: id, tx });
            let request = mount::Request {
                id: hello,
                op: Op::Hello { v: mount::VERSION },
            };
            let answer = match mount::write_frame(&mut out, &request, &[]) {
                Ok(()) => rx.recv_timeout(DEADLINE).ok(),
                Err(_) => None,
            };
            let watching = match answer {
                Some((Reply::Hello { v, watching }, _)) if v >= 1 => watching,
                _ => {
                    lock(&self.waiting).remove(&hello);
                    let _ = out.shutdown(Shutdown::Both);
                    return;
                }
            };
            {
                let mut held = lock(&self.link);
                if held.as_ref().is_some_and(|l| l.id > id) {
                    let _ = out.shutdown(Shutdown::Both);
                    return;
                }
                self.watched.store(watching, Ordering::SeqCst);
                if let Some(before) = held.replace(Link { id, out }) {
                    let _ = before.out.shutdown(Shutdown::Both);
                }
            }
            self.linked.notify_all();
            self.changed();
            let _ = self.notices.send(Reply::LostTrack);
        }

        /// Hand each answer on stream `link` to the request waiting for it, and each notice
        /// on; at its end, fail what still waits on it.
        fn read(&self, link: u64, from: UnixStream) {
            let mut from = BufReader::with_capacity(1 << 16, from);
            let mut buf = Vec::new();
            while let Ok(Some(frame)) = mount::read_frame(&mut from, &mut buf) {
                let Ok(resp) = frame.response() else { break };
                if resp.id == mount::NOTICE {
                    self.changed();
                    let _ = self.notices.send(resp.reply);
                    continue;
                }
                let mut waiting = lock(&self.waiting);
                if waiting.get(&resp.id).is_some_and(|w| w.link == link)
                    && let Some(w) = waiting.remove(&resp.id)
                {
                    let _ = w.tx.try_send((resp.reply, frame.data.to_vec()));
                }
            }
            // The process that handed it over ends with it.
            let _ = from.get_ref().shutdown(Shutdown::Both);
            {
                let mut held = lock(&self.link);
                if held.as_ref().is_some_and(|l| l.id == link) {
                    held.take();
                }
            }
            lock(&self.waiting).retain(|_, w| w.link != link);
        }
    }

    /// Whether the top mount at `at` is one of this client's.
    fn ours_at(at: &Path) -> bool {
        mounts().is_ok_and(|m| {
            m.iter()
                .rev()
                .find(|(p, _)| p == at)
                .is_some_and(|(_, o)| *o)
        })
    }

    /// Detach what is mounted at `at`, if anything is.
    fn detach(at: &Path) -> bool {
        let Ok(c) = CString::new(at.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: a valid C string.
        unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) == 0 }
    }

    /// Where each mount this process sees is and whether it is this client's, in the order
    /// `/proc/self/mountinfo` lists them (one mounted over another after it).
    fn mounts() -> Result<Vec<(std::path::PathBuf, bool)>> {
        let text = std::fs::read_to_string("/proc/self/mountinfo")
            .context("can't read /proc/self/mountinfo")?;
        Ok(text.lines().filter_map(mount_line).collect())
    }

    /// A mountinfo line's mount point, and whether the mount is this client's: its type and
    /// source follow the `-` that ends the optional fields.
    fn mount_line(line: &str) -> Option<(std::path::PathBuf, bool)> {
        let fields: Vec<&str> = line.split(' ').collect();
        let at = fields.get(4)?;
        let mut after = fields.iter().skip(6).skip_while(|f| **f != "-").skip(1);
        let (kind, source) = (after.next()?, after.next()?);
        Some((
            std::path::PathBuf::from(unescape(at)),
            ours(&unescape(kind), &unescape(source)),
        ))
    }

    /// Where each of this client's mounts is.
    fn mount_points() -> Result<Vec<std::path::PathBuf>> {
        Ok(mounts()?
            .into_iter()
            .filter(|(_, o)| *o)
            .map(|(p, _)| p)
            .collect())
    }

    /// A mountinfo field as the path it names: a space, tab, newline or backslash in it is
    /// written in octal.
    fn unescape(field: &str) -> String {
        let b = field.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let code = b.get(i + 1..i + 4).and_then(|d| {
                let d = std::str::from_utf8(d).ok()?;
                u8::from_str_radix(d, 8).ok()
            });
            match code {
                Some(c) if b[i] == b'\\' => {
                    out.push(c);
                    i += 4;
                }
                _ => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Each name right under `dir` but those in `keep` goes by a name of its own first: a
    /// mount point can't be renamed, so one mounted meanwhile stays, and one mounted later is
    /// made on a new folder. What was renamed is removed without following a link.
    pub fn prune(dir: &Path, keep: &[String]) -> Result<()> {
        let at =
            std::fs::File::open(dir).with_context(|| format!("can't open {}", dir.display()))?;
        let names: Vec<std::ffi::OsString> = std::fs::read_dir(dir)?
            .filter_map(|e| Some(e.ok()?.file_name()))
            .filter(|n| !keep.iter().any(|k| OsStr::new(k) == n))
            .collect();
        for (n, name) in names.iter().enumerate() {
            let gone = format!(".pruned-{}-{n}", std::process::id());
            let (from, to) = (CString::new(name.as_bytes())?, CString::new(gone.as_str())?);
            let (fd, from, to) = (at.as_raw_fd(), from.as_ptr(), to.as_ptr());
            // SAFETY: an open folder and C strings.
            if unsafe { libc::renameat(fd, from, fd, to) } != 0 {
                continue;
            }
            let path = dir.join(&gone);
            let _ = match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => std::fs::remove_dir_all(&path),
                _ => std::fs::remove_file(&path),
            };
        }
        Ok(())
    }

    pub fn mounted(dir: &Path) -> Result<std::collections::BTreeSet<String>> {
        Ok(mount_points()?
            .iter()
            .filter(|m| m.parent() == Some(dir))
            .filter_map(|m| m.file_name()?.to_str().map(str::to_string))
            .collect())
    }

    pub fn unmount(dir: &Path, names: &[String]) -> Result<()> {
        if let Some(bad) = names.iter().find(|n| !mount::name_ok(n)) {
            bail!("`{bad}` is not a name of a folder under {}", dir.display());
        }
        let mut under: Vec<_> = mount_points()?
            .into_iter()
            .filter(|m| m.starts_with(dir) && m != dir)
            .filter(|m| names.is_empty() || names.iter().any(|n| m.starts_with(dir.join(n))))
            .collect();
        under.sort_by_key(|m| std::cmp::Reverse(m.components().count()));
        under.dedup();
        // A client ending closes its mount for every process holding a file there.
        for pid in clients(dir, names) {
            // SAFETY: a signal to a process of this container.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        let mut failed = Vec::new();
        for m in &under {
            if !detach(m) {
                let e = std::io::Error::last_os_error();
                // Gone already, as a mount under another one goes with it.
                if !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                    failed.push(format!("{}: {e}", m.display()));
                }
            }
        }
        for n in names {
            let _ = std::fs::remove_dir(dir.join(n));
        }
        if !failed.is_empty() {
            bail!("can't unmount {}", failed.join(", "));
        }
        Ok(())
    }

    /// The clients serving a mount under `dir`, or under its `names`.
    fn clients(dir: &Path, names: &[String]) -> Vec<libc::pid_t> {
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        procs
            .flatten()
            .filter_map(|p| {
                let pid: libc::pid_t = p.file_name().to_str()?.parse().ok()?;
                let cmdline = std::fs::read(p.path().join("cmdline")).ok()?;
                let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
                let at = Path::new(OsStr::from_bytes(args.get(2)?));
                let serves = args.get(1) == Some(&&b"mount"[..])
                    && at.parent() == Some(dir)
                    && (names.is_empty() || names.iter().any(|n| at == dir.join(n)));
                (serves && pid != std::process::id() as libc::pid_t).then_some(pid)
            })
            .collect()
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn errno(e: mount::Errno) -> Errno {
        use mount::Errno as E;
        Errno::from_i32(match e {
            E::Perm => libc::EPERM,
            E::NoEnt => libc::ENOENT,
            E::Io => libc::EIO,
            E::BadF => libc::EBADF,
            E::Access => libc::EACCES,
            E::Busy => libc::EBUSY,
            E::Exist => libc::EEXIST,
            E::XDev => libc::EXDEV,
            E::NotDir => libc::ENOTDIR,
            E::IsDir => libc::EISDIR,
            E::Inval => libc::EINVAL,
            E::MFile => libc::EMFILE,
            E::TxtBsy => libc::ETXTBSY,
            E::FBig => libc::EFBIG,
            E::NoSpc => libc::ENOSPC,
            E::RoFs => libc::EROFS,
            E::MLink => libc::EMLINK,
            E::NameTooLong => libc::ENAMETOOLONG,
            E::NotEmpty => libc::ENOTEMPTY,
            E::Loop => libc::ELOOP,
            E::NotSup => libc::ENOTSUP,
            E::NxIo => libc::ENXIO,
            E::Overflow => libc::EOVERFLOW,
            E::DQuot => libc::EDQUOT,
            E::Again => libc::EAGAIN,
            E::Stale => libc::ESTALE,
            E::TimedOut => libc::ETIMEDOUT,
        })
    }

    // ----- names -----

    /// What the kernel holds of each inode: where it was last seen, and how many lookups it
    /// hasn't forgotten; and the names it was told aren't there, by folder.
    #[derive(Default)]
    struct Nodes {
        at: HashMap<u64, Node>,
        by_name: HashMap<(u64, String), u64>,
        negatives: HashMap<u64, HashSet<String>>,
        negative_count: usize,
    }

    struct Node {
        parent: u64,
        name: String,
        dir: bool,
        lookups: u64,
        /// No name leads to it any more (removed, or moved over).
        detached: bool,
        /// This side's handles of it the env has open: what a detached node still answers by.
        open: Vec<u64>,
    }

    const ROOT: u64 = 1;

    /// Something the kernel keeps, to be dropped.
    #[derive(Debug, PartialEq, Eq)]
    enum Stale {
        /// A name in a folder, there or not.
        Entry {
            parent: u64,
            name: String,
            dir: bool,
        },
        /// A node's attributes, and its contents or listing.
        Inode(u64),
    }

    /// The node id of what the server calls inode `ino`: its own number, which only the
    /// served folder's id could clash with.
    fn node_id(ino: u64) -> u64 {
        if ino == ROOT { u64::MAX } else { ino }
    }

    impl Nodes {
        fn path(&self, id: u64) -> Result<String, Errno> {
            let mut names = Vec::new();
            let mut at = id;
            while at != ROOT {
                let node = self.at.get(&at).ok_or(Errno::ESTALE)?;
                if node.detached || names.len() > mount::PATH_MAX / 2 {
                    return Err(Errno::ENOENT);
                }
                names.push(node.name.as_str());
                at = node.parent;
            }
            names.reverse();
            Ok(names.join("/"))
        }

        /// The kernel now holds one more lookup of `attr`'s inode, found as `name` in `parent`.
        fn remember(&mut self, parent: u64, name: &str, attr: &Attr) -> u64 {
            let id = node_id(attr.ino);
            self.there(parent, name);
            let dir = attr.kind == Kind::Dir;
            let key = (parent, name.to_string());
            if let Some(old) = self.by_name.insert(key.clone(), id)
                && old != id
                && let Some(n) = self.at.get_mut(&old)
            {
                n.detached = true;
            }
            match self.at.get_mut(&id) {
                Some(node) => {
                    let was = (node.parent, std::mem::take(&mut node.name));
                    if was != key && self.by_name.get(&was) == Some(&id) {
                        self.by_name.remove(&was);
                    }
                    node.parent = parent;
                    node.name = key.1;
                    node.dir = dir;
                    node.lookups += 1;
                    node.detached = false;
                }
                None => {
                    self.at.insert(
                        id,
                        Node {
                            parent,
                            name: key.1,
                            dir,
                            lookups: 1,
                            detached: false,
                            open: Vec::new(),
                        },
                    );
                }
            }
            id
        }

        fn forget(&mut self, id: u64, n: u64) {
            let Some(node) = self.at.get_mut(&id) else {
                return;
            };
            node.lookups = node.lookups.saturating_sub(n);
            if node.lookups == 0 {
                let key = (node.parent, std::mem::take(&mut node.name));
                self.at.remove(&id);
                if self.by_name.get(&key) == Some(&id) {
                    self.by_name.remove(&key);
                }
                // A folder forgotten holds no name the kernel keeps.
                if let Some(names) = self.negatives.remove(&id) {
                    self.negative_count -= names.len();
                }
            }
        }

        /// The kernel is told `name` isn't in `parent`, and keeps that if this returns true.
        fn not_there(&mut self, parent: u64, name: &str) -> bool {
            if self.negative_count >= NEGATIVES_MAX {
                return false;
            }
            if self
                .negatives
                .entry(parent)
                .or_default()
                .insert(name.to_string())
            {
                self.negative_count += 1;
            }
            true
        }

        fn there(&mut self, parent: u64, name: &str) {
            if let Some(names) = self.negatives.get_mut(&parent)
                && names.remove(name)
            {
                self.negative_count -= 1;
                if names.is_empty() {
                    self.negatives.remove(&parent);
                }
            }
        }

        /// What the kernel keeps that `path` changing changes: the name, its folder's
        /// listing, and what the name led to.
        fn changed(&mut self, path: &str) -> Vec<Stale> {
            if path.is_empty() {
                return vec![Stale::Inode(ROOT)];
            }
            let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
            let mut parent = ROOT;
            for part in folder.split('/').filter(|p| !p.is_empty()) {
                match self.by_name.get(&(parent, part.to_string())) {
                    Some(id) => parent = *id,
                    // The kernel keeps nothing under a folder it doesn't hold.
                    None => return Vec::new(),
                }
            }
            self.there(parent, name);
            let node = self.by_name.get(&(parent, name.to_string())).copied();
            let dir = node.and_then(|id| self.at.get(&id)).is_some_and(|n| n.dir);
            let mut drops = vec![
                Stale::Entry {
                    parent,
                    name: name.to_string(),
                    dir,
                },
                Stale::Inode(parent),
            ];
            drops.extend(node.map(Stale::Inode));
            drops
        }

        /// Everything the kernel keeps.
        fn lost_track(&mut self) -> Vec<Stale> {
            let mut drops = vec![Stale::Inode(ROOT)];
            for (id, node) in &self.at {
                drops.push(Stale::Inode(*id));
                drops.push(Stale::Entry {
                    parent: node.parent,
                    name: node.name.clone(),
                    dir: node.dir,
                });
            }
            for (parent, names) in std::mem::take(&mut self.negatives) {
                drops.extend(names.into_iter().map(|name| Stale::Entry {
                    parent,
                    name,
                    dir: false,
                }));
            }
            self.negative_count = 0;
            drops
        }

        /// `name` in `parent` is gone.
        fn removed(&mut self, parent: u64, name: &str) {
            if let Some(id) = self.by_name.remove(&(parent, name.to_string()))
                && let Some(node) = self.at.get_mut(&id)
            {
                node.detached = true;
            }
        }

        fn opened(&mut self, id: u64, h: u64) {
            if let Some(node) = self.at.get_mut(&id) {
                node.open.push(h);
            }
        }

        fn closed(&mut self, id: u64, h: u64) {
            if let Some(node) = self.at.get_mut(&id) {
                node.open.retain(|x| *x != h);
            }
        }

        /// The handles of `id` the env has open.
        fn handles(&self, id: u64) -> Vec<u64> {
            self.at.get(&id).map(|n| n.open.clone()).unwrap_or_default()
        }

        fn moved(&mut self, from: (u64, &str), to: (u64, &str)) {
            self.removed(to.0, to.1);
            if let Some(id) = self.by_name.remove(&(from.0, from.1.to_string())) {
                if let Some(node) = self.at.get_mut(&id) {
                    node.parent = to.0;
                    node.name = to.1.to_string();
                }
                self.by_name.insert((to.0, to.1.to_string()), id);
            }
        }
    }

    /// What the server answered lately, given again when the kernel asks again: gVisor checks
    /// a file it just made and sets its owner, and Linux looks a name up again before it makes
    /// it exclusively. An answer holds for [`RECENT_FOR`], and only while nothing may have
    /// changed the folder since it was asked ([`Rpc::era`]).
    ///
    /// A folder is listed at the second name the kernel looks up in it that it no longer kept,
    /// and the listing answers the names in it: a `git status` checks every file before it
    /// lists a folder, once the kernel's [`WATCHED_TTL`] has run out as on its first run. A
    /// name the listing lacks goes to the server, which finds it in another case or form where
    /// the disk does.
    #[derive(Default)]
    struct Recent {
        attrs: HashMap<u64, (Attr, Instant, u64)>,
        missing: HashMap<(u64, String), (Instant, u64)>,
        /// By folder.
        listed: HashMap<u64, Listed>,
        listed_entries: usize,
        /// Folders a name was looked up in, by when.
        missed: HashMap<u64, (Instant, u64)>,
    }

    /// A folder's names as listed in an era: none when it has more than [`LISTED_ENTRIES`].
    struct Listed {
        names: Option<HashMap<String, Attr>>,
        at: Instant,
        era: u64,
    }

    impl Listed {
        fn holds(&self, era: u64) -> bool {
            self.era == era && self.at.elapsed() < LISTED_FOR
        }

        /// What it counts for in [`LISTED_MAX`]: its names, and itself.
        fn weight(&self) -> usize {
            self.names.as_ref().map_or(0, HashMap::len) + 1
        }
    }

    impl Recent {
        fn attr(&self, id: u64, era: u64) -> Option<Attr> {
            let (attr, at, e) = self.attrs.get(&id)?;
            (*e == era && at.elapsed() < RECENT_FOR).then_some(*attr)
        }

        fn missing(&self, parent: u64, name: &str, era: u64) -> bool {
            self.missing
                .get(&(parent, name.to_string()))
                .is_some_and(|(at, e)| *e == era && at.elapsed() < RECENT_FOR)
        }

        fn said_attr(&mut self, id: u64, attr: Attr, era: u64) {
            self.room(era);
            self.attrs.insert(id, (attr, Instant::now(), era));
        }

        fn said_missing(&mut self, parent: u64, name: &str, era: u64) {
            self.room(era);
            self.missing
                .insert((parent, name.to_string()), (Instant::now(), era));
        }

        /// Room for one more: when full, what no longer holds goes, and everything when that
        /// leaves it over three quarters full. Lookups answered from listings come by the
        /// thousand a second and all hold: a scan apiece would hold every lookup up.
        fn room(&mut self, era: u64) {
            let len = |r: &Self| r.attrs.len() + r.missing.len() + r.missed.len();
            if len(self) < RECENT_MAX {
                return;
            }
            self.attrs
                .retain(|_, (_, at, e)| *e == era && at.elapsed() < RECENT_FOR);
            self.missing
                .retain(|_, (at, e)| *e == era && at.elapsed() < RECENT_FOR);
            self.missed
                .retain(|_, (at, e)| *e == era && at.elapsed() < LISTED_FOR);
            if len(self) > RECENT_MAX / 4 * 3 {
                self.attrs.clear();
                self.missing.clear();
                self.missed.clear();
            }
        }

        /// What folder `parent`'s listing holds as `name`: `None` without a listing that holds.
        fn listed(&self, parent: u64, name: &str, era: u64) -> Option<Option<Attr>> {
            let l = self.listed.get(&parent).filter(|l| l.holds(era))?;
            Some(l.names.as_ref().and_then(|n| n.get(name).copied()))
        }

        /// Whether folder `parent` is to be listed now: a name was looked up in it before,
        /// and it has no listing that holds. Otherwise this lookup is kept as that name.
        fn list_now(&mut self, parent: u64, era: u64) -> bool {
            if self.listed.get(&parent).is_some_and(|l| l.holds(era)) {
                return false;
            }
            let again = self
                .missed
                .get(&parent)
                .is_some_and(|(at, e)| *e == era && at.elapsed() < LISTED_FOR);
            if !again {
                self.room(era);
                self.missed.insert(parent, (Instant::now(), era));
            }
            again
        }

        /// Keeps folder `parent`'s listing, making room as [`Recent::room`] does.
        fn said_listing(&mut self, parent: u64, entries: Option<Vec<Entry>>, era: u64) {
            let listed = Listed {
                names: entries.map(|es| es.into_iter().map(|e| (e.name, e.attr)).collect()),
                at: Instant::now(),
                era,
            };
            if let Some(gone) = self.listed.remove(&parent) {
                self.listed_entries -= gone.weight();
            }
            if self.listed_entries + listed.weight() > LISTED_MAX {
                self.listed.retain(|_, l| l.holds(era));
                self.listed_entries = self.listed.values().map(Listed::weight).sum();
                if self.listed_entries + listed.weight() > LISTED_MAX / 4 * 3 {
                    self.listed.clear();
                    self.listed_entries = 0;
                }
            }
            self.listed_entries += listed.weight();
            self.listed.insert(parent, listed);
            self.missed.remove(&parent);
        }
    }

    // ----- the file system -----

    struct Fs {
        rpc: Arc<Rpc>,
        uid: u32,
        gid: u32,
        nodes: Arc<Mutex<Nodes>>,
        /// Open folders by this side's handle, each with its listing as last read whole.
        dirs: Mutex<HashMap<u64, OpenDir>>,
        next_dir: AtomicU64,
        files: Mutex<Files>,
        recent: Mutex<Recent>,
    }

    struct OpenDir {
        id: u64,
        listing: Option<Arc<Listing>>,
    }

    /// Open files by this side's handle.
    #[derive(Default)]
    struct Files {
        next: u64,
        at: HashMap<u64, OpenFile>,
    }

    struct OpenFile {
        node: u64,
        /// The server's handle, once it has opened the file.
        server: Option<Handle>,
        /// How it was opened, to open it again on another stream.
        access: Access,
        append: bool,
    }

    struct Listing {
        id: u64,
        parent: u64,
        entries: Vec<Entry>,
    }

    impl Fs {
        /// How long the kernel keeps what it is told.
        fn ttl(&self) -> Duration {
            if self.rpc.watched() { WATCHED_TTL } else { TTL }
        }

        fn path(&self, id: INodeNo) -> Result<String, Errno> {
            lock(&self.nodes).path(id.0)
        }

        fn child(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
            let name = name_of(name)?;
            Ok(mount::join(&self.path(parent)?, name))
        }

        fn attr(&self, id: u64, a: &Attr) -> FileAttr {
            let (kind, perm) = match a.kind {
                Kind::File => (FileType::RegularFile, a.perm),
                Kind::Dir => (FileType::Directory, a.perm),
                Kind::Link => (FileType::Symlink, a.perm),
                Kind::Fifo => (FileType::NamedPipe, a.perm),
                Kind::Socket => (FileType::Socket, a.perm),
                // A device is listed as a file nobody may open.
                Kind::Other => (FileType::RegularFile, 0),
            };
            FileAttr {
                ino: INodeNo(id),
                size: a.size,
                blocks: a.blocks,
                atime: system_time(a.atime),
                mtime: system_time(a.mtime),
                ctime: system_time(a.ctime),
                crtime: system_time(a.mtime),
                kind,
                perm: u16::try_from(perm & 0o7777).unwrap_or(0),
                nlink: a.nlink,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            }
        }

        fn stat(&self, path: String) -> Result<Attr, Errno> {
            match self.rpc.call(Op::Stat { path }, &[])? {
                (Reply::Attr { attr }, _) => Ok(attr),
                _ => Err(Errno::EIO),
            }
        }

        /// Answer `reply` with what `name` in `parent` now is, as the kernel holds it, and
        /// that era's answer for its node when the era still holds ([`Fs::still`]).
        fn entry(
            &self,
            parent: INodeNo,
            name: &OsStr,
            attr: &Attr,
            era: Option<u64>,
            reply: ReplyEntry,
        ) {
            let Ok(text) = name_of(name) else {
                return reply.error(Errno::EINVAL);
            };
            let id = lock(&self.nodes).remember(parent.0, text, attr);
            if let Some(era) = era {
                lock(&self.recent).said_attr(id, *attr, era);
            }
            reply.entry(&self.ttl(), &self.attr(id, attr), Generation(0));
        }

        /// The era an answer asked for at era `before` holds in: the server tells of changes,
        /// and nothing but the request itself (`changes`, as it went and as it was answered)
        /// may have changed the folder since.
        fn still(&self, before: u64, changes: bool) -> Option<u64> {
            let now = self.rpc.era();
            (self.rpc.watched() && now == before + if changes { 2 } else { 0 }).then_some(now)
        }

        /// The attributes the server gave node `id` lately, when they still hold.
        fn recent_attr(&self, id: u64) -> Option<Attr> {
            let era = self.rpc.era();
            self.rpc
                .watched()
                .then(|| lock(&self.recent).attr(id, era))
                .flatten()
        }

        /// What the kernel keeps open: a file's contents or a folder's listing, while the server
        /// tells what changes.
        fn kept(&self, dir: bool) -> FopenFlags {
            match (self.rpc.watched(), dir) {
                (false, _) => FopenFlags::empty(),
                (true, false) => FopenFlags::FOPEN_KEEP_CACHE,
                (true, true) => FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_CACHE_DIR,
            }
        }

        /// This side's handle of an open of `node`: of the server's, or of none yet.
        fn hold(
            &self,
            node: u64,
            server: Option<Handle>,
            access: Access,
            append: bool,
        ) -> FileHandle {
            let fh = {
                let mut files = lock(&self.files);
                files.next += 1;
                let fh = files.next;
                files.at.insert(
                    fh,
                    OpenFile {
                        node,
                        server,
                        access,
                        append,
                    },
                );
                fh
            };
            lock(&self.nodes).opened(node, fh);
            FileHandle(fh)
        }

        /// The server's handle of `fh`, if it has one on the stream requests go on.
        fn opened(&self, fh: u64) -> Option<Handle> {
            let h = lock(&self.files).at.get(&fh).and_then(|f| f.server)?;
            self.rpc.current(h.link).then_some(h)
        }

        /// The server's handle of `fh`, opened there if it has none on the stream requests go
        /// on: to read, the first time, or again as it was opened (any truncation done).
        fn server(&self, fh: FileHandle) -> Result<Handle, Errno> {
            let (node, held, access, append) = match lock(&self.files).at.get(&fh.0) {
                Some(f) => (f.node, f.server, f.access, f.append),
                None => return Err(Errno::EBADF),
            };
            if let Some(h) = held.filter(|h| self.rpc.current(h.link)) {
                return Ok(h);
            }
            let op = Op::Open {
                path: self.path(INodeNo(node))?,
                access,
                append,
                truncate: false,
            };
            let h = match self.rpc.call_link(op, &[])? {
                ((Reply::Opened { h, .. }, _), link) => Handle { link, h },
                _ => return Err(Errno::EIO),
            };
            // Another request may have opened it meanwhile, or the env closed it.
            let kept = {
                let mut files = lock(&self.files);
                files.at.get_mut(&fh.0).map(|f| match f.server {
                    Some(k) if k.link == h.link => k,
                    _ => *f.server.insert(h),
                })
            };
            if kept != Some(h) {
                let _ = self.rpc.call_on(h, Op::Close { h: h.h }, &[]);
            }
            kept.ok_or(Errno::EBADF)
        }

        /// `op` on the server's handle of `fh`, opened again on a new stream once its own has
        /// ended.
        fn on_file(
            &self,
            fh: FileHandle,
            op: impl Fn(u64) -> Op,
            data: &[u8],
        ) -> Result<Answer, Errno> {
            for _ in 0..2 {
                let h = self.server(fh)?;
                let op = op(h.h);
                let again = repeatable(&op);
                match self.rpc.call_on(h, op, data) {
                    Err(Fail::Moved) => continue,
                    Err(Fail::Lost) if again => continue,
                    r => return r.map_err(Errno::from),
                }
            }
            Err(Errno::EIO)
        }

        /// What `name` in `parent` leads to, as the kernel was told.
        fn named(&self, parent: INodeNo, name: &OsStr) -> Option<u64> {
            let name = name_of(name).ok()?.to_string();
            lock(&self.nodes).by_name.get(&(parent.0, name)).copied()
        }

        /// Open on the server what the env holds open of `node`: before its name leads
        /// elsewhere, while it still leads there.
        fn pin(&self, node: Option<u64>) {
            let handles = node.map(|n| lock(&self.nodes).handles(n));
            for fh in handles.unwrap_or_default() {
                let _ = self.server(FileHandle(fh));
            }
        }

        fn made(&self, parent: INodeNo, name: &OsStr, op: Op, reply: ReplyEntry) {
            let before = self.rpc.era();
            match self.rpc.call(op, &[]) {
                Ok((Reply::Attr { attr }, _)) => {
                    let era = self.still(before, true);
                    self.entry(parent, name, &attr, era, reply);
                }
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn done(&self, op: Op, reply: ReplyEmpty) -> bool {
            match self.rpc.call(op, &[]) {
                Ok(_) => {
                    reply.ok();
                    true
                }
                Err(e) => {
                    reply.error(e);
                    false
                }
            }
        }

        /// Open folder `fh`'s listing: read anew from its start, which a program reads first
        /// and goes back to when it rewinds, and kept for the rest.
        fn listing(&self, fh: FileHandle, offset: u64) -> Result<Arc<Listing>, Errno> {
            let (id, kept) = match lock(&self.dirs).get(&fh.0) {
                Some(d) => (d.id, d.listing.clone()),
                None => return Err(Errno::EBADF),
            };
            if let Some(l) = kept.filter(|_| offset > 0) {
                return Ok(l);
            }
            let l = Arc::new(self.list(id)?);
            if let Some(d) = lock(&self.dirs).get_mut(&fh.0) {
                d.listing = Some(l.clone());
            }
            Ok(l)
        }

        fn list(&self, id: u64) -> Result<Listing, Errno> {
            self.list_upto(id, usize::MAX)
        }

        /// Folder `id`'s listing, `E2BIG` past `max` entries.
        fn list_upto(&self, id: u64, max: usize) -> Result<Listing, Errno> {
            // A listing cut short by a new stream is read again on it.
            match self.list_once(id, max) {
                Err(Fail::Moved | Fail::Lost) => self.list_once(id, max),
                r => r,
            }
            .map_err(Errno::from)
        }

        fn list_once(&self, id: u64, max: usize) -> Result<Listing, Fail> {
            let path = self.path(INodeNo(id))?;
            let h = match self.rpc.call_link(Op::OpenDir { path }, &[])? {
                ((Reply::Opened { h, .. }, _), link) => Handle { link, h },
                _ => return Err(Fail::Errno(Errno::EIO)),
            };
            let mut entries = Vec::new();
            let read = loop {
                let from = entries.len() as u64;
                match self.rpc.call_on(h, Op::ReadDir { h: h.h, from }, &[]) {
                    Ok((Reply::Entries { entries: page, end }, _)) => {
                        let none = page.is_empty();
                        entries.extend(page);
                        if end || none {
                            break Ok(());
                        }
                        if entries.len() >= max {
                            break Err(Fail::Errno(Errno::E2BIG));
                        }
                    }
                    Ok(_) => break Err(Fail::Errno(Errno::EIO)),
                    Err(e) => break Err(e),
                }
            };
            let _ = self.rpc.call_on(h, Op::Close { h: h.h }, &[]);
            read?;
            let parent = lock(&self.nodes).at.get(&id).map_or(ROOT, |n| n.parent);
            Ok(Listing {
                id,
                parent,
                entries,
            })
        }
    }

    fn name_of(name: &OsStr) -> Result<&str, Errno> {
        let text = name.to_str().ok_or(Errno::EINVAL)?;
        if mount::name_ok(text) {
            Ok(text)
        } else if text.len() > mount::NAME_MAX {
            Err(Errno::ENAMETOOLONG)
        } else {
            Err(Errno::EINVAL)
        }
    }

    fn system_time(t: Time) -> SystemTime {
        let ns = Duration::from_nanos(u64::from(t.ns));
        if t.s >= 0 {
            UNIX_EPOCH + Duration::from_secs(t.s.unsigned_abs()) + ns
        } else {
            UNIX_EPOCH - Duration::from_secs(t.s.unsigned_abs()) + ns
        }
    }

    fn set_time(t: Option<TimeOrNow>) -> Option<SetTime> {
        t.map(|t| match t {
            TimeOrNow::Now => SetTime::Now,
            TimeOrNow::SpecificTime(at) => SetTime::At(match at.duration_since(UNIX_EPOCH) {
                Ok(d) => Time {
                    s: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                    ns: d.subsec_nanos(),
                },
                Err(before) => {
                    let d = before.duration();
                    let s = -i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                    match d.subsec_nanos() {
                        0 => Time { s, ns: 0 },
                        ns => Time {
                            s: s - 1,
                            ns: 1_000_000_000 - ns,
                        },
                    }
                }
            }),
        })
    }

    fn access_of(flags: i32) -> Access {
        match OpenFlags(flags).acc_mode() {
            OpenAccMode::O_RDONLY => Access::Read,
            OpenAccMode::O_WRONLY => Access::Write,
            OpenAccMode::O_RDWR => Access::ReadWrite,
        }
    }

    /// A folder's attr that tells nothing: for what the kernel takes no lookup of.
    fn blank() -> Attr {
        Attr {
            ino: 0,
            kind: Kind::Dir,
            perm: 0o755,
            size: 0,
            blocks: 0,
            nlink: 2,
            atime: Time::default(),
            mtime: Time::default(),
            ctime: Time::default(),
        }
    }

    fn kind_type(kind: Kind) -> FileType {
        match kind {
            Kind::Dir => FileType::Directory,
            Kind::Link => FileType::Symlink,
            Kind::Fifo => FileType::NamedPipe,
            Kind::Socket => FileType::Socket,
            Kind::File | Kind::Other => FileType::RegularFile,
        }
    }

    impl Filesystem for Fs {
        fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
            for cap in [
                InitFlags::FUSE_DO_READDIRPLUS,
                InitFlags::FUSE_READDIRPLUS_AUTO,
                InitFlags::FUSE_AUTO_INVAL_DATA,
                InitFlags::FUSE_PARALLEL_DIROPS,
                InitFlags::FUSE_ATOMIC_O_TRUNC,
                InitFlags::FUSE_MAX_PAGES,
            ] {
                // What the kernel doesn't offer, it does without.
                let _ = config.add_capabilities(cap);
            }
            let _ = config.set_max_write(mount::IO_MAX);
            let _ = config.set_max_readahead(mount::IO_MAX);
            Ok(())
        }

        fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let text = name_of(name).unwrap_or_default();
            let before = self.rpc.era();
            // Node 0: the kernel keeps that the name isn't there.
            let missing = |reply: ReplyEntry| {
                reply.entry(&self.ttl(), &self.attr(0, &blank()), Generation(0))
            };
            if self.rpc.watched() {
                let mut recent = lock(&self.recent);
                if recent.missing(parent.0, text, before) {
                    drop(recent);
                    return missing(reply);
                }
                if let Some(Some(attr)) = recent.listed(parent.0, text, before) {
                    drop(recent);
                    return self.entry(parent, name, &attr, Some(before), reply);
                }
                if recent.list_now(parent.0, before) {
                    drop(recent);
                    let listing = match self.list_upto(parent.0, LISTED_ENTRIES) {
                        Ok(l) => Some(Some(l.entries)),
                        Err(e) if e == Errno::E2BIG => Some(None),
                        Err(_) => None,
                    };
                    if let (Some(entries), Some(era)) = (listing, self.still(before, false)) {
                        let mut recent = lock(&self.recent);
                        recent.said_listing(parent.0, entries, era);
                        if let Some(Some(attr)) = recent.listed(parent.0, text, era) {
                            drop(recent);
                            return self.entry(parent, name, &attr, Some(era), reply);
                        }
                    }
                }
            }
            match self.child(parent, name).and_then(|p| self.stat(p)) {
                Ok(attr) => {
                    let era = self.still(before, false);
                    self.entry(parent, name, &attr, era, reply);
                }
                Err(e)
                    if e == Errno::ENOENT
                        && self.rpc.watched()
                        && lock(&self.nodes).not_there(parent.0, text) =>
                {
                    if let Some(era) = self.still(before, false) {
                        lock(&self.recent).said_missing(parent.0, text, era);
                    }
                    missing(reply);
                }
                Err(e) => reply.error(e),
            }
        }

        fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
            lock(&self.nodes).forget(ino.0, nlookup);
        }

        fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
            let fstat = |h: Handle| match self.rpc.call_on(h, Op::FStat { h: h.h }, &[]) {
                Ok((Reply::Attr { attr }, _)) => Ok(attr),
                Ok(_) => Err(Errno::EIO),
                Err(e) => Err(Errno::from(e)),
            };
            if let Some(attr) = self.recent_attr(ino.0) {
                return reply.attr(&self.ttl(), &self.attr(ino.0, &attr));
            }
            let before = self.rpc.era();
            // `fstat` comes without its handle: a file no name leads to answers by one it has.
            let attr = match fh.and_then(|h| self.opened(h.0)) {
                Some(h) => fstat(h),
                None => self.path(ino).and_then(|p| self.stat(p)).or_else(|e| {
                    let handles = lock(&self.nodes).handles(ino.0);
                    let open = handles.into_iter().find_map(|fh| self.opened(fh));
                    open.map_or(Err(e), fstat)
                }),
            };
            match attr {
                Ok(attr) => {
                    if let Some(era) = self.still(before, false) {
                        lock(&self.recent).said_attr(ino.0, attr, era);
                    }
                    reply.attr(&self.ttl(), &self.attr(ino.0, &attr));
                }
                Err(e) => reply.error(e),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn setattr(
            &self,
            _req: &Request,
            ino: INodeNo,
            mode: Option<u32>,
            _uid: Option<u32>,
            _gid: Option<u32>,
            size: Option<u64>,
            atime: Option<TimeOrNow>,
            mtime: Option<TimeOrNow>,
            _ctime: Option<SystemTime>,
            fh: Option<FileHandle>,
            _crtime: Option<SystemTime>,
            _chgtime: Option<SystemTime>,
            _bkuptime: Option<SystemTime>,
            _flags: Option<fuser::BsdFileFlags>,
            _kill_suid_gid: bool,
            reply: ReplyAttr,
        ) {
            let path = match self.path(ino) {
                Ok(p) => p,
                Err(e) if fh.is_none() => return reply.error(e),
                Err(_) => String::new(),
            };
            let (atime, mtime) = (set_time(atime), set_time(mtime));
            // An owner change alone changes nothing here.
            let only_owner = mode.is_none() && size.is_none() && atime.is_none() && mtime.is_none();
            if only_owner && let Some(attr) = self.recent_attr(ino.0) {
                return reply.attr(&self.ttl(), &self.attr(ino.0, &attr));
            }
            let op = |h: Option<u64>| {
                if only_owner {
                    match h {
                        Some(h) => Op::FStat { h },
                        None => Op::Stat { path: path.clone() },
                    }
                } else {
                    Op::SetAttr {
                        path: path.clone(),
                        h,
                        mode,
                        size,
                        atime,
                        mtime,
                    }
                }
            };
            let answer = match fh {
                Some(fh) => self.on_file(fh, |h| op(Some(h)), &[]),
                None => self.rpc.call(op(None), &[]),
            };
            match answer {
                Ok((Reply::Attr { attr }, _)) => reply.attr(&self.ttl(), &self.attr(ino.0, &attr)),
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
            let answer = self
                .path(ino)
                .and_then(|path| self.rpc.call(Op::Readlink { path }, &[]));
            match answer {
                Ok((Reply::Target { target }, _)) => reply.data(target.as_bytes()),
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn mknod(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            _rdev: u32,
            _owner: fuser::Owner,
            reply: ReplyEntry,
        ) {
            // Only a regular file: a FIFO or a device is the env's own business.
            if mode & libc::S_IFMT != libc::S_IFREG {
                return reply.error(Errno::EPERM);
            }
            let path = match self.child(parent, name) {
                Ok(p) => p,
                Err(e) => return reply.error(e),
            };
            let made = self.rpc.call_link(
                Op::Create {
                    path,
                    mode: mode & !umask & 0o7777,
                    access: Access::Write,
                    exclusive: true,
                    append: false,
                    truncate: false,
                },
                &[],
            );
            match made {
                Ok(((Reply::Opened { h, attr }, _), link)) => {
                    let _ = self.rpc.call_on(Handle { link, h }, Op::Close { h }, &[]);
                    self.entry(parent, name, &attr, None, reply);
                }
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn mkdir(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            _owner: fuser::Owner,
            reply: ReplyEntry,
        ) {
            match self.child(parent, name) {
                Ok(path) => {
                    let mode = mode & !umask & 0o7777;
                    self.made(parent, name, Op::Mkdir { path, mode }, reply);
                }
                Err(e) => reply.error(e),
            }
        }

        fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            let Ok(path) = self.child(parent, name) else {
                return reply.error(Errno::EINVAL);
            };
            self.pin(self.named(parent, name));
            if self.done(Op::Unlink { path }, reply) {
                lock(&self.nodes).removed(parent.0, name_of(name).unwrap_or_default());
            }
        }

        fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            let Ok(path) = self.child(parent, name) else {
                return reply.error(Errno::EINVAL);
            };
            if self.done(Op::Rmdir { path }, reply) {
                lock(&self.nodes).removed(parent.0, name_of(name).unwrap_or_default());
            }
        }

        fn symlink(
            &self,
            _req: &Request,
            parent: INodeNo,
            link_name: &OsStr,
            target: &Path,
            _owner: fuser::Owner,
            reply: ReplyEntry,
        ) {
            let Some(target) = target.to_str().map(str::to_string) else {
                return reply.error(Errno::EINVAL);
            };
            match self.child(parent, link_name) {
                Ok(path) => self.made(parent, link_name, Op::Symlink { path, target }, reply),
                Err(e) => reply.error(e),
            }
        }

        fn rename(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            newparent: INodeNo,
            newname: &OsStr,
            flags: RenameFlags,
            _owner: Option<fuser::Owner>,
            reply: ReplyEmpty,
        ) {
            if flags.contains(RenameFlags::RENAME_EXCHANGE)
                || flags.contains(RenameFlags::RENAME_WHITEOUT)
            {
                return reply.error(Errno::EINVAL);
            }
            let (Ok(from), Ok(to)) = (self.child(parent, name), self.child(newparent, newname))
            else {
                return reply.error(Errno::EINVAL);
            };
            let noreplace = flags.contains(RenameFlags::RENAME_NOREPLACE);
            self.pin(self.named(parent, name));
            if !noreplace {
                self.pin(self.named(newparent, newname));
            }
            if self.done(
                Op::Rename {
                    from,
                    to,
                    noreplace,
                },
                reply,
            ) {
                let (a, b) = (
                    name_of(name).unwrap_or_default(),
                    name_of(newname).unwrap_or_default(),
                );
                lock(&self.nodes).moved((parent.0, a), (newparent.0, b));
            }
        }

        fn link(
            &self,
            _req: &Request,
            ino: INodeNo,
            newparent: INodeNo,
            newname: &OsStr,
            reply: ReplyEntry,
        ) {
            match (self.path(ino), self.child(newparent, newname)) {
                (Ok(from), Ok(to)) => self.made(newparent, newname, Op::Link { from, to }, reply),
                (Err(e), _) | (_, Err(e)) => reply.error(e),
            }
        }

        fn open(
            &self,
            _req: &Request,
            ino: INodeNo,
            flags: OpenFlags,
            _kill_suid_gid: bool,
            reply: ReplyOpen,
        ) {
            let path = match self.path(ino) {
                Ok(p) => p,
                Err(e) => return reply.error(e),
            };
            let access = access_of(flags.0);
            let truncate = flags.0 & libc::O_TRUNC != 0;
            let append = flags.0 & libc::O_APPEND != 0;
            if !access.writes() && !truncate {
                return reply.opened(self.hold(ino.0, None, access, append), self.kept(false));
            }
            let op = Op::Open {
                path,
                access,
                append,
                truncate,
            };
            match self.rpc.call_link(op, &[]) {
                Ok(((Reply::Opened { h, .. }, _), link)) => {
                    let h = Some(Handle { link, h });
                    reply.opened(self.hold(ino.0, h, access, append), self.kept(false));
                }
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn read(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            size: u32,
            _flags: OpenFlags,
            _lock_owner: Option<fuser::LockOwner>,
            reply: ReplyData,
        ) {
            let len = size.min(mount::IO_MAX);
            match self.on_file(fh, |h| Op::Read { h, offset, len }, &[]) {
                Ok((Reply::Data, bytes)) => reply.data(&bytes),
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn write(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            data: &[u8],
            _write_flags: WriteFlags,
            _flags: OpenFlags,
            _lock_owner: Option<fuser::LockOwner>,
            reply: ReplyWrite,
        ) {
            if data.len() > mount::IO_MAX as usize {
                return reply.error(Errno::EFBIG);
            }
            match self.on_file(fh, |h| Op::Write { h, offset }, data) {
                Ok((Reply::Written { n }, _)) => reply.written(n),
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn flush(
            &self,
            _req: &Request,
            _ino: INodeNo,
            _fh: FileHandle,
            _lock_owner: fuser::LockOwner,
            reply: ReplyEmpty,
        ) {
            // Every write went to the server as it came.
            reply.ok();
        }

        fn release(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            _flags: OpenFlags,
            _lock_owner: Option<fuser::LockOwner>,
            _flush: bool,
            reply: ReplyEmpty,
        ) {
            let open = lock(&self.files).at.remove(&fh.0);
            lock(&self.nodes).closed(ino.0, fh.0);
            // A handle of an ended stream went with its server.
            if let Some(h) = open.and_then(|f| f.server) {
                let _ = self.rpc.call_on(h, Op::Close { h: h.h }, &[]);
            }
            reply.ok();
        }

        fn fsync(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            _datasync: bool,
            reply: ReplyEmpty,
        ) {
            let held = lock(&self.files).at.get(&fh.0).map(|f| f.server.is_some());
            match held {
                // On the stream requests go on: a file's sync covers what any handle wrote.
                Some(true) => match self.on_file(fh, |h| Op::Sync { h }, &[]) {
                    Ok(_) => reply.ok(),
                    Err(e) => reply.error(e),
                },
                // Opened to read and not read yet: nothing to sync.
                Some(false) => reply.ok(),
                None => reply.error(Errno::EBADF),
            }
        }

        fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
            if let Err(e) = self.path(ino) {
                return reply.error(e);
            }
            let fh = self.next_dir.fetch_add(1, Ordering::SeqCst);
            lock(&self.dirs).insert(
                fh,
                OpenDir {
                    id: ino.0,
                    listing: None,
                },
            );
            reply.opened(FileHandle(fh), self.kept(true));
        }

        fn readdir(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectory,
        ) {
            let l = match self.listing(fh, offset) {
                Ok(l) => l,
                Err(e) => return reply.error(e),
            };
            let dots = [(l.id, "."), (l.parent, "..")];
            for (i, (id, name)) in dots.iter().enumerate().skip(offset as usize) {
                if reply.add(INodeNo(*id), i as u64 + 1, FileType::Directory, name) {
                    return reply.ok();
                }
            }
            let from = (offset as usize).saturating_sub(dots.len());
            for (i, e) in l.entries.iter().enumerate().skip(from) {
                let next = (i + dots.len()) as u64 + 1;
                if reply.add(
                    INodeNo(node_id(e.attr.ino)),
                    next,
                    kind_type(e.attr.kind),
                    &e.name,
                ) {
                    break;
                }
            }
            reply.ok();
        }

        fn readdirplus(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectoryPlus,
        ) {
            let l = match self.listing(fh, offset) {
                Ok(l) => l,
                Err(e) => return reply.error(e),
            };
            // The kernel takes no lookup of `.` and `..`; an attr for each all the same.
            let here = blank();
            let dots = [(l.id, "."), (l.parent, "..")];
            for (i, (id, name)) in dots.iter().enumerate().skip(offset as usize) {
                let attr = self.attr(*id, &here);
                if reply.add(
                    INodeNo(*id),
                    i as u64 + 1,
                    name,
                    &self.ttl(),
                    &attr,
                    Generation(0),
                ) {
                    return reply.ok();
                }
            }
            let from = (offset as usize).saturating_sub(dots.len());
            for (i, e) in l.entries.iter().enumerate().skip(from) {
                let next = (i + dots.len()) as u64 + 1;
                let id = node_id(e.attr.ino);
                let attr = self.attr(id, &e.attr);
                if reply.add(
                    INodeNo(id),
                    next,
                    &e.name,
                    &self.ttl(),
                    &attr,
                    Generation(0),
                ) {
                    break;
                }
                // Each entry added is a lookup the kernel holds.
                lock(&self.nodes).remember(l.id, &e.name, &e.attr);
            }
            reply.ok();
        }

        fn releasedir(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            _flags: OpenFlags,
            reply: ReplyEmpty,
        ) {
            lock(&self.dirs).remove(&fh.0);
            reply.ok();
        }

        fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
            match self.rpc.call(Op::StatFs, &[]) {
                Ok((Reply::StatFs { fs }, _)) => reply.statfs(
                    fs.blocks, fs.bfree, fs.bavail, fs.files, fs.ffree, fs.bsize, fs.namelen,
                    fs.frsize,
                ),
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }

        fn create(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            flags: i32,
            _kill_suid_gid: bool,
            _owner: fuser::Owner,
            reply: ReplyCreate,
        ) {
            let path = match self.child(parent, name) {
                Ok(p) => p,
                Err(e) => return reply.error(e),
            };
            let (access, append) = (access_of(flags), flags & libc::O_APPEND != 0);
            let op = Op::Create {
                path,
                mode: mode & !umask & 0o7777,
                access,
                exclusive: flags & libc::O_EXCL != 0,
                append,
                truncate: flags & libc::O_TRUNC != 0,
            };
            let before = self.rpc.era();
            match self.rpc.call_link(op, &[]) {
                Ok(((Reply::Opened { h, attr }, _), link)) => {
                    let name = name_of(name).unwrap_or_default();
                    let id = lock(&self.nodes).remember(parent.0, name, &attr);
                    if let Some(era) = self.still(before, true) {
                        lock(&self.recent).said_attr(id, attr, era);
                    }
                    let h = Some(Handle { link, h });
                    reply.created(
                        &self.ttl(),
                        &self.attr(id, &attr),
                        Generation(0),
                        self.hold(id, h, access, append),
                        self.kept(false),
                    );
                }
                Ok(_) => reply.error(Errno::EIO),
                Err(e) => reply.error(e),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn attr(ino: u64) -> Attr {
            Attr {
                ino,
                kind: Kind::File,
                perm: 0o644,
                size: 0,
                blocks: 0,
                nlink: 1,
                atime: Time::default(),
                mtime: Time::default(),
                ctime: Time::default(),
            }
        }

        #[test]
        fn a_prune_removes_all_but_what_it_keeps_and_never_through_a_link() {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("keep.txt"), "x").unwrap();
            let dir = tmp.path();
            std::fs::create_dir_all(dir.join("code/src")).unwrap();
            std::fs::create_dir_all(dir.join("gone/deep")).unwrap();
            std::fs::create_dir_all(dir.join(".hidden")).unwrap();
            std::fs::write(dir.join("stray"), "x").unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.join("link")).unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.join("gone/deep/link")).unwrap();
            prune(dir, &["code".into()]).unwrap();
            let left: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(left, ["code"]);
            assert!(dir.join("code/src").is_dir());
            assert!(outside.path().join("keep.txt").exists());
        }

        #[test]
        fn a_mount_point_is_never_reached_through_a_link() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().canonicalize().unwrap();
            let target = dir.join("bin");
            std::fs::create_dir(&target).unwrap();
            std::fs::write(target.join("sandbox"), "image's").unwrap();
            std::os::unix::fs::symlink(&target, dir.join("share")).unwrap();
            let e = mount_point(&dir.join("share")).unwrap_err();
            assert!(format!("{e:#}").contains("is a link"), "{e:#}");
            std::fs::create_dir(dir.join("real")).unwrap();
            std::os::unix::fs::symlink(dir.join("real"), dir.join("up")).unwrap();
            assert!(mount_point(&dir.join("up/share")).is_err());
            assert!(!dir.join("real/share").exists());
            assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1);

            let made = mount_point(&dir.join("new")).unwrap();
            assert!(dir.join("new").is_dir());
            drop(made);
            assert!(mount_point(&dir.join("new")).is_ok());
            assert!(mount_point(Path::new("/")).is_err());
            assert!(mount_point(&dir.join("new/../bin")).is_err());
        }

        #[test]
        fn an_answer_is_given_again_only_in_its_era_and_briefly() {
            let mut r = Recent::default();
            r.said_attr(5, attr(5), 3);
            r.said_missing(ROOT, "x", 3);
            assert_eq!(r.attr(5, 3), Some(attr(5)));
            assert!(r.missing(ROOT, "x", 3));
            assert_eq!(r.attr(5, 4), None);
            assert!(!r.missing(ROOT, "x", 4));
            assert!(!r.missing(ROOT, "y", 3));
            let old = Instant::now().checked_sub(RECENT_FOR).unwrap();
            r.attrs.insert(6, (attr(6), old, 3));
            assert_eq!(r.attr(6, 3), None);
        }

        #[test]
        fn a_folder_is_listed_at_its_second_miss_and_answers_only_names_it_holds() {
            let mut r = Recent::default();
            assert!(!r.list_now(ROOT, 3));
            assert!(!r.list_now(7, 3));
            assert!(r.list_now(ROOT, 3));
            let listing = vec![Entry {
                name: "a".into(),
                attr: attr(5),
            }];
            r.said_listing(ROOT, Some(listing), 3);
            assert!(!r.list_now(ROOT, 3));
            assert_eq!(r.listed(ROOT, "a", 3), Some(Some(attr(5))));
            assert_eq!(r.listed(ROOT, "b", 3), Some(None));
            assert_eq!(r.listed(ROOT, "a", 4), None);
            assert!(!r.list_now(ROOT, 4));
            // Too many entries: no name is answered, and none is listed again.
            r.said_listing(7, None, 3);
            assert_eq!(r.listed(7, "a", 3), Some(None));
            assert!(!r.list_now(7, 3));
            let old = Instant::now().checked_sub(LISTED_FOR).unwrap();
            r.listed.get_mut(&ROOT).unwrap().at = old;
            assert_eq!(r.listed(ROOT, "a", 3), None);
        }

        #[test]
        fn answers_that_all_hold_past_the_most_kept_make_room_for_the_next() {
            let mut r = Recent::default();
            for id in 0..=RECENT_MAX as u64 * 2 {
                r.said_attr(id, attr(id), 3);
                assert!(r.attrs.len() <= RECENT_MAX);
                assert_eq!(r.attr(id, 3), Some(attr(id)));
            }
            for folder in 0..=LISTED_MAX as u64 {
                r.said_listing(folder, Some(Vec::new()), 3);
                assert!(r.listed.len() <= LISTED_MAX);
                assert_eq!(r.listed(folder, "a", 3), Some(None));
            }
        }

        #[test]
        fn a_request_that_may_change_the_folder_moves_the_era_as_it_goes_and_ends() {
            let (tx, _rx) = mpsc::channel();
            let rpc = Rpc::new(tx);
            let gone = Handle { link: 9, h: 1 };
            assert!(rpc.call_on(gone, Op::FStat { h: 1 }, &[]).is_err());
            assert_eq!(rpc.era(), 0);
            assert!(
                rpc.call_on(gone, Op::Write { h: 1, offset: 0 }, b"x")
                    .is_err()
            );
            assert_eq!(rpc.era(), 2);
        }

        #[test]
        fn a_node_is_found_by_the_names_it_was_last_seen_under() {
            let mut n = Nodes::default();
            let dir = n.remember(ROOT, "src", &attr(10));
            let file = n.remember(dir, "main.rs", &attr(11));
            assert_eq!(n.path(file).unwrap(), "src/main.rs");
            n.moved((dir, "main.rs"), (ROOT, "lib.rs"));
            assert_eq!(n.path(file).unwrap(), "lib.rs");
            n.removed(ROOT, "lib.rs");
            assert_eq!(n.path(file), Err(Errno::ENOENT));
            // Found again under a name, it is that name's.
            n.remember(dir, "again.rs", &attr(11));
            assert_eq!(n.path(file).unwrap(), "src/again.rs");
            n.forget(file, 3);
            assert_eq!(n.path(file), Err(Errno::ESTALE));
            assert!(!n.by_name.contains_key(&(dir, "again.rs".into())));
        }

        fn dir(ino: u64) -> Attr {
            Attr {
                kind: Kind::Dir,
                ..attr(ino)
            }
        }

        fn entry(parent: u64, name: &str, dir: bool) -> Stale {
            Stale::Entry {
                parent,
                name: name.into(),
                dir,
            }
        }

        #[test]
        fn a_change_drops_the_name_its_folder_and_what_it_led_to() {
            let mut n = Nodes::default();
            let src = n.remember(ROOT, "src", &dir(10));
            let main = n.remember(src, "main.rs", &attr(11));
            assert_eq!(
                n.changed("src/main.rs"),
                [
                    entry(src, "main.rs", false),
                    Stale::Inode(src),
                    Stale::Inode(main)
                ]
            );
            assert_eq!(
                n.changed("src"),
                [
                    entry(ROOT, "src", true),
                    Stale::Inode(ROOT),
                    Stale::Inode(src)
                ]
            );
            // A name the kernel was told isn't there is there no longer.
            assert!(n.not_there(src, "lib.rs"));
            assert_eq!(
                n.changed("src/lib.rs"),
                [entry(src, "lib.rs", false), Stale::Inode(src)]
            );
            assert_eq!(n.negative_count, 0);
            // The kernel keeps nothing under a folder it doesn't hold.
            assert_eq!(n.changed("docs/a.md"), []);
            assert_eq!(n.changed(""), [Stale::Inode(ROOT)]);
        }

        #[test]
        fn losing_track_drops_every_name_and_node_kept() {
            let mut n = Nodes::default();
            let src = n.remember(ROOT, "src", &dir(10));
            let main = n.remember(src, "main.rs", &attr(11));
            n.not_there(ROOT, ".gitignore");
            let drops = n.lost_track();
            for d in [
                Stale::Inode(ROOT),
                Stale::Inode(src),
                Stale::Inode(main),
                entry(ROOT, "src", true),
                entry(src, "main.rs", false),
                entry(ROOT, ".gitignore", false),
            ] {
                assert!(drops.contains(&d), "{d:?}");
            }
            assert_eq!(n.negative_count, 0);
        }

        #[test]
        fn names_kept_as_not_there_are_bounded_and_go_with_their_folder() {
            let mut n = Nodes::default();
            let src = n.remember(ROOT, "src", &dir(10));
            assert!(n.not_there(src, "a"));
            assert!(n.not_there(src, "a"));
            assert_eq!(n.negative_count, 1);
            n.remember(src, "a", &attr(12));
            assert_eq!(n.negative_count, 0);
            n.not_there(src, "b");
            n.forget(src, 1);
            assert_eq!(n.negative_count, 0);
            n.negative_count = NEGATIVES_MAX;
            assert!(!n.not_there(ROOT, "c"));
        }

        #[test]
        fn a_removed_file_still_open_answers_by_its_handle() {
            let mut n = Nodes::default();
            let f = n.remember(ROOT, "a", &attr(30));
            n.opened(f, 7);
            n.removed(ROOT, "a");
            assert_eq!(n.path(f), Err(Errno::ENOENT));
            assert_eq!(n.handles(f), [7]);
            n.closed(f, 7);
            assert!(n.handles(f).is_empty());
        }

        #[test]
        fn another_inode_under_a_known_name_leaves_the_old_one_nameless() {
            let mut n = Nodes::default();
            let old = n.remember(ROOT, "index", &attr(20));
            let new = n.remember(ROOT, "index", &attr(21));
            assert_ne!(old, new);
            assert_eq!(n.path(old), Err(Errno::ENOENT));
            assert_eq!(n.path(new).unwrap(), "index");
            // The served folder's own number never names another node.
            assert_ne!(node_id(ROOT), ROOT);
        }

        #[test]
        fn a_mount_point_is_read_as_the_path_it_names() {
            assert_eq!(unescape("/mnt/shares/a\\040b"), "/mnt/shares/a b");
            assert_eq!(unescape("/x\\134y\\011"), "/x\\y\t");
            assert_eq!(unescape("/plain"), "/plain");
            assert_eq!(unescape("/short\\04"), "/short\\04");
        }

        #[test]
        fn times_before_the_epoch_keep_their_nanoseconds() {
            for t in [
                Time { s: 0, ns: 0 },
                Time { s: 5, ns: 7 },
                Time {
                    s: -3,
                    ns: 250_000_000,
                },
            ] {
                let back = set_time(Some(TimeOrNow::SpecificTime(system_time(t))));
                assert_eq!(back, Some(SetTime::At(t)), "{t:?}");
            }
        }

        #[test]
        fn a_mountinfo_line_gives_its_mount_point_and_whose_it_is() {
            let name = shared::identity::NAME;
            // As the kernel lists a mount fuser made.
            let made = format!(
                "805 753 0:100 / /mnt/a\\040b rw,nosuid shared:380 - fuse {name} rw,user_id=0"
            );
            assert_eq!(mount_line(&made), Some(("/mnt/a b".into(), true)));
            let typed = format!("36 35 0:52 / /mnt/c rw master:1 - fuse.{name} x rw");
            assert_eq!(mount_line(&typed), Some(("/mnt/c".into(), true)));
            let other = "37 35 0:53 / /mnt/d rw - fuse sshfs rw";
            assert_eq!(mount_line(other), Some(("/mnt/d".into(), false)));
            let plain = "40 1 254:1 / /workspace rw - ext4 /dev/vdb rw";
            assert_eq!(mount_line(plain), Some(("/workspace".into(), false)));
            assert_eq!(mount_line("36 35 0:52"), None);
        }

        #[test]
        fn only_what_changes_nothing_goes_again_on_a_new_stream() {
            assert!(repeatable(&Op::Read {
                h: 1,
                offset: 0,
                len: 1
            }));
            assert!(!repeatable(&Op::Write { h: 1, offset: 0 }));
            assert!(!repeatable(&Op::Open {
                path: "a".into(),
                access: Access::Read,
                append: false,
                truncate: true
            }));
        }

        /// A server on `conn` that answers hello, and every other request with `ino`'s attr.
        fn fake_server(conn: UnixStream, ino: u64) {
            std::thread::spawn(move || {
                let mut from = BufReader::new(conn.try_clone().unwrap());
                let mut to = conn;
                let mut buf = Vec::new();
                while let Ok(Some(frame)) = mount::read_frame(&mut from, &mut buf) {
                    let req = frame.request().unwrap();
                    let reply = match req.op {
                        Op::Hello { v } => Reply::Hello { v, watching: true },
                        _ => Reply::Attr { attr: attr(ino) },
                    };
                    let resp = mount::Response { id: req.id, reply };
                    if mount::write_frame(&mut to, &resp, &[]).is_err() {
                        break;
                    }
                }
            });
        }

        #[test]
        fn a_request_made_between_streams_is_answered_on_the_next() {
            let (notices, told) = mpsc::channel();
            let rpc = Arc::new(Rpc::new(notices));
            let stat = |rpc: &Rpc| match rpc.call(Op::Stat { path: "a".into() }, &[]) {
                Ok((Reply::Attr { attr }, _)) => attr.ino,
                other => panic!("{other:?}"),
            };
            let (ours, theirs) = UnixStream::pair().unwrap();
            let first = theirs.try_clone().unwrap();
            fake_server(theirs, 7);
            rpc.clone().link(ours);
            assert_eq!(stat(&rpc), 7);
            assert!(rpc.watched());
            first.shutdown(Shutdown::Both).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let waiting = {
                let rpc = rpc.clone();
                std::thread::spawn(move || stat(&rpc))
            };
            std::thread::sleep(Duration::from_millis(100));
            let (ours, theirs) = UnixStream::pair().unwrap();
            fake_server(theirs, 8);
            rpc.link(ours);
            assert_eq!(waiting.join().unwrap(), 8);
            // Each stream taken drops what the kernel kept.
            let lost = told.try_iter().filter(|r| *r == Reply::LostTrack).count();
            assert_eq!(lost, 2);
        }
    }
}

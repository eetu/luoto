//! `sandbox pty`: `luoto ui`'s terminal sessions, held in the env past any one viewer
//! (`luoto_shared::pty` has the frames).
//!
//! `start` forks a holder (a session of its own, no stdio) that owns the pty, the shell and
//! its screen (`vt::Emulator`) and listens on `<DIR>/<id>.sock`; the `exec` that started it
//! goes on as `attach`, which relays its stdin and stdout to the holder and ends after
//! `HANGUP_AFTER` without a byte from the host (an `exec` whose client is gone keeps running,
//! blocked in a write). The holder reads the pty as it comes, so the shell never waits on a
//! viewer: a viewer gets the screen, then the output within its credit, and the screen again
//! once it fell behind and caught up. A session ends on `Close`, when nobody viewed it for a
//! while and no job runs in it, or with the container; once its shell exits, how it exited is
//! kept for a viewer a while longer.

use std::process::ExitCode;

use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum PtyCmd {
    /// Print the session protocol this helper speaks.
    Check,
    /// Start session `id` with the command after `--` (unless it runs), then attach to it.
    Start {
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = 80)]
        cols: u16,
        #[arg(long, default_value_t = 24)]
        rows: u16,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Relay this `exec`'s stdin and stdout to session `id`.
    Attach {
        #[arg(long)]
        id: String,
    },
    /// Each session, a line: its id, whether a job runs in it, whether a viewer is attached,
    /// and its shell's exit status (`-` while it runs).
    List,
    /// Hang up session `id`'s shell and what runs under it, or every session's.
    Close {
        #[arg(long, required_unless_present = "all")]
        id: Option<String>,
        #[arg(long, conflicts_with = "id")]
        all: bool,
    },
}

#[cfg(target_os = "linux")]
pub fn run(cmd: PtyCmd) -> Result<ExitCode> {
    match cmd {
        PtyCmd::Check => {
            println!("{}", luoto_shared::pty::PROTOCOL);
            Ok(ExitCode::SUCCESS)
        }
        PtyCmd::Start {
            id,
            cols,
            rows,
            command,
        } => linux::start(&id, (cols, rows), &command),
        PtyCmd::Attach { id } => linux::attach(&id),
        PtyCmd::List => linux::list(),
        PtyCmd::Close { id, .. } => linux::close(id.as_deref()),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run(_cmd: PtyCmd) -> Result<ExitCode> {
    anyhow::bail!("`sandbox pty` runs only in an env")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use luoto_shared::pty::{
        Decoder, Detached, Frame, HANGUP_AFTER, PROTOCOL, SIZES, State, WINDOW,
    };

    use crate::vt::Emulator;

    /// The sessions' sockets: the dev user's own folder, made here.
    const DIR: &str = "/tmp/luoto-pty";
    /// History the emulator keeps (libghostty counts it in bytes of its pages).
    const HISTORY: usize = 4 << 20;
    /// Input not yet taken by the terminal past which its viewer is let go.
    const MAX_PENDING: usize = 4 << 20;
    /// Output queued for a viewer, past a screen sent, after which it gets the screen again
    /// instead of the rest.
    const BEHIND: usize = 1 << 20;
    /// Between the hangup and the kill.
    const KILL_AFTER: Duration = Duration::from_secs(2);
    /// How long output is still read once the shell exits, from what it left holding the
    /// terminal, before the exit is told regardless.
    const DRAIN: Duration = Duration::from_secs(5);
    /// A socket nobody answers this long after it was made is a gone holder's.
    const STALE_AFTER: Duration = Duration::from_secs(5);
    /// Events waiting for the holder past which their senders wait (the pty's reader too, so
    /// a fast writer waits on the emulator rather than filling memory).
    const EVENTS: usize = 256;
    /// How long a holder waits for its connections to take what it sent as it ends.
    const FLUSH_WITHIN: Duration = Duration::from_secs(2);
    /// The exit status of a session hung up.
    pub const HUNG_UP: i32 = 129;

    /// How long a session lasts without a viewer.
    pub struct Config {
        /// After its shell exited, for a viewer to learn how.
        pub tombstone: Duration,
        /// With no job running in it.
        pub idle: Duration,
    }

    impl Default for Config {
        fn default() -> Config {
            Config {
                tombstone: Duration::from_secs(10 * 60),
                idle: Duration::from_secs(30 * 60),
            }
        }
    }

    fn check_size(cols: u16, rows: u16) -> Result<()> {
        if !SIZES.contains(&cols) || !SIZES.contains(&rows) {
            bail!("a terminal of {cols}x{rows}");
        }
        Ok(())
    }

    /// `dir`, made the user's own (0700) if missing, refused when it is a link, someone
    /// else's or open to others.
    fn own_dir(dir: &Path) -> Result<PathBuf> {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("make {}", dir.display())),
        }
        let m = std::fs::symlink_metadata(dir)?;
        // SAFETY: getuid can't fail.
        let uid = unsafe { libc::getuid() };
        if !m.file_type().is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
            bail!("{} isn't this user's own folder", dir.display());
        }
        Ok(dir.to_path_buf())
    }

    /// The socket of session `id`: 32 hex digits, as `luoto ui` makes them.
    fn socket(dir: &Path, id: &str) -> Result<PathBuf> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!("no such session: {id:?}");
        }
        Ok(dir.join(format!("{id}.sock")))
    }

    pub fn start(id: &str, (cols, rows): (u16, u16), command: &[String]) -> Result<ExitCode> {
        check_size(cols, rows)?;
        if command.is_empty() {
            bail!("name the command to run after `--`");
        }
        let path = socket(&own_dir(Path::new(DIR))?, id)?;
        if let Some(listener) = listen(&path)? {
            spawn_holder(listener, &path, (cols, rows), command)?;
        }
        attach_to(&path)
    }

    pub fn attach(id: &str) -> Result<ExitCode> {
        attach_to(&socket(&own_dir(Path::new(DIR))?, id)?)
    }

    /// A listener on `path`, or none when a holder answers there already. A socket nobody
    /// answers is a gone holder's, and replaced.
    fn listen(path: &Path) -> Result<Option<UnixListener>> {
        match UnixListener::bind(path) {
            Ok(l) => Ok(Some(l)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                if UnixStream::connect(path).is_ok() {
                    return Ok(None);
                }
                std::fs::remove_file(path)?;
                Ok(Some(UnixListener::bind(path)?))
            }
            Err(e) => Err(e).context("listen for the session"),
        }
    }

    /// The holder, in a session of its own whose parent is gone, so it outlives this `exec`
    /// and can never take a terminal. Called with one thread, so the children may run freely.
    fn spawn_holder(
        listener: UnixListener,
        path: &Path,
        size: (u16, u16),
        command: &[String],
    ) -> Result<()> {
        // SAFETY: this process runs one thread here.
        match unsafe { libc::fork() } {
            -1 => Err(io::Error::last_os_error()).context("fork"),
            0 => {
                // SAFETY: in the first child: a new session, then the holder as its child.
                unsafe {
                    libc::setsid();
                    if libc::fork() != 0 {
                        libc::_exit(0);
                    }
                }
                quiet();
                let ended = hold(listener, path, size, command, &Config::default());
                std::process::exit(i32::from(ended.is_err()));
            }
            first => {
                let mut status = 0;
                // SAFETY: our own child, which exits at once.
                unsafe { libc::waitpid(first, &mut status, 0) };
                drop(listener);
                Ok(())
            }
        }
    }

    /// Stdio to /dev/null: the streams were the `exec`'s, which ends.
    fn quiet() {
        if let Ok(null) = File::options().read(true).write(true).open("/dev/null") {
            for fd in 0..3 {
                // SAFETY: duplicating an open fd onto stdio.
                unsafe { libc::dup2(null.as_raw_fd(), fd) };
            }
        }
    }

    fn attach_to(path: &Path) -> Result<ExitCode> {
        let stream = UnixStream::connect(path).context("no such session")?;
        relay(io::stdin(), io::stdout(), stream, HANGUP_AFTER);
        Ok(ExitCode::SUCCESS)
    }

    /// Bytes both ways between the host (`input`, `output`) and a holder, until either ends or
    /// the host is silent for `silence`. Returns then even with a thread blocked on a gone
    /// host: the process exits.
    pub fn relay(
        mut input: impl Read + Send + 'static,
        mut output: impl Write + Send + 'static,
        stream: UnixStream,
        silence: Duration,
    ) {
        let started = Instant::now();
        let heard = Arc::new(AtomicU64::new(0));
        let (done, ended) = mpsc::channel::<()>();
        if let Ok(mut to_holder) = stream.try_clone() {
            let (heard, done) = (heard.clone(), done.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match input.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            heard.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
                            if to_holder.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = done.send(());
            });
        }
        if let Ok(mut from_holder) = stream.try_clone() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 64 * 1024];
                loop {
                    match from_holder.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if output
                                .write_all(&buf[..n])
                                .and_then(|()| output.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = done.send(());
            });
        }
        loop {
            match ended.recv_timeout(Duration::from_millis(200)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    // The input thread may store a later moment than the one read here.
                    let quiet = (started.elapsed().as_millis() as u64)
                        .saturating_sub(heard.load(Ordering::SeqCst));
                    if quiet >= silence.as_millis() as u64 {
                        break;
                    }
                }
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
    }

    pub fn list() -> Result<ExitCode> {
        for (id, s) in sessions(Path::new(DIR)) {
            let exited = s.exited.map_or("-".to_string(), |c| c.to_string());
            println!("{id} {} {} {exited}", u8::from(s.busy), u8::from(s.viewed));
        }
        Ok(ExitCode::SUCCESS)
    }

    /// Each session in `dir` that answers, by id. A socket nobody answers is a gone holder's,
    /// and removed.
    pub fn sessions(dir: &Path) -> Vec<(String, State)> {
        sessions_aged(dir, STALE_AFTER)
    }

    /// [`sessions`], a socket nobody answers taken as gone once it is `stale` old.
    fn sessions_aged(dir: &Path, stale: Duration) -> Vec<(String, State)> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for e in entries.flatten() {
            let path = e.path();
            let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".sock"))
            else {
                continue;
            };
            if socket(dir, id).is_err() || !e.file_type().is_ok_and(|t| t.is_socket()) {
                continue;
            }
            match ask(&path, &Frame::Status) {
                Ok(Some(Frame::State(s))) => found.push((id.to_string(), s)),
                // One just bound refuses too, until it listens: only an old one is a gone
                // holder's.
                Err(e)
                    if e.kind() == io::ErrorKind::ConnectionRefused
                        && std::fs::symlink_metadata(&path)
                            .and_then(|m| m.modified())
                            .is_ok_and(|t| t.elapsed().is_ok_and(|a| a >= stale)) =>
                {
                    let _ = std::fs::remove_file(&path);
                }
                _ => {}
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    /// Send `frame` to the holder at `path` and read its one answer, or none once it closes.
    fn ask(path: &Path, frame: &Frame) -> io::Result<Option<Frame>> {
        let mut s = UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(&frame.encode())?;
        let mut d = Decoder::default();
        let mut buf = [0u8; 4096];
        loop {
            match d.next_frame() {
                Ok(Some(f)) => return Ok(Some(f)),
                Ok(None) => {}
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
            match s.read(&mut buf)? {
                0 => return Ok(None),
                n => d.push(&buf[..n]),
            }
        }
    }

    /// Hang up session `id`, or every session.
    pub fn close(id: Option<&str>) -> Result<ExitCode> {
        let dir = own_dir(Path::new(DIR))?;
        let ids: Vec<String> = match id {
            Some(id) => vec![id.to_string()],
            None => sessions(&dir).into_iter().map(|(id, _)| id).collect(),
        };
        for id in ids {
            let path = socket(&dir, &id)?;
            ask(&path, &Frame::Close).with_context(|| format!("close session {id}"))?;
        }
        Ok(ExitCode::SUCCESS)
    }

    fn code(status: ExitStatus) -> i32 {
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
    }

    fn winsize(cols: u16, rows: u16) -> libc::winsize {
        libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    fn open(cols: u16, rows: u16) -> io::Result<(OwnedFd, OwnedFd)> {
        let (mut master, mut slave) = (-1, -1);
        let ws = winsize(cols, rows);
        // SAFETY: two ints and a winsize that outlive the call.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openpty opened both, and nothing else owns them.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for fd in [&master, &slave] {
            // SAFETY: an fd this process owns.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((master, slave))
    }

    /// `program` in a session of its own whose controlling terminal is the pty's `slave`.
    fn spawn(program: &str, args: &[String], slave: &OwnedFd) -> io::Result<Child> {
        let mut c = Command::new(program);
        c.args(args)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?));
        // SAFETY: setsid and ioctl are async-signal-safe; std has made fd 0 the slave by now.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        c.spawn()
    }

    fn signal(group: i32, sig: libc::c_int) {
        // SAFETY: a signal to a process group; a gone one answers ESRCH.
        unsafe {
            libc::kill(group, sig);
        }
    }

    /// The processes in session `sid` (the shell's pid) as (pid, group). Read from
    /// `/proc/<pid>/stat`, which gVisor fills, where it answers no `tcgetpgrp` on a master
    /// this process doesn't control.
    fn in_session(sid: i32) -> Vec<(i32, i32)> {
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for e in procs.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
                continue;
            };
            // `pid (comm) state ppid pgrp session …`; the name may hold spaces and parens.
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let f: Vec<&str> = rest.split_whitespace().collect();
            if f.first() != Some(&"Z")
                && f.get(3).and_then(|s| s.parse::<i32>().ok()) == Some(sid)
                && let Some(g) = f.get(2).and_then(|s| s.parse::<i32>().ok())
            {
                found.push((pid, g));
            }
        }
        found
    }

    /// The process groups in the shell's session: each of its jobs', and the shell's own while
    /// it runs (`leader`): once it is reaped, its pid may be another's.
    fn session_groups(sid: i32, leader: bool) -> BTreeSet<i32> {
        let mut groups: BTreeSet<i32> = in_session(sid)
            .into_iter()
            .map(|(_, g)| g)
            .filter(|g| *g > 0)
            .collect();
        if leader {
            groups.insert(sid);
        }
        groups
    }

    /// Hang up every process group in the shell's session and the terminal's foreground job
    /// where the kernel names it, then kill them once the shell is gone or [`KILL_AFTER`]
    /// passes.
    fn hang_up(child: &mut Child, pid: i32, master: RawFd) {
        // SAFETY: the master is open until the holder ends.
        let foreground = unsafe { libc::tcgetpgrp(master) };
        let mut groups = session_groups(pid, true);
        if foreground > 0 {
            groups.insert(foreground);
        }
        for g in &groups {
            signal(-g, libc::SIGHUP);
        }
        let until = Instant::now() + KILL_AFTER;
        while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        groups.extend(session_groups(pid, true));
        for g in &groups {
            signal(-g, libc::SIGKILL);
        }
        let _ = child.wait();
    }

    enum Event {
        Conn(u64, UnixStream),
        Frame(u64, Frame),
        Gone(u64),
        Output(Vec<u8>),
        OutputEnded,
    }

    /// A connection: a viewer, or a `list` or `close` asking.
    struct Conn {
        out: Sender<Vec<u8>>,
        stream: UnixStream,
        writer: JoinHandle<()>,
    }

    impl Conn {
        fn send(&self, f: &Frame) {
            let _ = self.out.send(f.encode());
        }

        /// Let it go once it has written what it was sent.
        fn finish(self, within: Duration) {
            let _ = self.stream.shutdown(Shutdown::Read);
            drop(self.out);
            let until = Instant::now() + within;
            while !self.writer.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }

    /// The viewer: output waits in `queue` for credit.
    struct Viewer {
        conn: u64,
        sent: u64,
        acked: u64,
        queue: VecDeque<Frame>,
        queued: usize,
        /// Queued past this, it gets the screen again: [`BEHIND`] past the last screen sent.
        limit: usize,
        behind: bool,
        /// The shell's exit is queued for it.
        told_exit: bool,
    }

    impl Viewer {
        fn push(&mut self, f: Frame) {
            if let Frame::Output(b) = &f {
                self.queued += b.len();
            }
            self.queue.push_back(f);
        }
    }

    struct Holder {
        emulator: Emulator,
        master: OwnedFd,
        child: Option<Child>,
        pid: i32,
        input: Sender<Vec<u8>>,
        pending: Arc<AtomicUsize>,
        conns: HashMap<u64, Conn>,
        viewer: Option<Viewer>,
        /// The shell's status and when it exited.
        exited: Option<(i32, Instant)>,
        output_ended: bool,
        /// When the last viewer left, or the session started.
        unviewed: Instant,
        ended: bool,
    }

    /// Hold a session: run `command` on a pty of `size`, take connections on `listener`
    /// (at `path`, removed as the session ends), until it ends.
    pub fn hold(
        listener: UnixListener,
        path: &Path,
        (cols, rows): (u16, u16),
        command: &[String],
        cfg: &Config,
    ) -> Result<()> {
        let (master, slave) = open(cols, rows).context("open a pty")?;
        let mut emulator = Emulator::new(cols, rows, HISTORY)?;
        let (program, args) = command.split_first().context("no command")?;
        let child = match spawn(program, args, &slave) {
            Ok(c) => Some(c),
            Err(e) => {
                emulator.write(format!("sandbox pty: run {program}: {e}\r\n").as_bytes());
                None
            }
        };
        drop(slave);
        let (tx, rx) = mpsc::sync_channel(EVENTS);
        let stop = Arc::new(AtomicBool::new(false));
        {
            let (tx, stop) = (tx.clone(), stop.clone());
            std::thread::spawn(move || {
                for (id, conn) in (0u64..).zip(listener.incoming()) {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Ok(s) = conn
                        && tx.send(Event::Conn(id, s)).is_err()
                    {
                        return;
                    }
                }
            });
        }
        if child.is_some() {
            let (tx, from) = (tx.clone(), File::from(master.try_clone()?));
            std::thread::spawn(move || read_output(from, &tx));
        }
        let pending = Arc::new(AtomicUsize::new(0));
        let (input, inputs) = mpsc::channel::<Vec<u8>>();
        {
            let (to, pending) = (File::from(master.try_clone()?), pending.clone());
            std::thread::spawn(move || {
                let mut to = to;
                for chunk in inputs {
                    pending.fetch_sub(chunk.len(), Ordering::SeqCst);
                    if to.write_all(&chunk).is_err() {
                        return;
                    }
                }
            });
        }
        let pid = child.as_ref().map_or(0, |c| c.id() as i32);
        let mut h = Holder {
            emulator,
            master,
            exited: child.is_none().then(|| (127, Instant::now())),
            output_ended: child.is_none(),
            child,
            pid,
            input,
            pending,
            conns: HashMap::new(),
            viewer: None,
            unviewed: Instant::now(),
            ended: false,
        };
        while !h.ended {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(e) => h.on(e, &tx)?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            h.tick(cfg);
        }
        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(path);
        // Wakes the accept loop, which sees `stop`; the path is gone, so nothing else comes.
        let _ = UnixStream::connect(path);
        for (_, c) in h.conns.drain() {
            c.finish(FLUSH_WITHIN);
        }
        Ok(())
    }

    /// The pty's output as it comes, so the shell never waits on a viewer.
    fn read_output(mut from: File, tx: &SyncSender<Event>) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Event::Output(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // EIO: every holder of the slave is gone.
                Err(_) => break,
            }
        }
        let _ = tx.send(Event::OutputEnded);
    }

    /// Frames from connection `id`, until it ends or falls out of step.
    fn read_frames(id: u64, mut from: UnixStream, tx: &SyncSender<Event>) {
        let mut d = Decoder::default();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            d.push(&buf[..n]);
            loop {
                match d.next_frame() {
                    Ok(Some(f)) => {
                        if tx.send(Event::Frame(id, f)).is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = tx.send(Event::Gone(id));
                        return;
                    }
                }
            }
        }
        let _ = tx.send(Event::Gone(id));
    }

    impl Holder {
        fn on(&mut self, e: Event, tx: &SyncSender<Event>) -> Result<()> {
            match e {
                Event::Conn(id, stream) => {
                    let (out, outs) = mpsc::channel::<Vec<u8>>();
                    let mut to = stream.try_clone()?;
                    let writer = std::thread::spawn(move || {
                        for bytes in outs {
                            if to.write_all(&bytes).is_err() {
                                return;
                            }
                        }
                    });
                    let (from, tx) = (stream.try_clone()?, tx.clone());
                    std::thread::spawn(move || read_frames(id, from, &tx));
                    self.conns.insert(
                        id,
                        Conn {
                            out,
                            stream,
                            writer,
                        },
                    );
                }
                Event::Frame(id, f) => self.on_frame(id, f),
                Event::Gone(id) => self.drop_conn(id),
                Event::Output(bytes) => {
                    self.emulator.write(&bytes);
                    if let Some(v) = &mut self.viewer
                        && !v.behind
                    {
                        for f in Frame::outputs(&bytes) {
                            v.push(f);
                        }
                        if v.queued > v.limit {
                            // The screen comes again in place of all that waits, the exit
                            // after it.
                            v.behind = true;
                            v.queue.clear();
                            v.queued = 0;
                            v.told_exit = false;
                        }
                    }
                    self.flush();
                }
                Event::OutputEnded => {
                    self.output_ended = true;
                    self.tell_exit();
                }
            }
            Ok(())
        }

        fn on_frame(&mut self, id: u64, f: Frame) {
            let viewing = self.viewer.as_ref().is_some_and(|v| v.conn == id);
            match f {
                Frame::Hello {
                    protocol,
                    cols,
                    rows,
                } => {
                    if protocol != PROTOCOL {
                        if let Some(c) = self.conns.remove(&id) {
                            c.send(&Frame::Detached(Detached::Version));
                            c.finish(FLUSH_WITHIN);
                        }
                        return;
                    }
                    if let Some(old) = self.viewer.take()
                        && old.conn != id
                        && let Some(c) = self.conns.remove(&old.conn)
                    {
                        c.send(&Frame::Detached(Detached::Elsewhere));
                        c.finish(FLUSH_WITHIN);
                    }
                    self.resize(cols, rows);
                    self.viewer = Some(Viewer {
                        conn: id,
                        sent: 0,
                        acked: 0,
                        queue: VecDeque::new(),
                        queued: 0,
                        limit: BEHIND,
                        behind: false,
                        told_exit: false,
                    });
                    self.send_screen();
                    self.tell_exit();
                    self.flush();
                }
                Frame::Input(bytes) if viewing => {
                    let n = bytes.len();
                    if self.pending.fetch_add(n, Ordering::SeqCst) + n > MAX_PENDING {
                        self.pending.fetch_sub(n, Ordering::SeqCst);
                        self.drop_conn(id);
                        return;
                    }
                    let _ = self.input.send(bytes);
                }
                Frame::Resize { cols, rows } if viewing => self.resize(cols, rows),
                Frame::Ack(n) if viewing => {
                    if let Some(v) = &mut self.viewer {
                        v.acked = (v.acked + u64::from(n)).min(v.sent);
                    }
                    self.flush();
                }
                Frame::Ping if viewing => {}
                Frame::Status => {
                    let state = State {
                        busy: self.busy(),
                        viewed: self.viewer.is_some(),
                        exited: self.exited.map(|(c, _)| c),
                    };
                    if let Some(c) = self.conns.remove(&id) {
                        c.send(&Frame::State(state));
                        c.finish(FLUSH_WITHIN);
                    }
                }
                Frame::Close => {
                    self.end_session();
                    if let Some(c) = self.conns.remove(&id) {
                        c.finish(FLUSH_WITHIN);
                    }
                    self.ended = true;
                }
                // A frame only a holder sends, or a viewer's before its Hello.
                _ => self.drop_conn(id),
            }
        }

        fn drop_conn(&mut self, id: u64) {
            if self.viewer.as_ref().is_some_and(|v| v.conn == id) {
                self.viewer = None;
                self.unviewed = Instant::now();
            }
            if let Some(c) = self.conns.remove(&id) {
                c.finish(Duration::ZERO);
            }
        }

        fn resize(&mut self, cols: u16, rows: u16) {
            let ws = winsize(cols, rows);
            // SAFETY: the master is open until the holder ends.
            unsafe {
                libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &ws);
            }
            let _ = self.emulator.resize(cols, rows);
        }

        /// The screen as it is, after a reset, ahead of what is queued.
        fn send_screen(&mut self) {
            let screen = self.emulator.replay().unwrap_or_default();
            let Some(v) = &mut self.viewer else {
                return;
            };
            v.push(Frame::Reset);
            for f in Frame::outputs(&screen) {
                v.push(f);
            }
            v.limit = v.queued + BEHIND;
            v.behind = false;
        }

        /// Send what fits the viewer's credit, in order; a viewer behind that has caught up
        /// gets the screen again.
        fn flush(&mut self) {
            if self
                .viewer
                .as_ref()
                .is_some_and(|v| v.behind && v.queue.is_empty() && v.sent == v.acked)
            {
                self.send_screen();
                self.queue_exit();
            }
            let Some(v) = &mut self.viewer else {
                return;
            };
            let Some(c) = self.conns.get(&v.conn) else {
                return;
            };
            while let Some(f) = v.queue.front() {
                if let Frame::Output(b) = f {
                    let room = u64::from(WINDOW).saturating_sub(v.sent - v.acked);
                    if b.len() as u64 > room {
                        break;
                    }
                    v.sent += b.len() as u64;
                    v.queued -= b.len();
                }
                if let Some(f) = v.queue.pop_front() {
                    c.send(&f);
                }
            }
            if v.queued < v.limit.saturating_sub(BEHIND) {
                v.limit = v.queued + BEHIND;
            }
        }

        /// The shell's exit for the viewer, once its output has all been read, after the screen
        /// it is owed (never ahead of a resync), once.
        fn queue_exit(&mut self) {
            if !self.output_ended {
                return;
            }
            if let (Some((code, _)), Some(v)) = (self.exited, &mut self.viewer)
                && !v.behind
                && !v.told_exit
            {
                v.push(Frame::Exit(code));
                v.told_exit = true;
            }
        }

        fn tell_exit(&mut self) {
            self.queue_exit();
            self.flush();
        }

        /// A process besides the shell runs in its session: a job (an agent, a build).
        fn busy(&self) -> bool {
            self.exited.is_none() && in_session(self.pid).iter().any(|(p, _)| *p != self.pid)
        }

        fn end_session(&mut self) {
            if let Some(mut child) = self.child.take() {
                if self.exited.is_none() {
                    hang_up(&mut child, self.pid, self.master.as_raw_fd());
                    self.exited = Some((HUNG_UP, Instant::now()));
                } else {
                    for g in session_groups(self.pid, false) {
                        signal(-g, libc::SIGKILL);
                    }
                }
            }
            self.output_ended = true;
            self.tell_exit();
        }

        fn tick(&mut self, cfg: &Config) {
            if self.exited.is_none()
                && let Some(child) = &mut self.child
                && let Ok(Some(status)) = child.try_wait()
            {
                self.exited = Some((code(status), Instant::now()));
                // What the shell left running in its session is hung up, as when a terminal
                // closes; its output then ends.
                for g in session_groups(self.pid, false) {
                    signal(-g, libc::SIGHUP);
                }
                self.tell_exit();
            }
            // What ignores the hangup and holds the terminal open keeps its output from ending:
            // the exit is told once the drain is over.
            if let Some((_, at)) = self.exited
                && !self.output_ended
                && at.elapsed() >= DRAIN
            {
                self.output_ended = true;
                self.tell_exit();
            }
            match self.exited {
                Some((_, at)) if at.elapsed() >= cfg.tombstone && self.viewer.is_none() => {
                    self.end_session();
                    self.ended = true;
                }
                None if self.viewer.is_none()
                    && self.unviewed.elapsed() >= cfg.idle
                    && !self.busy() =>
                {
                    self.end_session();
                    self.ended = true;
                }
                _ => {}
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Mutex;

        use super::*;

        const LONG: Duration = Duration::from_secs(600);

        struct Session {
            dir: tempfile::TempDir,
            path: PathBuf,
            ended: JoinHandle<Result<()>>,
        }

        fn start(command: &[&str], cfg: Config) -> Session {
            let dir = tempfile::tempdir().unwrap();
            let path = socket(dir.path(), &"a".repeat(32)).unwrap();
            let listener = listen(&path).unwrap().unwrap();
            let command: Vec<String> = command.iter().map(|s| s.to_string()).collect();
            let p = path.clone();
            let ended = std::thread::spawn(move || hold(listener, &p, (80, 24), &command, &cfg));
            Session { dir, path, ended }
        }

        fn long() -> Config {
            Config {
                tombstone: LONG,
                idle: LONG,
            }
        }

        /// A viewer: frames out, and what came back.
        struct View {
            to: UnixStream,
            got: Arc<Mutex<Vec<Frame>>>,
        }

        fn view(s: &Session, protocol: u16) -> View {
            let to = UnixStream::connect(&s.path).unwrap();
            let got = Arc::new(Mutex::new(Vec::new()));
            let (mut from, g) = (to.try_clone().unwrap(), got.clone());
            std::thread::spawn(move || {
                let mut d = Decoder::default();
                let mut buf = [0u8; 64 * 1024];
                while let Ok(n) = from.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    d.push(&buf[..n]);
                    while let Ok(Some(f)) = d.next_frame() {
                        g.lock().unwrap().push(f);
                    }
                }
            });
            let mut v = View { to, got };
            v.send(Frame::Hello {
                protocol,
                cols: 80,
                rows: 24,
            });
            v
        }

        impl Drop for View {
            /// The connection closes, though its reader holds a clone.
            fn drop(&mut self) {
                let _ = self.to.shutdown(Shutdown::Both);
            }
        }

        impl View {
            fn send(&mut self, f: Frame) {
                self.to.write_all(&f.encode()).unwrap();
            }

            /// The output since the last reset, as text.
            fn screen(&self) -> String {
                let got = self.got.lock().unwrap();
                let from = got
                    .iter()
                    .rposition(|f| *f == Frame::Reset)
                    .map_or(0, |i| i + 1);
                let mut out = Vec::new();
                for f in &got[from..] {
                    if let Frame::Output(b) = f {
                        out.extend_from_slice(b);
                    }
                }
                String::from_utf8_lossy(&out).into_owned()
            }

            fn output_len(&self) -> usize {
                self.got
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|f| if let Frame::Output(b) = f { b.len() } else { 0 })
                    .sum()
            }

            fn has(&self, f: &Frame) -> bool {
                self.got.lock().unwrap().contains(f)
            }

            fn wait(&self, what: &str, ok: impl Fn(&View) -> bool) {
                let until = Instant::now() + Duration::from_secs(10);
                while !ok(self) {
                    let screen = self.screen();
                    let tail = screen.get(screen.len().saturating_sub(300)..).unwrap_or("");
                    assert!(
                        Instant::now() < until,
                        "no {what}: {} bytes, ending {tail:?}",
                        self.output_len()
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }

        fn status(s: &Session) -> State {
            match ask(&s.path, &Frame::Status).unwrap() {
                Some(Frame::State(st)) => st,
                other => panic!("{other:?}"),
            }
        }

        /// Whether a process whose command line holds `marker` runs (zombies have none).
        fn running(marker: &str) -> bool {
            std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
                std::fs::read(e.path().join("cmdline")).is_ok_and(|c| {
                    String::from_utf8_lossy(&c)
                        .replace('\0', " ")
                        .contains(marker)
                })
            })
        }

        fn gone(marker: &str) -> bool {
            let until = Instant::now() + Duration::from_secs(5);
            while running(marker) {
                if Instant::now() > until {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            true
        }

        #[test]
        fn a_viewer_gets_the_screen_then_the_output_and_its_input_reaches_the_shell() {
            let s = start(
                &["sh", "-c", "echo before; read l; echo got:$l; sleep 1000"],
                long(),
            );
            let mut v = view(&s, PROTOCOL);
            v.wait("a reset", |v| v.has(&Frame::Reset));
            v.wait("the output so far", |v| v.screen().contains("before"));
            v.send(Frame::Input(b"hi\n".to_vec()));
            v.wait("the answer", |v| v.screen().contains("got:hi"));
            v.send(Frame::Close);
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn the_session_outlives_its_viewer_and_the_next_gets_the_screen() {
            let marker = "sleep 1000.11";
            let s = start(&["sh", "-c", &format!("echo kept; {marker}")], long());
            let v = view(&s, PROTOCOL);
            v.wait("the output", |v| v.screen().contains("kept"));
            drop(v);
            std::thread::sleep(Duration::from_millis(200));
            assert!(running(marker), "the shell lives on without a viewer");
            assert!(!status(&s).viewed);
            let v = view(&s, PROTOCOL);
            v.wait("the screen again", |v| v.screen().contains("kept"));
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
            assert!(gone(marker), "close hangs up the shell's job");
            assert!(!s.path.exists(), "the socket goes with the session");
            drop(s.dir);
        }

        #[test]
        fn a_second_viewer_takes_over() {
            let s = start(&["sleep", "1000.22"], long());
            let first = view(&s, PROTOCOL);
            first.wait("a reset", |v| v.has(&Frame::Reset));
            let mut second = view(&s, PROTOCOL);
            first.wait("its release", |v| {
                v.has(&Frame::Detached(Detached::Elsewhere))
            });
            second.wait("a reset", |v| v.has(&Frame::Reset));
            second.send(Frame::Close);
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn a_viewer_of_another_protocol_is_let_go_and_the_session_lives() {
            let s = start(&["sleep", "1000.33"], long());
            let v = view(&s, PROTOCOL + 1);
            v.wait("a refusal", |v| v.has(&Frame::Detached(Detached::Version)));
            assert!(status(&s).exited.is_none());
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn output_waits_for_credit_and_a_viewer_behind_gets_the_screen_again() {
            // The output starts once the viewer is there to fall behind.
            let s = start(
                &[
                    "sh",
                    "-c",
                    "read go; head -c 3000000 /dev/zero | tr '\\0' x; echo; echo END; sleep 1000",
                ],
                long(),
            );
            let mut v = view(&s, PROTOCOL);
            v.wait("a reset", |v| v.has(&Frame::Reset));
            v.send(Frame::Input(b"go\n".to_vec()));
            let window = WINDOW as usize;
            // Full but for less than a frame: a frame goes whole or waits.
            let full = window - luoto_shared::pty::MAX_OUTPUT;
            v.wait("a window of output", |v| v.output_len() > full);
            std::thread::sleep(Duration::from_millis(300));
            assert!(v.output_len() <= window, "nothing past the window");
            // Caught up: the rest went by meanwhile, so the screen comes again.
            while !v.screen().contains("END") {
                let n = v.output_len();
                v.send(Frame::Ack(n as u32));
                std::thread::sleep(Duration::from_millis(50));
            }
            let resets = v
                .got
                .lock()
                .unwrap()
                .iter()
                .filter(|f| **f == Frame::Reset)
                .count();
            assert!(resets >= 2, "the screen sent again");
            v.send(Frame::Close);
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn an_exit_is_kept_for_a_viewer_that_comes_later() {
            let s = start(&["sh", "-c", "echo bye; exit 7"], long());
            let until = Instant::now() + Duration::from_secs(10);
            while status(&s).exited.is_none() {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(status(&s).exited, Some(7));
            let mut v = view(&s, PROTOCOL);
            v.wait("the exit", |v| v.has(&Frame::Exit(7)));
            assert!(v.screen().contains("bye"));
            v.send(Frame::Close);
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn an_exit_is_told_though_a_job_left_holds_the_terminal() {
            let marker = "sleep 1000.121";
            // The job ignores the hangup, so the terminal stays open after the shell exits.
            let s = start(
                &["sh", "-c", &format!("trap '' HUP; {marker} & exit 4")],
                long(),
            );
            let v = view(&s, PROTOCOL);
            let until = Instant::now() + DRAIN + Duration::from_secs(5);
            while !v.has(&Frame::Exit(4)) {
                assert!(Instant::now() < until, "no exit told");
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(running(marker));
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
            assert!(gone(marker), "closing ends what the shell left");
        }

        #[test]
        fn a_job_makes_the_session_busy_and_a_bare_shell_doesnt() {
            let s = start(&["sh", "-c", "sleep 1000.44; true"], long());
            let until = Instant::now() + Duration::from_secs(10);
            while !status(&s).busy {
                assert!(Instant::now() < until, "a job counts");
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
            assert!(gone("sleep 1000.44"));

            let bare = start(&["sleep", "1000.55"], long());
            std::thread::sleep(Duration::from_millis(300));
            assert!(!status(&bare).busy);
            let mut c = UnixStream::connect(&bare.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            bare.ended.join().unwrap().unwrap();
        }

        #[test]
        fn nobody_viewing_and_no_job_ends_the_session_and_a_job_keeps_it() {
            let quick = Config {
                tombstone: LONG,
                idle: Duration::from_millis(300),
            };
            let bare = start(&["sleep", "1000.66"], quick);
            bare.ended.join().unwrap().unwrap();
            assert!(gone("sleep 1000.66"));

            let quick = Config {
                tombstone: LONG,
                idle: Duration::from_millis(300),
            };
            let busy = start(&["sh", "-c", "sleep 1000.77; true"], quick);
            std::thread::sleep(Duration::from_millis(1500));
            assert!(!busy.ended.is_finished(), "a job keeps it");
            let mut c = UnixStream::connect(&busy.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            busy.ended.join().unwrap().unwrap();
        }

        #[test]
        fn a_frame_out_of_step_lets_only_that_connection_go() {
            let s = start(&["sleep", "1000.88"], long());
            let mut bad = UnixStream::connect(&s.path).unwrap();
            bad.write_all(&[9, 0, 0, 0, 0]).unwrap();
            let mut buf = [0u8; 8];
            bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(bad.read(&mut buf).unwrap(), 0, "closed");
            assert!(status(&s).exited.is_none());
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn a_command_that_wont_run_says_why_to_its_viewer() {
            let s = start(&["/no/such/program"], long());
            let v = view(&s, PROTOCOL);
            v.wait("the exit", |v| v.has(&Frame::Exit(127)));
            assert!(
                v.screen().contains("run /no/such/program"),
                "{}",
                v.screen()
            );
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn sessions_lists_those_that_answer_and_clears_a_gone_ones_socket() {
            let s = start(&["sleep", "1000.99"], long());
            let stale = s.dir.path().join(format!("{}.sock", "b".repeat(32)));
            drop(UnixListener::bind(&stale).unwrap());
            // Too new to be taken for gone: it may be one about to listen.
            assert_eq!(sessions(s.dir.path()).len(), 1);
            assert!(stale.exists());
            let found = sessions_aged(s.dir.path(), Duration::ZERO);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].0, "a".repeat(32));
            assert!(!stale.exists());
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn an_attach_ends_on_the_hosts_silence_while_the_session_lives() {
            let s = start(&["sleep", "1000.111"], long());
            let stream = UnixStream::connect(&s.path).unwrap();
            let (host_in, _keep) = std::io::pipe().unwrap();
            let started = Instant::now();
            relay(host_in, std::io::sink(), stream, Duration::from_millis(300));
            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(status(&s).exited.is_none());
            let mut c = UnixStream::connect(&s.path).unwrap();
            c.write_all(&Frame::Close.encode()).unwrap();
            s.ended.join().unwrap().unwrap();
        }

        #[test]
        fn ids_and_folders_are_refused_unless_plain() {
            let dir = tempfile::tempdir().unwrap();
            assert!(socket(dir.path(), "../x").is_err());
            assert!(socket(dir.path(), &"A".repeat(32)).is_err());
            let open = dir.path().join("open");
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(&open)
                .unwrap();
            assert!(own_dir(&open).is_err());
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path(), &link).unwrap();
            assert!(own_dir(&link).is_err());
            assert!(own_dir(&dir.path().join("new")).is_ok());
        }
    }
}

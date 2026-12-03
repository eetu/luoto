//! `sandbox pty`: a terminal in the env for `luoto ui`. The pty is held here, at the env's end
//! of an `exec -i`, so a session whose host side is gone still hangs up: at stdin's end, at a
//! frame out of step, or after `HANGUP_AFTER` without a frame (`luoto_shared::pty`). Output is
//! read only within the credit the host grants, so a slow browser holds up the shell in the
//! env, never a write to the host.

use std::process::ExitCode;

use anyhow::Result;

/// Run `command` on a pty of `cols` by `rows`, its input framed on stdin and its output raw on
/// stdout; with `check`, only say this helper has `pty`.
#[cfg(target_os = "linux")]
pub fn run(cols: u16, rows: u16, check: bool, command: &[String]) -> Result<ExitCode> {
    if check {
        return Ok(ExitCode::SUCCESS);
    }
    let code = linux::serve(
        command,
        (cols, rows),
        std::io::stdin(),
        std::io::stdout(),
        luoto_shared::pty::HANGUP_AFTER,
    )?;
    Ok(ExitCode::from(code.clamp(0, 255) as u8))
}

#[cfg(not(target_os = "linux"))]
pub fn run(_cols: u16, _rows: u16, _check: bool, _command: &[String]) -> Result<ExitCode> {
    anyhow::bail!("`sandbox pty` runs only in an env")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeSet, VecDeque};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use luoto_shared::pty::{Decoder, Frame, SIZES, WINDOW};

    /// Input not yet taken by the terminal past which the session ends.
    const MAX_PENDING: usize = 4 * 1024 * 1024;
    /// How long output is still sent once the child exits: what the terminal holds, as credit
    /// returns, and no longer what a process left behind keeps writing.
    const DRAIN: Duration = Duration::from_secs(5);
    /// Between the hangup and the kill.
    const KILL_AFTER: Duration = Duration::from_secs(2);
    /// The exit status of a session hung up.
    pub const HUNG_UP: i32 = 129;

    struct State {
        sent: u64,
        acked: u64,
        last_frame: Instant,
        /// Why the session hangs up.
        hangup: Option<&'static str>,
        pending: VecDeque<Vec<u8>>,
        pending_bytes: usize,
        /// The child exited at this time: output drains until [`DRAIN`] after it.
        exited: Option<Instant>,
        output_done: bool,
    }

    struct Shared {
        state: Mutex<State>,
        cv: Condvar,
    }

    impl Shared {
        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn hang(&self, why: &'static str) {
            let mut s = self.lock();
            s.hangup.get_or_insert(why);
            self.cv.notify_all();
        }
    }

    /// Run `command` on a pty of `size`, framed input from `input`, raw output to `output`;
    /// the child's exit status, or [`HUNG_UP`].
    pub fn serve<R, W>(
        command: &[String],
        (cols, rows): (u16, u16),
        input: R,
        output: W,
        silence: Duration,
    ) -> Result<i32>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        if !SIZES.contains(&cols) || !SIZES.contains(&rows) {
            bail!("a terminal of {cols}x{rows}");
        }
        let Some((program, args)) = command.split_first() else {
            bail!("name the command to run after `--`");
        };
        let (master, slave) = open(cols, rows).context("open a pty")?;
        let mut child = spawn(program, args, &slave).with_context(|| format!("run {program}"))?;
        drop(slave);
        let pid = child.id() as i32;
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                sent: 0,
                acked: 0,
                last_frame: Instant::now(),
                hangup: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                exited: None,
                output_done: false,
            }),
            cv: Condvar::new(),
        });
        let fd = master.as_raw_fd();
        {
            let sh = shared.clone();
            std::thread::spawn(move || read_frames(input, fd, &sh));
        }
        {
            let (sh, to) = (shared.clone(), File::from(master.try_clone()?));
            std::thread::spawn(move || write_input(to, &sh));
        }
        {
            let (sh, from) = (shared.clone(), File::from(master.try_clone()?));
            std::thread::spawn(move || send_output(from, output, &sh));
        }

        let mut s = shared.lock();
        loop {
            if let Some(status) = child.try_wait()? {
                s.exited = Some(Instant::now());
                shared.cv.notify_all();
                let until = Instant::now() + DRAIN + Duration::from_millis(100);
                while !s.output_done && Instant::now() < until {
                    s = shared.cv.wait_timeout(s, until - Instant::now()).unwrap().0;
                }
                drop(s);
                // What the child left running in its session is hung up, as when a terminal
                // closes.
                for g in session_groups(pid) {
                    signal(-g, libc::SIGHUP);
                }
                return Ok(code(status));
            }
            let why = s
                .hangup
                .or_else(|| (s.last_frame.elapsed() >= silence).then_some("nothing from the host"));
            if let Some(why) = why {
                s.hangup.get_or_insert(why);
                shared.cv.notify_all();
                drop(s);
                eprintln!("sandbox pty: hung up: {why}");
                hang_up(&mut child, pid, fd);
                return Ok(HUNG_UP);
            }
            s = shared
                .cv
                .wait_timeout(s, Duration::from_millis(50))
                .unwrap()
                .0;
        }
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

    /// The process groups in the session the child leads (`sid`, its pid): its own and each of
    /// its jobs'. Read from `/proc/<pid>/stat`, which gVisor fills, where it answers no
    /// `tcgetpgrp` on a master this process doesn't control.
    fn session_groups(sid: i32) -> BTreeSet<i32> {
        let mut groups = BTreeSet::from([sid]);
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return groups;
        };
        for e in procs.flatten() {
            let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
                continue;
            };
            // `pid (comm) state ppid pgrp session …`; the name may hold spaces and parens.
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let f: Vec<&str> = rest.split_whitespace().collect();
            if f.get(3).and_then(|s| s.parse::<i32>().ok()) == Some(sid)
                && let Some(g) = f.get(2).and_then(|s| s.parse::<i32>().ok())
                && g > 0
            {
                groups.insert(g);
            }
        }
        groups
    }

    /// Hang up every process group in the child's session (a job of an interactive shell has
    /// one of its own) and the terminal's foreground job where the kernel names it, then kill
    /// them once the child is gone or [`KILL_AFTER`] passes.
    fn hang_up(child: &mut Child, pid: i32, master: RawFd) {
        // SAFETY: the master is open until this process exits.
        let foreground = unsafe { libc::tcgetpgrp(master) };
        let mut groups = session_groups(pid);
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
        groups.extend(session_groups(pid));
        for g in &groups {
            signal(-g, libc::SIGKILL);
        }
        let _ = child.wait();
    }

    /// Frames from the host: input queued for the terminal, sizes, credit and pings. Never
    /// waits on the terminal, so credit and pings get through while input waits.
    fn read_frames(mut input: impl Read, master: RawFd, sh: &Shared) {
        let mut decoder = Decoder::default();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match input.read(&mut buf) {
                Ok(0) => return sh.hang("the host went away"),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return sh.hang("the host went away"),
            };
            decoder.push(&buf[..n]);
            loop {
                let frame = match decoder.next_frame() {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(_) => return sh.hang("a frame out of step"),
                };
                let mut s = sh.lock();
                s.last_frame = Instant::now();
                match frame {
                    Frame::Input(bytes) => {
                        if s.pending_bytes + bytes.len() > MAX_PENDING {
                            drop(s);
                            return sh.hang("input the terminal doesn't read");
                        }
                        s.pending_bytes += bytes.len();
                        s.pending.push_back(bytes);
                    }
                    Frame::Resize { cols, rows } => {
                        let ws = winsize(cols, rows);
                        // SAFETY: the master is open until this process exits.
                        unsafe {
                            libc::ioctl(master, libc::TIOCSWINSZ, &ws);
                        }
                    }
                    Frame::Ack(n) => s.acked = (s.acked + u64::from(n)).min(s.sent),
                    Frame::Ping => {}
                }
                sh.cv.notify_all();
            }
        }
    }

    /// Input to the terminal, in the order it came.
    fn write_input(mut to: File, sh: &Shared) {
        loop {
            let chunk = {
                let mut s = sh.lock();
                loop {
                    if s.hangup.is_some() || s.exited.is_some() {
                        return;
                    }
                    if let Some(c) = s.pending.pop_front() {
                        s.pending_bytes -= c.len();
                        break c;
                    }
                    s = sh.cv.wait(s).unwrap_or_else(|e| e.into_inner());
                }
            };
            if to.write_all(&chunk).is_err() {
                return;
            }
        }
    }

    /// Output to the host, read only while less than [`WINDOW`] of it waits to be
    /// acknowledged; once the child exits, until the terminal holds no more or [`DRAIN`] passes.
    fn send_output(mut from: File, mut out: impl Write, sh: &Shared) {
        let mut buf = vec![0u8; 16 * 1024];
        let finish = |sh: &Shared| {
            sh.lock().output_done = true;
            sh.cv.notify_all();
        };
        loop {
            let room = {
                let mut s = sh.lock();
                loop {
                    if s.hangup.is_some() || s.exited.is_some_and(|t| t.elapsed() >= DRAIN) {
                        drop(s);
                        return finish(sh);
                    }
                    let room = u64::from(WINDOW).saturating_sub(s.sent - s.acked);
                    if room > 0 {
                        break room as usize;
                    }
                    s = sh
                        .cv
                        .wait_timeout(s, Duration::from_millis(100))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            };
            let exited = sh.lock().exited;
            let mut poll = libc::pollfd {
                fd: from.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd that outlives the call.
            let ready = unsafe { libc::poll(&mut poll, 1, 50) };
            if ready == 0 {
                if exited.is_some() {
                    return finish(sh);
                }
                continue;
            }
            let take = room.min(buf.len());
            let n = match from.read(&mut buf[..take]) {
                Ok(0) => return finish(sh),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // EIO: every holder of the slave is gone.
                Err(_) => return finish(sh),
            };
            if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                sh.hang("the host went away");
                return finish(sh);
            }
            sh.lock().sent += n as u64;
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::{PipeWriter, pipe};
        use std::thread::JoinHandle;

        use super::*;

        struct Session {
            input: Option<PipeWriter>,
            out: Arc<Mutex<Vec<u8>>>,
            ended: JoinHandle<i32>,
        }

        fn start(command: &[&str], size: (u16, u16), silence: Duration) -> Session {
            let (from_host, input) = pipe().unwrap();
            let (to_host, output) = pipe().unwrap();
            let out = Arc::new(Mutex::new(Vec::new()));
            {
                let out = out.clone();
                std::thread::spawn(move || {
                    let mut to_host = to_host;
                    let mut buf = [0u8; 64 * 1024];
                    while let Ok(n) = to_host.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        out.lock().unwrap().extend_from_slice(&buf[..n]);
                    }
                });
            }
            let command: Vec<String> = command.iter().map(|s| s.to_string()).collect();
            let ended = std::thread::spawn(move || {
                serve(&command, size, from_host, output, silence).unwrap()
            });
            Session {
                input: Some(input),
                out,
                ended,
            }
        }

        impl Session {
            fn send(&mut self, f: Frame) {
                self.input.as_mut().unwrap().write_all(&f.encode()).unwrap();
            }

            fn text(&self) -> String {
                String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
            }

            fn len(&self) -> usize {
                self.out.lock().unwrap().len()
            }

            fn wait_for(&self, needle: &str) {
                let until = Instant::now() + Duration::from_secs(10);
                while !self.text().contains(needle) {
                    assert!(Instant::now() < until, "no {needle:?} in {:?}", self.text());
                    std::thread::sleep(Duration::from_millis(20));
                }
            }

            fn end(self) -> i32 {
                self.ended.join().unwrap()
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

        const LONG: Duration = Duration::from_secs(60);

        #[test]
        fn input_reaches_the_child_and_its_status_comes_back() {
            let mut s = start(&["sh", "-c", "read l; echo got:$l; exit 7"], (80, 24), LONG);
            s.send(Frame::Input(b"hi\n".to_vec()));
            s.wait_for("got:hi");
            assert_eq!(s.end(), 7);
        }

        #[test]
        fn a_resize_reaches_the_terminal() {
            let mut s = start(
                &["sh", "-c", "stty size; read x; stty size"],
                (80, 24),
                LONG,
            );
            s.wait_for("24 80");
            s.send(Frame::Resize {
                cols: 132,
                rows: 43,
            });
            s.send(Frame::Input(b"\n".to_vec()));
            s.wait_for("43 132");
            assert_eq!(s.end(), 0);
        }

        /// The job ignores the hangup and has a group of its own: only a kill that finds its
        /// group (by the session, where gVisor names no foreground job) ends it.
        #[test]
        fn the_hosts_end_ends_the_shell_and_its_foreground_job() {
            let marker = "sleep 1000.101";
            let mut s = start(
                &["bash", "-c", "set -m; nohup sleep 1000.101; echo after"],
                (80, 24),
                LONG,
            );
            wait_running(marker);
            drop(s.input.take());
            assert_eq!(s.end(), HUNG_UP);
            assert!(gone(marker));
        }

        #[test]
        fn silence_hangs_up() {
            let marker = "sleep 1000.202";
            let s = start(&["sleep", "1000.202"], (80, 24), Duration::from_millis(300));
            let started = Instant::now();
            assert_eq!(s.end(), HUNG_UP);
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(gone(marker));
        }

        #[test]
        fn a_frame_out_of_step_hangs_up() {
            let mut s = start(&["sleep", "1000.303"], (80, 24), LONG);
            s.input
                .as_mut()
                .unwrap()
                .write_all(&[9, 0, 0, 0, 0])
                .unwrap();
            assert_eq!(s.end(), HUNG_UP);
            assert!(gone("sleep 1000.303"));
        }

        #[test]
        fn output_waits_for_credit() {
            let mut s = start(&["head", "-c", "2000000", "/dev/zero"], (80, 24), LONG);
            let window = WINDOW as usize;
            let until = Instant::now() + Duration::from_secs(10);
            while s.len() < window {
                assert!(Instant::now() < until, "only {} bytes", s.len());
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(s.len(), window, "nothing past the window");
            s.send(Frame::Ack(WINDOW));
            while s.len() <= window {
                assert!(Instant::now() < until, "no more after an ack");
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(s.len(), 2 * window);
            s.send(Frame::Ping);
            drop(s.input.take());
            s.end();
        }

        #[test]
        fn a_background_process_holding_the_terminal_keeps_no_session_open() {
            let marker = "sleep 1000.404";
            let s = start(&["sh", "-c", "sleep 1000.404 & exit 3"], (80, 24), LONG);
            let started = Instant::now();
            assert_eq!(s.end(), 3);
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(gone(marker), "what it left in its group goes with it");
        }

        fn wait_running(marker: &str) {
            let until = Instant::now() + Duration::from_secs(10);
            while !running(marker) {
                assert!(Instant::now() < until, "{marker} never started");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// The window fills, the child writes the rest into the terminal and exits: the rest
        /// still reaches the host once credit returns.
        #[test]
        fn the_tail_left_in_the_terminal_reaches_the_host_as_credit_returns() {
            let marker = "528000 /dev/zero; echo END";
            let mut s = start(
                &["sh", "-c", "head -c 528000 /dev/zero; echo END"],
                (80, 24),
                LONG,
            );
            let window = WINDOW as usize;
            let until = Instant::now() + Duration::from_secs(10);
            while s.len() < window || running(marker) {
                assert!(Instant::now() < until, "{} bytes so far", s.len());
                std::thread::sleep(Duration::from_millis(20));
            }
            // The session sees its child gone (it looks every 50 ms) with the window full.
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(s.len(), window);
            s.send(Frame::Ack(WINDOW));
            let out = s.out.clone();
            assert_eq!(s.end(), 0);
            // `echo` ends with \n, which the terminal sends as \r\n.
            let until = Instant::now() + Duration::from_secs(5);
            while out.lock().unwrap().len() < 528_005 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            let out = out.lock().unwrap();
            assert_eq!(out.len(), 528_005);
            assert!(out.ends_with(b"END\r\n"));
        }

        #[test]
        fn a_hangup_ignored_ends_in_a_kill() {
            let marker = "sleep 1000.505";
            let mut s = start(&["sh", "-c", "trap '' HUP; sleep 1000.505"], (80, 24), LONG);
            wait_running(marker);
            let hung = Instant::now();
            drop(s.input.take());
            assert_eq!(s.end(), HUNG_UP);
            assert!(hung.elapsed() >= KILL_AFTER - Duration::from_millis(100));
            assert!(gone(marker));
        }

        #[test]
        fn input_the_terminal_doesnt_read_past_the_cap_hangs_up() {
            let marker = "sleep 1000.606";
            // Raw, so the terminal keeps what it isn't read rather than drop a long line.
            let mut s = start(
                &["sh", "-c", "stty raw -echo; sleep 1000.606"],
                (80, 24),
                LONG,
            );
            wait_running(marker);
            let mut input = s.input.take().unwrap();
            // Kept open: only the cap can hang this session up. Once it has, nothing reads.
            let writer = std::thread::spawn(move || {
                let paste = vec![b'x'; MAX_PENDING * 2];
                for f in Frame::inputs(&paste) {
                    if input.write_all(&f.encode()).is_err() {
                        break;
                    }
                }
                input
            });
            let until = Instant::now() + Duration::from_secs(20);
            while !s.ended.is_finished() {
                assert!(Instant::now() < until, "no hangup past the cap");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(s.end(), HUNG_UP);
            drop(writer.join());
            assert!(gone(marker));
        }

        #[test]
        fn credit_for_what_was_never_sent_counts_for_nothing() {
            let mut s = start(
                &["sh", "-c", "sleep 0.5; head -c 2000000 /dev/zero"],
                (80, 24),
                LONG,
            );
            s.send(Frame::Ack(u32::MAX));
            let window = WINDOW as usize;
            let until = Instant::now() + Duration::from_secs(10);
            while s.len() < window {
                assert!(Instant::now() < until, "only {} bytes", s.len());
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(s.len(), window, "nothing past the window");
            drop(s.input.take());
            assert_eq!(s.end(), HUNG_UP);
        }

        #[test]
        fn a_size_out_of_range_or_no_command_is_refused() {
            let none = |cmd: &[String], size| {
                serve(cmd, size, std::io::empty(), std::io::sink(), LONG).is_err()
            };
            assert!(none(&["true".to_string()], (0, 24)));
            assert!(none(&["true".to_string()], (80, 1001)));
            assert!(none(&[], (80, 24)));
        }
    }
}

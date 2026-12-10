//! Container runtime driver: shells out to a Docker-compatible CLI (podman or docker) and
//! keeps the per-runtime differences in one place. Everything the CLI needs is expressed as a
//! [`RunSpec`] or a network/volume call; nothing else talks to the runtime.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use shared::provision::{As, Outcome, Step};

use crate::config::GlobalConfig;
use crate::names;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Podman,
    Docker,
    /// Apple's `container` CLI: every container is a VM of its own, so there is no shared VM
    /// to manage, no OCI runtime to pick, no ID map and no pinned address.
    Apple,
}

#[derive(Clone, Debug)]
pub struct Runtime {
    pub bin: String,
    pub flavor: Flavor,
    pub connection: Option<String>,
    /// The machine's API socket, used instead of the connection's SSH while it exists.
    pub api: Option<std::path::PathBuf>,
}

#[derive(Default, Clone, Debug)]
pub struct RunSpec {
    pub name: String,
    pub image: String,
    pub hostname: Option<String>,
    /// Networks in order; the first is the primary. `Some(ip)` pins the address.
    pub networks: Vec<(String, Option<Ipv4Addr>)>,
    pub dns: Vec<String>,
    pub add_hosts: Vec<(String, String)>,
    pub env: Vec<(String, String)>,
    /// (volume, target, read-only)
    pub mounts: Vec<(String, String, bool)>,
    /// How mounts made later under a volume of `mounts` pass, by its target: `rshared` (both
    /// ways) or `rslave` (into the container only); podman.
    pub propagation: Vec<(String, &'static str)>,
    /// Devices of the host the container may use, as `--device` takes them; podman and
    /// Docker.
    pub devices: Vec<String>,
    /// Folders of the runtime's side, writable, as (folder, target, propagation): how mounts
    /// made later under the folder pass (`rshared`, `rslave`); podman and Docker.
    pub shared_binds: Vec<(String, String, &'static str)>,
    /// One folder of a volume, read-only, as (volume, folder, target); podman, and Docker 26 or
    /// later ([`Runtime::mounts_folders`]).
    pub folder_mounts: Vec<(String, String, String)>,
    /// Folders of this machine (or, for umpio's VM, of the VM), read-only, as (folder, target).
    pub binds: Vec<(String, String)>,
    pub ports: Vec<(u16, u16)>,
    pub labels: Vec<(String, String)>,
    pub cap_drop_all: bool,
    pub cap_add: Vec<String>,
    pub entrypoint: Option<String>,
    pub cmd: Vec<String>,
    pub user: Option<String>,
    pub ulimits: Vec<String>,
    pub sysctls: Vec<String>,
    pub tmpfs: Vec<String>,
    pub read_only: bool,
    pub memory: Option<String>,
    /// With `memory`, its memory is never swapped (podman and Docker: swap limited to the
    /// memory limit; Apple's VMs have no swap device).
    pub no_swap: bool,
    pub cpus: Option<f64>,
    /// OCI runtime binary (e.g. the runsc wrapper).
    pub oci_runtime: Option<String>,
    /// Podman: map container IDs 0..65536 to this intermediate ID onward, so the container's
    /// root is neither the user that owns podman nor shared with other containers.
    pub id_map: Option<u32>,
    pub restart: Option<String>,
    pub security_opts: Vec<String>,
    /// The most of the container's log podman keeps, in MB. Docker keeps the daemon's own
    /// log driver and its settings.
    pub log_mb: Option<u32>,
    /// Unix sockets the container publishes on the host, as (host path, container path);
    /// Apple only.
    pub published_sockets: Vec<(String, String)>,
    /// Arguments added to the container VM's kernel command line; Apple only.
    pub kernel_args: Vec<String>,
}

/// The state (`running`, `exited`, …) of every umpio container, read in one call.
#[derive(Debug, Default, Clone)]
pub struct States {
    by_name: HashMap<String, String>,
    /// umpio's VM is stopped: nothing in it runs or can be asked about.
    pub vm_stopped: bool,
}

impl States {
    pub(crate) fn parse(ps: &str) -> Self {
        let by_name = ps
            .lines()
            .filter_map(|l| l.trim().split_once(' '))
            .map(|(name, state)| (name.to_string(), state.trim().to_string()))
            .collect();
        States {
            by_name,
            vm_stopped: false,
        }
    }

    pub fn running(&self, name: &str) -> bool {
        self.by_name.get(name).is_some_and(|s| s == "running")
    }

    pub fn exists(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// An env's dev and gate container states, `absent` for one that doesn't exist. A stopped
    /// env's gate may be gone (Apple's `down` removes it): it reads as its dev container does.
    pub fn env(&self, env: &str) -> (String, String) {
        if self.vm_stopped {
            return ("stopped".into(), "stopped".into());
        }
        let state = |c: String| {
            self.by_name
                .get(&c)
                .map_or_else(|| "absent".into(), String::clone)
        };
        let (dev, gate) = (state(names::dev(env)), state(names::gate(env)));
        if gate == "absent" && dev != "absent" && dev != "running" {
            return (dev.clone(), dev);
        }
        (dev, gate)
    }
}

/// `UMPIO_TRACE=1` prints every runtime call: when it started (since the first call) and how
/// long it took. Arguments are safe to show: secrets travel on stdin, never argv.
/// Run `cmd` with its stdin closed, giving `each` what it prints as it comes (`true` for
/// stderr); `each` returning false kills it.
pub fn stream_command(
    cmd: Command,
    each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
) -> Result<ExitStatus> {
    stream_watched_command(cmd, each, None)
}

/// What kills a command that may hang without a word: asked every `.0` on a thread of its
/// own, the function answering true.
pub type Watch<'a> = (std::time::Duration, &'a (dyn Fn() -> bool + Sync));

/// [`stream_command`], also killed when `watch` says so.
fn stream_watched_command(
    mut cmd: Command,
    each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
    watch: Option<Watch>,
) -> Result<ExitStatus> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run {}", cmd.get_program().to_string_lossy()))?;
    let out = child.stdout.take().context("stdout")?;
    let err = child.stderr.take().context("stderr")?;
    let child = std::sync::Mutex::new(child);
    fn pump(
        mut r: impl std::io::Read,
        is_err: bool,
        each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
        child: &std::sync::Mutex<std::process::Child>,
    ) {
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => return,
                Ok(n) if !each(is_err, &buf[..n]) => {
                    let _ = child.lock().map(|mut c| c.kill());
                    return;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
    let (done, ended) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        if let Some((tick, stop)) = watch {
            let child = &child;
            s.spawn(move || {
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = ended.recv_timeout(tick)
                {
                    if stop() {
                        let _ = child.lock().map(|mut c| c.kill());
                        return;
                    }
                }
            });
        }
        s.spawn(|| pump(err, true, each, &child));
        pump(out, false, each, &child);
        drop(done);
    });
    let mut child = child
        .into_inner()
        .map_err(|_| anyhow::anyhow!("child lock"))?;
    Ok(child.wait()?)
}

fn traced<T>(args: &[std::ffi::OsString], f: impl FnOnce() -> T) -> T {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    if crate::from_luoto::var("TRACE").is_none() {
        return f();
    }
    let start = *START.get_or_init(std::time::Instant::now);
    let t = std::time::Instant::now();
    let out = f();
    let mut line: String = args
        .iter()
        .map(|a| a.to_string_lossy().replace('\n', " "))
        .collect::<Vec<_>>()
        .join(" ");
    if line.len() > 110 {
        line.truncate(line.floor_char_boundary(110));
        line.push('…');
    }
    eprintln!(
        "[{:>6.2}s +{:.2}s] {line}",
        (t - start).as_secs_f64(),
        t.elapsed().as_secs_f64()
    );
    out
}

/// A call [`Runtime::run_limited`] gave up on at its time limit.
#[derive(Debug)]
pub struct NoAnswer {
    runtime: &'static str,
    secs: u64,
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} gave no answer within {} s", self.runtime, self.secs)
    }
}

impl std::error::Error for NoAnswer {}

/// An exec that a dev container's helper refused as one older than this CLI: it lacks the
/// subcommand, as an env left running across an upgrade does until `up` refills its tools.
#[derive(Debug)]
pub struct OlderHelper {
    pub env: String,
    pub flavor: Flavor,
}

impl std::fmt::Display for OlderHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env = &self.env;
        write!(f, "env `{env}` has an older umpio's helper: {}", self.fix())
    }
}

impl std::error::Error for OlderHelper {}

impl OlderHelper {
    /// The `up` that updates the helper: on Apple's `container` it stops the dev container to
    /// refill its tools volume.
    pub fn fix(&self) -> String {
        let fix = format!("`umpio up -e {}` updates it", self.env);
        if self.flavor == Flavor::Apple {
            format!("{fix}, restarting the env (what runs in it stops)")
        } else {
            fix
        }
    }
}

/// Why `env` can't run what this CLI runs in it before its helper is new, and the `up` that
/// brings it.
pub fn older_helper(env: &str, flavor: Flavor) -> String {
    OlderHelper {
        env: env.into(),
        flavor,
    }
    .to_string()
}

/// The env whose dev container `args`, an [`Exec`], run the helper in, and the subcommand they
/// give it.
fn helper_call<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> Option<(String, String)> {
    let mut rest = args.iter().map(|a| a.as_ref().to_str());
    if rest.next()?? != "exec" {
        return None;
    }
    let container = loop {
        match rest.next()?? {
            "-i" | "-t" => {}
            "-u" | "-w" | "-e" => {
                rest.next()?;
            }
            c => break c,
        }
    };
    if rest.next()?? != shared::SANDBOX {
        return None;
    }
    let sub = rest.next()??;
    Some((names::env_of_dev(container)?.to_string(), sub.to_string()))
}

/// How much of a spawned command's stderr [`StderrHead`] keeps.
const STDERR_HEAD: u64 = 4096;

/// Run `$1` with `sh -c` in Docker's daemon's mount namespace, from a privileged container
/// with the host's PIDs: the host's own (PID 1's), or, where the container's user namespace
/// isn't the host's (rootless Docker, RootlessKit's), that of the `dockerd` sharing it.
const DOCKER_NAMESPACE: &str = r#"me=$(readlink /proc/self/ns/user); t=1
if [ "$(readlink /proc/1/ns/user 2>/dev/null)" != "$me" ]; then
  t=; for p in $(pidof dockerd); do [ "$(readlink /proc/$p/ns/user)" = "$me" ] && t=$p; done
  [ -n "$t" ] || { echo "no dockerd in this container's user namespace" >&2; exit 1; }
fi
exec nsenter -t "$t" -m -- sh -c "$1""#;

/// What a spawned command writes to stderr: its first bytes kept, the rest read and dropped so
/// it never waits on a full pipe. Enough for [`Runtime::older_helper_said`].
pub struct StderrHead(std::thread::JoinHandle<String>);

impl StderrHead {
    pub fn read(stderr: impl std::io::Read + Send + 'static) -> Self {
        StderrHead(std::thread::spawn(move || {
            use std::io::Read;
            let mut stderr = stderr;
            let mut head = Vec::new();
            let _ = (&mut stderr).take(STDERR_HEAD).read_to_end(&mut head);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            String::from_utf8_lossy(&head).into_owned()
        }))
    }

    /// What it kept, once the pipe closes within `within`; else itself, to ask again.
    pub fn kept(self, within: std::time::Duration) -> Result<String, Self> {
        let until = std::time::Instant::now() + within;
        while !self.0.is_finished() {
            if std::time::Instant::now() >= until {
                return Err(self);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(self.0.join().unwrap_or_default())
    }
}

fn which(bin: &str) -> bool {
    version_of(bin).is_some()
}

/// What `bin --version` prints, asked once a process: the watcher and `umpio ui` load their
/// context again on every look. A binary of another name (a runtime changed in config.toml)
/// is asked anew; one that failed is asked again.
fn version_of(bin: &str) -> Option<String> {
    static SEEN: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    if let Some(v) = SEEN.lock().ok().and_then(|m| m.get(bin).cloned()) {
        return Some(v);
    }
    let args = [std::ffi::OsString::from("--version")];
    let out = traced(&args, || {
        Command::new(bin)
            .args(&args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
    })
    .ok()
    .filter(|o| o.status.success())?;
    let v = String::from_utf8_lossy(&out.stdout).into_owned();
    if let Ok(mut m) = SEEN.lock() {
        m.insert(bin.to_string(), v.clone());
    }
    Some(v)
}

impl Runtime {
    pub fn from_config(global: &GlobalConfig) -> Result<Self> {
        let bin = match &global.runtime {
            Some(b) => b.clone(),
            None if which("podman") => "podman".into(),
            None if which("docker") => "docker".into(),
            None => {
                bail!("no container runtime found; `umpio setup` lists what umpio runs on")
            }
        };
        let flavor = Self::flavor_of(&bin);
        let api = (flavor == Flavor::Podman
            && crate::machine::is_umpio(global.connection.as_deref()))
        .then(crate::machine::api_socket)
        .flatten();
        Ok(Runtime {
            bin,
            flavor,
            connection: global.connection.clone(),
            api,
        })
    }

    /// Podman or Apple's `container` by name or by what `--version` prints; anything else is
    /// Docker-compatible.
    fn flavor_of(bin: &str) -> Flavor {
        if bin.contains("podman") {
            return Flavor::Podman;
        }
        let base = std::path::Path::new(bin).file_name();
        if base.is_some_and(|b| b == "container") {
            return Flavor::Apple;
        }
        let version = version_of(bin).unwrap_or_default().to_lowercase();
        if version.contains("podman") {
            Flavor::Podman
        } else if version.contains("container cli") {
            Flavor::Apple
        } else {
            Flavor::Docker
        }
    }

    pub fn name(&self) -> &'static str {
        match self.flavor {
            Flavor::Podman => "podman",
            Flavor::Docker => "docker",
            Flavor::Apple => "container",
        }
    }

    /// Whether `stderr`, what `args` printed, is an older helper's answer: `args` run the helper
    /// in a dev container with a subcommand it says (in clap's words) it doesn't have. Every
    /// call that reads an exec's stderr asks, so any command names the `up` that fixes it.
    pub fn older_helper_said<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        stderr: &str,
    ) -> Option<OlderHelper> {
        let (env, sub) = helper_call(args)?;
        stderr
            .contains(&format!("unrecognized subcommand '{sub}'"))
            .then_some(OlderHelper {
                env,
                flavor: self.flavor,
            })
    }

    pub fn command(&self) -> Command {
        let mut c = Command::new(&self.bin);
        if self.flavor == Flavor::Apple {
            return c;
        }
        // The forwarded API socket skips an SSH handshake per call (about 50 ms each) and the
        // VM's sshd limits on parallel connections (port forwards open many).
        if let Some(sock) = self.api.as_ref().filter(|s| s.exists()) {
            c.arg("--url").arg(format!("unix://{}", sock.display()));
            return c;
        }
        if let Some(conn) = &self.connection {
            match self.flavor {
                Flavor::Podman => c.args(["--connection", conn]),
                Flavor::Docker => c.args(["--context", conn]),
                Flavor::Apple => &mut c,
            };
        }
        c
    }

    /// Run and capture stdout; stderr becomes the error message.
    pub fn run<I, S>(&self, args: I) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        let out = traced(&args, || {
            self.command().args(&args).stdin(Stdio::null()).output()
        })
        .with_context(|| format!("run {}", self.bin))?;
        if !out.status.success() {
            if let Some(o) = self.older_helper_said(&args, &String::from_utf8_lossy(&out.stderr)) {
                return Err(o.into());
            }
            let shown: Vec<String> = args
                .iter()
                .take(3)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            bail!(
                "{} {} failed: {}",
                self.name(),
                shown.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn succeeds<I, S>(&self, args: I) -> bool
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        traced(&args, || {
            self.command()
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
    }

    /// Run with `input` on stdin (secrets and control messages never go on argv).
    pub fn run_stdin<I, S>(&self, args: I, input: &[u8]) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        let out = traced(&args, || -> Result<std::process::Output> {
            let mut child = self
                .command()
                .args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("run {}", self.bin))?;
            child
                .stdin
                .take()
                .context("stdin")?
                .write_all(input)
                .context("write to runtime stdin")?;
            Ok(child.wait_with_output()?)
        })?;
        if !out.status.success() {
            if let Some(o) = self.older_helper_said(&args, &String::from_utf8_lossy(&out.stderr)) {
                return Err(o.into());
            }
            bail!(
                "{}{}",
                String::from_utf8_lossy(&out.stderr).trim(),
                String::from_utf8_lossy(&out.stdout).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Run with `input` on stdin (none: no stdin), its stdout and stderr read as they come while
    /// the input is written: how it ended, whatever its exit. An error only when the runtime
    /// can't be started.
    pub fn call<I, S>(&self, args: I, input: Option<&[u8]>) -> Result<Outcome>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        traced(&args, || -> Result<Outcome> {
            let mut child = self
                .command()
                .args(&args)
                .stdin(if input.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("run {}", self.bin))?;
            let out = std::thread::scope(|s| {
                if let (Some(mut stdin), Some(input)) = (child.stdin.take(), input) {
                    // A command that ends without reading it all only closes the pipe early.
                    s.spawn(move || {
                        let _ = stdin.write_all(input);
                    });
                }
                child.wait_with_output()
            })?;
            let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            if !out.status.success()
                && let Some(o) = self.older_helper_said(&args, &stderr)
            {
                stderr = o.to_string();
            }
            Ok(Outcome {
                ran: true,
                code: out.status.code(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr,
                ..Default::default()
            })
        })
    }

    /// Start with stdin, stdout and stderr piped (a terminal of `umpio ui`), in a process group
    /// of its own so a Ctrl-C to its parent reaches it only as its stdin closing; killed when
    /// dropped. Its caller reads stdout and stderr as they come.
    pub fn spawn_piped<I, S>(&self, args: I) -> std::io::Result<tokio::process::Child>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut c = tokio::process::Command::from(self.command());
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        c.process_group(0);
        c.spawn()
    }

    /// Run attached to the terminal.
    pub fn interactive<I, S>(&self, args: I) -> Result<ExitStatus>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        Ok(self.command().args(args).status()?)
    }

    /// [`run`](Self::run) for a command whose output and time the sandbox decides: given up on
    /// (and killed) after `limit`, or once its stdout passes `cap` bytes.
    pub fn run_limited<I, S>(
        &self,
        args: I,
        limit: std::time::Duration,
        cap: usize,
    ) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.limited(args, None, limit, cap)
            .map(|out| String::from_utf8_lossy(&out).into_owned())
    }

    /// [`run_limited`](Self::run_limited) for output that may not be text: its bytes.
    pub fn run_limited_bytes<I, S>(
        &self,
        args: I,
        limit: std::time::Duration,
        cap: usize,
    ) -> Result<Vec<u8>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.limited(args, None, limit, cap)
    }

    /// [`run_stdin`](Self::run_stdin) given up on (and killed) once `limit` passes after
    /// `input` is written, or once its stdout passes `cap` bytes: for a container that may stop
    /// answering.
    pub fn run_stdin_limited<I, S>(
        &self,
        args: I,
        input: &[u8],
        limit: std::time::Duration,
        cap: usize,
    ) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.limited(args, Some(input), limit, cap)
            .map(|out| String::from_utf8_lossy(&out).into_owned())
    }

    fn limited<I, S>(
        &self,
        args: I,
        input: Option<&[u8]>,
        limit: std::time::Duration,
        cap: usize,
    ) -> Result<Vec<u8>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        use std::io::Read;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        traced(&args, || -> Result<Vec<u8>> {
            let mut child = self
                .command()
                .args(&args)
                .stdin(if input.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("run {}", self.bin))?;
            if let Some(input) = input {
                // Dropped once written: the command reads to its end.
                child
                    .stdin
                    .take()
                    .context("stdin")?
                    .write_all(input)
                    .context("write to runtime stdin")?;
            }
            let over = Arc::new(AtomicBool::new(false));
            let read = |pipe: Option<Box<dyn Read + Send>>, over: Option<Arc<AtomicBool>>| {
                std::thread::spawn(move || {
                    let mut v = Vec::new();
                    if let Some(p) = pipe {
                        let _ = p.take(cap as u64 + 1).read_to_end(&mut v);
                    }
                    if v.len() > cap
                        && let Some(o) = over
                    {
                        o.store(true, Ordering::Relaxed);
                    }
                    v
                })
            };
            let out = read(
                child.stdout.take().map(|p| Box::new(p) as _),
                Some(over.clone()),
            );
            let err = read(child.stderr.take().map(|p| Box::new(p) as _), None);
            let deadline = std::time::Instant::now() + limit;
            let status = loop {
                if let Some(s) = child.try_wait()? {
                    break s;
                }
                let late = std::time::Instant::now() >= deadline;
                if late || over.load(Ordering::Relaxed) {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Something it started may hold the pipes: their threads end with it.
                    if late {
                        return Err(NoAnswer {
                            runtime: self.name(),
                            secs: limit.as_secs(),
                        }
                        .into());
                    }
                    bail!("{} wrote more than {cap} bytes", self.name());
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            let out = out.join().unwrap_or_default();
            let err = err.join().unwrap_or_default();
            if out.len() > cap {
                bail!("{} wrote more than {cap} bytes", self.name());
            }
            if !status.success() {
                let err = String::from_utf8_lossy(&err[..err.len().min(cap)]);
                if let Some(o) = self.older_helper_said(&args, &err) {
                    return Err(o.into());
                }
                // A control socket's refusal is a JSON body on stdout, which `ctl::call` reads
                // from this message.
                let out = String::from_utf8_lossy(&out);
                let body = Some(out.trim()).filter(|o| o.starts_with('{'));
                let said: Vec<&str> = [Some(err.trim()), body]
                    .into_iter()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .collect();
                if said.is_empty() {
                    bail!("{} failed: {status}, saying nothing", self.name());
                }
                bail!("{} failed: {}", self.name(), said.join(" "));
            }
            Ok(out)
        })
    }

    /// Run with stdout and stderr read as they come: `each` gets every chunk and whether it
    /// came from stderr. When `each` returns false the command is killed.
    pub fn stream<I, S>(
        &self,
        args: I,
        each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
    ) -> Result<ExitStatus>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.stream_with(args, each, None)
    }

    /// [`stream`](Self::stream) for a command that may hang without a word, killed when
    /// `watch` says so.
    pub fn stream_watched<I, S>(
        &self,
        args: I,
        each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
        watch: Watch,
    ) -> Result<ExitStatus>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.stream_with(args, each, Some(watch))
    }

    fn stream_with<I, S>(
        &self,
        args: I,
        each: &(dyn Fn(bool, &[u8]) -> bool + Sync),
        watch: Option<Watch>,
    ) -> Result<ExitStatus>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let args: Vec<std::ffi::OsString> =
            args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        // What an exec of the helper prints first on stderr, for an older one's answer.
        let head = std::sync::Mutex::new(Vec::new());
        let kept = helper_call(&args).map(|_| &head);
        let each = |to_err: bool, chunk: &[u8]| {
            if to_err && let Some(mut h) = kept.and_then(|k| k.lock().ok()) {
                let room = (STDERR_HEAD as usize).saturating_sub(h.len());
                h.extend_from_slice(&chunk[..room.min(chunk.len())]);
            }
            each(to_err, chunk)
        };
        let status = traced(&args, || {
            let mut cmd = self.command();
            cmd.args(&args);
            stream_watched_command(cmd, &each, watch)
        })?;
        if !status.success() {
            let head = head.lock().map(|h| h.clone()).unwrap_or_default();
            if let Some(o) = self.older_helper_said(&args, &String::from_utf8_lossy(&head)) {
                return Err(o.into());
            }
        }
        Ok(status)
    }

    /// Pull `image` as a step: a first pull can take minutes on a slow network, and the
    /// spinner's line shows the runtime's latest.
    pub fn pull(&self, image: &str) -> Result<()> {
        // Apple's CLI pulls only through `image pull`, and unpacks every platform of an index
        // unless told which: containers run on arm64 there.
        let args: &[&str] = match self.flavor {
            Flavor::Apple => &[
                "image",
                "pull",
                "--progress",
                "plain",
                "--platform",
                "linux/arm64",
                image,
            ],
            _ => &["pull", image],
        };
        let status = crate::progress::step(
            &format!("pulling {}", crate::text::short_digests(image)),
            || crate::progress::tool(self, args, &|_| {}),
        )?;
        if !status.success() {
            bail!("pulling {image} failed");
        }
        Ok(())
    }

    /// Whether a container can mount one folder of a volume: Docker from 26 on.
    pub fn mounts_folders(&self) -> bool {
        static DOCKER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        match self.flavor {
            Flavor::Podman => true,
            Flavor::Apple => false,
            Flavor::Docker => *DOCKER.get_or_init(|| {
                self.run(["version", "--format", "{{.Server.Version}}"])
                    .ok()
                    .and_then(|v| v.trim().split('.').next()?.parse::<u32>().ok())
                    .is_some_and(|major| major >= 26)
            }),
        }
    }

    pub fn version(&self) -> Result<String> {
        version_of(&self.bin)
            .map(|v| v.trim().to_string())
            .with_context(|| format!("`{} --version` failed", self.bin))
    }

    /// Every umpio container's state from one `ps`, for what asks about many containers
    /// (each call is a round trip into the VM). The vault, gates and dev containers all carry
    /// the role label; podman (5, 6) and docker print the same `.State` words as inspect's
    /// `.State.Status`.
    pub fn states(&self) -> Result<States> {
        if self.flavor == Flavor::Apple {
            let out = self.run(["ls", "-a", "--format", "json"])?;
            return Ok(States {
                by_name: apple_states(&out)?,
                vm_stopped: false,
            });
        }
        let role = format!("label={}", names::LABEL_ROLE);
        match self.run([
            "ps",
            "-a",
            "--filter",
            &role,
            "--format",
            "{{.Names}} {{.State}}",
        ]) {
            Ok(out) => Ok(States::parse(&out)),
            Err(_) if crate::machine::stopped(self) => Ok(States {
                vm_stopped: true,
                ..Default::default()
            }),
            Err(e) => Err(e),
        }
    }

    pub fn container_state(&self, name: &str) -> Option<String> {
        if self.flavor == Flavor::Apple {
            let out = self.run(["inspect", name]).ok()?;
            return apple_inspect(&out, "").map(|(state, _)| state);
        }
        self.run([
            "container",
            "inspect",
            "--format",
            "{{.State.Status}}",
            name,
        ])
        .ok()
        .map(|s| s.trim().to_string())
    }

    /// State and one label in a single call; None when the container doesn't exist.
    pub fn container_state_label(&self, name: &str, label: &str) -> Option<(String, String)> {
        if self.flavor == Flavor::Apple {
            let out = self.run(["inspect", name]).ok()?;
            return apple_inspect(&out, label);
        }
        let out = self
            .run([
                "container",
                "inspect",
                "--format",
                &format!("{{{{.State.Status}}}}\t{{{{index .Config.Labels \"{label}\"}}}}"),
                name,
            ])
            .ok()?;
        state_label(&out)
    }

    /// Each of `names` that is there: its state and when it last started (empty where the
    /// runtime doesn't say), from one call; none when the runtime doesn't answer. A container
    /// started again has another start.
    pub fn starts(&self, names: &[String]) -> HashMap<String, (String, String)> {
        if self.flavor == Flavor::Apple {
            return self
                .run(["ls", "-a", "--format", "json"])
                .map(|out| apple_starts(&out, names))
                .unwrap_or_default();
        }
        let mut args: Vec<String> = [
            "container",
            "inspect",
            "--format",
            "{{.Name}}\t{{.State.Status}}\t{{.State.StartedAt}}",
        ]
        .map(String::from)
        .into();
        args.extend(names.iter().cloned());
        // One that isn't there fails the call, and the others are printed all the same.
        self.call(&args, None)
            .map(|o| parse_starts(&o.stdout, names))
            .unwrap_or_default()
    }

    /// The image IDs of `images`, in their order; `None` unless every one is there.
    pub fn image_ids(&self, images: &[String]) -> Option<Vec<String>> {
        if self.flavor == Flavor::Apple {
            let out = self
                .run(
                    ["image", "inspect"]
                        .into_iter()
                        .map(String::from)
                        .chain(images.iter().cloned()),
                )
                .ok()?;
            return apple_image_ids(&out, images);
        }
        let out = self
            .run(
                ["image", "inspect", "--format", "{{.Id}}"]
                    .into_iter()
                    .map(String::from)
                    .chain(images.iter().cloned()),
            )
            .ok()?;
        let ids: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        (ids.len() == images.len()).then_some(ids)
    }

    pub fn image_exists(&self, image: &str) -> bool {
        self.succeeds(["image", "inspect", image])
    }

    pub fn network_exists(&self, name: &str) -> bool {
        self.succeeds(["network", "inspect", name])
    }

    pub fn volume_exists(&self, name: &str) -> bool {
        self.succeeds(["volume", "inspect", name])
    }

    /// Where volume `name` keeps its files, as the runtime's own side sees it (in umpio's
    /// VM, a folder of the VM).
    pub fn volume_folder(&self, name: &str) -> Result<String> {
        let out = self.run(["volume", "inspect", "--format", "{{.Mountpoint}}", name])?;
        let folder = out.trim();
        if !folder.starts_with('/') {
            bail!("volume {name} has no folder");
        }
        Ok(folder.to_string())
    }

    /// Whether this runtime's containers can take mounts made later in a volume's folder:
    /// podman in umpio's VM or on this machine (Linux), and Docker, whose daemon's mount
    /// namespace a privileged container reaches, rootless Docker's included, unless
    /// [`Runtime::sysbox`].
    pub fn propagates_mounts(&self) -> bool {
        match self.flavor {
            Flavor::Podman => {
                crate::machine::is_umpio(self.connection.as_deref())
                    || (self.connection.is_none() && cfg!(target_os = "linux"))
            }
            Flavor::Docker => !self.sysbox(),
            Flavor::Apple => false,
        }
    }

    /// Whether Docker runs its containers under Sysbox (its default runtime `sysbox-runc`, as
    /// Docker Desktop's Enhanced Container Isolation sets): each in a user namespace of its
    /// own, none sharing the VM's (`--pid=host` is refused).
    pub fn sysbox(&self) -> bool {
        static SYSBOX: Mutex<BTreeMap<String, bool>> = Mutex::new(BTreeMap::new());
        if self.flavor != Flavor::Docker {
            return false;
        }
        if let Some(known) = SYSBOX.lock().unwrap().get(&self.bin) {
            return *known;
        }
        let sysbox = self
            .run(["info", "--format", "{{.DefaultRuntime}}"])
            .is_ok_and(|r| r.trim() == "sysbox-runc");
        SYSBOX.lock().unwrap().insert(self.bin.clone(), sysbox);
        sysbox
    }

    /// Run `script` with `sh -c` in the mount namespace containers start from: rootless
    /// podman's own (where it runs rootless), or Docker's daemon's, from a privileged
    /// container of `image` (which has `nsenter` and `pidof`); its stdout. Only where
    /// [`Runtime::propagates_mounts`].
    pub fn in_runtime_namespace(&self, script: &str, image: &str) -> Result<String> {
        if !self.propagates_mounts() {
            bail!("{} can't pass a mount into a container", self.name());
        }
        if self.flavor == Flavor::Docker {
            return self.run([
                "run",
                "--rm",
                "--privileged",
                "--pid=host",
                "--network",
                "none",
                "--entrypoint",
                "sh",
                image,
                "-c",
                DOCKER_NAMESPACE,
                "sh",
                script,
            ]);
        }
        if crate::machine::is_umpio(self.connection.as_deref()) {
            let line = ["podman", "unshare", "sh", "-c", script]
                .map(crate::text::sh_quote)
                .join(" ");
            return crate::machine::ssh(&self.bin, &line);
        }
        #[cfg(unix)]
        // SAFETY: no arguments, no failure.
        let root = unsafe { libc::geteuid() } == 0;
        #[cfg(not(unix))]
        let root = false;
        let args: Vec<std::ffi::OsString> = if root {
            vec!["sh".into(), "-c".into(), script.into()]
        } else {
            vec![
                self.bin.clone().into(),
                "unshare".into(),
                "sh".into(),
                "-c".into(),
                script.into(),
            ]
        };
        let out = traced(&args, || {
            Command::new(&args[0])
                .args(&args[1..])
                .stdin(Stdio::null())
                .output()
        })
        .context("podman unshare")?;
        if !out.status.success() {
            bail!(
                "podman unshare failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The labels the runtime takes: Apple's rejects one with an empty value, which reads the
    /// same as a missing one.
    fn kept<'a>(
        &self,
        labels: &'a [(String, String)],
    ) -> impl Iterator<Item = &'a (String, String)> + use<'a> {
        let apple = self.flavor == Flavor::Apple;
        labels.iter().filter(move |(_, v)| !apple || !v.is_empty())
    }

    /// Create the volume unless it exists; true when it was created.
    pub fn create_volume(&self, name: &str, labels: &[(String, String)]) -> Result<bool> {
        if self.volume_exists(name) {
            return Ok(false);
        }
        let mut args = vec!["volume".to_string(), "create".into()];
        for (k, v) in self.kept(labels) {
            args.push("--label".into());
            args.push(format!("{k}={v}"));
        }
        args.push(name.into());
        self.run(args).map(|_| true)
    }

    /// Every network's addresses a dial from this machine must not reach, as (network, subnet):
    /// [`subnets`](Self::subnets), and on Apple each network's IPv6 prefix too.
    #[cfg(unix)]
    pub fn container_nets(&self) -> Result<Vec<(String, String)>> {
        if self.flavor == Flavor::Apple {
            let out = self.run(["network", "list", "--format", "json"])?;
            let mut nets = apple_subnets(&out)?;
            nets.extend(apple_v6_subnets(&out)?);
            return Ok(nets);
        }
        self.subnets()
    }

    /// Every network's subnets, as (network, subnet).
    pub fn subnets(&self) -> Result<Vec<(String, String)>> {
        if self.flavor == Flavor::Apple {
            return apple_subnets(&self.run(["network", "list", "--format", "json"])?);
        }
        let names = self.run(["network", "ls", "--format", "{{.Name}}"])?;
        let names: Vec<&str> = names
            .lines()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .collect();
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["network", "inspect"];
        args.extend(names);
        let v: Value = serde_json::from_str(&self.run(args)?).context("network inspect JSON")?;
        let mut out = Vec::new();
        for net in v.as_array().into_iter().flatten() {
            let name = net["name"].as_str().or(net["Name"].as_str()).unwrap_or("");
            for s in net["subnets"].as_array().into_iter().flatten() {
                if let Some(sub) = s["subnet"].as_str() {
                    out.push((name.to_string(), sub.to_string()));
                }
            }
            for s in net["IPAM"]["Config"].as_array().into_iter().flatten() {
                if let Some(sub) = s["Subnet"].as_str() {
                    out.push((name.to_string(), sub.to_string()));
                }
            }
        }
        Ok(out)
    }

    /// A network with no route out. `route_via` installs a default route to that address in
    /// every container on the network (podman); Docker gets it from a helper later. Apple's is
    /// host-only, its gateway the subnet's first address.
    pub fn create_internal_network(
        &self,
        name: &str,
        subnet: &str,
        gateway: &str,
        route_via: Option<&str>,
        labels: &[(String, String)],
    ) -> Result<()> {
        if self.network_exists(name) {
            return Ok(());
        }
        let mut args: Vec<String> = vec![
            "network".into(),
            "create".into(),
            "--internal".into(),
            "--subnet".into(),
            subnet.into(),
        ];
        if self.flavor != Flavor::Apple {
            args.extend(["--gateway".into(), gateway.into()]);
        }
        match self.flavor {
            Flavor::Apple => {}
            Flavor::Podman => {
                args.push("--disable-dns".into());
                if let Some(r) = route_via {
                    args.push("--route".into());
                    args.push(format!("0.0.0.0/0,{r}"));
                }
            }
            Flavor::Docker => {
                for o in [
                    "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                    "com.docker.network.bridge.gateway_mode_ipv6=isolated",
                ] {
                    args.push("-o".into());
                    args.push(o.into());
                }
            }
        }
        for (k, v) in self.kept(labels) {
            args.push("--label".into());
            args.push(format!("{k}={v}"));
        }
        args.push(name.into());
        self.run(args).map(|_| ())
    }

    pub fn create_bridge_network(
        &self,
        name: &str,
        subnet: &str,
        labels: &[(String, String)],
    ) -> Result<()> {
        if self.network_exists(name) {
            return Ok(());
        }
        self.run(self.bridge_network_args(name, subnet, labels))
            .map(|_| ())
    }

    /// Apple network `name`: None when it is missing, else its subnet, None when unreadable.
    pub fn network_subnet(&self, name: &str) -> Option<Option<String>> {
        let out = self.run(["network", "inspect", name]).ok()?;
        if json_array(&out).is_ok_and(|n| n.is_empty()) {
            return None;
        }
        Some(
            apple_subnets(&out)
                .ok()
                .and_then(|n| n.into_iter().next())
                .map(|(_, s)| s),
        )
    }

    /// On Apple, the chosen `subnet`: the Mac takes its first address.
    fn bridge_network_args(
        &self,
        name: &str,
        subnet: &str,
        labels: &[(String, String)],
    ) -> Vec<String> {
        let mut args: Vec<String> = vec!["network".into(), "create".into()];
        if self.flavor == Flavor::Apple {
            args.extend(["--subnet".into(), subnet.into()]);
        }
        for (k, v) in self.kept(labels) {
            args.push("--label".into());
            args.push(format!("{k}={v}"));
        }
        args.push(name.into());
        args
    }

    pub fn run_args(&self, spec: &RunSpec, create_only: bool) -> Vec<String> {
        if self.flavor == Flavor::Apple {
            return apple_run_args(spec, create_only);
        }
        let mut a: Vec<String> = vec![if create_only { "create" } else { "run" }.into()];
        if !create_only {
            a.push("-d".into());
        }
        a.push("--name".into());
        a.push(spec.name.clone());
        if let Some(h) = &spec.hostname {
            a.extend(["--hostname".into(), h.clone()]);
        }
        let networks: &[(String, Option<Ipv4Addr>)] = match self.flavor {
            Flavor::Podman | Flavor::Apple => &spec.networks,
            // Docker attaches extra networks with `network connect` before start.
            Flavor::Docker => &spec.networks[..spec.networks.len().min(1)],
        };
        for (net, ip) in networks {
            match (self.flavor, ip) {
                (Flavor::Podman, Some(ip)) => {
                    a.extend(["--network".into(), format!("{net}:ip={ip}")])
                }
                (Flavor::Docker, Some(ip)) => a.extend([
                    "--network".into(),
                    net.clone(),
                    "--ip".into(),
                    ip.to_string(),
                ]),
                _ => a.extend(["--network".into(), net.clone()]),
            }
        }
        for d in &spec.dns {
            a.extend(["--dns".into(), d.clone()]);
        }
        for (h, ip) in &spec.add_hosts {
            a.extend(["--add-host".into(), format!("{h}:{ip}")]);
        }
        for (k, v) in &spec.env {
            a.extend(["-e".into(), format!("{k}={v}")]);
        }
        for (volume, dst, ro) in &spec.mounts {
            let options: Vec<&str> = ro
                .then_some("ro")
                .into_iter()
                .chain(
                    spec.propagation
                        .iter()
                        .filter(|(t, _)| t == dst)
                        .map(|(_, p)| *p),
                )
                .collect();
            let options = if options.is_empty() {
                String::new()
            } else {
                format!(":{}", options.join(","))
            };
            a.extend(["-v".into(), format!("{volume}:{dst}{options}")]);
        }
        for d in &spec.devices {
            a.extend(["--device".into(), d.clone()]);
        }
        for (src, dst, propagation) in &spec.shared_binds {
            a.extend([
                "--mount".into(),
                format!("type=bind,source={src},target={dst},bind-propagation={propagation}"),
            ]);
        }
        let subpath = match self.flavor {
            Flavor::Docker => "volume-subpath",
            _ => "subpath",
        };
        for (volume, folder, dst) in &spec.folder_mounts {
            a.extend([
                "--mount".into(),
                format!("type=volume,source={volume},target={dst},{subpath}={folder},ro"),
            ]);
        }
        for (src, dst) in &spec.binds {
            a.extend([
                "--mount".into(),
                format!("type=bind,source={src},target={dst},readonly"),
            ]);
        }
        for (host, cont) in &spec.ports {
            a.extend(["-p".into(), format!("127.0.0.1:{host}:{cont}")]);
        }
        for (k, v) in &spec.labels {
            a.extend(["--label".into(), format!("{k}={v}")]);
        }
        if spec.cap_drop_all {
            a.extend(["--cap-drop".into(), "ALL".into()]);
        }
        for c in &spec.cap_add {
            a.extend(["--cap-add".into(), c.clone()]);
        }
        for u in &spec.ulimits {
            a.extend(["--ulimit".into(), u.clone()]);
        }
        for s in &spec.sysctls {
            a.extend(["--sysctl".into(), s.clone()]);
        }
        // Sysbox mounts a tmpfs of its own on a read-only container's `/run`, over one under
        // it, unless the container has a `/run` of its own.
        if spec.read_only
            && spec.tmpfs.iter().any(|t| t.starts_with("/run/"))
            && !spec
                .tmpfs
                .iter()
                .any(|t| t.split(':').next() == Some("/run"))
            && self.sysbox()
        {
            a.extend(["--tmpfs".into(), "/run:rw,mode=755,size=1m".into()]);
        }
        for t in &spec.tmpfs {
            a.extend(["--tmpfs".into(), t.clone()]);
        }
        for s in &spec.security_opts {
            a.extend(["--security-opt".into(), s.clone()]);
        }
        if spec.read_only {
            a.push("--read-only".into());
        }
        if let Some(m) = &spec.memory {
            a.extend(["--memory".into(), m.clone()]);
            // Memory plus swap no more than memory: cgroup v2's `memory.swap.max` is 0.
            if spec.no_swap {
                a.extend(["--memory-swap".into(), m.clone()]);
            }
        }
        if let Some(c) = spec.cpus {
            a.extend(["--cpus".into(), c.to_string()]);
        }
        match self.flavor {
            // Podman takes the runtime as a global flag (see `create_and_start`).
            Flavor::Docker => {
                if let Some(r) = &spec.oci_runtime {
                    a.extend(["--runtime".into(), r.clone()]);
                }
            }
            Flavor::Podman => a.extend(self.id_map_args(spec.id_map)),
            Flavor::Apple => {}
        }
        // Podman takes `max-size` with every log driver (journald keeps its own bounds).
        if let Some(mb) = spec.log_mb
            && self.flavor == Flavor::Podman
        {
            a.extend(["--log-opt".into(), format!("max-size={mb}m")]);
        }
        if let Some(r) = &spec.restart {
            a.extend(["--restart".into(), r.clone()]);
        }
        if let Some(u) = &spec.user {
            a.extend(["--user".into(), u.clone()]);
        }
        if let Some(e) = &spec.entrypoint {
            a.extend(["--entrypoint".into(), e.clone()]);
        }
        a.push(spec.image.clone());
        a.extend(spec.cmd.iter().cloned());
        a
    }

    /// Podman's flags that map container IDs 0..65536 to `start` onward ([`RunSpec::id_map`]);
    /// none for Docker.
    pub fn id_map_args(&self, start: Option<u32>) -> Vec<String> {
        match (self.flavor, start) {
            (Flavor::Podman, Some(start)) => {
                let map = format!("0:{start}:{}", crate::machine::ID_RANGE);
                vec!["--uidmap".into(), map.clone(), "--gidmap".into(), map]
            }
            _ => Vec::new(),
        }
    }

    pub fn create_and_start(&self, spec: &RunSpec) -> Result<()> {
        match self.flavor {
            Flavor::Podman if spec.oci_runtime.is_some() => self.run_on_runtime(spec),
            Flavor::Podman => self.run(self.run_args(spec, false)).map(|_| ()),
            Flavor::Apple => {
                clear_dead_sockets(spec);
                self.run(self.run_args(spec, false)).map(|_| ())
            }
            Flavor::Docker => {
                self.run(self.run_args(spec, true))?;
                for (net, ip) in spec.networks.iter().skip(1) {
                    let mut a = vec!["network".to_string(), "connect".into()];
                    if let Some(ip) = ip {
                        a.extend(["--ip".into(), ip.to_string()]);
                    }
                    a.extend([net.clone(), spec.name.clone()]);
                    self.run(a)?;
                }
                self.run(["start", &spec.name]).map(|_| ())
            }
        }
    }

    /// Podman picks the OCI runtime with a global flag, which its remote client (macOS,
    /// Windows) lacks; there the container is created by podman inside the machine. Later
    /// calls (exec, logs, stop, rm) go through the connection as usual: the container keeps
    /// its runtime.
    fn run_on_runtime(&self, spec: &RunSpec) -> Result<()> {
        let mut args: Vec<String> = Vec::new();
        if let Some(r) = &spec.oci_runtime {
            args.extend(["--runtime".into(), r.clone()]);
        }
        args.extend(self.run_args(spec, false));
        if crate::machine::is_umpio(self.connection.as_deref()) {
            let line: Vec<String> = std::iter::once("podman".to_string())
                .chain(args.iter().map(|a| crate::text::sh_quote(a)))
                .collect();
            crate::machine::ssh(&self.bin, &line.join(" "))?;
            return Ok(());
        }
        if self.connection.is_some() || !cfg!(target_os = "linux") {
            bail!(
                "a container on `{}` needs umpio's own VM (`umpio setup`) or podman on Linux",
                spec.oci_runtime.as_deref().unwrap_or_default()
            );
        }
        self.run(args).map(|_| ())
    }

    pub fn remove_container(&self, name: &str) -> Result<()> {
        if self.container_state(name).is_some()
            && let Err(e) = self.run(["rm", "-f", name])
            // gVisor's network stack takes over the container's interface, so podman's
            // network teardown can fail after the container itself is gone.
            && self.container_state(name).is_some()
        {
            return Err(e);
        }
        Ok(())
    }

    /// Stop the container if it runs. Like `remove_container`, a failure counts only while
    /// the container still runs (gVisor's network teardown).
    /// Stop `name` if it runs; whether it did.
    pub fn stop(&self, name: &str) -> Result<bool> {
        if !self.is_running(name) {
            return Ok(false);
        }
        self.stop_running(name)
    }

    /// [`Runtime::stop`] of a container just seen running.
    pub fn stop_running(&self, name: &str) -> Result<bool> {
        if let Err(e) = self.run(["stop", "-t", "5", name])
            && self.is_running(name)
        {
            return Err(e);
        }
        Ok(true)
    }

    pub fn is_running(&self, name: &str) -> bool {
        self.container_state(name).as_deref() == Some("running")
    }

    /// Whether `script` succeeds in a login `sh` as `user` in `container` (the login PATH:
    /// mise shims, ~/.local/bin).
    pub fn exec_sh(&self, container: &str, user: &str, script: &str) -> bool {
        self.succeeds(exec(container).user(user).login_sh(script))
    }

    /// Run `script` with `sh -c` as `user` in `container`, `input` on its stdin; its stdout.
    pub fn pipe_sh(
        &self,
        container: &str,
        user: &str,
        script: &str,
        input: &[u8],
    ) -> Result<String> {
        self.run_stdin(exec(container).stdin().user(user).sh(script), input)
    }
}

/// `container inspect`'s `state<TAB>label` line; a label the container lacks reads as empty.
fn state_label(out: &str) -> Option<(String, String)> {
    let (state, value) = out.trim_end_matches(['\r', '\n']).split_once('\t')?;
    let value = if value == "<no value>" { "" } else { value };
    Some((state.to_string(), value.to_string()))
}

/// One `exec` into a container, so that its flags are written only here. It ends in what runs
/// (`sh`, `sh_with`, `login_sh`, `argv`), which gives the arguments `Runtime::run`, `run_stdin`,
/// `succeeds`, `run_limited` and `command().args` take.
#[derive(Debug, Clone)]
pub struct Exec {
    args: Vec<String>,
    container: String,
    /// Starts through `sandbox root` (a dev container's root).
    root: bool,
    env: Vec<String>,
}

pub fn exec(container: &str) -> Exec {
    Exec {
        args: vec!["exec".into()],
        container: container.into(),
        root: false,
        env: Vec::new(),
    }
}

impl Exec {
    fn flag(mut self, flag: &str, value: Option<&str>) -> Self {
        self.args.push(flag.into());
        self.args.extend(value.map(str::to_string));
        self
    }

    /// As `user`. Root starts through `sandbox root` in `/`: a dev container's environment is
    /// its image's, which may point PATH, HOME, a loader or apt's config at folders its user
    /// writes, and its workdir is the user's, where a bare name may be a file the user wrote
    /// (`dnf install x.rpm`).
    pub fn user(mut self, user: &str) -> Self {
        self.root = matches!(user.split(':').next(), Some("0" | "root"));
        let e = self.flag("-u", Some(user));
        if e.root { e.cwd("/") } else { e }
    }

    /// As root, in root's environment. What the CLI runs as root in a dev container says so
    /// here: a bare `exec` runs as the container's user (root) in the image's.
    pub fn root(self) -> Self {
        self.user("0")
    }

    pub fn cwd(self, dir: &str) -> Self {
        self.flag("-w", Some(dir))
    }

    /// One `NAME=value` in the process's environment.
    pub fn env(mut self, var: &str) -> Self {
        self.env.push(var.into());
        self
    }

    /// Keep stdin open (`-i`).
    pub fn stdin(self) -> Self {
        self.flag("-i", None)
    }

    pub fn tty(self) -> Self {
        self.flag("-t", None)
    }

    /// Run `argv` as it is.
    pub fn argv<S: AsRef<str>>(mut self, argv: impl IntoIterator<Item = S>) -> Vec<String> {
        if self.root {
            self.args.push(self.container);
            self.args.extend([shared::SANDBOX.into(), "root".into()]);
            self.args.append(&mut self.env);
            self.args.push("--".into());
        } else {
            for var in self.env {
                self.args.extend(["-e".into(), var]);
            }
            self.args.push(self.container);
        }
        self.args
            .extend(argv.into_iter().map(|a| a.as_ref().to_string()));
        self.args
    }

    /// `script` in `sh -c`.
    pub fn sh(self, script: &str) -> Vec<String> {
        self.argv(shared::provision::sh(script))
    }

    /// `script` in `sh -c`, `args` its `$1`, `$2`, … (`$0` is `sh`): values never pasted into
    /// the script.
    pub fn sh_with<S: AsRef<str>>(
        self,
        script: &str,
        args: impl IntoIterator<Item = S>,
    ) -> Vec<String> {
        self.argv(shared::provision::sh_with(script, args))
    }

    /// `script` in a login `sh` (`sh -lc`: the login PATH, with mise shims and ~/.local/bin).
    pub fn login_sh(self, script: &str) -> Vec<String> {
        self.argv(shared::provision::login_sh(script))
    }
}

/// A step of `sandbox provision` run on an exec of its own, as the helper would run it.
pub fn step_args(container: &str, step: &Step) -> Vec<String> {
    let mut e = exec(container);
    if step.input.is_some() {
        e = e.stdin();
    }
    e = match &step.user {
        As::Root => e.root(),
        As::User(u) => match &step.cwd {
            Some(dir) => e.user(u).cwd(dir),
            None => e.user(u),
        },
    };
    for var in &step.env {
        e = e.env(var);
    }
    e.argv(&step.argv)
}

/// `sandbox provision` in `container`: as root in the image's environment and folder, which it
/// gives the steps a user runs, while root's run as `sandbox root` runs them. `sandbox` is
/// static, so no loader variable of the image's reaches it.
pub fn provision_args(container: &str) -> Vec<String> {
    [
        "exec",
        "-i",
        "-u",
        "0",
        container,
        shared::SANDBOX,
        "provision",
    ]
    .map(str::to_string)
    .to_vec()
}

/// `container run`'s arguments. Apple's CLI has no hostname, extra hosts, sysctls, security
/// options, restart policy, log options, ID maps, OCI runtime or pinned addresses: those parts
/// of the spec are left out (each container is a VM of its own, its kernel not the host's).
fn apple_run_args(spec: &RunSpec, create_only: bool) -> Vec<String> {
    let mut a: Vec<String> = vec![if create_only { "create" } else { "run" }.into()];
    if !create_only {
        a.push("-d".into());
    }
    a.extend(["--name".into(), spec.name.clone()]);
    for (net, _) in &spec.networks {
        a.extend(["--network".into(), net.clone()]);
    }
    for d in &spec.dns {
        a.extend(["--dns".into(), d.clone()]);
    }
    for (k, v) in &spec.env {
        a.extend(["-e".into(), format!("{k}={v}")]);
    }
    for (volume, dst, ro) in &spec.mounts {
        a.extend([
            "--mount".into(),
            format!(
                "type=volume,source={volume},target={dst}{}",
                if *ro { ",readonly" } else { "" }
            ),
        ]);
    }
    for (src, dst) in &spec.binds {
        a.extend([
            "--mount".into(),
            format!("type=bind,source={src},target={dst},readonly"),
        ]);
    }
    for (host, cont) in &spec.ports {
        a.extend(["-p".into(), format!("127.0.0.1:{host}:{cont}")]);
    }
    for (host, cont) in &spec.published_sockets {
        a.extend(["--publish-socket".into(), format!("{host}:{cont}")]);
    }
    for k in &spec.kernel_args {
        a.extend(["--kernel-arg".into(), k.clone()]);
    }
    for (k, v) in spec.labels.iter().filter(|(_, v)| !v.is_empty()) {
        a.extend(["--label".into(), format!("{k}={v}")]);
    }
    if spec.cap_drop_all {
        a.extend(["--cap-drop".into(), "ALL".into()]);
    }
    for c in &spec.cap_add {
        a.extend(["--cap-add".into(), c.clone()]);
    }
    // `type=soft:hard`; a single value is both.
    for u in &spec.ulimits {
        let u = match u.split_once('=') {
            Some((k, v)) if !v.contains(':') => format!("{k}={v}:{v}"),
            _ => u.clone(),
        };
        a.extend(["--ulimit".into(), u]);
    }
    for t in &spec.tmpfs {
        a.extend(["--tmpfs".into(), t.clone()]);
    }
    if spec.read_only {
        a.push("--read-only".into());
    }
    if let Some(m) = &spec.memory {
        a.extend(["--memory".into(), m.clone()]);
    }
    // A VM has whole CPUs.
    if let Some(c) = spec.cpus {
        a.extend(["--cpus".into(), (c.ceil().max(1.0) as u32).to_string()]);
    }
    if let Some(u) = &spec.user {
        a.extend(["--user".into(), u.clone()]);
    }
    if let Some(e) = &spec.entrypoint {
        a.extend(["--entrypoint".into(), e.clone()]);
    }
    a.push(spec.image.clone());
    a.extend(spec.cmd.iter().cloned());
    a
}

fn json_array(out: &str) -> Result<Vec<Value>> {
    let v: Value = serde_json::from_str(out.trim()).context("container JSON")?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

/// Every umpio container's state (those with the role label), by name, from `ls -a --format
/// json`.
fn apple_states(out: &str) -> Result<HashMap<String, String>> {
    Ok(json_array(out)?
        .iter()
        .filter(|c| !c["configuration"]["labels"][names::LABEL_ROLE].is_null())
        .filter_map(|c| {
            Some((
                c["id"].as_str()?.to_string(),
                c["status"]["state"].as_str()?.to_string(),
            ))
        })
        .collect())
}

/// [`Runtime::starts`] from `container inspect`'s `name<TAB>state<TAB>started` lines (Docker
/// puts a `/` before a name).
fn parse_starts(out: &str, names: &[String]) -> HashMap<String, (String, String)> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.trim_end_matches('\r').splitn(3, '\t');
            let name = f.next()?.trim_start_matches('/');
            let state = f.next()?.to_string();
            let started = f.next().unwrap_or_default().to_string();
            names
                .iter()
                .any(|n| n == name)
                .then(|| (name.to_string(), (state, started)))
        })
        .collect()
}

/// [`Runtime::starts`] from Apple's `ls -a --format json`.
fn apple_starts(out: &str, names: &[String]) -> HashMap<String, (String, String)> {
    json_array(out)
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            let id = c["id"]
                .as_str()
                .filter(|id| names.iter().any(|n| n == id))?;
            let field = |k: &str| c["status"][k].as_str().unwrap_or_default().to_string();
            Some((id.to_string(), (field("state"), field("startedDate"))))
        })
        .collect()
}

/// State and one label (empty when unset) of the container `inspect` printed.
fn apple_inspect(out: &str, label: &str) -> Option<(String, String)> {
    let c = json_array(out).ok()?.into_iter().next()?;
    let state = c["status"]["state"].as_str()?.to_string();
    let value = c["configuration"]["labels"][label]
        .as_str()
        .unwrap_or_default()
        .to_string();
    Some((state, value))
}

/// The IDs of `images` from one `image inspect`, matched by reference.
fn apple_image_ids(out: &str, images: &[String]) -> Option<Vec<String>> {
    let all = json_array(out).ok()?;
    images
        .iter()
        .map(|img| {
            all.iter()
                .find(|i| i["configuration"]["name"].as_str() == Some(img.as_str()))
                .or_else(|| (all.len() == 1).then(|| &all[0]))?["id"]
                .as_str()
                .map(String::from)
        })
        .collect()
}

/// (network, subnet) of every network `network list --format json` printed.
fn apple_subnets(out: &str) -> Result<Vec<(String, String)>> {
    Ok(json_array(out)?
        .iter()
        .filter_map(|n| {
            let sub = n["status"]["ipv4Subnet"]
                .as_str()
                .or(n["configuration"]["ipv4Subnet"].as_str())?;
            Some((n["id"].as_str()?.to_string(), sub.to_string()))
        })
        .collect())
}

/// Each Apple network's IPv6 prefix, where it has one, as (network, prefix).
#[cfg(any(unix, test))]
fn apple_v6_subnets(out: &str) -> Result<Vec<(String, String)>> {
    Ok(json_array(out)?
        .iter()
        .filter_map(|n| {
            let sub = n["status"]["ipv6Subnet"]
                .as_str()
                .or(n["configuration"]["ipv6Subnet"].as_str())?;
            Some((n["id"].as_str()?.to_string(), sub.to_string()))
        })
        .collect())
}

/// Apple's `container` leaves a published socket's host end behind when its container dies
/// without stopping (the service stopped, the Mac restarted), and refuses to create a container
/// that publishes over it. One that takes no connection is removed.
fn clear_dead_sockets(spec: &RunSpec) {
    #[cfg(unix)]
    for (host, _) in &spec.published_sockets {
        use std::os::unix::fs::FileTypeExt;
        let path = std::path::Path::new(host);
        let socket = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket());
        let dead = socket && std::os::unix::net::UnixStream::connect(path).is_err();
        if dead {
            let _ = std::fs::remove_file(path);
        }
    }
    #[cfg(not(unix))]
    let _ = spec;
}

/// A runtime whose binary, a script in `dir`, appends each call's arguments to `argv.log` (one
/// a line) and its stdin to `stdin.log`, and prints `reply`.
#[cfg(all(test, unix))]
pub fn recording(dir: &std::path::Path, reply: &str) -> Runtime {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("runtime");
    let d = dir.display();
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{d}/argv.log'\ncat >> '{d}/stdin.log'\n\
         printf '%s' '{reply}'\n"
    );
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    Runtime {
        bin: bin.display().to_string(),
        flavor: Flavor::Podman,
        connection: None,
        api: None,
    }
}

/// A runtime whose binary, a script in `dir`, appends each call to `calls.log` as a line (its
/// arguments, ` <`, and the start of its stdin: a control request's `op`) and answers as
/// `answers` says, the arms of a shell `case` over that line; `$input` is a file of the call's
/// whole stdin.
#[cfg(all(test, unix))]
pub fn scripted(dir: &std::path::Path, answers: &str) -> Runtime {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("runtime");
    let d = dir.display();
    let script = format!(
        "#!/bin/sh\ninput='{d}/stdin.'$$\ncat > \"$input\"\n\
         in=$(head -c 40 \"$input\" | tr -d '\\000\\n')\nline=\"$* <$in\"\n\
         printf '%s\\n' \"$line\" >> '{d}/calls.log'\ncase \"$line\" in\n{answers}\nesac\n"
    );
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    Runtime {
        bin: bin.display().to_string(),
        flavor: Flavor::Podman,
        connection: None,
        api: None,
    }
}

/// The calls a [`scripted`] runtime in `dir` has taken since the last look, and none after.
#[cfg(all(test, unix))]
pub fn calls(dir: &std::path::Path) -> Vec<String> {
    let log = dir.join("calls.log");
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    text.lines().map(str::to_string).collect()
}

/// Docker in `dir` whose default runtime is `runtime`, as `info` answers.
#[cfg(all(test, unix))]
pub fn fake_docker(dir: &std::path::Path, runtime: &str) -> Runtime {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join(runtime);
    let script = format!("#!/bin/sh\n[ \"$1\" = info ] && echo {runtime}\nexit 0\n");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    Runtime {
        bin: bin.display().to_string(),
        flavor: Flavor::Docker,
        connection: None,
        api: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_are_read_by_name_from_each_runtimes_listing() {
        let names = ["umpio-vault".to_string(), "umpio-web".to_string()];
        let inspect = "/umpio-vault\trunning\t2026-12-01T10:00:00.1Z\numpio-web\texited\t\nother\trunning\tx\n";
        let got = parse_starts(inspect, &names);
        assert_eq!(
            got.get("umpio-vault"),
            Some(&("running".into(), "2026-12-01T10:00:00.1Z".into()))
        );
        assert_eq!(
            got.get("umpio-web"),
            Some(&("exited".into(), String::new()))
        );
        assert_eq!(got.len(), 2);
        let ls = r#"[{"id":"umpio-vault","status":{"state":"running","startedDate":"2026-12-01T10:00:00Z"}},{"id":"umpio-web","status":{"state":"stopped"}},{"id":"x","status":{"state":"running"}}]"#;
        let got = apple_starts(ls, &names);
        assert_eq!(
            got.get("umpio-vault"),
            Some(&("running".into(), "2026-12-01T10:00:00Z".into()))
        );
        assert_eq!(
            got.get("umpio-web"),
            Some(&("stopped".into(), String::new()))
        );
        assert_eq!(got.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_runtime_is_asked_its_version_once_a_process() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("docker");
        let log = dir.path().join("asked");
        let script = format!(
            "#!/bin/sh\necho >> '{}'\necho 'Docker version 27.0.0'\n",
            log.display()
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut global = GlobalConfig::default();
        global.runtime = Some(bin.display().to_string());
        for _ in 0..3 {
            let rt = Runtime::from_config(&global).unwrap();
            assert_eq!(rt.flavor, Flavor::Docker);
            assert_eq!(rt.version().unwrap(), "Docker version 27.0.0");
        }
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn only_dead_published_sockets_are_cleared() {
        use std::os::unix::net::{UnixDatagram, UnixListener};
        let dir = tempfile::tempdir().unwrap();
        let dead = dir.path().join("dead.sock");
        // Not a dropped listener: macOS sets close-on-exec only after creating a socket, so a
        // process another test spawns meanwhile can keep it listening. A datagram socket takes
        // no stream connection whoever holds it.
        drop(UnixDatagram::bind(&dead).unwrap());
        let live = dir.path().join("live.sock");
        let _listener = UnixListener::bind(&live).unwrap();
        let file = dir.path().join("file.sock");
        std::fs::write(&file, "").unwrap();
        let spec = RunSpec {
            published_sockets: [&dead, &live, &file]
                .iter()
                .map(|p| (p.display().to_string(), "/run/x.sock".into()))
                .collect(),
            ..Default::default()
        };
        clear_dead_sockets(&spec);
        assert!(!dead.exists());
        assert!(live.exists());
        assert!(file.exists());
    }

    const APPLE_LS: &str = r#"[{"configuration":{"id":"umpio-dev-web-gate","labels":{"umpio.role":"gate","umpio.spec":"abc"},"networks":[{"network":"umpio-dev-web-out","options":{"hostname":"umpio-dev-web-gate"}}]},"id":"umpio-dev-web-gate","status":{"networks":[{"hostname":"umpio-dev-web-gate","ipv4Address":"192.168.65.2/24","ipv4Gateway":"192.168.65.1","macAddress":"fe:61:8f:72:cc:9d","mtu":1280,"network":"umpio-dev-web-out","variant":"reserved"}],"startedDate":"2026-11-11T20:57:10Z","state":"running"}},{"configuration":{"id":"umpio-dev-web","labels":{"umpio.role":"dev"}},"id":"umpio-dev-web","status":{"networks":[],"state":"stopped"}},{"configuration":{"id":"buildkit","labels":{"com.apple.container.resource.role":"builder"}},"id":"buildkit","status":{"networks":[],"state":"stopped"}}]"#;

    #[test]
    fn apple_listings_parse() {
        let s = apple_states(APPLE_LS).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s["umpio-dev-web-gate"], "running");
        assert_eq!(s["umpio-dev-web"], "stopped");
        assert_eq!(
            apple_inspect(APPLE_LS, names::LABEL_SPEC),
            Some(("running".into(), "abc".into()))
        );
        assert_eq!(
            apple_inspect(APPLE_LS, "nope"),
            Some(("running".into(), String::new()))
        );
        let nets = r#"[{"configuration":{"ipv4Subnet":"10.250.7.0/24","labels":{},"mode":"hostOnly","name":"tb-net1"},"id":"tb-net1","status":{"ipv4Gateway":"10.250.7.1","ipv4Subnet":"10.250.7.0/24"}},{"configuration":{"labels":{"com.apple.container.resource.role":"builtin"},"mode":"nat","name":"default"},"id":"default","status":{"ipv4Gateway":"192.168.64.1","ipv4Subnet":"192.168.64.0/24"}}]"#;
        assert_eq!(
            apple_subnets(nets).unwrap(),
            vec![
                ("tb-net1".into(), "10.250.7.0/24".into()),
                ("default".into(), "192.168.64.0/24".into())
            ]
        );
        let imgs = r#"[{"configuration":{"descriptor":{"digest":"sha256:b6"},"name":"localhost/umpio-gate:dev"},"id":"b6","variants":[]},{"configuration":{"name":"localhost/umpio-vault:dev"},"id":"02","variants":[]}]"#;
        let want = [
            "localhost/umpio-vault:dev".to_string(),
            "localhost/umpio-gate:dev".into(),
        ];
        assert_eq!(
            apple_image_ids(imgs, &want),
            Some(vec!["02".into(), "b6".into()])
        );
        assert_eq!(apple_image_ids(imgs, &["x".into(), "y".into()]), None);
    }

    #[test]
    fn apple_takes_what_its_cli_has() {
        let s = RunSpec {
            hostname: Some("h".into()),
            add_hosts: vec![("a".into(), "b".into())],
            sysctls: vec!["net.ipv4.ip_forward=0".into()],
            restart: Some("on-failure".into()),
            log_mb: Some(5),
            id_map: Some(65_537),
            oci_runtime: Some("/r/runsc".into()),
            security_opts: vec!["label=disable".into()],
            mounts: vec![("v".into(), "/opt/umpio".into(), true)],
            ulimits: vec!["core=0".into()],
            cpus: Some(1.5),
            published_sockets: vec![("/h/dev.sock".into(), "/run/umpio/net.sock".into())],
            ..spec()
        };
        let a = rt(Flavor::Apple).run_args(&s, false).join(" ");
        assert!(
            a.starts_with("run -d --name umpio-t-gate --network umpio-t --network umpio-t-out")
        );
        for gone in [
            "--hostname",
            "--add-host",
            "--sysctl",
            "--restart",
            "--log-opt",
            "--uidmap",
            "--runtime",
            "--security-opt",
            "--ip",
            ":ip=",
        ] {
            assert!(!a.contains(gone), "{gone} in {a}");
        }
        assert!(a.contains("--mount type=volume,source=v,target=/opt/umpio,readonly"));
        assert!(a.contains("--ulimit core=0:0"));
        assert!(a.contains("--cpus 2"));
        assert!(a.contains("--publish-socket /h/dev.sock:/run/umpio/net.sock"));
        assert!(a.contains("-p 127.0.0.1:5173:5173"));
        assert!(a.contains("--cap-drop ALL --cap-add NET_ADMIN"));
    }

    fn rt(flavor: Flavor) -> Runtime {
        Runtime {
            bin: "x".into(),
            flavor,
            connection: None,
            api: None,
        }
    }

    #[test]
    fn the_older_helpers_fix_says_where_it_restarts_the_env() {
        let fix = "env `web` has an older umpio's helper: `umpio up -e web` updates it";
        assert_eq!(older_helper("web", Flavor::Podman), fix);
        assert_eq!(older_helper("web", Flavor::Docker), fix);
        assert_eq!(
            older_helper("web", Flavor::Apple),
            format!("{fix}, restarting the env (what runs in it stops)")
        );
    }

    /// An env left running across an upgrade keeps the helper it started with, which has no
    /// `root` or `provision`: every way an exec of it is read names the `up` that updates it.
    #[cfg(unix)]
    #[test]
    fn an_older_helpers_answer_names_the_up_that_updates_it() {
        let dir = tempfile::tempdir().unwrap();
        let s = shared::SANDBOX;
        let rt = scripted(
            dir.path(),
            &format!(
                "*\" {s} root \"*) printf \"error: unrecognized subcommand 'root'\\n\\nUsage: \
                 sandbox <COMMAND>\\n\" >&2; exit 2 ;;\n\
                 *\" {s} provision \"*) echo \"error: unrecognized subcommand 'provision'\" >&2; \
                 exit 2 ;;\n\
                 *) echo \"error: unrecognized subcommand 'root'\" >&2; exit 2 ;;"
            ),
        );
        let dev = names::dev("web");
        let fix = older_helper("web", Flavor::Podman);
        let root = || exec(&dev).root().argv(["cat", "/run/umpio/env.sum"]);
        let said = |r: Result<String>| r.unwrap_err().to_string();
        assert_eq!(said(rt.run(root())), fix);
        assert_eq!(said(rt.run_stdin(root(), b"x")), fix);
        let limit = std::time::Duration::from_secs(10);
        assert_eq!(said(rt.run_limited(root(), limit, 64)), fix);
        let streamed = rt.stream(root(), &|_, _| true).unwrap_err();
        assert!(
            streamed.downcast_ref::<OlderHelper>().is_some(),
            "{streamed}"
        );
        assert_eq!(
            rt.call(provision_args(&dev), Some(b"")).unwrap().stderr,
            fix
        );
        let step = step_args(&dev, &Step::root(["tar", "-x"]));
        assert_eq!(rt.call(step, None).unwrap().stderr, fix);
        // The same words from what a new helper runs, or from anything but the helper, are
        // that command's own.
        let user = rt.run(exec(&dev).user("1000").argv(["git", "root"]));
        assert!(user.unwrap_err().downcast_ref::<OlderHelper>().is_none());
        let pty = exec(&dev).user("1000").argv([s, "pty", "check"]);
        assert!(
            rt.run(pty)
                .unwrap_err()
                .downcast_ref::<OlderHelper>()
                .is_none()
        );
    }

    #[test]
    fn root_starts_through_the_helper_in_root_and_the_user_in_the_images_environment() {
        for e in [exec("c").root(), exec("c").user("0"), exec("c").user("0:0")] {
            let a = e.env("X=1").stdin().argv(["tar", "-x"]);
            let at = a.iter().position(|x| x == "c").unwrap();
            assert_eq!(
                a[at..],
                ["c", shared::SANDBOX, "root", "X=1", "--", "tar", "-x"],
                "{a:?}"
            );
            assert!(a[..at].windows(2).any(|w| w == ["-w", "/"]), "{a:?}");
            assert!(!a.contains(&"-e".to_string()), "{a:?}");
        }
        let a = exec("c").env("X=1").user("1000").argv(["tar"]);
        assert_eq!(a, ["exec", "-u", "1000", "-e", "X=1", "c", "tar"]);
    }

    #[test]
    fn a_label_the_container_lacks_reads_as_empty() {
        let pair = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(state_label("running\t\n"), pair("running", ""));
        assert_eq!(state_label("running\t<no value>\n"), pair("running", ""));
        assert_eq!(state_label("exited\toff\r\n"), pair("exited", "off"));
        assert_eq!(state_label(""), None);
    }

    #[test]
    fn a_nat_networks_subnet_is_read_whoever_picked_it() {
        let umpios = r#"[{"configuration":{"creationDate":"2026-11-24T10:37:04Z","ipv4Subnet":"10.212.255.0/24","labels":{"umpio.role":"vault","umpio.version":"0.7.1"},"mode":"nat","name":"umpio-dev-vault-out","options":{},"plugin":"container-network-vmnet"},"id":"umpio-dev-vault-out","status":{"ipv4Gateway":"10.212.255.1","ipv4Subnet":"10.212.255.0/24","ipv6Subnet":"fd2d:268a:f0dd:9e96::/64"}}]"#;
        let containers = r#"[{"configuration":{"creationDate":"2026-11-24T10:42:59Z","labels":{"umpio.env":"e2e","umpio.role":"net","umpio.version":"0.7.1"},"mode":"nat","name":"umpio-dev-e2e-out","options":{},"plugin":"container-network-vmnet"},"id":"umpio-dev-e2e-out","status":{"ipv4Gateway":"192.168.72.1","ipv4Subnet":"192.168.72.0/24","ipv6Subnet":"fdca:85a2:ded4:40cd::/64"}}]"#;
        assert_eq!(
            apple_subnets(umpios).unwrap(),
            [(
                "umpio-dev-vault-out".to_string(),
                "10.212.255.0/24".to_string()
            )]
        );
        assert_eq!(
            apple_subnets(containers).unwrap(),
            [(
                "umpio-dev-e2e-out".to_string(),
                "192.168.72.0/24".to_string()
            )]
        );
        // What a host dial refuses also takes each network's IPv6 prefix.
        assert_eq!(
            apple_v6_subnets(containers).unwrap(),
            [(
                "umpio-dev-e2e-out".to_string(),
                "fdca:85a2:ded4:40cd::/64".to_string()
            )]
        );
    }

    #[test]
    fn only_apple_nat_networks_get_umpios_subnet() {
        let labels = [("umpio.role".to_string(), "vault".to_string())];
        let apple =
            rt(Flavor::Apple).bridge_network_args("umpio-vault-out", "10.212.0.0/24", &labels);
        assert_eq!(
            apple.join(" "),
            "network create --subnet 10.212.0.0/24 --label umpio.role=vault umpio-vault-out"
        );
        for flavor in [Flavor::Podman, Flavor::Docker] {
            let a = rt(flavor).bridge_network_args("umpio-vault-out", "10.212.0.0/24", &labels);
            assert_eq!(
                a.join(" "),
                "network create --label umpio.role=vault umpio-vault-out"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_the_sandbox_answers_is_bounded_in_time_and_output() {
        use std::time::{Duration, Instant};
        let sh = Runtime {
            bin: "sh".into(),
            ..rt(Flavor::Podman)
        };
        let limit = Duration::from_secs(5);
        assert_eq!(
            sh.run_limited(["-c", "echo hi"], limit, 100).unwrap(),
            "hi\n"
        );
        let started = Instant::now();
        let e = sh
            .run_limited(["-c", "exec sleep 30"], Duration::from_millis(300), 100)
            .unwrap_err();
        assert!(e.to_string().contains("no answer"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10));
        let e = sh.run_limited(["-c", "exec yes"], limit, 4096).unwrap_err();
        assert!(e.to_string().contains("more than 4096 bytes"), "{e}");
        assert!(sh.run_limited(["-c", "exit 2"], limit, 100).is_err());

        // A control call: its body on stdin, its answer awaited no longer than the limit.
        assert_eq!(
            sh.run_stdin_limited(["-c", "cat"], b"{}", limit, 100)
                .unwrap(),
            "{}"
        );
        let started = Instant::now();
        let e = sh
            .run_stdin_limited(
                ["-c", "cat >/dev/null; exec sleep 30"],
                b"{}",
                Duration::from_millis(300),
                100,
            )
            .unwrap_err();
        assert!(e.to_string().contains("no answer"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // A refusal's body, on stdout with a failed exit, is in the error for `ctl` to read.
        let refused = br#"{"ok":false,"error":"no such env"}"#;
        let e = sh
            .run_stdin_limited(["-c", "cat; exit 1"], refused, limit, 100)
            .unwrap_err();
        assert!(
            e.to_string()
                .ends_with(r#": {"ok":false,"error":"no such env"}"#),
            "{e}"
        );
        // One that says nothing is named by how it ended.
        let e = sh
            .run_stdin_limited(["-c", "cat >/dev/null; exit 3"], b"{}", limit, 100)
            .unwrap_err();
        assert!(e.to_string().contains("exit status: 3"), "{e}");
    }

    fn spec() -> RunSpec {
        RunSpec {
            name: "umpio-t-gate".into(),
            image: "img".into(),
            networks: vec![
                ("umpio-t".into(), Some(Ipv4Addr::new(10, 213, 1, 2))),
                ("umpio-t-out".into(), None),
            ],
            ports: vec![(5173, 5173)],
            cap_drop_all: true,
            cap_add: vec!["NET_ADMIN".into()],
            ..Default::default()
        }
    }

    #[test]
    fn podman_pins_ips_inline_and_attaches_all_networks() {
        let a = rt(Flavor::Podman).run_args(&spec(), false).join(" ");
        assert!(a.contains("--network umpio-t:ip=10.213.1.2 --network umpio-t-out"));
        assert!(a.contains("-p 127.0.0.1:5173:5173"));
        assert!(a.contains("--cap-drop ALL --cap-add NET_ADMIN"));
    }

    #[cfg(unix)]
    #[test]
    fn under_sysbox_a_read_only_container_keeps_its_tmpfs_under_run() {
        let dir = tempfile::tempdir().unwrap();
        let s = RunSpec {
            read_only: true,
            tmpfs: vec!["/run/umpio:rw,mode=1777,size=1m".into()],
            ..spec()
        };
        let a = fake_docker(dir.path(), "sysbox-runc")
            .run_args(&s, true)
            .join(" ");
        assert!(
            a.contains("--tmpfs /run:rw,mode=755,size=1m --tmpfs /run/umpio:"),
            "{a}"
        );
        let a = fake_docker(dir.path(), "runc").run_args(&s, true).join(" ");
        assert!(!a.contains("--tmpfs /run:"), "{a}");
    }

    #[test]
    fn docker_creates_with_primary_network_only() {
        let a = rt(Flavor::Docker).run_args(&spec(), true).join(" ");
        assert!(a.starts_with("create "));
        assert!(a.contains("--network umpio-t --ip 10.213.1.2"));
        assert!(!a.contains("umpio-t-out"));
    }

    #[test]
    fn a_folder_of_a_volume_mounts_read_only_by_each_runtimes_name_for_it() {
        let s = RunSpec {
            folder_mounts: vec![("v".into(), "web".into(), "/run/x".into())],
            ..spec()
        };
        let podman = rt(Flavor::Podman).run_args(&s, false).join(" ");
        assert!(podman.contains("--mount type=volume,source=v,target=/run/x,subpath=web,ro"));
        let docker = rt(Flavor::Docker).run_args(&s, true).join(" ");
        assert!(
            docker.contains("--mount type=volume,source=v,target=/run/x,volume-subpath=web,ro")
        );
    }

    #[test]
    fn a_volume_passes_later_mounts_as_its_propagation_says() {
        let s = RunSpec {
            mounts: vec![
                ("v".into(), "/shares".into(), false),
                ("t".into(), "/opt".into(), true),
            ],
            propagation: vec![("/shares".into(), "rslave")],
            devices: vec!["/dev/fuse".into()],
            ..spec()
        };
        let a = rt(Flavor::Podman).run_args(&s, false).join(" ");
        assert!(
            a.contains("-v v:/shares:rslave -v t:/opt:ro --device /dev/fuse"),
            "{a}"
        );
        let docker = RunSpec {
            shared_binds: vec![(
                "/var/lib/docker/volumes/v/_data".into(),
                "/shares".into(),
                "rslave",
            )],
            ..spec()
        };
        let a = rt(Flavor::Docker).run_args(&docker, true).join(" ");
        assert!(
            a.contains(
                "--mount type=bind,source=/var/lib/docker/volumes/v/_data,target=/shares,\
                 bind-propagation=rslave"
            ),
            "{a}"
        );
    }

    #[test]
    fn no_swap_limits_swap_to_the_memory_where_a_runtime_has_swap() {
        let s = RunSpec {
            memory: Some("512M".into()),
            no_swap: true,
            ..spec()
        };
        for flavor in [Flavor::Podman, Flavor::Docker] {
            let a = rt(flavor).run_args(&s, false).join(" ");
            assert!(a.contains("--memory 512M --memory-swap 512M"), "{a}");
        }
        let apple = rt(Flavor::Apple).run_args(&s, false).join(" ");
        assert!(apple.contains("--memory 512M") && !apple.contains("--memory-swap"));
        let swaps = RunSpec {
            no_swap: false,
            ..s
        };
        let podman = rt(Flavor::Podman).run_args(&swaps, false).join(" ");
        assert!(!podman.contains("--memory-swap"));
    }

    #[test]
    fn id_maps_and_runtimes_go_where_each_runtime_takes_them() {
        let s = RunSpec {
            id_map: Some(65_537),
            oci_runtime: Some("/r/runsc".into()),
            ..spec()
        };
        let podman = rt(Flavor::Podman).run_args(&s, false).join(" ");
        assert!(podman.contains("--uidmap 0:65537:65536 --gidmap 0:65537:65536"));
        // Podman's runtime is a global flag, set by `create_and_start`.
        assert!(!podman.contains("--runtime"));
        let docker = rt(Flavor::Docker).run_args(&s, false).join(" ");
        assert!(docker.contains("--runtime /r/runsc"));
        assert!(!docker.contains("--uidmap"));
    }

    #[test]
    fn a_log_cap_goes_to_podman_and_docker_keeps_its_drivers() {
        let s = RunSpec {
            log_mb: Some(50),
            ..spec()
        };
        let podman = rt(Flavor::Podman).run_args(&s, false).join(" ");
        assert!(podman.contains("--log-opt max-size=50m"));
        assert!(!podman.contains("--log-driver"));
        assert!(
            !rt(Flavor::Docker)
                .run_args(&s, true)
                .join(" ")
                .contains("--log")
        );
    }

    #[test]
    fn states_come_from_one_listing() {
        let (dev, gate, vault) = (names::dev("web"), names::gate("web"), names::vault());
        let s = States::parse(&format!("{gate} running\n{dev} exited\n{vault} running\n"));
        assert!(s.running(&vault));
        assert!(!s.running(&dev));
        assert_eq!(s.env("web"), ("exited".into(), "running".into()));
        assert_eq!(s.env("api"), ("absent".into(), "absent".into()));
        let stopped = States::parse(&format!("{dev} stopped\n"));
        assert_eq!(stopped.env("web"), ("stopped".into(), "stopped".into()));
        let off = States {
            vm_stopped: true,
            ..Default::default()
        };
        assert_eq!(off.env("web"), ("stopped".into(), "stopped".into()));
    }
}

//! The background watcher: one per config dir, started by `up`, `down`, commands that work
//! in an env and `umpio ui` while an env runs. Every 2 s it lists umpio's containers,
//! forwards the ports running envs listen on (see `ports`), on Apple joins their tun links and
//! their gates' links to the vault (see `tunlink`), keeps the event store `umpio ui` reads
//! (see `history`) and posts desktop notifications (see `notify`); what an env listens on and
//! what its gate (and the vault) logs come from one long-lived `exec` and one `logs -f` each,
//! not a call per look, and nothing else follows a gate. Every 30 s it reads again the
//! credentials upstreams refused, from sources that need no one, and the Azure CLI's tokens
//! the vault holds before they expire; every 5 minutes it looks at the disk; every minute it
//! stops envs that have been idle for `idle_stop` (see `idle`), and umpio's VM once no env has
//! run for that long. It exits when nothing is left to watch, once what the gates logged as
//! they stopped is stored. A new binary (rebuilt, or a command run from another, as
//! after a Homebrew upgrade) takes over: this one closes what runs through it and starts that
//! one's watcher.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeDelta, Utc};

use crate::config;
use crate::env::{self, Ctx};
use crate::paths::Paths;
use crate::runtime::OlderHelper;
use crate::state::EnvState;
use crate::{
    autopull, azure_identity, events, history, idle, machine, names, notify, ports, secrets, sync,
};

const TICK: Duration = Duration::from_secs(2);
const IDLE_EVERY: Duration = Duration::from_secs(60);
const CREDS_EVERY: Duration = Duration::from_secs(30);
/// How often the disk is read (one call to the runtime), for `disk::notes`.
const DISK_EVERY: Duration = Duration::from_secs(300);
/// How soon a refused credential is read again: code in the sandbox can make an upstream
/// refuse one at will.
const REREAD_AFTER: Duration = Duration::from_secs(600);
/// How long before an `azcli:` token expires it is read again. The Azure CLI hands out the
/// token it holds until under five minutes are left, and only then gets a new one.
const AZCLI_RENEW: TimeDelta = TimeDelta::minutes(5);
/// How soon an `azcli:` token is read again after a read: one that is still due, or failed
/// (`az` logged out), waits this long.
const AZCLI_AGAIN: Duration = Duration::from_secs(60);
const AZCLI_FAILED_AGAIN: Duration = Duration::from_secs(300);
/// How long `stop` waits: past a tick and the slowest round of work in it.
const STOP_WAIT: Duration = Duration::from_secs(20);
/// How long an idle env's stop may take, its files pulled first where its file says so,
/// before the process doing it is ended.
const STOP_LIMIT: Duration = Duration::from_secs(1800);
/// How long a mount helper may run with no env's dev container running before it is taken for
/// left over (an `up` that failed past it, a dev container that ended by itself) and stopped:
/// past the slowest start of a dev container.
const SERVED_ALONE: Duration = Duration::from_secs(300);
/// How often at least the watcher looks for a stopped env with a pull owed.
const RECOVER_EVERY: Duration = Duration::from_secs(30);
/// How long the watcher's looks (its config, the runtime's containers) may fail before it
/// leaves: past a config being saved and a runtime restarting.
const LOOK_FAILS: Duration = Duration::from_secs(300);

/// Whether a failed look ends the watcher: never while an env's network runs through it
/// (`links`, Apple), else once looks have failed since `since` for [`LOOK_FAILS`].
fn gave_up<T>(since: &mut Option<Instant>, links: &HashMap<String, T>) -> bool {
    let since = *since.get_or_insert_with(Instant::now);
    links.is_empty() && since.elapsed() >= LOOK_FAILS
}

/// Run this binary with `args` as a child whose output is the watcher's log.
fn umpio(args: &[&str]) -> std::io::Result<std::process::Child> {
    Command::new(std::env::current_exe()?)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
}

/// An idle env being stopped by a process of its own, which asks its repos what they hold and
/// pulls its files where its file says so: neither then holds up what the watcher carries.
struct Stopping {
    child: std::process::Child,
    since: Instant,
    began: DateTime<Utc>,
    limit: Duration,
}

/// Say what became of each stop that has ended, in the log and (with `notifying`) as a
/// notification, and end one that ran past [`STOP_LIMIT`].
fn settle_stops(paths: &Paths, stopping: &mut HashMap<String, Stopping>, notifying: bool) {
    stopping.retain(|name, s| {
        let status = match s.child.try_wait() {
            Ok(None) if s.since.elapsed() < STOP_LIMIT => return true,
            Ok(None) => {
                let _ = s.child.kill();
                let _ = s.child.wait();
                out!(
                    "{} gave up stopping `{name}`: it took over {} min; `umpio down -e {name}` \
                     stops it",
                    Utc::now(),
                    STOP_LIMIT.as_secs() / 60
                );
                return false;
            }
            Ok(Some(status)) => status,
            Err(_) => return false,
        };
        match autopull::Report::last(paths, name, s.began) {
            Some(r) => {
                out!(
                    "{} stopped `{name}`: idle for {:?}; {}",
                    Utc::now(),
                    s.limit,
                    r.line()
                );
                if let Some(note) = r.note().filter(|_| notifying) {
                    notify::show_logged(&note);
                }
            }
            None if status.success() => {
                out!("{} stopped `{name}`: idle for {:?}", Utc::now(), s.limit)
            }
            None => out!("{} could not stop `{name}` ({status})", Utc::now()),
        }
        false
    });
}

/// Start the watcher in the background; a second one exits at once (it holds a lock). The
/// running one is told which binary this is, and gives way to it if it isn't that one.
pub fn spawn(ctx: &Ctx) {
    spawn_in(&ctx.paths);
}

/// [`spawn`], for the config dir `paths` names.
pub fn spawn_in(paths: &Paths) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = std::fs::create_dir_all(&paths.data);
    let _ = std::fs::write(exe_file(paths), exe.to_string_lossy().as_bytes());
    start(paths, &exe);
}

/// Start the binary that should watch unless a watcher runs, leaving which one that is as the
/// latest command named it; whether one ran.
pub fn keep_running(paths: &Paths) -> bool {
    if running(paths) {
        return true;
    }
    if let Some((exe, _)) = wanted(paths) {
        start(paths, &exe);
    }
    false
}

/// The envs whose dev container runs: what the watcher watches, and runs for.
fn running_envs(envs: Vec<String>, states: &crate::runtime::States) -> Vec<String> {
    envs.into_iter()
        .filter(|e| states.running(&names::dev(e)))
        .collect()
}

/// Whether a watcher has something to watch in `states`: an env runs.
pub fn needed(paths: &Paths, states: &crate::runtime::States) -> bool {
    config::list_envs(paths).is_ok_and(|envs| !running_envs(envs, states).is_empty())
}

/// Where `spawn` names the binary the latest command ran from.
fn exe_file(paths: &Paths) -> PathBuf {
    paths.data.join("watch.exe")
}

/// What `start` runs: an older binary's watcher may start a newer one with them.
pub const ARGS: [&str; 1] = ["watch"];

/// Start `exe watch` in the background, its output to the watcher's log.
fn start(paths: &Paths, exe: &Path) {
    let Ok(log) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.watch_log())
    else {
        return;
    };
    let Ok(err) = log.try_clone() else {
        return;
    };
    let mut c = Command::new(exe);
    c.args(ARGS).stdin(Stdio::null()).stdout(log).stderr(err);
    // Out of the terminal's process group, so closing the terminal doesn't end it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        c.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    if let Ok(mut child) = c.spawn() {
        // Reaped by a thread, for long-running callers (`umpio ui`).
        std::thread::spawn(move || child.wait());
    }
}

fn lock_path(paths: &Paths) -> PathBuf {
    paths.data.join("watch.lock")
}

/// A watcher runs for this config dir: it holds its lock, so a shared one is refused.
pub fn running(paths: &Paths) -> bool {
    File::open(lock_path(paths))
        .is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

/// Take the watcher's lock. `running` holds it shared for an instant, so a watcher starting
/// then tries again before leaving it to the one that runs.
fn take_lock(path: &Path) -> Result<Option<File>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let lock = File::create(path).with_context(|| format!("create {}", path.display()))?;
    for _ in 0..3 {
        if lock.try_lock().is_ok() {
            return Ok(Some(lock));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(None)
}

/// Stop the watcher of this config dir, if one runs, and wait until it has: a watcher leaves
/// once its lock file is gone. Whether one ran.
pub fn stop(paths: &Paths) -> Result<bool> {
    let path = lock_path(paths);
    let Ok(lock) = File::open(&path) else {
        return Ok(false);
    };
    if lock.try_lock_shared().is_ok() {
        return Ok(false);
    }
    std::fs::remove_file(&path)?;
    let deadline = Instant::now() + STOP_WAIT;
    while Instant::now() < deadline {
        // Ours once the watcher has exited: the lock goes with the process.
        if lock.try_lock_shared().is_ok() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    anyhow::bail!(
        "the background watcher did not stop within {} s",
        STOP_WAIT.as_secs()
    )
}

/// The binary that should watch, and when it was built: the one the latest command ran from
/// (so a Homebrew upgrade's new, differently named binary counts), else this one.
fn wanted(paths: &Paths) -> Option<(PathBuf, SystemTime)> {
    let exe = std::fs::read_to_string(exe_file(paths))
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok())?;
    let built = exe.metadata().ok()?.modified().ok()?;
    Some((exe, built))
}

/// Whether `exe` starts (its `--version` succeeds).
fn runs(exe: &Path) -> bool {
    Command::new(exe)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The watcher itself (`umpio watch`, started by `spawn`).
pub fn watch() -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let lock_file = lock_path(&ctx.paths);
    let Some(lock) = take_lock(&lock_file)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let mut w = Watcher::new(&ctx.paths);
    loop {
        std::thread::sleep(TICK);
        // `stop` (umpio uninstall) removed it, and waits for this process to leave.
        if !lock_file.exists() {
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(exe) = w.newer(&ctx.paths) {
            println!("{} handing over to {}", Utc::now(), exe.display());
            w.followers.flush();
            drop(w);
            drop(lock);
            start(&ctx.paths, &exe);
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(done) = w.tick() {
            // What the gates log as they stop is stored, while a watcher started meanwhile
            // takes the lock.
            let followers = w.followers.clone();
            drop(w);
            drop(lock);
            followers.finish();
            return done;
        }
    }
}

/// What one tick looked at, read once for every step.
struct Tick<'a> {
    ctx: &'a Ctx,
    states: &'a crate::runtime::States,
    /// The envs whose dev container runs.
    running: &'a [String],
    /// Each running env's file.
    cfgs: &'a config::Configs,
    notifying: bool,
}

impl<'a> Tick<'a> {
    fn cfg(&self, name: &str) -> Option<&'a config::EnvConfig> {
        self.cfgs.get(name).and_then(Option::as_ref)
    }

    /// The running envs whose gate runs too.
    fn gates(&self) -> impl Iterator<Item = &'a String> {
        let states = self.states;
        self.running
            .iter()
            .filter(move |e| states.running(&names::gate(e)))
    }
}

/// What the watcher carries from one tick to the next. Its fields drop in order, so at a
/// handover what runs through this process closes first: forwarded connections end, and an
/// env's network on Apple pauses until the new watcher joins its links again, which its
/// connections outlast.
struct Watcher {
    forwards: HashMap<(String, u16), ports::Forward>,
    live: crate::liverelay::Relays,
    mounts: crate::mounts::Mounts,
    /// One long-lived look at each running dev container's listening ports.
    listeners: ports::Listeners,
    /// Apple: each running dev container's tun link, joined to its gate.
    #[cfg(unix)]
    links: HashMap<String, crate::tunlink::Link>,
    #[cfg(not(unix))]
    links: HashMap<String, ()>,
    /// Apple: each running gate's links to the vault.
    #[cfg(unix)]
    uplinks: HashMap<String, crate::tunlink::Uplinks>,
    /// Apple: each running gate's dials to private addresses, made from this Mac, and the
    /// gates the container networks they refuse were last read for.
    #[cfg(unix)]
    dialers: Option<crate::hostdial::Dialers>,
    #[cfg(unix)]
    dial_gates: Option<(Vec<String>, Instant)>,
    /// When this binary was built, as it started: a rebuild in place is newer.
    built: Option<SystemTime>,
    /// The binary that should watch, as the last tick found it.
    seen: Option<(PathBuf, SystemTime)>,
    /// Apple restarts nothing on its own: a gate seen stopped under a running dev container
    /// (since when, and when it was last started here).
    gate_down: HashMap<String, (Instant, Option<Instant>)>,
    older: Older,
    refused: HashSet<(String, u16)>,
    recorded: Option<BTreeMap<String, ports::Watched>>,
    /// What the gates' events have to tell: notifications, and the credentials upstreams
    /// refused.
    notices: notify::Notices,
    /// Follows each running gate's events and the vault's, into the event store and
    /// `notices`.
    followers: history::Followers,
    idle_since: HashMap<String, Instant>,
    idle_checked: Instant,
    no_env_since: Option<Instant>,
    /// Since when mount helpers have run with no dev container.
    served_alone: Option<Instant>,
    creds_checked: Instant,
    reread: HashMap<String, Instant>,
    azcli: Azcli,
    disk_checked: Option<Instant>,
    /// Open egress closed here, by the end it had.
    closed: HashMap<String, DateTime<Utc>>,
    stopping: HashMap<String, Stopping>,
    /// A pull owed to an env that stopped unseen (a crash, a restart of this machine) is
    /// finished by a process of its own, so this loop never waits for one.
    recovering: Option<std::process::Child>,
    recover_checked: Option<Instant>,
    ran: Vec<String>,
    /// Since when the looks below have failed.
    failing: Option<Instant>,
}

impl Watcher {
    fn new(paths: &Paths) -> Self {
        let notices = notify::Notices::default();
        Watcher {
            forwards: HashMap::new(),
            live: crate::liverelay::Relays::default(),
            mounts: crate::mounts::Mounts::default(),
            listeners: ports::Listeners::default(),
            links: HashMap::new(),
            #[cfg(unix)]
            uplinks: HashMap::new(),
            #[cfg(unix)]
            dialers: None,
            #[cfg(unix)]
            dial_gates: None,
            built: std::env::current_exe()
                .ok()
                .and_then(|p| p.metadata().ok())
                .and_then(|m| m.modified().ok()),
            seen: wanted(paths),
            gate_down: HashMap::new(),
            older: Older::default(),
            refused: HashSet::new(),
            recorded: None,
            notices: notices.clone(),
            followers: history::Followers::new(paths, notices),
            idle_since: HashMap::new(),
            idle_checked: Instant::now(),
            no_env_since: None,
            served_alone: None,
            creds_checked: Instant::now(),
            reread: HashMap::new(),
            azcli: Azcli::default(),
            disk_checked: None,
            closed: HashMap::new(),
            stopping: HashMap::new(),
            recovering: None,
            recover_checked: None,
            ran: Vec::new(),
            failing: None,
        }
    }

    /// The newer binary to hand over to (an older one run in between changes nothing), once its
    /// file stayed the same for a tick (a build may still be writing it) and it starts.
    fn newer(&mut self, paths: &Paths) -> Option<PathBuf> {
        let now = wanted(paths);
        if now == self.seen
            && let Some((exe, t)) = &now
            && self.built.is_none_or(|b| *t > b)
            && runs(exe)
        {
            return Some(exe.clone());
        }
        self.seen = now;
        None
    }

    /// One round of every step; what the watcher ends with, once it ends. A failed look (a
    /// config being saved, the runtime busy or restarting) keeps every forward and link and
    /// waits for the next tick.
    fn tick(&mut self) -> Option<Result<ExitCode>> {
        let ctx = match Ctx::load() {
            Ok(c) => c,
            Err(e) if gave_up(&mut self.failing, &self.links) => return Some(Err(e)),
            Err(_) => return None,
        };
        let notifying = ctx.global.notifications.unwrap_or(true);
        settle_stops(&ctx.paths, &mut self.stopping, notifying);
        let states = match ctx.rt.states() {
            Ok(s) => s,
            Err(_) if !gave_up(&mut self.failing, &self.links) => return None,
            Err(_) => Default::default(),
        };
        if states.vm_stopped && self.stopping.is_empty() {
            return Some(Ok(ExitCode::SUCCESS));
        }
        let envs = match config::list_envs(&ctx.paths) {
            Ok(e) => e,
            Err(e) if gave_up(&mut self.failing, &self.links) => return Some(Err(e)),
            Err(_) => return None,
        };
        self.failing = None;
        let served = crate::mounts::served_envs(&envs, &states);
        let running = running_envs(envs, &states);
        self.recover(&ctx.paths, &running);
        let cfgs = config::configs(&ctx.paths, &served);
        // A mount and a relay never hold one folder: mounts no longer wanted go before the
        // relays act, and new ones start once the relays let go.
        self.mounts.release(&ctx, &states, &served, &cfgs);
        self.live.keep(&ctx, &running, &cfgs, &self.mounts.seen());
        self.mounts.hold(&ctx);
        let t = Tick {
            ctx: &ctx,
            states: &states,
            running: &running,
            cfgs: &cfgs,
            notifying,
        };
        #[cfg(unix)]
        if ctx.rt.flavor == crate::runtime::Flavor::Apple {
            self.link(&t);
        }
        if ctx.rt.flavor == crate::runtime::Flavor::Apple {
            restart_gates(&ctx, &states, &running, &mut self.gate_down);
        }
        self.listeners.retain(|e| running.iter().any(|r| r == e));
        self.older.0.retain(|e, _| running.contains(e));
        // An env whose helper mounts its folder before its dev container starts is served.
        if running.is_empty() {
            if served.is_empty() {
                self.served_alone = None;
                return self.no_envs(&ctx);
            }
            let since = *self.served_alone.get_or_insert_with(Instant::now);
            if since.elapsed() >= SERVED_ALONE {
                for env in &served {
                    if let Err(e) = crate::mounts::down(&ctx, env) {
                        out!("{} `{env}`'s mounts left over: {e:#}", Utc::now());
                    }
                }
                self.served_alone = None;
            }
            return None;
        }
        self.served_alone = None;
        self.no_env_since = None;
        self.follow(&t);
        self.look_at_disk(&t);
        self.forward(&t);
        self.close_open_egress(&t);
        self.renew_credentials(&t);
        self.stop_idle(&t);
        None
    }

    /// Start a process that finishes the pulls owed to stopped envs, when an env stopped and now
    /// and then: its stop may have been the CLI's own.
    fn recover(&mut self, paths: &Paths, running: &[String]) {
        if self
            .recovering
            .as_mut()
            .is_some_and(|c| !matches!(c.try_wait(), Ok(None)))
        {
            self.recovering = None;
        }
        let look = self
            .recover_checked
            .is_none_or(|t| t.elapsed() >= RECOVER_EVERY)
            || self.ran != running;
        if look && self.recovering.is_none() {
            self.recover_checked = Some(Instant::now());
            let busy = |e: &str| running.iter().any(|r| r == e) || self.stopping.contains_key(e);
            if autopull::due(paths, &busy) {
                match umpio(&["recover"]) {
                    Ok(child) => self.recovering = Some(child),
                    Err(e) => println!("{} pulls owed not seen to: {e}", Utc::now()),
                }
            }
        }
        running.clone_into(&mut self.ran);
    }

    /// On Apple: join each running dev container's tun link to its gate, each running gate's
    /// links to the vault, and its dials to private addresses to this Mac's.
    #[cfg(unix)]
    fn link(&mut self, t: &Tick) {
        let (ctx, running) = (t.ctx, t.running);
        self.links.retain(|e, _| running.contains(e));
        for name in running {
            self.links.entry(name.clone()).or_insert_with(|| {
                let s = env::link_sockets(ctx, name);
                out!("{} linking `{name}` to its gate", Utc::now());
                crate::tunlink::Link::start(s.dev, s.gate)
            });
        }
        let gates: Vec<String> = t.gates().cloned().collect();
        self.uplinks.retain(|e, _| gates.contains(e));
        for name in &gates {
            self.uplinks.entry(name.clone()).or_insert_with(|| {
                let s = env::link_sockets(ctx, name);
                let vault = env::vault_socket(ctx);
                crate::tunlink::Uplinks::start(s.uplink, vault, name.clone())
            });
        }
        if self.dialers.is_none() && !gates.is_empty() {
            self.dialers = crate::hostdial::Dialers::new().ok();
        }
        if let Some(d) = self.dialers.as_mut() {
            // A gate made anew within a tick can be on another network: read them now and then.
            let stale = self
                .dial_gates
                .as_ref()
                .is_none_or(|(g, t)| *g != gates || t.elapsed() >= RECOVER_EVERY);
            if stale && let Ok(nets) = ctx.rt.container_nets() {
                d.set_nets(&nets);
                self.dial_gates = Some((gates.clone(), Instant::now()));
            }
            let want: Vec<(String, PathBuf)> = gates
                .iter()
                .map(|e| (e.clone(), env::link_sockets(ctx, e).dial))
                .collect();
            d.keep(&want);
        }
    }

    /// No env runs: nothing is forwarded or relayed, and umpio's VM stops once none has run
    /// for the idle limit. An env being stopped is still to be reported.
    fn no_envs(&mut self, ctx: &Ctx) -> Option<Result<ExitCode>> {
        self.forwards.clear();
        self.live.clear();
        self.mounts.clear();
        self.refused.clear();
        record(
            &ctx.paths,
            &self.forwards,
            &self.refused,
            &mut self.recorded,
        );
        if !self.stopping.is_empty() {
            return None;
        }
        // Without a VM of umpio's own there is nothing left to stop.
        if !machine::is_umpio(ctx.rt.connection.as_deref()) {
            return Some(Ok(ExitCode::SUCCESS));
        }
        let since = *self.no_env_since.get_or_insert_with(Instant::now);
        let limit = idle::limit(&ctx.global, &Default::default());
        if limit.is_some_and(|l| since.elapsed() >= l) {
            if env::stop_vm_if_unused(ctx).unwrap_or(false) {
                println!(
                    "{} stopped umpio's VM: no env ran for {limit:?}",
                    Utc::now()
                );
            }
            return Some(Ok(ExitCode::SUCCESS));
        }
        None
    }

    /// Follow each running gate's events and the vault's into the event store, a gate's
    /// notifications hiding what its mutes hide, and post what is due.
    fn follow(&mut self, t: &Tick) {
        for name in t.gates() {
            let mutes = t
                .cfg(name)
                .map(|c| events::Mutes::new(&t.ctx.global.mutes_for(c)));
            self.notices.mutes(name, mutes);
            self.followers.gate(&t.ctx.rt, name);
        }
        if t.states.running(&names::vault()) {
            self.followers.vault(&t.ctx.rt);
        }
        self.notices.flush(t.notifying);
    }

    /// Every [`DISK_EVERY`], what `disk::notes` finds to say of the disk.
    fn look_at_disk(&mut self, t: &Tick) {
        if self.disk_checked.is_some_and(|c| c.elapsed() < DISK_EVERY) {
            return;
        }
        self.disk_checked = Some(Instant::now());
        for n in crate::disk::notes(t.ctx, t.notifying) {
            if t.notifying {
                notify::show_logged(&n);
            } else {
                println!("{} {}", Utc::now(), n.title);
            }
        }
    }

    /// Forwards follow what each env listens on.
    fn forward(&mut self, t: &Tick) {
        let ctx = t.ctx;
        let mut wanted: HashSet<(String, u16)> = HashSet::new();
        for name in t.running {
            let auto = t
                .cfg(name)
                .and_then(|c| c.auto_forward)
                .or(ctx.global.auto_forward)
                .unwrap_or(true);
            if !auto {
                self.listeners.remove(name);
                continue;
            }
            let dev = names::dev(name);
            let open = if self.older.holds(&ctx.paths, name) {
                None
            } else {
                match self.listeners.look(&ctx.rt, name, Instant::now()) {
                    ports::Listened::Ports(open) => Some(open),
                    ports::Listened::Unknown => None,
                    ports::Listened::Older(o) => {
                        self.older.found(&ctx.paths, &o, t.notifying);
                        None
                    }
                }
            };
            let Some(open) = open else {
                // A failed look (the runtime busy) keeps what is forwarded, and what is taken:
                // dropping a forward would refuse the next connections.
                let kept = self.forwards.keys().chain(self.refused.iter());
                wanted.extend(kept.filter(|(e, _)| e == name).cloned());
                continue;
            };
            let (mut quiet, mut all) = (0, 0);
            for port in open.into_iter().filter(|p| ports::forwards_on_its_own(*p)) {
                if port >= ports::QUIET_FROM {
                    quiet += 1;
                    if quiet > ports::MAX_QUIET {
                        continue;
                    }
                }
                all += 1;
                if all > ports::MAX_FORWARDS {
                    continue;
                }
                let key = (name.clone(), port);
                wanted.insert(key.clone());
                if self.forwards.contains_key(&key) || self.refused.contains(&key) {
                    continue;
                }
                match ports::Forward::start(&ctx.rt, &dev, port, port) {
                    Ok(f) => {
                        out!("{} localhost:{port} → `{name}`", Utc::now());
                        self.forwards.insert(key, f);
                    }
                    Err(e) => {
                        out!("{} not forwarding `{name}`:{port}: {e:#}", Utc::now());
                        self.refused.insert(key);
                    }
                }
            }
        }
        self.forwards.retain(|k, _| wanted.contains(k));
        self.refused.retain(|k| wanted.contains(k));
        record(
            &ctx.paths,
            &self.forwards,
            &self.refused,
            &mut self.recorded,
        );
    }

    /// Open egress ends by this machine's clock: the gate checks the VM's, which can lag after
    /// this machine sleeps. Its policy is applied again without it, once.
    fn close_open_egress(&mut self, t: &Tick) {
        for name in t.running {
            let until = t.cfg(name).and_then(|c| c.egress.open_until);
            if let Some(until) = until.filter(|u| *u <= Utc::now())
                && self.closed.get(name) != Some(&until)
                && crate::sync::reapply(t.ctx, name).is_ok()
            {
                out!("{} closed open egress of `{name}`", Utc::now());
                self.closed.insert(name.clone(), until);
            }
        }
    }

    /// Every [`CREDS_EVERY`], the credentials upstreams refused read again, and the Azure CLI's
    /// tokens renewed before they expire.
    fn renew_credentials(&mut self, t: &Tick) {
        if self.creds_checked.elapsed() < CREDS_EVERY {
            return;
        }
        self.creds_checked = Instant::now();
        reread_refused(t.ctx, self.notices.take_refused(), &mut self.reread);
        self.azcli.renew(t.ctx, t.running, t.cfgs);
    }

    /// Every [`IDLE_EVERY`], stop each env idle for its `idle_stop`, by a process of its own.
    fn stop_idle(&mut self, t: &Tick) {
        if self.idle_checked.elapsed() < IDLE_EVERY {
            return;
        }
        self.idle_checked = Instant::now();
        let ctx = t.ctx;
        for name in t.running {
            if self.stopping.contains_key(name) {
                continue;
            }
            let limit = t.cfg(name).and_then(|c| idle::limit(&ctx.global, c));
            let activity = if self.older.holds(&ctx.paths, name) {
                None
            } else {
                idle::activity(ctx, name)
                    .inspect_err(|e| {
                        if let Some(o) = e.downcast_ref::<OlderHelper>() {
                            self.older.found(&ctx.paths, o, t.notifying);
                        }
                    })
                    .ok()
            };
            if activity.as_ref().is_some_and(|a| !a.is_empty()) {
                crate::used::touch(&ctx.paths, name);
            }
            let quiet = activity.is_some_and(|a| a.is_empty());
            let (Some(limit), true) = (limit, quiet) else {
                self.idle_since.remove(name);
                continue;
            };
            let since = *self
                .idle_since
                .entry(name.clone())
                .or_insert_with(Instant::now);
            if since.elapsed() < limit {
                continue;
            }
            self.idle_since.remove(name);
            match umpio(&["down", "-e", name, "--idle"]) {
                Ok(child) => {
                    if autopull::on(&ctx.paths, name) {
                        out!("{} stopping `{name}` and pulling its files", Utc::now());
                    }
                    let s = Stopping {
                        child,
                        since: Instant::now(),
                        began: Utc::now(),
                        limit,
                    };
                    self.stopping.insert(name.clone(), s);
                }
                Err(e) => out!("{} could not stop `{name}`: {e}", Utc::now()),
            }
        }
    }
}

/// Running envs whose helper answered as one older than this CLI, each by the tools it was
/// found with ([`EnvState::tools`]): their ports and idle look, which need the new helper, wait
/// until `up` refills the tools volume.
#[derive(Default)]
struct Older(HashMap<String, Option<String>>);

impl Older {
    fn tools(paths: &Paths, env: &str) -> Option<String> {
        EnvState::load(paths, env).ok().flatten()?.tools
    }

    /// Whether `env`'s helper was found older and its tools are as they were then.
    fn holds(&mut self, paths: &Paths, env: &str) -> bool {
        let Some(found) = self.0.get(env) else {
            return false;
        };
        if *found == Self::tools(paths, env) {
            return true;
        }
        self.0.remove(env);
        false
    }

    /// An env's helper answered as `older` does: said once in the log, and as a notification
    /// with `notifying`.
    fn found(&mut self, paths: &Paths, older: &OlderHelper, notifying: bool) {
        let tools = Self::tools(paths, &older.env);
        if self.0.insert(older.env.clone(), tools).is_some() {
            return;
        }
        println!("{} {older}", Utc::now());
        if notifying {
            notify::show_logged(&older_note(older));
        }
    }
}

/// What a notification says of an env whose helper is older than this CLI.
fn older_note(older: &OlderHelper) -> notify::Note {
    notify::Note {
        title: format!(
            "{}: env `{}` has an older umpio's helper",
            names::instance(),
            older.env
        ),
        body: format!(
            "{}. Until then its ports aren't forwarded and it doesn't stop when idle.",
            older.fix()
        ),
    }
}

/// How long a gate stays stopped under a running dev container before it is started again
/// (longer than `up` leaves one between creating and starting it), and how often at most.
const GATE_DOWN_FOR: Duration = Duration::from_secs(5);
const GATE_RESTART_EVERY: Duration = Duration::from_secs(30);

/// On Apple, where nothing restarts a container that stopped: start the gate of each env whose
/// dev container runs (`down` stops the dev container first, so that gate stopped on its own).
/// It serves at once from its state volume, as after podman's own restart.
fn restart_gates(
    ctx: &Ctx,
    states: &crate::runtime::States,
    running: &[String],
    gate_down: &mut HashMap<String, (Instant, Option<Instant>)>,
) {
    gate_down.retain(|e, _| running.contains(e));
    for name in running {
        let gate = names::gate(name);
        if states.running(&gate) || !states.exists(&gate) {
            if let Some(d) = gate_down.get_mut(name) {
                d.0 = Instant::now();
            }
            continue;
        }
        let (since, last) = gate_down
            .entry(name.clone())
            .or_insert((Instant::now(), None));
        if since.elapsed() < GATE_DOWN_FOR || last.is_some_and(|l| l.elapsed() < GATE_RESTART_EVERY)
        {
            continue;
        }
        *last = Some(Instant::now());
        match ctx.rt.run(["start", &gate]) {
            Ok(_) => out!("{} started the stopped gate of `{name}`", Utc::now()),
            Err(e) => out!("{} could not start the gate of `{name}`: {e:#}", Utc::now()),
        }
    }
}

/// Write what is forwarded for `status` and the UI, when it changed.
fn record(
    paths: &Paths,
    forwards: &HashMap<(String, u16), ports::Forward>,
    refused: &HashSet<(String, u16)>,
    recorded: &mut Option<BTreeMap<String, ports::Watched>>,
) {
    let mut now: BTreeMap<String, ports::Watched> = BTreeMap::new();
    for (env, port) in forwards.keys() {
        now.entry(env.clone()).or_default().forwarded.insert(*port);
    }
    for (env, port) in refused {
        now.entry(env.clone()).or_default().taken.insert(*port);
    }
    if recorded.as_ref() == Some(&now) {
        return;
    }
    match ports::save_watched(paths, &now) {
        Ok(()) => *recorded = Some(now),
        Err(e) => println!("{} forwards not recorded: {e:#}", Utc::now()),
    }
}

/// The `azcli:` tokens the vault holds for running envs, kept from expiring.
#[derive(Default)]
struct Azcli {
    /// When each token read expires.
    expires: HashMap<String, DateTime<Utc>>,
    /// When each was last read, and whether that failed.
    read: HashMap<String, (Instant, bool)>,
}

impl Azcli {
    /// Read again the tokens that expire within [`AZCLI_RENEW`], and any not read yet, if the
    /// vault holds them: one it doesn't hold (locked) stays unloaded. Only an env's own
    /// `[credentials.azure]` names `azcli:` tokens, so only an env with one is compiled.
    fn renew(&mut self, ctx: &Ctx, running: &[String], cfgs: &config::Configs) {
        let mut refs = BTreeSet::new();
        let has_azure = |name: &str| {
            cfgs.get(name)
                .and_then(Option::as_ref)
                .is_some_and(|c| c.credentials.azure.is_some())
        };
        for name in running.iter().filter(|e| has_azure(e)) {
            if let Ok(plan) = env::plan(ctx, name) {
                refs.extend(
                    plan.compiled
                        .vault_refs()
                        .into_iter()
                        .filter(|r| r.starts_with(azure_identity::AZCLI)),
                );
            }
        }
        self.expires.retain(|r, _| refs.contains(r));
        self.read.retain(|r, _| refs.contains(r));
        let now = Utc::now();
        let due: BTreeSet<String> = refs
            .into_iter()
            .filter(|r| self.expires.get(r).is_none_or(|e| *e - now < AZCLI_RENEW))
            .filter(|r| {
                self.read.get(r).is_none_or(|(at, failed)| {
                    at.elapsed()
                        >= if *failed {
                            AZCLI_FAILED_AGAIN
                        } else {
                            AZCLI_AGAIN
                        }
                })
            })
            .collect();
        if due.is_empty() {
            return;
        }
        let Ok(status) = crate::ctl::vault_status(&ctx.rt) else {
            return;
        };
        let (due, r) = match sync::renew(ctx, &status, &due) {
            Ok(renewed) => renewed,
            Err(e) => {
                println!("{} Azure tokens not renewed: {e:#}", Utc::now());
                return;
            }
        };
        for d in &due {
            let exp = r.expires.get(d);
            self.read.insert(d.clone(), (Instant::now(), exp.is_none()));
            if let Some(exp) = exp {
                self.expires.insert(d.clone(), *exp);
            }
        }
        if r.changed > 0 {
            println!(
                "{} renewed {} Azure token(s) from az",
                Utc::now(),
                r.changed
            );
        }
        for f in r.failed {
            println!("{}   not renewed: {f}", Utc::now());
        }
    }
}

/// Credentials an upstream refused (401) since the last look (`refused`: their bindings, by
/// env, as the gates' follows saw them): read again from the secret store when that needs no
/// one there (`secrets::unattended`), else named in the log for `umpio vault reload`; only
/// those the vault holds (`sync::renew`). Each reference at most once per [`REREAD_AFTER`].
fn reread_refused(
    ctx: &Ctx,
    refused: HashMap<String, BTreeSet<String>>,
    tried: &mut HashMap<String, Instant>,
) {
    let mut due = BTreeSet::new();
    for (name, refused) in refused {
        let Ok(plan) = env::plan(ctx, &name) else {
            continue;
        };
        for b in &refused {
            let Some(spec) = plan.compiled.bindings.get(b) else {
                continue;
            };
            let r = spec.secret_ref();
            if tried.get(r).is_some_and(|t| t.elapsed() < REREAD_AFTER) {
                continue;
            }
            tried.insert(r.to_string(), Instant::now());
            if secrets::unattended(&ctx.global, r) {
                due.insert(r.to_string());
            } else {
                out!(
                    "{} `{name}`: an upstream refused credential `{b}` ({r}); if it changed, \
                     `umpio vault reload` reads it again",
                    Utc::now()
                );
            }
        }
    }
    if due.is_empty() {
        return;
    }
    let refs: Vec<&str> = due.iter().map(String::as_str).collect();
    let status = match crate::ctl::vault_status(&ctx.rt) {
        Ok(s) => s,
        Err(e) => {
            println!("{} refused secrets not read again: {e:#}", Utc::now());
            return;
        }
    };
    match sync::renew(ctx, &status, &due) {
        Ok((_, r)) => {
            println!(
                "{} read refused secret(s) again ({}): {} changed",
                Utc::now(),
                refs.join(", "),
                r.changed
            );
            for f in r.failed {
                println!("{}   not read: {f}", Utc::now());
            }
        }
        Err(e) => println!("{} refused secrets not read again: {e:#}", Utc::now()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_looks_end_the_watcher_after_a_while_and_never_while_it_links() {
        let none: HashMap<String, ()> = HashMap::new();
        let mut since = None;
        assert!(!gave_up(&mut since, &none));
        assert!(since.is_some());
        let mut long = Instant::now().checked_sub(LOOK_FAILS);
        assert!(gave_up(&mut long, &none));
        let linked = HashMap::from([("web".to_string(), ())]);
        assert!(!gave_up(&mut long, &linked));
    }

    #[test]
    fn an_older_helper_is_looked_past_until_up_refills_the_tools() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let mut state = EnvState::fresh(1, None);
        state.tools = Some("0.8.4".into());
        state.save(&paths, "web").unwrap();
        let o = OlderHelper {
            env: "web".into(),
            flavor: crate::runtime::Flavor::Podman,
        };
        let mut older = Older::default();
        assert!(!older.holds(&paths, "web"));
        older.found(&paths, &o, false);
        assert!(older.holds(&paths, "web") && !older.holds(&paths, "api"));
        EnvState::update(&paths, "web", |s| s.tools = Some("0.8.5".into())).unwrap();
        assert!(!older.holds(&paths, "web"));
        assert!(older.0.is_empty());
        let note = older_note(&o);
        assert!(
            note.body.starts_with("`umpio up -e web` updates it."),
            "{note:?}"
        );
    }
}

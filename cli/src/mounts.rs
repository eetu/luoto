//! Folders of this machine mounted in an env: shares that are mounts (`[shares.<name>] mount
//! = true`) and a mounted workspace (`[workspace] mount = true`). The env reads and writes the
//! folder itself. The watcher serves each folder (`fileserver.rs`) to its client (`sandbox
//! mount`), which runs where the env's kernel is ([`Place`]): on podman and Docker in the env's
//! mount helper, a container of the tools image with `SYS_ADMIN` and `/dev/fuse`, no network,
//! and the env's shares and served volumes, whose folders pass every mount made in them on to
//! the dev container (shared in the runtime's own namespace, `rshared` in the helper,
//! `rslave` in the env); on Apple in the dev container, a VM of its own, which gets
//! `SYS_ADMIN` for it, and so under Sysbox (Docker's Enhanced Container Isolation), where no
//! container reaches the VM's namespaces and each has a user namespace of its own. A client
//! outlives the watcher that started it: the next one hands it a new stream
//! (`tools/src/mount.rs`).
//!
//! A helper mounts the workspace before the dev container starts, which binds the served
//! volume's folder, the mount on it, at `/workspace`; Apple's dev container mounts it once it
//! runs. `up` waits for it either way, and restarts a running dev container with a helper
//! made anew.
//!
//! What runs in the env doesn't see a mount go (gVisor keeps its own view), and a removal
//! there goes through a mount to this machine's files. So nothing removes under `/shares`
//! while a mount may be there: the helper, and every client with it, goes before the shares
//! and served volumes do; `up`'s prune keeps what is mounted; a relay never removes or writes
//! a folder a mount holds.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Utc;

use crate::config::EnvConfig;
use crate::env::Ctx;
use crate::liverelay::{LiveStatus, State};
use crate::names;
use crate::runtime::{Exec, Flavor, RunSpec, Runtime, exec};
use crate::shares::Source;

/// Where the helper mounts the env's shares volume.
const IN_HELPER: &str = "/mnt/shares";
/// Where the helper mounts the env's served volume, and the workspace on it.
const WORKSPACE_IN_HELPER: &str = "/mnt/workspace";
/// The workspace's mount as the watcher and status name it: no share's name has a `/`.
pub const WORKSPACE: &str = "/workspace";
/// How long a mount that ended or couldn't start waits to try again.
const RETRY: Duration = Duration::from_secs(10);
/// How long `up` waits for the workspace's mount.
const WORKSPACE_WAIT: Duration = Duration::from_secs(60);
/// How much of what a client says is kept, from its end.
const SAID_MAX: usize = 2048;
/// The helper's only process of its own: it waits to be stopped.
const HOLD: &str = "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done";

/// Where an env's mounts are made.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    /// The env's helper, whose mounts pass into the dev container (podman, Docker).
    Helper,
    /// The dev container itself: a VM of its own (Apple), or a user namespace of its own
    /// (Sysbox).
    Dev,
}

impl Place {
    /// Where this machine and its runtime make mounts, if they can.
    fn of(rt: &Runtime) -> Option<Place> {
        match rt.flavor {
            Flavor::Apple => Some(Place::Dev),
            _ if rt.propagates_mounts() => Some(Place::Helper),
            // Under Sysbox: no container shares the VM's mount namespace.
            Flavor::Docker => Some(Place::Dev),
            Flavor::Podman => None,
        }
    }

    fn container(self, env: &str) -> String {
        match self {
            Place::Helper => names::mounts(env),
            Place::Dev => names::dev(env),
        }
    }

    /// The folder the shares' mounts are made in.
    fn dir(self) -> &'static str {
        match self {
            Place::Helper => IN_HELPER,
            Place::Dev => crate::shares::IN_ENV,
        }
    }

    /// Where mount `name` (a share's, or [`WORKSPACE`]) is made, as the folder it is made in
    /// and its name there.
    fn at(self, name: &str) -> (&'static str, &str) {
        match (self, name) {
            (Place::Helper, WORKSPACE) => ("/mnt", "workspace"),
            (Place::Dev, WORKSPACE) => ("/", "workspace"),
            _ => (self.dir(), name),
        }
    }

    fn mountpoint(self, name: &str) -> String {
        match self.at(name) {
            ("/", n) => format!("/{n}"),
            (dir, n) => format!("{dir}/{n}"),
        }
    }

    /// An `exec` there as root; in the dev container one that is no one's work there.
    fn exec(self, env: &str) -> Exec {
        match self {
            Place::Helper => exec(&self.container(env)),
            Place::Dev => exec(&self.container(env)).root().env(crate::idle::PROBE),
        }
    }

    /// `sandbox` with `args` there, as root.
    fn sandbox<'a>(self, env: &str, args: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        self.with_sandbox(self.exec(env), args)
    }

    fn with_sandbox<'a>(self, e: Exec, args: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let bin = match self {
            // The tools image's own copy.
            Place::Helper => "/dist/bin/sandbox",
            Place::Dev => shared::SANDBOX,
        };
        e.argv(std::iter::once(bin).chain(args))
    }

    /// Whether a client mounts `name` there now.
    fn holds(self, rt: &Runtime, env: &str, name: &str) -> bool {
        let (dir, n) = self.at(name);
        rt.run(self.sandbox(env, ["mounts", dir]))
            .is_ok_and(|out| out.lines().any(|l| l == n))
    }
}

/// Whether `cfg` mounts its folder at `/workspace`.
pub fn workspace(cfg: &EnvConfig) -> bool {
    cfg.workspace.mount && cfg.workspace.dir.is_some()
}

/// Whether `cfg` names a mount: its workspace, or a share.
pub fn wanted(cfg: &EnvConfig) -> bool {
    workspace(cfg) || cfg.shares.values().any(|s| s.mount)
}

/// Why this machine's runtime can't mount a folder in an env, if it can't.
pub fn supported(rt: &Runtime) -> Result<()> {
    match Place::of(rt) {
        Some(_) => Ok(()),
        None => bail!(
            "a mounted folder needs a runtime umpio runs here (its own VM, Docker or Apple's \
             container): `umpio setup`"
        ),
    }
}

/// Whether env `env`'s dev container is made to take mounts: `cfg` names one and the runtime
/// passes them.
pub fn takes(rt: &Runtime, cfg: &EnvConfig) -> bool {
    wanted(cfg) && Place::of(rt).is_some()
}

/// Remove the folders of env `env`'s `/shares` but `keep` in its helper, which sees its own
/// mounts (gVisor shows a dev container none, so a share mounted meanwhile could be emptied
/// from there); false where no helper runs.
pub fn prune(ctx: &Ctx, env: &str, keep: &[&str]) -> bool {
    let place = Place::Helper;
    if Place::of(&ctx.rt) != Some(place)
        || !made(ctx, env)
        || !ctx.rt.is_running(&place.container(env))
    {
        return false;
    }
    let args = ["prune", place.dir()]
        .into_iter()
        .chain(keep.iter().copied());
    // Best effort, as the dev container's own prune.
    let _ = ctx.rt.run(place.sandbox(env, args));
    true
}

/// Whether env `env`'s dev container was made to take mounts; none when it isn't there.
pub fn dev_takes(rt: &Runtime, env: &str) -> Option<bool> {
    rt.container_state_label(&names::dev(env), names::LABEL_MOUNTS)
        .map(|(_, v)| v == "on")
}

/// Whether env `env`'s dev container makes its mounts itself, which needs `SYS_ADMIN` and
/// `/dev/fuse` there: on Apple, and under Sysbox.
pub fn in_dev(rt: &Runtime, cfg: &EnvConfig) -> bool {
    wanted(cfg) && Place::of(rt) == Some(Place::Dev)
}

/// Whether the env's workspace is the served volume, the mount a helper made on it: then its
/// dev container binds that at `/workspace` instead of the workspace volume.
pub fn served(rt: &Runtime, cfg: &EnvConfig) -> bool {
    workspace(cfg) && Place::of(rt) == Some(Place::Helper)
}

/// Whether a helper may have made a mount in a volume's folder, through which the runtime's
/// own walks of its volumes (`system df`) would go.
pub fn in_volumes(ctx: &Ctx) -> bool {
    Place::of(&ctx.rt) == Some(Place::Helper)
        && crate::config::list_envs(&ctx.paths).is_ok_and(|e| e.iter().any(|e| made(ctx, e)))
}

/// Whether mounts may have been made for env `env` since its state says so.
fn made(ctx: &Ctx, env: &str) -> bool {
    crate::state::EnvState::load(&ctx.paths, env)
        .ok()
        .flatten()
        .is_some_and(|s| s.mounts)
}

/// A volume the helper passes mounts on from: its name, its folder in the runtime's
/// namespace, and where the helper has it.
struct Passing {
    volume: String,
    folder: String,
    at: &'static str,
}

/// The volumes env `env`'s helper passes mounts on from, as `cfg` mounts shares and its
/// workspace.
fn passing(rt: &Runtime, env: &str, cfg: &EnvConfig) -> Result<Vec<Passing>> {
    let mut all = Vec::new();
    let kinds = [
        ("shares", IN_HELPER, cfg.shares.values().any(|s| s.mount)),
        ("served", WORKSPACE_IN_HELPER, workspace(cfg)),
    ];
    for (kind, at, wanted) in kinds {
        if wanted {
            let volume = names::volume(env, kind);
            let folder = rt.volume_folder(&volume)?;
            all.push(Passing { volume, folder, at });
        }
    }
    Ok(all)
}

/// Env `env`'s helper, each of `volumes` shared with what it mounts there.
fn helper_spec(ctx: &Ctx, env: &str, volumes: &[Passing]) -> RunSpec {
    let docker = ctx.rt.flavor == Flavor::Docker;
    RunSpec {
        name: names::mounts(env),
        image: ctx.image("tools"),
        networks: vec![("none".into(), None)],
        // Docker passes mounts only in a bind.
        mounts: volumes
            .iter()
            .filter(|_| !docker)
            .map(|v| (v.volume.clone(), v.at.into(), false))
            .collect(),
        propagation: volumes.iter().map(|v| (v.at.into(), "rshared")).collect(),
        shared_binds: volumes
            .iter()
            .filter(|_| docker)
            .map(|v| (v.folder.clone(), v.at.into(), "rshared"))
            .collect(),
        devices: vec!["/dev/fuse".into()],
        cap_drop_all: true,
        // Mounting, and making a mount's folder in a volume the env's user owns.
        cap_add: vec!["SYS_ADMIN".into(), "DAC_OVERRIDE".into()],
        // Docker's AppArmor profile refuses every mount.
        security_opts: [
            Some("label=disable"),
            docker.then_some("apparmor=unconfined"),
        ]
        .into_iter()
        .flatten()
        .map(String::from)
        .collect(),
        read_only: true,
        entrypoint: Some("/bin/sh".into()),
        cmd: vec!["-c".into(), HOLD.into()],
        labels: crate::env::labels(env, "mounts"),
        log_mb: Some(1),
        ..Default::default()
    }
}

/// Before env `env`'s dev container starts, when `cfg` names a mount: where a helper makes
/// them, the helper running from the tools image `tools_id` and its volumes passing mounts
/// on. Otherwise no helper. Whether a helper started now.
pub fn up(ctx: &Ctx, env: &str, cfg: &EnvConfig, tools_id: &str) -> Result<bool> {
    if !wanted(cfg) {
        down(ctx, env)?;
        return Ok(false);
    }
    let rt = &ctx.rt;
    let Some(place) = Place::of(rt) else {
        if workspace(cfg) {
            let why = supported(rt)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            bail!("env `{env}` mounts its folder, and {why}");
        }
        let named: Vec<String> = cfg
            .shares
            .iter()
            .filter(|(_, s)| s.mount)
            .map(|(n, _)| format!("`{n}`"))
            .collect();
        crate::progress::warn(&format!(
            "{} not mounted: a mounted share needs podman, Docker or Apple's container for now",
            named.join(", ")
        ));
        return Ok(false);
    };
    crate::state::EnvState::update(&ctx.paths, env, |s| s.mounts = true)?;
    if place == Place::Dev {
        return Ok(false);
    }
    let helper = names::mounts(env);
    let volumes = passing(rt, env, cfg)?;
    let mut spec = helper_spec(ctx, env, &volumes);
    let hash = crate::env::spec_hash(rt, &spec, tools_id);
    spec.labels.push((names::LABEL_SPEC.into(), hash.clone()));
    let now = rt.container_state_label(&helper, names::LABEL_SPEC);
    if now
        .as_ref()
        .is_some_and(|(state, label)| state == "running" && *label == hash)
    {
        return Ok(false);
    }
    if now.is_some() {
        rt.remove_container(&helper)?;
    }
    // What an ended helper mounted answers nothing now: a new client takes its place.
    let script: Vec<String> = volumes
        .iter()
        .map(|v| {
            format!(
                "({}) && ({})",
                clear_script(&v.folder, true),
                share_script(&v.folder)
            )
        })
        .collect();
    rt.in_runtime_namespace(&script.join(" && "), &ctx.image("tools"))
        .context("can't pass mounts into the env")?;
    rt.create_and_start(&spec)?;
    Ok(true)
}

/// Wait until env `env`'s folder is mounted, when `cfg` mounts it there and then: `before`
/// its dev container starts where a helper mounts it, after where the dev container does.
pub fn workspace_ready(ctx: &Ctx, env: &str, cfg: &EnvConfig, before: bool) -> Result<()> {
    let Some(place) = Place::of(&ctx.rt).filter(|_| workspace(cfg)) else {
        return Ok(());
    };
    if (place == Place::Helper) != before {
        return Ok(());
    }
    crate::watch::spawn(ctx);
    let dir = cfg.workspace.dir.as_deref().unwrap_or_default();
    let shown = crate::ssh::tilde(&crate::workspace::expand(dir));
    // A mount that ended before this wait (the env stopping) is tried again meanwhile.
    let since = Utc::now();
    crate::progress::wait(&format!("mounting {shown} at /workspace"), || {
        let start = Instant::now();
        while start.elapsed() < WORKSPACE_WAIT {
            if place.holds(&ctx.rt, env, WORKSPACE) {
                return Ok(());
            }
            let said = crate::liverelay::statuses(&ctx.paths, env)
                .into_iter()
                .find(|s| {
                    s.name == WORKSPACE
                        && s.state == State::Ended
                        && s.ended.is_some_and(|t| t >= since)
                });
            if let Some(e) = said.and_then(|s| s.error) {
                bail!("{shown} can't be mounted in env `{env}`: {e}");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        bail!(
            "{shown} wasn't mounted in env `{env}` within {} s: `umpio up -e {env}` tries again",
            WORKSPACE_WAIT.as_secs()
        )
    })
}

/// The script that makes `folder` pass every mount made in it, once.
fn share_script(folder: &str) -> String {
    format!(
        "d={}; awk -v d=\"$d\" '$5 == d {{ f = 1 }} END {{ exit !f }}' /proc/self/mountinfo \
         || mount --bind \"$d\" \"$d\"; mount --make-rshared \"$d\"",
        crate::text::sh_quote(folder)
    )
}

/// The script that detaches every mount under `folder`, deepest first, and with `all` those
/// on the folder itself.
fn clear_script(folder: &str, all: bool) -> String {
    let mut s = format!(
        "d={}; awk -v d=\"$d\" 'index($5, d \"/\") == 1 {{ print $5 }}' /proc/self/mountinfo \
         | sort -r | {{ s=0; while read -r m; do umount -l \"$m\" || s=1; done; [ $s = 0 ]; }}",
        crate::text::sh_quote(folder)
    );
    if all {
        s.push_str(
            " && while awk -v d=\"$d\" '$5 == d { f = 1 } END { exit !f }' /proc/self/mountinfo; \
             do umount -l \"$d\" || exit 1; done",
        );
    }
    s
}

/// End env `env`'s mounts, its dev container stopped: where a helper made them, the helper
/// goes, every client with it, and what they left in the runtime's namespace, the volumes'
/// folders no longer shared there. Nothing reaches this machine's folders through the env
/// after it.
pub fn down(ctx: &Ctx, env: &str) -> Result<()> {
    let rt = &ctx.rt;
    // Made in the dev container, the mounts went with it.
    if !made(ctx, env) || Place::of(rt) == Some(Place::Dev) {
        return Ok(());
    }
    let helper = names::mounts(env);
    if let Some(state) = rt.container_state(&helper) {
        if state == "running" {
            let _ = rt.run(Place::Helper.sandbox(env, ["unmount", IN_HELPER]));
            let (dir, name) = Place::Helper.at(WORKSPACE);
            let _ = rt.run(Place::Helper.sandbox(env, ["unmount", dir, name]));
        }
        rt.remove_container(&helper)?;
    }
    if rt.propagates_mounts() {
        for kind in ["shares", "served"] {
            if let Ok(folder) = rt.volume_folder(&names::volume(env, kind)) {
                rt.in_runtime_namespace(&clear_script(&folder, true), &ctx.image("tools"))?;
            }
        }
    }
    crate::state::EnvState::update(&ctx.paths, env, |s| s.mounts = false)?;
    Ok(())
}

/// Remove volume `name`. A volume a helper passed mounts on from first loses what it made of
/// its folder (shared, with mounts in it), run from the tools image `tools`: podman would
/// forget the volume and keep the folder.
pub fn remove_volume(rt: &Runtime, name: &str, tools: &str) -> Result<()> {
    if (name.ends_with("-shares") || name.ends_with("-served"))
        && rt.propagates_mounts()
        && let Ok(folder) = rt.volume_folder(name)
    {
        rt.in_runtime_namespace(&clear_script(&folder, true), tools)?;
    }
    rt.run(["volume", "rm", name]).map(drop)
}

/// The shares mounted for env `env`: none where nothing could mount one, `None` when what
/// holds them can't be asked.
pub fn held(ctx: &Ctx, env: &str) -> Option<BTreeSet<String>> {
    let Some(place) = Place::of(&ctx.rt).filter(|_| made(ctx, env)) else {
        return Some(BTreeSet::new());
    };
    if !ctx.rt.is_running(&place.container(env)) {
        return Some(BTreeSet::new());
    }
    let out = ctx
        .rt
        .run(place.sandbox(env, ["mounts", place.dir()]))
        .ok()?;
    Some(out.lines().map(str::to_string).collect())
}

/// A mount the watcher serves.
#[derive(Debug, Clone, PartialEq)]
struct Want {
    env: String,
    /// The share's, or [`WORKSPACE`].
    name: String,
    /// The folder as checked: real, inside home, never a key folder.
    folder: PathBuf,
    from: String,
    place: Option<Place>,
    /// The owner every file shows, as the client's side numbers the env's user.
    uid: u32,
}

/// A client's stream, with its server.
struct Held {
    want: Want,
    child: Child,
    /// What the client said, its last [`SAID_MAX`] bytes, and whether it mounted.
    said: Arc<Mutex<(String, bool)>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Held {
    fn start(rt: &Runtime, want: &Want) -> Result<Held> {
        let Some(place) = want.place else {
            bail!("no runtime here to mount it");
        };
        let server = crate::fileserver::Server::open(&want.folder, false)?;
        let mountpoint = place.mountpoint(&want.name);
        let uid = want.uid.to_string();
        let argv = place.with_sandbox(
            place.exec(&want.env).stdin(),
            ["mount", &mountpoint, "--uid", &uid, "--gid", &uid],
        );
        let mut child = rt
            .command()
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("start the mount's client")?;
        let (Some(to), Some(from), Some(err)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            bail!("the mount's client has no pipes");
        };
        let said = Arc::new(Mutex::new((String::new(), false)));
        {
            let said = said.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    let mut s = said.lock().unwrap_or_else(|p| p.into_inner());
                    if line == shared::mount::MOUNTED {
                        s.1 = true;
                    } else {
                        keep_said(&mut s.0, &line);
                    }
                }
            });
        }
        {
            let said = said.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::fileserver::serve(&server, from, to) {
                    let mut s = said.lock().unwrap_or_else(|p| p.into_inner());
                    keep_said(&mut s.0, &format!("{e:#}"));
                }
            });
        }
        Ok(Held {
            want: want.clone(),
            child,
            said,
        })
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn mounted(&self) -> bool {
        self.said.lock().unwrap_or_else(|p| p.into_inner()).1
    }

    fn status(&self) -> LiveStatus {
        LiveStatus {
            state: if self.mounted() {
                State::Live
            } else {
                State::Starting
            },
            ..status_of(&self.want)
        }
    }

    /// Its last words, shown safely.
    fn last_said(&self) -> Option<String> {
        let s = self.said.lock().unwrap_or_else(|p| p.into_inner());
        s.0.lines()
            .last()
            .filter(|l| !l.trim().is_empty())
            .map(crate::text::display)
    }
}

/// Add `line` to `said`, keeping its last [`SAID_MAX`] bytes.
fn keep_said(said: &mut String, line: &str) {
    said.push_str(line);
    said.push('\n');
    if said.len() > SAID_MAX {
        let mut cut = said.len() - SAID_MAX;
        while !said.is_char_boundary(cut) {
            cut += 1;
        }
        said.drain(..cut);
    }
}

fn status_of(want: &Want) -> LiveStatus {
    LiveStatus {
        name: want.name.clone(),
        from: want.from.clone(),
        ..LiveStatus::default()
    }
}

type Key = (String, String);

/// What the mounts tell the relays: the shares a mount holds or may still hold (a relay
/// neither writes nor removes their folder), and how each mount is doing.
#[derive(Debug, Default)]
pub struct Seen {
    pub busy: BTreeSet<Key>,
    pub statuses: Vec<(String, LiveStatus)>,
}

/// The watcher's mounts: a stream to each mount the envs it serves want, served here.
#[derive(Default)]
pub struct Mounts {
    held: BTreeMap<Key, Held>,
    /// A mount whose stream ended or can't start yet: how it was, and when to try again.
    waiting: BTreeMap<Key, (Want, LiveStatus, Instant)>,
    /// Mounts that couldn't be undone while their helper runs: tried again each time.
    stuck: BTreeSet<Key>,
    /// The mounts the envs want, as [`Mounts::release`] found them.
    wants: Vec<(Want, Blocked)>,
    /// The envs whose mounts this watcher has looked for, once each.
    looked: BTreeSet<String>,
}

/// Why a wanted mount can't run yet, as status shows it.
type Blocked = Option<(State, Option<String>)>;

impl Mounts {
    /// First of a tick: undo the mounts no longer wanted (their env stopped, the share gone
    /// or changed) and note the streams that ended, before the relays act. `envs` are those
    /// whose mounts are served: whose dev container runs, or whose helper does.
    pub fn release(
        &mut self,
        ctx: &Ctx,
        states: &crate::runtime::States,
        envs: &[String],
        cfgs: &crate::config::Configs,
    ) {
        let (wants, unread) = wanted_mounts(ctx, states, envs, cfgs);
        self.looked.retain(|e| envs.contains(e));
        self.clear_left(ctx, states, envs, &wants, &unread);
        let now = Instant::now();
        let keep = |k: &Key, w: &Want| {
            unread.contains(&k.0) || wants.iter().any(|(x, b)| b.is_none() && x == w)
        };
        let gone: Vec<Key> = self
            .held
            .iter_mut()
            .filter_map(|(k, h)| (!h.alive() || !keep(k, &h.want)).then(|| k.clone()))
            .collect();
        for k in gone {
            let Some(mut h) = self.held.remove(&k) else {
                continue;
            };
            if !h.alive() && keep(&k, &h.want) {
                // Its client keeps the mount and takes the next stream: at once after one that
                // worked.
                let st = LiveStatus {
                    state: State::Ended,
                    error: h.last_said(),
                    ended: Some(Utc::now()),
                    ..status_of(&h.want)
                };
                out!(
                    "{} mount `{}` of `{}` lost its stream",
                    Utc::now(),
                    k.1,
                    k.0
                );
                let at = if h.mounted() { now } else { now + RETRY };
                self.waiting.insert(k, (h.want.clone(), st, at));
                continue;
            }
            if !self.undo(&ctx.rt, states, &k) {
                self.stuck.insert(k.clone());
            }
            out!("{} mount `{}` of `{}` undone", Utc::now(), k.1, k.0);
        }
        let stuck: Vec<Key> = self.stuck.iter().cloned().collect();
        for k in stuck {
            if self.undo(&ctx.rt, states, &k) {
                self.stuck.remove(&k);
            }
        }
        self.waiting
            .retain(|k, (w, _, _)| unread.contains(&k.0) || wants.iter().any(|(x, _)| x == w));
        self.wants = wants;
    }

    /// Once per env and watcher: undo the mounts its clients hold that nothing wants, which
    /// a watcher before this one served and whose share went while none ran.
    fn clear_left(
        &mut self,
        ctx: &Ctx,
        states: &crate::runtime::States,
        envs: &[String],
        wants: &[(Want, Blocked)],
        unread: &[String],
    ) {
        let Some(place) = Place::of(&ctx.rt) else {
            return;
        };
        for env in envs {
            if self.looked.contains(env)
                || unread.contains(env)
                || !states.running(&place.container(env))
                || !made(ctx, env)
            {
                continue;
            }
            self.looked.insert(env.clone());
            let (ws_dir, ws_name) = place.at(WORKSPACE);
            let mut found: Vec<String> = Vec::new();
            for (dir, workspace) in [(place.dir(), false), (ws_dir, true)] {
                let Ok(out) = ctx.rt.run(place.sandbox(env, ["mounts", dir])) else {
                    continue;
                };
                for name in out.lines() {
                    match workspace {
                        true if name == ws_name => found.push(WORKSPACE.into()),
                        true => {}
                        false => found.push(name.into()),
                    }
                }
            }
            for name in found {
                let key = (env.clone(), name);
                let wanted = wants.iter().any(|(w, _)| w.env == key.0 && w.name == key.1);
                if !wanted && !self.undo(&ctx.rt, states, &key) {
                    self.stuck.insert(key);
                }
            }
        }
    }

    /// Undo mount `key` where it was made; whether it is surely gone (nothing runs there).
    fn undo(&self, rt: &Runtime, states: &crate::runtime::States, key: &Key) -> bool {
        let Some(place) = Place::of(rt) else {
            return true;
        };
        let (dir, name) = place.at(&key.1);
        !states.running(&place.container(&key.0))
            || rt
                .run(place.sandbox(&key.0, ["unmount", dir, name]))
                .is_ok()
    }

    /// What the relays are told this tick.
    pub fn seen(&self) -> Seen {
        let mut statuses: Vec<(String, LiveStatus)> = self
            .held
            .iter()
            .map(|((env, _), h)| (env.clone(), h.status()))
            .collect();
        for ((env, _), (_, st, _)) in &self.waiting {
            statuses.push((env.clone(), st.clone()));
        }
        for (w, b) in &self.wants {
            let key = (w.env.clone(), w.name.clone());
            if let Some((state, error)) = b
                && !self.held.contains_key(&key)
                && !self.waiting.contains_key(&key)
            {
                statuses.push((
                    w.env.clone(),
                    LiveStatus {
                        state: *state,
                        error: error.clone(),
                        ended: (*state == State::Ended).then(Utc::now),
                        ..status_of(w)
                    },
                ));
            }
        }
        Seen {
            busy: self.held.keys().chain(&self.stuck).cloned().collect(),
            statuses,
        }
    }

    /// Last of a tick, once the relays let go of their folders: start the streams wanted and
    /// not yet running, those that ended once they have waited.
    pub fn hold(&mut self, ctx: &Ctx) {
        let now = Instant::now();
        let wants = std::mem::take(&mut self.wants);
        for (w, blocked) in &wants {
            let key = (w.env.clone(), w.name.clone());
            if blocked.is_some()
                || self.held.contains_key(&key)
                || self.stuck.contains(&key)
                || self.waiting.get(&key).is_some_and(|(_, _, at)| *at > now)
            {
                continue;
            }
            // A dev container made before the env's first mount sees none of them, and on
            // Apple can't make one; a helper mounts the workspace before there is one.
            let helpers = w.name == WORKSPACE && w.place == Some(Place::Helper);
            if !helpers && dev_takes(&ctx.rt, &w.env) != Some(true) {
                let st = LiveStatus {
                    state: State::NeedsRecreate,
                    ..status_of(w)
                };
                self.waiting.insert(key, (w.clone(), st, now + RETRY));
                continue;
            }
            match Held::start(&ctx.rt, w) {
                Ok(h) => {
                    out!("{} mount `{}` of `{}` started", Utc::now(), w.name, w.env);
                    self.waiting.remove(&key);
                    self.held.insert(key, h);
                }
                Err(e) => {
                    let st = LiveStatus {
                        state: State::Ended,
                        error: Some(crate::text::display(&format!("{e:#}"))),
                        ended: Some(Utc::now()),
                        ..status_of(w)
                    };
                    self.waiting.insert(key, (w.clone(), st, now + RETRY));
                }
            }
        }
        self.wants = wants;
    }

    /// No env runs: every stream goes (the helpers went with their envs).
    pub fn clear(&mut self) {
        self.held.clear();
        self.waiting.clear();
        self.stuck.clear();
        self.wants.clear();
        self.looked.clear();
    }
}

/// The envs whose mounts the watcher serves: those whose dev container runs, and those whose
/// helper runs, which mounts the workspace before the dev container starts.
pub fn served_envs(envs: &[String], states: &crate::runtime::States) -> Vec<String> {
    envs.iter()
        .filter(|e| states.running(&names::dev(e)) || states.running(&names::mounts(e)))
        .cloned()
        .collect()
}

/// The mounts the envs in `envs` want, each with why it can't run yet, if it can't; and the
/// envs whose file couldn't be read, whose mounts are left as they are.
fn wanted_mounts(
    ctx: &Ctx,
    states: &crate::runtime::States,
    envs: &[String],
    cfgs: &crate::config::Configs,
) -> (Vec<(Want, Blocked)>, Vec<String>) {
    let mut wants = Vec::new();
    let mut unread = Vec::new();
    for env in envs {
        let Some(Some(cfg)) = cfgs.get(env) else {
            unread.push(env.clone());
            continue;
        };
        if !wanted(cfg) {
            continue;
        }
        let place = Place::of(&ctx.rt);
        // The helper numbers IDs as podman's own namespace does, the env's ID map aside.
        let mapped = match place {
            Some(Place::Helper) => crate::state::EnvState::load(&ctx.paths, env)
                .ok()
                .flatten()
                .and_then(|s| crate::env::dev_id_map(&ctx.rt, s.octet)),
            _ => None,
        };
        let uid = mapped.unwrap_or(0) + crate::env::UID.parse::<u32>().unwrap_or(1000);
        let dev = states.running(&names::dev(env));
        let runs = match place {
            Some(Place::Helper) => states.running(&names::mounts(env)),
            _ => dev,
        };
        let mut folders: Vec<(String, PathBuf)> = Vec::new();
        if let Some(dir) = cfg.workspace.dir.as_deref().filter(|_| workspace(cfg)) {
            folders.push((WORKSPACE.into(), crate::workspace::expand(dir)));
        }
        // A share's mount waits for the dev container: its folder is there only once it runs.
        for (name, share) in cfg.shares.iter().filter(|(_, s)| s.mount && dev) {
            if let Ok(Source::Folder(p)) = share.source() {
                folders.push((name.clone(), p));
            }
        }
        for (name, folder) in folders {
            let mut want = Want {
                env: env.clone(),
                name: name.clone(),
                folder: folder.clone(),
                from: Source::Folder(folder.clone()).shown(),
                place,
                uid,
            };
            let blocked = if place.is_none() {
                let why = supported(&ctx.rt).err().map(|e| e.to_string());
                Some((State::Ended, why))
            } else if !runs {
                Some((State::Waiting, None))
            } else {
                // Checked at every start as a relayed share is: inside home, never a key folder.
                let folder = folder.to_string_lossy();
                let checked = match name.as_str() {
                    WORKSPACE => crate::shares::mountable(&ctx.paths, &folder),
                    _ => crate::shares::checked(&ctx.paths, &name, &folder),
                };
                match checked {
                    Ok(real) => {
                        want.folder = real;
                        None
                    }
                    Err(e) => Some((State::Ended, Some(crate::text::display(&format!("{e:#}"))))),
                }
            };
            wants.push((want, blocked));
        }
    }
    (wants, unread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_client_said_keeps_its_end() {
        let mut said = String::new();
        for i in 0..1000 {
            keep_said(&mut said, &format!("line {i} é"));
        }
        assert!(said.len() <= SAID_MAX);
        assert!(said.ends_with("line 999 é\n"));
    }

    #[test]
    fn the_scripts_name_the_folder_once_quoted() {
        let s = clear_script("/var/lib/x y/_data", true);
        assert!(s.starts_with("d='/var/lib/x y/_data'; "));
        assert!(s.contains("umount -l \"$d\""));
        assert!(!clear_script("/v/_data", false).contains("umount -l \"$d\""));
        assert!(share_script("/v/_data").ends_with("mount --make-rshared \"$d\""));
    }

    #[test]
    fn the_workspace_is_mounted_beside_the_shares_never_among_them() {
        assert_eq!(Place::Helper.mountpoint(WORKSPACE), "/mnt/workspace");
        assert_eq!(Place::Dev.mountpoint(WORKSPACE), "/workspace");
        assert_eq!(Place::Helper.mountpoint("code"), "/mnt/shares/code");
        assert_eq!(Place::Dev.at("code"), ("/shares", "code"));
        assert!(!crate::shares::valid_name(WORKSPACE));
    }

    #[cfg(unix)]
    #[test]
    fn under_sysbox_the_dev_container_makes_its_mounts() {
        let dir = tempfile::tempdir().unwrap();
        let sysbox = crate::runtime::fake_docker(dir.path(), "sysbox-runc");
        assert!(sysbox.sysbox() && !sysbox.propagates_mounts());
        assert_eq!(Place::of(&sysbox), Some(Place::Dev));
        let runc = crate::runtime::fake_docker(dir.path(), "runc");
        assert!(!runc.sysbox() && runc.propagates_mounts());
        assert_eq!(Place::of(&runc), Some(Place::Helper));
    }

    #[cfg(unix)]
    fn ctx_on(dir: &std::path::Path, rt: Runtime) -> Ctx {
        let paths = crate::paths::Paths {
            config: dir.join("config"),
            data: dir.join("data"),
        };
        Ctx::new(paths, crate::config::GlobalConfig::default(), rt)
    }

    /// The mounts env `web`, its file `text`, wants, by name.
    #[cfg(unix)]
    fn wanted_by_web(
        ctx: &Ctx,
        states: &crate::runtime::States,
        text: &str,
    ) -> BTreeMap<String, (Want, Blocked)> {
        let cfg = crate::config::EnvFile::parse("web.toml".into(), text)
            .unwrap()
            .cfg;
        let cfgs = [("web".to_string(), Some(cfg))].into();
        let (wants, unread) = wanted_mounts(ctx, states, &["web".into()], &cfgs);
        assert!(unread.is_empty(), "{unread:?}");
        wants
            .into_iter()
            .map(|(w, b)| (w.name.clone(), (w, b)))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn a_mounted_share_is_checked_each_time_its_mount_starts() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (keys, app, link) = (
            home.join(".ssh"),
            home.join("dev/app"),
            home.join("dev/to-app"),
        );
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        std::os::unix::fs::symlink(&app, &link).unwrap();
        let _home = crate::shares::TestHome::at(&home);
        let ctx = ctx_on(dir.path(), crate::runtime::fake_docker(dir.path(), "runc"));
        let text: String = [("keys", &keys), ("home", &home), ("app", &link)]
            .iter()
            .map(|(n, f)| format!("[shares.{n}]\nfrom = '{}'\nmount = true\n\n", f.display()))
            .collect();
        let up = crate::runtime::States::parse(&format!(
            "{} running\n{} running\n",
            names::dev("web"),
            names::mounts("web")
        ));
        let wants = wanted_by_web(&ctx, &up, &text);
        for refused in ["keys", "home"] {
            let blocked = &wants[refused].1;
            assert!(
                matches!(blocked, Some((State::Ended, Some(_)))),
                "{refused}: {blocked:?}"
            );
        }
        let (want, blocked) = &wants["app"];
        assert_eq!(*blocked, None);
        assert_eq!(want.folder, app.canonicalize().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_share_waits_for_its_dev_container_and_the_workspace_for_its_helper() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (site, app) = (home.join("dev/site"), home.join("dev/app"));
        std::fs::create_dir_all(&site).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let _home = crate::shares::TestHome::at(&home);
        let ctx = ctx_on(dir.path(), crate::runtime::fake_docker(dir.path(), "runc"));
        let text = format!(
            "[workspace]\ndir = '{}'\nmount = true\n\n[shares.app]\nfrom = '{}'\nmount = true\n",
            site.display(),
            app.display()
        );
        let helper_only = crate::runtime::States::parse(&format!(
            "{} running\n{} exited\n",
            names::mounts("web"),
            names::dev("web")
        ));
        let wants = wanted_by_web(&ctx, &helper_only, &text);
        assert_eq!(wants.keys().collect::<Vec<_>>(), [WORKSPACE]);
        assert_eq!(wants[WORKSPACE].1, None);
        assert_eq!(wants[WORKSPACE].0.folder, site.canonicalize().unwrap());
        let wants = wanted_by_web(&ctx, &crate::runtime::States::default(), &text);
        assert_eq!(wants.keys().collect::<Vec<_>>(), [WORKSPACE]);
        assert_eq!(wants[WORKSPACE].1, Some((State::Waiting, None)));
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_has_no_network_and_a_read_only_root_and_on_docker_binds_its_volumes() {
        let dir = tempfile::tempdir().unwrap();
        let volumes = [Passing {
            volume: names::volume("web", "shares"),
            folder: "/var/lib/v/_data".into(),
            at: IN_HELPER,
        }];
        let podman = Runtime {
            bin: "podman".into(),
            flavor: Flavor::Podman,
            connection: None,
            api: None,
        };
        let docker = crate::runtime::fake_docker(dir.path(), "runc");
        let args = |rt: Runtime| {
            let ctx = ctx_on(dir.path(), rt);
            ctx.rt
                .run_args(&helper_spec(&ctx, "web", &volumes), false)
                .join(" ")
        };
        let (podman, docker) = (args(podman), args(docker));
        for a in [&podman, &docker] {
            assert!(a.contains("--network none"), "{a}");
            assert!(
                a.contains("--cap-drop ALL --cap-add SYS_ADMIN --cap-add DAC_OVERRIDE --"),
                "{a}"
            );
            assert!(a.contains("--read-only"), "{a}");
        }
        let volume = format!("-v {}:{IN_HELPER}:rshared", volumes[0].volume);
        assert!(podman.contains(&volume), "{podman}");
        assert!(!docker.contains(&volumes[0].volume), "{docker}");
        assert!(!podman.contains("type=bind"), "{podman}");
        let bind = "type=bind,source=/var/lib/v/_data,target=/mnt/shares,bind-propagation=rshared";
        assert!(docker.contains(bind), "{docker}");
    }
}

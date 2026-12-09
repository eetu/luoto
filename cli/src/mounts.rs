//! Shares that are mounts (`[shares.<name>] mount = true`): the env reads and writes a folder
//! of this machine itself. The watcher serves the folder (`fileserver.rs`) to its client
//! (`sandbox mount`), which runs where the env's kernel is ([`Place`]): on podman in the env's
//! mount helper, a container of the tools image with `SYS_ADMIN` and `/dev/fuse`, no network,
//! and the env's shares volume, whose folder passes every mount made under it on to the dev
//! container (shared in the runtime's own namespace, `rshared` in the helper, `rslave` in the
//! env); on Apple in the dev container, a VM of its own, which gets `SYS_ADMIN` for it.
//!
//! What runs in the env doesn't see a mount go (gVisor keeps its own view), and a removal
//! there goes through a mount to this machine's files. So nothing removes under `/shares`
//! while a mount may be there: the helper, and every client with it, goes before the shares
//! volume does; `up`'s prune keeps what is mounted; a relay never removes or writes a folder
//! a mount holds.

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
/// How long a mount that ended or couldn't start waits to try again.
const RETRY: Duration = Duration::from_secs(10);
/// How much of what a client says is kept, from its end.
const SAID_MAX: usize = 2048;
/// The helper's only process of its own: it waits to be stopped.
const HOLD: &str = "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done";

/// Where an env's mounts are made.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    /// The env's helper, whose mounts pass into the dev container (podman).
    Helper,
    /// The dev container itself, a VM of its own (Apple).
    Dev,
}

impl Place {
    /// Where this machine and its runtime make mounts, if they can.
    fn of(rt: &Runtime) -> Option<Place> {
        if !cfg!(unix) {
            return None;
        }
        match rt.flavor {
            Flavor::Apple => Some(Place::Dev),
            _ if rt.propagates_mounts() => Some(Place::Helper),
            _ => None,
        }
    }

    fn container(self, env: &str) -> String {
        match self {
            Place::Helper => names::mounts(env),
            Place::Dev => names::dev(env),
        }
    }

    /// The folder the mounts are made in.
    fn dir(self) -> &'static str {
        match self {
            Place::Helper => IN_HELPER,
            Place::Dev => crate::shares::IN_ENV,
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
}

/// Whether `cfg` names a share that is a mount.
pub fn wanted(cfg: &EnvConfig) -> bool {
    cfg.shares.values().any(|s| s.mount)
}

/// Why this machine's runtime can't mount a share, if it can't.
pub fn supported(rt: &Runtime) -> Result<()> {
    match Place::of(rt) {
        Some(_) => Ok(()),
        None => bail!("a mounted share needs macOS or Linux, and podman or Docker on it"),
    }
}

/// Whether env `env`'s dev container is made to take mounts: `cfg` names one and the runtime
/// passes them.
pub fn takes(rt: &Runtime, cfg: &EnvConfig) -> bool {
    wanted(cfg) && Place::of(rt).is_some()
}

/// Whether mounts may have been made for env `env` since its state says so.
fn made(ctx: &Ctx, env: &str) -> bool {
    crate::state::EnvState::load(&ctx.paths, env)
        .ok()
        .flatten()
        .is_some_and(|s| s.mounts)
}

/// Env `env`'s helper, its shares volume's folder (`folder`) shared with what it mounts there.
fn helper_spec(ctx: &Ctx, env: &str, folder: &str) -> RunSpec {
    let docker = ctx.rt.flavor == Flavor::Docker;
    RunSpec {
        name: names::mounts(env),
        image: ctx.image("tools"),
        networks: vec![("none".into(), None)],
        // Docker passes mounts only in a bind.
        mounts: (!docker)
            .then(|| (names::volume(env, "shares"), IN_HELPER.into(), false))
            .into_iter()
            .collect(),
        propagation: vec![(IN_HELPER.into(), "rshared")],
        shared_binds: docker
            .then(|| (folder.to_string(), IN_HELPER.into(), "rshared"))
            .into_iter()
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

/// Before env `env`'s dev container starts, when `cfg` names a mount: on podman its helper
/// running from the tools image `tools_id` and its shares volume passing mounts on. Otherwise
/// no helper.
pub fn up(ctx: &Ctx, env: &str, cfg: &EnvConfig, tools_id: &str) -> Result<()> {
    if !wanted(cfg) {
        return down(ctx, env);
    }
    let rt = &ctx.rt;
    let Some(place) = Place::of(rt) else {
        let named: Vec<String> = cfg
            .shares
            .iter()
            .filter(|(_, s)| s.mount)
            .map(|(n, _)| format!("`{n}`"))
            .collect();
        crate::progress::warn(&format!(
            "{} not mounted: a mounted share needs podman or Apple's container for now",
            named.join(", ")
        ));
        return Ok(());
    };
    crate::state::EnvState::update(&ctx.paths, env, |s| s.mounts = true)?;
    if place == Place::Dev {
        return Ok(());
    }
    let helper = names::mounts(env);
    let folder = rt.volume_folder(&names::volume(env, "shares"))?;
    let mut spec = helper_spec(ctx, env, &folder);
    let hash = crate::env::spec_hash(rt, &spec, tools_id);
    spec.labels.push((names::LABEL_SPEC.into(), hash.clone()));
    let now = rt.container_state_label(&helper, names::LABEL_SPEC);
    if now
        .as_ref()
        .is_some_and(|(state, label)| state == "running" && *label == hash)
    {
        return Ok(());
    }
    if now.is_some() {
        rt.remove_container(&helper)?;
    }
    // What an ended helper mounted answers nothing now: a new client takes its place.
    rt.in_runtime_namespace(
        &format!(
            "{}; {}",
            clear_script(&folder, false),
            share_script(&folder)
        ),
        &ctx.image("tools"),
    )
    .context("can't pass mounts into the env")?;
    rt.create_and_start(&spec)
}

/// The script that makes `folder` pass every mount made under it, once.
fn share_script(folder: &str) -> String {
    format!(
        "d={}; awk -v d=\"$d\" '$5 == d {{ f = 1 }} END {{ exit !f }}' /proc/self/mountinfo \
         || mount --bind \"$d\" \"$d\"; mount --make-rshared \"$d\"",
        crate::text::sh_quote(folder)
    )
}

/// The script that detaches every mount under `folder`, deepest first, and with `all` the
/// folder's own.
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

/// End env `env`'s mounts, its dev container stopped: on podman its helper goes, every client
/// with it, and what they left in the runtime's namespace, the shares volume's folder no
/// longer shared there. Nothing reaches this machine's folders through the env after it.
pub fn down(ctx: &Ctx, env: &str) -> Result<()> {
    let rt = &ctx.rt;
    // On Apple the mounts went with the dev container's VM.
    if rt.flavor == Flavor::Apple || !made(ctx, env) {
        return Ok(());
    }
    let helper = names::mounts(env);
    if let Some(state) = rt.container_state(&helper) {
        if state == "running" {
            let _ = rt.run(Place::Helper.sandbox(env, ["unmount", IN_HELPER]));
        }
        rt.remove_container(&helper)?;
    }
    if rt.propagates_mounts()
        && let Ok(folder) = rt.volume_folder(&names::volume(env, "shares"))
    {
        rt.in_runtime_namespace(&clear_script(&folder, true), &ctx.image("tools"))?;
    }
    crate::state::EnvState::update(&ctx.paths, env, |s| s.mounts = false)?;
    Ok(())
}

/// Remove volume `name`. A shares volume first loses what a helper made of its folder (shared,
/// with mounts in it), run from the tools image `tools`: podman would forget the volume and
/// keep the folder.
pub fn remove_volume(rt: &Runtime, name: &str, tools: &str) -> Result<()> {
    if name.ends_with("-shares")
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
    name: String,
    /// The folder as checked: real, inside home, never a key folder.
    folder: PathBuf,
    from: String,
    place: Option<Place>,
    /// The owner every file shows, as the client's side numbers the env's user.
    uid: u32,
}

/// A client running, with its server.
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
    #[cfg(not(unix))]
    fn start(_rt: &Runtime, _want: &Want) -> Result<Held> {
        bail!("a mounted share needs macOS or Linux")
    }

    #[cfg(unix)]
    fn start(rt: &Runtime, want: &Want) -> Result<Held> {
        let Some(place) = want.place else {
            bail!("no runtime here to mount it");
        };
        let server = crate::fileserver::Server::open(&want.folder, false)?;
        let mountpoint = format!("{}/{}", place.dir(), want.name);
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

    fn status(&self) -> LiveStatus {
        let s = self.said.lock().unwrap_or_else(|p| p.into_inner());
        LiveStatus {
            state: if s.1 { State::Live } else { State::Starting },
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

/// The watcher's mounts: one client per mounted share of a running env, served here.
#[derive(Default)]
pub struct Mounts {
    held: BTreeMap<Key, Held>,
    /// A mount that ended or can't start yet: how it was, and when to try again.
    waiting: BTreeMap<Key, (Want, LiveStatus, Instant)>,
    /// Shares whose mount couldn't be undone while their helper runs: tried again each time.
    stuck: BTreeSet<Key>,
    /// The mounts the running envs want, as [`Mounts::release`] found them.
    wants: Vec<(Want, Blocked)>,
}

/// Why a wanted mount can't run yet, as status shows it.
type Blocked = Option<(State, Option<String>)>;

impl Mounts {
    /// First of a tick: undo the mounts no longer wanted (their env stopped, the share gone
    /// or changed) and note those that ended, before the relays act.
    pub fn release(
        &mut self,
        ctx: &Ctx,
        states: &crate::runtime::States,
        running: &[String],
        cfgs: &crate::config::Configs,
    ) {
        let (wants, unread) = wanted_mounts(ctx, states, running, cfgs);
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
            let ended = !h.alive();
            if !self.undo(&ctx.rt, states, &k) {
                self.stuck.insert(k.clone());
            }
            if ended && keep(&k, &h.want) {
                let st = LiveStatus {
                    state: State::Ended,
                    error: h.last_said(),
                    ..status_of(&h.want)
                };
                out!("{} mount `{}` of `{}` ended", Utc::now(), k.1, k.0);
                self.waiting.insert(k, (h.want.clone(), st, now + RETRY));
            } else {
                out!("{} mount `{}` of `{}` undone", Utc::now(), k.1, k.0);
            }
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

    /// Undo share `key`'s mount where it was made; whether it is surely gone (nothing runs
    /// there).
    fn undo(&self, rt: &Runtime, states: &crate::runtime::States, key: &Key) -> bool {
        let Some(place) = Place::of(rt) else {
            return true;
        };
        !states.running(&place.container(&key.0))
            || rt
                .run(place.sandbox(&key.0, ["unmount", place.dir(), &key.1]))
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

    /// Last of a tick, once the relays let go of their folders: start the mounts wanted and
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
            // A dev container made before the env's first mount sees none of them.
            if ctx
                .rt
                .container_state_label(&names::dev(&w.env), names::LABEL_MOUNTS)
                .is_none()
            {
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
                        ..status_of(w)
                    };
                    self.waiting.insert(key, (w.clone(), st, now + RETRY));
                }
            }
        }
        self.wants = wants;
    }

    /// No env runs: every client goes (their helpers went with their envs).
    pub fn clear(&mut self) {
        self.held.clear();
        self.waiting.clear();
        self.stuck.clear();
        self.wants.clear();
    }
}

/// The mounts the running envs want, each with why it can't run yet, if it can't; and the
/// running envs whose file couldn't be read, whose mounts are left as they are.
fn wanted_mounts(
    ctx: &Ctx,
    states: &crate::runtime::States,
    running: &[String],
    cfgs: &crate::config::Configs,
) -> (Vec<(Want, Blocked)>, Vec<String>) {
    let mut wants = Vec::new();
    let mut unread = Vec::new();
    for env in running {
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
        for (name, share) in cfg.shares.iter().filter(|(_, s)| s.mount) {
            let Ok(Source::Folder(p)) = share.source() else {
                continue;
            };
            let mut want = Want {
                env: env.clone(),
                name: name.clone(),
                folder: p.clone(),
                from: Source::Folder(p.clone()).shown(),
                place,
                uid,
            };
            let blocked = if place.is_none() {
                Some((
                    State::Ended,
                    Some("a mounted share needs podman or Apple's container for now".into()),
                ))
            } else if place == Some(Place::Helper) && !states.running(&names::mounts(env)) {
                Some((State::Waiting, None))
            } else {
                // Checked at every start as a relayed share is: inside home, never a key folder.
                match crate::shares::checked(&ctx.paths, name, &p.to_string_lossy()) {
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
}

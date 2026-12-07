//! What umpio does for a machine luoto (umpio until 0.9.0) used, all here so it goes in one
//! piece once machines have moved (with `tools/src/from_luoto.rs` and the blocks marked
//! `luoto -> umpio` in install.sh and init.sh).
//!
//! The first command after the upgrade moves luoto's config and data folders to umpio's,
//! leaving a link at each old path (an `Include` in `~/.ssh/config` may name one). Then, with
//! the runtime, each env luoto made is stopped, its volumes copied to umpio's names and
//! luoto's containers, networks and volumes removed; then luoto's vault and images go and the
//! keychain entries its configs name move to umpio's service. What a command cut short left
//! is taken up by the next one ([`RECORD`]). Meanwhile umpio answers to luoto's names: the
//! `luoto` command a script install links (said once), `LUOTO_*` variables, a team's
//! `luoto.toml`, the VM luoto
//! made (podman renames no machine) and a moved env's `luoto-<env>` ssh host.
//!
//! A home of its own (`UMPIO_HOME`) is the tests' and experiments': nothing of it moves.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use shared::identity::{ENV_PREFIX, NAME};
use zeroize::Zeroizing;

use crate::args::Cmd;
use crate::env::{self, Ctx};
use crate::paths::{Paths, write_private};
use crate::runtime::{Flavor, Runtime};
use crate::state::EnvState;
use crate::uninstall::{self, Kind, Obj};
use crate::{config, machine, names, progress, ssh, watch};

/// luoto's name: its release's instance, and the VM it made.
const LUOTO: &str = "luoto";
/// A source build's instance under luoto.
const LUOTO_DEV: &str = "luoto-dev";
/// A team's project file, read while its folder has no umpio.toml.
pub const PROJECT_FILE: &str = "luoto.toml";
/// What luoto's temporary files in a pulled folder start with, which a pull it left cut short
/// names.
pub const TEMP_PREFIX: &str = ".luoto-";
/// What luoto's variables start with.
const LUOTO_ENV_PREFIX: &str = "LUOTO_";
/// The labels luoto's containers, networks and volumes carry.
const LABELS: [&str; 2] = ["luoto.env", "luoto.role"];
/// Where luoto's release images came from.
const LUOTO_REGISTRY: &str = "ghcr.io/eetu/";
/// What is left to move, in umpio's data folder.
const RECORD: &str = "from-luoto.json";
/// Held while a command moves what luoto made.
const LOCK: &str = "from-luoto.lock";

/// The instance whose things luoto's are: luoto's release for umpio's, its source build's for
/// a source build's.
fn luoto_instance() -> &'static str {
    if names::instance() == NAME {
        LUOTO
    } else {
        LUOTO_DEV
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Record {
    /// Envs luoto made whose containers and volumes still have its names.
    #[serde(default)]
    envs: BTreeSet<String>,
    /// Envs moved: their ssh host answers to luoto's name too.
    #[serde(default)]
    moved: BTreeSet<String>,
    /// luoto's vault and images and the keychain entries its configs name, still to see to.
    #[serde(default)]
    rest: bool,
    /// The `luoto` command said umpio's name.
    #[serde(default)]
    named: bool,
    /// The folders moved, and no command has said so yet.
    #[serde(default)]
    untold: bool,
    /// umpio's volumes a move made, each with whether its copy finished: one cut short is made
    /// anew, a finished one stays, and no other is replaced.
    #[serde(default)]
    copies: BTreeMap<String, bool>,
}

fn load(paths: &Paths) -> Option<Record> {
    serde_json::from_slice(&std::fs::read(paths.data.join(RECORD)).ok()?).ok()
}

fn save(paths: &Paths, r: &Record) -> Result<()> {
    write_private(&paths.data.join(RECORD), &serde_json::to_vec_pretty(r)?)
}

/// Before each command: luoto's folders, then (but before `upgrade` and `uninstall`, and in
/// the watcher, `recover` and an ssh connection, whose output is no one's or someone else's
/// stream) what luoto made. Folders that don't move end the command, which would run in
/// folders half luoto's; what luoto made says so and waits for the next.
pub fn first(cmd: &Cmd) -> Result<()> {
    if var("HOME").is_some() {
        return Ok(());
    }
    let (Ok(old), Ok(new)) = (Paths::of(luoto_instance()), Paths::of(names::instance())) else {
        return Ok(());
    };
    move_folders(&old, &new).with_context(|| {
        format!(
            "luoto's folders did not move to {NAME}'s: run `{NAME}` again, or move {} to {} and \
             {} to {}",
            old.config.display(),
            new.config.display(),
            old.data.display(),
            new.data.display()
        )
    })?;
    if matches!(cmd, Cmd::Watch | Cmd::Recover | Cmd::SshProxy { .. }) {
        return Ok(());
    }
    let Some(mut record) = load(&new) else {
        return Ok(());
    };
    tell(&old, &new, &mut record);
    say_name(&new, &mut record);
    if (record.envs.is_empty() && !record.rest)
        || matches!(cmd, Cmd::Upgrade { .. } | Cmd::Uninstall { .. })
    {
        return Ok(());
    }
    if let Err(e) = move_made(&new, &mut record) {
        progress::warn(&format!(
            "{e:#}; the next `{NAME}` command moves what is left"
        ));
    }
    Ok(())
}

/// Env `env` refused while its volumes are still luoto's: a start would make umpio's anew,
/// empty.
pub fn moved(paths: &Paths, env: &str) -> Result<()> {
    if load(paths).is_some_and(|r| r.envs.contains(env)) {
        anyhow::bail!(
            "env `{env}` is still under luoto's names, its work in luoto's volumes: `{NAME} up -e \
             {env}` moves it first"
        );
    }
    Ok(())
}

/// A folder of luoto's, not the link a move left.
fn luotos(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// What a umpio with no config of its own leaves in its folders (the watcher, a look at the
/// disk, an ssh_config naming no env): nothing a move from luoto loses by replacing it.
const LEFTOVERS: [&str; 13] = [
    "watch.lock",
    "watch.exe",
    "watch.log",
    "events.db",
    "events.db-wal",
    "events.db-shm",
    "events.db-journal",
    "forwards.json",
    "live.json",
    "live-rescan",
    "disk.json",
    "octets.lock",
    "ssh_config",
];

/// The entries of folder `dir` (none when it is missing), each with whether it is a leftover:
/// a file [`LEFTOVERS`] names or an empty folder.
fn entries(dir: &Path) -> Result<Vec<(PathBuf, bool)>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
    };
    let mut out = Vec::new();
    for e in rd {
        let e = e?;
        let kind = e.file_type()?;
        let left = if kind.is_file() {
            LEFTOVERS.iter().any(|l| e.file_name() == *l)
        } else {
            kind.is_dir() && std::fs::read_dir(e.path())?.next().is_none()
        };
        out.push((e.path(), left));
    }
    Ok(out)
}

/// Whether `dir` is missing or holds only leftovers.
fn bare(dir: &Path) -> bool {
    entries(dir).is_ok_and(|es| es.iter().all(|(_, left)| *left))
}

/// Make way at `to`: its leftovers go, and so does the folder; anything else is umpio's and
/// stops the move.
fn clear(to: &Path) -> Result<()> {
    let es = entries(to)?;
    if let Some((p, _)) = es.iter().find(|(_, left)| !left) {
        anyhow::bail!("{} is {NAME}'s", p.display());
    }
    for (p, _) in &es {
        if p.is_dir() {
            std::fs::remove_dir(p)
        } else {
            std::fs::remove_file(p)
        }
        .with_context(|| format!("remove {}", p.display()))?;
    }
    if to.exists() {
        std::fs::remove_dir(to).with_context(|| format!("remove {}", to.display()))?;
    }
    Ok(())
}

/// luoto's config and data folders become umpio's, each leaving a link behind, and the envs
/// its config names wait to move. The record goes in luoto's data folder first, so a move cut
/// short, by a failure or by hand, keeps it: the next command finishes one. Nothing moves
/// where umpio has folders of its own; what a umpio with no config left in them goes.
fn move_folders(old: &Paths, new: &Paths) -> Result<()> {
    if !luotos(&old.config) && !luotos(&old.data) {
        return Ok(());
    }
    let fresh = if load(old).is_some() {
        None
    } else if bare(&new.config) && bare(&new.data) {
        Some(Record {
            envs: config::list_envs(old)?.into_iter().collect(),
            rest: true,
            untold: true,
            ..Default::default()
        })
    } else {
        return Ok(());
    };
    if let Some(r) = &fresh {
        if std::fs::symlink_metadata(&old.data).is_err() {
            std::fs::create_dir_all(&old.data)?;
        }
        if luotos(&old.data) {
            save(old, r)?;
        }
    }
    // Each would go on in folders that change under it.
    watch::stop(old)?;
    if new.data.exists() {
        watch::stop(new)?;
    }
    for (from, to) in [(&old.config, &new.config), (&old.data, &new.data)] {
        // Not luoto's, or moved meanwhile by another command.
        let moved = || !luotos(from) && to.is_dir();
        if !luotos(from) {
            continue;
        }
        if let Err(e) = clear(to) {
            if moved() {
                continue;
            }
            return Err(e);
        }
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::rename(from, to) {
            Ok(()) => {}
            Err(_) if moved() => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("move {} to {}", from.display(), to.display()));
            }
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(to, from)
            .with_context(|| format!("link {} to {}", from.display(), to.display()))?;
    }
    if let Some(r) = fresh
        && load(new).is_none()
    {
        save(new, &r)?;
    }
    // A config.toml that doesn't read says so on every command; `setup` asks again.
    let _ = repoint_cas(old, new);
    Ok(())
}

/// config.toml's `cas` that name files in luoto's config folder (`setup` keeps the Mac's roots
/// there) name them in umpio's, where `setup` looks for them.
fn repoint_cas(old: &Paths, new: &Paths) -> Result<()> {
    let file = new.global_config();
    let Ok(text) = std::fs::read_to_string(&file) else {
        return Ok(());
    };
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .with_context(|| format!("read {}", file.display()))?;
    let Some(cas) = doc.get_mut("cas").and_then(|c| c.as_array_mut()) else {
        return Ok(());
    };
    let mut changed = false;
    for v in cas.iter_mut() {
        let Some(rest) = v.as_str().and_then(|s| {
            crate::workspace::expand(s)
                .strip_prefix(&old.config)
                .ok()
                .map(Path::to_path_buf)
        }) else {
            continue;
        };
        let decor = v.decor().clone();
        *v = toml_edit::Value::from(new.config.join(rest).display().to_string());
        *v.decor_mut() = decor;
        changed = true;
    }
    if changed {
        write_private(&file, doc.to_string().as_bytes())?;
    }
    Ok(())
}

/// Once the folders moved, by whichever command: where umpio's settings are now, and the line
/// `~/.ssh/config` should have.
fn tell(old: &Paths, new: &Paths, record: &mut Record) {
    if !record.untold {
        return;
    }
    let config = ssh::tilde(&new.config);
    progress::say(|| err!("luoto is now {NAME}: its settings are in {config}"));
    if let Some(line) = old_include(old, new) {
        progress::note(&line);
    }
    record.untold = false;
    let _ = save(new, record);
}

/// The line to change when `~/.ssh/config` includes luoto's ssh_config.
fn old_include(old: &Paths, new: &Paths) -> Option<String> {
    let home = directories::BaseDirs::new()?.home_dir().to_path_buf();
    let text = std::fs::read_to_string(home.join(".ssh").join("config")).ok()?;
    // Windows leaves no link at the old path.
    let meanwhile = if cfg!(unix) {
        " (the old path leads there for now)"
    } else {
        ""
    };
    ssh::includes(&text, &old.config.join("ssh_config")).then(|| {
        format!(
            "~/.ssh/config includes luoto's ssh_config: make that line `{}`{meanwhile}",
            ssh::include_line(new)
        )
    })
}

/// Once, run as `luoto` (install.sh leaves that command a link to umpio).
fn say_name(paths: &Paths, record: &mut Record) {
    let ran_as = std::env::args_os().next().map(PathBuf::from);
    let as_luoto = ran_as
        .as_deref()
        .and_then(Path::file_stem)
        .is_some_and(|s| s == LUOTO);
    if as_luoto && !record.named {
        progress::note(&format!(
            "luoto is now {NAME}: run `{NAME}`; `{LUOTO}` runs it until {NAME} 0.10"
        ));
        record.named = true;
        let _ = save(paths, record);
    }
}

/// What luoto made in the runtime: each env, then its vault and images and the keychain
/// entries its configs name; ssh_config written anew for umpio's hosts.
fn move_made(paths: &Paths, record: &mut Record) -> Result<()> {
    // One command moves at a time; another waits, then finds what it moved gone from the
    // record.
    let lock = File::create(paths.data.join(LOCK))?;
    if lock.try_lock().is_err() {
        progress::wait("waiting for another command moving what luoto made", || {
            lock.lock()
        })?;
        *record = load(paths).unwrap_or_default();
        if record.envs.is_empty() && !record.rest {
            return Ok(());
        }
    }
    let ctx = Ctx::load()?;
    if machine::stopped(&ctx.rt) {
        machine::start(&ctx.rt.bin, false)?;
    }
    let old = luoto_instance();
    let mut made = Vec::new();
    for kind in [Kind::Container, Kind::Network, Kind::Volume] {
        made.extend(
            uninstall::objects(&ctx.rt, kind, LABELS)?
                .into_iter()
                .filter(|o| names::named_by(old, &o.name, &o.env, &o.role))
                .map(|o| (kind, o)),
        );
    }
    let has_volumes = |e: &str| made.iter().any(|(k, o)| *k == Kind::Volume && o.env == e);
    if record.envs.iter().any(|e| has_volumes(e)) {
        env::ensure_image(&ctx, &ctx.image("tools"))?;
    }
    let mut stayed = Vec::new();
    for e in record.envs.clone() {
        let its: Vec<&(Kind, Obj)> = made.iter().filter(|(_, o)| o.env == e).collect();
        if !its.is_empty() {
            progress::say(|| {
                err!("moving env `{e}` off luoto's names: stopped, its volumes copied");
            });
            if let Err(err) = move_env(&ctx, paths, record, &e, &its) {
                stayed.push(format!("env `{e}` is still luoto's ({err:#})"));
                continue;
            }
            record.moved.insert(e.clone());
        }
        record.envs.remove(&e);
        save(paths, record)?;
    }
    if record.rest {
        for (kind, o) in made.iter().filter(|(_, o)| o.env.is_empty()) {
            remove(&ctx, *kind, &o.name)?;
        }
        remove_images(&ctx, old);
        move_keychain(&ctx.paths, old);
        record.rest = false;
        save(paths, record)?;
    }
    ssh::write_config(&ctx)?;
    if !stayed.is_empty() {
        anyhow::bail!("{}", stayed.join("; "));
    }
    Ok(())
}

/// Env `env`'s containers stopped, its volumes but `tools` (which `up` fills anew) copied to
/// umpio's, and luoto's containers, networks and volumes removed once every copy finished. The
/// work moves whole: an env that pulls on stop pulls it on its next stop.
fn move_env(
    ctx: &Ctx,
    paths: &Paths,
    record: &mut Record,
    env: &str,
    its: &[&(Kind, Obj)],
) -> Result<()> {
    let of = |k: Kind| {
        its.iter()
            .filter(move |(kind, _)| *kind == k)
            .map(|(_, o)| o)
    };
    for c in of(Kind::Container) {
        if ctx.rt.is_running(&c.name) {
            ctx.rt.stop_running(&c.name)?;
        }
    }
    let state = EnvState::load(&ctx.paths, env)?;
    let id_map = state
        .as_ref()
        .and_then(|s| env::dev_id_map(&ctx.rt, s.octet));
    let volumes: Vec<&Obj> = of(Kind::Volume).filter(|v| v.role != "tools").collect();
    for v in &volumes {
        let to = names::volume(env, &v.role);
        if record.copies.get(&to) == Some(&true) && ctx.rt.volume_exists(&to) {
            continue;
        }
        // The gate's volume is outside the env's user namespace, as the gate is.
        let map = if v.role == "gate" { None } else { id_map };
        progress::wait(&format!("copying `{env}`'s {} volume", v.role), || {
            copy(ctx, paths, record, env, &v.role, &v.name, map)
        })?;
    }
    for k in [Kind::Container, Kind::Network, Kind::Volume] {
        for o in of(k) {
            remove(ctx, k, &o.name)?;
        }
    }
    if state.is_some() {
        // Stamps of luoto's volumes, which umpio's don't have yet.
        EnvState::update(&ctx.paths, env, |s| {
            s.tools = None;
            s.discard.clear();
        })?;
    }
    for v in volumes {
        record.copies.remove(&names::volume(env, &v.role));
    }
    Ok(())
}

/// luoto's volume `from` into env `env`'s volume `what`, made anew when a copy cut short left
/// it, by a container of the tools image with no network in the env's user namespace. A
/// source that is gone, or a volume of umpio's this move didn't make, stops it.
fn copy(
    ctx: &Ctx,
    paths: &Paths,
    record: &mut Record,
    env: &str,
    what: &str,
    from: &str,
    id_map: Option<u32>,
) -> Result<()> {
    let to = names::volume(env, what);
    // The runtime would make a missing one, empty.
    if !ctx.rt.volume_exists(from) {
        anyhow::bail!("{from} is gone");
    }
    if ctx.rt.volume_exists(&to) {
        if !record.copies.contains_key(&to) {
            anyhow::bail!("{to} is {NAME}'s already");
        }
        ctx.rt.run(["volume", "rm", &to])?;
    }
    record.copies.insert(to.clone(), false);
    save(paths, record)?;
    env::create_volume(ctx, env, what)?;
    if let Err(e) = ctx.rt.run(copy_args(ctx, from, &to, id_map)) {
        // What it holds of the copy goes, freeing the VM's disk for the other envs'.
        if ctx.rt.run(["volume", "rm", &to]).is_ok() {
            record.copies.remove(&to);
            let _ = save(paths, record);
        }
        return Err(e).with_context(|| format!("copy {from} to {to}"));
    }
    record.copies.insert(to, true);
    save(paths, record)
}

fn copy_args(ctx: &Ctx, from: &str, to: &str, id_map: Option<u32>) -> Vec<String> {
    let mut a: Vec<String> = ["run", "--rm", "--network", "none", "--cap-drop", "ALL"]
        .map(String::from)
        .into();
    for c in [
        "CHOWN",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "FOWNER",
        "FSETID",
    ] {
        a.extend(["--cap-add".into(), c.into()]);
    }
    if ctx.rt.flavor == Flavor::Apple {
        a.extend([
            "--mount".into(),
            format!("type=volume,source={from},target=/from,readonly"),
            "--mount".into(),
            format!("type=volume,source={to},target=/to"),
        ]);
    } else {
        a.extend(
            [
                "--security-opt",
                "no-new-privileges",
                "--log-driver",
                "none",
            ]
            .map(String::from),
        );
        a.extend(ctx.rt.id_map_args(id_map));
        a.extend([
            "-v".into(),
            format!("{from}:/from:ro"),
            "-v".into(),
            format!("{to}:/to"),
        ]);
    }
    a.extend([
        ctx.image("tools"),
        "sh".into(),
        "-c".into(),
        "set -eo pipefail; tar -c -f - -C /from . | tar -x --numeric-owner -f - -C /to".into(),
    ]);
    a
}

fn remove(ctx: &Ctx, kind: Kind, name: &str) -> Result<()> {
    match kind {
        Kind::Container => ctx.rt.remove_container(name),
        Kind::Network => ctx.rt.run(["network", "rm", name]).map(drop),
        Kind::Volume => ctx.rt.run(["volume", "rm", name]).map(drop),
    }
}

/// The repositories of luoto's own images: its registry's for a release, the local builds for a
/// source build.
fn repos(old: &str) -> Vec<String> {
    let registry = if old == LUOTO {
        LUOTO_REGISTRY
    } else {
        "localhost/"
    };
    crate::release::COMPONENTS
        .iter()
        .map(|c| format!("{registry}{LUOTO}-{c}"))
        .collect()
}

/// luoto's own images, but one a container still uses.
fn remove_images(ctx: &Ctx, old: &str) {
    for r in uninstall::image_refs_in(&ctx.rt, &repos(old)).unwrap_or_default() {
        let _ = uninstall::remove_image(&ctx.rt, &r);
    }
}

/// While a move still owes them, the names of the containers, networks and volumes luoto made
/// and its images: `uninstall` removes them with umpio's own.
pub fn owed(paths: &Paths, rt: &Runtime) -> Result<(Vec<String>, Vec<String>)> {
    if !load(paths).is_some_and(|r| !r.envs.is_empty() || r.rest) {
        return Ok(Default::default());
    }
    let old = luoto_instance();
    let mut objects = Vec::new();
    for kind in [Kind::Container, Kind::Network, Kind::Volume] {
        objects.extend(
            uninstall::objects(rt, kind, LABELS)?
                .into_iter()
                .filter(|o| names::named_by(old, &o.name, &o.env, &o.role))
                .map(|o| o.name),
        );
    }
    Ok((objects, uninstall::image_refs_in(rt, &repos(old))?))
}

/// While a move still owes them, the keychain entries umpio's configs name under luoto's
/// service and no other instance's config does, as (service, account).
pub fn keys_owed(paths: &Paths) -> Vec<(&'static str, String)> {
    if !load(paths).is_some_and(|r| r.rest) {
        return Vec::new();
    }
    let old = luoto_instance();
    let elsewhere = named_elsewhere(old);
    config_files(paths)
        .iter()
        .flat_map(|(_, text)| uninstall::keyring_accounts(text, old))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|a| !elsewhere(a))
        .map(|a| (old, a))
        .collect()
}

/// Whether a config of another instance, umpio's or luoto's, names keychain account
/// `<old>/<account>`.
fn named_elsewhere(old: &str) -> impl Fn(&str) -> bool {
    let others: Vec<String> = [names::other_instance(), other_luoto_instance()]
        .into_iter()
        .filter_map(|i| Paths::of(i).ok())
        .flat_map(|p| uninstall::config_texts(&p))
        .collect();
    let old = old.to_string();
    move |account| {
        others
            .iter()
            .any(|t| uninstall::keyring_accounts(t, &old).contains(account))
    }
}

/// The keychain entries luoto's configs name (`keyring:luoto/<account>`) under umpio's
/// service, each ref rewritten once its entry reads back the same; luoto's entry goes unless
/// another instance's config names it. One that doesn't move keeps its ref, which works.
fn move_keychain(paths: &Paths, old: &str) {
    let new = names::instance();
    let files = config_files(paths);
    let accounts: BTreeSet<String> = files
        .iter()
        .flat_map(|(_, text)| uninstall::keyring_accounts(text, old))
        .collect();
    let mut moved = Vec::new();
    for account in accounts {
        match move_entry(old, new, &account) {
            Ok(true) => moved.push(account),
            Ok(false) => {}
            Err(e) => progress::warn(&format!(
                "keychain entry `{old}/{account}` stays luoto's ({e:#}); its ref still works"
            )),
        }
    }
    if moved.is_empty() {
        return;
    }
    for (path, text) in &files {
        let rewritten = moved
            .iter()
            .fold(text.clone(), |t, a| rewrite_ref(&t, old, new, a));
        if rewritten != *text
            && let Err(e) = write_private(path, rewritten.as_bytes())
        {
            progress::warn(&format!(
                "{} keeps luoto's keychain refs ({e:#})",
                path.display()
            ));
            return;
        }
    }
    let elsewhere = named_elsewhere(old);
    for account in moved {
        if !elsewhere(&account)
            && let Ok(e) = keyring::Entry::new(old, &account)
        {
            let _ = e.delete_credential();
        }
    }
}

fn other_luoto_instance() -> &'static str {
    if luoto_instance() == LUOTO {
        LUOTO_DEV
    } else {
        LUOTO
    }
}

/// config.toml and each file in envs/, with their text.
fn config_files(paths: &Paths) -> Vec<(PathBuf, String)> {
    let mut files = vec![paths.global_config()];
    if let Ok(rd) = std::fs::read_dir(paths.envs_dir()) {
        files.extend(rd.flatten().map(|e| e.path()));
    }
    files
        .into_iter()
        .filter_map(|f| std::fs::read_to_string(&f).ok().map(|t| (f, t)))
        .collect()
}

/// Whether `account` is under umpio's service now with luoto's secret: written there unless
/// umpio holds it already, then read back. A different secret umpio holds under the name stays,
/// and so does luoto's.
fn move_entry(old: &str, new: &str, account: &str) -> Result<bool> {
    let secret = match keyring::Entry::new(old, account)?.get_password() {
        Ok(s) => Zeroizing::new(s),
        Err(keyring::Error::NoEntry) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let to = keyring::Entry::new(new, account)?;
    match to.get_password().map(Zeroizing::new) {
        Ok(have) => return Ok(have == secret),
        Err(keyring::Error::NoEntry) => to.set_password(&secret)?,
        Err(e) => return Err(e.into()),
    }
    Ok(Zeroizing::new(to.get_password()?) == secret)
}

/// `text` with each `keyring:<old>/<account>` ref (the whole account, as
/// [`uninstall::keyring_accounts`] reads it) under `new`.
fn rewrite_ref(text: &str, old: &str, new: &str, account: &str) -> String {
    let needle = format!("keyring:{old}/{account}");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(&needle) {
        let after = &rest[i + needle.len()..];
        let whole = after
            .chars()
            .next()
            .is_none_or(|c| matches!(c, '"' | '\'' | '`' | '\n' | '\r' | '\t' | ' '));
        out.push_str(&rest[..i]);
        if whole {
            out.push_str(&format!("keyring:{new}/{account}"));
        } else {
            out.push_str(&needle);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// `UMPIO_<name>`, else luoto's `LUOTO_<name>`.
pub fn var(name: &str) -> Option<OsString> {
    std::env::var_os(format!("{ENV_PREFIX}{name}"))
        .or_else(|| std::env::var_os(format!("{LUOTO_ENV_PREFIX}{name}")))
}

/// The project file in `dir`: umpio's, or a team's `luoto.toml` while it has no umpio.toml.
pub fn project_file(dir: &Path) -> PathBuf {
    let ours = dir.join(shared::identity::PROJECT_FILE);
    let theirs = dir.join(PROJECT_FILE);
    if std::fs::symlink_metadata(&ours).is_err() && std::fs::symlink_metadata(&theirs).is_ok() {
        theirs
    } else {
        ours
    }
}

/// The VM luoto made, when config.toml's connection names it: podman renames no machine.
pub fn vm() -> Option<&'static str> {
    static VM: OnceLock<bool> = OnceLock::new();
    let luotos = VM.get_or_init(|| {
        // Unit tests read no config of this machine's.
        !cfg!(test)
            && Paths::get()
                .ok()
                .and_then(|p| std::fs::read_to_string(p.global_config()).ok())
                .is_some_and(|t| names_luotos_vm(&t))
    });
    luotos.then_some(LUOTO)
}

/// Whether config.toml's `text` connects to the VM luoto made.
fn names_luotos_vm(text: &str) -> bool {
    text.parse::<toml::Table>()
        .is_ok_and(|t| t.get("connection").and_then(|c| c.as_str()) == Some(LUOTO))
}

/// The host luoto gave a moved env's ssh connection, which its block answers to as well.
pub fn ssh_alias(paths: &Paths, env: &str) -> Option<String> {
    load(paths)
        .filter(|r| r.moved.contains(env))
        .map(|_| format!("{}-{env}", luoto_instance()))
}

/// The links a move left at luoto's folders to `new`'s, gone with them (`uninstall`).
pub fn forget(new: &Paths) {
    let Ok(old) = Paths::of(luoto_instance()) else {
        return;
    };
    for (link, to) in [(&old.config, &new.config), (&old.data, &new.data)] {
        if std::fs::read_link(link).is_ok_and(|t| t == *to) {
            let _ = std::fs::remove_file(link);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ref_moves_whole_and_only_its_account() {
        let text = "a = \"keyring:luoto/gh\"\nb = 'keyring:luoto/gh-2'\nc = \"keyring:luoto-dev/gh\"\n\
                    d = \"keyring:luoto/gh\"";
        assert_eq!(
            rewrite_ref(text, "luoto", "umpio", "gh"),
            "a = \"keyring:umpio/gh\"\nb = 'keyring:luoto/gh-2'\nc = \"keyring:luoto-dev/gh\"\n\
             d = \"keyring:umpio/gh\""
        );
        assert_eq!(rewrite_ref("x = 1", "luoto", "umpio", "gh"), "x = 1");
    }

    #[cfg(unix)]
    #[test]
    fn folders_move_once_leaving_links_and_the_envs_to_move() {
        let home = tempfile::tempdir().unwrap();
        let of = |i: &str| Paths {
            config: home.path().join("config").join(i),
            data: home.path().join("data").join(i),
        };
        let (old, new) = (of(LUOTO), of(NAME));
        std::fs::create_dir_all(old.envs_dir()).unwrap();
        std::fs::create_dir_all(&old.data).unwrap();
        std::fs::write(old.env_config("web"), "version = 3\n").unwrap();
        let mac = old.config.join("cas/mac.pem");
        std::fs::write(
            old.global_config(),
            format!(
                "runtime = \"podman\"\ncas = [\"{}\", \"/etc/ca.pem\"] # mine\n",
                mac.display()
            ),
        )
        .unwrap();

        move_folders(&old, &new).unwrap();
        assert!(new.env_config("web").is_file());
        assert_eq!(
            std::fs::read_to_string(new.global_config()).unwrap(),
            format!(
                "runtime = \"podman\"\ncas = [\"{}\", \"/etc/ca.pem\"] # mine\n",
                new.config.join("cas/mac.pem").display()
            )
        );
        assert_eq!(std::fs::read_link(&old.config).unwrap(), new.config);
        assert_eq!(std::fs::read_link(&old.data).unwrap(), new.data);
        let r = load(&new).unwrap();
        assert_eq!(r.envs, BTreeSet::from(["web".to_string()]));
        assert!(r.rest);

        // The links left are no folders of luoto's: nothing moves again.
        move_folders(&old, &new).unwrap();
        assert!(new.env_config("web").is_file());
    }

    #[test]
    fn umpios_own_folders_keep_luotos_where_they_are() {
        let home = tempfile::tempdir().unwrap();
        let of = |i: &str| Paths {
            config: home.path().join("config").join(i),
            data: home.path().join("data").join(i),
        };
        let (old, new) = (of(LUOTO), of(NAME));
        std::fs::create_dir_all(&old.config).unwrap();
        std::fs::create_dir_all(&new.config).unwrap();
        std::fs::write(new.global_config(), "").unwrap();
        move_folders(&old, &new).unwrap();
        assert!(luotos(&old.config));
        assert!(load(&new).is_none());
        assert!(load(&old).is_none());
    }

    #[test]
    fn only_leftovers_and_empty_folders_make_way() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("umpio");
        assert!(bare(&d));
        std::fs::create_dir_all(d.join("envs")).unwrap();
        std::fs::write(d.join("watch.lock"), "").unwrap();
        std::fs::write(d.join("events.db-wal"), "").unwrap();
        assert!(bare(&d));
        clear(&d).unwrap();
        assert!(!d.exists());

        std::fs::create_dir_all(d.join("envs/web")).unwrap();
        assert!(!bare(&d));
        assert!(clear(&d).is_err());
        assert!(d.join("envs/web").is_dir());
    }

    #[test]
    fn only_a_connection_to_luotos_vm_is_luotos() {
        assert!(names_luotos_vm("version = 3\nconnection = \"luoto\"\n"));
        for other in [
            "connection = \"umpio\"\n",
            "",
            "connection = [",
            "x = \"luoto\"",
        ] {
            assert!(!names_luotos_vm(other), "{other}");
        }
    }

    #[test]
    fn a_teams_luoto_toml_is_read_until_it_has_an_umpio_toml() {
        let dir = tempfile::tempdir().unwrap();
        let ours = dir.path().join(shared::identity::PROJECT_FILE);
        assert_eq!(project_file(dir.path()), ours);
        std::fs::write(dir.path().join(PROJECT_FILE), "").unwrap();
        assert_eq!(project_file(dir.path()), dir.path().join(PROJECT_FILE));
        std::fs::write(&ours, "").unwrap();
        assert_eq!(project_file(dir.path()), ours);
    }
}

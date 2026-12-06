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
//! `luoto` command (said once), `LUOTO_*` variables, a team's `luoto.toml`, the VM luoto
//! made (podman renames no machine) and a moved env's `luoto-<env>` ssh host.
//!
//! A home of its own (`UMPIO_HOME`) is the tests' and experiments': nothing of it moves.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use shared::identity::{ENV_PREFIX, NAME};
use zeroize::Zeroizing;

use crate::args::Cmd;
use crate::env::{self, Ctx};
use crate::paths::{Paths, write_private};
use crate::runtime::Flavor;
use crate::state::EnvState;
use crate::uninstall::{self, Kind, Obj};
use crate::{config, machine, names, progress, ssh, watch};

/// luoto's name: its release's instance, and the VM it made.
const LUOTO: &str = "luoto";
/// A source build's instance under luoto.
const LUOTO_DEV: &str = "luoto-dev";
/// A team's project file, read while its folder has no umpio.toml.
pub const PROJECT_FILE: &str = "luoto.toml";
/// What luoto's variables start with.
const LUOTO_ENV_PREFIX: &str = "LUOTO_";
/// The labels luoto's containers, networks and volumes carry.
const LABELS: [&str; 2] = ["luoto.env", "luoto.role"];
/// Where luoto's release images came from.
const LUOTO_REGISTRY: &str = "ghcr.io/eetu/";
/// What is left to move, in umpio's data folder.
const RECORD: &str = "from-luoto.json";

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
}

fn load(paths: &Paths) -> Option<Record> {
    serde_json::from_slice(&std::fs::read(paths.data.join(RECORD)).ok()?).ok()
}

fn save(paths: &Paths, r: &Record) -> Result<()> {
    write_private(&paths.data.join(RECORD), &serde_json::to_vec_pretty(r)?)
}

/// Before each command but the watcher's, `recover` and an ssh connection's (someone else's
/// stream): luoto's folders, then (but before `upgrade` and `uninstall`) what luoto made.
/// Nothing here fails the command: what doesn't move says so and waits for the next.
pub fn first(cmd: &Cmd) {
    if matches!(cmd, Cmd::Watch | Cmd::Recover | Cmd::SshProxy { .. }) || var("HOME").is_some() {
        return;
    }
    let (Ok(old), Ok(new)) = (Paths::of(luoto_instance()), Paths::of(names::instance())) else {
        return;
    };
    if let Err(e) = move_folders(&old, &new) {
        progress::warn(&format!(
            "luoto's folders stay where they are ({e:#}): move {} to {} and {} to {}",
            old.config.display(),
            new.config.display(),
            old.data.display(),
            new.data.display()
        ));
        return;
    }
    let Some(mut record) = load(&new) else {
        return;
    };
    say_name(&new, &mut record);
    if (record.envs.is_empty() && !record.rest)
        || matches!(cmd, Cmd::Upgrade { .. } | Cmd::Uninstall { .. })
    {
        return;
    }
    if let Err(e) = move_made(&new, &mut record) {
        progress::warn(&format!(
            "what luoto made is still under its names ({e:#}); the next `{NAME}` command moves \
             the rest"
        ));
    }
}

/// A folder of luoto's, not the link a move left.
fn luotos(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// luoto's config and data folders become umpio's, each leaving a link behind, and the envs
/// its config names wait to move. Nothing moves where umpio has folders of its own already.
fn move_folders(old: &Paths, new: &Paths) -> Result<()> {
    if !luotos(&old.config) && !luotos(&old.data) || new.config.exists() || new.data.exists() {
        return Ok(());
    }
    // It would go on under luoto's names, in folders that are umpio's.
    watch::stop(old)?;
    let envs = if luotos(&old.config) {
        config::list_envs(old)?
    } else {
        Vec::new()
    };
    let record = Record {
        envs: envs.into_iter().collect(),
        rest: true,
        ..Default::default()
    };
    // Written into luoto's data folder first, so a move cut short leaves it beside the rest.
    if luotos(&old.data) {
        save(old, &record)?;
    }
    for (from, to) in [(&old.config, &new.config), (&old.data, &new.data)] {
        if !luotos(from) {
            continue;
        }
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(from, to)
            .with_context(|| format!("move {} to {}", from.display(), to.display()))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(to, from)
            .with_context(|| format!("link {} to {}", from.display(), to.display()))?;
    }
    if !new.data.join(RECORD).exists() {
        save(new, &record)?;
    }
    let config = ssh::tilde(&new.config);
    progress::say(|| err!("luoto is now {NAME}: its settings are in {config}"));
    if let Some(line) = old_include(old, new) {
        progress::note(&line);
    }
    Ok(())
}

/// The line to change when `~/.ssh/config` includes luoto's ssh_config.
fn old_include(old: &Paths, new: &Paths) -> Option<String> {
    let home = directories::BaseDirs::new()?.home_dir().to_path_buf();
    let text = std::fs::read_to_string(home.join(".ssh").join("config")).ok()?;
    ssh::includes(&text, &old.config.join("ssh_config")).then(|| {
        format!(
            "~/.ssh/config includes luoto's ssh_config: make that line `{}` (the old path leads \
             there for now)",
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
    for e in record.envs.clone() {
        let its: Vec<&(Kind, Obj)> = made.iter().filter(|(_, o)| o.env == e).collect();
        if !its.is_empty() {
            progress::say(|| {
                err!("moving env `{e}` off luoto's names: stopped, its volumes copied");
            });
            move_env(&ctx, &e, &its)?;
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
    Ok(())
}

/// Env `env`'s containers stopped, its volumes but `tools` (which `up` fills anew) copied to
/// umpio's, and luoto's containers, networks and volumes removed. The work moves whole: an
/// env that pulls on stop pulls it on its next stop.
fn move_env(ctx: &Ctx, env: &str, its: &[&(Kind, Obj)]) -> Result<()> {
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
    for v in of(Kind::Volume).filter(|v| v.role != "tools") {
        // The gate's volume is outside the env's user namespace, as the gate is.
        let map = if v.role == "gate" { None } else { id_map };
        progress::wait(&format!("copying `{env}`'s {} volume", v.role), || {
            copy(ctx, env, &v.role, &v.name, map)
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
    Ok(())
}

/// luoto's volume `from` into env `env`'s volume `what`, made anew (one a copy cut short left
/// goes), by a container of the tools image with no network in the env's user namespace.
fn copy(ctx: &Ctx, env: &str, what: &str, from: &str, id_map: Option<u32>) -> Result<()> {
    let to = names::volume(env, what);
    if ctx.rt.volume_exists(&to) {
        ctx.rt.run(["volume", "rm", &to])?;
    }
    env::create_volume(ctx, env, what)?;
    ctx.rt
        .run(copy_args(ctx, from, &to, id_map))
        .with_context(|| format!("copy {from} to {to}"))?;
    Ok(())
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

/// luoto's own images: its registry's for a release, the local builds for a source build. One
/// a container still uses stays.
fn remove_images(ctx: &Ctx, old: &str) {
    let registry = if old == LUOTO {
        LUOTO_REGISTRY
    } else {
        "localhost/"
    };
    let repos: Vec<String> = crate::release::COMPONENTS
        .iter()
        .map(|c| format!("{registry}{LUOTO}-{c}"))
        .collect();
    for r in uninstall::image_refs_in(&ctx.rt, &repos).unwrap_or_default() {
        let _ = uninstall::remove_image(&ctx.rt, &r);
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
    let others: Vec<String> = [names::other_instance(), other_luoto_instance()]
        .into_iter()
        .filter_map(|i| Paths::of(i).ok())
        .flat_map(|p| uninstall::config_texts(&p))
        .collect();
    for account in moved {
        let named = others
            .iter()
            .any(|t| uninstall::keyring_accounts(t, old).contains(&account));
        if !named && let Ok(e) = keyring::Entry::new(old, &account) {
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

/// For a script in the env: `$f` is the project file in /workspace, as [`project_file`]
/// picks it.
pub const PICK_IN_ENV: &str = concat!(
    "f=",
    shared::project_file!(),
    "; if [ ! -e /workspace/",
    shared::project_file!(),
    " ] && [ ! -L /workspace/",
    shared::project_file!(),
    " ] && { [ -e /workspace/luoto.toml ] || [ -L /workspace/luoto.toml ]; }; then \
     f=luoto.toml; fi; "
);

/// The VM luoto made, when config.toml's connection names it: podman renames no machine.
pub fn vm() -> Option<&'static str> {
    static VM: OnceLock<bool> = OnceLock::new();
    let luotos = VM.get_or_init(|| {
        // Unit tests read no config of this machine's.
        !cfg!(test)
            && Paths::get()
                .ok()
                .and_then(|p| std::fs::read_to_string(p.global_config()).ok())
                .and_then(|t| t.parse::<toml::Table>().ok())
                .is_some_and(|t| t.get("connection").and_then(|c| c.as_str()) == Some(LUOTO))
    });
    luotos.then_some(LUOTO)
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
        std::fs::write(old.global_config(), "runtime = \"podman\"\n").unwrap();

        move_folders(&old, &new).unwrap();
        assert!(new.env_config("web").is_file());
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
        move_folders(&old, &new).unwrap();
        assert!(luotos(&old.config));
        assert!(load(&new).is_none());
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

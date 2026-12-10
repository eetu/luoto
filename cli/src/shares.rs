//! Shares (`[shares.<name>]`, `umpio share`): a folder kept live in an env at `/shares/<name>`,
//! from another env's `/workspace` (or a folder under it) or a folder of this machine. The
//! background watcher relays each change as it settles (`liverelay.rs`), so the receiving env's
//! file watchers fire. It lands in a volume of the receiving env's own, mounted only while it
//! has a share; nothing it writes there goes back, and what it changes is written over at the
//! source's next change. A folder of this machine may be mounted there instead (`mount`,
//! `mounts.rs`): the env reads and writes the folder itself. Only the receiving env's own file
//! names one; `umpio import` leaves an archive's out. A folder of this machine is checked whenever its relay starts ([`checked`]):
//! inside the home folder (never home itself, a dot-folder or `~/Library`) or on a disk, never
//! a key folder ([`KEYS`]) or one inside it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::{EnvConfig, EnvFile};
use crate::env::Ctx;
use crate::liverelay::{LiveStatus, State};
use crate::paths::Paths;
use crate::text::display;

/// Where shares are in the receiving env.
pub const IN_ENV: &str = "/shares";

/// The folder of another env a share reads unless it names one.
pub const DEFAULT_PATH: &str = "/workspace";

/// Folders that hold keys and tokens: never shared, nor what holds them, nor relayed from
/// inside a shared folder.
pub(crate) const KEYS: [&str; 7] = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
];

/// Roots outside the home folder whose folders are disks of their own.
const DISKS: [&str; 4] = ["/Volumes", "/mnt", "/media", "/srv"];

/// `[shares.<name>]`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Share {
    /// `<env>` or `<env>:/workspace/<folder>`, or a folder of this machine (`~/…`, `/…`).
    pub from: String,
    /// A folder of this machine mounted instead of relayed: the env reads and writes the folder
    /// itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mount: bool,
    /// Globs for files `.gitignore` leaves out that cross anyway (a generated client).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Globs left out besides what `.gitignore` leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

/// Where a share's files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A folder under another env's `/workspace`.
    Env { env: String, path: String },
    /// A folder of this machine.
    Folder(PathBuf),
}

impl Source {
    /// How it reads in `status` and summaries: `api:/workspace/app`, `~/dev/app`.
    pub fn shown(&self) -> String {
        match self {
            Source::Env { env, path } if path == DEFAULT_PATH => env.clone(),
            Source::Env { env, path } => format!("{env}:{path}"),
            Source::Folder(p) => crate::ssh::tilde(p),
        }
    }

    /// The env it comes from, if another env.
    pub fn env(&self) -> Option<&str> {
        match self {
            Source::Env { env, .. } => Some(env),
            Source::Folder(_) => None,
        }
    }
}

impl Share {
    pub fn source(&self) -> Result<Source> {
        parse_from(&self.from)
    }
}

/// `from` as a source: a folder of this machine when it is a full path, else an env and the
/// folder under its `/workspace`.
pub fn parse_from(from: &str) -> Result<Source> {
    let from = from.trim();
    if from.starts_with('/') || from.starts_with('~') || is_windows_path(from) {
        return Ok(Source::Folder(expand_home(from)?));
    }
    let (env, path) = match from.split_once(':') {
        Some((env, path)) => (env, path),
        None => (from, DEFAULT_PATH),
    };
    let path = path.trim_end_matches('/');
    crate::config::validate_name(env).with_context(|| format!("{} names no env", display(from)))?;
    let clean = path == DEFAULT_PATH
        || path.strip_prefix("/workspace/").is_some_and(|rest| {
            rest.split('/')
                .all(|n| !n.is_empty() && n != "." && n != ".." && !n.contains('\0'))
        });
    if !clean {
        bail!(
            "{} is not under the env's /workspace (`{env}:/workspace/<folder>`)",
            display(path)
        );
    }
    Ok(Source::Env {
        env: env.to_string(),
        path: path.trim_end_matches('/').to_string(),
    })
}

/// `~/…` from the home folder; any other path as it is.
fn expand_home(from: &str) -> Result<PathBuf> {
    match from.strip_prefix("~/").or((from == "~").then_some("")) {
        Some(rest) => {
            let home = directories::BaseDirs::new().context("no home folder")?;
            Ok(home.home_dir().join(rest))
        }
        None if from.starts_with('~') => bail!("{} is not `~/…`", display(from)),
        None => Ok(PathBuf::from(from)),
    }
}

fn is_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    cfg!(windows) && b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn name_error(name: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "`{}` is not a share name (lowercase letters, digits, `-` and `_`)",
        display(name)
    )
}

/// `[shares]` as written: share names, sources that parse, globs without a NUL.
pub fn check_config(shares: &BTreeMap<String, Share>) -> Result<()> {
    for (name, s) in shares {
        if !valid_name(name) {
            return Err(name_error(name).context("[shares]"));
        }
        let source = s
            .source()
            .with_context(|| format!("[shares.{name}] from"))?;
        if s.mount && matches!(source, Source::Env { .. }) {
            bail!("[shares.{name}]: another env's folder is relayed, never mounted");
        }
        if s.mount && !(s.include.is_empty() && s.exclude.is_empty()) {
            bail!(
                "[shares.{name}]: a mount holds every file: `include` and `exclude` are a relay's"
            );
        }
        if let Some(g) = s
            .include
            .iter()
            .chain(&s.exclude)
            .find(|g| g.contains('\0'))
        {
            bail!("[shares.{name}]: the glob {} holds a NUL", display(g));
        }
    }
    Ok(())
}

/// Where luoto 0.7 and older kept shares' clones, which umpio's podman VM may still mount:
/// nothing is put there now; an env's go with it ([`forget`]) and uninstall removes it.
pub fn old_root() -> Result<PathBuf> {
    let base = directories::BaseDirs::new().context("cannot determine the home directory")?;
    Ok(base.home_dir().join(".local/share/luoto-shares"))
}

/// Drop what luoto 0.7 and older cloned for `env`'s shares: the env is gone.
pub fn forget(env: &str) {
    if let Ok(d) = old_root() {
        let _ = std::fs::remove_dir_all(d.join(crate::names::instance()).join(env));
    }
}

/// The real folder `folder` names, if it may be shared as `name`.
pub fn checked(paths: &Paths, name: &str, folder: &str) -> Result<PathBuf> {
    if !valid_name(name) {
        return Err(name_error(name));
    }
    real_folder(paths, folder, Kind::Share)
}

/// The real folder `folder` names, if an env may mount it as its workspace: as a share's. A
/// folder not made yet (`umpio init` makes it) is judged by where its parent really is.
pub fn mountable(paths: &Paths, folder: &str) -> Result<PathBuf> {
    let path = crate::workspace::expand(folder);
    match (path.exists(), path.parent(), path.file_name()) {
        (false, Some(parent), Some(last)) if !crate::workspace::network_path(folder) => {
            let real = parent
                .canonicalize()
                .with_context(|| format!("{} does not exist", parent.display()))?
                .join(last);
            judge(paths, &real, Kind::Workspace)?;
            Ok(real)
        }
        _ => real_folder(paths, folder, Kind::Workspace),
    }
}

/// What a folder of this machine is to an env, as its checks say it.
#[derive(Clone, Copy)]
enum Kind {
    Share,
    Workspace,
}

impl Kind {
    fn noun(self) -> &'static str {
        match self {
            Kind::Share => "a share",
            Kind::Workspace => "a mounted workspace",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Kind::Share => "share",
            Kind::Workspace => "mount",
        }
    }
}

fn real_folder(paths: &Paths, folder: &str, kind: Kind) -> Result<PathBuf> {
    if crate::workspace::network_path(folder) {
        bail!(
            "{} is on another machine: {} a local folder",
            display(folder),
            kind.verb()
        );
    }
    let real = crate::workspace::canonical(folder)?;
    if !real.is_dir() {
        bail!("{} is not a folder", real.display());
    }
    judge(paths, &real, kind)?;
    Ok(real)
}

/// Whether real folder `real` may be `kind` on this machine.
fn judge(paths: &Paths, real: &Path, kind: Kind) -> Result<()> {
    let own = [paths.config.clone(), paths.data.clone(), old_root()?];
    shareable(real, home().as_deref(), &own, kind)
}

/// The home folder, links resolved.
fn home() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(home) = TEST_HOME.with(|h| h.borrow().clone()) {
        return Some(home);
    }
    directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .and_then(|h| h.canonicalize().ok())
}

#[cfg(test)]
thread_local! {
    static TEST_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// While it lives, this thread's checks take a folder of the test's for the home folder.
#[cfg(all(test, unix))]
#[must_use]
pub(crate) struct TestHome;

#[cfg(all(test, unix))]
impl TestHome {
    pub(crate) fn at(home: &Path) -> TestHome {
        let real = home.canonicalize().expect("a test's home folder exists");
        TEST_HOME.with(|h| *h.borrow_mut() = Some(real));
        TestHome
    }
}

#[cfg(all(test, unix))]
impl Drop for TestHome {
    fn drop(&mut self) {
        TEST_HOME.with(|h| h.borrow_mut().take());
    }
}

/// Whether folder `real` (a real path, links resolved) may be shared, given the home folder
/// and the CLI's own folders.
fn shareable(real: &Path, home: Option<&Path>, own: &[PathBuf], kind: Kind) -> Result<()> {
    let inside = |root: &Path| real.starts_with(root) && real != root;
    let under_home = home.is_some_and(inside);
    let on_disk = DISKS.iter().any(|d| inside(Path::new(d)));
    if !under_home && !on_disk {
        bail!(
            "{}: {} is a folder inside your home folder, or on a disk under {}",
            real.display(),
            kind.noun(),
            DISKS.join(", ")
        );
    }
    // At the top of home, dot-folders and ~/Library hold tools' and apps' data and tokens.
    let app_data = home
        .and_then(|h| real.strip_prefix(h).ok())
        .and_then(|rel| rel.components().next())
        .is_some_and(|c| {
            let c = c.as_os_str().to_string_lossy();
            c.starts_with('.') || c == "Library"
        });
    let keys = real
        .components()
        .any(|c| KEYS.contains(&&*c.as_os_str().to_string_lossy()));
    if app_data || keys {
        bail!(
            "{} holds keys or app data: {} another folder",
            real.display(),
            kind.verb()
        );
    }
    for own in own {
        if let Ok(own) = own.canonicalize()
            && (real.starts_with(&own) || own.starts_with(real))
        {
            bail!(
                "{} holds umpio's own files: {} another folder",
                real.display(),
                kind.verb()
            );
        }
    }
    Ok(())
}

/// A path as a person writes it: without the verbatim prefix (`\\?\C:\…`) Windows'
/// `canonicalize` gives, which [`parse_from`] wouldn't read back as a folder.
fn written_path(p: &Path) -> String {
    let text = p.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => text.into_owned(),
    }
}

/// Where share `name` is in the receiving env.
pub fn in_env(name: &str) -> String {
    format!("{IN_ENV}/{name}")
}

/// The name a folder is shared under by default: its last part, made a share name.
fn folder_name(folder: &Path) -> String {
    let base = folder
        .file_name()
        .map(|n| {
            n.to_string_lossy()
                .chars()
                .map(crate::repos::ascii_letter)
                .collect::<String>()
                .to_lowercase()
        })
        .unwrap_or_default();
    let name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    name.trim_matches('-').chars().take(64).collect()
}

/// The name a share of `source` gets unless one is given: the env's, or its folder's.
pub fn default_name(source: &Source) -> String {
    match source {
        Source::Env { env, path } if path == DEFAULT_PATH => env.clone(),
        Source::Env { path, .. } => folder_name(Path::new(path)),
        Source::Folder(p) => folder_name(p),
    }
}

/// What `umpio share add` was given, as a source: a folder (a path, or a word naming a folder
/// here and no env), or an env and maybe a folder under its `/workspace`.
fn given_source(paths: &Paths, given: &str) -> Result<Source> {
    let given = given.trim();
    let env_form = given
        .split_once(':')
        .is_some_and(|(env, _)| crate::config::validate_name(env).is_ok());
    let word = crate::config::validate_name(given).is_ok();
    let folder_here = || Path::new(given).is_dir();
    if env_form || (word && (paths.env_config(given).exists() || !folder_here())) {
        return parse_from(given);
    }
    if given.starts_with('/') || given.starts_with('~') || is_windows_path(given) {
        return parse_from(given);
    }
    Ok(Source::Folder(std::path::absolute(given)?))
}

/// `umpio share add`: keep `from` live in env `env` at `/shares/<name>`, relayed or mounted.
pub fn add(
    env: &str,
    from: &str,
    name: Option<&str>,
    include: &[String],
    exclude: &[String],
    mount: bool,
) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let source = given_source(&ctx.paths, from)?;
    let name = name.map_or_else(|| default_name(&source), str::to_string);
    if !valid_name(&name) {
        return Err(name_error(&name));
    }
    if mount {
        if source.env().is_some() {
            bail!(
                "another env's folder is relayed, never mounted (`umpio share add -e {env} {}`)",
                display(from)
            );
        }
        crate::mounts::supported(&ctx.rt).map_err(|e| {
            anyhow::anyhow!(
                "{e} (`umpio share add -e {env} {}` relays it)",
                display(from)
            )
        })?;
    }
    let stored = match &source {
        Source::Env { env: src, path } => {
            if src == env {
                bail!("env `{env}` can't share its own folder with itself");
            }
            if !ctx.paths.env_config(src).exists() {
                bail!("no env `{src}` (`umpio list` lists them)");
            }
            if path == DEFAULT_PATH {
                src.clone()
            } else {
                format!("{src}:{path}")
            }
        }
        Source::Folder(p) => written_path(
            &checked(&ctx.paths, &name, &p.to_string_lossy()).map_err(|e| {
                anyhow::anyhow!("{e:#} (`umpio share add -e {env} <another folder>`)")
            })?,
        ),
    };
    let shown = parse_from(&stored)?.shown();
    let mut f = EnvFile::load(&ctx.paths, env)?;
    let had_shares = !f.cfg.shares.is_empty();
    if f.cfg.shares.get(&name).is_some_and(|s| s.from != stored) {
        bail!("env `{env}` has a share `{name}` already; `--name` gives this one another");
    }
    if f.cfg.shares.contains_key(&name) {
        f.remove_from_table("shares", &name)?;
    }
    let globs = |g: &[String]| {
        toml_edit::Value::Array(g.iter().map(String::as_str).collect::<toml_edit::Array>())
    };
    let mut values = vec![("from", toml_edit::Value::from(stored.as_str()))];
    if mount {
        values.push(("mount", toml_edit::Value::from(true)));
    }
    if !include.is_empty() {
        values.push(("include", globs(include)));
    }
    if !exclude.is_empty() {
        values.push(("exclude", globs(exclude)));
    }
    f.set_in_tables(&["shares", &name], values)?;
    write_views(&ctx, &[env, source.env().unwrap_or(env)]);
    let flows = match &source {
        Source::Env { env: src, .. } => {
            format!("from {src} to {env}; nothing written at {IN_ENV} goes back")
        }
        Source::Folder(_) if mount => {
            format!("both ways: {env} reads and writes the folder itself")
        }
        Source::Folder(_) => format!("from this machine to {env}; nothing goes back"),
    };
    block!(
        "{}",
        crate::prompt::summary(
            &format!("share {name}"),
            &[
                ("from", shown),
                ("in the env", in_env(&name)),
                ("flows", flows),
                ("remove it", format!("umpio share rm -e {env} {name}")),
            ],
        )
    );
    if mount {
        crate::progress::note(
            "a mount shows the env every file of the folder, `.env` and ignored ones too, and \
             lands what it writes unreviewed, `.git/config`, hooks and `.envrc` included; its \
             file watchers miss edits made here. Where the env only reads the folder, a relay \
             serves as well (the same command without `--mount`)",
        );
    }
    let dev = crate::names::dev(env);
    // A dev container made before the env's first share has no /shares, and one made before its
    // first mount doesn't take mounts: only a recreate gives it either.
    let made = ctx
        .rt
        .container_state_label(&dev, crate::names::LABEL_SPEC)
        .is_some();
    let takes_mounts = || crate::mounts::dev_takes(&ctx.rt, env) == Some(true);
    if mount && made && !takes_mounts() {
        out!("mounted after `umpio up -e {env} --recreate` (its volumes are kept)");
    } else if !ctx.rt.is_running(&dev) {
        if made && !had_shares {
            out!(
                "live from `umpio up -e {env} --recreate`, which gives it {IN_ENV} (its volumes \
                 are kept)"
            );
        } else {
            out!("live from its next `umpio up -e {env}`");
        }
    } else if !ctx
        .rt
        .exec_sh(&dev, crate::env::UID, &format!("test -w {IN_ENV}"))
    {
        out!(
            "the running env gets {IN_ENV} after `umpio up -e {env} --recreate` (its volumes are \
             kept)"
        );
    }
    if let Source::Env { env: src, .. } = &source
        && !ctx.rt.is_running(&crate::names::dev(src))
    {
        out!("it waits for env `{src}` to run (`umpio up -e {src}`)");
    }
    Ok(ExitCode::SUCCESS)
}

/// `umpio share rm`: the share, and its folder in the running env.
pub fn rm(env: &str, name: &str) -> Result<ExitCode> {
    if !valid_name(name) {
        return Err(name_error(name));
    }
    let ctx = Ctx::load()?;
    let mut f = EnvFile::load(&ctx.paths, env)?;
    let source = f.cfg.shares.get(name).and_then(|s| s.source().ok());
    if !f.remove_from_table("shares", name)? {
        bail!(
            "env `{env}` has no share `{}` (`umpio share list -e {env}` lists its shares)",
            display(name)
        );
    }
    let from = source
        .as_ref()
        .and_then(Source::env)
        .unwrap_or(env)
        .to_string();
    write_views(&ctx, &[env, &from]);
    // Its folder goes once its relay has stopped: the watcher removes it from a running env,
    // and `up` from one that was stopped.
    let when = if ctx.rt.is_running(&crate::names::dev(env)) {
        "now"
    } else {
        "at its next start"
    };
    out!(
        "removed share `{name}` from env `{env}`; {} goes from it {when}",
        in_env(name)
    );
    Ok(ExitCode::SUCCESS)
}

/// `umpio share sync`: list each share's source again (or only `name`'s).
pub fn rescan(env: &str, name: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let cfg = EnvFile::load(&ctx.paths, env)?.cfg;
    if let Some(n) = name
        && !cfg.shares.contains_key(n)
    {
        bail!(
            "env `{env}` has no share `{}` (`umpio share list -e {env}` lists its shares)",
            display(n)
        );
    }
    if cfg.shares.is_empty() {
        out!("env `{env}` has no share (`umpio share add -e {env} <folder or env>`)");
        return Ok(ExitCode::SUCCESS);
    }
    let (mounted, listed): (Vec<_>, Vec<_>) = cfg
        .shares
        .iter()
        .filter(|(n, _)| name.is_none_or(|w| w == n.as_str()))
        .partition(|(_, s)| s.mount);
    for (n, _) in mounted {
        out!("share `{n}` is mounted: the env reads the folder itself, nothing to list");
    }
    if listed.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    // The watcher lists it: one runs from here on.
    crate::connect::ensure_running(&ctx, env)?;
    for (n, _) in listed {
        crate::liverelay::request_rescan(&ctx.paths, env, n)?;
        out!("asked umpio's watcher to list share `{n}` again");
    }
    Ok(ExitCode::SUCCESS)
}

/// `umpio share list`.
pub fn list(env: &str) -> Result<ExitCode> {
    let paths = Paths::get()?;
    let cfg = EnvFile::load(&paths, env)?.cfg;
    if cfg.shares.is_empty() {
        out!("env `{env}` has no share (`umpio share add -e {env} <folder or env>`)");
    }
    let running = Ctx::load()
        .map(|ctx| ctx.rt.is_running(&crate::names::dev(env)))
        .unwrap_or(false);
    for line in lines(&paths, env, &cfg, running) {
        let line = format!("{IN_ENV}/{line}");
        out_text!("{}", crate::text::wrap(&line, "  ", crate::text::columns()));
    }
    Ok(ExitCode::SUCCESS)
}

/// A share env `env` receives, as `status` (text and JSON) and `share list` show it.
#[derive(Debug, Clone, Serialize)]
pub struct Listed {
    pub name: String,
    pub from: String,
    /// How it is doing, in words, with the command that helps where one does.
    pub state: String,
}

/// Each share env `env` receives, with how it is doing.
pub fn listed(paths: &Paths, env: &str, cfg: &EnvConfig, running: bool) -> Vec<Listed> {
    let seen = crate::liverelay::statuses(paths, env);
    cfg.shares
        .iter()
        .map(|(name, share)| {
            let source = share.source().ok();
            let from = source
                .as_ref()
                .map(Source::shown)
                .unwrap_or_else(|| share.from.clone());
            let source_env = source.as_ref().and_then(Source::env);
            let state = match seen.iter().find(|s| &s.name == name) {
                _ if source_env.is_some_and(|e| !paths.env_config(e).exists()) => format!(
                    "no env `{}` (`umpio share rm -e {env} {name}`)",
                    source_env.unwrap_or_default()
                ),
                _ if !running => format!(
                    "{}: the env isn't running (`umpio up -e {env}`)",
                    if share.mount {
                        "not mounted"
                    } else {
                        "not syncing"
                    }
                ),
                None if share.mount => "mounting".to_string(),
                None => "starting".to_string(),
                Some(s) if share.mount => mount_text(env, s),
                Some(s) => state_text(env, source_env, s),
            };
            Listed {
                name: name.clone(),
                from: display(&from),
                state,
            }
        })
        .collect()
}

/// How env `env`'s mount of its folder at `/workspace` is doing, as `status` shows it.
pub fn workspace_state(paths: &Paths, env: &str, running: bool) -> String {
    if !running {
        return format!("not mounted: the env isn't running (`umpio up -e {env}`)");
    }
    match crate::liverelay::statuses(paths, env)
        .iter()
        .find(|s| s.name == crate::mounts::WORKSPACE)
    {
        Some(s) => mount_text(env, s),
        None => "mounting".to_string(),
    }
}

/// One line per share env `env` receives, as `status` and `share list` show them.
pub fn lines(paths: &Paths, env: &str, cfg: &EnvConfig, running: bool) -> Vec<String> {
    listed(paths, env, cfg, running)
        .into_iter()
        .map(|l| format!("{} from {}: {}", l.name, l.from, l.state))
        .collect()
}

fn mount_text(env: &str, s: &LiveStatus) -> String {
    match s.state {
        State::Starting | State::Listing => "mounting".to_string(),
        State::Live => "mounted".to_string(),
        State::Waiting => format!("mounted from the next `umpio up -e {env}`"),
        State::NeedsRecreate => {
            format!("mounted after `umpio up -e {env} --recreate` (its volumes are kept)")
        }
        State::Ended => format!(
            "not mounted{}; tried again shortly",
            s.error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        ),
    }
}

fn state_text(env: &str, source_env: Option<&str>, s: &LiveStatus) -> String {
    let mut out = match s.state {
        State::Starting => "starting".to_string(),
        State::Listing => "listing".to_string(),
        State::Live => "live".to_string(),
        State::Waiting => {
            let up = source_env
                .map(|e| format!(" (`umpio up -e {e}`)"))
                .unwrap_or_default();
            format!("waiting for {}{up}", s.from)
        }
        State::NeedsRecreate => {
            return format!("needs `umpio up -e {env} --recreate` for {IN_ENV}");
        }
        State::Ended => format!(
            "stopped{}; tried again shortly",
            s.error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        ),
    };
    if s.written > 0 {
        out.push_str(&format!(", {} written", s.written));
    }
    if let Some(t) = s.last_change {
        out.push_str(&format!(
            ", last {}",
            crate::used::ago(chrono::Utc::now() - t)
        ));
    }
    for (n, what) in [
        (s.overwritten, "edited here and written over"),
        (s.skipped_total, "skipped"),
        (s.failed_total, "failed"),
    ] {
        if n > 0 {
            out.push_str(&format!(", {n} {what}"));
        }
    }
    out
}

/// Env `env`'s [`shared::live::View`], as JSON for `/run/umpio/live.json`.
pub fn view_json(paths: &Paths, env: &str) -> String {
    let file = EnvFile::load(paths, env).ok();
    let receives = file
        .as_ref()
        .map(|f| {
            f.cfg
                .shares
                .iter()
                .map(|(name, s)| shared::live::Received {
                    name: name.clone(),
                    from: s
                        .source()
                        .map(|s| s.shown())
                        .unwrap_or_else(|_| s.from.clone()),
                    path: in_env(name),
                    mount: s.mount,
                })
                .collect()
        })
        .unwrap_or_default();
    let workspace_mounted = file.is_some_and(|f| f.cfg.workspace.mount);
    let sends = sent_from(paths, env)
        .into_iter()
        .filter_map(|(to, name)| {
            let f = EnvFile::load(paths, &to).ok()?;
            match f.cfg.shares.get(&name)?.source().ok()? {
                Source::Env { path, .. } => Some(shared::live::Sent { to, folder: path }),
                Source::Folder(_) => None,
            }
        })
        .collect();
    let view = shared::live::View {
        receives,
        sends,
        workspace_mounted,
    };
    serde_json::to_string(&view).unwrap_or_default()
}

/// Bring `/run/umpio/live.json` up to date in the running envs among `envs`.
pub fn write_views(ctx: &Ctx, envs: &[&str]) {
    for env in envs {
        let dev = crate::names::dev(env);
        if !ctx.rt.is_running(&dev) {
            continue;
        }
        let json = view_json(&ctx.paths, env);
        let _ = ctx.rt.run_stdin(
            crate::runtime::exec(&dev).stdin().user("0").argv([
                "sh",
                "-c",
                concat!("umask 022; cat > ", shared::dir!(run, "live.json")),
            ]),
            json.as_bytes(),
        );
    }
}

/// The shares other envs receive from env `env`, as (receiving env, share name).
pub fn sent_from(paths: &Paths, env: &str) -> Vec<(String, String)> {
    let Ok(envs) = crate::config::list_envs(paths) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for other in envs.iter().filter(|e| *e != env) {
        let Ok(f) = EnvFile::load(paths, other) else {
            continue;
        };
        for (name, share) in &f.cfg.shares {
            if share.source().ok().as_ref().and_then(Source::env) == Some(env) {
                out.push((other.clone(), name.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_another_envs_folder_or_one_of_this_machine() {
        assert_eq!(
            parse_from("pipeline").unwrap(),
            Source::Env {
                env: "pipeline".into(),
                path: "/workspace".into()
            }
        );
        assert_eq!(
            parse_from("pipeline:/workspace/jobs/").unwrap(),
            Source::Env {
                env: "pipeline".into(),
                path: "/workspace/jobs".into()
            }
        );
        assert!(matches!(
            parse_from("~/dev/app").unwrap(),
            Source::Folder(_)
        ));
        for bad in [
            "pipeline:/etc",
            "pipeline:/workspace/../home",
            "pipeline:/workspacex",
            "Bad Name",
            "pipeline:/workspace//x",
        ] {
            assert!(parse_from(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_from("api:/workspace/app").unwrap().shown(),
            "api:/workspace/app"
        );
        assert_eq!(parse_from("api").unwrap().shown(), "api");
    }

    #[test]
    fn a_stored_folder_is_written_as_a_person_writes_it() {
        assert_eq!(
            written_path(Path::new(r"\\?\C:\Users\me\data")),
            r"C:\Users\me\data"
        );
        assert_eq!(written_path(Path::new("/Users/me/data")), "/Users/me/data");
        assert_eq!(
            written_path(Path::new(r"\\?\UNC\server\share")),
            r"\\?\UNC\server\share"
        );
    }

    #[test]
    fn a_word_given_to_share_add_is_an_env_unless_only_a_folder_here_has_it() {
        let umpio = tempfile::tempdir().unwrap();
        let p = Paths {
            config: umpio.path().join("config"),
            data: umpio.path().join("data"),
        };
        assert!(matches!(
            given_source(&p, "pipeline").unwrap(),
            Source::Env { .. }
        ));
        assert!(matches!(
            given_source(&p, "./data").unwrap(),
            Source::Folder(f) if f.is_absolute()
        ));
        assert!(matches!(
            given_source(&p, "pipeline:/workspace/jobs").unwrap(),
            Source::Env { .. }
        ));
    }

    #[test]
    fn the_config_names_shares_and_their_sources_plainly() {
        let ok: BTreeMap<String, Share> = [(
            "code".to_string(),
            Share {
                from: "pipeline".into(),
                ..Default::default()
            },
        )]
        .into();
        assert!(check_config(&ok).is_ok());
        let bad_name: BTreeMap<String, Share> = [(
            "Code".to_string(),
            Share {
                from: "pipeline".into(),
                ..Default::default()
            },
        )]
        .into();
        assert!(check_config(&bad_name).is_err());
        let mount = |from: &str, include: &[&str]| -> BTreeMap<String, Share> {
            [(
                "code".to_string(),
                Share {
                    from: from.into(),
                    mount: true,
                    include: include.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                },
            )]
            .into()
        };
        assert!(check_config(&mount("/tmp/code", &[])).is_ok());
        let env = check_config(&mount("pipeline", &[])).unwrap_err();
        assert!(env.to_string().contains("never mounted"), "{env}");
        let globs = check_config(&mount("/tmp/code", &["src/**"])).unwrap_err();
        assert!(globs.to_string().contains("every file"), "{globs}");
        let typo = toml::from_str::<Share>("from = \"a\"\nexlude = [\"x\"]\n").unwrap_err();
        assert!(typo.to_string().contains("exlude"), "{typo}");
    }

    #[test]
    fn a_shared_folder_is_inside_home_never_home_or_app_data() {
        let home = directories::BaseDirs::new()
            .unwrap()
            .home_dir()
            .to_path_buf();
        let umpio = tempfile::tempdir().unwrap();
        let p = Paths {
            config: umpio.path().join("config"),
            data: umpio.path().join("data"),
        };
        assert!(checked(&p, "home", "~").is_err());
        assert!(checked(&p, "root", "/").is_err());
        assert!(checked(&p, "etc", "/etc").is_err());
        for app in ["~/.ssh", "~/.cargo", "~/.config"] {
            if Path::new(&crate::workspace::expand(app)).is_dir() {
                assert!(checked(&p, "app", app).is_err(), "{app}");
            }
        }
        let ok = tempfile::Builder::new()
            .prefix("umpio-test-")
            .tempdir_in(&home)
            .unwrap();
        let folder = ok.path().to_string_lossy().into_owned();
        assert!(checked(&p, "audio", &folder).is_ok());
        let keys = ok.path().join("backup/.aws");
        std::fs::create_dir_all(&keys).unwrap();
        assert!(checked(&p, "aws", &keys.to_string_lossy()).is_err());
        for bad in ["", "Audio", "-a", "a b", "a/b", ".."] {
            assert!(checked(&p, bad, &folder).is_err(), "{bad:?}");
        }
        assert!(checked(&p, "disks", "/Volumes").is_err());
        assert!(checked(&p, "remote", "//server/x").is_err());
        // A link is judged by the folder it leads to.
        #[cfg(unix)]
        for (name, to) in [("keys", keys.as_path()), ("etc", Path::new("/etc"))] {
            let link = ok.path().join(format!("{name}-link"));
            std::os::unix::fs::symlink(to, &link).unwrap();
            assert!(
                checked(&p, name, &link.to_string_lossy()).is_err(),
                "{to:?}"
            );
        }
        // Neither a folder holding the CLI's own files nor one inside them.
        let config = ok.path().join("umpio-config");
        std::fs::create_dir_all(&config).unwrap();
        let config_shown = config.to_string_lossy().into_owned();
        assert!(checked(&p, "cfg", &config_shown).is_ok());
        let own = Paths {
            config,
            data: p.data,
        };
        assert!(checked(&own, "audio", &folder).is_err());
        assert!(checked(&own, "cfg", &config_shown).is_err());
        assert_eq!(folder_name(Path::new("/x/My Recordings")), "my-recordings");
        assert_eq!(folder_name(Path::new("/x/Äänitteet")), "aanitteet");
    }

    #[test]
    fn a_mounts_state_reads_as_words_with_the_command_that_helps() {
        let status = |state: State, error: Option<&str>| LiveStatus {
            name: "code".into(),
            state,
            error: error.map(str::to_string),
            ..LiveStatus::default()
        };
        for (state, error, said) in [
            (State::Starting, None, "mounting"),
            (State::Live, None, "mounted"),
            (
                State::Waiting,
                None,
                "mounted from the next `umpio up -e web`",
            ),
            (
                State::NeedsRecreate,
                None,
                "mounted after `umpio up -e web --recreate` (its volumes are kept)",
            ),
            (
                State::Ended,
                Some("no /dev/fuse"),
                "not mounted (no /dev/fuse); tried again shortly",
            ),
        ] {
            assert_eq!(mount_text("web", &status(state, error)), said);
        }
    }

    #[test]
    fn a_shares_state_reads_as_words_with_the_command_that_helps() {
        let status = |from: &str, state: State| LiveStatus {
            name: "code".into(),
            from: from.into(),
            state,
            ..LiveStatus::default()
        };
        let text = |source: Option<&str>, s: &LiveStatus| state_text("web", source, s);
        assert_eq!(
            text(Some("api"), &status("api", State::Waiting)),
            "waiting for api (`umpio up -e api`)"
        );
        assert_eq!(
            text(None, &status("~/dev/app", State::Waiting)),
            "waiting for ~/dev/app"
        );
        let counted = LiveStatus {
            written: 2,
            ..status("api", State::NeedsRecreate)
        };
        assert_eq!(
            text(Some("api"), &counted),
            "needs `umpio up -e web --recreate` for /shares"
        );
        let ended = LiveStatus {
            error: Some("receiver: no space left".into()),
            ..status("api", State::Ended)
        };
        assert_eq!(
            text(Some("api"), &ended),
            "stopped (receiver: no space left); tried again shortly"
        );
        let busy = LiveStatus {
            written: 2,
            overwritten: 1,
            skipped_total: 3,
            failed_total: 4,
            ..status("api", State::Live)
        };
        assert_eq!(
            text(Some("api"), &busy),
            "live, 2 written, 1 edited here and written over, 3 skipped, 4 failed"
        );
    }

    /// Paths whose envs are `api` (no shares) and `web`, which receives `code` from `api`,
    /// `data` from a folder of this machine and `old` from an env that is gone.
    fn two_envs(dir: &Path) -> Paths {
        let paths = Paths {
            config: dir.join("config"),
            data: dir.join("data"),
        };
        std::fs::create_dir_all(paths.envs_dir()).unwrap();
        std::fs::write(paths.env_config("api"), "").unwrap();
        let web = "[shares.code]\nfrom = \"api\"\n\n[shares.data]\nfrom = \"/srv/data\"\n\n\
                   [shares.old]\nfrom = \"gone\"\n";
        std::fs::write(paths.env_config("web"), web).unwrap();
        paths
    }

    #[test]
    fn a_share_is_listed_with_what_keeps_it_from_syncing() {
        let dir = tempfile::tempdir().unwrap();
        let paths = two_envs(dir.path());
        let cfg = EnvFile::load(&paths, "web").unwrap().cfg;
        let states = |running: bool| -> Vec<(String, String, String)> {
            listed(&paths, "web", &cfg, running)
                .into_iter()
                .map(|l| (l.name, l.from, l.state))
                .collect()
        };
        let stopped = "not syncing: the env isn't running (`umpio up -e web`)";
        let gone = "no env `gone` (`umpio share rm -e web old`)";
        let row = |n: &str, f: &str, s: &str| (n.to_string(), f.to_string(), s.to_string());
        assert_eq!(
            states(false),
            [
                row("code", "api", stopped),
                row("data", "/srv/data", stopped),
                row("old", "gone", gone)
            ]
        );
        assert_eq!(
            states(true),
            [
                row("code", "api", "starting"),
                row("data", "/srv/data", "starting"),
                row("old", "gone", gone)
            ]
        );
    }

    #[test]
    fn an_envs_view_names_what_it_receives_and_which_of_its_folders_go_where() {
        let dir = tempfile::tempdir().unwrap();
        let paths = two_envs(dir.path());
        let view = |env: &str| -> shared::live::View {
            serde_json::from_str(&view_json(&paths, env)).unwrap()
        };
        let (api, web) = (view("api"), view("web"));
        assert!(api.receives.is_empty());
        assert_eq!(
            api.sends,
            [shared::live::Sent {
                to: "web".into(),
                folder: "/workspace".into()
            }]
        );
        let received: Vec<(&str, &str, &str)> = web
            .receives
            .iter()
            .map(|r| (r.name.as_str(), r.from.as_str(), r.path.as_str()))
            .collect();
        assert_eq!(
            received,
            [
                ("code", "api", "/shares/code"),
                ("data", "/srv/data", "/shares/data"),
                ("old", "gone", "/shares/old")
            ]
        );
        assert!(web.sends.is_empty());
        assert!(
            api.sends
                .iter()
                .chain(&web.sends)
                .all(|s| !s.folder.contains("/srv/data")),
            "a folder of this machine is never named to an env"
        );
        assert!(!web.workspace_mounted && web.receives.iter().all(|r| !r.mount));

        // The env learns which folders are the user's own, mounted.
        std::fs::write(
            paths.env_config("site"),
            "[workspace]\ndir = \"/home/me/site\"\nmount = true\n\n\
             [shares.data]\nfrom = \"/srv/data\"\nmount = true\n",
        )
        .unwrap();
        let site = view("site");
        assert!(site.workspace_mounted && site.receives[0].mount);
    }

    #[test]
    fn a_disk_is_shared_by_a_folder_on_it_never_its_root_or_keys() {
        let home = Some(Path::new("/home/me"));
        for ok in ["/Volumes/Backup", "/mnt/data/audio", "/home/me/dev/app"] {
            assert!(
                shareable(Path::new(ok), home, &[], Kind::Share).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "/Volumes",
            "/mnt",
            "/home/me",
            "/home",
            "/opt/data",
            "/Volumes/Backup/.gnupg",
            "/srv/x/.kube/config",
            "/home/me/.config/app",
            "/home/me/Library/Mail",
        ] {
            assert!(
                shareable(Path::new(bad), home, &[], Kind::Share).is_err(),
                "{bad}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_to_mount_not_made_yet_is_judged_where_its_parent_really_is() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("dev/plain")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("dev/keys")).unwrap();
        let _home = TestHome::at(&home);
        let p = Paths {
            config: root.join("config"),
            data: root.join("data"),
        };
        let mount = |f: &Path| mountable(&p, &f.to_string_lossy());
        assert!(mount(&home.join("dev/keys/new")).is_err());
        assert!(mount(&home).is_err());
        let new = home.join("dev/plain/new");
        assert_eq!(mount(&new).unwrap(), new);
    }
}

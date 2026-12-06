//! What an env installs into itself on `up`: system packages and setup commands from
//! `[install]`, and toolchains through mise — the versions the project's own files pin
//! (`.tool-versions`, `mise.toml`, `.node-version`, `package.json`'s `packageManager`, …),
//! over `[install.tools]` and what installed agents need.
//!
//! Everything installs inside the sandbox, through the gate. Download hosts are granted only
//! while the install runs: presets that serve the tools being installed, plus
//! `[install] hosts`. When an install is denied somewhere else, the user sees the hosts and may
//! allow them for installs, round after round while each retry is denied new ones. Toolchains
//! are checked offline on every `up` (a project may have moved to a new version); packages and
//! commands rerun only when they change or the container is recreated (they live in its
//! filesystem). How each part's last install ended is kept for `umpio installs`
//! ([`crate::installs`]).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{TimeDelta, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use shared::policy::{Rule, RuleOrigin, rule_error};
use shared::provision::{Outcome, Step, sh};
use shared::{presets, profiles};

use crate::config::{EnvConfig, EnvFile, Install, extend_unique};
use crate::connect::LOGIN;
use crate::detect::{self, DEPTH, Detected, IDIOMATIC_TOOLS, SKIP_DIRS};
use crate::env::{Ctx, UID};
use crate::installs::{self, Have, Part};
use crate::logs::InstallLog;
use crate::prompt::confirm;
use crate::provision::{self, Ahead};
use crate::runtime::{Exec, exec};
use crate::workspace::{self, Oversize};
use crate::{events, names, sync};

const MARKER: &str = shared::dir!(var, "deps");
pub const MISE_CONF: &str = concat!("/etc/mise/conf.d/", shared::product!(), ".toml");
/// Bump when the package/command steps change meaning, so every env reruns them.
const VERSION: u32 = 2;

const SYSTEM: &str = r#"set -e
# Python packages byte-compile as they install, and older ones warn about their own docstrings.
export PYTHONWARNINGS=ignore::SyntaxWarning
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  # A source the env doesn't allow (umpio-base lists cli.github.com) fails the update; apt
  # leaves that source out and installs from the rest.
  apt-get update -q || echo "umpio: a package source could not be read; using the others" >&2
  apt-get install -y -q --no-install-recommends "$@"
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache "$@"
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y "$@"
elif command -v microdnf >/dev/null 2>&1; then
  microdnf install -y "$@"
else
  echo "no supported package manager (apt, apk, dnf)" >&2
  exit 1
fi"#;

/// A layer's `[install]` under another's: lists append without duplicates, and a tool takes
/// the upper layer's version.
pub fn merged(lower: &Install, upper: &Install) -> Install {
    let mut d = lower.clone();
    extend_unique(&mut d.packages, upper.packages.iter().cloned());
    d.run.extend(upper.run.iter().cloned());
    extend_unique(&mut d.hosts, upper.hosts.iter().cloned());
    d.tools.extend(upper.tools.clone());
    d
}

/// Default toolchains for the env, lowest precedence first: agents' needs, then
/// `[install.tools]` (config.toml's, the umpio.toml's, the env's).
pub fn tools_for(ctx: &Ctx, cfg: &EnvConfig) -> BTreeMap<String, toml::Value> {
    let mut t = BTreeMap::new();
    for a in cfg.agents.names().filter_map(|a| profiles::agent(a)) {
        for (k, v) in a.tools {
            t.insert(k, toml::Value::String(v));
        }
    }
    t.extend(ctx.global.install.tools.clone());
    t.extend(cfg.install.tools.clone());
    t
}

/// A tool's version as people read it: `22`, or all of a table
/// (`{ version = "22", postinstall = "…" }`), which may run more than mise.
pub fn version_text(v: &toml::Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

/// What the env's workspace says about itself ([`detect`]), read inside it, where the work
/// happens. Two calls into the env: the file list, then the few files detection reads.
pub fn detect_in_env(ctx: &Ctx, env: &str) -> Result<Detected> {
    let _waiting = crate::progress::waiting("reading the project's files");
    let files = workspace_files(provision::run(ctx, env, &files_step(), None));
    let wanted = detect::read_paths(&files);
    let texts = workspace::read_files(ctx, env, &wanted, detect::READ_CAP, Oversize::Truncate)?
        .into_iter()
        .filter_map(|(rel, b)| Some((rel, String::from_utf8(b).ok()?)))
        .collect();
    Ok(detect::detect_tree(&detect::Listed { files, texts }))
}

pub fn digest(d: &Install) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(&(VERSION, &d.packages, &d.run)).unwrap_or_default(),
    ))
}

/// `[install]` as written by `origin`: hosts from a repository's umpio.toml get the checks the
/// sandbox's own requests get (no `*`, no multi-tenant wildcards, no private addresses).
pub fn check(d: &Install, origin: RuleOrigin) -> Result<()> {
    for p in &d.packages {
        if p.is_empty() || p.starts_with('-') || p.contains(char::is_whitespace) {
            bail!("[install] packages: `{p}` is not a package name");
        }
        if origin == RuleOrigin::Sandbox && shared::api::package_file(p) {
            bail!(
                "[install] packages: `{p}` is a package file, not a package from the image's sources"
            );
        }
    }
    for h in &d.hosts {
        if let Some(i) = host_issue(h, origin) {
            bail!("[install] hosts: {h}: {i}");
        }
    }
    Ok(())
}

pub fn host_issue(h: &str, origin: RuleOrigin) -> Option<String> {
    rule_error(&Rule::read(h), origin).map(|i| i.message)
}

/// mise's system-level config in the env: sandbox settings and the default toolchains.
/// Lowest precedence, so the user's ~/.config/mise and the project's files override it.
fn mise_conf(tools: &BTreeMap<String, toml::Value>) -> Result<String> {
    #[derive(Serialize)]
    struct Settings {
        /// The sandbox is the trust boundary; mise's prompt protects a host.
        trusted_config_paths: [&'static str; 1],
        idiomatic_version_file_enable_tools: &'static [&'static str],
    }
    #[derive(Serialize)]
    struct Conf<'a> {
        settings: Settings,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        tools: &'a BTreeMap<String, toml::Value>,
    }
    Ok(format!(
        "# Managed by umpio (`umpio up`). ~/.config/mise and the project's files take precedence.\n{}",
        toml::to_string(&Conf {
            settings: Settings {
                trusted_config_paths: ["/workspace"],
                idiomatic_version_file_enable_tools: IDIOMATIC_TOOLS,
            },
            tools,
        })?
    ))
}

/// The step that lists the workspace's files, relative: from git in a work tree (.gitignore
/// keeps dependencies out), else from `find`; and those of each repository directly in it (the
/// env's repos), which git in the folder doesn't list.
fn files_step() -> Step {
    let mut prune = String::from("-name '.*' ! -name .");
    for d in SKIP_DIRS {
        prune.push_str(&format!(" -o -name '{d}'"));
    }
    let script = format!(
        "cd /workspace || exit 0
         if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
           git ls-files --cached --others --exclude-standard
         else
           find . -maxdepth {} \\( {prune} \\) -prune -o -type f -print | sed 's|^\\./||'
         fi
         for d in */; do
           [ -e \"$d.git\" ] || continue
           git -C \"$d\" ls-files --cached --others --exclude-standard |
             while IFS= read -r f; do printf '%s%s\\n' \"$d\" \"$f\"; done
         done
         true",
        DEPTH + 1
    );
    Step::user(UID, sh(&script)).cwd("/workspace")
}

/// The files [`files_step`] listed; none where it failed.
fn workspace_files(o: Outcome) -> Vec<String> {
    let mut files: Vec<String> = provision::output(o)
        .unwrap_or_default()
        .lines()
        // git lists a repository in the folder as `name/`; its files come from its own git.
        .filter(|l| !l.ends_with('/'))
        .map(str::to_string)
        .collect();
    files.sort();
    files.dedup();
    files
}

/// What `ensure` reads of the env, framed as `workspace::read_files` frames files: mise's path,
/// the mise config at `$0`, the marker at `$1` and the distribution's ID.
const PROBE: &str = r#"word() { printf '%s\n' "$(printf %s "$1" | wc -c)"; printf %s "$1"; }
file() { if [ -f "$1" ]; then printf '%s\n' "$(wc -c <"$1")"; cat -- "$1"; else printf -- '-\n'; fi; }
if m=$(command -v mise); then word "$m"; else printf -- '-\n'; fi
file "$0"
file "$1"
word "$(. /etc/os-release 2>/dev/null; echo "$ID")""#;

/// What the env holds of what it installs, framed as [`PROBE`] frames: `mise ls --current` in
/// each folder before `--` and `mise ls --installed` (empty where mise is missing), then the
/// state of each package after `--`: `installed`, `missing`, or `unknown` without a known package
/// manager. A package's `=version` is left off.
const HELD: &str = r#"word() { printf '%s\n' "$(printf %s "$1" | wc -c)"; printf %s "$1"; }
while [ "$#" -gt 0 ]; do
  d=$1; shift
  [ "$d" = -- ] && break
  word "$(cd "$d" 2>/dev/null && MISE_OFFLINE=1 mise ls --current --json 2>/dev/null)"
done
word "$(MISE_OFFLINE=1 mise ls --installed --json 2>/dev/null)"
for p in "$@"; do
  n=${p%%=*}
  if command -v dpkg-query >/dev/null 2>&1; then
    s=$(dpkg-query -W -f '${db:Status-Status}' "$n" 2>/dev/null)
    [ "$s" = installed ] || s=missing
  elif command -v apk >/dev/null 2>&1; then
    if apk info -e "$n" >/dev/null 2>&1; then s=installed; else s=missing; fi
  elif command -v rpm >/dev/null 2>&1; then
    if rpm -q "$n" >/dev/null 2>&1; then s=installed; else s=missing; fi
  else
    s=unknown
  fi
  word "$s"
done"#;

/// The most of one part of [`HELD`]'s output read.
const HELD_CAP: usize = 1 << 20;

/// What the env holds of what it installs ([`held`]).
#[derive(Debug, Default)]
pub struct Held {
    /// `mise ls --current` in each folder that pins tools: what mise uses there and where each
    /// is asked for.
    pub current: Vec<serde_json::Map<String, serde_json::Value>>,
    /// `mise ls --installed`: every version of every tool mise holds.
    pub installed: serde_json::Map<String, serde_json::Value>,
    /// The state of each package asked about, in order.
    pub packages: Vec<Have>,
    /// The digest of the packages and setup commands last installed (`MARKER`).
    pub marker: Option<String>,
}

impl Held {
    fn parse(out: &[u8], dirs: usize, packages: usize) -> Self {
        let names: Vec<String> = (0..dirs)
            .map(|i| format!("d{i}"))
            .chain(["installed".to_string()])
            .chain((0..packages).map(|i| format!("p{i}")))
            .collect();
        let mut found = workspace::framed(&names, out, HELD_CAP);
        let mut json = |k: &str| {
            found
                .remove(k)
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        };
        let current = (0..dirs).map(|i| json(&format!("d{i}"))).collect();
        let installed = json("installed");
        let packages = (0..packages)
            .map(|i| match found.remove(&format!("p{i}")).as_deref() {
                Some(b"installed") => Have::Installed,
                Some(b"missing") => Have::Missing,
                _ => Have::Unknown,
            })
            .collect();
        Held {
            current,
            installed,
            packages,
            marker: None,
        }
    }
}

/// What the running env `env` holds of its toolchains and of `packages`: a few calls into it,
/// so only when asked ([`crate::installs::status`]).
pub fn held(ctx: &Ctx, env: &str, home: &str, packages: &[String]) -> Result<Held> {
    let e = Env::new(ctx, env, home);
    let marker = e.probe()?.marker;
    let dirs = e.project_dirs();
    let mut args = vec!["sh".to_string(), "-c".into(), HELD.into(), "held".into()];
    args.extend(dirs.iter().cloned());
    args.push("--".into());
    args.extend(packages.iter().cloned());
    let out = ctx.rt.run(e.exec_user("/workspace").argv(args))?;
    let mut held = Held::parse(out.as_bytes(), dirs.len(), packages.len());
    held.marker = marker;
    Ok(held)
}

/// What the env holds of what `ensure` installs.
struct Probe {
    mise: bool,
    /// The mise config written for the env (`MISE_CONF`).
    conf: Option<String>,
    /// The digest of the packages and setup commands last installed (`MARKER`).
    marker: Option<String>,
    /// `ID` from os-release.
    os: String,
}

impl Probe {
    fn parse(out: &[u8]) -> Self {
        let mut found = workspace::framed(&["mise", "conf", "marker", "os"], out, detect::READ_CAP);
        let mut text = |k: &str| {
            found
                .remove(k)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        Probe {
            mise: text("mise").is_some(),
            conf: text("conf"),
            marker: text("marker").map(|m| m.trim().to_string()),
            os: text("os").unwrap_or_default().trim().to_string(),
        }
    }

    /// Root's PATH leaves out folders its user writes, where an image may keep mise
    /// (`~/.local/bin`): the dev user, who runs it, looks on the image's (`as_user`).
    fn find_mise(&mut self, as_user: impl FnOnce() -> bool) {
        if !self.mise {
            self.mise = as_user();
        }
    }
}

struct Env<'a> {
    ctx: &'a Ctx,
    env: String,
    dev: String,
    /// The dev user's home directory.
    home: &'a str,
    /// `HOME=<home>`, for exec.
    home_env: String,
    log: InstallLog,
    /// What a batch read ahead of `ensure` ([`reads`]).
    ahead: RefCell<Ahead>,
}

/// Root prints what [`PROBE`] reads.
fn probe_step() -> Step {
    Step::root(["sh", "-c", PROBE, MISE_CONF, MARKER])
}

/// The dev user finds mise on the image's PATH.
fn mise_step() -> Step {
    Step::user(UID, sh("command -v mise"))
}

impl<'a> Env<'a> {
    fn new(ctx: &'a Ctx, env: &str, home: &'a str) -> Self {
        Env {
            ctx,
            env: env.to_string(),
            dev: names::dev(env),
            home_env: format!("HOME={home}"),
            home,
            log: InstallLog::new(&ctx.paths, env),
            ahead: RefCell::default(),
        }
    }

    /// `step` as read ahead, else on its own exec.
    fn read(&self, step: &Step) -> Outcome {
        self.ahead.borrow_mut().run(self.ctx, &self.env, step)
    }

    fn probe(&self) -> Result<Probe> {
        let out = provision::output(self.read(&probe_step()))?;
        let mut found = Probe::parse(out.as_bytes());
        found.find_mise(|| self.read(&mise_step()).ok());
        Ok(found)
    }

    /// `exec` as the dev user in `cwd`, with the dev user's home.
    fn exec_user(&self, cwd: &str) -> Exec {
        exec(&self.dev).user(UID).cwd(cwd).env(&self.home_env)
    }

    /// [`Env::exec_user`] as a step, offline for mise: what mise holds and lacks.
    fn mise_ls(&self, cwd: &str, ls: &[&str]) -> Step {
        Step::user(UID, ["mise", "ls"].iter().chain(ls))
            .cwd(cwd)
            .env(&self.home_env)
            .env("MISE_OFFLINE=1")
    }

    fn missing_step(&self, dir: &str) -> Step {
        self.mise_ls(dir, &["--current", "--missing", "--json"])
    }

    fn installed_step(&self) -> Step {
        self.mise_ls("/workspace", &["--installed", "--json"])
    }

    fn step(&self, args: &[String], what: &str) -> Result<()> {
        let status = self.log.run(&self.ctx.rt, args)?;
        if !status.success() {
            self.log.note(&format!("{what} failed ({status})"));
            bail!("{what} failed");
        }
        Ok(())
    }

    /// Folders of the workspace that pin a toolchain (a monorepo's `frontend/`), the
    /// workspace itself first. mise only reads a folder's own pins and its parents'.
    fn project_dirs(&self) -> Vec<String> {
        let files = workspace_files(self.read(&files_step()));
        crate::detect::pin_dirs(files.iter().map(String::as_str))
            .into_iter()
            .map(|d| {
                if d.is_empty() {
                    "/workspace".to_string()
                } else {
                    format!("/workspace/{d}")
                }
            })
            .collect()
    }

    /// Tools mise would install in each project folder, decided offline (requested versions
    /// are enough; resolving them needs the network that is granted only afterwards). A
    /// folder that misses only what an earlier one does is left out: one install covers both.
    /// `configured` (the env's default tools) count as missing while none of them is installed:
    /// offline, mise can't resolve a version like `latest` and reports nothing for it.
    fn missing_tools(&self, configured: &[String]) -> Result<Vec<(String, Vec<String>)>> {
        let mut out = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for dir in self.project_dirs() {
            let text = provision::output(self.read(&self.missing_step(&dir)))?;
            let v: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(text.trim()).context("parse `mise ls` output")?;
            let mut tools = Vec::new();
            let mut new = false;
            for (tool, list) in v {
                let versions: Vec<String> = list
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e["version"].as_str().map(str::to_string))
                    .collect();
                if versions.is_empty() {
                    continue;
                }
                for version in versions {
                    new |= seen.insert((tool.clone(), version));
                }
                tools.push(tool);
            }
            if new {
                out.push((dir, tools));
            }
        }
        if !configured.is_empty() {
            let text = provision::output(self.read(&self.installed_step()))?;
            let installed: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(text.trim()).context("parse `mise ls` output")?;
            let absent: Vec<String> = configured
                .iter()
                .filter(|t| {
                    installed
                        .get(t.as_str())
                        .and_then(|v| v.as_array())
                        .is_none_or(|a| a.is_empty())
                })
                .cloned()
                .collect();
            if !absent.is_empty() {
                match out.iter_mut().find(|(d, _)| d == "/workspace") {
                    Some((_, tools)) => extend_unique(tools, absent),
                    None => out.insert(0, ("/workspace".to_string(), absent)),
                }
            }
        }
        Ok(out)
    }

    /// Write mise's system config; what was read of mise ahead of it is stale then.
    fn write_mise_conf(&self, conf: &str) -> Result<()> {
        self.ahead.borrow_mut().clear();
        self.ctx.rt.run_stdin(
            exec(&self.dev).stdin().user("0").argv([
                "sh",
                "-c",
                r#"mkdir -p "${0%/*}" && cat >"$0""#,
                MISE_CONF,
            ]),
            conf.as_bytes(),
        )?;
        Ok(())
    }
}

/// What [`ensure_with`] reads of the env before it decides, in `scope`, as steps a batch runs
/// ahead of it: the probe, mise on the user's PATH, the workspace's files and what mise lacks in
/// it, and what mise holds when the env has default tools. A project folder below the
/// workspace that pins tools is read when `ensure` finds it.
pub fn reads(ctx: &Ctx, env: &str, cfg: &EnvConfig, home: &str, scope: Scope) -> Vec<Step> {
    let e = Env::new(ctx, env, home);
    let mut steps = vec![probe_step(), mise_step()];
    if scope.tools() {
        steps.extend([files_step(), e.missing_step("/workspace")]);
        if !tools_for(ctx, cfg).is_empty() {
            steps.push(e.installed_step());
        }
    }
    steps
}

/// What still has to run; steps are cleared as they succeed, so a retry resumes.
struct Job {
    system: bool,
    /// Missing tools by the folder whose pins ask for them.
    tools: Vec<(String, Vec<String>)>,
    run: bool,
}

impl Job {
    /// The parts still to run, in the order they run.
    fn parts(&self) -> Vec<Part> {
        let mut parts = Vec::new();
        if self.system {
            parts.push(Part::Packages);
        }
        if !self.tools.is_empty() {
            parts.push(Part::Tools);
        }
        if self.run {
            parts.push(Part::Commands);
        }
        parts
    }

    fn tool_names(&self) -> BTreeSet<&str> {
        self.tools
            .iter()
            .flat_map(|(_, t)| t.iter().map(String::as_str))
            .collect()
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.system {
            parts.push("system packages".to_string());
        }
        if !self.tools.is_empty() {
            // Tool names come from mise in the env.
            let names = self.tool_names().into_iter().collect::<Vec<_>>().join(", ");
            parts.push(crate::text::display(&names));
        }
        if self.run {
            parts.push("setup commands".to_string());
        }
        parts.join(", ")
    }
}

fn run_job(e: &Env, d: &Install, job: &mut Job) -> Result<()> {
    if job.system {
        let args = exec(&e.dev).user("0").sh_with(SYSTEM, &d.packages);
        e.step(&args, "system packages")?;
        job.system = false;
    }
    while let Some((dir, _)) = job.tools.first().cloned() {
        e.step(
            &e.exec_user(&dir).argv(["mise", "install", "--yes"]),
            &format!("mise install in {dir}"),
        )?;
        job.tools.remove(0);
    }
    if job.run {
        for cmd in &d.run {
            e.step(
                &e.exec_user(e.home).argv(["sh", "-c", LOGIN, cmd]),
                &format!("`{cmd}`"),
            )?;
        }
        job.run = false;
    }
    Ok(())
}

/// The presets (built-in data) that serve `tools` and `have` lacks: installing those tools
/// opens them for as long as the install runs.
pub fn install_presets<'a>(
    tools: impl IntoIterator<Item = &'a str>,
    have: &[String],
) -> Vec<String> {
    let tools: BTreeSet<&str> = tools.into_iter().collect();
    presets::all()
        .into_iter()
        .filter(|p| tools.iter().any(|t| p.serves_tool(t)) && !have.contains(&p.name))
        .map(|p| p.name)
        .collect()
}

/// How long an install of the env's packages and toolchains has the access it needs.
pub const INSTALL_FOR: TimeDelta = TimeDelta::minutes(30);

/// The presets an install of `job` opens in an env on `os` that lacks them (`have`): the
/// system's package mirrors for system packages, and those serving its tools.
fn install_grants(os: &str, job: &Job, have: &[String]) -> Vec<String> {
    let mut granted = Vec::new();
    if job.system && matches!(os, "debian" | "ubuntu" | "alpine") && !have.iter().any(|p| p == os) {
        granted.push(os.to_string());
    }
    extend_unique(&mut granted, install_presets(job.tool_names(), have));
    granted
}

/// What an install opens while it runs: the rules of the presets `names`, and read access to
/// `hosts`.
pub fn install_rules(names: &[String], hosts: &[String]) -> Vec<Rule> {
    let mut rules: Vec<Rule> = names
        .iter()
        .filter_map(|p| presets::get(p))
        .flat_map(|p| p.rules)
        .collect();
    rules.extend(hosts.iter().map(|h| Rule::read(h)));
    rules
}

/// Hosts the gate denied for this env since `since`, as install-grant candidates
/// ([`candidates`]).
fn denied_since(
    ctx: &Ctx,
    env: &str,
    since: chrono::DateTime<Utc>,
    mutes: &events::Mutes,
) -> Vec<String> {
    let since = (since - TimeDelta::seconds(5)).to_rfc3339();
    candidates(
        events::gate_events(&ctx.rt, env, Some(&since)).unwrap_or_default(),
        mutes,
    )
}

/// The hosts `evs` denied that an install may offer to allow: neither a muted denial nor an
/// explicit deny's, which no grant lifts, and only a host a project's `[install] hosts` could
/// name.
fn candidates(mut evs: Vec<shared::events::Event>, mutes: &events::Mutes) -> Vec<String> {
    mutes.hide(&mut evs);
    evs.retain(|e| e.reason.as_deref() != Some("explicit"));
    events::summarize(&evs, mutes)
        .into_iter()
        .filter(|s| s.denied > 0 && host_issue(&s.host, RuleOrigin::Sandbox).is_none())
        .map(|s| s.host)
        .collect()
}

/// Which of the env's installs a run covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// All it lacks (`up`).
    All,
    /// System packages and setup commands: an approved package.
    Packages,
    /// Toolchains: an approved tool.
    Tools,
}

impl Scope {
    /// Whether it covers system packages and setup commands.
    fn packages(self) -> bool {
        self != Scope::Tools
    }

    fn tools(self) -> bool {
        self != Scope::Packages
    }
}

/// What a run covering `scope` has to do: packages and commands (`d`) when the env's
/// `marker` isn't their digest, and the toolchains `missing`; none when nothing is.
fn job_for(
    scope: Scope,
    d: &Install,
    marker: Option<&str>,
    missing: Vec<(String, Vec<String>)>,
) -> Option<Job> {
    let packages = !(d.packages.is_empty() && d.run.is_empty());
    let due = scope.packages() && packages && marker != Some(digest(d).as_str());
    let tools = if scope.tools() { missing } else { Vec::new() };
    if !due && tools.is_empty() {
        return None;
    }
    Some(Job {
        system: due && !d.packages.is_empty(),
        tools,
        run: due && !d.run.is_empty(),
    })
}

/// Of the parts a job set out to run, those that worked and the one it failed at, by the
/// parts `left` of it ([`run_job`] clears each as it ends).
fn ended(parts: &[Part], left: &[Part]) -> (Vec<Part>, Option<Part>) {
    let worked = parts
        .iter()
        .copied()
        .filter(|p| !left.contains(p))
        .collect();
    (worked, left.first().copied())
}

/// What becomes of hosts the gate denied an install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Allowed for the env's installs (saved to `[install] hosts`), and the install runs again.
    Allow,
    /// None allowed: the install fails.
    Stop,
    /// Left for the caller to ask about: the install ends with [`Unanswered`].
    Later,
}

/// An install the gate denied `hosts`, ended for the caller to ask whether to allow them.
#[derive(Debug)]
pub struct Unanswered {
    pub hosts: Vec<String>,
    /// Why it failed, as the CLI said it.
    pub error: String,
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; the gate denied {}",
            self.error,
            crate::text::display(&self.hosts.join(", "))
        )
    }
}

impl std::error::Error for Unanswered {}

/// Answers from the terminal: whether to allow the hosts for installs in `env`; `otherwise`
/// where nothing can ask.
pub fn ask_terminal(env: &str, otherwise: Answer) -> impl FnMut(&[String]) -> Answer + '_ {
    move |_| {
        if !crate::prompt::interactive() {
            otherwise
        } else if confirm(&format!(
            "Allow them for installs in `{env}` (saved to [install] hosts) and retry?"
        )) {
            Answer::Allow
        } else {
            Answer::Stop
        }
    }
}

/// A failed install attempt: why, and the hosts the gate denied it that installs may not
/// reach yet.
struct Attempt {
    error: anyhow::Error,
    denied: Vec<String>,
}

/// How [`rounds`] ended short of a working install.
enum Short {
    /// It failed, and no host it was denied is left to allow.
    Failed(anyhow::Error),
    /// It was denied `hosts`, and `answer` allowed none.
    Denied {
        error: anyhow::Error,
        hosts: Vec<String>,
        answer: Answer,
    },
}

/// Install until an attempt works: after one the gate denied new hosts in, `on_denied` decides
/// whether they join `allowed` (and `allow` keeps them) for another. Each round needs a host
/// not yet allowed, so it ends.
fn rounds(
    allowed: &mut Vec<String>,
    mut attempt: impl FnMut(&[String]) -> std::result::Result<(), Attempt>,
    on_denied: &mut dyn FnMut(&[String]) -> Answer,
    mut allow: impl FnMut(&[String]) -> Result<()>,
) -> std::result::Result<(), Short> {
    loop {
        let Err(Attempt { error, denied }) = attempt(allowed) else {
            return Ok(());
        };
        let denied: Vec<String> = denied
            .into_iter()
            .filter(|h| !allowed.contains(h))
            .collect();
        if denied.is_empty() {
            return Err(Short::Failed(error));
        }
        match on_denied(&denied) {
            Answer::Allow => {
                allow(&denied).map_err(Short::Failed)?;
                allowed.extend(denied);
            }
            answer => {
                return Err(Short::Denied {
                    error,
                    hosts: denied,
                    answer,
                });
            }
        }
    }
}

/// Bring the env's packages and toolchains (those `scope` covers) up to date with its config
/// and its project; `home` is the dev user's. `on_denied` answers for hosts the gate denies the
/// install.
pub fn ensure(
    ctx: &Ctx,
    env: &str,
    cfg: &EnvConfig,
    home: &str,
    scope: Scope,
    on_denied: &mut dyn FnMut(&[String]) -> Answer,
) -> Result<()> {
    ensure_with(ctx, env, cfg, home, scope, on_denied, Ahead::default()).map(drop)
}

/// [`ensure`], with what a batch read `ahead` of it ([`reads`]); whether it installed anything.
pub fn ensure_with(
    ctx: &Ctx,
    env: &str,
    cfg: &EnvConfig,
    home: &str,
    scope: Scope,
    on_denied: &mut dyn FnMut(&[String]) -> Answer,
    ahead: Ahead,
) -> Result<bool> {
    let d = &cfg.install;
    check(d, RuleOrigin::Host)?;
    let e = Env::new(ctx, env, home);
    *e.ahead.borrow_mut() = ahead;
    let mutes = events::Mutes::new(&cfg.mute);
    let tools = tools_for(ctx, cfg);
    let checking = crate::progress::waiting("checking the env's toolchains");
    let found = e.probe()?;
    let missing = if found.mise {
        let conf = mise_conf(&tools)?;
        if found.conf.as_deref() != Some(conf.as_str()) {
            e.write_mise_conf(&conf)?;
        }
        // `job_for` decides; reading what is missing costs a call into the env.
        if scope.tools() {
            e.missing_tools(&tools.keys().cloned().collect::<Vec<_>>())?
        } else {
            Vec::new()
        }
    } else {
        if scope.tools() && !tools.is_empty() {
            crate::progress::note(
                "the env's image has no mise, so [install.tools] are not installed",
            );
        }
        Vec::new()
    };
    drop(checking);
    let marker = found.marker;
    let want = digest(d);
    let Some(mut job) = job_for(scope, d, marker.as_deref(), missing) else {
        if scope.packages() && d.packages.is_empty() && d.run.is_empty() && marker.is_some() {
            ctx.rt
                .run(exec(&e.dev).user("0").argv(["rm", "-f", MARKER]))?;
        }
        return Ok(false);
    };
    let due = job.system || job.run;
    let parts = job.parts();

    let granted = install_grants(&found.os, &job, &cfg.presets);
    let mut allowed = d.hosts.clone();
    let attempt = |hosts: &[String]| {
        let rules = install_rules(&granted, hosts);
        let access: Vec<&str> = granted
            .iter()
            .chain(hosts.iter())
            .map(String::as_str)
            .collect();
        let what = format!(
            "installing in `{env}`: {}{}",
            job.describe(),
            if access.is_empty() {
                String::new()
            } else {
                format!(" (temporary access: {})", access.join(", "))
            }
        );
        e.log.note(&what);
        let since = Utc::now();
        let res = crate::progress::step(&what, || {
            sync::with_grants(
                ctx,
                env,
                &rules,
                INSTALL_FOR,
                "installing deps (auto-revoked)",
                || run_job(&e, d, &mut job),
            )
        });
        let Err(error) = res.and_then(|r| r) else {
            return Ok(());
        };
        let denied: Vec<String> = denied_since(ctx, env, since, &mutes)
            .into_iter()
            .filter(|h| !hosts.contains(h))
            .collect();
        if !denied.is_empty() {
            let note = format!(
                "the install was denied: {}",
                crate::text::display(&denied.join(", "))
            );
            out_text!("{note}");
            e.log.note(&note);
        }
        Err(Attempt { error, denied })
    };
    let ended_at = rounds(&mut allowed, attempt, on_denied, |hosts| {
        EnvFile::load(&ctx.paths, env)?.add_install_hosts(hosts)
    });
    if let Err(short) = ended_at {
        let (worked, failed) = ended(&parts, &job.parts());
        let (error, denied, answer) = match short {
            Short::Failed(e) => (e, Vec::new(), None),
            Short::Denied {
                error,
                hosts,
                answer,
            } => (error, hosts, Some(answer)),
        };
        let why = crate::text::display(&format!("{error:#}"));
        installs::record(
            &ctx.paths,
            env,
            &worked,
            failed.map(|p| (p, why.as_str(), denied.as_slice())),
        );
        return Err(match answer {
            None => error,
            Some(Answer::Later) => Unanswered {
                hosts: denied,
                error: why,
            }
            .into(),
            Some(_) => anyhow!(
                "{why}; the gate denied {} (`[install] hosts` allows hosts for installs)",
                crate::text::display(&denied.join(", "))
            ),
        });
    }
    installs::record(&ctx.paths, env, &parts, None);
    if due {
        ctx.rt.run(
            exec(&e.dev)
                .user("0")
                .sh_with(r#"mkdir -p "${1%/*}" && echo "$2" >"$1""#, [MARKER, &want]),
        )?;
    }
    println!("installed");
    e.log.note("installed");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn up_reads_ahead_the_steps_ensure_reads_in_its_scope() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(
            crate::paths::Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            },
            Default::default(),
            crate::runtime::recording(dir.path(), ""),
        );
        let e = Env::new(&ctx, "web", "/home/dev");
        let (probe, mise) = (probe_step(), mise_step());
        let (files, missing) = (files_step(), e.missing_step("/workspace"));
        let none = EnvConfig::default();
        let reads = |cfg, scope| reads(&ctx, "web", cfg, "/home/dev", scope);
        assert_eq!(reads(&none, Scope::Packages), [probe.clone(), mise.clone()]);
        assert_eq!(
            reads(&none, Scope::All),
            [probe.clone(), mise.clone(), files.clone(), missing.clone()]
        );
        // Default tools: what mise holds too.
        let node: EnvConfig = toml::from_str("[install.tools]\nnode = \"22\"\n").unwrap();
        assert_eq!(
            reads(&node, Scope::Tools),
            [probe, mise, files, missing, e.installed_step()]
        );
    }

    #[test]
    fn an_install_runs_only_the_parts_its_scope_covers() {
        let d = Install {
            packages: vec!["libgbm1".into()],
            run: vec!["make setup".into()],
            ..Default::default()
        };
        let missing = || vec![("/workspace".to_string(), vec!["emsdk".to_string()])];
        let parts = |scope, marker: Option<&str>| {
            job_for(scope, &d, marker, missing()).map_or_else(Vec::new, |j| j.parts())
        };
        let all = [Part::Packages, Part::Tools, Part::Commands];
        assert_eq!(parts(Scope::All, None), all);
        // An approved package: a toolchain that can't install holds it back no more.
        assert_eq!(
            parts(Scope::Packages, None),
            [Part::Packages, Part::Commands]
        );
        // An approved tool: stale packages neither run nor loses its marker.
        assert_eq!(parts(Scope::Tools, None), [Part::Tools]);
        let current = digest(&d);
        assert_eq!(parts(Scope::All, Some(&current)), [Part::Tools]);
        assert!(job_for(Scope::Packages, &d, Some(&current), missing()).is_none());
        assert!(job_for(Scope::Tools, &d, None, Vec::new()).is_none());
        let only_run = Install {
            run: vec!["make setup".into()],
            ..Default::default()
        };
        assert_eq!(
            job_for(Scope::Packages, &only_run, None, Vec::new()).map(|j| j.parts()),
            Some(vec![Part::Commands])
        );
    }

    #[test]
    fn a_failed_install_is_recorded_at_the_part_it_stopped() {
        let all = [Part::Packages, Part::Tools, Part::Commands];
        assert_eq!(
            ended(&all, &[Part::Tools, Part::Commands]),
            (vec![Part::Packages], Some(Part::Tools))
        );
        assert_eq!(ended(&all, &all), (vec![], Some(Part::Packages)));
        assert_eq!(
            ended(&all, &[Part::Commands]),
            (vec![Part::Packages, Part::Tools], Some(Part::Commands))
        );
        assert_eq!(
            ended(&[Part::Tools], &[Part::Tools]),
            (vec![], Some(Part::Tools))
        );
    }

    #[test]
    fn merge_appends_without_duplicates() {
        let g = Install {
            packages: vec!["git".into()],
            hosts: vec!["a.example".into()],
            ..Default::default()
        };
        let e = Install {
            packages: vec!["git".into(), "jq".into()],
            hosts: vec!["a.example".into(), "b.example".into()],
            ..Default::default()
        };
        let m = merged(&g, &e);
        assert_eq!(m.packages, ["git", "jq"]);
        assert_eq!(m.hosts, ["a.example", "b.example"]);
    }

    #[test]
    fn rejects_bad_input() {
        let pkg = |p: &str| Install {
            packages: vec![p.into()],
            ..Default::default()
        };
        assert!(check(&pkg("-oAPT::x"), RuleOrigin::Host).is_err());
        assert!(check(&pkg("postgresql-client"), RuleOrigin::Host).is_ok());
        // A umpio.toml names packages from the image's sources, never a file in the env.
        assert!(check(&pkg("/workspace/x.deb"), RuleOrigin::Sandbox).is_err());
        assert!(check(&pkg("tool.rpm"), RuleOrigin::Sandbox).is_err());
        assert!(check(&pkg("jq"), RuleOrigin::Sandbox).is_ok());
        let hosts = |h: &str| Install {
            hosts: vec![h.into()],
            ..Default::default()
        };
        assert!(check(&hosts("*.com"), RuleOrigin::Host).is_err());
        // A repository's umpio.toml gets the sandbox's checks: no `*`.
        assert!(check(&hosts("*"), RuleOrigin::Sandbox).is_err());
        assert!(check(&hosts("pypi.org"), RuleOrigin::Sandbox).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_frames_files_exactly() {
        let d = tempfile::tempdir().unwrap();
        let conf = d.path().join("umpio.toml");
        std::fs::write(&conf, "[settings]\n\n").unwrap();
        let out = std::process::Command::new("sh")
            .args(["-c", PROBE])
            .arg(&conf)
            .arg(d.path().join("absent"))
            .output()
            .unwrap();
        let p = Probe::parse(&out.stdout);
        assert_eq!(p.conf.as_deref(), Some("[settings]\n\n"));
        assert_eq!(p.marker, None);
    }

    #[test]
    fn mise_root_doesnt_find_is_looked_for_as_the_user() {
        let mut p = Probe::parse(b"-\n-\n-\n6\ndebian");
        assert!(!p.mise);
        p.find_mise(|| true);
        assert!(p.mise);
        let mut p = Probe::parse(b"19\n/usr/local/bin/mise-\n-\n-\n");
        p.find_mise(|| unreachable!("root found it"));
        assert!(p.mise);
    }

    #[test]
    fn an_install_offers_only_plain_denied_hosts() {
        use shared::events::{Event, EventKind, Verdict};
        let ev = |host: &str, verdict: Verdict, reason: &str| Event {
            kind: Some(EventKind::Http),
            verdict: Some(verdict),
            host: Some(host.into()),
            port: Some(443),
            method: Some("GET".into()),
            reason: Some(reason.into()),
            ..Default::default()
        };
        let events = vec![
            ev("dl.example", Verdict::Deny, "no_rule"),
            ev("noise.example", Verdict::Deny, "no_rule"),
            ev("actions.example", Verdict::Deny, "explicit"),
            ev("pypi.org", Verdict::Allow, "rule"),
            ev("bad host", Verdict::Deny, "no_rule"),
        ];
        let mutes = events::Mutes::new(&[shared::policy::Mute {
            host: "noise.example".into(),
            ..Default::default()
        }]);
        assert_eq!(candidates(events, &mutes), ["dl.example"]);
    }

    #[test]
    fn an_install_opens_the_systems_mirrors_only_for_system_packages() {
        let debian: BTreeSet<String> = presets::get("debian")
            .unwrap()
            .rules
            .into_iter()
            .map(|r| r.host)
            .collect();
        let tools_only = Job {
            system: false,
            tools: vec![("/workspace".into(), vec!["node".into()])],
            run: false,
        };
        let opened = install_rules(&install_grants("debian", &tools_only, &[]), &[]);
        assert!(!opened.is_empty());
        assert!(opened.iter().all(|r| !debian.contains(&r.host)));

        let system = Job {
            system: true,
            tools: Vec::new(),
            run: false,
        };
        let grants = install_grants("debian", &system, &[]);
        assert_eq!(grants, ["debian"]);
        let opened: BTreeSet<String> = install_rules(&grants, &[])
            .into_iter()
            .map(|r| r.host)
            .collect();
        assert_eq!(opened, debian);
        assert!(install_grants("debian", &system, &["debian".into()]).is_empty());
    }

    #[test]
    fn a_deps_host_opens_for_reads_only() {
        let rules = install_rules(&[], &["dl.example".into()]);
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r.host, "dl.example");
        assert_eq!(
            r.access,
            shared::policy::Access::Level(shared::policy::AccessLevel::Read)
        );
        assert!(r.paths.is_empty() && r.port.is_none());
        assert!(!r.ws && !r.allow_private);
        assert_eq!(r.mode, shared::policy::Mode::Inspect);
    }

    #[test]
    fn installs_hold_their_access_30_minutes_and_agents_and_editor_tools_15() {
        assert_eq!(INSTALL_FOR, TimeDelta::minutes(30));
        assert_eq!(crate::agents::INSTALL_FOR, TimeDelta::minutes(15));
        assert_eq!(crate::connect::TOOL_INSTALL_FOR, TimeDelta::minutes(15));
    }

    #[test]
    fn installs_open_github_release_files_an_env_without_them_leaves_shut() {
        let without: Vec<String> = ["debian", "github", "toolchains"]
            .map(String::from)
            .to_vec();
        assert_eq!(install_presets(["python"], &without), ["github-releases"]);
        assert_eq!(install_presets(["go"], &without), ["go", "github-releases"]);
        let defaults: Vec<String> = crate::init::DEFAULT_PRESETS
            .iter()
            .map(|p| p.to_string())
            .collect();
        assert!(install_presets(["python"], &defaults).is_empty());
    }

    #[test]
    fn mise_conf_has_settings_and_tools() {
        let tools = BTreeMap::from([
            ("node".to_string(), toml::Value::String("lts".into())),
            ("npm:pnpm".to_string(), toml::Value::String("latest".into())),
        ]);
        let v: toml::Value = toml::from_str(&mise_conf(&tools).unwrap()).unwrap();
        assert_eq!(v["tools"]["npm:pnpm"].as_str(), Some("latest"));
        assert_eq!(
            v["settings"]["trusted_config_paths"][0].as_str(),
            Some("/workspace")
        );
    }

    fn denied(hosts: &[&str]) -> std::result::Result<(), Attempt> {
        Err(Attempt {
            error: anyhow!("mise install in /workspace failed"),
            denied: hosts.iter().map(|h| h.to_string()).collect(),
        })
    }

    #[test]
    fn an_install_asks_about_each_new_host_it_is_denied_until_it_works() {
        let mut allowed = vec!["a.example".to_string()];
        let mut asked: Vec<Vec<String>> = Vec::new();
        let mut saved: Vec<String> = Vec::new();
        // Each try gets further: denied b, then b again and c, then it works.
        let attempt = |hosts: &[String]| match hosts.len() {
            1 => denied(&["b.example"]),
            2 => denied(&["b.example", "c.example"]),
            _ => Ok(()),
        };
        let ended = rounds(
            &mut allowed,
            attempt,
            &mut |h: &[String]| {
                asked.push(h.to_vec());
                Answer::Allow
            },
            |h| {
                saved.extend(h.iter().cloned());
                Ok(())
            },
        );
        assert!(ended.is_ok());
        assert_eq!(asked, [vec!["b.example"], vec!["c.example"]]);
        assert_eq!(saved, ["b.example", "c.example"]);
        assert_eq!(allowed, ["a.example", "b.example", "c.example"]);
    }

    #[test]
    fn a_no_or_a_later_ends_the_install_with_the_hosts_it_was_denied() {
        for answer in [Answer::Stop, Answer::Later] {
            let mut allowed = Vec::new();
            let ended = rounds(
                &mut allowed,
                |_| denied(&["b.example"]),
                &mut |_: &[String]| answer,
                |_| panic!("nothing is allowed"),
            );
            let Err(Short::Denied {
                hosts, answer: a, ..
            }) = ended
            else {
                panic!("{answer:?} didn't end it denied");
            };
            assert_eq!(
                (hosts.as_slice(), a),
                (&["b.example".to_string()][..], answer)
            );
            assert!(allowed.is_empty());
        }
    }

    #[test]
    fn a_failure_with_no_new_host_ends_without_a_question() {
        let mut allowed = vec!["a.example".to_string()];
        let ended = rounds(
            &mut allowed,
            |_| denied(&["a.example"]),
            &mut |_: &[String]| -> Answer { panic!("nothing to ask") },
            |_| Ok(()),
        );
        assert!(matches!(ended, Err(Short::Failed(_))));
    }

    #[test]
    fn what_the_env_holds_is_read_from_its_frames() {
        let frame = |s: &str| format!("{}\n{s}", s.len());
        let out = [
            frame(r#"{"node":[{"version":"24.1.0","installed":true}]}"#),
            // A folder mise couldn't list.
            frame(""),
            frame(r#"{"rust":[{"version":"1.91.0"}]}"#),
            frame("installed"),
            frame("missing"),
            frame("unknown"),
        ]
        .concat();
        let held = Held::parse(out.as_bytes(), 2, 3);
        assert!(held.current[0].contains_key("node"));
        assert!(held.current[1].is_empty());
        assert!(held.installed.contains_key("rust"));
        assert_eq!(
            held.packages,
            [Have::Installed, Have::Missing, Have::Unknown]
        );
    }
}

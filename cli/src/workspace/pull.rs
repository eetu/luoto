//! What a pull would write, and where: plans, targets, and the pulls the UI and CLI run.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::COPY_SKIP;
use super::resolve::canonical;
use super::risky::{check_pull_dest, safe_rel};
use super::scan::{Got, Keep, TarError, build_plan, read_file, read_tar, rooted, tar_args};
use super::write::{Take, apply_pull};
use crate::base::{self, Base, Host, Print};
use crate::config::Workspace;
use crate::env::{Ctx, UID};
use crate::names;
use crate::paths::Paths;
use crate::runtime::exec;

/// Cap on a pull (it is buffered so it can be reviewed before anything is written).
const MAX_PULL_BYTES: u64 = 2 << 30;

#[derive(Debug, Clone, Serialize)]
pub struct PlanEntry {
    pub path: String,
    /// `new`, `changed`, or `conflict`: changed in the env and in the folder since the env's
    /// copy (or a file the folder has and the copy never did).
    pub change: String,
    pub size: u64,
    pub executable: bool,
    pub risky: Option<String>,
}

impl PlanEntry {
    pub fn conflict(&self) -> bool {
        self.change == "conflict"
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PullPlan {
    pub dir: String,
    /// The repo it pulls, or `None` for the workspace.
    pub repo: Option<String>,
    pub entries: Vec<PlanEntry>,
    pub unchanged: usize,
    /// Files the env left as it got them while the folder's changed: they stay as they are.
    pub yours: usize,
    /// Files the env deleted and the folder has: kept, a pull deletes nothing.
    pub deleted: Vec<String>,
    /// Entries refused outright (unsafe paths, links leaving the folder, special files).
    pub refused: Vec<(String, String)>,
    /// What tar said when reading the env's files failed: some may be missing from the plan.
    pub unread: Option<String>,
    /// Whether the env's copy has a base (`base.rs`): without one, every difference is listed
    /// as the env's change.
    pub based: bool,
    /// The folder's git HEAD when the env's copy was made or last pulled, and now, when it
    /// moved (short).
    pub head_moved: Option<(String, String)>,
    /// Hash over what would be written; applying re-checks it so a sandbox can't swap files
    /// between your review and the write.
    pub digest: String,
    #[serde(skip)]
    pub(crate) data: BTreeMap<String, Content>,
    /// The fingerprint of each of the env's files that is in `entries` or equals the folder's.
    #[serde(skip)]
    pub(crate) prints: BTreeMap<String, Print>,
    /// The paths whose file equals the folder's.
    #[serde(skip)]
    pub(super) same: Vec<String>,
    /// Base paths neither the env nor the folder has any more.
    #[serde(skip)]
    pub(super) gone: Vec<String>,
    /// What the folder held at each entry's path when the plan was made.
    #[serde(skip)]
    pub(super) stamps: BTreeMap<String, Stamp>,
    #[serde(skip)]
    pub(super) hosts: BTreeMap<String, Host>,
    /// Every file and link the env has, and its folders: for what is judged by a folder's
    /// layout.
    #[serde(skip)]
    pub(crate) present: BTreeSet<String>,
    #[serde(skip)]
    pub(crate) folders: BTreeSet<String>,
}

/// What stands at a path of the folder, as cheaply as it can be asked again just before the
/// path is replaced: an editor's save in between shows as another size or time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stamp {
    Absent,
    Is {
        len: u64,
        modified: Option<std::time::SystemTime>,
        link: bool,
    },
}

impl Stamp {
    pub(crate) fn of(path: &Path) -> Stamp {
        match std::fs::symlink_metadata(path) {
            Ok(m) => Stamp::Is {
                len: m.len(),
                modified: m.modified().ok(),
                link: m.file_type().is_symlink(),
            },
            Err(_) => Stamp::Absent,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Content {
    File { bytes: Vec<u8>, executable: bool },
    Link(PathBuf),
}

/// A folder of the env that `pull` writes back to the host.
#[derive(Debug, Clone, PartialEq)]
pub struct PullTarget {
    /// The repo (`/workspace/<name>`), or `None` for the whole workspace.
    pub repo: Option<String>,
    pub dest: PathBuf,
    /// Repos left out of the workspace's pull: each is a target of its own, if any.
    pub skip: Vec<String>,
    /// `dest` is the folder the env's copy was made from, so its base applies; not with
    /// `--to`, or for a cloned repo.
    pub home: bool,
}

/// Where `pull` writes: the workspace to the env's folder, less its repos, and each repo
/// copied in from a host folder back to that folder; a cloned repo's work leaves by git push.
/// With `to`, all of it goes there instead, each repo at `<to>/<name>`. With `repo`, only that
/// one, to its host folder or else the same name in the env's folder (or `to`). `present` are
/// the repos in the workspace: a folder repo not copied in yet has nothing to pull, and one
/// whose host folder is gone is left out with a warning. A mounted workspace, and the repos
/// in it, are the folder itself: nothing to pull.
pub fn pull_targets(
    ws: &Workspace,
    to: Option<PathBuf>,
    repo: Option<&str>,
    present: &BTreeSet<String>,
) -> Result<Vec<PullTarget>> {
    if ws.mount {
        return Ok(Vec::new());
    }
    // Every folder a pull writes: a config from elsewhere (`umpio import`) names them too.
    let checked = |d: PathBuf| -> Result<PathBuf> {
        check_pull_dest(&d)?;
        Ok(d)
    };
    let to = to.map(checked).transpose()?;
    let root = || -> Result<PathBuf> {
        checked(canonical(ws.dir.as_deref().context(
            "the env has no folder to pull into (`umpio pull --to <dir>` picks one)",
        )?)?)
    };
    if let Some(name) = repo {
        let r = ws.repos.get(name).with_context(|| {
            format!(
                "the env has no repo `{}` (`umpio repo list`)",
                crate::text::display(name)
            )
        })?;
        let home = to.is_none() && r.dir.is_some();
        let dest = match (to, &r.dir) {
            (Some(t), _) => t,
            (None, Some(d)) => checked(canonical(d)?)?,
            (None, None) => {
                let d = root()?.join(name);
                std::fs::create_dir_all(&d)?;
                d
            }
        };
        return Ok(vec![PullTarget {
            repo: Some(name.to_string()),
            dest,
            skip: Vec::new(),
            home,
        }]);
    }
    // A workspace of repos has nothing of its own to bring back: /workspace only holds them.
    let mut out = Vec::new();
    if ws.dir.is_some() || ws.url.is_some() {
        out.push(PullTarget {
            repo: None,
            dest: match &to {
                Some(t) => t.clone(),
                None => root()?,
            },
            skip: ws
                .repos
                .keys()
                .filter(|n| present.contains(*n))
                .cloned()
                .collect(),
            home: to.is_none() && ws.dir.is_some(),
        });
    }
    let own = ws
        .repos
        .iter()
        .filter_map(|(n, r)| Some((n, r.dir.as_ref()?)))
        .filter(|(n, _)| present.contains(*n));
    for (name, dir) in own {
        let dest = match &to {
            Some(t) => {
                let d = t.join(name);
                std::fs::create_dir_all(&d)?;
                d
            }
            None => match canonical(dir) {
                Ok(d) => checked(d)?,
                Err(e) => {
                    crate::progress::warn(&format!("repo {name} left out: {e:#}"));
                    continue;
                }
            },
        };
        out.push(PullTarget {
            repo: Some(name.clone()),
            dest,
            skip: Vec::new(),
            home: to.is_none(),
        });
    }
    Ok(out)
}

pub fn plan_pull(ctx: &Ctx, env: &str, target: &PullTarget, include_git: bool) -> Result<PullPlan> {
    let src = match &target.repo {
        Some(name) => format!("/workspace/{name}"),
        None => "/workspace".to_string(),
    };
    let args = exec(&names::dev(env))
        .user(UID)
        .argv(tar_args(&src, &target.skip, include_git));
    let child = ctx
        .rt
        .command()
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start tar in the env")?;
    let read = read_tar(child, MAX_PULL_BYTES, None).map_err(|e| match e {
        TarError::TooLarge => {
            anyhow::anyhow!(
                "{src} is larger than 2 GiB; pull a narrower set or push to a git remote"
            )
        }
        e => anyhow::anyhow!("reading {src} in the env failed: {e}"),
    })?;
    let base = target.base(&ctx.paths, env);
    let mut plan = build_plan(&read, &target.dest, &target.skip, base.as_ref())
        .with_context(|| format!("reading {src} in the env"))?;
    plan.repo = target.repo.clone();
    Ok(plan)
}

impl PullTarget {
    /// The base of the env's copy of this folder, when `dest` is that folder and one is kept.
    pub fn base(&self, paths: &Paths, env: &str) -> Option<Base> {
        self.home
            .then(|| Base::load(paths, env, self.repo.as_deref()))
            .flatten()
    }
}

impl PullPlan {
    /// Take from `src` (a tar of the env's files at `wanted`) the bytes of this plan's
    /// entries there: only a file that is still the one the plan judged. The paths that
    /// didn't come so, and why.
    pub(crate) fn fill(
        &mut self,
        src: impl Read,
        wanted: &BTreeSet<String>,
    ) -> Vec<(String, String)> {
        let sizes: BTreeMap<&str, u64> = self
            .entries
            .iter()
            .filter(|e| wanted.contains(&e.path))
            .map(|e| (e.path.as_str(), e.size))
            .collect();
        let mut archive = tar::Archive::new(src);
        for e in archive.entries().into_iter().flatten() {
            let Ok(mut e) = e else { break };
            let Some(rel) = e.path().ok().and_then(|p| safe_rel(&p)) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            let judged = self.prints.get(&rel_s).zip(sizes.get(rel_s.as_str()));
            let Some((print, size)) = judged else {
                continue;
            };
            if !e.header().entry_type().is_file() || e.size() != *size {
                continue;
            }
            if let Some(Got::File {
                print: now,
                executable,
                bytes: Some(bytes),
                ..
            }) = read_file(&mut e, Keep::Bytes)
                && now == *print
            {
                self.data.insert(rel_s, Content::File { bytes, executable });
            }
        }
        wanted
            .iter()
            .filter(|rel| !self.data.contains_key(*rel))
            .map(|rel| {
                (
                    rel.clone(),
                    "it couldn't be read from the env again".to_string(),
                )
            })
            .collect()
    }

    /// Whether a pull that wrote `written` of this plan's entries left the folder with every
    /// file the env has. A copy with no base gets one only then: nothing about where it
    /// started is left to guess.
    pub fn whole(&self, written: usize) -> bool {
        self.unread.is_none() && written == self.entries.len()
    }

    /// The file or link the folder held at entry `rel` when the plan was made; None for
    /// nothing, or something else.
    pub(crate) fn was(&self, rel: &str) -> Option<Print> {
        match self.hosts.get(rel) {
            Some(Host::Is(p)) => Some(p.clone()),
            _ => None,
        }
    }

    /// The base once `written` (paths of this plan) are in the folder: what `old` held, with
    /// every file now known to be the same on both sides.
    pub fn rebased(&self, old: Option<&Base>, written: &[String]) -> Base {
        let mut files = old.map(|b| b.files.clone()).unwrap_or_default();
        for rel in self.same.iter().chain(written) {
            if rel.split('/').any(|c| c == ".git") {
                continue;
            }
            if let Some(p) = self.prints.get(rel) {
                files.insert(rel.clone(), p.clone());
            }
        }
        for rel in &self.gone {
            files.remove(rel);
        }
        Base {
            files,
            head: base::head_of(Path::new(&self.dir)),
        }
    }
}

/// What a plan writes, what it holds back (risky, or changed in the folder too) and what it
/// refuses, for a terminal: what it comes to and each heading in bold, what happens to a file
/// dim before its path.
pub fn describe(
    plan: &PullPlan,
    w: &mut impl Write,
    style: crate::style::Style,
) -> std::io::Result<()> {
    // By path: the order of a running env's archive is the sandbox's, which would pick what
    // the shortened lists leave out.
    let mut entries: Vec<&PlanEntry> = plan.entries.iter().collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let conflicts: Vec<&PlanEntry> = entries.iter().copied().filter(|e| e.conflict()).collect();
    let risky: Vec<&PlanEntry> = entries
        .iter()
        .copied()
        .filter(|e| e.risky.is_some() && !e.conflict())
        .collect();
    let plain: Vec<&PlanEntry> = entries
        .iter()
        .copied()
        .filter(|e| e.risky.is_none() && !e.conflict())
        .collect();
    let total = format!(
        "{} new or changed file(s), {} unchanged{} → {}",
        plan.entries.len(),
        plan.unchanged,
        match plan.yours {
            0 => String::new(),
            n => format!(", {n} changed only here"),
        },
        crate::ssh::tilde(Path::new(&plan.dir))
    );
    writeln!(w, "{}", style.head(&total))?;
    let change = |c: &str| style.dim(&format!("  {c:<8}"));
    for e in plain.iter().take(30) {
        writeln!(w, "{} {}", change(&e.change), crate::text::display(&e.path))?;
    }
    if plain.len() > 30 {
        writeln!(w, "  … and {} more", plain.len() - 30)?;
    }
    if !risky.is_empty() {
        writeln!(
            w,
            "{}",
            style.head("risky (skipped unless --include-risky):")
        )?;
        for e in &risky {
            writeln!(
                w,
                "{} {} — {}",
                change(&e.change),
                crate::text::display(&e.path),
                e.risky.as_deref().unwrap_or("")
            )?;
        }
    }
    if !conflicts.is_empty() {
        writeln!(
            w,
            "{}",
            style.head("changed here and in the env (yours kept unless --overwrite):")
        )?;
        for e in conflicts.iter().take(30) {
            let why = e.risky.as_deref().map(|r| format!(" — risky: {r}"));
            writeln!(
                w,
                "{} {}{}",
                change(&e.change),
                crate::text::display(&e.path),
                why.unwrap_or_default()
            )?;
        }
        if conflicts.len() > 30 {
            writeln!(w, "  … and {} more", conflicts.len() - 30)?;
        }
    }
    if !plan.deleted.is_empty() {
        writeln!(w, "{}", style.head("deleted in the env, kept here:"))?;
        for p in plan.deleted.iter().take(30) {
            writeln!(w, "{} {}", change("deleted"), crate::text::display(p))?;
        }
        if plan.deleted.len() > 30 {
            writeln!(w, "  … and {} more", plan.deleted.len() - 30)?;
        }
    }
    for (p, why) in &plan.refused {
        writeln!(
            w,
            "{}  {} — {}",
            style.head("refused"),
            crate::text::display(p),
            crate::text::display(why)
        )?;
    }
    if let Some((then, now)) = &plan.head_moved {
        writeln!(
            w,
            "your folder's HEAD moved since the env's copy ({then} → {now}): what you changed \
             since stays yours"
        )?;
    }
    if let Some(why) = &plan.unread {
        writeln!(
            w,
            "{}",
            style.head("not all of the env's files could be read; what is listed is what came:")
        )?;
        for l in why.lines().take(5) {
            writeln!(w, "  {l}")?;
        }
    }
    Ok(())
}

/// The most never-copied names listed for one folder.
const MAX_NEVER_COPIED: usize = 1000;
/// How long, and how much, the env's `find` for them may take: the sandbox wrote the tree.
const NEVER_COPIED_LIMIT: Duration = Duration::from_secs(30);
const NEVER_COPIED_CAP: usize = 256 << 10;

/// The `find` that prints each entry under `.` named as `COPY_SKIP` names one, at any
/// depth and whatever it is (tar's `--exclude` leaves out files of those names too), without
/// looking inside one, in `.git` or in the top-level folders `skip`.
pub(crate) fn never_copied_find(skip: &[String]) -> Vec<String> {
    let mut a: Vec<String> = ["find", ".", "(", "-name", ".git"].map(String::from).into();
    for name in skip {
        a.extend(["-o".into(), "-path".into(), format!("./{name}")]);
    }
    a.extend([")", "-prune", "-o", "("].map(String::from));
    for (i, name) in COPY_SKIP.iter().enumerate() {
        if i > 0 {
            a.push("-o".into());
        }
        a.extend(["-name".into(), (*name).into()]);
    }
    a.extend([")", "-prune", "-print"].map(String::from));
    a
}

/// The paths [`never_copied_find`] printed, as relative paths: only plain ones that end in a
/// `COPY_SKIP` name (the sandbox wrote the names, so a line may be anything).
pub(crate) fn never_copied_lines(out: &str) -> Vec<String> {
    // The env's paths are Linux paths: a backslash is part of a name there, never one plain
    // name here, and what is shown is written with `/` on every host.
    out.lines()
        .filter(|l| !l.contains('\\'))
        .filter_map(|l| safe_rel(Path::new(l)))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| COPY_SKIP.contains(&n))
        })
        .map(|p| {
            p.iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
        .take(MAX_NEVER_COPIED)
        .collect()
}

/// What the running env holds under `target` that no copy or pull ever takes (`COPY_SKIP`).
pub fn never_copied(ctx: &Ctx, env: &str, target: &PullTarget) -> Result<Vec<String>> {
    let src = match &target.repo {
        Some(name) => format!("/workspace/{name}"),
        None => "/workspace".to_string(),
    };
    let argv = rooted(&src, never_copied_find(&target.skip));
    let out = ctx.rt.run_limited(
        exec(&names::dev(env)).user(UID).argv(argv),
        NEVER_COPIED_LIMIT,
        NEVER_COPIED_CAP,
    )?;
    Ok(never_copied_lines(&out))
}

/// Which of `rels` the git repository whose root is `dest` ignores, as a file or as a folder
/// (a rule such as `target/` names only folders, and the folder may not exist here): none
/// when `dest` is no repository's root (a folder inside a bigger work tree is not judged by
/// that tree's rules, as in [`collect`]) or git can't say.
pub fn host_ignored(dest: &Path, rels: &[String]) -> BTreeSet<String> {
    if rels.is_empty() || !dest.join(".git").exists() {
        return BTreeSet::new();
    }
    let child = std::process::Command::new("git")
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(dest)
        .args(["check-ignore", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return BTreeSet::new();
    };
    let input: Vec<u8> = rels
        .iter()
        .flat_map(|r| [r.clone(), format!("{r}/")])
        .flat_map(|r| r.into_bytes().into_iter().chain(std::iter::once(0)))
        .collect();
    let stdin = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(&input);
        }
    });
    let out = child.wait_with_output();
    let _ = writer.join();
    let Ok(out) = out else {
        return BTreeSet::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .map(|p| p.strip_suffix('/').unwrap_or(p))
        .filter(|p| rels.iter().any(|r| r == p))
        .map(str::to_string)
        .collect()
}

/// What an env holds for one of its folders that the folder doesn't have. What the folder's
/// repository ignores is no part of it: by the folder's own rules that is build output, which
/// no copy takes in and no unattended pull brings back.
#[derive(Debug, Default, PartialEq)]
pub struct Unpulled {
    pub dir: String,
    /// Files new or changed in the env, the risky ones among them.
    pub changed: usize,
    pub refused: usize,
    /// Not all of the env's files could be read.
    pub unread: bool,
    /// What no pull takes (`COPY_SKIP`).
    pub never_copied: Vec<String>,
    /// New or changed files the folder's repository ignores: not counted above.
    pub ignored: usize,
}

impl Unpulled {
    /// From a pull of `target` planned and not written, and what no pull takes (`found`).
    pub fn of(plan: &PullPlan, target: &PullTarget, found: Vec<String>) -> Unpulled {
        let mut asked: Vec<String> = plan.entries.iter().map(|e| e.path.clone()).collect();
        asked.extend(found.iter().cloned());
        let ignored = host_ignored(&target.dest, &asked);
        let left = plan
            .entries
            .iter()
            .filter(|e| ignored.contains(&e.path))
            .count();
        Unpulled {
            dir: plan.dir.clone(),
            changed: plan.entries.len() - left,
            refused: plan.refused.len(),
            unread: plan.unread.is_some(),
            never_copied: found.into_iter().filter(|p| !ignored.contains(p)).collect(),
            ignored: left,
        }
    }

    pub fn any(&self) -> bool {
        self.changed + self.refused + self.never_copied.len() > 0 || self.unread
    }
}

impl std::fmt::Display for Unpulled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        match self.changed {
            0 => {}
            1 => parts.push("1 file new or changed".to_string()),
            n => parts.push(format!("{n} files new or changed")),
        }
        if self.refused > 0 {
            parts.push(format!("{} refused", self.refused));
        }
        if self.unread {
            parts.push("not all of it could be read".into());
        }
        if !self.never_copied.is_empty() {
            let named: Vec<String> = self
                .never_copied
                .iter()
                .take(3)
                .map(|p| crate::text::display(p))
                .collect();
            let more = self.never_copied.len().saturating_sub(named.len());
            parts.push(format!(
                "{} never copied ({}{})",
                self.never_copied.len(),
                named.join(", "),
                if more > 0 { ", …" } else { "" }
            ));
        }
        if self.ignored > 0 {
            parts.push(format!(
                "{} your .gitignore ignores not counted",
                self.ignored
            ));
        }
        write!(
            f,
            "{}: {}",
            crate::ssh::tilde(Path::new(&self.dir)),
            parts.join(", ")
        )
    }
}

/// What the running env holds for `target` that its folder doesn't.
pub fn unpulled(ctx: &Ctx, env: &str, target: &PullTarget) -> Result<Unpulled> {
    let plan = plan_pull(ctx, env, target, false)?;
    let found = never_copied(ctx, env, target)?;
    Ok(Unpulled::of(&plan, target, found))
}

/// Every folder a pull writes, and one digest over them that applying checks.
#[derive(serde::Serialize)]
pub struct PullPlans {
    pub plans: Vec<PullPlan>,
    pub digest: String,
}

/// What a pull of every folder would write.
pub fn pull_plans(ctx: &Ctx, name: &str) -> Result<PullPlans> {
    let plans = crate::commands::pull_targets(ctx, name, None, None)?
        .iter()
        .map(|t| plan_pull(ctx, name, t, false))
        .collect::<Result<Vec<_>>>()?;
    let digest = plans_digest(&plans);
    Ok(PullPlans { plans, digest })
}

fn plans_digest(plans: &[PullPlan]) -> String {
    plans
        .iter()
        .map(|p| p.digest.as_str())
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(serde::Serialize)]
pub struct Pulled {
    pub written: usize,
    pub skipped: usize,
    /// Files changed in the folder too, left as they are.
    pub conflicts: usize,
    /// Files that couldn't be written, and why.
    pub failed: Vec<(String, String)>,
}

/// Bring the base of `target`'s folder up to date after `plan` was applied (`written`): from
/// now on a pull knows those files are the same on both sides.
pub fn settle(paths: &Paths, env: &str, target: &PullTarget, plan: &PullPlan, written: &[String]) {
    if !target.home {
        return;
    }
    let old = target.base(paths, env);
    if old.is_none() && !plan.whole(written.len()) {
        return;
    }
    let new = plan.rebased(old.as_ref(), written);
    if old.as_ref() == Some(&new) {
        return;
    }
    if let Err(e) = new.save(paths, env, target.repo.as_deref()) {
        crate::progress::warn(&format!(
            "what was pulled isn't recorded ({e:#}): the next pull lists it again"
        ));
    }
}

/// Pull every folder, if what it would write is still what `digest` reviewed.
pub fn apply_pulls(ctx: &Ctx, name: &str, digest: &str, include_risky: bool) -> Result<Pulled> {
    let _lock = crate::autopull::lock(&ctx.paths, name)?;
    let targets = crate::commands::pull_targets(ctx, name, None, None)?;
    let plans = targets
        .iter()
        .map(|t| plan_pull(ctx, name, t, false))
        .collect::<Result<Vec<_>>>()?;
    if plans_digest(&plans) != digest {
        bail!("the env's files changed since you reviewed them; review again");
    }
    let mut pulled = Pulled {
        written: 0,
        skipped: 0,
        conflicts: 0,
        failed: Vec::new(),
    };
    let take = Take {
        risky: include_risky,
        conflicts: false,
    };
    for (target, plan) in targets.iter().zip(&plans) {
        let done = apply_pull(plan, take);
        settle(&ctx.paths, name, target, plan, &done.written);
        pulled.written += done.written.len();
        pulled.skipped += done.skipped;
        pulled.conflicts += done.conflicts;
        pulled.failed.extend(done.failed);
        if let Some(why) = done.unsynced {
            pulled
                .failed
                .push((plan.dir.clone(), format!("not synced to disk: {why}")));
        }
    }
    crate::autopull::reviewed(&ctx.paths, name);
    Ok(pulled)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::workspace::scan::tar_listed_args;
    use std::collections::{BTreeMap, BTreeSet};
    #[cfg(unix)]
    use std::io::Write;
    use std::path::Path;
    #[cfg(unix)]
    use std::process::Stdio;

    use crate::base::{Base, Print};
    use crate::config::{self, Workspace};

    use crate::paths::Paths;

    use crate::workspace::tests::{
        PLAIN, RISKY, base_of, plan_based, plan_of, tar_of, tarball, temp_files,
    };

    #[test]
    fn a_pull_writes_what_the_env_changed_and_leaves_what_you_changed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let write = |p: &str, text: &str| std::fs::write(d.join(p), text).unwrap();
        // The copy started from these.
        let base = base_of(&[
            ("same.txt", b"s"),
            ("env.txt", b"1"),
            ("yours.txt", b"1"),
            ("both.txt", b"1"),
            ("agree.txt", b"1"),
            ("env-deleted.txt", b"1"),
            ("both-deleted.txt", b"1"),
            ("you-deleted.txt", b"1"),
            ("env-changed-you-deleted.txt", b"1"),
        ]);
        // The folder now.
        write("same.txt", "s");
        write("env.txt", "1");
        write("yours.txt", "mine");
        write("both.txt", "mine");
        write("agree.txt", "2");
        write("env-deleted.txt", "1");
        write("taken.txt", "mine");
        // The env now.
        let raw = tar_of(&[
            ("./same.txt", b"s"),
            ("./env.txt", b"2"),
            ("./yours.txt", b"1"),
            ("./both.txt", b"theirs"),
            ("./agree.txt", b"2"),
            ("./you-deleted.txt", b"1"),
            ("./env-changed-you-deleted.txt", b"2"),
            ("./new.txt", b"n"),
            ("./taken.txt", b"theirs"),
        ]);
        let plan = plan_based(&raw, d, &base);
        let change = |p: &str| {
            plan.entries
                .iter()
                .find(|e| e.path == p)
                .map(|e| e.change.as_str())
        };
        assert_eq!(change("env.txt"), Some("changed"));
        assert_eq!(change("new.txt"), Some("new"));
        // Changed on both sides, or a file of yours the copy never had: yours stays.
        assert_eq!(change("both.txt"), Some("conflict"));
        assert_eq!(change("taken.txt"), Some("conflict"));
        assert_eq!(change("env-changed-you-deleted.txt"), Some("conflict"));
        // What only you changed or deleted is not the env's to bring back.
        assert_eq!(change("yours.txt"), None);
        assert_eq!(change("you-deleted.txt"), None);
        assert_eq!(
            (plan.unchanged, plan.yours),
            (2, 2),
            "same and agree; yours and deleted"
        );
        assert_eq!(plan.deleted, ["env-deleted.txt"]);
        assert!(plan.based);

        let done = apply_pull(&plan, PLAIN);
        assert_eq!(done.written, ["env.txt", "new.txt"]);
        assert_eq!((done.conflicts, done.skipped), (3, 0));
        let read = |p: &str| std::fs::read_to_string(d.join(p)).unwrap();
        assert_eq!(
            (read("env.txt"), read("both.txt")),
            ("2".into(), "mine".into())
        );
        assert_eq!(read("yours.txt"), "mine");
        assert!(d.join("env-deleted.txt").exists(), "a pull deletes nothing");
        assert!(!d.join("you-deleted.txt").exists());

        // The base now knows what is the same on both sides, and nothing more.
        let next = plan.rebased(Some(&base), &done.written);
        let print = |p: &str| next.files.get(p).cloned();
        assert_eq!(print("env.txt"), Some(Print::of_bytes(b"2", false)));
        assert_eq!(print("new.txt"), Some(Print::of_bytes(b"n", false)));
        assert_eq!(print("agree.txt"), Some(Print::of_bytes(b"2", false)));
        assert_eq!(print("both.txt"), Some(Print::of_bytes(b"1", false)));
        assert_eq!(print("taken.txt"), None);
        assert_eq!(print("both-deleted.txt"), None, "gone on both sides");
        assert!(print("env-deleted.txt").is_some());
        let again = plan_based(&raw, d, &next);
        let left: Vec<&str> = again.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            left,
            ["both.txt", "env-changed-you-deleted.txt", "taken.txt"]
        );
        // `--overwrite` takes the env's.
        let all = apply_pull(
            &again,
            Take {
                risky: false,
                conflicts: true,
            },
        );
        assert_eq!(all.written.len(), 3);
        assert_eq!(read("both.txt"), "theirs");

        let mut said = Vec::new();
        describe(&plan, &mut said, crate::style::Style::PLAIN).unwrap();
        let said = String::from_utf8(said).unwrap();
        assert!(said.contains("5 new or changed file(s), 2 unchanged, 2 changed only here"));
        assert!(said.contains("changed here and in the env (yours kept unless --overwrite):"));
        assert!(said.contains("  conflict both.txt"));
        assert!(said.contains("deleted in the env, kept here:\n  deleted  env-deleted.txt"));
    }

    #[test]
    fn a_file_saved_while_the_pull_runs_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("a.txt"), "1").unwrap();
        let base = base_of(&[("a.txt", b"1")]);
        let raw = tar_of(&[("./a.txt", b"2"), ("./b.txt", b"new")]);
        let plan = plan_based(&raw, d, &base);
        // Your editor saves a.txt, and something makes b.txt, after the plan was made.
        std::fs::write(d.join("a.txt"), "mine, longer").unwrap();
        std::fs::write(d.join("b.txt"), "mine").unwrap();
        let done = apply_pull(&plan, PLAIN);
        assert!(done.written.is_empty());
        assert_eq!(done.failed.len(), 2);
        assert!(done.failed[0].1.contains("changed here while the pull ran"));
        assert_eq!(
            std::fs::read_to_string(d.join("a.txt")).unwrap(),
            "mine, longer"
        );
        assert_eq!(std::fs::read_to_string(d.join("b.txt")).unwrap(), "mine");
        assert!(temp_files(d).is_empty());
    }

    #[test]
    fn a_copy_with_no_base_offers_every_difference_and_gets_one_only_from_a_whole_pull() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("a.txt"), "mine").unwrap();
        std::fs::write(d.join("same.txt"), "s").unwrap();
        let raw = tar_of(&[
            ("./a.txt", b"env"),
            ("./same.txt", b"s"),
            ("./.envrc", b"x"),
        ]);
        let plan = plan_of(&raw, d, &[]);
        assert!(!plan.based);
        let changes: Vec<&str> = plan.entries.iter().map(|e| e.change.as_str()).collect();
        assert_eq!(changes, ["changed", "new"], "as before umpio kept a base");
        // The risky one was left out: what the copy started from is still a guess.
        let partly = apply_pull(&plan, PLAIN);
        assert!(!plan.whole(partly.written.len()));
        let rest = plan_of(&raw, d, &[]);
        let all = apply_pull(&rest, RISKY);
        assert_eq!(all.written, [".envrc"]);
        assert!(rest.whole(all.written.len()));
        // After that the folder has every file the env has.
        let last = plan_of(&raw, d, &[]);
        assert!(last.entries.is_empty() && last.whole(0));
        let base = last.rebased(None, &[]);
        assert_eq!(base.files.len(), 3);
    }

    #[test]
    fn what_no_pull_takes_is_found_at_any_depth_and_only_by_those_names() {
        let args = never_copied_find(&["api".into()]).join(" ");
        assert!(
            args.starts_with("find . ( -name .git -o -path ./api ) -prune -o ( -name node_modules")
        );
        assert!(args.ends_with("-name .terraform ) -prune -print"));
        let found = never_copied_lines(
            "./node_modules\n./web/src/target\n./notes.md\n../../target\n/etc/target\n\
             ./a\\target\n./deep/a/b/.venv\n",
        );
        assert_eq!(found, ["node_modules", "web/src/target", "deep/a/b/.venv"]);
    }

    #[test]
    fn the_folders_repository_says_what_it_ignores() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let rels = ["node_modules".to_string(), "src/target".to_string()];
        assert!(host_ignored(d, &rels).is_empty(), "no repository, no say");
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .arg(d)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(d.join(".gitignore"), "node_modules/\n").unwrap();
        assert_eq!(
            host_ignored(d, &rels),
            BTreeSet::from(["node_modules".to_string()])
        );
        // A folder inside a work tree is not judged by the tree's rules.
        std::fs::create_dir(d.join("sub")).unwrap();
        assert!(host_ignored(&d.join("sub"), &rels).is_empty());
    }

    #[test]
    fn what_only_the_env_has_is_said_per_folder() {
        let u = Unpulled {
            dir: "/srv/work/api".into(),
            changed: 3,
            refused: 1,
            unread: true,
            never_copied: vec![
                "target".into(),
                "a/target".into(),
                "b/target".into(),
                "c/.venv".into(),
            ],
            ignored: 2,
        };
        assert!(u.any());
        assert_eq!(
            u.to_string(),
            "/srv/work/api: 3 files new or changed, 1 refused, not all of it could be read, 4 \
             never copied (target, a/target, b/target, …), 2 your .gitignore ignores not counted"
        );
        // What the folder's repository ignores is by itself nothing an env holds.
        let built = Unpulled {
            ignored: 40,
            ..Default::default()
        };
        assert!(!built.any());
        assert!(!Unpulled::default().any());
        let one = Unpulled {
            dir: "/srv/x".into(),
            changed: 1,
            ..Default::default()
        };
        assert_eq!(one.to_string(), "/srv/x: 1 file new or changed");
    }

    #[test]
    fn a_virtual_workspace_pulls_only_its_repos() {
        let api = tempfile::tempdir().unwrap();
        let ws = Workspace {
            repos: BTreeMap::from([(
                "api".to_string(),
                config::Repo {
                    dir: Some(api.path().display().to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let present = BTreeSet::from(["api".to_string()]);
        let all = pull_targets(&ws, None, None, &present).unwrap();
        // /workspace itself is never a destination, whatever it holds.
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].repo.as_deref(), Some("api"));
        assert_eq!(all[0].dest, api.path().canonicalize().unwrap());
    }

    #[test]
    fn pull_targets_send_each_folder_repo_home() {
        let root = tempfile::tempdir().unwrap();
        let api = tempfile::tempdir().unwrap();
        let canon = |p: &Path| p.canonicalize().unwrap();
        let ws = Workspace {
            dir: Some(root.path().display().to_string()),
            repos: BTreeMap::from([
                (
                    "api".to_string(),
                    config::Repo {
                        dir: Some(api.path().display().to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    config::Repo {
                        url: Some("acme/web".into()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };
        let present = BTreeSet::from(["api".to_string(), "web".to_string()]);
        let all = pull_targets(&ws, None, None, &present).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].dest, canon(root.path()));
        assert_eq!(all[0].skip, ["api", "web"]);
        assert_eq!(all[1].repo.as_deref(), Some("api"));
        assert_eq!(all[1].dest, canon(api.path()));
        assert_eq!(
            pull_targets(&ws, None, None, &BTreeSet::new())
                .unwrap()
                .len(),
            1
        );
        // With `--to`, each repo lands under it, never in its own folder.
        let to = tempfile::tempdir().unwrap();
        let elsewhere = pull_targets(&ws, Some(to.path().to_path_buf()), None, &present).unwrap();
        assert_eq!(elsewhere[1].dest, to.path().join("api"));
        // A repo whose folder is gone is left out.
        let gone = Workspace {
            repos: BTreeMap::from([(
                "old".to_string(),
                config::Repo {
                    dir: Some("/nonexistent/umpio-test".into()),
                    ..Default::default()
                },
            )]),
            ..ws.clone()
        };
        let present_old = BTreeSet::from(["old".to_string()]);
        assert_eq!(
            pull_targets(&gone, None, None, &present_old).unwrap().len(),
            1
        );
        let web = pull_targets(&ws, None, Some("web"), &present).unwrap();
        assert_eq!(web[0].dest, canon(root.path()).join("web"));
        assert!(pull_targets(&ws, None, Some("nope"), &present).is_err());
    }

    #[test]
    fn a_clone_pulls_only_to_a_folder_you_name_never_home() {
        let ws = Workspace {
            url: Some("acme/web".into()),
            repos: BTreeMap::from([(
                "api".to_string(),
                config::Repo {
                    url: Some("acme/api".into()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let present = BTreeSet::from(["api".to_string()]);
        let e = pull_targets(&ws, None, None, &present).unwrap_err();
        assert!(format!("{e:#}").contains("--to"), "{e:#}");
        assert!(pull_targets(&ws, None, Some("api"), &present).is_err());
        let to = tempfile::tempdir().unwrap();
        let all = pull_targets(&ws, Some(to.path().to_path_buf()), None, &present).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].dest, to.path());
        assert_eq!(all[0].skip, ["api"]);

        let home = directories::BaseDirs::new()
            .unwrap()
            .home_dir()
            .canonicalize()
            .unwrap();
        assert!(check_pull_dest(&home).is_err());
        assert!(check_pull_dest(home.parent().unwrap()).is_err());
        assert!(check_pull_dest(home.ancestors().last().unwrap()).is_err());
        assert!(check_pull_dest(&to.path().canonicalize().unwrap()).is_ok());
    }

    #[test]
    fn no_folder_a_config_names_pulls_into_home() {
        let home = directories::BaseDirs::new()
            .unwrap()
            .home_dir()
            .to_path_buf();
        let other = tempfile::tempdir().unwrap();
        let folder = |d: &Path| config::Repo {
            dir: Some(d.display().to_string()),
            ..Default::default()
        };
        let present = BTreeSet::from(["api".to_string()]);
        let at_home = Workspace {
            dir: Some(home.display().to_string()),
            ..Default::default()
        };
        assert!(pull_targets(&at_home, None, None, &present).is_err());
        let repo_above_home = Workspace {
            dir: Some(other.path().display().to_string()),
            repos: BTreeMap::from([("api".to_string(), folder(home.parent().unwrap()))]),
            ..Default::default()
        };
        let e = pull_targets(&repo_above_home, None, None, &present).unwrap_err();
        assert!(format!("{e:#}").contains("home folder"), "{e:#}");
        assert!(pull_targets(&repo_above_home, None, Some("api"), &present).is_err());
        assert!(pull_targets(&at_home, Some(home), None, &present).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_envs_files_are_read_only_from_a_real_folder() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("repo/src")).unwrap();
        std::fs::write(d.join("repo/src/a.rs"), "a").unwrap();
        std::fs::write(d.join("repo/b.txt"), "b").unwrap();
        std::fs::create_dir_all(d.join("repo/node_modules/x")).unwrap();
        std::fs::write(d.join("repo/node_modules/x/i.js"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("repo"), d.join("link")).unwrap();
        let run = |args: Vec<String>, input: &str| {
            let mut child = std::process::Command::new(&args[0])
                .args(&args[1..])
                // macOS's tar otherwise adds a file of attributes beside each file.
                .env("COPYFILE_DISABLE", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A read that refuses can end before its input is written: the pipe is then gone.
            let sent = child.stdin.take().unwrap().write_all(input.as_bytes());
            if let Err(e) = sent {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
            }
            child.wait_with_output().unwrap()
        };
        let names = |raw: &[u8]| -> BTreeSet<String> {
            let mut a = tar::Archive::new(raw);
            a.entries()
                .unwrap()
                .map(|e| e.unwrap())
                .filter(|e| e.header().entry_type().is_file())
                .map(|e| e.path().unwrap().to_string_lossy().into_owned())
                .collect()
        };
        let root = |name: &str| d.join(name).display().to_string();
        let out = run(tar_args(&root("repo"), &[], false), "");
        assert!(out.status.success());
        assert_eq!(
            names(&out.stdout),
            ["./b.txt", "./src/a.rs"].map(String::from).into()
        );
        // A link where the folder was (the sandbox can put one there), or nothing: refused.
        for gone in ["link", "none"] {
            let out = run(tar_args(&root(gone), &[], false), "");
            assert_eq!(out.status.code(), Some(2), "{gone}");
            assert!(out.stdout.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr).contains("is not a folder"));
            let out = run(rooted(&root(gone), never_copied_find(&[])), "");
            assert_eq!(out.status.code(), Some(2), "{gone}");
        }
        let out = run(rooted(&root("repo"), never_copied_find(&[])), "");
        assert_eq!(
            never_copied_lines(&String::from_utf8_lossy(&out.stdout)),
            ["node_modules"]
        );
        // The second read takes the names on its input, and only those.
        let out = run(tar_listed_args(&root("repo")), "src/a.rs\n");
        assert!(out.status.success());
        assert_eq!(names(&out.stdout), ["src/a.rs".to_string()].into());
        let out = run(tar_listed_args(&root("link")), "src/a.rs\n");
        assert_eq!(out.status.code(), Some(2));
    }

    #[test]
    fn what_the_folders_repository_ignores_is_no_work_an_env_holds() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(d)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        std::fs::write(d.join(".gitignore"), "dist/\n*.log\nnode_modules/\n").unwrap();
        let target = PullTarget {
            repo: None,
            dest: d.to_path_buf(),
            skip: Vec::new(),
            home: true,
        };
        let built = tar_of(&[
            ("./.gitignore", b"dist/\n*.log\nnode_modules/\n"),
            ("./dist/app.js", b"built"),
            ("./debug.log", b"log"),
        ]);
        let plan = plan_of(&built, d, &[]);
        let u = Unpulled::of(&plan, &target, vec!["node_modules".into()]);
        assert!(!u.any(), "{u:?}");
        assert_eq!((u.changed, u.ignored), (0, 2));
        // Beside work of the env's, what is ignored is counted apart.
        let worked = tar_of(&[
            ("./dist/app.js", b"built"),
            ("./src/new.rs", b"fn f() {}"),
            ("./target/debug/x", b"bin"),
        ]);
        let plan = plan_of(&worked, d, &[]);
        let u = Unpulled::of(&plan, &target, vec!["target".into()]);
        assert!(u.any());
        assert_eq!((u.changed, u.ignored), (2, 1));
        assert_eq!(u.never_copied, ["target"]);
        // A folder that is no repository has no rules: everything is its env's work.
        let plain = tempfile::tempdir().unwrap();
        let target = PullTarget {
            dest: plain.path().to_path_buf(),
            ..target
        };
        let plan = plan_of(&built, plain.path(), &[]);
        assert_eq!(Unpulled::of(&plan, &target, Vec::new()).changed, 3);
    }

    #[test]
    fn the_base_after_a_pull_records_only_what_landed_and_only_for_the_home_folder() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let d = dir.path().join("web");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.txt"), "1").unwrap();
        std::fs::write(d.join("b.txt"), "1").unwrap();
        let old = base_of(&[("a.txt", b"1"), ("b.txt", b"1")]);
        old.save(&paths, "web", None).unwrap();
        let plan = plan_based(&tar_of(&[("./a.txt", b"2"), ("./b.txt", b"2")]), &d, &old);
        // Saved in the folder after the plan was made: its write fails.
        std::fs::write(d.join("b.txt"), "mine").unwrap();
        let done = apply_pull(&plan, PLAIN);
        assert_eq!(done.written, ["a.txt"]);
        assert_eq!(done.failed.len(), 1);

        let target = |home| PullTarget {
            repo: None,
            dest: d.clone(),
            skip: Vec::new(),
            home,
        };
        // A pull `--to` another folder, which wrote every file there.
        let file = paths.env_state("web").join("base").join("workspace.json");
        let before = std::fs::read(&file).unwrap();
        let all: Vec<String> = plan.entries.iter().map(|e| e.path.clone()).collect();
        settle(&paths, "web", &target(false), &plan, &all);
        assert_eq!(std::fs::read(&file).unwrap(), before);
        settle(&paths, "web", &target(true), &plan, &done.written);
        let now = Base::load(&paths, "web", None).unwrap();
        assert_eq!(now.files["a.txt"], Print::of_bytes(b"2", false));
        assert_eq!(now.files["b.txt"], Print::of_bytes(b"1", false));
    }

    #[test]
    fn the_pull_digest_changes_with_what_a_pull_would_write() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let file = |data: &[u8], mode| tarball(&[("./a", data, mode)], &[]);
        let link = |to: &str| tarball(&[], &[("./l", to)]);
        let digest = |raw: &[u8]| plan_of(raw, d, &[]).digest;
        assert_eq!(digest(&file(b"1", 0o644)), digest(&file(b"1", 0o644)));
        assert_ne!(digest(&file(b"1", 0o644)), digest(&file(b"2", 0o644)));
        assert_ne!(digest(&file(b"1", 0o644)), digest(&file(b"1", 0o755)));
        assert_ne!(digest(&link("a")), digest(&link("b")));
        let other = tempfile::tempdir().unwrap();
        let b = plan_of(&file(b"1", 0o644), other.path(), &[]);
        assert_ne!(
            plans_digest(&[plan_of(&file(b"1", 0o644), d, &[]), b.clone()]),
            plans_digest(&[plan_of(&file(b"2", 0o644), d, &[]), b]),
            "one folder's change changes the digest over all of them"
        );
    }
}

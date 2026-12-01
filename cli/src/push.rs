//! A push the env can't make itself: commits that change a workflow, which its GitHub
//! credential may not write (`FORBIDDEN_GITHUB_PERMISSIONS`). The env asks (`sandbox request
//! --push`, an `Install::Push`); luoto brings the commits to this machine as a bundle, fetches
//! what they build on from the remote, shows what they change (what is under `.github/` in
//! full) and pushes exactly the commit asked for, with the user's own git. Everything shown is
//! computed here, from the objects that are pushed: git in the env could say anything. The push
//! keeps the gate's push guard: a branch only, never a protected one or the remote's default,
//! never forced, never a deletion.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use luoto_shared::api::{AccessRequest, Install};
use luoto_shared::ctl::GateCtl;
use serde::Serialize;

use crate::config::EnvConfig;
use crate::env::{Ctx, UID};
use crate::runtime::exec;
use crate::text::{display, lines};
use crate::{ctl, names, repos};

/// The most of a bundle read from the env.
const BUNDLE_CAP: u64 = 1 << 30;
/// The most of the `.github/` diff shown.
const DIFF_CAP: usize = 256 * 1024;
/// The most commits and files listed.
const LISTED: usize = 200;
/// How long a prepared push is kept for its approval.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// The tree of an empty repository, to diff a first push against.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// What a push request would push, read on this machine, for the user to review.
#[derive(Clone, Debug, Serialize)]
pub struct Review {
    /// `owner/repo` on GitHub.
    pub repo: String,
    /// The remote luoto pushes to.
    pub remote: String,
    pub branch: String,
    pub commit: String,
    /// Where the branch is on the remote now; none for a new branch.
    pub from: Option<String>,
    /// What the files are compared with: the branch on the remote, or its default branch for
    /// a new one.
    pub against: String,
    /// The commits the env made, newest first: `abc1234 subject`.
    pub commits: Vec<String>,
    /// Every file they change, with git's status letter: `M .github/workflows/ci.yml`.
    pub files: Vec<String>,
    /// What they change under `.github/`, as a diff: what CI runs once it is pushed.
    pub ci_diff: String,
    /// Commits or files beyond those listed, or a diff cut short.
    pub more: bool,
}

/// Where a push from the env's folder `dir` goes.
#[derive(Clone, Debug, PartialEq)]
pub struct Remote {
    pub url: String,
    /// `owner/repo`.
    pub repo: String,
    /// Branches the env's credential may not push, which a push from here may not either.
    pub protected: Vec<String>,
}

/// The GitHub remote of `dir` (`/workspace` or `/workspace/<repo>`) in the env's config: a
/// clone's URL, or the `origin` of the folder it was copied from. Never read from the env.
pub fn remote_of(cfg: &EnvConfig, dir: &str) -> Result<Remote> {
    let (url, folder) = match dir.strip_prefix("/workspace/") {
        None => (cfg.workspace.url.clone(), cfg.workspace.dir.clone()),
        Some(name) => match cfg.workspace.repos.get(name) {
            Some(r) => (r.url.clone(), r.dir.clone()),
            None => bail!("the env has no repo `{}`", display(name)),
        },
    };
    let url = match (url, folder) {
        (Some(url), _) => repos::clone_url(&url),
        (None, Some(folder)) => folder_origin(Path::new(&folder))?,
        (None, None) => bail!("{dir} has no remote in the env's config"),
    };
    let Some(repo) = repos::github_repo(&url) else {
        bail!(
            "{} is not on GitHub, the one forge whose workflows luoto pushes from here",
            display(&url)
        );
    };
    let protected = cfg
        .credentials
        .github
        .0
        .iter()
        .find(|c| c.repos.iter().any(|r| r.eq_ignore_ascii_case(&repo)))
        .map_or_else(
            || vec!["main".to_string(), "master".to_string()],
            |c| c.protected_branches.clone(),
        );
    Ok(Remote {
        url,
        repo,
        protected,
    })
}

/// The `origin` of a folder of this machine, as its git has it.
fn folder_origin(folder: &Path) -> Result<String> {
    let mut cmd = git(folder);
    cmd.args(["remote", "get-url", "origin"]);
    run(cmd)
        .map(|s| s.trim().to_string())
        .with_context(|| format!("{} has no `origin` remote to push to", folder.display()))
}

/// git on this machine, in `repo`: no hooks, remotes over HTTPS or SSH only, and no question on
/// a terminal (a credential helper or an SSH agent still answers).
fn git(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(repo)
        .args(["-c", "core.hooksPath=/dev/null"])
        .env("GIT_ALLOW_PROTOCOL", "https:ssh")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null());
    c
}

/// [`git`] for a call that reaches the remote, which is a folder in tests.
fn git_remote(repo: &Path) -> Command {
    let mut c = git(repo);
    if cfg!(test) {
        c.env("GIT_ALLOW_PROTOCOL", "https:ssh:file");
    }
    c
}

/// Says `yes` when commit `$1` is in the history of ref `$2`, else `no`.
const IN_HISTORY: &str =
    "git merge-base --is-ancestor \"$1\" \"$2\" 2>/dev/null && echo yes || echo no";

/// git's arguments for a bundle of `head` less what the remotes have, and less `tip`.
fn bundle_args<'a>(head: &'a str, tip: Option<&'a str>) -> Vec<&'a str> {
    let mut argv = vec![
        "git",
        "bundle",
        "create",
        "-q",
        "-",
        head,
        "--not",
        "--remotes",
    ];
    argv.extend(tip);
    argv
}

/// `cmd`'s output, or its error output in the error.
fn run(mut cmd: Command) -> Result<String> {
    let out = cmd.output().context("run git on this machine")?;
    if !out.status.success() {
        bail!("{}", lines(String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Why a push of `branch` isn't made from here, if it isn't: the gate's push guard.
pub fn refused(branch: &str, protected: &[String], default: Option<&str>) -> Option<String> {
    if !luoto_shared::api::branch_ok(branch) {
        return Some(format!("`{}` is not a branch name", display(branch)));
    }
    if protected.iter().any(|p| p.eq_ignore_ascii_case(branch)) {
        return Some(format!("{branch} is a protected branch"));
    }
    if default.is_some_and(|d| d.eq_ignore_ascii_case(branch)) {
        return Some(format!("{branch} is the remote's default branch"));
    }
    None
}

/// The remote's default branch and where it is, and where `branch` is, if it exists.
#[derive(Debug, Default, PartialEq)]
struct Heads {
    default: Option<(String, String)>,
    branch: Option<String>,
}

fn read_heads(listed: &str, branch: &str) -> Heads {
    let mut heads = Heads::default();
    let mut default_name = None;
    for line in listed.lines() {
        if let Some(rest) = line.strip_prefix("ref: refs/heads/") {
            default_name = rest.split('\t').next().map(str::to_string);
        } else if let Some((sha, name)) = line.split_once('\t') {
            if name == "HEAD" {
                heads.default = Some((default_name.clone().unwrap_or_default(), sha.into()));
            } else if name.strip_prefix("refs/heads/") == Some(branch) {
                heads.branch = Some(sha.into());
            }
        }
    }
    heads
}

/// A bundle's header: the commits it builds on and the refs it holds.
#[derive(Debug, Default, PartialEq)]
struct Header {
    prereqs: Vec<String>,
    heads: Vec<(String, String)>,
}

fn read_header(bundle: &[u8]) -> Result<Header> {
    let end = bundle
        .windows(2)
        .position(|w| w == b"\n\n")
        .context("not a git bundle")?;
    let text = std::str::from_utf8(&bundle[..end]).context("not a git bundle")?;
    let mut lines = text.lines();
    if !matches!(lines.next(), Some("# v2 git bundle" | "# v3 git bundle")) {
        bail!("not a git bundle");
    }
    let sha = |s: &str| {
        matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut h = Header::default();
    for line in lines {
        if line.starts_with('@') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            let id = rest.split(' ').next().unwrap_or_default();
            if !sha(id) {
                bail!("a bundle names a commit it builds on oddly");
            }
            h.prereqs.push(id.to_string());
        } else if let Some((id, name)) = line.split_once(' ')
            && sha(id)
        {
            h.heads.push((id.to_string(), name.to_string()));
        } else {
            bail!("a bundle names a ref oddly");
        }
    }
    Ok(h)
}

/// Why a request's commit can't go as asked, whatever the user answers.
#[derive(Debug)]
enum Stale {
    /// The env's branch is no longer at the commit the request names.
    Moved,
    /// The remote's branch has commits the env's lacks.
    Behind,
}

impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stale::Moved => "the branch moved on in the env",
            Stale::Behind => "the remote's branch has commits the env's lacks",
        })
    }
}

impl std::error::Error for Stale {}

/// Bring `commit` into `repo` (a new bare repository here): from `bundle` (the env's commits,
/// read with every object checked) after what it builds on, fetched shallow from `url` with
/// `also` (what the review compares with); or, with no bundle (the env made no commit the
/// remote lacks), from `url` itself. `branch` is the ref the bundle must hold at `commit`.
fn assemble(
    repo: &Path,
    url: &str,
    bundle: Option<&Path>,
    branch: &str,
    commit: &str,
    also: &[&str],
) -> Result<()> {
    std::fs::create_dir_all(repo)?;
    let mut init = git(repo);
    init.args(["init", "-q", "--bare"]);
    run(init)?;
    let mut wanted: Vec<String> = also.iter().map(|s| s.to_string()).collect();
    match bundle {
        Some(b) => {
            let mut head = vec![0; 64 * 1024];
            let n = std::io::Read::read(&mut std::fs::File::open(b)?, &mut head)?;
            let header = read_header(&head[..n])?;
            let want = format!("refs/heads/{branch}");
            if !header
                .heads
                .iter()
                .any(|(id, r)| *r == want && id == commit)
            {
                return Err(Stale::Moved.into());
            }
            wanted.extend(header.prereqs);
        }
        None => wanted.push(commit.to_string()),
    }
    wanted.sort();
    wanted.dedup();
    if !wanted.is_empty() {
        let mut fetch = git_remote(repo);
        fetch.args(["fetch", "-q", "--depth=1", url]).args(&wanted);
        run(fetch).context("fetch from the remote what the commits build on")?;
    }
    if let Some(b) = bundle {
        let mut fetch = git(repo);
        // git reads a bundle over its `file` transport; this one is luoto's own file.
        fetch
            .env("GIT_ALLOW_PROTOCOL", "file")
            .args(["-c", "transfer.fsckObjects=true", "fetch", "-q"])
            .arg(b)
            .arg(format!("refs/heads/{branch}:refs/luoto/push"));
        run(fetch).context("read the env's commits")?;
    } else {
        let mut keep = git(repo);
        keep.args(["update-ref", "refs/luoto/push", commit]);
        run(keep)?;
    }
    let mut at = git(repo);
    at.args(["rev-parse", "--verify", "refs/luoto/push^{commit}"]);
    if run(at)?.trim() != commit {
        bail!("the env's commits aren't the commit asked for");
    }
    Ok(())
}

/// What [`review_in`] reads: the env's commits, the files they change, the `.github/` diff,
/// and whether any of them was cut short.
struct Read {
    commits: Vec<String>,
    files: Vec<String>,
    ci_diff: String,
    more: bool,
}

/// The review of `commit` in `repo`, compared with `against` (none: an empty repository). The
/// env's commits are those the remote didn't give: everything fetched from it is shallow.
fn review_in(repo: &Path, commit: &str, against: Option<&str>) -> Result<Read> {
    let base = against.unwrap_or(EMPTY_TREE);
    let fetched = std::fs::read_to_string(repo.join("shallow")).unwrap_or_default();
    let mut log = git(repo);
    log.args([
        "log",
        "--format=%h %s",
        &format!("-n{}", LISTED + 1),
        commit,
        "--not",
    ])
    .args(fetched.split_whitespace());
    let mut commits: Vec<String> = run(log)?.lines().map(display).collect();
    let mut names = git(repo);
    names.args([
        "diff",
        "--name-status",
        "--no-renames",
        "--no-textconv",
        base,
        commit,
    ]);
    let mut files: Vec<String> = run(names)?
        .lines()
        .map(|l| display(&l.replacen('\t', " ", 1)))
        .collect();
    let mut diff = git(repo);
    diff.args([
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        base,
        commit,
        "--",
        ".github",
    ]);
    let mut ci = run(diff)?;
    let more = commits.len() > LISTED || files.len() > LISTED || ci.len() > DIFF_CAP;
    commits.truncate(LISTED);
    files.truncate(LISTED);
    if ci.len() > DIFF_CAP {
        let mut cut = DIFF_CAP;
        while !ci.is_char_boundary(cut) {
            cut -= 1;
        }
        ci.truncate(cut);
    }
    Ok(Read {
        commits,
        files,
        ci_diff: lines(&ci),
        more,
    })
}

/// Push `commit` from `repo` to `branch` at `url`: that ref only, never forced.
fn push_from(repo: &Path, url: &str, commit: &str, branch: &str) -> Result<()> {
    let mut push = git_remote(repo);
    push.args(["push", "-q", url, &format!("{commit}:refs/heads/{branch}")]);
    run(push).map(|_| ())
}

/// Why a push failed, for people: what to do about it, then what git said.
fn push_failure(error: &str) -> String {
    let e = error.to_ascii_lowercase();
    if e.contains("non-fast-forward") || e.contains("fetch first") || e.contains("[rejected]") {
        "the branch moved on the remote: rebase it there in the env, then ask again".into()
    } else if e.contains("workflow") {
        format!(
            "your git's credential for GitHub may not change workflows (a token needs the \
             `workflow` scope; SSH pushes aren't limited so): {error}"
        )
    } else {
        error.to_string()
    }
}

/// Where a push request's commits are kept on this machine until it is resolved.
fn kept(ctx: &Ctx, env: &str, req: &AccessRequest, commit: &str) -> PathBuf {
    ctx.paths
        .data
        .join("pushes")
        .join(env)
        .join(format!("{}-{}", req.id, &commit[..12]))
}

/// The push request's folder, branch and commit.
fn asked(req: &AccessRequest) -> Result<(&str, &str, &str)> {
    match &req.install {
        Some(Install::Push {
            dir,
            branch,
            commit,
        }) => Ok((dir, branch, commit)),
        _ => bail!("request #{} asks for no push", req.id),
    }
}

/// Bring the commits of push request `req` of env `env` to this machine and review them; kept
/// for the approval that pushes them.
pub fn prepare(ctx: &Ctx, env: &str, req: &AccessRequest) -> Result<Review> {
    prepared(ctx, env, req).map(|(review, _, _)| review)
}

/// [`prepare`], with where the push goes and the repository here that holds it.
fn prepared(ctx: &Ctx, env: &str, req: &AccessRequest) -> Result<(Review, Remote, PathBuf)> {
    let (dir, branch, commit) = asked(req)?;
    let p = crate::env::plan(ctx, env)?;
    let remote = remote_of(&p.cfg, dir)?;
    let repo = kept(ctx, env, req, commit);
    let pushes = ctx.paths.data.join("pushes").join(env);
    std::fs::create_dir_all(&pushes)?;
    forget_old(&pushes);
    let mut ls = git_remote(&pushes);
    ls.args(["ls-remote", "--symref", &remote.url, "HEAD"])
        .arg(format!("refs/heads/{branch}"));
    let listed = crate::progress::wait("asking GitHub where the branch is", || run(ls))?;
    let heads = read_heads(&listed, branch);
    let default = heads.default.as_ref().map(|d| d.0.as_str());
    if let Some(why) = refused(branch, &remote.protected, default) {
        bail!(
            "{why}, never pushed from here: tell the env with \
             `luoto reject -e {env} {} --note \"use another branch\"`",
            req.id
        );
    }
    let against = heads
        .branch
        .clone()
        .or_else(|| heads.default.as_ref().map(|d| d.1.clone()));
    let against_text = match (&heads.branch, &heads.default) {
        (Some(_), _) => format!("{branch} on the remote"),
        (None, Some((name, _))) => format!("{} on the remote (a new branch)", display(name)),
        (None, None) => "an empty repository".to_string(),
    };
    let ready = {
        let mut at = git(&repo);
        at.args(["rev-parse", "--verify", "-q", "refs/luoto/push"]);
        run(at).is_ok_and(|s| s.trim() == commit)
    };
    if !ready {
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(&repo)?;
        let bundle = repo.with_extension("bundle");
        let got = crate::progress::step("bringing the env's commits to this machine", || {
            from_env(ctx, env, dir, branch, heads.branch.as_deref(), &bundle)
        });
        let res = got.and_then(|made| {
            let also: Vec<&str> = against.iter().map(String::as_str).collect();
            assemble(
                &repo,
                &remote.url,
                made.then_some(bundle.as_path()),
                branch,
                commit,
                &also,
            )
        });
        let _ = std::fs::remove_file(&bundle);
        if let Err(e) = res {
            let _ = std::fs::remove_dir_all(&repo);
            let Some(stale) = e.downcast_ref::<Stale>() else {
                return Err(e);
            };
            let (why, note) = match stale {
                Stale::Moved => ("in the env moved on from the commit asked for", "ask again"),
                Stale::Behind => (
                    "on the remote has commits the env's lacks",
                    "rebase, then ask again",
                ),
            };
            bail!(
                "{branch} {why}: tell the env with \
                 `luoto reject -e {env} {} --note \"{note}\"`",
                req.id
            );
        }
    }
    let read = review_in(&repo, commit, against.as_deref())?;
    let review = Review {
        repo: remote.repo.clone(),
        remote: display(&remote.url),
        branch: branch.to_string(),
        commit: commit.to_string(),
        from: heads.branch,
        against: against_text,
        commits: read.commits,
        files: read.files,
        ci_diff: read.ci_diff,
        more: read.more,
    };
    Ok((review, remote, repo))
}

/// `refs/heads/<branch>` of the repository at `dir` in the env, less what its remotes have,
/// as a bundle at `to`; false when there is nothing to bundle (the remote has every commit).
fn from_env(
    ctx: &Ctx,
    env: &str,
    dir: &str,
    branch: &str,
    tip: Option<&str>,
    to: &Path,
) -> Result<bool> {
    let home = crate::state::EnvState::load(&ctx.paths, env)?
        .map_or("/home/dev".to_string(), |s| s.home().to_string());
    let in_env = || {
        exec(&names::dev(env))
            .user(UID)
            .cwd(dir)
            .env(&format!("HOME={home}"))
    };
    let head = format!("refs/heads/{branch}");
    // The env's clone is whole, so a remote tip outside its history is one it must rebase onto.
    // What it answers only stops this early: GitHub refuses a push that isn't a fast-forward.
    if let Some(tip) = tip {
        let check = in_env().argv(["sh", "-c", IN_HISTORY, "sh", tip, head.as_str()]);
        if ctx.rt.run(&check)?.trim() != "yes" {
            return Err(Stale::Behind.into());
        }
    }
    let args = in_env().argv(bundle_args(&head, tip));
    let file = Mutex::new((std::fs::File::create(to)?, 0u64));
    let err = Mutex::new(Vec::new());
    let status = ctx.rt.stream(&args, &|is_err, bytes| {
        if is_err {
            let mut e = err.lock().unwrap_or_else(|p| p.into_inner());
            if e.len() < 4096 {
                e.extend_from_slice(bytes);
            }
            return true;
        }
        let mut f = file.lock().unwrap_or_else(|p| p.into_inner());
        f.1 += bytes.len() as u64;
        f.1 <= BUNDLE_CAP && f.0.write_all(bytes).is_ok()
    })?;
    let (_, size) = file.into_inner().unwrap_or_else(|p| p.into_inner());
    if size > BUNDLE_CAP {
        bail!("the env's commits are more than {} MiB", BUNDLE_CAP >> 20);
    }
    let said = String::from_utf8_lossy(&err.into_inner().unwrap_or_default()).into_owned();
    if !status.success() {
        if said.contains("empty bundle") {
            return Ok(false);
        }
        bail!(
            "git in the env couldn't bundle {branch}: {}",
            lines(said.trim())
        );
    }
    Ok(true)
}

/// Drop prepared pushes no approval took within [`KEEP`].
fn forget_old(dir: &Path) {
    let now = SystemTime::now();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).unwrap_or_default() > KEEP);
        if old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Push what push request `req` asks for, as [`prepare`] brought and reviewed it, and tell the
/// env how it went. A push the remote refused because the branch moved resolves it (the env
/// has to rebase and ask again); any other failure leaves it pending, to try again. What
/// happened, for people.
pub fn approve(ctx: &Ctx, env: &str, req: &AccessRequest) -> Result<String> {
    let (review, remote, repo) = prepared(ctx, env, req)?;
    let (_, branch, commit) = asked(req)?;
    let short = &commit[..12];
    let what = format!("pushing {short} to {branch} of {}", review.repo);
    let pushed = crate::progress::step(&what, || push_from(&repo, &remote.url, commit, branch));
    let note = match pushed {
        Ok(()) => format!("pushed {short} to {branch} of {}", review.repo),
        Err(e) => {
            let why = push_failure(&format!("{e:#}"));
            if !why.starts_with("the branch moved") {
                bail!(
                    "not pushed: {why}; `luoto approve -e {env} {}` tries again",
                    req.id
                );
            }
            format!("not pushed: {why}")
        }
    };
    let _ = std::fs::remove_dir_all(&repo);
    ctl::gate::<AccessRequest>(
        &ctx.rt,
        env,
        &GateCtl::Resolve {
            id: req.id,
            approved: true,
            note: Some(note.clone()),
        },
    )?;
    Ok(note)
}

/// Forget what was brought for push request `req`: it was rejected.
pub fn forget(ctx: &Ctx, env: &str, req: &AccessRequest) {
    if let Ok((_, _, commit)) = asked(req) {
        let _ = std::fs::remove_dir_all(kept(ctx, env, req, commit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_push_keeps_off_protected_and_default_branches() {
        let protected = ["main".to_string(), "release".to_string()];
        assert_eq!(refused("ci-update", &protected, Some("trunk")), None);
        assert!(refused("Main", &protected, None).is_some());
        assert!(refused("trunk", &protected, Some("trunk")).is_some());
        for bad in ["-f", "a..b", "x.lock", "refs/../x", "a b", "a\u{1b}[2J"] {
            assert!(refused(bad, &protected, None).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn the_remotes_heads_are_read_from_ls_remote() {
        let listed = "ref: refs/heads/trunk\tHEAD\n\
                      1111111111111111111111111111111111111111\tHEAD\n\
                      2222222222222222222222222222222222222222\trefs/heads/ci\n";
        assert_eq!(
            read_heads(listed, "ci"),
            Heads {
                default: Some(("trunk".into(), "1".repeat(40))),
                branch: Some("2".repeat(40)),
            }
        );
        assert_eq!(read_heads(listed, "other").branch, None);
    }

    #[test]
    fn a_bundle_header_names_what_it_builds_on_and_holds() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let bundle =
            format!("# v3 git bundle\n@object-format=sha1\n-{a} ci\n{b} refs/heads/wf\n\nPACK");
        assert_eq!(
            read_header(bundle.as_bytes()).unwrap(),
            Header {
                prereqs: vec![a],
                heads: vec![(b, "refs/heads/wf".into())],
            }
        );
        assert!(read_header(b"# v2 git bundle\n-xyz c\n\n").is_err());
        assert!(read_header(b"PACK").is_err());
    }

    #[test]
    fn the_remote_comes_from_the_envs_config_and_must_be_on_github() {
        let mut cfg = EnvConfig::default();
        cfg.workspace.url = Some("acme/web".into());
        let r = remote_of(&cfg, "/workspace").unwrap();
        assert_eq!(r.repo, "acme/web");
        assert_eq!(r.url, "https://github.com/acme/web.git");
        assert_eq!(r.protected, ["main", "master"]);
        cfg.workspace.repos.insert(
            "api".into(),
            crate::config::Repo {
                url: Some("https://gitlab.example/acme/api.git".into()),
                ..Default::default()
            },
        );
        assert!(remote_of(&cfg, "/workspace/api").is_err());
        assert!(remote_of(&cfg, "/workspace/none").is_err());
    }

    #[test]
    fn a_failed_push_says_what_to_do() {
        assert!(
            push_failure("! [rejected] x -> wf (non-fast-forward)").starts_with("the branch moved")
        );
        assert!(
            push_failure("refusing to allow an OAuth App to create or update workflow")
                .contains("`workflow` scope")
        );
    }

    /// git, as a test runs it: no system or user config.
    #[cfg(unix)]
    fn sh(dir: &Path, script: &str) -> String {
        let out = Command::new("sh")
            .arg("-c")
            .arg(script)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// What the env bundles reaches the remote as exactly the commit asked for, and the review
    /// shows its workflow change: a remote here, a clone as the env's, a new repository as
    /// this machine's.
    #[cfg(unix)]
    #[test]
    fn a_reviewed_push_pushes_the_envs_commit() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let w = t.path();
        sh(
            w,
            "git init -q --bare -b main remote.git && git -C remote.git config uploadpack.allowReachableSHA1InWant true",
        );
        sh(
            w,
            "git init -q -b main seed && cd seed && echo 1 >f && mkdir -p .github/workflows && \
               echo 'on: push' >.github/workflows/ci.yml && git add . && git commit -qm one && \
               git push -q ../remote.git main",
        );
        let url = format!("file://{}/remote.git", w.display());
        sh(
            w,
            &format!(
                "git clone -q {url} env && cd env && git switch -qc wf && \
               echo 'on: [push, pull_request]' >.github/workflows/ci.yml && echo app >app && \
               git add . && git commit -qm 'widen ci' && \
               git bundle create -q ../wf.bundle refs/heads/wf --not --remotes"
            ),
        );
        let commit = sh(&w.join("env"), "git rev-parse HEAD");
        let main = sh(w, "git -C remote.git rev-parse main");
        let repo = w.join("host.git");
        assemble(
            &repo,
            &url,
            Some(&w.join("wf.bundle")),
            "wf",
            &commit,
            &[&main],
        )
        .unwrap();

        let read = review_in(&repo, &commit, Some(&main)).unwrap();
        assert_eq!(read.commits.len(), 1, "{:?}", read.commits);
        assert!(read.commits[0].ends_with(" widen ci"), "{:?}", read.commits);
        assert_eq!(read.files, ["M .github/workflows/ci.yml", "A app"]);
        assert!(
            read.ci_diff.contains("+on: [push, pull_request]"),
            "{}",
            read.ci_diff
        );
        assert!(!read.ci_diff.contains("app"), "{}", read.ci_diff);
        assert!(!read.more);

        // A bundle whose branch moved since the request is refused.
        let other = w.join("other.git");
        assert!(
            assemble(
                &other,
                &url,
                Some(&w.join("wf.bundle")),
                "wf",
                &main,
                &[&main]
            )
            .is_err()
        );

        push_from(&repo, &url, &commit, "wf").unwrap();
        assert_eq!(sh(w, "git -C remote.git rev-parse wf"), commit);

        // The env's next commit, bundled less the remote's tip (its own push, which it never
        // fetched): the review lists that commit alone.
        let env = w.join("env");
        let in_history = |tip: &str| {
            let out = Command::new("sh")
                .args(["-c", IN_HISTORY, "sh", tip, "refs/heads/wf"])
                .current_dir(&env)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(in_history(&commit), "yes");
        sh(&env, "echo more >>app && git commit -qam more");
        let next = sh(&env, "git rev-parse HEAD");
        let argv = bundle_args("refs/heads/wf", Some(&commit));
        let bundled = Command::new(argv[0])
            .args(&argv[1..])
            .current_dir(&env)
            .output()
            .unwrap();
        assert!(bundled.status.success());
        std::fs::write(w.join("next.bundle"), &bundled.stdout).unwrap();
        let again = w.join("again.git");
        let bundle = w.join("next.bundle");
        assemble(&again, &url, Some(&bundle), "wf", &next, &[&commit]).unwrap();
        let read = review_in(&again, &next, Some(&commit)).unwrap();
        assert_eq!(read.commits.len(), 1, "{:?}", read.commits);
        assert!(read.commits[0].ends_with(" more"), "{:?}", read.commits);

        // Pushed again over a branch that moved: refused, never forced.
        sh(
            w,
            "cd seed && git switch -qc wf2 && echo 2 >f && git commit -qam two && git push -q ../remote.git wf2:wf --force",
        );
        assert_eq!(in_history(&sh(w, "git -C remote.git rev-parse wf")), "no");
        let e = push_from(&repo, &url, &commit, "wf").unwrap_err();
        assert!(
            push_failure(&format!("{e:#}")).starts_with("the branch moved"),
            "{e:#}"
        );
    }
}

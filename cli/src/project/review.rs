//! The file read from the folder and the env, the accepted text kept in the env's state,
//! and the review that accepts it.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::model::{ProjectConfig, parse, sha};
use super::show::{
    credentials_reached, diff, left_out_added, print_entries, summary, summary_under,
};
use super::{FILE, Source, State, Status, source};
use crate::config::EnvFile;
use crate::env::{Ctx, Env, UpOptions};
use crate::paths::write_private;
use crate::runtime::exec;
use crate::text::display;
use crate::workspace::{self, Oversize};
use crate::{names, sync};

const MAX_BYTES: usize = 64 * 1024;

/// The project folder's file, read on the host: a regular file (never a link that could
/// point at your own files), size-capped.
pub fn read_host(dir: &Path) -> Result<Option<String>> {
    let path = crate::from_luoto::project_file(dir);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() as usize > MAX_BYTES {
        bail!("{} is larger than {MAX_BYTES} bytes", path.display());
    }
    Ok(Some(std::fs::read_to_string(&path)?))
}

/// Write `text` as the project folder's umpio.toml, replacing a regular file there: a new file
/// renamed into place, so a failed write leaves the old one and no link is written through. A
/// team's luoto.toml stays as it is, for those still on luoto.
pub fn write_host(dir: &Path, text: &str) -> Result<()> {
    let path = dir.join(FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && !meta.is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
    let tmp = dir.join(format!(
        ".{FILE}.{}",
        hex::encode(rand::random::<[u8; 4]>())
    ));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write {}", path.display()));
    }
    Ok(())
}

/// Write `text` as the running env's `/workspace/umpio.toml`, as the dev user: a new file
/// moved into place, replacing whatever is there.
pub fn write_env(ctx: &Ctx, env: &str, text: &str) -> Result<()> {
    let dev = names::dev(env);
    ctx.rt
        .run_stdin(
            exec(&dev).stdin().user(crate::env::UID).sh(&format!(
                r#"t=$(mktemp /workspace/.{FILE}.XXXXXX) && cat >"$t" && chmod 644 "$t" && mv -f "$t" /workspace/{FILE} || {{ rm -f "$t"; exit 1; }}"#
            )),
            text.as_bytes(),
        )
        .with_context(|| format!("write /workspace/{FILE} in env `{env}`"))?;
    Ok(())
}

/// The file as the env's workspace has it now (a `git pull` inside may have changed it):
/// the whole text or an error, never a part of it.
pub fn read_env(ctx: &Ctx, env: &str) -> Result<Option<String>> {
    Ok(read_env_named(ctx, env)?.map(|(_, text)| text))
}

/// [`read_env`], with the name of the file read: umpio.toml, or a team's luoto.toml while the
/// workspace has no umpio.toml.
pub fn read_env_named(ctx: &Ctx, env: &str) -> Result<Option<(&'static str, String)>> {
    let rel = [FILE, crate::from_luoto::PROJECT_FILE].map(String::from);
    let mut files = workspace::read_files(ctx, env, &rel, MAX_BYTES, Oversize::Refuse)?;
    let Some((name, b)) = files.remove(FILE).map(|b| (FILE, b)).or_else(|| {
        files
            .remove(crate::from_luoto::PROJECT_FILE)
            .map(|b| (crate::from_luoto::PROJECT_FILE, b))
    }) else {
        return Ok(None);
    };
    let text = String::from_utf8(b).with_context(|| format!("{name} is not UTF-8"))?;
    Ok(Some((name, text)))
}

/// The accepted text.
pub fn snapshot_path(ctx: &Ctx, env: &str) -> PathBuf {
    ctx.paths.env_state(env).join("project.toml")
}

/// The text last copied from the folder into the env: with the first `up`, or taken in
/// since. The env's copy being this text means the env didn't change it, accepted or not.
pub fn taken_path(ctx: &Ctx, env: &str) -> PathBuf {
    ctx.paths.env_state(env).join("project.taken")
}

/// Remember `text` as what the env's copy was made from.
pub fn set_taken(ctx: &Ctx, env: &str, text: &str) -> Result<()> {
    write_private(&taken_path(ctx, env), text.as_bytes())
}

fn taken(ctx: &Ctx, env: &str) -> Option<String> {
    std::fs::read_to_string(taken_path(ctx, env)).ok()
}

/// `sha` of a folder's text the user kept the env's copy over, so `up` doesn't ask about it
/// again.
fn kept_path(ctx: &Ctx, env: &str) -> PathBuf {
    ctx.paths.env_state(env).join("project.kept")
}

fn kept(ctx: &Ctx, env: &str, folder: &str) -> bool {
    std::fs::read_to_string(kept_path(ctx, env)).is_ok_and(|h| h.trim() == sha(folder))
}

/// `sha` of a text the user declined, so it isn't offered again.
pub fn declined_path(ctx: &Ctx, env: &str) -> PathBuf {
    ctx.paths.env_state(env).join("project.declined")
}

/// The accepted text and its settings, if the user accepted one.
pub fn accepted(ctx: &Ctx, env: &str) -> Option<(String, ProjectConfig)> {
    crate::reads::add(|r| r.accepted += 1);
    let text = std::fs::read_to_string(snapshot_path(ctx, env)).ok()?;
    match parse(&text) {
        Ok(p) => Some((text, p)),
        Err(e) => {
            crate::progress::warn(&format!(
                "the accepted {FILE} no longer parses ({e:#}); ignoring it"
            ));
            None
        }
    }
}

pub fn accept(ctx: &Ctx, env: &str, text: &str) -> Result<()> {
    parse(text)?;
    write_private(&snapshot_path(ctx, env), text.as_bytes())?;
    set_declined(ctx, env, None)
}

/// Stop applying the project's settings; this exact text isn't offered again.
pub fn forget(ctx: &Ctx, env: &str, current: Option<&str>) -> Result<()> {
    remove(&snapshot_path(ctx, env))?;
    set_declined(ctx, env, current.map(sha))
}

fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn set_declined(ctx: &Ctx, env: &str, hash: Option<String>) -> Result<()> {
    match hash {
        Some(h) => write_private(&declined_path(ctx, env), h.as_bytes()),
        None => remove(&declined_path(ctx, env)),
    }
}

fn declined(ctx: &Ctx, env: &str, text: &str) -> bool {
    std::fs::read_to_string(declined_path(ctx, env)).is_ok_and(|h| h.trim() == sha(text))
}

/// Where the umpio.toml `text` (settings `new`) stands against the accepted one (`old`): a
/// text that sets what the accepted one did needs no fresh yes. `declined`: the user ignored
/// this text.
fn state_of(
    old: Option<&(String, ProjectConfig)>,
    text: &str,
    new: &ProjectConfig,
    declined: impl FnOnce() -> bool,
) -> State {
    let state = match old {
        Some((t, p)) if t == text || p == new => State::Accepted,
        Some(_) => State::Changed,
        None => State::New,
    };
    if state != State::Accepted && declined() {
        State::Declined
    } else {
        state
    }
}

/// Whether `review` accepts `text` without asking: it sets what the accepted text (`old`) set
/// and only its formatting or comments changed, or it is new and sets nothing.
fn accepts_unasked(state: State, old: impl FnOnce() -> Option<String>, text: &str) -> bool {
    match state {
        State::Accepted => old().is_some_and(|t| t != text),
        State::New => parse(text).is_ok_and(|p| p == ProjectConfig::default()),
        _ => false,
    }
}

pub fn status(ctx: &Ctx, env: &str) -> Result<Status> {
    let running = ctx.rt.container_state(&names::dev(env)).as_deref() == Some("running");
    status_of(&Env::new(ctx, env), running)
}

/// [`status`] of `e`, knowing whether its dev container is `running`.
pub fn status_of(e: &Env, running: bool) -> Result<Status> {
    let (ctx, env) = (e.ctx, e.name);
    let cfg = e.own()?;
    let public = crate::repos::declined(ctx, env);
    let missing = |p: &ProjectConfig| crate::needs::snippets(env, &p.needs, cfg, &public);
    let old = e.accepted();
    let mut s = Status {
        state: State::None,
        accepted: old.map(|(_, p)| summary(p)).unwrap_or_default(),
        current: Vec::new(),
        diff: Vec::new(),
        error: None,
        needs: Vec::new(),
        sha: None,
        text: None,
    };
    let text = match source(running, &cfg.workspace) {
        Source::Env => read_env(ctx, env),
        Source::Host(d) => read_host(&d),
        Source::Unread => {
            s.state = State::Unread;
            if let Some((_, p)) = old {
                s.needs = missing(p);
            }
            return Ok(s);
        }
        Source::Nothing => Ok(None),
    };
    let text = match text {
        Ok(Some(text)) => text,
        Ok(None) => {
            if let Some((_, p)) = old {
                s.state = State::Removed;
                s.needs = missing(p);
            }
            return Ok(s);
        }
        Err(e) => {
            s.state = State::Invalid;
            s.error = Some(crate::text::lines(&format!("{e:#}")));
            return Ok(s);
        }
    };
    let new = match parse(&text) {
        Ok(new) => new,
        Err(e) => {
            s.state = State::Invalid;
            s.error = Some(crate::text::lines(&format!("{e:#}")));
            // Kept, not offered: whose text it is says where to fix it.
            s.text = Some(text);
            return Ok(s);
        }
    };
    let baseline = crate::baseline::load()?;
    s.current = summary_under(&new, &baseline);
    s.needs = missing(&new);
    let none = ProjectConfig::default();
    let changed_from = match old {
        Some((t, p)) if *t == text || *p == new => None,
        Some((_, p)) => Some(p),
        None => Some(&none),
    };
    if let Some(before) = changed_from {
        s.diff = diff(before, &new);
        s.diff.extend(left_out_added(&baseline, before, &new));
        if let Ok(plan) = e.plan() {
            s.diff
                .extend(credentials_reached(&plan.compiled.policy, before, &new));
        }
    }
    s.state = state_of(old, &text, &new, || declined(ctx, env, &text));
    s.sha = Some(sha(&text));
    s.text = Some(text);
    Ok(s)
}

/// The env's folder's umpio.toml against the env's copy, which is what the CLI reads while the
/// env runs: the folder is copied in only on the first `up`.
#[derive(Debug, PartialEq)]
pub enum FolderCopy {
    /// The same, or nothing to compare.
    Same,
    /// Changed in the folder since the env took its copy, which the env left as it was: the
    /// accepted text, or the one copied in.
    Newer(String),
    /// Changed in the folder and in the env: both texts.
    Both { folder: String, env: String },
}

/// Which copy to go on with when both changed, or to look first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyChoice {
    Env,
    Folder,
    Diff,
}

/// What `take_from_folder` may do without being told more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    /// `up`: asks before it takes anything.
    Asking,
    /// `umpio project apply`: takes a folder copy the env left alone.
    Newer,
    /// `umpio project apply --from-folder`: takes the folder's over the env's too.
    Folder,
}

/// What to do about a folder copy that differs from the env's.
#[derive(Debug, PartialEq, Eq)]
enum CopyStep {
    Take,
    /// `up`'s yes or no about a folder copy the env left alone.
    Confirm,
    /// Which copy to go on with.
    Ask,
    /// Keep the env's and say how to choose: nothing is overwritten unasked.
    Note,
    /// Without a terminal, a folder copy the env left alone waits for `project apply`.
    NoteNewer,
    /// Keep the env's without a word: the user chose it over this folder text before.
    Quiet,
}

/// `both`: the env changed its copy too. `kept`: the user kept the env's over this folder
/// text before, which holds once that copy is accepted and so no longer counts as changed.
/// Either way the env's copy stands against the folder's: only `--from-folder` or an answer
/// replaces it.
fn copy_step(take: Take, both: bool, kept: bool, interactive: bool) -> CopyStep {
    match take {
        Take::Folder => CopyStep::Take,
        Take::Asking if kept => CopyStep::Quiet,
        _ if both || kept => {
            if interactive {
                CopyStep::Ask
            } else {
                CopyStep::Note
            }
        }
        Take::Newer => CopyStep::Take,
        Take::Asking if interactive => CopyStep::Confirm,
        Take::Asking => CopyStep::NoteNewer,
    }
}

/// The menu's rows for [`CopyChoice`]: the env's first, which may hold work not pulled yet.
/// `committed`: whether the env's umpio.toml is committed in its repository, where known.
pub fn copy_rows(committed: Option<bool>, diff: bool) -> Vec<(CopyChoice, String, String)> {
    let env = match committed {
        Some(true) => "it may hold work not pulled yet; committed in the env",
        Some(false) => "it may hold work not pulled yet; not committed in the env",
        None => "it may hold work not pulled yet",
    };
    let mut rows = vec![
        (
            CopyChoice::Env,
            "Keep the env's (recommended)".to_string(),
            env.to_string(),
        ),
        (
            CopyChoice::Folder,
            "Take yours from the folder".to_string(),
            "overwrites the env's copy".to_string(),
        ),
    ];
    if diff {
        rows.push((
            CopyChoice::Diff,
            "Show the differences".to_string(),
            "the env's against yours, then this question again".to_string(),
        ));
    }
    rows
}

/// The most lines a comparison prints, and the most of each text it compares: a text is
/// capped in bytes, not lines, and the table below grows with their product.
const DIFF_LINES: usize = 200;
const DIFF_SIDE: usize = 1000;

/// The env's text against the folder's, line by line: `-` only in the env's, `+` only in the
/// folder's. Every line is escaped (the env's is the sandbox's), and the whole is capped.
pub fn copy_diff(env: &str, folder: &str) -> Vec<String> {
    let (a, b): (Vec<&str>, Vec<&str>) = (
        env.lines().take(DIFF_SIDE).collect(),
        folder.lines().take(DIFF_SIDE).collect(),
    );
    // Longest common subsequence, from the end: `lcs[i][j]` of `a[i..]` and `b[j..]`.
    let mut lcs = vec![vec![0u16; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut out = vec!["- the env's   + your folder's".to_string()];
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let line = if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
            format!("  {}", display(a[i - 1]))
        } else if j == b.len() || (i < a.len() && lcs[i + 1][j] >= lcs[i][j + 1]) {
            i += 1;
            format!("- {}", display(a[i - 1]))
        } else {
            j += 1;
            format!("+ {}", display(b[j - 1]))
        };
        if out.len() > DIFF_LINES {
            out.push(format!(
                "… {} more lines",
                (a.len() - i).max(b.len() - j) + 1
            ));
            break;
        }
        out.push(line);
    }
    out
}

/// Whether the env's umpio.toml is committed in the env's repository; `None` where
/// /workspace is none, or the env doesn't say.
fn committed_in_env(ctx: &Ctx, env: &str) -> Option<bool> {
    let out = ctx
        .rt
        .run_limited(
            exec(&names::dev(env)).user(crate::env::UID).sh(COMMITTED),
            std::time::Duration::from_secs(5),
            64,
        )
        .ok()?;
    read_committed(&out)
}

/// Tracked and the same as in HEAD: an ignored or untracked file is not committed. The
/// repository is the sandbox's, so nothing of its own runs: no fsmonitor hook, no diff
/// driver or textconv.
const COMMITTED: &str = concat!(
    "cd /workspace && git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0; \
     g='git -c core.fsmonitor=false -c core.untrackedCache=false'; \
     if $g ls-files --error-unmatch -- ",
    shared::project_file!(),
    " >/dev/null 2>&1 \
        && $g diff --quiet --no-ext-diff --no-textconv HEAD -- ",
    shared::project_file!(),
    " >/dev/null 2>&1; \
     then echo committed; else echo uncommitted; fi"
);

/// Only its own two words are read of what the env printed.
fn read_committed(output: &str) -> Option<bool> {
    match output.trim() {
        "committed" => Some(true),
        "uncommitted" => Some(false),
        _ => None,
    }
}

/// Where the env's folder's umpio.toml stands against the env's copy, which is read only while
/// its dev container runs (`running`, asked only of an env with a folder).
pub fn folder_copy(ctx: &Ctx, env: &str, running: impl FnOnce() -> bool) -> Result<FolderCopy> {
    let cfg = EnvFile::load(&ctx.paths, env)?.cfg;
    let Some(dir) = cfg.workspace.dir.as_deref() else {
        return Ok(FolderCopy::Same);
    };
    if !running() {
        return Ok(FolderCopy::Same);
    }
    let Some(host) = read_host(&workspace::canonical(dir)?)? else {
        return Ok(FolderCopy::Same);
    };
    let copy = read_env(ctx, env)?;
    Ok(compare_copies(
        &host,
        copy.as_deref(),
        // As it is on disk: one that no longer parses is still what was accepted.
        std::fs::read_to_string(snapshot_path(ctx, env))
            .ok()
            .as_deref(),
        taken(ctx, env).as_deref(),
    ))
}

/// `host` (the folder's text) against the env's `copy`. The env changed its copy only when
/// it is neither the `accepted` text nor the one last copied in (`taken`): a copy the CLI
/// wrote itself, which was never accepted because it didn't parse, is not the env's edit.
fn compare_copies(
    host: &str,
    copy: Option<&str>,
    accepted: Option<&str>,
    taken: Option<&str>,
) -> FolderCopy {
    if copy == Some(host) {
        FolderCopy::Same
    } else if copy.is_none() || copy == accepted || copy == taken {
        FolderCopy::Newer(host.to_string())
    } else {
        FolderCopy::Both {
            folder: host.to_string(),
            env: copy.unwrap_or_default().to_string(),
        }
    }
}

/// Take the folder's umpio.toml into the env when it changed there since the env took its copy:
/// on `up` after a yes, with `umpio project apply` at once. Where the env's copy stands
/// against it (the env changed it too, or the user kept it), a terminal is asked which to go
/// on with and nothing is overwritten without one. The text taken, if any; either way the
/// copy the env then has is reviewed as any other. `running`: whether its dev container runs.
pub fn take_from_folder(
    ctx: &Ctx,
    env: &str,
    take: Take,
    running: impl FnOnce() -> bool,
) -> Result<Option<String>> {
    let (folder, copy) = match folder_copy(ctx, env, running)? {
        FolderCopy::Same => return Ok(None),
        FolderCopy::Newer(folder) => (folder, None),
        FolderCopy::Both { folder, env } => (folder, Some(env)),
    };
    let took = |text: String| -> Result<Option<String>> {
        write_env(ctx, env, &text)?;
        set_taken(ctx, env, &text)?;
        remove(&kept_path(ctx, env))?;
        println!("took {FILE} from your folder into the env");
        Ok(Some(text))
    };
    let step = copy_step(
        take,
        copy.is_some(),
        kept(ctx, env, &folder),
        crate::prompt::interactive(),
    );
    match step {
        CopyStep::Take => took(folder),
        CopyStep::Quiet => Ok(None),
        CopyStep::Confirm => {
            if crate::prompt::confirm(&format!(
                "{FILE} in your folder changed since the env took its copy, which is \
                     the one umpio reads. Take yours into the env?"
            )) {
                took(folder)
            } else {
                Ok(None)
            }
        }
        CopyStep::NoteNewer => {
            out!(
                "note: {FILE} in your folder changed since the env took its copy: \
                 `umpio project apply -e {env}` takes it in"
            );
            Ok(None)
        }
        CopyStep::Note => {
            out_text!("{}", both_note(env, false));
            Ok(None)
        }
        CopyStep::Ask => {
            let committed = committed_in_env(ctx, env);
            let mut choice = crate::wizard::pick_copy(copy_rows(committed, true))?;
            if choice == Some(CopyChoice::Diff) {
                // A kept copy is the accepted one by now: read it as it is.
                let copy = match copy {
                    Some(copy) => copy,
                    None => read_env(ctx, env)?.unwrap_or_default(),
                };
                for line in copy_diff(&copy, &folder) {
                    println!("  {line}");
                }
                choice = crate::wizard::pick_copy(copy_rows(committed, false))?;
            }
            match choice {
                Some(CopyChoice::Folder) => took(folder),
                Some(CopyChoice::Env) => {
                    write_private(&kept_path(ctx, env), sha(&folder).as_bytes())?;
                    out!("kept the env's {FILE} (`umpio project apply -e {env}` asks again)");
                    Ok(None)
                }
                _ => {
                    out_text!("{}", both_note(env, true));
                    Ok(None)
                }
            }
        }
    }
}

/// What is said when both copies changed and neither was chosen: later on a terminal
/// (`asked`), or without one, where each choice has its command.
fn both_note(env: &str, asked: bool) -> String {
    let what =
        format!("note: {FILE} changed in your folder and in the env; the env's copy is read");
    if asked {
        format!("{what} (`umpio project apply -e {env}` asks again)")
    } else {
        format!(
            "{what}\n  compare them:        `umpio pull -e {env}`\n  \
             take your folder's:  `umpio project apply -e {env} --from-folder`"
        )
    }
}

/// Where to fix a umpio.toml that doesn't parse: in the folder, when the env's copy is the
/// text taken from there.
fn invalid_hint(env: &str, text: Option<&str>, taken: Option<&str>) -> String {
    if text.is_some() && text == taken {
        format!("; fix it in your folder, and `umpio up -e {env}` offers to take it in")
    } else {
        String::new()
    }
}

/// The env still holds the text that was just taken from the folder: only that text was
/// meant to be reviewed and applied, and code in the env can write the file in between.
pub fn taken_intact(took: Option<&str>, read: Option<&str>) -> bool {
    took.is_none() || took == read
}

/// On `up`: let the user decide on a umpio.toml the workspace changed. Never applies anything
/// without a yes on a terminal. Whether the user applied a change.
pub fn review(ctx: &Ctx, env: &str) -> Result<bool> {
    // `up` reviews once its dev container runs.
    take_from_folder(ctx, env, Take::Asking, || true)?;
    let e = Env::new(ctx, env);
    let st = status_of(&e, true)?;
    let text = st.text.as_deref().unwrap_or_default();
    match st.state {
        State::Invalid => crate::progress::warn(&format!(
            "the project's {FILE} is not applied: {}{}",
            st.error.as_deref().unwrap_or_default(),
            invalid_hint(env, st.text.as_deref(), taken(ctx, env).as_deref())
        )),
        State::Removed => out!(
            "note: the project no longer has {FILE}; its accepted settings still apply \
             (`umpio project ignore -e {env}` drops them)"
        ),
        // Only formatting or comments changed, or the file sets nothing: nothing is granted.
        State::Accepted | State::New
            if accepts_unasked(st.state, || e.accepted().map(|(t, _)| t.clone()), text) =>
        {
            accept(ctx, env, text)?;
        }
        State::New => {
            println!(
                "\nthe project's {FILE}, not applied (written in the repository, so review it):"
            );
            print_entries(&st.current, "  ");
            if crate::prompt::confirm("Apply these settings to this env?") {
                accept(ctx, env, text)?;
                head!("applied");
                return Ok(true);
            }
            if crate::prompt::interactive() {
                set_declined(ctx, env, Some(sha(text)))?;
                out!("not applied (`umpio project apply -e {env}` applies it later)");
            } else {
                out!("not applied: run `umpio project apply -e {env}` to review and apply");
            }
        }
        State::Changed => {
            println!("the project's {FILE} changed (written in the repository, so review it):");
            if st.diff.is_empty() {
                println!("  settings changed in a way this summary can't show; read {FILE}");
            }
            for l in &st.diff {
                println!("  {l}");
            }
            if crate::prompt::confirm("Apply these settings to this env?") {
                accept(ctx, env, text)?;
                head!("applied");
                return Ok(true);
            }
            if crate::prompt::interactive() {
                set_declined(ctx, env, Some(sha(text)))?;
                out!(
                    "kept the previous settings (`umpio project apply -e {env}` applies it later)"
                );
            } else {
                out!("not applied: run `umpio project apply -e {env}` to review and apply");
            }
        }
        State::Accepted | State::None | State::Declined | State::Unread => {}
    }
    Ok(false)
}

/// Accept `reviewed`, the umpio.toml text the user reviewed, and apply it to the env if it
/// runs. Whether it applied now; otherwise the next `up` applies it.
pub fn apply(ctx: &Ctx, env: &str, reviewed: &str) -> Result<bool> {
    accept(ctx, env, reviewed)?;
    if ctx.rt.container_state(&names::dev(env)).as_deref() != Some("running") {
        return Ok(false);
    }
    crate::env::up(
        ctx,
        env,
        &UpOptions {
            quiet: true,
            ..Default::default()
        },
    )?;
    Ok(true)
}

/// Stop applying the project's umpio.toml; its current text isn't offered again.
pub fn ignore(ctx: &Ctx, env: &str) -> Result<()> {
    let st = status(ctx, env)?;
    forget(ctx, env, st.text.as_deref())?;
    sync::reapply(ctx, env)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::*;

    #[test]
    fn a_folder_copy_changed_only_on_this_machine_is_taken_in() {
        let (old, new) = ("presets = [\"npm\"]\n", "presets = [\"pypi\"]\n");
        assert_eq!(
            compare_copies(old, Some(old), Some(old), None),
            FolderCopy::Same
        );
        assert_eq!(
            compare_copies(new, Some(old), Some(old), None),
            FolderCopy::Newer(new.into())
        );
        assert_eq!(
            compare_copies(new, None, None, None),
            FolderCopy::Newer(new.into())
        );
        // Changed in the env too (a `git pull` there): neither wins.
        assert_eq!(
            compare_copies(new, Some("ports = [3000]\n"), Some(old), None),
            FolderCopy::Both {
                folder: new.into(),
                env: "ports = [3000]\n".into()
            }
        );
    }

    #[test]
    fn a_copy_that_stands_against_the_folders_is_asked_about_and_never_overwritten_unasked() {
        // Both changed. `up`:
        assert_eq!(copy_step(Take::Asking, true, false, true), CopyStep::Ask);
        assert_eq!(copy_step(Take::Asking, true, false, false), CopyStep::Note);
        // Kept over this folder text before: `up` doesn't ask again.
        assert_eq!(copy_step(Take::Asking, true, true, true), CopyStep::Quiet);
        assert_eq!(copy_step(Take::Asking, true, true, false), CopyStep::Quiet);
        // `umpio project apply` asks whatever was kept, and takes nothing without a terminal.
        assert_eq!(copy_step(Take::Newer, true, true, true), CopyStep::Ask);
        assert_eq!(copy_step(Take::Newer, true, false, false), CopyStep::Note);

        // The kept copy was accepted since, so only the folder's counts as changed: the
        // choice still holds. `up` is quiet, and `project apply` asks, not overwrites.
        assert_eq!(copy_step(Take::Asking, false, true, true), CopyStep::Quiet);
        assert_eq!(copy_step(Take::Asking, false, true, false), CopyStep::Quiet);
        assert_eq!(copy_step(Take::Newer, false, true, true), CopyStep::Ask);
        assert_eq!(copy_step(Take::Newer, false, true, false), CopyStep::Note);

        // A folder copy the env left alone, as ever.
        assert_eq!(
            copy_step(Take::Asking, false, false, true),
            CopyStep::Confirm
        );
        assert_eq!(
            copy_step(Take::Asking, false, false, false),
            CopyStep::NoteNewer
        );
        assert_eq!(copy_step(Take::Newer, false, false, false), CopyStep::Take);

        // Only `--from-folder` overwrites a copy that stands, unasked.
        for (both, kept) in [(true, false), (true, true), (false, true), (false, false)] {
            assert_eq!(copy_step(Take::Folder, both, kept, false), CopyStep::Take);
            assert_eq!(copy_step(Take::Folder, both, kept, true), CopyStep::Take);
        }
    }

    #[test]
    fn a_umpio_toml_that_doesnt_parse_is_fixed_where_it_came_from() {
        let broken = "repose = []\n";
        assert_eq!(
            invalid_hint("web", Some(broken), Some(broken)),
            "; fix it in your folder, and `umpio up -e web` offers to take it in"
        );
        // The env's own text (a `git pull` there, the sandbox), or nothing taken: no hint.
        assert_eq!(invalid_hint("web", Some(broken), Some("ports = [1]\n")), "");
        assert_eq!(invalid_hint("web", Some(broken), None), "");
        assert_eq!(invalid_hint("web", None, None), "");
    }

    #[test]
    fn only_the_text_taken_from_the_folder_is_applied_after_taking_it() {
        let taken = "presets = [\"npm\"]\n";
        assert!(taken_intact(Some(taken), Some(taken)));
        // Swapped in the env between the write and the read, or gone.
        assert!(!taken_intact(
            Some(taken),
            Some("presets = [\"npm\", \"pypi\"]\n")
        ));
        assert!(!taken_intact(Some(taken), None));
        // Nothing was taken: whatever is there is reviewed as usual.
        assert!(taken_intact(None, Some(taken)));
        assert!(taken_intact(None, None));
    }

    #[test]
    fn the_committed_check_runs_nothing_of_the_repositorys_and_reads_ignored_as_not() {
        for needs in [
            "core.fsmonitor=false",
            "ls-files --error-unmatch -- umpio.toml",
            "--no-ext-diff",
            "--no-textconv",
        ] {
            assert!(COMMITTED.contains(needs), "{needs}");
        }
        assert!(!COMMITTED.contains("git status"));
    }

    #[test]
    fn the_question_offers_the_envs_copy_first_and_says_whether_it_is_committed() {
        let rows = copy_rows(None, true);
        let choices: Vec<_> = rows.iter().map(|r| r.0).collect();
        assert_eq!(
            choices,
            [CopyChoice::Env, CopyChoice::Folder, CopyChoice::Diff]
        );
        assert_eq!(rows[0].1, "Keep the env's (recommended)");
        assert_eq!(rows[0].2, "it may hold work not pulled yet");
        assert_eq!(rows[1].2, "overwrites the env's copy");
        assert!(
            copy_rows(Some(true), true)[0]
                .2
                .ends_with("; committed in the env")
        );
        assert!(
            copy_rows(Some(false), true)[0]
                .2
                .ends_with("; not committed in the env")
        );
        // After the differences were shown they aren't offered again.
        assert_eq!(copy_rows(None, false).len(), 2);

        assert_eq!(read_committed("committed\n"), Some(true));
        assert_eq!(read_committed("uncommitted\n"), Some(false));
        assert_eq!(read_committed(""), None);
        assert_eq!(read_committed("committed\nuncommitted\n"), None);
    }

    #[test]
    fn the_comparison_marks_each_sides_lines_escapes_them_and_is_capped() {
        let env = "presets = [\"npm\"]\nports = [3000]\n";
        let folder = "presets = [\"npm\"]\nports = [8080]\n[repos.web]\n";
        assert_eq!(
            copy_diff(env, folder),
            [
                "- the env's   + your folder's",
                "  presets = [\"npm\"]",
                "- ports = [3000]",
                "+ ports = [8080]",
                "+ [repos.web]",
            ]
        );
        // What the sandbox wrote can't move the cursor or color the terminal.
        let shown = copy_diff("a = \"\x1b[31mred\"\n", "a = 1\n");
        assert!(shown.iter().all(|l| !l.contains('\x1b')), "{shown:?}");
        let long: String = (0..500).map(|i| format!("k{i} = 1\n")).collect();
        let capped = copy_diff(&long, "");
        assert_eq!(capped.len(), DIFF_LINES + 2);
        assert_eq!(capped.last().unwrap(), "… 300 more lines");
        // A text of nothing but line ends is within the byte cap: its lines are capped too.
        let blank = "\n".repeat(MAX_BYTES);
        assert_eq!(copy_diff(&blank, &blank).len(), DIFF_LINES + 2);
    }

    #[test]
    fn without_a_terminal_each_choice_has_its_command() {
        assert_eq!(
            both_note("web", false),
            "note: umpio.toml changed in your folder and in the env; the env's copy is read\n  \
             compare them:        `umpio pull -e web`\n  \
             take your folder's:  `umpio project apply -e web --from-folder`"
        );
        assert!(
            both_note("web", false)
                .lines()
                .all(|l| l.chars().count() <= 80)
        );
        assert!(both_note("web", true).ends_with("(`umpio project apply -e web` asks again)"));
    }

    #[test]
    fn a_copy_umpio_took_from_the_folder_is_not_the_envs_change() {
        let accepted = "presets = [\"npm\"]\n";
        // Taken in with a typo, so never accepted; then fixed in the folder.
        let broken = "presets = [\"npm\"]\nrepose = []\n";
        let fixed = "presets = [\"npm\"]\n[repos.web]\nurl = \"acme/web\"\n";
        assert!(parse(broken).is_err());
        assert_eq!(
            compare_copies(fixed, Some(broken), Some(accepted), Some(broken)),
            FolderCopy::Newer(fixed.into())
        );
        // The same from the first `up`, with nothing accepted yet.
        assert_eq!(
            compare_copies(fixed, Some(broken), None, Some(broken)),
            FolderCopy::Newer(fixed.into())
        );
        // Still the taken text in the folder: nothing to take.
        assert_eq!(
            compare_copies(broken, Some(broken), Some(accepted), Some(broken)),
            FolderCopy::Same
        );
        // The env changed its copy after that: neither wins, as before.
        let edited = "presets = [\"npm\", \"pypi\"]\n";
        assert!(matches!(
            compare_copies(fixed, Some(edited), Some(accepted), Some(broken)),
            FolderCopy::Both { .. }
        ));
        // Without a record of what was taken, an unaccepted copy is the env's.
        assert!(matches!(
            compare_copies(fixed, Some(broken), Some(accepted), None),
            FolderCopy::Both { .. }
        ));
    }

    /// An env with a folder: whether it runs is asked once, by the caller, and `up`'s review
    /// (its dev container just started) asks the runtime only for the env's copy.
    #[cfg(unix)]
    #[test]
    fn a_review_reads_the_envs_copy_without_asking_whether_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = crate::sync::tests::running_env(d, "");
        let folder = d.join("web");
        std::fs::create_dir_all(&folder).unwrap();
        let text = "presets = [\"npm\"]\n";
        std::fs::write(folder.join(FILE), text).unwrap();
        let path = ctx.paths.env_config("e");
        let cfg = std::fs::read_to_string(&path).unwrap();
        let ws = format!("{cfg}[workspace]\ndir = '{}'\n", folder.display());
        std::fs::write(&path, ws).unwrap();
        crate::runtime::calls(d);
        let mut asked = 0;
        let copy = folder_copy(&ctx, "e", || {
            asked += 1;
            true
        });
        // The env holds no copy yet.
        assert_eq!(copy.unwrap(), FolderCopy::Newer(text.into()));
        assert_eq!(asked, 1);
        // Each read in the env is a script of many lines.
        let reads = |n: usize| {
            let calls = crate::runtime::calls(d);
            let execs = calls.iter().filter(|c| c.starts_with("exec ")).count();
            let looks = calls.iter().any(|c| c.contains("container inspect"));
            assert!(execs == n && !looks, "{calls:?}");
        };
        reads(1);
        review(&ctx, "e").unwrap();
        reads(2);
    }

    #[test]
    fn a_changed_umpio_toml_needs_a_fresh_yes_unless_it_sets_what_was_accepted() {
        let a = "presets = [\"npm\"]\n";
        let old = (a.to_string(), parse(a).unwrap());
        let state = |text: &str, declined: bool| {
            state_of(Some(&old), text, &parse(text).unwrap(), || declined)
        };
        let unasked = |s: State, text: &str| accepts_unasked(s, || Some(a.to_string()), text);
        assert_eq!(state(a, false), State::Accepted);
        assert!(!unasked(State::Accepted, a), "nothing new to accept");
        let commented = format!("# the team's settings\n{a}");
        assert_eq!(state(&commented, false), State::Accepted);
        assert!(unasked(State::Accepted, &commented));
        let wider = format!("{a}\n[[allow]]\nhost = \"docs.rs\"\n");
        assert_eq!(state(&wider, false), State::Changed);
        assert!(!unasked(State::Changed, &wider));
        assert_eq!(state(&wider, true), State::Declined);
        assert!(!unasked(State::Declined, &wider));
        // Never accepted: a file that sets nothing needs no yes; any setting does.
        let new = |text: &str| state_of(None, text, &parse(text).unwrap(), || false);
        for empty in ["", "# settings to come\n", "version = 1\n"] {
            assert_eq!(new(empty), State::New);
            assert!(accepts_unasked(State::New, || None, empty), "{empty:?}");
        }
        assert_eq!(new(a), State::New);
        assert!(!accepts_unasked(State::New, || None, a));
        assert!(!accepts_unasked(State::New, || None, "ports = [5173]\n"));
    }

    #[test]
    fn a_suggestion_is_written_in_place_never_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        write_host(dir.path(), "presets = [\"npm\"]\n").unwrap();
        write_host(dir.path(), "ports = [5173]\n").unwrap();
        assert_eq!(read_host(dir.path()).unwrap().unwrap(), "ports = [5173]\n");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            std::fs::create_dir(other.path().join("target")).unwrap();
            std::os::unix::fs::symlink(other.path().join("target"), other.path().join(FILE))
                .unwrap();
            assert!(write_host(other.path(), "x = 1\n").is_err());
        }
    }
}

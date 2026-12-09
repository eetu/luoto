//! `pull`, pulling on stop, and what an env's folders hold that no pull took.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};

use super::seeded_repos;
use crate::config::EnvFile;
use crate::env::{self, Ctx};
use crate::prompt::confirm;
use crate::state::EnvState;
use crate::{names, workspace};

/// What `pull` writes where (`workspace::pull_targets`), from the env's config.
pub fn pull_targets(
    ctx: &Ctx,
    name: &str,
    to: Option<PathBuf>,
    repo: Option<&str>,
) -> Result<Vec<workspace::PullTarget>> {
    let ws = env::workspace(ctx, name)?;
    let present = EnvState::load(&ctx.paths, name)?
        .map(|s| s.repos)
        .unwrap_or_default();
    workspace::pull_targets(&ws, to, repo, &present)
}

/// What `umpio pull` was asked for.
#[derive(Default)]
pub struct PullOpts<'a> {
    pub to: Option<&'a str>,
    pub repo: Option<&'a str>,
    pub include_risky: bool,
    pub include_git: bool,
    pub overwrite: bool,
    pub yes: bool,
}

pub fn pull(name: &str, o: PullOpts) -> Result<ExitCode> {
    let PullOpts {
        to,
        repo,
        include_risky,
        include_git,
        overwrite,
        yes,
    } = o;
    let take = workspace::Take {
        risky: include_risky,
        conflicts: overwrite,
    };
    let ctx = Ctx::load()?;
    let ws = EnvFile::load(&ctx.paths, name)?.cfg.workspace;
    if let Some(state) = crate::state::EnvState::load(&ctx.paths, name)? {
        crate::env::fill_agrees(name, &state, &ws)?;
    }
    if let Some(dir) = ws.dir.as_deref().filter(|_| ws.mount) {
        out!(
            "env `{name}` mounts {}: what it writes is there already",
            crate::ssh::tilde(&workspace::expand(dir))
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let (None, Some(url)) = (&ws.dir, &ws.url)
        && to.is_none()
    {
        bail!(
            "env `{name}` is cloned from {} and has no folder on this machine: `umpio pull --to \
             <new folder>` copies its files out (its work leaves by git push)",
            crate::text::display(url)
        );
    }
    crate::connect::ensure_running(&ctx, name)?;
    let _lock = crate::autopull::lock(&ctx.paths, name)?;
    let to = match to {
        Some(t) => {
            std::fs::create_dir_all(workspace::expand(t))?;
            let dest = workspace::canonical(t)?;
            workspace::check_pull_dest(&dest)?;
            // The env's files have no folder of theirs here, so they go somewhere new unless
            // you say otherwise: in a folder that holds other things, a file of theirs could
            // be one a tool of yours acts on.
            if ws.dir.is_none()
                && std::fs::read_dir(&dest)?.next().is_some()
                && !confirm(&format!(
                    "{} is not empty. Pull the env's files into it?",
                    dest.display()
                ))
            {
                bail!(
                    "nothing written: pick a new or empty folder (a folder with files in it \
                     needs a yes on a terminal)"
                );
            }
            Some(dest)
        }
        None => None,
    };
    let mut plans = Vec::new();
    let targets = pull_targets(&ctx, name, to, repo)?;
    let own: Vec<&str> = targets.iter().filter_map(|t| t.repo.as_deref()).collect();
    let left: Vec<&str> = targets
        .iter()
        .flat_map(|t| &t.skip)
        .map(String::as_str)
        .filter(|n| !own.contains(n))
        .collect();
    if !left.is_empty() {
        out!(
            "left out: {} (`umpio pull --repo <name>` brings one)",
            left.join(", ")
        );
    }
    for t in &targets {
        let plan = crate::progress::wait("comparing the env's files with yours", || {
            workspace::plan_pull(&ctx, name, t, include_git)
        })?;
        if let Some(r) = &plan.repo {
            head!("\nrepo {r}:");
        }
        workspace::describe(&plan, &mut std::io::stdout(), crate::style::out())?;
        plans.push(plan);
    }
    let changed = |p: &workspace::PullPlan| p.entries.iter().filter(|e| take.takes(e)).count();
    // What is the same on both sides is known from here on, written or not.
    let settle = |written: &[Vec<String>]| {
        for ((t, plan), w) in targets.iter().zip(&plans).zip(written) {
            workspace::settle(&ctx.paths, name, t, plan, w);
        }
    };
    let none = vec![Vec::new(); plans.len()];
    if plans.iter().all(|p| p.entries.is_empty()) {
        println!("nothing to pull");
        settle(&none);
        crate::autopull::reviewed(&ctx.paths, name);
        return Ok(ExitCode::SUCCESS);
    }
    let writable: usize = plans.iter().map(changed).sum();
    if writable == 0 {
        println!("nothing written:");
        let all = || plans.iter().flat_map(|p| &p.entries);
        let conflicts = all().filter(|e| e.conflict()).count();
        let risky = all().filter(|e| !e.conflict()).count();
        if risky > 0 {
            out!("  {risky} risky: `--include-risky` after reviewing them");
        }
        if conflicts > 0 {
            out!("  {conflicts} changed here too: `--overwrite` takes the env's");
        }
        settle(&none);
        // Looked at, which is what a run cut short waits for.
        crate::autopull::reviewed(&ctx.paths, name);
        return Ok(ExitCode::SUCCESS);
    }
    let dirs: Vec<String> = plans
        .iter()
        .filter(|p| changed(p) > 0)
        .map(|p| crate::ssh::tilde(std::path::Path::new(&p.dir)))
        .collect();
    if !yes
        && !confirm(&format!(
            "Write {writable} file(s) into {}?",
            dirs.join(", ")
        ))
    {
        return Err(crate::prompt::declined(
            "written",
            &format!("umpio pull -e {name} --yes"),
        ));
    }
    let (mut skipped, mut conflicts) = (0, 0);
    let mut written = Vec::new();
    let mut failed = Vec::new();
    for plan in &plans {
        let done = crate::progress::wait("writing", || workspace::apply_pull(plan, take));
        skipped += done.skipped;
        conflicts += done.conflicts;
        failed.extend(done.failed);
        if let Some(why) = done.unsynced {
            crate::progress::warn(&format!(
                "{} not synced to disk ({why}): a power cut now could lose what was written",
                plan.dir
            ));
        }
        written.push(done.written);
    }
    settle(&written);
    crate::autopull::reviewed(&ctx.paths, name);
    head!(
        "wrote {} file(s)",
        written.iter().map(Vec::len).sum::<usize>()
    );
    if skipped > 0 {
        out!("skipped {skipped} risky (review them, then `umpio pull -e {name} --include-risky`)");
    }
    if conflicts > 0 {
        out!(
            "kept {conflicts} of yours changed here too (`umpio pull -e {name} --overwrite` \
             takes the env's)"
        );
    }
    if failed.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    err!("{} file(s) not written:", failed.len());
    for (path, why) in failed.iter().take(30) {
        eprintln!(
            "  {} — {}",
            crate::text::display(path),
            crate::text::display(why)
        );
    }
    if failed.len() > 30 {
        eprintln!("  … and {} more", failed.len() - 30);
    }
    Ok(ExitCode::FAILURE)
}

/// `umpio pull --on-stop on|off`: whether every stop of the env first pulls its files into
/// its folders, with nobody reviewing them. Then the summary.
pub fn pull_on_stop(name: &str, on: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let mut f = EnvFile::load(&ctx.paths, name)?;
    let pull = format!("umpio pull -e {name}");
    if !on {
        let was = f.cfg.workspace.dangerously_pull_on_stop;
        if was {
            f.set_pull_on_stop(false)?;
            crate::autopull::turned_off(&ctx.paths, name);
        }
        let title = format!(
            "env `{name}` {} when it stops",
            if was {
                "no longer pulls"
            } else {
                "doesn't pull"
            }
        );
        let rows = [
            ("pull", format!("{pull} (reviewed)")),
            ("turn on", format!("umpio pull --on-stop on -e {name}")),
        ];
        block!("{}", crate::prompt::summary(&title, &rows));
        return Ok(ExitCode::SUCCESS);
    }
    let ws = &f.cfg.workspace;
    if ws.mount {
        bail!(
            "env `{name}` mounts its folder: what it writes is there already, so nothing pulls \
             when it stops (`umpio status -e {name}` shows the mount)"
        );
    }
    if !ws.has_folder() {
        bail!(
            "env `{name}` has no folder on this machine to pull into ({}): its work leaves by \
             git push, or `umpio pull --to <folder>`",
            match &ws.url {
                Some(url) => format!("it is cloned from {}", crate::text::display(url)),
                None => "a virtual workspace whose repos are all clones".to_string(),
            }
        );
    }
    let mut folders: Vec<String> = ws.dir.iter().cloned().collect();
    folders.extend(ws.repos.values().filter_map(|r| r.dir.clone()));
    let present = seeded_repos(&ctx, name);
    // A copy with no record of what it started from waits for one reviewed pull.
    let unbased = EnvState::load(&ctx.paths, name).ok().flatten().is_some()
        && workspace::pull_targets(ws, None, None, &present)
            .unwrap_or_default()
            .iter()
            .any(|t| t.home && t.base(&ctx.paths, name).is_none());
    f.set_pull_on_stop(true)?;
    if ctx.rt.is_running(&names::dev(name)) {
        crate::autopull::started(&ctx.paths, name);
    }
    let folders: Vec<String> = folders
        .iter()
        .map(|d| crate::ssh::tilde(&workspace::expand(d)))
        .collect();
    let mut rows = vec![
        ("into", folders.join(", ")),
        (
            "when",
            "`umpio down`, the idle stop, the UI's stop, a run's --down/--rm".to_string(),
        ),
        (
            "writes",
            "what the env changed and you didn't, with nobody reviewing it".to_string(),
        ),
        (
            "held back",
            "what tools here run by themselves, and files you changed too".to_string(),
        ),
        ("review", pull),
        ("turn off", format!("umpio pull --on-stop off -e {name}")),
    ];
    if unbased {
        rows.insert(
            1,
            (
                "first",
                "a reviewed pull that leaves nothing: its copy has no base yet".to_string(),
            ),
        );
    }
    let title = format!("env `{name}` pulls into your folder whenever it stops");
    block!("{}", crate::prompt::summary(&title, &rows));
    Ok(ExitCode::SUCCESS)
}

/// What running env `name` holds that its folder, and its repos' folders, don't have: for
/// each folder with something, what. Nothing for an env with no folder here.
pub fn unpulled(ctx: &Ctx, name: &str) -> Result<Vec<workspace::Unpulled>> {
    let ws = env::workspace(ctx, name)?;
    let targets = if ws.copied().is_some() {
        pull_targets(ctx, name, None, None)?
    } else {
        // Without a folder of its own, only its repos copied in from one have a folder.
        let mut all = Vec::new();
        for repo in seeded_repos(ctx, name) {
            if ws.repos.get(&repo).is_some_and(|r| r.dir.is_some()) {
                all.extend(pull_targets(ctx, name, None, Some(&repo))?);
            }
        }
        all
    };
    let _waiting = crate::progress::waiting("comparing the env's files with yours");
    let mut found = Vec::new();
    for t in &targets {
        let u = workspace::unpulled(ctx, name, t)?;
        if u.any() {
            found.push(u);
        }
    }
    Ok(found)
}

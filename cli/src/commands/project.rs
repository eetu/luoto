//! `project`: an env's umpio.toml reviewed, suggested and its needs shown.

use std::process::ExitCode;

use anyhow::{Result, bail};
use shared::identity::PROJECT_FILE;

use crate::config::EnvFile;
use crate::env::{Ctx, Env};
use crate::prompt::confirm;
use crate::{names, project, sync, workspace};

/// Show, accept or drop the project's umpio.toml settings for an env.
pub fn project(
    name: &str,
    apply: Option<project::Take>,
    forget: bool,
    yes: bool,
) -> Result<ExitCode> {
    let accept = apply.is_some();
    let ctx = Ctx::load()?;
    if forget {
        project::ignore(&ctx, name)?;
        out!("`{name}` no longer applies the project's {PROJECT_FILE}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut took = None;
    let dev_runs = || ctx.rt.is_running(&names::dev(name));
    let st = if let Some(take) = apply {
        took = project::take_from_folder(&ctx, name, take, dev_runs)?;
        // Asked anew: taking it may have asked a question.
        project::status(&ctx, name)?
    } else {
        let running = dev_runs();
        if let project::FolderCopy::Newer(_) = project::folder_copy(&ctx, name, || running)? {
            out!(
                "{PROJECT_FILE} in your folder changed since the env took its copy: `umpio project \
                 apply -e {name}` takes it in"
            );
        }
        project::status_of(&Env::new(&ctx, name), running)?
    };
    // What was taken is what is reviewed and applied, not what the env made of it since.
    if !project::taken_intact(took.as_deref(), st.text.as_deref()) {
        bail!(
            "{PROJECT_FILE} in `{name}` is no longer the text taken from your folder: something in \
             the env changed it meanwhile. Nothing is applied; `umpio project apply -e {name}` \
             reviews what is there"
        );
    }
    let show = |lines: &[(String, String)]| project::print_entries(lines, "  ");
    match st.state {
        project::State::None => println!("the project has no {PROJECT_FILE}"),
        project::State::Invalid => println!(
            "{}",
            crate::text::hang(
                &format!("the project's {PROJECT_FILE} is not applied: "),
                st.error.as_deref().unwrap_or(""),
                crate::text::columns()
            )
        ),
        project::State::Removed => {
            println!(
                "the project no longer has {PROJECT_FILE}; these accepted settings still apply:"
            );
            show(&st.accepted);
        }
        project::State::Accepted => {
            out!("{PROJECT_FILE} is accepted and applies to `{name}`:");
            show(&st.current);
        }
        project::State::Declined => {
            out!("{PROJECT_FILE} is ignored for `{name}` (this version):");
            show(&st.current);
        }
        project::State::Changed => {
            println!("{PROJECT_FILE} changed since you accepted it:");
            for l in &st.diff {
                println!("  {l}");
            }
        }
        project::State::New => {
            println!("{PROJECT_FILE} (not accepted; written in the repository, so review it):");
            show(&st.current);
        }
        project::State::Unread => {
            out!(
                "env `{name}` is not running, and its {PROJECT_FILE} is only in the env: `umpio up \
                 -e {name}` reads it"
            );
            if !st.accepted.is_empty() {
                println!("the accepted settings apply:");
                show(&st.accepted);
            }
        }
    }
    // Applying asks for them on a terminal (below); otherwise they are what to add.
    if !(accept && crate::prompt::interactive()) {
        crate::init::print_needs(name, &st.needs);
    }
    let pending = st.pending();
    if !accept {
        if pending {
            out!("apply:  `umpio project apply -e {name}`");
            if st.state != project::State::Declined {
                out!("ignore: `umpio project ignore -e {name}`");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let Some(text) = st.text.filter(|_| pending) else {
        return Ok(ExitCode::SUCCESS);
    };
    if !yes && !confirm("Apply these settings to this env?") {
        return Err(crate::prompt::declined(
            "applied",
            &format!("umpio project apply -e {name} --yes"),
        ));
    }
    let running = project::apply(&ctx, name, &text)?;
    if running {
        out!("applied to `{name}`");
    } else {
        out!("accepted; applies on `umpio up -e {name}`");
    }
    // Without a terminal, what they need was printed above.
    if crate::prompt::interactive()
        && crate::needs::ask(&ctx, name, crate::wizard::Mode::Missing)?
        && running
    {
        sync::reapply(&ctx, name)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Print a umpio.toml from the env's settings, or write it to the env's folder, or into the
/// running env for an env cloned from a remote (replacing one there only with `overwrite`,
/// after showing what changes).
pub fn project_suggest(name: &str, write: bool, overwrite: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let cfg = EnvFile::load(&ctx.paths, name)?.cfg;
    let accepted = project::accepted(&ctx, name).map(|(_, p)| p);
    let s = project::suggest(name, &cfg, accepted.as_ref())?;
    for l in &s.left_out {
        eprintln!("left out: {l}");
    }
    if !write {
        // Paths of approved requests came from the sandbox.
        print!("{}", crate::text::lines(&s.text));
        return Ok(ExitCode::SUCCESS);
    }
    if cfg.workspace.dir.is_none() && cfg.workspace.url.is_none() {
        bail!(
            "a virtual workspace has no {PROJECT_FILE} to write; `umpio project suggest -e {name}` \
             prints one for a repository of the team's"
        );
    }
    let (dir, path) = match &cfg.workspace.dir {
        Some(d) => {
            let dir = workspace::canonical(d)?;
            let path = dir.join(project::FILE).display().to_string();
            (Some(dir), path)
        }
        None => {
            if !ctx.rt.is_running(&names::dev(name)) {
                bail!(
                    "env `{name}` has its workspace only in the env, and it is stopped: \
                     `umpio up -e {name}` first"
                );
            }
            (
                None,
                format!("/workspace/{} in env `{name}`", project::FILE),
            )
        }
    };
    // A team's luoto.toml is read while there is no umpio.toml, and a write leaves it as it is.
    let old = match &dir {
        Some(d) => project::read_host(d)?.map(|text| {
            let read = crate::from_luoto::project_file(d);
            (read.display().to_string(), text)
        }),
        None => project::read_env_named(&ctx, name)?
            .map(|(file, text)| (format!("/workspace/{file} in env `{name}`"), text)),
    };
    if let Some((read, old)) = old {
        match project::parse(&old) {
            Ok(p) if p == s.config => {
                println!("{read} already has these settings");
                return Ok(ExitCode::SUCCESS);
            }
            Ok(p) => {
                println!("against {read}:");
                for l in project::diff(&p, &s.config) {
                    println!("  {l}");
                }
            }
            Err(e) => println!(
                "{read} doesn't parse: {}",
                crate::text::lines(&format!("{e:#}"))
            ),
        }
        if !overwrite {
            let what = if read == path {
                "replaces it (its comments too)".to_string()
            } else {
                format!("writes it, read in place of {read}, which stays")
            };
            bail!(
                "{path} not written: `umpio project suggest -e {name} --write --overwrite` {what}"
            );
        }
    }
    match &dir {
        Some(d) => project::write_host(d, &s.text)?,
        None => project::write_env(&ctx, name, &s.text)?,
    }
    println!("wrote {path}: review it, then commit it");
    Ok(ExitCode::SUCCESS)
}

/// `umpio project needs`: the `[needs]` questions again, and a running env takes the answers.
pub fn project_needs(name: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if crate::needs::ask(&ctx, name, crate::wizard::Mode::Change)? {
        sync::reapply(&ctx, name)?;
    }
    Ok(ExitCode::SUCCESS)
}

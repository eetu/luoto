//! Starting, stopping and removing envs, and the changes that recreate one (`sudo`, `edit`).

use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use super::seeded_repos;
use crate::config::{self, EnvFile};
use crate::env::{self, Ctx, Env, UpOptions};
use crate::prompt::confirm;
use crate::{disk, machine, names, sync};

/// `umpio sudo on|off`: whether env `name`'s user may become root. `on` is written only over
/// a `false` below the env's own file (config.toml's or its umpio.toml's); its dev container
/// keeps what it was made with until `up --recreate`.
pub fn sudo(name: &str, on: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if !on && !env::sudo_off_enforced(&ctx.rt) {
        bail!("{}", env::SUDO_OFF_ON_APPLE);
    }
    let mut f = EnvFile::load(&ctx.paths, name)?;
    let below_off = ctx.global.sudo == Some(false)
        || crate::project::accepted(&ctx, name).is_some_and(|(_, p)| p.sudo == Some(false));
    f.set_sudo(if on {
        below_off.then_some(true)
    } else {
        Some(false)
    })?;
    let mut rows: Vec<(&str, String)> = Vec::new();
    if !on {
        rows.push(("packages", "only the installs you approve".into()));
    }
    // A container made the other way takes it only when made anew.
    if env::made_without_sudo(&ctx.rt, name) == Some(on) {
        rows.push(("applies", format!("umpio up -e {name} --recreate")));
    }
    let (other, title) = if on {
        ("off", format!("env `{name}` has sudo"))
    } else {
        (
            "on",
            format!("env `{name}` has sudo off: no root for its user"),
        )
    };
    rows.push((
        if on { "turn off" } else { "turn on" },
        format!("umpio sudo {other} -e {name}"),
    ));
    block!("{}", crate::prompt::summary(&title, &rows));
    Ok(ExitCode::SUCCESS)
}

pub fn up(name: &str, selftest: bool, recreate: bool, quiet: bool) -> Result<ExitCode> {
    up_env(&Ctx::load()?, name, selftest, recreate, quiet)?;
    Ok(ExitCode::SUCCESS)
}

fn up_env(ctx: &Ctx, name: &str, selftest: bool, recreate: bool, quiet: bool) -> Result<()> {
    if recreate {
        env::remove_dev(ctx, name)?;
    }
    env::up(
        ctx,
        name,
        &UpOptions {
            no_selftest: !selftest,
            quiet,
            ..Default::default()
        },
    )
}

/// `f` on each of `envs`, its error printed as it fails; one that fails leaves the rest to go.
/// The ones that failed.
fn each_env(envs: &[String], mut f: impl FnMut(&str) -> Result<()>) -> Vec<String> {
    let mut failed = Vec::new();
    for name in envs {
        if let Err(e) = f(name) {
            crate::progress::error(&format!(
                "`{name}`: {}",
                crate::text::lines(&format!("{e:#}"))
            ));
            failed.push(name.clone());
        }
    }
    failed
}

/// The end of a command on several envs: which failed, and a failing exit code if any did.
fn each_env_result(verb: &str, total: usize, failed: &[String]) -> ExitCode {
    if failed.is_empty() {
        return ExitCode::SUCCESS;
    }
    eprintln!();
    crate::progress::error(&format!(
        "{verb} failed for {} of {total} env(s): {}",
        failed.len(),
        failed.join(", ")
    ));
    ExitCode::FAILURE
}

/// Every env up, asking nothing: what an env needs from you is printed instead, for
/// `umpio up -e <env>` to ask.
pub fn up_all(selftest: bool, recreate: bool, quiet: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let envs = config::list_envs(&ctx.paths)?;
    if envs.is_empty() {
        out!("no envs yet: `umpio init` in a project folder, or `umpio init <new-folder>`");
        return Ok(ExitCode::SUCCESS);
    }
    crate::prompt::never_ask();
    let mut first = true;
    let failed = each_env(&envs, |name| {
        println!("{}== {name} ==", if first { "" } else { "\n" });
        first = false;
        up_env(&ctx, name, selftest, recreate, quiet)
    });
    Ok(each_env_result("up", envs.len(), &failed))
}

/// Stop every env that runs; the vault keeps running.
pub fn down_all() -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if machine::stopped(&ctx.rt) {
        println!("no env is running (umpio's VM is stopped)");
        return Ok(ExitCode::SUCCESS);
    }
    let states = ctx.rt.states()?;
    let running: Vec<String> = config::list_envs(&ctx.paths)?
        .into_iter()
        .filter(|e| states.running(&names::dev(e)) || states.running(&names::gate(e)))
        .collect();
    if running.is_empty() {
        println!("no env is running");
        return Ok(ExitCode::SUCCESS);
    }
    let mut incomplete = false;
    let failed = each_env(&running, |name| {
        let stopped = crate::autopull::stop(&ctx, name, crate::autopull::Why::Down, false)?;
        out!("env `{name}` stopped");
        if let Some(r) = &stopped.report {
            r.print(&mut std::io::stdout(), crate::style::out(), 30);
            incomplete |= r.incomplete();
        }
        Ok(())
    });
    crate::watch::spawn(&ctx);
    if failed.is_empty() && incomplete {
        return Ok(ExitCode::from(crate::autopull::INCOMPLETE));
    }
    Ok(each_env_result("down", running.len(), &failed))
}

/// `umpio down`'s exit code: [`autopull::INCOMPLETE`] when the stop pulled and something the
/// env holds didn't land, so a job doesn't take the folder for done.
fn down_code(stopped: &crate::autopull::Stopped) -> ExitCode {
    match &stopped.report {
        Some(r) if r.incomplete() => ExitCode::from(crate::autopull::INCOMPLETE),
        _ => ExitCode::SUCCESS,
    }
}

/// `umpio down`: stop the env, its files pulled into its folder first when its own file
/// says so (`autopull::stop`). `idle` is the watcher's stop, whose output is its log.
pub fn down(name: &str, idle: bool) -> Result<ExitCode> {
    use crate::autopull::{self, Why};
    let ctx = Ctx::load()?;
    // A pull still owed to its folder is done from its volume, VM started for it.
    let owed = autopull::on(&ctx.paths, name) && autopull::Pending::load(&ctx.paths, name).owed();
    if machine::stopped(&ctx.rt) && !owed {
        out!("env `{name}` is not running (umpio's VM is stopped)");
        return Ok(ExitCode::SUCCESS);
    }
    if idle {
        let stopped = autopull::stop(&ctx, name, Why::Idle, false)?;
        if let Some(r) = &stopped.report {
            r.print(&mut std::io::stdout(), crate::style::out(), 10);
        }
        return Ok(down_code(&stopped));
    }
    // While its dev container still runs, to name its build folders.
    disk::hint_growth(&ctx, name);
    let stopped = autopull::stop(&ctx, name, Why::Down, false)?;
    if stopped.was_running {
        out!("env `{name}` stopped");
    } else {
        out!("env `{name}` was not running");
    }
    if let Some(r) = &stopped.report {
        r.print(&mut std::io::stdout(), crate::style::out(), 30);
    }
    // The VM stays up for a quick `up`; the watcher stops it after `idle_stop` without envs.
    crate::watch::spawn(&ctx);
    Ok(down_code(&stopped))
}

pub fn rm(name: &str, yes: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    config::validate_name(name)?;
    let cfg = ctx.paths.env_config(name);
    if !cfg.exists() {
        return Err(config::no_env(name));
    }
    let e = Env::new(&ctx, name);
    let ws = e.file().ok().map(|f| &f.workspace);
    // An env cloned from a remote has no folder: what isn't pushed exists only in the env.
    let url = ws.and_then(|w| w.url.clone().filter(|_| w.dir.is_none()));
    let say = |line: String| out_text!("{}", crate::text::wrap(&line, "", crate::text::columns()));
    if let Some(url) = &url {
        say(format!(
            "`{name}` is cloned from {}: its work exists only in the env, unless pushed",
            crate::text::display(url)
        ));
    }
    if ws.is_some_and(|w| w.dir.is_none() && w.url.is_none()) {
        say(format!(
            "`{name}` is a virtual workspace: what is only in its /workspace, and its clones' \
             work unless pushed, goes with it"
        ));
    }
    // A mounted folder is this machine's own, with its repos: none of it goes.
    let mounted = ws.and_then(|w| w.dir.as_deref().filter(|_| w.mount));
    let repos = seeded_repos(&ctx, name);
    if mounted.is_none() && ctx.rt.is_running(&names::dev(name)) {
        match crate::repos::unpushed(&ctx, name, &repos) {
            Ok(found) if found.is_empty() => {}
            Ok(found) => {
                out!("Work in `{name}` that no remote has:");
                for w in found {
                    println!("  {w}");
                }
            }
            Err(e) => println!(
                "  git status failed in the env: {}",
                crate::text::lines(&format!("{e:#}"))
            ),
        }
    } else if mounted.is_none() && (url.is_some() || !repos.is_empty()) {
        say(format!(
            "env `{name}` is not running: after `umpio up -e {name}`, `umpio rm` names the repos \
             with work no remote has"
        ));
    }
    let question = match mounted {
        Some(dir) => format!(
            "Delete env `{name}` with its home and config? Its folder {} stays as it is",
            crate::text::display(dir)
        ),
        None => format!(
            "Delete env `{name}` with its workspace, home and config? Work not pushed or pulled \
             (`umpio pull`) is lost"
        ),
    };
    if !yes && !confirm(&question) {
        return Err(crate::prompt::declined(
            "removed",
            &format!("umpio rm -e {name} --yes"),
        ));
    }
    let sent = crate::shares::sent_from(&ctx.paths, name);
    // The envs it received from: their `sandbox status` stops naming it as a receiver.
    let sources: Vec<String> = EnvFile::load(&ctx.paths, name)
        .map(|f| {
            f.cfg
                .shares
                .values()
                .filter_map(|s| s.source().ok()?.env().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    remove_env(&ctx, name)?;
    out!("env `{name}` removed");
    let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
    crate::shares::write_views(&ctx, &sources);
    for (env, share) in sent {
        say(format!(
            "env `{env}` had share `{share}` from it, which has no source now \
             (`umpio share rm -e {env} {share}` removes it)"
        ));
    }
    Ok(ExitCode::SUCCESS)
}

/// The work in running env `name` that no remote has, as `umpio rm` names it: `/workspace`
/// and each of its repos.
pub fn unpushed(ctx: &Ctx, name: &str) -> Result<Vec<crate::repos::Unpushed>> {
    crate::repos::unpushed(ctx, name, &seeded_repos(ctx, name))
}

/// Remove env `name`: its containers and volumes, its host key and its config file, with the
/// older formats of it kept beside it.
pub fn remove_env(ctx: &Ctx, name: &str) -> Result<()> {
    // Volumes live in the VM, which may have stopped on idle; a deleted VM took them along.
    if machine::gone(&ctx.rt) {
        env::forget(ctx, name)?;
    } else {
        env::ensure_vm(ctx)?;
        env::remove(ctx, name)?;
    }
    crate::ssh::forget_host_key(ctx, name)?;
    std::fs::remove_file(ctx.paths.env_config(name))?;
    for old in old_formats(&ctx.paths, name) {
        let _ = std::fs::remove_file(old);
    }
    crate::ssh::write_config(ctx)?;
    Ok(())
}

/// The older formats of env `name`'s file kept beside it (`<name>.toml.v1`).
fn old_formats(paths: &crate::paths::Paths, name: &str) -> Vec<std::path::PathBuf> {
    let prefix = format!("{name}.toml.v");
    std::fs::read_dir(paths.envs_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name().to_str().is_some_and(|f| {
                f.strip_prefix(&prefix)
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .map(|e| e.path())
        .collect()
}

pub fn reset_home(name: &str, yes: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    config::validate_name(name)?;
    if !ctx.paths.env_config(name).exists() {
        return Err(config::no_env(name));
    }
    if !yes
        && !confirm(&format!(
            "Discard the home of `{name}`: dotfiles, shell history, agents' logins and state, \
             toolchains? The workspace stays"
        ))
    {
        return Err(crate::prompt::declined(
            "discarded",
            &format!("umpio reset-home -e {name} --yes"),
        ));
    }
    let running = ctx.rt.is_running(&names::dev(name));
    if !env::reset_home(&ctx, name)? {
        out!("env `{name}` has no home yet: nothing to discard");
        return Ok(ExitCode::SUCCESS);
    }
    out!("discarded the home of `{name}`");
    if running {
        // Back as it was, with its agents and toolchains installed anew.
        env::up(&ctx, name, &UpOptions::default())?;
    } else {
        out!("`umpio up -e {name}` starts it with a fresh home");
    }
    Ok(ExitCode::SUCCESS)
}

fn open_editor(path: &std::path::Path) -> Result<()> {
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| {
            if cfg!(windows) {
                "notepad".into()
            } else {
                "vi".into()
            }
        });
    let status = std::process::Command::new(&editor)
        .arg(path)
        .status()
        .with_context(|| format!("run {editor}"))?;
    if !status.success() {
        bail!("editor exited with {status}");
    }
    Ok(())
}

pub fn edit(name: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let path = ctx.paths.env_config(name);
    if !path.exists() {
        return Err(config::no_env(name));
    }
    let before = env::plan(&ctx, name).ok();
    open_editor(&path)?;
    let p = match sync::reapply(&ctx, name)? {
        Some(p) => {
            head!("applied ({} rules)", p.compiled.policy.rules.len());
            if before.is_none_or(|b| needs_recreate(&b, &p)) {
                out!(
                    "the dev container keeps its image, ports, isolation, sudo and resources \
                     until `umpio up -e {name} --recreate`"
                );
            }
            p
        }
        None => {
            let p = env::plan(&ctx, name)?;
            println!("config is valid ({} rules)", p.compiled.policy.rules.len());
            p
        }
    };
    for w in p.compiled.notes() {
        crate::progress::warn(&w);
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether going from `before` to `after` changes what the dev container is made with.
fn needs_recreate(before: &env::Plan, after: &env::Plan) -> bool {
    made_with(&before.image, &before.cfg) != made_with(&after.image, &after.cfg)
}

/// What of an env's image and config its dev container is made with.
fn made_with(
    image: &str,
    cfg: &config::EnvConfig,
) -> (
    String,
    Vec<u16>,
    Option<config::Isolation>,
    Option<bool>,
    config::Resources,
) {
    (
        image.to_string(),
        cfg.ports.clone(),
        cfg.isolation,
        cfg.sudo,
        cfg.resources.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::process::ExitCode;

    use anyhow::bail;

    use crate::config::{self};

    #[test]
    fn a_dev_container_is_made_anew_for_sudo_as_for_its_image() {
        let cfg = config::EnvConfig::default();
        let off = config::EnvConfig {
            sudo: Some(false),
            ..Default::default()
        };
        assert_eq!(made_with("i", &cfg), made_with("i", &cfg.clone()));
        assert_ne!(made_with("i", &cfg), made_with("i", &off));
        assert_ne!(made_with("i", &cfg), made_with("j", &cfg));
    }

    #[test]
    fn an_envs_older_formats_are_its_own_and_no_other_envs() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths {
            config: dir.path().to_path_buf(),
            data: dir.path().join("data"),
        };
        std::fs::create_dir_all(paths.envs_dir()).unwrap();
        for f in [
            "web.toml",
            "web.toml.v1",
            "web.toml.v12",
            "web.toml.vx",
            "webapp.toml.v1",
        ] {
            std::fs::write(paths.envs_dir().join(f), "").unwrap();
        }
        let mut found: Vec<String> = old_formats(&paths, "web")
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(found, ["web.toml.v1", "web.toml.v12"]);
    }

    #[test]
    fn one_env_failing_leaves_the_rest_to_go() {
        let envs: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        let mut tried = Vec::new();
        let failed = each_env(&envs, |n| {
            tried.push(n.to_string());
            if n == "b" {
                bail!("no");
            }
            Ok(())
        });
        assert_eq!(tried, envs);
        assert_eq!(failed, ["b"]);
        assert_eq!(each_env_result("up", 3, &failed), ExitCode::FAILURE);
        assert_eq!(each_env_result("up", 3, &[]), ExitCode::SUCCESS);
    }
}

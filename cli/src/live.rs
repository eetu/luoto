//! Live shares (`[live.<name>]`, `luoto share add --from`): a folder kept live in an env, from
//! another env's `/workspace` or a folder of this machine. luoto's background watcher relays
//! each change as it settles (`liverelay.rs`), so the receiving env's file watchers fire. It
//! lands at `/live/<name>`, in a volume of the receiving env's own; nothing it writes there
//! goes back. Only the receiving env's own file names one; `luoto import` leaves an archive's
//! out.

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

/// Where live shares are in the receiving env.
pub const IN_ENV: &str = "/live";

/// The folder of another env a live share reads unless it names one.
pub const DEFAULT_PATH: &str = "/workspace";

/// `[live.<name>]`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LiveShare {
    /// `<env>` or `<env>:/workspace/<folder>`, or a folder of this machine (`~/…`, `/…`).
    pub from: String,
    /// Globs for files `.gitignore` leaves out that cross anyway (a generated client).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Globs left out besides what `.gitignore` leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

/// Where a live share's files come from.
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

impl LiveShare {
    pub fn source(&self) -> Result<Source> {
        parse_from(&self.from)
    }
}

/// `--from`'s text as a source: a folder of this machine when it is a path, else an env and
/// the folder under its `/workspace`.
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

/// `[live]` as written: share names, sources that parse, globs without a NUL.
pub fn check_config(live: &BTreeMap<String, LiveShare>) -> Result<()> {
    for (name, s) in live {
        if !crate::shares::valid_name(name) {
            return Err(crate::shares::name_error(name).context("[live]"));
        }
        s.source().with_context(|| format!("[live.{name}] from"))?;
        if let Some(g) = s
            .include
            .iter()
            .chain(&s.exclude)
            .find(|g| g.contains('\0'))
        {
            bail!("[live.{name}]: the glob {} holds a NUL", display(g));
        }
    }
    Ok(())
}

/// Where share `name` is in the receiving env.
pub fn in_env(name: &str) -> String {
    format!("{IN_ENV}/{name}")
}

/// The name a share of `source` gets unless one is given: the env's, or its folder's.
pub fn default_name(source: &Source) -> String {
    match source {
        Source::Env { env, path } if path == DEFAULT_PATH => env.clone(),
        Source::Env { path, .. } => crate::shares::default_name(Path::new(path)),
        Source::Folder(p) => crate::shares::default_name(p),
    }
}

/// `luoto share add --from`: keep `from` live in env `env` at `/live/<name>`.
pub fn add(
    env: &str,
    from: &str,
    name: Option<&str>,
    include: &[String],
    exclude: &[String],
) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let source = parse_from(from)?;
    let name = name.map_or_else(|| default_name(&source), str::to_string);
    if !crate::shares::valid_name(&name) {
        return Err(crate::shares::name_error(&name));
    }
    let stored = match &source {
        Source::Env { env: src, path } => {
            if src == env {
                bail!("env `{env}` can't share its own folder with itself");
            }
            if !ctx.paths.env_config(src).exists() {
                bail!("no env `{src}` (`luoto list` lists them)");
            }
            if path == DEFAULT_PATH {
                src.clone()
            } else {
                format!("{src}:{path}")
            }
        }
        Source::Folder(p) => crate::shares::checked(&ctx.paths, &name, &p.to_string_lossy())?
            .to_string_lossy()
            .into_owned(),
    };
    let mut f = EnvFile::load(&ctx.paths, env)?;
    let taken =
        f.cfg.shares.contains_key(&name) || f.cfg.live.get(&name).is_some_and(|l| l.from != stored);
    if taken {
        bail!("env `{env}` has a share `{name}` already; `--name` gives this one another");
    }
    let had = f.cfg.live.contains_key(&name);
    if had {
        f.remove_from_table("live", &name)?;
    }
    let globs = |g: &[String]| {
        toml_edit::Value::Array(g.iter().map(String::as_str).collect::<toml_edit::Array>())
    };
    let mut values = vec![("from", toml_edit::Value::from(stored.as_str()))];
    if !include.is_empty() {
        values.push(("include", globs(include)));
    }
    if !exclude.is_empty() {
        values.push(("exclude", globs(exclude)));
    }
    f.set_in_tables(&["live", &name], values)?;
    write_views(&ctx, &[env, source.env().unwrap_or(env)]);
    let shown = parse_from(&stored)?.shown();
    let flows = match &source {
        Source::Env { env: src, .. } => {
            format!("from {src} to {env}; nothing written at {IN_ENV} goes back")
        }
        Source::Folder(_) => format!("from this machine to {env}; nothing goes back"),
    };
    block!(
        "{}",
        crate::prompt::summary(
            &format!("live share {name}"),
            &[
                ("from", shown),
                ("in the env", in_env(&name)),
                ("flows", flows),
                ("remove it", format!("luoto share rm -e {env} {name}")),
            ],
        )
    );
    let dev = crate::names::dev(env);
    if !ctx.rt.is_running(&dev) {
        out!("live from its next `luoto up -e {env}`");
    } else if !ctx.rt.exec_sh(&dev, crate::env::UID, "test -d /live") {
        out!(
            "the running env gets {IN_ENV} after `luoto up -e {env} --recreate` (its volumes are kept)"
        );
    }
    if let Source::Env { env: src, .. } = &source
        && !ctx.rt.is_running(&crate::names::dev(src))
    {
        out!("it waits for env `{src}` to run (`luoto up -e {src}`)");
    }
    Ok(ExitCode::SUCCESS)
}

/// Remove live share `name` from env `env`, and its folder from the running env; whether env
/// `env` had one.
pub fn rm(ctx: &Ctx, env: &str, name: &str) -> Result<bool> {
    let mut f = EnvFile::load(&ctx.paths, env)?;
    let source = f.cfg.live.get(name).and_then(|s| s.source().ok());
    if !f.remove_from_table("live", name)? {
        return Ok(false);
    }
    let from = source
        .as_ref()
        .and_then(Source::env)
        .unwrap_or(env)
        .to_string();
    write_views(ctx, &[env, &from]);
    let dev = crate::names::dev(env);
    if ctx.rt.is_running(&dev) {
        let _ = ctx
            .rt
            .run(crate::runtime::exec(&dev).user(crate::env::UID).argv([
                "rm",
                "-rf",
                "--",
                &in_env(name),
            ]));
    }
    out!(
        "removed live share `{name}` from env `{env}`; {} is gone from it",
        in_env(name)
    );
    Ok(true)
}

/// `luoto share sync` for live shares: list each again (or only `name`); whether any was.
pub fn rescan(ctx: &Ctx, env: &str, cfg: &EnvConfig, name: Option<&str>) -> Result<bool> {
    let names: Vec<&String> = cfg
        .live
        .keys()
        .filter(|n| name.is_none_or(|w| w == n.as_str()))
        .collect();
    for n in &names {
        crate::liverelay::request_rescan(&ctx.paths, env, n)?;
        out!("live share `{n}` is listed again");
    }
    Ok(!names.is_empty())
}

/// One line per live share env `env` receives, as `status` and `share list` show them.
pub fn lines(paths: &Paths, env: &str, cfg: &EnvConfig, running: bool) -> Vec<String> {
    let seen = crate::liverelay::statuses(paths, env);
    cfg.live
        .iter()
        .map(|(name, share)| {
            let from = share
                .source()
                .map(|s| s.shown())
                .unwrap_or_else(|_| share.from.clone());
            let state = match seen.iter().find(|s| &s.name == name) {
                _ if !running => "not syncing: the env isn't running".to_string(),
                None => "starting".to_string(),
                Some(s) => state_text(env, s),
            };
            format!("{name} from {}: {state}", display(&from))
        })
        .collect()
}

fn state_text(env: &str, s: &LiveStatus) -> String {
    let mut out = match s.state {
        State::Starting => "starting".to_string(),
        State::Listing => "listing".to_string(),
        State::Live => "live".to_string(),
        State::Waiting => format!("waiting for {0} (`luoto up -e {0}`)", s.from),
        State::NeedsRecreate => {
            return format!("needs `luoto up -e {env} --recreate` for {IN_ENV}");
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

/// Env `env`'s [`luoto_shared::live::View`], as JSON for `/run/luoto/live.json`.
pub fn view_json(paths: &Paths, env: &str) -> String {
    let receives = EnvFile::load(paths, env)
        .map(|f| {
            f.cfg
                .live
                .iter()
                .map(|(name, s)| luoto_shared::live::Received {
                    name: name.clone(),
                    from: s
                        .source()
                        .map(|s| s.shown())
                        .unwrap_or_else(|_| s.from.clone()),
                    path: in_env(name),
                })
                .collect()
        })
        .unwrap_or_default();
    let sends = sent_from(paths, env)
        .into_iter()
        .filter_map(|(to, name)| {
            let f = EnvFile::load(paths, &to).ok()?;
            match f.cfg.live.get(&name)?.source().ok()? {
                Source::Env { path, .. } => Some(luoto_shared::live::Sent { to, folder: path }),
                Source::Folder(_) => None,
            }
        })
        .collect();
    let view = luoto_shared::live::View { receives, sends };
    serde_json::to_string(&view).unwrap_or_default()
}

/// Bring `/run/luoto/live.json` up to date in the running envs among `envs`.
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
                "umask 022; cat > /run/luoto/live.json",
            ]),
            json.as_bytes(),
        );
    }
}

/// The live shares other envs receive from env `env`, as (receiving env, share name).
pub fn sent_from(paths: &Paths, env: &str) -> Vec<(String, String)> {
    let Ok(envs) = crate::config::list_envs(paths) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for other in envs.iter().filter(|e| *e != env) {
        let Ok(f) = EnvFile::load(paths, other) else {
            continue;
        };
        for (name, share) in &f.cfg.live {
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
    fn the_config_names_shares_and_their_sources_plainly() {
        let ok: BTreeMap<String, LiveShare> = [(
            "code".to_string(),
            LiveShare {
                from: "pipeline".into(),
                ..Default::default()
            },
        )]
        .into();
        assert!(check_config(&ok).is_ok());
        let bad_name: BTreeMap<String, LiveShare> = [(
            "Code".to_string(),
            LiveShare {
                from: "pipeline".into(),
                ..Default::default()
            },
        )]
        .into();
        assert!(check_config(&bad_name).is_err());
        let typo = toml::from_str::<LiveShare>("from = \"a\"\nexlude = [\"x\"]\n").unwrap_err();
        assert!(typo.to_string().contains("exlude"), "{typo}");
    }
}

//! Coding agents inside envs: install (through short-lived egress grants), link the sandbox
//! briefing into the agent's global instructions, register the sandbox MCP server, run.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::TimeDelta;
use shared::identity::PROJECT_FILE;
use shared::profiles;
use shared::provision::{Step, login_sh};

use crate::config::{EnvConfig, EnvFile, ProviderValue, Server};
use crate::connect::session;
use crate::env::{self, Ctx, UID};
use crate::logs::InstallLog;
use crate::provision::{self, Ahead, Batch, Ix, Ran};
use crate::runtime::exec;
use crate::state::EnvState;
use crate::text::sh_quote;
use crate::wizard::{Answer, Mode};
use crate::{autopull, events, names, secrets, servers, sync};
use sha2::{Digest, Sha256};

/// `umpio agent list`: the env's agents (its umpio.toml's included) and how each signs in.
pub fn list(env_name: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let cfg = env::layered(&ctx, env_name)?;
    if cfg.agents.is_empty() {
        let none = format!(
            "env `{env_name}` has no agents (`umpio agent add -e {env_name} <agent>`; \
             `umpio agent list --available` lists them)"
        );
        out_text!("{}", crate::text::wrap(&none, "", crate::text::columns()));
        return Ok(ExitCode::SUCCESS);
    }
    let width = crate::text::columns();
    let wide = cfg.agents.names().map(String::len).max().unwrap_or(0);
    for name in cfg.agents.names() {
        let Some(a) = profiles::agent(name) else {
            continue;
        };
        let how = match (current(&cfg, &a), starts_on(&cfg, &a)) {
            _ if a.providers.is_empty() => "needs no credential".to_string(),
            (_, Some((server, _))) => format!("starts on model server `{server}`"),
            (
                Some(Auth::Kind {
                    kind,
                    reference,
                    provider,
                }),
                None,
            ) => {
                let label = profiles::provider(&provider)
                    .and_then(|p| p.auth.get(&kind).map(|k| k.label.clone()))
                    .unwrap_or(kind);
                format!("{label} = {}", secrets::shown_ref(&reference))
            }
            (Some(Auth::LoginInside { .. }), None) => "logs in inside the env".to_string(),
            (None, None) => format!("no credential (`umpio agent auth -e {env_name} {name}`)"),
        };
        out_text!(
            "{}",
            crate::text::hang(&format!("  {name:<wide$}  "), &how, width)
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// `umpio agent list --available`: every known agent and model provider.
pub fn available() -> Result<ExitCode> {
    let width = crate::text::columns();
    // A name, then what it is, wrapped under itself.
    let row = |name: &str, wide: usize, what: String| {
        println!(
            "{}",
            crate::text::hang(&format!("  {name:<wide$}  "), &what, width)
        );
    };
    let wide = |names: &mut dyn Iterator<Item = &str>| names.map(str::len).max().unwrap_or(0);
    head!("agents:");
    let w = wide(&mut profiles::agent_names());
    for n in profiles::agent_names() {
        let a = profiles::agent(n).context("agent profile")?;
        row(
            n,
            w,
            format!("{} (providers: {})", a.description, a.providers.join(", ")),
        );
    }
    head!("\nproviders (an agent's credential: `umpio agent auth`):");
    let w = wide(&mut profiles::provider_names());
    for n in profiles::provider_names() {
        let p = profiles::provider(n).context("provider profile")?;
        let kinds: Vec<&str> = p.auth.keys().map(String::as_str).collect();
        row(
            n,
            w,
            format!("{} — {} via {}", p.description, p.host, kinds.join(" | ")),
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn profile(agent: &str) -> Result<profiles::Agent> {
    profiles::agent(agent)
        .with_context(|| format!("unknown agent `{agent}` (`umpio agent list --available`)"))
}

/// Whether the agent's command is on the dev user's login PATH.
fn installed(ctx: &Ctx, dev: &str, a: &profiles::Agent) -> bool {
    ctx.rt.exec_sh(
        dev,
        UID,
        &format!("command -v {} >/dev/null", sh_quote(&a.command)),
    )
}

/// How long an agent's install has read access to its install hosts.
pub const INSTALL_FOR: TimeDelta = TimeDelta::minutes(15);

/// Install `agent` in a running env unless it is there: grant its install hosts for
/// [`INSTALL_FOR`], run the install steps as the dev user, revoke the grants; then wire up
/// briefing and MCP. `up` calls it for the agents the config lists ([`ensure`]).
pub fn install(ctx: &Ctx, env_name: &str, agent: &str) -> Result<()> {
    let a = profile(agent)?;
    let dev = names::dev(env_name);
    if !installed(ctx, &dev, &a) && !a.install.is_empty() {
        let what = format!(
            "installing {} in `{env_name}` (temporary access: {})",
            a.description,
            a.install_hosts.join(", ")
        );
        let log = InstallLog::new(&ctx.paths, env_name);
        log.note(&what);
        let rules = crate::deps::install_rules(&[], &a.install_hosts);
        // `curl … | bash` fails with its download where the shell can say so.
        let script = format!(
            "(set -o pipefail) 2>/dev/null && set -o pipefail; {}",
            a.install.join(" && ")
        );
        let status = crate::progress::step(&what, || {
            sync::with_grants(
                ctx,
                env_name,
                &rules,
                INSTALL_FOR,
                &format!("installing {agent} (auto-revoked)"),
                || {
                    log.run(
                        &ctx.rt,
                        exec(&dev).user(UID).cwd("/workspace").login_sh(&script),
                    )
                },
            )
        })??;
        log.note(&if status.success() {
            format!("installed {agent}")
        } else {
            format!("installing {agent} failed ({status})")
        });
        if status.success() && !installed(ctx, &dev, &a) {
            bail!(
                "{agent} installed, but `{}` is not on the login PATH (~/.local/bin, mise shims)",
                a.command
            );
        }
        if !status.success() {
            bail!(
                "installing {agent} failed; {}",
                crate::logs::InstallLog::hint(env_name)
            );
        }
    }
    let e = env::Env::new(ctx, env_name);
    configure(
        ctx,
        env_name,
        e.layered()?,
        e.state()?,
        Some(agent),
        Write::All,
    )
    .map(drop)
}

/// How an agent's model API authenticates in an env.
#[derive(Clone, Debug, PartialEq)]
pub enum Auth {
    /// `<kind> = "<reference>"` under `[credentials.<provider>]`: the gate adds it.
    Kind {
        provider: String,
        kind: String,
        reference: String,
    },
    /// `login_inside = true`: the agent signs in itself, its session in the env.
    LoginInside { provider: String },
}

impl Auth {
    pub fn provider(&self) -> &str {
        match self {
            Auth::Kind { provider, .. } | Auth::LoginInside { provider } => provider,
        }
    }

    /// Its key and value under `[credentials.<provider>]`.
    pub fn entry(&self) -> (&str, ProviderValue) {
        match self {
            Auth::Kind {
                kind, reference, ..
            } => (kind, ProviderValue::Ref(reference.clone())),
            Auth::LoginInside { .. } => ("login_inside", ProviderValue::Flag(true)),
        }
    }
}

/// How `cfg` has agent `a` authenticate to each of its providers that it says something of: a
/// reference for an auth kind, or `login_inside = true`. The table's other keys
/// (`server_tools`, `write`) say nothing of it.
pub fn configured(cfg: &EnvConfig, a: &profiles::Agent) -> Vec<Auth> {
    a.providers
        .iter()
        .filter_map(|name| {
            let entries = cfg.credentials.providers.get(name)?;
            if entries.get("login_inside") == Some(&ProviderValue::Flag(true)) {
                return Some(Auth::LoginInside {
                    provider: name.clone(),
                });
            }
            profiles::provider(name)?
                .auth
                .keys()
                .find_map(|kind| match entries.get(kind) {
                    Some(ProviderValue::Ref(r)) => Some(Auth::Kind {
                        provider: name.clone(),
                        kind: kind.clone(),
                        reference: r.clone(),
                    }),
                    _ => None,
                })
        })
        .collect()
}

/// [`configured`]'s first: how the agent signs in.
pub fn current(cfg: &EnvConfig, a: &profiles::Agent) -> Option<Auth> {
    configured(cfg, a).into_iter().next()
}

/// Whether agent `a` has a way to a model in the env: a credential, a model server it starts
/// on, or no provider to need one. A server it can only switch to leaves its start without one.
pub fn has_credential(cfg: &EnvConfig, a: &profiles::Agent) -> bool {
    a.providers.is_empty() || current(cfg, a).is_some() || starts_on(cfg, a).is_some()
}

/// Whether every way agent `a` has in is a login inside: nothing for the gate to add.
fn login_only(a: &profiles::Agent) -> bool {
    a.providers
        .iter()
        .filter_map(|n| profiles::provider(n))
        .all(|p| p.auth.is_empty())
}

/// The (env, agent) pairs whose credential step ended in this command, with [`settle`]'s
/// summary: a "later" holds until the command ends, and the ready line doesn't say it again.
static SETTLED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());

fn settled(env_name: &str, name: &str) -> bool {
    SETTLED
        .lock()
        .is_ok_and(|s| s.contains(&(env_name.to_string(), name.to_string())))
}

fn mark_settled(env_name: &str, name: &str) {
    if let Ok(mut s) = SETTLED.lock() {
        s.insert((env_name.to_string(), name.to_string()));
    }
}

/// End a credential step for agent `name` with its summary: what the env has now (`have`,
/// [`configured`]) and the command that changes it.
pub fn settle(env_name: &str, name: &str, a: &profiles::Agent, cfg: &EnvConfig) {
    block!("{}", summary(env_name, name, a, cfg));
    mark_settled(env_name, name);
}

/// What [`settle`] prints.
fn summary(env_name: &str, name: &str, a: &profiles::Agent, cfg: &EnvConfig) -> String {
    let have = configured(cfg, a);
    let start = starts_on(cfg, a);
    let mut rows: Vec<(&str, String)> = Vec::new();
    if let Some((server, s)) = start {
        let model = cfg
            .agents
            .get(name)
            .and_then(|o| servers::model_for(o, server, s))
            .unwrap_or("?");
        rows.push(("starts on", format!("model server `{server}` ({})", s.url)));
        rows.push((
            "model",
            match s.context {
                Some(c) => format!("{model}, a {}k context", c / 1000),
                None => model.to_string(),
            },
        ));
    } else if have.is_empty() {
        rows.push(("credential", "none yet".into()));
    }
    for auth in &have {
        let p = profiles::provider(auth.provider());
        match auth {
            Auth::Kind {
                kind, reference, ..
            } => {
                let label = p
                    .as_ref()
                    .and_then(|p| p.auth.get(kind))
                    .map_or(kind.as_str(), |k| k.label.as_str());
                rows.push((
                    "credential",
                    format!("{label} = {}", secrets::shown_ref(reference)),
                ));
            }
            Auth::LoginInside { .. } => {
                rows.push((
                    "credential",
                    "log in inside the env (code in the env can read the session)".into(),
                ));
                if let Some(how) = p.as_ref().and_then(|p| p.login_how.clone()) {
                    rows.push(("sign in", how));
                }
            }
        }
    }
    // Where a session can switch: the cloud and the servers, more than one of them.
    let usable = usable_servers(cfg, a);
    if let Some(switch) = a.model_server.as_ref().and_then(|m| m.switch.as_ref())
        && usable.len() + usize::from(!have.is_empty()) > 1
    {
        let other = usable
            .iter()
            .find(|n| Some(**n) != start.map(|(n, _)| n))
            .or(usable.first())
            .copied()
            .unwrap_or_default();
        rows.push(("switch", switch.replace("{name}", other)));
    }
    let change = format!("umpio agent auth -e {env_name} {name}");
    if !login_only(a) {
        rows.push(("change it", change.clone()));
    }
    if a.providers.len() > 1 {
        rows.push(("add another", change));
    }
    crate::prompt::summary(a.title(), &rows)
}

/// The agents `cfg` lists (the accepted umpio.toml's included) that have no credential and
/// weren't left for later in this command.
fn lacking(ctx: &Ctx, env_name: &str, cfg: &EnvConfig) -> Result<Vec<String>> {
    let own = env::own(ctx, env_name)?;
    Ok(cfg
        .agents
        .names()
        .filter(|n| profiles::agent(n).is_some_and(|a| !has_credential(&own, &a)))
        .filter(|n| !settled(env_name, n))
        .cloned()
        .collect())
}

/// For the agents `cfg` lists with no credential: on a terminal, ask how each authenticates
/// and write the answer into the env's config (`up` asks before it starts the gate, so the
/// gate has it). Without one, say what to add and change nothing.
pub fn ask_missing(ctx: &Ctx, env_name: &str, cfg: &EnvConfig) -> Result<()> {
    let lacking = lacking(ctx, env_name, cfg)?;
    if crate::prompt::interactive() {
        return credentials(ctx, env_name, &lacking, true);
    }
    for name in &lacking {
        if let Some(a) = profiles::agent(name) {
            crate::progress::note(&credential_help(env_name, name, &a));
        }
    }
    Ok(())
}

/// For a command that adds agents without a terminal (`init --yes`, the UI's new env): each of
/// the env's agents with no credential logs in inside where its provider allows it, as the
/// user asked for the agent there and then.
pub fn login_inside_unless_set(ctx: &Ctx, env_name: &str) -> Result<()> {
    if crate::prompt::interactive() {
        return Ok(());
    }
    let lacking = lacking(ctx, env_name, &env::layered(ctx, env_name)?)?;
    credentials(ctx, env_name, &lacking, false)
}

/// The agents of `agents` that install, as `ensure` looks for them.
fn installable(agents: &[String]) -> Vec<(&String, profiles::Agent)> {
    agents
        .iter()
        .filter_map(|n| Some((n, profiles::agent(n)?)))
        .filter(|(_, a)| !a.install.is_empty())
        .collect()
}

/// The step that prints the command of each of `agents` the env lacks; none when none installs.
pub fn missing_step(agents: &[String]) -> Option<Step> {
    let wanted = installable(agents);
    if wanted.is_empty() {
        return None;
    }
    let script = wanted
        .iter()
        .map(|(_, a)| {
            let c = sh_quote(&a.command);
            format!("command -v {c} >/dev/null || echo {c}")
        })
        .collect::<Vec<_>>()
        .join("; ")
        + "; true";
    // A login shell, for the PATH agents install to (~/.local/bin, mise shims).
    Some(Step::user(UID, login_sh(&script)))
}

/// Install each of `agents` that the env lacks (one call finds them, or it was read `ahead` in
/// a batch) and say whether it can sign in, unless `quiet`.
pub fn ensure(
    ctx: &Ctx,
    env_name: &str,
    agents: &[String],
    quiet: bool,
    ahead: &mut Ahead,
) -> Result<()> {
    let wanted = installable(agents);
    let Some(step) = missing_step(agents) else {
        return Ok(());
    };
    let out =
        provision::output(ahead.run(ctx, env_name, &step)).context("look for the env's agents")?;
    let missing: Vec<&str> = out.lines().map(str::trim).collect();
    let cfg = env::own(ctx, env_name)?;
    // One agent that fails to install leaves the others to try.
    let mut failed = Vec::new();
    for (name, a) in &wanted {
        if !missing.contains(&a.command.as_str()) {
            continue;
        }
        if let Err(e) = install(ctx, env_name, name) {
            failed.push(format!("{name}: {e:#}"));
            continue;
        }
        if !quiet {
            out_text!("{}", installed_line(&cfg, env_name, name, a));
        }
    }
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

/// What an agent just installed can do: "ready" only when it can sign in, else what it lacks
/// and the command that gives it.
fn installed_line(cfg: &EnvConfig, env_name: &str, name: &str, a: &profiles::Agent) -> String {
    if !has_credential(cfg, a) {
        let reach = match a.providers.as_slice() {
            [one] => profiles::provider(one).map_or(one.clone(), |p| p.title().to_string()),
            _ => "a model provider".into(),
        };
        return format!(
            "{} installed. It can't reach {reach} until it has a credential:\n  `umpio agent \
             auth -e {env_name} {name}`",
            a.title()
        );
    }
    let first = match current(cfg, a) {
        Some(Auth::LoginInside { .. }) if !settled(env_name, name) => {
            " (it asks you to sign in on its first run)"
        }
        _ => "",
    };
    format!(
        "{} is ready: `umpio agent run -e {env_name} {name}`{first}",
        a.title()
    )
}

/// For each of `agents` that has no credential in the env yet: ask for one on a terminal,
/// else log in inside where the provider allows it, else say how to add one.
fn credentials(ctx: &Ctx, env_name: &str, agents: &[String], interactive: bool) -> Result<()> {
    for name in agents {
        let Some(a) = profiles::agent(name) else {
            continue;
        };
        // An answer for an earlier agent may serve this one: they share a provider.
        if has_credential(&env::own(ctx, env_name)?, &a) {
            continue;
        }
        if interactive {
            println!();
            ask(ctx, env_name, name, &a, Mode::Missing)?;
        } else if !login_inside(ctx, env_name, name, &a)? {
            println!("\n{}", credential_help(env_name, name, &a));
        }
    }
    Ok(())
}

/// Ask how agent `name` authenticates and write the answer into the env's config; in `Change`
/// mode (`agent auth`) each question starts from what the config has, and Esc at the first
/// keeps it. Whether anything was written.
///
/// The first menu says what the agent starts on: a cloud credential (a model server it had
/// stays, for a session to switch to), or a model server (the credential stays).
fn ask(ctx: &Ctx, env_name: &str, name: &str, a: &profiles::Agent, mode: Mode) -> Result<bool> {
    loop {
        let mut f = EnvFile::load(&ctx.paths, env_name)?;
        let have = configured(&f.cfg, a);
        let on_server = starts_on(&f.cfg, a).is_some();
        match crate::wizard::credential(a, &ctx.global, &have, on_server, mode)? {
            Answer::Set(auth) => {
                let (key, value) = auth.entry();
                f.set_provider_kind(auth.provider(), key, &value)?;
                // Its model named one on the server.
                if on_server {
                    f.set_agent_opts(name, &[("model_server", None), ("model", None)])?;
                }
                settle(env_name, name, a, &f.cfg);
                return Ok(true);
            }
            Answer::ModelServer => match servers::ask(&ctx.global, a, &f.cfg)? {
                crate::wizard::Step::Got(p) => {
                    // The env's file with it, compiled before anything is written: a server
                    // that can't work (its token where another credential goes) is said, and
                    // the questions start again.
                    let mut with = f.cfg.clone();
                    with.servers.insert(p.name.clone(), p.server.clone());
                    if let Some((_, o)) = with.agents.0.iter_mut().find(|(n, _)| n == name) {
                        o.model_server = Some(p.name.clone());
                        o.model = Some(p.model.clone());
                    }
                    if let Err(e) = crate::compile::compile(env_name, &with, None, &[]) {
                        err_text!("{e:#}");
                        continue;
                    }
                    if f.cfg.servers.get(&p.name) != Some(&p.server) {
                        f.set_server(&p.name, &p.server)?;
                    }
                    f.set_agent_opts(
                        name,
                        &[
                            ("model_server", Some(p.name.as_str())),
                            ("model", Some(p.model.as_str())),
                        ],
                    )?;
                    settle(env_name, name, a, &f.cfg);
                    return Ok(true);
                }
                crate::wizard::Step::Back => {}
            },
            Answer::Leave if mode == Mode::Change => {
                println!("unchanged");
                return Ok(false);
            }
            Answer::Leave => {
                settle(env_name, name, a, &f.cfg);
                return Ok(false);
            }
        }
    }
}

/// With no one to ask: `login_inside = true` for the first of agent `a`'s providers that allows
/// it, so an agent the user added works at once. Whether one did; without, the provider's API
/// stays closed: installed, but unable to connect.
fn login_inside(ctx: &Ctx, env_name: &str, name: &str, a: &profiles::Agent) -> Result<bool> {
    let Some(provider) = a
        .providers
        .iter()
        .find(|n| profiles::provider(n).is_some_and(|p| !p.login_hosts.is_empty()))
    else {
        return Ok(false);
    };
    let auth = Auth::LoginInside {
        provider: provider.clone(),
    };
    let (key, value) = auth.entry();
    let mut f = EnvFile::load(&ctx.paths, env_name)?;
    f.set_provider_kind(provider, key, &value)?;
    settle(env_name, name, a, &f.cfg);
    Ok(true)
}

/// `--credential`'s values for agent `a`, in the order the questions offer them: `KIND=<ref>`
/// (`PROVIDER.KIND=<ref>` for an agent with several providers) and `login_inside`.
fn scripted(a: &profiles::Agent) -> Vec<String> {
    let several = a.providers.len() > 1;
    let mut out = Vec::new();
    for name in &a.providers {
        let Some(p) = profiles::provider(name) else {
            continue;
        };
        let at = if several {
            format!("{name}.")
        } else {
            String::new()
        };
        out.extend(p.kinds().iter().map(|k| format!("{at}{k}=<ref>")));
        if !p.login_hosts.is_empty() {
            out.push(format!("{at}login_inside"));
        }
    }
    out
}

/// `umpio agent add … --credential` with each of [`scripted`]'s values: the first in the
/// command, the others after it.
fn scripted_command(env_name: &str, name: &str, a: &profiles::Agent, sub: &str) -> String {
    let forms = scripted(a);
    let Some((first, rest)) = forms.split_first() else {
        return String::new();
    };
    let mut out = format!("`umpio agent {sub} -e {env_name} {name} --credential {first}`");
    if !rest.is_empty() {
        let rest: Vec<String> = rest.iter().map(|r| format!("`{r}`")).collect();
        out.push_str(&format!(" (or {})", rest.join(", ")));
    }
    out
}

/// What gives agent `name` a credential, for when no one was asked: `agent auth` on a
/// terminal; without one, `agent add --credential`.
fn credential_help(env_name: &str, name: &str, a: &profiles::Agent) -> String {
    let provider = a.providers.first().and_then(|p| profiles::provider(p));
    let mut how = format!("`umpio agent auth -e {env_name} {name}` on a terminal");
    let scripted = scripted_command(env_name, name, a, "auth");
    if !scripted.is_empty() {
        how.push_str(&format!(", or {scripted}"));
    }
    if let Some(p) = provider.as_ref().filter(|p| p.auth.is_empty()) {
        return format!(
            "{} logs in inside the env, where code in the env can read its session. Allow it \
             with {how}. Then {}.",
            a.title(),
            p.login_how.as_deref().unwrap_or_default()
        );
    }
    let mut out = format!(
        "{} needs a credential for {}. The gate adds it to each request, so it stays outside \
         the env. Set it with {how}.",
        a.title(),
        a.providers.join(" or ")
    );
    if let Some(p) = provider {
        for k in p.kinds() {
            let auth = &p.auth[k];
            out.push_str(&format!("\n\n{k}: the {}. {}", auth.label, auth.how));
        }
        if let Some(how) = p.login_how.as_deref().filter(|_| !p.login_hosts.is_empty()) {
            out.push_str(&format!(
                "\n\nlogin_inside: log in inside the env instead, where code in the env can \
                 read the session: {how}."
            ));
        }
    }
    out
}

/// Put the env on its current config before an agent works in it: a stopped env comes up, a
/// running one picks up edits made since (a new credential, an agent's rules).
fn ready(ctx: &Ctx, env_name: &str) -> Result<()> {
    if sync::reapply(ctx, env_name)?.is_none() {
        env::up(ctx, env_name, &env::UpOptions::default())?;
    }
    Ok(())
}

/// Link the sandbox briefing into the agent's instructions and register the sandbox MCP server.
/// A merge into the agent's own config files, so `up` repeats it after copying home files
/// that may have replaced those files.
/// Set agent `a` up in the env: its MCP server, briefing and first-run answers, and `sets`
/// ([`settings`]).
fn register(
    ctx: &Ctx,
    env_name: &str,
    a: &profiles::Agent,
    sets: &[profiles::JsonSet],
) -> Result<()> {
    provision::output(provision::run(ctx, env_name, &register_step(a, sets), None)).map(drop)
}

/// [`register`]'s step: `sandbox agent-setup` as the dev user.
fn register_step(a: &profiles::Agent, sets: &[profiles::JsonSet]) -> Step {
    let mut argv = vec![shared::SANDBOX.to_string(), "agent-setup".into()];
    if let Some(kind) = &a.mcp {
        argv.push("--mcp".into());
        argv.push(kind.clone());
    }
    for b in &a.briefing {
        argv.push("--briefing".into());
        argv.push(b.clone());
    }
    // A JSON value of plain data always serializes.
    for set in a.first_run.iter().chain(&a.status).chain(sets) {
        argv.push("--set".into());
        argv.push(serde_json::to_string(set).unwrap_or_default());
    }
    Step::user(UID, argv)
}

/// What to write in agent `a`'s config for the env `cfg`: the removals of what was written
/// `before` for model servers it has no more, its options (`model`, `effort`), then its model
/// servers' entries; with what is written of those then.
pub fn settings(
    a: &profiles::Agent,
    opts: &crate::config::AgentOpts,
    cfg: &EnvConfig,
    before: &servers::Written,
) -> (Vec<profiles::JsonSet>, servers::Written) {
    let s = match &a.model_server {
        Some(m) => servers::sets(m, opts, &cfg.servers, before),
        None => servers::Sets {
            removes: Vec::new(),
            adds: Vec::new(),
            now: servers::Written::default(),
        },
    };
    let on_server = opts.model_server.is_some() && a.model_server.is_some();
    let options = opts.values().into_iter().filter_map(|(key, value)| {
        // On a server, `model` is one of its models: its own entries write it where it goes
        // (a Codex profile), not as the cloud's.
        if on_server && key == "model" {
            return None;
        }
        let s = a.settings.get(key)?;
        Some(profiles::JsonSet {
            file: s.file.clone(),
            path: s.path.clone(),
            value: serde_json::Value::String(value.to_string()),
            ..Default::default()
        })
    });
    let sets = s.removes.into_iter().chain(options).chain(s.adds).collect();
    (sets, s.now)
}

/// Write [`settings`] into the config of each agent `cfg` lists (`only` that one) in the
/// running env, whose `state` says what was written before; `all` sets up those with nothing to
/// write too (home files may have replaced their config). An agent that fails is a warning.
/// Whether the env's state changed (and was saved).
pub fn configure(
    ctx: &Ctx,
    env_name: &str,
    cfg: &EnvConfig,
    state: Option<&EnvState>,
    only: Option<&str>,
    write: Write,
) -> Result<bool> {
    let mut done = Configured::of(state);
    done.configure(cfg, only, write, |a, sets| {
        register(ctx, env_name, a, sets).inspect_err(|e| {
            crate::progress::warn(&format!("{} not set up for umpio ({e:#})", a.description));
        })
    });
    if done == Configured::of(state) {
        return Ok(false);
    }
    done.save(ctx, env_name)?;
    Ok(true)
}

/// What [`configure`] keeps in the env's state, by agent: what it has written for model
/// servers, and the sum of the sets it last wrote.
#[derive(Debug, Default, PartialEq)]
struct Configured {
    written: BTreeMap<String, servers::Written>,
    sums: BTreeMap<String, String>,
}

/// What [`configure`] would write for one agent.
struct Wanted {
    name: String,
    agent: profiles::Agent,
    sets: Vec<profiles::JsonSet>,
    /// What it will have written for model servers.
    now: servers::Written,
    sum: String,
}

impl Configured {
    /// What the env's state has recorded.
    fn of(state: Option<&EnvState>) -> Self {
        Configured {
            written: state.map(|s| s.agent_servers.clone()).unwrap_or_default(),
            sums: state.map(|s| s.agent_sets.clone()).unwrap_or_default(),
        }
    }

    fn save(self, ctx: &Ctx, env_name: &str) -> Result<()> {
        EnvState::update(&ctx.paths, env_name, |s| {
            s.agent_servers = self.written;
            s.agent_sets = self.sums;
        })
    }

    /// [`configure`] with `register` setting an agent up: an agent it fails for keeps what was
    /// recorded for it, as its config does.
    fn configure(
        &mut self,
        cfg: &EnvConfig,
        only: Option<&str>,
        write: Write,
        mut register: impl FnMut(&profiles::Agent, &[profiles::JsonSet]) -> Result<()>,
    ) {
        for w in self.wanted(cfg, only) {
            if !self.writes(&w, write) || register(&w.agent, &w.sets).is_err() {
                continue;
            }
            self.record(w);
        }
    }

    /// What each agent `cfg` lists (`only` that one) gets written.
    fn wanted(&self, cfg: &EnvConfig, only: Option<&str>) -> Vec<Wanted> {
        let mut out = Vec::new();
        for (name, opts) in &cfg.agents.0 {
            if only.is_some_and(|o| o != name) {
                continue;
            }
            let Some(agent) = profiles::agent(name) else {
                continue;
            };
            let before = self.written.get(name).cloned().unwrap_or_default();
            let (sets, now) = settings(&agent, opts, cfg, &before);
            let sum = hex::encode(Sha256::digest(
                serde_json::to_vec(&sets).unwrap_or_default(),
            ));
            out.push(Wanted {
                name: name.clone(),
                agent,
                sets,
                now,
                sum,
            });
        }
        out
    }

    /// Whether `write` sets agent `w` up.
    fn writes(&self, w: &Wanted, write: Write) -> bool {
        match write {
            Write::All => true,
            Write::Set => !w.sets.is_empty(),
            Write::Changed => !w.sets.is_empty() && self.sums.get(&w.name) != Some(&w.sum),
        }
    }

    /// Agent `w` was set up.
    fn record(&mut self, w: Wanted) {
        if w.now.is_empty() {
            self.written.remove(&w.name);
        } else {
            self.written.insert(w.name.clone(), w.now);
        }
        self.sums.insert(w.name, w.sum);
    }
}

/// The agents' setups `up` runs in its batch ([`configure_steps`]), to record once it ran.
pub struct Configuring {
    done: Configured,
    steps: Vec<(Wanted, Ix)>,
}

/// [`configure`] for `up`, as steps of `b` after step `after`: an agent with something to write
/// is set up; one without, only once the home files (`home`) are copied, which may have
/// replaced its config.
pub fn configure_steps(
    ctx: &Ctx,
    env_name: &str,
    cfg: &EnvConfig,
    b: &mut Batch,
    after: Ix,
    home: Option<Ix>,
) -> Result<Configuring> {
    let done = Configured::of(EnvState::load(&ctx.paths, env_name)?.as_ref());
    let mut steps = Vec::new();
    for w in done.wanted(cfg, None) {
        let step = register_step(&w.agent, &w.sets).after(after);
        let ix = match home {
            _ if done.writes(&w, Write::Set) => b.add(step),
            Some(home) => b.add(step.after(home)),
            None => continue,
        };
        steps.push((w, ix));
    }
    Ok(Configuring { done, steps })
}

impl Configuring {
    /// Record the agents set up, and warn of those that failed.
    pub fn report(mut self, ctx: &Ctx, env_name: &str, ran: &mut Ran) -> Result<()> {
        for (w, ix) in self.steps {
            let o = ran.take(ix);
            // The home files weren't copied: as `Write::Set`, it has nothing to write.
            if !o.ran {
                continue;
            }
            match provision::output(o) {
                Ok(_) => self.done.record(w),
                Err(e) => crate::progress::warn(&format!(
                    "{} not set up for umpio ({e:#})",
                    w.agent.description
                )),
            }
        }
        self.done.save(ctx, env_name)
    }
}

/// Which agents [`configure`] writes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Write {
    /// Every one: their config may be new (home files copied, an install).
    All,
    /// Those with something to write (`up`).
    Set,
    /// Those whose writes changed since the last (a rule change): a session's `/model` stays.
    Changed,
}

/// The model server agent `a` starts on in `cfg`, by name.
pub fn starts_on<'a>(cfg: &'a EnvConfig, a: &profiles::Agent) -> Option<(&'a str, &'a Server)> {
    let name = cfg.agents.get(&a.name)?.model_server.as_deref()?;
    Some((name, cfg.servers.get(name)?))
}

/// The env's model servers agent `a` can use: the one it starts on, or one a session can
/// switch to.
pub fn usable_servers<'a>(cfg: &'a EnvConfig, a: &profiles::Agent) -> Vec<&'a str> {
    let Some(m) = &a.model_server else {
        return Vec::new();
    };
    let start = starts_on(cfg, a).map(|(n, _)| n);
    cfg.servers
        .iter()
        .filter(|(n, s)| {
            s.api.contains(&m.api) && (Some(n.as_str()) == start || m.switch.is_some())
        })
        .map(|(n, _)| n.as_str())
        .collect()
}

/// List `agent` in the env's config, unless the config (or the accepted umpio.toml) does.
fn list_agent(ctx: &Ctx, env_name: &str, agent: &str) -> Result<bool> {
    if env::layered(ctx, env_name)?.agents.contains(agent) {
        return Ok(false);
    }
    EnvFile::load(&ctx.paths, env_name)?.add_agent(agent)?;
    Ok(true)
}

/// Write the credentials `specs` name for `agents` (`--credential`), without the prompt:
/// `KIND=REF`, `PROVIDER.KIND=REF` where the agents' providers share a kind, or
/// `[PROVIDER.]login_inside`. A reference must resolve now, as the prompt checks it.
pub fn set_credentials(
    ctx: &Ctx,
    env_name: &str,
    agents: &[String],
    specs: &[String],
) -> Result<()> {
    let providers: Vec<(String, profiles::Provider)> = agents
        .iter()
        .filter_map(|n| profiles::agent(n))
        .flat_map(|a| a.providers)
        .filter_map(|p| Some((p.clone(), profiles::provider(&p)?)))
        .collect();
    let mut written = BTreeSet::new();
    for spec in specs {
        let (key, reference) = match spec.split_once('=') {
            Some((k, r)) => (k.trim(), Some(r.trim())),
            None => (spec.trim(), None),
        };
        let (named, kind) = match key.split_once('.') {
            Some((p, k)) => (Some(p), k),
            None => (None, key),
        };
        let takes = |p: &profiles::Provider| match reference {
            Some(_) => p.auth.contains_key(kind),
            None => kind == "login_inside" && !p.login_hosts.is_empty(),
        };
        let fits: Vec<&(String, profiles::Provider)> = providers
            .iter()
            .filter(|(n, p)| named.is_none_or(|x| x == n) && takes(p))
            .collect();
        let (provider, _) = match fits.as_slice() {
            [one] => *one,
            [] => bail!(
                "--credential {}: none of the agents' providers ({}) takes it",
                crate::text::display(key),
                providers
                    .iter()
                    .map(|(n, p)| format!(
                        "{n}: {}{}",
                        p.auth.keys().cloned().collect::<Vec<_>>().join(", "),
                        if p.login_hosts.is_empty() {
                            ""
                        } else {
                            ", login_inside"
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            _ => bail!(
                "--credential {}: several providers take it; name one as PROVIDER.{kind}",
                crate::text::display(key)
            ),
        };
        let value = match reference {
            Some(r) => {
                secrets::check_ref(r)?;
                secrets::resolve(&ctx.global, r)
                    .with_context(|| format!("--credential {key}: {r} doesn't resolve"))?;
                ProviderValue::Ref(r.to_string())
            }
            None => ProviderValue::Flag(true),
        };
        EnvFile::load(&ctx.paths, env_name)?.set_provider_kind(provider, kind, &value)?;
        written.insert(provider.clone());
    }
    // Each agent the credentials were for ends with its summary, as after the questions.
    let cfg = EnvFile::load(&ctx.paths, env_name)?.cfg;
    for name in agents {
        if let Some(a) = profiles::agent(name)
            && a.providers.iter().any(|p| written.contains(p))
        {
            settle(env_name, name, &a, &cfg);
        }
    }
    Ok(())
}

/// `umpio agent add`: list the agent in the env's config (and its `--credential`), ask how it
/// signs in when the env can't say, and bring the env up, which installs it. Only this agent
/// is asked about: the env's others without a credential are named, and left to `up`.
pub fn add(env_name: &str, agent: &str, credential: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let a = profile(agent)?;
    if let Some(c) = credential {
        set_credentials(&ctx, env_name, &[agent.to_string()], &[c.to_string()])?;
    }
    let listed = !list_agent(&ctx, env_name, agent)?;
    let dev = names::dev(env_name);
    let running = ctx.rt.is_running(&dev);
    let there = listed && running && installed(&ctx, &dev, &a);
    let lacking = lacking(&ctx, env_name, &env::layered(&ctx, env_name)?)?;
    if lacking.iter().any(|n| n == agent) {
        credentials(
            &ctx,
            env_name,
            &[agent.to_string()],
            crate::prompt::interactive(),
        )?;
    }
    for other in lacking.iter().filter(|n| *n != agent) {
        out!("still without a credential: {other} (`umpio agent auth -e {env_name} {other}`)");
        mark_settled(env_name, other);
    }
    // A running env stays as it was but for the agent: no closing block about the env.
    let up = env::UpOptions {
        brief: running,
        ..Default::default()
    };
    env::up(&ctx, env_name, &up)?;
    if there {
        let cfg = env::own(&ctx, env_name)?;
        out_text!("{}", installed_line(&cfg, env_name, agent, &a));
    }
    Ok(ExitCode::SUCCESS)
}

/// `umpio agent auth`: the credential questions again for an agent the env has, each opening
/// on what its config says. The answer replaces only how the agent authenticates, and a
/// running env takes it at once.
pub fn auth(env_name: &str, agent: &str, credential: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let a = profile(agent)?;
    if !env::layered(&ctx, env_name)?.agents.contains(agent) {
        bail!(
            "env `{env_name}` has no agent `{agent}`; `umpio agent add -e {env_name} {agent}` \
             adds it"
        );
    }
    if a.providers.is_empty() {
        println!("{} needs no credential", a.title());
        return Ok(ExitCode::SUCCESS);
    }
    let own = EnvFile::load(&ctx.paths, env_name)?.cfg;
    let have = configured(&own, &a);
    if login_only(&a) && !have.is_empty() {
        block!("{}", summary(env_name, agent, &a, &own));
        println!(
            "nothing else to choose: {} logs in inside the env",
            a.title()
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(c) = credential {
        set_credentials(&ctx, env_name, &[agent.to_string()], &[c.to_string()])?;
        sync::reapply(&ctx, env_name)?;
        return Ok(ExitCode::SUCCESS);
    }
    if !crate::prompt::interactive() {
        bail!(
            "`umpio agent auth` asks on a terminal; without one: {}",
            scripted_command(env_name, agent, &a, "auth")
        );
    }
    if ask(&ctx, env_name, agent, &a, Mode::Change)? {
        sync::reapply(&ctx, env_name)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// What `umpio run` exits with when the agent ran out of `--timeout`, as `timeout(1)` does.
pub const TIMED_OUT: u8 = 124;

/// What `umpio run` exits with after Ctrl-C, as a shell reports SIGINT.
const INTERRUPTED: u8 = 130;

/// Why `umpio run` stopped the agent before it ended.
#[derive(Clone, Copy)]
enum Stop {
    Timeout,
    Interrupt,
    /// Its answer could be written nowhere.
    Output,
}

/// From now on Ctrl-C only counts, for `umpio run` to stop the agent in the env.
fn count_interrupts() -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async {
            while tokio::signal::ctrl_c().await.is_ok() {
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });
    });
    count
}

/// The variable that marks the processes of one `umpio run` in the env, whatever group or
/// session they moved to.
const RUN_MARK: &str = shared::env_var!("RUN");

/// Signals `$1` to each process whose environment holds `$2` (the run's mark) and to the
/// process group each leads, which takes in children that dropped the mark.
const SIGNAL_RUN: &str = r#"for d in /proc/[0-9]*; do
  tr '\0' '\n' 2>/dev/null <"$d/environ" | grep -qxF "$2" || continue
  p=${d#/proc/}
  kill -s "$1" -- "-$p" 2>/dev/null
  kill -s "$1" "$p" 2>/dev/null
done
true"#;

/// How long after its timeout a run gets SIGTERM, SIGKILL, and then has the runtime's client
/// here killed, for an env that no longer answers.
const STOP_STEPS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(10),
    Duration::from_secs(15),
];

/// How far back the denial summary reads the gate's log: the VM's clock may lag this one.
const CLOCK_SLACK: TimeDelta = TimeDelta::minutes(10);

/// `--timeout`: a duration as rules take it (30m, 2h), above zero.
fn parse_timeout(s: &str) -> Result<Duration> {
    crate::rules::parse_duration(s)?
        .to_std()
        .ok()
        .filter(|d| !d.is_zero())
        .with_context(|| format!("--timeout {s}: give a duration above zero"))
}

/// The arguments with which `headless` runs this binary to bring env `env` up.
pub fn up_args(env: &str) -> [&str; 4] {
    ["up", "-e", env, "--quiet"]
}

/// Where an env's gate log stands as an agent or a shell starts, so what is said of it
/// afterwards leaves out what `up` did.
pub struct GateMark {
    since: String,
    at: Result<events::Mark>,
}

impl GateMark {
    pub fn now(ctx: &Ctx, env: &str) -> Self {
        let since = (chrono::Utc::now() - CLOCK_SLACK).to_rfc3339();
        let at = events::gate_events(&ctx.rt, env, Some(&since)).map(|evs| events::Mark::of(&evs));
        GateMark { since, at }
    }

    /// The gate's events after the mark, without the denials a `[[mute]]` hides (as in `umpio
    /// egress`).
    pub fn since(self, ctx: &Ctx, env: &str) -> Result<Vec<shared::events::Event>> {
        let mut evs = self
            .at?
            .after(events::gate_events(&ctx.rt, env, Some(&self.since))?);
        if let Ok(mutes) = env::mutes(ctx, env) {
            mutes.hide(&mut evs);
        }
        Ok(evs)
    }
}

/// `umpio run`: one prompt, no terminal. Lists the agent if the env doesn't, brings the env up
/// (as a child whose output goes to stderr, with nothing to answer on), then runs the agent's
/// headless command line: its answer on stdout or in `output`, its exit code returned, or
/// [`TIMED_OUT`] once it ran past `timeout` and was stopped. What the gate denied meanwhile
/// is listed on stderr.
pub fn headless(
    env_name: &str,
    agent: &str,
    prompt: &str,
    args: &[String],
    output: Option<&str>,
    timeout: Option<&str>,
    finish: Finish,
) -> Result<ExitCode> {
    use std::process::Stdio;
    let Finish { end, pull } = finish;
    let ctx = Ctx::load()?;
    let a = profile(agent)?;
    if a.headless.is_empty() {
        bail!("{} has no headless mode in umpio", a.description);
    }
    let prompt = prompt.trim();
    if prompt.is_empty() || prompt.len() > 100_000 {
        bail!("the prompt is empty or longer than 100 kB");
    }
    let limit = timeout.map(parse_timeout).transpose()?;
    // The answer's file, made before the run: a path that can't be written fails now.
    let out_file = output.map(crate::workspace::expand).unwrap_or_default();
    if output.is_some() {
        std::fs::write(&out_file, b"")
            .with_context(|| format!("can't write {}", out_file.display()))?;
    }
    // The run ends in an unattended pull when asked, or when its env pulls at every stop and
    // the run stops it.
    let unattended = pull.unattended || (end != End::Leave && autopull::on(&ctx.paths, env_name));
    if (pull.unattended || pull.reviewed)
        && !EnvFile::load(&ctx.paths, env_name).is_ok_and(|f| f.cfg.workspace.has_folder())
    {
        bail!(
            "env `{env_name}` has no folder on this machine to pull into: its work leaves by \
             git push"
        );
    }
    let report_file = pull.report.as_deref().map(crate::workspace::expand);
    if let Some(f) = &report_file {
        if !unattended {
            bail!(
                "`--report` is an unattended pull's: add `--dangerously-pull`, or `--down` or \
                 `--rm` for an env set to pull when it stops (`umpio pull --on-stop on`)"
            );
        }
        std::fs::write(f, b"").with_context(|| format!("can't write {}", f.display()))?;
    }
    list_agent(&ctx, env_name, agent)?;
    let progress = Stdio::from(std::io::stderr());
    let up = std::process::Command::new(std::env::current_exe()?)
        .args(up_args(env_name))
        .stdin(Stdio::null())
        .stdout(progress)
        .status()?;
    if !up.success() {
        bail!("`umpio up -e {env_name}` failed");
    }
    if !has_credential(&env::own(&ctx, env_name)?, &a) {
        bail!(
            "{} has no credential in `{env_name}` (the note above says how to set one)",
            a.description
        );
    }
    let mut opts = env::layered(&ctx, env_name)?
        .agents
        .get(agent)
        .cloned()
        .unwrap_or_default();
    opts.headless_args.extend(args.iter().cloned());
    let argv = headless_argv(&a, &opts, prompt);
    let script = format!("exec {}", argv.join(" "));
    let dev = names::dev(env_name);
    let mark = format!("{RUN_MARK}={}", hex::encode(rand::random::<[u8; 8]>()));
    let gate_at_start = GateMark::now(&ctx, env_name);
    let mut cmd = ctx.rt.command();
    cmd.args(exec(&dev).user(UID).cwd("/workspace").env(&mark).argv([
        "sh",
        "-c",
        crate::connect::LOGIN,
        &script,
    ]))
    .stdin(Stdio::null());
    // The agent's output is the sandbox's text: written as it is, never run, and escaped on a
    // terminal, where its escape sequences could otherwise drive it.
    let err_tty = std::io::stderr().is_terminal();
    cmd.stdout(Stdio::piped()).stderr(if err_tty {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    // Ctrl-C is for this process, which stops the agent inside the env: the runtime's client would
    // only drop its end and leave the agent running.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let interrupts = count_interrupts();
    // Said before the agent starts: a run cut short, even by a kill, then leaves it said
    // that its files are half done, and one that ends leaves its pull owed.
    let pulls = unattended || autopull::on(&ctx.paths, env_name);
    if pulls {
        let rm = matches!(end, End::Remove { .. });
        autopull::expect(&ctx.paths, env_name, unattended, rm)?;
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            // No agent ran: nothing of this run is half done.
            if pulls {
                autopull::ended(&ctx.paths, env_name);
            }
            return Err(e.into());
        }
    };
    let started = Instant::now();
    let errs = child
        .stderr
        .take()
        .map(|e| std::thread::spawn(move || relay(e, &mut std::io::stderr(), true)));
    let out = child.stdout.take().context("the agent's output")?;
    let (status, relayed, stopped) = std::thread::scope(|s| -> Result<_> {
        let mut relayer = Some(s.spawn(|| answer(out, output, &out_file, err_tty)));
        let mut relayed = Ok(());
        let mut stop: Option<(Instant, Stop)> = None;
        let mut steps = 0;
        let status = loop {
            if let Some(r) = relayer.take_if(|r| r.is_finished()) {
                relayed = r
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("relay failed")));
                if relayed.is_err() {
                    stop.get_or_insert((Instant::now(), Stop::Output));
                }
            }
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if stop.is_none() {
                if limit.is_some_and(|l| started.elapsed() >= l) {
                    eprintln!(
                        "the agent ran past --timeout {}; stopping it",
                        timeout.unwrap_or_default().trim()
                    );
                    stop = Some((Instant::now(), Stop::Timeout));
                } else if interrupts.load(Ordering::SeqCst) > 0 {
                    eprintln!("stopping the agent in the env (Ctrl-C again: without waiting)");
                    stop = Some((Instant::now(), Stop::Interrupt));
                }
            }
            if let Some((from, _)) = stop {
                let over = if interrupts.load(Ordering::SeqCst) > 1 {
                    Duration::MAX
                } else {
                    from.elapsed()
                };
                while STOP_STEPS.get(steps).is_some_and(|at| over >= *at) {
                    match steps {
                        0 => signal_run(&ctx, &dev, &mark, "TERM"),
                        1 => signal_run(&ctx, &dev, &mark, "KILL"),
                        _ => {
                            let _ = child.kill();
                        }
                    }
                    steps += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // The agent may end before its stragglers, or the client before the agent (Ctrl-C
        // reaches it on Windows).
        let stop = stop
            .map(|(_, why)| why)
            .or_else(|| (interrupts.load(Ordering::SeqCst) > 0).then_some(Stop::Interrupt));
        if stop.is_some() {
            if steps == 0 {
                signal_run(&ctx, &dev, &mark, "TERM");
            }
            if steps < 2 {
                signal_run(&ctx, &dev, &mark, "KILL");
            }
        }
        if let Some(r) = relayer {
            relayed = r
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("relay failed")));
        }
        Ok((status, relayed, stop))
    })?;
    if let Some(t) = errs {
        let _ = t.join();
    }
    match gate_at_start.since(&ctx, env_name) {
        Ok(evs) => {
            crate::progress::summary(&events::fmt_denials(
                env_name,
                "run",
                &events::denials(&evs),
            ));
            crate::progress::summary(&events::fmt_opened(env_name, &events::opened(&evs)));
        }
        Err(e) => crate::progress::warn(&format!("no summary of the gate's denials ({e:#})")),
    }
    // What ends the run never changes its exit code: a problem here is a warning. An answer
    // that could be written nowhere fails the run only after its env is seen to.
    let mut pulled = None;
    match after(stopped, pull.reviewed, pulls) {
        After::Kept(why) => {
            // Half-done files land nowhere unreviewed: not now, nor when the env stops.
            if pulls {
                autopull::hold(&ctx.paths, env_name);
            }
            if unattended {
                pulled = Some(autopull::Report {
                    env: env_name.to_string(),
                    at: Some(chrono::Utc::now()),
                    why: "run".into(),
                    held: true,
                    ..Default::default()
                });
            }
            keep_cut(&ctx, env_name, end, why);
        }
        After::Ended { reviewed } => {
            if pulls {
                autopull::ended(&ctx.paths, env_name);
            }
            if reviewed {
                reviewed_pull(env_name);
            }
            if unattended {
                pulled = Some(pull_and_end(&ctx, env_name, end));
            } else {
                match end {
                    End::Leave => crate::used::touch(&ctx.paths, env_name),
                    End::Down => stop_env(&ctx, env_name),
                    End::Remove { yes } => remove_after(&ctx, env_name, yes),
                }
            }
        }
    }
    if let (Some(file), Some(report)) = (&report_file, &pulled) {
        let written = serde_json::to_vec_pretty(report)
            .map_err(io::Error::other)
            .and_then(|b| std::fs::write(file, b));
        if let Err(e) = written {
            crate::progress::warn(&format!("{} not written ({e})", file.display()));
        }
    }
    relayed?;
    match stopped {
        Some(Stop::Timeout) => return Ok(ExitCode::from(TIMED_OUT)),
        Some(Stop::Interrupt) => return Ok(ExitCode::from(INTERRUPTED)),
        Some(Stop::Output) | None => {}
    }
    let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
    Ok(ExitCode::from(exit_code(
        code,
        pulled.as_ref().is_some_and(autopull::Report::incomplete),
    )))
}

/// The run's exit code: the agent's, but [`autopull::INCOMPLETE`] when it succeeded and the
/// unattended pull after it left something out, so a job doesn't take the folder for done.
fn exit_code(agent: u8, pull_incomplete: bool) -> u8 {
    if agent == 0 && pull_incomplete {
        autopull::INCOMPLETE
    } else {
        agent
    }
}

/// What `umpio run` does once the agent has ended.
pub struct Finish {
    pub end: End,
    pub pull: RunPull,
}

/// The pulls `umpio run` was asked for after the agent.
#[derive(Clone, Debug, Default)]
pub struct RunPull {
    /// `--pull`: the reviewed one, asked on a terminal.
    pub reviewed: bool,
    /// `--dangerously-pull`: written with nobody reviewing, once the env has stopped.
    pub unattended: bool,
    /// `--report`: where the unattended pull's report goes, as JSON.
    pub report: Option<String>,
}

/// What follows the agent.
#[derive(Debug, PartialEq, Eq)]
enum After {
    /// The agent was stopped (Ctrl-C, `--timeout`, an answer that couldn't be written)
    /// with a pull to come, then or at the env's stop: nothing is pulled and the env is
    /// kept. Why, for the note.
    Kept(&'static str),
    /// The reviewed pull if asked for, the unattended one if the run or its env has one,
    /// then what ends the run (`--down`, `--rm`).
    Ended { reviewed: bool },
}

/// `pulls`: the run's files are pulled unattended, at its end or when its env stops.
fn after(stopped: Option<Stop>, reviewed: bool, pulls: bool) -> After {
    let why = match stopped {
        Some(Stop::Interrupt) => "interrupted",
        Some(Stop::Timeout) => "stopped at its --timeout",
        Some(Stop::Output) => "stopped with its answer unwritten",
        None => return After::Ended { reviewed },
    };
    if reviewed || pulls {
        After::Kept(why)
    } else {
        After::Ended { reviewed }
    }
}

/// A run cut short whose files were to be pulled: the env is kept, stopped if the run was to
/// stop or remove it, and nothing is written.
fn keep_cut(ctx: &Ctx, env: &str, end: End, why: &str) {
    if end == End::Leave {
        crate::progress::note(&format!(
            "{why}: nothing pulled from `{env}`. `umpio pull -e {env}` reviews what the agent \
             left"
        ));
        return;
    }
    if let Err(e) = env::down(ctx, env) {
        crate::progress::warn(&format!("env `{env}` not stopped ({e:#})"));
    }
    crate::progress::note(&format!(
        "{why}: nothing pulled, and env `{env}` is kept, stopped. `umpio up -e {env}` and \
         `umpio pull -e {env}` review what the agent left"
    ));
}

/// `--pull`: `umpio pull` for the env as a child, its list and question on stderr (stdout is
/// the agent's answer). Without a terminal to ask on, nothing is written.
fn reviewed_pull(env: &str) {
    use std::process::Stdio;
    if !crate::prompt::interactive() || !io::stderr().is_terminal() {
        crate::progress::note(&format!(
            "`--pull` asks on a terminal: nothing written. `umpio pull -e {env}` reviews the \
             env's files; `umpio run … --dangerously-pull` writes them unreviewed"
        ));
        return;
    }
    let ran = std::env::current_exe().and_then(|exe| {
        std::process::Command::new(exe)
            .args(["pull", "-e", env])
            .stdout(Stdio::from(io::stderr()))
            .status()
    });
    match ran {
        Ok(s) if s.success() => {}
        Ok(_) => crate::progress::warn(&format!(
            "not everything was pulled; `umpio pull -e {env}` again"
        )),
        Err(e) => crate::progress::warn(&format!("`umpio pull -e {env}` didn't start ({e})")),
    }
}

/// The end of a run that pulls unattended: what git holds is read while the env runs (for
/// `--rm`), the env stops, its files are pulled from its volume, and `--rm` removes it only
/// if they all landed. The pull's report.
fn pull_and_end(ctx: &Ctx, env: &str, end: End) -> autopull::Report {
    let git = matches!(end, End::Remove { .. }).then(|| crate::commands::unpushed(ctx, env));
    let work = git.as_ref().map(crate::used::Work::of);
    let report = match autopull::stop_with(ctx, env, autopull::Why::Run, true, work) {
        Ok(stopped) => {
            err!("env `{env}` stopped");
            stopped.report.unwrap_or_default()
        }
        Err(e) => autopull::Report {
            env: env.to_string(),
            error: Some(crate::text::lines(&format!("{e:#}"))),
            ..Default::default()
        },
    };
    report.print(&mut io::stderr(), crate::style::err(), 30);
    if let (End::Remove { yes }, Some(git)) = (end, git) {
        let ws = env::layered(ctx, env).map(|c| c.workspace).ok();
        // A repo copied in from a folder has its files there now, if they all landed.
        let pulled =
            |path: &str| ws.as_ref().is_some_and(|ws| ws.folder_of(path)) && !report.incomplete();
        let here = |path: &str| ws.as_ref().is_some_and(|ws| ws.on_this_machine(path));
        let mut in_files_only = false;
        let lost: Vec<String> = match &git {
            Ok(found) => found
                .iter()
                .filter(|w| !here(&w.path))
                .filter(|w| {
                    in_files_only |= pulled(&w.path) && w.commits > w.elsewhere;
                    w.only_here(pulled(&w.path))
                })
                .map(|w| format!("  {w}"))
                .collect(),
            Err(e) => vec![format!(
                "  its repos couldn't be checked: {}",
                crate::text::lines(&format!("{e:#}"))
            )],
        };
        let files = match report.removable() {
            true => Vec::new(),
            false => vec!["  not all of its files are in your folder (above)".to_string()],
        };
        if in_files_only && lost.is_empty() && files.is_empty() {
            err!("the env's commits go with it: your folder has their files, not the commits");
        }
        finish_removal(ctx, env, yes, &lost, &files, None);
    }
    report
}

/// What `umpio run` does with the env once the agent has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// It keeps running.
    Leave,
    /// `--down`.
    Down,
    /// `--rm`: removed as `umpio rm` removes it; `yes` also with work no remote has.
    Remove { yes: bool },
}

impl End {
    pub fn of(down: bool, rm: bool, yes: bool) -> End {
        match (rm, down) {
            (true, _) => End::Remove { yes },
            (false, true) => End::Down,
            (false, false) => End::Leave,
        }
    }
}

fn stop_env(ctx: &Ctx, env: &str) {
    match env::down(ctx, env) {
        Ok(_) => err!("env `{env}` stopped"),
        Err(e) => crate::progress::warn(&format!("env `{env}` not stopped ({e:#})")),
    }
}

/// What `--rm` does with an env whose work was looked at.
#[derive(Debug, PartialEq, Eq)]
enum Removal {
    Remove,
    /// On a terminal: the list, then the question, whose answer Enter gives is to keep it.
    Ask,
    /// Without a terminal nothing is lost unasked: the env stays, stopped.
    Keep,
}

/// `only_here`: the env holds work no remote has or files its folder lacks, or couldn't be
/// asked.
fn removal(only_here: bool, yes: bool, terminal: bool) -> Removal {
    match (only_here, yes, terminal) {
        (false, ..) | (_, true, _) => Removal::Remove,
        (true, false, true) => Removal::Ask,
        (true, false, false) => Removal::Keep,
    }
}

/// What is said of an env `--rm` left: what it holds, and the commands that remove it;
/// `files` when its folder lacks some, with the command that brings them.
fn kept_note(env: &str, asked: bool, files: bool) -> String {
    if asked {
        return format!("env `{env}` kept, stopped (`umpio rm -e {env}` removes it)");
    }
    let pull = if files {
        format!(" `umpio up -e {env}` and `umpio pull -e {env}` bring its files to your folder;")
    } else {
        String::new()
    };
    format!(
        "env `{env}` kept, stopped: it holds work that is nowhere else.{pull} `umpio rm -e {env} \
         --yes` removes it; `umpio run … --rm --yes` removes an env whatever its run leaves"
    )
}

/// `--rm`: remove the env the run was in, unless it holds work no remote has and nobody said
/// to lose it. On stderr: stdout is the agent's answer.
fn remove_after(ctx: &Ctx, env: &str, yes: bool) {
    let found = crate::commands::unpushed(ctx, env);
    let lost: Vec<String> = match &found {
        Ok(found) => found.iter().map(|w| format!("  {w}")).collect(),
        Err(e) => vec![format!(
            "  its repos couldn't be checked: {}",
            crate::text::lines(&format!("{e:#}"))
        )],
    };
    // Files only the env has: a folder that isn't a git repository has no other check.
    let files: Vec<String> = match crate::commands::unpulled(ctx, env) {
        Ok(found) => found.iter().map(|u| format!("  {u}")).collect(),
        Err(e) => vec![format!(
            "  its files couldn't be compared with yours: {}",
            crate::text::lines(&format!("{e:#}"))
        )],
    };
    let work = crate::used::Work::of(&found);
    finish_removal(ctx, env, yes, &lost, &files, Some(work));
}

/// `--rm`'s end: `lost` (work no remote has) and `files` (what the env's folder lacks) are
/// listed, and the env is removed unless they keep it. `work`: what its repos were just
/// found to hold, for an env that still runs.
fn finish_removal(
    ctx: &Ctx,
    env: &str,
    yes: bool,
    lost: &[String],
    files: &[String],
    work: Option<crate::used::Work>,
) {
    let terminal = crate::prompt::interactive() && std::io::stderr().is_terminal();
    let step = removal(!lost.is_empty() || !files.is_empty(), yes, terminal);
    let gone = if step == Removal::Remove {
        ", removed with it"
    } else {
        ""
    };
    if !lost.is_empty() {
        err!("Work in `{env}` that no remote has{gone}:");
        for line in lost {
            eprintln!("{line}");
        }
    }
    if !files.is_empty() {
        err!("In `{env}` and not in your folder{gone}:");
        for line in files {
            eprintln!("{line}");
        }
    }
    let remove = match step {
        Removal::Remove => true,
        Removal::Keep => false,
        Removal::Ask => {
            let question = format!("Remove env `{env}` anyway? [y/N]");
            let line = crate::progress::pause(|| {
                eprint!("{}", crate::style::err().question(&question));
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                line
            });
            matches!(line.trim(), "y" | "Y" | "yes")
        }
    };
    if !remove {
        // The note says it is stopped: once.
        if let Err(e) = env::down_with(ctx, env, work) {
            crate::progress::warn(&format!("env `{env}` not stopped ({e:#})"));
        }
        err_text!(
            "{}",
            kept_note(env, step == Removal::Ask, !files.is_empty())
        );
        return;
    }
    match crate::commands::remove_env(ctx, env) {
        Ok(()) => err!("env `{env}` removed"),
        Err(e) => crate::progress::warn(&format!("env `{env}` not removed ({e:#})")),
    }
}

/// Send `signal` to the processes of the run `mark` names in the env's dev container. As the
/// dev user: root there lacks CAP_SYS_PTRACE, so it can't read another user's environ.
fn signal_run(ctx: &Ctx, dev: &str, mark: &str, signal: &str) {
    ctx.rt
        .succeeds(exec(dev).user(UID).sh_with(SIGNAL_RUN, [signal, mark]));
}

/// Write the agent's answer to `path` when given (the rest to stderr should that fail), else
/// to stdout.
fn answer(
    mut out: impl io::Read,
    path: Option<&str>,
    file: &std::path::Path,
    err_tty: bool,
) -> io::Result<()> {
    let Some(path) = path else {
        let terminal = io::stdout().is_terminal();
        return relay(&mut out, &mut io::stdout().lock(), terminal);
    };
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(file);
    match opened.map(|mut f| relay(&mut out, &mut f, false)) {
        Ok(Ok(())) => Ok(()),
        // A write that fails leaves the rest on stderr rather than lost.
        Ok(Err(e)) | Err(e) => {
            crate::progress::warn(&format!("{path} not written whole ({e}); the rest follows"));
            relay(&mut out, &mut io::stderr(), err_tty)
        }
    }
}

/// The most of an agent's answer `umpio run` writes.
const ANSWER_CAP: usize = 64 << 20;

/// Copy what the sandbox prints to `to`, up to [`ANSWER_CAP`]: escaped (`text::lines`) for a
/// `terminal`, as it is elsewhere.
fn relay(
    mut from: impl std::io::Read,
    to: &mut dyn std::io::Write,
    terminal: bool,
) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut pending = Vec::new();
    let mut left = ANSWER_CAP;
    loop {
        let n = from.read(&mut buf)?;
        let take = n.min(left);
        if take < n && left > 0 {
            crate::progress::warn(&format!("the output was cut at {} MiB", ANSWER_CAP >> 20));
        }
        left -= take;
        if terminal {
            pending.extend_from_slice(&buf[..take]);
            // Whole lines, so a character split between reads is decoded whole.
            let upto = if n == 0 || pending.len() > 1 << 16 {
                pending.len()
            } else {
                pending
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |i| i + 1)
            };
            if upto > 0 {
                let text = String::from_utf8_lossy(&pending[..upto]);
                to.write_all(crate::text::lines(&text).as_bytes())?;
                to.flush()?;
                pending.drain(..upto);
            }
        } else {
            to.write_all(&buf[..take])?;
        }
        if n == 0 {
            return to.flush();
        }
    }
}

/// `umpio agent rm`: drop the agent from the env's config (one the team's umpio.toml gives as
/// `-<agent>` in it), and its hosts from the policy of a running env. Its install and sessions
/// stay in the env's home.
pub fn rm(env_name: &str, agent: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let a = profile(agent)?;
    let mut f = EnvFile::load(&ctx.paths, env_name)?;
    let own = f.cfg.agents.contains(agent);
    if own {
        f.remove_agent(agent)?;
    }
    // Its umpio.toml gives it too, or alone: the env's own file drops it.
    if env::layered(&ctx, env_name)?.agents.contains(agent) {
        f.add_agent(&format!("-{agent}"))?;
        sync::reapply(&ctx, env_name)?;
        let title = format!("env `{env_name}` drops `{agent}`, which its {PROJECT_FILE} gives");
        let rows = [("add back", format!("umpio agent add {agent} -e {env_name}"))];
        block!("{}", crate::prompt::summary(&title, &rows));
        return Ok(ExitCode::SUCCESS);
    }
    if !own {
        bail!(
            "env `{env_name}` has no agent `{agent}` (`umpio agent list -e {env_name}` lists \
             its agents)"
        );
    }
    sync::reapply(&ctx, env_name)?;
    out!(
        "removed agent `{agent}` from env `{env_name}`; its files stay in the env's home \
         (`{}` in ~/.local/bin), and its credential in the env's config",
        a.command
    );
    Ok(ExitCode::SUCCESS)
}

/// `umpio agent run`: as `agent add` when the env doesn't have the agent ready, then run it.
/// What the gate denied meanwhile is listed on stderr when it ends.
pub fn run(env_name: &str, agent: &str, yolo: bool, args: &[String]) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let a = profile(agent)?;
    let added = list_agent(&ctx, env_name, agent)?;
    let dev = names::dev(env_name);
    let cfg = env::own(&ctx, env_name)?;
    if added || !ctx.rt.is_running(&dev) || !has_credential(&cfg, &a) || !installed(&ctx, &dev, &a)
    {
        env::up(
            &ctx,
            env_name,
            &env::UpOptions {
                quiet: true,
                ..Default::default()
            },
        )?;
    } else {
        ready(&ctx, env_name)?;
    }
    // `up` asked, or without a terminal said how to set one.
    if !has_credential(&env::own(&ctx, env_name)?, &a) {
        err!("Then run `umpio agent run -e {env_name} {agent}` again.");
        return Ok(ExitCode::FAILURE);
    }
    let mut argv = vec![sh_quote(&a.command)];
    if yolo {
        argv.extend(a.yolo.iter().map(|s| sh_quote(s)));
    }
    let own = env::layered(&ctx, env_name)?
        .agents
        .get(agent)
        .map(|o| o.args.clone())
        .unwrap_or_default();
    argv.extend(own.iter().chain(args).map(|s| sh_quote(s)));
    session(&ctx, env_name, &format!("exec {}", argv.join(" ")))
}

/// Agent `a`'s command line for one prompt (`umpio run`), quoted: its headless arguments, the
/// env's `args` and `headless_args` where `{args}` says.
fn headless_argv(
    a: &profiles::Agent,
    opts: &crate::config::AgentOpts,
    prompt: &str,
) -> Vec<String> {
    let mut argv = vec![sh_quote(&a.command)];
    for x in &a.headless {
        if x == "{args}" {
            argv.extend(
                opts.args
                    .iter()
                    .chain(&opts.headless_args)
                    .map(|s| sh_quote(s)),
            );
        } else {
            argv.push(sh_quote(&x.replace("{prompt}", prompt)));
        }
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An env whose only agent, Claude Code, has `opts`, with a model server `local` serving
    /// the Anthropic API when `server`.
    fn claude_env(opts: &crate::config::AgentOpts, server: bool) -> EnvConfig {
        let local: Server =
            toml::from_str("url = \"http://localhost:11434\"\napi = [\"anthropic\"]\n").unwrap();
        EnvConfig {
            servers: server
                .then(|| ("local".to_string(), local))
                .into_iter()
                .collect(),
            agents: crate::config::Agents(vec![("claude".into(), opts.clone())]),
            ..Default::default()
        }
    }

    fn on_server() -> crate::config::AgentOpts {
        crate::config::AgentOpts {
            model: Some("qwen3".into()),
            model_server: Some("local".into()),
            ..Default::default()
        }
    }

    #[test]
    fn claude_on_a_model_server_gets_its_url_and_one_model_and_loses_them_with_it() {
        let a = profiles::agent("claude").unwrap();
        let at = |sets: &[profiles::JsonSet], path: &[&str]| -> Vec<serde_json::Value> {
            sets.iter()
                .filter(|s| s.file == "~/.claude/settings.json" && s.path == path)
                .map(|s| s.value.clone())
                .collect()
        };
        let opts = on_server();
        let (sets, now) = settings(&a, &opts, &claude_env(&opts, true), &Default::default());
        let url = at(&sets, &["env", "ANTHROPIC_BASE_URL"]);
        assert!(
            matches!(url.as_slice(), [u] if u.as_str().is_some_and(|u| u.starts_with("http") && !u.contains('{'))),
            "{url:?}"
        );
        assert_eq!(at(&sets, &["model"]), [serde_json::json!("qwen3")]);
        assert_eq!(now.default.as_deref(), Some("local"));

        // The server gone, a cloud model chosen: what the server's entries wrote comes back
        // null, ahead of what is written now.
        let cloud = crate::config::AgentOpts {
            model: Some("opus".into()),
            ..Default::default()
        };
        let (sets, after) = settings(&a, &cloud, &claude_env(&cloud, false), &now);
        assert!(after.is_empty());
        for d in &a.model_server.as_ref().unwrap().default {
            assert!(
                sets.iter()
                    .any(|s| s.file == d.file && s.path == d.path && s.value.is_null()),
                "{:?} stays",
                d.path
            );
        }
        let adds = sets.iter().position(|s| !s.value.is_null()).unwrap();
        assert!(sets[adds..].iter().all(|s| !s.value.is_null()), "{sets:?}");
        assert_eq!(at(&sets[adds..], &["model"]), [serde_json::json!("opus")]);
    }

    #[test]
    fn an_agent_that_fails_to_set_up_keeps_what_was_recorded_for_it() {
        let opts = on_server();
        let cfg = claude_env(&opts, true);
        let old = servers::Written {
            each: BTreeSet::from(["old".to_string()]),
            default: Some("old".into()),
        };
        let recorded = Configured {
            written: BTreeMap::from([("claude".to_string(), old)]),
            sums: BTreeMap::from([("claude".to_string(), "old sum".to_string())]),
        };
        let mut done = Configured {
            written: recorded.written.clone(),
            sums: recorded.sums.clone(),
        };
        done.configure(&cfg, None, Write::All, |_, _| bail!("the env stopped"));
        assert_eq!(done, recorded);
        done.configure(&cfg, None, Write::All, |_, _| Ok(()));
        assert_eq!(done.written["claude"].default.as_deref(), Some("local"));
        assert_ne!(done.sums["claude"], "old sum");
    }

    #[cfg(unix)]
    #[test]
    fn up_sets_up_an_agent_with_options_and_the_others_only_once_home_files_are_copied() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(
            crate::paths::Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            },
            Default::default(),
            crate::runtime::recording(dir.path(), ""),
        );
        let mut cfg = claude_env(&on_server(), true);
        for name in profiles::agent_names().filter(|n| *n != "claude") {
            cfg.agents.0.push((name.into(), Default::default()));
        }
        let with_options: Vec<String> = Configured::default()
            .wanted(&cfg, None)
            .into_iter()
            .filter(|w| !w.sets.is_empty())
            .map(|w| w.name)
            .collect();
        assert!(with_options.contains(&"claude".into()));
        assert!(with_options.len() < cfg.agents.0.len(), "{with_options:?}");

        for home in [Some(1), None] {
            let mut b = Batch::default();
            let env = b.add(Step::root(["true"]));
            if home.is_some() {
                b.add(Step::user(UID, ["true"]).after(env));
            }
            let setups = configure_steps(&ctx, "web", &cfg, &mut b, env, home).unwrap();
            for (w, ix) in &setups.steps {
                let after = &b.steps()[*ix].after;
                if with_options.contains(&w.name) {
                    assert_eq!(after, &[env], "{}", w.name);
                } else {
                    assert_eq!(after, &[env, 1], "{}", w.name);
                }
            }
            let expected = if home.is_some() {
                cfg.agents.0.len()
            } else {
                with_options.len()
            };
            assert_eq!(setups.steps.len(), expected);
        }
    }

    #[test]
    fn rm_after_a_run_loses_no_unpushed_work_unasked() {
        // Nothing unpushed: removed, whoever runs it.
        assert_eq!(removal(false, false, false), Removal::Remove);
        assert_eq!(removal(false, false, true), Removal::Remove);
        // Unpushed work: `--yes` removes it, a terminal is asked, a scheduled run keeps it.
        assert_eq!(removal(true, true, false), Removal::Remove);
        assert_eq!(removal(true, true, true), Removal::Remove);
        assert_eq!(removal(true, false, true), Removal::Ask);
        assert_eq!(removal(true, false, false), Removal::Keep);
    }

    #[test]
    fn an_env_rm_kept_names_the_commands_that_remove_it() {
        assert_eq!(
            kept_note("job", false, false),
            "env `job` kept, stopped: it holds work that is nowhere else. `umpio rm -e job \
             --yes` removes it; `umpio run … --rm --yes` removes an env whatever its run leaves"
        );
        assert!(
            kept_note("job", false, true)
                .contains("`umpio up -e job` and `umpio pull -e job` bring its files")
        );
        assert_eq!(
            kept_note("job", true, true),
            "env `job` kept, stopped (`umpio rm -e job` removes it)"
        );
    }

    #[test]
    fn a_run_pulls_after_the_agent_unless_umpio_stopped_it() {
        // (why the agent was stopped, --pull, an unattended pull then or at the env's stop)
        let ended = |reviewed| After::Ended { reviewed };
        assert_eq!(after(None, false, false), ended(false));
        assert_eq!(after(None, true, false), ended(true));
        assert_eq!(after(None, false, true), ended(false));
        // Cut short, whatever cut it: half-done files don't land, and the env is kept.
        for stop in [Stop::Interrupt, Stop::Timeout, Stop::Output] {
            assert!(matches!(after(Some(stop), true, false), After::Kept(_)));
            assert!(matches!(after(Some(stop), false, true), After::Kept(_)));
            // With no pull to come the run ends as it was told to.
            assert_eq!(after(Some(stop), false, false), ended(false));
        }
        assert_eq!(
            after(Some(Stop::Timeout), false, true),
            After::Kept("stopped at its --timeout")
        );
    }

    #[test]
    fn a_pull_that_left_something_out_shows_in_a_successful_runs_exit_code() {
        assert_eq!(exit_code(0, false), 0);
        assert_eq!(exit_code(0, true), 75);
        // The agent's own failure stays the code.
        assert_eq!(exit_code(2, true), 2);
        assert!(![0, 1, TIMED_OUT, INTERRUPTED].contains(&autopull::INCOMPLETE));
    }

    #[test]
    fn rm_ends_a_run_before_down_does() {
        assert_eq!(End::of(false, false, false), End::Leave);
        assert_eq!(End::of(true, false, false), End::Down);
        assert_eq!(End::of(false, true, false), End::Remove { yes: false });
        // `--rm` stops the env as part of removing it: `--down` beside it adds nothing.
        assert_eq!(End::of(true, true, true), End::Remove { yes: true });
    }

    fn cfg(text: &str) -> EnvConfig {
        toml::from_str(text).unwrap()
    }

    fn agent(name: &str) -> profiles::Agent {
        profiles::agent(name).unwrap()
    }

    #[test]
    fn only_an_auth_kind_or_a_login_inside_is_a_credential() {
        let claude = agent("claude");
        for (text, has) in [
            ("", false),
            ("[credentials.anthropic]\nserver_tools = true", false),
            ("[credentials.anthropic]\nlogin_inside = false", false),
            ("[credentials.openai]\napi_key = \"env:KEY\"", false),
            (
                "[credentials.anthropic]\noauth_token = \"env:T\"\nserver_tools = true",
                true,
            ),
            ("[credentials.anthropic]\nlogin_inside = true", true),
        ] {
            assert_eq!(has_credential(&cfg(text), &claude), has, "{text}");
        }
        assert_eq!(
            current(
                &cfg("[credentials.anthropic]\napi_key = \"env:K\"\nserver_tools = true"),
                &claude
            ),
            Some(Auth::Kind {
                provider: "anthropic".into(),
                kind: "api_key".into(),
                reference: "env:K".into(),
            })
        );
        assert_eq!(
            current(
                &cfg("[credentials.openai]\nlogin_inside = true"),
                &agent("opencode")
            ),
            Some(Auth::LoginInside {
                provider: "openai".into()
            })
        );
    }

    #[test]
    fn a_credential_step_ends_with_its_summary() {
        let claude = agent("claude");
        let kind = "[credentials.anthropic]\noauth_token = \"keyring:umpio/anthropic.oauth_token\"";
        assert_eq!(
            summary("web", "claude", &claude, &cfg(kind)),
            "Claude Code\n  \
             credential   Claude subscription token = keyring:umpio/anthropic.oauth_token\n  \
             change it    umpio agent auth -e web claude"
        );
        assert_eq!(
            summary(
                "web",
                "claude",
                &claude,
                &cfg("[credentials.anthropic]\nlogin_inside = true")
            ),
            "Claude Code\n  \
             credential   log in inside the env (code in the env can read the session)\n  \
             sign in      run `claude` in `umpio shell` and log in (the session has full scopes)\n  \
             change it    umpio agent auth -e web claude"
        );
        assert_eq!(
            summary("web", "claude", &claude, &cfg("")),
            "Claude Code\n  credential   none yet\n  change it    umpio agent auth -e web claude"
        );
        // Antigravity has no credential the gate could add: nothing to change it to.
        let agy = cfg("[credentials.antigravity]\nlogin_inside = true");
        assert!(!summary("web", "agy", &agent("agy"), &agy).contains("change it"));
        // An agent with several providers can have one more.
        let key = cfg("[credentials.openai]\napi_key = \"env:KEY\"");
        assert_eq!(
            summary("web", "opencode", &agent("opencode"), &key),
            "OpenCode\n  \
             credential    OpenAI API key = env:KEY\n  \
             change it     umpio agent auth -e web opencode\n  \
             add another   umpio agent auth -e web opencode"
        );
        for (name, have) in [("claude", kind), ("agy", "")] {
            let s = summary("a-long-env-name", name, &agent(name), &cfg(have));
            assert!(s.lines().all(|l| l.chars().count() < 80), "{s}");
        }
    }

    #[test]
    fn configured_arguments_go_before_the_prompt_of_a_headless_run() {
        let opts = crate::config::AgentOpts {
            args: vec!["--tools".into(), "Bash,Read,Edit".into()],
            headless_args: vec!["--bare".into()],
            ..Default::default()
        };
        assert_eq!(
            headless_argv(&agent("claude"), &opts, "say hi").join(" "),
            "claude --tools Bash,Read,Edit --bare -p --dangerously-skip-permissions \
             --output-format text 'say hi'"
        );
        // After the subcommand, where OpenCode takes its flags.
        let lean = crate::config::AgentOpts {
            headless_args: vec!["--agent".into(), "lean".into()],
            ..Default::default()
        };
        assert_eq!(
            headless_argv(&agent("opencode"), &lean, "x").join(" "),
            "opencode run --agent lean x"
        );
    }

    #[test]
    fn a_model_server_beside_the_cloud_is_where_it_starts_and_a_switch() {
        let both = cfg(r#"
[credentials.openai]
api_key = "env:KEY"
[servers.mtplx]
url = "http://localhost:8000"
api = ["openai", "anthropic"]
[agents.codex]
model_server = "mtplx"
model = "qwen3"
"#);
        let codex = agent("codex");
        assert!(has_credential(&both, &codex));
        let s = summary("web", "codex", &codex, &both);
        let row = |key: &str| {
            s.lines()
                .find_map(|l| l.trim().strip_prefix(key).map(str::trim))
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(
            row("starts on"),
            "model server `mtplx` (http://localhost:8000)"
        );
        assert_eq!(row("model"), "qwen3");
        assert_eq!(row("credential"), "OpenAI API key = env:KEY");
        assert_eq!(
            row("switch"),
            "`codex --profile umpio-mtplx` (the cloud: `--profile cloud`)"
        );
        assert!(s.lines().all(|l| l.chars().count() < 80), "{s}");
        // Claude Code has one endpoint a session: a server it doesn't start on is no way in.
        let claude = agent("claude");
        assert!(!has_credential(&both, &claude));
        let only = cfg(r#"
[servers.box]
url = "https://box.lan"
api = ["anthropic"]
model = "q"
[agents.claude]
model_server = "box"
"#);
        assert!(has_credential(&only, &claude));
        assert!(!summary("web", "claude", &claude, &only).contains("none yet"));
    }

    #[test]
    fn an_agent_is_ready_only_when_it_can_sign_in() {
        let claude = agent("claude");
        assert_eq!(
            installed_line(&EnvConfig::default(), "web", "claude", &claude),
            "Claude Code installed. It can't reach Anthropic API until it has a credential:\n  \
             `umpio agent auth -e web claude`"
        );
        assert_eq!(
            installed_line(&EnvConfig::default(), "web", "opencode", &agent("opencode")),
            "OpenCode installed. It can't reach a model provider until it has a credential:\n  \
             `umpio agent auth -e web opencode`"
        );
        let kind = cfg("[credentials.anthropic]\noauth_token = \"env:T\"\nserver_tools = true");
        assert_eq!(
            installed_line(&kind, "web", "claude", &claude),
            "Claude Code is ready: `umpio agent run -e web claude`"
        );
        let inside = cfg("[credentials.anthropic]\nlogin_inside = true");
        assert_eq!(
            installed_line(&inside, "unsaid", "claude", &claude),
            "Claude Code is ready: `umpio agent run -e unsaid claude` (it asks you to sign in on \
             its first run)"
        );
        // Once its step's summary said how it signs in, the line doesn't again.
        mark_settled("said", "claude");
        assert_eq!(
            installed_line(&inside, "said", "claude", &claude),
            "Claude Code is ready: `umpio agent run -e said claude`"
        );
    }

    #[test]
    fn the_scripted_form_names_the_real_kinds_suggested_first() {
        assert_eq!(
            scripted(&agent("claude")),
            ["oauth_token=<ref>", "api_key=<ref>", "login_inside"]
        );
        assert_eq!(scripted(&agent("agy")), ["login_inside"]);
        assert_eq!(
            scripted_command("web", "claude", &agent("claude"), "auth"),
            "`umpio agent auth -e web claude --credential oauth_token=<ref>` (or `api_key=<ref>`, \
             `login_inside`)"
        );
        let open = scripted(&agent("opencode"));
        assert_eq!(open[0], "anthropic.oauth_token=<ref>");
        assert!(open.contains(&"openai.login_inside".to_string()));
    }

    #[test]
    fn a_timeout_is_a_duration_above_zero() {
        assert_eq!(parse_timeout("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_timeout("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_timeout("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_timeout("0").is_err());
        assert!(parse_timeout("1y").is_err());
        assert!(parse_timeout("soon").is_err());
    }
}

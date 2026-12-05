//! Egress rules and access requests: the core behind `luoto allow`, `revoke`, `approve` and
//! `reject` and the UI's rule and request routes.

use anyhow::{Context, Result, bail};
use chrono::{TimeDelta, Utc};
use luoto_shared::api::{AccessRequest, Install, Narrowing, RequestStatus};
use luoto_shared::ctl::GateCtl;
use luoto_shared::policy::{
    Access, AccessLevel, Mode, Policy, Rule, RuleOrigin, Severity, validate_rule,
};
use serde::Serialize;
use std::time::Duration;

use crate::baseline::{Baseline, Refusal};
use crate::config::{EnvFile, new_rule_id};
use crate::env::{Ctx, Env};
use crate::runtime::{OlderHelper, States};
use crate::{ctl, names, sync};

/// A duration as every flag that takes one writes it: a whole number and its unit, s, m, h
/// or d (`30m`, `2h`, `1d`).
pub fn parse_duration(s: &str) -> Result<TimeDelta> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: i64 = num
        .parse()
        .with_context(|| format!("bad duration `{s}` (30m, 2h, 1d)"))?;
    let d = match unit {
        "s" => TimeDelta::try_seconds(n),
        "m" => TimeDelta::try_minutes(n),
        "h" => TimeDelta::try_hours(n),
        "d" => TimeDelta::try_days(n),
        _ => bail!("bad duration `{s}`: a number and s, m, h or d (30m, 2h, 1d)"),
    };
    d.with_context(|| format!("duration `{s}` is too long"))
}

#[derive(clap::Args)]
pub struct AllowOpts {
    /// The host (`docs.rs`), a wildcard over its subdomains (`*.docs.rs`), or a URL; with a
    /// port (`k8s.example.com:6443`), only that port.
    pub host: String,
    /// Any method (default: read-only GET/HEAD/OPTIONS).
    #[arg(long)]
    pub write: bool,
    /// Specific methods instead of read/write (repeatable).
    #[arg(long = "method", value_name = "METHOD")]
    pub methods: Vec<String>,
    /// Path globs (repeatable), e.g. `/serde/**`.
    #[arg(long = "path", value_name = "GLOB")]
    pub paths: Vec<String>,
    /// Expire after this long (30m, 2h, 1d).
    #[arg(long = "for", value_name = "DURATION")]
    pub window: Option<String>,
    /// Opaque tunnel (no inspection) for any client and protocol: certificate-pinning
    /// clients, a database with `--port`.
    #[arg(long)]
    pub tunnel: bool,
    /// Allow websocket upgrades.
    #[arg(long)]
    pub ws: bool,
    /// How long the host may stay silent before the gate closes the connection (30m, 2h, 1d;
    /// at most a day), for long polls such as `kubectl logs -f`.
    #[arg(long, value_name = "DURATION")]
    pub idle: Option<String>,
    /// Allow private/host addresses (e.g. a service on your machine).
    #[arg(long)]
    pub private: bool,
    /// The CA its certificate is signed by, a PEM file here (an internal service's): trusted
    /// for this host only, so the gate can inspect it.
    #[arg(long, value_name = "FILE")]
    pub ca: Option<std::path::PathBuf>,
    /// The one port it covers (default: 80 and 443).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,
    /// Why the rule is there, kept with it.
    #[arg(long)]
    pub note: Option<String>,
    /// Accept risky rules (wildcards over shared domains, `*`, write) without asking.
    #[arg(long)]
    pub force: bool,
}

pub fn build_rule(o: &AllowOpts) -> Result<Rule> {
    let (host, port) = rule_target(&o.host, o.port)?;
    if let Some(idle) = &o.idle {
        luoto_shared::policy::parse_idle(idle).map_err(anyhow::Error::msg)?;
    }
    let access = if !o.methods.is_empty() {
        Access::Methods(o.methods.iter().map(|m| m.to_ascii_uppercase()).collect())
    } else if o.write || o.tunnel {
        Access::Level(AccessLevel::Write)
    } else {
        Access::Level(AccessLevel::Read)
    };
    Ok(Rule {
        id: Some(new_rule_id()),
        host,
        port,
        access,
        paths: o.paths.clone(),
        expires: o
            .window
            .as_deref()
            .map(parse_duration)
            .transpose()?
            .map(|d| Utc::now() + d),
        mode: if o.tunnel {
            Mode::Tunnel
        } else {
            Mode::Inspect
        },
        ws: o.ws,
        max_body: None,
        allow_private: o.private,
        note: o.note.clone(),
        ignore_case: false,
        idle: o.idle.clone(),
        // Kept as a full path: the env file is read from anywhere.
        ca: o
            .ca
            .as_deref()
            .map(|p| {
                let p = crate::workspace::expand(&p.to_string_lossy());
                std::fs::canonicalize(&p)
                    .map(|p| p.to_string_lossy().into_owned())
                    .with_context(|| format!("the CA {}", p.display()))
            })
            .transpose()?,
    })
}

/// The port `target` names after its host `bare` (`host:7443`, a URL's), as `host_of` read it.
/// The host pattern a rule matches and its port, from what the user typed for one (`*`,
/// `*.example.com`, an address range, a name or address, each maybe with `:port`, or a URL)
/// and the port given apart, if any.
pub fn rule_target(typed: &str, port: Option<u16>) -> Result<(String, Option<u16>)> {
    use luoto_shared::host;
    let t = typed.trim();
    let (pattern, named) = match t.split_once('/') {
        // An address range, maybe with a port after its prefix length.
        Some((addr, len))
            if !t.contains("://")
                && addr
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok() =>
        {
            match len.split_once(':') {
                Some((len, p)) => (format!("{addr}/{len}"), Some(p)),
                None => (t.to_string(), None),
            }
        }
        _ => {
            let (h, p) = host::split_target(t);
            (h.to_string(), p)
        }
    };
    let named = named
        .map(|p| {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .with_context(|| format!("`{t}`: {p} is not a port"))
        })
        .transpose()?;
    let port = match (port, named) {
        (Some(p), Some(n)) if p != n => bail!("`{t}` names port {n} and --port {p}: give one"),
        (p, n) => p.or(n),
    };
    let pattern = match host::normalize_pattern(&pattern) {
        Some(p) => p,
        None if pattern.starts_with("*.") || pattern.contains('/') => {
            bail!("`{t}` is not a host, a wildcard over one or an address range")
        }
        None => host::normalize_host(&pattern)?,
    };
    Ok((pattern, port))
}

/// Whether `typed` names rule `r`: its id, or its host as `luoto allow` takes one
/// (`k8s.example.com:7443`, a URL, any case); with a port, only that port's rules.
pub fn named_by(r: &Rule, typed: &str) -> bool {
    let typed = typed.trim();
    if r.id.as_deref() == Some(typed) || r.host == typed {
        return true;
    }
    rule_target(typed, None).is_ok_and(|(host, port)| {
        luoto_shared::host::normalize_pattern(&r.host).is_some_and(|h| h == host)
            && port.is_none_or(|p| r.port == Some(p))
    })
}

/// `rule`'s host as a rule matches it, with the port it named, for a rule made elsewhere than
/// [`build_rule`] (the UI).
fn normalize(rule: &mut Rule) -> Result<()> {
    (rule.host, rule.port) = rule_target(&rule.host, rule.port)?;
    Ok(())
}

/// How a rule comes to be added: `luoto allow` (or the UI's rule) in env `env`, or approving
/// request `id` there.
#[derive(Clone, Copy)]
enum Asked<'a> {
    Allow(&'a str),
    Approve(&'a str, u64),
}

impl Asked<'_> {
    /// Who asks: you, or the sandbox's request, which shows more of what it asks for as risks.
    fn origin(self) -> RuleOrigin {
        match self {
            Asked::Allow(_) => RuleOrigin::Host,
            Asked::Approve(..) => RuleOrigin::Request,
        }
    }

    /// The command that adds what the organization baseline allows of `rule`.
    fn instead(self, refusal: Refusal, rule: &Rule) -> String {
        match (self, refusal) {
            (Asked::Allow(env), Refusal::EveryHost) => {
                format!("`luoto allow -e {env} <host>` allows one host")
            }
            (Asked::Allow(env), Refusal::Tunnel) => {
                let inspected = Rule {
                    mode: Mode::Inspect,
                    ..rule.clone()
                };
                format!(
                    "`luoto allow -e {env} {}` allows it inspected",
                    allow_args(&inspected)
                )
            }
            (Asked::Approve(env, id), Refusal::EveryHost) => {
                format!("`luoto approve -e {env} {id} --host <host>` grants one host")
            }
            (Asked::Approve(env, id), Refusal::Tunnel) => {
                format!("`luoto approve -e {env} {id} --inspect` grants it inspected")
            }
        }
    }
}

/// The risks of adding `rule` to an env with `policy` under `baseline`, or why it is refused:
/// refused when it is invalid, the baseline refuses it, or it is a tunnel over a host where the
/// gate strips credentials, guards writes or applies a deny (see `Policy::tunnel_bypass`); a
/// risk when it covers a host the gate puts one of your credentials on.
fn risks(policy: &Policy, baseline: &Baseline, rule: &Rule, asked: Asked) -> Result<Vec<String>> {
    let issues = validate_rule(rule, asked.origin());
    if let Some(e) = issues.iter().find(|i| i.severity == Severity::Error) {
        bail!("{}", e.message);
    }
    if let Some(r) = baseline.refuses(rule) {
        bail!("{r}: {}", asked.instead(r, rule));
    }
    if rule.mode == Mode::Tunnel
        && let Some(why) = policy.tunnel_bypass(&rule.host)
    {
        bail!("{why}");
    }
    let mut out: Vec<String> = issues.into_iter().map(|i| i.message).collect();
    out.extend(policy.credentials_reached(rule));
    Ok(out)
}

/// Risks a rule carries that the user has yet to accept; the CLI asks, the UI answers 409.
#[derive(Debug)]
pub struct Risks(pub Vec<String>);

impl std::fmt::Display for Risks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the rule has risks: {}", self.0.join("; "))
    }
}

impl std::error::Error for Risks {}

/// Add `rule` to env `e`, failing with [`Risks`] unless `force` accepts them. The rule as
/// added: with an id.
pub fn add_rule_checked(e: &mut Env, rule: Rule, force: bool) -> Result<Rule> {
    let asked = Asked::Allow(e.name);
    add_checked(e, rule, force, asked)
}

/// [`add_rule_checked`], asked as `asked` says: checked against the env's plan as `e` has it,
/// then applied with the plan compiled anew.
fn add_checked(e: &mut Env, mut rule: Rule, force: bool, asked: Asked) -> Result<Rule> {
    let p = e.plan()?;
    rule.id.get_or_insert_with(new_rule_id);
    normalize(&mut rule)?;
    let risks = risks(&p.compiled.policy, &p.cfg.baseline, &rule, asked)?;
    if !risks.is_empty() && !force {
        return Err(Risks(risks).into());
    }
    e.edit(|f| f.add_rule(&rule))?;
    reapply_rules(e)?;
    Ok(rule)
}

/// [`sync::reapply_with`] after a change to the env's rules alone. The policy reaches the gate
/// before anything runs in the dev container, so a helper older than this luoto (an env left
/// running across an upgrade) leaves the change applied: what it can't take, the env's
/// variables and agents, a rule doesn't change.
fn reapply_rules(e: &mut Env) -> Result<()> {
    match sync::reapply_with(e) {
        Err(err) if err.downcast_ref::<OlderHelper>().is_none() => Err(err),
        _ => Ok(()),
    }
}

/// What a host resolves to on this machine, asked as a rule for it is made: a rule reaches a
/// private address only with `allow_private`, and a normal-looking name may have one (a host on
/// the user's network or behind a VPN). The gate vets every address again when it dials.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Resolved {
    /// The private addresses it resolves to (your network, a VPN).
    pub private: Vec<String>,
    /// It resolves to an address the gate never dials (loopback, cloud metadata), whatever
    /// a rule says.
    pub never: bool,
}

/// How long [`resolve`] waits for this machine's resolver.
const RESOLVE_WAIT: Duration = Duration::from_secs(2);

/// [`Resolved`] for `host`: nothing for a wildcard, a name that doesn't resolve in time or one
/// that isn't a host.
pub fn resolve(host: &str) -> Resolved {
    let Ok(host) = luoto_shared::host::normalize_host(host) else {
        return Resolved::default();
    };
    let addrs: Vec<std::net::IpAddr> = if let Ok(ip) = host.parse() {
        vec![ip]
    } else {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::net::ToSocketAddrs;
            let found = (host.as_str(), 443)
                .to_socket_addrs()
                .map(|a| a.map(|s| s.ip()).collect::<Vec<_>>());
            let _ = tx.send(found.unwrap_or_default());
        });
        rx.recv_timeout(RESOLVE_WAIT).unwrap_or_default()
    };
    classify(&addrs)
}

fn classify(addrs: &[std::net::IpAddr]) -> Resolved {
    use luoto_shared::host::{is_never_dialed, is_private};
    let mut private: Vec<String> = addrs
        .iter()
        .filter(|ip| is_private(**ip) && !is_never_dialed(**ip))
        .map(ToString::to_string)
        .collect();
    private.dedup();
    Resolved {
        private,
        never: addrs.iter().any(|ip| is_never_dialed(*ip)),
    }
}

/// Replace env `e`'s rule `id` with `rule`, under a new id (so past events' "allowed by rule"
/// stays true of the rule they name), failing with [`Risks`] unless `force` accepts them; a
/// refused rule leaves the old one in place. The rule as saved.
pub fn replace(e: &mut Env, id: &str, mut rule: Rule, force: bool) -> Result<Rule> {
    let name = e.name;
    if !e.file()?.allow.iter().any(|r| r.id.as_deref() == Some(id)) {
        bail!(
            "`{name}` has no rule of yours with id `{}` (`luoto status -e {name}` lists them)",
            crate::text::display(id)
        );
    }
    rule.id = Some(new_rule_id());
    normalize(&mut rule)?;
    let p = e.plan()?;
    let risks = risks(
        &p.compiled.policy,
        &p.cfg.baseline,
        &rule,
        Asked::Allow(name),
    )?;
    if !risks.is_empty() && !force {
        return Err(Risks(risks).into());
    }
    e.edit(|f| f.replace_rule(id, &rule))?;
    reapply_rules(e)?;
    Ok(rule)
}

/// `add(force)`, asking on a terminal to accept the [`Risks`] it reports.
pub fn accepting_risks<T>(force: bool, mut add: impl FnMut(bool) -> Result<T>) -> Result<T> {
    match add(force) {
        Err(e) => match e.downcast::<Risks>() {
            Ok(Risks(risks)) => {
                for r in &risks {
                    crate::progress::warn(r);
                }
                if !crate::prompt::confirm("Accept these risks?") {
                    return Err(crate::prompt::declined("added", &with_force()));
                }
                add(true)
            }
            Err(e) => Err(e),
        },
        done => done,
    }
}

/// This command as it was given, with `--force`.
fn with_force() -> String {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| crate::text::sh_quote(&crate::text::display(&a)))
        .collect();
    format!("{} {} --force", names::instance(), args.join(" "))
}

/// Remove env `e`'s user rules with this id or host; how many there were.
pub fn remove(e: &mut Env, id_or_host: &str) -> Result<usize> {
    let name = e.name;
    let n = e.edit(|f| f.remove_rules(id_or_host))?;
    if n == 0 {
        bail!(
            "`{name}` has no rule of yours with id or host `{}` (`luoto status -e {name}` lists \
             them)",
            crate::text::display(id_or_host)
        );
    }
    reapply_rules(e)?;
    Ok(n)
}

/// The access requests filed with the env's gate; none while the gate is down.
/// What preset `name` opens, a line per rule (`registry.npmjs.org read-only`), for whoever
/// approves a request for it; `None` for a name that is no preset.
pub fn preset_hosts(name: &str) -> Option<Vec<String>> {
    use luoto_shared::policy::{Access, AccessLevel, Mode};
    let preset = luoto_shared::presets::get(name)?;
    Some(
        preset
            .rules
            .iter()
            .map(|r| {
                let host = match r.port {
                    Some(port) => format!("{}:{port}", r.host),
                    None => r.host.clone(),
                };
                let access = match (&r.mode, &r.access) {
                    (Mode::Tunnel, _) => "tunnel, uninspected".to_string(),
                    (_, Access::Level(AccessLevel::Read)) => "read-only".to_string(),
                    (_, Access::Level(AccessLevel::Write)) => "any method".to_string(),
                    (_, Access::Methods(ms)) => ms.join(", "),
                };
                // A preset's path lists run long; their count says they narrow it.
                match r.paths.len() {
                    0 => format!("{host} {access}"),
                    1 => format!("{host} {access}, only 1 path pattern"),
                    n => format!("{host} {access}, only {n} path patterns"),
                }
            })
            .collect(),
    )
}

pub fn requests(ctx: &Ctx, name: &str, states: &States) -> Result<Vec<AccessRequest>> {
    if !states.running(&names::gate(name)) {
        return Ok(Vec::new());
    }
    ctl::gate(&ctx.rt, name, &GateCtl::Requests)
}

/// `ctl` of the env's gate, which holds its requests; a gate that doesn't answer for not running
/// says so as every command does.
fn ask_gate<T: serde::de::DeserializeOwned>(ctx: &Ctx, name: &str, ctl: &GateCtl) -> Result<T> {
    crate::config::validate_name(name)?;
    if !ctx.paths.env_config(name).exists() {
        return Err(crate::config::no_env(name));
    }
    ctl::gate(&ctx.rt, name, ctl).map_err(|e| {
        if ctx.rt.is_running(&names::gate(name)) {
            e
        } else {
            crate::connect::not_running(name)
        }
    })
}

pub fn request(ctx: &Ctx, name: &str, id: u64) -> Result<AccessRequest> {
    ask_gate::<Vec<AccessRequest>>(ctx, name, &GateCtl::Requests)?
        .into_iter()
        .find(|r| r.id == id)
        .with_context(|| format!("no request #{id} in `{name}`"))
}

/// What a rule grants, for people: `docs.rs read-only (GET, HEAD, OPTIONS) paths /serde/**`,
/// `a tunnel to db.example.com:5432`. Its host and paths may come from the sandbox.
pub fn describe(rule: &Rule) -> String {
    let at = match rule.port {
        Some(port) => format!("{}:{port}", rule.host),
        None => rule.host.clone(),
    };
    if rule.mode == Mode::Tunnel {
        return format!("a tunnel to {}", crate::text::display(&at));
    }
    let paths = if rule.paths.is_empty() {
        String::new()
    } else {
        format!(" paths {}", rule.paths.join(","))
    };
    let ws = if rule.ws { ", websockets too" } else { "" };
    crate::text::display(&format!("{at} {}{paths}{ws}", rule.access.describe()))
}

/// What `luoto allow` takes to make `rule` again, without its access: the host, its port and
/// whether it tunnels (`k8s.example.com --port 7443 --tunnel`). Its host may come from the
/// sandbox.
pub fn allow_args(rule: &Rule) -> String {
    let mut args = crate::text::display(&rule.host);
    if let Some(port) = rule.port {
        args.push_str(&format!(" --port {port}"));
    }
    if rule.mode == Mode::Tunnel {
        args.push_str(" --tunnel");
    }
    if rule.ws {
        args.push_str(" --ws");
    }
    args
}

/// The rule a pending access request grants, narrowed by `narrow`; refused if `narrow` would
/// widen it.
pub fn grant(req: &AccessRequest, narrow: &Narrowing) -> Result<Rule> {
    if req.status != RequestStatus::Pending {
        bail!("request #{} is already {}", req.id, req.status);
    }
    req.grant(narrow).map_err(anyhow::Error::msg)
}

/// What approving a request did.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Approved {
    /// The rule an access request became.
    Rule(Rule),
    /// What an install request did, for people.
    Installed { installed: String },
    /// An install the gate denied hosts in: the request stays pending until it is approved
    /// again with them allowed for installs, or ended without them.
    Denied {
        install_denied: Vec<String>,
        /// Why the install failed, as luoto said it.
        failed: String,
    },
}

/// How an install request's approval treats the hosts the gate denies its install.
pub struct Installing<'a> {
    /// Allowed for the env's installs before it runs (saved to `[deps] hosts`).
    pub allow: Vec<String>,
    /// End it without installing: the user allows none of the hosts its install was denied.
    pub stop: bool,
    /// Answers for each new host the gate denies it.
    pub on_denied: &'a mut dyn FnMut(&[String]) -> crate::deps::Answer,
}

/// An install request asks for no access, so there is none to narrow or widen.
pub fn no_access_to_install(req: &AccessRequest, narrow: &Narrowing, private: bool) -> Result<()> {
    if !narrow.is_empty() || private {
        bail!(
            "request #{} asks for an install: there is no access to narrow or widen",
            req.id
        );
    }
    Ok(())
}

/// The rule an access request becomes under `policy`, narrowed by `narrow`, on the user's
/// network or VPN with `private`; refused when a `[[deny]]` takes all of it.
fn granted(
    policy: &Policy,
    req: &AccessRequest,
    narrow: &Narrowing,
    private: bool,
) -> Result<Rule> {
    if let Some(d) = policy.wholly_denied(&req.host) {
        bail!(
            "{} is refused by a [[deny]] rule ({}): approving request #{} would open nothing; \
             reject it, or remove the deny first",
            crate::text::display(&req.host),
            d.reason,
            req.id
        );
    }
    let mut rule = grant(req, narrow)?;
    rule.allow_private = private;
    Ok(rule)
}

/// What [`approve`] would ask the user to confirm for `req` so granted, or why it would refuse
/// it: the UI shows them before the user decides. Nothing for an install request.
pub fn approval_risks(
    e: &Env,
    req: &AccessRequest,
    narrow: &Narrowing,
    private: bool,
) -> Result<Vec<String>> {
    if req.install.is_some() {
        return Ok(Vec::new());
    }
    let p = e.plan()?;
    let mut rule = granted(&p.compiled.policy, req, narrow, private)?;
    normalize(&mut rule)?;
    risks(
        &p.compiled.policy,
        &p.cfg.baseline,
        &rule,
        Asked::Approve(e.name, req.id),
    )
}

/// Approve a pending request: an access request becomes a rule, narrowed by `narrow`,
/// reaching the host on the user's network or VPN with `private` (the user's answer, whatever
/// the request asked), and failing with [`Risks`] unless
/// `force`; an install request installs ([`approve_install`], hosts its install is denied left
/// pending). A request for a variable is refused: only a terminal asks for its value
/// (`vars::approve`).
pub fn approve(
    e: &mut Env,
    req: &AccessRequest,
    ttl: Option<&str>,
    narrow: &Narrowing,
    private: bool,
    force: bool,
) -> Result<Approved> {
    let (ctx, name) = (e.ctx, e.name);
    if let Some(var) = req.install.as_ref().and_then(Install::variable) {
        bail!(crate::vars::needs_terminal(name, req.id, var));
    }
    if req.install.is_some() {
        no_access_to_install(req, narrow, private)?;
        let mut later = |_: &[String]| crate::deps::Answer::Later;
        return approve_install(
            e,
            req,
            Installing {
                allow: Vec::new(),
                stop: false,
                on_denied: &mut later,
            },
        );
    }
    let policy = &e.plan()?.compiled.policy;
    let mut rule = granted(policy, req, narrow, private)?;
    rule.expires = ttl.map(parse_duration).transpose()?.map(|d| Utc::now() + d);
    rule.note = Some(format!("approved request #{}", req.id));
    // Of the policy before the rule, which leaves the denies as they are.
    let partly_denied = policy.partly_denied(&req.host);
    let rule = add_checked(e, rule, force, Asked::Approve(name, req.id))?;
    // The sandbox reads the note: it learns what it got, if less or more than it asked for.
    let mut notes = Vec::new();
    if !narrow.is_empty() {
        notes.push(format!("granted less: {}", describe(&rule)));
    }
    if rule.allow_private {
        notes.push("it reaches the host on the user's network or VPN".to_string());
    } else if req.private {
        notes.push("not on the user's network or VPN".to_string());
    }
    if partly_denied {
        notes.push("[[deny]] rules still refuse some of it".to_string());
    }
    let note = (!notes.is_empty()).then(|| notes.join("; "));
    ctl::gate::<AccessRequest>(
        &ctx.rt,
        name,
        &GateCtl::Resolve {
            id: req.id,
            approved: true,
            note,
        },
    )?;
    Ok(Approved::Rule(rule))
}

/// Grant a pending install request: the package or toolchain joins the env's config, so every
/// recreated container gets it too, and is installed now (its part only: one failing tool
/// holds no package back). Hosts the gate denies the install go to `how.on_denied`; left for
/// later, the request stays pending ([`Approved::Denied`]) and the config keeps only the hosts
/// allowed. Otherwise it is approved, its note telling the sandbox whether the install worked.
pub fn approve_install(e: &mut Env, req: &AccessRequest, how: Installing) -> Result<Approved> {
    let (ctx, name) = (e.ctx, e.name);
    let (install, part) = install_checked(name, req, &how.allow, how.stop)?;
    if install.is_push() {
        return crate::push::approve(ctx, name, req)
            .map(|installed| Approved::Installed { installed });
    }
    let what = crate::text::display(&install.describe());
    if let Install::Preset { name: preset } = install {
        e.edit(|f| {
            let mut presets = f.cfg.presets.clone();
            crate::config::extend_unique(&mut presets, [preset.clone()]);
            f.set_list("presets", &presets)
        })?;
        let note = match sync::reapply_with(e) {
            Ok(_) => "its hosts are open; the env's config keeps it".to_string(),
            Err(e) => format!("added to the env's config; applies on `luoto up` ({e:#})"),
        };
        ctl::gate::<AccessRequest>(
            &ctx.rt,
            name,
            &GateCtl::Resolve {
                id: req.id,
                approved: true,
                note: Some(note.clone()),
            },
        )?;
        return Ok(Approved::Installed {
            installed: format!("approved: {what}: {note}"),
        });
    }
    let written = e.edit(|f| {
        let written = write_install(f, install)?;
        if !how.allow.is_empty() {
            f.add_install_hosts(&how.allow)?;
        }
        Ok(written)
    })?;
    let scope = match part {
        Some(crate::installs::Part::Packages) => crate::deps::Scope::Packages,
        _ => crate::deps::Scope::Tools,
    };
    let result = if how.stop {
        let last = crate::installs::Last::load(&ctx.paths, name);
        Err(anyhow::anyhow!(
            "{}",
            part.and_then(|p| last.why(p))
                .unwrap_or_else(|| "the gate denied hosts it needs".into())
        ))
    } else {
        (|| {
            let p = e.plan()?;
            let home = p
                .state
                .as_ref()
                .map_or("/home/dev".to_string(), |s| s.home().to_string());
            crate::deps::ensure(ctx, name, &p.cfg, &home, scope, how.on_denied)
        })()
    };
    // An install writes the env's file (hosts allowed for installs), and may write more.
    e.changed();
    if let Err(e) = &result
        && let Some(u) = e.downcast_ref::<crate::deps::Unanswered>()
    {
        // Still pending, so the env's config keeps none of it but the hosts allowed.
        if let Some(w) = &written {
            take_back(&ctx.paths, name, w)?;
        }
        return Ok(Approved::Denied {
            install_denied: u.hosts.clone(),
            failed: u.error.clone(),
        });
    }
    let note = match &result {
        Ok(()) => "installed; the env's config keeps it".to_string(),
        Err(e) => format!("added to the env's config, but installing failed: {e:#}"),
    };
    ctl::gate::<AccessRequest>(
        &ctx.rt,
        name,
        &GateCtl::Resolve {
            id: req.id,
            approved: true,
            note: Some(note.clone()),
        },
    )?;
    Ok(Approved::Installed {
        installed: format!("approved: {what}: {note}"),
    })
}

/// What approving install request `req` installs, its part (none for a preset or a push), or
/// why it can't, before anything is written or run: `allow` (hosts for installs) and `stop`
/// only go with a package or a toolchain.
fn install_checked<'r>(
    name: &str,
    req: &'r AccessRequest,
    allow: &[String],
    stop: bool,
) -> Result<(&'r Install, Option<crate::installs::Part>)> {
    if req.status != RequestStatus::Pending {
        bail!("request #{} is already {}", req.id, req.status);
    }
    let Some(install) = &req.install else {
        bail!("request #{} asks for access, not an install", req.id);
    };
    if let Some(var) = install.variable() {
        bail!(crate::vars::needs_terminal(name, req.id, var));
    }
    install.check().map_err(anyhow::Error::msg)?;
    let part = match install {
        Install::Package { .. } => Some(crate::installs::Part::Packages),
        Install::Tool { .. } => Some(crate::installs::Part::Tools),
        Install::Preset { .. } | Install::Var { .. } | Install::Push { .. } => None,
    };
    if part.is_none() && (stop || !allow.is_empty()) {
        bail!(
            "request #{} installs nothing: it has no hosts to allow for installs",
            req.id
        );
    }
    for h in allow {
        if let Some(issue) = crate::deps::host_issue(h, RuleOrigin::Sandbox) {
            bail!("{}: {issue}", crate::text::display(h));
        }
    }
    Ok((install, part))
}

/// Why `luoto approve --install-host` can't go with `req` in env `name`, before anything is
/// asked: only a package or a toolchain request installs (a push says so with its own).
pub fn install_hosts_refused(name: &str, req: &AccessRequest) -> Option<String> {
    let asks = match &req.install {
        None => "access",
        Some(Install::Preset { .. }) => "a preset",
        Some(Install::Var { .. }) => "a variable",
        Some(Install::Package { .. } | Install::Tool { .. } | Install::Push { .. }) => return None,
    };
    Some(format!(
        "request #{id} asks for {asks}, not an install: `luoto approve -e {name} {id}` approves \
         it without `--install-host`",
        id = req.id
    ))
}

/// What approving an install wrote to the env file: a package it added, or a tool with the
/// entry it had before (none: it had none).
enum Written {
    Package(String),
    Tool(String, Option<toml_edit::Item>),
}

/// Write `install`'s package or toolchain to `f`; what changed, none for a package already
/// there.
fn write_install(f: &mut EnvFile, install: &Install) -> Result<Option<Written>> {
    Ok(match install {
        Install::Package { name } => {
            let new = !f.cfg.deps.system.contains(name);
            f.add_system_package(name)?;
            new.then(|| Written::Package(name.clone()))
        }
        Install::Tool { name, version } => {
            let before = f.doc.get("tools").and_then(|t| t.get(name)).cloned();
            f.set_in_table("tools", name, version)?;
            Some(Written::Tool(name.clone(), before))
        }
        Install::Preset { .. } | Install::Var { .. } | Install::Push { .. } => None,
    })
}

/// Take back what [`write_install`] wrote to env `env`'s file, read anew: what else changed
/// since (hosts allowed for installs) stays.
fn take_back(paths: &crate::paths::Paths, env: &str, w: &Written) -> Result<()> {
    let mut f = EnvFile::load(paths, env)?;
    match w {
        Written::Package(p) => {
            let Some(deps) = f.doc.get_mut("deps").and_then(|d| d.as_table_like_mut()) else {
                return Ok(());
            };
            if let Some(system) = deps.get_mut("system").and_then(|s| s.as_array_mut()) {
                system.retain(|v| v.as_str() != Some(p.as_str()));
                if system.is_empty() {
                    deps.remove("system");
                }
            }
            if deps.is_empty() {
                f.doc.remove("deps");
            }
            f.save()
        }
        Written::Tool(t, Some(before)) => {
            if let Some(tools) = f.doc.get_mut("tools").and_then(|d| d.as_table_like_mut()) {
                tools.insert(t, before.clone());
            }
            f.save()
        }
        Written::Tool(t, None) => f.remove_from_table("tools", t).map(drop),
    }
}

pub fn reject(ctx: &Ctx, name: &str, id: u64, note: Option<String>) -> Result<AccessRequest> {
    let req: AccessRequest = ask_gate(
        ctx,
        name,
        &GateCtl::Resolve {
            id,
            approved: false,
            note,
        },
    )?;
    // What a review brought here for it goes.
    crate::push::forget(ctx, name, &req);
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Request #1, pending: read access to `host`.
    #[cfg(unix)]
    fn read_request(host: &str) -> AccessRequest {
        AccessRequest {
            id: 1,
            host: host.into(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: Vec::new(),
            private: false,
            ws: false,
            reason: "docs".into(),
            status: RequestStatus::Pending,
            created: Utc::now(),
            resolved: None,
            note: None,
            install: None,
        }
    }

    /// With the env as `up` left it, an approval is the gate's three answers: the request, the
    /// policy with its rule, and the request approved.
    #[cfg(unix)]
    #[test]
    fn an_approval_asks_the_gate_for_the_request_its_policy_and_its_answer() {
        use crate::sync::tests::{asked, running_env};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let json = serde_json::to_string(&read_request("docs.rs")).unwrap();
        let ctx = running_env(
            d,
            &format!(
                "*'\"op\":\"requests\"'*) echo '{{\"ok\":true,\"data\":[{json}]}}' ;;\n\
                 *'\"op\":\"resolve\"'*) echo '{{\"ok\":true,\"data\":{json}}}' ;;"
            ),
        );
        sync::reapply(&ctx, "e").unwrap();
        asked(d);
        crate::reads::take();
        let req = request(&ctx, "e", 1).unwrap();
        let mut e = Env::new(&ctx, "e");
        let approved = approve(&mut e, &req, None, &Narrowing::default(), false, false);
        assert!(matches!(approved.unwrap(), Approved::Rule(r) if r.host == "docs.rs"));
        assert_eq!(
            asked(d),
            ["requests", "inspect", "apply_policy", "status", "resolve"]
        );
        // One plan checked, one applied after the write; the file read for each, the rest once.
        let reads = crate::reads::Reads {
            file: 2,
            accepted: 1,
            state: 1,
            compile: 2,
        };
        assert_eq!(crate::reads::take(), reads);
        let f = EnvFile::load(&ctx.paths, "e").unwrap();
        assert_eq!(f.cfg.allow.len(), 1);
    }

    /// The UI's rule edit: the new rule under a new id in the file and the gate, the old one
    /// gone; a refused rule leaves the file as it was.
    #[cfg(unix)]
    #[test]
    fn an_edited_rule_replaces_the_old_under_a_new_id_and_a_refused_one_changes_nothing() {
        use crate::sync::tests::{asked, running_env};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        let old = add_rule_checked(
            &mut Env::new(&ctx, "e"),
            allowed(&["docs.rs"]).unwrap(),
            false,
        )
        .unwrap();
        let old_id = old.id.clone().unwrap();
        let policies = || -> Vec<String> {
            std::fs::read_dir(d)
                .unwrap()
                .flatten()
                .filter(|f| f.file_name().to_string_lossy().starts_with("stdin."))
                .filter_map(|f| {
                    let text = std::fs::read_to_string(f.path()).ok();
                    std::fs::remove_file(f.path()).unwrap();
                    text
                })
                .filter(|t| t.contains(r#""op":"apply_policy""#))
                .collect()
        };
        policies();
        asked(d);
        crate::reads::take();

        let new = allowed(&["crates.io"]).unwrap();
        let new = replace(&mut Env::new(&ctx, "e"), &old_id, new, false).unwrap();
        // One plan checked, one applied after the write; the file read for each, the rest once.
        let reads = crate::reads::Reads {
            file: 2,
            accepted: 1,
            state: 1,
            compile: 2,
        };
        assert_eq!(crate::reads::take(), reads);
        assert_eq!(asked(d), ["inspect", "apply_policy", "status"]);
        // The gate gets the policy as edited.
        let sent = policies();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("crates.io") && !sent[0].contains("docs.rs"));
        let new_id = new.id.unwrap();
        assert_ne!(new_id, old_id);
        let f = EnvFile::load(&ctx.paths, "e").unwrap();
        let ids: Vec<(&str, Option<&str>)> = f
            .cfg
            .allow
            .iter()
            .map(|r| (r.host.as_str(), r.id.as_deref()))
            .collect();
        assert_eq!(ids, [("crates.io", Some(new_id.as_str()))]);

        // `*` with any method, not accepted: refused, and the file is as it was.
        let before = std::fs::read(ctx.paths.env_config("e")).unwrap();
        let every = allowed(&["*", "--write"]).unwrap();
        let e = replace(&mut Env::new(&ctx, "e"), &new_id, every, false).unwrap_err();
        assert!(e.downcast_ref::<Risks>().is_some(), "{e:#}");
        assert_eq!(std::fs::read(ctx.paths.env_config("e")).unwrap(), before);
        assert!(!asked(d).contains(&"apply_policy".to_string()));

        let e = replace(&mut Env::new(&ctx, "e"), "nope", old, false).unwrap_err();
        assert!(format!("{e:#}").contains("`luoto status -e e`"), "{e:#}");
    }

    /// An env left running across an upgrade keeps the helper it started with, which can't run
    /// root's steps: a rule still lands in the file and the gate, all a rule changes, and its
    /// request is answered; nothing runs in the dev container once the helper said so.
    #[cfg(unix)]
    #[test]
    fn a_rule_lands_where_the_helper_is_older_and_its_request_is_answered() {
        use crate::sync::tests::{asked, running_env_with};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let s = luoto_shared::SANDBOX;
        let json = serde_json::to_string(&read_request("docs.rs")).unwrap();
        let ctx = running_env_with(
            d,
            &format!(
                "*\" {s} root \"*|*\" {s} provision \"*) echo \"error: unrecognized subcommand \
                 'root'\" >&2; exit 2 ;;\n"
            ),
            &format!(
                "*'\"op\":\"requests\"'*) echo '{{\"ok\":true,\"data\":[{json}]}}' ;;\n\
                 *'\"op\":\"resolve\"'*) echo '{{\"ok\":true,\"data\":{json}}}' ;;"
            ),
        );
        let rule = allowed(&["crates.io"]).unwrap();
        add_rule_checked(&mut Env::new(&ctx, "e"), rule, false).unwrap();
        // The env has no record of what it holds: the look at it is the last call.
        assert_eq!(asked(d).last().map(String::as_str), Some("cat"));
        assert_eq!(EnvFile::load(&ctx.paths, "e").unwrap().cfg.allow.len(), 1);

        let req = request(&ctx, "e", 1).unwrap();
        let mut e = Env::new(&ctx, "e");
        let approved = approve(&mut e, &req, None, &Narrowing::default(), false, false);
        assert!(matches!(approved.unwrap(), Approved::Rule(r) if r.host == "docs.rs"));
        let calls = asked(d);
        assert!(calls.contains(&"apply_policy".to_string()), "{calls:?}");
        assert_eq!(
            calls.last().map(String::as_str),
            Some("resolve"),
            "{calls:?}"
        );
        assert_eq!(EnvFile::load(&ctx.paths, "e").unwrap().cfg.allow.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_gate_that_doesnt_answer_for_not_running_is_said_so_as_every_command_does() {
        let dir = tempfile::tempdir().unwrap();
        // Its requests go unanswered, and the inspect after that doesn't find it running.
        let ctx = crate::sync::tests::running_env(dir.path(), "*) exit 1 ;;");
        let e = format!("{:#}", request(&ctx, "e", 1).unwrap_err());
        assert_eq!(e, "env `e` is not running: `luoto up -e e` starts it");
        let e = format!("{:#}", reject(&ctx, "nope", 1, None).unwrap_err());
        assert!(e.contains("no env `nope`"), "{e}");
    }

    fn allowed(args: &[&str]) -> Result<Rule> {
        #[derive(clap::Parser)]
        struct Allow {
            #[command(flatten)]
            o: AllowOpts,
        }
        use clap::Parser;
        build_rule(&Allow::parse_from(std::iter::once("allow").chain(args.iter().copied())).o)
    }

    #[test]
    fn a_port_after_the_host_is_the_rules_port() {
        let r = allowed(&["k8s.example.com:7443", "--tunnel", "--private"]).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("k8s.example.com", Some(7443)));
        assert!(r.allow_private && r.mode == Mode::Tunnel);
        let r = allowed(&["https://k8s.example.com:7443/version"]).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("k8s.example.com", Some(7443)));
        let r = allowed(&["k8s.example.com:7443", "--port", "7443"]).unwrap();
        assert_eq!(r.port, Some(7443));
        assert_eq!(allowed(&["docs.rs"]).unwrap().port, None);
        let e = allowed(&["k8s.example.com:7443", "--port", "443"]).unwrap_err();
        assert!(e.to_string().contains("give one"), "{e}");
        assert!(allowed(&["k8s.example.com:99999"]).is_err());
    }

    #[test]
    fn a_rules_host_is_kept_as_the_gate_compares_it() {
        for (typed, host, port) in [
            ("API.Example.com.", "api.example.com", None),
            ("docs.rs/serde", "docs.rs", None),
            ("*.Example.com", "*.example.com", None),
            ("*.corp.example:8443", "*.corp.example", Some(8443)),
            ("10.0.0.0/8", "10.0.0.0/8", None),
            ("10.0.0.0/8:5432", "10.0.0.0/8", Some(5432)),
            ("fd00::1", "fd00::1", None),
            ("[fd00::1]:5432", "fd00::1", Some(5432)),
            ("*", "*", None),
        ] {
            let r = allowed(&[typed]).unwrap_or_else(|e| panic!("{typed}: {e}"));
            assert_eq!((r.host.as_str(), r.port), (host, port), "{typed}");
        }
        for typed in ["*.10.0.0.1", "10.0.0.0/99", "exa mple.com"] {
            assert!(allowed(&[typed]).is_err(), "{typed}");
        }
        let mut ui = Rule {
            host: "Api.Example.com:8443".into(),
            ..Default::default()
        };
        normalize(&mut ui).unwrap();
        assert_eq!((ui.host.as_str(), ui.port), ("api.example.com", Some(8443)));
    }

    #[test]
    fn a_rule_is_named_by_its_id_or_its_host_as_allow_takes_it() {
        let k8s = Rule {
            id: Some("r1".into()),
            host: "k8s.example.com".into(),
            port: Some(7443),
            ..Default::default()
        };
        for typed in [
            "r1",
            "k8s.example.com",
            "K8s.Example.com:7443",
            "https://k8s.example.com:7443/version",
        ] {
            assert!(named_by(&k8s, typed), "{typed}");
        }
        for typed in ["k8s.example.com:443", "example.com", "r2"] {
            assert!(!named_by(&k8s, typed), "{typed}");
        }
        // One kept as it was typed, before hosts were normalized.
        let old = Rule {
            host: "Docs.rs".into(),
            ..Default::default()
        };
        assert!(named_by(&old, "Docs.rs") && named_by(&old, "docs.rs"));
    }

    #[test]
    fn a_rule_is_named_again_as_luoto_allow_takes_it() {
        let tunnel = allowed(&["k8s.example.com:7443", "--tunnel"]).unwrap();
        assert_eq!(allow_args(&tunnel), "k8s.example.com --port 7443 --tunnel");
        assert_eq!(allow_args(&allowed(&["docs.rs"]).unwrap()), "docs.rs");
    }

    #[test]
    fn a_presets_hosts_are_listed_with_their_access_and_no_name_makes_some_up() {
        let npm = preset_hosts("npm").unwrap();
        assert!(
            npm.contains(&"registry.npmjs.org read-only".to_string()),
            "{npm:?}"
        );
        assert_eq!(
            npm.len(),
            luoto_shared::presets::get("npm").unwrap().rules.len()
        );
        // Every preset's every line names a host and what it may do there.
        for name in luoto_shared::presets::names() {
            for line in preset_hosts(name).unwrap() {
                assert!(
                    line.split_once(' ')
                        .is_some_and(|(h, a)| !h.is_empty() && !a.is_empty())
                );
            }
        }
        assert_eq!(preset_hosts("no-such-preset"), None);
    }

    #[test]
    fn a_name_on_a_private_address_is_told_and_one_never_dialed_is_flagged() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(classify(&[ip("8.8.8.8")]), Resolved::default());
        let vpn = classify(&[ip("10.10.0.8"), ip("100.64.1.2")]);
        assert_eq!(vpn.private, ["10.10.0.8", "100.64.1.2"]);
        assert!(!vpn.never);
        // Loopback and metadata: no rule reaches them, so none is offered as private.
        let never = classify(&[ip("127.0.0.1"), ip("169.254.169.254")]);
        assert!(never.private.is_empty() && never.never);
        assert_eq!(resolve("10.1.2.3").private, ["10.1.2.3"]);
        assert_eq!(resolve("*.example.com"), Resolved::default());
    }

    #[test]
    fn ttls() {
        assert_eq!(parse_duration("30m").unwrap(), TimeDelta::minutes(30));
        assert_eq!(parse_duration("2h").unwrap(), TimeDelta::hours(2));
        assert_eq!(parse_duration("1d").unwrap(), TimeDelta::days(1));
        assert!(parse_duration("1y").is_err());
        assert!(parse_duration("30").is_err());
        assert!(parse_duration("-5m").is_err());
        assert!(parse_duration("99999999999999d").is_err());
    }

    #[test]
    fn a_rule_over_a_credentialed_host_says_whose_credential_it_reaches() {
        let cfg: crate::config::EnvConfig = toml::from_str(
            "[credentials.azure]\nsubscriptions = [\"0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0\"]\n\
             graph = true\n",
        )
        .unwrap();
        let policy = crate::compile::compile("t", &cfg, None, &[])
            .unwrap()
            .policy;
        let open = Baseline::default();
        let rule = |host: &str| Rule {
            host: host.into(),
            ..Rule::default()
        };
        let graph = risks(
            &policy,
            &open,
            &rule("graph.microsoft.com"),
            Asked::Allow("t"),
        )
        .unwrap();
        assert_eq!(
            graph,
            ["requests it allows to graph.microsoft.com carry your `azure-graph` credential"]
        );
        let arm = risks(
            &policy,
            &open,
            &rule("management.azure.com"),
            Asked::Allow("t"),
        )
        .unwrap();
        assert!(arm[0].contains("`azure-arm`"), "{arm:?}");
        assert!(
            risks(&policy, &open, &rule("docs.rs"), Asked::Allow("t"))
                .unwrap()
                .is_empty()
        );
        let tunnel = Rule {
            mode: Mode::Tunnel,
            ..rule("graph.microsoft.com")
        };
        assert!(risks(&policy, &open, &tunnel, Asked::Allow("t")).is_err());
    }

    #[test]
    fn the_baseline_refuses_as_risks_do_and_names_what_it_allows() {
        let policy = Policy::default();
        let held = crate::baseline::parse("any_host = false\ntunnels = false\n").unwrap();
        let every = Rule {
            host: "*".into(),
            ..Rule::default()
        };
        let e = risks(&policy, &held, &every, Asked::Allow("t"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("organization baseline"), "{e}");
        assert!(e.contains("`luoto allow -e t <host>`"), "{e}");
        assert!(risks(&policy, &Baseline::default(), &every, Asked::Allow("t")).is_ok());

        let db = pending("db.example.com", false);
        let none = Narrowing::default();
        let tunnel = granted(&policy, &db, &none, false).unwrap();
        let e = risks(&policy, &held, &tunnel, Asked::Approve("t", db.id))
            .unwrap_err()
            .to_string();
        assert!(e.contains("`luoto approve -e t 3 --inspect`"), "{e}");
        let e = risks(&policy, &held, &tunnel, Asked::Allow("t"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("`luoto allow -e t db.example.com --port 6443` allows it inspected"),
            "{e}"
        );
        let inspect = Narrowing {
            inspect: true,
            ..Default::default()
        };
        let inspected = granted(&policy, &db, &inspect, false).unwrap();
        assert!(risks(&policy, &held, &inspected, Asked::Approve("t", db.id)).is_ok());
    }

    #[test]
    fn a_granted_request_reads_as_what_it_grants() {
        let req = AccessRequest {
            id: 3,
            host: "api.example.com".into(),
            port: None,
            mode: None,
            access: AccessLevel::Write,
            paths: vec![],
            private: false,
            ws: false,
            reason: "r".into(),
            status: RequestStatus::Pending,
            created: Utc::now(),
            resolved: None,
            note: None,
            install: None,
        };
        let narrow = Narrowing {
            read: true,
            paths: vec!["/v1/**".into()],
            ..Default::default()
        };
        assert_eq!(
            describe(&grant(&req, &narrow).unwrap()),
            "api.example.com read-only (GET, HEAD, OPTIONS) paths /v1/**"
        );
        let tunnel = AccessRequest {
            host: "db.example.com".into(),
            port: Some(5432),
            ..req.clone()
        };
        assert_eq!(
            describe(&grant(&tunnel, &Narrowing::default()).unwrap()),
            "a tunnel to db.example.com:5432"
        );
        assert!(grant(&tunnel, &narrow).is_err());
        let done = AccessRequest {
            status: RequestStatus::Approved,
            ..req
        };
        assert!(grant(&done, &Narrowing::default()).is_err());
    }

    fn pending(host: &str, private: bool) -> AccessRequest {
        AccessRequest {
            id: 3,
            host: host.into(),
            port: Some(6443),
            mode: None,
            access: AccessLevel::Write,
            paths: vec![],
            private,
            ws: false,
            reason: "r".into(),
            status: RequestStatus::Pending,
            created: Utc::now(),
            resolved: None,
            note: None,
            install: None,
        }
    }

    #[test]
    fn an_approval_reaches_private_addresses_only_when_the_answer_says_so() {
        let policy = Policy::default();
        let none = Narrowing::default();
        let private = |req: &AccessRequest, answer: bool| {
            granted(&policy, req, &none, answer).unwrap().allow_private
        };
        let asks = pending("k8s.example.com", true);
        assert!(!private(&asks, false), "the user turned it off");
        assert!(private(&asks, true));
        let asks_not = pending("k8s.example.com", false);
        assert!(private(&asks_not, true), "the user turned it on");
        assert!(!private(&asks_not, false));
    }

    #[test]
    fn a_request_a_deny_takes_whole_is_refused_naming_it() {
        let mut policy = Policy::default();
        policy.denies.push(luoto_shared::policy::DenyRule {
            host: "paste.example".into(),
            paths: vec![],
            methods: vec![],
            reason: "no pastebins".into(),
        });
        let e = granted(
            &policy,
            &pending("Paste.example", false),
            &Narrowing::default(),
            false,
        )
        .unwrap_err()
        .to_string();
        for want in ["request #3", "Paste.example", "no pastebins", "reject it"] {
            assert!(e.contains(want), "{want}: {e}");
        }
        // A deny of some paths leaves the rest to approve.
        policy.denies[0].paths = vec!["/api/**".into()];
        granted(
            &policy,
            &pending("paste.example", false),
            &Narrowing::default(),
            false,
        )
        .unwrap();
    }

    fn asking(install: Install) -> AccessRequest {
        AccessRequest {
            install: Some(install),
            ..pending("", false)
        }
    }

    fn package(name: &str) -> Install {
        Install::Package { name: name.into() }
    }

    fn tool(name: &str, version: &str) -> Install {
        Install::Tool {
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn hosts_for_installs_go_only_with_a_package_or_a_toolchain() {
        use crate::installs::Part;
        let host = |h: &str| vec![h.to_string()];
        let check = |req: &AccessRequest, allow: &[String], stop: bool| {
            install_checked("web", req, allow, stop)
                .map(|(_, part)| part)
                .map_err(|e| e.to_string())
        };
        let libgbm1 = asking(package("libgbm1"));
        assert_eq!(
            check(&libgbm1, &host("dl.example"), false),
            Ok(Some(Part::Packages))
        );
        assert_eq!(
            check(&asking(tool("node", "24")), &[], true),
            Ok(Some(Part::Tools))
        );
        // What a project's `[deps] hosts` couldn't name never reaches the env's.
        let e = check(&libgbm1, &host("*.com"), false).unwrap_err();
        assert!(e.contains("*.com"), "{e}");
        let preset = asking(Install::Preset { name: "npm".into() });
        assert_eq!(check(&preset, &[], false), Ok(None));
        let push = asking(Install::Push {
            dir: "/workspace".into(),
            branch: "ci".into(),
            commit: "a".repeat(40),
        });
        for (req, allow, stop) in [(&preset, host("dl.example"), false), (&push, vec![], true)] {
            let e = check(req, &allow, stop).unwrap_err();
            assert!(e.contains("installs nothing"), "{e}");
        }
        let e = check(&pending("api.example", false), &[], false).unwrap_err();
        assert!(e.contains("asks for access"), "{e}");
        let var = asking(Install::Var {
            name: "REGION".into(),
            value: None,
        });
        let e = check(&var, &[], false).unwrap_err();
        assert!(e.contains("`luoto approve -e web 3`"), "{e}");
        let done = AccessRequest {
            status: RequestStatus::Approved,
            ..libgbm1
        };
        assert!(check(&done, &[], false).is_err());

        // `luoto approve --install-host` says so before it asks anything.
        for req in [pending("api.example", false), preset, var] {
            let why = install_hosts_refused("web", &req).unwrap();
            assert!(
                why.contains("`luoto approve -e web 3` approves it without `--install-host`"),
                "{why}"
            );
        }
        for req in [asking(package("jq")), asking(tool("go", "1")), push] {
            assert!(install_hosts_refused("web", &req).is_none());
        }
    }

    #[test]
    fn an_install_left_pending_takes_back_what_it_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let file = paths.config.join("envs/web.toml");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let read = || std::fs::read_to_string(&file).unwrap();
        for text in [
            "version = 2\n\n[deps]\nsystem = [\"git\"]\n\n[tools]\nnode = \"22\"\n",
            "version = 2\n",
        ] {
            std::fs::write(&file, text).unwrap();
            for install in [package("libgbm1"), tool("node", "24"), tool("go", "1.23")] {
                let mut f = EnvFile::load(&paths, "web").unwrap();
                let w = write_install(&mut f, &install).unwrap().unwrap();
                assert_ne!(read(), text, "{install:?}");
                take_back(&paths, "web", &w).unwrap();
                assert_eq!(read(), text, "{install:?}");
            }
        }
        // Hosts allowed while it ran stay; a package the config had before stays too.
        std::fs::write(&file, "version = 2\n\n[deps]\nsystem = [\"git\"]\n").unwrap();
        let mut f = EnvFile::load(&paths, "web").unwrap();
        assert!(write_install(&mut f, &package("git")).unwrap().is_none());
        let w = write_install(&mut f, &package("libgbm1")).unwrap().unwrap();
        f.add_install_hosts(&["dl.example".into()]).unwrap();
        take_back(&paths, "web", &w).unwrap();
        let cfg = EnvFile::load(&paths, "web").unwrap().cfg;
        assert_eq!(cfg.deps.system, ["git"]);
        assert_eq!(cfg.deps.hosts, ["dl.example"]);
    }
}

//! `list`, `status`, `config show`, `installs` and `logs`.

use std::process::ExitCode;

use anyhow::Result;
use shared::events::Verdict;
use shared::policy::Mode;

use super::states;
use super::vault::{said, shown_refs};
use crate::config::{self, EnvConfig, EnvFile};
use crate::env::{self, Ctx, Env};
use crate::{ctl, disk, egress, events, names, ports, project};

pub fn list(size: bool, json: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let envs = config::list_envs(&ctx.paths)?;
    if envs.is_empty() && json {
        println!("[]");
        return Ok(ExitCode::SUCCESS);
    }
    if envs.is_empty() {
        out!("no envs yet: `umpio init` in a project folder, or `umpio init <new-folder>`");
        return Ok(ExitCode::SUCCESS);
    }
    let states = states(&ctx)?;
    if states.vm_stopped && !json {
        out!("umpio's VM is stopped; `umpio up` starts it with the env\n");
    }
    let sizes = if size && !states.vm_stopped {
        crate::progress::wait("measuring every volume", || disk::sizes(&ctx.rt))
            .map_err(|e| crate::progress::warn(&format!("sizes not read: {e:#}")))
            .ok()
    } else {
        None
    };
    let size_of = |e: &str| {
        let d = sizes.as_ref().map(|s| s.env(e));
        match d {
            Some(d) if !d.parts.is_empty() => disk::human(d.total),
            _ => "-".into(),
        }
    };
    // Each env and what its file says (nothing when it doesn't read).
    let rows: Vec<(String, Option<config::EnvConfig>)> = envs
        .iter()
        .map(|e| (e.clone(), EnvFile::load(&ctx.paths, e).ok().map(|f| f.cfg)))
        .collect();
    const INVALID: &str = "(invalid config)";
    let now = chrono::Utc::now();
    if json {
        let listed: Vec<ListedEnv> = rows
            .into_iter()
            .map(|(env, cfg)| {
                let (from, image, presets) = match &cfg {
                    Some(c) => (
                        from(&c.workspace),
                        env::env_image(&ctx, c),
                        c.presets.join(","),
                    ),
                    None => (String::new(), INVALID.into(), String::new()),
                };
                let (dev, gate) = states.env(&env);
                let running = states.running(&names::dev(&env));
                ListedEnv {
                    last_used: match running {
                        true => Some(now),
                        false => crate::used::of(&ctx.paths, &env).time(),
                    },
                    size: sizes.as_ref().map(|s| s.env(&env).total),
                    presets: presets
                        .split(',')
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect(),
                    env,
                    dev,
                    gate,
                    from,
                    image,
                }
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&listed)?);
        return Ok(ExitCode::SUCCESS);
    }
    let rows: Vec<ListRow> = rows
        .into_iter()
        .map(|(env, cfg)| {
            let (from, image, presets) = match &cfg {
                Some(c) => (
                    from(&c.workspace),
                    c.image.as_deref().map(crate::text::display),
                    c.presets.join(","),
                ),
                None => (INVALID.into(), None, String::new()),
            };
            let (dev, gate) = states.env(&env);
            let running = states.running(&names::dev(&env));
            ListRow {
                used: match running {
                    true => "now".into(),
                    false => crate::used::of(&ctx.paths, &env).shown(now),
                },
                size: size.then(|| size_of(&env)),
                env,
                dev,
                gate,
                from,
                image,
                presets,
            }
        })
        .collect();
    let style = crate::style::out();
    for (i, line) in list_lines(&rows, crate::text::table_columns())
        .iter()
        .enumerate()
    {
        // The heading, and each env's presets under it, step back for the envs.
        if i == 0 || line.starts_with(' ') {
            println!("{}", style.dim(line));
        } else {
            println!("{line}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// An env in `umpio list --json`.
#[derive(serde::Serialize)]
struct ListedEnv {
    env: String,
    dev: String,
    gate: String,
    /// Bytes on disk, with `--size`.
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    /// When it was last used: now while it runs; none without a record.
    last_used: Option<chrono::DateTime<chrono::Utc>>,
    from: String,
    image: String,
    presets: Vec<String>,
}

/// An env in `umpio list`.
struct ListRow {
    env: String,
    dev: String,
    gate: String,
    /// With `--size`.
    size: Option<String>,
    /// When it was last used (`used.rs`): `now` while it runs.
    used: String,
    from: String,
    /// The image its file sets; umpio's own, which every other env runs too, goes unsaid.
    image: Option<String>,
    presets: String,
}

/// `umpio list`: a heading, then each env on a line, its columns as wide as what they hold,
/// and on the lines under it, wrapped to `width`: its FROM when the row has no room for it (a
/// remote, a deep folder), its own image and its presets.
fn list_lines(rows: &[ListRow], width: usize) -> Vec<String> {
    let wide = |head: &str, of: &dyn Fn(&ListRow) -> &str| {
        rows.iter()
            .map(|r| of(r).chars().count())
            .fold(head.len(), usize::max)
    };
    let (env_w, dev_w, gate_w) = (
        wide("ENV", &|r| &r.env),
        wide("DEV", &|r| &r.dev),
        wide("GATE", &|r| &r.gate),
    );
    let size_w = wide("SIZE", &|r| r.size.as_deref().unwrap_or(""));
    let used_w = wide("USED", &|r| &r.used);
    let sized = rows.iter().any(|r| r.size.is_some());
    let line = |env: &str, dev: &str, gate: &str, size: &str, used: &str, from: &str| {
        let size = if sized {
            format!("{size:<size_w$}  ")
        } else {
            String::new()
        };
        format!("{env:<env_w$}  {dev:<dev_w$}  {gate:<gate_w$}  {size}{used:<used_w$}  {from}")
            .trim_end()
            .to_string()
    };
    let mut out = vec![line("ENV", "DEV", "GATE", "SIZE", "USED", "FROM")];
    for r in rows {
        let row = |from: &str| {
            line(
                &r.env,
                &r.dev,
                &r.gate,
                r.size.as_deref().unwrap_or(""),
                &r.used,
                from,
            )
        };
        let full = row(&r.from);
        let long = full.chars().count() > width;
        out.push(if long { row("") } else { full });
        let under = [
            ("  from     ", long.then(|| r.from.clone())),
            (
                "  image    ",
                r.image.as_deref().map(crate::text::short_digests),
            ),
            (
                "  presets  ",
                (!r.presets.is_empty()).then(|| r.presets.replace(',', ", ")),
            ),
        ];
        for (label, text) in under {
            if let Some(text) = text {
                out.extend(
                    crate::text::hang(label, &text, width)
                        .lines()
                        .map(String::from),
                );
            }
        }
    }
    out
}

/// Where an env's workspace comes from, for `list`: its folder (`~` for home), or the remote
/// cloned in it.
fn from(ws: &config::Workspace) -> String {
    match (&ws.dir, &ws.url) {
        (Some(d), _) => crate::ssh::tilde(std::path::Path::new(d)),
        (None, Some(u)) => crate::text::display(u),
        (None, None) => match ws.repos.len() {
            1 => "1 repo".into(),
            n => format!("{n} repos"),
        },
    }
}

/// How `umpio status` prints.
pub enum StatusAs {
    Text,
    /// What the text says, as JSON.
    Json,
    /// The compiled policy the gate gets.
    PolicyJson,
}

pub fn status(name: &str, shape: StatusAs, size: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if let StatusAs::PolicyJson = shape {
        let p = env::plan(&ctx, name)?;
        println!("{}", serde_json::to_string_pretty(&p.compiled.policy)?);
        return Ok(ExitCode::SUCCESS);
    }
    let json = matches!(shape, StatusAs::Json);
    let mut j = serde_json::Map::new();
    let e = Env::new(&ctx, name);
    let f = e.file()?;
    let path = e.path().display().to_string();
    let baseline = crate::baseline::load()?;
    let states = states(&ctx)?;
    let (dev, gate) = if states.vm_stopped {
        (
            "stopped (umpio's VM is off)".to_string(),
            "stopped".to_string(),
        )
    } else {
        states.env(name)
    };
    let mut rows: Vec<(&str, String)> = vec![
        ("config", path.clone()),
        ("dev", dev.clone()),
        ("gate", gate.clone()),
        (
            "isolation",
            crate::init::isolation_text(
                ctx.rt.flavor,
                f.isolation,
                ctx.global.gvisor.is_some(),
                &baseline,
            ),
        ),
        (
            "idle",
            match crate::idle::limit(&ctx.global, f) {
                Some(d) => format!(
                    "stops after {} min with no shell, editor, agent or server running",
                    d.as_secs() / 60
                ),
                None => "never stops on its own".into(),
            },
        ),
    ];
    j.insert("env".into(), name.into());
    j.insert("config".into(), path.into());
    j.insert("dev".into(), dev.clone().into());
    j.insert("gate".into(), gate.clone().into());
    j.insert("isolation".into(), rows[3].1.clone().into());
    sudo_row(&e, &mut rows, &mut j);
    baseline_row(&baseline, &mut rows, &mut j)?;
    j.insert(
        "idle_stop".into(),
        crate::idle::limit(&ctx.global, f)
            .map(|d| serde_json::json!({ "seconds": d.as_secs() }))
            .unwrap_or_default(),
    );
    egress_row(name, f, &baseline, &mut rows, &mut j)?;
    workspace_rows(&ctx, name, f, dev == "running", &mut rows, &mut j);
    let ca_dir = ctx.paths.env_state(name);
    if let Some(n) = crate::ca::notice(&ca_dir, name) {
        rows.push(("CA", n));
    }
    let plan = e.plan();
    if dev == "running" {
        let published = plan.as_ref().map_or(&f.ports, |p| &p.cfg.ports);
        let p = ports::of_env(&ctx.paths, name, published, gate == "running");
        let urls: Vec<String> = p.open().into_iter().map(ports::url).collect();
        j.insert("ports".into(), urls.into());
        rows.push(("ports", ports_text(name, &p)));
    }
    if !f.servers.is_empty() {
        let lines = crate::servers::lines(f);
        j.insert("servers".into(), lines.clone().into());
        rows.push(("servers", lines.join("\n")));
    }
    share_rows(&ctx, name, f, &dev, &mut rows, &mut j);
    if gate == "running" {
        policy_row(&ctx, name, &ca_dir, &mut rows, &mut j)?;
    }
    let needed = plan
        .as_ref()
        .map_or(true, |p| !p.compiled.bindings.is_empty());
    vault_rows(&ctx, name, needed, &mut rows, &mut j);
    // Last of the rows: the runtime walks every volume for it.
    if size && !states.vm_stopped {
        disk_row(&ctx, name, &mut rows, &mut j);
    }
    print_status(name, rows, j, plan, json)
}

/// Whether its user may become root, and whether the dev container was made otherwise.
fn sudo_row(
    e: &Env,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) {
    let (ctx, name) = (e.ctx, e.name);
    // What the config says, and whether the dev container was made otherwise.
    let sudo = e.layered().map_or(true, |c| c.sudo(&ctx.global));
    let recreate = env::made_without_sudo(&ctx.rt, name) == Some(sudo);
    let mut sudo_text = if sudo {
        "on"
    } else {
        "off: no root for its user"
    }
    .to_string();
    if recreate {
        sudo_text.push_str(&format!(" after `umpio up -e {name} --recreate`"));
    }
    rows.insert(4, ("sudo", sudo_text));
    j.insert("sudo".into(), sudo.into());
    j.insert("sudo_needs_recreate".into(), recreate.into());
}

/// The organization baseline this machine has, if any.
fn baseline_row(
    baseline: &crate::baseline::Baseline,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    // The organization baseline, when this machine has one: `null` without.
    if let Some(path) = &baseline.path {
        rows.push((
            "baseline",
            format!("{}: {}", path.display(), baseline.describe()),
        ));
        j.insert("baseline".into(), serde_json::to_value(baseline)?);
    } else {
        j.insert("baseline".into(), serde_json::Value::Null);
    }
    Ok(())
}

/// Whether its egress is open, and until when.
fn egress_row(
    name: &str,
    f: &EnvConfig,
    baseline: &crate::baseline::Baseline,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    let open = f
        .egress
        .open_at(chrono::Utc::now())?
        .filter(|_| baseline.refuses_open().is_none());
    // Open: `{"until": null}` with no end.
    j.insert(
        "egress_open".into(),
        open.map(|until| serde_json::json!({ "until": until }))
            .unwrap_or_default(),
    );
    if let Some(until) = open {
        let width = crate::text::columns().saturating_sub(STATUS_KEYS);
        rows.push(("egress", egress::state_line(name, until, width)));
    }
    Ok(())
}

/// Where its workspace comes from and goes back to.
fn workspace_rows(
    ctx: &Ctx,
    name: &str,
    f: &EnvConfig,
    running: bool,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) {
    let ws = &f.workspace;
    let mounted = ws
        .mount
        .then(|| crate::shares::workspace_state(&ctx.paths, name, running));
    j.insert(
        "workspace".into(),
        serde_json::json!({
            "folder": ws.dir,
            "remote": ws.url,
            "branch": ws.branch,
            "repos": ws.repos.keys().collect::<Vec<_>>(),
            "mount": mounted,
        }),
    );
    j.insert("pull_on_stop".into(), ws.dangerously_pull_on_stop.into());
    rows.push(match (&ws.dir, &ws.url) {
        (None, Some(url)) => (
            "workspace",
            format!(
                "cloned from {}{} in the env; nothing on this machine (work leaves by git push, \
                 or `umpio pull -e {name} --to <new folder>`)",
                crate::text::display(url),
                ws.branch
                    .as_deref()
                    .map(|b| format!(" ({})", crate::text::display(b)))
                    .unwrap_or_default()
            ),
        ),
        (None, None) => (
            "workspace",
            if ws.repos.values().any(|r| r.dir.is_some()) {
                format!(
                    "virtual: no folder of its own; /workspace holds its repos (`umpio pull -e \
                     {name}` brings each copied from a folder back to it)"
                )
            } else if ws.repos.is_empty() {
                "virtual: no folder of its own, nothing from this machine; `umpio repo add` adds \
                 repos"
                    .to_string()
            } else {
                "virtual: no folder of its own; /workspace holds its clones, whose work leaves by \
                 git push"
                    .to_string()
            },
        ),
        (Some(dir), _) => match &mounted {
            Some(state) => ("folder", format!("{dir} at /workspace: {state}")),
            None => (
                "folder",
                format!("{dir} (copied in; `umpio pull -e {name}` brings changes back)"),
            ),
        },
    });
    if ws.dangerously_pull_on_stop {
        rows.push((
            "pull",
            format!(
                "at every stop, with nobody reviewing it (`umpio pull --on-stop off -e {name}` \
                 ends that)"
            ),
        ));
    }
}

/// The shares it receives and sends.
fn share_rows(
    ctx: &Ctx,
    name: &str,
    f: &EnvConfig,
    dev: &str,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) {
    if !f.shares.is_empty() {
        // Text and JSON from one list: every share, however it is doing.
        let listed = crate::shares::listed(&ctx.paths, name, f, dev == "running");
        let lines: Vec<String> = listed
            .iter()
            .map(|l| format!("{} from {}: {}", l.name, l.from, l.state))
            .collect();
        j.insert(
            "shares".into(),
            serde_json::to_value(&listed).unwrap_or_default(),
        );
        rows.push(("shares", lines.join("\n")));
    }
    let sent = crate::shares::sent_from(&ctx.paths, name);
    if !sent.is_empty() {
        let to: Vec<String> = sent.iter().map(|(e, n)| format!("{n} to {e}")).collect();
        j.insert("shares_to".into(), to.clone().into());
        rows.push(("shares to", to.join(", ")));
    }
}

/// What the running gate holds: rules, CA, vault and pending requests.
fn policy_row(
    ctx: &Ctx,
    name: &str,
    ca_dir: &std::path::Path,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    let s = ctl::gate_status(&ctx.rt, name)?;
    let current = crate::ca::load(ca_dir).ok().flatten();
    let ca = match (&s.ca_pem_sha256, current) {
        _ if !s.ca_installed => "missing".to_string(),
        (Some(gate), Some(c)) if *gate != c.pem_sha256() => {
            format!("outdated (`umpio up -e {name}` installs the current one)")
        }
        _ => "ok".to_string(),
    };
    j.insert(
        "policy".into(),
        serde_json::json!({
            "rules": s.rules,
            "ca": ca,
            "vault_configured": s.vault_configured,
            "pending_requests": s.pending_requests,
        }),
    );
    rows.push((
        "policy",
        format!(
            "{} rules, CA {ca}, vault {}, {} pending request(s)",
            s.rules,
            if s.vault_configured {
                "configured"
            } else {
                "not configured"
            },
            s.pending_requests
        ),
    ));
    Ok(())
}

/// The vault, and the env's credentials and missing secrets in it. A vault that holds no
/// secrets is locked here only while `needed`: this env's config needs one.
fn vault_rows(
    ctx: &Ctx,
    name: &str,
    needed: bool,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) {
    if let Ok(v) = ctl::vault_status(&ctx.rt) {
        let state = crate::credentials::vault_state(&v, || needed);
        j.insert(
            "vault_locked".into(),
            (state == crate::credentials::VaultState::Locked).into(),
        );
        let line = match state {
            crate::credentials::VaultState::Unused => "this env uses no secrets",
            s => said(s),
        };
        rows.push(("vault", line.to_string()));
        if let Some(e) = v.envs.iter().find(|e| e.env == name) {
            j.insert("credentials".into(), e.bindings.clone().into());
            j.insert(
                "missing_secrets".into(),
                e.missing
                    .iter()
                    .map(|r| crate::secrets::shown_ref(r))
                    .collect::<Vec<_>>()
                    .into(),
            );
            if !e.bindings.is_empty() {
                rows.push(("credentials", e.bindings.join(", ")));
            }
            if !e.missing.is_empty() {
                rows.push(("missing secrets", shown_refs(&e.missing)));
            }
        }
    }
}

/// What its volumes take on disk.
fn disk_row(
    ctx: &Ctx,
    name: &str,
    rows: &mut Vec<(&str, String)>,
    j: &mut serde_json::Map<String, serde_json::Value>,
) {
    let disk = match crate::progress::wait("measuring every volume", || disk::sizes(&ctx.rt)) {
        Ok(s) => {
            j.insert("size".into(), s.env(name).total.into());
            s.env(name).describe()
        }
        Err(e) => format!("not read ({e:#})"),
    };
    rows.push(("disk", disk));
}

/// The rows as JSON or text, then the plan's warnings and rules.
fn print_status(
    name: &str,
    rows: Vec<(&str, String)>,
    mut j: serde_json::Map<String, serde_json::Value>,
    plan: Result<&env::Plan>,
    json: bool,
) -> Result<ExitCode> {
    if json {
        let plan = plan?;
        j.insert("warnings".into(), plan.compiled.notes().into());
        let policy = serde_json::to_value(&plan.compiled.policy)?;
        j.insert("rules".into(), policy["rules"].clone());
        println!("{}", serde_json::to_string_pretty(&j)?);
        return Ok(ExitCode::SUCCESS);
    }
    block!(
        "{}",
        crate::prompt::rows(&format!("env {name}"), &rows, crate::text::columns())
    );
    let plan = plan?;
    for w in plan.compiled.notes() {
        crate::progress::warn(&w);
    }
    print_rules(plan);
    Ok(ExitCode::SUCCESS)
}

/// The columns before a status row's value.
const STATUS_KEYS: usize = 2 + "missing secrets".len() + 3;

/// The env's forwarded ports, and a line for each taken here.
fn ports_text(name: &str, p: &ports::EnvPorts) -> String {
    let open: Vec<String> = p.open().into_iter().map(ports::url).collect();
    let mut out = if open.is_empty() {
        "none forwarded".to_string()
    } else {
        open.join(", ")
    };
    match p.temporary.len() {
        0 => {}
        1 => out.push_str(", and 1 port picked for a server"),
        n => out.push_str(&format!(", and {n} ports picked for servers")),
    }
    for port in &p.taken {
        out.push_str(&format!(
            "\n{port} is taken on this machine: `umpio forward -e {name} <port>:{port}`"
        ));
    }
    out
}

fn print_rules(p: &env::Plan) {
    let rows: Vec<RuleRow> = p
        .compiled
        .policy
        .rules
        .iter()
        .map(|r| RuleRow {
            id: r.id.clone(),
            host: match r.rule.port {
                Some(port) => format!("{}:{port}", r.rule.host),
                None => r.rule.host.clone(),
            },
            access: match (&r.rule.mode, &r.rule.access) {
                (Mode::Tunnel, _) => "tunnel (any)".into(),
                (_, shared::policy::Access::Level(shared::policy::AccessLevel::Read)) => {
                    READ_ONLY.into()
                }
                (_, a) => a.describe(),
            },
            origin: r.origin.to_string(),
            more: [
                (!r.rule.paths.is_empty()).then(|| format!("paths {}", r.rule.paths.join(", "))),
                r.rule.idle.as_ref().map(|i| format!("idle {i}")),
                r.rule
                    .expires
                    .map(|e| format!("until {}", egress::at_text(e))),
            ]
            .into_iter()
            .flatten()
            .collect(),
        })
        .collect();
    let style = crate::style::out();
    println!();
    for (i, line) in rule_lines(&rows, crate::text::table_columns())
        .iter()
        .enumerate()
    {
        // The heading, the origins and what narrows a rule (indented by four) step back for
        // the rules.
        let narrows = line.starts_with("    ") && !line[4..].starts_with(' ');
        let rule = line.starts_with("  ") && !narrows;
        if i > 0 && rule {
            println!("{line}");
        } else {
            println!("{}", style.dim(line));
        }
    }
    if !p.compiled.policy.injections.is_empty() {
        head!("\ncredentials injected by the gate:");
        for i in &p.compiled.policy.injections {
            println!("  {:<38} binding {}", i.host, i.binding);
        }
    }
    if !p.cfg.deny.is_empty() {
        head!("\ndenied whatever allows them:");
        for d in &p.cfg.deny {
            println!("  {}", project::deny_line(d));
        }
    }
    if !p.cfg.mute.is_empty() {
        head!("\nmuted (still denied; `umpio egress --all` shows them):");
        for m in &p.cfg.mute {
            let paths = if m.paths.is_empty() {
                String::new()
            } else {
                format!(" {}", m.paths.join(" "))
            };
            println!("  {}{paths}", m.host);
        }
    }
    let fixed = p
        .compiled
        .policy
        .denies
        .len()
        .saturating_sub(p.cfg.deny.len());
    if fixed > 0 {
        println!("\nfixed denies: {fixed}");
    }
}

/// A rule in `umpio status`.
struct RuleRow {
    id: String,
    host: String,
    access: String,
    origin: String,
    /// What narrows it: its paths, its idle limit, its expiry.
    more: Vec<String>,
}

/// Read access in the rules table; a line under the table says which methods it is.
const READ_ONLY: &str = "read-only";

/// The rules of `umpio status`, in the policy's order: a heading, each origin on a line
/// before the run of rules it made, each rule under it (id, host, access, in columns as wide
/// as what they hold, but a host too long for `width` with its access on the line under it), and
/// what narrows a rule on the lines under it, wrapped to `width`.
fn rule_lines(rows: &[RuleRow], width: usize) -> Vec<String> {
    let id_w = rows
        .iter()
        .map(|r| r.id.chars().count())
        .fold("RULE".len(), usize::max);
    let access_w = rows
        .iter()
        .map(|r| r.access.chars().count())
        .fold("ACCESS".len(), usize::max);
    let room = width.saturating_sub(id_w + access_w + 6);
    let host_w = rows
        .iter()
        .map(|r| r.host.chars().count())
        .filter(|w| *w <= room)
        .fold("HOST".len(), usize::max);
    let mut out = vec![format!("  {:<id_w$}  {:<host_w$}  ACCESS", "RULE", "HOST")];
    let mut origin = None;
    for r in rows {
        if origin != Some(&r.origin) {
            out.push(r.origin.clone());
            origin = Some(&r.origin);
        }
        if r.host.chars().count() > host_w {
            out.push(format!("  {:<id_w$}  {}", r.id, r.host));
            out.push(format!("  {:<id_w$}  {:<host_w$}  {}", "", "", r.access));
        } else {
            out.push(format!(
                "  {:<id_w$}  {:<host_w$}  {}",
                r.id, r.host, r.access
            ));
        }
        for m in &r.more {
            out.extend(
                crate::text::hang("    ", m, width)
                    .lines()
                    .map(String::from),
            );
        }
    }
    if rows.iter().any(|r| r.access == READ_ONLY) {
        out.push(format!("{READ_ONLY}: GET, HEAD, OPTIONS"));
    }
    out
}

/// `umpio config show`: the env's config as `up` applies it, each value with its layer when
/// `origin` (`origins.rs`).
pub fn config_show(name: &str, origin: bool, json: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let rows = crate::origins::of(&ctx, name)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(ExitCode::SUCCESS);
    }
    let text = crate::origins::text(name, &rows, origin, crate::text::columns());
    block!("{text}");
    Ok(ExitCode::SUCCESS)
}

/// `umpio installs`: what the env installs, whether it holds each, and how its last installs
/// ended.
pub fn installs(name: &str, json: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let i = crate::progress::wait("reading what the env holds", || {
        crate::installs::status(&ctx, name)
    })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&i)?);
        return Ok(ExitCode::SUCCESS);
    }
    for b in crate::installs::lines(name, &i, chrono::Utc::now(), crate::text::columns()) {
        block!("{b}");
    }
    if !i.read {
        out!("env `{name}` is not running, so what it holds is unknown: `umpio up -e {name}`");
    } else if i.missing() {
        out!("`umpio up -e {name}` installs what is missing");
    }
    if i.last.parts().any(|(_, e)| e.failed.is_some()) {
        out!("`umpio logs installs -e {name}` has what the installs printed");
    }
    Ok(ExitCode::SUCCESS)
}

/// `all`: also the denials the env's mutes hide.
pub fn logs(
    name: &str,
    follow: bool,
    denied: bool,
    all: bool,
    since: Option<&str>,
) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let mutes = if all {
        events::Mutes::default()
    } else {
        env::mutes(&ctx, name)?
    };
    let show = |e: &shared::events::Event| {
        (!denied || e.verdict == Some(Verdict::Deny)) && !mutes.hides(e)
    };
    if follow {
        events::follow(&ctx.rt, &names::gate(name), since, |e| {
            if show(&e) {
                println!("{}", events::fmt_event_local(&e));
            }
            true
        })?;
    } else {
        for e in events::gate_events(&ctx.rt, name, since)? {
            if show(&e) {
                println!("{}", events::fmt_event_local(&e));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::commands::tests::fits;

    #[test]
    fn list_puts_an_envs_own_image_and_presets_under_it() {
        let row = |env: &str, used: &str, image: Option<&str>, presets: &str| ListRow {
            env: env.into(),
            dev: "running".into(),
            gate: "running".into(),
            size: None,
            used: used.into(),
            from: "~/src/web".into(),
            image: image.map(String::from),
            presets: presets.into(),
        };
        let pinned = format!(
            "ghcr.io/acme/very-long-name/dev-image@sha256:{}",
            "3c".repeat(32)
        );
        let lines = list_lines(
            &[
                row(
                    "web",
                    "now",
                    None,
                    "debian,github,github-releases,toolchains,crates,npm,pypi,go,ruby",
                ),
                row("api", "45d ago", Some(&pinned), ""),
                row("old", "unknown", Some("ghcr.io/acme/img:1"), "debian"),
            ],
            79,
        );
        assert_eq!(
            lines,
            [
                "ENV  DEV      GATE     USED     FROM",
                "web  running  running  now      ~/src/web",
                "  presets  debian, github, github-releases, toolchains, crates, npm, pypi, go,",
                "           ruby",
                "api  running  running  45d ago  ~/src/web",
                "  image    ghcr.io/acme/very-long-name/dev-image@sha256:3c3c3c3c3c3c…",
                "old  running  running  unknown  ~/src/web",
                "  image    ghcr.io/acme/img:1",
                "  presets  debian",
            ]
        );
        fits(&lines);
    }

    #[test]
    fn list_puts_a_from_too_long_for_the_row_under_it() {
        let row = |env: &str, from: &str| ListRow {
            env: env.into(),
            dev: "stopped".into(),
            gate: "stopped".into(),
            size: Some("1.2 GB".into()),
            used: "45d ago".into(),
            from: from.into(),
            image: None,
            presets: String::new(),
        };
        let remote = "https://github.com/acme-corporation/platform-api-service.git";
        let lines = list_lines(&[row("web", "~/src/web"), row("platform-api", remote)], 79);
        assert!(lines[1].ends_with("  ~/src/web"), "{lines:#?}");
        assert_eq!(
            lines[2..],
            [
                "platform-api  stopped  stopped  1.2 GB  45d ago".to_string(),
                format!("  from     {remote}"),
            ]
        );
        fits(&lines);
    }

    #[test]
    fn rules_stand_under_their_origin_with_what_narrows_them() {
        let row = |id: &str, host: &str, access: &str, origin: &str, more: &[&str]| RuleRow {
            id: id.into(),
            host: host.into(),
            access: access.into(),
            origin: origin.into(),
            more: more.iter().map(|m| m.to_string()).collect(),
        };
        let lines = rule_lines(
            &[
                row(
                    "github-releases-0",
                    "github.com",
                    READ_ONLY,
                    "preset:github-releases",
                    &[
                        "paths /*/*/releases, /*/*/releases/**, /*/*/info/refs, /*/*.git/info/refs, /x",
                    ],
                ),
                row(
                    "github-releases-1",
                    "release-assets.githubusercontent.com",
                    READ_ONLY,
                    "preset:github-releases",
                    &[],
                ),
                row("r1", "a.example:8443", "POST", "host", &["until 14:05"]),
            ],
            79,
        );
        fits(&lines);
        assert_eq!(
            lines,
            [
                "  RULE               HOST                                  ACCESS",
                "preset:github-releases",
                "  github-releases-0  github.com                            read-only",
                "    paths /*/*/releases, /*/*/releases/**, /*/*/info/refs, /*/*.git/info/refs,",
                "    /x",
                "  github-releases-1  release-assets.githubusercontent.com  read-only",
                "host",
                "  r1                 a.example:8443                        POST",
                "    until 14:05",
                "read-only: GET, HEAD, OPTIONS",
            ]
        );
    }

    #[test]
    fn a_host_too_long_for_its_column_gives_its_access_the_line_under_it() {
        let long = "a-rather-long-host-name.internal-services.corp.example.com";
        let row = |id: &str, host: &str, access: &str| RuleRow {
            id: id.into(),
            host: host.into(),
            access: access.into(),
            origin: "user".into(),
            more: vec!["until 14:05".into()],
        };
        let lines = rule_lines(
            &[
                row("provider-openai", "api.openai.com", "any method"),
                row("r1a2b3c", long, READ_ONLY),
            ],
            79,
        );
        fits(&lines);
        let cols = |id: &str, host: &str, access: &str| format!("  {id:<15}  {host:<14}  {access}");
        assert_eq!(
            lines,
            [
                cols("RULE", "HOST", "ACCESS"),
                "user".into(),
                cols("provider-openai", "api.openai.com", "any method"),
                "    until 14:05".into(),
                format!("  {:<15}  {long}", "r1a2b3c"),
                cols("", "", READ_ONLY),
                "    until 14:05".into(),
                "read-only: GET, HEAD, OPTIONS".into(),
            ]
        );
    }
}

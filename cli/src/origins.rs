//! `luoto config show`: an env's config as `up` applies it, one row per setting and list item,
//! each with the layer it came from (`--origin`): the env's own file, its accepted luoto.toml,
//! config.toml, a `[library]` it uses, or luoto's default. What the env's file drops (`-name`)
//! shows as dropped where a layer under it gives it.

use anyhow::Result;
use serde::Serialize;

use crate::config::{Credentials, EnvConfig, GlobalConfig};
use crate::env::{self, Ctx};
use crate::project::{self, ProjectConfig};
use crate::text::display;

/// Where a value came from.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum From {
    /// The env's own file.
    Env,
    /// The accepted luoto.toml.
    Project,
    /// config.toml.
    Global,
    /// A `[library]` of config.toml, by name.
    Library(String),
    /// The organization baseline, over every layer.
    Baseline,
    /// None of them: luoto's default.
    Default,
}

impl std::fmt::Display for From {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            From::Env => f.write_str("env file"),
            From::Project => f.write_str("luoto.toml"),
            From::Global => f.write_str("config.toml"),
            From::Library(n) => write!(f, "library {}", display(n)),
            From::Baseline => f.write_str("organization baseline"),
            From::Default => f.write_str("default"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub key: String,
    pub value: String,
    pub from: From,
    /// The env's own file drops it (`-name`): `up` leaves it out.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dropped: bool,
}

/// The rows of env `env`.
pub fn of(ctx: &Ctx, env: &str) -> Result<Vec<Row>> {
    let own = env::own(ctx, env)?;
    let project = project::accepted(ctx, env).map(|(_, p)| p);
    let layered = env::layered(ctx, env)?;
    let image = env::env_image(ctx, &layered);
    Ok(rows(&own, project.as_ref(), &ctx.global, &layered, &image))
}

/// The rows from each layer: `own` (the env's file, its libraries lent), `project`, `global`,
/// and what they make (`layered`, its image `image`).
fn rows(
    own: &EnvConfig,
    project: Option<&ProjectConfig>,
    global: &GlobalConfig,
    layered: &EnvConfig,
    image: &str,
) -> Vec<Row> {
    let mut out = Vec::new();
    let mut row = |key: &str, value: String, from: From| {
        out.push(Row {
            key: key.into(),
            value,
            from,
            dropped: false,
        })
    };
    let empty = ProjectConfig::default();
    let p = project.unwrap_or(&empty);
    let first = |pairs: &[(bool, From)]| {
        pairs
            .iter()
            .find(|(has, _)| *has)
            .map_or(From::Default, |(_, f)| f.clone())
    };
    let on = |b: bool| if b { "on" } else { "off" }.to_string();

    row(
        "image",
        display(image),
        first(&[
            (own.image.is_some(), From::Env),
            (p.image.is_some(), From::Project),
        ]),
    );
    row(
        "isolation",
        format!("{:?}", layered.isolation(global)).to_lowercase(),
        first(&[
            (layered.baseline.gvisor, From::Baseline),
            (own.isolation.is_some(), From::Env),
        ]),
    );
    row(
        "sudo",
        on(layered.sudo(global)),
        first(&[
            (own.sudo.is_some(), From::Env),
            (p.sudo.is_some(), From::Project),
            (global.sudo.is_some(), From::Global),
        ]),
    );
    row(
        "shell",
        own.shell
            .as_deref()
            .or(global.shell.as_deref())
            .map_or("this machine's login shell".into(), display),
        first(&[
            (own.shell.is_some(), From::Env),
            (global.shell.is_some(), From::Global),
        ]),
    );
    row(
        "idle_stop",
        own.idle_stop
            .as_deref()
            .or(global.idle_stop.as_deref())
            .unwrap_or("30m")
            .to_string(),
        first(&[
            (own.idle_stop.is_some(), From::Env),
            (global.idle_stop.is_some(), From::Global),
        ]),
    );
    row(
        "auto_forward",
        on(own.auto_forward.or(global.auto_forward).unwrap_or(true)),
        first(&[
            (own.auto_forward.is_some(), From::Env),
            (global.auto_forward.is_some(), From::Global),
        ]),
    );
    row(
        "transparent",
        on(own.transparent.unwrap_or(true)),
        first(&[(own.transparent.is_some(), From::Env)]),
    );
    if let Some(d) = &own.workspace.dir {
        row("workspace", display(d), From::Env);
    }
    if let Some(u) = &own.workspace.url {
        row("workspace", display(u), From::Env);
    }
    for (name, r) in &layered.workspace.repos {
        let at = r.url.as_deref().or(r.dir.as_deref()).unwrap_or_default();
        let from = if own.workspace.repos.contains_key(name) {
            From::Env
        } else {
            From::Project
        };
        row("repo", format!("{} {}", display(name), display(at)), from);
    }

    // A list item: the env's own, else the luoto.toml's, else config.toml's.
    let item = |own_has: bool, project_has: bool| match (own_has, project_has) {
        (true, _) => From::Env,
        (_, true) => From::Project,
        _ => From::Global,
    };
    for x in &layered.presets {
        row(
            "presets",
            display(x),
            item(own.presets.contains(x), p.presets.contains(x)),
        );
    }
    for x in layered.agents.names() {
        row(
            "agents",
            display(x),
            item(own.agents.contains(x), p.agents.contains(x)),
        );
    }
    for x in &layered.ports {
        row(
            "ports",
            x.to_string(),
            item(own.ports.contains(x), p.ports.contains(x)),
        );
    }
    let deps = [
        (
            "deps.system",
            &layered.deps.system,
            &own.deps.system,
            &p.deps.system,
        ),
        ("deps.run", &layered.deps.run, &own.deps.run, &p.deps.run),
        (
            "deps.hosts",
            &layered.deps.hosts,
            &own.deps.hosts,
            &p.deps.hosts,
        ),
    ];
    for (key, all, mine, team) in deps {
        for x in all {
            row(key, display(x), item(mine.contains(x), team.contains(x)));
        }
    }
    let mut tools: Vec<(&String, &toml::Value, From)> = global
        .tools
        .iter()
        .filter(|(k, _)| !own.tools.contains_key(*k))
        .map(|(k, v)| (k, v, From::Global))
        .collect();
    tools.extend(own.tools.iter().map(|(k, v)| (k, v, From::Env)));
    tools.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v, from) in tools {
        let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
        row("tools", format!("{} {}", display(k), display(&v)), from);
    }
    for r in &layered.allow {
        let project_rule = r.id.as_deref().is_some_and(|i| i.starts_with("project-"));
        let from = if project_rule {
            From::Project
        } else {
            From::Env
        };
        row(
            "allow",
            format!("{} {}", display(&r.host), project::rule_line(r)),
            from,
        );
    }
    for d in &layered.deny {
        let note = d.note.as_deref().unwrap_or_default();
        let from = if note.starts_with("config.toml") {
            From::Global
        } else if note.starts_with("luoto.toml") {
            From::Project
        } else {
            From::Env
        };
        row("deny", display(&d.host), from);
    }
    for m in &layered.mute {
        let from = if own.mute.contains(m) {
            From::Env
        } else {
            From::Global
        };
        row("mute", display(&m.host), from);
    }
    for name in layered.cas.keys() {
        row("cas", display(name), From::Env);
    }
    for f in &global.cas {
        row("cas", format!("{} (every host)", display(f)), From::Global);
    }
    for u in &own.uses {
        row("uses", display(u), From::Env);
    }
    credentials(&own.credentials, own, &mut row);
    for (name, s) in &own.servers {
        row(
            "servers",
            format!("{} {}", display(name), display(&s.url)),
            From::Env,
        );
    }
    for (name, s) in &own.shares {
        row(
            "shares",
            format!("{} from {}", display(name), display(&s.from)),
            From::Env,
        );
    }
    for name in own.env.keys() {
        row("env", display(name), From::Env);
    }
    for name in own.sandbox_secrets.keys() {
        row("sandbox_secrets", display(name), From::Env);
    }

    // What the env's file drops, where a layer under it gives it.
    let d = &own.drops;
    let drops = [
        ("presets", &d.presets, p.presets.clone(), vec![]),
        (
            "agents",
            &d.agents,
            p.agents.names().cloned().collect(),
            vec![],
        ),
        (
            "deps.system",
            &d.system,
            p.deps.system.clone(),
            global.deps.system.clone(),
        ),
        (
            "deps.run",
            &d.run,
            p.deps.run.clone(),
            global.deps.run.clone(),
        ),
        (
            "deps.hosts",
            &d.hosts,
            p.deps.hosts.clone(),
            global.deps.hosts.clone(),
        ),
    ];
    for (key, dropped, team, all) in drops {
        for x in dropped {
            let from = if team.contains(x) {
                From::Project
            } else if all.contains(x) {
                From::Global
            } else {
                continue;
            };
            out.push(Row {
                key: key.into(),
                value: display(x),
                from,
                dropped: true,
            });
        }
    }
    out
}

/// A row per credential of `creds`, from the env's file or the library `cfg.lent` names.
fn credentials(creds: &Credentials, cfg: &EnvConfig, row: &mut impl FnMut(&str, String, From)) {
    use crate::library::key;
    let from = |k: String| {
        cfg.lent
            .get(&k)
            .map_or(From::Env, |lib| From::Library(lib.clone()))
    };
    let list = |items: &[String]| {
        items
            .iter()
            .map(|s| display(s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (provider, entries) in &creds.providers {
        let kinds: Vec<String> = entries.keys().cloned().collect();
        row(
            "credentials",
            format!("{} {}", display(provider), list(&kinds)),
            from(key("provider", provider)),
        );
    }
    for (i, g) in creds.github.0.iter().enumerate() {
        let repos: Vec<String> = g
            .repos
            .iter()
            .chain(&g.read_repos)
            .chain(&g.feeds)
            .cloned()
            .collect();
        row(
            "credentials",
            format!("github {}", list(&repos)),
            from(key("github", i)),
        );
    }
    for (i, g) in creds.git.iter().enumerate() {
        row(
            "credentials",
            format!("git {}", display(&g.host)),
            from(key("git", i)),
        );
    }
    if let Some(a) = &creds.azure_devops {
        row(
            "credentials",
            format!("azure_devops {}", list(&a.repos)),
            from(key("azure_devops", "")),
        );
    }
    if let Some(a) = &creds.azure {
        row(
            "credentials",
            format!("azure {}", list(&a.subscriptions)),
            From::Env,
        );
    }
    if let Some(s) = &creds.ssh {
        row(
            "credentials",
            format!("ssh {}", list(&s.hosts)),
            from(key("ssh", "")),
        );
    }
    for name in creds.custom.keys() {
        row(
            "credentials",
            format!("custom {}", display(name)),
            from(key("custom", name)),
        );
    }
}

/// The text `luoto config show` prints: a heading, then a row per value, with its layer when
/// `origin`.
pub fn text(env: &str, rows: &[Row], origin: bool, width: usize) -> String {
    let lines: Vec<(&str, String)> = rows
        .iter()
        .map(|r| {
            let value = match (origin, r.dropped) {
                (false, false) => r.value.clone(),
                (false, true) => format!("{} (dropped)", r.value),
                (true, false) => format!("{} ({})", r.value, r.from),
                (true, true) => format!("{} ({}, dropped)", r.value, r.from),
            };
            (r.key.as_str(), value)
        })
        .collect();
    crate::prompt::rows(
        &format!("env `{env}`, as `luoto up -e {env}` applies it"),
        &lines,
        width,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The isolation row of these layers.
    fn rows_of(
        own: &EnvConfig,
        team: &ProjectConfig,
        global: &GlobalConfig,
        layered: &EnvConfig,
    ) -> Row {
        rows(own, Some(team), global, layered, "luoto-base")
            .into_iter()
            .find(|r| r.key == "isolation")
            .unwrap()
    }

    #[test]
    fn each_value_says_the_layer_it_came_from_and_a_drop_where_it_was_given() {
        let global = crate::config::parse_global(
            "idle_stop = \"2h\"\n[deps]\nsystem = [\"jq\", \"ripgrep\"]\n\
             [library.work.credentials.anthropic]\napi_key = \"env:K\"\n",
        )
        .unwrap();
        let team = project::parse("presets = [\"npm\"]\nsudo = false\n").unwrap();
        let mut own = crate::config::EnvFile::parse(
            "web.toml".into(),
            "presets = [\"debian\"]\nuses = [\"work\"]\n[deps]\nsystem = [\"-jq\"]\n",
        )
        .unwrap()
        .cfg;
        crate::library::lend(&global, "web", &mut own).unwrap();
        let mut layered = own.clone();
        project::layer(&mut layered, &team);
        global.layer_under(&mut layered);
        own.drops.clone().apply(&mut layered);

        let rows = rows(&own, Some(&team), &global, &layered, "luoto-base");
        let find = |key: &str, value: &str| {
            rows.iter()
                .find(|r| r.key == key && r.value.starts_with(value))
                .unwrap_or_else(|| panic!("no {key} {value} in {rows:?}"))
        };
        assert_eq!(find("presets", "debian").from, From::Env);
        assert_eq!(find("presets", "npm").from, From::Project);
        assert_eq!(
            (
                find("sudo", "off").from.clone(),
                find("idle_stop", "2h").from.clone()
            ),
            (From::Project, From::Global)
        );
        assert_eq!(find("isolation", "").from, From::Default);
        assert_eq!(find("deps.system", "ripgrep").from, From::Global);
        let jq = find("deps.system", "jq");
        assert!(jq.dropped && jq.from == From::Global, "{jq:?}");
        assert_eq!(
            find("credentials", "anthropic").from,
            From::Library("work".into())
        );

        // The organization baseline's gVisor, whatever the env chose.
        let mut held = layered.clone();
        held.baseline = crate::baseline::parse("gvisor = true\n").unwrap();
        let isolation = rows_of(&own, &team, &global, &held);
        assert_eq!(
            (isolation.value.as_str(), &isolation.from),
            ("gvisor", &From::Baseline)
        );

        let shown = text("web", &rows, true, 80);
        assert!(shown.contains("jq (config.toml, dropped)"), "{shown}");
        assert!(
            shown.contains("anthropic api_key (library work)"),
            "{shown}"
        );
        assert!(shown.lines().all(|l| l.chars().count() <= 80), "{shown}");
    }
}

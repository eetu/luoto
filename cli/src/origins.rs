//! `umpio config show`: an env's config as `up` applies it, one row per setting and list item,
//! each with the layer it came from (`--origin`): the env's own file, its accepted umpio.toml,
//! config.toml, a `[library]` it uses, or the built-in default. What the env's file drops (`-name`)
//! shows as dropped where a layer under it gives it; what the organization baseline refuses
//! (`Baseline::refuses`), and a rule past its `expires`, as left out.

use anyhow::Result;
use serde::Serialize;
use shared::identity::PROJECT_FILE;

use crate::baseline::Baseline;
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
    /// The accepted umpio.toml.
    Project,
    /// config.toml.
    Global,
    /// A `[library]` of config.toml, by name.
    Library(String),
    /// The organization baseline, over every layer.
    Baseline,
    /// None of them: the built-in default.
    Default,
}

impl std::fmt::Display for From {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            From::Env => f.write_str("env file"),
            From::Project => f.write_str(PROJECT_FILE),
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
    /// Why `up` leaves out what a layer gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_out: Option<LeftOut>,
}

/// Why `up` leaves out a value its layer gives.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOut {
    /// The organization baseline refuses it.
    Baseline,
    /// A rule past its `expires`.
    Expired,
}

impl std::fmt::Display for LeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            LeftOut::Baseline => "left out by the organization baseline",
            LeftOut::Expired => "expired",
        })
    }
}

/// The rows as they are made.
#[derive(Default)]
struct Rows(Vec<Row>);

impl Rows {
    /// A row of `key`, `value` from `from`, to mark further.
    fn add(&mut self, key: &str, value: String, from: From) -> &mut Row {
        self.0.push(Row {
            key: key.into(),
            value,
            from,
            dropped: false,
            left_out: None,
        });
        self.0.last_mut().expect("a row was just added")
    }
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
    let mut out = Rows::default();
    let empty = ProjectConfig::default();
    let p = project.unwrap_or(&empty);
    let first = |pairs: &[(bool, From)]| {
        pairs
            .iter()
            .find(|(has, _)| *has)
            .map_or(From::Default, |(_, f)| f.clone())
    };
    let on = |b: bool| if b { "on" } else { "off" }.to_string();

    out.add(
        "image",
        display(image),
        first(&[
            (own.image.is_some(), From::Env),
            (p.image.is_some(), From::Project),
        ]),
    );
    out.add(
        "isolation",
        format!("{:?}", layered.isolation(global)).to_lowercase(),
        first(&[
            (layered.baseline.gvisor, From::Baseline),
            (own.isolation.is_some(), From::Env),
        ]),
    );
    out.add(
        "sudo",
        on(layered.sudo(global)),
        first(&[
            (own.sudo.is_some(), From::Env),
            (p.sudo.is_some(), From::Project),
            (global.sudo.is_some(), From::Global),
        ]),
    );
    out.add(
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
    out.add(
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
    out.add(
        "auto_forward",
        on(own.auto_forward.or(global.auto_forward).unwrap_or(true)),
        first(&[
            (own.auto_forward.is_some(), From::Env),
            (global.auto_forward.is_some(), From::Global),
        ]),
    );
    out.add(
        "transparent",
        on(own.transparent.unwrap_or(true)),
        first(&[(own.transparent.is_some(), From::Env)]),
    );
    if let Some(d) = &own.workspace.dir {
        out.add("workspace", display(d), From::Env);
    }
    if let Some(u) = &own.workspace.url {
        out.add("workspace", display(u), From::Env);
    }
    for (name, r) in &layered.workspace.repos {
        let at = r.url.as_deref().or(r.dir.as_deref()).unwrap_or_default();
        let from = if own.workspace.repos.contains_key(name) {
            From::Env
        } else {
            From::Project
        };
        out.add("repo", format!("{} {}", display(name), display(at)), from);
    }

    // A list item: the env's own, else the umpio.toml's, else config.toml's.
    let item = |own_has: bool, project_has: bool| match (own_has, project_has) {
        (true, _) => From::Env,
        (_, true) => From::Project,
        _ => From::Global,
    };
    for x in &layered.presets {
        out.add(
            "presets",
            display(x),
            item(own.presets.contains(x), p.presets.contains(x)),
        );
    }
    for x in layered.agents.names() {
        out.add(
            "agents",
            display(x),
            item(own.agents.contains(x), p.agents.contains(x)),
        );
    }
    for x in &layered.ports {
        out.add(
            "ports",
            x.to_string(),
            item(own.ports.contains(x), p.ports.contains(x)),
        );
    }
    let (all, mine, team) = (&layered.install, &own.install, &p.install);
    let deps = [
        (
            "install.packages",
            &all.packages,
            &mine.packages,
            &team.packages,
        ),
        ("install.run", &all.run, &mine.run, &team.run),
        ("install.hosts", &all.hosts, &mine.hosts, &team.hosts),
    ];
    for (key, all, mine, team) in deps {
        for x in all {
            out.add(key, display(x), item(mine.contains(x), team.contains(x)));
        }
    }
    for (k, v) in &layered.install.tools {
        let from = if own.install.tools.contains_key(k) {
            From::Env
        } else if p.install.tools.contains_key(k) {
            From::Project
        } else {
            From::Global
        };
        let v = crate::deps::version_text(v);
        out.add(
            "install.tools",
            format!("{} {}", display(k), display(&v)),
            from,
        );
    }
    let now = chrono::Utc::now();
    for r in &layered.allow {
        let project_rule = r.id.as_deref().is_some_and(|i| i.starts_with("project-"));
        let from = if project_rule {
            From::Project
        } else {
            From::Env
        };
        // As `compile` leaves them out.
        out.add("allow", project::rule_line(r), from).left_out = if r.expired(now) {
            Some(LeftOut::Expired)
        } else {
            layered.baseline.refuses(r).map(|_| LeftOut::Baseline)
        };
    }
    for d in &layered.deny {
        let note = d.note.as_deref().unwrap_or_default();
        let from = if note.starts_with("config.toml") {
            From::Global
        } else if note.starts_with(PROJECT_FILE) {
            From::Project
        } else {
            From::Env
        };
        out.add("deny", display(&d.host), from);
    }
    for m in &layered.mute {
        let from = if own.mute.contains(m) {
            From::Env
        } else {
            From::Global
        };
        out.add("mute", display(&m.host), from);
    }
    for name in layered.cas.keys() {
        out.add("cas", display(name), From::Env);
    }
    for f in &global.cas {
        out.add("cas", format!("{} (every host)", display(f)), From::Global);
    }
    for u in &own.uses {
        out.add("uses", display(u), From::Env);
    }
    credentials(&own.credentials, own, &layered.baseline, &mut out);
    for (name, s) in &own.servers {
        out.add(
            "servers",
            format!("{} {}", display(name), display(&s.url)),
            From::Env,
        );
    }
    for (name, s) in &own.shares {
        out.add(
            "shares",
            format!("{} from {}", display(name), display(&s.from)),
            From::Env,
        );
    }
    for name in own.env.keys() {
        out.add("env", display(name), From::Env);
    }
    for name in own.sandbox_secrets.keys() {
        out.add("sandbox_secrets", display(name), From::Env);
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
            "install.packages",
            &d.packages,
            p.install.packages.clone(),
            global.install.packages.clone(),
        ),
        (
            "install.run",
            &d.run,
            p.install.run.clone(),
            global.install.run.clone(),
        ),
        (
            "install.hosts",
            &d.hosts,
            p.install.hosts.clone(),
            global.install.hosts.clone(),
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
            out.add(key, display(x), from).dropped = true;
        }
    }
    out.0
}

/// A row per credential of `creds`, from the env's file or the library `cfg.lent` names, with
/// what `baseline` leaves out.
fn credentials(creds: &Credentials, cfg: &EnvConfig, baseline: &Baseline, out: &mut Rows) {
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
        out.add(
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
        out.add(
            "credentials",
            format!("github {}", list(&repos)),
            from(key("github", i)),
        );
    }
    for (i, g) in creds.git.iter().enumerate() {
        out.add(
            "credentials",
            format!("git {}", display(&g.host)),
            from(key("git", i)),
        );
    }
    if let Some(a) = &creds.azure_devops {
        out.add(
            "credentials",
            format!("azure_devops {}", list(&a.repos)),
            from(key("azure_devops", "")),
        );
    }
    if let Some(a) = &creds.azure {
        out.add(
            "credentials",
            format!("azure {}", list(&a.subscriptions)),
            From::Env,
        );
    }
    if let Some(s) = &creds.ssh {
        out.add(
            "credentials",
            format!("ssh {}", list(&s.hosts)),
            from(key("ssh", "")),
        )
        .left_out = baseline.refuses_ssh().map(|_| LeftOut::Baseline);
    }
    for name in creds.custom.keys() {
        out.add(
            "credentials",
            format!("custom {}", display(name)),
            from(key("custom", name)),
        );
    }
}

/// The text `umpio config show` prints: a heading, then a row per value, with its layer when
/// `origin`, and what `up` leaves out of it.
pub fn text(env: &str, rows: &[Row], origin: bool, width: usize) -> String {
    let lines: Vec<(&str, String)> = rows
        .iter()
        .map(|r| {
            let said: Vec<String> = [
                origin.then(|| r.from.to_string()),
                r.dropped.then(|| "dropped".to_string()),
                r.left_out.map(|l| l.to_string()),
            ]
            .into_iter()
            .flatten()
            .collect();
            let value = if said.is_empty() {
                r.value.clone()
            } else {
                format!("{} ({})", r.value, said.join(", "))
            };
            (r.key.as_str(), value)
        })
        .collect();
    crate::prompt::rows(
        &format!("env `{env}`, as `umpio up -e {env}` applies it"),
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
        rows(own, Some(team), global, layered, "umpio-base")
            .into_iter()
            .find(|r| r.key == "isolation")
            .unwrap()
    }

    #[test]
    fn each_value_says_the_layer_it_came_from_and_a_drop_where_it_was_given() {
        let global = crate::config::parse_global(
            "idle_stop = \"2h\"\n[install]\npackages = [\"jq\", \"ripgrep\"]\n\
             [install.tools]\nnode = \"22\"\njava = \"17\"\n\
             [library.work.credentials.anthropic]\napi_key = \"env:K\"\n",
        )
        .unwrap();
        let team = project::parse(
            "presets = [\"npm\"]\nsudo = false\n[install.tools]\njava = \"21\"\npython = \"3\"\n",
        )
        .unwrap();
        let mut own = crate::config::EnvFile::parse(
            "web.toml".into(),
            "presets = [\"debian\"]\nuses = [\"work\"]\n[install]\npackages = [\"-jq\"]\n\
             [install.tools]\npython = \"3.13\"\n",
        )
        .unwrap()
        .cfg;
        crate::library::lend(&global, "web", &mut own).unwrap();
        let mut layered = own.clone();
        project::layer(&mut layered, &team);
        global.layer_under(&mut layered);
        own.drops.clone().apply(&mut layered);

        let rows = rows(&own, Some(&team), &global, &layered, "umpio-base");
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
        assert_eq!(find("install.packages", "ripgrep").from, From::Global);
        let tool = |v| find("install.tools", v).from.clone();
        assert_eq!(
            [tool("node 22"), tool("java 21"), tool("python 3.13")],
            [From::Global, From::Project, From::Env]
        );
        let jq = find("install.packages", "jq");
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

        // What the organization baseline refuses, and a rule past its `expires`, as `up`
        // leaves them out.
        let own = crate::config::EnvFile::parse(
            "web.toml".into(),
            "[[allow]]\nhost = \"db.example.com\"\nport = 5432\nmode = \"tunnel\"\n\n\
             [[allow]]\nhost = \"docs.rs\"\nexpires = \"2000-01-01T00:00:00Z\"\n\n\
             [[allow]]\nhost = \"crates.io\"\n\n\
             [credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\n",
        )
        .unwrap()
        .cfg;
        let mut held = own.clone();
        held.baseline = crate::baseline::parse("tunnels = false\n").unwrap();
        let rows = super::rows(&own, None, &global, &held, "umpio-base");
        let left = |key: &str, value: &str| {
            rows.iter()
                .find(|r| r.key == key && r.value.starts_with(value))
                .unwrap_or_else(|| panic!("no {key} {value} in {rows:?}"))
                .left_out
        };
        assert_eq!(left("allow", "db.example.com"), Some(LeftOut::Baseline));
        assert_eq!(left("allow", "docs.rs"), Some(LeftOut::Expired));
        assert_eq!(left("allow", "crates.io"), None);
        assert_eq!(left("credentials", "ssh"), Some(LeftOut::Baseline));
        let json = serde_json::to_value(&rows).unwrap();
        let allows: Vec<&serde_json::Value> = json
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["key"] == "allow")
            .collect();
        assert_eq!(
            allows.iter().map(|r| &r["left_out"]).collect::<Vec<_>>(),
            [
                &"baseline".into(),
                &"expired".into(),
                &serde_json::Value::Null
            ],
            "{json}"
        );
        assert!(allows[2].get("left_out").is_none(), "{json}");
        let shown = text("web", &rows, false, 80);
        assert!(shown.lines().all(|l| l.chars().count() <= 80), "{shown}");
        let shown = shown.split_whitespace().collect::<Vec<_>>().join(" ");
        for want in [
            "db.example.com (read, port 5432, TUNNEL: not inspected) (left out by the \
             organization baseline)",
            "(expired)",
            "allow crates.io (read) credentials",
            "ssh github.com (left out by the organization baseline)",
        ] {
            assert!(shown.contains(want), "{want}\n{shown}");
        }
    }
}

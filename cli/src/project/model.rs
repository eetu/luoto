//! What a umpio.toml holds: parsed, validated, and layered under the env's own config.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared::identity::PROJECT_FILE;
use shared::policy::{Deny, Rule, RuleOrigin, rule_error};
use shared::{presets, profiles};

use crate::config::{EnvConfig, Install, Repo, extend_unique};
use crate::deps;
use crate::text::display;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presets: Vec<String>,
    #[serde(default, rename = "allow", skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<Deny>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// `false`: no root for the dev user in the env, unless a developer's own env says
    /// otherwise. `true` reads as unset (`parse`): only each developer turns it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo: Option<bool>,
    #[serde(default, skip_serializing_if = "crate::config::Agents::is_empty")]
    pub agents: crate::config::Agents,
    #[serde(default, skip_serializing_if = "crate::config::is_default")]
    pub install: Install,
    #[serde(default, skip_serializing_if = "crate::config::is_default")]
    pub needs: crate::needs::Needs,
    /// Repositories cloned beside the project in the env, each at `/workspace/<name>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, ProjectRepo>,
}

/// A remote the env clones (`repos.rs`); never a host folder, which is each developer's own.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProjectRepo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

pub fn parse(text: &str) -> Result<ProjectConfig> {
    // The steps so far rename keys (`[deps]` is `[install]`) and change nothing a umpio.toml
    // may hold, so it is upgraded without a word; one that does shows the team the diff to
    // commit (CLAUDE.md).
    let up = crate::format::quietly(text)
        .with_context(|| format!("{PROJECT_FILE} is not valid TOML"))?;
    let mut table: toml::Table = up
        .text
        .parse()
        .with_context(|| format!("{PROJECT_FILE} is not valid TOML"))?;
    table.remove("version");
    for k in ["credentials", "sandbox_secrets"] {
        if table.contains_key(k) {
            bail!(
                "{PROJECT_FILE} can't hold `{k}`: secrets stay in each developer's own env config; \
                 list what the project needs under [needs]"
            );
        }
    }
    if table.contains_key("shares") {
        bail!(
            "{PROJECT_FILE} can't hold `shares`: which folders of a machine an env reads is each \
             developer's own (`umpio share add`)"
        );
    }
    if table.contains_key("mute") {
        bail!(
            "{PROJECT_FILE} can't hold `mute`: muted denials are hidden from you, so only your own \
             config mutes"
        );
    }
    if table.contains_key("egress") {
        bail!(
            "{PROJECT_FILE} can't hold `egress`: only you open an env's egress, for a while \
             (`umpio egress open`)"
        );
    }
    if table.contains_key("workspace") || table.contains_key("dangerously_pull_on_stop") {
        bail!(
            "{PROJECT_FILE} can't hold `workspace` or `dangerously_pull_on_stop`: whether an env's \
             files land in a folder of yours with nobody reviewing them is only yours to say \
             (`umpio pull --on-stop on`)"
        );
    }
    if let Some(repos) = table.get("repos").and_then(|r| r.as_table())
        && let Some(name) = repos
            .iter()
            .find(|(_, r)| r.as_table().is_some_and(|t| t.contains_key("dir")))
            .map(|(n, _)| n)
    {
        bail!(
            "{PROJECT_FILE}: repos.{}: a repository can't name your folders; give its `url`, or \
             add your own copy with `umpio repo add <folder>`",
            display(name)
        );
    }
    let mut p: ProjectConfig = toml::Value::Table(table).try_into().context(PROJECT_FILE)?;
    // `true` is the default: it never turns sudo on over a developer's own `false`.
    p.sudo = p.sudo.filter(|on| !on);
    validate(&p)?;
    Ok(p)
}

fn validate(p: &ProjectConfig) -> Result<()> {
    let agents: Vec<String> = p.agents.names().cloned().collect();
    crate::config::no_drops(
        PROJECT_FILE,
        [
            ("presets", &p.presets),
            ("agents", &agents),
            ("[install] packages", &p.install.packages),
            ("[install] run", &p.install.run),
            ("[install] hosts", &p.install.hosts),
        ],
    )?;
    for n in &p.presets {
        if presets::get(n).is_none() {
            bail!("{PROJECT_FILE}: unknown preset `{}`", display(n));
        }
    }
    for (name, opts) in &p.agents.0 {
        let Some(a) = profiles::agent(name) else {
            bail!("{PROJECT_FILE}: unknown agent `{}`", display(name));
        };
        if opts.model_server.is_some() {
            bail!(
                "{PROJECT_FILE}: agents.{}: `model_server` is each developer's own choice, in their \
                 env's file",
                display(name)
            );
        }
        // The agent's own prompts are each developer's to turn off (`--yolo`) or loosen.
        let loosens = |x: &str| {
            a.yolo.iter().chain(&a.prompt_flags).any(|f| {
                x == f
                    || x.starts_with(&format!("{f}="))
                    // `-anever`: a one-letter flag takes its value joined.
                    || (f.len() == 2 && !f.starts_with("--") && x.starts_with(f.as_str()))
            })
        };
        if let Some(y) = opts
            .args
            .iter()
            .chain(&opts.headless_args)
            .find(|x| loosens(x))
        {
            bail!(
                "{PROJECT_FILE}: agents.{}: `{}` turns off or loosens the agent's own prompts, \
                 which only you do (`umpio agent run --yolo`, your env's own `args`)",
                display(name),
                display(y)
            );
        }
        crate::compile::check_agent_opts(&a, name, opts).context(PROJECT_FILE)?;
    }
    for r in &p.allow {
        if let Some(i) = rule_error(r, RuleOrigin::Sandbox) {
            bail!("{PROJECT_FILE}: allow {}: {}", display(&r.host), i.message);
        }
    }
    for d in &p.deny {
        if let Err(e) = d.rule() {
            bail!("{PROJECT_FILE}: deny {}: {}", display(&d.host), display(&e));
        }
    }
    deps::check(&p.install, RuleOrigin::Sandbox).context(PROJECT_FILE)?;
    crate::needs::check(&p.needs)?;
    if let Some(i) = &p.image
        && !i
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./:_@-".contains(&b))
    {
        bail!("{PROJECT_FILE}: `{}` is not an image reference", display(i));
    }
    let mut folded = std::collections::BTreeSet::new();
    for (name, r) in &p.repos {
        crate::repos::check_name(name).with_context(|| format!("{PROJECT_FILE}: repos"))?;
        if !folded.insert(name.to_lowercase()) {
            bail!(
                "{PROJECT_FILE}: repos: `{}` differs from another only by case",
                display(name)
            );
        }
        crate::repos::check_project_url(&r.url)
            .with_context(|| format!("{PROJECT_FILE}: repos.{name}"))?;
        if let Some(b) = &r.branch {
            crate::repos::check_branch(b)
                .with_context(|| format!("{PROJECT_FILE}: repos.{name}"))?;
        }
    }
    Ok(())
}

/// Hex sha256 of a umpio.toml text: what the UI shows and later sends back to accept it.
pub fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Put the project's settings under the env's own: lists merge, the env's scalars win.
pub fn layer(cfg: &mut EnvConfig, p: &ProjectConfig) {
    extend_unique(&mut cfg.presets, p.presets.iter().cloned());
    cfg.agents.layer_under(&p.agents);
    extend_unique(&mut cfg.ports, p.ports.iter().copied());
    if cfg.image.is_none() {
        cfg.image = p.image.clone();
    }
    if cfg.sudo.is_none() {
        cfg.sudo = p.sudo;
    }
    let mut rules: Vec<Rule> = p
        .allow
        .iter()
        .enumerate()
        .map(|(i, r)| Rule {
            id: Some(format!("project-{}", i + 1)),
            note: Some(match &r.note {
                Some(n) => format!("{PROJECT_FILE}: {}", display(n)),
                None => PROJECT_FILE.into(),
            }),
            ..r.clone()
        })
        .collect();
    rules.append(&mut cfg.allow);
    cfg.allow = rules;
    let mut denies: Vec<Deny> = p
        .deny
        .iter()
        .map(|d| Deny {
            note: Some(match &d.note {
                Some(n) => format!("{PROJECT_FILE}: {}", display(n)),
                None => PROJECT_FILE.into(),
            }),
            ..d.clone()
        })
        .collect();
    denies.append(&mut cfg.deny);
    cfg.deny = denies;
    cfg.install = deps::merged(&p.install, &cfg.install);
    for (name, r) in &p.repos {
        // The env's own repo of a name (a folder of yours, say) replaces the project's, also
        // when the two differ only by case.
        if !cfg
            .workspace
            .repos
            .keys()
            .any(|n| n.eq_ignore_ascii_case(name))
        {
            cfg.workspace.repos.insert(
                name.clone(),
                Repo {
                    url: Some(r.url.clone()),
                    branch: r.branch.clone(),
                    ..Default::default()
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::show::summary;
    use crate::project::*;

    use shared::policy::Deny;

    use crate::config::{EnvConfig, Repo};

    #[test]
    fn refuses_secrets_and_risky_rules() {
        assert!(parse("[credentials.github]\ntoken = \"op://x\"").is_err());
        assert!(parse("[credentials.azure]\nsubscriptions = [\"x\"]").is_err());
        assert!(parse("[sandbox_secrets]\nX = \"op://x\"").is_err());
        assert!(parse("[[allow]]\nhost = \"*\"").is_err());
        assert!(parse("[[allow]]\nhost = \"10.0.0.0/8\"").is_err());
        assert!(parse("[[allow]]\nhost = \"db.internal\"\nallow_private = true").is_err());
        assert!(parse("presets = [\"nope\"]").is_err());
        // Nothing lies under a umpio.toml to drop.
        for drop in [
            "presets = [\"-npm\"]",
            "agents = [\"-codex\"]",
            "[install]\nrun = [\"-x\"]",
        ] {
            let err = parse(drop).unwrap_err();
            assert!(format!("{err:#}").contains("only an env's own"), "{err:#}");
        }
        assert!(parse("image = \"x; rm\"").is_err());
        assert!(parse("[needs]\ngithub = [\"no-slash\"]").is_err());
        // Which server an agent uses is each developer's own.
        assert!(parse("[servers.x]\nurl = \"http://localhost:1\"\napi = [\"openai\"]").is_err());
        let err = parse("[agents.claude]\nmodel_server = \"x\"").unwrap_err();
        assert!(
            format!("{err:#}").contains("each developer's own"),
            "{err:#}"
        );
        // A team may set arguments, not the ones that turn the agent's prompts off.
        assert!(parse("[agents.claude]\nheadless_args = [\"--bare\"]").is_ok());
        let err =
            parse("[agents.claude]\nargs = [\"--dangerously-skip-permissions\"]").unwrap_err();
        assert!(format!("{err:#}").contains("--yolo"), "{err:#}");
        for loose in [
            "[agents.claude]\nargs = [\"--permission-mode\", \"bypassPermissions\"]",
            "[agents.claude]\nheadless_args = [\"--settings=x.json\"]",
            "[agents.codex]\nargs = [\"-anever\"]",
            "[agents.codex]\nargs = [\"--config\", \"approval_policy=never\"]",
            "[agents.copilot]\nargs = [\"--allow-all-tools\"]",
        ] {
            assert!(parse(loose).is_err(), "{loose}");
        }
        assert!(parse("[agents.codex]\nargs = [\"--search\"]").is_ok());
        assert!(parse("[agents.claude]\nargs = [\"a\\u0007b\"]").is_err());
    }

    #[test]
    fn a_teams_deps_is_its_install_held_to_the_same_rules() {
        let p = parse("[deps]\nsystem = [\"libpq-dev\"]\nhosts = [\"dl.k8s.io\"]\n").unwrap();
        assert_eq!(p.install.packages, ["libpq-dev"]);
        assert_eq!(p.install.hosts, ["dl.k8s.io"]);
        for wide in ["[deps]\nhosts = [\"*\"]\n", "[install]\nhosts = [\"*\"]\n"] {
            assert!(parse(wide).is_err(), "{wide}");
        }
    }

    #[test]
    fn sudo_is_only_turned_off_and_a_developers_own_choice_wins() {
        assert_eq!(parse("sudo = true").unwrap(), ProjectConfig::default());
        let mut under_global_off = EnvConfig::default();
        layer(&mut under_global_off, &parse("sudo = true").unwrap());
        assert_eq!(
            under_global_off.sudo, None,
            "config.toml's `false` still applies"
        );
        let p = parse("sudo = false").unwrap();
        assert!(
            summary(&p)
                .iter()
                .any(|(k, v)| k == "sudo" && v.starts_with("off"))
        );
        let mut cfg = EnvConfig::default();
        layer(&mut cfg, &p);
        assert_eq!(cfg.sudo, Some(false));
        let mut own = EnvConfig {
            sudo: Some(true),
            ..Default::default()
        };
        layer(&mut own, &p);
        assert_eq!(own.sudo, Some(true));
        assert!(
            diff(&ProjectConfig::default(), &p)
                .iter()
                .any(|l| l.contains("sudo"))
        );
        // A developer's own `false` stays theirs: the draft for the team names it.
        let off = EnvConfig {
            sudo: Some(false),
            ..Default::default()
        };
        let s = suggest("web", &off, None).unwrap();
        assert_eq!(s.config.sudo, None);
        assert!(
            s.left_out.iter().any(|l| l.starts_with("sudo off")),
            "{:?}",
            s.left_out
        );
    }

    #[test]
    fn denies_only_tighten_but_mutes_would_hide() {
        let err = parse("[[mute]]\nhost = \"telemetry.example\"").unwrap_err();
        assert!(format!("{err:#}").contains("can't hold `mute`"), "{err:#}");
        for open in [
            "[egress]\nopen = true",
            "[egress]\nopen_until = \"2099-01-01T00:00:00Z\"",
        ] {
            let err = parse(open).unwrap_err();
            assert!(
                format!("{err:#}").contains("can't hold `egress`"),
                "{err:#}"
            );
        }
        assert!(parse("[[deny]]\nhost = \"x.example\"\npaths = [\"v1\"]").is_err());
        let p = parse(
            "[[deny]]\nhost = \"registry.npmjs.org\"\nmethods = [\"POST\"]\nnote = \"no audits\"",
        )
        .unwrap();
        let mut cfg = EnvConfig {
            deny: vec![Deny {
                host: "mine.example".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        layer(&mut cfg, &p);
        assert_eq!(cfg.deny.len(), 2);
        assert_eq!(cfg.deny[0].note.as_deref(), Some("umpio.toml: no audits"));
        assert_eq!(cfg.deny[1].host, "mine.example");
        assert_eq!(
            diff(&ProjectConfig::default(), &p),
            ["+ deny     registry.npmjs.org (POST, note: no audits)"]
        );
    }

    #[test]
    fn the_format_is_not_project_content() {
        assert_eq!(parse("version = 1\n").unwrap(), ProjectConfig::default());
        assert!(parse("version = 99\n").is_err());
    }

    #[test]
    fn layers_under_the_env_and_marks_its_rules() {
        let p = parse(
            r#"presets = ["npm"]
ports = [5173]
[[allow]]
host = "api.stripe.com"
[install]
packages = ["libpq-dev"]
[install.tools]
java = "21"
[needs]
github = ["acme/web"]
credentials = ["anthropic"]
"#,
        )
        .unwrap();
        let mut cfg = EnvConfig {
            presets: vec!["debian".into()],
            ports: vec![5173, 3000],
            ..Default::default()
        };
        layer(&mut cfg, &p);
        assert_eq!(cfg.presets, ["debian", "npm"]);
        assert_eq!(cfg.ports, [5173, 3000]);
        assert_eq!(cfg.allow[0].id.as_deref(), Some("project-1"));
        assert_eq!(cfg.install.packages, ["libpq-dev"]);
        assert_eq!(cfg.install.tools["java"].as_str(), Some("21"));
        let needs = crate::needs::snippets("web", &p.needs, &cfg, &Default::default());
        assert_eq!(needs.len(), 2);
        assert!(needs[0].contains("repos = [\"acme/web\"]"));
    }

    #[test]
    fn pulling_unreviewed_is_never_a_projects_to_set() {
        for text in [
            "[workspace]\ndangerously_pull_on_stop = true\n",
            "dangerously_pull_on_stop = true\n",
            "[workspace]\ndir = \"/home/me\"\n",
        ] {
            let e = parse(text).unwrap_err();
            assert!(
                format!("{e:#}").contains("umpio pull --on-stop on"),
                "{text}: {e:#}"
            );
        }
    }

    #[test]
    fn repos_are_remotes_under_the_envs_own() {
        assert!(parse("[repos.api]\ndir = \"/home/me/.ssh\"").is_err());
        assert!(parse("[repos.api]\nurl = \"file:///etc\"").is_err());
        assert!(parse("[repos.\".git\"]\nurl = \"acme/api\"").is_err());
        assert!(parse("[repos.api]\nurl = \"acme/api\"\nbranch = \"--x\"").is_err());
        assert!(parse("[repos.api]\nurl = \"a/b\"\n[repos.API]\nurl = \"a/c\"").is_err());
        let p = parse(
            "[repos.api]\nurl = \"acme/api\"\n\n[repos.web]\nurl = \"git@github.com:acme/web.git\"\nbranch = \"dev\"\n",
        )
        .unwrap();
        let mut cfg = EnvConfig::default();
        cfg.workspace.repos.insert(
            "API".into(),
            Repo {
                dir: Some("/home/me/api".into()),
                ..Default::default()
            },
        );
        layer(&mut cfg, &p);
        let names: Vec<&str> = cfg.workspace.repos.keys().map(String::as_str).collect();
        assert_eq!(names, ["API", "web"]);
        assert_eq!(cfg.workspace.repos["web"].branch.as_deref(), Some("dev"));
        assert!(
            summary(&p)
                .iter()
                .any(|(l, v)| l == "repos" && v.contains("web cloned from git@github.com"))
        );
    }

    #[test]
    fn the_launchpad_example_parses() {
        let p = parse(include_str!("../../../docs/examples/launchpad/umpio.toml")).unwrap();
        assert_eq!(p.repos.len(), 4);
    }
}

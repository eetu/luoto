//! A luoto.toml drafted from an env's own config, for the team.

use anyhow::{Context, Result};
use shared::identity::PROJECT_FILE;
use shared::policy::{Rule, RuleOrigin, rule_error};

use super::model::{ProjectConfig, ProjectRepo, parse};
use crate::config::{EnvConfig, extend_unique};
use crate::text::display;

/// A luoto.toml for the team from what an env has: `luoto project suggest`.
#[derive(Debug)]
pub struct Suggestion {
    pub config: ProjectConfig,
    /// The file: a header comment, then `config`.
    pub text: String,
    /// What the env has that the file leaves out, and why, one item each.
    pub left_out: Vec<String>,
}

/// The settings `env` works with that a team can share: the accepted luoto.toml's, with the
/// env's own file (`own`) on top. Rules the CLI adds itself (a preset's, an agent's, a
/// credential's) compile from the config and aren't in it, so none is copied as a rule.
/// Nothing personal or secret goes in, and the text passes `parse`.
pub fn suggest(env: &str, own: &EnvConfig, accepted: Option<&ProjectConfig>) -> Result<Suggestion> {
    let mut p = accepted.cloned().unwrap_or_default();
    let mut left_out = Vec::new();
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    extend_unique(&mut p.presets, own.presets.iter().cloned());
    let mut agents = own.agents.clone();
    agents.layer_under(&p.agents);
    p.agents = agents;
    extend_unique(&mut p.ports, own.ports.iter().copied());

    let mut expiring = 0;
    for r in &own.allow {
        if r.expires.is_some() {
            expiring += 1;
        } else if let Some(i) = rule_error(r, RuleOrigin::Sandbox) {
            left_out.push(format!("rule {}: {}", display(&r.host), i.message));
        } else {
            extend_unique(
                &mut p.allow,
                [Rule {
                    id: None,
                    ..r.clone()
                }],
            );
        }
    }
    if expiring > 0 {
        left_out.push(format!(
            "{expiring} expiring rule{} (grants for a while, not for the team)",
            plural(expiring)
        ));
    }
    extend_unique(&mut p.deny, own.deny.iter().cloned());

    extend_unique(&mut p.deps.system, own.deps.system.iter().cloned());
    extend_unique(&mut p.deps.run, own.deps.run.iter().cloned());
    for h in &own.deps.hosts {
        match rule_error(&Rule::read(h), RuleOrigin::Sandbox) {
            Some(i) => left_out.push(format!("install host {}: {}", display(h), i.message)),
            None => extend_unique(&mut p.deps.hosts, [h.clone()]),
        }
    }

    let mut folders = Vec::new();
    for (name, r) in &own.workspace.repos {
        let Some(url) = r.url.as_ref().filter(|_| r.dir.is_none()) else {
            if !p.repos.keys().any(|n| n.eq_ignore_ascii_case(name)) {
                folders.push(display(name));
            }
            continue;
        };
        if let Err(e) = crate::repos::check_project_url(url) {
            left_out.push(format!("repo {}: {e:#}", display(name)));
            continue;
        }
        // The env's own repo of a name replaces the project's, as in `layer`.
        p.repos.retain(|n, _| !n.eq_ignore_ascii_case(name));
        p.repos.insert(
            name.clone(),
            ProjectRepo {
                url: url.clone(),
                branch: r.branch.clone(),
            },
        );
    }
    if !folders.is_empty() {
        left_out.push(format!(
            "repo{} {}: your folder{} (a {PROJECT_FILE} names remotes)",
            plural(folders.len()),
            folders.join(", "),
            plural(folders.len())
        ));
    }

    if let Some(i) = own.image.as_ref().filter(|i| p.image.as_ref() != Some(*i)) {
        left_out.push(format!(
            "image {}: your env's (`image = …` gives the team one)",
            display(i)
        ));
    }
    if own.sudo == Some(false) && p.sudo.is_none() {
        left_out.push("sudo off: your env's (`sudo = false` turns it off for the team)".into());
    }
    if !own.drops.is_empty() {
        left_out.push(format!(
            "{}: your env's drops (the team's file keeps what it has)",
            display(&own.drops.names().join(", "))
        ));
    }
    if !own.tools.is_empty() {
        let tools: Vec<String> = own
            .tools
            .iter()
            .map(|(k, v)| display(&format!("{k} = {v}")))
            .collect();
        left_out.push(format!(
            "toolchain defaults ({}): the project pins toolchains in mise.toml",
            tools.join(", ")
        ));
    }
    let c = &own.credentials;
    let mut creds: Vec<String> = Vec::new();
    if !c.github.is_empty() {
        creds.push("github".into());
    }
    if c.azure_devops.is_some() {
        creds.push("azure_devops".into());
    }
    if c.azure.is_some() {
        creds.push("azure".into());
    }
    if c.ssh.is_some() {
        creds.push("ssh".into());
    }
    creds.extend(c.git.iter().map(|g| format!("git {}", display(&g.host))));
    creds.extend(c.providers.keys().map(|k| display(k)));
    creds.extend(c.custom.keys().map(|k| format!("custom.{}", display(k))));
    if !creds.is_empty() {
        left_out.push(format!(
            "credentials ({}): each developer's own; [needs] can list what the project expects",
            creds.join(", ")
        ));
    }
    if !own.sandbox_secrets.is_empty() {
        let names: Vec<String> = own.sandbox_secrets.keys().map(|k| display(k)).collect();
        left_out.push(format!(
            "sandbox secrets ({}): each developer's own; [needs] can list them",
            names.join(", ")
        ));
    }
    if !own.mute.is_empty() {
        left_out.push(format!(
            "{} mute{} (only your own config mutes)",
            own.mute.len(),
            plural(own.mute.len())
        ));
    }
    if own.egress != crate::config::Egress::default() {
        left_out.push("open egress (only you open an env's)".into());
    }

    let text = format!(
        "# Suggested by `luoto project suggest` from env `{env}`: the settings it works with that a\n\
         # team can share. Review it before you commit it: everyone who accepts it allows this.\n\n{}",
        toml::to_string(&p).with_context(|| format!("write the suggested {PROJECT_FILE}"))?
    );
    parse(&text)
        .with_context(|| format!("the suggested {PROJECT_FILE} doesn't pass luoto's checks"))?;
    Ok(Suggestion {
        config: p,
        text,
        left_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::*;

    use shared::policy::Mode;

    use crate::config::EnvConfig;

    #[test]
    fn a_developers_drops_stay_theirs_and_the_draft_for_the_team_names_them() {
        let own = crate::config::EnvFile::parse("web.toml".into(), "presets = [\"-npm\"]\n")
            .unwrap()
            .cfg;
        let team = parse("presets = [\"npm\"]").unwrap();
        let s = suggest("web", &own, Some(&team)).unwrap();
        assert_eq!(s.config.presets, ["npm"]);
        assert!(
            s.left_out
                .iter()
                .any(|l| l.starts_with("-npm: your env's drops")),
            "{:?}",
            s.left_out
        );
    }

    const FULL_ENV: &str = r#"
image = "localhost/mine:dev"
presets = ["debian", "npm"]
ports = [5173]
idle_stop = "2h"

[egress]
open = true

[agents.claude]
model = "opus"

[tools]
node = "lts"

[workspace]
dir = "/home/me/web"

[workspace.repos.api]
url = "acme/api"
branch = "dev"

[workspace.repos.lib]
dir = "/home/me/lib"

[workspace.repos.lan]
url = "https://10.0.0.5/acme/lan.git"

[[allow]]
id = "r1a2b3"
host = "api.stripe.com"
note = "payments test API"

[[allow]]
id = "r4"
host = "docs.example"
paths = ["/v2/**"]
note = "approved request #3"

[[allow]]
host = "grpc.example"
access = "write"
mode = "tunnel"
port = 8443

[[allow]]
host = "docs.rs"
expires = "2030-01-01T00:00:00Z"

[[allow]]
host = "db.example"
allow_private = true

[[allow]]
host = "*.workers.dev"

[[allow]]
host = "10.0.0.0/8"

[[deny]]
host = "registry.npmjs.org"
methods = ["POST"]

[[mute]]
host = "telemetry.example"

[credentials.github]
token = "op://Dev/gh/token"
repos = ["acme/web"]

[credentials.azure_devops]
token = "op://Dev/ado/pat"
repos = ["acme/Platform/infra"]

[credentials.anthropic]
oauth_token = "op://Private/claude/token"

[credentials.custom.stripe]
host = "api.stripe.com"
secret = "op://Dev/stripe/key"

[sandbox_secrets]
DATABASE_URL = "op://Dev/db/url"

[env]
RUST_LOG = "debug"

[deps]
system = ["libpq-dev"]
run = ["git config --global pull.rebase true"]
hosts = ["dl.k8s.io", "*"]
"#;

    #[test]
    fn a_suggestion_parses_as_a_luoto_toml_and_keeps_nothing_personal() {
        let own: EnvConfig = toml::from_str(FULL_ENV).unwrap();
        let s = suggest("web", &own, None).unwrap();
        assert_eq!(parse(&s.text).unwrap(), s.config);
        assert!(
            s.text
                .starts_with("# Suggested by `luoto project suggest` from env `web`")
        );
        for secret in [
            "op://",
            "DATABASE_URL",
            "RUST_LOG",
            "telemetry",
            "/home/me",
            "10.0.",
        ] {
            assert!(!s.text.contains(secret), "{secret} in:\n{}", s.text);
        }
        let p = &s.config;
        assert_eq!(p.presets, ["debian", "npm"]);
        assert_eq!(p.ports, [5173]);
        assert_eq!(
            p.agents.get("claude").unwrap().model.as_deref(),
            Some("opus")
        );
        assert_eq!(p.image, None);
        // Only the rules written in the env; none a credential or preset compiles to.
        let hosts: Vec<&str> = p.allow.iter().map(|r| r.host.as_str()).collect();
        assert_eq!(hosts, ["api.stripe.com", "docs.example", "grpc.example"]);
        assert!(p.allow.iter().all(|r| r.id.is_none()));
        assert_eq!(p.allow[1].note.as_deref(), Some("approved request #3"));
        assert_eq!(p.allow[2].mode, Mode::Tunnel);
        assert_eq!(p.deny.len(), 1);
        assert_eq!(p.deps.hosts, ["dl.k8s.io"]);
        assert_eq!(p.deps.run.len(), 1);
        assert_eq!(p.repos.keys().collect::<Vec<_>>(), ["api"]);
        assert_eq!(p.repos["api"].branch.as_deref(), Some("dev"));
        assert_eq!(p.needs, crate::needs::Needs::default());
        let out = s.left_out.join("\n");
        for said in [
            "1 expiring rule ",
            "rule db.example: reaches private addresses",
            "rule *.workers.dev:",
            "rule 10.0.0.0/8:",
            "install host *:",
            "repo lib: your folder",
            "repo lan:",
            "image localhost/mine:dev",
            "toolchain defaults (node = \"lts\")",
            "credentials (github, azure_devops, anthropic, custom.stripe)",
            "sandbox secrets (DATABASE_URL)",
            "1 mute ",
            "open egress",
        ] {
            assert!(out.contains(said), "`{said}` not in:\n{out}");
        }
    }

    #[test]
    fn a_suggestion_keeps_the_accepted_luoto_toml_under_the_envs_own() {
        let accepted = parse(
            r#"presets = ["npm"]
image = "ghcr.io/acme/dev:1"
[[allow]]
host = "api.stripe.com"
note = "payments test API"
[agents.claude]
model = "sonnet"
effort = "high"
[deps]
run = ["make setup"]
[needs]
credentials = ["anthropic"]
[repos.api]
url = "acme/api"
[repos.web]
url = "acme/web"
"#,
        )
        .unwrap();
        let own: EnvConfig = toml::from_str(
            r#"presets = ["debian", "npm"]
[agents.claude]
model = "opus"
[[allow]]
id = "r1"
host = "api.stripe.com"
note = "payments test API"
[[allow]]
id = "r2"
host = "pypi.org"
[deps]
run = ["make setup"]
[workspace.repos.API]
dir = "/home/me/api"
[workspace.repos.WEB]
url = "acme/web"
branch = "next"
"#,
        )
        .unwrap();
        let s = suggest("web", &own, Some(&accepted)).unwrap();
        let p = &s.config;
        assert_eq!(p.presets, ["npm", "debian"]);
        assert_eq!(p.image.as_deref(), Some("ghcr.io/acme/dev:1"));
        let claude = p.agents.get("claude").unwrap();
        assert_eq!(claude.model.as_deref(), Some("opus"));
        assert_eq!(claude.effort.as_deref(), Some("high"));
        assert_eq!(p.allow.len(), 2);
        assert_eq!(p.deps.run, ["make setup"]);
        assert_eq!(p.needs.credentials, ["anthropic"]);
        assert_eq!(p.repos.keys().collect::<Vec<_>>(), ["WEB", "api"]);
        assert_eq!(p.repos["WEB"].branch.as_deref(), Some("next"));
        assert!(s.left_out.is_empty(), "{:?}", s.left_out);
        assert_eq!(
            diff(&accepted, p),
            [
                "+ presets  debian",
                "+ allow    pypi.org (read)",
                "+ agents   claude (model opus, effort high)",
                "+ repos    WEB cloned from acme/web (next)",
                "- agents   claude (model sonnet, effort high)",
                "- repos    web cloned from acme/web",
            ]
        );
        assert_eq!(
            suggest("web", &EnvConfig::default(), None).unwrap().config,
            ProjectConfig::default()
        );
    }
}

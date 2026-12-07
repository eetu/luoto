//! An env's credentials as people see them: each vault binding with what it is for, where its
//! secret is kept (the ref as the CLI shows refs, never the value), the hosts the gate adds it
//! on, whether the vault holds it, and the command that changes it. The UI's vault view and an
//! env's credentials section read these rows; `ui/api.rs` only passes them on.

use std::collections::BTreeSet;

use serde::Serialize;
use shared::creds::SSH_BINDING;
use shared::ctl::VaultStatus;

use crate::compile::{Compiled, Origin};
use crate::config::EnvConfig;

#[derive(Debug, Clone, Serialize)]
pub struct Credential {
    pub env: String,
    pub binding: String,
    /// What it is for, for people: `GitHub token for acme/api`, `anthropic oauth_token, for claude`.
    pub what: String,
    /// Where its secret is kept, as the CLI shows refs.
    pub kept: String,
    /// Where the gate adds it; an SSH key's, the hosts it logs in to.
    pub hosts: Vec<String>,
    pub state: CredState,
    /// The command that changes it; none for kinds only the env's own file sets.
    pub change: Option<String>,
    #[serde(skip)]
    secret_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredState {
    /// The vault holds its secret.
    Loaded,
    /// The vault runs unlocked but lacks it: `umpio vault unlock` reads it.
    Missing,
    /// The vault is locked (after a restart): `umpio vault unlock`.
    Locked,
    /// The env isn't registered with the vault yet: `umpio up`.
    NotUp,
}

/// The credentials of `env`, from its compiled config and what the vault holds (none: the
/// vault isn't running).
pub fn of(
    env: &str,
    cfg: &EnvConfig,
    compiled: &Compiled,
    vault: Option<&VaultStatus>,
) -> Vec<Credential> {
    let registered = vault.and_then(|v| v.envs.iter().find(|e| e.env == env));
    compiled
        .bindings
        .iter()
        .map(|(binding, spec)| {
            let secret_ref = spec.secret_ref().to_string();
            let state = match (vault, registered) {
                (Some(v), _) if v.locked => CredState::Locked,
                (Some(_), Some(e)) if e.missing.contains(&secret_ref) => CredState::Missing,
                (Some(_), Some(_)) => CredState::Loaded,
                _ => CredState::NotUp,
            };
            let mut hosts: Vec<String> = if binding == SSH_BINDING {
                cfg.credentials
                    .ssh
                    .as_ref()
                    .map(|s| s.hosts.clone())
                    .unwrap_or_default()
            } else {
                compiled
                    .policy
                    .injections
                    .iter()
                    .filter(|i| &i.binding == binding)
                    .map(|i| i.host.clone())
                    .collect()
            };
            hosts.sort();
            hosts.dedup();
            let (mut what, change) = match compiled.origins.get(binding) {
                Some(o) => describe(env, cfg, binding, o),
                None => (binding.clone(), None),
            };
            if let Some(lib) = compiled
                .origins
                .get(binding)
                .and_then(lent_key)
                .and_then(|k| cfg.lent.get(&k))
            {
                what = format!("{what}, from library {}", crate::text::display(lib));
            }
            Credential {
                env: env.to_string(),
                binding: binding.clone(),
                what,
                kept: crate::secrets::shown_ref(&secret_ref),
                hosts,
                state,
                change,
                secret_ref,
            }
        })
        .collect()
}

/// The refs the vault holds that none of `credentials` uses, as the CLI shows refs: left from
/// a credential since removed or changed.
pub fn unused(vault: &VaultStatus, credentials: &[Credential]) -> Vec<String> {
    let used: BTreeSet<&str> = credentials.iter().map(|c| c.secret_ref.as_str()).collect();
    vault
        .loaded_refs
        .iter()
        .filter(|r| !used.contains(r.as_str()))
        .map(|r| crate::secrets::shown_ref(r))
        .collect()
}

/// The vault as people see it. It holds no secrets after a restart or `umpio vault lock`, and
/// before any config needs one: it is locked only while one does, so an unlock has something
/// to load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    Unlocked,
    Locked,
    /// It holds no secrets, and none is needed.
    Unused,
}

/// What `v` is to people; `needed`, asked only of a vault that holds no secrets, is whether the
/// configs in question need one from it (`status`, `vault status` and `doctor` say it).
pub fn vault_state(v: &VaultStatus, needed: impl FnOnce() -> bool) -> VaultState {
    match v.locked {
        false => VaultState::Unlocked,
        true if needed() => VaultState::Locked,
        true => VaultState::Unused,
    }
}

/// Whether any env's config needs a secret from the vault; one whose config doesn't load
/// counts as needing one.
pub fn any_needed(ctx: &crate::env::Ctx) -> bool {
    crate::config::list_envs(&ctx.paths).map_or(true, |envs| {
        envs.iter()
            .any(|e| crate::env::plan(ctx, e).map_or(true, |p| !p.compiled.bindings.is_empty()))
    })
}

/// What a binding is for, and the command that changes it, from the config that made it.
fn describe(
    env: &str,
    cfg: &EnvConfig,
    binding: &str,
    origin: &Origin,
) -> (String, Option<String>) {
    let repo_auth = |repo: Option<&String>| {
        repo.map(|r| format!("umpio repo auth -e {env} {}", crate::text::display(r)))
    };
    let creds = &cfg.credentials;
    let unknown = || (binding.to_string(), None);
    match origin {
        Origin::GitHub(i) => {
            let Some(gh) = creds.github.0.get(*i) else {
                return unknown();
            };
            let repos: Vec<&String> = gh.repos.iter().chain(&gh.read_repos).collect();
            let feeds: Vec<&String> = gh.feeds.iter().collect();
            let kind = if gh.app_id.is_some() { "App" } else { "token" };
            let what = match (repos.is_empty(), feeds.is_empty()) {
                (true, false) => format!("the packages of {}", list(&feeds)),
                (false, false) => format!("{} and the packages of {}", list(&repos), list(&feeds)),
                _ => list(&repos),
            };
            let change = match repos.first() {
                Some(r) => repo_auth(Some(r)),
                None => Some(format!("umpio feed -e {env}")),
            };
            (format!("GitHub {kind} for {what}"), change)
        }
        Origin::Git(i) => {
            let Some(g) = creds.git.get(*i) else {
                return unknown();
            };
            let repos: Vec<&String> = g.repos.iter().chain(&g.read_repos).collect();
            let feeds: Vec<&String> = g.feeds.iter().collect();
            let what = match (repos.is_empty(), feeds.is_empty()) {
                (true, false) => format!("feed {}", list(&feeds)),
                (false, false) => format!("{} and feed {}", list(&repos), list(&feeds)),
                _ => list(&repos),
            };
            let change = match repos.first() {
                Some(r) => repo_auth(Some(r)),
                None => Some(format!("umpio feed -e {env}")),
            };
            (format!("git token for {} ({what})", g.host), change)
        }
        Origin::AzureDevops => {
            let Some(a) = &creds.azure_devops else {
                return unknown();
            };
            let repos: Vec<&String> = a.repos.iter().chain(&a.read_repos).collect();
            let feeds: Vec<&String> = a.feeds.iter().collect();
            let what = match (repos.is_empty(), feeds.is_empty()) {
                (false, true) => list(&repos),
                (true, false) => format!("feed {}", list(&feeds)),
                _ => format!("{} and feed {}", list(&repos), list(&feeds)),
            };
            let change = match repos.first() {
                Some(r) => repo_auth(Some(r)),
                None => Some(format!("umpio feed -e {env}")),
            };
            (format!("Azure DevOps token for {what}"), change)
        }
        Origin::Ssh => ("SSH key, signed with in the vault".into(), None),
        Origin::Azure(aud) => (format!("Azure identity ({aud})"), None),
        Origin::Custom(name) => (format!("custom credential {name}"), None),
        Origin::Server(name) => (
            format!("server {name}'s token"),
            cfg.servers
                .get(name)
                .map(|s| crate::servers::add_command(env, name, s, "<REF>")),
        ),
        Origin::Provider { provider, kind } => {
            // An agent's provider: `umpio agent auth` asks again.
            let agent = cfg.agents.names().find(|a| {
                shared::profiles::agent(a)
                    .is_some_and(|p| p.providers.iter().any(|x| x == provider))
            });
            match agent {
                Some(a) => (
                    format!("{provider} {kind}, for {a}"),
                    Some(format!("umpio agent auth -e {env} {a}")),
                ),
                None => (format!("{provider} {kind}"), None),
            }
        }
    }
}

/// The `library::key` of the credential a binding came from; none for a server's token.
fn lent_key(origin: &Origin) -> Option<String> {
    use crate::library::key;
    Some(match origin {
        Origin::GitHub(i) => key("github", i),
        Origin::Git(i) => key("git", i),
        Origin::AzureDevops => key("azure_devops", ""),
        Origin::Ssh => key("ssh", ""),
        Origin::Custom(name) => key("custom", name),
        Origin::Provider { provider, .. } => key("provider", provider),
        Origin::Azure(_) | Origin::Server(_) => return None,
    })
}

fn list(items: &[&String]) -> String {
    match items {
        [] => "no repos".into(),
        [one] => crate::text::display(one),
        [first, rest @ ..] => format!("{} and {} more", crate::text::display(first), rest.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::ctl::VaultEnvSummary;

    #[test]
    fn each_credential_says_what_it_is_for_where_it_goes_and_how_to_change_it() {
        let cfg: EnvConfig = toml::from_str(
            r#"
agents = ["claude"]
[credentials.anthropic]
oauth_token = "op://p/claude/token"
[[credentials.github]]
token = "keyring:umpio/gh"
repos = ["acme/api"]
[[credentials.github]]
token = "keyring:umpio/gh2"
read_repos = ["other/docs"]
[credentials.custom.billing]
host = "api.example.com"
secret = "op://Dev/billing/key"
"#,
        )
        .unwrap();
        let c = crate::compile::compile("web", &cfg, None, &[]).unwrap();
        assert!(
            c.bindings.keys().eq(c.origins.keys()),
            "every binding has its origin"
        );
        let vault = VaultStatus {
            version: "x".into(),
            started: chrono::Utc::now(),
            locked: false,
            loaded_refs: vec!["op://p/claude/token".into(), "op://Old/gone".into()],
            envs: vec![VaultEnvSummary {
                env: "web".into(),
                bindings: vec![],
                missing: vec!["keyring:umpio/gh".into()],
            }],
            swap_kib: 0,
            swap_max: None,
        };
        let rows = of("web", &cfg, &c, Some(&vault));
        let row = |b: &str| rows.iter().find(|r| r.binding == b).unwrap();

        let claude = row("anthropic.oauth_token");
        assert_eq!(claude.what, "anthropic oauth_token, for claude");
        assert_eq!(
            claude.change.as_deref(),
            Some("umpio agent auth -e web claude")
        );
        assert_eq!(claude.state, CredState::Loaded);
        assert!(claude.hosts.contains(&"api.anthropic.com".to_string()));

        let gh = row("github");
        assert_eq!(gh.what, "GitHub token for acme/api");
        assert_eq!(
            gh.change.as_deref(),
            Some("umpio repo auth -e web acme/api")
        );
        assert_eq!(gh.state, CredState::Missing);
        assert_eq!(row("github-2").what, "GitHub token for other/docs");

        let custom = row("custom.billing");
        assert_eq!(custom.what, "custom credential billing");
        assert_eq!(custom.change, None);
        assert_eq!(custom.hosts, ["api.example.com"]);

        // What the vault holds that no env uses: left from a credential since changed.
        assert_eq!(unused(&vault, &rows), ["op://Old/gone"]);
        // A locked vault, or an env the vault doesn't know yet.
        let locked = VaultStatus {
            locked: true,
            ..vault
        };
        let all = |v: Option<&VaultStatus>, s: CredState| {
            of("web", &cfg, &c, v).iter().all(|r| r.state == s)
        };
        assert!(all(Some(&locked), CredState::Locked));
        assert!(all(None, CredState::NotUp));
    }

    #[test]
    fn a_vault_is_locked_only_while_a_config_needs_a_secret_from_it() {
        let v = |locked| VaultStatus {
            version: "x".into(),
            started: chrono::Utc::now(),
            locked,
            loaded_refs: vec![],
            envs: vec![],
            swap_kib: 0,
            swap_max: None,
        };
        assert_eq!(vault_state(&v(true), || true), VaultState::Locked);
        // An env with no credentials, just up: nothing to unlock.
        assert_eq!(vault_state(&v(true), || false), VaultState::Unused);
        let asked = std::cell::Cell::new(false);
        let unlocked = vault_state(&v(false), || {
            asked.set(true);
            true
        });
        assert_eq!(unlocked, VaultState::Unlocked);
        assert!(!asked.get(), "an unlocked vault plans no env");
    }

    #[test]
    fn a_credential_a_library_lent_says_which() {
        let global = crate::config::parse_global(
            "[library.work.credentials.custom.billing]\nhost = \"api.example.com\"\n\
             secret = \"op://Work/billing/key\"\n",
        )
        .unwrap();
        let mut cfg: EnvConfig = toml::from_str("uses = [\"work\"]").unwrap();
        crate::library::lend(&global, "web", &mut cfg).unwrap();
        let c = crate::compile::compile("web", &cfg, None, &[]).unwrap();
        let rows = of("web", &cfg, &c, None);
        assert_eq!(rows[0].what, "custom credential billing, from library work");
    }
}

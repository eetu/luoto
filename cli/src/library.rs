//! `[library.<name>]` in config.toml: credentials kept once, lent to each env whose own file
//! names them (`uses = ["work"]`), so none reaches an env that doesn't. An env's own credential
//! of a kind wins over a library's, per provider, custom name, git host and GitHub owner; of two
//! libraries, the one `uses` names first.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::config::{Credentials, EnvConfig, GithubCred, GlobalConfig};

/// Lend `cfg` (env `env`'s) the credentials of the libraries it `uses`, under its own, noting
/// each in `cfg.lent`.
pub fn lend(global: &GlobalConfig, env: &str, cfg: &mut EnvConfig) -> Result<()> {
    for name in &cfg.uses {
        let Some(lib) = global.library.get(name) else {
            bail!(
                "env `{env}` uses `{name}`, which config.toml's [library] doesn't have (`umpio \
                 edit -e {env}` takes it out of `uses`)"
            );
        };
        lend_from(name, &lib.credentials, &mut cfg.credentials, &mut cfg.lent);
    }
    Ok(())
}

/// The key `cfg.lent` notes a credential by: its kind, and which of its kind.
pub fn key(kind: &str, which: impl std::fmt::Display) -> String {
    format!("{kind}.{which}")
}

fn lend_from(
    name: &str,
    lib: &Credentials,
    own: &mut Credentials,
    lent: &mut BTreeMap<String, String>,
) {
    let mut note = |k: String| {
        lent.insert(k, name.to_string());
    };
    for (provider, entries) in &lib.providers {
        if !own.providers.contains_key(provider) {
            own.providers.insert(provider.clone(), entries.clone());
            note(key("provider", provider));
        }
    }
    for (custom, c) in &lib.custom {
        if !own.custom.contains_key(custom) {
            own.custom.insert(custom.clone(), c.clone());
            note(key("custom", custom));
        }
    }
    if own.azure_devops.is_none() && lib.azure_devops.is_some() {
        own.azure_devops = lib.azure_devops.clone();
        note(key("azure_devops", ""));
    }
    // No `azure`: an Azure identity is only ever the env's own (`config::parse_global`).
    if own.ssh.is_none() && lib.ssh.is_some() {
        own.ssh = lib.ssh.clone();
        note(key("ssh", ""));
    }
    for g in &lib.git {
        if !own.git.iter().any(|o| o.host.eq_ignore_ascii_case(&g.host)) {
            note(key("git", own.git.len()));
            own.git.push(g.clone());
        }
    }
    for g in &lib.github.0 {
        let taken: BTreeSet<String> = own.github.0.iter().flat_map(owners).collect();
        if owners(g).is_disjoint(&taken) {
            note(key("github", own.github.0.len()));
            own.github.0.push(g.clone());
        }
    }
}

/// The GitHub owners a credential reaches, in lower case (GitHub reads them in any case).
fn owners(g: &GithubCred) -> BTreeSet<String> {
    g.repos
        .iter()
        .chain(&g.read_repos)
        .filter_map(|r| r.split_once('/').map(|(o, _)| o))
        .chain(g.feeds.iter().map(String::as_str))
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(text: &str) -> GlobalConfig {
        crate::config::parse_global(text).unwrap()
    }

    fn env(text: &str) -> EnvConfig {
        toml::from_str(text).unwrap()
    }

    const LIBRARY: &str = r#"
[library.work.credentials.anthropic]
api_key = "op://Work/anthropic/key"

[library.work.credentials.custom.billing]
host = "api.billing.example"
secret = "op://Work/billing/key"

[[library.work.credentials.github]]
token = "op://Work/gh/token"
repos = ["acme/*"]

[[library.work.credentials.github]]
token = "op://Work/gh-other/token"
repos = ["other/*"]

[[library.work.credentials.git]]
host = "git.example.com"
token = "op://Work/git/token"
repos = ["team/app"]

[library.home.credentials.anthropic]
oauth_token = "keyring:umpio/claude"
"#;

    #[test]
    fn an_env_gets_what_it_uses_under_its_own() {
        let g = global(LIBRARY);
        let mut cfg = env(r#"
uses = ["work", "home"]
[[credentials.github]]
token = "keyring:umpio/gh"
repos = ["ACME/api"]
[credentials.custom.billing]
host = "api.billing.example"
secret = "keyring:umpio/billing"
"#);
        lend(&g, "web", &mut cfg).unwrap();
        let c = &cfg.credentials;
        // `work`, named first, lends anthropic; `home`'s is left out.
        assert!(c.providers["anthropic"].contains_key("api_key"));
        assert!(!c.providers["anthropic"].contains_key("oauth_token"));
        // The env's own custom credential and GitHub owner win.
        assert_eq!(c.custom["billing"].secret, "keyring:umpio/billing");
        let tokens: Vec<_> = c.github.0.iter().map(|g| g.token.as_deref()).collect();
        assert_eq!(
            tokens,
            [Some("keyring:umpio/gh"), Some("op://Work/gh-other/token")]
        );
        assert_eq!(c.git.len(), 1);
        let lent: Vec<(&str, &str)> = cfg
            .lent
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            lent,
            [
                ("git.0", "work"),
                ("github.1", "work"),
                ("provider.anthropic", "work"),
            ]
        );
        // What the env lends compiles as its own would.
        crate::compile::compile("web", &cfg, None, &[]).unwrap();
    }

    #[test]
    fn an_env_gets_nothing_it_doesnt_name_and_a_name_the_library_lacks_says_so() {
        let g = global(LIBRARY);
        let mut none = env("");
        lend(&g, "web", &mut none).unwrap();
        assert_eq!(none.credentials, Credentials::default());
        let mut typo = env("uses = [\"wrok\"]");
        let e = lend(&g, "web", &mut typo).unwrap_err();
        assert!(format!("{e:#}").contains("umpio edit -e web"), "{e:#}");
        // An Azure identity is only ever an env's own.
        let azure = "[library.work.credentials.azure]\nsubscriptions = [\"x\"]\n";
        let e = crate::config::parse_global(azure).unwrap_err();
        assert!(format!("{e:#}").contains("one env's own"), "{e:#}");
    }
}

//! `[[credentials.git]]`: git over HTTPS on any other host.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use luoto_shared::creds::{BindingSpec, Injection, Placement};
use luoto_shared::forges;
use luoto_shared::policy::{Access, GitGuard, Rule};

use super::cas::git_ca;
use super::feeds::compile_forge_feeds;
use super::github::smart_http_paths;
use super::{Builder, Origin, methods};
use crate::config::GitCred;

/// `[[credentials.git]]`, git over HTTPS on any other host: its token as basic auth on the
/// listed repos' smart-HTTP paths, those paths allowed (fetches; pushes for `repos`, under
/// the push guard), private addresses for a host on a private network. The guards, and the
/// hosts' CA certificates for the gate's upstream TLS.
pub(super) fn compile_git(
    b: &mut Builder,
    creds: &[GitCred],
) -> Result<(Vec<GitGuard>, BTreeMap<String, String>)> {
    let mut guards = Vec::new();
    let mut cas = BTreeMap::new();
    let mut hosts = BTreeSet::new();
    for (i, c) in creds.iter().enumerate() {
        let (host, port) =
            match c.host.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_ascii_lowercase(),
                    Some(p.parse::<u16>().with_context(|| {
                        format!("credentials.git: `{}` has no valid port", c.host)
                    })?),
                ),
                None => (c.host.to_ascii_lowercase(), None),
            };
        let plain = !host.is_empty()
            && !host.starts_with(['-', '.'])
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b));
        if !plain {
            bail!("credentials.git: `{}` is not a host name", c.host);
        }
        if host == forges::GITHUB || host == forges::AZURE_DEVOPS {
            bail!(
                "credentials.git: {host} has a credential of its own, [credentials.{}]",
                if host == forges::GITHUB {
                    "github"
                } else {
                    "azure_devops"
                }
            );
        }
        if !hosts.insert(host.clone()) {
            bail!("credentials.git: {host} is listed twice; one credential per host");
        }
        if c.repos.is_empty() && c.read_repos.is_empty() && c.feeds.is_empty() {
            bail!(
                "credentials.git ({host}): list the repos the env may push to (`repos`) or only \
                 fetch (`read_repos`), or the feeds it installs from (`feeds`)"
            );
        }
        if !c.repos.is_empty() && c.token.is_none() {
            bail!("credentials.git ({host}): pushing to `repos` takes a `token`");
        }
        if !c.feeds.is_empty() && c.token.is_none() {
            bail!("credentials.git ({host}): installing from `feeds` takes a `token`");
        }
        if !c.storage_hosts.is_empty() && c.feeds.is_empty() {
            bail!("credentials.git ({host}): `storage_hosts` are where `feeds` download from");
        }
        let parse = |list: &[String]| -> Result<Vec<String>> {
            list.iter()
                .map(|r| {
                    let r = r.trim_matches('/');
                    let r = r.strip_suffix(".git").unwrap_or(r);
                    let ok = !r.is_empty()
                        && r.split('/').all(|s| {
                            !s.is_empty()
                                && s != "."
                                && s != ".."
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"._~%+-".contains(&b))
                        });
                    if !ok {
                        bail!("credentials.git ({host}): `{r}` is not a repository path");
                    }
                    Ok(r.to_string())
                })
                .collect()
        };
        let (repos, read_repos) = (parse(&c.repos)?, parse(&c.read_repos)?);
        let git_paths = |r: &str, write: bool| {
            let mut out = Vec::new();
            for base in [format!("/{r}"), format!("/{r}.git")] {
                out.extend(smart_http_paths(&base, write));
            }
            // GitLab serves LFS objects here.
            out.push(format!("/{r}.git/gitlab-lfs/objects/*"));
            out
        };
        let paths: Vec<String> = repos
            .iter()
            .flat_map(|r| git_paths(r, true))
            .chain(read_repos.iter().flat_map(|r| git_paths(r, false)))
            .collect();
        let id = format!("git-{}", i + 1);
        if let Some(token) = &c.token {
            b.bind(
                id.clone(),
                BindingSpec::Static {
                    secret_ref: token.clone(),
                },
                Origin::Git(i),
            );
            // Forges read repository paths in any case.
            if !paths.is_empty() {
                b.injections.push(Injection {
                    binding: id.clone(),
                    host: host.clone(),
                    port: Some(port.unwrap_or(443)),
                    paths: paths.clone(),
                    methods: methods(&["GET", "POST"]),
                    place: Placement::Basic {
                        username: c.username.clone(),
                    },
                    ignore_case: true,
                });
            }
        }
        if !paths.is_empty() {
            b.rule(
                id.clone(),
                "git",
                Rule {
                    host: host.clone(),
                    port,
                    access: Access::Methods(vec!["GET".into(), "POST".into()]),
                    paths,
                    ignore_case: true,
                    allow_private: c.private,
                    ..Default::default()
                },
            );
        }
        compile_forge_feeds(b, c, &id, &host, port)?;
        if !repos.is_empty() {
            guards.push(GitGuard {
                host: host.clone(),
                repos: repos.iter().map(|r| r.to_ascii_lowercase()).collect(),
                protected_branches: c.protected_branches.clone(),
                allow_tags: c.allow_tags,
            });
        }
        if let Some(ca) = &c.ca {
            let certs = git_ca(&host, ca)?;
            // The instance's own storage is its CA's too.
            for s in &c.storage_hosts {
                cas.insert(s.to_ascii_lowercase(), certs.clone());
            }
            cas.insert(host.clone(), certs);
        }
        b.dev_env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    }
    Ok((guards, cas))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, cfg};
    use chrono::Utc;
    use luoto_shared::policy::{Decision, RequestInfo};

    #[test]
    fn any_git_host_gets_its_token_on_its_repos_only() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(
            &ca,
            "-----BEGIN PRIVATE KEY-----\nKKKK\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let text = format!(
            r#"
[[credentials.git]]
host = "forge.internal:3000"
token = "op://v/forge/token"
username = "dev"
repos = ["Infra/Platform/api"]
read_repos = ["infra/lib"]
private = true
ca = '{}'
"#,
            ca.display()
        );
        let c = compile("t", &cfg(&text), GATE, &[]).unwrap();
        let remote_ca = text.replace(&ca.display().to_string(), r"\\server\share\ca.pem");
        let Err(e) = compile("t", &cfg(&remote_ca), GATE, &[]) else {
            panic!("a CA on another machine is read");
        };
        assert!(e.to_string().contains("another machine"), "{e}");
        let p = &c.policy;
        let allowed = |method, path| {
            matches!(
                p.decide(
                    &RequestInfo {
                        host: "forge.internal",
                        port: 3000,
                        method,
                        path,
                        websocket: false,
                        content_length: Some(10),
                    },
                    Utc::now(),
                ),
                Decision::Allow { .. }
            )
        };
        assert!(allowed("POST", "/infra/platform/api.git/git-receive-pack"));
        assert!(allowed("GET", "/infra/lib.git/info/refs"));
        assert!(!allowed("POST", "/infra/lib.git/git-receive-pack"));
        assert!(!allowed("GET", "/other/repo.git/info/refs"));
        let inj = p.injections_for(
            "GET",
            "forge.internal",
            3000,
            "/Infra/Platform/api/info/refs",
        );
        assert!(matches!(&inj[0].place, Placement::Basic { username } if username == "dev"));
        assert!(
            p.injections_for("GET", "forge.internal", 3000, "/other/repo/info/refs")
                .is_empty()
        );
        // Only on its port: another service of the host gets no token.
        let api = "/Infra/Platform/api/info/refs";
        assert!(
            p.injections_for("GET", "forge.internal", 443, api)
                .is_empty()
        );
        assert_eq!(p.git[0].repos, ["infra/platform/api"]);
        assert!(p.upstream_cas["forge.internal"].contains("BEGIN CERTIFICATE"));
        assert!(!p.upstream_cas["forge.internal"].contains("KEY"));
        assert!(c.git_config.contains("insteadOf = \"git@forge.internal:\""));
        assert!(c.git_config.contains("https://forge.internal:3000/"));
        assert!(
            p.rules
                .iter()
                .any(|r| r.rule.allow_private && r.rule.port == Some(3000))
        );
        for bad in [
            "[[credentials.git]]\nhost = \"github.com\"\ntoken = \"env:T\"\nrepos = [\"a/b\"]",
            "[[credentials.git]]\nhost = \"x.example\"\nrepos = [\"a/b\"]",
            "[[credentials.git]]\nhost = \"x.example\"\ntoken = \"env:T\"\nrepos = [\"a/../b\"]",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
        // Public repos: fetched, no credential.
        let public = cfg("[[credentials.git]]\nhost = \"codeberg.org\"\nread_repos = [\"o/r\"]");
        let c = compile("t", &public, GATE, &[]).unwrap();
        assert!(c.policy.injections.is_empty() && c.policy.git.is_empty());
    }
}

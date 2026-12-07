//! Package feeds on a credential: forges', GitHub's and Azure DevOps'.

use anyhow::{Context, Result, bail};
use shared::creds::{Injection, Placement};
use shared::identity::NAME;
use shared::policy::{Access, AccessLevel, Redirect, Rule};

use super::{Builder, NETRC_PATH, methods};
use crate::config::{GitCred, extend_unique};
use crate::{azure, packages};

/// What clients of an Azure DevOps feed send as their login; the gate puts the PAT instead.
const FEED_PLACEHOLDER: &str = concat!(shared::product!(), "-placeholder");

/// A `storage_hosts` entry as the gate takes it: one exact host name, lowercased.
pub(crate) fn storage_host(host: &str, r: &str) -> Result<String> {
    let ok = !r.contains(['*', '/', ':'])
        && shared::host::normalize_host(r).is_ok_and(|h| h == r.to_ascii_lowercase());
    if !ok {
        bail!(
            "credentials.git ({host}): storage_hosts are exact host names (`minio.acme.internal`), \
             not `{}`",
            crate::text::display(r)
        );
    }
    Ok(r.to_ascii_lowercase())
}

/// A `[[credentials.git]]`'s feeds (Gitea, Forgejo, GitLab), with its binding `id`: the token
/// on the paths the feeds' packages and downloads are under, for reads (private addresses for
/// a host on a private network), and their downloads' redirects to the exact hosts of
/// `storage_hosts`, the instance's own storage.
pub(super) fn compile_forge_feeds(
    b: &mut Builder,
    c: &GitCred,
    id: &str,
    host: &str,
    port: Option<u16>,
) -> Result<()> {
    if c.feeds.is_empty() {
        return Ok(());
    }
    let mut paths: Vec<String> = Vec::new();
    for f in &c.feeds {
        let scope =
            packages::forge_entry(f).with_context(|| format!("credentials.git ({host})"))?;
        extend_unique(&mut paths, scope.paths());
    }
    let mut to: Vec<String> = Vec::new();
    for r in &c.storage_hosts {
        to.push(storage_host(host, r)?);
    }
    // Bearer is what every package endpoint of both takes: GitLab's npm refuses basic auth,
    // Gitea's every endpoint takes either.
    b.injections.push(Injection {
        binding: id.to_string(),
        host: host.to_string(),
        port: Some(port.unwrap_or(443)),
        paths: paths.clone(),
        methods: methods(&["GET", "HEAD"]),
        place: Placement::Header {
            name: "authorization".into(),
            format: "Bearer {secret}".into(),
        },
        ignore_case: true,
    });
    b.rule(
        format!("{id}-feeds"),
        "git",
        Rule {
            host: host.to_string(),
            port,
            access: Access::Level(AccessLevel::Read),
            paths: paths.clone(),
            ignore_case: true,
            allow_private: c.private,
            ..Default::default()
        },
    );
    if !to.is_empty() {
        b.redirects.push(Redirect {
            host: host.to_string(),
            paths,
            ignore_case: true,
            to,
            allow_private: c.private,
        });
    }
    feed_placeholders(b, host);
    Ok(())
}

/// Placeholders for clients of a feed on `host` that send nothing without a login of their
/// own, which the gate replaces: uv with `authenticate = "always"` (a netrc login), cargo for
/// a registry that requires auth (a token from a provider, given whatever registry asks).
/// Cargo's later providers win, so `cargo:token` (a real token in a variable or
/// `credentials.toml`) comes after the placeholder, which answers only when it has none.
fn feed_placeholders(b: &mut Builder, host: &str) {
    let name = host.split(':').next().unwrap_or(host);
    let line = format!("machine {name} login {NAME} password {FEED_PLACEHOLDER}\n");
    if !b.netrc.contains(&line) {
        b.netrc.push_str(&line);
    }
    b.dev_env.insert("NETRC".into(), NETRC_PATH.into());
    b.dev_env.insert(
        format!("CARGO_CREDENTIAL_ALIAS_{}", NAME.to_uppercase()),
        format!("cargo:token-from-stdout echo {FEED_PLACEHOLDER}"),
    );
    b.dev_env.insert(
        "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS".into(),
        format!("{NAME} cargo:token"),
    );
}

/// GitHub Packages of `owners`, with binding `name` (a token: an App reads no packages):
/// the token on the owners' paths of every registry, for reads, and each registry's
/// downloads' redirect to its storage host.
pub(super) fn compile_github_feeds(b: &mut Builder, name: &str, owners: &[String]) {
    for (host, storage) in packages::GITHUB_REGISTRIES {
        let paths: Vec<String> = owners
            .iter()
            .flat_map(|o| {
                if host == "npm.pkg.github.com" {
                    vec![
                        format!("/@{o}%2f*"),
                        format!("/@{o}/**"),
                        format!("/download/@{o}/**"),
                    ]
                } else {
                    vec![format!("/{o}/**")]
                }
            })
            .collect();
        b.injections.push(Injection {
            binding: name.to_string(),
            host: host.to_string(),
            port: Some(443),
            paths: paths.clone(),
            methods: methods(&["GET", "HEAD"]),
            place: Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: true,
        });
        b.rule(
            "github-feeds".into(),
            "github",
            Rule {
                host: host.to_string(),
                access: Access::Level(AccessLevel::Read),
                paths: paths.clone(),
                ignore_case: true,
                ..Default::default()
            },
        );
        b.redirects.push(Redirect {
            host: host.to_string(),
            paths,
            ignore_case: true,
            to: vec![storage.to_string()],
            ..Default::default()
        });
        feed_placeholders(b, host);
    }
}

/// The organizations' feeds: the PAT as basic auth on their packaging paths, for reads, on
/// both hosts; and their downloads' redirects to storage. By organization, as feeds' own
/// links name the project and feed by ID.
pub(super) fn compile_azure_feeds(b: &mut Builder, feeds: &[azure::Feed]) {
    let mut orgs: Vec<String> = feeds.iter().map(|f| f.org.to_ascii_lowercase()).collect();
    orgs.sort();
    orgs.dedup();
    let mut sites: Vec<(String, Vec<String>)> = Vec::new();
    let new_paths: Vec<String> = orgs
        .iter()
        .flat_map(|o| {
            [
                format!("/{o}/_packaging/**"),
                format!("/{o}/*/_packaging/**"),
            ]
        })
        .collect();
    if !new_paths.is_empty() {
        sites.push((azure::PKGS_HOST.to_string(), new_paths));
    }
    for o in &orgs {
        let legacy = vec!["/_packaging/**".to_string(), "/*/_packaging/**".to_string()];
        sites.push((azure::legacy_pkgs_host(o), legacy));
    }
    for (host, _) in &sites {
        feed_placeholders(b, host);
    }
    for (host, paths) in sites {
        b.injections.push(Injection {
            binding: "azure_devops".into(),
            host: host.clone(),
            port: Some(443),
            paths: paths.clone(),
            methods: methods(&["GET", "HEAD"]),
            place: Placement::Basic {
                username: String::new(),
            },
            ignore_case: true,
        });
        b.rule(
            "azure-feeds".into(),
            "azure_devops",
            Rule {
                host: host.clone(),
                access: Access::Level(AccessLevel::Read),
                paths: paths.clone(),
                ignore_case: true,
                ..Default::default()
            },
        );
        b.redirects.push(Redirect {
            host,
            paths,
            ignore_case: true,
            to: azure::FEED_STORAGE.map(String::from).into(),
            ..Default::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, alias, cfg, decide};
    use chrono::Utc;
    use shared::policy::{Decision, RequestInfo};

    #[test]
    fn azure_devops_feeds_get_the_token_on_their_organizations_packaging_for_installs() {
        let text = r#"
[credentials.azure_devops]
token = "op://v/ado/pat"
feeds = ["https://pkgs.dev.azure.com/acme/Web/_packaging/packages/pypi/simple/", "contoso/tools"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        assert!(p.azure_devops.is_none(), "no repos, no push guard");
        let allowed = |host: &str, method: &str, path: &str| {
            matches!(decide(p, host, method, path), Decision::Allow { .. })
        };
        let pkgs = "pkgs.dev.azure.com";
        // Index links name the project and feed by ID.
        let by_id = "/acme/e4feb996-a367/_packaging/a8c2c84c-764c/pypi/download/six/1.17/six.whl";
        for path in [
            "/acme/Web/_packaging/packages/pypi/simple/six/",
            "/ACME/web/_packaging/Packages/npm/registry/left-pad",
            by_id,
            "/acme/_packaging/org-feed/nuget/v3/index.json",
            "/contoso/_packaging/tools/maven/v1/junit/junit/4.13.2/junit-4.13.2.jar",
        ] {
            assert!(allowed(pkgs, "GET", path), "{path}");
            assert!(
                !p.injections_for("GET", pkgs, 443, path).is_empty(),
                "{path}"
            );
            assert_eq!(p.redirect_targets("GET", pkgs, path), azure::FEED_STORAGE);
        }
        assert!(allowed(
            "acme.pkgs.visualstudio.com",
            "GET",
            "/Web/_packaging/packages/pypi/simple/"
        ));
        for (host, method, path) in [
            (pkgs, "PUT", "/acme/Web/_packaging/packages/npm/registry/x"),
            (pkgs, "POST", "/acme/Web/_packaging/packages/pypi/upload/"),
            (pkgs, "GET", "/other/Web/_packaging/packages/pypi/simple/"),
            (pkgs, "GET", "/acme/Web/_apis/git/repositories"),
            ("dev.azure.com", "GET", "/acme/Web/_git/site/info/refs"),
            (
                "other.pkgs.visualstudio.com",
                "GET",
                "/_packaging/x/pypi/simple/",
            ),
        ] {
            assert!(!allowed(host, method, path), "{method} {host}{path}");
        }
        assert!(p.injections_for("PUT", pkgs, 443, by_id).is_empty());
        assert!(p.redirect_targets("POST", pkgs, by_id).is_empty());
        assert!(
            p.redirect_targets("GET", "dev.azure.com", "/acme/Web/_git/site")
                .is_empty()
        );
        assert!(c.vault_refs().contains("op://v/ado/pat"));
        // Placeholder logins for clients that send none without one; never the token.
        assert_eq!(
            c.netrc.lines().collect::<Vec<_>>(),
            [
                "machine pkgs.dev.azure.com login umpio password umpio-placeholder",
                "machine acme.pkgs.visualstudio.com login umpio password umpio-placeholder",
                "machine contoso.pkgs.visualstudio.com login umpio password umpio-placeholder",
            ]
        );
        assert_eq!(c.dev_env["NETRC"], NETRC_PATH);
        assert_eq!(
            c.dev_env["CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS"],
            "umpio cargo:token"
        );
        let none = compile("t", &cfg(""), GATE, &alias()).unwrap();
        assert!(none.netrc.is_empty() && !none.dev_env.contains_key("NETRC"));
    }

    #[test]
    fn github_feeds_get_a_token_on_their_owners_packages_and_nothing_of_github() {
        let text = r#"
[[credentials.github]]
token = "env:GH_PKG"
feeds = ["acme", "@Tools"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        assert!(p.github.is_none(), "no repos, no push guard");
        let allowed = |host: &str, method: &str, path: &str| {
            matches!(decide(p, host, method, path), Decision::Allow { .. })
        };
        for (host, path, storage) in [
            (
                "npm.pkg.github.com",
                "/@acme%2fui",
                "pkg-npm.githubusercontent.com",
            ),
            (
                "npm.pkg.github.com",
                "/download/@tools/cli/1.0.0/abc",
                "pkg-npm.githubusercontent.com",
            ),
            (
                "maven.pkg.github.com",
                "/Acme/web/com/acme/ui/1.0/ui-1.0.jar",
                "github-registry-files.githubusercontent.com",
            ),
            (
                "nuget.pkg.github.com",
                "/acme/download/acme.ui/1.0.0/acme.ui.1.0.0.nupkg",
                "nugetregistryv2prod.blob.core.windows.net",
            ),
            (
                "rubygems.pkg.github.com",
                "/tools/gems/x-1.0.gem",
                "rubygemsregistryv2prod.blob.core.windows.net",
            ),
        ] {
            assert!(allowed(host, "GET", path), "{host}{path}");
            let inj = p.injections_for("GET", host, 443, path);
            assert_eq!(inj.len(), 1, "{host}{path}");
            assert_eq!(inj[0].binding, "github");
            assert_eq!(p.redirect_targets("GET", host, path), [storage]);
        }
        for (host, method, path) in [
            ("npm.pkg.github.com", "GET", "/@other%2fui"),
            ("npm.pkg.github.com", "PUT", "/@acme%2fui"),
            ("maven.pkg.github.com", "GET", "/other/web/x.jar"),
            ("api.github.com", "GET", "/repos/acme/web"),
            ("github.com", "GET", "/acme/web.git/info/refs"),
        ] {
            assert!(!allowed(host, method, path), "{method} {host}{path}");
        }
        assert!(!c.dev_env.contains_key("GH_TOKEN"), "no GitHub CLI login");
        let app = "[[credentials.github]]\napp_id = \"1\"\ninstallation_id = 2\n\
                   private_key = \"env:K\"\nfeeds = [\"acme\"]\n";
        let Err(e) = compile("t", &cfg(app), GATE, &alias()) else {
            panic!("an App with feeds compiled");
        };
        assert!(e.to_string().contains("token"), "{e}");
    }

    #[test]
    fn a_gitlab_project_feed_reaches_its_packages_never_the_rest_of_its_api() {
        let text = "[[credentials.git]]\nhost = \"git.acme.internal\"\ntoken = \"env:F\"\n\
                    feeds = [\"/api/v4/projects/12\"]\n";
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        let host = "git.acme.internal";
        for path in [
            "/api/v4/projects/12/packages/npm/@acme%2fhello",
            "/api/v4/projects/12/packages/pypi/files/abc/hello.whl",
        ] {
            assert!(
                !p.injections_for("GET", host, 443, path).is_empty(),
                "{path}"
            );
        }
        for path in [
            "/api/v4/projects/12/repository/files/a",
            "/api/v4/projects/12/repository/archive",
            "/api/v4/projects/12/variables",
            "/api/v4/projects/12/jobs/1/trace",
            "/api/v4/projects/12/secure_files/1/download",
            "/api/v4/projects/13/packages/npm/x",
        ] {
            assert!(
                p.injections_for("GET", host, 443, path).is_empty(),
                "{path}"
            );
        }
    }

    #[test]
    fn a_forge_feed_gets_the_token_on_its_packages_on_a_private_network() {
        let text = r#"
[[credentials.git]]
host = "git.acme.internal:3443"
token = "env:FORGE"
private = true
feeds = ["/api/packages/acme", "/api/v4/groups/7"]
storage_hosts = ["minio.acme.internal"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        let host = "git.acme.internal";
        let allowed = |method: &str, path: &str| {
            matches!(
                p.decide(
                    &RequestInfo {
                        host,
                        port: 3443,
                        method,
                        path,
                        websocket: false,
                        content_length: None,
                    },
                    Utc::now()
                ),
                Decision::Allow {
                    allow_private: true,
                    ..
                }
            )
        };
        for path in [
            "/api/packages/acme/pypi/simple/hello/",
            "/api/packages/Acme/npm/%40acme%2Fhello/-/1.0.0/hello-1.0.0.tgz",
            "/api/v4/groups/7/-/packages/npm/@acme%2fhello",
            "/api/v4/projects/12/packages/pypi/files/abc/hello.whl",
        ] {
            assert!(allowed("GET", path), "{path}");
            assert!(
                !p.injections_for("GET", host, 3443, path).is_empty(),
                "{path}"
            );
            assert!(p.injections_for("GET", host, 443, path).is_empty());
            assert_eq!(
                p.redirect_targets("GET", host, path),
                ["minio.acme.internal"]
            );
            assert!(p.redirect_private(host, path, "minio.acme.internal"));
        }
        for (method, path) in [
            ("GET", "/api/packages/other/pypi/simple/"),
            ("PUT", "/api/packages/acme/npm/x"),
            ("GET", "/acme/web.git/info/refs"),
            ("GET", "/api/v4/projects/12/repository/files"),
        ] {
            assert!(!allowed(method, path), "{method} {path}");
        }
        assert!(
            !c.git_config.contains("git.acme.internal"),
            "no repos, its SSH remotes stay as they are"
        );
        for bad in [
            "storage_hosts = [\"*.acme.internal\"]\nfeeds = [\"/api/packages/acme\"]",
            "feeds = [\"/api/v4/projects/acme%2Fweb\"]",
            "storage_hosts = [\"minio.acme.internal\"]\nread_repos = [\"acme/web\"]",
        ] {
            let text = format!(
                "[[credentials.git]]\nhost = \"git.acme.internal\"\ntoken = \"env:F\"\n{bad}\n"
            );
            assert!(compile("t", &cfg(&text), GATE, &alias()).is_err(), "{bad}");
        }
    }
}

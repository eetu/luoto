//! `[credentials.azure_devops]`: its repos' git and REST.

use anyhow::{Result, bail};
use luoto_shared::creds::{BindingSpec, Injection, Placement};
use luoto_shared::policy::{Access, AzureGuard, BodyDeny, DenyRule, Rule};

use super::feeds::compile_azure_feeds;
use super::{Builder, Origin, methods};
use crate::azure;
use crate::config::AzureDevopsCred;

/// Azure DevOps: its repos ([`compile_azure_git`]) and its feeds ([`compile_azure_feeds`]),
/// with one PAT. The push guard when it has repos, and the repos for the remote rewrites
/// ([`azure::rewrites`]).
pub(super) fn compile_azure(
    b: &mut Builder,
    c: &AzureDevopsCred,
) -> Result<(Option<AzureGuard>, Vec<azure::Repo>)> {
    if c.repos.is_empty() && c.read_repos.is_empty() && c.feeds.is_empty() {
        bail!(
            "credentials.azure_devops: list the repos the env may use (`repos = [\"org/project/repo\"]`, or `read_repos` for fetch only) or the feeds it installs from (`feeds = [\"org/project/feed\"]`)"
        );
    }
    let parse = |list: &[String]| -> Result<Vec<azure::Repo>> {
        list.iter().map(|r| azure::parse_repo(r)).collect()
    };
    let (writable, readable) = (parse(&c.repos)?, parse(&c.read_repos)?);
    let feeds = c
        .feeds
        .iter()
        .map(|f| azure::parse_feed(f))
        .collect::<Result<Vec<_>>>()?;
    b.bind(
        "azure_devops",
        BindingSpec::Static {
            secret_ref: c.token.clone(),
        },
        Origin::AzureDevops,
    );
    compile_azure_feeds(b, &feeds);
    if writable.is_empty() && readable.is_empty() {
        return Ok((None, Vec::new()));
    }
    let guard = compile_azure_git(b, c, &writable, &readable);
    Ok((Some(guard), writable.into_iter().chain(readable).collect()))
}

/// The repos: the PAT added as basic auth on their git paths, those paths allowed
/// (case-insensitively, as Azure DevOps reads them), pull requests over REST and the push
/// guard.
fn compile_azure_git(
    b: &mut Builder,
    c: &AzureDevopsCred,
    writable: &[azure::Repo],
    readable: &[azure::Repo],
) -> AzureGuard {
    let paths: Vec<String> = writable
        .iter()
        .flat_map(|r| r.git_paths(true))
        .chain(readable.iter().flat_map(|r| r.git_paths(false)))
        .collect();
    b.injections.push(Injection {
        binding: "azure_devops".into(),
        host: azure::HOST.into(),
        port: Some(443),
        paths: paths.clone(),
        methods: methods(&["GET", "POST"]),
        place: Placement::Basic {
            username: String::new(),
        },
        ignore_case: true,
    });
    b.rule(
        "azure-git".into(),
        "azure_devops",
        Rule {
            host: azure::HOST.into(),
            access: Access::Methods(vec!["GET".into(), "POST".into()]),
            paths,
            ignore_case: true,
            ..Default::default()
        },
    );
    // Pull requests over REST, for the repos the env may write: read, open, comment, and
    // change a title, description, draft state or target. The bodies are an allowlist, so
    // completing one (a merge), auto-complete and votes stay with people, as a merge does on
    // GitHub; branch content goes only through the push guard.
    let mut reads = Vec::new();
    let mut posts = Vec::new();
    let mut patches = Vec::new();
    for r in writable {
        let base = r.api_base();
        reads.extend([
            base.clone(),
            format!("{base}/pullrequests"),
            format!("{base}/pullrequests/**"),
        ]);
        posts.extend([
            format!("{base}/pullrequests"),
            format!("{base}/pullrequests/*/threads"),
            format!("{base}/pullrequests/*/threads/*/comments"),
        ]);
        patches.push(format!("{base}/pullrequests/*"));
    }
    if !writable.is_empty() {
        // Each method's token on its rule's paths alone (see compile_github_one).
        for (id, ms, paths) in [
            ("azure-api-read", vec!["GET"], &reads),
            ("azure-api-post", vec!["POST"], &posts),
            ("azure-api-patch", vec!["PATCH"], &patches),
        ] {
            b.injections.push(Injection {
                binding: "azure_devops".into(),
                host: azure::HOST.into(),
                port: Some(443),
                paths: paths.clone(),
                methods: methods(&ms),
                place: Placement::Basic {
                    username: String::new(),
                },
                ignore_case: true,
            });
            b.rule(
                id.into(),
                "azure_devops",
                Rule {
                    host: azure::HOST.into(),
                    access: Access::Methods(methods(&ms)),
                    paths: paths.clone(),
                    ignore_case: true,
                    ..Default::default()
                },
            );
        }
        b.denies.push(DenyRule {
            host: azure::HOST.into(),
            paths: vec![
                "/*/*/_apis/git/repositories/*/pullrequests/*/reviewers".into(),
                "/*/*/_apis/git/repositories/*/pullrequests/*/reviewers/**".into(),
            ],
            methods: vec!["POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()],
            reason: "votes on pull requests are cast by people".into(),
        });
        let keys = |k: &[&str]| k.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        let pr_paths: Vec<String> = writable
            .iter()
            .map(|r| format!("{}/pullrequests", r.api_base()))
            .collect();
        b.body_denies.push(BodyDeny {
            host: azure::HOST.into(),
            paths: pr_paths,
            ignore_case: true,
            only_keys: keys(&[
                "sourceRefName",
                "targetRefName",
                "title",
                "description",
                "isDraft",
                "reviewers",
                "workItemRefs",
                "labels",
            ]),
            reason: "a pull request opened from the sandbox takes a title, description, \
                     branches, draft state, reviewers, work items and labels; completing it \
                     stays with you"
                .into(),
            ..Default::default()
        });
        b.body_denies.push(BodyDeny {
            host: azure::HOST.into(),
            paths: patches.clone(),
            methods: vec!["PATCH".into()],
            ignore_case: true,
            only_keys: keys(&["title", "description", "isDraft", "targetRefName"]),
            reason: "the sandbox may change a pull request's title, description, draft state \
                     and target; completing it (or auto-complete) stays with you"
                .into(),
            ..Default::default()
        });
    }
    b.dev_env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    AzureGuard {
        repos: writable.iter().map(azure::Repo::key).collect(),
        protected_branches: c.protected_branches.clone(),
        allow_tags: c.allow_tags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, alias, cfg, decide};
    use luoto_shared::policy::Decision;

    #[test]
    fn azure_devops_pull_requests_go_through_rest_but_are_completed_by_people() {
        use luoto_shared::policy::JsonBody;
        let text = r#"
[credentials.azure_devops]
token = "op://v/ado/pat"
repos = ["fabrikam/Infra/build-agent"]
read_repos = ["fabrikam/Infra/lib"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        let base = "/fabrikam/Infra/_apis/git/repositories/build-agent";
        let allowed = |method: &str, path: &str| {
            matches!(
                decide(p, "dev.azure.com", method, path),
                Decision::Allow { .. }
            )
        };
        for (method, path) in [
            ("POST", format!("{base}/pullrequests")),
            ("POST", format!("{base}/pullRequests")),
            ("GET", format!("{base}/pullrequests/12")),
            ("PATCH", format!("{base}/pullRequests/12")),
            ("POST", format!("{base}/pullrequests/12/threads")),
            ("POST", format!("{base}/pullrequests/12/threads/3/comments")),
        ] {
            assert!(allowed(method, &path), "{method} {path}");
            assert_eq!(
                p.injections_for("GET", "dev.azure.com", 443, &path).len(),
                1,
                "{path}"
            );
        }
        for (method, path) in [
            ("PUT", format!("{base}/pullrequests/12/reviewers/me")),
            ("POST", format!("{base}/pushes")),
            (
                "POST",
                "/fabrikam/Infra/_apis/git/repositories/lib/pullrequests".into(),
            ),
            ("POST", "/fabrikam/_apis/projects".into()),
        ] {
            assert!(!allowed(method, &path), "{method} {path}");
        }
        assert!(
            p.injections_for(
                "GET",
                "dev.azure.com",
                443,
                "/fabrikam/Infra/_apis/git/repositories/lib/pullrequests"
            )
            .is_empty()
        );
        let refused = |method: &str, path: &str, body: &str| {
            let json = JsonBody::parse(body.as_bytes()).unwrap();
            p.body_denies
                .iter()
                .any(|d| d.applies("dev.azure.com", method, path) && d.asks(&json))
        };
        let create = format!("{base}/PullRequests");
        let one = format!("{base}/pullrequests/12");
        assert!(!refused(
            "POST",
            &create,
            r#"{"sourceRefName":"refs/heads/f","targetRefName":"refs/heads/main","title":"t"}"#
        ));
        assert!(refused(
            "POST",
            &create,
            r#"{"title":"t","completionOptions":{}}"#
        ));
        assert!(!refused("PATCH", &one, r#"{"description":"d"}"#));
        assert!(refused("PATCH", &one, r#"{"status":"completed"}"#));
        assert!(refused(
            "PATCH",
            &one.to_uppercase(),
            r#"{"autoCompleteSetBy":{"id":"x"}}"#
        ));
    }

    #[test]
    fn an_azure_devops_credential_lists_repos_or_feeds() {
        let text = "[credentials.azure_devops]\ntoken = \"env:X\"\n";
        let e = compile("t", &cfg(text), GATE, &alias())
            .err()
            .expect("refused")
            .to_string();
        assert!(e.contains("feeds"), "{e}");
        let bad = format!("{text}feeds = [\"acme\"]\n");
        let e = compile("t", &cfg(&bad), GATE, &alias())
            .err()
            .expect("refused")
            .to_string();
        assert!(e.contains("org/project/feed"), "{e}");
    }

    #[test]
    fn azure_devops_scopes_git_to_its_repos_in_any_case() {
        let text = r#"
[credentials.azure_devops]
token = "op://v/ado/pat"
repos = [
  "fabrikam/Apps/web-api",
  "fabrikam/Data Team/pipelines",
  "https://other@dev.azure.com/other/Web/_git/site",
]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        for (method, path) in [
            ("POST", "/fabrikam/Apps/_git/web-api/git-receive-pack"),
            ("GET", "/Fabrikam/apps/_git/Web-Api/info/refs"),
            (
                "POST",
                "/fabrikam/Data%20Team/_git/pipelines/git-upload-pack",
            ),
            ("POST", "/other/Web/_git/site/git-receive-pack"),
        ] {
            assert!(
                matches!(
                    decide(p, "dev.azure.com", method, path),
                    Decision::Allow { .. }
                ),
                "{method} {path}"
            );
        }
        for path in [
            "/fabrikam/Apps/_git/other/git-receive-pack",
            "/fabrikam/Web/_git/site/git-receive-pack",
            "/fabrikam/_apis/git/repositories",
        ] {
            assert!(
                !matches!(
                    decide(p, "dev.azure.com", "POST", path),
                    Decision::Allow { .. }
                ),
                "{path}"
            );
        }
        let inj = p.injections_for(
            "GET",
            "dev.azure.com",
            443,
            "/FABRIKAM/Apps/_git/web-api/info/refs",
        );
        assert_eq!(inj.len(), 1);
        assert_eq!(inj[0].binding, "azure_devops");
        assert_eq!(
            inj[0].place,
            Placement::Basic {
                username: String::new()
            }
        );
        assert_eq!(
            p.injections_for(
                "GET",
                "dev.azure.com",
                443,
                "/other/Web/_git/site/info/refs"
            )
            .len(),
            1,
            "another organization's repo, with the same PAT"
        );
        assert!(c.vault_refs().contains("op://v/ado/pat"));
        let guard = p.azure_devops.as_ref().unwrap();
        assert!(
            guard
                .repos
                .contains(&"fabrikam/data%20team/pipelines".to_string())
        );
        assert_eq!(guard.protected_branches, ["main", "master"]);
        let section = c
            .git_config
            .split("[url ")
            .find(|s| s.starts_with("\"https://dev.azure.com/fabrikam/Apps/_git/\""))
            .unwrap_or_default();
        assert!(
            section.contains("\tinsteadOf = \"git@azure-fabrikam:v3/fabrikam/Apps/\"\n"),
            "the folder's SSH alias goes to HTTPS:\n{}",
            c.git_config
        );
        assert!(c.git_config.contains("\tinsteadOf = \"git@github.com:\"\n"));
        assert!(
            compile(
                "t",
                &cfg("[credentials.azure_devops]\ntoken = \"op://v/p\"\n"),
                GATE,
                &[]
            )
            .is_err(),
            "repos are required"
        );
    }
}

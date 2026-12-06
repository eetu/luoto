//! `[[credentials.github]]`: tokens and Apps on GitHub's git, REST and GraphQL.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use shared::creds::{
    BindingSpec, FORBIDDEN_GITHUB_PERMISSIONS, Injection, Placement, default_github_api,
};
use shared::policy::{Access, DenyRule, GithubGuard, READ_METHODS, Rule};
use shared::{forges, presets};

use super::feeds::compile_github_feeds;
use super::{Builder, Origin, methods};
use crate::config::{GithubCred, extend_unique};
use crate::packages;

const GH_PLACEHOLDER: &str = concat!("ghs_", shared::product!(), "Placeholder0000000000000000000");

fn split_repo(full: &str) -> Result<(String, String)> {
    let full = full
        .trim()
        .trim_start_matches("https://github.com/")
        .trim_end_matches(".git");
    match full.split_once('/') {
        Some((o, r)) if !o.is_empty() && !r.is_empty() && !r.contains('/') => {
            Ok((o.to_ascii_lowercase(), r.to_ascii_lowercase()))
        }
        _ => bail!("GitHub repos are `owner/repo` (got `{full}`)"),
    }
}

/// Git paths of `owner/repo` on github.com, both URL forms; `write` adds pushes.
fn github_git_paths(o: &str, r: &str, write: bool) -> Vec<String> {
    [format!("/{o}/{r}"), format!("/{o}/{r}.git")]
        .iter()
        .flat_map(|base| smart_http_paths(base, write))
        .collect()
}

/// A repository's smart-HTTP paths under `base` (`/owner/repo`, `/owner/repo.git`): fetches,
/// pushes when `write`, and of Git LFS the batch API, object downloads from the same host and
/// the lock check a push makes. Exact paths, no `**`: a server that normalises a path its own
/// way (`..;` on Java servers) can't be led from them to a push.
pub fn smart_http_paths(base: &str, write: bool) -> Vec<String> {
    let mut out = vec![
        format!("{base}/info/refs"),
        format!("{base}/git-upload-pack"),
        format!("{base}/info/lfs/objects/batch"),
        format!("{base}/info/lfs/objects/*"),
    ];
    if write {
        out.push(format!("{base}/git-receive-pack"));
        out.push(format!("{base}/info/lfs/locks/verify"));
    }
    out
}

/// Every `[[credentials.github]]` (one per account, as an org's token reaches only that org).
/// Each repo's git and REST paths get the credential that lists it; `/graphql`, which names no
/// repo, gets the first one that may write. One push guard covers them all, as strict as the
/// strictest.
pub(super) fn compile_github(b: &mut Builder, creds: &[GithubCred]) -> Result<Option<GithubGuard>> {
    let mut owners: BTreeSet<String> = BTreeSet::new();
    for (i, gh) in creds.iter().enumerate() {
        if gh.feeds.is_empty() {
            continue;
        }
        let Some(token) = &gh.token else {
            bail!(
                "credentials.github: feeds need a `token` (a classic token with \
                 `read:packages`); an App reads no packages"
            );
        };
        let feeds = gh
            .feeds
            .iter()
            .map(|f| packages::github_entry(f))
            .collect::<Result<Vec<_>>>()?;
        for o in &feeds {
            if !owners.insert(o.clone()) {
                bail!("credentials.github: feeds of {o} are listed twice");
            }
        }
        let name = github_binding(i);
        b.bind(
            name.clone(),
            BindingSpec::Static {
                secret_ref: token.clone(),
            },
            Origin::GitHub(i),
        );
        compile_github_feeds(b, &name, &feeds);
    }
    // A credential for feeds alone opens nothing of GitHub's own.
    let has_repos = |c: &GithubCred| !c.repos.is_empty() || !c.read_repos.is_empty();
    if !creds.iter().any(has_repos) {
        return Ok(None);
    }
    // GraphQL names no repo in its path, so it goes out with one credential: the first that
    // may write, else the first with repos; a read-only one mutates nothing.
    let graphql = creds
        .iter()
        .position(|c| !c.repos.is_empty())
        .or_else(|| creds.iter().position(has_repos))
        .unwrap_or(0);
    let mut guard = GithubGuard {
        graphql_mutations: if creds[graphql].repos.is_empty() {
            Vec::new()
        } else {
            creds[graphql].graphql_mutations.clone()
        },
        allow_tags: creds.iter().all(|c| c.allow_tags),
        ..Default::default()
    };
    let mut tokens: BTreeSet<&str> = BTreeSet::new();
    for t in creds
        .iter()
        .filter(|c| has_repos(c))
        .filter_map(|c| c.token.as_deref())
    {
        if !tokens.insert(t) {
            b.warnings.push(format!(
                "GitHub: two credentials use {}; one listing all their repos lets \
                 GraphQL (`gh pr create`) reach every one of them",
                crate::secrets::shown_ref(t)
            ));
        }
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (i, gh) in creds.iter().enumerate() {
        if !has_repos(gh) {
            continue;
        }
        let name = github_binding(i);
        let write = compile_github_one(b, gh, &name, i, i == graphql)?;
        for (o, r) in gh
            .repos
            .iter()
            .chain(&gh.read_repos)
            .map(|r| split_repo(r))
            .collect::<Result<Vec<_>>>()?
        {
            if !seen.insert((o.clone(), r.clone())) {
                bail!("credentials.github: {o}/{r} is listed twice");
            }
        }
        guard.repos.extend(write);
        extend_unique(
            &mut guard.protected_branches,
            gh.protected_branches.iter().cloned(),
        );
    }
    if !b.has_read(forges::GITHUB) {
        b.rule("github-read".into(), "github", Rule::read(forges::GITHUB));
    }
    if !b.has_read(forges::GITHUB_API) {
        b.rule(
            "github-api-read".into(),
            "github",
            Rule::read(forges::GITHUB_API),
        );
    }
    let write = vec!["POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()];
    for (paths, reason) in [
        (
            vec![
                "/repos/*/*/actions",
                "/repos/*/*/actions/**",
                "/repos/*/*/dispatches",
            ],
            "the Actions API is off-limits from the sandbox",
        ),
        (
            vec!["/repos/*/*/environments/**", "/repos/*/*/deployments/**"],
            "deployments and environments are off-limits",
        ),
        (
            vec![
                "/repos/*/*/hooks/**",
                "/repos/*/*/keys/**",
                "/repos/*/*/collaborators/**",
                "/repos/*/*/invitations/**",
            ],
            "repository administration is off-limits",
        ),
        (
            vec!["/repos/*/*/contents/.github/**"],
            "workflow and repository settings files cannot be changed from the sandbox",
        ),
        (
            vec![
                "/repos/*/*/git/refs/tags/**",
                "/repos/*/*/releases",
                "/repos/*/*/releases/**",
            ],
            "tags and releases are made by humans",
        ),
    ] {
        b.denies.push(DenyRule {
            host: forges::GITHUB_API.into(),
            paths: paths.into_iter().map(str::to_string).collect(),
            methods: write.clone(),
            reason: reason.into(),
        });
    }
    // The `github` preset's redirects (Actions logs and artifacts), as its reads above, with
    // the preset or without it.
    for r in presets::get("github")
        .map(|p| p.redirects)
        .unwrap_or_default()
    {
        if !b.redirects.contains(&r) {
            b.redirects.push(r);
        }
    }
    b.dev_env.insert("GH_TOKEN".into(), GH_PLACEHOLDER.into());
    b.dev_env
        .insert("GITHUB_TOKEN".into(), GH_PLACEHOLDER.into());
    b.dev_env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    Ok(Some(guard))
}

/// The binding of the n-th GitHub credential (from 0).
fn github_binding(i: usize) -> String {
    if i == 0 {
        "github".to_string()
    } else {
        format!("github-{}", i + 1)
    }
}

/// One GitHub credential as binding `name`: its `repos` read and written (pushes, pull
/// requests, issues), its `read_repos` fetched and read only. An App mints a separate
/// read-only token for those, so not even GraphQL can write there. Returns the written
/// repos, `owner/repo` lowercase.
fn compile_github_one(
    b: &mut Builder,
    gh: &GithubCred,
    name: &str,
    index: usize,
    graphql: bool,
) -> Result<Vec<String>> {
    if gh.repos.is_empty() && gh.read_repos.is_empty() {
        bail!(
            "credentials.github: list the repos the env may write to (`repos = [\"owner/repo\"]`) \
             or only read (`read_repos`)"
        );
    }
    for (p, level) in &gh.permissions {
        // Reading runs, their logs and artifacts; starting or cancelling one stays refused.
        if p == "actions" && level == "read" {
            continue;
        }
        if FORBIDDEN_GITHUB_PERMISSIONS.contains(&p.as_str()) {
            let read = if p == "actions" {
                " (`actions = \"read\"` reads runs, logs and artifacts)"
            } else {
                ""
            };
            bail!(
                "credentials.github: permission `{p}` is refused — it would let the sandbox reach CI secrets or account settings{read}"
            );
        }
    }
    let parse = |list: &[String]| -> Result<Vec<(String, String)>> {
        list.iter().map(|r| split_repo(r)).collect()
    };
    let (repos, read_repos) = (parse(&gh.repos)?, parse(&gh.read_repos)?);
    let read_name = if repos.is_empty() {
        name.to_string()
    } else {
        format!("{name}-read")
    };
    match (&gh.app_id, &gh.private_key, &gh.token) {
        (Some(app_id), Some(key), None) => {
            let Some(installation_id) = gh.installation_id else {
                bail!("credentials.github: installation_id is required with app_id");
            };
            let mut permissions = gh.permissions.clone();
            if permissions.is_empty() {
                permissions.insert("contents".into(), "write".into());
                permissions.insert("pull_requests".into(), "write".into());
            }
            permissions
                .entry("metadata".into())
                .or_insert_with(|| "read".into());
            let app = |repos: &[(String, String)], permissions| BindingSpec::GithubApp {
                app_id: app_id.clone(),
                installation_id,
                key_ref: key.clone(),
                repos: repos.iter().map(|(_, r)| r.clone()).collect(),
                permissions,
                api_base: gh.api_base.clone().unwrap_or_else(default_github_api),
            };
            if !repos.is_empty() {
                b.bind(
                    name,
                    app(&repos, permissions.clone()),
                    Origin::GitHub(index),
                );
            }
            if !read_repos.is_empty() {
                let read = permissions
                    .keys()
                    .map(|k| (k.clone(), "read".to_string()))
                    .collect();
                b.bind(
                    read_name.clone(),
                    app(&read_repos, read),
                    Origin::GitHub(index),
                );
            }
        }
        (None, None, Some(token)) => {
            // One token: its scope at GitHub decides what GraphQL can write; the gate keeps
            // git and REST writes to `repos`.
            b.bind(
                name,
                BindingSpec::Static {
                    secret_ref: token.clone(),
                },
                Origin::GitHub(index),
            );
        }
        _ => {
            bail!("credentials.github: set either app_id + installation_id + private_key, or token")
        }
    }
    let read_binding = if gh.token.is_some() {
        name.to_string()
    } else {
        read_name
    };
    let mut git_paths = Vec::new();
    for (list, binding, write) in [
        (&repos, name.to_string(), true),
        (&read_repos, read_binding, false),
    ] {
        if list.is_empty() {
            continue;
        }
        let paths: Vec<String> = list
            .iter()
            .flat_map(|(o, r)| github_git_paths(o, r, write))
            .collect();
        let api_paths: Vec<String> = list
            .iter()
            .flat_map(|(o, r)| [format!("/repos/{o}/{r}"), format!("/repos/{o}/{r}/**")])
            .collect();
        // GitHub reads owner and repo in any case, and a remote keeps the case it was cloned
        // with. Each injection goes only on what the rules below allow, so a wider rule (one
        // the user adds, an approved request) never carries the token further: to a merge, a
        // ref or file write that would pass the push guard by.
        let api = |paths: Vec<String>, ms: &[&str]| Injection {
            binding: binding.clone(),
            host: forges::GITHUB_API.into(),
            port: Some(443),
            paths,
            methods: methods(ms),
            place: Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: true,
        };
        b.injections.push(api(api_paths, READ_METHODS));
        if write {
            let writes = list
                .iter()
                .flat_map(|(o, r)| github_rest_writes(o, r))
                .collect();
            b.injections.push(api(writes, &["POST", "PATCH"]));
        }
        // GraphQL reads are POSTs too, and only POSTs: the guard, which decides which mutations
        // pass, reads POST bodies.
        if graphql && (write || repos.is_empty()) {
            b.injections.push(api(vec!["/graphql".into()], &["POST"]));
        }
        b.injections.push(Injection {
            binding: binding.clone(),
            host: forges::GITHUB.into(),
            port: Some(443),
            paths: paths.clone(),
            methods: methods(&["GET", "POST"]),
            place: Placement::Basic {
                username: "x-access-token".into(),
            },
            ignore_case: true,
        });
        git_paths.extend(paths);
    }
    b.rule(
        format!("{name}-git"),
        "github",
        Rule {
            host: forges::GITHUB.into(),
            access: Access::Methods(vec!["GET".into(), "POST".into()]),
            paths: git_paths,
            ignore_case: true,
            ..Default::default()
        },
    );
    // REST writes are an allowlist: pull requests, reviews and issues. Branch content goes
    // through git-receive-pack, where the push guard checks every ref; the contents, git-data,
    // merge, ref, release and settings endpoints would bypass it.
    // GraphQL reads are POSTs too; the guard decides which mutations pass.
    let mut write_paths = if graphql {
        vec!["/graphql".to_string()]
    } else {
        Vec::new()
    };
    for (o, r) in &repos {
        write_paths.extend(github_rest_writes(o, r));
    }
    if !write_paths.is_empty() {
        b.rule(
            format!("{name}-api-write"),
            "github",
            Rule {
                host: forges::GITHUB_API.into(),
                access: Access::Methods(vec!["POST".into(), "PATCH".into()]),
                paths: write_paths,
                ignore_case: true,
                ..Default::default()
            },
        );
    }
    Ok(repos.iter().map(|(o, r)| format!("{o}/{r}")).collect())
}

/// The REST paths of `o/r` the env may write: pull requests, reviews and issues.
fn github_rest_writes(o: &str, r: &str) -> Vec<String> {
    [
        "pulls",
        "pulls/*",
        "pulls/*/comments",
        "pulls/*/comments/*/replies",
        "pulls/*/reviews",
        "pulls/*/requested_reviewers",
        "pulls/comments/*",
        "issues",
        "issues/*",
        "issues/*/comments",
        "issues/*/labels",
        "issues/comments/*",
    ]
    .iter()
    .map(|path| format!("/repos/{o}/{r}/{path}"))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, cfg, decide};
    use shared::policy::{Decision, DenyReason};

    #[test]
    fn github_app_scopes_writes_to_granted_repos() {
        let c = compile(
            "t",
            &cfg(r#"
presets = ["github"]
[credentials.github]
app_id = "1"
installation_id = 2
private_key = "op://v/app/key"
repos = ["Octo/Foo"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        assert!(matches!(
            decide(p, "github.com", "POST", "/octo/foo.git/git-receive-pack"),
            Decision::Allow { .. }
        ));
        assert!(
            matches!(
                decide(p, "github.com", "POST", "/Octo/Foo.git/git-receive-pack"),
                Decision::Allow { .. }
            ),
            "a remote in the case it was cloned with"
        );
        assert_eq!(
            p.injections_for("GET", "github.com", 443, "/Octo/Foo.git/info/refs")
                .len(),
            1
        );
        assert!(!matches!(
            decide(p, "github.com", "POST", "/other/repo.git/git-receive-pack"),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            decide(p, "api.github.com", "POST", "/repos/octo/foo/pulls"),
            Decision::Allow { .. }
        ));
        assert!(!matches!(
            decide(p, "api.github.com", "POST", "/repos/other/repo/pulls"),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            decide(
                p,
                "api.github.com",
                "POST",
                "/repos/octo/foo/actions/workflows/x/dispatches"
            ),
            Decision::Deny(DenyReason::Explicit { .. })
        ));
        for (method, path) in [
            ("PATCH", "/repos/octo/foo/pulls/7"),
            ("POST", "/repos/octo/foo/pulls/7/reviews"),
            ("POST", "/repos/octo/foo/issues/3/comments"),
            ("POST", "/graphql"),
        ] {
            assert!(
                matches!(
                    decide(p, "api.github.com", method, path),
                    Decision::Allow { .. }
                ),
                "{method} {path} should be allowed"
            );
        }
        // REST routes around the push guard stay closed.
        for (method, path) in [
            ("PUT", "/repos/octo/foo/contents/src/main.rs"),
            ("PATCH", "/repos/octo/foo/git/refs/heads/main"),
            ("POST", "/repos/octo/foo/git/refs"),
            ("DELETE", "/repos/octo/foo/git/refs/heads/feature"),
            ("PUT", "/repos/octo/foo/pulls/7/merge"),
            ("POST", "/repos/octo/foo/merges"),
            ("PATCH", "/repos/octo/foo"),
            ("DELETE", "/repos/octo/foo/issues/comments/1"),
        ] {
            assert!(
                !matches!(
                    decide(p, "api.github.com", method, path),
                    Decision::Allow { .. }
                ),
                "{method} {path} must not be allowed"
            );
        }
        assert_eq!(
            p.injections_for("GET", "github.com", 443, "/octo/foo.git/info/refs")
                .len(),
            1
        );
        assert!(
            p.injections_for("GET", "github.com", 443, "/other/repo.git/info/refs")
                .is_empty()
        );
        assert!(c.vault_refs().contains("op://v/app/key"));
        assert!(c.dev_env["GH_TOKEN"].starts_with("ghs_"));
    }

    #[test]
    fn read_repos_are_fetched_never_written() {
        let c = compile(
            "t",
            &cfg(r#"
[credentials.github]
app_id = "1"
installation_id = 2
private_key = "op://v/app/key"
repos = ["acme/web"]
read_repos = ["acme/lib"]

[credentials.azure_devops]
token = "op://v/ado/pat"
read_repos = ["org/Infra/agent"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let allowed =
            |host, method, path| matches!(decide(p, host, method, path), Decision::Allow { .. });
        assert!(allowed(
            "github.com",
            "POST",
            "/acme/lib.git/git-upload-pack"
        ));
        assert!(!allowed(
            "github.com",
            "POST",
            "/acme/lib.git/git-receive-pack"
        ));
        assert!(allowed(
            "github.com",
            "POST",
            "/acme/web.git/git-receive-pack"
        ));
        assert!(!allowed("api.github.com", "POST", "/repos/acme/lib/pulls"));
        assert!(allowed("api.github.com", "POST", "/repos/acme/web/pulls"));
        let binding = |path| {
            p.injections_for("GET", "github.com", 443, path)[0]
                .binding
                .clone()
        };
        assert_eq!(binding("/acme/web.git/info/refs"), "github");
        assert_eq!(binding("/acme/lib.git/info/refs"), "github-read");
        let BindingSpec::GithubApp {
            permissions, repos, ..
        } = &c.bindings["github-read"]
        else {
            panic!("an App token for the read repos");
        };
        assert_eq!(repos, &["lib"]);
        assert!(permissions.values().all(|v| v == "read"));
        assert_eq!(p.github.as_ref().unwrap().repos, ["acme/web"]);
        assert!(allowed(
            "dev.azure.com",
            "POST",
            "/org/Infra/_git/agent/git-upload-pack"
        ));
        assert!(!allowed(
            "dev.azure.com",
            "POST",
            "/org/Infra/_git/agent/git-receive-pack"
        ));
        assert!(p.azure_devops.as_ref().unwrap().repos.is_empty());
    }

    #[test]
    fn each_github_owner_gets_its_own_credential() {
        let c = compile(
            "t",
            &cfg(r#"
[[credentials.github]]
token = "op://v/fi/token"
repos = ["globex/infra-dev"]
protected_branches = ["main"]

[[credentials.github]]
token = "op://v/open/token"
repos = ["initech/portal"]
protected_branches = ["prod"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let binding = |host, path| {
            p.injections_for("GET", host, 443, path)
                .iter()
                .map(|i| i.binding.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            binding("github.com", "/globex/infra-dev/info/refs"),
            ["github"]
        );
        assert_eq!(
            binding("github.com", "/initech/portal/info/refs"),
            ["github-2"]
        );
        assert_eq!(
            binding("api.github.com", "/repos/initech/portal/pulls"),
            ["github-2"]
        );
        let graphql = |method| {
            p.injections_for(method, "api.github.com", 443, "/graphql")
                .iter()
                .map(|i| i.binding.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(graphql("POST"), ["github"]);
        // The guard reads POST bodies only: a GET gets no token.
        assert!(graphql("GET").is_empty());
        for path in [
            "/repos/globex/infra-dev/pulls",
            "/repos/initech/portal/pulls",
        ] {
            assert!(matches!(
                decide(p, "api.github.com", "POST", path),
                Decision::Allow { .. }
            ));
        }
        let guard = p.github.as_ref().unwrap();
        assert_eq!(guard.repos.len(), 2);
        assert_eq!(guard.protected_branches, ["main", "prod"]);
        let twice = cfg(
            "[[credentials.github]]\ntoken = \"env:A\"\nrepos = [\"a/x\"]\n[[credentials.github]]\ntoken = \"env:B\"\nread_repos = [\"A/X\"]\n",
        );
        assert!(compile("t", &twice, GATE, &[]).is_err());
    }

    #[test]
    fn graphql_goes_with_the_first_credential_that_writes() {
        let c = compile(
            "t",
            &cfg("[[credentials.github]]\ntoken = \"env:R\"\nread_repos = [\"a/x\"]\n[[credentials.github]]\ntoken = \"env:W\"\nrepos = [\"b/y\"]\n"),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let graphql: Vec<&str> = p
            .injections_for("POST", "api.github.com", 443, "/graphql")
            .iter()
            .map(|i| i.binding.as_str())
            .collect();
        assert_eq!(graphql, ["github-2"]);
        assert!(!p.github.as_ref().unwrap().graphql_mutations.is_empty());
    }

    #[test]
    fn a_token_shared_by_two_credentials_is_pointed_out() {
        let c = compile(
            "t",
            &cfg("[[credentials.github]]\ntoken = \"env:T\"\nrepos = [\"a/x\"]\n[[credentials.github]]\ntoken = \"env:T\"\nrepos = [\"b/y\"]\n"),
            GATE,
            &[],
        )
        .unwrap();
        assert!(
            c.warnings
                .iter()
                .any(|w| w.contains("two credentials use env:T"))
        );
    }

    #[test]
    fn actions_logs_and_artifacts_redirect_to_githubs_storage_only() {
        let storage = [
            "*.blob.core.windows.net",
            "results-receiver.actions.githubusercontent.com",
        ];
        let credential = "[credentials.github]\ntoken = \"op://v/pat/token\"\nrepos = [\"a/b\"]";
        // The credential alone, the preset alone, and both (one redirect, not two).
        for text in [
            credential.to_string(),
            "presets = [\"github\"]".to_string(),
            format!("presets = [\"github\"]\n{credential}"),
        ] {
            let p = compile("t", &cfg(&text), GATE, &[]).unwrap().policy;
            for path in [
                "/repos/a/b/actions/jobs/139290784675/logs",
                "/repos/A/B/actions/runs/45638629391/logs",
                "/repos/a/b/actions/runs/45638629391/attempts/2/logs",
                "/repos/a/b/actions/artifacts/15035726636/zip",
            ] {
                assert_eq!(
                    p.redirect_targets("GET", "api.github.com", path),
                    storage,
                    "{text}: {path}"
                );
            }
            for (path, to) in [
                ("/repos/a/b/tarball/main", "codeload.github.com"),
                ("/repos/a/b/zipball", "codeload.github.com"),
                (
                    "/repos/a/b/releases/assets/321",
                    "release-assets.githubusercontent.com",
                ),
            ] {
                let targets = p.redirect_targets("GET", "api.github.com", path);
                assert!(targets.contains(&to), "{text}: {path} {targets:?}");
                assert!(!targets.contains(&"*.blob.core.windows.net"), "{path}");
            }
            assert!(
                p.redirect_targets("GET", "api.github.com", "/repos/a/b/pulls")
                    .is_empty()
            );
            assert_eq!(
                p.redirect_targets("GET", "github.com", "/Cli/cli/pull/1.diff"),
                ["patch-diff.githubusercontent.com"]
            );
            assert!(
                p.redirect_targets("GET", "github.com", "/user-attachments/assets/8be7-4c84")
                    .contains(&"github-production-user-asset-6210df.s3.amazonaws.com")
            );
            assert!(
                p.redirect_targets("GET", "github.com", "/cli/cli/pull/1")
                    .is_empty()
            );
            assert!(
                p.redirect_targets("DELETE", "api.github.com", "/repos/a/b/actions/runs/1/logs")
                    .is_empty()
            );
        }
        let none = compile("t", &cfg("presets = [\"npm\"]"), GATE, &[]).unwrap();
        assert!(none.policy.redirects.is_empty());
    }

    #[test]
    fn an_app_may_read_actions_but_never_write_them() {
        let app = |level: &str| {
            cfg(&format!(
                "[credentials.github]\napp_id = \"1\"\ninstallation_id = 2\n\
                 private_key = \"op://v/app/key\"\nrepos = [\"a/b\"]\n\
                 permissions = {{ contents = \"write\", actions = \"{level}\" }}"
            ))
        };
        assert!(compile("t", &app("read"), GATE, &[]).is_ok());
        let err = compile("t", &app("write"), GATE, &[]).err().unwrap();
        assert!(err.to_string().contains("`actions = \"read\"`"), "{err}");
    }

    #[test]
    fn refuses_dangerous_github_permissions() {
        let err = compile(
            "t",
            &cfg(r#"
[credentials.github]
token = "op://v/pat/token"
repos = ["a/b"]
permissions = { workflows = "write" }
"#),
            GATE,
            &[],
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("workflows"));
    }
}

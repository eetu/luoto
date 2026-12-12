//! Model providers, cloud APIs and custom credentials.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use shared::creds::{BindingSpec, Injection, Placement};
use shared::policy::{Access, AccessLevel, BodyDeny, DenyRule, READ_METHODS, Rule};
use shared::profiles;

use super::{Builder, Origin, methods};
use crate::config::{CustomCred, ProviderValue};

/// A model provider or cloud API: `[credentials.<provider>] <auth_kind> = "<ref>"` or
/// `login_inside = true`, `server_tools = true` to let it reach the network for the sandbox's
/// requests, and `write = true` for a provider that reads by default.
pub(super) fn compile_provider(
    b: &mut Builder,
    pname: &str,
    entries: &BTreeMap<String, ProviderValue>,
) -> Result<()> {
    let Some(p) = profiles::provider(pname) else {
        bail!(
            "unknown credential section `{pname}` (providers: {}; or use [credentials.custom.<name>])",
            profiles::provider_names().collect::<Vec<_>>().join(", ")
        );
    };
    const SETTINGS: [&str; 3] = ["login_inside", "server_tools", "write"];
    if let Some(k) = entries.iter().find_map(|(k, v)| {
        (matches!(v, ProviderValue::Flag(_)) && !SETTINGS.contains(&k.as_str())).then_some(k)
    }) {
        bail!(
            "credentials.{pname}: `{k}` is not a setting ({})",
            SETTINGS.join(", ")
        );
    }
    let login_inside = entries.get("login_inside") == Some(&ProviderValue::Flag(true));
    let server_tools = entries.get("server_tools") == Some(&ProviderValue::Flag(true));
    let write = entries.get("write") == Some(&ProviderValue::Flag(true));
    if write && p.access != Some(AccessLevel::Read) {
        bail!(
            "credentials.{pname}: `write` is for providers that only read without it; {pname} \
             already writes"
        );
    }
    if login_inside
        && let Some(kind) = entries
            .iter()
            .find_map(|(k, v)| matches!(v, ProviderValue::Ref(_)).then_some(k))
    {
        bail!(
            "credentials.{pname}: `login_inside` and `{kind}` are both set; keep one (the \
             login keeps its session in the env, `{kind}` stays outside it)"
        );
    }
    let origin = format!("provider:{pname}");
    for (i, (host, paths, access)) in p.hosts(write).into_iter().enumerate() {
        b.rule(
            match i {
                0 => format!("provider-{pname}"),
                i => format!("provider-{pname}-{i}"),
            },
            &origin,
            Rule {
                host: host.to_string(),
                access: Access::Level(access),
                paths: paths.to_vec(),
                // The gate can't read WebSocket messages for server tools.
                ws: p.ws && (server_tools || p.server_tools.is_empty()),
                ..Default::default()
            },
        );
    }
    for d in &p.deny {
        b.denies.push(DenyRule {
            host: p.host.clone(),
            paths: d.paths.clone(),
            methods: vec![],
            reason: d.reason.clone(),
        });
    }
    if server_tools && !p.server_tools.is_empty() {
        b.warnings.push(format!(
            "{pname}'s servers fetch URLs and call MCP servers for the env, past the gate \
             (server_tools)"
        ));
    } else if !server_tools {
        for t in &p.server_tools {
            b.body_denies.push(BodyDeny {
                host: p.host.clone(),
                paths: t.paths.clone(),
                keys: t.keys.clone(),
                tool_types: t.tool_types.clone(),
                tool_keys: t.tool_keys.clone(),
                url_keys: t.url_keys.clone(),
                reason: format!(
                    "{} has {pname} reach the network for the request; the env allows it with \
                     `server_tools = true` under [credentials.{pname}]",
                    t.what
                ),
                ..Default::default()
            });
        }
    }
    if login_inside {
        for (i, h) in p.login_hosts.iter().enumerate() {
            b.rule(
                format!("provider-{pname}-login-{i}"),
                &origin,
                Rule {
                    host: h.clone(),
                    access: Access::Level(AccessLevel::Write),
                    ..Default::default()
                },
            );
        }
        // A provider with no credential the gate could add has no other way; `agent add` said so.
        if !p.auth.is_empty() {
            b.warnings.push(format!(
                "the {pname} login is kept inside the env, where code in the env can read it"
            ));
        }
        return Ok(());
    }
    let mut configured = 0;
    for (kind, value) in entries {
        let ProviderValue::Ref(secret_ref) = value else {
            continue;
        };
        let Some(auth) = p.auth.get(kind) else {
            bail!(
                "credentials.{pname}: unknown kind `{kind}` (known: {})",
                p.auth.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        };
        let binding = format!("{pname}.{kind}");
        b.bind(
            binding.clone(),
            BindingSpec::Static {
                secret_ref: secret_ref.clone(),
            },
            Origin::Provider {
                provider: pname.to_string(),
                kind: kind.to_string(),
            },
        );
        for (host, paths, access) in p.hosts(write) {
            // A rule that allows more on a read host (an approved request) gets no token.
            let methods: Vec<String> = match access {
                AccessLevel::Read => READ_METHODS.iter().map(|m| m.to_string()).collect(),
                AccessLevel::Write => Vec::new(),
            };
            b.injections.push(Injection {
                binding: binding.clone(),
                host: host.to_string(),
                port: Some(443),
                paths: paths.to_vec(),
                methods: methods.clone(),
                place: Placement::Header {
                    name: auth.header.clone(),
                    format: auth.format.clone(),
                },
                ignore_case: false,
            });
            if let Some(q) = &auth.query {
                b.injections.push(Injection {
                    binding: binding.clone(),
                    host: host.to_string(),
                    port: Some(443),
                    paths: paths.to_vec(),
                    methods,
                    place: Placement::Query { param: q.clone() },
                    ignore_case: false,
                });
            }
        }
        b.dev_env.extend(auth.env.clone());
        configured += 1;
    }
    if configured > 1 {
        bail!("credentials.{pname}: configure one credential kind, not {configured}");
    }
    Ok(())
}

/// `[credentials.custom.<name>]`: a header credential for one exact host.
pub(super) fn compile_custom(b: &mut Builder, cname: &str, c: &CustomCred) -> Result<()> {
    // A credential goes to one exact host: a wildcard would hand it to every tenant there.
    let host = shared::host::normalize_host(&c.host)
        .ok()
        .filter(|_| !c.host.contains(['*', '/']))
        .with_context(|| {
            format!(
                "credentials.custom.{cname}: host `{}` must be one exact host name",
                c.host
            )
        })?;
    let binding = format!("custom.{cname}");
    b.bind(
        binding.clone(),
        BindingSpec::Static {
            secret_ref: c.secret.clone(),
        },
        Origin::Custom(cname.to_string()),
    );
    b.injections.push(Injection {
        binding,
        host: host.clone(),
        port: None,
        paths: c.paths.clone(),
        methods: if c.write {
            Vec::new()
        } else {
            methods(READ_METHODS)
        },
        place: Placement::Header {
            name: c.header.to_ascii_lowercase(),
            format: c.format.clone(),
        },
        ignore_case: false,
    });
    b.rule(
        format!("custom-{cname}"),
        &format!("credential:{cname}"),
        Rule {
            host,
            access: if c.write {
                Access::Level(AccessLevel::Write)
            } else {
                Access::Level(AccessLevel::Read)
            },
            paths: c.paths.clone(),
            ..Default::default()
        },
    );
    b.dev_env.extend(c.placeholder_env.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::Compiled;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, cfg, decide};
    use shared::policy::{Decision, DenyReason};
    use std::collections::BTreeSet;

    #[test]
    fn provider_injection_and_denies() {
        let c = compile(
            "t",
            &cfg(r#"
agents = ["claude"]
[credentials.anthropic]
oauth_token = "op://p/claude/token"
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        assert!(matches!(
            decide(p, "api.anthropic.com", "POST", "/v1/messages"),
            Decision::Allow { .. }
        ));
        for path in [
            "/v1/files",
            "/v1/agents",
            "/v1/sessions/s1/events",
            "/v1/environments",
        ] {
            assert!(
                matches!(
                    decide(p, "api.anthropic.com", "POST", path),
                    Decision::Deny(DenyReason::Explicit { .. })
                ),
                "{path}"
            );
        }
        assert!(p.is_credentialed_host("api.anthropic.com"));
        assert_eq!(c.dev_env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
        assert!(c.dev_env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(c.bindings.contains_key("anthropic.oauth_token"));
        let fetch = r#"{"tools":[{"type":"web_fetch_20260209"}]}"#;
        let json = shared::policy::JsonBody::parse(fetch.as_bytes()).unwrap();
        assert!(p.body_denies.iter().any(|d| d.applies(
            "api.anthropic.com",
            "POST",
            "/v1/messages"
        ) && d.asks(&json)));
    }

    #[test]
    fn gemini_guards_every_api_version() {
        let c = compile(
            "t",
            &cfg("[credentials.gemini]\napi_key = \"op://p/gemini/key\"\n"),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let url = shared::policy::JsonBody::parse(br#"{"tools":[{"url_context":{}}]}"#).unwrap();
        let host = "generativelanguage.googleapis.com";
        for version in ["v1", "v1beta", "v1alpha"] {
            let path = format!("/{version}/models/gemini-2.5-flash:generateContent");
            assert!(
                p.body_denies
                    .iter()
                    .any(|d| d.applies(host, "POST", &path) && d.asks(&url)),
                "{path}"
            );
            assert!(
                matches!(
                    decide(p, host, "POST", &format!("/{version}/files")),
                    Decision::Deny(DenyReason::Explicit { .. })
                ),
                "{version}"
            );
        }
    }

    #[test]
    fn server_tools_and_the_websocket_api_wait_for_the_opt_in() {
        let openai = |extra: &str| {
            let text = format!("[credentials.openai]\napi_key = \"op://p/oai/key\"\n{extra}");
            compile("t", &cfg(&text), GATE, &[]).unwrap()
        };
        let ws = |c: &Compiled| c.policy.rules.iter().any(|r| r.rule.ws);
        let off = openai("");
        assert!(!off.policy.body_denies.is_empty() && !ws(&off));
        let on = openai("server_tools = true");
        assert!(on.policy.body_denies.is_empty() && ws(&on));
        assert!(on.warnings.iter().any(|w| w.contains("server_tools")));
        let err = compile(
            "t",
            &cfg("[credentials.openai]\nservertools = true"),
            GATE,
            &[],
        );
        assert!(err.err().unwrap().to_string().contains("not a setting"));
    }

    #[test]
    fn a_provider_credential_goes_to_each_of_its_hosts_and_paths() {
        let c = compile(
            "t",
            &cfg(r#"
agents = ["copilot"]
[credentials.copilot]
token = "op://p/copilot/token"
[credentials.github]
token = "op://p/gh/token"
repos = ["o/r"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let copilot = |host, path| {
            p.injections_for("GET", host, 443, path)
                .iter()
                .any(|i| i.binding == "copilot.token")
        };
        assert!(copilot("api.githubcopilot.com", "/chat/completions"));
        assert!(copilot(
            "api.business.githubcopilot.com",
            "/chat/completions"
        ));
        assert!(copilot("api.github.com", "/copilot_internal/user"));
        assert!(
            !copilot("api.github.com", "/repos/o/r"),
            "the GitHub credential's paths"
        );
        assert!(matches!(
            decide(
                p,
                "api.individual.githubcopilot.com",
                "POST",
                "/chat/completions"
            ),
            Decision::Allow { .. }
        ));
        assert!(c.dev_env.contains_key("COPILOT_GITHUB_TOKEN"));
        assert_eq!(c.dev_env["COPILOT_AUTO_UPDATE"], "false");
    }

    #[test]
    fn a_custom_credential_goes_to_one_exact_host() {
        for host in ["*.github.io", "*", "10.0.0.0/8"] {
            let c = cfg(&format!(
                "[credentials.custom.x]\nhost = \"{host}\"\nheader = \"authorization\"\nsecret = \"env:X\""
            ));
            assert!(compile("t", &c, GATE, &[]).is_err(), "{host}");
        }
    }

    #[test]
    fn copilot_reads_but_never_writes_the_github_user() {
        let c = compile(
            "t",
            &cfg("agents = [\"copilot\"]\n[credentials.copilot]\ntoken = \"env:T\""),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        assert!(matches!(
            decide(p, "api.github.com", "GET", "/user"),
            Decision::Allow { .. }
        ));
        assert!(!matches!(
            decide(p, "api.github.com", "PATCH", "/user"),
            Decision::Allow { .. }
        ));
    }

    /// Each cloud API: its exact hosts and paths, the bearer token there, the placeholders its
    /// CLI and terraform provider read, and reads until the env sets `write = true`.
    #[test]
    fn cloud_apis_get_their_token_on_reads_until_the_env_writes() {
        struct Cloud {
            name: &'static str,
            /// (host, a path on it) for every host the token goes to.
            hosts: &'static [(&'static str, &'static str)],
            env: &'static [&'static str],
        }
        let clouds = [
            Cloud {
                name: "hetzner",
                hosts: &[
                    ("api.hetzner.cloud", "/v1/servers"),
                    ("api.hetzner.com", "/v1/storage_boxes"),
                ],
                env: &["HCLOUD_TOKEN"],
            },
            Cloud {
                name: "upcloud",
                hosts: &[("api.upcloud.com", "/1.3/server")],
                env: &["UPCLOUD_TOKEN"],
            },
            Cloud {
                name: "digitalocean",
                hosts: &[("api.digitalocean.com", "/v2/droplets")],
                env: &["DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_TOKEN"],
            },
            Cloud {
                name: "cloudflare",
                hosts: &[("api.cloudflare.com", "/client/v4/zones")],
                env: &[
                    "CLOUDFLARE_API_TOKEN",
                    "WRANGLER_SEND_METRICS",
                    "WRANGLER_SEND_ERROR_REPORTS",
                ],
            },
        ];
        for cloud in clouds {
            let name = cloud.name;
            let compiled = |extra: &str| {
                let text =
                    format!("[credentials.{name}]\ntoken = \"op://p/{name}/token\"\n{extra}");
                compile("t", &cfg(&text), GATE, &[]).unwrap()
            };
            let token = |c: &Compiled, method, host, path| {
                let inj = c.policy.injections_for(method, host, 443, path);
                inj.iter().any(|i| {
                    i.binding == format!("{name}.token")
                        && i.place
                            == Placement::Header {
                                name: "authorization".into(),
                                format: "Bearer {secret}".into(),
                            }
                })
            };
            let allowed = |c: &Compiled, method, host, path| {
                matches!(
                    decide(&c.policy, host, method, path),
                    Decision::Allow { .. }
                )
            };

            let read = compiled("");
            let hosts: BTreeSet<&str> = read
                .policy
                .rules
                .iter()
                .filter(|r| r.origin == format!("provider:{name}"))
                .map(|r| r.rule.host.as_str())
                .collect();
            let want: BTreeSet<&str> = cloud.hosts.iter().map(|(h, _)| *h).collect();
            assert_eq!(hosts, want, "{name}: exact hosts");
            assert!(read.bindings.contains_key(&format!("{name}.token")));
            for var in cloud.env {
                assert!(read.dev_env.contains_key(*var), "{name}: {var}");
            }
            for (host, path) in cloud.hosts {
                assert!(read.policy.is_credentialed_host(host), "{name}: {host}");
                assert!(
                    allowed(&read, "GET", host, path),
                    "{name}: GET {host}{path}"
                );
                assert!(
                    token(&read, "GET", host, path),
                    "{name}: token on GET {host}"
                );
                assert!(
                    !allowed(&read, "POST", host, path),
                    "{name}: POST {host}{path}"
                );
                assert!(!token(&read, "DELETE", host, path), "{name}: DELETE {host}");
                // A write rule would send it without the token: the denial names the setting.
                match decide(&read.policy, host, "POST", path) {
                    Decision::Deny(DenyReason::MethodNotAllowed {
                        credential: Some(grant),
                        ..
                    }) => assert!(
                        grant.contains(&format!("`write = true` under `[credentials.{name}]`"))
                            && grant.contains("`umpio edit -e t`"),
                        "{name}: {grant}"
                    ),
                    d => panic!("{name}: POST {host}{path}: {d:?}"),
                }
            }

            let write = compiled("write = true");
            assert!(
                write.policy.grants.is_empty(),
                "{name}: {:?}",
                write.policy.grants
            );
            for (host, path) in cloud.hosts {
                for method in ["POST", "PUT", "PATCH", "DELETE"] {
                    assert!(allowed(&write, method, host, path), "{name}: {method}");
                    assert!(token(&write, method, host, path), "{name}: {method}");
                }
            }
        }

        // The token stays on Cloudflare's API paths.
        let cf = compile(
            "t",
            &cfg("[credentials.cloudflare]\ntoken = \"env:T\""),
            GATE,
            &[],
        )
        .unwrap();
        assert!(
            cf.policy
                .injections_for("GET", "api.cloudflare.com", 443, "/x")
                .is_empty()
        );
    }

    #[test]
    fn write_is_only_for_providers_that_read_without_it() {
        let c = cfg("[credentials.anthropic]\napi_key = \"env:K\"\nwrite = true");
        let err = compile("t", &c, GATE, &[]).err().expect("refused");
        assert!(err.to_string().contains("already writes"), "{err}");
        let c = cfg("[credentials.hetzner]\ntoken = \"env:K\"\nwrites = true");
        let err = compile("t", &c, GATE, &[]).err().expect("refused");
        assert!(err.to_string().contains("not a setting"), "{err}");
    }

    #[test]
    fn a_rule_that_allows_more_on_a_read_host_gets_no_token() {
        let c = cfg(r#"
[credentials.hetzner]
token = "env:K"

[[allow]]
host = "api.hetzner.cloud"
access = "write"
"#);
        let c = compile("t", &c, GATE, &[]).unwrap();
        assert!(matches!(
            decide(&c.policy, "api.hetzner.cloud", "POST", "/v1/servers"),
            Decision::Allow { .. }
        ));
        assert!(
            c.policy
                .injections_for("POST", "api.hetzner.cloud", 443, "/v1/servers")
                .is_empty()
        );
    }

    #[test]
    fn a_login_inside_excludes_a_credential_of_the_same_provider() {
        let both = cfg(r#"
agents = ["opencode"]
[credentials.gemini]
api_key = "op://p/gemini/key"
login_inside = true
"#);
        let err = compile("t", &both, GATE, &[]).err().expect("refused");
        assert!(err.to_string().contains("keep one"), "{err}");
    }
}

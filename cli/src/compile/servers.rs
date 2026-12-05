//! `[servers]`, and the checks that two credentials never set one header or parameter.

use anyhow::{Result, bail};
use luoto_shared::creds::{BindingSpec, Injection, Placement};
use luoto_shared::policy::{Access, AccessLevel, BodyDeny, Rule};
use luoto_shared::profiles;

use super::{Builder, Origin};
use crate::config::EnvConfig;
use crate::servers;

/// What a server's token is bound as in the vault, before its name.
const SERVER_BINDING: &str = "server.";

/// A server's token and another credential would both go to one host and port (a provider's
/// on the same API host, a custom one on every port of its host): refused, as what reached the
/// server would depend on their order.
pub(super) fn check_server_tokens(injections: &[Injection]) -> Result<()> {
    for s in injections
        .iter()
        .filter(|i| i.binding.starts_with(SERVER_BINDING))
    {
        let Some(port) = s.port else { continue };
        let clash = injections.iter().find(|o| {
            o.binding != s.binding
                && o.port.is_none_or(|p| p == port)
                && luoto_shared::host::host_matches(&o.host, &s.host)
        });
        if let Some(o) = clash {
            let name = &s.binding[SERVER_BINDING.len()..];
            bail!(
                "servers.{name}: its token and credential `{}` would both go to {}:{port}; keep \
                 one: the server without its token (`luoto server add` without `--token`), or \
                 the other credential",
                o.binding,
                s.host
            );
        }
    }
    Ok(())
}

/// Where an injection puts its credential: a header (lowercase) or a query parameter.
fn written_in(i: &Injection) -> (bool, String) {
    match &i.place {
        Placement::Header { name, .. } => (true, name.to_ascii_lowercase()),
        Placement::Basic { .. } => (true, "authorization".into()),
        Placement::Query { param } => (false, param.clone()),
    }
}

/// Whether one path may match both lists (empty, every path).
fn paths_meet(a: &[String], b: &[String]) -> bool {
    a.is_empty()
        || b.is_empty()
        || a.iter()
            .any(|p| b.iter().any(|q| luoto_shared::glob::may_overlap(p, q)))
}

/// A `[credentials.custom]` and another credential would set the same header or parameter on
/// one request: refused, as which reached the host would depend on their order.
pub(super) fn check_custom_credentials(injections: &[Injection]) -> Result<()> {
    for c in injections
        .iter()
        .filter(|i| i.binding.starts_with("custom."))
    {
        let clash = injections.iter().find(|o| {
            o.binding != c.binding
                && luoto_shared::host::host_matches(&o.host, &c.host)
                && (o.port.is_none() || c.port.is_none() || o.port == c.port)
                && written_in(o) == written_in(c)
                && (o.methods.is_empty()
                    || c.methods.is_empty()
                    || o.methods.iter().any(|m| c.methods.contains(m)))
                && paths_meet(&o.paths, &c.paths)
        });
        if let Some(o) = clash {
            let (header, name) = written_in(c);
            let what = if header { "header" } else { "parameter" };
            bail!(
                "credentials.{}: it and credential `{}` would both set {what} `{name}` on \
                 requests to {}; keep one",
                c.binding,
                o.binding,
                c.host
            );
        }
    }
    Ok(())
}

/// `[servers]`: each one's paths (its model APIs' endpoints and its own) on its exact host and
/// port (private addresses for one on this machine or a private network), its token added by
/// the gate on that port only; and the agents that start on one, checked against it.
pub(super) fn compile_servers(b: &mut Builder, cfg: &EnvConfig) -> Result<()> {
    servers::check_all(&cfg.servers)?;
    for (name, s) in &cfg.servers {
        let ep = servers::check(name, s)?;
        let host = ep.sandbox_host().to_string();
        let parts = servers::parts(s, &ep.base);
        // On a provider's own host, its server tools are guarded as its credential guards
        // them: a request asking its servers to fetch a URL or call an MCP server is refused,
        // and websockets, whose messages the gate can't read, aren't opened.
        let provider = profiles::provider_names()
            .filter_map(profiles::provider)
            .find(|p| p.host.eq_ignore_ascii_case(&host) && !p.server_tools.is_empty());
        if let Some(p) = &provider {
            if s.ws {
                bail!(
                    "servers.{name}: websockets to {host} would pass its server tools unread; \
                     leave out `ws` (`luoto server add -e <env> {} --name {name}` without \
                     `--ws`), or use [credentials.{}] with `server_tools = true`",
                    s.url,
                    p.name
                );
            }
            for t in &p.server_tools {
                b.body_denies.push(BodyDeny {
                    host: host.clone(),
                    paths: t.paths.iter().map(|x| format!("{}{x}", ep.base)).collect(),
                    keys: t.keys.clone(),
                    tool_types: t.tool_types.clone(),
                    tool_keys: t.tool_keys.clone(),
                    url_keys: t.url_keys.clone(),
                    reason: format!(
                        "{} has {} reach the network for the request; the env allows it with \
                         `server_tools = true` under [credentials.{}]",
                        t.what, p.name, p.name
                    ),
                    ..Default::default()
                });
            }
        }
        for (i, part) in parts.iter().enumerate() {
            let access = if part.methods.is_empty() {
                Access::Level(AccessLevel::Write)
            } else {
                Access::Methods(part.methods.clone())
            };
            b.rule(
                match i {
                    0 => format!("server-{name}"),
                    i => format!("server-{name}-{i}"),
                },
                &format!("server:{name}"),
                Rule {
                    host: host.clone(),
                    port: Some(ep.port),
                    access,
                    paths: part.paths.clone(),
                    allow_private: ep.this_machine() || s.private || ep.private_address(),
                    ws: s.ws,
                    // A model that loads cold can take minutes to its first token.
                    idle: Some("30m".into()),
                    ..Default::default()
                },
            );
        }
        // For agents that read a server's token from a variable (Codex).
        let for_agents = s
            .api
            .iter()
            .filter_map(|a| luoto_shared::apis::get(a))
            .any(|a| a.agents);
        if for_agents {
            b.dev_env
                .insert(servers::TOKEN_ENV.into(), servers::PLACEHOLDER.into());
        }
        b.dev_env.extend(s.placeholder_env.clone());
        let Some(token) = &s.token else { continue };
        if ep.this_machine() {
            b.plain_http_credentials.push(host.clone());
        }
        let binding = format!("{SERVER_BINDING}{name}");
        b.bind(
            binding.clone(),
            BindingSpec::Static {
                secret_ref: token.clone(),
            },
            Origin::Server(name.clone()),
        );
        let place = match &s.param {
            Some(param) => Placement::Query {
                param: param.clone(),
            },
            None => {
                let header = s
                    .header
                    .as_deref()
                    .unwrap_or("authorization")
                    .to_ascii_lowercase();
                let format = if header == "authorization" {
                    "Bearer {secret}"
                } else {
                    "{secret}"
                };
                Placement::Header {
                    name: header,
                    format: format.into(),
                }
            }
        };
        for part in parts {
            b.injections.push(Injection {
                binding: binding.clone(),
                host: host.clone(),
                port: Some(ep.port),
                paths: part.paths,
                methods: part.methods,
                place: place.clone(),
                ignore_case: false,
            });
        }
    }
    for (agent, opts) in &cfg.agents.0 {
        let Some(name) = &opts.model_server else {
            continue;
        };
        let at = format!("agents.{agent}");
        let Some(a) = profiles::agent(agent) else {
            continue;
        };
        let Some(m) = &a.model_server else {
            bail!("{at}: {} can't use a model server", a.title());
        };
        let Some(s) = cfg.servers.get(name) else {
            bail!("{at}: model_server `{name}` has no [servers.{name}]");
        };
        if !s.api.contains(&m.api) {
            let serves = if s.api.is_empty() {
                "no model API".to_string()
            } else {
                s.api.join(" and ")
            };
            bail!(
                "{at}: {} needs the {} API (`api = [\"{}\"]`), and servers.{name} serves {serves}",
                a.title(),
                m.api,
                m.api
            );
        }
        if servers::model_for(opts, name, s).is_none() {
            bail!("{at}: name the model on `{name}`: `model` here or in [servers.{name}]");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, cfg};
    use chrono::Utc;
    use luoto_shared::policy::{Decision, RequestInfo};

    #[test]
    fn a_model_server_opens_its_model_endpoints_alone() {
        let c = compile(
            "t",
            &cfg(r#"
agents = ["claude"]
[servers.mtplx]
url = "http://localhost:8000"
api = ["anthropic"]
model = "qwen3"
token = "env:MTPLX_TOKEN"
[servers.gpu]
url = "http://192.168.1.50:11434/v1"
api = ["openai"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let allows = |h: &str, port: u16, m: &str, path: &str| {
            let req = RequestInfo {
                host: h,
                port,
                method: m,
                path,
                websocket: false,
                content_length: None,
            };
            matches!(p.decide(&req, Utc::now()), Decision::Allow { .. })
        };
        let here = "host.docker.internal";
        assert!(allows(here, 8000, "POST", "/v1/messages"));
        assert!(allows(here, 8000, "GET", "/v1/models"));
        assert!(
            !allows(here, 8000, "POST", "/v1/chat/completions"),
            "not its API"
        );
        assert!(!allows(here, 8001, "POST", "/v1/messages"), "another port");
        assert!(!allows("192.168.1.50", 11434, "POST", "/api/pull"));
        assert!(allows(
            "192.168.1.50",
            11434,
            "POST",
            "/v1/chat/completions"
        ));
        let rule = |id: &str| &p.rules.iter().find(|r| r.id == id).unwrap().rule;
        assert!(rule("server-mtplx").allow_private && rule("server-gpu").allow_private);
        assert_eq!(p.plain_http_credentials, [here]);
        assert_eq!(
            p.injections_for("POST", here, 8000, "/v1/messages").len(),
            1
        );
        assert!(
            p.injections_for("POST", here, 8001, "/v1/messages")
                .is_empty()
        );
        assert!(c.vault_refs().contains("env:MTPLX_TOKEN"));
    }

    #[test]
    fn any_api_on_this_machine_is_a_server_with_its_own_port_and_token() {
        let c = compile(
            "t",
            &cfg(r#"
[servers.whisper]
url = "http://localhost:8080"
api = ["openai"]
[servers.ocr]
url = "http://localhost:9000"
paths = ["/v1/**"]
token = "env:OCR_TOKEN"
[servers.dash]
url = "http://localhost:3000"
methods = ["GET"]
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let allows = |port: u16, m: &str, path: &str| {
            let req = RequestInfo {
                host: "host.docker.internal",
                port,
                method: m,
                path,
                websocket: false,
                content_length: None,
            };
            matches!(p.decide(&req, Utc::now()), Decision::Allow { .. })
        };
        assert!(allows(8080, "POST", "/v1/audio/transcriptions"));
        assert!(!allows(8080, "POST", "/v1/messages"), "not its API");
        assert!(!allows(8080, "POST", "/v1/files"), "what stores data");
        assert!(
            allows(9000, "PUT", "/v1/jobs/1"),
            "every method on its paths"
        );
        assert!(!allows(9000, "GET", "/admin"), "outside its paths");
        assert!(allows(3000, "GET", "/anything/at/all"), "every path");
        assert!(!allows(3000, "POST", "/anything"), "only its methods");
        assert!(!allows(3001, "GET", "/"), "only its port");
        let tokens = |port: u16| {
            p.injections_for("PUT", "host.docker.internal", port, "/v1/jobs/1")
                .len()
        };
        assert_eq!((tokens(9000), tokens(8080), tokens(3000)), (1, 0, 0));
    }

    #[test]
    fn a_server_takes_websockets_a_query_token_and_placeholders_when_asked() {
        let c = compile(
            "t",
            &cfg(r#"
[servers.stt]
url = "http://localhost:9000"
ws = true
param = "key"
token = "env:STT_TOKEN"
placeholder_env = { STT_API_KEY = "placeholder" }
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let rule = &p.rules.iter().find(|r| r.id == "server-stt").unwrap().rule;
        assert!(rule.ws);
        let inj = p.injections_for("GET", "host.docker.internal", 9000, "/v1/stream");
        assert!(
            matches!(&inj[0].place, Placement::Query { param } if param == "key"),
            "{inj:?}"
        );
        assert_eq!(
            c.dev_env.get("STT_API_KEY").map(String::as_str),
            Some("placeholder")
        );
    }

    #[test]
    fn a_server_on_a_providers_host_keeps_the_providers_server_tool_guards() {
        let text = "[servers.oa]\nurl = \"https://api.openai.com\"\napi = [\"openai\"]\n\
                    token = \"env:T\"\n";
        let c = compile("t", &cfg(text), GATE, &[]).unwrap();
        let guarded = |host: &str, path: &str| {
            c.policy
                .body_denies
                .iter()
                .any(|d| d.applies(host, "POST", path))
        };
        assert!(guarded("api.openai.com", "/v1/responses"));
        // A server elsewhere has no provider's guards to keep.
        let local = "[servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n";
        assert!(
            compile("t", &cfg(local), GATE, &[])
                .unwrap()
                .policy
                .body_denies
                .is_empty()
        );
        // Websockets would pass the server tools unread.
        let Err(e) = compile("t", &cfg(&format!("{text}ws = true\n")), GATE, &[]) else {
            panic!("compiled with ws");
        };
        assert!(format!("{e:#}").contains("server_tools = true"), "{e:#}");
    }

    #[test]
    fn a_servers_own_paths_never_widen_the_methods_its_api_takes() {
        let c = compile(
            "t",
            &cfg(
                "[servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n\
                  paths = [\"/v1/rerank\"]\ntoken = \"env:T\"\n",
            ),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let allows = |m: &str, path: &str| {
            let req = RequestInfo {
                host: "host.docker.internal",
                port: 8000,
                method: m,
                path,
                websocket: false,
                content_length: None,
            };
            matches!(p.decide(&req, Utc::now()), Decision::Allow { .. })
        };
        assert!(allows("POST", "/v1/chat/completions"));
        assert!(
            !allows("DELETE", "/v1/models/ft-x"),
            "the API's methods only"
        );
        assert!(allows("DELETE", "/v1/rerank"), "its own path, every method");
        let token = |m: &str, path: &str| {
            p.injections_for(m, "host.docker.internal", 8000, path)
                .len()
        };
        assert_eq!(
            (
                token("POST", "/v1/chat/completions"),
                token("DELETE", "/v1/models/x")
            ),
            (1, 0)
        );
        assert_eq!(token("PUT", "/v1/rerank"), 1);
    }

    #[test]
    fn the_model_token_variable_comes_with_a_server_agents_start_on() {
        let model = "[servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n";
        let ocr = "[servers.ocr]\nurl = \"http://localhost:9000\"\n";
        let has = |text: &str| {
            compile("t", &cfg(text), GATE, &[])
                .unwrap()
                .dev_env
                .contains_key(crate::servers::TOKEN_ENV)
        };
        assert!(has(model));
        assert!(!has(ocr));
        let ollama = "[servers.o]\nurl = \"http://localhost:11434\"\napi = [\"ollama\"]\n";
        assert!(!has(ollama), "no agent starts on Ollama's native API");
    }

    #[test]
    fn a_servers_token_never_shares_a_host_and_port_with_another_credential() {
        let server = "[servers.oa]\nurl = \"https://api.openai.com\"\napi = [\"openai\"]\n";
        let clash = format!("{server}token = \"env:T\"\n[credentials.openai]\napi_key = \"env:K\"");
        let Err(e) = compile("t", &cfg(&clash), GATE, &[]) else {
            panic!("compiled: {clash}");
        };
        assert!(
            format!("{e:#}").contains("would both go to api.openai.com:443"),
            "{e:#}"
        );
        let custom = "[servers.api]\nurl = \"https://api.corp.example:8443\"\ntoken = \"env:T\"\n\
                      [credentials.custom.corp]\nhost = \"api.corp.example\"\nsecret = \"env:C\"";
        assert!(
            compile("t", &cfg(custom), GATE, &[]).is_err(),
            "every port of its host"
        );
        // Without a token the server adds nothing, so nothing clashes.
        let keyless = format!("{server}[credentials.openai]\napi_key = \"env:K\"");
        assert!(compile("t", &cfg(&keyless), GATE, &[]).is_ok());
    }

    #[test]
    fn a_custom_credential_never_sets_what_another_credential_sets() {
        let custom = |host: &str, header: &str| {
            format!(
                "[credentials.custom.c]\nhost = \"{host}\"\nsecret = \"env:C\"\nheader = \"{header}\"\n"
            )
        };
        let openai = "[credentials.openai]\napi_key = \"env:K\"\n";
        let clash = format!("{}{openai}", custom("api.openai.com", "Authorization"));
        let Err(e) = compile("t", &cfg(&clash), GATE, &[]) else {
            panic!("compiled: {clash}");
        };
        assert!(
            format!("{e:#}").contains(
                "credentials.custom.c: it and credential `openai.api_key` would both set header \
                 `authorization` on requests to api.openai.com; keep one"
            ),
            "{e:#}"
        );
        let two = format!(
            "{}[credentials.custom.d]\nhost = \"api.corp.example\"\nsecret = \"env:D\"",
            custom("api.corp.example", "authorization")
        );
        assert!(compile("t", &cfg(&two), GATE, &[]).is_err());
        // Another header, or other paths, go beside it.
        let beside = format!("{}{openai}", custom("api.openai.com", "x-team-key"));
        assert!(compile("t", &cfg(&beside), GATE, &[]).is_ok());
        let paths = |p: &str, q: &str| {
            format!(
                "{}paths = [\"{p}\"]\n[credentials.custom.d]\nhost = \"api.corp.example\"\n\
                 secret = \"env:D\"\npaths = [\"{q}\"]",
                custom("api.corp.example", "authorization")
            )
        };
        assert!(compile("t", &cfg(&paths("/a/**", "/b/**")), GATE, &[]).is_ok());
        assert!(compile("t", &cfg(&paths("/a/**", "/a/x")), GATE, &[]).is_err());
    }

    #[test]
    fn a_model_server_config_that_cant_work_is_refused() {
        let server = "[servers.box]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n";
        for (text, why) in [
            (
                "[agents.claude]\nmodel_server = \"none\"\nmodel = \"m\"",
                "has no [servers.none]",
            ),
            (
                &*format!("{server}[agents.claude]\nmodel_server = \"box\"\nmodel = \"m\""),
                "needs the anthropic API",
            ),
            (
                &*format!("{server}[agents.codex]\nmodel_server = \"box\""),
                "name the model",
            ),
            (
                &*format!("{server}[agents.copilot]\nmodel_server = \"box\""),
                "can't use a model server",
            ),
            (
                "[servers.lan]\nurl = \"http://192.168.1.5:8080\"\napi = [\"openai\"]\ntoken = \"env:T\"",
                "only over HTTPS",
            ),
            // One host and port is one server: a token would reach the other entry's paths.
            (
                "[servers.a]\nurl = \"http://localhost:4000\"\napi = [\"openai\"]\ntoken = \"env:A\"\n\
                 [servers.b]\nurl = \"http://127.0.0.1:4000\"\npaths = [\"/ocr/**\"]",
                "one server (host.docker.internal:4000)",
            ),
            (
                "[servers.ocr]\nurl = \"http://localhost:9000\"\n\
                 [agents.claude]\nmodel_server = \"ocr\"\nmodel = \"m\"",
                "serves no model API",
            ),
        ] {
            let Err(e) = compile("t", &cfg(text), GATE, &[]) else {
                panic!("{text}: compiled");
            };
            assert!(format!("{e:#}").contains(why), "{text}: {e:#}");
        }
    }
}

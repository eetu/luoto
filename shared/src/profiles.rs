//! Agent, model-provider and editor profiles, shipped as TOML data: supporting another coding
//! agent, model API or editor is a new file, not code.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::policy::Rule;
use crate::{Builtin, embed};

/// How a model API credential is injected by the gate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    #[serde(skip)]
    pub name: String,
    pub description: String,
    pub host: String,
    /// Paths the credential may be used on (empty = every path not denied).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Extra hosts needed only when the user logs in inside the sandbox.
    #[serde(default)]
    pub login_hosts: Vec<String>,
    /// How to log in inside the sandbox; the CLI says that code in the env can read the session.
    #[serde(default)]
    pub login_how: Option<String>,
    #[serde(default)]
    pub deny: Vec<ProviderDeny>,
    /// Credential kinds (`api_key`, `oauth_token`) → how each is placed. Empty for a provider
    /// whose only way in is a login inside the sandbox (`login_hosts`).
    #[serde(default)]
    pub auth: BTreeMap<String, ProviderAuth>,
    /// The kind most users have, suggested first.
    #[serde(default)]
    pub suggested: Option<String>,
    /// WebSocket upgrades on the API host (clients that stream over `wss://`).
    #[serde(default)]
    pub ws: bool,
    /// More hosts the same credential goes to, each with its own paths.
    #[serde(default)]
    pub also: Vec<ProviderHost>,
    /// What the env may do on `host`, and on `also` hosts without an `access` of their own:
    /// write (the default), or read until the env sets `write = true` for the provider.
    #[serde(default)]
    pub access: Option<crate::policy::AccessLevel>,
    /// Request fields that have the provider reach the network for the request. The gate
    /// refuses requests that carry them, and the WebSocket API (whose messages it can't read),
    /// unless the env sets `server_tools = true` for the provider.
    #[serde(default, rename = "server_tool")]
    pub server_tools: Vec<ServerTool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTool {
    /// What it is, as a refusal names it ("web fetch").
    pub what: String,
    /// POST paths on the provider's `host` whose JSON bodies are read.
    pub paths: Vec<String>,
    /// Top-level keys that ask for it (`mcp_servers`).
    #[serde(default)]
    pub keys: Vec<String>,
    /// `tools[].type` values that ask for it, each also with a version suffix.
    #[serde(default)]
    pub tool_types: Vec<String>,
    /// Keys of a `tools[]` entry that ask for it (`url_context`).
    #[serde(default)]
    pub tool_keys: Vec<String>,
    /// Keys at any depth whose http(s) URL it fetches (`file_uri`; `source.url` for an
    /// object's `url`).
    #[serde(default)]
    pub url_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderHost {
    pub host: String,
    /// Paths the credential may be used on (empty = every path).
    #[serde(default)]
    pub paths: Vec<String>,
    /// What the env may do there (default: as on `host`).
    #[serde(default)]
    pub access: Option<crate::policy::AccessLevel>,
}

/// What a description names, without the note in parentheses after it ("Anthropic API").
fn title(description: &str) -> &str {
    description.split(" (").next().unwrap_or(description)
}

impl Provider {
    pub fn title(&self) -> &str {
        title(&self.description)
    }

    /// Its auth kinds as they are offered: the suggested one first.
    pub fn kinds(&self) -> Vec<&str> {
        let suggested = self
            .suggested
            .as_deref()
            .filter(|s| self.auth.contains_key(*s));
        suggested
            .into_iter()
            .chain(
                self.auth
                    .keys()
                    .map(String::as_str)
                    .filter(|k| Some(*k) != suggested),
            )
            .collect()
    }

    /// Every host the credential goes to, with its paths and access: `host` first, then
    /// `also`. `write` is the env's `write = true`.
    pub fn hosts(&self, write: bool) -> Vec<(&str, &[String], crate::policy::AccessLevel)> {
        use crate::policy::AccessLevel::Write;
        let access = if write {
            Write
        } else {
            self.access.unwrap_or(Write)
        };
        std::iter::once((self.host.as_str(), self.paths.as_slice(), access))
            .chain(self.also.iter().map(|h| {
                (
                    h.host.as_str(),
                    h.paths.as_slice(),
                    h.access.unwrap_or(access),
                )
            }))
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDeny {
    pub paths: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAuth {
    /// What the credential is, as the user knows it ("Claude subscription token").
    pub label: String,
    /// What sets it apart, beside the label in a menu: a few words, under 60 characters.
    pub short: String,
    /// Where to get one, in a sentence or two, shown once it is picked.
    pub how: String,
    /// What every such credential starts with, as its issuer documents it: a pasted or
    /// referenced value that doesn't is asked for again.
    #[serde(default)]
    pub prefix: Option<String>,
    pub header: String,
    pub format: String,
    /// Also replace this query parameter (clients that pass keys in the URL).
    #[serde(default)]
    pub query: Option<String>,
    /// Format-valid placeholders exported in the sandbox so clients start up, and what turns
    /// their telemetry off.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    #[serde(skip)]
    pub name: String,
    pub description: String,
    pub command: String,
    /// Flags that turn off or loosen the agent's own permission prompts besides `yolo`'s: a
    /// repository's luoto.toml can't pass these (as a flag or in its `flag=value` form).
    #[serde(default)]
    pub prompt_flags: Vec<String>,
    /// Arguments that turn off the agent's own permission prompts (the sandbox is the
    /// boundary instead).
    #[serde(default)]
    pub yolo: Vec<String>,
    /// Its command line for one prompt without a terminal (`luoto run`), `{prompt}` where the
    /// prompt goes and `{args}` where the env's `args` and `headless_args` go (where its CLI
    /// takes options); it answers on stdout and asks for no permission.
    #[serde(default)]
    pub headless: Vec<String>,
    /// Providers this agent can use; suggested when adding the agent.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Shell steps run inside the sandbox as the user to install the agent.
    #[serde(default)]
    pub install: Vec<String>,
    /// Hosts granted read access only while installing.
    #[serde(default)]
    pub install_hosts: Vec<String>,
    /// mise tools the agent runs on (`node = "lts"`); installed with the env's toolchains,
    /// and overridden by the project's own versions.
    #[serde(default)]
    pub tools: BTreeMap<String, String>,
    /// What the agent reaches at runtime besides its provider, as preset-style rules.
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// User-level instruction files linked to the sandbox briefing.
    #[serde(default)]
    pub briefing: Vec<String>,
    /// How to register the sandbox MCP server (`claude`, `opencode`, `codex`, `copilot`, `agy`).
    #[serde(default)]
    pub mcp: Option<String>,
    /// Answers to what the agent asks on its first start, set in its JSON config: in a
    /// sandbox, its trust questions guard nothing the sandbox doesn't.
    #[serde(default, rename = "first_run")]
    pub first_run: Vec<JsonSet>,
    /// Hooks that report its state (working, blocked, done) to its terminal (`sandbox state`,
    /// OSC 7501), added beside the user's own.
    #[serde(default)]
    pub status: Vec<JsonSet>,
    /// Where each option an env can give the agent (`model`, `effort`) goes in its own
    /// config: written at `up`, under anything the user chooses in a session.
    #[serde(default)]
    pub settings: BTreeMap<String, AgentSetting>,
    /// How it uses a model server (`[servers]`), if it can.
    #[serde(default)]
    pub model_server: Option<AgentModelServer>,
}

/// How an agent uses a model server: the API it speaks there, and what the CLI writes in its
/// config with `{name}` (the server's), `{url}` (the server as the sandbox reaches it),
/// `{model}`, `{context}` (its context window; `{context:n}` alone, as a number), `{output:n}`
/// (an output cap that goes with the window) and `{token}` (a placeholder the gate replaces)
/// filled in. An entry that names `{model}` or `{context}` is left out where that isn't known.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentModelServer {
    /// `anthropic` or `openai`.
    pub api: String,
    /// The endpoint it calls (`/v1/responses`): a server must have it.
    pub endpoint: String,
    /// For every server of the env that serves `api`: what the agent can pick in a session.
    #[serde(default)]
    pub each: Vec<JsonSet>,
    /// For the server the agent starts on (`[agents.<agent>] model_server`).
    #[serde(default)]
    pub default: Vec<JsonSet>,
    /// How a session gets another of the env's models, `{name}` a server's: `codex --profile
    /// {name}`. None: one per session, the one it starts on.
    #[serde(default)]
    pub switch: Option<String>,
}

impl Agent {
    /// "Claude Code", "Antigravity CLI".
    pub fn title(&self) -> &str {
        title(&self.description)
    }
}

/// Where one agent option goes: a key path in a config file of the home (JSON, or TOML for a
/// `.toml` file), and the values it takes when the agent limits them.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentSetting {
    pub file: String,
    pub path: Vec<String>,
    #[serde(default)]
    pub values: Vec<String>,
}

/// One value set in a config file (JSON, or TOML for a `.toml` file), at a path of keys,
/// keeping everything else there.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JsonSet {
    /// `~/…` for the dev user's home.
    pub file: String,
    pub path: Vec<String>,
    pub value: serde_json::Value,
    /// Add `value` to the list at `path` unless it is there already, keeping the user's own
    /// entries (JSON only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub append: bool,
    /// Set `value` only where `path` holds nothing: a key the user set keeps their value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub if_absent: bool,
}

/// Something an editor needs of the env it opens (`requires`): where the env lacks it, the CLI
/// doesn't offer the editor and says why it can't open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    /// `/workspace` is a git work tree: not a launchpad's or a virtual workspace's, whose
    /// repos are folders in it.
    GitRepo,
}

/// An editor `luoto open` connects to an env. Every editor reaches the env over SSH through
/// the CLI's `ProxyCommand`, so all of them get the same server-side restrictions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Editor {
    #[serde(skip)]
    pub name: String,
    pub description: String,
    /// Program and arguments; `{host}` (the SSH host alias), `{user}` and `{path}` are filled
    /// in. Empty: `luoto open` prints how to connect instead.
    #[serde(default)]
    pub launch: Vec<String>,
    /// The program's name on Windows when it differs (`code.cmd`).
    #[serde(default)]
    pub windows_program: Option<String>,
    /// One line shown when opening.
    #[serde(default)]
    pub hint: Option<String>,
    /// A one-time setting the editor needs, shown until its settings file has it.
    #[serde(default)]
    pub setting: Option<EditorSetting>,
    /// A program that runs in the env (a terminal workspace attached to over SSH), installed
    /// there with mise on first use, through the gate.
    #[serde(default)]
    pub tool: Option<EditorTool>,
    /// What it needs of the env.
    #[serde(default)]
    pub requires: Vec<Requirement>,
}

impl Editor {
    /// Whether it runs in the env (a terminal workspace over `ssh -t`) rather than on this
    /// machine.
    pub fn in_env(&self) -> bool {
        self.launch.first().is_some_and(|p| p == "ssh")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorTool {
    /// What `mise use -g` installs (a registry name).
    pub mise: String,
    /// The command it provides, found on the env's login PATH once installed.
    pub program: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorSetting {
    /// Settings file: `{home}` and `{config}` (the platform's config directory) are filled in.
    pub file: String,
    #[serde(default)]
    pub windows_file: Option<String>,
    /// Text whose presence in the file means the setting is there.
    pub contains: String,
    pub why: String,
    pub snippet: String,
}

const PROVIDERS: &[(&str, &str)] = embed!("providers"; "anthropic", "openai", "openrouter", "gemini", "mistral", "groq", "copilot", "antigravity", "hetzner", "upcloud", "digitalocean", "cloudflare");
const AGENTS: &[(&str, &str)] = embed!("agents"; "claude", "opencode", "codex", "copilot", "agy");
const EDITORS: &[(&str, &str)] =
    embed!("editors"; "zed", "code", "cursor", "ssh", "herdr", "zellij", "tmux", "claude-squad");

static PARSED_PROVIDERS: Builtin<Provider> =
    Builtin::new(PROVIDERS, |p: &mut Provider| &mut p.name);
static PARSED_AGENTS: Builtin<Agent> = Builtin::new(AGENTS, |a: &mut Agent| &mut a.name);
static PARSED_EDITORS: Builtin<Editor> = Builtin::new(EDITORS, |e: &mut Editor| &mut e.name);

/// Editors in the order `luoto open` tries them when none is configured.
pub fn editor_names() -> impl Iterator<Item = &'static str> {
    EDITORS.iter().map(|(n, _)| *n)
}

pub fn editor(name: &str) -> Option<Editor> {
    PARSED_EDITORS.get(name)
}

pub fn provider_names() -> impl Iterator<Item = &'static str> {
    PROVIDERS.iter().map(|(n, _)| *n)
}

pub fn agent_names() -> impl Iterator<Item = &'static str> {
    AGENTS.iter().map(|(n, _)| *n)
}

pub fn provider(name: &str) -> Option<Provider> {
    PARSED_PROVIDERS.get(name)
}

pub fn agent(name: &str) -> Option<Agent> {
    PARSED_AGENTS.get(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{WildcardRisk, normalize_host, wildcard_risk};

    #[test]
    fn editors_parse_and_use_known_placeholders() {
        for name in editor_names() {
            let e = editor(name).unwrap();
            for a in &e.launch {
                let rest = a
                    .replace("{host}", "")
                    .replace("{user}", "")
                    .replace("{path}", "");
                assert!(!rest.contains('{'), "{name}: unknown placeholder in {a}");
            }
            // A program installed in the env is what its launch runs there.
            if let Some(t) = &e.tool {
                assert!(!t.mise.is_empty(), "{name}");
                let runs = e.launch.last().is_some_and(|c| c.contains(&t.program));
                assert!(runs, "{name}: launch doesn't run {}", t.program);
            }
        }
        assert!(editor("ssh").unwrap().launch.is_empty());
        assert!(editor("tmux").unwrap().tool.is_none(), "in the image");
    }

    #[test]
    fn an_editor_names_what_it_requires_and_only_what_luoto_knows() {
        assert_eq!(
            editor("claude-squad").unwrap().requires,
            [Requirement::GitRepo]
        );
        assert!(editor("herdr").unwrap().requires.is_empty());
        let parse = |requires: &str| {
            toml::from_str::<Editor>(&format!("description = \"x\"\nrequires = {requires}"))
        };
        assert_eq!(
            parse("[\"git_repo\"]").unwrap().requires,
            [Requirement::GitRepo]
        );
        assert!(parse("[\"a_fast_disk\"]").is_err());
    }

    /// The placeholders pass the checks the clients make before sending a token.
    #[test]
    fn cloud_placeholders_pass_their_clients_checks() {
        let env = |p: &str, var: &str| provider(p).unwrap().auth["token"].env[var].clone();
        // hcloud and terraform-provider-hcloud: exactly 64 characters.
        assert_eq!(env("hetzner", "HCLOUD_TOKEN").len(), 64);
        // doctl's token prompt: 64 characters, or a `do` prefix and 71; personal access
        // tokens start `dop_v1_`.
        for var in ["DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_TOKEN"] {
            let t = env("digitalocean", var);
            assert!(t.starts_with("dop_v1_") && t.len() == 71, "{var}");
        }
        // terraform-provider-cloudflare: ^[0-9A-Za-z\-_]{40,80}$.
        let t = env("cloudflare", "CLOUDFLARE_API_TOKEN");
        assert!((40..=80).contains(&t.len()));
        assert!(
            t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        // UpCloud API tokens start `ucat_`; basic auth beside one is refused.
        let up = &provider("upcloud").unwrap().auth["token"].env;
        assert!(up["UPCLOUD_TOKEN"].starts_with("ucat_"));
        assert!(!up.contains_key("UPCLOUD_USERNAME") && !up.contains_key("UPCLOUD_PASSWORD"));
    }

    #[test]
    fn kinds_are_offered_suggested_first_and_named_plainly() {
        let anthropic = provider("anthropic").unwrap();
        assert_eq!(anthropic.kinds(), ["oauth_token", "api_key"]);
        assert_eq!(anthropic.title(), "Anthropic API");
        assert_eq!(provider("openai").unwrap().kinds(), ["api_key"]);
        assert_eq!(agent("agy").unwrap().title(), "Antigravity CLI");
        assert_eq!(agent("claude").unwrap().title(), "Claude Code");
    }

    #[test]
    fn cloud_apis_read_until_the_env_writes() {
        use crate::policy::AccessLevel::{Read, Write};
        for name in ["hetzner", "upcloud", "digitalocean", "cloudflare"] {
            let p = provider(name).unwrap();
            assert!(p.hosts(false).iter().all(|(_, _, a)| *a == Read), "{name}");
            assert!(p.hosts(true).iter().all(|(_, _, a)| *a == Write), "{name}");
        }
        // A model API writes either way; an `also` host keeps its own access.
        let copilot = provider("copilot").unwrap();
        let user = |w| {
            copilot
                .hosts(w)
                .into_iter()
                .find(|(_, p, _)| p == &["/user"])
        };
        assert_eq!(user(false).unwrap().2, Read);
        assert_eq!(copilot.hosts(false)[0].2, Write);
    }

    /// An agent's rules apply with it and its install hosts open for each install, unasked: each
    /// is one code in the sandbox could write. A login inside opens a provider's login hosts.
    #[test]
    fn agent_rules_install_hosts_and_login_hosts_pass_the_sandboxs_own_checks() {
        use crate::policy::{Mode, RuleOrigin, rule_error};
        for name in agent_names() {
            let a = agent(name).unwrap();
            let installs = a.install_hosts.iter().map(|h| Rule::read(h));
            for r in a.rules.iter().cloned().chain(installs) {
                let what = format!("agent {name} host {}", r.host);
                assert_eq!(rule_error(&r, RuleOrigin::Sandbox), None, "{what}");
                assert!(!r.allow_private, "{what} reaches private addresses");
                assert_eq!(r.mode, Mode::Inspect, "{what} is a tunnel");
                assert!(r.ca.is_none(), "{what} trusts a CA");
            }
        }
        for name in provider_names() {
            for h in provider(name).unwrap().login_hosts {
                assert!(normalize_host(&h).is_ok(), "{name}: {h}");
                assert_eq!(wildcard_risk(&h), WildcardRisk::None, "{name}: {h}");
            }
        }
    }

    #[test]
    fn profiles_parse_and_reference_known_providers() {
        for name in provider_names() {
            let p = provider(name).unwrap();
            for (h, _, _) in p.hosts(false) {
                assert!(normalize_host(h).is_ok(), "{name}: {h}");
                assert_eq!(wildcard_risk(h), WildcardRisk::None, "{name}: {h}");
            }
            assert!(
                !p.auth.is_empty() || !p.login_hosts.is_empty(),
                "{name} has auth kinds or a login"
            );
            for (k, a) in &p.auth {
                assert!(a.format.contains("{secret}"), "{name}");
                assert!(a.short.chars().count() < 60, "{name}.{k}: short is long");
                // The placeholder clients see passes the check a real one does.
                if let Some(prefix) = &a.prefix {
                    assert!(
                        a.env.values().any(|v| v.starts_with(prefix.as_str())),
                        "{name}.{k}: no placeholder starts with {prefix}"
                    );
                }
            }
        }
        for name in agent_names() {
            let a = agent(name).unwrap();
            for p in &a.providers {
                assert!(
                    provider(p).is_some(),
                    "agent {name} references unknown provider {p}"
                );
            }
            for h in a.rules.iter().map(|r| &r.host).chain(&a.install_hosts) {
                assert_eq!(wildcard_risk(h), WildcardRisk::None, "{name}: {h}");
            }
        }
    }
}

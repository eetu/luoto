//! Env config → what the gate enforces (policy), what the vault serves (bindings), which
//! secret refs must be resolved, and the placeholder environment for the sandbox.

mod azure_devops;
mod azure_identity;
mod cas;
mod feeds;
mod git;
mod github;
mod providers;
mod servers;
mod ssh;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Result, anyhow, bail};
use chrono::Utc;
use shared::creds::{BindingSpec, Injection};
use shared::host::normalize_pattern;
use shared::identity::PROJECT_FILE;
use shared::policy::{
    BodyDeny, CompiledRule, DenyRule, InternalName, Mode, Open, Policy, Redirect, Rule, RuleOrigin,
    rule_error,
};
use shared::{forges, presets, profiles};

use crate::azure;
use crate::azure_identity::AZCLI;
use crate::config::{EnvConfig, extend_unique};

use azure_devops::compile_azure;
use azure_identity::compile_azure_identity;
use cas::{ca_file, compile_cas};
use git::compile_git;
use github::compile_github;
use providers::{compile_custom, compile_provider};
use servers::{check_custom_credentials, check_server_tokens, compile_servers};
use ssh::{GITHUB_SSH_REMOTES, compile_ssh};

pub(crate) use cas::git_ca;
pub(crate) use feeds::storage_host;
pub use github::smart_http_paths;

/// What part of the config made a binding: how `credentials.rs` tells people what it is for
/// and what changes it, never by reading the binding's name.
#[derive(Debug, Clone, PartialEq)]
pub enum Origin {
    /// `[credentials.github]`, the n-th (from 0) of its list.
    GitHub(usize),
    /// `[[credentials.git]]`, the n-th (from 0).
    Git(usize),
    AzureDevops,
    Ssh,
    /// `[credentials.azure]`, for one audience (`arm`, `graph`, …).
    Azure(String),
    Custom(String),
    Server(String),
    /// A model provider's credential of one kind (`anthropic`, `oauth_token`).
    Provider {
        provider: String,
        kind: String,
    },
}

/// For each binding with an injection that goes with some methods only, how the user lets it go
/// with others (`Policy::grants`): a rule allowing more would send those requests without it.
fn grants(
    env: &str,
    cfg: &EnvConfig,
    injections: &[Injection],
    origins: &BTreeMap<String, Origin>,
) -> BTreeMap<String, String> {
    let file = format!("in the env's file (`umpio edit -e {env}`)");
    let creds = &cfg.credentials;
    // A forge credential: its read-only repositories, then whether it has feeds.
    let forge = |read: &[String], feeds: bool| {
        let feeds = if feeds {
            " Package feeds only read."
        } else {
            ""
        };
        match read {
            [] => feeds.trim_start().to_string(),
            [one] => format!(
                "To let it push to {one}, the user runs `umpio repo auth -e {env} {one}` on the \
                 host and picks Read and push.{feeds}"
            ),
            _ => format!(
                "To let it push to a repository it reads, the user runs `umpio repo auth -e \
                 {env} <repository>` on the host and picks Read and push.{feeds}"
            ),
        }
    };
    let mut out = BTreeMap::new();
    for i in injections.iter().filter(|i| !i.methods.is_empty()) {
        let Some(origin) = origins.get(&i.binding) else {
            continue;
        };
        let text = match origin {
            Origin::Provider { provider, .. } => {
                match profiles::provider(provider).and_then(|p| p.access) {
                    Some(shared::policy::AccessLevel::Read) => format!(
                        "To let it write, the user sets `write = true` under \
                         `[credentials.{provider}]` {file}."
                    ),
                    _ => format!("The {provider} credential only reads there."),
                }
            }
            Origin::Custom(name) => format!(
                "To let it write, the user sets `write = true` under \
                 `[credentials.custom.{name}]` {file}."
            ),
            Origin::Azure(aud) if aud == "graph" => "Microsoft Graph stays read-only.".into(),
            Origin::Azure(_) => format!(
                "To let it write, the user sets `access = \"write\"` under \
                 `[credentials.azure]` {file}."
            ),
            Origin::Server(name) => format!(
                "To let it go with other methods, the user changes `methods` under \
                 `[servers.{name}]` {file}."
            ),
            Origin::GitHub(n) => match creds.github.0.get(*n) {
                Some(g) => forge(&g.read_repos, !g.feeds.is_empty()),
                None => continue,
            },
            Origin::Git(n) => match creds.git.get(*n) {
                Some(g) => forge(&g.read_repos, !g.feeds.is_empty()),
                None => continue,
            },
            Origin::AzureDevops => match &creds.azure_devops {
                Some(a) => forge(&a.read_repos, !a.feeds.is_empty()),
                None => continue,
            },
            Origin::Ssh => continue,
        };
        if !text.is_empty() {
            out.entry(i.binding.clone()).or_insert(text);
        }
    }
    out
}

pub struct Compiled {
    pub policy: Policy,
    pub bindings: BTreeMap<String, BindingSpec>,
    /// Where each binding came from, by binding.
    pub origins: BTreeMap<String, Origin>,
    /// Refs exposed to the sandbox as env vars (`sandbox_secrets`), resolved at `up`.
    pub sandbox_refs: BTreeMap<String, String>,
    /// Placeholder and agent env vars for processes in the sandbox.
    pub dev_env: BTreeMap<String, String>,
    /// The env's git remote rewrites (`/run/umpio/gitconfig`, which its system config
    /// includes).
    pub git_config: String,
    /// Pinned host keys of the hosts git over SSH may log in to (`/run/umpio/ssh_known_hosts`).
    pub known_hosts: String,
    /// Placeholder logins for hosts the gate adds a credential on, for clients that send none
    /// without one (`/run/umpio/netrc`, which `NETRC` names).
    pub netrc: String,
    /// The `azcli:` ref whose token's tenant (`tid`) the env's `ARM_TENANT_ID` and
    /// `AZURE_TENANT_ID` name, when `[credentials.azure]` names no tenant.
    pub tenant_from: Option<String>,
    /// What `status`, `edit` and the UI warn of, not `up`: what follows from choices made
    /// already, an accepted umpio.toml's rule the organization baseline leaves out among them.
    pub warnings: Vec<String>,
    /// What the organization baseline leaves out of the config, a line each with the command
    /// that removes it: `up` says it too.
    pub left_out: Vec<String>,
    /// The CA certificates (PEM, one each) the dev container trusts besides the public roots
    /// and the env's own CA: what config.toml's `cas` and the env's `[cas]` name.
    pub trusted_cas: Vec<String>,
}

impl Compiled {
    /// What `status`, `edit` and the UI warn of: the config's warnings, then what the baseline
    /// leaves out.
    pub fn notes(&self) -> Vec<String> {
        self.warnings
            .iter()
            .chain(&self.left_out)
            .cloned()
            .collect()
    }

    /// Refs the vault needs for the bindings, resolved at unlock.
    pub fn vault_refs(&self) -> BTreeSet<String> {
        self.bindings
            .values()
            .map(|b| b.secret_ref().to_string())
            .collect()
    }
}

/// Where the env's netrc is (`Compiled::netrc`).
pub const NETRC_PATH: &str = shared::dir!(run, "netrc");

#[derive(Default)]
struct Builder {
    rules: Vec<CompiledRule>,
    denies: Vec<DenyRule>,
    body_denies: Vec<BodyDeny>,
    injections: Vec<Injection>,
    bindings: BTreeMap<String, BindingSpec>,
    origins: BTreeMap<String, Origin>,
    dev_env: BTreeMap<String, String>,
    warnings: Vec<String>,
    /// `url.<base>.insteadOf` pairs, as (base, prefix it replaces).
    rewrites: Vec<(String, String)>,
    /// The bindings `[credentials.azure]` reads from `az`, and their refs.
    azcli: BTreeMap<String, String>,
    tenant_from: Option<String>,
    /// Hosts on this machine that take credentials over plain HTTP (model servers).
    plain_http_credentials: Vec<String>,
    redirects: Vec<Redirect>,
    netrc: String,
}

impl Builder {
    fn bind(&mut self, name: impl Into<String>, spec: BindingSpec, origin: Origin) {
        let name = name.into();
        self.origins.insert(name.clone(), origin);
        self.bindings.insert(name, spec);
    }

    fn rule(&mut self, id: String, origin: &str, mut rule: Rule) {
        rule.id = None;
        self.rules.push(CompiledRule {
            id,
            origin: origin.to_string(),
            rule,
        });
    }

    fn has_read(&self, host: &str) -> bool {
        self.rules
            .iter()
            .any(|r| r.rule.host == host && r.rule.paths.is_empty() && r.rule.access.allows("GET"))
    }
}

/// `gate_ip` is the env's gate once `up` has given the env its addresses; `aliases` are the SSH
/// host aliases its folder's remotes use for Azure DevOps ([`azure::aliases`]).
pub fn compile(
    env: &str,
    cfg: &EnvConfig,
    gate_ip: Option<Ipv4Addr>,
    aliases: &[(String, String)],
) -> Result<Compiled> {
    crate::reads::add(|r| r.compile += 1);
    let mut b = Builder::default();
    crate::repos::check(&cfg.workspace)?;
    // Published on this machine at the same port, `ports` included a umpio.toml's.
    for p in &cfg.ports {
        crate::ports::ui_port_refused(*p).map_err(|e| anyhow!("ports: {e}"))?;
    }

    for name in &cfg.presets {
        let Some(p) = presets::get(name) else {
            bail!(
                "unknown preset `{name}` (known: {})",
                presets::names().collect::<Vec<_>>().join(", ")
            );
        };
        for (i, r) in p.rules.into_iter().enumerate() {
            b.rule(format!("{name}-{i}"), &format!("preset:{name}"), r);
        }
        b.redirects.extend(p.redirects);
        b.dev_env.extend(p.env);
    }

    for (name, opts) in &cfg.agents.0 {
        let Some(a) = profiles::agent(name) else {
            bail!(
                "unknown agent `{name}` (known: {})",
                profiles::agent_names().collect::<Vec<_>>().join(", ")
            );
        };
        check_agent_opts(&a, name, opts)?;
        for (i, r) in a.rules.into_iter().enumerate() {
            b.rule(format!("agent-{name}-{i}"), &format!("agent:{name}"), r);
        }
        b.dev_env.extend(a.env);
    }

    for (pname, entries) in &cfg.credentials.providers {
        compile_provider(&mut b, pname, entries)?;
    }
    compile_servers(&mut b, cfg)?;
    for (cname, c) in &cfg.credentials.custom {
        compile_custom(&mut b, cname, c)?;
    }
    let github = compile_github(&mut b, &cfg.credentials.github.0)?;

    let mut left_out = Vec::new();
    let mut ssh = cfg.credentials.ssh.as_ref();
    if ssh.is_some()
        && let Some(why) = cfg.baseline.refuses_ssh()
    {
        let why = format!("{why}, as SSH sessions are (remotes go over HTTPS where they can)");
        left_out.push(match cfg.lent.get(&crate::library::key("ssh", "")) {
            Some(lib) => {
                let lib = crate::text::display(lib);
                format!(
                    "[credentials.ssh] of config.toml's [library.{lib}] is left out: {why}; it \
                     goes from [library.{lib}], or `{lib}` from the env's `uses` (`umpio edit -e \
                     {env}`)"
                )
            }
            None => {
                format!("[credentials.ssh] is left out: {why}; `umpio edit -e {env}` removes it")
            }
        });
        ssh = None;
    }
    let (ssh_hosts, known_hosts) = compile_ssh(&mut b, ssh)?;
    let over_ssh = |h: &str| ssh_hosts.iter().any(|s| s == h);
    // Only HTTP(S) leaves the env, so SSH remotes go to HTTPS unless the vault's key logs in
    // to their host.
    if !over_ssh(forges::GITHUB) {
        for from in GITHUB_SSH_REMOTES {
            b.rewrites
                .push(("https://github.com/".to_string(), from.to_string()));
        }
    }
    let (azure_devops, azure_repos) = match &cfg.credentials.azure_devops {
        Some(c) => compile_azure(&mut b, c)?,
        None => (None, Vec::new()),
    };
    b.rewrites.extend(azure::rewrites(
        &azure_repos,
        aliases,
        over_ssh(azure::SSH_HOST),
    ));
    let azure_identity = cfg
        .credentials
        .azure
        .as_ref()
        .map(|c| compile_azure_identity(&mut b, c))
        .transpose()?;
    let (git, mut upstream_cas) = compile_git(&mut b, &cfg.credentials.git)?;
    for c in &cfg.credentials.git {
        if c.repos.is_empty() && c.read_repos.is_empty() {
            continue;
        }
        let host = c.host.split(':').next().unwrap_or_default();
        if !over_ssh(host) {
            for from in [format!("git@{host}:"), format!("ssh://git@{host}/")] {
                b.rewrites.push((format!("https://{}/", c.host), from));
            }
        }
    }

    for (i, r) in cfg.allow.iter().enumerate() {
        if let Some(e) = rule_error(r, RuleOrigin::Host) {
            let host = crate::text::display(&r.host);
            let fix = match r.id.as_deref() {
                Some(id) if id.starts_with("project-") => String::new(),
                named => format!(
                    "; `umpio revoke -e {env} {}` removes it",
                    named.map_or(host.as_str(), |id| id)
                ),
            };
            bail!("rule for `{host}`: {}{fix}", e.message);
        }
        if r.expired(Utc::now()) {
            continue;
        }
        if let Some(why) = cfg.baseline.refuses(r) {
            let host = crate::text::display(&r.host);
            match r.id.as_deref() {
                // Nothing of the developer's removes it: its review said so, and `status` does.
                Some(id) if id.starts_with("project-") => b.warnings.push(format!(
                    "{PROJECT_FILE}'s rule for `{host}` is left out: {why}"
                )),
                named => left_out.push(format!(
                    "rule for `{host}` is left out: {why}; `umpio revoke -e {env} {}` removes it",
                    crate::text::sh_quote(named.unwrap_or(&host))
                )),
            }
            continue;
        }
        let id = r.id.clone().unwrap_or_else(|| format!("user-{i}"));
        // Rules from the accepted umpio.toml (see project::layer) say where they came from.
        let origin = if id.starts_with("project-") {
            "project"
        } else {
            "user"
        };
        // As the gate compares hosts: `API.Example.com.` is `api.example.com`.
        let mut r = r.clone();
        if let Some(host) = normalize_pattern(&r.host) {
            r.host = host;
        }
        if let Some(ca) = &r.ca {
            if origin == "project" {
                bail!("rule `{id}`: a project can't name a CA to trust");
            }
            let certs = ca_file(&format!("rule for `{}`", r.host), ca)?;
            let held = upstream_cas.entry(r.host.clone()).or_default();
            if !held.contains(&certs) {
                held.push_str(&certs);
            }
        }
        b.rule(id, origin, r);
    }
    for d in &cfg.deny {
        let rule = d
            .rule()
            .map_err(|e| anyhow!("deny for `{}`: {e}", crate::text::display(&d.host)))?;
        b.denies.push(rule);
    }
    // Mutes filter what egress views show, and open egress leaves what they cover denied;
    // checked here so a bad one is reported.
    let mut mutes = Vec::new();
    for m in &cfg.mute {
        match m.checked() {
            Ok(m) => mutes.push(m),
            Err(e) => bail!("mute for `{}`: {e}", crate::text::display(&m.host)),
        }
    }
    let mut open = cfg.egress.open_at(Utc::now())?;
    if open.is_some()
        && let Some(why) = cfg.baseline.refuses_open()
    {
        left_out.push(format!(
            "open egress is left out: {why}; `umpio egress close -e {env}` removes it"
        ));
        open = None;
    }
    let open = open.map(|until| Open {
        until,
        except: mutes,
    });
    b.dev_env.extend(cfg.env.clone());

    // An `azcli:` ref is a token from your own az login, good for all of your Azure: only the
    // bindings `[credentials.azure]` makes carry one, each to its own audience's hosts.
    if let Some((name, spec)) = b.bindings.iter().find(|(name, spec)| {
        spec.secret_ref().starts_with(AZCLI)
            && b.azcli.get(*name).map(String::as_str) != Some(spec.secret_ref())
    }) {
        bail!(
            "credential `{name}`: `{}` is umpio's own ref for [credentials.azure], which reads \
             your az login without one",
            spec.secret_ref()
        );
    }
    if let Some((k, _)) = cfg
        .sandbox_secrets
        .iter()
        .find(|(_, r)| r.starts_with(AZCLI))
    {
        bail!(
            "sandbox_secrets.{k}: an `azcli:` ref would put a real token for all of your Azure in \
             the sandbox; [credentials.azure] gives the env a managed identity instead"
        );
    }

    check_server_tokens(&b.injections)?;
    check_custom_credentials(&b.injections)?;
    let trusted_cas = compile_cas(cfg, &b.injections, &mut upstream_cas)?;
    let grants = grants(env, cfg, &b.injections, &b.origins);
    let policy = Policy {
        env: env.to_string(),
        rules: b.rules,
        denies: b.denies,
        body_denies: b.body_denies,
        injections: b.injections,
        github,
        azure_devops,
        git,
        internal_names: gate_ip
            .map(|ip| InternalName {
                name: shared::GATE_HOST.into(),
                ip,
            })
            .into_iter()
            .collect(),
        azure: azure_identity,
        open,
        plain_http_credentials: b.plain_http_credentials,
        redirects: b.redirects,
        upstream_cas,
        grants,
    };
    // A tunnel passes bytes unread: one you or a repository wrote can't cover a host whose
    // credentials, forge guards or denies the gate applies (`umpio allow` refuses it too).
    for r in &policy.rules {
        if matches!(r.origin.as_str(), "user" | "project")
            && r.rule.mode == Mode::Tunnel
            && let Some(why) = policy.tunnel_bypass(&r.rule.host)
        {
            bail!("rule `{}`: {why}", r.id);
        }
    }

    Ok(Compiled {
        policy,
        bindings: b.bindings,
        origins: b.origins,
        sandbox_refs: cfg.sandbox_secrets.clone(),
        dev_env: b.dev_env,
        git_config: git_config(&b.rewrites),
        known_hosts,
        netrc: b.netrc,
        tenant_from: b.tenant_from,
        warnings: b.warnings,
        left_out,
        trusted_cas,
    })
}

/// An agent's options are ones its profile takes, with values it accepts.
pub fn check_agent_opts(
    a: &profiles::Agent,
    name: &str,
    opts: &crate::config::AgentOpts,
) -> Result<()> {
    for (key, args) in [("args", &opts.args), ("headless_args", &opts.headless_args)] {
        if args.len() > 64 {
            bail!("agents.{name}.{key}: at most 64 arguments");
        }
        if let Some(bad) = args
            .iter()
            .find(|x| x.len() > 4096 || x.contains(char::is_control))
        {
            bail!(
                "agents.{name}.{key}: `{}` is not a plain argument",
                crate::text::display(bad)
            );
        }
    }
    for (key, value) in opts.values() {
        let Some(s) = a.settings.get(key) else {
            let takes: Vec<&str> = a.settings.keys().map(String::as_str).collect();
            bail!(
                "agents.{name}: {} has no `{key}` option{}",
                a.description,
                if takes.is_empty() {
                    String::new()
                } else {
                    format!(" (it takes {})", takes.join(", "))
                }
            );
        };
        let plain = !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:/@[]".contains(&b));
        if !plain || (!s.values.is_empty() && !s.values.iter().any(|v| v == value)) {
            bail!(
                "agents.{name}.{key}: `{}` is not {}",
                crate::text::display(value),
                if s.values.is_empty() {
                    "a name".to_string()
                } else {
                    format!("one of {}", s.values.join(", "))
                }
            );
        }
    }
    Ok(())
}

/// `url.<base>.insteadOf` pairs as a git config file, grouped by base.
fn git_config(pairs: &[(String, String)]) -> String {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = String::from("# Written by umpio at `up`: where this env's git remotes go.\n");
    let mut bases: Vec<&str> = Vec::new();
    extend_unique(&mut bases, pairs.iter().map(|(b, _)| b.as_str()));
    for base in bases {
        out.push_str(&format!("[url \"{}\"]\n", quote(base)));
        for (_, from) in pairs.iter().filter(|(b, _)| b == base) {
            out.push_str(&format!("\tinsteadOf = \"{}\"\n", quote(from)));
        }
    }
    out
}

fn methods(ms: &[&str]) -> Vec<String> {
    ms.iter().map(|m| m.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::policy::{Decision, DenyReason, RequestInfo};

    pub(super) const GATE: Option<Ipv4Addr> = Some(Ipv4Addr::new(10, 0, 0, 2));

    pub(super) fn cfg(text: &str) -> EnvConfig {
        toml::from_str(text).unwrap()
    }

    /// The folder's remote `git@azure-fabrikam:v3/fabrikam/Apps/web-api`.
    pub(super) fn alias() -> [(String, String); 1] {
        [("fabrikam".into(), "azure-fabrikam".into())]
    }

    pub(super) fn decide(p: &Policy, host: &str, method: &str, path: &str) -> Decision {
        p.decide(
            &RequestInfo {
                host,
                port: 443,
                method,
                path,
                websocket: false,
                content_length: Some(10),
            },
            Utc::now(),
        )
    }

    #[test]
    fn open_egress_compiles_with_the_mutes_and_never_widens_a_credentialed_host() {
        let text = r#"
[egress]
open_until = "2099-01-01T00:00:00Z"

[[mute]]
host = "Telemetry.Example"

[credentials.custom.api]
host = "api.example.com"
secret = "env:T"
"#;
        let mut c = cfg(text);
        let mut global = crate::config::GlobalConfig::default();
        global.mute.push(shared::policy::Mute {
            host: "stats.example".into(),
            ..Default::default()
        });
        global.layer_under(&mut c);
        let p = compile("t", &c, GATE, &[]).unwrap().policy;
        let open = p.open.as_ref().unwrap();
        assert_eq!(open.until, "2099-01-01T00:00:00Z".parse().ok());
        let except: Vec<&str> = open.except.iter().map(|m| m.host.as_str()).collect();
        assert_eq!(except, ["stats.example", "telemetry.example"]);
        let rule = |host: &str, method: &str| match decide(&p, host, method, "/x") {
            Decision::Allow { rule, .. } => Some(rule),
            Decision::Deny(_) => None,
        };
        assert_eq!(rule("upload.example", "PUT").as_deref(), Some("open"));
        assert_eq!(rule("telemetry.example", "GET"), None);
        assert_eq!(rule("stats.example", "GET"), None);
        assert_eq!(rule("api.example.com", "PUT"), None);

        for closed in ["", "[egress]\nopen_until = \"2000-01-01T00:00:00Z\"\n"] {
            assert_eq!(
                compile("t", &cfg(closed), GATE, &[]).unwrap().policy.open,
                None
            );
        }
        let forever = compile("t", &cfg("[egress]\nopen = true\n"), GATE, &[]).unwrap();
        assert_eq!(forever.policy.open.map(|o| o.until), Some(None));
        let both = "[egress]\nopen = true\nopen_until = \"2099-01-01T00:00:00Z\"\n";
        assert!(compile("t", &cfg(both), GATE, &[]).is_err());
    }

    #[test]
    fn the_baseline_leaves_out_what_it_refuses_each_with_its_removal() {
        let text = r#"
[egress]
open = true

[[allow]]
host = "*"

[[allow]]
id = "r1"
host = "db.example.com"
port = 5432
mode = "tunnel"

[[allow]]
id = "project-0"
host = "cache.example.com"
port = 6379
mode = "tunnel"

[[allow]]
host = "docs.rs"

[credentials.ssh]
key = "op://k"
hosts = ["github.com"]
"#;
        let all = compile("t", &cfg(text), GATE, &[]).unwrap();
        assert!(all.left_out.is_empty());
        let mut c = cfg(text);
        c.baseline = crate::baseline::parse("any_host = false\ntunnels = false\n").unwrap();
        let held = compile("t", &c, GATE, &[]).unwrap();
        let removal: Vec<&str> = held
            .left_out
            .iter()
            .map(|l| l.rsplit_once("; ").map_or("", |(_, r)| r))
            .collect();
        assert_eq!(
            removal,
            [
                "`umpio edit -e t` removes it",
                "`umpio revoke -e t '*'` removes it",
                "`umpio revoke -e t r1` removes it",
                "`umpio egress close -e t` removes it",
            ],
            "{:?}",
            held.left_out
        );
        // Nothing of the env's removes a umpio.toml's: `status` says it, `up` doesn't.
        assert_eq!(
            held.warnings,
            [
                "umpio.toml's rule for `cache.example.com` is left out: the organization \
                 baseline refuses uninspected tunnels"
            ]
        );
        assert_eq!(held.policy.open, None);
        assert!(!held.bindings.contains_key("ssh"));
        let hosts: Vec<&str> = held
            .policy
            .rules
            .iter()
            .map(|r| r.rule.host.as_str())
            .collect();
        assert!(hosts.contains(&"docs.rs"), "{hosts:?}");
        assert!(
            !hosts
                .iter()
                .any(|h| ["*", "db.example.com", "github.com"].contains(h)),
            "{hosts:?}"
        );
    }

    #[test]
    fn a_wider_rule_never_carries_a_token_further() {
        let c = compile(
            "t",
            &cfg(r#"
presets = ["github"]
[credentials.github]
token = "op://v/gh/token"
repos = ["acme/api"]
[credentials.azure_devops]
token = "op://v/ado/token"
repos = ["org/proj/repo"]
[credentials.custom.svc]
host = "svc.example.com"
secret = "op://v/svc/key"
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        let carries = |m: &str, h: &str, path: &str| !p.injections_for(m, h, 443, path).is_empty();
        // What the env's rules allow carries it...
        assert!(carries(
            "GET",
            "api.github.com",
            "/repos/acme/api/contents/a"
        ));
        assert!(carries("POST", "api.github.com", "/repos/acme/api/pulls"));
        assert!(carries(
            "PATCH",
            "api.github.com",
            "/repos/acme/api/issues/3"
        ));
        assert!(carries("POST", "api.github.com", "/graphql"));
        assert!(carries(
            "POST",
            "github.com",
            "/acme/api.git/git-receive-pack"
        ));
        // ...what a `*` write rule would add goes without it.
        assert!(!carries(
            "PUT",
            "api.github.com",
            "/repos/acme/api/contents/a"
        ));
        assert!(!carries(
            "PUT",
            "api.github.com",
            "/repos/acme/api/pulls/1/merge"
        ));
        assert!(!carries(
            "PATCH",
            "api.github.com",
            "/repos/acme/api/git/refs/heads/main"
        ));
        assert!(!carries("DELETE", "api.github.com", "/repos/acme/api"));
        assert!(!carries(
            "PUT",
            "github.com",
            "/acme/api.git/info/lfs/objects/x"
        ));
        let ado = "/org/proj/_apis/git/repositories/repo";
        assert!(carries(
            "GET",
            "dev.azure.com",
            &format!("{ado}/pullrequests/1")
        ));
        assert!(carries(
            "PATCH",
            "dev.azure.com",
            &format!("{ado}/pullrequests/1")
        ));
        assert!(carries(
            "POST",
            "dev.azure.com",
            &format!("{ado}/pullrequests/1/threads")
        ));
        assert!(!carries("DELETE", "dev.azure.com", ado));
        assert!(!carries(
            "PATCH",
            "dev.azure.com",
            &format!("{ado}/pullrequests/1/threads")
        ));
        assert!(carries("GET", "svc.example.com", "/v1/items"));
        assert!(!carries("POST", "svc.example.com", "/v1/items"));
    }

    #[test]
    fn agent_options_are_the_profiles() {
        assert!(
            compile(
                "t",
                &cfg("[agents.claude]\nmodel = \"opus\"\neffort = \"medium\""),
                GATE,
                &[]
            )
            .is_ok()
        );
        assert!(
            compile(
                "t",
                &cfg("[agents.claude]\nmodel = \"sonnet[1m]\""),
                GATE,
                &[]
            )
            .is_ok()
        );
        for bad in [
            "[agents.claude]\neffort = \"max\"",
            "[agents.claude]\nmodel = \"x; rm\"",
            "[agents.opencode]\neffort = \"high\"",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn no_env_publishes_on_the_uis_port() {
        for ui in crate::names::ui_ports() {
            let err = compile("t", &cfg(&format!("ports = [5173, {ui}]")), GATE, &[])
                .err()
                .unwrap();
            assert!(err.to_string().contains("`umpio ui`'s"), "{err}");
        }
        assert!(compile("t", &cfg("ports = [5173]"), GATE, &[]).is_ok());
    }

    #[test]
    fn a_rules_host_is_compared_as_the_gates_and_one_that_matches_nothing_is_refused() {
        let rule = |host: &str| format!("[[allow]]\nid = \"r1\"\nhost = \"{host}\"");
        let p = compile("t", &cfg(&rule("API.Example.com.")), GATE, &[])
            .unwrap()
            .policy;
        assert!(matches!(
            decide(&p, "api.example.com", "GET", "/"),
            Decision::Allow { .. }
        ));
        for host in ["docs.rs/serde", "*.10.0.0.1"] {
            let err = compile("t", &cfg(&rule(host)), GATE, &[]).err().unwrap();
            assert!(
                err.to_string()
                    .contains("`umpio revoke -e t r1` removes it"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_written_tunnel_cannot_cover_a_credentialed_host() {
        let c = cfg(r#"
[credentials.anthropic]
api_key = "env:K"

[[allow]]
host = "api.anthropic.com"
mode = "tunnel"
"#);
        let err = compile("t", &c, GATE, &[]).err().expect("refused");
        assert!(err.to_string().contains("tunnel"), "{err}");
        // A tunnel to a host the gate enforces nothing on stays possible.
        let ok = cfg("[[allow]]\nhost = \"grpc.example.com\"\nmode = \"tunnel\"");
        assert!(compile("t", &ok, GATE, &[]).is_ok());
    }

    #[test]
    fn user_rules_are_validated() {
        let bad = cfg("[[allow]]\nhost = \"*.github.io\"\n");
        assert!(compile("t", &bad, GATE, &[]).is_err());
    }

    #[test]
    fn your_deny_beats_a_preset_and_a_rule() {
        let c = compile(
            "t",
            &cfg(r#"
presets = ["npm"]

[[allow]]
host = "registry.npmjs.org"
access = "write"

[[deny]]
host = "Registry.npmjs.org"
paths = ["/-/npm/v1/security/**"]
note = "no audits"
"#),
            GATE,
            &[],
        )
        .unwrap();
        let p = &c.policy;
        for method in ["POST", "GET"] {
            assert_eq!(
                decide(
                    p,
                    "registry.npmjs.org",
                    method,
                    "/-/npm/v1/Security/audits/quick"
                ),
                Decision::Deny(DenyReason::Explicit {
                    reason: "denied by a [[deny]] rule: no audits".into()
                }),
                "{method}"
            );
        }
        assert!(matches!(
            decide(p, "registry.npmjs.org", "GET", "/react"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn denies_and_mutes_are_validated_and_tunnels_cannot_skip_a_deny() {
        for bad in [
            "[[deny]]\nhost = \"not a host\"",
            "[[deny]]\nhost = \"x.example\"\npaths = [\"v1/**\"]",
            "[[deny]]\nhost = \"x.example\"\nmethods = [\"GET,POST\"]",
            "[[mute]]\nhost = \"*\"",
            "[[mute]]\nhost = \"x.example\"\npaths = [\"v1\"]",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
        let tunnel = cfg(r#"
[[allow]]
host = "grpc.example.com"
mode = "tunnel"
access = "write"

[[deny]]
host = "*.example.com"
methods = ["DELETE"]
"#);
        let err = compile("t", &tunnel, GATE, &[]).err().expect("refused");
        assert!(err.to_string().contains("[[deny]]"), "{err}");
        let muted = cfg("[[mute]]\nhost = \"telemetry.example\"\npaths = [\"/v1/**\"]");
        let c = compile("t", &muted, GATE, &[]).unwrap();
        assert!(c.policy.denies.is_empty());
    }
}

#[cfg(test)]
mod props;

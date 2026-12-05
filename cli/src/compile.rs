//! Env config → what the gate enforces (policy), what the vault serves (bindings), which
//! secret refs must be resolved, and the placeholder environment for the sandbox.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use luoto_shared::azure_identity::{
    ARM_HOST, Audience, AzureIdentity, GRAPH_HOST, STORAGE_SERVICES, key_vault_host, storage_hosts,
};
use luoto_shared::creds::{
    BindingSpec, FORBIDDEN_GITHUB_PERMISSIONS, Injection, Placement, SSH_BINDING,
    default_github_api,
};
use luoto_shared::host::normalize_pattern;
use luoto_shared::policy::{
    Access, AccessLevel, AzureGuard, BodyDeny, CompiledRule, DenyRule, GitGuard, GithubGuard,
    InternalName, Mode, Open, Policy, READ_METHODS, Redirect, Rule, RuleOrigin, rule_error,
};
use luoto_shared::{forges, presets, profiles};

use crate::azure_identity::AZCLI;
use crate::config::{
    AzureCred, AzureDevopsCred, CustomCred, EnvConfig, GitCred, GithubCred, ProviderValue, SshCred,
    extend_unique,
};
use crate::{azure, azure_identity, packages, servers, trust};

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

pub struct Compiled {
    pub policy: Policy,
    pub bindings: BTreeMap<String, BindingSpec>,
    /// Where each binding came from, by binding.
    pub origins: BTreeMap<String, Origin>,
    /// Refs exposed to the sandbox as env vars (`sandbox_secrets`), resolved at `up`.
    pub sandbox_refs: BTreeMap<String, String>,
    /// Placeholder and agent env vars for processes in the sandbox.
    pub dev_env: BTreeMap<String, String>,
    /// The env's git remote rewrites (`/run/luoto/gitconfig`, which its system config
    /// includes).
    pub git_config: String,
    /// Pinned host keys of the hosts git over SSH may log in to (`/run/luoto/ssh_known_hosts`).
    pub known_hosts: String,
    /// Placeholder logins for hosts the gate adds a credential on, for clients that send none
    /// without one (`/run/luoto/netrc`, which `NETRC` names).
    pub netrc: String,
    /// The `azcli:` ref whose token's tenant (`tid`) the env's `ARM_TENANT_ID` and
    /// `AZURE_TENANT_ID` name, when `[credentials.azure]` names no tenant.
    pub tenant_from: Option<String>,
    /// What `status`, `edit` and the UI warn of, not `up`: what follows from choices made
    /// already, an accepted luoto.toml's rule the organization baseline leaves out among them.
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

const GH_PLACEHOLDER: &str = "ghs_luotoPlaceholder0000000000000000000";
/// What clients of an Azure DevOps feed send as their login; the gate puts the PAT instead.
const FEED_PLACEHOLDER: &str = "luoto-placeholder";
/// Where the env's netrc is (`Compiled::netrc`).
pub const NETRC_PATH: &str = "/run/luoto/netrc";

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
    let mut b = Builder::default();
    crate::repos::check(&cfg.workspace)?;
    // Published on this machine at the same port, `ports` included a luoto.toml's.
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
        b.dev_env.extend(a.env.clone());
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
                     goes from [library.{lib}], or `{lib}` from the env's `uses` (`luoto edit -e \
                     {env}`)"
                )
            }
            None => {
                format!("[credentials.ssh] is left out: {why}; `luoto edit -e {env}` removes it")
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
                    "; `luoto revoke -e {env} {}` removes it",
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
                Some(id) if id.starts_with("project-") => b
                    .warnings
                    .push(format!("luoto.toml's rule for `{host}` is left out: {why}")),
                named => left_out.push(format!(
                    "rule for `{host}` is left out: {why}; `luoto revoke -e {env} {}` removes it",
                    crate::text::sh_quote(named.unwrap_or(&host))
                )),
            }
            continue;
        }
        let id = r.id.clone().unwrap_or_else(|| format!("user-{i}"));
        // Rules from the accepted luoto.toml (see project::layer) say where they came from.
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
            "open egress is left out: {why}; `luoto egress close -e {env}` removes it"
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
            "credential `{name}`: `{}` is luoto's own ref for [credentials.azure], which reads \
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
                name: luoto_shared::GATE_HOST.into(),
                ip,
            })
            .into_iter()
            .collect(),
        azure: azure_identity,
        open,
        plain_http_credentials: b.plain_http_credentials,
        redirects: b.redirects,
        upstream_cas,
    };
    // A tunnel passes bytes unread: one you or a repository wrote can't cover a host whose
    // credentials, forge guards or denies the gate applies (`luoto allow` refuses it too).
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

/// The CAs trusted besides the public roots, into `upstream_cas` under the hosts each covers:
/// config.toml's under `*`, each `[cas.<name>]` under its hosts, none of which may be one the
/// gate adds a credential on (whoever holds the CA's key would read it there). The
/// certificates, once each, for the dev container's own trust.
fn compile_cas(
    cfg: &EnvConfig,
    injections: &[Injection],
    upstream_cas: &mut BTreeMap<String, String>,
) -> Result<Vec<String>> {
    fn hold(upstream_cas: &mut BTreeMap<String, String>, key: &str, certs: &[trust::Cert]) {
        let held = upstream_cas.entry(key.to_string()).or_default();
        for c in certs {
            if !held.contains(&c.pem) {
                held.push_str(&c.pem);
            }
        }
    }
    let file_certs = |what: &str, file: &str| -> Result<Vec<trust::Cert>> {
        trust::certs(&ca_file(what, file)?).map_err(|e| anyhow!("{what}: {file} {e}"))
    };
    let mut trusted: Vec<trust::Cert> = Vec::new();
    for file in &cfg.every_host_cas {
        let certs = file_certs("config.toml cas", file)?;
        hold(upstream_cas, "*", &certs);
        trusted.extend(certs);
    }
    for (name, ca) in &cfg.cas {
        let what = format!("cas.{name}");
        let certs = match (&ca.pem, &ca.file) {
            (Some(pem), None) => trust::certs(pem).map_err(|e| anyhow!("{what}: its pem {e}"))?,
            (None, Some(file)) => file_certs(&what, file)?,
            _ => bail!("{what}: give the CA as `pem` or as `file`, one of them"),
        };
        if ca.hosts.is_empty() {
            bail!("{what}: name the hosts it covers (`hosts = [\"*.corp.example\"]`)");
        }
        for h in &ca.hosts {
            let scope = trust::scope(h).map_err(|e| anyhow!("{what}: {e}"))?;
            if let Some(i) = injections
                .iter()
                .find(|i| luoto_shared::host::host_matches(&scope, &i.host))
            {
                bail!(
                    "{what}: `{scope}` covers {}, where the gate adds a credential; a CA there \
                     goes with that credential (`ca` of [[credentials.git]]) or in config.toml's \
                     `cas`, for every host",
                    i.host
                );
            }
            hold(upstream_cas, &scope, &certs);
        }
        trusted.extend(certs);
    }
    let mut seen = std::collections::BTreeSet::new();
    Ok(trusted
        .into_iter()
        .filter(|c| seen.insert(c.sha256.clone()))
        .map(|c| c.pem)
        .collect())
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

/// A model provider or cloud API: `[credentials.<provider>] <auth_kind> = "<ref>"` or
/// `login_inside = true`, `server_tools = true` to let it reach the network for the sandbox's
/// requests, and `write = true` for a provider that reads by default.
fn compile_provider(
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
fn compile_custom(b: &mut Builder, cname: &str, c: &CustomCred) -> Result<()> {
    // A credential goes to one exact host: a wildcard would hand it to every tenant there.
    let host = luoto_shared::host::normalize_host(&c.host)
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

/// `url.<base>.insteadOf` pairs as a git config file, grouped by base.
fn git_config(pairs: &[(String, String)]) -> String {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = String::from("# Written by luoto at `up`: where this env's git remotes go.\n");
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

/// The prefixes of a GitHub SSH remote, as `insteadOf` matches them (case-sensitively).
const GITHUB_SSH_REMOTES: [&str; 3] = [
    "git@github.com:",
    "ssh://git@github.com/",
    "ssh://git@github.com:22/",
];

/// Git over SSH: the key as a vault binding the env's agent signs with, a tunnel rule on
/// port 22 for each host (GitHub's on `ssh.github.com:443` with `github_port = 443`, its
/// remotes rewritten there), and the hosts' pinned keys. The hosts, and their `known_hosts`.
fn compile_ssh(b: &mut Builder, c: Option<&SshCred>) -> Result<(Vec<String>, String)> {
    let Some(c) = c else {
        return Ok((Vec::new(), String::new()));
    };
    if c.hosts.is_empty() {
        bail!("credentials.ssh: list the hosts the key logs in to (`hosts = [\"github.com\"]`)");
    }
    let github_443 = match c.github_port {
        None | Some(22) => false,
        Some(443) => true,
        Some(p) => bail!(
            "credentials.ssh: github_port is 22 or 443 (GitHub's SSH on {}), not {p}",
            forges::GITHUB_SSH_443
        ),
    };
    let normalized: Vec<String> = c
        .hosts
        .iter()
        .map(|h| {
            luoto_shared::host::normalize_host(h)
                .map_err(|e| anyhow::anyhow!("credentials.ssh: host `{h}`: {e}"))
        })
        .collect::<Result<_>>()?;
    let mut hosts = Vec::new();
    extend_unique(&mut hosts, normalized);
    if github_443 && !hosts.iter().any(|h| h == forges::GITHUB) {
        bail!("credentials.ssh: github_port = 443 is for github.com, which hosts doesn't list");
    }
    for line in &c.host_keys {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            bail!(
                "credentials.ssh: host_keys are known_hosts lines (`host algorithm base64`), not `{line}`"
            );
        }
        if !hosts.iter().any(|h| h.eq_ignore_ascii_case(fields[0])) {
            bail!(
                "credentials.ssh: host_keys names `{}`, which is not in hosts",
                fields[0]
            );
        }
    }
    let mut lines = Vec::new();
    for host in &hosts {
        // Where the client connects, and the name known_hosts gives it there.
        let (dial, port, known) = if github_443 && host == forges::GITHUB {
            let dial = forges::GITHUB_SSH_443.to_string();
            let known = format!("[{dial}]:443");
            (dial, 443, known)
        } else {
            (host.clone(), 22, host.clone())
        };
        let before = lines.len();
        lines.extend(luoto_shared::forges::host_keys(host).map(|k| format!("{known} {k}")));
        lines.extend(
            c.host_keys
                .iter()
                .filter(|l| {
                    l.split_whitespace()
                        .next()
                        .is_some_and(|h| h.eq_ignore_ascii_case(host))
                })
                .map(|l| {
                    let key: Vec<&str> = l.split_whitespace().skip(1).take(2).collect();
                    format!("{known} {}", key.join(" "))
                }),
        );
        if lines.len() == before {
            bail!(
                "credentials.ssh: luoto pins no host key for `{host}`; add its known_hosts line to host_keys"
            );
        }
        b.rule(
            format!("ssh-{dial}"),
            "ssh",
            Rule {
                host: dial,
                port: Some(port),
                mode: Mode::Tunnel,
                access: Access::Level(AccessLevel::Write),
                note: Some("git over SSH; the vault signs the login".into()),
                ..Default::default()
            },
        );
    }
    if github_443 {
        let base = format!("ssh://git@{}:443/", forges::GITHUB_SSH_443);
        for from in GITHUB_SSH_REMOTES {
            b.rewrites.push((base.clone(), from.to_string()));
        }
    }
    b.bind(
        SSH_BINDING,
        BindingSpec::SshAgent {
            key_ref: c.key.clone(),
            host_keys: lines.clone(),
        },
        Origin::Ssh,
    );
    Ok((hosts, lines.join("\n") + "\n"))
}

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
fn compile_github(b: &mut Builder, creds: &[GithubCred]) -> Result<Option<GithubGuard>> {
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

/// What a server's token is bound as in the vault, before its name.
const SERVER_BINDING: &str = "server.";

/// A server's token and another credential would both go to one host and port (a provider's
/// on the same API host, a custom one on every port of its host): refused, as what reached the
/// server would depend on their order.
fn check_server_tokens(injections: &[Injection]) -> Result<()> {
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
fn check_custom_credentials(injections: &[Injection]) -> Result<()> {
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
fn compile_servers(b: &mut Builder, cfg: &EnvConfig) -> Result<()> {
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

fn methods(ms: &[&str]) -> Vec<String> {
    ms.iter().map(|m| m.to_string()).collect()
}

/// `[[credentials.git]]`, git over HTTPS on any other host: its token as basic auth on the
/// listed repos' smart-HTTP paths, those paths allowed (fetches; pushes for `repos`, under
/// the push guard), private addresses for a host on a private network. The guards, and the
/// hosts' CA certificates for the gate's upstream TLS.
fn compile_git(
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

/// The certificates of a `[[credentials.git]]`'s `ca` file, a file on this machine.
pub(crate) fn git_ca(host: &str, ca: &str) -> Result<String> {
    ca_file(&format!("credentials.git ({host})"), ca)
}

/// The certificates in a CA file on this machine, for `what` names it in errors; only the
/// certificates, so a file that also holds a key keeps it here.
pub(crate) fn ca_file(what: &str, ca: &str) -> Result<String> {
    if crate::workspace::network_path(ca) {
        bail!(
            "{what}: its CA `{}` is on another machine; give a file on this one",
            crate::text::display(ca)
        );
    }
    let path = crate::workspace::expand(ca);
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("{what}: read its CA {}", path.display()))?;
    let certs: String = text
        .split_inclusive("-----END CERTIFICATE-----")
        .filter_map(|c| {
            let start = c.find("-----BEGIN CERTIFICATE-----")?;
            c.ends_with("-----END CERTIFICATE-----")
                .then(|| format!("{}\n", &c[start..]))
        })
        .collect();
    if certs.is_empty() {
        bail!("{what}: {} holds no PEM certificate", path.display());
    }
    Ok(certs)
}

/// A `storage_hosts` entry as the gate takes it: one exact host name, lowercased.
pub(crate) fn storage_host(host: &str, r: &str) -> Result<String> {
    let ok = !r.contains(['*', '/', ':'])
        && luoto_shared::host::normalize_host(r).is_ok_and(|h| h == r.to_ascii_lowercase());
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
fn compile_forge_feeds(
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

/// Resource Manager paths, at every scope (the root, management groups, subscriptions,
/// resources), that give someone access: role assignments and definitions and PIM's requests
/// and policies for them, federated identity credentials (a login from outside), Lighthouse
/// delegations, key vault access policies, and `elevateAccess` (a Global Administrator's own
/// way to the whole tenant). Refused for writes unless `role_assignments = true`.
const AZURE_ACCESS_CONTROL: &[&str] = &[
    "**/providers/Microsoft.Authorization/roleAssignments/**",
    "**/providers/Microsoft.Authorization/roleDefinitions/**",
    "**/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/**",
    "**/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/**",
    "**/providers/Microsoft.Authorization/roleManagementPolicies/**",
    "**/providers/Microsoft.Authorization/roleManagementPolicyAssignments/**",
    "**/providers/Microsoft.Authorization/elevateAccess",
    "**/federatedIdentityCredentials/**",
    "**/providers/Microsoft.ManagedServices/registrationDefinitions/**",
    "**/providers/Microsoft.ManagedServices/registrationAssignments/**",
    "**/providers/Microsoft.KeyVault/vaults/*/accessPolicies/**",
];

/// Deployments act with all of the identity's roles: a template's nested deployment names any
/// subscription, and a template or a script can assign roles. Refused for writes unless
/// `deployments = true`.
const AZURE_DEPLOYMENTS: &[&str] = &[
    "**/providers/Microsoft.Resources/deployments/**",
    "**/providers/Microsoft.Resources/deploymentScripts/**",
    "**/providers/Microsoft.Resources/deploymentStacks/**",
];

const WRITE_METHODS: [&str; 4] = ["PUT", "PATCH", "POST", "DELETE"];

/// `[credentials.azure]`: a binding per audience it grants (a token from `az` on the host, or
/// minted by the vault for a service principal); Resource Manager's paths for its
/// subscriptions, and the data plane hosts it names, allowed and given the audience's token
/// with the methods allowed there. The identity the gate's IMDS answers for, and the variables
/// tools in the env read.
fn compile_azure_identity(b: &mut Builder, c: &AzureCred) -> Result<AzureIdentity> {
    azure_identity::check(c)?;
    let own_login = c.client_id.is_none();
    let source = |aud: Audience| match (&c.client_id, &c.client_secret, &c.tenant) {
        (Some(client_id), Some(secret), Some(tenant)) => BindingSpec::AzureServicePrincipal {
            tenant: tenant.clone(),
            client_id: client_id.clone(),
            secret_ref: secret.clone(),
            audience: aud.resource().into(),
        },
        _ => BindingSpec::Static {
            secret_ref: azure_identity::azcli_ref(aud, c.tenant.as_deref()),
        },
    };
    let mut identity = AzureIdentity::default();
    let access = Access::Level(c.access);
    let read = || Access::Level(AccessLevel::Read);
    // Resource Manager reads paths in any case. The token goes only with the methods its rule
    // allows: another rule for the host (an approved request) that allows more gets them
    // without it.
    let mut grant = |b: &mut Builder, aud: Audience, id: String, host: String, access, paths| {
        let binding = aud.binding().to_string();
        let spec = source(aud);
        if own_login {
            b.azcli
                .insert(binding.clone(), spec.secret_ref().to_string());
        }
        let short = binding.trim_start_matches("azure-").to_string();
        b.bind(binding.clone(), spec, Origin::Azure(short));
        identity.audiences.insert(aud, binding.clone());
        let methods = match &access {
            Access::Level(AccessLevel::Write) => Vec::new(),
            Access::Level(AccessLevel::Read) => {
                READ_METHODS.iter().map(|m| m.to_string()).collect()
            }
            Access::Methods(ms) => ms.clone(),
        };
        b.injections.push(Injection {
            binding,
            host: host.clone(),
            port: Some(443),
            paths: Vec::clone(&paths),
            methods,
            place: Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: aud == Audience::Arm,
        });
        b.rule(
            id,
            "azure",
            Rule {
                host,
                access,
                paths,
                ignore_case: aud == Audience::Arm,
                ..Default::default()
            },
        );
    };
    let subscriptions: Vec<String> = c
        .subscriptions
        .iter()
        .map(|s| format!("/subscriptions/{s}/**"))
        .collect();
    grant(
        b,
        Audience::Arm,
        "azure-arm".into(),
        ARM_HOST.into(),
        access.clone(),
        subscriptions,
    );
    // What `az login` and the providers read beside the subscriptions: the subscriptions and
    // tenants the identity sees, and the resource providers' metadata.
    grant(
        b,
        Audience::Arm,
        "azure-arm-read".into(),
        ARM_HOST.into(),
        read(),
        vec![
            "/subscriptions".into(),
            "/tenants".into(),
            "/providers".into(),
            "/providers/*".into(),
        ],
    );
    for name in &c.key_vaults {
        let host = key_vault_host(name);
        let id = format!("azure-keyvault-{}", name.to_ascii_lowercase());
        grant(b, Audience::KeyVault, id, host, access.clone(), Vec::new());
    }
    for account in &c.storage_accounts {
        for (host, service) in storage_hosts(account).into_iter().zip(STORAGE_SERVICES) {
            let id = format!("azure-storage-{account}-{service}");
            grant(b, Audience::Storage, id, host, access.clone(), Vec::new());
        }
    }
    if c.graph {
        let id = "azure-graph".to_string();
        grant(
            b,
            Audience::Graph,
            id,
            GRAPH_HOST.into(),
            read(),
            Vec::new(),
        );
    }
    // Whatever allows them: another rule for the host must not open them either.
    let deny = |paths: &[&str], reason: &str| DenyRule {
        host: ARM_HOST.into(),
        paths: paths.iter().map(|p| p.to_string()).collect(),
        methods: WRITE_METHODS.map(String::from).to_vec(),
        reason: reason.into(),
    };
    if !c.role_assignments {
        b.denies.push(deny(
            AZURE_ACCESS_CONTROL,
            "[credentials.azure] refuses writes that give someone access to Azure: role \
             assignments and definitions, PIM, federated identity credentials, Lighthouse, key \
             vault access policies, elevateAccess (`role_assignments = true` in the env's \
             config allows them)",
        ));
    }
    if !c.deployments {
        b.denies.push(deny(
            AZURE_DEPLOYMENTS,
            "[credentials.azure] refuses template deployments, deployment scripts and \
             deployment stacks: they act with all of the identity's roles, beyond the env's \
             subscriptions (`deployments = true` in the env's config allows them)",
        ));
    }
    if c.access == AccessLevel::Write && own_login {
        b.warnings.push(
            "Azure write access with your own az login lets code in the env change whatever \
             your Azure roles allow; a service principal with a narrow role keeps it smaller"
                .into(),
        );
    }
    let first = &c.subscriptions[0];
    for (k, v) in [
        ("ARM_USE_MSI", "true"),
        ("ARM_SUBSCRIPTION_ID", first),
        ("AZURE_SUBSCRIPTION_ID", first),
        // Its telemetry goes to a host no env reaches.
        ("AZURE_CORE_COLLECT_TELEMETRY", "false"),
    ] {
        b.dev_env.insert(k.into(), v.into());
    }
    match &c.tenant {
        Some(t) => {
            b.dev_env.insert("ARM_TENANT_ID".into(), t.clone());
            b.dev_env.insert("AZURE_TENANT_ID".into(), t.clone());
        }
        // A service principal names its tenant; `az`'s current one is in its token.
        None => b.tenant_from = Some(azure_identity::azcli_ref(Audience::Arm, None)),
    }
    Ok(identity)
}

/// Azure DevOps: its repos ([`compile_azure_git`]) and its feeds ([`compile_azure_feeds`]),
/// with one PAT. The push guard when it has repos, and the repos for the remote rewrites
/// ([`azure::rewrites`]).
fn compile_azure(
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

/// Placeholders for clients of a feed on `host` that send nothing without a login of their
/// own, which the gate replaces: uv with `authenticate = "always"` (a netrc login), cargo for
/// a registry that requires auth (a token from a provider, given whatever registry asks).
/// Cargo's later providers win, so `cargo:token` (a real token in a variable or
/// `credentials.toml`) comes after the placeholder, which answers only when it has none.
fn feed_placeholders(b: &mut Builder, host: &str) {
    let name = host.split(':').next().unwrap_or(host);
    let line = format!("machine {name} login luoto password {FEED_PLACEHOLDER}\n");
    if !b.netrc.contains(&line) {
        b.netrc.push_str(&line);
    }
    b.dev_env.insert("NETRC".into(), NETRC_PATH.into());
    b.dev_env.insert(
        "CARGO_CREDENTIAL_ALIAS_LUOTO".into(),
        format!("cargo:token-from-stdout echo {FEED_PLACEHOLDER}"),
    );
    b.dev_env.insert(
        "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS".into(),
        "luoto cargo:token".into(),
    );
}

/// GitHub Packages of `owners`, with binding `name` (a token: an App reads no packages):
/// the token on the owners' paths of every registry, for reads, and each registry's
/// downloads' redirect to its storage host.
fn compile_github_feeds(b: &mut Builder, name: &str, owners: &[String]) {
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
fn compile_azure_feeds(b: &mut Builder, feeds: &[azure::Feed]) {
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
    use luoto_shared::policy::{Decision, DenyReason, RequestInfo};

    const GATE: Option<Ipv4Addr> = Some(Ipv4Addr::new(10, 0, 0, 2));

    fn cfg(text: &str) -> EnvConfig {
        toml::from_str(text).unwrap()
    }

    /// The folder's remote `git@azure-fabrikam:v3/fabrikam/Apps/web-api`.
    fn alias() -> [(String, String); 1] {
        [("fabrikam".into(), "azure-fabrikam".into())]
    }

    fn decide(p: &Policy, host: &str, method: &str, path: &str) -> Decision {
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
        global.mute.push(luoto_shared::policy::Mute {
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
                "`luoto edit -e t` removes it",
                "`luoto revoke -e t '*'` removes it",
                "`luoto revoke -e t r1` removes it",
                "`luoto egress close -e t` removes it",
            ],
            "{:?}",
            held.left_out
        );
        // Nothing of the env's removes a luoto.toml's: `status` says it, `up` doesn't.
        assert_eq!(
            held.warnings,
            [
                "luoto.toml's rule for `cache.example.com` is left out: the organization \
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
    fn an_ssh_key_a_library_lends_that_the_baseline_leaves_out_names_the_library() {
        let global = crate::config::parse_global(
            "[library.work.credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\n",
        )
        .unwrap();
        let mut c = cfg("uses = [\"work\"]\n");
        crate::library::lend(&global, "t", &mut c).unwrap();
        c.baseline = crate::baseline::parse("tunnels = false\n").unwrap();
        let held = compile("t", &c, GATE, &[]).unwrap();
        let [line] = held.left_out.as_slice() else {
            panic!("{:?}", held.left_out);
        };
        for want in [
            "[credentials.ssh] of config.toml's [library.work] is left out",
            "it goes from [library.work], or `work` from the env's `uses` (`luoto edit -e t`)",
        ] {
            assert!(line.contains(want), "{want}: {line}");
        }
        assert!(!line.contains("`luoto edit -e t` removes it"), "{line}");
        assert!(!held.bindings.contains_key("ssh"));
    }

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
                "machine pkgs.dev.azure.com login luoto password luoto-placeholder",
                "machine acme.pkgs.visualstudio.com login luoto password luoto-placeholder",
                "machine contoso.pkgs.visualstudio.com login luoto password luoto-placeholder",
            ]
        );
        assert_eq!(c.dev_env["NETRC"], NETRC_PATH);
        assert_eq!(
            c.dev_env["CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS"],
            "luoto cargo:token"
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

    #[test]
    fn an_ssh_key_logs_in_to_its_hosts_and_their_remotes_stay_ssh() {
        let text = r#"
[credentials.ssh]
key = "op://v/ssh/private key?ssh-format=openssh"
hosts = ["github.com", "ssh.dev.azure.com", "git.example.com"]
host_keys = ["git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        assert_eq!(
            p.tunnel_rule("github.com", 22, Utc::now())
                .map(|r| r.id.as_str()),
            Some("ssh-github.com")
        );
        assert!(p.tunnel_rule("github.com", 443, Utc::now()).is_none());
        assert!(p.tunnel_rule("gitlab.com", 22, Utc::now()).is_none());
        let BindingSpec::SshAgent { key_ref, host_keys } = &c.bindings["ssh"] else {
            panic!("ssh binding")
        };
        assert_eq!(key_ref, "op://v/ssh/private key?ssh-format=openssh");
        assert_eq!(
            host_keys.len(),
            5,
            "three GitHub keys, Azure DevOps' and the extra one"
        );
        assert!(c.known_hosts.contains("ssh.dev.azure.com ssh-rsa AAAA"));
        assert!(
            c.known_hosts
                .lines()
                .any(|l| l.starts_with("git.example.com ssh-ed25519 ") && !l.ends_with(" x"))
        );
        assert!(
            !c.git_config.contains("git@github.com:"),
            "GitHub remotes stay SSH"
        );
        assert!(c.git_config.contains(
            "[url \"git@ssh.dev.azure.com:v3/fabrikam/\"]\n\tinsteadOf = \"fabrikam@vs-ssh.visualstudio.com:v3/fabrikam/\"\n"
        ));
        assert!(
            c.git_config
                .contains("\tinsteadOf = \"git@azure-fabrikam:v3/fabrikam/\"\n")
        );
        for bad in [
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = []\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"gitlab.com\"]\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\nhost_keys = [\"other.example ssh-ed25519 AAAA\"]\n",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn github_ssh_can_go_over_port_443() {
        let text = r#"
[credentials.ssh]
key = "op://v/ssh/key"
hosts = ["github.com", "ssh.dev.azure.com"]
github_port = 443
"#;
        let c = compile("t", &cfg(text), GATE, &[]).unwrap();
        let p = &c.policy;
        let now = Utc::now();
        assert_eq!(
            p.tunnel_rule("ssh.github.com", 443, now)
                .map(|r| r.id.as_str()),
            Some("ssh-ssh.github.com")
        );
        assert!(p.tunnel_rule("github.com", 22, now).is_none());
        assert!(p.tunnel_rule("ssh.github.com", 22, now).is_none());
        assert!(p.tunnel_rule("ssh.dev.azure.com", 22, now).is_some());
        let github: Vec<&str> = c
            .known_hosts
            .lines()
            .filter(|l| !l.starts_with("ssh.dev.azure.com "))
            .collect();
        assert_eq!(github.len(), 3, "{}", c.known_hosts);
        assert!(
            github
                .iter()
                .all(|l| l.starts_with("[ssh.github.com]:443 "))
        );
        let BindingSpec::SshAgent { host_keys, .. } = &c.bindings["ssh"] else {
            panic!("ssh binding")
        };
        assert_eq!(host_keys.len(), 4);
        assert!(c.git_config.contains(
            "[url \"ssh://git@ssh.github.com:443/\"]\n\tinsteadOf = \"git@github.com:\"\n\tinsteadOf = \"ssh://git@github.com/\"\n\tinsteadOf = \"ssh://git@github.com:22/\"\n"
        ));
        assert!(!c.git_config.contains("https://github.com/"));

        let port_22 =
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\ngithub_port = 22\n";
        let c = compile("t", &cfg(port_22), GATE, &[]).unwrap();
        assert!(c.policy.tunnel_rule("github.com", 22, now).is_some());
        assert!(!c.git_config.contains("ssh.github.com"));
        for bad in [
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"ssh.dev.azure.com\"]\ngithub_port = 443\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\ngithub_port = 2222\n",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
    }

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
    fn no_env_publishes_on_the_uis_port() {
        for ui in crate::names::ui_ports() {
            let err = compile("t", &cfg(&format!("ports = [5173, {ui}]")), GATE, &[])
                .err()
                .unwrap();
            assert!(err.to_string().contains("`luoto ui`'s"), "{err}");
        }
        assert!(compile("t", &cfg("ports = [5173]"), GATE, &[]).is_ok());
    }

    #[test]
    fn cas_are_trusted_for_the_hosts_they_name_and_config_tomls_for_every_host() {
        let corp = crate::trust::tests::ca_pem("Corp Internal CA");
        let mac = crate::trust::tests::ca_pem("Company Root");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mac.pem");
        std::fs::write(&file, &mac).unwrap();
        let env_ca =
            |hosts: &str| format!("[cas.corp]\nhosts = {hosts}\npem = \"\"\"\n{corp}\"\"\"\n");
        let mut c = cfg(&env_ca("[\"*.Corp.example\", \"nexus.tools.example\"]"));
        c.every_host_cas = vec![file.display().to_string()];
        let out = compile("t", &c, GATE, &[]).unwrap();
        let cas = &out.policy.upstream_cas;
        assert_eq!(
            cas.keys().map(String::as_str).collect::<Vec<_>>(),
            ["*", "*.corp.example", "nexus.tools.example"]
        );
        assert!(cas["*"].contains(mac.trim()) && !cas["*"].contains(corp.trim()));
        assert!(cas["*.corp.example"].contains(corp.trim()));
        // The dev container trusts each once.
        assert_eq!(out.trusted_cas.len(), 2);

        // Where the gate adds a credential, an env's CA could read it.
        let cred = format!(
            "{}\n[credentials.custom.api]\nhost = \"api.corp.example\"\nsecret = \"op://v/i/f\"\n",
            env_ca("[\"*.corp.example\"]")
        );
        let err = compile("t", &cfg(&cred), GATE, &[]).err().unwrap();
        assert!(
            err.to_string()
                .contains("api.corp.example, where the gate adds"),
            "{err}"
        );
        for (text, why) in [
            (env_ca("[\"*.com\"]"), "others can hold"),
            (env_ca("[]"), "name the hosts"),
            (
                "[cas.corp]\nhosts = [\"a.example\"]\npem = \"x\"\nfile = \"/x.pem\"\n".to_string(),
                "one of them",
            ),
        ] {
            let err = compile("t", &cfg(&text), GATE, &[]).err().unwrap();
            assert!(err.to_string().contains(why), "{text}: {err}");
        }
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
                    .contains("`luoto revoke -e t r1` removes it"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_rules_ca_is_trusted_for_its_host_and_never_a_projects() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("internal.pem");
        std::fs::write(
            &ca,
            "-----BEGIN PRIVATE KEY-----\nKKKK\n-----END PRIVATE KEY-----\n\
             -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let rule = |id: &str| {
            format!(
                // A literal string: a Windows path's backslashes are no escapes.
                "[[allow]]\nid = \"{id}\"\nhost = \"API.internal\"\nca = '{}'",
                ca.display()
            )
        };
        let c = compile("t", &cfg(&rule("r1")), GATE, &[]).unwrap();
        let held = &c.policy.upstream_cas["api.internal"];
        assert!(
            held.contains("BEGIN CERTIFICATE") && !held.contains("KEY"),
            "{held}"
        );
        let err = compile("t", &cfg(&rule("project-r1")), GATE, &[])
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("a project can't name a CA"),
            "{err}"
        );
        let gone = cfg(&rule("r1").replace("internal.pem", "missing.pem"));
        assert!(compile("t", &gone, GATE, &[]).is_err());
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
        let json = luoto_shared::policy::JsonBody::parse(fetch.as_bytes()).unwrap();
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
        let url =
            luoto_shared::policy::JsonBody::parse(br#"{"tools":[{"url_context":{}}]}"#).unwrap();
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
            }

            let write = compiled("write = true");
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

    const SUB: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";

    #[test]
    fn azure_reaches_its_subscriptions_with_the_arm_token_in_any_case() {
        let text = format!("[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n");
        let c = compile("t", &cfg(&text), GATE, &[]).unwrap();
        let p = &c.policy;
        let allowed = |method: &str, path: &str| {
            matches!(
                decide(p, "management.azure.com", method, path),
                Decision::Allow { .. }
            )
        };
        let bound = |p: &Policy, method: &str, path: &str| -> Vec<String> {
            p.injections_for(method, "management.azure.com", 443, path)
                .iter()
                .map(|i| i.binding.clone())
                .collect()
        };
        let rg = format!("/subscriptions/{SUB}/resourceGroups/rg");
        for (method, path) in [
            ("GET", "/subscriptions".to_string()),
            ("GET", "/tenants".into()),
            ("GET", "/providers".into()),
            ("GET", "/providers/Microsoft.Compute".into()),
            ("GET", format!("/subscriptions/{SUB}")),
            ("GET", rg.clone()),
            ("GET", rg.to_uppercase()),
            ("HEAD", rg.clone()),
            ("OPTIONS", rg.clone()),
        ] {
            assert!(allowed(method, &path), "{method} {path}");
            assert_eq!(bound(p, method, &path), ["azure-arm"], "{method} {path}");
        }
        // Read: no writes, and nothing outside the subscriptions and the lists beside them.
        let other = "/subscriptions/11111111-2222-3333-4444-555555555555";
        for (method, path) in [
            ("PUT", rg.clone()),
            (
                "POST",
                format!("{rg}/providers/Microsoft.Storage/storageAccounts/a/listKeys"),
            ),
            ("DELETE", rg.clone()),
            ("POST", "/subscriptions".into()),
            (
                "PUT",
                "/providers/Microsoft.Management/managementGroups/x".into(),
            ),
            (
                "GET",
                "/providers/Microsoft.Management/managementGroups/x".into(),
            ),
            ("GET", "/providers/Microsoft.Compute/operations".into()),
            ("GET", format!("{other}/resourceGroups")),
        ] {
            assert!(!allowed(method, &path), "{method} {path}");
            assert!(bound(p, method, &path).is_empty(), "{method} {path}");
        }

        // A rule of yours (or an approved request) that allows a write there gets no token
        // with it; the client's own is stripped all the same.
        let yours = cfg(&format!(
            "{text}[[allow]]\nhost = \"management.azure.com\"\naccess = \"write\"\n"
        ));
        let c = compile("t", &yours, GATE, &[]).unwrap();
        assert!(matches!(
            decide(&c.policy, "management.azure.com", "PUT", &rg),
            Decision::Allow { .. }
        ));
        assert!(bound(&c.policy, "PUT", &rg).is_empty());
        assert!(c.policy.is_credentialed_host("management.azure.com"));

        let write = cfg(&format!("{text}access = \"write\"\n"));
        let c = compile("t", &write, GATE, &[]).unwrap();
        assert!(matches!(
            decide(&c.policy, "management.azure.com", "PUT", &rg),
            Decision::Allow { .. }
        ));
        assert_eq!(bound(&c.policy, "PUT", &rg), ["azure-arm"]);
        assert!(!matches!(
            decide(&c.policy, "management.azure.com", "PUT", "/subscriptions"),
            Decision::Allow { .. }
        ));
        assert!(bound(&c.policy, "POST", "/subscriptions").is_empty());
        assert!(c.warnings.iter().any(|w| w.contains("your own az login")));
    }

    #[test]
    fn azure_data_planes_are_exact_hosts_with_their_own_audience() {
        let text = format!(
            r#"
[credentials.azure]
subscriptions = ["{SUB}"]
key_vaults = ["KV-Prod"]
storage_accounts = ["acct"]
graph = true
"#
        );
        let c = compile("t", &cfg(&text), GATE, &[]).unwrap();
        let p = &c.policy;
        let binding = |host: &str| -> Vec<String> {
            p.injections_for("GET", host, 443, "/x")
                .iter()
                .map(|i| i.binding.clone())
                .collect()
        };
        assert_eq!(binding("kv-prod.vault.azure.net"), ["azure-keyvault"]);
        for service in STORAGE_SERVICES {
            assert_eq!(
                binding(&format!("acct.{service}.core.windows.net")),
                ["azure-storage"]
            );
        }
        assert_eq!(binding("graph.microsoft.com"), ["azure-graph"]);
        assert!(binding("other.vault.azure.net").is_empty());
        for i in &p.injections {
            assert!(!i.host.contains('*'), "{}", i.host);
        }
        for r in p.rules.iter().filter(|r| r.origin == "azure") {
            assert!(!r.rule.host.contains('*'), "{}", r.rule.host);
        }
        // Graph stays read-only whatever `access` says.
        let w = cfg(&format!("{text}access = \"write\"\n"));
        let w = compile("t", &w, GATE, &[]).unwrap();
        for (host, method, allowed) in [
            ("kv-prod.vault.azure.net", "POST", true),
            ("acct.blob.core.windows.net", "PUT", true),
            ("graph.microsoft.com", "GET", true),
            ("graph.microsoft.com", "POST", false),
        ] {
            let d = decide(&w.policy, host, method, "/x");
            assert_eq!(
                matches!(d, Decision::Allow { .. }),
                allowed,
                "{method} {host}"
            );
            let tokens = w.policy.injections_for(method, host, 443, "/x").len();
            assert_eq!(tokens, usize::from(allowed), "{method} {host}");
        }
        assert!(matches!(
            decide(p, "kv-prod.vault.azure.net", "POST", "/keys/k/decrypt"),
            Decision::Deny(DenyReason::MethodNotAllowed { .. })
        ));
        // Under read, the data planes' tokens go on reads only, whatever else allows a write.
        for host in ["kv-prod.vault.azure.net", "acct.blob.core.windows.net"] {
            assert_eq!(p.injections_for("GET", host, 443, "/x").len(), 1, "{host}");
            assert!(
                p.injections_for("PUT", host, 443, "/x").is_empty(),
                "{host}"
            );
        }

        let audiences = &p.azure.as_ref().unwrap().audiences;
        assert_eq!(audiences.keys().copied().collect::<Vec<_>>(), Audience::ALL);
        for (aud, binding) in audiences {
            assert_eq!(
                c.bindings[binding],
                BindingSpec::Static {
                    secret_ref: format!("azcli:{}", aud.resource())
                }
            );
        }
        assert_eq!(c.dev_env["ARM_USE_MSI"], "true");
        assert_eq!(c.dev_env["AZURE_SUBSCRIPTION_ID"], SUB);
        assert!(!c.dev_env.contains_key("AZURE_TENANT_ID"));

        // Only the audiences it names.
        let arm = compile(
            "t",
            &cfg(&format!(
                "[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n"
            )),
            GATE,
            &[],
        )
        .unwrap();
        let audiences = &arm.policy.azure.as_ref().unwrap().audiences;
        assert_eq!(
            audiences.keys().copied().collect::<Vec<_>>(),
            [Audience::Arm]
        );
        assert_eq!(arm.bindings.len(), 1);
    }

    #[test]
    fn a_service_principal_is_minted_in_the_vault_from_its_secret() {
        let text = format!(
            r#"
[credentials.azure]
subscriptions = ["{SUB}"]
tenant = "contoso.onmicrosoft.com"
client_id = "11111111-2222-3333-4444-555555555555"
client_secret = "op://Dev/sp/secret"
key_vaults = ["kv1"]
"#
        );
        let c = compile("t", &cfg(&text), GATE, &[]).unwrap();
        for (binding, audience) in [
            ("azure-arm", "https://management.azure.com/"),
            ("azure-keyvault", "https://vault.azure.net"),
        ] {
            assert_eq!(
                c.bindings[binding],
                BindingSpec::AzureServicePrincipal {
                    tenant: "contoso.onmicrosoft.com".into(),
                    client_id: "11111111-2222-3333-4444-555555555555".into(),
                    secret_ref: "op://Dev/sp/secret".into(),
                    audience: audience.into(),
                }
            );
        }
        assert_eq!(
            c.vault_refs().into_iter().collect::<Vec<_>>(),
            ["op://Dev/sp/secret"]
        );
        assert_eq!(c.dev_env["ARM_TENANT_ID"], "contoso.onmicrosoft.com");
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);

        // With your own login, the tenant goes to `az`.
        let mine = format!(
            "[credentials.azure]\nsubscriptions = [\"{SUB}\"]\ntenant = \"contoso.onmicrosoft.com\"\n"
        );
        let c = compile("t", &cfg(&mine), GATE, &[]).unwrap();
        assert_eq!(
            c.bindings["azure-arm"].secret_ref(),
            "azcli:https://management.azure.com/?tenant=contoso.onmicrosoft.com"
        );
        for r in c.vault_refs() {
            crate::secrets::check_vault_ref(&r).unwrap();
        }
    }

    #[test]
    fn azure_keeps_access_control_and_deployments_shut_unless_asked() {
        let decide_with = |extra: &str, method: &str, path: &str| {
            let text = format!("[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n{extra}");
            let c = compile("t", &cfg(&text), GATE, &[]).unwrap();
            decide(&c.policy, "management.azure.com", method, path)
        };
        let explicit = |d: &Decision| matches!(d, Decision::Deny(DenyReason::Explicit { .. }));
        let allowed = |d: &Decision| matches!(d, Decision::Allow { .. });
        let guid = "00000000-0000-0000-0000-000000000001";
        let sub = format!("/subscriptions/{SUB}");
        let rg = format!("{sub}/resourceGroups/rg");
        let mg = "/providers/Microsoft.Management/managementGroups/mg";
        let auth = "providers/Microsoft.Authorization";
        // In the subscription, which write opens: shut unless `role_assignments = true`.
        let access_control = [
            ("PUT", format!("{sub}/{auth}/roleAssignments/{guid}")),
            (
                "PUT",
                format!("{rg}/providers/microsoft.authorization/ROLEASSIGNMENTS/{guid}"),
            ),
            (
                "DELETE",
                format!(
                    "{rg}/providers/Microsoft.Storage/storageAccounts/s/{auth}/roleAssignments/{guid}"
                ),
            ),
            ("PUT", format!("{sub}/{auth}/roleDefinitions/{guid}")),
            (
                "PUT",
                format!("{sub}/{auth}/roleAssignmentScheduleRequests/{guid}"),
            ),
            (
                "PUT",
                format!("{rg}/{auth}/roleEligibilityScheduleRequests/{guid}"),
            ),
            (
                "PATCH",
                format!("{sub}/{auth}/roleManagementPolicies/{guid}"),
            ),
            (
                "PUT",
                format!("{sub}/{auth}/roleManagementPolicyAssignments/{guid}"),
            ),
            (
                "PUT",
                format!(
                    "{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id/federatedIdentityCredentials/gh"
                ),
            ),
            (
                "PUT",
                format!("{sub}/providers/Microsoft.ManagedServices/registrationDefinitions/{guid}"),
            ),
            (
                "PUT",
                format!("{sub}/providers/Microsoft.ManagedServices/registrationAssignments/{guid}"),
            ),
            (
                "PUT",
                format!("{rg}/providers/Microsoft.KeyVault/vaults/kv/accessPolicies/add"),
            ),
        ];
        // Outside the subscriptions, which no write reaches anyway: shut whatever allows them.
        let outside = [
            ("POST", format!("/{auth}/elevateAccess")),
            ("PUT", format!("/{auth}/roleAssignments/{guid}")),
            ("PUT", format!("{mg}/{auth}/roleAssignments/{guid}")),
            ("PUT", format!("{mg}/{auth}/roleDefinitions/{guid}")),
        ];
        let deployments = [
            (
                "PUT",
                format!("{rg}/providers/Microsoft.Resources/deployments/d"),
            ),
            (
                "POST",
                format!("{sub}/providers/Microsoft.Resources/deployments/d/validate"),
            ),
            (
                "PUT",
                format!("{rg}/providers/Microsoft.Resources/deploymentScripts/s"),
            ),
            (
                "PUT",
                format!("{sub}/providers/Microsoft.Resources/deploymentStacks/s"),
            ),
            (
                "PUT",
                format!("{mg}/providers/Microsoft.Resources/deployments/d"),
            ),
        ];
        let write = "access = \"write\"\n";
        // Under read too: a rule of yours or an approved request can't open them.
        let your_rule = "[[allow]]\nhost = \"management.azure.com\"\naccess = \"write\"\n";
        for (method, path) in access_control.iter().chain(&outside).chain(&deployments) {
            for extra in [write, your_rule] {
                let d = decide_with(extra, method, path);
                assert!(explicit(&d), "{extra}: {method} {path}: {d:?}");
            }
        }
        let opened = format!("{write}role_assignments = true\n");
        for (method, path) in &access_control {
            assert!(
                allowed(&decide_with(&opened, method, path)),
                "{method} {path}"
            );
        }
        for (method, path) in &outside {
            assert!(
                !explicit(&decide_with(&opened, method, path)),
                "{method} {path}"
            );
        }
        let opened = format!("{write}deployments = true\n");
        for (method, path) in &deployments[..4] {
            assert!(
                allowed(&decide_with(&opened, method, path)),
                "{method} {path}"
            );
        }
        // One opens the other's paths no more than before.
        assert!(explicit(&decide_with(&opened, "PUT", &access_control[0].1)));
        // Reading them, and every other write, stay as `access` says.
        for (method, path) in [
            ("GET", access_control[0].1.clone()),
            ("GET", deployments[0].1.clone()),
            ("PUT", rg.clone()),
            (
                "PUT",
                format!("{rg}/providers/Microsoft.Storage/storageAccounts/s"),
            ),
            (
                "PUT",
                format!("{rg}/providers/Microsoft.KeyVault/vaults/kv"),
            ),
        ] {
            assert!(
                allowed(&decide_with(write, method, &path)),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn azure_names_cannot_reach_another_host() {
        for extra in [
            "key_vaults = [\"evil.example/x\"]",
            "key_vaults = [\"*\"]",
            "storage_accounts = [\"acct.blob.core.windows.net\"]",
            "storage_accounts = [\"evil.example#\"]",
        ] {
            let text = format!("[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n{extra}\n");
            assert!(compile("t", &cfg(&text), GATE, &[]).is_err(), "{extra}");
        }
    }

    #[test]
    fn azcli_refs_are_only_the_azure_credentials_own() {
        let azure = format!("[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n");
        let arm = "azcli:https://management.azure.com/";
        for (extra, why) in [
            (
                format!("[sandbox_secrets]\nARM_TOKEN = \"{arm}\"\n"),
                "sandbox_secrets.ARM_TOKEN",
            ),
            (
                format!("[credentials.custom.x]\nhost = \"api.example.com\"\nsecret = \"{arm}\"\n"),
                "credential `custom.x`",
            ),
            (
                format!("[credentials.github]\ntoken = \"{arm}\"\nrepos = [\"o/r\"]\n"),
                "credential `github`",
            ),
        ] {
            for text in [extra.clone(), format!("{azure}{extra}")] {
                let e = compile("t", &cfg(&text), GATE, &[]).err().expect(&text);
                assert!(e.to_string().contains(why), "{e}");
            }
        }
        // A service principal's secret is yours to name, never an az token.
        let sp = format!(
            "{azure}tenant = \"contoso.onmicrosoft.com\"\n\
             client_id = \"11111111-2222-3333-4444-555555555555\"\nclient_secret = \"{arm}\"\n"
        );
        let e = compile("t", &cfg(&sp), GATE, &[]).err().unwrap();
        assert!(e.to_string().contains("credential `azure-arm`"), "{e}");
        assert!(compile("t", &cfg(&azure), GATE, &[]).is_ok());
    }

    #[test]
    fn the_tenant_comes_from_the_config_or_the_az_token() {
        let azure = format!("[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n");
        let c = compile("t", &cfg(&azure), GATE, &[]).unwrap();
        assert_eq!(
            c.tenant_from.as_deref(),
            Some("azcli:https://management.azure.com/")
        );
        assert!(!c.dev_env.contains_key("ARM_TENANT_ID"));
        let named = format!("{azure}tenant = \"contoso.onmicrosoft.com\"\n");
        let c = compile("t", &cfg(&named), GATE, &[]).unwrap();
        assert_eq!(c.tenant_from, None);
        assert_eq!(c.dev_env["AZURE_TENANT_ID"], "contoso.onmicrosoft.com");
        let none = compile("t", &EnvConfig::default(), GATE, &[]).unwrap();
        assert_eq!(none.tenant_from, None);
    }

    #[test]
    fn config_toml_carries_no_credentials() {
        let e = crate::config::parse_global(&format!(
            "[credentials.azure]\nsubscriptions = [\"{SUB}\"]\n"
        ))
        .unwrap_err();
        assert!(format!("{e:#}").contains("envs/<env>.toml"), "{e:#}");
        for source in [
            "[sources.op]\nmode = \"service-account\"\nservice_account_token = \"azcli:https://management.azure.com/\"",
            "[sources.vault]\naddr = \"https://bao\"\ntoken = \"azcli:https://vault.azure.net\"",
        ] {
            let e = crate::config::parse_global(source).unwrap_err();
            assert!(e.to_string().contains("azcli:"), "{e}");
        }
        assert!(
            crate::config::parse_global("[sources.vault]\naddr = \"x\"\ntoken = \"env:T\"").is_ok()
        );
    }
}

#[cfg(test)]
#[path = "compile_props.rs"]
mod props;

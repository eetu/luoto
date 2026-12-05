//! Host-side configuration: the global `config.toml` and one `envs/<name>.toml` per env.
//! Env files are meant to be read and edited by hand; CLI edits go through toml_edit so
//! comments and ordering survive.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use luoto_shared::policy::{AccessLevel, Deny, Mute, Rule};
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::paths::Paths;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GlobalConfig {
    /// The config format (`format.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// `podman`, `docker` or `container` (Apple's), or a path to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Podman connection / Docker context to use (e.g. the dedicated `luoto` machine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Stop an env after this long with nothing running in it (`30m`, `2h`, `off`); default
    /// 30 minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_stop: Option<String>,
    /// `luoto prune --envs` removes envs not used for this long (`30d`, `12h`); default 30
    /// days. Its `--older-than` takes precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prune_after: Option<String>,
    /// Forward each port an env listens on to localhost here (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_forward: Option<bool>,
    /// Desktop notifications for access requests and the first denial at each host (default
    /// true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notifications: Option<bool>,
    /// gVisor's `runsc` inside the runtime, which dev containers run on; set by `luoto setup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gvisor: Option<String>,
    /// Run locally built images with this tag (`dev`) instead of the ones this release pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<String>,
    /// Login shell of the dev user in every env (`fish`, `zsh`, `bash`, …); default: the
    /// host's own login shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// Whether the dev user may become root in every env (default true); an env's own `sudo`
    /// and its luoto.toml's `false` take precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo: Option<bool>,
    /// Editor `luoto open` launches (`zed`, `code`, `cursor`, `ssh`); default: the first one
    /// installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
    /// Default toolchains for every env (mise `[tools]` syntax); an env's `[tools]` and the
    /// project's own version files take precedence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, toml::Value>,
    /// Installed in every env on `up`, before the env's own `[deps]`.
    #[serde(default, skip_serializing_if = "is_default")]
    pub deps: Deps,
    /// Default options for agents (`[agents.claude] model = "opus"`), wherever an env has
    /// the agent; its luoto.toml and its own config take precedence. Adds no agent to an env.
    #[serde(default, skip_serializing_if = "Agents::is_empty")]
    pub agents: Agents,
    /// Denies for every env, under each env's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<Deny>,
    /// Mutes for every env, beside each env's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mute: Vec<Mute>,
    /// PEM files of CAs every env trusts for every host, besides the public roots: a company
    /// network's that inspects TLS, roots this Mac trusts (`luoto setup` offers them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas: Vec<String>,
    /// Refused, with where credentials go instead ([`env_only`]).
    #[serde(
        rename = "credentials",
        default,
        skip_serializing,
        deserialize_with = "env_only"
    )]
    _credentials: (),
    /// Refused: egress opens per env ([`open_per_env`]).
    #[serde(
        rename = "egress",
        default,
        skip_serializing,
        deserialize_with = "open_per_env"
    )]
    _egress: (),
    /// Refused: a workspace is one env's ([`workspace_per_env`]).
    #[serde(
        rename = "workspace",
        default,
        skip_serializing,
        deserialize_with = "workspace_per_env"
    )]
    _workspace: (),
    #[serde(default)]
    pub sources: Sources,
    /// Credentials kept once here, lent to each env that names them in `uses` (`library.rs`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub library: BTreeMap<String, Library>,
}

/// `[library.<name>]` in config.toml: what an env that `uses` it gets under its own.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Library {
    #[serde(default, skip_serializing_if = "is_default")]
    pub credentials: Credentials,
}

/// `[workspace]` in config.toml: where an env's files come from and go is that env's own.
fn workspace_per_env<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "a workspace is one env's: `dangerously_pull_on_stop` is set per env (`luoto pull \
         --on-stop on -e <env>`), not in config.toml",
    ))
}

/// `[credentials.*]` in config.toml. Each env names its own, so none reaches an account it
/// doesn't name.
fn env_only<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "credentials go in each env's own file (envs/<env>.toml), or in config.toml under \
         [library.<name>.credentials] for the envs whose `uses` names it",
    ))
}

/// `[egress]` in config.toml: open egress is one env's, for a while.
fn open_per_env<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "egress opens for one env at a time (`luoto egress open -e <env>`), not in config.toml",
    ))
}

impl GlobalConfig {
    /// The mutes an env with config `cfg` has: these and its own (a luoto.toml has none).
    pub fn mutes_for(&self, cfg: &EnvConfig) -> Vec<Mute> {
        self.mute.iter().chain(&cfg.mute).cloned().collect()
    }

    /// Put these denies, mutes, CAs and `[deps]` under an env's, each deny noting where it
    /// came from.
    pub fn layer_under(&self, cfg: &mut EnvConfig) {
        cfg.deps = crate::deps::merged(&self.deps, &cfg.deps);
        let mut deny: Vec<Deny> = self
            .deny
            .iter()
            .map(|d| Deny {
                note: Some(match &d.note {
                    Some(n) => format!("config.toml: {n}"),
                    None => "config.toml".into(),
                }),
                ..d.clone()
            })
            .collect();
        deny.append(&mut cfg.deny);
        cfg.deny = deny;
        cfg.mute = self.mutes_for(cfg);
        cfg.every_host_cas = self.cas.clone();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    #[serde(default)]
    pub op: OpSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OpSource {
    /// `desktop` (biometric unlock through the 1Password app) or `service-account`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Ref to the service account token, e.g. `keyring:luoto/op-sa`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSource {
    pub addr: String,
    /// Ref to a token, e.g. `keyring:luoto/vault` or `env:VAULT_TOKEN`.
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Extra software for the dev container, installed inside the sandbox on `up`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Deps {
    /// Packages for the image's package manager (apt, apk or dnf).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system: Vec<String>,
    /// Shell commands run as the dev user in their home after packages and toolchains;
    /// rerun when `[deps]` changes, so keep them safe to repeat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run: Vec<String>,
    /// Extra hosts readable only while deps and toolchains install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// What an env's own file drops of what config.toml and its accepted luoto.toml give it:
/// `-name` in its `presets`, `agents` and `[deps]` lists, taken out of them as it loads
/// (`EnvFile::parse`) and applied once the layers are merged (`env::layered`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Drops {
    pub presets: Vec<String>,
    pub agents: Vec<String>,
    pub system: Vec<String>,
    pub run: Vec<String>,
    pub hosts: Vec<String>,
}

impl Drops {
    /// Take the `-name` entries out of `cfg`'s own lists.
    fn take(cfg: &mut EnvConfig) -> Result<Drops> {
        fn split(key: &str, list: &mut Vec<String>) -> Result<Vec<String>> {
            let (drops, keep): (Vec<String>, Vec<String>) =
                list.drain(..).partition(|n| n.starts_with('-'));
            *list = keep;
            let drops: Vec<String> = drops.iter().map(|n| n[1..].trim().to_string()).collect();
            for d in &drops {
                if d.is_empty() {
                    bail!("{key}: `-` names nothing to drop");
                }
                if list.contains(d) {
                    bail!("{key}: `{d}` both added and dropped (`-{d}`)");
                }
            }
            Ok(drops)
        }
        if let Some((n, _)) = cfg
            .agents
            .0
            .iter()
            .find(|(n, o)| n.starts_with('-') && !o.is_empty())
        {
            bail!("agents.{n}: a drop takes no options");
        }
        let mut agents: Vec<String> = cfg.agents.names().cloned().collect();
        let dropped_agents = split("agents", &mut agents)?;
        cfg.agents.0.retain(|(n, _)| !n.starts_with('-'));
        let drops = Drops {
            presets: split("presets", &mut cfg.presets)?,
            agents: dropped_agents,
            system: split("deps.system", &mut cfg.deps.system)?,
            run: split("deps.run", &mut cfg.deps.run)?,
            hosts: split("deps.hosts", &mut cfg.deps.hosts)?,
        };
        if let Some(p) = drops
            .presets
            .iter()
            .find(|p| luoto_shared::presets::get(p).is_none())
        {
            bail!("presets: `-{p}` drops no preset luoto has");
        }
        if let Some(a) = drops
            .agents
            .iter()
            .find(|a| luoto_shared::profiles::agent(a).is_none())
        {
            bail!("agents: `-{a}` drops no agent luoto has");
        }
        Ok(drops)
    }

    /// Drop what these name from `cfg`, its layers merged.
    pub fn apply(&self, cfg: &mut EnvConfig) {
        let keep = |list: &mut Vec<String>, drops: &[String]| list.retain(|n| !drops.contains(n));
        keep(&mut cfg.presets, &self.presets);
        cfg.agents.0.retain(|(n, _)| !self.agents.contains(n));
        keep(&mut cfg.deps.system, &self.system);
        keep(&mut cfg.deps.run, &self.run);
        keep(&mut cfg.deps.hosts, &self.hosts);
    }

    pub fn is_empty(&self) -> bool {
        *self == Drops::default()
    }

    /// What these drop, as the env's file writes it (`-npm`).
    pub fn names(&self) -> Vec<String> {
        [
            &self.presets,
            &self.agents,
            &self.system,
            &self.run,
            &self.hosts,
        ]
        .into_iter()
        .flatten()
        .map(|n| format!("-{n}"))
        .collect()
    }
}

/// Refuse a drop (`-name`) in `file`, which isn't an env's own: only that file has layers
/// under it.
pub fn no_drops<'a>(
    file: &str,
    lists: impl IntoIterator<Item = (&'a str, &'a Vec<String>)>,
) -> Result<()> {
    for (key, list) in lists {
        if let Some(d) = list.iter().find(|n| n.starts_with('-')) {
            bail!(
                "{file}: `{}` in {key} drops what a layer under it gives, which only an env's \
                 own file (envs/<env>.toml) does",
                crate::text::display(d)
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    /// The project's host folder (absolute), copied into the env's workspace volume on the
    /// first `up`; `luoto pull` writes back to it. An env has this or `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// A remote cloned into `/workspace` inside the env, through the gate, on the first `up`
    /// (`repos::clone_workspace`): the env has nothing on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The branch that clone checks out (default: the remote's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Repositories beside the folder, each at `/workspace/<name>` (`repos.rs`), over the
    /// accepted luoto.toml's of the same name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, Repo>,
    /// Every stop of the env first pulls its files into its folder (and its folder repos'),
    /// with nobody reviewing them (`autopull.rs`). Only this file sets it (`luoto pull
    /// --on-stop`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dangerously_pull_on_stop: bool,
}

impl Workspace {
    /// Whether `path` in the env (`/workspace` or `/workspace/<repo>`) was copied in from a
    /// folder of this machine, which a pull writes back to.
    pub fn folder_of(&self, path: &str) -> bool {
        match path.strip_prefix("/workspace/") {
            Some(name) => self.repos.get(name).is_some_and(|r| r.dir.is_some()),
            None => self.dir.is_some(),
        }
    }

    /// Whether a pull has a folder of this machine to write: the env's own, or a repo's.
    pub fn has_folder(&self) -> bool {
        self.dir.is_some() || self.repos.values().any(|r| r.dir.is_some())
    }
}

/// A repository in the workspace: a host folder copied in, or a remote cloned in the env.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    /// A host folder (absolute), copied in on the env's next `up`; `luoto pull` writes back
    /// to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// A remote cloned inside the env, through the gate, on its next `up`: `owner/repo` on
    /// GitHub, an `https://` or `ssh://` URL, or `user@host:path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The branch a clone checks out (default: the remote's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// OCI runtime for the dev container (e.g. `runsc` for gVisor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_runtime: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GithubCred {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<u64>,
    /// Ref to the App private key (PEM), e.g. `op://Dev/luoto-gh-app/private key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Ref to a fine-grained PAT, instead of an App.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// `owner/repo` the env may read and write: push (protected branches refused) and pull
    /// requests.
    #[serde(default)]
    pub repos: Vec<String>,
    /// `owner/repo` the env may only fetch and read (a private one needs it here).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_repos: Vec<String>,
    #[serde(default)]
    pub permissions: BTreeMap<String, String>,
    #[serde(default = "default_protected")]
    pub protected_branches: Vec<String>,
    #[serde(default = "default_mutations")]
    pub graphql_mutations: Vec<String>,
    #[serde(default)]
    pub allow_tags: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// Owners whose GitHub Packages (npm, Maven, NuGet, RubyGems) the env installs from, with
    /// `token` (a classic token with `read:packages`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds: Vec<String>,
}

fn default_protected() -> Vec<String> {
    vec!["main".into(), "master".into()]
}

fn default_mutations() -> Vec<String> {
    vec!["createPullRequest".into(), "updatePullRequest".into()]
}

/// Git over SSH: the private key the vault signs logins with, as the env's ssh-agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SshCred {
    /// Ref to the private key in OpenSSH format (`op://…/private key?ssh-format=openssh`).
    pub key: String,
    /// Hosts it logs in to, on port 22: `github.com`, `ssh.dev.azure.com` (keys pinned), or
    /// others with their `host_keys`.
    pub hosts: Vec<String>,
    /// Host keys for other hosts, as `known_hosts` lines (`host algorithm base64`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_keys: Vec<String>,
    /// 443: GitHub's SSH goes to `ssh.github.com:443`, for networks that block port 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_port: Option<u16>,
}

/// Azure DevOps git repositories over HTTPS, with a PAT the gate adds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AzureDevopsCred {
    /// Ref to a PAT with Code (Read & write) in the repos' organization, Packaging (Read) in
    /// the feeds'.
    pub token: String,
    /// `org/project/repo` (or a clone URL) the env may fetch and push.
    #[serde(default)]
    pub repos: Vec<String>,
    /// Repos the env may only fetch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_repos: Vec<String>,
    /// Package feeds the env installs from: `org/project/feed`, `org/feed` or a feed URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds: Vec<String>,
    #[serde(default = "default_protected")]
    pub protected_branches: Vec<String>,
    #[serde(default)]
    pub allow_tags: bool,
}

/// Azure Resource Manager and the data planes listed, as a managed identity: the gate answers
/// IMDS in the env with placeholder tokens and adds the real ones on these hosts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AzureCred {
    /// Subscription IDs whose Resource Manager paths the env may reach.
    pub subscriptions: Vec<String>,
    /// `read` (GET, HEAD, OPTIONS) or `write` (every method), on Resource Manager and the
    /// data planes.
    #[serde(default = "read_access")]
    pub access: AccessLevel,
    /// Tenant ID or domain: required with a service principal; else `az`'s current tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Key vault names whose data plane (`<name>.vault.azure.net`) the env may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_vaults: Vec<String>,
    /// Storage account names whose blob, queue, table, file and dfs hosts the env may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_accounts: Vec<String>,
    /// Microsoft Graph, read-only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub graph: bool,
    /// Under `access = "write"`, also what gives someone access: role assignments and
    /// definitions, PIM requests and policies, federated identity credentials, Lighthouse
    /// delegations, key vault access policies and `elevateAccess`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub role_assignments: bool,
    /// Under `access = "write"`, also template deployments, deployment scripts and deployment
    /// stacks, which act with all of the identity's roles, beyond `subscriptions` too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deployments: bool,
    /// A service principal's application ID, as the token source in place of `az` on this
    /// machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Ref to its client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

fn read_access() -> AccessLevel {
    AccessLevel::Read
}

/// Git over HTTPS on any other host (GitLab, Forgejo, Gitea, Bitbucket, GitHub Enterprise
/// Server): a token the gate adds to the listed repos' git requests as basic auth, and the
/// push guard on them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct GitCred {
    /// `git.example.com`, or `git.example.com:3000` for another port.
    pub host: String,
    /// Ref to the token; none for public repos it only fetches (`read_repos`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The user name sent with the token (GitLab takes `oauth2`; Forgejo and Gitea, the
    /// token's owner).
    #[serde(default = "default_git_user")]
    pub username: String,
    /// Repository paths as their URLs write them (`group/sub/repo`) the env may fetch and push.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    /// Repository paths the env may only fetch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_repos: Vec<String>,
    #[serde(default = "default_protected")]
    pub protected_branches: Vec<String>,
    #[serde(default)]
    pub allow_tags: bool,
    /// The host is on a private network (its addresses are private), as self-hosted ones are.
    #[serde(default)]
    pub private: bool,
    /// A CA certificate (PEM file on this machine) the host's TLS certificate is signed by,
    /// for a host with an internal CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// The host's package feeds the env installs from, as the paths their packages are under
    /// (`/api/packages/<owner>` on Gitea and Forgejo, `/api/v4/projects/<ID>` on GitLab).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds: Vec<String>,
    /// Exact hosts the feeds' downloads redirect to (the instance's object storage), which
    /// the env then reaches only at the URL a feed sent it to; `ca` covers them too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_hosts: Vec<String>,
}

fn default_git_user() -> String {
    "oauth2".into()
}

/// A custom header credential for any API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CustomCred {
    pub host: String,
    pub secret: String,
    #[serde(default = "default_header")]
    pub header: String,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub write: bool,
    /// Env vars set in the sandbox with placeholder values (`NAME = "placeholder"`).
    #[serde(default)]
    pub placeholder_env: BTreeMap<String, String>,
}

fn default_header() -> String {
    "authorization".into()
}

fn default_format() -> String {
    "Bearer {secret}".into()
}

/// `[credentials.github]`, or `[[credentials.github]]` once per account: a token or an App
/// installation reaches one owner's repos.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GithubCreds(pub Vec<GithubCred>);

impl GithubCreds {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether one of them lists `owner/repo`, to write (`write`) or at all.
    pub fn covers(&self, repo: &str, write: bool) -> bool {
        self.0.iter().any(|c| {
            c.repos
                .iter()
                .chain(c.read_repos.iter().filter(|_| !write))
                .any(|r| r.eq_ignore_ascii_case(repo))
        })
    }
}

impl Serialize for GithubCreds {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [one] => one.serialize(s),
            many => many.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for GithubCreds {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = GithubCreds;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a [credentials.github] table, or [[credentials.github]] tables")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                m: A,
            ) -> Result<GithubCreds, A::Error> {
                Ok(GithubCreds(vec![GithubCred::deserialize(
                    MapAccessDeserializer::new(m),
                )?]))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                s: A,
            ) -> Result<GithubCreds, A::Error> {
                Ok(GithubCreds(Vec::deserialize(SeqAccessDeserializer::new(
                    s,
                ))?))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Credentials {
    #[serde(default, skip_serializing_if = "GithubCreds::is_empty")]
    pub github: GithubCreds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_devops: Option<AzureDevopsCred>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure: Option<AzureCred>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshCred>,
    /// `[[credentials.git]]`, one per host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git: Vec<GitCred>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, CustomCred>,
    /// Provider credentials (`anthropic`, `openai`, …): auth kind → secret ref, or
    /// `login_inside = true`.
    #[serde(flatten)]
    pub providers: BTreeMap<String, BTreeMap<String, ProviderValue>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum ProviderValue {
    Ref(String),
    Flag(bool),
}

/// The keys of `[credentials.<provider>]` that say how it authenticates, one at a time: its
/// auth kinds and `login_inside`.
fn auth_keys(provider: &str) -> Result<Vec<String>> {
    let p = luoto_shared::profiles::provider(provider)
        .with_context(|| format!("unknown provider `{provider}`"))?;
    Ok(p.auth
        .into_keys()
        .chain(std::iter::once("login_inside".to_string()))
        .collect())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnvConfig {
    /// The config format (`format.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Login shell for this env; overrides `shell` in config.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub workspace: Workspace,
    #[serde(default)]
    pub presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Agents::is_empty")]
    pub agents: Agents,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub resources: Resources,
    /// What separates the dev container from the VM's kernel (default: gVisor when set up).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<Isolation>,
    /// Whether the dev user may become root (sudo, setuid programs); overrides `sudo` in
    /// config.toml and a luoto.toml's `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo: Option<bool>,
    /// Overrides `idle_stop` in config.toml for this env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_stop: Option<String>,
    /// Overrides `auto_forward` in config.toml for this env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_forward: Option<bool>,
    #[serde(default, rename = "allow", skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Rule>,
    /// Open egress (`luoto egress open`); only this file sets it.
    #[serde(default, skip_serializing_if = "is_default")]
    pub egress: Egress,
    /// Requests refused whatever allows them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<Deny>,
    /// Denials left out of `luoto egress` and the UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mute: Vec<Mute>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub credentials: Credentials,
    /// Entries of config.toml's `[library]` whose credentials this env gets under its own
    /// (`library::lend`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<String>,
    /// Which of `credentials` came from a library, by `library::key`; set by `library::lend`.
    #[serde(skip)]
    pub lent: BTreeMap<String, String>,
    /// Model servers agents can use beside their providers (`servers.rs`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub servers: BTreeMap<String, Server>,
    /// Secrets deliberately exposed to code in the sandbox as env vars.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sandbox_secrets: BTreeMap<String, String>,
    /// Plain env vars for the dev container.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Folders kept live in this env at `/shares/<name>`, from another env or this machine
    /// (`luoto share`, `shares.rs`). Only the env's own file names them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shares: BTreeMap<String, crate::shares::Share>,
    /// Transparent catch-all for tools that ignore the proxy settings (default on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent: Option<bool>,
    /// This env's toolchains (mise `[tools]` syntax), over config.toml's; the project's own
    /// version files (`.tool-versions`, `.node-version`, `mise.toml`, …) take precedence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, toml::Value>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub deps: Deps,
    /// CAs trusted for the hosts each names, besides the public roots (`trust.rs`): an
    /// internal service's, often accepted from a project's `[needs.ca.<name>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cas: BTreeMap<String, TrustedCa>,
    /// config.toml's `cas`, trusted for every host; set by `GlobalConfig::layer_under`.
    #[serde(skip)]
    pub every_host_cas: Vec<String>,
    /// The `-name` entries of the env's own file (`EnvFile::parse`).
    #[serde(skip)]
    pub drops: Drops,
    /// The organization baseline the env runs under; set by `env::layered`.
    #[serde(skip)]
    pub baseline: crate::baseline::Baseline,
}

/// `[cas.<name>]`: a CA trusted for the hosts it names, from `pem` or `file`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustedCa {
    /// Exact hosts and wildcards under a domain of one owner's (`*.corp.example`).
    pub hosts: Vec<String>,
    /// The CA's certificate (PEM), as a project's luoto.toml gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    /// A PEM file on this machine holding it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// `[egress]`: what the env reaches beyond its rules.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Any HTTP(S) host no rule allows, until `luoto egress close`: written by hand only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open: bool,
    /// The same until then (`luoto egress open --for 1h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_until: Option<chrono::DateTime<chrono::Utc>>,
}

impl Egress {
    /// Open at `now`: `Some(None)` with no end, `Some(Some(t))` until `t`.
    pub fn open_at(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<Option<chrono::DateTime<chrono::Utc>>>> {
        match (self.open, self.open_until) {
            (true, Some(_)) => bail!(
                "[egress]: `open = true` keeps it open with no end and `open_until` until a \
                 time; keep one (`luoto egress open --for 1h` writes `open_until`)"
            ),
            (true, None) => Ok(Some(None)),
            (false, Some(t)) if t > now => Ok(Some(Some(t))),
            _ => Ok(None),
        }
    }
}

/// What can be chosen for an agent (its profile's `settings` say where each goes in its own
/// config): the default for its sessions, which a session can still change.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentOpts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The `[servers]` entry it starts on, `model` naming the model there; without it,
    /// its provider. Each developer's own: a luoto.toml can't set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_server: Option<String>,
    /// Arguments for every start through luoto (`agent run`, `luoto run`), after its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Arguments for `luoto run` only, after `args`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headless_args: Vec<String>,
}

impl AgentOpts {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The options set, by name.
    pub fn values(&self) -> Vec<(&'static str, &str)> {
        [("model", &self.model), ("effort", &self.effort)]
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.as_deref()?)))
            .collect()
    }

    fn fill_from(&mut self, lower: &AgentOpts) {
        // On a model server, `model` names one of its models, which no team or default knows.
        if self.model.is_none() && self.model_server.is_none() {
            self.model = lower.model.clone();
        }
        if self.effort.is_none() {
            self.effort = lower.effort.clone();
        }
        if self.args.is_empty() {
            self.args = lower.args.clone();
        }
        if self.headless_args.is_empty() {
            self.headless_args = lower.headless_args.clone();
        }
    }
}

/// `[servers.<name>]`: a server code in the env calls, on this machine, your network or the
/// internet (`servers.rs`). With a model API (`api`), agents can start on it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// As this machine reaches it: `http://localhost:11434`, `https://models.example.com`.
    pub url: String,
    /// The APIs it serves, as `shared/apis` names them: `anthropic`, `openai`, `ollama`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api: Vec<String>,
    /// Paths of any other API it serves, as globs (`/v1/**`). With neither this nor `api`,
    /// every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// The methods code in the env may use there; default: every method, or GET and POST on a
    /// server with only `api`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// The model agents use there unless their own `model` names another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The context window of the model agents use there, in tokens, for agents that can't
    /// tell it from the model's name (Claude Code assumes 200k).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u64>,
    /// Its token, a secret reference; none for a server that takes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The header the token goes in: `authorization` (as `Bearer`, the default), or another
    /// as it is (`x-api-key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The query parameter the token goes in instead of a header (`key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    /// Websockets too, on its paths.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ws: bool,
    /// Variables set in the env with placeholder values, for clients that won't start without
    /// a key (`OPENAI_API_KEY = "placeholder"`); the gate adds the real token.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub placeholder_env: BTreeMap<String, String>,
    /// Its host name is on a private network, as a self-hosted one is (an address of one
    /// says so itself).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
}

/// The agents of an env: `agents = ["claude"]`, or `[agents.claude]` tables with options
/// (`model`, `effort`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Agents(pub Vec<(String, AgentOpts)>);

impl Agents {
    pub fn from_names(names: impl IntoIterator<Item = String>) -> Self {
        let mut out = Agents::default();
        for n in names {
            out.push(&n);
        }
        out
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(n, _)| n)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|(n, _)| n == name)
    }

    pub fn get(&self, name: &str) -> Option<&AgentOpts> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, o)| o)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn push(&mut self, name: &str) {
        if !self.contains(name) {
            self.0.push((name.to_string(), AgentOpts::default()));
        }
    }

    /// Lay `lower` (the accepted luoto.toml) under these: its agents join, and its options fill
    /// what these leave unset.
    pub fn layer_under(&mut self, lower: &Agents) {
        for (name, opts) in &lower.0 {
            match self.0.iter_mut().find(|(n, _)| n == name) {
                Some((_, own)) => own.fill_from(opts),
                None => self.0.push((name.clone(), opts.clone())),
            }
        }
    }
}

impl Agents {
    /// Options from `defaults` (config.toml's) for the agents these have, where unset; it
    /// adds no agent.
    pub fn fill_options(&mut self, defaults: &Agents) {
        for (name, own) in &mut self.0 {
            if let Some(d) = defaults.get(name) {
                own.fill_from(d);
            }
        }
    }
}

impl Serialize for Agents {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        if self.0.iter().all(|(_, o)| o.is_empty()) {
            return s.collect_seq(self.names());
        }
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (n, o) in &self.0 {
            m.serialize_entry(n, o)?;
        }
        m.end()
    }
}

impl<'de> Deserialize<'de> for Agents {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Agents;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list of agents, or [agents.<name>] tables")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut s: A) -> Result<Agents, A::Error> {
                let mut out = Agents::default();
                while let Some(n) = s.next_element::<String>()? {
                    out.push(&n);
                }
                Ok(out)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Agents, A::Error> {
                let mut out = Agents::default();
                while let Some((n, o)) = m.next_entry::<String, AgentOpts>()? {
                    out.0.push((n, o));
                }
                Ok(out)
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// gVisor's user-space kernel: a kernel exploit in the env doesn't reach the VM.
    Gvisor,
    /// A plain container on the VM's kernel (this machine's on Linux): builds about 1.6×
    /// faster, weaker.
    Container,
}

impl EnvConfig {
    /// The env's isolation: its own choice, else gVisor when `luoto setup` installed it; gVisor
    /// whatever it chose under a baseline that says so.
    pub fn isolation(&self, global: &GlobalConfig) -> Isolation {
        self.baseline
            .isolation(self.isolation.unwrap_or(if global.gvisor.is_some() {
                Isolation::Gvisor
            } else {
                Isolation::Container
            }))
    }

    /// Whether the dev user may become root: the env's own choice (with its luoto.toml's
    /// `false` layered in), else config.toml's, else yes.
    pub fn sudo(&self, global: &GlobalConfig) -> bool {
        self.sudo.or(global.sudo).unwrap_or(true)
    }
}

pub(crate) fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !ok {
        bail!("env names are 1-40 chars of a-z, 0-9 and '-' (got `{name}`)");
    }
    if name == "vault" {
        bail!("`vault` is reserved");
    }
    // A source build names env x's containers `luoto-dev-x` in the same VM (names.rs).
    if name == "dev" || name.starts_with("dev-") {
        bail!(
            "env names can't be `dev` or start with `dev-` (luoto's dev build names its envs so)"
        );
    }
    // `luoto-x-gate` is env x's gate and `luoto-x-out` its egress network (see names.rs).
    if let Some(suffix) = ["-gate", "-out"].iter().find(|s| name.ends_with(*s)) {
        bail!("env names can't end in `{suffix}` (luoto names another env's containers so)");
    }
    Ok(())
}

pub fn load_global(paths: &Paths) -> Result<GlobalConfig> {
    let p = paths.global_config();
    match std::fs::read_to_string(&p) {
        Ok(s) => parse_global(&crate::format::upgrade(&p, &s)?.text)
            .with_context(|| format!("parse {}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GlobalConfig::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// config.toml's text, its source tokens checked: an `azcli:` ref is a token for all of your
/// Azure, which only `[credentials.azure]` hands out, to the hosts it names.
pub fn parse_global(text: &str) -> Result<GlobalConfig> {
    let cfg: GlobalConfig = toml::from_str(text)?;
    let tokens = [
        (
            "sources.op.service_account_token",
            cfg.sources.op.service_account_token.as_deref(),
        ),
        (
            "sources.vault.token",
            cfg.sources.vault.as_ref().map(|v| v.token.as_str()),
        ),
    ];
    for (key, r) in tokens {
        if r.is_some_and(|r| r.starts_with(crate::azure_identity::AZCLI)) {
            bail!("{key}: an `azcli:` ref is only for [credentials.azure], which writes its own");
        }
    }
    if let Some((name, _)) = cfg
        .library
        .iter()
        .find(|(_, l)| l.credentials.azure.is_some())
    {
        bail!(
            "library.{name}.credentials.azure: an Azure identity is one env's own; \
             [credentials.azure] goes in its file (envs/<env>.toml)"
        );
    }
    no_drops(
        "config.toml",
        [
            ("[deps] system", &cfg.deps.system),
            ("[deps] run", &cfg.deps.run),
            ("[deps] hosts", &cfg.deps.hosts),
        ],
    )?;
    // Model servers are each env's own, and so is which one an agent starts on.
    if let Some((name, _)) = cfg.agents.0.iter().find(|(_, o)| o.model_server.is_some()) {
        bail!(
            "agents.{name}.model_server: an agent's model server is set in each env's file \
             (`luoto agent auth`), not config.toml"
        );
    }
    Ok(cfg)
}

pub fn save_global(paths: &Paths, cfg: &GlobalConfig) -> Result<()> {
    let p = paths.global_config();
    std::fs::create_dir_all(p.parent().unwrap_or(Path::new(".")))?;
    let cfg = GlobalConfig {
        version: Some(crate::format::CURRENT),
        ..cfg.clone()
    };
    std::fs::write(&p, toml::to_string_pretty(&cfg)?)
        .with_context(|| format!("write {}", p.display()))
}

pub fn list_envs(paths: &Paths) -> Result<Vec<String>> {
    let dir = paths.envs_dir();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Ok(out);
    };
    for entry in rd {
        let p = entry?.path();
        if p.extension().is_some_and(|e| e == "toml")
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            out.push(stem.to_string());
        }
    }
    out.sort();
    Ok(out)
}

/// Envs' configs read once for what looks at them many times (the watcher's tick), by name;
/// `None` where a file doesn't read (a typo, a save under way).
pub type Configs = BTreeMap<String, Option<EnvConfig>>;

/// [`Configs`] of `envs`, read only.
pub fn configs(paths: &Paths, envs: &[String]) -> Configs {
    envs.iter()
        .map(|e| (e.clone(), EnvConfig::load(paths, e).ok()))
        .collect()
}

pub struct EnvFile {
    pub path: PathBuf,
    pub doc: DocumentMut,
    pub cfg: EnvConfig,
    /// The format the file is in on disk.
    from: u32,
    /// Its upgrade to the current format changed more than `version`: `save` keeps the old
    /// file beside it.
    upgraded: bool,
}

/// The error for an env name that names none.
pub fn no_env(name: &str) -> anyhow::Error {
    anyhow::anyhow!("no env `{name}` (`luoto list` lists them)")
}

impl EnvConfig {
    /// Env `name`'s config as [`EnvFile::load`] reads it, for a caller that changes nothing:
    /// a file in the current format is parsed once.
    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        validate_name(name)?;
        let path = paths.env_config(name);
        if !path.exists() {
            return Err(no_env(name));
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(path, &text)
    }

    /// `text`, the file at `path`, as [`EnvFile::parse`] reads it.
    pub fn parse(path: PathBuf, text: &str) -> Result<Self> {
        match toml::from_str::<EnvConfig>(text) {
            Ok(cfg) if cfg.version == Some(crate::format::CURRENT) => cfg.finished(&path),
            // An older format, a newer one, or an error said as the full read says it.
            _ => EnvFile::parse(path, text).map(|f| f.cfg),
        }
    }

    /// What every read does to a parsed file: its `-name` drops taken out, its shares checked.
    fn finished(mut self, path: &Path) -> Result<Self> {
        self.drops = Drops::take(&mut self).with_context(|| path.display().to_string())?;
        crate::shares::check_config(&self.shares).with_context(|| path.display().to_string())?;
        Ok(self)
    }
}

impl EnvFile {
    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        validate_name(name)?;
        let path = paths.env_config(name);
        if !path.exists() {
            return Err(no_env(name));
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(path, &text)
    }

    pub fn parse(path: PathBuf, text: &str) -> Result<Self> {
        let up = crate::format::upgrade(&path, text)?;
        let cfg = toml::from_str::<EnvConfig>(&up.text)
            .with_context(|| format!("parse {}", path.display()))?
            .finished(&path)?;
        Ok(EnvFile {
            path,
            doc: up.doc,
            cfg,
            from: up.from,
            upgraded: !up.notes.is_empty(),
        })
    }

    pub fn create(paths: &Paths, name: &str, cfg: &EnvConfig) -> Result<Self> {
        validate_name(name)?;
        let path = paths.env_config(name);
        if path.exists() {
            bail!("env `{name}` already exists ({})", path.display());
        }
        let header = format!(
            "# luoto env `{name}`. Edit freely; apply with `luoto up -e {name}`.\n\
             # Reference: presets {:?}\n\n",
            luoto_shared::presets::names().collect::<Vec<_>>()
        );
        let cfg = EnvConfig {
            version: Some(crate::format::CURRENT),
            ..cfg.clone()
        };
        let text = format!("{header}{}", toml::to_string_pretty(&cfg)?);
        std::fs::create_dir_all(paths.envs_dir())?;
        std::fs::write(&path, &text)?;
        Self::parse(path, &text)
    }

    pub fn save(&mut self) -> Result<()> {
        let text = self.doc.to_string();
        // Re-validate what we are about to write: a file that wouldn't load again is never
        // written.
        let mut cfg: EnvConfig =
            toml::from_str(&text).context("edited env config no longer parses")?;
        cfg.drops = Drops::take(&mut cfg).context("edited env config")?;
        crate::shares::check_config(&cfg.shares).context("edited env config")?;
        self.cfg = cfg;
        // Writing upgrades the file to the current format; an old one the upgrade changed stays
        // beside it.
        let kept = if self.upgraded {
            let old = self.path.with_extension(format!("toml.v{}", self.from));
            std::fs::copy(&self.path, &old)
                .with_context(|| format!("keep {} as {}", self.path.display(), old.display()))?;
            Some(old)
        } else {
            None
        };
        std::fs::write(&self.path, text)
            .with_context(|| format!("write {}", self.path.display()))?;
        if let Some(old) = kept {
            crate::format::written(&self.path, self.from, &old);
            self.upgraded = false;
        }
        self.from = crate::format::CURRENT;
        Ok(())
    }

    /// `allow` as an array of tables, in the order of `cfg.allow`.
    fn allow_tables(&mut self) -> Result<&mut toml_edit::ArrayOfTables> {
        // `allow = [...]` written inline (e.g. by a serializer) becomes an array of tables.
        if let Some(inline) = self.doc.get("allow").and_then(|i| i.as_array()) {
            let mut tables = toml_edit::ArrayOfTables::new();
            for v in inline.iter() {
                if let Some(t) = v.as_inline_table() {
                    tables.push(t.clone().into_table());
                }
            }
            self.doc["allow"] = toml_edit::Item::ArrayOfTables(tables);
        }
        let path = self.path.display().to_string();
        self.doc
            .entry("allow")
            .or_insert_with(|| toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .with_context(|| format!("`allow` in {path} is not an array of tables"))
    }

    pub fn add_rule(&mut self, rule: &Rule) -> Result<()> {
        self.add_rules(std::slice::from_ref(rule))
    }

    pub fn add_rules(&mut self, rules: &[Rule]) -> Result<()> {
        let tables = rules
            .iter()
            .map(|r| {
                Ok(toml_edit::ser::to_document(r)
                    .context("serialize rule")?
                    .as_table()
                    .clone())
            })
            .collect::<Result<Vec<_>>>()?;
        let arr = self.allow_tables()?;
        for t in tables {
            arr.push(t);
        }
        self.save()
    }

    /// Keep the rules `keep` accepts. Returns how many were removed.
    pub fn retain_rules(&mut self, keep: impl Fn(&Rule) -> bool) -> Result<usize> {
        let kept: Vec<bool> = self.cfg.allow.iter().map(keep).collect();
        let removed = kept.iter().filter(|k| !**k).count();
        if removed == 0 {
            return Ok(0);
        }
        let arr = self.allow_tables()?;
        if arr.len() != kept.len() {
            bail!("`allow` changed while it was being edited");
        }
        let mut kept = kept.into_iter();
        arr.retain(|_| kept.next().unwrap_or(true));
        self.save()?;
        Ok(removed)
    }

    /// Set `key` (an auth kind of `provider`, or `login_inside`) under
    /// `[credentials.<provider>]`, in place of whichever of those it had. The table's other
    /// keys (`server_tools`, `write`) stay.
    pub fn set_provider_kind(
        &mut self,
        provider: &str,
        key: &str,
        value: &ProviderValue,
    ) -> Result<()> {
        let drop = auth_keys(provider)?;
        let path = self.path.display().to_string();
        let creds = self.doc.entry("credentials").or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        });
        let creds = creds
            .as_table_like_mut()
            .with_context(|| format!("`credentials` in {path} is not a table"))?;
        let table = creds
            .entry(provider)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`credentials.{provider}` in {path} is not a table"))?;
        for k in drop.iter().filter(|k| *k != key) {
            table.remove(k);
        }
        table.insert(
            key,
            match value {
                ProviderValue::Ref(r) => toml_edit::value(r.as_str()),
                ProviderValue::Flag(b) => toml_edit::value(*b),
            },
        );
        self.save()
    }

    /// `[workspace.repos]`, created when missing.
    fn repos_table(&mut self) -> Result<&mut dyn toml_edit::TableLike> {
        let path = self.path.display().to_string();
        let ws = self
            .doc
            .entry("workspace")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`workspace` in {path} is not a table"))?;
        ws.entry("repos")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`workspace.repos` in {path} is not a table"))
    }

    /// Write `[workspace.repos.<name>]`, replacing any it had.
    pub fn set_repo(&mut self, name: &str, repo: &Repo) -> Result<()> {
        let table = toml_edit::ser::to_document(repo)
            .context("serialize repo")?
            .as_table()
            .clone();
        self.repos_table()?
            .insert(name, toml_edit::Item::Table(table));
        self.save()
    }

    pub fn remove_repo(&mut self, name: &str) -> Result<()> {
        let repos = self.repos_table()?;
        repos.remove(name);
        if repos.is_empty()
            && let Some(ws) = self
                .doc
                .get_mut("workspace")
                .and_then(|w| w.as_table_like_mut())
        {
            ws.remove("repos");
        }
        self.save()
    }

    /// `[credentials]`, created when missing.
    fn credentials_table(&mut self) -> Result<&mut dyn toml_edit::TableLike> {
        let path = self.path.display().to_string();
        self.doc
            .entry("credentials")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`credentials` in {path} is not a table"))
    }

    /// Add `repos` (`owner/repo`) to the GitHub credential that lists a repo of `owner`
    /// already, whose token must then reach them, or that has `token` itself (one token for
    /// several owners), or else as a new credential with `token`: `[credentials.github]` for
    /// the first, `[[credentials.github]]` once there are more. `read` puts them in
    /// `read_repos`.
    pub fn add_github_repos(
        &mut self,
        owner: &str,
        token: Option<&str>,
        repos: &[String],
        read: bool,
    ) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let has_owner = |t: &toml_edit::Table| {
            token.is_some() && t.get("token").and_then(|v| v.as_str()) == token
                || ["repos", "read_repos"].iter().any(|k| {
                    t.get(k).and_then(|i| i.as_array()).is_some_and(|a| {
                        a.iter().filter_map(|v| v.as_str()).any(|r| {
                            r.split('/')
                                .next()
                                .is_some_and(|o| o.eq_ignore_ascii_case(owner))
                        })
                    })
                })
        };
        let new = |token: Option<&str>| -> Result<toml_edit::Table> {
            let token = token.context("a new GitHub credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            Ok(t)
        };
        let creds = self.credentials_table()?;
        let table: &mut toml_edit::Table = match creds.get_mut("github") {
            None => {
                creds.insert("github", toml_edit::Item::Table(new(token)?));
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_table_mut())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::Table(t)) if has_owner(t) => t,
            Some(toml_edit::Item::Table(t)) => {
                let mut list = toml_edit::ArrayOfTables::new();
                list.push(t.clone());
                list.push(new(token)?);
                *creds.get_mut("github").context("credentials.github")? =
                    toml_edit::Item::ArrayOfTables(list);
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_array_of_tables_mut())
                    .and_then(|a| a.iter_mut().last())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                let found = list.iter().position(has_owner);
                let at = match found {
                    Some(i) => i,
                    None => {
                        list.push(new(token)?);
                        list.len() - 1
                    }
                };
                list.get_mut(at).context("credentials.github")?
            }
            Some(_) => bail!(
                "`credentials.github` in {} is an inline table, which luoto doesn't change",
                self.path.display()
            ),
        };
        push_unique(table, key, repos);
        self.save()
    }

    /// Add repository paths to the `[[credentials.git]]` of `new.host`, or add `new` (with
    /// them) when there is none. `read` puts them in `read_repos`.
    pub fn add_git_repos(&mut self, new: &GitCred, repos: &[String], read: bool) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("git").is_none() {
            creds.insert(
                "git",
                toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()),
            );
        }
        let list = creds
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .with_context(|| {
                format!("`credentials.git` in {path} is not [[credentials.git]] tables")
            })?;
        let found = list.iter().position(|t| {
            t.get("host")
                .and_then(|h| h.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&new.host))
        });
        let at = match found {
            Some(i) => i,
            None => {
                let mut t = toml_edit::Table::new();
                t["host"] = toml_edit::value(new.host.as_str());
                if let Some(token) = &new.token {
                    t["token"] = toml_edit::value(token.as_str());
                    t["username"] = toml_edit::value(new.username.as_str());
                }
                if new.private {
                    t["private"] = toml_edit::value(true);
                }
                if let Some(ca) = &new.ca {
                    t["ca"] = toml_edit::value(ca.as_str());
                }
                list.push(t);
                list.len() - 1
            }
        };
        let table = list.get_mut(at).context("credentials.git")?;
        if found.is_some() && table.get("token").is_none() && new.token.is_some() {
            table["token"] = toml_edit::value(new.token.as_deref().unwrap_or_default());
            table["username"] = toml_edit::value(new.username.as_str());
            if new.private && table.get("private").is_none() {
                table["private"] = toml_edit::value(true);
            }
            if let Some(ca) = new.ca.as_deref().filter(|_| table.get("ca").is_none()) {
                table["ca"] = toml_edit::value(ca);
            }
        }
        push_unique(table, key, repos);
        self.save()
    }

    /// Add `repos` (`org/project/repo`) to `[credentials.azure_devops]`, created with `token`
    /// when missing. `read` puts them in `read_repos`.
    pub fn add_azure_repos(
        &mut self,
        token: Option<&str>,
        repos: &[String],
        read: bool,
    ) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("azure_devops").is_none() {
            let token = token.context("a new Azure DevOps credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            creds.insert("azure_devops", toml_edit::Item::Table(t));
        }
        let table = creds
            .get_mut("azure_devops")
            .and_then(|i| i.as_table_mut())
            .with_context(|| {
                format!(
                    "`credentials.azure_devops` in {path} is an inline table, which luoto doesn't \
                     change"
                )
            })?;
        push_unique(table, key, repos);
        self.save()
    }

    /// Add `feeds` (`org/project/feed` or `org/feed`) to `[credentials.azure_devops]`,
    /// created with `token` when missing; `token` replaces the table's when given.
    pub fn add_azure_feeds(&mut self, token: Option<&str>, feeds: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("azure_devops").is_none() {
            let token = token.context("a new Azure DevOps credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            creds.insert("azure_devops", toml_edit::Item::Table(t));
        }
        let table = creds
            .get_mut("azure_devops")
            .and_then(|i| i.as_table_mut())
            .with_context(|| {
                format!(
                    "`credentials.azure_devops` in {path} is an inline table, which luoto doesn't \
                     change"
                )
            })?;
        if let Some(token) = token {
            table["token"] = toml_edit::value(token);
        }
        push_unique(table, "feeds", feeds);
        self.save()
    }

    /// Drop the feeds `same` tells from `[credentials.azure_devops]`, and the table when it
    /// then lists no repo or feed. Whether one was listed.
    pub fn remove_azure_feed(&mut self, same: &dyn Fn(&str) -> bool) -> Result<bool> {
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(false);
        };
        let Some(t) = creds.get_mut("azure_devops").and_then(|i| i.as_table_mut()) else {
            return Ok(false);
        };
        let Some(arr) = t.get_mut("feeds").and_then(|i| i.as_array_mut()) else {
            return Ok(false);
        };
        let before = arr.len();
        arr.retain(|v| !v.as_str().is_some_and(same));
        if arr.len() == before {
            return Ok(false);
        }
        if arr.is_empty() {
            t.remove("feeds");
        }
        if lists_nothing(t) {
            creds.remove("azure_devops");
        }
        self.save()?;
        Ok(true)
    }

    /// Add `owners` to the GitHub credential that lists feeds (a classic token, which a repo's
    /// fine-grained token or App isn't), or else to a new one with `token`; `token` replaces
    /// its token when given.
    pub fn add_github_feeds(&mut self, token: Option<&str>, owners: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let feeds_only = |t: &toml_edit::Table| t.get("feeds").is_some();
        let new = |token: Option<&str>| -> Result<toml_edit::Table> {
            let token = token.context("a new GitHub credential for feeds needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            Ok(t)
        };
        let creds = self.credentials_table()?;
        let table: &mut toml_edit::Table = match creds.get_mut("github") {
            None => {
                creds.insert("github", toml_edit::Item::Table(new(token)?));
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_table_mut())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::Table(t)) if feeds_only(t) => t,
            Some(toml_edit::Item::Table(t)) => {
                let mut list = toml_edit::ArrayOfTables::new();
                list.push(t.clone());
                list.push(new(token)?);
                *creds.get_mut("github").context("credentials.github")? =
                    toml_edit::Item::ArrayOfTables(list);
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_array_of_tables_mut())
                    .and_then(|a| a.iter_mut().last())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                let found = list.iter().position(feeds_only);
                let at = match found {
                    Some(i) => i,
                    None => {
                        list.push(new(token)?);
                        list.len() - 1
                    }
                };
                list.get_mut(at).context("credentials.github")?
            }
            Some(_) => bail!(
                "`credentials.github` in {path} is an inline table, which luoto doesn't change"
            ),
        };
        if let Some(token) = token {
            table["token"] = toml_edit::value(token);
        }
        push_unique(table, "feeds", owners);
        self.save()
    }

    /// Add `scopes` (feed paths) to the `[[credentials.git]]` of `new.host`, or add `new` with
    /// them; `new.token` replaces the found one's token when given.
    pub fn add_git_feeds(&mut self, new: &GitCred, scopes: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("git").is_none() {
            creds.insert(
                "git",
                toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()),
            );
        }
        let list = creds
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .with_context(|| {
                format!("`credentials.git` in {path} is not [[credentials.git]] tables")
            })?;
        let found = list.iter().position(|t| {
            t.get("host")
                .and_then(|h| h.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&new.host))
        });
        let at = match found {
            Some(i) => i,
            None => {
                let mut t = toml_edit::Table::new();
                t["host"] = toml_edit::value(new.host.as_str());
                t["username"] = toml_edit::value(new.username.as_str());
                if new.private {
                    t["private"] = toml_edit::value(true);
                }
                if let Some(ca) = &new.ca {
                    t["ca"] = toml_edit::value(ca.as_str());
                }
                list.push(t);
                list.len() - 1
            }
        };
        let table = list.get_mut(at).context("credentials.git")?;
        if let Some(token) = &new.token {
            table["token"] = toml_edit::value(token.as_str());
        }
        push_unique(table, "feeds", scopes);
        if !new.storage_hosts.is_empty() {
            push_unique(table, "storage_hosts", &new.storage_hosts);
        }
        self.save()
    }

    /// Set the `ca` of the `[[credentials.git]]` of `host`.
    pub fn set_git_ca(&mut self, host: &str, ca: &str) -> Result<()> {
        let list = self
            .credentials_table()?
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .context("credentials.git")?;
        let table = list
            .iter_mut()
            .find(|t| {
                t.get("host")
                    .and_then(|h| h.as_str())
                    .is_some_and(|h| h.eq_ignore_ascii_case(host))
            })
            .with_context(|| format!("no [[credentials.git]] for {host}"))?;
        table["ca"] = toml_edit::value(ca);
        self.save()
    }

    /// Drop the feeds `same` tells from the GitHub credentials, or (`host`) from the
    /// `[[credentials.git]]` of that host, and a table that then lists nothing. Whether one
    /// was listed.
    pub fn remove_feed(&mut self, host: Option<&str>, same: &dyn Fn(&str) -> bool) -> Result<bool> {
        let key = if host.is_some() { "git" } else { "github" };
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(false);
        };
        let mine = |t: &toml_edit::Table| {
            host.is_none_or(|h| {
                t.get("host")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| v.eq_ignore_ascii_case(h))
            })
        };
        let drop_from = |t: &mut toml_edit::Table| -> bool {
            let Some(arr) = t.get_mut("feeds").and_then(|i| i.as_array_mut()) else {
                return false;
            };
            let before = arr.len();
            arr.retain(|v| !v.as_str().is_some_and(same));
            let removed = arr.len() != before;
            if arr.is_empty() {
                // Storage hosts are where feeds download from: none without a feed.
                t.remove("feeds");
                t.remove("storage_hosts");
            }
            removed
        };
        let mut removed = false;
        let mut gone = false;
        match creds.get_mut(key) {
            Some(toml_edit::Item::Table(t)) if mine(t) => {
                removed = drop_from(t);
                gone = removed && lists_nothing(t);
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                for t in list.iter_mut().filter(|t| mine(t)) {
                    removed |= drop_from(t);
                }
                let keep: Vec<toml_edit::Table> = list
                    .iter()
                    .filter(|t| !(removed && lists_nothing(t)))
                    .cloned()
                    .collect();
                if keep.len() != list.len() {
                    if keep.is_empty() {
                        gone = true;
                    } else {
                        let mut l = toml_edit::ArrayOfTables::new();
                        for t in keep {
                            l.push(t);
                        }
                        *list = l;
                    }
                }
            }
            _ => {}
        }
        if !removed {
            return Ok(false);
        }
        if gone {
            creds.remove(key);
        }
        self.save()?;
        Ok(true)
    }

    /// Move a repo within the `[credentials.<key>]` table (`github`, `azure_devops`, or `git`
    /// of `host`) that lists it, `same` telling its entries: into `repos` or `read_repos`, or
    /// out of both, and out of every other table of `key`. `token` replaces that table's. Its
    /// other keys stay; a table it leaves listing no repo, which no credential may, goes.
    pub fn relist_repo(
        &mut self,
        key: &str,
        host: Option<&str>,
        same: &dyn Fn(&str) -> bool,
        to: ListAs,
        token: Option<&str>,
    ) -> Result<Relisted> {
        let path = self.path.display().to_string();
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(Relisted::No);
        };
        let Some(item) = creds.get_mut(key) else {
            return Ok(Relisted::No);
        };
        let tables: Vec<&mut toml_edit::Table> = match item {
            toml_edit::Item::Table(t) => vec![t],
            toml_edit::Item::ArrayOfTables(list) => list.iter_mut().collect(),
            _ => bail!(
                "`credentials.{key}` in {path} is an inline table, which luoto doesn't change"
            ),
        };
        let mut found = false;
        let mut touched = Vec::new();
        for (i, t) in tables.into_iter().enumerate() {
            let of_host = host.is_none_or(|h| {
                t.get("host")
                    .and_then(|v| v.as_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case(h))
            });
            if !of_host {
                continue;
            }
            let mut entry = None;
            for list in ["repos", "read_repos"] {
                let Some(arr) = t.get_mut(list).and_then(|i| i.as_array_mut()) else {
                    continue;
                };
                if let Some(v) = arr.iter().find_map(|v| v.as_str().filter(|s| same(s))) {
                    entry.get_or_insert_with(|| v.to_string());
                }
                arr.retain(|v| !v.as_str().is_some_and(same));
                if list == "read_repos" && arr.is_empty() {
                    t.remove(list);
                }
            }
            if entry.is_some() {
                touched.push(i);
            }
            let Some(entry) = entry.filter(|_| !found) else {
                continue;
            };
            found = true;
            match to {
                ListAs::Write => push_unique(t, "repos", &[entry]),
                ListAs::Read => push_unique(t, "read_repos", &[entry]),
                ListAs::Nowhere => {}
            }
            if let Some(token) = token {
                // The line's comment stays with the new value.
                match t.get_mut("token").and_then(|i| i.as_value_mut()) {
                    Some(v) => {
                        let decor = v.decor().clone();
                        *v = token.into();
                        *v.decor_mut() = decor;
                    }
                    None => t["token"] = toml_edit::value(token),
                }
            }
        }
        if !found {
            return Ok(Relisted::No);
        }
        let lists_none = |t: &toml_edit::Table| lists_nothing(t);
        let mut emptied = false;
        match creds.get_mut(key) {
            Some(toml_edit::Item::Table(t)) if lists_none(t) => {
                creds.remove(key);
                emptied = true;
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                for i in touched.into_iter().rev() {
                    if list.get(i).is_some_and(lists_none) {
                        list.remove(i);
                        emptied = true;
                    }
                }
                if list.is_empty() {
                    creds.remove(key);
                }
            }
            _ => {}
        }
        self.save()?;
        Ok(if emptied {
            Relisted::Emptied
        } else {
            Relisted::Moved
        })
    }

    /// Drop `name` from the env's agents, in whichever form the file writes them.
    pub fn remove_agent(&mut self, name: &str) -> Result<()> {
        if let Some(item) = self.doc.get_mut("agents") {
            if let Some(arr) = item.as_array_mut() {
                arr.retain(|v| v.as_str() != Some(name));
            } else if let Some(t) = item.as_table_like_mut() {
                t.remove(name);
            }
        }
        let empty = self.doc.get("agents").is_some_and(|i| {
            i.as_array().is_some_and(|a| a.is_empty())
                || i.as_table_like().is_some_and(|t| t.is_empty())
        });
        if empty {
            self.doc.remove("agents");
        }
        self.save()
    }

    /// Set (or, for `None`, remove) options of agent `name` under `[agents.<name>]`, the
    /// agent listed if it wasn't; an `agents = [...]` list becomes tables for it.
    pub fn set_agent_opts(&mut self, name: &str, opts: &[(&str, Option<&str>)]) -> Result<()> {
        let path = self.path.display().to_string();
        self.undrop(&["agents"], name);
        let listed: Option<Vec<String>> =
            self.doc.get("agents").and_then(|i| i.as_array()).map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            });
        if let Some(names) = listed {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            for n in names {
                t.insert(&n, toml_edit::table());
            }
            self.doc["agents"] = toml_edit::Item::Table(t);
        }
        let agents = self
            .doc
            .entry("agents")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`agents` in {path} is not a table"))?;
        let table = agents
            .entry(name)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`agents.{name}` in {path} is not a table"))?;
        for (k, v) in opts {
            match v {
                Some(v) => {
                    table.insert(k, toml_edit::value(*v));
                }
                None => {
                    table.remove(k);
                }
            }
        }
        self.save()
    }

    /// `[servers.<name>]` as `server` has it, in place of what it had.
    pub fn set_server(&mut self, name: &str, server: &Server) -> Result<()> {
        let path = self.path.display().to_string();
        let servers = self
            .doc
            .entry("servers")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`servers` in {path} is not a table"))?;
        let mut t = toml_edit::Table::new();
        t.insert("url", toml_edit::value(server.url.as_str()));
        for (k, list) in [
            ("api", &server.api),
            ("paths", &server.paths),
            ("methods", &server.methods),
        ] {
            if !list.is_empty() {
                let arr: toml_edit::Array = list.iter().map(String::as_str).collect();
                t.insert(k, toml_edit::value(arr));
            }
        }
        for (k, v) in [
            ("model", &server.model),
            ("token", &server.token),
            ("header", &server.header),
            ("param", &server.param),
        ] {
            if let Some(v) = v {
                t.insert(k, toml_edit::value(v.as_str()));
            }
        }
        if let Some(c) = server.context.and_then(|c| i64::try_from(c).ok()) {
            t.insert("context", toml_edit::value(c));
        }
        if server.ws {
            t.insert("ws", toml_edit::value(true));
        }
        if !server.placeholder_env.is_empty() {
            let mut vars = toml_edit::InlineTable::new();
            for (k, v) in &server.placeholder_env {
                vars.insert(k, v.as_str().into());
            }
            t.insert("placeholder_env", toml_edit::value(vars));
        }
        if server.private {
            t.insert("private", toml_edit::value(true));
        }
        servers.insert(name, toml_edit::Item::Table(t));
        self.save()
    }

    /// Take `-name` out of the list (or tables) at `path`: adding a thing undoes its drop.
    fn undrop(&mut self, path: &[&str], name: &str) {
        let drop = format!("-{name}");
        // Through `TableLike::get_mut`: `Item::get_mut` makes the keys it misses.
        let mut item = self.doc.as_item_mut();
        for k in path {
            match item.as_table_like_mut().and_then(|t| t.get_mut(k)) {
                Some(i) => item = i,
                None => return,
            }
        }
        if let Some(arr) = item.as_array_mut() {
            arr.retain(|v| v.as_str() != Some(&drop));
        } else if let Some(t) = item.as_table_like_mut() {
            t.remove(&drop);
        }
    }

    /// Add `name` to the env's agents, in the form the file writes them.
    pub fn add_agent(&mut self, name: &str) -> Result<()> {
        let path = self.path.display().to_string();
        self.undrop(&["agents"], name);
        match self.doc.get_mut("agents") {
            None => {
                let mut arr = toml_edit::Array::new();
                arr.push(name);
                self.doc["agents"] = toml_edit::value(arr);
            }
            Some(item) => {
                if let Some(arr) = item.as_array_mut() {
                    if !arr.iter().any(|v| v.as_str() == Some(name)) {
                        arr.push(name);
                    }
                } else if let Some(t) = item.as_table_like_mut() {
                    if t.get(name).is_none() {
                        t.insert(name, toml_edit::table());
                    }
                } else {
                    bail!("`agents` in {path} is neither a list nor tables");
                }
            }
        }
        self.save()
    }

    /// Set the list at `key` to `values`, its drops (`-name`) kept unless `values` adds the
    /// thing again.
    pub fn set_list(&mut self, key: &str, values: &[String]) -> Result<()> {
        let drops: Vec<String> = self
            .doc
            .get(key)
            .and_then(|i| i.as_array())
            .into_iter()
            .flat_map(|a| a.iter().filter_map(|v| v.as_str()))
            .filter(|v| {
                v.strip_prefix('-')
                    .is_some_and(|n| !values.iter().any(|x| x == n))
            })
            .map(String::from)
            .collect();
        let mut arr = toml_edit::Array::new();
        for v in values.iter().chain(&drops) {
            arr.push(v.as_str());
        }
        self.doc[key] = toml_edit::value(arr);
        self.save()
    }

    /// Set `values` in the table at `path` (`["credentials", "custom", "stripe"]`), made where
    /// missing, its other keys kept.
    pub fn set_in_tables(
        &mut self,
        path: &[&str],
        values: Vec<(&str, toml_edit::Value)>,
    ) -> Result<()> {
        let file = self.path.display().to_string();
        let mut table: &mut dyn toml_edit::TableLike = self.doc.as_table_mut();
        for (i, k) in path.iter().enumerate() {
            let at = path[..=i].join(".");
            table = table
                .entry(k)
                .or_insert_with(|| {
                    let mut t = toml_edit::Table::new();
                    // A parent table shows only as its children's headings.
                    t.set_implicit(i + 1 < path.len());
                    toml_edit::Item::Table(t)
                })
                .as_table_like_mut()
                .with_context(|| format!("`{at}` in {file} is not a table"))?;
        }
        for (k, v) in values {
            table.insert(k, toml_edit::Item::Value(v));
        }
        self.save()
    }

    /// Set `key = value` in the top-level table `table`, creating the table if needed.
    pub fn set_in_table(&mut self, table: &str, key: &str, value: &str) -> Result<()> {
        if !self.doc.contains_key(table) {
            self.doc[table] = toml_edit::table();
        }
        self.doc[table]
            .as_table_like_mut()
            .with_context(|| format!("`{table}` is not a table"))?
            .insert(key, toml_edit::value(value));
        self.save()
    }

    /// Set variable `name` in `[env]` (a plain value) or `[sandbox_secrets]` (a ref), and drop
    /// it from the other: a name lives in one of the two.
    pub fn set_var(&mut self, secret: bool, name: &str, value: &str) -> Result<()> {
        let (to, from) = if secret {
            ("sandbox_secrets", "env")
        } else {
            ("env", "sandbox_secrets")
        };
        self.take_key(from, name)?;
        self.set_in_table(to, name, value)
    }

    /// Remove `key` from the top-level table `table`, and the table once empty; whether it had
    /// the key.
    pub fn remove_from_table(&mut self, table: &str, key: &str) -> Result<bool> {
        let had = self.take_key(table, key)?;
        if had {
            self.save()?;
        }
        Ok(had)
    }

    /// Remove variable `name` from `[env]` and `[sandbox_secrets]`; whether either had it.
    pub fn remove_var(&mut self, name: &str) -> Result<bool> {
        let had = self.take_key("env", name)? | self.take_key("sandbox_secrets", name)?;
        if had {
            self.save()?;
        }
        Ok(had)
    }

    /// Remove `key` from the top-level table `table`, and the table once empty; whether it had
    /// the key. Not saved.
    fn take_key(&mut self, table: &str, key: &str) -> Result<bool> {
        let Some(item) = self.doc.get_mut(table) else {
            return Ok(false);
        };
        let t = item
            .as_table_like_mut()
            .with_context(|| format!("`{table}` is not a table"))?;
        let had = t.remove(key).is_some();
        if had && t.is_empty() {
            self.doc.remove(table);
        }
        Ok(had)
    }

    /// Add a package to `[deps] system`.
    pub fn add_system_package(&mut self, name: &str) -> Result<()> {
        self.undrop(&["deps", "system"], name);
        if !self.doc.contains_key("deps") {
            self.doc["deps"] = toml_edit::table();
        }
        let deps = self.doc["deps"]
            .as_table_like_mut()
            .context("`deps` is not a table")?;
        if deps.get("system").is_none() {
            deps.insert("system", toml_edit::value(toml_edit::Array::new()));
        }
        let arr = deps
            .get_mut("system")
            .and_then(|i| i.as_array_mut())
            .context("`deps.system` is not a list")?;
        if !arr.iter().any(|v| v.as_str() == Some(name)) {
            arr.push(name);
        }
        self.save()
    }

    /// Add hosts to `[deps] hosts` (readable only while installs run).
    pub fn add_install_hosts(&mut self, hosts: &[String]) -> Result<()> {
        for h in hosts {
            self.undrop(&["deps", "hosts"], h);
        }
        if !self.doc.contains_key("deps") {
            self.doc["deps"] = toml_edit::table();
        }
        let deps = self.doc["deps"]
            .as_table_like_mut()
            .context("`deps` is not a table")?;
        if deps.get("hosts").is_none() {
            deps.insert("hosts", toml_edit::value(toml_edit::Array::new()));
        }
        let arr = deps
            .get_mut("hosts")
            .and_then(|i| i.as_array_mut())
            .context("`deps.hosts` is not an array")?;
        let mut all = self.cfg.deps.hosts.clone();
        let had = all.len();
        extend_unique(&mut all, hosts.iter().cloned());
        for h in &all[had..] {
            arr.push(h.as_str());
        }
        self.save()
    }

    /// Remove the rules `id_or_host` names (`rules::named_by`). Returns how many were removed.
    pub fn remove_rules(&mut self, id_or_host: &str) -> Result<usize> {
        self.retain_rules(|r| !crate::rules::named_by(r, id_or_host))
    }

    /// Put `rule` where the rule with id `id` is, in one save; false when there is none.
    pub fn replace_rule(&mut self, id: &str, rule: &Rule) -> Result<bool> {
        let Some(at) = self
            .cfg
            .allow
            .iter()
            .position(|r| r.id.as_deref() == Some(id))
        else {
            return Ok(false);
        };
        let table = toml_edit::ser::to_document(rule)
            .context("serialize rule")?
            .as_table()
            .clone();
        let len = self.cfg.allow.len();
        let arr = self.allow_tables()?;
        if arr.len() != len {
            bail!("`allow` changed while it was being edited");
        }
        let slot = arr
            .get_mut(at)
            .context("`allow` changed while it was being edited")?;
        // Comments above the old table (the file's own, when it is the first) stay.
        let decor = slot.decor().clone();
        *slot = table;
        *slot.decor_mut() = decor;
        self.cfg.allow[at] = rule.clone();
        self.save()?;
        Ok(true)
    }

    /// Drop expired rules (keeps the file from accumulating stale grants), and an
    /// `open_until` that has passed.
    pub fn prune_expired(&mut self) -> Result<usize> {
        let now = chrono::Utc::now();
        if self.cfg.egress.open_until.is_some_and(|t| t <= now) {
            self.set_open(None)?;
        }
        self.retain_rules(|r| !r.expired(now))
    }

    /// `[workspace] dangerously_pull_on_stop`: set, or removed with `false`.
    pub fn set_pull_on_stop(&mut self, on: bool) -> Result<()> {
        let path = self.path.display().to_string();
        let table = self
            .doc
            .entry("workspace")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`workspace` in {path} is not a table"))?;
        if on {
            table.insert("dangerously_pull_on_stop", toml_edit::value(true));
        } else {
            table.remove("dangerously_pull_on_stop");
        }
        self.save()
    }

    /// `sudo`: the env's own choice, or none (config.toml's and its luoto.toml's apply).
    pub fn set_sudo(&mut self, sudo: Option<bool>) -> Result<()> {
        match sudo {
            Some(on) => {
                self.doc.insert("sudo", toml_edit::value(on));
            }
            None => {
                self.doc.remove("sudo");
            }
        }
        self.save()
    }

    /// `[egress]`: open until `until`, or closed with `None` (`open = true` goes too). The
    /// table goes when nothing is left in it.
    pub fn set_open(&mut self, until: Option<chrono::DateTime<chrono::Utc>>) -> Result<()> {
        let path = self.path.display().to_string();
        if until.is_none() && self.doc.get("egress").is_none() {
            return Ok(());
        }
        let table = self
            .doc
            .entry("egress")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`egress` in {path} is not a table"))?;
        table.remove("open");
        match until {
            Some(t) => {
                let t = t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                table.insert("open_until", toml_edit::value(t));
            }
            None => {
                table.remove("open_until");
            }
        }
        if table.is_empty() {
            self.doc.remove("egress");
        }
        self.save()
    }
}

/// Append `values` missing from the string array `key` of `table`, creating it.
/// Where [`EnvFile::relist_repo`] lists a repo in its credential.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ListAs {
    Write,
    Read,
    Nowhere,
}

/// What [`EnvFile::relist_repo`] did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Relisted {
    /// No credential listed the repo.
    No,
    Moved,
    /// It was the last repo of its credential, which is gone.
    Emptied,
}

/// A credential table that lists no repo and no feed, which none may be.
fn lists_nothing(t: &toml_edit::Table) -> bool {
    ["repos", "read_repos", "feeds"].iter().all(|k| {
        t.get(k)
            .and_then(|i| i.as_array())
            .is_none_or(|a| a.is_empty())
    })
}

fn push_unique(table: &mut toml_edit::Table, key: &str, values: &[String]) {
    if table.get(key).and_then(|i| i.as_array()).is_none() {
        table[key] = toml_edit::value(toml_edit::Array::new());
    }
    if let Some(arr) = table.get_mut(key).and_then(|i| i.as_array_mut()) {
        for v in values {
            if !arr
                .iter()
                .any(|x| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(v)))
            {
                arr.push(v.as_str());
            }
        }
    }
}

pub fn new_rule_id() -> String {
    format!("r{}", hex::encode(rand::random::<[u8; 3]>()))
}

/// Append the items of `add` that `base` lacks, in order.
pub fn extend_unique<T: PartialEq>(base: &mut Vec<T>, add: impl IntoIterator<Item = T>) {
    for x in add {
        if !base.contains(&x) {
            base.push(x);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# my env
image = "localhost/luoto-base:dev"
presets = ["npm"]   # registries

[workspace]
dir = "/home/me/foo"

[[allow]]
id = "r1"
host = "docs.rs"

[credentials.github]
app_id = "123"
installation_id = 456
private_key = "op://Dev/app/key"
repos = ["octo/foo"]
permissions = { contents = "write" }

[credentials.anthropic]
oauth_token = "op://Private/claude/token"
"#;

    #[test]
    fn env_files_carry_their_format() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let f = EnvFile::create(&paths, "web", &EnvConfig::default()).unwrap();
        assert_eq!(f.cfg.version, Some(crate::format::CURRENT));
        let newer = format!("version = {}\n", crate::format::CURRENT + 1);
        assert!(EnvFile::parse(f.path.clone(), &newer).is_err());
    }

    #[test]
    fn parses_and_edits_preserving_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        assert_eq!(
            f.cfg.credentials.github.0[0].protected_branches,
            vec!["main", "master"]
        );
        assert_eq!(
            f.cfg.credentials.providers["anthropic"]["oauth_token"],
            ProviderValue::Ref("op://Private/claude/token".into())
        );
        f.add_rule(&Rule {
            id: Some("r2".into()),
            ..Rule::read("example.com")
        })
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# registries") && text.contains("example.com"));
        assert_eq!(f.cfg.allow.len(), 2);
        assert_eq!(f.remove_rules("r1").unwrap(), 1);
        assert_eq!(f.cfg.allow.len(), 1);
    }

    #[test]
    fn an_envs_drops_come_out_of_its_lists_and_leave_out_what_layers_under_it_give() {
        let text = "presets = [\"debian\", \"-npm\"]\nagents = [\"claude\", \"-codex\"]\n\n\
                    [deps]\nsystem = [\"-jq\", \"git\"]\nrun = [\"-make setup\"]\n\
                    hosts = [\"-dl.example\"]\n";
        let f = EnvFile::parse("t.toml".into(), text).unwrap();
        assert_eq!(f.cfg.presets, ["debian"]);
        assert_eq!(f.cfg.agents.names().collect::<Vec<_>>(), ["claude"]);
        assert_eq!(f.cfg.deps.system, ["git"]);
        assert_eq!(
            f.cfg.drops.names(),
            ["-npm", "-codex", "-jq", "-make setup", "-dl.example"]
        );

        let mut cfg = f.cfg.clone();
        cfg.presets.push("npm".into());
        cfg.agents.push("codex");
        cfg.deps = Deps {
            system: vec!["jq".into(), "git".into(), "ripgrep".into()],
            run: vec!["make setup".into(), "make db".into()],
            hosts: vec!["dl.example".into()],
        };
        f.cfg.drops.apply(&mut cfg);
        assert_eq!(cfg.presets, ["debian"]);
        assert_eq!(cfg.agents.names().collect::<Vec<_>>(), ["claude"]);
        assert_eq!(cfg.deps.system, ["git", "ripgrep"]);
        assert_eq!(cfg.deps.run, ["make db"]);
        assert!(cfg.deps.hosts.is_empty());

        // Tables drop as lists do, and a drop takes no options.
        let tables = EnvFile::parse("t.toml".into(), "[agents.claude]\n[agents.-codex]\n").unwrap();
        assert_eq!(tables.cfg.drops.agents, ["codex"]);
        for (text, says) in [
            ("presets = [\"-\"]", "names nothing"),
            ("presets = [\"npm\", \"-npm\"]", "both added and dropped"),
            ("presets = [\"-nmp\"]", "drops no preset luoto has"),
            ("agents = [\"-cladue\"]", "drops no agent luoto has"),
            ("[agents.-codex]\nmodel = \"x\"", "a drop takes no options"),
        ] {
            let Err(e) = EnvFile::parse("t.toml".into(), text) else {
                panic!("{text} loaded");
            };
            assert!(format!("{e:#}").contains(says), "{text}: {e:#}");
        }
    }

    #[test]
    fn a_drop_is_refused_where_nothing_lies_under_it() {
        let e = parse_global("[deps]\nsystem = [\"-jq\"]\n").unwrap_err();
        assert!(
            format!("{e:#}").contains("only an env's own file (envs/<env>.toml)"),
            "{e:#}"
        );
    }

    #[test]
    fn editing_a_list_keeps_its_drops_and_adding_a_thing_undoes_its_drop() {
        let text = "presets = [\"debian\", \"-npm\", \"-pypi\"]\nagents = [\"-codex\"]\n\n\
                    [deps]\nsystem = [\"-jq\"]\nhosts = [\"-dl.example\"]\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        f.set_list("presets", &["debian".into(), "github".into(), "npm".into()])
            .unwrap();
        assert_eq!(f.cfg.presets, ["debian", "github", "npm"]);
        assert_eq!(f.cfg.drops.presets, ["pypi"]);
        f.add_agent("codex").unwrap();
        f.add_system_package("jq").unwrap();
        f.add_install_hosts(&["dl.example".into()]).unwrap();
        assert!(f.cfg.agents.contains("codex"));
        assert_eq!(f.cfg.deps.system, ["jq"]);
        assert_eq!(f.cfg.deps.hosts, ["dl.example"]);
        assert_eq!(f.cfg.drops.names(), ["-pypi"]);
        // An agent's options undo its drop as adding it does.
        f.add_agent("-claude").unwrap();
        f.set_agent_opts("claude", &[("model", Some("opus"))])
            .unwrap();
        assert_eq!(
            f.cfg.agents.get("claude").unwrap().model.as_deref(),
            Some("opus")
        );
        assert!(f.cfg.drops.agents.is_empty());
    }

    #[test]
    fn a_credential_kind_replaces_only_the_providers_auth_keys() {
        let text = "[credentials.anthropic]\noauth_token = \"op://Private/claude/token\"\n\
                    # kept\nserver_tools = true\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let entries = |f: &EnvFile| f.cfg.credentials.providers["anthropic"].clone();

        let key = ProviderValue::Ref("keyring:luoto/anthropic.api_key".into());
        f.set_provider_kind("anthropic", "api_key", &key).unwrap();
        assert_eq!(
            entries(&f),
            BTreeMap::from([
                ("api_key".to_string(), key.clone()),
                ("server_tools".to_string(), ProviderValue::Flag(true)),
            ])
        );
        f.set_provider_kind("anthropic", "login_inside", &ProviderValue::Flag(true))
            .unwrap();
        assert_eq!(
            entries(&f),
            BTreeMap::from([
                ("login_inside".to_string(), ProviderValue::Flag(true)),
                ("server_tools".to_string(), ProviderValue::Flag(true)),
            ])
        );
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("# kept"), "{on_disk}");

        f.set_provider_kind("openai", "api_key", &key).unwrap();
        assert_eq!(f.cfg.credentials.providers["openai"]["api_key"], key);
        assert!(f.set_provider_kind("nobody", "api_key", &key).is_err());
    }

    #[test]
    fn a_need_writes_its_table_keeping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        let text = "[workspace]\ndir = \"/w\"\n\n[credentials.custom.stripe]\nhost = \"old.example\"\nsecret = \"env:OLD\"\nheader = \"x-key\" # kept\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        f.set_in_tables(
            &["credentials", "custom", "stripe"],
            vec![
                ("host", "api.stripe.com".into()),
                ("secret", "env:S".into()),
            ],
        )
        .unwrap();
        let c = &f.cfg.credentials.custom["stripe"];
        assert_eq!(
            (c.host.as_str(), c.secret.as_str(), c.header.as_str()),
            ("api.stripe.com", "env:S", "x-key")
        );
        let mut subs = toml_edit::Array::new();
        subs.push("00000000-0000-0000-0000-000000000001");
        f.set_in_tables(
            &["credentials", "azure"],
            vec![("subscriptions", subs.into())],
        )
        .unwrap();
        assert_eq!(
            f.cfg
                .credentials
                .azure
                .as_ref()
                .unwrap()
                .subscriptions
                .len(),
            1
        );
        let on_disk = std::fs::read_to_string(&path).unwrap();
        // A parent shows only as its children's headings.
        assert!(!on_disk.contains("[credentials]\n"), "{on_disk}");
        assert!(
            on_disk.contains("# kept") && on_disk.contains("[credentials.azure]"),
            "{on_disk}"
        );
    }

    #[test]
    fn a_repo_moves_within_its_credential_keeping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web.toml");
        let text = "presets = []\n\n\
                    [[credentials.github]]\n\
                    token = \"env:A\"   # acme's\n\
                    repos = [\"acme/web\"]\n\
                    read_repos = [\"Acme/API\"]\n\
                    protected_branches = [\"main\", \"release\"]\n\n\
                    [[credentials.github]]\n\
                    app_id = \"1\"\n\
                    installation_id = 2\n\
                    private_key = \"env:K\"\n\
                    repos = [\"other/x\"]\n\n\
                    [[credentials.git]]\n\
                    host = \"gitlab.com\"\n\
                    read_repos = [\"group/api\"]\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let mut relist = |key: &str, host: Option<&str>, repo: &str, to, token| {
            let repo = repo.to_string();
            f.relist_repo(key, host, &|e| e.eq_ignore_ascii_case(&repo), to, token)
                .unwrap()
        };
        assert_eq!(
            relist("github", None, "acme/api", ListAs::Write, Some("env:B")),
            Relisted::Moved
        );
        assert_eq!(
            relist("github", None, "acme/new", ListAs::Read, None),
            Relisted::No
        );
        assert_eq!(
            relist("azure_devops", None, "acme/api", ListAs::Read, None),
            Relisted::No
        );
        // Another host's credential stays as it is.
        assert_eq!(
            relist(
                "git",
                Some("forge.example"),
                "group/api",
                ListAs::Write,
                None
            ),
            Relisted::No
        );
        assert_eq!(
            relist("git", Some("GitLab.com"), "group/api", ListAs::Write, None),
            Relisted::Moved
        );
        // The App's only repo out: a credential that lists none goes, the other stays.
        assert_eq!(
            relist("github", None, "other/x", ListAs::Nowhere, None),
            Relisted::Emptied
        );
        let gh = &f.cfg.credentials.github.0;
        assert_eq!(gh.len(), 1);
        assert_eq!(gh[0].repos, ["acme/web", "Acme/API"]);
        assert!(gh[0].read_repos.is_empty());
        assert_eq!(gh[0].token.as_deref(), Some("env:B"));
        assert_eq!(gh[0].protected_branches, ["main", "release"]);
        assert_eq!(f.cfg.credentials.git[0].repos, ["group/api"]);
        assert!(f.cfg.credentials.git[0].read_repos.is_empty());
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("# acme's"), "{on_disk}");
        assert!(!on_disk.contains("app_id"), "{on_disk}");
    }

    #[test]
    fn denies_and_mutes_parse_and_layer_under_the_env() {
        let env = r#"
[[deny]]
host = "registry.npmjs.org"
paths = ["/-/npm/v1/security/**"]
methods = ["POST"]

[[mute]]
host = "telemetry.example"
"#;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = EnvFile::parse(dir.path().join("t.toml"), env).unwrap().cfg;
        assert_eq!(cfg.deny[0].methods, ["POST"]);
        for bad in [
            "[[deny]]\nhost = \"x.example\"\naccess = \"write\"",
            "[[mute]]\nhost = \"x.example\"\nmethods = [\"GET\"]",
        ] {
            assert!(
                EnvFile::parse(dir.path().join("t.toml"), bad).is_err(),
                "{bad}"
            );
        }

        let text = "[[deny]]\nhost = \"collector.example\"\n\n[[mute]]\nhost = \"stats.example\"\npaths = [\"/v1/**\"]\n";
        let global: GlobalConfig = toml::from_str(text).unwrap();
        // `luoto setup` writes config.toml back whole: the entries survive it.
        let again: GlobalConfig =
            toml::from_str(&toml::to_string_pretty(&global).unwrap()).unwrap();
        assert_eq!(
            (again.deny, again.mute),
            (global.deny.clone(), global.mute.clone())
        );
        global.layer_under(&mut cfg);
        let hosts: Vec<&str> = cfg.deny.iter().map(|d| d.host.as_str()).collect();
        assert_eq!(hosts, ["collector.example", "registry.npmjs.org"]);
        assert_eq!(cfg.deny[0].note.as_deref(), Some("config.toml"));
        let muted: Vec<&str> = cfg.mute.iter().map(|m| m.host.as_str()).collect();
        assert_eq!(muted, ["stats.example", "telemetry.example"]);
    }

    #[test]
    fn open_egress_is_written_as_a_window_and_closed_in_place() {
        let text = "# my env\npresets = []\n\n[egress]\nopen = true\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let now = chrono::Utc::now();
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), Some(None));
        let until: chrono::DateTime<chrono::Utc> = "2099-01-01T12:00:00Z".parse().unwrap();
        f.set_open(Some(until)).unwrap();
        assert_eq!(
            f.cfg.egress,
            Egress {
                open: false,
                open_until: Some(until)
            }
        );
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), Some(Some(until)));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("open_until = \"2099-01-01T12:00:00Z\"") && !saved.contains("open ="),
            "{saved}"
        );
        f.set_open(None).unwrap();
        assert_eq!(f.cfg.egress, Egress::default());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.starts_with("# my env") && !saved.contains("egress"),
            "{saved}"
        );

        // A window that has passed is closed, and `up` drops it from the file.
        let past = "[egress]\nopen_until = \"2000-01-01T00:00:00Z\"\n";
        std::fs::write(&path, past).unwrap();
        let mut f = EnvFile::parse(path.clone(), past).unwrap();
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), None);
        f.prune_expired().unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("egress"));

        let both = "[egress]\nopen = true\nopen_until = \"2099-01-01T00:00:00Z\"\n";
        let f = EnvFile::parse(path.clone(), both).unwrap();
        assert!(f.cfg.egress.open_at(now).is_err());
        assert!(EnvFile::parse(path.clone(), "[egress]\nopen = \"yes\"\n").is_err());
        assert!(EnvFile::parse(path, "[egress]\nopen_for = \"1h\"\n").is_err());

        let e = parse_global("[egress]\nopen = true\n").unwrap_err();
        assert!(format!("{e:#}").contains("luoto egress open -e"), "{e:#}");
    }

    /// config.toml as `luoto setup` wrote it in each release
    /// (`cli/tests/fixtures/upgrade/<version>/global/`).
    #[test]
    fn config_toml_released_versions_wrote_loads() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upgrade");
        let mut seen = 0;
        for version in std::fs::read_dir(&fixtures).unwrap().flatten() {
            let file = version.path().join("global").join("config.toml");
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            seen += 1;
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            };
            std::fs::create_dir_all(&paths.config).unwrap();
            std::fs::write(paths.global_config(), &text).unwrap();
            let at = file.display();
            let g = load_global(&paths).unwrap_or_else(|e| panic!("{at}: {e:#}"));
            assert_eq!(
                (g.runtime.as_deref(), g.connection.as_deref()),
                (Some("podman"), Some("luoto")),
                "{at}"
            );
            assert_eq!(
                g.gvisor.as_deref(),
                Some("/usr/local/lib/gvisor/luoto-runsc")
            );
            assert_eq!(g.cas.len(), 1, "{at}");
        }
        assert!(seen >= 2, "only {seen} fixtures");
    }

    #[test]
    fn pulling_on_stop_is_set_in_an_envs_own_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web.toml");
        let text = "# my env\n[workspace]\ndir = \"/srv/web\"\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        assert!(!f.cfg.workspace.dangerously_pull_on_stop);
        f.set_pull_on_stop(true).unwrap();
        assert!(f.cfg.workspace.dangerously_pull_on_stop);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("dir = \"/srv/web\"\ndangerously_pull_on_stop = true"),
            "{saved}"
        );
        f.set_pull_on_stop(false).unwrap();
        // Saving writes the current format, under the file's opening comment.
        let current = format!(
            "# my env\nversion = {}\n[workspace]\ndir = \"/srv/web\"\n",
            crate::format::CURRENT
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), current);

        let e = parse_global("[workspace]\ndangerously_pull_on_stop = true\n").unwrap_err();
        assert!(
            format!("{e:#}").contains("luoto pull --on-stop on -e"),
            "{e:#}"
        );

        let folder = |dir: Option<&str>, repo: Option<&str>| Workspace {
            dir: dir.map(str::to_string),
            repos: repo
                .map(|d| {
                    let r = Repo {
                        dir: Some(d.to_string()),
                        ..Default::default()
                    };
                    BTreeMap::from([("api".to_string(), r)])
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        assert!(folder(Some("/srv/web"), None).has_folder());
        assert!(folder(None, Some("/srv/api")).has_folder());
        assert!(!folder(None, None).has_folder());
        let cloned = Workspace {
            url: Some("acme/web".into()),
            ..Default::default()
        };
        assert!(!cloned.has_folder());
    }

    #[test]
    fn appends_rules_to_inline_empty_allow() {
        let text = "presets = [\"npm\"]\nallow = []\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path, text).unwrap();
        f.add_rule(&Rule::read("docs.rs")).unwrap();
        assert_eq!(f.cfg.allow.len(), 1);
    }

    #[test]
    fn rules_are_added_and_pruned_in_place() {
        let text = "# my env\npresets = []\n\n[[allow]]\nid = \"old\"\nhost = \"a.example\"\nexpires = \"2000-01-01T00:00:00Z\"\n\n[[allow]]\nid = \"keep\"\nhost = \"b.example\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        f.add_rules(&[Rule::read("c.example"), Rule::read("d.example")])
            .unwrap();
        assert_eq!(f.prune_expired().unwrap(), 1);
        assert_eq!(f.remove_rules("c.example").unwrap(), 1);
        let hosts: Vec<&str> = f.cfg.allow.iter().map(|r| r.host.as_str()).collect();
        assert_eq!(hosts, ["b.example", "d.example"]);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.starts_with("# my env") && !saved.contains("a.example"));
    }

    #[test]
    fn a_rule_is_replaced_in_place_and_only_by_its_id() {
        let text = "# my env\n[[allow]]\nid = \"a\"\nhost = \"same.example\"\n\n[[allow]]\nid = \"b\"\nhost = \"same.example\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let new = Rule {
            id: Some("c".into()),
            allow_private: true,
            ..Rule::read("same.example")
        };
        assert!(f.replace_rule("a", &new).unwrap());
        let ids: Vec<&str> = f.cfg.allow.iter().filter_map(|r| r.id.as_deref()).collect();
        // The other rule for the same host stays, and the replaced one keeps its place.
        assert_eq!(ids, ["c", "b"]);
        let saved = EnvFile::parse(path.clone(), &std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved.cfg.allow, f.cfg.allow);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("# my env")
        );
        assert!(!f.replace_rule("gone", &new).unwrap());
    }

    #[test]
    fn a_workspace_is_a_folder_or_a_remote_never_both() {
        let f = EnvFile::parse(
            "t.toml".into(),
            "[workspace]\nurl = \"acme/web\"\nbranch = \"develop\"\n",
        )
        .unwrap();
        assert_eq!(f.cfg.workspace.dir, None);
        assert_eq!(f.cfg.workspace.url.as_deref(), Some("acme/web"));
        assert_eq!(f.cfg.workspace.branch.as_deref(), Some("develop"));
        assert!(crate::compile::compile("web", &f.cfg, None, &[]).is_ok());
        let both = EnvFile::parse(
            "t.toml".into(),
            "[workspace]\ndir = \"/home/me/web\"\nurl = \"acme/web\"\n",
        )
        .unwrap();
        let Err(e) = crate::compile::compile("web", &both.cfg, None, &[]) else {
            panic!("a folder and a remote compiled");
        };
        assert!(format!("{e:#}").contains("not both"), "{e:#}");
    }

    #[test]
    fn repos_are_added_and_removed_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        let web = Repo {
            url: Some("acme/web".into()),
            branch: Some("dev".into()),
            ..Default::default()
        };
        f.set_repo("web", &web).unwrap();
        f.set_repo(
            "api",
            &Repo {
                dir: Some("/home/me/api".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("[workspace.repos.web]") && saved.contains("# my env"));
        assert_eq!(f.cfg.workspace.dir.as_deref(), Some("/home/me/foo"));
        assert_eq!(f.cfg.workspace.repos["web"], web);
        f.remove_repo("web").unwrap();
        f.remove_repo("api").unwrap();
        assert!(f.cfg.workspace.repos.is_empty());
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("workspace.repos")
        );
    }

    #[test]
    fn github_credentials_are_one_table_or_several() {
        let one: EnvConfig =
            toml::from_str("[credentials.github]\ntoken = \"env:T\"\nrepos = [\"o/r\"]\n").unwrap();
        assert_eq!(one.credentials.github.0.len(), 1);
        let two: EnvConfig = toml::from_str(
            "[[credentials.github]]\ntoken = \"env:A\"\nrepos = [\"a/r\"]\n[[credentials.github]]\ntoken = \"env:B\"\nread_repos = [\"b/r\"]\n",
        )
        .unwrap();
        assert!(two.credentials.github.covers("B/R", false));
        assert!(!two.credentials.github.covers("b/r", true));
        let typo = toml::from_str::<EnvConfig>(
            "[credentials.github]\ntoken = \"env:T\"\nrepo = [\"o/r\"]\n",
        );
        assert!(typo.unwrap_err().to_string().contains("repo"));
        // Written back in the form it was read.
        assert!(
            toml::to_string(&one)
                .unwrap()
                .contains("[credentials.github]")
        );
        assert!(
            toml::to_string(&two)
                .unwrap()
                .contains("[[credentials.github]]")
        );
    }

    #[test]
    fn git_credentials_are_written_per_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        // A repo of an owner the App covers joins it.
        f.add_github_repos("octo", None, &["octo/bar".into()], false)
            .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 1);
        assert!(f.cfg.credentials.github.covers("octo/bar", true));
        // Another owner's gets a credential of its own; the table becomes an array.
        f.add_github_repos(
            "acme",
            Some("op://v/acme/token"),
            &["acme/web".into()],
            true,
        )
        .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert!(f.cfg.credentials.github.covers("acme/web", false));
        assert!(!f.cfg.credentials.github.covers("acme/web", true));
        f.add_github_repos("acme", None, &["acme/api".into()], false)
            .unwrap();
        assert_eq!(f.cfg.credentials.github.0[1].repos, ["acme/api"]);
        // The same token for a third owner joins the credential that has it.
        f.add_github_repos(
            "acme-oss",
            Some("op://v/acme/token"),
            &["acme-oss/ds".into()],
            false,
        )
        .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert_eq!(
            f.cfg.credentials.github.0[1].repos,
            ["acme/api", "acme-oss/ds"]
        );
        assert!(
            f.add_github_repos("other", None, &["other/x".into()], false)
                .is_err()
        );
        f.add_azure_repos(Some("op://v/ado/pat"), &["org/P/r".into()], false)
            .unwrap();
        f.add_azure_repos(None, &["org/P/s".into()], true).unwrap();
        let ado = f.cfg.credentials.azure_devops.as_ref().unwrap();
        assert_eq!((ado.repos.len(), ado.read_repos.len()), (1, 1));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("[[credentials.github]]") && saved.contains("# my env"));
    }

    #[test]
    fn feeds_join_the_azure_devops_credential_and_leave_it_with_its_repos() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        assert!(
            f.add_azure_feeds(None, &["acme/Web/packages".into()])
                .is_err()
        );
        f.add_azure_feeds(Some("op://v/ado/pat"), &["acme/Web/packages".into()])
            .unwrap();
        f.add_azure_feeds(None, &["ACME/web/packages".into(), "acme/tools".into()])
            .unwrap();
        f.add_azure_repos(None, &["acme/Web/site".into()], true)
            .unwrap();
        let ado = f.cfg.credentials.azure_devops.as_ref().unwrap();
        assert_eq!(ado.feeds, ["acme/Web/packages", "acme/tools"]);
        assert_eq!(ado.token, "op://v/ado/pat");
        // The last repo goes; the feeds keep the credential.
        let same = |e: &str| e == "acme/Web/site";
        assert!(matches!(
            f.relist_repo("azure_devops", None, &same, ListAs::Nowhere, None)
                .unwrap(),
            Relisted::Moved
        ));
        assert!(f.remove_azure_feed(&|e| e == "acme/tools").unwrap());
        assert!(!f.remove_azure_feed(&|e| e == "acme/tools").unwrap());
        assert!(f.cfg.credentials.azure_devops.is_some());
        assert!(f.remove_azure_feed(&|e| e == "acme/Web/packages").unwrap());
        assert!(f.cfg.credentials.azure_devops.is_none());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("azure_devops") && saved.contains("# my env"));
    }

    #[test]
    fn github_feeds_get_a_credential_of_their_own_and_forge_feeds_their_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        f.add_github_repos("acme", Some("op://v/gh/fine"), &["acme/web".into()], false)
            .unwrap();
        assert!(f.add_github_feeds(None, &["acme".into()]).is_err());
        f.add_github_feeds(Some("op://v/gh/classic"), &["acme".into()])
            .unwrap();
        f.add_github_feeds(None, &["tools".into()]).unwrap();
        // The sample's App, acme's repos' fine-grained token, and the feeds' classic one.
        let gh = &f.cfg.credentials.github.0;
        assert_eq!(gh.len(), 3, "the repos' token isn't the feeds'");
        assert_eq!(gh[1].token.as_deref(), Some("op://v/gh/fine"));
        assert!(gh[1].feeds.is_empty());
        assert_eq!(gh[2].token.as_deref(), Some("op://v/gh/classic"));
        assert_eq!(gh[2].feeds, ["acme", "tools"]);
        assert!(f.remove_feed(None, &|e| e == "acme").unwrap());
        assert!(f.remove_feed(None, &|e| e == "tools").unwrap());
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert!(!f.remove_feed(None, &|e| e == "tools").unwrap());

        let forge = GitCred {
            host: "git.acme.internal:3443".into(),
            token: Some("env:FORGE".into()),
            username: "oauth2".into(),
            private: true,
            ..Default::default()
        };
        f.add_git_feeds(&forge, &["/api/packages/acme".into()])
            .unwrap();
        f.set_git_ca("git.acme.internal:3443", "~/certs/ca.pem")
            .unwrap();
        let git = &f.cfg.credentials.git[0];
        assert_eq!(git.feeds, ["/api/packages/acme"]);
        assert!(git.private);
        assert_eq!(git.ca.as_deref(), Some("~/certs/ca.pem"));
        assert!(
            f.remove_feed(Some("GIT.acme.internal:3443"), &|e| e
                == "/api/packages/acme")
                .unwrap()
        );
        assert!(f.cfg.credentials.git.is_empty());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# my env"));
    }

    #[test]
    fn agents_are_a_list_or_tables_with_options() {
        let list: EnvConfig = toml::from_str("agents = [\"claude\", \"codex\"]").unwrap();
        assert_eq!(list.agents.names().count(), 2);
        assert!(toml::to_string(&list).unwrap().contains("agents = ["));
        let tables: EnvConfig =
            toml::from_str("[agents.claude]\nmodel = \"opus\"\n\n[agents.codex]\n").unwrap();
        assert_eq!(
            tables.agents.get("claude").unwrap().model.as_deref(),
            Some("opus")
        );
        assert!(tables.agents.contains("codex"));
        assert!(
            toml::to_string(&tables)
                .unwrap()
                .contains("[agents.claude]")
        );
        assert!(toml::from_str::<EnvConfig>("[agents.claude]\nmodle = \"x\"").is_err());

        // luoto.toml's agents join; config.toml's give options, never agents.
        let mut own = tables.agents.clone();
        own.layer_under(&Agents(vec![(
            "claude".into(),
            AgentOpts {
                model: Some("sonnet".into()),
                effort: Some("high".into()),
                ..Default::default()
            },
        )]));
        own.layer_under(&Agents::from_names(["opencode".to_string()]));
        let claude = own.get("claude").unwrap();
        assert_eq!(
            (claude.model.as_deref(), claude.effort.as_deref()),
            (Some("opus"), Some("high"))
        );
        assert!(own.contains("opencode"));
        let global: GlobalConfig =
            toml::from_str("[agents.codex]\neffort = \"low\"\n[agents.copilot]\nmodel = \"x\"")
                .unwrap();
        own.fill_options(&global.agents);
        assert_eq!(own.get("codex").unwrap().effort.as_deref(), Some("low"));
        assert!(!own.contains("copilot"));
    }

    #[test]
    fn agents_are_added_in_the_files_form() {
        let dir = tempfile::tempdir().unwrap();
        for (text, want) in [
            (
                "agents = [\"claude\"]\n",
                "agents = [\"claude\", \"codex\"]",
            ),
            ("[agents.claude]\nmodel = \"opus\"\n", "[agents.codex]"),
            ("presets = []\n", "agents = [\"codex\"]"),
        ] {
            let path = dir.path().join("t.toml");
            std::fs::write(&path, text).unwrap();
            let mut f = EnvFile::parse(path.clone(), text).unwrap();
            f.add_agent("codex").unwrap();
            assert!(
                std::fs::read_to_string(&path).unwrap().contains(want),
                "{text}"
            );
            assert!(f.cfg.agents.contains("codex"));
            f.remove_agent("codex").unwrap();
            assert!(!f.cfg.agents.contains("codex"));
            assert!(
                !std::fs::read_to_string(&path).unwrap().contains("codex"),
                "{text}"
            );
        }
    }

    #[test]
    fn names_are_restricted() {
        assert!(validate_name("my-env-2").is_ok());
        assert!(validate_name("My_Env").is_err());
        assert!(validate_name("../x").is_err());
        assert!(validate_name("vault").is_err());
        assert!(validate_name("dev").is_err());
        assert!(validate_name("dev-web").is_err());
        assert!(validate_name("devops").is_ok());
    }
}

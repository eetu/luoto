//! What config.toml and an env file hold.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use shared::policy::{AccessLevel, Deny, Mute, Rule};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GlobalConfig {
    /// The config format (`format.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// `podman`, `docker` or `container` (Apple's), or a path to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Podman connection / Docker context to use (e.g. the dedicated `umpio` machine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Stop an env after this long with nothing running in it (`30m`, `2h`, `off`); default
    /// 30 minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_stop: Option<String>,
    /// `umpio prune --envs` removes envs not used for this long (`30d`, `12h`); default 30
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
    /// gVisor's `runsc` inside the runtime, which dev containers run on; set by `umpio setup`.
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
    /// and its umpio.toml's `false` take precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo: Option<bool>,
    /// Editor `umpio open` launches (`zed`, `code`, `cursor`, `ssh`); default: the first one
    /// installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
    /// Installed in every env on `up`, under each env's umpio.toml's and its own `[install]`.
    #[serde(default, skip_serializing_if = "is_default")]
    pub install: Install,
    /// Default options for agents (`[agents.claude] model = "opus"`), wherever an env has
    /// the agent; its umpio.toml and its own config take precedence. Adds no agent to an env.
    #[serde(default, skip_serializing_if = "Agents::is_empty")]
    pub agents: Agents,
    /// Denies for every env, under each env's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<Deny>,
    /// Mutes for every env, beside each env's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mute: Vec<Mute>,
    /// PEM files of CAs every env trusts for every host, besides the public roots: a company
    /// network's that inspects TLS, roots this Mac trusts (`umpio setup` offers them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas: Vec<String>,
    /// Refused, with where credentials go instead ([`env_only`]).
    #[serde(
        rename = "credentials",
        default,
        skip_serializing,
        deserialize_with = "env_only"
    )]
    pub(super) _credentials: (),
    /// Refused: egress opens per env ([`open_per_env`]).
    #[serde(
        rename = "egress",
        default,
        skip_serializing,
        deserialize_with = "open_per_env"
    )]
    pub(super) _egress: (),
    /// Refused: a workspace is one env's ([`workspace_per_env`]).
    #[serde(
        rename = "workspace",
        default,
        skip_serializing,
        deserialize_with = "workspace_per_env"
    )]
    pub(super) _workspace: (),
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
        "a workspace is one env's: `dangerously_pull_on_stop` is set per env (`umpio pull \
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
        "egress opens for one env at a time (`umpio egress open -e <env>`), not in config.toml",
    ))
}

impl GlobalConfig {
    /// The mutes an env with config `cfg` has: these and its own (a umpio.toml has none).
    pub fn mutes_for(&self, cfg: &EnvConfig) -> Vec<Mute> {
        self.mute.iter().chain(&cfg.mute).cloned().collect()
    }

    /// Put these denies, mutes, CAs and `[install]` under an env's, each deny noting where it
    /// came from.
    pub fn layer_under(&self, cfg: &mut EnvConfig) {
        cfg.install = crate::deps::merged(&self.install, &cfg.install);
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
    /// Ref to the service account token, e.g. `keyring:umpio/op-sa`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSource {
    pub addr: String,
    /// Ref to a token, e.g. `keyring:umpio/vault` or `env:VAULT_TOKEN`.
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// `[install]`: software for the dev container, installed inside the sandbox on `up`. The
/// same table in config.toml, a umpio.toml and an env's file, layered in that order.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Install {
    /// Packages for the image's package manager (apt, apk or dnf).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// Shell commands run as the dev user in their home after packages and toolchains;
    /// rerun when `packages` or `run` change, so keep them safe to repeat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run: Vec<String>,
    /// Extra hosts readable only while packages and toolchains install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Toolchains (mise `[tools]` syntax), by tool; the project's own version files
    /// (`.tool-versions`, `.node-version`, `mise.toml`, …) take precedence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, toml::Value>,
}

/// What an env's own file drops of what config.toml and its accepted umpio.toml give it:
/// `-name` in its `presets`, `agents` and `[install]` lists, taken out of them as it loads
/// (`EnvFile::parse`) and applied once the layers are merged (`env::layered`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Drops {
    pub presets: Vec<String>,
    pub agents: Vec<String>,
    pub packages: Vec<String>,
    pub run: Vec<String>,
    pub hosts: Vec<String>,
}

impl Drops {
    /// Take the `-name` entries out of `cfg`'s own lists.
    pub(super) fn take(cfg: &mut EnvConfig) -> Result<Drops> {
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
            packages: split("install.packages", &mut cfg.install.packages)?,
            run: split("install.run", &mut cfg.install.run)?,
            hosts: split("install.hosts", &mut cfg.install.hosts)?,
        };
        if let Some(p) = drops
            .presets
            .iter()
            .find(|p| shared::presets::get(p).is_none())
        {
            bail!("presets: `-{p}` drops no preset umpio has");
        }
        if let Some(a) = drops
            .agents
            .iter()
            .find(|a| shared::profiles::agent(a).is_none())
        {
            bail!("agents: `-{a}` drops no agent umpio has");
        }
        Ok(drops)
    }

    /// Drop what these name from `cfg`, its layers merged.
    pub fn apply(&self, cfg: &mut EnvConfig) {
        let keep = |list: &mut Vec<String>, drops: &[String]| list.retain(|n| !drops.contains(n));
        keep(&mut cfg.presets, &self.presets);
        cfg.agents.0.retain(|(n, _)| !self.agents.contains(n));
        keep(&mut cfg.install.packages, &self.packages);
        keep(&mut cfg.install.run, &self.run);
        keep(&mut cfg.install.hosts, &self.hosts);
    }

    pub fn is_empty(&self) -> bool {
        *self == Drops::default()
    }

    /// What these drop, as the env's file writes it (`-npm`).
    pub fn names(&self) -> Vec<String> {
        [
            &self.presets,
            &self.agents,
            &self.packages,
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
    /// first `up`; `umpio pull` writes back to it. An env has this or `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// `dir` is mounted at `/workspace` instead of copied in (`umpio init --mount`): the env
    /// reads and writes the folder itself, every file, and there is nothing to pull. Only this
    /// file sets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mount: bool,
    /// A remote cloned into `/workspace` inside the env, through the gate, on the first `up`
    /// (`repos::clone_workspace`): the env has nothing on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The branch that clone checks out (default: the remote's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Repositories beside the folder, each at `/workspace/<name>` (`repos.rs`), over the
    /// accepted umpio.toml's of the same name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, Repo>,
    /// Every stop of the env first pulls its files into its folder (and its folder repos'),
    /// with nobody reviewing them (`autopull.rs`). Only this file sets it (`umpio pull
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
            None => self.copied().is_some(),
        }
    }

    /// Whether `path` in the env (`/workspace` or under it) is a folder of this machine
    /// itself, mounted: what its repos hold, commits and stashes too, is here already.
    pub fn on_this_machine(&self, path: &str) -> bool {
        self.mount && (path == "/workspace" || path.starts_with("/workspace/"))
    }

    /// Whether a pull has a folder of this machine to write: the env's own, or a repo's.
    pub fn has_folder(&self) -> bool {
        self.copied().is_some() || self.repos.values().any(|r| r.dir.is_some())
    }

    /// The folder of this machine copied into `/workspace`: none when it is mounted there.
    pub fn copied(&self) -> Option<&str> {
        self.dir.as_deref().filter(|_| !self.mount)
    }

    /// `[workspace]` as written: a mounted one is a folder of this machine, with nothing to
    /// pull and only remotes beside it (a folder there would be copied into it).
    pub fn check(&self) -> Result<()> {
        if !self.mount {
            return Ok(());
        }
        if self.dir.is_none() {
            bail!("[workspace] mount: only a folder of this machine (`dir`) is mounted");
        }
        if self.dangerously_pull_on_stop {
            bail!("[workspace]: a mounted folder has nothing to pull on stop");
        }
        if let Some(name) = self
            .repos
            .iter()
            .find_map(|(n, r)| r.dir.as_ref().map(|_| n))
        {
            bail!(
                "[workspace.repos.{}]: beside a mounted folder a repo is a remote; a folder of \
                 this machine is a share of its own (`umpio share add --mount`)",
                crate::text::display(name)
            );
        }
        Ok(())
    }
}

/// A repository in the workspace: a host folder copied in, or a remote cloned in the env.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    /// A host folder (absolute), copied in on the env's next `up`; `umpio pull` writes back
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
    /// Ref to the App private key (PEM), e.g. `op://Dev/umpio-gh-app/private key`.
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
pub(super) fn auth_keys(provider: &str) -> Result<Vec<String>> {
    let p = shared::profiles::provider(provider)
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
    /// config.toml and a umpio.toml's `false`.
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
    /// Open egress (`umpio egress open`); only this file sets it.
    #[serde(default, skip_serializing_if = "is_default")]
    pub egress: Egress,
    /// Requests refused whatever allows them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<Deny>,
    /// Denials left out of `umpio egress` and the UI.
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
    /// (`umpio share`, `shares.rs`). Only the env's own file names them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shares: BTreeMap<String, crate::shares::Share>,
    /// Transparent catch-all for tools that ignore the proxy settings (default on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent: Option<bool>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub install: Install,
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
    /// The CA's certificate (PEM), as a project's umpio.toml gave it.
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
    /// Any HTTP(S) host no rule allows, until `umpio egress close`: written by hand only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open: bool,
    /// The same until then (`umpio egress open --for 1h`).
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
                 time; keep one (`umpio egress open --for 1h` writes `open_until`)"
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
    /// its provider. Each developer's own: a umpio.toml can't set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_server: Option<String>,
    /// Arguments for every start through the CLI (`agent run`, `umpio run`), after its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Arguments for `umpio run` only, after `args`.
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

    /// Lay `lower` (the accepted umpio.toml) under these: its agents join, and its options fill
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
    /// The env's isolation: its own choice, else gVisor when `umpio setup` installed it; gVisor
    /// whatever it chose under a baseline that says so.
    pub fn isolation(&self, global: &GlobalConfig) -> Isolation {
        self.baseline
            .isolation(self.isolation.unwrap_or(if global.gvisor.is_some() {
                Isolation::Gvisor
            } else {
                Isolation::Container
            }))
    }

    /// Whether the dev user may become root: the env's own choice (with its umpio.toml's
    /// `false` layered in), else config.toml's, else yes.
    pub fn sudo(&self, global: &GlobalConfig) -> bool {
        self.sudo.or(global.sudo).unwrap_or(true)
    }
}

pub(crate) fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn an_envs_drops_come_out_of_its_lists_and_leave_out_what_layers_under_it_give() {
        let text = "presets = [\"debian\", \"-npm\"]\nagents = [\"claude\", \"-codex\"]\n\n\
                    [install]\npackages = [\"-jq\", \"git\"]\nrun = [\"-make setup\"]\n\
                    hosts = [\"-dl.example\"]\n";
        let f = EnvFile::parse("t.toml".into(), text).unwrap();
        assert_eq!(f.cfg.presets, ["debian"]);
        assert_eq!(f.cfg.agents.names().collect::<Vec<_>>(), ["claude"]);
        assert_eq!(f.cfg.install.packages, ["git"]);
        assert_eq!(
            f.cfg.drops.names(),
            ["-npm", "-codex", "-jq", "-make setup", "-dl.example"]
        );

        let mut cfg = f.cfg.clone();
        cfg.presets.push("npm".into());
        cfg.agents.push("codex");
        cfg.install = Install {
            packages: vec!["jq".into(), "git".into(), "ripgrep".into()],
            run: vec!["make setup".into(), "make db".into()],
            hosts: vec!["dl.example".into()],
            ..Install::default()
        };
        f.cfg.drops.apply(&mut cfg);
        assert_eq!(cfg.presets, ["debian"]);
        assert_eq!(cfg.agents.names().collect::<Vec<_>>(), ["claude"]);
        assert_eq!(cfg.install.packages, ["git", "ripgrep"]);
        assert_eq!(cfg.install.run, ["make db"]);
        assert!(cfg.install.hosts.is_empty());

        // Tables drop as lists do, and a drop takes no options.
        let tables = EnvFile::parse("t.toml".into(), "[agents.claude]\n[agents.-codex]\n").unwrap();
        assert_eq!(tables.cfg.drops.agents, ["codex"]);
        for (text, says) in [
            ("presets = [\"-\"]", "names nothing"),
            ("presets = [\"npm\", \"-npm\"]", "both added and dropped"),
            ("presets = [\"-nmp\"]", "drops no preset umpio has"),
            ("agents = [\"-cladue\"]", "drops no agent umpio has"),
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
        let e = parse_global("[install]\npackages = [\"-jq\"]\n").unwrap_err();
        assert!(
            format!("{e:#}").contains("only an env's own file (envs/<env>.toml)"),
            "{e:#}"
        );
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
        // `umpio setup` writes config.toml back whole: the entries survive it.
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
    fn a_mounted_workspace_is_a_folder_with_nothing_to_pull_and_only_remotes_beside_it() {
        let mounted = "[workspace]\ndir = \"/home/me/web\"\nmount = true\n";
        let f = EnvFile::parse("t.toml".into(), mounted).unwrap();
        assert!(f.cfg.workspace.mount);
        assert_eq!(f.cfg.workspace.copied(), None);
        assert!(!f.cfg.workspace.has_folder());
        let remote = format!("{mounted}\n[workspace.repos.lib]\nurl = \"acme/lib\"\n");
        assert!(EnvFile::parse("t.toml".into(), &remote).is_ok());
        for (text, says) in [
            (
                "[workspace]\nurl = \"acme/web\"\nmount = true\n".to_string(),
                "only a folder of this machine (`dir`) is mounted",
            ),
            (
                format!("{mounted}dangerously_pull_on_stop = true\n"),
                "nothing to pull on stop",
            ),
            (
                format!("{mounted}\n[workspace.repos.lib]\ndir = \"~/lib\"\n"),
                "[workspace.repos.lib]: beside a mounted folder a repo is a remote",
            ),
        ] {
            let Err(e) = EnvFile::parse("t.toml".into(), &text) else {
                panic!("{text} loaded");
            };
            assert!(format!("{e:#}").contains(says), "{text}: {e:#}");
        }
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

        // umpio.toml's agents join; config.toml's give options, never agents.
        let mut own = tables.agents;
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
}

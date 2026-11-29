//! What the vault holds, in memory only: root secrets by source ref, each env's token hash
//! and bindings, the tokens minted for them, and the SSH sessions bound on agent connections.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use luoto_shared::creds::{AgentRequest, BindingSpec, CredentialError, CredentialValue};
use luoto_shared::ctl::{VaultEnvSummary, VaultStatus};
use luoto_shared::events::{Event, Source};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{agent, entra, github};

struct EnvEntry {
    token_sha256: [u8; 32],
    bindings: BTreeMap<String, BindingSpec>,
    /// New on every bind and wipe: a token minted under an older one is not kept or handed out.
    generation: u64,
}

/// An env and one of its bindings.
type Key = (String, String);

#[derive(Default)]
struct Inner {
    secrets: HashMap<String, Zeroizing<String>>,
    envs: HashMap<String, EnvEntry>,
    minted: HashMap<Key, (Zeroizing<String>, DateTime<Utc>)>,
    /// The last mint that failed for each binding: its error, when, and the env's generation
    /// then (a new one, from a bind, a wipe or a changed secret, tries again at once).
    failed: HashMap<Key, (String, Instant, u64)>,
    /// The last generation given out; none repeats, across unbinds too.
    generation: u64,
}

impl Inner {
    fn next_generation(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    fn generation_of(&self, env: &str) -> Option<u64> {
        self.envs.get(env).map(|e| e.generation)
    }
}

/// Mints one request tries while the env's bindings keep changing under them.
const MINT_ATTEMPTS: usize = 3;
/// How long a failed mint's error is the answer. Code in the sandbox makes the gate ask for a
/// token with every request to the host, and a mint that fails (a revoked secret, throttling,
/// a removed App installation) would post to Entra ID or GitHub as often: this keeps it to
/// two a minute per binding, while a new secret (`luoto vault reload`) is tried at once.
const MINT_RETRY_AFTER: Duration = Duration::from_secs(30);

pub struct Vault {
    started: DateTime<Utc>,
    run: String,
    seq: AtomicU64,
    inner: Mutex<Inner>,
    tls: Arc<rustls::ClientConfig>,
    /// SSH sessions bound on each env's agent connections.
    sessions: Mutex<agent::Sessions>,
    /// One mint at a time for each binding: requests that come meanwhile take its token.
    minting: Mutex<HashMap<Key, Arc<tokio::sync::Mutex<()>>>>,
}

/// TLS towards where tokens are minted: GitHub's API and Microsoft Entra ID.
pub fn client_tls() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls
}

impl Vault {
    pub fn new(tls: rustls::ClientConfig) -> Self {
        Vault {
            started: Utc::now(),
            run: hex::encode(rand::random::<[u8; 8]>()),
            seq: AtomicU64::new(0),
            inner: Mutex::default(),
            tls: Arc::new(tls),
            sessions: Mutex::default(),
            minting: Mutex::default(),
        }
    }

    pub fn emit(&self, mut ev: Event) {
        ev.seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        ev.run = self.run.clone();
        ev.ts = Some(Utc::now());
        ev.source = Some(Source::Vault);
        if let Ok(line) = serde_json::to_string(&ev) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Never taken while holding [`Self::lock`]: [`Self::agent`] takes it first.
    fn sessions(&self) -> MutexGuard<'_, agent::Sessions> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `token` is the one `env` was bound with.
    pub fn token_is(&self, env: &str, token: &str) -> bool {
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.lock()
            .envs
            .get(env)
            .is_some_and(|e| bool::from(e.token_sha256.ct_eq(&hash)))
    }

    pub async fn issue(
        &self,
        env: &str,
        binding: &str,
    ) -> Result<CredentialValue, CredentialError> {
        let key = (env.to_string(), binding.to_string());
        let turn = self
            .minting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.clone())
            .or_default()
            .clone();
        let _turn = turn.lock().await;
        for _ in 0..MINT_ATTEMPTS {
            let (spec, secret, generation) = {
                let inner = self.lock();
                // A vault that holds no secrets has restarted or been locked: it lost the env's
                // bindings with them, and `up` or `vault unlock` brings both back.
                let entry = inner.envs.get(env).ok_or(if inner.secrets.is_empty() {
                    CredentialError::Locked
                } else {
                    CredentialError::NotBound
                })?;
                let spec = entry
                    .bindings
                    .get(binding)
                    .ok_or(CredentialError::NotBound)?;
                // The key signs in the vault (`/v1/ssh-agent`); it is never handed out.
                if let BindingSpec::SshAgent { .. } = spec {
                    return Err(CredentialError::NotBound);
                }
                if !inner.secrets.contains_key(spec.secret_ref()) {
                    return Err(CredentialError::Locked);
                }
                if let BindingSpec::GithubApp { .. } | BindingSpec::AzureServicePrincipal { .. } =
                    spec
                {
                    if let Some((tok, exp)) = inner.minted.get(&key)
                        && *exp - Utc::now() > chrono::TimeDelta::minutes(10)
                    {
                        return Ok(CredentialValue {
                            value: tok.as_str().to_string(),
                            expires_at: Some(*exp),
                        });
                    }
                    if let Some((why, at, generation)) = inner.failed.get(&key)
                        && *generation == entry.generation
                        && at.elapsed() < MINT_RETRY_AFTER
                    {
                        return Err(CredentialError::Failed(why.clone()));
                    }
                }
                let secret = inner
                    .secrets
                    .get(spec.secret_ref())
                    .cloned()
                    .ok_or(CredentialError::Locked)?;
                (spec.clone(), secret, entry.generation)
            };
            let minted = match &spec {
                BindingSpec::GithubApp {
                    app_id,
                    installation_id,
                    repos,
                    permissions,
                    api_base,
                    ..
                } => {
                    github::installation_token(
                        &self.tls,
                        api_base,
                        app_id,
                        *installation_id,
                        &secret,
                        repos,
                        permissions,
                    )
                    .await
                }
                BindingSpec::AzureServicePrincipal {
                    tenant,
                    client_id,
                    audience,
                    ..
                } => {
                    entra::client_credentials(&self.tls, tenant, client_id, &secret, audience).await
                }
                BindingSpec::Static { .. } | BindingSpec::SshAgent { .. } => {
                    return Ok(CredentialValue {
                        value: secret.as_str().to_string(),
                        expires_at: None,
                    });
                }
            };
            let mut inner = self.lock();
            // Bound or wiped again during the mint: this token has the old scope, and an error
            // may be the old secret's.
            if inner.generation_of(env) != Some(generation) {
                continue;
            }
            let (token, exp) = match minted {
                Ok(t) => t,
                Err(e) => {
                    let why = format!("{e:#}");
                    let failed = (why.clone(), Instant::now(), generation);
                    inner.failed.insert(key, failed);
                    return Err(CredentialError::Failed(why));
                }
            };
            inner.failed.remove(&key);
            inner.minted.insert(key, (token.clone(), exp));
            return Ok(CredentialValue {
                value: token.as_str().to_string(),
                expires_at: Some(exp),
            });
        }
        Err(CredentialError::Failed(
            "the env's credentials kept changing while a token was minted".into(),
        ))
    }

    /// One ssh-agent message for `env`: the reply and what it did.
    pub fn agent(
        &self,
        env: &str,
        req: &AgentRequest,
    ) -> Result<(Vec<u8>, agent::Note), CredentialError> {
        // Taken first: a bind that changes the env's key or host keys forgets its sessions
        // after this message, never before it, so none is bound under the keys it replaced.
        let mut sessions = self.sessions();
        let (pem, host_lines) = {
            let inner = self.lock();
            let Some(BindingSpec::SshAgent { key_ref, host_keys }) = inner
                .envs
                .get(env)
                .and_then(|e| e.bindings.get(&req.binding))
            else {
                return Err(CredentialError::NotBound);
            };
            let pem = inner
                .secrets
                .get(key_ref)
                .cloned()
                .ok_or(CredentialError::Locked)?;
            (pem, host_keys.clone())
        };
        let key = agent::Key::from_openssh(&pem).map_err(CredentialError::Failed)?;
        let msg = B64
            .decode(&req.message.message)
            .map_err(|_| CredentialError::Failed("agent message is not base64".into()))?;
        let hosts = agent::host_keys(&host_lines);
        Ok(sessions.with_conn(env, &req.message.conn, |bound| {
            agent::handle(&key, &hosts, bound, &msg)
        }))
    }

    pub fn status(&self) -> VaultStatus {
        let inner = self.lock();
        let mut loaded_refs: Vec<String> = inner.secrets.keys().cloned().collect();
        loaded_refs.sort();
        let mut envs: Vec<VaultEnvSummary> = inner
            .envs
            .iter()
            .map(|(name, e)| VaultEnvSummary {
                env: name.clone(),
                bindings: e.bindings.keys().cloned().collect(),
                missing: e
                    .bindings
                    .values()
                    .map(BindingSpec::secret_ref)
                    .filter(|r| !inner.secrets.contains_key(*r))
                    .map(str::to_string)
                    .collect(),
            })
            .collect();
        envs.sort_by(|a, b| a.env.cmp(&b.env));
        VaultStatus {
            version: luoto_shared::VERSION.into(),
            started: self.started,
            locked: inner.secrets.is_empty(),
            loaded_refs,
            envs,
            swap_kib: std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|m| swap_total_kib(&m))
                .unwrap_or(0),
            swap_max: std::fs::read_to_string("/sys/fs/cgroup/memory.swap.max")
                .ok()
                .map(|s| s.trim().to_string()),
        }
    }

    /// Merge resolved secrets into memory; how many were new or changed. A changed one (a
    /// rotated token, a new App key) also retires the tokens minted from it, as one could
    /// come from the old key; tokens minted from other secrets stay (`azcli:` tokens change
    /// every hour). With `held_only`, refs it doesn't hold are left out: a renewal read before
    /// a lock must not fill the wiped vault again.
    pub fn load(&self, secrets: BTreeMap<String, String>, held_only: bool) -> usize {
        let mut inner = self.lock();
        let mut n = 0;
        let mut rotated: BTreeSet<String> = BTreeSet::new();
        for (mut r, value) in secrets {
            let value = Zeroizing::new(value);
            match inner.secrets.get_mut(&r) {
                Some(old) if **old == *value => {
                    r.zeroize();
                }
                Some(old) => {
                    *old = value;
                    rotated.insert(r);
                    n += 1;
                }
                None if held_only => {
                    r.zeroize();
                }
                None => {
                    inner.secrets.insert(r, value);
                    n += 1;
                }
            }
        }
        if !rotated.is_empty() {
            let generation = inner.next_generation();
            let Inner { envs, minted, .. } = &mut *inner;
            for (env, entry) in envs.iter_mut() {
                let from_rotated: Vec<&String> = entry
                    .bindings
                    .iter()
                    .filter(|(_, spec)| rotated.contains(spec.secret_ref()))
                    .map(|(b, _)| b)
                    .collect();
                if from_rotated.is_empty() {
                    continue;
                }
                minted.retain(|(e, b), _| !(e == env && from_rotated.contains(&b)));
                entry.generation = generation;
            }
        }
        n
    }

    /// Register or replace `env`: its gate's token hash and its bindings. A change to its SSH
    /// key or the host keys it pins ends the sessions bound under the old ones.
    pub fn bind(&self, env: &str, token_sha256: [u8; 32], bindings: BTreeMap<String, BindingSpec>) {
        let mut inner = self.lock();
        inner.minted.retain(|(e, _), _| e != env);
        let generation = inner.next_generation();
        let new_ssh = ssh_agents(&bindings);
        let old = inner.envs.insert(
            env.to_string(),
            EnvEntry {
                token_sha256,
                bindings,
                generation,
            },
        );
        let ssh_changed = old.is_some_and(|o| ssh_agents(&o.bindings) != new_ssh);
        drop(inner);
        if ssh_changed {
            self.sessions().forget(Some(env));
        }
    }

    pub fn unbind(&self, env: &str) {
        let mut inner = self.lock();
        inner.envs.remove(env);
        inner.minted.retain(|(e, _), _| e != env);
        inner.failed.retain(|(e, _), _| e != env);
        drop(inner);
        self.minting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(e, _), _| e != env);
        self.sessions().forget(Some(env));
    }

    /// Wipe every secret, minted token and bound SSH session from memory.
    pub fn wipe(&self) {
        let mut inner = self.lock();
        inner.secrets.clear();
        inner.minted.clear();
        let generation = inner.next_generation();
        for e in inner.envs.values_mut() {
            e.generation = generation;
        }
        drop(inner);
        self.sessions().forget(None);
    }
}

/// An env's SSH key bindings, which its bound sessions were checked against.
fn ssh_agents(bindings: &BTreeMap<String, BindingSpec>) -> BTreeMap<String, BindingSpec> {
    bindings
        .iter()
        .filter(|(_, spec)| matches!(spec, BindingSpec::SshAgent { .. }))
        .map(|(name, spec)| (name.clone(), spec.clone()))
        .collect()
}

/// `SwapTotal` of `/proc/meminfo`, in KiB.
fn swap_total_kib(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|l| l.strip_prefix("SwapTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernels_swap() {
        let meminfo = "MemTotal:  2000000 kB\nSwapCached:  0 kB\nSwapTotal:  1048572 kB\n";
        assert_eq!(swap_total_kib(meminfo), Some(1_048_572));
        assert_eq!(swap_total_kib("SwapTotal:  0 kB\n"), Some(0));
        assert_eq!(swap_total_kib("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn binds_and_wipes_never_repeat_a_generation() {
        let v = Vault::new(client_tls());
        let bind = || v.bind("e", [0; 32], BTreeMap::new());
        let generation = || v.lock().generation_of("e");
        let mut seen = Vec::new();
        bind();
        seen.extend(generation());
        bind();
        seen.extend(generation());
        v.wipe();
        seen.extend(generation());
        v.unbind("e");
        assert_eq!(generation(), None);
        bind();
        seen.extend(generation());
        assert_eq!(seen.len(), 4);
        assert!(
            seen.is_sorted() && seen.windows(2).all(|w| w[0] != w[1]),
            "{seen:?}"
        );
    }

    #[test]
    fn a_renewal_changes_only_what_the_vault_holds() {
        let v = Vault::new(client_tls());
        let arm = "azcli:https://management.azure.com/";
        let secrets = |val: &str| BTreeMap::from([(arm.to_string(), val.to_string())]);
        assert_eq!(v.load(secrets("t1"), true), 0);
        assert!(v.status().locked);
        assert_eq!(v.load(secrets("t1"), false), 1);
        assert_eq!(v.load(secrets("t2"), true), 1);
        assert_eq!(v.lock().secrets[arm].as_str(), "t2");
        // Locked while it was read: the vault stays empty.
        v.wipe();
        assert_eq!(v.load(secrets("t3"), true), 0);
        assert!(v.status().locked && v.status().loaded_refs.is_empty());
    }

    #[test]
    fn a_changed_secret_retires_the_tokens_minted_from_it() {
        let v = Vault::new(client_tls());
        let static_ref = |r: &str| BindingSpec::Static {
            secret_ref: r.into(),
        };
        v.bind(
            "e",
            [0; 32],
            BTreeMap::from([
                ("github".into(), static_ref("op://a/b/c")),
                (
                    "azure-arm".into(),
                    static_ref("azcli:https://management.azure.com/"),
                ),
            ]),
        );
        let load = |r: &str, val: &str| v.load(BTreeMap::from([(r.into(), val.into())]), false);
        let mint = || {
            v.lock().minted.insert(
                ("e".into(), "github".into()),
                (Zeroizing::new("ghs_x".into()), Utc::now()),
            );
        };
        assert_eq!(load("op://a/b/c", "one"), 1);
        assert_eq!(load("azcli:https://management.azure.com/", "t1"), 1);
        mint();
        let before = v.lock().generation_of("e");
        assert_eq!(load("op://a/b/c", "one"), 0);
        assert_eq!(v.lock().minted.len(), 1);
        // Another secret's change (an hourly az token) keeps it.
        assert_eq!(load("azcli:https://management.azure.com/", "t2"), 1);
        assert_eq!(v.lock().minted.len(), 1);
        let kept = v.lock().generation_of("e");
        assert_eq!(load("op://a/b/c", "two"), 1);
        assert!(v.lock().minted.is_empty());
        assert_ne!(v.lock().generation_of("e"), kept);
        assert_ne!(v.lock().generation_of("e"), before);
        assert_eq!(v.lock().secrets["op://a/b/c"].as_str(), "two");
    }

    #[test]
    fn load_held_only_and_unchanged_secrets() {
        let v = Vault::new(client_tls());
        let sec1 = "op://vault/sec1";
        let sec2 = "op://vault/sec2";

        // held_only on empty vault loads nothing
        let mut initial = BTreeMap::new();
        initial.insert(sec1.to_string(), "val1".to_string());
        assert_eq!(v.load(initial.clone(), true), 0);
        assert!(v.status().locked);

        // initial load inserts sec1
        assert_eq!(v.load(initial.clone(), false), 1);
        assert!(!v.status().locked);
        assert_eq!(v.lock().secrets[sec1].as_str(), "val1");

        // reloading unchanged value with held_only=false returns 0
        assert_eq!(v.load(initial.clone(), false), 0);

        // reloading unchanged value with held_only=true returns 0
        assert_eq!(v.load(initial.clone(), true), 0);

        // load with sec1 unchanged and sec2 with held_only=true inserts nothing for sec2
        let mut mixed = BTreeMap::new();
        mixed.insert(sec1.to_string(), "val1".to_string());
        mixed.insert(sec2.to_string(), "val2".to_string());
        assert_eq!(v.load(mixed.clone(), true), 0);
        assert!(!v.lock().secrets.contains_key(sec2));

        // updating sec1 value returns 1
        let mut update = BTreeMap::new();
        update.insert(sec1.to_string(), "val1_updated".to_string());
        assert_eq!(v.load(update, true), 1);
        assert_eq!(v.lock().secrets[sec1].as_str(), "val1_updated");
    }

    #[tokio::test]
    async fn a_restarted_vault_says_locked_not_unbound() {
        let v = Vault::new(client_tls());
        // Fresh (or locked): it knows no env and holds nothing.
        assert_eq!(
            v.issue("env1", "anthropic").await.unwrap_err(),
            CredentialError::Locked
        );
        // Unlocked, an env or binding it lacks is unbound.
        v.load(BTreeMap::from([("k".into(), "v".into())]), false);
        assert_eq!(
            v.issue("env1", "anthropic").await.unwrap_err(),
            CredentialError::NotBound
        );
    }

    #[tokio::test]
    async fn issue_cache_hit_and_missing_secret() {
        let v = Vault::new(client_tls());
        let spec = BindingSpec::GithubApp {
            app_id: "123".into(),
            installation_id: 456,
            key_ref: "gh_key".into(),
            repos: vec!["repo1".into()],
            permissions: BTreeMap::new(),
            api_base: "https://api.github.com".into(),
        };

        v.bind("env1", [0; 32], BTreeMap::from([("github".into(), spec)]));

        // When secret is missing from vault, issue returns Locked
        let err = v.issue("env1", "github").await.unwrap_err();
        assert_eq!(err, CredentialError::Locked);

        // Load secret
        v.load(
            BTreeMap::from([("gh_key".into(), "dummy_pem".into())]),
            false,
        );

        // Insert minted token in cache with future expiry
        let future = Utc::now() + chrono::TimeDelta::hours(1);
        v.lock().minted.insert(
            ("env1".into(), "github".into()),
            (Zeroizing::new("cached_token_123".into()), future),
        );

        // issue() must return cached token on cache hit without re-minting
        let cred = v.issue("env1", "github").await.unwrap();
        assert_eq!(cred.value, "cached_token_123");
        assert_eq!(cred.expires_at, Some(future));
    }

    #[test]
    fn status_names_what_is_loaded_and_what_each_env_lacks() {
        let v = Vault::new(client_tls());
        let static_ref = |r: &str| BindingSpec::Static {
            secret_ref: r.into(),
        };
        v.bind(
            "e",
            [0; 32],
            BTreeMap::from([("x".into(), static_ref("a")), ("y".into(), static_ref("b"))]),
        );
        v.load(BTreeMap::from([("a".into(), "1".into())]), false);
        let s = v.status();
        assert!(!s.locked);
        assert_eq!(s.loaded_refs, ["a"]);
        assert_eq!(s.envs.len(), 1);
        assert_eq!(s.envs[0].env, "e");
        assert_eq!(s.envs[0].bindings, ["x", "y"]);
        assert_eq!(s.envs[0].missing, ["b"]);
    }

    /// The key of the integration tests' GitHub App; it guards nothing.
    const APP_KEY: &str = include_str!("../../integration/tests/keys/app_rsa");

    /// GitHub's token endpoint: token `ghs_<repo>_<n>` for the nth request, the first held
    /// until `release` is notified. Its base URL, and how many requests it has had.
    async fn slow_github(release: Arc<tokio::sync::Notify>) -> (String, Arc<AtomicU64>) {
        use http_body_util::BodyExt;
        use hyper::body::Incoming;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(AtomicU64::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (count, release) = (count.clone(), release.clone());
                let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                    let (count, release) = (count.clone(), release.clone());
                    async move {
                        let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = BodyExt::collect(req.into_body()).await?.to_bytes();
                        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let repo = body["repositories"][0].as_str().unwrap().to_string();
                        if n == 1 {
                            release.notified().await;
                        }
                        let answer = serde_json::json!({
                            "token": format!("ghs_{repo}_{n}"),
                            "expires_at": Utc::now() + chrono::TimeDelta::hours(1),
                        });
                        let mut r = http::Response::new(http_body_util::Full::new(
                            bytes::Bytes::from(answer.to_string()),
                        ));
                        *r.status_mut() = http::StatusCode::CREATED;
                        Ok::<_, hyper::Error>(r)
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc),
                );
            }
        });
        (base, asked)
    }

    fn app(api: &str, repo: &str) -> BTreeMap<String, BindingSpec> {
        BTreeMap::from([(
            "github".into(),
            BindingSpec::GithubApp {
                app_id: "123".into(),
                installation_id: 42,
                key_ref: "app".into(),
                repos: vec![repo.into()],
                permissions: BTreeMap::new(),
                api_base: api.into(),
            },
        )])
    }

    async fn asked_once(asked: &AtomicU64) {
        let start = Instant::now();
        while asked.load(Ordering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(10), "never asked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_mint_finishing_after_a_lock_is_neither_cached_nor_handed_out() {
        let release = Arc::new(tokio::sync::Notify::new());
        let (api, asked) = slow_github(release.clone()).await;
        let v = Arc::new(Vault::new(client_tls()));
        v.bind("e", [0; 32], app(&api, "web"));
        let unlock = || v.load(BTreeMap::from([("app".into(), APP_KEY.into())]), false);
        unlock();
        let v2 = v.clone();
        let pending = tokio::spawn(async move { v2.issue("e", "github").await });
        asked_once(&asked).await;
        v.wipe();
        release.notify_one();
        assert_eq!(pending.await.unwrap(), Err(CredentialError::Locked));
        assert!(v.lock().minted.is_empty());

        unlock();
        assert_eq!(v.issue("e", "github").await.unwrap().value, "ghs_web_2");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_mint_finishing_after_a_rebind_hands_out_a_token_of_the_new_binding() {
        let release = Arc::new(tokio::sync::Notify::new());
        let (api, asked) = slow_github(release.clone()).await;
        let v = Arc::new(Vault::new(client_tls()));
        v.bind("e", [0; 32], app(&api, "web"));
        v.load(BTreeMap::from([("app".into(), APP_KEY.into())]), false);
        let v2 = v.clone();
        let pending = tokio::spawn(async move { v2.issue("e", "github").await });
        asked_once(&asked).await;
        v.bind("e", [0; 32], app(&api, "lib"));
        release.notify_one();
        assert_eq!(pending.await.unwrap().unwrap().value, "ghs_lib_2");
        assert_eq!(v.issue("e", "github").await.unwrap().value, "ghs_lib_2");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    mod ssh {
        use luoto_shared::api::AgentMessage;
        use ssh_key::PrivateKey;

        use super::*;
        use crate::agent::Note;
        use crate::agent::tests::{
            HOST_ED25519, OTHER_HOST, USER_ED25519, bind_msg, login, sign_msg,
        };

        fn ssh_binding(host: &PrivateKey) -> BindingSpec {
            BindingSpec::SshAgent {
                key_ref: "ssh".into(),
                host_keys: vec![format!(
                    "github.com {}",
                    host.public_key().to_openssh().unwrap()
                )],
            }
        }

        fn bindings(host: &PrivateKey) -> BTreeMap<String, BindingSpec> {
            BTreeMap::from([
                ("ssh".into(), ssh_binding(host)),
                (
                    "token".into(),
                    BindingSpec::Static {
                        secret_ref: "tok".into(),
                    },
                ),
            ])
        }

        fn unlock(v: &Vault) {
            let secrets = [("ssh", USER_ED25519), ("tok", "t")];
            v.load(
                secrets
                    .iter()
                    .map(|(k, s)| (k.to_string(), s.to_string()))
                    .collect(),
                false,
            );
        }

        fn ask(v: &Vault, binding: &str, msg: &[u8]) -> Result<Note, CredentialError> {
            let req = AgentRequest {
                binding: binding.into(),
                message: AgentMessage {
                    conn: "c1".into(),
                    message: B64.encode(msg),
                },
            };
            v.agent("e", &req).map(|(_, note)| note)
        }

        /// A login for session `s` with the test user's key.
        fn sign() -> Vec<u8> {
            let key = agent::Key::from_openssh(USER_ED25519).unwrap();
            sign_msg(&key, &login(b"s", &key, "ssh-ed25519"), 0)
        }

        #[test]
        fn only_an_ssh_agent_binding_signs_and_a_lock_stops_it() {
            let host = PrivateKey::from_openssh(HOST_ED25519).unwrap();
            let v = Vault::new(client_tls());
            v.bind("e", [0; 32], bindings(&host));
            unlock(&v);
            assert_eq!(
                ask(&v, "ssh", &bind_msg(&host, b"s", false)),
                Ok(Note::Bound("github.com".into()))
            );
            assert_eq!(
                ask(&v, "ssh", &sign()),
                Ok(Note::Signed("github.com".into()))
            );
            assert_eq!(ask(&v, "token", &sign()), Err(CredentialError::NotBound));

            v.wipe();
            assert_eq!(ask(&v, "ssh", &sign()), Err(CredentialError::Locked));
            assert_eq!(ask(&v, "token", &sign()), Err(CredentialError::NotBound));
        }

        fn refused(note: Result<Note, CredentialError>) -> bool {
            matches!(note, Ok(Note::Refused(_)))
        }

        #[test]
        fn a_session_signs_only_while_its_host_key_stays_pinned_and_the_vault_unlocked() {
            let host = PrivateKey::from_openssh(HOST_ED25519).unwrap();
            let other = PrivateKey::from_openssh(OTHER_HOST).unwrap();
            let v = Vault::new(client_tls());
            let bound = |v: &Vault| {
                assert_eq!(
                    ask(v, "ssh", &bind_msg(&host, b"s", false)),
                    Ok(Note::Bound("github.com".into()))
                );
            };
            v.bind("e", [0; 32], bindings(&host));
            unlock(&v);
            bound(&v);
            // Bound again unchanged (every `up`): the session holds.
            v.bind("e", [0; 32], bindings(&host));
            assert_eq!(
                ask(&v, "ssh", &sign()),
                Ok(Note::Signed("github.com".into()))
            );

            v.bind("e", [0; 32], bindings(&other));
            assert!(
                refused(ask(&v, "ssh", &sign())),
                "a host key no longer pinned"
            );

            v.bind("e", [0; 32], bindings(&host));
            bound(&v);
            v.wipe();
            unlock(&v);
            assert!(
                refused(ask(&v, "ssh", &sign())),
                "a session bound before a lock"
            );

            bound(&v);
            v.unbind("e");
            v.bind("e", [0; 32], bindings(&host));
            assert!(
                refused(ask(&v, "ssh", &sign())),
                "a session bound before an unbind"
            );
        }
    }
}

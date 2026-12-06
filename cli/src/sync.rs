//! Keeping an env's gate and vault in line with its config: the gate's policy, the vault's
//! bindings and secrets, the sandbox's runtime env, and grants that expire on their own.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared::ctl::{GateCtl, VaultCtl, VaultStatus};
use shared::policy::Rule;
use shared::provision::{Outcome, Step};
use zeroize::{Zeroize, Zeroizing};

use crate::azure_identity::{self, AZCLI};
use crate::compile::Compiled;
use crate::config::{self, EnvFile};
use crate::env::{self, Ctx, Env, Plan};
use crate::paths::{Paths, write_private};
use crate::runtime::{OlderHelper, exec};
use crate::state::EnvState;
use crate::{ctl, names, provision, secrets};

/// What [`reapply`] last had the vault and the dev container hold, each with the start of the
/// container holding it: one started since holds none of it. What else binds or writes there
/// clears it ([`bind_vault`], [`write_runtime_env`], [`forget_runtime_env`]). Which secrets the
/// vault holds is never recorded: a wipe (`luoto lock`, from any `LUOTO_HOME`) keeps the
/// bindings and drops them, so the vault is asked. Kept in `<state>/applied.json`, read and
/// written only under [`Hold`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Applied {
    /// The env's bindings, as the vault took them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound: Option<Held>,
    /// The runtime env's sum, as written in the dev container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_env: Option<Held>,
}

/// An env's [`Applied`] under its lock (`<state>/applied.lock`). [`reapply`] holds it from
/// reading the record through the bind or write it decides on to recording that, and every
/// other writer from clearing its part through its own bind or write, so neither records what
/// the other changed. Never held while the user is asked, nor across what the env runs as its
/// user.
struct Hold {
    _lock: std::fs::File,
    path: PathBuf,
    applied: Applied,
}

impl Hold {
    fn take(paths: &Paths, env: &str) -> Result<Hold> {
        let dir = paths.env_state(env);
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        let lock = std::fs::File::create(dir.join("applied.lock"))?;
        if lock.try_lock().is_err() {
            let _waiting = crate::progress::waiting(&format!(
                "waiting for another luoto to be done with `{env}`"
            ));
            lock.lock().context("lock what the env's containers hold")?;
        }
        let path = dir.join("applied.json");
        let applied = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Ok(Hold {
            _lock: lock,
            path,
            applied,
        })
    }

    /// Change the record with `f`, written at once.
    fn change(&mut self, f: impl FnOnce(&mut Applied)) -> Result<()> {
        f(&mut self.applied);
        write_private(&self.path, &serde_json::to_vec(&self.applied)?)
    }
}

/// A sum of what a container holds, and when that container started.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Held {
    pub sum: String,
    pub started: String,
}

impl Held {
    /// None where the runtime doesn't say when the container started: then nothing is held.
    fn new(sum: String, started: &str) -> Option<Held> {
        (!started.is_empty()).then(|| Held {
            sum,
            started: started.to_string(),
        })
    }
}

fn sum_of(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Register the env's bindings with the vault. With a running gate this comes before
/// `apply_policy`: applying flushes the gate's credential cache, and whatever the gate fetches
/// after that must come from the new bindings, not refill the cache with the old value.
pub fn bind_vault(ctx: &Ctx, env: &str, state: &EnvState, compiled: &Compiled) -> Result<()> {
    let mut hold = Hold::take(&ctx.paths, env)?;
    hold.change(|a| a.bound = None)?;
    bind(ctx, env, state, compiled)
}

fn bind(ctx: &Ctx, env: &str, state: &EnvState, compiled: &Compiled) -> Result<()> {
    ctl::vault::<bool>(
        &ctx.rt,
        &VaultCtl::Bind {
            env: env.into(),
            token_sha256: hex::encode(Sha256::digest(state.vault_token.as_bytes())),
            bindings: compiled.bindings.clone(),
        },
    )?;
    Ok(())
}

/// Load those of `refs` the vault is missing, prompting the user's secret store only for
/// them, and with `renew` the `azcli:` tokens it holds too (one loaded in an earlier session may
/// have expired); `whose` names them for the user. Each loads on its own: one that doesn't
/// resolve (a typo in its reference) leaves the others working, and the error names it.
pub fn load_secrets(ctx: &Ctx, refs: &BTreeSet<String>, whose: &str, renew: bool) -> Result<()> {
    if refs.is_empty() {
        return Ok(());
    }
    let status = ctl::vault_status(&ctx.rt)?;
    let missing: BTreeSet<String> = refs
        .iter()
        .filter(|r| !status.loaded_refs.contains(r) || (renew && r.starts_with(AZCLI)))
        .cloned()
        .collect();
    if !missing.is_empty() {
        let mut batch = crate::progress::step(
            &format!(
                "unlocking {} secret(s) for {whose} from your secret store",
                missing.len()
            ),
            || secrets::resolve_batch(&ctx.global, &missing),
        );
        if !batch.values.is_empty() {
            let load = VaultCtl::Load {
                secrets: std::mem::take(&mut batch.values),
                held_only: false,
            };
            ctl::vault::<usize>(&ctx.rt, &load)?;
        }
        if !batch.failed.is_empty() {
            bail!(
                "{} of {} secret(s) not loaded, so the credentials using them stay locked: {}",
                batch.failed.len(),
                missing.len(),
                grouped(&batch.failed)
            );
        }
    }
    Ok(())
}

/// `(ref, error)` pairs as a line each error says once, with every ref it hit:
/// `ref1, ref2: error`.
fn grouped(failed: &[(String, String)]) -> String {
    let mut by_error: Vec<(&str, Vec<&str>)> = Vec::new();
    for (r, e) in failed {
        match by_error.iter_mut().find(|(err, _)| err == e) {
            Some((_, refs)) => refs.push(r),
            None => by_error.push((e, vec![r])),
        }
    }
    by_error
        .iter()
        .map(|(e, refs)| format!("{}: {e}", refs.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn apply_policy(ctx: &Ctx, env: &str, compiled: &Compiled) -> Result<()> {
    ctl::gate::<usize>(
        &ctx.rt,
        env,
        &GateCtl::ApplyPolicy {
            policy: Box::new(compiled.policy.clone()),
        },
    )?;
    Ok(())
}

/// Bring a running env in line with its config without recreating anything: gate policy,
/// vault bindings, and the sandbox's runtime env when what it should hold has changed.
/// Image, port and workspace changes still need `up --recreate`. `None` when the env is down.
/// Of the vault and the dev container, only what differs from what they hold ([`Applied`]) is
/// asked or sent: a rule change is the policy alone.
pub fn reapply(ctx: &Ctx, env: &str) -> Result<Option<Plan>> {
    reapply_with(&mut Env::new(ctx, env))
}

/// [`reapply`] with what `e` has read of the env: its plan, compiled anew after a write
/// through `e`, is the one applied and returned (and no longer `e`'s). An env that is down
/// leaves it there.
pub fn reapply_with(e: &mut Env) -> Result<Option<Plan>> {
    let (ctx, env) = (e.ctx, e.name);
    let p = e.plan()?;
    let Some(state) = &p.state else {
        return Ok(None);
    };
    let (vault, gate, dev) = (names::vault(), names::gate(env), names::dev(env));
    let starts = e.containers();
    let started = |c: &str| {
        starts
            .get(c)
            .filter(|(state, _)| state == "running")
            .map(|(_, at)| at.as_str())
    };
    let (Some(_), Some(dev_at)) = (started(&gate), started(&dev)) else {
        return Ok(None);
    };
    let vault_at = started(&vault).unwrap_or_default();
    let bindings = bindings_sum(state, &p.compiled).and_then(|sum| Held::new(sum, vault_at));
    let mut hold = Hold::take(&ctx.paths, env)?;
    let held = hold.applied.clone();
    // The policy lands even when the vault can't be reached.
    let bound = if bindings.is_some() && held.bound == bindings {
        Ok(())
    } else {
        hold.change(|a| a.bound = None)
            .and_then(|()| bind(ctx, env, state, &p.compiled))
            .and_then(|()| hold.change(|a| a.bound = bindings))
    };
    drop(hold);
    apply_policy(ctx, env, &p.compiled)?;
    bound?;
    // The vault says which it holds: one call, and none for an env without secrets.
    load_secrets(ctx, &p.compiled.vault_refs(), &format!("`{env}`"), false)?;
    let sum = runtime_env_sum(&p.compiled);
    let written = Held::new(sum.clone(), dev_at);
    if written.is_none() || held.runtime_env != written {
        let mut hold = Hold::take(&ctx.paths, env)?;
        let cat = exec(&dev)
            .root()
            .argv(["cat", &format!("{RUN_DIR}/{ENV_SUM}")]);
        // An older helper can't take what follows either: said before any secret is read.
        let applied = match ctx.rt.run(cat) {
            Ok(applied) => applied,
            Err(e) if e.downcast_ref::<OlderHelper>().is_some() => return Err(e),
            Err(_) => String::new(),
        };
        if applied.trim() != sum {
            // Its secrets may ask the secret store: read before the hold is taken again.
            drop(hold);
            let input = runtime_env_input(ctx, env, &p.compiled)?;
            hold = Hold::take(&ctx.paths, env)?;
            hold.change(|a| a.runtime_env = None)?;
            write_input(ctx, env, &input)?;
        }
        hold.change(|a| a.runtime_env = written)?;
    }
    // The agents' options and model servers, as the config has them now.
    let wrote = crate::agents::configure(
        ctx,
        env,
        &p.cfg,
        Some(state),
        None,
        crate::agents::Write::Changed,
    )?;
    let p = e.take_plan()?;
    if wrote {
        e.changed_state();
    }
    Ok(Some(p))
}

/// Wipe credentials from the vault and from every running gate's cache. Best effort: one
/// failure must not leave the others holding credentials. Returns what failed.
pub fn lock_all(ctx: &Ctx) -> Result<Vec<String>> {
    let mut failed = Vec::new();
    if let Err(e) = ctl::vault::<bool>(&ctx.rt, &VaultCtl::Lock) {
        failed.push(format!("vault: {e:#}"));
    }
    failed.extend(flush_gates(ctx)?);
    Ok(failed)
}

/// Drop every running gate's cached credentials, so what the vault holds applies at once.
/// The gates that couldn't be reached.
fn flush_gates(ctx: &Ctx) -> Result<Vec<String>> {
    let states = match ctx.rt.states() {
        Ok(s) => s,
        Err(e) => {
            return Ok(vec![format!(
                "gates: none flushed, the runtime could not list them ({e:#})"
            )]);
        }
    };
    let mut failed = Vec::new();
    for e in config::list_envs(&ctx.paths)? {
        if states.running(&names::gate(&e))
            && let Err(err) = ctl::gate::<bool>(&ctx.rt, &e, &GateCtl::FlushCredentials)
        {
            failed.push(format!(
                "gate of `{e}`: {err:#} (stop it: luoto down -e {e})"
            ));
        }
    }
    Ok(failed)
}

/// What [`reload`] did.
#[derive(Serialize, Default)]
pub struct Reloaded {
    pub read: usize,
    pub changed: usize,
    /// The references that couldn't be read, and the gates that weren't flushed.
    pub failed: Vec<String>,
    /// When the values read expire, for those whose source says (`azcli:` tokens).
    pub expires: BTreeMap<String, DateTime<Utc>>,
}

/// Read `refs` from the secret store again (a token rotated there) and give the vault those
/// that changed; the gates then drop their cached copies. A reference that can't be read
/// keeps the value the vault has. With `held_only` the vault takes only refs it still holds,
/// so one locked meanwhile stays empty.
pub fn reload(ctx: &Ctx, refs: &BTreeSet<String>, held_only: bool) -> Result<Reloaded> {
    let mut batch = secrets::resolve_batch(&ctx.global, refs);
    let read = batch.values.len();
    let changed = if batch.values.is_empty() {
        0
    } else {
        let load = VaultCtl::Load {
            secrets: std::mem::take(&mut batch.values),
            held_only,
        };
        ctl::vault::<usize>(&ctx.rt, &load)?
    };
    let mut failed: Vec<String> = batch
        .failed
        .iter()
        .map(|(r, e)| format!("{r}: {e}"))
        .collect();
    if changed > 0 {
        failed.extend(flush_gates(ctx)?);
    }
    Ok(Reloaded {
        read,
        changed,
        failed,
        expires: std::mem::take(&mut batch.expires),
    })
}

/// The watcher's [`reload`], with no one there to unlock: of `refs`, only those the vault
/// holds as `status` says are read, and the vault takes only those it still holds, so one
/// locked meanwhile stays locked. The refs read, and what reloading them did.
pub fn renew(
    ctx: &Ctx,
    status: &VaultStatus,
    refs: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, Reloaded)> {
    let held: BTreeSet<String> = refs
        .iter()
        .filter(|r| status.loaded_refs.contains(r))
        .cloned()
        .collect();
    if held.is_empty() {
        return Ok((held, Reloaded::default()));
    }
    let reloaded = reload(ctx, &held, true)?;
    Ok((held, reloaded))
}

/// Recompile every env, re-register bindings and load all secrets (after a VM reboot), with
/// one trip to the secret store.
pub fn unlock_all(ctx: &Ctx) -> Result<usize> {
    env::ensure_vault(ctx)?;
    let mut refs = BTreeSet::new();
    let mut n = 0;
    for env in config::list_envs(&ctx.paths)? {
        if EnvState::load(&ctx.paths, &env)?.is_none() {
            continue;
        }
        let p = env::plan(ctx, &env)?;
        let Some(state) = &p.state else { continue };
        bind_vault(ctx, &env, state, &p.compiled)?;
        refs.extend(p.compiled.vault_refs());
        n += 1;
    }
    load_secrets(ctx, &refs, "your envs", true)?;
    Ok(n)
}

/// Bind again the envs whose gates run but which the vault, as `held` says, doesn't hold (it
/// started anew: an upgrade, a restart), and load their secrets: their credentialed hosts fail
/// closed without them. `except` is an env that binds its own.
pub fn rebind_running(ctx: &Ctx, except: Option<&str>, held: &VaultStatus) {
    let Ok(envs) = config::list_envs(&ctx.paths) else {
        return;
    };
    let unbound: Vec<String> = envs
        .into_iter()
        .filter(|e| except != Some(e.as_str()) && !held.envs.iter().any(|h| h.env == *e))
        .collect();
    if unbound.is_empty() {
        return;
    }
    if let Err(e) = rebind(ctx, &unbound) {
        crate::progress::warn(&format!(
            "{e:#}; the vault started anew, so the credentialed hosts of running envs return \
             403 until `luoto vault unlock` succeeds"
        ));
    }
}

fn rebind(ctx: &Ctx, envs: &[String]) -> Result<()> {
    let states = ctx.rt.states()?;
    let mut refs = BTreeSet::new();
    for env in envs {
        if !states.running(&names::gate(env)) {
            continue;
        }
        let p = env::plan(ctx, env)?;
        let Some(state) = &p.state else { continue };
        bind_vault(ctx, env, state, &p.compiled)?;
        refs.extend(p.compiled.vault_refs());
    }
    if !refs.is_empty() {
        load_secrets(ctx, &refs, "your running envs", true)?;
    }
    Ok(())
}

/// Run `f` with `rules` added to the env's policy as grants that expire after `ttl`. They
/// are removed when `f` returns, and expire on their own if luoto dies first.
pub fn with_grants<T>(
    ctx: &Ctx,
    env: &str,
    rules: &[Rule],
    ttl: chrono::TimeDelta,
    note: &str,
    f: impl FnOnce() -> T,
) -> Result<T> {
    if rules.is_empty() {
        return Ok(f());
    }
    let grants = grants(rules, ttl, note, Utc::now());
    let mut e = Env::new(ctx, env);
    e.edit(|f| f.add_rules(&grants))?;
    apply_policy(ctx, env, &e.plan()?.compiled)?;
    let out = f();
    // `f` may write any part of the env (hosts allowed for installs stay): read it anew.
    let mut e = Env::new(ctx, env);
    e.edit(|f| revoke(f, &grants))?;
    apply_policy(ctx, env, &e.plan()?.compiled)?;
    Ok(out)
}

/// `rules` as grants: each with an id of its own, `note`, and an expiry `ttl` after `now`.
fn grants(rules: &[Rule], ttl: chrono::TimeDelta, note: &str, now: DateTime<Utc>) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| Rule {
            id: Some(config::new_rule_id()),
            expires: Some(now + ttl),
            note: Some(note.to_string()),
            ..r.clone()
        })
        .collect()
}

/// Remove `grants` from `file`, by id, and nothing else.
fn revoke(file: &mut EnvFile, grants: &[Rule]) -> Result<usize> {
    let ids: Vec<&String> = grants.iter().filter_map(|g| g.id.as_ref()).collect();
    file.retain_rules(|r| r.id.as_ref().is_none_or(|id| !ids.contains(&id)))
}

/// Agent/placeholder env + sandbox secrets, written to a tmpfs inside the dev container
/// (memory only) and sourced by shells.
fn runtime_env(ctx: &Ctx, compiled: &Compiled) -> Result<BTreeMap<String, String>> {
    let mut env = compiled.dev_env.clone();
    if let Some(tid) = compiled
        .tenant_from
        .as_deref()
        .and_then(azure_identity::tenant)
    {
        for k in ["ARM_TENANT_ID", "AZURE_TENANT_ID"] {
            env.entry(k.into()).or_insert_with(|| tid.clone());
        }
    }
    if !compiled.sandbox_refs.is_empty() {
        let refs: BTreeSet<String> = compiled.sandbox_refs.values().cloned().collect();
        let mut values = secrets::resolve_all(&ctx.global, &refs)?;
        for (k, r) in &compiled.sandbox_refs {
            if let Some(v) = values.get(r) {
                env.insert(k.clone(), v.clone());
            }
        }
        for (mut k, mut v) in std::mem::take(&mut values) {
            k.zeroize();
            v.zeroize();
        }
    }
    Ok(env)
}

/// The dev container's tmpfs for what luoto writes at `up`.
const RUN_DIR: &str = shared::identity::RUN_DIR;
const ENV_SUM: &str = "env.sum";

/// The sum of what [`bind_vault`] gives the vault: the env's token and bindings (refs, never
/// values).
/// None when they don't serialize: then nothing is taken as held.
fn bindings_sum(state: &EnvState, compiled: &Compiled) -> Option<String> {
    let bindings = serde_json::to_string(&compiled.bindings).ok()?;
    Some(sum_of(&format!("{}\n{bindings}", state.vault_token)))
}

/// Fingerprint of what the runtime env should hold: variable names, placeholders and secret
/// refs, never resolved values. Kept beside env.sh so `reapply` resolves secrets only when it
/// has to rewrite, and a restarted container (empty tmpfs) never looks current.
fn runtime_env_sum(compiled: &Compiled) -> String {
    let mut h = Sha256::new();
    h.update(format!(
        "{:?}{:?}{:?}{:?}{:?}",
        compiled.dev_env,
        compiled.sandbox_refs,
        compiled.git_config,
        compiled.known_hosts,
        compiled.netrc
    ));
    hex::encode(h.finalize())
}

/// Where the fingerprint of the shells' variables alone goes, for their prompt hook (init.sh).
const VARS_SUM: &str = "vars.sum";

/// Fingerprint of the shells' variables: their names, placeholders and secret refs, never
/// resolved values. Git's and SSH's files change nothing a shell holds.
fn vars_sum(compiled: &Compiled) -> String {
    let mut h = Sha256::new();
    h.update(format!("{:?}{:?}", compiled.dev_env, compiled.sandbox_refs));
    hex::encode(h.finalize())
}

/// vars.sum's text: one line, as the hook's `read` succeeds only on a line it read whole.
fn vars_sum_line(sum: &str) -> String {
    format!("{sum}\n")
}

/// fish's single quotes: only `\\` and `\'` are escapes, and newlines are kept.
fn fish_quote(v: &str) -> String {
    format!("'{}'", v.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// env.sh and env.fish for `vars`, last the names they export and `sum`: an open shell's prompt
/// hook (init.sh) reloads them when vars.sum differs from its `LUOTO_ENV_SUM`, and unsets the
/// names its last load exported that these don't. A file read half-written lacks the last
/// line, so the shell loads it again at its next prompt.
fn env_scripts(vars: &BTreeMap<String, String>, sum: &str) -> (String, String) {
    let (n, s) = (
        shared::identity::vars::ENV_NAMES,
        shared::identity::vars::ENV_SUM,
    );
    let mut script = String::from("# written by luoto (memory only)\n");
    let mut fish = script.clone();
    let mut names = Vec::new();
    for (k, v) in vars {
        if k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            script.push_str(&format!("export {k}={}\n", crate::text::sh_quote(v)));
            fish.push_str(&format!("set -gx {k} {}\n", fish_quote(v)));
            names.push(k.as_str());
        }
    }
    script.push_str(&format!(
        "export {n}='{}'\nexport {s}={sum}\n",
        names.join(" ")
    ));
    fish.push_str(&format!(
        "set -gx {n} {}\nset -gx {s} {sum}\n",
        names.join(" ")
    ));
    (script, fish)
}

pub fn write_runtime_env(ctx: &Ctx, env: &str, compiled: &Compiled) -> Result<()> {
    let input = runtime_env_input(ctx, env, compiled)?;
    let _writing = runtime_env_writing(ctx, env)?;
    write_input(ctx, env, &input)
}

fn write_input(ctx: &Ctx, env: &str, input: &[u8]) -> Result<()> {
    runtime_env_written(provision::run(ctx, env, &runtime_env_step(), Some(input)))
}

/// What is held while the runtime env is written by other than [`reapply`]: its record
/// cleared, and no reapply recording what it found until the write is done.
struct Writing(#[allow(dead_code)] Hold);

/// Hold env `env`'s record, cleared of its runtime env, for a write of it ([`runtime_env_step`]).
fn runtime_env_writing(ctx: &Ctx, env: &str) -> Result<Writing> {
    let mut hold = Hold::take(&ctx.paths, env)?;
    hold.change(|a| a.runtime_env = None)?;
    Ok(Writing(hold))
}

/// Clear env `env`'s record of its runtime env, before and again after a write of it that
/// runs among the env's own steps (`up`'s batch): what a [`reapply`] beside it recorded may be
/// gone, and nothing is held across what the env runs as its user, which could keep every
/// reapply of the env (and `luoto lock`) waiting.
pub fn forget_runtime_env(ctx: &Ctx, env: &str) -> Result<()> {
    Hold::take(&ctx.paths, env)?.change(|a| a.runtime_env = None)
}

/// The step that writes the runtime env, [`runtime_env_input`] on its stdin.
pub fn runtime_env_step() -> Step {
    Step::root(["tar", "-x", "-m", "-f", "-", "-C", RUN_DIR]).stdin()
}

/// Whether [`runtime_env_step`] wrote it.
pub fn runtime_env_written(o: Outcome) -> Result<()> {
    provision::output(o).map(drop)
}

/// What [`runtime_env_step`] extracts: git's remote rewrites and SSH's pinned host keys (the
/// system configs init.sh writes read them from here), the shells' env and last its fingerprint.
/// It goes over stdin, so the secrets in env.sh touch neither argv nor a disk. Reading them may
/// ask the secret store: the write that follows holds [`runtime_env_writing`].
pub fn runtime_env_input(ctx: &Ctx, env: &str, compiled: &Compiled) -> Result<Zeroizing<Vec<u8>>> {
    let mut vars = runtime_env(ctx, compiled)?;
    let shells = vars_sum(compiled);
    let (script, fish) = env_scripts(&vars, &shells);
    for (mut k, mut v) in std::mem::take(&mut vars) {
        k.zeroize();
        v.zeroize();
    }
    let script = Zeroizing::new(script);
    let fish = Zeroizing::new(fish);
    let live = crate::shares::view_json(&ctx.paths, env);
    Ok(Zeroizing::new(runtime_tar(&[
        ("live.json", live.as_bytes()),
        ("gitconfig", compiled.git_config.as_bytes()),
        ("ssh_known_hosts", compiled.known_hosts.as_bytes()),
        ("netrc", compiled.netrc.as_bytes()),
        ("env.fish", fish.as_bytes()),
        ("env.sh", script.as_bytes()),
        (VARS_SUM, vars_sum_line(&shells).as_bytes()),
        (ENV_SUM, runtime_env_sum(compiled).as_bytes()),
    ])?))
}

/// `files` as a tar of root-owned files readable by all, built in memory. No times: `tar -m`
/// stamps them in the env.
fn runtime_tar(files: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_cksum();
        b.append_data(&mut h, name, *data)
            .with_context(|| format!("pack {name}"))?;
    }
    Ok(b.into_inner()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A context on `rt` with no config, and an empty compile.
    #[cfg(unix)]
    fn bare(dir: &std::path::Path, rt: crate::runtime::Runtime) -> (Ctx, Compiled) {
        let ctx = Ctx::new(
            crate::paths::Paths {
                config: dir.join("config"),
                data: dir.join("data"),
            },
            config::GlobalConfig::default(),
            rt,
        );
        let compiled = Compiled {
            policy: Default::default(),
            bindings: BTreeMap::new(),
            origins: BTreeMap::new(),
            sandbox_refs: BTreeMap::new(),
            dev_env: BTreeMap::new(),
            git_config: String::new(),
            known_hosts: String::new(),
            netrc: String::new(),
            tenant_from: None,
            warnings: Vec::new(),
            left_out: Vec::new(),
            trusted_cas: Vec::new(),
        };
        (ctx, compiled)
    }

    #[cfg(unix)]
    #[test]
    fn the_runtime_env_reaches_the_env_on_stdin_never_argv() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("token");
        std::fs::write(&secret, "s3cr3t\n").unwrap();
        let rt = crate::runtime::recording(dir.path(), "");
        let (ctx, mut compiled) = bare(dir.path(), rt);
        let token_ref = format!("file:{}", secret.display());
        compiled.sandbox_refs.insert("TOKEN".into(), token_ref);
        write_runtime_env(&ctx, "e", &compiled).unwrap();

        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv.contains("\ntar\n"), "{argv}");
        assert!(!argv.contains("s3cr3t"), "{argv}");
        let stdin = std::fs::read(dir.path().join("stdin.log")).unwrap();
        let mut tar = tar::Archive::new(stdin.as_slice());
        let env_sh = tar
            .entries()
            .unwrap()
            .map(|e| e.unwrap())
            .find(|e| e.path().unwrap().to_str() == Some("env.sh"))
            .map(|mut e| {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut e, &mut s).unwrap();
                s
            })
            .unwrap();
        assert!(env_sh.contains("export TOKEN=s3cr3t\n"), "{env_sh}");
    }

    /// Env `e` with a credential and a state, on a scripted runtime: its vault, gate and dev
    /// container run, started as the files `vault.at` and `dev.at` in `dir` say, and the dev
    /// container holds the runtime env its config compiles to. The vault answers its status as
    /// the file `status.json` holds it (the credential's secret loaded), and keeps the last bind
    /// it took in `vault.last`, after the seconds the file `bind.wait` says.
    #[cfg(unix)]
    pub(crate) fn running_env(dir: &std::path::Path, more: &str) -> Ctx {
        running_env_with(dir, "", more)
    }

    /// [`running_env`] whose runtime answers as `first` says before anything else.
    #[cfg(unix)]
    pub(crate) fn running_env_with(dir: &std::path::Path, first: &str, more: &str) -> Ctx {
        let (vault, gate, dev) = (names::vault(), names::gate("e"), names::dev("e"));
        let d = dir.display();
        std::fs::write(dir.join("vault.at"), "v1").unwrap();
        std::fs::write(dir.join("dev.at"), "d1").unwrap();
        std::fs::write(dir.join("status.json"), vault_status(&["env:API_TOKEN"])).unwrap();
        let answers = format!(
            "{first}*'container inspect'*) printf '{vault}\\trunning\\t%s\\n{gate}\\trunning\\tg\\n\
             {dev}\\trunning\\t%s\\n' \"$(cat '{d}/vault.at')\" \"$(cat '{d}/dev.at')\" ;;\n\
             *env.sum*) cat '{d}/env.sum' ;;\n\
             *'\"op\":\"status\"'*) cat '{d}/status.json' ;;\n\
             *'\"op\":\"bind\"'*) sleep \"$(cat '{d}/bind.wait' 2>/dev/null || echo 0)\"; \
             cp \"$input\" '{d}/vault.last'; echo '{{\"ok\":true,\"data\":true}}' ;;\n\
             *'\"op\":\"lock\"'*) echo '{{\"ok\":true,\"data\":true}}' ;;\n\
             *'\"op\":\"apply_policy\"'*) echo '{{\"ok\":true,\"data\":0}}' ;;\n{more}"
        );
        let (ctx, _) = bare(dir, crate::runtime::scripted(dir, &answers));
        std::fs::create_dir_all(ctx.paths.envs_dir()).unwrap();
        std::fs::write(
            ctx.paths.env_config("e"),
            format!(
                "version = {}\n[credentials.custom.api]\nhost = \"api.example.com\"\n\
                 secret = \"env:API_TOKEN\"\n",
                crate::format::CURRENT
            ),
        )
        .unwrap();
        std::fs::create_dir_all(ctx.paths.env_state("e")).unwrap();
        EnvState::fresh(1, None).save(&ctx.paths, "e").unwrap();
        let sum = runtime_env_sum(&env::plan(&ctx, "e").unwrap().compiled);
        std::fs::write(dir.join("env.sum"), sum).unwrap();
        ctx
    }

    /// The vault's answer to `status`, holding `loaded` (locked when none).
    #[cfg(unix)]
    fn vault_status(loaded: &[&str]) -> String {
        let status = serde_json::json!({
            "version": "t",
            "started": "2026-12-01T00:00:00Z",
            "locked": loaded.is_empty(),
            "loaded_refs": loaded,
            "envs": [],
        });
        serde_json::json!({ "ok": true, "data": status }).to_string()
    }

    /// The calls a [`running_env`]'s runtime took since the last look, by what they asked.
    #[cfg(unix)]
    pub(crate) fn asked(dir: &std::path::Path) -> Vec<String> {
        crate::runtime::calls(dir)
            .iter()
            .map(|c| {
                if c.contains("container inspect") {
                    "inspect".into()
                } else if c.contains("env.sum") {
                    "cat".into()
                } else if let Some((_, op)) = c.split_once(r#"{"op":""#) {
                    op.split('"').next().unwrap_or_default().into()
                } else {
                    c.clone()
                }
            })
            .collect()
    }

    /// Another bind (an `up`) while reapply binds: what reapply records is what the vault took
    /// last, or nothing, so a later reapply never skips a bind the vault needs.
    #[cfg(unix)]
    #[test]
    fn a_bind_beside_a_reapply_leaves_no_record_the_vault_doesnt_hold() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        let p = env::plan(&ctx, "e").unwrap();
        let mine = p.state.as_ref().unwrap();
        let other = EnvState::fresh(1, None);
        std::fs::write(d.join("bind.wait"), "0.6").unwrap();
        std::thread::scope(|s| {
            s.spawn(|| reapply(&ctx, "e").unwrap());
            // Reapply is binding by now; this bind lands after its own.
            std::thread::sleep(std::time::Duration::from_millis(300));
            bind_vault(&ctx, "e", &other, &p.compiled).unwrap();
        });
        let last = std::fs::read_to_string(d.join("vault.last")).unwrap();
        let token = |s: &EnvState| hex::encode(Sha256::digest(s.vault_token.as_bytes()));
        if Hold::take(&ctx.paths, "e").unwrap().applied.bound.is_some() {
            assert!(
                last.contains(&token(mine)),
                "a record of a bind the vault no longer holds"
            );
        } else {
            assert!(last.contains(&token(&other)));
        }
    }

    /// Reapply on [`running_env`]'s env, and what it asked.
    #[cfg(unix)]
    fn reapplied(ctx: &Ctx, d: &std::path::Path) -> Vec<String> {
        assert!(reapply(ctx, "e").unwrap().is_some());
        asked(d)
    }

    #[cfg(unix)]
    #[test]
    fn a_rule_change_binds_and_writes_nothing_again_until_a_container_starts_again() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        let again = || reapplied(&ctx, d);
        assert_eq!(
            again(),
            ["inspect", "bind", "apply_policy", "status", "cat"]
        );
        assert_eq!(again(), ["inspect", "apply_policy", "status"]);
        std::fs::write(d.join("vault.at"), "v2").unwrap();
        assert_eq!(again(), ["inspect", "bind", "apply_policy", "status"]);
        std::fs::write(d.join("dev.at"), "d2").unwrap();
        assert_eq!(again(), ["inspect", "apply_policy", "status", "cat"]);
        assert_eq!(again(), ["inspect", "apply_policy", "status"]);
        // What else binds leaves it to be done again.
        let p = env::plan(&ctx, "e").unwrap();
        bind_vault(&ctx, "e", p.state.as_ref().unwrap(), &p.compiled).unwrap();
        asked(d);
        assert_eq!(again(), ["inspect", "bind", "apply_policy", "status"]);
        // A runtime that doesn't say when a container started holds nothing.
        std::fs::write(d.join("dev.at"), "").unwrap();
        assert_eq!(again(), ["inspect", "apply_policy", "status", "cat"]);
        assert_eq!(again(), ["inspect", "apply_policy", "status", "cat"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_credential_change_reaches_the_vault_at_the_next_reapply() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        let again = || reapplied(&ctx, d);
        let write = |body: &str| {
            let head = format!("version = {}\n", crate::format::CURRENT);
            std::fs::write(ctx.paths.env_config("e"), head + body).unwrap();
        };
        again();
        assert_eq!(again(), ["inspect", "apply_policy", "status"]);
        // Another binding of the same secret: bound again, nothing to load.
        write(
            "[credentials.custom.other]\nhost = \"api.example.com\"\nsecret = \"env:API_TOKEN\"\n",
        );
        assert_eq!(again(), ["inspect", "bind", "apply_policy", "status"]);
        assert_eq!(again(), ["inspect", "apply_policy", "status"]);
        // None left: bound to nothing, and the vault isn't asked what it holds.
        write("");
        assert_eq!(again(), ["inspect", "bind", "apply_policy"]);
        assert_eq!(again(), ["inspect", "apply_policy"]);
        // A variable of the runtime env: read and written again.
        write("[env]\nFOO = \"1\"\n");
        let asked = again();
        assert_eq!(asked[..3], ["inspect", "apply_policy", "cat"], "{asked:?}");
        assert!(asked.len() > 3, "not written: {asked:?}");
    }

    /// The vault was wiped where this home didn't see it (`luoto lock` of another
    /// `LUOTO_HOME`): the next reapply loads the secrets again.
    #[cfg(unix)]
    #[test]
    fn a_wipe_reapply_didnt_see_is_loaded_again() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "*'\"op\":\"load\"'*) echo '{\"ok\":true,\"data\":1}' ;;");
        let secret = d.join("token");
        std::fs::write(&secret, "s3cr3t").unwrap();
        let token_ref = format!("file:{}", secret.display());
        let body = format!(
            "version = {}\n[credentials.custom.api]\nhost = \"api.example.com\"\n\
             secret = \"{token_ref}\"\n",
            crate::format::CURRENT
        );
        std::fs::write(ctx.paths.env_config("e"), body).unwrap();
        std::fs::write(d.join("status.json"), vault_status(&[&token_ref])).unwrap();
        reapplied(&ctx, d);
        assert_eq!(reapplied(&ctx, d), ["inspect", "apply_policy", "status"]);
        std::fs::write(d.join("status.json"), vault_status(&[])).unwrap();
        assert_eq!(
            reapplied(&ctx, d),
            ["inspect", "apply_policy", "status", "load"]
        );
    }

    /// `luoto lock` wipes whatever an env's record is doing: held by another luoto (an `up`
    /// the sandbox keeps waiting), or not writable.
    #[cfg(unix)]
    #[test]
    fn a_lock_wipes_the_vault_whatever_an_envs_record_is_doing() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        let state = ctx.paths.env_state("e");
        std::fs::create_dir_all(state.join("applied.json")).unwrap();
        let held = std::fs::File::create(state.join("applied.lock")).unwrap();
        held.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        // Not scoped: a lock that waits must fail the test, not hang it.
        std::thread::spawn(move || {
            let _ = tx.send(lock_all(&ctx).map_err(|e| format!("{e:#}")));
        });
        let failed = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the lock waited on the env's record");
        assert_eq!(failed, Ok(Vec::new()));
        assert!(asked(d).contains(&"lock".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn the_watcher_renews_only_what_the_vault_holds_and_only_while_it_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("token");
        std::fs::write(&secret, "s3cr3t").unwrap();
        let rt = crate::runtime::recording(dir.path(), r#"{"ok":true,"data":0}"#);
        let (ctx, _) = bare(dir.path(), rt);
        let token_ref = format!("file:{}", secret.display());
        let refs = BTreeSet::from([token_ref.clone()]);
        let status = |loaded_refs: Vec<String>| VaultStatus {
            version: String::new(),
            started: Utc::now(),
            locked: loaded_refs.is_empty(),
            loaded_refs,
            envs: Vec::new(),
            swap_kib: 0,
            swap_max: None,
        };

        let (read, _) = renew(&ctx, &status(Vec::new()), &refs).unwrap();
        assert!(read.is_empty());
        assert!(
            !dir.path().join("stdin.log").exists(),
            "the vault was asked"
        );

        let (read, _) = renew(&ctx, &status(vec![token_ref.clone()]), &refs).unwrap();
        assert_eq!(read, refs);
        let sent = std::fs::read(dir.path().join("stdin.log")).unwrap();
        match &serde_json::from_slice::<VaultCtl>(&sent).unwrap() {
            VaultCtl::Load { secrets, held_only } => {
                assert!(*held_only);
                assert_eq!(secrets[&token_ref], "s3cr3t");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn grants_expire_after_their_ttl_and_revoking_removes_only_them() {
        let text = "[[allow]]\nid = \"keep\"\nhost = \"mine.example\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut file = EnvFile::parse(path.clone(), text).unwrap();
        let now = Utc::now();
        let ttl = chrono::TimeDelta::minutes(30);
        let asked = [Rule::read("pypi.org"), Rule::read("files.pythonhosted.org")];
        let grants = grants(&asked, ttl, "installing deps", now);
        assert_eq!(grants.len(), 2);
        for (g, r) in grants.iter().zip(&asked) {
            assert_eq!(g.host, r.host);
            assert_eq!(g.expires, Some(now + ttl));
            assert_eq!(g.note.as_deref(), Some("installing deps"));
        }
        let ids: BTreeSet<&str> = grants.iter().filter_map(|g| g.id.as_deref()).collect();
        assert_eq!(ids.len(), 2, "each grant has an id of its own");
        assert!(!ids.contains("keep"));

        file.add_rules(&grants).unwrap();
        let mut file =
            EnvFile::parse(path.clone(), &std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file.cfg.allow.len(), 3);
        assert_eq!(revoke(&mut file, &grants).unwrap(), 2);
        let file = EnvFile::parse(path.clone(), &std::fs::read_to_string(&path).unwrap()).unwrap();
        let left: Vec<Option<&str>> = file.cfg.allow.iter().map(|r| r.id.as_deref()).collect();
        assert_eq!(left, [Some("keep")]);
    }

    #[cfg(unix)]
    #[test]
    fn an_open_shell_takes_changed_variables_at_its_prompt() {
        let first = BTreeMap::from([
            ("A".to_string(), "x'y".to_string()),
            ("B;rm".to_string(), "1".to_string()),
        ]);
        let (script, _) = env_scripts(&first, "s1");
        assert!(!script.contains("B;rm"), "{script}");
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(
            lines[lines.len() - 2..],
            ["export LUOTO_ENV_NAMES='A'", "export LUOTO_ENV_SUM=s1"]
        );
        let (next, _) = env_scripts(&BTreeMap::from([("C".into(), "2".into())]), "s2");

        let init = include_str!("../../tools/assets/init.sh");
        let (_, rest) = init
            .split_once("cat >/etc/luoto-shell.sh <<'EOF'\n")
            .unwrap();
        let (shell, _) = rest.split_once("\nEOF\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().to_str().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("shell.sh", &shell.replace(RUN_DIR, run));
        write("env.sh", &script);
        write(VARS_SUM, &vars_sum_line("s1"));
        write("next.sh", &next);
        write("next.sum", &vars_sum_line("s2"));
        let out = std::process::Command::new("sh")
            .args([
                "-c",
                r#". "$1/shell.sh"
printf 'A=%s\n' "$A"
mv "$1/next.sh" "$1/env.sh"
mv "$1/next.sum" "$1/vars.sum"
false
__luoto_env
printf 'rc=%s\n' "$?"
printf 'A=%s C=%s\n' "${A-unset}" "${C-unset}""#,
                "sh",
            ])
            .arg(run)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "A=x'y\nrc=1\nA=unset C=2\n",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn fish_quoting_keeps_multi_line_values_and_quotes() {
        assert_eq!(fish_quote("a'b\\c\nd"), "'a\\'b\\\\c\nd'");
    }

    #[test]
    fn the_runtime_tar_holds_root_owned_files_in_order() {
        let raw = runtime_tar(&[("env.sh", b"export A='1'\n"), (ENV_SUM, b"abc")]).unwrap();
        let mut a = tar::Archive::new(raw.as_slice());
        let entries: Vec<(String, u32, u64, u64)> = a
            .entries()
            .unwrap()
            .map(|e| {
                let h = e.unwrap().header().clone();
                (
                    h.path().unwrap().display().to_string(),
                    h.mode().unwrap(),
                    h.uid().unwrap(),
                    h.size().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            entries,
            [
                ("env.sh".into(), 0o644, 0, 13),
                ("env.sum".into(), 0o644, 0, 3)
            ]
        );
    }
}

//! What the UI's routes ask the runtime alike, asked once: every luoto container's state and
//! the vault's status for a moment, each env's requests until its gate's events say they
//! changed. Each read is a round trip into the VM.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use luoto_shared::api::AccessRequest;
use luoto_shared::ctl::VaultStatus;
use luoto_shared::events::{Event, EventKind, Source};

use crate::env::Ctx;
use crate::runtime::States;
use crate::{ctl, names, rules};

/// How long a read of the containers' states or the vault's status stands: a refresh's routes
/// all fall within one.
const FRESH: Duration = Duration::from_secs(2);

/// How long an env's requests stand without its gate's word: an event the watcher's follow
/// missed (it starts a few seconds after the gate) changes them unseen.
const REQUESTS_FRESH: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Cache {
    /// A failed read is kept as long, as its message.
    states: Mutex<Option<(Instant, Result<States, String>)>>,
    vault: Mutex<Option<(Instant, Option<VaultStatus>)>>,
    requests: Mutex<HashMap<String, (Instant, Vec<AccessRequest>)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Cache {
    /// Every luoto container's state ([`crate::runtime::Runtime::states`]); callers at once
    /// wait on one read.
    pub fn states(&self, ctx: &Ctx) -> Result<States> {
        self.states_with(|| ctx.rt.states())
    }

    fn states_with(&self, read: impl FnOnce() -> Result<States>) -> Result<States> {
        let mut held = lock(&self.states);
        let got = match &*held {
            Some((at, got)) if at.elapsed() < FRESH => got.clone(),
            _ => {
                let got = read().map_err(|e| format!("{e:#}"));
                *held = Some((Instant::now(), got.clone()));
                got
            }
        };
        got.map_err(|e| anyhow!(e))
    }

    /// The containers' states as last read, while that stands: never a read of its own.
    pub fn states_held(&self) -> Option<States> {
        match &*lock(&self.states) {
            Some((at, Ok(states))) if at.elapsed() < FRESH => Some(states.clone()),
            _ => None,
        }
    }

    /// The vault's status, while it runs.
    pub fn vault(&self, ctx: &Ctx, states: &States) -> Option<VaultStatus> {
        if !states.running(&names::vault()) {
            return None;
        }
        let mut held = lock(&self.vault);
        match &*held {
            Some((at, got)) if at.elapsed() < FRESH => got.clone(),
            _ => {
                let got = ctl::vault_status(&ctx.rt).ok();
                *held = Some((Instant::now(), got.clone()));
                got
            }
        }
    }

    /// The env's requests, as its gate holds them (none while it doesn't run).
    pub fn requests(&self, ctx: &Ctx, env: &str, states: &States) -> Result<Vec<AccessRequest>> {
        if !states.running(&names::gate(env)) {
            lock(&self.requests).remove(env);
            return Ok(Vec::new());
        }
        self.requests_with(env, || rules::requests(ctx, env, states))
    }

    fn requests_with(
        &self,
        env: &str,
        read: impl FnOnce() -> Result<Vec<AccessRequest>>,
    ) -> Result<Vec<AccessRequest>> {
        if let Some(held) = self.held(env) {
            return Ok(held);
        }
        let got = read()?;
        lock(&self.requests).insert(env.to_string(), (Instant::now(), got.clone()));
        Ok(got)
    }

    fn held(&self, env: &str) -> Option<Vec<AccessRequest>> {
        lock(&self.requests)
            .get(env)
            .filter(|(at, _)| at.elapsed() < REQUESTS_FRESH)
            .map(|(_, held)| held.clone())
    }

    /// Request `id` of the env as filed at `created`: the one the UI shows, from the requests
    /// read for it, else from the gate.
    pub fn request(
        &self,
        ctx: &Ctx,
        env: &str,
        id: u64,
        created: DateTime<Utc>,
    ) -> Result<AccessRequest> {
        self.request_with(env, id, created, || rules::request(ctx, env, id))
    }

    fn request_with(
        &self,
        env: &str,
        id: u64,
        created: DateTime<Utc>,
        read: impl FnOnce() -> Result<AccessRequest>,
    ) -> Result<AccessRequest> {
        let held = self
            .held(env)
            .and_then(|rs| rs.into_iter().find(|r| r.id == id && r.created == created));
        match held {
            Some(r) => Ok(r),
            None => read(),
        }
    }

    /// Forget what event `e`, as the watcher stored it, says changed: an env's requests on
    /// its gate's request, resolution or start; the states on any start or stop; the vault's
    /// status on its own.
    pub fn heard(&self, e: &Event) {
        let Some(kind) = e.kind else { return };
        if matches!(
            kind,
            EventKind::Request | EventKind::Resolve | EventKind::Lifecycle
        ) && e.source == Some(Source::Gate)
        {
            self.changed_env(&e.env);
        }
        if kind == EventKind::Lifecycle {
            self.changed_states();
            if e.source == Some(Source::Vault) {
                *lock(&self.vault) = None;
            }
        }
    }

    /// The env's requests changed, or may have: a request answered here, the env started or
    /// stopped.
    pub fn changed_env(&self, env: &str) {
        lock(&self.requests).remove(env);
    }

    /// A container started or stopped, or may have.
    pub fn changed_states(&self) {
        *lock(&self.states) = None;
    }

    /// The vault was unlocked, locked or read again, or may have been.
    pub fn changed_vault(&self) {
        *lock(&self.vault) = None;
        self.changed_states();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use luoto_shared::api::RequestStatus;

    use super::*;

    fn request(id: u64, created: DateTime<Utc>) -> AccessRequest {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "host": "api.example.com",
            "access": "read",
            "reason": "r",
            "status": "pending",
            "created": created,
        }))
        .unwrap()
    }

    #[test]
    fn the_containers_states_are_read_once_a_moment_a_failure_too() {
        let cache = Cache::default();
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            Ok(States::default())
        };
        assert!(cache.states_held().is_none());
        cache.states_with(read).unwrap();
        cache.states_with(read).unwrap();
        assert!(cache.states_held().is_some());
        assert_eq!(reads.get(), 1);
        cache.changed_states();
        assert!(cache.states_held().is_none());
        cache.states_with(read).unwrap();
        assert_eq!(reads.get(), 2);

        let cache = Cache::default();
        let failed = cache.states_with(|| Err(anyhow!("cannot connect to the runtime")));
        assert!(failed.is_err());
        assert!(cache.states_held().is_none());
        let again = cache.states_with(|| panic!("read again within the moment"));
        assert_eq!(
            again.unwrap_err().to_string(),
            "cannot connect to the runtime"
        );
    }

    #[test]
    fn an_envs_requests_are_read_again_once_its_gate_says_they_changed() {
        let cache = Cache::default();
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            Ok(vec![request(1, Utc::now())])
        };
        cache.requests_with("web", read).unwrap();
        cache.requests_with("web", read).unwrap();
        assert_eq!(reads.get(), 1);
        let event = |env: &str, kind, source| Event {
            env: env.into(),
            kind: Some(kind),
            source: Some(source),
            ..Default::default()
        };
        // Another env's, or what doesn't change requests, leaves them.
        cache.heard(&event("api", EventKind::Request, Source::Gate));
        cache.heard(&event("web", EventKind::Http, Source::Gate));
        cache.requests_with("web", read).unwrap();
        assert_eq!(reads.get(), 1);
        for kind in [EventKind::Request, EventKind::Resolve, EventKind::Lifecycle] {
            cache.heard(&event("web", kind, Source::Gate));
            cache.requests_with("web", read).unwrap();
        }
        assert_eq!(reads.get(), 4);
        // Answered here: read again before the gate's event comes.
        cache.changed_env("web");
        cache.requests_with("web", read).unwrap();
        assert_eq!(reads.get(), 5);
    }

    #[test]
    fn a_request_the_ui_shows_is_found_among_those_read_without_asking_the_gate() {
        let cache = Cache::default();
        let created = Utc::now();
        cache
            .requests_with("web", || Ok(vec![request(3, created)]))
            .unwrap();
        let shown = cache
            .request_with("web", 3, created, || panic!("asked the gate"))
            .unwrap();
        assert_eq!((shown.id, shown.status), (3, RequestStatus::Pending));
        // Another request numbered 3 (the gate restarted) or one not read: the gate's answer.
        let asked = Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            Err(anyhow!("no request"))
        };
        let other = created + chrono::TimeDelta::seconds(1);
        assert!(cache.request_with("web", 3, other, ask).is_err());
        assert!(cache.request_with("web", 4, created, ask).is_err());
        assert!(cache.request_with("api", 3, created, ask).is_err());
        assert_eq!(asked.get(), 3);
    }
}

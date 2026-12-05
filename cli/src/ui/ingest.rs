//! Event history for the UI: follow every running gate's (and the vault's) event stream into
//! SQLite so egress history survives restarts and covers time the UI was closed, and
//! broadcast new events to connected browsers.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Utc};
use luoto_shared::events::{Event, SELFTEST_DOMAIN};
use rusqlite::{Connection, params};
use serde::Serialize;
use tokio::sync::broadcast;

use super::cache::Cache;
use crate::env::Ctx;
use crate::events::Mutes;
use crate::{config, events, names};

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    pub tx: broadcast::Sender<Event>,
}

/// History kept per env.
const RETAIN_DAYS: i64 = 7;

/// Agents listed per env: code in the sandbox can report as any.
const MAX_AGENTS: usize = 8;

/// How long the writer gathers events before it stores them, in one transaction.
const BATCH: Duration = Duration::from_millis(100);

/// [`Store::denied_since`]'s rows: its `json_extract` is `events_env_verdict_ts`'s.
const DENIED_SINCE: &str = "SELECT json FROM events WHERE env = ?1 AND ts >= ?2
       AND json_extract(json, '$.verdict') = 'deny'
       AND (host IS NULL OR (host <> ?3 AND substr(host, -length(?4)) <> ?4))";

/// [`Store::agents`]' rows: its `json_extract` is `events_env_kind_ts`'s.
const AGENTS: &str = "SELECT json FROM events WHERE env = ?1 AND ts >= ?2
       AND json_extract(json, '$.kind') = 'agent'
       AND run = (SELECT run FROM events WHERE env = ?1 AND source = 'gate'
                  ORDER BY ts DESC LIMIT 1)
     ORDER BY ts DESC, seq DESC LIMIT 500";

/// What an agent in an env last reported (`sandbox state`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AgentNow {
    /// Its name as its hooks give it (`claude-code`); none when they give none.
    pub agent: Option<String>,
    /// `working`, `done`, `blocked` or `error`.
    pub state: String,
    pub at: DateTime<Utc>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let conn = Connection::open(path)?;
        // History, not a ledger: a crash may lose the last batch, which the next follower
        // reads again from the gate. The expression indexes serve the overview's per-env
        // looks (`agents`, `denied_since`) without reading each event.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS events (
               env TEXT NOT NULL, source TEXT NOT NULL, run TEXT NOT NULL, seq INTEGER NOT NULL,
               ts TEXT NOT NULL, host TEXT, json TEXT NOT NULL,
               PRIMARY KEY (env, source, run, seq));
             CREATE INDEX IF NOT EXISTS events_env_ts ON events(env, ts);
             CREATE INDEX IF NOT EXISTS events_env_kind_ts
               ON events(env, json_extract(json, '$.kind'), ts);
             CREATE INDEX IF NOT EXISTS events_env_verdict_ts
               ON events(env, json_extract(json, '$.verdict'), ts);",
        )?;
        let (tx, _) = broadcast::channel(1024);
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
            tx,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Store `events` in one transaction, those already stored left out; returns the new ones.
    pub fn insert_all(&self, events: Vec<Event>) -> Vec<Event> {
        let rows: Vec<(Event, String, String, String)> = events
            .into_iter()
            .filter_map(|e| {
                let source = e
                    .source
                    .map(|s| format!("{s:?}").to_lowercase())
                    .unwrap_or_default();
                let ts = e.ts.unwrap_or_else(Utc::now).to_rfc3339();
                let json = serde_json::to_string(&e).ok()?;
                Some((e, source, ts, json))
            })
            .collect();
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else {
            return Vec::new();
        };
        let mut new = Vec::new();
        {
            let Ok(mut insert) = tx.prepare_cached(
                "INSERT OR IGNORE INTO events (env, source, run, seq, ts, host, json) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            ) else {
                return Vec::new();
            };
            for (e, source, ts, json) in rows {
                let stored = insert
                    .execute(params![
                        e.env,
                        source,
                        e.run,
                        e.seq as i64,
                        ts,
                        e.host,
                        json
                    ])
                    .is_ok_and(|n| n > 0);
                if stored {
                    new.push(e);
                }
            }
        }
        if tx.commit().is_err() {
            return Vec::new();
        }
        new
    }

    /// The first column of what `sql` selects, read under the lock: parsing it is the caller's,
    /// after the lock is let go.
    fn texts(&self, sql: &str, params: impl rusqlite::Params) -> Vec<String> {
        let conn = self.lock();
        let Ok(mut stmt) = conn.prepare_cached(sql) else {
            return Vec::new();
        };
        stmt.query_map(params, |r| r.get::<_, String>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn last_ts(&self, env: &str, source: &str) -> Option<DateTime<Utc>> {
        self.lock()
            .query_row(
                "SELECT max(ts) FROM events WHERE env = ?1 AND source = ?2",
                params![env, source],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc))
    }

    pub fn query(
        &self,
        env: &str,
        since: DateTime<Utc>,
        host: Option<&str>,
        limit: usize,
    ) -> Vec<Event> {
        let sql = if host.is_some() {
            "SELECT json FROM events WHERE env = ?1 AND ts >= ?2 AND host = ?3 ORDER BY ts DESC LIMIT ?4"
        } else {
            "SELECT json FROM events WHERE env = ?1 AND ts >= ?2 AND ?3 IS NULL ORDER BY ts DESC LIMIT ?4"
        };
        let rows = self.texts(sql, params![env, since.to_rfc3339(), host, limit as i64]);
        let mut out: Vec<Event> = rows
            .iter()
            .filter_map(|json| serde_json::from_str(json).ok())
            .collect();
        out.reverse();
        out
    }

    /// Denied attempts in `env` since `since`, the self-test's probes and what `mutes` hides
    /// left out.
    pub fn denied_since(&self, env: &str, since: DateTime<Utc>, mutes: &Mutes) -> usize {
        self.texts(
            DENIED_SINCE,
            params![
                env,
                since.to_rfc3339(),
                SELFTEST_DOMAIN,
                format!(".{SELFTEST_DOMAIN}")
            ],
        )
        .iter()
        .filter_map(|json| serde_json::from_str::<Event>(json).ok())
        .filter(|e| !mutes.hides(e))
        .count()
    }

    /// Each agent's last report in `env` since `since`, by name, from the env's gate as it runs
    /// now: a stop ends what its agents reported. One last reporting `idle` is left out.
    pub fn agents(&self, env: &str, since: DateTime<Utc>) -> Vec<AgentNow> {
        let rows = self.texts(AGENTS, params![env, since.to_rfc3339()]);
        let mut seen = HashSet::new();
        let mut out: Vec<AgentNow> = rows
            .iter()
            .filter_map(|json| serde_json::from_str::<Event>(json).ok())
            .filter(|e| seen.insert(e.agent.clone()))
            .filter_map(|e| {
                Some(AgentNow {
                    state: e.reason.filter(|s| s != "idle")?,
                    at: e.ts?,
                    agent: e.agent,
                })
            })
            .take(MAX_AGENTS)
            .collect();
        out.sort_by(|a, b| a.agent.cmp(&b.agent));
        out
    }

    fn prune(&self) {
        let cutoff = (Utc::now() - chrono::TimeDelta::days(RETAIN_DAYS)).to_rfc3339();
        let _ = self
            .lock()
            .execute("DELETE FROM events WHERE ts < ?1", params![cutoff]);
    }
}

/// Store what followers send, a batch at a time, and broadcast what was new once it is stored:
/// a browser that reads on hearing of an event finds it.
fn spawn_writer(store: Store, cache: Arc<Cache>) -> mpsc::Sender<Event> {
    let (tx, rx) = mpsc::channel::<Event>();
    std::thread::spawn(move || {
        while let Ok(first) = rx.recv() {
            let until = Instant::now() + BATCH;
            let mut batch = vec![first];
            while let Some(left) = until.checked_duration_since(Instant::now()) {
                match rx.recv_timeout(left) {
                    Ok(e) => batch.push(e),
                    Err(_) => break,
                }
            }
            for e in store.insert_all(batch) {
                cache.heard(&e);
                let _ = store.tx.send(e);
            }
        }
    });
    tx
}

/// Keep one log follower per running gate (and the vault); restart them as containers come
/// and go.
pub fn spawn_supervisor(store: Store, cache: Arc<Cache>) {
    let writer = spawn_writer(store.clone(), cache.clone());
    std::thread::spawn(move || {
        let active: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let mut ticks = 0u64;
        loop {
            // The runtime not answering leaves the followers as they are.
            if let Ok(ctx) = Ctx::load()
                && let Ok(states) = cache.states(&ctx)
            {
                let mut targets: Vec<(String, String, String)> = Vec::new();
                for env in config::list_envs(&ctx.paths).unwrap_or_default() {
                    targets.push((names::gate(&env), env, "gate".into()));
                }
                targets.push((names::vault(), String::new(), "vault".into()));
                for (container, env, source) in targets {
                    if !states.running(&container)
                        || !active
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(container.clone())
                    {
                        continue;
                    }
                    let store = store.clone();
                    let writer = writer.clone();
                    let rt = ctx.rt.clone();
                    let active = active.clone();
                    std::thread::spawn(move || {
                        let since = store
                            .last_ts(&env, &source)
                            .map(|t| t.timestamp().to_string())
                            .unwrap_or_else(|| {
                                (Utc::now() - chrono::TimeDelta::days(1))
                                    .timestamp()
                                    .to_string()
                            });
                        let _ = events::follow(&rt, &container, Some(&since), |ev| {
                            writer.send(ev).is_ok()
                        });
                        active
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&container);
                    });
                }
            }
            ticks += 1;
            if ticks.is_multiple_of(720) {
                store.prune();
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use luoto_shared::events::Verdict;

    use super::*;

    fn event(run: &str, seq: u64) -> Event {
        Event {
            seq,
            run: run.into(),
            env: "e".into(),
            ts: Some(Utc::now()),
            host: Some("x.example".into()),
            ..Default::default()
        }
    }

    #[test]
    fn a_batch_stores_each_event_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let new = store.insert_all(vec![event("r", 1), event("r", 2), event("r", 1)]);
        assert_eq!(new.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2]);
        // A follower that starts again reads what was stored before.
        let new = store.insert_all(vec![event("r", 2), event("r", 3)]);
        assert_eq!(new.iter().map(|e| e.seq).collect::<Vec<_>>(), [3]);
        let since = Utc::now() - TimeDelta::minutes(1);
        assert_eq!(store.query("e", since, None, 10).len(), 3);
    }

    #[test]
    fn an_event_is_stored_before_a_browser_hears_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let mut heard = store.tx.subscribe();
        let writer = spawn_writer(store.clone(), Arc::default());
        writer.send(event("r", 1)).unwrap();
        writer.send(event("r", 1)).unwrap();
        writer.send(event("r", 2)).unwrap();
        let since = Utc::now() - TimeDelta::minutes(1);
        for seq in [1, 2] {
            assert_eq!(heard.blocking_recv().unwrap().seq, seq);
            assert_eq!(store.query("e", since, None, 10).len() as u64, 2);
        }
        // What was stored already is no news.
        writer.send(event("r", 2)).unwrap();
        writer.send(event("r", 3)).unwrap();
        assert_eq!(heard.blocking_recv().unwrap().seq, 3);
    }

    #[test]
    fn the_overviews_looks_read_through_their_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        for (sql, index) in [
            (DENIED_SINCE, "events_env_verdict_ts"),
            (AGENTS, "events_env_kind_ts"),
        ] {
            let conn = store.lock();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let detail: Vec<String> = stmt
                .query_map(
                    rusqlite::params_from_iter(
                        ["e", "2026-01-01T00:00:00Z", "a", "b"]
                            .into_iter()
                            .take(stmt.parameter_count()),
                    ),
                    |r| r.get::<_, String>(3),
                )
                .unwrap()
                .flatten()
                .collect();
            assert!(
                detail.iter().any(|d| d.contains(index)),
                "{index} unused: {detail:?}"
            );
        }
    }

    #[test]
    fn counts_recent_denials_without_the_selftest() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let now = Utc::now();
        let ev = |seq, host: Option<&str>, verdict, minutes_ago| Event {
            seq,
            run: "r".into(),
            env: "e".into(),
            ts: Some(now - TimeDelta::minutes(minutes_ago)),
            host: host.map(str::to_string),
            verdict: Some(verdict),
            ..Default::default()
        };
        for e in [
            ev(1, Some("evil.example"), Verdict::Deny, 1),
            ev(2, None, Verdict::Deny, 1),
            ev(3, Some("notselftest.luoto.invalid"), Verdict::Deny, 1),
            ev(4, Some("ok.example"), Verdict::Allow, 1),
            ev(5, Some("probe.selftest.luoto.invalid"), Verdict::Deny, 1),
            ev(6, Some("selftest.luoto.invalid"), Verdict::Deny, 1),
            ev(7, Some("old.example"), Verdict::Deny, 60),
            ev(8, Some("telemetry.example"), Verdict::Deny, 1),
        ] {
            assert_eq!(store.insert_all(vec![e]).len(), 1);
        }
        let since = now - TimeDelta::minutes(15);
        let none = Mutes::default();
        assert_eq!(store.denied_since("e", since, &none), 4);
        assert_eq!(store.denied_since("other", since, &none), 0);
        let mutes = Mutes::new(&[luoto_shared::policy::Mute {
            host: "telemetry.example".into(),
            ..Default::default()
        }]);
        assert_eq!(store.denied_since("e", since, &mutes), 3);
    }

    #[test]
    fn an_agent_shows_its_last_report_and_an_idle_one_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let now = Utc::now();
        let ev = |run: &str, seq, agent: Option<&str>, state: &str, minutes_ago| Event {
            seq,
            run: run.into(),
            env: "e".into(),
            ts: Some(now - TimeDelta::minutes(minutes_ago)),
            source: Some(luoto_shared::events::Source::Gate),
            kind: Some(luoto_shared::events::EventKind::Agent),
            agent: agent.map(str::to_string),
            reason: Some(state.into()),
            ..Default::default()
        };
        for e in [
            ev("r", 1, Some("codex"), "done", 90),
            ev("r", 2, Some("claude-code"), "working", 3),
            ev("r", 3, Some("claude-code"), "blocked", 2),
            ev("r", 4, Some("opencode"), "done", 2),
            ev("r", 5, Some("opencode"), "idle", 1),
            ev("r", 6, None, "done", 1),
        ] {
            assert_eq!(store.insert_all(vec![e]).len(), 1);
        }
        let shown = |store: &Store| -> Vec<(Option<String>, String)> {
            store
                .agents("e", now - TimeDelta::minutes(60))
                .into_iter()
                .map(|a| (a.agent, a.state))
                .collect()
        };
        assert_eq!(
            shown(&store),
            [
                (None, "done".to_string()),
                (Some("claude-code".to_string()), "blocked".to_string())
            ]
        );

        // The env started again: its gate's new run ends what was reported before.
        let started = Event {
            kind: Some(luoto_shared::events::EventKind::Lifecycle),
            reason: None,
            agent: None,
            ..ev("r2", 1, None, "", 0)
        };
        assert_eq!(store.insert_all(vec![started]).len(), 1);
        assert!(shown(&store).is_empty());

        // Code in the sandbox can report as any agent: the list stays short.
        for i in 0..12 {
            let e = ev("r2", 2 + i, Some(&format!("a{i:02}")), "done", 0);
            assert_eq!(store.insert_all(vec![e]).len(), 1);
        }
        assert_eq!(shown(&store).len(), MAX_AGENTS);
    }
}

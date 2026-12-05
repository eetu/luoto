//! Event history: the watcher follows every running gate's (and the vault's) event stream into
//! SQLite, so egress history survives restarts and covers time the UI was closed; `luoto ui`
//! reads it, and hears of new events by the rows added since it last looked (`ui::live`).

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};
use luoto_shared::events::{Event, SELFTEST_DOMAIN};
use rusqlite::{Connection, params};
use serde::Serialize;

use crate::events::{self, Mutes};
use crate::names;
use crate::notify::Notices;
use crate::paths::Paths;
use crate::runtime::Runtime;

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

/// History kept per env.
const RETAIN_DAYS: i64 = 7;

/// How often the writer drops what is older than [`RETAIN_DAYS`].
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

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
    /// The store at `path`, made if missing. The watcher writes it and `luoto ui` reads it,
    /// each through a connection of its own.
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
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Store `events` in one transaction, those already stored left out; how many were new.
    pub fn insert_all(&self, events: Vec<Event>) -> usize {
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
            return 0;
        };
        let mut new = 0;
        {
            let Ok(mut insert) = tx.prepare_cached(
                "INSERT OR IGNORE INTO events (env, source, run, seq, ts, host, json) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            ) else {
                return 0;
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
                new += usize::from(stored);
            }
        }
        if tx.commit().is_err() {
            return 0;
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

    /// The newest row's id: where a look for what is stored next starts.
    pub fn newest(&self) -> i64 {
        newest(&self.lock())
    }

    /// The events stored after row `after`, in the order they were stored, at most `limit`,
    /// and the row the next look starts after. A table whose rows end before `after` (its file
    /// made anew) is looked at from its newest row.
    pub fn after(&self, after: i64, limit: usize) -> (i64, Vec<Event>) {
        let conn = self.lock();
        let rows: Vec<(i64, String)> = conn
            .prepare_cached(
                "SELECT rowid, json FROM events WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_map(params![after, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();
        let Some(&(last, _)) = rows.last() else {
            return (newest(&conn).min(after), Vec::new());
        };
        drop(conn);
        let events = rows
            .iter()
            .filter_map(|(_, json)| serde_json::from_str(json).ok())
            .collect();
        (last, events)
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

    /// Drop what is older than [`RETAIN_DAYS`], but the newest row, so a row's id is never
    /// given again to one stored later, which a look from it would miss.
    fn prune(&self) {
        let cutoff = (Utc::now() - TimeDelta::days(RETAIN_DAYS)).to_rfc3339();
        let _ = self.lock().execute(
            "DELETE FROM events WHERE ts < ?1 AND rowid < (SELECT max(rowid) FROM events)",
            params![cutoff],
        );
    }
}

fn newest(conn: &Connection) -> i64 {
    conn.query_row("SELECT coalesce(max(rowid), 0) FROM events", [], |r| {
        r.get(0)
    })
    .unwrap_or(0)
}

/// What followers send the writer.
enum Sent {
    Event(Box<Event>),
    /// Store what was sent before it now, then answer.
    Flush(mpsc::Sender<()>),
}

/// Store what followers send, a batch at a time, and drop what is past its days now and then.
fn writer(store: Store) -> mpsc::Sender<Sent> {
    let (tx, rx) = mpsc::channel::<Sent>();
    std::thread::spawn(move || {
        let mut pruned: Option<Instant> = None;
        loop {
            if pruned.is_none_or(|t| t.elapsed() >= PRUNE_EVERY) {
                store.prune();
                pruned = Some(Instant::now());
            }
            let first = match rx.recv_timeout(PRUNE_EVERY) {
                Ok(s) => s,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            };
            let until = Instant::now() + BATCH;
            let mut batch = Vec::new();
            let mut sent = Some(first);
            while let Some(Sent::Event(e)) = sent {
                batch.push(*e);
                sent = until
                    .checked_duration_since(Instant::now())
                    .and_then(|left| rx.recv_timeout(left).ok());
            }
            if !batch.is_empty() {
                store.insert_all(batch);
            }
            if let Some(Sent::Flush(done)) = sent {
                let _ = done.send(());
            }
        }
    });
    tx
}

/// How long the watcher, leaving, waits for the follows of gates that stopped to end (past a
/// gate's own stop), and then for what they read to be stored.
const FINISH_WAIT: Duration = Duration::from_secs(5);

/// The watcher's follow of each running gate and the vault: one `logs -f` each (a gate's
/// event file on Apple), every event into the store and a gate's to the notifications.
#[derive(Clone)]
pub struct Followers {
    /// None when the store didn't open: notifications go on without it.
    store: Option<(Store, mpsc::Sender<Sent>)>,
    notices: Notices,
    /// The containers followed now.
    following: Arc<Mutex<HashSet<String>>>,
}

impl Followers {
    pub fn new(paths: &Paths, notices: Notices) -> Self {
        let store = match Store::open(&paths.events_db()) {
            Ok(s) => Some((s.clone(), writer(s))),
            Err(e) => {
                println!("{} egress history not kept: {e:#}", Utc::now());
                None
            }
        };
        Followers {
            store,
            notices,
            following: Arc::default(),
        }
    }

    /// Whether `container` is to be followed now: it isn't already.
    fn take(&self, container: &str) -> bool {
        self.following
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(container.to_string())
    }

    fn done(&self, container: &str) {
        self.following
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(container);
    }

    fn record(&self, ev: Event) {
        if let Some((_, writer)) = &self.store {
            let _ = writer.send(Sent::Event(Box::new(ev)));
        }
    }

    /// Store what the follows have read so far, within [`FINISH_WAIT`].
    pub fn flush(&self) {
        let Some((_, writer)) = &self.store else {
            return;
        };
        let (done, stored) = mpsc::channel();
        if writer.send(Sent::Flush(done)).is_ok() {
            let _ = stored.recv_timeout(FINISH_WAIT);
        }
    }

    /// The watcher is leaving: let the follows of gates end within [`FINISH_WAIT`] (theirs
    /// stopped, or are stopping), then store what they read. The vault's goes on.
    pub fn finish(&self) {
        if self.store.is_none() {
            return;
        }
        let vault = names::vault();
        let until = Instant::now() + FINISH_WAIT;
        while Instant::now() < until
            && self
                .following
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|c| *c != vault)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.flush();
    }

    /// Follow `env`'s gate in the background, unless that runs already.
    pub fn gate(&self, rt: &Runtime, env: &str) {
        let container = names::gate(env);
        if !self.take(&container) {
            return;
        }
        let (me, rt, env) = (self.clone(), rt.clone(), env.to_string());
        std::thread::spawn(move || {
            me.read_gate(&rt, &env);
            me.done(&container);
        });
    }

    fn read_gate(&self, rt: &Runtime, env: &str) {
        if !self.notices.seeded(env) {
            // A day back at least, where requests filed and hosts denied are not news, and to
            // what the store last holds of this gate.
            let day = Utc::now() - TimeDelta::days(1);
            let held = self
                .store
                .as_ref()
                .and_then(|(s, _)| s.last_ts(env, "gate"));
            let from = held.map_or(day, |t| t.min(day)).timestamp().to_string();
            let Ok(history) = events::gate_events(rt, env, Some(&from)) else {
                return;
            };
            self.notices.seed(env, &history);
            for ev in history {
                self.record(ev);
            }
        }
        // A minute's overlap for the VM's clock; what was seen is skipped, and stored once.
        let since = self.notices.last_seen(env).unwrap_or_else(Utc::now) - TimeDelta::minutes(1);
        let since = since.timestamp().to_string();
        let _ = events::follow(rt, &names::gate(env), Some(&since), |ev| {
            self.notices.followed(env, &ev);
            self.record(ev);
            true
        });
    }

    /// Follow the vault in the background, from what the store last holds of it, unless that
    /// runs already or there is no store to follow it for.
    pub fn vault(&self, rt: &Runtime) {
        let Some((store, writer)) = self.store.clone() else {
            return;
        };
        let container = names::vault();
        if !self.take(&container) {
            return;
        }
        let (me, rt) = (self.clone(), rt.clone());
        std::thread::spawn(move || {
            let since = store
                .last_ts("", "vault")
                .unwrap_or_else(|| Utc::now() - TimeDelta::days(1))
                .timestamp()
                .to_string();
            let _ = events::follow(&rt, &container, Some(&since), |ev| {
                writer.send(Sent::Event(Box::new(ev))).is_ok()
            });
            me.done(&container);
        });
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(
            store.insert_all(vec![event("r", 1), event("r", 2), event("r", 1)]),
            2
        );
        // A follower that starts again reads what was stored before.
        assert_eq!(store.insert_all(vec![event("r", 2), event("r", 3)]), 1);
        let since = Utc::now() - TimeDelta::minutes(1);
        assert_eq!(store.query("e", since, None, 10).len(), 3);
    }

    #[test]
    fn what_the_watcher_stores_the_ui_reads_once_in_the_order_it_was_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.db");
        // Each process with a connection of its own.
        let writer = writer(Store::open(&path).unwrap());
        let ui = Store::open(&path).unwrap();
        let mut after = ui.newest();
        let mut heard = Vec::new();
        let look = |after: &mut i64| {
            let (next, evs) = ui.after(*after, 2);
            *after = next;
            evs.iter().map(|e| e.seq).collect::<Vec<_>>()
        };
        for seq in [1, 2, 1, 3] {
            writer.send(Sent::Event(Box::new(event("r", seq)))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while heard.len() < 3 && Instant::now() < deadline {
            heard.extend(look(&mut after));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(heard, [1, 2, 3]);
        assert!(look(&mut after).is_empty());
        // A file made anew, whose rows end before the look's: looks go on from its newest row.
        let fresh = Store::open(&dir.path().join("fresh.db")).unwrap();
        let (next, evs) = fresh.after(after, 10);
        assert_eq!((next, evs.len()), (0, 0));
        fresh.insert_all(vec![event("r2", 1)]);
        assert_eq!(fresh.after(next, 10).1.len(), 1);
    }

    /// The first follow of a gate reads back to the store's last event of it when that is
    /// older than a day (days no watcher kept it, as under a luoto whose UI alone wrote the
    /// store), and stores what it read.
    #[cfg(unix)]
    #[test]
    fn a_first_follow_fills_the_store_back_to_its_last_event_of_the_gate() {
        use luoto_shared::events::Source;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let paths = Paths {
            config: d.join("config"),
            data: d.join("data"),
        };
        let gated = |run: &str, days: i64, host: &str| Event {
            ts: Some(Utc::now() - TimeDelta::days(days)),
            source: Some(Source::Gate),
            host: Some(host.into()),
            ..event(run, 1)
        };
        let held = gated("r0", 3, "held.example");
        let since = held.ts.unwrap();
        Store::open(&paths.events_db())
            .unwrap()
            .insert_all(vec![held]);
        let gate = names::gate("e");
        let missed = serde_json::to_string(&gated("r1", 2, "missed.example")).unwrap();
        // The gate's log answers with the missed event; its follow ends at once.
        let rt = crate::runtime::scripted(d, &format!("\"logs --since \"*) echo '{missed}' ;;"));
        let notices = Notices::default();
        let f = Followers::new(&paths, notices.clone());
        f.read_gate(&rt, "e");
        f.flush();
        let calls = crate::runtime::calls(d);
        let read = format!("logs --since {} {gate} <", since.timestamp());
        assert_eq!(calls.first(), Some(&read), "{calls:?}");
        let hosts: Vec<Option<String>> = Store::open(&paths.events_db())
            .unwrap()
            .query("e", since - TimeDelta::minutes(1), None, 10)
            .into_iter()
            .map(|e| e.host)
            .collect();
        let hosts: Vec<Option<&str>> = hosts.iter().map(Option::as_deref).collect();
        assert_eq!(hosts, [Some("held.example"), Some("missed.example")]);
        assert!(notices.seeded("e"));
    }

    #[test]
    fn pruning_keeps_the_newest_row_so_no_id_is_given_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let old = |seq| Event {
            ts: Some(Utc::now() - TimeDelta::days(RETAIN_DAYS + 1)),
            ..event("r", seq)
        };
        store.insert_all(vec![event("r", 1), old(2), old(3)]);
        let newest = store.newest();
        store.prune();
        let since = Utc::now() - TimeDelta::days(30);
        assert_eq!(store.query("e", since, None, 10).len(), 2);
        assert_eq!(store.newest(), newest);
        store.insert_all(vec![event("r", 4)]);
        assert_eq!(store.after(newest, 10).1[0].seq, 4);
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
            assert_eq!(store.insert_all(vec![e]), 1);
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
            assert_eq!(store.insert_all(vec![e]), 1);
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
        assert_eq!(store.insert_all(vec![started]), 1);
        assert!(shown(&store).is_empty());

        // Code in the sandbox can report as any agent: the list stays short.
        for i in 0..12 {
            let e = ev("r2", 2 + i, Some(&format!("a{i:02}")), "done", 0);
            assert_eq!(store.insert_all(vec![e]), 1);
        }
        assert_eq!(shown(&store).len(), MAX_AGENTS);
    }
}

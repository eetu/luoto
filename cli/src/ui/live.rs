//! What `luoto ui` hears of new events. The watcher follows every running gate and the vault
//! into the event store (`history`), and the UI follows none: every [`LOOK_EVERY`] it reads the
//! rows stored since its last look, forgets what they say changed (`Cache::heard`) and tells
//! connected browsers. A look is a read of a local file, never a call into the VM, and needs
//! nothing of the watcher but the file, so a watcher that hands over to a newer luoto or
//! starts again goes unnoticed. While an env runs, it keeps a watcher running.

use std::sync::Arc;
use std::time::{Duration, Instant};

use luoto_shared::events::Event;
use tokio::sync::broadcast;

use super::cache::Cache;
use crate::history::Store;
use crate::paths::Paths;
use crate::runtime::States;
use crate::watch;

/// How often the store is read for rows added since: what the watcher stores reaches a browser
/// within this and the watcher's own batch.
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// Rows read in one look; the rest are read at once after.
const ROWS: usize = 1000;

/// How often the watcher is looked for, by the containers' states the routes last read.
const KEEP_EVERY: Duration = Duration::from_secs(1);

/// How long a watcher started here may take to run before the UI says it doesn't.
const START_WAIT: Duration = Duration::from_secs(5);

/// How soon a watcher that doesn't run is started again.
const START_EVERY: Duration = Duration::from_secs(30);

/// Hear what the watcher stores from now on, in the background.
pub fn spawn(store: Store, cache: Arc<Cache>, tx: broadcast::Sender<Event>, paths: Paths) {
    std::thread::spawn(move || {
        let mut after = store.newest();
        let mut keeper = Keeper::default();
        let mut kept: Option<Instant> = None;
        loop {
            std::thread::sleep(LOOK_EVERY);
            after = hear(&store, after, &cache, &tx);
            if kept.is_none_or(|t| t.elapsed() >= KEEP_EVERY) {
                kept = Some(Instant::now());
                if let Some(states) = cache.states_held() {
                    keeper.keep(&paths, &states);
                }
            }
        }
    });
}

/// Tell the cache and `tx` of each event stored after row `after`, in the order stored; the
/// row the next look starts after.
fn hear(store: &Store, mut after: i64, cache: &Cache, tx: &broadcast::Sender<Event>) -> i64 {
    loop {
        let (next, events) = store.after(after, ROWS);
        after = next;
        let more = events.len() == ROWS;
        for e in events {
            cache.heard(&e);
            let _ = tx.send(e);
        }
        if !more {
            return after;
        }
    }
}

/// Keeps a watcher running while an env runs: it writes what the UI shows.
#[derive(Default)]
struct Keeper {
    /// When one was last started here.
    started: Option<Instant>,
    /// Said that it doesn't run, since it last did.
    said: bool,
}

impl Keeper {
    fn keep(&mut self, paths: &Paths, states: &States) {
        if !watch::needed(paths, states) {
            return;
        }
        let Some(at) = self.started else {
            // This luoto's watcher, the first time: one of an older luoto hands over to it.
            watch::spawn_in(paths);
            self.started = Some(Instant::now());
            return;
        };
        if watch::running(paths) {
            self.said = false;
            return;
        }
        if at.elapsed() < START_EVERY {
            if !self.said && at.elapsed() >= START_WAIT {
                self.said = true;
                crate::progress::note(
                    "the background watcher isn't running, so new egress doesn't show here; \
                     `luoto logs watcher` says why",
                );
            }
            return;
        }
        watch::keep_running(paths);
        self.started = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use luoto_shared::events::{EventKind, Source};

    use super::*;

    #[test]
    fn what_the_watcher_stored_reaches_the_cache_and_the_browsers_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("events.db")).unwrap();
        let cache = Cache::default();
        let (tx, mut rx) = broadcast::channel(4096);
        let event = |seq: u64, kind| Event {
            seq,
            run: "r".into(),
            env: "web".into(),
            ts: Some(Utc::now()),
            source: Some(Source::Gate),
            kind: Some(kind),
            ..Default::default()
        };
        let before = store.newest();
        let many: Vec<Event> = (1..=ROWS as u64 + 5)
            .map(|s| event(s, EventKind::Http))
            .collect();
        store.insert_all(many);
        let after = hear(&store, before, &cache, &tx);
        assert_eq!(after, store.newest());
        let seqs: Vec<u64> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, (1..=ROWS as u64 + 5).collect::<Vec<_>>());
        assert_eq!(hear(&store, after, &cache, &tx), after);
        assert!(rx.try_recv().is_err());
    }
}

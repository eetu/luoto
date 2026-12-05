//! Desktop notifications from the watcher, so an access request doesn't wait unseen: one for
//! new requests, one for the first denial at each host, and one when an agent is done or
//! waits on you. The watcher follows each running gate's events; the text shown came from the
//! sandbox, so it is cleaned and capped, and reaches the OS's notifier as an argument, never
//! inside a script.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use luoto_shared::events::{Event, EventKind, Verdict, is_selftest};

use crate::events::Mutes;
use crate::runtime::Runtime;
use crate::{events, names, text};

/// Denied hosts remembered per env, the oldest forgotten first.
const MAX_HOSTS: usize = 512;
/// New hosts are gathered between notifications this far apart: code in the sandbox can be
/// denied at will.
const HOSTS_EVERY: Duration = Duration::from_secs(30);
/// Requests or hosts named in one notification; the rest are counted.
const NAMED: usize = 3;
/// Longest text from the sandbox shown, in characters.
const MAX_TEXT: usize = 100;
/// Agents' news is told at most this often per env: code in the sandbox can report as any.
const AGENTS_EVERY: Duration = Duration::from_secs(10);
/// Agents held for one notification; reports for others wait for the next.
const MAX_AGENTS: usize = 8;

/// A notification.
#[derive(Debug, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
}

/// Items for one notification: the first few by name, the rest counted.
#[derive(Debug, Default)]
struct Batch {
    named: Vec<String>,
    more: usize,
}

impl Batch {
    fn push(&mut self, item: String) {
        if self.named.len() < NAMED {
            self.named.push(item);
        } else {
            self.more += 1;
        }
    }

    fn len(&self) -> usize {
        self.named.len() + self.more
    }

    fn is_empty(&self) -> bool {
        self.named.is_empty()
    }

    fn list(&self, sep: &str) -> String {
        let mut s = self.named.join(sep);
        if self.more > 0 {
            s.push_str(&format!(" and {} more", self.more));
        }
        s
    }
}

/// The last event taken in, so a follow that starts again skips what it has seen.
#[derive(Debug)]
struct Mark {
    run: String,
    seq: u64,
    ts: Option<DateTime<Utc>>,
}

/// One env's news.
#[derive(Debug, Default)]
struct EnvNews {
    /// Its history is read: what came before is known, not news.
    seeded: bool,
    last: Option<Mark>,
    denied: HashSet<String>,
    denied_order: VecDeque<String>,
    requests: Batch,
    hosts: Batch,
    hosts_told: Option<Instant>,
    /// Each agent's state not yet told (done, blocked, error), by name ("" for one without).
    agents: BTreeMap<String, String>,
    agents_told: Option<Instant>,
}

impl EnvNews {
    fn is_new(&self, ev: &Event) -> bool {
        match &self.last {
            None => true,
            Some(m) if m.run == ev.run => ev.seq > m.seq,
            Some(m) => match (ev.ts, m.ts) {
                (Some(t), Some(last)) => t > last,
                _ => true,
            },
        }
    }

    /// Take in one event; `announce` is off for history. Whether it was new.
    fn take(&mut self, ev: &Event, announce: bool) -> bool {
        if !self.is_new(ev) {
            return false;
        }
        self.last = Some(Mark {
            run: ev.run.clone(),
            seq: ev.seq,
            ts: ev.ts,
        });
        if ev.kind == Some(EventKind::Request) {
            if announce {
                self.requests.push(describe_request(ev));
            }
        } else if ev.kind == Some(EventKind::Agent) {
            let agent = ev.agent.as_deref().map(clean).unwrap_or_default();
            match ev.reason.as_deref() {
                Some(state @ ("done" | "blocked" | "error"))
                    if announce
                        && (self.agents.len() < MAX_AGENTS || self.agents.contains_key(&agent)) =>
                {
                    self.agents.insert(agent, state.to_string());
                }
                // At work again: what it reported before is no longer news.
                _ => {
                    self.agents.remove(&agent);
                }
            }
        } else if ev.verdict == Some(Verdict::Deny)
            && let Some(host) = ev.host.as_deref().map(str::to_ascii_lowercase)
            && !host.is_empty()
            && !is_selftest(&host)
            && self.remember(&host)
            && announce
        {
            self.hosts.push(clean(&host));
        }
        true
    }

    /// Note a denied host; whether it is new.
    fn remember(&mut self, host: &str) -> bool {
        if self.denied.contains(host) {
            return false;
        }
        if self.denied_order.len() >= MAX_HOSTS
            && let Some(old) = self.denied_order.pop_front()
        {
            self.denied.remove(&old);
        }
        self.denied.insert(host.to_string());
        self.denied_order.push_back(host.to_string());
        true
    }

    /// What is due now: new requests at once, new hosts at most every [`HOSTS_EVERY`].
    fn due(&mut self, env: &str, now: Instant) -> Vec<Note> {
        let mut out = Vec::new();
        if !self.requests.is_empty() {
            out.push(requests_note(env, &std::mem::take(&mut self.requests)));
        }
        if !self.hosts.is_empty()
            && self
                .hosts_told
                .is_none_or(|t| now.duration_since(t) >= HOSTS_EVERY)
        {
            self.hosts_told = Some(now);
            out.push(hosts_note(env, &std::mem::take(&mut self.hosts)));
        }
        if !self.agents.is_empty()
            && self
                .agents_told
                .is_none_or(|t| now.duration_since(t) >= AGENTS_EVERY)
        {
            self.agents_told = Some(now);
            out.push(agents_note(env, &std::mem::take(&mut self.agents)));
        }
        out
    }
}

/// Text from the sandbox fit for a notification: control and format characters (escape
/// sequences, bidi overrides) become spaces, runs of space one, and it ends at [`MAX_TEXT`]
/// characters.
fn clean(s: &str) -> String {
    let spaced: String = s
        .chars()
        .map(|c| {
            if c.is_control() || text::is_format(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let words = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.chars().count() <= MAX_TEXT {
        return words;
    }
    let mut cut: String = words.chars().take(MAX_TEXT - 1).collect();
    cut.push('…');
    cut
}

/// `read access to docs.rs: <reason>`, `a tunnel to db.example.com:5432: <reason>`; a request
/// without a host asks for a variable (reason `var`), software or a preset.
fn describe_request(ev: &Event) -> String {
    let what = match (ev.host.as_deref().filter(|h| !h.is_empty()), ev.port) {
        (Some(host), port) => {
            let at = match port {
                Some(p) => format!("{}:{p}", clean(host)),
                None => clean(host),
            };
            // The gate names a tunnel request so; one with no reason went by its port.
            let tunnel = ev
                .reason
                .as_deref()
                .map_or(port.is_some(), |r| r == "tunnel");
            match ev.reason.as_deref() {
                _ if tunnel => format!("a tunnel to {at}"),
                Some("write") => format!("write access to {at}"),
                _ => format!("read access to {at}"),
            }
        }
        (None, _) if ev.reason.as_deref() == Some("var") => "a variable".to_string(),
        (None, _) => "software or a preset".to_string(),
    };
    match clean(ev.message.as_deref().unwrap_or_default()) {
        reason if reason.is_empty() => what,
        reason => format!("{what}: {reason}"),
    }
}

fn requests_note(env: &str, reqs: &Batch) -> Note {
    let title = match reqs.len() {
        1 => format!("{}: {env} has a request", names::instance()),
        n => format!("{}: {env} has {n} new requests", names::instance()),
    };
    Note {
        title,
        body: reqs.list("\n"),
    }
}

fn hosts_note(env: &str, hosts: &Batch) -> Note {
    let body = match hosts.len() {
        1 => format!("a first request to {} was denied", hosts.list(", ")),
        _ => format!("first requests to {} were denied", hosts.list(", ")),
    };
    Note {
        title: format!("{}: blocked in {env}", names::instance()),
        body,
    }
}

/// What an agent's state asks of you.
fn agent_news(state: &str) -> &'static str {
    match state {
        "blocked" => "waiting on you",
        "error" => "stopped on an error",
        _ => "done with its turn",
    }
}

/// `luoto: claude-code in web` / `done with its turn`; for several, one line each.
fn agents_note(env: &str, agents: &BTreeMap<String, String>) -> Note {
    let name = |agent: &str| {
        if agent.is_empty() {
            "an agent".to_string()
        } else {
            agent.to_string()
        }
    };
    if let [(agent, state)] = agents.iter().collect::<Vec<_>>()[..] {
        return Note {
            title: format!("{}: {} in {env}", names::instance(), name(agent)),
            body: agent_news(state).to_string(),
        };
    }
    Note {
        title: format!("{}: agents in {env}", names::instance()),
        body: agents
            .iter()
            .map(|(agent, state)| format!("{}: {}", name(agent), agent_news(state)))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[derive(Default)]
struct Inner {
    envs: HashMap<String, EnvNews>,
    following: HashSet<String>,
    /// Each env's `[[mute]]`s as its file last read.
    mutes: HashMap<String, Mutes>,
    /// The credentials upstreams refused (401) since the watcher last took them, by env.
    refused: HashMap<String, BTreeSet<String>>,
}

/// What the watcher has to tell, filled by one follower thread per running gate.
#[derive(Clone, Default)]
pub struct Notices(Arc<Mutex<Inner>>);

impl Notices {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Follow `env`'s gate events in the background, unless that runs already, hiding what
    /// `mutes` hides from now on (none: its file didn't read, so the last ones stay).
    pub fn follow(&self, rt: &Runtime, env: &str, mutes: Option<Mutes>) {
        let mut inner = self.lock();
        if let Some(m) = mutes {
            inner.mutes.insert(env.to_string(), m);
        }
        if !inner.following.insert(env.to_string()) {
            return;
        }
        drop(inner);
        let (me, rt, env) = (self.clone(), rt.clone(), env.to_string());
        std::thread::spawn(move || {
            me.read(&rt, &env);
            me.lock().following.remove(&env);
        });
    }

    /// The credentials upstreams refused since the last call, by env: their binding names.
    pub fn take_refused(&self) -> HashMap<String, BTreeSet<String>> {
        std::mem::take(&mut self.lock().refused)
    }

    /// Take in one event of `env`'s gate as it is followed.
    fn followed(&self, env: &str, ev: &Event) {
        let mut inner = self.lock();
        let Inner {
            envs,
            mutes,
            refused,
            ..
        } = &mut *inner;
        let hidden = mutes.get(env).is_some_and(|m| m.hides(ev));
        let Some(news) = envs.get_mut(env) else {
            return;
        };
        if news.take(ev, !hidden) && ev.status == Some(401) {
            let bindings = ev.binding.as_deref().unwrap_or_default().split(',');
            refused
                .entry(env.to_string())
                .or_default()
                .extend(bindings.filter(|b| !b.is_empty()).map(str::to_string));
        }
    }

    fn read(&self, rt: &Runtime, env: &str) {
        let seeded = self.lock().envs.get(env).is_some_and(|n| n.seeded);
        if !seeded {
            // A day back: requests filed then, and hosts denied then, are not news.
            let from = (Utc::now() - TimeDelta::days(1)).timestamp().to_string();
            let Ok(history) = events::gate_events(rt, env, Some(&from)) else {
                return;
            };
            let mut inner = self.lock();
            let news = inner.envs.entry(env.to_string()).or_default();
            for ev in &history {
                news.take(ev, false);
            }
            news.seeded = true;
        }
        // A minute's overlap for the VM's clock; what was seen is skipped.
        let since = self
            .lock()
            .envs
            .get(env)
            .and_then(|n| n.last.as_ref())
            .and_then(|m| m.ts)
            .unwrap_or_else(Utc::now)
            - TimeDelta::minutes(1);
        let since = since.timestamp().to_string();
        let _ = events::follow(rt, &names::gate(env), Some(&since), |ev| {
            self.followed(env, &ev);
            true
        });
    }

    /// Post what is due, or drop it when `show` is off.
    pub fn flush(&self, show: bool) {
        let now = Instant::now();
        let due: Vec<Note> = self
            .lock()
            .envs
            .iter_mut()
            .flat_map(|(env, news)| news.due(env, now))
            .collect();
        if show {
            for n in &due {
                show_logged(n);
            }
        }
    }
}

/// Post `n`, and say so in the watcher's log, so `luoto logs watcher` lists what was shown.
pub fn show_logged(n: &Note) {
    match post(n) {
        Ok(true) => println!("{} notified: {}", Utc::now(), n.title),
        Ok(false) => {}
        Err(e) => println!("{} not notified ({e}): {}", Utc::now(), n.title),
    }
}

/// Show `n`; whether this OS has a notifier. A missing one (no notify-send) only goes to the
/// log: a notification is a convenience.
fn post(n: &Note) -> std::io::Result<bool> {
    let Some(mut cmd) = notifier(std::env::consts::OS, n) else {
        return Ok(false);
    };
    let quiet = |c: &mut Command| {
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    };
    let mut child = quiet(&mut cmd)?;
    // terminal-notifier fails when macOS hasn't let it notify: osascript's then shows it.
    let fallback = (std::env::consts::OS == "macos" && cmd.get_program() != "osascript")
        .then(|| notifier_with("macos", n, None))
        .flatten();
    std::thread::spawn(move || {
        if let (Ok(status), Some(mut osa)) = (child.wait(), fallback)
            && !status.success()
        {
            println!(
                "{} terminal-notifier may not notify (System Settings > Notifications > \
                 terminal-notifier); shown through osascript",
                Utc::now()
            );
            if let Ok(mut c) = quiet(&mut osa) {
                let _ = c.wait();
            }
        }
    });
    Ok(true)
}

/// The OS's notifier with the note as its arguments, never as script source, so no text can
/// run. Linux notification servers read the body as markup, so it is escaped.
/// Whether the watcher shows desktop notifications: on in `config.toml` and a notifier here.
pub fn desktop(on: Option<bool>) -> bool {
    on != Some(false)
        && match std::env::consts::OS {
            "macos" => true,
            "linux" => std::env::var_os("PATH").is_some_and(|path| {
                std::env::split_paths(&path).any(|d| d.join("notify-send").is_file())
            }),
            _ => false,
        }
}

/// terminal-notifier, where Homebrew puts it: the watcher's PATH may lack Homebrew's.
fn terminal_notifier() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/opt/homebrew/bin".into(), "/usr/local/bin".into()])
        .map(|d| d.join("terminal-notifier"))
        .find(|p| p.is_file())
}

/// `text` as a value terminal-notifier reads as text: macOS parses its options, where a value
/// starting with `-` could be read as another option and one starting with `(`, `{`, `<` or a
/// quote as a property list.
fn plain_value(text: &str) -> String {
    if text.starts_with(['-', '(', '{', '<', '"', '\'', '[', '\\']) {
        format!("\u{2060}{text}")
    } else {
        text.to_string()
    }
}

fn notifier(os: &str, n: &Note) -> Option<Command> {
    notifier_with(os, n, terminal_notifier())
}

fn notifier_with(os: &str, n: &Note, mac: Option<PathBuf>) -> Option<Command> {
    match (os, mac) {
        ("macos", Some(tn)) => {
            let mut c = Command::new(tn);
            c.args([
                "-title",
                &plain_value(&n.title),
                "-message",
                &plain_value(&n.body),
                // A newer one of the same title replaces it.
                "-group",
                &n.title,
            ]);
            Some(c)
        }
        ("macos", None) => {
            let mut c = Command::new("osascript");
            c.args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                &n.title,
                &n.body,
            ]);
            Some(c)
        }
        ("linux", _) => {
            let body = n
                .body
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let mut c = Command::new("notify-send");
            c.args(["--app-name", names::instance(), "--", &n.title, &body]);
            Some(c)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(seq: u64, kind: EventKind, verdict: Option<Verdict>, host: &str) -> Event {
        Event {
            seq,
            run: "r1".into(),
            ts: Some(Utc::now()),
            env: "web".into(),
            kind: Some(kind),
            verdict,
            host: Some(host.into()),
            ..Default::default()
        }
    }

    fn denied(seq: u64, host: &str) -> Event {
        ev(seq, EventKind::Http, Some(Verdict::Deny), host)
    }

    fn request(seq: u64, host: &str, reason: &str) -> Event {
        Event {
            message: Some(reason.into()),
            reason: Some("read".into()),
            ..ev(seq, EventKind::Request, None, host)
        }
    }

    #[test]
    fn history_is_not_news_and_a_host_is_new_once() {
        let mut n = EnvNews::default();
        n.take(&denied(1, "old.example"), false);
        n.take(&request(2, "docs.rs", "old"), false);
        n.take(&denied(3, "old.example"), true);
        n.take(&denied(4, "New.example"), true);
        n.take(&denied(5, "new.example"), true);
        n.take(
            &ev(6, EventKind::Http, Some(Verdict::Allow), "ok.example"),
            true,
        );
        n.take(&denied(7, "probe.selftest.luoto.invalid"), true);
        assert_eq!(n.hosts.named, ["new.example"]);
        assert!(n.requests.is_empty());
    }

    #[test]
    fn a_follow_that_starts_again_skips_what_it_saw() {
        let mut n = EnvNews::default();
        n.take(&request(5, "docs.rs", "docs"), true);
        n.take(&request(5, "docs.rs", "docs"), true);
        n.take(&request(4, "crates.io", "older"), true);
        assert_eq!(n.requests.named, ["read access to docs.rs: docs"]);
        // A restarted gate numbers its events anew.
        let later = Event {
            run: "r2".into(),
            ts: Some(Utc::now() + TimeDelta::seconds(1)),
            ..request(1, "crates.io", "")
        };
        n.take(&later, true);
        assert_eq!(n.requests.len(), 2);
    }

    #[test]
    fn a_port_request_reads_as_a_tunnel() {
        let tunnel = Event {
            port: Some(5432),
            reason: Some("tunnel".into()),
            ..request(1, "db.example.com", "migrations")
        };
        assert_eq!(
            describe_request(&tunnel),
            "a tunnel to db.example.com:5432: migrations"
        );
        let inspected = Event {
            port: Some(8443),
            reason: Some("read".into()),
            ..request(1, "nexus.corp.example", "npm feed")
        };
        assert_eq!(
            describe_request(&inspected),
            "read access to nexus.corp.example:8443: npm feed"
        );
    }

    #[test]
    fn requests_go_out_at_once_and_new_hosts_at_most_every_half_minute() {
        let mut n = EnvNews::default();
        let t0 = Instant::now();
        n.take(&request(1, "", "ripgrep for search"), true);
        n.take(&denied(2, "a.example"), true);
        let first = n.due("web", t0);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].body, "software or a preset: ripgrep for search");
        assert_eq!(first[1].body, "a first request to a.example was denied");
        for (i, h) in ["b", "c", "d", "e", "f"].iter().enumerate() {
            n.take(&denied(3 + i as u64, &format!("{h}.example")), true);
        }
        assert!(n.due("web", t0 + Duration::from_secs(5)).is_empty());
        let held = n.due("web", t0 + HOSTS_EVERY);
        assert_eq!(
            held[0].body,
            "first requests to b.example, c.example, d.example and 2 more were denied"
        );
    }

    fn agent(seq: u64, name: Option<&str>, state: &str) -> Event {
        Event {
            agent: name.map(Into::into),
            reason: Some(state.into()),
            ..ev(seq, EventKind::Agent, None, "")
        }
    }

    #[test]
    fn an_agent_done_or_waiting_is_told_and_one_at_work_again_is_not() {
        let mut n = EnvNews::default();
        let t0 = Instant::now();
        n.take(&agent(1, Some("claude-code"), "done"), false);
        n.take(&agent(2, Some("claude-code"), "blocked"), true);
        let first = n.due("web", t0);
        assert_eq!(first.len(), 1, "history is not news");
        assert!(first[0].title.ends_with(": claude-code in web"));
        assert_eq!(first[0].body, "waiting on you");
        // Done, then at work again before the next note may go: nothing to tell.
        n.take(&agent(3, Some("claude-code"), "done"), true);
        n.take(&agent(4, Some("claude-code"), "working"), true);
        assert!(n.due("web", t0 + AGENTS_EVERY).is_empty());
        n.take(&agent(5, Some("codex"), "done"), true);
        n.take(&agent(6, None, "error"), true);
        let both = n.due("web", t0 + AGENTS_EVERY);
        assert!(both[0].title.ends_with(": agents in web"));
        assert_eq!(
            both[0].body,
            "an agent: stopped on an error\ncodex: done with its turn"
        );
    }

    #[test]
    fn agents_are_told_at_most_every_ten_seconds_and_few_at_once() {
        let mut n = EnvNews::default();
        let t0 = Instant::now();
        n.take(&agent(1, Some("a"), "done"), true);
        assert_eq!(n.due("web", t0).len(), 1);
        for i in 0..50 {
            n.take(&agent(2 + i, Some(&format!("a{i}")), "done"), true);
        }
        assert!(n.due("web", t0 + Duration::from_secs(5)).is_empty());
        let held = n.due("web", t0 + AGENTS_EVERY);
        assert_eq!(held[0].body.lines().count(), MAX_AGENTS);
    }

    /// A follow that already runs, as the watcher's next tick finds it.
    fn following(n: &Notices, env: &str) {
        let mut inner = n.lock();
        inner.following.insert(env.into());
        inner.envs.entry(env.into()).or_default().seeded = true;
    }

    #[test]
    fn a_mute_added_while_the_gate_is_followed_hides_its_host_from_then_on() {
        let n = Notices::default();
        let rt = crate::runtime::Runtime {
            bin: "/nonexistent/runtime".into(),
            flavor: crate::runtime::Flavor::Podman,
            connection: None,
            api: None,
        };
        following(&n, "web");
        n.follow(&rt, "web", Some(Mutes::default()));
        n.followed("web", &denied(1, "a.example"));
        let mute = luoto_shared::policy::Mute {
            host: "b.example".into(),
            paths: Vec::new(),
            note: None,
        };
        n.follow(&rt, "web", Some(Mutes::new(&[mute])));
        n.followed("web", &denied(2, "b.example"));
        // A file that didn't read keeps the mutes it had.
        n.follow(&rt, "web", None);
        n.followed("web", &denied(3, "b.example"));
        assert_eq!(n.lock().envs["web"].hosts.named, ["a.example"]);
    }

    #[test]
    fn a_refused_credential_is_taken_once_from_the_follow() {
        let n = Notices::default();
        following(&n, "web");
        let refused = |seq: u64, binding: &str| Event {
            status: Some(401),
            binding: Some(binding.into()),
            ..ev(seq, EventKind::Http, Some(Verdict::Allow), "api.github.com")
        };
        n.followed("web", &refused(1, "github,github-app"));
        // Read again where a follow starts over: seen already.
        n.followed("web", &refused(1, "github,github-app"));
        n.followed(
            "web",
            &ev(2, EventKind::Http, Some(Verdict::Allow), "x.example"),
        );
        let taken = n.take_refused();
        let want = BTreeSet::from(["github".to_string(), "github-app".to_string()]);
        assert_eq!(taken, HashMap::from([("web".to_string(), want)]));
        assert!(n.take_refused().is_empty());
    }

    #[test]
    fn the_hosts_remembered_stay_few() {
        let mut n = EnvNews::default();
        for i in 0..MAX_HOSTS + 10 {
            n.remember(&format!("h{i}.example"));
        }
        assert_eq!(n.denied.len(), MAX_HOSTS);
        assert!(n.remember("h0.example"), "the oldest is forgotten first");
    }

    #[test]
    fn sandbox_text_is_cleaned_and_capped() {
        assert_eq!(clean("a\u{1b}[2K\nb\u{202e}c  d"), "a [2K b c d");
        let long = clean(&"x".repeat(500));
        assert_eq!(long.chars().count(), MAX_TEXT);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn the_text_reaches_the_notifier_as_arguments() {
        let n = Note {
            title: "luoto: web has a request".into(),
            body: "read access to x\" & do shell script \"id: <b>".into(),
        };
        let args = |c: Command| -> Vec<String> {
            c.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        let mac = args(notifier_with("macos", &n, None).unwrap());
        assert_eq!(mac.last().unwrap(), &n.body);
        assert!(mac.iter().filter(|a| a.contains("do shell script")).count() == 1);
        let tn = notifier_with(
            "macos",
            &n,
            Some("/opt/homebrew/bin/terminal-notifier".into()),
        );
        let tn = args(tn.unwrap());
        assert_eq!(tn[..4], ["-title", &n.title, "-message", &n.body]);
        let sly = Note {
            title: "t".into(),
            body: "-execute id".into(),
        };
        let tn = args(notifier_with("macos", &sly, Some("tn".into())).unwrap());
        assert_eq!(tn[3], "\u{2060}-execute id");
        let linux = args(notifier("linux", &n).unwrap());
        assert_eq!(
            linux.last().unwrap(),
            "read access to x\" &amp; do shell script \"id: &lt;b&gt;"
        );
        assert_eq!(linux[linux.len() - 3], "--");
        assert!(notifier("windows", &n).is_none());
    }
}

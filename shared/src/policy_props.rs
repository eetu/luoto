//! [`Policy::decide`] against a model of what a policy means, whatever its rules, denies,
//! credentials and open egress: an explicit deny refuses whatever else allows; an allow names
//! a live rule matching the request's host, port, path, method, websocket and body, or open
//! egress on a host without a credential; private access comes only from an allowing rule
//! that gives it; and what a rule or open egress allows is allowed. A fixed seed, so every run
//! tries the same cases (`PROPTEST_RNG_SEED` explores others).

use chrono::{DateTime, TimeDelta, Utc};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

use super::*;
use crate::creds::{Injection, Placement};
use crate::glob::{glob_match, glob_match_any_case};

fn config(cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(0x6465_6369_6465),
        failure_persistence: None,
        ..Config::default()
    }
}

const HOSTS: &[&str] = &["a.test", "b.test", "x.c.test", "c.test", "d.test"];
const HOST_PATTERNS: &[&str] = &["a.test", "b.test", "*.c.test", "*", "c.test"];
const PATHS: &[&str] = &["/x", "/x/1", "/x/1/2", "/y", "/Y", "/z"];
const PATH_PATTERNS: &[&[&str]] = &[&[], &["/x/**"], &["/x/*", "/y"], &["/z"], &["/Y"]];
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE"];
const PORTS: &[u16] = &[80, 443, 8443];

fn paths(i: usize) -> Vec<String> {
    PATH_PATTERNS[i].iter().map(|p| p.to_string()).collect()
}

/// Indices and flags a rule is made of.
type RuleParts = (usize, usize, usize, usize, bool, bool, bool, usize, bool);

fn rule_parts() -> impl Strategy<Value = RuleParts> {
    (
        0..HOST_PATTERNS.len(),
        0..3usize,
        0..3usize,
        0..PATH_PATTERNS.len(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        0..3usize,
        any::<bool>(),
    )
}

fn rule(i: usize, parts: RuleParts, now: DateTime<Utc>) -> CompiledRule {
    let (host, port, access, path, ws, capped, private, expires, ignore_case) = parts;
    CompiledRule {
        id: format!("r{i}"),
        origin: "test".into(),
        rule: Rule {
            host: HOST_PATTERNS[host].into(),
            port: [None, Some(443), Some(8443)][port],
            access: match access {
                0 => Access::Level(AccessLevel::Read),
                1 => Access::Level(AccessLevel::Write),
                _ => Access::Methods(vec!["post".into()]),
            },
            paths: paths(path),
            ws,
            max_body: capped.then_some(10),
            allow_private: private,
            expires: [
                None,
                Some(now - TimeDelta::hours(1)),
                Some(now + TimeDelta::hours(1)),
            ][expires],
            ignore_case,
            ..Default::default()
        },
    }
}

fn deny(host: usize, path: usize, methods: usize) -> DenyRule {
    DenyRule {
        host: HOST_PATTERNS[host].into(),
        paths: paths(path),
        methods: [
            vec![],
            vec!["PUT".into()],
            vec!["GET".into(), "HEAD".into()],
        ][methods]
            .clone(),
        reason: "denied by a [[deny]] rule".into(),
    }
}

fn injection(host: usize) -> Injection {
    Injection {
        binding: "b".into(),
        host: HOST_PATTERNS[host].into(),
        paths: vec![],
        port: None,
        methods: vec![],
        place: Placement::Query { param: "k".into() },
        ignore_case: false,
    }
}

/// Open egress: none, closed, or open with or without the user's mutes.
fn open(kind: usize, now: DateTime<Utc>) -> Option<Open> {
    let mutes = vec![
        Mute {
            host: "b.test".into(),
            ..Default::default()
        },
        Mute {
            host: "*".into(),
            paths: vec!["/z".into()],
            ..Default::default()
        },
    ];
    match kind {
        0 => None,
        1 => Some(Open {
            until: Some(now - TimeDelta::hours(1)),
            except: vec![],
        }),
        2 => Some(Open {
            until: None,
            except: vec![],
        }),
        _ => Some(Open {
            until: Some(now + TimeDelta::hours(1)),
            except: mutes,
        }),
    }
}

/// Whether an explicit deny names `r`: its host, a method it lists (or any), a path it
/// lists in any case (or any).
fn model_denied(p: &Policy, r: &RequestInfo<'_>) -> bool {
    p.denies.iter().any(|d| {
        host_matches(&d.host, r.host)
            && (d.methods.is_empty() || d.methods.iter().any(|m| m.eq_ignore_ascii_case(r.method)))
            && (d.paths.is_empty() || d.paths.iter().any(|g| glob_match_any_case(g, r.path)))
    })
}

/// Whether `rule` lets `r` through on its own.
fn model_allows(rule: &Rule, r: &RequestInfo<'_>, now: DateTime<Utc>) -> bool {
    let port = match rule.port {
        Some(p) => p == r.port,
        None => r.port == 80 || r.port == 443,
    };
    let path = rule.paths.is_empty()
        || rule.paths.iter().any(|g| {
            if rule.ignore_case {
                glob_match_any_case(g, r.path)
            } else {
                glob_match(g, r.path)
            }
        });
    let method = match &rule.access {
        Access::Level(AccessLevel::Read) => ["GET", "HEAD", "OPTIONS"].contains(&r.method),
        Access::Level(AccessLevel::Write) => true,
        Access::Methods(ms) => ms.iter().any(|m| m.eq_ignore_ascii_case(r.method)),
    };
    let body = match (rule.max_body, r.content_length) {
        (Some(max), Some(len)) => len <= max,
        _ => true,
    };
    host_matches(&rule.host, r.host)
        && port
        && rule.expires.is_none_or(|e| e > now)
        && path
        && method
        && (!r.websocket || rule.ws)
        && body
}

/// Whether open egress lets `r` out: open now, on a host no credential goes to, not muted.
fn model_opens(p: &Policy, r: &RequestInfo<'_>, now: DateTime<Utc>) -> bool {
    p.open.as_ref().is_some_and(|o| {
        o.until.is_none_or(|u| u > now)
            && !p.injections.iter().any(|i| host_matches(&i.host, r.host))
            && !o.except.iter().any(|m| {
                host_matches(&m.host, r.host)
                    && (m.paths.is_empty()
                        || m.paths.iter().any(|g| glob_match_any_case(g, r.path)))
            })
    })
}

proptest! {
    #![proptest_config(config(1024))]

    #[test]
    fn a_decision_is_what_the_rules_denies_and_open_egress_say(
        rules in prop::collection::vec(rule_parts(), 0..5),
        denies in prop::collection::vec((0..HOST_PATTERNS.len(), 0..PATH_PATTERNS.len(), 0..3usize), 0..3),
        credentialed in prop::collection::vec(0..HOST_PATTERNS.len(), 0..2),
        open_kind in 0..4usize,
        requests in prop::collection::vec(
            (0..HOSTS.len(), 0..PORTS.len(), 0..METHODS.len(), 0..PATHS.len(), any::<bool>(), 0..3usize),
            16,
        ),
    ) {
        let now = Utc::now();
        let policy = Policy {
            rules: rules.into_iter().enumerate().map(|(i, r)| rule(i, r, now)).collect(),
            denies: denies.into_iter().map(|(h, p, m)| deny(h, p, m)).collect(),
            injections: credentialed.into_iter().map(injection).collect(),
            open: open(open_kind, now),
            ..Default::default()
        };
        for (host, port, method, path, websocket, body) in requests {
            let r = RequestInfo {
                host: HOSTS[host],
                port: PORTS[port],
                method: METHODS[method],
                path: PATHS[path],
                websocket,
                content_length: [None, Some(5), Some(50)][body],
            };
            let allowing: Vec<&CompiledRule> = policy
                .rules
                .iter()
                .filter(|c| model_allows(&c.rule, &r, now))
                .collect();
            let denied = model_denied(&policy, &r);
            let opens = allowing.is_empty() && model_opens(&policy, &r, now);
            let case = format!("{r:?}");
            match policy.decide(&r, now) {
                Decision::Deny(reason) => {
                    prop_assert!(denied || (allowing.is_empty() && !opens), "{case}: {reason:?}");
                    prop_assert_eq!(denied, matches!(reason, DenyReason::Explicit { .. }), "{}", case);
                }
                Decision::Allow { rule, max_body, allow_private, .. } => {
                    prop_assert!(!denied, "{case}: allowed past a deny by {rule}");
                    if rule == OPEN_RULE {
                        prop_assert!(opens, "{case}: open egress");
                        prop_assert!(!allow_private && max_body.is_none(), "{}", case);
                    } else {
                        let by = allowing.iter().find(|c| c.id == rule);
                        prop_assert!(by.is_some(), "{case}: {rule} doesn't allow it");
                        let by = by.unwrap();
                        prop_assert_eq!(allow_private, by.rule.allow_private, "{}", case);
                        prop_assert_eq!(max_body, by.rule.max_body, "{}", case);
                        let private = allowing.iter().any(|c| c.rule.allow_private);
                        prop_assert_eq!(allow_private, private, "{}", case);
                    }
                }
            }
        }
    }
}

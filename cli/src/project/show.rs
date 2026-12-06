//! A umpio.toml as the review shows it: its lines, a summary, a diff.

use shared::policy::{Access, AccessLevel, Deny, Mode, Policy, Rule};

use super::model::ProjectConfig;
use crate::baseline::Baseline;
use crate::text::display;

/// Every setting of a rule, so no change to it can pass the review unseen.
pub fn rule_line(r: &Rule) -> String {
    let mut parts = vec![match &r.access {
        Access::Level(AccessLevel::Read) => "read".to_string(),
        Access::Level(AccessLevel::Write) => "WRITE".to_string(),
        Access::Methods(m) => display(&m.join(",").to_uppercase()),
    }];
    if !r.paths.is_empty() {
        parts.push(display(&r.paths.join(" ")));
        if r.ignore_case {
            parts.push("paths in any case".into());
        }
    }
    if let Some(port) = r.port {
        parts.push(format!("port {port}"));
    }
    if r.mode == Mode::Tunnel {
        parts.push("TUNNEL: not inspected".into());
    }
    if r.ws {
        parts.push("websockets".into());
    }
    if let Some(m) = r.max_body {
        parts.push(format!("bodies up to {m} bytes"));
    }
    if let Some(i) = &r.idle {
        parts.push(format!("silent up to {}", display(i)));
    }
    if let Some(e) = r.expires {
        parts.push(format!("until {}", crate::egress::at_text(e)));
    }
    if r.allow_private {
        parts.push("PRIVATE addresses".into());
    }
    if let Some(ca) = &r.ca {
        parts.push(format!("TRUSTS the CA in {}", display(ca)));
    }
    if let Some(n) = &r.note {
        parts.push(format!("note: {}", display(n)));
    }
    format!("{} ({})", display(&r.host), parts.join(", "))
}

/// Every setting of a deny: what it refuses, and its note.
pub fn deny_line(d: &Deny) -> String {
    let mut parts = vec![if d.methods.is_empty() {
        "every method".to_string()
    } else {
        display(&d.methods.join(",").to_uppercase())
    }];
    if !d.paths.is_empty() {
        parts.push(display(&d.paths.join(" ")));
    }
    if let Some(n) = &d.note {
        parts.push(format!("note: {}", display(n)));
    }
    format!("{} ({})", display(&d.host), parts.join(", "))
}

/// Everything accepting `p` sets, as `(label, item)` pairs, egress first.
fn items(p: &ProjectConfig) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut add = |label: &'static str, items: Vec<String>| {
        out.extend(items.into_iter().map(|i| (label, i)));
    };
    add("presets", p.presets.iter().map(|s| display(s)).collect());
    add("allow", p.allow.iter().map(rule_line).collect());
    add("deny", p.deny.iter().map(deny_line).collect());
    add(
        "install",
        p.install
            .hosts
            .iter()
            .map(|h| format!("{} (read)", display(h)))
            .collect(),
    );
    add(
        "agents",
        p.agents
            .0
            .iter()
            .map(|(n, o)| {
                let quoted = |args: &[String]| {
                    args.iter()
                        .map(|x| format!("`{}`", display(x)))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let mut opts: Vec<String> = o
                    .values()
                    .iter()
                    .map(|(k, v)| format!("{k} {}", display(v)))
                    .collect();
                if !o.args.is_empty() {
                    opts.push(format!("started with {}", quoted(&o.args)));
                }
                if !o.headless_args.is_empty() {
                    opts.push(format!("headless with {}", quoted(&o.headless_args)));
                }
                if opts.is_empty() {
                    display(n)
                } else {
                    format!("{} ({})", display(n), opts.join(", "))
                }
            })
            .collect(),
    );
    add(
        "packages",
        p.install.packages.iter().map(|s| display(s)).collect(),
    );
    add(
        "tools",
        p.install
            .tools
            .iter()
            .map(|(name, v)| {
                format!(
                    "{} {}",
                    display(name),
                    display(&crate::deps::version_text(v))
                )
            })
            .collect(),
    );
    add(
        "run",
        p.install
            .run
            .iter()
            .map(|s| format!("`{}` (a command the env runs on `up`)", display(s)))
            .collect(),
    );
    add(
        "ports",
        p.ports
            .iter()
            .map(|p| format!("{p} (published on 127.0.0.1 on this machine)"))
            .collect(),
    );
    add(
        "image",
        p.image
            .iter()
            .map(|s| format!("{} (pulled outside the gate; the env runs it)", display(s)))
            .collect(),
    );
    add(
        "sudo",
        p.sudo
            .iter()
            .map(|_| "off (no root for the dev user in the env)".to_string())
            .collect(),
    );
    add(
        "repos",
        p.repos
            .iter()
            .map(|(n, r)| {
                format!(
                    "{} cloned from {}{}",
                    display(n),
                    display(&r.url),
                    r.branch
                        .as_deref()
                        .map(|b| format!(" ({})", display(b)))
                        .unwrap_or_default()
                )
            })
            .collect(),
    );
    add("needs", crate::needs::review(&p.needs));
    out
}

/// What accepting `p` grants: one entry per kind, egress first, its items one per line.
pub fn summary(p: &ProjectConfig) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (label, item) in items(p) {
        match out.last_mut() {
            Some((l, v)) if l == label => {
                v.push('\n');
                v.push_str(&item);
            }
            _ => out.push((label.to_string(), item)),
        }
    }
    out
}

/// Settings added (`+`) and removed (`-`) between two versions; a changed setting shows as
/// both. Complete: two configs with the same lines here are equal.
pub fn diff(old: &ProjectConfig, new: &ProjectConfig) -> Vec<String> {
    let (a, b) = (items(old), items(new));
    let mut out: Vec<String> = b
        .iter()
        .filter(|x| !a.contains(x))
        .map(|(l, v)| format!("+ {l:<8} {v}"))
        .collect();
    out.extend(
        a.iter()
            .filter(|x| !b.contains(x))
            .map(|(l, v)| format!("- {l:<8} {v}")),
    );
    out
}

/// The credentials of yours that the rules `new` adds over `old` would carry (`policy` is the
/// env's), one line each below the diff.
pub(super) fn credentials_reached(
    policy: &Policy,
    old: &ProjectConfig,
    new: &ProjectConfig,
) -> Vec<String> {
    let mut out = Vec::new();
    for r in new.allow.iter().filter(|r| !old.allow.contains(r)) {
        for why in policy.credentials_reached(r) {
            out.push(format!("! {:<8} {}: {why}", "allow", display(&r.host)));
        }
    }
    out
}

/// [`summary`], then the hosts of `p`'s rules the organization baseline leaves out (`compile`
/// does) as an entry of their own.
pub fn summary_under(p: &ProjectConfig, baseline: &Baseline) -> Vec<(String, String)> {
    let mut out = summary(p);
    out.extend(left_out(baseline, p));
    out
}

pub(super) fn left_out(baseline: &Baseline, p: &ProjectConfig) -> Option<(String, String)> {
    let hosts: Vec<String> = p
        .allow
        .iter()
        .filter(|r| baseline.refuses(r).is_some())
        .map(|r| {
            format!(
                "{} (the organization baseline refuses it)",
                display(&r.host)
            )
        })
        .collect();
    (!hosts.is_empty()).then(|| ("left out".into(), hosts.join("\n")))
}

/// The rules `new` adds over `old` that the organization baseline leaves out, one line each
/// below the diff.
pub(super) fn left_out_added(
    baseline: &Baseline,
    old: &ProjectConfig,
    new: &ProjectConfig,
) -> Vec<String> {
    new.allow
        .iter()
        .filter(|r| !old.allow.contains(r) && baseline.refuses(r).is_some())
        .map(|r| {
            format!(
                "! {:<8} {}: left out, the organization baseline refuses it",
                "allow",
                display(&r.host)
            )
        })
        .collect()
}

/// `label  value` lines, a multi-line value's later lines aligned under its first.
pub fn print_entries(entries: &[(String, String)], indent: &str) {
    for (label, value) in entries {
        let mut lines = value.lines();
        let label = crate::style::out().dim(&format!("{label:<8}"));
        println!("{indent}{label} {}", lines.next().unwrap_or_default());
        for l in lines {
            println!("{indent}{:<8} {l}", "");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::*;

    use shared::policy::Rule;

    use crate::baseline::Baseline;
    use crate::config::EnvConfig;

    #[test]
    fn a_rules_line_shows_how_its_paths_match_and_a_ca_it_trusts() {
        let r = Rule {
            host: "git.corp.example".into(),
            paths: vec!["/a/b/**".into()],
            ignore_case: true,
            ca: Some("/certs/corp.pem".into()),
            ..Default::default()
        };
        let line = rule_line(&r);
        assert!(line.contains("paths in any case"), "{line}");
        assert!(line.contains("TRUSTS the CA in /certs/corp.pem"), "{line}");
        let plain = rule_line(&Rule {
            host: "docs.rs".into(),
            ..Default::default()
        });
        assert!(
            !plain.contains("any case") && !plain.contains("TRUSTS"),
            "{plain}"
        );
    }

    #[test]
    fn a_projects_rule_over_your_credentials_host_says_so() {
        let cfg: EnvConfig = toml::from_str(
            "[credentials.azure]\nsubscriptions = [\"0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0\"]\n\
             graph = true\n",
        )
        .unwrap();
        let policy = crate::compile::compile("t", &cfg, None, &[])
            .unwrap()
            .policy;
        let old = parse("[[allow]]\nhost = \"docs.rs\"").unwrap();
        let new = parse("[[allow]]\nhost = \"docs.rs\"\n[[allow]]\nhost = \"graph.microsoft.com\"")
            .unwrap();
        assert_eq!(
            credentials_reached(&policy, &old, &new),
            [
                "! allow    graph.microsoft.com: requests it allows to graph.microsoft.com carry \
              your `azure-graph` credential"
            ]
        );
        assert!(credentials_reached(&policy, &new, &new).is_empty());
    }

    #[test]
    fn a_projects_tunnel_the_baseline_refuses_is_shown_left_out() {
        let held = crate::baseline::parse("tunnels = false\n").unwrap();
        let old = parse("[[allow]]\nhost = \"docs.rs\"").unwrap();
        let new = parse(
            "[[allow]]\nhost = \"docs.rs\"\n[[allow]]\nhost = \"db.example.com\"\nport = 5432\n\
             mode = \"tunnel\"",
        )
        .unwrap();
        assert_eq!(
            left_out(&held, &new),
            Some((
                "left out".into(),
                "db.example.com (the organization baseline refuses it)".into()
            ))
        );
        assert_eq!(
            left_out_added(&held, &old, &new),
            ["! allow    db.example.com: left out, the organization baseline refuses it"]
        );
        assert!(left_out_added(&held, &new, &new).is_empty());
        assert_eq!(left_out(&Baseline::default(), &new), None);
    }

    #[test]
    fn diff_shows_every_rule_setting() {
        let a = parse("[[allow]]\nhost = \"api.example\"").unwrap();
        for extra in [
            "port = 8443",
            "ws = true",
            "max_body = 99",
            "expires = 2030-01-01T00:00:00Z",
            "mode = \"tunnel\"",
            "paths = [\"/v1/**\"]",
            "note = \"x\"",
        ] {
            let b = parse(&format!("[[allow]]\nhost = \"api.example\"\n{extra}")).unwrap();
            assert_ne!(a, b);
            assert_eq!(diff(&a, &b).len(), 2, "{extra} must show in the diff");
        }
        let a = parse("[[deny]]\nhost = \"api.example\"").unwrap();
        for extra in [
            "paths = [\"/v1/**\"]",
            "methods = [\"GET\"]",
            "note = \"x\"",
        ] {
            let b = parse(&format!("[[deny]]\nhost = \"api.example\"\n{extra}")).unwrap();
            assert_ne!(a, b);
            assert_eq!(diff(&a, &b).len(), 2, "{extra} must show in the diff");
        }
        let image = parse("image = \"x\"").unwrap();
        assert_eq!(
            diff(&ProjectConfig::default(), &image),
            ["+ image    x (pulled outside the gate; the env runs it)"]
        );
    }

    #[test]
    fn the_review_says_what_reaches_past_the_gate() {
        let p = parse(
            "image = \"ghcr.io/acme/dev:1\"\nports = [5173]\n[install]\nrun = [\"make setup\"]\n\
             [install.tools]\nnode = { version = \"22\", postinstall = \"make\" }\n\
             [repos.api]\nurl = \"acme/api\"\n",
        )
        .unwrap();
        let s = summary(&p);
        let line = |l: &str| s.iter().find(|(k, _)| k == l).unwrap().1.clone();
        assert!(line("image").contains("pulled outside the gate"));
        assert!(line("ports").contains("published on 127.0.0.1"));
        assert!(line("run").contains("`make setup` (a command the env runs"));
        assert!(
            line("tools").contains("postinstall = \"make\""),
            "{}",
            line("tools")
        );
        assert_eq!(line("repos"), "api cloned from acme/api");
    }

    #[test]
    fn diff_lists_what_changes() {
        let a = parse("presets = [\"npm\"]").unwrap();
        let b = parse("presets = [\"npm\"]\n[[allow]]\nhost = \"up.example\"\naccess = \"write\"")
            .unwrap();
        assert_eq!(diff(&a, &b), ["+ allow    up.example (WRITE)"]);
        assert_eq!(diff(&b, &a), ["- allow    up.example (WRITE)"]);
    }
}

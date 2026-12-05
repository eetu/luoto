//! `egress`, and `egress open|close|keep` around the core in `crate::egress`.

use std::process::ExitCode;

use anyhow::{Context, Result};

use crate::config::EnvFile;
use crate::env::{self, Ctx};
use crate::{egress, events};

/// Which hosts `luoto egress` lists.
#[derive(Clone, Copy, PartialEq)]
pub enum Only {
    All,
    /// Those with denials, or only lookups.
    Denied,
    /// Those open egress let requests out to.
    Opened,
}

/// A host's line under it in `luoto egress`: what happened, and after ` → ` the command its
/// [`events::Fix`] calls for.
fn egress_hint(name: &str, s: &events::HostSummary) -> String {
    use events::{Fix, How};
    const PRIVATE: &str = " (--private exposes a service on your machine or network)";
    let message = s.last_message.clone().unwrap_or_default();
    match &s.fix {
        Fix::LookedUp => "looked up, never connected".into(),
        Fix::Muted => format!("muted: {message}"),
        Fix::Pinned => format!(
            "client rejected our CA → luoto allow -e {name} {} --tunnel",
            s.host
        ),
        Fix::AllowedNow { rule } => format!("blocked before rule {rule}, which allows it now"),
        Fix::NotPrivate { rule, target } => format!(
            "rule {rule} doesn't allow its private address{PRIVATE} → luoto allow -e {name} \
             {target} --private"
        ),
        Fix::Refused => message,
        Fix::Feed { service } => {
            let a = if service.starts_with('A') { "an" } else { "a" };
            format!("{message} → {a} {service} feed: luoto feed add -e {name} <feed URL>")
        }
        Fix::Path { glob, write } => format!(
            "{message} → luoto allow -e {name} {} --path '{}'{}",
            s.host,
            glob.as_deref().unwrap_or("<path glob>"),
            if *write { " --write" } else { "" },
        ),
        Fix::Allow {
            target,
            how,
            private,
        } => {
            let how = match how {
                Some(How::Tunnel) => " --tunnel",
                Some(How::Ws) => " --ws",
                Some(How::Write) => " --write",
                None => "",
            };
            let (note, flag) = if *private {
                (PRIVATE, " --private")
            } else {
                ("", "")
            };
            format!("{message}{note} → luoto allow -e {name} {target}{how}{flag}")
        }
        Fix::Keep => format!("open egress → luoto egress keep -e {name}"),
        Fix::Rule { rule } => format!("rule {rule}"),
        Fix::Nothing => String::new(),
    }
}

/// `all`: also the denials the env's mutes hide.
pub fn egress(
    name: &str,
    only: Only,
    all: bool,
    since: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let mutes = env::mutes(&ctx, name)?;
    let mut evs = events::gate_events(&ctx.rt, name, since)?;
    let hidden = if all { 0 } else { mutes.hide(&mut evs) };
    let mut summary = events::summarize(&evs, &mutes);
    // A config that doesn't compile leaves each denial as it was.
    let plan = env::plan(&ctx, name).ok();
    events::judge(&mut summary, plan.as_ref().map(|p| &p.compiled.policy));
    match only {
        Only::All => {}
        Only::Denied => summary.retain(|s| s.denied > 0 || s.dns_only),
        Only::Opened => summary.retain(|s| s.opened > 0),
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(ExitCode::SUCCESS);
    }
    if only == Only::Opened {
        if summary.is_empty() {
            println!(
                "open egress let nothing out{}",
                since
                    .map(|s| format!(" in the last {s}"))
                    .unwrap_or_default()
            );
            return Ok(ExitCode::SUCCESS);
        }
        heading!("{:<40} {:>6}  {:<14} VIA", "HOST", "OPEN", "METHODS");
        for s in &summary {
            let methods: Vec<&str> = s.methods.iter().map(String::as_str).collect();
            let via: Vec<&str> = s.intakes.iter().map(String::as_str).collect();
            println!(
                "{:<40} {:>6}  {:<14} {}",
                crate::text::display(&s.host),
                s.opened,
                crate::text::display(&methods.join(",")),
                via.join(",")
            );
        }
        out!("`luoto egress keep -e {name}` keeps them");
        return Ok(ExitCode::SUCCESS);
    }
    let footer = || {
        if hidden > 0 {
            out!(
                "{hidden} muted denial{} left out (`luoto egress --all` shows them)",
                if hidden == 1 { "" } else { "s" }
            );
        }
    };
    if summary.is_empty() {
        println!(
            "no egress recorded{}",
            since
                .map(|s| format!(" in the last {s}"))
                .unwrap_or_default()
        );
        footer();
        return Ok(ExitCode::SUCCESS);
    }
    let mut rows = Vec::new();
    for s in summary {
        let methods: Vec<&str> = s.methods.iter().map(String::as_str).collect();
        let via: Vec<&str> = s.intakes.iter().map(String::as_str).collect();
        let hint = egress_hint(name, &s);
        rows.push((
            crate::text::display(&s.host),
            s.allowed,
            s.denied,
            crate::text::display(&methods.join(",")),
            via.join(","),
            crate::text::display(&hint),
        ));
    }
    // Columns as wide as what they hold, and each hint on a line of its own under its host:
    // a fix command fits 80 columns there.
    let host_w = rows
        .iter()
        .map(|r| r.0.chars().count())
        .fold("HOST".len(), usize::max);
    let methods_w = rows
        .iter()
        .map(|r| r.3.chars().count())
        .fold("METHODS".len(), usize::max);
    let style = crate::style::out();
    let width = crate::text::columns();
    heading!(
        "{:<host_w$} {:>6} {:>6}  {:<methods_w$}  VIA",
        "HOST",
        "ALLOW",
        "DENY",
        "METHODS"
    );
    for (host, allowed, denied, methods, via, hint) in &rows {
        // What was denied stands out: its count, and the command under it.
        let count = format!("{denied:>6}");
        let count = if *denied > 0 {
            style.head(&count)
        } else {
            count
        };
        println!("{host:<host_w$} {allowed:>6} {count}  {methods:<methods_w$}  {via}");
        for line in hint_lines(hint, width) {
            println!("{}", style.aside(&line));
        }
    }
    footer();
    Ok(ExitCode::SUCCESS)
}

/// A host's hint under it in `luoto egress`, within `width`: on one line where it fits, else
/// what happened wrapped, and the command that allows it (after ` → `) on a line of its own.
fn hint_lines(hint: &str, width: usize) -> Vec<String> {
    use unicode_width::UnicodeWidthStr;
    if hint.is_empty() {
        return Vec::new();
    }
    let one = format!("  {hint}");
    if one.width() <= width {
        return vec![one];
    }
    let (why, command) = match hint.rsplit_once(" → ") {
        Some((why, command)) => (why, Some(command)),
        None => (hint, None),
    };
    let mut out: Vec<String> = crate::text::wrap(why, "  ", width)
        .lines()
        .map(String::from)
        .collect();
    out.extend(command.map(|c| format!("  → {c}")));
    out
}

/// `luoto egress open`: for `window` (default an hour), then the summary.
pub fn egress_open(name: &str, window: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let window = window.unwrap_or(egress::WINDOW);
    let until = egress::until(egress::parse_window(window).context("--for")?);
    let running = egress::open(&ctx, name, until)?;
    let mut rows = vec![
        (
            "reaches",
            "any HTTP(S) host but muted ones and those with your credentials".to_string(),
        ),
        ("close it", format!("luoto egress close -e {name}")),
        ("keep hosts", format!("luoto egress keep -e {name}")),
    ];
    if !running {
        rows.push(("applies", format!("at `luoto up -e {name}`")));
    }
    let title = format!(
        "egress of `{name}` is open {}",
        egress::until_text(Some(until))
    );
    block!("{}", crate::prompt::summary(&title, &rows));
    Ok(ExitCode::SUCCESS)
}

/// `luoto egress close`.
pub fn egress_close(name: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if !egress::close(&ctx, name)? {
        out!("egress of `{name}` was not open");
        return Ok(ExitCode::SUCCESS);
    }
    let rows = [
        ("keep hosts", format!("luoto egress keep -e {name}")),
        ("open again", format!("luoto egress open -e {name}")),
    ];
    let title = format!("egress of `{name}` is closed: only its rules allow");
    block!("{}", crate::prompt::summary(&title, &rows));
    Ok(ExitCode::SUCCESS)
}

/// `luoto egress keep`: what open egress reached, offered as presets and rules; the presets
/// and read rules are checked, a write is kept only when picked. `yes` keeps what is checked.
pub fn egress_keep(name: &str, since: Option<&str>, yes: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let opened = events::opened(&events::gate_events(&ctx.rt, name, since)?);
    if opened.is_empty() {
        out!(
            "open egress let nothing out of `{name}`{}",
            since
                .map(|s| format!(" in the last {s}"))
                .unwrap_or_default()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let plan = env::plan(&ctx, name)?;
    let p = egress::propose(&plan.compiled.policy, &plan.cfg.presets, &opened);
    if p.is_empty() {
        out!("the rules of `{name}` already allow what open egress let out");
        return Ok(ExitCode::SUCCESS);
    }
    let methods = |host: &str| {
        opened
            .iter()
            .find(|o| o.host == host)
            .map(|o| o.methods().join(", "))
            .unwrap_or_default()
    };
    let mut rows: Vec<(String, String, bool)> = p
        .presets
        .iter()
        .map(|(preset, hosts)| {
            let hosts: Vec<String> = hosts.iter().map(|h| crate::text::display(h)).collect();
            (format!("preset {preset}"), hosts.join(", "), true)
        })
        .collect();
    for r in &p.rules {
        let write = r.access.allows("POST");
        let what = if write {
            format!(
                "write ({}): code in the env can upload to it",
                crate::text::display(&methods(&r.host))
            )
        } else {
            format!("read ({})", crate::text::display(&methods(&r.host)))
        };
        // The sandbox chose these hosts: each is yours to pick, never pre-checked.
        rows.push((egress::rule_target(r), what, false));
    }
    let picked: Vec<usize> = if yes {
        (0..rows.len()).filter(|i| rows[*i].2).collect()
    } else if !crate::prompt::interactive() {
        out!("open egress let out of `{name}`:");
        let wide = rows.iter().map(|r| r.0.chars().count()).max().unwrap_or(0);
        for (label, what, _) in &rows {
            println!("  {label:<wide$}  {what}");
        }
        out!("`luoto egress keep -e {name} --yes` keeps the presets");
        if !p.rules.is_empty() {
            println!("a host only as you allow it:");
            for r in &p.rules {
                let port = r.port.map(|p| format!(" --port {p}")).unwrap_or_default();
                let write = if r.access.allows("POST") {
                    " --write"
                } else {
                    ""
                };
                println!(
                    "  luoto allow -e {name} {}{write}{port}",
                    crate::text::display(&r.host)
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    } else {
        match crate::wizard::pick_kept(&rows)? {
            Some(picked) => picked,
            None => {
                return Err(crate::prompt::declined(
                    "kept",
                    &format!("luoto egress keep -e {name} --yes"),
                ));
            }
        }
    };
    let presets: Vec<String> = p
        .presets
        .iter()
        .enumerate()
        .filter(|(i, _)| picked.contains(i))
        .map(|(_, (preset, _))| preset.clone())
        .collect();
    let rules: Vec<luoto_shared::policy::Rule> = p
        .rules
        .iter()
        .enumerate()
        .filter(|(i, _)| picked.contains(&(i + p.presets.len())))
        .map(|(_, r)| r.clone())
        .collect();
    if presets.is_empty() && rules.is_empty() {
        println!("nothing kept");
        return Ok(ExitCode::SUCCESS);
    }
    egress::keep(&ctx, name, &presets, &rules)?;
    let mut summary: Vec<(&str, String)> = Vec::new();
    if !presets.is_empty() {
        summary.push(("presets", presets.join(", ")));
    }
    if !rules.is_empty() {
        let kept: Vec<String> = rules
            .iter()
            .map(|r| {
                let access = if r.access.allows("POST") {
                    "write"
                } else {
                    "read"
                };
                format!("{} {access}", egress::rule_target(r))
            })
            .collect();
        summary.push(("rules", kept.join(", ")));
        summary.push(("remove one", format!("luoto revoke -e {name} <host>")));
    }
    if let Ok(Some(until)) = EnvFile::load(&ctx.paths, name)?
        .cfg
        .egress
        .open_at(chrono::Utc::now())
    {
        summary.push((
            "egress",
            format!(
                "still open {}: luoto egress close -e {name}",
                egress::until_text(until)
            ),
        ));
    }
    block!(
        "{}",
        crate::prompt::summary(&format!("kept in `{name}`"), &summary)
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::commands::tests::fits;
    use crate::events;

    #[test]
    fn an_egress_hint_allows_what_the_denial_needed() {
        let denied = |host: &str, reason: &str, port: u16| {
            let mut s = [events::HostSummary {
                host: host.into(),
                denied: 1,
                last_reason: Some(reason.into()),
                last_message: Some("denied".into()),
                last_denied_at: Some(("GET".into(), port)),
                ..Default::default()
            }];
            events::judge(&mut s, None);
            egress_hint("web", &s[0])
        };
        for (host, reason, port, fix) in [
            (
                "db.example.com",
                "not_http",
                5432,
                "db.example.com:5432 --tunnel",
            ),
            ("db.example.com", "no_rule", 443, "db.example.com"),
            ("db.example.com", "no_rule", 8443, "db.example.com:8443"),
            (
                "db.example.com",
                "websocket_not_allowed",
                5173,
                "db.example.com:5173 --ws",
            ),
            (
                "2606:4700::1111",
                "not_http",
                22,
                "[2606:4700::1111]:22 --tunnel",
            ),
            ("2606:4700::1111", "no_rule", 443, "2606:4700::1111"),
            ("kb.example", "private_address", 443, "kb.example --private"),
        ] {
            let hint = denied(host, reason, port);
            assert!(
                hint.ends_with(&format!("→ luoto allow -e web {fix}")),
                "{hint}"
            );
        }
    }

    #[test]
    fn an_egress_hint_after_an_approval_says_the_rule_allows_it_now() {
        let denied = |host: &str, reason: &str| events::HostSummary {
            host: host.into(),
            denied: 1,
            last_reason: Some(reason.into()),
            last_message: Some(format!("no rule allows {host}")),
            last_denied_at: Some(("GET".into(), 443)),
            ..Default::default()
        };
        let mut hosts = [
            denied("docs.example", "no_rule"),
            denied("kb.example", "private_address"),
            denied("other.example", "no_rule"),
        ];
        let cfg: crate::config::EnvConfig = toml::from_str(
            "[[allow]]\nid = \"r1\"\nhost = \"docs.example\"\n\
             [[allow]]\nid = \"r2\"\nhost = \"kb.example\"\n",
        )
        .unwrap();
        let c = crate::compile::compile("web", &cfg, None, &[]).unwrap();
        events::judge(&mut hosts, Some(&c.policy));
        let hints: Vec<String> = hosts.iter().map(|s| egress_hint("web", s)).collect();
        assert_eq!(hints[0], "blocked before rule r1, which allows it now");
        assert!(
            hints[1].starts_with("rule r2 doesn't allow its private address")
                && hints[1].ends_with("→ luoto allow -e web kb.example --private"),
            "{}",
            hints[1]
        );
        assert_eq!(
            hints[2],
            "no rule allows other.example → luoto allow -e web other.example"
        );
    }

    #[test]
    fn a_long_hint_gives_its_command_a_line() {
        assert_eq!(
            hint_lines(
                "no rule allows a.example → luoto allow -e web a.example",
                79
            ),
            ["  no rule allows a.example → luoto allow -e web a.example"]
        );
        let long = hint_lines(
            "no rule allows db.internal (--private exposes a service on your machine or \
             network) → luoto allow -e web db.internal --private",
            79,
        );
        fits(&long);
        assert_eq!(
            long,
            [
                "  no rule allows db.internal (--private exposes a service on your machine or",
                "  network)",
                "  → luoto allow -e web db.internal --private",
            ]
        );
        assert!(hint_lines("", 79).is_empty());
    }
}

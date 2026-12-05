//! `allow`, `revoke`, `requests`, `approve` and `reject`.

use std::process::ExitCode;

use anyhow::{Result, bail};
use luoto_shared::api::{AccessRequest, Narrowing, RequestStatus};

use super::states;
use crate::config::{self};
use crate::egress;
use crate::env::{Ctx, Env};
use crate::prompt::confirm;
use crate::rules::{self, AllowOpts};

pub fn allow(name: &str, o: AllowOpts) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let mut rule = rules::build_rule(&o)?;
    // A normal-looking name on a private address (the user's network, a VPN) is reached only
    // by a rule that says so: asked here, where it is decided.
    let resolved = if rule.allow_private {
        rules::Resolved::default()
    } else {
        rules::resolve(&rule.host)
    };
    let private = resolved.private.join(", ");
    if !private.is_empty()
        && crate::prompt::confirm(&format!(
            "{} resolves to {private}, a private address (your network or a VPN). Let the rule \
             reach it?",
            rule.host
        ))
    {
        rule.allow_private = true;
    }
    let id = rule.id.clone().unwrap_or_default();
    let mut rows = vec![("access", rule.access.describe())];
    if !rule.paths.is_empty() {
        rows.push(("paths", rule.paths.join(",")));
    }
    if let Some(e) = rule.expires {
        rows.push(("expires", egress::at_text(e)));
    }
    if let Some(ca) = &rule.ca {
        rows.push(("trusts CA", crate::text::display(ca)));
    }
    rows.push(("rule", id.clone()));
    rows.push(("revoke it", format!("luoto revoke -e {name} {id}")));
    let title = format!("allowed {}", rule.host);
    // Each try reads the env anew: others may write while the user answers.
    rules::accepting_risks(o.force, |force| {
        rules::add_rule_checked(&mut Env::new(&ctx, name), rule.clone(), force)
    })?;
    block!("{}", crate::prompt::summary(&title, &rows));
    if !private.is_empty() && !rule.allow_private {
        out!(
            "{} resolves to {private}, which the rule doesn't reach: `luoto allow -e {name} {} \
             --private` makes one that does",
            rule.host,
            rules::allow_args(&rule)
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn revoke(name: &str, rule: &str) -> Result<ExitCode> {
    let n = rules::remove(&mut Env::new(&Ctx::load()?, name), rule)?;
    head!("removed {n} rule(s)");
    Ok(ExitCode::SUCCESS)
}

/// What the sandbox asked for and why, escaped: the sandbox wrote all of it.
fn fmt_request(r: &AccessRequest) -> String {
    let what = match &r.install {
        Some(i @ luoto_shared::api::Install::Preset { name }) => {
            // The hosts are luoto's own data; the name is the sandbox's.
            let opens = match crate::rules::preset_hosts(name) {
                Some(hosts) => hosts
                    .iter()
                    .map(|h| format!("\n     {h}"))
                    .collect::<String>(),
                None => "\n     nothing: luoto has no such preset".into(),
            };
            format!(
                "{}, kept in the env's config\n   opens:{opens}",
                crate::text::display(&i.describe())
            )
        }
        Some(i @ luoto_shared::api::Install::Var { .. }) => format!(
            "{}, a plain value from you, readable by any code in the env",
            crate::text::display(&i.describe())
        ),
        Some(i @ luoto_shared::api::Install::Push { .. }) => crate::text::display(&i.describe()),
        Some(i) => format!(
            "install {}, kept in the env's config",
            crate::text::display(&i.describe())
        ),
        None => {
            let at = r.target();
            if r.is_tunnel() {
                format!(
                    "a tunnel to {}, uninspected: any protocol and any data",
                    crate::text::display(&at)
                )
            } else {
                format!(
                    "{} {}{}{}",
                    crate::text::display(&at),
                    luoto_shared::policy::Access::Level(r.access).describe(),
                    if r.paths.is_empty() {
                        String::new()
                    } else {
                        format!(" paths {}", crate::text::display(&r.paths.join(",")))
                    },
                    if r.ws { ", websockets too" } else { "" }
                )
            }
        }
    };
    let private = if r.private {
        "\n   on your network or VPN: a private address, or one only a VPN reaches"
    } else {
        ""
    };
    format!(
        "{what}{private}\n   reason (written by the sandbox, untrusted): {:?}",
        r.reason
    )
}

/// The pending requests of `name`, or of every env, each with its env.
pub(super) fn pending(ctx: &Ctx, name: Option<&str>) -> Result<Vec<(String, AccessRequest)>> {
    let envs = match name {
        Some(n) => vec![n.to_string()],
        None => config::list_envs(&ctx.paths)?,
    };
    let states = states(ctx)?;
    let mut out = Vec::new();
    for e in envs {
        for r in rules::requests(ctx, &e, &states)? {
            if r.status == RequestStatus::Pending {
                out.push((e.clone(), r));
            }
        }
    }
    Ok(out)
}

fn print_request(e: &str, r: &AccessRequest) {
    let style = crate::style::out();
    println!(
        "{}  {}\n   {} {}   {} {}",
        style.head(&format!("{e} #{}", r.id)),
        fmt_request(r),
        style.dim("approve:"),
        style.head(&format!("luoto approve -e {e} {}", r.id)),
        style.dim("reject:"),
        style.head(&format!("luoto reject -e {e} {}", r.id))
    );
}

pub fn requests(name: Option<&str>, follow: bool, json: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let now = pending(&ctx, name)?;
    if json {
        #[derive(serde::Serialize)]
        struct Pending<'a> {
            env: &'a str,
            #[serde(flatten)]
            request: &'a AccessRequest,
        }
        let listed: Vec<Pending> = now
            .iter()
            .map(|(env, request)| Pending { env, request })
            .collect();
        println!("{}", serde_json::to_string_pretty(&listed)?);
        return Ok(ExitCode::SUCCESS);
    }
    for (e, r) in &now {
        print_request(e, r);
    }
    if !follow {
        if now.is_empty() {
            println!("no pending requests");
        }
        return Ok(ExitCode::SUCCESS);
    }
    println!("watching for requests (Ctrl-C stops)…");
    let mut seen: std::collections::HashSet<(String, u64)> =
        now.into_iter().map(|(e, r)| (e, r.id)).collect();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3));
        for (e, r) in pending(&ctx, name).unwrap_or_default() {
            if seen.insert((e.clone(), r.id)) {
                // The terminal's bell: a request waits for you.
                print!("\x07");
                print_request(&e, &r);
            }
        }
    }
}

/// How `luoto approve` grants: its flags.
pub struct Approval {
    /// The rule reaches the host on the user's network or VPN.
    pub private: bool,
    /// Nothing asked.
    pub yes: bool,
    /// Its risks accepted.
    pub force: bool,
}

/// A question `luoto approve` asks before it grants.
#[derive(Debug, PartialEq)]
enum Ask<'a> {
    /// The request asks for the host on the user's network or VPN, which the flags don't give.
    Private,
    /// The approval itself, accepting these risks.
    Approve(&'a [String]),
    /// The host resolves to these private addresses here.
    Resolved(&'a str),
}

/// What `luoto approve` grants once its questions are answered.
#[derive(Debug, PartialEq)]
struct Grant {
    /// On the user's network or VPN.
    private: bool,
    /// Its risks accepted.
    force: bool,
    /// The private addresses the host resolves to here, if it was looked up.
    at: String,
}

/// How `luoto approve` grants `req` of env `name` with `how`, from `ask`'s answers: `risks`
/// what approving with private access or without asks to confirm, `resolved` the private
/// addresses the host resolves to here. A no to the approval declines it.
fn decide(
    name: &str,
    req: &AccessRequest,
    how: Approval,
    risks: impl FnOnce(bool) -> Result<Vec<String>>,
    resolved: impl FnOnce() -> Vec<String>,
    mut ask: impl FnMut(Ask) -> bool,
) -> Result<Grant> {
    let Approval {
        mut private,
        yes,
        force,
    } = how;
    if req.private && !private {
        // `--yes` approves as asked.
        private = yes || ask(Ask::Private);
    }
    // What the yes accepts, shown before it is asked (`--yes` leaves them to `--force`).
    let shown = risks(private)?;
    if !yes && !ask(Ask::Approve(&shown)) {
        let private = if private { " --private" } else { "" };
        return Err(crate::prompt::declined(
            "approved",
            &format!("luoto approve -e {name} {}{private} --yes", req.id),
        ));
    }
    let asked = private;
    // Looked up only once approved, as the gate does: the name is the sandbox's, and a lookup
    // carries whatever it put in it. On a private address here, it is reached only if the
    // user says so.
    let at = if private || req.private || req.install.is_some() {
        String::new()
    } else {
        resolved().join(", ")
    };
    if !at.is_empty() && !yes {
        private = ask(Ask::Resolved(&at));
    }
    // A yes on the terminal accepted the risks it showed; private access since adds its own.
    let force = force || (!yes && private == asked);
    Ok(Grant { private, force, at })
}

/// `luoto approve`; `install_hosts` are allowed for the env's installs before an install
/// request installs.
pub fn approve(
    name: &str,
    id: u64,
    ttl: Option<&str>,
    narrow: &Narrowing,
    how: Approval,
    install_hosts: &[String],
) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let req = rules::request(&ctx, name, id)?;
    println!("request #{id}: {}", fmt_request(&req));
    if !install_hosts.is_empty()
        && let Some(why) = rules::install_hosts_refused(name, &req)
    {
        bail!(why);
    }
    // Its value is the answer: where it is kept, asked here, and Esc there declines.
    if req
        .install
        .as_ref()
        .and_then(luoto_shared::api::Install::variable)
        .is_some()
    {
        if !narrow.is_empty() || ttl.is_some() {
            bail!("request #{id} asks for a variable: there is no access to narrow or expire");
        }
        if !crate::vars::approve(&ctx, name, &req)? {
            bail!("not approved");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if req
        .install
        .as_ref()
        .is_some_and(luoto_shared::api::Install::is_push)
    {
        if !narrow.is_empty() || ttl.is_some() || how.private || !install_hosts.is_empty() {
            bail!(
                "request #{id} asks for a push: there is no access to narrow, widen or expire \
                 (`luoto approve -e {name} {id}` reviews it)"
            );
        }
        return approve_push(&ctx, name, &req, how.yes);
    }
    if !narrow.is_empty() {
        // Before asking: a narrowing that would widen the request is refused here.
        let rule = rules::grant(&req, narrow)?;
        println!("grants less: {}", rules::describe(&rule));
    }
    let host = narrow.host.as_deref().unwrap_or(&req.host);
    let Grant { private, force, at } = decide(
        name,
        &req,
        how,
        |private| rules::approval_risks(&Env::new(&ctx, name), &req, narrow, private),
        || rules::resolve(host).private,
        |asked| match asked {
            Ask::Private => confirm(&format!(
                "It asks to reach {} on your network or VPN. Let the rule reach it there?",
                crate::text::display(&req.host)
            )),
            Ask::Approve(risks) => {
                for r in risks {
                    crate::progress::warn(r);
                }
                confirm(if risks.is_empty() {
                    "Approve?"
                } else {
                    "Approve, accepting these risks?"
                })
            }
            Ask::Resolved(at) => confirm(&format!(
                "{} resolves to {at}, a private address (your network or a VPN). Let the rule \
                 reach it?",
                crate::text::display(host)
            )),
        },
    )?;
    let approved = if req.install.is_some() {
        rules::no_access_to_install(&req, narrow, private)?;
        // On a terminal each host the gate denies the install is asked about; without one the
        // request stays pending, for the command below.
        let mut ask = crate::deps::ask_terminal(name, crate::deps::Answer::Later);
        rules::approve_install(
            &mut Env::new(&ctx, name),
            &req,
            rules::Installing {
                allow: install_hosts.to_vec(),
                stop: false,
                on_denied: &mut ask,
            },
        )?
    } else {
        rules::accepting_risks(force, |force| {
            rules::approve(&mut Env::new(&ctx, name), &req, ttl, narrow, private, force)
        })?
    };
    match approved {
        rules::Approved::Installed { installed } => out_text!("{installed}"),
        rules::Approved::Denied {
            install_denied,
            failed,
        } => bail!(install_denied_text(name, id, &failed, &install_denied)),
        rules::Approved::Rule(rule) => {
            head!(
                "approved: {}{}{}",
                rules::describe(&rule),
                if rule.allow_private {
                    ", on your network or VPN"
                } else {
                    ""
                },
                rule.expires
                    .map(|e| format!(", until {}", egress::at_text(e)))
                    .unwrap_or_default()
            );
            if !at.is_empty() && !rule.allow_private {
                out!(
                    "{} resolves to {at}, which the rule doesn't reach: `luoto allow -e {name} {} \
                     --private` makes one that does",
                    crate::text::display(&rule.host),
                    rules::allow_args(&rule)
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Why install request `id` of env `name` stays pending: its install `failed` and the gate
/// denied it `hosts`, which the command it names allows for installs.
fn install_denied_text(name: &str, id: u64, failed: &str, hosts: &[String]) -> String {
    let flags: Vec<String> = hosts
        .iter()
        .map(|h| format!("--install-host {}", crate::text::sh_quote(h)))
        .collect();
    format!(
        "{}; the gate denied {}: `luoto approve -e {name} {id} {}` allows {} for installs and \
         retries",
        crate::text::display(failed),
        crate::text::display(&hosts.join(", ")),
        flags.join(" "),
        if hosts.len() == 1 { "it" } else { "them" }
    )
}

/// `luoto approve` of a push request: what it pushes, read on this machine, then the push.
/// The commits and the diff are shown whole, lines uncut: they are what is reviewed.
fn approve_push(
    ctx: &Ctx,
    name: &str,
    req: &luoto_shared::api::AccessRequest,
    yes: bool,
) -> Result<ExitCode> {
    let r = crate::push::prepare(ctx, name, req)?;
    let width = crate::text::columns();
    let rows = [
        ("remote", r.remote.clone()),
        ("compared with", r.against.clone()),
    ];
    let title = format!("push {} to {} of {}", &r.commit[..12], r.branch, r.repo);
    block!("{}", crate::prompt::rows(&title, &rows, width));
    heading!("commits it adds ({})", r.commits.len());
    for c in &r.commits {
        println!("  {c}");
    }
    heading!("files it changes ({})", r.files.len());
    for f in &r.files {
        println!("  {f}");
    }
    if r.ci_diff.trim().is_empty() {
        out!("nothing under .github/ changes");
    } else {
        heading!("what changes under .github/, which CI runs once it is pushed");
        println!("{}", r.ci_diff.trim_end());
    }
    if r.more {
        crate::progress::warn("more than is shown changes: read it in the env before pushing");
    }
    if !yes && !confirm("Push it from this machine, with your git?") {
        return Err(crate::prompt::declined(
            "pushed",
            &format!("luoto approve -e {name} {} --yes", req.id),
        ));
    }
    let said = crate::push::approve(ctx, name, req)?;
    head!("{said}");
    Ok(ExitCode::SUCCESS)
}

pub fn reject(name: &str, id: u64, note: Option<String>) -> Result<ExitCode> {
    rules::reject(&Ctx::load()?, name, id, note)?;
    head!("rejected request #{id}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    use anyhow::Result;
    use luoto_shared::api::{AccessRequest, RequestStatus};

    #[test]
    fn an_install_left_pending_names_the_approve_that_allows_its_hosts() {
        let one = install_denied_text("web", 3, "apt-get failed", &["dl.example".into()]);
        assert!(
            one.ends_with(
                "the gate denied dl.example: `luoto approve -e web 3 --install-host \
                 dl.example` allows it for installs and retries"
            ),
            "{one}"
        );
        let two = install_denied_text("web", 3, "x", &["a.example".into(), "b.example".into()]);
        assert!(
            two.contains(
                "`luoto approve -e web 3 --install-host a.example --install-host b.example` \
                 allows them"
            ),
            "{two}"
        );
    }

    fn request(private: bool) -> AccessRequest {
        serde_json::from_value(serde_json::json!({
            "id": 3,
            "host": "k8s.example.com",
            "access": "write",
            "private": private,
            "reason": "r",
            "status": "pending",
            "created": "2026-11-29T10:00:00Z",
        }))
        .unwrap()
    }

    /// [`decide`] for `req` with `how`, answering `answers` in turn and resolving the host to
    /// `at`: what it grants, the questions asked, and the private access its risks were
    /// asked for.
    fn decided(
        req: &AccessRequest,
        how: Approval,
        at: &[&str],
        answers: &[bool],
    ) -> (Result<Grant>, Vec<String>, Option<bool>) {
        let mut asked = Vec::new();
        let mut answers = answers.iter();
        let mut risks_for = None;
        let grant = decide(
            "web",
            req,
            how,
            |private| {
                risks_for = Some(private);
                Ok(vec!["a risk".into()])
            },
            || at.iter().map(|a| a.to_string()).collect(),
            |q| {
                asked.push(format!("{q:?}"));
                *answers.next().expect("a question nobody answers")
            },
        );
        (grant, asked, risks_for)
    }

    const ASKED: Approval = Approval {
        private: false,
        yes: false,
        force: false,
    };

    #[test]
    fn approving_with_yes_asks_nothing_and_leaves_risks_to_force() {
        for req in [request(false), request(true)] {
            let yes = Approval { yes: true, ..ASKED };
            let (grant, asked, _) = decided(&req, yes, &["10.0.0.5"], &[]);
            let grant = grant.unwrap();
            assert!(asked.is_empty(), "{asked:?}");
            assert!(!grant.force);
            // As asked: private only when the request asks for it.
            assert_eq!(grant.private, req.private);
        }
        let forced = Approval {
            yes: true,
            force: true,
            ..ASKED
        };
        assert!(decided(&request(false), forced, &[], &[]).0.unwrap().force);
    }

    #[test]
    fn a_yes_on_the_terminal_accepts_the_risks_it_showed() {
        let (grant, asked, risks_for) = decided(&request(true), ASKED, &[], &[true, true]);
        assert_eq!(asked, ["Private", "Approve([\"a risk\"])"]);
        assert_eq!(risks_for, Some(true), "the risks of what the answer grants");
        assert_eq!(
            grant.unwrap(),
            Grant {
                private: true,
                force: true,
                at: String::new()
            }
        );
    }

    #[test]
    fn a_no_declines_with_the_command_as_answered() {
        let (grant, _, _) = decided(&request(true), ASKED, &[], &[true, false]);
        let e = grant.unwrap_err().to_string();
        assert!(
            e.contains("`luoto approve -e web 3 --private --yes`"),
            "{e}"
        );
        let (grant, _, risks_for) = decided(&request(true), ASKED, &[], &[false, false]);
        let e = grant.unwrap_err().to_string();
        assert!(e.contains("`luoto approve -e web 3 --yes`"), "{e}");
        assert_eq!(risks_for, Some(false));
    }

    #[test]
    fn private_access_given_after_the_yes_is_not_forced() {
        // The host resolves to a private address here: asked after the yes, whose risks were
        // those of a rule without it.
        let (grant, asked, risks_for) =
            decided(&request(false), ASKED, &["10.0.0.5"], &[true, true]);
        assert_eq!(asked[1], "Resolved(\"10.0.0.5\")");
        assert_eq!(risks_for, Some(false));
        let grant = grant.unwrap();
        assert!(grant.private && !grant.force, "{grant:?}");
        assert_eq!(grant.at, "10.0.0.5");
        // Kept off, the rule is the one whose risks the yes accepted.
        let (grant, _, _) = decided(&request(false), ASKED, &["10.0.0.5"], &[true, false]);
        let grant = grant.unwrap();
        assert!(!grant.private && grant.force, "{grant:?}");
    }

    #[test]
    fn a_name_the_request_or_flags_make_private_is_never_looked_up() {
        let private = Approval {
            private: true,
            ..ASKED
        };
        // Asking for it is enough, even when the user turns it off.
        let (grant, asked, _) = decided(&request(true), ASKED, &["10.0.0.5"], &[false, true]);
        assert_eq!(grant.unwrap().at, "", "{asked:?}");
        let (grant, asked, _) = decided(&request(false), private, &["10.0.0.5"], &[true]);
        assert_eq!(grant.unwrap().at, "", "{asked:?}");
    }

    #[test]
    fn a_preset_request_shows_the_hosts_it_opens() {
        let req = |name: &str| AccessRequest {
            id: 1,
            host: String::new(),
            port: None,
            mode: None,
            access: luoto_shared::policy::AccessLevel::Read,
            paths: vec![],
            private: false,
            ws: false,
            reason: "to install packages".into(),
            status: RequestStatus::Pending,
            created: chrono::Utc::now(),
            resolved: None,
            note: None,
            install: Some(luoto_shared::api::Install::Preset { name: name.into() }),
        };
        let text = fmt_request(&req("npm"));
        assert!(
            text.contains("kept in the env's config\n   opens:\n     "),
            "{text}"
        );
        assert!(
            text.contains("\n     registry.npmjs.org read-only\n"),
            "{text}"
        );
        assert!(
            text.ends_with("reason (written by the sandbox, untrusted): \"to install packages\"")
        );
        assert!(text.lines().all(|l| l.chars().count() <= 80), "{text}");
        assert!(fmt_request(&req("nope")).contains("nothing: luoto has no such preset"));

        let push = AccessRequest {
            install: Some(luoto_shared::api::Install::Push {
                dir: "/workspace".into(),
                branch: "ci".into(),
                commit: "a".repeat(40),
            }),
            ..req("npm")
        };
        assert!(
            fmt_request(&push)
                .starts_with("a push of ci at aaaaaaaaaaaa in /workspace, from the host\n"),
            "{}",
            fmt_request(&push)
        );
    }
}

//! `sandbox`: the in-sandbox helper. Shows the egress policy, checks URLs, files
//! access requests for the user to approve on the host, relays ports, serves MCP and the
//! ssh-agent socket (the key stays in the vault), and self-tests isolation.

mod agent_setup;
mod from_luoto;
mod gate;
mod live;
mod mcp;
mod mount;
mod net;
mod provision;
mod pty;
mod root;
mod selftest;
mod ssh_agent;
#[cfg(target_os = "linux")]
mod vt;

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use shared::api::{
    AccessRequest, CheckQuery, CheckResult, Install, NewAccessRequest, RequestStatus, SandboxStatus,
};
use shared::policy::{AccessLevel, Mode, RuleOrigin, Severity, validate_rule};

#[derive(Parser)]
#[command(
    name = "sandbox",
    version,
    about = "Inspect and request egress from inside a umpio sandbox"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show this env's egress rules, credentialed hosts, recent denials and requests.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Would a request be allowed? (No network traffic is sent.)
    Check {
        url: String,
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
    },
    /// Ask the user (on the host) to allow a host, to install a system package or a toolchain
    /// in the env for good, or to give it a variable. Only the user can approve.
    Request {
        /// Host (`docs.rs`) or URL (`https://docs.rs/serde`, `https://nexus.corp:8443/`, which the
        /// gate inspects on its port); `host:port` for an uninspected tunnel to a service the
        /// gate can't read (`db.example.com:5432`).
        #[arg(required_unless_present_any = ["package", "tool", "preset", "var", "push"])]
        target: Option<String>,
        /// Commits that the env's credential may not push (they change a workflow): the user
        /// reviews them on the host, and umpio pushes the branch from there. The repository
        /// is the one here; BRANCH is its current branch unless named, never a protected one.
        #[arg(long, value_name = "BRANCH", num_args = 0..=1, default_missing_value = "",
              conflicts_with_all = ["target", "package", "tool", "preset", "var", "write", "ws", "private", "paths"])]
        push: Option<String>,
        /// A system package (apt, apk or dnf) the env should have; approved, it is installed
        /// now and again whenever the container is recreated.
        #[arg(long, conflicts_with_all = ["target", "tool", "write", "private", "paths"])]
        package: Option<String>,
        /// A toolchain mise installs, as TOOL@VERSION (`node@24`, `cargo:ripgrep@latest`),
        /// kept in the env's config like a package.
        #[arg(long, value_name = "TOOL@VERSION", conflicts_with_all = ["target", "write", "private", "paths"])]
        tool: Option<String>,
        /// One of umpio's presets (`npm`, `pypi`, …) for a registry or service, instead of its
        /// hosts one by one.
        #[arg(long, conflicts_with_all = ["target", "package", "tool", "write", "private", "paths"])]
        preset: Option<String>,
        /// An environment variable with a plain value the code needs (`RUST_LOG`): the user
        /// gives or accepts its value on the host, and new shells here get it. `NAME=value`
        /// suggests the value, which the user sees filled in. Not for a secret: the user adds
        /// one on the host (`umpio var set NAME`).
        #[arg(long, value_name = "NAME[=VALUE]", conflicts_with_all = ["target", "package", "tool", "preset", "write", "private", "paths"])]
        var: Option<String>,
        /// Ask for write access (any method) instead of read-only.
        #[arg(long)]
        write: bool,
        /// Ask for websocket upgrades too: a two-way channel the gate passes unread once open.
        #[arg(long, conflicts_with_all = ["package", "tool", "preset", "var"])]
        ws: bool,
        /// The host is on the user's network or VPN (a private address, or one only a VPN
        /// reaches): ask for a rule that reaches it there.
        #[arg(long)]
        private: bool,
        /// Restrict to path globs (`/serde/**`).
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Why this access is needed (shown to the user).
        #[arg(long)]
        reason: String,
        /// Wait until the user approves or rejects.
        #[arg(long)]
        wait: bool,
        /// Seconds to wait with --wait.
        #[arg(long, default_value_t = 600)]
        timeout: u64,
    },
    /// Relay stdin/stdout to a local TCP port (host-side port forwarding).
    Relay { port: u16 },
    /// Run an MCP server on stdio exposing status/check/request as tools.
    Mcp,
    /// Serve the env's ssh-agent socket; the key stays in the vault (started by init.sh).
    #[command(hide = true)]
    SshAgent {
        #[arg(long, default_value = ssh_agent::SOCKET)]
        socket: std::path::PathBuf,
    },
    /// Serve the env's tun link to the gate (started by init.sh when `UMPIO_NET=tun`).
    #[command(hide = true)]
    Net {
        #[arg(long, default_value = shared::dir!(dev_net, "net.sock"))]
        socket: std::path::PathBuf,
    },
    /// List a folder and send its changes, for a live share (run by umpio's watcher).
    #[command(hide = true)]
    LiveWatch {
        root: std::path::PathBuf,
        #[arg(long)]
        exclude: Vec<String>,
        #[arg(long)]
        include: Vec<String>,
    },
    /// Write what a live share sends under a folder (run by umpio's watcher).
    #[command(hide = true)]
    LiveApply { root: std::path::PathBuf },
    /// The mounts right under a folder, a name a line (run by umpio).
    #[command(hide = true)]
    Mounts { dir: std::path::PathBuf },
    /// Detach the mounts under a folder, or under its named folders (run by umpio).
    #[command(hide = true)]
    Unmount {
        dir: std::path::PathBuf,
        names: Vec<String>,
    },
    /// Remove what is right under a folder but the names given, never a mount (run by umpio).
    #[command(hide = true)]
    Prune {
        dir: std::path::PathBuf,
        keep: Vec<String>,
    },
    /// Mount the folder umpio serves on stdin and stdout (run by umpio's watcher).
    #[command(hide = true)]
    Mount {
        mountpoint: std::path::PathBuf,
        /// The owner every file shows, as this side numbers the env's user.
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        gid: u32,
        #[arg(long)]
        read_only: bool,
        /// Be the client that holds the mount (started by the first `sandbox mount`).
        #[arg(long)]
        serve: bool,
    },
    /// Link the umpio briefing and register the MCP server for an agent (used by `umpio agent add`).
    #[command(hide = true)]
    AgentSetup {
        #[arg(long)]
        mcp: Option<String>,
        #[arg(long = "briefing")]
        briefing: Vec<String>,
        /// A value to set in a JSON config, as JSON: `{"file": "~/…", "path": […], "value": …}`.
        #[arg(long = "set")]
        set: Vec<String>,
    },
    /// Report an agent's state to its terminal (OSC 7501, the Program Status Protocol), from
    /// the agent's hooks: idle, working, done, blocked or error.
    #[command(hide = true)]
    State {
        state: String,
        /// The agent, as the terminal names it (`claude-code`).
        #[arg(long)]
        app: Option<String>,
        /// What the agent appends to its hook's command (Codex: a JSON event), ignored.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        rest: Vec<String>,
    },
    /// Run a command as umpio's root work runs: in root's own environment, not the image's
    /// (`umpio` starts init.sh and its root execs so).
    #[command(hide = true)]
    Root {
        /// NAME=value set for it.
        #[arg(value_name = "NAME=VALUE")]
        set: Vec<String>,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    /// Run the steps `umpio up` sends on stdin, each as its user, and print how each ended.
    #[command(hide = true)]
    Provision,
    /// `umpio ui`'s terminal sessions, held here past any one viewer.
    #[command(hide = true)]
    Pty {
        #[command(subcommand)]
        cmd: pty::PtyCmd,
    },
    /// Verify isolation from inside (run by `umpio up` and `umpio doctor`).
    Selftest {
        #[arg(long)]
        json: bool,
        /// host:port of a host-side probe listener that must be unreachable.
        #[arg(long)]
        probe: Option<String>,
        /// The env was made with `sudo = false`: check that no way leads to root.
        #[arg(long)]
        no_sudo: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Status { json } => status(json),
        Cmd::Check { url, method } => check(&url, &method),
        Cmd::Request {
            target,
            push,
            package,
            tool,
            preset,
            var,
            write,
            ws,
            private,
            paths,
            reason,
            wait,
            timeout,
        } => match push.map(|b| push_here(&b)).transpose() {
            Err(e) => Err(e),
            Ok(push) => {
                let install = push
                    .or_else(|| package.map(|name| Install::Package { name }))
                    .or_else(|| tool.as_deref().map(parse_tool))
                    .or_else(|| preset.map(|name| Install::Preset { name }))
                    .or_else(|| {
                        var.map(|v| match v.split_once('=') {
                            Some((name, value)) => Install::Var {
                                name: name.to_string(),
                                value: Some(value.to_string()),
                            },
                            None => Install::Var {
                                name: v,
                                value: None,
                            },
                        })
                    });
                request(
                    target.as_deref(),
                    install,
                    (write, ws),
                    private,
                    paths,
                    &reason,
                    wait.then(|| Duration::from_secs(timeout)),
                )
            }
        },
        Cmd::Relay { port } => relay(port),
        Cmd::Mcp => mcp::serve(),
        Cmd::SshAgent { socket } => ssh_agent::serve(&socket).map(|()| ExitCode::SUCCESS),
        Cmd::Net { socket } => net::serve(&socket).map(|()| ExitCode::SUCCESS),
        Cmd::LiveWatch {
            root,
            exclude,
            include,
        } => live::watch(&root, &exclude, &include).map(|()| ExitCode::SUCCESS),
        Cmd::LiveApply { root } => live::apply(&root).map(|()| ExitCode::SUCCESS),
        Cmd::Mount {
            mountpoint,
            uid,
            gid,
            read_only,
            serve,
        } => mount::run(&mountpoint, uid, gid, read_only, serve).map(|()| ExitCode::SUCCESS),
        Cmd::Mounts { dir } => mount::list(&dir).map(|()| ExitCode::SUCCESS),
        Cmd::Unmount { dir, names } => mount::unmount(&dir, &names).map(|()| ExitCode::SUCCESS),
        Cmd::Prune { dir, keep } => mount::prune(&dir, &keep).map(|()| ExitCode::SUCCESS),
        Cmd::AgentSetup { mcp, briefing, set } => agent_setup::run(mcp.as_deref(), &briefing, &set),
        Cmd::State { state, app, .. } => {
            agent_setup::report_status(&state, app.as_deref());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Root { set, argv } => root::run(&set, &argv),
        Cmd::Provision => provision::run(),
        Cmd::Pty { cmd } => pty::run(cmd),
        Cmd::Selftest {
            json,
            probe,
            no_sudo,
        } => return selftest::run(json, probe.as_deref(), no_sudo),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sandbox: {e:#}");
            ExitCode::FAILURE
        }
    }
}

pub fn env_name() -> String {
    std::env::var(shared::identity::vars::ENV).unwrap_or_else(|_| "<env>".into())
}

fn status(json: bool) -> Result<ExitCode> {
    let s: SandboxStatus = gate::get_json("/_sandbox/status")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(ExitCode::SUCCESS);
    }
    print!("{}", render_status(&s));
    Ok(ExitCode::SUCCESS)
}

/// A moment as the env's clock shows it, with its offset: the zone of `TZ` or
/// `/etc/localtime`. An env without one runs on UTC, and the time says so.
fn at<Tz: chrono::TimeZone>(t: chrono::DateTime<chrono::Utc>, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    use chrono::Offset;
    let t = t.with_timezone(tz);
    if t.offset().fix().local_minus_utc() == 0 {
        t.format("%Y-%m-%d %H:%M UTC").to_string()
    } else {
        t.format("%Y-%m-%d %H:%M %:z").to_string()
    }
}

/// Where init.sh writes `off` in an env made with `sudo = false` (root's tmpfs).
const SUDO_FILE: &str = shared::dir!(run, "sudo");

fn sudo_off() -> bool {
    std::fs::read_to_string(SUDO_FILE).is_ok_and(|s| s.trim() == "off")
}

fn sudo_text(off: bool) -> &'static str {
    if off {
        "\nsudo: off, no root here: a system package comes through an install the user\n  \
         approves (sandbox request --package <name>); toolchains and user installs work\n  \
         as usual\n"
    } else {
        ""
    }
}

/// This env's live shares, as the host wrote them.
fn live_view() -> shared::live::View {
    std::fs::read(shared::live::VIEW_FILE)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn live_text(v: &shared::live::View) -> String {
    let mut out = String::new();
    if v.workspace_mounted {
        out.push_str(
            "\n/workspace is the user's own folder, mounted: what you write or delete there is \
             theirs at once\n",
        );
    }
    let (mounted, kept): (Vec<_>, Vec<_>) = v.receives.iter().partition(|r| r.mount);
    if !kept.is_empty() {
        out.push_str("\nshares (kept up to date as their source changes; what you write in one is overwritten and reaches nobody):\n");
        for r in kept {
            out.push_str(&format!("  {:<24} from {}\n", r.path, r.from));
        }
    }
    if !mounted.is_empty() {
        out.push_str("\nmounted shares (the user's own folders: what you write or delete in one is theirs at once):\n");
        for r in mounted {
            out.push_str(&format!("  {:<24} from {}\n", r.path, r.from));
        }
    }
    for s in &v.sends {
        out.push_str(&format!(
            "\n{} is shared with env {}: what you save there reaches it as you save it\n",
            s.folder, s.to
        ));
    }
    out
}

pub fn render_status(s: &SandboxStatus) -> String {
    render_status_in(s, &chrono::Local)
}

fn render_status_in<Tz: chrono::TimeZone>(s: &SandboxStatus, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let mut out = format!("umpio env: {}   (gate {})\n", s.env, s.gate_version);
    if s.credentials_locked {
        out.push_str("credentials: LOCKED — the user must run `umpio vault unlock` on the host\n");
    }
    if let Some(open) = &s.open {
        let until = open
            .until
            .map(|u| format!("until {}", at(u, tz)))
            .unwrap_or_else(|| "until the user closes it".into());
        out.push_str(&format!(
            "egress: OPEN {until}: any HTTP(S) host no rule allows goes out too (rule \
             `open`),\n  except hosts that get credentials; every request is still logged\n"
        ));
    }
    out.push_str("\nallowed egress:\n");
    if s.rules.is_empty() && s.open.is_none() {
        out.push_str("  (nothing — every destination is blocked)\n");
    }
    for r in &s.rules {
        let paths = if r.paths.is_empty() {
            String::new()
        } else {
            format!(" paths {}", r.paths.join(","))
        };
        let exp = r
            .expires
            .map(|e| format!(" (expires {})", at(e, tz)))
            .unwrap_or_default();
        let to = match r.port {
            Some(port) => format!("{}:{port}", r.host),
            None => r.host.clone(),
        };
        let access = match r.mode {
            shared::policy::Mode::Tunnel => "uninspected tunnel",
            shared::policy::Mode::Inspect => r.access.as_str(),
        };
        out.push_str(&format!(
            "  {:<40} {}{}{}  [{}]\n",
            to, access, paths, exp, r.origin
        ));
    }
    if !s.credentialed_hosts.is_empty() {
        out.push_str(&format!(
            "\ncredentials injected by the gate (their values stay outside the sandbox): {}\n",
            s.credentialed_hosts.join(", ")
        ));
    }
    out.push_str(sudo_text(sudo_off()));
    out.push_str(&live_text(&live_view()));
    if !s.recent_denials.is_empty() {
        out.push_str("\nrecent denials:\n");
        for e in s.recent_denials.iter().take(10) {
            out.push_str(&format!(
                "  {} {}{}  — {}\n",
                e.method.as_deref().unwrap_or("-"),
                e.host.as_deref().unwrap_or("?"),
                e.path.as_deref().unwrap_or(""),
                e.message.as_deref().unwrap_or("")
            ));
        }
    }
    let pending: Vec<&AccessRequest> = s
        .requests
        .iter()
        .filter(|r| r.status == RequestStatus::Pending)
        .collect();
    if !pending.is_empty() {
        out.push_str("\npending requests (the user approves on the host):\n");
        for r in pending {
            out.push_str(&format!(
                "  #{} {} — {}\n",
                r.id,
                what(r),
                approve_hint(&s.env, r.id)
            ));
        }
    }
    out.push_str(&format!(
        "\nNeed more access? sandbox request <host> [--write] --reason \"…\" --wait\n\
         Not HTTP(S) (a database)? sandbox request <host>:<port> --reason \"…\" --wait\n\
         On the user's network or VPN? add --private to the request\n\
         The user can also grant it on the host: umpio allow -e {} <host> [--write] [--for 1h]\n\
         A system package or toolchain to keep: sandbox request --package <name> | --tool node@24 \
         --reason \"…\" --wait\n\
         A plain variable the code needs: sandbox request --var <NAME>[=<value>] --reason \"…\" \
         --wait (a secret: ask the user to run umpio var set -e {} <NAME> on the host)\n\
         Commits git here may not push (a change to a workflow): sandbox request --push \
         [<branch>] --reason \"…\" --wait (the user reviews them and pushes from the host)\n",
        s.env, s.env
    ));
    out
}

/// Ask the gate whether a request would pass. A bare host is read as `https://host`.
pub fn check_url(url: &str, method: &str) -> Result<CheckResult> {
    let q = CheckQuery {
        url: if url.contains("://") {
            url.to_string()
        } else {
            format!("https://{url}")
        },
        // The gate refuses lower-case methods; asked about `get`, the question is GET.
        method: method.to_ascii_uppercase(),
    };
    gate::post_json("/_sandbox/check", &q)
}

pub fn describe_check(r: &CheckResult) -> String {
    format!(
        "{} — {}",
        if r.allowed { "allowed" } else { "blocked" },
        r.message
    )
}

fn check(url: &str, method: &str) -> Result<ExitCode> {
    let r = check_url(url, method)?;
    println!("{}", describe_check(&r));
    Ok(if r.allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn approve_hint(env: &str, id: u64) -> String {
    format!("umpio approve -e {env} {id}")
}

/// What a request asks for, for people.
fn what(r: &AccessRequest) -> String {
    let asked = asked_for(r);
    if r.private {
        format!("{asked} on the user's network or VPN")
    } else {
        asked
    }
}

fn asked_for(r: &AccessRequest) -> String {
    match &r.install {
        Some(i @ (Install::Preset { .. } | Install::Var { .. } | Install::Push { .. })) => {
            i.describe()
        }
        Some(i) => format!("install {}", i.describe()),
        None if r.is_tunnel() => format!("a tunnel to {}", r.target()),
        None => format!(
            "{} access to {}{}",
            match r.access {
                AccessLevel::Write => "write",
                AccessLevel::Read => "read",
            },
            r.target(),
            if r.ws { ", websockets too" } else { "" }
        ),
    }
}

/// A filed request and, when the caller waited, what the user decided.
pub struct Outcome {
    pub request: AccessRequest,
    pub waited: Option<Duration>,
}

/// Where an access request asks to go.
#[derive(Debug, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
    pub mode: Option<Mode>,
}

/// The host a request names. A URL on another port than 80 or 443 asks for that port, inspected
/// (an HTTPS server on 8443); `host:port` asks for an uninspected tunnel (a database).
pub fn parse_target(target: &str) -> Result<Target> {
    let t = target.trim();
    if t.contains("://") {
        let (host, port) = shared::host::split_target(t);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = port
            .filter(|p| !matches!(*p, "80" | "443"))
            .map(parse_port)
            .transpose()?;
        return Ok(Target {
            host: host.to_string(),
            port,
            mode: port.map(|_| Mode::Inspect),
        });
    }
    let authority = t.split(['/', '?', '#']).next().unwrap_or(t);
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once("]:") {
            Some((v6, port)) => (v6, Some(port)),
            None => (authority, None),
        },
        // Several colons: an IPv6 address without brackets, so no port.
        None => match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ => (authority, None),
        },
    };
    let port = port.map(parse_port).transpose()?;
    Ok(Target {
        host: host.to_string(),
        port,
        mode: port.map(|_| Mode::Tunnel),
    })
}

fn parse_port(p: &str) -> Result<u16> {
    p.parse::<u16>()
        .ok()
        .filter(|n| *n != 0)
        .with_context(|| format!("`{p}` is not a port (1-65535)"))
}

/// File a request for access to `to`, with `write` and websocket upgrades (`ws`) as asked, for
/// the user to decide on the host; with `wait`, poll for the decision.
pub fn request_access(
    to: Target,
    (write, ws): (bool, bool),
    private: bool,
    paths: Vec<String>,
    reason: &str,
    wait: Option<Duration>,
) -> Result<Outcome> {
    file(
        NewAccessRequest {
            host: to.host,
            port: to.port,
            mode: to.mode,
            access: if write {
                AccessLevel::Write
            } else {
                AccessLevel::Read
            },
            paths,
            private,
            ws,
            reason: reason.to_string(),
            install: None,
        },
        wait,
    )
}

/// File a request to install software in the env (see [`request_access`]).
pub fn request_install(install: Install, reason: &str, wait: Option<Duration>) -> Result<Outcome> {
    file(
        NewAccessRequest {
            host: String::new(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: Vec::new(),
            private: false,
            ws: false,
            reason: reason.to_string(),
            install: Some(install),
        },
        wait,
    )
}

/// `TOOL@VERSION` as a mise toolchain request; a bare tool means its latest version.
pub fn parse_tool(s: &str) -> Install {
    let (name, version) = match s.rsplit_once('@') {
        Some((n, v)) if !n.is_empty() => (n, v),
        _ => (s, "latest"),
    };
    Install::Tool {
        name: name.to_string(),
        version: version.to_string(),
    }
}

fn file(new: NewAccessRequest, wait: Option<Duration>) -> Result<Outcome> {
    let mut request: AccessRequest = gate::post_json("/_sandbox/requests", &new)?;
    if let Some(timeout) = wait {
        eprintln!(
            "{}\nwaiting up to {}s for the user…",
            describe_filed(&request),
            timeout.as_secs()
        );
        let start = Instant::now();
        loop {
            request = gate::get_json(&format!("/_sandbox/requests/{}", request.id))?;
            if request.status != RequestStatus::Pending || start.elapsed() >= timeout {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    Ok(Outcome {
        request,
        waited: wait,
    })
}

fn describe_filed(r: &AccessRequest) -> String {
    format!(
        "Request #{} filed: {}.{}\nAsk the user to approve it on the host:  {}   (or in `umpio ui`)",
        r.id,
        what(r),
        risks_said(r),
        approve_hint(&env_name(), r.id)
    )
}

/// The risks the user is asked to confirm before approving `r`, so the sandbox learns what a
/// narrower request would spare them.
fn risks_said(r: &AccessRequest) -> String {
    let Ok(rule) = r.rule() else {
        return String::new();
    };
    let risks: Vec<String> = validate_rule(&rule, RuleOrigin::Request)
        .into_iter()
        .filter(|i| i.severity == Severity::Risk)
        .map(|i| i.message)
        .collect();
    if risks.is_empty() {
        return String::new();
    }
    format!("\nThe user confirms its risks first: {}.", risks.join("; "))
}

pub fn describe(o: &Outcome) -> String {
    let r = &o.request;
    match (r.status, o.waited) {
        (RequestStatus::Approved, _) => match &r.install {
            Some(i) => format!(
                "Request #{} approved: {}{}{}",
                r.id,
                i.describe(),
                r.note
                    .as_ref()
                    .map(|n| format!(" — {n}"))
                    .unwrap_or_else(|| " is in the env now.".into()),
                if i.variable().is_some() {
                    concat!(
                        "\nA command that doesn't see it loads it with `. ",
                        shared::dir!(run, "env.sh"),
                        "`."
                    )
                } else {
                    ""
                }
            ),
            None => {
                let to = if r.is_tunnel() {
                    format!(
                        "a tunnel to {} is open now: connect to it as it is",
                        r.target()
                    )
                } else {
                    format!("{} is reachable now", r.target())
                };
                match &r.note {
                    Some(n) => format!("Request #{} approved: {to}; {n}.", r.id),
                    None => format!("Request #{} approved: {to}.", r.id),
                }
            }
        },
        (RequestStatus::Rejected, _) => format!(
            "Request #{} was rejected by the user{}.",
            r.id,
            r.note
                .as_ref()
                .map(|n| format!(": {n}"))
                .unwrap_or_default()
        ),
        (RequestStatus::Pending, Some(t)) => {
            format!(
                "{}\nStill pending after {}s.",
                describe_filed(r),
                t.as_secs()
            )
        }
        (RequestStatus::Pending, None) => describe_filed(r),
    }
}

/// A push of `branch` (empty: the current one) of the repository the working directory is in,
/// at the commit it is at now.
fn push_here(branch: &str) -> Result<Install> {
    push_from(std::path::Path::new("."), branch)
}

/// [`push_here`] for the repository `at` is in.
fn push_from(at: &std::path::Path, branch: &str) -> Result<Install> {
    let git = |args: &[&str]| -> Result<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(at)
            .args(args)
            .output()
            .context("run git")?;
        if !out.status.success() {
            anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let dir = git(&["rev-parse", "--show-toplevel"]).context("not in a git repository")?;
    let branch = if branch.is_empty() {
        git(&["symbolic-ref", "--short", "HEAD"])
            .context("not on a branch: name the one to push (`--push <branch>`)")?
    } else {
        branch.to_string()
    };
    let commit = git(&[
        "rev-parse",
        "--verify",
        &format!("refs/heads/{branch}^{{commit}}"),
    ])
    .with_context(|| format!("no branch {branch} here"))?;
    let push = Install::Push {
        dir,
        branch,
        commit,
    };
    push.check().map_err(anyhow::Error::msg)?;
    Ok(push)
}

fn request(
    target: Option<&str>,
    install: Option<Install>,
    write_ws: (bool, bool),
    private: bool,
    paths: Vec<String>,
    reason: &str,
    wait: Option<Duration>,
) -> Result<ExitCode> {
    let o = match (install, target) {
        (Some(i), _) => request_install(i, reason, wait)?,
        (None, Some(t)) => {
            request_access(parse_target(t)?, write_ws, private, paths, reason, wait)?
        }
        (None, None) => {
            anyhow::bail!("name a host, --preset, --package, --tool or --var")
        }
    };
    println!("{}", describe(&o));
    Ok(match (o.request.status, o.waited) {
        (RequestStatus::Rejected, _) => ExitCode::from(1),
        (RequestStatus::Pending, Some(_)) => ExitCode::from(2),
        _ => ExitCode::SUCCESS,
    })
}

fn relay(port: u16) -> Result<ExitCode> {
    // Both loopbacks: Node resolves `localhost` to ::1, so Vite and friends listen only there.
    let addrs = [
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    ];
    let stream = std::net::TcpStream::connect(&addrs[..])
        .with_context(|| format!("nothing is listening on port {port} in the sandbox"))?;
    let mut to_stdout = stream.try_clone()?;
    let mut from_stdin = stream;
    // Flushed per chunk: stdout is line-buffered, and the tail of a binary response (no newline)
    // would wait there while the client keeps the connection open.
    let t = std::thread::spawn(move || {
        let mut out = std::io::stdout().lock();
        let mut buf = [0u8; 16384];
        loop {
            match to_stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 16384];
    loop {
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            break;
        }
        from_stdin.write_all(&buf[..n])?;
    }
    let _ = from_stdin.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_takes_what_codex_appends() {
        let event = r#"{"type":"agent-turn-complete","last-assistant-message":"--done"}"#;
        let cli =
            Cli::try_parse_from(["sandbox", "state", "done", "--app", "codex", event]).unwrap();
        let Cmd::State { state, app, rest } = cli.cmd else {
            panic!("not state")
        };
        assert_eq!((state.as_str(), app.as_deref()), ("done", Some("codex")));
        assert_eq!(rest, [event]);
        assert!(Cli::try_parse_from(["sandbox", "state", "working", "--app", "x"]).is_ok());
    }

    #[test]
    fn a_pty_session_starts_with_its_size_and_the_command_after_the_dashes() {
        let id = "0123456789abcdef0123456789abcdef";
        let cli = Cli::try_parse_from([
            "sandbox",
            "pty",
            "start",
            "--id",
            id,
            "--cols",
            "120",
            "--rows",
            "40",
            "--",
            "sh",
            "-c",
            "exec fish -l",
        ])
        .unwrap();
        let Cmd::Pty {
            cmd:
                pty::PtyCmd::Start {
                    id: got,
                    cols,
                    rows,
                    command,
                },
        } = cli.cmd
        else {
            panic!("not pty start")
        };
        assert_eq!((got.as_str(), cols, rows), (id, 120, 40));
        assert_eq!(command, ["sh", "-c", "exec fish -l"]);
        let parses =
            |args: &[&str]| Cli::try_parse_from(["sandbox", "pty"].iter().chain(args)).is_ok();
        assert!(parses(&["check"]));
        assert!(parses(&["list"]));
        assert!(parses(&["attach", "--id", id]));
        assert!(parses(&["close", "--id", id]));
        assert!(parses(&["close", "--all"]));
        assert!(!parses(&["close"]), "close names a session or all");
        assert!(!parses(&["close", "--id", id, "--all"]));
        assert!(!parses(&["start", "--id", id]), "start needs a command");
    }

    #[test]
    fn a_push_request_names_its_branch_or_none_and_nothing_else() {
        let push = |args: &[&str]| {
            let argv = ["sandbox", "request"].iter().chain(args).copied();
            match Cli::try_parse_from(argv).map(|c| c.cmd) {
                Ok(Cmd::Request { push, wait, .. }) => Ok((push, wait)),
                Ok(_) => panic!("not a request"),
                Err(e) => Err(e.kind()),
            }
        };
        assert_eq!(
            push(&["--push", "--reason", "x"]),
            Ok((Some(String::new()), false))
        );
        assert_eq!(
            push(&["--push", "ci", "--reason", "x"]),
            Ok((Some("ci".into()), false))
        );
        // A flag after it is no branch.
        assert_eq!(
            push(&["--push", "--wait", "--reason", "x"]),
            Ok((Some(String::new()), true))
        );
        for with in [
            &["--package", "jq"][..],
            &["--write"],
            &["--path", "/x"],
            &["example.com"],
        ] {
            let args: Vec<&str> = ["--push", "--reason", "x"]
                .iter()
                .chain(with)
                .copied()
                .collect();
            assert!(push(&args).is_err(), "{with:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_push_is_of_a_branch_here_inside_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q", "-b", "ci"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        let e = push_from(dir.path(), "wf").unwrap_err().to_string();
        assert!(e.contains("no branch wf here"), "{e}");
        // A repository outside /workspace is none the host pushes from.
        let e = push_from(dir.path(), "").unwrap_err().to_string();
        assert!(e.contains("/workspace"), "{e}");
        git(&["checkout", "-q", "--detach"]);
        let e = push_from(dir.path(), "").unwrap_err().to_string();
        assert!(e.contains("not on a branch"), "{e}");
    }

    #[test]
    fn a_url_on_a_port_is_inspected_and_host_port_is_a_tunnel() {
        let t = |s: &str| {
            let t = parse_target(s).unwrap();
            (t.host, t.port, t.mode)
        };
        let tunnel = Some(Mode::Tunnel);
        assert_eq!(
            t("db.example.com:5432"),
            ("db.example.com".into(), Some(5432), tunnel)
        );
        assert_eq!(
            t("[2001:db8::1]:5432"),
            ("2001:db8::1".into(), Some(5432), tunnel)
        );
        assert_eq!(t("docs.rs"), ("docs.rs".into(), None, None));
        assert_eq!(t("https://docs.rs/serde"), ("docs.rs".into(), None, None));
        assert_eq!(
            t("https://docs.rs:443/serde"),
            ("docs.rs".into(), None, None)
        );
        assert_eq!(
            t("http://[2001:db8::1]/"),
            ("2001:db8::1".into(), None, None)
        );
        assert_eq!(t("2001:db8::1"), ("2001:db8::1".into(), None, None));
        assert_eq!(
            t("https://nexus.corp:8443/repository/npm/"),
            ("nexus.corp".into(), Some(8443), Some(Mode::Inspect))
        );
        for bad in [
            "https://nexus.corp:0/",
            "db.example.com:0",
            "db.example.com:70000",
            "db.example.com:x",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_approved_tunnel_says_how_to_reach_it() {
        let r = AccessRequest {
            id: 3,
            host: "db.example.com".into(),
            port: Some(5432),
            mode: Some(Mode::Tunnel),
            access: AccessLevel::Write,
            paths: vec![],
            private: false,
            ws: false,
            reason: "migrations".into(),
            status: RequestStatus::Approved,
            created: Default::default(),
            resolved: None,
            note: None,
            install: None,
        };
        assert_eq!(what(&r), "a tunnel to db.example.com:5432");
        let private = AccessRequest {
            private: true,
            ..r.clone()
        };
        assert_eq!(
            what(&private),
            "a tunnel to db.example.com:5432 on the user's network or VPN"
        );
        let said = describe(&Outcome {
            request: r,
            waited: None,
        });
        assert!(said.contains("db.example.com:5432 is open now"), "{said}");
        let inspected = AccessRequest {
            host: "nexus.corp".into(),
            port: Some(8443),
            mode: Some(Mode::Inspect),
            access: AccessLevel::Read,
            private: false,
            ws: true,
            ..private
        };
        assert_eq!(
            what(&inspected),
            "read access to nexus.corp:8443, websockets too"
        );
    }

    #[test]
    fn a_filed_request_says_what_the_user_confirms() {
        let r = AccessRequest {
            id: 4,
            host: "*.example.com".into(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: vec![],
            private: false,
            ws: false,
            reason: "docs".into(),
            status: RequestStatus::Pending,
            created: Default::default(),
            resolved: None,
            note: None,
            install: None,
        };
        let said = describe_filed(&r);
        assert!(
            said.contains("confirms its risks first: `*.example.com` covers every host under"),
            "{said}"
        );
        let exact = AccessRequest {
            host: "docs.rs".into(),
            ..r
        };
        assert!(!describe_filed(&exact).contains("risks"));
    }

    #[test]
    fn status_names_the_request_where_sudo_is_off_and_nothing_where_it_is_on() {
        assert_eq!(sudo_text(false), "");
        let said = sudo_text(true);
        assert!(said.contains("sandbox request --package <name>"), "{said}");
        assert!(said.lines().all(|l| l.chars().count() <= 80), "{said}");
    }

    #[test]
    fn status_says_what_is_shared_live_and_which_way() {
        use shared::live::{Received, Sent, View};
        assert_eq!(live_text(&View::default()), "");
        let said = live_text(&View {
            receives: vec![Received {
                name: "code".into(),
                from: "pipeline".into(),
                path: "/shares/code".into(),
                mount: false,
            }],
            sends: vec![Sent {
                to: "prod".into(),
                folder: "/workspace".into(),
            }],
            workspace_mounted: false,
        });
        assert!(
            said.contains("/shares/code") && said.contains("from pipeline"),
            "{said}"
        );
        assert!(said.contains("overwritten and reaches nobody"), "{said}");
        assert!(
            said.contains("/workspace is shared with env prod"),
            "{said}"
        );
        assert!(!said.contains("mounted"), "{said}");

        let mounted = live_text(&View {
            receives: vec![Received {
                name: "site".into(),
                from: "~/dev/site".into(),
                path: "/shares/site".into(),
                mount: true,
            }],
            sends: Vec::new(),
            workspace_mounted: true,
        });
        assert!(!mounted.contains("reaches nobody"), "{mounted}");
        assert!(
            mounted.contains("/workspace is the user's own folder, mounted"),
            "{mounted}"
        );
        assert!(
            mounted.contains("mounted shares (the user's own folders")
                && mounted.contains("/shares/site"),
            "{mounted}"
        );
    }

    #[test]
    fn status_says_when_egress_is_open() {
        let mut s = SandboxStatus {
            env: "web".into(),
            gate_version: "0".into(),
            credentials_locked: false,
            rules: vec![],
            credentialed_hosts: vec![],
            recent_denials: vec![],
            requests: vec![],
            open: None,
        };
        let closed = render_status(&s);
        assert!(closed.contains("every destination is blocked") && !closed.contains("OPEN"));
        s.open = Some(shared::api::OpenEgress {
            until: "2026-11-11T14:05:00Z".parse().ok(),
        });
        let open = render_status_in(&s, &chrono::Utc);
        assert!(
            open.contains("egress: OPEN until 2026-11-11 14:05 UTC: any HTTP(S) host"),
            "{open}"
        );
        // An env with a zone of its own reads its own clock, with the offset.
        let east = chrono::FixedOffset::east_opt(2 * 3600).unwrap();
        let local = render_status_in(&s, &east);
        assert!(
            local.contains("egress: OPEN until 2026-11-11 16:05 +02:00: any"),
            "{local}"
        );
        assert!(!open.contains("every destination is blocked"));
    }
}

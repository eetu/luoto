//! Getting into an env: shells and editors. Both go through the runtime's `exec` (editors
//! over SSH via `ssh-proxy`), so no network port is opened into the sandbox.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

use anyhow::{Context, Result, bail};
use luoto_shared::profiles::{self, Editor, EditorSetting};

use crate::env::{Ctx, UID};
use crate::runtime::exec;
use crate::state::EnvState;
use crate::{names, ssh};

/// What a command that needs env `name` running says when it isn't.
pub fn not_running(name: &str) -> anyhow::Error {
    anyhow::anyhow!("env `{name}` is not running: `luoto up -e {name}` starts it")
}

pub fn ensure_running(ctx: &Ctx, name: &str) -> Result<()> {
    if !ctx.rt.is_running(&names::dev(name)) {
        return Err(not_running(name));
    }
    // Forwards and idle stop follow every session (a newer luoto replaces an older watcher).
    crate::watch::spawn(ctx);
    Ok(())
}

/// [`ensure_running`], and when env `name`'s dev container started (empty where the runtime
/// doesn't say), from the same one call.
pub fn started(ctx: &Ctx, name: &str) -> Result<String> {
    let dev = names::dev(name);
    let Some((_, at)) = ctx
        .rt
        .starts(std::slice::from_ref(&dev))
        .remove(&dev)
        .filter(|(state, _)| state == "running")
    else {
        return Err(not_running(name));
    };
    // Forwards and idle stop follow every session (a newer luoto replaces an older watcher).
    crate::watch::spawn(ctx);
    Ok(at)
}

/// `sh -c LOGIN <script>` runs the script in a bash (else sh) login shell, so
/// /run/luoto/env.sh and profile.d are sourced.
pub const LOGIN: &str =
    r#"if command -v bash >/dev/null 2>&1; then exec bash -lc "$0"; else exec sh -lc "$0"; fi"#;

/// What a terminal session in the env is told about the terminal it runs in (`exec -e`
/// values). The runtime says only `xterm`: `term` is this terminal's own name where the env
/// has its terminfo entry, else `xterm-256color` (`terminfo::term_for`); and `COLORTERM` as
/// it is here, for true colour.
fn terminal_env(term: &str) -> Vec<String> {
    let mut env = vec![format!("TERM={term}")];
    if let Ok(c) = std::env::var("COLORTERM")
        && (c == "truecolor" || c == "24bit")
    {
        env.push(format!("COLORTERM={c}"));
    }
    env
}

/// Run `inner` with a login shell as the dev user.
pub fn exec_login(ctx: &Ctx, name: &str, inner: &str) -> Result<ExitCode> {
    let started = started(ctx, name)?;
    login(ctx, name, inner, terminal(ctx, name, &started))
}

/// A session in the env (a shell, an agent): `inner` as [`exec_login`] runs it, then what the
/// gate denied meanwhile, on stderr; what ran in it may not have said.
pub fn session(ctx: &Ctx, name: &str, inner: &str) -> Result<ExitCode> {
    let started = started(ctx, name)?;
    // Where the gate's log stands is read while the terminal is checked: each is a call into
    // the env.
    let (gate_at_start, terminal) = std::thread::scope(|s| {
        let mark = s.spawn(|| crate::agents::GateMark::now(ctx, name));
        let terminal = terminal(ctx, name, &started);
        let mark = mark.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
        (mark, terminal)
    });
    let code = login(ctx, name, inner, terminal)?;
    if let Ok(evs) = gate_at_start.since(ctx, name) {
        crate::progress::summary(&crate::events::fmt_denials(
            name,
            "session",
            &crate::events::denials(&evs),
        ));
    }
    Ok(code)
}

/// Where a session's terminal is: this one (`-t`, with its `TERM`), none (a pipe), or session
/// `id` that `sandbox pty` holds in the env (`luoto ui`), started at `cols` by `rows`.
pub enum Terminal {
    Here(String),
    None,
    Pty { id: String, cols: u16, rows: u16 },
}

/// The `sandbox` helper in every env's tools volume.
const HELPER: &str = luoto_shared::SANDBOX;

/// The `exec` arguments of a session running `inner` in a login shell as the dev user, in
/// `/workspace`.
pub fn session_argv(name: &str, inner: &str, terminal: &Terminal) -> Vec<String> {
    let mut e = exec(&names::dev(name)).stdin();
    if matches!(terminal, Terminal::Here(_)) {
        e = e.tty();
    }
    e = e.user(UID).cwd("/workspace");
    match terminal {
        Terminal::Here(term) => {
            for var in terminal_env(term) {
                e = e.env(&var);
            }
        }
        // What xterm.js is.
        Terminal::Pty { .. } => e = e.env("TERM=xterm-256color").env("COLORTERM=truecolor"),
        Terminal::None => {}
    }
    let login = ["sh", "-c", LOGIN, inner].map(str::to_string);
    match terminal {
        Terminal::Pty { id, cols, rows } => e.argv(
            [
                HELPER,
                "pty",
                "start",
                "--id",
                id,
                "--cols",
                &cols.to_string(),
                "--rows",
                &rows.to_string(),
                "--",
            ]
            .map(str::to_string)
            .into_iter()
            .chain(login),
        ),
        _ => e.argv(login),
    }
}

/// `sandbox pty <args>` as the dev user in `name`, stdin attached: `attach`, `list`, `close`,
/// or `check`, which prints the session protocol the env's helper speaks (an env started by
/// an older luoto has another until its next `up`).
pub fn pty_argv(name: &str, args: &[&str]) -> Vec<String> {
    exec(&names::dev(name))
        .stdin()
        .user(UID)
        .argv([HELPER, "pty"].into_iter().chain(args.iter().copied()))
}

/// The dev user's own login shell (fish in luoto-base), as the `inner` of a session.
pub fn login_shell() -> String {
    format!(r#"s=$(awk -F: '$3=={UID}{{print $7}}' /etc/passwd); exec "${{s:-/bin/sh}}" -l"#)
}

/// This terminal, named as env `name` (its dev container started at `started`) knows it, or
/// none when this is no terminal.
fn terminal(ctx: &Ctx, name: &str, started: &str) -> Terminal {
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        Terminal::Here(crate::terminfo::term_for(ctx, name, UID, started))
    } else {
        Terminal::None
    }
}

fn login(ctx: &Ctx, name: &str, inner: &str, terminal: Terminal) -> Result<ExitCode> {
    let args = session_argv(name, inner, &terminal);
    let status = ctx.rt.interactive(&args)?;
    Ok(ExitCode::from(
        status.code().unwrap_or(1).clamp(0, 255) as u8
    ))
}

pub fn shell(name: &str, cmd: &[String]) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    if cmd.is_empty() {
        return session(&ctx, name, &login_shell());
    }
    let inner = format!(
        "exec {}",
        cmd.iter()
            .map(|c| crate::text::sh_quote(c))
            .collect::<Vec<_>>()
            .join(" ")
    );
    exec_login(&ctx, name, &inner)
}

/// The settings file an editor profile names, with `{home}` and `{config}` filled in.
fn settings_file(setting: &EditorSetting) -> Option<PathBuf> {
    let base = directories::BaseDirs::new()?;
    let template = match (&setting.windows_file, cfg!(windows)) {
        (Some(w), true) => w,
        _ => &setting.file,
    };
    Some(PathBuf::from(
        template
            .replace("{home}", &base.home_dir().to_string_lossy())
            .replace("{config}", &base.config_dir().to_string_lossy()),
    ))
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|d| {
            d.join(program).is_file()
                || (cfg!(windows) && d.join(format!("{program}.exe")).is_file())
        })
    })
}

use luoto_shared::profiles::Requirement;

/// What an env has that an editor may require ([`Requirement`]), read in the env.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// `/workspace` is a git work tree.
    pub git_repo: bool,
    /// Repositories in folders of `/workspace`.
    pub repos: usize,
}

/// Prints `true` where /workspace is a work tree, then the number of repos in its folders.
const FACTS: &str = "git -C /workspace rev-parse --is-inside-work-tree 2>/dev/null; \
                     ls -d /workspace/*/.git 2>/dev/null | wc -l";

impl Facts {
    /// The facts of `env`, as its `user` sees them: one exec. `None` where the env doesn't
    /// answer, and then nothing is held against an editor.
    pub fn of(ctx: &Ctx, env: &str, user: &str) -> Option<Facts> {
        Facts::from(crate::provision::run(ctx, env, &Facts::step(user), None))
    }

    /// The step that reads them as `user`.
    pub fn step(user: &str) -> luoto_shared::provision::Step {
        luoto_shared::provision::Step::user(user, luoto_shared::provision::sh(FACTS))
    }

    /// What [`Facts::step`] read, where it answered.
    pub fn from(o: luoto_shared::provision::Outcome) -> Option<Facts> {
        crate::provision::output(o)
            .ok()
            .map(|out| Facts::read(&out))
    }

    fn read(output: &str) -> Facts {
        let mut lines = output.lines().map(str::trim);
        Facts {
            git_repo: lines.clone().any(|l| l == "true"),
            repos: lines.next_back().and_then(|l| l.parse().ok()).unwrap_or(0),
        }
    }

    fn meets(self, requirement: Requirement) -> bool {
        match requirement {
            Requirement::GitRepo => self.git_repo,
        }
    }
}

/// What `editor` requires that the env lacks; nothing where its facts aren't known.
pub fn unmet(editor: &Editor, facts: Option<Facts>) -> Option<Requirement> {
    let facts = facts?;
    editor.requires.iter().copied().find(|r| !facts.meets(*r))
}

/// The editors an env with `facts` can open, in luoto's order: what `up` offers, what `open`
/// picks from, and the alternatives a refusal names.
pub fn openable(facts: Option<Facts>) -> Vec<Editor> {
    profiles::editor_names()
        .filter_map(profiles::editor)
        .filter(|e| unmet(e, facts).is_none())
        .collect()
}

/// What `up` says to do next with agents and an editor: each a key, its command and what
/// stands after it. Without a terminal workspace the env can run there is no `agents:`.
pub fn offers(env: &str, facts: Option<Facts>) -> Vec<(&'static str, String, String)> {
    let (in_env, editors): (Vec<_>, Vec<_>) = openable(facts).into_iter().partition(Editor::in_env);
    let names = |es: &[Editor]| {
        es.iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>()
            .join("|")
    };
    let mut out = Vec::new();
    if !in_env.is_empty() {
        out.push((
            "agents:",
            format!("luoto open -e {env} --with {}", names(&in_env)),
            String::new(),
        ));
    }
    out.push((
        "editor:",
        format!("luoto open -e {env}"),
        format!("   (or --with {})", names(&editors)),
    ));
    out
}

/// Why `editor` can't open `env`, which lacks `missing`, and what can instead.
pub fn refusal(
    editor: &Editor,
    missing: Requirement,
    facts: Facts,
    env: &str,
    configured: bool,
) -> String {
    let name = &editor.name;
    let (needs, has) = match missing {
        Requirement::GitRepo => (
            "/workspace to be one git repository",
            match facts.repos {
                0 => "this env's isn't one".to_string(),
                1 => "this env's holds 1 repo in a folder".to_string(),
                n => format!("this env's holds {n} repos"),
            },
        ),
    };
    let others: Vec<String> = openable(Some(facts))
        .into_iter()
        .filter(|e| e.in_env() == editor.in_env())
        .map(|e| e.name)
        .collect();
    // Not asked for here: say where it came from.
    let mut text = if configured {
        format!("`editor` in config.toml names {name}, which needs {needs}; {has}")
    } else {
        format!("{name} needs {needs}; {has}")
    };
    if let Some((first, rest)) = others.split_first() {
        text.push_str(&format!(": `luoto open -e {env} --with {first}`"));
        if !rest.is_empty() {
            text.push_str(&format!(" (or {})", rest.join(", ")));
        }
        text.push_str(" opens without one");
    }
    if missing == Requirement::GitRepo && facts.repos > 0 {
        text.push_str(&format!(
            ", or start {name} in one repo from `luoto shell -e {env}`"
        ));
    }
    text
}

/// The editor to open: `--with`, then `editor` in config.toml, then the first installed one
/// the env can open (`facts`, read only when an editor requires something).
fn pick_editor(ctx: &Ctx, with: Option<&str>, facts: &dyn Fn() -> Option<Facts>) -> Result<Editor> {
    let name = match with
        .map(str::to_string)
        .or_else(|| ctx.global.editor.clone())
    {
        Some(n) => n,
        // An editor on this machine; a terminal workspace in the env only when asked for.
        None => profiles::editor_names()
            .filter_map(profiles::editor)
            .find(|e| {
                !e.in_env()
                    && e.launch.first().is_some_and(|p| on_path(p))
                    && (e.requires.is_empty() || unmet(e, facts()).is_none())
            })
            .map_or_else(|| "ssh".to_string(), |e| e.name),
    };
    profiles::editor(&name).with_context(|| {
        format!(
            "unknown editor `{name}` (known: {})",
            profiles::editor_names().collect::<Vec<_>>().join(", ")
        )
    })
}

/// How long an editor tool's install in the env has the access it needs.
pub const TOOL_INSTALL_FOR: chrono::TimeDelta = chrono::TimeDelta::minutes(15);

/// Install `tool` in the env with mise unless it has it: the presets that serve it open for the
/// install only (as for toolchains), and it runs as the env's user, on its login PATH.
fn ensure_tool(
    ctx: &Ctx,
    env: &str,
    user: &str,
    tool: &luoto_shared::profiles::EditorTool,
) -> Result<()> {
    let dev = names::dev(env);
    let program = crate::text::sh_quote(&tool.program);
    if ctx
        .rt
        .exec_sh(&dev, user, &format!("command -v {program} >/dev/null"))
    {
        return Ok(());
    }
    let cfg = crate::config::EnvFile::load(&ctx.paths, env)?.cfg;
    let presets = crate::deps::install_presets([tool.mise.as_str()], &cfg.presets);
    let rules = crate::deps::install_rules(&presets, &[]);
    let install = format!("mise use -g --yes {}", crate::text::sh_quote(&tool.mise));
    let args = crate::runtime::exec(&dev).user(user).login_sh(&install);
    let note = format!("installing {} in `{env}`", tool.program);
    let status = crate::progress::step(&note, || {
        crate::sync::with_grants(ctx, env, &rules, TOOL_INSTALL_FOR, &note, || {
            crate::progress::tool(&ctx.rt, &args, &|_| {})
        })
    })??;
    if !status.success() {
        bail!(
            "{} didn't install in `{env}`; `luoto egress -e {env}` shows what the gate refused",
            tool.program
        );
    }
    Ok(())
}

/// Open the env in an editor over SSH: the editor's window runs on the host; its language
/// servers, extensions, tasks and terminals run in the sandbox.
pub fn open(name: &str, with: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let started = started(&ctx, name)?;
    if !ssh::authorize(&ctx, name)? {
        bail!(
            "the env image has no OpenSSH server (/usr/sbin/sshd); install openssh-server in the image"
        );
    }
    let config = ssh::write_config(&ctx)?;
    if !ssh::include_present(&ctx.paths) {
        bail!(
            "editors find envs through ~/.ssh/config, which doesn't include luoto's. {}",
            ssh::include_hint(&ctx)
        );
    }
    if ssh::include_late(&ctx.paths) {
        crate::progress::warn(&format!(
            "~/.ssh/config includes luoto's after a `Host` or `Match` block, whose settings \
             (`ForwardAgent yes` would hand the env your SSH agent) then apply to envs: move \
             `{}` above the first block",
            ssh::include_line(&ctx.paths)
        ));
    }
    let host = names::dev(name);
    let user =
        EnvState::load(&ctx.paths, name)?.map_or_else(|| "dev".into(), |s| s.login().to_string());
    let read = std::cell::OnceCell::new();
    let facts = || *read.get_or_init(|| Facts::of(&ctx, name, &user));
    let editor = pick_editor(&ctx, with, &facts)?;
    // Before anything is installed or attached to.
    if !editor.requires.is_empty()
        && let Some(found) = facts()
        && let Some(missing) = unmet(&editor, Some(found))
    {
        let configured = with.is_none() && ctx.global.editor.is_some();
        bail!("{}", refusal(&editor, missing, found, name, configured));
    }
    let fill = |s: &str| {
        s.replace("{host}", &host)
            .replace("{user}", &user)
            .replace("{path}", "/workspace")
    };
    if let Some(setting) = &editor.setting
        && let Some(file) = settings_file(setting)
    {
        // However the file is spaced: `"…": false` as `"…":false`.
        let bare = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        let want = bare(&fill(&setting.contains));
        let has = || std::fs::read_to_string(&file).is_ok_and(|t| bare(&t).contains(&want));
        if !has() {
            let snippet: Vec<String> = fill(&setting.snippet)
                .lines()
                .map(|l| format!("    {l}"))
                .collect();
            println!(
                "One-time setup: add this to {} {}.\n\n{}\n",
                ssh::tilde(&file),
                setting.why,
                snippet.join("\n")
            );
            // The editor's window would come up in front of this, and fail there without it.
            if crate::prompt::interactive() {
                let shown = editor.description.split(',').next().unwrap_or(&editor.name);
                loop {
                    match crate::wizard::editor_setting(shown)? {
                        Some(true) if has() => break,
                        Some(true) => crate::progress::warn(&format!(
                            "{} doesn't have it yet",
                            ssh::tilde(&file)
                        )),
                        Some(false) => break,
                        None => bail!(
                            "nothing opened: once the setting is in, `luoto open -e {name} --with {}` \
                             opens {shown}",
                            editor.name
                        ),
                    }
                }
            }
        }
    }
    // What attaches a terminal over SSH sends its name along.
    let term = (editor.launch.is_empty() || editor.in_env())
        .then(|| crate::terminfo::term_for(&ctx, name, &user, &started));
    if editor.launch.is_empty() {
        out!(
            "Connect to SSH host `{host}` as `{user}` and open /workspace \
             (the host entry is in {}).",
            config.display()
        );
        let here = std::env::var("TERM").ok();
        if let Some(note) = term
            .as_deref()
            .and_then(|got| crate::terminfo::ssh_note(here.as_deref(), got))
        {
            out_text!("{note}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(tool) = &editor.tool {
        ensure_tool(&ctx, name, &user, tool)?;
    }
    if let Some(hint) = &editor.hint {
        out_text!("{hint}");
    }
    let mut argv: Vec<String> = editor.launch.iter().map(|a| fill(a)).collect();
    if cfg!(windows)
        && let Some(w) = &editor.windows_program
    {
        argv[0] = w.clone();
    }
    let mut launch = std::process::Command::new(&argv[0]);
    launch.args(&argv[1..]);
    if let Some(term) = &term {
        launch.env("TERM", term);
    }
    match launch.status() {
        Ok(s) if s.success() => Ok(ExitCode::SUCCESS),
        // It ran in the env and said why it stopped there.
        Ok(_) if editor.in_env() => Ok(ExitCode::FAILURE),
        _ => {
            bail!(
                "could not start `{}`: install its command-line launcher, or run `{}`",
                argv[0],
                argv.join(" ")
            )
        }
    }
}

/// What an SSH session runs, as sshd's `ForceCommand`, by the rule [`LOGIN`] keeps for `exec`:
/// what a tool sends, a command (a subsystem's too, sftp) or a script on stdin, runs in a
/// POSIX login shell (bash, else sh), whatever the dev user's shell is; that shell is for a
/// terminal only. Tools write POSIX for the remote side (VS Code and Cursor send their setup
/// to the login shell), and fish, the env's shell when it is this machine's, can't read it.
/// An image whose sshd serves sftp in-process (`internal-sftp`) gets its `sftp-server` program
/// instead, which a shell can run. sshd runs this through the user's shell, so it is one
/// single-quoted word, the same in fish and sh, and needs no file in the env.
pub const SSH_SESSION: &str = "sh -c 'case $SSH_ORIGINAL_COMMAND in internal-sftp*) for s in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server /usr/libexec/sftp-server; do [ -x $s ] && exec $s; done ;; esac; if [ -n \"$SSH_ORIGINAL_COMMAND\" ]; then set -- -lc \"$SSH_ORIGINAL_COMMAND\"; elif [ -n \"$SSH_TTY\" ]; then exec \"$SHELL\" -l; else set -- -l; fi; if command -v bash >/dev/null; then exec bash \"$@\"; else exec sh \"$@\"; fi'";

/// SSH transport over `exec -i … sshd -i`. Remote-to-local forwarding (a path out of the
/// sandbox) is refused server-side; agent and X11 forwarding are off. sshd's own log is
/// dropped; an env whose helper is older than this luoto is said on stderr, which ssh shows.
pub fn ssh_proxy(name: &str) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let args = exec(&names::dev(name)).stdin().user("0").argv([
        "/usr/sbin/sshd",
        "-i",
        "-e",
        "-o",
        "AllowAgentForwarding=no",
        "-o",
        "X11Forwarding=no",
        "-o",
        "PermitTunnel=no",
        "-o",
        "AllowTcpForwarding=local",
        "-o",
        "AllowStreamLocalForwarding=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        &format!("ForceCommand={SSH_SESSION}"),
    ]);
    let mut child = ctx
        .rt
        .command()
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().map(crate::runtime::StderrHead::read);
    let status = child.wait()?;
    if !status.success()
        && let Some(Ok(said)) = stderr.map(|s| s.kept(std::time::Duration::from_secs(1)))
        && let Some(older) = ctx.rt.older_helper_said(&args, &said)
    {
        return Err(older.into());
    }
    Ok(if status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Forward one port by hand, e.g. to another local port (`luoto forward 8080:5173`); the
/// watcher already forwards each port an env listens on to the same port here.
pub fn forward(name: &str, spec: &str, open_browser: bool) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    ensure_running(&ctx, name)?;
    let (local, env_port) = crate::ports::parse_spec(spec)?;
    let _forward = crate::ports::Forward::start(&ctx.rt, &names::dev(name), local, env_port)
        .with_context(|| {
            format!("pick another local port: `luoto forward -e {name} <local>:{env_port}`")
        })?;
    let url = format!("http://localhost:{local}");
    out!("{url} → port {env_port} in `{name}` (Ctrl-C stops)");
    if open_browser {
        let _ = open::that(&url);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCHPAD: Facts = Facts {
        git_repo: false,
        repos: 3,
    };
    const REPO: Facts = Facts {
        git_repo: true,
        repos: 0,
    };

    #[test]
    fn an_envs_facts_are_read_from_what_its_check_prints() {
        assert_eq!(Facts::read("true\n0\n"), REPO);
        assert_eq!(Facts::read("       3\n"), LAUNCHPAD);
        // A bare repository says `false`; nothing printed is nothing known to be there.
        assert!(!Facts::read("false\n1\n").git_repo);
        assert_eq!(
            Facts::read(""),
            Facts {
                git_repo: false,
                repos: 0
            }
        );
    }

    #[test]
    fn an_env_is_offered_only_the_editors_whose_requirements_it_meets() {
        let names =
            |facts| -> Vec<String> { openable(facts).into_iter().map(|e| e.name).collect() };
        let all: Vec<String> = profiles::editor_names().map(str::to_string).collect();
        assert_eq!(names(Some(REPO)), all);
        // Unknown facts hold nothing against an editor.
        assert_eq!(names(None), all);
        let launchpad = names(Some(LAUNCHPAD));
        assert!(!launchpad.contains(&"claude-squad".to_string()));
        assert_eq!(launchpad.len(), all.len() - 1);

        let squad = profiles::editor("claude-squad").unwrap();
        assert_eq!(unmet(&squad, Some(LAUNCHPAD)), Some(Requirement::GitRepo));
        assert_eq!(unmet(&squad, Some(REPO)), None);
        assert_eq!(unmet(&squad, None), None);
        assert_eq!(
            unmet(&profiles::editor("herdr").unwrap(), Some(LAUNCHPAD)),
            None
        );
    }

    #[test]
    fn up_offers_a_launchpad_no_editor_that_needs_one_repository() {
        assert_eq!(
            offers("web", Some(REPO)),
            [
                (
                    "agents:",
                    "luoto open -e web --with herdr|zellij|tmux|claude-squad".to_string(),
                    String::new()
                ),
                (
                    "editor:",
                    "luoto open -e web".to_string(),
                    "   (or --with zed|code|cursor|ssh)".to_string()
                ),
            ]
        );
        let launchpad = offers("web", Some(LAUNCHPAD));
        assert_eq!(launchpad[0].1, "luoto open -e web --with herdr|zellij|tmux");
        assert_eq!(launchpad[1], offers("web", Some(REPO))[1]);
    }

    #[test]
    fn a_refused_editor_from_config_toml_is_said_to_come_from_there() {
        let squad = profiles::editor("claude-squad").unwrap();
        let text = refusal(&squad, Requirement::GitRepo, LAUNCHPAD, "web", true);
        assert!(text.starts_with(
            "`editor` in config.toml names claude-squad, which needs /workspace to be one git \
             repository; this env's holds 3 repos: "
        ));
    }

    #[test]
    fn an_editor_that_cant_open_says_what_it_needs_and_what_opens_instead() {
        let squad = profiles::editor("claude-squad").unwrap();
        assert_eq!(
            refusal(&squad, Requirement::GitRepo, LAUNCHPAD, "web", false),
            "claude-squad needs /workspace to be one git repository; this env's holds 3 repos: \
             `luoto open -e web --with herdr` (or zellij, tmux) opens without one, or start \
             claude-squad in one repo from `luoto shell -e web`"
        );
        // A folder that is no repository and holds none: nowhere to start it.
        let plain = Facts {
            git_repo: false,
            repos: 0,
        };
        assert_eq!(
            refusal(&squad, Requirement::GitRepo, plain, "web", false),
            "claude-squad needs /workspace to be one git repository; this env's isn't one: \
             `luoto open -e web --with herdr` (or zellij, tmux) opens without one"
        );
    }

    /// What a session runs, by what it asked for: `fish` stands in for the dev user's shell.
    #[cfg(unix)]
    #[test]
    fn an_ssh_session_runs_what_tools_send_in_bash_and_the_users_shell_on_a_terminal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\necho {name} \"$@\"\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let shell = fake("fish");
        fake("bash");
        std::os::unix::fs::symlink("/bin/sh", dir.path().join("sh")).unwrap();
        let run = |vars: &[(&str, &str)]| {
            let mut c = std::process::Command::new("/bin/sh");
            c.args(["-c", SSH_SESSION])
                .env_clear()
                .env("PATH", dir.path())
                .env("SHELL", &shell);
            for (k, v) in vars {
                c.env(k, v);
            }
            String::from_utf8(c.output().unwrap().stdout)
                .unwrap()
                .trim()
                .to_string()
        };
        assert_eq!(
            run(&[("SSH_ORIGINAL_COMMAND", "uname -a")]),
            "bash -lc uname -a"
        );
        assert_eq!(run(&[("SSH_TTY", "/dev/pts/0")]), "fish -l");
        // VS Code's way: no command, no terminal, a script on stdin.
        assert_eq!(run(&[]), "bash -l");
        // sftp served in-process by the image's sshd: its program instead, which a shell runs.
        assert!(SSH_SESSION.contains("internal-sftp*) for s in /usr/lib/openssh/sftp-server"));
        // One word to sshd and to the user's shell: nothing fish reads differently in quotes.
        let inner = SSH_SESSION
            .strip_prefix("sh -c '")
            .unwrap()
            .strip_suffix('\'')
            .unwrap();
        assert!(!inner.contains(['\'', '\\']), "{inner}");
    }
}

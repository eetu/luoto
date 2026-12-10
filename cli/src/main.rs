//! Supply-chain-safe dev sandboxes. Every dev tool runs in a container whose only
//! way out is a policy gate you control; secrets stay in a vault outside the sandbox.

// First: its `out!` and `err!` are in scope for the modules after it.
#[macro_use]
mod style;
mod agents;
mod archive;
mod args;
mod autopull;
mod azure;
mod azure_identity;
mod base;
mod baseline;
mod ca;
mod commands;
mod compile;
mod complete;
mod config;
mod connect;
mod credentials;
mod ctl;
mod deps;
mod detect;
mod disk;
#[cfg(test)]
mod doc_tests;
mod egress;
mod env;
mod events;
mod feeds;
mod fileserver;
mod format;
mod from_luoto;
mod history;
#[cfg(unix)]
mod hostdial;
mod idle;
mod init;
mod installs;
mod library;
mod liverelay;
mod logs;
mod machine;
mod mounts;
mod names;
mod needs;
mod notify;
mod origins;
mod packages;
mod paths;
mod personal;
mod ports;
mod progress;
mod project;
mod prompt;
mod provision;
mod prune;
mod push;
mod reads;
mod release;
mod report;
mod repos;
mod rules;
mod runtime;
mod secrets;
mod servers;
mod setup;
mod shares;
mod splash;
mod ssh;
mod state;
mod sync;
mod terminal;
mod terminfo;
mod text;
mod transfer;
mod trust;
#[cfg(unix)]
mod tunlink;
mod ui;
mod uninstall;
mod upgrade;
mod used;
mod vars;
mod watch;
mod wizard;
mod workspace;

use std::io::IsTerminal;
use std::process::ExitCode;

use anyhow::Result;
use args::{
    AgentCmd, Cli, Cmd, ConfigCmd, EgressCmd, EnvArg, FeedCmd, GroupEnv, OnOff, ProjectCmd,
    RepoCmd, ServerCmd, ShareCmd, VarCmd, VaultCmd,
};
use clap::{CommandFactory, Parser};
use clap_complete::CompleteEnv;
use commands as c;

/// Windows hands a new process every handle its parent marked inheritable, not only those
/// named for it: this process's own output, left so, would keep a caller's pipe open as long as
/// the watcher it started runs. A child given this output (`Stdio::inherit`) gets a copy of its
/// own.
#[cfg(windows)]
fn keep_own_handles() {
    use windows_sys::Win32::Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: takes a constant, can't fail.
        let h = unsafe { GetStdHandle(which) };
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            // SAFETY: a handle of this process; a failure leaves it as it was.
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    keep_own_handles();
    // `COMPLETE=<shell> umpio` prints the shell hook; the hook calls back here to complete.
    // The hook calls `umpio` (`umpio-dev` for a source build, `just link-dev`) from PATH, not
    // argv[0], which in Homebrew is a versioned path.
    CompleteEnv::with_factory(Cli::command)
        .completer(names::instance())
        .complete();
    let cli = Cli::parse();
    if cli.verbose {
        progress::set_verbose();
    }
    prompt::theme();
    let ran = from_luoto::first(&cli.cmd).and_then(|()| run(cli.cmd));
    format::say_pending();
    match ran {
        Ok(code) => code,
        Err(e) => {
            let msg = text::lines(&format!("{e:#}"));
            let style = style::err();
            let shown = style.commands(&text::hang(style::ERROR_LABEL, &msg, text::columns()));
            let shown = shown.strip_prefix(style::ERROR_LABEL).unwrap_or(&shown);
            eprintln!("{}{shown}", style.error(style::ERROR_LABEL));
            ExitCode::FAILURE
        }
    }
}

/// Whether `cmd` first sees to pulls a crash left cut short or owed (`autopull::attend`):
/// not the watcher and `recover` (they do the pulling), nor commands that act on no env or
/// whose output is someone else's stream, nor those that start or stop an env or change
/// whether it pulls, which settle what is owed to it themselves.
fn attends(cmd: &Cmd) -> bool {
    !matches!(
        cmd,
        Cmd::Watch
            | Cmd::Recover
            | Cmd::SshProxy { .. }
            | Cmd::Setup(_)
            | Cmd::Doctor { .. }
            | Cmd::Upgrade { .. }
            | Cmd::Uninstall { .. }
            | Cmd::Logs { .. }
            | Cmd::Up { .. }
            | Cmd::Down { .. }
            | Cmd::Run { .. }
            | Cmd::Pull {
                on_stop: Some(_),
                ..
            }
    )
}

fn run(cmd: Cmd) -> Result<ExitCode> {
    let paths = paths::Paths::get()?;
    if attends(&cmd) {
        autopull::attend(&paths);
    }
    let env = |given: Option<String>| workspace::resolve(&paths, given.as_deref());
    match cmd {
        Cmd::Setup(o) => setup::setup(o),
        Cmd::Doctor {
            report,
            network,
            fix,
        } => setup::doctor(report, network, fix),
        Cmd::Upgrade { check } => upgrade::upgrade(check),
        Cmd::Uninstall { yes } => uninstall::uninstall(yes),
        Cmd::Prune {
            yes,
            envs: true,
            older_than,
            matching,
            with_work,
        } => prune::envs(prune::Opts {
            older_than,
            matching,
            with_work,
            yes,
        }),
        Cmd::Prune { yes, .. } => disk::prune(yes),
        Cmd::Ui { port, no_open } => ui::serve(port, !no_open),
        Cmd::Init(o) => init::init(o),
        Cmd::Up {
            all: true,
            no_selftest,
            recreate,
            quiet,
            ..
        } => c::up_all(!no_selftest, recreate, quiet),
        Cmd::Up {
            e,
            all: false,
            no_selftest,
            recreate,
            quiet,
        } => up_or_init(e, no_selftest, recreate, quiet, &env),
        Cmd::Down { all: true, .. } => c::down_all(),
        Cmd::Down {
            e,
            all: false,
            idle,
        } => c::down(&env(e.env)?, idle),
        Cmd::Rm { e, yes } => c::rm(&env(e.env)?, yes),
        Cmd::ResetHome { e, yes } => c::reset_home(&env(e.env)?, yes),
        Cmd::Export {
            e,
            file,
            no_home,
            yes,
        } => transfer::export(&env(e.env)?, file.as_deref(), no_home, yes),
        Cmd::Import { file, name, yes } => transfer::import(&file, name.as_deref(), yes),
        Cmd::List { size, json } => c::list(size, json),
        Cmd::Status {
            e,
            json,
            policy_json,
            size,
        } => {
            let shape = match (json, policy_json) {
                (true, _) => c::StatusAs::Json,
                (_, true) => c::StatusAs::PolicyJson,
                _ => c::StatusAs::Text,
            };
            c::status(&env(e.env)?, shape, size)
        }
        Cmd::Installs { e, json } => c::installs(&env(e.env)?, json),
        Cmd::Edit { e } => c::edit(&env(e.env)?),
        Cmd::Config {
            action: ConfigCmd::Show { e, origin, json },
        } => c::config_show(&env(e.env)?, origin, json),
        Cmd::Project { e, action } => project_cmd(env(e.env)?, action),
        Cmd::Shell { e, cmd } => connect::shell(&env(e.env)?, &cmd),
        Cmd::Open { e, editor, with } => connect::open(&env(e.env)?, editor.or(with).as_deref()),
        Cmd::Forward { e, port, open } => connect::forward(&env(e.env)?, &port, open),
        Cmd::Run {
            e,
            agent,
            prompt,
            prompt_file,
            output,
            timeout,
            down,
            rm,
            yes,
            pull,
            dangerously_pull,
            pull_report,
            args,
        } => {
            let prompt = run_prompt(prompt, prompt_file)?;
            agents::headless(
                &env(e.env)?,
                &agent,
                &prompt,
                &args,
                output.as_deref(),
                timeout.as_deref(),
                agents::Finish {
                    end: agents::End::of(down, rm, yes),
                    pull: agents::RunPull {
                        reviewed: pull,
                        unattended: dangerously_pull,
                        report: pull_report,
                    },
                },
            )
        }
        Cmd::Agent { e, action } => agent_cmd(e, action, &env),
        Cmd::Repo { e, action } => repo_cmd(env(e.env)?, action),
        Cmd::Feed { e, action } => feed_cmd(env(e.env)?, action),
        Cmd::Server { e, action } => server_cmd(env(e.env)?, action),
        Cmd::Share { e, action } => share_cmd(env(e.env)?, action),
        Cmd::Var { e, action } => var_cmd(env(e.env)?, action),
        Cmd::Pull {
            e,
            on_stop: Some(on),
            ..
        } => c::pull_on_stop(&env(e.env)?, on == OnOff::On),
        Cmd::Sudo { e, state } => c::sudo(&env(e.env)?, state == OnOff::On),
        Cmd::Pull {
            e,
            to,
            repo,
            include_risky,
            include_git,
            overwrite,
            yes,
            on_stop: None,
        } => c::pull(
            &env(e.env)?,
            c::PullOpts {
                to: to.as_deref(),
                repo: repo.as_deref(),
                include_risky,
                include_git,
                overwrite,
                yes,
            },
        ),
        Cmd::Allow { e, o } => c::allow(&env(e.env)?, o),
        Cmd::Revoke { e, rule } => c::revoke(&env(e.env)?, &rule),
        Cmd::Requests {
            env: named,
            follow,
            json,
        } => {
            // No env named: every env's requests.
            let picked = named.map(|n| env(Some(n))).transpose()?;
            c::requests(picked.as_deref(), follow, json)
        }
        Cmd::Approve {
            e,
            id,
            window,
            read,
            methods,
            paths,
            host,
            inspect,
            private,
            yes,
            force,
            install_hosts,
        } => {
            let narrow = shared::api::Narrowing {
                read,
                methods,
                paths,
                host,
                inspect,
            };
            let how = c::Approval {
                private,
                yes,
                force,
            };
            c::approve(
                &env(e.env)?,
                id,
                window.as_deref(),
                &narrow,
                how,
                &install_hosts,
            )
        }
        Cmd::Reject { e, id, note } => c::reject(&env(e.env)?, id, note),
        Cmd::Egress {
            e,
            action: Some(action),
            denied,
            unruled,
            since,
            follow,
            raw,
            all,
            json,
        } => {
            // The listing's own flags, before a subcommand, mean nothing to it.
            if denied || unruled || since.is_some() || follow || raw || all || json {
                anyhow::bail!(
                    "`--denied`, `--unruled`, `--since`, `--follow`, `--raw`, `--all` and \
                     `--json` are for `umpio egress` itself, not its subcommands"
                );
            }
            egress_cmd(env(e.env)?, action)
        }
        Cmd::Egress {
            e,
            action: None,
            denied,
            unruled,
            since,
            follow,
            raw,
            all,
            json,
        } => {
            let name = env(e.env)?;
            let since = since.as_deref().map(events::since).transpose()?;
            if follow || raw {
                c::logs(&name, follow, denied, all, since.as_deref())
            } else {
                let only = if unruled {
                    c::Only::Opened
                } else if denied {
                    c::Only::Denied
                } else {
                    c::Only::All
                };
                c::egress(&name, only, all, since.as_deref(), json)
            }
        }
        Cmd::Logs {
            e,
            source,
            follow,
            lines,
        } => {
            if source == logs::Source::Watcher && e.env.is_some() {
                anyhow::bail!("the watcher's log is every env's; drop `-e`");
            }
            logs::show(source, || env(e.env), follow, lines)
        }
        Cmd::Vault { action } => vault_cmd(action),
        Cmd::SshProxy { name } => connect::ssh_proxy(&name),
        Cmd::Watch => watch::watch(),
        Cmd::Recover => {
            autopull::recover(&env::Ctx::load()?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The prompt `umpio run` gives its agent: `--prompt`, `--prompt-file` or stdin.
fn run_prompt(prompt: Option<String>, prompt_file: Option<String>) -> Result<String> {
    Ok(match (prompt, prompt_file) {
        (Some(p), _) => p,
        (None, Some(f)) => std::fs::read_to_string(workspace::expand(&f))
            .map_err(|err| anyhow::anyhow!("read {f}: {err}"))?,
        (None, None) if !std::io::stdin().is_terminal() => {
            std::io::read_to_string(std::io::stdin())?
        }
        (None, None) => {
            anyhow::bail!("give the prompt: `--prompt`, `--prompt-file` or stdin")
        }
    })
}

/// `umpio up` of the env named or the folder's; a folder with none is offered `umpio init`.
fn up_or_init(
    e: EnvArg,
    no_selftest: bool,
    recreate: bool,
    quiet: bool,
    env: &impl Fn(Option<String>) -> Result<String>,
) -> Result<ExitCode> {
    let named = e.env.is_some();
    match env(e.env) {
        Ok(name) => c::up(&name, !no_selftest, recreate, quiet),
        // A folder without an env: offer to set one up (init shows it and asks first).
        Err(_) if !named && std::io::stdin().is_terminal() => {
            out!("no env for this folder yet\n");
            init::init(init::InitOpts::default())
        }
        Err(err) => Err(err),
    }
}

/// `umpio project` and its subcommands.
fn project_cmd(name: String, action: Option<ProjectCmd>) -> Result<ExitCode> {
    match action {
        None => c::project(&name, None, false, false),
        Some(ProjectCmd::Apply { yes, from_folder }) => {
            let take = if from_folder {
                project::Take::Folder
            } else {
                project::Take::Newer
            };
            c::project(&name, Some(take), false, yes)
        }
        Some(ProjectCmd::Ignore) => c::project(&name, None, true, false),
        Some(ProjectCmd::Needs) => c::project_needs(&name),
        Some(ProjectCmd::Suggest { write, overwrite }) => {
            c::project_suggest(&name, write, overwrite)
        }
    }
}

/// `umpio agent` and its subcommands.
fn agent_cmd(
    e: GroupEnv,
    action: Option<AgentCmd>,
    env: &impl Fn(Option<String>) -> Result<String>,
) -> Result<ExitCode> {
    let action = action.unwrap_or(AgentCmd::List { available: false });
    if let AgentCmd::List { available: true } = action {
        if e.env.is_some() {
            anyhow::bail!("`umpio agent list --available` lists every env's; drop `-e`");
        }
        return agents::available();
    }
    let name = env(e.env)?;
    match action {
        AgentCmd::List { .. } => agents::list(&name),
        AgentCmd::Add { agent, credential } => agents::add(&name, &agent, credential.as_deref()),
        AgentCmd::Run { agent, yolo, args } => agents::run(&name, &agent, yolo, &args),
        AgentCmd::Auth { agent, credential } => agents::auth(&name, &agent, credential.as_deref()),
        AgentCmd::Rm { agent } => agents::rm(&name, &agent),
    }
}

/// `umpio repo` and its subcommands.
fn repo_cmd(name: String, action: Option<RepoCmd>) -> Result<ExitCode> {
    match action.unwrap_or(RepoCmd::List) {
        RepoCmd::List => repos::list(&name),
        RepoCmd::Add {
            source,
            name: repo,
            branch,
            inside,
            access,
        } => repos::add(
            &name,
            &source,
            repo.as_deref(),
            branch.as_deref(),
            inside,
            &access,
        ),
        RepoCmd::Rm { name: repo } => repos::rm(&name, &repo),
        RepoCmd::Auth { repo, access } => repos::auth(&name, &repo, &access),
    }
}

/// `umpio feed` and its subcommands.
fn feed_cmd(name: String, action: Option<FeedCmd>) -> Result<ExitCode> {
    match action.unwrap_or(FeedCmd::List) {
        FeedCmd::List => feeds::list(&name),
        FeedCmd::Add {
            feed,
            token,
            ca,
            storage_host,
        } => feeds::add(&name, &feed, token.as_deref(), ca.as_deref(), &storage_host),
        FeedCmd::Rm { feed } => feeds::rm(&name, &feed),
    }
}

/// `umpio server` and its subcommands.
fn server_cmd(name: String, action: Option<ServerCmd>) -> Result<ExitCode> {
    match action.unwrap_or(ServerCmd::List) {
        ServerCmd::List => servers::list(&name),
        ServerCmd::Add {
            url,
            name: server,
            api,
            paths,
            methods,
            token,
            header,
            param,
            ws,
            placeholder_env,
            private,
        } => servers::add(
            &name,
            servers::Add {
                url,
                name: server,
                api,
                paths,
                methods,
                token,
                header,
                param,
                ws,
                placeholder_env,
                private,
            },
        ),
        ServerCmd::Rm { name: server } => servers::rm(&name, &server),
    }
}

/// `umpio share` and its subcommands.
fn share_cmd(name: String, action: Option<ShareCmd>) -> Result<ExitCode> {
    match action.unwrap_or(ShareCmd::List) {
        ShareCmd::List => shares::list(&name),
        ShareCmd::Add {
            from,
            name: share,
            include,
            exclude,
            mount,
        } => shares::add(&name, &from, share.as_deref(), &include, &exclude, mount),
        ShareCmd::Sync { name: share } => shares::rescan(&name, share.as_deref()),
        ShareCmd::Rm { name: share } => shares::rm(&name, &share),
    }
}

/// `umpio var` and its subcommands.
fn var_cmd(name: String, action: Option<VarCmd>) -> Result<ExitCode> {
    match action.unwrap_or(VarCmd::List) {
        VarCmd::List => vars::list(&name),
        VarCmd::Set { var, reference } => vars::set_cmd(&name, &var, reference.as_deref()),
        VarCmd::Rm { name: var } => vars::rm_cmd(&name, &var),
    }
}

/// `umpio egress open|close|keep`.
fn egress_cmd(name: String, action: EgressCmd) -> Result<ExitCode> {
    match action {
        EgressCmd::Open { window } => c::egress_open(&name, window.as_deref()),
        EgressCmd::Close => c::egress_close(&name),
        EgressCmd::Keep { since, yes } => {
            let since = since.as_deref().map(events::since).transpose()?;
            c::egress_keep(&name, since.as_deref(), yes)
        }
    }
}

/// `umpio vault` and its subcommands.
fn vault_cmd(action: Option<VaultCmd>) -> Result<ExitCode> {
    match action.unwrap_or(VaultCmd::Status) {
        VaultCmd::Status => c::vault_status(),
        VaultCmd::Unlock => c::unlock(),
        VaultCmd::Lock => c::lock(),
        VaultCmd::Reload { env: named } => c::reload(named.as_deref()),
    }
}

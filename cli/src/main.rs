//! luoto — supply-chain-safe dev sandboxes. Every dev tool runs in a container whose only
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
mod format;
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
    AgentCmd, Cli, Cmd, ConfigCmd, EgressCmd, FeedCmd, OnOff, ProjectCmd, RepoCmd, ServerCmd,
    ShareCmd, VarCmd, VaultCmd,
};
use clap::{CommandFactory, Parser};
use clap_complete::CompleteEnv;

fn main() -> ExitCode {
    // `COMPLETE=<shell> luoto` prints the shell hook; the hook calls back here to complete.
    // The hook calls `luoto` (`luoto-dev` for a source build, `just link-dev`) from PATH, not
    // argv[0], which in Homebrew is a versioned path.
    CompleteEnv::with_factory(Cli::command)
        .completer(names::instance())
        .complete();
    let cli = Cli::parse();
    if cli.verbose {
        progress::set_verbose();
    }
    prompt::theme();
    let ran = run(cli.cmd);
    format::say_pending();
    match ran {
        Ok(code) => code,
        Err(e) => {
            let msg = text::lines(&format!("{e:#}"));
            let style = style::err();
            let shown = style.commands(&text::hang("luoto: ", &msg, text::columns()));
            let shown = shown.strip_prefix("luoto: ").unwrap_or(&shown);
            eprintln!("{}{shown}", style.error("luoto: "));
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
    use commands as c;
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
        } => {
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
        Cmd::Project { e, action } => {
            let name = env(e.env)?;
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
            let prompt = match (prompt, prompt_file) {
                (Some(p), _) => p,
                (None, Some(f)) => std::fs::read_to_string(workspace::expand(&f))
                    .map_err(|err| anyhow::anyhow!("read {f}: {err}"))?,
                (None, None) if !std::io::stdin().is_terminal() => {
                    std::io::read_to_string(std::io::stdin())?
                }
                (None, None) => {
                    anyhow::bail!("give the prompt: `--prompt`, `--prompt-file` or stdin")
                }
            };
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
        Cmd::Agent { e, action } => {
            let action = action.unwrap_or(AgentCmd::List { available: false });
            if let AgentCmd::List { available: true } = action {
                if e.env.is_some() {
                    anyhow::bail!("`luoto agent list --available` lists every env's; drop `-e`");
                }
                return agents::available();
            }
            let name = env(e.env)?;
            match action {
                AgentCmd::List { .. } => agents::list(&name),
                AgentCmd::Add { agent, credential } => {
                    agents::add(&name, &agent, credential.as_deref())
                }
                AgentCmd::Run { agent, yolo, args } => agents::run(&name, &agent, yolo, &args),
                AgentCmd::Auth { agent, credential } => {
                    agents::auth(&name, &agent, credential.as_deref())
                }
                AgentCmd::Rm { agent } => agents::rm(&name, &agent),
            }
        }
        Cmd::Repo { e, action } => {
            let name = env(e.env)?;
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
        Cmd::Feed { e, action } => {
            let name = env(e.env)?;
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
        Cmd::Server { e, action } => {
            let name = env(e.env)?;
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
        Cmd::Share { e, action } => {
            let name = env(e.env)?;
            match action.unwrap_or(ShareCmd::List) {
                ShareCmd::List => shares::list(&name),
                ShareCmd::Add {
                    from,
                    name: share,
                    include,
                    exclude,
                } => shares::add(&name, &from, share.as_deref(), &include, &exclude),
                ShareCmd::Sync { name: share } => shares::rescan(&name, share.as_deref()),
                ShareCmd::Rm { name: share } => shares::rm(&name, &share),
            }
        }
        Cmd::Var { e, action } => {
            let name = env(e.env)?;
            match action.unwrap_or(VarCmd::List) {
                VarCmd::List => vars::list(&name),
                VarCmd::Set { var, reference } => vars::set_cmd(&name, &var, reference.as_deref()),
                VarCmd::Rm { name: var } => vars::rm_cmd(&name, &var),
            }
        }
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
            let narrow = luoto_shared::api::Narrowing {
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
                     `--json` are for `luoto egress` itself, not its subcommands"
                );
            }
            let name = env(e.env)?;
            match action {
                EgressCmd::Open { window } => c::egress_open(&name, window.as_deref()),
                EgressCmd::Close => c::egress_close(&name),
                EgressCmd::Keep { since, yes } => {
                    let since = since.as_deref().map(events::since).transpose()?;
                    c::egress_keep(&name, since.as_deref(), yes)
                }
            }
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
        Cmd::Vault { action } => match action.unwrap_or(VaultCmd::Status) {
            VaultCmd::Status => c::vault_status(),
            VaultCmd::Unlock => c::unlock(),
            VaultCmd::Lock => c::lock(),
            VaultCmd::Reload { env: named } => c::reload(named.as_deref()),
        },
        Cmd::SshProxy { name } => connect::ssh_proxy(&name),
        Cmd::Watch => watch::watch(),
        Cmd::Recover => {
            autopull::recover(&env::Ctx::load()?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

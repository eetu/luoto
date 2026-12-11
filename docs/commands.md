# Commands

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

Commands act on the env of the current folder; `-e NAME` picks another. Like every option, it
goes anywhere after the command: `umpio status -e web`, `umpio repo -e web add ./api`.
An env cloned from a remote has no folder here, so it always takes `-e`.

| you want                                                                                             | run                                                                                                                                |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| an env for a folder (copied in)                                                                      | `umpio init [DIR]`                                                                                                                 |
| an env for a repository you haven't cloned, or don't trust: cloned inside, nothing on this machine   | `umpio init acme/web`<br>`umpio init git@gitlab.com:acme/web.git --branch dev`                                                     |
| related repositories beside it (a host folder, or a remote cloned in the env)                        | `umpio init --repo ~/dev/api --repo acme/web`<br>`umpio repo add acme/lib`<br>`umpio repo list`                                    |
| a new project (the folder is created)                                                                | `umpio init ~/dev/new-app`                                                                                                         |
| to review, apply or ignore the team's `umpio.toml`, or draft one from your env                       | `umpio project`<br>`umpio project apply`<br>`umpio project ignore`<br>`umpio project suggest`                                      |
| your editor, or a shell                                                                              | `umpio open`<br>`umpio open --with code`<br>`umpio shell`                                                                          |
| to see what the sandbox tried to reach                                                               | `umpio egress --since 10m`<br>`umpio egress --denied`<br>`umpio egress --follow`                                                   |
| to find what a project needs: any HTTP(S) host for a while (default 1h), then keep what it reached   | `umpio egress open --for 2h`<br>`umpio egress --unruled`<br>`umpio egress keep`<br>`umpio egress close`                               |
| to allow a host (read-only unless `--write`)                                                         | `umpio allow docs.rs --for 1h`<br>`umpio allow api.example.com --write --path '/v1/**'`<br>`umpio allow db.example.com --port 5432 --tunnel` |
| a host on your network or VPN, or one whose certificate an internal CA signed                        | `umpio allow git.corp.example --private`<br>`umpio allow nexus.corp.example --ca ~/certs/corp-ca.pem`                              |
| to see or remove rules                                                                               | `umpio status`<br>`umpio revoke <id-or-host>`                                                                                      |
| to answer access requests from inside                                                                | `umpio requests` (`--follow` waits)<br>`umpio approve 3 --for 1h`<br>`umpio approve 3 --read --path '/v1/**'`<br>`umpio reject 3`   |
| an agent (installed on first run)                                                                    | `umpio agent run claude --yolo`<br>`umpio agent list`                                                                              |
| another credential for an agent, or a login inside instead                                           | `umpio agent auth claude`                                                                                                          |
| what the env may do with a repo: fetch it if public, read it, or push                                | `umpio repo auth acme/api`                                                                                                         |
| environment variables: a plain value, or a secret the code reads                                     | `umpio var set RUST_LOG=debug`<br>`umpio var set DATABASE_URL`<br>`umpio var`                                                      |
| a private package feed (Azure DevOps, GitHub Packages, Gitea, Forgejo, GitLab)                       | `umpio feed add <feed URL>`<br>`umpio feed`                                                                                        |
| a folder of this machine or another env's, kept live (its watchers fire; nothing goes back)          | `umpio share add ~/Recordings`<br>`umpio share add -e prod pipeline`                                                               |
| a folder of this machine itself, not a copy: both ways, so only into an env you trust with it        | `umpio share add ~/dev/site --mount`<br>`umpio init ~/dev/site --mount`                                                            |
| an API on this machine the env's code calls, its token outside the env                               | `umpio server add http://localhost:9000`                                                                                           |
| a dev server in your browser                                                                         | run it: its port is forwarded to localhost here (`umpio status` lists it)<br>`umpio forward 8080:5173` (to another local port)     |
| your work out: push from the env (with a GitHub, Azure DevOps or SSH credential), or copy files back | `git push`<br>`umpio pull`                                                                                                         |
| an agent's changes in your folder when its env stops, with nobody reviewing them                     | `umpio pull --on-stop on`<br>`umpio run --dangerously-pull`                                                                        |
| image or config changes applied (volumes are kept)                                                   | `umpio up --recreate`                                                                                                              |
| a fresh home: dotfiles, shell history, agents' logins and state, toolchains (the workspace stays)    | `umpio reset-home`                                                                                                                 |
| to stop an env, or delete it with its volumes and config (your folder stays)                         | `umpio down` (`--all`: every env)<br>`umpio rm`                                                                                    |
| an env in another install (a source build's in the release) or on another machine, in one file       | `umpio export` (`--no-home`)<br>`umpio import web.umpio.tar`                                                                       |
| the env back after a reboot or an idle stop (unlocks the vault if needed)                            | `umpio up` (`--all`: every env)<br>`umpio vault unlock`                                                                            |
| a secret you rotated in your secret store, in use                                                    | `umpio vault reload` (`-e <env>` for one env's)                                                                                    |
| the gate's log, the background watcher's, or what the env's installs printed                         | `umpio logs`<br>`umpio logs watcher`<br>`umpio logs installs -f`                                                                   |
| what the env installs, whether it holds each, and why an install failed                              | `umpio installs`                                                                                                                   |
| what installs and clones print as they come, instead of a spinner                                    | `o` while one runs<br>`-v` on any command (`umpio up -v`)                                                                          |
| what each env takes on disk, and how full the disk that holds them is                                | `umpio status --size`<br>`umpio list --size`<br>`umpio doctor`                                                                     |
| the space superseded images take, back on this machine (volumes stay)                                | `umpio prune`                                                                                                                      |
| the stopped envs nobody has used for 30 days, removed (one holding work stays)                       | `umpio prune --envs` (`--older-than 7d`, `--match 'job-*'`)                                                                        |
| to check isolation and DNS, or a bug report with secrets and what identifies you taken out           | `umpio doctor`<br>`umpio doctor --report`                                                                                          |
| what a command shows, as JSON for a script (`--policy-json`: the policy the gate has)                | `umpio list --json`<br>`umpio status --json`<br>`umpio requests --json`<br>`umpio egress --json`                                   |
| to uninstall: envs, vault, images, keychain entries, config and data (the binary stays)              | `umpio uninstall`                                                                                                                  |

## Inside the sandbox

`sandbox status` shows the policy, and `sandbox request <host> --reason …` asks you for access:

- `--write` for more than reads
- a URL on another port, inspected there
- `<host>:<port>` for a tunnel
- `--ws` for websockets
- `--private` for a host on your network or VPN
- `--preset npm` for a registry's hosts at once
- `--package <name>` or `--tool <tool>@<version>` for software to keep
- `--var <NAME>=<value>` for a plain variable
- `--push <branch>` for commits that change a workflow, which you review and umpio pushes from
  your machine

Only you can approve, on the host. A new request gets a desktop notification, as do the first
denial at each host and an agent that is done or waits on you
([notifications](configuration.md#notifications)); where they are off, or on Windows, the bell
in `umpio ui` gives browser notifications for requests.

A request for a tool, approved in `umpio ui`; the env's config keeps it for every container
after:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/install-request-dark.gif">
  <img alt="umpio ui: a shell in the env lacks toilet and asks for it with sandbox request; the request is approved in the UI, the install prints in the panel's output, and back in the terminal toilet prints umpio in large letters" src="screenshots/install-request-light.gif">
</picture>

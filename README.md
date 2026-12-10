<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/umpio-dark.svg">
    <img alt="umpio: what happens in umpio stays in umpio." src="docs/logo/umpio-light.svg" width="540">
  </picture>
</p>

A sandbox for dependencies and coding agents that feels like working locally: your editor
attaches over SSH, dev servers answer at localhost and toolchains install from the project's
own files. The sandbox reaches only the hosts you allowed and keeps your tokens outside.

<p align="center">
  <img alt="umpio setup, umpio init in umpio's own folder, Claude Code adding a splash in a shell of the env, the change pulled back, and umpio setup opening with it" src="docs/casts/hello.gif" width="900">
</p>

Here the project is umpio itself, and the cast opens with its `umpio setup` as it was.
`umpio init --name pickle --agent claude` in its folder, one confirm, and Claude Code works
in the env, on a copy: it adds the jar `umpio setup` opens with. `umpio pull` brings the
change back, reviewed first, and the setup that then runs is the pulled code.

## Why

A malicious package runs with everything you have. Its install script can read `~/.ssh`,
your cloud and npm tokens and your other repos, send them anywhere, and — as worms like
Shai-Hulud did — use your GitHub token to publish itself further. Coding agents run more code,
faster, often with their permission prompts off.

umpio gives each project a sandbox where that doesn't work:

- **It sees only the project.** The project is copied in, with any folder you share (kept
  live, another env's too); your home folder, SSH keys and other repositories stay on your
  machine.
- **It reaches only what you allowed.** Every request leaves through a gate with per-host
  rules, read-only by default beyond what installs and the agent's model need. Anything else
  is blocked and shown to you, with a one-click allow.
- **Your tokens stay outside it.** Agent, GitHub, Azure DevOps and Azure tokens stay in a
  vault outside the sandbox; the gate adds them to the requests you allowed, and code inside sees
  placeholders. A git token over HTTPS clones and pushes only the repositories you named. A
  secret is inside only where you put it there: a variable the code reads, an agent you log in
  inside, what a cloud identity reads.

You keep working as usual: your editor attaches over SSH, agents run with their prompts off
because the sandbox is the boundary, and work leaves as a pull request.

A shell in the env lacks a tool and asks for it with `sandbox request`, as an agent would. You
approve it in `umpio ui` and watch it install; the env's config keeps it for every container
after:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/install-request-dark.gif">
  <img alt="umpio ui: a shell in the env lacks toilet and asks for it with sandbox request; the request is approved in the UI, the install prints in the panel's output, and back in the terminal toilet prints umpio in large letters" src="docs/screenshots/install-request-light.gif">
</picture>

> This is a personal hobby project in beta, maintained on a best-effort basis.

## Install

| platform                                     | install                                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| macOS, Linux                                 | `curl -fsSL https://raw.githubusercontent.com/umpio/umpio/main/install.sh \| sh`                   |
| macOS, Linux (Homebrew)                      | `brew install umpio/tap/umpio` (a full name trusts that formula only)                              |
| Linux, no script                             | a `.tar.gz` from [Releases](https://github.com/umpio/umpio/releases), checked against `SHA256SUMS` |
| from source                                  | `just link-dev`, then `umpio-dev setup --build` ([source builds](docs/install.md))                 |
| Windows (Scoop; not yet verified end to end) | `scoop bucket add umpio https://github.com/umpio/scoop-umpio` then `scoop install umpio`           |

Then, once:

```sh
umpio setup
```

It looks for a container runtime you have installed (Apple's `container` on macOS 26 on
Apple silicon, podman ≥ 5.2, Docker ≥ 28), asks which to use when there are several, creates
its own VM where podman needs one, and gets the images. Without one it lists them with
their install pages. Updates, tab completion and checking a download:
[Install details](docs/install.md).

## Getting started

```sh
cd ~/dev/my-app
umpio init                      # an env for this folder, from the toolchains its files name
umpio agent add claude          # installs Claude Code; asks for its credential
umpio agent run claude --yolo   # it works inside; the sandbox is the boundary
umpio open                      # your editor over SSH (or `umpio shell`)
umpio ui                        # what it reached and what was blocked; a shell in it
umpio pull                      # bring files back when you need them here
umpio down                      # stop it; `umpio up` brings it back
```

[A first session](docs/first-session.md) goes through it step by step: credentials that stay
outside the env, ports, what it reached, a pull request.

## Guides

Step by step, for a task:

| guide                                                         | when you want to                                                              |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| [Changing an env](docs/guides/changing-an-env.md)             | add a repo, fix a token, allow a host, recreate the container                 |
| [A repository you don't trust](docs/guides/untrusted-repo.md) | clone and try one with nothing of it on your machine                          |
| [Several repositories](docs/guides/multi-repo.md)             | work on more than one repo in an env, or give a team a launchpad              |
| [Headless runs](docs/guides/headless.md)                      | run an agent from a script or a schedule, and let it open pull requests       |
| [Agent settings](docs/guides/agent-settings.md)               | set an agent's model, effort and arguments, or your own settings in every env |
| [Your settings in every env](docs/guides/your-settings.md)    | bring your shell, prompt, git and editor settings into every env              |
| [Model servers](docs/guides/model-servers.md)                 | use Ollama, LM Studio, MTPLX or another server of yours beside the cloud      |
| [Servers](docs/guides/servers.md)                             | let code in an env call an API of yours, its token outside the env            |
| [Azure](docs/guides/azure.md)                                 | run `az`, terraform and the SDKs on your subscriptions                        |
| [Cloud APIs](docs/guides/cloud-apis.md)                       | use Hetzner, UpCloud, DigitalOcean or Cloudflare from an env                  |
| [Environment variables](docs/guides/env-vars.md)              | set a plain value, a secret the code reads, or a token it never sees          |
| [Private package feeds](docs/guides/package-feeds.md)         | install from a private feed, with your token outside the env                  |
| [Moving an env](docs/guides/moving-envs.md)                   | take an env to the release, or to another machine                             |

Reference:

- [Configuration](docs/configuration.md): the env's file and `config.toml`, credentials,
  rules, toolchains, shells and editors.
- [Projects and repositories](docs/projects.md): a team's `umpio.toml`, folders and remotes,
  several repositories in an env.
- [Agents](docs/agents.md): what is known of each agent (hosts, credentials, what is
  verified).
- [How it works](docs/how-it-works.md): the gate, the vault, the sandbox, platforms.
- [Install details](docs/install.md): updates, tab completion, checking a download.
- [SECURITY.md](SECURITY.md): the threat model, what holds and what doesn't.

## Day to day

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

Inside the sandbox, `sandbox status` shows the policy and `sandbox request <host> --reason …`
asks you for access (`--write` for more than reads; a URL on another port, inspected there;
`<host>:<port>` for a tunnel; `--ws` for websockets; `--private` for a host on your network or
VPN; `--preset npm` for a registry's hosts at once;
`--package <name>` or `--tool <tool>@<version>` for software to keep;
`--var <NAME>=<value>` for a plain variable; `--push <branch>` for commits that change a
workflow, which you review and umpio pushes from your machine); only you can approve, on the
host. A new
request gets a desktop notification, as do the first denial at each host and an agent that is
done or waits on you ([notifications](docs/configuration.md#notifications)); where they are
off, or on Windows, the
bell in `umpio ui` gives browser notifications for requests.

## Agents

`umpio agent run <agent>` installs the agent on first run (`up` installs those listed in the
env's `agents` or its `umpio.toml`), applies the env's current config and starts the agent in
`/workspace`; `--yolo` turns off its own permission prompts (OpenCode has no flag for it),
since the sandbox is the boundary. When the session ends, as when a `umpio shell` does,
what the gate denied meanwhile is listed. After that first run the command (`claude`, `codex`, …) also works in any env
terminal, including an editor's. Each agent needs a credential for one
of its providers under `[credentials.<provider>]`, or a model server of yours; the gate adds it
to every request and the sandbox sees only a placeholder. `umpio agent auth <agent>` changes
it, its questions opening on what the env has. [docs/agents.md](docs/agents.md#credentials)
covers where to get one, how the prompt keeps it, and logins inside the sandbox, with the
hosts and verification status of each agent. `umpio agent list --available` shows agents and providers.
Model, effort, your own agent settings and commits without AI attribution:
[docs/guides/agent-settings.md](docs/guides/agent-settings.md). Claude Code, Codex and OpenCode
can also use a model server of yours, on this machine (Ollama, LM Studio, MTPLX, …), your
network or the internet, beside the cloud:
[docs/guides/model-servers.md](docs/guides/model-servers.md).

Without a terminal, `umpio run claude --prompt "…"` runs one prompt and prints the
agent's answer, for a cron job or a CI step:
[docs/guides/headless.md](docs/guides/headless.md).

| agent                         | command    | credential                                                  |
| ----------------------------- | ---------- | ----------------------------------------------------------- |
| Claude Code                   | `claude`   | Claude subscription token (`claude setup-token`) or API key |
| OpenCode                      | `opencode` | Anthropic, OpenAI, OpenRouter or Gemini API key             |
| Codex                         | `codex`    | OpenAI API key, or a ChatGPT login inside                   |
| GitHub Copilot CLI (untested) | `copilot`  | fine-grained token with Copilot Requests                    |
| Antigravity CLI               | `agy`      | Google account, signed in inside the env                    |

## Limits

- Outside HTTP(S), only tunnel rules (`umpio allow --tunnel`) and git over SSH to
  `[credentials.ssh]` hosts leave an env. Run databases inside the dev container. Open egress
  covers HTTP(S) only.
- No Docker-in-docker inside envs.
- The gate inspects HTTP/2, gRPC included, as it does HTTP/1.1, over TLS or without (h2c).
- The gate holds up to 1024 connections per env, and 100 streams on each HTTP/2 connection.
  It closes a request whose response hasn't started 10 minutes after it was sent, a response
  that sends nothing for 5 minutes, and a tunnel or websocket after an hour without traffic;
  a gRPC call gets the hour for both. A rule's `idle` (`umpio allow
k8s.example.com --idle 2h`, at most 24h) gives its host that long instead, for long polls
  such as `kubectl logs -f`.
- With podman on macOS and Windows, the VM keeps its disk in a file on yours (up to
  100 GB, podman's default) that grows as images, toolchains and workspaces fill it and doesn't
  shrink when they go. A full VM disk stops every env: `umpio doctor` shows how full it is and
  what the file takes here, `umpio up` and the UI warn under 10 GB free, and `umpio prune`
  removes superseded images and trims the VM so the freed space returns to this machine.
  Each time the VM's disk has grown 10 GB (or a tenth of it) since the last such notice,
  the background watcher notifies, and `up` and `down` say so with the env's biggest
  build folders (`target/`, `node_modules/`, …). On Apple's `container`, images and volumes
  are files on your Mac's disk, whose free space gets the same warnings; `umpio prune`
  removes the superseded images. Either way the background watcher notifies when free space
  falls under 10 GB and 3 GB.
- On Apple's `container` ([Platforms](docs/how-it-works.md#platforms)): an env's egress
  history shows only while its gate runs, and a volume attaches to one running container at a
  time, so refilling the tools volume stops the dev container briefly.

## Development

`CLAUDE.md` has the map of the repo and the `just` recipes; `just test` runs the unit tests.
`UMPIO_TRACE=1` prints every runtime call with its timing. `SECURITY.md` has the threat model.

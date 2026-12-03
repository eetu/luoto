<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/luoto-dark.svg">
    <img alt="luoto: no tool is an island, except on luoto." src="docs/logo/luoto-light.svg" width="540">
  </picture>
</p>

A sandbox for a project's dependencies and for coding agents that feels like working on your
own machine: your editor attaches over SSH, dev servers answer at localhost and toolchains
install from the project's own files. The sandbox reaches only the hosts you allowed and keeps
your tokens outside.

<p align="center">
  <img alt="luoto setup, luoto init in luoto's own folder, Claude Code adding a splash in a shell of the env, the change pulled back, and luoto setup opening with it" src="docs/casts/hello.gif" width="900">
</p>

Here the project is luoto itself, and the cast opens with its `luoto setup` as it was.
`luoto init --agent claude` in its folder, one confirm, and Claude Code works in the env, on
a copy: it adds the island `luoto setup` opens with. `luoto pull` brings the change back,
reviewed first, and the setup that then runs is the pulled code.

## Why

A malicious package runs with everything you have. Its install script can read `~/.ssh`,
your cloud and npm tokens and your other repos, send them anywhere, and — as worms like
Shai-Hulud did — use your GitHub token to publish itself further. Coding agents run more code,
faster, often with their permission prompts off.

luoto gives each project a sandbox where that doesn't work:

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
approve it in `luoto ui` and watch it install; the env's config keeps it for every container
after:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/install-request-dark.webp">
  <img alt="luoto ui: a shell in the env lacks toilet and asks for it with sandbox request; the request is approved in the UI, the install prints in the panel's output, and back in the terminal toilet prints luoto in large letters" src="docs/screenshots/install-request-light.webp">
</picture>

> luoto is a personal hobby project in beta, maintained on a best-effort basis.

## Install

| platform                                     | install                                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| macOS, Linux                                 | `curl -fsSL https://raw.githubusercontent.com/eetu/luoto/main/install.sh \| sh`                   |
| macOS, Linux (Homebrew)                      | `brew install eetu/tap/luoto` (a full name trusts that formula only)                              |
| Linux, no script                             | a `.tar.gz` from [Releases](https://github.com/eetu/luoto/releases), checked against `SHA256SUMS` |
| from source                                  | `just link-dev`, then `luoto-dev setup --build` ([source builds](docs/install.md))                |
| Windows (Scoop; not yet verified end to end) | `scoop bucket add luoto https://github.com/eetu/scoop-luoto` then `scoop install luoto`           |

Then, once:

```sh
luoto setup
```

It looks for a container runtime you have installed (Apple's `container` on macOS 26 on
Apple silicon, podman ≥ 5.2, Docker ≥ 28), asks which to use when there are several, creates
luoto's own VM where podman needs one, and gets the images. Without one it lists them with
their install pages. Updates, tab completion and checking a download:
[Install details](docs/install.md).

## Getting started

```sh
cd ~/dev/my-app
luoto init                      # an env for this folder, from the toolchains its files name
luoto agent add claude          # installs Claude Code; asks for its credential
luoto agent run claude --yolo   # it works inside; the sandbox is the boundary
luoto open                      # your editor over SSH (or `luoto shell`)
luoto ui                        # what it reached and what was blocked; a shell in it
luoto pull                      # bring files back when you need them here
luoto down                      # stop it; `luoto up` brings it back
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
- [Projects and repositories](docs/projects.md): a team's `luoto.toml`, folders and remotes,
  several repositories in an env.
- [Agents](docs/agents.md): what luoto knows of each agent (hosts, credentials, what is
  verified).
- [How it works](docs/how-it-works.md): the gate, the vault, the sandbox, platforms.
- [Install details](docs/install.md): updates, tab completion, checking a download.
- [SECURITY.md](SECURITY.md): the threat model, what holds and what doesn't.

## Day to day

Commands act on the env of the current folder; `-e NAME` picks another. Like every option, it
goes anywhere after the command: `luoto status -e web`, `luoto repo -e web add ./api`.
An env cloned from a remote has no folder here, so it always takes `-e`.

| you want                                                                                             | run                                                                                                                                |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| an env for a folder (copied in)                                                                      | `luoto init [DIR]`                                                                                                                 |
| an env for a repository you haven't cloned, or don't trust: cloned inside, nothing on this machine   | `luoto init acme/web`<br>`luoto init git@gitlab.com:acme/web.git --branch dev`                                                     |
| related repositories beside it (a host folder, or a remote cloned in the env)                        | `luoto init --repo ~/dev/api --repo acme/web`<br>`luoto repo add acme/lib`<br>`luoto repo list`                                    |
| a new project (the folder is created)                                                                | `luoto init ~/dev/new-app`                                                                                                         |
| to review, apply or ignore the team's `luoto.toml`, or draft one from your env                       | `luoto project`<br>`luoto project apply`<br>`luoto project ignore`<br>`luoto project suggest`                                      |
| your editor, or a shell                                                                              | `luoto open`<br>`luoto open --with code`<br>`luoto shell`                                                                          |
| to see what the sandbox tried to reach                                                               | `luoto egress --since 10m`<br>`luoto egress --denied`<br>`luoto egress --follow`                                                   |
| to find what a project needs: any HTTP(S) host for a while (default 1h), then keep what it reached   | `luoto egress open --for 2h`<br>`luoto egress --unruled`<br>`luoto egress keep`<br>`luoto egress close`                               |
| to allow a host (read-only unless `--write`)                                                         | `luoto allow docs.rs --for 1h`<br>`luoto allow api.example.com --write --path '/v1/**'`<br>`luoto allow db.example.com --port 5432 --tunnel` |
| a host on your network or VPN, or one whose certificate an internal CA signed                        | `luoto allow git.corp.example --private`<br>`luoto allow nexus.corp.example --ca ~/certs/corp-ca.pem`                              |
| to see or remove rules                                                                               | `luoto status`<br>`luoto revoke <id-or-host>`                                                                                      |
| to answer access requests from inside                                                                | `luoto requests` (`--follow` waits)<br>`luoto approve 3 --for 1h`<br>`luoto approve 3 --read --path '/v1/**'`<br>`luoto reject 3`   |
| an agent (installed on first run)                                                                    | `luoto agent run claude --yolo`<br>`luoto agent list`                                                                              |
| another credential for an agent, or a login inside instead                                           | `luoto agent auth claude`                                                                                                          |
| what the env may do with a repo: fetch it if public, read it, or push                                | `luoto repo auth acme/api`                                                                                                         |
| environment variables: a plain value, or a secret the code reads                                     | `luoto var set RUST_LOG=debug`<br>`luoto var set DATABASE_URL`<br>`luoto var`                                                      |
| a private package feed (Azure DevOps, GitHub Packages, Gitea, Forgejo, GitLab)                       | `luoto feed add <feed URL>`<br>`luoto feed`                                                                                        |
| a folder of this machine or another env's, kept live (its watchers fire; nothing goes back)          | `luoto share add ~/Recordings`<br>`luoto share add -e prod pipeline`                                                               |
| an API on this machine the env's code calls, its token outside the env                               | `luoto server add http://localhost:9000`                                                                                           |
| a dev server in your browser                                                                         | run it: its port is forwarded to localhost here (`luoto status` lists it)<br>`luoto forward 8080:5173` (to another local port)     |
| your work out: push from the env (with a GitHub, Azure DevOps or SSH credential), or copy files back | `git push`<br>`luoto pull`                                                                                                         |
| an agent's changes in your folder when its env stops, with nobody reviewing them                     | `luoto pull --on-stop on`<br>`luoto run --dangerously-pull`                                                                        |
| image or config changes applied (volumes are kept)                                                   | `luoto up --recreate`                                                                                                              |
| a fresh home: dotfiles, shell history, agents' logins and state, toolchains (the workspace stays)    | `luoto reset-home`                                                                                                                 |
| to stop an env, or delete it with its volumes and config (your folder stays)                         | `luoto down` (`--all`: every env)<br>`luoto rm`                                                                                    |
| an env in another luoto (a source build's in the release) or on another machine, in one file         | `luoto export` (`--no-home`)<br>`luoto import web.luoto.tar`                                                                       |
| the env back after a reboot or an idle stop (unlocks the vault if needed)                            | `luoto up` (`--all`: every env)<br>`luoto vault unlock`                                                                            |
| a secret you rotated in your secret store, in use                                                    | `luoto vault reload` (`-e <env>` for one env's)                                                                                    |
| the gate's log, the background watcher's, or what the env's installs printed                         | `luoto logs`<br>`luoto logs watcher`<br>`luoto logs installs -f`                                                                   |
| what the env installs, whether it holds each, and why an install failed                              | `luoto installs`                                                                                                                   |
| what installs and clones print as they come, instead of a spinner                                    | `o` while one runs<br>`-v` on any command (`luoto up -v`)                                                                          |
| what each env takes on disk, and how full the disk that holds them is                                | `luoto status --size`<br>`luoto list --size`<br>`luoto doctor`                                                                     |
| the space luoto's superseded images take, back on this machine (volumes stay)                        | `luoto prune`                                                                                                                      |
| the stopped envs nobody has used for 30 days, removed (one holding work stays)                       | `luoto prune --envs` (`--older-than 7d`, `--match 'job-*'`)                                                                        |
| to check isolation and DNS, or a bug report with secrets and what identifies you taken out           | `luoto doctor`<br>`luoto doctor --report`                                                                                          |
| what a command shows, as JSON for a script (`--policy-json`: the policy the gate has)                | `luoto list --json`<br>`luoto status --json`<br>`luoto requests --json`<br>`luoto egress --json`                                   |
| to remove luoto: envs, vault, images, keychain entries, config and data (the binary stays)           | `luoto uninstall`                                                                                                                  |

Inside the sandbox, `sandbox status` shows the policy and `sandbox request <host> --reason …`
asks you for access (`--write` for more than reads; a URL on another port, inspected there;
`<host>:<port>` for a tunnel; `--ws` for websockets; `--private` for a host on your network or
VPN; `--preset npm` for a registry's hosts at once;
`--package <name>` or `--tool <tool>@<version>` for software to keep;
`--var <NAME>=<value>` for a plain variable; `--push <branch>` for commits that change a
workflow, which you review and luoto pushes from your machine); only you can approve, on the
host. A new
request gets a desktop notification, as do the first denial at each host and an agent that is
done or waits on you ([notifications](docs/configuration.md#notifications)); where they are
off, or on Windows, the
bell in `luoto ui` gives browser notifications for requests.

## Agents

`luoto agent run <agent>` installs the agent on first run (`up` installs those listed in the
env's `agents` or its `luoto.toml`), applies the env's current config and starts the agent in
`/workspace`; `--yolo` turns off its own permission prompts (OpenCode has no flag for it),
since the sandbox is the boundary. When the session ends, as when a `luoto shell` does,
luoto lists what the gate denied meanwhile. After that first run the command (`claude`, `codex`, …) also works in any env
terminal, including an editor's. Each agent needs a credential for one
of its providers under `[credentials.<provider>]`, or a model server of yours; the gate adds it
to every request and the sandbox sees only a placeholder. `luoto agent auth <agent>` changes
it, its questions opening on what the env has. [docs/agents.md](docs/agents.md#credentials)
covers where to get one, how the prompt keeps it, and logins inside the sandbox, with the
hosts and verification status of each agent. `luoto agent list --available` shows agents and providers.
Model, effort, your own agent settings and commits without AI attribution:
[docs/guides/agent-settings.md](docs/guides/agent-settings.md). Claude Code, Codex and OpenCode
can also use a model server of yours, on this machine (Ollama, LM Studio, MTPLX, …), your
network or the internet, beside the cloud:
[docs/guides/model-servers.md](docs/guides/model-servers.md).

Without a terminal, `luoto run claude --prompt "…"` runs one prompt and prints the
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

- Outside HTTP(S), only tunnel rules (`luoto allow --tunnel`) and git over SSH to
  `[credentials.ssh]` hosts leave an env. Run databases inside the dev container. Open egress
  covers HTTP(S) only.
- No Docker-in-docker inside envs.
- HTTP/2 without TLS (h2c) needs a tunnel rule; over TLS the gate inspects HTTP/2, gRPC
  included, as it does HTTP/1.1.
- The gate holds up to 1024 connections per env, and 100 streams on each HTTP/2 connection.
  It closes a request whose response hasn't started 10 minutes after it was sent, a response
  that sends nothing for 5 minutes, and a tunnel or websocket after an hour without traffic;
  a gRPC call gets the hour for both. A rule's `idle` (`luoto allow
k8s.example.com --idle 2h`, at most 24h) gives its host that long instead, for long polls
  such as `kubectl logs -f`.
- With podman on macOS and Windows, luoto's VM keeps its disk in a file on yours (up to
  100 GB, podman's default) that grows as images, toolchains and workspaces fill it and doesn't
  shrink when they go. A full VM disk stops every env: `luoto doctor` shows how full it is and
  what the file takes here, `luoto up` and the UI warn under 10 GB free, and `luoto prune`
  removes luoto's superseded images and trims the VM so the freed space returns to this
  machine. Each time the VM's disk has grown 10 GB (or a tenth of it) since luoto last said
  so, `up`, `down`, `luoto run` and the end of a shell or agent session say so, with the env's
  biggest build folders (`target/`, `node_modules/`, …). On Apple's `container`, images and
  volumes are files on your Mac's disk, whose free space gets the same warnings; `luoto prune`
  removes the superseded images. Either way the background watcher notifies when free space
  falls under 10 GB and 3 GB.
- On Apple's `container` ([Platforms](docs/how-it-works.md#platforms)): an env's egress
  history shows only while its gate runs, and a volume attaches to one running container at a
  time, so refilling the tools volume stops the dev container briefly.

## Development

`CLAUDE.md` has the map of the repo and the `just` recipes; `just test` runs the unit tests.
`LUOTO_TRACE=1` prints every runtime call with its timing. `SECURITY.md` has the threat model.

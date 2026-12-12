<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/umpio-dark.svg">
    <img alt="umpio: what happens in umpio stays in umpio." src="docs/logo/umpio-light.svg" width="540">
  </picture>
</p>

A sandbox for dependencies and coding agents that feels like working locally: your editor
attaches over SSH, dev servers answer at localhost and toolchains install from the project's
own files. You choose which hosts the sandbox can reach, and your tokens stay in a vault
outside the sandbox.

<p align="center">
  <img alt="umpio setup, umpio init in umpio's own folder, Claude Code adding a splash in a shell of the env, the change pulled back, and umpio setup opening with it" src="docs/casts/hello.gif" width="900">
</p>

## Why

A malicious package runs with everything you have: your SSH keys, your tokens, your other
repositories. Coding agents run more code, faster, often with their prompts off. In umpio
they get the project and whatever you share with them, nothing more.

## Features

### A sandbox per project, away from your machine

Each project runs in a sandbox of its own, with a copy of its folder. Your home folder, SSH
keys and other repositories stay on your machine.

- A user-space kernel (gVisor) under podman, a VM per container on Apple's `container`
  ([platforms](docs/how-it-works.md#platforms)), and no way to root if you choose
  ([sudo](docs/configuration.md#sudo))
- A repository you don't trust, cloned inside and run only after your yes
  ([guide](docs/guides/untrusted-repo.md))
- Other folders shared in, kept live or mounted ([guide](docs/guides/shares.md))
- Work comes back reviewed: `umpio pull`, or `git push` to the repositories you named
  ([first session](docs/first-session.md#6-bring-files-back-and-stop))

### You decide what the sandbox can reach

Every request from the sandbox goes through its gate. You allow hosts, methods and paths, and
writes only where you say ([how it works](docs/how-it-works.md)).

- Each attempt shown, allowed or blocked, in `umpio egress` and the web UI
  ([first session](docs/first-session.md#5-see-what-it-reached))
- Egress opened for a while, then kept to what the project reached, and requests from inside
  approved as asked or narrowed ([commands](docs/commands.md))
- Hosts on your network or VPN, and internal CAs ([CAs](docs/configuration.md#cas))
- Pushes guarded: protected branches and tags refused, CI changes pushed from your machine
  ([guide](docs/guides/workflow-push.md))

### Use your tokens without handing them over

umpio keeps your tokens in a vault outside the sandbox and adds them to the requests you
allow. Code inside gets placeholders.

- From 1Password, your keychain or OpenBao ([credentials](docs/configuration.md#credentials))
- Git tokens for the repositories you named only, and an SSH key that never leaves the vault
  ([git](docs/configuration.md#git))
- Azure as a managed identity ([guide](docs/guides/azure.md)); Hetzner, UpCloud,
  DigitalOcean and Cloudflare ([guide](docs/guides/cloud-apis.md))
- Private package feeds ([guide](docs/guides/package-feeds.md)) and any API your code calls
  ([guide](docs/guides/servers.md))
- Variables, and secrets the code must read itself ([guide](docs/guides/env-vars.md))

### Let agents run unattended

Claude Code, Codex, OpenCode, GitHub Copilot CLI and Antigravity CLI install on first run and
can work with their permission prompts off, as the sandbox is the boundary
([agents](docs/agents.md)).

- Briefed on the sandbox, with an MCP server to read the policy and ask you for access
  ([how](docs/agents.md#how-an-agent-is-set-up))
- A desktop notification when an agent finishes or waits on you
  ([notifications](docs/configuration.md#notifications))
- Headless runs: one prompt, for a script or a schedule, up to a pull request
  ([guide](docs/guides/headless.md))
- Local models on Ollama, LM Studio or any compatible server
  ([guide](docs/guides/model-servers.md)); model, effort and credentials set once
  ([guide](docs/guides/agent-settings.md))

### A dev environment that feels local

- Toolchains found in the project's own version files and installed for it
  ([toolchains](docs/configuration.md#toolchains))
- Your editor over SSH: Zed, VS Code or Cursor ([editors](docs/configuration.md#editors))
- Dev servers at localhost, each port forwarded as it listens
  ([ports](docs/how-it-works.md#ports))
- A terminal in `umpio ui` that keeps running across reloads
  ([first session](docs/first-session.md#4-run-it-and-open-it))
- Your shell, git and agent settings in every env ([guide](docs/guides/your-settings.md)),
  and several repositories in one ([guide](docs/guides/multi-repo.md))

### For teams

- A repository's `umpio.toml` names its presets, tools and needs, applied once each
  developer reviews it ([projects](docs/projects.md))
- An organization baseline that no env loosens
  ([baseline](docs/configuration.md#organization-baseline))
- An env moved to another machine in one file ([guide](docs/guides/moving-envs.md))

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/umpio/umpio/main/install.sh | sh
umpio setup
```

Needs a container runtime: Apple's `container`, podman or Docker. Homebrew, Scoop (Windows),
a tarball or a source build: [Install details](docs/install.md).

## Getting started

```sh
cd ~/dev/my-app
umpio init                      # an env for this folder
umpio agent run claude --yolo   # Claude Code works inside; the sandbox is the boundary
umpio open                      # your editor over SSH
umpio ui                        # what it reached and what was blocked
umpio pull                      # its changes back here, reviewed first
```

## Docs

- [A first session](docs/first-session.md): from a folder to a pull request, step by step
- [Guides](docs/guides/README.md): one task at a time
- [Commands](docs/commands.md): every command, by what you want to do
- [How it works](docs/how-it-works.md): the gate, the vault, platforms and limits
- [Agents](docs/agents.md): what each agent and provider reaches, is denied, and what is
  verified
- [Configuration](docs/configuration.md): the env's file and `config.toml`
- [Projects](docs/projects.md): the team's `umpio.toml`, folders and remotes
- [SECURITY.md](SECURITY.md): the threat model
- [CLAUDE.md](CLAUDE.md): the repo's map, for working on umpio

> A personal hobby project in beta, maintained on a best-effort basis.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/umpio-dark.svg">
    <img alt="umpio: what happens in umpio stays in umpio." src="docs/logo/umpio-light.svg" width="540">
  </picture>
</p>

A sandbox for dependencies and coding agents that feels like working locally: your editor
attaches over SSH, dev servers answer at localhost and toolchains install from the project's
own files. The sandbox reaches only allowed hosts, and the tokens you give umpio stay outside
it.

<p align="center">
  <img alt="umpio setup, umpio init in umpio's own folder, Claude Code adding a splash in a shell of the env, the change pulled back, and umpio setup opening with it" src="docs/casts/hello.gif" width="900">
</p>

## Why

A malicious package runs with everything you have: your SSH keys, your tokens, your other
repositories. Coding agents run more code, faster, often with their prompts off. In umpio
they see the project and what you share into it.

## Features

- **Default deny**: the env's gate is its only way out, by host, method and path, read-only
  unless you allow writes ([how it works](docs/how-it-works.md))
- **Tokens outside the sandbox**: agent, git and cloud tokens from 1Password, your keychain or
  OpenBao stay in a vault; code inside sees placeholders
  ([credentials](docs/configuration.md#credentials))
- **Every attempt visible**: `umpio egress` and the web UI show each host the env tried; open
  egress for a while, then keep what it needed
  ([first session](docs/first-session.md#5-see-what-it-reached))
- **Agents that ask**: Claude Code, Codex, OpenCode, Copilot CLI and Antigravity CLI, briefed
  on the policy, ask for access you approve or narrow ([agents](docs/agents.md),
  [settings](docs/guides/agent-settings.md))
- **Feels local**: your editor over SSH, dev servers at localhost, toolchains from the
  project's version files, your shell and git settings ([guide](docs/guides/your-settings.md))
- **Work comes back reviewed**: `umpio pull` after you look, pushes only to the repositories
  you named ([first session](docs/first-session.md#6-bring-files-back-and-stop))
- **Untrusted repositories**: cloned inside, nothing of them run before your yes
  ([guide](docs/guides/untrusted-repo.md))
- **Several repositories in one env** ([guide](docs/guides/multi-repo.md))
- **Headless runs**: an agent on one prompt for scripts and schedules, up to a pull request
  ([guide](docs/guides/headless.md)); CI changes pushed from your machine
  ([guide](docs/guides/workflow-push.md))
- **Clouds**: Azure as a managed identity ([guide](docs/guides/azure.md)); Hetzner, UpCloud,
  DigitalOcean and Cloudflare, read-only by default ([guide](docs/guides/cloud-apis.md))
- **Private package feeds** ([guide](docs/guides/package-feeds.md)) and **environment
  variables** ([guide](docs/guides/env-vars.md))
- **Model servers**: agents on Ollama, LM Studio or any compatible server
  ([guide](docs/guides/model-servers.md)); any API the code calls, its token added by the gate
  ([guide](docs/guides/servers.md))
- **Shares**: a folder of this machine or another env's, kept live or mounted
  ([guide](docs/guides/shares.md))
- **Portable envs**: one file to another install or machine
  ([guide](docs/guides/moving-envs.md))
- **For teams**: a repo's `umpio.toml`, applied after review ([projects](docs/projects.md)),
  and a machine baseline no env loosens
  ([baseline](docs/configuration.md#organization-baseline))
- **Isolation**: gVisor under podman, a VM per container on Apple's `container`; macOS and
  Linux, Windows not yet verified end to end ([platforms](docs/how-it-works.md#platforms))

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

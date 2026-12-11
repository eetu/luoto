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

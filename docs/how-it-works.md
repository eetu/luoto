# How it works

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

```mermaid
%%{init: {"layout": "dagre", "theme": "base", "fontFamily": "Inter, system-ui, sans-serif", "flowchart": {"htmlLabels": false, "padding": 16, "wrappingWidth": 240}, "themeVariables": {"fontFamily": "Inter, system-ui, sans-serif", "fontSize": "14px", "background": "#f0f0f0", "mainBkg": "#ffffff", "primaryColor": "#ffffff", "primaryTextColor": "#525252", "primaryBorderColor": "#d3d3d3", "secondaryColor": "#fbfbfb", "secondaryTextColor": "#525252", "secondaryBorderColor": "#d3d3d3", "tertiaryColor": "#fbfbfb", "tertiaryTextColor": "#525252", "tertiaryBorderColor": "#d3d3d3", "textColor": "#525252", "titleColor": "#525252", "lineColor": "#767676", "nodeBorder": "#d3d3d3", "nodeTextColor": "#525252", "clusterBkg": "#fbfbfb", "clusterBorder": "#d3d3d3", "edgeLabelBackground": "#f0f0f0", "noteBkgColor": "#ffedcf", "noteTextColor": "#1a1a1a", "noteBorderColor": "#ffedcf"}}}%%
flowchart TB
  subgraph umpio[" "]
    direction TB
    subgraph host["your machine (trusted)"]
      editor("editor and browser")
      cli("umpio CLI and UI<br/>secrets: 1Password,<br/>keyring, OpenBao")
    end
    subgraph vm["umpio's VM with podman (no host folders)"]
      subgraph env["one env per project"]
        dev("dev container<br/>no route out<br/>tools, deps, agents")
        gate("gate<br/>policy, inspection<br/>adds credentials")
      end
      vault("vault<br/>secrets in<br/>memory only")
    end
    net("allowed hosts<br/>registries, APIs,<br/>your repo")
  end

  editor -- "SSH and ports<br/>over exec" --> dev
  cli -. "secrets<br/>via stdin" .-> vault
  cli -- "policy and events" --> gate
  dev -- "every request" --> gate
  vault -. "credentials" .-> gate
  gate -- "allowed only" --> net

  classDef halo-accent fill:#f78f08,stroke:#f78f08,color:#1a1a1a
  classDef canvas fill:#f0f0f0,stroke:#f0f0f0
  class gate halo-accent
  class umpio canvas
```

- **A sandbox per project.** The env gets a copy of the project, or the folder itself if you
  mount it (`--mount`), and any folder you share; your home folder, SSH keys and other
  repositories stay on your machine.
- **Your tokens stay outside the sandbox.** umpio keeps them in the vault, the gate adds them
  to allowed requests, and code inside gets placeholders. A git token goes only to the
  repositories you named, but a GitHub token (not an App) on GraphQL reaches whatever it can.
  Secrets get inside as a variable the code reads, an agent logged in inside (the default for
  one added without a terminal), or what a cloud identity reads.
- **Default deny.** The sandbox has no route out. HTTP(S) leaves only through the env's gate,
  by per-host, per-method, per-path rules; read-only is enforced. A new env reads Debian's
  mirrors, GitHub, GitHub's release downloads and toolchain servers (its default presets).
  Tunnels you grant and git over SSH pass uninspected.
- **You see every attempt.** The UI and `umpio egress` show each host the sandbox tried
  (allowed, blocked, or only looked up), with a one-click scoped allow.
- **Agents ask instead of guessing.** [Agents](agents.md) get a briefing and an MCP server,
  through which they read the policy and ask you for access.

[SECURITY.md](../SECURITY.md) has the threat model: what holds and what doesn't.

## The gate and the vault

Each env's gate is its dev container's only route, resolver and proxy. It reads HTTP/1.1,
HTTP/2 and gRPC alike, over TLS or without, with a CA of the env's own that `umpio up` renews
60 days before its two years end. It takes `host.docker.internal`, the sandbox's name for this
machine, from the runtime (podman's and Docker's hosts files, Apple's gateway), never from DNS.

The vault, one per install, holds the secrets in memory, piped in over `exec` stdin. With
podman and Docker, each gate mounts only its env's folder of the vault's socket volume and asks
over the socket there.

## The background watcher

One process per install runs between commands. `umpio up`, `umpio down`, `umpio ui` and the
commands that work in an env start it; it exits once nothing is left to watch
(`umpio logs watcher` shows its log). It:

- forwards the ports envs listen on ([ports](#ports));
- relays [shares](guides/shares.md), joining `sandbox live-watch` in the source to
  `sandbox live-apply` in the receiver over `exec`, within the credit the receiver returns;
- serves [mounted folders](guides/shares.md#a-folder-mounted);
- keeps the event store `umpio ui` reads, and posts
  [notifications](configuration.md#notifications);
- stops idle envs (`idle_stop`), and umpio's VM, and pulls an env set to pull on stop that
  stopped unseen;
- reads again a credential an upstream refused, at most every 10 minutes, from a source that
  needs no one, and Azure CLI tokens before they expire;
- on Apple's `container`, carries each env's network ([below](#apples-container)).

## Ports

Each port a server in an env listens on, from 1024 up, is forwarded to the same port on
localhost here while it listens. It goes through `sandbox relay` over `exec`, so a server bound
to the env's own localhost works. A port already in use here is skipped;
`umpio forward 8080:5173` maps one to another port. An env forwards at most 256 ports, 64 of
them from 32768 up, and never the UI's, 47878 and 47879. `auto_forward = false` turns it off.

## Platforms

| host                                  | runtimes                                 | boundary                                                                                                 |
| ------------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| macOS                                 | podman, Docker Desktop, OrbStack, Colima | podman: umpio's VM (no folders of yours), gVisor. Docker: its VM (shares your folders), plain containers |
| macOS 26 (Apple silicon)              | Apple's `container`                      | a VM per container ([below](#apples-container))                                                          |
| Windows (not yet verified end to end) | podman (Hyper-V or WSL2), Docker Desktop | as on macOS; WSL2's kernel is your other WSL distros', so prefer Hyper-V                                 |
| Linux                                 | rootless podman, Docker                  | no VM. podman: gVisor once `runsc` is installed. Docker: plain, or `oci_runtime = "runsc"`               |

With podman, dev containers run on [gVisor](https://gvisor.dev), a user-space kernel. It costs
time wherever a tool touches many files. A Rust + Vite monorepo in the podman VM (6 CPUs):

| step                                       | gVisor | container |
| ------------------------------------------ | ------ | --------- |
| `yarn install`                             | 4.6 s  | 3.1 s     |
| `vite build`                               | 2.9 s  | 2.0 s     |
| `cargo build` (debug, after `cargo clean`) | 36 s   | 21 s      |

gVisor is the default, and the right choice for anything that runs code you haven't read: new
dependencies, unfamiliar repos, agents in yolo mode. `isolation = "container"` suits an env
whose day is spent in native builds; it shares the VM's kernel, so an exploit from inside
reaches the VM ([SECURITY.md](../SECURITY.md#isolation)).

Under WSL2, umpio turns off the VM's drives, Windows programs and GPU. Podman on macOS runs one
VM at a time, so umpio's replaces your default podman machine while it runs; `umpio up` asks
first.

### Apple's `container`

Every container is a VM of its own, so `isolation` has nothing to choose. The dev VM has no
network card, as Apple's host-only networks reach every service on the Mac. Its one interface
is a tun device, whose packets the watcher carries over published sockets to the gate's; the
gate is 169.254.1.1 and the dev container 169.254.1.2. Without the watcher the env is cut off.

The gate is alone on the env's NAT network, in 10.212.0.0/16 (the vault's is 10.212.0.0/24),
and reaches the vault through a socket the watcher joins to the vault's. macOS's NAT never
sends a VM's traffic onto a VPN, so connections under a private-access rule go to the watcher
and leave from the Mac, following its VPN.

## Limits

- Outside HTTP(S), only tunnel rules and git over SSH leave an env: run databases inside it.
  Open egress covers HTTP(S) only.
- No Docker-in-Docker.
- umpio's podman VM has a disk of up to 100 GB that grows and doesn't shrink; a full one stops
  every env. On Apple's `container`, images and volumes are files on the Mac's disk.
  `umpio doctor` shows how full it is; `umpio prune` gives back superseded images.
- On Apple's `container`, egress history shows only while the gate runs, and refilling the
  tools volume stops the dev container briefly.

| what                                                        | limit                                                   |
| ----------------------------------------------------------- | ------------------------------------------------------- |
| connections per env                                         | 1024                                                    |
| streams per HTTP/2 connection                               | 100, each with 64 KiB of headers and of unread response |
| a response that hasn't started                              | 10 minutes after the request                            |
| a response that sends nothing                               | 5 minutes                                               |
| a tunnel or websocket without traffic                       | 1 hour                                                  |
| a gRPC call, to start and between messages                  | 1 hour                                                  |
| a host whose rule sets `idle` (`--idle 2h`, for long polls) | that long instead, at most 24h                          |
| a [model server](guides/model-servers.md)                   | 30 minutes, for a model to load                         |
| a shell in `umpio ui` nobody views, with nothing running    | 30 minutes                                              |
| a terminal attach that hears nothing from this machine      | 30 seconds                                              |

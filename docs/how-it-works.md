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

- **It sees only the project.** The project is copied in, or mounted if you choose
  (`--mount`), with any folder you share; your home folder, SSH keys and other repositories
  stay on your machine.
- **Your tokens stay outside it.** The tokens you give umpio stay in the vault; the gate adds
  them to the requests you allowed, and code inside sees placeholders. A git token goes only
  to the repositories you named, but a GitHub token (not an App) on GraphQL reaches whatever
  the token does. Secrets get inside as a variable the code reads, an agent logged in inside
  (by default when it was added without a terminal), or what a cloud identity reads.
- **Default deny.** The sandbox has no route out. HTTP(S) leaves only through the env's gate,
  which applies per-host, per-method, per-path rules; read-only is enforced (a `PUT` to a
  registry you allowed for reads is refused). A new env reads Debian's mirrors, GitHub,
  GitHub's release downloads and toolchain servers (its default presets). The other ways out
  pass through uninspected: tunnels you grant (`umpio allow --tunnel`) and git over SSH to the
  hosts an SSH credential names. The gate inspects HTTP/2, gRPC included, as it does
  HTTP/1.1, over TLS or without.
- **Every attempt is visible.** The UI and `umpio egress` show each host the sandbox tried to
  reach (allowed, blocked, or only looked up) with a one-click scoped allow.
- **Agents know where they are.** [Agents](agents.md) get a briefing and an MCP server: they
  can see the policy and ask you for access instead of guessing.

[SECURITY.md](../SECURITY.md) has the threat model: what holds and what doesn't.

## Platforms

| host                                  | runtimes                                           | boundary                                                                                                                                                                                      |
| ------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| macOS                                 | podman, Docker Desktop, OrbStack, Colima           | podman: a dedicated VM, with none of your folders mounted, and gVisor. Docker: its VM, which shares your folders, and plain containers                                                        |
| macOS 26 (Apple silicon)              | Apple's `container` (`umpio setup` lists it first) | a VM per container, the dev one with no network card: its only link is to its gate (below)                                                                                                    |
| Windows (not yet verified end to end) | podman (Hyper-V or WSL2), Docker Desktop           | as on macOS; under WSL2 umpio turns off the VM's drives, Windows programs and GPU, but its kernel is your other WSL distros', so prefer Hyper-V                                               |
| Linux                                 | rootless podman, Docker                            | no VM. podman: gVisor when `runsc` is installed (`umpio setup` finds it). Docker: plain containers, or gVisor registered with Docker and `oci_runtime = "runsc"` under an env's `[resources]` |

With podman, dev containers run on [gVisor](https://gvisor.dev), a user-space kernel (on Linux
once `runsc` is installed). It costs time wherever a tool touches many files. A Rust + Vite
monorepo in the podman VM (6 CPUs):

| step                                       | gVisor | container |
| ------------------------------------------ | ------ | --------- |
| `yarn install`                             | 4.6 s  | 3.1 s     |
| `vite build`                               | 2.9 s  | 2.0 s     |
| `cargo build` (debug, after `cargo clean`) | 36 s   | 21 s      |

gVisor is the default, and the right choice for anything that runs code you haven't read:
new dependencies, unfamiliar repos, agents in yolo mode. `isolation = "container"` in an env's
config (or `umpio init --isolation container`) suits an env whose day is spent in native
builds; it shares the VM's kernel, so an exploit from inside reaches the VM
([SECURITY.md](../SECURITY.md#residual-risks)).

Podman on macOS runs one VM at a time, so umpio's replaces your default podman machine while
it runs: `umpio up` asks before switching.

On Apple's `container` (`runtime = "container"`, [install.md](install.md)), every container
is a lightweight VM of its own, so the dev container's boundary is its VM's kernel and
`isolation` has nothing to choose. The dev VM has no network card. Its one interface is a tun
device whose packets travel over a unix socket published to your Mac, which the background
watcher joins to the gate's; the gate takes them into a tun device of its own, where the same
policy, proxy, DNS and catch-all apply (the gate is 169.254.1.1 and the dev container
169.254.1.2 in every env). Apple's host-only networks would let a container reach every
service listening on all of your Mac's interfaces, so the dev VM is on none. While the
background watcher isn't running, the env is cut off; `umpio up` starts it. The gate is on
the env's NAT network only. It reaches the vault the same way: the background watcher keeps a
few connections open to a socket the gate publishes and joins each, when the gate uses it, to
the vault's published socket under the env's name. umpio picks the NAT networks' subnets in
10.212.0.0/16 (the vault's is 10.212.0.0/24): your Mac takes each network's first address, and
`container` would pick from 192.168.64.0/24 on, where your Mac's own network can be.
Connections under a rule with private access (`umpio allow --private`) leave from your Mac
the same way, through the watcher, public addresses too, so hosts behind a VPN on your Mac
connect whenever it is up. What doesn't run there is under [Limits](#limits).

With podman and Docker, each gate mounts one folder of the vault's socket volume, its env's,
and asks the vault over the socket in it; gates share no network with each other or the vault.

## Limits

- Outside HTTP(S), only tunnel rules (`umpio allow --tunnel`) and git over SSH to
  `[credentials.ssh]` hosts leave an env. Run databases inside the dev container. Open egress
  covers HTTP(S) only.
- No Docker-in-Docker.
- The gate holds up to 1024 connections per env, and 100 streams on each HTTP/2 connection.
  It closes a request whose response hasn't started 10 minutes after it was sent, a response
  that sends nothing for 5 minutes, and a tunnel or websocket after an hour without traffic;
  a gRPC call gets the hour for both. A rule's `idle`
  (`umpio allow k8s.example.com --idle 2h`, at most 24h) gives its host that long instead, for
  long polls such as `kubectl logs -f`.
- With podman on macOS and Windows, the VM's disk is a file on yours (up to 100 GB, podman's
  default) that grows as images, toolchains and workspaces fill it and doesn't shrink by
  itself; a full one stops every env. On Apple's `container`, images and volumes are files on
  your Mac's disk. `umpio doctor` shows how full it is, and `umpio prune` gives back what
  superseded images take. `up` and the UI warn under 10 GB free and the background watcher
  under 10 GB and 3 GB; each time the VM's disk has grown 10 GB (or a tenth of it), the
  watcher, `up` and `down` say so, naming the env's biggest build folders.
- On Apple's `container` ([Platforms](#platforms)): an env's egress history shows only while
  its gate runs, and a volume attaches to one running container at a time, so refilling the
  tools volume stops the dev container briefly.

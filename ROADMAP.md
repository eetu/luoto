# Roadmap

Roughly in order; intent, not a schedule. What shipped is in [CHANGELOG.md](CHANGELOG.md).

## The name: umpio

luoto is umpio from 0.9.0 (Finnish: a sealed vessel); a Finnish company named Luoto works in
the same field.

- **Every channel forwards:** the repo moves to `umpio/umpio` (GitHub redirects the old URLs),
  the tap to `umpio/homebrew-tap` with the formula renamed (`formula_renames.json`), the bucket
  to `umpio/scoop-umpio` with `umpio.json` and a last `luoto.json` saying how to move, and
  `TAP_TOKEN` reaches the `umpio` organization; the old images stay for older binaries. No
  repo is ever made again at an old name, which would end its redirect.
- **umpio.dev** for the landing page and the docs.
- **luoto's bridge goes** once machines have moved (0.10): `cli/src/from_luoto.rs`,
  `tools/src/from_luoto.rs`, `cli/tests/from_luoto.rs`, luoto's installer test in
  `cli/tests/install.rs` and the blocks marked `luoto -> umpio` (install.sh, init.sh).

## Security

- **GitHub: App only, pushes to a fork.** A pushed branch runs the repo's workflows with its
  secrets; push to a secrets-free fork and open pull requests across. Drops personal access
  tokens, whose reach umpio can't check. Needs a guided App setup (the manifest flow) first.
- **Install windows bound to the installer:** a per-run proxy credential, so other processes
  can't use the window.
- **Container hardening:** `nosuid,nodev` mounts, user namespaces on Docker; tunnel rules
  check the SNI inside the tunnel; client credentials stripped on every host.
- **Plain HTTP inside a CONNECT** inspected as the gate inspects HTTP, instead of denied with
  the tunnel rule that would pass it.
- **gVisor on Linux** set up by `umpio setup`.
- **The UI's terminal in an origin of its own:** xterm.js in a sandboxed iframe the page
  passes bytes to, so a flaw in the emulator can't reach the approval controls.
- **Nothing on the UI's page for the browser to pass on:** the terminal drawn by WebGL, not
  as page text, no translation offered, no DNS prefetching, and a test that the browser
  resolves no name while a terminal shows hosts and URLs.
- **The process behind a request,** named from outside by gVisor's runtime monitoring.
- **Malicious and brand-new package versions** refused at registry hosts (OSV `MAL-*`, a
  minimum release age).
- **Signed install and upgrade:** `install.sh` and `umpio upgrade` check a signature the
  release pipeline makes, not only the checksum beside the download.
- **AWS and GCP credentials outside the sandbox,** as Azure's are: the gate re-signs AWS
  requests (SigV4); the vault mints GCP tokens.

## Workflow

- **Served mounts:** a folder of this machine live in an env without a copy, through umpio's
  own file server here and FUSE client beside the env, on every runtime (a two-way sync
  where FUSE can't run). Host shares choose the mount or the relay; a workspace mount, beside
  the copy, shares everything the folder holds, `.git` and build folders included, at the
  developer's choice, which the CLI states as weaker. Env-to-env shares keep the relay.
  Unknown: Docker Business's Enhanced Container Isolation, which may refuse the client's
  helper container. Decisions, measurements and open questions:
  [docs/design/served-mounts.md](docs/design/served-mounts.md).
- **Turn an env virtual in place,** its folder moved beside its repos inside the volume: a
  marker every command finishes or refuses on, refused while stopped once seeded, dotfiles
  and a planted symlink at the target handled, the accepted umpio.toml dropped, sessions
  told to restart. Until then: recreate it with `umpio init --virtual`.
- **Agent status for OpenCode,** as Claude Code and Codex report it (OSC 7501 and umpio's
  notifications): a plugin, on hooks OpenCode still marks experimental.
- **The UI's terminal, further:** its sessions' count on the env; `umpio agent run` in a tab,
  its state on the tab.
- **An env as a machine for agent managers** that reach machines over SSH: through umpio's SSH,
  helpers they start run inside the env, behind its gate.
- **Repo access, one question per account:** one token question per GitHub owner or Azure
  DevOps organization (naming the repos it reaches), and one review of all the answers before
  any is written.
- **Services that come back:** a command on every start (a database after `up` or an idle
  stop), then sidecars.
- **Private networks between envs:** envs you put on one network reach each other's servers
  by name (an API in one, its client in another); `umpio status` names who reaches whom.
- **Corporate networks:** egress through a company proxy.
- **Moving work:** `fork` of an env; seed from a git bundle and `umpio fetch` into
  `refs/remotes/umpio/<env>`.
- **`umpio run` jobs:** a clean-checkout start, a CI recipe.
- **Detached agents:** `agent run --detach`, `agent ps`, `agent attach`.
- **Orchestrators drive envs:** agent orchestrators (including the parallel-agent tools that
  give each agent only a git worktree) run each task in a umpio env through `umpio run` or an
  API, with the env's access requests and denials in the orchestrator's own approvals.
- **`umpio push`:** a reviewed copy-in.
- **The UI does what the CLI does:** editing an env's presets, tools, agents, ports,
  credentials and repos, removing it, and the questions `init` and installs ask (prompts and
  progress the UI streams).
- **Azure DevOps:** the `az` CLI (it addresses repos by ID) and Git LFS (served from blob
  storage); feeds with an Entra token from your `az` login instead of a PAT, for organizations
  that allow none, and publishing to a feed.
- **Shares, further:** into an env's own `/workspace` from its folder here (edit in your
  editor while the env hot-reloads; the relay keeps pull's fingerprints and never writes over
  the env's own edits), and two-way (`--write`, conflicts kept both ways, `.git` left out,
  and an audit of what comes back that host tools act on: `.git/config`, hooks, `.envrc`,
  editor and pre-commit configs).
- **The background watcher hands over in place,** once more runs through it: a new umpio takes
  its open links and forwarded connections (exec with the descriptors kept, the bytes read and
  not yet written carried along) instead of closing them for its successor to open again.

## Git over SSH

- **A key per env,** derived by the vault from a root secret, added as a deploy key.
- **Commit signing** by the vault (`gpg.format = ssh`).
- **An SSH proxy in the gate,** if repo scoping and the push guard prove necessary over SSH.

## Toolchains and agents

- **More ecosystems verified, in CI:** Maven, Gradle, Bundler, Composer, bun, deno, pipenv,
  pdm, hatch, conda, .NET, each run end to end with detection from its files; a job per
  toolchain.
- **Containers in an env** (testcontainers, compose), after checking what gVisor allows.
- **`devcontainer.json` read at `init`:** image, features, `postCreateCommand`, `forwardPorts`.
- **Model gateways:** Bedrock, Vertex, Azure OpenAI.
- **Your MCP servers** with their tokens in the vault (`[mcp.<name>]`).
- **Agents verified end to end:** GitHub Copilot CLI (hosts, paths, briefing file), Antigravity
  with a Gemini API key the gate holds.

## Configuration

Each change is a format migration (`cli/src/format.rs`), which `umpio doctor --fix` writes.

- An end to what VMs made by luoto 0.7 still get: the read-only shares folder (`machine.rs`,
  which `doctor` accepts) and the clones in it (`shares.rs`). It needs the mount taken off the
  VM in place, tried on such a VM: refused, the VM is made anew and its envs' volumes go.

## Internals

- The dev container's memory capped below its VM's: a build that runs out is killed in the env,
  not the VM's sessions (today the VM's own out-of-memory kill takes `podman exec` and the
  terminal freezes).
- Windows verified end to end, on podman's Hyper-V and WSL2 VMs and Docker Desktop.
- `umpio ui` says on the page when the background watcher isn't running (new egress doesn't
  show), not only on its own terminal.
- The vault's events while no env runs stored as they happen, not read back at the next start.
- Clippy's `needless_pass_by_value` across the workspace.

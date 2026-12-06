# Roadmap

Roughly in order; intent, not a schedule. What shipped is in [CHANGELOG.md](CHANGELOG.md).

## The name: umpio

luoto becomes umpio (Finnish: a sealed vessel) in the release with the configuration change
below; a Finnish company named Luoto works in the same field.

- **0.8.6 is the bridge:** its `luoto upgrade` and install.sh look in `umpio/umpio` first, take
  the product from the archive SHA256SUMS lists, check provenance against the repository that
  product is built in, and leave `luoto` a link to `umpio`. umpio's releases keep to that:
  `umpio-<version>-<target>.tar.gz` holding `umpio-<version>-<target>/umpio`, built in
  `umpio/umpio`. An older luoto's `luoto upgrade` finds no `luoto-*` archive there, so umpio's
  install line must also link a `luoto` it finds. For one release the binary also answers to
  `luoto`, and says the new name once.
- **Every channel forwards:** the repo moves to `umpio/umpio` once 0.8.6 is out (GitHub
  redirects the old URLs), the tap to `umpio/homebrew-tap` with the formula renamed
  (`formula_renames.json`), the bucket to `umpio/scoop-umpio` with `umpio.json` and a last
  `luoto.json` saying how to move, and images publish to `ghcr.io/umpio/*` while the old ones
  stay for older binaries. The release workflow's `IMAGE_OWNER`, `TAP_REPO`, `BUCKET_REPO`
  and `TAP_TOKEN` follow; no repo is ever made again at an old name, which would end its
  redirect.
- **What a machine holds keeps working:** config and data folders move once (`doctor --fix`);
  an env keeps its `luoto-` containers, volumes and networks (a volume can't be renamed)
  while new ones are `umpio-`; keychain entries are read under `luoto` and moved on the next
  write; `LUOTO_*` variables are still read.
- **A team's `luoto.toml`** is read while its repo has no `umpio.toml`, for as long as teams
  need.
- **umpio.dev** for the docs, and a new logo: a sealed jar with the orange dot inside
  (`docs/logo/`'s Inter subset needs the new letters). `luoto setup`'s splash becomes a
  firefly in that jar: faint, it wanders and flashes, each flash lighting the glass, then
  lands where the dot sits and stays lit, over "what happens in umpio stays in umpio."

## Security

- **GitHub: App only, pushes to a fork.** A pushed branch runs the repo's workflows with its
  secrets; push to a secrets-free fork and open pull requests across. Drops personal access
  tokens, whose reach luoto can't check. Needs a guided App setup (the manifest flow) first.
- **Install windows bound to the installer:** a per-run proxy credential, so other processes
  can't use the window.
- **Container hardening:** `nosuid,nodev` mounts, user namespaces on Docker; tunnel rules
  check the SNI inside the tunnel; client credentials stripped on every host.
- **Plain HTTP inside a CONNECT** inspected as the gate inspects HTTP, instead of denied with
  the tunnel rule that would pass it.
- **gVisor on Linux** set up by `luoto setup`.
- **The UI's terminal in an origin of its own:** xterm.js in a sandboxed iframe the page
  passes bytes to, so a flaw in the emulator can't reach the approval controls.
- **Nothing on the UI's page for the browser to pass on:** the terminal drawn by WebGL, not
  as page text, no translation offered, no DNS prefetching, and a test that the browser
  resolves no name while a terminal shows hosts and URLs.
- **The process behind a request,** named from outside by gVisor's runtime monitoring.
- **Malicious and brand-new package versions** refused at registry hosts (OSV `MAL-*`, a
  minimum release age).
- **Signed install and upgrade:** `install.sh` and `luoto upgrade` check a signature the
  release pipeline makes, not only the checksum beside the download.
- **AWS and GCP credentials outside the sandbox,** as Azure's are: the gate re-signs AWS
  requests (SigV4); the vault mints GCP tokens.

## Workflow

- **Turn an env virtual in place,** its folder moved beside its repos inside the volume: a
  marker every command finishes or refuses on, refused while stopped once seeded, dotfiles
  and a planted symlink at the target handled, the accepted luoto.toml dropped, sessions
  told to restart. Until then: recreate it with `luoto init --virtual`.
- **Agent status for OpenCode,** as Claude Code and Codex report it (OSC 7501 and luoto's
  notifications): a plugin, on hooks OpenCode still marks experimental.
- **The UI's terminal, further:** its sessions' count on the env; `luoto agent run` in a tab,
  its state on the tab.
- **An env as a machine for agent managers** that reach machines over SSH: through luoto's SSH,
  helpers they start run inside the env, behind its gate.
- **Repo access, one question per account:** one token question per GitHub owner or Azure
  DevOps organization (naming the repos it reaches), and one review of all the answers before
  any is written.
- **Services that come back:** a command on every start (a database after `up` or an idle
  stop), then sidecars.
- **Private networks between envs:** envs you put on one network reach each other's servers
  by name (an API in one, its client in another); `luoto status` names who reaches whom.
- **Corporate networks:** egress through a company proxy.
- **Moving work:** `fork` of an env; seed from a git bundle and `luoto fetch` into
  `refs/remotes/luoto/<env>`.
- **`luoto run` jobs:** a clean-checkout start, a CI recipe.
- **Detached agents:** `agent run --detach`, `agent ps`, `agent attach`.
- **Orchestrators drive envs:** agent orchestrators (including the parallel-agent tools that
  give each agent only a git worktree) run each task in a luoto env through `luoto run` or an
  API, with the env's access requests and denials in the orchestrator's own approvals.
- **`luoto push`:** a reviewed copy-in.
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
- **The background watcher hands over in place,** once more runs through it: a new luoto takes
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

Each change is a format migration (`cli/src/format.rs`), which `luoto doctor --fix` writes.

- One schema at every layer, `[install]` replacing `[deps]` and `[tools]`.
- With it, an end to what envs and VMs made by luoto 0.4 and 0.7 still get: the pre-0.4.4 env
  shim (`env.rs`), the old shares (`shares.rs`) and the VM's read-only shares folder
  (`machine.rs`, which `doctor` accepts).

## Internals

- Windows verified end to end, on podman's Hyper-V and WSL2 VMs and Docker Desktop.
- `luoto ui` says on the page when the background watcher isn't running (new egress doesn't
  show), not only on its own terminal.
- The vault's events while no env runs stored as they happen, not read back at the next start.
- Clippy's `needless_pass_by_value` across the workspace.

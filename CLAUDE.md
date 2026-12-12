# umpio — repo overview

Dev sandboxes that contain supply-chain attacks: tools run in a container whose only egress is
a per-env policy gate; a per-VM vault holds secrets outside the sandbox. CLI + local web UI.
User-facing docs: README.md (the overview and getting started), docs/ (the reference and
guides). Threat model: SECURITY.md. A user-visible change gets a CHANGELOG.md entry
([Changelog](#changelog)); ROADMAP.md holds only what isn't done.
main is protected: it changes only by squash-merged pull request, from a branch named for the
release (`packaging/README.md`). CI runs on pull requests (path-filtered) and weekly on main,
and merges, tags and releases a release pull request once it is ready and green.

## Layout

```text
shared/      types + policy engine + zeroizing `ctl` framing/client (`tun`, Linux-only, behind its
             feature; `frame` frames its packets); presets/, agents/, providers/, editors/ are TOML data
gate/        umpio-gate: explicit proxy, TLS interception, DNS, transparent catch-all, ctl socket
vault/       umpio-vault: in-memory secrets, per-env bindings, GitHub App token minting
tools/       `sandbox` helper (status/check/request/relay/mcp/selftest, internal ssh-agent,
             agent-setup, state, net, pty, live-watch and live-apply, provision) + init.sh +
             AGENTS.md
cli/         `umpio` host binary: runtime driver, env lifecycle, commands, `umpio ui` (axum)
frontend/    SvelteKit SPA embedded into `umpio` (rust-embed of frontend/dist)
image/       umpio-base dev image
docs/        first-session.md, commands.md, configuration.md, projects.md, how-it-works.md,
             install.md (the reference), agents.md (per-agent facts), guides/ (task by task),
             examples/, design/ (designs and their measurements), screenshots/,
             logo/ (README header, edited in nib with `just logo` and its `nib-local` MCP; its
             Inter is a subset of the letters it uses, so new text needs a new subset)
packaging/   Homebrew/Scoop templates + render.sh (release steps in its README)
install.sh   curl-pipe installer
integration/ spawned gate + vault against wiremock (`just it`)
Containerfile  gate / vault / tools images from one static (musl) build stage
```

## Conventions

- umpio enforces where the sandbox meets this machine, its secrets and the gate. Between
  sandboxes the user links, and in other deliberate choices, it shows what flows (one line at
  setup, then status) and leaves opinions to the guides: no refusal, no question.
- The boundary is runtime-agnostic: everything goes through `cli/src/runtime.rs` (podman,
  docker and Apple `container` flavours). Never call a runtime binary elsewhere; never rely on runtime DNS — the dev
  container's resolver and default route are the gate, set by umpio.
- The product's names in code (the project file, folders in containers, images, binaries, the
  instance, `UMPIO_` variables, labels, headers) come from `shared/src/identity.rs`, the UI's
  from `frontend/src/lib/identity.ts`; shell, Containerfile, justfile and CI files keep theirs.
- Adding an ecosystem, agent, model provider, editor or server API is a TOML file in
  `shared/{presets,agents,providers,editors,apis}`, not code. Presets use exact hosts; the preset test rejects
  risky wildcards. An agent or provider also gets its entry in `docs/agents.md` (hosts, known
  denials, what is verified).
- Policy order in the gate: parse destination once → policy → (only if allowed) resolve, vet
  every address, dial that address. Denied requests cause no upstream DNS/TCP/SNI.
- Events are serde-serialized JSON lines with `seq` + `run`; never hand-format event output.
  A `[[mute]]` only hides: every view of denials (egress, UI, notifications, run summary)
  filters through `events::Mutes`.
- An env has a folder (`[workspace] dir`), copied into its workspace volume on the first
  `up` (`umpio init` creates a missing one), or a remote (`[workspace] url`), cloned into
  `/workspace` inside the env on the first `up` (`repos::clone_workspace`), never both; or
  neither, a virtual workspace (`umpio init --virtual`), whose `/workspace` holds only its
  repos (maybe none), is never pulled and has no umpio.toml (`project::source`). A first repo
  for a workspace that is itself a git repository (not a launchpad) is refused with the
  `--virtual` way (`repos::nested_in_repo`), unless `--inside`. Of a
  clone, nothing reaches the host but `read_files` text, umpio.toml and the bundle of a push
  request (`push.rs`), and nothing it wrote
  runs, installs or is granted before the user's yes to its umpio.toml (`project::review`)
  and to its installs (`env::ask_installs`). `workspace/` owns env-from-cwd resolution and
  push/pull (tar over exec, so no VM file sharing needed). Anything that brings
  sandbox-written files to the host goes through its `risky_nested()` and path/symlink checks;
  `pull` never writes into the home folder or one that holds it.
- `base.rs` keeps a fingerprint per file of each folder copied into an env (written from the
  bytes sent, brought up to date by every pull, in the env's state); every pull judges a file
  by it (`base::judge`: the env's change is written, yours is kept, both is a conflict,
  nothing is deleted). `autopull.rs` owns the pull nobody reviews
  (`[workspace] dangerously_pull_on_stop`, only the env's own file; `umpio run
  --dangerously-pull`) and `autopull::stop`, the one way an env stops (CLI, UI, watcher): it
  reads the stopped env's volume through a tools container, never the running env, holds back
  `risky` and `autopull::unattended`, journals before it writes, and keeps its records in
  `<data>/pulls/<env>` (outside the env's state). The watcher stops such an env through a
  child umpio, and `autopull::recover` (every command's first step) finishes a pull cut short;
  a removal is never resumed.
- `repos.rs` owns an env's repos at `/workspace/<name>`: a host folder copied in, or a remote
  cloned in the env (through the gate, as the dev user) on `up`; seeded names live in the env's
  state. A `umpio.toml` names remotes only, never host folders.
- Toolchains are mise's job, driven by the project's own version files (`deps.rs` writes
  mise's system config; `detect.rs` previews the files at `umpio init`). Installs inside an env
  (`deps.rs`, agents) get egress only via `sync::with_grants`: expiring rules from preset data
  (`tools`) or hosts the user confirmed. Never install from the host side, and never grant a
  host just because sandbox output named it. `umpio init` again on a running env reads the
  same files inside it (`deps::detect_in_env`: size-capped, printed through
  `text::display`) and adds presets only after the user confirms; `up` offers the same after
  it clones repos.
- An install runs by part (`deps::Scope`: an approved package runs the packages and setup
  commands, a tool the toolchains), and a host the gate denies it is the user's to answer
  (`deps::Answer`: allow into `[install] hosts` and retry, stop, or later, which leaves a
  request pending); the terminal, `umpio approve --install-host` and the UI answer alike.
  `installs.rs` keeps how each part last ended (`installs.json` in the env's state) and reads
  what the env holds only when asked.
- `push.rs` owns a push the gate's guard refuses (a workflow change): the sandbox asks
  (`sandbox request --push`), umpio streams a bundle of the commits from the env, size-capped,
  into `<data>/pushes/<env>` (gone with the env), takes no ref but the branch asked for,
  fetches it fsck'd with no tags or hooks, shows the review computed here, and on a yes pushes
  with the user's git to the remote in the env's config: never forced, never tags, never to a
  branch the guard protects or the remote's default.
- Git hosts read repo paths in any case and a remote keeps the case it was cloned with, so
  their rules and injections set `ignore_case`. Remote rewrites are one file,
  `Compiled::git_config`, written to `/run/umpio/gitconfig` at `up`.
- The SSH key is a vault binding (`SshAgent`) that never leaves the vault, not even to the
  gate. The agent signs only logins to sessions a pinned host key bound
  (`shared/src/forges.rs`, plus `host_keys`; `vault/src/agent.rs`).
- Package feeds (`umpio feed` in `feeds.rs`; `packages.rs` tells the service from a URL, by
  host for hosted ones and by path for self-hosted): `feeds` on the service's credential,
  `[credentials.azure_devops]` (`azure::parse_feed`; the PAT on the organizations' packaging
  paths, as a feed's links name its files by ID), `[[credentials.github]]` (owners, a
  classic token, on the four package registries) and `[[credentials.git]]` (Gitea, Forgejo,
  GitLab feed paths, Bearer; a group's or instance's GitLab endpoint also reaches
  `/api/v4/projects/*/packages/**`, where its files link). GET and HEAD only. Stored packages
  redirect to signed storage URLs, which pass only as the gate's redirect permits
  (`Policy.redirects`, `gate/src/redirects.rs`): the exact URL a response named, for reads,
  ten minutes, without the client's auth, on a private address only where the redirect says
  (a self-hosted credential's `private` and its `storage_hosts`). Only a credential
  (`compile`) or a preset (`[[redirect]]`, whose targets the preset test checks) adds a
  redirect, never a rule, a project or the sandbox.
  Clients that send nothing without a login get placeholders the gate replaces: a netrc
  (`Compiled::netrc`, `/run/umpio/netrc`) and a cargo credential provider.
- Azure (`[credentials.azure]`, not Azure DevOps' `azure.rs`): audiences, their hosts and
  name rules in `shared/src/azure_identity.rs`; one binding per audience. The gate answers IMDS
  itself (`gate/src/imds.rs`) with placeholders (real header, the claims tools read, unusable
  signature) and never returns a real token; injections carry the methods their rule allows.
  The vault mints service principal tokens (`vault/src/entra.rs`, only
  `login.microsoftonline.com`); `azcli:` refs read the host's `az`
  (`cli/src/azure_identity.rs`) and are only the Azure bindings' (`compile` refuses them
  elsewhere), and the watcher renews them before they expire, into a vault that holds them.
  An env's own file is the only place for it.
- `project/`: a repo's `umpio.toml` is untrusted. It layers in (`env::plan`) only as the
  exact text the user accepted (kept in the env's state); changes need a fresh accept. Never
  let it carry secret refs or mutes or skip `RuleOrigin::Sandbox` validation, and print its
  strings through `text::display`.
- `library.rs` owns config.toml's `[library.<name>]`: credentials (never `azure`) lent to an
  env whose own file names them in `uses`, under its own (`library::lend`, in `env::own` and
  `env::layered`, which a command reads once through an `env::Env`, never across a question).
  A check whether the env has a credential reads `env::own`; a change writes its file alone.
  An env's own `-name` in `presets`, `agents` and `[install]` drops what layers under it give
  (`Drops` in `config/types.rs`, applied in `env::layered`); nowhere else takes one.
- `baseline.rs` owns the organization baseline (`paths::baseline`, a file of the machine's):
  `env::layered` puts it on the config, `compile` leaves out what it refuses (`left_out`,
  each line with its removal command), `rules::risks` refuses it, and opening egress,
  choosing isolation and `up` ask it; none has its own copy. A file that doesn't load fails
  every one of them.
- `trust.rs` owns the CAs trusted besides the public roots: an env's `[cas]` for the hosts it
  names (never a public suffix or a host the gate adds a credential on) and config.toml's `cas`
  for every host, into `Policy::upstream_cas` (exact, wildcard or `*` keys; the gate verifies
  with the most specific match, which holds every key covering it) and the dev container's
  store (`env/cas`, which init.sh installs). A `umpio.toml` only asks (`[needs.ca]`).
- `needs.rs` owns its `[needs]`: one `Need` variant per kind, with its check, review line,
  snippet and question in one `impl`. What the team knows of a need is a table named as it
  (`[needs.azure]`, `[needs.custom.<name>]`), offered first; the answer goes in the
  developer's own env file.
- `vars.rs` owns `[env]` and `[sandbox_secrets]` (`umpio var`): a name lives in one of the
  two, never one `shared::umpio_sets`; a project's `needs.sandbox_secrets` and the
  sandbox's variable requests (`Install::Var`, a plain value it may suggest; never a secret)
  ask through it, on a terminal or in the UI (`vars::approve_with`). It refuses the names umpio
  sets in the env (`vars::umpio_names`) and the shell's own (`shared::variable_refused`).
- Config files carry their format (`version`, 1 when missing); `format.rs` upgrades every
  file in memory before it is parsed, its notes said once a file as the command ends (with
  `umpio doctor --fix`) unless the command wrote the file, and saving an env file writes the
  current format, keeping the old file beside it when the upgrade changed more than
  `version`. A config change that would break an existing file is a step in `MIGRATIONS`
  instead: its notes name each key it drops or renames, and a test loads a file in the old
  format. `umpio doctor` reports config.toml and env files an upgrade changes and `--fix`
  rewrites them (a copy kept). A `umpio.toml` is upgraded without a word while no step changes
  what it may hold; a step that does must show the team the diff to commit. Unknown keys stay
  errors.
- `servers.rs` owns `[servers]` (`umpio server`): an API code in the env calls, on its exact
  host and port; the gate opens only the endpoints of the APIs it names (`api`, data in
  `shared/apis`) and its `paths` (neither: every path), websockets only with `ws`, and adds its
  token on that port only, in a header or `param` (over plain HTTP only to this machine,
  `Policy.plain_http_credentials`; never where another credential goes: two credentials never
  set one header or parameter on a request, `check_server_tokens`,
  `check_custom_credentials`). Any API works with `paths` alone; a known one only makes
  it easier, and is its inference interface only: its data file says what it keeps closed
  (what stores data, acts on the account, or reaches out from this machine), which `server
  add` shows beside `--path '/**'`. Each part (an API's endpoints with its methods, the
  server's own paths) is a rule and an injection of its own; on a provider's host the
  provider's server-tool `body_denies` apply; hosts go through `normalize_host`. A server with
  an API agents start on is a model server: how an agent uses one is data (`[model_server]`
  in `shared/agents`); `agents::configure` writes it, and removes what a gone server had.
- `personal.rs` data only flows host → sandbox, on every `up`.
- `shares.rs` owns `[shares.<name>]` (`umpio share`): a folder of this machine or another
  env's `/workspace` (or a folder under it), kept live at `/shares/<name>` in a volume of the
  receiving env's own, mounted only while it has a share; umpio's VM mounts none of your
  folders. Only the env's own file names one (`import` drops an archive's); a folder of this
  machine passes `shares::checked` (inside home but not home or app data, or on a disk; never
  a key folder) whenever its relay starts. `liverelay.rs` runs in the watcher: `sandbox
  live-watch` in the source (or the same `shared::live::source` engine reading a folder
  here with `notify`) joined to `sandbox live-apply` in the receiver over `exec`. The source
  says what is gone: a delete, and after a listing again (a `.gitignore` changed, an event
  missed) whatever it told of and no longer lists, before what it lists; a file's frames, once
  begun, go before anything queued. It reads nothing through a link, `.gitignore` included:
  each folder above a file must be one, when listed and when sent. `never` matches any name in a
  path; under a left-out folder an include takes back only what it names. Every frame passes
  `liverelay::Check` (plain paths, kinds, the share's caps, a file's bytes no more than listed
  and matching their hash), and its caps count all the receiver may hold (folders made above
  an entry, a gone folder's contents, a file's bytes until another lands); bytes stay in
  memory. The source sends no more than the credit
  granted, returned for every frame as it is taken, or its relay ends; so does one whose
  receiver leaves its requests unread; neither env waits on the other, and a relay's `Drop`
  kills its helpers and never joins its threads. The receiver writes without following links
  (`fstatat` then `openat` and an inode check: gVisor ignores `O_NOFOLLOW` with
  `O_DIRECTORY`), lands a file by rename once hashed, never deletes by a file's absence and
  removes a folder only once empty. Nothing is read back for the source. A removed share's
  folder goes only after its relay is dropped (the watcher; an env whose file doesn't read
  keeps its shares as they are), and `up` prunes what the config no longer names
  (`liverelay::prune_step`, or `sandbox prune` in a mount helper, where one runs: each renames
  a folder before removing it, and a mount point can't be renamed where its mount is seen,
  which under gVisor the env isn't). A mounted share (`mount = true`) has no relay: see
  `mounts.rs`.
  `/run/umpio/live.json` (`shared::live::View`) tells `sandbox status` what an env
  receives and sends, and which of its folders are the user's own, mounted.
- `mounts.rs` owns served mounts: a folder of this machine (a share with `mount = true`, or
  `[workspace] mount`) that the env reads and writes itself. The watcher serves each from
  `fileserver/` (the core decides what a request means; `unix.rs` and `windows.rs` make the
  calls, relative to the folder's handle, never through a link or out of the folder) over an
  `exec` to `sandbox mount`, the FUSE client (`tools/src/mount.rs`), which reaches its mount
  point without following a link. The client runs in a mount helper (`Place::Helper`:
  podman, Docker; root, no network, its mounts passing into the env's volumes) or in the dev
  container (`Place::Dev`: Apple, and Docker under Sysbox, with `SYS_ADMIN` and
  `/dev/fuse`). Only the env's own file mounts; `shares::checked` and `shares::mountable`
  judge the folder whenever a mount starts. Nothing removes a volume (`remove_volume`) or a
  share's folder while a mount holds it (`Mounts::busy`, `mounts::held`); the helper goes
  before the env's volumes. A workspace filled by copying is never mounted later, nor the
  other way (`env::fill_agrees`).
- `archive.rs` is the file `umpio export` writes and `umpio import` reads (`transfer.rs`):
  untrusted input, so every entry is decoded, checked and written anew. Volume contents move
  only through a container in the env's user namespace (`env::dev_id_map`), never onto the
  host; secrets, the CA and the vault token never go in.
- `ssh.rs` owns `<config>/ssh_config`; never edit the user's `~/.ssh/config`. A connection's
  sshd runs what a tool sends (a command, a script on stdin) in bash as a login shell and the
  user's own shell only on a terminal (`connect::SSH_SESSION`), as `exec` sessions do
  (`connect::LOGIN`): tools write POSIX, and the user's shell may be fish.
- Secret values never touch disk or argv: host resolves refs into a zeroizing batch
  (`secrets::ResolvedBatch`) and pipes them over `exec -i` stdin to the vault as
  `ctl::to_json` (sized exactly: a growing buffer leaves unwiped copies when it moves);
  `shared::ctl` reads requests into one `Zeroizing` buffer that wipes the old as it
  grows. The vault runs undumpable (`PR_SET_DUMPABLE`) and wipes on `SIGTERM`/`SIGINT`; `umpio`
  sets no signal handler for this (the kernel clears an ended process's memory, and a handler
  would outlive the step that set it). Per-run env for the sandbox goes to its `/run/umpio`
  tmpfs.
- `machine.rs` owns umpio's podman VM on macOS/Windows: no host mounts (a VM made by umpio
  0.7 or older may keep its read-only shares folder, which `doctor` accepts and nothing uses),
  a subordinate ID range per env, gVisor plus the `umpio-runsc` wrapper (podman keeps a
  container's runtime path but not its flags). The remote podman client can't choose a runtime, so gVisor containers are
  created by podman inside the VM (`podman machine ssh`); every later call uses the connection.
- On Apple's `container` (`Flavor::Apple`) every container is a VM; there is no umpio VM. The
  dev container has no NIC: its only path is the tun link to the gate (`shared/src/tun.rs`;
  `sandbox net` at the dev end, `gate/src/system.rs` `tun_link` at the gate's), whose two
  published sockets the watcher joins (`tunlink.rs`). Never give it a vmnet network: Apple's
  are host-only and reach every Mac service listening on all interfaces. The gate is only on
  the env's NAT network, which `env::down` removes with the gate (a network whose containers
  start again can keep a silent DNS; `up` makes both anew); its vault socket is a broker
  (`gate/src/uplink.rs`) over links the watcher opens to the gate's published uplink socket
  and joins to the vault's published socket after a line naming the env (`tunlink::Uplinks`).
  macOS's NAT for VMs translates only out of the primary interface (pf anchor
  `com.apple.internet-sharing/shared_v4`), never onto a
  VPN, so the gate's dials under an `allow_private` rule, to private and public addresses
  (`host::leaves_host`), go over links the watcher opens to its published `dial.sock`
  (`gate/src/hostdial.rs`); the watcher checks the address again and connects from the Mac
  (`cli/src/hostdial.rs`), refusing its own addresses and the runtime's networks, which the
  gate then dials itself. Apple caps no container's output: a gate writes its events to a capped file in its volume
  (`UMPIO_EVENTS_FILE`), which umpio reads through `umpio-gate events` (`events::in_file`),
  and init.sh closes the dev container's output once ready (`UMPIO_OUTPUT=startup`).
  A volume is a sparse disk image that keeps what deleted files used unless its filesystem
  discards: `up` sets that once per volume, while the env is stopped (`env::discard_volumes`,
  a tools container with `SYS_ADMIN` and no network).
  A VM's vsock device (its published sockets, `exec` streams, its agent) stalls whole, with a
  vCPU, while one write waits for a reader on the Mac, and only killing the VM ends that.
  Between two VMs umpio never waits on one to take what the other sent (`tunlink.rs`: past a
  bound a packet is dropped, an uplink ended); a host dial reads ahead of its server by that
  bound, then waits for it (`hostdial.rs`), so a server that stops reading but stays
  connected holds the gate's VM up. Read every `exec`'s output as it comes.
- `disk.rs` reads sizes and free space (podman and docker print them differently; its parsers
  read both) and picks what `umpio prune` removes: this instance's images by repository (an
  unnamed one by podman's names history, or the build stages' `umpio.build` label), never one
  a container uses or either instance runs, never a volume. Sizes walk every volume: never on
  the UI's polls.
- `used.rs` keeps, in an env's state folder, when it was last used (`up`, the watcher's
  idle look finding something running, a stop) and what its repos held as it stopped
  (`env::down` asks `repos::unpushed` while the dev container still runs). `prune.rs`
  (`umpio prune --envs`) removes stopped envs by that age through `commands::remove_env`;
  it never starts an env to look, so one with no record of its stop holds work, and a
  folder's files are compared from the stopped volume (`autopull::unpulled_stopped`).
- `watch.rs` is the one background process per config dir; port forwarding (`ports.rs`) goes
  through `exec … sandbox relay`, never a network path; on Apple it keeps the tun links and
  the gates' vault links. It alone follows each running gate and the vault, once each
  (`history::Followers`), into the event store (`history.rs`, `<data>/events.db`) and its
  notifications; `umpio ui` follows nothing: it reads the store, hears of new rows by looking
  every 250 ms (`ui/live.rs`), and starts a watcher while an env runs. Its desktop
  notifications (`notify.rs`) pass sandbox text to the OS notifier cleaned, capped and as
  arguments, never inside a script.
- `from_luoto.rs` is all umpio does for a machine luoto used, so it goes in one piece at 0.10
  (with `tools/src/from_luoto.rs`, its tests in `cli/tests/from_luoto.rs` and
  `cli/tests/install.rs`, and the blocks marked `luoto -> umpio` in install.sh and init.sh);
  nothing else names luoto. `main` calls its `first` before every command, the watcher's
  included, never `run` (tests call `run`); folders that don't move end the command. Its move
  of what luoto made holds a lock, never replaces a volume it didn't make, and stops luoto's
  containers by name, not through `autopull::stop`: the work moves whole and pulls on its next
  stop. `up` refuses an env not yet moved, and `uninstall` removes what a move still owes.
- `report.rs` (`doctor --report`) writes nothing that hasn't passed its `Redactor`;
  `uninstall.rs` removes only what this instance (`names::instance`) made.
- What umpio runs as root in a dev container goes through `Exec::root` (or `user("0")`), which
  starts it through `sandbox root` (`tools/src/root.rs`, init.sh too) in root's own environment,
  never the image's, in `/`; it takes no path or name the env wrote (a package is one
  from the image's sources, `api::package_file`), and writes nothing where the env's user
  could plant a link (init.sh writes the user's files as the user); what to find as the user
  finds it (mise, a shell) is looked up as the user. With `sudo = false`
  (`no-new-privileges`, no sudo rule; `env::sudo_off_enforced` says where) that is all that
  keeps the user from root, and the self-test's `no_root` checks what it can.
- `up`'s calls into a running dev container go as one `sandbox provision` exec per batch
  (`cli/src/provision.rs`, `shared::provision`, `tools/src/provision.rs`): a module
  builds a step once, for a batch or an exec of its own (`provision::run`, what a step the
  helper didn't answer gets). The helper starts as root and runs root's steps as `sandbox root`
  does, a user's as that user (never uid 0), each only once the steps it is `after` succeeded;
  inputs are read into exact-size `Zeroizing` buffers, each wiped after its step. A read run
  ahead (`Ahead`) is taken only by the same step, and a write that makes it stale clears it.
- Control of gate/vault is only via the ctl unix socket reached through the runtime's exec.
- Gates share no network with each other or the vault: a gate reaches the vault on a unix
  socket of its env's (`shared::VAULT_SOCKET`), and the vault takes a token only on its
  own env's channel. On podman and Docker that is `<env>/vault.sock` in the vault's socket
  volume (`names::vault_sockets`), made by the vault's `Bind` (so `start_gate` binds before
  the gate starts), and the gate mounts only that folder, read-only.
- The UI API requires the per-run token; keep Host/Origin checks on any new route.
- `terminal.rs` owns `umpio ui`'s terminal: a login shell that `sandbox pty` holds in the env
  past any one viewer (`tools/src/pty.rs`: a holder per session, forked from the `exec` that
  starts it, keeping its screen in libghostty-vt, `tools/src/vt.rs`). umpio attaches only to
  the sessions it recorded (`terminals.json` in the env's state), through `exec -i … sandbox
  pty attach` per WebSocket, never `-t`; an attach ends after
  `shared::pty::HANGUP_AFTER` without a frame from this side, the session doesn't. A
  viewer gets the screen, then the output within the credit the browser returns, and the
  screen again once it fell behind; a second viewer takes over. This side reads every byte as
  it comes, stderr too, and ends an attach whose env ignores credit. A session ends when its
  tab closes it, its shell exits (how is kept a while for a viewer), the env stops (`down`
  hangs sessions up first), or nobody viewed it for 30 minutes with no job in it; its shell
  alone keeps no env from its idle stop (`idle.rs`). The WebSocket's upgrade carries the token
  in its `bearer.` subprotocol and needs the UI's own Origin.
- `ui/api.rs` holds no policy logic: its routes call the core the CLI uses (`rules.rs`,
  `init.rs`, `project/`, `sync.rs`, `credentials.rs`), so the two can't drift.
  `credentials.rs` lists an env's credentials as people see them (what for, the ref through
  `secrets::shown_ref`, hosts, vault state, the command that changes it), never a value.
- Gate, vault and `sandbox` are Linux binaries; Linux-only modules are `cfg(target_os =
  "linux")` so the workspace still builds on macOS/Windows.

## CLI conventions

What the CLI asks and prints follows one grammar, whatever the feature:

- **Questions** (inquire, through `wizard.rs` and `prompt.rs`): the recommended or least
  privileged answer comes first and is preselected, marked `(recommended)` where the choice
  needs it. Labels are plain words with a short description, never config keys
  (`oauth_token`); a long how-to shows once, after the pick. Every menu carries the shared
  help line naming its keys. Esc goes back one question; at the first it means "later"
  (nothing written) or, when changing a setting, "unchanged". A weaker choice (login inside,
  a write grant) is written only when picked, never because of Esc, a bare Enter or a missing
  terminal, unless that no-terminal default is documented. A menu with one option is no
  question. A yes a command needs that doesn't come (a no, Esc, no terminal) ends it with
  `prompt::declined`: exit 1, and the command line with `--yes`.
- **Nothing is stored before what it is for is confirmed:** a pasted secret reaches the
  keychain or 1Password only for an env that exists or is being changed.
- **A step that writes config ends with one summary:** the thing, what it is set to (a ref
  through `secrets::shown_ref`, never a value) and the command that changes it (`umpio agent
  auth`, `umpio repo auth`), never `umpio edit` or hand-edited TOML.
- **Say a thing once.** A warning repeated on every `up` is one the user can act on. "Ready"
  means it works; an agent without a credential is "installed". A command asks only about what
  it names.
- **Commands and flags:** `-e` is on each command that acts on one env (`EnvArg`, or
  `GroupEnv` for a group's commands), never global; a duration is `--for`, `--timeout`,
  `--idle` or `--since` with a unit (`rules::parse_duration`); following output is
  `-f/--follow`; replacing a file is `--overwrite`; `--json` prints what the text shows.
- **Errors and hints** give the cause in one line and the command that fixes it, in
  backticks, with `-e`. Without a terminal nothing blocks: the message gives the scripted
  form with the real choices (`--credential oauth_token=<ref>`, `--access push --token
  <REF>`). An env that isn't running is "env `x` is not running", then the command; a name the
  env lacks names the command that lists them.
- **Output:** prose wraps at 80 columns (`text::columns`, `text::wrap`; doctor's lines in
  `Checks::say`), a table's rows fit the terminal, 80 when piped (`text::table_columns`), and a
  digest shown to people is cut to 12 digits (`text::short_digests`), whole in `--json` and
  `doctor --report`. Text from the sandbox or a remote goes through `text::display` /
  `text::Relay`; what a command prints, through `progress::tool` (in the env) or
  `progress::host` (on this machine): on the terminal after `o`, with `-v`, or its last lines
  when it fails. Anything that can take over a second runs in a `progress::step` (an action
  the user should see: its own line) or a `progress::wait` (quick when all is well: named on
  the spinner's line only while slow); a line printed during either goes through
  `progress::say`, and a question or `op` runs in `progress::pause` (`prompt::Ask::ask`
  does). Style only through `style.rs` (`style::out()` / `err()`, the `out!`, `err!`, `head!`,
  `heading!` and `block!` prints) and `prompt::theme`: what a step made or a block is about
  bold; keys, column headings and asides dim; what a line names in backticks bold, the
  backticks kept (`out!` / `err!` read only the backticks of their format string, never an
  argument's; `out_text!` is for text umpio composed before the print); the answer Enter
  picks bold in `[Y/n]`; markers (`●`, `?`, `→`) in the UI's
  accent, umpio's only color of its own, never text; `umpio:` of an error in the terminal's
  red and `warning:` in its yellow, the message in the terminal's color. Format plain, style
  as it is printed (escapes take no columns), and style around sandbox text, never inside
  it. Plain when the stream is no terminal and under `NO_COLOR`. Times are local.
- **The splash** (`splash.rs`, the logo's jar and its firefly) opens `umpio setup` on a terminal: animated
  while setup detects the host, still under `NO_COLOR` and where the terminal lacks the
  columns or rows for it (`splash::plan`), ASCII without UTF-8, absent without a terminal.
  While it animates, a frame and a line printed under it are each one write through its
  `Stage`, any key ends it, and no question or spinner draws. A first setup (its config names
  no runtime yet) ends with its own line naming `umpio init`, a later one with a `next` row,
  and neither once an env exists (`setup::next_step`).
- **A line said for fun** (`init::nod`) goes only to a person at a terminal: on stderr, last,
  never quiet, piped or under `--json`, and it changes no other line or the exit code.

## Requests and approval

How the sandbox asks and the user decides, in the CLI, the UI and the sandbox alike. A change
to one of these changes the test named for it, on purpose, and this list with it.

- **What it may ask:** anything a rule of the user's may be (`RuleOrigin::Request`): a URL on
  another port asks for that port inspected, `host:port` a tunnel on any port, `--ws`
  websockets, wildcards and ranges; and a push the guard refuses, reviewed as commits, never
  as a rule (`push.rs`). Never a CA, never private access it didn't ask for. A
  `umpio.toml` or an install applies without a question, so `RuleOrigin::Sandbox` is
  stricter. The gate's 403 names the request that works (`respond::fix`).
- **Risk is decided once:** `validate_rule`, the organization baseline and
  `Policy::credentials_reached`, through `rules::risks`. `umpio approve`, the UI
  (`rules::approval_risks`) and the sandbox's own output (`risks_said`) show that list and add
  none of their own; a baseline refusal names the narrowing it allows (`--host`, `--inspect`).
- **Less, never more:** an approval may narrow to read, methods, paths, one host of a
  wildcard or range, or a tunnel inspected (`Narrowing`, `AccessRequest::grant`), and nothing
  wider. The UI offers each, with the hosts the env tried, and shows the `umpio approve`
  command its choice equals; a rejection's note goes to the sandbox.
- **Shown before the decision:** the UI checks as the choice changes, keeps the last answer
  until the next, and has one approve button, relabelled "Approve anyway" in place; refused
  or unchecked, nothing approves. `umpio approve` prints them, then asks once.
- **One vocabulary:** "on your network or VPN" for private access, "uninspected tunnel",
  "websockets too", a target as `host:port` with an IPv6 address bracketed
  (`AccessRequest::target`, `requestTarget`).

## Working on this repo

- A source build is the `umpio-dev` instance (`names::instance`): its own config dirs, vault,
  env subnets and ID ranges (`names::env_octets`), `umpio-dev-<env>` names,
  keychain service and UI port, in the same VM as an installed release, whose envs it never
  touches. `just link-dev` links
  `~/.local/bin/umpio-dev` to the debug build.
- The sandbox helper links libghostty-vt on Linux (`tools/libghostty.sh`: its release tarballs
  and Zig, pinned and checked): `just libghostty` builds it into `target/libghostty-vt` (or set
  `LIBGHOSTTY_VT_DIR`); the images build their own, and a macOS build needs none.
- `just images` builds images (tag `dev`); `umpio-dev setup --build` does the same. On Apple's
  `container`, `UMPIO_RUNTIME=container just images`: both size its builder VM (every CPU, half
  the RAM; its default 2 GB is too small for the workspace).
- `UMPIO_HOME=<dir>` isolates config/state for experiments (copy `config.toml` in: it names
  umpio's VM and gVisor). `UMPIO_TRACE=1` prints every runtime call with start time and
  duration; each call is a round trip into the VM, so `up` is as fast as its call count.
- `just dev`: `umpio ui` API on :7878 + Vite on :5173 (proxying /api). Open the token link
  printed by the backend on :5173 instead of :7878.
- `just types` regenerates the UI's API types (`frontend/src/lib/generated/api.ts`) from the
  Rust types `ui/api.rs` sends and takes (`cli/tests/api_types.rs`); `cargo test` fails while
  the committed file differs, and `yarn typecheck` checks the UI and the e2e fixtures against it.
- `just test` (unit), `just it` (integration), `just e2e` (pull-on-stop, gRPC, shares, mounts,
  servers on this machine, an older config format, the UI's terminal and sudo off, against a runtime:
  envs made and removed in the `umpio-dev` instance), `just test-ui`
  (Playwright), `just test-ui-live` (the page against the built `umpio ui` on a stub runtime:
  CSP, lazy chunks, the terminal's socket), `just lint`, `just format`, `just shots` (the docs'
  screenshots and animation, `e2e/reel.ts`; needs a runtime and ffmpeg).
- `just review-ui` renders the UI's corner cases (`frontend/e2e/review/scenarios.ts`) under
  a matrix of widths, themes, zoom and locale, fails on a UX problem the probes find that
  `known.ts` doesn't list, and writes a contact sheet (`playwright-report/review/`);
  `just review-ui-claude` adds Claude's reading of the screenshots (Anthropic credentials).
- A change carries the cheapest test that fails without it:
  - a rule: a unit test beside it; over many inputs (paths, hosts, configs, frames), a
    property from a fixed seed with no regressions files (`PROPTEST_RNG_SEED=<n>` explores),
    and a failure it finds becomes a named test beside its fix. `compile/props.rs` checks
    what `compile` makes of servers and credentials against a `Model` built from the config
    and the data files, never from `compile`'s output: a new credential kind, provider or API
    joins its generators and the model. `relay_sim.rs` runs a share in one thread (the real
    `Source`, the relay's `Check` and credit, a model of `live-apply`) and a hostile
    watching side (`UMPIO_SIM_CASES`, `UMPIO_SIM_SEED` search further). The gate has no
    proptest: its properties (`screen_props.rs`) use a seeded generator;
  - a command as people run it: `cli/tests/cli.rs`, the built binary in a home of its own on
    a stub runtime, `umpio ui` included; every run checks 80 columns and that an error names
    its fix;
  - what people read: `doc_tests.rs` loads every TOML block in the docs as the file it shows
    and parses every `umpio` command in them, the agents briefing and the UI
    (`frontend/e2e/fixtures/commands.txt`);
  - what a released version wrote: `cli/tests/fixtures/upgrade/<version>/` (env files,
    config.toml, an archive's head, an env's state), added at each release; every later
    version loads them;
  - gate and vault against upstreams: `just it`; a real runtime: `just e2e`.

  Before a release, the `release-review` workflow (`.claude/workflows/`) reviews the branch;
  its coverage area names the harness an untested change belongs in. Worktrees sharing one
  `CARGO_TARGET_DIR` overwrite each other's binaries, so `cli.rs` and `just it` there can run
  another worktree's build.
- CI runs the `cli` and `shared` tests on Windows too, where a temp path is
  `C:\Users\…`: formatted into a TOML basic string (`"…"`) its backslashes are escapes, so use a
  literal string (`'…'`) or serialize it; a path in a shell line needs `#[cfg(unix)]`.
- After changing gate/vault/tools code, rebuild images and `umpio up <env>` to pick them up;
  dev containers keep running (`umpio up --recreate` recreates them, volumes kept).

## Changelog

CHANGELOG.md is the release notes for people who use umpio, in Keep a Changelog 1.1.0 (the
`coding-style:changelog` skill has the full rules):

- An entry is a change someone outside could notice: a command, flag, setting, default,
  output, a bug they could hit in a released version, a security fix. Refactors, tests, CI,
  and how or why something was built stay out.
- It goes under `## [Unreleased]`, in its group (Added, Changed, Deprecated, Removed, Fixed,
  Security). One line where it fits, two at most: the final behaviour; Changed says old → new,
  Fixed names the symptom. An absolute link to a guide carries the detail.
- `## [Unreleased]` is one release: a fix to something new in it edits that entry.
- A breaking change leads its group with `**Breaking:**` and the new name; patch releases only
  add and fix. No third-party tool names but providers'.
- Releasing renames `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and adds its compare link
  (`packaging/README.md`); the release workflow extracts that section.

## Out of scope

See Limits in docs/how-it-works.md.

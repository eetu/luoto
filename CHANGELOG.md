# Changelog

Notable changes to umpio (luoto until 0.9.0) are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and umpio uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): while it is 0.y, a minor
release may break.

## [Unreleased]

### Fixed

- A write the env's read-only credential refused (a cloud API's, Azure's, a custom one's)
  got a 403 naming `umpio allow --write`, which sends it without the credential: the 403 now
  names the credential's own setting.
- Under load, the gate could open a new connection to the vault for a credential instead of
  reusing the one it keeps open.

## [0.9.2] - 2026-12-10

### Added

- `umpio share add --mount` gives an env a folder of this machine itself, every file, both
  ways ([guide](https://github.com/umpio/umpio/blob/main/docs/guides/shares.md#a-folder-mounted)).
- `umpio init --mount` mounts the env's folder at `/workspace` instead of copying it in
  ([guide](https://github.com/umpio/umpio/blob/main/docs/guides/shares.md#the-envs-own-folder-mounted)).

### Changed

- `umpio list` and `umpio rules` use a wide terminal's whole width.
- gVisor envs keep the files of a tree up to 100,000 cached, so `git status` in a large repo
  stays fast; the first `up` after an upgrade brings umpio's gVisor settings up to date.

### Fixed

- With Docker running containers under Sysbox, as Docker Desktop's Enhanced Container
  Isolation does, the vault never came up.
- `umpio setup --build` failed on Docker without buildx at the tools image.
- When the vault or a gate refused a change, umpio said only `podman failed:`, not why.
- On Windows, a script reading `umpio up`'s output waited for as long as the watcher it
  started ran.
- On Windows, `umpio setup` refused umpio's VM under WSL2, which WSL gives your drives: it
  turns them off in it now, with Windows programs and the GPU.
- `umpio upgrade`, `prune`, `doctor` and `setup` printed lines past 80 columns: they wrap
  now, and image digests are shortened (`doctor --report` keeps them whole).

## [0.9.1] - 2026-12-08

### Fixed

- `umpio ui` at an address it doesn't have shows a page of its own (a 404), not a bare error;
  an unknown `/api` path answers a JSON 404, not the page.
- `umpio list` ran past 80 columns with the release's image and with a long remote or
  folder: each now goes under the env, the image only when the env sets its own, its digest
  shortened; `--json` keeps both whole.
- `umpio setup` suggested `umpio init` even where envs already existed.

## [0.9.0] - 2026-12-07

### Added

- An `umpio.toml` pins toolchains its repository's own files don't, in `[install.tools]` (Java
  for a pyspark project, say); `umpio project suggest` carries an env's into it.

### Changed

- **Breaking:** luoto is now umpio: `umpio`, `umpio.toml`, `UMPIO_*`, `~/.config/umpio`. Its
  first command moves what luoto kept: folders, keychain entries and envs (each stopped, its
  volumes copied). A `luoto.toml`, and a script install's `luoto` command, still work for now.
- luoto 0.8.5 or older, installed by script, can't `luoto upgrade` to umpio: install it as in
  [Install](https://github.com/umpio/umpio#install), and its first command moves the rest.
- Homebrew carries no trust across the tap's move: `brew trust --formula umpio/tap/umpio`, then
  `brew upgrade` moves luoto to umpio.
- `[install]` replaces `[deps]` and `[tools]`, one table in `config.toml`, an `umpio.toml` and
  an env's file: `packages` (was `system`), `run`, `hosts` and `tools`. Older files are read as
  they were; `umpio doctor --fix` rewrites them.
- umpio's VM, which `umpio setup` makes on macOS and Windows, gets half this machine's memory
  (4 to 16 GiB), not a quarter; `podman machine set --memory` resizes one made before.

### Fixed

- The UI's panel, opened just as the page loads, no longer starts a second shell beside the
  one the env holds.
- `umpio status`, `vault status` and `doctor` no longer call an empty vault locked, or say to
  unlock it, when nothing needs a secret from it; the UI no longer calls a restarted one unused.

## [0.8.6] - 2026-12-06

### Added

- luoto is being renamed umpio: once umpio is out, `luoto upgrade` and install.sh install it
  from its new repository, checked as before, and leave `luoto` a link to it.

## [0.8.5] - 2026-12-05

### Added

- `luoto sudo off` (`sudo = false`, `luoto init --no-sudo`) leaves an env's user no way to root:
  system packages come only through installs you approve. Podman and Docker ([sudo](https://github.com/eetu/luoto/blob/main/docs/configuration.md#sudo)).
- `-name` in an env's `presets`, `agents` or `[deps]` lists drops what `config.toml` or its
  `luoto.toml` gives it; `luoto agent rm` writes it for an agent the team's file gives.
- Credentials several envs share are kept once in `config.toml`'s `[library.<name>]`; an env
  that names it in `uses` gets them under its own ([configuration](https://github.com/eetu/luoto/blob/main/docs/configuration.md)).
- `luoto config show -e <env>`: each setting the env applies, marking what `up` leaves out (its
  file's drops, what the organization baseline refuses, a rule past its `expires`); `--origin`
  adds the file each came from.
- HTTP/2 without TLS (h2c, gRPC's plaintext mode) is inspected like any HTTP, from a tool that
  ignores the proxy or through a CONNECT.
- An organization baseline, a file of the machine's, holds every env to no `*` rule or open
  egress, no tunnels, or gVisor ([baseline](https://github.com/eetu/luoto/blob/main/docs/configuration.md#organization-baseline)).

### Changed

- An env left running across the upgrade to this release needs one `luoto up` before SSH,
  installs, port forwarding and its idle stop work; commands and the watcher's notice say so.
- An unchanged `luoto up` makes 3 calls into the env instead of up to 14, and takes about a third
  less time.
- `luoto ui` reads again only what an event changed, at most every 2 s, and polls nothing while
  its tab is hidden (but the overview browser notifications need) or for an env that is stopped.
- With `luoto ui` open, each gate's events are read once instead of twice: the background
  watcher keeps the egress history the UI shows, and the UI starts it while an env runs.
- A new connection from the sandbox reuses one the gate already has to that server, skipping
  the DNS lookup, connect and TLS handshake; applying a policy closes them.
- `luoto approve` makes 4 calls into luoto's VM instead of 9, and `luoto allow` and other rule
  changes 2 instead of 6 (one more for an env with secrets).
- `luoto down` makes 3 fewer calls into luoto's VM and the UI's env page 1 fewer each refresh;
  `luoto up` and `luoto project` 1 fewer for an env with a folder.
- `luoto shell` and agent sessions wait on 2 calls into luoto's VM before the prompt instead of 3,
  and 1 as they end instead of up to 4: the watcher notifies of the VM disk's growth instead
  (with notifications off, the next `up` or `down` says it).

### Fixed

- A client that spoke neither TLS nor HTTP/2 inside a CONNECT, or sent nothing, was dropped with
  no denial shown; `luoto egress` and the UI show it, with the tunnel rule that lets it through.
- `luoto egress` kept offering `luoto allow` for a host a rule allows since; it says so, as
  `luoto ui` does, and adds `--private` for a name the gate found on a private address.
- `luoto ui` waited without end for the project status of an env that didn't answer; it gives
  up after 15 s.
- A download over HTTP/2 from a distant server was held to about 2.5 MB/s (at 100 ms); the
  gate lets it run about eight times as fast.
- `luoto status` and the UI could show a share's old state after the watcher failed to save
  it once; the watcher tries again.
- A runtime that didn't answer showed in `luoto list`, `status`, `requests` and `luoto ui` as
  every env's containers absent and no requests; they say it didn't answer, with its error.
- A `[[mute]]` added while an env ran didn't hide its denials from desktop notifications until
  the env's gate restarted.

### Security

- A package the sandbox asks for, or a `luoto.toml`'s `[deps] system` names, comes from the
  image's sources: a package file or URL (`x.deb`, `x.rpm`), which the env could have written,
  is refused.
- A model API request with a key twice in a `tools` entry passed the server-tool check on the
  last copy; the gate refuses a key given twice in any object of the body.

## [0.8.4] - 2026-12-03

### Added

- A terminal in `luoto ui`: shells in the env shown, in a panel under its egress (⌘J, or
  Ctrl+` off macOS), side by side when split (⌘\\). The env holds a shell past a reload, a
  dropped connection or a restart of `luoto ui`, and gives it back with its screen.
- `luoto ui`'s panel has an output: what the env's installs printed, as `luoto logs installs`;
  an install approved in the UI opens it, and it stays once the install ends.
- `luoto ui`'s env list, side panel and panel resize by their edges and hide by their X or
  their toggles in the status bar (⌘B, ⌘J, ⌥⌘B), kept per browser; on a phone's width the env
  list is a drawer behind the header's menu.
- `luoto ui` has settings (the gear in its header): its theme, auto (the system's), light or
  dark.
- A command palette in `luoto ui` (⇧⌘P or F1, Ctrl+Shift+P off macOS): its actions by name,
  with their keys.
- `luoto open zed` names the editor, as `--with zed` does.

### Fixed

- On Apple's `container`, an env's volumes kept the Mac's disk space of files deleted in the
  env; they free it as files go, after a trim at the env's next `up` while stopped.
- `luoto open --with code` (or `cursor`) timed out connecting to an env whose shell is fish:
  what a tool sends over SSH runs in bash, as `luoto shell -- <cmd>` does; your shell takes a
  terminal.
- VS Code's server still downloaded in the env, where the gate refused it: the one-time setting
  `luoto open --with code` shows turns `remote.SSH.useExecServer` off (a setup made before is
  asked for that line once), and on a terminal `luoto open` waits until the editor's setting is
  in before it opens the editor.

### Security

- `luoto ui` serves its own fonts: opening it no longer fetches them from a font service off
  this machine.

## [0.8.3] - 2026-12-02

### Added

- A desktop notification when an agent in an env is done or waits on you (Claude Code; Codex
  when done), and its state in `luoto ui`'s env list.

## [0.8.2] - 2026-12-01

### Added

- `luoto installs`, and an installs section in `luoto ui`'s env panel: each toolchain and
  package the env installs, whether it holds it, and why its last install failed.
- `sandbox request --push <branch>` for commits that change a workflow, which an env may not
  push: you review them in `luoto approve` or `luoto ui`, and luoto pushes them with your git.

### Changed

- An install the gate denies hosts asks about each new one and retries, in `luoto ui` too,
  which shows its output as it runs; `luoto approve --install-host <host>` allows one first.

### Fixed

- An approved package request failed when a toolchain the env lacked didn't install, and a
  toolchain request when a package didn't.
- On Apple's `container`, commands froze while its service waited on a network that doesn't
  start; they name the network, and `luoto setup` restarts the service.

### Security

- On Docker the dev container can no longer open raw sockets or make device nodes, as on
  podman; an env takes it at `luoto up --recreate`.

## [0.8.1] - 2026-11-29

### Fixed

- After an upgrade, `luoto doctor` listed luoto's new images as missing without saying what
  fetches them; it names `luoto setup`, and the next `luoto up` pulls them too.

## [0.8.0] - 2026-11-29

### Added

- `luoto share add <env>` shares another env's folder too (`pipeline:/workspace/jobs`, or its
  whole `/workspace`). [Guide](https://github.com/eetu/luoto/blob/main/docs/guides/shares.md).
- An agent in an env knows its shares (`sandbox status`), and suggests an env without an
  agent, the code shared into it, as a safe place to work with production data.
- `luoto server add <url>`: code in an env calls any API on this machine, your network or the
  internet, its token added by the gate on that port only, so servers can share a host.
  [Guide](https://github.com/eetu/luoto/blob/main/docs/guides/servers.md).
- A server on a model provider's host keeps the provider's server-tool guards.
- A server can take websockets (`--ws`), its token in the query (`--param key`), and
  placeholder variables for a client that won't start without a key (`--placeholder-env`).
- `api = ["ollama"]` opens Ollama's native API (chat, generate, embeddings), never its model
  pulls, pushes or deletes.
- `luoto doctor --fix` rewrites config files in an older format, keeping each old one, and
  removes what luoto 0.7 copied of shared folders.
- A `huggingface` preset: models and datasets from the Hugging Face Hub, over Xet or plain
  HTTP, read-only.
- gRPC works under an ordinary rule (`--write --path '/<package.Service>/*'`), inspected and
  with credentials added: the gate speaks HTTP/2 with clients and servers that take it.
- A gRPC call the gate refuses fails with `PERMISSION_DENIED` and the gate's explanation, and
  may sit silent for an hour, as a tunnel may.
- Every env sets `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, so gRPC clients that read it trust the
  gate's CA.
- A TLS client offering only protocols the gate doesn't speak shows in `luoto egress` with the
  tunnel rule that passes it.

### Changed

- **Breaking:** shares are live: a change in the folder reaches `/shares/<name>` as it settles
  and the env's file watchers fire, instead of at `up` and `luoto share sync`. An env started
  before needs `luoto up --recreate` once.
- **Breaking:** a share is a copy in the env's own volume (up to 200,000 files or 10 GiB) that
  the env can change, instead of a read-only mount; luoto's VM mounts none of your folders.
- **Breaking:** `[model_servers]` is now `[servers]`. Older files load as before; `luoto doctor
  --fix` rewrites them, `[shares]` entries included.
- A server with `api = ["openai"]` opens OpenAI's audio, image and moderation endpoints too
  (a whisper server on this machine); files, batches and the rest that store data stay closed.
- A share leaves out what `.gitignore` leaves out (`--include` and `--exclude` adjust it), and
  `luoto share sync` lists its source again instead of copying it.

### Fixed

- On a host the gate adds a credential to, a streamed response (server-sent events, JSON
  lines) reached the client only once its first 64 KiB had arrived.
- A POST refused for a private address was told to allow the host without `--write`.
- A credential on one port of a host stripped the auth a client sent to another port of it.
- A `[credentials.custom]` setting the header or parameter another credential sets on the
  same requests was accepted, and either token could go; it is refused, naming both.
- `luoto approve` and `luoto reject` of a stopped env failed with a gate control error; they
  say the env isn't running and name `luoto up -e <env>`, as the UI now does.
- Lines of `luoto status` (a long rule host), `luoto rm`, `repo list` and empty listings ran
  past 80 columns.
- An open bash or zsh shell in an env never took variables changed by `luoto var` or an
  approved request; it takes them at its next prompt.
- A port forward stalled when the relay in the env wrote a lot of error output.

### Security

- A credential a JSON response echoed with escapes (`\/`, `\u` codes) reached the client; the
  gate takes it out as it does an unescaped echo.
- On Apple's `container`, a container network whose subnet luoto couldn't read dropped out of
  the addresses a private dial refuses; no dial starts until the networks are known.
- The vault kept signing SSH logins for a session bound under a host key the env no longer
  pins, or under its old key, for up to an hour; `luoto vault lock` now ends every session.
- The signed URL a package feed's redirect opens also took a request body or a websocket
  upgrade; it takes only a plain read.

## [0.7.6] - 2026-11-28

### Added

- A project's `luoto.toml` can ask each developer to trust its internal CA for the hosts it
  names (`[needs.ca.<name>]`), and an env's `[cas.<name>]` does so by hand.
- `cas` in `config.toml` trusts a CA for every host of every env, as a company network that
  inspects TLS needs; on macOS `luoto setup` offers the root CAs your Mac trusts.
- `luoto approve --host` grants one host of a wildcard or range a request asked for, and
  `--inspect` a tunnel request inspected; `luoto ui` offers both, with the hosts the env tried.
- `luoto ui` shows a request's approval as the `luoto approve` command, and sends a note with
  a rejection, which the sandbox reads.

### Changed

- The sandbox may request whatever a rule of yours may be (a tunnel on any port, websockets
  with `--ws`, a wildcard, an address range); `luoto ui` shows the risks before you approve.
- A rule kept to paths a credential doesn't go on no longer asks you to accept that
  credential's risk.

### Fixed

- An imported env whose workspace volume was made anew (a new VM) copied in the folders its
  archive named without asking; `luoto up` now asks first.
- A `git push` of over 1 MiB to a repo of a git credential (GitHub, Azure DevOps, a
  `[[credentials.git]]` host) was refused with a 403.
- Packages from an Azure DevOps feed failed to download: their storage host was refused.
- After the vault started again (an upgrade, a crash), the other running envs had no
  credentials until `luoto vault unlock`; any env's `luoto up` now binds them again.
- On podman and Docker, the background watcher quit when it couldn't read the runtime or
  `config.toml` once, ending port forwards and idle stops until the next `up`.
- A rule made for a host with a path (`docs.rs/serde`), capitals or a bare IPv6 address, or in
  `luoto ui` for `host:port`, allowed nothing; one in a config file that can't match is an error.
- `luoto revoke` didn't find a rule by `host:port`, a URL or the host in other capitals.
- The fix a denial names covers what was denied: the port of a server on another port, `--ws`
  for a websocket, `--write` for an upload; `luoto egress` adds `--tunnel` for what isn't HTTP.
- With the `github` preset or a GitHub credential, pull request diffs (`/pull/1.diff`) and
  issue attachments were refused.
- On Apple's `container`, a client that stopped reading a forwarded port could freeze its env.
- `sandbox request` for a URL on another port than 80 or 443 asked for a rule that missed the
  port; it asks for that port, inspected.

### Security

- A credential went to its host on any port a rule allowed; it goes only to its own port (443,
  or the one its config names), and `[credentials.custom]` ones still to every port.
- The push guard let push options through written as git also reads them (`push-options=1`,
  or after a tab): on GitLab a push could open a merge request set to merge itself.
- An env's or a project's `ports`, and `luoto forward`, could publish on `luoto ui`'s port,
  where a page the sandbox served could later act as the UI.
- `luoto ui` looked up a host the sandbox named as soon as it showed it, sending what the name
  carried to your resolver; it looks up only a host you type.
- An approved private-access request reached services on your machine when its name resolved
  to the runtime's host gateway or the Mac's own address; only `host.docker.internal` does.
- An unattended pull wrote a folder git takes as a repository when its names differed in case
  or a `commondir` named the rest; `luoto pull` lists such folders as risky.
- A warning could carry terminal escapes a tool in the env printed to its error output.
- A sandbox could exhaust the background watcher's memory through the port listing it prints,
  or its threads by listening on thousands of ports: at most 256 are forwarded per env.
- On a credentialed host the gate strips the client's own token also as `x_api_key` or
  `Private_Token`, which some servers read as their dashed names.
- A request number read before a gate restarted could approve another request filed after it.
- Pulls hold back more files host tools act on: other agents' instructions and settings
  (`GEMINI.md`, `.cursorrules`, `.gemini/`, `.codex/`), GitLab, Azure Pipelines, Forgejo and
  Gitea CI, `.devcontainer.json`, `.helix/`, `rust-analyzer.toml`, and linter configs that load
  plugins. A reviewed pull lists files by path.
- `luoto open` warns when `~/.ssh/config` includes luoto's after a `Host` block, whose settings
  (`ForwardAgent yes`) then apply to envs; copying a folder in warns when its git config holds
  a token.
- luoto's config and data folders are readable by you alone; an import's review lists its
  presets, mutes and `[deps]`, and a rule's line shows paths matched in any case and its CA.

## [0.7.5] - 2026-11-27

### Added

- An allow rule can trust an internal service's own CA for its host (`luoto allow <host> --ca
  <file>`), so the gate inspects it instead of failing the handshake; the error says how.
- A GitHub App credential may take `actions = "read"`, to read runs, their logs and artifacts.

### Fixed

- Reading GitHub Actions logs and artifacts from an env (`gh run view --log`, `gh run
  download`) failed: GitHub's storage hosts they redirect to were refused. With a GitHub
  credential alone, source archives and a private repo's release assets downloaded through the
  API failed the same way.

## [0.7.4] - 2026-11-25

### Added

- A sandbox can ask for private access to a host on your network or VPN
  (`sandbox request --private`): `luoto approve` asks about it apart, and the UI's switch starts on.

### Fixed

- On Apple's `container`, a rule with private access timed out on a public address your Mac
  reaches over a VPN.
- A client that connects straight to an address, such as a database client, was refused under a
  tunnel rule for that address.
- A tunnel that couldn't connect left nothing in the env's log.

## [0.7.3] - 2026-11-25

### Added

- Approving an access request can let it reach a private address (your network, a VPN):
  `luoto approve --private`, asked when the host resolves to one, and a switch in `luoto ui`.
  The gate's refusal and the sandbox's instructions say how to ask for such a tunnel.

### Fixed

- On Apple's `container`, heavy traffic (a large download) could freeze an env and its gate
  until killed, and with them every command that runs something in an env, `luoto ui` included.
- A gate or vault that stops answering fails the command after a minute instead of hanging it.
- On Apple's `container`, every start of the background watcher left one more port probe
  running in each env.
- `luoto allow <host>:<port>` dropped the port (the rule covered 80 and 443), and `luoto allow`
  didn't read a URL's host.

## [0.7.2] - 2026-11-24

### Fixed

- On Apple's `container`, your Mac could lose its own network (Wi-Fi dropped its address) while
  the vault or an env ran: luoto's networks now take 10.212.0.0/16, and `up` moves older ones.
- Agents took a GitHub GraphQL mutation the gate refused (`gh issue close --comment`) for a
  fixed limit: the denial and the sandbox's instructions name the REST route and
  `graphql_mutations`.

## [0.7.1] - 2026-11-23

### Added

- `luoto doctor` checks that each running env's gate resolves a host its rules allow, and says
  how to fix its network when it doesn't (every request the gate allowed failed with a 502).
- `luoto upgrade --check` says whether a newer release is out, without installing it.

### Changed

- `luoto doctor` contacts no one outside this machine: `luoto upgrade --check` asks for a newer
  release, and `--network` checks the way out. [What luoto
  contacts](https://github.com/eetu/luoto/blob/main/docs/install.md).

### Fixed

- `--repo` no longer refuses a repo whose name has spaces, `%20`, parentheses or accents, and
  repos, envs and shares named after one drop them (`Data%20Lake%20(TF)` → `Data-Lake-TF`).
- On Apple's `container`, an env started again could reach nothing (every request a 502, `DNS
  lookup … failed`): `luoto down` now removes its gate and network, and `up` makes them anew.

## [0.7.0] - 2026-11-21

### Added

- `luoto run --dangerously-pull` and `luoto pull --on-stop on` write an env's changes into
  your folder when it stops, unreviewed. Conflicts, deletions, executables and files your tools
  run are held back for `luoto pull`. [Headless
  runs](https://github.com/eetu/luoto/blob/main/docs/guides/headless.md#its-changes-in-your-folder).
- `luoto run --pull` is the reviewed pull after a run. A run, `luoto down` and `luoto export`
  exit with 75 when a pull left something out; `--pull-report FILE` writes what a run's did.
- `luoto run --rm` removes the env when the run ends; one holding work that is nowhere else
  is kept and stopped unless `--yes`.
- `luoto prune --envs` removes stopped envs unused for 30 days (`--older-than 7d`,
  `prune_after` in `config.toml`, `--match 'job-*'`); one holding work is kept unless
  `--with-work`. [Leftover
  envs](https://github.com/eetu/luoto/blob/main/docs/guides/headless.md#leftover-envs).
- `luoto feed add <feed URL>`: an env installs from private package feeds (Azure DevOps, GitHub
  Packages, self-hosted Gitea, Forgejo and GitLab) with a token that stays outside it.
  [Private package feeds](https://github.com/eetu/luoto/blob/main/docs/guides/package-feeds.md).
- `luoto list` shows when each env was last used (USED).
- `luoto list --json` and `luoto requests --json` print what the tables show.
- `luoto repo add` and `luoto repo auth` take `--access fetch|read|push` and `--token <REF>`,
  and `luoto agent auth` takes `--credential`, for use without a terminal.

### Changed

- **Breaking:** `--ttl` of `luoto allow` and `luoto approve` is `--for 1h`. `luoto init
  --open=2h` is `--open-for 2h`; `--open` alone opens egress for an hour.
- **Breaking:** `luoto run --agent claude` is `luoto run claude`.
- **Breaking:** `luoto egress --open` is `--unruled`, `luoto requests --watch` is `--follow`
  (`-f`), `luoto project suggest --write --force` is `--overwrite`, and `luoto agent remove`
  is only `luoto agent rm`.
- **Breaking:** `luoto status --json` prints the status; the compiled policy is `--policy-json`.
- **Breaking:** `-e` comes after the command (`luoto status -e web`), and only commands that
  act on one env take it. `luoto requests` lists every env's requests unless `-e` names one.
- **Breaking:** a duration names its unit (`30m`, `2h`, `1d`); a bare number is refused,
  except as `idle_stop` in a config file, where it stays minutes. A rule's `--idle` takes `1d`.
- **Breaking:** a question that gets no yes (a no, Esc, no terminal) ends the command with
  exit code 1 and nothing done, so `luoto init` without a terminal needs `--yes`.
- `luoto pull` leaves alone a file you changed since the env's copy. Changed on both sides
  it is a conflict, yours kept unless `--overwrite`; a file the env deleted is kept.
- `luoto agent list` lists the env's agents and how each signs in; `--available` lists every
  agent and provider luoto knows.
- `luoto egress --since` takes a duration or an RFC 3339 time and refuses anything else.

### Fixed

- The gate refused scoped npm packages (`@types/node`) on a registry that gets a credential.
- On Apple's `container`, an empty env showed 1.6 GB: its size counted what its containers
  share with their image.
- An env never stopped after `idle_stop`: luoto's own processes in it counted as work.
- `luoto pull` stopped at the first file it couldn't write, reset a file's permissions to
  0644 or 0755, and didn't say when the env's files couldn't all be read.
- `luoto run --down` left the env running when the agent's answer couldn't be written.

### Security

- `luoto pull` holds back more as risky: `.env` and `.env.*`, `bunfig.toml`, `.mcp.json`,
  `AGENTS.md`, `CLAUDE.md`, `.github/workflows` and `luoto.toml`.

## [0.6.2] - 2026-11-19

### Added

- Tab completes folders and files where a command takes one.
- When `luoto.toml` changed in your folder and in the env, `luoto up` and `luoto project
  apply` ask which to go on with; `luoto project apply --from-folder` takes yours.
- New guide: [your settings in every
  env](https://github.com/eetu/luoto/blob/main/docs/guides/your-settings.md).

### Fixed

- A terminal workspace that needs a git repository failed inside an env whose `/workspace`
  is none; it says so before it starts.
- A mistake in a `luoto.toml` taken from your folder can be fixed there: the next `luoto up`
  offers the fixed one.
- A terminal the env's image doesn't know failed with "missing or unsuitable terminal".

## [0.6.1] - 2026-11-18

### Added

- Approving a preset request shows the hosts the preset opens, each with its access.

### Changed

- `luoto setup` on Docker says how an env is isolated there: a plain container, unless gVisor
  is registered with Docker and the env sets `oci_runtime = "runsc"`.

### Fixed

- What luoto says about secrets and isolation matches what holds: a secret you put inside
  (`[sandbox_secrets]`, a login in the env) is in the sandbox, and setup doesn't install gVisor.

## [0.6.0] - 2026-11-18

### Added

- `luoto setup` opens with luoto's island on a terminal; any key ends it.
- `luoto doctor` checks that containers reach the internet on Apple's `container` and in
  luoto's VM, and names the fix.
- luoto has a page: https://eetu.github.io/luoto/.

### Removed

- **Breaking:** `luoto setup` installs no runtime, and `--install` is gone. Install Apple's
  `container`, podman or Docker yourself; with several, setup asks (`--runtime docker`), and
  `--yes` takes the current one or the first.

### Fixed

- `luoto init` took toolchains from samples (`examples/`, `fixtures/`, `testdata/`).

## [0.5.3] - 2026-11-17

### Added

- `luoto agent run` and `luoto shell` end with what the gate denied during the session.

### Changed

- CLI output fits 80 columns, shows folders in your home as `~/…` and times in local time,
  and is styled on a terminal (plain when piped or under `NO_COLOR`).
- `luoto agent run claude --yolo` starts without Claude Code's bypass mode notice.

### Fixed

- Claude Code's first start in an env asked for its plugin marketplace, which the gate denied.

### Security

- On Apple's `container`, a model server on this machine was found through DNS, so a resolver
  on your network could send its token and the agent's prompts to another machine over plain
  HTTP. The next `luoto up` recreates each gate. podman and Docker were not affected.

## [0.5.2] - 2026-11-17

### Added

- `luoto init --virtual --name <env>` makes an env with no folder of its own: `/workspace`
  holds only its repos, or nothing, and is never pulled.
- `luoto open --with <name>` opens a terminal multiplexer or agent manager in the env (listed
  by `luoto open --help`); its session outlives the terminal.

### Changed

- When the env's folder is a git repository, its first `luoto repo add` (and `luoto init
  --repo` there) is refused with the `--virtual` command; `--inside` nests it anyway.

### Fixed

- A repo's folder can't be the env's or another repo's, or inside one; `luoto init` in a
  repo's folder updates its env; two envs with the same folder ask for `-e`.
- A restarted vault reads as locked, with `luoto vault unlock`, not as a missing credential.

## [0.5.1] - 2026-11-16

### Added

- Every port a server in the env listens on is forwarded, also above 32767, so a sign-in's
  callback to `localhost` reaches it: at most 64 at once, off with `auto_forward = false`.
- UI: an env's rules view lists every rule by origin, and adds and edits your own.

### Changed

- A rule for a host on a private address: the UI switches "allow private address" on and
  asks before saving, and `luoto allow` asks on a terminal.
- UI host panel: attempts alike are one row with a count, which expands to the gate's message.

## [0.5.0] - 2026-11-16

### Fixed

- On Apple's `container`, a host your Mac reaches over a VPN timed out from an env. One
  allowed with `--private` is reached from your Mac; the next `luoto up` recreates each gate.
  A `pfctl` NAT rule added for this can go: `sudo pfctl -a com.apple/luoto -F nat`.
- A rule with `--private` beside an older rule for the same host reaches the private address,
  and the UI offers "allow private address" for a host that resolves to one.

## [0.4.8] - 2026-11-16

### Fixed

- Connecting to an env over SSH (`luoto open`, an editor, `ssh luoto-<env>`) failed with
  "`luoto ssh-proxy` acts on no env; drop `-e`" since 0.4.5.

## [0.4.7] - 2026-11-16

### Fixed

- On Apple's `container`, creating the vault, a gate or a dev container failed with "host
  socket … already exists" after the container service stopped or the Mac restarted.
- `luoto setup --build` is refused when the binary wasn't built from a checkout.

## [0.4.6] - 2026-11-15

### Changed

- Secret questions: pasting a secret comes first, and secret stores (the OS keychain,
  1Password, OpenBao / Vault) are queried only when you pick their `(browse)` entry.

### Fixed

- `luoto rm` removes an env whose VM was deleted by hand.

### Security

- The vault and `luoto` wipe secrets and minted tokens from memory, and on podman and Docker
  the vault and gates get no swap; the next `luoto up` recreates them.
- Push guard: signed pushes are refused, and protected branches and tags match in any case.
- On a credentialed host the gate removes the client's own copy of every header and query
  parameter the credential goes in, and token parameters (`access_token`, `private_token`,
  `job_token`, `api_key`). GitHub's `/graphql` gets the token on POST only.
- Anthropic's managed agents, sessions and environments are denied, and files given by URL to
  Anthropic, OpenAI and Gemini are refused without `server_tools = true`.
- A host spelled as a number (`3405803777`, `0x7f.1`) matches rules, denies and credentialed
  hosts as its IPv4 address; IPv6 forms (NAT64, 6to4) of addresses the gate never dials are
  never dialed either. A DNS message with more than one question, and a method over 32
  bytes, are refused.

## [0.4.5] - 2026-11-13

### Added

- `up` notices that a launchpad folder's `luoto.toml` changed on this machine and offers to
  take it in; `luoto project apply` takes it at once, after your yes.
- Claude Code (working, blocked on you, done) and Codex (done) report their status to the
  terminal as OSC 7501.
- New guide: [changing an
  env](https://github.com/eetu/luoto/blob/main/docs/guides/changing-an-env.md).

### Changed

- `-e` is an error on a command that acts on no env. `luoto list` is the command's name;
  `ls` stays as its alias.
- Clone failures are listed last in `up`, each with why and the command that fixes it.
- UI: right-click menus on requests and credential rows; tables reachable from the keyboard.

## [0.4.4] - 2026-11-12

### Added

- Apple's `container` is a runtime on macOS 26 on Apple silicon (`luoto setup --runtime
  container`): every container is a VM of its own, and the dev container's only network link
  goes to its gate.
- `luoto var` lists, sets and removes an env's variables: `luoto var set NAME=value` for a
  plain value, `luoto var set NAME` for a secret's ref, `luoto var rm NAME`. [Environment
  variables](https://github.com/eetu/luoto/blob/main/docs/guides/env-vars.md).
- `luoto share add <folder>`: the env reads a folder of this machine read-only at
  `/shares/<name>`; `luoto up` and `luoto share sync` bring what changed. Not on Windows yet.
- Code in the env can ask for a variable with a plain value (`sandbox request --var
  NAME[=VALUE]`, MCP `sandbox_request_var`), never for a secret.
- UI: a vault view lists every env's credentials (what each is for, its ref, its hosts,
  whether the vault holds it), with unlock, reload and lock.
- When `op` isn't signed in on the terminal, luoto offers `op signin` in place.

### Changed

- macOS notifications come from a notifier the Homebrew formula installs, not Script Editor;
  macOS asks once to allow them.

### Fixed

- Egress view: a host a rule allows since it was blocked reads as allowed, not as "partly".
- After an upgrade the old background watcher kept running until every env was down (Apple's
  `container`); the new one takes over at once.

### Security

- Each gate reaches the vault over a socket of its own env, not a network shared with the
  other envs' gates; a running env takes it at its next `up`.

## [0.4.3] - 2026-11-11

### Added

- `luoto egress open` lets an env reach any HTTP(S) host no rule allows for an hour (`--for
  2h`; `open = true` under `[egress]` for no end), and `luoto egress close` ends it. Hosts
  that get your credentials keep to their rules, denies hold and every request is logged.
- `luoto egress --open` lists the hosts open egress reached, `luoto egress keep` offers
  presets or rules for them, and `luoto init --open[=2h]` starts a new env open.
- Claude Code, Codex and OpenCode can use a model server of yours with an OpenAI- or
  Anthropic-compatible API: `[model_servers.<name>]` (`url`, `api`, an optional `token`) and
  `model_server` under `[agents.<agent>]`.
- What a project's `[needs]` names and the env lacks is asked at the first `up` after
  accepting it, and again by `luoto project needs`; what the team knows goes in
  `[needs.custom.<name>]` and `[needs.azure]`.
- `args` and `headless_args` under `[agents.<agent>]` add to an agent's command line, and
  `luoto run … -- --bare` to one run's.

### Changed

- Every command shows a spinner for what takes a while, and keeps what tools print off the
  terminal unless `o`, `-v` or a failure.
- An `az` login on this machine that has expired is one line with its reason and the fix.
- A release's envs take subnets 10.213.1–127 and a source build's 10.213.128–254; when
  another network holds an env's subnet, `up` names it and the commands that move the env.

### Fixed

- An agent whose installer failed to download passed as installed; OpenCode installs again.

### Security

- A kept-alive connection the gate dialed for a rule that allows private addresses carries
  no request another rule or open egress allowed.
- GitHub, Azure DevOps and git tokens, and a read-only `[credentials.custom]`, go only on the
  methods and paths their own rules allow; a wider rule (`luoto allow '*' --write`, an
  approved request) no longer carries them further.

## [0.4.2] - 2026-11-10

### Added

- 1Password: an `op://` ref can name its account (`?account=<account ID>`), and "It's already
  in 1Password" browses account, vault and item by name and writes a ref by ID.
- `luoto agent auth` asks again how an env's agent signs in; without a terminal it takes
  `--credential` (`oauth_token=<ref>`, `api_key=<ref>`, `login_inside`).
- `luoto repo auth <repo>` asks a repo's access again, its token kept or replaced.

### Changed

- Credential questions name each kind with where to get it, then ask where it is kept; Esc
  goes back and "Later" writes nothing. `luoto init` leaves them to the env's first `up`.
- For a repo no credential covers, `up` asks what the env may do with it: fetch it if it is
  public, read it, or read and push.
- Installs, clones and copies show one line of progress; what they print goes to `luoto logs
  installs`, and to the terminal after `o`, with `-v` or when one fails.
- An agent without a credential is "installed", not "ready".

### Fixed

- An `op` error garbled the secret reference prompt.

## [0.4.1] - 2026-11-10

### Added

- `github_port = 443` in `[credentials.ssh]` sends GitHub SSH remotes to `ssh.github.com:443`.
- `luoto rm` names each repo with uncommitted files, unpushed commits or stashes before asking.
- `luoto init` gives the env Java (Temurin 17) when a Python dependency needs a JVM.
- Once luoto's VM disk has grown 10 GB, `up`, `down` and `luoto run` say so; a notification
  comes under 10 GB free, and again under 3 GB.

### Changed

- **Breaking:** GitHub release downloads have their own preset, `github-releases`, on by
  default; `github` and `toolchains` no longer open them. An env made before 0.4.1 needs it
  added (`luoto edit`) to keep them open.
- Path denials suggest allowing that path (`--path`), not the whole host.

### Fixed

- A token in a 1Password Secure Note works (`op://<vault>/<item>/notesPlain`).

### Security

- The `go` preset reaches the module proxy and checksum database only for modules on
  well-known hosts (GitHub, GitLab, Bitbucket, golang.org, k8s.io and the like). Another
  host's take `luoto allow proxy.golang.org --path '/<host>/**'` and `luoto allow
  sum.golang.org --path '/lookup/<host>/**'`.

## [0.4.0] - 2026-11-09

### Added

- `[credentials.azure]` gives an env a managed identity, so `az login --identity`, terraform
  and the Azure SDKs work unchanged. The real token, from your `az` login or a service
  principal, goes only to the listed `subscriptions`, `key_vaults`, `storage_accounts` and
  Microsoft Graph (`graph = true`), with `access = "read"` or `"write"`.
- Azure write access leaves role assignments (`role_assignments = true`) and template
  deployments (`deployments = true`) shut.
- `[credentials.hetzner]`, `upcloud`, `digitalocean` and `cloudflare` take a `token` the gate
  adds, on reads unless `write = true`
  ([guide](https://github.com/eetu/luoto/blob/main/docs/guides/cloud-apis.md)).
- `luoto init acme/web` (or an https or ssh URL) makes an env cloned through the gate, with
  nothing on this machine; the repo's `luoto.toml` and its installs each wait for a yes.
- `luoto export -e <env>` writes an env to one file (`--no-home` leaves its home out), and
  `luoto import FILE [--name NAME]` makes it in another luoto or on another machine.
- Disk use: `luoto status --size`, `luoto ls --size`, `luoto doctor` and the UI show it, and
  `luoto prune` removes this luoto's superseded images and trims the VM's disk.

### Changed

- A rule over a host that gets a credential names that credential among the risks you accept.
- The review of a `luoto.toml` names `image`, `ports` and `run`.

### Security

- `luoto pull` never writes into your home folder or one holding it; an env cloned from a
  remote needs `--to <new folder>`.

## [0.3.1] - 2026-11-08

### Added

- `[[deny]]` (in an env, `config.toml` or a `luoto.toml`) refuses a host, its paths or methods
  whatever allows them. `[[mute]]` hides denials you leave denied; `luoto egress --all` shows
  them.
- Desktop notifications (macOS, Linux with `notify-send`) for each access request and the
  first denial at each host; `notifications = false` in `config.toml` turns them off.
- `luoto run --timeout 30m` stops the agent and exits 124 (Ctrl-C: 130). Every run ends with
  the hosts the gate denied.
- New commands: `luoto up --all` and `down --all`, `luoto reset-home` (discards an env's
  home), `luoto logs` (the gate's, the watcher's, the env's installs), `luoto doctor --report`
  (a redacted diagnostic file) and `luoto uninstall`.
- `sandbox request db.example.com:5432` asks for an uninspected tunnel to that host and port,
  and `luoto approve --read`, `--method` and `--path` grant less than a request asked.
- `luoto project suggest` prints a `luoto.toml` from an env's config; `--write` puts it in
  the env's folder (`--force` to replace one).
- `luoto status` and the UI list forwarded ports, and ports taken on this machine.
- `up` replaces an env CA with less than 60 days left; a running dev container restarts to
  trust it.

### Changed

- Gate limits: 1024 connections per env; a response must start within 10 minutes, and a
  stream silent for 5 minutes, or a tunnel or websocket for an hour, is closed. A rule's
  `idle` (`luoto allow --idle 2h`, up to 24h) gives its host longer.

### Fixed

- A gate up for 30 days served expired certificates.
- `[deps] system` failed to install in an env without the `github` preset.
- A tunnel rule passed only clients that use `HTTPS_PROXY`.
- An `up` that can't ask (the UI, `up --all`) recorded a changed `luoto.toml` as declined.

## [0.3.0] - 2026-11-07

### Added

- Repos: `--repo` on `luoto init`, `luoto repo add|rm|list` and `[workspace.repos.<name>]`
  put repositories at `/workspace/<name>`: a host folder, copied in and pulled back, or a
  remote, cloned in the env through the gate. `[repos.<name>] url = …` in a `luoto.toml`
  gives a team the same remotes.
- Git credentials: `[[credentials.github]]` once per account, `[[credentials.git]]` for any
  other forge (GitLab, Forgejo, Gitea, Bitbucket, self-hosted; `private = true`, `ca`), and
  `read_repos` for repos that are fetched, never pushed to.
- `up` installs the agents an env's config or its `luoto.toml` lists, and on a terminal asks
  for the agent and repo credentials that are missing. `--credential oauth_token=op://…` on
  `luoto agent add` and `luoto init` writes an agent's without the prompt.
- `luoto run --agent claude --prompt "…"` runs an agent headless and prints its answer
  (`--output FILE`, `--down`), exiting with its code: Claude Code, Codex, OpenCode and Copilot
  CLI.
- `sandbox request --package <name>`, `--tool <tool>@<version>` and `--preset npm` (also over
  MCP) ask for software or a preset; approving installs it and writes it to the env's config.
- `luoto requests --watch` prints each new request as it comes; the UI approves or rejects
  several together.
- `luoto vault reload` reads the vault's secrets again (`-e` for one env's); the watcher
  rereads a credential an upstream refused (401) when its source needs no one.
- Azure DevOps pull requests: for `[credentials.azure_devops] repos` the env can open,
  comment on and edit them; completing one and votes are refused.
- `luoto agent rm` drops an agent from an env; `[agents.claude] model = "opus"`, `effort =
  "medium"` set an agent's defaults.
- After `up` clones repos, it offers the presets and toolchains their files suggest.

### Changed

- From a git repository, `up` copies what git doesn't ignore plus `.git`, so ignored secrets
  (`.env`, `*.tfvars`) stay on your machine; other folders copy all but heavy directories and
  `.terraform`.
- `luoto pull` takes each copied-in repo back to its own folder, cloned ones only with
  `--repo`, and holds back risky files in nested folders too.
- Claude Code starts at its prompt: luoto answers its first-start questions in the env.

### Fixed

- An `up` started from the UI could wait on the terminal running `luoto ui`.

### Security

- On a credentialed host the gate refuses a response that carries the credential it placed,
  paths with `;` or an encoded `/` or `\`, and `TRACE`; a repo's credential goes on its
  smart-HTTP and LFS paths only.
- Push options are refused: at a forge they can open merge requests or skip CI.
- `luoto allow --private` and `private = true` never reach loopback, cloud metadata or
  luoto's own networks, and an editor's port forwards stay on localhost.
- Explicit denies (GitHub Actions, releases, …) match paths in any case.

## [0.2.2] - 2026-11-06

### Added

- `luoto init` detects Terraform and OpenTofu, sets the version an exact `required_version`
  names and adds the `terraform` or `opentofu` preset.
- A preset's `env` reaches the env's shells.

### Changed

- `up` and `init` pull every missing image themselves, showing progress.
- A path ending in `/**` also covers the path it is under (`/pkg/**` allows `/pkg`), in allow
  and deny rules and where credentials go.

## [0.2.1] - 2026-11-05

### Changed

- luoto's Homebrew tap is `eetu/tap`: `brew install eetu/tap/luoto`. For an install from
  `eetu/luoto`, `brew update` names the steps.

## [0.2.0] - 2026-11-05

### Added

- `luoto-dev`: a source build is its own instance, with config in `~/.config/luoto-dev` and
  its own containers, vault, keychain service and UI port (47879). Env names can't be `dev`
  or start with `dev-`.
- Config files may carry `version` (1 when missing); luoto refuses a file from a newer luoto.

### Changed

- An agent with no credential chosen logs in inside the env (`login_inside = true`) where
  its provider allows it; `init --agent` asks for each new agent's credential first.
- `up` makes fewer calls into the VM: 26 for an env that is already up.

### Fixed

- When `up` replaced an env's gate (a luoto upgrade, new ports), a running dev container
  couldn't reach the new one and was stopped; it restarts with the gate.
- Agents a `luoto.toml` lists stay out of your env file.
- `sandbox check` reads a lower-case method as the gate does.

### Security

- The gate refuses requests asking Anthropic, OpenAI or Gemini to fetch a URL or call an MCP
  server for the sandbox, and OpenAI's WebSocket API, unless `server_tools = true` under
  `[credentials.<provider>]`.
- The gate's Gemini `key` replaces the one the sandbox sent, and a header the client lists in
  `Connection` can't drop an injected credential.
- An open tunnel closes once no tunnel rule admits its host and port.
- `luoto approve` asks to accept the rule's risks, as `allow` does; `--force` skips the
  question.
- The self-test runs whenever `up` restarts a container, unless `--no-selftest`.
- The vault refuses an ssh-agent binding before reading its key.

## [0.1.0] - 2026-11-04

### Added

- First release.

[Unreleased]: https://github.com/umpio/umpio/compare/v0.9.2...HEAD
[0.9.2]: https://github.com/umpio/umpio/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/umpio/umpio/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/umpio/umpio/compare/v0.8.6...v0.9.0
[0.8.6]: https://github.com/eetu/luoto/compare/v0.8.5...v0.8.6
[0.8.5]: https://github.com/eetu/luoto/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/eetu/luoto/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/eetu/luoto/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/eetu/luoto/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/eetu/luoto/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/eetu/luoto/compare/v0.7.6...v0.8.0
[0.7.6]: https://github.com/eetu/luoto/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/eetu/luoto/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/eetu/luoto/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/eetu/luoto/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/eetu/luoto/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/eetu/luoto/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/eetu/luoto/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/eetu/luoto/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/eetu/luoto/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/eetu/luoto/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/eetu/luoto/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/eetu/luoto/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/eetu/luoto/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/eetu/luoto/compare/v0.4.8...v0.5.0
[0.4.8]: https://github.com/eetu/luoto/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/eetu/luoto/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/eetu/luoto/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/eetu/luoto/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/eetu/luoto/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/eetu/luoto/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/eetu/luoto/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/eetu/luoto/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/eetu/luoto/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/eetu/luoto/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/eetu/luoto/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/eetu/luoto/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/eetu/luoto/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/eetu/luoto/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/eetu/luoto/releases/tag/v0.1.0

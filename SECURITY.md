# Security model

umpio keeps dependencies, editor extensions and coding agents from reading your files, stealing
your secrets or sending data anywhere you did not allow.

## Trust boundaries

| trusted (TCB) | untrusted |
| --- | --- |
| the host OS and user, the `umpio` binary | everything inside the dev container: dependencies, build scripts, extensions, agents, the repository content |
| the container runtime and its VM | anything the sandbox prints or writes (it has root inside via sudo, unless the env sets `sudo = false`; the host UI is the only source of policy truth) |
| the gate and vault containers | text in access requests (shown as untrusted in the UI and CLI) |
| secret sources (1Password, keyring, OpenBao) | |

Host malware is out of scope: anything that can run as the user can `exec` into any container.

## What holds the line

- **Network.** The dev container sits on an internal network with no route out. Its default
  route and resolver are the env's gate. The gate is the only egress: HTTP(S) is inspected
  (per-env CA, its key in the gate and in the env's state on this machine, never in the
  sandbox; renewed by `up` 60 days before its two years end) and
  checked against a default-deny policy of host, port, method, path, body size and expiry,
  unless the env's egress is open (below); explicit denies, built-in and the user's `[[deny]]`,
  beat every allow. Non-HTTP TCP goes nowhere except through tunnel rules
  you grant (`umpio allow --tunnel`, a host and port, or an approved port request, after you
  confirm it goes uninspected) and SSH to the hosts an SSH credential
  names, on port 22 (GitHub's on `ssh.github.com:443` with `github_port = 443`); both pass
  through uninspected. UDP goes nowhere. DNS is answered locally
  with fake addresses and never forwarded. Destinations are resolved by the gate only after a
  request is allowed, every resolved address is checked against private, loopback,
  link-local, CGNAT and host-gateway ranges (including IPv4 inside IPv6), and the gate
  connects to exactly the vetted address. Host, SNI and CONNECT authority must agree. Only a
  rule that says so reaches a private address (a self-hosted forge's, a model server's on
  this machine or your network), and a connection dialed for one carries no request another
  rule or open egress allowed.
- **Private access on Apple's `container`.** A gate's VM leaves through macOS's NAT, which
  translates only out of the Mac's primary interface, never onto a VPN. There, a connection
  under a rule with private access, to a private address (10/8, 172.16/12, 192.168/16,
  100.64/10, fc00::/7) or a public one, is opened by the background watcher on your Mac, over a
  socket of the gate's that only your user reaches, so it follows your Mac's routes (a VPN's
  for a public address too) and arrives as your Mac. The gate decides as everywhere: policy,
  then every address vetted. The watcher takes only an address, never a name, checks it again,
  and refuses loopback, link-local and metadata addresses, your Mac's own addresses and the
  runtime's networks; those the gate dials itself, as before. TLS, inspection and credentials
  stay in the gate. A `--private` rule therefore reaches whatever your Mac's VPN and network
  let your Mac reach at that name's address.
- **CAs of your own.** Whoever holds a trusted CA's key can read what the gate sends where it
  is trusted, so each is trusted only where named. A rule's `ca` (`umpio allow <host> --ca
  <file>`) covers that one exact host, never a wildcard, range or tunnel. An env's `[cas.<name>]`
  covers its hosts: exact, or a wildcard under a domain of one owner's (never `*`, a range or a
  public suffix), and never a host the gate adds a credential on. A project's `umpio.toml`
  can only ask for one (`[needs.ca]`), shown with its fingerprint and hosts; a sandbox request
  can't. `cas` in `config.toml` (a company's TLS inspection, or the roots your Mac trusts, which
  `umpio setup` offers) covers every host, credentialed ones too: that is your call alone. The
  dev container trusts all of these for any host, for what reaches it unread (a tunnel), as it
  trusts the env's own CA. An archive's `[cas]` naming a file is dropped on import.
- **Open egress.** `umpio egress open` (an hour unless told otherwise; `open = true` until
  removed) lets out over HTTP(S), as rule `open`, what no rule allows, to any host and port.
  It never widens a host that gets a credential (its rules stay its only access), a muted
  host, or the self-test's name; explicit denies, private-address vetting, credential
  stripping, HTTPS-only injection and the forge and body guards still apply, and TLS stays
  intercepted, so every request is logged with its method and path. Only the env's own file
  opens it: config.toml and a repository's `umpio.toml` can't, nor can a request from the
  sandbox, and `umpio import` lists it.
- **Organization baseline.** Your own config can loosen an env: a `*` rule, open egress,
  tunnels, `isolation = "container"`. A machine's baseline file, outside your folders
  (`/Library/Application Support/umpio/baseline.toml`, `/etc/umpio/baseline.toml`), takes
  each away for every env: no env file, `umpio.toml`, request or approval brings it back, and
  what a config has of it is left out when it applies. A file that doesn't load stops any
  config from applying. It holds umpio, not the user, who stays trusted: under
  `UMPIO_HOME` the baseline is read there, and another build need not read one
  ([baseline](docs/configuration.md#organization-baseline)).
- **Path matching.** A path is matched and forwarded in one canonical form; dot segments, empty
  segments and backslashes are refused.
- **Secrets.** Root secrets live only in the vault's memory (`PR_SET_DUMPABLE` off from
  start), loaded from the host's secret store at unlock and wiped by `umpio vault lock`,
  `SIGTERM`/`SIGINT` or a VM restart. The vault, the host and the `ctl` path keep them and the
  tokens minted from them in buffers wiped on drop and sized so none leaves a copy as it
  grows; copies inside the HTTP and JSON libraries are not wiped. The vault and gates never
  swap: umpio's VM and Apple's VMs have no swap, and on podman and Docker elsewhere (Docker
  Desktop, WSL2, a Linux host) their swap is limited to none. `[sandbox_secrets]` in an env's
  shells can be paged to such swap; `umpio doctor` reports it, and a vault the runtime can't
  keep out of it (cgroup v1). `umpio vault reload` reads
  them again; one an upstream refuses (401) is read again on its own, at most every 10
  minutes, when its source needs no one (the keychain, a 1Password service account, `file:`,
  Vault, `az`). Those background reads only replace what the vault holds, so a locked vault
  stays empty. Gates share no network with each other or the vault: each reaches the vault
  on a unix socket of its env's (a folder of the vault's socket volume that only its gate
  mounts; on Apple's `container`, links the background watcher opens to the gate and joins
  to the vault under the env's name), and the vault takes only that env's token there. An env
  has only the credentials its own file names, itself or through a `config.toml` library it
  `uses` (never an Azure identity, never from a `umpio.toml`). A gate
  receives only its env's bindings, as short-lived values
  (GitHub installation tokens restricted to the env's repositories and permissions). On a
  credentialed host the gate removes any credential the client sent before injecting its own
  (the usual auth headers and token query parameters, and every header or parameter that
  host's credentials go in, on any path, in any spelling), so a dependency carrying an
  attacker's token cannot use it; a credential on port 80 or 443 does so on both, one on
  another port (a server's) only there, so a keyless server beside it keeps its client's
  auth. It injects only over TLS:
  plain HTTP to a credentialed host is refused, except to a server on this machine
  (`[servers]`), whose requests never leave it; the gate dials one only where every
  address of its name is private. A credential goes only on the port, methods and
  paths its own rules allow (443, or the port its config names; a `[credentials.custom]` one
  on every port of its host): a wider rule (one you add, an approved request) lets more
  requests through, but they go without it. A server's token is refused where another
  credential goes, so no request carries two.
- **GitHub writes.** Pushes only to the granted repositories, never to protected branches
  (default `main`, `master`, in any case) or branch deletions, and to tags only where the
  credential sets `allow_tags`; push options, which a forge acts on past the ref checks, and
  signed pushes, whose certificate carries commands of its own, are refused. REST writes are an allowlist — pull
  requests, reviews, issues and comments — so the contents, git-data, ref, merge, release and
  settings endpoints can't route around the push guard; GraphQL mutations outside an
  allowlist are refused. Workflows/Actions/Secrets/Administration permissions are refused at
  configuration time. Configure branch rulesets on GitHub as well; the gate is a guard-rail.
  GraphQL names no repository in its path, so with a token (not an App) it reaches what the
  token does, `read_repos` and unlisted repositories included; only an App's minted token is
  limited to the env's repositories. A pushed branch or an opened pull request runs the
  repository's CI as any branch does, with code the sandbox wrote, and CI runs outside the
  sandbox: keep CI secrets in environments and protected branches, and give a token no
  `workflow` scope, which would let a push change the workflows (that can be checked only
  for an App; an App's `actions` permission only as `read`). A workflow change leaves only
  through the user: `sandbox request --push` asks, umpio brings the commits to the host (what
  they build on fetched from GitHub, the bundle's objects checked), shows them and everything
  they change under `.github/`, computed there, and on approval pushes exactly that commit with
  the user's own git, to an unprotected branch, never forced. The env never holds a credential
  that writes workflows; the commit is the sandbox's, so read it as one. Actions logs and artifacts are
  read through the API, and pull request diffs and issue attachments through github.com, whose
  answers redirect to a signed URL on GitHub's storage: that exact URL opens for GET and HEAD
  for ten minutes, as a feed's download does, and no rule opens those hosts. They bring back into the sandbox what a run could read, and artifacts are not
  masked: CI the sandbox's code ran can hand it what CI reached.
- **Azure DevOps writes.** The PAT goes only on the granted repositories' git paths and their
  pull requests' REST paths, and pushes pass the same guard as on GitHub. A pull request's
  body is an allowlist of fields (title, description, branches, draft, reviewers, work items,
  labels), so completing one (a merge) or setting auto-complete is refused, as are votes. A PAT
  reaches its whole organization, so the gate's paths are the only repository boundary; the
  rest of its REST API is not reachable. Configure branch policies in Azure DevOps as well.
  A pushed branch or an opened pull request runs the pipelines that trigger on it, with code
  the sandbox wrote, outside the sandbox: keep their secrets behind approvals and branch
  checks.
- **Azure DevOps feeds.** The PAT goes on the feeds' organizations' packaging paths, with GET
  and HEAD only: installs, never a publish. Every feed of those organizations gets it, as a
  feed's own links name its files by project and feed ID; a PAT with only Packaging (Read)
  keeps it to what it reads. A stored package downloads from a signed URL on Azure Storage or
  Azure Artifacts' blob store, on a host per file, so no rule names those hosts: the gate lets through only the exact URL a
  feed's redirect named, for GET and HEAD without a body or an upgrade, for ten minutes,
  without the client's own authorization or cookies. The sandbox never chooses that URL.
- **Other package feeds.** Each goes on its feed's paths, with GET and HEAD only. A GitHub
  Packages token (a classic one, as the registries take no other) on the listed owners' paths
  of the npm, Maven, NuGet and RubyGems registries; such a token reaches more at GitHub than
  packages, which the gate's paths keep from the env. A Gitea or Forgejo token on the owner's
  packages; a GitLab token on the project's, and for a group's or the instance's endpoints on
  every project's packages, as their files link to each project's path. Downloads redirect to
  storage only as above: GitHub's to one fixed host per registry, a self-hosted instance's to
  the exact hosts its credential's `storage_hosts` name, on its private network when it is.
- **Other forges** (`[[credentials.git]]`). The token goes only on the granted repositories'
  smart-HTTP and LFS paths, pushes pass the same guard, and push options (which can open merge
  requests or skip CI) are refused. The forge's API is not reachable with it; the token's
  scope at the forge is the boundary, so prefer a project or repository token. A pushed branch
  runs the forge's CI as any branch does: keep CI secrets in protected variables. `ca` is
  trusted for that host only. `private = true` lets the gate dial that host's private address,
  never loopback, cloud metadata or the networks of the envs and the vault.
- **Azure** (`[credentials.azure]`). Tokens live in the vault: read from your `az` login on
  the host (and read again before they expire), or minted there from a service principal's
  secret, which never leaves it; the vault reaches only `login.microsoftonline.com` for them,
  one mint at a time per token, and answers a refused mint again for 30 seconds rather than
  asking. The gate answers the instance metadata service itself and never dials it. What it
  hands the sandbox is a placeholder: the real token's header and the claims tools read
  (audience, issuer, times, tenant, object and application IDs, subject, identity type,
  version) with a signature that can't verify; names, addresses, roles and scopes stay out.
  The real token goes, over TLS, only on Resource Manager paths of the listed subscriptions
  (plus reading the subscription and tenant lists and the resource providers), the key vaults
  and storage accounts named exactly, and Graph, and only with the methods `access` allows
  there (Graph and those lists: read); IMDS serves no other audience. Only the env's own config
  grants it: not `config.toml`, not a `umpio.toml`, and an `azcli:` ref (your `az` login's
  token) works nowhere else. A rule you add or an access request you approve may open more of
  those hosts, but adds no token: the gate strips the client's and adds its own only within the
  above, and `umpio allow` and `umpio approve` say whose credential a rule's host gets before
  adding it.
- **Credentials coming back.** On a credentialed host the gate looks for the credential it
  placed in the response's headers and the start of its body (all of a JSON body, from which
  it removes the fields carrying it, as LFS servers echo it); a response that still carries it
  is refused.
- **Git over SSH.** The private key stays in the vault, which answers the env's ssh-agent: it
  signs only a public-key login (`SSH_MSG_USERAUTH_REQUEST`) for a session the server bound
  (`session-bind@openssh.com`) with a pinned host key or one the credential names, and never a
  forwarded one. Code in the env can log in with the key while the env runs, but can't read it
  or use it for anything but those hosts. The gate passes the session through unread, so
  neither the repository nor the push guard applies there, and any key gets through: code in
  the env can log in with a key of its own, to any account at that forge, and push what it
  read. An SSH credential opens that channel out of the env. Prefer a deploy key, and HTTPS
  credentials where repo scoping or that channel matters.
- **Filesystem.** The sandbox sees only its env's folder, the folders of the repos you add
  to it (a repository's `umpio.toml` names remotes only), and what you share into it. It gets a copy, without what git
  ignores in a repository, and never writes to the host; work leaves through git pushes or a
  `pull`, reviewed unless you say otherwise (Unattended pulls, below). A fingerprint
  of each file copied in is kept, so a pull offers what the env changed: a file you
  changed too is a conflict, kept unless `--overwrite`, and nothing is deleted. `pull` reviews
  changes, holds back risky files in any folder within the pull
  (compared case-insensitively, as macOS and Windows name them), refuses `.git` under any
  spelling, names that collide by case, and paths and symlinks that leave the folder. What
  it holds back is what acts without you running it: git metadata, `.gitattributes` and
  `.gitmodules`, folders git takes as a repository (a `HEAD` with `objects/` and `refs/`, or
  a `commondir`), direnv and dotenv files (`.envrc`, `.env`, `.env.*`), editor and IDE
  folders and configs (`.vscode`, `.idea`, `.zed`, `.helix`, `.devcontainer.json`,
  `rust-analyzer.toml`), coding agents' settings, MCP servers and instructions (`.claude`,
  `.cursor`, `.gemini`, `.codex`, `.mcp.json`, `opencode.json`, `AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`), hook managers, package
  managers' and build tools' own config and wrappers (`.npmrc`, `.yarnrc.yml`, `bunfig.toml`,
  `.cargo/config.toml`, mise, `gradlew`, `mvnw`), CI definitions (`.github/workflows`,
  `.gitlab-ci.yml`, `azure-pipelines.yml`, `.forgejo/workflows`, `.gitea/workflows`),
  `umpio.toml` (an env made from the folder with `umpio init --yes` takes its settings), files
  that become executable and symlinks. The rest is still code the sandbox wrote,
  and building or running it on your machine runs it outside the sandbox: read the diff
  first. A pulled `.gitignore` decides what later copies leave out, so review its changes. A
  file that can't be written is named and the rest are written, each through a temporary
  file of the pull's own beside it, keeping the permissions of the file it replaces. `pull`
  never writes into your home folder or a folder that holds it. With podman on macOS and
  Windows, envs run only in a dedicated VM, which mounts none of your folders (`umpio doctor`
  checks; one made by release 0.7 or older may still mount that version's shares folder,
  read-only), so an escape into it doesn't reach your home directory.
- **Unattended pulls** (`umpio pull --on-stop on`, `umpio run --dangerously-pull`). Off unless
  you turn it on, per env: only the env's own file sets `dangerously_pull_on_stop` (not
  `config.toml`, not a `umpio.toml`, and `umpio import` leaves an archive's out). The env's
  files are then written into its folder with nobody reviewing them, when it stops. They are
  read from the stopped env's volume by a container with no network and a read-only mount, so
  code in the env can neither stall the read nor change a file after it was judged. The read
  is bounded in time, and holds no file: each is fingerprinted as it comes, and the ones to
  write are read again and taken only if they match the fingerprint they were judged by.
  Written: files the env changed and you didn't, by the fingerprints above. Never written: a
  conflict, a deletion, what `pull` holds back or refuses, what your repository ignores (by
  its own rules build output, which keeps no env from being removed either), and what is held
  back only here: executable files, tool configs that are code (`*.config.js` and its kin,
  `build.rs`, `conftest.py`, `sitecustomize.py`, Gradle build scripts, `Gemfile`,
  `*.gemspec`, `flake.nix`, `shell.nix`, `.pnp.cjs`, `.yarn/releases`, `nodemon.json`), the
  manifests editors, language servers and installs evaluate unasked (`package.json`,
  `Cargo.toml`, `pyproject.toml`, `setup.py`, `setup.cfg`, `pytest.ini`, `tox.ini`, `go.mod`,
  `go.work`, `Makefile` and `*.mk`, `CMakeLists.txt` and `*.cmake`, `pom.xml`, `*.sbt`,
  `mix.exs`, `Package.swift`, `build.zig`, MSBuild's `*.csproj`, `*.props` and `*.targets`,
  and linter configs that load plugins: `.eslintrc*`, `.prettierrc*`, `.pylintrc`,
  `mypy.ini`, `.rubocop.yml`), `.gitignore` in any folder (it decides what the next copy
  into an env takes of yours) and the folder your repository's `core.hooksPath` names. Over
  5000 files, 256 MB or 64 MB in one file to
  write, with too little disk left, or with over a million files to read, nothing is written;
  a folder mid-merge or mid-rebase waits. Each file is checked again for a change of yours
  just before it is replaced. What is planned is journaled before the first write, so a pull
  cut short is cleaned up by the next command, and an env that stopped unseen is pulled in
  the background; a removal that was to follow (`--rm`) is never resumed. After a run cut
  short (Ctrl-C, `--timeout`, a kill, a stop under the agent) nothing is pulled until you
  have reviewed a pull.
- **Repositories cloned inside** (`umpio init <remote>`). The env's workspace is cloned in the
  env, through the gate, as the unprivileged user, with nothing on the host: git brings no
  hooks, submodules aren't fetched and LFS files stay pointers, and `.gitattributes` filters
  need git config the repository can't set. Of the clone, only what detection reads (as the
  dev user, never through a symlink, size-capped, escaped) and its `umpio.toml` reach the host
  before a reviewed `pull --to`, which goes into a new or empty folder unless you confirm.
  Nothing in it runs, installs or is granted before your yes, at two steps of the first `up`:
  its `umpio.toml` (Enter answers no; `--yes` leaves it pending), then what installing would
  do, where mise reads its version files and `mise.toml` (which can run commands in the env).
  Both questions stay open until answered: an `up` cut short or without a terminal (the UI,
  `up --all`) installs nothing. Until then the env has its default presets and the access you
  gave the remote. A shell or editor you open in it starts mise there, and an agent you start
  there reads the clone's files and can run the hooks and MCP servers the clone configures
  for it. git's output on the way, the remote's messages included, is shown escaped.
- **Shares** (`umpio share`). A folder of this machine, or of another env, is kept up to date
  at `/shares/<name>` in the env whose own file names it (never a `umpio.toml`; `import` drops
  an archive's), readable by any code there. The background watcher joins `sandbox live-watch`
  in a source env (or, for a folder of this machine, its own watching of it here) to `sandbox
  live-apply` in the receiver, each over `exec`; no network, credential or vault channel joins
  the envs, and umpio's VM mounts none of your folders. Every frame is checked on this machine
  before it crosses: plain relative paths, files, folders and links only (no FIFOs or
  sockets), permission bits only, the share's caps (200,000 files, 10 GiB), a file's bytes no
  more than listed and matching its hash; the bytes stay in memory, never on this machine's
  disk or in a log. A watching side that sends past its credit, or a receiver that leaves its
  requests unread, ends the relay. Nothing is read through a link: each folder above a file is
  checked to be one, when listed and when sent. The receiver writes as its
  own user, never through a link (each folder of a path is checked, then opened only if it is
  still what was checked), and a file lands by rename once its bytes match. Nothing goes back:
  the receiver's copy is never read for the source, and what the receiver changes in it is
  written over at the source's next change. A folder of this machine is checked whenever its
  relay starts: inside your home folder but not home itself, a dot-folder or `~/Library`, or on
  a disk (`/Volumes`, `/mnt`, `/media`, `/srv`), never a key folder (`.ssh`, `.aws`, …) or one
  inside it, and the key folders inside it never cross.
- **Mounted folders** (`umpio share add --mount`, and an env's own folder with `umpio init
  --mount`). The watcher serves the folder, checked as a relayed one is, to umpio's client over
  `exec`: on podman and Docker in the env's mount helper, a container of the tools image with
  no network, `SYS_ADMIN` and `/dev/fuse` only, whose mounts pass into the env's `/shares` and
  its `/workspace`; on Apple's `container` in the env's own VM, which gets `SYS_ADMIN` for it,
  and under Sysbox (Docker Desktop's Enhanced Container Isolation) in the dev container, which
  gets `SYS_ADMIN` in its own user namespace and `/dev/fuse`.
  On Docker a privileged container of the tools image makes the volumes' folder a shared mount
  in the daemon's namespace, once per daemon start. The server takes only plain relative paths, never follows a link (each
  folder of a path is opened without following one), never leaves the folder, takes an owner
  change as a no-op and makes no device, FIFO or socket. Every request has a deadline. umpio's
  VM still mounts none of your folders. Before an env's shares or served volume goes, its
  helper goes, and every mount with it, so nothing deleted in the env reaches the folder.
- **Moving an env** (`umpio export`, `umpio import`). An archive holds no secret value, CA
  key or vault token: the config's refs stay refs, read where the env is imported, and import
  makes a new CA, vault token and subnet. The archive is untrusted input (the sandbox wrote
  its volumes, and it may come from elsewhere): each entry is decoded with capped names,
  checked (a plain relative path, nothing under a symbolic link the archive made or a hard
  link to one, hard links within their volume, only files, folders, links and FIFOs) and
  written anew to a container that mounts only the new volume, with no network, in the new
  env's user namespace. Nothing of a volume is unpacked on the host. Before it asks, import
  lists what the config opens: the secret refs it reads on this machine, the hosts each
  credential goes to, secrets put in the sandbox, `isolation`, `image`, `ports`, presets,
  `[[allow]]` rules, mutes, the CAs it trusts (one naming a file is dropped), `[install]`,
  private git hosts and the storage hosts their feeds may redirect to. Until your yes, the folders it
  names are only text, never looked up; it refuses your home folder or one that holds it.
  They are where `pull` writes, which the list says; the workspace came in the archive, and
  is copied in from them only if the env's workspace volume is made anew (a new VM, a removed
  volume) and you say yes when `up` asks. The `umpio.toml` accepted where it was exported is not
  accepted here: the next `up` reviews it as a new one. Folders, CA files and `file:` refs on
  another machine (`\\server\share`, `/net/<host>`) are refused in any config, since looking
  one up sends your Windows credentials there or mounts it.
- **Isolation.** With podman, dev containers run on gVisor (in the VM on macOS and Windows;
  on Linux once `runsc` is installed): the sandbox's system calls reach gVisor's user-space
  kernel, not the VM's or the host's. In that VM each env's dev container has its own user
  ID range, and none maps to the VM user that owns podman (and so the vault and the other
  envs). `isolation = "container"` opts an env out of gVisor, leaving the VM's kernel as the
  boundary. With Docker, dev containers are plain containers, in Docker's VM on macOS and
  Windows (which shares your folders) and on the host on Linux, unless you register gVisor
  with Docker and set `oci_runtime = "runsc"` under the env's `[resources]`; root in the
  sandbox is root in a container of Docker's, with no ID range of its own. On every runtime,
  root in the dev container holds podman's default capabilities only, whatever the runtime's
  config adds (no raw sockets or device nodes), plus on Docker the one sudo writes its audit
  record with, and on Apple the one its tun device needs. With `sudo = false` (podman and
  Docker) its user has no way to that root: no sudo rule, and the container runs with
  `no-new-privileges`, so no setuid program or file capability raises it. What umpio runs as
  root in it starts through a static helper in root's own environment, never the image's (a
  system PATH, with the image's folders only where the user can't write, `HOME=/root`, no
  loader or interpreter variables), in `/`, and writes nothing in the user's folders; the
  self-test fails an env where the user can change a program on that PATH, a folder it lies
  in, or root's home. An install you approve still runs its package's scripts as root; what
  the sandbox or a `umpio.toml` asks for names a package from the image's sources, never a
  package file or URL.
  On Apple's `container` every container is a VM of its own: the dev VM has no network card,
  only a tun link to its gate that the background watcher carries on your Mac, so it reaches
  neither your Mac nor your network but through the gate. A gate is on its env's NAT
  network only, and the vault on its own; a gate's connections to private addresses are
  opened by the watcher (above).
- **Control plane.** Policy, CA and credentials reach the gate and vault through the
  runtime's `exec` into a unix socket — there is no admin port. The local UI binds
  127.0.0.1, requires a per-run token, checks Host (DNS rebinding) and, on writes, Origin,
  and sets a CSP that takes scripts only from the UI itself (inline ones by hash) and loads
  nothing from off this machine, its fonts included. The token
  also opens a shell in any running env, as its dev user (the UI's terminal): that WebSocket
  carries the token in a header, never the URL, and needs the UI's own Origin.
- **Project settings.** A repository's `umpio.toml` is untrusted input: it applies only in the
  exact version the user accepted, never carries credentials or secret refs, and its rules
  pass the sandbox's own request checks. Its denies only tighten; it can't mute denials,
  which would hide what code from the repository tries. It is read as the unprivileged user,
  with symlinks refused and its size capped. The review spells out what reaches past the gate:
  an `image` is pulled by the runtime outside the gate and becomes the dev container, `ports`
  are published on your machine's 127.0.0.1, `[install] run` commands run in the env, and its
  repositories are cloned.
- **Self-test.** `umpio up` verifies from inside, whenever a container restarts (skip with
  `--no-selftest`), that raw-IP TCP, UDP and DNS cannot leave before any secret, dotfile or
  the editor's public SSH key enters the env; an env that fails is stopped. On podman and
  Docker, `umpio doctor` also checks that host services are unreachable (Apple's dev VM has
  no network card). The test runs inside the
  container it checks, so it confirms the configuration rather than proving isolation.
- **Sandbox output.** Values read back from the sandbox are checked against a strict format
  before the host uses them (the login name in the generated ssh config), and text from it
  that umpio prints — file names, request paths, event messages, what installers and git
  print — is shown with control and bidi characters escaped. A terminal session's output
  isn't (Terminal sessions, below).

## Residual risks

- **Covert channels through allowed hosts.** Anything with write access is an upload path
  (that is what write means). Reads can leak a little through URLs to hosts whose logs an
  attacker can see, and through public counters (package download counts). A `*` read grant
  turns every host into such a channel; adding one asks for confirmation and offers time limits.
- **Open egress.** While an env's egress is open, any code in it can upload anything to any
  HTTP(S) host and download what it likes. What still holds: secrets stay in the vault and go
  only where their rules allow, private addresses and services on your machine stay
  unreachable, raw TCP and SSH still need tunnel rules, and UDP still goes nowhere.
  `umpio egress --unruled` shows where requests went; keep the window short.
- **Model APIs.** Prompts to an allowed model API can carry data, and the API key can be
  spent by anything in the sandbox. Anthropic's, OpenAI's and Gemini's file and batch
  endpoints are denied, as are Anthropic's managed agents, sessions and environments (code
  run in Anthropic's cloud with a network of its own), and so are requests asking them to
  fetch a URL (a tool, or an image or file given by URL) or call an MCP server (unless
  `server_tools = true`); the other providers' are not. A server on a provider's host
  (`[servers]` with `url = "https://api.openai.com"`) keeps the same denials and can't open
  websockets; `server_tools = true` is only the provider credential's to set.
- **Servers on this machine** (`[servers]`). The gate lets the sandbox reach only the
  server's port and the paths it names (a known API's inference endpoints), but the server runs
  with your privileges outside the VM, so its request parsing is in reach of code in the env;
  its token may go there over plain HTTP. That never leaves the machine because the gate never
  asks DNS for the name the sandbox gives this machine, `host.docker.internal`, which a
  resolver on your network could answer with another machine: podman's and Docker's hosts
  files give it, and on Apple's `container` the gate dials its own gateway, this machine. A
  model server that forwards to a cloud service sends the prompts there.
- **Websockets to a server with a token** (`ws = true`). The handshake is screened for the
  token; the messages after it are not, so a server that echoes its request over the socket
  hands the token to the env.
- **Azure write access.** With `access = "write"`, code in the sandbox can do on the listed
  subscriptions whatever the identity's roles allow: create resources that reach the internet,
  read keys that `listKeys` returns. The gate refuses, at every scope, the writes that give
  access (role assignments and definitions, PIM requests and policies, federated identity
  credentials, Lighthouse delegations, key vault access policies, `elevateAccess`) unless
  `role_assignments = true`, and template deployments, deployment scripts and stacks, which
  act with all of the identity's roles beyond the listed subscriptions, unless
  `deployments = true`. A key vault's own write still carries its access policies. Azure RBAC
  is the boundary, and with your own `az` login it is your roles: prefer a service principal
  with a role scoped to the env's resource groups. Whatever the identity reads reaches the
  sandbox, Key Vault secret values included. A storage SAS URL (`sig=` in its query) works
  from anywhere, as any secret the sandbox reads does.
- **Cloud API write access.** With `write = true` under a Hetzner, UpCloud, DigitalOcean or
  Cloudflare credential, code in the sandbox can do whatever the token allows, such as create
  a server or Worker that reaches the internet with data from the env. The token's own
  permissions are the limit; UpCloud tokens can't be read-only. A read-only token, for these
  or for Azure, still gives the sandbox whatever it reads: a database's password, a cluster's
  kubeconfig, secret values in Key Vault, each usable from anywhere.
- **Large clones.** A repository cloned in an env can fill the disk the other envs and the
  vault share (with podman, the VM's): their availability, not their isolation.
- **Exhausting the gate.** Code in the sandbox can hold the gate's 1024 connections and
  so stop the env's own traffic, which it could break anyway; other envs have their own gates.
  An HTTP/2 connection is held to 100 open streams and 64 KiB of headers, and to 64 KiB of
  unread response per stream; it is closed when a stream waits past its idle limit for the
  client to read, or when it resets streams as fast as it opens them.
  The event queue, cached certificates and the logs of the gate, the vault and the dev container
  (which root in the sandbox can write to) stay bounded; Docker keeps its daemon's log settings.
  Apple's `container` caps no container's log, so there the gate keeps its events in a capped
  file of its own and no process in the dev container holds its log open once it has started.
  The dev VM's console, which Apple also logs uncapped, has no node left in the container
  (and no MKNOD to make one), and its kernel writes there only what stops it; the runtime
  adds a few lines for each exec into the container.
- **Container or VM escape.** An exploit that escapes gVisor (or a plain container) lands in
  umpio's VM as the env's own unprivileged IDs; one more kernel exploit there reaches the other
  envs and the vault, which share the VM, and through podman's network helper also the
  services on your machine's loopback, and the helper's API, which can publish a port on your
  machine. On Linux there is no VM: gVisor is the boundary to
  the host, so install `runsc`. With Docker there is no gVisor unless you set it up
  (Isolation, above): one kernel exploit lands, as root, in Docker's VM, which on Docker
  Desktop shares your folders, or on Linux on the host. On Apple's `container`, an escape
  from the dev VM's kernel has to break out through Apple's virtualization, onto your Mac.
- **Forwarded ports.** A server in the sandbox on a port from 1024 up is reachable at
  localhost on your machine while it listens (at most 256 an env, 64 of them above 32767;
  never `umpio ui`'s own ports, which no env's `ports` may publish either). Code in the
  sandbox can hold a port a host tool expects first (a local OAuth callback with a fixed
  port, say), and the tool's browser redirect then reaches the sandbox; a tool that asks for
  any free port is never given a forwarded one. Ports already taken on the host are never
  taken over: a port anything on this machine answers on at localhost is skipped. The UI's
  ports (47878, 47879) are never forwarded, so no env can serve a page on a UI's origin.
  Any page in your browser and any local user can reach a forwarded port, as with any dev
  server on localhost. `auto_forward = false` turns this off.
- **Terminal sessions.** In `umpio shell` and `umpio agent run` the sandbox writes to your
  terminal directly, escape sequences included: it can set the title or the clipboard where
  your terminal allows it. Only what umpio itself prints is escaped. In `umpio ui`'s terminal
  it writes into a terminal emulator in the UI's own page, which sets neither the clipboard
  nor the title and opens none of its links; a flaw in that emulator would sit beside the
  UI's approval controls. Its shell lives on in the env past a reload, a dropped connection
  or a restart of `umpio ui`, running with what the env is granted while no tab shows it,
  until you close its tab, it exits, the env stops, or nobody has viewed it for 30 minutes
  and nothing runs in it. The env keeps its screen (libghostty-vt) to show a tab that comes
  back, so the sandbox's output is parsed there, and what a tab gets back is as much the
  sandbox's as the output. umpio attaches only to sessions it started; code in the env, as
  the dev user, can reach a session there, as it could reach its terminal anyway. An attach
  ends within 30 seconds of hearing nothing from this machine.
- **Agents.** An agent's first-run and workspace-trust prompts are accepted for it, and
  `--yolo` turns its permission prompts off. An agent does what the text it reads tells it
  (a file, a web page, an issue), with everything the env is granted: pushes, pull requests
  and comments under your credential, the model key. The env's grants are the limit.
- **Notifications.** A desktop notification shows the host and reason of a request, and a
  denied host, as the sandbox wrote them: control and format characters become spaces, the
  text is capped, and it reaches the notifier as an argument, never as script. Denials notify
  at most twice a minute per env. Code in the sandbox can report an agent's state as any
  agent: umpio's own text around a plain word for its name, at most once in ten seconds per
  env. An unattended pull's notification carries counts and your folder's path, never a
  file's name. The UI's browser notifications carry no sandbox text.
- **IDE attachment.** VS Code's host-side client talks to the server in the container; UI
  extensions run on the host. Keep host-side extensions minimal.
- **SSH logins relayed out.** The vault checks that a session is bound to a pinned host key,
  not that it runs through the env's tunnel. While the env runs, sandbox code can pass it a
  session someone else opened to that host from anywhere and hand back the signed login, so
  that party logs in with the key too. The key's reach at the forge is the limit: prefer a
  deploy key.
- **Unattended pulls.** With `dangerously_pull_on_stop` or `--dangerously-pull`, files the
  sandbox wrote land in your folder without a person choosing when. Whatever watches the
  folder then runs them outside the sandbox: a dev server reloading, a test watcher, a
  language server, a build on save, your next `cargo test`. What is held back narrows that to
  ordinary source files and lock files; it doesn't remove it, since source is what those tools
  run, and a changed lock file is other code at your next install. The
  three-way rule keeps your own edits, but a file only the env changed is replaced without
  your having read it. Use it for folders nothing watches, and read the diff before you run
  or commit what landed.
- **Risky pulls.** `umpio pull --include-risky` writes the sandbox's symlinks. Each target is
  checked to stay in the folder as written, but it can lead through another link (one on the
  host, or one the same pull writes) that points elsewhere.
- **Mounted folders.** A mount gives the env the folder as it is, `.env` and `.git` included,
  and what the env writes there lands on this machine unreviewed: a changed `.git/config`
  (`core.fsmonitor`, filters), a hook, an `.envrc` or a build script runs on your next command
  here, outside the sandbox. Mount a folder only into an env you trust with it, or share it
  as a relay, which brings nothing back; an env's own folder, copied, comes back only through
  `umpio pull`'s review.
- **Shares between envs.** Code from the source env reaches the receiver as it is saved, and
  runs there with the receiver's credentials and egress when you run it: what you'd review in
  a pull, a share doesn't wait for. `.git` crosses too, so its config and hooks
  (`core.fsmonitor`, filters) run on the receiver's next git command; `--exclude` them where
  that matters. A source can fill the receiver's volume up to the share's caps (10 GiB,
  200,000 files). Splitting an agent from data it must not see holds only while nothing of the
  receiver's reaches the agent's env some other way (a pull into a folder the agent's env
  reads, what you paste into its chat).
- **Social engineering.** Access requests are written by code in the sandbox. Read the host
  and access, not the reason; grant less than asked where that will do (`umpio approve --read`,
  `--path`, `--host`, `--inspect`). A request may ask for what a rule of yours may be (a wildcard, an address range,
  another port, a tunnel, websocket upgrades), and approving it shows the same risks
  `umpio allow` confirms, in the terminal and in the UI; it never names a CA file, nor a
  private address unless it asks for private access. A host on your network or VPN is reached only if you approve it so: a request may ask
  for that (`sandbox request --private`), and `umpio approve` asks you separately, or the UI's
  private switch starts on, which you may turn off. Without that ask, `umpio approve --private`
  or the switch grants it; `umpio approve` looks the name up to ask only once you approved,
  since a lookup carries whatever the sandbox put in the name, and `umpio ui` looks up only a
  host you type. Private access never reaches this machine: a name or address resolving to it
  (the runtime's host gateway, the Mac's own addresses) is refused unless the rule names
  `host.docker.internal`. A preset request names one
  of the built-in presets; approving it opens all of that preset's hosts and keeps it in the
  env's config (`umpio status` lists them). An install request names a
  package or toolchain the gate has checked to be a plain name; approving it runs that
  package's install scripts as root inside the env (still the sandbox), and its downloads take
  the env's usual presets and install windows. A toolchain may name a backend that installs
  anyone's code (`npm:`, `cargo:`, `ubi:`), which the request says. A variable request names
  a variable and may suggest a plain value, which you confirm or change; it can't ask for a
  secret, or name one the env sets itself (a credential's placeholder, an agent's
  settings) or the shell's own.
  Secrets you add yourself (`umpio var set`), so the sandbox never chooses which of yours it
  gets, nor when.
- **Env archives.** A `umpio export` file holds the env's whole workspace and home: work not
  pushed, files the sandbox wrote, shell history and agents' logins, which work from it. It is
  written readable only by you; keep it as a secret and delete it once imported. Importing
  someone else's adopts their config, which decides which of your secrets `up` reads and which
  hosts get them, and their home and workspace, which run in the env: read what import lists.
- **Images.** Release images are pinned by digest in the binary; images from
  `umpio setup --build` are as trustworthy as your source tree.
- **Install windows.** The project's version files, which the sandbox controls, decide which
  toolchains `umpio up` installs, and so which presets it grants for the install (only from
  the built-in preset data; other hosts need your yes). While a grant is open, any code in the
  env can use it. The default `toolchains` preset keeps vendor download servers readable
  permanently; downloading more code is not a new risk inside the sandbox. GitHub release
  files are readable with the default `github-releases` preset, `terraform` or `opentofu`, and
  otherwise only in install windows. That narrows little: the default `github` preset reads
  any public repository's files.
- **Relays.** The Go module proxy and checksum database fetch from whatever host a module path
  names, so a path the sandbox writes is a request to a domain it chooses. The `go` preset
  opens them only for modules on code hosts and on domains the Go project, Google, the CNCF
  and Uber run, and gopkg.in; allowing another host's paths opens a request to that host.
- **`sandbox_secrets`** and `login_inside` provider logins put credentials inside the sandbox
  by design. On a terminal, an agent logs in inside only when you pick it; one added without a
  terminal or a credential logs in inside where its provider allows it, so its session is in
  the sandbox until `umpio agent auth` gives it a credential outside.

## Reporting

Report vulnerabilities privately to the maintainer rather than in a public issue.

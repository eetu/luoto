# Security model

umpio keeps dependencies, editor extensions and coding agents from reading your files, stealing
your secrets or sending data anywhere you did not allow. This page is the threat model: what is
trusted, what each boundary holds, and where it stops.

## The three claims

The [README](README.md) and [umpio.dev](https://umpio.dev) claim three things, each within
these limits:

- **The sandbox reaches only allowed hosts.** Its only way out is its env's gate, which denies
  what no rule allows ([network](#network)). A new env allows its default presets, `debian`,
  `github`, `github-releases` and `toolchains`, for reads: Debian's mirrors, every public GitHub
  repository, GitHub's release downloads and toolchain vendors' servers ([installs](#installs)).
  An allowed host is also a way out ([covert channels](#covert-channels)). Tunnels and
  [git over SSH](#git-over-ssh) pass uninspected, and [open egress](#open-egress) lets out every
  HTTP(S) host while it lasts.
- **The tokens you give umpio stay outside the sandbox.** The vault holds them and the gate adds
  them to allowed requests; code inside gets placeholders ([secrets](#secrets)). What a token reaches is
  the sandbox's to use: a GitHub token (not an App) reaches on GraphQL every repository it can
  ([GitHub](#github)), and what a credential reads lands inside. A secret is inside only where
  you put it: `[sandbox_secrets]`, or an agent that logs in inside, the default for one added
  without a terminal ([secrets inside](#secrets-inside-the-sandbox)).
- **The sandbox gets the project and what you share into it.** That is a copy of the env's
  folder and its repos ([filesystem](#filesystem)) and the folders you [share](#shares). A [mounted
  folder](#mounted-folders) is the folder itself, both ways and unreviewed. Docker's VM shares
  your folders, so an [escape](#isolation) from a plain container there reaches them.

## Trust boundaries

| trusted (TCB) | untrusted |
| --- | --- |
| the host OS and user, the `umpio` binary | everything inside the dev container: dependencies, build scripts, extensions, agents, the repository content |
| the container runtime and its VM | anything the sandbox prints or writes |
| the gate and vault containers | text in access requests (shown as untrusted in the UI and CLI) |
| secret sources (1Password, keyring, OpenBao) | a repository's `umpio.toml`, an archive to import |

Code in the sandbox has root inside through sudo unless the env sets `sudo = false`. Policy
comes only from the host. Host malware is out of scope: anything that can run as the user can
`exec` into any container.

## What holds and what doesn't

### Network

The dev container has no route out: its default route and resolver are its env's gate. The
gate inspects HTTP(S) with a per-env CA whose key never enters the sandbox, and passes a
request only if a rule allows its host, port, method, path, body size and time. A deny beats
every allow. A path is matched and forwarded in one canonical form; dot segments, empty
segments and backslashes are refused. Host, SNI and CONNECT authority must agree.

Other TCP leaves only through a tunnel you grant, and SSH only to the hosts an SSH credential
names. Neither is inspected. UDP never leaves. DNS is answered in the gate with fake addresses
and never forwarded. The gate resolves a name only once a rule allows the request, checks every
address against private, loopback, link-local, CGNAT and host-gateway ranges (IPv4 inside IPv6
too), and connects to the address it checked. A denied request reaches no one.

### Private access

An address on your network or VPN is reached only under a rule that says so: a self-hosted
forge's, a model server's, `umpio allow --private`. A connection dialed for one carries no
request another rule allowed. The sandbox gets private access only by asking for it and your
approving that; umpio looks the name up only after you approve, as the lookup itself carries
what the sandbox put in the name. This machine is reached only by a rule naming
`host.docker.internal`.

On Apple's `container` the background watcher opens these connections from the Mac
([how](docs/how-it-works.md#apples-container)), so a `--private` rule reaches whatever the Mac
and its VPN reach. The watcher takes only an address the gate checked, checks it again, and
refuses loopback, link-local and metadata addresses, the Mac's own and the runtime's networks.
TLS, inspection and credentials stay in the gate.

### CAs of your own

Whoever holds a trusted CA's key can read what the gate sends where it is trusted, so each is
trusted only where named: a rule's `ca` for one host, an env's `[cas.<name>]` for its hosts but
never one the gate adds a credential on ([configuration](docs/configuration.md)). `cas` in
`config.toml` covers every host, credentialed ones too. A `umpio.toml` can only ask for one
(`[needs.ca]`); a sandbox request can't. The dev container trusts them all, for what reaches it
uninspected.

### Open egress

`umpio egress open` lets out, as rule `open`, HTTP(S) to any host and port that no rule allows,
for an hour unless told otherwise. Only the env's own file opens it, never `config.toml`, a
`umpio.toml` or a request. While it is open, code in the env can upload anything to any HTTP(S)
host. A credentialed or muted host keeps its own rules as its only access; denies, address
checks, credential stripping and the guards still apply; every request is inspected and logged.
Tunnels, SSH and UDP are unchanged. Keep the window short; `umpio egress --unruled` shows where
requests went.

### Organization baseline

A baseline file of the machine's takes away, for every env, what loosens one: a `*` rule, open
egress, tunnels, `isolation = "container"`. No env file, `umpio.toml`, request or approval
brings it back, and a file that doesn't load stops every config from applying. It binds umpio,
not the user: setting `UMPIO_HOME` or running another build avoids it
([baseline](docs/configuration.md#organization-baseline)).

### Secrets

Root secrets live only in the vault's memory, in a process that can't be dumped. They reach it
over `exec` stdin, never a file or an argument, and `umpio vault lock`, `SIGTERM`/`SIGINT` or a
VM restart wipes them. umpio keeps them, and the tokens minted from them, in buffers wiped on
drop; copies inside the HTTP and JSON libraries are not wiped. The vault and gates never swap,
unless the runtime can't limit swap (cgroup v1), which `umpio doctor` reports. A locked vault
stays empty: credentials read again in the background only replace what it holds.

Gates share no network with each other or the vault. Each reaches the vault on a socket of its
env's ([how](docs/how-it-works.md#the-gate-and-the-vault)), where the vault takes only that
env's token. An env has only the credentials its own file names, itself or through a
`config.toml` library it `uses`, never any from a `umpio.toml`. A gate gets only its env's, as
short-lived values: a GitHub App's tokens are limited to the env's repositories and
permissions.

On a credentialed host and port (80 and 443 count as one) the gate strips any credential the
client sent (the usual auth headers and token parameters, and those its own credentials use,
in any spelling), so a dependency carrying an attacker's token can't use it there. It adds a
credential only over TLS, except to a server on this machine, and only on the port, methods and
paths its own rules allow (a `[credentials.custom]` on every port of its host). A wider rule
lets more requests through, without it. No request carries two credentials. A response whose
headers or body start carry back a credential the gate placed is refused; from a JSON body it
removes the fields that echo it.

### Secrets inside the sandbox

`[sandbox_secrets]` and `login_inside` put credentials inside by design, where they may be
paged to swap. On a terminal an agent logs in inside only if you pick it; one added without a
terminal or a credential logs in inside where its provider allows, until `umpio agent auth`
gives it a credential outside. A variable the sandbox requests is a plain value: you add
secrets yourself (`umpio var set`), so it never chooses which of yours it gets.

### GitHub

Pushes go only to the granted repositories, never to a protected branch (default `main`,
`master`, in any case), never delete one, and tag only with `allow_tags`. Push options and
signed pushes are refused. REST writes are an allowlist (pull requests, reviews, issues and
comments), so no other endpoint routes around the push guard, and GraphQL mutations outside an
allowlist are refused. An App's token never carries a permission that reaches CI secrets or
controls the repository or account (`FORBIDDEN_GITHUB_PERMISSIONS` in
[shared/src/creds.rs](shared/src/creds.rs)), and `actions` only as `read`.

A workflow change leaves only through you: `sandbox request --push` asks, umpio brings the
commits here, shows what they change under `.github/` as computed here, and on your yes pushes
exactly that commit with your own git: one branch, never forced, never a tag, a protected branch
or the remote's default ([Workflow changes](docs/guides/workflow-push.md)). The env never holds
a credential that writes workflows. The commit is the sandbox's, so read it as one.

The gate is a guard-rail: configure branch rulesets on GitHub too. GraphQL names no repository
in its path, so with a token (not an App) it reaches what the token does, unlisted repositories
included. A pushed branch or pull request runs CI with code the sandbox wrote, outside the
sandbox: keep CI secrets in environments and protected branches, and give a token no `workflow`
scope, which umpio checks only for an App. Actions logs and artifacts reach the sandbox, and
artifacts are not masked: CI that ran its code can hand it what CI reached.

### Azure DevOps

The PAT goes only on the granted repositories' git and pull-request paths, and pushes pass the
GitHub guard. A pull request's body is an allowlist of fields, so completing one, auto-complete
and votes are refused. The rest of its REST API is unreachable. For feeds, it goes on the
packaging paths with GET and HEAD only.

A PAT reaches its whole organization, so the gate's paths are the only repository boundary,
and every feed of those organizations gets it; a Packaging (Read) PAT keeps that to reads.
Configure branch policies in Azure DevOps too. A pushed branch or pull request runs the
pipelines that trigger on it: keep their secrets behind approvals and branch checks.

### Other forges and package feeds

A `[[credentials.git]]` token goes only on the granted repositories' git and LFS paths, pushes
pass the same guard, and push options are refused. The forge's API is not reachable with it.
The token's scope at the forge is the boundary, so prefer a project or repository token, and keep CI
secrets in protected variables. `private = true` lets the gate dial the host's private address,
never loopback, cloud metadata or umpio's own networks.

A feed's credential goes only on its feed's paths, with GET and HEAD
([package feeds](docs/guides/package-feeds.md)). A GitHub Packages token is a classic one and
reaches more at GitHub than packages; the gate's paths keep the rest from the env.

### Storage redirects

A package download, an Actions log or artifact, and a GitHub attachment redirect to a signed URL
on a storage host no rule names. The gate lets through only the exact URL a response named, for
GET and HEAD, for ten minutes, without the client's authorization or cookies. The sandbox never
chooses that URL. Only a credential or a preset adds such a redirect, to the hosts it names.

### Git over SSH

The private key stays in the vault, which answers the env's ssh-agent. It signs only a login
for a session the server bound (`session-bind@openssh.com`) with a pinned host key or one the
credential names, never a forwarded one. Code in the env can log in with the key while the env
runs, but can't read it or use it elsewhere.

The gate passes the session through unread, so neither repository scoping nor the push guard
applies: code in the env can log in with a key of its own, to any account at that forge, and
push what it read. The vault checks a session's host key, not its path: code in the env can
hand it a session someone else opened to that host and pass back the signed login, letting
that party log in with the key too. Prefer a deploy key, and HTTPS where repository scoping or
that channel matters.

### Azure

Tokens live in the vault: read from your `az` login on the host, or minted from a service
principal's secret, which never leaves it. For them the vault reaches only
`login.microsoftonline.com`. The gate answers the instance metadata service itself, with a
placeholder that works nowhere ([inside the env](docs/guides/azure.md#inside-the-env)). The
real token goes, over TLS, only on the listed subscriptions, key vaults and storage accounts,
and Graph, with the methods `access` allows. Only the env's own file grants it, and an `azcli:`
ref works nowhere else. A rule you add may open more of those hosts, but adds no token.

With `access = "write"`, code in the sandbox can do on the listed subscriptions whatever the
identity's roles allow, such as create resources that reach the internet. Writes that give
access, and deployments, stay refused unless `role_assignments` or `deployments` allows them
([read and write](docs/guides/azure.md#read-and-write)). Azure RBAC is the boundary, and with
your own login it is your roles: prefer a service principal scoped to the env's resource
groups. What the identity reads, Key Vault secrets and SAS URLs included, reaches the sandbox
and works from anywhere.

### Cloud APIs

With `write = true` on a Hetzner, UpCloud, DigitalOcean or Cloudflare credential, code in the
sandbox can do whatever the token allows, such as create a server that sends the env's data
out. The token's permissions are the limit; UpCloud's can't be read-only. A read-only token
still hands the sandbox what it reads: a database's password, a cluster's kubeconfig.

### Model APIs and servers

Prompts to an allowed model API can carry data, and anything in the sandbox can spend its key.
Anthropic's, OpenAI's and Gemini's file and batch endpoints are denied, as are Anthropic's
managed agents, and requests asking a model to fetch a URL or call an MCP server unless the
provider credential sets `server_tools = true`. Other providers' are not
([servers](docs/guides/servers.md#what-the-gate-allows)).

A `[servers]` entry opens only its server's port and paths, but a server on this machine runs
with your privileges, so its request parsing is in reach of code in the env. Its token may go
there over plain HTTP, which never leaves the machine
([how](docs/how-it-works.md#the-gate-and-the-vault)). A model server that forwards to a cloud
sends the prompts there. With `ws = true` only the handshake is screened for the token, so a
server that echoes its request hands the token to the env.

### Filesystem

The sandbox gets its env's folder, its repos' folders and what you share into it, as a copy
without what git ignores, except a folder you mount ([Mounted folders](#mounted-folders)),
which it reads and writes itself. A copied folder's work leaves through git pushes or
`umpio pull`, or an unattended pull you turned on ([Unattended pulls](#unattended-pulls)). A pull offers what the env changed since the copy, keeps a file you changed too
unless `--overwrite`, and deletes nothing.

`pull` holds back, in any folder within it, what acts without you running it: git metadata,
direnv and dotenv files, editor, IDE and agent settings and instructions, hook managers,
package managers' and build tools' config, CI definitions, `umpio.toml`, new executables and
symlinks. It names each with its reason; the complete list is `risky()` in
[cli/src/workspace/risky.rs](cli/src/workspace/risky.rs). It compares names as macOS and
Windows do, refuses `.git` in any spelling and paths and symlinks that leave the folder, and
never writes into your home folder or one that holds it.

The rest is still code the sandbox wrote: read the diff before you build or run it here. A
pulled `.gitignore` decides what later copies leave out. A symlink `--include-risky` writes
stays in the folder as written, but can lead elsewhere through another link.

### Unattended pulls

`umpio pull --on-stop on` and `umpio run --dangerously-pull` write the env's files into its
folder as it stops, unreviewed. Only the env's own file turns it on. The files are read from
the stopped env's volume by a container with no network, and each is written only if it still
matches what was judged. Written: what the env changed and you didn't. Never written: a
conflict, a deletion, what git ignores, what `pull` holds back, executables, tool configs that
are code, manifests that editors and installs evaluate, `.gitignore` and your hooks folder. The
complete list is `decide()` in [cli/src/autopull.rs](cli/src/autopull.rs), and the limits are
in [headless runs](docs/guides/headless.md#the-agents-changes-in-your-folder). After a run cut short,
nothing is pulled until you review a pull.

Whatever watches the folder runs what lands, outside the sandbox: a dev server, a test watcher,
a language server, the next `cargo test`. What is held back narrows that to source and lock
files, which those tools run all the same. Use it for folders nothing watches, and read the
diff before you run or commit what landed.

### Repositories cloned inside

`umpio init <remote>` clones in the env, through the gate, as the unprivileged user: no hooks,
no submodules, LFS files as pointers, and no `.gitattributes` filter runs. Only what detection
reads (size-capped, never through a symlink) and its `umpio.toml` reach the host before a
reviewed `pull --to`. Nothing in it runs, installs or is granted before your yes, at the first
`up`, to its `umpio.toml` and then to its installs ([the first
up](docs/guides/untrusted-repo.md#the-first-up)). Until then the env has its default presets
and the access you gave the remote.

A shell or editor opened in it starts mise, whose `mise.toml` from the clone can run commands
in the env. An agent started there can run the hooks and MCP servers the clone configures for
it.

### Shares

`umpio share` keeps a folder of this machine or another env up to date at `/shares/<name>`, in
the env whose own file names it. It flows one way, relayed by the background watcher over
`exec`: no network, credential or vault channel joins the envs. Every frame is checked on this
machine (plain relative paths, files, folders and links only, the share's caps, each file's
hash) and held in memory only. Nothing is read or written through a link, and nothing goes
back ([relay](docs/how-it-works.md#the-background-watcher)). A folder of this machine is never
home itself, a dot-folder or a key folder, and key folders inside it never cross
([shares](docs/guides/shares.md#a-folder-of-this-machine)).

What crosses runs in the receiver with its credentials and egress when you run it, unreviewed.
`.git` crosses too, so its config and hooks run on the receiver's next git command;
`--exclude` them where that matters. A source can fill the receiver's volume up to the caps.
Splitting an agent from data it must not see holds only while nothing of the receiver's
reaches the agent's env another way: a pull, what you paste into its chat.

### Mounted folders

`--mount` gives the env the folder itself, `.env` and `.git` included, and what the env writes
lands here unreviewed: a changed `.git/config`, a hook or an `.envrc` runs on your next command
here, outside the sandbox. Mount a folder only into an env you trust with it; a relayed share
brings nothing back.

The watcher serves the folder over `exec`. Its server never follows a link, never leaves the
folder and makes no device, FIFO or socket. The client takes an owner change as done, so none
reaches the server, and waits at most 30 seconds for any answer. The client that mounts it needs `SYS_ADMIN`: on podman and Docker in a helper container with no
network and only `SYS_ADMIN` and `DAC_OVERRIDE`, on Apple's `container` in the env's own VM,
under Sysbox in the dev container's user namespace. On Docker, starting a helper also runs a
privileged container of umpio's tools image, with no network. A mount ends before the env's
volumes go, so nothing deleted in the env reaches the folder.

### Moving an env

An archive from `umpio export` holds no secret value, CA key or vault token; `umpio import`
makes new ones. It is untrusted input: each entry is decoded, checked and written anew by a
container that mounts only the new volume, with no network, and nothing is unpacked on the
host. An archive cut short is refused. Import lists what the config opens before it asks, drops
a CA naming a file, looks up none of its folders before your yes, refuses your home folder, and
reviews its `umpio.toml` again at the next `up`. A folder, CA file or `file:` ref on another
machine is refused in any config, since looking one up sends your Windows credentials there or
mounts it.

An archive holds the env's workspace and home, agents' logins included, which work from it:
keep it as a secret ([moving envs](docs/guides/moving-envs.md#keep-the-file-as-a-secret)).
Importing someone else's adopts their config, which decides which of your secrets go to which
hosts.

### Isolation

With podman, dev containers run on gVisor (on Linux once `runsc` is installed): the sandbox's
system calls reach a user-space kernel, not the VM's or the host's. Each env's dev container
has its own user ID range, none mapping to the VM user that owns podman, the vault and the
other envs. umpio's VM mounts none of your folders (`umpio doctor` checks).
`isolation = "container"` leaves the VM's kernel as the boundary.

With Docker, dev containers are plain containers, in Docker's VM (which shares your folders) or
on a Linux host, unless gVisor is registered and the env sets `oci_runtime = "runsc"` under
`[resources]`; root in the sandbox is root in a container of Docker's. On Apple's `container`
every container is a VM, and the dev VM's only link is a tun device to its gate.

Root in the dev container holds podman's default capabilities only, on every runtime: no raw
sockets or device nodes. Docker adds sudo's audit capability, Apple the tun device's. With
`sudo = false` (podman and Docker) the env's user has no way to root: no sudo rule, and
`no-new-privileges`. What umpio runs as root starts in root's own environment
([sudo](docs/configuration.md#sudo)); the self-test fails an env where the user can change
root's programs. An approved install runs its package's scripts as root, and names a package
from the image's sources, never a file or URL.

An escape from gVisor or a plain container lands in umpio's VM as the env's unprivileged IDs.
One more kernel exploit there reaches the other envs and the vault, and through podman's network
helper this machine's loopback services and the helper's API, which can publish a port here.
On Linux there is no VM: gVisor is the boundary to the host, so install `runsc`. With Docker and
no gVisor, one kernel exploit lands as root in Docker's VM, or on a Linux host. On Apple's
`container` an escape must break out through Apple's virtualization.

### Requests and approval

Access requests are written by code in the sandbox. Only you approve them, on the host, never
wider than asked: an approval may narrow a request, not widen it. Approving shows the risks
`umpio allow` would. Read the host and access, not the reason. A request never names a CA file,
or an address on your network or VPN without asking for [private access](#private-access).
An approval may open more than it names: a preset request opens all of that preset's hosts,
an install request runs install scripts as root, and a toolchain's backend (`npm:`, `cargo:`,
`ubi:`) may install anyone's code, which the request says.

### Installs

The project's version files, which the sandbox controls, decide which toolchains `umpio up`
installs, and so which presets it opens while they run; other hosts need your yes. Any code in
the env can use an open grant. The default `toolchains` preset keeps vendor download servers
readable for good, and the default `github` preset reads any public repository's files. The
Go module proxy fetches from whatever host a module path names, so a path the sandbox writes is
a request to a host it picks. The `go` preset opens it only for code hosts and the domains of
the Go project, Google, the CNCF and Uber, and gopkg.in.

### Project settings

A repository's `umpio.toml` applies only in the exact version you accepted. It never carries
credentials, secret refs or mutes, its rules pass the sandbox's request checks, and its denies
only tighten. It is read as the unprivileged user, symlinks refused, size capped. Its review
names what reaches past the gate: an `image`, `ports` published here, `[install] run` commands,
and the repositories it clones.

### Control plane and the UI

Policy, CA and credentials reach the gate and vault only through the runtime's `exec` into a
unix socket; there is no admin port. The UI binds 127.0.0.1, requires a per-run token, checks
Host and, on writes, Origin, and its CSP loads nothing from off this machine. The token also
opens a shell in any running env: that WebSocket carries it in a header, never the URL, and
needs the UI's Origin.

### Forwarded ports

A server in the sandbox on a port from 1024 up answers at localhost here while it listens
([ports](docs/how-it-works.md#ports)). Code in the sandbox can take first a port a host tool
expects (a fixed OAuth callback), and the tool's browser redirect then reaches the sandbox. A
port already in use here, and the UI's, are never taken. Any page in the browser and any local
user can reach a forwarded port. `auto_forward = false` turns this off.

### Terminals and sandbox output

Values umpio reads back from the sandbox, such as the login name in its ssh config, are checked
against a strict format before the host uses them. Text from the sandbox that umpio prints is
shown with control and bidi characters escaped. A desktop notification passes sandbox text
cleaned, capped and as an argument, at a limited rate; the UI's browser notifications carry
none. Code in the sandbox can report an agent's state as any agent.

In `umpio shell` and `umpio agent run` the sandbox writes to your terminal directly, escape
sequences included: it can set the title or the clipboard where the terminal allows it. In
`umpio ui` it writes into an emulator in the UI's page, which sets neither and opens no links;
a flaw there would sit beside the approval controls. That shell runs on, with the env's grants,
while no tab shows it ([until](docs/how-it-works.md#limits)), and code in the env, as the dev
user, can reach it.

### Agents and editors

An agent's first-run and trust prompts are accepted for it, and `--yolo` turns its permission
prompts off. It does what the text it reads tells it, with everything the env is granted:
pushes, pull requests and comments under your credential, the model key. Editors attach over
SSH, whose server refuses agent forwarding and reverse port forwards. Host-side editor
extensions run outside the sandbox: keep them minimal.

### Availability

A repository cloned in an env can fill the disk the other envs and the vault share: their
availability, not their isolation. Code in the sandbox can hold all of its gate's connections,
stopping only its own env ([limits](docs/how-it-works.md#limits)). An HTTP/2 client that resets
streams as fast as it opens them is cut off. The event queue, cached certificates and the
gate's, vault's and dev container's logs stay bounded.

### Covert channels

Anything with write access is an upload path. Reads can leak a little through URLs to hosts
whose logs an attacker sees, and through public counters such as download counts. A `*` read
grant turns every host into such a channel; adding one asks first.

### Self-test

`umpio up` checks from inside, whenever a container restarts, that raw-IP TCP, UDP and DNS
can't leave, before any secret, dotfile or key enters the env; an env that fails is stopped. On
podman and Docker, `umpio doctor` also checks that host services are unreachable. The test runs
inside the container it checks, so it confirms the configuration rather than proving isolation.

### What umpio contacts

umpio itself contacts only:

- GitHub, for `umpio upgrade` and the install script;
- `ghcr.io`, for its images, at `umpio setup` and the first `up` after an update;
- `storage.googleapis.com`, for the pinned gVisor release setup installs in umpio's VM;
- the [model servers](docs/guides/model-servers.md) you add, or that answer on this machine's
  usual ports when it offers one, to ask what they serve;
- the repository of a push you approve, through your own git;
- `1.1.1.1` and `example.com`, from a container, with `umpio doctor --network`.

`umpio doctor` also has each running env's gate look up a host its rules allow. All other
traffic is the envs', as their policy allows. Release images are signed in the
release workflow (cosign, keyless) and pinned by digest in the binary; images from
`umpio setup --build` are as trustworthy as the source tree.

## Reporting

Report vulnerabilities privately to the maintainer rather than in a public issue.

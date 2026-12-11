# Configuration

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

`~/.config/umpio/envs/<name>.toml` (on Windows, `~/.config/umpio` is `%APPDATA%\umpio\config`
throughout). `umpio edit -e <name>` opens it in `$EDITOR` and applies it when you save; edited
any other way, it applies at the next `umpio up`. The UI adds and removes rules. `version` in
a config file is its format (1 when missing): older formats are read, and a file from a newer
release is refused.

```toml
presets = ["debian", "github", "github-releases", "toolchains", "npm"]   # see ../shared/presets/
agents = ["claude"]           # with options: [agents.claude] tables (guides/agent-settings.md)
ports = [5173]                # published by the gate itself (servers listening on all interfaces);
                              # never umpio ui's own, 47878 and 47879
# isolation = "container"     # default gVisor; this shares the VM's kernel, builds ~1.6× faster
# sudo = false                # no way to root for the env's user (`umpio sudo off`)
# idle_stop = "2h"            # default 30m; "off" disables
# auto_forward = false        # don't forward listening ports to localhost here
# transparent = false         # no catch-all for tools that ignore the proxy settings: they fail

[install.tools]               # default toolchains; the project's own version files win
node = "lts"

[workspace]
dir = "/Users/me/dev/web"     # the project folder, copied in on the first `up`
# mount = true                # instead: `dir` is mounted at /workspace, both ways (`init --mount`)
# url = "acme/web"            # instead of `dir`: a remote cloned into the env (`branch = "dev"`)
# dangerously_pull_on_stop = true   # every stop pulls into the folder, unreviewed

[[allow]]
host = "docs.rs"
paths = ["/serde/**"]         # /serde and below; `*` stays within one path segment
expires = "2026-12-01T00:00:00Z"
# idle = "2h"                 # how long it may sit silent before the gate closes it (see Limits in how-it-works.md)
# ca = "/Users/me/certs/internal-ca.pem"   # an internal service's CA, trusted for this host only
# access = "write"            # every method, or a list (`["POST"]`); default: GET, HEAD, OPTIONS
# port = 8443                 # that port only; default 80 and 443
# mode = "tunnel"             # uninspected, for what isn't HTTP; `ws = true`: websockets
# allow_private = true        # a host on your network or VPN (`umpio allow --private`)
# note = "docs"               # why it is there; `umpio allow` writes all of these

[egress]                      # open: any HTTP(S) host no rule allows (`umpio egress open`)
open_until = "2026-12-01T15:00:00Z"   # or `open = true`: until you remove it

[[deny]]                      # refused whatever allows it, a preset included
host = "registry.npmjs.org"
paths = ["/-/npm/v1/security/**"]   # matched in any case; none: the whole host
methods = ["POST"]            # none: every method

[[mute]]                      # still denied, but left out of `umpio egress` and the UI
host = "telemetry.example.com"   # `paths` mutes only those

[credentials.github]          # a GitHub App: tokens minted per env, scoped to these repos
app_id = "123456"             # (or `token = "<ref>"` for a fine-grained token)
installation_id = 7890123
private_key = "op://Dev/umpio-github-app/private key"
repos = ["owner/repo"]        # read and write: pushes, pull requests
read_repos = ["owner/lib"]    # fetched and read only (an App mints a read-only token for them)
permissions = { contents = "write", pull_requests = "write" }
protected_branches = ["main"]
# allow_tags = true           # tag pushes too, refused without it (also Azure DevOps', git's)

[credentials.azure_devops]    # Azure DevOps git over HTTPS, and its package feeds
token = "op://Dev/ado/pat"    # a PAT with Code (Read & write), Packaging (Read) for feeds
repos = ["fabrikam/Apps/web"]    # `org/project/repo`, or the clone URL
# read_repos = ["fabrikam/Apps/lib"]   # fetched only
# feeds = ["fabrikam/Apps/packages"]   # installed from; `umpio feed add` writes these
protected_branches = ["main"]

[credentials.azure]           # Azure: az, terraform and the SDKs see a managed identity
subscriptions = ["<subscription id>"]   # Resource Manager paths the env may reach
access = "read"               # GET, HEAD, OPTIONS; "write": every method, as your Azure role allows
# tenant = "contoso.onmicrosoft.com"    # required with a service principal; else az's current
# key_vaults = ["kv-prod"]    # data planes, by name: read or write as `access` says
# storage_accounts = ["acct"] # its blob, queue, table, file and dfs hosts
# graph = true                # Microsoft Graph, read-only
# role_assignments = true     # under write, also what gives access: role assignments and
                              # definitions, PIM requests and policies, federated identity
                              # credentials, Lighthouse, key vault access policies, elevateAccess
# deployments = true          # under write, also template deployments, deployment scripts and
                              # stacks, which act with all of the identity's roles, anywhere
# client_id = "<app id>"      # a service principal instead of your `az login` on this machine
# client_secret = "op://Dev/azure-sp/secret"

[[credentials.git]]           # git over HTTPS on any other host: GitLab, Forgejo, Gitea, …
host = "gitlab.example.com"   # `host:port` for another port
token = "op://Dev/gitlab/token"
username = "oauth2"           # sent with the token: GitLab takes oauth2; Forgejo, the token's owner
repos = ["group/api"]         # pushes, under the same guard; `read_repos` to fetch only
# private = true              # a self-hosted one on a private network
# ca = "~/certs/corp-ca.pem"  # the internal CA its certificate is signed by
# feeds = ["/api/v4/projects/12"]   # package feeds installed from (Gitea: /api/packages/<owner>)
# storage_hosts = ["minio.example.com"]  # exact hosts its feeds' downloads redirect to

[credentials.ssh]             # git over SSH: the vault keeps the key and signs logins
key = "op://Private/github-ssh/private key?ssh-format=openssh"
hosts = ["github.com"]        # GitHub's and Azure DevOps' host keys are pinned
# host_keys = ["git.example.com ssh-ed25519 AAAA…"]   # known_hosts lines for other hosts
# github_port = 443           # GitHub over ssh.github.com:443, where port 22 is blocked

[credentials.anthropic]       # or openai, openrouter, gemini, mistral, groq, copilot
oauth_token = "op://Private/claude-code/token"

[credentials.hetzner]         # or upcloud, digitalocean, cloudflare: their CLI and terraform
token = "op://Dev/hcloud-web/token"
# write = true                # every method (apply); without it GET, HEAD and OPTIONS only

[credentials.custom.stripe]   # any API: inject a header on one host
host = "api.stripe.com"
secret = "op://Dev/stripe-test/key"
placeholder_env = { STRIPE_API_KEY = "sk_test_umpio_placeholder" }   # what the code reads
# header = "authorization", format = "Bearer {secret}" are the defaults
write = true

[servers.ocr]                 # a server code in the env calls: `umpio server add`
url = "http://localhost:9000" # as this machine reaches it; the env calls host.docker.internal
paths = ["/v1/**"]            # what code may call; with neither this nor `api`, every path
token = "keyring:umpio/ocr"   # added by the gate; none for a keyless server
# api = ["openai"]            # a known API's inference endpoints: anthropic, openai, ollama
# param = "key"               # the token in the query instead of `authorization: Bearer`
# ws = true                   # websockets too
# placeholder_env = { OCR_API_KEY = "placeholder" }   # for a client that wants a key

[sandbox_secrets]             # deliberately exposed to code in the sandbox (env vars)
DATABASE_URL = "op://Dev/local-db/url"

[env]                         # plain environment variables in the env's shells
RUST_LOG = "debug"

[shares.code]                 # a folder kept live at /shares/<name>: `umpio share add`
from = "pipeline"             # an env, `pipeline:/workspace/jobs`, or a folder of this machine
exclude = [".envrc"]          # left out besides what .gitignore leaves out
include = ["dist/client/**"]  # taken back from what .gitignore leaves out

[shares.site]
from = "~/dev/site"
mount = true                  # the folder itself, both ways: `umpio share add --mount`

[cas.corp]                    # an internal CA, trusted for these hosts only
hosts = ["*.corp.example", "nexus.tools.example"]
file = "~/certs/corp-ca.pem"  # or `pem = """…"""`, as accepting a project's [needs.ca] writes it

[resources]                   # the dev container's share of the VM; not with gVisor on podman
cpus = 4
memory = "8g"

[install]                     # installed in the env on `up`
packages = ["postgresql-client"]                # apt / apk / dnf, whichever the image has
run = ["git config --global pull.rebase true"]  # as you, in your home; keep them repeatable
hosts = ["dl.k8s.io"]         # extra hosts readable only while installs run
```

`config.toml` takes `[install]`, `[[deny]]`, `[[mute]]`, `idle_stop`, `auto_forward`
and `sudo` too, for every env, and `[agents.<name>]` options (`model`, `effort`, `args`, `headless_args`)
for every env that has that agent; an env's own, and its `umpio.toml`'s, come on top.
An env's own file drops what those give it with `-name` in `presets`, `agents` and its
`[install]` lists; adding the thing again takes the drop out, `umpio agent rm` writes an agent's,
and `umpio project suggest` keeps your drops out of the team's file. `config.toml` and a
`umpio.toml` refuse a drop, having nothing under them. `umpio config show -e <env>` lists
each setting the env applies and marks what `umpio up` leaves out: what its file drops, what
the baseline refuses, a rule past its `expires`; `--origin` adds where each came from (its
file, its `umpio.toml`, `config.toml`, a library, the organization baseline, the default).

```toml
presets = ["debian", "-npm"]  # all but the npm the project's umpio.toml gives
agents = ["-codex"]

[install]
packages = ["-jq"]            # config.toml's jq, but not in this env
```

Credentials go in each env's own file, so none reaches an env that doesn't name it. Ones that
several envs share can be kept once in `config.toml`'s `[library.<name>]`, in the same tables
but `azure` (an Azure identity is one env's own), and each env that names it in `uses` gets
them under its own: its own credential of a kind
wins, per provider, custom name, git host and GitHub owner (of two libraries, the first
named). The UI's credentials say which came from a library.

```toml
# config.toml
[library.work.credentials.github]
token = "op://Work/github/token"
repos = ["acme/*"]

[library.work.credentials.anthropic]
api_key = "op://Work/anthropic/key"
```

```toml
uses = ["work"]               # in an env's file

[credentials.anthropic]       # its own, over the library's
oauth_token = "op://Private/claude/token"
```

So does `dangerously_pull_on_stop` go only in each env's own file
(`umpio pull --on-stop on|off` writes it;
[headless runs](guides/headless.md#its-changes-in-your-folder) say what it writes and holds
back, a project's manifests among the latter): `config.toml` and a `umpio.toml` refuse it,
and an env without a folder on this machine can't have it. `notifications = false` there turns
desktop [notifications](#notifications) off. `runtime = "container"` there (`umpio setup`
offers it) runs envs on Apple's `container` ([install.md](install.md)). `prune_after = "7d"`
there (default `30d`) is how long a stopped env goes unused before `umpio prune --envs`
removes it ([leftover envs](guides/headless.md#leftover-envs)).

A `[[deny]]` beats every allow: a preset's, a rule's, an approved request's. It applies to the
HTTP(S) the gate reads: a tunnel rule can't cover a denied host, and SSH to
`[credentials.ssh] hosts` doesn't pass through it. A `[[mute]]` is for telemetry you keep
denied: its denials are still recorded, but stay out of `umpio egress`, the UI and the offers
to allow them; `umpio egress --all` shows them.

The gate checks every server's certificate against the public roots. A CA of your own is
trusted where you name it: `[cas.<name>]` for its hosts (exact, or a wildcard under a domain of
one owner's, never a public suffix nor a host the gate adds a credential on), a rule's `ca` for
one host, and `cas = ["~/certs/company-root.pem"]` in `config.toml` for every host of every
env, as a company network that inspects TLS needs; on macOS `umpio setup` offers the root CAs
your Mac trusts beyond the public ones and keeps that file up to date. The dev container
trusts them too, for what reaches it unread (a tunnel); a change restarts it on the next `up`.
A project's CA comes as `[needs.ca.<name>]` in its `umpio.toml`, trusted once you accept it
([projects](projects.md#team-settings-umpiotoml)).

Secret refs: `op://…` (1Password CLI, desktop or service account), `vault://mount/path#field`
(OpenBao / HashiCorp Vault), `keyring:service/account` (OS keychain), `env:NAME`, `file:path`.
Sources are configured in `~/.config/umpio/config.toml`; with several 1Password accounts,
`?account=<account ID>` on a ref (or `[sources.op] account`) picks one. `[credentials.azure]`
reads your `az` login itself, with no ref.

The wizard offers pasting into your OS keychain or 1Password first, and queries the keychain,
1Password or OpenBao / Vault only when you pick its `(browse)` entry (1Password refs name the
vault and item by ID, so a rename doesn't break them; with the app's CLI integration on, `op`
unlocks with Touch ID in any terminal: [how the questions go](agents.md#credentials)).

`[servers.<name>]` is a server code in the env calls: an API on this machine, your network or
the internet, at its exact host and port, its token added by the gate on that port only
([servers](guides/servers.md)). `umpio server add <url> [--name] [--api] [--path] [--method]
[--token <REF>]` adds one, `umpio server` lists them, `umpio server rm` removes one. With a
model API (`api = ["anthropic"]`, `["openai"]`) agents can start on it
([model servers](guides/model-servers.md)).

`[sandbox_secrets]` are resolved on your machine at `up` and written to a memory-only file in
the dev container that every shell loads; they leave with the container. Anything that only
needs a token in an HTTP header belongs under `[credentials.custom.<name>]` instead, where the
sandbox never sees it. `umpio var` sets and removes both `[env]` and `[sandbox_secrets]`
([guide](guides/env-vars.md)).

`[shares.<name>]` keeps a folder live at `/shares/<name>`: a folder of this machine or another
env's `/workspace` (or a folder under it), relayed by the background watcher as each change
settles, so the env's file watchers see it ([shares](guides/shares.md)).
`umpio share add <folder or env> [--name <name>] [--include <glob>] [--exclude <glob>]` adds
one, `umpio share` lists them, `umpio share sync` lists their sources again, `umpio share rm`
removes one and its folder. Nothing written at `/shares` goes back. A folder of this machine
is inside your home folder, never home itself, a dot-folder or `~/Library`, or on a disk
(`/Volumes`, `/mnt`, `/media`, `/srv`), and never a key folder (`.ssh`, `.aws`, …) or one
inside it. Only the env's own file names one; `umpio import` leaves an archive's out.
`mount = true` (`umpio share add --mount`) gives the env a folder of this machine itself, every
file of it, both ways and unreviewed, in place of a copy; it takes no `include` or `exclude`
([a folder mounted](guides/shares.md#a-folder-mounted)).

A GitHub App needs only repository permissions such as Contents and Pull requests;
Workflows, Actions, Secrets and Administration are refused
([why](../SECURITY.md#what-holds-the-line)). A branch whose commits change a workflow reaches
GitHub only through you: in the env `sandbox request --push <branch>` asks,
`umpio approve <id>` (or the request in `umpio ui`) shows its commits and what they change
under `.github/`, and then pushes exactly that commit with your own git. Of those permissions
only `actions = "read"` in `permissions` is taken, which lets the env read runs, their logs and
artifacts (`gh run view --log`); a token reads them as it is. A token or App installation reaches one owner's
repos; for another owner's, write `[[credentials.github]]` once per owner instead of
`[credentials.github]`. Each repo's requests get the credential that lists it, and GraphQL
(`gh pr create`) the first one that may write, so the others open pull requests over REST
(`gh api repos/<owner>/<repo>/pulls`).

An Azure DevOps credential lets the env fetch and push its repos over HTTPS. Remotes keep
working as they are: SSH ones (`git@ssh.dev.azure.com:v3/…`, or a host alias from your
`~/.ssh/config` that the folder's remotes use) and `*.visualstudio.com` ones are rewritten to
`https://dev.azure.com` in the env. Pull requests for the repos in `repos` go over its REST
API by the repository's name (`…/_apis/git/repositories/<repo>/pullrequests`): opened,
commented on, their title, description, draft state and target changed; completing them, and
votes, stay with you. `az repos pr` addresses repos by ID, which the gate doesn't match.
Its `feeds` (`umpio feed add`) are installed from with the same token, on every feed of their
organizations, for reads ([guide](guides/package-feeds.md)).

An Azure credential gives the env a managed identity: the gate answers the instance metadata
service (`169.254.169.254`) itself, so `az` (logged in by `up`), terraform's azurerm
(`ARM_USE_MSI`) and the SDKs' `DefaultAzureCredential` work unchanged. The token they get is a
placeholder with the claims tools read; the gate puts the real token on Resource Manager
requests for the listed subscriptions and on the key vaults, storage accounts and Graph you
name, with the methods `access` allows there. It comes from your `az login` on this machine,
refreshed before it expires, or from a service principal whose secret the vault keeps and
mints with ([guide](guides/azure.md)).

A Hetzner, UpCloud, DigitalOcean or Cloudflare credential puts its API token on that cloud's
API for its CLI and terraform provider, which see a placeholder; the token goes with GET, HEAD
and OPTIONS only, unless `write = true` ([guide](guides/cloud-apis.md)).

A `[[credentials.git]]` works with any forge, as git speaks the same protocol to all: the gate
adds the token to the listed repos' git requests only and guards pushes as on GitHub. It
covers git, not the forge's API (merge requests), which a `[credentials.custom]` can reach.
Without a token it lists public repos to fetch. Its host's SSH remotes go over HTTPS with it.
Its `feeds` are a Gitea, Forgejo or GitLab instance's package feeds, installed from with its
token; a GitHub credential's `feeds` are owners whose GitHub Packages the env installs from,
with a classic token of its own, as those registries take no fine-grained one
([guide](guides/package-feeds.md)).

An SSH credential lets git use SSH remotes as they are, to `hosts` on port 22 only;
`github_port = 443` sends GitHub's to `ssh.github.com:443` instead, for networks that block 22.
SSH remotes to a host not in `hosts` go to HTTPS when it is GitHub, Azure DevOps (with an
Azure DevOps credential) or a `[[credentials.git]]` host; others' work only through `hosts`.
SSH sessions are unscoped by repository, so use a deploy key where that matters
([SECURITY.md](../SECURITY.md#what-holds-the-line)). From 1Password, the key's ref is
`op://<vault>/<item>/private key?ssh-format=openssh`.

## sudo

The env's user has passwordless sudo, so tools and agents can install what they need, as on
any machine. `sudo = false` (`umpio sudo off -e <env>`, or `umpio init --no-sudo`) leaves it no
way to root: no sudo rule, and the dev container runs with `no-new-privileges`, so `sudo`, `su`
and every other setuid program gain nothing. System packages then come only through installs
you approve (`[install] packages`, a package the sandbox requests); toolchains and user installs
(`npm i -g`, `pipx`) work as before. What umpio runs as root in the env (those installs, its
own setup) runs in root's own environment, never the image's: a system PATH (with the image's
own folders only where the user can't write), `HOME=/root`, and no loader or interpreter
variables. It applies when the dev container is made anew (`umpio up --recreate`, which
`umpio status` names until then), and the self-test checks it at every start. `config.toml`
sets it for every env, a `umpio.toml` may turn it off but never on, and the env's own setting
wins over both (`umpio sudo on` writes `sudo = true` over a `false` below it). Not on Apple's
`container` yet, which sets no `no-new-privileges` on a container
([apple/container#2162](https://github.com/apple/container/pull/2162)): `umpio up` refuses an
env with sudo off there.

```toml
sudo = false                  # in an env's file, config.toml (every env) or a umpio.toml

[install]                     # system packages then come only from installs you approve
packages = ["postgresql-client"]
```

## Organization baseline

Whoever manages the machine can hold every env to a baseline that no env file, `umpio.toml`,
request or approval loosens. It is a file of the machine's, outside your folders:
`/Library/Application Support/umpio/baseline.toml` on macOS, `/etc/umpio/baseline.toml` on
Linux, `%ProgramData%\umpio\baseline.toml` on Windows (`<UMPIO_HOME>/baseline.toml` under
`UMPIO_HOME`). Every key is optional; without the file nothing is held.

```toml
version = 2
any_host = false   # no rule for every host (`*`, `0.0.0.0/0`, `::/0`), no open egress
tunnels = false    # no uninspected tunnel, so no git over SSH: remotes go over HTTPS
gvisor = true      # every env on gVisor; Apple's container, a VM per container, counts
```

`umpio allow`, `umpio approve`, `umpio egress open`, `umpio init` and the UI refuse what it
holds, naming what it allows instead: one host, or a tunnel's host inspected. What an env has
already is left out when its config applies, and `umpio up` and `umpio status` say so, each
with the command that removes it; a `umpio.toml`'s rules left out show in its review and in
`umpio status`. Under
`gvisor = true` an env with `isolation = "container"` runs on gVisor, and none starts on a
runtime without it (Docker, or podman before `umpio setup`). A file that doesn't load stops
every command that applies a config, with its cause. `umpio status` and `umpio doctor` show
the baseline.

## Toolchains

The project chooses its toolchains, as it would on your machine:
[mise](https://mise.jdx.dev) (asdf-compatible) runs in the env and reads the project's
`mise.toml`, `.tool-versions`, `.node-version`/`.nvmrc`, `.python-version`, `.java-version`,
`.ruby-version`, `go.mod`, `rust-toolchain.toml` and `package.json` (`packageManager`, for
yarn and pnpm). Anything in mise's registry or an asdf/vfox plugin installs: node, python,
java, go, rust, php, ruby, terraform, ….

Terraform and OpenTofu are found by `.terraform-version`, `.opentofu-version`, `main.tf`,
`versions.tf`, `terraform.tf` (or `main.tofu`, `versions.tofu`) and `.terraform.lock.hcl`,
whose providers' registry tells the two apart; an exact `required_version` sets the version.
Their presets (`terraform`, `opentofu`) open the provider and module registry and the
providers' GitHub release downloads. Azure credentials for `plan` and `apply` come from
`[credentials.azure]` ([guide](guides/azure.md)); Hetzner, UpCloud, DigitalOcean and
Cloudflare ones from `[credentials.<cloud>]` ([guide](guides/cloud-apis.md)); AWS and
Google Cloud ones aren't handled yet ([ROADMAP.md](../ROADMAP.md)).

- `umpio init` reads the folder first and shows what it found (toolchains with the file that
  pins each, presets for the registries it uses) before creating anything. It looks three
  levels into subfolders (a monorepo's `frontend/` and `backend/`), skipping ignored,
  dependency, build and hidden folders, and samples (`examples/`, `fixtures/`, `testdata/`).
  A runtime the project needs but pins nowhere gets a default: Rust stable, node LTS or
  Python 3.14, and Java 17 for a Python dependency that runs on it (pyspark). `c` goes through the settings one at a time
  (isolation, presets, toolchains, agents and their credentials, ports); `--preset` and
  `--tool node=24` override what it detected. A new or empty folder has nothing to detect, so
  `init` starts with those settings; `umpio up` in a folder without an env offers the same.
  `umpio init` again in an env's folder offers what the project suggests now and the env lacks
  (it only adds).
- `up` installs whatever the project now pins and the env lacks, in every folder that pins
  something (checked offline, so it is quick when nothing changed). `[install.tools]` in the
  env, its `umpio.toml` or `config.toml` gives defaults for tools the project doesn't pin; your
  own `~/.config/mise` (via `~/.config/umpio/home/`) comes between those and the project's.
- A runtime the project names only in prose, such as Java for a pyspark project, goes in with
  `umpio init --tool java=21` (or `java = "21"` under the env's `[install.tools]`): mise installs
  Temurin 21, and `corretto-21` or `zulu-21` pick another vendor. A committed `.java-version`
  or `mise.toml` gives it to every clone.
- Inside the env, you or an agent add a language with `mise use go@1.23` (it writes
  `mise.toml`). The `toolchains` preset, on by default, lets runtime downloads through: mise
  metadata and the vendors' download servers, read-only. Without it, `up` grants it only while
  installing. Files from GitHub releases (Python, Java, Bun, pnpm, aqua tools, npm packages'
  prebuilt binaries) come through the `github-releases` preset, also on by default; without
  it, only during installs: pin the version and run `up`, or `sandbox request --tool
  python@3.13` from the env.
- The `go` preset opens the module proxy and checksum database, which fetch from whatever host
  a module path names, only for modules on code hosts and well-known module domains
  ([the list](../shared/presets/go.toml)). Another host's modules are denied by path; allowing
  one takes `umpio allow proxy.golang.org --path '/<host>/**'` and
  `umpio allow sum.golang.org --path '/lookup/<host>/**'`.
- When an install is denied hosts the presets don't know, they are named with the question
  whether to allow them for installs (saved to `[install] hosts`), then the install runs again, as
  long as each retry is denied new ones: `up` and `umpio approve` on a terminal, the request's
  panel in `umpio ui` (the install's output shows in the
  panel under the env's egress). Without a terminal, `umpio approve` leaves the
  request pending and names `umpio approve <id> --install-host <host>`, which allows the host
  before installing. An approved package or tool installs only its own part, so a tool that
  fails holds no package back.
- `umpio installs` (and the installs section of an env in `umpio ui`) lists each toolchain and
  package the env installs, where it is asked for, whether the running env holds it, and why
  its last install failed; `umpio logs installs` has what the installs printed.

No runtime is baked into umpio-base. `npm i -g` and `pipx` install into `~/.local/bin`, which
persists with the home volume, as do mise's toolchains.

Verified by hand, from `umpio init` to a build or test run in the env: npm, Yarn 1 and 4, pnpm,
pip, uv, Poetry, Cargo, Go, Java (pyspark with `--tool java=21`), Terraform and OpenTofu
(`init` and `plan`), and a Rust + Yarn + uv monorepo. Other toolchains mise installs are
untested ([ROADMAP.md](../ROADMAP.md)).

## Shell

`umpio shell` (and editor terminals over SSH) start the dev user's login shell: your host's
own (fish, zsh or bash), or `shell = "zsh"` in `config.toml` or an env's config. umpio-base
ships defaults for all three: fzf (ctrl-r history, ctrl-t files, alt-c cd), mise, completion,
and for zsh autosuggestions, syntax highlighting and a `user@env` prompt with the git branch.
They are system-wide, so your own rc files override them.

Your own config goes in `~/.config/umpio/home/`: `umpio up` copies it into every env's home
(symlinks followed, `.git` skipped), e.g. `.zshrc`, `.config/fish/`, `.config/starship.toml`,
`.gitconfig`. Keep these files on the host: each `up` overwrites the copies in the env. It is
a separate folder on purpose: rc files tend to export tokens, and everything there is readable by
code in the sandbox. Your git `user.name` and `user.email` are set in each env too. Install
plugins and prompts inside the env (through the gate) rather than copying binaries in. Task by
task, with what is written into agents' settings for you:
[Your settings in every env](guides/your-settings.md).

## Editors

Editors connect over SSH through the runtime (no network port). The host entries are in a
file of their own, `~/.config/umpio/ssh_config`, updated on `umpio up`/`rm`; add one line at the
top of `~/.ssh/config` and every env is reachable as `umpio-<env>`:

```text
Include ~/.config/umpio/ssh_config
```

Above every `Host` block: one before it would give its settings (`ForwardAgent yes`) to envs,
and `umpio open` warns.

`umpio open` launches your editor on `umpio-<env>:/workspace`: `umpio open zed` (or `code`,
`cursor`; `--with zed` too), or
`editor = "zed"` in `config.toml` (default: the first one installed). The editor's window runs
on your machine; its language servers, extensions, tasks and terminals run in the sandbox.
The first time, `open` prints a one-time editor setting so the editor installs its remote
server from your machine instead of the sandbox downloading it (Zed's
`upload_binary_over_ssh`, VS Code's and Cursor's `remote.SSH.localServerDownload`, with
VS Code's `remote.SSH.useExecServer` off). On a terminal it waits for the setting before it
opens the editor.
`--with ssh` prints the connection for anything else (JetBrains Gateway, Neovim). Editors are
data: one TOML file each in `shared/editors/`, whose `requires` lists what it needs of an env
(`git_repo`: `/workspace` is one git repository); `up` offers and `open` opens it only where
the env has that. Install extensions in the remote window, where
they are sandboxed; keep host-side ones to themes and keymaps.

Terminal sessions (`umpio shell`, `umpio agent run`, a terminal workspace) keep your
terminal's `TERM`. Where the env has no terminfo entry for it (Ghostty, kitty, WezTerm), your
machine's is installed in the env user's `~/.terminfo`, and where it can't be, the session
gets `xterm-256color`.

A terminal workspace for agents runs in the env instead: `umpio open --with <name>` (`umpio
open --help` lists them; `up` prints them as `agents:`) installs it there with mise on first
use, through the gate, and attaches your terminal to it over SSH, in `/workspace`. The agents
it starts are processes of the env, behind the gate; its session outlives the terminal, so
the same command reattaches. An entry's `[tool]` names what mise installs and the command it
provides.

The sandbox side refuses SSH agent forwarding and reverse port forwards, so a session can't
reach back to your machine. Don't open the env's folder directly in a host editor: its
language servers would run project code outside the sandbox.

## Notifications

The background watcher shows a desktop notification for each new access request and the first
denial at each host, when an agent in an env is done with its turn, waits on you or stops on an
error (those whose hooks report it: [agents](agents.md)), at most every ten seconds an env,
when the disk that holds envs runs low, and when an idle env's stop, or
one that went unseen, pulled its files (`dangerously_pull_on_stop`: how
many, into which folder, how many were held back). macOS asks once to allow
them; Linux needs `notify-send`. Where they are off (`notifications = false` in
`config.toml`) or missing, the bell in `umpio ui` gives browser notifications for requests.

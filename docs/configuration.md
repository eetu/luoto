# Configuration

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

An env's file is `~/.config/umpio/envs/<name>.toml` (on Windows, `~/.config/umpio` is
`%APPDATA%\umpio\config` throughout). `umpio edit -e <name>` opens it in `$EDITOR` and applies
it on save; edited any other way, it applies at the next `umpio up`. `version` is a file's
format (1 when missing): older formats are read, and `umpio doctor --fix` rewrites them.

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

[workspace.repos.api]         # a repo beside it, at /workspace/api (`umpio repo add`)
url = "acme/api"              # or `dir`, a folder of this machine; `branch = "dev"`

[[allow]]
host = "docs.rs"
paths = ["/serde/**"]         # /serde and below; `*` stays within one path segment
expires = "2026-12-01T00:00:00Z"
# idle = "2h"                 # how long it may sit silent before the gate closes it (see Limits in how-it-works.md)
# ca = "/Users/me/certs/internal-ca.pem"   # an internal service's CA, trusted for this host only
# access = "write"            # every method, or a list (`["POST"]`); default: GET, HEAD, OPTIONS
# port = 8443                 # that port only; default 80 and 443
# mode = "tunnel"             # uninspected, for what isn't HTTP; `ws = true`: websockets too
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
permissions = { contents = "write", pull_requests = "write" }   # `actions` only as "read"
protected_branches = ["main"] # default: main and master
# allow_tags = true           # tag pushes too, refused without it (also Azure DevOps', git's)
# graphql_mutations = ["createPullRequest", "updatePullRequest", "enablePullRequestAutoMerge"]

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
# role_assignments = true     # under write, also what gives access (see Azure below)
# deployments = true          # under write, also template deployments, scripts and stacks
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
hosts = ["github.com"]        # port 22; GitHub's and Azure DevOps' host keys are pinned
# host_keys = ["git.example.com ssh-ed25519 AAAA…"]   # known_hosts lines for other hosts
# github_port = 443           # GitHub over ssh.github.com:443, where port 22 is blocked

[credentials.anthropic]       # or any provider in agents.md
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
# methods = ["GET", "POST"]   # default: every method, or GET and POST with only `api`
# model = "qwen3-coder"       # the model agents use there unless their own `model` says
# context = 131072            # its context window in tokens, for agents that can't tell
# header = "x-api-key"        # the token as it is in this header, not `authorization: Bearer`
# param = "key"               # the token in the query instead of a header
# private = true              # its host name is on your network or VPN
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
run = ["git config --global pull.rebase true"]  # as the env's user, in its home; keep them repeatable
hosts = ["dl.k8s.io"]         # extra hosts readable only while installs run
```

## Where each key goes

| key                                                                       | env file | `config.toml`                      | `umpio.toml`                                          |
| ------------------------------------------------------------------------- | -------- | ---------------------------------- | ----------------------------------------------------- |
| `presets`, `ports`, `image`, `[[allow]]`                                  | yes      |                                    | yes                                                   |
| `agents`, `[agents.<name>]`                                               | yes      | options only                       | yes, but not `model_server` or loosening flags        |
| `[install]`, `[[deny]]`                                                   | yes      | yes                                | yes                                                   |
| `sudo`                                                                    | yes      | yes                                | `false` only                                          |
| `idle_stop`, `auto_forward`, `shell`, `[[mute]]`                          | yes      | yes                                |                                                       |
| `[credentials.*]`                                                         | yes      | in `[library.<name>]`, not `azure` | asked for in `[needs]`                                |
| the rest of the example above                                             | yes      |                                    |                                                       |
| `cas`, `editor`, `notifications`, `runtime`, `prune_after`, `[sources.*]` |          | yes                                |                                                       |
| `[needs]`, `[repos.<name>]`                                               |          |                                    | yes ([projects](projects.md#team-settings-umpiotoml)) |

`config.toml` is the lowest layer, the accepted `umpio.toml` comes next, and the env's own file
wins. Only the env's own file drops what the layers under it give, with `-name` in `presets`,
`agents` and its `[install]` lists; adding the thing again takes the drop out, and
`umpio agent rm` writes an agent's.

```toml
presets = ["debian", "-npm"]  # all but the npm the project's umpio.toml gives
agents = ["-codex"]

[install]
packages = ["-jq"]            # config.toml's jq, but not in this env
```

`umpio config show -e <env>` lists each setting the env applies and marks what `umpio up`
leaves out: a drop, what the baseline refuses, a rule past its `expires`. `--origin` adds where
each came from.

In `config.toml` alone, `runtime = "container"` runs envs on Apple's `container`
([install](install.md)), and `prune_after` (default `30d`) is the age at which
`umpio prune --envs` removes a stopped env. `dangerously_pull_on_stop` needs a folder of this
machine that is copied, not mounted; `umpio pull --on-stop on|off` writes it
([unattended pulls](../SECURITY.md#unattended-pulls)).

Credentials several envs share can be kept once in `config.toml`'s `[library.<name>]`, in the
same tables but `azure`, and lent to each env whose `uses` names it. An env's own credential
wins over a library's for the same provider, custom name, git host or GitHub owner; of two
libraries, the first named wins.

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

## What each table is for

| table                                                | for                                                          | guide                                                                   |
| ---------------------------------------------------- | ------------------------------------------------------------ | ----------------------------------------------------------------------- |
| `[[allow]]`, `[egress]`, `[[deny]]`, `[[mute]]`      | what the env may reach, and what it may not                  | [first session](first-session.md), [below](#denies-and-mutes)           |
| `[workspace]`                                        | the folder copied in or mounted, or the remote cloned inside | [projects](projects.md#folders-and-remotes)                             |
| `[workspace.repos.<name>]`                           | repositories beside it, at `/workspace/<name>`               | [several repositories](guides/multi-repo.md)                            |
| `[credentials.github]`, `azure_devops`, `git`, `ssh` | git: fetch, push, pull requests                              | [several repositories](guides/multi-repo.md#credentials), [below](#git) |
| their `feeds`                                        | private package feeds                                        | [package feeds](guides/package-feeds.md)                                |
| `[credentials.azure]`                                | a managed identity for `az`, terraform and the SDKs          | [Azure](guides/azure.md), [below](#azure)                               |
| `[credentials.<provider>]`                           | an agent's model provider                                    | [agents](agents.md#credentials)                                         |
| `[credentials.hetzner]` and the other clouds         | a cloud's CLI and terraform provider                         | [cloud APIs](guides/cloud-apis.md)                                      |
| `[credentials.custom.<name>]`                        | a token on one host, while the code holds a placeholder      | [environment variables](guides/env-vars.md)                             |
| `[servers.<name>]`                                   | a server code in the env calls, its token added by the gate  | [servers](guides/servers.md), [model servers](guides/model-servers.md)  |
| `[sandbox_secrets]`, `[env]`                         | variables: secrets the code reads, plain values              | [environment variables](guides/env-vars.md)                             |
| `[shares.<name>]`                                    | a folder kept live at `/shares/<name>`, or mounted there     | [shares](guides/shares.md), [below](#shares)                            |
| `[cas.<name>]`                                       | an internal CA, for its hosts                                | [below](#cas)                                                           |
| `[agents.<name>]`                                    | an agent's model, effort and arguments                       | [agent settings](guides/agent-settings.md)                              |
| `[install]`                                          | packages, setup commands and toolchains                      | [below](#toolchains)                                                    |
| `[resources]`                                        | the dev container's CPUs and memory                          |                                                                         |

## Denies and mutes

- A `[[deny]]` beats every allow: a preset's, a rule's, an approved request's. It applies to
  the HTTP(S) the gate reads: a tunnel rule can't cover a denied host, and SSH to
  `[credentials.ssh] hosts` doesn't pass through it.
- A `[[mute]]` is for telemetry you keep denied. Its denials are still recorded, but stay out of
  `umpio egress`, the UI, notifications and the offers to allow them; `umpio egress --all` shows
  them.

## Credentials

Secret refs: `op://…` (1Password CLI, desktop or service account), `vault://mount/path#field`
(OpenBao / HashiCorp Vault), `keyring:service/account` (OS keychain), `env:NAME`, `file:path`
(absolute or `~/`). `[credentials.azure]` reads your `az` login itself, with no ref. Sources are
set in `config.toml`: `?account=<account ID>` on a ref, or `[sources.op] account`, picks one of
several 1Password accounts, and a service account needs no one at the machine:

```toml
[sources.op]                  # in config.toml
mode = "service-account"      # default: the desktop app, which asks for Touch ID
service_account_token = "keyring:umpio/op-sa"   # any ref but op://
```

`umpio vault reload` reads every secret again after you rotate one. A ref that needs no one
(`keyring:`, `file:`, `vault://`, a 1Password service account) is read again on its own once an
upstream refuses the old token, at most every ten minutes; for the others, `umpio logs watcher`
names the credential to reload.

### Git

- **GitHub.** `[credentials.github]` takes an App or a fine-grained token, which reaches one
  owner's repos: write `[[credentials.github]]` once per owner, and each repo's requests get the
  credential that lists it. An App takes repository permissions such as Contents and Pull
  requests, and `actions` only as `read` (runs, their logs and artifacts); Workflows, Secrets,
  Administration and the others that reach CI secrets or account settings are refused
  ([why](../SECURITY.md#github)).
- A branch whose commits change a workflow reaches GitHub only through you: [a workflow
  change](guides/workflow-push.md).
- GraphQL (`gh pr create`) goes with the first GitHub credential that may write, and allows the
  mutations in its `graphql_mutations`: by default `createPullRequest` and `updatePullRequest`;
  `enablePullRequestAutoMerge` lets `gh pr merge --auto` through. The others open pull requests
  over REST (`gh api repos/<owner>/<repo>/pulls`).
- **Azure DevOps.** SSH remotes (`git@ssh.dev.azure.com:v3/…`, or a `~/.ssh/config` alias the
  folder's remotes use) and `*.visualstudio.com` ones are rewritten to `https://dev.azure.com`
  in the env. Pull requests for its `repos` go over the REST API by repository name: opened,
  commented on, and their title, description, draft state and target changed; completing them,
  and votes, stay with you. `az repos pr` names repos by ID, which the gate doesn't match.
- **Other git hosts.** A `[[credentials.git]]` adds its token to the listed repos' git requests
  and guards pushes as on GitHub; without a token it fetches public `read_repos`. It covers git,
  not the forge's API (merge requests), which a `[credentials.custom]` can reach.
- **Feeds.** Azure DevOps' `feeds` read every feed of their organizations with its token; a
  `[[credentials.git]]`'s are a Gitea, Forgejo or GitLab instance's; GitHub's are owners whose
  GitHub Packages take a classic token ([package feeds](guides/package-feeds.md)).
- **SSH.** Remotes to GitHub, Azure DevOps (with its credential) or a `[[credentials.git]]` host
  go over HTTPS with those credentials, unless `[credentials.ssh] hosts` names the host; other
  hosts' SSH remotes need `hosts`. The key isn't limited to repositories: use a deploy key where
  that matters ([git over SSH](../SECURITY.md#git-over-ssh)).

### Azure

What the gate puts the token on, by `access`:

|                                                                          | `access = "read"`  | `access = "write"`                                |
| ------------------------------------------------------------------------ | ------------------ | ------------------------------------------------- |
| Resource Manager, under `subscriptions`                                  | GET, HEAD, OPTIONS | every method                                      |
| what gives access (below)                                                | read               | read; every method with `role_assignments = true` |
| deployments, deployment scripts and stacks                               | read               | read; every method with `deployments = true`      |
| `GET /subscriptions`, `/tenants`, `/providers`, `/providers/<namespace>` | read               | read                                              |
| `key_vaults`, `storage_accounts`                                         | GET, HEAD, OPTIONS | every method                                      |
| Microsoft Graph (`graph = true`)                                         | read               | read                                              |

What gives access, at every scope from the tenant root down: role assignments and definitions,
PIM's requests and policies, federated identity credentials, Lighthouse delegations, key vault
access policies and `elevateAccess`. A rule or an approved request that allows more on these
hosts goes without the token. Resource Graph queries (`az graph query`), a POST outside the
subscriptions, are refused either way.

## Servers

`api` names a known API, its inference interface: GET and POST on the endpoints that run a
model, never what stores data or acts on the account. `methods` narrows them; `paths` beside it
open too, with every method unless `methods` says. With neither `paths` nor `api`, every path
under the URL's opens. The APIs are data in [`shared/apis`](../shared/apis).

| `api`       | opens                                                                        | stays closed                                                              |
| ----------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `anthropic` | models, messages, token counting                                             | message batches, files, skills, the admin API                             |
| `openai`    | models, chat, completions, responses, embeddings, audio, images, moderations | files, uploads, batches, fine-tuning, assistants, vector stores, realtime |
| `ollama`    | chat, generate, embeddings, listing and showing models                       | pulls, pushes, creates, copies, deletes, blobs                            |

Agents can start on a server with `anthropic` or `openai`
([model servers](guides/model-servers.md)).

## Shares

A share holds up to 200,000 files or 10 GiB; files past either are skipped. A folder of this
machine is inside your home folder (never home itself, a dot-folder or `~/Library`) or on a
disk (`/Volumes`, `/mnt`, `/media`, `/srv`), and never a key folder (`.ssh`, `.aws`, …) or one
inside it. Only the env's own file names a share, and `umpio import` leaves an archive's out.
`mount = true` takes no `include` or `exclude`.

## CAs

The gate checks every server's certificate against the public roots, and against a CA of yours
where you name one:

| where                                                 | trusted for                                                           |
| ----------------------------------------------------- | --------------------------------------------------------------------- |
| `[cas.<name>]` in an env's file                       | its `hosts`: exact, or a wildcard under one owner's domain            |
| a rule's `ca` (`umpio allow --ca`)                    | that rule's host                                                      |
| `cas = ["~/certs/company-root.pem"]` in `config.toml` | every host of every env, as a company network that inspects TLS needs |

Never for a public suffix or a host the gate adds a credential on. On macOS `umpio setup` offers
the roots the Mac trusts beyond the public ones, and keeps that file current. The dev container
trusts them too, for what reaches it unread (a tunnel); a change restarts it on the next `up`. A
project asks with `[needs.ca.<name>]` ([projects](projects.md#team-settings-umpiotoml)).

## sudo

The env's user has passwordless sudo, so tools and agents install what they need.
`sudo = false` (`umpio sudo off -e <env>`, or `umpio init --no-sudo`) leaves it no way to root:
no sudo rule, and the dev container runs with `no-new-privileges`, so `sudo`, `su` and other
setuid programs gain nothing. System packages then come only through installs you approve
(`[install] packages`, a package the sandbox requests); toolchains and user installs
(`npm i -g`, `pipx`) work as before.

`config.toml` sets it for every env, a `umpio.toml` may turn it off but never on, and the env's
own setting wins. It applies when the dev container is made anew (`umpio up --recreate`), and
the self-test checks it at every start. `umpio up` refuses an env with sudo off on Apple's
`container`, which sets no `no-new-privileges` yet
([apple/container#2162](https://github.com/apple/container/pull/2162)).

## Organization baseline

Whoever manages the machine can hold every env to a baseline that no env file, `umpio.toml`,
request or approval loosens: `/Library/Application Support/umpio/baseline.toml` on macOS,
`/etc/umpio/baseline.toml` on Linux, `%ProgramData%\umpio\baseline.toml` on Windows
(`<UMPIO_HOME>/baseline.toml` under `UMPIO_HOME`). Every key is optional; without the file
nothing is held.

```toml
version = 2
any_host = false   # no rule for every host (`*`, `0.0.0.0/0`, `::/0`), no open egress
tunnels = false    # no uninspected tunnel, so no git over SSH: remotes go over HTTPS
gvisor = true      # every env on gVisor; Apple's container, a VM per container, counts
```

`umpio allow`, `umpio approve`, `umpio egress open`, `umpio init` and the UI refuse what it
holds, naming what it allows instead: one host, or a tunnel's host inspected. What an env
already has is left out when its config applies, and `umpio up` and `umpio status` name it with
the command that removes it; a `umpio.toml`'s rules left out show in its review. Under
`gvisor = true` an env with `isolation = "container"` runs on gVisor, and none starts on a
runtime without it (Docker, or podman before `umpio setup`). A file that doesn't load stops
every command that applies a config.

## Toolchains

[mise](https://mise.jdx.dev) runs in the env and reads the project's version files:
`mise.toml`, `.tool-versions`, `.node-version`/`.nvmrc`, `.python-version`, `.java-version`,
`.ruby-version`, `go.mod`, `rust-toolchain.toml` and `package.json` (`packageManager`, for yarn
and pnpm). Anything in mise's registry or an asdf/vfox plugin installs; umpio-base bakes in no
runtime. Which version wins, lowest first: what an agent needs (Node for Codex),
`[install.tools]` (layered as above), your own `~/.config/mise` (through
`~/.config/umpio/home/`), then the project's version files.

- `umpio init` shows what it found, toolchains with the file that pins each and presets for the
  registries used, before creating anything. It looks three levels into subfolders, skipping
  ignored, dependency, build, hidden and sample folders (`examples/`, `fixtures/`,
  `testdata/`). A runtime needed but pinned nowhere gets Rust stable, Node LTS or Python 3.14,
  and Java 17 for a Python dependency that runs on it (pyspark). `--preset` and
  `--tool node=24` override it. Run again in an env's folder, it offers what the project
  suggests now and the env lacks.
- `up` installs whatever the project now pins and the env lacks, in every folder that pins
  something; checked offline, it is quick when nothing changed.
- `umpio init --tool java=21` (or `java = "21"` under `[install.tools]`) adds a runtime the
  project names only in prose: Temurin 21; `corretto-21` or `zulu-21` pick another vendor. In
  the env, `mise use go@1.23` adds one to `mise.toml`.
- The `toolchains` preset opens runtime downloads (mise metadata, the vendors' servers,
  read-only), and `github-releases` the files of GitHub releases (Python, Java, Bun, pnpm, aqua
  tools, npm packages' prebuilt binaries). Both are on by default; without them those hosts open
  only while installing: pin the version and run `up`, or `sandbox request --tool python@3.13`.
- The `go` preset opens the module proxy and checksum database only for modules on code hosts
  and well-known module domains ([the list](../shared/presets/go.toml)). Another host's modules
  take `umpio allow proxy.golang.org --path '/<host>/**'` and
  `umpio allow sum.golang.org --path '/lookup/<host>/**'`.
- Terraform and OpenTofu are found by `.terraform-version`, `.opentofu-version`, `main.tf`,
  `versions.tf`, `terraform.tf` (or `main.tofu`, `versions.tofu`) and `.terraform.lock.hcl`,
  whose providers' registry tells the two apart; an exact `required_version` sets the version.
  Their presets open the registry and the providers' GitHub release downloads. Credentials for
  `plan` and `apply`: [Azure](guides/azure.md), [cloud APIs](guides/cloud-apis.md); AWS and
  Google Cloud aren't handled yet.
- A host an install is denied that no preset names is asked about; a yes saves it to
  `[install] hosts` and the install runs again (without a terminal,
  `umpio approve <id> --install-host <host>`). An approved package or tool installs only its own
  part, so a tool that fails holds no package back.
- `npm i -g` and `pipx` install into `~/.local/bin`, which persists with the home volume, as do
  mise's toolchains.

Verified by hand, from `umpio init` to a build or test run: npm, Yarn 1 and 4, pnpm, pip, uv,
Poetry, Cargo, Go, Java (pyspark with `--tool java=21`), Terraform and OpenTofu (`init` and
`plan`), and a Rust + Yarn + uv monorepo. Other toolchains are untested
([ROADMAP.md](../ROADMAP.md)).

## Shell

`umpio shell` and editor terminals start the dev user's login shell: your machine's own (fish,
zsh or bash), or `shell = "zsh"` in `config.toml` or an env's file. umpio-base ships
system-wide defaults for all three: fzf (ctrl-r history, ctrl-t files, alt-c cd), mise and
completion, and for zsh autosuggestions, syntax highlighting and a `user@env` prompt with the
git branch. Your own rc files override them; they, your git settings and agents' settings go in
`~/.config/umpio/home/`, copied into every env's home on `up`
([your settings in every env](guides/your-settings.md)).

## Editors

Editors connect over SSH through the runtime, with no network port. The host entries live in
`~/.config/umpio/ssh_config`, updated on `umpio up` and `rm`; one line at the top of
`~/.ssh/config`, above every `Host` block, makes every env reachable as `umpio-<env>`:

```text
Include ~/.config/umpio/ssh_config
```

`umpio open` launches an editor on `umpio-<env>:/workspace`: `umpio open zed` (or `code`,
`cursor`), else `editor = "zed"` in `config.toml`, else the first one installed. Its window runs
on your machine; its language servers, extensions, tasks and terminals run in the sandbox, so
install extensions in the remote window. The first `open` prints a one-time editor setting so
the editor installs its remote server from your machine. `--with ssh` prints the connection for
anything else (JetBrains Gateway, Neovim). Don't open the folder in a host editor instead: its
language servers would run project code outside the sandbox.

`umpio open --with <name>` runs a terminal workspace in the env instead: herdr, zellij, tmux, or
claude-squad where `/workspace` is one git repository. mise installs it on first use, and it
attaches your terminal in `/workspace`. Its agents are processes of the env, and its session
outlives the terminal, so the same command reattaches.

Sessions keep your terminal's `TERM`: where the env has no terminfo entry for it, your machine's
is installed in the env user's `~/.terminfo`, else the session gets `xterm-256color`. The
sandbox side refuses SSH agent forwarding and reverse port forwards, so a session can't reach
back to your machine.

## Notifications

The background watcher shows a desktop notification:

- for each new access request;
- for the first denial at each host, gathered at most every 30 seconds;
- when an agent whose hooks report it ([agents](agents.md)) is done with its turn or waits on
  you, at most every ten seconds an env;
- when the disk that holds envs runs low;
- when a stop of an env set to pull on stop, an idle stop or one that went unseen, pulled its
  files: how many, into which folder, how many were held back.

Desktop notifications are macOS and Linux only; Linux needs `notify-send`. Where they are off
(`notifications = false` in `config.toml`) or missing, as on Windows, the bell in `umpio ui`
gives browser notifications for requests.

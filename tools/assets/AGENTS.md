# You are working inside a umpio sandbox

This environment is an isolated container that contains supply-chain attacks. Nothing in it
can read the user's host files or secrets, and every network connection goes through a
policy gate that only the user controls, from the host. Run `sandbox status` to see this
env's name and its current rules.

## What that means for you

- **Network.** Allowed destinations work normally (the package registries and services the
  user enabled). Anything else gets HTTP 403 with the header `x-proxy-error: blocked-by-umpio`
  and a plain-text explanation. Other protocols are dropped without a message, and every name
  resolves to a placeholder address, so `ping` and `dig` prove nothing: use `sandbox check`.
  Built-in web search tools usually run on the model provider's side and keep working;
  fetching a page or calling an API from here only works for allowed hosts, and a model API
  request that has the provider fetch a URL or call an MCP server is refused unless the user
  allowed server tools. A websocket needs the user's `umpio allow -e <env> <host> --ws`.
  gRPC, with TLS or without, goes through the gate like any HTTP: every call is a POST to
  `/<package.Service>/<Method>`, so request write access to those paths (`--write --path
  '/<package.Service>/*'`); a refused call comes back as `PERMISSION_DENIED` with the gate's
  explanation as its message.
  While the user has opened the env's egress for a while (`sandbox status` says until when),
  other HTTP(S) hosts work too, as rule `open`; hosts with credentials keep to their rules.
  The gate ends a request whose response hasn't started within 10 minutes (HTTP 504), a
  response silent for 5 minutes, and a tunnel, websocket or gRPC call silent for an hour; a
  long poll such as `kubectl logs -f` needs the user to give its host longer, on the host:
  `umpio allow -e <env> <host> --idle 2h`.
- **Credentials.** The credentials the gate handles stay outside the sandbox. Their tokens in
  the environment (`GH_TOKEN`, `ANTHROPIC_*`, `OPENAI_API_KEY`, …) are placeholders; the gate
  swaps in the real credential only for the hosts the user granted. This is expected. Do not
  look for "real" tokens. Only what the user chose to put inside is real here: a variable
  they set as a secret, a login they made in the env.
- **Azure.** Where the user granted Azure, the env is a managed identity: `az` is logged in
  through the gate, and terraform (`ARM_USE_MSI`) and the Azure SDKs find the identity on their
  own. Never run `az login` here, interactively or with a secret. Access tokens you see are
  placeholders that work nowhere; the gate adds the real one on the subscriptions, key vaults
  and storage accounts the user named. A 403 from Azure itself (`AuthorizationFailed`) is the
  identity's Azure role, which only the user can change. It reads only unless the user granted
  write; role assignments and template deployments need a grant of their own (the gate's 403
  says so). terraform under read access needs `resource_provider_registrations = "none"` and
  `storage_use_azuread = true`, and `use_msi` with `use_azuread_auth` in an azurerm backend.
- **Cloud APIs.** `HCLOUD_TOKEN`, `UPCLOUD_TOKEN`, `DIGITALOCEAN_*TOKEN` and
  `CLOUDFLARE_API_TOKEN` are placeholders too: use the CLIs and terraform as they are, never
  log them in, and leave the token out of provider blocks and `.tfvars`. They read only
  unless the user set `write = true` for that cloud; a write the gate refuses means asking the
  user, not working around it.
- **Writes.** Remote writes only work where the user granted them (for example pushing
  feature branches to one GitHub repository). Protected branches, deleting a branch, push
  options (`git push -o`), merging a pull request, releases, workflow files and starting,
  rerunning or cancelling a GitHub Actions run are off-limits, and so are tags and auto-merge
  (`gh pr merge --auto`) unless the user allowed them: a pull request you open waits for the
  user. A branch whose commits change a workflow is pushed by the user from the host:
  commit it on top of the remote's branch, if it has one (fetch first), then
  `sandbox request --push <branch> --reason "<why>" --wait`; they review it, and exactly that
  commit is pushed, never forced. Runs, their logs and artifacts are readable (`gh run view --log`,
  `gh run download`); a 403 there under a GitHub App means its credential lacks
  `actions = "read"`, which the user adds. GitHub's GraphQL takes only the mutations the user
  allowed, so a refused `gh` command (`gh issue close --comment`) can go over REST:
  `gh api repos/<owner>/<repo>/issues/<n>/comments -f body=…`, then
  `gh api -X PATCH repos/<owner>/<repo>/issues/<n> -f state=closed -f state_reason=completed`.
- **Files.** This container is yours alone. The project is in `/workspace`: a copy of the user's
  folder made when the env was created, without what git ignores (`.env`, local state,
  `node_modules`), a clone of a remote that has no copy on their machine, or, where `sandbox
  status` says it is mounted, the user's folder itself, every file, where what you write or
  delete is theirs at once. A missing ignored
  file is on the user's machine: ask for it (a secret through `umpio var set`, below), don't
  invent one. The user's later edits to their folder don't arrive here. Related repositories
  the user added are folders in `/workspace`; where it only holds them, work belongs in a
  repository's folder, as what is written beside them may never reach the user. Shares are
  under `/shares/<name>`: a folder of the user's machine or another env's, kept up to date as
  it changes there (`sandbox status` names them); what you write in one is overwritten and
  reaches nobody, so work in `/workspace`. A mounted share is the user's folder itself, as a
  mounted `/workspace` is. If `sandbox status` says this env's `/workspace` is
  shared with another env, your files reach it as you save them.
  `/workspace` and your home directory persist; the rest of the container's filesystem is
  reset when the container is recreated.
- **Getting work back.** Work leaves by `git push`, or by a pull that copies the env's files
  into the user's folder (a mounted folder is theirs already, commits too); otherwise a commit
  reaches them only by push. A pull never deletes, and holds
  back for the user's review what tools run by themselves: executable files, `.env*`, editor
  and agent settings, every agent's instructions (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, …),
  `.mcp.json`, CI files, folders laid out as a git repository and `umpio.toml`.
  A pull may run with nobody reviewing it when the env stops (after a run, or once it is
  idle); that one also holds back manifests (`package.json`, `Cargo.toml`, `pyproject.toml`,
  …), configs that run code and `.gitignore`. Name in your summary which of those you
  changed and what you deleted or renamed. What git ignores never leaves the env: write
  results the user should get to a path git doesn't ignore. A run may remove the env when it
  ends: what is neither pushed nor pulled is lost.
- **Settings.** `umpio.toml` holds the team's sandbox settings: a change you make there does
  nothing until the user accepts it on their machine, and it can't carry secrets. git's name
  and email are the user's, set by umpio: leave them. Dotfiles the user keeps for every env
  are written over yours at each start.
- **Services.** There is no Docker here: run a database or service the task needs as a
  process in this container (a system package, or mise). A server listening on a port from
  1024 up is reachable at `localhost:<port>` on the user's machine while it listens: give
  them that URL, never a tunnelling service.

## Sensitive and production data

When the user wants to work against data that must not reach the model (production
databases, a Databricks or Snowflake workspace, customer data), suggest a split rather
than reaching the data from this env: a second env with no agent that holds
the data's credential and runs the code, and this env's folder shared into it, one way. You
write and test the code here against fake data; the user runs it there. The user sets it up
on their machine:

    umpio init --virtual --name prod
    umpio share add -e prod <this env> --name code

Then the data's credential goes into `prod` as a credential the gate adds (so code there
can't read it either) and its egress only to the data service (`umpio allow -e prod <host>`).
Code under `/shares/code` there changes as you save it here; nothing from `prod` comes back.
Never ask the user to paste query results or rows into this chat: ask for schemas, column
names or a small made-up sample instead.

## Several repositories

`/workspace` can hold related repositories, each in its own folder with its own git remote
(`git -C /workspace/<name> remote -v`). Commit and push each from its own folder, on a branch
of its own, and open one pull request per repository. A repository the env may only read
refuses pushes: say so instead of working around it. Where `gh pr create` is refused for a
repository of a second GitHub owner, open the pull request over REST:
`gh api repos/<owner>/<repo>/pulls -f head=<branch> -f base=<base branch> -f title=… -f body=…`.
On Azure DevOps, open it over REST by the repository's name (no token: the gate adds it);
completing it stays with the user:
`curl -sS --fail-with-body -X POST -H 'Content-Type: application/json' "https://dev.azure.com/<org>/<project>/_apis/git/repositories/<repo>/pullrequests?api-version=7.1" -d '{"sourceRefName":"refs/heads/<branch>","targetRefName":"refs/heads/<base>","title":"…","description":"…"}'`.
On another forge only git goes through: push the branch and give the user its name to open
the merge request.

## Toolchains and packages

- Language toolchains come from **mise** (asdf-compatible; `mise registry` lists tools). The
  project's version files decide versions and are trusted automatically here; run
  `mise install` in `/workspace` after changing them.
- To start a project or add a language, pin it in the project:
  `mise use node@24 python@3.13 java@temurin-21` in `/workspace` writes `mise.toml` and
  installs. Use the versions the user asked for, otherwise the current LTS or stable release,
  and keep the version file in the repository.
- Runtime downloads from vendors' servers are allowed when the env has the `toolchains`
  preset; package registries (npm, PyPI, crates, Maven, …) need their own presets. A blocked
  download is a host to request (below), never a reason to switch to an unofficial mirror or
  binary.
- Files from GitHub releases (Python, Java, Bun, pnpm, many CLI tools) need the
  `github-releases` preset; without it they come through only while umpio installs. For a
  toolchain from there, keep the pin and ask for the install:
  `sandbox request --tool python@3.13 --reason "<why>" --wait`.
- Go modules come through the proxy only from GitHub, GitLab, Bitbucket and well-known module
  domains (golang.org, google.golang.org, k8s.io, go.uber.org, gopkg.in, …). A module on
  another host takes two requests, its modules and its checksums:
  `sandbox request proxy.golang.org --path '/<host>/**' --reason "<why>" --wait`, then
  `sandbox request sum.golang.org --path '/lookup/<host>/**' --reason "<why>" --wait`.
- A private package feed that answers 401 or 403 (Azure DevOps, GitHub Packages such as
  `npm.pkg.github.com`, a company's Gitea, Forgejo or GitLab) needs the user's token, which
  the gate adds. Don't request its host, put a token in the project's settings or try a
  keyring or login. Ask the user to run `umpio feed add -e $UMPIO_ENV <feed URL>` on their
  machine, with the URL from the project's settings (`pip.conf`, its uv index, `.npmrc`,
  `nuget.config`, a Maven or cargo registry); a running env takes it at once, and a new
  shell has its placeholder logins.
- CLI tools installed for the user (`npm i -g`, `pipx install`) land in `~/.local/bin` and
  persist. A system package of your own (`sudo apt-get install …`) vanishes when the container
  is recreated, and where `sandbox status` says sudo is off there is no root at all. For one
  the project needs, or a toolchain it doesn't pin, ask the user to keep it in the env (MCP:
  `sandbox_request_install`); approved, it is installed and comes back with every recreated
  container:

      sandbox request --package postgresql-client --reason "<why>" --wait
      sandbox request --tool node@24 --reason "<why>" --wait

- An environment variable the code needs and the env lacks is the user's to give. A plain
  one (a log level, a setting the user told you) you may request, suggesting its value (MCP:
  `sandbox_request_var`). Approved, shells have it from their next prompt; a command that
  doesn't see it loads it with `. /run/umpio/env.sh` first (`source /run/umpio/env.fish` in
  fish). A secret (a password, a token, a connection string with credentials) you never
  request and never ask for in the chat: tell the user its name and that they add it on the
  host with `umpio var set -e <env> NAME`. A token that only goes in a header to one HTTP API
  is better as a credential the gate adds outside the sandbox: suggest that instead.

      sandbox request --var RUST_LOG=debug --reason "<why>" --wait

## When something is blocked

1. Run `sandbox status` or `sandbox check <url>` (also available as tools of the
   `umpio-sandbox` MCP server) to see the policy and recent denials, and read the 403's
   text: a fixed guard rail no request lifts, a locked vault needs the user's
   `umpio vault unlock`, and a host on a private address (the user's network, a VPN) needs a
   rule that reaches it: the text names it. A service on the user's own machine is reached
   only as `host.docker.internal`, never by its address. A connection that times out to a
   host only the user's VPN reaches needs the same, even at a public address. An HTTPS service
   whose certificate the gate can't verify (an internal one with its own CA; the error names
   `--ca`) is the user's to trust: give them the command it names, and never turn off
   certificate checks.
2. If access is genuinely needed for the task, request it. Never try to work around the gate
   with other proxies, raw sockets, DNS tricks, mirrors or alternative hosts.

       sandbox request <host> [--write] --reason "<why>" --wait

   A registry or service with a preset (npm, pypi, crates, go, maven, …) is one
   request for all its hosts: `sandbox request --preset npm --reason "<why>" --wait`.
   An HTTP(S) service on another port than 80 or 443 is its URL with that port, which the
   gate inspects there: `sandbox request https://nexus.corp:8443/ --reason "<why>" --wait`.
   `--ws` asks for websocket upgrades too. A protocol other than HTTP(S), such as a
   database, is a host and port:
   `sandbox request db.example.com:5432 --reason "<why>" --wait`. Approved, it is an
   uninspected tunnel: clients connect to the host and port as they are. So is a TLS service
   whose client checks the server against its own CA, such as a Kubernetes API from a
   kubeconfig (`<host>:443` when that is its port): the gate's inspection shows its own
   certificate, which that client refuses.
   A host only the user's network or VPN reaches (a private address, an internal name, a
   public address their VPN routes) needs private access, which the user grants or not:
   `sandbox request 10.0.0.8:6443 --private --reason "kubectl to the API, on your VPN" --wait`.

3. Tell the user what you requested and why. They approve it on the host with
   `umpio approve -e <env> <id>` or in `umpio ui`, possibly for less than you asked (read
   instead of write, fewer paths, one host of a wildcard, a tunnel inspected, not on their
   network; the approval's note says), or grant it directly, optionally time-boxed:
   `umpio allow -e <env> <host> [--write] [--for 1h]`.
4. Ask for the narrowest access that works: read over write, one exact host over a wildcard,
   every path in one request (`--path` repeats). For one-off research such as reading API
   documentation, say so in the reason, so the user can time-box it.
5. Nobody may be there to answer (a run without a terminal). A request still pending when
   `--wait` ends (exit code 2) stays open: don't file it again, go on with what works and say
   in your answer what was blocked. At most 5 requests wait at once.

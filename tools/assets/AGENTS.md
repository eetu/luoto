# You are working inside a umpio sandbox

This env is a container that contains supply-chain attacks: nothing in it can read the user's
files or secrets, and every connection goes through a gate that only the user controls.
`sandbox status` shows the env's name (`$UMPIO_ENV`, the `<env>` below), its rules and denials,
and how to ask for more.

## Network

- Allowed hosts work as usual. Anything else gets HTTP 403 with
  `x-proxy-error: blocked-by-umpio`, whose text names the request that allows it.
- Other protocols drop silently and names resolve to placeholders, so `ping` and `dig` prove
  nothing: use `sandbox check <url>`.
- The user's machine is `host.docker.internal`.
- The gate ends a request with no response within 10 minutes (HTTP 504), a response silent for
  5 minutes, and a tunnel, websocket or gRPC call silent for an hour. A long poll such as
  `kubectl logs -f` needs the user's `umpio allow -e <env> <host> --idle 2h`.

## Credentials

Tokens in the environment (`GH_TOKEN`, `ANTHROPIC_*`, `HCLOUD_TOKEN`, …) are placeholders: the
gate adds the real ones on the hosts the user granted. Don't look for real ones, keep tokens out
of provider blocks and `.tfvars`, and never log a CLI in, `az login` included. Only what the
user put inside is real: a secret variable, a login they made here.

Azure and the cloud APIs read only unless the user granted write; Azure role assignments and
deployments need grants of their own. Where Azure is granted, `az`, terraform and the SDKs use a
managed identity through the gate. With read access, terraform's azurerm provider needs
`resource_provider_registrations = "none"` and `storage_use_azuread = true`, and its backend
`use_msi` and `use_azuread_auth`.

## Writes

Remote writes work only where the user granted them. Off-limits: protected branches, deleting a
branch, push options, merging a pull request, releases, workflow files, and starting, rerunning
or cancelling an Actions run; tags and auto-merge (`gh pr merge --auto`) too, unless the user
allowed them. Runs and their logs are readable.

A branch that changes a workflow is pushed by the user: commit on top of the remote's branch
(fetch first), then run `sandbox request --push <branch> --reason "<why>" --wait`. They review
it and push exactly that commit.

## Files

- `/workspace` holds the project: usually a copy of the user's folder without what git ignores,
  or a clone. A missing ignored file (`.env`) is on the user's machine: ask, don't invent one.
  Their later edits don't reach a copy.
- `sandbox status` says when `/workspace` is mounted instead, and what is under `/shares`.
- Where `/workspace` holds only repositories, work inside one.
- `/workspace` and your home persist; the rest resets when the container is recreated.
- Leave git's name and email: they are the user's. A change to `umpio.toml` does nothing until
  the user accepts it.

## Getting work back

Work leaves by `git push` or by the user's `umpio pull`, which copies files, never deletes, and
holds back for review what runs by itself: executables, `.env*`, editor, agent and CI settings,
nested repositories, `umpio.toml`, and, in a pull nobody reviews, manifests, configs that run
code and `.gitignore`. Name in your summary which of those you changed, and what you deleted or
renamed. What git ignores never leaves: write results to a path git keeps. A run may remove the
env when it ends.

## Services

There is no Docker here: run a database or service as a process. A server on port 1024 or above
is at `localhost:<port>` on the user's machine: give them that URL, never a tunnelling service.

## Toolchains and packages

- mise installs toolchains from the project's version files; run `mise install` after changing
  them. To add a language, pin it (`mise use node@24`): the version the user asked for, else the
  current LTS or stable.
- A toolchain the env can't download: keep the pin and run
  `sandbox request --tool python@3.13 --reason "<why>" --wait`.
- `sudo apt-get install` lasts until the container is recreated. A system package the project
  needs: `sandbox request --package postgresql-client --reason "<why>" --wait`. `~/.local/bin`
  persists.
- A blocked download is a host to request (a registry: `--preset npm`), never a reason to use an
  unofficial mirror or binary.
- A private feed answering 401 or 403 needs the user's `umpio feed add -e <env> <feed URL>`,
  with the URL from the project's settings. Don't request its host or try a login.
- A plain variable the code needs you may request:
  `sandbox request --var RUST_LOG=debug --reason "<why>" --wait`. A secret you never ask for:
  give the user its name for `umpio var set -e <env> NAME`, or suggest a credential the gate
  adds.

## Asking for access

Only the user approves, on their machine (`umpio approve -e <env> <id>` or `umpio ui`), maybe for
less than you asked. Tell them what you asked for and why.

1. Read the 403's text, `sandbox status` or `sandbox check <url>` (also tools of the
   `umpio-sandbox` MCP server). Some refusals are guard rails no request lifts.
2. Request the least the task needs: read over write, an exact host, its paths (`--path`
   repeats). Say in the reason if it's one-off reading.

       sandbox request <host> [--write] --reason "<why>" --wait

   `sandbox status` lists the other forms. Two cases no error names: a host only the user's
   VPN reaches may just time out (add `--private`), and a client that checks the server against
   its own CA (kubectl from a kubeconfig) needs an uninspected tunnel, `<host>:443`.
3. A request still pending when `--wait` ends (exit code 2) stays open: don't file it again.
   Carry on, and say in your answer what was blocked.

Never work around the gate with other proxies, raw sockets, DNS tricks, mirrors or other hosts,
and never turn off certificate checks.

## Several repositories

Related repositories are folders in `/workspace`: commit and push each from its folder, on a
branch of its own, with one pull request each. One the env may only read refuses pushes: say
so. Where `gh pr create` fails for a second GitHub owner, use
`gh api repos/<owner>/<repo>/pulls -f head=<branch> -f base=<base> -f title=… -f body=…`.
On Azure DevOps, POST it, with no token, to
`https://dev.azure.com/<org>/<project>/_apis/git/repositories/<repo>/pullrequests?api-version=7.1`
by the repository's name: `az repos pr` uses IDs, which the gate doesn't match. On another
forge, push the branch and give the user its name.

## Production data

For data that must not reach the model (a production database, customer data), suggest a
second env with no agent that holds the data's credential and runs the code, with this env's
folder shared into it one way (`umpio init --virtual --name prod`, then
`umpio share add -e prod <this env> --name code`). You write and test here against fake data.
Never ask for rows in the chat: ask for schemas or a made-up sample.

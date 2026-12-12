# Projects and repositories

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

## Team settings: `umpio.toml`

A team commits what the project needs from a sandbox, so `umpio init` in a fresh clone gets it
right:

```toml
# umpio.toml
presets = ["npm", "maven"]
ports = [5173]
sudo = false                     # no root for the env's user, unless a developer's own env says

[[allow]]
host = "api.stripe.com"
note = "payments test API"

[install]
packages = ["libpq-dev"]

[install.tools]                  # a runtime the repo's own files don't pin
java = "21"

[needs]                          # what each developer gives their own env
github = ["acme/web"]            # repos to push to
credentials = ["hetzner"]
sandbox_secrets = ["DATABASE_URL"]

[needs.custom.stripe]            # a table names a need and what the team knows of it
host = "api.stripe.com"

[needs.azure]
subscriptions = ["0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"]

[needs.ca.corp]                  # the CA of the team's internal services
hosts = ["*.corp.example"]
pem = """
-----BEGIN CERTIFICATE-----
…
-----END CERTIFICATE-----
"""
```

A `umpio.toml` holds what the `umpio.toml` column of [where each key
goes](configuration.md#where-each-key-goes) marks, and the team's remotes
([below](#several-repositories)); what is each developer's own, such as credentials, secrets,
mutes, `[egress]` or `[workspace]`, it can only ask for in `[needs]`, if at all. Its rules and
install hosts pass the checks the sandbox's own requests get: no `*`, no multi-tenant
wildcards, no private addresses. The env's own file wins over it, and it over `config.toml`;
the project's version files win over its `[install.tools]`.

The first `up` after accepting it asks each developer for what `[needs]` names and the env
lacks, with what the team knows filled in, and writes the answers in the developer's own env
file. A CA is shown with its subject, fingerprint and the hosts it would cover, and trusted, for
those hosts alone, only by those who accept it; a new certificate under the name is asked again.
"Later" leaves a need for the next `up`; `umpio project needs` asks them all again.

Anyone who can write the repository writes this file, code in the sandbox included, so it only
proposes:

- `umpio init` shows its settings and asks about them separately (default: no); accepting
  records that exact text. `--yes` accepts it, `--no-project` leaves it out. An env cloned from
  a remote reads it in the env: its first `up` asks after the clone, and `--yes` leaves it for
  `umpio project apply`.
- A changed file (from a `git pull` in the env, or the sandbox itself) applies only after you
  accept the difference: `up` lists it and asks; where it can't ask (no terminal, the UI,
  `up --all`) it waits for `umpio project apply`. `umpio project ignore` stops applying it.
- The review spells out write access and uninspected tunnels; its denies only tighten.

`umpio project suggest` drafts one from an env that works: the accepted `umpio.toml` with the
env's own presets, agents, ports, `[install]`, remote repos, allow rules (notes kept) and denies
on top. It leaves out, and lists, what is yours or not a `umpio.toml`'s to carry: credentials
and secrets, mutes, your folders, your own `image` and `sudo = false`, your drops (the team's
file keeps what it has), expiring grants, and rules the sandbox couldn't ask for. `--write`
puts it in the env's folder, replacing one there only with `--overwrite`.

## Folders and remotes

An env's workspace is one of three:

- **A folder, copied.** The first `up` copies the folder into the env, git history included.
  From a git repository it copies what git doesn't ignore, so `.env`, `*.tfvars` or state files
  stay on your machine; the copy warns when `.git/config` holds a token. The env works on its
  copy: your folder changes only through `umpio pull`, or through an unattended pull on stop if
  you turn one on (`umpio pull --on-stop on`).
- **A remote**, with nothing on your machine: `umpio init acme/web` clones it into `/workspace`
  inside the env, through the gate, on the first `up`, and nothing of it applies or installs
  before your yes ([a repository you don't trust](guides/untrusted-repo.md)). The UI lists these
  envs and reviews their `umpio.toml`; they are created in a terminal.
- **A folder, mounted** (`umpio init --mount`): the env reads and writes the folder itself at
  `/workspace`, `.git` and ignored files included, so there is nothing to pull. What it writes
  lands here unreviewed, hooks and `.envrc` too: mount only for an env you trust with the folder
  ([the env's own folder, mounted](guides/shares.md#the-envs-own-folder-mounted)).

Work leaves as git pushes with the repo's credential ([git](configuration.md#git)); `up` asks
for the ones the env's remotes need, and `umpio repo auth` changes one. `umpio pull` lists the
files the env changed since its copy and writes them after your yes. A file you changed too
stays yours unless `--overwrite`, and one the env deleted stays. Files your tools act on by
themselves (git metadata, `.envrc` and `.env`, editor and agent settings, CI definitions,
`umpio.toml`; [the full list](../SECURITY.md#filesystem)) are held back unless
`--include-risky`. It never writes outside the folder or through a link, and skips `.git` and
heavy folders (`node_modules`, `target`, …).

## Several repositories

An env can hold related repositories beside its folder, each at `/workspace/<name>`, so an
agent sees them together: a folder of yours, copied in and pulled back to it (commands run in
that folder act on this env), or a remote cloned in the env. `umpio init --repo`,
`umpio repo add|rm|list` or a launchpad's `umpio.toml` (`[repos.<name>]`, remotes only) sets
them up, and `umpio repo auth` what the env may do with each.
[Several repositories](guides/multi-repo.md) has the three ways, their credentials and a
[launchpad example](examples/launchpad/).

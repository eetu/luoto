# Environment variables

An env's shells get variables from three places in its own file. The difference is who can
read the value:

| what | where | code in the env sees | set with |
| --- | --- | --- | --- |
| a plain value | `[env]` | the value | `umpio var set NAME=value` |
| a secret the code reads | `[sandbox_secrets]` | the secret | `umpio var set NAME` |
| a token one HTTP API takes | `[credentials.custom.<name>]` | a placeholder | `umpio edit` |

Neither `config.toml` nor a repository's `umpio.toml` carries them.

## Plain values

```sh
umpio var set RUST_LOG=debug
```

The value is in your shell history and the env's file; keep secrets out of it.

## Secrets the code reads

```sh
umpio var set DATABASE_URL
```

It asks where the secret is kept: pasted into the OS keychain or 1Password, or browsed in
the keychain, 1Password or Vault.
The env's file keeps only the ref. Without a terminal, give the ref:

```sh
umpio var set DATABASE_URL --ref op://Dev/local-db/url
```

Refs are `op://`, `keyring:`, `vault://`, `env:` and `file:`
([configuration](../configuration.md)). `up` reads the secret on your machine and
writes it to a file in the env's memory that every shell loads, gone when the container stops.
Any code in the env can read it, including whatever a dependency's install script runs, and
send it anywhere the env's rules allow.

A repository's `umpio.toml` can name the secrets its code needs (`[needs] sandbox_secrets =
["DATABASE_URL"]`); `up` then asks each developer where theirs is kept.

## When the code asks

An agent in the env can ask for a plain variable, with a value it suggests (`sandbox request
--var RUST_LOG=debug`, MCP `sandbox_request_var`). `umpio approve <id>` shows the value to
confirm, `umpio ui` shows it filled in to check or change, and `umpio var set NAME=value`
answers it too. Read the name and the value, not the reason: the value is the sandbox's.

A secret is never requested from inside: an agent that needs one names it, and you add it
with `umpio var set`, choosing which of yours it gets. Names the env sets itself
(a credential's placeholder such as `GH_TOKEN`, an agent's settings) and the shell's own
(`UID`, `PATH`) can't be set, by a request or by you.

## Tokens the code never sees

A token that only goes in a header to one API is safer outside the env: the gate adds it to
requests to that host, over TLS, and the code gets a placeholder.

```toml
[credentials.custom.example]
host = "api.example.com"
secret = "op://Dev/example/token"
placeholder_env = { EXAMPLE_API_KEY = "umpio-placeholder" }
# header = "authorization", format = "Bearer {secret}" are the defaults
```

It reads (GET, HEAD and OPTIONS) unless you add `write = true`. Cloud CLIs and Azure have
theirs ready: [cloud APIs](cloud-apis.md), [Azure](azure.md).

## Listing, removing, applying

`umpio var` lists the env's variables, a secret by its ref, as does the env's panel in
`umpio ui`, which also names the variables the env sets itself (credentials' placeholders,
agents' settings). `umpio var rm NAME` removes one. A
name is in `[env]` or `[sandbox_secrets]`, never both: setting it moves it.

A running env takes a change at once: new shells have it, and open bash, zsh and fish shells
reload it at their next prompt (saying so), unsetting a removed one. A program already running
keeps what it started with, and so may a command an agent runs without a prompt: `.
/run/umpio/env.sh` loads the current ones. Otherwise it applies at the next `umpio up`.

The names the env sets itself are refused: the proxy variables, the CA bundle ones
(`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, …), `UMPIO_*`, and in an env its credentials'
placeholders and agents' settings; and the shell's own (`UID`, `PATH`, `HOME`, …).

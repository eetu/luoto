# Environment variables

An env's shells get variables from three places in its own file, which differ in who can read
the value:

| what | where | code in the env sees | set with |
| --- | --- | --- | --- |
| a plain value | `[env]` | the value | `umpio var set NAME=value` |
| a secret the code reads | `[sandbox_secrets]` | the secret | `umpio var set NAME` |
| a token one HTTP API takes | `[credentials.custom.<name>]` | a placeholder | `umpio edit` |

Only the env's own file holds them; a team's `umpio.toml` can ask for a secret by name
([projects](../projects.md#team-settings-umpiotoml)).

## Plain values

```sh
umpio var set RUST_LOG=debug
```

The value is in your shell history and the env's file; keep secrets out of it.

## Secrets the code reads

```sh
umpio var set DATABASE_URL
```

`umpio var set` asks where the secret is kept, and the env's file keeps only that
[reference](../configuration.md#credentials). `up` reads the secret on your machine and puts it
in the env's memory. Any code in the env can read it, a dependency's install script included,
and send it anywhere the env's rules allow.

## When the code asks

An agent can ask for a plain variable with a value it suggests
(`sandbox request --var RUST_LOG=debug`), and you confirm the value in `umpio approve` or
`umpio ui`. A secret it can only name: you add it with `umpio var set`, choosing which of yours
it gets.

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

The token goes only with reads (GET, HEAD and OPTIONS) unless you add `write = true`. Cloud CLIs and Azure have
theirs ready: [cloud APIs](cloud-apis.md), [Azure](azure.md).

## Listing and removing

`umpio var` lists the env's variables, a secret by its reference, and `umpio var rm NAME`
removes one. A running env takes a change at once: open shells reload it at their next prompt,
and a program already running keeps what it started with. A command run without a prompt, as
an agent runs one, loads the current ones with `. /run/umpio/env.sh`.

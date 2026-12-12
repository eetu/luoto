# Changing an env

A running env keeps its workspace and home, and most changes are one command it takes at once
([every command](../commands.md)). Each writes the env's own file and ends with what it set and
the command that changes it again; `umpio status` shows what the env has now.

| taken at once                                                      | needs `umpio up --recreate` (volumes kept)     |
| ------------------------------------------------------------------ | ---------------------------------------------- |
| rules and requests, credentials, variables, shares, servers, repos | another image, isolation, sudo, memory or CPUs |

`umpio up` says when a recreate is due, such as after an umpio update.

A rule works the next time the fetch is tried, and `--for` makes it expire by itself:

![A fetch the gate denies, umpio allow with --for 1h, and the same fetch answered](../casts/allow.gif)

## Repositories

`umpio repo add acme/api` adds a repo for you. For the team, add it to the launchpad's
`umpio.toml` (`[repos.api] url = "…"`) and commit it. Each developer's env reads its own copy
in `/workspace`:

- a launchpad in git: `git pull` in `/workspace`, then `umpio up`;
- a launchpad folder on this machine: `umpio up` offers its changed `umpio.toml`
  (`umpio project apply --from-folder` takes it without asking).

`up` shows what changed and applies it after your yes, then clones the new repo
([several repositories](multi-repo.md)).

## Toolchains

Toolchains come from the project's version files (`.nvmrc`, `mise.toml`, …): change one in the
env and open a new shell. `umpio init` on a running env reads them again and offers the presets
they suggest.

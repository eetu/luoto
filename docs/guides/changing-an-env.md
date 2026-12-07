# Changing an env

An env that runs keeps its workspace and home; most changes are one command, taken by the
running env without a restart. `umpio status` shows what it has now.

## Repositories

| You want                                          | Run                                               |
| ------------------------------------------------- | ------------------------------------------------- |
| another repo, for yourself                        | `umpio repo add acme/api` (or a URL, or a folder) |
| one gone from the env's list                      | `umpio repo rm api` (its copy in the env stays)   |
| another token for a repo, or push instead of read | `umpio repo auth acme/api`                        |

`repo add` asks what the env may do with the repo when no credential covers it
([credentials](multi-repo.md#credentials)), then clones it at once in a running env. When a
clone fails, `umpio up` names the repo and the fix last, after "is up": a token the remote
refused (one for another forge or account, or expired) is fixed with `umpio repo auth`.

**For the team,** add the repo to the launchpad's `umpio.toml` (`[repos.api] url = "…"`) and
commit it. Each developer's env reads its own copy of the file in `/workspace`:

- a launchpad in git: `git pull` in `/workspace`, then `umpio up`;
- a launchpad folder you edit on this machine: `umpio up` notices that your folder's file
  changed since the env took its copy and offers to take it in (`umpio project apply` does
  it without asking). Where the env's copy changed too, it asks which to go on with: the
  env's, yours, or their differences first. `umpio project apply --from-folder` takes yours.

Either way `up` shows what changed in `umpio.toml` and applies it only after your yes, then
clones the new repo, asking for its access the same way. More in
[Several repositories](multi-repo.md).

## Reach and credentials

| You want                                           | Run                                                                     |
| -------------------------------------------------- | ----------------------------------------------------------------------- |
| a host the env may reach                           | `umpio allow api.example.com` (`--write` for more than reads)           |
| what the env asked for                             | `umpio requests`, then `umpio approve <id>` or `umpio reject <id>`      |
| what it tried and was denied                       | `umpio egress --denied`                                                 |
| another credential for an agent, or a login inside | `umpio agent auth claude`                                               |
| an environment variable, plain or secret           | `umpio var set NAME=value`, `umpio var set NAME` ([guide](env-vars.md)) |
| a folder of this machine or another env's, live    | `umpio share add ~/Recordings` ([guide](shares.md))                     |

Each writes the env's own file and ends with a summary: what it set, and the command that
changes it again.

A rule applies at once, to a running env: a fetch the gate denied works the next time it is
tried. `--for` makes the rule expire by itself.

![A fetch the gate denies, umpio allow with --for 1h, and the same fetch answered](../casts/allow.gif)

## Toolchains and packages

Toolchains come from the project's own version files (`mise.toml`, `.tool-versions`,
`.nvmrc`, …): change those in the env and open a new shell. `umpio init` on a running env
reads the files again and offers the presets they suggest (the `npm` preset for a
`package.json`). A package the env installs asks for its hosts as it goes
(`umpio requests`).

## The container

| You want                                                              | Run                                                  |
| --------------------------------------------------------------------- | ---------------------------------------------------- |
| a changed image, isolation, sudo, memory or CPUs, or updated images   | `umpio up --recreate` (volumes kept); `up` says when |
| no way to root for the env's user (podman, Docker)                    | `umpio sudo off`, then `umpio up --recreate`         |
| a fresh home: dotfiles, logins, toolchains                            | `umpio reset-home`                                   |
| everything gone but your folder                                       | `umpio rm`                                           |

`umpio up` applies rules, credentials, variables and shares to a running env as it is; only
`--recreate` makes its dev container anew.

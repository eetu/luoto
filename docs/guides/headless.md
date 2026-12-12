# Headless runs

`umpio run` gives an agent one prompt with no one at the terminal, its own permission prompts
off, and prints its answer on stdout. Progress and, at the end, what the gate denied go to
stderr; the exit code is the agent's. Options, other exit codes and which agents have a headless
mode: [`umpio run`](../commands.md#umpio-run).

```console
$ umpio run -e web codex --prompt-file task.md --output answer.md --down
$ umpio run -e web claude --prompt-file task.md --timeout 45m
$ git diff | umpio run claude          # the prompt from stdin
```

## Before it runs unattended

- **Credentials that need no one.** 1Password's desktop app waits for Touch ID, so use refs
  that resolve on their own: `keyring:`, `env:`, `file:`, `vault://` or a 1Password service
  account ([secret refs](../configuration.md#credentials)). Set them without a prompt:
  `umpio agent add claude --credential oauth_token=<ref>`,
  `umpio repo auth acme/api --access push --token <ref>`.
- **Access up front.** An agent that hits a blocked host asks you and waits. Give the env the
  presets and rules the task needs: a trial run lists what the gate denied, and `--timeout`
  ends a run that waits anyway.
- **A login inside, done once.** An agent that logs in inside the env (`login_inside`) needs
  that login done by hand first: `umpio shell`, then the agent.

## The agent's changes in your folder

The agent works on the env's copy. What it changed reaches your folder by `git push` from the
env, or by a pull:

|                                  |                                                                                     |
| -------------------------------- | ----------------------------------------------------------------------------------- |
| `umpio run … --pull`             | `umpio pull` after the agent: written after your yes, nothing without a terminal    |
| `umpio run … --dangerously-pull` | after the agent the env stops, and its files are written with nobody reviewing them |
| `umpio pull --on-stop on`        | every stop of this env does that from now on; `off` ends it                         |

```console
$ umpio run -e web claude --prompt-file task.md --dangerously-pull
pulled 2 file(s) from `web` into ~/dev/web
…
held back for your review:
  vite.config.ts — a tool's config that is code: editors and dev servers load it
`umpio up -e web`, then `umpio pull -e web` reviews what was left
```

An unattended pull writes only the files the env changed and you didn't. It holds back
conflicts, deletions, and what a tool here runs by itself: what `umpio pull` holds back,
executables, tool configs that are code, manifests, `.gitignore` and the repository's hooks
folder (the complete list is `decide()` in [cli/src/autopull.rs](../../cli/src/autopull.rs);
[why](../../SECURITY.md#unattended-pulls)). So a change that adds a dependency lands without its
manifest: the run exits with 75, as `umpio down` does, and `--rm` keeps the env for the review.

- **Limits.** Per folder, at most 5000 files and 256 MB of changes, 64 MB a file, leaving 256 MB
  free on its disk, in a folder of up to a million files. Over one, nothing is written to it.
- **A merge or rebase** under way in a folder's repository (or a cherry-pick, revert or bisect)
  leaves the folder alone; `umpio down -e web` tries again.
- **What git ignores** stays in the env: have the agent write results where git doesn't ignore.
- **A run cut short** (Ctrl-C, `--timeout`, a killed `umpio run`) pulls nothing, nor do the
  env's stops until a reviewed `umpio pull`.
- **A pull cut short** (a crash, a power cut) is journaled before its first write: the next
  command removes its half-written files and says how many had landed.

What watches your folder (a dev server, a test watcher, a language server) runs the sandbox's
code the moment it lands. Stop the watchers, or use `--pull`.

## A one-off env

`--rm` removes the env when the run ends, unless it holds work no remote has: then it is kept,
stopped, and the run says what it holds. `--rm --yes` removes it anyway
([the cases](../commands.md#umpio-run)).

## Leftover envs

Envs that stayed anyway go with `umpio prune --envs`: it removes stopped envs nobody used for
30 days, keeping those that hold work, after one question (`--yes` in a script;
[the cases](../commands.md#umpio-prune---envs)).

```console
$ umpio prune --envs --match 'job-*' --older-than 7d
```

## Smaller requests

A [model server](model-servers.md) reads every request's system prompt and tools before it
answers. Arguments for `umpio run` alone trim them
([arguments](agent-settings.md#arguments)):

```toml
[agents.claude]
headless_args = ["--bare", "--tools", "Bash,Read,Edit"]
```

`--bare` leaves out Claude Code's hooks, skills, plugins, MCP servers, memory and CLAUDE.md, and
`--tools` the tools a job doesn't use. `--bare` needs an `api_key` or a model server.

## Examples

**A value for a script.** Ask for the bare answer, and check the exit code.

```sh
count=$(umpio run claude --prompt "How many rows of data/orders.csv have \
  status=failed? Print only the number.") || exit 1
```

**A feature through to a pull request.** The env needs the repo in its GitHub credential's
`repos`. The gate refuses pushes to protected branches, so the prompt names a branch.

```markdown
<!-- task.md -->

Add CSV export to the reports page (issue #142).

1. Work on a new branch `feat/csv-export` from `main`.
2. Implement it with tests; run the test suite until it passes.
3. Commit, push the branch and open a pull request with `gh pr create`, its body
   summarizing the change and how it was tested.
```

```console
$ umpio run -e web claude --prompt-file task.md --down
```

In a [multi-repo env](multi-repo.md) the same prompt can change several repos and open a pull
request in each.

**On a schedule.** cron, or a CI runner with umpio set up, runs it like any command. Keep the
command in a script, as cron treats `%` specially.

```sh
#!/bin/sh
# ~/jobs/weekly-deps.sh, from cron: 0 6 * * 1 ~/jobs/weekly-deps.sh
umpio run -e web claude --down --timeout 1h \
  --output "$HOME/jobs/deps-$(date +%F).md" \
  --prompt "Update the npm dependencies that have patch releases, run the tests, and open
  a pull request with what changed."
```

## Merging on its own

The gate refuses merges, so a pull request from the sandbox waits for you
([why](../../SECURITY.md#github)). To let the agent turn on GitHub's auto-merge, allow the
mutation behind `gh pr merge --auto`:

```toml
[credentials.github]
graphql_mutations = ["createPullRequest", "updatePullRequest", "enablePullRequestAutoMerge"]
```

The repository needs "Allow auto-merge", the token Contents and Pull requests write, and the
prompt ends with `gh pr merge --auto --squash`. Keep a required review in the branch protection:
without one, code the sandbox wrote reaches `main` with only CI checking it.

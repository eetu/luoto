# Live shares

A live share keeps a folder up to date in an env as it changes: another env's folder, or one
of this machine. Each change arrives as it settles, within milliseconds, written inside the
receiving env, so its file watchers (hot reload, test watchers, a notebook's autoreload) see
it. Nothing it writes there goes back.

```console
$ luoto share add -e prod --from pipeline --name code
live share code
  from         pipeline
  in the env   /live/code
  flows        from pipeline to prod; nothing written at /live goes back
  remove it    luoto share rm -e prod code
```

`--from` takes an env (its whole `/workspace`), a folder under it (`pipeline:/workspace/jobs`)
or a folder of this machine (`~/dev/inbox`). The share appears at `/live/<name>` in the env
named with `-e`. luoto's background watcher relays it while both ends run; `luoto status`
says how it is doing:

```console
$ luoto status -e prod
  …
  live        code from pipeline: live, 12 written, last just now
$ luoto status -e pipeline
  …
  live to     code to prod
```

What crosses: files, folders and symlinks (as links, never followed), `.git` included, but not
what `.gitignore` leaves out. `--exclude <glob>` leaves out more, `--include <glob>` takes back
something ignored (a generated client in `dist/`). Named pipes and sockets never cross, nor a
key folder (`.ssh`, `.aws`, …) of this machine. What the receiving env changes in its copy is
written over the next time the source changes that file (`luoto status` counts it), and what
it adds there itself stays: a folder the source deletes goes only once it is empty there.
`luoto share sync -e prod` lists the source again; `luoto share rm` removes the share and its
folder.

An env made before its first live share gets `/live` at its next `luoto up --recreate`
(volumes are kept); `luoto share add` says so.

## Code an agent writes, run against data it must not see

The agent works in one env against fake data; another env, with no agent, holds the data's
credential and runs the code. Production rows stay in the second env.

```console
$ luoto init ~/dev/pipeline --agent claude
$ luoto init --virtual --name prod
$ luoto share add -e prod --from pipeline --name code
$ luoto var set -e prod PYTHONPATH=/live/code/src
```

Give `prod` the data's credential as one the gate adds, so the code running there can use it
but never read it, and egress to that service only. For Databricks Connect, whose gRPC the
gate reads:

```toml
# prod's env file
[credentials.custom.databricks]
host = "adb-1234.5.azuredatabricks.net"
secret = "op://Private/databricks-prod/token"
write = true
paths = ["/spark.connect.SparkConnectService/*"]
placeholder_env = { DATABRICKS_TOKEN = "placeholder" }
```

Open `prod` in your editor (`luoto open -e prod`) and keep the notebook in its own
`/workspace`, never in `/live/code`. With `%load_ext autoreload` and `%autoreload 2`, each cell
runs what the agent last saved, in the same Spark session. Give the agent schemas or a made-up
sample, never rows: an agent in a luoto env suggests this setup when you ask for a safe place
to work with such data, and doesn't ask for the data in chat.

What no setting fixes: the agent's code runs in `prod` with the data's credential, so it can do
there what that credential allows, including write to the data service (Databricks' audit
log records it); a cluster's own jobs and UDFs run outside luoto's gate; and what you paste
from `prod` into the agent's chat reaches its model. Use a credential with the least it needs.

## A folder of this machine, live

Files dropped in a folder here reach a service in an env at once:

```console
$ luoto share add -e stt --from ~/Inbox/audio --name inbox
```

A watcher in the env (`inotify`, or any library on it) picks each file up as it lands at
`/live/inbox`. The folder is checked as a share is: inside your home folder or on a disk,
never home itself, a dot-folder, `~/Library` or a key folder.

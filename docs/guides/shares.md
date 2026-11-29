# Shares

A share keeps a folder up to date in an env as it changes: a folder of this machine, or
another env's. Each change arrives as it settles, within milliseconds, written inside the
receiving env, so its file watchers (hot reload, test watchers, a notebook's autoreload) see
it. Nothing it writes there goes back.

```console
$ luoto share add -e prod pipeline --name code
share code
  from         pipeline
  in the env   /shares/code
  flows        from pipeline to prod; nothing written at /shares goes back
  remove it    luoto share rm -e prod code
```

`luoto share add` takes a folder of this machine (`~/Recordings`, `./data`), an env (its
whole `/workspace`) or a folder under it (`pipeline:/workspace/jobs`). The share appears at
`/shares/<name>` in the env named with `-e`. luoto's background watcher relays it while both
ends run; `luoto status` says how it is doing:

```console
$ luoto status -e prod
  …
  shares      code from pipeline: live, 12 written, last just now
$ luoto status -e pipeline
  …
  shares to   code to prod
```

What crosses: files, folders and symlinks (as links, never followed), `.git` included, but not
what `.gitignore` leaves out. `--exclude <glob>` leaves out more, `--include <glob>` takes back
something ignored (a generated client in `dist/`). Named pipes and sockets never cross, nor,
from a folder of this machine, a key folder (`.ssh`, `.aws`, …). A share holds up to 200,000
files or 10 GiB, copied into a volume of the receiving env's. What the receiving env changes in its copy is written over the
next time the source changes that file (`luoto status` counts it), and what it adds there
itself stays: a folder the source deletes goes only once it is empty there.
`luoto share sync -e prod` asks for the sources to be listed again; `luoto share rm` removes a
share, and its folder goes from the env at once or, if it is stopped, at its next start.

An env made before its first share gets `/shares` at its next `luoto up --recreate` (volumes
are kept); `luoto share add` says so.

## A folder of this machine

Data too large for a repository (recordings, datasets), or files dropped in a folder for a
service in an env:

```console
$ luoto share add -e stt ~/Inbox/audio --name inbox
```

A watcher in the env (`inotify`, or any library on it) picks each file up as it lands at
`/shares/inbox`. The folder is inside your home folder or on a disk (`/Volumes`, `/mnt`,
`/media`, `/srv`), never home itself, a dot-folder, `~/Library` or a key folder, and it is
checked again whenever the relay starts. luoto's VM mounts none of your folders: the watcher
reads it here and writes it inside the env.

## Code an agent writes, run against data it must not see

The agent works in one env against fake data; another env, with no agent, holds the data's
credential and runs the code. Production rows stay in the second env.

```console
$ luoto init ~/dev/pipeline --agent claude
$ luoto init --virtual --name prod
$ luoto share add -e prod pipeline --name code
$ luoto var set -e prod PYTHONPATH=/shares/code/src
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
`/workspace`, never in `/shares/code`. With `%load_ext autoreload` and `%autoreload 2`, each
cell runs what the agent last saved, in the same Spark session. Give the agent schemas or a
made-up sample, never rows: an agent in a luoto env suggests this setup when you ask for a safe
place to work with such data, and doesn't ask for the data in chat.

What no setting fixes: the agent's code runs in `prod` with the data's credential, so it can do
there what that credential allows, including write to the data service (Databricks' audit
log records it); a cluster's own jobs and UDFs run outside luoto's gate; and what you paste
from `prod` into the agent's chat reaches its model. Use a credential with the least it needs.

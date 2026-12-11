# Shares

A share keeps a folder up to date in an env as it changes: a folder of this machine, or another
env's. Each change is written inside the receiving env, so its file watchers (hot reload, test
watchers, a notebook's autoreload) see it. Nothing it writes there goes back.

```console
$ umpio share add -e prod pipeline --name code
share code
  from         pipeline
  in the env   /shares/code
  flows        from pipeline to prod; nothing written at /shares goes back
  remove it    umpio share rm -e prod code
```

`umpio share add` takes a folder of this machine (`~/Recordings`), an env (its whole
`/workspace`) or a folder under it (`pipeline:/workspace/jobs`), into `/shares/<name>` of the
env named with `-e`. The background watcher relays it while both ends run, and `umpio status`
says how it is doing.

Files cross as the source saves them, `.git` included; what `.gitignore` leaves out stays
behind, and `--exclude` and `--include` adjust that. An edit the receiving env makes to its
copy is written over at the source's next change. A share has
[caps](../configuration.md#shares).

## A folder of this machine

Data too large for a repository (recordings, datasets), or files dropped in a folder for a
service in an env:

```console
$ umpio share add -e stt ~/Inbox/audio --name inbox
```

A watcher in the env picks each file up as it lands at `/shares/inbox`. The folder is on a disk
(`/Volumes`, `/mnt`, `/media`, `/srv`) or inside your home folder: never home itself, a
dot-folder, `~/Library` or a key folder (`.ssh`, `.aws`, …). It is checked whenever the relay
starts, and key folders inside it never cross.

## A folder mounted

`--mount` gives an env the folder itself instead of a copy, both ways:

```console
$ umpio share add -e web ~/dev/site --name site --mount
```

The env sees every file, `.env`, `.git` and ignored folders included, and what it writes lands
here unreviewed: a changed `.git/config`, a hook or an `.envrc` runs on your next command here.
Mount a folder only into an env you trust with it; for an env that only reads it, a relayed
share does as well ([mounted folders](../../SECURITY.md#mounted-folders)).

- A file watcher in the env misses edits made here, unless it polls.
- Names follow the folder's case rule: on a Mac's usual disk, `Readme.md` in the env is
  `README.md`.
- On Windows the env can't make a link there or a name Windows tools can't open (`CON`, a
  trailing dot), nor rename a folder holding a file it has open.

## The env's own folder, mounted

`umpio init --mount` mounts the env's folder at `/workspace` instead of copying it in, as a
share is mounted:

```console
$ umpio init ~/dev/site --mount
```

There is nothing to pull. A repo `umpio repo add` clones lands in the folder here; a folder of
yours beside it is a share of its own (`umpio share add --mount`), not a repo. To mount the
folder of an env that copies it, `umpio pull`, `umpio rm` the env and run `umpio init --mount`
again.

## Code an agent writes, run against data it must not see

The agent works in one env against fake data; another env, with no agent, holds the data's
credential and runs the code. Production rows stay in the second env.

```console
$ umpio init ~/dev/pipeline --agent claude
$ umpio init --virtual --name prod
$ umpio share add -e prod pipeline --name code
$ umpio var set -e prod PYTHONPATH=/shares/code/src
```

Give `prod` the data's credential as one the gate adds, which the code there can use but never
read, and egress to that service only. For Databricks Connect, whose gRPC the gate reads:

```toml
# prod's env file
[credentials.custom.databricks]
host = "adb-1234.5.azuredatabricks.net"
secret = "op://Private/databricks-prod/token"
write = true
paths = ["/spark.connect.SparkConnectService/*"]
placeholder_env = { DATABRICKS_TOKEN = "placeholder" }
```

Open `prod` in your editor (`umpio open -e prod`) and keep the notebook in its own
`/workspace`, never in `/shares/code`. With `%load_ext autoreload` and `%autoreload 2`, each cell runs what the agent
last saved, in the same Spark session. Give the agent schemas or a made-up sample, never rows.

The agent's code can do in `prod` what the credential allows, writes included: give it the
least it needs. A cluster's own jobs and UDFs run outside the gate, and what you paste from
`prod` into the agent's chat reaches its model.

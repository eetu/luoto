# Shares

A share keeps a folder up to date in an env as it changes: a folder of this machine, or
another env's. Each change arrives as it settles, within milliseconds, written inside the
receiving env, so its file watchers (hot reload, test watchers, a notebook's autoreload) see
it. Nothing it writes there goes back.

```console
$ umpio share add -e prod pipeline --name code
share code
  from         pipeline
  in the env   /shares/code
  flows        from pipeline to prod; nothing written at /shares goes back
  remove it    umpio share rm -e prod code
```

`umpio share add` takes a folder of this machine (`~/Recordings`, `./data`), an env (its
whole `/workspace`) or a folder under it (`pipeline:/workspace/jobs`). The share appears at
`/shares/<name>` in the env named with `-e`. The background watcher relays it while both
ends run; `umpio status` says how it is doing:

```console
$ umpio status -e prod
  …
  shares      code from pipeline: live, 12 written, last just now
$ umpio status -e pipeline
  …
  shares to   code to prod
```

What crosses: files, folders and symlinks (as links, never followed), `.git` included, but not
what `.gitignore` leaves out. `--exclude <glob>` leaves out more, `--include <glob>` takes back
something ignored (a generated client in `dist/`). Named pipes and sockets never cross, nor,
from a folder of this machine, a key folder (`.ssh`, `.aws`, …). A share holds up to 200,000
files or 10 GiB, copied into a volume of the receiving env's. What the receiving env changes in its copy is written over the
next time the source changes that file (`umpio status` counts it), and what it adds there
itself stays: a folder the source deletes goes only once it is empty there.
`umpio share sync -e prod` asks for the sources to be listed again; `umpio share rm` removes a
share, and its folder goes from the env at once or, if it is stopped, at its next start.

An env made before its first share gets `/shares` at its next `umpio up --recreate` (volumes
are kept); `umpio share add` says so.

## A folder of this machine

Data too large for a repository (recordings, datasets), or files dropped in a folder for a
service in an env:

```console
$ umpio share add -e stt ~/Inbox/audio --name inbox
```

A watcher in the env (`inotify`, or any library on it) picks each file up as it lands at
`/shares/inbox`. The folder is inside your home folder or on a disk (`/Volumes`, `/mnt`,
`/media`, `/srv`), never home itself, a dot-folder, `~/Library` or a key folder, and it is
checked again whenever the relay starts. umpio's VM mounts none of your folders: the watcher
reads it here and writes it inside the env.

## A folder mounted

`--mount` gives an env a folder of this machine itself instead of a copy: what either side
writes is the other's at once, the env's writes land here unreviewed, and nothing is held
back.

```console
$ umpio share add -e web ~/dev/site --name site --mount
share site
  from         ~/dev/site
  in the env   /shares/site
  flows        both ways: web reads and writes the folder itself
  remove it    umpio share rm -e web site
```

The env sees every file of the folder, `.env`, `.git` and ignored folders included, owned by
its own user. What it writes needs no `umpio pull`, and nothing checks it first: a changed
`.git/config`, a hook or an `.envrc` runs on your next command here. So mount only for an env
you trust with the folder; where the env only reads it, a relay serves as well. A file
watcher in the env misses edits made here; in its polling mode it sees them within a fraction
of a second, each poll answered from the env's cache. git in the env judges files by size and
time, as the two sides number owners and inodes differently.

The watcher serves the folder from this machine to umpio's client over the same `exec` stream
as every other call into the env: on podman and Docker in the env's mount helper (a container
of umpio's own, with no network), on Apple's `container` in the env's own VM, and under
Docker Desktop's Enhanced Container Isolation (Sysbox) in the dev container. umpio's VM
mounts none of your folders. A mount ends as its env stops and starts again with it; the
client outlives a watcher that restarts, and what the env asks meanwhile waits for the next
one. An env running before its first mount takes it after `umpio up --recreate` (volumes are
kept).

On Windows the folder keeps the env's modes where WSL keeps them, so an executable stays
executable. The env can't make a link there (git on Windows writes one as a file) or a name
Windows tools can't open (`CON`, `a:b`, a trailing dot), and a folder holding a file the env
has open can't be renamed.

Names follow the folder's case rule, whatever the env's image. On a Mac's usual disk, which
ignores case, `Readme.md` in the env is `README.md`: writing it writes that file, and creating
it only if new fails as the file exists. A folder that keeps case (Linux, a case-sensitive
volume, a Windows folder marked so) holds both. A copied folder can hold both too: `umpio
pull` brings back the first and refuses the other.

## The env's own folder, mounted

`umpio init --mount` mounts the env's folder at `/workspace` instead of copying it in, as a
share is mounted, with all the above:

```console
$ umpio init ~/dev/site --mount
```

There is nothing to pull: `umpio pull` says so, and pull-on-stop is refused. `umpio up`
mounts the folder before the dev container starts and waits for it. A repo `umpio repo add`
clones lands in the folder here; a folder of yours beside it is a share of its own (`umpio
share add --mount`), not a repo. `umpio export` leaves the folder's files out: the env
`umpio import` makes copies them in at its first `up`, once you say so. To mount a folder an
env copies, `umpio pull` it, `umpio rm` the env and `umpio init --mount` again.

## Code an agent writes, run against data it must not see

The agent works in one env against fake data; another env, with no agent, holds the data's
credential and runs the code. Production rows stay in the second env.

```console
$ umpio init ~/dev/pipeline --agent claude
$ umpio init --virtual --name prod
$ umpio share add -e prod pipeline --name code
$ umpio var set -e prod PYTHONPATH=/shares/code/src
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

Open `prod` in your editor (`umpio open -e prod`) and keep the notebook in its own
`/workspace`, never in `/shares/code`. With `%load_ext autoreload` and `%autoreload 2`, each
cell runs what the agent last saved, in the same Spark session. Give the agent schemas or a
made-up sample, never rows: an agent in an env suggests this setup when you ask for a safe
place to work with such data, and doesn't ask for the data in chat.

What no setting fixes: the agent's code runs in `prod` with the data's credential, so it can do
there what that credential allows, including write to the data service (Databricks' audit
log records it); a cluster's own jobs and UDFs run outside the gate; and what you paste
from `prod` into the agent's chat reaches its model. Use a credential with the least it needs.

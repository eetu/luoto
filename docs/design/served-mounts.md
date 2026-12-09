# Served mounts

A design note: what was decided and measured on 2026-12-09, and what is still open. The
stream (`shared/src/mount.rs`), the server (`cli/src/fileserver.rs`), the client (`sandbox
mount`, `tools/src/mount.rs`) and the mounts the watcher holds (`cli/src/mounts.rs`) are in
the tree: `umpio share add --mount` and `umpio init --mount` make them.

## The plan

- **A mount is the developer's deliberate, weaker choice.** Where it is chosen, the copy comes
  first, and the CLI says once what a mounted env skips: pull's review, so what it writes
  lands here as it writes it, including what tools here run unasked (`.git/config`, hooks,
  `.envrc`, editor settings); and nothing it reads is left out (`.env` and other ignored
  files). It says when the copy serves as well: the env alone edits, and you review what comes
  back. A mounted env is trusted as you.
- **A workspace mount shares everything the folder holds,** `.git` and ignored folders
  (`node_modules`, `target`) included, so git and builds work as they do here. What that
  brings is the developer's, as on Lima's mounts: a build for one system replaces what another
  built (a Linux build in the env over native modules built on macOS), and git on one side may
  re-read every file after the other wrote the index. The CLI's note says so; umpio keeps
  nothing apart (the developer may: `CARGO_TARGET_DIR`, a virtual environment outside the
  folder, pnpm's `supportedArchitectures`).
- **A folder of this machine shared into an env** is a mount (no copy, no cap on its size)
  or the relay, which file watchers in the env need: a host edit through a mount fires no
  inotify there. Read-only, it leaves out what a share leaves out (`.gitignore`, `--exclude`,
  key folders).
- **Env-to-env shares keep the relay.** A server in the source env would be hostile input to
  the client, and a stalled source would hang the receiving env.
- **umpio's own server here and its own FUSE client in the `sandbox` helper,** on a protocol
  of its own over an `exec` stream: no system sshfs, nanosecond times, stable inode numbers,
  a deadline on every request. The server is confined to the folder, never follows a link and
  takes an owner change as a no-op. It tells the client what changes here, so the env's
  kernel keeps names, listings and contents until told.
- **The client runs in a helper container of the env's** (`SYS_ADMIN` and `/dev/fuse`, not
  privileged), or on Apple `container` in the dev container, which gets `SYS_ADMIN` and
  `/dev/fuse` for it. On podman the helper has no ID map of its own: a mount made in a child
  user namespace doesn't propagate back out. Its folder is made a shared mount once per VM or
  host start: `podman unshare mount --make-rshared` on podman, a privileged container on
  Docker in the daemon's mount namespace (`nsenter -t 1 -m`, or on rootless Docker into the
  `dockerd` that shares its user namespace, RootlessKit's). Each env has a folder of its
  own there, so no env sees another's mounts.
- **Where FUSE can't run, a two-way sync** over `exec`, which the CLI names when it falls
  back.

## How a mount reaches the env

The client mounts each share under a folder that is a shared mount; the env binds that
folder with `rslave`, so a share added while the env runs appears in it. Binding the share
itself does not work: after a reconnect it stays "Socket not connected".

| Runtime | Client in the measurements | Channel | Checked |
| --- | --- | --- | --- |
| podman, umpio's VM (macOS) | umpio's: a container in rootless podman's namespace | `podman exec -i` | gVisor, crun |
| podman on Linux | rootless podman's namespace | a pipe | gVisor, crun (Fedora 45) |
| Docker: Colima | root in its VM | `colima ssh` | runc |
| Docker: OrbStack, Docker Desktop | a helper container | `docker exec -i` | runc |
| Docker: rootless on Linux | a helper container | `docker exec -i` | runc (Ubuntu 26.04) |
| Apple `container` | the env's own VM | `exec` | its VM's kernel |

- **Checked on each runtime:** reads and writes as the env user, a share added while the
  env runs, a host edit seen within 2 s, and a killed server leaving an empty folder (no
  hang) that a new mount fills again.
- **The helper container** worked with `SYS_ADMIN`, `/dev/fuse` and AppArmor unconfined, not
  `--privileged`.
- **A lost mount** left the env user an empty folder owned by the VM's user, so a write there
  failed with EACCES instead of landing in the VM.
- **Docker's own binds can't be relied on.** On Colima a bind of a folder outside its file
  sharing silently mounts an empty folder made in the VM. Docker Desktop refuses it
  ("mounts denied").

## The workspace mounted

The folder is `/workspace` itself, so paths are the copy's. On podman and Docker the helper
mounts it on a volume of its own (`served`), whose folder the dev container binds at
`/workspace` (`rslave`) in place of the workspace volume, so the mount is in place before
anything in the env starts; on Apple the dev container mounts it over `/workspace` once it
runs. `up` waits for it either way.

The client outlives the watcher that started it: a lost `/workspace` would take a restart of
the dev container, and the watcher restarts on upgrades. The first `sandbox mount` starts the
client (`--serve`) in a session of its own and relays its stream to it over an abstract unix
socket named for the mount point (the peer's uid checked); every later one hands it a new
stream. The newest stream wins, and the kernel drops what it kept (`LostTrack`), as the folder
may have changed meanwhile. A request waits up to 30 s for a stream, then 30 s for its answer.
A handle is tied to the stream it was opened on: on another, a file is opened again by its
node with its access and append flags, never truncated. Only what changes nothing goes again
on a new stream (stats, reads, listings, opens to read); a write or a rename that may have
landed fails with `EIO`.

## What the client and server do, and why

- **The kernel keeps what it was told until the server says it changed.** The server
  watches the folder (FSEvents, inotify) and sends what changed, gathered over 10 ms; the
  client drops it from the kernel (`FUSE_NOTIFY_INVAL_*`) on a thread of its own, as an
  invalidation waits for a folder's lock that a request holds until its answer is read. Names,
  attributes, listings (`FOPEN_CACHE_DIR`), contents (`FOPEN_KEEP_CACHE`) and names that
  aren't there (git looks for `.gitignore` in every folder) are kept for 60 s otherwise. A
  folder's name is expired, not dropped: dropping it leaves a shell inside it in a deleted
  folder. A server that can't watch gets 1 s and nothing kept; sshfs's own directory cache
  showed why (`dir_cache=yes,dcache_timeout=1`: a crun container read the repo's top folder
  as empty for up to 2 s after a gVisor container ran git in it).
- **gVisor reaches the mount through the VM's kernel** (its gofer), so the kernel's caches
  serve it too. It numbers inodes its own way, so an index it writes differs from here in
  every inode.
- **gVisor opens each file it walks, to read, and keeps it open** for as long as it keeps the
  file's dentry (up to `--dcache`), long after the program closed it. The client opens a file
  to read on the server only at its first read, and before the env removes or replaces it;
  until then a file removed or replaced here reads as gone or as the new one. The server
  keeps at most 256 descriptors and opens again by path, checking the inode, what it closed.
- **A listing is read anew from its start.** gVisor keeps folders open and rewinds them; a
  listing kept from the open left `rm -rf` of a just-unpacked tree "Directory not empty".
- **`fstat` reaches the client without its handle,** so a file the env removed while open
  answers by a handle of it.
- **Links as they are.** sshfs 3.7.6 by default refuses (EPERM) every link whose target
  leaves the mount, absolute ones into the folder included. With `no_contain_symlinks` a link
  reads back as its target text and resolves inside the env, as the copy and the share relay
  carry links: `/etc/hosts` is the env's own. `transform_symlinks` would rewrite absolute
  targets inside the folder, which git would see as a changed link.
- **Owners as no-ops.** gVisor creates a file, then sets its owner. A server that refuses
  (macOS's `sftp-server`, not root) fails every create, `.git/index.lock` included, so git
  can't save its index and re-reads every file on every status.
- **Times to the nanosecond, inodes that stay.** SFTP v3 times have whole seconds and a
  mount numbers inodes anew, so the first `git status` on a mount reads every file.

## SELinux

On Fedora 45 and in umpio's VM, both enforcing, a container that keeps its label
(`container_t`, `isolation = "container"`) reads and writes a mount made in rootless
podman's namespace (`fusefs_t`): container-selinux allows `container_domain` on `fusefs_t`
files, folders and links, without `virt_sandbox_use_fusefs` (which covers libvirt's
sandboxes). The folder bound into the env must be `container_file_t`, which umpio can set on
a folder it owns without root. `context=` is refused inside a user namespace and by
`fusermount3`.

## Cost

Measured on an Apple silicon Mac in umpio's VM (7 CPUs, 12 GiB), sshfs 3.7.6, runsc
release-20261019.0, against the env's volume (the copy). For gVisor, a filter in front of
the server dropped owner changes, as umpio's server will. Two repos: this one (526 files,
14 MB) and a synthetic one (10,000 files of 2.7 KB, one commit). Seconds; the mean of 3 runs
after a warm-up.

| | gVisor, copy | gVisor, mount | gVisor, mount, `--dcache=20000` | crun, copy | crun, mount |
| --- | --- | --- | --- | --- | --- |
| `git status`, 526 files | 0.010 | 0.041 | 0.042 | 0.001 | 0.26 |
| `git status`, 10,000 files | 0.11 | 4.6 | 0.14 | 0.004 | 0.40 |
| First `git status` after a copy or mount, 10,000 files | 0.40 | 27.6 | 19.3 | 0.08 | 11.7 |
| Read every file, 526 files | 0.05 | 0.07 | | 0.005 | 0.71 |
| Read every file, 10,000 files | 0.76 | 20.0 | 4.8 | 0.05 | 12.0 |
| Create 1,000 files of 1 KB | 0.05 | 4.5 | 4.3 | 0.009 | 1.6 |
| Write 64 MB | 0.02 | | | 0.009 | 0.17 |
| `git log -n 200 --stat` | 0.37 | 0.80 | | 0.27 | 0.89 |

- **Each file opened through sshfs costs 1.2 ms (crun) to 2 ms (gVisor),** a round trip to
  the Mac. gVisor keeps contents and folder entries it has seen, so a small repo reads at
  copy speed.
- **A host edit is seen through sshfs in 1.5 to 2 s** on every setting measured.
- **`core.checkStat=minimal` and `core.trustctime=false`** in the env's git config
  (`/run/umpio/gitconfig`, not the repo's) skip the re-read a new mount causes: 23.5 against
  5.1 s after a remount.
- **git here** was untouched by the env's (0.02 s) while the env could not write the index;
  the first status here after the env rewrote it is not measured (each side's stat data,
  owners included, differs).

### umpio's client

The same Mac, VM, repos and runs, umpio's server here and its client in a helper container,
against sshfs from the table above. Seconds.

| | gVisor `--dcache`, sshfs | gVisor `--dcache`, umpio | crun, sshfs | crun, umpio |
| --- | --- | --- | --- | --- |
| `git status`, 526 files | 0.042 | 0.021 | 0.26 | 0.015 |
| `git status`, 10,000 files | 0.14 | 0.066 | 0.40 | 0.018 |
| First `git status`, 10,000 files, nothing kept | | 1.6 | | 0.85 |
| Read every file again, 10,000 files | 4.8 | 0.68 | 12.0 | 1.2 |
| Create 1,000 files of 1 KB | 4.3 | 5.2 | 1.6 | 2.0 |
| Host edit seen after | 1.5 | 0.008 | 1.5 to 2 | 0.027 |

- **A warm `git status` asks the server about 10 things,** against 630 for the small repo
  when the kernel kept names and attributes for 1 s and no listing; a request is a round trip
  of 0.4 to 0.7 ms.
- **The first status** is with `core.checkStat=minimal`, after the env's container restarted
  and the VM's caches were dropped, nothing else holding the mount's files: git checks each
  file before it lists the folder, a lookup each (10,000 requests). With git's default checks
  it re-reads every file too, as each owner differs from the index's.
- **A host edit** is timed on the env's clock: the env writes a file through the mount, a
  watcher here answers by editing another, and the env reads that until it changes.
- **Creating files** costs a create, a write, the times, a close and a lookup each (5 path
  lookups each on gVisor, which looks again after each notice of its own writes).
- **Without `--dcache`** gVisor walks a large tree again on every status: 0.88 s for 10,000
  files.

### gVisor options

The same mount and repo (10,000 files), each in a container of its own runsc flags.

| | Today's flags | `--dcache=20000` | `--directfs=false` | `--file-access-mounts=exclusive` |
| --- | --- | --- | --- | --- |
| `git status` | 4.6 | 0.14 | 7.0 | 8.5 |
| First `git status` | 27.6 | 19.3 | 36.7 | 24.8 |
| Read every file | 20.0 | 4.8 | 23.1 | 19.3 |
| Create 1,000 files | 4.5 | 4.3 | 5.4 | none appeared |
| Host edit seen after | 1.6 | 1.5 | 1.5 | 1.5 |

- **`--dcache`** sets the sentry's dentry cache, and with it the host descriptors it keeps
  open; by default each mount keeps few, so a large tree is reopened on every walk. It is a
  flag of the VM's runsc wrapper (`RUNSC_FLAGS`), so it covers every env's volumes too.
- **`exclusive`** assumes nothing else changes the mount; files the env wrote didn't appear
  in it.

## Open

- **Docker Business:** Enhanced Container Isolation may refuse the helper's capabilities,
  `--pid=host` and the mount it makes; it can't be tested without a Business subscription.
- **Windows hosts:** the server on NTFS (alternate data streams, reserved names, no exec bit,
  links that need Developer Mode, renames of open files).
- **The server's paths:** a folder swapped for a link between check and open, macOS resource
  forks (`name/..namedfork/rsrc`), names that fold together (`.GIT`), and a FIFO that blocks
  an open.
- **File watchers on a mount:** polling (`CHOKIDAR_USEPOLLING`, `WATCHPACK_POLLING`) or a
  touch inside setting the time the host saw (it fires `IN_MODIFY`, never a create or a
  delete).
- **git on both sides:** the cost of the status here after the env wrote the index (gVisor's
  inode numbers, the env user's owner), and the reverse.
- **gVisor's `--dcache`:** its size, and its cost in memory and descriptors.
- **Writing many small files:** notices of the env's own writes drop what the kernel kept of
  them, and each close waits for its answer.
- **The first status:** a lookup per file; listing a folder at its first missed name would
  answer the rest.
- **Watching on a Linux host:** inotify needs a watch per folder (`max_user_watches`); a
  server that can't watch leaves the client its 1 s.
- **Sizes:** `system df -v` (`umpio list --size`, `umpio status --size`, `umpio prune`) walks
  the shares and served volumes through their mounts, counting the folder here as the env's,
  at the cost of a walk.

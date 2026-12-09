# Served mounts

A design note for a planned feature ([ROADMAP.md](../../ROADMAP.md)): what was decided and
measured on 2026-12-09, and what is still open. Nothing here has shipped.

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
  takes an owner change as a no-op. sshfs and macOS's `sftp-server` stood in for both in the
  measurements below.
- **The client runs in a helper container of the env's** (podman, Docker: `SYS_ADMIN` and
  `/dev/fuse`, not privileged), or on Apple `container` in the dev container, which gets
  `SYS_ADMIN` and `/dev/fuse` for it. The helper's folder is made a shared mount by a
  privileged container (`nsenter -t 1 -m`) once per VM or host start, on a native Linux
  Docker host too. Each env has a folder of its own there, so no env sees another's mounts.
- **Where FUSE can't run, a two-way sync** over `exec`, which the CLI names when it falls
  back.

## How a mount reaches the env

The client mounts each share under a folder that is a shared mount; the env binds that
folder with `rslave`, so a share added while the env runs appears in it. Binding the share
itself does not work: after a reconnect it stays "Socket not connected".

| Runtime | Client in the measurements | Channel | Checked |
| --- | --- | --- | --- |
| podman, umpio's VM (macOS) | rootless podman's namespace (`podman unshare`) | `podman machine ssh` | gVisor, crun |
| podman on Linux | rootless podman's namespace | a pipe | gVisor, crun (Fedora 45) |
| Docker: Colima | root in its VM | `colima ssh` | runc |
| Docker: OrbStack, Docker Desktop | a helper container | `docker exec -i` | runc |
| Apple `container` | the env's own VM | `exec` | not yet |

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

## What sshfs taught the client

- **No directory cache.** With `dir_cache=yes,dcache_timeout=1`, a crun container read the
  repo's top folder as empty for up to 2 s after a gVisor container ran git in it (3 runs of
  3; none of 3 with `dir_cache=no`).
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

- **Each file opened costs 1.2 ms (crun) to 2 ms (gVisor),** a round trip to the Mac.
  gVisor keeps contents and folder entries it has seen, so a small repo reads at copy speed.
- **A host edit is seen in 1.5 to 2 s** on every setting measured.
- **`core.checkStat=minimal` and `core.trustctime=false`** in the env's git config
  (`/run/umpio/gitconfig`, not the repo's) skip the re-read a new mount causes: 23.5 against
  5.1 s after a remount.
- **git here** was untouched by the env's (0.02 s) while the env could not write the index;
  the first status here after the env rewrote it is not measured (each side's stat data,
  owners included, differs).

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
- **Rootless Docker on Linux:** `nsenter -t 1 -m` doesn't reach dockerd's namespace
  (RootlessKit's); the two-way sync unless another way is found.
- **Windows hosts:** the server on NTFS (alternate data streams, reserved names, no exec bit,
  links that need Developer Mode, renames of open files).
- **The server's paths:** a folder swapped for a link between check and open, macOS resource
  forks (`name/..namedfork/rsrc`), names that fold together (`.GIT`), and a FIFO that blocks
  an open.
- **File watchers on a mount:** polling (`CHOKIDAR_USEPOLLING`, `WATCHPACK_POLLING`) or a
  touch inside setting the time the host saw (it fires `IN_MODIFY`, never a create or a
  delete).
- **git on both sides:** the cost of the status here after the env's, and the reverse.
- **gVisor's `--dcache`:** its size, and its cost in memory and descriptors.
- **`rm -rf` under gVisor** of a tree just unpacked reported "Directory not empty" in
  repeated unpack-and-delete runs on sshfs (once in each of four), not in a single run on a
  fresh mount. Not explained.
- **The layout of `/workspace`:** the env binds the folder above the mount, so the mounted
  folder sits beside the env's repos, or the mount is in place before the dev container is
  made and a lost one makes it anew.
- **What this changes elsewhere:** SECURITY.md (the VM mounts none of your folders; nothing
  the env writes reaches this machine unreviewed), `umpio doctor`'s check for host mounts in
  the VM, and what `pull`, the pull on stop, export and pruning do with a mounted workspace.

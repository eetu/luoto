# A repository you don't trust

`umpio init <remote>` makes an env whose workspace is cloned inside it, through the gate:
nothing of the repository lands on your machine, and nothing it wrote runs, installs or is
granted before you say yes. Use it to try a project you found, review a contributor's branch,
or work on a repository you haven't cloned.

```console
$ umpio init acme/web
```

`umpio init` takes `owner/repo` on GitHub or any git URL ([commands](../commands.md)), and `--branch`
picks a branch. A path such as `./acme/web` is a folder, not a remote. `--no-sudo` leaves the
env's user no way to root, so what the repository runs can't change the system
([sudo](../configuration.md#sudo)).

## The first `up`

`umpio up -e web`, which `init` runs, goes in this order:

1. **Access to the remote**, before the gate starts. Enter treats it as public; a private
   repository needs a token that reads it, and "Read and push" lets the env push branches.
   "Later" clones nothing yet, and `umpio repo auth -e web acme/web` asks again.
2. **The clone**, as the env's user, once the self-test has passed
   ([what it leaves out](../../SECURITY.md#repositories-cloned-inside)).
3. **Its `umpio.toml`**, shown in full: read what reaches past the gate. Enter leaves it out,
   and `umpio project apply -e web` applies it later.
4. **What the clone suggests**: presets for the registries its files use, then its installs:
   mise installs what the clone's files pin, and a `mise.toml` can run commands in the env.
   Until a yes, each `umpio up -e web` asks again.

`umpio init acme/web --yes` asks nothing: the remote is public, the installs run, and its
`umpio.toml` waits for `umpio project apply`.

## Working in the env

The env has no folder here, so commands take `-e web`: `umpio shell -e web`,
`umpio agent run -e web claude`. A shell, an editor or an agent starts mise in `/workspace`,
and the clone's `mise.toml` can run commands there, inside the sandbox.

To push from the env, answer "Read and push" in `umpio repo auth -e web acme/web`. To copy its
files here, into a new or empty folder:

```console
$ umpio pull -e web --to ~/review/web
```

The pull is reviewed like any other ([what it holds back](../projects.md#folders-and-remotes)).
A new VM starts the env empty, and its next `up` clones again.

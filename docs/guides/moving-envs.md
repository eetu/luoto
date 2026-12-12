# Moving an env

`umpio export` writes an env to one file: its config, its workspace and its home.
`umpio import` makes an env from that file, in another install or on another machine. Use it
when the env holds more than its remote does: work not pushed, an agent's login and history,
toolchains you'd rather not install again.

## From a source build to the release

A source build's envs ([`umpio-dev`](../install.md)) aren't the release's. Export one there
and import it here:

```console
$ umpio-dev export -e infra
$ umpio import infra.umpio.tar
```

Each lists what moves, and `import` asks first. `umpio up -e infra` starts the env, and asks
for what it lacks here. An env set to pull when it stops
([headless runs](headless.md#the-agents-changes-in-your-folder)) pulls as the export stops it, and the
export exits with 75 when that pull left something out.

A secret the source build keeps in the keychain (`keyring:umpio-dev/…`) works until
`umpio-dev uninstall` removes it. To keep it, remove that credential from the env's file
(`umpio edit -e infra`), and `umpio up` asks for it again.

## To another machine

Copy the file over and run `umpio import` there (`--name` renames it). An export with
`--no-home` is smaller, and its env installs its agents and toolchains again.

- **Secrets.** The config's refs are read on the new machine: a keychain entry must be stored
  again there, an `env:` or `file:` ref needs its variable or file, and `[credentials.azure]`
  needs `az login`.
- **Folders.** An env made from a folder still names it, as where `umpio pull` writes. Its
  workspace came in the file; where `umpio up` must fill it again (a new VM, or a folder that
  was mounted, whose files the file leaves out), it copies the folder in only after your yes.

## What moves

| in the file                                       | not in it                                      |
| ------------------------------------------------- | ---------------------------------------------- |
| the env's file, refs as refs                      | secret values                                  |
| the accepted `umpio.toml`, reviewed again at `up` | the CA, its key and the vault token: made anew |
| your answers about its repos                      | its subnet                                     |
| the workspace, with owners, modes and links       | what `up` rebuilds, and the egress history     |
| the home, unless `--no-home`                      | a mounted folder's files                       |

## Keep the file as a secret

The file holds the env's whole workspace and home: work not pushed, files the sandbox wrote, shell
history, and agents' logins, which work from the file. `export` writes it readable only by you;
delete it once the env is imported.

An archive from someone else is their env: its config decides which of your secrets `up` reads
and which hosts get them. Read what `umpio import` lists before you say yes; the rest of the
file is handled as untrusted ([how](../../SECURITY.md#moving-an-env)).

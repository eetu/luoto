# A first session: from folder to pull request

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

## 1. Make an env for a project

```console
$ cd ~/dev/my-app
$ umpio init
env `my-app` from ~/dev/my-app
  workspace  copy: the env works on its own copy; changes leave by git push or `umpio pull`
  isolation  gVisor: its own user-space kernel (builds about 1.6× slower)
  presets    debian, github, github-releases, toolchains, npm (package.json)
  toolchains node 24 (.nvmrc)
             installed by mise in the env; the project's files keep deciding versions

Create it? [Y/n/c = customize]
```

`init` reads the folder before it creates anything. `Y` copies the folder, git history
included, into the env and starts it; your folder stays as it was.

## 2. Give it credentials, without giving them to it

The first `up` asked what the env may do with the folder's remote. To let it push and open pull
requests, make a fine-grained GitHub token for this repository only, and answer "Read and
push":

```console
$ umpio repo auth you/my-app
```

The env's file keeps a reference to the token, and the token goes to the vault, outside the
sandbox. Inside, `GH_TOKEN` is a placeholder; the gate adds the real token to requests for
`you/my-app` and refuses pushes to `main` and `master`. `umpio agent add claude` (next step)
asks for Claude Code's token the same way. Other changes:
[changing an env](guides/changing-an-env.md).

`umpio ui` shows each credential an env has, never its value:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/vault-dark.png">
  <img alt="umpio ui: vault unlocked, the env's credential bound to its host, request allowed" src="screenshots/vault-light.png">
</picture>

## 3. Let an agent work

```sh
umpio agent add claude          # installs Claude Code in the env
umpio agent run claude --yolo   # no permission prompts: the sandbox is the boundary
```

Ask it to fix something small and open a pull request. Or do it yourself: `umpio open`
attaches Zed, VS Code or Cursor over SSH, and `umpio shell` opens a terminal.

## 4. Run it and open it

Start the project in the env's terminal as usual: `yarn dev` prints `http://localhost:5173/`,
and the link opens the app here, as umpio forwards each port a server in the env listens on
([ports](how-it-works.md#ports)).

`umpio ui` has a terminal too (⌘J), which keeps running across reloads; ⇧⌘P lists everything
the UI can do:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/terminal-dark.png">
  <img alt="umpio ui: a shell in the env, where the gate's answer to a host no rule allows names the request that works" src="screenshots/terminal-light.png">
</picture>

## 5. See what it reached

`umpio ui` (or `umpio egress`) lists every host the env tried: npm and GitHub allowed, anything
else blocked, with a scoped allow next to it. One click lets a host through, for an hour if you
like:

<img alt="umpio ui: example.com allowed for one hour after the earlier block" src="screenshots/egress-allowed.png">

An agent that needs a host asks for it with `sandbox request`. Only you approve, with
`umpio approve` or in `umpio ui`, and you can grant less than it asked
([what it may ask](commands.md#inside-the-sandbox)).

For a project whose needs you don't know yet, `umpio init --open` lets the env reach any HTTP(S)
host for an hour, every request logged; `umpio egress keep` then turns what it reached into
presets or rules.

## 6. Bring files back and stop

`umpio pull` brings the env's changes to your folder, holding back git hooks and other files
your tools would run. `umpio down` stops the env, which also stops by itself when idle;
`umpio up` brings it back.

# Your settings in every env

Shell config, git aliases, themes and agents' own settings come into every env from one folder
on this machine. An agent's model, effort and arguments are the env's config instead:
[Agent settings](agent-settings.md).

## How it works

`~/.config/umpio/home/` mirrors an env's home: every `umpio up` copies each file in it to the
same path in the env's home. `umpio setup` creates the folder.

```text
~/.config/umpio/home/
  .zshrc
  .gitconfig
  .tmux.conf
  .config/zellij/config.kdl
  .claude/settings.json
  .claude/CLAUDE.md
```

- A running env takes an edit with `umpio up -e <env>`, and keeps running.
- The copy overwrites the env's file, so edit on this machine: a change made in the env lasts
  until the next `up`. A file removed from the folder stays in the envs; delete it there too.
- Symlinks are followed, so a link into a dotfiles repository copies what it points at. `.git`
  folders are skipped.
- Files only go in: nothing an env wrote is copied back.
- Code in the sandbox can read everything there. Keep tokens, credential helpers and rc files
  that export secrets out; a value the env needs goes through `umpio var` or a credential
  ([Environment variables](env-vars.md)).
- Copy config, not programs: install a tool inside the env (`mise use -g <tool>`), where it is
  built for the env's system.

## Shell and prompt

The shell's rc files (`.zshrc`, `.config/fish/`) go here and override the image's system-wide
defaults ([Shell](../configuration.md#shell)).

A prompt program is installed per env and configured once, in `.config/starship.toml` for
example. Start it only where it is installed, so a new env's shell opens without an error:

```sh
command -v starship >/dev/null && eval "$(starship init zsh)"
```

Leave out lines that name paths or programs of this machine.

## Git

`.gitconfig` carries aliases, diff and merge settings:

```ini
[alias]
    st = status --short
    lg = log --oneline --graph
[pull]
    rebase = true
```

`up` sets `user.name` and `user.email` from this machine's git config; a `[user]` section here
overrides them.

## Terminal workspaces

The ones `umpio open --with` starts run in the env and read their config from its home:

| workspace | file                        | theme                                                             |
| --------- | --------------------------- | ----------------------------------------------------------------- |
| zellij    | `.config/zellij/config.kdl` | `theme "<name>"`, one it ships or one of `.config/zellij/themes/` |
| tmux      | `.tmux.conf`                | its `status-style` and other options                              |
| herdr     | `.config/herdr/config.toml` | `name` under `[theme]`; `terminal` follows the terminal's colors  |

```kdl
theme "gruvbox-dark"
```

Pick a theme for the terminal's background: on a dark one, zellij's default key tips can be
hard to read.

## Editors in the env

An editor that runs in the env takes its config the same way, Neovim's in `.config/nvim/`.
Install it there (`mise use -g neovim`). Its plugins download through the gate:
`umpio egress --denied` lists a host that was refused.

## Agents

An agent's user settings are files in the env's home, so they go in the folder. Write short
ones for the envs: this machine's tend to hold hooks and paths that exist only here. Never copy
`~/.claude.json`, a login or history.

| agent       | files                                                              |
| ----------- | ------------------------------------------------------------------ |
| Claude Code | `.claude/settings.json`, `.claude/CLAUDE.md`, `rules/`, `skills/`  |
| Codex       | `.codex/config.toml`, `.codex/AGENTS.md`                           |
| OpenCode    | `.config/opencode/opencode.json`, `.config/opencode/AGENTS.md`     |

```json
{
  "theme": "dark",
  "statusLine": { "type": "command", "command": "sh \"$HOME/.claude/statusline.sh\"" }
}
```

A script a setting names goes in the folder too (`.claude/statusline.sh`).

A Claude Code plugin's folder (the one holding its `.claude-plugin/plugin.json`) linked into
`.claude/skills/<name>/` loads as `<name>@skills-dir` in every env, with nothing to install:

```sh
ln -s ~/dev/skills/plugins/style ~/.config/umpio/home/.claude/skills/style
```

Every `up` then merges its own keys into the same files and keeps the rest; set those through
umpio ([what `up` writes](../agents.md#what-up-writes)). Keep the JSON files plain JSON, without
comments: `up` can't merge into one it can't read, and warns that the agent is not set up.

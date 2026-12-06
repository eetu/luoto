# Agent settings

How to set up the agents in your envs: their model and effort, the arguments they start with,
their credentials without the prompt, and commits without AI attribution. Your own settings
(theme, status line, instructions): [Your settings in every env](your-settings.md). A model
server of yours instead of the cloud: [Model servers](model-servers.md).
What is known of each agent (hosts, credentials, what is verified) is in
[agents.md](../agents.md).

## Model and effort

Per env in its config, for a team in `umpio.toml`, or for every env that has the agent in
`config.toml`; the closest setting wins:

```toml
[agents.claude]
model = "opus"        # an alias or a model name
effort = "medium"     # Claude: low, medium, high, xhigh; Codex adds minimal
```

`up` writes them into the agent's own user settings, so they are the default and
`/model` or `/effort` in a session still changes them until the next `up`. Claude Code and
Codex take both, OpenCode takes `model`. `config.toml` gives options only: it adds no agent to
an env.

## Arguments

Arguments for the agent's own command line, in the same places as `model`:

```toml
[agents.claude]
args = ["--tools", "Bash,Read,Edit"]   # every start through umpio: `agent run`, `umpio run`
headless_args = ["--bare"]             # `umpio run` only, after `args`
```

They follow the agent's command (for `umpio run`, where its command line takes options: after
`run` for OpenCode, `exec` for Codex), and `umpio agent run claude -- …` or
`umpio run … -- …` adds more for one start. `claude` typed in a shell starts without them.
Claude Code's `--bare` reads no subscription token, so it needs an `api_key` or a model server.

A team's `umpio.toml` may set them, shown in its review, but not the flags that turn off or
loosen the agent's own permission prompts (its `yolo` flags and the ones its file in
`shared/agents` lists as `prompt_flags`, such as Claude Code's `--permission-mode` and
`--settings`, or Codex's `--full-auto` and `--config`): only you set those.

## Credentials without the prompt

Scripts, and setups without a terminal, give the credential on the command line:

```console
$ umpio agent add claude --credential oauth_token=op://Private/claude/token
$ umpio init --agent claude --credential oauth_token=op://Private/claude/token
```

It takes `KIND=REF`, `PROVIDER.KIND=REF` where two agents' providers share a kind, or
`login_inside`; the reference must resolve. It replaces the provider's kind or `login_inside`,
and its other settings (`server_tools`, `write`) stay. On a terminal, `umpio agent auth claude`
does the same through the questions, opening on what the env has.

## Your settings in every env

`~/.config/umpio/home/` is copied into every env's home on `up`, an agent's own settings
among your other files: `.claude/settings.json` with its `theme` and status line, `CLAUDE.md`,
`rules/`, `skills/`. [Your settings in every env](your-settings.md) has what goes there for
each agent and the keys `up` writes into the same files.

## Commits without AI attribution

Claude Code adds a `Co-Authored-By` trailer to commits and a "Generated with Claude Code" line
to pull requests. `attribution` in its settings turns both off, but only by changing what
Claude is told; a model can still write them. A `PreToolUse` hook enforces it: it refuses
such a commit or pull request and Claude writes it again. In
`~/.config/umpio/home/.claude/`:

```json
{
  "attribution": { "commit": "", "pr": "" },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "sh \"$HOME/.claude/hooks/no-ai-attribution.sh\""
          }
        ]
      }
    ]
  }
}
```

`hooks/no-ai-attribution.sh`:

```sh
#!/bin/sh
# Refuse a commit or pull request that carries AI attribution; exit 2 tells Claude why.
input=$(cat)
case $input in
  *"git commit"* | *"gh pr create"* | *"gh pr edit"* | *"/pulls"*) ;;
  *) exit 0 ;;
esac
if printf "%s" "$input" |
  grep -qiE "co-authored-by:[^\"]*(claude|anthropic|noreply@openai)|generated with \[?(claude|codex)"; then
  echo "Leave out AI attribution: no Co-Authored-By trailer for an AI and no \"Generated with\" line." >&2
  exit 2
fi
```

A line in `CLAUDE.md` beside them says the same, so Claude rarely needs the hook. A commit
message read from a file (`git commit -F`) passes the hook unseen.

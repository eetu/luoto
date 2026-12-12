# Model servers

An agent can start on a model server of yours beside its cloud provider: on this machine, your
network or the internet. Ollama, LM Studio or anything that serves an OpenAI- or
Anthropic-compatible API works; the endpoint each agent needs is in
[agents.md](../agents.md#model-servers).

## Setting one up

`umpio agent auth <agent>` (or `up`, for an agent without a credential) offers "A model
server". It lists the servers answering on this machine with the models they serve, or takes
another address, and writes into the env's own file:

```toml
[servers.mtplx]
url = "http://localhost:8000"   # as this machine reaches it; a trailing /v1 is fine
api = ["anthropic", "openai"]   # what it serves
# model = "qwen3-coder"         # the model agents use there unless their own `model` says
# context = 204800              # its context window in tokens, for agents that can't tell

[agents.claude]
model_server = "mtplx"          # what it starts on; without it, its cloud provider
model = "qwen3-coder"
```

`context` is the window the server gave for the model picked. Where it gave none, write it
yourself for agents that can't tell ([Claude Code](../agents.md#model-servers) among them).

A model server is a [server](servers.md) like any other: the gate opens only its inference endpoints and
adds its token ([what the gate allows](servers.md#what-the-gate-allows)), and one on this
machine runs outside the sandbox ([what it costs](servers.md#what-it-costs)).

## Cloud and server side by side

The env can keep its cloud credential and have servers too. The first menu of
`umpio agent auth` says what the agent starts on; the rest stays. Switching depends on the
agent:

| agent       | starts on                              | switching                                                              |
| ----------- | -------------------------------------- | ---------------------------------------------------------------------- |
| OpenCode    | `model_server`, else its cloud default | in the session: `/models` lists the servers' models beside the cloud's |
| Codex       | `model_server` (its default profile)   | per start: `codex --profile umpio-<server>`, `codex --profile cloud`   |
| Claude Code | `model_server`, else Anthropic         | none: one endpoint a session; `umpio agent auth` changes it            |

## Speed

Every request carries the agent's system prompt and tools, 10–15k tokens, which a local model
reads before it answers: about 1.5 minutes for a first turn with a 27B model on a Mac. A server
with prefix caching (MLX servers, vLLM, llama.cpp) answers later turns in seconds. OpenCode
sends less than Claude Code; for headless runs, [smaller requests](headless.md#smaller-requests)
cut Claude Code's to about 1k tokens.

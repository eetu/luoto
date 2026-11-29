# Servers

Code in an env can call a server outside it: an API running on this machine (speech or OCR on
its GPU, a backend you are developing), on your network, or on the internet. Name it once and
the gate lets the env reach its address and the paths you give, adding its token on the way
out; the env never holds the token.

```console
$ luoto server add -e stt http://localhost:9000 --name ocr --path '/v1/**' --token keyring:luoto/ocr
$ luoto server add -e stt http://localhost:8080 --name whisper --api audio
$ luoto server -e stt
```

What `luoto server add` writes, in the env's own file:

```toml
[servers.ocr]
url = "http://localhost:9000"   # as this machine reaches it
paths = ["/v1/**"]              # what code may call; default: every path
# methods = ["POST"]            # default: every method
token = "keyring:luoto/ocr"     # any secret reference; none for a keyless server
# header = "x-api-key"          # where the token goes; default `authorization: Bearer`
# param = "key"                 # or in the query instead (`?key=`)
# ws = true                     # websockets too (realtime, streaming)
# placeholder_env = { OCR_API_KEY = "placeholder" }   # for a client that wants a key

[servers.whisper]
url = "http://localhost:8080"
api = ["audio"]                 # a model API's endpoints instead of paths
```

`luoto server rm -e stt ocr` removes one. A running env takes a change at once. The flags
match the keys: `--path`, `--method`, `--token`, `--header`, `--param`, `--ws`,
`--placeholder-env NAME=value`, `--api`, `--private`.

## What the gate allows

Only the server's exact host and port, its paths (with neither `paths` nor `api`, every path)
and its methods; websockets only with `ws`. Each server's token goes only to its own port, so
servers on one host, each on its own port, each have their own token. One host and port is one
server: an entry names all it serves. A token never shares a host and port with another
credential (`[credentials.openai]` and a server on `api.openai.com` with a token are refused
together).

- **This machine:** the env calls it as `host.docker.internal`, and its token may go over plain
  HTTP, since the request never leaves the machine. On Linux the server must listen on this
  machine's address, not only on 127.0.0.1.
- **Your network:** a private address, or a host name with `--private`. A token goes only over
  HTTPS.
- **The internet:** HTTPS with a token. A token on every port and path of an internet host,
  with the placeholder its client reads, is a [`[credentials.custom]`](env-vars.md) one.

## Model APIs

`api` names APIs luoto knows, whose endpoints the gate opens instead of paths; with `paths`
too, both open (and every method, unless `methods` says). Any other API works with `paths`
alone, so a server of a kind luoto doesn't know needs nothing new; one it knows is a file in
`shared/apis/`.

| `api`       | opens, besides `/v1/models`                                                    | used by                       |
| ----------- | ------------------------------------------------------------------------------ | ----------------------------- |
| `anthropic` | `/v1/messages`, `/v1/messages/count_tokens`                                    | Claude Code, your code        |
| `openai`    | `/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings`   | Codex, OpenCode, your code    |
| `audio`     | `/v1/audio/transcriptions`, `/v1/audio/translations`, `/v1/audio/speech`       | your code; never an agent     |

A server with `anthropic` or `openai` is a [model server](model-servers.md) agents can start
on; `luoto agent auth` finds the ones on this machine. With `audio` it is a speech server
(whisper.cpp's server, faster-whisper behind an OpenAI-compatible API): run it on this machine
to use its GPU, which an env doesn't reach.

## What it costs

A server on this machine runs with your privileges, outside luoto's VM: code in the env reaches
its API, and with it the server's request parsing. Sandboxing it and keeping it up to date is
yours.

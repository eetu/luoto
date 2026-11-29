# Servers

Code in an env can call a server outside it: an API running on this machine (speech or OCR on
its GPU, a backend you are developing), on your network, or on the internet. Name it once and
the gate lets the env reach its address and the paths you give, adding its token on the way
out; the env never holds the token.

```console
$ luoto server add -e stt http://localhost:9000 --name ocr --path '/v1/**' --token keyring:luoto/ocr
$ luoto server add -e stt http://localhost:8080 --name whisper --api openai
$ luoto server -e stt
```

What `luoto server add` writes, in the env's own file:

```toml
[servers.ocr]
url = "http://localhost:9000"   # as this machine reaches it
paths = ["/v1/**"]              # what code may call; default: all under the url's path
# methods = ["POST"]            # default: every method on these paths
token = "keyring:luoto/ocr"     # any secret reference; none for a keyless server
# header = "x-api-key"          # where the token goes; default `authorization: Bearer`
# param = "key"                 # or in the query instead (`?key=`)
# ws = true                     # websockets too (realtime, streaming)
# placeholder_env = { OCR_API_KEY = "placeholder" }   # for a client that wants a key

[servers.whisper]
url = "http://localhost:8080"
api = ["openai"]                # a known API's endpoints instead of paths
```

`luoto server rm -e stt ocr` removes one. A running env takes a change at once. The flags
match the keys: `--path`, `--method`, `--token`, `--header`, `--param`, `--ws`,
`--placeholder-env NAME=value`, `--api`, `--private`.

## What the gate allows

Only the server's exact host and port, its paths and their methods; websockets only with
`ws`. With neither `paths` nor `api`, everything under the address's path opens
(`https://internal.example/ocr` opens `/ocr` and below; an address without a path, every path).
Each server's token goes only to its own port, so servers on one host, each on its own port,
each have their own token, and a keyless one beside a tokened one keeps the auth its client
sends. One host and port is one server: an entry names all it serves. A token never shares a
host and port with another credential (`[credentials.openai]` and a server on
`api.openai.com` with a token are refused together).

A response that says the token back never reaches the env; that holds for a websocket's
handshake, but its messages after it pass unread, so `ws` on a server with a token trusts the
server not to echo it.

- **This machine:** the env calls it as `host.docker.internal`, and its token may go over plain
  HTTP, since the request never leaves the machine. On Linux the server must listen on this
  machine's address, not only on 127.0.0.1.
- **Your network:** a private address, or a host name with `--private`. A token goes only over
  HTTPS.
- **The internet:** HTTPS with a token. A token on every port and path of an internet host,
  with the placeholder its client reads, is a [`[credentials.custom]`](env-vars.md) one. A
  server on a model provider's own host (`api.openai.com`, `api.anthropic.com`) keeps that
  provider's guards: a request asking the provider's servers to fetch a URL or call an MCP
  server is refused, and `ws` is too, as the gate can't read websocket messages. Those come
  with the provider's credential and `server_tools = true` ([agent settings](agent-settings.md)).

## Known APIs

`api` names APIs luoto knows, each its whole inference interface: every endpoint that runs a
model on what it is sent, and nothing that stores data or acts on the account. Its endpoints
take only the API's methods (`methods` narrows them, never widens them); `paths` beside it
open too, with every method unless `methods` says. Any other API works with `paths` alone, so
a server of a kind luoto doesn't know needs nothing new; one it knows is a file in
`shared/apis/`.

| `api`       | opens (GET and POST)                                                         | stays closed                                                              |
| ----------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `anthropic` | models, messages, token counting                                             | batches, files, skills, the admin API                                     |
| `openai`    | models, chat, completions, responses, embeddings, audio, images, moderations | files, uploads, batches, fine-tuning, assistants, vector stores, realtime |
| `ollama`    | chat, generate, embeddings, listing and showing models                       | pull, push, create, copy, delete, blobs                                   |

What stays closed is where a server acts for the env beyond inference: a model pull or push
reaches a registry from your machine, past the gate, and a delete removes your models.
`luoto server add` names what stays closed; `--path '/**'` opens everything anyway, beside the
API.

Agents start on a server with `anthropic` or `openai` ([model servers](model-servers.md));
Ollama's agents use its OpenAI-compatible endpoints, so an Ollama server for both is
`api = ["openai", "ollama"]`. `luoto agent auth` finds the ones on this machine. A speech
server (whisper.cpp's, faster-whisper behind an OpenAI-compatible API) is `api = ["openai"]`
too: run it on this machine to use its GPU, which an env doesn't reach.

## What it costs

A server on this machine runs with your privileges, outside luoto's VM: code in the env reaches
its API, and with it the server's request parsing. Sandboxing it and keeping it up to date is
yours.

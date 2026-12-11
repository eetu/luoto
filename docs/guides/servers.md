# Servers

Code in an env can call an API outside it: on this machine (speech or OCR on its GPU, a backend
you are developing), on your network or on the internet. The gate lets the env reach its address
and the paths you give, and adds its token on the way out: the env never holds the token.

```console
$ umpio server add -e stt http://localhost:9000 --name ocr --path '/v1/**' --token keyring:umpio/ocr
$ umpio server add -e stt http://localhost:8080 --name whisper --api openai
$ umpio server -e stt
```

What `umpio server add` writes, in the env's own file:

```toml
[servers.ocr]
url = "http://localhost:9000"   # as this machine reaches it
paths = ["/v1/**"]              # what code may call; default: all under the url's path
# methods = ["POST"]            # default: every method on these paths
token = "keyring:umpio/ocr"     # any secret reference; none for a keyless server
# header = "x-api-key"          # where the token goes; default `authorization: Bearer`

[servers.whisper]
url = "http://localhost:8080"
api = ["openai"]                # a known API's inference endpoints instead of paths
```

A running env takes a change at once, and `umpio server rm -e stt ocr` removes one. The other
keys: [configuration](../configuration.md).

## What the gate allows

Only the server's host and port, on its paths and methods, and websockets only with `ws`. Its
token goes to that port alone, and one host and port is one server.

- **This machine:** the env calls it as `host.docker.internal`, and its token may go over plain
  HTTP, since the request never leaves the machine. On Linux the server must listen on this
  machine's address, not only on 127.0.0.1.
- **Your network:** a private address, or a host name with `--private`. A token goes only over
  HTTPS.
- **The internet:** HTTPS with a token. A token on every path of a host, with the placeholder
  its client reads, is a [`[credentials.custom]`](env-vars.md#tokens-the-code-never-sees).

A server on a model provider's own host (`api.openai.com`, `api.anthropic.com`) keeps that
provider's guards: a request asking the provider to fetch a URL or call an MCP server is
refused, and so is `ws`, as the gate can't read websocket messages. The provider's credential
with `server_tools = true` allows them ([agents](../agents.md#credentials)).

## Known APIs

`api` opens a known API's inference endpoints, never what stores data or acts on the account
([which](../configuration.md#servers)): an Ollama pull would reach a registry from your machine,
past the gate. `umpio server add` names what stays closed. Any other API works with `paths`.

A speech server (whisper.cpp, faster-whisper) is `api = ["openai"]` too: run it on this machine
to use its GPU, which an env doesn't reach. Agents start on a server with `anthropic` or
`openai` ([model servers](model-servers.md)), so an Ollama server for agents and for code that
calls its own API is `api = ["openai", "ollama"]`.

## What it costs

A server on this machine runs with your privileges, outside the VM: code in the env reaches its
API, and with it the server's request parsing. Sandboxing it and keeping it up to date is
yours.

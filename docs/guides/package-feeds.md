# Private package feeds

A private feed installs in an env with your token, which the gate adds on the way out: code in
the env never sees it. Known services: Azure DevOps, GitHub Packages, and self-hosted Gitea,
Forgejo and GitLab.

## Add a feed

```sh
umpio feed add https://pkgs.dev.azure.com/acme/web/_packaging/packages/pypi/simple/
umpio feed add @acme:registry=https://npm.pkg.github.com
umpio feed add https://git.acme.internal/api/packages/acme/pypi/simple
umpio feed add https://gitlab.acme.internal/api/v4/projects/12/packages/npm/
```

Give the feed's URL as the project's settings have it (`pip.conf`, a uv index, `.npmrc`,
`nuget.config`, a Maven or cargo registry); `feed add` asks for the token and says what it
reaches. A shell opened before the env's first feed needs restarting.

The token each service needs, for installs only (GET and HEAD):

| Service         | Token                                                       |
| --------------- | ----------------------------------------------------------- |
| Azure DevOps    | a PAT with **Packaging (Read)**                             |
| GitHub Packages | a classic token with **read:packages**                      |
| Gitea, Forgejo  | a token with **read:package**                               |
| GitLab          | a personal, group or project access token with **read_api** |

## Azure DevOps

```toml
[credentials.azure_devops]
token = "op://Dev/ado-feeds/token"
feeds = ["acme/web/packages"]       # `acme/packages` for a feed of the organization
```

The PAT goes on every feed of the feed's organization, on `pkgs.dev.azure.com` and
`<org>.pkgs.visualstudio.com`, as a feed's index links its files by IDs, not names. Stored
packages download from Azure Storage at a signed URL
([storage redirects](../../SECURITY.md#storage-redirects)).

A feed with upstream sources (PyPI, npm, NuGet, Maven, crates.io) saves a package into the feed
on its first install, which takes the **Feed and Upstream Reader (Collaborator)** role. With
Reader that install fails with 401 or 403, outside an env too.

## GitHub Packages

```toml
[[credentials.github]]
token = "op://Dev/gh-packages/token"
feeds = ["acme"]                    # owners
```

GitHub's package registries take only a classic token (or `gh auth token`), so feeds get a
`[[credentials.github]]` of their own beside the one for repos. Its token goes on the owners'
paths of the npm, Maven, NuGet and RubyGems registries. Downloads redirect to one host per
registry: `pkg-npm.githubusercontent.com`, `github-registry-files.githubusercontent.com`, and
two on Azure Storage for NuGet and RubyGems.

## Gitea and Forgejo

```toml
[[credentials.git]]
host = "git.acme.internal"
token = "op://Dev/gitea-packages/token"
feeds = ["/api/packages/acme"]
```

A feed is an owner's: the token goes on its path, every package type of theirs, as
`Authorization: Bearer`.

## GitLab

```toml
[[credentials.git]]
host = "gitlab.acme.internal"
token = "op://Dev/gitlab-packages/token"
feeds = ["/api/v4/projects/12", "/api/v4/groups/7"]
```

Name a project's feed by the project's numeric ID, which its page shows under the name. A
group's endpoint (`/api/v4/groups/7/-/packages/`) and the
instance's (`/api/v4/packages/`) link their files to each project's own packages path, so their
token reaches every project's packages it can read. The token goes as `Authorization: Bearer`,
which GitLab's npm endpoints need: a personal, group or project access token works, a deploy
token doesn't.

## On a company network

For a self-hosted instance on a private network, `umpio feed add` sets `private = true`; for one
whose certificate an internal CA signed, `--ca <file>` names that CA.

An instance whose object storage redirects downloads (GitLab without proxied downloads, Gitea
with direct serving) sends them to its storage host, which `umpio egress` then shows refused.
Name it exactly:

```console
$ umpio feed add <feed URL> --storage-host minio.acme.internal
```

The env then reaches only the URLs a feed sent it to. Don't allow the storage host with a rule:
that opens every object on it. Never name a public registry (`registry.npmjs.org`, `pypi.org`)
there: GitLab redirects a package it lacks to one, so the env would pick the URL.

## In the project

The project's settings keep the feed's URL and no credential. Where a client sends nothing
without a login of its own, the env gives it a placeholder, which the gate replaces:

- uv with `authenticate = "always"` on the index (and pip and poetry) finds a netrc login. A
  keyring setup (`VssSessionToken@` in the URL) needs no keyring in the env.
- cargo, for a registry that requires authentication, gets a token from a credential provider
  the env sets; a real token in `CARGO_REGISTRIES_<NAME>_TOKEN` or `credentials.toml` wins.
- npm needs nothing: an `.npmrc` that reads its token or password from a variable works with the
  variable unset.

## When it fails

- 401 from the feed: the token lacks the scope above, has expired, or belongs to another
  account; `umpio vault status` shows whether the vault holds it.
- A self-hosted host times out: `private = true` is missing, or the network or VPN that reaches
  it is down here. A certificate error: `ca` is missing or names another CA.

# Several repositories in one env

An env's folder can have related repositories beside it, each at `/workspace/<name>` in the
env, so an agent sees them together and changes them in one session. Set them up from the
command line, from a file the team commits, or both.

## From the command line

```console
$ umpio init ~/dev/platform --repo ~/dev/api --repo acme/web
$ umpio repo add https://dev.azure.com/fabrikam/Infra/_git/infra --name infra --branch main
```

A folder is copied in on the first `up` and pulled back to it; a remote is cloned in the env
through the gate. The env's file keeps them as `[workspace.repos.<name>]`
([configuration](../configuration.md)).

## A virtual workspace

An env needn't have a folder of its own. `--virtual` makes one whose `/workspace` holds only
its repos, side by side, with nothing created on your machine:

```console
$ umpio init --virtual --name platform --repo ~/dev/api --repo acme/web
```

![A virtual workspace of two repos, opened in a terminal workspace where Claude Code adds a route](../casts/virtual-workspace.gif)

`/workspace` itself is never pulled, so work goes in a repo's folder. The env's own file is its
only config: there is no `umpio.toml` of the workspace. When an env's folder is a git
repository, its first `umpio repo add` gives the `--virtual` command instead of nesting a repo
inside it.

## From a launchpad

A launchpad is a repository that holds a `umpio.toml` listing the remotes, and usually a
`mise.toml` with the toolchains of every repo under it
([examples/launchpad](../examples/launchpad/)). A clone of it and `umpio init` give every
developer the same env:

```console
$ git clone https://github.com/acme/platform && cd platform && umpio init
```

Or with nothing on your machine: `umpio init acme/platform` clones the launchpad inside the
env, and its repos once you accept its `umpio.toml` there
([untrusted-repo.md](untrusted-repo.md)). What else the file may hold:
[team settings](../projects.md#team-settings-umpiotoml).

## Both

A local checkout replaces the launchpad's clone of the same name:

```console
$ umpio init --repo ~/dev/api
```

## Credentials

`umpio up` and `umpio repo add` ask what the env may do with each repo no credential covers:
fetch it if it is public, read it, or read and push, with a token. `umpio repo auth <repo>` asks
again.

- **GitHub:** a token reaches one owner's repos, so each owner gets a `[[credentials.github]]`.
  A classic token that reaches several owners can be one credential for them all, and then
  `gh pr create` reaches every repo.
- **Azure DevOps:** one `[credentials.azure_devops]`, whose PAT reaches the repos of several
  organizations.
- **Any other forge** (GitLab, Forgejo, Gitea, Bitbucket): a `[[credentials.git]]` per host.

Their keys, SSH remotes and pull requests: [git](../configuration.md#git).

## Moving files

Work leaves by `git push`, or `umpio pull` writes each repo copied from a host folder back to
that folder ([pulls](../projects.md#folders-and-remotes)). A cloned repo comes back only with
`umpio pull --repo <name>`, into the env's folder. In the env, the repos are listed in the
folder's `.git/info/exclude`, so a launchpad's `git status` stays clean.

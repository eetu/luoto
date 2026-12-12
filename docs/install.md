# Install details

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

| platform                                     | install                                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| macOS, Linux                                 | `curl -fsSL https://raw.githubusercontent.com/umpio/umpio/main/install.sh \| sh`                   |
| macOS, Linux (Homebrew)                      | `brew install umpio/tap/umpio`                                                                     |
| Linux, no script                             | a `.tar.gz` from [Releases](https://github.com/umpio/umpio/releases), checked against `SHA256SUMS` |
| from source                                  | `just link-dev`, then `umpio-dev setup --build` ([a source build](#a-source-build))                |
| Windows (Scoop; not yet verified end to end) | `scoop bucket add umpio https://github.com/umpio/scoop-umpio` then `scoop install umpio`           |

Then `umpio setup`, once.

The script installs into `~/.local/bin` without root, and checks the download against the
release's checksums and, with the GitHub CLI logged in, its build provenance. Every release
carries both: `gh attestation verify <file> --repo umpio/umpio` checks a download by hand. What
umpio itself downloads, and how its images are signed:
[SECURITY.md](../SECURITY.md#what-umpio-contacts).

## Runtimes

`umpio setup` runs envs on a container runtime you installed; it installs none.

| runtime                                                            | oldest |
| ------------------------------------------------------------------ | ------ |
| Apple's [`container`](https://github.com/apple/container/releases) | 1.7.1  |
| [podman](https://podman.io/docs/installation)                      | 5.2    |
| [Docker](https://docs.docker.com/engine/install/)                  | 28     |

Apple's needs macOS 26 or later on Apple silicon. With several installed, setup asks;
`umpio setup --runtime podman` (or `container`, `docker`) chooses without asking, and `--yes`
or a run without a terminal keeps the current one or takes the first. How they differ:
[Platforms](how-it-works.md#platforms).

## Upgrade

`umpio upgrade` updates a script or tarball install; Homebrew (`brew upgrade umpio`) and Scoop
(`scoop update umpio`) update their own. The next `umpio up` moves each env's gate and the vault
onto the new release, and `umpio up --recreate` its dev container too, keeping its volumes. What
changed: [CHANGELOG.md](../CHANGELOG.md).

## Uninstall

`umpio uninstall` lists what it removes and asks once: every env, the vault, the images, the
keychain entries, and umpio's config and data. The binary stays: `brew uninstall umpio`,
`scoop uninstall umpio`, or delete `~/.local/bin/umpio`.

## A source build

A source build runs as `umpio-dev`, an install of its own beside a release in the same VM, with
its own config, envs, vault and keychain entries; it never touches the release's envs
([CLAUDE.md](../CLAUDE.md#working-on-this-repo)). `just link-dev` links `umpio-dev` to the
checkout's debug build. [Moving envs](guides/moving-envs.md#from-a-source-build-to-the-release)
takes one to the release.

## Tab completion

Completion covers commands, flags, env names, agents, editors, presets, and folders and files
where a command takes one. Homebrew installs it; otherwise add one line to the shell's startup
file:

| shell      | line                                                                                                | file                                    |
| ---------- | --------------------------------------------------------------------------------------------------- | --------------------------------------- |
| fish       | `COMPLETE=fish umpio \| source`                                                                     | `~/.config/fish/completions/umpio.fish` |
| zsh        | `source <(COMPLETE=zsh umpio)`                                                                      | `~/.zshrc`                              |
| bash       | `source <(COMPLETE=bash umpio)`                                                                     | `~/.bashrc`                             |
| PowerShell | `$env:COMPLETE = "powershell"; umpio \| Out-String \| Invoke-Expression; Remove-Item Env:\COMPLETE` | `$PROFILE`                              |

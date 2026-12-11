# Install details

The overview is the [README](../README.md); step by step, the [guides](guides/README.md).

| platform                                     | install                                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| macOS, Linux                                 | `curl -fsSL https://raw.githubusercontent.com/umpio/umpio/main/install.sh \| sh`                   |
| macOS, Linux (Homebrew)                      | `brew install umpio/tap/umpio` (a full name trusts that formula only)                              |
| Linux, no script                             | a `.tar.gz` from [Releases](https://github.com/umpio/umpio/releases), checked against `SHA256SUMS` |
| from source                                  | `just link-dev`, then `umpio-dev setup --build` (a source build, below)                            |
| Windows (Scoop; not yet verified end to end) | `scoop bucket add umpio https://github.com/umpio/scoop-umpio` then `scoop install umpio`           |

Then `umpio setup`, once.

The script installs into `~/.local/bin` without root, checks the download against the
release's checksums and, with the GitHub CLI logged in, its build provenance. Every release
carries checksums and build provenance (`gh attestation verify <file> --repo umpio/umpio`); its
container images are signed and pinned by digest in the binary.

`umpio upgrade` updates a script or tarball install (Homebrew: `brew upgrade umpio`, Scoop:
`scoop update umpio`); `umpio upgrade --check` only says whether a newer one is out. After an
update, the next `umpio up` pulls the release's images, showing progress, and moves the env's
gate and the vault onto them; `umpio up --recreate` moves its dev container too, keeping its volumes.
Until that `up`, an env left running keeps the older release's helper in it: what needs the new
one says so, naming that `up`.
The images it replaced stay in the VM until `umpio prune` removes them (`up` says how much
they take).
What each release changed is in [CHANGELOG.md](../CHANGELOG.md).

`umpio setup` runs envs on a container runtime you installed, and installs none itself:

| runtime                                                            | oldest | an env's boundary                                         |
| ------------------------------------------------------------------ | ------ | --------------------------------------------------------- |
| Apple's [`container`](https://github.com/apple/container/releases) | 1.7.1  | every container is a VM of its own                        |
| [podman](https://podman.io/docs/installation)                      | 5.2    | a dedicated VM and gVisor (Linux: gVisor where installed) |
| [Docker](https://docs.docker.com/engine/install/)                  | 28     | Docker's VM, or on Linux this machine's kernel            |

Apple's runs on macOS 26 or later on Apple silicon. With one of them installed, setup uses
it; with several it asks, listing them in this order and starting at the one `config.toml`
names. `umpio setup --runtime container` (or `podman`, `docker`) chooses without asking, and
so do `--yes` and a run without a terminal, which keep the current runtime or take the first
in the list. With none, or one too old or not running, setup says what it found and stops.
For Apple's it starts the service (`container system start --enable-kernel-install`, whose
first start downloads its kernel) and pulls the release's images with `container image pull`.
A service that doesn't answer, as when one of its networks doesn't start, ends every command
with the network named; setup restarts it, after asking, since that stops its containers.
What differs between them: [Platforms](how-it-works.md#platforms).

`umpio uninstall` lists what it removes and asks once: every env's containers and volumes,
the vault, the images, the keychain entries, the config and data folders, and the VM
unless a source build uses it or anything else is in it. The binary stays:
`brew uninstall umpio`, `scoop uninstall umpio`, or delete `~/.local/bin/umpio`.

`umpio doctor --report` writes a file only you can read, for a bug report: versions, the
runtime and VM, doctor's checks, `config.toml`, each env's config and state, the background
watcher's log and the gates' and vault's recent lifecycle and error events, with secret
references, tokens, your home folder, user names and email addresses taken out. Host and
repository names stay, so read it before you share it.

umpio itself contacts only GitHub, for `umpio upgrade` (also with `--check`) and the install
script; `ghcr.io`, for its images (`umpio setup`, the first `up` after an update); the [model
servers](guides/model-servers.md) you add; the GitHub repository of a push you approve
(`sandbox request --push`), through your own git; and, with `umpio doctor --network`,
`1.1.1.1` and `example.com`, from a container. `umpio doctor` has each running env's gate look up a host its
rules already allow. All other traffic is your envs', as their policy allows.

A source build runs as `umpio-dev`, beside a release in the same VM: its config is in
`~/.config/umpio-dev`, its envs' containers are `umpio-dev-<env>`, it has a vault of its own,
keeps new keychain entries under `umpio-dev`, and serves `umpio ui` on port 47879;
`umpio-dev uninstall` removes only what it made, and `umpio-dev prune` only its superseded
builds and older build cache. Its tab completion calls `umpio-dev`;
`just link-dev` links that name to the checkout's debug build. `umpio-dev export -e web`, then
`umpio import web.umpio.tar`, moves its env `web` to the release
([docs/guides/moving-envs.md](guides/moving-envs.md)).

Tab completion covers commands, flags, env names, agents, editors and presets, and folders and
files where a command takes one. Homebrew installs it; otherwise add one line to your shell's
startup file:

| shell      | line                                                                                                | file                                    |
| ---------- | --------------------------------------------------------------------------------------------------- | --------------------------------------- |
| fish       | `COMPLETE=fish umpio \| source`                                                                     | `~/.config/fish/completions/umpio.fish` |
| zsh        | `source <(COMPLETE=zsh umpio)`                                                                      | `~/.zshrc`                              |
| bash       | `source <(COMPLETE=bash umpio)`                                                                     | `~/.bashrc`                             |
| PowerShell | `$env:COMPLETE = "powershell"; umpio \| Out-String \| Invoke-Expression; Remove-Item Env:\COMPLETE` | `$PROFILE`                              |

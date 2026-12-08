# Packaging (maintainers)

Maintainer-only. Release assets come from `.github/workflows/release.yaml`; `render.sh` turns
`homebrew/umpio.rb.tmpl` and `scoop/umpio.json.tmpl` into the formula and manifest.

## One-time setup

1. Create public repos `umpio/homebrew-tap` and `umpio/scoop-umpio`, each with a `main` branch
   (an initial commit with a README is enough). The workflow writes `Formula/umpio.rb` and
   `bucket/umpio.json`.
2. Create a fine-grained personal access token limited to those two repos with
   **Contents: read and write** (nothing else). Store it in this repo as secret `TAP_TOKEN`.
3. To enable the publish job, set this repo's variable `PUBLISH_PACKAGES` to `true`.
4. Images publish to `ghcr.io/umpio/umpio-*`. After the first push, set each package's
   visibility to public (GitHub: Packages > package settings) so users can pull anonymously.

Never create a repo at an old name (`eetu/luoto`, `eetu/homebrew-tap`, `eetu/scoop-luoto`):
GitHub redirects a moved repo's old URLs (clones, release downloads, raw files) only while no
repo holds that name. Keep `ghcr.io/eetu/luoto-*`: 0.8 releases pull them by digest.

## Cutting a release

1. Work for a release collects on a branch named for it (`0.2.0` or `release/0.2.0`), whose
   pull request is squash-merged: main has one commit per release. Before the bump, run the
   release review (the `release-review` workflow in `.claude/workflows/`) and add what this
   version writes under `cli/tests/fixtures/upgrade/X.Y.Z/`: env files (the reference example
   of `docs/configuration.md`, one `umpio init` makes, one per config area that changed),
   `global/config.toml` as `umpio setup` writes it, an export's `archive/` head, and `data/`
   (an env's state, base and pending pull) when their shape changed; every later version must
   load them. On that branch, bump `version` in the root
   `Cargo.toml`, and in `CHANGELOG.md` rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`,
   add `[X.Y.Z]: https://github.com/umpio/umpio/compare/vPREV...vX.Y.Z` to the links at the end
   and move `[Unreleased]`'s base to `vX.Y.Z`. Once the pull request is ready for review (a
   draft is neither checked nor shipped), CI's Release check holds the branch name,
   `Cargo.toml` and `CHANGELOG.md` to one version not yet tagged, and once CI passes, its Ship
   job squash-merges the pull request, tags `vX.Y.Z` and starts the release (and Pages). If Ship fails after the merge, `git tag vX.Y.Z`
   on main and `git push --tags` starts the release as well; the changelog section becomes its
   notes. A tag with a `-` suffix (`v0.2.0-beta.1`) becomes a GitHub prerelease, with its base
   version's notes, and isn't published to the tap or bucket.
2. The workflow builds the UI, five binaries, four multi-arch images (native arm64 runner),
   and creates the release with archives, `SHA256SUMS` and `images.json`.
3. Check:
   - release has five archives, `SHA256SUMS`, `images.json`;
   - `images.json` lists four `ghcr.io/umpio/umpio-*@sha256:` refs;
   - `gh attestation verify <archive> --repo umpio/umpio`;
   - `cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com
     --certificate-identity-regexp '^https://github.com/umpio/umpio/' <image@digest>`;
   - tap and bucket got a commit (when publishing is enabled).

## First manual release (no publish job)

Leave `PUBLISH_PACKAGES` unset and tag. Then, from a checkout:

```sh
gh release download vX.Y.Z -R umpio/umpio --pattern SHA256SUMS
packaging/render.sh X.Y.Z SHA256SUMS out umpio/umpio
```

Inspect `out/umpio.rb` and `out/umpio.json`, copy them to `Formula/umpio.rb` in the tap and
`bucket/umpio.json` in the bucket, and push. Try `brew install --formula ./out/umpio.rb`
before pushing.

## Installing

Users follow [Install](../README.md#install) in the README.

## Private repos

The repos are public. If they ever go private, Homebrew downloads of release assets need a
token, which is impractical for users; keep the release repo public.

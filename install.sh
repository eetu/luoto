#!/bin/sh
# Install umpio from a GitHub release: the build for this OS and CPU, checked against the
# release's SHA256SUMS and, when the GitHub CLI is logged in, its build provenance (that the
# repository's release workflow built it).
#
#   curl -fsSL https://raw.githubusercontent.com/umpio/umpio/main/install.sh | sh
#
# Run it again (or `umpio upgrade`) to update. UMPIO_VERSION=0.9.0 picks a release (default:
# the latest), UMPIO_INSTALL_DIR the directory (default: ~/.local/bin). UMPIO_GITHUB_URL serves
# GitHub's release paths from elsewhere (the tests' stub releases). Nothing runs as root.
# Windows: use Scoop (see the README).
set -eu

repo=umpio/umpio
github="${UMPIO_GITHUB_URL:-https://github.com}"
dir="${UMPIO_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*" >&2; }
die() {
  say "umpio install: $*"
  exit 1
}

case "$(uname -s)" in
  Darwin) os=apple-darwin ;;
  Linux) os=unknown-linux-gnu ;;
  *) die "no build for $(uname -s); on Windows use Scoop (see the README)" ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch=aarch64 ;;
  x86_64 | amd64) arch=x86_64 ;;
  *) die "no build for $(uname -m)" ;;
esac
target="$arch-$os"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ -n "${UMPIO_VERSION:-}" ]; then
  version="${UMPIO_VERSION#v}"
else
  # GitHub redirects the latest release to its tag's page.
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$github/$repo/releases/latest") ||
    die "cannot reach GitHub"
  case "$url" in
    */tag/v*) version="${url##*/tag/v}" ;;
    *) die "no release found" ;;
  esac
fi
case "$version" in
  "" | *[!0-9A-Za-z.+-]*) die "unexpected version '$version'" ;;
esac
name="umpio-$version-$target"

if [ "$("$dir/umpio" --version 2>/dev/null || true)" = "umpio $version" ]; then
  say "umpio $version is already installed in $dir"
else
  curl -fsSL -o "$tmp/SHA256SUMS" "$github/$repo/releases/download/v$version/SHA256SUMS" ||
    die "no release v$version"
  want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || die "no $target build in v$version"
  say "downloading umpio $version for $target"
  curl -fsSL -o "$tmp/$name.tar.gz" "$github/$repo/releases/download/v$version/$name.tar.gz" ||
    die "no $target build in v$version"
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$name.tar.gz" | awk '{ print $1 }')
  else
    got=$(shasum -a 256 "$tmp/$name.tar.gz" | awk '{ print $1 }')
  fi
  [ "$want" = "$got" ] || die "checksum mismatch for $name.tar.gz"
  say "checksum ok"

  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    gh attestation verify "$tmp/$name.tar.gz" --repo "$repo" >/dev/null 2>&1 ||
      die "build provenance check failed: not built by the release workflow of $repo"
    say "build provenance ok"
  else
    say "skipped the build provenance check (needs the GitHub CLI, logged in)"
  fi

  tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
  mkdir -p "$dir"
  # A rename replaces a running binary safely (`umpio upgrade` runs this script).
  install -m 755 "$tmp/$name/umpio" "$dir/.umpio.new"
  mv -f "$dir/.umpio.new" "$dir/umpio"
  say "installed umpio $version in $dir"
fi

# luoto -> umpio: the luoto binary here becomes a link, so its command runs umpio.
if [ -f "$dir/luoto" ] && [ ! -L "$dir/luoto" ] &&
  case "$("$dir/luoto" --version 2>/dev/null || true)" in "luoto "*) true ;; *) false ;; esac; then
  ln -sf umpio "$dir/.luoto.new"
  mv -f "$dir/.luoto.new" "$dir/luoto"
  say "luoto is now umpio: \`luoto\` in $dir runs it too"
fi
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH" ;;
esac
say "next: umpio setup"

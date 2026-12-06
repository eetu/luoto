#!/bin/sh
# Install luoto from a GitHub release: the build for this OS and CPU, checked against the
# release's SHA256SUMS and, when the GitHub CLI is logged in, its build provenance (that the
# release workflow of its repository built it). A release of umpio, luoto's next name,
# installs umpio, and a `luoto` already here becomes a link to it.
#
#   curl -fsSL https://raw.githubusercontent.com/eetu/luoto/main/install.sh | sh
#
# Run it again (or `luoto upgrade`) to update. LUOTO_VERSION=0.1.0 picks a release (default:
# the latest), LUOTO_INSTALL_DIR the directory (default: ~/.local/bin). LUOTO_GITHUB_URL serves
# GitHub's release paths from elsewhere (the tests' stub releases). Nothing runs as root.
# Windows: use Scoop (see the README).
set -eu

# Where releases are looked for, in order: the repository moves to umpio/umpio with the name.
repos="umpio/umpio eetu/luoto"
github="${LUOTO_GITHUB_URL:-https://github.com}"
dir="${LUOTO_INSTALL_DIR:-$HOME/.local/bin}"
product=luoto

say() { printf '%s\n' "$*" >&2; }
die() {
  say "$product install: $*"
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

# The release and its SHA256SUMS, from the first repository that has it.
find_release() {
  for r in $repos; do
    if [ -n "${LUOTO_VERSION:-}" ]; then
      v="${LUOTO_VERSION#v}"
    else
      # GitHub redirects the latest release to its tag's page.
      url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$github/$r/releases/latest" \
        2>"$tmp/curl.err") || continue
      case "$url" in
        */tag/v*) v="${url##*/tag/v}" ;;
        *) continue ;;
      esac
    fi
    case "$v" in
      "" | *[!0-9A-Za-z.+-]*) die "unexpected version '$v'" ;;
    esac
    if curl -fsSL -o "$tmp/SHA256SUMS" "$github/$r/releases/download/v$v/SHA256SUMS" \
      2>"$tmp/curl.err"; then
      repo=$r
      version=$v
      return 0
    fi
  done
  return 1
}
find_release || die "no release ${LUOTO_VERSION:+v${LUOTO_VERSION#v} }found ($(tail -n 1 "$tmp/curl.err" 2>/dev/null))"

# The archive the release lists for this target names the product it ships.
listed() { awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS"; }
for p in umpio luoto; do
  if [ -n "$(listed "$p-$version-$target.tar.gz")" ]; then
    product=$p
    break
  fi
done
name="$product-$version-$target"
want=$(listed "$name.tar.gz")
[ -n "$want" ] || die "no $target build in v$version"
# A build's provenance names its repository as it was named when it was built: the product's
# own first, then the other (a luoto build made after the move).
case "$product" in
  umpio) built_in="umpio/umpio eetu/luoto" ;;
  *) built_in="eetu/luoto umpio/umpio" ;;
esac

if [ "$("$dir/$product" --version 2>/dev/null || true)" = "$product $version" ]; then
  say "$product $version is already installed in $dir"
else
  say "downloading $product $version for $target"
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
    vouched=
    for r in $built_in; do
      if gh attestation verify "$tmp/$name.tar.gz" --repo "$r" >/dev/null 2>&1; then
        vouched=$r
        break
      fi
    done
    [ -n "$vouched" ] ||
      die "build provenance check failed: not built by the release workflow of ${built_in%% *}"
    say "build provenance ok ($vouched)"
  else
    say "skipped the build provenance check (needs the GitHub CLI, logged in)"
  fi

  tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
  mkdir -p "$dir"
  # A rename replaces a running binary safely (`luoto upgrade` runs this script).
  install -m 755 "$tmp/$name/$product" "$dir/.$product.new"
  mv -f "$dir/.$product.new" "$dir/$product"
  say "installed $product $version in $dir"
fi

# A luoto binary here becomes a link to the renamed product.
if [ "$product" != luoto ] && [ -f "$dir/luoto" ] && [ ! -L "$dir/luoto" ] &&
  case "$("$dir/luoto" --version 2>/dev/null || true)" in "luoto "*) true ;; *) false ;; esac; then
  ln -sf "$product" "$dir/.luoto.new"
  mv -f "$dir/.luoto.new" "$dir/luoto"
  say "luoto is now $product: \`luoto\` in $dir runs it too"
fi
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH" ;;
esac
say "next: $product setup"

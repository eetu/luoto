#!/bin/sh
# Builds libghostty-vt, the terminal emulator `sandbox pty` keeps each session's screen in,
# from its release tarballs (their checksums pinned here are the ones in Ghostty's signed
# SHA256SUMS) with a pinned Zig: a `zig` 0.17 on PATH, or on Linux the release from ziglang.org.
#
#   tools/libghostty.sh <prefix> [zig target, e.g. x86_64-linux-musl]
#
# Installs <prefix>/lib/libghostty-vt.a and <prefix>/include, which `tools`' build script links
# (LIBGHOSTTY_VT_DIR, or target/libghostty-vt). Upgrading: bump VT and both sums together.
set -eu

VT=1.0.2
VT_SUM=1dcafa8a3357f3a6bbf4f2696e61de611400c5469518716793dfffd35f008b3e
DEPS_SUM=c56156dbea82fdf71f13bf0d704cdf4393b6a04208d7f9691e0d7f60c7f9ca4d
ZIG=0.17.1
ZIG_X86_64=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ZIG_AARCH64=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795

prefix=${1:?usage: libghostty.sh <prefix> [zig target]}
target=${2:-}
case $prefix in /*) ;; *) prefix=$(pwd)/$prefix ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# Fetch $1 to $2 and stop unless it has the checksum $3.
fetch() {
  curl -fsSL --retry 3 "$1" -o "$2"
  got=$(sha256 "$2")
  [ "$got" = "$3" ] || { echo "libghostty.sh: $1 has checksum $got, not $3" >&2; exit 1; }
}

zig=zig
case $(zig version 2>/dev/null) in
0.17.*) ;;
*)
  [ "$(uname -s)" = Linux ] || { echo "libghostty.sh: needs Zig $ZIG on PATH" >&2; exit 1; }
  arch=$(uname -m)
  case $arch in
  x86_64) sum=$ZIG_X86_64 ;;
  aarch64 | arm64) arch=aarch64 sum=$ZIG_AARCH64 ;;
  *) echo "libghostty.sh: no Zig pinned for $arch" >&2; exit 1 ;;
  esac
  fetch "https://ziglang.org/download/$ZIG/zig-$arch-linux-$ZIG.tar.xz" "$work/zig.tar.xz" "$sum"
  tar -xJf "$work/zig.tar.xz" -C "$work"
  zig=$work/zig-$arch-linux-$ZIG/zig
  ;;
esac

base=https://release.files.ghostty.org/libghostty-vt/$VT
fetch "$base/libghostty-vt-$VT.tar.gz" "$work/vt.tar.gz" "$VT_SUM"
fetch "$base/libghostty-vt-$VT-deps.tar.gz" "$work/deps.tar.gz" "$DEPS_SUM"
tar -xzf "$work/vt.tar.gz" -C "$work"
tar -xzf "$work/deps.tar.gz" -C "$work"

# An empty cache of its own, as libghostty's packaging guide asks: the build reads only the
# dependency tarball.
cd "$work/libghostty-vt-$VT"
ZIG_GLOBAL_CACHE_DIR="$work/cache" "$zig" build \
  --prefix "$prefix" \
  --system "$work/libghostty-vt-$VT-deps" \
  -Doptimize=ReleaseFast \
  -Dcpu=baseline \
  ${target:+-Dtarget="$target"}
echo "libghostty-vt $VT in $prefix"

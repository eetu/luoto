#!/usr/bin/env bash
# Run by docs/casts/bin/umpio before a cast's `umpio setup`, which is the build of the clone of
# umpio the hello cast changes (~/demo/umpio): a source build, so the umpio-dev instance. It
# prints a new config folder for that setup (UMPIO_HOME): config.toml there is umpio-dev's own
# without its runtime and connection, which makes the setup a first one, and umpio-dev's own
# config is never written.
#
# It refuses unless the clone's build is of the version that made umpio-dev's vault: a setup by
# another version recreates the vault, and every env's secrets go with it.
set -eu

CAST=$HOME/demo
home=$CAST/.first-setup
real=${XDG_CONFIG_HOME:-$HOME/.config}/umpio-dev/config.toml
[ -e "$CAST/.umpio-cast" ] || { echo "$CAST is not a cast's folder" >&2; exit 1; }

ours=$("${CARGO_TARGET_DIR:?where the casts build}/debug/umpio" --version | awk '{print $2}')
rt=${UMPIO_RUNTIME:-$(sed -n 's/^runtime = "\(.*\)"$/\1/p' "$real")}
# umpio's VM, which needn't be podman's default.
conn=$(sed -n 's/^connection = "\(.*\)"$/\1/p' "$real")
vault=$("${rt:-podman}" ${conn:+--connection "$conn"} inspect umpio-dev-vault 2>/dev/null |
  grep -o '"umpio\.version"[ ]*:[ ]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
if [ "$ours" != "$vault" ]; then
  echo "the clone builds umpio $ours and umpio-dev's vault is of ${vault:-no version read}:" \
    "its setup would recreate the vault" >&2
  exit 1
fi

rm -rf "$home"
# With its home folder there, setup has none to announce.
mkdir -p "$home/config/home"
grep -v -e '^runtime = ' -e '^connection = ' "$real" >"$home/config/config.toml"
echo "$home"

#!/bin/sh
# Assembles the published site in a folder (default: target/site): the page's own files and
# what it shows from the rest of the repo, so no binary is in git twice.
set -eu
cd "$(dirname "$0")/.."
out="${1:-target/site}"
mkdir -p "$out"
cp -R site/og.png site/fonts "$out/"
cp docs/casts/hello.gif \
  docs/screenshots/install-request-light.gif docs/screenshots/install-request-dark.gif \
  frontend/static/favicon.svg "$out/"

# The stylesheet is named for its content: Pages lets a browser keep a file ten minutes, and a
# page that met the stylesheet before it would lay itself out wrong until then.
hash=$({ sha256sum 2>/dev/null || shasum -a 256; } <site/style.css | cut -c1-10)
rm -f "$out"/style*.css
cp site/style.css "$out/style.$hash.css"
for page in index.html 404.html mounts.html; do
  sed "s|style\.css\"|style.$hash.css\"|" "site/$page" >"$out/$page"
done

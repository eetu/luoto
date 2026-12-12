# Task runner. `just` with no args lists recipes.

yarn := "node " + (justfile_directory() / "frontend" / `awk '/^yarnPath:/{print $2}' frontend/.yarnrc.yml`)
# macOS and Windows: umpio's own VM (`umpio setup` creates it).
target := env_var_or_default("CARGO_TARGET_DIR", justfile_directory() / "target")
runtime := env_var_or_default("UMPIO_RUNTIME", if os() == "linux" { "podman" } else { "podman --connection umpio" })
# Apple's builder VM starts with 2 CPUs and 2 GB: every CPU and half the RAM (4-16 GB), as
# `umpio setup --build` gives it.
builder := if runtime == "container" { "--cpus " + num_cpus() + " --memory " + `m=$(( $(sysctl -n hw.memsize) / 2147483648 )); echo $(( m < 4 ? 4 : m > 16 ? 16 : m ))g` } else { "" }

default:
    @just --list

# Install frontend deps.
install:
    cd frontend && {{yarn}} install

# Build the UI bundle (embedded into the CLI binary).
ui-build:
    cd frontend && {{yarn}} build

# Build the UI, then the whole Rust workspace (release).
build: ui-build
    cargo build --release --workspace

# Install the CLI from this checkout.
install-cli: ui-build
    cargo install --path cli --locked

# A source build is the `umpio-dev` instance: its own config, vault and container names, beside
# an installed release in the same VM. Debug builds read the UI from frontend/dist.
# Link ~/.local/bin/umpio-dev to this checkout's debug build, so it runs the latest build.
link-dev:
    cargo build -p cli
    mkdir -p ~/.local/bin
    ln -sfn "{{target}}/debug/umpio" ~/.local/bin/umpio-dev

# Build the gate, vault, tools and base images where the CLI runs them.
images:
    {{runtime}} build {{builder}} -f Containerfile --target gate -t localhost/umpio-gate:dev .
    {{runtime}} build {{builder}} -f Containerfile --target vault -t localhost/umpio-vault:dev .
    {{runtime}} build {{builder}} -f Containerfile --target tools -t localhost/umpio-tools:dev .
    {{runtime}} build {{builder}} -f image/Containerfile -t localhost/umpio-base:dev image

# libghostty-vt, which the sandbox helper links on Linux (`tools/libghostty.sh`), into
# target/libghostty-vt where its build script looks. The images build their own.
libghostty:
    tools/libghostty.sh "{{justfile_directory()}}/target/libghostty-vt"

# UI development: the API on :7878 plus Vite with hot reload on :5173.
dev:
    #!/usr/bin/env bash
    set -euo pipefail
    pids=""
    cleanup() {
        trap - INT TERM EXIT
        for p in $pids; do
            pkill -P "$p" 2>/dev/null || true
            kill "$p" 2>/dev/null || true
        done
    }
    trap cleanup INT TERM EXIT
    cargo run -p cli -- ui --no-open --port 7878 &
    pids="$pids $!"
    ( cd frontend && exec {{yarn}} dev ) &
    pids="$pids $!"
    wait

lint:
    cd frontend && {{yarn}} lint
    cargo clippy --workspace --all-targets -- -D warnings

format:
    cd frontend && {{yarn}} format
    cargo fmt --all -- --check

test:
    cargo test --workspace

# Generate the UI's TypeScript types from the API's Rust types (`cargo test` checks them).
types:
    UMPIO_WRITE_TYPES=1 cargo test -p cli --test api_types

# Gate + vault integration tests (spawned binaries, local test upstreams).
it:
    cargo test -p integration -- --ignored --test-threads=1

# End to end, pull-on-stop, gRPC, shares, servers, an older config format and the UI's
# terminal: envs made and removed in this build's instance (`umpio-dev`). Needs a container
# runtime and `just images`.
e2e:
    cargo test -p cli --test pull_on_stop --test grpc --test shares --test mounts --test servers --test old_config --test terminal --test sudo -- --ignored --nocapture

# UI tests: the built SPA against fixtures of a real API (Playwright, headless Chromium).
test-ui:
    cd frontend && {{yarn}} test:ui

# The built UI in a real `umpio ui` (the debug build) on a stub runtime: the guard, the CSP and
# a terminal's socket, which `test-ui`'s mocks stand in for.
test-ui-live: ui-build
    cargo build -p cli
    cd frontend && UMPIO_BIN="{{target}}/debug/umpio" {{yarn}} test:live

# UI review: corner cases × settings, probed for UX problems, as a contact sheet (not a gate).
review-ui:
    cd frontend && {{yarn}} review

# The UI review, then Claude's reading of its screenshots in the sheet (needs ANTHROPIC_API_KEY).
review-ui-claude:
    -cd frontend && {{yarn}} review
    cd frontend && {{yarn}} review:claude

# Release downloads per version and platform, oldest first, as GitHub counts them (Homebrew,
# Scoop and install.sh all download the release's archive; upgrades count too). Each archive
# is fetched once minutes after it is published, not by the release workflow: that one is
# left out. GitHub keeps totals only, so an older release keeps counting after newer ones.
downloads:
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%-14s %-10s %5s %7s %7s %7s %7s %5s\n' \
      release date total mac-arm mac-x86 lin-arm lin-x86 win
    gh api repos/umpio/umpio/releases --paginate --jq '
      def n(p): [.assets[] | select(.name | test(p)) | [.download_count - 1, 0] | max] | add // 0;
      .[] | [.published_at, .tag_name, n("\\.(tar\\.gz|zip)$"), n("aarch64-apple"),
        n("x86_64-apple"), n("aarch64-unknown-linux"), n("x86_64-unknown-linux"), n("windows")]
      | @tsv' | sort |
      while IFS=$'\t' read -r at tag t a b c d w; do
        bar=$(printf "%${t}s" "" | sed 's/ /█/g')
        printf '%-14s %-10s %5s %7s %7s %7s %7s %5s  %s\n' \
          "$tag" "${at:0:10}" "$t" "$a" "$b" "$c" "$d" "$w" "$bar"
      done

# Terminal recordings in docs/casts, one GIF per tape (needs vhs, the runtime and `umpio-dev`
# set up with its ssh_config included, which `umpio open` attaches through; leaves nothing
# behind but the builds of $UMPIO_CAST_TARGET, by default a folder of the system's temporary
# ones). Their envs are `tz`, `pickle` and `platform`, run by the debug build; it refuses to
# run if umpio-dev has one of them already. Agents answer from docs/casts/canned.py. The
# hello cast gives a clone of this checkout, as committed and without its splash, the
# splash the checkout has. Arguments are the tapes to record (all by default):
# `just casts docs/casts/hello.tape`.
casts *tapes:
    #!/usr/bin/env bash
    set -euo pipefail
    # UMPIO_CAST_BIN=umpio records with an installed release (its images, `umpio-<env>` names).
    if [ -z "${UMPIO_CAST_BIN:-}" ]; then
        cargo build -p cli
        export UMPIO_CAST_BIN="$PWD/target/debug/umpio"
    fi
    # A full path: in the recording, docs/casts/bin/umpio (which runs this) is first on PATH.
    UMPIO_CAST_BIN=$(command -v "$UMPIO_CAST_BIN") || { echo "no $UMPIO_CAST_BIN" >&2; exit 1; }
    export UMPIO_CAST_BIN
    envs="tz pickle platform"
    export UMPIO_CAST_SRC="$PWD"
    export UMPIO_CAST_TARGET="${UMPIO_CAST_TARGET:-${TMPDIR:-/tmp}/umpio-cast-target}"
    for e in $envs; do
        if "$UMPIO_CAST_BIN" status -e "$e" >/dev/null 2>&1; then
            echo "$UMPIO_CAST_BIN has an env \`$e\`; remove it first" >&2
            exit 1
        fi
    done
    demo="$HOME/demo"
    if [ -e "$demo" ] && [ ! -e "$demo/.umpio-cast" ]; then
        echo "$demo exists; a cast makes its repos there, so move it first" >&2
        exit 1
    fi
    cleanup() {
        kill "$(cat "$demo/.umpio-cast" 2>/dev/null)" 2>/dev/null || true
        for e in $envs; do "$UMPIO_CAST_BIN" rm -e "$e" --yes >/dev/null 2>&1 || true; done
        if [ -e "$demo/.umpio-cast" ]; then rm -rf "$demo"; fi
    }
    trap cleanup EXIT
    # Stopped, it still cleans up.
    trap 'exit 130' INT TERM
    for tape in {{ if tapes == "" { "docs/casts/*.tape" } else { tapes } }}; do vhs "$tape"; done

# The docs' screenshots and the README's animation from a real env and `umpio ui` (needs the
# runtime and ffmpeg; leaves nothing behind). Arguments go to Playwright: `just shots -g tool`.
# The env is `demo` in a throwaway UMPIO_HOME, run by the debug build (the `umpio-dev` instance);
# it refuses to run if umpio-dev has an env `demo`, so its cleanup can't touch an env of yours. The
# dev vault is shared with your other dev envs: the vault shot is skipped unless it holds only
# the demo's dummy credential, which stays in its memory until `umpio-dev vault lock`.
shots *args: ui-build
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -p cli
    umpio="$PWD/target/debug/umpio"
    if "$umpio" status -e demo >/dev/null 2>&1; then
        echo "umpio-dev has an env \`demo\`; remove it first" >&2
        exit 1
    fi
    real_config="$HOME/.config/umpio-dev"
    [ -f "$real_config/config.toml" ] || real_config="$HOME/.config/umpio"
    [ -n "${UMPIO_HOME:-}" ] && real_config="$UMPIO_HOME/config"
    export UMPIO_HOME="$(mktemp -d)"
    # The runtime settings (umpio's VM, gVisor) come from your setup; nothing else does.
    mkdir -p "$UMPIO_HOME/config"
    cp "$real_config/config.toml" "$UMPIO_HOME/config/" 2>/dev/null || true
    cleanup() {
        kill "${ui:-}" 2>/dev/null && wait "${ui:-}" 2>/dev/null || true
        "$umpio" rm -e demo --yes >/dev/null 2>&1 || true
        rm -rf "$UMPIO_HOME"
    }
    trap cleanup EXIT
    # A dummy credential for the vault scene: the gate injects it on httpbin.org.
    export UMPIO_DEMO_TOKEN=demo-not-a-secret
    "$umpio" init "$UMPIO_HOME/demo" --yes --no-up
    printf '\n[credentials.custom.demo]\nhost = "httpbin.org"\nsecret = "env:UMPIO_DEMO_TOKEN"\n' \
        >>"$UMPIO_HOME/config/envs/demo.toml"
    "$umpio" up -e demo
    "$umpio" ui --port 7900 --no-open >"$UMPIO_HOME/ui.log" 2>&1 &
    ui=$!
    for _ in $(seq 60); do grep -q 'token=' "$UMPIO_HOME/ui.log" && break; sleep 0.5; done
    export UMPIO_UI_URL="$(grep -o 'http://[^ ]*#token=[0-9a-f]*' "$UMPIO_HOME/ui.log" | head -1)"
    export UMPIO_BIN="$umpio" UMPIO_SHOT_ENV=demo
    mkdir -p docs/screenshots
    cd frontend && {{yarn}} shots {{args}}

# A Claude Code session serves the folder too while it runs (`nib-local` in .mcp.json). The two
# variants differ only in colours: an edit to one goes in the other too.
# The README's logo in nib, an SVG editor, at http://127.0.0.1:3062/.
logo:
    npx -y @anarkisti/nib@^0.2.2 serve docs/logo

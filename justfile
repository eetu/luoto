# luoto task runner. `just` with no args lists recipes.

yarn := "node " + (justfile_directory() / "frontend" / `awk '/^yarnPath:/{print $2}' frontend/.yarnrc.yml`)
# macOS and Windows: luoto's own VM (`luoto setup` creates it).
target := env_var_or_default("CARGO_TARGET_DIR", justfile_directory() / "target")
runtime := env_var_or_default("LUOTO_RUNTIME", if os() == "linux" { "podman" } else { "podman --connection luoto" })
# Apple's builder VM starts with 2 CPUs and 2 GB: every CPU and half the RAM (4-16 GB), as
# `luoto setup --build` gives it.
builder := if runtime == "container" { "--cpus " + num_cpus() + " --memory " + `m=$(( $(sysctl -n hw.memsize) / 2147483648 )); echo $(( m < 4 ? 4 : m > 16 ? 16 : m ))g` } else { "" }

default:
    @just --list

# Install frontend deps.
install:
    cd frontend && {{yarn}} install

# Build the UI bundle (embedded into the luoto binary).
ui-build:
    cd frontend && {{yarn}} build

# Build the UI, then the whole Rust workspace (release).
build: ui-build
    cargo build --release --workspace

# Install the luoto CLI from this checkout.
install-cli: ui-build
    cargo install --path cli --locked

# A source build is the `luoto-dev` instance: its own config, vault and container names, beside
# an installed release in the same VM. Debug builds read the UI from frontend/dist.
# Link ~/.local/bin/luoto-dev to this checkout's debug build, so it runs the latest build.
link-dev:
    cargo build -p luoto
    mkdir -p ~/.local/bin
    ln -sfn "{{target}}/debug/luoto" ~/.local/bin/luoto-dev

# Build the gate, vault, tools and base images where luoto runs them.
images:
    {{runtime}} build {{builder}} -f Containerfile --target gate -t localhost/luoto-gate:dev .
    {{runtime}} build {{builder}} -f Containerfile --target vault -t localhost/luoto-vault:dev .
    {{runtime}} build {{builder}} -f Containerfile --target tools -t localhost/luoto-tools:dev .
    {{runtime}} build {{builder}} -f image/Containerfile -t localhost/luoto-base:dev image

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
    cargo run -p luoto -- ui --no-open --port 7878 &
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
    LUOTO_WRITE_TYPES=1 cargo test -p luoto --test api_types

# Gate + vault integration tests (spawned binaries, local test upstreams).
it:
    cargo test -p luoto-integration -- --ignored --test-threads=1

# End to end, pull-on-stop, gRPC, shares, servers, an older config format and the UI's
# terminal: envs made and removed in this build's instance (`luoto-dev`). Needs a container
# runtime and `just images`.
e2e:
    cargo test -p luoto --test pull_on_stop --test grpc --test shares --test servers --test old_config --test terminal --test sudo -- --ignored --nocapture

# UI tests: the built SPA against fixtures of a real API (Playwright, headless Chromium).
test-ui:
    cd frontend && {{yarn}} test:ui

# The built UI in a real `luoto ui` (the debug build) on a stub runtime: the guard, the CSP and
# a terminal's socket, which `test-ui`'s mocks stand in for.
test-ui-live: ui-build
    cargo build -p luoto
    cd frontend && LUOTO_BIN="{{target}}/debug/luoto" {{yarn}} test:live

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
    gh api repos/eetu/luoto/releases --paginate --jq '
      def n(p): [.assets[] | select(.name | test(p)) | [.download_count - 1, 0] | max] | add // 0;
      .[] | [.published_at, .tag_name, n("\\.(tar\\.gz|zip)$"), n("aarch64-apple"),
        n("x86_64-apple"), n("aarch64-unknown-linux"), n("x86_64-unknown-linux"), n("windows")]
      | @tsv' | sort |
      while IFS=$'\t' read -r at tag t a b c d w; do
        bar=$(printf "%${t}s" "" | sed 's/ /█/g')
        printf '%-14s %-10s %5s %7s %7s %7s %7s %5s  %s\n' \
          "$tag" "${at:0:10}" "$t" "$a" "$b" "$c" "$d" "$w" "$bar"
      done

# Terminal recordings in docs/casts, one GIF per tape (needs vhs, the runtime and `luoto-dev`
# set up with its ssh_config included, which `luoto open` attaches through; leaves nothing
# behind but the builds of $LUOTO_CAST_TARGET, by default a folder of the system's temporary
# ones). Their envs are `tz`, `luoto` and `platform`, run by the debug build; it refuses to
# run if luoto-dev has one of them already. Agents answer from docs/casts/canned.py. The
# hello cast gives a clone of this checkout, as committed and without its splash, the
# splash the checkout has.
casts:
    #!/usr/bin/env bash
    set -euo pipefail
    # LUOTO_CAST_BIN=luoto records with an installed release (its images, `luoto-<env>` names).
    if [ -z "${LUOTO_CAST_BIN:-}" ]; then
        cargo build -p luoto
        export LUOTO_CAST_BIN="$PWD/target/debug/luoto"
    fi
    # A full path: in the recording, docs/casts/bin/luoto (which runs this) is first on PATH.
    LUOTO_CAST_BIN=$(command -v "$LUOTO_CAST_BIN") || { echo "no $LUOTO_CAST_BIN" >&2; exit 1; }
    export LUOTO_CAST_BIN
    envs="tz luoto platform"
    export LUOTO_CAST_SRC="$PWD"
    export LUOTO_CAST_TARGET="${LUOTO_CAST_TARGET:-${TMPDIR:-/tmp}/luoto-cast-target}"
    for e in $envs; do
        if "$LUOTO_CAST_BIN" status -e "$e" >/dev/null 2>&1; then
            echo "$LUOTO_CAST_BIN has an env \`$e\`; remove it first" >&2
            exit 1
        fi
    done
    demo="$HOME/demo"
    if [ -e "$demo" ] && [ ! -e "$demo/.luoto-cast" ]; then
        echo "$demo exists; a cast makes its repos there, so move it first" >&2
        exit 1
    fi
    cleanup() {
        kill "$(cat "$demo/.luoto-cast" 2>/dev/null)" 2>/dev/null || true
        for e in $envs; do "$LUOTO_CAST_BIN" rm -e "$e" --yes >/dev/null 2>&1 || true; done
        if [ -e "$demo/.luoto-cast" ]; then rm -rf "$demo"; fi
    }
    trap cleanup EXIT
    # Stopped, it still cleans up.
    trap 'exit 130' INT TERM
    for tape in docs/casts/*.tape; do vhs "$tape"; done

# The docs' screenshots and the README's animation from a real env and `luoto ui` (needs the
# runtime and ffmpeg; leaves nothing behind). Arguments go to Playwright: `just shots -g tool`.
# The env is `demo` in a throwaway LUOTO_HOME, run by the debug build (the `luoto-dev` instance);
# it refuses to run if luoto-dev has an env `demo`, so its cleanup can't touch an env of yours. The
# dev vault is shared with your other dev envs: the vault shot is skipped unless it holds only
# the demo's dummy credential, which stays in its memory until `luoto-dev vault lock`.
shots *args: ui-build
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -p luoto
    luoto="$PWD/target/debug/luoto"
    if "$luoto" status -e demo >/dev/null 2>&1; then
        echo "luoto-dev has an env \`demo\`; remove it first" >&2
        exit 1
    fi
    real_config="$HOME/.config/luoto-dev"
    [ -f "$real_config/config.toml" ] || real_config="$HOME/.config/luoto"
    [ -n "${LUOTO_HOME:-}" ] && real_config="$LUOTO_HOME/config"
    export LUOTO_HOME="$(mktemp -d)"
    # The runtime settings (luoto's VM, gVisor) come from your setup; nothing else does.
    mkdir -p "$LUOTO_HOME/config"
    cp "$real_config/config.toml" "$LUOTO_HOME/config/" 2>/dev/null || true
    cleanup() {
        kill "${ui:-}" 2>/dev/null && wait "${ui:-}" 2>/dev/null || true
        "$luoto" rm -e demo --yes >/dev/null 2>&1 || true
        rm -rf "$LUOTO_HOME"
    }
    trap cleanup EXIT
    # A dummy credential for the vault scene: the gate injects it on httpbin.org.
    export LUOTO_DEMO_TOKEN=demo-not-a-secret
    "$luoto" init "$LUOTO_HOME/demo" --yes --no-up
    printf '\n[credentials.custom.demo]\nhost = "httpbin.org"\nsecret = "env:LUOTO_DEMO_TOKEN"\n' \
        >>"$LUOTO_HOME/config/envs/demo.toml"
    "$luoto" up -e demo
    "$luoto" ui --port 7900 --no-open >"$LUOTO_HOME/ui.log" 2>&1 &
    ui=$!
    for _ in $(seq 60); do grep -q 'token=' "$LUOTO_HOME/ui.log" && break; sleep 0.5; done
    export LUOTO_UI_URL="$(grep -o 'http://[^ ]*#token=[0-9a-f]*' "$LUOTO_HOME/ui.log" | head -1)"
    export LUOTO_BIN="$luoto" LUOTO_SHOT_ENV=demo
    mkdir -p docs/screenshots
    cd frontend && {{yarn}} shots {{args}}

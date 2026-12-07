//! The move from luoto as the first commands after the upgrade make it: the built binary (a
//! source build, so luoto's folders are `luoto-dev`'s) in a home holding luoto's folders,
//! against a stub runtime holding what luoto made. Goes with `cli/src/from_luoto.rs` at 0.10.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const UMPIO: &str = env!("CARGO_BIN_EXE_umpio");

/// A runtime holding objects as files, `objs/<kind>/<name>` holding the env and role labels
/// luoto gave it; every call is appended to `calls`, and a copy from a volume named in
/// `fail-copy` fails.
const STUB: &str = r#"#!/bin/sh
here=$(dirname "$0")
objs="$here/objs"
echo "$*" >> "$here/calls"
names() { [ -d "$objs/$1" ] && ls "$objs/$1"; return 0; }
labels() {
  kind=$1; shift
  for n in "$@"; do
    [ -e "$objs/$kind/$n" ] || { echo "Error: no such object: $n" >&2; exit 1; }
    printf '%s\t%s\n' "$n" "$(cat "$objs/$kind/$n")"
  done
}
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  ps) names container ;;
  rm) rm -f "$objs/container/$3" ;;
  run)
    for a in "$@"; do case "$a" in *:/from:ro) from=${a%%:*} ;; esac; done
    if [ -n "$from" ] && grep -qx "$from" "$here/fail-copy" 2>/dev/null; then
      echo "no space left on device" >&2; exit 1
    fi ;;
  container)
    [ "$2" = inspect ] || exit 0
    fmt=$4; shift 4
    case "$fmt" in
      *Labels*) labels container "$@" ;;
      *) for n in "$@"; do [ -e "$objs/container/$n" ] || exit 1; echo exited; done ;;
    esac ;;
  network|volume)
    kind=$1
    case "$2" in
      ls) names "$kind" ;;
      rm) rm "$objs/$kind/$3" || exit 1 ;;
      create)
        eval n=\${$#}; mkdir -p "$objs/$kind"; printf '\t\n' > "$objs/$kind/$n" ;;
      inspect)
        if [ "$3" = --format ]; then shift 4; labels "$kind" "$@"
        else [ -e "$objs/$kind/$3" ] || exit 1; fi ;;
    esac ;;
  inspect) echo "Error: No such object" >&2; exit 1 ;;
esac
exit 0
"#;

/// A home as luoto left it: its folders, and in the runtime what it made.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let h = Home { dir };
        let bin = h.bin();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("docker"), STUB).unwrap();
        std::fs::set_permissions(bin.join("docker"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let config = h.config("luoto-dev");
        std::fs::create_dir_all(config.join("envs")).unwrap();
        std::fs::write(
            config.join("config.toml"),
            format!(
                "version = 3\nruntime = \"{}\"\n",
                bin.join("docker").display()
            ),
        )
        .unwrap();
        std::fs::create_dir_all(h.data("luoto-dev")).unwrap();
        h
    }

    fn bin(&self) -> PathBuf {
        self.dir.path().join("bin")
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn config(&self, inst: &str) -> PathBuf {
        self.home().join(".config").join(inst)
    }

    fn data(&self, inst: &str) -> PathBuf {
        self.home().join(".local/share").join(inst)
    }

    /// Env `env` as luoto made it: its file, its dev and gate containers, networks and volumes.
    fn luoto_env(&self, env: &str) {
        std::fs::write(
            self.config("luoto-dev")
                .join("envs")
                .join(format!("{env}.toml")),
            "version = 3\npresets = [\"debian\"]\n",
        )
        .unwrap();
        let base = format!("luoto-dev-{env}");
        for (kind, name, role) in [
            ("container", base.clone(), "dev"),
            ("container", format!("{base}-gate"), "gate"),
            ("network", base.clone(), "net"),
            ("network", format!("{base}-out"), "net"),
            ("volume", format!("{base}-tools"), "tools"),
            ("volume", format!("{base}-gate"), "gate"),
            ("volume", format!("{base}-work"), "work"),
            ("volume", format!("{base}-home"), "home"),
        ] {
            self.object(kind, &name, &format!("{env}\t{role}"));
        }
    }

    fn object(&self, kind: &str, name: &str, labels: &str) {
        let dir = self.bin().join("objs").join(kind);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), labels).unwrap();
    }

    fn has(&self, kind: &str, name: &str) -> bool {
        self.bin().join("objs").join(kind).join(name).exists()
    }

    /// The runtime calls made so far, and forgotten.
    fn calls(&self) -> Vec<String> {
        let file = self.bin().join("calls");
        let calls = std::fs::read_to_string(&file).unwrap_or_default();
        let _ = std::fs::remove_file(file);
        calls.lines().map(String::from).collect()
    }

    /// The record of what is left to move.
    fn record(&self) -> serde_json::Value {
        let file = self.data("umpio-dev").join("from-luoto.json");
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    }

    /// `umpio <args>` in this home, as the user runs it: no home of its own.
    fn run(&self, args: &[&str]) -> (i32, String) {
        self.run_with(args, &[])
    }

    /// [`Home::run`] with these variables set.
    fn run_with(&self, args: &[&str], vars: &[(&str, &Path)]) -> (i32, String) {
        let out = Command::new(UMPIO)
            .args(args)
            .current_dir(self.dir.path())
            .env("HOME", self.home())
            .env("NO_COLOR", "1")
            .env_remove(shared::env_var!("HOME"))
            .env_remove("LUOTO_HOME")
            .env_remove(shared::env_var!("RUNTIME"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("LUOTO_TRACE")
            .envs(vars.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), flat(&text))
    }
}

/// `text` with each run of whitespace one space: what a line says, wherever it wrapped.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_link_to(link: &Path, to: &Path) -> bool {
    std::fs::read_link(link).is_ok_and(|t| t == to)
}

#[test]
fn the_first_command_moves_luotos_folders_and_envs_past_what_a_watcher_left() {
    let h = Home::new();
    h.luoto_env("web");
    h.object("container", "luoto-dev-vault", "\tvault");
    // Started once, as luoto 0.8.5 kept it.
    let state = h.data("luoto-dev").join("envs/web");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/upgrade/0.8.5/data/envs/web/state.json"),
        state.join("state.json"),
    )
    .unwrap();
    // luoto's watcher handed over to umpio's, which ran before any command.
    let leftovers = h.data("umpio-dev");
    std::fs::create_dir_all(&leftovers).unwrap();
    for f in ["watch.lock", "events.db", "forwards.json"] {
        std::fs::write(leftovers.join(f), "").unwrap();
    }

    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("luoto is now umpio"), "{out}");
    assert!(out.contains("moving env `web`"), "{out}");
    assert!(h.config("umpio-dev").join("envs/web.toml").is_file());
    assert!(is_link_to(&h.config("luoto-dev"), &h.config("umpio-dev")));
    assert!(is_link_to(&h.data("luoto-dev"), &h.data("umpio-dev")));

    let calls = h.calls();
    let at = |needle: &str| {
        calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("no call with {needle}:\n{}", calls.join("\n")))
    };
    // Each volume but the tools one is copied before luoto's goes.
    for v in ["gate", "work", "home"] {
        let copy = at(&format!("luoto-dev-web-{v}:/from:ro"));
        assert!(calls[copy].contains(&format!("umpio-dev-web-{v}:/to")));
        assert!(copy < at(&format!("volume rm luoto-dev-web-{v}")));
        assert!(h.has("volume", &format!("umpio-dev-web-{v}")));
    }
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("luoto-dev-web-tools:/from"))
    );
    for (kind, name) in [
        ("container", "luoto-dev-web"),
        ("container", "luoto-dev-vault"),
        ("network", "luoto-dev-web-out"),
        ("volume", "luoto-dev-web-tools"),
    ] {
        assert!(!h.has(kind, name), "{name} stayed");
    }
    let r = h.record();
    assert_eq!(r["envs"], serde_json::json!([]));
    assert_eq!(r["moved"], serde_json::json!(["web"]));
    assert_eq!(r["rest"], false);
    // A saved connection to luoto's host reaches the env, and checks the key pinned for it.
    let ssh = std::fs::read_to_string(h.config("umpio-dev").join("ssh_config")).unwrap();
    assert!(
        ssh.contains("Host umpio-dev-web luoto-dev-web\n  HostKeyAlias umpio-dev-web\n"),
        "{ssh}"
    );

    // Said once.
    let (_, again) = h.run(&["list"]);
    assert!(!again.contains("luoto is now"), "{again}");
}

#[test]
fn an_env_whose_copy_fails_stays_luotos_and_refuses_up_while_the_others_move() {
    let h = Home::new();
    h.luoto_env("api");
    h.luoto_env("web");
    // Its volumes copy in name order (gate, home, work): the last one fails.
    std::fs::write(h.bin().join("fail-copy"), "luoto-dev-api-work\n").unwrap();

    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("env `api` is still luoto's") && out.contains("no space left on device"),
        "{out}"
    );
    assert!(!h.has("volume", "luoto-dev-web-work"));
    assert!(h.has("volume", "luoto-dev-api-work") && h.has("volume", "luoto-dev-api-home"));
    // The copy cut short frees what it took.
    assert!(!h.has("volume", "umpio-dev-api-work") && h.has("volume", "umpio-dev-api-home"));
    let r = h.record();
    assert_eq!(r["envs"], serde_json::json!(["api"]));
    assert_eq!(r["moved"], serde_json::json!(["web"]));

    // A start would make its volumes anew, empty: it is refused.
    let (code, out) = h.run(&["up", "-e", "api"]);
    assert_ne!(code, 0, "{out}");
    assert!(
        out.contains("env `api` is still under luoto's names"),
        "{out}"
    );

    // Once the copy can finish, the next command moves it, copying only what didn't finish.
    std::fs::remove_file(h.bin().join("fail-copy")).unwrap();
    h.calls();
    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    let calls = h.calls();
    let copied = |v: &str| calls.iter().any(|c| c.contains(&format!("{v}:/from")));
    assert!(copied("luoto-dev-api-work"));
    assert!(!copied("luoto-dev-api-gate") && !copied("luoto-dev-api-home"));
    assert!(!h.has("volume", "luoto-dev-api-work"));
    assert_eq!(h.record()["moved"], serde_json::json!(["api", "web"]));
}

#[test]
fn a_copy_whose_source_is_gone_replaces_nothing() {
    let h = Home::new();
    h.luoto_env("web");
    // Another command removed it after this one listed it: as good as listed and gone.
    std::fs::write(
        h.bin().join("docker-wrap"),
        "#!/bin/sh\n[ \"$1 $2\" = \"volume inspect\" ] && [ \"$3\" = luoto-dev-web-home ] \
         && exit 1\nexec \"$(dirname \"$0\")/docker\" \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(
        h.bin().join("docker-wrap"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let config = h.config("luoto-dev").join("config.toml");
    std::fs::write(
        &config,
        format!(
            "version = 3\nruntime = \"{}\"\n",
            h.bin().join("docker-wrap").display()
        ),
    )
    .unwrap();

    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("luoto-dev-web-home is gone"), "{out}");
    assert!(!h.has("volume", "umpio-dev-web-home"));
    assert!(h.has("volume", "luoto-dev-web-work"));
    assert_eq!(h.record()["envs"], serde_json::json!(["web"]));
}

#[test]
fn a_move_cut_short_after_the_config_is_finished_by_the_next_command() {
    let h = Home::new();
    h.luoto_env("web");
    // The record first, then the config folder moved; the data folder's move failed.
    std::fs::write(
        h.data("luoto-dev").join("from-luoto.json"),
        r#"{"envs":["web"],"rest":true,"untold":true}"#,
    )
    .unwrap();
    std::fs::rename(h.config("luoto-dev"), h.config("umpio-dev")).unwrap();
    std::os::unix::fs::symlink(h.config("umpio-dev"), h.config("luoto-dev")).unwrap();

    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    assert!(is_link_to(&h.data("luoto-dev"), &h.data("umpio-dev")));
    assert!(out.contains("moving env `web`"), "{out}");
    assert_eq!(h.record()["moved"], serde_json::json!(["web"]));
}

#[test]
fn folders_of_umpios_own_keep_luotos_where_they_are() {
    let h = Home::new();
    h.luoto_env("web");
    std::fs::create_dir_all(h.config("umpio-dev")).unwrap();
    std::fs::write(
        h.config("umpio-dev").join("config.toml"),
        format!(
            "version = 3\nruntime = \"{}\"\n",
            h.bin().join("docker").display()
        ),
    )
    .unwrap();

    let (code, out) = h.run(&["list"]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("luoto is now"), "{out}");
    assert!(h.config("luoto-dev").join("envs/web.toml").is_file());
    assert!(h.has("volume", "luoto-dev-web-work"));
}

#[test]
fn a_suggestion_for_a_teams_luoto_toml_is_written_as_umpio_toml_beside_it() {
    let h = Home::new();
    let dir = h.home().join("web");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("luoto.toml"), "ports = [5173]\n").unwrap();
    std::fs::write(
        h.config("luoto-dev").join("envs/web.toml"),
        format!(
            "version = 3\npresets = [\"debian\"]\n[workspace]\ndir = '{}'\n",
            dir.display()
        ),
    )
    .unwrap();
    let dir = dir.canonicalize().unwrap();
    let (ours, theirs) = (dir.join("umpio.toml"), dir.join("luoto.toml"));

    let (code, out) = h.run(&["project", "suggest", "-e", "web", "--write"]);
    assert_ne!(code, 0, "{out}");
    assert!(
        out.contains(&format!("against {}:", theirs.display())),
        "{out}"
    );
    assert!(out.contains("read in place of"), "{out}");

    let (code, out) = h.run(&["project", "suggest", "-e", "web", "--write", "--overwrite"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("wrote {}", ours.display())), "{out}");
    assert!(std::fs::read_to_string(ours).unwrap().contains("debian"));
    assert_eq!(std::fs::read_to_string(theirs).unwrap(), "ports = [5173]\n");
}

#[test]
fn luotos_variables_still_name_a_home_and_trace() {
    let h = Home::new();
    h.luoto_env("web");
    let own = h.dir.path().join("own");
    std::fs::create_dir_all(own.join("config/envs")).unwrap();
    std::fs::write(
        own.join("config/config.toml"),
        format!(
            "version = 3\nruntime = \"{}\"\n",
            h.bin().join("docker").display()
        ),
    )
    .unwrap();
    std::fs::write(own.join("config/envs/solo.toml"), "version = 3\n").unwrap();

    let (code, out) = h.run_with(
        &["list"],
        &[("LUOTO_HOME", &own), ("LUOTO_TRACE", Path::new("1"))],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("solo") && !out.contains("web"), "{out}");
    // Each runtime call, timed.
    assert!(out.contains("s] ps -a"), "{out}");
    // A home of its own moves nothing of luoto's.
    assert!(h.config("luoto-dev").join("envs/web.toml").is_file());
    assert!(!h.config("umpio-dev").exists());
}

#[test]
fn uninstall_before_the_move_removes_what_luoto_made_too() {
    let h = Home::new();
    h.luoto_env("web");
    h.object("container", "luoto-dev-vault", "\tvault");

    let (code, out) = h.run(&["uninstall", "--yes"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("luoto-dev-web"), "{out}");
    for (kind, name) in [
        ("container", "luoto-dev-web"),
        ("container", "luoto-dev-vault"),
        ("network", "luoto-dev-web"),
        ("volume", "luoto-dev-web-work"),
    ] {
        assert!(!h.has(kind, name), "{name} stayed:\n{out}");
    }
    assert!(!h.calls().iter().any(|c| c.contains(":/from:ro")));
}

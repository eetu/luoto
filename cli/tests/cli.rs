//! luoto's command line as a person uses it, without a container runtime: each test runs the
//! built binary in a home of its own (`HOME`, `LUOTO_HOME`) against a stub runtime that has no
//! containers, so it runs on every CI machine. What it holds for every command it runs:
//! output fits 80 columns, an error names the command that fixes it, and what a command
//! writes loads again.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LUOTO: &str = env!("CARGO_BIN_EXE_luoto");

/// A runtime with no containers, images or volumes: what luoto asks of it answers "none".
const STUB: &str = r#"#!/bin/sh
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  ps) ;;
  inspect|image|volume|network|container)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
  *) ;;
esac
exit 0
"#;

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// `text` with each run of whitespace one space: what a line says, wherever it wrapped.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A home of its own with luoto's config naming the stub runtime.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join("docker");
        std::fs::write(&stub, STUB).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = dir.path().join("luoto/config");
        std::fs::create_dir_all(config.join("envs")).unwrap();
        std::fs::write(
            config.join("config.toml"),
            format!("version = 2\nruntime = \"{}\"\n", stub.display()),
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("home")).unwrap();
        Home { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home").canonicalize().unwrap()
    }

    fn env_file(&self, env: &str) -> PathBuf {
        self.dir
            .path()
            .join(format!("luoto/config/envs/{env}.toml"))
    }

    fn write_env(&self, env: &str, text: &str) {
        std::fs::write(self.env_file(env), text).unwrap();
    }

    fn read_env(&self, env: &str) -> String {
        std::fs::read_to_string(self.env_file(env)).unwrap()
    }

    /// `luoto <args>` here, its output checked against the rules every command keeps.
    fn run(&self, args: &[&str]) -> Out {
        let out = Command::new(LUOTO)
            .args(args)
            .current_dir(self.home())
            .env("HOME", self.home())
            .env("LUOTO_HOME", self.dir.path().join("luoto"))
            .env("NO_COLOR", "1")
            .env_remove("LUOTO_RUNTIME")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        fits(args, &out.all());
        if out.code != 0
            && let Some(error) = out.stderr.split("luoto: ").nth(1)
        {
            assert!(
                error.contains("`luoto ") || error.contains("`--"),
                "luoto {args:?}: an error without the command that fixes it:\n{error}"
            );
        }
        out
    }

    fn ok(&self, args: &[&str]) -> Out {
        let out = self.run(args);
        assert_eq!(out.code, 0, "luoto {args:?}:\n{}", out.all());
        out
    }
}

/// Every line within 80 columns (`NO_COLOR`, so no escapes count), but where one word (a long
/// path) can't fit at the line's indent wherever it breaks.
fn fits(args: &[&str], text: &str) {
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let unbreakable = line
            .split_whitespace()
            .any(|w| indent + w.chars().count() > 70);
        assert!(
            line.chars().count() <= 80 || unbreakable,
            "luoto {args:?}: a line past 80 columns:\n{line}"
        );
    }
}

const ENV: &str = "version = 2\npresets = [\"debian\"]\n";

#[test]
fn a_server_is_added_listed_and_removed_and_the_file_loads_each_time() {
    let h = Home::new();
    h.write_env("web", ENV);
    let added = h.ok(&[
        "server",
        "add",
        "-e",
        "web",
        "http://localhost:9000",
        "--name",
        "ocr",
        "--path",
        "/v1/**",
        "--token",
        "env:OCR_TOKEN",
        "--param",
        "key",
        "--ws",
    ]);
    for want in [
        "server ocr",
        "remove it",
        "luoto server rm -e web ocr",
        "?key=",
    ] {
        assert!(
            flat(&added.stdout).contains(want),
            "{want}:\n{}",
            added.stdout
        );
    }
    assert!(h.read_env("web").contains("[servers.ocr]"));
    let listed = h.ok(&["server", "-e", "web"]);
    assert!(
        listed.stdout.contains("ocr http://localhost:9000"),
        "{}",
        listed.stdout
    );
    h.ok(&["server", "rm", "-e", "web", "ocr"]);
    assert!(!h.read_env("web").contains("[servers.ocr]"));
    assert!(
        h.ok(&["server", "-e", "web"])
            .stdout
            .contains("calls no server")
    );
}

#[test]
fn a_server_that_cant_work_leaves_the_file_as_it_was() {
    let h = Home::new();
    let env = format!("{ENV}\n[credentials.openai]\napi_key = \"env:KEY\"\n");
    h.write_env("web", &env);
    let refused = h.run(&[
        "server",
        "add",
        "-e",
        "web",
        "https://api.openai.com",
        "--api",
        "openai",
        "--token",
        "env:T",
    ]);
    assert_eq!(refused.code, 1, "{}", refused.all());
    assert!(
        refused.stderr.contains("api.openai.com"),
        "{}",
        refused.stderr
    );
    assert_eq!(h.read_env("web"), env);
}

#[test]
fn a_share_of_a_folder_is_added_listed_and_removed() {
    let h = Home::new();
    h.write_env("web", ENV);
    std::fs::create_dir_all(h.home().join("data")).unwrap();
    let added = h.ok(&["share", "add", "-e", "web", "./data"]);
    for want in ["share data", "/shares/data", "luoto share rm -e web data"] {
        assert!(
            flat(&added.stdout).contains(want),
            "{want}:\n{}",
            added.stdout
        );
    }
    let written = h.read_env("web");
    let folder = h.home().join("data");
    assert!(
        written.contains(&format!("from = \"{}\"", folder.display())),
        "{written}"
    );
    let listed = h.ok(&["share", "-e", "web"]);
    assert!(
        flat(&listed.stdout).contains("isn't running (`luoto up -e web`)"),
        "{}",
        listed.stdout
    );
    let sync = h.run(&["share", "sync", "-e", "web"]);
    assert_eq!(sync.code, 1, "{}", sync.all());
    assert!(sync.stderr.contains("`luoto up -e web`"), "{}", sync.stderr);
    h.ok(&["share", "rm", "-e", "web", "data"]);
    assert!(!h.read_env("web").contains("[shares.data]"));
}

#[test]
fn a_share_refuses_a_key_folder_and_home_itself() {
    let h = Home::new();
    h.write_env("web", ENV);
    std::fs::create_dir_all(h.home().join(".ssh")).unwrap();
    for folder in ["./.ssh", "~"] {
        let refused = h.run(&["share", "add", "-e", "web", folder, "--name", "x"]);
        assert_eq!(refused.code, 1, "{folder}: {}", refused.all());
    }
    assert_eq!(h.read_env("web"), ENV);
}

#[test]
fn status_text_and_json_name_the_same_shares_and_servers() {
    let h = Home::new();
    h.write_env("api", ENV);
    std::fs::create_dir_all(h.home().join("data")).unwrap();
    h.write_env(
        "web",
        &format!(
            "{ENV}\n[servers.ocr]\nurl = \"http://localhost:9000\"\n\n[shares.code]\nfrom = \
             \"api\"\n\n[shares.data]\nfrom = \"{}\"\n",
            h.home().join("data").display()
        ),
    );
    let text = h.ok(&["status", "-e", "web"]).stdout;
    let json: serde_json::Value =
        serde_json::from_str(&h.ok(&["status", "-e", "web", "--json"]).stdout).unwrap();
    let shares = json["shares"].as_array().expect("shares in --json");
    assert_eq!(shares.len(), 2, "{json}");
    for s in shares {
        let line = format!(
            "{} from {}",
            s["name"].as_str().unwrap(),
            s["from"].as_str().unwrap()
        );
        assert!(flat(&text).contains(&line), "{line} in the text:\n{text}");
    }
    let servers = json["servers"].as_array().expect("servers in --json");
    assert_eq!(servers.len(), 1);
    assert!(text.contains("ocr http://localhost:9000"), "{text}");
}

#[test]
fn an_older_file_is_said_once_and_a_save_says_only_that_it_was_rewritten() {
    let h = Home::new();
    let old = "[model_servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n\n\
               [shares]\ndata = \"/srv/data\"\n";
    h.write_env("old", old);
    let status = h.ok(&["status", "-e", "old"]);
    assert_eq!(
        status.stderr.matches("read as 2").count(),
        1,
        "{}",
        status.stderr
    );
    assert_eq!(h.read_env("old"), old, "loading writes nothing");
    let saved = h.ok(&[
        "server",
        "add",
        "-e",
        "old",
        "http://localhost:9000",
        "--name",
        "n",
    ]);
    assert!(
        saved.stderr.contains("is now config format 2"),
        "{}",
        saved.stderr
    );
    assert!(!saved.stderr.contains("read as 2"), "{}", saved.stderr);
    let now = h.read_env("old");
    assert!(
        now.contains("[servers.m]") && now.contains("data = { from = "),
        "{now}"
    );
    assert!(h.env_file("old").with_extension("toml.v1").exists());
}

#[test]
fn a_name_the_env_lacks_names_the_command_that_lists_them() {
    let h = Home::new();
    h.write_env("web", ENV);
    for args in [
        ["server", "rm", "-e", "web", "nope"],
        ["share", "rm", "-e", "web", "nope"],
    ] {
        let out = h.run(&args);
        assert_eq!(out.code, 1, "{args:?}: {}", out.all());
    }
    let none = h.run(&["status", "-e", "missing"]);
    assert_eq!(none.code, 1);
    assert!(none.stderr.contains("`luoto list`"), "{}", none.stderr);
}

/// What `path` holds, for a failing assertion.
#[allow(dead_code)]
fn show(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

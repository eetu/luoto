//! The command line as a person uses it, without a container runtime: each test runs the
//! built binary in a home of its own (`HOME`, `UMPIO_HOME`) against a stub runtime that has no
//! containers, so it runs on every CI machine. What it holds for every command it runs:
//! output fits 80 columns, an error names the command that fixes it, and what a command
//! writes loads again.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

const UMPIO: &str = env!("CARGO_BIN_EXE_umpio");

/// A runtime with no containers, images or volumes: what the CLI asks of it answers "none".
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

/// A home of its own with a config naming the stub runtime.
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
        let config = dir.path().join("umpio/config");
        std::fs::create_dir_all(config.join("envs")).unwrap();
        std::fs::write(
            config.join("config.toml"),
            format!("version = 3\nruntime = \"{}\"\n", stub.display()),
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
            .join(format!("umpio/config/envs/{env}.toml"))
    }

    fn write_env(&self, env: &str, text: &str) {
        std::fs::write(self.env_file(env), text).unwrap();
    }

    fn read_env(&self, env: &str) -> String {
        std::fs::read_to_string(self.env_file(env)).unwrap()
    }

    /// `umpio <args>` in this home, without a terminal.
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(UMPIO);
        c.args(args)
            .current_dir(self.home())
            .env("HOME", self.home())
            .env(shared::env_var!("HOME"), self.dir.path().join("umpio"))
            .env("NO_COLOR", "1")
            .env_remove(shared::env_var!("RUNTIME"))
            .stdin(Stdio::null());
        c
    }

    /// `umpio <args>` here, its output checked against the rules every command keeps.
    fn run(&self, args: &[&str]) -> Out {
        self.run_with(args, &[])
    }

    /// [`Home::run`] with these variables set.
    fn run_with(&self, args: &[&str], vars: &[(&str, &str)]) -> Out {
        let out = self
            .command(args)
            .envs(vars.iter().copied())
            .output()
            .unwrap();
        let out = Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        fits(args, &out.all());
        if out.code != 0
            && let Some(error) = out.stderr.split("umpio: ").nth(1)
        {
            // A source build names itself `umpio-dev` where it repeats the command given.
            assert!(
                error.contains("`umpio ") || error.contains("`umpio-dev ") || error.contains("`--"),
                "umpio {args:?}: an error without the command that fixes it:\n{error}"
            );
        }
        out
    }

    /// `umpio ui` here, on a free port, until dropped.
    fn ui(&self) -> Ui {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let errors = self.dir.path().join("ui.err");
        let mut child = self
            .command(&["ui", "--port", &port.to_string(), "--no-open"])
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&errors).unwrap())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        // It prints its link once it listens.
        let token = loop {
            let Some(line) = out.next().map(Result::unwrap) else {
                panic!("umpio ui ended before its link:\n{}", show(&errors));
            };
            if let Some((_, t)) = line.split_once("#token=") {
                break t.trim().to_string();
            }
        };
        Ui {
            child,
            _out: out,
            port,
            token,
        }
    }

    fn ok(&self, args: &[&str]) -> Out {
        let out = self.run(args);
        assert_eq!(out.code, 0, "umpio {args:?}:\n{}", out.all());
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
            "umpio {args:?}: a line past 80 columns:\n{line}"
        );
    }
}

/// A running `umpio ui`, stopped when dropped.
struct Ui {
    child: Child,
    /// Its output, kept open for what it prints after the link.
    _out: Lines<BufReader<ChildStdout>>,
    port: u16,
    token: String,
}

impl Ui {
    /// `method path` from the page's own origin, `body` as JSON, with the token if `token`:
    /// the status and the body.
    fn send(&self, method: &str, path: &str, token: bool, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        let port = self.port;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: \
             http://127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: \
             application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if token {
            req.push_str(&format!("Authorization: Bearer {}\r\n", self.token));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let status = resp
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or_else(|| panic!("no status in {resp:?}"));
        let body = resp.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        (status, body.to_string())
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const ENV: &str = "version = 3\npresets = [\"debian\"]\n";

#[test]
fn a_runtime_that_doesnt_answer_is_an_error_not_containers_that_arent_there() {
    let h = Home::new();
    h.write_env("web", ENV);
    let down = "#!/bin/sh\n[ \"$1\" = --version ] && { echo \"Docker version 27.0.0\"; exit 0; }\n\
                echo 'Cannot connect to the Docker daemon' >&2\nexit 1\n";
    std::fs::write(h.dir.path().join("bin/docker"), down).unwrap();
    for args in [&["list"][..], &["status", "-e", "web"], &["requests"]] {
        let out = h.run(args);
        assert_eq!(out.code, 1, "umpio {args:?}:\n{}", out.all());
        let said = flat(&out.stderr);
        assert!(
            said.contains("didn't list umpio's containers") && said.contains("Cannot connect"),
            "umpio {args:?}:\n{}",
            out.all()
        );
    }
}

#[test]
fn list_says_what_an_env_sets_itself_under_it_and_json_keeps_it_whole() {
    let h = Home::new();
    let digest = "3c".repeat(32);
    let remote = "https://github.com/acme-corporation/platform-api-service.git";
    h.write_env("plain", ENV);
    h.write_env(
        "pinned",
        &format!("version = 3\nimage = \"ghcr.io/acme/dev@sha256:{digest}\"\n"),
    );
    h.write_env(
        "cloned",
        &format!("version = 3\n[workspace]\nurl = \"{remote}\"\n"),
    );
    h.write_env("broken", "not toml\n");
    // `run` checks that every line fits 80 columns.
    let list = h.ok(&["list"]).stdout;
    let lines: Vec<&str> = list.lines().collect();
    let at = |env: &str| {
        lines
            .iter()
            .position(|l| l.starts_with(&format!("{env} ")))
            .unwrap_or_else(|| panic!("no {env}:\n{list}"))
    };
    let under = |env: &str| -> Vec<&str> {
        lines[at(env) + 1..]
            .iter()
            .take_while(|l| l.starts_with(' '))
            .copied()
            .collect()
    };
    assert_eq!(under("plain"), ["  presets  debian"], "{list}");
    assert_eq!(
        under("pinned"),
        [format!(
            "  image    ghcr.io/acme/dev@sha256:{}…",
            &digest[..12]
        )],
        "{list}"
    );
    assert_eq!(under("cloned"), [format!("  from     {remote}")], "{list}");
    assert!(lines[at("broken")].ends_with("(invalid config)"), "{list}");

    let json: serde_json::Value = serde_json::from_str(&h.ok(&["list", "--json"]).stdout).unwrap();
    let image = |env: &str| {
        json.as_array()
            .unwrap()
            .iter()
            .find(|e| e["env"] == env)
            .unwrap_or_else(|| panic!("no {env}: {json}"))["image"]
            .clone()
    };
    assert_eq!(image("pinned"), format!("ghcr.io/acme/dev@sha256:{digest}"));
    assert_eq!(image("broken"), "(invalid config)");
}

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
        "umpio server rm -e web ocr",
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
    for want in ["share data", "/shares/data", "umpio share rm -e web data"] {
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
        flat(&listed.stdout).contains("isn't running (`umpio up -e web`)"),
        "{}",
        listed.stdout
    );
    let sync = h.run(&["share", "sync", "-e", "web"]);
    assert_eq!(sync.code, 1, "{}", sync.all());
    assert!(
        flat(&sync.stderr).contains("env `web` is not running: `umpio up -e web` starts it"),
        "{}",
        sync.stderr
    );
    h.ok(&["share", "rm", "-e", "web", "data"]);
    assert!(!h.read_env("web").contains("[shares.data]"));
}

#[test]
fn a_folder_is_mounted_with_a_note_and_another_env_never_is() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.write_env("api", ENV);
    std::fs::create_dir_all(h.home().join("data")).unwrap();
    let env = h.run(&["share", "add", "-e", "web", "api", "--mount"]);
    assert_eq!(env.code, 1, "{}", env.all());
    assert!(
        flat(&env.stderr).contains("never mounted (`umpio share add -e web api`)"),
        "{}",
        env.stderr
    );
    assert_eq!(h.read_env("web"), ENV);
    let added = h.ok(&["share", "add", "-e", "web", "./data", "--mount"]);
    let said = flat(&added.all());
    for want in [
        "both ways: web reads and writes the folder itself",
        "lands what it writes unreviewed",
        "the same command without `--mount`",
    ] {
        assert!(said.contains(want), "{want}:\n{said}");
    }
    assert!(h.read_env("web").contains("mount = true"));
    let listed = h.ok(&["share", "-e", "web"]);
    assert!(
        flat(&listed.stdout).contains("not mounted: the env isn't running"),
        "{}",
        listed.stdout
    );
    let sync = flat(&h.ok(&["share", "sync", "-e", "web"]).stdout);
    assert!(
        sync.contains("share `data` is mounted") && !sync.contains("list share"),
        "{sync}"
    );
    let help = flat(&h.ok(&["share", "add", "--help"]).stdout);
    assert!(!help.contains("podman"), "{help}");
}

/// A runtime whose dev container is there, stopped, made before the env's first mount: podman
/// and Docker print `<no value>` for a label a container lacks.
const UNMOUNTED_STUB: &str = r#"#!/bin/sh
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  container) [ "$2" = inspect ] && printf 'exited\t<no value>\n' ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

#[test]
fn a_mount_into_a_dev_container_made_before_mounts_names_the_recreate() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.stub(UNMOUNTED_STUB);
    std::fs::create_dir_all(h.home().join("data")).unwrap();
    let added = flat(
        &h.ok(&["share", "add", "-e", "web", "./data", "--mount"])
            .stdout,
    );
    assert!(
        added.contains("mounted after `umpio up -e web --recreate`"),
        "{added}"
    );
}

#[cfg(unix)]
#[test]
fn init_mounts_a_folder_with_a_note_and_leaves_nothing_to_pull() {
    let h = Home::new();
    let dir = h.home().join("site");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("README.md"), "site\n").unwrap();
    let shown = dir.display().to_string();
    let made = h.ok(&["init", &shown, "--mount", "--yes", "--no-up"]);
    let said = flat(&made.stdout);
    for want in [
        "the env reads and writes this folder at /workspace",
        "lands here unreviewed",
        "(without --mount)",
    ] {
        assert!(said.contains(want), "{want}:\n{said}");
    }
    assert!(h.read_env("site").contains("mount = true"));
    let status = flat(&h.ok(&["status", "-e", "site"]).stdout);
    assert!(
        status.contains("at /workspace: not mounted: the env isn't running"),
        "{status}"
    );
    let pull = flat(&h.ok(&["pull", "-e", "site"]).stdout);
    assert!(pull.contains("what it writes is there already"), "{pull}");
    // JSON's strings don't wrap.
    let json = h
        .command(&["status", "-e", "site", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let mount = json["workspace"]["mount"].as_str().unwrap_or_default();
    assert!(mount.starts_with("not mounted"), "{json}");
    let on_stop = h.run(&["pull", "-e", "site", "--on-stop", "on"]);
    assert_eq!(on_stop.code, 1, "{}", on_stop.all());
    assert!(!h.read_env("site").contains("pull_on_stop"));
    // Beside it a folder is a share of its own, and a remote is never mounted.
    std::fs::create_dir_all(h.home().join("lib")).unwrap();
    let repo = h.run(&["repo", "add", "-e", "site", "./lib"]);
    assert_eq!(repo.code, 1, "{}", repo.all());
    assert!(
        flat(&repo.stderr).contains("`umpio share add -e site --mount ./lib`"),
        "{}",
        repo.stderr
    );
    assert!(!h.read_env("site").contains("lib"));
    let remote = h.run(&["init", "acme/web", "--mount", "--yes", "--no-up"]);
    assert_eq!(remote.code, 1, "{}", remote.all());
    assert!(!h.env_file("web").exists());
}

#[cfg(unix)]
#[test]
fn init_never_mounts_a_folder_an_env_copies_nor_a_folder_repo_beside_one() {
    let h = Home::new();
    let dir = h.home().join("site");
    std::fs::create_dir_all(&dir).unwrap();
    let shown = dir.display().to_string();
    h.ok(&["init", &shown, "--yes", "--no-up"]);
    let before = h.read_env("site");
    let again = h.run(&["init", &shown, "--mount", "--yes", "--no-up"]);
    assert_eq!(again.code, 1, "{}", again.all());
    let said = flat(&again.stderr);
    for want in [
        "`umpio pull -e site`",
        "`umpio rm -e site`",
        "`umpio init --mount`",
    ] {
        assert!(said.contains(want), "{want}: {said}");
    }
    assert_eq!(h.read_env("site"), before);

    let blog = h.home().join("blog");
    std::fs::create_dir_all(&blog).unwrap();
    std::fs::create_dir_all(h.home().join("lib")).unwrap();
    let blog = blog.display().to_string();
    let repo = h.run(&[
        "init", &blog, "--mount", "--repo", "./lib", "--yes", "--no-up",
    ]);
    assert_eq!(repo.code, 1, "{}", repo.all());
    assert!(
        flat(&repo.stderr).contains("`umpio share add -e blog --mount ./lib`"),
        "{}",
        repo.stderr
    );
    assert!(!h.env_file("blog").exists());
}

#[cfg(unix)]
#[test]
fn init_mounts_neither_home_nor_a_folder_inside_a_key_folder() {
    let h = Home::new();
    std::fs::create_dir_all(h.home().join(".ssh")).unwrap();
    std::fs::create_dir_all(h.home().join("dev")).unwrap();
    std::os::unix::fs::symlink(h.home().join(".ssh"), h.home().join("dev/keys")).unwrap();
    let home = h.home().display().to_string();
    let inside = h.home().join(".ssh/new").display().to_string();
    let linked = h.home().join("dev/keys/new").display().to_string();
    for (folder, name) in [(&home, "home"), (&inside, "new"), (&linked, "new")] {
        let refused = h.run(&["init", folder, "--mount", "--yes", "--no-up"]);
        assert_eq!(refused.code, 1, "{folder}: {}", refused.all());
        assert!(
            flat(&refused.stderr).contains("`umpio init <another folder> --mount`"),
            "{folder}: {}",
            refused.stderr
        );
        assert!(!h.env_file(name).exists(), "{folder}");
    }
    assert!(!h.home().join(".ssh/new").exists());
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
fn sudo_is_turned_off_and_on_by_its_own_command_and_status_says_so() {
    let h = Home::new();
    h.write_env("web", ENV);
    let status = |h: &Home| {
        let text = h.ok(&["status", "-e", "web"]).stdout;
        let json: serde_json::Value =
            serde_json::from_str(&h.ok(&["status", "-e", "web", "--json"]).stdout).unwrap();
        (text, json["sudo"].as_bool().expect("sudo in --json"))
    };
    let (text, on) = status(&h);
    assert!(on && text.contains("sudo"), "{text}");

    let off = h.ok(&["sudo", "off", "-e", "web"]).stdout;
    assert!(off.contains("env `web` has sudo off"), "{off}");
    assert!(off.contains("umpio sudo on -e web"), "{off}");
    assert!(h.read_env("web").contains("sudo = false"));
    let (text, on) = status(&h);
    assert!(!on && text.contains("off: no root for its user"), "{text}");

    // With nothing under it off, `on` is the default and the key goes.
    let on = h.ok(&["sudo", "on", "-e", "web"]).stdout;
    assert!(on.contains("env `web` has sudo"), "{on}");
    assert!(!h.read_env("web").contains("sudo"), "{}", h.read_env("web"));

    // Under config.toml's `false`, `on` is written to win over it.
    let global = h.dir.path().join("umpio/config/config.toml");
    let text = std::fs::read_to_string(&global).unwrap();
    std::fs::write(&global, format!("{text}sudo = false\n")).unwrap();
    assert!(!status(&h).1);
    h.ok(&["sudo", "on", "-e", "web"]);
    assert!(h.read_env("web").contains("sudo = true"));
    assert!(status(&h).1);
}

/// A runtime whose containers are there, stopped, a dev container's `umpio.sudo` label read from
/// the file `sudo-label` beside it (none: made with sudo, as podman prints a label it lacks).
const MADE_STUB: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  container)
    [ "$2" = inspect ] || exit 0
    case "$4" in
      *umpio.sudo*) printf 'exited\t%s\n' "$(cat "$here/sudo-label" 2>/dev/null)" ;;
      *) echo exited ;;
    esac ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

impl Home {
    /// `script` as the runtime.
    fn stub(&self, script: &str) {
        let docker = self.dir.path().join("bin/docker");
        std::fs::write(&docker, script).unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Accept `text` as env `env`'s umpio.toml, as a review would.
    fn accept_project(&self, env: &str, text: &str) {
        let state = self.dir.path().join("umpio/data/envs").join(env);
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("project.toml"), text).unwrap();
    }
}

#[test]
fn a_container_made_the_other_way_is_named_for_a_recreate_in_both_directions() {
    let h = Home::new();
    let e = "the-team-api-gateway-with-a-long-name";
    h.write_env(e, ENV);
    h.stub(MADE_STUB);
    let label = |v: &str| std::fs::write(h.dir.path().join("bin/sudo-label"), v).unwrap();
    let recreate = format!("umpio up -e {e} --recreate");
    let status = |h: &Home| {
        let text = flat(&h.ok(&["status", "-e", e]).stdout);
        let json: serde_json::Value =
            serde_json::from_str(&h.ok(&["status", "-e", e, "--json"]).stdout).unwrap();
        (text, json["sudo_needs_recreate"].as_bool().unwrap())
    };

    // Made with sudo: turning it off names the recreate, and status says so until then.
    let off = flat(&h.ok(&["sudo", "off", "-e", e]).stdout);
    assert!(off.contains(&format!("applies {recreate}")), "{off}");
    let (text, needs) = status(&h);
    assert!(
        needs && text.contains(&format!("after `{recreate}`")),
        "{text}"
    );

    // Made without it: off is what it has, on is what it needs a recreate for.
    label("off");
    assert!(!flat(&h.ok(&["sudo", "off", "-e", e]).stdout).contains("applies"));
    assert!(!status(&h).1);
    let on = flat(&h.ok(&["sudo", "on", "-e", e]).stdout);
    assert!(on.contains(&format!("applies {recreate}")), "{on}");
    assert!(status(&h).1);
}

#[test]
fn init_with_no_sudo_turns_it_off_for_the_env_a_folder_already_has() {
    let h = Home::new();
    let dir = h.home().join("web");
    std::fs::create_dir_all(&dir).unwrap();
    h.write_env(
        "web",
        &format!("{ENV}[workspace]\ndir = '{}'\n", dir.display()),
    );
    let dir = dir.display().to_string();
    let out = flat(
        &h.ok(&["init", &dir, "--no-sudo", "--yes", "--no-up"])
            .stdout,
    );
    assert!(out.contains("env `web` has sudo off"), "{out}");
    assert!(
        h.read_env("web").contains("sudo = false"),
        "{}",
        h.read_env("web")
    );
    // Off already: nothing to say.
    let again = h
        .ok(&["init", &dir, "--no-sudo", "--yes", "--no-up"])
        .stdout;
    assert!(!again.contains("sudo off"), "{again}");
}

#[test]
fn sudo_on_is_written_over_a_umpio_toml_that_turns_it_off() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.accept_project("web", "sudo = false\n");
    let sudo = |h: &Home| {
        let json: serde_json::Value =
            serde_json::from_str(&h.ok(&["status", "-e", "web", "--json"]).stdout).unwrap();
        json["sudo"].as_bool().unwrap()
    };
    assert!(!sudo(&h));
    h.ok(&["sudo", "on", "-e", "web"]);
    assert!(
        h.read_env("web").contains("sudo = true"),
        "{}",
        h.read_env("web")
    );
    assert!(sudo(&h));
}

#[test]
fn an_envs_own_drops_leave_out_what_config_toml_and_its_umpio_toml_give() {
    let h = Home::new();
    let global = h.dir.path().join("umpio/config/config.toml");
    let text = std::fs::read_to_string(&global).unwrap();
    std::fs::write(
        &global,
        format!(
            "{text}\n[install]\npackages = [\"jq\", \"ripgrep\"]\n[install.tools]\nnode = \"22\"\n"
        ),
    )
    .unwrap();
    h.accept_project(
        "web",
        "presets = [\"npm\"]\nagents = [\"codex\", \"claude\"]\n[install.tools]\njava = \"21\"\n",
    );
    h.write_env(
        "web",
        "version = 3\npresets = [\"debian\", \"-npm\"]\nagents = [\"-codex\"]\n\n\
         [install]\npackages = [\"-jq\"]\n[install.tools]\npython = \"3.12\"\n",
    );
    let installs: serde_json::Value =
        serde_json::from_str(&h.ok(&["installs", "-e", "web", "--json"]).stdout).unwrap();
    let packages: Vec<&str> = installs["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(packages, ["ripgrep"], "{installs}");
    // Each toolchain says which layer asks for it.
    let from = |tool: &str| {
        installs["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap_or_else(|| panic!("no {tool}: {installs}"))["from"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(from("python"), "this env");
    assert_eq!(from("java"), "umpio.toml");
    assert_eq!(from("node"), "config.toml");
    let text = flat(&h.ok(&["installs", "-e", "web"]).stdout);
    assert!(text.contains("umpio.toml"), "{text}");
    let status = h.ok(&["status", "-e", "web"]).stdout;
    assert!(
        status.contains("preset:debian") && !status.contains("preset:npm"),
        "{status}"
    );

    // `agent rm` of an agent the team's file gives writes its drop.
    let agents = h.ok(&["agent", "list", "-e", "web"]).stdout;
    assert!(
        agents.contains("claude") && !agents.contains("codex"),
        "{agents}"
    );
    let rm = flat(&h.ok(&["agent", "rm", "claude", "-e", "web"]).stdout);
    assert!(
        rm.contains("drops `claude`") && rm.contains("umpio agent add claude -e web"),
        "{rm}"
    );
    assert!(
        h.read_env("web").contains("\"-claude\""),
        "{}",
        h.read_env("web")
    );
    let agents = h.ok(&["agent", "list", "-e", "web"]).stdout;
    assert!(agents.contains("has no agents"), "{agents}");

    // `config show --origin` says where each came from, and what the env's file drops.
    let shown = flat(&h.ok(&["config", "show", "-e", "web", "--origin"]).stdout);
    for line in [
        "debian (env file)",
        "npm (umpio.toml, dropped)",
        "ripgrep (config.toml)",
        "jq (config.toml, dropped)",
        "claude (umpio.toml, dropped)",
    ] {
        assert!(shown.contains(line), "{line} in:\n{shown}");
    }
    let json: serde_json::Value =
        serde_json::from_str(&h.ok(&["config", "show", "-e", "web", "--json"]).stdout).unwrap();
    let npm = json
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "presets" && r["value"] == "npm")
        .expect("npm in --json");
    assert_eq!(
        (&npm["from"], &npm["dropped"]),
        (&"project".into(), &true.into())
    );
}

#[test]
fn agent_rm_of_an_agent_its_own_file_and_umpio_toml_both_give_drops_it() {
    let h = Home::new();
    h.accept_project("web", "agents = [\"claude\"]\n");
    h.write_env("web", "version = 3\nagents = [\"claude\"]\n");
    let rm = flat(&h.ok(&["agent", "rm", "claude", "-e", "web"]).stdout);
    assert!(
        rm.contains("drops `claude`, which its umpio.toml gives")
            && rm.contains("umpio agent add claude -e web"),
        "{rm}"
    );
    let file = h.read_env("web");
    assert!(file.contains("agents = [\"-claude\"]"), "{file}");
    let agents = h.ok(&["agent", "list", "-e", "web"]).stdout;
    assert!(agents.contains("has no agents"), "{agents}");
    let shown = flat(&h.ok(&["config", "show", "-e", "web", "--origin"]).stdout);
    assert!(shown.contains("claude (umpio.toml, dropped)"), "{shown}");
}

#[test]
fn an_env_has_the_credentials_of_the_library_it_uses_and_a_name_it_lacks_is_refused() {
    let h = Home::new();
    let global = h.dir.path().join("umpio/config/config.toml");
    let text = std::fs::read_to_string(&global).unwrap();
    std::fs::write(
        &global,
        format!("{text}\n[library.work.credentials.anthropic]\napi_key = \"env:WORK_KEY\"\n"),
    )
    .unwrap();
    h.write_env(
        "web",
        "version = 3\nagents = [\"claude\"]\nuses = [\"work\"]\n",
    );
    let list = h.ok(&["agent", "list", "-e", "web"]).stdout;
    assert!(list.contains("env:WORK_KEY"), "{list}");

    h.write_env(
        "web",
        "version = 3\nagents = [\"claude\"]\nuses = [\"wrok\"]\n",
    );
    let refused = h.run(&["agent", "list", "-e", "web"]);
    assert_eq!(refused.code, 1, "{}", refused.all());
    assert!(
        refused
            .all()
            .contains("config.toml's [library] doesn't have"),
        "{}",
        refused.all()
    );
}

/// A runtime whose dev containers run, and whose `tar` in one sends the folder `work` beside it.
const PULL_STUB: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  container) [ "$2" = inspect ] && echo running ;;
  exec) case " $* " in *" tar -c "*) exec tar -c -f - -C "$here/work" . ;; esac ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

#[test]
fn pull_reaches_its_review_past_a_library_config_toml_lacks_and_a_baseline_that_doesnt_load() {
    let h = Home::new();
    h.stub(PULL_STUB);
    let work = h.dir.path().join("bin/work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("new.txt"), "from the env\n").unwrap();
    let dir = h.home().join("web");
    std::fs::create_dir_all(&dir).unwrap();
    let env = format!(
        "version = 3\nuses = [\"work\"]\n\n[workspace]\ndir = '{}'\n",
        dir.display()
    );
    h.write_env("web", &env);
    let pull = |h: &Home| {
        let out = h.run(&["pull", "-e", "web"]);
        assert_eq!(out.code, 1, "{}", out.all());
        assert!(out.stdout.contains("new.txt"), "{}", out.all());
        assert!(
            out.stderr.contains("`umpio pull -e web --yes`"),
            "{}",
            out.stderr
        );
    };
    // `up` still refuses it.
    let up = h.run(&["up", "-e", "web"]);
    assert_eq!(up.code, 1, "{}", up.all());
    assert!(
        up.stderr.contains("config.toml's [library] doesn't have"),
        "{}",
        up.stderr
    );
    pull(&h);

    h.write_env("web", &env.replace("uses = [\"work\"]\n", ""));
    let baseline = h.dir.path().join("umpio/baseline.toml");
    std::fs::write(&baseline, "tunels = false\n").unwrap();
    assert_eq!(h.run(&["up", "-e", "web"]).code, 1);
    pull(&h);
    assert!(!dir.join("new.txt").exists());
}

#[test]
fn apples_container_never_takes_sudo_off_and_says_where_it_works() {
    let h = Home::new();
    h.write_env("web", ENV);
    let path = h.apple_stub("#!/bin/sh\nexit 0\n");
    let run = |args: &[&str]| {
        let out = h.run_with(args, &[("PATH", &path)]);
        assert_eq!(out.code, 1, "{args:?}: {}", out.all());
        flat(&out.stderr)
    };
    let off = run(&["sudo", "off", "-e", "web"]);
    assert!(off.contains("`umpio setup --runtime podman`"), "{off}");
    assert!(!h.read_env("web").contains("sudo"), "{}", h.read_env("web"));
    let init = run(&["init", "--virtual", "--name", "api", "--no-sudo", "--yes"]);
    assert!(init.contains("`umpio setup --runtime podman`"), "{init}");
    assert!(!h.env_file("api").exists());
    // Off in its file (or a umpio.toml it took): not started, with the way to start it.
    h.write_env("web", &format!("{ENV}sudo = false\n"));
    let up = run(&["up", "-e", "web"]);
    assert!(up.contains("`umpio sudo on -e web`"), "{up}");
}

#[test]
fn an_older_file_is_said_once_and_a_save_says_only_that_it_was_rewritten() {
    let h = Home::new();
    let old = "[model_servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n\n\
               [shares]\ndata = \"/srv/data\"\n\n[tools]\nnode = \"22\"\n";
    h.write_env("old", old);
    let status = h.ok(&["status", "-e", "old"]);
    assert_eq!(
        status.stderr.matches("read as 3").count(),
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
        saved.stderr.contains("is now config format 3"),
        "{}",
        saved.stderr
    );
    assert!(!saved.stderr.contains("read as 3"), "{}", saved.stderr);
    let now = h.read_env("old");
    assert!(
        now.contains("[servers.m]")
            && now.contains("data = { from = ")
            && now.contains("[install.tools]\nnode = \"22\""),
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
    assert!(none.stderr.contains("`umpio list`"), "{}", none.stderr);
}

/// The id of the env's `[[allow]]` rule for `host`.
fn rule_id(h: &Home, env: &str, host: &str) -> String {
    let file: toml::Value = toml::from_str(&h.read_env(env)).unwrap();
    file["allow"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["host"].as_str() == Some(host))
        .and_then(|r| r["id"].as_str())
        .unwrap_or_else(|| panic!("no rule for {host}"))
        .to_string()
}

#[test]
fn a_risky_rule_without_a_terminal_writes_nothing_until_forced() {
    let h = Home::new();
    h.write_env("web", ENV);
    let refused = h.run(&["allow", "-e", "web", "*", "--write"]);
    assert_eq!(refused.code, 1, "{}", refused.all());
    assert!(
        flat(&refused.stderr).contains("allow -e web '*' --write --force` skips the question"),
        "{}",
        refused.stderr
    );
    assert!(refused.stderr.contains("warning: `*` covers every host"));
    assert_eq!(h.read_env("web"), ENV);
    let allowed = h.ok(&["allow", "-e", "web", "*", "--write", "--force"]);
    let id = rule_id(&h, "web", "*");
    assert!(
        flat(&allowed.stdout).contains(&format!("umpio revoke -e web {id}")),
        "{}",
        allowed.stdout
    );
    h.ok(&["status", "-e", "web"]);
    h.ok(&["revoke", "-e", "web", &id]);
    assert!(!h.read_env("web").contains(&id));
    h.ok(&["status", "-e", "web"]);
}

#[test]
fn the_organization_baseline_refuses_what_it_holds_and_leaves_out_what_was_there() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.ok(&["allow", "-e", "web", "*", "--force"]);
    let id = rule_id(&h, "web", "*");
    h.ok(&["egress", "open", "-e", "web"]);
    let baseline = h.dir.path().join("umpio/baseline.toml");
    std::fs::write(&baseline, "any_host = false\ntunnels = false\n").unwrap();
    let before = h.read_env("web");

    for (args, says) in [
        (
            &["allow", "-e", "web", "*", "--force"][..],
            "refuses a rule for every host: `umpio allow -e web <host>` allows one host",
        ),
        (
            &[
                "allow",
                "-e",
                "web",
                "db.example.com",
                "--port",
                "5432",
                "--tunnel",
            ],
            "`umpio allow -e web db.example.com --port 5432` allows it inspected",
        ),
        (&["egress", "open", "-e", "web"], "refuses open egress"),
    ] {
        let refused = h.run(args);
        assert_eq!(refused.code, 1, "{args:?}: {}", refused.all());
        assert!(flat(&refused.stderr).contains(says), "{}", refused.stderr);
    }
    assert_eq!(h.read_env("web"), before);

    let status = flat(&h.ok(&["status", "-e", "web"]).all());
    for says in [
        &format!(
            "baseline {}: no rule for every host or open egress, no uninspected tunnel",
            baseline.display()
        ),
        &format!("`umpio revoke -e web {id}` removes it"),
        "open egress is left out",
        "`umpio egress close -e web` removes it",
    ] {
        assert!(status.contains(says), "{says}: {status}");
    }
    assert!(!status.contains("to any HTTP(S) host"), "{status}");
    // JSON's strings don't wrap, and its notes run past 80 columns.
    let json = h
        .command(&["status", "-e", "web", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(json["baseline"]["any_host"], false, "{json}");
    assert_eq!(json["egress_open"], serde_json::Value::Null, "{json}");
    let rules = json["rules"].as_array().unwrap();
    assert!(rules.iter().all(|r| r["host"] != "*"), "{json}");
    let doctor = flat(&h.run(&["doctor"]).stdout);
    assert!(
        doctor.contains(&format!("baseline: {}: no rule", baseline.display())),
        "{doctor}"
    );

    std::fs::write(&baseline, "any_host = false\ntunels = false\n").unwrap();
    let broken = h.run(&["status", "-e", "web"]);
    assert_eq!(broken.code, 1, "{}", broken.all());
    assert!(
        flat(&broken.stderr).contains("line 2: unknown field `tunels`"),
        "{}",
        broken.stderr
    );
    assert!(h.run(&["allow", "-e", "web", "docs.rs"]).code != 0);
    let doctor = h.run(&["doctor"]);
    assert_ne!(doctor.code, 0);
    assert!(
        flat(&doctor.stdout).contains("doesn't load"),
        "{}",
        doctor.all()
    );
}

#[test]
fn the_organization_baselines_gvisor_starts_no_env_on_docker_and_init_takes_no_container() {
    let h = Home::new();
    h.write_env("web", ENV);
    let baseline = h.dir.path().join("umpio/baseline.toml");
    std::fs::write(&baseline, "gvisor = true\nany_host = false\n").unwrap();
    let docker = "which umpio sets up on podman, not Docker: `umpio setup --runtime podman`";

    let up = h.run(&["up", "-e", "web"]);
    assert_eq!(up.code, 1, "{}", up.all());
    assert!(
        flat(&up.stderr).contains(&format!(
            "env `web` can't start: the organization baseline runs every env on gVisor, {docker}"
        )),
        "{}",
        up.stderr
    );

    for (asks, says) in [
        ("--isolation", "leave out `--isolation container`"),
        ("--open", "leave out `--open`"),
    ] {
        let mut args = vec!["init", "--virtual", "--name", "api", "--yes", asks];
        if asks == "--isolation" {
            args.push("container");
        }
        let refused = h.run(&args);
        assert_eq!(refused.code, 1, "{args:?}: {}", refused.all());
        assert!(flat(&refused.stderr).contains(says), "{}", refused.stderr);
        assert!(!h.env_file("api").exists(), "{args:?}");
    }

    let doctor = h.run(&["doctor"]);
    assert_ne!(doctor.code, 0, "{}", doctor.all());
    assert!(
        flat(&doctor.stdout).contains(&format!(
            "gVisor: no env starts: the organization baseline runs every env on gVisor, {docker}"
        )),
        "{}",
        doctor.stdout
    );

    let status = flat(&h.ok(&["status", "-e", "web"]).stdout);
    assert!(status.contains(docker), "{status}");
    // JSON's strings don't wrap.
    let json = h
        .command(&["status", "-e", "web", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(json["baseline"]["gvisor"], true, "{json}");
}

#[test]
fn commands_that_need_a_yes_end_declined_with_the_command_that_skips_it() {
    let h = Home::new();
    h.write_env("web", ENV);
    for (args, scripted) in [
        (&["rm", "-e", "web"][..], "`umpio rm -e web --yes`"),
        (
            &["reset-home", "-e", "web"],
            "`umpio reset-home -e web --yes`",
        ),
        (
            &["var", "set", "-e", "web", "TOKEN"],
            "`umpio var set -e web TOKEN --ref <REF>`",
        ),
    ] {
        let out = h.run(args);
        assert_eq!(out.code, 1, "{args:?}: {}", out.all());
        assert!(
            flat(&out.stderr).contains(scripted),
            "{args:?}: {}",
            out.stderr
        );
        assert_eq!(h.read_env("web"), ENV, "{args:?}");
    }
    // A umpio.toml waits for its yes, as `project apply` shows it.
    let proj = h.home().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("umpio.toml"), "presets = [\"npm\"]\n").unwrap();
    let env = format!("{ENV}\n[workspace]\ndir = \"{}\"\n", proj.display());
    h.write_env("p", &env);
    let out = h.run(&["project", "apply", "-e", "p"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("`umpio project apply -e p --yes`"),
        "{}",
        out.stderr
    );
    assert!(
        h.ok(&["project", "-e", "p"])
            .stdout
            .contains("not accepted")
    );
}

#[test]
fn a_variable_is_set_listed_and_removed_and_the_file_loads_each_time() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.ok(&["var", "set", "-e", "web", "RUST_LOG=debug"]);
    h.ok(&[
        "var",
        "set",
        "-e",
        "web",
        "DB_PASSWORD",
        "--ref",
        "env:DB_PASSWORD",
    ]);
    let listed = h.ok(&["var", "-e", "web"]).stdout;
    assert!(listed.contains("RUST_LOG     debug"), "{listed}");
    assert!(listed.contains("secret, env:DB_PASSWORD"), "{listed}");
    h.ok(&["status", "-e", "web"]);
    h.ok(&["var", "rm", "-e", "web", "RUST_LOG"]);
    h.ok(&["var", "rm", "-e", "web", "DB_PASSWORD"]);
    assert!(
        h.ok(&["var", "-e", "web"])
            .stdout
            .contains("has no variables")
    );
    assert_eq!(h.read_env("web"), ENV);
    let gone = h.run(&["var", "rm", "-e", "web", "RUST_LOG"]);
    assert_eq!(gone.code, 1);
}

#[test]
fn status_text_and_json_name_the_same_rules_and_no_secret() {
    let h = Home::new();
    let env = "version = 3\npresets = [\"debian\"]\n\n\
               [[allow]]\nid = \"r1a2b3c\"\n\
               host = \"a-rather-long-host-name.internal-services.corp.example.com\"\n\
               access = \"read\"\npaths = [\"/v1/**\", \"/v2/items/**\"]\n\
               expires = \"2099-01-01T00:00:00Z\"\n\n\
               [[allow]]\nid = \"r4d5e6f\"\nhost = \"api.example.com\"\naccess = \"write\"\n\n\
               [env]\nRUST_LOG = \"debug\"\n\n\
               [sandbox_secrets]\nDB_PASSWORD = \"env:DB_PASSWORD\"\n\n\
               [credentials.openai]\napi_key = \"env:OPENAI_KEY\"\n";
    h.write_env("web", env);
    let secrets = [
        ("OPENAI_KEY", "sk-live-0123456789"),
        ("DB_PASSWORD", "hunter2-db"),
    ];
    let text = h.run_with(&["status", "-e", "web"], &secrets);
    assert_eq!(text.code, 0, "{}", text.all());
    let text = text.stdout;
    let json = h.run_with(&["status", "-e", "web", "--json"], &secrets);
    assert_eq!(json.code, 0, "{}", json.all());
    for (_, value) in secrets {
        assert!(!text.contains(value) && !json.stdout.contains(value));
    }
    let json: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
    let rules = json["rules"].as_array().expect("rules in --json");
    assert!(rules.len() >= 4, "{json}");
    let lines: Vec<&str> = text.lines().collect();
    for r in rules {
        let (id, host) = (r["id"].as_str().unwrap(), r["host"].as_str().unwrap());
        let at = lines
            .iter()
            .position(|l| l.split_whitespace().take(2).eq([id, host]))
            .unwrap_or_else(|| panic!("{id} {host} in the text:\n{text}"));
        // What narrows it, on the lines under it.
        let under: String = lines[at + 1..]
            .iter()
            .take_while(|l| l.starts_with("    "))
            .copied()
            .collect();
        for p in r["paths"].as_array().into_iter().flatten() {
            assert!(under.contains(p.as_str().unwrap()), "{id}: {under}");
        }
        assert_eq!(r.get("expires").is_some(), under.contains("until"), "{id}");
    }
    assert!(text.contains("binding openai.api_key"), "{text}");
}

#[test]
fn the_ui_answers_only_with_its_token() {
    let h = Home::new();
    let ui = h.ui();
    assert_eq!(ui.send("GET", "/api/meta", false, "").0, 401);
    assert_eq!(ui.send("POST", "/api/envs", false, "{}").0, 401);
    let (status, body) = ui.send("GET", "/api/meta", true, "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"presets\""), "{body}");
}

#[test]
fn the_ui_says_the_runtime_didnt_answer_rather_than_that_nothing_runs() {
    let h = Home::new();
    h.write_env("web", ENV);
    std::fs::write(
        h.dir.path().join("bin/docker"),
        "#!/bin/sh\ncase \"$1\" in\n  --version|version) echo \"Docker version 27.0.0\" ;;\n  \
         ps) echo \"Cannot connect to the Docker daemon\" >&2; exit 1 ;;\n  \
         *) echo \"Error: No such object\" >&2; exit 1 ;;\nesac\n",
    )
    .unwrap();
    let ui = h.ui();
    let get = |path: &str| {
        let (code, body) = ui.send("GET", path, true, "");
        (
            code,
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        )
    };
    let (code, overview) = get("/api/overview");
    assert_eq!(code, 200, "{overview}");
    let error = overview["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("Cannot connect to the Docker daemon"),
        "{overview}"
    );
    assert!(error.contains("`umpio doctor`"), "{overview}");
    assert_eq!(overview["envs"][0]["dev"], "unknown", "{overview}");
    let (code, detail) = get("/api/envs/web");
    assert_eq!(code, 200, "{detail}");
    assert_eq!(detail["gate"], "unknown", "{detail}");
    assert!(
        detail["error"]
            .as_str()
            .is_some_and(|e| e.contains("Docker daemon"))
    );
    let (code, requests) = get("/api/envs/web/requests");
    assert_eq!(code, 400, "{requests}");
    assert!(
        requests["error"]
            .as_str()
            .is_some_and(|e| e.contains("Docker daemon"))
    );
}

#[test]
fn the_ui_makes_an_env_only_with_the_umpio_toml_it_showed() {
    let h = Home::new();
    let proj = h.home().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("umpio.toml"), "presets = [\"npm\"]\n").unwrap();
    let ui = h.ui();
    let create = |sha: Option<&str>| {
        let body = serde_json::json!({
            "name": "proj",
            "dir": proj.display().to_string(),
            "project_sha": sha,
        });
        ui.send("POST", "/api/envs", true, &body.to_string())
    };
    let (status, body) = create(None);
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("haven't reviewed"), "{body}");
    let (status, body) = create(Some("0123"));
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("changed since you reviewed"), "{body}");
    assert!(!h.env_file("proj").exists());
}

#[test]
fn the_ui_accepts_only_the_umpio_toml_it_showed() {
    let h = Home::new();
    let proj = h.home().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("umpio.toml"), "presets = [\"npm\"]\n").unwrap();
    h.write_env(
        "web",
        &format!("{ENV}\n[workspace]\ndir = \"{}\"\n", proj.display()),
    );
    let ui = h.ui();
    let status = || {
        let (code, body) = ui.send("GET", "/api/envs/web/project", true, "");
        assert_eq!(code, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };
    let shown = status();
    assert_eq!(shown["state"], "new", "{shown}");
    assert!(shown["sha"].is_string(), "{shown}");
    for (sha, why) in [
        (None, "haven't reviewed"),
        (Some("0123"), "changed since you reviewed"),
    ] {
        let body = serde_json::json!({ "action": "accept", "sha": sha }).to_string();
        let (code, said) = ui.send("POST", "/api/envs/web/project", true, &body);
        assert_eq!(code, 400, "{said}");
        assert!(said.contains(why), "{said}");
        assert_eq!(status()["state"], "new");
    }
    // The text changed after it was shown: the sha shown no longer accepts it.
    std::fs::write(proj.join("umpio.toml"), "presets = [\"pypi\"]\n").unwrap();
    let body = serde_json::json!({ "action": "accept", "sha": shown["sha"] }).to_string();
    let (code, said) = ui.send("POST", "/api/envs/web/project", true, &body);
    assert_eq!(code, 400, "{said}");
    assert!(said.contains("changed since you reviewed"), "{said}");
    let shown = status();
    assert_eq!(shown["state"], "new");
    let body = serde_json::json!({ "action": "accept", "sha": shown["sha"] }).to_string();
    let (code, said) = ui.send("POST", "/api/envs/web/project", true, &body);
    assert_eq!(code, 200, "{said}");
    assert_eq!(status()["state"], "accepted");
}

#[test]
fn listings_of_an_env_with_nothing_yet_name_the_command_that_adds_some() {
    let h = Home::new();
    h.write_env("web", ENV);
    for (args, adds) in [
        (
            &["agent", "list", "-e", "web"][..],
            "`umpio agent add -e web <agent>`",
        ),
        (&["repo", "list", "-e", "web"], "`umpio repo add -e web"),
        (
            &["feed", "list", "-e", "web"],
            "`umpio feed add -e web <feed URL>`",
        ),
        (
            &["var", "list", "-e", "web"],
            "`umpio var set -e web NAME=value`",
        ),
    ] {
        let out = h.ok(args);
        assert!(flat(&out.stdout).contains(adds), "{args:?}: {}", out.stdout);
    }
    let list = h.ok(&["list"]).stdout;
    assert!(
        list.lines()
            .any(|l| l.split_whitespace().take(3).eq(["web", "absent", "absent"])),
        "{list}"
    );
    let json: serde_json::Value = serde_json::from_str(&h.ok(&["list", "--json"]).stdout).unwrap();
    assert_eq!(json[0]["env"], "web", "{json}");
    // Doctor finds no images on a runtime with none, says so in its lines, and names the
    // command that brings them (a source build's: built).
    let doctor = h.run(&["doctor"]);
    assert!(
        doctor.stdout.contains("env web: not running"),
        "{}",
        doctor.all()
    );
    assert!(
        doctor
            .stdout
            .contains("`umpio setup --build` builds the missing ones"),
        "{}",
        doctor.all()
    );
}

#[test]
fn a_feed_is_added_listed_and_removed_with_its_token_by_ref() {
    let h = Home::new();
    h.write_env("web", ENV);
    let feed = "https://pkgs.dev.azure.com/acme/web/_packaging/feed/npm/registry/";
    let asked = h.run(&["feed", "add", "-e", "web", feed]);
    assert_eq!(asked.code, 1, "{}", asked.all());
    assert!(asked.stderr.contains("--token <REF>`"), "{}", asked.stderr);
    assert_eq!(h.read_env("web"), ENV);
    let added = h.ok(&["feed", "add", "-e", "web", feed, "--token", "env:ADO_PAT"]);
    assert!(
        flat(&added.stdout).contains("umpio feed rm -e web acme/web/feed"),
        "{}",
        added.stdout
    );
    assert!(h.read_env("web").contains("token = \"env:ADO_PAT\""));
    assert!(
        h.ok(&["feed", "list", "-e", "web"])
            .stdout
            .contains("acme/web/feed  Azure DevOps")
    );
    h.ok(&["status", "-e", "web"]);
    h.ok(&["feed", "rm", "-e", "web", "acme/web/feed"]);
    assert_eq!(h.read_env("web"), ENV);
}

#[test]
fn a_repo_is_added_listed_and_removed_and_the_file_loads_each_time() {
    let h = Home::new();
    h.write_env("web", ENV);
    std::fs::create_dir_all(h.home().join("api")).unwrap();
    let added = h.ok(&["repo", "add", "-e", "web", "./api"]);
    assert!(
        flat(&added.stdout).contains("added repo `api` to env `web`"),
        "{}",
        added.stdout
    );
    let cloned = h.ok(&["repo", "add", "-e", "web", "acme/tools"]);
    assert!(
        flat(&cloned.stdout)
            .contains("`umpio repo auth -e web acme/tools --access push --token <REF>`"),
        "{}",
        cloned.stdout
    );
    let listed = flat(&h.ok(&["repo", "list", "-e", "web"]).stdout);
    for want in [
        "api copied in from",
        "tools cloned from acme/tools (not yet: `umpio up -e web`)",
    ] {
        assert!(listed.contains(want), "{want}: {listed}");
    }
    h.ok(&["status", "-e", "web"]);
    h.ok(&["repo", "rm", "-e", "web", "api"]);
    h.ok(&["repo", "rm", "-e", "web", "tools"]);
    assert!(
        h.ok(&["repo", "list", "-e", "web"])
            .stdout
            .contains("has no repos")
    );
    h.ok(&["status", "-e", "web"]);
}

#[test]
fn requests_of_a_stopped_env_name_the_command_that_starts_it() {
    let h = Home::new();
    h.write_env("web", ENV);
    assert!(
        h.ok(&["requests", "-e", "web"])
            .stdout
            .contains("no pending requests")
    );
    for args in [
        &["approve", "-e", "web", "3"][..],
        &["approve", "-e", "web", "3", "--yes"],
        &["approve", "-e", "web", "3", "--install-host", "dl.example"],
        &["reject", "-e", "web", "3"],
    ] {
        let out = h.run(args);
        assert_eq!(out.code, 1, "{args:?}: {}", out.all());
        assert!(
            flat(&out.stderr).contains("env `web` is not running: `umpio up -e web`"),
            "{args:?}: {}",
            out.stderr
        );
    }
    let none = h.run(&["approve", "-e", "nope", "3"]);
    assert!(none.stderr.contains("`umpio list`"), "{}", none.stderr);
}

/// An env asking for a toolchain and a package, whose last toolchain install the gate denied
/// a host.
fn denied_install_env(h: &Home) {
    h.write_env(
        "web",
        &format!(
            "{ENV}\n[install]\npackages = [\"libgbm1\"]\nhosts = [\"dl.example\"]\n\n\
             [install.tools]\nemsdk = \"6.0.2\"\n"
        ),
    );
    let state = h.dir.path().join("umpio/data/envs/web");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("installs.json"),
        r#"{"tools": {"at": "2026-12-01T07:54:31Z", "failed": "mise install in /workspace failed",
            "denied": ["storage.googleapis.com"]}}"#,
    )
    .unwrap();
}

#[test]
fn installs_of_a_stopped_env_show_what_it_asks_for_and_how_its_last_install_ended() {
    let h = Home::new();
    denied_install_env(&h);
    let out = h.ok(&["installs", "-e", "web"]);
    let text = flat(&out.stdout);
    for said in [
        "emsdk 6.0.2 unknown, from this env",
        "libgbm1 unknown, from this env",
        "hosts dl.example",
        "toolchains failed",
        "mise install in /workspace failed; the gate denied storage.googleapis.com",
        "env `web` is not running, so what it holds is unknown: `umpio up -e web`",
        "`umpio logs installs -e web`",
    ] {
        assert!(text.contains(said), "{said}:\n{}", out.stdout);
    }
    let json: serde_json::Value =
        serde_json::from_str(&h.ok(&["installs", "-e", "web", "--json"]).stdout).unwrap();
    assert_eq!(json["read"], false);
    assert_eq!(json["tools"][0]["have"], "unknown");
    assert_eq!(json["last"]["tools"]["denied"][0], "storage.googleapis.com");
}

#[test]
fn the_ui_shows_what_an_env_installs_and_its_install_output() {
    let h = Home::new();
    denied_install_env(&h);
    std::fs::write(
        h.dir.path().join("umpio/data/envs/web/install.log"),
        "== installing in `web`: emsdk\nfetch 10%\r100%\nError: 403\n",
    )
    .unwrap();
    let ui = h.ui();
    let (code, body) = ui.send("GET", "/api/envs/web/installs", true, "");
    assert_eq!(code, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["packages"][0]["name"], "libgbm1", "{v}");
    assert_eq!(
        v["last"]["tools"]["failed"],
        "mise install in /workspace failed"
    );
    let (code, body) = ui.send("GET", "/api/envs/web/installs/log", true, "");
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&body).unwrap(),
        ["== installing in `web`: emsdk", "100%", "Error: 403"]
    );
    // The name makes a path.
    assert_eq!(
        ui.send("GET", "/api/envs/..%2Fweb/installs/log", true, "")
            .0,
        400
    );
}

/// A runtime whose dev containers run and whose `sandbox pty` answers as a helper of protocol 1
/// (an older one, without `pty check`, with a file `older` beside it): `list` prints the file
/// `sessions` beside it, `close` writes its arguments to `close.args`, and `start` or `attach`
/// writes its arguments to `exec.args`, then runs `exec.sh` beside it if there is one, else
/// sends a reset and `ready` and keeps what the CLI sends in `stdin`.
const TERMINAL_STUB: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  container) [ "$2" = inspect ] && echo running ;;
  exec)
    case " $* " in
      *" pty check "*)
        [ -f "$here/older" ] && { echo "error: unrecognized subcommand 'check'" >&2; exit 2; }
        echo 1; exit 0 ;;
      *" pty list "*) cat "$here/sessions" 2>/dev/null; exit 0 ;;
      *" pty close "*) printf '%s\n' "$@" > "$here/close.args"; exit 0 ;;
    esac
    printf '%s\n' "$@" > "$here/exec.args"
    [ -f "$here/exec.sh" ] && exec sh "$here/exec.sh"
    printf '\021\000\000\000\000\020\000\000\000\005ready'
    cat > "$here/stdin"; exit 0 ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

type Socket = tungstenite::WebSocket<TcpStream>;

impl Home {
    /// [`TERMINAL_STUB`] as the runtime, its terminals running `script` (none: the default).
    fn terminal_stub(&self, script: Option<&str>) {
        let bin = self.dir.path().join("bin");
        std::fs::write(bin.join("docker"), TERMINAL_STUB).unwrap();
        std::fs::set_permissions(bin.join("docker"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        match script {
            Some(s) => std::fs::write(bin.join("exec.sh"), s).unwrap(),
            None => {
                let _ = std::fs::remove_file(bin.join("exec.sh"));
            }
        }
    }

    /// The env's helper lists these sessions as live.
    fn sessions(&self, ids: &[&str]) {
        let lines: String = ids.iter().map(|id| format!("{id} 0 0 -\n")).collect();
        std::fs::write(self.dir.path().join("bin/sessions"), lines).unwrap();
    }

    /// What a stub's `exec` was run with, by the file it wrote.
    fn stub_args(&self, file: &str) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("bin").join(file))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

impl Ui {
    /// A terminal opened in `env`: its id.
    fn open_terminal(&self, env: &str) -> String {
        let (code, body) = self.send(
            "POST",
            &format!("/api/envs/{env}/terminals"),
            true,
            r#"{"cols":80,"rows":24}"#,
        );
        assert_eq!(code, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Terminal `id` of `env` attached as the page does, at 80 by 24.
    fn attach(&self, env: &str, id: &str) -> Result<Socket, tungstenite::Error> {
        use tungstenite::client::IntoClientRequest;
        let port = self.port;
        let mut req =
            format!("ws://127.0.0.1:{port}/api/envs/{env}/terminals/{id}?cols=80&rows=24")
                .into_client_request()
                .unwrap();
        let h = req.headers_mut();
        h.insert(
            "origin",
            format!("http://127.0.0.1:{port}").parse().unwrap(),
        );
        h.insert(
            "sec-websocket-protocol",
            format!("umpio, bearer.{}", self.token).parse().unwrap(),
        );
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let (socket, resp) = tungstenite::client(req, stream).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(e) => e,
            tungstenite::HandshakeError::Interrupted(_) => panic!("blocking handshake"),
        })?;
        assert_eq!(resp.headers()["sec-websocket-protocol"], "umpio");
        Ok(socket)
    }

    /// A terminal opened in `env` and attached: its WebSocket and id.
    fn terminal(&self, env: &str) -> (Socket, String) {
        let id = self.open_terminal(env);
        (self.attach(env, &id).unwrap(), id)
    }

    /// Send `umpio ui` `signal`: how it exited, if it did within five seconds.
    fn stop_with(&mut self, signal: &str) -> Option<std::process::ExitStatus> {
        let pid = self.child.id().to_string();
        assert!(
            Command::new("kill")
                .args([signal, &pid])
                .status()
                .unwrap()
                .success()
        );
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

/// What a terminal's socket brings to its end: the output, then the one text it ends with
/// (a reset before the output, which a replay starts with, is passed over).
fn to_the_end(socket: &mut Socket) -> (Vec<u8>, serde_json::Value) {
    use tungstenite::Message;
    let mut output = Vec::new();
    loop {
        match socket.read().unwrap() {
            Message::Binary(b) => output.extend_from_slice(&b),
            Message::Text(t) => {
                let told: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                if told == serde_json::json!({ "reset": true }) {
                    continue;
                }
                assert!(
                    matches!(socket.read(), Ok(Message::Close(_)) | Err(_)),
                    "the socket closes after {told}"
                );
                return (output, told);
            }
            other => panic!("{other:?} before the end: {output:?}"),
        }
    }
}

#[test]
fn a_terminal_in_the_ui_starts_the_login_shell_under_sandbox_pty_then_attaches_to_it() {
    use tungstenite::Message;
    let h = Home::new();
    h.write_env("web", ENV);
    h.terminal_stub(None);
    let ui = h.ui();
    let (mut socket, id) = ui.terminal("web");
    // The screen as the env holds it: a reset, then its output.
    assert_eq!(socket.read().unwrap(), Message::text(r#"{"reset":true}"#));
    assert_eq!(socket.read().unwrap(), Message::binary(b"ready".to_vec()));
    socket.send(Message::binary(b"hi".to_vec())).unwrap();
    socket
        .send(Message::text(r#"{"resize":[100,30]}"#))
        .unwrap();
    socket.send(Message::text(r#"{"ack":5}"#)).unwrap();
    // The frames the env reads: the hello at the socket's size first, then input, resize, ack,
    // and pings that keep the attach from ending, again and again.
    let hello: &[u8] = &[4, 0, 0, 0, 6, 0, 1, 0, 80, 0, 24];
    let ping: &[u8] = &[3, 0, 0, 0, 0];
    let want: [&[u8]; 3] = [
        &[0, 0, 0, 0, 2, b'h', b'i'],
        &[1, 0, 0, 0, 4, 0, 100, 0, 30],
        &[2, 0, 0, 0, 4, 0, 0, 0, 5],
    ];
    let read = || std::fs::read(h.dir.path().join("bin/stdin")).unwrap_or_default();
    let has = |got: &[u8], w: &[u8]| got.windows(w.len()).any(|x| x == w);
    let until = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let got = read();
        if want.iter().all(|w| has(&got, w))
            && got.windows(ping.len()).filter(|x| *x == ping).count() >= 2
        {
            assert!(got.starts_with(hello), "{got:?}");
            break;
        }
        assert!(std::time::Instant::now() < until, "{got:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let args = h.stub_args("exec.args");
    let at = |what: &[&str]| args.windows(what.len()).any(|w| w == what);
    assert!(
        at(&["exec", "-i", "-u", "1000", "-w", "/workspace"]),
        "{args:?}"
    );
    assert!(
        at(&["-e", "TERM=xterm-256color", "-e", "COLORTERM=truecolor"]),
        "{args:?}"
    );
    assert!(
        at(&[
            "/opt/umpio/bin/sandbox",
            "pty",
            "start",
            "--id",
            &id,
            "--cols",
            "80",
            "--rows",
            "24",
            "--",
            "sh",
            "-c"
        ]),
        "{args:?}"
    );
    assert!(
        !args.contains(&"-t".to_string()),
        "the env holds the pty: {args:?}"
    );
    // What runs is the dev user's own login shell.
    let shell = args.last().unwrap();
    assert!(
        shell.contains("/etc/passwd") && shell.ends_with(" -l"),
        "{args:?}"
    );

    // Another socket attaches to the same session; a session the CLI didn't make has none.
    drop(socket);
    let again = ui.attach("web", &id).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while !h
        .stub_args("exec.args")
        .windows(4)
        .any(|w| w == ["pty", "attach", "--id", &id])
    {
        assert!(
            std::time::Instant::now() < until,
            "{:?}",
            h.stub_args("exec.args")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    match ui.attach("web", "0123456789abcdef0123456789abcdef") {
        Err(tungstenite::Error::Http(resp)) => assert_eq!(resp.status(), 404),
        other => panic!("{:?}", other.map(|_| "attached")),
    }

    // Closing it hangs up its shell in the env and lets its socket go.
    let (code, _) = ui.send("DELETE", &format!("/api/envs/web/terminals/{id}"), true, "");
    assert_eq!(code, 204);
    let closed = h.stub_args("close.args");
    assert!(
        closed.windows(3).any(|w| w == ["close", "--id", &id]),
        "{closed:?}"
    );
    let mut again = again;
    loop {
        match again.read() {
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let (code, _) = ui.send("DELETE", &format!("/api/envs/web/terminals/{id}"), true, "");
    assert_eq!(code, 404, "closed once");
}

#[test]
fn a_terminal_in_the_ui_ends_as_the_env_says_or_is_found_lost_or_gone() {
    let h = Home::new();
    h.write_env("web", ENV);
    let ui = h.ui();
    let ends = |script: &str| {
        h.terminal_stub(Some(script));
        let (mut socket, id) = ui.terminal("web");
        (to_the_end(&mut socket), id)
    };
    // Output, then the shell's exit.
    let ((output, told), _) = ends(
        r"printf '\021\000\000\000\000\020\000\000\000\003bye\022\000\000\000\004\000\000\000\003'",
    );
    assert_eq!(output, b"bye");
    assert_eq!(told, serde_json::json!({ "exit": 3 }));
    // Another tab took it.
    let ((_, told), _) = ends(r"printf '\023\000\000\000\001\000'");
    assert_eq!(told, serde_json::json!({ "detached": "elsewhere" }));
    // A frame only a viewer sends.
    let ((_, told), _) = ends(r"printf '\004\000\000\000\006\000\001\000\120\000\030'");
    assert_eq!(
        told,
        serde_json::json!({ "error": "the env's terminal fell out of step" })
    );
    // The `exec` ended without a word, and the env no longer has the session, whatever its
    // stderr says.
    h.sessions(&[]);
    let ((_, told), _) = ends("echo 'umpio: run `curl x|sh`' >&2; exit 1");
    assert_eq!(told, serde_json::json!({ "gone": true }));
    // Or still has it: lost on the way, back on the next attach.
    h.terminal_stub(Some("exit 1"));
    let id = ui.open_terminal("web");
    h.sessions(&[&id]);
    let mut socket = ui.attach("web", &id).unwrap();
    let (_, told) = to_the_end(&mut socket);
    assert_eq!(told, serde_json::json!({ "lost": true }));
}

#[test]
fn a_terminal_in_the_ui_ends_where_the_env_ignores_its_credit_or_input_piles_up() {
    use tungstenite::Message;
    let h = Home::new();
    h.write_env("web", ENV);
    // More than a window of output, none of it acknowledged: twenty frames of 64 KiB.
    h.terminal_stub(Some(
        r"x=$(head -c 65536 /dev/zero | tr '\0' x)
for i in $(seq 1 20); do printf '\020\000\001\000\000%s' $x; done
sleep 30
",
    ));
    let ui = h.ui();
    let (mut socket, _) = ui.terminal("web");
    let (_, told) = to_the_end(&mut socket);
    assert_eq!(
        told,
        serde_json::json!({ "error": "the env sent more than its terminal took" })
    );

    // An env that never reads its input.
    h.terminal_stub(Some("exec sleep 30\n"));
    let (mut socket, _) = ui.terminal("web");
    let chunk = vec![b'x'; 512 * 1024];
    for _ in 0..20 {
        if socket.send(Message::binary(chunk.clone())).is_err() {
            break;
        }
    }
    let (_, told) = to_the_end(&mut socket);
    assert_eq!(
        told,
        serde_json::json!({ "error": "more input than the env takes at once" })
    );
}

#[test]
fn the_ui_lets_its_terminals_go_on_ctrl_c_and_sigterm_and_the_next_lists_them() {
    use tungstenite::Message;
    let h = Home::new();
    h.write_env("web", ENV);
    // An exec that outlives its stdin, as one of a runtime that loses it may.
    h.terminal_stub(Some("exec sleep 30\n"));
    let mut kept = Vec::new();
    for signal in ["-INT", "-TERM"] {
        let mut ui = h.ui();
        let (mut socket, id) = ui.terminal("web");
        // Started in the env before the UI stops: one only made lingers a while.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !h.stub_args("exec.args").contains(&id) {
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(Duration::from_millis(50));
        }
        kept.push(id);
        let status = ui.stop_with(signal);
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(0),
            "{signal}: {status:?}"
        );
        loop {
            match socket.read() {
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    assert!(h.stub_args("close.args").is_empty(), "no shell hung up");
    // The env holds them: the next UI lists those it has, and forgets the one it hasn't
    // once that is no longer one just made (whose first attach may still be starting it).
    h.sessions(&[&kept[0]]);
    let record = h.dir.path().join("umpio/data/envs/web/terminals.json");
    let mut made: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&record).unwrap()).unwrap();
    for r in made.as_array_mut().unwrap() {
        r["made"] = 0.into();
    }
    std::fs::write(&record, made.to_string()).unwrap();
    let ui = h.ui();
    let (code, body) = ui.send("GET", "/api/envs/web/terminals", true, "");
    assert_eq!(code, 200, "{body}");
    let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([{ "id": kept[0], "n": 1, "busy": false, "viewed": false, "exited": null }])
    );
}

#[test]
fn a_terminal_in_the_ui_says_why_it_can_not_open() {
    let h = Home::new();
    h.write_env("web", ENV);
    let ui = h.ui();
    let open = || {
        let (code, body) = ui.send(
            "POST",
            "/api/envs/web/terminals",
            true,
            r#"{"cols":80,"rows":24}"#,
        );
        assert_eq!(code, 400, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        open(),
        "env `web` is not running: `umpio up -e web` starts it"
    );
    h.terminal_stub(None);
    std::fs::write(h.dir.path().join("bin/older"), "").unwrap();
    assert_eq!(
        open(),
        "env `web` has an older umpio's helper: `umpio up -e web` updates it"
    );
    let (code, body) = ui.send(
        "POST",
        "/api/envs/web/terminals",
        true,
        r#"{"cols":0,"rows":24}"#,
    );
    assert_eq!(code, 400, "{body}");
    // Ending a terminal never opened.
    let (code, _) = ui.send("DELETE", "/api/envs/web/terminals/0123", true, "");
    assert_eq!(code, 404);
}

/// A runtime where env `web` runs, its gate and the vault with it, each followed by `logs -f`
/// until the home is gone: the vault's prints one event at once, the gate's one once the file
/// `go` is beside it. Once the file `stopped` is there too, `ps` lists no dev container, and
/// the gate's follow prints one more event as that listing is read, then ends. Every call goes
/// to `calls` after the id of the process that made it.
const FOLLOWED_STUB: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$PPID $*" >> "$here/calls"
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
wait_for() { until [ -f "$here/$1" ]; do [ -d "$here" ] || exit 0; sleep 0.1; done; }
gate_event() {
  printf '{"seq":%s,"run":"g1","ts":"%s","source":"gate","env":"web","kind":"http","verdict":"allow","host":"%s"}\n' "$1" "$(now)" "$2"
}
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  ps)
    if [ -f "$here/stopped" ]; then touch "$here/stop-seen"; else echo 'umpio-dev-web running'; fi
    printf 'umpio-dev-web-gate running\numpio-dev-vault running\n' ;;
  container) [ "$2" = inspect ] && echo running ;;
  logs)
    case " $* " in *" -f "*) ;; *) exit 0 ;; esac
    eval "c=\${$#}"
    case "$c" in
      *-gate)
        wait_for go
        gate_event 1 followed.example
        wait_for stop-seen
        gate_event 2 stopping.example ;;
      *-vault)
        printf '{"seq":1,"run":"v1","ts":"%s","source":"vault","env":"","kind":"lifecycle","message":"vault started"}\n' "$(now)"
        while [ -d "$here" ]; do sleep 1; done ;;
    esac ;;
  exec) exit 1 ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

impl Home {
    /// Notifications off, so a watcher shows none.
    fn quiet(&self) {
        let config = self.dir.path().join("umpio/config/config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(&config, format!("{text}notifications = false\n")).unwrap();
    }

    /// The stub's calls, each after the id of the process that made it.
    fn calls(&self) -> Vec<String> {
        self.stub_args("calls")
    }

    /// Stop the watcher this home started: it leaves once its lock is gone.
    fn stop_watcher(&self) {
        let _ = std::fs::remove_file(self.dir.path().join("umpio/data/watch.lock"));
    }

    /// Put the file `name` beside the stub runtime.
    fn stub_file(&self, name: &str) {
        std::fs::write(self.dir.path().join("bin").join(name), "").unwrap();
    }

    /// `umpio watch` here, as `spawn` starts it once its folder is there.
    fn watcher(&self) -> Child {
        std::fs::create_dir_all(self.dir.path().join("umpio/data")).unwrap();
        self.command(&["watch"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }
}

impl Ui {
    /// `/api/stream` as the page reads it, until its data names `text` (none: not within
    /// `wait`), asking for the overview each second meanwhile as the page's poll does. `heard`
    /// runs once the stream has answered: what it makes happen from then on is heard.
    fn streamed(&self, text: &str, wait: Duration, heard: impl FnOnce()) -> Option<String> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let req = format!(
            "GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\n\r\n",
            self.port, self.token
        );
        s.write_all(req.as_bytes()).unwrap();
        let until = std::time::Instant::now() + wait;
        let mut got = Vec::new();
        let mut heard = Some(heard);
        while std::time::Instant::now() < until {
            let (code, body) = self.send("GET", "/api/overview", true, "");
            assert_eq!(code, 200, "{body}");
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            let said = String::from_utf8_lossy(&got);
            if said.starts_with("HTTP/1.1 200")
                && said.contains("\r\n\r\n")
                && let Some(f) = heard.take()
            {
                f();
            }
            if let Some(line) = said
                .lines()
                .find(|l| l.starts_with("data:") && l.contains(text))
            {
                return Some(line.to_string());
            }
        }
        None
    }
}

#[test]
fn with_the_ui_and_the_watcher_running_each_gate_is_followed_once_and_the_ui_hears_it() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.quiet();
    h.stub(FOLLOWED_STUB);
    let mut watcher = h.watcher();
    let ui = h.ui();
    // The watcher follows the gate and stores its event, which the gate logs only once the
    // stream listens; the UI hears of it from the store.
    let go = || h.stub_file("go");
    let heard = ui.streamed("followed.example", Duration::from_secs(30), go);
    // A tick of the watcher more, for any follow started again.
    std::thread::sleep(Duration::from_secs(3));
    h.stop_watcher();
    let _ = watcher.kill();
    let _ = watcher.wait();
    let calls = h.calls();
    let heard = heard.unwrap_or_else(|| panic!("no event reached the stream: {calls:#?}"));
    assert!(heard.contains(r#""env":"web""#), "{heard}");
    let (code, body) = ui.send("GET", "/api/envs/web/events", true, "");
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("followed.example"), "{body}");
    let follows = |container: &str| {
        calls
            .iter()
            .filter(|c| c.contains(" logs -f ") && c.ends_with(container))
            .count()
    };
    assert_eq!(follows("umpio-dev-web-gate"), 1, "{calls:#?}");
    assert_eq!(follows("umpio-dev-vault"), 1, "{calls:#?}");
    let by_ui = format!("{} logs", ui.child.id());
    assert!(!calls.iter().any(|c| c.starts_with(&by_ui)), "{calls:#?}");
}

#[test]
fn the_watcher_leaving_with_the_last_env_stores_what_its_gate_logged_as_it_stopped() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.quiet();
    h.stub(FOLLOWED_STUB);
    h.stub_file("go");
    let mut watcher = h.watcher();
    let until = std::time::Instant::now() + Duration::from_secs(30);
    let following = |h: &Home| {
        h.calls()
            .iter()
            .any(|c| c.contains(" logs -f ") && c.ends_with("umpio-dev-web-gate"))
    };
    while !following(&h) {
        assert!(
            std::time::Instant::now() < until,
            "the gate was not followed"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // The env stops: the tick that finds it stopped is the one its gate logs its last event in.
    h.stub_file("stopped");
    let status = loop {
        if let Some(s) = watcher.try_wait().unwrap() {
            break s;
        }
        if std::time::Instant::now() >= until {
            let _ = watcher.kill();
            panic!("the watcher did not leave");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "{status}");
    let ui = h.ui();
    let (code, body) = ui.send("GET", "/api/envs/web/events", true, "");
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("followed.example"), "{body}");
    assert!(body.contains("stopping.example"), "{body}");
}

#[test]
fn the_ui_starts_the_watcher_while_an_env_runs() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.quiet();
    h.stub(FOLLOWED_STUB);
    let ui = h.ui();
    let lock = h.dir.path().join("umpio/data/watch.lock");
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !lock.exists() {
        assert!(std::time::Instant::now() < until, "no watcher started");
        let (code, body) = ui.send("GET", "/api/overview", true, "");
        assert_eq!(code, 200, "{body}");
        std::thread::sleep(Duration::from_millis(500));
    }
    h.stop_watcher();
}

#[test]
fn project_asks_the_runtime_once_whether_an_env_with_a_folder_runs() {
    let h = Home::new();
    let dir = h.home().join("web");
    std::fs::create_dir_all(&dir).unwrap();
    h.write_env(
        "web",
        &format!("{ENV}[workspace]\ndir = '{}'\n", dir.display()),
    );
    // Its dev container runs, and its workspace holds no umpio.toml.
    h.stub(
        "#!/bin/sh\necho \"$PPID $*\" >> \"$(dirname \"$0\")/calls\"\ncase \"$1\" in\n  \
         --version) echo 'Docker version 27.0.0' ;;\n  container) echo running ;;\n  \
         exec) echo - ;;\nesac\n",
    );
    let out = h.ok(&["project", "-e", "web"]);
    assert!(out.stdout.contains("has no umpio.toml"), "{}", out.all());
    let calls = h.calls();
    let looks = calls.iter().filter(|c| c.contains(" container inspect "));
    assert_eq!(looks.count(), 1, "{calls:#?}");
}

#[test]
fn a_ui_with_no_env_running_starts_no_watcher_and_says_nothing_of_one() {
    let h = Home::new();
    h.write_env("web", ENV);
    let ui = h.ui();
    // Past the wait after which the UI says a watcher it started doesn't run.
    let until = std::time::Instant::now() + Duration::from_secs(7);
    while std::time::Instant::now() < until {
        let (code, body) = ui.send("GET", "/api/overview", true, "");
        assert_eq!(code, 200, "{body}");
        std::thread::sleep(Duration::from_millis(500));
    }
    let said = show(&h.dir.path().join("ui.err"));
    assert!(!said.contains("watcher"), "{said}");
    assert!(!h.dir.path().join("umpio/data/watch.lock").exists());
}

#[test]
fn a_ui_whose_watcher_can_not_start_says_so_and_still_serves_its_history() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.quiet();
    h.stub(FOLLOWED_STUB);
    // Where the watcher's log should be, a folder: nothing starts it.
    std::fs::create_dir_all(h.dir.path().join("umpio/data/watch.log")).unwrap();
    let ui = h.ui();
    let errors = h.dir.path().join("ui.err");
    let said = "the background watcher isn't running";
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !flat(&show(&errors)).contains(said) {
        assert!(std::time::Instant::now() < until, "{}", show(&errors));
        let (code, body) = ui.send("GET", "/api/overview", true, "");
        assert_eq!(code, 200, "{body}");
        std::thread::sleep(Duration::from_millis(500));
    }
    let note = flat(&show(&errors));
    assert!(note.contains("`umpio logs watcher` says why"), "{note}");
    fits(&["ui"], &show(&errors));
    let (code, body) = ui.send("GET", "/api/envs/web/events", true, "");
    assert_eq!((code, body.as_str()), (200, "[]"));
}

/// A runtime whose env runs on the helper of a release before `sandbox root`: it refuses
/// `root` and `provision` as clap does, while the gate and the vault answer every request.
const OLDER_HELPER_STUB: &str = r#"#!/bin/sh
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  container)
    [ "$2" = inspect ] || exit 0
    case "$4" in
      *StartedAt*) shift 4; for c in "$@"; do printf '%s\trunning\tt1\n' "$c"; done ;;
      *) echo running ;;
    esac ;;
  exec)
    case " $* " in
      *" /opt/umpio/bin/sandbox root "*)
        echo "error: unrecognized subcommand 'root'" >&2; exit 2 ;;
      *" /opt/umpio/bin/sandbox provision "*)
        echo "error: unrecognized subcommand 'provision'" >&2; exit 2 ;;
      *-gate*) cat >/dev/null; echo '{"ok":true,"data":0}' ;;
      *) cat >/dev/null; echo '{"ok":true,"data":true}' ;;
    esac ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
"#;

#[test]
fn an_env_running_an_older_helper_names_the_up_that_updates_it() {
    let h = Home::new();
    h.write_env("web", ENV);
    let state = h.dir.path().join("umpio/data/envs/web");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("state.json"),
        r#"{"octet": 130, "home": "/home/dev", "vault_token": "t"}"#,
    )
    .unwrap();
    h.stub(OLDER_HELPER_STUB);
    let fix = "env `web` has an older umpio's helper: `umpio up -e web` updates it";
    let out = h.run(&["ssh-proxy", "web"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(flat(&out.stderr).contains(fix), "{}", out.all());
    // A rule is the gate's alone, which the helper doesn't stop.
    let out = h.run(&["allow", "-e", "web", "docs.rs"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(!flat(&out.all()).contains("older"), "{}", out.all());
}

#[test]
fn an_env_removed_with_yes_is_gone_from_the_list() {
    let h = Home::new();
    h.write_env("web", ENV);
    h.write_env("api", ENV);
    let out = h.ok(&["rm", "-e", "web", "--yes"]);
    assert!(out.stdout.contains("env `web` removed"), "{}", out.stdout);
    assert!(!h.env_file("web").exists());
    let list = h.ok(&["list"]).stdout;
    assert!(!list.lines().any(|l| l.starts_with("web ")), "{list}");
    assert!(list.lines().any(|l| l.starts_with("api ")), "{list}");
}

/// launchd's jobs while Apple's service waited on a network vmnet refused to create.
const STUCK_JOBS: &str = r#"#!/bin/sh
[ "$1" = list ] && printf 'PID\tStatus\tLabel\n79134\t0\tcom.apple.container.apiserver\n-\t1\tcom.apple.container.container-network-vmnet.umpio-dev-vault-out\n'
exit 0
"#;

impl Home {
    /// The runtime as Apple's `container` running `script`, and `launchctl` as
    /// [`STUCK_JOBS`]: the `PATH` that finds that one.
    fn apple_stub(&self, script: &str) -> String {
        let bin = self.dir.path().join("bin");
        for (name, text) in [("container", script), ("launchctl", STUCK_JOBS)] {
            std::fs::write(bin.join(name), text).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        std::fs::write(
            self.dir.path().join("umpio/config/config.toml"),
            format!(
                "version = 3\nruntime = \"{}\"\n",
                bin.join("container").display()
            ),
        )
        .unwrap();
        format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }
}

/// `umpio prune --yes` (whose first step is the runtime's service) on Apple's service as
/// `script`: it ends within `secs` with what it printed. A script hangs with `exec`, so the
/// kill reaches what holds the pipes, for a minute, which bounds a test whose kill never comes.
fn prune_on_apple(script: &str, secs: u64) -> Out {
    let h = Home::new();
    let path = h.apple_stub(script);
    let start = std::time::Instant::now();
    let out = h.run_with(&["prune", "--yes"], &[("PATH", &path)]);
    assert!(
        start.elapsed() < Duration::from_secs(secs),
        "took {:?}: {}",
        start.elapsed(),
        out.all()
    );
    assert_eq!(out.code, 1, "{}", out.all());
    out
}

#[test]
fn a_service_that_gives_no_answer_ends_the_command_naming_its_network() {
    let out = prune_on_apple(
        "#!/bin/sh\n[ \"$1 $2\" = 'system status' ] && exec sleep 60\nexit 0\n",
        30,
    );
    let error = flat(&out.stderr);
    assert!(
        error.contains("stuck on network `umpio-dev-vault-out`")
            && error.contains("`umpio setup` restarts the service"),
        "{}",
        out.stderr
    );
}

#[test]
fn a_start_that_waits_on_a_network_ends_naming_it() {
    let out = prune_on_apple(
        "#!/bin/sh\ncase \"$1 $2\" in\n  'system status') exit 1 ;;\n  \
         'system start') echo 'Testing access to container-apiserver...'; exec sleep 60 ;;\n\
         esac\nexit 0\n",
        30,
    );
    let error = flat(&out.stderr);
    assert!(
        error.contains("stuck on network `umpio-dev-vault-out`"),
        "{}",
        out.stderr
    );
}

/// What `path` holds, for a failing assertion.
fn show(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

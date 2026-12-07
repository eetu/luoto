//! A config file in an older format end to end, against the container runtime this build's
//! instance uses (`umpio-dev`), with its images built (`just images`): `just e2e`. It makes one
//! env there, `e2e-old-<pid>`, and a folder in your home folder, and removes both again;
//! `doctor --fix` runs on a config of its own (`UMPIO_HOME`), never the instance's.
//!
//! What only a real env shows: a format 1 file (`[model_servers]`, a `[shares]` folder) loading
//! with one line said once, an env started before its first share asking for a recreate, the
//! folder of this machine then live in the env (a new file arrives, a delete crosses, a key
//! folder stays out), the next save writing the current format with the old file kept, `umpio
//! rm` taking that copy too, and `doctor` reporting and rewriting an old file.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const UMPIO: &str = env!("CARGO_BIN_EXE_umpio");

fn umpio_in(home: Option<&Path>, args: &[&str]) -> Output {
    let mut c = Command::new(UMPIO);
    c.args(args).stdin(Stdio::null());
    if let Some(h) = home {
        c.env(shared::env_var!("HOME"), h);
    }
    c.output().unwrap()
}

fn umpio(args: &[&str]) -> Output {
    umpio_in(None, args)
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// stdout and stderr of a run that must have exited with `code`.
fn said(args: &[&str], code: i32) -> String {
    let out = umpio(args);
    assert_eq!(
        out.status.code(),
        Some(code),
        "umpio {args:?}:\n{}",
        text(&out)
    );
    text(&out)
}

/// What `script` prints in `env`, however it exits.
fn peek(env: &str, script: &str) -> String {
    let out = umpio(&["shell", "-e", env, "--", "sh", "-c", script]);
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Poll `check` until it holds, or fail with what it last saw.
fn eventually(what: &str, mut check: impl FnMut() -> Option<String>) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < Duration::from_secs(90) {
        match check() {
            None => return,
            Some(seen) => last = seen,
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{what}: still {last}");
}

/// Removes the env and the folder however the test ends.
struct Cleanup {
    env: String,
    folder: PathBuf,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = umpio(&["rm", "-e", &self.env, "--yes"]);
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

#[test]
#[ignore = "needs a container runtime and umpio's images; run with `just e2e`"]
fn a_format_1_file_loads_its_share_goes_live_and_the_next_save_upgrades_it() {
    let pid = std::process::id();
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let c = Cleanup {
        env: format!("e2e-old-{pid}"),
        folder: home.join(format!("umpio-e2e-{pid}")),
    };
    let e = c.env.as_str();
    std::fs::create_dir_all(c.folder.join(".ssh")).unwrap();
    std::fs::write(c.folder.join("a.txt"), "one").unwrap();
    std::fs::write(c.folder.join(".ssh/id"), "key").unwrap();

    said(&["init", "--virtual", "--name", e, "--yes"], 0);
    let st: serde_json::Value =
        serde_json::from_str(&said(&["status", "-e", e, "--json"], 0)).unwrap();
    let file = PathBuf::from(st["config"].as_str().expect("status names the env's file"));
    said(&["down", "-e", e], 0);

    // The env's file as luoto 0.7 wrote it: no `version`, model servers and a copied share.
    let now = std::fs::read_to_string(&file).unwrap();
    let current = now
        .lines()
        .find_map(|l| l.strip_prefix("version = "))
        .expect("init writes the current format")
        .to_string();
    let old: String = now
        .lines()
        .filter(|l| !l.starts_with("version"))
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        + &format!(
            "\n[model_servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n\n\
             [shares]\ndata = \"{}\"\n",
            c.folder.display()
        );
    std::fs::write(&file, &old).unwrap();

    let listed = said(&["server", "-e", e], 0);
    assert!(listed.contains("m http://localhost:8000"), "{listed}");
    let read_as = format!("read as {current}");
    assert_eq!(listed.matches(&read_as).count(), 1, "{listed}");
    let status = said(&["status", "-e", e], 0);
    assert_eq!(status.matches(&read_as).count(), 1, "said once: {status}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        old,
        "loading writes nothing"
    );

    // Started as it was made, without /shares: it says what it needs.
    said(&["up", "-e", e], 0);
    eventually("the share asks for a recreate", || {
        let st = said(&["status", "-e", e], 0);
        (!st.contains("--recreate")).then_some(st)
    });
    said(&["up", "-e", e, "--recreate"], 0);
    eventually("the folder arrives", || {
        let seen = peek(e, "cat /shares/data/a.txt");
        (seen != "one").then_some(seen)
    });
    assert_eq!(peek(e, "ls -A /shares/data"), "a.txt", "no key folder");
    std::fs::write(c.folder.join("b.txt"), "two").unwrap();
    std::fs::remove_file(c.folder.join("a.txt")).unwrap();
    eventually("a change and a delete cross", || {
        let seen = peek(e, "ls -A /shares/data; cat /shares/data/b.txt");
        (seen != "b.txt\ntwo").then_some(seen)
    });

    // Adding what it has already changes nothing, so nothing is written.
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            "http://localhost:8000",
            "--name",
            "m",
            "--api",
            "openai",
        ],
        0,
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), old);
    // The next save writes the current format and keeps the old file.
    said(
        &[
            "server",
            "add",
            "-e",
            e,
            "http://localhost:9000",
            "--name",
            "n",
        ],
        0,
    );
    let saved = std::fs::read_to_string(&file).unwrap();
    for want in [
        &format!("version = {current}"),
        "[servers.m]",
        "[servers.n]",
        "data = { from = ",
    ] {
        assert!(saved.contains(want), "{want}: {saved}");
    }
    assert!(!saved.contains("model_servers"), "{saved}");
    let kept = file.with_extension("toml.v1");
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), old);

    said(&["rm", "-e", e, "--yes"], 0);
    assert!(
        !file.exists() && !kept.exists(),
        "rm takes the old copy too"
    );

    // doctor on a config of its own: reports, rewrites with a copy, then finds it current.
    let iso = tempfile::tempdir().unwrap();
    let config = iso.path().join("config");
    std::fs::create_dir_all(config.join("envs")).unwrap();
    std::fs::copy(
        file.parent().unwrap().parent().unwrap().join("config.toml"),
        config.join("config.toml"),
    )
    .unwrap();
    let t = config.join("envs/t.toml");
    std::fs::write(
        &t,
        "[model_servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n",
    )
    .unwrap();
    let doctor = text(&umpio_in(Some(iso.path()), &["doctor"]));
    assert!(doctor.contains("is format 1"), "{doctor}");
    let fixed = text(&umpio_in(Some(iso.path()), &["doctor", "--fix"]));
    assert!(
        fixed.contains(&format!("rewritten in format {current}")),
        "{fixed}"
    );
    assert!(std::fs::read_to_string(&t).unwrap().contains("[servers.m]"));
    assert!(t.with_extension("toml.v1").exists());
    let again = text(&umpio_in(Some(iso.path()), &["doctor"]));
    assert!(
        again.contains(&format!("config: format {current}")),
        "{again}"
    );
}

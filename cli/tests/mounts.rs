//! Mounted folders end to end, a share and an env's own folder, against the container runtime
//! this build's instance uses (`umpio-dev`), with its images built (`just images`): `just
//! e2e`. Each test makes an env `e2e-<what>-<pid>` there and a folder of its own in the home
//! folder, and removes both again. The workspace's test sets this build's time to now, which
//! hands every watcher running it over to a new one, as a rebuild does.
//!
//! What only a real env shows: the folder's own files in the env, owned by its user, writes
//! from either side seen on the other, git agreeing with the index this machine wrote, the
//! mount back after a stop, a mount that outlives its watcher, and nothing of the folder lost
//! as the share or the env goes.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const UMPIO: &str = env!("CARGO_BIN_EXE_umpio");

/// What one command may take: a hang fails its test, naming the command, not the whole job.
const DEADLINE: Duration = Duration::from_secs(600);

/// A run of `umpio`, or, past [`DEADLINE`], what it had said when it was killed. Its output
/// ends as it exits: a process it started that holds the pipe (on Windows, one that inherited
/// it) would hang whoever reads it, so that fails too.
fn try_umpio(args: &[&str]) -> Result<Output, String> {
    let mut child = Command::new(UMPIO)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    /// What a pipe gave so far, and whether it has ended.
    type Got = Arc<Mutex<(Vec<u8>, bool)>>;
    let collect = |mut from: Box<dyn Read + Send>| -> Got {
        let got: Got = Arc::default();
        let to = got.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                to.lock().unwrap().0.extend_from_slice(&buf[..n]);
            }
            to.lock().unwrap().1 = true;
        });
        got
    };
    let stdout = collect(Box::new(child.stdout.take().unwrap()));
    let stderr = collect(Box::new(child.stderr.take().unwrap()));
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let ended = Instant::now();
    let closed = || stdout.lock().unwrap().1 && stderr.lock().unwrap().1;
    while !closed() && ended.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let held = !closed();
    let take = |b: &Got| std::mem::take(&mut b.lock().unwrap().0);
    let (stdout, stderr) = (take(&stdout), take(&stderr));
    let said = || {
        format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    };
    match status {
        None => Err(format!(
            "umpio {args:?} didn't end in {} s:\n{}",
            DEADLINE.as_secs(),
            said()
        )),
        Some(_) if held => Err(format!(
            "umpio {args:?} exited, but a process it started holds its output open:\n{}",
            said()
        )),
        Some(status) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
    }
}

fn umpio(args: &[&str]) -> Output {
    try_umpio(args).unwrap_or_else(|e| panic!("{e}"))
}

/// stdout and stderr of a run that must have exited with `code`.
fn said(args: &[&str], code: i32) -> String {
    let out = umpio(args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "umpio {args:?}:\n{text}");
    text
}

fn sh(env: &str, script: &str) -> String {
    said(&["shell", "-e", env, "--", "sh", "-c", script], 0)
}

/// What `script` prints in `env`, however it exits (a poll for what isn't there yet).
fn peek(env: &str, script: &str) -> String {
    let out = umpio(&["shell", "-e", env, "--", "sh", "-c", script]);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// What podman says of env `env`'s dev container, through umpio's VM's connection and inside
/// the VM, for a failure's message.
fn podman_saw(env: &str) -> String {
    let dev = format!("umpio-dev-{env}");
    let run = |args: &[&str]| match Command::new("podman")
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => format!(
            "$ podman {}\n{}{}",
            args.join(" "),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => format!("$ podman {}: {e}\n", args.join(" ")),
    };
    let vm = !cfg!(target_os = "linux");
    let conn: &[&str] = if vm { &["--connection", "umpio"] } else { &[] };
    let format = "{{.State.Status}}\t{{index .Config.Labels \"umpio.spec\"}}";
    let mut saw = run(&[conn, &["container", "inspect", "--format", format, &dev]].concat());
    saw += &run(&[conn, &["ps", "-a", "--format", "{{.Names}} {{.State}}"]].concat());
    if vm {
        saw += &run(&[
            "machine",
            "ssh",
            "umpio",
            "podman ps -a --format '{{.Names}} {{.State}}'",
        ]);
    }
    saw
}

/// Poll `check` until it holds, or fail with what it last saw.
fn eventually(what: &str, mut check: impl FnMut() -> Option<String>) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < Duration::from_secs(60) {
        match check() {
            None => return,
            Some(seen) => last = seen,
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{what}: still {last}");
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=e2e", "-c", "user.email=e2e@example.com"])
        .args(args)
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

/// `exe`, running, made new: a watcher hands over to it.
fn touch(exe: &str) {
    let mut open = std::fs::OpenOptions::new();
    #[cfg(unix)]
    open.read(true);
    // FILE_WRITE_ATTRIBUTES: Windows opens a running program for nothing that writes it.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::access_mode(&mut open, 0x100);
    let file = open.open(exe).unwrap();
    file.set_modified(SystemTime::now()).unwrap();
}

/// Its words, each run of space one space: a row wrapped by its table reads as one line.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A folder of the test's own in the home folder (a mounted folder is in it), holding a git
/// repository with an ignored `.env` and an ignored build folder.
fn project(prefix: &str) -> tempfile::TempDir {
    let home = std::env::home_dir().expect("a home folder");
    let folder = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(home)
        .unwrap();
    let f = folder.path();
    std::fs::write(f.join("a.txt"), "from here\n").unwrap();
    std::fs::write(f.join(".env"), "TOKEN=x\n").unwrap();
    std::fs::write(f.join(".gitignore"), "node_modules/\n.env\n").unwrap();
    std::fs::create_dir_all(f.join("node_modules/dep")).unwrap();
    std::fs::write(f.join("node_modules/dep/index.js"), "1\n").unwrap();
    git(f, &["init", "-q"]);
    git(f, &["add", "-A"]);
    git(f, &["commit", "-q", "-m", "first"]);
    folder
}

/// Removes the env however the test ends.
struct Env(String);

impl Drop for Env {
    fn drop(&mut self) {
        let _ = try_umpio(&["rm", "-e", &self.0, "--yes"]);
    }
}

#[test]
#[ignore = "needs a container runtime and umpio's images; run with `just e2e`"]
fn a_mounted_folder_is_the_same_folder_on_both_sides() {
    let folder = project("umpio-e2e-mount-");
    let f = folder.path();

    let env = Env(format!("e2e-mount-{}", std::process::id()));
    let e = env.0.as_str();
    said(&["init", "--virtual", "--name", e, "--yes"], 0);
    said(&["down", "-e", e], 0);
    let added = said(
        &[
            "share",
            "add",
            "-e",
            e,
            &f.to_string_lossy(),
            "--name",
            "code",
            "--mount",
        ],
        0,
    );
    assert!(added.contains("both ways"), "{added}");
    // Its dev container was made before the env's first mount: only a recreate mounts it.
    let recreate = format!("umpio up -e {e} --recreate");
    assert!(
        flat(&added).contains(&recreate),
        "{added}\n{}",
        podman_saw(e)
    );
    said(&["up", "-e", e], 0);
    eventually("status names the recreate", || {
        let st = flat(&said(&["status", "-e", e], 0));
        (!st.contains(&format!("mounted after `{recreate}`"))).then_some(st)
    });
    said(&["up", "-e", e, "--recreate"], 0);

    // Every file of the folder, the ignored and hidden ones too, owned by the env's user.
    eventually("the folder is mounted", || {
        let seen = peek(e, "cat /shares/code/a.txt");
        (!seen.contains("from here")).then_some(seen)
    });
    let listed = sh(
        e,
        "cd /shares/code && cat .env node_modules/dep/index.js && stat -c %u a.txt",
    );
    assert!(
        listed.contains("TOKEN=x") && listed.ends_with("1000\n"),
        "{listed}"
    );
    eventually("status says it is mounted", || {
        let st = said(&["status", "-e", e], 0);
        (!st.contains("code from") || !st.contains(": mounted")).then_some(st)
    });

    // git there agrees with the index written here, judging a file by its size and time.
    let status = sh(e, "git -C /shares/code status --porcelain");
    assert_eq!(status.trim(), "", "a clean tree reads as clean");
    let check = sh(e, "git -C /shares/code config core.checkStat");
    assert_eq!(check.trim(), "minimal");

    // Writes cross both ways.
    sh(
        e,
        "echo from the env > /shares/code/b.txt && mkdir -p /shares/code/out",
    );
    assert_eq!(
        std::fs::read_to_string(f.join("b.txt")).unwrap(),
        "from the env\n"
    );
    assert!(f.join("out").is_dir());
    std::fs::write(f.join("a.txt"), "edited here\n").unwrap();
    eventually("an edit here shows there", || {
        let seen = peek(e, "cat /shares/code/a.txt");
        (!seen.contains("edited here")).then_some(seen)
    });
    std::fs::remove_file(f.join("b.txt")).unwrap();
    eventually("a delete here shows there", || {
        let seen = peek(e, "ls -A /shares/code");
        seen.contains("b.txt").then_some(seen)
    });

    // A stop ends the mount; the next start mounts it again.
    said(&["down", "-e", e], 0);
    said(&["up", "-e", e], 0);
    eventually("mounted again", || {
        let seen = peek(e, "cat /shares/code/a.txt");
        (!seen.contains("edited here")).then_some(seen)
    });

    // `up` removes a folder no share names, never a mount. Who owns /shares differs by
    // runtime, so root plants it.
    eprintln!("{}", sh(e, "ls -land /shares; id"));
    sh(
        e,
        "sudo mkdir -p /shares/stray/deep && sudo touch /shares/stray/deep/f",
    );
    said(&["up", "-e", e], 0);
    let left = peek(e, "ls -A /shares; cat /shares/code/a.txt");
    assert!(
        !left.contains("stray") && left.contains("edited here"),
        "{left}"
    );
    assert!(f.join("a.txt").exists() && f.join(".git/HEAD").exists());

    // The share goes, and its folder in the env with it; nothing of this machine's.
    said(&["share", "rm", "-e", e, "code"], 0);
    eventually("the mount goes", || {
        let left = peek(e, "ls -A /shares");
        left.contains("code").then_some(left)
    });
    let kept = std::fs::read_to_string(f.join("a.txt")).unwrap();
    assert_eq!(kept, "edited here\n");
    assert!(f.join(".env").exists() && f.join("node_modules/dep/index.js").exists());

    // Mounted again, then the env goes while it is mounted: the folder stays whole.
    said(
        &[
            "share",
            "add",
            "-e",
            e,
            &f.to_string_lossy(),
            "--name",
            "code",
            "--mount",
        ],
        0,
    );
    eventually("mounted once more", || {
        let seen = peek(e, "cat /shares/code/a.txt");
        (!seen.contains("edited here")).then_some(seen)
    });
    drop(env);
    assert!(f.join("a.txt").exists() && f.join(".git/HEAD").exists());
    assert!(f.join("node_modules/dep/index.js").exists());
}

#[test]
#[ignore = "needs a container runtime and umpio's images; run with `just e2e`"]
fn a_mounted_workspace_is_the_folder_itself_and_outlives_its_watcher() {
    let folder = project("umpio-e2e-workspace-");
    let f = folder.path();
    let env = Env(format!("e2e-workspace-{}", std::process::id()));
    let e = env.0.as_str();
    said(
        &[
            "init",
            &f.to_string_lossy(),
            "--name",
            e,
            "--mount",
            "--yes",
        ],
        0,
    );

    // In place once `up` returns: every file of the folder, owned by the env's user.
    let listed = sh(
        e,
        "cd /workspace && cat a.txt .env node_modules/dep/index.js && stat -c %u a.txt",
    );
    assert!(
        listed.contains("from here") && listed.contains("TOKEN=x") && listed.ends_with("1000\n"),
        "{listed}"
    );
    eventually("status says it is mounted", || {
        let status = flat(&said(&["status", "-e", e], 0));
        (!status.contains("at /workspace: mounted")).then_some(status)
    });

    // git there agrees with the index written here; writes cross both ways, with no pull.
    let porcelain = sh(e, "git -C /workspace status --porcelain");
    assert_eq!(porcelain.trim(), "", "a clean tree reads as clean");
    let check = sh(e, "git -C /workspace config core.checkStat");
    assert_eq!(check.trim(), "minimal");
    sh(e, "echo from the env > /workspace/b.txt");
    assert_eq!(
        std::fs::read_to_string(f.join("b.txt")).unwrap(),
        "from the env\n"
    );
    std::fs::write(f.join("a.txt"), "edited here\n").unwrap();
    eventually("an edit here shows there", || {
        let seen = peek(e, "cat /workspace/a.txt");
        (!seen.contains("edited here")).then_some(seen)
    });
    let pulled = flat(&said(&["pull", "-e", e], 0));
    assert!(
        pulled.contains("what it writes is there already"),
        "{pulled}"
    );

    // A new watcher takes the mount over: what reads the folder meanwhile goes on.
    let handovers = || {
        said(&["logs", "watcher"], 0)
            .matches("handing over to")
            .count()
    };
    let before = handovers();
    let reader = std::thread::spawn({
        let e = e.to_string();
        move || {
            let script = "cd /workspace && i=0; while [ $i -lt 30 ]; do \
                          cat a.txt > /dev/null || exit 1; i=$((i+1)); sleep 0.5; done; echo held";
            let out = umpio(&["shell", "-e", &e, "--", "sh", "-c", script]);
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
    });
    touch(UMPIO);
    eventually("the watcher hands over", || {
        let n = handovers();
        (n <= before).then(|| format!("{n} handovers"))
    });
    sh(e, "echo after > /workspace/c.txt");
    assert_eq!(std::fs::read_to_string(f.join("c.txt")).unwrap(), "after\n");
    std::fs::write(f.join("a.txt"), "edited again\n").unwrap();
    eventually("an edit here shows there through the new watcher", || {
        let seen = peek(e, "cat /workspace/a.txt");
        (!seen.contains("edited again")).then_some(seen)
    });
    let read = reader.join().unwrap();
    assert!(read.contains("held"), "{read}");

    // A stop ends the mount; `up` mounts it again before it returns.
    said(&["down", "-e", e], 0);
    said(&["up", "-e", e], 0);
    let again = sh(e, "cat /workspace/a.txt");
    assert!(again.contains("edited again"), "{again}");

    // The env goes while it is mounted: the folder stays whole.
    drop(env);
    for kept in [
        "a.txt",
        "b.txt",
        "c.txt",
        ".env",
        ".git/HEAD",
        "node_modules/dep/index.js",
    ] {
        assert!(f.join(kept).exists(), "{kept}");
    }
}

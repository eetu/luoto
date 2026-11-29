//! Shares end to end, against the container runtime this build's instance uses
//! (`luoto-dev`), with its images built (`just images`): `just e2e`. It makes two envs there,
//! `e2e-share-src-<pid>` and `e2e-share-dst-<pid>`, and removes them again.
//!
//! What only real envs show: the watcher relaying `sandbox live-watch` in one env to
//! `sandbox live-apply` in the other, a change arriving as written inside the receiver (so a
//! watcher there sees it), what `.gitignore` keeps out, a link carried as a link, nothing
//! written through a link the receiver made (under gVisor), a delete, a local edit written
//! over, `luoto status` on both ends, a side that ends started again, waiting while the
//! source stops, and the helpers ending with their share.

#![cfg(unix)]

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const LUOTO: &str = env!("CARGO_BIN_EXE_luoto");

fn luoto(args: &[&str]) -> Output {
    Command::new(LUOTO)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// stdout and stderr of a luoto that must have exited with `code`.
fn said(args: &[&str], code: i32) -> String {
    let out = luoto(args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "luoto {args:?}:\n{text}");
    text
}

fn sh(env: &str, script: &str) -> String {
    said(&["shell", "-e", env, "--", "sh", "-c", script], 0)
}

/// What `script` prints in `env`, however it exits (a poll for what isn't there yet).
fn peek(env: &str, script: &str) -> String {
    let out = luoto(&["shell", "-e", env, "--", "sh", "-c", script]);
    String::from_utf8_lossy(&out.stdout).into_owned()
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

/// Removes the env however the test ends.
struct Env(String);

impl Drop for Env {
    fn drop(&mut self) {
        let _ = luoto(&["rm", "-e", &self.0, "--yes"]);
    }
}

#[test]
#[ignore = "needs a container runtime and luoto's images; run with `just e2e`"]
fn another_envs_folder_stays_live_and_nothing_comes_back() {
    let pid = std::process::id();
    let src = Env(format!("e2e-share-src-{pid}"));
    let dst = Env(format!("e2e-share-dst-{pid}"));
    let (a, b) = (src.0.as_str(), dst.0.as_str());
    said(&["init", "--virtual", "--name", a, "--yes"], 0);
    // The receiver's first `up` comes after the share: it starts with /shares.
    said(&["init", "--virtual", "--name", b, "--yes"], 0);
    said(&["down", "-e", b], 0);
    let added = said(&["share", "add", "-e", b, a, "--name", "code"], 0);
    assert!(
        added.contains("from") && added.contains("/shares/code"),
        "{added}"
    );
    said(&["up", "-e", b, "--recreate"], 0);

    sh(
        a,
        "mkdir -p /workspace/pkg /workspace/dist && printf 'dist/\\n' > /workspace/.gitignore \
         && echo built > /workspace/dist/out.js && printf 'print(1)\\n' > /workspace/pkg/job.py \
         && ln -sf /etc/passwd /workspace/leak",
    );
    eventually("the folder arrives", || {
        let seen = peek(b, "cat /shares/code/pkg/job.py; readlink /shares/code/leak");
        (!(seen.contains("print(1)") && seen.contains("/etc/passwd"))).then_some(seen)
    });
    // `dist` was made before the .gitignore leaving it out: it may cross, then goes.
    eventually("what .gitignore leaves out goes", || {
        let listed = sh(b, "cd /shares/code && find . | sort");
        listed.contains("dist").then_some(listed)
    });

    // A folder the receiver swapped for a link to its home: nothing lands through it (gVisor
    // opens a link to a folder despite O_NOFOLLOW), and status counts the write that failed.
    sh(a, "mkdir -p /workspace/trap");
    eventually("the folder arrives", || {
        let seen = peek(b, "test -d /shares/code/trap && echo there");
        (!seen.contains("there")).then_some(seen)
    });
    sh(
        b,
        "rmdir /shares/code/trap && ln -s /home/dev /shares/code/trap",
    );
    sh(a, "echo x > /workspace/trap/planted");
    eventually("the write through the link fails", || {
        let st = said(&["status", "-e", b], 0);
        (!st.contains("failed")).then_some(st)
    });
    let home = sh(b, "ls -A /home/dev");
    assert!(!home.contains("planted"), "{home}");

    // A change lands as a new file of the receiver's own (by rename), which its watchers see.
    let before = sh(b, "stat -c %i /shares/code/pkg/job.py");
    sh(a, "printf 'print(2)\\n' > /workspace/pkg/job.py");
    eventually("the change arrives as a new file", || {
        let seen = peek(
            b,
            "cat /shares/code/pkg/job.py; stat -c %i /shares/code/pkg/job.py",
        );
        (!(seen.contains("print(2)") && !seen.contains(before.trim()))).then_some(seen)
    });
    let sandbox = sh(b, "sandbox status");
    assert!(
        sandbox.contains("/shares/code") && sandbox.contains(a),
        "{sandbox}"
    );

    // A local edit is written over by the source's next change; a delete crosses.
    sh(b, "echo mine > /shares/code/pkg/job.py");
    sh(
        a,
        "printf 'print(3)\\n' > /workspace/pkg/job.py && rm /workspace/leak",
    );
    eventually("the source wins and the delete crosses", || {
        let seen = peek(b, "cat /shares/code/pkg/job.py; ls /shares/code");
        (!(seen.contains("print(3)") && !seen.contains("leak"))).then_some(seen)
    });
    eventually("status counts it", || {
        let st = said(&["status", "-e", b], 0);
        (!st.contains("written over")).then_some(st)
    });
    let st = said(&["status", "-e", a], 0);
    assert!(st.contains(&format!("code to {b}")), "{st}");

    // A side that ends is started again, and catches up. The bracket keeps the pattern from
    // matching the shell that runs it.
    sh(b, "pkill -f 'sandbox live-[a]pply'");
    sh(a, "echo again > /workspace/pkg/again.txt");
    eventually("the receiving side starts again and catches up", || {
        let seen = peek(b, "cat /shares/code/pkg/again.txt");
        (!seen.contains("again")).then_some(seen)
    });

    // While the source stops, the share waits; it resumes as the source starts.
    said(&["down", "-e", a], 0);
    eventually("it waits", || {
        let st = said(&["status", "-e", b], 0);
        (!st.contains("waiting for")).then_some(st)
    });
    said(&["up", "-e", a], 0);
    sh(a, "echo after > /workspace/pkg/after.txt");
    eventually("it resumes", || {
        let seen = peek(b, "cat /shares/code/pkg/after.txt");
        (!seen.contains("after")).then_some(seen)
    });

    // Removed: the watcher drops the relay, then the folder, so nothing writes it again.
    let rm = said(&["share", "rm", "-e", b, "code"], 0);
    assert!(rm.contains("now"), "{rm}");
    eventually("the folder goes", || {
        let gone = sh(b, "ls -A /shares");
        gone.contains("code").then_some(gone)
    });
    // Its helpers end with it (their stdin closes), so nothing makes the folder again.
    for env in [a, b] {
        eventually("the helpers end", || {
            let left = peek(env, "pgrep -af 'sandbox live-[aw]' || true");
            (!left.trim().is_empty()).then_some(left)
        });
    }
    std::thread::sleep(Duration::from_secs(3));
    let after = sh(b, "ls -A /shares");
    assert!(!after.contains("code"), "{after}");
    let home = sh(b, "ls -A /home/dev");
    assert!(!home.contains("planted"), "{home}");
}

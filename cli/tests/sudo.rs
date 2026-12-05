//! `sudo = false` end to end, against the container runtime this build's instance uses
//! (`luoto-dev`), with its images built (`just images`): `just e2e`. It makes one env there,
//! `e2e-sudo-<pid>`, and removes it again. On Apple's `container`, which can't keep a user from
//! root yet, it checks that luoto refuses instead.
//!
//! What only a real env shows: a dev container made with `no-new-privileges` passing its
//! self-test, sudo leading nowhere, a system package the user approves installed all the
//! same, programs the user plants first on its PATH never run by luoto's root work, init.sh
//! writing the user's files as the user, and `luoto sudo on` with a recreate giving sudo back.

#![cfg(unix)]

use std::process::{Command, Output, Stdio};

const LUOTO: &str = env!("CARGO_BIN_EXE_luoto");

fn luoto(args: &[&str]) -> Output {
    Command::new(LUOTO)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// stdout and stderr of a luoto that must have exited with `code`.
fn said(args: &[&str], code: i32) -> String {
    let out = luoto(args);
    assert_eq!(
        out.status.code(),
        Some(code),
        "luoto {args:?}:\n{}",
        text(&out)
    );
    text(&out)
}

/// What `script` prints in `env` as its user, however it exits.
fn peek(env: &str, script: &str) -> String {
    let out = luoto(&["shell", "-e", env, "--", "sh", "-c", script]);
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Removes the env however the test ends.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = luoto(&["rm", "-e", &self.0, "--yes"]);
    }
}

/// For every program on root's PATH (`luoto_shared::ROOT_PATH`), one of the same name first on
/// the user's that leaves a mark when root runs it and otherwise runs the real one; their names
/// in `~/.planted`.
const PLANT: &str = r##"mkdir -p ~/.local/bin && : >~/.planted
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
  for p in "$d"/*; do
    b=${p##*/}
    { [ -x "$p" ] && [ ! -e ~/.local/bin/"$b" ]; } || continue
    printf '#!/bin/sh\n[ "$(/usr/bin/id -u)" = 0 ] && /usr/bin/touch /tmp/root-ran\nexec %s "$@"\n' \
      "$p" >~/.local/bin/"$b"
    echo "$b" >>~/.planted
  done
done
cd ~/.local/bin && /usr/bin/xargs /bin/chmod +x <~/.planted && [ -s ~/.planted ] && echo planted"##;

/// What `doctor` says of env `env`: its self-test, up to the next env's.
fn doctor_of(env: &str) -> String {
    let doctor = text(&luoto(&["doctor"]));
    let start = doctor
        .find(&format!("env {env}: "))
        .unwrap_or_else(|| panic!("no self-test of `{env}`:\n{doctor}"));
    let rest = &doctor[start..];
    let end = rest[1..].find("\nenv ").map_or(rest.len(), |i| i + 1);
    rest[..end].to_string()
}

#[test]
#[ignore = "needs a container runtime and luoto's images; run with `just e2e`"]
fn with_sudo_off_the_envs_user_has_no_way_to_root() {
    let c = Cleanup(format!("e2e-sudo-{}", std::process::id()));
    let e = c.0.as_str();
    let made = luoto(&["init", "--virtual", "--name", e, "--no-sudo", "--yes"]);
    if text(&made).contains("Apple's `container`") {
        assert_eq!(made.status.code(), Some(1), "{}", text(&made));
        return;
    }
    assert_eq!(made.status.code(), Some(0), "{}", text(&made));

    let status = said(&["status", "-e", e], 0);
    assert!(status.contains("off: no root for its user"), "{status}");
    assert!(!status.contains("--recreate"), "made with it: {status}");
    let nnp = peek(e, "grep NoNewPrivs /proc/self/status");
    assert!(nnp.ends_with('1'), "{nnp}");
    // init.sh writes the user's files as the user.
    assert_eq!(peek(e, "stat -c %u ~/.zshrc"), "1000");
    let tested = doctor_of(e);
    assert!(
        tested
            .lines()
            .any(|l| l.contains("no_root") && l.trim_start().starts_with("ok")),
        "{tested}"
    );

    let shim = peek(e, "sudo -n true 2>&1; echo rc=$?");
    assert!(
        shim.contains("sudo is off") && shim.ends_with("rc=1"),
        "{shim}"
    );
    // The image's own sudo, past the stand-in, and su: neither becomes root.
    for root in ["/usr/bin/sudo -n id -u", "su root -c 'id -u' </dev/null"] {
        let tried = peek(e, &format!("{root} 2>/dev/null; echo rc=$?"));
        assert!(tried.contains("rc="), "{root} didn't run: {tried}");
        assert!(!tried.starts_with("0\n"), "{root}: {tried}");
    }

    // luoto's root work (an install the user approves, its reads at `up`, the install probe,
    // the port watch, the self-test) runs on root's own PATH, never the user's.
    assert_eq!(peek(e, PLANT), "planted");
    let asked = peek(
        e,
        "sandbox request --package hello --reason 'e2e: a package with sudo off' \
         >/dev/null 2>&1; echo rc=$?",
    );
    assert_eq!(asked, "rc=0");
    let pending: serde_json::Value =
        serde_json::from_str(&said(&["requests", "-e", e, "--json"], 0)).unwrap();
    let id = pending[0]["id"]
        .as_u64()
        .expect("the package request")
        .to_string();
    said(&["approve", "-e", e, &id, "--yes"], 0);
    assert_eq!(peek(e, "hello"), "Hello, world!");
    said(&["up", "-e", e], 0);
    said(&["status", "-e", e], 0);
    doctor_of(e);
    assert_eq!(
        peek(e, "/bin/ls /tmp/root-ran 2>/dev/null; echo done"),
        "done"
    );
    assert_eq!(
        peek(
            e,
            "cd ~/.local/bin && /usr/bin/xargs /bin/rm -f <~/.planted && echo removed"
        ),
        "removed"
    );

    // Back on, after the recreate `luoto sudo on` names; a link the user left at ~/.zshrc,
    // which outlives the container in the home volume, is written through by no one.
    let on = said(&["sudo", "on", "-e", e], 0);
    assert!(on.contains("--recreate"), "{on}");
    let status = said(&["status", "-e", e], 0);
    assert!(status.contains("on after `luoto up"), "{status}");
    let link = "cd ~ && rm -f .zshenv .zprofile .zshrc .zlogin && \
                ln -s /etc/luoto-planted .zshrc && echo linked";
    assert_eq!(peek(e, link), "linked");
    said(&["up", "-e", e, "--recreate"], 0);
    assert_eq!(peek(e, "sudo -n id -u"), "0");
    assert_eq!(
        peek(e, "[ -e /etc/luoto-planted ] && echo written || echo not"),
        "not"
    );

    // Off again on a container made with sudo: named for a recreate until then.
    let off = said(&["sudo", "off", "-e", e], 0);
    assert!(off.contains("--recreate"), "{off}");
    let status = said(&["status", "-e", e], 0);
    let words = status.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        words.contains("off: no root for its user after `luoto up"),
        "{status}"
    );
}

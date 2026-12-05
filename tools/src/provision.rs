//! `sandbox provision`: the steps `luoto up` sends (`luoto_shared::provision`), run in order by
//! one exec as root. Root's steps run as `sandbox root` runs them ([`crate::root::command`]); a
//! user's as `exec -u` would: the container's environment (this exec's, which luoto starts
//! without `sandbox root`) with the user's HOME, in the container's folder unless the step names
//! one, as the user's uid, gid and groups, set in the child before it runs anything. Here, as
//! root, nothing is opened but /etc/passwd and /etc/group.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::Result;
use luoto_shared::provision::{As, Outcome, Step};
use zeroize::Zeroizing;

pub fn run() -> Result<ExitCode> {
    // What luoto sends may hold secrets (env.sh): no core dump or ptrace reads it.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    let workdir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    std::env::set_current_dir("/")?;
    let (steps, inputs) = luoto_shared::provision::decode(std::io::stdin().lock())?;
    let users = Users {
        passwd: std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
        group: std::fs::read_to_string("/etc/group").unwrap_or_default(),
    };
    let mut out = std::io::stdout().lock();
    run_steps(
        &steps,
        inputs,
        |step, input| spawn(step, input, &workdir, &users),
        |o| {
            let line = serde_json::to_string(o)?;
            writeln!(out, "{line}")?;
            out.flush()
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

/// Each step in order, given its input, unless a step it runs after didn't succeed; `emit` gets
/// each outcome as it ends. An input is wiped once its step has run, before the next starts.
fn run_steps(
    steps: &[Step],
    inputs: Vec<Zeroizing<Vec<u8>>>,
    mut run: impl FnMut(&Step, &[u8]) -> Outcome,
    mut emit: impl FnMut(&Outcome) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut ok: Vec<bool> = Vec::with_capacity(steps.len());
    for (i, (step, input)) in steps.iter().zip(inputs).enumerate() {
        let o = if step.after.iter().all(|&a| ok.get(a) == Some(&true)) {
            Outcome {
                step: i,
                ..run(step, &input)
            }
        } else {
            Outcome::skipped(i)
        };
        drop(input);
        ok.push(o.ok());
        emit(&o)?;
    }
    Ok(())
}

/// The container's users and groups, as root reads them.
struct Users {
    passwd: String,
    group: String,
}

/// Whom a user's step runs as.
#[derive(Debug, PartialEq)]
struct Identity {
    uid: u32,
    gid: u32,
    home: String,
    groups: Vec<u32>,
}

impl Users {
    /// `user` (a name or uid) as /etc/passwd has it, with the groups /etc/group puts it in. Not
    /// root: root's steps are [`As::Root`].
    fn find(&self, user: &str) -> Result<Identity, String> {
        let entry = self
            .passwd
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .filter(|f| f.len() >= 7)
            .find(|f| f[0] == user || f[2] == user)
            .ok_or_else(|| format!("no user `{user}` in /etc/passwd"))?;
        let (Ok(uid), Ok(gid)) = (entry[2].parse::<u32>(), entry[3].parse::<u32>()) else {
            return Err(format!("user `{user}` has no uid and gid in /etc/passwd"));
        };
        if uid == 0 {
            return Err(format!("user `{user}` is root"));
        }
        let mut groups = vec![gid];
        for f in self.group.lines().map(|l| l.split(':').collect::<Vec<_>>()) {
            if let [_, _, g, members, ..] = f[..]
                && members.split(',').any(|m| m == entry[0])
                && let Ok(g) = g.parse::<u32>()
                && !groups.contains(&g)
            {
                groups.push(g);
            }
        }
        Ok(Identity {
            uid,
            gid,
            home: entry[5].to_string(),
            groups,
        })
    }
}

/// `step` as its identity runs it.
fn command(step: &Step, workdir: &Path, users: &Users) -> Result<Command, String> {
    let user = match &step.user {
        As::Root => return crate::root::command(&step.env, &step.argv).map_err(|e| e.to_string()),
        As::User(u) => users.find(u)?,
    };
    let Some((program, args)) = step.argv.split_first() else {
        return Err("nothing to run".into());
    };
    let mut c = Command::new(program);
    c.args(args)
        .env("HOME", &user.home)
        .current_dir(step.cwd.as_deref().map_or(workdir, Path::new));
    for var in &step.env {
        let (name, value) = var
            .split_once('=')
            .ok_or_else(|| format!("`{var}` is not NAME=value"))?;
        c.env(name, value);
    }
    become_user(&mut c, &user)?;
    Ok(c)
}

/// The child takes `user`'s groups, gid and uid before it runs the program: as root, no longer
/// root once it does. Nothing changes where this process already runs as that uid.
#[cfg(target_os = "linux")]
fn become_user(c: &mut Command, user: &Identity) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    if user.uid == unsafe { libc::getuid() } {
        return Ok(());
    }
    let (uid, gid, groups) = (user.uid, user.gid, user.groups.clone());
    // Between fork and exec: only the calls themselves, no allocation.
    unsafe {
        c.pre_exec(move || {
            if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn become_user(_: &mut Command, _: &Identity) -> Result<(), String> {
    Err("a user's steps run only in a dev container".into())
}

/// Run `step` with `input` on its stdin (when it reads one), and what it printed.
fn spawn(step: &Step, input: &[u8], workdir: &Path, users: &Users) -> Outcome {
    let failed = |code: i32, why: String| Outcome {
        ran: true,
        code: Some(code),
        stderr: format!("sandbox: {why}\n"),
        ..Default::default()
    };
    let mut c = match command(step, workdir, users) {
        Ok(c) => c,
        Err(why) => return failed(126, why),
    };
    c.stdin(if step.input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(child) => child,
        // As a shell answers: 127 for a program that isn't there, 126 for one that can't run.
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            return failed(code, format!("run {}: {e}", step.argv[0]));
        }
    };
    // Written beside the reads: a step may print before it has read all of its input.
    let output = std::thread::scope(|s| {
        if let Some(mut stdin) = child.stdin.take() {
            s.spawn(move || {
                let _ = stdin.write_all(input);
            });
        }
        child.wait_with_output()
    });
    match output {
        Ok(o) => Outcome {
            ran: true,
            code: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            ..Default::default()
        },
        Err(e) => failed(126, format!("wait for {}: {e}", step.argv[0])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luoto_shared::provision::sh;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                          dev:x:1000:1000::/home/dev:/usr/bin/fish\n\
                          broken:x:1001\n";
    const GROUP: &str = "root:x:0:\nwheel:x:10:root,dev\ndev:x:1000:\ndocker:x:999:dev,other\n";

    fn users() -> Users {
        Users {
            passwd: PASSWD.into(),
            group: GROUP.into(),
        }
    }

    #[test]
    fn a_user_is_found_by_name_or_uid_with_the_groups_it_is_in_and_never_root() {
        let dev = Identity {
            uid: 1000,
            gid: 1000,
            home: "/home/dev".into(),
            groups: vec![1000, 10, 999],
        };
        assert_eq!(users().find("dev"), Ok(dev));
        assert_eq!(users().find("1000").map(|i| i.uid), Ok(1000));
        for refused in ["root", "0", "nobody", "1001", "broken"] {
            assert!(users().find(refused).is_err(), "{refused}");
        }
    }

    /// Outcomes of `steps` run by `run_steps`, each "run" answering its first argument as its
    /// exit code, and the inputs each saw.
    fn ran(steps: &[Step], inputs: &[&[u8]]) -> (Vec<Outcome>, Vec<Vec<u8>>) {
        let mut seen = Vec::new();
        let mut outcomes = Vec::new();
        run_steps(
            steps,
            inputs.iter().map(|i| Zeroizing::new(i.to_vec())).collect(),
            |step, input| {
                seen.push(input.to_vec());
                Outcome {
                    ran: true,
                    code: step.argv[0].parse().ok(),
                    ..Default::default()
                }
            },
            |o| {
                outcomes.push(o.clone());
                Ok(())
            },
        )
        .unwrap();
        (outcomes, seen)
    }

    #[test]
    fn a_step_runs_only_after_the_steps_it_names_succeeded() {
        let steps = [
            Step::root(["0"]).stdin(),
            Step::root(["1"]).after(0),
            Step::root(["0"]).after(1),
            Step::root(["0"]).after(0),
        ];
        let (outcomes, seen) = ran(&steps, &[b"env", b"", b"", b""]);
        let ran: Vec<(usize, bool, bool)> =
            outcomes.iter().map(|o| (o.step, o.ran, o.ok())).collect();
        assert_eq!(
            ran,
            [
                (0, true, true),
                (1, true, false),
                (2, false, false),
                (3, true, true)
            ]
        );
        assert_eq!(seen, [b"env".to_vec(), vec![], vec![]]);
    }

    #[test]
    fn root_runs_in_its_own_environment_and_slash_with_its_stdin() {
        let step = Step::root(sh("pwd; echo \"$LUOTO_PROBE $HOME\"; cat"))
            .env("LUOTO_PROBE=1")
            .stdin();
        let o = spawn(&step, b"in", Path::new("/tmp"), &users());
        assert!(o.ok(), "{o:?}");
        assert_eq!(o.stdout, "/\n1 /root\nin");
    }

    #[test]
    fn a_missing_program_and_an_unknown_user_fail_as_a_shell_would() {
        let o = spawn(
            &Step::root(["/nonexistent/program"]),
            b"",
            Path::new("/"),
            &users(),
        );
        assert_eq!(o.code, Some(127), "{o:?}");
        let o = spawn(
            &Step::user("nobody", ["true"]),
            b"",
            Path::new("/"),
            &users(),
        );
        assert_eq!(o.code, Some(126));
        assert!(o.stderr.contains("no user `nobody`"), "{o:?}");
    }

    /// As root (a container): another user, with its groups and no way back. As a user: that
    /// user, as nothing changes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_users_step_runs_as_the_user_with_its_home_in_the_containers_folder() {
        let uid = match unsafe { libc::getuid() } {
            0 => 65534,
            me => me,
        };
        let them = Users {
            passwd: format!("them:x:{uid}:{uid}::/home/them:/bin/sh\n"),
            group: format!("extra:x:4242:root,them\nthem:x:{uid}:\n"),
        };
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = "pwd; echo \"$HOME\"; id -u; id -G; cat /proc/self/status | grep ^CapEff";
        let step = Step::user(&uid.to_string(), sh(script));
        let o = spawn(&step, b"", dir.path(), &them);
        let here = std::fs::canonicalize(dir.path()).unwrap();
        let lines: Vec<&str> = o.stdout.lines().collect();
        assert_eq!(
            lines[..3],
            [&here.display().to_string(), "/home/them", &uid.to_string()],
            "{o:?}"
        );
        if uid == 65534 {
            assert_eq!(lines[3], "65534 4242", "{o:?}");
            assert_eq!(lines[4], "CapEff:\t0000000000000000", "{o:?}");
        }
        let o = spawn(&step.clone().cwd("/"), b"", dir.path(), &them);
        assert!(o.stdout.starts_with("/\n"), "{o:?}");
    }
}

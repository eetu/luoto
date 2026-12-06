//! `sandbox root -- <argv>`: how the host starts what it runs as root in a dev container, init.sh
//! and every root `exec` (`runtime::Exec::root` on the host). The container's environment is
//! the image's, which may point HOME, a loader, an interpreter or apt's config at folders the
//! env's user writes. This binary is static, so no loader variable reaches it, and it replaces
//! itself with `argv` in root's own environment: [`path`], `HOME=/root`, `/` as its folder, and
//! the variables the host sets on the container (`shared::umpio_sets`).

use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use shared::identity::vars;

/// Run `argv` as described above, with `set` (`NAME=value`) added; returns only when it can't.
pub fn run(set: &[String], argv: &[String]) -> Result<ExitCode> {
    let e = command(set, argv)?.exec();
    eprintln!("sandbox: run {}: {e}", argv[0]);
    // As a shell answers: 127 for a program that isn't there, 126 for one that can't run.
    Ok(ExitCode::from(
        if e.kind() == std::io::ErrorKind::NotFound {
            127
        } else {
            126
        },
    ))
}

/// `argv` as described above, with `set` added (`sandbox provision` runs root's steps so).
pub fn command(set: &[String], argv: &[String]) -> Result<std::process::Command> {
    let Some((program, args)) = argv.split_first() else {
        bail!("nothing to run");
    };
    let mut c = std::process::Command::new(program);
    c.args(args)
        .env_clear()
        .envs(environment(std::env::vars_os(), set, others_write)?)
        .current_dir("/");
    Ok(c)
}

/// Root's environment from the container's (`from`): the variables the host sets, then PATH,
/// HOME and `set`.
fn environment(
    from: impl IntoIterator<Item = (OsString, OsString)>,
    set: &[String],
    writable: impl Fn(&Path) -> bool,
) -> Result<Vec<(OsString, OsString)>> {
    let from: Vec<(OsString, OsString)> = from.into_iter().collect();
    let var = |name: &str| from.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    let sudo_off = var(vars::SUDO).is_some_and(|v| v == "off");
    let image = var("PATH").and_then(|v| v.to_str()).unwrap_or_default();
    let root_path = path(image, sudo_off, writable);
    let mut env: Vec<(OsString, OsString)> = from
        .iter()
        .filter(|(n, _)| n.to_str().is_some_and(shared::umpio_sets))
        .cloned()
        .collect();
    env.push(("PATH".into(), root_path.into()));
    env.push(("HOME".into(), "/root".into()));
    for s in set {
        let (name, value) = s
            .split_once('=')
            .with_context(|| format!("`{s}` is not NAME=value"))?;
        env.push((name.into(), value.into()));
    }
    Ok(env)
}

/// Root's PATH: [`shared::ROOT_PATH`], then the folders of the image's own (`image`) it
/// lacks, for an image that keeps its tools elsewhere (`/opt/conda/bin`): all of them while the
/// env's user may become root anyway, else only those nobody else can change (`writable`).
pub fn path(image: &str, sudo_off: bool, writable: impl Fn(&Path) -> bool) -> String {
    let mut dirs: Vec<&str> = shared::ROOT_PATH.split(':').collect();
    for d in image.split(':') {
        if d.starts_with('/')
            && !dirs.contains(&d)
            && (!sudo_off || first_changeable([Path::new(d)], &writable).is_none())
        {
            dirs.push(d);
        }
    }
    dirs.join(":")
}

/// Whether someone other than root may change `p`, as root tells it: its owner and mode,
/// through links. False for a path that isn't there.
pub fn others_write(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.uid() != 0 || m.mode() & 0o022 != 0)
}

/// The first path among `dirs` that `writable` says can be changed: a folder or one above it
/// (where a missing one could be made), as named and as its links resolve; a program in it; or
/// where a link in it points, dangling or not.
pub fn first_changeable<'a>(
    dirs: impl IntoIterator<Item = &'a Path>,
    writable: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let changeable = |p: &Path| {
        let real = std::fs::canonicalize(p).ok();
        p.ancestors()
            .chain(real.iter().flat_map(|r| r.ancestors()))
            .find(|a| writable(a))
            .map(Path::to_path_buf)
    };
    for dir in dirs {
        if let Some(p) = changeable(dir) {
            return Some(p);
        }
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = entry.path();
            if writable(&p) {
                return Some(p);
            }
            if entry.file_type().is_ok_and(|t| t.is_symlink())
                && let Ok(to) = std::fs::read_link(&p)
                && let Some(c) = changeable(&dir.join(to))
            {
                return Some(c);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree under a temp folder where the folder `open` and files named `planted` are
    /// writable, as `access` answers: through links, and never for a path that isn't there.
    struct Tree {
        dir: tempfile::TempDir,
    }

    impl Tree {
        fn new() -> Self {
            let t = Tree {
                dir: tempfile::tempdir().unwrap(),
            };
            for d in ["sys/bin", "open/bin", "sys/links"] {
                std::fs::create_dir_all(t.at(d)).unwrap();
            }
            std::fs::write(t.at("sys/bin/tar"), "").unwrap();
            t
        }

        fn at(&self, p: &str) -> PathBuf {
            self.dir.path().join(p)
        }

        fn writable(&self) -> impl Fn(&Path) -> bool + '_ {
            let open = std::fs::canonicalize(self.at("open")).unwrap();
            move |p: &Path| {
                std::fs::canonicalize(p).is_ok_and(|real| real == open || real.ends_with("planted"))
            }
        }

        fn first(&self, dir: &str) -> Option<PathBuf> {
            first_changeable([self.at(dir).as_path()], self.writable())
        }
    }

    #[test]
    fn a_folder_nobody_else_writes_has_nothing_changeable() {
        assert_eq!(Tree::new().first("sys/bin"), None);
    }

    #[test]
    fn a_folder_under_a_writable_one_is_found_whether_it_is_there_or_not() {
        let t = Tree::new();
        assert_eq!(t.first("open/bin"), Some(t.at("open")));
        assert_eq!(t.first("open/gone/bin"), Some(t.at("open")));
    }

    #[test]
    fn a_writable_program_in_a_folder_is_found() {
        let t = Tree::new();
        std::fs::write(t.at("sys/bin/planted"), "").unwrap();
        assert_eq!(t.first("sys/bin"), Some(t.at("sys/bin/planted")));
    }

    #[test]
    fn a_link_into_a_writable_folder_is_found_dangling_or_not() {
        let t = Tree::new();
        std::os::unix::fs::symlink(t.at("open/bin"), t.at("sys/links/sh")).unwrap();
        assert_eq!(t.first("sys/links"), Some(t.at("open")));

        let t = Tree::new();
        std::os::unix::fs::symlink(t.at("open/not-yet"), t.at("sys/links/sh")).unwrap();
        assert_eq!(t.first("sys/links"), Some(t.at("open")));
    }

    #[test]
    fn a_folder_that_is_a_link_is_judged_where_it_leads() {
        let t = Tree::new();
        std::os::unix::fs::symlink(t.at("open/bin"), t.at("bin")).unwrap();
        let open = std::fs::canonicalize(t.at("open")).unwrap();
        assert_eq!(t.first("bin"), Some(open));
    }

    #[test]
    fn roots_environment_keeps_only_what_umpio_set_on_the_container() {
        let image = [
            ("HOME", "/home/jovyan"),
            ("LD_PRELOAD", "/home/dev/x.so"),
            ("APT_CONFIG", "/home/dev/apt.conf"),
            ("PYTHONPATH", "/home/dev/py"),
            ("PATH", "/home/dev/.local/bin:/usr/bin"),
            ("HTTPS_PROXY", "http://gate:3128"),
            ("SSL_CERT_FILE", "/etc/umpio/ca-bundle.pem"),
            (vars::SUDO, "off"),
        ]
        .map(|(n, v)| (OsString::from(n), OsString::from(v)));
        let env = environment(
            image,
            &[concat!(shared::env_var!("PROBE"), "=1").into()],
            |_| true,
        )
        .unwrap();
        let got: Vec<(&str, &str)> = env
            .iter()
            .map(|(n, v)| (n.to_str().unwrap(), v.to_str().unwrap()))
            .collect();
        assert_eq!(
            got,
            [
                ("HTTPS_PROXY", "http://gate:3128"),
                ("SSL_CERT_FILE", "/etc/umpio/ca-bundle.pem"),
                (vars::SUDO, "off"),
                ("PATH", shared::ROOT_PATH),
                ("HOME", "/root"),
                (vars::PROBE, "1"),
            ]
        );
        assert!(environment([], &["X".into()], |_| false).is_err());
    }

    #[test]
    fn roots_path_takes_the_images_folders_only_where_nobody_else_writes_them() {
        let t = Tree::new();
        let sys = t.at("sys/bin").display().to_string();
        let open = t.at("open/bin").display().to_string();
        let image = format!("{open}:/usr/bin:relative::{sys}");
        let base = shared::ROOT_PATH;
        assert_eq!(
            path(&image, false, t.writable()),
            format!("{base}:{open}:{sys}")
        );
        assert_eq!(path(&image, true, t.writable()), format!("{base}:{sys}"));
        assert_eq!(path("", true, t.writable()), base);
    }
}

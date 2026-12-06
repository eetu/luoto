//! Which env a folder or a name means.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::{self, EnvFile};
use crate::paths::Paths;

pub fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), directories::BaseDirs::new()) {
        (Some(rest), Some(b)) => b.home_dir().join(rest),
        _ => PathBuf::from(p),
    }
}

pub fn canonical(p: &str) -> Result<PathBuf> {
    let path = expand(p);
    path.canonicalize()
        .with_context(|| format!("{} does not exist", path.display()))
}

/// Whether `p` names a place on another machine, which merely looking it up reaches: a UNC
/// path (`\\server\share`, `//server/share`, `\\?\UNC\…`), to which Windows sends the user's
/// credentials, or `/net/<host>`, which macOS's automounter mounts. `\\?\C:\…` is a local
/// drive in Windows' long form.
pub fn network_path(p: &str) -> bool {
    let sep = |c: u8| c == b'/' || c == b'\\';
    let b = p.as_bytes();
    if b.len() >= 2 && sep(b[0]) && sep(b[1]) {
        let local_drive = b.len() >= 6
            && (b[2] == b'?' || b[2] == b'.')
            && sep(b[3])
            && b[4].is_ascii_alphabetic()
            && b[5] == b':';
        return !local_drive;
    }
    sep(b.first().copied().unwrap_or_default())
        && p[1..]
            .split(['/', '\\'])
            .next()
            .is_some_and(|first| first.eq_ignore_ascii_case("net"))
}

/// A valid env name from a directory or repo name: `My_Project` → `my-project`.
pub fn name_from(s: &str) -> String {
    let base = s
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(s)
        .trim_end_matches(".git");
    let mut out = String::new();
    for c in crate::azure::decode(base).chars() {
        let c = crate::repos::ascii_letter(c).to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out: String = out.trim_matches('-').chars().take(40).collect();
    out.trim_end_matches('-').to_string()
}

/// The env whose folder, or a repo folder of whose, contains `cwd`: the deepest one, and at
/// the same depth an env's own folder over another's repo.
pub fn env_for_dir(paths: &Paths, cwd: &Path) -> Result<Option<String>> {
    let mut best: Option<((usize, bool), String)> = None;
    // Other envs with the same folder, equally close: which one is meant, only `-e` says.
    let mut tied: Vec<String> = Vec::new();
    for name in config::list_envs(paths)? {
        let Ok(f) = EnvFile::load(paths, &name) else {
            continue;
        };
        let ws = &f.cfg.workspace;
        let folders = ws.dir.iter().map(|d| (d, true)).chain(
            ws.repos
                .values()
                .filter_map(|r| r.dir.as_ref())
                .map(|d| (d, false)),
        );
        for (dir, own) in folders {
            let Ok(dir) = canonical(dir) else { continue };
            if cwd.starts_with(&dir) {
                let rank = (dir.components().count(), own);
                match &best {
                    Some((r, n)) if rank == *r && *n != name => tied.push(name.clone()),
                    Some((r, _)) if rank <= *r => {}
                    _ => {
                        best = Some((rank, name.clone()));
                        tied.clear();
                    }
                }
            }
        }
    }
    if let Some((_, first)) = &best
        && !tied.is_empty()
    {
        bail!(
            "envs {} all have this folder; pick one with `-e <env>`",
            std::iter::once(first)
                .chain(&tied)
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(best.map(|(_, n)| n))
}

/// Resolve an env argument: a name, or `.`/nothing for the env of the current directory.
pub fn resolve(paths: &Paths, arg: Option<&str>) -> Result<String> {
    match arg {
        Some(n) if n != "." => {
            config::validate_name(n)?;
            Ok(n.to_string())
        }
        _ => {
            let cwd = std::env::current_dir()?.canonicalize()?;
            env_for_dir(paths, &cwd)?.with_context(|| no_env_here(paths, &cwd))
        }
    }
}

/// Why no env acts on `cwd`, naming the envs no folder leads to: those cloned from a remote.
fn no_env_here(paths: &Paths, cwd: &Path) -> String {
    let remote: Vec<String> = config::list_envs(paths)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| {
            EnvFile::load(paths, n)
                .is_ok_and(|f| f.cfg.workspace.dir.is_none() && f.cfg.workspace.url.is_some())
        })
        .collect();
    let mut msg = format!(
        "no env for {} — name one with -e, or create it here with `umpio init`",
        cwd.display()
    );
    if !remote.is_empty() {
        msg.push_str(&format!(
            "; envs cloned from a remote have no folder here, so -e picks them: {}",
            remote.join(", ")
        ));
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    use crate::config::{self, EnvFile};

    use crate::paths::Paths;

    #[test]
    fn names_from_dirs() {
        assert_eq!(name_from("/Users/x/dev/My_Project"), "my-project");
        assert_eq!(name_from("umpio/umpio.git"), "umpio");
        assert_eq!(name_from("/tmp/x/"), "x");
        assert_eq!(name_from("/x/Data%20Lake%20(TF)"), "data-lake-tf");
        assert_eq!(name_from("/x/Pääkäyttäjä"), "paakayttaja");
    }

    #[test]
    fn network_paths_are_told_from_local_ones() {
        for p in [
            r"\\server\share\proj",
            "//server/share/proj",
            r"\\?\UNC\server\share",
            r"\\.\UNC\server\share",
            r"/\server\share",
            "/net/host/export",
            "/NET/host",
            "/net",
        ] {
            assert!(network_path(p), "{p}");
        }
        for p in [
            "/Users/me/proj",
            r"C:\Users\me\proj",
            r"\\?\C:\Users\me\proj",
            "~/proj",
            "/network/x",
            "/home/me/net/x",
            "",
        ] {
            assert!(!network_path(p), "{p}");
        }
    }

    #[test]
    fn with_no_env_here_the_error_names_the_envs_cloned_from_a_remote() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let mut cfg = config::EnvConfig::default();
        cfg.workspace.url = Some("acme/web".into());
        EnvFile::create(&paths, "web", &cfg).unwrap();
        let mut own = config::EnvConfig::default();
        own.workspace.dir = Some(dir.path().display().to_string());
        EnvFile::create(&paths, "api", &own).unwrap();
        let msg = no_env_here(&paths, Path::new("/tmp"));
        assert!(msg.ends_with("so -e picks them: web"), "{msg}");
    }

    #[test]
    fn a_repo_folder_finds_its_env() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let platform = tempfile::tempdir().unwrap();
        let api = tempfile::tempdir().unwrap();
        let api_s = api.path().display().to_string();
        let mut cfg = config::EnvConfig::default();
        cfg.workspace.dir = Some(platform.path().display().to_string());
        cfg.workspace.repos.insert(
            "api".into(),
            config::Repo {
                dir: Some(api_s.clone()),
                ..Default::default()
            },
        );
        EnvFile::create(&paths, "platform", &cfg).unwrap();
        let sub = api.path().canonicalize().unwrap().join("src");
        assert_eq!(
            env_for_dir(&paths, &sub).unwrap().as_deref(),
            Some("platform")
        );
        // The repo's own env wins over the env it is a repo of.
        let mut own = config::EnvConfig::default();
        own.workspace.dir = Some(api_s.clone());
        EnvFile::create(&paths, "api", &own).unwrap();
        assert_eq!(env_for_dir(&paths, &sub).unwrap().as_deref(), Some("api"));
        // Two virtual workspaces with the same repo: neither is guessed.
        let mut virtual_ws = config::EnvConfig::default();
        virtual_ws.workspace.repos.insert(
            "api".into(),
            config::Repo {
                dir: Some(api_s),
                ..Default::default()
            },
        );
        EnvFile::create(&paths, "one", &virtual_ws).unwrap();
        EnvFile::create(&paths, "two", &virtual_ws).unwrap();
        std::fs::remove_file(paths.env_config("api")).unwrap();
        std::fs::remove_file(paths.env_config("platform")).unwrap();
        let e = env_for_dir(&paths, &sub).unwrap_err().to_string();
        assert!(e.contains("`one`, `two` all have this folder"), "{e}");
    }
}

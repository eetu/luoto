//! A host folder copied into an env.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail};

use super::COPY_SKIP;
use crate::base::{self, Base, Print};
use crate::env::{Ctx, UID};
use crate::names;
use crate::runtime::exec;

fn skip(rel: &Path) -> bool {
    rel.components()
        .any(|c| COPY_SKIP.contains(&c.as_os_str().to_string_lossy().as_ref()))
}

/// What a copy into the env takes from `src`, as relative paths with `true` for a folder, each
/// folder before what it holds. From a git repository that is the files git doesn't ignore
/// and the repository itself (`.git`), so ignored secrets (`.env`, `*.tfvars`, state files)
/// and build output stay out; from any other folder it is everything, with the repositories
/// inside read the same way. `COPY_SKIP` never goes.
pub fn copy_list(src: &Path) -> Result<Vec<(PathBuf, bool)>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    collect(src, Path::new(""), &mut out, &mut seen)?;
    Ok(out)
}

fn add(
    out: &mut Vec<(PathBuf, bool)>,
    seen: &mut std::collections::HashSet<PathBuf>,
    rel: PathBuf,
    dir: bool,
) {
    let mut parents: Vec<&Path> = rel
        .ancestors()
        .skip(1)
        .filter(|a| !a.as_os_str().is_empty())
        .collect();
    parents.reverse();
    for p in parents {
        if seen.insert(p.to_path_buf()) {
            out.push((p.to_path_buf(), true));
        }
    }
    // A file git lists twice (an unmerged one, once per stage) goes in once.
    if seen.insert(rel.clone()) {
        out.push((rel, dir));
    }
}

/// `rel` under `src`: through git when it is a work tree, else walked.
fn collect(
    src: &Path,
    rel: &Path,
    out: &mut Vec<(PathBuf, bool)>,
    seen: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    let dir = src.join(rel);
    // Only a repository's own root: a folder inside a bigger work tree (a home folder kept in
    // git with `*` ignored, say) would otherwise copy nothing.
    let files = dir
        .join(".git")
        .exists()
        .then(|| crate::detect::git_files(&dir))
        .flatten();
    let Some(files) = files else {
        if dir.join(".git").exists() {
            crate::progress::warn(&format!(
                "git can't list {}; copying all of it, ignored files included",
                dir.display()
            ));
        }
        return walk(src, rel, false, out, seen);
    };
    // Whether each folder above a listed path is a real one: git lists what its index holds,
    // and a folder since replaced by a symlink would lead the copy out of `src`.
    let mut linked: HashMap<PathBuf, bool> = HashMap::new();
    for f in files {
        let r = rel.join(f.trim_end_matches('/'));
        if skip(&r) {
            continue;
        }
        let through_link = r
            .ancestors()
            .skip(1)
            .filter(|a| !a.as_os_str().is_empty())
            .any(|a| {
                *linked.entry(a.to_path_buf()).or_insert_with(|| {
                    std::fs::symlink_metadata(src.join(a)).is_ok_and(|m| m.is_symlink())
                })
            });
        if through_link {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(src.join(&r)) else {
            // Tracked, but deleted in the work tree.
            continue;
        };
        if meta.is_dir() {
            // A repository git doesn't descend into: one inside this one, or a submodule.
            if src.join(&r).join(".git").exists() {
                collect(src, &r, out, seen)?;
            }
        } else if meta.is_file() || meta.is_symlink() {
            add(out, seen, r, false);
        }
    }
    let git = rel.join(".git");
    match std::fs::symlink_metadata(src.join(&git)) {
        Ok(m) if m.is_dir() => {
            add(out, seen, git.clone(), true);
            walk(src, &git, true, out, seen)?;
        }
        Ok(_) => add(out, seen, git, false),
        Err(_) => {}
    }
    Ok(())
}

/// Everything in `rel`, but a repository inside through [`collect`] (unless `plain`).
fn walk(
    src: &Path,
    rel: &Path,
    plain: bool,
    out: &mut Vec<(PathBuf, bool)>,
    seen: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    let path = src.join(rel);
    for entry in std::fs::read_dir(&path).with_context(|| format!("read {}", path.display()))? {
        let entry = entry?;
        let r = rel.join(entry.file_name());
        if skip(&r) {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            if !plain && entry.path().join(".git").exists() {
                collect(src, &r, out, seen)?;
            } else {
                add(out, seen, r.clone(), true);
                walk(src, &r, plain, out, seen)?;
            }
        } else if ft.is_file() || ft.is_symlink() {
            add(out, seen, r, false);
        }
    }
    Ok(())
}

/// What a copy into the env sent.
pub struct Pushed {
    pub count: usize,
    /// A fingerprint of each file and link sent, `.git` aside: the base later pulls compare
    /// with (`base.rs`).
    pub files: BTreeMap<String, Print>,
}

/// Say which repositories a copy takes hold a secret in their git config: it goes in with them,
/// readable by code in the sandbox.
fn warn_git_secrets(src: &Path, list: &[(PathBuf, bool)]) {
    for (rel, dir) in list {
        let is_config = !dir
            && rel.file_name().is_some_and(|n| n == "config")
            && rel
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == ".git");
        if !is_config {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(src.join(rel)) else {
            continue;
        };
        if let Some(what) = git_config_secret(&text) {
            crate::progress::warn(&format!(
                "{} holds {what}, which goes into the env with the repository, readable by \
                 code in the sandbox: keep it in a credential helper instead",
                crate::ssh::tilde(&src.join(rel))
            ));
        }
    }
}

/// What secret a git config holds, if any: a password or token in a remote's URL, or an
/// `http` `extraheader` (an authorization header for every request).
fn git_config_secret(text: &str) -> Option<&'static str> {
    const TOKEN_USERS: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "x-access-token",
        "oauth2",
    ];
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().trim_matches('"');
        if key == "extraheader" || key.ends_with(".extraheader") {
            return Some("an http extraheader");
        }
        if (key == "url" || key == "pushurl")
            && let Some((user, _, _)) = crate::repos::https_userinfo(value)
            && (user.contains(':') || TOKEN_USERS.iter().any(|t| user.starts_with(t)))
        {
            return Some("a token in a remote's URL");
        }
    }
    None
}

/// Copy a host directory into the env's workspace, or into its folder `sub` (a repo's name),
/// created if needed (host → sandbox is the trusted direction): what [`copy_list`] takes.
pub fn push(ctx: &Ctx, env: &str, src: &Path, sub: Option<&str>) -> Result<Pushed> {
    let list = copy_list(src)?;
    warn_git_secrets(src, &list);
    let dev = names::dev(env);
    let e = exec(&dev).stdin().user(UID);
    let args = match sub {
        None => e.argv(["tar", "-x", "-f", "-", "-C", "/workspace"]),
        // Into a hidden folder first, moved into place only once the whole archive is in, so
        // a copy cut short leaves no half-filled repo for the next `up` to take as done.
        Some(name) => e.argv([
            "sh",
            "-c",
            concat!(
                r#"t="/workspace/.$0."#,
                shared::product!(),
                r#"-copy"; rm -rf "$t" && mkdir "$t" && tar -x -f - -C "$t" && mv "$t" "/workspace/$0""#
            ),
            name,
        ]),
    };
    let mut child = ctx
        .rt
        .command()
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("start tar in the env")?;
    let stdin = child.stdin.take().context("stdin")?;
    let sent = send(stdin, src, &list);
    let pushed = match sent {
        Ok(p) => p,
        Err(e) => {
            // An archive cut short must not be taken as whole: the copy stops here.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "copying into the env failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(pushed)
}

/// Keep what a copy of `src` into the env sent as the base of that folder's pulls
/// (`base.rs`). Without it a pull still works, reviewed; an unattended one doesn't.
pub fn keep_base(
    ctx: &Ctx,
    env: &str,
    repo: Option<&str>,
    src: &Path,
    files: BTreeMap<String, Print>,
) {
    let base = Base {
        files,
        head: base::head_of(src),
    };
    if let Err(e) = base.save(&ctx.paths, env, repo) {
        crate::progress::warn(&format!(
            "what was copied isn't recorded ({e:#}): pulls of `{env}` need your review"
        ));
    }
}

/// Write `list` (of `src`) to `to` as a tar, fingerprinting each file from the bytes written.
fn send(to: impl Write, src: &Path, list: &[(PathBuf, bool)]) -> Result<Pushed> {
    let mut builder = tar::Builder::new(to);
    builder.follow_symlinks(false);
    let mut pushed = Pushed {
        count: 0,
        files: BTreeMap::new(),
    };
    for (rel, dir) in list {
        let path = src.join(rel);
        if *dir {
            builder.append_dir(rel, &path)?;
            continue;
        }
        let meta =
            std::fs::symlink_metadata(&path).with_context(|| format!("read {}", path.display()))?;
        let key = rel.to_string_lossy().replace('\\', "/");
        // The repository itself is no file a pull compares.
        let based = !rel.components().any(|c| c.as_os_str() == ".git");
        if meta.is_file() {
            let mut header = tar::Header::new_gnu();
            header.set_metadata(&meta);
            let file =
                std::fs::File::open(&path).with_context(|| format!("read {}", path.display()))?;
            let mut data = base::Hashing::new(file.take(meta.len()));
            builder
                .append_data(&mut header, rel, &mut data)
                .with_context(|| format!("read {}", path.display()))?;
            if data.read != meta.len() {
                bail!("{} changed while it was copied", path.display());
            }
            if based {
                let print = Print::of_file(data.finish(), base::executable(&meta));
                pushed.files.insert(key, print);
            }
        } else {
            builder
                .append_path_with_name(&path, rel)
                .with_context(|| format!("read {}", path.display()))?;
            if based
                && meta.is_symlink()
                && let Ok(target) = std::fs::read_link(&path)
            {
                pushed.files.insert(key, Print::of_link(&target));
            }
        }
        pushed.count += 1;
    }
    builder.into_inner()?.flush()?;
    Ok(pushed)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::{Path, PathBuf};

    use crate::base::{Base, Print};

    use crate::workspace::tests::plan_based;

    #[test]
    fn a_copy_fingerprints_the_bytes_it_sends() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join("src/a.rs"), b"fn a() {}").unwrap();
        std::fs::write(d.join(".git/HEAD"), b"ref: refs/heads/main").unwrap();
        std::fs::write(d.join("empty"), b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(d.join("run.sh"), b"#!/bin/sh").unwrap();
            std::fs::set_permissions(d.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::os::unix::fs::symlink("src/a.rs", d.join("l")).unwrap();
        }
        let list = vec![
            (PathBuf::from("src"), true),
            (PathBuf::from("src/a.rs"), false),
            (PathBuf::from(".git"), true),
            (PathBuf::from(".git/HEAD"), false),
            (PathBuf::from("empty"), false),
            #[cfg(unix)]
            (PathBuf::from("run.sh"), false),
            #[cfg(unix)]
            (PathBuf::from("l"), false),
        ];
        let mut tar = Vec::new();
        let pushed = send(&mut tar, d, &list).unwrap();
        assert_eq!(pushed.count, list.len() - 2);
        assert_eq!(
            pushed.files.get("src/a.rs"),
            Some(&Print::of_bytes(b"fn a() {}", false))
        );
        assert_eq!(
            pushed.files.get("empty"),
            Some(&Print::of_bytes(b"", false))
        );
        assert!(
            !pushed.files.contains_key(".git/HEAD"),
            "the repository is no pulled file"
        );
        #[cfg(unix)]
        {
            assert_eq!(
                pushed.files.get("run.sh"),
                Some(&Print::of_bytes(b"#!/bin/sh", true))
            );
            assert_eq!(
                pushed.files.get("l"),
                Some(&Print::of_link(Path::new("src/a.rs")))
            );
        }
        // What was sent is what the env's tar unpacks, and a pull of it unchanged finds
        // nothing to do against that base.
        let base = Base {
            files: pushed.files,
            head: None,
        };
        let plan = plan_based(&tar, d, &base);
        assert!(plan.entries.is_empty(), "{:?}", plan.entries);
        assert!(plan.deleted.is_empty() && plan.yours == 0);
    }

    #[test]
    fn a_git_config_holding_a_secret_is_named() {
        let remote = |url: &str| format!("[remote \"origin\"]\n\turl = {url}\n");
        assert_eq!(
            git_config_secret(&remote("https://x-access-token:ghs_abc@github.com/a/b.git")),
            Some("a token in a remote's URL")
        );
        assert_eq!(
            git_config_secret(&remote("https://ghp_abcdef@github.com/a/b.git")),
            Some("a token in a remote's URL")
        );
        assert_eq!(
            git_config_secret("[http \"https://ci.example/\"]\n\textraHeader = AUTHORIZATION: x\n"),
            Some("an http extraheader")
        );
        // A user name alone (Bitbucket's copied URLs) or ssh is no secret.
        for url in [
            "https://eetu@bitbucket.org/a/b.git",
            "git@github.com:a/b.git",
            "https://github.com/a/b.git",
        ] {
            assert_eq!(git_config_secret(&remote(url)), None, "{url}");
        }
    }

    #[test]
    fn copies_leave_out_what_git_ignores() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let git = |dir: &Path| {
            assert!(
                std::process::Command::new("git")
                    .args(["init", "-q"])
                    .arg(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let write = |rel: &str, text: &str| {
            let p = r.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        git(r);
        write(".gitignore", "secret.env\n.kube/\n");
        write("a.txt", "a");
        write("secret.env", "TOKEN=x");
        write(".kube/config", "x");
        write("node_modules/x.js", "x");
        git(&r.join("sub"));
        write("sub/.gitignore", "*.tfvars\n");
        write("sub/main.tf", "x");
        write("sub/prod.tfvars", "x");
        let list = copy_list(r).unwrap();
        let has = |p: &str| list.iter().any(|(rel, _)| rel == Path::new(p));
        for p in [
            ".gitignore",
            "a.txt",
            ".git",
            ".git/HEAD",
            "sub",
            "sub/main.tf",
            "sub/.git/HEAD",
        ] {
            assert!(has(p), "{p} is copied: {list:?}");
        }
        for p in [
            "secret.env",
            ".kube/config",
            "node_modules/x.js",
            "sub/prod.tfvars",
        ] {
            assert!(!has(p), "{p} stays out");
        }
        // Folders come before what they hold.
        let at = |p: &str| {
            list.iter()
                .position(|(rel, _)| rel == Path::new(p))
                .unwrap()
        };
        assert!(at("sub") < at("sub/main.tf"));
        // A plain folder holding the repo copies everything else, and the repo through git.
        let outer = tempfile::tempdir().unwrap();
        std::fs::write(outer.path().join("notes.md"), "n").unwrap();
        std::fs::rename(r, outer.path().join("repo")).unwrap();
        let list = copy_list(outer.path()).unwrap();
        let has = |p: &str| list.iter().any(|(rel, _)| rel == Path::new(p));
        assert!(has("notes.md") && has("repo/a.txt") && !has("repo/secret.env"));
    }
}

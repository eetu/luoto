//! A reviewed plan written to the host folder.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::pull::{Content, PlanEntry, PullPlan, Stamp};
use super::risky::safe_rel;

/// Which of a plan's entries a pull writes beyond the plain ones.
#[derive(Debug, Clone, Copy, Default)]
pub struct Take {
    /// Files host tools act on (`--include-risky`).
    pub risky: bool,
    /// Files changed in the folder too, replaced by the env's (`--overwrite`).
    pub conflicts: bool,
}

impl Take {
    pub fn takes(&self, e: &PlanEntry) -> bool {
        (self.conflicts || !e.conflict()) && (self.risky || e.risky.is_none())
    }
}

/// What applying a plan did.
#[derive(Debug, Default)]
pub struct Applied {
    pub written: Vec<String>,
    /// Risky entries left out.
    pub skipped: usize,
    /// Entries changed in the folder too, left out.
    pub conflicts: usize,
    /// Entries that couldn't be written, and why; the rest were.
    pub failed: Vec<(String, String)>,
    /// Why what was written may not survive a power cut: the sync to disk failed.
    pub unsynced: Option<String>,
}

/// Write a reviewed plan: its plain entries, and what `take` adds. An entry that can't be
/// written is reported and the rest go on; what was written is synced to disk.
pub fn apply_pull(plan: &PullPlan, take: Take) -> Applied {
    let mut done = Applied::default();
    let mut picked = Vec::new();
    for e in &plan.entries {
        if take.takes(e) {
            picked.push((e.path.clone(), temp_name()));
        } else if e.conflict() && !take.conflicts {
            done.conflicts += 1;
        } else {
            done.skipped += 1;
        }
    }
    let wrote = plan.write(&picked);
    done.written = wrote.written;
    done.failed = wrote.failed;
    done.unsynced = wrote.unsynced;
    done
}

impl PullPlan {
    /// Write the entries at `picked` (each with the temporary name it is written through) and
    /// sync them to disk.
    pub(crate) fn write(&self, picked: &[(String, String)]) -> Applied {
        let dest = PathBuf::from(&self.dir);
        let mut done = Applied::default();
        for (rel, tmp) in picked {
            let (Some(content), Some(stamp)) = (self.data.get(rel), self.stamps.get(rel)) else {
                done.failed
                    .push((rel.clone(), "it wasn't read from the env".to_string()));
                continue;
            };
            match write_entry(&dest, rel, content, tmp, stamp) {
                Ok(()) => done.written.push(rel.clone()),
                Err(err) => done.failed.push((rel.clone(), format!("{err:#}"))),
            }
        }
        done.unsynced = sync_written(&dest, &done.written)
            .err()
            .map(|e| e.to_string());
        done
    }
}

/// A name for a file being written, beside the one it becomes: random, so it is nobody's file.
pub(crate) fn temp_name() -> String {
    format!(
        "{}{}.tmp",
        shared::identity::TEMP_PREFIX,
        hex::encode(rand::random::<[u8; 8]>())
    )
}

/// The permission bits of a pulled file: those of the file it replaces, executable as the
/// env's is, or 0644/0755 for a new one.
#[cfg(unix)]
fn mode_for(existing: Option<u32>, executable: bool) -> u32 {
    match existing.map(|m| m & 0o777) {
        None if executable => 0o755,
        None => 0o644,
        // Whoever reads it runs it.
        Some(m) if executable => m | ((m & 0o444) >> 2),
        Some(m) => m & !0o111,
    }
}

/// Write `content` at `rel` under `dest`: into `tmp` beside it first (never through a file
/// already there), flushed, then renamed over it, so the file is the old or the new one;
/// only if what stands there is still what the plan saw (`was`). A write that fails leaves no
/// temp file.
pub(crate) fn write_entry(
    dest: &Path,
    rel: &str,
    content: &Content,
    tmp: &str,
    was: &Stamp,
) -> Result<()> {
    let target = dest.join(rel);
    ensure_parents_inside(dest, &target)?;
    let parent = target.parent().context("no parent")?;
    let tmp = parent.join(tmp);
    let old = std::fs::symlink_metadata(&target).ok();
    if old.as_ref().is_some_and(|m| m.is_dir()) {
        bail!("a folder is there");
    }
    let made = (|| -> Result<()> {
        match content {
            Content::File { bytes, executable } => {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)?;
                f.write_all(bytes)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let was = old
                        .as_ref()
                        .filter(|m| m.is_file())
                        .map(|m| m.permissions().mode());
                    f.set_permissions(std::fs::Permissions::from_mode(mode_for(was, *executable)))?;
                }
                #[cfg(not(unix))]
                let _ = executable;
                flush(&f)?;
            }
            Content::Link(t) => {
                #[cfg(unix)]
                std::os::unix::fs::symlink(t, &tmp)?;
                #[cfg(not(unix))]
                {
                    let _ = t;
                    bail!("a symlink, which luoto doesn't write on this system");
                }
            }
        }
        // Asked last, so the time in which a save here could be lost is as short as it gets.
        if Stamp::of(&target) != *was {
            bail!("it changed here while the pull ran");
        }
        // Over a link too: rename replaces the link itself.
        std::fs::rename(&tmp, &target)?;
        Ok(())
    })();
    if made.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    made.with_context(|| format!("couldn't write {}", target.display()))
}

/// Hand `f`'s data to the disk. Plain `fsync`: on macOS `sync_all` also waits for the disk to
/// empty its cache, which [`sync_written`] asks once for a whole pull.
pub(crate) fn flush(f: &std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is `f`'s, open for the length of the call.
        if unsafe { libc::fsync(f.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    f.sync_all()
}

/// Make the files written at `rels` under `dest` last through a power cut: each one's folder
/// is flushed (the rename is the folder's change; the files were flushed as written), then
/// the disk is asked once to write out its cache.
pub(crate) fn sync_written(dest: &Path, rels: &[String]) -> std::io::Result<()> {
    if rels.is_empty() {
        return Ok(());
    }
    // Windows opens no folder as a file; its renames are journaled by NTFS.
    if cfg!(unix) {
        let folders: BTreeSet<PathBuf> = rels
            .iter()
            .filter_map(|r| dest.join(r).parent().map(Path::to_path_buf))
            .collect();
        for d in &folders {
            flush(&std::fs::File::open(d)?)?;
        }
        std::fs::File::open(dest)?.sync_all()?;
    }
    Ok(())
}

/// Whether `target` is a plain path under `root` whose folders, as far as they exist, are
/// folders and no links: one a pull could have written.
pub(crate) fn plain_inside(root: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(root) else {
        return false;
    };
    if safe_rel(rel).is_none() {
        return false;
    }
    let mut cur = root.to_path_buf();
    let parts: Vec<_> = rel.components().collect();
    for c in &parts[..parts.len().saturating_sub(1)] {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => return false,
            Err(_) => return true,
        }
    }
    true
}

/// Create the parents of `target` inside `root`, refusing to walk through a symlink (which
/// could point anywhere on the host).
fn ensure_parents_inside(root: &Path, target: &Path) -> Result<()> {
    let parent = target.parent().context("no parent")?;
    let rel = parent
        .strip_prefix(root)
        .context("path outside the folder")?;
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        let Component::Normal(_) = c else {
            bail!("{} leaves the folder", target.display());
        };
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!(
                    "{} is a symlink on the host; refusing to write through it",
                    cur.display()
                )
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!("{} exists and is not a directory", cur.display()),
            Err(_) => std::fs::create_dir(&cur)?,
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use std::path::Path;

    use crate::workspace::tests::{PLAIN, RISKY, plan_of, tarball, temp_files};

    #[cfg(unix)]
    #[test]
    fn a_journaled_path_is_used_again_only_if_a_pull_could_have_written_it() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.join("src")).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.join("link")).unwrap();
        assert!(plain_inside(d, &d.join("src/a.rs")));
        assert!(plain_inside(d, &d.join("new/deep/a.rs")));
        assert!(!plain_inside(d, &d.join("link/a.rs")));
        assert!(!plain_inside(d, &d.join("../x")));
        assert!(!plain_inside(d, outside.path()));
        assert!(!plain_inside(d, d));
    }

    #[cfg(unix)]
    #[test]
    fn a_pull_writes_through_names_of_its_own_and_keeps_a_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let mode = |p: &str| std::fs::metadata(d.join(p)).unwrap().permissions().mode() & 0o777;
        // A file of yours by the old temp name, a private file, and a folder where a file goes.
        std::fs::write(d.join("notes.luoto-tmp"), b"mine").unwrap();
        std::fs::write(d.join("key.pem"), b"old").unwrap();
        std::fs::set_permissions(d.join("key.pem"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::create_dir(d.join("blocked")).unwrap();
        let raw = tarball(
            &[
                ("./notes", b"n", 0o644),
                ("./key.pem", b"new", 0o644),
                ("./blocked", b"x", 0o644),
                ("./new.sh", b"#!/bin/sh", 0o755),
                ("./sub/plain.txt", b"p", 0o600),
            ],
            &[],
        );
        let done = apply_pull(&plan_of(&raw, d, &[]), RISKY);
        assert_eq!(done.failed.len(), 1, "{:?}", done.failed);
        assert_eq!(done.failed[0].0, "blocked");
        assert_eq!(done.written.len(), 4);
        assert_eq!(std::fs::read(d.join("notes.luoto-tmp")).unwrap(), b"mine");
        assert_eq!(std::fs::read(d.join("key.pem")).unwrap(), b"new");
        assert_eq!(mode("key.pem"), 0o600, "the mode it had");
        assert_eq!(mode("new.sh"), 0o755);
        assert_eq!(
            mode("sub/plain.txt"),
            0o644,
            "a new file gets 0644, whatever the env's"
        );
        // Nothing of the writing is left, in a folder that took a file or one that refused.
        assert!(temp_files(d).is_empty() && temp_files(&d.join("sub")).is_empty());
        assert!(d.join("blocked").is_dir());

        assert_eq!(mode_for(None, false), 0o644);
        assert_eq!(mode_for(Some(0o100600), true), 0o700);
        assert_eq!(mode_for(Some(0o640), true), 0o750);
        assert_eq!(mode_for(Some(0o755), false), 0o644);
        assert_eq!(mode_for(Some(0o4755), true), 0o755, "no setuid bit is kept");
    }

    #[cfg(unix)]
    #[test]
    fn a_pulled_link_replaces_what_was_there_in_one_step() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("a"), b"a").unwrap();
        std::fs::write(d.join("l"), b"a file").unwrap();
        let raw = tarball(&[], &[("./l", "a")]);
        let done = apply_pull(&plan_of(&raw, d, &[]), RISKY);
        assert_eq!(done.written, ["l"]);
        assert_eq!(std::fs::read_link(d.join("l")).unwrap(), Path::new("a"));
        assert!(temp_files(d).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_writing_through_host_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("src")).unwrap();
        let raw = tarball(
            &[("./src/x.rs", b"x", 0o644), ("./ok.rs", b"ok", 0o644)],
            &[],
        );
        let plan = plan_of(&raw, dir.path(), &[]);
        // The one that can't be written is named, and the rest are written.
        let done = apply_pull(&plan, PLAIN);
        assert_eq!(done.written, ["ok.rs"]);
        assert_eq!(done.failed.len(), 1);
        assert_eq!(done.failed[0].0, "src/x.rs");
        assert!(done.failed[0].1.contains("symlink"), "{:?}", done.failed);
        assert!(!outside.path().join("x.rs").exists());
    }
}

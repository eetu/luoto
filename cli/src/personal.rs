//! The dev user's own shell experience, applied on every `up`: the login shell, files from
//! `<config>/home/` (dotfiles) and the host's git identity. Everything flows host → sandbox,
//! the trusted direction; nothing is read back.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use luoto_shared::provision::{Outcome, Step, sh_with};
use zeroize::Zeroizing;

use crate::config::EnvConfig;
use crate::env::{Ctx, UID};
use crate::provision::{self, Batch, Ix, Ran};

/// What `up` sets in the dev user's `home` ([`steps`]), to report once its batch ran.
pub struct Planned {
    /// The shell asked for and its step, or why it can't be set.
    shell: Option<Result<(String, Ix), String>>,
    git: Option<Ix>,
    /// The home files' step and how many files it copies, or why they weren't packed.
    home: Option<Result<(Ix, usize), String>>,
}

/// The login shell, the git identity and the home files into the dev user's `home`, as steps
/// of `b` that run after step `after`.
pub fn steps(ctx: &Ctx, cfg: &EnvConfig, home: &str, b: &mut Batch, after: Ix) -> Planned {
    let shell = preferred_shell(ctx, cfg).map(|shell| {
        if !valid_shell(&shell) {
            return Err(format!("`{shell}` is not a shell name or path"));
        }
        let ix = b.add(set_shell_step(&shell).after(after));
        Ok((shell, ix))
    });
    let git = git_identity_step().map(|s| b.add(s.after(after)));
    let home = match home_input(ctx) {
        Ok(None) => None,
        Ok(Some((tar, n))) => Some(Ok((b.add_input(home_step(home).after(after), tar), n))),
        Err(e) => Some(Err(format!("{e:#}"))),
    };
    Planned { shell, git, home }
}

impl Planned {
    /// The step that copies the home files, if any are copied.
    pub fn home(&self) -> Option<Ix> {
        match self.home {
            Some(Ok((ix, _))) => Some(ix),
            _ => None,
        }
    }

    /// Say what changed (`quiet`: only what failed). A shell root's PATH lacks is set by the path
    /// the user finds it at, on execs of their own.
    pub fn report(self, ctx: &Ctx, env: &str, ran: &mut Ran, quiet: bool) {
        match self.shell.map(|s| {
            let (shell, ix) = s.map_err(anyhow::Error::msg)?;
            let mut first = Some(ended(ran.take(ix)));
            set_shell_with(
                &shell,
                |shell| match first.take() {
                    Some(e) => Ok(e),
                    None => Ok(ended(provision::run(
                        ctx,
                        env,
                        &set_shell_step(shell),
                        None,
                    ))),
                },
                |shell| {
                    let lookup = Step::user(UID, sh_with(r#"command -v "$1""#, [shell]));
                    provision::output(provision::run(ctx, env, &lookup, None)).ok()
                },
            )
        }) {
            Some(Ok(Some(path))) if !quiet => {
                crate::progress::say(|| println!("login shell: {}", crate::text::display(&path)))
            }
            Some(Err(e)) => crate::progress::warn(&format!("login shell not changed ({e:#})")),
            _ => {}
        }
        if let Some(ix) = self.git
            && let Err(e) = provision::output(ran.take(ix))
        {
            crate::progress::warn(&format!("git identity not set in the env ({e:#})"));
        }
        let copied = self.home.map(|h| {
            let (ix, n) = h.map_err(anyhow::Error::msg)?;
            provision::output(ran.take(ix)).map(|_| n)
        });
        match copied {
            Some(Ok(n)) if !quiet => crate::progress::say(|| {
                println!(
                    "copied {n} file(s) from {} into the env's home",
                    crate::ssh::tilde(&ctx.paths.home_files())
                )
            }),
            Some(Err(e)) => crate::progress::warn(&format!("home files not copied ({e:#})")),
            _ => {}
        }
    }
}

/// Seeded into a new home folder: the start of the files people tweak.
const SEED: &[(&str, &str)] = &[(
    ".claude/settings.json",
    "{\n  \"$schema\": \"https://json.schemastore.org/claude-code-settings.json\"\n}\n",
)];

/// Create the home folder with starter files, unless it exists.
pub fn seed_home(dir: &Path) -> Result<bool> {
    if dir.exists() {
        return Ok(false);
    }
    for (rel, text) in SEED {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, text)?;
    }
    Ok(true)
}

/// The env's `shell`, then config.toml's, then the host's own login shell. `None` keeps the
/// image's default.
fn preferred_shell(ctx: &Ctx, cfg: &EnvConfig) -> Option<String> {
    cfg.shell
        .clone()
        .or_else(|| ctx.global.shell.clone())
        .or_else(host_shell)
}

fn host_shell() -> Option<String> {
    let s = std::env::var("SHELL").ok()?;
    let name = Path::new(&s).file_name()?.to_str()?;
    ["fish", "zsh", "bash"]
        .contains(&name)
        .then(|| name.to_string())
}

fn valid_shell(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

/// Prints the shell's path when it changed; exit 3 = not installed in the image.
const SET_SHELL: &str = r#"s=$(command -v "$1") || exit 3
cur=$(awk -F: -v u="$2" '$3==u{print $7; exit}' /etc/passwd)
[ "$cur" = "$s" ] && exit 0
grep -qx "$s" /etc/shells 2>/dev/null || echo "$s" >>/etc/shells
awk -F: -v OFS=: -v u="$2" -v s="$s" '$3==u{$7=s}1' /etc/passwd >/etc/passwd.luoto &&
  cat /etc/passwd.luoto >/etc/passwd && rm -f /etc/passwd.luoto && echo "$s""#;

/// How `SET_SHELL` ended: its exit code, stdout and stderr.
type Ended = (Option<i32>, String, String);

fn ended(o: Outcome) -> Ended {
    (o.code, o.stdout, o.stderr)
}

/// Root sets the dev user's login shell to `shell` (`SET_SHELL`).
fn set_shell_step(shell: &str) -> Step {
    Step::root(sh_with(SET_SHELL, [shell, UID]))
}

/// `set` (root's `SET_SHELL`) sets `shell`, looking on root's PATH; a bare name it doesn't find
/// is looked up as the image's user finds it (`lookup`), and set by that path.
fn set_shell_with(
    shell: &str,
    mut set: impl FnMut(&str) -> Result<Ended>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<String>> {
    if !valid_shell(shell) {
        bail!("`{shell}` is not a shell name or path");
    }
    let mut out = set(shell)?;
    if out.0 == Some(3)
        && !shell.contains('/')
        && let Some(path) = lookup(shell)
            .map(|p| p.trim().to_string())
            .filter(|p| p.starts_with('/') && valid_shell(p))
    {
        out = set(&path)?;
    }
    match out.0 {
        Some(0) => {
            let path = out.1.trim().to_string();
            Ok((!path.is_empty()).then_some(path))
        }
        Some(3) => bail!("`{shell}` is not installed in the env's image"),
        _ => bail!("{}", out.2.trim()),
    }
}

pub fn host_git(key: &str) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--global", "--includes", "--get", key])
        .output()
        .ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// The host's git author identity as system config, so commits made in the env are yours and
/// a `~/.gitconfig` in the env's home still overrides it. None without one.
fn git_identity_step() -> Option<Step> {
    let (name, email) = (host_git("user.name"), host_git("user.email"));
    if name.is_none() && email.is_none() {
        return None;
    }
    Some(Step::root(sh_with(
        r#"command -v git >/dev/null || exit 0
[ -z "$1" ] || git config --system user.name "$1"
[ -z "$2" ] || git config --system user.email "$2""#,
        [
            name.as_deref().unwrap_or(""),
            email.as_deref().unwrap_or(""),
        ],
    )))
}

struct Entry {
    path: PathBuf,
    rel: PathBuf,
    dir: bool,
}

/// Everything under `src`, following symlinks (a link to your dotfiles repo copies what it
/// points at). `.git` and Finder litter are skipped.
fn collect(src: &Path) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut seen = HashSet::from([src.canonicalize()?]);
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
            let path = entry?.path();
            let name = path.file_name().unwrap_or_default();
            if name == ".git" || name == ".DS_Store" {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let rel = path.strip_prefix(src)?.to_path_buf();
            if meta.is_dir() {
                if !seen.insert(path.canonicalize()?) {
                    continue;
                }
                stack.push(path.clone());
                out.push(Entry {
                    path,
                    rel,
                    dir: true,
                });
            } else if meta.is_file() {
                out.push(Entry {
                    path,
                    rel,
                    dir: false,
                });
            }
        }
    }
    Ok(out)
}

/// The dev user extracts the home files into `home`.
fn home_step(home: &str) -> Step {
    Step::user(UID, ["tar", "-x", "-f", "-", "-C", home]).stdin()
}

/// The home files as a tar for [`home_step`], and how many files it holds; none without any.
fn home_input(ctx: &Ctx) -> Result<Option<(Zeroizing<Vec<u8>>, usize)>> {
    let src = ctx.paths.home_files();
    if !src.is_dir() {
        return Ok(None);
    }
    let entries = collect(&src)?;
    let files = entries.iter().filter(|e| !e.dir).count();
    if files == 0 {
        return Ok(None);
    }
    let mut builder = tar::Builder::new(Vec::new());
    for e in &entries {
        if e.dir {
            builder.append_dir(&e.rel, &e.path)?;
        } else {
            builder.append_path_with_name(&e.path, &e.rel)?;
        }
    }
    Ok(Some((Zeroizing::new(builder.into_inner()?), files)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_root_doesnt_find_is_set_where_the_user_finds_it() {
        let set = |shell: &str| -> Result<Ended> {
            Ok(match shell {
                "/home/dev/.local/bin/fish" => (Some(0), format!("{shell}\n"), String::new()),
                _ => (Some(3), String::new(), String::new()),
            })
        };
        let on_users_path = |_: &str| Some("/home/dev/.local/bin/fish\n".to_string());
        assert_eq!(
            set_shell_with("fish", set, on_users_path)
                .unwrap()
                .as_deref(),
            Some("/home/dev/.local/bin/fish")
        );
        // A path is root's to find; a lookup that finds no path, or none, leaves it missing.
        let asked = std::cell::Cell::new(false);
        let lookup = |_: &str| {
            asked.set(true);
            None
        };
        assert!(set_shell_with("/opt/fish", set, lookup).is_err());
        assert!(!asked.get());
        for found in [None, Some("fish: not found".to_string())] {
            let err = set_shell_with("fish", set, |_| found.clone()).unwrap_err();
            assert!(err.to_string().contains("not installed"), "{err}");
        }
    }

    #[test]
    fn shell_names() {
        assert!(valid_shell("zsh"));
        assert!(valid_shell("/usr/bin/fish"));
        assert!(!valid_shell(""));
        assert!(!valid_shell("zsh; rm -rf /"));
    }

    #[cfg(unix)]
    #[test]
    fn collect_follows_links_once_and_skips_git() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("home");
        let dots = d.path().join("dots");
        std::fs::create_dir_all(dots.join(".git")).unwrap();
        std::fs::write(dots.join(".git/HEAD"), "x").unwrap();
        std::fs::write(dots.join("config.fish"), "x").unwrap();
        std::fs::create_dir_all(src.join(".config")).unwrap();
        std::fs::write(src.join(".zshrc"), "x").unwrap();
        std::os::unix::fs::symlink(&dots, src.join(".config/fish")).unwrap();
        std::os::unix::fs::symlink(&src, src.join(".config/loop")).unwrap();
        std::os::unix::fs::symlink(d.path().join("gone"), src.join(".dangling")).unwrap();
        let mut rels: Vec<_> = collect(&src)
            .unwrap()
            .into_iter()
            .filter(|e| !e.dir)
            .map(|e| e.rel.to_string_lossy().into_owned())
            .collect();
        rels.sort();
        assert_eq!(rels, [".config/fish/config.fish", ".zshrc"]);
    }
}

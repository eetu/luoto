//! The config format: `version` in config.toml, env files and a repo's luoto.toml. A file
//! without one is format 1. A format change bumps the format by appending a step to
//! [`MIGRATIONS`]; every file is upgraded in memory before it is parsed, so older files keep
//! loading (CLAUDE.md lists what else a migration brings).

use std::path::Path;

use anyhow::{Context, Result, bail};
use toml_edit::DocumentMut;

/// One format to the next: edits the document and says what it changed, for the user.
type Step = fn(&mut DocumentMut) -> Vec<String>;

/// `MIGRATIONS[i]` upgrades format `i + 1` to `i + 2`.
const MIGRATIONS: &[Step] = &[servers];

/// The format this luoto reads and writes.
pub const CURRENT: u32 = MIGRATIONS.len() as u32 + 1;

/// Format 1 to 2: `[model_servers]` is `[servers]`, which holds any API code in the env calls.
fn servers(doc: &mut DocumentMut) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(item) = doc.remove("model_servers") {
        doc.insert("servers", item);
        notes.push("`[model_servers]` is now `[servers]`".into());
    }
    notes
}

/// A file's text in the current format.
#[derive(Debug)]
pub struct Upgraded {
    pub text: String,
    /// The format the file was in.
    pub from: u32,
    /// What the upgrade changed, for the user; empty when it changed nothing but `version`.
    pub notes: Vec<String>,
}

/// `text` (the file at `path`) in the current format; prints what an upgrade changed, once a
/// file. Refuses a file written by a newer luoto, whose keys this one would misread.
pub fn upgrade(path: &Path, text: &str) -> Result<Upgraded> {
    static SAID: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());
    let up = upgrade_with(path, text, MIGRATIONS)?;
    let first = SAID.lock().is_ok_and(|mut said| {
        let new = !said.iter().any(|p| p == path);
        if new {
            said.push(path.to_path_buf());
        }
        new
    });
    if first && !up.notes.is_empty() {
        for note in &up.notes {
            eprintln!("{}: {}", path.display(), crate::text::display(note));
        }
        eprintln!(
            "{}: `luoto doctor --fix` writes it in config format {CURRENT}",
            path.display()
        );
    }
    Ok(up)
}

/// `text` in the current format, saying nothing: for a file read only to look into (an
/// archive's).
pub fn quietly(text: &str) -> Result<Upgraded> {
    upgrade_with(Path::new("config"), text, MIGRATIONS)
}

/// The config files of this luoto that an upgrade changes, with what it changes: config.toml
/// and every env's file.
pub fn outdated(paths: &crate::paths::Paths) -> Vec<(std::path::PathBuf, Upgraded)> {
    let envs = crate::config::list_envs(paths).unwrap_or_default();
    std::iter::once(paths.global_config())
        .chain(envs.iter().map(|e| paths.env_config(e)))
        .filter_map(|p| {
            let text = std::fs::read_to_string(&p).ok()?;
            let up = upgrade_with(&p, &text, MIGRATIONS).ok()?;
            (!up.notes.is_empty()).then_some((p, up))
        })
        .collect()
}

/// Rewrite `path` as `up` has it, keeping the old file beside it (`<file>.v<format>`); where
/// the old one went.
pub fn rewrite(path: &Path, up: &Upgraded) -> Result<std::path::PathBuf> {
    let old = path.with_extension(format!("toml.v{}", up.from));
    std::fs::copy(path, &old)
        .with_context(|| format!("keep {} as {}", path.display(), old.display()))?;
    std::fs::write(path, &up.text).with_context(|| format!("write {}", path.display()))?;
    Ok(old)
}

fn upgrade_with(path: &Path, text: &str, steps: &[Step]) -> Result<Upgraded> {
    let current = u32::try_from(steps.len())
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    let mut doc: DocumentMut = text
        .parse()
        .with_context(|| format!("parse {}", path.display()))?;
    let from = match doc.get("version") {
        None => 1,
        Some(v) => match v.as_integer().and_then(|n| u32::try_from(n).ok()) {
            Some(n) if n >= 1 => n,
            _ => bail!("`version` in {} is not a format number", path.display()),
        },
    };
    if from > current {
        bail!(
            "{} is config format {from}, from a newer luoto; this one reads up to {current}",
            path.display()
        );
    }
    if from == current {
        return Ok(Upgraded {
            text: text.to_string(),
            from,
            notes: Vec::new(),
        });
    }
    let mut notes = Vec::new();
    for step in &steps[(from - 1) as usize..] {
        notes.extend(step(&mut doc));
    }
    let had_version = doc.contains_key("version");
    doc["version"] = toml_edit::value(i64::from(current));
    let text = doc.to_string();
    Ok(Upgraded {
        text: if had_version {
            text
        } else {
            opening_comments_first(&text)
        },
        from,
        notes,
    })
}

/// A `version` toml_edit added renders above the file's opening comments when no key comes
/// before its first table: those comments go back to the top.
fn opening_comments_first(text: &str) -> String {
    let Some((first, rest)) = text.split_once('\n') else {
        return text.to_string();
    };
    if !first.starts_with("version = ") {
        return text.to_string();
    }
    let lead: usize = rest
        .split_inclusive('\n')
        .take_while(|l| l.trim_start().starts_with('#'))
        .map(str::len)
        .sum();
    if lead == 0 {
        return text.to_string();
    }
    format!("{}{first}\n{}", &rest[..lead], &rest[lead..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rename_shell(doc: &mut DocumentMut) -> Vec<String> {
        match doc.remove("sh") {
            Some(v) => {
                doc["shell"] = v;
                vec!["`sh` is now `shell`".into()]
            }
            None => vec![],
        }
    }

    #[test]
    fn older_files_are_upgraded_and_newer_ones_refused() {
        let p = Path::new("x.toml");
        let steps: &[Step] = &[rename_shell];
        let up = upgrade_with(p, "sh = \"zsh\"\n", steps).unwrap();
        assert_eq!(up.from, 1);
        assert!(up.text.contains("shell = \"zsh\""));
        assert!(up.text.contains("version = 2"));

        let same = "version = 2\nshell = \"zsh\"\n";
        assert_eq!(upgrade_with(p, same, steps).unwrap().text, same);

        let err = upgrade_with(p, "version = 3\n", steps).unwrap_err();
        assert!(err.to_string().contains("newer luoto"));
        assert!(upgrade_with(p, "version = 0\n", steps).is_err());
        assert!(upgrade_with(p, "version = \"1\"\n", steps).is_err());
    }

    #[test]
    fn format_1_model_servers_are_servers() {
        let old = "# my env\n[model_servers.mtplx]\nurl = \"http://localhost:8000\"\n\
                   api = [\"anthropic\"]\n\n[agents.claude]\nmodel_server = \"mtplx\"\n";
        let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
        assert_eq!(up.notes, ["`[model_servers]` is now `[servers]`"]);
        let cfg: crate::config::EnvConfig = toml::from_str(&up.text).unwrap();
        assert_eq!(cfg.servers["mtplx"].api, ["anthropic"]);
        assert!(!up.text.contains("model_servers"), "{}", up.text);
        assert!(
            up.text.starts_with("# my env\nversion = 2\n"),
            "{}",
            up.text
        );
        let plain = upgrade_with(Path::new("y.toml"), "agents = []\n", MIGRATIONS).unwrap();
        assert!(plain.notes.is_empty() && plain.text.contains("version = 2"));
    }

    #[test]
    fn a_current_file_is_read_as_written() {
        let text = format!("# kept\nversion = {CURRENT}\nshell = \"zsh\"\n");
        let up = upgrade(Path::new("x.toml"), &text).unwrap();
        assert_eq!((up.from, up.text), (CURRENT, text));
    }
}

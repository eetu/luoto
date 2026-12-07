//! The config format: `version` in config.toml, env files and a repo's umpio.toml. A file
//! without one is format 1. A format change bumps the format by appending a step to
//! [`MIGRATIONS`]; every file is upgraded in memory before it is parsed, so older files keep
//! loading (CLAUDE.md lists what else a migration brings).

use std::path::Path;

use anyhow::{Context, Result, bail};
use toml_edit::{DocumentMut, Item, Key, Table};

/// One format to the next: edits the document and says what it changed, for the user.
type Step = fn(&mut DocumentMut) -> Vec<String>;

/// `MIGRATIONS[i]` upgrades format `i + 1` to `i + 2`.
const MIGRATIONS: &[Step] = &[servers_and_shares, install];

/// The format this version reads and writes.
pub const CURRENT: u32 = MIGRATIONS.len() as u32 + 1;

/// Format 1 to 2: `[model_servers]` is `[servers]`, which holds any API code in the env calls;
/// a share is a table naming where it comes from (`docs = { from = "~/docs" }`), kept live.
fn servers_and_shares(doc: &mut DocumentMut) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(item) = doc.remove("model_servers") {
        doc.insert("servers", item);
        notes.push("`[model_servers]` is now `[servers]`".into());
    }
    if let Some(shares) = doc.get_mut("shares").and_then(|i| i.as_table_like_mut()) {
        let mut changed = false;
        // In place, so the key and the comments around the entry stay.
        for (_, item) in shares.iter_mut() {
            let Some(old) = item.as_value() else { continue };
            let Some(folder) = old.as_str() else { continue };
            let mut t = toml_edit::InlineTable::new();
            t.insert("from", folder.into());
            *t.decor_mut() = old.decor().clone();
            *item = toml_edit::Item::Value(toml_edit::Value::InlineTable(t));
            changed = true;
        }
        if changed {
            notes.push("shares are `name = { from = \"…\" }`, kept live".into());
        }
    }
    notes
}

/// Format 2 to 3: `[deps]` and `[tools]` are one `[install]`, the same table at every layer:
/// `system` is its `packages`, the toolchains its `tools`.
fn install(doc: &mut DocumentMut) -> Vec<String> {
    let root = doc.as_table_mut();
    // Either one not a table is left for the parse to refuse, as it did; so are both beside an
    // `[install]` written by hand, whose values they would replace.
    if ["deps", "tools"]
        .iter()
        .any(|k| root.get(k).is_some_and(|i| !i.is_table_like()))
        || (root.contains_key("install")
            && (root.contains_key("deps") || root.contains_key("tools")))
    {
        return Vec::new();
    }
    let deps = root.remove_entry("deps");
    let tools = root.remove_entry("tools");
    let mut notes = Vec::new();
    let (key, mut install) = match deps {
        None if tools.is_none() => return notes,
        None => {
            let mut t = Table::new();
            t.set_implicit(true);
            (Key::new("install"), t)
        }
        Some((key, item)) => {
            let key = Key::new("install").with_leaf_decor(key.leaf_decor().clone());
            let mut t = item.into_table().unwrap_or_default();
            if t.contains_key("system") {
                notes.push("`[deps]` is now `[install]`, its `system` `packages`".into());
                // In order, so the keys and the comments around them stay where they were.
                let keys: Vec<String> = t.iter().map(|(k, _)| k.to_string()).collect();
                for k in keys {
                    let Some((k, v)) = t.remove_entry(&k) else {
                        continue;
                    };
                    let k = if k.get() == "system" {
                        Key::new("packages").with_leaf_decor(k.leaf_decor().clone())
                    } else {
                        k
                    };
                    t.insert_formatted(&k, v);
                }
            } else {
                notes.push("`[deps]` is now `[install]`".into());
            }
            t.set_dotted(false);
            (key, t)
        }
    };
    if let Some((_, item)) = tools {
        notes.push("`[tools]` is now `[install.tools]`".into());
        let mut t = item.into_table().unwrap_or_default();
        t.set_dotted(false);
        // `[install]` where the first of the two was, its tools right under it.
        let at = match (install.position(), t.position()) {
            (Some(a), Some(b)) if !install.is_implicit() => Some(a.min(b)),
            (a, b) => b.or(a),
        };
        install.set_position(at);
        t.set_position(at);
        install.insert("tools", Item::Table(t));
    }
    root.insert_formatted(&key, Item::Table(install));
    notes
}

/// A file's text in the current format.
#[derive(Debug)]
pub struct Upgraded {
    pub text: String,
    /// `text`, parsed.
    pub doc: DocumentMut,
    /// The format the file was in.
    pub from: u32,
    /// What the upgrade changed, for the user; empty when it changed nothing but `version`.
    pub notes: Vec<String>,
}

/// The files this process has said an upgrade of.
static SAID: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

/// What upgrades of files said, by file, yet to be shown: at the end of the command
/// ([`say_pending`]), unless the file was written meanwhile, which says so itself.
static PENDING: std::sync::Mutex<Vec<(std::path::PathBuf, String)>> =
    std::sync::Mutex::new(Vec::new());

/// Whether `path`'s upgrade is yet to be said; from now on it has been.
fn first_saying(path: &Path) -> bool {
    SAID.lock().is_ok_and(|mut said| {
        let new = !said.iter().any(|p| p == path);
        if new {
            said.push(path.to_path_buf());
        }
        new
    })
}

/// `text` (the file at `path`) in the current format; what an upgrade changed is said once a
/// file, when the command ends. Refuses a file written by a newer version, whose keys this one
/// would misread.
pub fn upgrade(path: &Path, text: &str) -> Result<Upgraded> {
    let up = upgrade_with(path, text, MIGRATIONS)?;
    if !up.notes.is_empty()
        && first_saying(path)
        && let Ok(mut pending) = PENDING.lock()
    {
        let line = format!(
            "{}: config format {}, read as {CURRENT} ({}); `umpio doctor --fix` rewrites it",
            crate::ssh::tilde(path),
            up.from,
            crate::text::display(&up.notes.join("; "))
        );
        pending.push((path.to_path_buf(), line));
    }
    Ok(up)
}

/// File `path` was just written in the current format, with the old one kept at `old`: said
/// in place of what its upgrade would have said.
pub fn written(path: &Path, from: u32, old: &Path) {
    first_saying(path);
    if let Ok(mut pending) = PENDING.lock() {
        pending.retain(|(p, _)| p != path);
    }
    let line = format!(
        "{} is now config format {CURRENT}; format {from} is kept as {}",
        crate::ssh::tilde(path),
        crate::ssh::tilde(old)
    );
    crate::progress::say(|| {
        err_text!("{}", crate::text::wrap(&line, "  ", crate::text::columns()))
    });
}

/// Say what upgrades of files not written since changed: the command's last words.
pub fn say_pending() {
    let pending = PENDING
        .lock()
        .map(|mut p| std::mem::take(&mut *p))
        .unwrap_or_default();
    for (_, line) in pending {
        err_text!("{}", crate::text::wrap(&line, "  ", crate::text::columns()));
    }
}

/// `text` in the current format, saying nothing: for a file read only to look into (an
/// archive's).
pub fn quietly(text: &str) -> Result<Upgraded> {
    upgrade_with(Path::new("config"), text, MIGRATIONS)
}

/// The config files of this instance that an upgrade changes, with what it changes: config.toml
/// and every env's file. The caller says so; loading them later in this process doesn't.
pub fn outdated(paths: &crate::paths::Paths) -> Vec<(std::path::PathBuf, Upgraded)> {
    let envs = crate::config::list_envs(paths).unwrap_or_default();
    std::iter::once(paths.global_config())
        .chain(envs.iter().map(|e| paths.env_config(e)))
        .filter_map(|p| {
            let text = std::fs::read_to_string(&p).ok()?;
            let up = upgrade_with(&p, &text, MIGRATIONS).ok()?;
            (!up.notes.is_empty() && first_saying(&p)).then_some((p, up))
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
            "{} is config format {from}, from a newer umpio; this one reads up to {current}",
            path.display()
        );
    }
    if from == current {
        return Ok(Upgraded {
            text: text.to_string(),
            doc,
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
    let text = if had_version {
        text
    } else {
        opening_comments_first(&text)
    };
    // Read back as written, so an edit of it renders as an edit of the file would.
    let doc = text
        .parse()
        .with_context(|| format!("parse {} as upgraded", path.display()))?;
    Ok(Upgraded {
        text,
        doc,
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
        assert!(err.to_string().contains("newer umpio"));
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
            up.text
                .starts_with(&format!("# my env\nversion = {CURRENT}\n")),
            "{}",
            up.text
        );
        let plain = upgrade_with(Path::new("y.toml"), "agents = []\n", MIGRATIONS).unwrap();
        assert!(plain.notes.is_empty() && plain.text.contains(&format!("version = {CURRENT}")));
    }

    #[test]
    fn an_upgrade_changes_both_keys_once_and_an_upgraded_file_stays_as_it_is() {
        let old = "# web\n[model_servers.m]\nurl = \"http://localhost:8000\"\napi = [\"openai\"]\n\n\
                   [shares]\ndata = \"/data\"\nnotes = \"~/notes\"\n";
        let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
        assert_eq!(up.notes.len(), 2, "{:?}", up.notes);
        let cfg: crate::config::EnvConfig = toml::from_str(&up.text).unwrap();
        assert_eq!(cfg.shares.len(), 2);
        assert_eq!(cfg.shares["notes"].from, "~/notes");
        assert!(cfg.servers.contains_key("m"));
        let again = upgrade_with(Path::new("x.toml"), &up.text, MIGRATIONS).unwrap();
        assert_eq!((again.text, again.notes.len()), (up.text, 0));
    }

    #[test]
    fn a_share_keeps_its_key_and_comments_as_it_becomes_a_table() {
        let old = "[shares]\n# recordings of the week\ndata = \"/data\" # big\nnotes = \"~/n\"\n";
        let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
        assert!(
            up.text.contains("# recordings of the week\ndata = "),
            "{}",
            up.text
        );
        assert!(up.text.contains("\"/data\" } # big"), "{}", up.text);
        let cfg: crate::config::EnvConfig = toml::from_str(&up.text).unwrap();
        assert_eq!(cfg.shares["data"].from, "/data");
    }

    #[test]
    fn an_upgrade_is_said_at_the_end_unless_the_file_was_written() {
        let read = Path::new("/pending/read.toml");
        let saved = Path::new("/pending/saved.toml");
        let old = "[model_servers.m]\nurl = \"http://localhost:1\"\napi = [\"openai\"]\n";
        upgrade(read, old).unwrap();
        upgrade(saved, old).unwrap();
        written(saved, 1, Path::new("/pending/saved.toml.v1"));
        let pending: Vec<std::path::PathBuf> = PENDING
            .lock()
            .unwrap()
            .iter()
            .map(|(p, _)| p.clone())
            .collect();
        assert!(pending.iter().any(|p| p == read));
        assert!(!pending.iter().any(|p| p == saved));
        upgrade(saved, old).unwrap();
        assert!(
            !PENDING.lock().unwrap().iter().any(|(p, _)| p == saved),
            "said once"
        );
    }

    #[test]
    fn a_files_upgrade_is_said_once_a_process() {
        let p = Path::new("/said-once/web.toml");
        assert!(first_saying(p));
        assert!(!first_saying(p));
        assert!(first_saying(Path::new("/said-once/api.toml")));
    }

    #[test]
    fn format_1_shares_are_folders_kept_live() {
        let old = "[shares]\nrecordings = \"/Users/me/Recordings\"\n";
        let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
        assert_eq!(up.notes.len(), 1, "{:?}", up.notes);
        let cfg: crate::config::EnvConfig = toml::from_str(&up.text).unwrap();
        assert_eq!(cfg.shares["recordings"].from, "/Users/me/Recordings");
        assert!(crate::shares::check_config(&cfg.shares).is_ok());
    }

    #[test]
    fn format_2_deps_and_tools_are_one_install_where_the_first_of_them_was() {
        let old = "version = 2\npresets = [\"debian\"]\n\n# defaults\n[tools]\nnode = \"22\"\n\n\
                   [resources]\ncpus = 2\n\n# what the env installs\n[deps]\n\
                   hosts = [\"dl.k8s.io\"]\n# apt\nsystem = [\"jq\"] # small\n";
        let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
        assert_eq!(
            up.notes,
            [
                "`[deps]` is now `[install]`, its `system` `packages`",
                "`[tools]` is now `[install.tools]`"
            ]
        );
        let cfg: crate::config::EnvConfig = toml::from_str(&up.text).unwrap();
        assert_eq!(cfg.install.packages, ["jq"]);
        assert_eq!(cfg.install.hosts, ["dl.k8s.io"]);
        assert_eq!(cfg.install.tools["node"].as_str(), Some("22"));
        assert_eq!(cfg.resources.cpus, Some(2.0));
        let at = |s: &str| {
            up.text
                .find(s)
                .unwrap_or_else(|| panic!("no {s} in {}", up.text))
        };
        assert!(at("[install]") < at("[install.tools]"), "{}", up.text);
        assert!(at("[install.tools]") < at("[resources]"), "{}", up.text);
        for kept in [
            "# what the env installs\n[install]",
            "# apt\npackages = ",
            "] # small",
        ] {
            assert!(up.text.contains(kept), "lost `{kept}`: {}", up.text);
        }
        assert!(
            !up.text.contains("deps") && !up.text.contains("system"),
            "{}",
            up.text
        );
    }

    #[test]
    fn format_2_tools_alone_are_install_tools_and_deps_alone_install() {
        let tools = upgrade_with(
            Path::new("x.toml"),
            "version = 2\n[tools]\njava = \"21\"\n",
            MIGRATIONS,
        )
        .unwrap();
        assert!(
            tools.text.contains("[install.tools]\njava = \"21\""),
            "{}",
            tools.text
        );
        assert!(!tools.text.contains("[install]\n"), "{}", tools.text);
        let deps = upgrade_with(
            Path::new("x.toml"),
            "version = 2\n[deps]\nrun = [\"make\"]\n",
            MIGRATIONS,
        )
        .unwrap();
        assert_eq!(deps.notes, ["`[deps]` is now `[install]`"]);
        let cfg: crate::config::EnvConfig = toml::from_str(&deps.text).unwrap();
        assert_eq!(cfg.install.run, ["make"]);
        // Not a table: refused as it was, not dropped.
        let wrong =
            upgrade_with(Path::new("x.toml"), "version = 2\ndeps = 1\n", MIGRATIONS).unwrap();
        assert!(toml::from_str::<crate::config::EnvConfig>(&wrong.text).is_err());
    }

    #[test]
    fn format_2_deps_or_tools_beside_a_hand_written_install_are_refused_not_merged_away() {
        for old in [
            "version = 2\n[deps]\nsystem = [\"jq\"]\n[install]\npackages = [\"ripgrep\"]\n",
            "version = 2\n[tools]\nnode = \"22\"\n[install.tools]\njava = \"21\"\n",
        ] {
            let up = upgrade_with(Path::new("x.toml"), old, MIGRATIONS).unwrap();
            assert!(
                up.text.contains("ripgrep") || up.text.contains("java"),
                "{}",
                up.text
            );
            let err = toml::from_str::<crate::config::EnvConfig>(&up.text).unwrap_err();
            assert!(
                err.to_string().contains("deps") || err.to_string().contains("tools"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_current_file_is_read_as_written() {
        let text = format!("# kept\nversion = {CURRENT}\nshell = \"zsh\"\n");
        let up = upgrade(Path::new("x.toml"), &text).unwrap();
        assert_eq!(up.doc.to_string(), text);
        assert_eq!((up.from, up.text), (CURRENT, text));
    }

    #[test]
    fn a_config_read_only_refuses_what_an_edit_refuses() {
        use crate::config::EnvConfig;
        let p = || std::path::PathBuf::from("/read-only/web.toml");
        let newer = format!("version = {}\n", CURRENT + 1);
        let e = format!("{:#}", EnvConfig::parse(p(), &newer).unwrap_err());
        assert!(e.contains("newer umpio"), "{e}");
        let unknown = format!("version = {CURRENT}\nshel = \"zsh\"\n");
        let e = format!("{:#}", EnvConfig::parse(p(), &unknown).unwrap_err());
        assert!(e.contains("shel"), "{e}");
        let drops = format!("version = {CURRENT}\npresets = [\"npm\", \"-go\"]\n");
        let read = EnvConfig::parse(p(), &drops).unwrap();
        assert_eq!(
            (read.presets.clone(), read.drops.presets.clone()),
            (vec!["npm".into()], vec!["go".into()])
        );
        assert_eq!(
            read,
            crate::config::EnvFile::parse(p(), &drops).unwrap().cfg
        );
        let old = "[model_servers.m]\nurl = \"http://localhost:1\"\napi = [\"openai\"]\n";
        assert!(
            EnvConfig::parse(p(), old)
                .unwrap()
                .servers
                .contains_key("m")
        );
    }

    /// Env files as released versions wrote them (`cli/tests/fixtures/upgrade/<version>/*.toml`,
    /// one set added at each release; its folders hold the version's other files): each loads
    /// here, upgrades the same way twice, keeps its comments, and saves and is rewritten by
    /// `doctor --fix` to what it upgrades to, the old text kept beside it.
    #[test]
    fn env_files_released_versions_wrote_load_upgrade_and_save() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upgrade");
        let mut seen = 0;
        for version in std::fs::read_dir(&fixtures).unwrap().flatten() {
            for file in std::fs::read_dir(version.path()).unwrap().flatten() {
                let file = file.path();
                if !file.is_file() {
                    continue;
                }
                let at = file.display().to_string();
                let text = std::fs::read_to_string(&file).unwrap();
                seen += 1;

                let loaded = crate::config::EnvFile::parse(file.clone(), &text)
                    .unwrap_or_else(|e| panic!("{at}: {e:#}"));
                let read = crate::config::EnvConfig::parse(file.clone(), &text).unwrap();
                assert_eq!(read, loaded.cfg, "{at}: read only as for editing");
                let up = upgrade_with(&file, &text, MIGRATIONS).unwrap();
                let again = upgrade_with(&file, &up.text, MIGRATIONS).unwrap();
                assert_eq!(again.text, up.text, "{at}: the same twice");
                assert!(again.notes.is_empty(), "{at}");
                for line in text.lines() {
                    if let Some(i) = line.find("# ") {
                        assert!(up.text.contains(&line[i..]), "{at}: lost `{}`", &line[i..]);
                    }
                }

                let tmp = tempfile::tempdir().unwrap();
                let saved = tmp.path().join("env.toml");
                std::fs::write(&saved, &text).unwrap();
                let mut f = crate::config::EnvFile::parse(saved.clone(), &text).unwrap();
                f.save().unwrap();
                let written = std::fs::read_to_string(&saved).unwrap();
                assert_eq!(written, up.text, "{at}: saved as upgraded");
                let kept = saved.with_extension(format!("toml.v{}", up.from));
                assert_eq!(
                    kept.exists(),
                    !up.notes.is_empty(),
                    "{at}: the old one kept"
                );
                if kept.exists() {
                    assert_eq!(std::fs::read_to_string(&kept).unwrap(), text, "{at}");
                }
                let back = crate::config::EnvFile::parse(saved.clone(), &written).unwrap();
                assert_eq!(back.cfg, loaded.cfg, "{at}: reloads to what it loaded as");
                let current = crate::config::EnvConfig::parse(saved, &written).unwrap();
                assert_eq!(current, loaded.cfg, "{at}: read only once saved");

                let fixed = tmp.path().join("fixed.toml");
                std::fs::write(&fixed, &text).unwrap();
                let old = rewrite(&fixed, &up).unwrap();
                assert_eq!(std::fs::read_to_string(&fixed).unwrap(), up.text, "{at}");
                assert_eq!(std::fs::read_to_string(&old).unwrap(), text, "{at}");
            }
        }
        assert!(seen >= 4, "only {seen} fixtures");
    }
}

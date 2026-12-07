//! What luoto (umpio until 0.9.0) left in an env's home, which umpio's first command copied:
//! agents' config naming `/opt/luoto`, gone from the image, and `luoto-` entries beside
//! umpio's. Goes with luoto's bridge (ROADMAP.md).

use std::path::Path;

use serde_json::Value;

use crate::agent_setup::{merge_json, merge_toml};

const MCP_SERVER: &str = "luoto-sandbox";
const STATE: &str = "/opt/luoto/bin/sandbox state ";
const NOTE: &str = "\n\n<!-- luoto -->\nThis environment is a luoto sandbox: read \
                    /opt/luoto/AGENTS.md before using the network.\n";
/// Model servers' providers and profiles, as luoto named them.
const PREFIX: &str = "luoto-";

/// Remove luoto's MCP server, briefing file and model server entries from the agents' config
/// in `home`. Best effort: a file that doesn't parse stays as it is.
pub fn forget(home: &Path) {
    for (file, key) in [
        (".claude.json", "mcpServers"),
        (".config/opencode/opencode.json", "mcp"),
        (".gemini/config/mcp_config.json", "mcpServers"),
        (".copilot/mcp-config.json", "mcpServers"),
    ] {
        let _ = merge_json(&home.join(file), &[key, MCP_SERVER], Value::Null);
    }
    let codex = home.join(".codex/config.toml");
    let _ = merge_toml(&codex, &["mcp_servers", MCP_SERVER], Value::Null);
    let _ = drop_toml(&codex, &["model_providers", "profiles"]);
    let _ = drop_json(&home.join(".config/opencode/opencode.json"), "provider");
    let copilot = home.join(".copilot/instructions/luoto.instructions.md");
    if std::fs::symlink_metadata(&copilot).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = std::fs::remove_file(copilot);
    }
}

/// Whether `entry` is one of luoto's status hooks.
pub fn is_hook(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hooks| {
            hooks.iter().any(|h| {
                h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.starts_with(STATE))
            })
        })
}

/// `text` without luoto's briefing note.
pub fn without_note(text: &str) -> String {
    text.replace(NOTE, "")
}

/// Remove the keys starting [`PREFIX`] from the table at `key` of the JSON file at `path`.
fn drop_json(path: &Path, key: &str) -> anyhow::Result<()> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(());
    };
    let mut doc: Value = serde_json::from_str(&text)?;
    let Some(table) = doc.get_mut(key).and_then(Value::as_object_mut) else {
        return Ok(());
    };
    let before = table.len();
    table.retain(|k, _| !k.starts_with(PREFIX));
    if table.len() != before {
        std::fs::write(path, serde_json::to_string_pretty(&doc)?)?;
    }
    Ok(())
}

/// Remove the keys starting [`PREFIX`] from the tables at `keys` of the TOML file at `path`, a
/// top-level `profile` naming one, and a `notify` (Codex's end of turn) running luoto's helper.
fn drop_toml(path: &Path, keys: &[&str]) -> anyhow::Result<()> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(());
    };
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let mut changed = false;
    for key in keys {
        if let Some(table) = doc.get_mut(key).and_then(|i| i.as_table_like_mut()) {
            let gone: Vec<String> = table
                .iter()
                .map(|(k, _)| k.to_string())
                .filter(|k| k.starts_with(PREFIX))
                .collect();
            for k in &gone {
                table.remove(k);
            }
            changed |= !gone.is_empty();
        }
    }
    if doc
        .get("profile")
        .and_then(|p| p.as_str())
        .is_some_and(|p| p.starts_with(PREFIX))
    {
        doc.remove("profile");
        changed = true;
    }
    if doc
        .get("notify")
        .and_then(|n| n.as_array())
        .and_then(|a| a.get(0))
        .and_then(|c| c.as_str())
        .is_some_and(|c| STATE.starts_with(&format!("{c} ")))
    {
        doc.remove("notify");
        changed = true;
    }
    if changed {
        std::fs::write(path, doc.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luotos_entries_go_and_the_users_stay() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let claude = h.join(".claude.json");
        std::fs::write(
            &claude,
            r#"{"mcpServers":{"luoto-sandbox":{"command":"x"},"mine":{"command":"y"}}}"#,
        )
        .unwrap();
        let opencode = h.join(".config/opencode/opencode.json");
        std::fs::create_dir_all(opencode.parent().unwrap()).unwrap();
        std::fs::write(
            &opencode,
            r#"{"provider":{"luoto-local":{"name":"local"},"umpio-local":{"name":"local"}}}"#,
        )
        .unwrap();
        let codex = h.join(".codex/config.toml");
        std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
        std::fs::write(
            &codex,
            "profile = \"luoto-local\"\n# mine\nmodel = \"m\"\nnotify = [\"/opt/luoto/bin/sandbox\", \
             \"state\", \"done\", \"--app\", \"codex\"]\n\n[mcp_servers.luoto-sandbox]\n\
             command = \"/usr/local/bin/sandbox\"\n\n[model_providers.luoto-local]\nname = \"local\"\n\n\
             [model_providers.mine]\nname = \"mine\"\n\n[profiles.luoto-local]\nmodel = \"m\"\n",
        )
        .unwrap();
        let copilot = h.join(".copilot/instructions/luoto.instructions.md");
        std::fs::create_dir_all(copilot.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/opt/luoto/AGENTS.md", &copilot).unwrap();

        forget(h);

        let claude: Value =
            serde_json::from_str(&std::fs::read_to_string(claude).unwrap()).unwrap();
        assert_eq!(
            claude["mcpServers"],
            serde_json::json!({"mine": {"command": "y"}})
        );
        let opencode: Value =
            serde_json::from_str(&std::fs::read_to_string(opencode).unwrap()).unwrap();
        assert_eq!(
            opencode["provider"],
            serde_json::json!({"umpio-local": {"name": "local"}})
        );
        let codex = std::fs::read_to_string(codex).unwrap();
        assert!(!codex.contains("luoto"), "{codex}");
        assert!(
            codex.contains("# mine") && codex.contains("[model_providers.mine]"),
            "{codex}"
        );
        assert!(std::fs::symlink_metadata(copilot).is_err());
    }

    #[test]
    fn a_users_own_codex_notify_stays() {
        let home = tempfile::tempdir().unwrap();
        let codex = home.path().join(".codex/config.toml");
        std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
        let mine = "notify = [\"/opt/luoto/bin/sandboxed-notifier\"]\n";
        std::fs::write(&codex, mine).unwrap();
        forget(home.path());
        assert_eq!(std::fs::read_to_string(codex).unwrap(), mine);
    }

    #[test]
    fn only_luotos_hooks_and_note_are_luotos() {
        let hook = |c: &str| serde_json::json!({"hooks": [{"type": "command", "command": c}]});
        assert!(is_hook(&hook(
            "/opt/luoto/bin/sandbox state done --app claude-code"
        )));
        assert!(!is_hook(&hook(
            "/opt/umpio/bin/sandbox state done --app claude-code"
        )));
        assert!(!is_hook(&hook("my-script")));
        assert_eq!(without_note(&format!("mine{NOTE}")), "mine");
    }
}

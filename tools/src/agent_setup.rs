//! `sandbox agent-setup`: point an agent's user-level instructions at the sandbox briefing,
//! register the sandbox MCP server and answer its first-run questions in its config, without
//! clobbering what the user has.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use shared::api::{API_PREFIX, AgentReport, STATE_PATH};
use shared::identity::MCP_SERVER;

const BRIEFING: &str = shared::dir!(opt, "AGENTS.md");
const HELPER: &str = "/usr/local/bin/sandbox";

/// The home folder, `home`, or why there is none.
fn home(home: Option<&Path>) -> Result<&Path> {
    home.context("HOME is not set")
}

fn expand(p: &str, h: Option<&Path>) -> Result<PathBuf> {
    Ok(match p.strip_prefix("~/") {
        Some(rest) => home(h)?.join(rest),
        None => PathBuf::from(p),
    })
}

fn link_briefing(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            let read = std::fs::read_to_string(path).unwrap_or_default();
            let mut text = crate::from_luoto::without_note(&read);
            if !text.contains(BRIEFING) {
                text.push_str(&format!(
                    "\n\n<!-- umpio -->\nThis environment is a umpio sandbox: read {BRIEFING} before using the network.\n"
                ));
            }
            if text != read {
                std::fs::write(path, text)?;
            }
            return Ok(());
        }
        Err(_) => {}
    }
    std::os::unix::fs::symlink(BRIEFING, path)?;
    Ok(())
}

/// Set `value` at `keys` in the JSON file at `path`, keeping the rest; `null` removes the key,
/// and a file or table without it stays as it is.
pub(crate) fn merge_json(path: &Path, keys: &[&str], value: Value) -> Result<()> {
    let mut doc: Value = match std::fs::read_to_string(path) {
        Ok(t) if !t.trim().is_empty() => {
            serde_json::from_str(&t).with_context(|| format!("{} is not JSON", path.display()))?
        }
        _ if value.is_null() => return Ok(()),
        _ => json!({}),
    };
    if value.is_null() {
        let Some((last, parents)) = keys.split_last() else {
            bail!("no key to remove in {}", path.display());
        };
        let mut cur = &mut doc;
        for k in parents {
            match cur.get_mut(*k) {
                Some(next) => cur = next,
                None => return Ok(()),
            }
        }
        if cur.as_object_mut().and_then(|o| o.remove(*last)).is_some() {
            std::fs::write(path, serde_json::to_string_pretty(&doc)?)?;
        }
        return Ok(());
    }
    let mut cur = &mut doc;
    for k in keys {
        if !cur.is_object() {
            bail!("{} has an unexpected shape", path.display());
        }
        cur = cur
            .as_object_mut()
            .context("object")?
            .entry(k.to_string())
            .or_insert_with(|| json!({}));
    }
    *cur = value;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

/// The `sandbox state` command a hook entry runs, when it is one of this helper's status hooks.
fn state_command(entry: &Value) -> Option<&str> {
    entry.get("hooks")?.as_array()?.iter().find_map(|h| {
        h.get("command")?
            .as_str()
            .filter(|c| c.starts_with(concat!(shared::dir!(opt, "bin/sandbox"), " state ")))
    })
}

/// Add `value` to the list at `keys` in the JSON file at `path` unless it holds it already;
/// the user's own entries stay, and an earlier form of the same status hook goes.
fn append_json(path: &Path, keys: &[&str], value: Value) -> Result<()> {
    let mut doc: Value = match std::fs::read_to_string(path) {
        Ok(t) if !t.trim().is_empty() => {
            serde_json::from_str(&t).with_context(|| format!("{} is not JSON", path.display()))?
        }
        _ => json!({}),
    };
    let Some((last, parents)) = keys.split_last() else {
        bail!("no key to add to in {}", path.display());
    };
    let mut cur = &mut doc;
    for k in parents {
        cur = cur
            .as_object_mut()
            .with_context(|| format!("{} has an unexpected shape", path.display()))?
            .entry(k.to_string())
            .or_insert_with(|| json!({}));
    }
    let list = cur
        .as_object_mut()
        .with_context(|| format!("{} has an unexpected shape", path.display()))?
        .entry(last.to_string())
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .with_context(|| format!("{} has an unexpected shape", path.display()))?;
    if list.contains(&value) {
        return Ok(());
    }
    if let Some(cmd) = state_command(&value).map(str::to_string) {
        list.retain(|e| state_command(e) != Some(&cmd) && !crate::from_luoto::is_hook(e));
    }
    list.push(value);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

/// [`merge_json`] for a TOML file (Codex's config), keeping its comments and layout.
pub(crate) fn merge_toml(path: &Path, keys: &[&str], value: Value) -> Result<()> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .with_context(|| format!("{} is not TOML", path.display()))?;
    if value.is_null() {
        let Some((last, parents)) = keys.split_last() else {
            bail!("no key to remove in {}", path.display());
        };
        let mut table = doc.as_table_mut();
        for k in parents {
            match table.get_mut(k).and_then(|i| i.as_table_mut()) {
                Some(t) => table = t,
                None => return Ok(()),
            }
        }
        if table.remove(last).is_some() {
            std::fs::write(path, doc.to_string())?;
        }
        return Ok(());
    }
    let value = toml_value(value)?;
    let Some((last, parents)) = keys.split_last() else {
        bail!("no key to set in {}", path.display());
    };
    let mut table = doc.as_table_mut();
    for k in parents {
        table = table
            .entry(k)
            .or_insert_with(toml_edit::table)
            .as_table_mut()
            .with_context(|| format!("{} has an unexpected shape", path.display()))?;
    }
    table[*last] = toml_edit::Item::Value(value);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, doc.to_string())?;
    Ok(())
}

/// `value` as TOML: a string, bool, number, or a list of them.
fn toml_value(value: Value) -> Result<toml_edit::Value> {
    Ok(match value {
        Value::String(s) => s.into(),
        Value::Bool(b) => b.into(),
        Value::Number(n) if n.is_i64() => n.as_i64().unwrap_or_default().into(),
        Value::Number(n) => n.as_f64().unwrap_or_default().into(),
        Value::Array(items) => items
            .into_iter()
            .map(toml_value)
            .collect::<Result<toml_edit::Array>>()?
            .into(),
        other => bail!("{other} has no TOML form here"),
    })
}

/// Whether the JSON or TOML file at `path` has a value at `keys`.
fn has_key(path: &Path, keys: &[&str]) -> Result<bool> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(false);
    };
    if path.extension().is_some_and(|e| e == "toml") {
        let doc: toml_edit::DocumentMut = text
            .parse()
            .with_context(|| format!("{} is not TOML", path.display()))?;
        let mut item = doc.as_item();
        for k in keys {
            match item.get(k) {
                Some(next) => item = next,
                None => return Ok(false),
            }
        }
        return Ok(true);
    }
    if text.trim().is_empty() {
        return Ok(false);
    }
    let doc: Value =
        serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
    Ok(keys
        .iter()
        .try_fold(&doc, |v, k| v.get(*k))
        .is_some_and(|v| !v.is_null()))
}

fn register_mcp(kind: &str, h: Option<&Path>) -> Result<()> {
    let h = home(h)?;
    match kind {
        "claude" => merge_json(
            &h.join(".claude.json"),
            &["mcpServers", MCP_SERVER],
            json!({"type": "stdio", "command": HELPER, "args": ["mcp"], "env": {}}),
        ),
        "opencode" => merge_json(
            &h.join(".config/opencode/opencode.json"),
            &["mcp", MCP_SERVER],
            json!({"type": "local", "command": [HELPER, "mcp"], "enabled": true}),
        ),
        "agy" => merge_json(
            &h.join(".gemini/config/mcp_config.json"),
            &["mcpServers", MCP_SERVER],
            json!({"type": "stdio", "command": HELPER, "args": ["mcp"]}),
        ),
        "copilot" => merge_json(
            &h.join(".copilot/mcp-config.json"),
            &["mcpServers", MCP_SERVER],
            json!({"type": "local", "command": HELPER, "args": ["mcp"], "tools": ["*"]}),
        ),
        "codex" => {
            let p = h.join(".codex/config.toml");
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            if !text.contains(&format!("[mcp_servers.{MCP_SERVER}]")) {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(
                    &p,
                    format!(
                        "{text}\n[mcp_servers.{MCP_SERVER}]\ncommand = \"{HELPER}\"\nargs = [\"mcp\"]\n"
                    ),
                )?;
            }
            Ok(())
        }
        other => bail!("unknown MCP config kind `{other}`"),
    }
}

/// One `--set`: a value at a path of keys in a JSON or TOML file of the dev user's home;
/// `null` removes the key. With `if_absent`, a key that holds a value keeps it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonSet {
    file: String,
    path: Vec<String>,
    value: Value,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    if_absent: bool,
}

/// The OSC 7501 report of `r`; none for a state OSC 7501 lacks or an app name that isn't a
/// plain word.
fn status_report(r: &AgentReport) -> Option<String> {
    r.check().ok()?;
    let mut fields = format!("state={}", r.state);
    if let Some(app) = &r.app {
        fields.push_str(&format!(":app={app}"));
    }
    Some(format!("\x1b]7501;{fields}\x1b\\"))
}

/// Report an agent's state: to the controlling terminal (a hook's own output goes to the agent,
/// not the screen), which shows it if it knows OSC 7501 and ignores it otherwise, nothing
/// without one (a headless run); and to the gate, for the host's notifications. Never fails
/// the hook, and holds it up a second at most.
pub fn report_status(state: &str, app: Option<&str>) {
    let r = AgentReport {
        state: state.to_string(),
        app: app.map(str::to_string),
    };
    let Some(osc) = status_report(&r) else {
        return;
    };
    if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        let _ = std::io::Write::write_all(&mut tty, osc.as_bytes());
    }
    let _ = post_report(&crate::gate::addr(), &r);
}

/// Post `r` to the gate at `addr`, given half a second to connect and as long to answer.
fn post_report(addr: &str, r: &AgentReport) -> Result<u16> {
    let wait = std::time::Duration::from_millis(500);
    let path = format!("{API_PREFIX}{STATE_PATH}");
    let body = serde_json::to_string(r)?;
    let reply = crate::gate::request_at(addr, "POST", &path, Some(&body), wait, wait)?;
    Ok(reply.status)
}

pub fn run(mcp: Option<&str>, briefing: &[String], set: &[String]) -> Result<ExitCode> {
    let home = std::env::var("HOME").ok().map(PathBuf::from);
    setup(home.as_deref(), mcp, briefing, set)?;
    Ok(ExitCode::SUCCESS)
}

/// [`run`] in the home folder `home`.
fn setup(
    home: Option<&Path>,
    mcp: Option<&str>,
    briefing: &[String],
    set: &[String],
) -> Result<()> {
    if let Some(h) = home {
        crate::from_luoto::forget(h);
    }
    for b in briefing {
        link_briefing(&expand(b, home)?)?;
    }
    if let Some(kind) = mcp {
        register_mcp(kind, home)?;
    }
    for s in set {
        let j: JsonSet = serde_json::from_str(s).context("--set takes {file, path, value}")?;
        if !j.file.starts_with("~/") || j.file.contains("..") {
            bail!("--set writes only in the home folder (got {})", j.file);
        }
        let keys: Vec<&str> = j.path.iter().map(String::as_str).collect();
        let path = expand(&j.file, home)?;
        if j.if_absent && has_key(&path, &keys)? {
            continue;
        }
        if j.append {
            append_json(&path, &keys, j.value)?;
        } else if path.extension().is_some_and(|e| e == "toml") {
            merge_toml(&path, &keys, j.value)?;
        } else {
            merge_json(&path, &keys, j.value)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file under `dir` but links, with its text.
    fn files(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                out.extend(files(&p));
            } else if m.is_file() {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                out.push((p, text));
            }
        }
        out
    }

    #[test]
    fn every_agents_setup_registers_the_helper_once_and_notes_the_briefing_once() {
        use shared::profiles;
        for name in profiles::agent_names() {
            let a = profiles::agent(name).unwrap();
            let sets: Vec<String> = a
                .first_run
                .iter()
                .chain(&a.status)
                .map(|s| serde_json::to_string(s).unwrap())
                .collect();
            let home = tempfile::tempdir().unwrap();
            let h = Some(home.path());
            for b in &a.briefing {
                let p = expand(b, h).unwrap();
                assert!(p.starts_with(home.path()), "{name}: {b}");
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, "my rules\n").unwrap();
            }
            for _ in 0..2 {
                setup(h, a.mcp.as_deref(), &a.briefing, &sets)
                    .unwrap_or_else(|e| panic!("{name}: {e:#}"));
            }
            let mcp: Vec<(PathBuf, String)> = files(home.path())
                .into_iter()
                .filter(|(_, text)| text.contains(MCP_SERVER))
                .collect();
            assert_eq!(mcp.len(), usize::from(a.mcp.is_some()), "{name}: {mcp:?}");
            for (path, text) in &mcp {
                assert!(text.contains(HELPER), "{name}: {}", path.display());
                assert_eq!(text.matches(MCP_SERVER).count(), 1, "{name}: {text}");
            }
            for b in &a.briefing {
                let text = std::fs::read_to_string(expand(b, h).unwrap()).unwrap();
                assert!(text.starts_with("my rules\n"), "{name}: {text}");
                assert_eq!(text.matches(BRIEFING).count(), 1, "{name}: {text}");
            }
            // What an env's options and model servers write goes in the home folder too.
            let servers = a
                .model_server
                .iter()
                .flat_map(|m| m.each.iter().chain(&m.default));
            let more = a.settings.values().map(|s| &s.file);
            for f in more.chain(servers.map(|s| &s.file)) {
                assert!(f.starts_with("~/") && !f.contains(".."), "{name}: {f}");
            }
        }
    }

    #[test]
    fn a_linked_or_missing_briefing_becomes_the_link_to_umpios() {
        let home = tempfile::tempdir().unwrap();
        let mine = home.path().join("dotfiles/AGENTS.md");
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();
        std::fs::write(&mine, "my rules\n").unwrap();
        let linked = home.path().join(".codex/AGENTS.md");
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&mine, &linked).unwrap();
        let briefing = [
            "~/.codex/AGENTS.md".to_string(),
            "~/.gemini/GEMINI.md".into(),
        ];
        for _ in 0..2 {
            setup(Some(home.path()), None, &briefing, &[]).unwrap();
        }
        for at in [linked, home.path().join(".gemini/GEMINI.md")] {
            assert_eq!(std::fs::read_link(&at).unwrap(), Path::new(BRIEFING));
        }
        assert_eq!(std::fs::read_to_string(&mine).unwrap(), "my rules\n");
    }

    #[test]
    fn a_status_report_is_osc_7501_of_a_known_state() {
        let report = |state: &str, app: Option<&str>| {
            status_report(&AgentReport {
                state: state.into(),
                app: app.map(Into::into),
            })
        };
        assert_eq!(
            report("done", Some("claude-code")).unwrap(),
            "\x1b]7501;state=done:app=claude-code\x1b\\"
        );
        assert!(report("rm -rf", None).is_none());
        assert!(report("done", Some("a;b")).is_none());
    }

    #[test]
    fn a_hook_is_added_once_beside_the_users_own() {
        let path = std::env::temp_dir().join(format!("umpio-test-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{"hooks": {"Stop": [{"hooks": [{"command": "mine"}]}]}}"#,
        )
        .unwrap();
        let ours = json!({"hooks": [{"type": "command", "command": "sandbox state done"}]});
        append_json(&path, &["hooks", "Stop"], ours.clone()).unwrap();
        append_json(&path, &["hooks", "Stop"], ours.clone()).unwrap();
        append_json(&path, &["hooks", "Notification"], ours).unwrap();
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(doc["hooks"]["Stop"].as_array().unwrap().len(), 2);
        assert_eq!(doc["hooks"]["Stop"][0]["hooks"][0]["command"], "mine");
        assert_eq!(doc["hooks"]["Notification"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn toml_settings_keep_the_rest_of_the_file() {
        let path = std::env::temp_dir().join(format!("umpio-test-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            "# mine\napproval_policy = \"never\"\n\n[mcp_servers.umpio-sandbox]\ncommand = \"x\"\n",
        )
        .unwrap();
        merge_toml(&path, &["model"], json!("gpt-5.5")).unwrap();
        merge_toml(&path, &["model_reasoning_effort"], json!("high")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let doc: toml_edit::DocumentMut = text.parse().unwrap();
        assert_eq!(doc["model"].as_str(), Some("gpt-5.5"));
        assert_eq!(doc["model_reasoning_effort"].as_str(), Some("high"));
        assert!(text.starts_with("# mine") && text.contains("[mcp_servers.umpio-sandbox]"));
    }

    #[test]
    fn a_report_reaches_the_gate_and_a_silent_gate_holds_the_hook_a_second_at_most() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let gate = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !String::from_utf8_lossy(&got).contains("}") {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            String::from_utf8(got).unwrap()
        });
        let r = AgentReport {
            state: "blocked".into(),
            app: Some("claude-code".into()),
        };
        assert_eq!(post_report(&addr, &r).unwrap(), 202);
        let request = gate.join().unwrap();
        assert!(
            request.starts_with("POST /_sandbox/state HTTP/1.1\r\n"),
            "{request}"
        );
        let body = request.split("\r\n\r\n").nth(1).unwrap();
        let sent: AgentReport = serde_json::from_str(body).unwrap();
        assert_eq!(sent, r);
        assert!(sent.check().is_ok());

        // A gate that takes the connection and never answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap().to_string();
        let started = std::time::Instant::now();
        assert!(post_report(&addr, &r).is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(1500));
    }

    #[test]
    fn a_status_hook_takes_the_place_of_its_earlier_form_and_the_users_stay() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("settings.json");
        let command = &format!("{} state blocked --app claude-code", shared::SANDBOX);
        let hook = json!({ "type": "command", "command": command });
        let users = json!({ "hooks": [{ "type": "command", "command": "say done" }] });
        std::fs::write(
            &path,
            json!({ "hooks": { "Notification": [{ "hooks": [hook] }, users] } }).to_string(),
        )
        .unwrap();
        let ours = json!({ "matcher": "permission_prompt", "hooks": [hook] });
        append_json(&path, &["hooks", "Notification"], ours.clone()).unwrap();
        append_json(&path, &["hooks", "Notification"], ours.clone()).unwrap();
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["hooks"]["Notification"], json!([users, ours]));
    }

    #[test]
    fn a_value_if_absent_leaves_the_users_own() {
        let dir = std::env::temp_dir().join(format!("umpio-absent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let notify = |file: &Path| {
            let set = json!({
                "file": "~/x",
                "path": ["notify"],
                "value": ["/opt/umpio/bin/sandbox", "state", "done", "--app", "codex"],
                "if_absent": true,
            });
            let j: JsonSet = serde_json::from_value(set).unwrap();
            let keys: Vec<&str> = j.path.iter().map(String::as_str).collect();
            if !(j.if_absent && has_key(file, &keys).unwrap()) {
                merge_toml(file, &keys, j.value).unwrap();
            }
        };
        let fresh = dir.join("fresh.toml");
        notify(&fresh);
        let doc: toml_edit::DocumentMut = std::fs::read_to_string(&fresh).unwrap().parse().unwrap();
        let args: Vec<&str> = doc["notify"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            args,
            ["/opt/umpio/bin/sandbox", "state", "done", "--app", "codex"]
        );
        let mine = dir.join("mine.toml");
        std::fs::write(&mine, "notify = [\"my-notifier\"]\n").unwrap();
        notify(&mine);
        assert_eq!(
            std::fs::read_to_string(&mine).unwrap(),
            "notify = [\"my-notifier\"]\n"
        );
        let json = dir.join("s.json");
        std::fs::write(&json, r#"{"a": {"b": 1}, "c": null}"#).unwrap();
        assert!(has_key(&json, &["a", "b"]).unwrap());
        assert!(!has_key(&json, &["a", "x"]).unwrap() && !has_key(&json, &["c"]).unwrap());
        assert!(!has_key(&dir.join("none.json"), &["a"]).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn null_removes_a_key_and_only_it() {
        let dir = std::env::temp_dir().join(format!("umpio-null-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("config.toml");
        std::fs::write(
            &toml,
            "# mine
profile = \"local\"\n[profiles.local]\nmodel = \"q\"\n",
        )
        .unwrap();
        merge_toml(&toml, &["profile"], Value::Null).unwrap();
        merge_toml(&toml, &["absent", "key"], Value::Null).unwrap();
        let text = std::fs::read_to_string(&toml).unwrap();
        assert!(
            !text.contains("profile = ") && text.contains("[profiles.local]"),
            "{text}"
        );
        let json = dir.join("settings.json");
        std::fs::write(&json, r#"{"env":{"A":"1","B":"2"},"theme":"dark"}"#).unwrap();
        merge_json(&json, &["env", "A"], Value::Null).unwrap();
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
        assert_eq!(doc, json!({"env": {"B": "2"}, "theme": "dark"}));
        // Nothing to remove: no file is made.
        let none = dir.join("none.json");
        merge_json(&none, &["x"], Value::Null).unwrap();
        assert!(!none.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

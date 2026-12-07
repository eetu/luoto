//! What an env's installs left: how each part's last install ended (`installs.json` in its
//! state folder, written by `deps::ensure`), and what the env holds of what it installs
//! (`umpio installs`, the UI's installs section), read from the running env only when asked.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared::identity::PROJECT_FILE;
use shared::profiles;

use crate::config::{EnvConfig, EnvFile};
use crate::deps;
use crate::env::Ctx;
use crate::paths::{Paths, write_private};

/// A part of an install, each with a last result of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// `[install] packages`.
    Packages,
    /// Toolchains, through mise.
    Tools,
    /// `[install] run`.
    Commands,
}

impl Part {
    pub fn label(self) -> &'static str {
        match self {
            Part::Packages => "packages",
            Part::Tools => "toolchains",
            Part::Commands => "setup commands",
        }
    }
}

/// How a part's last install ended.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ended {
    pub at: DateTime<Utc>,
    /// Why it failed, as the CLI said it; none when it worked.
    pub failed: Option<String>,
    /// Hosts the gate denied it that installs may not reach.
    #[serde(default)]
    pub denied: Vec<String>,
}

/// How each part's last install ended; none for a part no install has run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Last {
    pub packages: Option<Ended>,
    pub tools: Option<Ended>,
    pub commands: Option<Ended>,
}

impl Last {
    pub fn load(paths: &Paths, env: &str) -> Last {
        std::fs::read(file(paths, env))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn get(&self, part: Part) -> Option<&Ended> {
        match part {
            Part::Packages => self.packages.as_ref(),
            Part::Tools => self.tools.as_ref(),
            Part::Commands => self.commands.as_ref(),
        }
    }

    fn slot(&mut self, part: Part) -> &mut Option<Ended> {
        match part {
            Part::Packages => &mut self.packages,
            Part::Tools => &mut self.tools,
            Part::Commands => &mut self.commands,
        }
    }

    /// Each part with its last result, in the order an install runs them.
    pub fn parts(&self) -> impl Iterator<Item = (Part, &Ended)> {
        [Part::Packages, Part::Tools, Part::Commands]
            .into_iter()
            .filter_map(|p| Some((p, self.get(p)?)))
    }

    /// Why `part`'s last install failed, with the hosts it was denied; none if it worked.
    pub fn why(&self, part: Part) -> Option<String> {
        let e = self.get(part)?;
        let failed = e.failed.as_deref()?;
        Some(if e.denied.is_empty() {
            failed.to_string()
        } else {
            format!(
                "{failed}; the gate denied {}",
                crate::text::display(&e.denied.join(", "))
            )
        })
    }
}

fn file(paths: &Paths, env: &str) -> PathBuf {
    paths.env_state(env).join("installs.json")
}

/// Keep how an install ended: the parts in `worked` worked, and `failed` (a part, why, the
/// hosts it was denied) didn't. Keeping it never fails the install.
pub fn record(paths: &Paths, env: &str, worked: &[Part], failed: Option<(Part, &str, &[String])>) {
    let mut last = Last::load(paths, env);
    let at = Utc::now();
    for p in worked {
        *last.slot(*p) = Some(Ended {
            at,
            failed: None,
            denied: Vec::new(),
        });
    }
    if let Some((p, why, denied)) = failed {
        *last.slot(p) = Some(Ended {
            at,
            failed: Some(why.to_string()),
            denied: denied.to_vec(),
        });
    }
    if let Ok(text) = serde_json::to_vec_pretty(&last) {
        let _ = write_private(&file(paths, env), &text);
    }
}

/// Whether the env holds something it installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Have {
    Installed,
    Missing,
    /// Not read: the env isn't running, or has no known package manager.
    Unknown,
}

impl Have {
    fn text(self) -> &'static str {
        match self {
            Have::Installed => "installed",
            Have::Missing => "missing",
            Have::Unknown => "unknown",
        }
    }
}

/// A toolchain the env asks mise for.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Tool {
    pub name: String,
    /// The version asked for: `24`, `latest`.
    pub wanted: String,
    /// Where it is asked for: `this env`, `umpio.toml`, `config.toml`, `agent <name>`, or a
    /// file mise reads (`.tool-versions`, `~/.config/mise/config.toml`).
    pub from: String,
    pub have: Have,
    /// The version installed.
    pub version: Option<String>,
}

/// A system package the env asks for.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Package {
    pub name: String,
    /// `this env`, `umpio.toml` or `config.toml`.
    pub from: String,
    pub have: Have,
}

/// What an env installs, what it holds of it, and how its last installs ended.
#[derive(Clone, Debug, Serialize)]
pub struct Installs {
    /// What the env holds was read: it runs. Otherwise every `have` is unknown, and the
    /// toolchains are only those the config asks for (the project's pins are read in the env).
    pub read: bool,
    pub tools: Vec<Tool>,
    pub packages: Vec<Package>,
    /// `[install] run`: setup commands, run after the packages.
    pub commands: Vec<String>,
    /// The packages and setup commands installed are those `[install]` asks for now; none
    /// when not read or it asks for none.
    pub deps_current: Option<bool>,
    /// `[install] hosts`: what installs may reach besides the presets.
    pub hosts: Vec<String>,
    pub last: Last,
}

impl Installs {
    /// Something it asks for is missing.
    pub fn missing(&self) -> bool {
        self.tools.iter().any(|t| t.have == Have::Missing)
            || self.packages.iter().any(|p| p.have == Have::Missing)
            || self.deps_current == Some(false)
    }
}

/// The env's installs, read from it when it runs.
pub fn status(ctx: &Ctx, env: &str) -> Result<Installs> {
    let p = crate::env::plan(ctx, env)?;
    let own = EnvFile::load(&ctx.paths, env)?.cfg;
    let d = &p.cfg.install;
    let accepted = crate::project::accepted(ctx, env);
    let team = accepted.as_ref().map(|(_, c)| &c.install);
    let wanted = tool_origins(ctx, &own, team, &p.cfg);
    let pkg_from = |name: &str| -> String {
        if own.install.packages.iter().any(|s| s == name) {
            "this env"
        } else if team.is_none_or(|t| !t.packages.iter().any(|s| s == name)) {
            "config.toml"
        } else {
            PROJECT_FILE
        }
        .into()
    };
    let mut out = Installs {
        read: false,
        tools: wanted
            .iter()
            .map(|(name, (v, from))| Tool {
                name: name.clone(),
                wanted: v.clone(),
                from: from.clone(),
                have: Have::Unknown,
                version: None,
            })
            .collect(),
        packages: d
            .packages
            .iter()
            .map(|n| Package {
                name: n.clone(),
                from: pkg_from(n),
                have: Have::Unknown,
            })
            .collect(),
        commands: d.run.clone(),
        deps_current: None,
        hosts: d.hosts.clone(),
        last: Last::load(&ctx.paths, env),
    };
    let running = ctx
        .rt
        .states()
        .is_ok_and(|s| !s.vm_stopped && s.env(env).0 == "running");
    if !running {
        return Ok(out);
    }
    let home = p.state.as_ref().map_or("/home/dev", |s| s.home());
    let held = deps::held(ctx, env, home, &d.packages)?;
    out.read = true;
    out.tools = tool_rows(&wanted, &held, home);
    for (p, have) in out.packages.iter_mut().zip(&held.packages) {
        p.have = *have;
    }
    if !(d.packages.is_empty() && d.run.is_empty()) {
        out.deps_current = Some(held.marker.as_deref() == Some(deps::digest(d).as_str()));
    }
    Ok(out)
}

/// The config's toolchains ([`deps::tools_for`]): each tool's version and where it is asked
/// for, of the env's own file, its umpio.toml's `team` and config.toml.
fn tool_origins(
    ctx: &Ctx,
    own: &EnvConfig,
    team: Option<&crate::config::Install>,
    cfg: &EnvConfig,
) -> BTreeMap<String, (String, String)> {
    deps::tools_for(ctx, cfg)
        .into_iter()
        .map(|(name, v)| {
            let from = if own.install.tools.contains_key(&name) {
                "this env".to_string()
            } else if team.is_some_and(|t| t.tools.contains_key(&name)) {
                PROJECT_FILE.to_string()
            } else if ctx.global.install.tools.contains_key(&name) {
                "config.toml".to_string()
            } else {
                cfg.agents
                    .names()
                    .find(|a| profiles::agent(a).is_some_and(|p| p.tools.contains_key(&name)))
                    .map_or_else(
                        || shared::identity::NAME.to_string(),
                        |a| format!("agent {a}"),
                    )
            };
            let wanted = deps::version_text(&v);
            (name, (wanted, from))
        })
        .collect()
}

/// The toolchains as mise sees them in the env: what it uses in each folder that pins some
/// (the project's pins over the config's), then the config's own that no folder uses,
/// installed when mise holds any version of it. Names and paths are mise's, from the env, so
/// shown escaped.
fn tool_rows(
    wanted: &BTreeMap<String, (String, String)>,
    held: &deps::Held,
    home: &str,
) -> Vec<Tool> {
    let show = crate::text::display;
    let mut rows: Vec<Tool> = Vec::new();
    for current in &held.current {
        for (name, entries) in current {
            for entry in entries.as_array().into_iter().flatten() {
                let version = entry["version"].as_str();
                let source = entry["source"]["path"].as_str();
                let from = match source {
                    Some(deps::MISE_CONF) => wanted
                        .get(name)
                        .map_or_else(|| shared::identity::NAME.to_string(), |(_, f)| f.clone()),
                    Some(path) => show(&source_shown(path, home)),
                    None => "mise".to_string(),
                };
                let asked = entry["requested_version"]
                    .as_str()
                    .or(version)
                    .unwrap_or_default();
                let installed = entry["installed"].as_bool() == Some(true);
                let row = Tool {
                    name: show(name),
                    wanted: show(asked),
                    from,
                    have: if installed {
                        Have::Installed
                    } else {
                        Have::Missing
                    },
                    version: version.filter(|_| installed).map(show),
                };
                if !rows
                    .iter()
                    .any(|r| r.name == row.name && r.from == row.from && r.wanted == row.wanted)
                {
                    rows.push(row);
                }
            }
        }
    }
    for (name, (v, from)) in wanted {
        if rows.iter().any(|r| r.name == show(name)) {
            continue;
        }
        let versions: Vec<&str> = held
            .installed
            .get(name)
            .and_then(|l| l.as_array())
            .into_iter()
            .flatten()
            .filter_map(|e| e["version"].as_str())
            .collect();
        rows.push(Tool {
            name: show(name),
            wanted: v.clone(),
            from: from.clone(),
            have: if versions.is_empty() {
                Have::Missing
            } else {
                Have::Installed
            },
            version: versions.last().map(|v| show(v)),
        });
    }
    rows
}

/// Where mise read a version from, as people know it: relative to the workspace, or `~/`.
fn source_shown(path: &str, home: &str) -> String {
    if let Some(rel) = path.strip_prefix("/workspace/") {
        rel.to_string()
    } else if let Some(rel) = path.strip_prefix(home).and_then(|r| r.strip_prefix('/')) {
        format!("~/{rel}")
    } else {
        path.to_string()
    }
}

/// `umpio installs`: what the env installs and holds, and how its last installs ended, as
/// lines that fit `width`.
pub fn lines(env: &str, i: &Installs, now: DateTime<Utc>, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let state = |have: Have, version: Option<&str>| match (have, version) {
        (Have::Installed, Some(v)) => format!("installed ({v})"),
        (h, _) => h.text().to_string(),
    };
    if !i.tools.is_empty() {
        let rows: Vec<(String, String)> = i
            .tools
            .iter()
            .map(|t| {
                (
                    format!("{} {}", t.name, t.wanted),
                    format!("{}, from {}", state(t.have, t.version.as_deref()), t.from),
                )
            })
            .collect();
        out.push(block("toolchains", &rows, width));
    }
    if !i.packages.is_empty() {
        let rows: Vec<(String, String)> = i
            .packages
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    format!("{}, from {}", state(p.have, None), p.from),
                )
            })
            .collect();
        out.push(block("packages", &rows, width));
    }
    let mut deps: Vec<(String, String)> = Vec::new();
    if !i.commands.is_empty() {
        let n = i.commands.len();
        let ran = match i.deps_current {
            Some(true) => ", ran for [install] as it is",
            Some(false) => ", not run for [install] as it is",
            None => "",
        };
        deps.push((
            "setup commands".into(),
            format!("{n} command{}{ran}", if n == 1 { "" } else { "s" }),
        ));
    }
    if !i.hosts.is_empty() {
        deps.push(("hosts".into(), i.hosts.join(", ")));
    }
    if !deps.is_empty() {
        out.push(block("install", &deps, width));
    }
    let last: Vec<(String, String)> = i
        .last
        .parts()
        .map(|(p, e)| {
            let when = crate::used::ago(now - e.at);
            let what = match i.last.why(p) {
                Some(why) => format!("failed {when}: {why}"),
                None => format!("worked {when}"),
            };
            (p.label().to_string(), what)
        })
        .collect();
    if !last.is_empty() {
        out.push(block("last installs", &last, width));
    }
    if out.is_empty() {
        out.push(format!("env `{env}` installs nothing besides its image"));
    }
    out
}

fn block(title: &str, rows: &[(String, String)], width: usize) -> String {
    let rows: Vec<(&str, String)> = rows.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    crate::prompt::rows(title, &rows, width)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(current: &str, installed: &str) -> deps::Held {
        deps::Held {
            current: vec![serde_json::from_str(current).unwrap()],
            installed: serde_json::from_str(installed).unwrap(),
            ..Default::default()
        }
    }

    fn wanted(list: &[(&str, &str, &str)]) -> BTreeMap<String, (String, String)> {
        list.iter()
            .map(|(n, v, f)| (n.to_string(), (v.to_string(), f.to_string())))
            .collect()
    }

    #[test]
    fn a_tool_shows_where_mise_reads_it_and_whether_it_is_installed() {
        let held = held(
            r#"{
              "node": [{"version": "24.11.1", "requested_version": "24", "installed": true,
                        "source": {"type": ".tool-versions", "path": "/workspace/.tool-versions"}}],
              "emsdk": [{"version": "6.0.2", "requested_version": "6.0.2", "installed": false,
                         "source": {"type": "mise.toml", "path": "/etc/mise/conf.d/umpio.toml"}}],
              "go": [{"version": "1.23.4", "installed": true,
                      "source": {"type": "mise.toml", "path": "/home/dev/.config/mise/config.toml"}}]
            }"#,
            "{}",
        );
        let rows = tool_rows(
            &wanted(&[("emsdk", "6.0.2", "this env")]),
            &held,
            "/home/dev",
        );
        let row = |n: &str| rows.iter().find(|r| r.name == n).unwrap().clone();
        assert_eq!(
            row("node"),
            Tool {
                name: "node".into(),
                wanted: "24".into(),
                from: ".tool-versions".into(),
                have: Have::Installed,
                version: Some("24.11.1".into()),
            }
        );
        // A tool from the config names the file that asks for it: this env's.
        assert_eq!(
            (row("emsdk").from.as_str(), row("emsdk").have),
            ("this env", Have::Missing)
        );
        assert_eq!(row("emsdk").version, None);
        assert_eq!(row("go").from, "~/.config/mise/config.toml");
        assert_eq!(row("go").wanted, "1.23.4");
    }

    #[test]
    fn a_tool_of_umpios_no_folder_uses_counts_any_version_installed() {
        // Offline, mise can't resolve `latest` and lists nothing current for it.
        let held = held("{}", r#"{"rust": [{"version": "1.91.0"}]}"#);
        let rows = tool_rows(
            &wanted(&[
                ("rust", "latest", "config.toml"),
                ("uv", "latest", "agent codex"),
            ]),
            &held,
            "/home/dev",
        );
        assert_eq!(rows[0].have, Have::Installed);
        assert_eq!(rows[0].version.as_deref(), Some("1.91.0"));
        assert_eq!((rows[1].name.as_str(), rows[1].have), ("uv", Have::Missing));
    }

    #[test]
    fn a_project_pin_stands_for_umpios_own_version_of_the_tool() {
        let held = held(
            r#"{"node": [{"version": "20.1.0", "requested_version": "20", "installed": true,
                          "source": {"path": "/workspace/.nvmrc"}}]}"#,
            "{}",
        );
        let rows = tool_rows(&wanted(&[("node", "24", "this env")]), &held, "/home/dev");
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].from, ".nvmrc");
    }

    #[test]
    fn what_mise_names_in_the_env_is_shown_escaped() {
        let held = held(
            r#"{"evil\u001b[2J": [{"version": "1", "installed": false,
                                    "source": {"path": "/workspace/\u001b]0;x\u0007"}}]}"#,
            "{}",
        );
        let rows = tool_rows(&BTreeMap::new(), &held, "/home/dev");
        assert!(!rows[0].name.contains('\u{1b}'), "{:?}", rows[0]);
        assert!(!rows[0].from.contains('\u{1b}'), "{:?}", rows[0]);
    }

    #[test]
    fn the_record_keeps_each_parts_last_result() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let denied = ["a.example".to_string()];
        record(
            &paths,
            "web",
            &[Part::Packages],
            Some((Part::Tools, "mise install failed", &denied)),
        );
        let last = Last::load(&paths, "web");
        assert_eq!(last.why(Part::Packages), None);
        assert_eq!(
            last.why(Part::Tools).as_deref(),
            Some("mise install failed; the gate denied a.example")
        );
        // A later install that worked replaces the failure; the other parts stay.
        record(&paths, "web", &[Part::Tools], None);
        let last = Last::load(&paths, "web");
        assert_eq!(last.why(Part::Tools), None);
        assert!(last.packages.is_some() && last.commands.is_none());
    }

    #[test]
    fn its_lines_fit_and_name_each_failure() {
        let at = Utc::now() - chrono::TimeDelta::minutes(12);
        let i = Installs {
            read: true,
            tools: vec![Tool {
                name: "emsdk".into(),
                wanted: "6.0.2".into(),
                from: "this env".into(),
                have: Have::Missing,
                version: None,
            }],
            packages: vec![Package {
                name: "libgbm1".into(),
                from: "this env".into(),
                have: Have::Installed,
            }],
            commands: vec![],
            deps_current: Some(true),
            hosts: vec![],
            last: Last {
                tools: Some(Ended {
                    at,
                    failed: Some("mise install in /workspace failed".into()),
                    denied: vec!["storage.googleapis.com".into()],
                }),
                ..Default::default()
            },
        };
        let text = lines("scene", &i, Utc::now(), 79).join("\n");
        for l in text.lines() {
            assert!(l.chars().count() <= 79, "{l}");
        }
        assert!(text.contains("emsdk 6.0.2"), "{text}");
        assert!(text.contains("missing, from this env"), "{text}");
        assert!(text.contains("failed 12m ago"), "{text}");
        assert!(text.contains("storage.googleapis.com"), "{text}");
    }
}

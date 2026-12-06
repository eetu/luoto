//! An env file changed in place, its comments and order kept.

use anyhow::{Context, Result, bail};
use shared::policy::Rule;

use super::extend_unique;
use super::load::EnvFile;
use super::types::{Repo, Server};

impl EnvFile {
    /// `allow` as an array of tables, in the order of `cfg.allow`.
    fn allow_tables(&mut self) -> Result<&mut toml_edit::ArrayOfTables> {
        // `allow = [...]` written inline (e.g. by a serializer) becomes an array of tables.
        if let Some(inline) = self.doc.get("allow").and_then(|i| i.as_array()) {
            let mut tables = toml_edit::ArrayOfTables::new();
            for v in inline.iter() {
                if let Some(t) = v.as_inline_table() {
                    tables.push(t.clone().into_table());
                }
            }
            self.doc["allow"] = toml_edit::Item::ArrayOfTables(tables);
        }
        let path = self.path.display().to_string();
        self.doc
            .entry("allow")
            .or_insert_with(|| toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .with_context(|| format!("`allow` in {path} is not an array of tables"))
    }

    pub fn add_rule(&mut self, rule: &Rule) -> Result<()> {
        self.add_rules(std::slice::from_ref(rule))
    }

    pub fn add_rules(&mut self, rules: &[Rule]) -> Result<()> {
        let tables = rules
            .iter()
            .map(|r| {
                Ok(toml_edit::ser::to_document(r)
                    .context("serialize rule")?
                    .as_table()
                    .clone())
            })
            .collect::<Result<Vec<_>>>()?;
        let arr = self.allow_tables()?;
        for t in tables {
            arr.push(t);
        }
        self.save()
    }

    /// Keep the rules `keep` accepts. Returns how many were removed.
    pub fn retain_rules(&mut self, keep: impl Fn(&Rule) -> bool) -> Result<usize> {
        let kept: Vec<bool> = self.cfg.allow.iter().map(keep).collect();
        let removed = kept.iter().filter(|k| !**k).count();
        if removed == 0 {
            return Ok(0);
        }
        let arr = self.allow_tables()?;
        if arr.len() != kept.len() {
            bail!("`allow` changed while it was being edited");
        }
        let mut kept = kept.into_iter();
        arr.retain(|_| kept.next().unwrap_or(true));
        self.save()?;
        Ok(removed)
    }

    /// `[workspace.repos]`, created when missing.
    fn repos_table(&mut self) -> Result<&mut dyn toml_edit::TableLike> {
        let path = self.path.display().to_string();
        let ws = self
            .doc
            .entry("workspace")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`workspace` in {path} is not a table"))?;
        ws.entry("repos")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`workspace.repos` in {path} is not a table"))
    }

    /// Write `[workspace.repos.<name>]`, replacing any it had.
    pub fn set_repo(&mut self, name: &str, repo: &Repo) -> Result<()> {
        let table = toml_edit::ser::to_document(repo)
            .context("serialize repo")?
            .as_table()
            .clone();
        self.repos_table()?
            .insert(name, toml_edit::Item::Table(table));
        self.save()
    }

    pub fn remove_repo(&mut self, name: &str) -> Result<()> {
        let repos = self.repos_table()?;
        repos.remove(name);
        if repos.is_empty()
            && let Some(ws) = self
                .doc
                .get_mut("workspace")
                .and_then(|w| w.as_table_like_mut())
        {
            ws.remove("repos");
        }
        self.save()
    }

    /// Drop `name` from the env's agents, in whichever form the file writes them.
    pub fn remove_agent(&mut self, name: &str) -> Result<()> {
        if let Some(item) = self.doc.get_mut("agents") {
            if let Some(arr) = item.as_array_mut() {
                arr.retain(|v| v.as_str() != Some(name));
            } else if let Some(t) = item.as_table_like_mut() {
                t.remove(name);
            }
        }
        let empty = self.doc.get("agents").is_some_and(|i| {
            i.as_array().is_some_and(|a| a.is_empty())
                || i.as_table_like().is_some_and(|t| t.is_empty())
        });
        if empty {
            self.doc.remove("agents");
        }
        self.save()
    }

    /// Set (or, for `None`, remove) options of agent `name` under `[agents.<name>]`, the
    /// agent listed if it wasn't; an `agents = [...]` list becomes tables for it.
    pub fn set_agent_opts(&mut self, name: &str, opts: &[(&str, Option<&str>)]) -> Result<()> {
        let path = self.path.display().to_string();
        self.undrop(&["agents"], name);
        let listed: Option<Vec<String>> =
            self.doc.get("agents").and_then(|i| i.as_array()).map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            });
        if let Some(names) = listed {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            for n in names {
                t.insert(&n, toml_edit::table());
            }
            self.doc["agents"] = toml_edit::Item::Table(t);
        }
        let agents = self
            .doc
            .entry("agents")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`agents` in {path} is not a table"))?;
        let table = agents
            .entry(name)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`agents.{name}` in {path} is not a table"))?;
        for (k, v) in opts {
            match v {
                Some(v) => {
                    table.insert(k, toml_edit::value(*v));
                }
                None => {
                    table.remove(k);
                }
            }
        }
        self.save()
    }

    /// `[servers.<name>]` as `server` has it, in place of what it had.
    pub fn set_server(&mut self, name: &str, server: &Server) -> Result<()> {
        let path = self.path.display().to_string();
        let servers = self
            .doc
            .entry("servers")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`servers` in {path} is not a table"))?;
        let mut t = toml_edit::Table::new();
        t.insert("url", toml_edit::value(server.url.as_str()));
        for (k, list) in [
            ("api", &server.api),
            ("paths", &server.paths),
            ("methods", &server.methods),
        ] {
            if !list.is_empty() {
                let arr: toml_edit::Array = list.iter().map(String::as_str).collect();
                t.insert(k, toml_edit::value(arr));
            }
        }
        for (k, v) in [
            ("model", &server.model),
            ("token", &server.token),
            ("header", &server.header),
            ("param", &server.param),
        ] {
            if let Some(v) = v {
                t.insert(k, toml_edit::value(v.as_str()));
            }
        }
        if let Some(c) = server.context.and_then(|c| i64::try_from(c).ok()) {
            t.insert("context", toml_edit::value(c));
        }
        if server.ws {
            t.insert("ws", toml_edit::value(true));
        }
        if !server.placeholder_env.is_empty() {
            let mut vars = toml_edit::InlineTable::new();
            for (k, v) in &server.placeholder_env {
                vars.insert(k, v.as_str().into());
            }
            t.insert("placeholder_env", toml_edit::value(vars));
        }
        if server.private {
            t.insert("private", toml_edit::value(true));
        }
        servers.insert(name, toml_edit::Item::Table(t));
        self.save()
    }

    /// Take `-name` out of the list (or tables) at `path`: adding a thing undoes its drop.
    fn undrop(&mut self, path: &[&str], name: &str) {
        let drop = format!("-{name}");
        // Through `TableLike::get_mut`: `Item::get_mut` makes the keys it misses.
        let mut item = self.doc.as_item_mut();
        for k in path {
            match item.as_table_like_mut().and_then(|t| t.get_mut(k)) {
                Some(i) => item = i,
                None => return,
            }
        }
        if let Some(arr) = item.as_array_mut() {
            arr.retain(|v| v.as_str() != Some(&drop));
        } else if let Some(t) = item.as_table_like_mut() {
            t.remove(&drop);
        }
    }

    /// Add `name` to the env's agents, in the form the file writes them.
    pub fn add_agent(&mut self, name: &str) -> Result<()> {
        let path = self.path.display().to_string();
        self.undrop(&["agents"], name);
        match self.doc.get_mut("agents") {
            None => {
                let mut arr = toml_edit::Array::new();
                arr.push(name);
                self.doc["agents"] = toml_edit::value(arr);
            }
            Some(item) => {
                if let Some(arr) = item.as_array_mut() {
                    if !arr.iter().any(|v| v.as_str() == Some(name)) {
                        arr.push(name);
                    }
                } else if let Some(t) = item.as_table_like_mut() {
                    if t.get(name).is_none() {
                        t.insert(name, toml_edit::table());
                    }
                } else {
                    bail!("`agents` in {path} is neither a list nor tables");
                }
            }
        }
        self.save()
    }

    /// Set the list at `key` to `values`, its drops (`-name`) kept unless `values` adds the
    /// thing again.
    pub fn set_list(&mut self, key: &str, values: &[String]) -> Result<()> {
        let drops: Vec<String> = self
            .doc
            .get(key)
            .and_then(|i| i.as_array())
            .into_iter()
            .flat_map(|a| a.iter().filter_map(|v| v.as_str()))
            .filter(|v| {
                v.strip_prefix('-')
                    .is_some_and(|n| !values.iter().any(|x| x == n))
            })
            .map(String::from)
            .collect();
        let mut arr = toml_edit::Array::new();
        for v in values.iter().chain(&drops) {
            arr.push(v.as_str());
        }
        self.doc[key] = toml_edit::value(arr);
        self.save()
    }

    /// Set `values` in the table at `path` (`["credentials", "custom", "stripe"]`), made where
    /// missing, its other keys kept.
    pub fn set_in_tables(
        &mut self,
        path: &[&str],
        values: Vec<(&str, toml_edit::Value)>,
    ) -> Result<()> {
        let file = self.path.display().to_string();
        let mut table: &mut dyn toml_edit::TableLike = self.doc.as_table_mut();
        for (i, k) in path.iter().enumerate() {
            let at = path[..=i].join(".");
            table = table
                .entry(k)
                .or_insert_with(|| {
                    let mut t = toml_edit::Table::new();
                    // A parent table shows only as its children's headings.
                    t.set_implicit(i + 1 < path.len());
                    toml_edit::Item::Table(t)
                })
                .as_table_like_mut()
                .with_context(|| format!("`{at}` in {file} is not a table"))?;
        }
        for (k, v) in values {
            table.insert(k, toml_edit::Item::Value(v));
        }
        self.save()
    }

    /// Set `key = value` in the top-level table `table`, creating the table if needed.
    pub fn set_in_table(&mut self, table: &str, key: &str, value: &str) -> Result<()> {
        if !self.doc.contains_key(table) {
            self.doc[table] = toml_edit::table();
        }
        self.doc[table]
            .as_table_like_mut()
            .with_context(|| format!("`{table}` is not a table"))?
            .insert(key, toml_edit::value(value));
        self.save()
    }

    /// Set variable `name` in `[env]` (a plain value) or `[sandbox_secrets]` (a ref), and drop
    /// it from the other: a name lives in one of the two.
    pub fn set_var(&mut self, secret: bool, name: &str, value: &str) -> Result<()> {
        let (to, from) = if secret {
            ("sandbox_secrets", "env")
        } else {
            ("env", "sandbox_secrets")
        };
        self.take_key(from, name)?;
        self.set_in_table(to, name, value)
    }

    /// Remove `key` from the top-level table `table`, and the table once empty; whether it had
    /// the key.
    pub fn remove_from_table(&mut self, table: &str, key: &str) -> Result<bool> {
        let had = self.take_key(table, key)?;
        if had {
            self.save()?;
        }
        Ok(had)
    }

    /// Remove variable `name` from `[env]` and `[sandbox_secrets]`; whether either had it.
    pub fn remove_var(&mut self, name: &str) -> Result<bool> {
        let had = self.take_key("env", name)? | self.take_key("sandbox_secrets", name)?;
        if had {
            self.save()?;
        }
        Ok(had)
    }

    /// Remove `key` from the top-level table `table`, and the table once empty; whether it had
    /// the key. Not saved.
    fn take_key(&mut self, table: &str, key: &str) -> Result<bool> {
        let Some(item) = self.doc.get_mut(table) else {
            return Ok(false);
        };
        let t = item
            .as_table_like_mut()
            .with_context(|| format!("`{table}` is not a table"))?;
        let had = t.remove(key).is_some();
        if had && t.is_empty() {
            self.doc.remove(table);
        }
        Ok(had)
    }

    /// `[install]`, made where missing.
    fn install_table(&mut self) -> Result<&mut dyn toml_edit::TableLike> {
        let file = self.path.display().to_string();
        self.doc
            .entry("install")
            .or_insert(toml_edit::table())
            .as_table_like_mut()
            .with_context(|| format!("`install` in {file} is not a table"))
    }

    /// The list `key` of `[install]`, made where missing.
    fn install_list(&mut self, key: &str) -> Result<&mut toml_edit::Array> {
        let file = self.path.display().to_string();
        self.install_table()?
            .entry(key)
            .or_insert(toml_edit::value(toml_edit::Array::new()))
            .as_array_mut()
            .with_context(|| format!("`install.{key}` in {file} is not a list"))
    }

    /// Add a package to `[install] packages`.
    pub fn add_package(&mut self, name: &str) -> Result<()> {
        self.undrop(&["install", "packages"], name);
        let arr = self.install_list("packages")?;
        if !arr.iter().any(|v| v.as_str() == Some(name)) {
            arr.push(name);
        }
        self.save()
    }

    /// Take `name` out of `[install]`'s list `key`, and the list and the table once empty.
    pub fn remove_from_install(&mut self, key: &str, name: &str) -> Result<()> {
        let Some(install) = self
            .doc
            .get_mut("install")
            .and_then(|d| d.as_table_like_mut())
        else {
            return Ok(());
        };
        if let Some(list) = install.get_mut(key).and_then(|s| s.as_array_mut()) {
            list.retain(|v| v.as_str() != Some(name));
            if list.is_empty() {
                install.remove(key);
            }
        }
        if install.is_empty() {
            self.doc.remove("install");
        } else if let Some(t) = self.doc.get_mut("install").and_then(|i| i.as_table_mut())
            && t.iter().all(|(_, v)| v.is_table())
        {
            // Only its tables left (`[install.tools]`): shown as their headings alone.
            t.set_implicit(true);
        }
        self.save()
    }

    /// Add hosts to `[install] hosts` (readable only while installs run).
    pub fn add_install_hosts(&mut self, hosts: &[String]) -> Result<()> {
        for h in hosts {
            self.undrop(&["install", "hosts"], h);
        }
        let mut all = self.cfg.install.hosts.clone();
        let had = all.len();
        extend_unique(&mut all, hosts.iter().cloned());
        let arr = self.install_list("hosts")?;
        for h in &all[had..] {
            arr.push(h.as_str());
        }
        self.save()
    }

    /// `[install.tools]`'s entry for toolchain `name`, as written.
    pub fn tool(&self, name: &str) -> Option<toml_edit::Item> {
        self.doc.get("install")?.get("tools")?.get(name).cloned()
    }

    /// Set toolchain `name` to `version` in `[install.tools]`.
    pub fn set_tool(&mut self, name: &str, version: &str) -> Result<()> {
        self.set_in_tables(&["install", "tools"], vec![(name, version.into())])
    }

    /// Put `[install.tools]`'s entry for `name` back as [`EnvFile::tool`] read it: `None`
    /// removes it, and the tables it leaves empty.
    pub fn restore_tool(&mut self, name: &str, item: Option<toml_edit::Item>) -> Result<()> {
        let file = self.path.display().to_string();
        match item {
            Some(item) => {
                self.install_table()?
                    .entry("tools")
                    .or_insert(toml_edit::table())
                    .as_table_like_mut()
                    .with_context(|| format!("`install.tools` in {file} is not a table"))?
                    .insert(name, item);
            }
            None => {
                let Some(install) = self
                    .doc
                    .get_mut("install")
                    .and_then(|d| d.as_table_like_mut())
                else {
                    return Ok(());
                };
                if let Some(tools) = install.get_mut("tools").and_then(|t| t.as_table_like_mut()) {
                    tools.remove(name);
                    if tools.is_empty() {
                        install.remove("tools");
                    }
                }
                if install.is_empty() {
                    self.doc.remove("install");
                }
            }
        }
        self.save()
    }

    /// Remove the rules `id_or_host` names (`rules::named_by`). Returns how many were removed.
    pub fn remove_rules(&mut self, id_or_host: &str) -> Result<usize> {
        self.retain_rules(|r| !crate::rules::named_by(r, id_or_host))
    }

    /// Put `rule` where the rule with id `id` is, in one save; false when there is none.
    pub fn replace_rule(&mut self, id: &str, rule: &Rule) -> Result<bool> {
        let Some(at) = self
            .cfg
            .allow
            .iter()
            .position(|r| r.id.as_deref() == Some(id))
        else {
            return Ok(false);
        };
        let table = toml_edit::ser::to_document(rule)
            .context("serialize rule")?
            .as_table()
            .clone();
        let len = self.cfg.allow.len();
        let arr = self.allow_tables()?;
        if arr.len() != len {
            bail!("`allow` changed while it was being edited");
        }
        let slot = arr
            .get_mut(at)
            .context("`allow` changed while it was being edited")?;
        // Comments above the old table (the file's own, when it is the first) stay.
        let decor = slot.decor().clone();
        *slot = table;
        *slot.decor_mut() = decor;
        self.cfg.allow[at] = rule.clone();
        self.save()?;
        Ok(true)
    }

    /// Drop expired rules (keeps the file from accumulating stale grants), and an
    /// `open_until` that has passed.
    pub fn prune_expired(&mut self) -> Result<usize> {
        let now = chrono::Utc::now();
        if self.cfg.egress.open_until.is_some_and(|t| t <= now) {
            self.set_open(None)?;
        }
        self.retain_rules(|r| !r.expired(now))
    }

    /// `[workspace] dangerously_pull_on_stop`: set, or removed with `false`.
    pub fn set_pull_on_stop(&mut self, on: bool) -> Result<()> {
        let path = self.path.display().to_string();
        let table = self
            .doc
            .entry("workspace")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`workspace` in {path} is not a table"))?;
        if on {
            table.insert("dangerously_pull_on_stop", toml_edit::value(true));
        } else {
            table.remove("dangerously_pull_on_stop");
        }
        self.save()
    }

    /// `sudo`: the env's own choice, or none (config.toml's and its luoto.toml's apply).
    pub fn set_sudo(&mut self, sudo: Option<bool>) -> Result<()> {
        match sudo {
            Some(on) => {
                self.doc.insert("sudo", toml_edit::value(on));
            }
            None => {
                self.doc.remove("sudo");
            }
        }
        self.save()
    }

    /// `[egress]`: open until `until`, or closed with `None` (`open = true` goes too). The
    /// table goes when nothing is left in it.
    pub fn set_open(&mut self, until: Option<chrono::DateTime<chrono::Utc>>) -> Result<()> {
        let path = self.path.display().to_string();
        if until.is_none() && self.doc.get("egress").is_none() {
            return Ok(());
        }
        let table = self
            .doc
            .entry("egress")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`egress` in {path} is not a table"))?;
        table.remove("open");
        match until {
            Some(t) => {
                let t = t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                table.insert("open_until", toml_edit::value(t));
            }
            None => {
                table.remove("open_until");
            }
        }
        if table.is_empty() {
            self.doc.remove("egress");
        }
        self.save()
    }
}

pub fn new_rule_id() -> String {
    format!("r{}", hex::encode(rand::random::<[u8; 3]>()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;
    use std::collections::BTreeMap;

    use shared::policy::Rule;

    use crate::config::tests::SAMPLE;

    #[test]
    fn parses_and_edits_preserving_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        assert_eq!(
            f.cfg.credentials.github.0[0].protected_branches,
            vec!["main", "master"]
        );
        assert_eq!(
            f.cfg.credentials.providers["anthropic"]["oauth_token"],
            ProviderValue::Ref("op://Private/claude/token".into())
        );
        f.add_rule(&Rule {
            id: Some("r2".into()),
            ..Rule::read("example.com")
        })
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# registries") && text.contains("example.com"));
        assert_eq!(f.cfg.allow.len(), 2);
        assert_eq!(f.remove_rules("r1").unwrap(), 1);
        assert_eq!(f.cfg.allow.len(), 1);
    }

    #[test]
    fn editing_a_list_keeps_its_drops_and_adding_a_thing_undoes_its_drop() {
        let text = "presets = [\"debian\", \"-npm\", \"-pypi\"]\nagents = [\"-codex\"]\n\n\
                    [install]\npackages = [\"-jq\"]\nhosts = [\"-dl.example\"]\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path, text).unwrap();
        f.set_list("presets", &["debian".into(), "github".into(), "npm".into()])
            .unwrap();
        assert_eq!(f.cfg.presets, ["debian", "github", "npm"]);
        assert_eq!(f.cfg.drops.presets, ["pypi"]);
        f.add_agent("codex").unwrap();
        f.add_package("jq").unwrap();
        f.add_install_hosts(&["dl.example".into()]).unwrap();
        assert!(f.cfg.agents.contains("codex"));
        assert_eq!(f.cfg.install.packages, ["jq"]);
        assert_eq!(f.cfg.install.hosts, ["dl.example"]);
        assert_eq!(f.cfg.drops.names(), ["-pypi"]);
        // An agent's options undo its drop as adding it does.
        f.add_agent("-claude").unwrap();
        f.set_agent_opts("claude", &[("model", Some("opus"))])
            .unwrap();
        assert_eq!(
            f.cfg.agents.get("claude").unwrap().model.as_deref(),
            Some("opus")
        );
        assert!(f.cfg.drops.agents.is_empty());
    }

    #[test]
    fn a_need_writes_its_table_keeping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        let text = "[workspace]\ndir = \"/w\"\n\n[credentials.custom.stripe]\nhost = \"old.example\"\nsecret = \"env:OLD\"\nheader = \"x-key\" # kept\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        f.set_in_tables(
            &["credentials", "custom", "stripe"],
            vec![
                ("host", "api.stripe.com".into()),
                ("secret", "env:S".into()),
            ],
        )
        .unwrap();
        let c = &f.cfg.credentials.custom["stripe"];
        assert_eq!(
            (c.host.as_str(), c.secret.as_str(), c.header.as_str()),
            ("api.stripe.com", "env:S", "x-key")
        );
        let mut subs = toml_edit::Array::new();
        subs.push("00000000-0000-0000-0000-000000000001");
        f.set_in_tables(
            &["credentials", "azure"],
            vec![("subscriptions", subs.into())],
        )
        .unwrap();
        assert_eq!(
            f.cfg
                .credentials
                .azure
                .as_ref()
                .unwrap()
                .subscriptions
                .len(),
            1
        );
        let on_disk = std::fs::read_to_string(&path).unwrap();
        // A parent shows only as its children's headings.
        assert!(!on_disk.contains("[credentials]\n"), "{on_disk}");
        assert!(
            on_disk.contains("# kept") && on_disk.contains("[credentials.azure]"),
            "{on_disk}"
        );
    }

    #[test]
    fn open_egress_is_written_as_a_window_and_closed_in_place() {
        let text = "# my env\npresets = []\n\n[egress]\nopen = true\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let now = chrono::Utc::now();
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), Some(None));
        let until: chrono::DateTime<chrono::Utc> = "2099-01-01T12:00:00Z".parse().unwrap();
        f.set_open(Some(until)).unwrap();
        assert_eq!(
            f.cfg.egress,
            Egress {
                open: false,
                open_until: Some(until)
            }
        );
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), Some(Some(until)));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("open_until = \"2099-01-01T12:00:00Z\"") && !saved.contains("open ="),
            "{saved}"
        );
        f.set_open(None).unwrap();
        assert_eq!(f.cfg.egress, Egress::default());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.starts_with("# my env") && !saved.contains("egress"),
            "{saved}"
        );

        // A window that has passed is closed, and `up` drops it from the file.
        let past = "[egress]\nopen_until = \"2000-01-01T00:00:00Z\"\n";
        std::fs::write(&path, past).unwrap();
        let mut f = EnvFile::parse(path.clone(), past).unwrap();
        assert_eq!(f.cfg.egress.open_at(now).unwrap(), None);
        f.prune_expired().unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("egress"));

        let both = "[egress]\nopen = true\nopen_until = \"2099-01-01T00:00:00Z\"\n";
        let f = EnvFile::parse(path.clone(), both).unwrap();
        assert!(f.cfg.egress.open_at(now).is_err());
        assert!(EnvFile::parse(path.clone(), "[egress]\nopen = \"yes\"\n").is_err());
        assert!(EnvFile::parse(path, "[egress]\nopen_for = \"1h\"\n").is_err());

        let e = parse_global("[egress]\nopen = true\n").unwrap_err();
        assert!(format!("{e:#}").contains("luoto egress open -e"), "{e:#}");
    }

    #[test]
    fn pulling_on_stop_is_set_in_an_envs_own_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web.toml");
        let text = "# my env\n[workspace]\ndir = \"/srv/web\"\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        assert!(!f.cfg.workspace.dangerously_pull_on_stop);
        f.set_pull_on_stop(true).unwrap();
        assert!(f.cfg.workspace.dangerously_pull_on_stop);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("dir = \"/srv/web\"\ndangerously_pull_on_stop = true"),
            "{saved}"
        );
        f.set_pull_on_stop(false).unwrap();
        // Saving writes the current format, under the file's opening comment.
        let current = format!(
            "# my env\nversion = {}\n[workspace]\ndir = \"/srv/web\"\n",
            crate::format::CURRENT
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), current);

        let e = parse_global("[workspace]\ndangerously_pull_on_stop = true\n").unwrap_err();
        assert!(
            format!("{e:#}").contains("luoto pull --on-stop on -e"),
            "{e:#}"
        );

        let folder = |dir: Option<&str>, repo: Option<&str>| Workspace {
            dir: dir.map(str::to_string),
            repos: repo
                .map(|d| {
                    let r = Repo {
                        dir: Some(d.to_string()),
                        ..Default::default()
                    };
                    BTreeMap::from([("api".to_string(), r)])
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        assert!(folder(Some("/srv/web"), None).has_folder());
        assert!(folder(None, Some("/srv/api")).has_folder());
        assert!(!folder(None, None).has_folder());
        let cloned = Workspace {
            url: Some("acme/web".into()),
            ..Default::default()
        };
        assert!(!cloned.has_folder());
    }

    #[test]
    fn appends_rules_to_inline_empty_allow() {
        let text = "presets = [\"npm\"]\nallow = []\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path, text).unwrap();
        f.add_rule(&Rule::read("docs.rs")).unwrap();
        assert_eq!(f.cfg.allow.len(), 1);
    }

    #[test]
    fn rules_are_added_and_pruned_in_place() {
        let text = "# my env\npresets = []\n\n[[allow]]\nid = \"old\"\nhost = \"a.example\"\nexpires = \"2000-01-01T00:00:00Z\"\n\n[[allow]]\nid = \"keep\"\nhost = \"b.example\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        f.add_rules(&[Rule::read("c.example"), Rule::read("d.example")])
            .unwrap();
        assert_eq!(f.prune_expired().unwrap(), 1);
        assert_eq!(f.remove_rules("c.example").unwrap(), 1);
        let hosts: Vec<&str> = f.cfg.allow.iter().map(|r| r.host.as_str()).collect();
        assert_eq!(hosts, ["b.example", "d.example"]);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.starts_with("# my env") && !saved.contains("a.example"));
    }

    #[test]
    fn a_rule_is_replaced_in_place_and_only_by_its_id() {
        let text = "# my env\n[[allow]]\nid = \"a\"\nhost = \"same.example\"\n\n[[allow]]\nid = \"b\"\nhost = \"same.example\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let new = Rule {
            id: Some("c".into()),
            allow_private: true,
            ..Rule::read("same.example")
        };
        assert!(f.replace_rule("a", &new).unwrap());
        let ids: Vec<&str> = f.cfg.allow.iter().filter_map(|r| r.id.as_deref()).collect();
        // The other rule for the same host stays, and the replaced one keeps its place.
        assert_eq!(ids, ["c", "b"]);
        let saved = EnvFile::parse(path.clone(), &std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved.cfg.allow, f.cfg.allow);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("# my env")
        );
        assert!(!f.replace_rule("gone", &new).unwrap());
    }

    #[test]
    fn repos_are_added_and_removed_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        let web = Repo {
            url: Some("acme/web".into()),
            branch: Some("dev".into()),
            ..Default::default()
        };
        f.set_repo("web", &web).unwrap();
        f.set_repo(
            "api",
            &Repo {
                dir: Some("/home/me/api".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("[workspace.repos.web]") && saved.contains("# my env"));
        assert_eq!(f.cfg.workspace.dir.as_deref(), Some("/home/me/foo"));
        assert_eq!(f.cfg.workspace.repos["web"], web);
        f.remove_repo("web").unwrap();
        f.remove_repo("api").unwrap();
        assert!(f.cfg.workspace.repos.is_empty());
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("workspace.repos")
        );
    }

    #[test]
    fn agents_are_added_in_the_files_form() {
        let dir = tempfile::tempdir().unwrap();
        for (text, want) in [
            (
                "agents = [\"claude\"]\n",
                "agents = [\"claude\", \"codex\"]",
            ),
            ("[agents.claude]\nmodel = \"opus\"\n", "[agents.codex]"),
            ("presets = []\n", "agents = [\"codex\"]"),
        ] {
            let path = dir.path().join("t.toml");
            std::fs::write(&path, text).unwrap();
            let mut f = EnvFile::parse(path.clone(), text).unwrap();
            f.add_agent("codex").unwrap();
            assert!(
                std::fs::read_to_string(&path).unwrap().contains(want),
                "{text}"
            );
            assert!(f.cfg.agents.contains("codex"));
            f.remove_agent("codex").unwrap();
            assert!(!f.cfg.agents.contains("codex"));
            assert!(
                !std::fs::read_to_string(&path).unwrap().contains("codex"),
                "{text}"
            );
        }
    }
}

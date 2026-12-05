//! An env file's credentials changed in place: provider kinds, repos and feeds.

use anyhow::{Context, Result, bail};

use super::load::EnvFile;
use super::types::{GitCred, ProviderValue, auth_keys};

impl EnvFile {
    /// Set `key` (an auth kind of `provider`, or `login_inside`) under
    /// `[credentials.<provider>]`, in place of whichever of those it had. The table's other
    /// keys (`server_tools`, `write`) stay.
    pub fn set_provider_kind(
        &mut self,
        provider: &str,
        key: &str,
        value: &ProviderValue,
    ) -> Result<()> {
        let drop = auth_keys(provider)?;
        let path = self.path.display().to_string();
        let creds = self.doc.entry("credentials").or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        });
        let creds = creds
            .as_table_like_mut()
            .with_context(|| format!("`credentials` in {path} is not a table"))?;
        let table = creds
            .entry(provider)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("`credentials.{provider}` in {path} is not a table"))?;
        for k in drop.iter().filter(|k| *k != key) {
            table.remove(k);
        }
        table.insert(
            key,
            match value {
                ProviderValue::Ref(r) => toml_edit::value(r.as_str()),
                ProviderValue::Flag(b) => toml_edit::value(*b),
            },
        );
        self.save()
    }

    /// `[credentials]`, created when missing.
    fn credentials_table(&mut self) -> Result<&mut dyn toml_edit::TableLike> {
        let path = self.path.display().to_string();
        self.doc
            .entry("credentials")
            .or_insert_with(|| {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                toml_edit::Item::Table(t)
            })
            .as_table_like_mut()
            .with_context(|| format!("`credentials` in {path} is not a table"))
    }

    /// Add `repos` (`owner/repo`) to the GitHub credential that lists a repo of `owner`
    /// already, whose token must then reach them, or that has `token` itself (one token for
    /// several owners), or else as a new credential with `token`: `[credentials.github]` for
    /// the first, `[[credentials.github]]` once there are more. `read` puts them in
    /// `read_repos`.
    pub fn add_github_repos(
        &mut self,
        owner: &str,
        token: Option<&str>,
        repos: &[String],
        read: bool,
    ) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let has_owner = |t: &toml_edit::Table| {
            token.is_some() && t.get("token").and_then(|v| v.as_str()) == token
                || ["repos", "read_repos"].iter().any(|k| {
                    t.get(k).and_then(|i| i.as_array()).is_some_and(|a| {
                        a.iter().filter_map(|v| v.as_str()).any(|r| {
                            r.split('/')
                                .next()
                                .is_some_and(|o| o.eq_ignore_ascii_case(owner))
                        })
                    })
                })
        };
        let new = |token: Option<&str>| -> Result<toml_edit::Table> {
            let token = token.context("a new GitHub credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            Ok(t)
        };
        let creds = self.credentials_table()?;
        let table: &mut toml_edit::Table = match creds.get_mut("github") {
            None => {
                creds.insert("github", toml_edit::Item::Table(new(token)?));
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_table_mut())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::Table(t)) if has_owner(t) => t,
            Some(toml_edit::Item::Table(t)) => {
                let mut list = toml_edit::ArrayOfTables::new();
                list.push(t.clone());
                list.push(new(token)?);
                *creds.get_mut("github").context("credentials.github")? =
                    toml_edit::Item::ArrayOfTables(list);
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_array_of_tables_mut())
                    .and_then(|a| a.iter_mut().last())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                let found = list.iter().position(has_owner);
                let at = match found {
                    Some(i) => i,
                    None => {
                        list.push(new(token)?);
                        list.len() - 1
                    }
                };
                list.get_mut(at).context("credentials.github")?
            }
            Some(_) => bail!(
                "`credentials.github` in {} is an inline table, which luoto doesn't change",
                self.path.display()
            ),
        };
        push_unique(table, key, repos);
        self.save()
    }

    /// Add repository paths to the `[[credentials.git]]` of `new.host`, or add `new` (with
    /// them) when there is none. `read` puts them in `read_repos`.
    pub fn add_git_repos(&mut self, new: &GitCred, repos: &[String], read: bool) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("git").is_none() {
            creds.insert(
                "git",
                toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()),
            );
        }
        let list = creds
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .with_context(|| {
                format!("`credentials.git` in {path} is not [[credentials.git]] tables")
            })?;
        let found = list.iter().position(|t| {
            t.get("host")
                .and_then(|h| h.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&new.host))
        });
        let at = match found {
            Some(i) => i,
            None => {
                let mut t = toml_edit::Table::new();
                t["host"] = toml_edit::value(new.host.as_str());
                if let Some(token) = &new.token {
                    t["token"] = toml_edit::value(token.as_str());
                    t["username"] = toml_edit::value(new.username.as_str());
                }
                if new.private {
                    t["private"] = toml_edit::value(true);
                }
                if let Some(ca) = &new.ca {
                    t["ca"] = toml_edit::value(ca.as_str());
                }
                list.push(t);
                list.len() - 1
            }
        };
        let table = list.get_mut(at).context("credentials.git")?;
        if found.is_some() && table.get("token").is_none() && new.token.is_some() {
            table["token"] = toml_edit::value(new.token.as_deref().unwrap_or_default());
            table["username"] = toml_edit::value(new.username.as_str());
            if new.private && table.get("private").is_none() {
                table["private"] = toml_edit::value(true);
            }
            if let Some(ca) = new.ca.as_deref().filter(|_| table.get("ca").is_none()) {
                table["ca"] = toml_edit::value(ca);
            }
        }
        push_unique(table, key, repos);
        self.save()
    }

    /// Add `repos` (`org/project/repo`) to `[credentials.azure_devops]`, created with `token`
    /// when missing. `read` puts them in `read_repos`.
    pub fn add_azure_repos(
        &mut self,
        token: Option<&str>,
        repos: &[String],
        read: bool,
    ) -> Result<()> {
        let key = if read { "read_repos" } else { "repos" };
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("azure_devops").is_none() {
            let token = token.context("a new Azure DevOps credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            creds.insert("azure_devops", toml_edit::Item::Table(t));
        }
        let table = creds
            .get_mut("azure_devops")
            .and_then(|i| i.as_table_mut())
            .with_context(|| {
                format!(
                    "`credentials.azure_devops` in {path} is an inline table, which luoto doesn't \
                     change"
                )
            })?;
        push_unique(table, key, repos);
        self.save()
    }

    /// Add `feeds` (`org/project/feed` or `org/feed`) to `[credentials.azure_devops]`,
    /// created with `token` when missing; `token` replaces the table's when given.
    pub fn add_azure_feeds(&mut self, token: Option<&str>, feeds: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("azure_devops").is_none() {
            let token = token.context("a new Azure DevOps credential needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            creds.insert("azure_devops", toml_edit::Item::Table(t));
        }
        let table = creds
            .get_mut("azure_devops")
            .and_then(|i| i.as_table_mut())
            .with_context(|| {
                format!(
                    "`credentials.azure_devops` in {path} is an inline table, which luoto doesn't \
                     change"
                )
            })?;
        if let Some(token) = token {
            table["token"] = toml_edit::value(token);
        }
        push_unique(table, "feeds", feeds);
        self.save()
    }

    /// Drop the feeds `same` tells from `[credentials.azure_devops]`, and the table when it
    /// then lists no repo or feed. Whether one was listed.
    pub fn remove_azure_feed(&mut self, same: &dyn Fn(&str) -> bool) -> Result<bool> {
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(false);
        };
        let Some(t) = creds.get_mut("azure_devops").and_then(|i| i.as_table_mut()) else {
            return Ok(false);
        };
        let Some(arr) = t.get_mut("feeds").and_then(|i| i.as_array_mut()) else {
            return Ok(false);
        };
        let before = arr.len();
        arr.retain(|v| !v.as_str().is_some_and(same));
        if arr.len() == before {
            return Ok(false);
        }
        if arr.is_empty() {
            t.remove("feeds");
        }
        if lists_nothing(t) {
            creds.remove("azure_devops");
        }
        self.save()?;
        Ok(true)
    }

    /// Add `owners` to the GitHub credential that lists feeds (a classic token, which a repo's
    /// fine-grained token or App isn't), or else to a new one with `token`; `token` replaces
    /// its token when given.
    pub fn add_github_feeds(&mut self, token: Option<&str>, owners: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let feeds_only = |t: &toml_edit::Table| t.get("feeds").is_some();
        let new = |token: Option<&str>| -> Result<toml_edit::Table> {
            let token = token.context("a new GitHub credential for feeds needs its token")?;
            let mut t = toml_edit::Table::new();
            t["token"] = toml_edit::value(token);
            Ok(t)
        };
        let creds = self.credentials_table()?;
        let table: &mut toml_edit::Table = match creds.get_mut("github") {
            None => {
                creds.insert("github", toml_edit::Item::Table(new(token)?));
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_table_mut())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::Table(t)) if feeds_only(t) => t,
            Some(toml_edit::Item::Table(t)) => {
                let mut list = toml_edit::ArrayOfTables::new();
                list.push(t.clone());
                list.push(new(token)?);
                *creds.get_mut("github").context("credentials.github")? =
                    toml_edit::Item::ArrayOfTables(list);
                creds
                    .get_mut("github")
                    .and_then(|i| i.as_array_of_tables_mut())
                    .and_then(|a| a.iter_mut().last())
                    .context("credentials.github")?
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                let found = list.iter().position(feeds_only);
                let at = match found {
                    Some(i) => i,
                    None => {
                        list.push(new(token)?);
                        list.len() - 1
                    }
                };
                list.get_mut(at).context("credentials.github")?
            }
            Some(_) => bail!(
                "`credentials.github` in {path} is an inline table, which luoto doesn't change"
            ),
        };
        if let Some(token) = token {
            table["token"] = toml_edit::value(token);
        }
        push_unique(table, "feeds", owners);
        self.save()
    }

    /// Add `scopes` (feed paths) to the `[[credentials.git]]` of `new.host`, or add `new` with
    /// them; `new.token` replaces the found one's token when given.
    pub fn add_git_feeds(&mut self, new: &GitCred, scopes: &[String]) -> Result<()> {
        let path = self.path.display().to_string();
        let creds = self.credentials_table()?;
        if creds.get("git").is_none() {
            creds.insert(
                "git",
                toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()),
            );
        }
        let list = creds
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .with_context(|| {
                format!("`credentials.git` in {path} is not [[credentials.git]] tables")
            })?;
        let found = list.iter().position(|t| {
            t.get("host")
                .and_then(|h| h.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&new.host))
        });
        let at = match found {
            Some(i) => i,
            None => {
                let mut t = toml_edit::Table::new();
                t["host"] = toml_edit::value(new.host.as_str());
                t["username"] = toml_edit::value(new.username.as_str());
                if new.private {
                    t["private"] = toml_edit::value(true);
                }
                if let Some(ca) = &new.ca {
                    t["ca"] = toml_edit::value(ca.as_str());
                }
                list.push(t);
                list.len() - 1
            }
        };
        let table = list.get_mut(at).context("credentials.git")?;
        if let Some(token) = &new.token {
            table["token"] = toml_edit::value(token.as_str());
        }
        push_unique(table, "feeds", scopes);
        if !new.storage_hosts.is_empty() {
            push_unique(table, "storage_hosts", &new.storage_hosts);
        }
        self.save()
    }

    /// Set the `ca` of the `[[credentials.git]]` of `host`.
    pub fn set_git_ca(&mut self, host: &str, ca: &str) -> Result<()> {
        let list = self
            .credentials_table()?
            .get_mut("git")
            .and_then(|i| i.as_array_of_tables_mut())
            .context("credentials.git")?;
        let table = list
            .iter_mut()
            .find(|t| {
                t.get("host")
                    .and_then(|h| h.as_str())
                    .is_some_and(|h| h.eq_ignore_ascii_case(host))
            })
            .with_context(|| format!("no [[credentials.git]] for {host}"))?;
        table["ca"] = toml_edit::value(ca);
        self.save()
    }

    /// Drop the feeds `same` tells from the GitHub credentials, or (`host`) from the
    /// `[[credentials.git]]` of that host, and a table that then lists nothing. Whether one
    /// was listed.
    pub fn remove_feed(&mut self, host: Option<&str>, same: &dyn Fn(&str) -> bool) -> Result<bool> {
        let key = if host.is_some() { "git" } else { "github" };
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(false);
        };
        let mine = |t: &toml_edit::Table| {
            host.is_none_or(|h| {
                t.get("host")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| v.eq_ignore_ascii_case(h))
            })
        };
        let drop_from = |t: &mut toml_edit::Table| -> bool {
            let Some(arr) = t.get_mut("feeds").and_then(|i| i.as_array_mut()) else {
                return false;
            };
            let before = arr.len();
            arr.retain(|v| !v.as_str().is_some_and(same));
            let removed = arr.len() != before;
            if arr.is_empty() {
                // Storage hosts are where feeds download from: none without a feed.
                t.remove("feeds");
                t.remove("storage_hosts");
            }
            removed
        };
        let mut removed = false;
        let mut gone = false;
        match creds.get_mut(key) {
            Some(toml_edit::Item::Table(t)) if mine(t) => {
                removed = drop_from(t);
                gone = removed && lists_nothing(t);
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                for t in list.iter_mut().filter(|t| mine(t)) {
                    removed |= drop_from(t);
                }
                let keep: Vec<toml_edit::Table> = list
                    .iter()
                    .filter(|t| !(removed && lists_nothing(t)))
                    .cloned()
                    .collect();
                if keep.len() != list.len() {
                    if keep.is_empty() {
                        gone = true;
                    } else {
                        let mut l = toml_edit::ArrayOfTables::new();
                        for t in keep {
                            l.push(t);
                        }
                        *list = l;
                    }
                }
            }
            _ => {}
        }
        if !removed {
            return Ok(false);
        }
        if gone {
            creds.remove(key);
        }
        self.save()?;
        Ok(true)
    }

    /// Move a repo within the `[credentials.<key>]` table (`github`, `azure_devops`, or `git`
    /// of `host`) that lists it, `same` telling its entries: into `repos` or `read_repos`, or
    /// out of both, and out of every other table of `key`. `token` replaces that table's. Its
    /// other keys stay; a table it leaves listing no repo, which no credential may, goes.
    pub fn relist_repo(
        &mut self,
        key: &str,
        host: Option<&str>,
        same: &dyn Fn(&str) -> bool,
        to: ListAs,
        token: Option<&str>,
    ) -> Result<Relisted> {
        let path = self.path.display().to_string();
        let Some(creds) = self
            .doc
            .get_mut("credentials")
            .and_then(|c| c.as_table_like_mut())
        else {
            return Ok(Relisted::No);
        };
        let Some(item) = creds.get_mut(key) else {
            return Ok(Relisted::No);
        };
        let tables: Vec<&mut toml_edit::Table> = match item {
            toml_edit::Item::Table(t) => vec![t],
            toml_edit::Item::ArrayOfTables(list) => list.iter_mut().collect(),
            _ => bail!(
                "`credentials.{key}` in {path} is an inline table, which luoto doesn't change"
            ),
        };
        let mut found = false;
        let mut touched = Vec::new();
        for (i, t) in tables.into_iter().enumerate() {
            let of_host = host.is_none_or(|h| {
                t.get("host")
                    .and_then(|v| v.as_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case(h))
            });
            if !of_host {
                continue;
            }
            let mut entry = None;
            for list in ["repos", "read_repos"] {
                let Some(arr) = t.get_mut(list).and_then(|i| i.as_array_mut()) else {
                    continue;
                };
                if let Some(v) = arr.iter().find_map(|v| v.as_str().filter(|s| same(s))) {
                    entry.get_or_insert_with(|| v.to_string());
                }
                arr.retain(|v| !v.as_str().is_some_and(same));
                if list == "read_repos" && arr.is_empty() {
                    t.remove(list);
                }
            }
            if entry.is_some() {
                touched.push(i);
            }
            let Some(entry) = entry.filter(|_| !found) else {
                continue;
            };
            found = true;
            match to {
                ListAs::Write => push_unique(t, "repos", &[entry]),
                ListAs::Read => push_unique(t, "read_repos", &[entry]),
                ListAs::Nowhere => {}
            }
            if let Some(token) = token {
                // The line's comment stays with the new value.
                match t.get_mut("token").and_then(|i| i.as_value_mut()) {
                    Some(v) => {
                        let decor = v.decor().clone();
                        *v = token.into();
                        *v.decor_mut() = decor;
                    }
                    None => t["token"] = toml_edit::value(token),
                }
            }
        }
        if !found {
            return Ok(Relisted::No);
        }
        let lists_none = |t: &toml_edit::Table| lists_nothing(t);
        let mut emptied = false;
        match creds.get_mut(key) {
            Some(toml_edit::Item::Table(t)) if lists_none(t) => {
                creds.remove(key);
                emptied = true;
            }
            Some(toml_edit::Item::ArrayOfTables(list)) => {
                for i in touched.into_iter().rev() {
                    if list.get(i).is_some_and(lists_none) {
                        list.remove(i);
                        emptied = true;
                    }
                }
                if list.is_empty() {
                    creds.remove(key);
                }
            }
            _ => {}
        }
        self.save()?;
        Ok(if emptied {
            Relisted::Emptied
        } else {
            Relisted::Moved
        })
    }
}

/// Append `values` missing from the string array `key` of `table`, creating it.
/// Where [`EnvFile::relist_repo`] lists a repo in its credential.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ListAs {
    Write,
    Read,
    Nowhere,
}

/// What [`EnvFile::relist_repo`] did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Relisted {
    /// No credential listed the repo.
    No,
    Moved,
    /// It was the last repo of its credential, which is gone.
    Emptied,
}

/// A credential table that lists no repo and no feed, which none may be.
fn lists_nothing(t: &toml_edit::Table) -> bool {
    ["repos", "read_repos", "feeds"].iter().all(|k| {
        t.get(k)
            .and_then(|i| i.as_array())
            .is_none_or(|a| a.is_empty())
    })
}

fn push_unique(table: &mut toml_edit::Table, key: &str, values: &[String]) {
    if table.get(key).and_then(|i| i.as_array()).is_none() {
        table[key] = toml_edit::value(toml_edit::Array::new());
    }
    if let Some(arr) = table.get_mut(key).and_then(|i| i.as_array_mut()) {
        for v in values {
            if !arr
                .iter()
                .any(|x| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(v)))
            {
                arr.push(v.as_str());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use crate::config::tests::SAMPLE;

    #[test]
    fn a_credential_kind_replaces_only_the_providers_auth_keys() {
        let text = "[credentials.anthropic]\noauth_token = \"op://Private/claude/token\"\n\
                    # kept\nserver_tools = true\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let entries = |f: &EnvFile| f.cfg.credentials.providers["anthropic"].clone();

        let key = ProviderValue::Ref("keyring:luoto/anthropic.api_key".into());
        f.set_provider_kind("anthropic", "api_key", &key).unwrap();
        assert_eq!(
            entries(&f),
            BTreeMap::from([
                ("api_key".to_string(), key.clone()),
                ("server_tools".to_string(), ProviderValue::Flag(true)),
            ])
        );
        f.set_provider_kind("anthropic", "login_inside", &ProviderValue::Flag(true))
            .unwrap();
        assert_eq!(
            entries(&f),
            BTreeMap::from([
                ("login_inside".to_string(), ProviderValue::Flag(true)),
                ("server_tools".to_string(), ProviderValue::Flag(true)),
            ])
        );
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("# kept"), "{on_disk}");

        f.set_provider_kind("openai", "api_key", &key).unwrap();
        assert_eq!(f.cfg.credentials.providers["openai"]["api_key"], key);
        assert!(f.set_provider_kind("nobody", "api_key", &key).is_err());
    }

    #[test]
    fn a_repo_moves_within_its_credential_keeping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web.toml");
        let text = "presets = []\n\n\
                    [[credentials.github]]\n\
                    token = \"env:A\"   # acme's\n\
                    repos = [\"acme/web\"]\n\
                    read_repos = [\"Acme/API\"]\n\
                    protected_branches = [\"main\", \"release\"]\n\n\
                    [[credentials.github]]\n\
                    app_id = \"1\"\n\
                    installation_id = 2\n\
                    private_key = \"env:K\"\n\
                    repos = [\"other/x\"]\n\n\
                    [[credentials.git]]\n\
                    host = \"gitlab.com\"\n\
                    read_repos = [\"group/api\"]\n";
        std::fs::write(&path, text).unwrap();
        let mut f = EnvFile::parse(path.clone(), text).unwrap();
        let mut relist = |key: &str, host: Option<&str>, repo: &str, to, token| {
            let repo = repo.to_string();
            f.relist_repo(key, host, &|e| e.eq_ignore_ascii_case(&repo), to, token)
                .unwrap()
        };
        assert_eq!(
            relist("github", None, "acme/api", ListAs::Write, Some("env:B")),
            Relisted::Moved
        );
        assert_eq!(
            relist("github", None, "acme/new", ListAs::Read, None),
            Relisted::No
        );
        assert_eq!(
            relist("azure_devops", None, "acme/api", ListAs::Read, None),
            Relisted::No
        );
        // Another host's credential stays as it is.
        assert_eq!(
            relist(
                "git",
                Some("forge.example"),
                "group/api",
                ListAs::Write,
                None
            ),
            Relisted::No
        );
        assert_eq!(
            relist("git", Some("GitLab.com"), "group/api", ListAs::Write, None),
            Relisted::Moved
        );
        // The App's only repo out: a credential that lists none goes, the other stays.
        assert_eq!(
            relist("github", None, "other/x", ListAs::Nowhere, None),
            Relisted::Emptied
        );
        let gh = &f.cfg.credentials.github.0;
        assert_eq!(gh.len(), 1);
        assert_eq!(gh[0].repos, ["acme/web", "Acme/API"]);
        assert!(gh[0].read_repos.is_empty());
        assert_eq!(gh[0].token.as_deref(), Some("env:B"));
        assert_eq!(gh[0].protected_branches, ["main", "release"]);
        assert_eq!(f.cfg.credentials.git[0].repos, ["group/api"]);
        assert!(f.cfg.credentials.git[0].read_repos.is_empty());
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("# acme's"), "{on_disk}");
        assert!(!on_disk.contains("app_id"), "{on_disk}");
    }

    #[test]
    fn git_credentials_are_written_per_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        // A repo of an owner the App covers joins it.
        f.add_github_repos("octo", None, &["octo/bar".into()], false)
            .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 1);
        assert!(f.cfg.credentials.github.covers("octo/bar", true));
        // Another owner's gets a credential of its own; the table becomes an array.
        f.add_github_repos(
            "acme",
            Some("op://v/acme/token"),
            &["acme/web".into()],
            true,
        )
        .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert!(f.cfg.credentials.github.covers("acme/web", false));
        assert!(!f.cfg.credentials.github.covers("acme/web", true));
        f.add_github_repos("acme", None, &["acme/api".into()], false)
            .unwrap();
        assert_eq!(f.cfg.credentials.github.0[1].repos, ["acme/api"]);
        // The same token for a third owner joins the credential that has it.
        f.add_github_repos(
            "acme-oss",
            Some("op://v/acme/token"),
            &["acme-oss/ds".into()],
            false,
        )
        .unwrap();
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert_eq!(
            f.cfg.credentials.github.0[1].repos,
            ["acme/api", "acme-oss/ds"]
        );
        assert!(
            f.add_github_repos("other", None, &["other/x".into()], false)
                .is_err()
        );
        f.add_azure_repos(Some("op://v/ado/pat"), &["org/P/r".into()], false)
            .unwrap();
        f.add_azure_repos(None, &["org/P/s".into()], true).unwrap();
        let ado = f.cfg.credentials.azure_devops.as_ref().unwrap();
        assert_eq!((ado.repos.len(), ado.read_repos.len()), (1, 1));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("[[credentials.github]]") && saved.contains("# my env"));
    }

    #[test]
    fn feeds_join_the_azure_devops_credential_and_leave_it_with_its_repos() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        assert!(
            f.add_azure_feeds(None, &["acme/Web/packages".into()])
                .is_err()
        );
        f.add_azure_feeds(Some("op://v/ado/pat"), &["acme/Web/packages".into()])
            .unwrap();
        f.add_azure_feeds(None, &["ACME/web/packages".into(), "acme/tools".into()])
            .unwrap();
        f.add_azure_repos(None, &["acme/Web/site".into()], true)
            .unwrap();
        let ado = f.cfg.credentials.azure_devops.as_ref().unwrap();
        assert_eq!(ado.feeds, ["acme/Web/packages", "acme/tools"]);
        assert_eq!(ado.token, "op://v/ado/pat");
        // The last repo goes; the feeds keep the credential.
        let same = |e: &str| e == "acme/Web/site";
        assert!(matches!(
            f.relist_repo("azure_devops", None, &same, ListAs::Nowhere, None)
                .unwrap(),
            Relisted::Moved
        ));
        assert!(f.remove_azure_feed(&|e| e == "acme/tools").unwrap());
        assert!(!f.remove_azure_feed(&|e| e == "acme/tools").unwrap());
        assert!(f.cfg.credentials.azure_devops.is_some());
        assert!(f.remove_azure_feed(&|e| e == "acme/Web/packages").unwrap());
        assert!(f.cfg.credentials.azure_devops.is_none());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("azure_devops") && saved.contains("# my env"));
    }

    #[test]
    fn github_feeds_get_a_credential_of_their_own_and_forge_feeds_their_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        std::fs::write(&path, SAMPLE).unwrap();
        let mut f = EnvFile::parse(path.clone(), SAMPLE).unwrap();
        f.add_github_repos("acme", Some("op://v/gh/fine"), &["acme/web".into()], false)
            .unwrap();
        assert!(f.add_github_feeds(None, &["acme".into()]).is_err());
        f.add_github_feeds(Some("op://v/gh/classic"), &["acme".into()])
            .unwrap();
        f.add_github_feeds(None, &["tools".into()]).unwrap();
        // The sample's App, acme's repos' fine-grained token, and the feeds' classic one.
        let gh = &f.cfg.credentials.github.0;
        assert_eq!(gh.len(), 3, "the repos' token isn't the feeds'");
        assert_eq!(gh[1].token.as_deref(), Some("op://v/gh/fine"));
        assert!(gh[1].feeds.is_empty());
        assert_eq!(gh[2].token.as_deref(), Some("op://v/gh/classic"));
        assert_eq!(gh[2].feeds, ["acme", "tools"]);
        assert!(f.remove_feed(None, &|e| e == "acme").unwrap());
        assert!(f.remove_feed(None, &|e| e == "tools").unwrap());
        assert_eq!(f.cfg.credentials.github.0.len(), 2);
        assert!(!f.remove_feed(None, &|e| e == "tools").unwrap());

        let forge = GitCred {
            host: "git.acme.internal:3443".into(),
            token: Some("env:FORGE".into()),
            username: "oauth2".into(),
            private: true,
            ..Default::default()
        };
        f.add_git_feeds(&forge, &["/api/packages/acme".into()])
            .unwrap();
        f.set_git_ca("git.acme.internal:3443", "~/certs/ca.pem")
            .unwrap();
        let git = &f.cfg.credentials.git[0];
        assert_eq!(git.feeds, ["/api/packages/acme"]);
        assert!(git.private);
        assert_eq!(git.ca.as_deref(), Some("~/certs/ca.pem"));
        assert!(
            f.remove_feed(Some("GIT.acme.internal:3443"), &|e| e
                == "/api/packages/acme")
                .unwrap()
        );
        assert!(f.cfg.credentials.git.is_empty());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# my env"));
    }
}

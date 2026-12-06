//! The APIs a server can name (`api = ["<name>"]` on a `[servers.<name>]` entry): each one's
//! endpoints, which the gate opens on the server, and whether agents can start on it. One file
//! each in `shared/apis/`; a server of any other API names its paths instead, so a new kind is
//! only an easier way to configure one.

use serde::Deserialize;

use crate::{Builtin, embed};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
    /// The file's name, as `api` names it.
    #[serde(skip)]
    pub name: String,
    /// "OpenAI", as a menu names it.
    pub title: String,
    pub description: String,
    /// Its endpoints, from the server's root (`/v1/messages`); globs as a rule takes them.
    pub paths: Vec<String>,
    /// The methods its endpoints take.
    pub methods: Vec<String>,
    /// What of the API it keeps closed, in a few words (`model pulls, pushes, deletes`), for
    /// `umpio server add` to say beside how to open everything.
    pub closed: String,
    /// An endpoint an empty POST to answers other than 404 where a server serves it, for
    /// `umpio agent auth` to tell what a server on this machine is.
    #[serde(default)]
    pub probe: Option<String>,
    /// Agents can start on a server with it (`[model_server] api` in `shared/agents`).
    #[serde(default)]
    pub agents: bool,
}

const APIS: &[(&str, &str)] = embed!("apis"; "anthropic", "openai", "ollama");

pub fn names() -> impl Iterator<Item = &'static str> {
    APIS.iter().map(|(n, _)| *n)
}

static PARSED: Builtin<Api> = Builtin::new(APIS, |a: &mut Api| &mut a.name);

pub fn get(name: &str) -> Option<Api> {
    PARSED.get(name)
}

pub fn all() -> impl Iterator<Item = Api> {
    PARSED.all().iter().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_api_names_plain_endpoints_and_methods() {
        for a in all() {
            assert!(!a.paths.is_empty(), "{}", a.name);
            assert!(
                !a.closed.trim().is_empty(),
                "{}: says what stays closed",
                a.name
            );
            for p in &a.paths {
                assert!(
                    p.starts_with('/') && !p.contains("..") && !p.contains(['?', '#', ' ']),
                    "{}: {p}",
                    a.name
                );
            }
            for m in &a.methods {
                assert!(
                    !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()),
                    "{}: {m}",
                    a.name
                );
            }
            if let Some(p) = &a.probe {
                assert!(
                    a.paths.contains(p),
                    "{}: probe {p} isn't among its paths",
                    a.name
                );
            }
        }
    }

    #[test]
    fn every_agent_starts_on_an_api_made_for_agents() {
        for name in crate::profiles::agent_names() {
            let Some(m) = crate::profiles::agent(name).and_then(|a| a.model_server) else {
                continue;
            };
            let api = get(&m.api).unwrap_or_else(|| panic!("{name}: no api `{}`", m.api));
            assert!(api.agents, "{name}: `{}` isn't for agents", m.api);
            assert!(
                api.paths.contains(&m.endpoint),
                "{name}: {} doesn't open {}",
                m.api,
                m.endpoint
            );
        }
    }
}

//! A project's own `umpio.toml`: what the team says the project needs — registries and APIs
//! to reach, ports, system packages, agents, and the credentials each developer fills in.
//!
//! Whoever can write the repository writes this file, code in the sandbox included (it writes
//! the env's copy, and a `git pull` there brings any commit). So it only proposes: the user
//! reviews it, the CLI keeps the exact accepted text in the env's state, and a changed file
//! applies only after the user accepts the difference. It cannot hold credentials or secret
//! refs, and its rules pass the same checks as the sandbox's access requests. Its denies only
//! tighten; it can't mute, which would hide denials from the user.
//! Layering: config.toml < the accepted umpio.toml < the env's own config.

mod model;
mod review;
mod show;
mod suggest;

use std::path::PathBuf;

use serde::Serialize;

pub use self::model::{ProjectConfig, layer, parse, sha};
pub use self::review::{
    CopyChoice, FolderCopy, Take, accept, accepted, apply, declined_path, folder_copy, forget,
    ignore, read_env_named, read_host, review, set_taken, snapshot_path, status, status_of,
    take_from_folder, taken_intact, write_env, write_host,
};
pub use self::show::{deny_line, diff, print_entries, rule_line, summary_under};
pub use self::suggest::suggest;

pub const FILE: &str = shared::identity::PROJECT_FILE;

/// Where an env stands with its project's umpio.toml.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The project has no umpio.toml.
    None,
    Accepted,
    /// It differs from the accepted one.
    Changed,
    /// Never accepted.
    New,
    /// This version was ignored.
    Declined,
    /// It can't be read or parsed.
    Invalid,
    /// The file is gone; the accepted settings still apply.
    Removed,
    /// The env is stopped and its workspace exists only in the env (a clone), so the file
    /// can't be read; the accepted settings still apply.
    Unread,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub state: State,
    pub accepted: Vec<(String, String)>,
    pub current: Vec<(String, String)>,
    /// What applying the current text adds (`+`) and removes (`-`).
    pub diff: Vec<String>,
    pub error: Option<String>,
    /// Config snippets for credentials the project needs and the env lacks.
    pub needs: Vec<String>,
    /// `sha` of the current text; accepting it in the UI must name this.
    pub sha: Option<String>,
    #[serde(skip)]
    pub text: Option<String>,
}

impl Status {
    /// A text the user can apply: changed, new, or ignored before.
    pub fn pending(&self) -> bool {
        matches!(self.state, State::Changed | State::New | State::Declined)
    }
}

/// Where the project's umpio.toml is read now.
#[derive(Debug, PartialEq)]
enum Source {
    /// The running env's workspace, where the work happens.
    Env,
    /// The env's host folder.
    Host(PathBuf),
    /// Nowhere until the env runs: its workspace is a clone that exists only in the env.
    Unread,
    /// Nowhere: the env is stopped and its folder is gone.
    Nothing,
}

fn source(running: bool, ws: &crate::config::Workspace) -> Source {
    // A workspace of repos has no umpio.toml of its own: one at /workspace is only what the
    // sandbox wrote there.
    if ws.dir.is_none() && ws.url.is_none() {
        return Source::Nothing;
    }
    if running {
        return Source::Env;
    }
    match (ws.dir.as_deref().map(crate::workspace::canonical), &ws.url) {
        (Some(Ok(d)), _) => Source::Host(d),
        (None, Some(_)) => Source::Unread,
        _ => Source::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopped_env_without_a_folder_has_its_umpio_toml_unread() {
        let remote = crate::config::Workspace {
            url: Some("acme/web".into()),
            ..Default::default()
        };
        assert_eq!(source(false, &remote), Source::Unread);
        assert_eq!(source(true, &remote), Source::Env);
        let dir = tempfile::tempdir().unwrap();
        let folder = crate::config::Workspace {
            dir: Some(dir.path().display().to_string()),
            ..Default::default()
        };
        assert_eq!(
            source(false, &folder),
            Source::Host(dir.path().canonicalize().unwrap())
        );
        let gone = crate::config::Workspace {
            dir: Some("/nonexistent/umpio-test".into()),
            ..Default::default()
        };
        assert_eq!(source(false, &gone), Source::Nothing);
        // A workspace of repos has none, running or not: /workspace is the sandbox's.
        let repos = crate::config::Workspace {
            repos: [("api".to_string(), Default::default())].into(),
            ..Default::default()
        };
        assert_eq!(source(true, &repos), Source::Nothing);
    }
}

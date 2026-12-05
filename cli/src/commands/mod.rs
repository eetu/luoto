//! Env and policy commands: what the CLI prints around the core functions.

mod access;
mod egress;
mod lifecycle;
mod project;
mod pull;
mod status;
mod vault;

use anyhow::{Context, Result};

use crate::env::Ctx;
use crate::state::EnvState;

pub use self::access::{Approval, allow, approve, reject, requests, revoke};
pub use self::egress::{Only, egress, egress_close, egress_keep, egress_open};
pub use self::lifecycle::{
    down, down_all, edit, remove_env, reset_home, rm, sudo, unpushed, up, up_all,
};
pub use self::project::{project, project_needs, project_suggest};
pub use self::pull::{PullOpts, pull, pull_on_stop, pull_targets, unpulled};
pub use self::status::{StatusAs, config_show, installs, list, logs, status};
pub use self::vault::{lock, reload, unlock, vault_status};

/// The repos luoto put at `/workspace/<name>` in `name`. A state that won't load must not
/// keep an env from being removed.
fn seeded_repos(ctx: &Ctx, name: &str) -> std::collections::BTreeSet<String> {
    EnvState::load(&ctx.paths, name)
        .ok()
        .flatten()
        .map(|s| s.repos)
        .unwrap_or_default()
}

/// Every luoto container's state, luoto's stopped VM reading as stopped; a runtime that doesn't
/// answer is an error, never containers that aren't there.
fn states(ctx: &Ctx) -> Result<crate::runtime::States> {
    ctx.rt
        .states()
        .context("the runtime didn't list luoto's containers (`luoto doctor` checks it)")
}

#[cfg(test)]
mod tests {

    pub(super) fn fits(lines: &[String]) {
        for l in lines {
            assert!(l.chars().count() <= 79, "{l}");
        }
    }
}

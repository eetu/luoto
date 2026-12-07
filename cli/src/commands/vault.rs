//! `vault status`, `unlock`, `reload` and `lock`.

use std::process::ExitCode;

use anyhow::Result;

use crate::credentials::{self, VaultState};
use crate::env::{self, Ctx};
use crate::{ctl, sync, workspace};

/// What `status` and `vault status` say of the vault.
pub(super) fn said(state: VaultState) -> &'static str {
    match state {
        VaultState::Unlocked => "unlocked",
        VaultState::Locked => "locked: `umpio vault unlock` (or `umpio up`) loads the secrets",
        VaultState::Unused => "no secrets in use",
    }
}

pub fn vault_status() -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let v = ctl::vault_status(&ctx.rt)?;
    let state = credentials::vault_state(&v, || credentials::any_needed(&ctx));
    println!("vault {}", said(state));
    for e in &v.envs {
        println!(
            "  {:<20} {}{}",
            e.env,
            if e.bindings.is_empty() {
                "no credentials".to_string()
            } else {
                e.bindings.join(", ")
            },
            if e.missing.is_empty() {
                String::new()
            } else {
                format!("  (missing: {})", shown_refs(&e.missing))
            }
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn shown_refs(refs: &[String]) -> String {
    refs.iter()
        .map(|r| crate::secrets::shown_ref(r))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn unlock() -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let n = sync::unlock_all(&ctx)?;
    println!("vault unlocked; {n} env(s) registered");
    Ok(ExitCode::SUCCESS)
}

pub fn reload(env: Option<&str>) -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    // An env's refs load whether held or not; the vault's own are only read again.
    let (refs, held_only) = match env {
        Some(e) => {
            let name = workspace::resolve(&ctx.paths, Some(e))?;
            (env::plan(&ctx, &name)?.compiled.vault_refs(), false)
        }
        None => (
            crate::ctl::vault_status(&ctx.rt)?
                .loaded_refs
                .into_iter()
                .collect(),
            true,
        ),
    };
    if refs.is_empty() {
        out!("the vault holds no secrets to read again (`umpio vault unlock` loads them)");
        return Ok(ExitCode::SUCCESS);
    }
    let r = crate::progress::step(
        &format!("reading {} secret(s) from your secret store", refs.len()),
        || sync::reload(&ctx, &refs, held_only),
    )?;
    println!(
        "read {}: {} changed{}",
        r.read,
        r.changed,
        if r.changed > 0 { ", in use now" } else { "" }
    );
    if !r.failed.is_empty() {
        eprintln!(
            "not read (their old values stay):\n  {}",
            r.failed.join("\n  ")
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

pub fn lock() -> Result<ExitCode> {
    let ctx = Ctx::load()?;
    let failed = sync::lock_all(&ctx)?;
    if !failed.is_empty() {
        eprintln!("lock incomplete:\n  {}", failed.join("\n  "));
        return Ok(ExitCode::FAILURE);
    }
    out!(
        "vault locked: credentials wiped from the vault and every gate; credentialed hosts \
         return 403 until `umpio vault unlock` (sandbox secrets already in running envs stay until \
         `umpio down`)"
    );
    Ok(ExitCode::SUCCESS)
}

//! Talking to the gate and vault control sockets through the runtime's `exec -i`.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::ctl::{CtlResponse, GateCtl, GateStatus, LookupReply, VaultCtl, VaultStatus};
use shared::identity::{GATE_BIN, VAULT_BIN};

use crate::names;
use crate::runtime::{Runtime, exec};

/// How long a gate or vault has to answer: every call is quick, and one whose container
/// stopped answering would otherwise hold its command (and the UI) for good.
const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
/// The most an answer may hold.
const CAP: usize = 16 << 20;

fn call<T: DeserializeOwned>(
    rt: &Runtime,
    container: &str,
    argv: &[&str],
    op: &impl Serialize,
) -> Result<T> {
    // `ctl` reads stdin to its end: no line break needed, so the buffer is exactly the JSON.
    let body = shared::ctl::to_json(op)?;
    let args = exec(container).stdin().argv(argv);
    let res = rt.run_stdin_limited(&args, &body, LIMIT, CAP);
    drop(body);
    let out = match res {
        Ok(o) => o,
        Err(e) => {
            // ctl prints a JSON error body with a non-zero exit; surface it if present.
            let msg = e.to_string();
            if let Some(start) = msg.find('{')
                && let Ok(r) = serde_json::from_str::<CtlResponse>(&msg[start..])
            {
                bail!("{container}: {}", r.error.unwrap_or_default());
            }
            return Err(e).with_context(|| format!("control {container}"));
        }
    };
    let resp: CtlResponse =
        serde_json::from_str(out.trim()).with_context(|| format!("{container} control reply"))?;
    if !resp.ok {
        bail!("{container}: {}", resp.error.unwrap_or_default());
    }
    serde_json::from_value(resp.data).with_context(|| format!("{container} control data"))
}

pub fn gate<T: DeserializeOwned>(rt: &Runtime, env: &str, op: &GateCtl) -> Result<T> {
    call(
        rt,
        &names::gate(env),
        &[&format!("/usr/local/bin/{GATE_BIN}"), "ctl"],
        op,
    )
}

pub fn vault<T: DeserializeOwned>(rt: &Runtime, op: &VaultCtl) -> Result<T> {
    call(rt, &names::vault(), &[&format!("/{VAULT_BIN}"), "ctl"], op)
}

pub fn gate_status(rt: &Runtime, env: &str) -> Result<GateStatus> {
    gate(rt, env, &GateCtl::Status)
}

/// What the env's gate's own DNS says of a host its rules name.
pub fn gate_lookup(rt: &Runtime, env: &str) -> Result<LookupReply> {
    gate(rt, env, &GateCtl::Lookup)
}

pub fn vault_status(rt: &Runtime) -> Result<VaultStatus> {
    vault(rt, &VaultCtl::Status)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn a_control_payload_goes_on_stdin_never_argv() {
        let dir = tempfile::tempdir().unwrap();
        let rt = crate::runtime::recording(dir.path(), r#"{"ok":true,"data":1}"#);
        let op = VaultCtl::Load {
            secrets: BTreeMap::from([("env:X".into(), "s3cr3t".into())]),
            held_only: false,
        };
        assert_eq!(vault::<usize>(&rt, &op).unwrap(), 1);
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv.contains(&format!("/{VAULT_BIN}\nctl\n")), "{argv}");
        assert!(!argv.contains("s3cr3t"), "{argv}");
        let stdin = std::fs::read(dir.path().join("stdin.log")).unwrap();
        assert_eq!(stdin, *shared::ctl::to_json(&op).unwrap());
    }
}

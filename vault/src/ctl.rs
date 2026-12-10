//! Control socket (host → vault, via `exec -i umpio-vault ctl`). One JSON line each way.

use std::process::ExitCode;
use std::sync::Arc;

use shared::ctl::{CtlResponse, VaultCtl, read_request};
use shared::events::{Event, EventKind};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;

use crate::http::{self, Channels};
use crate::state::Vault;

pub async fn serve(vault: Arc<Vault>, channels: Arc<Channels>, listener: UnixListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let vault = vault.clone();
        let channels = channels.clone();
        tokio::spawn(async move {
            let (mut r, mut w) = stream.into_split();
            let resp = match read_request(&mut r).await {
                Ok(buf) => match serde_json::from_slice::<VaultCtl>(&buf) {
                    Ok(op) => dispatch(&vault, &channels, op),
                    Err(e) => CtlResponse::err(format!("bad request: {e}")),
                },
                Err(e) => CtlResponse::err(format!("bad request: {e}")),
            };
            let mut out = serde_json::to_vec(&resp).unwrap_or_default();
            out.push(b'\n');
            let _ = w.write_all(&out).await;
        });
    }
}

fn lifecycle(vault: &Vault, env: &str, msg: String) {
    vault.emit(Event {
        kind: Some(EventKind::Lifecycle),
        env: env.to_string(),
        message: Some(msg),
        ..Default::default()
    });
}

fn dispatch(vault: &Arc<Vault>, channels: &Channels, mut op: VaultCtl) -> CtlResponse {
    match &mut op {
        VaultCtl::Status => CtlResponse::ok(vault.status()),
        VaultCtl::Load { secrets, held_only } => {
            let n = vault.load(std::mem::take(secrets), *held_only);
            lifecycle(vault, "", format!("{n} secret(s) loaded or changed"));
            CtlResponse::ok(n)
        }
        VaultCtl::Bind {
            env,
            token_sha256,
            bindings,
        } => {
            if !http::valid_env(env) {
                return CtlResponse::err("env names are 1-64 chars of a-z, 0-9 and '-'");
            }
            let Ok(raw) = hex::decode(&*token_sha256) else {
                return CtlResponse::err("token_sha256 is not hex");
            };
            let Ok(hash) = <[u8; 32]>::try_from(raw.as_slice()) else {
                return CtlResponse::err("token_sha256 must be 32 bytes");
            };
            let names: Vec<String> = bindings.keys().cloned().collect();
            vault.bind(env, hash, std::mem::take(bindings));
            if let Channels::PerEnv(sockets) = channels
                && let Err(e) = sockets.open(vault, env)
            {
                return CtlResponse::err(format!("{e:#}"));
            }
            lifecycle(
                vault,
                env,
                format!("bindings registered: {}", names.join(", ")),
            );
            CtlResponse::ok(true)
        }
        VaultCtl::Unbind { env } => {
            vault.unbind(env);
            if let Channels::PerEnv(sockets) = channels
                && http::valid_env(env)
            {
                sockets.close(env);
            }
            CtlResponse::ok(true)
        }
        VaultCtl::Lock => {
            vault.wipe();
            lifecycle(vault, "", "locked: all secrets wiped from memory".into());
            CtlResponse::ok(true)
        }
    }
}

/// `umpio-vault ctl`: forward one request from stdin to the socket, print the response.
pub fn client() -> ExitCode {
    shared::ctl::client(shared::identity::VAULT_BIN)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::state::client_tls;

    #[tokio::test]
    async fn a_bind_the_vault_cant_name_a_socket_for_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let sockets = dir.path().join("vs");
        std::fs::create_dir(&sockets).unwrap();
        let channels = Channels::PerEnv(http::EnvSockets::new(sockets.clone()));
        let vault = Arc::new(Vault::new(client_tls()));
        let bind = |env: &str, token_sha256: String| {
            dispatch(
                &vault,
                &channels,
                VaultCtl::Bind {
                    env: env.into(),
                    token_sha256,
                    bindings: BTreeMap::new(),
                },
            )
            .ok
        };
        let hash = hex::encode([7u8; 32]);
        assert!(!bind("../x", hash.clone()));
        assert!(!dir.path().join("x").exists());
        assert_eq!(std::fs::read_dir(&sockets).unwrap().count(), 0);
        assert!(!bind("e", "zz".repeat(32)), "not hex");
        assert!(!bind("e", hex::encode([7u8; 31])), "31 bytes");
        assert!(vault.status().envs.is_empty());

        assert!(bind("e", hash));
        assert!(sockets.join("e/vault.sock").exists());
    }
}

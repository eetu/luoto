//! luoto-gate: the only way out of a luoto sandbox.
//!
//! `luoto-gate run` (default) serves the explicit proxy, the in-sandbox API, DNS, the
//! transparent catch-all and dev-port relays. `luoto-gate ctl` forwards one control request
//! from stdin to the running gate (used by the host via `exec -i`). `luoto-gate events` prints
//! the event file the gate writes on a runtime without bounded logs (`eventlog.rs`).

mod api;
mod body;
mod ca;
mod config;
mod creds;
mod ctl;
mod dns;
mod eventlog;
mod events;
mod guards;
mod handler;
mod hostdial;
mod imds;
mod limits;
mod mitm;
mod pool;
mod proxy;
mod redirects;
mod relay;
mod requests;
mod respond;
mod screen;
mod sniff;
mod state;
#[cfg(target_os = "linux")]
mod system;
#[cfg(any(target_os = "linux", feature = "test-hooks"))]
mod transparent;
mod uplink;
mod upstream;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use shared::ctl::CTL_SOCKET;
use shared::events::{Event, EventKind};
use shared::identity::{GATE_BIN, vars};
use tokio::net::{TcpListener, UdpSocket, UnixListener};

use crate::config::Config;
use crate::state::State;

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("ctl") => ctl::client(),
        Some("events") => eventlog::command(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("version" | "--version") => {
            println!("{GATE_BIN} {}", shared::VERSION);
            ExitCode::SUCCESS
        }
        None | Some("run") => run(),
        Some(other) => {
            eprintln!("usage: {GATE_BIN} [run|ctl|events|version] (got `{other}`)");
            ExitCode::from(2)
        }
    }
}

/// With an event file, the gate's output goes to a log nothing caps (Apple's): its
/// diagnostics stop at this many bytes a start.
const DIAGNOSTICS: u64 = 1024 * 1024;
static DIAGNOSTICS_LEFT: AtomicU64 = AtomicU64::new(u64::MAX);

/// stderr for diagnostics, within [`DIAGNOSTICS_LEFT`].
struct Diagnostics;

impl std::io::Write for Diagnostics {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let len = buf.len() as u64;
        let mut left = DIAGNOSTICS_LEFT.load(Ordering::Relaxed);
        while let Err(now) = DIAGNOSTICS_LEFT.compare_exchange_weak(
            left,
            left.saturating_sub(len),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            left = now;
        }
        let mut err = std::io::stderr();
        if left >= len {
            err.write_all(buf)?;
        } else if left > 0 {
            err.write_all(
                format!("{GATE_BIN}: further diagnostics dropped until the gate restarts\n")
                    .as_bytes(),
            )?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

fn run() -> ExitCode {
    if std::env::var_os(vars::EVENTS_FILE).is_some_and(|v| !v.is_empty()) {
        DIAGNOSTICS_LEFT.store(DIAGNOSTICS, Ordering::Relaxed);
    }
    tracing_subscriber::fmt()
        .with_writer(|| Diagnostics)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env(shared::env_var!("LOG"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    // Before any thread starts: each thread has its own, and tokio's workers are the ones that
    // serve the sandbox.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: plain prctl call with constant arguments.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            eprintln!(
                "{GATE_BIN}: no_new_privs: {}",
                std::io::Error::last_os_error()
            );
            return ExitCode::FAILURE;
        }
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{GATE_BIN}: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{GATE_BIN}: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = Config::from_env()?;
    cfg.limits = cfg.limits.fit(limits::raise_nofile());
    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("create {}", cfg.state_dir.display()))?;

    // The link's address must exist before the listeners bind it.
    #[cfg(target_os = "linux")]
    let tun = cfg
        .tun_socket
        .as_deref()
        .map(system::tun_link)
        .transpose()?;
    #[cfg(target_os = "linux")]
    if cfg.transparent {
        if tun.is_none() {
            system::drop_self_route(&cfg)?;
        }
        system::install_redirects(&cfg)?;
    }

    let proxy = TcpListener::bind(cfg.proxy_addr)
        .await
        .with_context(|| format!("bind proxy {}", cfg.proxy_addr))?;
    let ctl_path =
        PathBuf::from(std::env::var(vars::CTL_SOCKET).unwrap_or_else(|_| CTL_SOCKET.into()));
    if let Some(parent) = ctl_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&ctl_path);
    let ctl =
        UnixListener::bind(&ctl_path).with_context(|| format!("bind {}", ctl_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ctl_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let dns = if cfg.dns {
        let addr = cfg.dns_addr();
        Some((
            UdpSocket::bind(addr)
                .await
                .with_context(|| format!("bind dns {addr}"))?,
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind dns {addr}"))?,
        ))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let transparent = if cfg.transparent {
        Some(
            TcpListener::bind(cfg.transparent_addr())
                .await
                .context("bind transparent")?,
        )
    } else {
        None
    };
    let mut relays = Vec::new();
    for port in &cfg.forwards {
        let addr = SocketAddr::from(([0, 0, 0, 0], *port));
        relays.push((
            *port,
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind relay {addr}"))?,
        ));
    }

    let vault_links = match &cfg.vault_uplink {
        Some(up) => Some((
            uplink::listen(&cfg.vault_socket, cfg.run_as)?,
            uplink::listen(up, None)?,
        )),
        None => None,
    };
    let host_dial = cfg
        .host_dial
        .as_deref()
        .map(|p| uplink::listen(p, None))
        .transpose()?;

    #[cfg(target_os = "linux")]
    if let Some(uid) = cfg.run_as {
        system::chown_tree(&cfg.state_dir, uid)?;
        system::drop_privileges(uid)?;
    }
    // Opened as root, the device and the listener keep working after the drop.
    #[cfg(target_os = "linux")]
    if let Some((dev, listener)) = tun {
        std::thread::spawn(move || {
            if let Err(e) = shared::tun::serve(dev, listener, Some(shared::tun::DEV_ADDR)) {
                tracing::error!("tun link: {e}");
            }
        });
    }

    let state = State::load(cfg)?;
    if let Some(l) = host_dial {
        let _ = state.host_dial.set(hostdial::HostDial::serve(l));
    }
    let pool = state.pool.clone();
    tokio::spawn(async move { pool.reap().await });
    tokio::spawn(proxy::serve(state.clone(), proxy));
    tokio::spawn(ctl::serve(state.clone(), ctl));
    if let Some((udp, tcp)) = dns {
        tokio::spawn(dns::serve_udp(state.clone(), udp));
        tokio::spawn(dns::serve_tcp(state.clone(), tcp));
    }
    #[cfg(target_os = "linux")]
    if let Some(l) = transparent {
        tokio::spawn(transparent::serve(state.clone(), l));
    }
    #[cfg(feature = "test-hooks")]
    if let Some((listen, dst)) = state.cfg.test_transparent {
        let l = TcpListener::bind(listen)
            .await
            .with_context(|| format!("bind test transparent {listen}"))?;
        tokio::spawn(transparent::serve_as(state.clone(), l, dst));
    }
    for (port, l) in relays {
        tokio::spawn(relay::serve(state.clone(), l, port));
    }
    if let Some((local, uplinks)) = vault_links {
        tokio::spawn(uplink::serve(local, uplinks));
    }

    state.events.emit(Event {
        kind: Some(EventKind::Lifecycle),
        message: Some(format!(
            "gate {} started ({} rules, CA {}, vault {}, {} connections at most)",
            shared::VERSION,
            state.policy().rules.len(),
            if state.ca().is_some() {
                "installed"
            } else {
                "missing"
            },
            if state.vault().is_some() {
                "configured"
            } else {
                "not configured"
            },
            state.conns.max(),
        )),
        ..Default::default()
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    Ok(())
}

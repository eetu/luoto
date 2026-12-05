//! TLS interception: terminate the client's TLS with a leaf minted by the env CA, then run
//! every request inside through the handler. Nothing is sent upstream until a request is
//! allowed, so a denied host sees no TCP, DNS or SNI from us.

use std::sync::Arc;

use luoto_shared::events::{EventKind, Intake};
use luoto_shared::host::normalize_host;
use luoto_shared::policy::DenyReason;
use rustls::AlertDescription;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use crate::handler::{ConnCtx, Target, handle, serve_http1, serve_http2};
use crate::limits::{HANDSHAKE, Slot};
use crate::state::State;

/// Who decides the hostname for this TLS connection.
pub enum Expect {
    /// The proxy CONNECT authority (or a fake-IP mapping); SNI must agree.
    Host(String),
    /// Unknown (raw IP dialed directly): use SNI, else the IP itself.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    FromSni { fallback: String },
}

pub async fn serve<IO>(
    state: Arc<State>,
    io: IO,
    expect: Expect,
    port: u16,
    intake: Intake,
    slot: Slot,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(ca) = state.ca() else {
        return;
    };
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start = match timeout(HANDSHAKE, acceptor).await {
        Ok(Ok(s)) => s,
        _ => return,
    };
    let sni = start
        .client_hello()
        .server_name()
        .and_then(|s| normalize_host(s).ok());
    let host = match (expect, sni) {
        (Expect::Host(h), Some(s)) if s != h => {
            state.events.deny_conn(
                EventKind::Http,
                intake,
                &h,
                port,
                DenyReason::InvalidHost.code(),
                format!("TLS SNI `{s}` does not match the destination `{h}` (domain fronting)"),
            );
            return;
        }
        (Expect::Host(h), _) => h,
        (Expect::FromSni { .. }, Some(s)) => s,
        (Expect::FromSni { fallback }, None) => fallback,
    };
    if let Some(offered) = start.client_hello().alpn()
        && let offered = offered.collect::<Vec<&[u8]>>()
        && !offered.iter().any(|p| SPOKEN.contains(p))
    {
        let names: Vec<String> = offered.iter().take(4).map(|p| printable(p)).collect();
        state.events.deny_conn(
            EventKind::Http,
            intake,
            &host,
            port,
            "protocol_not_spoken",
            format!(
                "the client offered only {} over TLS to {host}, which the gate doesn't inspect. \
                 If you trust it, allow it as a tunnel: luoto allow -e {} {host} --port {port} \
                 --tunnel",
                names.join(", "),
                state.cfg.env
            ),
        );
        return;
    }
    let cfg = match ca.server_config(&host) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(%host, error = %e, "could not mint certificate");
            return;
        }
    };
    let tls = match timeout(HANDSHAKE, start.into_stream(cfg)).await {
        Ok(Ok(t)) => t,
        Err(_) => return,
        Ok(Err(e)) => {
            if is_certificate_rejection(&e) {
                state.events.deny_conn(
                    EventKind::TlsReject,
                    intake,
                    &host,
                    port,
                    "tls_reject",
                    format!(
                        "the client rejected the luoto certificate for {host}: it may pin certificates \
                         or ignore the CA bundle. If you trust it, allow it as a tunnel: \
                         luoto allow -e {} {host} --tunnel",
                        state.cfg.env
                    ),
                );
            }
            return;
        }
    };
    let ctx = Arc::new(ConnCtx::new(&state, intake, slot));
    let target = Target {
        host,
        port,
        tls: true,
    };
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        serve_http2(tls, state, ctx, move |_| Some(target.clone())).await;
        return;
    }
    let (activity, lim) = (ctx.activity.clone(), state.cfg.limits);
    serve_http1(tls, activity, lim, move |req| {
        handle(state.clone(), ctx.clone(), req, target.clone())
    })
    .await;
}

/// What the gate takes in TLS, as ALPN names them.
const SPOKEN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// A protocol name the client sent, for an event: printable ASCII, at most 32 bytes.
fn printable(name: &[u8]) -> String {
    name.iter()
        .take(32)
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '?' })
        .collect()
}

/// The client ended the handshake with an alert about our certificate. tokio-rustls hands the
/// handshake's `rustls::Error` back as the `io::Error`'s inner error.
fn is_certificate_rejection(e: &std::io::Error) -> bool {
    matches!(
        e.get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            AlertDescription::BadCertificate
                | AlertDescription::UnknownCA
                | AlertDescription::CertificateUnknown
                | AlertDescription::DecryptError
        ))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_alerts_are_rejections() {
        let tls = |e: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
        let alert = |a| tls(rustls::Error::AlertReceived(a));
        assert!(is_certificate_rejection(&alert(
            AlertDescription::UnknownCA
        )));
        assert!(is_certificate_rejection(&alert(
            AlertDescription::BadCertificate
        )));
        assert!(!is_certificate_rejection(&alert(
            AlertDescription::HandshakeFailure
        )));
        assert!(!is_certificate_rejection(&tls(rustls::Error::DecryptError)));
        assert!(!is_certificate_rejection(
            &std::io::ErrorKind::UnexpectedEof.into()
        ));
    }
}

//! Transparent catch-all for connections that bypass the proxy (tools that ignore
//! HTTPS_PROXY, raw IPs). iptables redirects all TCP from the sandbox here; the original
//! destination tells us the fake-IP name or the IP literal, then TLS, HTTP/1.1 and h2c go
//! through the same policy. The client's chosen IP is never dialed — only the policy host,
//! resolved by the gate itself.

use std::io;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use http::header::HOST;
use http::{Request, StatusCode};
use hyper::body::Incoming;
use luoto_shared::events::{EventKind, Intake};
use luoto_shared::host::split_authority;
use tokio::net::{TcpListener, TcpStream};

use crate::dns::FakeIps;
use crate::handler::{ConnCtx, Target, handle, serve_http1, serve_http2};
use crate::limits::{self, Slot};
use crate::mitm::{self, Expect};
use crate::respond;
use crate::sniff::{self, Opening};
use crate::state::{State, lock};

#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;

#[cfg(target_os = "linux")]
fn original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
    let fd = stream.as_raw_fd();
    // SAFETY: getsockopt writes at most `len` bytes into `addr`, a properly sized and
    // zero-initialised sockaddr_in owned by this frame.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(addr.sin_port)))
}

#[cfg(target_os = "linux")]
pub async fn serve(state: Arc<State>, listener: TcpListener) {
    serve_with(state, listener, original_dst).await;
}

/// Every connection to `listener` as if iptables had redirected it from `dst`: the
/// integration tests' stand-in for the redirect.
#[cfg(feature = "test-hooks")]
pub async fn serve_as(state: Arc<State>, listener: TcpListener, dst: SocketAddr) {
    serve_with(state, listener, move |_: &TcpStream| Ok(dst)).await;
}

/// Serve the connections on `listener`, each to the original destination `dst` finds for it.
async fn serve_with<F>(state: Arc<State>, listener: TcpListener, dst: F)
where
    F: Fn(&TcpStream) -> io::Result<SocketAddr>,
{
    loop {
        let (stream, _peer) = limits::accept(&listener).await;
        let Some(slot) = limits::admit(&state, Intake::Transparent) else {
            continue;
        };
        let Ok(dst) = dst(&stream) else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move { conn(state, stream, dst, slot).await });
    }
}

fn direct(state: &State, host: &str, port: u16, message: String) {
    state.events.deny_conn(
        EventKind::Direct,
        Intake::Transparent,
        host,
        port,
        "not_http",
        message,
    );
}

async fn conn(state: Arc<State>, stream: TcpStream, dst: SocketAddr, slot: Slot) {
    let IpAddr::V4(ip) = dst.ip() else {
        return;
    };
    let name = if FakeIps::is_fake(ip) {
        let name = lock(&state.fake_ips).name_for(ip);
        if name.is_none() {
            direct(
                &state,
                &ip.to_string(),
                dst.port(),
                "connection to an unknown or expired fake address".into(),
            );
            return;
        }
        name
    } else {
        None
    };
    let label = name.clone().unwrap_or_else(|| ip.to_string());

    // A tunnel rule for the name and port passes the connection through before a byte is
    // read: any protocol, including ones whose server speaks first, and TLS a client pins. For
    // a client that connected to an address itself, a rule naming that address, as CONNECT to
    // it would be.
    let port = dst.port();
    let rule = state
        .policy()
        .tunnel_rule(&label, port, chrono::Utc::now())
        .map(|r| (label.clone(), r.id.clone(), r.rule.allow_private));
    if let Some((host, rule_id, allow_private)) = rule {
        match crate::upstream::dial_tcp(&state, &host, port, allow_private).await {
            Ok(upstream) => {
                let _slot = slot;
                crate::proxy::splice(
                    state,
                    stream,
                    upstream,
                    host,
                    port,
                    rule_id,
                    Intake::Transparent,
                )
                .await;
            }
            Err(crate::upstream::DialError::Denied(reason)) => {
                direct(&state, &label, port, reason.message(&host));
            }
            Err(crate::upstream::DialError::Failed(msg)) => {
                let intake = Intake::Transparent;
                crate::proxy::tunnel_failed(&state, intake, &host, port, rule_id, &msg);
            }
        }
        return;
    }

    let Some((opening, stream)) = sniff::read(stream, Duration::from_secs(10)).await else {
        direct(
            &state,
            &label,
            port,
            "connection sent nothing (server-speaks-first protocol?)".into(),
        );
        return;
    };
    match opening {
        Opening::Tls => {
            let expect = match name {
                Some(h) => Expect::Host(h),
                None => Expect::FromSni {
                    fallback: ip.to_string(),
                },
            };
            mitm::serve(state, stream, expect, port, Intake::Transparent, slot).await;
        }
        // Git over SSH passes only on the tunnel rules `[credentials.ssh]` compiles (above).
        Opening::Ssh => direct(&state, &label, port, sniff::ssh_refused(&label, port)),
        Opening::Other => direct(
            &state,
            &label,
            port,
            format!(
                "non-HTTP connection to {label}:{port} bypassing the proxy was refused; only HTTP(S) leaves the sandbox"
            ),
        ),
        Opening::H2c => {
            let ctx = Arc::new(ConnCtx::new(&state, Intake::Transparent, slot));
            serve_http2(stream, state, ctx, move |req| {
                target(name.as_deref(), port, req)
            })
            .await;
        }
        Opening::Http1 => {
            let ctx = Arc::new(ConnCtx::new(&state, Intake::Transparent, slot));
            let (activity, lim) = (ctx.activity.clone(), state.cfg.limits);
            serve_http1(stream, activity, lim, move |req: Request<Incoming>| {
                let target = target(name.as_deref(), port, &req);
                let (state, ctx) = (state.clone(), ctx.clone());
                async move {
                    let Some(target) = target else {
                        let missing = "luoto gate: request without a Host header\n";
                        return Ok(respond::plain(StatusCode::BAD_REQUEST, missing));
                    };
                    handle(state, ctx, req, target).await
                }
            })
            .await;
        }
    }
}

/// Where a request on a connection to `port` goes: to the name its fake address holds, else to
/// the host the request names in its URI (HTTP/2's `:authority`, an absolute-form target) or
/// `Host`. `handle` refuses a request whose other name disagrees.
fn target<B>(name: Option<&str>, port: u16, req: &Request<B>) -> Option<Target> {
    let host = match name {
        Some(name) => name.to_string(),
        None => {
            let named = req.uri().authority().map(|a| a.as_str());
            let header = || req.headers().get(HOST).and_then(|v| v.to_str().ok());
            split_authority(named.or_else(header)?).ok()?.0
        }
    };
    Some(Target {
        host,
        port,
        tls: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_goes_to_the_fake_addresses_name_else_where_it_names() {
        let host = |name: Option<&str>, uri: &str, header: Option<&str>| {
            let mut req = Request::get(uri);
            if let Some(h) = header {
                req = req.header(HOST, h);
            }
            target(name, 80, &req.body(()).unwrap()).map(|t| t.host)
        };
        let grpc = "http://grpc.example:50051/a.B/C";
        assert_eq!(host(None, grpc, None).as_deref(), Some("grpc.example"));
        assert_eq!(
            host(Some("api.example"), grpc, None).as_deref(),
            Some("api.example")
        );
        assert_eq!(
            host(None, "/", Some("api.example:8080")).as_deref(),
            Some("api.example")
        );
        // Both named: `handle` refuses them unless they agree.
        let both = host(None, "http://a.example/", Some("b.example"));
        assert_eq!(both.as_deref(), Some("a.example"));
        assert_eq!(host(None, "/", None), None);
    }
}

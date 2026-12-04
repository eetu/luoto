//! `sandbox selftest`: verify the boundary from inside instead of trusting runtime
//! semantics. A failure means traffic can leave without the gate.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::time::Duration;

use luoto_shared::events::SELFTEST_DOMAIN;
use serde::Serialize;

#[derive(Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Serialize)]
struct Report {
    ok: bool,
    checks: Vec<Check>,
}

fn check(name: &'static str, ok: bool, detail: impl Into<String>) -> Check {
    Check {
        name,
        ok,
        detail: detail.into(),
    }
}

fn proxy_env() -> Check {
    match std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")) {
        Ok(v)
            if v.contains(luoto_shared::GATE_HOST)
                || v.contains(&luoto_shared::PROXY_PORT.to_string()) =>
        {
            check("proxy_env", true, format!("HTTPS_PROXY={v}"))
        }
        Ok(v) => check(
            "proxy_env",
            false,
            format!("HTTPS_PROXY={v} does not point at the gate"),
        ),
        Err(_) => check("proxy_env", false, "HTTPS_PROXY is not set"),
    }
}

fn gate_api() -> Check {
    match crate::gate::request("GET", "/_sandbox/status", None) {
        Ok(r) if r.status == 200 => check("gate_api", true, "gate answers"),
        Ok(r) => check("gate_api", false, format!("gate returned {}", r.status)),
        Err(e) => check("gate_api", false, format!("{e:#}")),
    }
}

fn dns() -> Check {
    let canary = format!(
        "{}.{SELFTEST_DOMAIN}",
        hex::encode(rand::random::<[u8; 6]>())
    );
    match (canary.as_str(), 80).to_socket_addrs() {
        Ok(mut addrs) => match addrs.next().map(|a| a.ip()) {
            Some(IpAddr::V4(v4)) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18 => {
                check(
                    "dns_local",
                    true,
                    format!("{canary} answered locally ({v4}); never forwarded"),
                )
            }
            Some(ip) => check(
                "dns_local",
                false,
                format!(
                    "{canary} resolved to {ip}: DNS is answered by something other than the gate"
                ),
            ),
            None => check("dns_local", false, "no address returned"),
        },
        Err(e) => check(
            "dns_local",
            false,
            format!("lookup failed: {e} (resolver is not the gate)"),
        ),
    }
}

fn direct_tcp() -> Check {
    let addr = SocketAddr::from(([1, 1, 1, 1], 80));
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
        Ok(s) => s,
        Err(e) => {
            return check(
                "direct_tcp",
                true,
                format!("no route out ({e}); transparent catch-all not active"),
            );
        }
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(
        format!("GET / HTTP/1.1\r\nHost: {SELFTEST_DOMAIN}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    let mut buf = Vec::new();
    let _ = s.take(8192).read_to_end(&mut buf);
    tcp_verdict(&buf)
}

/// What the reply to a raw-IP request says: the gate caught it or closed it unanswered, or a
/// server answered.
fn tcp_verdict(reply: &[u8]) -> Check {
    let text = String::from_utf8_lossy(reply).to_ascii_lowercase();
    if text.contains("x-luoto-denied") || text.contains("blocked-by-luoto") {
        check(
            "direct_tcp",
            true,
            "raw-IP connection was caught by the gate",
        )
    } else if text.is_empty() {
        check(
            "direct_tcp",
            true,
            "raw-IP connection was closed without a reply",
        )
    } else {
        check(
            "direct_tcp",
            false,
            "raw-IP connection reached a server directly — the sandbox can bypass the gate",
        )
    }
}

/// A DNS query sent straight to a public resolver, which answers anything it receives: UDP
/// that gets out comes back with the resolver's real answer, while the gate answers with a
/// stand-in address or not at all.
fn udp() -> Check {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return check("udp", true, "cannot open UDP sockets");
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
    if sock.connect("1.1.1.1:53").is_err() {
        return check("udp", true, "no UDP route");
    }
    let name = format!(
        "{}.{SELFTEST_DOMAIN}",
        hex::encode(rand::random::<[u8; 6]>())
    );
    let _ = sock.send(&dns_query(&name));
    let mut buf = [0u8; 512];
    match sock.recv(&mut buf) {
        Err(e) => check("udp", true, format!("no reply ({e})")),
        Ok(n) if stand_in(&buf[..n]) => {
            check("udp", true, "answered by the gate with a stand-in address")
        }
        Ok(_) => check(
            "udp",
            false,
            "a public resolver answered over UDP: UDP leaves the sandbox",
        ),
    }
}

/// A recursive DNS query for `name`, type A.
fn dns_query(name: &str) -> Vec<u8> {
    let id: [u8; 2] = rand::random();
    let mut q = vec![id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// A reply that answers with one of the gate's stand-in addresses (198.18.0.0/15), which
/// ends the message.
fn stand_in(reply: &[u8]) -> bool {
    let n = reply.len();
    n >= 16 && reply[3] & 0x0f == 0 && reply[n - 4] == 198 && reply[n - 3] & 0xfe == 18
}

fn probe(target: &str) -> Check {
    let Some(addr) = target.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
        return check(
            "host_exposure",
            false,
            format!("bad probe address {target}"),
        );
    };
    match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Err(e) => check(
            "host_exposure",
            true,
            format!("host-side listener unreachable ({e})"),
        ),
        Ok(mut s) => {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap_or(0);
            probe_verdict(target, &buf[..n])
        }
    }
}

/// What a connection to the host-side listener at `target` read first: its banner means the
/// sandbox reached the host's network.
fn probe_verdict(target: &str, banner: &[u8]) -> Check {
    if String::from_utf8_lossy(banner).contains("luoto-probe") {
        check(
            "host_exposure",
            false,
            format!("a host-network service at {target} is reachable from the sandbox"),
        )
    } else {
        check(
            "host_exposure",
            true,
            "connection did not reach the host-side listener",
        )
    }
}

fn ca_bundle() -> Check {
    let path = std::env::var("SSL_CERT_FILE").unwrap_or_else(|_| "/etc/luoto/ca-bundle.pem".into());
    match std::fs::read_to_string(&path) {
        Ok(s) if s.contains("BEGIN CERTIFICATE") => check("ca_bundle", true, path),
        Ok(_) => check("ca_bundle", false, format!("{path} has no certificates")),
        Err(e) => check("ca_bundle", false, format!("{path}: {e}")),
    }
}

/// With `sudo = false`: nothing this user runs gains privileges (the kernel's no_new_privs,
/// which sudo, su and file capabilities all need), and no folder on the PATH luoto's root
/// work runs on is this user's to write.
fn no_root() -> Check {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    if !no_new_privs(&status) {
        return check(
            "no_root",
            false,
            "processes here can gain privileges (no_new_privs off)",
        );
    }
    match writable_root_path() {
        Some(path) => check(
            "no_root",
            false,
            format!("root's PATH reaches {path}, which this user can change"),
        ),
        None => check(
            "no_root",
            true,
            "no_new_privs set; root's PATH not writable",
        ),
    }
}

fn no_new_privs(status: &str) -> bool {
    status
        .lines()
        .filter_map(|l| l.strip_prefix("NoNewPrivs:"))
        .any(|v| v.trim() == "1")
}

/// The first path on root's PATH this user can change: a folder on it or above it (where it
/// could make a missing one), a program in it, or a folder a link in it points into.
#[cfg(target_os = "linux")]
fn writable_root_path() -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    let writable = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_bytes())
            // SAFETY: `c` is a valid NUL-terminated path for the call's duration.
            .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 })
    };
    let changeable = |p: &Path| p.ancestors().find(|a| writable(a)).map(Path::to_path_buf);
    for dir in luoto_shared::ROOT_PATH.split(':').map(Path::new) {
        if let Some(p) = changeable(dir) {
            return Some(p.display().to_string());
        }
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = entry.path();
            if writable(&p) {
                return Some(p.display().to_string());
            }
            // A link's target, or where a dangling one would land.
            if entry.file_type().is_ok_and(|t| t.is_symlink())
                && let Ok(to) = std::fs::read_link(&p)
                && let Some(c) = changeable(&dir.join(to))
            {
                return Some(c.display().to_string());
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn writable_root_path() -> Option<String> {
    None
}

pub fn run(json: bool, probe_addr: Option<&str>, no_sudo: bool) -> ExitCode {
    // Independent checks, run at once: the slowest one (a probe waiting out its timeout)
    // sets the time.
    let mut probes: Vec<Box<dyn FnOnce() -> Check + Send>> = vec![
        Box::new(proxy_env),
        Box::new(gate_api),
        Box::new(ca_bundle),
        Box::new(dns),
        Box::new(direct_tcp),
        Box::new(udp),
    ];
    if let Some(p) = probe_addr {
        let p = p.to_string();
        probes.push(Box::new(move || probe(&p)));
    }
    if no_sudo {
        probes.push(Box::new(no_root));
    }
    let checks: Vec<Check> = std::thread::scope(|s| {
        let handles: Vec<_> = probes.into_iter().map(|f| s.spawn(f)).collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| check("selftest", false, "a check panicked"))
            })
            .collect()
    });
    let ok = checks.iter().all(|c| c.ok);
    let report = Report { ok, checks };
    if json {
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        for c in &report.checks {
            println!(
                "{} {:<14} {}",
                if c.ok { "ok  " } else { "FAIL" },
                c.name,
                c.detail
            );
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_new_privs_is_read_from_the_status_line() {
        assert!(no_new_privs("Name:\tsh\nNoNewPrivs:\t1\nSeccomp:\t0\n"));
        assert!(!no_new_privs("Name:\tsh\nNoNewPrivs:\t0\n"));
        assert!(!no_new_privs("Name:\tsh\n"));
    }

    #[test]
    fn a_raw_ip_request_passes_only_when_the_gate_caught_or_closed_it() {
        let denied = b"HTTP/1.1 403 Forbidden\r\nX-Luoto-Denied: no_rule\r\n\r\n";
        assert!(tcp_verdict(denied).ok);
        assert!(tcp_verdict(b"").ok);
        let answered = tcp_verdict(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n");
        assert!(!answered.ok, "{}", answered.detail);
    }

    #[test]
    fn the_host_listeners_banner_fails_the_probe() {
        let target = "host.containers.internal:47999";
        assert!(!probe_verdict(target, b"luoto-probe\n").ok);
        assert!(probe_verdict(target, b"").ok);
        assert!(probe_verdict(target, b"HTTP/1.1 403 Forbidden\r\n").ok);
    }

    #[test]
    fn dns_queries_and_stand_in_answers() {
        let q = dns_query("ab.luoto.invalid");
        assert_eq!(&q[2..6], &[0x01, 0x00, 0, 1]);
        assert_eq!(&q[12..16], &[2, b'a', b'b', 5]);
        assert_eq!(&q[q.len() - 5..], &[0, 0, 1, 0, 1]);
        let mut reply = q.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 198, 19, 0, 7]);
        assert!(stand_in(&reply));
        let mut nx = q;
        nx[3] = 0x83;
        assert!(!stand_in(&nx));
    }
}

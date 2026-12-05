//! The real gate and vault binaries, spawned locally, in front of wiremock, HTTPS and plain
//! TCP upstreams. `#[ignore]`d because they build and spawn binaries: `just it`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use luoto_shared::azure_identity::{Audience, AzureIdentity};
use luoto_shared::creds::{BindingSpec, Injection, Placement};
use luoto_shared::ctl::{GateCtl, VaultCtl};
use luoto_shared::policy::{
    Access, AccessLevel, BodyDeny, CompiledRule, GithubGuard, Mode, Policy, Redirect, Rule,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use sha2::{Digest, Sha256};
use wiremock::matchers::{any, header, header_exists, method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Respond, ResponseTemplate};

const ENV: &str = "it";
const TOKEN: &str = "test-env-token";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn build() {
    static BUILD: Once = Once::new();
    BUILD.call_once(|| {
        let ok = Command::new(env!("CARGO"))
            .current_dir(root())
            .args([
                "build",
                "-q",
                "-p",
                "luoto-gate",
                "-p",
                "luoto-vault",
                "--features",
                "luoto-gate/test-hooks,luoto-vault/test-hooks",
            ])
            .status()
            .unwrap()
            .success();
        assert!(ok, "building gate/vault failed");
    });
}

/// Where `build` puts the binaries: the build inherits `CARGO_TARGET_DIR`.
fn bin_dir() -> PathBuf {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    root().join(target).join("debug")
}

fn spawn_gate(vars: &[(String, OsString)]) -> Proc {
    Proc(
        Command::new(bin_dir().join("luoto-gate"))
            .envs(vars.iter().map(|(k, v)| (k, v)))
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn ctl(sock: &Path, op: &impl serde::Serialize) -> serde_json::Value {
    let mut s = UnixStream::connect(sock).unwrap();
    s.write_all(format!("{}\n", serde_json::to_string(op).unwrap()).as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["ok"], true, "ctl failed: {line}");
    v
}

struct Reply {
    status: u16,
    /// Lower-cased, so header names compare without case.
    head: String,
    body: String,
}

impl Reply {
    /// The JSON object in the body.
    fn json(&self) -> serde_json::Value {
        let (a, b) = (self.body.find('{').unwrap(), self.body.rfind('}').unwrap());
        serde_json::from_str(&self.body[a..=b]).unwrap()
    }

    fn denied(&self, code: &str) -> bool {
        self.head.contains(&format!("x-luoto-denied: {code}"))
    }
}

/// Write `raw` to `port` and read the reply until the server closes.
fn send(port: u16, raw: &[u8]) -> Reply {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    exchange(&mut s, raw)
}

/// Read a message head, up to and including its blank line.
fn read_head(s: &mut impl Read) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Write `raw` on `s` and read the reply until the server closes.
fn exchange(s: &mut (impl Read + Write), raw: &[u8]) -> Reply {
    s.write_all(raw).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Reply {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

fn rule(id: &str, host: &str, access: Access, paths: &[&str]) -> CompiledRule {
    CompiledRule {
        id: id.into(),
        origin: "test".into(),
        rule: Rule {
            host: host.into(),
            access,
            paths: paths.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        },
    }
}

fn read(id: &str, host: &str) -> CompiledRule {
    rule(id, host, Access::Level(AccessLevel::Read), &[])
}

/// A vault and a gate for env `it`, whose names `resolve` maps to local servers.
struct Env {
    vault_sock: PathBuf,
    gate_sock: PathBuf,
    /// The folder of the vault's sockets, one folder per env.
    vault_sockets: PathBuf,
    gate_port: u16,
    /// Stops the links of `start_linked`.
    linked: Option<Arc<AtomicBool>>,
    /// The gate's socket for dials from the host (`start_host_dial`).
    dial_sock: PathBuf,
    /// Stops the fake watcher of `dial_from_host`.
    dialing: Arc<AtomicBool>,
    /// CAs every applied policy carries unless it names its own (`with_cas`).
    cas: BTreeMap<String, String>,
    /// The gate's environment, to start it again (`restart_gate`).
    gate_vars: Vec<(String, OsString)>,
    gate_proc: Proc,
    _vault: Proc,
    _dir: tempfile::TempDir,
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Some(stop) = &self.linked {
            stop.store(true, Ordering::Relaxed);
        }
        self.dialing.store(true, Ordering::Relaxed);
    }
}

impl Env {
    fn start(resolve: &[(&str, SocketAddr)]) -> Env {
        Env::start_with(resolve, &[])
    }

    /// With the gate's limits shrunk by `limits` (`conns=2,idle_ms=300,…`).
    fn start_limited(resolve: &[(&str, SocketAddr)], limits: &str) -> Env {
        Env::start_with(resolve, &[("LUOTO_TEST_LIMITS", limits)])
    }

    /// With `gate_env` added to the gate's environment.
    fn start_with(resolve: &[(&str, SocketAddr)], gate_env: &[(&str, &str)]) -> Env {
        Env::start_both(resolve, gate_env, &[])
    }

    /// With `gate_env` and `vault_env` added to the gate's and the vault's environments.
    fn start_both(
        resolve: &[(&str, SocketAddr)],
        gate_env: &[(&str, &str)],
        vault_env: &[(&str, &str)],
    ) -> Env {
        Env::launch(resolve, gate_env, vault_env, false, false)
    }

    /// As on Apple: private addresses a rule allows are dialed by the host, over links to the
    /// gate's dial socket (`dial_from_host` opens them).
    fn start_host_dial(resolve: &[(&str, SocketAddr)]) -> Env {
        Env::launch(resolve, &[], &[], false, true)
    }

    /// Answer the gate's dials as luoto's watcher does, connecting each requested address to
    /// its test server in `targets`; the lines the gate wrote, in order.
    fn dial_from_host(&self, targets: &[(SocketAddr, SocketAddr)]) -> Arc<Mutex<Vec<String>>> {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let targets: Arc<Vec<(SocketAddr, SocketAddr)>> = Arc::new(targets.to_vec());
        for _ in 0..2 {
            let (sock, targets, asked, stop) = (
                self.dial_sock.clone(),
                targets.clone(),
                asked.clone(),
                self.dialing.clone(),
            );
            std::thread::spawn(move || answer_dials(&sock, &targets, &asked, &stop));
        }
        asked
    }

    /// As on Apple: the vault serves one socket on which each connection names its env, and
    /// the gate serves its vault socket over links the test opens and joins, as luoto's watcher
    /// does.
    fn start_linked(resolve: &[(&str, SocketAddr)]) -> Env {
        Env::launch(resolve, &[], &[], true, false)
    }

    fn launch(
        resolve: &[(&str, SocketAddr)],
        gate_env: &[(&str, &str)],
        vault_env: &[(&str, &str)],
        linked: bool,
        host_dial: bool,
    ) -> Env {
        build();
        let dir = tempfile::tempdir().unwrap();
        let vault_sock = dir.path().join("v.sock");
        let gate_sock = dir.path().join("g.sock");
        let vault_sockets = dir.path().join("vs");
        let shared = dir.path().join("shared.sock");
        let uplink = dir.path().join("up.sock");
        let dial_sock = dir.path().join("dial.sock");
        let gate_port = free_port();
        let mut vault = Command::new(bin_dir().join("luoto-vault"));
        if linked {
            vault.env("LUOTO_VAULT_SOCKET", &shared);
        } else {
            std::fs::create_dir(&vault_sockets).unwrap();
            vault.env("LUOTO_VAULT_SOCKETS", &vault_sockets);
        }
        let vault = Proc(
            vault
                .env("LUOTO_CTL_SOCKET", &vault_sock)
                .envs(vault_env.iter().copied())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let resolve: Vec<String> = resolve.iter().map(|(h, a)| format!("{h}={a}")).collect();
        let mut gate: Vec<(&str, OsString)> = Vec::new();
        if linked {
            gate.push((
                "LUOTO_VAULT_SOCKET",
                dir.path().join("gv/vault.sock").into(),
            ));
            gate.push(("LUOTO_VAULT_UPLINK", uplink.clone().into()));
        } else {
            let sock = vault_sockets.join(ENV).join("vault.sock");
            gate.push(("LUOTO_VAULT_SOCKET", sock.into()));
        }
        if host_dial {
            gate.push(("LUOTO_HOST_DIAL", dial_sock.clone().into()));
        }
        gate.extend([
            ("LUOTO_ENV", ENV.into()),
            ("LUOTO_GATE_IP", "10.255.255.1".into()),
            ("LUOTO_PROXY_ADDR", format!("127.0.0.1:{gate_port}").into()),
            ("LUOTO_STATE_DIR", dir.path().join("gate").into()),
            ("LUOTO_CTL_SOCKET", gate_sock.clone().into()),
            ("LUOTO_TEST_RESOLVE", resolve.join(",").into()),
        ]);
        gate.extend(gate_env.iter().map(|(k, v)| (*k, (*v).into())));
        let gate_vars: Vec<(String, OsString)> =
            gate.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let gate_proc = spawn_gate(&gate_vars);
        wait_for(&vault_sock);
        wait_for(&gate_sock);
        let linked = linked.then(|| {
            let stop = Arc::new(AtomicBool::new(false));
            for _ in 0..2 {
                let (up, shared, stop) = (uplink.clone(), shared.clone(), stop.clone());
                std::thread::spawn(move || link_to_vault(&up, &shared, &stop));
            }
            stop
        });
        let env = Env {
            vault_sock,
            gate_sock,
            vault_sockets,
            gate_port,
            linked,
            dial_sock,
            dialing: Arc::new(AtomicBool::new(false)),
            cas: BTreeMap::new(),
            gate_vars,
            gate_proc,
            _vault: vault,
            _dir: dir,
        };
        env.gate(&GateCtl::SetVault {
            token: TOKEN.into(),
        });
        env
    }

    /// Kill the gate and start it again on its state folder, as a restarted container is.
    fn restart_gate(&mut self) {
        let _ = self.gate_proc.0.kill();
        let _ = self.gate_proc.0.wait();
        std::fs::remove_file(&self.gate_sock).unwrap();
        self.gate_proc = spawn_gate(&self.gate_vars);
        wait_for(&self.gate_sock);
    }

    /// Every file under the gate's state folder, read whole.
    fn gate_state(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(&self._dir.path().join("gate"), &mut out);
        out
    }

    fn gate(&self, op: &GateCtl) -> serde_json::Value {
        ctl(&self.gate_sock, op)
    }

    fn vault(&self, op: &VaultCtl) -> serde_json::Value {
        ctl(&self.vault_sock, op)
    }

    /// With these hosts' own CAs in every policy applied.
    fn with_cas(mut self, cas: BTreeMap<String, String>) -> Env {
        self.cas = cas;
        self
    }

    fn apply(&self, policy: Policy) {
        let policy = Box::new(Policy {
            env: ENV.into(),
            upstream_cas: if policy.upstream_cas.is_empty() {
                self.cas.clone()
            } else {
                policy.upstream_cas.clone()
            },
            ..policy
        });
        self.gate(&GateCtl::ApplyPolicy { policy });
    }

    /// Register the env's bindings with the vault and unlock it with `secrets`.
    fn credentials(&self, bindings: &[(&str, BindingSpec)], secrets: &[(&str, &str)]) {
        let bindings: BTreeMap<String, BindingSpec> = bindings
            .iter()
            .map(|(name, spec)| (name.to_string(), spec.clone()))
            .collect();
        self.vault(&VaultCtl::Bind {
            env: ENV.into(),
            token_sha256: hex::encode(Sha256::digest(TOKEN.as_bytes())),
            bindings,
        });
        let secrets = secrets
            .iter()
            .map(|(r, v)| (r.to_string(), v.to_string()))
            .collect();
        self.vault(&VaultCtl::Load {
            secrets,
            held_only: false,
        });
    }

    /// One request through the proxy, absolute-form, with the URL's host as `Host` unless
    /// `headers` names one.
    fn request(&self, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let host = url.trim_start_matches("http://").split('/').next().unwrap();
        let mut req = format!("{method} {url} HTTP/1.1\r\n");
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            req.push_str(&format!("Host: {host}\r\n"));
        }
        req.push_str(&format!(
            "Connection: close\r\nContent-Length: {}\r\n",
            body.len()
        ));
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut raw = req.into_bytes();
        raw.extend_from_slice(body);
        send(self.gate_port, &raw)
    }

    fn get(&self, url: &str) -> Reply {
        self.request("GET", url, &[], b"")
    }

    /// A GET to `host` in TLS through a CONNECT tunnel, trusting only `ca`, with the host as
    /// SNI and as `Host` unless `headers` names one.
    fn https(&self, ca: &TestCa, host: &str, path: &str, headers: &[(&str, &str)]) -> Reply {
        let mut tls = connect_tls(self.gate_port, &format!("{host}:443"), host, ca).unwrap();
        let mut req = format!("GET {path} HTTP/1.1\r\nConnection: close\r\n");
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            req.push_str(&format!("Host: {host}\r\n"));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        exchange(&mut tls, req.as_bytes())
    }

    /// What the vault answers the env's gate for `binding`.
    fn credential(&self, binding: &str) -> Reply {
        self.credential_as(ENV, TOKEN, binding)
    }

    /// What the vault answers for `binding` on `env`'s socket, to `token`.
    fn credential_as(&self, env: &str, token: &str, binding: &str) -> Reply {
        let sock = self.vault_sockets.join(env).join("vault.sock");
        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        exchange(&mut s, credential_request(token, binding).as_bytes())
    }
}

fn credential_request(token: &str, binding: &str) -> String {
    let body = serde_json::json!({ "binding": binding }).to_string();
    format!(
        "POST /v1/credential HTTP/1.1\r\nHost: vault\r\nAuthorization: Bearer {token}\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// What luoto's watcher does on Apple: keep a link open to the gate's uplink socket and, once
/// the gate writes on it, join it to the vault's socket after the env's name.
fn link_to_vault(uplink: &Path, vault: &Path, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut g) = UnixStream::connect(uplink) else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        g.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        let n = loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match g.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break 0,
            }
        };
        if n == 0 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        g.set_read_timeout(None).unwrap();
        let mut v = UnixStream::connect(vault).unwrap();
        v.write_all(format!("{ENV}\n").as_bytes()).unwrap();
        v.write_all(&buf[..n]).unwrap();
        let ended = AtomicBool::new(false);
        std::thread::scope(|s| {
            // As the watcher's links do, a joined one ends once it stops.
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) && !ended.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = g.shutdown(std::net::Shutdown::Both);
                let _ = v.shutdown(std::net::Shutdown::Both);
            });
            s.spawn(|| {
                let _ = std::io::copy(&mut &v, &mut &g);
                let _ = g.shutdown(std::net::Shutdown::Both);
            });
            let _ = std::io::copy(&mut &g, &mut &v);
            let _ = v.shutdown(std::net::Shutdown::Both);
            ended.store(true, Ordering::Relaxed);
        });
    }
}

/// What luoto's watcher does for a gate's dials on Apple: keep a link open to `sock`, record
/// the line the gate writes, answer `ok` and join the link to the requested address's server.
fn answer_dials(
    sock: &Path,
    targets: &[(SocketAddr, SocketAddr)],
    asked: &Mutex<Vec<String>>,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut g) = UnixStream::connect(sock) else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        g.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut line = Vec::new();
        let complete = loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let mut b = [0u8; 1];
            match g.read(&mut b) {
                Ok(0) => break false,
                Ok(_) if b[0] == b'\n' => break true,
                Ok(_) => line.push(b[0]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break false,
            }
        };
        if !complete {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let line = String::from_utf8(line).unwrap();
        asked.lock().unwrap().push(line.clone());
        let requested: SocketAddr = line.strip_prefix("dial ").unwrap().parse().unwrap();
        let (_, target) = targets.iter().find(|(r, _)| *r == requested).unwrap();
        g.set_read_timeout(None).unwrap();
        g.write_all(b"ok\n").unwrap();
        let mut t = TcpStream::connect(target).unwrap();
        let (mut g2, mut t2) = (g.try_clone().unwrap(), t.try_clone().unwrap());
        let back = std::thread::spawn(move || {
            let _ = std::io::copy(&mut t2, &mut g2);
            let _ = g2.shutdown(std::net::Shutdown::Both);
        });
        let _ = std::io::copy(&mut g, &mut t);
        let _ = t.shutdown(std::net::Shutdown::Both);
        let _ = back.join();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_private_address_a_rule_allows_is_dialed_from_the_host() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let (kb, tunnel, closed): (SocketAddr, SocketAddr, SocketAddr) = (
        "10.99.0.1:8080".parse().unwrap(),
        "10.99.0.2:443".parse().unwrap(),
        "10.99.0.3:8080".parse().unwrap(),
    );
    // A public address the Mac may route over a VPN.
    let vpn: SocketAddr = "8.8.8.8:8443".parse().unwrap();
    let env = Env::start_host_dial(&[
        ("kb.test", kb),
        ("tunnel.test", tunnel),
        ("closed.test", closed),
        ("vpn.test", vpn),
    ]);
    let asked = env.dial_from_host(&[
        (kb, *upstream.address()),
        (tunnel, echo_server()),
        (vpn, *upstream.address()),
    ]);
    let private = |mut r: CompiledRule| {
        r.rule.allow_private = true;
        r
    };
    let mut tunnel_rule = private(read("tunnel", "tunnel.test"));
    tunnel_rule.rule.access = Access::Level(AccessLevel::Write);
    tunnel_rule.rule.mode = Mode::Tunnel;
    env.apply(Policy {
        rules: vec![
            private(read("kb", "kb.test")),
            tunnel_rule,
            private(read("vpn", "vpn.test")),
            // No `allow_private`: dialed from the gate, never asked of the host.
            read("closed", "closed.test"),
        ],
        ..Default::default()
    });

    assert_eq!(env.get("http://kb.test/ok").status, 200);
    open_tunnel(&env);
    assert_eq!(env.get("http://vpn.test/ok").status, 200);
    // The gate dials this one itself, where nothing answers: the path is chosen before.
    let port = env.gate_port;
    std::thread::spawn(move || {
        send(
            port,
            b"GET http://closed.test/ok HTTP/1.1\r\nHost: closed.test\r\n\r\n",
        )
    });
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        *asked.lock().unwrap(),
        [
            "dial 10.99.0.1:8080",
            "dial 10.99.0.2:443",
            "dial 8.8.8.8:8443"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn this_machine_is_its_gateway_never_a_dns_answer() {
    // This machine's own private address (loopback is never dialed), where a responder on
    // every interface answers: the gate reaches it for the name without asking DNS.
    let Some(own) = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()))
        .ok()
        .map(|a| a.ip())
        .filter(|ip| luoto_shared::host::is_private(*ip))
    else {
        return;
    };
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let _ = read_head(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nhere");
        }
    });
    let at = own.to_string();
    let env = Env::start_with(&[], &[("LUOTO_HOST_GATEWAY", at.as_str())]);
    let mut here = read("model-server", luoto_shared::THIS_MACHINE);
    here.rule.allow_private = true;
    here.rule.port = Some(port);
    env.apply(Policy {
        rules: vec![here],
        ..Default::default()
    });
    let r = env.get(&format!(
        "http://{}:{port}/v1/models",
        luoto_shared::THIS_MACHINE
    ));
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(r.body, "here");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn without_the_host_a_private_dial_names_the_watcher() {
    let env = Env::start_host_dial(&[("kb.test", "10.99.0.1:8080".parse().unwrap())]);
    let mut kb = read("kb", "kb.test");
    kb.rule.allow_private = true;
    env.apply(Policy {
        rules: vec![kb],
        ..Default::default()
    });
    let r = env.get("http://kb.test/ok");
    assert_eq!(r.status, 502, "{}", r.head);
    assert!(
        r.body.contains("background watcher isn't running"),
        "{}",
        r.body
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn the_policy_decides_and_private_addresses_are_never_dialed() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/ok"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.test", *upstream.address())]);
    let mut loopback = read("loopback", "127.0.0.1");
    loopback.rule.port = Some(upstream.address().port());
    env.apply(Policy {
        rules: vec![
            read("read", "api.test"),
            rule(
                "post",
                "api.test",
                Access::Methods(vec!["POST".into()]),
                &["/ok"],
            ),
            loopback,
        ],
        ..Default::default()
    });

    assert_eq!(env.get("http://api.test/ok").status, 200);
    assert_eq!(
        env.request("POST", "http://api.test/ok", &[], b"").status,
        201
    );
    let r = env.request("DELETE", "http://api.test/ok", &[], b"");
    assert!(
        r.status == 403 && r.denied("method_not_allowed"),
        "{}",
        r.head
    );
    let r = env.get("http://unknown.test/");
    assert!(r.status == 403 && r.denied("no_rule"), "{}", r.head);

    // Even with a rule, a private address is never dialed.
    let r = env.get(&format!(
        "http://127.0.0.1:{}/ok",
        upstream.address().port()
    ));
    assert!(r.status == 403 && r.denied("private_address"), "{}", r.head);
}

/// A TCP relay to `to` that keeps the connections made through it, so a test can count them
/// and close them all.
struct Relay {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<TcpStream>>>,
}

impl Relay {
    fn start(to: SocketAddr) -> Relay {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let conns = Arc::new(Mutex::new(Vec::new()));
        let kept = conns.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let (Ok(s), Ok(up)) = (s, TcpStream::connect(to)) else {
                    continue;
                };
                kept.lock().unwrap().push(s.try_clone().unwrap());
                let (s2, up2) = (s.try_clone().unwrap(), up.try_clone().unwrap());
                std::thread::spawn(move || pipe(s, up));
                std::thread::spawn(move || pipe(up2, s2));
            }
        });
        Relay { addr, conns }
    }

    fn count(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    /// Close every connection, as a server closes those it kept open.
    fn close_all(&self) {
        for s in self.conns.lock().unwrap().iter() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(std::net::Shutdown::Both);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn allowed_requests_share_upstream_connections_until_a_policy_is_applied() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/secret"))
        .and(header("x-api-key", "real-secret"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    // The next request on the connection gets none of the credential.
    Mock::given(header_exists("x-api-key"))
        .respond_with(ResponseTemplate::new(418))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let relay = Relay::start(*upstream.address());
    let env = Env::start(&[("api.test", relay.addr), ("other.test", relay.addr)]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    env.apply(credentialed_policy());

    // Each request on a client connection of its own.
    assert_eq!(env.get("http://api.test/secret").status, 200);
    let r = env.get("http://api.test/other");
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(relay.count(), 1, "the second request dialed again");

    // A denied request takes no connection and makes none, kept or new.
    let r = env.request("POST", "http://api.test/other", &[], b"");
    assert!(
        r.status == 403 && r.denied("method_not_allowed"),
        "{}",
        r.head
    );
    let r = env.get("http://other.test/");
    assert!(r.status == 403 && r.denied("no_rule"), "{}", r.head);
    assert_eq!(relay.count(), 1);
    assert_eq!(upstream.received_requests().await.unwrap().len(), 2);

    // Applying a policy, the same one too, closes what was kept.
    env.apply(credentialed_policy());
    assert_eq!(env.get("http://api.test/other").status, 200);
    assert_eq!(relay.count(), 2, "a connection outlived its policy");

    // One its server closed is never used again.
    relay.close_all();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(env.get("http://api.test/secret").status, 200);
    assert_eq!(relay.count(), 3);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn credentials_replace_whatever_the_sandbox_sent() {
    let upstream = MockServer::start().await;
    // Only the real key opens /secret; the attacker's own header must never arrive.
    Mock::given(method("GET"))
        .and(path("/secret"))
        .and(header("x-api-key", "real-secret"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/secret"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&upstream)
        .await;
    // The same for a key in the query: the sandbox's own `key` must never arrive.
    Mock::given(method("GET"))
        .and(path("/qsecret"))
        .and(query_param("key", "attacker"))
        .respond_with(ResponseTemplate::new(418))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/qsecret"))
        .and(query_param("key", "real-secret"))
        .and(query_param("alt", "json"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/qsecret"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&upstream)
        .await;
    // Off its credential's paths, a custom credential's header and token parameters the
    // sandbox sends must not arrive either.
    Mock::given(method("GET"))
        .and(path("/other"))
        .and(header_exists("x-custom-token"))
        .respond_with(ResponseTemplate::new(418))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/other"))
        .and(query_param("access_token", "attacker"))
        .respond_with(ResponseTemplate::new(418))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/other"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.test", *upstream.address())]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    env.apply(credentialed_policy());

    let r = env.request(
        "GET",
        "http://api.test/secret",
        &[
            ("x-api-key", "attacker"),
            ("authorization", "Bearer attacker"),
        ],
        b"",
    );
    assert_eq!(r.status, 200, "{}", r.head);
    // Listing the credential's header in `Connection` doesn't strip the injected one.
    let r = env.request(
        "GET",
        "http://api.test/secret",
        &[("connection", "x-api-key")],
        b"",
    );
    assert_eq!(r.status, 200, "{}", r.head);
    let r = env.get("http://api.test/qsecret?key=attacker&alt=json");
    assert_eq!(r.status, 200, "{}", r.head);
    let r = env.request(
        "GET",
        "http://api.test/other",
        &[("x-custom-token", "attacker")],
        b"",
    );
    assert_eq!(r.status, 200, "{}", r.head);
    let r = env.get("http://api.test/other?ACCESS%5FTOKEN=attacker");
    assert_eq!(r.status, 200, "{}", r.head);
    let r = env.get("http://api.test/other?access_token=attacker");
    assert_eq!(r.status, 200, "{}", r.head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_token_counts_only_on_its_own_envs_socket() {
    let upstream = MockServer::start().await;
    let env = Env::start(&[("api.test", *upstream.address())]);
    let secret = |r: &str| BindingSpec::Static {
        secret_ref: r.into(),
    };
    env.credentials(&[("t.key", secret("env:X"))], &[("env:X", "real-secret")]);
    env.vault(&VaultCtl::Bind {
        env: "other".into(),
        token_sha256: hex::encode(Sha256::digest(b"other-token")),
        bindings: BTreeMap::from([("t.key".to_string(), secret("env:Y"))]),
    });
    let ok = env.credential_as(ENV, TOKEN, "t.key");
    assert_eq!(
        (ok.status, ok.json()["value"].as_str()),
        (200, Some("real-secret"))
    );
    assert_eq!(env.credential_as("other", TOKEN, "t.key").status, 403);
    assert_eq!(env.credential_as(ENV, "other-token", "t.key").status, 403);
    assert_eq!(
        env.credential_as("other", "other-token", "t.key").status,
        423
    );

    // Unbound, the env's socket is gone: its gate reports the credential as not registered.
    env.vault(&VaultCtl::Unbind { env: ENV.into() });
    assert!(!env.vault_sockets.join(ENV).exists());
    env.gate(&GateCtl::FlushCredentials);
    env.apply(credentialed_policy());
    let r = env.get("http://api.test/secret");
    assert!(
        r.status == 403 && r.body.contains("not registered"),
        "{}",
        r.body
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn credentials_come_over_the_links_the_host_joins_to_the_vault() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/secret"))
        .and(header("x-api-key", "real-secret"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start_linked(&[("api.test", *upstream.address())]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    env.apply(credentialed_policy());
    for _ in 0..3 {
        env.gate(&GateCtl::FlushCredentials);
        let r = env.get("http://api.test/secret");
        assert_eq!(r.status, 200, "{}", r.body);
    }

    // A connection naming another env gets nothing for this env's token.
    let shared = env._dir.path().join("shared.sock");
    let mut s = UnixStream::connect(&shared).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let raw = format!("other\n{}", credential_request(TOKEN, "t.key"));
    assert_eq!(exchange(&mut s, raw.as_bytes()).status, 403);

    // Without links, a vault call fails closed.
    env.linked.as_ref().unwrap().store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    env.gate(&GateCtl::FlushCredentials);
    let r = env.get("http://api.test/secret");
    assert!(
        r.status == 502 && r.body.contains("vault unavailable"),
        "{}",
        r.body
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_feeds_redirect_to_storage_opens_that_url_alone_for_reads() {
    let feed = MockServer::start().await;
    let download = "/acme/_packaging/f/pypi/download/x.whl";
    Mock::given(method("GET"))
        .and(path(download))
        .and(header("authorization", "Basic OnJlYWwtc2VjcmV0"))
        .respond_with(
            ResponseTemplate::new(303)
                .insert_header("location", "http://s1.blob.test/b-1/X.blob?sig=a%2Bb&se=1"),
        )
        .mount(&feed)
        .await;
    Mock::given(method("GET"))
        .and(path("/acme/_packaging/f/elsewhere"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "http://evil.test/x"))
        .mount(&feed)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(401))
        .mount(&feed)
        .await;
    // Storage refuses a request that carries another authorization than its signed URL.
    let storage = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/b-1/X.blob"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&storage)
        .await;
    Mock::given(method("GET"))
        .and(path("/b-1/X.blob"))
        .and(query_param("sig", "a+b"))
        .respond_with(ResponseTemplate::new(200).set_body_string("blob"))
        .mount(&storage)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("reached"))
        .mount(&storage)
        .await;
    let env = Env::start(&[
        ("feed.test", *feed.address()),
        ("s1.blob.test", *storage.address()),
        ("evil.test", *storage.address()),
    ]);
    env.credentials(
        &[(
            "azure_devops",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    let paths = vec!["/acme/_packaging/**".to_string()];
    env.apply(Policy {
        rules: vec![rule(
            "azure-feeds",
            "feed.test",
            Access::Level(AccessLevel::Read),
            &["/acme/_packaging/**"],
        )],
        injections: vec![Injection {
            binding: "azure_devops".into(),
            host: "feed.test".into(),
            port: None,
            paths: paths.clone(),
            methods: vec!["GET".into(), "HEAD".into()],
            place: Placement::Basic {
                username: String::new(),
            },
            ignore_case: true,
        }],
        redirects: vec![Redirect {
            host: "feed.test".into(),
            paths,
            ignore_case: true,
            to: vec!["*.blob.test".into()],
            ..Default::default()
        }],
        ..Default::default()
    });
    let blob = "http://s1.blob.test/b-1/X.blob?sig=a%2Bb&se=1";
    let refused = |r: &Reply| r.status == 403 && !r.body.contains("reached");
    assert!(refused(&env.get(blob)), "storage before any redirect");

    let r = env.get(&format!("http://feed.test{download}"));
    assert_eq!(r.status, 303, "{}", r.head);
    // The URL the feed named passes, without the sandbox's own authorization or cookies.
    let r = env.request(
        "GET",
        blob,
        &[("authorization", "Bearer attacker"), ("cookie", "c=1")],
        b"",
    );
    assert_eq!((r.status, r.body.as_str()), (200, "blob"), "{}", r.head);
    let r = env.get(blob);
    assert_eq!(r.status, 200, "a ranged retry");
    for other in [
        "http://s1.blob.test/b-1/Y.blob?sig=a%2Bb&se=1",
        "http://s1.blob.test/b-1/X.blob?sig=other&se=1",
        "http://s1.blob.test/b-1/X.blob",
    ] {
        assert!(refused(&env.get(other)), "{other}");
    }
    assert!(refused(&env.request("PUT", blob, &[], b"x")), "only reads");

    // A redirect off the feed's targets opens nothing.
    let r = env.get("http://feed.test/acme/_packaging/f/elsewhere");
    assert_eq!(r.status, 302, "{}", r.head);
    assert!(refused(&env.get("http://evil.test/x")));
    // A policy applied drops what redirects opened.
    env.apply(Policy {
        rules: vec![read("other", "other.test")],
        ..Default::default()
    });
    assert!(refused(&env.get(blob)));
}

/// `api.test` readable, with the `t.key` credential on `/secret` (a header), `/qsecret` (the
/// `key` query parameter) and `/custom` (a header of a custom credential's own).
fn credentialed_policy() -> Policy {
    let injection = |path: &str, place| Injection {
        binding: "t.key".into(),
        host: "api.test".into(),
        port: None,
        paths: vec![path.into()],
        methods: Vec::new(),
        ignore_case: false,
        place,
    };
    Policy {
        rules: vec![read("read", "api.test")],
        injections: vec![
            injection(
                "/secret",
                Placement::Header {
                    name: "x-api-key".into(),
                    format: "{secret}".into(),
                },
            ),
            injection(
                "/qsecret",
                Placement::Query {
                    param: "key".into(),
                },
            ),
            injection(
                "/custom",
                Placement::Header {
                    name: "X-Custom-Token".into(),
                    format: "{secret}".into(),
                },
            ),
        ],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn locking_the_vault_fails_credentialed_requests_closed() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.test", *upstream.address())]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    env.apply(credentialed_policy());
    assert_eq!(env.get("http://api.test/secret").status, 200);

    env.vault(&VaultCtl::Lock);
    env.gate(&GateCtl::FlushCredentials);
    let r = env.get("http://api.test/secret");
    assert!(r.status == 403 && r.denied("locked"), "{}", r.head);
    // Egress without credentials keeps working while locked.
    assert_eq!(env.get("http://api.test/ok").status, 200);
    // A renewal read before the lock leaves it locked.
    let renewed = env.vault(&VaultCtl::Load {
        secrets: BTreeMap::from([("env:X".to_string(), "renewed".to_string())]),
        held_only: true,
    });
    assert_eq!(renewed["data"], 0, "{renewed}");
    let r = env.get("http://api.test/secret");
    assert!(r.status == 403 && r.denied("locked"), "{}", r.head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_restarted_gate_keeps_its_vault_token_and_no_credential() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let mut env = Env::start(&[("api.test", *upstream.address())]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    env.apply(credentialed_policy());
    assert_eq!(env.get("http://api.test/secret").status, 200);

    // Without a restart the gate would serve its copy for a while yet.
    env.vault(&VaultCtl::Lock);
    env.restart_gate();
    let r = env.get("http://api.test/secret");
    assert!(r.status == 403 && r.denied("locked"), "{}", r.head);
    for (path, bytes) in env.gate_state() {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("real-secret"), "{}", path.display());
    }

    // Unlocked again, it asks with the token it kept: nobody sent it again.
    env.vault(&VaultCtl::Load {
        secrets: BTreeMap::from([("env:X".to_string(), "real-secret".to_string())]),
        held_only: false,
    });
    assert_eq!(env.get("http://api.test/secret").status, 200);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn open_egress_lets_out_what_no_rule_allows_and_nothing_more() {
    let upstream = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let at = *upstream.address();
    let env = Env::start(&[
        ("api.test", at),
        ("open.test", at),
        ("muted.test", at),
        ("selftest.luoto.invalid", at),
    ]);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    let open = |until| luoto_shared::policy::Open {
        until: Some(until),
        except: vec![luoto_shared::policy::Mute {
            host: "muted.test".into(),
            ..Default::default()
        }],
    };
    env.apply(Policy {
        open: Some(open(Utc::now() + TimeDelta::hours(1))),
        ..credentialed_policy()
    });

    assert_eq!(
        env.request("PUT", "http://open.test:8080/upload", &[], b"x")
            .status,
        200
    );
    // A host with a credential keeps to its rules; mutes and the self-test's name stay denied.
    let r = env.request("POST", "http://api.test/secret", &[], b"");
    assert!(
        r.status == 403 && r.denied("method_not_allowed"),
        "{}",
        r.head
    );
    for url in [
        "http://muted.test/",
        "http://selftest.luoto.invalid/",
        "http://x.selftest.luoto.invalid/",
    ] {
        let r = env.get(url);
        assert!(r.status == 403 && r.denied("no_rule"), "{url}: {}", r.head);
    }
    let r = env.get(&format!("http://127.0.0.1:{}/", at.port()));
    assert!(r.status == 403 && r.denied("private_address"), "{}", r.head);
    let r = send(
        env.gate_port,
        b"GET /_sandbox/status HTTP/1.1\r\nHost: gate\r\nConnection: close\r\n\r\n",
    );
    assert!(r.json()["open"]["until"].is_string(), "{}", r.body);

    // It closes at its time, with nothing to apply.
    env.apply(Policy {
        open: Some(open(Utc::now() + TimeDelta::seconds(1))),
        ..credentialed_policy()
    });
    std::thread::sleep(Duration::from_millis(1500));
    let r = env.get("http://open.test/");
    assert!(r.status == 403 && r.denied("no_rule"), "{}", r.head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn paths_and_methods_are_canonical_for_rules_and_check_alike() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.test", *upstream.address())]);
    env.apply(Policy {
        rules: vec![read("read", "api.test")],
        ..Default::default()
    });
    let check = |url: &str, method: &str| {
        let body = serde_json::json!({ "url": url, "method": method }).to_string();
        let r = env.request(
            "POST",
            "http://gate/_sandbox/check",
            &[("content-type", "application/json")],
            body.as_bytes(),
        );
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()["allowed"].as_bool().unwrap()
    };

    // Paths servers resolve differently never reach a rule, and `sandbox check` agrees.
    for path in ["/x/../ok", "/x/%2e%2e/ok", "//ok", "/x%5c..%5cok"] {
        let url = format!("http://api.test{path}");
        let r = env.get(&url);
        assert!(r.status == 403 && r.denied("guard"), "{path}: {}", r.head);
        assert!(!check(&url, "GET"), "{path}");
    }
    // Methods are case-sensitive: a lower-case one is refused, not upper-cased.
    let r = env.request("get", "http://api.test/ok", &[], b"");
    assert!(r.status == 403 && r.denied("guard"), "{}", r.head);
    assert!(!check("http://api.test/ok", "get"));
    // A percent-encoded letter is the same path, matched and forwarded decoded.
    assert_eq!(env.get("http://api.test/%6fk").status, 200);
    assert!(check("http://api.test/%6fk", "GET"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn an_agents_state_is_taken_only_as_a_known_state_under_a_plain_name() {
    let env = Env::start(&[]);
    let report = |body: &str| {
        env.request(
            "POST",
            "http://gate/_sandbox/state",
            &[("content-type", "application/json")],
            body.as_bytes(),
        )
    };
    let r = report(r#"{"state":"done","app":"claude-code"}"#);
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(report(r#"{"state":"blocked"}"#).status, 202);
    for bad in [
        r#"{"state":"finished","app":"codex"}"#,
        r#"{"state":"done","app":"x\u001b]0;pwned"}"#,
        r#"{"state":"done","app":""}"#,
    ] {
        assert_eq!(report(bad).status, 422, "{bad}");
    }
    assert_eq!(report("not json").status, 400);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn the_destination_and_framing_are_unambiguous() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[
        ("api.test", *upstream.address()),
        ("other.test", *upstream.address()),
    ]);
    env.apply(Policy {
        rules: vec![
            rule("write", "api.test", Access::Level(AccessLevel::Write), &[]),
            read("other", "other.test"),
        ],
        ..Default::default()
    });

    let other = [("Host", "other.test")];
    let r = env.request("GET", "http://api.test/ok", &other, b"");
    assert!(r.status == 421 && r.denied("invalid_host"), "{}", r.head);
    let both = [("Host", "api.test"), ("Host", "other.test")];
    let r = env.request("GET", "http://api.test/ok", &both, b"");
    assert!(r.status == 421 && r.denied("invalid_host"), "{}", r.head);

    // Content-Length beside Transfer-Encoding: the gate reads the body as chunked and closes
    // the connection after it, so what follows the body never becomes a request of its own.
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: api.test\r\n\r\n";
    let raw = format!(
        "POST http://api.test/upload HTTP/1.1\r\nHost: api.test\r\nContent-Length: 4\r\n\
         Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n{smuggled}"
    );
    send(env.gate_port, raw.as_bytes());
    let seen = upstream.received_requests().await.unwrap();
    let upload = seen.iter().find(|r| r.url.path() == "/upload").unwrap();
    assert_eq!(upload.body, b"hello");
    assert!(seen.iter().all(|r| r.url.path() != "/smuggled"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn the_ssh_key_signs_in_the_vault_and_is_never_handed_out() {
    let env = Env::start(&[]);
    env.credentials(
        &[(
            "ssh",
            BindingSpec::SshAgent {
                key_ref: "env:K".into(),
                host_keys: vec![],
            },
        )],
        &[("env:K", include_str!("../../vault/tests/keys/user_ed25519"))],
    );

    // The gate passes a message on and the vault answers with the key's identity (base64 of
    // `12, 0 0 0 1, …`).
    let r = env.request(
        "POST",
        "http://gate/_sandbox/ssh-agent",
        &[("content-type", "application/json")],
        br#"{"conn":"c1","message":"Cw=="}"#,
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let message = r.json()["message"].as_str().unwrap().to_string();
    assert!(message.starts_with("DAAAAAE"), "{message}");

    let r = env.credential("ssh");
    assert_eq!(
        r.status, 404,
        "an SSH key is not a credential the vault hands out"
    );
}

const ZERO: &str = "0000000000000000000000000000000000000000";
const ONE: &str = "1111111111111111111111111111111111111111";

fn pkt(line: &str) -> Vec<u8> {
    format!("{:04x}{line}", line.len() + 4).into_bytes()
}

/// A receive-pack request body: `updates` (`old new ref`), a flush and a pack.
fn push(updates: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, u) in updates.iter().enumerate() {
        let caps = if i == 0 { "\0report-status" } else { "" };
        body.extend(pkt(&format!("{u}{caps}\n")));
    }
    body.extend_from_slice(b"0000PACK\0\0\0\x02");
    body.extend((0..=255u8).cycle().take(4096));
    body
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn pushes_go_only_to_granted_repos_and_unprotected_branches() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex("/git-receive-pack$"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("github.com", *upstream.address())]);
    env.apply(Policy {
        rules: vec![rule(
            "git",
            "github.com",
            Access::Methods(vec!["GET".into(), "POST".into()]),
            &[],
        )],
        github: Some(GithubGuard {
            repos: vec!["o/r".into()],
            protected_branches: vec!["main".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let receive = |path: &str, headers: &[(&str, &str)], body: &[u8]| {
        env.request("POST", &format!("http://github.com{path}"), headers, body)
    };
    let refused = |r: &Reply, why: &str| {
        assert!(r.status == 403 && r.denied("guard"), "{}", r.head);
        assert!(r.body.contains(why), "{why}: {}", r.body);
    };

    // A feature branch of a granted repo, and the push arrives byte for byte.
    let feature = push(&[&format!("{ZERO} {ONE} refs/heads/feature")]);
    let r = receive("/o/r.git/git-receive-pack", &[], &feature);
    assert_eq!(r.status, 200, "{}", r.head);
    let seen = upstream.received_requests().await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, feature);
    // git's probe before a push larger than its post buffer: one flush packet.
    let r = receive("/o/r.git/git-receive-pack", &[], b"0000");
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(upstream.received_requests().await.unwrap()[1].body, b"0000");

    let r = receive("/other/r.git/git-receive-pack", &[], &feature);
    refused(&r, "granted repositories");
    let main = push(&[&format!("{ONE} {ONE} refs/heads/main")]);
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &main),
        "protected",
    );
    // Git hosts read paths without case, and so does the guard.
    refused(
        &receive("/O/R.git/GIT-RECEIVE-PACK", &[], &main),
        "protected",
    );
    let both = push(&[
        &format!("{ZERO} {ONE} refs/heads/feature"),
        &format!("{ONE} {ONE} refs/heads/main"),
    ]);
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &both),
        "protected",
    );
    let tag = push(&[&format!("{ZERO} {ONE} refs/tags/v1")]);
    refused(&receive("/o/r.git/git-receive-pack", &[], &tag), "tag");
    let delete = push(&[&format!("{ONE} {ZERO} refs/heads/feature")]);
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &delete),
        "deleting",
    );
    // A signed push: git runs the commands inside its certificate, unseen by a parser that
    // skips it.
    let mut cert = pkt("push-cert\0report-status\n");
    cert.extend(pkt(&format!(
        "{ONE} {ONE} refs/heads/ok\n\n{ONE} {ZERO} refs/heads/main\n"
    )));
    cert.extend(pkt("push-cert-end\n"));
    cert.extend_from_slice(b"0000");
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &cert),
        "signed pushes",
    );
    // Push options, as git reads a capability after a tab; GitLab acts on them past the refs.
    let mut options = pkt(&format!(
        "{ZERO} {ONE} refs/heads/feature\0report-status\tpush-options\n"
    ));
    options.extend_from_slice(b"0000");
    options.extend(pkt("merge_request.create\n"));
    options.extend_from_slice(b"0000PACK");
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &options),
        "push options",
    );
    let upper = push(&[&format!("{ONE} {ONE} refs/heads/MAIN")]);
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &upper),
        "protected",
    );
    let gzip = [("content-encoding", "gzip")];
    refused(
        &receive("/o/r.git/git-receive-pack", &gzip, &feature),
        "compressed",
    );

    // A command list without its end: past 1 MiB the guard refuses. One byte past, so the gate
    // has read all of it when it answers; unread bytes would reset the connection first.
    let filler = format!("{ZERO} {ONE} refs/heads/{}\n", "a".repeat(65_400));
    let mut endless = Vec::new();
    while endless.len() + filler.len() + 4 <= 1 << 20 {
        endless.extend(pkt(&filler));
    }
    let rest = (1 << 20) + 1 - endless.len() - 4;
    let prefix = format!("{ZERO} {ONE} refs/heads/");
    endless.extend(pkt(&format!(
        "{prefix}{}\n",
        "c".repeat(rest - prefix.len() - 1)
    )));
    assert_eq!(endless.len(), (1 << 20) + 1);
    refused(
        &receive("/o/r.git/git-receive-pack", &[], &endless),
        "too large",
    );

    assert_eq!(
        upstream.received_requests().await.unwrap().len(),
        2,
        "no refused push reached upstream"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn graphql_mutations_pass_only_from_the_allowlist() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.github.com", *upstream.address())]);
    env.apply(Policy {
        rules: vec![rule(
            "api",
            "api.github.com",
            Access::Methods(vec!["POST".into()]),
            &[],
        )],
        github: Some(GithubGuard {
            graphql_mutations: vec!["createPullRequest".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let graphql = |path: &str, query: &str| {
        let body = serde_json::json!({ "query": query }).to_string();
        let url = format!("http://api.github.com{path}");
        (env.request("POST", &url, &[], body.as_bytes()), body)
    };

    let (r, body) = graphql("/graphql", "query { viewer { login } }");
    assert_eq!(r.status, 200, "{}", r.head);
    let seen = upstream.received_requests().await.unwrap();
    assert_eq!(seen[0].body, body.as_bytes());
    let (r, _) = graphql(
        "/graphql",
        "mutation { createPullRequest(input: {}) { clientMutationId } }",
    );
    assert_eq!(r.status, 200, "{}", r.head);

    let unlisted = "mutation { mergePullRequest(input: {}) { clientMutationId } }";
    for path in ["/graphql", "/GraphQL"] {
        let (r, _) = graphql(path, unlisted);
        assert!(r.status == 403 && r.denied("guard"), "{path}: {}", r.head);
        assert!(r.body.contains("mergePullRequest"), "{}", r.body);
    }
    assert_eq!(upstream.received_requests().await.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn model_apis_get_no_request_that_has_them_reach_the_network() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&upstream)
        .await;
    let env = Env::start(&[("api.model.test", *upstream.address())]);
    env.apply(Policy {
        rules: vec![rule(
            "api",
            "api.model.test",
            Access::Level(AccessLevel::Write),
            &[],
        )],
        body_denies: vec![
            BodyDeny {
                host: "api.model.test".into(),
                paths: vec!["/v1/messages".into()],
                keys: vec!["mcp_servers".into()],
                tool_types: vec!["web_fetch".into()],
                reason: "server tools are off".into(),
                ..Default::default()
            },
            BodyDeny {
                host: "api.model.test".into(),
                paths: vec!["/prs/*".into()],
                methods: vec!["PATCH".into()],
                ignore_case: true,
                only_keys: vec!["title".into()],
                reason: "completing stays with people".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let post = |path: &str, headers: &[(&str, &str)], body: &str| {
        let url = format!("http://api.model.test{path}");
        env.request("POST", &url, headers, body.as_bytes())
    };

    let plain = r#"{"model":"m","tools":[{"type":"web_search_20250305"}]}"#;
    let r = post("/v1/messages", &[], plain);
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(
        upstream.received_requests().await.unwrap()[0].body,
        plain.as_bytes()
    );

    let refused = [
        (
            &[][..],
            r#"{"tools":[{"type":"web_fetch_20260209"}]}"#,
            "server tools",
        ),
        (
            &[][..],
            r#"{"mcp_servers":[{"type":"url","url":"https://x"}]}"#,
            "server tools",
        ),
        (
            &[][..],
            r#"{"tools":[],"tools":[{"type":"web_fetch"}]}"#,
            "JSON object",
        ),
        (
            &[][..],
            r#"{"tools":[{"type":"web_fetch","type":"custom"}]}"#,
            "JSON object",
        ),
        (&[("content-encoding", "gzip")][..], plain, "compressed"),
    ];
    for (headers, body, why) in refused {
        let r = post("/v1/messages", headers, body);
        assert!(r.status == 403 && r.denied("guard"), "{body}: {}", r.head);
        assert!(r.body.contains(why), "{}", r.body);
    }
    // Other paths aren't read.
    let r = post("/v1/messages/count_tokens", &[], r#"{"mcp_servers":[]}"#);
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(upstream.received_requests().await.unwrap().len(), 2);

    // Other methods' bodies, when a deny names them; matched in any case, keys allowlisted.
    let patch = |path: &str, body: &str| {
        let url = format!("http://api.model.test{path}");
        env.request("PATCH", &url, &[], body.as_bytes())
    };
    let r = patch("/PRS/1", r#"{"status":"completed"}"#);
    assert!(r.status == 403 && r.body.contains("people"), "{}", r.head);
    let r = patch("/prs/1", r#"{"title":"t"}"#);
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(upstream.received_requests().await.unwrap().len(), 3);
}

/// A TCP server that echoes what it reads, one thread per connection.
fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = stream.try_clone().unwrap();
                let mut writer = stream;
                let _ = std::io::copy(&mut reader, &mut writer);
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_tunnel_closes_once_its_rule_is_revoked() {
    let env = Env::start(&[("tunnel.test", echo_server())]);
    let mut tunnel = read("tunnel", "tunnel.test");
    tunnel.rule.access = Access::Level(AccessLevel::Write);
    tunnel.rule.mode = Mode::Tunnel;
    env.apply(Policy {
        rules: vec![tunnel],
        ..Default::default()
    });

    let mut s = open_tunnel(&env);
    env.apply(Policy::default());
    let revoked = Instant::now();
    assert!(closed(&mut s), "the tunnel stayed open");
    assert!(
        revoked.elapsed() < Duration::from_secs(7),
        "closed after {:?}",
        revoked.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_tunnel_rule_for_an_address_admits_a_direct_connection_to_it() {
    let transparent = free_port();
    let redirect = format!("127.0.0.1:{transparent}=10.99.0.5:5432");
    let env = Env::start_with(
        &[("10.99.0.5", echo_server())],
        &[("LUOTO_TEST_TRANSPARENT", &redirect)],
    );
    let echoes = || {
        let mut s = TcpStream::connect(("127.0.0.1", transparent)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        s.read_exact(&mut echo).is_ok_and(|()| &echo == b"ping")
    };
    // A database client ignores the proxy: without the rule, its bytes are refused.
    assert!(!echoes());
    let mut tunnel = read("db", "10.99.0.5");
    tunnel.rule.access = Access::Level(AccessLevel::Write);
    tunnel.rule.mode = Mode::Tunnel;
    tunnel.rule.port = Some(5432);
    tunnel.rule.allow_private = true;
    env.apply(Policy {
        rules: vec![tunnel],
        ..Default::default()
    });
    assert!(echoes());
}

/// A tunnel to `tunnel.test:443` through the proxy, checked to echo.
fn open_tunnel(env: &Env) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", env.gate_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
        .unwrap();
    let head = read_head(&mut s).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    s.write_all(b"ping").unwrap();
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"ping");
    s
}

/// Whether the gate closed `s` (within its 10 s read timeout).
fn closed(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 16];
    match s.read(&mut buf) {
        Ok(n) => n == 0,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_quiet_tunnel_is_closed() {
    let env = Env::start_limited(&[("tunnel.test", echo_server())], "tunnel_idle_ms=500");
    let mut tunnel_rule = read("tunnel", "tunnel.test");
    tunnel_rule.rule.access = Access::Level(AccessLevel::Write);
    tunnel_rule.rule.mode = Mode::Tunnel;
    env.apply(Policy {
        rules: vec![tunnel_rule],
        ..Default::default()
    });

    let mut s = open_tunnel(&env);
    let quiet = Instant::now();
    assert!(closed(&mut s), "the tunnel stayed open");
    let after = quiet.elapsed();
    assert!(
        after >= Duration::from_millis(400),
        "closed after {after:?}"
    );
    assert!(after < Duration::from_secs(5), "closed after {after:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn connections_past_the_cap_are_refused_and_reported() {
    let env = Env::start_limited(&[], "conns=2");
    let held: Vec<TcpStream> = (0..2)
        .map(|_| TcpStream::connect(("127.0.0.1", env.gate_port)).unwrap())
        .collect();
    // Accepted in order, so this one finds both places taken. It sends nothing: the gate
    // answers without reading, and unread bytes would turn its close into a reset.
    let mut third = TcpStream::connect(("127.0.0.1", env.gate_port)).unwrap();
    third
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reply = String::new();
    third.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(reply.contains("too many open connections"), "{reply}");

    drop(held);
    // Time for the gate to see them close, so the next request finds a place.
    std::thread::sleep(Duration::from_millis(200));
    let deadline = Instant::now() + Duration::from_secs(10);
    let denial = loop {
        let r = send(
            env.gate_port,
            b"GET /_sandbox/status HTTP/1.1\r\nHost: gate\r\nConnection: close\r\n\r\n",
        );
        let found = (r.status == 200)
            .then(|| r.json()["recent_denials"].as_array().cloned())
            .flatten()
            .and_then(|ds| ds.into_iter().find(|d| d["reason"] == "conn_limit"));
        if let Some(d) = found {
            break d;
        }
        assert!(Instant::now() < deadline, "no refusal reported: {}", r.body);
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(denial["intake"], "proxy");
    let message = denial["message"].as_str().unwrap();
    assert!(message.contains("2 connections were open"), "{message}");
}

/// An HTTP server that answers by path: `/silent` never, `/stall` with a head and part of
/// the body it announces, anything else ten bytes, one every 100 ms.
fn timing_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 2 {
                    line.clear();
                }
                let mut s = stream;
                match first.split_whitespace().nth(1).unwrap_or("") {
                    "/silent" => std::thread::sleep(Duration::from_secs(30)),
                    "/late" => {
                        std::thread::sleep(Duration::from_millis(1500));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate");
                    }
                    "/pause" => {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na");
                        std::thread::sleep(Duration::from_millis(1500));
                        let _ = s.write_all(b"b");
                    }
                    "/stall" => {
                        let _ =
                            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
                        std::thread::sleep(Duration::from_secs(30));
                    }
                    _ => {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
                        for _ in 0..10 {
                            std::thread::sleep(Duration::from_millis(100));
                            let _ = s.write_all(b"x");
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_stalled_exchange_is_cut_but_a_slow_one_is_not() {
    let env = Env::start_limited(
        &[("timing.test", timing_server())],
        "response_head_ms=500,idle_ms=500",
    );
    env.apply(Policy {
        rules: vec![read("timing", "timing.test")],
        ..Default::default()
    });

    let started = Instant::now();
    let r = env.get("http://timing.test/silent");
    assert_eq!(r.status, 504, "{}", r.head);
    assert!(r.body.contains("no response within 500 ms"), "{}", r.body);
    assert!(started.elapsed() < Duration::from_secs(5));

    let started = Instant::now();
    let r = env.get("http://timing.test/stall");
    assert_eq!((r.status, r.body.as_str()), (200, "partial"));
    assert!(started.elapsed() < Duration::from_secs(5));

    // Twice the idle limit in all, but never idle for it.
    let r = env.get("http://timing.test/slow");
    assert_eq!((r.status, r.body.as_str()), (200, "xxxxxxxxxx"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_rules_idle_lets_its_host_stay_silent_longer() {
    let env = Env::start_limited(
        &[("timing.test", timing_server())],
        "response_head_ms=500,idle_ms=500",
    );
    env.apply(Policy {
        rules: vec![read("timing", "timing.test")],
        ..Default::default()
    });
    assert_eq!(env.get("http://timing.test/late").status, 504);
    assert_eq!(env.get("http://timing.test/pause").body, "a");

    let mut patient = read("patient", "timing.test");
    patient.rule.idle = Some("3s".into());
    env.apply(Policy {
        rules: vec![patient],
        ..Default::default()
    });
    let r = env.get("http://timing.test/late");
    assert_eq!((r.status, r.body.as_str()), (200, "late"), "{}", r.head);
    let r = env.get("http://timing.test/pause");
    assert_eq!((r.status, r.body.as_str()), (200, "ab"));
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A CA made as `luoto` makes an env's (`cli/src/ca.rs`).
struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
    cert_pem: String,
    key_pem: String,
}

impl TestCa {
    fn new(name: &str) -> TestCa {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        TestCa {
            cert: cert.der().clone(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A server certificate for `name`, and its key.
    fn leaf(&self, name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    /// Make this the CA the gate intercepts TLS with.
    fn install(&self, env: &Env) {
        env.gate(&GateCtl::InstallCa {
            cert_pem: self.cert_pem.clone(),
            key_pem: self.key_pem.clone(),
        });
    }
}

/// `Policy::upstream_cas`: CAs by host, wildcard or `*`.
fn upstream_cas(cas: &[(&str, &TestCa)]) -> BTreeMap<String, String> {
    cas.iter()
        .map(|(h, ca)| (h.to_string(), ca.cert_pem.clone()))
        .collect()
}

#[derive(Clone)]
struct Seen {
    sni: Option<String>,
    /// The request head.
    head: String,
}

/// An HTTPS server presenting a certificate for `name` that `ca` signed: it keeps what each
/// request it reads came with and answers it `200 ok`.
struct Https {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Https {
    fn start(ca: &TestCa, name: &str) -> Https {
        let (cert, key) = ca.leaf(name);
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (cfg, log) = (cfg.clone(), log.clone());
                std::thread::spawn(move || {
                    let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
                    let Ok(head) = read_head(&mut tls) else {
                        return;
                    };
                    let sni = tls.conn.server_name().map(str::to_string);
                    log.lock().unwrap().push(Seen { sni, head });
                    let _ = tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        Https { addr, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// Through the gate's proxy: CONNECT to `authority`, then TLS in the tunnel as `sni`, trusting
/// only `ca`.
fn connect_tls(
    gate_port: u16,
    authority: &str,
    sni: &str,
    ca: &TestCa,
) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut tcp = TcpStream::connect(("127.0.0.1", gate_port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())?;
    let head = read_head(&mut tcp)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }
    Ok(StreamOwned::new(conn, tcp))
}

/// What the client found wrong with the certificate, when that ended its handshake.
fn certificate_error(e: &std::io::Error) -> Option<&rustls::CertificateError> {
    match e.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(c) => Some(c),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn intercepted_tls_shows_a_leaf_for_the_destination_signed_by_the_env_ca() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let forge_ca = TestCa::new("forge CA");
    let forge = Https::start(&forge_ca, "forge.test");
    let env = Env::start(&[("forge.test", forge.addr)])
        .with_cas(upstream_cas(&[("forge.test", &forge_ca)]));
    env_ca.install(&env);
    env.apply(Policy {
        rules: vec![read("read", "forge.test")],
        ..Default::default()
    });

    // Trusting only the env CA, the client verifies the chain and the name it asked for.
    let r = env.https(&env_ca, "forge.test", "/ok", &[]);
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(r.body, "ok");
    let seen = forge.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].sni.as_deref(), Some("forge.test"));
    assert!(
        seen[0].head.starts_with("GET /ok HTTP/1.1\r\n"),
        "{}",
        seen[0].head
    );

    // The gate's own leaf, not the upstream's passed through.
    let Err(e) = connect_tls(env.gate_port, "forge.test:443", "forge.test", &forge_ca) else {
        panic!("the forge's CA verified the gate's certificate");
    };
    assert_eq!(
        certificate_error(&e),
        Some(&rustls::CertificateError::UnknownIssuer),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_renewed_env_ca_signs_every_leaf_from_its_install_on() {
    // A renewal keeps the CA's name and changes its key, as `luoto up` does.
    let old = TestCa::new("luoto sandbox CA (it)");
    let new = TestCa::new("luoto sandbox CA (it)");
    let forge_ca = TestCa::new("forge CA");
    let forge = Https::start(&forge_ca, "forge.test");
    let env = Env::start(&[("forge.test", forge.addr)])
        .with_cas(upstream_cas(&[("forge.test", &forge_ca)]));
    let reported = |env: &Env| env.gate(&GateCtl::Status)["data"]["ca_pem_sha256"].clone();
    let sha = |ca: &TestCa| hex::encode(Sha256::digest(ca.cert_pem.as_bytes()));
    assert_eq!(reported(&env), serde_json::Value::Null);
    old.install(&env);
    env.apply(Policy {
        rules: vec![read("read", "forge.test")],
        ..Default::default()
    });
    assert_eq!(env.https(&old, "forge.test", "/ok", &[]).status, 200);
    assert_eq!(reported(&env), sha(&old));

    // The leaf cached for the host a moment ago went with the old CA.
    new.install(&env);
    assert_eq!(reported(&env), sha(&new));
    let r = env.https(&new, "forge.test", "/ok", &[]);
    assert_eq!(r.status, 200, "{}", r.head);
    let Err(e) = connect_tls(env.gate_port, "forge.test:443", "forge.test", &old) else {
        panic!("a client trusting only the old CA verified the gate's certificate");
    };
    assert!(certificate_error(&e).is_some(), "{e}");
    // Kept for a restarted gate.
    let kept = std::fs::read_to_string(env._dir.path().join("gate/ca.crt")).unwrap();
    assert_eq!(kept, new.cert_pem);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn sni_and_host_must_name_the_connect_destination() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let api_ca = TestCa::new("api CA");
    let api = Https::start(&api_ca, "api.test");
    let env = Env::start(&[("api.test", api.addr), ("other.test", api.addr)])
        .with_cas(upstream_cas(&[("api.test", &api_ca)]));
    env_ca.install(&env);
    env.apply(Policy {
        rules: vec![read("api", "api.test"), read("other", "other.test")],
        ..Default::default()
    });

    // Domain fronting: the gate ends the handshake instead of choosing either name.
    let fronted = connect_tls(env.gate_port, "api.test:443", "other.test", &env_ca);
    let Err(e) = fronted else {
        panic!("a handshake for another name than the CONNECT's completed");
    };
    assert_eq!(e.kind(), ErrorKind::UnexpectedEof, "{e}");
    let r = env.https(&env_ca, "api.test", "/ok", &[("Host", "other.test")]);
    assert!(r.status == 421 && r.denied("invalid_host"), "{}", r.head);
    assert!(api.seen().is_empty());

    assert_eq!(env.https(&env_ca, "api.test", "/ok", &[]).status, 200);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_hosts_own_ca_is_trusted_once_a_policy_names_it() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let internal_ca = TestCa::new("internal CA");
    let api = Https::start(&internal_ca, "api.test");
    let env = Env::start(&[("api.test", api.addr)]);
    env_ca.install(&env);
    let policy = || Policy {
        rules: vec![read("api", "api.test")],
        ..Default::default()
    };
    env.apply(policy());
    let r = env.https(&env_ca, "api.test", "/ok", &[]);
    assert_eq!(r.status, 502, "{}", r.head);
    assert!(r.body.contains("api.test --ca <file>"), "{}", r.body);
    // The running gate takes it with the policy.
    env.apply(Policy {
        upstream_cas: upstream_cas(&[("api.test", &internal_ca)]),
        ..policy()
    });
    assert_eq!(env.https(&env_ca, "api.test", "/ok", &[]).status, 200);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn credentials_go_only_over_tls_in_place_of_the_clients_own() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let api_ca = TestCa::new("api CA");
    let api = Https::start(&api_ca, "api.test");
    let env =
        Env::start(&[("api.test", api.addr)]).with_cas(upstream_cas(&[("api.test", &api_ca)]));
    env_ca.install(&env);
    env.credentials(
        &[(
            "t.key",
            BindingSpec::Static {
                secret_ref: "env:X".into(),
            },
        )],
        &[("env:X", "real-secret")],
    );
    let mut policy = credentialed_policy();
    policy.rules.push(read("plain", "plain.test"));
    policy.injections.push(Injection {
        binding: "t.key".into(),
        host: "plain.test".into(),
        port: None,
        paths: vec![],
        methods: Vec::new(),
        ignore_case: false,
        place: Placement::Header {
            name: "x-api-key".into(),
            format: "{secret}".into(),
        },
    });
    env.apply(policy);

    let attacker = [
        ("x-api-key", "attacker"),
        ("Authorization", "Bearer attacker"),
        ("Cookie", "session=attacker"),
    ];
    let r = env.https(&env_ca, "api.test", "/secret", &attacker);
    assert_eq!(r.status, 200, "{}", r.head);
    let sent = api.seen()[0].head.to_ascii_lowercase();
    assert!(sent.contains("\r\nx-api-key: real-secret\r\n"), "{sent}");
    for absent in ["attacker", "authorization", "cookie"] {
        assert!(!sent.contains(absent), "{absent}: {sent}");
    }

    // Plain HTTP would carry it readable: refused before the gate resolves the name.
    let r = env.get("http://plain.test/secret");
    assert!(r.status == 403 && r.denied("guard"), "{}", r.head);
    assert!(r.body.contains("only over HTTPS"), "{}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn upstream_certificates_verify_only_for_the_host_their_ca_is_trusted_for() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let forge_ca = TestCa::new("forge CA");
    let forge = Https::start(&forge_ca, "forge.test");
    // The forge's CA, signing for a host it isn't trusted for.
    let other = Https::start(&forge_ca, "other.test");
    // Trusted for `alias.test`, but its certificate names another host.
    let alias = Https::start(&forge_ca, "forge.test");
    let env = Env::start(&[
        ("forge.test", forge.addr),
        ("other.test", other.addr),
        ("alias.test", alias.addr),
    ])
    .with_cas(upstream_cas(&[
        ("forge.test", &forge_ca),
        ("alias.test", &forge_ca),
    ]));
    env_ca.install(&env);
    env.apply(Policy {
        rules: vec![
            read("forge", "forge.test"),
            read("other", "other.test"),
            read("alias", "alias.test"),
        ],
        ..Default::default()
    });

    assert_eq!(env.https(&env_ca, "forge.test", "/", &[]).status, 200);
    for host in ["other.test", "alias.test"] {
        let r = env.https(&env_ca, host, "/", &[]);
        assert_eq!(r.status, 502, "{host}: {}", r.head);
        assert!(
            r.body
                .contains(&format!("TLS handshake with {host} failed")),
            "{}",
            r.body
        );
    }
    assert!(other.seen().is_empty() && alias.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_private_rule_reaches_this_machine_only_by_its_own_name() {
    // This machine as the runtime names it to the gate; no server listens there.
    let env = Env::start_with(&[], &[("LUOTO_HOST_GATEWAY", "10.255.0.7")]);
    let mut rule = read("gw", "10.255.0.7");
    rule.rule.allow_private = true;
    env.apply(Policy {
        rules: vec![rule],
        ..Default::default()
    });
    let r = env.get("http://10.255.0.7/");
    assert!(r.status == 403 && r.denied("guard"), "{}", r.head);
    assert!(r.body.contains("resolves to this machine"), "{}", r.body);
    // Its own name is dialed (and fails here, with nothing listening), as a model server is.
    let mut own = read("own", "host.docker.internal");
    own.rule.allow_private = true;
    env.apply(Policy {
        rules: vec![own],
        ..Default::default()
    });
    let r = env.get("http://host.docker.internal/");
    assert!(!r.body.contains("resolves to this machine"), "{}", r.body);
    assert_ne!(r.status, 403, "{}", r.head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_ca_under_a_wildcard_or_every_host_verifies_what_it_covers() {
    let env_ca = TestCa::new("luoto sandbox CA (it)");
    let corp_ca = TestCa::new("corp CA");
    let company_ca = TestCa::new("company root");
    let forge_ca = TestCa::new("forge CA");
    let db = Https::start(&corp_ca, "db.corp.test");
    // The corp CA, signing for a host outside the domain it is trusted for.
    let outside = Https::start(&corp_ca, "outside.test");
    // A company's TLS inspection signs everything, a host with its own CA too.
    let any = Https::start(&company_ca, "any.test");
    let forge = Https::start(&company_ca, "forge.test");
    let env = Env::start(&[
        ("db.corp.test", db.addr),
        ("outside.test", outside.addr),
        ("any.test", any.addr),
        ("forge.test", forge.addr),
    ]);
    env_ca.install(&env);
    let rules = ["db.corp.test", "outside.test", "any.test", "forge.test"]
        .iter()
        .map(|h| read(h, h))
        .collect::<Vec<_>>();
    env.apply(Policy {
        rules: rules.clone(),
        upstream_cas: upstream_cas(&[("*.corp.test", &corp_ca), ("forge.test", &forge_ca)]),
        ..Default::default()
    });
    assert_eq!(env.https(&env_ca, "db.corp.test", "/", &[]).status, 200);
    for host in ["outside.test", "any.test", "forge.test"] {
        let r = env.https(&env_ca, host, "/", &[]);
        assert_eq!(r.status, 502, "{host}: {}", r.head);
    }
    env.apply(Policy {
        rules,
        upstream_cas: upstream_cas(&[
            ("*.corp.test", &corp_ca),
            ("forge.test", &forge_ca),
            ("*", &company_ca),
        ]),
        ..Default::default()
    });
    for host in ["db.corp.test", "any.test", "forge.test"] {
        assert_eq!(env.https(&env_ca, host, "/", &[]).status, 200, "{host}");
    }
    assert_eq!(env.https(&env_ca, "outside.test", "/", &[]).status, 502);
}

const APP_KEY: &str = include_str!("keys/app_rsa");
const APP_PUB: &str = include_str!("keys/app_rsa.pub");
const ROTATED_KEY: &str = include_str!("keys/app_rsa_rotated");
const ROTATED_PUB: &str = include_str!("keys/app_rsa_rotated.pub");

/// GitHub's access-token endpoint: a new token on each call (`ghs_1`, `ghs_2`, …), valid for
/// `ttl`.
struct Mint {
    minted: AtomicUsize,
    ttl: TimeDelta,
}

impl Respond for Mint {
    fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
        let n = self.minted.fetch_add(1, Ordering::SeqCst) + 1;
        ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "token": format!("ghs_{n}"),
            "expires_at": Utc::now() + self.ttl,
        }))
    }
}

fn access_tokens(installation: u64) -> String {
    format!("/app/installations/{installation}/access_tokens")
}

/// GitHub minting tokens for `installation`, each valid for `ttl`.
async fn github_mints(api: &MockServer, installation: u64, ttl: TimeDelta) {
    Mock::given(method("POST"))
        .and(path(access_tokens(installation)))
        .respond_with(Mint {
            minted: AtomicUsize::new(0),
            ttl,
        })
        .mount(api)
        .await;
}

/// A binding to tokens from `installation` of App 123 (key `env:APP`) for `repos`.
fn app(api: &MockServer, installation: u64, repos: &[&str], perms: &[(&str, &str)]) -> BindingSpec {
    BindingSpec::GithubApp {
        app_id: "123".into(),
        installation_id: installation,
        key_ref: "env:APP".into(),
        repos: repos.iter().map(|r| r.to_string()).collect(),
        permissions: perms
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        api_base: api.uri(),
    }
}

#[derive(serde::Deserialize)]
struct AppClaims {
    iat: i64,
    exp: i64,
}

/// The claims of the App JWT `req` bore, if `public_pem` verifies it as RS256 from App 123.
fn app_jwt(req: &wiremock::Request, public_pem: &str) -> jsonwebtoken::errors::Result<AppClaims> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
    let auth = req.headers.get("authorization").unwrap().to_str().unwrap();
    let jwt = auth.strip_prefix("Bearer ").unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["123"]);
    validation.set_required_spec_claims(&["iat", "exp", "iss"]);
    let key = DecodingKey::from_rsa_pem(public_pem.as_bytes()).unwrap();
    decode::<AppClaims>(jwt, &key, &validation).map(|t| t.claims)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn app_tokens_are_minted_with_the_app_keys_jwt_for_each_bindings_repos_and_permissions() {
    let api = MockServer::start().await;
    github_mints(&api, 42, TimeDelta::hours(1)).await;
    let env = Env::start(&[]);
    let write = [
        ("contents", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ];
    let read = [
        ("contents", "read"),
        ("metadata", "read"),
        ("pull_requests", "read"),
    ];
    env.credentials(
        &[
            ("github", app(&api, 42, &["web"], &write)),
            ("github-read", app(&api, 42, &["lib"], &read)),
            ("unknown", app(&api, 7, &["web"], &write)),
        ],
        &[("env:APP", APP_KEY)],
    );

    let before = Utc::now().timestamp();
    let r = env.credential("github");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["value"], "ghs_1");
    assert_eq!(env.credential("github-read").json()["value"], "ghs_2");
    let after = Utc::now().timestamp();

    let seen = api.received_requests().await.unwrap();
    assert_eq!(seen.len(), 2);
    for (req, repos, perms) in [(&seen[0], "web", write), (&seen[1], "lib", read)] {
        assert_eq!(req.url.path(), access_tokens(42));
        let claims = app_jwt(req, APP_PUB).unwrap();
        // Backdated a minute for clock drift, and GitHub's ten-minute maximum.
        assert!(
            (before - 60..=after - 60).contains(&claims.iat),
            "iat {} between {before} and {after}",
            claims.iat
        );
        assert_eq!(claims.exp - claims.iat, 600);
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        let perms: BTreeMap<&str, &str> = perms.into_iter().collect();
        assert_eq!(
            body,
            serde_json::json!({ "repositories": [repos], "permissions": perms })
        );
    }

    let r = env.credential("unknown");
    assert_eq!(r.status, 502, "{}", r.body);
    assert!(
        r.body.contains("GitHub refused the token request (404)"),
        "{}",
        r.body
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn an_app_token_is_reused_until_ten_minutes_before_it_expires() {
    let api = MockServer::start().await;
    github_mints(&api, 42, TimeDelta::minutes(11)).await;
    github_mints(&api, 43, TimeDelta::minutes(9)).await;
    let env = Env::start(&[]);
    let perms = [("contents", "read")];
    env.credentials(
        &[
            ("eleven", app(&api, 42, &["web"], &perms)),
            ("nine", app(&api, 43, &["web"], &perms)),
        ],
        &[("env:APP", APP_KEY)],
    );
    let value = |binding| {
        let r = env.credential(binding);
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()["value"].as_str().unwrap().to_string()
    };

    assert_eq!(value("eleven"), value("eleven"));
    assert_ne!(value("nine"), value("nine"));
    let seen = api.received_requests().await.unwrap();
    let mints = |installation| {
        seen.iter()
            .filter(|r| r.url.path() == access_tokens(installation))
            .count()
    };
    assert_eq!((mints(42), mints(43)), (1, 2));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_new_app_key_retires_the_minted_token_and_signs_the_next() {
    let api = MockServer::start().await;
    github_mints(&api, 42, TimeDelta::hours(1)).await;
    let env = Env::start(&[]);
    env.credentials(
        &[("github", app(&api, 42, &["web"], &[("contents", "write")]))],
        &[("env:APP", APP_KEY)],
    );
    let value = || env.credential("github").json()["value"].clone();
    let load = |key: &str| {
        let secrets = BTreeMap::from([("env:APP".to_string(), key.to_string())]);
        env.vault(&VaultCtl::Load {
            secrets,
            held_only: false,
        });
    };

    assert_eq!(value(), "ghs_1");
    load(APP_KEY);
    assert_eq!(value(), "ghs_1", "the same key again keeps the token");
    load(ROTATED_KEY);
    assert_eq!(value(), "ghs_2");

    let seen = api.received_requests().await.unwrap();
    assert_eq!(seen.len(), 2);
    assert!(app_jwt(&seen[0], APP_PUB).is_ok());
    assert!(app_jwt(&seen[1], ROTATED_PUB).is_ok());
    assert!(app_jwt(&seen[1], APP_PUB).is_err());
}

const SUB: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const ARM: &str = "https://management.azure.com/";

/// A signed JWT as Microsoft Entra ID issues one for `aud`, numbered `n`.
fn entra_token(aud: &str, n: usize) -> String {
    let now = Utc::now().timestamp();
    let claims = serde_json::json!({
        "aud": aud,
        "oid": "aaaaaaaa-0000-0000-0000-000000000001",
        "tid": "bbbbbbbb-0000-0000-0000-000000000002",
        "appid": "cccccccc-0000-0000-0000-000000000003",
        "nbf": now - 300,
        "exp": now + 3600,
        "upn": "someone@contoso.example",
        "ipaddr": "203.0.113.7",
        "n": n,
    });
    let key = jsonwebtoken::EncodingKey::from_secret(b"entra");
    jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key).unwrap()
}

/// Resource Manager readable under the test subscription, with the `azure-arm` token on
/// reads there and from IMDS.
fn azure_policy() -> Policy {
    let paths = [format!("/subscriptions/{SUB}/**")];
    let mut arm = rule(
        "azure-arm",
        "management.azure.com",
        Access::Level(AccessLevel::Read),
        &[],
    );
    arm.rule.paths = paths.to_vec();
    arm.rule.ignore_case = true;
    Policy {
        rules: vec![arm],
        injections: vec![Injection {
            binding: "azure-arm".into(),
            host: "management.azure.com".into(),
            port: None,
            paths: paths.to_vec(),
            methods: ["GET", "HEAD", "OPTIONS"].map(String::from).to_vec(),
            ignore_case: true,
            place: Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
        }],
        azure: Some(AzureIdentity {
            audiences: BTreeMap::from([(Audience::Arm, "azure-arm".to_string())]),
        }),
        ..Default::default()
    }
}

fn imds_path(resource: &str) -> String {
    format!("/metadata/identity/oauth2/token?api-version=2018-02-01&resource={resource}")
}

impl Env {
    /// IMDS's answer for `resource` through the proxy, as a client asks with `Metadata: true`.
    fn imds(&self, resource: &str) -> Reply {
        let url = format!("http://169.254.169.254{}", imds_path(resource));
        self.request("GET", &url, &[("Metadata", "true")], b"")
    }
}

/// `placeholder` is `real`'s header and the claims tools read, with a signature that can't
/// verify.
fn assert_placeholder(placeholder: &str, real: &str) {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let parts = |t: &str| -> Vec<String> { t.split('.').map(str::to_string).collect() };
    let (p, r) = (parts(placeholder), parts(real));
    assert_eq!(p[0], r[0], "the header is the real token's");
    let claims = |payload: &str| -> serde_json::Value {
        serde_json::from_slice(&b64.decode(payload).unwrap()).unwrap()
    };
    let (kept, all) = (claims(&p[1]), claims(&r[1]));
    for k in ["aud", "oid", "tid", "appid", "nbf", "exp"] {
        assert_eq!(kept[k], all[k], "{k}");
    }
    for k in ["upn", "ipaddr", "n"] {
        assert!(all.get(k).is_some() && kept.get(k).is_none(), "{k}");
    }
    assert_ne!(p[2], r[2]);
    assert_eq!(
        b64.decode(&p[2]).unwrap(),
        b"luoto: the gate adds the real token"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn imds_answers_with_a_placeholder_through_both_intakes() {
    let transparent = free_port();
    let redirect = format!("127.0.0.1:{transparent}=169.254.169.254:80");
    let env = Env::start_with(&[], &[("LUOTO_TEST_TRANSPARENT", &redirect)]);
    let real = entra_token(ARM, 1);
    let real_sig = real.rsplit_once('.').unwrap().1;
    env.credentials(
        &[(
            "azure-arm",
            BindingSpec::Static {
                secret_ref: "env:ARM".into(),
            },
        )],
        &[("env:ARM", &real)],
    );
    env.apply(azure_policy());

    let encoded = "https%3A%2F%2Fmanagement.azure.com%2F";
    let raw = format!(
        "GET {} HTTP/1.1\r\nHost: 169.254.169.254\r\nMetadata: true\r\nConnection: close\r\n\r\n",
        imds_path(encoded)
    );
    for r in [env.imds(encoded), send(transparent, raw.as_bytes())] {
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(!r.body.contains(real_sig), "{}", r.body);
        let j = r.json();
        assert_placeholder(j["access_token"].as_str().unwrap(), &real);
        assert_eq!(j["resource"], ARM);
        assert_eq!(j["token_type"], "Bearer");
        assert_eq!(j["client_id"], "cccccccc-0000-0000-0000-000000000003");
        let expires_in: i64 = j["expires_in"].as_str().unwrap().parse().unwrap();
        assert!((3500..=3600).contains(&expires_in), "{expires_in}");
        let expires_on: i64 = j["expires_on"].as_str().unwrap().parse().unwrap();
        assert!(expires_on > Utc::now().timestamp() + 3500);
    }
    // The spellings the Azure CLI and the SDKs use.
    for resource in [
        "https://management.core.windows.net/",
        "https://management.azure.com",
    ] {
        assert_eq!(env.imds(resource).status, 200, "{resource}");
    }
    let r = env.request(
        "GET",
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&scope=https://management.azure.com/.default",
        &[("Metadata", "true")],
        b"",
    );
    assert_eq!(r.status, 200, "{}", r.body);

    // Clients probe for IMDS without the header.
    let r = env.get(&format!("http://169.254.169.254{}", imds_path(encoded)));
    assert_eq!(r.status, 400);
    assert_eq!(r.json()["error"], "invalid_request");
    assert_eq!(
        r.json()["error_description"],
        "Required metadata header not specified"
    );
    // An audience the env isn't granted.
    let r = env.imds("https://vault.azure.net");
    assert_eq!(r.status, 400);
    assert_eq!(r.json()["error"], "invalid_resource");
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("https://vault.azure.net"),
        "{}",
        r.body
    );
    // Anything else under /metadata is answered too; elsewhere the address is never dialed.
    let r = env.request(
        "GET",
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        &[("Metadata", "true")],
        b"",
    );
    assert_eq!(r.status, 404, "{}", r.body);
    let r = env.get("http://169.254.169.254/latest/meta-data/");
    assert!(r.status == 403 && r.denied("no_rule"), "{}", r.head);

    env.vault(&VaultCtl::Lock);
    env.gate(&GateCtl::FlushCredentials);
    let r = env.imds(encoded);
    assert_eq!(r.status, 400);
    assert!(r.body.contains("luoto vault unlock"), "{}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn resource_manager_gets_the_real_token_in_place_of_the_placeholder() {
    let arm = MockServer::start().await;
    let real = entra_token(ARM, 1);
    Mock::given(header_exists("x-ms-authorization-auxiliary"))
        .respond_with(ResponseTemplate::new(418))
        .mount(&arm)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", format!("Bearer {real}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})))
        .mount(&arm)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(401))
        .mount(&arm)
        .await;
    let env = Env::start(&[("management.azure.com", *arm.address())]);
    env.credentials(
        &[(
            "azure-arm",
            BindingSpec::Static {
                secret_ref: "env:ARM".into(),
            },
        )],
        &[("env:ARM", &real)],
    );
    env.apply(azure_policy());

    let placeholder = env.imds(ARM).json()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bearer = format!("Bearer {placeholder}");
    let groups = format!("/subscriptions/{SUB}/resourceGroups?api-version=2021-04-01");
    for path in [groups.clone(), groups.to_uppercase()] {
        let r = env.request(
            "GET",
            &format!("http://management.azure.com{path}"),
            &[
                ("Authorization", &bearer),
                ("x-ms-authorization-auxiliary", "Bearer someone-elses"),
            ],
            b"",
        );
        assert_eq!(r.status, 200, "{path}: {}", r.head);
    }
    // Another subscription is not the env's.
    let r = env.request(
        "GET",
        "http://management.azure.com/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups",
        &[("Authorization", &bearer)],
        b"",
    );
    assert!(
        r.status == 403 && r.denied("path_not_allowed"),
        "{}",
        r.head
    );

    // A write another rule allows (an approved request) goes without the token, and without
    // the client's own.
    let mut policy = azure_policy();
    policy.rules.push(rule(
        "approved",
        "management.azure.com",
        Access::Level(AccessLevel::Write),
        &[],
    ));
    env.apply(policy);
    let keys = format!(
        "/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a/listKeys"
    );
    let r = env.request(
        "POST",
        &format!("http://management.azure.com{keys}"),
        &[("Authorization", "Bearer from-the-sandbox")],
        b"",
    );
    assert_eq!(r.status, 401, "{}", r.head);

    let seen = arm.received_requests().await.unwrap();
    assert_eq!(seen.len(), 3);
    for req in &seen[..2] {
        assert_eq!(
            req.headers["authorization"],
            format!("Bearer {real}").as_str()
        );
        assert!(!req.headers.contains_key("x-ms-authorization-auxiliary"));
    }
    assert_eq!(seen[2].method.as_str(), "POST");
    assert!(!seen[2].headers.contains_key("authorization"));
}

/// Entra ID's token endpoint: a new token for the scope's audience on each call, for client
/// secrets `good-1` and `good-2`; any other is refused as Entra refuses one.
struct EntraMint {
    minted: AtomicUsize,
    /// How long each answer takes.
    delay: Duration,
}

impl Respond for EntraMint {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let body = String::from_utf8_lossy(&req.body);
        if !["client_secret=good-1", "client_secret=good-2"]
            .iter()
            .any(|s| body.split('&').any(|kv| kv == *s))
        {
            return ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "AADSTS7000215: Invalid client secret provided.",
            }));
        }
        let n = self.minted.fetch_add(1, Ordering::SeqCst) + 1;
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "token_type": "Bearer",
                "expires_in": 3599,
                "ext_expires_in": 3599,
                "access_token": entra_token(ARM, n),
            }))
            .set_delay(self.delay)
    }
}

/// An env whose `azure-arm` binding is minted by `login` for a service principal with secret
/// `secret`.
async fn service_principal(login: &MockServer, delay: Duration, secret: &str) -> Env {
    Mock::given(method("POST"))
        .and(path("/contoso.onmicrosoft.com/oauth2/v2.0/token"))
        .respond_with(EntraMint {
            minted: AtomicUsize::new(0),
            delay,
        })
        .mount(login)
        .await;
    let env = Env::start_both(&[], &[], &[("LUOTO_TEST_AZURE_LOGIN", &login.uri())]);
    env.credentials(
        &[(
            "azure-arm",
            BindingSpec::AzureServicePrincipal {
                tenant: "contoso.onmicrosoft.com".into(),
                client_id: "11111111-2222-3333-4444-555555555555".into(),
                secret_ref: "env:SP".into(),
                audience: ARM.into(),
            },
        )],
        &[("env:SP", secret)],
    );
    env
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn requests_meanwhile_share_one_mint_and_a_refusal_is_not_asked_again_at_once() {
    let login = MockServer::start().await;
    let env = service_principal(&login, Duration::from_millis(500), "good-1").await;
    let tokens: Vec<String> = std::thread::scope(|s| {
        let asks: Vec<_> = (0..6)
            .map(|_| s.spawn(|| env.credential("azure-arm")))
            .collect();
        asks.into_iter()
            .map(|a| {
                let r = a.join().unwrap();
                assert_eq!(r.status, 200, "{}", r.body);
                r.json()["value"].as_str().unwrap().to_string()
            })
            .collect()
    });
    assert!(tokens.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(login.received_requests().await.unwrap().len(), 1);

    let refused = MockServer::start().await;
    let env = service_principal(&refused, Duration::ZERO, "revoked").await;
    let first = env.credential("azure-arm");
    assert_eq!(first.status, 502, "{}", first.body);
    for _ in 0..5 {
        let again = env.credential("azure-arm");
        assert_eq!((again.status, &again.body), (502, &first.body));
    }
    assert_eq!(refused.received_requests().await.unwrap().len(), 1);
    // A new secret is tried at once.
    env.vault(&VaultCtl::Load {
        secrets: BTreeMap::from([("env:SP".to_string(), "good-1".to_string())]),
        held_only: false,
    });
    assert_eq!(env.credential("azure-arm").status, 200);
    assert_eq!(refused.received_requests().await.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns binaries; run with `just it`"]
async fn a_service_principal_token_is_minted_in_the_vault_reused_and_retired_with_its_secret() {
    let login = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/contoso.onmicrosoft.com/oauth2/v2.0/token"))
        .respond_with(EntraMint {
            minted: AtomicUsize::new(0),
            delay: Duration::ZERO,
        })
        .mount(&login)
        .await;
    let env = Env::start_both(&[], &[], &[("LUOTO_TEST_AZURE_LOGIN", &login.uri())]);
    let client = "11111111-2222-3333-4444-555555555555";
    env.credentials(
        &[(
            "azure-arm",
            BindingSpec::AzureServicePrincipal {
                tenant: "contoso.onmicrosoft.com".into(),
                client_id: client.into(),
                secret_ref: "env:SP".into(),
                audience: ARM.into(),
            },
        )],
        &[("env:SP", "good-1")],
    );
    let value = || {
        let r = env.credential("azure-arm");
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    };
    let load = |secret: &str| {
        let secrets = BTreeMap::from([("env:SP".to_string(), secret.to_string())]);
        env.vault(&VaultCtl::Load {
            secrets,
            held_only: false,
        });
    };

    let first = value();
    let token = first["value"].as_str().unwrap().to_string();
    let expires: chrono::DateTime<Utc> =
        serde_json::from_value(first["expires_at"].clone()).unwrap();
    assert!((expires - Utc::now()).num_seconds() > 3500);
    assert_eq!(value()["value"], token.as_str(), "reused until near expiry");
    load("good-1");
    assert_eq!(
        value()["value"],
        token.as_str(),
        "the same secret keeps the token"
    );

    // The gate's IMDS hands out its placeholder.
    env.apply(azure_policy());
    assert_placeholder(
        env.imds(ARM).json()["access_token"].as_str().unwrap(),
        &token,
    );

    load("good-2");
    let rotated = value()["value"].as_str().unwrap().to_string();
    assert_ne!(rotated, token);

    load("not-the-secret");
    let r = env.credential("azure-arm");
    assert_eq!(r.status, 502, "{}", r.body);
    assert!(r.body.contains("invalid_client") && r.body.contains("AADSTS7000215"));
    assert!(!r.body.contains("not-the-secret"));
    assert_eq!(
        env.credential("azure-arm").body,
        r.body,
        "answered again, not asked"
    );

    let seen = login.received_requests().await.unwrap();
    assert_eq!(seen.len(), 3);
    for (req, secret) in seen.iter().zip(["good-1", "good-2", "not-the-secret"]) {
        assert_eq!(
            req.headers["content-type"],
            "application/x-www-form-urlencoded"
        );
        let mut form: Vec<&str> = std::str::from_utf8(&req.body).unwrap().split('&').collect();
        form.sort();
        let secret = format!("client_secret={secret}");
        let id = format!("client_id={client}");
        let mut want = vec![
            secret.as_str(),
            id.as_str(),
            "grant_type=client_credentials",
            "scope=https%3A%2F%2Fmanagement.azure.com%2F%2F.default",
        ];
        want.sort();
        assert_eq!(form, want);
    }
}

/// HTTP/2 between the sandbox and the gate, and between the gate and servers that take it:
/// gRPC above all.
mod http2_and_grpc {
    use super::*;

    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Version};
    use http_body_util::BodyExt;
    use http_body_util::combinators::BoxBody;
    use hyper::body::{Frame, Incoming};
    use hyper::client::conn::http2::SendRequest;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};

    type H2Body = BoxBody<Bytes, Infallible>;

    /// A body whose frames are sent as it goes.
    struct Chan(mpsc::UnboundedReceiver<Frame<Bytes>>);

    impl hyper::body::Body for Chan {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            self.0.poll_recv(cx).map(|f| f.map(Ok))
        }
    }

    fn chan() -> (mpsc::UnboundedSender<Frame<Bytes>>, H2Body) {
        let (tx, rx) = mpsc::unbounded_channel();
        (tx, Chan(rx).boxed())
    }

    fn full(s: &str) -> H2Body {
        http_body_util::Full::new(Bytes::copy_from_slice(s.as_bytes())).boxed()
    }

    fn data(s: &str) -> Frame<Bytes> {
        Frame::data(Bytes::copy_from_slice(s.as_bytes()))
    }

    fn grpc_ok() -> Frame<Bytes> {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        Frame::trailers(t)
    }

    const SECRET: &str = "real-secret-token";

    /// What a server behind the gate saw of a request.
    #[derive(Clone, Debug)]
    struct H2Seen {
        version: Version,
        uri: String,
        headers: HeaderMap,
        /// A unary call's request trailers.
        trailers: Option<HeaderMap>,
    }

    /// A TLS server for `name` that `ca` signed, speaking HTTP/2 to a client that offers it and
    /// HTTP/1.1 to others, on gRPC-shaped paths:
    /// - `/test.Echo/Unary`: the request back, then `grpc-status: 0` in trailers;
    /// - `/test.Echo/Stream`: `one`, then `two` once the test lets it (`go`), then trailers;
    /// - `/test.Echo/Leak`: `SECRET` split across two frames;
    /// - `/test.Echo/Bidi`: each request frame back as it comes, trailers at the request's end;
    /// - `/test.Echo/Quiet`: `one`, nothing for `x-quiet-ms`, then `two`;
    /// - anything else: `ok`.
    struct H2Server {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<H2Seen>>>,
        conns: Arc<AtomicUsize>,
        go: Arc<Notify>,
    }

    impl H2Server {
        async fn start(ca: &TestCa, name: &str) -> H2Server {
            let (cert, key) = ca.leaf(name);
            let mut cfg = ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            H2Server::serve(Some(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))).await
        }

        /// [`H2Server::start`] without TLS: HTTP/2 with prior knowledge (h2c), as gRPC's
        /// plaintext mode speaks it.
        async fn plain() -> H2Server {
            H2Server::serve(None).await
        }

        async fn serve(tls: Option<tokio_rustls::TlsAcceptor>) -> H2Server {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let conns = Arc::new(AtomicUsize::new(0));
            let go = Arc::new(Notify::new());
            let server = H2Server {
                addr,
                seen: seen.clone(),
                conns: conns.clone(),
                go: go.clone(),
            };
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    conns.fetch_add(1, Ordering::SeqCst);
                    let (tls, seen, go) = (tls.clone(), seen.clone(), go.clone());
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| answer(req, seen.clone(), go.clone()));
                        let Some(acceptor) = tls else {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tcp), svc)
                                .await;
                            return;
                        };
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                        let io = TokioIo::new(tls);
                        if h2 {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(io, svc)
                                .await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        }
                    });
                }
            });
            server
        }

        fn seen(&self) -> Vec<H2Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    async fn answer(
        req: http::Request<Incoming>,
        seen: Arc<Mutex<Vec<H2Seen>>>,
        go: Arc<Notify>,
    ) -> Result<http::Response<H2Body>, Infallible> {
        let mut head = H2Seen {
            version: req.version(),
            uri: req.uri().to_string(),
            headers: req.headers().clone(),
            trailers: None,
        };
        let unary = req.uri().path() == "/test.Echo/Unary";
        if !unary {
            seen.lock().unwrap().push(head.clone());
        }
        let quiet = req
            .headers()
            .get("x-quiet-ms")
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(0);
        let (tx, body) = chan();
        match req.uri().path() {
            "/test.Echo/Unary" => {
                let collected = req.into_body().collect().await.unwrap();
                head.trailers = collected.trailers().cloned();
                seen.lock().unwrap().push(head);
                let _ = tx.send(Frame::data(collected.to_bytes()));
                let _ = tx.send(grpc_ok());
            }
            "/test.Echo/Stream" => {
                tokio::spawn(async move {
                    let _ = tx.send(data("one"));
                    let _ = tokio::time::timeout(Duration::from_secs(10), go.notified()).await;
                    let _ = tx.send(data("two"));
                    let _ = tx.send(grpc_ok());
                });
            }
            "/test.Echo/Leak" => {
                tokio::spawn(async move {
                    let _ = tx.send(data(&format!("start {}", &SECRET[..6])));
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = tx.send(data(&format!("{} end", &SECRET[6..])));
                    let _ = tx.send(grpc_ok());
                });
            }
            "/test.Echo/Bidi" => {
                let mut body = req.into_body();
                tokio::spawn(async move {
                    while let Some(Ok(f)) = body.frame().await {
                        if let Ok(d) = f.into_data() {
                            let _ = tx.send(Frame::data(d));
                        }
                    }
                    let _ = tx.send(grpc_ok());
                });
            }
            "/test.Echo/Quiet" => {
                tokio::spawn(async move {
                    let _ = tx.send(data("one"));
                    tokio::time::sleep(Duration::from_millis(quiet)).await;
                    let _ = tx.send(data("two"));
                    let _ = tx.send(grpc_ok());
                });
            }
            _ => {
                let _ = tx.send(data("ok"));
            }
        }
        Ok(http::Response::builder()
            .header("content-type", "application/grpc")
            .body(body)
            .unwrap())
    }

    /// A CONNECT to `authority` through the gate's proxy, answered 200.
    async fn connect_through_gate(
        gate_port: u16,
        authority: &str,
    ) -> std::io::Result<tokio::net::TcpStream> {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", gate_port)).await?;
        let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        tcp.write_all(connect.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).await?;
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
        Ok(tcp)
    }

    /// TLS to `host` through the gate's proxy (CONNECT), trusting only `ca`, offering `alpn`.
    async fn tls_through_gate(
        gate_port: u16,
        host: &str,
        ca: &TestCa,
        alpn: &[&[u8]],
    ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let tcp = connect_through_gate(gate_port, &format!("{host}:443")).await?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert.clone()).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let name = ServerName::try_from(host.to_string()).unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
    }

    /// An HTTP/2 connection to `host` through the gate, as gRPC clients make (`h2` only).
    async fn h2_client(gate_port: u16, host: &str, ca: &TestCa) -> SendRequest<H2Body> {
        h2_client_with(gate_port, host, ca, None).await.0
    }

    /// [`h2_client`], letting the gate send at most `window` bytes on a stream before the
    /// client makes room; the connection's task, which ends with it.
    async fn h2_client_with(
        gate_port: u16,
        host: &str,
        ca: &TestCa,
        window: Option<u32>,
    ) -> (
        SendRequest<H2Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let tls = tls_through_gate(gate_port, host, ca, &[b"h2"])
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        if let Some(w) = window {
            builder.initial_stream_window_size(w);
        }
        let (sender, conn) = builder.handshake(TokioIo::new(tls)).await.unwrap();
        (sender, tokio::spawn(conn))
    }

    fn grpc(host: &str, path: &str, body: H2Body) -> http::Request<H2Body> {
        http::Request::post(format!("https://{host}{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(body)
            .unwrap()
    }

    /// HTTP/2 with prior knowledge (h2c) on `tcp`, as gRPC's plaintext mode speaks it.
    async fn h2c_client(tcp: tokio::net::TcpStream) -> SendRequest<H2Body> {
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(conn);
        sender
    }

    /// [`grpc`] without TLS, to `authority`.
    fn grpc_plain(authority: &str, path: &str, body: H2Body) -> http::Request<H2Body> {
        let mut req = grpc(authority, path, body);
        *req.uri_mut() = format!("http://{authority}{path}").parse().unwrap();
        req
    }

    /// A response read to its end, or as far as it went before the stream failed.
    #[derive(Debug, Default)]
    struct H2Reply {
        status: u16,
        headers: HeaderMap,
        data: String,
        trailers: Option<HeaderMap>,
        error: Option<String>,
    }

    impl H2Reply {
        fn grpc_status(&self) -> Option<&str> {
            self.trailers
                .as_ref()
                .and_then(|t| t.get("grpc-status"))
                .or_else(|| self.headers.get("grpc-status"))
                .and_then(|v| v.to_str().ok())
        }

        fn grpc_message(&self) -> String {
            self.headers
                .get("grpc-message")
                .map(|v| v.to_str().unwrap().replace("%0A", "\n").replace("%25", "%"))
                .unwrap_or_default()
        }
    }

    async fn send(client: &mut SendRequest<H2Body>, req: http::Request<H2Body>) -> H2Reply {
        client.ready().await.unwrap();
        let resp = client.send_request(req).await.unwrap();
        read_reply(resp).await
    }

    async fn read_reply(resp: http::Response<Incoming>) -> H2Reply {
        let mut reply = H2Reply {
            status: resp.status().as_u16(),
            headers: resp.headers().clone(),
            ..Default::default()
        };
        let mut body = resp.into_body();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(f) => match f.into_data() {
                    Ok(d) => reply.data.push_str(&String::from_utf8_lossy(&d)),
                    Err(f) => reply.trailers = f.into_trailers().ok(),
                },
                Err(e) => {
                    reply.error = Some(e.to_string());
                    break;
                }
            }
        }
        reply
    }

    /// The next data frame's text.
    async fn next(body: &mut Incoming) -> String {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("a frame within 5 s")
                .expect("a frame")
                .unwrap();
            if let Ok(d) = frame.into_data() {
                return String::from_utf8_lossy(&d).into_owned();
            }
        }
    }

    fn write(id: &str, host: &str, paths: &[&str]) -> CompiledRule {
        rule(id, host, Access::Level(AccessLevel::Write), paths)
    }

    /// The gate's latest denial with `reason`, from its status (within 10 s).
    fn denial(env: &Env, reason: &str) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let r = super::send(
                env.gate_port,
                b"GET /_sandbox/status HTTP/1.1\r\nHost: gate\r\nConnection: close\r\n\r\n",
            );
            let found = r.json()["recent_denials"]
                .as_array()
                .and_then(|ds| ds.iter().find(|d| d["reason"] == reason).cloned());
            if let Some(d) = found {
                return d;
            }
            assert!(Instant::now() < deadline, "no {reason} denial: {}", r.body);
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    async fn grpc_env(server: &H2Server, server_ca: &TestCa, env_ca: &TestCa) -> Env {
        let env = Env::start(&[("grpc.test", server.addr)])
            .with_cas(upstream_cas(&[("grpc.test", server_ca)]));
        env_ca.install(&env);
        env
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn grpc_over_http2_is_inspected_streams_and_keeps_its_trailers() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = grpc_env(&server, &server_ca, &env_ca).await;
        env.credentials(
            &[(
                "t.key",
                BindingSpec::Static {
                    secret_ref: "env:X".into(),
                },
            )],
            &[("env:X", SECRET)],
        );
        env.apply(Policy {
            rules: vec![write("grpc", "grpc.test", &["/test.Echo/*"])],
            injections: vec![Injection {
                binding: "t.key".into(),
                host: "grpc.test".into(),
                port: None,
                paths: vec![],
                methods: Vec::new(),
                ignore_case: false,
                place: Placement::Header {
                    name: "authorization".into(),
                    format: "Bearer {secret}".into(),
                },
            }],
            ..Default::default()
        });
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;

        let r = send(
            &mut client,
            grpc("grpc.test", "/test.Echo/Unary", full("hello")),
        )
        .await;
        assert_eq!((r.status, r.data.as_str()), (200, "hello"), "{r:?}");
        assert_eq!(r.grpc_status(), Some("0"), "{r:?}");
        let seen = server.seen().pop().unwrap();
        assert_eq!(seen.version, Version::HTTP_2);
        assert_eq!(seen.uri, "https://grpc.test/test.Echo/Unary");
        assert_eq!(seen.headers["authorization"], format!("Bearer {SECRET}"));
        assert_eq!(seen.headers["te"], "trailers");

        // The client's own credential goes from its trailers too.
        let (tx, body) = chan();
        tx.send(data("hello")).unwrap();
        let mut t = HeaderMap::new();
        t.insert("authorization", HeaderValue::from_static("Bearer attacker"));
        t.insert("x-checksum", HeaderValue::from_static("1"));
        tx.send(Frame::trailers(t)).unwrap();
        drop(tx);
        let r = send(&mut client, grpc("grpc.test", "/test.Echo/Unary", body)).await;
        assert_eq!(r.grpc_status(), Some("0"), "{r:?}");
        let trailers = server.seen().pop().unwrap().trailers.unwrap();
        assert!(trailers.get("authorization").is_none(), "{trailers:?}");
        assert_eq!(trailers["x-checksum"], "1");

        // Each message goes on as it comes: the server sends the second only once the client
        // has the first.
        client.ready().await.unwrap();
        let req = grpc("grpc.test", "/test.Echo/Stream", full(""));
        let mut body = client.send_request(req).await.unwrap().into_body();
        assert_eq!(next(&mut body).await, "one");
        server.go.notify_one();
        assert_eq!(next(&mut body).await, "two");

        // A credential coming back split across frames ends the stream before its rest.
        let r = send(&mut client, grpc("grpc.test", "/test.Echo/Leak", full(""))).await;
        assert!(r.error.is_some(), "{r:?}");
        assert!(!r.data.contains(&SECRET[..6]), "{r:?}");

        assert_eq!(
            server.conns.load(Ordering::SeqCst),
            1,
            "one upstream connection"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_grpc_call_the_policy_refuses_is_a_grpc_error_beside_a_live_stream() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = grpc_env(&server, &server_ca, &env_ca).await;
        env.apply(Policy {
            rules: vec![write("bidi", "grpc.test", &["/test.Echo/Bidi"])],
            ..Default::default()
        });
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;

        let (tx, body) = chan();
        client.ready().await.unwrap();
        let mut bidi = client
            .send_request(grpc("grpc.test", "/test.Echo/Bidi", body))
            .await
            .unwrap()
            .into_body();
        tx.send(data("ping 1")).unwrap();
        assert_eq!(next(&mut bidi).await, "ping 1");

        let r = send(
            &mut client,
            grpc("grpc.test", "/test.Echo/Unary", full("x")),
        )
        .await;
        assert_eq!((r.status, r.grpc_status()), (200, Some("7")), "{r:?}");
        let msg = r.grpc_message();
        assert!(msg.contains("luoto allow -e it grpc.test --path"), "{msg}");
        assert!(msg.contains("--write"), "{msg}");

        tx.send(data("ping 2")).unwrap();
        assert_eq!(next(&mut bidi).await, "ping 2");
        drop(tx);

        // A read rule: gRPC is all POST.
        env.apply(Policy {
            rules: vec![read("read", "grpc.test")],
            ..Default::default()
        });
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let r = send(
            &mut client,
            grpc("grpc.test", "/test.Echo/Unary", full("x")),
        )
        .await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");
        let msg = r.grpc_message();
        assert!(msg.contains("luoto allow -e it grpc.test --write"), "{msg}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn http2_streams_share_one_upstream_and_reach_a_server_of_http1_only() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let old = Https::start(&server_ca, "old.test");
        let env = Env::start(&[("grpc.test", server.addr), ("old.test", old.addr)]).with_cas(
            upstream_cas(&[("grpc.test", &server_ca), ("old.test", &server_ca)]),
        );
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![write("grpc", "grpc.test", &[]), read("old", "old.test")],
            ..Default::default()
        });

        let client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let calls = (0..20).map(|i| {
            let mut client = client.clone();
            tokio::spawn(async move {
                let msg = format!("call {i}");
                send(
                    &mut client,
                    grpc("grpc.test", "/test.Echo/Unary", full(&msg)),
                )
                .await
            })
        });
        for (i, call) in calls.enumerate() {
            let r = call.await.unwrap();
            assert_eq!(r.data, format!("call {i}"), "{r:?}");
        }
        assert_eq!(
            server.conns.load(Ordering::SeqCst),
            1,
            "one upstream connection"
        );

        // A server that speaks only HTTP/1.1 gets HTTP/1.1, a request at a time per connection.
        let client = h2_client(env.gate_port, "old.test", &env_ca).await;
        let gets = (0..3).map(|_| {
            let mut client = client.clone();
            tokio::spawn(async move {
                let req = http::Request::get("https://old.test/ok")
                    .body(full(""))
                    .unwrap();
                send(&mut client, req).await
            })
        });
        for get in gets {
            let r = get.await.unwrap();
            assert_eq!((r.status, r.data.as_str()), (200, "ok"), "{r:?}");
        }
        let seen = old.seen();
        assert_eq!(seen.len(), 3);
        for s in seen {
            assert!(s.head.starts_with("GET /ok HTTP/1.1\r\n"), "{}", s.head);
            assert!(
                s.head
                    .to_ascii_lowercase()
                    .contains("\r\nhost: old.test\r\n"),
                "{}",
                s.head
            );
        }

        // A client of HTTP/1.1 stays on it upstream, though the server takes HTTP/2.
        let r = env.https(&env_ca, "grpc.test", "/plain", &[]);
        // Chunked: the server's body has no length.
        assert_eq!(
            (r.status, r.body.as_str()),
            (200, "2\r\nok\r\n0\r\n\r\n"),
            "{}",
            r.head
        );
        assert_eq!(server.seen().pop().unwrap().version, Version::HTTP_11);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_client_offering_only_protocols_the_gate_does_not_speak_is_told_the_tunnel() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = grpc_env(&server, &server_ca, &env_ca).await;
        env.apply(Policy {
            rules: vec![write("grpc", "grpc.test", &[])],
            ..Default::default()
        });
        let tls = tls_through_gate(env.gate_port, "grpc.test", &env_ca, &[b"spdy/3.1"]).await;
        assert!(tls.is_err(), "the handshake went through");
        let d = denial(&env, "protocol_not_spoken");
        let msg = d["message"].as_str().unwrap();
        assert!(msg.contains("spdy/3.1"), "{msg}");
        assert!(
            msg.contains("luoto allow -e it grpc.test --port 443 --tunnel"),
            "{msg}"
        );
        assert_eq!(server.conns.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_client_that_makes_no_room_for_a_response_loses_its_connection() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = Env::start_limited(&[("grpc.test", server.addr)], "idle_ms=300")
            .with_cas(upstream_cas(&[("grpc.test", &server_ca)]));
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![write("echo", "grpc.test", &["/test.Echo/*"])],
            ..Default::default()
        });
        // No room for a byte of any response: the gate holds what it has, its stream sits
        // still, and the stream's own limit can't fire.
        let (mut client, conn) = h2_client_with(env.gate_port, "grpc.test", &env_ca, Some(0)).await;
        let started = Instant::now();
        client.ready().await.unwrap();
        let req = http::Request::post("https://grpc.test/test.Echo/Unary")
            .header("content-type", "text/plain")
            .body(full("hello"))
            .unwrap();
        let resp = client.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let ended = tokio::time::timeout(Duration::from_secs(20), conn).await;
        assert!(ended.is_ok(), "the connection outlived its stream's limit");
        // Its idle limit, then the grace the stream's own limit gets first.
        assert!(
            started.elapsed() >= Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );

        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let r = send(
            &mut client,
            grpc("grpc.test", "/test.Echo/Unary", full("on")),
        )
        .await;
        assert_eq!(r.data, "on", "{r:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_quiet_http2_stream_ends_alone_and_grpc_waits_longer() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = Env::start_limited(
            &[("grpc.test", server.addr)],
            "idle_ms=500,tunnel_idle_ms=10000",
        )
        .with_cas(upstream_cas(&[("grpc.test", &server_ca)]));
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![write("echo", "grpc.test", &["/test.Echo/*"])],
            ..Default::default()
        });
        let client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let quiet = |grpc: bool| {
            let mut client = client.clone();
            tokio::spawn(async move {
                let ct = if grpc {
                    "application/grpc"
                } else {
                    "text/plain"
                };
                let req = http::Request::post("https://grpc.test/test.Echo/Quiet")
                    .header("content-type", ct)
                    .header("x-quiet-ms", "2000")
                    .body(full(""))
                    .unwrap();
                send(&mut client, req).await
            })
        };
        let (long, short) = (quiet(true), quiet(false));
        // A denial in between leaves the others' limits alone.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut c = client.clone();
        let r = send(&mut c, grpc("grpc.test", "/other.Svc/Get", full(""))).await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");

        let short = short.await.unwrap();
        assert_eq!(short.data, "one", "{short:?}");
        assert!(short.error.is_some(), "{short:?}");
        // Past the connection's idle limit too, so its end is the connection's last frames.
        let long = long.await.unwrap();
        assert_eq!(long.data, "onetwo", "{long:?}");
        assert_eq!(long.grpc_status(), Some("0"), "{long:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn an_http2_stream_the_gate_refuses_opens_no_connection_upstream() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = grpc_env(&server, &server_ca, &env_ca).await;
        env.apply(Policy {
            rules: vec![read("read", "grpc.test")],
            ..Default::default()
        });
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let refused = |r: &H2Reply, code: &str| {
            r.status == 403 && r.headers.get("x-luoto-denied").is_some_and(|v| v == code)
        };

        // A tunnel inside the inspected connection would carry what no request shows.
        let connect = http::Request::connect("other.test:443")
            .body(full(""))
            .unwrap();
        let r = send(&mut client, connect).await;
        assert!(refused(&r, "guard"), "{r:?}");
        let post = http::Request::post("https://grpc.test/ok")
            .body(full("x"))
            .unwrap();
        let r = send(&mut client, post).await;
        assert!(refused(&r, "method_not_allowed"), "{r:?}");
        let dots = http::Request::get("https://grpc.test/x/../ok")
            .body(full(""))
            .unwrap();
        let r = send(&mut client, dots).await;
        assert!(refused(&r, "guard"), "{r:?}");
        assert_eq!(server.conns.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_redirect_permit_carries_no_streamed_request_body() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let feed = MockServer::start().await;
        let unary = "https://grpc.test/test.Echo/Unary?sig=1";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", unary))
            .mount(&feed)
            .await;
        let env = Env::start(&[("grpc.test", server.addr), ("feed.test", *feed.address())])
            .with_cas(upstream_cas(&[("grpc.test", &server_ca)]));
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![read("feed", "feed.test")],
            redirects: vec![Redirect {
                host: "feed.test".into(),
                to: vec!["grpc.test".into()],
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(env.get("http://feed.test/dl").status, 302);
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;

        // A body of no announced length, as HTTP/2 sends one.
        let (tx, body) = chan();
        tx.send(data("body")).unwrap();
        drop(tx);
        let get = http::Request::get(unary).body(body).unwrap();
        let r = send(&mut client, get).await;
        assert_eq!(r.status, 502, "{r:?}");
        assert!(!r.data.contains("body"), "{r:?}");
        // The read it is for.
        let get = http::Request::get(unary).body(full("")).unwrap();
        let r = send(&mut client, get).await;
        assert_eq!((r.status, r.grpc_status()), (200, Some("0")), "{r:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn request_trailers_lose_the_credentials_own_header_in_any_spelling() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server_ca = TestCa::new("grpc CA");
        let server = H2Server::start(&server_ca, "grpc.test").await;
        let env = grpc_env(&server, &server_ca, &env_ca).await;
        env.credentials(
            &[(
                "t.key",
                BindingSpec::Static {
                    secret_ref: "env:X".into(),
                },
            )],
            &[("env:X", SECRET)],
        );
        env.apply(Policy {
            rules: vec![write("grpc", "grpc.test", &["/test.Echo/*"])],
            injections: vec![Injection {
                binding: "t.key".into(),
                host: "grpc.test".into(),
                port: None,
                paths: vec![],
                methods: Vec::new(),
                ignore_case: false,
                place: Placement::Header {
                    name: "x-custom-token".into(),
                    format: "{secret}".into(),
                },
            }],
            ..Default::default()
        });
        let mut client = h2_client(env.gate_port, "grpc.test", &env_ca).await;
        let (tx, body) = chan();
        tx.send(data("hello")).unwrap();
        let mut t = HeaderMap::new();
        t.insert("x-custom-token", HeaderValue::from_static("attacker"));
        t.insert("x_custom_token", HeaderValue::from_static("attacker"));
        t.insert("x-checksum", HeaderValue::from_static("1"));
        tx.send(Frame::trailers(t)).unwrap();
        drop(tx);
        let r = send(&mut client, grpc("grpc.test", "/test.Echo/Unary", body)).await;
        assert_eq!(r.grpc_status(), Some("0"), "{r:?}");
        let seen = server.seen().pop().unwrap();
        assert_eq!(seen.headers["x-custom-token"], SECRET);
        let trailers = seen.trailers.unwrap();
        let names: Vec<&str> = trailers.keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["x-checksum"]);
    }

    /// A write rule for `/test.Echo/*` on `grpc.test:50051`, gRPC's usual plaintext port.
    fn plain_grpc_rule() -> CompiledRule {
        let mut r = write("grpc", "grpc.test", &["/test.Echo/*"]);
        r.rule.port = Some(50051);
        r
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn grpc_without_tls_is_inspected_on_the_transparent_intake_by_its_authority() {
        let server = H2Server::plain().await;
        // Where the client connected: never dialed, whatever its streams name.
        let chosen = H2Server::plain().await;
        let transparent = free_port();
        let redirect = format!("127.0.0.1:{transparent}=10.99.0.9:50051");
        let env = Env::start_with(
            &[("grpc.test", server.addr), ("10.99.0.9", chosen.addr)],
            &[("LUOTO_TEST_TRANSPARENT", &redirect)],
        );
        env.apply(Policy {
            rules: vec![plain_grpc_rule()],
            ..Default::default()
        });
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", transparent))
            .await
            .unwrap();
        let mut client = h2c_client(tcp).await;
        let at = "grpc.test:50051";

        let r = send(
            &mut client,
            grpc_plain(at, "/test.Echo/Unary", full("hello")),
        )
        .await;
        assert_eq!((r.status, r.data.as_str()), (200, "hello"), "{r:?}");
        assert_eq!(r.grpc_status(), Some("0"), "{r:?}");
        let seen = server.seen().pop().unwrap();
        assert_eq!(seen.version, Version::HTTP_2);
        assert_eq!(seen.uri, "http://grpc.test:50051/test.Echo/Unary");
        assert_eq!(seen.headers["te"], "trailers");

        client.ready().await.unwrap();
        let req = grpc_plain(at, "/test.Echo/Stream", full(""));
        let mut body = client.send_request(req).await.unwrap().into_body();
        assert_eq!(next(&mut body).await, "one");
        server.go.notify_one();
        assert_eq!(next(&mut body).await, "two");

        let r = send(&mut client, grpc_plain(at, "/other.Svc/Get", full(""))).await;
        assert_eq!((r.status, r.grpc_status()), (200, Some("7")), "{r:?}");
        let msg = r.grpc_message();
        assert!(msg.contains("luoto allow -e it grpc.test"), "{msg}");
        let d = denial(&env, "path_not_allowed");
        assert_eq!(d["intake"], "transparent", "{d}");
        assert_eq!(
            (d["host"].as_str(), d["port"].as_u64()),
            (Some("grpc.test"), Some(50051))
        );

        // Each stream is decided by the host it names, on the port the client connected to.
        let r = send(
            &mut client,
            grpc_plain("other.test:50051", "/test.Echo/Unary", full("")),
        )
        .await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");
        denial(&env, "no_rule");
        let r = send(
            &mut client,
            grpc_plain("grpc.test:8080", "/test.Echo/Unary", full("")),
        )
        .await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");
        denial(&env, "invalid_host");

        assert_eq!(
            server.conns.load(Ordering::SeqCst),
            1,
            "one upstream connection"
        );
        assert_eq!(chosen.conns.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_plaintext_grpc_call_to_a_server_without_http2_is_unavailable() {
        let old = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = old.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in old.incoming().flatten() {
                let _ = read_head(&mut s);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let transparent = free_port();
        let redirect = format!("127.0.0.1:{transparent}=10.99.0.9:80");
        let env = Env::start_with(
            &[("old.test", addr)],
            &[("LUOTO_TEST_TRANSPARENT", &redirect)],
        );
        env.apply(Policy {
            rules: vec![write("old", "old.test", &[])],
            ..Default::default()
        });
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", transparent))
            .await
            .unwrap();
        let mut client = h2c_client(tcp).await;
        let r = send(
            &mut client,
            grpc_plain("old.test", "/test.Echo/Unary", full("x")),
        )
        .await;
        assert_eq!(r.grpc_status(), Some("14"), "{r:?}");
        assert!(
            r.grpc_message().contains("upstream request failed"),
            "{r:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn h2c_in_a_connect_is_served_and_other_plaintext_is_told_the_tunnel() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let server = H2Server::plain().await;
        let env = Env::start(&[("grpc.test", server.addr)]);
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![plain_grpc_rule()],
            ..Default::default()
        });
        let at = "grpc.test:50051";
        let tcp = connect_through_gate(env.gate_port, at).await.unwrap();
        let mut client = h2c_client(tcp).await;

        let r = send(
            &mut client,
            grpc_plain(at, "/test.Echo/Unary", full("hello")),
        )
        .await;
        assert_eq!(
            (r.data.as_str(), r.grpc_status()),
            ("hello", Some("0")),
            "{r:?}"
        );
        assert_eq!(server.seen().pop().unwrap().version, Version::HTTP_2);
        let r = send(&mut client, grpc_plain(at, "/other.Svc/Get", full(""))).await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");
        assert_eq!(denial(&env, "path_not_allowed")["intake"], "proxy");
        // The CONNECT decided the destination: a stream may not name another.
        let r = send(
            &mut client,
            grpc_plain("other.test:50051", "/test.Echo/Unary", full("")),
        )
        .await;
        assert_eq!(r.grpc_status(), Some("7"), "{r:?}");
        denial(&env, "invalid_host");

        // A client that ends its CONNECT before it says anything is told the tunnel too.
        drop(connect_through_gate(env.gate_port, at).await.unwrap());
        let d = denial(&env, "not_http");
        let msg = d["message"].as_str().unwrap();
        assert!(
            msg.contains("sent nothing") && msg.contains("--tunnel"),
            "{msg}"
        );

        let mut tcp = connect_through_gate(env.gate_port, at).await.unwrap();
        tcp.write_all(b"\x01\x02\x03 hello").await.unwrap();
        let d = denial(&env, "not_http");
        let msg = d["message"].as_str().unwrap();
        assert!(
            msg.contains("luoto allow -e it grpc.test --port 50051 --tunnel"),
            "{msg}"
        );
        assert_eq!(d["intake"], "proxy");
        assert_eq!(server.conns.load(Ordering::SeqCst), 1);
    }
}

/// The request pipeline end to end, against upstreams on bare sockets that keep what reached
/// them: what a response may carry back, where a dial may go, what a refusal leaves undialed,
/// what a redirect permit admits, the transparent intake, body caps, websockets, IMDS and the
/// upstream connections kept between requests.
mod pipeline {
    use super::*;

    use luoto_shared::policy::DenyRule;

    /// What a raw upstream answers a request with.
    enum Answer {
        /// These bytes, then the connection's next request.
        Reply(Vec<u8>),
        /// These bytes, then whatever comes, echoed: a websocket server after its 101.
        Echo(Vec<u8>),
    }

    /// An HTTP/1.1 server on a bare socket: how many connections it accepted, and each
    /// request's head with the number of the connection it came on.
    struct Raw {
        addr: SocketAddr,
        accepted: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<(usize, String)>>>,
    }

    impl Raw {
        fn start(answer: fn(&str) -> Answer) -> Raw {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (count, log) = (accepted.clone(), seen.clone());
            std::thread::spawn(move || {
                for s in listener.incoming().flatten() {
                    let conn = count.fetch_add(1, Ordering::SeqCst);
                    let log = log.clone();
                    std::thread::spawn(move || serve_raw(s, conn, &log, answer));
                }
            });
            Raw {
                addr,
                accepted,
                seen,
            }
        }

        fn heads(&self) -> Vec<String> {
            let seen = self.seen.lock().unwrap();
            seen.iter().map(|(_, h)| h.clone()).collect()
        }
    }

    fn serve_raw(
        mut s: TcpStream,
        conn: usize,
        log: &Mutex<Vec<(usize, String)>>,
        answer: fn(&str) -> Answer,
    ) {
        while let Ok(head) = read_head(&mut s) {
            if !read_body(&mut s, &head) {
                return;
            }
            log.lock().unwrap().push((conn, head.clone()));
            match answer(&head) {
                Answer::Reply(b) => {
                    if s.write_all(&b).is_err() {
                        return;
                    }
                }
                Answer::Echo(b) => {
                    let _ = s.write_all(&b);
                    let mut r = s.try_clone().unwrap();
                    let _ = std::io::copy(&mut r, &mut s);
                    return;
                }
            }
        }
    }

    /// Read the body `head` announces; whether all of it came.
    fn read_body(s: &mut TcpStream, head: &str) -> bool {
        if let Some(n) = field(head, "content-length") {
            let mut body = vec![0u8; n.parse().unwrap()];
            return s.read_exact(&mut body).is_ok();
        }
        if field(head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
            let mut body = Vec::new();
            let mut b = [0u8; 1];
            while !body.ends_with(b"0\r\n\r\n") {
                if s.read_exact(&mut b).is_err() {
                    return false;
                }
                body.push(b[0]);
            }
        }
        true
    }

    /// The value of header `name` in a message head, in any case.
    fn field(head: &str, name: &str) -> Option<String> {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    }

    /// A request head's target.
    fn target(head: &str) -> &str {
        head.split_whitespace().nth(1).unwrap_or("")
    }

    fn response(status: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut r = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            r.push_str(&format!("{k}: {v}\r\n"));
        }
        r.push_str("\r\n");
        r.push_str(body);
        r.into_bytes()
    }

    fn ok(_: &str) -> Answer {
        Answer::Reply(response("200 OK", &[], "ok"))
    }

    fn static_ref(r: &str) -> BindingSpec {
        BindingSpec::Static {
            secret_ref: r.into(),
        }
    }

    /// Binding `t.key` in header `name` on `host`'s `paths`.
    fn header_injection(host: &str, name: &str, paths: &[&str]) -> Injection {
        Injection {
            binding: "t.key".into(),
            host: host.into(),
            port: None,
            paths: paths.iter().map(|p| p.to_string()).collect(),
            methods: Vec::new(),
            ignore_case: false,
            place: Placement::Header {
                name: name.into(),
                format: "{secret}".into(),
            },
        }
    }

    /// The gate's latest denial with `reason` whose message has `text` (within 10 s).
    fn denial(env: &Env, reason: &str, text: &str) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let r = send(
                env.gate_port,
                b"GET /_sandbox/status HTTP/1.1\r\nHost: gate\r\nConnection: close\r\n\r\n",
            );
            let found = r.json()["recent_denials"].as_array().and_then(|ds| {
                ds.iter()
                    .find(|d| {
                        d["reason"] == reason
                            && d["message"].as_str().is_some_and(|m| m.contains(text))
                    })
                    .cloned()
            });
            if let Some(d) = found {
                return d;
            }
            assert!(
                Instant::now() < deadline,
                "no {reason} denial saying {text:?}: {}",
                r.body
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    const KEY: &str = "real-secret-0123";

    /// The request's `x-api-key` back, by path: in a text body, a JSON member, a header.
    fn echo_key(head: &str) -> Answer {
        let key = field(head, "x-api-key").unwrap_or_default();
        let json = serde_json::json!({ "auth": key, "keep": "x" }).to_string();
        let text = format!("key={key}");
        Answer::Reply(match target(head) {
            "/secret/text" | "/short/text" => {
                response("200 OK", &[("content-type", "text/plain")], &text)
            }
            "/secret/json" => response("200 OK", &[("content-type", "application/json")], &json),
            "/secret/header" => response("200 OK", &[("x-echo", &key)], "ok"),
            _ => response("200 OK", &[], "ok"),
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_credential_coming_back_is_refused_or_taken_out_before_the_sandbox_sees_it() {
        let upstream = Raw::start(echo_key);
        let env = Env::start(&[("api.test", upstream.addr)]);
        env.credentials(
            &[
                ("t.key", static_ref("env:X")),
                ("s.key", static_ref("env:S")),
            ],
            &[("env:X", KEY), ("env:S", "short")],
        );
        let mut short = header_injection("api.test", "x-api-key", &["/short/**"]);
        short.binding = "s.key".into();
        let write = Access::Level(AccessLevel::Write);
        env.apply(Policy {
            rules: vec![rule("write", "api.test", write, &[])],
            injections: vec![
                header_injection("api.test", "x-api-key", &["/secret/**"]),
                short,
            ],
            ..Default::default()
        });
        let get = |path: &str| {
            let url = format!("http://api.test{path}");
            env.request("GET", &url, &[("accept-encoding", "gzip")], b"")
        };

        for path in ["/secret/text", "/secret/header"] {
            let r = get(path);
            assert_eq!(r.status, 502, "{path}: {}", r.head);
            assert!(
                r.body.contains("carried the request's credential back"),
                "{}",
                r.body
            );
            assert!(!r.head.contains(KEY) && !r.body.contains(KEY), "{path}");
        }
        let r = get("/secret/json");
        assert_eq!(r.status, 200, "{}", r.head);
        assert_eq!(r.json(), serde_json::json!({ "keep": "x" }));
        // Screening reads the response: it is asked for uncompressed.
        let heads = upstream.heads();
        assert_eq!(heads.len(), 3);
        for h in &heads {
            let encoding = field(h, "accept-encoding");
            assert_eq!(encoding.as_deref(), Some("identity"), "{h}");
        }
        // A credential under eight bytes can't be told from other text: not screened.
        let r = get("/short/text");
        assert_eq!(
            (r.status, r.body.as_str()),
            (200, "key=short"),
            "{}",
            r.head
        );
        let encoding = field(&upstream.heads()[3], "accept-encoding");
        assert_eq!(encoding.as_deref(), Some("gzip"));

        // TRACE echoes the request; a `;` reads one path to the rules and another to servers.
        for (method, path) in [("TRACE", "/secret/text"), ("GET", "/a;x/secret/text")] {
            let r = env.request(method, &format!("http://api.test{path}"), &[], b"");
            assert!(
                r.status == 403 && r.denied("guard"),
                "{method} {path}: {}",
                r.head
            );
        }
        assert_eq!(upstream.heads().len(), 4);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_credential_over_plain_http_goes_only_to_a_private_address() {
        // This machine, as luoto names it, at a public address: a credential sent there in the
        // clear would cross the network.
        let env = Env::start_with(&[], &[("LUOTO_HOST_GATEWAY", "8.8.4.4")]);
        env.credentials(&[("t.key", static_ref("env:X"))], &[("env:X", KEY)]);
        let here = luoto_shared::THIS_MACHINE;
        let mut model = read("model-server", here);
        model.rule.allow_private = true;
        env.apply(Policy {
            rules: vec![model],
            injections: vec![header_injection(here, "x-api-key", &[])],
            plain_http_credentials: vec![here.into()],
            ..Default::default()
        });
        let r = env.get(&format!("http://{here}/v1/models"));
        assert!(r.status == 403 && r.denied("guard"), "{}", r.head);
        assert!(r.body.contains("resolves elsewhere"), "{}", r.body);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_refused_https_request_opens_no_connection_upstream() {
        let env_ca = TestCa::new("luoto sandbox CA (it)");
        let upstream = Raw::start(ok);
        let env = Env::start(&[("denied.test", upstream.addr), ("ro.test", upstream.addr)]);
        env_ca.install(&env);
        env.apply(Policy {
            rules: vec![read("ro", "ro.test")],
            ..Default::default()
        });
        for (method, host, path, code) in [
            ("GET", "denied.test", "/x", "no_rule"),
            ("POST", "ro.test", "/x", "method_not_allowed"),
            ("GET", "ro.test", "/x/../y", "guard"),
        ] {
            let authority = format!("{host}:443");
            let mut tls = connect_tls(env.gate_port, &authority, host, &env_ca).unwrap();
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let r = exchange(&mut tls, raw.as_bytes());
            assert!(
                r.status == 403 && r.denied(code),
                "{method} {host}{path}: {}",
                r.head
            );
        }
        assert_eq!(upstream.accepted.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_redirect_permit_is_a_plain_read_of_that_url_and_opens_nothing_more() {
        let to = |status: u16, location: &str| {
            ResponseTemplate::new(status).insert_header("location", location)
        };
        let feed = MockServer::start().await;
        for (m, p, status, location) in [
            (
                "GET",
                "/dl/denied",
                303,
                "http://s1.blob.test/denied/X.blob?sig=1",
            ),
            ("GET", "/dl/hop", 303, "http://s1.blob.test/hop?sig=2"),
            ("GET", "/dl/read", 303, "http://s1.blob.test/read?sig=3"),
            ("POST", "/dl/post", 307, "http://s1.blob.test/posted?sig=4"),
        ] {
            Mock::given(method(m))
                .and(path(p))
                .respond_with(to(status, location))
                .mount(&feed)
                .await;
        }
        let storage = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hop"))
            .respond_with(to(302, "http://s1.blob.test/next?sig=5"))
            .mount(&storage)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("reached"))
            .mount(&storage)
            .await;
        let env = Env::start(&[
            ("feed.test", *feed.address()),
            ("s1.blob.test", *storage.address()),
        ]);
        let blobs = vec!["*.blob.test".to_string()];
        let write = Access::Level(AccessLevel::Write);
        env.apply(Policy {
            rules: vec![rule("feed", "feed.test", write, &["/dl/**"])],
            denies: vec![DenyRule {
                host: "*.blob.test".into(),
                paths: vec!["/denied/**".into()],
                methods: vec![],
                reason: "denied by a [[deny]] rule".into(),
            }],
            redirects: vec![
                Redirect {
                    host: "feed.test".into(),
                    to: blobs.clone(),
                    ..Default::default()
                },
                // Storage that redirects within itself.
                Redirect {
                    host: "*.blob.test".into(),
                    to: blobs,
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        let follow = |m: &str, from: &str| {
            let r = env.request(m, &format!("http://feed.test{from}"), &[], b"");
            assert_eq!(r.status / 100, 3, "{from}: {}", r.head);
        };
        let refused = |r: &Reply| r.status == 403 && !r.body.contains("reached");

        // An explicit deny refuses what a redirect named.
        follow("GET", "/dl/denied");
        let r = env.get("http://s1.blob.test/denied/X.blob?sig=1");
        assert!(r.status == 403 && r.denied("explicit"), "{}", r.head);

        // The redirect of a response to a permitted request opens nothing.
        follow("GET", "/dl/hop");
        assert_eq!(env.get("http://s1.blob.test/hop?sig=2").status, 302);
        assert!(refused(&env.get("http://s1.blob.test/next?sig=5")));

        // Only a read's redirect opens a URL.
        follow("POST", "/dl/post");
        assert!(refused(&env.get("http://s1.blob.test/posted?sig=4")));

        // A permit is for reading the URL: no websocket, no body.
        follow("GET", "/dl/read");
        let url = "http://s1.blob.test/read?sig=3";
        let upgrade = [("upgrade", "websocket"), ("connection", "upgrade")];
        let r = env.request("GET", url, &upgrade, b"");
        assert!(refused(&r), "an upgrade: {}", r.head);
        let r = env.request("GET", url, &[], b"body");
        assert!(refused(&r), "a body: {}", r.head);
        assert_eq!(env.get(url).body, "reached");
        let seen = storage.received_requests().await.unwrap();
        assert!(seen.iter().all(|r| r.body.is_empty()));
        assert!(seen.iter().all(|r| !r.headers.contains_key("upgrade")));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn the_transparent_intake_takes_http_where_its_host_says_and_nothing_else() {
        let api = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("api"))
            .mount(&api)
            .await;
        // Where the client connected: never dialed, whatever the request names.
        let chosen = Raw::start(ok);
        let transparent = free_port();
        let redirect = format!("127.0.0.1:{transparent}=10.99.0.9:80");
        let env = Env::start_with(
            &[("api.test", *api.address()), ("10.99.0.9", chosen.addr)],
            &[("LUOTO_TEST_TRANSPARENT", &redirect)],
        );
        env.apply(Policy {
            rules: vec![read("api", "api.test")],
            ..Default::default()
        });
        let get = |host: &str| {
            let raw = format!("GET / HTTP/1.1\r\n{host}Connection: close\r\n\r\n");
            send(transparent, raw.as_bytes())
        };

        let r = get("Host: api.test\r\n");
        assert_eq!((r.status, r.body.as_str()), (200, "api"), "{}", r.head);
        let r = get("Host: unknown.test\r\n");
        assert!(r.status == 403 && r.denied("no_rule"), "{}", r.head);
        let r = get("");
        assert_eq!(r.status, 400, "{}", r.head);
        assert!(r.body.contains("without a Host header"), "{}", r.body);

        // Nothing but HTTP leaves this way.
        for (bytes, said) in [
            (&b"SSH-2.0-x\r\n"[..], "SSH to 10.99.0.9:80"),
            (
                &[0x01, 0x02, 0x03, 0xff][..],
                "non-HTTP connection to 10.99.0.9:80",
            ),
        ] {
            let r = send(transparent, bytes);
            assert_eq!(r.status, 0, "{said}: {}", r.head);
            denial(&env, "not_http", said);
        }
        assert_eq!(chosen.accepted.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_connection_to_a_fake_address_no_name_holds_is_closed() {
        let transparent = free_port();
        let redirect = format!("127.0.0.1:{transparent}=198.18.5.5:80");
        let api = Raw::start(ok);
        let env = Env::start_with(
            &[("api.test", api.addr)],
            &[("LUOTO_TEST_TRANSPARENT", &redirect)],
        );
        env.apply(Policy {
            rules: vec![read("api", "api.test")],
            ..Default::default()
        });
        let r = send(
            transparent,
            b"GET / HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 0, "{}", r.head);
        denial(&env, "not_http", "unknown or expired fake address");
        assert_eq!(api.accepted.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_rules_body_cap_holds_for_a_chunked_upload_too() {
        let upstream = Raw::start(ok);
        let env = Env::start(&[("up.test", upstream.addr)]);
        let mut capped = rule("up", "up.test", Access::Level(AccessLevel::Write), &[]);
        capped.rule.max_body = Some(4);
        env.apply(Policy {
            rules: vec![capped],
            ..Default::default()
        });
        let post = |framing: &str, body: &str| {
            let raw = format!(
                "POST http://up.test/u HTTP/1.1\r\nHost: up.test\r\n{framing}\r\n\
                 Connection: close\r\n\r\n{body}"
            );
            send(env.gate_port, raw.as_bytes())
        };
        let chunked = "Transfer-Encoding: chunked";
        let r = post(chunked, "4\r\nhell\r\n0\r\n\r\n");
        assert_eq!(r.status, 200, "{}", r.head);
        let r = post(chunked, "2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");
        assert_eq!(r.status, 502, "{}", r.head);
        assert!(
            r.body.contains("exceeded the rule's size cap"),
            "{}",
            r.body
        );
        let r = post("Content-Length: 5", "hello");
        assert!(r.status == 403 && r.denied("body_too_large"), "{}", r.head);
        assert_eq!(upstream.heads().len(), 1);
    }

    /// A websocket server for an upgrade to websocket, `ok` for anything else.
    fn upgrades(head: &str) -> Answer {
        if field(head, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
            return Answer::Echo(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\n\r\n"
                    .to_vec(),
            );
        }
        ok(head)
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_websocket_opens_only_under_a_rule_with_ws_and_then_passes_both_ways() {
        let upstream = Raw::start(upgrades);
        let env = Env::start(&[("ws.test", upstream.addr), ("plain.test", upstream.addr)]);
        let mut ws = read("ws", "ws.test");
        ws.rule.ws = true;
        env.apply(Policy {
            rules: vec![ws, read("plain", "plain.test")],
            ..Default::default()
        });
        let upgrade = |host: &str, value: &str, connection: &str| {
            format!(
                "GET http://{host}/chat HTTP/1.1\r\nHost: {host}\r\nUpgrade: {value}\r\n\
                 Connection: {connection}\r\n\r\n"
            )
        };

        for value in ["websocket", "WebSocket", "foo, websocket"] {
            let raw = upgrade("plain.test", value, "Upgrade, close");
            let r = send(env.gate_port, raw.as_bytes());
            assert!(
                r.status == 403 && r.denied("websocket_not_allowed"),
                "{value}: {}",
                r.head
            );
        }
        assert!(upstream.heads().is_empty());

        let mut s = TcpStream::connect(("127.0.0.1", env.gate_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(upgrade("ws.test", "websocket", "Upgrade").as_bytes())
            .unwrap();
        let head = read_head(&mut s).unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        for msg in [b"ping", b"pong"] {
            s.write_all(msg).unwrap();
            let mut echo = [0u8; 4];
            s.read_exact(&mut echo).unwrap();
            assert_eq!(&echo, msg);
        }

        // Another upgrade isn't passed on: the server gets the request without it.
        let raw = "GET http://plain.test/h2c HTTP/1.1\r\nHost: plain.test\r\nUpgrade: h2c\r\n\
                   Connection: Upgrade, HTTP2-Settings, close\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
        let r = send(env.gate_port, raw.as_bytes());
        assert_eq!(r.status, 200, "{}", r.head);
        let head = upstream.heads().pop().unwrap();
        assert_eq!(target(&head), "/h2c");
        assert!(field(&head, "upgrade").is_none(), "{head}");
        assert!(field(&head, "http2-settings").is_none(), "{head}");
        let connection = field(&head, "connection").unwrap_or_default();
        assert!(
            !connection.to_ascii_lowercase().contains("upgrade"),
            "{head}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn imds_hands_out_no_token_it_cannot_make_a_placeholder_of() {
        let env = Env::start(&[]);
        env.credentials(
            &[("azure-arm", static_ref("env:ARM"))],
            &[("env:ARM", "opaque-secret-value")],
        );
        env.apply(azure_policy());
        let r = env.imds(ARM);
        assert_eq!(r.status, 500, "{}", r.body);
        assert_eq!(r.json()["error"], "server_error");
        assert!(!r.body.contains("opaque-secret-value"), "{}", r.body);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "spawns binaries; run with `just it`"]
    async fn a_kept_upstream_connection_carries_requests_to_its_own_destination_only() {
        let upstream = Raw::start(ok);
        let env = Env::start(&[("a.test", upstream.addr), ("b.test", upstream.addr)]);
        let mut other_port = read("a-8081", "a.test");
        other_port.rule.port = Some(8081);
        env.apply(Policy {
            rules: vec![read("a", "a.test"), read("b", "b.test"), other_port],
            ..Default::default()
        });
        let mut s = TcpStream::connect(("127.0.0.1", env.gate_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        for url in [
            "http://a.test/1",
            "http://b.test/2",
            "http://a.test:8081/3",
            "http://a.test/4",
        ] {
            let host = url.trim_start_matches("http://").split('/').next().unwrap();
            let raw = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            s.write_all(raw.as_bytes()).unwrap();
            let head = read_head(&mut s).unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "{url}: {head}");
            let mut body = [0u8; 2];
            s.read_exact(&mut body).unwrap();
        }
        let mut by_conn: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for (conn, head) in upstream.seen.lock().unwrap().iter() {
            let host = field(head, "host").unwrap_or_default();
            by_conn
                .entry(*conn)
                .or_default()
                .push(format!("{host}{}", target(head)));
        }
        let kept: Vec<Vec<String>> = by_conn.into_values().collect();
        assert_eq!(
            kept,
            [
                vec!["a.test/1", "a.test/4"],
                vec!["b.test/2"],
                vec!["a.test:8081/3"]
            ]
        );
    }
}

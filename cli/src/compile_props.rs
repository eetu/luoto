//! Properties of the policy [`compile`] makes of an env's servers and credentials, whatever mix
//! of them it names: each credential reaches its own host, port, paths and methods and nothing
//! else; no request carries two credentials in one place; client auth is stripped exactly
//! where a credential applies; a known API opens its endpoints with its methods and nothing it
//! keeps closed, unless the server's own `paths` say so; a provider's host keeps the provider's
//! guards; a config that can't work is refused, naming what to change, and `luoto server add`
//! then leaves the file as it was; and a host reads the same however it is written.
//!
//! [`Model`] says what should happen from the config as a person wrote it and the data files
//! (`shared/apis`, `shared/providers`), not from what `compile` made. A new credential kind or
//! API joins the generators here, and its rules join the model.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

use luoto_shared::apis::Api;
use luoto_shared::creds::Placement;
use luoto_shared::glob;
use luoto_shared::policy::{AccessLevel, Decision, Policy, READ_METHODS, RequestInfo};
use luoto_shared::profiles::{self, Provider};

use super::{Compiled, compile};
use crate::config::{EnvConfig, EnvFile, Server};

const HERE: &str = luoto_shared::THIS_MACHINE;

/// A fixed seed, so every run tries the same cases (and a failure is found again by rerunning);
/// `PROPTEST_RNG_SEED` explores others. A failure found becomes a named test in compile.rs.
fn config(cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(0x6c75_6f74_6f00),
        failure_persistence: None,
        ..Config::default()
    }
}

fn api(name: &str) -> &'static Api {
    static APIS: OnceLock<Vec<Api>> = OnceLock::new();
    APIS.get_or_init(|| luoto_shared::apis::all().collect())
        .iter()
        .find(|a| a.name == name)
        .expect("a known API")
}

fn provider(name: &str) -> &'static Provider {
    static PROVIDERS: OnceLock<Vec<Provider>> = OnceLock::new();
    PROVIDERS
        .get_or_init(|| {
            profiles::provider_names()
                .filter_map(profiles::provider)
                .collect()
        })
        .iter()
        .find(|p| p.name == name)
        .expect("a known provider")
}

/// What a known API keeps closed, as its file's `closed` says it: none of these opens on a
/// server that names the API without a `paths` of its own covering it.
fn closed(api: &str) -> &'static [&'static str] {
    match api {
        "openai" => &[
            "/v1/files",
            "/v1/files/f1",
            "/v1/uploads",
            "/v1/batches",
            "/v1/fine_tuning/jobs",
            "/v1/assistants",
            "/v1/threads",
            "/v1/vector_stores",
            "/v1/realtime",
            "/v1/conversations",
            "/v1/responses/r1",
        ],
        "anthropic" => &[
            "/v1/messages/batches",
            "/v1/files",
            "/v1/skills",
            "/v1/organizations/o1",
            "/v1/complete",
        ],
        "ollama" => &[
            "/api/pull",
            "/api/push",
            "/api/create",
            "/api/copy",
            "/api/delete",
            "/api/blobs/sha256-0",
        ],
        other => panic!("say what {other} keeps closed"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    Local,
    Lan,
    Lan6,
    Named,
    Internet,
    OpenAi,
    Anthropic,
    Gemini,
}

impl Host {
    const ALL: [Host; 8] = [
        Host::Local,
        Host::Lan,
        Host::Lan6,
        Host::Named,
        Host::Internet,
        Host::OpenAi,
        Host::Anthropic,
        Host::Gemini,
    ];

    /// The host the gate names and matches.
    fn canonical(self) -> &'static str {
        match self {
            Host::Local => HERE,
            Host::Lan => "192.168.1.50",
            Host::Lan6 => "fd00::1",
            Host::Named => "gpu.lan",
            Host::Internet => "api.example.com",
            Host::OpenAi => "api.openai.com",
            Host::Anthropic => "api.anthropic.com",
            Host::Gemini => "generativelanguage.googleapis.com",
        }
    }

    /// Ways a person writes it in a server's `url`, the first as luoto writes it.
    fn spellings(self) -> &'static [&'static str] {
        match self {
            Host::Local => &[
                "localhost",
                "LOCALHOST",
                "localhost.",
                "127.0.0.1",
                "127.1",
                "[::1]",
                "[0:0:0:0:0:0:0:1]",
            ],
            Host::Lan => &["192.168.1.50"],
            Host::Lan6 => &["[fd00::1]", "[FD00::1]", "[fd00:0:0:0:0:0:0:1]"],
            Host::Named => &["gpu.lan", "GPU.lan", "gpu.lan."],
            Host::Internet => &["api.example.com", "API.Example.COM", "api.example.com."],
            Host::OpenAi => &["api.openai.com", "API.OPENAI.COM", "api.openai.com."],
            Host::Anthropic => &["api.anthropic.com", "Api.Anthropic.com."],
            Host::Gemini => &[
                "generativelanguage.googleapis.com",
                "GenerativeLanguage.googleapis.com.",
            ],
        }
    }

    /// The provider whose API host it is.
    fn provider(self) -> Option<&'static str> {
        match self {
            Host::OpenAi => Some("openai"),
            Host::Anthropic => Some("anthropic"),
            Host::Gemini => Some("gemini"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    Bearer,
    Header,
    Param,
}

#[derive(Debug, Clone)]
struct Srv {
    host: Host,
    spelling: usize,
    port: u16,
    https: bool,
    base: &'static str,
    api: Vec<&'static str>,
    paths: Vec<&'static str>,
    methods: Vec<&'static str>,
    token: bool,
    place: Place,
    ws: bool,
}

#[derive(Debug, Clone)]
struct Env {
    servers: Vec<Srv>,
    /// Providers with an `api_key`.
    providers: Vec<&'static str>,
    /// `[credentials.custom.c<i>]`: its host and whether it writes.
    customs: Vec<(Host, bool)>,
    /// An `[[allow]]` of every method on the host and port of the server at this index.
    user_rule: Option<usize>,
}

const APIS: [&str; 3] = ["anthropic", "openai", "ollama"];
const PROVIDERS: [&str; 3] = ["openai", "anthropic", "gemini"];
const OWN_PATHS: [&str; 5] = ["/v1/**", "/ocr/**", "/v1/jobs/*", "/admin", "/api/**"];
const METHODS: [&str; 4] = ["GET", "POST", "PUT", "DELETE"];
const PORTS: [u16; 6] = [8000, 8080, 9000, 443, 80, 8443];

fn srv() -> impl Strategy<Value = Srv> {
    (
        (
            prop::sample::select(Host::ALL.to_vec()),
            0usize..8,
            prop::sample::select(PORTS.to_vec()),
            prop::bool::weighted(0.1),
            prop::sample::select(vec!["", "/proxy"]),
        ),
        (
            prop::sample::subsequence(APIS.to_vec(), 0..=2),
            prop::sample::subsequence(OWN_PATHS.to_vec(), 0..=2),
            // Mostly none, as most servers are: one config in two compiles.
            prop_oneof![
                2 => Just(Vec::new()),
                1 => prop::sample::subsequence(METHODS.to_vec(), 1..=2),
            ],
            any::<bool>(),
            prop::sample::select(vec![Place::Bearer, Place::Header, Place::Param]),
            prop::bool::weighted(0.12),
        ),
    )
        .prop_map(
            |((host, spelling, port, odd, base), (api, paths, methods, token, place, ws))| Srv {
                host,
                spelling: spelling % host.spellings().len(),
                port,
                // Mostly as such a server is (plain HTTP on this machine, HTTPS elsewhere),
                // sometimes the other way.
                https: (host != Host::Local) != odd,
                base,
                api,
                paths,
                methods,
                token,
                place,
                ws,
            },
        )
}

fn env() -> impl Strategy<Value = Env> {
    let custom = (
        prop::sample::select(vec![
            Host::Internet,
            Host::OpenAi,
            Host::Anthropic,
            Host::Named,
        ]),
        any::<bool>(),
    );
    (
        prop::collection::vec(srv(), 0..=4),
        prop::sample::subsequence(PROVIDERS.to_vec(), 0..=2),
        prop::collection::vec(custom, 0..=2),
        prop::option::weighted(0.3, 0usize..4),
    )
        .prop_map(|(servers, providers, customs, user_rule)| Env {
            user_rule: user_rule.filter(|i| *i < servers.len()),
            servers,
            providers,
            customs,
        })
}

fn list(items: &[&str]) -> String {
    let quoted: Vec<String> = items.iter().map(|i| format!("\"{i}\"")).collect();
    format!("[{}]", quoted.join(", "))
}

/// The env's file as a person writes it: each server's host as they spelled it, or as luoto
/// writes it.
fn render(e: &Env, spelled: bool) -> String {
    let mut t = String::new();
    for (i, s) in e.servers.iter().enumerate() {
        let host = s.host.spellings()[if spelled { s.spelling } else { 0 }];
        let scheme = if s.https { "https" } else { "http" };
        t.push_str(&format!(
            "[servers.s{i}]\nurl = \"{scheme}://{host}:{}{}\"\n",
            s.port, s.base
        ));
        if !s.api.is_empty() {
            t.push_str(&format!("api = {}\n", list(&s.api)));
        }
        if !s.paths.is_empty() {
            t.push_str(&format!("paths = {}\n", list(&s.paths)));
        }
        if !s.methods.is_empty() {
            t.push_str(&format!("methods = {}\n", list(&s.methods)));
        }
        if s.token {
            t.push_str(&format!("token = \"env:S{i}\"\n"));
            match s.place {
                Place::Bearer => {}
                Place::Header => t.push_str("header = \"x-api-key\"\n"),
                Place::Param => t.push_str("param = \"key\"\n"),
            }
        }
        if s.ws {
            t.push_str("ws = true\n");
        }
        if s.host == Host::Named {
            t.push_str("private = true\n");
        }
        t.push('\n');
    }
    for p in &e.providers {
        t.push_str(&format!("[credentials.{p}]\napi_key = \"env:P_{p}\"\n\n"));
    }
    for (i, (h, write)) in e.customs.iter().enumerate() {
        t.push_str(&format!(
            "[credentials.custom.c{i}]\nhost = \"{}\"\nsecret = \"env:C{i}\"\nwrite = {write}\n\n",
            h.canonical()
        ));
    }
    if let Some(i) = e.user_rule {
        let s = &e.servers[i];
        t.push_str(&format!(
            "[[allow]]\nhost = \"{}\"\nport = {}\naccess = \"write\"\nallow_private = true\n\n",
            s.host.canonical(),
            s.port
        ));
    }
    t
}

fn compiled(text: &str) -> anyhow::Result<Compiled> {
    let cfg: EnvConfig = toml::from_str(text)?;
    compile("t", &cfg, None, &[])
}

fn web(port: u16) -> bool {
    port == 80 || port == 443
}

fn reads(method: &str) -> bool {
    READ_METHODS.contains(&method)
}

/// A request as the gate sees it once it has read the host.
#[derive(Debug, Clone)]
struct Req<'a> {
    host: &'static str,
    port: u16,
    method: &'static str,
    path: &'a str,
    ws: bool,
}

/// Where a credential goes on a request, as the gate writes it.
fn place(p: &Placement) -> (char, String) {
    match p {
        Placement::Header { name, .. } => ('h', name.to_ascii_lowercase()),
        Placement::Basic { .. } => ('h', "authorization".into()),
        Placement::Query { param } => ('q', param.clone()),
    }
}

/// A server as the model reads it.
struct SrvModel<'a> {
    s: &'a Srv,
    /// Its APIs' endpoints under its base.
    endpoints: Vec<String>,
    api_methods: Vec<String>,
    paths: Vec<String>,
    /// With neither `api` nor `paths`: what is under its address's path (empty, every path).
    rest: Option<Vec<String>>,
}

impl SrvModel<'_> {
    /// Whether the server takes `r`'s path and method, websockets aside: its APIs' endpoints
    /// with their methods (`methods` narrowing them), its own paths with `methods` (else every
    /// method), and with neither, what is under its address's path.
    fn takes(&self, r: &Req) -> bool {
        let s = self.s;
        if r.host != s.host.canonical() || r.port != s.port {
            return false;
        }
        let own = s.methods.is_empty() || s.methods.contains(&r.method);
        let api = !self.endpoints.is_empty()
            && glob::matches_any(&self.endpoints, false, r.path)
            && self.api_methods.iter().any(|m| m == r.method);
        let paths = !self.paths.is_empty() && glob::matches_any(&self.paths, false, r.path);
        let rest = self
            .rest
            .as_ref()
            .is_some_and(|p| glob::matches_any(p, false, r.path));
        own && (api || paths || rest)
    }

    fn allows(&self, r: &Req) -> bool {
        self.takes(r) && (!r.ws || self.s.ws)
    }
}

/// A host a provider's credential goes to, as its file says.
struct ProviderHost {
    provider: &'static Provider,
    host: &'static str,
    paths: &'static [String],
    access: AccessLevel,
}

/// What should happen, from the config as written and the data files alone.
struct Model<'a> {
    e: &'a Env,
    servers: Vec<SrvModel<'a>>,
    provider_hosts: Vec<ProviderHost>,
}

impl<'a> Model<'a> {
    fn new(e: &'a Env) -> Self {
        let servers = e
            .servers
            .iter()
            .map(|s| SrvModel {
                s,
                endpoints: s
                    .api
                    .iter()
                    .flat_map(|a| api(a).paths.iter().map(|p| format!("{}{p}", s.base)))
                    .collect(),
                api_methods: s.api.iter().flat_map(|a| api(a).methods.clone()).collect(),
                paths: s.paths.iter().map(|p| p.to_string()).collect(),
                rest: (s.api.is_empty() && s.paths.is_empty()).then(|| {
                    if s.base.is_empty() {
                        Vec::new()
                    } else {
                        vec![s.base.to_string(), format!("{}/**", s.base)]
                    }
                }),
            })
            .collect();
        let provider_hosts = e
            .providers
            .iter()
            .flat_map(|name| {
                let p = provider(name);
                p.hosts(false)
                    .into_iter()
                    .map(move |(host, paths, access)| ProviderHost {
                        provider: p,
                        host,
                        paths,
                        access,
                    })
            })
            .collect();
        Model {
            e,
            servers,
            provider_hosts,
        }
    }

    fn providers(&self) -> impl Iterator<Item = &'static Provider> + '_ {
        self.e.providers.iter().map(|p| provider(p))
    }

    /// Whether a provider's credential goes to `host`.
    fn provider_host(&self, host: &str) -> bool {
        self.provider_hosts.iter().any(|h| h.host == host)
    }

    /// Why `compile` should refuse the config, as words one of which its refusal names; empty
    /// for one that works.
    fn refusals(&self) -> Vec<&'static str> {
        let e = self.e;
        let mut out = Vec::new();
        for s in &e.servers {
            if s.token && !s.https && s.host != Host::Local {
                out.push("HTTPS");
            }
            if !s.api.is_empty()
                && !s.methods.is_empty()
                && !s.methods.iter().any(|m| matches!(*m, "GET" | "POST"))
            {
                out.push("`methods`");
            }
            if s.ws && s.host.provider().is_some() {
                out.push("`ws`");
            }
        }
        for (i, a) in e.servers.iter().enumerate() {
            for b in &e.servers[i + 1..] {
                if a.host == b.host && a.port == b.port && (a.token || b.token) {
                    out.push("keep one entry");
                }
            }
        }
        // A server's token where another credential goes on its host and port.
        for s in e.servers.iter().filter(|s| s.token) {
            let provider = self.providers().any(|p| {
                s.port == 443
                    && p.hosts(false)
                        .iter()
                        .any(|(h, ..)| *h == s.host.canonical())
            });
            let custom = e.customs.iter().any(|(h, _)| *h == s.host);
            if provider || custom {
                out.push("keep one");
            }
        }
        // Two credentials in one header of a request to a host.
        for (i, (h, _)) in e.customs.iter().enumerate() {
            let custom = e.customs[i + 1..].iter().any(|(o, _)| o == h);
            let provider = self.providers().any(|p| {
                p.auth["api_key"].header == "authorization"
                    && p.hosts(false).iter().any(|(x, ..)| *x == h.canonical())
            });
            if custom || provider {
                out.push("keep one");
            }
        }
        out
    }

    /// The bindings whose credential should go on `r`.
    fn bindings(&self, r: &Req) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (i, m) in self.servers.iter().enumerate() {
            if m.s.token && m.takes(r) {
                out.insert(format!("server.s{i}"));
            }
        }
        for (i, (h, write)) in self.e.customs.iter().enumerate() {
            if r.host == h.canonical() && (*write || reads(r.method)) {
                out.insert(format!("custom.c{i}"));
            }
        }
        for h in &self.provider_hosts {
            let reaches = h.host == r.host
                && r.port == 443
                && glob::matches_any(h.paths, false, r.path)
                && (h.access == AccessLevel::Write || reads(r.method));
            if reaches {
                out.insert(format!("{}.api_key", h.provider.name));
            }
        }
        out
    }

    /// Whether the client's own credentials are stripped from requests to `host` on `port`: a
    /// credential goes there on some path, on that port, or on 80 or 443 for either.
    fn stripped(&self, host: &str, port: u16) -> bool {
        let server = self.e.servers.iter().any(|s| {
            s.token
                && s.host.canonical() == host
                && if web(s.port) {
                    web(port)
                } else {
                    s.port == port
                }
        });
        let custom = self.e.customs.iter().any(|(h, _)| h.canonical() == host);
        server || custom || (web(port) && self.provider_host(host))
    }

    /// Whether a provider's or custom credential's own rule may open `host`.
    fn others_open(&self, host: &str) -> bool {
        self.provider_host(host) || self.e.customs.iter().any(|(h, _)| h.canonical() == host)
    }

    fn user_allows(&self, r: &Req) -> bool {
        self.e.user_rule.is_some_and(|i| {
            let s = &self.e.servers[i];
            s.host.canonical() == r.host && s.port == r.port && !r.ws
        })
    }

    /// A provider's denies (its files and batches) beat every allow on its host.
    fn provider_denies(&self, r: &Req) -> bool {
        self.providers().any(|p| {
            p.host == r.host
                && p.deny
                    .iter()
                    .any(|d| glob::matches_any(&d.paths, true, r.path))
        })
    }
}

/// Paths to try: the APIs' endpoints and what they keep closed, the servers' own paths, what
/// nothing names, and some of each under a base path.
fn paths(e: &Env) -> Vec<String> {
    let mut out: BTreeSet<String> = [
        "/",
        "/admin",
        "/v1/models",
        "/v1/models/m",
        "/v1/messages",
        "/v1/messages/count_tokens",
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/audio/speech",
        "/v1/jobs/1",
        "/v1/jobs/1/log",
        "/ocr/page",
        "/api/chat",
        "/api/embed",
        "/v1beta/models/gemini",
        "/v1beta/files",
        "/upload/x",
    ]
    .iter()
    .map(|p| p.to_string())
    .collect();
    out.extend(APIS.iter().flat_map(|a| closed(a)).map(|p| p.to_string()));
    if e.servers.iter().any(|s| !s.base.is_empty()) {
        out.extend(
            [
                "",
                "/",
                "/admin",
                "/v1/models/m",
                "/v1/messages",
                "/v1/messages/batches",
                "/v1/chat/completions",
                "/v1/files",
                "/v1/responses/r1",
                "/v1/jobs/1",
                "/api/chat",
                "/api/pull",
            ]
            .iter()
            .map(|p| format!("/proxy{p}")),
        );
    }
    out.into_iter().collect()
}

/// Every host and port a server or credential names, a port beside each server's and its
/// host's 443, and a host nothing names.
fn addresses(e: &Env) -> Vec<(&'static str, u16)> {
    let mut at: Vec<(&'static str, u16)> = Vec::new();
    let mut add = |h: Host, ports: &[u16]| {
        for p in ports {
            if !at.contains(&(h.canonical(), *p)) {
                at.push((h.canonical(), *p));
            }
        }
    };
    for s in &e.servers {
        add(s.host, &[s.port, s.port + 1, 443]);
    }
    for h in Host::ALL {
        if h.provider().is_some_and(|p| e.providers.contains(&p)) {
            add(h, &[443, 80]);
        }
    }
    for (h, _) in &e.customs {
        add(*h, &[443, 80, 8000]);
    }
    add(Host::Internet, &[443]);
    at
}

fn decide(p: &Policy, r: &Req) -> Decision {
    p.decide(
        &RequestInfo {
            host: r.host,
            port: r.port,
            method: r.method,
            path: r.path,
            websocket: r.ws,
            content_length: None,
        },
        chrono::Utc::now(),
    )
}

/// Every request against the model, for a config `compile` took.
fn check_requests(e: &Env, c: &Compiled) -> Result<(), TestCaseError> {
    let m = Model::new(e);
    let p = &c.policy;
    let paths = paths(e);
    for (host, port) in addresses(e) {
        let credentialed = p.is_credentialed(host, port);
        prop_assert_eq!(
            credentialed,
            m.stripped(host, port),
            "client auth on {}:{}",
            host,
            port
        );
        let (headers, params) = p.credential_names(host, port);
        let others_open = m.others_open(host);
        for path in &paths {
            for (method, ws) in METHODS.iter().map(|m| (*m, false)).chain([("GET", true)]) {
                let r = Req {
                    host,
                    port,
                    method,
                    path,
                    ws,
                };
                let got = p.injections_for(method, host, port, path);
                let bindings: BTreeSet<String> = got.iter().map(|i| i.binding.clone()).collect();
                prop_assert_eq!(&bindings, &m.bindings(&r), "credentials on {:?}", r);
                for (i, a) in got.iter().enumerate() {
                    for b in &got[i + 1..] {
                        if a.binding != b.binding {
                            prop_assert_ne!(place(&a.place), place(&b.place), "{:?}", r);
                        }
                    }
                    // What the client sent in its place never goes on beside it.
                    let (kind, name) = place(&a.place);
                    let stripped = match kind {
                        'h' => headers.iter().any(|h| h.eq_ignore_ascii_case(&name)),
                        _ => params.contains(&name.as_str()),
                    };
                    prop_assert!(credentialed && stripped, "{} kept on {:?}", name, r);
                }
                let expected = m.servers.iter().any(|s| s.allows(&r)) || m.user_allows(&r);
                let allowed = matches!(decide(p, &r), Decision::Allow { .. });
                if expected {
                    prop_assert!(allowed || m.provider_denies(&r), "refused {:?}", r);
                } else if !others_open {
                    prop_assert!(!allowed, "allowed {:?}", r);
                }
            }
        }
    }
    // A token goes over plain HTTP only to this machine.
    for h in &p.plain_http_credentials {
        prop_assert_eq!(h.as_str(), HERE);
    }
    // A server on a provider's host keeps the provider's server-tool guards, under its base.
    for s in &e.servers {
        let Some(name) = s.host.provider() else {
            continue;
        };
        for t in &provider(name).server_tools {
            let paths: Vec<String> = t.paths.iter().map(|x| format!("{}{x}", s.base)).collect();
            let kept = p.body_denies.iter().any(|d| {
                d.host == s.host.canonical() && d.paths == paths && d.tool_types == t.tool_types
            });
            prop_assert!(kept, "{} on {}", t.what, s.host.canonical());
        }
    }
    Ok(())
}

proptest! {
    // Each case tries thousands of requests: about 4 s in a debug build.
    #![proptest_config(config(96))]

    /// Whatever servers and credentials an env names, `compile` takes exactly the configs that
    /// can work and refuses the rest naming what to change; in what it takes, each credential
    /// reaches its own requests only.
    #[test]
    fn each_credential_reaches_its_own_requests_and_nothing_else(e in env()) {
        let text = render(&e, false);
        let words = Model::new(&e).refusals();
        match compiled(&text) {
            Ok(c) => {
                prop_assert!(words.is_empty(), "took a config to refuse ({:?}):\n{}", words, text);
                check_requests(&e, &c)?;
            }
            Err(err) => {
                let msg = format!("{err:#}");
                prop_assert!(!words.is_empty(), "refused a config that works: {}\n{}", msg, text);
                prop_assert!(
                    words.iter().any(|w| msg.contains(w)),
                    "`{}` names none of {:?}:\n{}", msg, words, text
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(config(256))]

    /// A host reads the same however a person writes it: case, a trailing dot, `127.1`, a long
    /// IPv6 form.
    #[test]
    fn a_host_reads_the_same_however_it_is_written(e in env()) {
        match (compiled(&render(&e, false)), compiled(&render(&e, true))) {
            (Ok(a), Ok(b)) => {
                prop_assert_eq!(
                    serde_json::to_value(&a.policy).unwrap(),
                    serde_json::to_value(&b.policy).unwrap()
                );
                prop_assert_eq!(a.dev_env, b.dev_env);
            }
            (Err(_), Err(_)) => {}
            (a, b) => prop_assert!(
                false,
                "as luoto writes it: {:?}; as written: {:?}",
                a.err().map(|e| e.to_string()),
                b.err().map(|e| e.to_string())
            ),
        }
    }
}

/// A fault to put in a config that works.
#[derive(Debug, Clone, Copy)]
enum Fault {
    TokenOverHttp,
    BadPath,
    BadMethod,
    SameAddress,
    BesideCustom,
    BesideProvider,
    HeaderAndParam,
    BadPlaceholder,
    WsOnProvider,
    MethodsLeaveNone,
}

impl Fault {
    const ALL: [Fault; 10] = [
        Fault::TokenOverHttp,
        Fault::BadPath,
        Fault::BadMethod,
        Fault::SameAddress,
        Fault::BesideCustom,
        Fault::BesideProvider,
        Fault::HeaderAndParam,
        Fault::BadPlaceholder,
        Fault::WsOnProvider,
        Fault::MethodsLeaveNone,
    ];

    /// `[servers.faulty]`'s keys, and what the env's file has beside it.
    fn text(self) -> (&'static str, &'static str) {
        match self {
            Fault::TokenOverHttp => (
                "url = \"http://faulty.example:7777\"\ntoken = \"env:F\"",
                "",
            ),
            Fault::BadPath => ("url = \"http://localhost:7777\"\npaths = [\"v1/**\"]", ""),
            Fault::BadMethod => ("url = \"http://localhost:7777\"\nmethods = [\"GE T\"]", ""),
            Fault::SameAddress => (
                "url = \"http://localhost:7777\"\ntoken = \"env:F\"",
                "[servers.twin]\nurl = \"http://127.0.0.1:7777\"",
            ),
            Fault::BesideCustom => (
                "url = \"https://faulty.example:7777\"\ntoken = \"env:F\"",
                "[credentials.custom.faulty]\nhost = \"faulty.example\"\nsecret = \"env:FC\"",
            ),
            Fault::BesideProvider => (
                "url = \"https://api.mistral.ai\"\napi = [\"openai\"]\ntoken = \"env:F\"",
                "[credentials.mistral]\napi_key = \"env:M\"",
            ),
            Fault::HeaderAndParam => (
                "url = \"http://localhost:7777\"\ntoken = \"env:F\"\nheader = \"x-key\"\nparam = \"key\"",
                "",
            ),
            Fault::BadPlaceholder => (
                "url = \"http://localhost:7777\"\nplaceholder_env = { PATH = \"x\" }",
                "",
            ),
            Fault::WsOnProvider => ("url = \"https://api.openai.com:7777\"\nws = true", ""),
            Fault::MethodsLeaveNone => (
                "url = \"http://localhost:7777\"\napi = [\"openai\"]\nmethods = [\"DELETE\"]",
                "",
            ),
        }
    }

    /// What the refusal names: the key to change, or what to keep.
    fn word(self) -> &'static str {
        match self {
            Fault::TokenOverHttp => "HTTPS",
            Fault::BadPath => "path `v1/**`",
            Fault::BadMethod => "HTTP method",
            Fault::SameAddress => "keep one entry",
            Fault::BesideCustom | Fault::BesideProvider => "keep one",
            Fault::HeaderAndParam => "`header` or `param`",
            Fault::BadPlaceholder => "placeholder_env",
            Fault::WsOnProvider => "`ws`",
            Fault::MethodsLeaveNone => "`methods`",
        }
    }
}

fn faulty(e: &Env, fault: Fault) -> (String, Server) {
    let (server, beside) = fault.text();
    let file = format!("{}{beside}\n", render(e, false));
    (file, toml::from_str(server).expect("a server table"))
}

proptest! {
    #![proptest_config(config(128))]

    /// A config that can't work is refused, whatever else the env names, naming the server and
    /// what to change.
    #[test]
    fn a_config_that_cant_work_is_refused_naming_what_to_change(
        e in env().prop_filter("one that works", |e| Model::new(e).refusals().is_empty()),
        fault in prop::sample::select(Fault::ALL.to_vec()),
    ) {
        let (file, server) = faulty(&e, fault);
        let mut cfg: EnvConfig = toml::from_str(&file).unwrap();
        cfg.servers.insert("faulty".into(), server);
        match compile("t", &cfg, None, &[]) {
            Ok(_) => prop_assert!(false, "took {:?}:\n{}", fault, file),
            Err(err) => {
                let msg = format!("{err:#}");
                prop_assert!(msg.contains(fault.word()), "{:?}: `{}`", fault, msg);
                prop_assert!(msg.contains("servers.faulty"), "{:?}: `{}`", fault, msg);
            }
        }
    }

    /// `luoto server add` with a server that can't work leaves the env's file as it was, and
    /// with one that can, writes it.
    #[test]
    fn server_add_writes_only_a_server_that_works(
        e in env().prop_filter("one that works", |e| Model::new(e).refusals().is_empty()),
        fault in prop::option::of(prop::sample::select(Fault::ALL.to_vec())),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.toml");
        let (file, server) = match fault {
            Some(f) => faulty(&e, f),
            None => (render(&e, false), toml::from_str("url = \"http://localhost:7777\"\ntoken = \"env:F\"").unwrap()),
        };
        std::fs::write(&path, &file).unwrap();
        let mut f = EnvFile::parse(path.clone(), &file).unwrap();
        let saved = crate::servers::save_checked(&mut f, "t", "faulty", &server);
        let after = std::fs::read_to_string(&path).unwrap();
        match fault {
            Some(fault) => {
                prop_assert!(saved.is_err(), "{:?} saved", fault);
                prop_assert_eq!(&after, &file);
                prop_assert!(!f.cfg.servers.contains_key("faulty"));
            }
            None => {
                prop_assert!(saved.is_ok(), "{:?}", saved);
                let again = EnvFile::parse(path, &after).unwrap();
                prop_assert_eq!(again.cfg.servers.get("faulty"), Some(&server));
            }
        }
    }
}

/// The APIs' data opens nothing an API keeps closed, and each API's methods are GET and POST.
#[test]
fn a_known_api_opens_nothing_it_keeps_closed() {
    for a in APIS {
        let a = api(a);
        for c in closed(&a.name) {
            assert!(
                !glob::matches_any(&a.paths, false, c),
                "{} opens {c}",
                a.name
            );
        }
        assert_eq!(a.methods, ["GET", "POST"], "{}", a.name);
    }
    let known: Vec<&str> = luoto_shared::apis::names().collect();
    assert_eq!(
        known, APIS,
        "a new API joins APIS here, with what it keeps closed"
    );
}

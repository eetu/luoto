//! Responses the gate writes itself. A denial explains what was blocked and exactly how the
//! user can allow it — the text is read by humans and by agents in the sandbox alike.

use http::{HeaderValue, Response, StatusCode, header};
use serde::Serialize;
use shared::identity::{BLOCKED_BY, DENIED_HEADER, NAME, OPT_DIR};
use shared::policy::{DenyReason, READ_METHODS};

use crate::body::{Body, empty, full};

/// `path` is the request's canonical path (empty for a CONNECT).
pub fn deny(
    env: &str,
    method: &str,
    url: &str,
    host: &str,
    path: &str,
    reason: &DenyReason,
) -> Response<Body> {
    let body = denial(env, method, url, host, path, reason);
    let mut resp = Response::new(if method == "HEAD" {
        empty()
    } else {
        full(body)
    });
    *resp.status_mut() = if matches!(reason, DenyReason::InvalidHost) {
        StatusCode::MISDIRECTED_REQUEST
    } else {
        StatusCode::FORBIDDEN
    };
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert("x-proxy-error", HeaderValue::from_static(BLOCKED_BY));
    if let Ok(v) = HeaderValue::from_str(reason.code()) {
        h.insert(DENIED_HEADER, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.extensions_mut()
        .insert(hyper::ext::ReasonPhrase::from_static(
            b"Forbidden by umpio sandbox policy",
        ));
    resp
}

/// [`deny`] for a gRPC client: the same text as its status message.
pub fn deny_grpc(
    env: &str,
    method: &str,
    url: &str,
    host: &str,
    path: &str,
    reason: &DenyReason,
) -> Response<Body> {
    let text = denial(env, method, url, host, path, reason);
    let mut resp = grpc(GRPC_PERMISSION_DENIED, text.trim_end());
    if let Ok(v) = HeaderValue::from_str(reason.code()) {
        resp.headers_mut().insert(DENIED_HEADER, v);
    }
    resp
}

fn denial(
    env: &str,
    method: &str,
    url: &str,
    host: &str,
    path: &str,
    reason: &DenyReason,
) -> String {
    let message = reason.message(host);
    let fix = fix(env, method, url, host, path, reason);
    format!(
        "{NAME}: egress blocked by the sandbox policy of env \"{env}\"\n\
         request: {method} {url}\n\
         reason:  {message}\n\n\
         {fix}\n\n\
         Agents: this is an intentional security boundary (see {OPT_DIR}/AGENTS.md).\n\
         Do not try to work around it; explain to the user what you need and why.\n"
    )
}

/// gRPC status codes the gate answers with.
pub const GRPC_DEADLINE_EXCEEDED: u8 = 4;
pub const GRPC_PERMISSION_DENIED: u8 = 7;
pub const GRPC_UNAVAILABLE: u8 = 14;

/// A gRPC answer with no message, only a status: a gRPC client reads why from
/// `grpc-status` and `grpc-message`, never from the HTTP status or a body.
pub fn grpc(code: u8, message: &str) -> Response<Body> {
    let mut resp = Response::new(empty());
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    h.insert("grpc-status", HeaderValue::from(u16::from(code)));
    if let Ok(v) = HeaderValue::from_str(&grpc_message(message)) {
        h.insert("grpc-message", v);
    }
    resp
}

/// `message` as `grpc-message` carries it: `%` and every byte outside printable ASCII
/// percent-encoded.
fn grpc_message(message: &str) -> String {
    message
        .bytes()
        .map(|b| match b {
            b' '..=b'~' if b != b'%' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// How the user can allow what `reason` denied. A CONNECT denied for its address is a tunnel
/// rule's (`url` is `host:port`): any other is decided inside, per request.
fn fix(env: &str, method: &str, url: &str, host: &str, path: &str, reason: &DenyReason) -> String {
    let port = shared::host::split_target(url)
        .1
        .and_then(|p| p.parse::<u16>().ok());
    let at = |p: u16| match host.contains(':') {
        true => format!("[{host}]:{p}"),
        false => format!("{host}:{p}"),
    };
    // A rule without a port covers 80 and 443 only; another is named after the host, as
    // `umpio allow` takes it.
    let other_port = port.filter(|p| *p != 80 && *p != 443);
    let target = other_port.map_or_else(|| host.to_string(), at);
    // `sandbox request` takes `host:port` as a tunnel: what the gate read on another port is
    // asked for by its URL, inspected there.
    let scheme = url
        .split_once("://")
        .map(|(s, _)| if s == "http" { "http" } else { "https" });
    let ask = match (other_port, scheme) {
        (Some(_), Some(s)) => format!("{s}://{target}/"),
        _ => target.clone(),
    };
    let write = if reason.wants_write() || (method != "CONNECT" && !READ_METHODS.contains(&method))
    {
        " --write"
    } else {
        ""
    };
    match reason {
        // The host is open on other paths (a relay such as the Go module proxy may be open only
        // for some): allowing all of it would undo that, so the fix names a path, and the
        // method too, or the next denial would offer writes to the whole host.
        DenyReason::PathNotAllowed => {
            let glob = shared::host::path_glob(path).unwrap_or_else(|| "<path glob>".into());
            let write = if READ_METHODS.contains(&method) {
                ""
            } else {
                " --write"
            };
            format!(
                "To allow this path, the user can run on the host:\n  \
                 umpio allow -e {env} {host} --path '{glob}'{write}\n\
                 or approve it in `umpio ui`. From inside the sandbox, request it with:\n  \
                 sandbox request {host} --path '{glob}'{write} --reason \"<why this is needed>\""
            )
        }
        DenyReason::Locked => {
            "The user must run `umpio vault unlock` on the host (or use `umpio ui`).".to_string()
        }
        DenyReason::Explicit { .. } | DenyReason::Guard { .. } | DenyReason::InvalidHost => {
            "This is a fixed guard-rail of the sandbox; it cannot be lifted by a rule.".to_string()
        }
        DenyReason::PrivateAddress => {
            let (allow, asked) = match port.filter(|_| method == "CONNECT") {
                Some(p) => (format!("{host} --port {p} --tunnel --private"), at(p)),
                None => (
                    format!("{target}{write} --private"),
                    format!("{ask}{write}"),
                ),
            };
            format!(
                "A private address (the user's network, a VPN, this machine) needs a rule that \
                 reaches it. The user can run on the host:\n  umpio allow -e {env} {allow}\n\
                 From inside the sandbox, request it with private access:\n  \
                 sandbox request {asked} --private --reason \"<why; on your network or VPN>\""
            )
        }
        // A rule allowing the method would send the request without the host's credential,
        // which goes with other methods only: the credential is what changes.
        DenyReason::MethodNotAllowed {
            credential: Some(grant),
            ..
        } => format!(
            "The env's credential for {host} doesn't go with {method}, so a rule allowing it \
             would send the request without the credential. {grant}\n\
             From inside the sandbox, ask the user for it; a request for a rule can't change a \
             credential."
        ),
        DenyReason::WebSocketNotAllowed => format!(
            "To allow websocket upgrades to it, the user can run on the host:\n  \
             umpio allow -e {env} {target} --ws\n\
             From inside the sandbox, request them with:\n  \
             sandbox request {ask} --ws --reason \"<why this is needed>\""
        ),
        _ => {
            let (asked, ask) = match (other_port, scheme) {
                (Some(_), None) => ("a tunnel to it", target.clone()),
                _ => ("it", format!("{ask}{write}")),
            };
            format!(
                "To allow it, the user can run on the host:\n  umpio allow -e {env} {target}{write}\n\
                 or approve it in `umpio ui`. From inside the sandbox, request {asked} with:\n  \
                 sandbox request {ask} --reason \"<why this is needed>\""
            )
        }
    }
}

pub fn plain(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    let mut resp = Response::new(full(text.into()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

pub fn json(status: StatusCode, value: &impl Serialize) -> Response<Body> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    let mut resp = Response::new(full(bytes));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `fix` for a request inside a connection: its URL plays no part.
    fn fix_for(env: &str, method: &str, host: &str, path: &str, reason: &DenyReason) -> String {
        fix(env, method, "", host, path, reason)
    }

    #[test]
    fn a_grpc_client_reads_the_denial_and_its_fix_from_the_status() {
        let resp = deny_grpc(
            "web",
            "POST",
            "https://grpc.example/pkg.Svc/Get",
            "grpc.example",
            "/pkg.Svc/Get",
            &DenyReason::MethodNotAllowed {
                allowed: "GET, HEAD".into(),
                credential: None,
            },
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers();
        assert_eq!(h["content-type"], "application/grpc");
        assert_eq!(h["grpc-status"], "7");
        let msg = h["grpc-message"].to_str().unwrap();
        assert!(msg.starts_with("umpio: egress blocked"), "{msg}");
        assert!(
            msg.contains("umpio allow -e web grpc.example --write"),
            "{msg}"
        );
        assert!(msg.contains("%0A") && !msg.ends_with("%0A"), "{msg}");
    }

    #[test]
    fn a_write_a_read_only_credential_refuses_names_the_credential_not_a_rule() {
        let grant = "To let it write, the user sets `write = true` under \
                     `[credentials.hetzner]` in the env's file (`umpio edit -e web`).";
        let fix = fix_for(
            "web",
            "POST",
            "api.hetzner.cloud",
            "/v1/servers",
            &DenyReason::MethodNotAllowed {
                allowed: "read-only (GET, HEAD, OPTIONS)".into(),
                credential: Some(grant.into()),
            },
        );
        assert!(fix.contains(grant), "{fix}");
        assert!(fix.contains("doesn't go with POST"), "{fix}");
        assert!(!fix.contains("umpio allow"), "{fix}");
        assert!(!fix.contains("sandbox request"), "{fix}");
    }

    #[test]
    fn a_grpc_message_escapes_what_its_header_cannot_carry() {
        assert_eq!(grpc_message("50% done\näö"), "50%25 done%0A%C3%A4%C3%B6");
    }

    #[test]
    fn a_private_address_denial_names_the_rule_that_reaches_it() {
        let reason = DenyReason::PrivateAddress;
        let http = fix_for("web", "GET", "k8s.internal", "/version", &reason);
        assert!(
            http.contains("umpio allow -e web k8s.internal --private\n"),
            "{http}"
        );
        assert!(
            http.contains("sandbox request k8s.internal --private --reason"),
            "{http}"
        );
        let tunnel = fix(
            "web",
            "CONNECT",
            "k8s.internal:7443",
            "k8s.internal",
            "",
            &reason,
        );
        assert!(
            tunnel.contains("umpio allow -e web k8s.internal --port 7443 --tunnel --private\n"),
            "{tunnel}"
        );
        assert!(
            tunnel.contains("sandbox request k8s.internal:7443 --private --reason"),
            "{tunnel}"
        );
        let https = fix(
            "web",
            "CONNECT",
            "k8s.internal:443",
            "k8s.internal",
            "",
            &reason,
        );
        assert!(https.contains("--port 443 --tunnel --private"), "{https}");
        assert!(
            https.contains("sandbox request k8s.internal:443 --private --reason"),
            "{https}"
        );
        // A gRPC call is a POST: the rule it needs writes too.
        let grpc = fix_for("web", "POST", "grpc.internal", "/pkg.Svc/Get", &reason);
        assert!(
            grpc.contains("umpio allow -e web grpc.internal --write --private\n"),
            "{grpc}"
        );
        assert!(
            grpc.contains("sandbox request grpc.internal --write --private --reason"),
            "{grpc}"
        );
    }

    #[test]
    fn a_path_denial_offers_that_path_not_the_host() {
        let f = fix_for(
            "web",
            "GET",
            "proxy.golang.org",
            "/filippo.io/edwards25519/@v/list",
            &DenyReason::PathNotAllowed,
        );
        assert!(
            f.contains(
                "umpio allow -e web proxy.golang.org --path '/filippo.io/edwards25519/@v/**'\n"
            ),
            "{f}"
        );
        assert!(
            f.contains("sandbox request proxy.golang.org --path '/filippo.io/edwards25519/@v/**'")
        );
        let post = fix_for(
            "web",
            "POST",
            "api.example",
            "/v1/items/x",
            &DenyReason::PathNotAllowed,
        );
        assert!(
            post.contains("umpio allow -e web api.example --path '/v1/items/**' --write\n"),
            "{post}"
        );
        let hostile = fix_for(
            "web",
            "GET",
            "h.example",
            "/a/b'; rm -rf ~; '",
            &DenyReason::PathNotAllowed,
        );
        assert!(
            hostile.contains("--path '<path glob>'") && !hostile.contains("rm -rf"),
            "{hostile}"
        );
        let host = fix_for("web", "GET", "docs.rs", "/x", &DenyReason::NoRule);
        assert!(host.contains("umpio allow -e web docs.rs\n"), "{host}");
    }

    #[test]
    fn the_fix_names_the_port_method_and_upgrade_the_request_needs() {
        let url = "https://nexus.corp:8443/repository/npm/";
        let port = fix("web", "GET", url, "nexus.corp", "/x", &DenyReason::NoRule);
        assert!(
            port.contains("umpio allow -e web nexus.corp:8443\n"),
            "{port}"
        );
        assert!(
            port.contains("sandbox request https://nexus.corp:8443/ --reason"),
            "{port}"
        );
        let tunnel = fix(
            "web",
            "CONNECT",
            "db.example:5432",
            "db.example",
            "",
            &DenyReason::NoRule,
        );
        assert!(
            tunnel.contains(
                "request a tunnel to it with:\n  sandbox request db.example:5432 --reason"
            ),
            "{tunnel}"
        );
        let https = fix(
            "web",
            "GET",
            "https://docs.rs/x",
            "docs.rs",
            "/x",
            &DenyReason::NoRule,
        );
        assert!(https.contains("umpio allow -e web docs.rs\n"), "{https}");
        let post = fix_for("web", "POST", "api.example", "/v1", &DenyReason::NoRule);
        assert!(
            post.contains("umpio allow -e web api.example --write\n")
                && post.contains("sandbox request api.example --write --reason"),
            "{post}"
        );
        let upload = fix_for(
            "web",
            "PUT",
            "uploads.github.com",
            "/x",
            &DenyReason::BodyTooLarge { max: 1 },
        );
        assert!(upload.contains("uploads.github.com --write\n"), "{upload}");
        let ws = fix(
            "web",
            "GET",
            "http://localhost.dev:5173/",
            "localhost.dev",
            "/",
            &DenyReason::WebSocketNotAllowed,
        );
        assert!(
            ws.contains("umpio allow -e web localhost.dev:5173 --ws\n")
                && ws.contains("sandbox request http://localhost.dev:5173/ --ws --reason"),
            "{ws}"
        );
        let private = fix(
            "web",
            "GET",
            "http://[fd00::5]:8080/",
            "fd00::5",
            "/",
            &DenyReason::PrivateAddress,
        );
        assert!(
            private.contains("umpio allow -e web [fd00::5]:8080 --private\n")
                && private.contains("sandbox request http://[fd00::5]:8080/ --private --reason"),
            "{private}"
        );
    }
}

//! `sandbox mcp`: an MCP server (JSON-RPC 2.0 over stdio) so any MCP-capable agent can read
//! the egress policy and file access requests without parsing CLI output.

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use serde_json::{Value, json};
use shared::api::SandboxStatus;
use shared::policy::Mode;

use crate::{
    check_url, describe, describe_check, gate, parse_target, parse_tool, render_status,
    request_access, request_install,
};

const INSTRUCTIONS: &str = "You are inside a umpio sandbox: network egress is filtered by a \
policy only the user controls from the host, and the credentials its gate adds to requests \
stay outside the sandbox. \
Use sandbox_status to see what is allowed, sandbox_check before relying on a URL, and \
sandbox_request_access when access is genuinely needed, sandbox_request_install for a \
system package or toolchain the env should keep, and sandbox_request_var for an environment \
variable with a plain value the code needs — then tell the user what you requested and why. \
A secret the code needs, the user adds on the host (`umpio var set`): tell them its name, \
never ask for its value. For sensitive or production data, suggest a second env with no agent \
that runs the code, this env's folder shared into it (`umpio share add -e <data env> \
<this env>`), and never ask for the data in chat. sandbox_status names the env's shares \
(`/shares/<name>`). A 403's text names what lifts it: a request, or a command only the \
user runs. Never try to work around a block.";

fn tools() -> Value {
    json!([
        {
            "name": "sandbox_status",
            "description": "Show this sandbox's allowed egress rules, credentialed hosts, recent denials and pending access requests.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "sandbox_check",
            "description": "Check whether an HTTP(S) request to a URL would be allowed by the sandbox policy. Sends no traffic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Full URL, e.g. https://docs.rs/serde"},
                    "method": {"type": "string", "description": "HTTP method", "default": "GET"}
                },
                "required": ["url"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_recent_denials",
            "description": "List recent blocked egress attempts from this sandbox (what was blocked and why).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "sandbox_request_access",
            "description": "Ask the user to allow egress to a host, or to add one of umpio's presets (a registry's hosts, e.g. npm). Only the user can approve, on the host, seeing the risks of what you ask. Ask for what the work needs and no more: read unless writes are required, one exact host rather than a wildcard. An HTTP(S) service on another port than 80 or 443 is its URL with that port (https://nexus.corp:8443/), which the gate inspects there. For a protocol other than HTTP(S), such as a database, or a TLS service whose client checks the server against its own CA (a Kubernetes API from a kubeconfig), give `port` and no URL: approved, that host and port get an uninspected tunnel, and clients connect to them as they are. A host only the user's network or VPN reaches (a private address, an internal name, a public address their VPN routes) needs `private`; a service on the user's own machine is `host.docker.internal`, never its address. An internal HTTPS service the gate can't verify (its error names `--ca`) is the user's to set up: tell them the command the error names.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Exact host or a URL of it, e.g. docs.rs or https://nexus.corp:8443/; a wildcard (*.example.com) only when one host won't do; with `private`, also an address or range on the user's network, e.g. 10.0.0.8"},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "With a host, not a URL: the port of a service the gate tunnels uninspected (a database)"},
                    "ws": {"type": "boolean", "default": false, "description": "Websocket upgrades too: a two-way channel the gate passes unread once it opens"},
                    "preset": {"type": "string", "description": "Instead of a host, one of umpio's presets for a registry or service: npm, pypi, crates, go, maven, …"},
                    "access": {"type": "string", "enum": ["read", "write"], "default": "read"},
                    "private": {"type": "boolean", "default": false, "description": "The host is on the user's network or VPN (a private address, or one only a VPN reaches): ask for a rule that reaches it there"},
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "Optional path globs, e.g. /serde/**"},
                    "reason": {"type": "string", "description": "Why this is needed, shown to the user"},
                    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 900, "default": 0, "description": "Wait this long for the user's decision"}
                },
                "required": ["reason"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_request_install",
            "description": "Ask the user to install a system package (apt, apk or dnf) or a toolchain (mise) in this env for good: approved, it is installed now and again whenever the container is recreated. A `sudo apt-get install` of your own lasts only until then, and where sudo is off (`sandbox status`) this is the only way.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package": {"type": "string", "description": "System package, e.g. postgresql-client"},
                    "tool": {"type": "string", "description": "mise toolchain as TOOL@VERSION, e.g. node@24 or cargo:ripgrep@latest"},
                    "reason": {"type": "string", "description": "Why this is needed, shown to the user"},
                    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 900, "default": 0, "description": "Wait this long for the user's decision"}
                },
                "required": ["reason"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_request_var",
            "description": concat!("Ask the user to give this env an environment variable with a plain value the code needs, such as a log level or a setting the user told you. Approved, shells here have it from their next prompt; a command that doesn't see it loads it with `. ", shared::dir!(run, "env.sh"), "`. Never for a secret (a password, a token, a connection string with credentials), and never ask for one in the chat: tell the user to add it on the host with `umpio var set -e <env> NAME`, which asks where it is kept. A token that only goes in a header to one HTTP API is better set up as a umpio credential, which the gate adds outside the sandbox: suggest that instead."),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Variable name, e.g. RUST_LOG"},
                    "value": {"type": "string", "description": "The value to suggest, which the user sees filled in and can change"},
                    "reason": {"type": "string", "description": "Why this is needed, shown to the user"},
                    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 900, "default": 0, "description": "Wait this long for the user's decision"}
                },
                "required": ["name", "reason"],
                "additionalProperties": false
            }
        }
    ])
}

fn text(s: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": s}], "isError": is_error})
}

fn call(name: &str, args: &Value) -> Value {
    let result: Result<Value> = (|| match name {
        "sandbox_status" => {
            let s: SandboxStatus = gate::get_json("/_sandbox/status")?;
            Ok(text(render_status(&s), false))
        }
        "sandbox_check" => {
            let r = check_url(
                args["url"].as_str().unwrap_or_default(),
                args["method"].as_str().unwrap_or("GET"),
            )?;
            Ok(text(describe_check(&r), false))
        }
        "sandbox_recent_denials" => {
            let s: SandboxStatus = gate::get_json("/_sandbox/status")?;
            Ok(text(
                serde_json::to_string_pretty(&s.recent_denials)?,
                false,
            ))
        }
        "sandbox_request_access" => {
            let host = args["host"].as_str().unwrap_or_default();
            let reason = args["reason"].as_str().unwrap_or_default();
            if let Some(name) = args["preset"].as_str() {
                let wait = args["wait_seconds"].as_u64().unwrap_or(0).min(900);
                let wait = (wait > 0).then(|| Duration::from_secs(wait));
                let preset = shared::api::Install::Preset {
                    name: name.to_string(),
                };
                return Ok(match request_install(preset, reason, wait) {
                    Ok(o) => text(describe(&o), false),
                    Err(e) => text(format!("request refused: {e:#}"), true),
                });
            }
            let write = args["access"].as_str() == Some("write");
            let private = args["private"].as_bool().unwrap_or(false);
            let paths = args["paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let wait = args["wait_seconds"].as_u64().unwrap_or(0).min(900);
            let wait = (wait > 0).then(|| Duration::from_secs(wait));
            let ws = args["ws"].as_bool().unwrap_or(false);
            let mut to = parse_target(host)?;
            match (args["port"].as_u64(), to.port) {
                (None, _) => {}
                (Some(p), None) => {
                    to.port = Some(
                        u16::try_from(p)
                            .ok()
                            .filter(|p| *p != 0)
                            .ok_or_else(|| anyhow::anyhow!("`{p}` is not a port (1-65535)"))?,
                    );
                    to.mode = Some(Mode::Tunnel);
                }
                (Some(p), Some(q)) if p == u64::from(q) => {}
                (Some(_), Some(_)) => {
                    return Ok(text("`host` names another port than `port`".into(), true));
                }
            }
            Ok(
                match request_access(to, (write, ws), private, paths, reason, wait) {
                    Ok(o) => text(describe(&o), false),
                    Err(e) => text(format!("request refused: {e:#}"), true),
                },
            )
        }
        "sandbox_request_install" => {
            let reason = args["reason"].as_str().unwrap_or_default();
            let install = match (args["package"].as_str(), args["tool"].as_str()) {
                (Some(p), None) => shared::api::Install::Package {
                    name: p.to_string(),
                },
                (None, Some(t)) => parse_tool(t),
                _ => return Ok(text("give either `package` or `tool`".into(), true)),
            };
            let wait = args["wait_seconds"].as_u64().unwrap_or(0).min(900);
            let wait = (wait > 0).then(|| Duration::from_secs(wait));
            Ok(match request_install(install, reason, wait) {
                Ok(o) => text(describe(&o), false),
                Err(e) => text(format!("request refused: {e:#}"), true),
            })
        }
        "sandbox_request_var" => {
            let var = shared::api::Install::Var {
                name: args["name"].as_str().unwrap_or_default().to_string(),
                value: args["value"].as_str().map(str::to_string),
            };
            let reason = args["reason"].as_str().unwrap_or_default();
            let wait = args["wait_seconds"].as_u64().unwrap_or(0).min(900);
            let wait = (wait > 0).then(|| Duration::from_secs(wait));
            Ok(match request_install(var, reason, wait) {
                Ok(o) => text(describe(&o), false),
                Err(e) => text(format!("request refused: {e:#}"), true),
            })
        }
        other => Ok(text(format!("unknown tool `{other}`"), true)),
    })();
    result.unwrap_or_else(|e| text(format!("{e:#}"), true))
}

pub fn serve() -> Result<ExitCode> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            let err = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}});
            writeln!(stdout, "{err}")?;
            stdout.flush()?;
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            continue; // notification
        };
        let method = msg["method"].as_str().unwrap_or_default();
        let result = match method {
            "initialize" => Some(json!({
                "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": shared::identity::MCP_SERVER, "version": shared::VERSION},
                "instructions": INSTRUCTIONS
            })),
            "ping" => Some(json!({})),
            "tools/list" => Some(json!({"tools": tools()})),
            "tools/call" => Some(call(
                msg["params"]["name"].as_str().unwrap_or_default(),
                &msg["params"]["arguments"],
            )),
            _ => None,
        };
        let reply = match result {
            Some(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            None => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("method not found: {method}")}})
            }
        };
        writeln!(stdout, "{reply}")?;
        stdout.flush()?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_schema_and_ports_are_checked_before_the_gate() {
        for t in tools().as_array().unwrap() {
            assert!(t["name"].is_string() && t["description"].is_string(), "{t}");
            assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        }
        let r = call(
            "sandbox_request_access",
            &json!({"host": "https://nexus.corp:8443/", "port": 5432, "reason": "db"}),
        );
        assert_eq!(r["isError"], true);
        let said = r["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("another port"), "{said}");
    }
}

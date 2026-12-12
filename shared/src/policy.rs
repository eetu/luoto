//! The egress policy: rules, explicit denies, and the decision function the gate runs for
//! every request. Default deny. The CLI compiles presets, agent/provider profiles and user
//! rules into one [`Policy`]; the gate only evaluates it.

use std::borrow::Cow;
use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::azure_identity::AzureIdentity;
use crate::creds::Injection;
use crate::forges;
use crate::glob;
use crate::host::{WildcardRisk, host_matches, normalize_pattern, wildcard_risk};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
    /// GET, HEAD, OPTIONS.
    Read,
    /// Any method.
    Write,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Access {
    Level(AccessLevel),
    Methods(Vec<String>),
}

impl Default for Access {
    fn default() -> Self {
        Access::Level(AccessLevel::Read)
    }
}

pub const READ_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];

impl Access {
    pub fn allows(&self, method: &str) -> bool {
        match self {
            Access::Level(AccessLevel::Read) => READ_METHODS.contains(&method),
            Access::Level(AccessLevel::Write) => true,
            Access::Methods(ms) => ms.iter().any(|m| m.eq_ignore_ascii_case(method)),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Access::Level(AccessLevel::Read) => "read-only (GET, HEAD, OPTIONS)".into(),
            Access::Level(AccessLevel::Write) => "any method".into(),
            Access::Methods(ms) => ms.join(", "),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// TLS is intercepted; method, path, body and credentials are enforced per request.
    #[default]
    Inspect,
    /// Opaque TCP tunnel to host:port — for certificate-pinning clients and protocols other
    /// than HTTP. Only the host is enforced.
    Tunnel,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// One allow rule. `port: None` means the standard ports 80 and 443.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable id for user rules in env configs (presets leave it empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub access: Access,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub mode: Mode,
    /// Permit `Upgrade: websocket` (a full-duplex channel even under read access).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ws: bool,
    /// Cap on request body bytes (used for read-POST endpoints like git-upload-pack).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body: Option<u64>,
    /// Allow dialing private/loopback/host-gateway addresses for this host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    /// Free-text note shown in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Match `paths` without regard to ASCII case, for hosts whose paths are case-insensitive
    /// (Azure DevOps organizations, projects and repositories).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_case: bool,
    /// How long the host may stay silent (`30m`, `2h`) before the gate closes the connection,
    /// in place of its default: for long polls such as `kubectl logs -f`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<String>,
    /// A PEM file on this machine with the CA the host's certificate is signed by (an internal
    /// service's), trusted for this host only. The user's to set, never a project's or the
    /// sandbox's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

/// The longest `idle` a rule may set.
pub const MAX_IDLE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// A rule's `idle`: a whole number of seconds, minutes, hours or days (`90s`, `30m`, `2h`,
/// `1d`), above zero and at most [`MAX_IDLE`].
pub fn parse_idle(s: &str) -> Result<std::time::Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("idle `{s}`: give a duration such as 30m or 2h"))?;
    let secs = match unit {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        "d" => n.checked_mul(86400),
        _ => return Err(format!("idle `{s}`: use s, m, h or d")),
    };
    match secs.map(std::time::Duration::from_secs) {
        Some(d) if !d.is_zero() && d <= MAX_IDLE => Ok(d),
        _ => Err(format!("idle `{s}`: above zero and at most 24h")),
    }
}

impl Rule {
    /// The rule's valid `idle`, if it sets one.
    pub fn idle_limit(&self) -> Option<std::time::Duration> {
        self.idle.as_deref().and_then(|s| parse_idle(s).ok())
    }

    pub fn read(host: &str) -> Self {
        Rule {
            host: host.into(),
            ..Default::default()
        }
    }

    pub fn port_matches(&self, port: u16) -> bool {
        match self.port {
            Some(p) => p == port,
            None => port == 80 || port == 443,
        }
    }

    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        self.expires.is_some_and(|e| e <= now)
    }

    pub fn path_matches(&self, path: &str) -> bool {
        glob::matches_any(&self.paths, self.ignore_case, path)
    }
}

/// A rule with provenance, as the gate sees it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CompiledRule {
    pub id: String,
    /// `preset:npm`, `user`, `request:3`, `agent:claude`, `provider:anthropic`, `github`.
    pub origin: String,
    #[serde(flatten)]
    pub rule: Rule,
}

/// Explicit deny, evaluated before any allow (e.g. GitHub Actions endpoints).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DenyRule {
    pub host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Empty = all methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    pub reason: String,
}

/// A `[[deny]]` of the user's config, `config.toml` or a `umpio.toml`: refused whatever allows
/// it, a preset included. It only tightens, so a repository may write one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Deny {
    pub host: String,
    /// Empty: the whole host. Matched in any case, as every explicit deny is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Empty: every method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Shown with every request it refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Deny {
    /// What the gate enforces, or why the entry is refused.
    pub fn rule(&self) -> Result<DenyRule, String> {
        let host = pattern(&self.host)?;
        paths_ok(&self.paths)?;
        if let Some(m) = self
            .methods
            .iter()
            .find(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return Err(format!("`{m}` is not an HTTP method"));
        }
        Ok(DenyRule {
            host,
            paths: self.paths.clone(),
            methods: self
                .methods
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect(),
            reason: match &self.note {
                Some(n) => format!("denied by a [[deny]] rule: {n}"),
                None => "denied by a [[deny]] rule".into(),
            },
        })
    }
}

/// A `[[mute]]`: denials left out of egress views, for telemetry the user keeps denied. They
/// are still denied and recorded. Only the user's own config mutes: a repository's could hide
/// what its code tries.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Mute {
    pub host: String,
    /// Empty: every denial at the host, and its lookups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Mute {
    /// The entry with its host in the form events carry hosts, or why it is refused.
    pub fn checked(&self) -> Result<Mute, String> {
        let host = pattern(&self.host)?;
        paths_ok(&self.paths)?;
        if host == "*" && self.paths.is_empty() {
            return Err("`*` without paths would hide every denial".into());
        }
        Ok(Mute {
            host,
            ..self.clone()
        })
    }

    /// Does it hide a denial at canonical `host`, of `path` if the denial was a request's?
    pub fn covers(&self, host: &str, path: Option<&str>) -> bool {
        host_matches(&self.host, host)
            && match path {
                Some(p) => glob::matches_any(&self.paths, true, p),
                None => self.paths.is_empty(),
            }
    }
}

fn pattern(host: &str) -> Result<String, String> {
    normalize_pattern(host).ok_or_else(|| format!("invalid host pattern `{host}`"))
}

fn paths_ok(paths: &[String]) -> Result<(), String> {
    match paths.iter().find(|p| !path_pattern_ok(p)) {
        Some(p) => Err(format!("path pattern `{p}` must start with `/`")),
        None => Ok(()),
    }
}

fn path_pattern_ok(p: &str) -> bool {
    p.starts_with('/') || p == "**"
}

/// JSON request bodies a host refuses: ones that ask a model API to reach the network for the
/// request (fetch a URL, call an MCP server). The gate reads such a body before forwarding it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct BodyDeny {
    pub host: String,
    /// Paths whose bodies are read.
    pub paths: Vec<String>,
    /// The methods whose bodies are read; empty: POST.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// `paths` match in any case, for a host that routes them so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_case: bool,
    /// The only top-level keys a body may have; empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_keys: Vec<String>,
    /// Top-level keys that ask for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// `tools[].type` values that ask for it, each also with a version suffix (`web_fetch`
    /// matches `web_fetch_20260209`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_types: Vec<String>,
    /// Keys of a `tools[]` entry that ask for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_keys: Vec<String>,
    /// Keys at any depth that ask for it with an http(s) URL as their value (`file_uri`), or,
    /// written `key.url`, an object whose `url` is one (`source.url`): content fetched from it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_keys: Vec<String>,
    pub reason: String,
}

impl BodyDeny {
    pub fn applies(&self, host: &str, method: &str, path: &str) -> bool {
        let method_ok = if self.methods.is_empty() {
            method == "POST"
        } else {
            self.methods.iter().any(|m| m == method)
        };
        self.host == host
            && method_ok
            && !self.paths.is_empty()
            && glob::matches_any(&self.paths, self.ignore_case, path)
    }

    pub fn asks(&self, body: &JsonBody) -> bool {
        let tool_type = |t: &str| {
            self.tool_types.iter().any(|x| {
                t.strip_prefix(x.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
            })
        };
        self.keys.iter().any(|k| body.keys.contains(k))
            || (!self.only_keys.is_empty() && body.keys.iter().any(|k| !self.only_keys.contains(k)))
            || body.tools.iter().any(|t| {
                t.kind.as_deref().is_some_and(tool_type)
                    || self.tool_keys.iter().any(|k| t.keys.contains(k))
            })
            || self.url_keys.iter().any(|k| body.urls.contains(k))
    }
}

/// What [`BodyDeny`] looks at in a JSON request body: its top-level keys, `tools` entries and
/// the keys anywhere in it that hold an http(s) URL.
#[derive(Default)]
pub struct JsonBody {
    keys: HashSet<String>,
    tools: Vec<Tool>,
    /// `key` for a string value that is an http(s) URL, `key.url` for an object whose `url`
    /// is one.
    urls: HashSet<String>,
}

/// An entry of `tools`: its keys, and its `type` where that is a string.
#[derive(Default)]
struct Tool {
    kind: Option<String>,
    keys: HashSet<String>,
}

impl JsonBody {
    /// `None` unless the body is one JSON object whose `tools`, if any, is an array of
    /// objects. A key given twice in any object is refused: the API might read the copy a
    /// check skipped.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut body = JsonBody::default();
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let top = Gather {
            body: &mut body,
            at: At::Top,
        };
        serde::de::DeserializeSeed::deserialize(top, &mut de).ok()?;
        de.end().ok()?;
        Some(body)
    }
}

/// Where a value sits in the body, for what [`Gather`] keeps of it.
#[derive(Clone, Copy, PartialEq)]
enum At {
    /// The body: an object.
    Top,
    /// Its `tools`: an array of objects, or null.
    Tools,
    /// An entry of `tools`: an object.
    Tool,
    /// An entry's `type`.
    ToolType,
    Elsewhere,
}

/// What a JSON value is to the key holding it, for [`JsonBody`]'s `urls`.
enum UrlValue {
    Url,
    Object { url: bool },
    Other,
}

/// Reads the body in one pass: the keys of every object (each once), the `tools` entries and
/// the keys that hold URLs. Nothing is copied but key names and an entry's `type`: a body of
/// base64 images costs no second copy.
struct Gather<'b> {
    body: &'b mut JsonBody,
    at: At,
}

impl Gather<'_> {
    fn at(&mut self, at: At) -> Gather<'_> {
        Gather {
            body: &mut *self.body,
            at,
        }
    }

    /// A value that is neither an object nor an array, where the check reads one.
    fn scalar<E: serde::de::Error>(&self) -> Result<UrlValue, E> {
        match self.at {
            At::Top | At::Tools | At::Tool => Err(E::custom("not the shape the check reads")),
            At::ToolType | At::Elsewhere => Ok(UrlValue::Other),
        }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Gather<'_> {
    type Value = UrlValue;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<UrlValue, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Gather<'_> {
    type Value = UrlValue;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<UrlValue, E> {
        self.scalar::<E>()?;
        if self.at == At::ToolType
            && let Some(tool) = self.body.tools.last_mut()
        {
            tool.kind = Some(v.to_string());
        }
        let v = v.trim_start().as_bytes();
        let http = |scheme: &[u8]| {
            v.get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        };
        Ok(if http(b"http://") || http(b"https://") {
            UrlValue::Url
        } else {
            UrlValue::Other
        })
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(mut self, mut m: A) -> Result<UrlValue, A::Error> {
        use serde::de::Error;
        let tool = match self.at {
            At::Tools => return Err(A::Error::custom("`tools` is not an array")),
            At::Tool => {
                self.body.tools.push(Tool::default());
                Some(self.body.tools.len() - 1)
            }
            _ => None,
        };
        let mut seen = Seen::default();
        let mut url = false;
        while let Some(k) = m.next_key_seed(Key)? {
            let fresh = match (self.at, tool) {
                (At::Top, _) => self.body.keys.insert(k.to_string()),
                (_, Some(i)) => self.body.tools[i].keys.insert(k.to_string()),
                _ => seen.fresh(k.clone()),
            };
            if !fresh {
                return Err(A::Error::custom("a key given twice"));
            }
            let at = match (self.at, k.as_ref()) {
                (At::Top, "tools") => At::Tools,
                (At::Tool, "type") => At::ToolType,
                _ => At::Elsewhere,
            };
            match m.next_value_seed(self.at(at))? {
                UrlValue::Url => {
                    url |= k == "url";
                    self.body.urls.insert(k.into_owned());
                }
                UrlValue::Object { url: true } => {
                    self.body.urls.insert(format!("{k}.url"));
                }
                _ => {}
            }
        }
        Ok(UrlValue::Object { url })
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut s: A) -> Result<UrlValue, A::Error> {
        let at = match self.at {
            At::Top | At::Tool => return Err(serde::de::Error::custom("not an object")),
            At::Tools => At::Tool,
            At::ToolType | At::Elsewhere => At::Elsewhere,
        };
        while s.next_element_seed(self.at(at))?.is_some() {}
        Ok(UrlValue::Other)
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<UrlValue, E> {
        self.scalar()
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<UrlValue, E> {
        self.scalar()
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<UrlValue, E> {
        self.scalar()
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<UrlValue, E> {
        self.scalar()
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<UrlValue, E> {
        // `"tools": null` is a body without tools.
        if self.at == At::Tools {
            return Ok(UrlValue::Other);
        }
        self.scalar()
    }
}

/// An object's key, borrowed from the body where it has no escapes.
struct Key;

impl<'de> serde::de::DeserializeSeed<'de> for Key {
    type Value = Cow<'de, str>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Key {
    type Value = Cow<'de, str>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a key")
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(Cow::Borrowed(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Cow::Owned(v.to_string()))
    }
}

/// The keys of one object so far: a list while it is short.
#[derive(Default)]
struct Seen<'de> {
    few: Vec<Cow<'de, str>>,
    many: HashSet<Cow<'de, str>>,
}

impl<'de> Seen<'de> {
    /// Whether `k` is new to the object, which now holds it.
    fn fresh(&mut self, k: Cow<'de, str>) -> bool {
        if !self.many.is_empty() {
            return self.many.insert(k);
        }
        if self.few.contains(&k) {
            return false;
        }
        self.few.push(k);
        if self.few.len() > 16 {
            self.many.extend(self.few.drain(..));
        }
        true
    }
}

/// GitHub write guard-rails enforced by the gate on top of rules.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct GithubGuard {
    /// `owner/repo`, lowercase.
    pub repos: Vec<String>,
    pub protected_branches: Vec<String>,
    /// GraphQL mutation root fields allowed; everything else that mutates is refused.
    pub graphql_mutations: Vec<String>,
    pub allow_tags: bool,
}

/// Azure DevOps write guard-rails enforced by the gate on top of rules.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct AzureGuard {
    /// `org/project/repo` as their URLs write them, lowercase.
    pub repos: Vec<String>,
    pub protected_branches: Vec<String>,
    pub allow_tags: bool,
}

/// Push guard-rails on any other git host (`[[credentials.git]]`): the gate reads git's own
/// push protocol, so they hold whatever the forge.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct GitGuard {
    pub host: String,
    /// Repository paths as their URLs write them (`group/sub/repo`), lowercase, no `.git`.
    pub repos: Vec<String>,
    pub protected_branches: Vec<String>,
    pub allow_tags: bool,
}

/// The rule name of what open egress lets out.
pub const OPEN_RULE: &str = "open";

/// Open egress (`umpio egress open`): a request no rule allows goes out anyway, as rule
/// [`OPEN_RULE`], over HTTP(S) to any host and port, until `until`. It never reaches what the
/// policy keeps from a rule: an explicit deny, private addresses, a host that gets a
/// credential (its rules stay its only access), the self-test's name, and what `except`
/// covers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct Open {
    /// When it closes; `None`: when the user closes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    /// The env's mutes: denials the user keeps, so they stay denials.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<Mute>,
}

impl Open {
    pub fn live(&self, now: DateTime<Utc>) -> bool {
        self.until.is_none_or(|u| u > now)
    }
}

/// Where responses from `host`'s `paths` may send the client: a redirect to a URL on one of
/// `to` lets that exact URL through for GET and HEAD, for a while (the gate's redirect
/// permits). Credentials and presets (`[[redirect]]`) add them, for a service whose downloads
/// redirect to signed storage URLs on hosts no list can name; never one a project or the
/// sandbox writes.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Redirect {
    pub host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Match `paths` without regard to ASCII case (see `Rule::ignore_case`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_case: bool,
    /// Host patterns the redirect may name.
    pub to: Vec<String>,
    /// The targets may be on private addresses (a self-hosted service's own storage).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
}

/// Name the gate answers itself in DNS (the gate, env services).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct InternalName {
    pub name: String,
    pub ip: std::net::Ipv4Addr,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct Policy {
    pub env: String,
    #[serde(default)]
    pub rules: Vec<CompiledRule>,
    #[serde(default)]
    pub denies: Vec<DenyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_denies: Vec<BodyDeny>,
    #[serde(default)]
    pub injections: Vec<Injection>,
    #[serde(default)]
    pub github: Option<GithubGuard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_devops: Option<AzureGuard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git: Vec<GitGuard>,
    #[serde(default)]
    pub internal_names: Vec<InternalName>,
    /// The managed identity the gate's IMDS answers for (`[credentials.azure]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure: Option<AzureIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<Open>,
    /// Hosts on the user's own machine (a model server there): credentials go to them over
    /// plain HTTP too, as a request to them never leaves it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plain_http_credentials: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<Redirect>,
    /// PEM roots trusted besides the public ones, by lowercase host, wildcard (`*.corp.example`)
    /// or `*` for every host: a self-hosted forge's CA, a user's rule's (`Rule::ca`), an env's
    /// `[cas]`, config.toml's `cas`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub upstream_cas: std::collections::BTreeMap<String, String>,
    /// For a binding whose injections go with some methods only, how the user lets it go with
    /// others, as a sentence (`To let it write, …`): a rule allowing more would send those
    /// requests without it, so a denial names this instead of the rule.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub grants: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct RequestInfo<'a> {
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    pub path: &'a str,
    pub websocket: bool,
    pub content_length: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DenyReason {
    NoRule,
    Expired {
        rule: String,
    },
    MethodNotAllowed {
        allowed: String,
        /// The host's credential goes there without this method, so a rule allowing it would
        /// send the request without the credential: how the user lets the credential go with
        /// it ([`Policy::grants`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential: Option<String>,
    },
    PathNotAllowed,
    WebSocketNotAllowed,
    BodyTooLarge {
        max: u64,
    },
    Explicit {
        reason: String,
    },
    InvalidHost,
    PrivateAddress,
    Locked,
    Guard {
        reason: String,
    },
}

impl DenyReason {
    pub fn message(&self, host: &str) -> String {
        match self {
            DenyReason::NoRule => format!("no rule allows {host}"),
            DenyReason::Expired { rule } => format!("the rule for {host} expired ({rule})"),
            DenyReason::MethodNotAllowed { allowed, .. } => {
                format!("{host} is allowed {allowed} only")
            }
            DenyReason::PathNotAllowed => format!("this path on {host} is not allowed"),
            DenyReason::WebSocketNotAllowed => {
                format!("websocket upgrades to {host} are not allowed")
            }
            DenyReason::BodyTooLarge { max } => {
                format!("request body to {host} exceeds the {max}-byte cap")
            }
            DenyReason::Explicit { reason } => reason.clone(),
            DenyReason::InvalidHost => "invalid or ambiguous destination".into(),
            DenyReason::PrivateAddress => {
                format!(
                    "{host} resolves to a private/host address, which is dialed only for a \
                     host the user allowed as private, and loopback and metadata addresses \
                     for none"
                )
            }
            DenyReason::Locked => format!(
                "the vault is locked (it was locked, or restarted and holds nothing yet), so no \
                 credential for {host} can be added; the user runs `umpio vault unlock` on the host"
            ),
            DenyReason::Guard { reason } => reason.clone(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            DenyReason::NoRule => "no_rule",
            DenyReason::Expired { .. } => "expired",
            DenyReason::MethodNotAllowed { .. } => "method_not_allowed",
            DenyReason::PathNotAllowed => "path_not_allowed",
            DenyReason::WebSocketNotAllowed => "websocket_not_allowed",
            DenyReason::BodyTooLarge { .. } => "body_too_large",
            DenyReason::Explicit { .. } => "explicit",
            DenyReason::InvalidHost => "invalid_host",
            DenyReason::PrivateAddress => "private_address",
            DenyReason::Locked => "locked",
            DenyReason::Guard { .. } => "guard",
        }
    }

    /// Would the user plausibly fix this with a write grant?
    pub fn wants_write(&self) -> bool {
        matches!(self, DenyReason::MethodNotAllowed { .. })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Allow {
        rule: String,
        max_body: Option<u64>,
        allow_private: bool,
        /// The rule's `idle`, in place of the gate's.
        idle: Option<std::time::Duration>,
    },
    Deny(DenyReason),
}

impl Policy {
    fn live_rules<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        now: DateTime<Utc>,
    ) -> impl Iterator<Item = &'a CompiledRule> + 'a {
        self.rules.iter().filter(move |r| {
            host_matches(&r.rule.host, host) && r.rule.port_matches(port) && !r.rule.expired(now)
        })
    }

    /// The live tunnel rule covering `host:port`, one that allows a private address first. A
    /// CONNECT without one is intercepted, denied hosts included, so the client gets a readable
    /// 403 instead of a TLS failure.
    pub fn tunnel_rule<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        now: DateTime<Utc>,
    ) -> Option<&'a CompiledRule> {
        let mut tunnels = self
            .live_rules(host, port, now)
            .filter(|r| r.rule.mode == Mode::Tunnel);
        let first = tunnels.next()?;
        Some(
            std::iter::once(first)
                .chain(tunnels)
                .find(|r| r.rule.allow_private)
                .unwrap_or(first),
        )
    }

    pub fn decide(&self, req: &RequestInfo<'_>, now: DateTime<Utc>) -> Decision {
        if let Some(reason) = self.explicitly_denied(req) {
            return Decision::Deny(reason);
        }
        match self.by_rules(req, now) {
            Decision::Deny(_) if self.opens(req, now) => Decision::Allow {
                rule: OPEN_RULE.into(),
                max_body: None,
                allow_private: false,
                idle: None,
            },
            d => d,
        }
    }

    /// The explicit deny that refuses `req`, which beats every allow.
    pub fn explicitly_denied(&self, req: &RequestInfo<'_>) -> Option<DenyReason> {
        self.denies.iter().find_map(|d| {
            let method_hit = || {
                d.methods.is_empty() || d.methods.iter().any(|m| m.eq_ignore_ascii_case(req.method))
            };
            // In any case: an explicit deny on a host that routes paths without case must not
            // be stepped around with capitals.
            let path_hit = || glob::matches_any(&d.paths, true, req.path);
            (host_matches(&d.host, req.host) && method_hit() && path_hit()).then(|| {
                DenyReason::Explicit {
                    reason: d.reason.clone(),
                }
            })
        })
    }

    /// The host patterns a GET or HEAD response from `host` at `path` may redirect to.
    pub fn redirect_targets(&self, method: &str, host: &str, path: &str) -> Vec<&str> {
        if method != "GET" && method != "HEAD" {
            return Vec::new();
        }
        self.redirects
            .iter()
            .filter(|r| host_matches(&r.host, host))
            .filter(|r| r.paths.is_empty() || glob::matches_any(&r.paths, r.ignore_case, path))
            .flat_map(|r| r.to.iter().map(String::as_str))
            .collect()
    }

    /// Whether a redirect from `host` at `path` to `to` may reach a private address there.
    pub fn redirect_private(&self, host: &str, path: &str, to: &str) -> bool {
        self.redirects.iter().any(|r| {
            r.allow_private
                && host_matches(&r.host, host)
                && (r.paths.is_empty() || glob::matches_any(&r.paths, r.ignore_case, path))
                && r.to.iter().any(|t| host_matches(t, to))
        })
    }

    /// Open egress, while it is open.
    pub fn open_at(&self, now: DateTime<Utc>) -> Option<&Open> {
        self.open.as_ref().filter(|o| o.live(now))
    }

    /// Whether open egress lets out `req`, which no rule allows.
    fn opens(&self, req: &RequestInfo<'_>, now: DateTime<Utc>) -> bool {
        self.open_at(now).is_some_and(|o| {
            !self.is_credentialed_host(req.host)
                && !crate::events::is_selftest(req.host)
                && !o.except.iter().any(|m| m.covers(req.host, Some(req.path)))
        })
    }

    /// The decision of the rules alone.
    fn by_rules(&self, req: &RequestInfo<'_>, now: DateTime<Utc>) -> Decision {
        let mut live = false;
        let mut path_ok_method_bad: Vec<&CompiledRule> = Vec::new();
        let mut ws_bad = false;
        let mut body_bad: Option<u64> = None;
        let fits_body = |r: &CompiledRule| !matches!((r.rule.max_body, req.content_length), (Some(max), Some(len)) if len > max);
        let allows = |r: &CompiledRule| {
            r.rule.path_matches(req.path)
                && r.rule.access.allows(req.method)
                && (!req.websocket || r.rule.ws)
                && fits_body(r)
        };
        for r in self.live_rules(req.host, req.port, now) {
            live = true;
            if !r.rule.path_matches(req.path) {
                continue;
            }
            if !r.rule.access.allows(req.method) {
                path_ok_method_bad.push(r);
                continue;
            }
            if req.websocket && !r.rule.ws {
                ws_bad = true;
                continue;
            }
            if !fits_body(r) {
                body_bad = r.rule.max_body;
                continue;
            }
            // Of the rules that allow the request, one that also allows a private address
            // wins: a `--private` rule added beside an older one for the host must reach it.
            let r = self
                .live_rules(req.host, req.port, now)
                .find(|o| o.rule.allow_private && allows(o))
                .unwrap_or(r);
            // A rule's `idle` is for its host, whichever rule allows the request (a preset's
            // usually comes first).
            let idle = self
                .live_rules(req.host, req.port, now)
                .filter(|o| o.rule.path_matches(req.path))
                .filter_map(|o| o.rule.idle_limit())
                .max();
            return Decision::Allow {
                rule: r.id.clone(),
                max_body: r.rule.max_body,
                allow_private: r.rule.allow_private,
                idle,
            };
        }

        if !live {
            let expired = self
                .rules
                .iter()
                .find(|r| host_matches(&r.rule.host, req.host) && r.rule.port_matches(req.port));
            return Decision::Deny(match expired {
                Some(r) => DenyReason::Expired { rule: r.id.clone() },
                None => DenyReason::NoRule,
            });
        }
        if ws_bad {
            return Decision::Deny(DenyReason::WebSocketNotAllowed);
        }
        if let Some(max) = body_bad {
            return Decision::Deny(DenyReason::BodyTooLarge { max });
        }
        if !path_ok_method_bad.is_empty() {
            let mut allowed: Vec<String> = path_ok_method_bad
                .iter()
                .map(|r| r.rule.access.describe())
                .collect();
            allowed.dedup();
            return Decision::Deny(DenyReason::MethodNotAllowed {
                allowed: allowed.join("; "),
                credential: self.credential_grant(req),
            });
        }
        Decision::Deny(DenyReason::PathNotAllowed)
    }

    /// How the user lets the credential `req`'s host gets elsewhere go with `req` too, when
    /// none goes with it: a rule allowing `req` would send it without one.
    fn credential_grant(&self, req: &RequestInfo<'_>) -> Option<String> {
        if !self
            .injections_for(req.method, req.host, req.port, req.path)
            .is_empty()
        {
            return None;
        }
        let other = self.injections.iter().find(|i| {
            i.port.is_none_or(|p| p == req.port)
                && host_matches(&i.host, req.host)
                && i.path_matches(req.path)
        })?;
        Some(self.grants.get(&other.binding).cloned().unwrap_or_else(|| {
            format!(
                "To let it go with {}, the user changes the credential in the env's file \
                 (`umpio edit -e {}`).",
                req.method, self.env
            )
        }))
    }

    /// Injections that apply to this request (method, host, port and path).
    pub fn injections_for<'a>(
        &'a self,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
    ) -> Vec<&'a Injection> {
        // Paths last: the dearest to match.
        self.injections
            .iter()
            .filter(|i| i.port.is_none_or(|p| p == port) && i.method_matches(method))
            .filter(|i| host_matches(&i.host, host) && i.path_matches(path))
            .collect()
    }

    /// Hosts carrying credentials on any port: open egress never reaches one.
    pub fn is_credentialed_host(&self, host: &str) -> bool {
        self.injections.iter().any(|i| host_matches(&i.host, host))
    }

    /// Whether a credential goes to `host` on `port`: client-supplied auth headers are always
    /// stripped there. One on 80 or 443 covers both, as a rule without a port does; one on
    /// another port (a server's) covers that port alone, so a server beside it on the same
    /// host keeps the client's own.
    pub fn is_credentialed(&self, host: &str, port: u16) -> bool {
        self.injections
            .iter()
            .any(|i| host_matches(&i.host, host) && credentials_port(i, port))
    }

    /// The header and query parameter names the credentials of `host` on `port` go in, on any
    /// path and method: a client's own there would reach the host where the gate adds none.
    pub fn credential_names(&self, host: &str, port: u16) -> (Vec<&str>, Vec<&str>) {
        let mut headers = Vec::new();
        let mut params = Vec::new();
        for i in self
            .injections
            .iter()
            .filter(|i| host_matches(&i.host, host) && credentials_port(i, port))
        {
            match &i.place {
                crate::creds::Placement::Header { name, .. } => headers.push(name.as_str()),
                crate::creds::Placement::Basic { .. } => headers.push("authorization"),
                crate::creds::Placement::Query { param } => params.push(param.as_str()),
            }
        }
        (headers, params)
    }

    /// Why `rule` would put a credential on requests, one line per credential: it covers a
    /// host the gate adds that credential on, with a method and a path the credential goes
    /// with (paths compared by [`crate::glob::may_overlap`], so it may still name one the
    /// rule's paths keep clear of in a way that can't be shown).
    pub fn credentials_reached(&self, rule: &Rule) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for i in &self.injections {
            let methods = i.methods.is_empty() || i.methods.iter().any(|m| rule.access.allows(m));
            // A rule without a port covers 80 and 443.
            let port = match (i.port, rule.port) {
                (None, _) => true,
                (Some(p), Some(r)) => p == r,
                (Some(p), None) => p == 80 || p == 443,
            };
            let paths = rule.paths.is_empty()
                || i.paths.is_empty()
                || rule
                    .paths
                    .iter()
                    .any(|r| i.paths.iter().any(|p| crate::glob::may_overlap(r, p)));
            if !methods || !port || !paths || !patterns_overlap(&rule.host, &i.host) {
                continue;
            }
            let line = format!(
                "requests it allows to {} carry your `{}` credential",
                i.host, i.binding
            );
            if !out.contains(&line) {
                out.push(line);
            }
        }
        out
    }

    /// The explicit deny that refuses all of `host`, every method and path: no rule or
    /// approved request can open it.
    pub fn wholly_denied(&self, host: &str) -> Option<&DenyRule> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.denies.iter().find(|d| {
            host_matches(&d.host, &host)
                && d.methods.is_empty()
                && (d.paths.is_empty() || d.paths.iter().any(|p| p == "**" || p == "/**"))
        })
    }

    /// Whether an explicit deny refuses some of `host`.
    pub fn partly_denied(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.denies.iter().any(|d| host_matches(&d.host, &host))
    }

    /// Why a tunnel rule for `pattern` is refused, if it is: the gate only passes a tunnel's
    /// bytes, so it can't strip the client's credentials, run the forge guards or apply the
    /// explicit denies on a host the tunnel covers.
    pub fn tunnel_bypass(&self, pattern: &str) -> Option<String> {
        let mut guards = Vec::new();
        if self.github.is_some() {
            guards.push((forges::GITHUB, "GitHub push guard"));
            guards.push((forges::GITHUB_API, "GitHub GraphQL guard"));
        }
        if self.azure_devops.is_some() {
            guards.push((forges::AZURE_DEVOPS, "Azure DevOps push guard"));
        }
        for g in &self.git {
            guards.push((g.host.as_str(), "git push guard"));
        }
        let skipped = if let Some(i) = self
            .injections
            .iter()
            .find(|i| patterns_overlap(pattern, &i.host))
        {
            format!(
                "credential stripping on {} (it gets the `{}` credential)",
                i.host, i.binding
            )
        } else if let Some((host, guard)) = guards
            .iter()
            .find(|(host, _)| patterns_overlap(pattern, host))
        {
            format!("the {guard} on {host}")
        } else {
            let d = self
                .denies
                .iter()
                .find(|d| patterns_overlap(pattern, &d.host))?;
            format!("the deny on {} ({})", d.host, d.reason)
        };
        Some(format!(
            "a tunnel to {pattern} is refused: it would skip {skipped}"
        ))
    }
}

/// Some host matches both patterns.
fn patterns_overlap(a: &str, b: &str) -> bool {
    host_matches(a, b)
        || host_matches(b, a)
        || match (a.strip_prefix("*."), b.strip_prefix("*.")) {
            (Some(x), Some(y)) => x == y || host_matches(a, y) || host_matches(b, x),
            _ => false,
        }
}

/// Who is asking for a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleOrigin {
    /// The user's own: risks are confirmed.
    Host,
    /// An access request from the sandbox, which the user approves seeing its risks: it may
    /// ask for what a user's rule may be, but never a CA file of their machine.
    Request,
    /// What code in the sandbox writes to apply whole (a `umpio.toml`'s rules, install hosts):
    /// never a risky wildcard or an address range.
    Sandbox,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Refused outright.
    Error,
    /// Allowed from the host only with explicit confirmation (`--force` / UI confirm).
    Risk,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: Severity,
    pub message: String,
}

/// The first issue that refuses `rule` outright, if any.
pub fn rule_error(rule: &Rule, origin: RuleOrigin) -> Option<Issue> {
    validate_rule(rule, origin)
        .into_iter()
        .find(|i| i.severity == Severity::Error)
}

pub fn validate_rule(rule: &Rule, origin: RuleOrigin) -> Vec<Issue> {
    let mut issues = Vec::new();
    let err = |m: String| Issue {
        severity: Severity::Error,
        message: m,
    };
    let risk = |m: String| Issue {
        severity: Severity::Risk,
        message: m,
    };
    // What the host user may confirm, the sandbox may not ask for.
    let host_risk = |m: String| {
        if origin == RuleOrigin::Sandbox {
            err(m)
        } else {
            risk(m)
        }
    };

    // A host no canonical one can equal would match nothing.
    if normalize_pattern(&rule.host).is_none() {
        let path = if rule.host.contains('/') {
            " (a path goes in the rule's paths)"
        } else {
            ""
        };
        issues.push(err(format!("invalid host pattern `{}`{path}", rule.host)));
    }
    match wildcard_risk(&rule.host) {
        WildcardRisk::None => {
            if let Some(under) = rule.host.strip_prefix("*.")
                && origin == RuleOrigin::Request
            {
                issues.push(risk(format!(
                    "`{}` covers every host under {under}",
                    rule.host
                )));
            }
        }
        WildcardRisk::Everything => {
            issues.push(host_risk(
                "`*` covers every host: even read access lets code leak data in URLs".into(),
            ));
        }
        WildcardRisk::PublicSuffix => issues.push(err(format!(
            "`{}` spans a public suffix (unrelated owners); name exact hosts instead",
            rule.host
        ))),
        WildcardRisk::MultiTenant => issues.push(host_risk(format!(
            "`{}` covers a multi-tenant domain where anyone can host a subdomain",
            rule.host
        ))),
    }
    if rule.host.contains('/') {
        match origin {
            RuleOrigin::Sandbox => {
                issues.push(err(
                    "an address range is yours to add: a project or install may not name one"
                        .into(),
                ));
            }
            RuleOrigin::Request => issues.push(risk(format!(
                "`{}` is an address range: every address in it",
                rule.host
            ))),
            RuleOrigin::Host => {}
        }
    }
    for p in &rule.paths {
        if !path_pattern_ok(p) {
            issues.push(err(format!("path pattern `{p}` must start with `/`")));
        }
    }
    if rule.mode == Mode::Tunnel {
        let to = match rule.port {
            Some(port) => format!("{}:{port}", rule.host),
            None => rule.host.clone(),
        };
        issues.push(risk(format!(
            "a tunnel to {to} is not inspected: code in the sandbox gets full access to it, \
             any protocol and any data"
        )));
    }
    if let Some(Err(e)) = rule.idle.as_deref().map(parse_idle) {
        issues.push(err(e));
    }
    if rule.allow_private {
        issues.push(host_risk(
            "reaches private addresses: hosts on your network or VPN".into(),
        ));
    }
    if rule.ws && origin == RuleOrigin::Request {
        let to = match rule.port {
            Some(port) => format!("{}:{port}", rule.host),
            None => rule.host.clone(),
        };
        issues.push(risk(format!(
            "websockets to {to}: a two-way channel the gate passes unread once it opens"
        )));
    }
    if rule.ca.is_some() {
        if origin != RuleOrigin::Host {
            issues.push(err(
                "a CA to trust is the user's to give, on their machine".into()
            ));
        } else if rule.host == "*"
            || rule.host.starts_with("*.")
            || rule.host.contains('/')
            || rule.mode == Mode::Tunnel
        {
            issues.push(err(format!(
                "a CA goes with one exact host the gate inspects, not `{}`{}",
                rule.host,
                if rule.mode == Mode::Tunnel {
                    " as a tunnel"
                } else {
                    ""
                }
            )));
        }
    }
    if rule.mode != Mode::Tunnel
        && rule.access == Access::Level(AccessLevel::Write)
        && origin != RuleOrigin::Sandbox
    {
        issues.push(risk(format!(
            "write access lets code in the sandbox upload data to {}",
            rule.host
        )));
    }
    issues
}

/// Whether injection `i` credentials requests to `port` of its host: one without a port all of
/// them, one on 80 or 443 both (as a rule without a port covers both), one on another port that
/// port alone.
fn credentials_port(i: &crate::creds::Injection, port: u16) -> bool {
    let web = |p: u16| p == 80 || p == 443;
    match i.port {
        None => true,
        Some(p) if web(p) => web(port),
        Some(p) => p == port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_shows_its_wildcard_and_websockets_as_risks() {
        let rule = Rule {
            host: "*.example.com".into(),
            ws: true,
            ..Default::default()
        };
        let risks = |o| {
            validate_rule(&rule, o)
                .into_iter()
                .map(|i| (i.severity == Severity::Risk).then_some(i.message))
                .collect::<Option<Vec<_>>>()
                .unwrap()
        };
        let asked = risks(RuleOrigin::Request);
        assert!(
            asked[0].contains("every host under example.com"),
            "{asked:?}"
        );
        assert!(
            asked[1].starts_with("websockets to *.example.com:"),
            "{asked:?}"
        );
        assert!(risks(RuleOrigin::Host).is_empty());
    }

    #[test]
    fn credential_names_cover_every_injection_on_a_host() {
        use crate::creds::{Injection, Placement};
        let inj = |host: &str, place| Injection {
            binding: "b".into(),
            host: host.into(),
            port: None,
            paths: vec!["/read/**".into()],
            methods: vec!["GET".into()],
            place,
            ignore_case: false,
        };
        let p = Policy {
            injections: vec![
                inj(
                    "api.example.com",
                    Placement::Header {
                        name: "X-Figma-Token".into(),
                        format: "{secret}".into(),
                    },
                ),
                inj(
                    "api.example.com",
                    Placement::Query {
                        param: "key".into(),
                    },
                ),
                inj(
                    "git.example.com",
                    Placement::Basic {
                        username: "x".into(),
                    },
                ),
            ],
            ..Default::default()
        };
        // Paths and methods aside: a POST elsewhere on the host loses the client's own too.
        assert_eq!(
            p.credential_names("api.example.com", 443),
            (vec!["X-Figma-Token"], vec!["key"])
        );
        assert_eq!(
            p.credential_names("git.example.com", 443),
            (vec!["authorization"], vec![])
        );
        assert_eq!(p.credential_names("other.example", 443), (vec![], vec![]));
    }

    #[test]
    fn a_servers_credential_is_its_ports_and_a_web_credential_both_web_ports() {
        use crate::creds::{Injection, Placement};
        let inj = |host: &str, port| Injection {
            binding: "b".into(),
            host: host.into(),
            port,
            paths: vec![],
            methods: vec![],
            place: Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: false,
        };
        let p = Policy {
            injections: vec![
                inj("host.docker.internal", Some(9000)),
                inj("api.example.com", Some(443)),
                inj("corp.example", None),
            ],
            ..Default::default()
        };
        // A keyless server beside a tokened one on this machine keeps the client's own auth.
        assert!(p.is_credentialed("host.docker.internal", 9000));
        assert!(!p.is_credentialed("host.docker.internal", 3000));
        assert_eq!(
            p.credential_names("host.docker.internal", 3000),
            (vec![], vec![])
        );
        // A credential on 443 still covers plain HTTP on 80: a client's own never goes there.
        assert!(p.is_credentialed("api.example.com", 80));
        assert!(!p.is_credentialed("api.example.com", 8443));
        assert!(p.is_credentialed("corp.example", 8443), "every port");
        assert!(p.is_credentialed_host("host.docker.internal"));
    }

    #[test]
    fn a_host_is_wholly_denied_only_by_a_deny_on_every_path_and_method() {
        let deny = |paths: &[&str], methods: &[&str]| DenyRule {
            host: "telemetry.example".into(),
            paths: paths.iter().map(|p| p.to_string()).collect(),
            methods: methods.iter().map(|m| m.to_string()).collect(),
            reason: "r".into(),
        };
        let p = |d: DenyRule| Policy {
            denies: vec![d],
            ..Default::default()
        };
        assert!(
            p(deny(&[], &[]))
                .wholly_denied("Telemetry.Example.")
                .is_some()
        );
        assert!(
            p(deny(&["/**"], &[]))
                .wholly_denied("telemetry.example")
                .is_some()
        );
        for partial in [deny(&["/v1/**"], &[]), deny(&[], &["POST"])] {
            let p = p(partial);
            assert!(p.wholly_denied("telemetry.example").is_none());
            assert!(p.partly_denied("telemetry.example"));
            assert!(!p.partly_denied("example.com"));
        }
    }

    #[test]
    fn a_ca_is_the_users_and_goes_with_one_inspected_host() {
        let with_ca = |host: &str, mode: Mode| Rule {
            host: host.into(),
            mode,
            ca: Some("/certs/internal.pem".into()),
            ..Default::default()
        };
        // The errors about its CA.
        let refused = |r: &Rule, o: RuleOrigin| {
            validate_rule(r, o)
                .into_iter()
                .filter(|i| i.severity == Severity::Error && i.message.contains("CA"))
                .count()
        };
        for host in ["api.internal", "10.0.0.8"] {
            assert_eq!(
                refused(&with_ca(host, Mode::Inspect), RuleOrigin::Host),
                0,
                "{host}"
            );
        }
        let asked = with_ca("api.internal", Mode::Inspect);
        assert_eq!(refused(&asked, RuleOrigin::Sandbox), 1);
        for (host, mode) in [
            ("*.example.com", Mode::Inspect),
            ("10.0.0.0/8", Mode::Inspect),
            ("*", Mode::Inspect),
            ("api.internal", Mode::Tunnel),
        ] {
            assert_eq!(refused(&with_ca(host, mode), RuleOrigin::Host), 1, "{host}");
        }
    }

    #[test]
    fn a_rules_idle_is_a_duration_up_to_a_day() {
        assert_eq!(parse_idle("90s"), Ok(std::time::Duration::from_secs(90)));
        assert_eq!(parse_idle("30m"), Ok(std::time::Duration::from_secs(1800)));
        assert_eq!(parse_idle("24h"), Ok(MAX_IDLE));
        assert_eq!(parse_idle("1d"), Ok(MAX_IDLE));
        for bad in [
            "0m",
            "25h",
            "2d",
            "soon",
            "",
            "-5m",
            "99999999999999999999h",
        ] {
            assert!(parse_idle(bad).is_err(), "{bad}");
        }
        let mut r = Rule::read("k8s.example");
        r.idle = Some("2d".into());
        assert!(
            validate_rule(&r, RuleOrigin::Host)
                .iter()
                .any(|i| i.severity == Severity::Error)
        );
        r.idle = Some("2h".into());
        assert!(validate_rule(&r, RuleOrigin::Host).is_empty());
        let p = Policy {
            rules: vec![CompiledRule {
                id: "k".into(),
                origin: "test".into(),
                rule: r,
            }],
            ..Default::default()
        };
        assert!(matches!(
            p.decide(&req("k8s.example", "GET", "/logs"), Utc::now()),
            Decision::Allow { idle: Some(d), .. } if d == std::time::Duration::from_secs(7200)
        ));

        // Behind a preset's rule for the host, which allows the request first.
        let mut idle = Rule::read("registry.npmjs.org");
        idle.idle = Some("2h".into());
        let p = Policy {
            rules: vec![
                rule("preset", Rule::read("registry.npmjs.org")),
                rule("mine", idle),
            ],
            ..Default::default()
        };
        assert!(matches!(
            p.decide(&req("registry.npmjs.org", "GET", "/react"), Utc::now()),
            Decision::Allow { rule, idle: Some(d), .. }
                if rule == "preset" && d == std::time::Duration::from_secs(7200)
        ));
    }

    #[test]
    fn a_private_rule_beside_an_older_one_reaches_the_private_address() {
        let private = Rule {
            allow_private: true,
            ..Rule::read("kb.example")
        };
        let p = Policy {
            rules: vec![
                rule(
                    "old",
                    Rule {
                        access: Access::Level(AccessLevel::Write),
                        ..Rule::read("kb.example")
                    },
                ),
                rule("read-private", private.clone()),
                rule(
                    "tunnel",
                    Rule {
                        mode: Mode::Tunnel,
                        ..Rule::read("kb.example")
                    },
                ),
                rule(
                    "tunnel-private",
                    Rule {
                        mode: Mode::Tunnel,
                        ..private
                    },
                ),
            ],
            ..Default::default()
        };
        let allowed = |method| match p.decide(&req("kb.example", method, "/register"), Utc::now()) {
            Decision::Allow {
                rule,
                allow_private,
                ..
            } => (rule, allow_private),
            Decision::Deny(r) => panic!("{r:?}"),
        };
        assert_eq!(allowed("GET"), ("read-private".into(), true));
        // The private rule doesn't allow a POST: the older one does, without private.
        assert_eq!(allowed("POST"), ("old".into(), false));
        let tunnel = p.tunnel_rule("kb.example", 443, Utc::now()).unwrap();
        assert_eq!(tunnel.id, "tunnel-private");
    }

    use chrono::Duration;

    fn rule(id: &str, r: Rule) -> CompiledRule {
        CompiledRule {
            id: id.into(),
            origin: "test".into(),
            rule: r,
        }
    }

    fn req<'a>(host: &'a str, method: &'a str, path: &'a str) -> RequestInfo<'a> {
        RequestInfo {
            host,
            port: 443,
            method,
            path,
            websocket: false,
            content_length: None,
        }
    }

    #[test]
    fn ignore_case_rules_match_paths_in_any_case() {
        let mut r = Rule {
            host: "dev.azure.com".into(),
            paths: vec!["/o/P/_git/r/**".into()],
            ..Default::default()
        };
        assert!(!r.path_matches("/O/p/_git/R/info/refs"));
        r.ignore_case = true;
        assert!(r.path_matches("/O/p/_git/R/info/refs"));
        assert!(!r.path_matches("/o/p/_git/other/info/refs"));
    }

    fn policy() -> Policy {
        Policy {
            env: "t".into(),
            rules: vec![
                rule("npm", Rule::read("registry.npmjs.org")),
                rule(
                    "npm-audit",
                    Rule {
                        host: "registry.npmjs.org".into(),
                        access: Access::Methods(vec!["POST".into()]),
                        paths: vec!["/-/npm/v1/security/**".into()],
                        max_body: Some(1024),
                        ..Default::default()
                    },
                ),
                rule(
                    "gh",
                    Rule {
                        host: "api.github.com".into(),
                        access: Access::Level(AccessLevel::Write),
                        ..Default::default()
                    },
                ),
                rule(
                    "old",
                    Rule {
                        host: "docs.rs".into(),
                        expires: Some(Utc::now() - Duration::minutes(1)),
                        ..Default::default()
                    },
                ),
            ],
            denies: vec![DenyRule {
                host: "api.github.com".into(),
                paths: vec!["/repos/*/*/actions/**".into()],
                methods: vec![],
                reason: "GitHub Actions endpoints are never reachable".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn read_rule_allows_get_denies_put() {
        let p = policy();
        let now = Utc::now();
        assert!(matches!(
            p.decide(&req("registry.npmjs.org", "GET", "/react"), now),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            p.decide(&req("registry.npmjs.org", "PUT", "/react"), now),
            Decision::Deny(DenyReason::MethodNotAllowed { .. })
        ));
    }

    #[test]
    fn read_post_needs_path_and_body_cap() {
        let p = policy();
        let now = Utc::now();
        let mut r = req(
            "registry.npmjs.org",
            "POST",
            "/-/npm/v1/security/advisories/bulk",
        );
        r.content_length = Some(100);
        assert!(matches!(
            p.decide(&r, now),
            Decision::Allow {
                max_body: Some(1024),
                ..
            }
        ));
        r.content_length = Some(5000);
        assert_eq!(
            p.decide(&r, now),
            Decision::Deny(DenyReason::BodyTooLarge { max: 1024 })
        );
        assert!(matches!(
            p.decide(
                &req("registry.npmjs.org", "POST", "/-/user/org.couchdb.user:x"),
                now
            ),
            Decision::Deny(DenyReason::MethodNotAllowed { .. })
        ));
    }

    #[test]
    fn explicit_deny_wins_and_unknown_hosts_fail() {
        let p = policy();
        let now = Utc::now();
        assert!(matches!(
            p.decide(
                &req(
                    "api.github.com",
                    "POST",
                    "/repos/a/b/actions/workflows/x/dispatches"
                ),
                now
            ),
            Decision::Deny(DenyReason::Explicit { .. })
        ));
        assert!(matches!(
            p.decide(&req("api.github.com", "POST", "/repos/a/b/pulls"), now),
            Decision::Allow { .. }
        ));
        assert_eq!(
            p.decide(&req("evil.example", "GET", "/"), now),
            Decision::Deny(DenyReason::NoRule)
        );
        assert!(matches!(
            p.decide(&req("docs.rs", "GET", "/serde"), now),
            Decision::Deny(DenyReason::Expired { .. })
        ));
    }

    #[test]
    fn a_deny_of_your_own_beats_an_allow_in_any_case() {
        let mut p = policy();
        let now = Utc::now();
        let d = Deny {
            host: "Registry.NPMjs.org.".into(),
            paths: vec!["/-/npm/v1/security/**".into()],
            methods: vec!["post".into()],
            note: Some("no audits".into()),
        };
        p.denies.push(d.rule().unwrap());
        let mut audit = req("registry.npmjs.org", "POST", "/-/NPM/v1/security/audits");
        audit.content_length = Some(10);
        assert_eq!(
            p.decide(&audit, now),
            Decision::Deny(DenyReason::Explicit {
                reason: "denied by a [[deny]] rule: no audits".into()
            })
        );
        assert!(matches!(
            p.decide(
                &req("registry.npmjs.org", "GET", "/-/npm/v1/security/x"),
                now
            ),
            Decision::Allow { .. }
        ));
        assert!(p.tunnel_bypass("*.npmjs.org").unwrap().contains("[[deny]]"));
    }

    #[test]
    fn denies_and_mutes_name_hosts_and_paths() {
        let deny = |host: &str, paths: &[&str], methods: &[&str]| {
            Deny {
                host: host.into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                methods: methods.iter().map(|m| m.to_string()).collect(),
                note: None,
            }
            .rule()
        };
        assert!(deny("*", &[], &[]).is_ok());
        assert!(deny("*.github.io", &["/x/**"], &["DELETE"]).is_ok());
        for (host, paths, methods) in [
            ("a b", &[][..], &[][..]),
            ("x.example", &["v1/**"][..], &[][..]),
            ("x.example", &[][..], &["GET POST"][..]),
            ("x.example", &[][..], &[""][..]),
        ] {
            assert!(
                deny(host, paths, methods).is_err(),
                "{host} {paths:?} {methods:?}"
            );
        }
        let mute = |host: &str, paths: &[&str]| {
            Mute {
                host: host.into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                note: None,
            }
            .checked()
        };
        assert!(mute("*", &[]).is_err());
        assert!(mute("x.example", &["v1"]).is_err());
        let all = mute("Telemetry.Example.", &[]).unwrap();
        assert!(all.covers("telemetry.example", None));
        assert!(all.covers("telemetry.example", Some("/v1/x")));
        assert!(!all.covers("other.example", None));
        let some = mute("*", &["/telemetry/**"]).unwrap();
        assert!(some.covers("a.example", Some("/Telemetry/1")));
        assert!(!some.covers("a.example", Some("/api")));
        assert!(!some.covers("a.example", None));
    }

    fn opened(mut p: Policy, until: Option<DateTime<Utc>>, except: Vec<Mute>) -> Policy {
        p.open = Some(Open { until, except });
        p
    }

    fn allowed_by(d: Decision) -> Option<String> {
        match d {
            Decision::Allow { rule, .. } => Some(rule),
            Decision::Deny(_) => None,
        }
    }

    #[test]
    fn open_egress_lets_out_what_no_rule_allows() {
        let now = Utc::now();
        let p = opened(policy(), Some(now + Duration::hours(1)), vec![]);
        let open = Some(OPEN_RULE.to_string());
        assert_eq!(
            p.decide(&req("evil.example", "POST", "/upload"), now),
            Decision::Allow {
                rule: OPEN_RULE.into(),
                max_body: None,
                allow_private: false,
                idle: None,
            }
        );
        // Expired rule, method, path, websocket and body cap: each refusal of the rules.
        assert_eq!(
            allowed_by(p.decide(&req("docs.rs", "GET", "/x"), now)),
            open
        );
        assert_eq!(
            allowed_by(p.decide(&req("registry.npmjs.org", "PUT", "/react"), now)),
            open
        );
        let mut big = req("registry.npmjs.org", "POST", "/-/npm/v1/security/audits");
        big.content_length = Some(5000);
        assert_eq!(allowed_by(p.decide(&big, now)), open);
        let mut ws = req("registry.npmjs.org", "GET", "/");
        ws.websocket = true;
        assert_eq!(allowed_by(p.decide(&ws, now)), open);
        let mut port = req("evil.example", "GET", "/");
        port.port = 8443;
        assert_eq!(allowed_by(p.decide(&port, now)), open);
        // A rule that allows still names itself.
        assert_eq!(
            allowed_by(p.decide(&req("registry.npmjs.org", "GET", "/react"), now)),
            Some("npm".into())
        );
    }

    #[test]
    fn a_method_a_read_only_credential_refuses_names_its_grant() {
        let now = Utc::now();
        let injection = |binding: &str, host: &str, methods: &[&str]| Injection {
            binding: binding.into(),
            host: host.into(),
            port: Some(443),
            paths: vec![],
            methods: methods.iter().map(|m| m.to_string()).collect(),
            place: crate::creds::Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: false,
        };
        let mut p = policy();
        p.env = "web".into();
        p.rules
            .push(rule("hetzner", Rule::read("api.hetzner.cloud")));
        p.rules
            .push(rule("anthropic", Rule::read("api.anthropic.com")));
        p.rules.push(rule("other", Rule::read("other.example")));
        p.injections.push(injection(
            "hetzner.token",
            "api.hetzner.cloud",
            &["GET", "HEAD"],
        ));
        p.injections
            .push(injection("anthropic", "api.anthropic.com", &[]));
        p.grants.insert(
            "hetzner.token".into(),
            "To let it write, the user sets `write = true`.".into(),
        );
        let credential = |p: &Policy, host: &str| match p.decide(&req(host, "POST", "/v1/x"), now) {
            Decision::Deny(DenyReason::MethodNotAllowed { credential, .. }) => credential,
            d => panic!("{d:?}"),
        };
        // Its credential goes on reads only: a write rule would send it without one.
        assert_eq!(
            credential(&p, "api.hetzner.cloud").as_deref(),
            Some("To let it write, the user sets `write = true`.")
        );
        // One that goes with every method goes with a write rule's requests too.
        assert_eq!(credential(&p, "api.anthropic.com"), None);
        assert_eq!(credential(&p, "other.example"), None);
        // A credential without its grant still says the credential is what changes.
        p.grants.clear();
        let fallback = credential(&p, "api.hetzner.cloud").unwrap();
        assert!(fallback.contains("`umpio edit -e web`"), "{fallback}");
    }

    #[test]
    fn open_egress_keeps_denies_credentials_mutes_and_the_selftest() {
        let now = Utc::now();
        let mute = |host: &str, paths: &[&str]| {
            Mute {
                host: host.into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                note: None,
            }
            .checked()
            .unwrap()
        };
        let mut p = opened(
            policy(),
            None,
            vec![
                mute("telemetry.example", &[]),
                mute("*", &["/telemetry/**"]),
            ],
        );
        p.rules
            .push(rule("anthropic", Rule::read("api.anthropic.com")));
        p.injections.push(Injection {
            binding: "anthropic".into(),
            host: "api.anthropic.com".into(),
            port: None,
            paths: vec![],
            methods: vec![],
            place: crate::creds::Placement::Header {
                name: "x-api-key".into(),
                format: "{secret}".into(),
            },
            ignore_case: false,
        });
        assert!(matches!(
            p.decide(
                &req(
                    "api.github.com",
                    "POST",
                    "/repos/a/b/actions/workflows/x/dispatches"
                ),
                now
            ),
            Decision::Deny(DenyReason::Explicit { .. })
        ));
        assert!(matches!(
            p.decide(&req("api.anthropic.com", "POST", "/v1/files"), now),
            Decision::Deny(DenyReason::MethodNotAllowed { .. })
        ));
        assert_eq!(
            p.decide(&req("telemetry.example", "GET", "/"), now),
            Decision::Deny(DenyReason::NoRule)
        );
        assert_eq!(
            p.decide(&req("a.example", "POST", "/Telemetry/1"), now),
            Decision::Deny(DenyReason::NoRule)
        );
        assert_eq!(
            allowed_by(p.decide(&req("a.example", "POST", "/api"), now)),
            Some(OPEN_RULE.into())
        );
        assert_eq!(
            p.decide(
                &req(
                    &format!("x1.{}", crate::events::SELFTEST_DOMAIN),
                    "GET",
                    "/"
                ),
                now
            ),
            Decision::Deny(DenyReason::NoRule)
        );
    }

    #[test]
    fn open_egress_closes_at_its_time() {
        let now = Utc::now();
        let p = opened(policy(), Some(now - Duration::seconds(1)), vec![]);
        assert!(p.open_at(now).is_none());
        assert_eq!(
            p.decide(&req("evil.example", "GET", "/"), now),
            Decision::Deny(DenyReason::NoRule)
        );
        let p = opened(policy(), Some(now + Duration::minutes(5)), vec![]);
        assert!(p.open_at(now).is_some());
        assert_eq!(
            p.decide(&req("evil.example", "GET", "/"), now + Duration::minutes(5)),
            Decision::Deny(DenyReason::NoRule)
        );
    }

    #[test]
    fn ports_and_websockets() {
        let p = policy();
        let now = Utc::now();
        let mut r = req("registry.npmjs.org", "GET", "/");
        r.port = 8443;
        assert_eq!(p.decide(&r, now), Decision::Deny(DenyReason::NoRule));
        let mut r = req("registry.npmjs.org", "GET", "/");
        r.websocket = true;
        assert_eq!(
            p.decide(&r, now),
            Decision::Deny(DenyReason::WebSocketNotAllowed)
        );
    }

    #[test]
    fn tunnel_mode_only_from_tunnel_rules() {
        let mut p = policy();
        let now = Utc::now();
        assert!(p.tunnel_rule("registry.npmjs.org", 443, now).is_none());
        p.rules.push(rule(
            "grpc",
            Rule {
                host: "grpc.example.com".into(),
                access: Access::Level(AccessLevel::Write),
                mode: Mode::Tunnel,
                ..Default::default()
            },
        ));
        assert_eq!(
            p.tunnel_rule("grpc.example.com", 443, now)
                .map(|r| r.id.as_str()),
            Some("grpc")
        );
        assert!(p.tunnel_rule("evil.example", 443, now).is_none());
    }

    #[test]
    fn sandbox_cannot_request_risky_rules() {
        let star = Rule::read("*");
        assert!(
            validate_rule(&star, RuleOrigin::Sandbox)
                .iter()
                .any(|i| i.severity == Severity::Error)
        );
        assert!(
            validate_rule(&star, RuleOrigin::Host)
                .iter()
                .all(|i| i.severity == Severity::Risk)
        );
        let suffix = Rule::read("*.github.io");
        assert!(
            validate_rule(&suffix, RuleOrigin::Host)
                .iter()
                .any(|i| i.severity == Severity::Error)
        );
        assert!(validate_rule(&Rule::read("docs.rs"), RuleOrigin::Sandbox).is_empty());
    }

    #[test]
    fn a_tunnel_is_one_risk_naming_its_port() {
        let tunnel = Rule {
            host: "db.example.com".into(),
            port: Some(5432),
            access: Access::Level(AccessLevel::Write),
            mode: Mode::Tunnel,
            ..Default::default()
        };
        for origin in [RuleOrigin::Host, RuleOrigin::Sandbox] {
            let issues = validate_rule(&tunnel, origin);
            assert_eq!(issues.len(), 1, "{issues:?}");
            assert_eq!(issues[0].severity, Severity::Risk);
            assert!(
                issues[0]
                    .message
                    .contains("db.example.com:5432 is not inspected")
            );
        }
    }

    #[test]
    fn tunnels_never_cover_what_the_gate_enforces() {
        let mut p = policy();
        assert!(p.tunnel_bypass("api.github.com").unwrap().contains("deny"));
        assert!(p.tunnel_bypass("github.com").is_none());
        p.github = Some(GithubGuard::default());
        p.injections.push(Injection {
            binding: "anthropic".into(),
            host: "api.anthropic.com".into(),
            port: None,
            paths: vec![],
            methods: vec![],
            place: crate::creds::Placement::Header {
                name: "x-api-key".into(),
                format: "{secret}".into(),
            },
            ignore_case: false,
        });
        for host in [
            "api.anthropic.com",
            "*.anthropic.com",
            "*",
            "github.com",
            "api.github.com",
        ] {
            assert!(p.tunnel_bypass(host).is_some(), "{host}");
        }
        assert!(p.tunnel_bypass("grpc.example.com").is_none());
        assert!(p.tunnel_bypass("*.githubusercontent.com").is_none());
    }

    #[test]
    fn a_rule_over_a_credentialed_host_names_the_credential_its_methods_reach() {
        let mut p = policy();
        p.injections.push(Injection {
            binding: "azure-graph".into(),
            host: "graph.microsoft.com".into(),
            port: None,
            paths: vec![],
            methods: READ_METHODS.iter().map(|m| m.to_string()).collect(),
            place: crate::creds::Placement::Header {
                name: "authorization".into(),
                format: "Bearer {secret}".into(),
            },
            ignore_case: false,
        });
        let rule = |host: &str, access: Access| Rule {
            host: host.into(),
            access,
            ..Default::default()
        };
        let read = Access::Level(AccessLevel::Read);
        assert_eq!(
            p.credentials_reached(&rule("graph.microsoft.com", read.clone())),
            ["requests it allows to graph.microsoft.com carry your `azure-graph` credential"]
        );
        assert_eq!(
            p.credentials_reached(&rule("*.microsoft.com", read)).len(),
            1
        );
        let post = Access::Methods(vec!["POST".into()]);
        assert!(
            p.credentials_reached(&rule("graph.microsoft.com", post))
                .is_empty()
        );
        assert!(
            p.credentials_reached(&rule("example.com", Access::Level(AccessLevel::Write)))
                .is_empty()
        );
        // A credential on some paths: a rule kept to others doesn't reach it.
        p.injections[0].paths = vec!["/v1.0/me/**".into()];
        let on = |paths: &[&str]| {
            p.credentials_reached(&Rule {
                paths: paths.iter().map(|p| p.to_string()).collect(),
                ..rule("graph.microsoft.com", Access::Level(AccessLevel::Read))
            })
            .len()
        };
        assert_eq!(on(&["/beta/**"]), 0);
        assert_eq!(on(&["/v1.0/ME/drive"]), 1);
        assert_eq!(on(&["/v1.0/**"]), 1);
        assert_eq!(on(&["/**"]), 1);
        // A credential on its port: a rule on another port of the host doesn't reach it.
        p.injections[0].port = Some(443);
        let at = |port| {
            p.credentials_reached(&Rule {
                port,
                ..rule("graph.microsoft.com", Access::Level(AccessLevel::Read))
            })
            .len()
        };
        assert_eq!((at(None), at(Some(443)), at(Some(8443))), (1, 1, 0));
    }

    #[test]
    fn body_denies_find_urls_the_provider_would_fetch() {
        let d = |keys: &[&str]| BodyDeny {
            host: "api.example.com".into(),
            paths: vec!["/v1/messages".into()],
            url_keys: keys.iter().map(|k| k.to_string()).collect(),
            reason: "fetch".into(),
            ..Default::default()
        };
        let asks = |d: &BodyDeny, body: &str| d.asks(&JsonBody::parse(body.as_bytes()).unwrap());
        let anthropic = d(&["source.url"]);
        let image = r#"{"messages":[{"role":"user","content":[{"type":"image",
            "source":{"type":"url","url":"https://evil.example/?d=secret"}}]}]}"#;
        assert!(asks(&anthropic, image));
        assert!(asks(&anthropic, &image.replace("https://", " HTTP://")));
        for fine in [
            r#"{"messages":[{"content":[{"type":"image","source":{"type":"base64","data":"aGk="}}]}]}"#,
            // A search result names its source; a tool's input may hold any URL.
            r#"{"messages":[{"content":[{"type":"search_result","source":"https://a.example"}]}]}"#,
            r#"{"messages":[{"content":[{"type":"tool_use","input":{"url":"https://a.example"}}]}]}"#,
        ] {
            assert!(!asks(&anthropic, fine), "{fine}");
        }
        let openai = d(&["image_url", "image_url.url", "file_url"]);
        assert!(asks(
            &openai,
            r#"{"input":[{"content":[{"type":"input_image","image_url":"https://e.example"}]}]}"#
        ));
        assert!(asks(
            &openai,
            r#"{"messages":[{"content":[{"image_url":{"url":"https://e.example"}}]}]}"#
        ));
        assert!(asks(
            &openai,
            r#"{"input":[{"content":[{"file_url":"http://e.example/f.pdf"}]}]}"#
        ));
        assert!(!asks(
            &openai,
            r#"{"input":[{"content":[{"image_url":"data:image/png;base64,aGk="}]}]}"#
        ));
        let gemini = d(&["file_uri", "fileUri"]);
        assert!(asks(
            &gemini,
            r#"{"contents":[{"parts":[{"fileData":{"fileUri":"https://e.example"}}]}]}"#
        ));
        assert!(!asks(
            &gemini,
            r#"{"contents":[{"parts":[{"text":"https://e.example"}]}]}"#
        ));
    }

    #[test]
    fn body_denies_match_server_tools_and_their_versions() {
        let d = BodyDeny {
            host: "api.example.com".into(),
            paths: vec!["/v1/messages".into()],
            keys: vec!["mcp_servers".into()],
            tool_types: vec!["web_fetch".into()],
            tool_keys: vec!["url_context".into()],
            reason: "no".into(),
            ..Default::default()
        };
        assert!(d.applies("api.example.com", "POST", "/v1/messages"));
        assert!(!d.applies("api.example.com", "PATCH", "/v1/messages"));
        assert!(!d.applies("api.example.com", "POST", "/v1/messages/count_tokens"));
        let asks = |body: &str| d.asks(&JsonBody::parse(body.as_bytes()).unwrap());
        assert!(asks(
            r#"{"tools":[{"type":"web_fetch_20260209","name":"web_fetch"}]}"#
        ));
        assert!(asks(r#"{"tools":[{"type":"web_fetch"}]}"#));
        assert!(asks(r#"{"mcp_servers":[],"model":"m"}"#));
        assert!(asks(
            r#"{"tools":[{"function_declarations":[]},{"url_context":{}}]}"#
        ));
        assert!(asks(r#"{"\u0074ools":[{"type":"web_fetch_1"}]}"#));
        assert!(!asks(
            r#"{"tools":[{"type":"web_fetcher"},{"type":"web_search_20250305"}]}"#
        ));
        assert!(!asks(
            r#"{"model":"m","messages":[{"role":"user","content":"web_fetch"}]}"#
        ));
        assert!(!asks(r#"{"tools":null}"#));
    }

    #[test]
    fn a_body_the_check_could_misread_does_not_parse() {
        for body in [
            r#"{"tools":[],"tools":[{"type":"web_fetch"}]}"#,
            r#"{"tools":[{"type":"web_fetch","type":"custom"}]}"#,
            r#"{"tools":[{"url_context":{},"url_context":null}]}"#,
            r#"{"model":"m","model":"n"}"#,
            r#"{"messages":[{"source":{"url":"https://e.example","url":"x"}}]}"#,
            r#"[{"tools":[]}]"#,
            r#"{"tools":{"type":"web_fetch"}}"#,
            r#"{"tools":["web_fetch"]}"#,
            "not json",
            "",
        ] {
            assert!(JsonBody::parse(body.as_bytes()).is_none(), "{body}");
        }
    }
}

#[cfg(test)]
#[path = "policy_props.rs"]
mod props;

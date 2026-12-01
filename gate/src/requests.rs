//! Access requests filed from inside the sandbox. Only the host resolves them; the sandbox
//! gets a bounded queue so requests can't be used to wear the user down.

use chrono::Utc;
use luoto_shared::api::{
    AccessRequest, MAX_PENDING_REQUESTS, MAX_REASON_LEN, NewAccessRequest, RequestStatus,
    requested_rule,
};
use luoto_shared::policy::{Access, AccessLevel};

const KEEP: usize = 100;

#[derive(Default)]
pub struct Requests {
    next: u64,
    items: Vec<AccessRequest>,
}

fn clean_reason(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_REASON_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

impl Requests {
    /// None yet, numbered on from `last`, the last number a gate of this env gave: an id read
    /// before a restart never names a request filed after it.
    pub fn continuing(last: u64) -> Self {
        Requests {
            next: last,
            items: Vec::new(),
        }
    }

    /// The last number given.
    pub fn last_id(&self) -> u64 {
        self.next
    }

    pub fn create(&mut self, new: NewAccessRequest) -> Result<AccessRequest, String> {
        if let Some(install) = &new.install {
            install.check()?;
            if new.private {
                return Err("an install has no host to reach on the user's network".into());
            }
            let reason = clean_reason(&new.reason);
            if reason.is_empty() {
                return Err("a reason is required".into());
            }
            if let Some(existing) = self
                .items
                .iter()
                .find(|r| r.status == RequestStatus::Pending && r.install.as_ref() == Some(install))
            {
                return Ok(existing.clone());
            }
            return self.file(AccessRequest {
                id: 0,
                host: String::new(),
                port: None,
                mode: None,
                access: AccessLevel::Read,
                paths: Vec::new(),
                private: false,
                ws: false,
                reason,
                status: RequestStatus::Pending,
                created: Utc::now(),
                resolved: None,
                note: None,
                install: Some(install.clone()),
            });
        }
        let rule = requested_rule(
            &new.host,
            new.port,
            new.mode,
            new.access,
            &new.paths,
            new.private,
            new.ws,
        )?;
        let access = match rule.access {
            Access::Level(level) => level,
            Access::Methods(_) => new.access,
        };
        let reason = clean_reason(&new.reason);
        if reason.is_empty() {
            return Err("a reason is required".into());
        }
        // Filed with its mode named, whatever the sandbox's helper sent.
        let mode = Some(rule.mode);
        if let Some(existing) = self.items.iter().find(|r| {
            r.status == RequestStatus::Pending
                && r.host == rule.host
                && r.port == rule.port
                && r.mode == mode
                && r.access == access
                && r.private == new.private
                && r.ws == rule.ws
        }) {
            return Ok(existing.clone());
        }
        self.file(AccessRequest {
            id: 0,
            host: rule.host,
            port: rule.port,
            mode,
            access,
            paths: rule.paths,
            private: new.private,
            ws: rule.ws,
            reason,
            status: RequestStatus::Pending,
            created: Utc::now(),
            resolved: None,
            note: None,
            install: None,
        })
    }

    /// Queue `req` under the next id, unless too many wait already.
    fn file(&mut self, mut req: AccessRequest) -> Result<AccessRequest, String> {
        let pending = self
            .items
            .iter()
            .filter(|r| r.status == RequestStatus::Pending)
            .count();
        if pending >= MAX_PENDING_REQUESTS {
            return Err(format!(
                "{pending} requests are already waiting for the user; wait for them to be resolved"
            ));
        }
        self.next += 1;
        req.id = self.next;
        self.items.push(req.clone());
        if self.items.len() > KEEP {
            let drop = self.items.len() - KEEP;
            self.items.drain(..drop);
        }
        Ok(req)
    }

    pub fn get(&self, id: u64) -> Option<&AccessRequest> {
        self.items.iter().find(|r| r.id == id)
    }

    pub fn list(&self) -> Vec<AccessRequest> {
        self.items.clone()
    }

    pub fn pending(&self) -> usize {
        self.items
            .iter()
            .filter(|r| r.status == RequestStatus::Pending)
            .count()
    }

    pub fn resolve(
        &mut self,
        id: u64,
        approved: bool,
        note: Option<String>,
    ) -> Result<AccessRequest, String> {
        let r = self
            .items
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("no request {id}"))?;
        r.status = if approved {
            RequestStatus::Approved
        } else {
            RequestStatus::Rejected
        };
        r.resolved = Some(Utc::now());
        r.note = note;
        Ok(r.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luoto_shared::api::Install;
    use luoto_shared::policy::Mode;

    fn new(host: &str) -> NewAccessRequest {
        NewAccessRequest {
            host: host.into(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: vec![],
            private: false,
            ws: false,
            reason: "read the docs\n\u{1b}[31m".into(),
            install: None,
        }
    }

    #[test]
    fn a_port_request_is_kept_as_a_tunnel_request() {
        let mut r = Requests::default();
        let port = |host: &str, port: u16| NewAccessRequest {
            port: Some(port),
            ..new(host)
        };
        let a = r.create(port("DB.example.com", 5432)).unwrap();
        assert_eq!(
            (a.host.as_str(), a.port, a.mode, a.access),
            (
                "db.example.com",
                Some(5432),
                Some(Mode::Tunnel),
                AccessLevel::Write
            )
        );
        assert!(a.is_tunnel());
        assert_eq!(r.create(port("db.example.com", 5432)).unwrap().id, a.id);
        assert_ne!(r.create(port("db.example.com", 6379)).unwrap().id, a.id);
        assert_ne!(r.create(new("db.example.com")).unwrap().id, a.id);
        assert_eq!(r.get(a.id).unwrap().port, Some(5432));
        for (host, p) in [("10.0.0.5", 5432), ("10.0.0.0/8", 5432)] {
            assert!(r.create(port(host, p)).is_err(), "{host}:{p}");
        }
        let with_paths = NewAccessRequest {
            paths: vec!["/x/**".into()],
            ..port("db.example.com", 5432)
        };
        assert!(r.create(with_paths).is_err());
        assert_eq!(r.pending(), 3);
    }

    #[test]
    fn a_request_may_ask_what_a_users_rule_may_be() {
        let mut r = Requests::default();
        // An inspected service on another port, with websockets.
        let nexus = r
            .create(NewAccessRequest {
                port: Some(8443),
                mode: Some(Mode::Inspect),
                ws: true,
                ..new("nexus.corp.example")
            })
            .unwrap();
        assert!(!nexus.is_tunnel() && nexus.ws && nexus.port == Some(8443));
        // A tunnel on HTTPS's port, and a wildcard: their risks are shown when approved.
        let k8s = r
            .create(NewAccessRequest {
                mode: Some(Mode::Tunnel),
                ..new("k8s.example.com")
            })
            .unwrap();
        assert!(k8s.is_tunnel() && k8s.port.is_none());
        assert!(r.create(new("*.example.com")).is_ok());
    }

    #[test]
    fn a_request_for_private_access_is_its_own() {
        let mut r = Requests::default();
        let private = |host: &str| NewAccessRequest {
            port: Some(6443),
            private: true,
            ..new(host)
        };
        let plain = r
            .create(NewAccessRequest {
                port: Some(6443),
                ..new("k8s.example")
            })
            .unwrap();
        let asked = r.create(private("k8s.example")).unwrap();
        assert!(asked.private && !plain.private);
        assert_ne!(asked.id, plain.id);
        assert_eq!(r.create(private("k8s.example")).unwrap().id, asked.id);
        assert!(r.create(private("10.10.0.8")).unwrap().private);
        let install = NewAccessRequest {
            host: String::new(),
            private: true,
            install: Some(Install::Package { name: "jq".into() }),
            ..new("")
        };
        assert!(r.create(install).is_err());
    }

    #[test]
    fn a_restarted_gate_numbers_on_from_the_last_request() {
        let mut r = Requests::continuing(41);
        assert_eq!(r.create(new("docs.rs")).unwrap().id, 42);
        assert_eq!(r.last_id(), 42);
    }

    #[test]
    fn creates_dedups_and_limits() {
        let mut r = Requests::default();
        let a = r.create(new("Docs.rs")).unwrap();
        assert_eq!(a.host, "docs.rs");
        assert_eq!(a.reason, "read the docs[31m");
        assert_eq!(r.create(new("docs.rs")).unwrap().id, a.id);
        for i in 0..4 {
            r.create(new(&format!("h{i}.example"))).unwrap();
        }
        assert!(r.create(new("one-too-many.example")).is_err());
        assert!(r.create(new("*")).is_err());
        assert!(r.create(new("*.github.io")).is_err());
        r.resolve(a.id, true, None).unwrap();
        assert_eq!(r.pending(), 4);
    }

    #[test]
    fn install_requests_name_plain_software() {
        let mut r = Requests::default();
        let ask = |install: Install| NewAccessRequest {
            host: String::new(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: vec![],
            private: false,
            ws: false,
            reason: "psql for the migrations".into(),
            install: Some(install),
        };
        let pkg = Install::Package {
            name: "postgresql-client".into(),
        };
        let a = r.create(ask(pkg.clone())).unwrap();
        assert_eq!(a.install.as_ref(), Some(&pkg));
        assert_eq!(r.create(ask(pkg)).unwrap().id, a.id);
        let tool = Install::Tool {
            name: "node".into(),
            version: "24".into(),
        };
        assert!(r.create(ask(tool)).is_ok());
        assert!(
            r.create(ask(Install::Preset { name: "npm".into() }))
                .is_ok()
        );
        assert!(
            r.create(ask(Install::Preset {
                name: "nope".into()
            }))
            .is_err()
        );
        let var = |name: &str, value: Option<&str>| Install::Var {
            name: name.into(),
            value: value.map(str::to_string),
        };
        let v = r.create(ask(var("DATABASE_URL", None))).unwrap();
        assert_eq!(r.create(ask(var("DATABASE_URL", None))).unwrap().id, v.id);
        assert!(r.create(ask(var("RUST_LOG", Some("debug")))).is_ok());
        let long = "x".repeat(luoto_shared::api::MAX_SUGGESTED_VALUE + 1);
        for bad in [
            var("HTTPS_PROXY", None),
            var("SSL_CERT_FILE", None),
            var("UID", None),
            var("A", Some("x\u{202e}y")),
            var("A B", None),
            var("LUOTO_ENV", None),
            var("1X", None),
            var("A=B", None),
            var("A", Some("two\nlines")),
            var("A", Some(&long)),
            Install::Package {
                name: "-oDebug::x".into(),
            },
            Install::Package { name: "a b".into() },
            Install::Package {
                name: "x;rm".into(),
            },
            Install::Tool {
                name: "node".into(),
                version: "$(id)".into(),
            },
        ] {
            assert!(r.create(ask(bad)).is_err());
        }
    }

    #[test]
    fn a_push_request_names_a_repo_folder_a_branch_and_a_full_commit() {
        let mut r = Requests::default();
        let ask = |dir: &str, branch: &str, commit: &str| NewAccessRequest {
            host: String::new(),
            port: None,
            mode: None,
            access: AccessLevel::Read,
            paths: vec![],
            private: false,
            ws: false,
            reason: "widen ci to pull requests".into(),
            install: Some(Install::Push {
                dir: dir.into(),
                branch: branch.into(),
                commit: commit.into(),
            }),
        };
        let sha = "41abf0d9894b39c51831e280365087a23a09e698";
        let a = r.create(ask("/workspace", "ci/widen", sha)).unwrap();
        assert_eq!(
            r.create(ask("/workspace", "ci/widen", sha)).unwrap().id,
            a.id
        );
        assert!(r.create(ask("/workspace/api", "wf", sha)).is_ok());
        for (dir, branch, commit) in [
            ("/home/dev/x", "wf", sha),
            ("/workspace/../etc", "wf", sha),
            ("/workspace/a/b", "wf", sha),
            ("/workspace", "-f", sha),
            ("/workspace", "a..b", sha),
            ("/workspace", "wf\u{1b}[2J", sha),
            ("/workspace", "wf", "41abf0d"),
            ("/workspace", "wf", "HEAD"),
        ] {
            assert!(
                r.create(ask(dir, branch, commit)).is_err(),
                "{dir} {branch} {commit}"
            );
        }
    }
}

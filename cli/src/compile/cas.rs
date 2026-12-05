//! The CA certificates trusted besides the public roots, and CA files on this machine.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use luoto_shared::creds::Injection;

use crate::config::EnvConfig;
use crate::trust;

/// The CAs trusted besides the public roots, into `upstream_cas` under the hosts each covers:
/// config.toml's under `*`, each `[cas.<name>]` under its hosts, none of which may be one the
/// gate adds a credential on (whoever holds the CA's key would read it there). The
/// certificates, once each, for the dev container's own trust.
pub(super) fn compile_cas(
    cfg: &EnvConfig,
    injections: &[Injection],
    upstream_cas: &mut BTreeMap<String, String>,
) -> Result<Vec<String>> {
    fn hold(upstream_cas: &mut BTreeMap<String, String>, key: &str, certs: &[trust::Cert]) {
        let held = upstream_cas.entry(key.to_string()).or_default();
        for c in certs {
            if !held.contains(&c.pem) {
                held.push_str(&c.pem);
            }
        }
    }
    let file_certs = |what: &str, file: &str| -> Result<Vec<trust::Cert>> {
        trust::certs(&ca_file(what, file)?).map_err(|e| anyhow!("{what}: {file} {e}"))
    };
    let mut trusted: Vec<trust::Cert> = Vec::new();
    for file in &cfg.every_host_cas {
        let certs = file_certs("config.toml cas", file)?;
        hold(upstream_cas, "*", &certs);
        trusted.extend(certs);
    }
    for (name, ca) in &cfg.cas {
        let what = format!("cas.{name}");
        let certs = match (&ca.pem, &ca.file) {
            (Some(pem), None) => trust::certs(pem).map_err(|e| anyhow!("{what}: its pem {e}"))?,
            (None, Some(file)) => file_certs(&what, file)?,
            _ => bail!("{what}: give the CA as `pem` or as `file`, one of them"),
        };
        if ca.hosts.is_empty() {
            bail!("{what}: name the hosts it covers (`hosts = [\"*.corp.example\"]`)");
        }
        for h in &ca.hosts {
            let scope = trust::scope(h).map_err(|e| anyhow!("{what}: {e}"))?;
            if let Some(i) = injections
                .iter()
                .find(|i| luoto_shared::host::host_matches(&scope, &i.host))
            {
                bail!(
                    "{what}: `{scope}` covers {}, where the gate adds a credential; a CA there \
                     goes with that credential (`ca` of [[credentials.git]]) or in config.toml's \
                     `cas`, for every host",
                    i.host
                );
            }
            hold(upstream_cas, &scope, &certs);
        }
        trusted.extend(certs);
    }
    let mut seen = std::collections::BTreeSet::new();
    Ok(trusted
        .into_iter()
        .filter(|c| seen.insert(c.sha256.clone()))
        .map(|c| c.pem)
        .collect())
}

/// The certificates of a `[[credentials.git]]`'s `ca` file, a file on this machine.
pub(crate) fn git_ca(host: &str, ca: &str) -> Result<String> {
    ca_file(&format!("credentials.git ({host})"), ca)
}

/// The certificates in a CA file on this machine, for `what` names it in errors; only the
/// certificates, so a file that also holds a key keeps it here.
pub(crate) fn ca_file(what: &str, ca: &str) -> Result<String> {
    if crate::workspace::network_path(ca) {
        bail!(
            "{what}: its CA `{}` is on another machine; give a file on this one",
            crate::text::display(ca)
        );
    }
    let path = crate::workspace::expand(ca);
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("{what}: read its CA {}", path.display()))?;
    let certs: String = text
        .split_inclusive("-----END CERTIFICATE-----")
        .filter_map(|c| {
            let start = c.find("-----BEGIN CERTIFICATE-----")?;
            c.ends_with("-----END CERTIFICATE-----")
                .then(|| format!("{}\n", &c[start..]))
        })
        .collect();
    if certs.is_empty() {
        bail!("{what}: {} holds no PEM certificate", path.display());
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {

    use crate::compile::compile;
    use crate::compile::tests::{GATE, cfg};

    #[test]
    fn cas_are_trusted_for_the_hosts_they_name_and_config_tomls_for_every_host() {
        let corp = crate::trust::tests::ca_pem("Corp Internal CA");
        let mac = crate::trust::tests::ca_pem("Company Root");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mac.pem");
        std::fs::write(&file, &mac).unwrap();
        let env_ca =
            |hosts: &str| format!("[cas.corp]\nhosts = {hosts}\npem = \"\"\"\n{corp}\"\"\"\n");
        let mut c = cfg(&env_ca("[\"*.Corp.example\", \"nexus.tools.example\"]"));
        c.every_host_cas = vec![file.display().to_string()];
        let out = compile("t", &c, GATE, &[]).unwrap();
        let cas = &out.policy.upstream_cas;
        assert_eq!(
            cas.keys().map(String::as_str).collect::<Vec<_>>(),
            ["*", "*.corp.example", "nexus.tools.example"]
        );
        assert!(cas["*"].contains(mac.trim()) && !cas["*"].contains(corp.trim()));
        assert!(cas["*.corp.example"].contains(corp.trim()));
        // The dev container trusts each once.
        assert_eq!(out.trusted_cas.len(), 2);

        // Where the gate adds a credential, an env's CA could read it.
        let cred = format!(
            "{}\n[credentials.custom.api]\nhost = \"api.corp.example\"\nsecret = \"op://v/i/f\"\n",
            env_ca("[\"*.corp.example\"]")
        );
        let err = compile("t", &cfg(&cred), GATE, &[]).err().unwrap();
        assert!(
            err.to_string()
                .contains("api.corp.example, where the gate adds"),
            "{err}"
        );
        for (text, why) in [
            (env_ca("[\"*.com\"]"), "others can hold"),
            (env_ca("[]"), "name the hosts"),
            (
                "[cas.corp]\nhosts = [\"a.example\"]\npem = \"x\"\nfile = \"/x.pem\"\n".to_string(),
                "one of them",
            ),
        ] {
            let err = compile("t", &cfg(&text), GATE, &[]).err().unwrap();
            assert!(err.to_string().contains(why), "{text}: {err}");
        }
    }

    #[test]
    fn a_rules_ca_is_trusted_for_its_host_and_never_a_projects() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("internal.pem");
        std::fs::write(
            &ca,
            "-----BEGIN PRIVATE KEY-----\nKKKK\n-----END PRIVATE KEY-----\n\
             -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let rule = |id: &str| {
            format!(
                // A literal string: a Windows path's backslashes are no escapes.
                "[[allow]]\nid = \"{id}\"\nhost = \"API.internal\"\nca = '{}'",
                ca.display()
            )
        };
        let c = compile("t", &cfg(&rule("r1")), GATE, &[]).unwrap();
        let held = &c.policy.upstream_cas["api.internal"];
        assert!(
            held.contains("BEGIN CERTIFICATE") && !held.contains("KEY"),
            "{held}"
        );
        let err = compile("t", &cfg(&rule("project-r1")), GATE, &[])
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("a project can't name a CA"),
            "{err}"
        );
        let gone = cfg(&rule("r1").replace("internal.pem", "missing.pem"));
        assert!(compile("t", &gone, GATE, &[]).is_err());
    }
}

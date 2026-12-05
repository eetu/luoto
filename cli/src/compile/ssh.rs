//! `[credentials.ssh]`: the vault's key for git over SSH.

use anyhow::{Result, bail};
use luoto_shared::creds::{BindingSpec, SSH_BINDING};
use luoto_shared::forges;
use luoto_shared::policy::{Access, AccessLevel, Mode, Rule};

use super::{Builder, Origin};
use crate::config::{SshCred, extend_unique};

/// The prefixes of a GitHub SSH remote, as `insteadOf` matches them (case-sensitively).
pub(super) const GITHUB_SSH_REMOTES: [&str; 3] = [
    "git@github.com:",
    "ssh://git@github.com/",
    "ssh://git@github.com:22/",
];

/// Git over SSH: the key as a vault binding the env's agent signs with, a tunnel rule on
/// port 22 for each host (GitHub's on `ssh.github.com:443` with `github_port = 443`, its
/// remotes rewritten there), and the hosts' pinned keys. The hosts, and their `known_hosts`.
pub(super) fn compile_ssh(b: &mut Builder, c: Option<&SshCred>) -> Result<(Vec<String>, String)> {
    let Some(c) = c else {
        return Ok((Vec::new(), String::new()));
    };
    if c.hosts.is_empty() {
        bail!("credentials.ssh: list the hosts the key logs in to (`hosts = [\"github.com\"]`)");
    }
    let github_443 = match c.github_port {
        None | Some(22) => false,
        Some(443) => true,
        Some(p) => bail!(
            "credentials.ssh: github_port is 22 or 443 (GitHub's SSH on {}), not {p}",
            forges::GITHUB_SSH_443
        ),
    };
    let normalized: Vec<String> = c
        .hosts
        .iter()
        .map(|h| {
            luoto_shared::host::normalize_host(h)
                .map_err(|e| anyhow::anyhow!("credentials.ssh: host `{h}`: {e}"))
        })
        .collect::<Result<_>>()?;
    let mut hosts = Vec::new();
    extend_unique(&mut hosts, normalized);
    if github_443 && !hosts.iter().any(|h| h == forges::GITHUB) {
        bail!("credentials.ssh: github_port = 443 is for github.com, which hosts doesn't list");
    }
    for line in &c.host_keys {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            bail!(
                "credentials.ssh: host_keys are known_hosts lines (`host algorithm base64`), not `{line}`"
            );
        }
        if !hosts.iter().any(|h| h.eq_ignore_ascii_case(fields[0])) {
            bail!(
                "credentials.ssh: host_keys names `{}`, which is not in hosts",
                fields[0]
            );
        }
    }
    let mut lines = Vec::new();
    for host in &hosts {
        // Where the client connects, and the name known_hosts gives it there.
        let (dial, port, known) = if github_443 && host == forges::GITHUB {
            let dial = forges::GITHUB_SSH_443.to_string();
            let known = format!("[{dial}]:443");
            (dial, 443, known)
        } else {
            (host.clone(), 22, host.clone())
        };
        let before = lines.len();
        lines.extend(luoto_shared::forges::host_keys(host).map(|k| format!("{known} {k}")));
        lines.extend(
            c.host_keys
                .iter()
                .filter(|l| {
                    l.split_whitespace()
                        .next()
                        .is_some_and(|h| h.eq_ignore_ascii_case(host))
                })
                .map(|l| {
                    let key: Vec<&str> = l.split_whitespace().skip(1).take(2).collect();
                    format!("{known} {}", key.join(" "))
                }),
        );
        if lines.len() == before {
            bail!(
                "credentials.ssh: luoto pins no host key for `{host}`; add its known_hosts line to host_keys"
            );
        }
        b.rule(
            format!("ssh-{dial}"),
            "ssh",
            Rule {
                host: dial,
                port: Some(port),
                mode: Mode::Tunnel,
                access: Access::Level(AccessLevel::Write),
                note: Some("git over SSH; the vault signs the login".into()),
                ..Default::default()
            },
        );
    }
    if github_443 {
        let base = format!("ssh://git@{}:443/", forges::GITHUB_SSH_443);
        for from in GITHUB_SSH_REMOTES {
            b.rewrites.push((base.clone(), from.to_string()));
        }
    }
    b.bind(
        SSH_BINDING,
        BindingSpec::SshAgent {
            key_ref: c.key.clone(),
            host_keys: lines.clone(),
        },
        Origin::Ssh,
    );
    Ok((hosts, lines.join("\n") + "\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::compile::tests::{GATE, alias, cfg};
    use chrono::Utc;

    #[test]
    fn an_ssh_key_a_library_lends_that_the_baseline_leaves_out_names_the_library() {
        let global = crate::config::parse_global(
            "[library.work.credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\n",
        )
        .unwrap();
        let mut c = cfg("uses = [\"work\"]\n");
        crate::library::lend(&global, "t", &mut c).unwrap();
        c.baseline = crate::baseline::parse("tunnels = false\n").unwrap();
        let held = compile("t", &c, GATE, &[]).unwrap();
        let [line] = held.left_out.as_slice() else {
            panic!("{:?}", held.left_out);
        };
        for want in [
            "[credentials.ssh] of config.toml's [library.work] is left out",
            "it goes from [library.work], or `work` from the env's `uses` (`luoto edit -e t`)",
        ] {
            assert!(line.contains(want), "{want}: {line}");
        }
        assert!(!line.contains("`luoto edit -e t` removes it"), "{line}");
        assert!(!held.bindings.contains_key("ssh"));
    }

    #[test]
    fn an_ssh_key_logs_in_to_its_hosts_and_their_remotes_stay_ssh() {
        let text = r#"
[credentials.ssh]
key = "op://v/ssh/private key?ssh-format=openssh"
hosts = ["github.com", "ssh.dev.azure.com", "git.example.com"]
host_keys = ["git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"]
"#;
        let c = compile("t", &cfg(text), GATE, &alias()).unwrap();
        let p = &c.policy;
        assert_eq!(
            p.tunnel_rule("github.com", 22, Utc::now())
                .map(|r| r.id.as_str()),
            Some("ssh-github.com")
        );
        assert!(p.tunnel_rule("github.com", 443, Utc::now()).is_none());
        assert!(p.tunnel_rule("gitlab.com", 22, Utc::now()).is_none());
        let BindingSpec::SshAgent { key_ref, host_keys } = &c.bindings["ssh"] else {
            panic!("ssh binding")
        };
        assert_eq!(key_ref, "op://v/ssh/private key?ssh-format=openssh");
        assert_eq!(
            host_keys.len(),
            5,
            "three GitHub keys, Azure DevOps' and the extra one"
        );
        assert!(c.known_hosts.contains("ssh.dev.azure.com ssh-rsa AAAA"));
        assert!(
            c.known_hosts
                .lines()
                .any(|l| l.starts_with("git.example.com ssh-ed25519 ") && !l.ends_with(" x"))
        );
        assert!(
            !c.git_config.contains("git@github.com:"),
            "GitHub remotes stay SSH"
        );
        assert!(c.git_config.contains(
            "[url \"git@ssh.dev.azure.com:v3/fabrikam/\"]\n\tinsteadOf = \"fabrikam@vs-ssh.visualstudio.com:v3/fabrikam/\"\n"
        ));
        assert!(
            c.git_config
                .contains("\tinsteadOf = \"git@azure-fabrikam:v3/fabrikam/\"\n")
        );
        for bad in [
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = []\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"gitlab.com\"]\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\nhost_keys = [\"other.example ssh-ed25519 AAAA\"]\n",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn github_ssh_can_go_over_port_443() {
        let text = r#"
[credentials.ssh]
key = "op://v/ssh/key"
hosts = ["github.com", "ssh.dev.azure.com"]
github_port = 443
"#;
        let c = compile("t", &cfg(text), GATE, &[]).unwrap();
        let p = &c.policy;
        let now = Utc::now();
        assert_eq!(
            p.tunnel_rule("ssh.github.com", 443, now)
                .map(|r| r.id.as_str()),
            Some("ssh-ssh.github.com")
        );
        assert!(p.tunnel_rule("github.com", 22, now).is_none());
        assert!(p.tunnel_rule("ssh.github.com", 22, now).is_none());
        assert!(p.tunnel_rule("ssh.dev.azure.com", 22, now).is_some());
        let github: Vec<&str> = c
            .known_hosts
            .lines()
            .filter(|l| !l.starts_with("ssh.dev.azure.com "))
            .collect();
        assert_eq!(github.len(), 3, "{}", c.known_hosts);
        assert!(
            github
                .iter()
                .all(|l| l.starts_with("[ssh.github.com]:443 "))
        );
        let BindingSpec::SshAgent { host_keys, .. } = &c.bindings["ssh"] else {
            panic!("ssh binding")
        };
        assert_eq!(host_keys.len(), 4);
        assert!(c.git_config.contains(
            "[url \"ssh://git@ssh.github.com:443/\"]\n\tinsteadOf = \"git@github.com:\"\n\tinsteadOf = \"ssh://git@github.com/\"\n\tinsteadOf = \"ssh://git@github.com:22/\"\n"
        ));
        assert!(!c.git_config.contains("https://github.com/"));

        let port_22 =
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\ngithub_port = 22\n";
        let c = compile("t", &cfg(port_22), GATE, &[]).unwrap();
        assert!(c.policy.tunnel_rule("github.com", 22, now).is_some());
        assert!(!c.git_config.contains("ssh.github.com"));
        for bad in [
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"ssh.dev.azure.com\"]\ngithub_port = 443\n",
            "[credentials.ssh]\nkey = \"op://k\"\nhosts = [\"github.com\"]\ngithub_port = 2222\n",
        ] {
            assert!(compile("t", &cfg(bad), GATE, &[]).is_err(), "{bad}");
        }
    }
}

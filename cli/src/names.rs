//! Runtime object names and addresses. One place, so every command agrees.
//!
//! A release binary is the `umpio` instance. A source build (no release image pins) is
//! `umpio-dev`: its own config dirs, vault, container names, keychain entries, ssh hosts and UI
//! port, in the same VM (podman on macOS runs one machine at a time), so a checkout runs beside
//! an installed release without touching its envs.

use std::net::Ipv4Addr;

use shared::identity::{DEV_INSTANCE, IMAGE_PREFIX, NAME};

pub fn instance() -> &'static str {
    if crate::release::pinned() {
        NAME
    } else {
        DEV_INSTANCE
    }
}

/// The instance that shares this one's VM.
pub fn other_instance() -> &'static str {
    if instance() == NAME {
        DEV_INSTANCE
    } else {
        NAME
    }
}

/// The `umpio ui` port, one envs never forward ([`ui_ports`]).
pub fn ui_port() -> u16 {
    if crate::release::pinned() {
        47878
    } else {
        47879
    }
}

/// Both instances' UI ports: no env's server is forwarded to either, so none serves a page on
/// a UI's origin.
pub fn ui_ports() -> [u16; 2] {
    [47878, 47879]
}

pub fn vault() -> String {
    format!("{}-vault", instance())
}

pub fn vault_out_net() -> String {
    format!("{}-vault-out", instance())
}

/// The vault network's subnet on Apple, on an octet no env takes ([`env_octets`]).
pub fn vault_out_subnet() -> String {
    vault_out_subnet_of(crate::release::pinned())
}

fn vault_out_subnet_of(release: bool) -> String {
    format!("10.212.{}.0/24", if release { 0 } else { 255 })
}

/// The volume of the vault's sockets, a folder per env; each gate mounts its env's.
pub fn vault_sockets() -> String {
    format!("{}-vault-sock", instance())
}

pub const LABEL_ENV: &str = shared::label!("env");
pub const LABEL_ROLE: &str = shared::label!("role");
pub const LABEL_SPEC: &str = shared::label!("spec");
/// On a dev container made with `sudo = false`: `off`.
pub const LABEL_SUDO: &str = shared::label!("sudo");
/// On a dev container whose shares volume takes mounts made in it later: `on`.
pub const LABEL_MOUNTS: &str = shared::label!("mounts");

/// The env's dev container, and its ssh host alias.
pub fn dev(env: &str) -> String {
    format!("{}-{env}", instance())
}

/// The env whose dev container `container` names.
pub fn env_of_dev(container: &str) -> Option<&str> {
    container
        .strip_prefix(instance())?
        .strip_prefix('-')
        .filter(|e| !e.is_empty())
}

pub fn gate(env: &str) -> String {
    format!("{}-{env}-gate", instance())
}

/// Env `env`'s mount helper (`mounts.rs`).
pub fn mounts(env: &str) -> String {
    format!("{}-{env}-mounts", instance())
}

pub fn internal_net(env: &str) -> String {
    format!("{}-{env}", instance())
}

pub fn egress_net(env: &str) -> String {
    format!("{}-{env}-out", instance())
}

pub fn volume(env: &str, what: &str) -> String {
    format!("{}-{env}-{what}", instance())
}

/// Addresses inside an env's /24.
pub struct Addrs {
    pub subnet: String,
    /// The subnet of the env's NAT network on Apple.
    pub egress_subnet: String,
    pub gateway: Ipv4Addr,
    pub gate: Ipv4Addr,
    pub dev: Ipv4Addr,
}

pub fn addrs(octet: u8) -> Addrs {
    Addrs {
        subnet: format!("10.213.{octet}.0/24"),
        egress_subnet: format!("10.212.{octet}.0/24"),
        gateway: Ipv4Addr::new(10, 213, octet, 1),
        gate: Ipv4Addr::new(10, 213, octet, 2),
        dev: Ipv4Addr::new(10, 213, octet, 3),
    }
}

/// The octets this instance's envs take, and so their subnets and ID ranges
/// (`machine::dev_id_start`): each instance its own half. An env's octet is saved before its
/// networks exist (an import, before its first `up`), and the other instance sees only
/// networks.
pub fn env_octets() -> std::ops::RangeInclusive<u8> {
    octets_of(crate::release::pinned())
}

fn octets_of(release: bool) -> std::ops::RangeInclusive<u8> {
    if release { 1..=127 } else { 128..=254 }
}

pub fn image(component: &str, tag: &str) -> String {
    format!("localhost/{IMAGE_PREFIX}{component}:{tag}")
}

/// Whether a container, network or volume labelled with `env` and `role` has the name
/// instance `inst` gives such an object. Both instances label alike in one VM, so the name
/// says whose it is.
pub fn named_by(inst: &str, name: &str, env: &str, role: &str) -> bool {
    let base = format!("{inst}-{env}");
    match role {
        "vault" => {
            env.is_empty()
                && ["", "-out", "-sock"]
                    .iter()
                    .any(|s| name == format!("{inst}-vault{s}"))
        }
        _ if env.is_empty() => false,
        "dev" => name == base,
        "net" => name == base || name == format!("{base}-out"),
        // The gate container, and the tools, gate, work and home volumes.
        _ => name == format!("{base}-{role}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_instance_takes_its_own_half_of_the_subnets() {
        let (release, dev) = (octets_of(true), octets_of(false));
        assert!(release.end() < dev.start());
        assert!(!release.contains(&0) && !dev.contains(&255));
    }

    #[test]
    fn nat_subnets_stay_in_umpios_own_range() {
        let vaults = [vault_out_subnet_of(true), vault_out_subnet_of(false)];
        assert_eq!(vaults, ["10.212.0.0/24", "10.212.255.0/24"]);
        for octet in octets_of(true).chain(octets_of(false)) {
            let egress = addrs(octet).egress_subnet;
            assert!(
                egress.starts_with("10.212.") && !vaults.contains(&egress),
                "{egress}"
            );
        }
    }

    #[test]
    fn names_say_which_instance_made_an_object() {
        for (name, env, role) in [
            (dev("web"), "web", "dev"),
            (gate("web"), "web", "gate"),
            (internal_net("web"), "web", "net"),
            (egress_net("web"), "web", "net"),
            (volume("web", "work"), "web", "work"),
            (volume("web", "gate"), "web", "gate"),
            (vault(), "", "vault"),
            (vault_out_net(), "", "vault"),
            (vault_sockets(), "", "vault"),
        ] {
            assert!(named_by(instance(), &name, env, role), "{name}");
            assert!(!named_by(other_instance(), &name, env, role), "{name}");
        }
        // A release's env `dev-web` (older than the rule against such names) and a source
        // build's env `web` share a container name; the env label tells them apart.
        let dev_web = format!("{DEV_INSTANCE}-web");
        assert!(named_by(NAME, &dev_web, "dev-web", "dev"));
        assert!(!named_by(NAME, &dev_web, "web", "dev"));
        assert!(named_by(DEV_INSTANCE, &dev_web, "web", "dev"));
        assert!(!named_by(NAME, &format!("{NAME}-web"), "", "dev"));
        assert!(!named_by(NAME, &format!("{NAME}-vault"), "web", "vault"));
        assert_eq!(env_of_dev(&dev("dev-web")), Some("dev-web"));
        assert_eq!(env_of_dev(&format!("{}-", instance())), None);
        assert_eq!(env_of_dev(&format!("other-{}", dev("web"))), None);
    }
}

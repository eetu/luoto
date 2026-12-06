//! The product's names wherever one leaves the code: files and folders, images and binaries,
//! containers and keychain entries, variables, labels and headers. A rename changes the values
//! here (and the shell, Containerfile and CI files, which can't read them).
//!
//! `concat!` takes only literals, so the folders in a container and the variable prefix are
//! also macros: `dir!(run, "ctl.sock")` is a path under [`RUN_DIR`] usable in a `const`.

/// [`NAME`] as a literal, for `concat!`.
#[macro_export]
macro_rules! product {
    () => {
        "luoto"
    };
}

/// The product's name: a release binary's instance (`cli/src/names.rs`), which names its
/// keychain service, config and data folders, VM, containers, volumes and networks.
pub const NAME: &str = product!();
/// A source build's instance, beside a release's in the same VM.
pub const DEV_INSTANCE: &str = "luoto-dev";
/// The GitHub repository releases come from (`install.sh` and the release workflow name it
/// too).
pub const REPO: &str = "eetu/luoto";
/// The product's next name, and the repository [`REPO`] moves to with it: an upgrade finds
/// its releases there and installs it under that name (`install.sh` names both too).
pub const RENAMED: &str = "umpio";
pub const RENAMED_REPO: &str = "umpio/umpio";
/// Where releases are looked for, in order.
pub const RELEASE_REPOS: [&str; 2] = [RENAMED_REPO, REPO];

/// [`PROJECT_FILE`] as a literal, for `concat!`.
#[macro_export]
macro_rules! project_file {
    () => {
        "luoto.toml"
    };
}

/// A repository's team settings, at its root.
pub const PROJECT_FILE: &str = project_file!();
/// The end of the file `export` writes: `<env>.luoto.tar`.
pub const ARCHIVE_SUFFIX: &str = ".luoto.tar";
/// What the files the product writes beside others start with while they are being written.
pub const TEMP_PREFIX: &str = ".luoto-";
/// What a live share's receiver writes a file to before it renames it into place.
pub const LIVE_TEMP_PREFIX: &str = ".luoto-live-";

/// What an image's repository starts with: `luoto-gate`, `luoto-vault`, `luoto-tools` and
/// `luoto-base` (`cli/src/release.rs` lists the components).
pub const IMAGE_PREFIX: &str = "luoto-";
/// The gate's binary, in its image.
pub const GATE_BIN: &str = "luoto-gate";
/// The vault's binary, in its image.
pub const VAULT_BIN: &str = "luoto-vault";
/// The gVisor wrapper in the product's VM (`cli/src/machine.rs`).
pub const RUNSC_WRAPPER: &str = "luoto-runsc";

/// A folder the product keeps in its containers, or a path under it, as a literal (for
/// `concat!` and `const`): `dir!(run)`, `dir!(run, "ctl.sock")`.
#[macro_export]
macro_rules! dir {
    // The dev container's read-only tools volume.
    (opt) => {
        "/opt/luoto"
    };
    // The tmpfs of the dev container, the gate and the vault.
    (run) => {
        "/run/luoto"
    };
    // The dev container's own configuration (its CA bundle).
    (etc) => {
        "/etc/luoto"
    };
    // What the dev container's installs keep (`cli/src/deps.rs`).
    (var) => {
        "/var/lib/luoto"
    };
    // The gate's state (its CA, its events on Apple), in its own volume.
    (gate_state) => {
        "/var/lib/luoto-gate"
    };
    // The vault's sockets: a folder per env in its socket volume, or its one socket on Apple.
    (vault_sockets) => {
        "/run/luoto-vault"
    };
    // On Apple's `container`: the gate's published sockets.
    (gate_net) => {
        "/run/luoto-gate-net"
    };
    // On Apple's `container`: the dev container's published tun socket.
    (dev_net) => {
        "/run/luoto-net"
    };
    // The sockets of the dev user's terminal sessions (`tools/src/pty.rs`).
    (pty) => {
        "/tmp/luoto-pty"
    };
    ($dir:ident, $path:literal) => {
        concat!($crate::dir!($dir), "/", $path)
    };
}

/// `LUOTO_<name>`: a variable the product sets or reads.
#[macro_export]
macro_rules! env_var {
    ($name:literal) => {
        concat!("LUOTO_", $name)
    };
}

pub const OPT_DIR: &str = dir!(opt);
pub const RUN_DIR: &str = dir!(run);
pub const ETC_DIR: &str = dir!(etc);
pub const VAR_DIR: &str = dir!(var);
pub const GATE_STATE_DIR: &str = dir!(gate_state);
pub const VAULT_SOCKETS_DIR: &str = dir!(vault_sockets);
pub const GATE_NET_DIR: &str = dir!(gate_net);
pub const DEV_NET_DIR: &str = dir!(dev_net);
/// What every variable the product sets in a container starts with ([`env_var!`]).
pub const ENV_PREFIX: &str = env_var!("");

/// `luoto.<name>`: a label on the containers, volumes, networks and images the product makes.
#[macro_export]
macro_rules! label {
    ($name:literal) => {
        concat!("luoto.", $name)
    };
}

/// What every label the product puts on a thing starts with ([`label!`]).
pub const LABEL_PREFIX: &str = label!("");
/// The header on the gate's 403, saying why it denied a request.
pub const DENIED_HEADER: &str = "x-luoto-denied";
/// What the gate's 403 page and the self-test's probes are known by.
pub const BLOCKED_BY: &str = "blocked-by-luoto";
/// The hosts the self-test probes, which no DNS answers.
pub const SELFTEST_DOMAIN: &str = "selftest.luoto.invalid";
/// What `setup`'s listener on the host network answers, which the self-test must not reach.
pub const PROBE_BANNER: &str = "luoto-probe";
/// The MCP server the sandbox helper registers with each agent.
pub const MCP_SERVER: &str = "luoto-sandbox";
/// The ref a push request's commits are fetched into (`cli/src/push.rs`).
pub const PUSH_REF: &str = "refs/luoto/push";

/// Variables one side sets and another reads.
pub mod vars {
    // The gate's configuration (`gate/src/config.rs`), set by `cli/src/env.rs`.
    /// The env's name, in the gate and the dev container.
    pub const ENV: &str = env_var!("ENV");
    /// The gate's address, in the gate and the dev container.
    pub const GATE_IP: &str = env_var!("GATE_IP");
    pub const PROXY_ADDR: &str = env_var!("PROXY_ADDR");
    pub const FORWARDS: &str = env_var!("FORWARDS");
    pub const INTERNAL_SUBNET: &str = env_var!("INTERNAL_SUBNET");
    pub const STATE_DIR: &str = env_var!("STATE_DIR");
    pub const DEV_IP: &str = env_var!("DEV_IP");
    pub const TRANSPARENT: &str = env_var!("TRANSPARENT");
    pub const DNS: &str = env_var!("DNS");
    pub const UPSTREAM_CA: &str = env_var!("UPSTREAM_CA");
    pub const RUN_AS: &str = env_var!("RUN_AS");
    pub const TUN_SOCKET: &str = env_var!("TUN_SOCKET");
    pub const VAULT_UPLINK: &str = env_var!("VAULT_UPLINK");
    pub const HOST_DIAL: &str = env_var!("HOST_DIAL");
    pub const HOST_GATEWAY: &str = env_var!("HOST_GATEWAY");
    pub const EVENTS_FILE: &str = env_var!("EVENTS_FILE");
    pub const EVENTS_MB: &str = env_var!("EVENTS_MB");

    // The gate's and the vault's.
    /// Where the ctl socket is (`crate::ctl::CTL_SOCKET` without it).
    pub const CTL_SOCKET: &str = env_var!("CTL_SOCKET");
    /// The vault socket a gate dials, or the one socket a vault serves.
    pub const VAULT_SOCKET: &str = env_var!("VAULT_SOCKET");
    /// The folder a vault serves a socket per env in.
    pub const VAULT_SOCKETS: &str = env_var!("VAULT_SOCKETS");

    // The `test-hooks` builds' (`integration/`).
    pub const TEST_LIMITS: &str = env_var!("TEST_LIMITS");
    pub const TEST_RESOLVE: &str = env_var!("TEST_RESOLVE");
    pub const TEST_TRANSPARENT: &str = env_var!("TEST_TRANSPARENT");
    pub const TEST_AZURE_LOGIN: &str = env_var!("TEST_AZURE_LOGIN");

    // The dev container's, read by `tools/init.sh` and the sandbox helper.
    pub const UID: &str = env_var!("UID");
    /// `off` on a dev container made with `sudo = false`.
    pub const SUDO: &str = env_var!("SUDO");
    /// `tun` on a dev container without a network card (Apple).
    pub const NET: &str = env_var!("NET");
    /// `startup`: init.sh closes the container's output once ready (Apple).
    pub const OUTPUT: &str = env_var!("OUTPUT");
    /// Marks a process the product starts in the env, which its idle check passes over.
    pub const PROBE: &str = env_var!("PROBE");
    /// The names of the env's own variables, in its `env.sh`.
    pub const ENV_NAMES: &str = env_var!("ENV_NAMES");
    /// The checksum of the env's own variables, in its `env.sh`.
    pub const ENV_SUM: &str = env_var!("ENV_SUM");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_product_name() {
        let upper = NAME.to_uppercase();
        for (name, want) in [
            (DEV_INSTANCE, format!("{NAME}-dev")),
            (PROJECT_FILE, format!("{NAME}.toml")),
            (ARCHIVE_SUFFIX, format!(".{NAME}.tar")),
            (TEMP_PREFIX, format!(".{NAME}-")),
            (LIVE_TEMP_PREFIX, format!(".{NAME}-live-")),
            (IMAGE_PREFIX, format!("{NAME}-")),
            (GATE_BIN, format!("{NAME}-gate")),
            (VAULT_BIN, format!("{NAME}-vault")),
            (RUNSC_WRAPPER, format!("{NAME}-runsc")),
            (OPT_DIR, format!("/opt/{NAME}")),
            (RUN_DIR, format!("/run/{NAME}")),
            (ETC_DIR, format!("/etc/{NAME}")),
            (VAR_DIR, format!("/var/lib/{NAME}")),
            (GATE_STATE_DIR, format!("/var/lib/{NAME}-gate")),
            (VAULT_SOCKETS_DIR, format!("/run/{NAME}-vault")),
            (GATE_NET_DIR, format!("/run/{NAME}-gate-net")),
            (DEV_NET_DIR, format!("/run/{NAME}-net")),
            (ENV_PREFIX, format!("{upper}_")),
            (LABEL_PREFIX, format!("{NAME}.")),
            (DENIED_HEADER, format!("x-{NAME}-denied")),
            (BLOCKED_BY, format!("blocked-by-{NAME}")),
            (SELFTEST_DOMAIN, format!("selftest.{NAME}.invalid")),
            (PROBE_BANNER, format!("{NAME}-probe")),
            (MCP_SERVER, format!("{NAME}-sandbox")),
            (PUSH_REF, format!("refs/{NAME}/push")),
        ] {
            assert_eq!(name, want);
        }
        assert_eq!(dir!(run, "ctl.sock"), format!("{RUN_DIR}/ctl.sock"));
        assert_eq!(env_var!("ENV"), format!("{ENV_PREFIX}ENV"));
    }
}

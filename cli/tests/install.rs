//! install.sh, which `umpio upgrade` runs, against releases served from a folder
//! (`UMPIO_GITHUB_URL=file://…`) and a `gh` that vouches for one repository's builds and
//! records each it was asked about.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};
use shared::identity::{NAME, REPO};

/// The name a luoto binary install.sh finds keeps, as a link.
const LUOTO: &str = "luoto";

const INSTALLER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../install.sh");

/// The release target install.sh picks on this machine.
fn target() -> String {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        _ => "x86_64",
    };
    let os = match std::env::consts::OS {
        "macos" => "apple-darwin",
        _ => "unknown-linux-gnu",
    };
    format!("{arch}-{os}")
}

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

struct Stub {
    root: tempfile::TempDir,
}

impl Stub {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for d in ["github", "bin", "install", "work"] {
            std::fs::create_dir(root.path().join(d)).unwrap();
        }
        script(
            &root.path().join("bin/gh"),
            r#"case "$1" in
  auth) exit 0 ;;
  attestation)
    echo "$4 $5" >>"$GH_LOG"
    [ "$5" = "$GH_VOUCHES" ] && exit 0
    exit 1 ;;
esac
exit 1"#,
        );
        Stub { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// A release: its archive and a SHA256SUMS listing it (with `sum` in place of the
    /// archive's own when given).
    fn release(&self, version: &str, sum: Option<&str>) {
        let product = NAME;
        let name = format!("{product}-{version}-{}", target());
        let staged = self.path(&format!("work/{name}"));
        std::fs::create_dir_all(&staged).unwrap();
        script(
            &staged.join(product),
            &format!("echo '{product} {version}'"),
        );
        let at = self.path(&format!("github/{REPO}/releases/download/v{version}"));
        std::fs::create_dir_all(&at).unwrap();
        let archive = at.join(format!("{name}.tar.gz"));
        let tar = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(self.path("work"))
            .arg(&name)
            .status()
            .unwrap();
        assert!(tar.success());
        let own = hex::encode(Sha256::digest(std::fs::read(&archive).unwrap()));
        let line = format!("{}  {name}.tar.gz\n", sum.unwrap_or(&own));
        std::fs::write(at.join("SHA256SUMS"), line).unwrap();
    }

    /// install.sh for `version`, with `gh` vouching for builds of `vouches` alone.
    fn install(&self, version: &str, vouches: &str) -> Output {
        self.install_by(INSTALLER, shared::env_var!(""), version, vouches)
    }

    /// The installer `script`, whose variables start `prefix`, for `version`.
    fn install_by(&self, script: &str, prefix: &str, version: &str, vouches: &str) -> Output {
        Command::new("sh")
            .arg(script)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("HOME", self.path("work"))
            .env("GH_LOG", self.path("gh.log"))
            .env("GH_VOUCHES", vouches)
            .env(format!("{prefix}VERSION"), version)
            .env(format!("{prefix}INSTALL_DIR"), self.path("install"))
            .env(
                format!("{prefix}GITHUB_URL"),
                format!("file://{}", self.path("github").display()),
            )
            .output()
            .unwrap()
    }

    fn run(&self, command: &str) -> String {
        let out = Command::new(self.path(&format!("install/{command}")))
            .arg("--version")
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// The `--repo` of each provenance check, in order.
    fn asked(&self) -> String {
        std::fs::read_to_string(self.path("gh.log")).unwrap_or_default()
    }
}

fn said(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_release_installs_and_a_luoto_binary_becomes_a_link_to_it() {
    let stub = Stub::new();
    script(
        &stub.path(&format!("install/{LUOTO}")),
        &format!("echo '{LUOTO} 0.8.5'"),
    );
    stub.release("0.9.0", None);

    let out = stub.install("0.9.0", REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(NAME), format!("{NAME} 0.9.0"));
    let link = std::fs::read_link(stub.path(&format!("install/{LUOTO}"))).unwrap();
    assert_eq!(link, Path::new(NAME));
    assert_eq!(stub.run(LUOTO), format!("{NAME} 0.9.0"));
    assert_eq!(stub.asked(), format!("--repo {REPO}\n"));
    assert!(
        said(&out).contains(&format!("next: {NAME} setup")),
        "{}",
        said(&out)
    );

    let again = stub.install("0.9.0", REPO);
    assert!(again.status.success(), "{}", said(&again));
    assert!(
        said(&again).contains("already installed"),
        "{}",
        said(&again)
    );
    assert_eq!(stub.run(LUOTO), format!("{NAME} 0.9.0"));
}

/// What `luoto upgrade` runs on a machine at luoto 0.8.6: its own installer, as released.
const LUOTO_INSTALLER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/install/luoto-0.8.6.sh"
);

#[test]
fn luoto_0_8_6s_upgrade_installs_this_release_and_links_luoto_to_it() {
    let stub = Stub::new();
    script(
        &stub.path(&format!("install/{LUOTO}")),
        &format!("echo '{LUOTO} 0.8.6'"),
    );
    stub.release("0.9.0", None);

    let out = stub.install_by(LUOTO_INSTALLER, "LUOTO_", "0.9.0", REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(NAME), format!("{NAME} 0.9.0"));
    let link = std::fs::read_link(stub.path(&format!("install/{LUOTO}"))).unwrap();
    assert_eq!(link, Path::new(NAME));
    assert_eq!(stub.asked(), format!("--repo {REPO}\n"));
}

#[test]
fn a_file_named_luoto_that_is_not_luoto_is_left_alone() {
    let stub = Stub::new();
    script(
        &stub.path(&format!("install/{LUOTO}")),
        "echo 'something else'",
    );
    stub.release("0.9.0", None);

    let out = stub.install("0.9.0", REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert!(!stub.path(&format!("install/{LUOTO}")).is_symlink());
    assert_eq!(stub.run(LUOTO), "something else");
}

#[test]
fn a_build_the_repository_does_not_vouch_for_installs_nothing() {
    let stub = Stub::new();
    stub.release("0.9.0", None);

    let out = stub.install("0.9.0", "someone/else");
    assert!(!out.status.success());
    assert!(
        said(&out).contains("build provenance check failed"),
        "{}",
        said(&out)
    );
    assert_eq!(std::fs::read_dir(stub.path("install")).unwrap().count(), 0);
}

#[test]
fn an_archive_whose_checksum_differs_installs_nothing() {
    let stub = Stub::new();
    stub.release("0.9.0", Some(&"0".repeat(64)));

    let out = stub.install("0.9.0", REPO);
    assert!(!out.status.success());
    assert!(said(&out).contains("checksum mismatch"), "{}", said(&out));
    assert_eq!(std::fs::read_dir(stub.path("install")).unwrap().count(), 0);
}

//! install.sh, which `luoto upgrade` runs, against releases served from a folder
//! (`LUOTO_GITHUB_URL=file://…`) and a `gh` that vouches for one repository's builds and
//! records each it was asked about: the product a release ships comes from its archives, its
//! provenance from the repository that product is built in (then the other), and a renamed
//! product keeps the old command as a link.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};
use shared::identity::{NAME, RENAMED, RENAMED_REPO, REPO};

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

    /// A release of `product` in `repo`: its archive and a SHA256SUMS listing it (with
    /// `sum` in place of the archive's own when given).
    fn release(&self, repo: &str, product: &str, version: &str, sum: Option<&str>) {
        let name = format!("{product}-{version}-{}", target());
        let staged = self.path(&format!("work/{name}"));
        std::fs::create_dir_all(&staged).unwrap();
        script(
            &staged.join(product),
            &format!("echo '{product} {version}'"),
        );
        let at = self.path(&format!("github/{repo}/releases/download/v{version}"));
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
        Command::new("sh")
            .arg(INSTALLER)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("HOME", self.path("work"))
            .env("GH_LOG", self.path("gh.log"))
            .env("GH_VOUCHES", vouches)
            .env(shared::env_var!("VERSION"), version)
            .env(shared::env_var!("INSTALL_DIR"), self.path("install"))
            .env(
                shared::env_var!("GITHUB_URL"),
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
fn a_renamed_release_installs_under_its_name_and_the_old_command_links_to_it() {
    let stub = Stub::new();
    script(
        &stub.path(&format!("install/{NAME}")),
        &format!("echo '{NAME} 0.8.6'"),
    );
    stub.release(RENAMED_REPO, RENAMED, "0.9.0", None);

    let out = stub.install("0.9.0", RENAMED_REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(RENAMED), format!("{RENAMED} 0.9.0"));
    let link = std::fs::read_link(stub.path(&format!("install/{NAME}"))).unwrap();
    assert_eq!(link, Path::new(RENAMED));
    assert_eq!(stub.run(NAME), format!("{RENAMED} 0.9.0"));
    assert!(stub.asked().starts_with(&format!("--repo {RENAMED_REPO}")));
    assert!(
        said(&out).contains(&format!("next: {RENAMED} setup")),
        "{}",
        said(&out)
    );

    let again = stub.install("0.9.0", RENAMED_REPO);
    assert!(again.status.success(), "{}", said(&again));
    assert!(
        said(&again).contains("already installed"),
        "{}",
        said(&again)
    );
    assert_eq!(stub.run(NAME), format!("{RENAMED} 0.9.0"));
}

#[test]
fn a_file_of_the_old_name_that_is_not_the_old_binary_is_left_alone() {
    let stub = Stub::new();
    script(
        &stub.path(&format!("install/{NAME}")),
        "echo 'something else'",
    );
    stub.release(RENAMED_REPO, RENAMED, "0.9.0", None);

    let out = stub.install("0.9.0", RENAMED_REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert!(!stub.path(&format!("install/{NAME}")).is_symlink());
    assert_eq!(stub.run(NAME), "something else");
}

#[test]
fn a_release_before_the_move_installs_from_the_old_repository() {
    let stub = Stub::new();
    stub.release(REPO, NAME, "0.8.6", None);

    let out = stub.install("0.8.6", REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(NAME), format!("{NAME} 0.8.6"));
    assert!(!stub.path(&format!("install/{NAME}")).is_symlink());
    assert!(!stub.path(&format!("install/{RENAMED}")).exists());
    assert!(stub.asked().starts_with(&format!("--repo {REPO}")));
}

#[test]
fn an_old_release_in_the_moved_repository_is_vouched_for_where_it_was_built() {
    let stub = Stub::new();
    stub.release(RENAMED_REPO, NAME, "0.8.5", None);

    let out = stub.install("0.8.5", REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(NAME), format!("{NAME} 0.8.5"));
    assert!(stub.asked().starts_with(&format!("--repo {REPO}")));
}

#[test]
fn an_old_name_built_after_the_move_is_vouched_for_by_the_new_repository() {
    let stub = Stub::new();
    stub.release(RENAMED_REPO, NAME, "0.8.7", None);

    let out = stub.install("0.8.7", RENAMED_REPO);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(stub.run(NAME), format!("{NAME} 0.8.7"));
    let asked = format!("--repo {REPO}\n--repo {RENAMED_REPO}\n");
    assert_eq!(stub.asked(), asked);
}

#[test]
fn a_build_neither_repository_vouches_for_installs_nothing() {
    let stub = Stub::new();
    stub.release(RENAMED_REPO, RENAMED, "0.9.0", None);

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
    stub.release(RENAMED_REPO, RENAMED, "0.9.0", Some(&"0".repeat(64)));

    let out = stub.install("0.9.0", RENAMED_REPO);
    assert!(!out.status.success());
    assert!(said(&out).contains("checksum mismatch"), "{}", said(&out));
    assert_eq!(std::fs::read_dir(stub.path("install")).unwrap().count(), 0);
}

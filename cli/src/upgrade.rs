//! `umpio upgrade`: put the latest release where this binary lives. Script and tarball installs
//! run the installer built into this binary (the same install.sh as `curl … | sh`), so the
//! only download is the release itself, checked as the script checks it; Homebrew, Scoop and
//! source builds are pointed at their own update.

use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail};

const INSTALLER: &str = include_str!("../../install.sh");

/// The latest release's version, from GitHub's redirect to its tag; None before the first
/// release. An error means GitHub couldn't be asked.
pub fn latest() -> Result<Option<String>> {
    let _waiting = crate::progress::waiting("checking for a newer release");
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = Command::new("curl")
        .args([
            "-sSLI",
            "--max-time",
            "10",
            "-o",
            null,
            "-w",
            "%{http_code} %{url_effective}",
        ])
        .arg(format!(
            "https://github.com/{}/releases/latest",
            shared::identity::REPO
        ))
        .stderr(Stdio::null())
        .output()
        .context("run curl")?;
    let said = String::from_utf8_lossy(&out.stdout);
    let (code, url) = said.split_once(' ').unwrap_or_default();
    match code {
        _ if !out.status.success() => bail!("cannot reach GitHub"),
        c if c.starts_with('2') => Ok(tag_version(url)),
        c => bail!("GitHub answered {c}"),
    }
}

/// The version in a release tag page's URL.
fn tag_version(url: &str) -> Option<String> {
    let (_, v) = url.split_once("/tag/v")?;
    let ok = !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    ok.then(|| v.to_string())
}

/// Whether `candidate` is a later version than `current` (dotted numbers; a pre-release part
/// such as `-beta.1` counts as older than the release itself).
pub fn newer(candidate: &str, current: &str) -> bool {
    let key = |v: &str| {
        let (main, pre) = v.split_once('-').map_or((v, None), |(m, p)| (m, Some(p)));
        let nums: Vec<u64> = main.split('.').map(|n| n.parse().unwrap_or(0)).collect();
        (nums, pre.is_none(), pre.map(str::to_string))
    };
    key(candidate) > key(current)
}

pub fn upgrade(check: bool) -> Result<ExitCode> {
    use shared::identity::NAME;
    let current = shared::VERSION;
    let Some(latest) = latest()? else {
        println!("no release is published yet");
        return Ok(ExitCode::SUCCESS);
    };
    if newer(current, &latest) {
        println!("{NAME} {current} is newer than the latest release, {latest}");
        return Ok(ExitCode::SUCCESS);
    }
    if !newer(&latest, current) {
        println!("{NAME} {current} is the latest release");
        return Ok(ExitCode::SUCCESS);
    }
    if check {
        out!("{latest} is out ({current} here); `umpio upgrade` installs it");
        return Ok(ExitCode::SUCCESS);
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    let path = exe.display().to_string();
    let lower = path.to_lowercase();
    let managed = if lower.contains("/cellar/") || lower.contains("brew/") {
        Some("installed with Homebrew: `brew upgrade umpio`")
    } else if lower.contains("\\scoop\\") {
        Some("installed with Scoop: `scoop update umpio`")
    } else if lower.contains("/target/") || lower.contains("/.cargo/bin/") {
        Some("built from source: pull, then `just install-cli`")
    } else if cfg!(windows) {
        Some("download it from the GitHub releases page")
    } else {
        None
    };
    if let Some(how) = managed {
        println!("{latest} is out ({current} here); {how}");
        return Ok(ExitCode::SUCCESS);
    }
    let dir = exe.parent().context("the binary's directory")?;
    let mut child = Command::new("sh")
        .arg("-s")
        .env(shared::env_var!("VERSION"), &latest)
        .env(shared::env_var!("INSTALL_DIR"), dir)
        // Upgrades come from GitHub itself, whatever this shell sets.
        .env_remove(shared::env_var!("GITHUB_URL"))
        .stdin(Stdio::piped())
        .spawn()
        .context("run the installer")?;
    child
        .stdin
        .take()
        .context("installer stdin")?
        .write_all(INSTALLER.as_bytes())?;
    if !child.wait()?.success() {
        bail!("the upgrade failed; {NAME} {current} is unchanged");
    }
    // The installer's last line names `setup`, which gets this version's images.
    let then = format!(
        "then `{NAME} up --recreate` moves each env onto this version's images (its volumes are \
         kept)"
    );
    out_text!("{}", crate::text::wrap(&then, "", crate::text::columns()));
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_page_names_the_version_and_nothing_else_does() {
        let tag = "https://github.com/umpio/umpio/releases/tag/v0.9.0";
        assert_eq!(tag_version(tag).as_deref(), Some("0.9.0"));
        assert_eq!(tag_version("https://github.com/umpio/umpio/releases"), None);
        assert_eq!(
            tag_version("https://github.com/x/y/releases/tag/v1;rm"),
            None
        );
    }

    #[test]
    fn versions_order_numerically_and_pre_releases_first() {
        assert!(newer("0.10.0", "0.9.3"));
        assert!(newer("0.2.0", "0.2.0-beta.1"));
        assert!(!newer("0.2.0-beta.1", "0.2.0"));
        assert!(!newer("0.1.0", "0.1.0"));
    }
}

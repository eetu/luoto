//! SSH access for editors (Zed, JetBrains Gateway, Remote-SSH). The CLI owns one generated
//! config file with a `Host umpio-<env>` entry per env; the user includes it from
//! `~/.ssh/config` once. Connections run `sshd -i` through the runtime's exec — no port.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use shared::provision::{Outcome, Step, sh};
use zeroize::Zeroizing;

use crate::env::{Ctx, UID};
use crate::paths::{HOME_VAR, Paths};
use crate::state::EnvState;
use crate::{config, names};

pub fn dir(ctx: &Ctx) -> PathBuf {
    ctx.paths.data.join("ssh")
}

/// The generated config file users include from `~/.ssh/config`.
pub fn config_path(ctx: &Ctx) -> PathBuf {
    generated(&ctx.paths)
}

fn generated(paths: &Paths) -> PathBuf {
    paths.config.join("ssh_config")
}

fn user_ssh_config() -> Option<PathBuf> {
    Some(
        directories::BaseDirs::new()?
            .home_dir()
            .join(".ssh")
            .join("config"),
    )
}

/// `~/…` form of a path under the home directory (what people write in ssh config).
pub fn tilde(p: &Path) -> String {
    match directories::BaseDirs::new()
        .and_then(|b| p.strip_prefix(b.home_dir()).ok().map(Path::to_path_buf))
    {
        Some(rel) => format!("~/{}", rel.display()),
        None => p.display().to_string(),
    }
}

pub fn include_line(paths: &Paths) -> String {
    let p = tilde(&generated(paths));
    if p.contains(' ') {
        format!("Include \"{p}\"")
    } else {
        format!("Include {p}")
    }
}

/// Does an ssh config include the generated file (by `~/…` or absolute path)?
pub fn includes(user_config: &str, generated: &Path) -> bool {
    include_at(user_config, generated).is_some()
}

/// The line of an ssh config that includes the generated file.
fn include_at(user_config: &str, generated: &Path) -> Option<usize> {
    let forms = [generated.display().to_string(), tilde(generated)];
    user_config.lines().position(|l| {
        let l = l.trim();
        let Some(rest) = l
            .strip_prefix("Include")
            .or_else(|| l.strip_prefix("include"))
        else {
            return false;
        };
        rest.split_whitespace()
            .map(|t| t.trim_matches('"'))
            .any(|t| forms.iter().any(|f| f == t))
    })
}

/// Whether an ssh config includes the generated file only after a `Host` or `Match` block: ssh
/// takes the first value it reads, so such a block's settings (`ForwardAgent yes`) apply to envs.
pub fn included_late(user_config: &str, generated: &Path) -> bool {
    let block = user_config.lines().position(|l| {
        let word = l.split_whitespace().next().unwrap_or_default();
        word.eq_ignore_ascii_case("host") || word.eq_ignore_ascii_case("match")
    });
    matches!((block, include_at(user_config, generated)), (Some(b), Some(i)) if b < i)
}

pub fn include_present(paths: &Paths) -> bool {
    user_ssh_config()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|c| includes(&c, &generated(paths)))
}

/// [`included_late`] of the user's ssh config.
pub fn include_late(paths: &Paths) -> bool {
    user_ssh_config()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|c| included_late(&c, &generated(paths)))
}

fn ensure_key(ctx: &Ctx) -> Result<PathBuf> {
    let d = dir(ctx);
    std::fs::create_dir_all(&d)?;
    let key = d.join("id_ed25519");
    if !key.exists() {
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                shared::identity::NAME,
                "-f",
            ])
            .arg(&key)
            .status()
            .context("run ssh-keygen")?;
        if !status.success() {
            bail!("ssh-keygen failed");
        }
    }
    Ok(key)
}

/// With an sshd in the image: authorize the key on stdin for the dev user and print the env's
/// host key. Without one: print nothing.
const AUTHORIZE: &str = "[ -x /usr/sbin/sshd ] || { cat >/dev/null; exit 0; }; \
     mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/authorized_keys \
     && chmod 600 ~/.ssh/authorized_keys && cat /etc/ssh/ssh_host_ed25519_key.pub";

/// Install the CLI's public key for the env's user and pin the env's host key. No-op (false)
/// when the image has no sshd.
pub fn authorize(ctx: &Ctx, env: &str) -> Result<bool> {
    let (step, pubkey) = authorize_step(ctx)?;
    authorized(
        ctx,
        env,
        crate::provision::run(ctx, env, &step, Some(&pubkey)),
    )
}

/// [`authorize`]'s step and its stdin, the CLI's public key (made if missing).
pub fn authorize_step(ctx: &Ctx) -> Result<(Step, Zeroizing<Vec<u8>>)> {
    let key = ensure_key(ctx)?;
    let pubkey = std::fs::read(key.with_extension("pub"))?;
    Ok((
        Step::user(UID, sh(AUTHORIZE)).stdin(),
        Zeroizing::new(pubkey),
    ))
}

/// Pin the host key [`authorize_step`] printed; false when it found no sshd.
pub fn authorized(ctx: &Ctx, env: &str, o: Outcome) -> Result<bool> {
    let out = crate::provision::output(o)?;
    if out.trim().is_empty() {
        return Ok(false);
    }
    pin_host_key(ctx, env, &out)?;
    Ok(true)
}

/// A host key line as the env reports it: only a well-formed `ssh-ed25519 <base64>` (it comes
/// from the sandbox and goes into a file ssh reads).
fn parse_host_key(text: &str) -> Option<String> {
    let mut parts = text.split_whitespace();
    let (kind, key) = (parts.next()?, parts.next()?);
    (kind == "ssh-ed25519"
        && !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
    .then(|| format!("{kind} {key}"))
}

/// Pin the env's host key (`reported`, as the env printed it) in the CLI's known_hosts,
/// replacing any earlier one. SSH reaches the env through `exec` into this very container, so
/// the key read the same way is the right one; a recreated container (new keys) then connects
/// without a "host key changed" refusal.
fn pin_host_key(ctx: &Ctx, env: &str, reported: &str) -> Result<()> {
    let key = parse_host_key(reported).context("the env's SSH host key is not an ed25519 key")?;
    let mut lines = known_hosts_without(ctx, env);
    lines.push(format!("{} {key}", names::dev(env)));
    write_known_hosts(ctx, &lines)
}

/// Drop the env's host key (on `umpio rm`).
pub fn forget_host_key(ctx: &Ctx, env: &str) -> Result<()> {
    write_known_hosts(ctx, &known_hosts_without(ctx, env))
}

fn known_hosts_without(ctx: &Ctx, env: &str) -> Vec<String> {
    let host = names::dev(env);
    std::fs::read_to_string(dir(ctx).join("known_hosts"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(host.as_str()))
        .map(str::to_string)
        .collect()
}

fn write_known_hosts(ctx: &Ctx, lines: &[String]) -> Result<()> {
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    crate::paths::write_private(&dir(ctx).join("known_hosts"), text.as_bytes())
}

/// A portable POSIX user name (`[a-z_][a-z0-9_-]{0,31}`): safe inside ssh_config and URLs.
pub fn valid_user(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase() || c == b'_')
        && s.len() <= 32
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// The arguments of the ProxyCommand. An ssh_config an older version wrote runs them with a newer
/// one until the next `up`, so their form stays.
pub fn proxy_args(env: &str) -> [&str; 2] {
    ["ssh-proxy", env]
}

fn block(ctx: &Ctx, env: &str, user: &str) -> Result<String> {
    let exe = std::env::current_exe()?;
    let args = proxy_args(env).join(" ");
    // Editors started from the GUI don't inherit the shell's UMPIO_HOME; carry it explicitly.
    let proxy = match crate::paths::home() {
        Some(h) if !cfg!(windows) => {
            let h = h.to_string_lossy();
            format!("env {HOME_VAR}=\"{h}\" \"{}\" {args}", exe.display())
        }
        _ => format!("\"{}\" {args}", exe.display()),
    };
    let host = names::dev(env);
    // Whatever name it is reached by, the key pinned is the env's.
    let alias = crate::from_luoto::ssh_alias(&ctx.paths, env)
        .map(|a| format!(" {a}"))
        .unwrap_or_default();
    Ok(format!(
        "Host {host}{alias}\n  HostKeyAlias {host}\n  User {user}\n  ProxyCommand {proxy}\n  \
         IdentityFile \"{}\"\n  IdentitiesOnly yes\n  \
         StrictHostKeyChecking accept-new\n  UserKnownHostsFile \"{}\"\n  ForwardAgent no\n  ForwardX11 no\n  \
         PermitLocalCommand no\n  Tunnel no\n  GatewayPorts no\n",
        dir(ctx).join("id_ed25519").display(),
        dir(ctx).join("known_hosts").display()
    ))
}

/// Regenerate the file from every env that has been started at least once.
pub fn write_config(ctx: &Ctx) -> Result<PathBuf> {
    let mut out = String::from(
        "# Generated by umpio — do not edit; regenerated on `umpio up` and `umpio rm`.\n\
         # Include it from ~/.ssh/config (before any Host block).\n\n",
    );
    for env in config::list_envs(&ctx.paths)? {
        if let Some(st) = EnvState::load(&ctx.paths, &env)? {
            out.push_str(&block(ctx, &env, st.login())?);
            out.push('\n');
        }
    }
    let path = config_path(ctx);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, out).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// Instructions when the include is missing.
pub fn include_hint(ctx: &Ctx) -> String {
    format!(
        "Add this line at the top of ~/.ssh/config (once; umpio never edits that file):\n  {}",
        include_line(&ctx.paths)
    )
}

#[cfg(test)]
mod tests {
    use super::{included_late, includes, valid_user};
    use std::path::Path;

    #[test]
    fn host_keys_from_the_sandbox_are_plain() {
        use super::parse_host_key;
        assert_eq!(
            parse_host_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA+/x= root@umpio-web\n").as_deref(),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA+/x=")
        );
        assert!(parse_host_key("ssh-rsa AAAA").is_none());
        // Only the first two fields survive: an injected second line never reaches the file.
        assert_eq!(
            parse_host_key("ssh-ed25519 AA\numpio-x ssh-ed25519 BB").as_deref(),
            Some("ssh-ed25519 AA")
        );
        assert!(parse_host_key("ssh-ed25519").is_none());
    }

    #[test]
    fn user_names_from_the_sandbox_are_plain() {
        assert!(valid_user("dev"));
        assert!(valid_user("_build-1"));
        assert!(!valid_user("dev\nMatch exec \"touch /tmp/x\""));
        assert!(!valid_user("Dev"));
        assert!(!valid_user("-x"));
        assert!(!valid_user(""));
        assert!(!valid_user(&"a".repeat(33)));
    }

    #[test]
    fn detects_include_lines() {
        let generated = Path::new("/home/u/.config/umpio/ssh_config");
        assert!(includes(
            "Include /home/u/.config/umpio/ssh_config\nHost x\n",
            generated
        ));
        assert!(includes(
            "  Include \"/home/u/.config/umpio/ssh_config\"\n",
            generated
        ));
        assert!(includes(
            "Include ~/.orbstack/ssh/config /home/u/.config/umpio/ssh_config\n",
            generated
        ));
        assert!(!includes(
            "# Include /home/u/.config/umpio/ssh_config\n",
            generated
        ));
        assert!(!includes("Host umpio-x\n", generated));
    }

    #[test]
    fn an_include_after_a_block_is_late() {
        let generated = Path::new("/home/u/.config/umpio/ssh_config");
        let include = "Include /home/u/.config/umpio/ssh_config\n";
        assert!(!included_late(
            &format!("{include}Host *\n  ForwardAgent yes\n"),
            generated
        ));
        assert!(included_late(
            &format!("Host *\n  ForwardAgent yes\n{include}"),
            generated
        ));
        assert!(included_late(&format!("match all\n{include}"), generated));
        // `Hostname` inside a block is no block.
        assert!(!included_late(&format!("# Host x\n{include}"), generated));
        assert!(!included_late("Host *\n", generated));
    }
}

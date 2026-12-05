//! Text files read from an env's workspace.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::env::{Ctx, UID};
use crate::names;
use crate::runtime::exec;

/// Prints each file named in its arguments (relative to the workspace) as its length and that
/// many bytes, at most `$0`, or `-` when it is not a regular file. Never through a symlink: a
/// repository can commit one to `/dev/zero`, a FIFO or a file of the dev user's.
const READ_FILES: &str = r#"cd /workspace || exit 1
for f; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    printf '%s\n' "$(head -c "$0" -- "$f" | wc -c)"
    head -c "$0" -- "$f"
  else
    printf -- '-\n'
  fi
done"#;

/// How long [`read_files`] waits on the env: the UI asks for its luoto.toml unprompted.
const READ_LIMIT: Duration = Duration::from_secs(15);

/// What [`read_files`] does with a file larger than its cap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Oversize {
    /// Fail: the caller needs the whole text.
    Refuse,
    /// Keep the first `cap` bytes.
    Truncate,
}

/// Regular files of the env's workspace by relative path, read as the dev user in one call,
/// each at most `cap` bytes. Missing and other files are left out.
pub fn read_files(
    ctx: &Ctx,
    env: &str,
    rels: &[String],
    cap: usize,
    oversize: Oversize,
) -> Result<HashMap<String, Vec<u8>>> {
    if rels.is_empty() {
        return Ok(HashMap::new());
    }
    let limit = match oversize {
        Oversize::Refuse => cap + 1,
        Oversize::Truncate => cap,
    };
    let limit_arg = limit.to_string();
    let dev = names::dev(env);
    let mut args = exec(&dev)
        .user(UID)
        .argv(["sh", "-c", READ_FILES, &limit_arg]);
    args.extend(rels.iter().cloned());
    // Each file's length line, then its bytes: what the env may print and no more.
    let most = rels.len() * (limit + 24);
    let out = ctx
        .rt
        .run_limited_bytes(&args, READ_LIMIT, most)
        .map_err(|e| {
            anyhow::anyhow!(
                "reading the workspace's files failed: {}",
                crate::text::display(&format!("{e:#}"))
            )
        })?;
    let files = framed(rels, &out, limit);
    if let Some((rel, _)) = files.iter().find(|(_, b)| b.len() > cap) {
        bail!("{} is larger than {cap} bytes", crate::text::display(rel));
    }
    Ok(files)
}

/// Output framed as [`READ_FILES`] frames it (a length line, then that many bytes, or `-`),
/// by `names` in order, each at most `limit` bytes. Stops at anything else.
pub fn framed<S: AsRef<str>>(
    names: &[S],
    mut out: &[u8],
    limit: usize,
) -> HashMap<String, Vec<u8>> {
    let mut found = HashMap::new();
    for name in names {
        let Some(nl) = out.iter().position(|b| *b == b'\n') else {
            break;
        };
        let head = String::from_utf8_lossy(&out[..nl]).trim().to_string();
        out = &out[nl + 1..];
        if head == "-" {
            continue;
        }
        let Ok(n) = head.parse::<usize>() else { break };
        if n > out.len() || n > limit {
            break;
        }
        found.insert(name.as_ref().to_string(), out[..n].to_vec());
        out = &out[n..];
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::path::Path;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    use crate::env::Ctx;
    #[cfg(unix)]
    use crate::paths::Paths;

    /// A context whose runtime is `script` (a shell body), whatever it is asked.
    #[cfg(unix)]
    fn ctx_running(dir: &Path, script: &str) -> Ctx {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("runtime");
        std::fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        Ctx::new(
            Paths {
                config: dir.join("config"),
                data: dir.join("data"),
            },
            Default::default(),
            crate::runtime::Runtime {
                bin: bin.display().to_string(),
                flavor: crate::runtime::Flavor::Podman,
                connection: None,
                api: None,
            },
        )
    }

    #[cfg(unix)]
    #[test]
    fn the_workspaces_files_are_read_as_bytes_and_no_more_than_asked() {
        let dir = tempfile::tempdir().unwrap();
        let rels = ["a".to_string(), "b".to_string()];
        let ctx = ctx_running(dir.path(), r"printf '3\n\377\376x-\n'");
        let files = read_files(&ctx, "e", &rels, 10, Oversize::Refuse).unwrap();
        assert_eq!(files["a"], b"\xff\xfex");
        assert!(!files.contains_key("b"));

        // An env that writes without end is cut off, not read into memory.
        let ctx = ctx_running(dir.path(), "exec yes");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_files(&ctx, "e", &rels, 10, Oversize::Refuse).is_err());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true));
    }

    #[test]
    fn each_file_is_read_by_its_length_and_anything_else_stops_it() {
        let names = ["a", "b", "c", "d"];
        let t = framed(&names, b"3\nx\ny-\n  2\nzz", 9);
        assert_eq!(t.get("a").map(Vec::as_slice), Some(&b"x\ny"[..]));
        assert_eq!(t.get("c").map(Vec::as_slice), Some(&b"zz"[..]));
        assert_eq!(t.len(), 2, "b is absent and d never came");
        assert!(framed(&names, b"9\nshort", 9).is_empty());
        assert!(framed(&names, b"3\nabc", 2).is_empty(), "over the limit");
        assert!(framed(&names, b"x\n", 9).is_empty());
    }
}

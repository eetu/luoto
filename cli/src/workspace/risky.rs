//! What a path the sandbox wrote may be: one host tools act on waits for review, one
//! that leaves the folder is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use anyhow::{Result, bail};
use shared::identity::PROJECT_FILE;

/// A folder `pull --to` may write: never your home folder or one that holds it.
pub fn check_pull_dest(dest: &Path) -> Result<()> {
    // Each as written and as resolved: a symlinked home, and Windows' `\\?\` form, which
    // only one side may have.
    let forms = |p: &Path| [Some(p.to_path_buf()), p.canonicalize().ok()];
    let homes: Vec<PathBuf> = directories::BaseDirs::new()
        .map(|b| forms(b.home_dir()))
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    let dests: Vec<PathBuf> = forms(dest).into_iter().flatten().collect();
    if homes.iter().any(|h| dests.iter().any(|d| h.starts_with(d))) {
        bail!(
            "{} is your home folder or holds it: pull into a project's own folder",
            dest.display()
        );
    }
    Ok(())
}

/// A path component as macOS (APFS/HFS+) and Windows (NTFS) compare it: case-folded, with
/// the invisible characters HFS+ ignores removed and the trailing dots and spaces NTFS drops.
/// `.GIT`, `.g\u{200c}it` and `.git.` all name `.git` there. Folding goes through upper case
/// first, as the filesystems' tables do: `ſ` (long s) names `s`, `ı` names `i`.
pub(crate) fn fold(component: &str) -> String {
    let s: String = component
        .chars()
        .filter(|c| !crate::text::is_format(*c))
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    s.trim_end_matches(['.', ' ']).to_string()
}

/// An NTFS 8.3 short name (`VSCODE~1`, `ENVRC~2`), which can stand for any long name.
fn short_name(folded: &str) -> bool {
    let stem = folded.split('.').next().unwrap_or("");
    stem.rsplit_once('~').is_some_and(|(head, n)| {
        !head.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// `rel` with every component folded (see [`fold`]).
pub(super) fn fold_path(rel: &str) -> String {
    rel.trim_start_matches("./")
        .split('/')
        .map(fold)
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether a component is git's metadata directory under another spelling, including the
/// NTFS 8.3 short name `GIT~1`.
pub(super) fn disguised_git(component: &str) -> bool {
    let f = fold(component);
    component != ".git" && (f == ".git" || f.starts_with("git~"))
}

/// Why a file in a folder git takes as a repository ([`bare_roots`]) waits for a review.
pub const IN_BARE_REPO: &str = "laid out as a git repository: git run there takes its config";

/// The folders among the env's files (`present`, and `folders` holding them) that git takes as
/// a repository without a work tree, folded: a `HEAD` with `objects/` and `refs/`, or with a
/// `commondir` naming where they are. Git run inside one, by a prompt or an editor, takes its
/// config as the repository's (`core.fsmonitor`, hooks). Names are compared folded, as the
/// filesystem may; `""` is the folder itself.
pub fn bare_roots(present: &BTreeSet<String>, folders: &BTreeSet<String>) -> Vec<String> {
    let split = |p: &str| {
        let p = fold_path(p);
        match p.rsplit_once('/') {
            Some((root, name)) => (root.to_string(), name.to_string()),
            None => (String::new(), p),
        }
    };
    let mut files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in present {
        let (root, name) = split(p);
        files.entry(root.clone()).or_default().insert(name);
        // A file's folders count though the archive named none of them: the sandbox's own
        // tar can leave folder entries out.
        let mut at = root;
        while !at.is_empty() {
            let (up, name) = split(&at);
            dirs.entry(up.clone()).or_default().insert(name);
            at = up;
        }
    }
    for d in folders {
        let (root, name) = split(d);
        dirs.entry(root).or_default().insert(name);
    }
    files
        .into_iter()
        .filter(|(root, names)| {
            let has_dirs = dirs
                .get(root)
                .is_some_and(|d| d.contains("objects") && d.contains("refs"));
            names.contains("head") && (names.contains("commondir") || has_dirs)
        })
        .map(|(root, _)| root)
        .collect()
}

/// Whether `rel` is in one of `roots` ([`bare_roots`]), compared folded.
pub fn in_bare_root(rel: &str, roots: &[String]) -> bool {
    let rel = fold_path(rel);
    roots.iter().any(|root| {
        root.is_empty()
            || rel
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Paths host tools act on by themselves (opening the folder, entering it, running git, or a
/// build tool's wrapper and config). A sandbox that can write these can run code on the host.
/// Compared folded, so case or invisible characters don't hide them.
pub fn risky(rel: &str) -> Option<&'static str> {
    let rel = fold_path(rel);
    let mut parts = rel.split('/');
    let first = parts.next().unwrap_or("");
    let second = parts.next().unwrap_or("");
    let file = rel.rsplit('/').next().unwrap_or(&rel);
    if first == ".git" || first.starts_with("git~") {
        return Some("git metadata (hooks and config run on the host)");
    }
    if rel.split('/').any(short_name) {
        return Some("a Windows short name, which can stand for a file host tools act on");
    }
    if rel == ".env" || (!rel.contains('/') && rel.starts_with(".env.")) {
        return Some("dotenv file: tools and dev servers started here load it");
    }
    match rel.as_str() {
        ".envrc" => return Some("direnv loads it when you enter the folder"),
        "agents.md"
        | "claude.md"
        | "gemini.md"
        | ".cursorrules"
        | ".github/copilot-instructions.md" => {
            return Some("instructions a coding agent on the host follows");
        }
        ".mcp.json" | "opencode.json" => {
            return Some("MCP servers and commands a coding agent on the host starts");
        }
        ".gitlab-ci.yml" | "azure-pipelines.yml" => {
            return Some("CI runs it with the repository's secrets once pushed");
        }
        ".devcontainer.json" => return Some("dev container definition run by your IDE"),
        "rust-analyzer.toml" => return Some("rust-analyzer runs the commands it names"),
        "bunfig.toml" => return Some("bun preloads the scripts it names"),
        PROJECT_FILE | crate::from_luoto::PROJECT_FILE => {
            return Some("umpio applies its settings to an env made from this folder");
        }
        ".gitattributes" | ".gitmodules" => return Some("git filters and submodule URLs"),
        ".mise.toml" | "mise.toml" | ".tool-versions" | ".mise.local.toml" | "mise.local.toml"
        | ".config/mise.toml" | "mise/config.toml" => {
            return Some("mise runs hooks and tasks from it");
        }
        ".pre-commit-config.yaml"
        | "lefthook.yml"
        | ".lefthook.yml"
        | "lefthook.yaml"
        | ".lefthook.yaml" => {
            return Some("git hook manager config");
        }
        ".yarnrc.yml" | ".yarnrc" | ".npmrc" | ".pnpmfile.cjs" => {
            return Some("the package manager runs code it names (yarnPath, hooks, scripts)");
        }
        ".cargo/config.toml" | ".cargo/config" => return Some("cargo runners and aliases"),
        "rust-toolchain.toml" | "rust-toolchain" => return Some("rustup toolchain path"),
        "gradlew" | "gradlew.bat" | "mvnw" | "mvnw.cmd" => {
            return Some("build wrapper your IDE runs on import");
        }
        _ => {}
    }
    match (first, second) {
        (".config", "mise") | (".mise", _) => return Some("mise runs hooks and tasks from it"),
        ("gradle", "wrapper") | (".mvn", _) => {
            return Some("build wrapper and extensions your IDE runs on import");
        }
        (".github" | ".forgejo" | ".gitea", "workflows") => {
            return Some("CI runs it with the repository's secrets once pushed");
        }
        _ => {}
    }
    match first {
        ".vscode" => Some("VS Code runs tasks and reads settings from it"),
        ".idea" => Some("JetBrains IDE run configurations"),
        ".husky" => Some("git hooks"),
        ".devcontainer" => Some("dev container definition run by your IDE"),
        ".zed" => Some("Zed tasks and settings"),
        ".helix" => Some("Helix runs the language servers it names"),
        ".claude" | ".cursor" | ".gemini" | ".codex" => {
            Some("coding-agent hooks and settings that run on the host")
        }
        _ if file.ends_with(".code-workspace") => Some("VS Code workspace (tasks, settings)"),
        _ => None,
    }
}

/// [`risky`] for a path in the folder or in any folder it is under: host tools act on a
/// nested project's files when they work there (a repository in the folder, a package of a
/// monorepo).
pub fn risky_nested(rel: &str) -> Option<&'static str> {
    let mut rest = rel;
    loop {
        if let Some(why) = risky(rest) {
            return Some(why);
        }
        rest = rest.split_once('/')?.1;
    }
}

/// A relative path made only of normal components.
pub(super) fn safe_rel(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            // A backslash is a separator on Windows and becomes `/` in the plan; a colon is a
            // drive or a data stream there. Neither is one plain name.
            Component::Normal(n)
                if n.to_str()
                    .is_some_and(|s| !s.contains('\\') && !(cfg!(windows) && s.contains(':'))) =>
            {
                out.push(n)
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Does a link at `rel` pointing to `target` stay inside the folder?
pub(super) fn link_stays_inside(rel: &Path, target: &Path) -> bool {
    if target.is_absolute() || target.to_string_lossy().contains('\\') {
        return false;
    }
    let mut depth: i64 = rel.components().count() as i64 - 1;
    for c in target.components() {
        match c {
            Component::ParentDir => depth -= 1,
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            _ => return false,
        }
        if depth < 0 {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    #[test]
    fn files_agents_and_ci_act_on_are_risky() {
        for p in [
            ".env",
            ".env.local",
            ".env.production",
            ".ENV",
            "bunfig.toml",
            ".mcp.json",
            "AGENTS.md",
            "CLAUDE.md",
            "agents.MD",
            PROJECT_FILE,
            "luoto.toml",
            ".github/workflows/ci.yml",
            ".github/workflows/sub/deploy.yaml",
        ] {
            assert!(risky(p).is_some(), "{p}");
        }
        for p in [
            "web/.env",
            "api/.env.test",
            "packages/app/AGENTS.md",
            "docs/CLAUDE.md",
            "tools/.mcp.json",
            "api/luoto.toml",
            "sub/.github/workflows/ci.yml",
        ] {
            assert!(risky_nested(p).is_some(), "{p}");
        }
        for p in [
            "src/env.rs",
            ".environment",
            "docs/agents.md.txt",
            ".github/dependabot.yml",
            ".github/ISSUE_TEMPLATE/bug.md",
            "src/.env.d/readme",
        ] {
            assert!(risky_nested(p).is_none(), "{p}");
        }
    }

    #[test]
    fn risky_covers_build_tool_configs() {
        for p in [
            ".config/mise/config.toml",
            ".yarnrc.yml",
            ".cargo/config.toml",
            "gradle/wrapper/gradle-wrapper.properties",
            ".mvn/extensions.xml",
            ".claude/settings.json",
            ".Envrc",
        ] {
            assert!(risky(p).is_some(), "{p}");
        }
        assert!(risky("src/main.rs").is_none());
    }

    #[test]
    fn risky_names_are_folded_as_the_filesystem_folds_them() {
        assert!(
            risky(".v\u{17f}code/tasks.json").is_some(),
            "long s is s on APFS"
        );
        assert!(risky("mi\u{17f}e.toml").is_some());
        assert!(risky("VSCODE~1/tasks.json").is_some(), "an 8.3 short name");
        assert!(risky("src/notes~draft.md").is_none());
    }

    #[test]
    fn every_agents_instructions_and_every_forges_ci_wait_for_review() {
        for p in [
            "GEMINI.md",
            ".cursorrules",
            "opencode.json",
            ".github/copilot-instructions.md",
            ".gemini/settings.json",
            ".codex/config.toml",
            ".gitlab-ci.yml",
            "azure-pipelines.yml",
            ".forgejo/workflows/ci.yml",
            ".gitea/workflows/ci.yml",
            ".devcontainer.json",
            ".helix/languages.toml",
            "rust-analyzer.toml",
        ] {
            assert!(risky(p).is_some(), "{p}");
        }
        assert!(risky("docs/gemini.md.bak").is_none());
        assert!(crate::autopull::unattended(".pylintrc").is_some());
        assert!(crate::autopull::unattended("api/mypy.ini").is_some());
    }

    #[test]
    fn risky_holds_for_nested_projects() {
        for p in [
            "api/.git/hooks/post-checkout",
            "api/.envrc",
            "web/.vscode/tasks.json",
            "libs/core/gradlew",
            "api/.claude/settings.json",
        ] {
            assert!(risky_nested(p).is_some(), "{p}");
        }
        assert!(risky_nested("api/src/main.rs").is_none());
        assert!(risky_nested("docs/envrc.md").is_none());
    }

    /// Whether `target`, read from the folder of a link at `rel` one part at a time, never
    /// climbs above the root.
    fn stays_under_root(rel: &[&str], target: &[&str]) -> bool {
        let mut at = rel[..rel.len() - 1].to_vec();
        for part in target {
            match *part {
                ".." => {
                    if at.pop().is_none() {
                        return false;
                    }
                }
                "." => {}
                name => at.push(name),
            }
        }
        true
    }

    proptest::proptest! {
        #[test]
        fn a_pulled_link_stays_inside_exactly_when_no_part_of_its_target_climbs_out(
            rel in proptest::collection::vec(proptest::sample::select(vec!["a", "src"]), 1..=4),
            target in proptest::collection::vec(
                proptest::sample::select(vec!["..", ".", "x"]),
                0..=6,
            ),
        ) {
            let got = link_stays_inside(Path::new(&rel.join("/")), Path::new(&target.join("/")));
            proptest::prop_assert_eq!(got, stays_under_root(&rel, &target));
        }
    }

    #[test]
    fn a_link_that_climbs_out_of_the_folder_is_told_from_one_that_climbs_within_it() {
        let inside = |rel: &str, target: &str| link_stays_inside(Path::new(rel), Path::new(target));
        assert!(!inside("l", "../x"));
        assert!(inside("a/l", "../x"));
        assert!(!inside("a/l", "../../x"));
        assert!(inside("a/l", "x/../../y"));
        assert!(!inside("a/l", "../../a/x"), "out and back in is out");
    }
}

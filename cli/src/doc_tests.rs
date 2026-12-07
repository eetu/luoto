//! The docs as tests: every TOML block in README.md, SECURITY.md and docs/ loads as the file it
//! shows (an env's file, a `umpio.toml`, `config.toml` or the organization baseline), and
//! every `umpio …` command they show parses as the CLI's command line, so a renamed key or flag
//! can't outlive its docs.

use std::path::{Path, PathBuf};

use clap::Parser;

/// The markdown files whose blocks and commands are checked.
fn docs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // The agents' briefing too: what it tells an agent to suggest has to run.
    let mut out = vec![
        root.join("README.md"),
        root.join("SECURITY.md"),
        root.join("tools/assets/AGENTS.md"),
    ];
    let mut stack = vec![root.join("docs")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "md") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn shown(p: &Path) -> String {
    p.strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .unwrap_or(p)
        .display()
        .to_string()
}

/// The fenced blocks of `text` with the info string `lang`, with the line each starts on.
fn blocks(text: &str, lang: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((n, line)) = lines.next() {
        if line.trim_start().strip_prefix("```") != Some(lang) {
            continue;
        }
        let body: Vec<&str> = lines
            .by_ref()
            .take_while(|(_, l)| !l.trim_start().starts_with("```"))
            .map(|(_, l)| l)
            .collect();
        out.push((n + 1, body.join("\n")));
    }
    out
}

/// `text` with each certificate the docs elide (`-----BEGIN CERTIFICATE-----`, `…`, its end)
/// made a real one, so the rest of the block is still checked.
fn real_certificates(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = String::new();
    let mut rest = text;
    while let Some(b) = rest.find(BEGIN) {
        let Some(e) = rest[b..].find(END).map(|e| b + e + END.len()) else {
            break;
        };
        out.push_str(&rest[..b]);
        if rest[b..e].contains('…') {
            out.push_str(crate::trust::tests::ca_pem("doc").trim_end());
        } else {
            out.push_str(&rest[b..e]);
        }
        rest = &rest[e..];
    }
    out.push_str(rest);
    out
}

/// Whether `text` loads as an env's file, a `umpio.toml`, `config.toml` or the organization
/// baseline, or why not.
fn loads(text: &str) -> Result<(), String> {
    let text = &real_certificates(text);
    let env = crate::config::EnvFile::parse("doc.toml".into(), text).map(drop);
    let project = crate::project::parse(text).map(drop);
    let global = crate::config::parse_global(text).map(drop);
    let baseline = crate::baseline::parse(text).map(drop);
    match (env, project, global, baseline) {
        (Ok(()), _, _, _) | (_, Ok(()), _, _) | (_, _, Ok(()), _) | (_, _, _, Ok(())) => Ok(()),
        (Err(e), Err(p), Err(g), Err(b)) => Err(format!(
            "as an env's file: {e:#}\n  as a umpio.toml: {p:#}\n  as config.toml: {g:#}\n  \
             as the baseline: {b:#}"
        )),
    }
}

#[test]
fn every_toml_block_in_the_docs_loads_as_the_file_it_shows() {
    let mut failed = Vec::new();
    let mut checked = 0;
    for file in docs() {
        let text = std::fs::read_to_string(&file).unwrap();
        // A block of bare keys continues the one before it, which opened their table, unless it
        // starts with a `version`, as only a whole file does.
        let mut before = String::new();
        for (line, block) in blocks(&text, "toml") {
            checked += 1;
            let opens = block.lines().any(|l| l.trim().starts_with('['));
            let whole = if opens || before.is_empty() || block.starts_with("version") {
                block.clone()
            } else {
                format!("{before}\n{block}")
            };
            if let Err(e) = loads(&whole) {
                failed.push(format!("{}:{line}: {e}", shown(&file)));
            }
            if opens {
                before = block;
            }
        }
    }
    assert!(checked > 20, "only {checked} blocks found");
    assert!(
        failed.is_empty(),
        "blocks that don't load:\n{}",
        failed.join("\n")
    );
}

/// A command as the docs write it, as the CLI's argv: placeholders filled in (`<folder>`), optional
/// parts (`[--name <name>]`) and trailing comments dropped, quotes honoured. None for a span
/// that is no whole command (an ellipsis).
fn argv(cmd: &str) -> Option<Vec<String>> {
    if cmd.contains('…') || cmd.contains("...") {
        return None;
    }
    let cmd = cmd.split(" #").next().unwrap_or(cmd);
    let cmd = cmd
        .split(['|', ';'])
        .next()
        .unwrap_or(cmd)
        .split("&&")
        .next()
        .unwrap_or(cmd);
    // Placeholders, a word or several: `<folder or env>`, `<feed URL>`, `<id>`.
    let mut filled = String::new();
    let mut rest = cmd;
    while let Some(open) = rest.find('<') {
        let Some(len) = rest[open..].find('>') else {
            break;
        };
        let inner = &rest[open + 1..open + len];
        filled.push_str(&rest[..open]);
        filled.push_str(if inner.to_ascii_lowercase().contains("url") {
            "https://example.com/x"
        } else if inner == "id" {
            "1"
        } else {
            "x"
        });
        rest = &rest[open + len + 1..];
    }
    filled.push_str(rest);
    let mut without_optional = String::new();
    let mut depth = 0usize;
    for c in filled.chars() {
        match c {
            '[' => depth += 1,
            ']' if depth > 0 => depth -= 1,
            _ if depth == 0 => without_optional.push(c),
            _ => {}
        }
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in without_optional.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, c) => word.push(c),
        }
    }
    if started || !word.is_empty() {
        words.push(word);
    }
    Some(words)
}

/// Whether clap's `e` for `args` only says the docs name a command (or a flag of it) in prose
/// rather than spell out a whole call: a required argument or a flag's value left out.
fn names_a_command(e: &clap::Error, args: &[String]) -> bool {
    use clap::error::ErrorKind;
    match e.kind() {
        ErrorKind::MissingRequiredArgument => true,
        ErrorKind::InvalidValue => args.last().is_some_and(|a| a.starts_with("--")),
        _ => false,
    }
}

/// Every `umpio …` command in `text`: the lines of console blocks after `$ `, and code spans.
fn commands(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (start, block) in blocks(text, "console") {
        for (i, l) in block.lines().enumerate() {
            if let Some(cmd) = l.trim_start().strip_prefix("$ ")
                && cmd.starts_with("umpio ")
            {
                out.push((start + 1 + i, cmd.to_string()));
            }
        }
    }
    let mut in_block = false;
    for (n, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            in_block = !in_block;
            continue;
        }
        if in_block {
            continue;
        }
        // An indented code block's line.
        if let Some(cmd) = line.strip_prefix("    ")
            && cmd.trim_start().starts_with("umpio ")
        {
            out.push((n + 1, cmd.trim_start().to_string()));
            continue;
        }
        for (i, span) in line.split('`').enumerate() {
            if i % 2 == 1 && span.starts_with("umpio ") {
                out.push((n + 1, span.to_string()));
            }
        }
    }
    out
}

#[test]
fn every_umpio_command_in_the_docs_parses() {
    let mut failed = Vec::new();
    let mut checked = 0;
    for file in docs() {
        let text = std::fs::read_to_string(&file).unwrap();
        for (line, cmd) in commands(&text) {
            let Some(args) = argv(&cmd) else { continue };
            checked += 1;
            if let Err(e) = crate::Cli::try_parse_from(&args)
                && !names_a_command(&e, &args)
            {
                let why = e.to_string();
                let why = why.lines().next().unwrap_or_default().to_string();
                failed.push(format!("{}:{line}: `{cmd}`: {why}", shown(&file)));
            }
        }
    }
    assert!(checked > 150, "only {checked} commands found");
    assert!(
        failed.is_empty(),
        "commands that don't parse:\n{}",
        failed.join("\n")
    );
}

/// The commands the UI shows that its specs expect, one a line (`frontend/e2e/commands.ts`).
const UI_COMMANDS: &str = include_str!("../../frontend/e2e/fixtures/commands.txt");

#[test]
fn every_command_the_ui_shows_parses_whole() {
    let mut failed = Vec::new();
    let lines: Vec<&str> = UI_COMMANDS.lines().filter(|l| !l.is_empty()).collect();
    for cmd in &lines {
        let args = argv(cmd).unwrap_or_else(|| panic!("`{cmd}` is no whole command"));
        if let Err(e) = crate::Cli::try_parse_from(&args) {
            let why = e.to_string();
            failed.push(format!(
                "`{cmd}`: {}",
                why.lines().next().unwrap_or_default()
            ));
        }
    }
    assert!(lines.len() > 20, "only {} commands", lines.len());
    assert!(
        failed.is_empty(),
        "commands the UI shows that umpio doesn't take:\n{}",
        failed.join("\n")
    );
}

#[test]
fn a_command_as_written_becomes_its_argv() {
    let v = |s: &str| argv(s).unwrap();
    assert_eq!(
        v("umpio share add <folder or env> [--name <name>] # a note"),
        ["umpio", "share", "add", "x"]
    );
    assert_eq!(v("umpio approve <id>"), ["umpio", "approve", "1"]);
    // A renamed flag is caught, a command named in prose is not.
    let stale = v("umpio share add --from pipeline");
    let Err(e) = crate::Cli::try_parse_from(&stale) else {
        panic!("a removed flag parsed")
    };
    assert!(!names_a_command(&e, &stale));
    let named = v("umpio feed add");
    let Err(e) = crate::Cli::try_parse_from(&named) else {
        panic!("a call without its argument parsed")
    };
    assert!(names_a_command(&e, &named));
    assert_eq!(
        v("umpio server add http://localhost:9000 --path '/v1/**'"),
        [
            "umpio",
            "server",
            "add",
            "http://localhost:9000",
            "--path",
            "/v1/**"
        ]
    );
    assert!(argv("umpio agent auth …").is_none());
}

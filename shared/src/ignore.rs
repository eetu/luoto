//! What a live share leaves out: `.gitignore` files as git reads them (each folder's rules
//! for what is under it, `!` to take a name back, a trailing `/` for folders only, a `/`
//! elsewhere to anchor to that folder, `*`, `?`, `[...]` and `**`), `.git/info/exclude`, and
//! the share's own `exclude` and `include` globs. Git itself isn't needed: an image may lack it.
//!
//! Unlike git, a tracked file that matches an ignore rule is left out too: the share copies
//! a folder, not a repository's index.

/// The rules that apply in one share, added as the folder is walked from its root.
#[derive(Debug, Default, Clone)]
pub struct Ignore {
    rules: Vec<Rule>,
    include: Vec<Rule>,
}

#[derive(Debug, Clone)]
struct Rule {
    /// The folder whose `.gitignore` holds the rule, relative to the share's root ("" there).
    base: String,
    pattern: Vec<Tok>,
    negate: bool,
    dir_only: bool,
    /// Matched against the whole path below `base`, not just the last name.
    anchored: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Char(char),
    /// `?`: one character other than `/`.
    One,
    /// `*`: any run of characters other than `/`.
    Star,
    /// `**/`: nothing, or any run ending in `/`.
    AnyDirs,
    /// `**` elsewhere: any run.
    Any,
    Class {
        negate: bool,
        items: Vec<(char, char)>,
    },
}

impl Ignore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The rules of a `.gitignore` (or `.git/info/exclude`, with `base` "") in folder `base`.
    pub fn add_file(&mut self, base: &str, text: &str) {
        for line in text.lines() {
            if let Some(rule) = parse(base, line) {
                self.rules.push(rule);
            }
        }
    }

    /// A share's own `exclude` globs, from its root, after every `.gitignore`'s.
    pub fn add_excludes(&mut self, globs: &[String]) {
        for g in globs {
            if let Some(rule) = parse("", g) {
                self.rules.push(rule);
            }
        }
    }

    /// A share's own `include` globs: what matches one crosses whatever the rules say.
    pub fn add_includes(&mut self, globs: &[String]) {
        for g in globs {
            if let Some(rule) = parse("", g) {
                self.include.push(rule);
            }
        }
    }

    /// Whether `path` (relative to the share's root, `/`-separated) is left out: by the rules,
    /// or because a folder above it is (as git never looks inside a folder it ignores, and a
    /// `!` rule can't take back what is in one). An `include` takes a path back either way.
    pub fn is_ignored(&self, path: &str, is_dir: bool) -> bool {
        if self.include.iter().any(|r| r.matches(path, is_dir)) {
            return false;
        }
        if self.by_rules(path, is_dir) {
            return true;
        }
        let mut at = 0;
        while let Some(i) = path[at..].find('/') {
            if self.by_rules(&path[..at + i], true) {
                return true;
            }
            at += i + 1;
        }
        false
    }

    /// Whether the rules alone leave `path` out, the last rule that matches deciding.
    fn by_rules(&self, path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for r in &self.rules {
            if r.matches(path, is_dir) {
                ignored = !r.negate;
            }
        }
        ignored
    }

    /// Whether anything is taken back by an `include` under `dir`: then a folder the rules
    /// leave out is still walked, for what the include names.
    pub fn includes_under(&self, dir: &str) -> bool {
        !self.include.is_empty() && {
            let prefix = format!("{dir}/");
            self.include.iter().any(|r| {
                let lit: String = r
                    .pattern
                    .iter()
                    .take_while(|t| matches!(t, Tok::Char(_)))
                    .map(|t| match t {
                        Tok::Char(c) => *c,
                        _ => unreachable!(),
                    })
                    .collect();
                !r.anchored || lit.starts_with(&prefix) || prefix.starts_with(&lit)
            })
        }
    }
}

impl Rule {
    fn matches(&self, path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        let rel = if self.base.is_empty() {
            path
        } else {
            match path
                .strip_prefix(self.base.as_str())
                .and_then(|r| r.strip_prefix('/'))
            {
                Some(r) => r,
                None => return false,
            }
        };
        let subject = if self.anchored {
            rel
        } else {
            rel.rsplit('/').next().unwrap_or(rel)
        };
        let chars: Vec<char> = subject.chars().collect();
        glob(&self.pattern, &chars)
    }
}

/// One line of a `.gitignore` as a rule, or none for a blank line or a comment.
fn parse(base: &str, line: &str) -> Option<Rule> {
    let mut s = line.trim_end_matches(['\r']);
    // Trailing spaces end a line unless escaped.
    let trimmed = s.trim_end_matches(' ');
    s = if trimmed.ends_with('\\') && trimmed.len() < s.len() {
        &s[..trimmed.len() + 1]
    } else {
        trimmed
    };
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let mut negate = false;
    if let Some(rest) = s.strip_prefix('!') {
        negate = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('\\') {
        s = rest;
    }
    let mut dir_only = false;
    if let Some(rest) = s.strip_suffix('/') {
        dir_only = true;
        s = rest;
    }
    if s.is_empty() {
        return None;
    }
    let anchored = s.contains('/');
    let s = s.strip_prefix('/').unwrap_or(s);
    Some(Rule {
        base: base.to_string(),
        pattern: tokens(s),
        negate,
        dir_only,
        anchored,
    })
}

fn tokens(s: &str) -> Vec<Tok> {
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\\' if i + 1 < c.len() => {
                out.push(Tok::Char(c[i + 1]));
                i += 2;
                continue;
            }
            '*' if c.get(i + 1) == Some(&'*') => {
                let at_start = i == 0 || c[i - 1] == '/';
                if at_start && c.get(i + 2) == Some(&'/') {
                    out.push(Tok::AnyDirs);
                    i += 3;
                } else {
                    out.push(Tok::Any);
                    i += 2;
                    while c.get(i) == Some(&'*') {
                        i += 1;
                    }
                }
                continue;
            }
            '*' => out.push(Tok::Star),
            '?' => out.push(Tok::One),
            '[' => {
                if let Some((class, next)) = class(&c, i) {
                    out.push(class);
                    i = next;
                    continue;
                }
                out.push(Tok::Char('['));
            }
            ch => out.push(Tok::Char(ch)),
        }
        i += 1;
    }
    out
}

/// A `[...]` class starting at `c[at]`, and the index after it; none when it never closes.
fn class(c: &[char], at: usize) -> Option<(Tok, usize)> {
    let mut i = at + 1;
    let negate = matches!(c.get(i), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let mut items = Vec::new();
    let mut first = true;
    while i < c.len() {
        if c[i] == ']' && !first {
            return Some((Tok::Class { negate, items }, i + 1));
        }
        first = false;
        let lo = if c[i] == '\\' && i + 1 < c.len() {
            i += 1;
            c[i]
        } else {
            c[i]
        };
        if c.get(i + 1) == Some(&'-') && c.get(i + 2).is_some_and(|&h| h != ']') {
            items.push((lo, c[i + 2]));
            i += 3;
        } else {
            items.push((lo, lo));
            i += 1;
        }
    }
    None
}

/// Whether `pat` matches all of `s`.
fn glob(pat: &[Tok], s: &[char]) -> bool {
    // ok[j]: the tokens so far match s[..j].
    let mut ok = vec![false; s.len() + 1];
    ok[0] = true;
    for t in pat {
        let mut next = vec![false; s.len() + 1];
        match t {
            Tok::Char(_) | Tok::One | Tok::Class { .. } => {
                for j in 0..s.len() {
                    if ok[j] && single(t, s[j]) {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Star => {
                for j in 0..=s.len() {
                    if ok[j] {
                        next[j] = true;
                        let mut k = j;
                        while k < s.len() && s[k] != '/' {
                            k += 1;
                            next[k] = true;
                        }
                    }
                }
            }
            Tok::Any => {
                if let Some(first) = ok.iter().position(|&b| b) {
                    next[first..].iter_mut().for_each(|b| *b = true);
                }
            }
            Tok::AnyDirs => {
                for j in 0..=s.len() {
                    if ok[j] {
                        next[j] = true;
                        for k in j..s.len() {
                            if s[k] == '/' {
                                next[k + 1] = true;
                            }
                        }
                    }
                }
            }
        }
        ok = next;
    }
    ok[s.len()]
}

fn single(t: &Tok, ch: char) -> bool {
    match t {
        Tok::Char(c) => *c == ch,
        Tok::One => ch != '/',
        Tok::Class { negate, items } => {
            ch != '/' && items.iter().any(|(lo, hi)| (*lo..=*hi).contains(&ch)) != *negate
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(text: &str) -> Ignore {
        let mut i = Ignore::new();
        i.add_file("", text);
        i
    }

    #[test]
    fn names_match_at_any_depth_and_slashes_anchor() {
        let i = with("target\n*.pyc\n/build\ndocs/out\n");
        assert!(i.is_ignored("target", true));
        assert!(i.is_ignored("crates/x/target", true));
        assert!(i.is_ignored("a/b/c.pyc", false));
        assert!(i.is_ignored("build", true));
        assert!(!i.is_ignored("src/build", true), "anchored to the root");
        assert!(i.is_ignored("docs/out", true));
        assert!(!i.is_ignored("x/docs/out", true));
        assert!(!i.is_ignored("src/main.py", false));
    }

    #[test]
    fn negation_folders_only_comments_and_escapes() {
        let i = with("# a comment\n*.log\n!keep.log\nnode_modules/\n\\#hash\n\\!bang\nspace\\ \n");
        assert!(i.is_ignored("a.log", false));
        assert!(!i.is_ignored("keep.log", false));
        assert!(i.is_ignored("web/node_modules", true));
        assert!(
            !i.is_ignored("node_modules", false),
            "a file of that name stays"
        );
        assert!(i.is_ignored("#hash", false));
        assert!(i.is_ignored("!bang", false));
        assert!(i.is_ignored("space ", false));
        assert!(!i.is_ignored("# a comment", false));
    }

    #[test]
    fn double_stars_and_classes() {
        let i = with("**/cache\nlogs/**\na/**/z\n*.[oa]\nfile[!0-9]\n");
        assert!(i.is_ignored("cache", true));
        assert!(i.is_ignored("x/y/cache", true));
        assert!(i.is_ignored("logs/today/1.txt", false));
        assert!(!i.is_ignored("logs", true), "`logs/**` is what is inside");
        assert!(i.is_ignored("a/z", false));
        assert!(i.is_ignored("a/b/c/z", false));
        assert!(i.is_ignored("lib.o", false));
        assert!(i.is_ignored("lib.a", false));
        assert!(!i.is_ignored("lib.c", false));
        assert!(i.is_ignored("filex", false));
        assert!(!i.is_ignored("file1", false));
    }

    #[test]
    fn a_folders_own_rules_apply_below_it_and_win() {
        let mut i = with("*.tmp\n");
        i.add_file("web", "dist\n!keep.tmp\n");
        assert!(i.is_ignored("web/dist", true));
        assert!(!i.is_ignored("dist", true), "web's rule is for web");
        assert!(!i.is_ignored("web/keep.tmp", false));
        assert!(i.is_ignored("other/keep.tmp", false));
    }

    #[test]
    fn a_shares_excludes_and_includes() {
        let mut i = with("dist/\n");
        i.add_excludes(&[".envrc".into(), ".vscode/".into()]);
        i.add_includes(&["dist/client/**".into()]);
        assert!(i.is_ignored(".envrc", false));
        assert!(i.is_ignored(".vscode", true));
        assert!(!i.is_ignored("dist/client/api.ts", false));
        assert!(
            i.includes_under("dist"),
            "dist is walked for what is included"
        );
        assert!(!i.includes_under("src"));
    }

    #[test]
    fn under_a_left_out_folder_only_what_an_include_names_crosses() {
        let mut i = with("dist/\n");
        i.add_includes(&["dist/client/**".into()]);
        assert!(!i.is_ignored("dist/client/api.ts", false));
        assert!(
            i.is_ignored("dist/server", true),
            "not what the include names"
        );
        assert!(i.is_ignored("dist/server/main.js", false));
        assert!(i.is_ignored("dist/index.html", false));
        assert!(!i.includes_under("dist/server"));
        // A `!` can't take back a file inside a left-out folder, as in git.
        let j = with("build/\n!build/keep.txt\n");
        assert!(j.is_ignored("build/keep.txt", false));
        // An include of any name crosses wherever it is, and only that.
        let mut k = with("node_modules/\n");
        k.add_includes(&["*.gen.ts".into()]);
        assert!(!k.is_ignored("node_modules/x/api.gen.ts", false));
        assert!(k.is_ignored("node_modules/x/index.js", false));
    }
}

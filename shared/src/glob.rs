//! Path globs for policy rules: `*` matches within one segment, `**` across segments.
//! Matching is a linear-space DP, so an attacker-chosen path cannot make it blow up.

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(u8),
    Star,
    DoubleStar,
}

fn tokenize(pattern: &str) -> Vec<Tok> {
    let b = pattern.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'*' {
            if b.get(i + 1) == Some(&b'*') {
                out.push(Tok::DoubleStar);
                i += 2;
            } else {
                out.push(Tok::Star);
                i += 1;
            }
        } else {
            out.push(Tok::Lit(b[i]));
            i += 1;
        }
    }
    out
}

/// Does `path` match one of `patterns`? No patterns match every path. `ignore_case` is for
/// hosts whose paths are case-insensitive.
pub fn matches_any(patterns: &[String], ignore_case: bool, path: &str) -> bool {
    let mut m = Matcher::default();
    patterns.is_empty()
        || patterns
            .iter()
            .any(|p| m.glob(p.as_bytes(), path.as_bytes(), ignore_case))
}

/// [`glob_match`] without regard to ASCII case.
pub fn glob_match_any_case(pattern: &str, path: &str) -> bool {
    Matcher::default().glob(pattern.as_bytes(), path.as_bytes(), true)
}

/// Whole-path match of `path` (no query string) against `pattern`. A pattern ending in `/**`
/// also matches the path it is under (`/serde/**` matches `/serde`): registries serve a
/// package's metadata there and its files below, and a rule for one is meant for both.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    Matcher::default().glob(pattern.as_bytes(), path.as_bytes(), false)
}

/// The DP's two rows, kept from one pattern to the next.
#[derive(Default)]
struct Matcher {
    prev: Vec<bool>,
    cur: Vec<bool>,
}

impl Matcher {
    /// [`glob_match`], in any ASCII case where `ignore_case`.
    fn glob(&mut self, pattern: &[u8], path: &[u8], ignore_case: bool) -> bool {
        pattern
            .strip_suffix(b"/**")
            .is_some_and(|dir| !dir.is_empty() && self.whole(dir, path, ignore_case))
            || self.whole(pattern, path, ignore_case)
    }

    /// `pattern` against all of `path`: the literals before its first `*` and after its last
    /// must start and end the path; the DP reads only what lies between.
    fn whole(&mut self, pattern: &[u8], path: &[u8], ignore_case: bool) -> bool {
        let same = |a: &[u8], b: &[u8]| {
            if ignore_case {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        let (Some(first), Some(last)) = (
            pattern.iter().position(|&c| c == b'*'),
            pattern.iter().rposition(|&c| c == b'*'),
        ) else {
            return same(pattern, path);
        };
        let (head, tail) = (&pattern[..first], &pattern[last + 1..]);
        if path.len() < head.len() + tail.len()
            || !same(head, &path[..head.len()])
            || !same(tail, &path[path.len() - tail.len()..])
        {
            return false;
        }
        let between = &path[head.len()..path.len() - tail.len()];
        match &pattern[first..=last] {
            b"**" => true,
            b"*" => !between.contains(&b'/'),
            stars => self.dp(stars, between, ignore_case),
        }
    }

    /// The linear-space DP: `prev[j]` while the pattern read so far matches `s[..j]`.
    fn dp(&mut self, pattern: &[u8], s: &[u8], ignore_case: bool) -> bool {
        let (prev, cur) = (&mut self.prev, &mut self.cur);
        prev.clear();
        prev.resize(s.len() + 1, false);
        cur.clear();
        cur.resize(s.len() + 1, false);
        prev[0] = true;
        let mut i = 0;
        while i < pattern.len() {
            match pattern[i] {
                b'*' if pattern.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    cur[0] = prev[0];
                    for j in 1..=s.len() {
                        cur[j] = prev[j] || cur[j - 1];
                    }
                }
                b'*' => {
                    i += 1;
                    cur[0] = prev[0];
                    for j in 1..=s.len() {
                        cur[j] = prev[j] || (cur[j - 1] && s[j - 1] != b'/');
                    }
                }
                c => {
                    i += 1;
                    cur[0] = false;
                    for j in 1..=s.len() {
                        let hit = if ignore_case {
                            s[j - 1].eq_ignore_ascii_case(&c)
                        } else {
                            s[j - 1] == c
                        };
                        cur[j] = prev[j - 1] && hit;
                    }
                }
            }
            std::mem::swap(prev, cur);
        }
        prev[s.len()]
    }
}

/// Could one path match both `a` and `b`? A `false` is always right (their literal starts part
/// ways, in any case); a `true` may only mean that couldn't be ruled out.
pub fn may_overlap(a: &str, b: &str) -> bool {
    let start = |p: &str| {
        let lit = p.split('*').next().unwrap_or_default();
        lit.trim_end_matches('/').to_ascii_lowercase()
    };
    let (a, b) = (start(a), start(b));
    a.starts_with(&b) || b.starts_with(&a)
}

/// Does `outer` match every path `inner` matches? A `true` is always right; a `false` may only
/// mean the containment could not be shown, which is the safe answer for a grant that must stay
/// within what was asked.
pub fn covers(outer: &str, inner: &str) -> bool {
    // What `glob_match` matches: the pattern itself, and for `dir/**` also `dir`.
    let parts = |p: &str| {
        let dir = p.strip_suffix("/**").filter(|d| !d.is_empty());
        std::iter::once(tokenize(p))
            .chain(dir.map(tokenize))
            .collect::<Vec<_>>()
    };
    let outer = parts(outer);
    parts(inner)
        .iter()
        .all(|i| outer.iter().any(|o| tokens_cover(o, i)))
}

/// Every token of `inner` taken whole by a token of `outer`: a literal by the same literal, a
/// run of `*` and literals other than `/` by `*`, any run by `**`.
fn tokens_cover(outer: &[Tok], inner: &[Tok]) -> bool {
    // prev[j]: outer's tokens so far cover inner[..j]
    let mut prev = vec![false; inner.len() + 1];
    prev[0] = true;
    for tok in outer {
        let mut cur = vec![false; inner.len() + 1];
        cur[0] = prev[0] && !matches!(tok, Tok::Lit(_));
        for j in 1..=inner.len() {
            let t = &inner[j - 1];
            cur[j] = match tok {
                Tok::Lit(_) => prev[j - 1] && t == tok,
                Tok::Star => {
                    prev[j]
                        || (cur[j - 1]
                            && (*t == Tok::Star || matches!(t, Tok::Lit(c) if *c != b'/')))
                }
                Tok::DoubleStar => prev[j] || cur[j - 1],
            };
        }
        prev = cur;
    }
    prev[inner.len()]
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn literal_and_wildcards() {
        assert!(glob_match("/v1/messages", "/v1/messages"));
        assert!(!glob_match("/v1/messages", "/v1/messages/batches"));
        assert!(glob_match("/repos/*/foo", "/repos/octo/foo"));
        assert!(!glob_match("/repos/*/foo", "/repos/a/b/foo"));
        assert!(glob_match("/repos/octo/foo/**", "/repos/octo/foo/pulls/1"));
        assert!(glob_match("/repos/octo/foo/**", "/repos/octo/foo/"));
        assert!(!glob_match(
            "/repos/octo/foo/**",
            "/repos/octo/foobar/pulls"
        ));
        assert!(glob_match(
            "/**/git-upload-pack",
            "/octo/foo.git/git-upload-pack"
        ));
        assert!(glob_match("**", "/anything/at/all"));
    }

    #[test]
    fn a_trailing_double_star_covers_its_directory() {
        assert!(glob_match("/basedpyright/**", "/basedpyright"));
        assert!(glob_match(
            "/basedpyright/**",
            "/basedpyright/-/basedpyright-1.0.0.tgz"
        ));
        assert!(!glob_match("/basedpyright/**", "/basedpyright-x"));
        assert!(!glob_match("/basedpyright/**", "/based"));
        assert!(glob_match("/repos/*/**", "/repos/octo"));
        assert!(!glob_match("/**", ""));
    }

    #[test]
    fn covers_only_what_the_outer_pattern_matches() {
        use super::covers;
        for (outer, inner) in [
            ("/a/**", "/a/b/**"),
            ("/a/**", "/a/b"),
            ("/a/**", "/a"),
            ("/a/**", "/a/*/c"),
            ("/a/*", "/a/b"),
            ("/a/*", "/a/b*"),
            ("/v1/*/x", "/v1/foo/x"),
            ("**", "/anything/**"),
            ("/a/b", "/a/b"),
        ] {
            assert!(covers(outer, inner), "{outer} covers {inner}");
        }
        for (outer, inner) in [
            ("/a/*", "/a/**"),
            ("/a/*", "/a/b/c"),
            ("/a/b", "/a/*"),
            ("/a/**", "/ab"),
            ("/a/**", "**"),
            ("/a/**", "/b/**"),
            ("/a/*/c", "/a/**/c"),
            ("/a", "/a/**"),
        ] {
            assert!(!covers(outer, inner), "{outer} doesn't cover {inner}");
        }
    }

    #[test]
    fn adversarial_path_is_linear() {
        let path = format!("/{}", "a/".repeat(5000));
        assert!(!glob_match("/**/**/**/**/**/b", &path));
    }
}

#[cfg(test)]
#[path = "glob_props.rs"]
mod props;

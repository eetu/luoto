//! What a grant is checked by keeps its promise whatever the patterns: `covers` says yes only
//! when the outer pattern matches every path the inner one does, and `may_overlap` says no only
//! when no path matches both, in any case. A fixed seed, so every run tries the same cases
//! (`PROPTEST_RNG_SEED` explores others).

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

use super::{Tok, covers, glob_match, glob_match_any_case, may_overlap, tokenize};

fn config(cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(0x676c_6f62_7072),
        failure_persistence: None,
        ..Config::default()
    }
}

const SEGMENTS: &[&str] = &["a", "b", "ab", "A", "*", "**", "a*", "*b", ""];
const WORDS: &[&str] = &["", "a", "b", "ab", "x", "A"];

/// A pattern as rules write them: `/`-joined segments, maybe ending in `/**`; or `**`.
fn pattern() -> impl Strategy<Value = String> {
    let segments = prop::collection::vec(prop::sample::select(SEGMENTS), 1..4);
    prop_oneof![
        1 => Just("**".to_string()),
        8 => (segments, any::<bool>()).prop_map(|(s, under)| {
            let p = format!("/{}", s.join("/"));
            if under { format!("{p}/**") } else { p }
        }),
    ]
}

/// A path of plain segments.
fn path() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(WORDS), 0..4)
        .prop_map(|s| format!("/{}", s.join("/")))
}

/// What `choose` gives each wildcard of `pattern`, in turn: its index into a list of
/// replacements.
fn fill(pattern: &str, choose: &[u8], star: &[&str], double: &[&str]) -> String {
    let mut choose = choose.iter().copied().cycle();
    let mut out = String::new();
    let b = pattern.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'*' {
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        let n = usize::from(choose.next().unwrap_or(0));
        if b.get(i + 1) == Some(&b'*') {
            out.push_str(double[n % double.len()]);
            i += 2;
        } else {
            out.push_str(star[n % star.len()]);
            i += 1;
        }
    }
    out
}

/// A path `pattern` matches: each `*` a run without `/`, each `**` any run.
fn instance(pattern: &str, choose: &[u8]) -> String {
    let star = ["", "a", "ab", "x"];
    let double = ["", "a", "a/b", "x/", "/a", "a/b/ab"];
    fill(pattern, choose, &star, &double)
}

/// A pattern inside `pattern`: each wildcard narrowed or kept.
fn narrowed(pattern: &str, choose: &[u8]) -> String {
    let star = ["*", "", "a", "a*", "*b"];
    let double = ["**", "*", "", "a", "a/**", "a/*/b", "**/b"];
    fill(pattern, choose, &star, &double)
}

/// `p` with the case of its letters flipped where `flip` says.
fn recased(p: &str, flip: &[bool]) -> String {
    p.chars()
        .zip(flip.iter().copied().cycle())
        .map(|(c, f)| {
            if f {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn choices() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 1..6), 6)
}

/// The plain DP over every token of the pattern, lower-cased for `ignore_case`: what the
/// matcher's shortcuts must agree with.
fn reference(pattern: &str, path: &str, ignore_case: bool) -> bool {
    let dp = |pattern: &str, s: &[u8]| {
        let mut prev = vec![false; s.len() + 1];
        prev[0] = true;
        for tok in tokenize(pattern) {
            let mut cur = vec![false; s.len() + 1];
            if tok != Tok::Star && tok != Tok::DoubleStar {
                for j in 1..=s.len() {
                    cur[j] = prev[j - 1] && tok == Tok::Lit(s[j - 1]);
                }
            } else {
                cur[0] = prev[0];
                for j in 1..=s.len() {
                    cur[j] =
                        prev[j] || (cur[j - 1] && (tok == Tok::DoubleStar || s[j - 1] != b'/'));
                }
            }
            prev = cur;
        }
        prev[s.len()]
    };
    let (pattern, path) = if ignore_case {
        (pattern.to_ascii_lowercase(), path.to_ascii_lowercase())
    } else {
        (pattern.to_string(), path.to_string())
    };
    pattern
        .strip_suffix("/**")
        .is_some_and(|dir| !dir.is_empty() && dp(dir, path.as_bytes()))
        || dp(&pattern, path.as_bytes())
}

proptest! {
    #![proptest_config(config(2048))]

    #[test]
    fn matching_agrees_with_the_plain_dp(
        pattern in pattern(),
        fills in choices(),
        flips in prop::collection::vec(any::<bool>(), 1..8),
        paths in prop::collection::vec(path(), 6),
    ) {
        let made: Vec<String> = fills
            .iter()
            .map(|f| recased(&instance(&pattern, f), &flips))
            .chain(paths)
            .collect();
        // Runs of three stars too, which pair from their start.
        for pattern in [pattern.clone(), pattern.replace('*', "***")] {
            for p in &made {
                prop_assert_eq!(glob_match(&pattern, p), reference(&pattern, p, false), "{} {}", pattern, p);
                prop_assert_eq!(
                    glob_match_any_case(&pattern, p),
                    reference(&pattern, p, true),
                    "{} {}", pattern, p
                );
            }
        }
    }

    #[test]
    fn a_covering_pattern_matches_every_path_the_covered_one_does(
        outer in pattern(),
        other in pattern(),
        narrow in prop::collection::vec(any::<u8>(), 1..6),
        own in any::<bool>(),
        fills in choices(),
        paths in prop::collection::vec(path(), 6),
    ) {
        // Half the time a pattern made from the outer one, which it mostly covers.
        let inner = if own { narrowed(&outer, &narrow) } else { other };
        if covers(&outer, &inner) {
            let made = fills.iter().map(|f| instance(&inner, f));
            for p in made.chain(paths) {
                if glob_match(&inner, &p) {
                    prop_assert!(glob_match(&outer, &p), "{outer} covers {inner}, not {p}");
                }
            }
        }
    }

    #[test]
    fn patterns_said_apart_share_no_path_in_any_case(
        a in pattern(),
        b in pattern(),
        fills in choices(),
        flips in prop::collection::vec(any::<bool>(), 1..8),
        paths in prop::collection::vec(path(), 6),
    ) {
        if !may_overlap(&a, &b) {
            let made = fills
                .iter()
                .flat_map(|f| [instance(&a, f), instance(&b, f)])
                .map(|p| recased(&p, &flips));
            for p in made.chain(paths) {
                let both = glob_match_any_case(&a, &p) && glob_match_any_case(&b, &p);
                prop_assert!(!both, "{a} and {b} said apart, both match {p}");
            }
        }
    }
}

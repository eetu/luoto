//! Text made safe for a terminal or a shell. Text that came from the sandbox is shown with
//! control characters (escape sequences) and Unicode format characters (bidi overrides,
//! zero-width marks) as visible `\u{…}` escapes, so they can neither move the cursor nor
//! reorder what you read.

pub fn display(s: &str) -> String {
    escape(s, false)
}

/// [`display`] that keeps line breaks and tabs, for multi-line text such as an error with its
/// causes or an agent's answer.
pub fn lines(s: &str) -> String {
    escape(s, true)
}

fn escape(s: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if keep_newlines && (c == '\n' || c == '\t') {
            out.push(c);
        } else if c.is_control() || is_format(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// What a command in the env writes, passed on as it comes with each piece escaped
/// ([`lines`]). Its line ends stay, and so do carriage returns (progress redrawing its line)
/// where the output is a terminal; nothing else it writes reaches the terminal as a control.
pub struct Relay {
    pending: Vec<u8>,
    tty: bool,
}

impl Relay {
    /// The longest piece held back waiting for its end.
    const MAX: usize = 4096;

    pub fn new(tty: bool) -> Self {
        Relay {
            pending: Vec::new(),
            tty,
        }
    }

    /// What to write for `chunk`: each piece it completes, escaped.
    pub fn feed(&mut self, chunk: &[u8]) -> String {
        let mut out = String::new();
        for &b in chunk {
            if b == b'\n' || b == b'\r' {
                out.push_str(&self.finish());
                out.push(if self.tty { b as char } else { '\n' });
            } else {
                self.pending.push(b);
                if self.pending.len() >= Self::MAX {
                    out.push_str(&self.finish());
                }
            }
        }
        out
    }

    /// What is left, escaped.
    pub fn finish(&mut self) -> String {
        let s = lines(&String::from_utf8_lossy(&self.pending));
        self.pending.clear();
        s
    }
}

/// `s` as one POSIX shell word: as it is when it holds only characters no shell treats
/// specially, else single-quoted.
pub fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@,+".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// `s` cut to `room` columns, ending in an ellipsis when cut.
pub fn fit(s: &str, room: usize, unicode: bool) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    if s.width() <= room {
        return s.to_string();
    }
    let more = if unicode { "…" } else { "..." };
    let mut out = String::new();
    let mut used = more.width();
    for c in s.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > room {
            break;
        }
        out.push(c);
        used += w;
    }
    out + more
}

/// The columns the CLI's own prose takes: 80, or fewer on a narrower terminal; one to spare,
/// so a line never wraps.
pub fn columns() -> usize {
    terminal_columns().unwrap_or(80).min(80) - 1
}

/// The columns a table's rows may take: the whole terminal, read across, where prose keeps to
/// [`columns`]; 80 when the output goes elsewhere. One to spare, as there.
pub fn table_columns() -> usize {
    use std::io::IsTerminal;
    std::io::stdout()
        .is_terminal()
        .then(terminal_columns)
        .flatten()
        .unwrap_or(80)
        - 1
}

fn terminal_columns() -> Option<usize> {
    crossterm::terminal::size()
        .ok()
        .map(|(w, _)| usize::from(w))
        .filter(|w| *w > 0)
}

/// `s` with each `sha256:` digest cut to its first 12 digits, as runtimes show IDs: for people
/// to read (`--json` and `doctor --report` keep digests whole).
pub fn short_digests(s: &str) -> String {
    const MARK: &str = "sha256:";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find(MARK) {
        let (before, after) = rest.split_at(at + MARK.len());
        out.push_str(before);
        let hex = after.bytes().take_while(u8::is_ascii_hexdigit).count();
        out.push_str(&after[..hex.min(12)]);
        if hex > 12 {
            out.push('…');
        }
        rest = &after[hex..];
    }
    out.push_str(rest);
    out
}

/// `s` broken at spaces into lines of at most `width` columns, each after `indent`; a word
/// longer than a line keeps a line of its own, and so does a command in backticks, which is
/// never broken, so that it copies whole.
pub fn wrap(s: &str, indent: &str, width: usize) -> String {
    use unicode_width::UnicodeWidthStr;
    let room = width.saturating_sub(indent.width()).max(20);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    let mut words: Vec<String> = Vec::new();
    let mut open = false;
    for w in s.split_whitespace() {
        match words.last_mut() {
            Some(last) if open => {
                last.push(' ');
                last.push_str(w);
            }
            _ => words.push(w.to_string()),
        }
        if w.matches('`').count() % 2 == 1 {
            open = !open;
        }
    }
    for word in &words {
        if !line.is_empty() && line.width() + 1 + word.width() > room {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
        .iter()
        .map(|l| format!("{indent}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each line of `s` [`wrap`]ped to `width` under its own indent, blank lines kept.
pub fn wrap_lines(s: &str, width: usize) -> String {
    s.split('\n')
        .map(|line| {
            let body = line.trim_start();
            if body.is_empty() {
                String::new()
            } else {
                wrap(body, &line[..line.len() - body.len()], width)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `s` after `label` (`warning: `), under the text after the label: each line of its first
/// paragraph [`wrap`]ped to `width`, a line's own indent kept beyond that; what follows a blank
/// line (a TOML snippet) as it is written.
pub fn hang(label: &str, s: &str, width: usize) -> String {
    use unicode_width::UnicodeWidthStr;
    let under = " ".repeat(label.width());
    let mut out = Vec::new();
    let mut prose = true;
    for (i, line) in s.split('\n').enumerate() {
        let body = line.trim_start();
        prose &= !body.is_empty();
        if !prose {
            out.push(if i == 0 {
                label.to_string()
            } else if body.is_empty() {
                String::new()
            } else {
                format!("{under}{line}")
            });
            continue;
        }
        let own = &line[..line.len() - body.len()];
        let wrapped = wrap(body, &format!("{under}{own}"), width);
        out.push(if i == 0 {
            format!("{label}{}", &wrapped[under.len().min(wrapped.len())..])
        } else {
            wrapped
        });
    }
    out.join("\n")
}

/// Unicode general category Cf (format) code points that affect how text renders.
pub fn is_format(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

#[cfg(test)]
mod tests {
    use super::{Relay, display, fit, hang, sh_quote, short_digests, wrap};

    #[test]
    fn a_digest_is_cut_to_twelve_digits_and_the_rest_kept() {
        let hex = "3c".repeat(32);
        assert_eq!(
            short_digests(&format!("image ghcr.io/a/b@sha256:{hex}: ok")),
            "image ghcr.io/a/b@sha256:3c3c3c3c3c3c…: ok"
        );
        assert_eq!(
            short_digests(&format!("sha256:{hex} and sha256:{hex}")),
            "sha256:3c3c3c3c3c3c… and sha256:3c3c3c3c3c3c…"
        );
        assert_eq!(
            short_digests("sha256:abc, sha256-x"),
            "sha256:abc, sha256-x"
        );
    }

    #[test]
    fn a_command_in_backticks_is_never_broken() {
        let s =
            "if private, a token: `umpio repo auth -e web acme/a-long-repository-name` and more";
        let out = wrap(s, "  ", 40);
        assert!(
            out.lines()
                .any(|l| l.trim() == "`umpio repo auth -e web acme/a-long-repository-name`"),
            "{out}"
        );
        assert_eq!(wrap("a b c", "", 80), "a b c");
    }

    #[test]
    fn prose_breaks_at_spaces_within_its_width() {
        let s = "Run `claude setup-token` on your machine (not in the env): it opens your browser";
        let w = wrap(s, "  ", 40);
        assert_eq!(
            w,
            "  Run `claude setup-token` on your\n  machine (not in the env): it opens\n  your browser"
        );
        assert!(w.lines().all(|l| l.len() <= 40));
        assert_eq!(wrap("", "  ", 40), "");
    }

    #[test]
    fn a_labelled_message_hangs_under_its_text() {
        let s = "deps not installed: the gate denied it; `umpio egress -e web --denied` shows it\n  \
                 one cause";
        let out = hang("warning: ", s, 40);
        assert_eq!(
            out,
            "warning: deps not installed: the gate\n         denied it;\n         \
             `umpio egress -e web --denied`\n         shows it\n           one cause"
        );
        assert_eq!(hang("umpio: ", "short", 80), "umpio: short");
        assert_eq!(
            hang("umpio: ", "needs a terminal:\n\ntoken = \"op://a/b/c\"", 20),
            "umpio: needs a terminal:\n\n       token = \"op://a/b/c\""
        );
        assert_eq!(hang("umpio: ", "", 80), "umpio: ");
    }

    #[test]
    fn cut_text_ends_in_an_ellipsis() {
        assert_eq!(fit("short", 10, true), "short");
        assert_eq!(fit("Downloading release", 10, true), "Downloadi…");
        assert_eq!(fit("Downloading release", 10, false), "Downloa...");
        assert_eq!(fit("日本語の行", 7, true), "日本語…");
    }

    #[test]
    fn relayed_output_keeps_its_lines_and_progress_but_no_controls() {
        let mut r = Relay::new(true);
        let mut out = r.feed(b"remote: \x1b[2J\x1b[Hok\nRecei");
        // A character split between two reads.
        let rest = "ving 50%\r100% \u{e9}".as_bytes();
        out += &r.feed(&rest[..15]);
        out += &r.feed(&rest[15..]);
        out += &r.finish();
        assert_eq!(
            out,
            "remote: \\u{1b}[2J\\u{1b}[Hok\nReceiving 50%\r100% \u{e9}"
        );
        let mut log = Relay::new(false);
        assert_eq!(log.feed(b"a\rb\n\x07"), "a\nb\n");
        assert_eq!(log.finish(), "\\u{7}");
        let mut long = Relay::new(true);
        assert_eq!(long.feed(&[b'x'; Relay::MAX + 1]).len(), Relay::MAX);
    }

    #[test]
    fn shell_words_survive_quotes() {
        assert_eq!(sh_quote("node@22"), "node@22");
        assert_eq!(sh_quote("a'b c"), r"'a'\''b c'");
        assert_eq!(sh_quote(""), "''");
        assert_eq!(sh_quote("$HOME"), "'$HOME'");
    }

    #[test]
    fn escapes_terminal_and_bidi_tricks() {
        assert_eq!(display("a\u{1b}[2Kb"), "a\\u{1b}[2Kb");
        assert_eq!(display("/x\r/y"), "/x\\u{d}/y");
        assert_eq!(display("evil\u{202e}gpj.exe"), "evil\\u{202e}gpj.exe");
        assert_eq!(display(".g\u{200c}it"), ".g\\u{200c}it");
        assert_eq!(display("plain/päth"), "plain/päth");
    }
}

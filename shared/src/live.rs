//! The stream of a live share: what the watching side sends about a folder, what the applying
//! side answers, and the checks every path passes on each side and on the host between them.
//!
//! Each message is one [`crate::frame`] frame: a tag byte, then a JSON [`Msg`] (`TAG_MSG`) or
//! raw file bytes (`TAG_DATA`). The watching side lists the folder ([`Msg::Entry`] between
//! [`Msg::Begin`] and [`Msg::End`]), then each change as it settles; it sends a file's bytes
//! only when asked ([`Msg::Want`]), and no more bytes than the host has granted
//! ([`Msg::Credit`]). The applying side compares each entry with what it holds, asks for what
//! differs ([`Msg::Need`]), writes a file only once its bytes match the hash, and reports
//! what it did.

pub mod source;

use serde::{Deserialize, Serialize};

use crate::frame::{self, FrameError};

/// The stream's version, in [`Msg::Hello`].
pub const VERSION: u32 = 1;

/// The most file bytes one data frame carries.
pub const DATA_MAX: usize = 60 * 1024;

/// The longest path, in bytes.
pub const PATH_MAX: usize = 4096;

/// The longest name of one folder or file, in bytes.
pub const NAME_MAX: usize = 255;

/// The longest symlink target, in bytes.
pub const TARGET_MAX: usize = 4096;

/// The prefix of the temporary file a write goes to before it is renamed into place; never
/// sent, by either side.
pub const TEMP_PREFIX: &str = crate::identity::LIVE_TEMP_PREFIX;

const TAG_MSG: u8 = 0;
const TAG_DATA: u8 = 1;

/// Where the CLI writes an env's [`View`] of its live shares.
pub const VIEW_FILE: &str = crate::dir!(run, "live.json");

/// An env's live shares, as `sandbox status` tells the code in it: what it receives and where
/// its own folders go.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receives: Vec<Received>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sends: Vec<Sent>,
    /// `/workspace` is the user's own folder, mounted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub workspace_mounted: bool,
}

/// A share this env receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Received {
    pub name: String,
    /// Another env's folder (`api`, `api:/workspace/app`) or one of the user's machine.
    pub from: String,
    /// Where it is here.
    pub path: String,
    /// The folder itself, mounted: what is written there is written in it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mount: bool,
}

/// A folder of this env another env receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub to: String,
    pub folder: String,
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Dir,
    Link,
}

/// One entry of the folder: a file with its hash, a folder, or a symlink with its target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    /// Permission bits only (`& 0o777`).
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime_ns: i64,
    /// Lowercase hex SHA-256 of a file's bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// A symlink's target, as text: never resolved.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Msg {
    /// The first message of each side.
    Hello { v: u32 },
    /// A full listing starts: what follows up to [`Msg::End`] is the whole folder.
    Begin { scan: u64 },
    /// The listing `scan` is complete.
    End { scan: u64 },
    /// An entry, in a listing or changed since.
    Entry(Entry),
    /// `path` is gone (a delete; a folder only once it is empty on the applying side).
    Gone { path: String },
    /// `path` is left out, and why (too large a share, a name that isn't UTF-8, no watch).
    Skipped { path: String, why: String },
    /// The bytes of `path` follow as data frames, then [`Msg::Sent`] or [`Msg::Abort`].
    Bytes(Entry),
    /// The bytes of the file being sent are complete; their hash.
    Sent { sha256: String },
    /// The file being sent changed while it was read: drop what came of it.
    Abort,
    /// The watching side has sent everything it knows of (a quiet moment, for status).
    Idle { seq: u64 },

    /// Host to the watching side: it may send `bytes` more.
    Credit { bytes: u64 },
    /// Host to the watching side: send this file's bytes (as listed with `sha256`).
    Want { path: String, sha256: String },
    /// Host to the watching side: list the whole folder again.
    Rescan,

    /// Applying side: it lacks this file as listed.
    Need { path: String, sha256: String },
    /// Applying side: `path` is now as sent. `was` is the hash of the file it replaced, if any.
    Done {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        was: Option<String>,
    },
    /// Applying side: `path` couldn't be written or removed.
    Failed { path: String, error: String },
}

/// A decoded frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Msg(Msg),
    Data(&'a [u8]),
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("empty frame")]
    Empty,
    #[error("unknown frame tag {0}")]
    Tag(u8),
    #[error("bad message: {0}")]
    Json(#[from] serde_json::Error),
}

/// Append `msg`, framed, to `out`.
pub fn encode(msg: &Msg, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let mut body = vec![TAG_MSG];
    // A `Msg` always serializes: its fields are strings and numbers.
    body.extend(serde_json::to_vec(msg).unwrap_or_default());
    frame::encode(&body, out)
}

/// Append `bytes` (at most [`DATA_MAX`]), framed as data, to `out`.
pub fn encode_data(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(TAG_DATA);
    body.extend_from_slice(bytes);
    frame::encode(&body, out)
}

/// One frame's body, as [`frame::Decoder`] returned it.
pub fn decode(body: &[u8]) -> Result<Frame<'_>, DecodeError> {
    match body.split_first() {
        None => Err(DecodeError::Empty),
        Some((&TAG_MSG, json)) => Ok(Frame::Msg(serde_json::from_slice(json)?)),
        Some((&TAG_DATA, bytes)) => Ok(Frame::Data(bytes)),
        Some((&tag, _)) => Err(DecodeError::Tag(tag)),
    }
}

/// `path` as a path inside a share: plain names joined by `/`, none empty, `.` or `..`, no
/// NUL, no temporary file of a write in progress, and within the length limits. Only `/`
/// separates: both ends are Linux filesystems, or a folder read as one.
pub fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("an empty path".into());
    }
    if path.len() > PATH_MAX {
        return Err(format!("a path over {PATH_MAX} bytes"));
    }
    for name in path.split('/') {
        if name.is_empty() || name == "." || name == ".." {
            return Err(format!("`{path}` is not a plain relative path"));
        }
        if name.len() > NAME_MAX {
            return Err(format!("a name over {NAME_MAX} bytes in `{path}`"));
        }
        if name.contains('\0') {
            return Err("a NUL in a path".into());
        }
        if name.starts_with(TEMP_PREFIX) {
            return Err(format!("`{path}` is a write in progress"));
        }
    }
    Ok(())
}

/// What an entry must be to cross: a checked path, a hash on a file, a target on a link
/// that is text of bounded length and nothing on the others.
pub fn check_entry(e: &Entry) -> Result<(), String> {
    check_path(&e.path)?;
    match e.kind {
        Kind::File => {
            if e.sha256.len() != 64 || !e.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("`{}` has no SHA-256", e.path));
            }
        }
        Kind::Link => {
            if e.target.is_empty() || e.target.len() > TARGET_MAX || e.target.contains('\0') {
                return Err(format!("`{}` has no usable link target", e.path));
            }
        }
        Kind::Dir => {}
    }
    Ok(())
}

/// The permission bits a mode keeps when it crosses: never setuid, setgid or sticky.
pub fn permissions(mode: u32) -> u32 {
    mode & 0o777
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Decoder;

    fn file(path: &str) -> Entry {
        Entry {
            path: path.into(),
            kind: Kind::File,
            mode: 0o644,
            size: 3,
            mtime_ns: 1,
            sha256: "a".repeat(64),
            target: String::new(),
        }
    }

    #[test]
    fn messages_and_data_come_back_whatever_the_chunks() {
        let msgs = [
            Msg::Hello { v: VERSION },
            Msg::Begin { scan: 1 },
            Msg::Entry(file("src/a.py")),
            Msg::End { scan: 1 },
            Msg::Want {
                path: "src/a.py".into(),
                sha256: "a".repeat(64),
            },
            Msg::Done {
                path: "src/a.py".into(),
                was: None,
            },
        ];
        let mut out = Vec::new();
        for m in &msgs {
            encode(m, &mut out).unwrap();
        }
        encode_data(&[7u8; DATA_MAX], &mut out).unwrap();
        let mut d = Decoder::new(frame::MAX_FRAME);
        let mut got = Vec::new();
        for chunk in out.chunks(5) {
            d.push(chunk);
            while let Some(body) = d.next_frame().unwrap() {
                got.push(match decode(body).unwrap() {
                    Frame::Msg(m) => Some(m),
                    Frame::Data(b) => {
                        assert_eq!(b.len(), DATA_MAX);
                        None
                    }
                });
            }
        }
        let back: Vec<Msg> = got.iter().flatten().cloned().collect();
        assert_eq!(back, msgs);
        assert_eq!(got.len(), msgs.len() + 1);
        assert!(matches!(decode(&[9, 1]), Err(DecodeError::Tag(9))));
    }

    #[test]
    fn only_plain_relative_paths_cross() {
        for good in ["a", "src/a.py", ".git/HEAD", "a b/ä.txt"] {
            assert!(check_path(good).is_ok(), "{good}");
        }
        let long_name = "n".repeat(NAME_MAX + 1);
        let long_path = "a/".repeat(PATH_MAX);
        let (temp, nested_temp) = (format!("{TEMP_PREFIX}123"), format!("src/{TEMP_PREFIX}x"));
        for bad in [
            "",
            "/etc/passwd",
            "a/../b",
            "./a",
            "a//b",
            "a/",
            "a\0b",
            &temp,
            &nested_temp,
            &long_name,
            &long_path,
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_entry_carries_what_its_kind_needs() {
        assert!(check_entry(&file("a")).is_ok());
        let no_hash = Entry {
            sha256: "xyz".into(),
            ..file("a")
        };
        assert!(check_entry(&no_hash).is_err());
        let link = |target: &str| Entry {
            kind: Kind::Link,
            target: target.into(),
            sha256: String::new(),
            ..file("l")
        };
        assert!(
            check_entry(&link("../outside")).is_ok(),
            "a target is only text"
        );
        assert!(check_entry(&link("")).is_err());
        assert!(check_entry(&link("a\0b")).is_err());
        assert_eq!(permissions(0o104755), 0o755);
    }
}

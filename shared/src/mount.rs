//! The stream of a served mount: the FUSE client beside an env (`sandbox mount`) asks, the
//! server on this machine answers, about one folder of this machine.
//!
//! Paths are relative to that folder, `""` being the folder itself, and every part of one
//! passes [`name_ok`] on both sides. Errors are [`Errno`]s, never a system's numbers, which
//! differ between macOS and Linux. Owners never cross: the client shows every file as the env
//! user's and takes an owner change as done.
//!
//! Each message is one frame: a 4-byte big-endian length, then a 4-byte big-endian length of
//! the JSON head ([`Request`] or [`Response`]), the head, and the raw bytes a write carries or a
//! read gives. The client speaks first ([`Op::Hello`]); requests are answered as they finish,
//! in any order, by `id`, and no more than [`IN_FLIGHT_MAX`] wait at once. A response with id
//! [`NOTICE`] answers nothing: the server tells of changes made on its side
//! ([`Reply::Changed`], [`Reply::LostTrack`]), if its hello said it watches.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The stream's version, in [`Op::Hello`] and its answer.
pub const VERSION: u32 = 1;

/// The most bytes one read or write carries.
pub const IO_MAX: u32 = 1 << 20;

/// The longest JSON head.
pub const HEAD_MAX: usize = 1 << 20;

/// The longest frame, its lengths included.
pub const FRAME_MAX: usize = 8 + HEAD_MAX + IO_MAX as usize;

/// The most entries one page of a listing holds.
pub const PAGE_MAX: usize = 1024;

/// The most requests waiting for their answers at once.
pub const IN_FLIGHT_MAX: usize = 64;

/// The longest path, in bytes.
pub const PATH_MAX: usize = 4096;

/// The id of a response that answers no request: a notice.
pub const NOTICE: u64 = 0;

/// What the client says on stderr, a line of its own, once the kernel has its mount.
pub const MOUNTED: &str = "mounted";

/// The most paths one [`Reply::Changed`] names.
pub const CHANGED_MAX: usize = 256;

/// The longest name of one folder or file, in bytes.
pub const NAME_MAX: usize = 255;

/// The longest symlink target, in bytes.
pub const TARGET_MAX: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// The first request; answered with [`Reply::Hello`] in the version both speak.
    Hello {
        v: u32,
    },
    /// What `path` is, never through a link.
    Stat {
        path: String,
    },
    /// What open file `h` is, even once no name leads to it.
    FStat {
        h: u64,
    },
    /// Folder `path` as it is now, held for [`Op::ReadDir`] until [`Op::Close`].
    OpenDir {
        path: String,
    },
    /// The entries of open folder `h` from the `from`th on.
    ReadDir {
        h: u64,
        from: u64,
    },
    /// Open file `path` (a regular file, never through a link).
    Open {
        path: String,
        access: Access,
        #[serde(default)]
        append: bool,
        #[serde(default)]
        truncate: bool,
    },
    /// Make file `path` (or open it, unless `exclusive`) and open it.
    Create {
        path: String,
        mode: u32,
        access: Access,
        #[serde(default)]
        exclusive: bool,
        #[serde(default)]
        append: bool,
        #[serde(default)]
        truncate: bool,
    },
    /// Up to `len` bytes of open file `h` from `offset`.
    Read {
        h: u64,
        offset: u64,
        len: u32,
    },
    /// Write the frame's bytes into open file `h` at `offset`.
    Write {
        h: u64,
        offset: u64,
    },
    /// Flush open file `h` to its disk.
    Sync {
        h: u64,
    },
    /// Close open file or folder `h`.
    Close {
        h: u64,
    },
    /// Change `path`'s (or open file `h`'s) permission bits, size or times.
    SetAttr {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        h: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        atime: Option<SetTime>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtime: Option<SetTime>,
    },
    Mkdir {
        path: String,
        mode: u32,
    },
    Unlink {
        path: String,
    },
    Rmdir {
        path: String,
    },
    /// Move `from` to `to`; with `noreplace`, only where nothing is.
    Rename {
        from: String,
        to: String,
        #[serde(default)]
        noreplace: bool,
    },
    /// Make symlink `path` holding `target`, as text: never resolved.
    Symlink {
        path: String,
        target: String,
    },
    Readlink {
        path: String,
    },
    /// A hard link `to` of file `from`.
    Link {
        from: String,
        to: String,
    },
    /// The disk the folder is on.
    StatFs,
}

impl Op {
    /// Every path the request names, for [`path_ok`].
    pub fn paths(&self) -> Vec<&str> {
        match self {
            Op::Stat { path }
            | Op::OpenDir { path }
            | Op::Open { path, .. }
            | Op::Create { path, .. }
            | Op::SetAttr { path, .. }
            | Op::Mkdir { path, .. }
            | Op::Unlink { path }
            | Op::Rmdir { path }
            | Op::Symlink { path, .. }
            | Op::Readlink { path } => vec![path],
            Op::Rename { from, to, .. } | Op::Link { from, to } => vec![from, to],
            Op::Hello { .. }
            | Op::FStat { .. }
            | Op::ReadDir { .. }
            | Op::Read { .. }
            | Op::Write { .. }
            | Op::Sync { .. }
            | Op::Close { .. }
            | Op::StatFs => Vec::new(),
        }
    }

    /// Whether the request may change the folder.
    pub fn changes(&self) -> bool {
        match self {
            Op::Open {
                access, truncate, ..
            } => access.writes() || *truncate,
            Op::Create { .. }
            | Op::Write { .. }
            | Op::SetAttr { .. }
            | Op::Mkdir { .. }
            | Op::Unlink { .. }
            | Op::Rmdir { .. }
            | Op::Rename { .. }
            | Op::Symlink { .. }
            | Op::Link { .. } => true,
            Op::Hello { .. }
            | Op::Stat { .. }
            | Op::FStat { .. }
            | Op::OpenDir { .. }
            | Op::ReadDir { .. }
            | Op::Read { .. }
            | Op::Sync { .. }
            | Op::Close { .. }
            | Op::Readlink { .. }
            | Op::StatFs => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Read,
    Write,
    ReadWrite,
}

impl Access {
    pub fn reads(self) -> bool {
        matches!(self, Access::Read | Access::ReadWrite)
    }

    pub fn writes(self) -> bool {
        matches!(self, Access::Write | Access::ReadWrite)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetTime {
    Now,
    At(Time),
}

/// A time to the nanosecond, since the Unix epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Time {
    pub s: i64,
    pub ns: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Dir,
    Link,
    Fifo,
    Socket,
    /// A device: listed, never opened.
    Other,
}

/// What a path is, as `stat` tells it, but its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attr {
    /// The inode number on this machine's disk: the same for as long as the file is.
    pub ino: u64,
    pub kind: Kind,
    /// Permission bits (`& 0o7777`).
    pub perm: u32,
    pub size: u64,
    /// 512-byte blocks.
    pub blocks: u64,
    pub nlink: u32,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub attr: Attr,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsStat {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub frsize: u32,
    pub namelen: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub reply: Reply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "r", rename_all = "snake_case")]
pub enum Reply {
    /// `watching`: changes made on the server's side come as notices.
    Hello {
        v: u32,
        watching: bool,
    },
    Done,
    Failed {
        e: Errno,
    },
    Attr {
        attr: Attr,
    },
    /// An open file or folder, and what it was as it opened.
    Opened {
        h: u64,
        attr: Attr,
    },
    /// A page of a listing; `end` when no entry follows it.
    Entries {
        entries: Vec<Entry>,
        end: bool,
    },
    /// The frame's bytes are what was read (fewer than asked only at the file's end).
    Data,
    Written {
        n: u32,
    },
    Target {
        target: String,
    },
    StatFs {
        fs: FsStat,
    },
    /// A notice: what these paths name changed (made, written, removed, moved, or its
    /// attributes) on the server's side.
    Changed {
        paths: Vec<String>,
    },
    /// A notice: changes on the server's side went untold, so anything may have changed.
    LostTrack,
}

impl From<Errno> for Reply {
    fn from(e: Errno) -> Self {
        Reply::Failed { e }
    }
}

/// An error, by name: each side maps it to and from its own system's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum Errno {
    #[error("operation not permitted")]
    Perm,
    #[error("no such file or folder")]
    NoEnt,
    #[error("input/output error")]
    Io,
    #[error("no such open file")]
    BadF,
    #[error("permission denied")]
    Access,
    #[error("busy")]
    Busy,
    #[error("already there")]
    Exist,
    #[error("across devices")]
    XDev,
    #[error("not a folder")]
    NotDir,
    #[error("a folder")]
    IsDir,
    #[error("invalid argument")]
    Inval,
    #[error("too many open files")]
    MFile,
    #[error("text file busy")]
    TxtBsy,
    #[error("file too large")]
    FBig,
    #[error("no space left")]
    NoSpc,
    #[error("read-only")]
    RoFs,
    #[error("too many links")]
    MLink,
    #[error("name too long")]
    NameTooLong,
    #[error("folder not empty")]
    NotEmpty,
    #[error("a link")]
    Loop,
    #[error("not supported")]
    NotSup,
    #[error("no reader")]
    NxIo,
    #[error("value too large")]
    Overflow,
    #[error("quota exceeded")]
    DQuot,
    #[error("try again")]
    Again,
    #[error("no longer there")]
    Stale,
    #[error("timed out")]
    TimedOut,
}

/// Whether `name` may be one part of a path: not empty, not `.` or `..`, no `/` or NUL, no
/// longer than [`NAME_MAX`], and not macOS's way into a file's forks.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != "."
        && name != ".."
        && name != "..namedfork"
        && !name.contains(['/', '\0'])
}

/// Whether `path` is the folder itself (`""`) or names under it, each part [`name_ok`].
pub fn path_ok(path: &str) -> bool {
    path.is_empty() || (path.len() <= PATH_MAX && path.split('/').all(name_ok))
}

/// `name` in folder `parent` (`""` being the served folder).
pub fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// Whether `target` may be a symlink's: not empty, no NUL, no longer than [`TARGET_MAX`].
pub fn target_ok(target: &str) -> bool {
    !target.is_empty() && target.len() <= TARGET_MAX && !target.contains('\0')
}

/// Write one frame of `head` and `data`.
pub fn write_frame<T: Serialize>(w: &mut impl Write, head: &T, data: &[u8]) -> io::Result<()> {
    let json = serde_json::to_vec(head).map_err(io::Error::other)?;
    if json.len() > HEAD_MAX || data.len() > IO_MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a frame larger than the stream carries",
        ));
    }
    let total = u32::try_from(4 + json.len() + data.len()).map_err(io::Error::other)?;
    let head_len = u32::try_from(json.len()).map_err(io::Error::other)?;
    let mut out = Vec::with_capacity(8 + json.len() + data.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&head_len.to_be_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(data);
    w.write_all(&out)?;
    w.flush()
}

/// The next frame read whole into `buf`: its head and its bytes. `None` at the stream's end
/// between frames; any other end, or a frame out of bounds, is an error.
pub fn read_frame<'a>(r: &mut impl Read, buf: &'a mut Vec<u8>) -> io::Result<Option<Frame<'a>>> {
    let mut len = [0u8; 4];
    match r.read(&mut len[..1])? {
        0 => return Ok(None),
        _ => r.read_exact(&mut len[1..])?,
    }
    let total = u32::from_be_bytes(len) as usize;
    if !(4..=FRAME_MAX - 4).contains(&total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a frame of {total} bytes"),
        ));
    }
    buf.clear();
    buf.resize(total, 0);
    r.read_exact(buf)?;
    let head_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if head_len > HEAD_MAX || 4 + head_len > total || total - 4 - head_len > IO_MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a frame whose head doesn't fit it",
        ));
    }
    let (head, data) = buf[4..].split_at(head_len);
    Ok(Some(Frame { head, data }))
}

/// A frame as read: its JSON head and its bytes.
pub struct Frame<'a> {
    pub head: &'a [u8],
    pub data: &'a [u8],
}

impl Frame<'_> {
    pub fn request(&self) -> io::Result<Request> {
        serde_json::from_slice(self.head).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn response(&self) -> io::Result<Response> {
        serde_json::from_slice(self.head).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr() -> Attr {
        Attr {
            ino: 42,
            kind: Kind::File,
            perm: 0o644,
            size: 3,
            blocks: 8,
            nlink: 1,
            atime: Time { s: 1, ns: 2 },
            mtime: Time {
                s: 1_765_000_000,
                ns: 999_999_999,
            },
            ctime: Time { s: -1, ns: 0 },
        }
    }

    #[test]
    fn requests_and_answers_cross_whole_with_their_bytes() {
        let sent = [
            (
                Request {
                    id: 1,
                    op: Op::Hello { v: VERSION },
                },
                Vec::new(),
            ),
            (
                Request {
                    id: 2,
                    op: Op::Write { h: 7, offset: 9 },
                },
                vec![0u8, 1, 2, 255],
            ),
            (
                Request {
                    id: 3,
                    op: Op::SetAttr {
                        path: "a/b".into(),
                        h: None,
                        mode: Some(0o755),
                        size: None,
                        atime: Some(SetTime::Now),
                        mtime: Some(SetTime::At(Time { s: 5, ns: 6 })),
                    },
                },
                Vec::new(),
            ),
            (
                Request {
                    id: 4,
                    op: Op::StatFs,
                },
                Vec::new(),
            ),
        ];
        let mut stream = Vec::new();
        for (r, data) in &sent {
            write_frame(&mut stream, r, data).unwrap();
        }
        let answers = [
            Response {
                id: 2,
                reply: Reply::Written { n: 4 },
            },
            Response {
                id: 1,
                reply: Reply::Entries {
                    entries: vec![Entry {
                        name: "x".into(),
                        attr: attr(),
                    }],
                    end: true,
                },
            },
            Response {
                id: 3,
                reply: Errno::NotEmpty.into(),
            },
        ];
        for a in &answers {
            write_frame(&mut stream, a, b"").unwrap();
        }
        let mut r = &stream[..];
        let mut buf = Vec::new();
        for (want, data) in &sent {
            let f = read_frame(&mut r, &mut buf).unwrap().unwrap();
            assert_eq!(&f.request().unwrap(), want);
            assert_eq!(f.data, &data[..]);
        }
        for want in &answers {
            let f = read_frame(&mut r, &mut buf).unwrap().unwrap();
            assert_eq!(&f.response().unwrap(), want);
        }
        assert!(read_frame(&mut r, &mut buf).unwrap().is_none());
    }

    #[test]
    fn a_frame_out_of_bounds_or_cut_short_ends_the_stream() {
        let mut buf = Vec::new();
        let too_long = ((FRAME_MAX as u32) + 1).to_be_bytes();
        assert!(read_frame(&mut &too_long[..], &mut buf).is_err());
        let head_past_end = [0, 0, 0, 4, 0, 0, 0, 9];
        assert!(read_frame(&mut &head_past_end[..], &mut buf).is_err());
        let cut = [0, 0, 0, 9, 0, 0];
        assert!(read_frame(&mut &cut[..], &mut buf).is_err());
        let mut out = Vec::new();
        let big = vec![0u8; IO_MAX as usize + 1];
        assert!(write_frame(&mut out, &Reply::Data, &big).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn a_path_is_the_folder_or_plain_names_under_it() {
        for ok in ["", "a", "a/b", ".git/HEAD", "...", "a b/ä"] {
            assert!(path_ok(ok), "{ok:?}");
        }
        let long = "x".repeat(NAME_MAX + 1);
        for bad in [
            "/a",
            "a/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "f/..namedfork/rsrc",
            "a\0b",
            &long,
        ] {
            assert!(!path_ok(bad), "{bad:?}");
        }
        assert!(!path_ok(&"a/".repeat(PATH_MAX / 2 + 1)));
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("a/b", "c"), "a/b/c");
        assert!(target_ok("../../etc/passwd"), "a target is only text");
        assert!(!target_ok(""));
        assert!(!target_ok("a\0"));
    }

    #[test]
    fn every_path_a_request_names_is_checked() {
        let rename = Op::Rename {
            from: "a".into(),
            to: "b/c".into(),
            noreplace: false,
        };
        assert_eq!(rename.paths(), ["a", "b/c"]);
        assert!(
            Op::Read {
                h: 1,
                offset: 0,
                len: 1
            }
            .paths()
            .is_empty()
        );
    }
}

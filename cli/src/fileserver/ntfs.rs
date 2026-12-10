//! What the Windows file server decides without calling Windows: the names Windows' own tools
//! can't open, its clock, the kind and mode a file shows, what a link's reparse data says and
//! what an error means. Built on every system, so its tests run everywhere.

use shared::mount::{Attr, Errno, Kind, Time};

pub const ATTRIBUTE_READONLY: u32 = 0x1;
pub const ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Reparse tags (winnt.h).
pub const TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const TAG_SYMLINK: u32 = 0xA000_000C;
pub const TAG_LX_SYMLINK: u32 = 0xA000_001D;
pub const TAG_AF_UNIX: u32 = 0x8000_0023;
pub const TAG_LX_FIFO: u32 = 0x8000_0024;
pub const TAG_LX_CHR: u32 = 0x8000_0025;
pub const TAG_LX_BLK: u32 = 0x8000_0026;

/// A reparse point whose tag has this bit stands for another name: a link.
const NAME_SURROGATE: u32 = 0x2000_0000;

/// What a file with `attributes` and reparse tag `tag` is. A reparse point that stands for no
/// other name (a cloud file's placeholder) is the file or folder it holds.
pub fn kind(attributes: u32, tag: u32) -> Kind {
    if attributes & ATTRIBUTE_REPARSE_POINT != 0 {
        match tag {
            t if t & NAME_SURROGATE != 0 => return Kind::Link,
            TAG_AF_UNIX => return Kind::Socket,
            TAG_LX_FIFO => return Kind::Fifo,
            TAG_LX_CHR | TAG_LX_BLK => return Kind::Other,
            _ => {}
        }
    }
    if attributes & ATTRIBUTE_DIRECTORY != 0 {
        Kind::Dir
    } else {
        Kind::File
    }
}

/// The permission bits a file of `kind` shows without a mode of its own.
pub fn default_perm(kind: Kind) -> u32 {
    match kind {
        Kind::Dir => 0o755,
        Kind::Link => 0o777,
        _ => 0o644,
    }
}

/// The permission bits a file shows: WSL's `$LXMOD` where it is kept, else `kind`'s, less
/// the write bits of a read-only file.
pub fn perm(kind: Kind, attributes: u32, lx_mode: Option<u32>) -> u32 {
    match lx_mode {
        Some(mode) => mode & 0o7777,
        None if kind == Kind::File && attributes & ATTRIBUTE_READONLY != 0 => 0o444,
        None => default_perm(kind),
    }
}

/// The `st_mode` WSL keeps in `$LXMOD`: the file's type and its permission bits.
pub fn lx_mode(kind: Kind, perm: u32) -> u32 {
    let format = match kind {
        Kind::Dir => 0o040_000,
        Kind::Link => 0o120_000,
        Kind::Fifo => 0o010_000,
        Kind::Socket => 0o140_000,
        Kind::File | Kind::Other => 0o100_000,
    };
    format | (perm & 0o777)
}

/// The extended attribute WSL keeps a file's mode in.
const LXMOD: &[u8] = b"$LXMOD";

/// A `FILE_FULL_EA_INFORMATION` setting `$LXMOD` to `mode`.
pub fn lxmod_ea(mode: u32) -> Vec<u8> {
    let mut ea = Vec::with_capacity(20);
    ea.extend_from_slice(&0u32.to_le_bytes());
    ea.push(0);
    ea.push(LXMOD.len() as u8);
    ea.extend_from_slice(&4u16.to_le_bytes());
    ea.extend_from_slice(LXMOD);
    ea.push(0);
    ea.extend_from_slice(&mode.to_le_bytes());
    ea
}

/// What Windows says of a file, as `FILE_STAT_LX_INFORMATION` and a listing's entries hold it.
pub struct Stat {
    pub id: i64,
    pub attributes: u32,
    pub tag: u32,
    pub size: i64,
    pub allocated: i64,
    pub links: u32,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub lx_mode: Option<u32>,
}

/// `s`, the stream's way. A file's ID is its inode number.
#[allow(clippy::cast_sign_loss)]
pub fn attr(s: &Stat) -> Attr {
    let kind = kind(s.attributes, s.tag);
    Attr {
        ino: s.id as u64,
        kind,
        perm: perm(kind, s.attributes, s.lx_mode),
        size: u64::try_from(s.size).unwrap_or(0),
        blocks: u64::try_from(s.allocated).unwrap_or(0) / 512,
        nlink: s.links.max(1),
        atime: time(s.atime),
        mtime: time(s.mtime),
        ctime: time(s.ctime),
    }
}

/// 100 ns ticks from 1601, Windows' epoch, to 1970.
const EPOCH: i64 = 116_444_736_000_000_000;
const TICKS: i64 = 10_000_000;

/// A Windows time (100 ns ticks since 1601).
pub fn time(ticks: i64) -> Time {
    let t = ticks.saturating_sub(EPOCH);
    Time {
        s: t.div_euclid(TICKS),
        ns: u32::try_from(t.rem_euclid(TICKS) * 100).unwrap_or(0),
    }
}

/// `t` as Windows keeps it, to its 100 ns; never 0, which sets nothing.
pub fn ticks(t: Time) -> i64 {
    t.s.saturating_mul(TICKS)
        .saturating_add(i64::from(t.ns.min(999_999_999) / 100))
        .saturating_add(EPOCH)
        .max(1)
}

/// Characters no Windows name holds.
fn refused(c: char) -> bool {
    u32::from(c) < 0x20 || "<>:\"\\|?*".contains(c)
}

/// Whether a file of this name can be here: none holds a character Windows refuses (`:`
/// names a file's stream, `\` a folder).
pub fn lookable(name: &str) -> bool {
    !name.chars().any(refused)
}

/// Whether Windows' own tools can open a file of this name: none ends in a dot or a space,
/// and none is a device's (`CON`, `NUL`, `COM1` and the rest, with any extension).
pub fn may_make(name: &str) -> bool {
    if !lookable(name) || name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) {
        return false;
    }
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    let mut digit = port.unwrap_or_default().chars();
    !matches!(
        (digit.next(), digit.next()),
        (Some('0'..='9' | '¹' | '²' | '³'), None)
    )
}

/// What a link's reparse data (`FSCTL_GET_REPARSE_POINT`) names, with `/` between names as
/// the env reads it: a relative link's own path, or an absolute one as Windows prints it.
pub fn link_target(data: &[u8]) -> Option<String> {
    let u16_at = |i: usize| Some(u16::from_le_bytes(data.get(i..i + 2)?.try_into().ok()?));
    let u32_at = |i: usize| Some(u32::from_le_bytes(data.get(i..i + 4)?.try_into().ok()?));
    let tag = u32_at(0)?;
    match tag {
        TAG_SYMLINK | TAG_MOUNT_POINT => {
            let names = if tag == TAG_SYMLINK { 20 } else { 16 };
            let relative = tag == TAG_SYMLINK && u32_at(16)? & 1 != 0;
            let (substitute, printed) = ((u16_at(8)?, u16_at(10)?), (u16_at(12)?, u16_at(14)?));
            let (at, len) = if relative || printed.1 == 0 {
                substitute
            } else {
                printed
            };
            let start = names + usize::from(at);
            let bytes = data.get(start..start + usize::from(len))?;
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            Some(String::from_utf16(&units).ok()?.replace('\\', "/"))
        }
        TAG_LX_SYMLINK => {
            // Its data: a version (2), then the target as UTF-8.
            let len = usize::from(u16_at(4)?);
            let target = data.get(12..8 + len)?;
            String::from_utf8(target.to_vec()).ok()
        }
        _ => None,
    }
}

/// What an `NTSTATUS` means where its Win32 error would say less.
#[allow(clippy::cast_possible_wrap)]
pub fn status_errno(status: i32) -> Option<Errno> {
    const fn s(v: u32) -> i32 {
        v as i32
    }
    Some(match status {
        x if x == s(0xC000_0103) => Errno::NotDir,
        x if x == s(0xC000_00BA) => Errno::IsDir,
        x if x == s(0xC000_0034) || x == s(0xC000_003A) || x == s(0xC000_0056) => Errno::NoEnt,
        x if x == s(0xC000_0035) => Errno::Exist,
        x if x == s(0xC000_0101) => Errno::NotEmpty,
        x if x == s(0xC000_0043) => Errno::Busy,
        x if x == s(0xC000_0033) => Errno::Inval,
        x if x == s(0xC000_0281) || x == s(0x8000_002D) => Errno::Loop,
        x if x == s(0xC000_004F) || x == s(0xC000_00BB) => Errno::NotSup,
        _ => return None,
    })
}

/// What a Win32 error means.
pub fn errno(e: u32) -> Errno {
    match e {
        2 | 3 | 303 => Errno::NoEnt,
        5 | 1920 => Errno::Access,
        6 => Errno::BadF,
        4 => Errno::MFile,
        17 => Errno::XDev,
        19 => Errno::RoFs,
        32 | 33 => Errno::Busy,
        39 | 112 => Errno::NoSpc,
        1 | 50 | 282 => Errno::NotSup,
        80 | 183 => Errno::Exist,
        87 | 123 | 161 | 4390 => Errno::Inval,
        145 => Errno::NotEmpty,
        206 => Errno::NameTooLong,
        267 => Errno::NotDir,
        1142 => Errno::MLink,
        1314 => Errno::Perm,
        681 | 1921 | 4395 => Errno::Loop,
        1460 => Errno::TimedOut,
        _ => Errno::Io,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_is_any_reparse_point_naming_another_and_nothing_else() {
        let reparse = ATTRIBUTE_REPARSE_POINT;
        assert_eq!(kind(reparse, TAG_SYMLINK), Kind::Link);
        assert_eq!(kind(reparse | ATTRIBUTE_DIRECTORY, TAG_SYMLINK), Kind::Link);
        assert_eq!(
            kind(reparse | ATTRIBUTE_DIRECTORY, TAG_MOUNT_POINT),
            Kind::Link
        );
        assert_eq!(kind(reparse, TAG_LX_SYMLINK), Kind::Link);
        assert_eq!(kind(reparse, TAG_AF_UNIX), Kind::Socket);
        assert_eq!(kind(reparse, TAG_LX_FIFO), Kind::Fifo);
        // OneDrive's placeholders (IO_REPARSE_TAG_CLOUD_*) are what they hold.
        assert_eq!(kind(reparse | ATTRIBUTE_DIRECTORY, 0x9000_101A), Kind::Dir);
        assert_eq!(kind(reparse, 0x9000_001A), Kind::File);
        assert_eq!(kind(0, TAG_SYMLINK), Kind::File);
    }

    #[test]
    fn a_mode_is_wsls_where_kept_and_the_kinds_otherwise() {
        assert_eq!(perm(Kind::File, 0, Some(lx_mode(Kind::File, 0o755))), 0o755);
        assert_eq!(perm(Kind::File, ATTRIBUTE_READONLY, None), 0o444);
        assert_eq!(perm(Kind::File, 0, None), 0o644);
        assert_eq!(perm(Kind::Dir, ATTRIBUTE_DIRECTORY, None), 0o755);
        assert_eq!(lx_mode(Kind::File, 0o640), 0o100_640);
        assert_eq!(lx_mode(Kind::Dir, 0o1777), 0o040_777);
        let ea = lxmod_ea(0o100_755);
        assert_eq!(&ea[..8], &[0, 0, 0, 0, 0, 6, 4, 0]);
        assert_eq!(&ea[8..15], b"$LXMOD\0");
        assert_eq!(ea[15..], 0o100_755u32.to_le_bytes());
    }

    #[test]
    fn times_go_both_ways_to_the_100_nanoseconds() {
        let at = Time {
            s: 1_700_000_000,
            ns: 123_456_700,
        };
        assert_eq!(time(ticks(at)), at);
        assert_eq!(time(EPOCH), Time { s: 0, ns: 0 });
        let before = Time { s: -1, ns: 500 };
        assert_eq!(time(ticks(before)), Time { s: -1, ns: 500 });
        assert_eq!(ticks(Time { s: -EPOCH, ns: 0 }), 1);
    }

    #[test]
    fn names_windows_tools_cannot_open_are_never_made() {
        for name in ["a.txt", ".gitignore", "console", "COM10", "lpt", "x..y"] {
            assert!(may_make(name), "{name}");
        }
        for name in [
            "CON", "con.d", "Aux.c", "nul", "COM1", "lpt9.log", "COM¹", "CONIN$", "a.", "a ",
            "a:b", "a\\b", "a*", "a?", "a|b", "a\"b", "a<b", "a\u{1}",
        ] {
            assert!(!may_make(name), "{name}");
        }
        assert!(lookable("CON"));
        assert!(!lookable("a:stream"));
    }

    /// Reparse data as `FSCTL_GET_REPARSE_POINT` gives it.
    fn reparse(tag: u32, flags: Option<u32>, substitute: &str, printed: &str) -> Vec<u8> {
        let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let (sub, print) = (wide(substitute), wide(printed));
        let mut names = sub.clone();
        names.extend(&print);
        let mut d = tag.to_le_bytes().to_vec();
        let len = names.len() + 8 + if flags.is_some() { 4 } else { 0 };
        d.extend((len as u16).to_le_bytes());
        d.extend([0, 0]);
        for v in [0, sub.len(), sub.len(), print.len()] {
            d.extend((v as u16).to_le_bytes());
        }
        if let Some(f) = flags {
            d.extend(f.to_le_bytes());
        }
        d.extend(names);
        d
    }

    #[test]
    fn a_links_target_is_read_as_the_env_writes_one() {
        let relative = reparse(TAG_SYMLINK, Some(1), "..\\lib\\a.so", "..\\lib\\a.so");
        assert_eq!(link_target(&relative).as_deref(), Some("../lib/a.so"));
        let absolute = reparse(TAG_SYMLINK, Some(0), "\\??\\C:\\Users\\u", "C:\\Users\\u");
        assert_eq!(link_target(&absolute).as_deref(), Some("C:/Users/u"));
        let junction = reparse(TAG_MOUNT_POINT, None, "\\??\\D:\\src", "D:\\src");
        assert_eq!(link_target(&junction).as_deref(), Some("D:/src"));
        let mut lx = TAG_LX_SYMLINK.to_le_bytes().to_vec();
        lx.extend(((4 + 6) as u16).to_le_bytes());
        lx.extend([0, 0]);
        lx.extend(2u32.to_le_bytes());
        lx.extend(b"../b/c");
        assert_eq!(link_target(&lx).as_deref(), Some("../b/c"));
        assert_eq!(link_target(&lx[..13]), None);
        assert_eq!(link_target(&0x9000_001Au32.to_le_bytes()), None);
    }

    #[test]
    fn errors_keep_what_the_env_tells_apart() {
        assert_eq!(errno(2), Errno::NoEnt);
        assert_eq!(errno(145), Errno::NotEmpty);
        assert_eq!(errno(32), Errno::Busy);
        assert_eq!(errno(4390), Errno::Inval);
        assert_eq!(status_errno(0xC000_0103u32 as i32), Some(Errno::NotDir));
        assert_eq!(status_errno(0xC000_0035u32 as i32), Some(Errno::Exist));
        assert_eq!(status_errno(0xC000_0001u32 as i32), None);
    }
}

//! The file server's system calls on macOS and Linux: each name reached from its folder's
//! descriptor (`openat` and its kin), never through a link.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::Path;

use shared::mount::{self, Access, Attr, Entry, Errno, FsStat, Kind, SetTime, Time};

/// An open folder.
pub struct Dir(OwnedFd);

/// A name in a folder, as this system takes it.
pub struct Name(CString);

/// How a file is opened, and opened again: never a truncate or a create.
#[derive(Clone, Copy)]
pub struct How {
    pub access: Access,
    pub append: bool,
}

/// A file made if it isn't there, or only if it isn't (`exclusive`).
#[derive(Clone, Copy)]
pub struct Make {
    pub perm: u32,
    pub exclusive: bool,
}

pub fn name(text: &str) -> Result<Name, Errno> {
    CString::new(text).map(Name).map_err(|_| Errno::Inval)
}

/// Whether a name may be made: any this system takes.
pub fn may_make(_name: &str) -> bool {
    true
}

impl Dir {
    pub fn root(path: &Path) -> std::io::Result<Dir> {
        let c = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: a valid C string; the result checked below.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a new, valid fd.
        Ok(Dir(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn try_clone(&self) -> Result<Dir, Errno> {
        self.0.try_clone().map(Dir).map_err(io_errno)
    }

    /// Folder `name` in this one, never through a link.
    pub fn dir(&self, name: &Name) -> Result<Dir, Errno> {
        open_at(self.raw(), &name.0, libc::O_RDONLY | libc::O_DIRECTORY, 0).map(Dir)
    }

    pub fn attr(&self) -> Result<Attr, Errno> {
        fstat(self.raw()).map(|st| attr_of(&st))
    }

    /// What `name` is: a link itself, never what it names.
    pub fn attr_at(&self, name: &Name) -> Result<Attr, Errno> {
        stat_at(self.raw(), &name.0).map(|st| attr_of(&st))
    }

    /// Each name here that is UTF-8, with what it is.
    pub fn entries(&self) -> Result<Vec<Entry>, Errno> {
        let mut out = Vec::new();
        for name in names_in(self.raw())? {
            let Ok(text) = name.to_str() else {
                continue;
            };
            if let Ok(st) = stat_at(self.raw(), &name) {
                out.push(Entry {
                    name: text.to_string(),
                    attr: attr_of(&st),
                });
            }
        }
        Ok(out)
    }

    /// File `name`, opened as `how` says, emptied when `truncate`, and made as `make` says.
    pub fn open(
        &self,
        name: &Name,
        how: How,
        truncate: bool,
        make: Option<Make>,
    ) -> Result<File, Errno> {
        let mut flags = access_flags(how.access);
        if how.append {
            flags |= libc::O_APPEND;
        }
        if truncate {
            flags |= libc::O_TRUNC;
        }
        let mut mode = 0;
        if let Some(make) = make {
            flags |= libc::O_CREAT;
            if make.exclusive {
                flags |= libc::O_EXCL;
            }
            mode = mode_t(make.perm);
        }
        open_at(self.raw(), &name.0, flags, mode).map(File::from)
    }

    pub fn set_perm_at(&self, name: &Name, perm: u32) -> Result<(), Errno> {
        chmod_at(self.raw(), &name.0, mode_t(perm))
    }

    pub fn set_perm(&self, perm: u32) -> Result<(), Errno> {
        // SAFETY: a valid fd.
        check(unsafe { libc::fchmod(self.raw(), mode_t(perm)) })
    }

    pub fn set_times_at(
        &self,
        name: &Name,
        atime: Option<SetTime>,
        mtime: Option<SetTime>,
    ) -> Result<(), Errno> {
        let times = [timespec(atime), timespec(mtime)];
        // SAFETY: a valid fd, C string and two timespecs.
        check(unsafe {
            libc::utimensat(
                self.raw(),
                name.0.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })
    }

    pub fn set_times(&self, atime: Option<SetTime>, mtime: Option<SetTime>) -> Result<(), Errno> {
        futimens(self.raw(), atime, mtime)
    }

    pub fn mkdir(&self, name: &Name, perm: u32) -> Result<(), Errno> {
        // SAFETY: a valid fd and C string.
        check(unsafe { libc::mkdirat(self.raw(), name.0.as_ptr(), mode_t(perm)) })
    }

    /// Remove `name`: a folder (empty) when `folder`, anything else otherwise.
    pub fn remove(&self, name: &Name, folder: bool) -> Result<(), Errno> {
        let flags = if folder { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: a valid fd and C string.
        check(unsafe { libc::unlinkat(self.raw(), name.0.as_ptr(), flags) })
    }

    pub fn rename(
        &self,
        from: &Name,
        to_dir: &Dir,
        to: &Name,
        noreplace: bool,
    ) -> Result<(), Errno> {
        let (a, b) = (self.raw(), to_dir.raw());
        let r = if noreplace {
            rename_noreplace(a, &from.0, b, &to.0)
        } else {
            // SAFETY: valid fds and C strings.
            unsafe { libc::renameat(a, from.0.as_ptr(), b, to.0.as_ptr()) }
        };
        check(r)
    }

    pub fn symlink(&self, name: &Name, target: &str) -> Result<(), Errno> {
        let target = CString::new(target).map_err(|_| Errno::Inval)?;
        // SAFETY: a valid fd and C strings.
        check(unsafe { libc::symlinkat(target.as_ptr(), self.raw(), name.0.as_ptr()) })
    }

    /// What link `name` says, up to one byte past [`mount::TARGET_MAX`].
    pub fn readlink(&self, name: &Name) -> Result<Vec<u8>, Errno> {
        let mut buf = vec![0u8; mount::TARGET_MAX + 1];
        // SAFETY: a valid fd and C string, into a buffer of its own length.
        let n = unsafe {
            libc::readlinkat(
                self.raw(),
                name.0.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let n = usize::try_from(n).map_err(|_| last_errno())?;
        buf.truncate(n);
        Ok(buf)
    }

    pub fn link(&self, from: &Name, to_dir: &Dir, to: &Name) -> Result<(), Errno> {
        // SAFETY: valid fds and C strings; flags 0 links a symlink itself, never its target.
        check(unsafe { libc::linkat(self.raw(), from.0.as_ptr(), to_dir.raw(), to.0.as_ptr(), 0) })
    }

    pub fn fs_stat(&self) -> Result<FsStat, Errno> {
        // SAFETY: a zeroed statvfs filled by the call.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: a valid fd.
        check(unsafe { libc::fstatvfs(self.raw(), &mut s) })?;
        Ok(fs_stat(&s))
    }
}

pub fn file_attr(f: &File) -> Result<Attr, Errno> {
    fstat(f.as_raw_fd()).map(|st| attr_of(&st))
}

/// What tells `f` from a file made later under its inode number, which a Linux disk hands
/// out again at once: the handle NFS would give it, its inode's generation in it. `None`
/// where the disk gives none.
#[cfg(target_os = "linux")]
pub fn identity(f: &File) -> Option<Vec<u8>> {
    /// `MAX_HANDLE_SZ`.
    const MAX: usize = 128;
    #[repr(C)]
    struct Handle {
        bytes: u32,
        kind: i32,
        data: [u8; MAX],
    }
    let mut h = Handle {
        bytes: MAX as u32,
        kind: 0,
        data: [0; MAX],
    };
    let mut mount: libc::c_int = 0;
    // SAFETY: a valid fd, an empty path with `AT_EMPTY_PATH`, a handle of `bytes` bytes.
    let r = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            f.as_raw_fd(),
            c"".as_ptr(),
            &raw mut h,
            &raw mut mount,
            libc::AT_EMPTY_PATH,
        )
    };
    if r != 0 {
        return None;
    }
    let mut id = h.kind.to_ne_bytes().to_vec();
    id.extend_from_slice(&h.data[..(h.bytes as usize).min(MAX)]);
    Some(id)
}

/// APFS never hands an inode number out again.
#[cfg(not(target_os = "linux"))]
pub fn identity(_f: &File) -> Option<Vec<u8>> {
    None
}

pub fn set_file_perm(f: &File, perm: u32) -> Result<(), Errno> {
    // SAFETY: a valid fd.
    check(unsafe { libc::fchmod(f.as_raw_fd(), mode_t(perm)) })
}

pub fn set_file_times(
    f: &File,
    atime: Option<SetTime>,
    mtime: Option<SetTime>,
) -> Result<(), Errno> {
    futimens(f.as_raw_fd(), atime, mtime)
}

pub fn sync(f: &File) -> Result<(), Errno> {
    f.sync_all().map_err(io_errno)
}

pub fn read_at(f: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    f.read_at(buf, offset)
}

pub fn write_all_at(f: &File, data: &[u8], offset: u64) -> std::io::Result<()> {
    f.write_all_at(data, offset)
}

pub fn io_errno(e: std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::Io, from_os)
}

fn futimens(fd: RawFd, atime: Option<SetTime>, mtime: Option<SetTime>) -> Result<(), Errno> {
    let times = [timespec(atime), timespec(mtime)];
    // SAFETY: a valid fd and two timespecs.
    check(unsafe { libc::futimens(fd, times.as_ptr()) })
}

fn last_errno() -> Errno {
    io_errno(std::io::Error::last_os_error())
}

/// The error a call returning `r` ended with, if it did.
fn check(r: libc::c_int) -> Result<(), Errno> {
    if r < 0 { Err(last_errno()) } else { Ok(()) }
}

/// This system's error number, by name.
fn from_os(n: i32) -> Errno {
    match n {
        libc::EPERM => Errno::Perm,
        libc::ENOENT => Errno::NoEnt,
        libc::EBADF => Errno::BadF,
        libc::EACCES => Errno::Access,
        libc::EBUSY => Errno::Busy,
        libc::EEXIST => Errno::Exist,
        libc::EXDEV => Errno::XDev,
        libc::ENOTDIR => Errno::NotDir,
        libc::EISDIR => Errno::IsDir,
        libc::EINVAL => Errno::Inval,
        libc::EMFILE | libc::ENFILE => Errno::MFile,
        libc::ETXTBSY => Errno::TxtBsy,
        libc::EFBIG => Errno::FBig,
        libc::ENOSPC => Errno::NoSpc,
        libc::EROFS => Errno::RoFs,
        libc::EMLINK => Errno::MLink,
        libc::ENAMETOOLONG => Errno::NameTooLong,
        libc::ENOTEMPTY => Errno::NotEmpty,
        libc::ELOOP => Errno::Loop,
        libc::ENXIO => Errno::NxIo,
        libc::EOVERFLOW => Errno::Overflow,
        libc::EDQUOT => Errno::DQuot,
        libc::EAGAIN => Errno::Again,
        libc::ESTALE => Errno::Stale,
        libc::ETIMEDOUT => Errno::TimedOut,
        n if n == libc::ENOTSUP || n == libc::EOPNOTSUPP => Errno::NotSup,
        _ => Errno::Io,
    }
}

/// `name` in `dir`, opened without following a link, and never blocking on a FIFO or a device.
fn open_at(
    dir: RawFd,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<OwnedFd, Errno> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: a valid fd and C string; the result checked below.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, libc::c_uint::from(mode)) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a new, valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn stat_at(dir: RawFd, name: &CStr) -> Result<libc::stat, Errno> {
    // SAFETY: a zeroed stat filled by the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd, C string and stat.
    check(unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

fn fstat(fd: RawFd) -> Result<libc::stat, Errno> {
    // SAFETY: as above.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd and stat.
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

/// The names in folder `dir`, but `.` and `..`.
fn names_in(dir: RawFd) -> Result<Vec<CString>, Errno> {
    // SAFETY: duplicating a valid fd; `fdopendir` takes the copy and `closedir` closes it.
    let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(last_errno());
    }
    // SAFETY: a valid fd of a folder.
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = last_errno();
        // SAFETY: the copy, not taken.
        unsafe { libc::close(dup) };
        return Err(e);
    }
    // SAFETY: an open DIR; the copy shares the folder's offset, so it starts at the top.
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    loop {
        // SAFETY: an open DIR; each entry is read before the next call.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` holds a NUL-terminated name.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            out.push(name.to_owned());
        }
    }
    // SAFETY: an open DIR, closed once.
    unsafe { libc::closedir(d) };
    Ok(out)
}

/// Change `name`'s permission bits, never through a link.
#[cfg(target_os = "macos")]
fn chmod_at(dir: RawFd, name: &CStr, mode: libc::mode_t) -> Result<(), Errno> {
    // SAFETY: a valid fd and C string.
    check(unsafe { libc::fchmodat(dir, name.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) })
}

/// Change `name`'s permission bits, never through a link: Linux's `fchmodat` has no flag for
/// that, so it goes through the descriptor of what the name is now.
#[cfg(not(target_os = "macos"))]
fn chmod_at(dir: RawFd, name: &CStr, mode: libc::mode_t) -> Result<(), Errno> {
    let fd = open_path(dir, name)?;
    if kind_of(&fstat(fd.as_raw_fd())?) == Kind::Link {
        return Err(Errno::NotSup);
    }
    let proc =
        CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|_| Errno::Inval)?;
    // SAFETY: a valid C string naming the descriptor above.
    check(unsafe { libc::fchmodat(libc::AT_FDCWD, proc.as_ptr(), mode, 0) })
}

#[cfg(not(target_os = "macos"))]
fn open_path(dir: RawFd, name: &CStr) -> Result<OwnedFd, Errno> {
    // SAFETY: a valid fd and C string; the result checked below.
    let fd = unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a new, valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "macos")]
fn rename_noreplace(a: RawFd, from: &CStr, b: RawFd, to: &CStr) -> libc::c_int {
    // SAFETY: valid fds and C strings.
    unsafe { libc::renameatx_np(a, from.as_ptr(), b, to.as_ptr(), libc::RENAME_EXCL) }
}

#[cfg(not(target_os = "macos"))]
fn rename_noreplace(a: RawFd, from: &CStr, b: RawFd, to: &CStr) -> libc::c_int {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    // SAFETY: valid fds and C strings; the syscall, as the C library may not wrap it.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            a,
            from.as_ptr(),
            b,
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    libc::c_int::try_from(r).unwrap_or(-1)
}

fn access_flags(access: Access) -> libc::c_int {
    match access {
        Access::Read => libc::O_RDONLY,
        Access::Write => libc::O_WRONLY,
        Access::ReadWrite => libc::O_RDWR,
    }
}

/// Permission bits as this system takes them.
#[allow(clippy::cast_possible_truncation, clippy::unnecessary_cast)]
fn mode_t(perm: u32) -> libc::mode_t {
    (perm & 0o7777) as libc::mode_t
}

fn timespec(t: Option<SetTime>) -> libc::timespec {
    let (tv_sec, tv_nsec) = match t {
        None => (0, libc::UTIME_OMIT),
        Some(SetTime::Now) => (0, libc::UTIME_NOW),
        Some(SetTime::At(t)) => (t.s, libc::c_long::from(t.ns.min(999_999_999))),
    };
    libc::timespec { tv_sec, tv_nsec }
}

// `mode_t` is `u32` on Linux, `u16` on macOS.
#[allow(clippy::useless_conversion)]
fn kind_of(st: &libc::stat) -> Kind {
    let fmt = u32::from(st.st_mode) & u32::from(libc::S_IFMT);
    match fmt {
        f if f == u32::from(libc::S_IFREG) => Kind::File,
        f if f == u32::from(libc::S_IFDIR) => Kind::Dir,
        f if f == u32::from(libc::S_IFLNK) => Kind::Link,
        f if f == u32::from(libc::S_IFIFO) => Kind::Fifo,
        f if f == u32::from(libc::S_IFSOCK) => Kind::Socket,
        _ => Kind::Other,
    }
}

/// What `st` says, the stream's way. The fields' types differ between systems.
#[allow(
    clippy::unnecessary_cast,
    clippy::cast_possible_truncation,
    clippy::useless_conversion
)]
fn attr_of(st: &libc::stat) -> Attr {
    let time = |s: libc::time_t, ns: libc::c_long| Time {
        s: s as i64,
        ns: u32::try_from(ns).unwrap_or(0),
    };
    Attr {
        ino: st.st_ino as u64,
        kind: kind_of(st),
        perm: u32::from(st.st_mode) & 0o7777,
        size: u64::try_from(st.st_size).unwrap_or(0),
        blocks: u64::try_from(st.st_blocks).unwrap_or(0),
        nlink: st.st_nlink as u32,
        atime: time(st.st_atime, st.st_atime_nsec),
        mtime: time(st.st_mtime, st.st_mtime_nsec),
        ctime: time(st.st_ctime, st.st_ctime_nsec),
    }
}

#[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
fn fs_stat(s: &libc::statvfs) -> FsStat {
    FsStat {
        blocks: s.f_blocks as u64,
        bfree: s.f_bfree as u64,
        bavail: s.f_bavail as u64,
        files: s.f_files as u64,
        ffree: s.f_ffree as u64,
        bsize: s.f_bsize as u32,
        frsize: s.f_frsize as u32,
        namelen: s.f_namemax as u32,
    }
}

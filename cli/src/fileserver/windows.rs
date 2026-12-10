//! The file server's system calls on Windows. Each name is opened relative to its folder's
//! handle (`NtCreateFile` with a root directory, as `openat`), never through a reparse point
//! (`FILE_OPEN_REPARSE_POINT`: links, junctions and WSL's links alike), shared for deletion;
//! removal and rename take POSIX semantics, so the env can remove or replace an open file.
//! Modes live in WSL's `$LXMOD` extended attribute, inode numbers are file IDs, and a link
//! made in the env is refused (`EPERM`), as git on Windows expects (`core.symlinks`).

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use shared::mount::{Access, Attr, Entry, Errno, FsStat, Kind, SetTime};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_INFORMATION_CLASS, FILE_LINK_INFORMATION,
    FILE_LINK_POSIX_SEMANTICS, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_STAT_INFORMATION, FILE_STAT_LX_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileFsFullSizeInformation, FileLinkInformation,
    FileLinkInformationEx, FileRenameInformation, FileRenameInformationEx, FileStatInformation,
    FileStatLxInformation, LX_FILE_METADATA_HAS_MODE, NtCreateFile, NtQueryInformationFile,
    NtQueryVolumeInformationFile, NtSetEaFile, NtSetInformationFile,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_BOTH_DIR_INFO,
    FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_EA,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING, ReOpenFile, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use super::ntfs;

/// An open folder.
pub struct Dir(OwnedHandle);

/// A name in a folder, as Windows takes it.
pub struct Name(Vec<u16>);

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

/// A name to look up: one holding a character no Windows name holds is never there.
pub fn name(text: &str) -> Result<Name, Errno> {
    if !ntfs::lookable(text) {
        return Err(Errno::NoEnt);
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.len() > 255 {
        return Err(Errno::NameTooLong);
    }
    Ok(Name(units))
}

/// Whether a name may be made: one Windows' own tools can open.
pub fn may_make(name: &str) -> bool {
    ntfs::may_make(name)
}

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// What a folder is opened with: to list it, walk it, and read what it is.
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | FILE_READ_EA;

/// What reading a file's attributes takes (its mode is an extended attribute).
const STAT_ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_READ_EA;

/// `NT_SUCCESS`, or the error it means.
fn nt(status: NTSTATUS) -> Result<(), Errno> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: takes a value, can't fail.
    Err(ntfs::status_errno(status)
        .unwrap_or_else(|| ntfs::errno(unsafe { RtlNtStatusToDosError(status) })))
}

fn last_error() -> u32 {
    // SAFETY: takes nothing, can't fail.
    unsafe { GetLastError() }
}

/// A Win32 call's result: what it returned, or the error it left.
fn win(ok: i32) -> Result<(), Errno> {
    if ok != 0 {
        Ok(())
    } else {
        Err(ntfs::errno(last_error()))
    }
}

/// Name `name` in folder `dir`, opened with `access` as `disposition` and `options` say,
/// never through a reparse point; and whether it was made.
fn open_at(
    dir: HANDLE,
    name: &[u16],
    access: u32,
    disposition: u32,
    options: u32,
) -> Result<(OwnedHandle, bool), Errno> {
    let bytes = u16::try_from(name.len() * 2).map_err(|_| Errno::NameTooLong)?;
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir,
        ObjectName: &raw const object,
        // Case as the folder takes it: a folder WSL made case-sensitive keeps its own.
        Attributes: 0,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: zeroed, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle, name and attributes; the result checked below.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access | SYNCHRONIZE,
            &raw const attributes,
            &raw mut io,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    nt(status)?;
    /// What `IO_STATUS_BLOCK.Information` says of a file the call made.
    const FILE_CREATED: usize = 2;
    // SAFETY: a new, valid handle.
    Ok((
        unsafe { OwnedHandle::from_raw_handle(handle) },
        io.Information == FILE_CREATED,
    ))
}

/// Folder `dir` itself, opened again with `access`: `ReOpenFile` refuses a folder.
fn dir_again(dir: HANDLE, access: u32) -> Result<OwnedHandle, Errno> {
    // An empty name relative to a handle names what it is open on.
    open_at(dir, &[], access, FILE_OPEN, FILE_DIRECTORY_FILE).map(|(h, _)| h)
}

/// Set `class`'s `info` on `h` the NT way: `SetFileInformationByHandle` refuses a name
/// relative to a folder's handle.
fn set_nt(h: HANDLE, class: FILE_INFORMATION_CLASS, info: &[u64], len: u32) -> Result<(), Errno> {
    // SAFETY: zeroed, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and a buffer of at least `len` bytes.
    nt(unsafe { NtSetInformationFile(h, &raw mut io, info.as_ptr().cast(), len, class) })
}

/// What the object behind `h` is opened again with `access`.
fn again(h: HANDLE, access: u32) -> Result<OwnedHandle, Errno> {
    // SAFETY: a valid handle; the result checked below.
    let new = unsafe {
        ReOpenFile(
            h,
            access | SYNCHRONIZE,
            SHARE_ALL,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if new == INVALID_HANDLE_VALUE {
        return Err(ntfs::errno(last_error()));
    }
    // SAFETY: a new, valid handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(new) })
}

fn raw(h: &impl AsRawHandle) -> HANDLE {
    h.as_raw_handle()
}

/// What the file behind `h` is: WSL's metadata and all where the disk keeps it.
fn stat(h: HANDLE) -> Result<Attr, Errno> {
    // SAFETY: zeroed, filled by the call.
    let mut lx: FILE_STAT_LX_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and a buffer of its own size.
    let status = unsafe {
        NtQueryInformationFile(
            h,
            &raw mut io,
            (&raw mut lx).cast(),
            size_of::<FILE_STAT_LX_INFORMATION>() as u32,
            FileStatLxInformation,
        )
    };
    if status >= 0 {
        return Ok(ntfs::attr(&ntfs::Stat {
            id: lx.FileId,
            attributes: lx.FileAttributes,
            tag: lx.ReparseTag,
            size: lx.EndOfFile,
            allocated: lx.AllocationSize,
            links: lx.NumberOfLinks,
            atime: lx.LastAccessTime,
            mtime: lx.LastWriteTime,
            ctime: lx.ChangeTime,
            lx_mode: (lx.LxFlags & LX_FILE_METADATA_HAS_MODE != 0).then_some(lx.LxMode),
        }));
    }
    // A disk without WSL's metadata (FAT, a share): modes as Windows shows them.
    // SAFETY: zeroed, filled by the call.
    let mut st: FILE_STAT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and a buffer of its own size.
    nt(unsafe {
        NtQueryInformationFile(
            h,
            &raw mut io,
            (&raw mut st).cast(),
            size_of::<FILE_STAT_INFORMATION>() as u32,
            FileStatInformation,
        )
    })?;
    Ok(ntfs::attr(&ntfs::Stat {
        id: st.FileId,
        attributes: st.FileAttributes,
        tag: st.ReparseTag,
        size: st.EndOfFile,
        allocated: st.AllocationSize,
        links: st.NumberOfLinks,
        atime: st.LastAccessTime,
        mtime: st.LastWriteTime,
        ctime: st.ChangeTime,
        lx_mode: None,
    }))
}

/// Keep `perm` as the mode of the `kind` behind `h`.
fn set_lxmod(h: HANDLE, kind: Kind, perm: u32) -> Result<(), Errno> {
    let ea = ntfs::lxmod_ea(ntfs::lx_mode(kind, perm));
    // The call takes the attribute aligned to 4 bytes.
    let mut aligned = vec![0u32; ea.len().div_ceil(4)];
    // SAFETY: `aligned` holds at least `ea.len()` bytes.
    unsafe { std::ptr::copy_nonoverlapping(ea.as_ptr(), aligned.as_mut_ptr().cast(), ea.len()) };
    // SAFETY: zeroed, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and attribute.
    nt(unsafe { NtSetEaFile(h, &raw mut io, aligned.as_ptr().cast(), ea.len() as u32) })
}

/// Keep `perm` for a file just made, unless it is the mode it shows anyway; a disk that keeps
/// no extended attributes (FAT) leaves it at that.
fn made_with(h: HANDLE, kind: Kind, perm: u32) -> Result<(), Errno> {
    if perm == ntfs::default_perm(kind) {
        return Ok(());
    }
    match set_lxmod(h, kind, perm) {
        Err(Errno::NotSup) => Ok(()),
        r => r,
    }
}

fn set_times(h: HANDLE, atime: Option<SetTime>, mtime: Option<SetTime>) -> Result<(), Errno> {
    let ticks = |t: Option<SetTime>| match t {
        None => 0,
        Some(SetTime::Now) => {
            // SAFETY: zeroed, filled by the call.
            let mut now = unsafe { std::mem::zeroed() };
            // SAFETY: a valid FILETIME.
            unsafe { GetSystemTimePreciseAsFileTime(&raw mut now) };
            (i64::from(now.dwHighDateTime) << 32) | i64::from(now.dwLowDateTime)
        }
        Some(SetTime::At(t)) => ntfs::ticks(t),
    };
    // 0 leaves a time, and the attributes, as they are.
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: ticks(atime),
        LastWriteTime: ticks(mtime),
        ChangeTime: 0,
        FileAttributes: 0,
    };
    // SAFETY: a valid handle and a buffer of its own size.
    win(unsafe {
        SetFileInformationByHandle(
            h,
            FileBasicInfo,
            (&raw const info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    })
}

/// Set what `class` says on `h`; where the disk doesn't take it (a POSIX semantic on FAT),
/// `fallback`'s instead.
fn set_info(
    h: HANDLE,
    (class, info): (FILE_INFO_BY_HANDLE_CLASS, &[u64]),
    fallback: Option<(FILE_INFO_BY_HANDLE_CLASS, &[u64])>,
    len: u32,
) -> Result<(), Errno> {
    // SAFETY: a valid handle and a buffer of at least `len` bytes.
    let set = |class, info: &[u64]| unsafe {
        SetFileInformationByHandle(h, class, info.as_ptr().cast(), len)
    };
    if set(class, info) != 0 {
        return Ok(());
    }
    let e = last_error();
    match fallback {
        Some((class, info)) if e == ERROR_INVALID_PARAMETER || e == ERROR_NOT_SUPPORTED => {
            win(set(class, info))
        }
        _ => Err(ntfs::errno(e)),
    }
}

/// A `FILE_RENAME_INFO` (or `FILE_LINK_INFORMATION`, its twin) naming `name` in folder
/// `root`, with `flags` (or `replace`, as the call without `Ex` takes it).
fn named_info(flags: Option<u32>, replace: bool, root: HANDLE, name: &[u16]) -> Vec<u64> {
    let size = size_of::<FILE_RENAME_INFO>() + name.len() * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `buf` is zeroed, aligned and large enough for the header and the name.
    unsafe {
        match flags {
            Some(f) => (*info).Anonymous.Flags = f,
            None => (*info).Anonymous.ReplaceIfExists = replace,
        }
        (*info).RootDirectory = root;
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    buf
}

impl Dir {
    pub fn root(path: &Path) -> std::io::Result<Dir> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: a NUL-terminated path; the result checked below.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DIR_ACCESS | SYNCHRONIZE,
                SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a new, valid handle.
        let dir = Dir(unsafe { OwnedHandle::from_raw_handle(h) });
        match dir.attr() {
            Ok(a) if a.kind == Kind::Dir => Ok(dir),
            _ => Err(std::io::Error::other("not a folder")),
        }
    }

    pub fn try_clone(&self) -> Result<Dir, Errno> {
        self.0.try_clone().map(Dir).map_err(io_errno)
    }

    /// Folder `name` in this one: a link to one is no folder.
    pub fn dir(&self, name: &Name) -> Result<Dir, Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &name.0,
            DIR_ACCESS,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )?;
        if stat(raw(&h))?.kind != Kind::Dir {
            return Err(Errno::NotDir);
        }
        Ok(Dir(h))
    }

    pub fn attr(&self) -> Result<Attr, Errno> {
        stat(raw(&self.0))
    }

    /// What `name` is: a link itself, never what it names.
    pub fn attr_at(&self, name: &Name) -> Result<Attr, Errno> {
        let (h, _) = open_at(raw(&self.0), &name.0, STAT_ACCESS, FILE_OPEN, 0)?;
        stat(raw(&h))
    }

    /// Each name here, with what it is: as the listing says, but for a file with extended
    /// attributes, which may hold its mode, asked of the file itself.
    pub fn entries(&self) -> Result<Vec<Entry>, Errno> {
        let mut buf = vec![0u64; 8192];
        let len = (buf.len() * 8) as u32;
        let mut class = FileIdBothDirectoryRestartInfo;
        let mut out = Vec::new();
        loop {
            // SAFETY: a valid handle and a buffer of `len` bytes.
            let ok = unsafe {
                GetFileInformationByHandleEx(raw(&self.0), class, buf.as_mut_ptr().cast(), len)
            };
            if ok == 0 {
                let e = last_error();
                if e == ERROR_NO_MORE_FILES {
                    return Ok(out);
                }
                return Err(ntfs::errno(e));
            }
            class = FileIdBothDirectoryInfo;
            let base = buf.as_ptr().cast::<u8>();
            let mut at = 0usize;
            loop {
                // SAFETY: the call filled the buffer with entries, each `NextEntryOffset`
                // bytes on from the one before, the last with none.
                let e = unsafe { &*base.add(at).cast::<FILE_ID_BOTH_DIR_INFO>() };
                // SAFETY: the entry's name, `FileNameLength` bytes from `FileName`.
                let units = unsafe {
                    std::slice::from_raw_parts(
                        (&raw const e.FileName).cast::<u16>(),
                        e.FileNameLength as usize / 2,
                    )
                };
                if let Ok(name) = String::from_utf16(units)
                    && name != "."
                    && name != ".."
                {
                    let reparse = e.FileAttributes & ntfs::ATTRIBUTE_REPARSE_POINT != 0;
                    let own = (!reparse && e.EaSize > 0)
                        .then(|| self.attr_at(&Name(units.to_vec())).ok())
                        .flatten();
                    let attr = own.unwrap_or_else(|| {
                        ntfs::attr(&ntfs::Stat {
                            id: e.FileId,
                            attributes: e.FileAttributes,
                            // A reparse point's entry holds its tag where the size of its
                            // extended attributes would be.
                            tag: if reparse { e.EaSize } else { 0 },
                            size: e.EndOfFile,
                            allocated: e.AllocationSize,
                            links: 1,
                            atime: e.LastAccessTime,
                            mtime: e.LastWriteTime,
                            ctime: e.ChangeTime,
                            lx_mode: None,
                        })
                    });
                    out.push(Entry { name, attr });
                }
                if e.NextEntryOffset == 0 {
                    break;
                }
                at += e.NextEntryOffset as usize;
            }
        }
    }

    /// File `name`, opened as `how` says, emptied when `truncate`, and made as `make` says.
    /// A link, or anything but a file, is never opened for its contents.
    pub fn open(
        &self,
        name: &Name,
        how: How,
        truncate: bool,
        make: Option<Make>,
    ) -> Result<File, Errno> {
        let write = if how.append {
            FILE_GENERIC_WRITE & !FILE_WRITE_DATA
        } else {
            FILE_GENERIC_WRITE
        };
        let mut access = STAT_ACCESS
            | match how.access {
                Access::Read => FILE_GENERIC_READ,
                Access::Write => write,
                Access::ReadWrite => FILE_GENERIC_READ | write,
            };
        let disposition = match make {
            None => FILE_OPEN,
            Some(m) if m.exclusive => FILE_CREATE,
            Some(_) => FILE_OPEN_IF,
        };
        if make.is_some() {
            access |= FILE_WRITE_EA;
        }
        let (h, made) = open_at(
            raw(&self.0),
            &name.0,
            access,
            disposition,
            FILE_NON_DIRECTORY_FILE,
        )?;
        match stat(raw(&h))?.kind {
            Kind::File => {}
            Kind::Link => return Err(Errno::Loop),
            _ => return Err(Errno::Access),
        }
        if made && let Some(m) = make {
            made_with(raw(&h), Kind::File, m.perm)?;
        }
        if truncate && !made {
            File::from(again(raw(&h), FILE_WRITE_DATA)?)
                .set_len(0)
                .map_err(io_errno)?;
        }
        Ok(File::from(h))
    }

    pub fn set_perm_at(&self, name: &Name, perm: u32) -> Result<(), Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &name.0,
            STAT_ACCESS | FILE_WRITE_EA,
            FILE_OPEN,
            0,
        )?;
        match stat(raw(&h))?.kind {
            Kind::Link => Err(Errno::NotSup),
            kind => set_lxmod(raw(&h), kind, perm),
        }
    }

    pub fn set_perm(&self, perm: u32) -> Result<(), Errno> {
        let h = dir_again(raw(&self.0), STAT_ACCESS | FILE_WRITE_EA)?;
        set_lxmod(raw(&h), Kind::Dir, perm)
    }

    pub fn set_times_at(
        &self,
        name: &Name,
        atime: Option<SetTime>,
        mtime: Option<SetTime>,
    ) -> Result<(), Errno> {
        let (h, _) = open_at(raw(&self.0), &name.0, FILE_WRITE_ATTRIBUTES, FILE_OPEN, 0)?;
        set_times(raw(&h), atime, mtime)
    }

    pub fn set_times(&self, atime: Option<SetTime>, mtime: Option<SetTime>) -> Result<(), Errno> {
        let h = dir_again(raw(&self.0), FILE_WRITE_ATTRIBUTES)?;
        set_times(raw(&h), atime, mtime)
    }

    pub fn mkdir(&self, name: &Name, perm: u32) -> Result<(), Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &name.0,
            FILE_LIST_DIRECTORY | STAT_ACCESS | FILE_WRITE_EA,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
        )?;
        made_with(raw(&h), Kind::Dir, perm)
    }

    /// Remove `name`: a folder (empty) when `folder`, anything else otherwise.
    pub fn remove(&self, name: &Name, folder: bool) -> Result<(), Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &name.0,
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_OPEN,
            0,
        )?;
        match (folder, stat(raw(&h))?.kind) {
            (true, kind) if kind != Kind::Dir => return Err(Errno::NotDir),
            (false, Kind::Dir) => return Err(Errno::IsDir),
            _ => {}
        }
        let posix = [u64::from(
            FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        )];
        let plain = [1u64];
        let len =
            size_of::<FILE_DISPOSITION_INFO_EX>().max(size_of::<FILE_DISPOSITION_INFO>()) as u32;
        set_info(
            raw(&h),
            (FileDispositionInfoEx, &posix),
            Some((FileDispositionInfo, &plain)),
            len,
        )
    }

    pub fn rename(
        &self,
        from: &Name,
        to_dir: &Dir,
        to: &Name,
        noreplace: bool,
    ) -> Result<(), Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &from.0,
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_OPEN,
            0,
        )?;
        let mut flags = FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        if !noreplace {
            flags |= FILE_RENAME_REPLACE_IF_EXISTS;
        }
        let root = raw(&to_dir.0);
        let len = (size_of::<FILE_RENAME_INFO>() + to.0.len() * 2) as u32;
        let posix = named_info(Some(flags), false, root, &to.0);
        match set_nt(raw(&h), FileRenameInformationEx, &posix, len) {
            // A disk without POSIX semantics (FAT).
            Err(Errno::Inval | Errno::NotSup) => {
                let plain = named_info(None, !noreplace, root, &to.0);
                set_nt(raw(&h), FileRenameInformation, &plain, len)
            }
            r => r,
        }
    }

    /// Links made here would need a privilege, or Developer Mode, and a path walked through
    /// links to make: none are.
    pub fn symlink(&self, _name: &Name, _target: &str) -> Result<(), Errno> {
        Err(Errno::Perm)
    }

    /// What link `name` says.
    pub fn readlink(&self, name: &Name) -> Result<Vec<u8>, Errno> {
        let (h, _) = open_at(raw(&self.0), &name.0, FILE_READ_ATTRIBUTES, FILE_OPEN, 0)?;
        /// `MAXIMUM_REPARSE_DATA_BUFFER_SIZE`.
        const REPARSE_MAX: usize = 16 * 1024;
        let mut buf = vec![0u8; REPARSE_MAX];
        let mut got = 0u32;
        // SAFETY: a valid handle, and a buffer of its own length.
        win(unsafe {
            DeviceIoControl(
                raw(&h),
                FSCTL_GET_REPARSE_POINT,
                std::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                REPARSE_MAX as u32,
                &raw mut got,
                std::ptr::null_mut(),
            )
        })?;
        buf.truncate(got as usize);
        ntfs::link_target(&buf)
            .map(String::into_bytes)
            .ok_or(Errno::Inval)
    }

    pub fn link(&self, from: &Name, to_dir: &Dir, to: &Name) -> Result<(), Errno> {
        let (h, _) = open_at(
            raw(&self.0),
            &from.0,
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
        )?;
        let root = raw(&to_dir.0);
        let len = (size_of::<FILE_LINK_INFORMATION>() + to.0.len() * 2) as u32;
        let set = |class, info: &[u64]| set_nt(raw(&h), class, info, len);
        match set(
            FileLinkInformationEx,
            &named_info(Some(FILE_LINK_POSIX_SEMANTICS), false, root, &to.0),
        ) {
            Err(Errno::Inval | Errno::NotSup) => {
                set(FileLinkInformation, &named_info(None, false, root, &to.0))
            }
            r => r,
        }
    }

    pub fn fs_stat(&self) -> Result<FsStat, Errno> {
        // SAFETY: zeroed, filled by the call.
        let mut fs: FILE_FS_FULL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: a valid handle and a buffer of its own size.
        nt(unsafe {
            NtQueryVolumeInformationFile(
                raw(&self.0),
                &raw mut io,
                (&raw mut fs).cast(),
                size_of::<FILE_FS_FULL_SIZE_INFORMATION>() as u32,
                FileFsFullSizeInformation,
            )
        })?;
        let units = |n: i64| u64::try_from(n).unwrap_or(0);
        let unit = fs
            .SectorsPerAllocationUnit
            .saturating_mul(fs.BytesPerSector);
        // NTFS has no count of files: as many as fit.
        let files = 1 << 32;
        Ok(FsStat {
            blocks: units(fs.TotalAllocationUnits),
            bfree: units(fs.ActualAvailableAllocationUnits),
            bavail: units(fs.CallerAvailableAllocationUnits),
            files,
            ffree: files,
            bsize: unit,
            frsize: unit,
            namelen: 255,
        })
    }
}

pub fn file_attr(f: &File) -> Result<Attr, Errno> {
    stat(raw(f))
}

/// A file ID holds its record's sequence number, so `ino` alone tells a reused record apart.
pub fn identity(_f: &File) -> Option<Vec<u8>> {
    None
}

pub fn set_file_perm(f: &File, perm: u32) -> Result<(), Errno> {
    let h = again(raw(f), STAT_ACCESS | FILE_WRITE_EA)?;
    set_lxmod(raw(&h), Kind::File, perm)
}

pub fn set_file_times(
    f: &File,
    atime: Option<SetTime>,
    mtime: Option<SetTime>,
) -> Result<(), Errno> {
    let h = again(raw(f), FILE_WRITE_ATTRIBUTES)?;
    set_times(raw(&h), atime, mtime)
}

/// A file opened only to read has nothing of its own to flush.
pub fn sync(f: &File) -> Result<(), Errno> {
    match f.sync_all() {
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => Ok(()),
        r => r.map_err(io_errno),
    }
}

pub fn read_at(f: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    f.seek_read(buf, offset)
}

pub fn write_all_at(f: &File, mut data: &[u8], mut offset: u64) -> std::io::Result<()> {
    while !data.is_empty() {
        match f.seek_write(data, offset) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[allow(clippy::cast_sign_loss)]
pub fn io_errno(e: std::io::Error) -> Errno {
    e.raw_os_error()
        .map_or(Errno::Io, |n| ntfs::errno(n as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_no_windows_file_holds_is_never_there() {
        assert!(matches!(name("a:stream"), Err(Errno::NoEnt)));
        assert!(matches!(name("a\\..\\b"), Err(Errno::NoEnt)));
        assert!(matches!(name(&"x".repeat(256)), Err(Errno::NameTooLong)));
        assert!(name("CON").is_ok());
        assert!(!may_make("CON"));
    }
}

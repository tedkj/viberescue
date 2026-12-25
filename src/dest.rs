//! Everything VibeRescue does to the destination goes through `Dest`: the real one, and in the
//! tests the same with faults (a read-back that does not match, a disk that fills up mid-file, a
//! share that drops, a file system that refuses a name, a FAT32 volume).
//!
//! Parts are created new (`CREATE_NEW`) from verbatim paths with `FILE_FLAG_NO_BUFFERING |
//! FILE_FLAG_WRITE_THROUGH`, written in 64 KiB-aligned chunks (the last one padded to the sector,
//! then the end of file set exactly), read back unbuffered through the same handle, and renamed
//! through the handle to their name (never over an existing one), with their times and the
//! read-only and hidden attributes set last, through the handle, so closing it changes nothing.

use crate::win::{self, Handle};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;

/// Error codes that mean the destination itself went away (a share that dropped, a disk pulled).
pub fn dest_gone_code(code: u32) -> bool {
    crate::source::disk_gone_code(code) || matches!(code, ERROR_NETNAME_DELETED | ERROR_BAD_NETPATH | ERROR_NETWORK_UNREACHABLE | ERROR_UNEXP_NET_ERR | ERROR_BAD_NET_NAME | ERROR_SEM_TIMEOUT | ERROR_CONNECTION_ABORTED | ERROR_NO_NET_OR_BAD_PATH | ERROR_HOST_UNREACHABLE | ERROR_DEV_NOT_EXIST)
}

pub fn dest_full_code(code: u32) -> bool {
    matches!(code, ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL)
}

pub trait Dest: Send + Sync {
    /// Make the folder and every missing parent.
    fn mkdirs(&self, dir: &[u16]) -> Result<(), u32>;
    /// Make the one folder (its parent must be there: ERROR_PATH_NOT_FOUND otherwise); a folder
    /// already there is fine, a file of that name is not.
    fn mkdir(&self, dir: &[u16]) -> Result<(), u32>;
    /// A new part (fails when the name is taken). `sparse`: holes stay holes.
    fn create(&self, path: &[u16], sparse: bool) -> Result<Box<dyn Part>, u32>;
    /// A part of this job's found in place (crash-resume, pass 2).
    fn open(&self, path: &[u16]) -> Result<Box<dyn Part>, u32>;
    /// A small file whole (a sidecar, the marker); NotFound is Err(2).
    fn read_small(&self, path: &[u16], cap: usize) -> Result<Vec<u8>, u32>;
    /// Bytes of a file of ours at `off` (a sidecar of any length, a block at a time); fewer only
    /// at its end. NotFound is Err(2).
    fn read_range(&self, path: &[u16], off: u64, buf: &mut [u8]) -> Result<usize, u32>;
    /// Cut a file of ours to `len` (a sidecar's torn or unverified tail), written through.
    fn cut(&self, path: &[u16], len: u64) -> Result<(), u32>;
    /// Append to a sidecar, written through.
    fn append(&self, path: &[u16], line: &[u8]) -> Result<(), u32>;
    /// Replace a small file whole or not at all (a sidecar cut back, the marker).
    fn write_small(&self, path: &[u16], data: &[u8]) -> Result<(), u32>;
    /// Delete a file of ours; not there is fine.
    fn delete(&self, path: &[u16]) -> Result<(), u32>;
    /// The file system's name ("NTFS", "FAT32", "exFAT", or what a share says).
    fn fs_name(&self) -> String;
    /// The unit writes are padded to.
    fn sector(&self) -> u32;
    /// Free space where the job writes (None: it cannot be told).
    fn free(&self) -> Option<u64>;
}

pub trait Part: Send {
    /// `data` page-aligned, its length a multiple of `sector()`.
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<(), u32>;
    /// Read back unbuffered (`buf` page-aligned, a multiple of the sector).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, u32>;
    fn set_len(&mut self, len: u64) -> Result<(), u32>;
    fn size(&self) -> Result<u64, u32>;
    /// A sparse part's first allocated range ending past `off`, (start, end); None: only a hole
    /// from `off` to the end. What lies outside the ranges reads as zeros.
    fn data_range(&self, off: u64) -> Result<Option<(u64, u64)>, u32> {
        Ok(Some((off, u64::MAX)))
    }
    /// Rename to `to` (never over an existing name: ERROR_ALREADY_EXISTS / ERROR_FILE_EXISTS),
    /// then set the times (creation, last access, last write) and attributes, through the handle.
    /// Ok(false): in place under its name, but the times and attributes could not be set (the
    /// copy is good; that is a note, never a failure).
    fn finish(&mut self, to: &[u16], times: (u64, u64, u64), attrs: u32) -> Result<bool, u32>;
    /// Delete it (a part of ours).
    fn delete(self: Box<Self>) -> Result<(), u32>;
}

/// The destination on disk or share.
pub struct RealDest {
    root: Vec<u16>,
    fs: String,
    sector: u32,
}

impl RealDest {
    /// For the destination folder `root` (verbatim).
    pub fn new(root: &[u16]) -> RealDest {
        let (fs, sector) = probe(root);
        RealDest { root: root.to_vec(), fs, sector }
    }
}

/// Free space for this user on the volume or share holding `path`.
pub fn free_space(path: &[u16]) -> Option<u64> {
    let mut p = path.to_vec();
    if p.last() != Some(&win::BACKSLASH) {
        p.push(win::BACKSLASH);
    }
    let z = win::z(&p);
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path; one out value.
    (unsafe { GetDiskFreeSpaceExW(z.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } != 0).then_some(free)
}

/// The file system's name and sector size of the volume holding `path`.
pub fn probe(path: &[u16]) -> (String, u32) {
    let mut fs = String::new();
    let mut sector = 4096u32;
    if let Ok(h) = win::open_meta(path) {
        let mut name = [0u16; 64];
        // SAFETY: a buffer for the file system's name; the rest not asked for.
        if unsafe { GetVolumeInformationByHandleW(h.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32) } != 0 {
            let n = name.iter().position(|&c| c == 0).unwrap_or(0);
            fs = win::lossy(&name[..n]);
        }
        if let Some((logical, _)) = win::sectors(&h) {
            sector = logical.max(512);
        }
    }
    (fs, sector)
}

fn os_create(path: &[u16], access: u32, share: u32, disposition: u32, flags: u32) -> Result<Handle, u32> {
    let p = win::z(path);
    // SAFETY: a NUL-terminated path; the handle is owned below.
    let h = unsafe { CreateFileW(p.as_ptr(), access, share, std::ptr::null(), disposition, flags, std::ptr::null_mut()) };
    Handle::valid(h).ok_or_else(win::last_error)
}

/// The window records the copy's size but no file identity. Ask for attributes only,
/// including for read-only copies, and look at a link itself.
pub(crate) fn holds_output(path: &[u16], size: u64) -> Result<bool, u32> {
    let h = match os_create(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS) {
        Ok(h) => h,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(false),
        Err(e) => return Err(e),
    };
    let (len, _, _, _, attrs) = win::handle_basics(&h).ok_or_else(win::last_error)?;
    Ok(attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0 && len == size)
}

/// A verbatim path as Windows' native one (`\\?\` → `\??\`), for a rename through a handle.
pub fn nt_path(verbatim: &[u16]) -> Vec<u16> {
    let mut v = verbatim.to_vec();
    if v.len() > 4 && v[..4] == win::w(r"\\?\")[..] {
        v[1] = b'?' as u16;
    }
    v
}

impl Dest for RealDest {
    fn mkdirs(&self, dir: &[u16]) -> Result<(), u32> {
        match self.mkdir(dir) {
            Err(ERROR_PATH_NOT_FOUND) => {
                let parent = win::parent(dir);
                if parent.len() < 8 || parent.len() >= dir.len() {
                    return Err(ERROR_PATH_NOT_FOUND);
                }
                self.mkdirs(parent)?;
                self.mkdir(dir)
            }
            r => r,
        }
    }

    fn mkdir(&self, dir: &[u16]) -> Result<(), u32> {
        let p = win::z(dir);
        // SAFETY: a NUL-terminated verbatim path.
        if unsafe { CreateDirectoryW(p.as_ptr(), std::ptr::null()) } != 0 {
            return Ok(());
        }
        match win::last_error() {
            ERROR_ALREADY_EXISTS => {
                // A file of that name is not a folder.
                let a = unsafe { GetFileAttributesW(p.as_ptr()) };
                if a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_DIRECTORY != 0 { Ok(()) } else { Err(ERROR_DIRECTORY) }
            }
            e => Err(e),
        }
    }

    fn create(&self, path: &[u16], sparse: bool) -> Result<Box<dyn Part>, u32> {
        let h = os_create(path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, CREATE_NEW, FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH)?;
        if sparse {
            use windows_sys::Win32::System::IO::DeviceIoControl;
            use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
            let mut n = 0u32;
            // SAFETY: a control code without buffers on our own handle. A file system without
            // sparse files says no; then holes are written as zeros.
            unsafe { DeviceIoControl(h.0, FSCTL_SET_SPARSE, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut()) };
        }
        Ok(Box::new(RealPart { h: Some(h) }))
    }

    fn open(&self, path: &[u16]) -> Result<Box<dyn Part>, u32> {
        let h = os_create(path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT)?;
        Ok(Box::new(RealPart { h: Some(h) }))
    }

    fn read_small(&self, path: &[u16], cap: usize) -> Result<Vec<u8>, u32> {
        let h = os_create(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut n = 0u32;
            // SAFETY: a synchronous read into `buf`.
            if unsafe { ReadFile(h.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) } == 0 {
                return Err(win::last_error());
            }
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(&buf[..n as usize]);
            if out.len() > cap {
                return Err(ERROR_FILE_TOO_LARGE);
            }
        }
    }

    fn read_range(&self, path: &[u16], off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        let h = os_create(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let mut done = 0usize;
        while done < buf.len() {
            let mut ov = at(off + done as u64);
            let mut n = 0u32;
            let want = (buf.len() - done).min(1 << 30) as u32;
            // SAFETY: a synchronous read into the rest of `buf` at its offset.
            if unsafe { ReadFile(h.0, buf[done..].as_mut_ptr(), want, &mut n, &mut ov) } == 0 {
                let e = win::last_error();
                if e == ERROR_HANDLE_EOF {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            done += n as usize;
        }
        Ok(done)
    }

    fn cut(&self, path: &[u16], len: u64) -> Result<(), u32> {
        let h = os_create(path, GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT)?;
        RealPart { h: Some(h) }.set_len(len)
    }

    fn append(&self, path: &[u16], line: &[u8]) -> Result<(), u32> {
        let h = os_create(path, FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, OPEN_ALWAYS, FILE_FLAG_WRITE_THROUGH)?;
        let mut n = 0u32;
        // SAFETY: a synchronous write of `line`.
        if unsafe { WriteFile(h.0, line.as_ptr(), line.len() as u32, &mut n, std::ptr::null_mut()) } == 0 || n as usize != line.len() {
            return Err(win::last_error());
        }
        Ok(())
    }

    fn write_small(&self, path: &[u16], data: &[u8]) -> Result<(), u32> {
        let mut tmp = path.to_vec();
        tmp.extend(win::w(&format!(".{}.tmp", std::process::id())));
        let h = os_create(&tmp, GENERIC_WRITE | DELETE, 0, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH)?;
        let mut n = 0u32;
        // SAFETY: a synchronous write of `data`.
        let ok = unsafe { WriteFile(h.0, data.as_ptr(), data.len() as u32, &mut n, std::ptr::null_mut()) } != 0 && n as usize == data.len();
        let err = win::last_error();
        drop(h);
        let (t, p) = (win::z(&tmp), win::z(path));
        if !ok {
            unsafe { DeleteFileW(t.as_ptr()) };
            return Err(err);
        }
        // SAFETY: NUL-terminated paths of ours.
        if unsafe { MoveFileExW(t.as_ptr(), p.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } == 0 {
            let e = win::last_error();
            unsafe { DeleteFileW(t.as_ptr()) };
            return Err(e);
        }
        Ok(())
    }

    fn delete(&self, path: &[u16]) -> Result<(), u32> {
        let p = win::z(path);
        // SAFETY: a NUL-terminated path.
        if unsafe { DeleteFileW(p.as_ptr()) } != 0 {
            return Ok(());
        }
        match win::last_error() {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
            e => Err(e),
        }
    }

    fn fs_name(&self) -> String {
        self.fs.clone()
    }

    fn sector(&self) -> u32 {
        self.sector
    }

    fn free(&self) -> Option<u64> {
        free_space(&self.root)
    }
}

pub struct RealPart {
    h: Option<Handle>,
}

impl RealPart {
    fn h(&self) -> HANDLE {
        self.h.as_ref().map_or(INVALID_HANDLE_VALUE, |h| h.0)
    }

    /// A part on a handle the command line opened itself, by its folder's handle (never by
    /// path): written, read back, cut and deleted as every part is. Its `finish` is the command
    /// line's own (a rename by the target folder's handle).
    pub(crate) fn of(h: Handle) -> RealPart {
        RealPart { h: Some(h) }
    }

    /// Its handle, for the command line's own rename and times (None once finished).
    pub(crate) fn handle(&self) -> Option<&Handle> {
        self.h.as_ref()
    }

    /// Let go of its handle (the command line's `finish` closed the copy in place).
    pub(crate) fn close(&mut self) {
        self.h = None;
    }
}

/// A synchronous positioned transfer on a handle opened without FILE_FLAG_OVERLAPPED.
fn at(off: u64) -> windows_sys::Win32::System::IO::OVERLAPPED {
    // SAFETY: all-zero is a valid OVERLAPPED.
    let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.Anonymous.Anonymous.Offset = off as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (off >> 32) as u32;
    ov
}

impl Part for RealPart {
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<(), u32> {
        let mut ov = at(off);
        let mut n = 0u32;
        // SAFETY: a synchronous write of `data` at `off`.
        if unsafe { WriteFile(self.h(), data.as_ptr(), data.len() as u32, &mut n, &mut ov) } == 0 {
            return Err(win::last_error());
        }
        if n as usize != data.len() { Err(ERROR_WRITE_FAULT) } else { Ok(()) }
    }

    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        let mut ov = at(off);
        let mut n = 0u32;
        // SAFETY: a synchronous read into `buf` at `off`.
        if unsafe { ReadFile(self.h(), buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut ov) } == 0 {
            let e = win::last_error();
            return if e == ERROR_HANDLE_EOF { Ok(0) } else { Err(e) };
        }
        Ok(n as usize)
    }

    fn set_len(&mut self, len: u64) -> Result<(), u32> {
        let info = FILE_END_OF_FILE_INFO { EndOfFile: len as i64 };
        // SAFETY: a plain struct and its size.
        if unsafe { SetFileInformationByHandle(self.h(), FileEndOfFileInfo, (&info as *const FILE_END_OF_FILE_INFO).cast(), size_of::<FILE_END_OF_FILE_INFO>() as u32) } == 0 {
            return Err(win::last_error());
        }
        Ok(())
    }

    fn size(&self) -> Result<u64, u32> {
        self.h.as_ref().and_then(win::handle_basics).map(|b| b.0).ok_or(ERROR_INVALID_HANDLE)
    }

    fn data_range(&self, off: u64) -> Result<Option<(u64, u64)>, u32> {
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::{FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES};
        let size = self.size()?;
        if off >= size {
            return Ok(None);
        }
        let q = FILE_ALLOCATED_RANGE_BUFFER { FileOffset: off as i64, Length: (size - off) as i64 };
        let mut out = FILE_ALLOCATED_RANGE_BUFFER { FileOffset: 0, Length: 0 };
        let mut got = 0u32;
        let sz = size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32;
        // SAFETY: one range in, room for the first range out (ERROR_MORE_DATA: there are more).
        let ok = unsafe { DeviceIoControl(self.h(), FSCTL_QUERY_ALLOCATED_RANGES, (&q as *const FILE_ALLOCATED_RANGE_BUFFER).cast(), sz, (&mut out as *mut FILE_ALLOCATED_RANGE_BUFFER).cast(), sz, &mut got, std::ptr::null_mut()) } != 0;
        if !ok {
            let e = win::last_error();
            if e != ERROR_MORE_DATA {
                return Err(e);
            }
        }
        if got < sz {
            return Ok(None);
        }
        let (start, len) = (out.FileOffset as u64, out.Length as u64);
        Ok(Some((start.max(off), start.saturating_add(len))))
    }

    fn finish(&mut self, to: &[u16], times: (u64, u64, u64), attrs: u32) -> Result<bool, u32> {
        rename_handle(self.h.as_ref().ok_or(ERROR_INVALID_HANDLE)?, to)?;
        let keep = attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);
        let info = FILE_BASIC_INFO { CreationTime: times.0 as i64, LastAccessTime: times.1 as i64, LastWriteTime: times.2 as i64, ChangeTime: 0, FileAttributes: if keep == 0 { FILE_ATTRIBUTE_NORMAL } else { keep } };
        // SAFETY: a plain struct and its size; the times are set last, so closing changes nothing.
        let ok = unsafe { SetFileInformationByHandle(self.h(), FileBasicInfo, (&info as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } != 0;
        self.h = None; // closed: the copy is in place
        Ok(ok)
    }

    fn delete(mut self: Box<Self>) -> Result<(), u32> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: a plain struct and its size; the handle has DELETE access.
        let ok = unsafe { SetFileInformationByHandle(self.h(), FileDispositionInfo, (&info as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } != 0;
        let e = win::last_error();
        self.h = None;
        if ok { Ok(()) } else { Err(e) }
    }
}

/// Rename an open file to `to` (verbatim, absolute), never over an existing name.
pub fn rename_handle(h: &Handle, to: &[u16]) -> Result<(), u32> {
    let h = h.0;
    let name = nt_path(to);
    let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = head + name.len() * 2 + 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    // SAFETY: the buffer holds the header and the name with its NUL; 8-aligned.
    unsafe {
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
        (*info).Anonymous.ReplaceIfExists = 0;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = (name.len() * 2) as u32;
        let dst = (buf.as_mut_ptr() as *mut u8).add(head) as *mut u16;
        std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
        if SetFileInformationByHandle(h, FileRenameInfo, buf.as_ptr().cast(), size as u32) == 0 {
            return Err(win::last_error());
        }
    }
    Ok(())
}

// ---------- faults, for the tests ----------

#[derive(Clone, Debug)]
pub enum DFault {
    /// Reading back this file's chunk at `at` gives a flipped byte, `times` times.
    Corrupt { at: u64, times: u32 },
    /// Writing this file at or past `at` fails with `code`.
    WriteFail { at: u64, code: u32 },
    /// The destination vanishes when this file is written at or past `at`.
    Vanish { at: u64 },
    /// The file system refuses this name (the rename into place).
    Refuse,
    /// In place, but its times could not be set.
    NoTimes,
    /// Every read back of this file's part takes this long (a slow USB disk).
    SlowRead(std::time::Duration),
    /// This file's part cannot say where its holes are (`data_range` fails with `code`, as
    /// FSCTL_QUERY_ALLOCATED_RANGES does on exFAT and FAT32).
    NoRanges(u32),
    /// Reading this file's sidecar fails with `code`, `times` times (a scanner holding it).
    SumsUnread { code: u32, times: u32 },
    /// Deleting this file's part by name fails with `code`, `times` times (a scanner holding it).
    PartUndeletable { code: u32, times: u32 },
    /// Deleting this file's part by name succeeds, but the name stays delete-pending until the
    /// next open or create of it, which fails with access denied (a scanner holding the part
    /// with delete sharing, on a file system without POSIX delete: exFAT, FAT32), `times` times.
    DeletePending { times: u32 },
}

pub struct FaultyDest {
    inner: RealDest,
    st: Arc<DState>,
}

pub struct DState {
    rules: Mutex<Vec<(Vec<u16>, DFault)>>,
    gone: AtomicBool,
    fs: Mutex<Option<String>>,
    /// Bytes written so far, and the room left before the disk is full (u64::MAX: no limit).
    pub written: AtomicU64,
    room: AtomicU64,
    /// Parts deleted while a scanner holds them (`DFault::DeletePending`): the next open or
    /// create of one fails.
    pending: Mutex<Vec<Vec<u16>>>,
}

impl std::ops::Deref for FaultyDest {
    type Target = DState;
    fn deref(&self) -> &DState {
        &self.st
    }
}

impl FaultyDest {
    pub fn new(root: &[u16]) -> Arc<FaultyDest> {
        let st = DState { rules: Mutex::new(Vec::new()), gone: AtomicBool::new(false), fs: Mutex::new(None), written: AtomicU64::new(0), room: AtomicU64::new(u64::MAX), pending: Mutex::new(Vec::new()) };
        Arc::new(FaultyDest { inner: RealDest::new(root), st: Arc::new(st) })
    }
}

impl DState {
    /// A rule for files named `name` (the copy's name, not the part's).
    pub fn add(&self, name: &str, f: DFault) {
        self.rules.lock().unwrap().push((win::w(name), f));
    }
    pub fn clear(&self) {
        self.rules.lock().unwrap().clear();
    }
    pub fn set_fs(&self, fs: &str) {
        *self.fs.lock().unwrap() = Some(fs.into());
    }
    /// The disk is full after `bytes` more.
    pub fn fill_after(&self, bytes: u64) {
        self.room.store(self.written.load(Ordering::SeqCst) + bytes, Ordering::SeqCst);
    }
    pub fn make_room(&self) {
        self.room.store(u64::MAX, Ordering::SeqCst);
    }
    pub fn back(&self) {
        self.gone.store(false, Ordering::SeqCst);
        self.rules.lock().unwrap().retain(|(_, f)| !matches!(f, DFault::Vanish { .. }));
    }
    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }
    /// The rules for the part or copy at `path`: matched on the copy's name (a part's name is
    /// `<name>.<6 hex>.vrpart`).
    fn faults(&self, path: &[u16]) -> Vec<DFault> {
        let n = win::file_name(path);
        self.rules.lock().unwrap().iter().filter(|(name, _)| n == &name[..] || (n.len() > name.len() + 1 && n.starts_with(name) && n[name.len()] == b'.' as u16)).map(|(_, f)| f.clone()).collect()
    }
    /// `path` is delete-pending (`DFault::DeletePending`): this look at it fails, and the
    /// scanner lets go.
    fn still_pending(&self, path: &[u16]) -> bool {
        let mut p = self.pending.lock().unwrap();
        let had = p.len();
        p.retain(|x| x != path);
        p.len() != had
    }
}

const GONE: u32 = ERROR_NETNAME_DELETED;

impl Dest for FaultyDest {
    fn mkdirs(&self, dir: &[u16]) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.mkdirs(dir)
    }
    fn mkdir(&self, dir: &[u16]) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.mkdir(dir)
    }
    fn create(&self, path: &[u16], sparse: bool) -> Result<Box<dyn Part>, u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        if self.still_pending(path) {
            return Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
        }
        let p = self.inner.create(path, sparse)?;
        Ok(Box::new(FaultyPart { inner: p, path: path.to_vec(), st: self.st.clone() }))
    }
    fn open(&self, path: &[u16]) -> Result<Box<dyn Part>, u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        if self.still_pending(path) {
            return Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
        }
        let p = self.inner.open(path)?;
        Ok(Box::new(FaultyPart { inner: p, path: path.to_vec(), st: self.st.clone() }))
    }
    fn read_small(&self, path: &[u16], cap: usize) -> Result<Vec<u8>, u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.read_small(path, cap)
    }
    fn read_range(&self, path: &[u16], off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        let n = win::file_name(path);
        for (rn, f) in self.rules.lock().unwrap().iter_mut() {
            let matches = n.len() > rn.len() + 1 && n.starts_with(rn) && n[rn.len()] == b'.' as u16;
            if let DFault::SumsUnread { code, times } = f
                && matches
                && *times > 0
            {
                *times -= 1;
                return Err(*code);
            }
        }
        self.inner.read_range(path, off, buf)
    }
    fn cut(&self, path: &[u16], len: u64) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.cut(path, len)
    }
    fn append(&self, path: &[u16], line: &[u8]) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.append(path, line)
    }
    fn write_small(&self, path: &[u16], data: &[u8]) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        self.inner.write_small(path, data)
    }
    fn delete(&self, path: &[u16]) -> Result<(), u32> {
        if self.is_gone() {
            return Err(GONE);
        }
        let n = win::file_name(path);
        if n.ends_with(&win::w(".vrpart")) {
            for (rn, f) in self.rules.lock().unwrap().iter_mut() {
                let matches = n.len() > rn.len() + 1 && n.starts_with(rn) && n[rn.len()] == b'.' as u16;
                if let DFault::PartUndeletable { code, times } = f
                    && matches
                    && *times > 0
                {
                    *times -= 1;
                    return Err(*code);
                }
                if let DFault::DeletePending { times } = f
                    && matches
                    && *times > 0
                {
                    *times -= 1;
                    self.inner.delete(path)?;
                    self.pending.lock().unwrap().push(path.to_vec());
                    return Ok(());
                }
            }
        }
        self.inner.delete(path)
    }
    fn fs_name(&self) -> String {
        self.fs.lock().unwrap().clone().unwrap_or_else(|| self.inner.fs_name())
    }
    fn sector(&self) -> u32 {
        self.inner.sector()
    }
    fn free(&self) -> Option<u64> {
        let room = self.room.load(Ordering::SeqCst);
        if room == u64::MAX { self.inner.free() } else { Some(room.saturating_sub(self.written.load(Ordering::SeqCst))) }
    }
}

struct FaultyPart {
    inner: Box<dyn Part>,
    path: Vec<u16>,
    st: Arc<DState>,
}

impl Part for FaultyPart {
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<(), u32> {
        if self.st.is_gone() {
            return Err(GONE);
        }
        for f in self.st.faults(&self.path) {
            match f {
                DFault::WriteFail { at, code } if off + data.len() as u64 > at => return Err(code),
                DFault::Vanish { at } if off + data.len() as u64 > at => {
                    self.st.gone.store(true, Ordering::SeqCst);
                    return Err(GONE);
                }
                _ => {}
            }
        }
        let n = data.len() as u64;
        if self.st.written.load(Ordering::SeqCst) + n > self.st.room.load(Ordering::SeqCst) {
            return Err(ERROR_DISK_FULL);
        }
        self.inner.write_at(off, data)?;
        self.st.written.fetch_add(n, Ordering::SeqCst);
        Ok(())
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        if self.st.is_gone() {
            return Err(GONE);
        }
        let n = self.inner.read_at(off, buf)?;
        if let Some(d) = self.st.faults(&self.path).iter().find_map(|f| if let DFault::SlowRead(d) = f { Some(*d) } else { None }) {
            std::thread::sleep(d);
        }
        let mut rules = self.st.rules.lock().unwrap();
        let name = win::file_name(&self.path).to_vec();
        for (rn, f) in rules.iter_mut() {
            let matches = name == *rn || (name.len() > rn.len() + 1 && name.starts_with(rn) && name[rn.len()] == b'.' as u16);
            if let DFault::Corrupt { at, times } = f
                && matches
                && *times > 0
                && off <= *at
                && *at < off + n as u64
            {
                buf[(*at - off) as usize] ^= 0x5A;
                *times -= 1;
            }
        }
        Ok(n)
    }
    fn set_len(&mut self, len: u64) -> Result<(), u32> {
        if self.st.is_gone() {
            return Err(GONE);
        }
        self.inner.set_len(len)
    }
    fn size(&self) -> Result<u64, u32> {
        self.inner.size()
    }
    fn data_range(&self, off: u64) -> Result<Option<(u64, u64)>, u32> {
        if let Some(code) = self.st.faults(&self.path).iter().find_map(|f| if let DFault::NoRanges(c) = f { Some(*c) } else { None }) {
            return Err(code);
        }
        self.inner.data_range(off)
    }
    fn finish(&mut self, to: &[u16], times: (u64, u64, u64), attrs: u32) -> Result<bool, u32> {
        if self.st.is_gone() {
            return Err(GONE);
        }
        let faults = self.st.faults(to);
        if faults.iter().any(|f| matches!(f, DFault::Refuse)) {
            return Err(ERROR_INVALID_NAME);
        }
        let set = self.inner.finish(to, times, attrs)?;
        Ok(set && !faults.iter().any(|f| matches!(f, DFault::NoTimes)))
    }
    fn delete(self: Box<Self>) -> Result<(), u32> {
        if self.st.is_gone() {
            return Err(GONE);
        }
        self.inner.delete()
    }
}

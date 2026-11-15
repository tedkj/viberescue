//! The small Windows layer the engine stands on: UTF-16 paths kept exactly (a lone surrogate is a
//! name like any other), verbatim `\\?\` paths, owned handles, file identity, final paths,
//! sector sizes and page-aligned buffers for unbuffered I/O.

use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::*;

pub const BACKSLASH: u16 = b'\\' as u16;

/// A string as UTF-16 units, no terminating NUL.
pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Units with a terminating NUL, for a Windows call.
pub fn z(units: &[u16]) -> Vec<u16> {
    let mut v = Vec::with_capacity(units.len() + 1);
    v.extend_from_slice(units);
    v.push(0);
    v
}

/// UTF-16 units as text for people (a lone surrogate becomes U+FFFD; never used to build a path).
pub fn lossy(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// `root` and `rel` joined with one backslash (`rel` empty: the root itself).
pub fn join(root: &[u16], rel: &[u16]) -> Vec<u16> {
    let mut p = root.to_vec();
    if rel.is_empty() {
        return p;
    }
    if !p.is_empty() && p.last() != Some(&BACKSLASH) {
        p.push(BACKSLASH);
    }
    p.extend_from_slice(rel);
    p
}

/// The last component of a relative path.
pub fn file_name(rel: &[u16]) -> &[u16] {
    match rel.iter().rposition(|&c| c == BACKSLASH) {
        Some(i) => &rel[i + 1..],
        None => rel,
    }
}

/// The folder part of a relative path ("" for a name at the root).
pub fn parent(rel: &[u16]) -> &[u16] {
    match rel.iter().rposition(|&c| c == BACKSLASH) {
        Some(i) => &rel[..i],
        None => &[],
    }
}

/// The verbatim form of an absolute path Windows can take as is: `C:\x` → `\\?\C:\x`,
/// `\\srv\share\x` → `\\?\UNC\srv\share\x`; a path already verbatim (or a device path) stays.
pub fn verbatim(path: &[u16]) -> Vec<u16> {
    let s = path;
    let starts = |p: &str| s.len() >= p.len() && s[..p.len()] == w(p)[..];
    if starts(r"\\?\") || starts(r"\\.\") {
        return s.to_vec();
    }
    if starts(r"\\") {
        let mut v = w(r"\\?\UNC\");
        v.extend_from_slice(&s[2..]);
        return v;
    }
    let mut v = w(r"\\?\");
    v.extend_from_slice(s);
    v
}

/// The plain form of a verbatim path, for people: `\\?\C:\x` → `C:\x`, `\\?\UNC\s\x` → `\\s\x`.
pub fn plain(path: &[u16]) -> Vec<u16> {
    let starts = |p: &str| path.len() >= p.len() && path[..p.len()] == w(p)[..];
    if starts(r"\\?\UNC\") {
        let mut v = w(r"\\");
        v.extend_from_slice(&path[8..]);
        return v;
    }
    if starts(r"\\?\") && path.len() >= 6 && path[5] == b':' as u16 {
        return path[4..].to_vec();
    }
    path.to_vec()
}

/// A relative path is clean: components of 1+ units, none `.` or `..`, no `:` (no stream), no
/// NUL, no `/`, no leading or trailing backslash, at most `max` units. The helper's check of
/// every path the app asks it to open.
pub fn clean_rel(rel: &[u16], max: usize) -> bool {
    if rel.is_empty() || rel.len() > max {
        return false;
    }
    if rel.iter().any(|&c| c == 0 || c == b':' as u16 || c == b'/' as u16) {
        return false;
    }
    rel.split(|&c| c == BACKSLASH).all(|part| !part.is_empty() && part != [b'.' as u16] && part != [b'.' as u16, b'.' as u16])
}

pub fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last error.
    unsafe { GetLastError() }
}

/// An owned handle, closed on drop.
#[derive(Debug)]
pub struct Handle(pub HANDLE);

// SAFETY: a kernel handle may be used from any thread; each owner uses it from one at a time.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn valid(h: HANDLE) -> Option<Handle> {
        (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(Handle(h))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A file's identity: the volume serial and the 128-bit file id (`FILE_ID_INFO`), or on FAT and
/// exFAT the 32-bit serial and the 64-bit index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
pub struct Ident {
    pub serial: u64,
    pub id: [u8; 16],
}

impl Ident {
    /// Known: neither the serial nor the id is zero (a zero is "unknown", never "the same").
    pub fn known(&self) -> bool {
        self.serial != 0 && self.id != [0; 16]
    }

    /// Two identities are one file: both known and equal.
    pub fn same(&self, other: &Ident) -> bool {
        self.known() && self == other
    }

    /// The low 64 bits of the id (what a directory listing's `FileId` carries).
    pub fn id64(&self) -> u64 {
        u64::from_le_bytes(self.id[..8].try_into().unwrap())
    }

    pub fn fallback(serial: u32, high: u32, low: u32) -> Ident {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&((u64::from(high) << 32) | u64::from(low)).to_le_bytes());
        Ident { serial: u64::from(serial), id }
    }
}

/// The identity of an open file or folder.
pub fn handle_ident(h: &Handle) -> Option<Ident> {
    let h = h.0;
    // SAFETY: plain structs filled by the calls, sizes given; `h` is an open handle of ours.
    unsafe {
        let mut info: FILE_ID_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
            return Some(Ident { serial: info.VolumeSerialNumber, id: info.FileId.Identifier });
        }
        let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        (GetFileInformationByHandle(h, &mut bh) != 0).then(|| Ident::fallback(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
    }
}

/// The final path of an open file (`VOLUME_NAME_GUID` or `VOLUME_NAME_DOS`, normalized).
pub fn final_path(h: &Handle, guid: bool) -> Option<Vec<u16>> {
    let h = h.0;
    let mut buf = vec![0u16; 32_800];
    let flags = FILE_NAME_NORMALIZED | if guid { VOLUME_NAME_GUID } else { VOLUME_NAME_DOS };
    // SAFETY: a buffer and its length in units.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, flags) } as usize;
    (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
}

/// Open a file or folder for reading its attributes only (identity, final path, volume): no data
/// access. Only `FILE_READ_ATTRIBUTES` is asked: NTFS grants it to anyone who may list the
/// parent, so another user's locked profile still answers who it is (measured in Windows
/// Sandbox). A synchronous open would add `SYNCHRONIZE`, which the parent's right does not cover:
/// the handle is opened overlapped (the queries on it are synchronous anyway).
pub fn open_meta(path: &[u16]) -> Result<Handle, u32> {
    let p = z(path);
    // SAFETY: a NUL-terminated path; attributes only, sharing everything; the handle is owned
    // below.
    let h = unsafe {
        CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, std::ptr::null_mut())
    };
    Handle::valid(h).ok_or_else(last_error)
}

/// The volume's logical and physical sector sizes, from an open handle on it (`FileStorageInfo`).
pub fn sectors(h: &Handle) -> Option<(u32, u32)> {
    let h = h.0;
    // SAFETY: a plain struct filled by the call.
    unsafe {
        let mut s: FILE_STORAGE_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileStorageInfo, (&mut s as *mut FILE_STORAGE_INFO).cast(), size_of::<FILE_STORAGE_INFO>() as u32) == 0 {
            return None;
        }
        let logical = s.LogicalBytesPerSector.max(512);
        let physical = s.PhysicalBytesPerSectorForPerformance.max(logical);
        (logical.is_power_of_two() && physical.is_power_of_two() && physical <= 64 * 1024).then_some((logical, physical))
    }
}

/// Size and times of an open file: (size, creation, last access, last write, attributes).
pub fn handle_basics(h: &Handle) -> Option<(u64, u64, u64, u64, u32)> {
    let h = h.0;
    // SAFETY: plain structs filled by the calls.
    unsafe {
        let mut b: FILE_BASIC_INFO = std::mem::zeroed();
        let mut s: FILE_STANDARD_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) == 0
            || GetFileInformationByHandleEx(h, FileStandardInfo, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) == 0
        {
            return None;
        }
        Some((s.EndOfFile as u64, b.CreationTime as u64, b.LastAccessTime as u64, b.LastWriteTime as u64, b.FileAttributes))
    }
}

/// Page-aligned memory for unbuffered reads and writes (`VirtualAlloc`: aligned to every sector
/// size there is), zeroed when made.
pub struct Aligned {
    ptr: *mut u8,
    cap: usize,
}

// SAFETY: plain memory owned by this value; handed between threads whole.
unsafe impl Send for Aligned {}

impl Aligned {
    pub fn new(cap: usize) -> Aligned {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        // SAFETY: a fresh allocation of `cap` bytes; null is checked.
        let ptr = unsafe { VirtualAlloc(std::ptr::null(), cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as *mut u8;
        assert!(!ptr.is_null(), "no memory for a {cap}-byte buffer");
        Aligned { ptr, cap }
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `cap` committed bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.cap) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `cap` committed bytes, borrowed mutably once.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.cap) }
    }

    pub fn ptr(&mut self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for Aligned {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        // SAFETY: allocated in `new`, released once.
        unsafe { VirtualFree(self.ptr.cast(), 0, MEM_RELEASE) };
    }
}

/// Now as FILETIME ticks (100 ns since 1601).
pub fn now_ticks() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    116_444_736_000_000_000 + d.as_nanos() as u64 / 100
}

/// Now in milliseconds since 1970.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Lower-case hex of bytes.
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Bytes from lower- or upper-case hex (None for anything else).
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

/// UTF-16 units as hex (4 digits each), the state files' way of keeping a name exactly.
pub fn units_hex(u: &[u16]) -> String {
    let mut s = String::with_capacity(u.len() * 4);
    for c in u {
        s.push_str(&format!("{c:04x}"));
    }
    s
}

pub fn units_unhex(s: &str) -> Option<Vec<u16>> {
    if !s.len().is_multiple_of(4) || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 4).map(|i| u16::from_str_radix(&s[i * 4..i * 4 + 4], 16).ok()).collect()
}

/// 16 random bytes from the system's generator.
pub fn random16() -> [u8; 16] {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut b = [0u8; 16];
    // SAFETY: a 16-byte buffer; the system's preferred generator.
    let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(st == 0, "no random numbers from the system ({st:#x})");
    b
}

/// This PC's MachineGuid (HKLM\SOFTWARE\Microsoft\Cryptography), "" when it cannot be read.
pub fn machine_guid() -> String {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW};
    let key = z(&w(r"SOFTWARE\Microsoft\Cryptography"));
    let val = z(&w("MachineGuid"));
    let mut buf = [0u16; 64];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: a buffer and its size in bytes.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    if r != 0 {
        return String::new();
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    let s = lossy(&buf[..n]);
    if s.len() <= 40 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') { s.to_ascii_lowercase() } else { String::new() }
}

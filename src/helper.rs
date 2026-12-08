//! Another user's profile (SPEC sections 6 and 7): the admin step runs in a short-lived helper,
//! the VibeLink pattern. The app never runs elevated. It creates a named pipe first
//! (`\\.\pipe\viberescue-<128-bit random>`, one instance, first instance only, remote clients
//! rejected, a DACL for the current user's SID and elevated Administrators, so a helper running
//! as an administrator whose password a standard user typed can connect), then relaunches its own exe from its final
//! path with `ShellExecuteExW` verb `runas`: `VibeRescue.exe --helper rescue-open <pipe>` (one UAC
//! prompt; declining leaves the job without that profile). The pipe is listening before the
//! launch, so a helper that connects and ends at once is still seen. Both ends check each other:
//! the client must be the PID ShellExecuteEx returned running this very exe (compared by file
//! identity, asked through the handle the launch gave back), and the helper connects at
//! identification level and checks the server the same way, by its id. A helper running as
//! another account's administrator may not open the app's process by default, so before the
//! launch the app lets elevated Administrators ask which exe it runs and hand it handles (those
//! rights only); a helper that still cannot ends with its own code, and the app says in plain
//! words what happened and what to do.
//!
//! `rescue-open` lives for the job. The helper enables SeBackupPrivilege, takes the source root
//! (a local volume's GUID path and a folder below it: no drive letters, which differ between the
//! two sessions), and from then on opens files and folders for the app: each request names a
//! path below the root; the helper opens it exactly as the app would (minimal read access,
//! backup semantics), checks that the opened handle lies under the root (the same volume serial,
//! and its final path in GUID form starts with the root's), duplicates it into the app's process
//! and sends the handle's value. The app checks the handle again (its identity and final path
//! against what it asked for) and does all reading and listing itself, unelevated. The helper
//! never reads file contents and never writes anything. Opens run on 4 helper threads, so one
//! stuck open does not block the rest; the app gives an open 30 s.
//!
//! The app treats every byte from the pipe as untrusted (`Decoder`: sizes capped per kind, order
//! enforced). The helper ends when the pipe closes, on Done, after 15 minutes without a request
//! or a ping (the app pings it every 5 minutes while it reads through the helper's handles, so a
//! file that takes long never ends it; a paused job does not ping), or after 72 hours.

use crate::win::{self, Handle, Ident};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;

pub const JOB: &str = "rescue-open";
pub const PIPE_PREFIX: &str = r"\\.\pipe\viberescue-";
/// How long the app waits for the helper to connect (the UAC prompt may sit there).
pub const CONNECT_WAIT: Duration = Duration::from_secs(120);
/// How long the app gives one open.
pub const OPEN_WAIT: Duration = Duration::from_secs(30);
pub const IDLE: Duration = Duration::from_secs(15 * 60);
pub const HARD_LIMIT: Duration = Duration::from_secs(72 * 3600);
/// Paths below the root: at most this many UTF-16 units.
pub const MAX_REL: usize = 32_000;

// ---------- the wire ----------

// App to helper.
pub const K_ROOT: u8 = 1;
pub const K_OPEN: u8 = 2;
pub const K_DONE: u8 = 3;
/// The app is reading through handles the helper opened (its idle clock starts again).
pub const K_PING: u8 = 4;
// Helper to app.
pub const K_HELLO: u8 = 11;
pub const K_ROOT_OK: u8 = 12;
pub const K_OPENED: u8 = 13;
pub const K_OPEN_FAIL: u8 = 14;
pub const K_ERROR: u8 = 15;

/// What an open asks for.
pub const OPEN_FILE: u8 = 0;
pub const OPEN_FOLDER: u8 = 1;
/// A file that is a reparse point holding data (opened so its filter hands over the bytes).
pub const OPEN_DATA_REPARSE: u8 = 2;

/// Where a helper failed (an Error message).
pub mod stage {
    /// SeBackupPrivilege could not be enabled.
    pub const PRIVILEGE: u8 = 1;
    /// The root is not a local disk volume's path, or could not be opened.
    pub const ROOT: u8 = 2;
    /// A message out of shape.
    pub const REQUEST: u8 = 3;
    /// The app's process could not be opened for handles.
    pub const PROCESS: u8 = 4;
    /// Too many opens hung on the disk: the helper gives up (RESCUE-9).
    pub const STUCK: u8 = 5;
}

pub fn stage_words(stage: u8, code: u32) -> String {
    match stage {
        stage::PRIVILEGE => format!("the backup privilege could not be enabled ({})", crate::host::error_text(code)),
        stage::ROOT => format!("the helper refused the source folder ({})", crate::host::error_text(code)),
        stage::REQUEST => "the helper refused a request".into(),
        stage::PROCESS => format!("the helper could not reach the app ({})", crate::host::error_text(code)),
        stage::STUCK => format!("the disk left {code} of the helper's opens hanging"),
        _ => format!("the helper failed ({})", crate::host::error_text(code)),
    }
}

fn header(kind: u8, len: usize) -> [u8; 5] {
    let l = (len as u32).to_le_bytes();
    [kind, l[0], l[1], l[2], l[3]]
}

pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = header(kind, payload.len()).to_vec();
    out.extend_from_slice(payload);
    out
}

fn units_bytes(u: &[u16]) -> Vec<u8> {
    u.iter().flat_map(|c| c.to_le_bytes()).collect()
}

fn bytes_units(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

pub fn root_msg(root: &[u16]) -> Vec<u8> {
    frame(K_ROOT, &units_bytes(root))
}

pub fn open_msg(id: u32, kind: u8, rel: &[u16]) -> Vec<u8> {
    let mut p = id.to_le_bytes().to_vec();
    p.push(kind);
    p.extend(units_bytes(rel));
    frame(K_OPEN, &p)
}

pub fn done_msg() -> Vec<u8> {
    frame(K_DONE, &[])
}

pub fn ping_msg() -> Vec<u8> {
    frame(K_PING, &[])
}

pub fn hello(pid: u32) -> Vec<u8> {
    frame(K_HELLO, &pid.to_le_bytes())
}

pub fn root_ok() -> Vec<u8> {
    frame(K_ROOT_OK, &[])
}

pub fn opened(id: u32, handle: u64) -> Vec<u8> {
    let mut p = id.to_le_bytes().to_vec();
    p.extend_from_slice(&handle.to_le_bytes());
    frame(K_OPENED, &p)
}

pub fn open_fail(id: u32, code: u32) -> Vec<u8> {
    let mut p = id.to_le_bytes().to_vec();
    p.extend_from_slice(&code.to_le_bytes());
    frame(K_OPEN_FAIL, &p)
}

pub fn error(stage: u8, code: u32) -> Vec<u8> {
    let c = code.to_le_bytes();
    frame(K_ERROR, &[stage, c[0], c[1], c[2], c[3]])
}

/// A message, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    // App to helper.
    Root(Vec<u16>),
    Open { id: u32, kind: u8, rel: Vec<u16> },
    Done,
    Ping,
    // Helper to app.
    Hello { pid: u32 },
    RootOk,
    Opened { id: u32, handle: u64 },
    OpenFail { id: u32, code: u32 },
    Error { stage: u8, code: u32 },
}

/// The largest payload each kind may have; None: a kind this side never takes.
fn cap(kind: u8, from_helper: bool) -> Option<(usize, usize)> {
    let units = MAX_REL + 64;
    Some(match (kind, from_helper) {
        (K_ROOT, false) => (2, units * 2),
        (K_OPEN, false) => (5, 5 + MAX_REL * 2),
        (K_DONE, false) => (0, 0),
        (K_PING, false) => (0, 0),
        (K_HELLO, true) => (4, 4),
        (K_ROOT_OK, true) => (0, 0),
        (K_OPENED, true) => (12, 12),
        (K_OPEN_FAIL, true) => (8, 8),
        (K_ERROR, true) => (5, 5),
        _ => return None,
    })
}

/// Reads messages out of a byte stream, strictly: an unknown kind, a size not its own, a message
/// out of order (anything before Hello; a second Hello; Root twice), an odd UTF-16 length: the
/// stream is broken for good. Each side decodes what the other sends (`from_helper`).
pub struct Decoder {
    from_helper: bool,
    head: [u8; 5],
    hlen: usize,
    need: usize,
    body: Vec<u8>,
    hello: bool,
    root: bool,
    broken: bool,
}

impl Decoder {
    pub fn new(from_helper: bool) -> Decoder {
        Decoder { from_helper, head: [0; 5], hlen: 0, need: 0, body: Vec::new(), hello: false, root: false, broken: false }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Msg>, String> {
        if self.broken {
            return Err("the stream was already broken".into());
        }
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if self.hlen < 5 {
                let n = (5 - self.hlen).min(bytes.len() - i);
                self.head[self.hlen..self.hlen + n].copy_from_slice(&bytes[i..i + n]);
                self.hlen += n;
                i += n;
                if self.hlen < 5 {
                    break;
                }
                let kind = self.head[0];
                let len = u32::from_le_bytes(self.head[1..5].try_into().unwrap()) as usize;
                let Some((lo, hi)) = cap(kind, self.from_helper) else { return self.fail(format!("an unknown message ({kind})")) };
                if len < lo || len > hi {
                    return self.fail(format!("a message of {len} bytes (kind {kind})"));
                }
                self.need = len;
                self.body.clear();
                if len == 0 {
                    self.hlen = 0;
                    let m = self.message(kind)?;
                    out.push(m);
                    continue;
                }
            }
            let n = (self.need - self.body.len()).min(bytes.len() - i);
            self.body.extend_from_slice(&bytes[i..i + n]);
            i += n;
            if self.body.len() < self.need {
                break;
            }
            self.hlen = 0;
            let m = self.message(self.head[0])?;
            out.push(m);
        }
        Ok(out)
    }

    fn message(&mut self, kind: u8) -> Result<Msg, String> {
        let b = std::mem::take(&mut self.body);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        if self.from_helper && kind != K_HELLO && !self.hello {
            return self.fail("a message before hello".into());
        }
        if !self.from_helper && kind != K_ROOT && !self.root {
            return self.fail("a request before the root".into());
        }
        match kind {
            K_HELLO if self.hello => self.fail("a second hello".into()),
            K_HELLO => {
                self.hello = true;
                Ok(Msg::Hello { pid: u32_at(0) })
            }
            K_ROOT_OK => Ok(Msg::RootOk),
            K_OPENED => Ok(Msg::Opened { id: u32_at(0), handle: u64::from_le_bytes(b[4..12].try_into().unwrap()) }),
            K_OPEN_FAIL => Ok(Msg::OpenFail { id: u32_at(0), code: u32_at(4) }),
            K_ERROR => Ok(Msg::Error { stage: b[0], code: u32::from_le_bytes(b[1..5].try_into().unwrap()) }),
            K_ROOT if self.root => self.fail("a second root".into()),
            K_ROOT if b.len().is_multiple_of(2) => {
                self.root = true;
                Ok(Msg::Root(bytes_units(&b)))
            }
            K_OPEN if (b.len() - 5).is_multiple_of(2) => Ok(Msg::Open { id: u32_at(0), kind: b[4], rel: bytes_units(&b[5..]) }),
            K_DONE => Ok(Msg::Done),
            K_PING => Ok(Msg::Ping),
            k => self.fail(format!("a message not in shape ({k})")),
        }
    }

    fn fail<T>(&mut self, why: String) -> Result<T, String> {
        self.broken = true;
        Err(format!("the pipe carried {why}"))
    }
}

/// The helper's check of the root it is given: a local volume's GUID path (`\\?\Volume{<36>}\`)
/// and a clean folder path below it (or none: the whole volume).
pub fn valid_root(root: &[u16]) -> bool {
    let pre = win::w(r"\\?\Volume{");
    if root.len() < pre.len() + 38 || root[..pre.len()] != pre[..] {
        return false;
    }
    let guid = &root[pre.len()..pre.len() + 36];
    let shape = guid.iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' as u16 } else { c < 128 && (c as u8).is_ascii_hexdigit() });
    if !shape || root[pre.len() + 36] != b'}' as u16 || root[pre.len() + 37] != win::BACKSLASH {
        return false;
    }
    let rest = &root[pre.len() + 38..];
    rest.is_empty() || win::clean_rel(rest, MAX_REL)
}

/// A request's path: clean, or empty only for the root folder itself.
pub fn valid_request(kind: u8, rel: &[u16]) -> bool {
    match kind {
        OPEN_FOLDER => rel.is_empty() || win::clean_rel(rel, MAX_REL),
        OPEN_FILE | OPEN_DATA_REPARSE => win::clean_rel(rel, MAX_REL),
        _ => false,
    }
}

/// An opened handle's final path (GUID form) lies under the root's: equal (the root itself) or
/// the root followed by a backslash. Exact units first; ASCII letters without case as well (the
/// file system's own case is what both come from).
pub fn under_root(path: &[u16], root: &[u16]) -> bool {
    let root = if root.last() == Some(&win::BACKSLASH) { &root[..root.len() - 1] } else { root };
    let eq = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| x == y || (x < 128 && y < 128 && (x as u8).eq_ignore_ascii_case(&(y as u8))));
    if path.len() == root.len() {
        return eq(path, root);
    }
    path.len() > root.len() && eq(&path[..root.len()], root) && path[root.len()] == win::BACKSLASH
}

/// The handle the app was handed is what it asked for: on the root's volume, at the root's
/// final path joined with the request's path.
pub fn handle_matches(final_path: &[u16], ident: Option<Ident>, root_final: &[u16], root_ident: &Ident, rel: &[u16]) -> bool {
    let want = if rel.is_empty() { root_final.to_vec() } else { win::join(root_final, rel) };
    let want = if want.last() == Some(&win::BACKSLASH) && want.len() > 3 && !rel.is_empty() { want[..want.len() - 1].to_vec() } else { want };
    let same_volume = ident.is_some_and(|i| i.serial != 0 && i.serial == root_ident.serial);
    let trim = |v: &[u16]| if v.last() == Some(&win::BACKSLASH) { v[..v.len() - 1].to_vec() } else { v.to_vec() };
    same_volume && under_root(final_path, root_final) && trim(final_path).len() == trim(&want).len() && under_root(&trim(final_path), &trim(&want))
}

/// The helper's arguments: `--helper rescue-open <pipe>`, the pipe exactly as the app makes it.
pub fn parse_args(args: &[String]) -> Option<String> {
    let [flag, job, pipe] = args else { return None };
    if flag != "--helper" || job != JOB {
        return None;
    }
    let hex = pipe.strip_prefix(PIPE_PREFIX)?;
    (hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then(|| pipe.clone())
}

pub fn pipe_name(random: &[u8; 16]) -> String {
    format!("{PIPE_PREFIX}{}", win::hex(random))
}

/// How starting the helper ended.
#[derive(Debug)]
pub enum Start {
    Ready(Arc<Session>),
    /// The user said no at the UAC prompt.
    Declined,
    /// Nobody connected in time, or the helper ended before it did.
    NeverConnected(String),
    Failed(String),
}

/// The helper's own first step, SeBackupPrivilege on in this process's token (Err: Windows' code;
/// `ERROR_NOT_ALL_ASSIGNED` when the token does not hold it, as an unelevated one does not). For
/// the command line in a shell the person already elevated: it reads by backup semantics then, as
/// the helper opens for the window. Nothing here raises a process.
pub(crate) fn enable_backup() -> Result<(), u32> {
    sys::enable_backup()
}

// ---------- the pipe, both ends ----------

mod sys {
    use super::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    pub fn own_exe() -> Option<Vec<u16>> {
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    pub fn image_of(pid: u32) -> Option<Vec<u16>> {
        // SAFETY: a query-only open of a process by id; closed by `Handle`.
        let h = Handle::valid(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
        image_of_handle(h.0)
    }

    /// The image path of a process we hold a handle to. The app asks the helper it launched this
    /// way: when the helper runs as another account's administrator, opening it again by its id
    /// may be refused, while the handle Windows gave back at the launch can still be asked.
    pub fn image_of_handle(h: HANDLE) -> Option<Vec<u16>> {
        let mut buf = vec![0u16; 32_768];
        let mut n = buf.len() as u32;
        // SAFETY: a process handle the caller holds open, a buffer and its length in units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
        ok.then(|| buf[..n as usize].to_vec())
    }

    /// What elevated Administrators may do to the app's process: ask which exe it runs, and put
    /// handles into it (the helper hands over the files it opened that way), nothing more. The
    /// helper opens the app with exactly these. The right to duplicate handles also lets the one
    /// holding it copy the app's handles out, which an elevated administrator can do anyway.
    pub const ADMIN_RIGHTS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE;

    /// Adds one entry to this process's own access list: Administrators get `ADMIN_RIGHTS`. A
    /// process's default list admits only its own account, SYSTEM and its logon session, so a
    /// helper running as another account's administrator could neither check it is talking to
    /// VibeRescue nor hand it files. An unelevated administrator holds Administrators deny-only, so
    /// only an elevated one gains this, and an elevated administrator can already do far more.
    /// The entries already there stay as they are. Ok, or the Win32 code (the caller carries on:
    /// the helper then ends with its own code and the app says what to do).
    pub fn admit_admins() -> Result<(), u32> {
        use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W};
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return Err(win::last_error());
        }
        // SAFETY: the pseudo handle of this process (all access, READ_CONTROL and WRITE_DAC with
        // it); `dacl` points into `sd`, which the system allocated and is freed once below, after
        // the last use of `dacl`; the new list is the system's too, freed once after it is set.
        unsafe {
            let me = GetCurrentProcess();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let e = GetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            if dacl.is_null() {
                // No list at all admits everyone already; a list of one entry would shut out the rest.
                LocalFree(sd as HLOCAL);
                return Ok(());
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: ADMIN_RIGHTS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W { pMultipleTrustee: std::ptr::null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: admins.as_mut_ptr().cast() },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(1, &ea, dacl, &mut new);
            LocalFree(sd as HLOCAL);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            let e = SetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), new, std::ptr::null());
            LocalFree(new as HLOCAL);
            if e == ERROR_SUCCESS { Ok(()) } else { Err(e) }
        }
    }

    /// The exit code of a process that has ended, after waiting at most `limit` for it.
    pub fn exit_code(h: HANDLE, limit: Duration) -> Option<u32> {
        let mut code = 0u32;
        // SAFETY: a process handle the caller holds open; a bounded wait, then a plain query.
        unsafe {
            if WaitForSingleObject(h, limit.as_millis().min(u32::MAX as u128 - 1) as u32) != WAIT_OBJECT_0 {
                return None;
            }
            (GetExitCodeProcess(h, &mut code) != 0).then_some(code)
        }
    }

    fn file_ident(path: &[u16]) -> Option<Ident> {
        win::open_meta(path).ok().and_then(|h| win::handle_ident(&h))
    }

    /// Two paths name the same file, by identity (a zero identity never does).
    pub fn same_file(a: &[u16], b: &[u16]) -> bool {
        match (file_ident(a), file_ident(b)) {
            (Some(x), Some(y)) => x.same(&y),
            _ => false,
        }
    }

    /// The path the helper is started from: this exe's final path (VibeLink R-LINK-1: the
    /// elevated session has its own drive letters).
    pub fn launch_path() -> Option<Vec<u16>> {
        let exe = own_exe()?;
        let h = win::open_meta(&exe).ok()?;
        let fp = win::final_path(&h, false).unwrap_or(exe);
        Some(plain_if_valid(fp))
    }

    fn plain_if_valid(verbatim: Vec<u16>) -> Vec<u16> {
        let plain = win::plain(&verbatim);
        if plain == verbatim || plain.len() >= MAX_PATH as usize {
            return verbatim;
        }
        let z = win::z(&plain);
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a NUL-terminated path, a buffer and its length in units.
        let n = unsafe { GetFullPathNameW(z.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if n > 0 && n < buf.len() && buf[..n] == plain[..] { plain } else { verbatim }
    }

    pub fn elevated() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let tok = Handle(tok);
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = unsafe { GetTokenInformation(tok.0, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) } != 0;
        ok && e.TokenIsElevated != 0
    }

    /// SeBackupPrivilege on in this process's token (Err: the code).
    pub fn enable_backup() -> Result<(), u32> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, to adjust its privileges.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) } == 0 {
            return Err(win::last_error());
        }
        let tok = Handle(tok);
        let name = win::z(&win::w("SeBackupPrivilege"));
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: a NUL-terminated name, one LUID out.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } == 0 {
            return Err(win::last_error());
        }
        let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
        // SAFETY: one privilege; no previous state asked.
        if unsafe { AdjustTokenPrivileges(tok.0, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            return Err(win::last_error());
        }
        // Success with ERROR_NOT_ALL_ASSIGNED means the token does not hold it.
        match win::last_error() {
            0 => Ok(()),
            e => Err(e),
        }
    }

    /// A security descriptor whose DACL allows only the current user and elevated Administrators
    /// (read and write).
    pub struct UserOnly {
        _token_user: Vec<u64>,
        _admins: Vec<u64>,
        _acl: Vec<u64>,
        pub sd: Box<SECURITY_DESCRIPTOR>,
    }

    /// The pipe's rule, VibePerf's: the current user, plus BUILTIN\Administrators so that a
    /// standard user who types an administrator's password at the prompt gets a helper that can
    /// connect (it runs as that administrator, not as this user). Only an elevated token holds
    /// Administrators as a group that grants anything; an unelevated administrator's token holds
    /// it deny-only, so the ACE never admits an unelevated program. Who may open the pipe is not
    /// the gate: both ends still check that the other is the launched process running this very
    /// exe.
    pub fn user_only() -> Option<UserOnly> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return None;
        }
        let tok = Handle(tok);
        let mut need = 0u32;
        unsafe { GetTokenInformation(tok.0, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
        if unsafe { GetTokenInformation(tok.0, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } == 0 {
            return None;
        }
        // SAFETY: the buffer holds a TOKEN_USER written by the call above.
        let sid = unsafe { (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid };
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = (admins.len() * 8) as u32;
        // SAFETY: a buffer of `admins_len` bytes for the well-known SID; no domain needed.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return None;
        }
        let admins_sid: PSID = admins.as_mut_ptr().cast();
        let acl_len = size_of::<ACL>() + 2 * size_of::<ACCESS_ALLOWED_ACE>() + sid_len + admins_len as usize;
        let mut acl = vec![0u64; acl_len.div_ceil(8)];
        let pacl = acl.as_mut_ptr() as *mut ACL;
        // SAFETY: an ACL buffer of `acl_len` bytes, sized for one ACE for the user's SID and one
        // for the Administrators SID; both SIDs live in buffers that outlive the calls.
        unsafe {
            if InitializeAcl(pacl, acl_len as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, sid) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, admins_sid) == 0
            {
                return None;
            }
        }
        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let psd = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: a descriptor in our memory with the DACL above (both outlive the pipe's creation).
        unsafe {
            if InitializeSecurityDescriptor(psd, 1) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 {
                return None;
            }
        }
        Some(UserOnly { _token_user: tu, _admins: admins, _acl: acl, sd })
    }

    /// The app's end of the pipe: one instance, overlapped, this user and elevated
    /// Administrators only, no remote clients.
    pub fn create_server(name: &str) -> Result<Handle, String> {
        let sec = user_only().ok_or("the pipe's access rules could not be made")?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let w = win::z(&win::w(name));
        // SAFETY: a NUL-terminated name and attributes that live through the call.
        let h = unsafe { CreateNamedPipeW(w.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 64 * 1024, 64 * 1024, 0, &sa) };
        drop(sec);
        Handle::valid(h).ok_or_else(|| format!("the pipe did not open ({})", crate::host::error_text(win::last_error())))
    }

    pub fn event() -> Handle {
        // SAFETY: an unnamed manual-reset event.
        Handle(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
    }

    pub fn overlapped(ev: &Handle) -> OVERLAPPED {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        ov
    }

    pub enum End {
        Done(u32),
        Deadline,
        Stopped,
        ProcessGone,
        Error(u32),
    }

    /// Wait for an overlapped operation until done, `deadline`, `stop`, or `process` ends;
    /// anything but done cancels it first (and waits for the cancel).
    pub fn wait(h: HANDLE, ov: &mut OVERLAPPED, deadline: Option<Instant>, stop: &AtomicBool, process: HANDLE) -> End {
        loop {
            let mut n = 0u32;
            // SAFETY: the operation started on `h` with `ov`; a 100 ms wait.
            if unsafe { GetOverlappedResultEx(h, ov, &mut n, 100, 0) } != 0 {
                return End::Done(n);
            }
            let e = win::last_error();
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                return End::Error(e);
            }
            let why = if deadline.is_some_and(|d| Instant::now() >= d) {
                Some(End::Deadline)
            } else if stop.load(Ordering::SeqCst) {
                Some(End::Stopped)
            } else if !process.is_null() && unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                Some(End::ProcessGone)
            } else {
                None
            };
            if let Some(w) = why {
                // SAFETY: cancel our own operation, then wait for it to finish with `ov`.
                unsafe {
                    CancelIoEx(h, ov);
                    let mut n = 0u32;
                    GetOverlappedResult(h, ov, &mut n, 1);
                }
                return w;
            }
        }
    }

    /// Write all of `b` on an overlapped handle (at most `limit`).
    pub fn write_all(h: HANDLE, b: &[u8], limit: Duration) -> bool {
        let ev = event();
        let mut ov = overlapped(&ev);
        let never = AtomicBool::new(false);
        // SAFETY: an overlapped write of `b`, waited for before `b` goes.
        let r = unsafe { WriteFile(h, b.as_ptr(), b.len() as u32, std::ptr::null_mut(), &mut ov) };
        if r == 0 && win::last_error() != ERROR_IO_PENDING {
            return false;
        }
        matches!(wait(h, &mut ov, Some(Instant::now() + limit), &never, std::ptr::null_mut()), End::Done(n) if n as usize == b.len())
    }

    /// One overlapped read into `buf`, until data, the pipe's end, or `stop`. Ok(0): ended.
    pub fn read_some(h: HANDLE, buf: &mut [u8], stop: &AtomicBool, deadline: Option<Instant>) -> Result<usize, u32> {
        let ev = event();
        let mut ov = overlapped(&ev);
        // SAFETY: an overlapped read into `buf`, waited for before `buf` is used.
        let r = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ov) };
        if r == 0 {
            let e = win::last_error();
            if e == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            if e != ERROR_IO_PENDING {
                return Err(e);
            }
        }
        match wait(h, &mut ov, deadline, stop, std::ptr::null_mut()) {
            End::Done(n) => Ok(n as usize),
            End::Error(ERROR_BROKEN_PIPE) => Ok(0),
            End::Error(e) => Err(e),
            _ => Err(ERROR_TIMEOUT),
        }
    }

    /// The relaunch: this exe (from its final path), elevated, with the helper's arguments.
    /// Blocks until the UAC prompt is answered. Ok(process handle), or Err(code): 1223 is "the
    /// user said no".
    pub fn relaunch(pipe: &str, hwnd: isize) -> Result<Handle, u32> {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let file = win::z(&launch_path().ok_or(ERROR_FILE_NOT_FOUND)?);
        let params = win::z(&win::w(&format!("--helper {JOB} {pipe}")));
        let verb = win::z(&win::w("runas"));
        // SAFETY: COM for the shell on this thread; the struct's strings outlive the call.
        unsafe {
            CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = 0;
            if ShellExecuteExW(&mut info) == 0 {
                return Err(GetLastError());
            }
            Handle::valid(info.hProcess).ok_or(ERROR_INVALID_HANDLE)
        }
    }

    /// The helper's end: connect at identification level, check the server is this exe, open
    /// its process for handles. Returns the pipe and the app's process, or the helper's exit
    /// code: `EXIT_WRONG_PIPE`, or `EXIT_NO_REACH` when the app's process cannot be asked or
    /// opened for handles (the helper runs as an administrator of another account, whom Windows
    /// keeps out of this user's processes). Nothing is written to a server that was not proved.
    pub fn connect(pipe: &str) -> Result<(Handle, Handle), i32> {
        let w = win::z(&win::w(pipe));
        for _ in 0..3 {
            // SAFETY: a NUL-terminated name; the handle is owned below.
            let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut()) };
            let Some(h) = Handle::valid(h) else {
                if win::last_error() == ERROR_PIPE_BUSY {
                    // SAFETY: a NUL-terminated name; a bounded wait.
                    unsafe { WaitNamedPipeW(w.as_ptr(), 2000) };
                    continue;
                }
                return Err(EXIT_WRONG_PIPE);
            };
            let mut server = 0u32;
            // SAFETY: our pipe handle and an out value.
            if unsafe { GetNamedPipeServerProcessId(h.0, &mut server) } == 0 {
                return Err(EXIT_WRONG_PIPE);
            }
            let mine = own_exe().ok_or(EXIT_WRONG_PIPE)?;
            let theirs = image_of(server).ok_or(EXIT_NO_REACH)?;
            if !same_file(&mine, &theirs) {
                return Err(EXIT_WRONG_PIPE);
            }
            // SAFETY: the checked server's process, for duplicating handles into it only.
            let p = Handle::valid(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, server) }).ok_or(EXIT_NO_REACH)?;
            return Ok((h, p));
        }
        Err(EXIT_WRONG_PIPE)
    }

    /// A handle of ours duplicated into `process` (same access); ours is closed by the caller.
    pub fn duplicate_into(h: HANDLE, process: HANDLE) -> Result<u64, u32> {
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: our own open handle into the app's process with the same access.
        if unsafe { DuplicateHandle(GetCurrentProcess(), h, process, &mut out, 0, 0, DUPLICATE_SAME_ACCESS) } == 0 {
            return Err(win::last_error());
        }
        Ok(out as usize as u64)
    }

    pub fn file_type(h: HANDLE) -> u32 {
        // SAFETY: a plain query.
        unsafe { GetFileType(h) }
    }
}

pub use sys::{elevated, same_file};

// ---------- the helper's side ----------

/// The helper's exit code when the pipe or its server was wrong.
pub const EXIT_WRONG_PIPE: i32 = 5;
/// The helper's exit code when the app's process could not be asked or opened for handles: the
/// helper runs as an administrator of another account (a standard user typed an administrator's
/// password at the prompt), and Windows still kept it out of this user's process although the
/// app let elevated Administrators in first. The app reads it to say so in plain words.
pub const EXIT_NO_REACH: i32 = 8;

/// The helper's whole life (`VibeRescue.exe --helper rescue-open <pipe>`): the exit code.
/// 0 done (the pipe closed, Done, or 15 minutes without a request or a ping), 2 bad arguments,
/// 3 not elevated, 4 the hard limit, 5 the pipe or its server was wrong, 6 a request out of
/// shape, 7 stuck (too many opens hung on the disk: the app was told), 8 the app's process out
/// of reach (`EXIT_NO_REACH`).
pub fn run_helper(args: &[String]) -> i32 {
    let Some(pipe) = parse_args(args) else { return 2 };
    if !sys::elevated() {
        return 3;
    }
    std::thread::spawn(|| {
        std::thread::sleep(HARD_LIMIT);
        // SAFETY: ends this process; Windows closes its handles with it.
        unsafe { windows_sys::Win32::System::Threading::ExitProcess(4) };
    });
    let (pipe, app) = match sys::connect(&pipe) {
        Ok(x) => x,
        Err(code) => return code,
    };
    let privilege = sys::enable_backup();
    serve_helper(Arc::new(pipe), app, privilege, IDLE)
}

/// Tests: what a worker does before an open (a disk whose opens hang).
pub type BeforeOpen = Arc<dyn Fn(&[u16]) + Send + Sync>;

/// How the helper watches itself (the tests make it quick, and can make an open hang).
#[derive(Clone)]
pub struct Tuning {
    /// Without a request or a ping for this long, the helper ends.
    pub idle: Duration,
    /// An open running longer than this is abandoned: cancelled, and its worker replaced so the
    /// other requests go on (RESCUE-9).
    pub hung: Duration,
    /// Abandoned opens still stuck on the disk: at this many the helper says it is stuck and ends
    /// (the threads it would need are bounded).
    pub max_stuck: usize,
    /// Tests: called on the worker before each open (a disk whose open never returns).
    pub before_open: Option<BeforeOpen>,
}

impl Tuning {
    pub fn new(idle: Duration) -> Tuning {
        Tuning { idle, hung: OPEN_WAIT, max_stuck: MAX_STUCK, before_open: None }
    }
}

/// Opens at once (worker threads).
pub const WORKERS: usize = 4;
/// Abandoned opens still stuck before the helper gives up.
pub const MAX_STUCK: usize = 16;

/// One open thread: since when it is in an open (0: idle), and whether it was given up on.
struct Worker {
    st: Mutex<(u64, bool)>,
    thread: Option<Handle>,
}

type Job = (u32, u8, Vec<u16>);
type SendFn = Arc<dyn Fn(&[u8]) -> bool + std::marker::Send + Sync>;

/// The open threads and their watchdog.
struct Pool {
    workers: Mutex<Vec<Arc<Worker>>>,
    /// Abandoned workers whose open has not come back yet.
    stuck: AtomicU32,
    rx: Arc<Mutex<std::sync::mpsc::Receiver<Job>>>,
    root: Arc<Root>,
    app: Arc<Handle>,
    send: SendFn,
    tuning: Tuning,
}

impl Pool {
    fn spawn(self: &Arc<Self>) {
        let pool = self.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Arc<Worker>>();
        let _ = std::thread::Builder::new().name("helper-open".into()).spawn(move || {
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
            let mut h: HANDLE = std::ptr::null_mut();
            // SAFETY: a real handle to this thread from its pseudo handle; closed by `Handle`.
            let ok = unsafe { DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &mut h, 0, 0, DUPLICATE_SAME_ACCESS) } != 0;
            let me = Arc::new(Worker { st: Mutex::new((0, false)), thread: if ok { Handle::valid(h) } else { None } });
            let _ = tx.send(me.clone());
            loop {
                let job = pool.rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok((id, kind, rel)) = job else { return };
                me.st.lock().unwrap_or_else(|e| e.into_inner()).0 = win::now_ms().max(1);
                if let Some(f) = &pool.tuning.before_open {
                    f(&rel);
                }
                let r = open_for_app(&pool.root, kind, &rel, pool.app.0);
                let abandoned = {
                    let mut st = me.st.lock().unwrap_or_else(|e| e.into_inner());
                    st.0 = 0;
                    st.1
                };
                // A late answer still goes to the app, which closes a handle it gave up on.
                let ok = (pool.send)(&match r {
                    Ok(h) => opened(id, h),
                    Err(c) => open_fail(id, c),
                });
                if abandoned {
                    pool.stuck.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                if !ok {
                    return;
                }
            }
        });
        if let Ok(w) = rx.recv() {
            self.workers.lock().unwrap_or_else(|e| e.into_inner()).push(w);
        }
    }

    /// The watchdog's look: an open past its time is cancelled and its worker replaced. Ok(false):
    /// too many are stuck now (the app is told; the helper ends).
    fn watch(self: &Arc<Self>) -> bool {
        let now = win::now_ms();
        let hung = self.tuning.hung.as_millis() as u64;
        let mut fresh = 0;
        {
            let mut ws = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            ws.retain(|w| {
                let mut st = w.st.lock().unwrap_or_else(|e| e.into_inner());
                if st.0 != 0 && now.saturating_sub(st.0) >= hung {
                    st.1 = true;
                    self.stuck.fetch_add(1, Ordering::SeqCst);
                    if let Some(t) = &w.thread {
                        // SAFETY: the worker's own thread handle; cancels its pending synchronous
                        // I/O only (an open the disk does not answer).
                        unsafe { windows_sys::Win32::System::IO::CancelSynchronousIo(t.0) };
                    }
                    fresh += 1;
                    return false;
                }
                true
            });
        }
        if self.stuck.load(Ordering::SeqCst) as usize >= self.tuning.max_stuck {
            (self.send)(&error(stage::STUCK, self.stuck.load(Ordering::SeqCst)));
            return false;
        }
        for _ in 0..fresh {
            self.spawn();
        }
        true
    }
}

/// After the connect: hello, the root, then opens until the end. Shared with the tests, which
/// play the helper on a thread of their own (unelevated, without the privilege).
pub fn serve_helper(pipe: Arc<Handle>, app: Handle, privilege: Result<(), u32>, idle: Duration) -> i32 {
    serve_helper_with(pipe, app, privilege, Tuning::new(idle))
}

pub fn serve_helper_with(pipe: Arc<Handle>, app: Handle, privilege: Result<(), u32>, tuning: Tuning) -> i32 {
    let send: SendFn = {
        let pipe = pipe.clone();
        let lock = Arc::new(Mutex::new(()));
        Arc::new(move |b: &[u8]| {
            let _g = lock.lock().unwrap_or_else(|e| e.into_inner());
            sys::write_all(pipe.0, b, Duration::from_secs(10))
        })
    };
    if !send(&hello(std::process::id())) {
        return 5;
    }
    if let Err(code) = privilege {
        send(&error(stage::PRIVILEGE, code));
        return 0;
    }
    let last = Arc::new(AtomicU64::new(win::now_ms()));
    let stop = Arc::new(AtomicBool::new(false));
    let stuck = Arc::new(AtomicBool::new(false));
    {
        let (last, stop, idle) = (last.clone(), stop.clone(), tuning.idle);
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
                if win::now_ms().saturating_sub(last.load(Ordering::SeqCst)) > idle.as_millis() as u64 {
                    stop.store(true, Ordering::SeqCst);
                }
            }
        });
    }
    let mut dec = Decoder::new(false);
    let mut buf = vec![0u8; 64 * 1024];
    let mut root: Option<Arc<Root>> = None;
    let (tx, rx) = std::sync::mpsc::channel::<Job>();
    let rx = Arc::new(Mutex::new(rx));
    let app = Arc::new(app);
    loop {
        let n = match sys::read_some(pipe.0, &mut buf, &stop, None) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        last.store(win::now_ms(), Ordering::SeqCst);
        let msgs = match dec.push(&buf[..n]) {
            Ok(m) => m,
            Err(_) => {
                send(&error(stage::REQUEST, 0));
                stop.store(true, Ordering::SeqCst);
                return 6;
            }
        };
        for m in msgs {
            match m {
                Msg::Root(r) => match open_root(&r) {
                    Ok(x) => {
                        let x = Arc::new(x);
                        root = Some(x.clone());
                        // The open threads, now that there is a root, and their watchdog.
                        let pool = Arc::new(Pool { workers: Mutex::new(Vec::new()), stuck: AtomicU32::new(0), rx: rx.clone(), root: x, app: app.clone(), send: send.clone(), tuning: tuning.clone() });
                        for _ in 0..WORKERS {
                            pool.spawn();
                        }
                        let (stop, stuck) = (stop.clone(), stuck.clone());
                        let every = (tuning.hung / 4).clamp(Duration::from_millis(20), Duration::from_secs(1));
                        std::thread::spawn(move || {
                            while !stop.load(Ordering::SeqCst) {
                                std::thread::sleep(every);
                                if !pool.watch() {
                                    stuck.store(true, Ordering::SeqCst);
                                    stop.store(true, Ordering::SeqCst);
                                }
                            }
                        });
                        if !send(&root_ok()) {
                            return 5;
                        }
                    }
                    Err(code) => {
                        send(&error(stage::ROOT, code));
                        stop.store(true, Ordering::SeqCst);
                        return 0;
                    }
                },
                Msg::Open { id, kind, rel } => {
                    if root.is_none() || !valid_request(kind, &rel) {
                        send(&open_fail(id, ERROR_INVALID_PARAMETER));
                    } else {
                        let _ = tx.send((id, kind, rel));
                    }
                }
                Msg::Done => {
                    stop.store(true, Ordering::SeqCst);
                    return 0;
                }
                _ => {}
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    if stuck.load(Ordering::SeqCst) { 7 } else { 0 }
}

/// The root as asked, its final path (GUID form) and its identity.
type Root = (Vec<u16>, Vec<u16>, Ident);

/// The root the app asks for: in shape, on a local disk volume, opened (its final path and
/// identity are what every open is checked against).
fn open_root(root: &[u16]) -> Result<Root, u32> {
    if !valid_root(root) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let vol = &root[..49];
    let z = win::z(vol);
    // SAFETY: a NUL-terminated volume root.
    let t = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(z.as_ptr()) };
    if t != 2 && t != 3 {
        return Err(ERROR_NOT_SUPPORTED); // only fixed and removable disk volumes
    }
    let h = crate::source::create(root, true, false)?;
    let final_path = win::final_path(&h, true).ok_or_else(win::last_error)?;
    let ident = win::handle_ident(&h).ok_or_else(win::last_error)?;
    Ok((root.to_vec(), final_path, ident))
}

/// One open, as the app would open it, checked to lie under the root, then duplicated into the
/// app. The helper's own handle is closed either way.
fn open_for_app(root: &Root, kind: u8, rel: &[u16], app: HANDLE) -> Result<u64, u32> {
    let (r, root_final, root_ident) = root;
    let path = win::join(r, rel);
    let h = crate::source::create(&path, kind == OPEN_FOLDER, kind == OPEN_DATA_REPARSE)?;
    let fp = win::final_path(&h, true).ok_or_else(win::last_error)?;
    let id = win::handle_ident(&h);
    if !id.is_some_and(|i| i.serial == root_ident.serial && i.serial != 0) || !under_root(&fp, root_final) {
        return Err(ERROR_ACCESS_DENIED);
    }
    sys::duplicate_into(h.0, app)
}

// ---------- the app's side ----------

/// A running helper session: opens go through it, answers come back on its reader thread.
pub struct Session {
    pipe: Arc<Handle>,
    /// The helper's process (None in tests that play it on a thread).
    process: Option<Handle>,
    pending: Mutex<HashMap<u32, Sender<Result<u64, u32>>>>,
    next: AtomicU32,
    alive: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    /// The root as given (GUID form), its final path and identity.
    root: Vec<u16>,
    root_final: Vec<u16>,
    root_ident: Ident,
    /// The app read through a handle the helper opened since the last ping (RESCUE-3).
    touched: AtomicBool,
    /// Holds of a job busy without reading (a part read back): pinged as if read (R-RESCUE-2).
    busy: AtomicU32,
    /// How often a reading app pings the helper (a third of its idle time).
    ping_ms: AtomicU64,
    /// The helper said it gave up: too many of its opens hung on the disk (RESCUE-9).
    stuck: AtomicBool,
    late_closed: AtomicU32,
    gap_ms: AtomicU64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({})", win::lossy(&self.root))
    }
}

impl Session {
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// The app read through a handle the helper opened: the helper's idle clock starts again at
    /// the next ping (so one long file never ends it; a paused job does not ping).
    pub fn touch(&self) {
        self.touched.store(true, Ordering::Relaxed);
    }

    /// The job is busy without reading (a part read back from the destination, minutes for a big
    /// one on USB): pinged as if it read, until the hold is dropped (R-RESCUE-2). A paused job
    /// holds nothing.
    pub fn hold(self: &Arc<Self>) -> crate::source::Hold {
        struct Busy(Arc<Session>);
        impl Drop for Busy {
            fn drop(&mut self) {
                self.0.busy.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.busy.fetch_add(1, Ordering::SeqCst);
        crate::source::Hold::of(Box::new(Busy(self.clone())))
    }

    /// Tests: ping this often (the helper's idle time is theirs too).
    #[doc(hidden)]
    pub fn set_ping(&self, every: Duration) {
        self.ping_ms.store(every.as_millis() as u64, Ordering::SeqCst);
    }

    /// The helper is told to end (Done), and the pipe closes.
    pub fn close(&self) {
        let _ = sys::write_all(self.pipe.0, &done_msg(), Duration::from_secs(2));
        self.stop.store(true, Ordering::SeqCst);
        self.alive.store(false, Ordering::SeqCst);
        // SAFETY: cancels the reader thread's pending read on our pipe.
        unsafe { windows_sys::Win32::System::IO::CancelIoEx(self.pipe.0, std::ptr::null()) };
        for (_, tx) in self.pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let _ = tx.send(Err(ERROR_BROKEN_PIPE));
        }
    }

    /// Tests: end the helper's process as a crash would.
    pub fn kill(&self) {
        if let Some(p) = &self.process {
            // SAFETY: the helper's process, which we started.
            unsafe { windows_sys::Win32::System::Threading::TerminateProcess(p.0, 9) };
        }
    }

    /// One open through the helper, checked when it comes back.
    /// Why opens cannot go through it now: it gave up on the disk, or it is gone.
    fn gone(&self) -> crate::source::Fail {
        if self.stuck.load(Ordering::SeqCst) { crate::source::Fail::HelperStuck } else { crate::source::Fail::HelperGone }
    }

    /// Tests: late handles this session closed (answers to opens it had given up on).
    #[doc(hidden)]
    pub fn late_closed(&self) -> u32 {
        self.late_closed.load(Ordering::SeqCst)
    }

    /// Tests: a pause between an open's timeout and its giving up (the window in which a late
    /// answer can land).
    #[doc(hidden)]
    pub fn set_timeout_gap(&self, gap: Duration) {
        self.gap_ms.store(gap.as_millis() as u64, Ordering::SeqCst);
    }

    fn close_late(&self, h: u64) {
        close_foreign(h);
        self.late_closed.fetch_add(1, Ordering::SeqCst);
    }

    pub fn open(&self, rel: &[u16], kind: u8, limit: Duration) -> Result<Handle, crate::source::Fail> {
        use crate::source::Fail;
        if !self.alive() {
            return Err(self.gone());
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
        if !sys::write_all(self.pipe.0, &open_msg(id, kind, rel), Duration::from_secs(10)) {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            return Err(self.gone());
        }
        match rx.recv_timeout(limit) {
            Ok(Ok(v)) => {
                let h = Handle::valid(v as usize as HANDLE).ok_or(Fail::Os(ERROR_INVALID_HANDLE))?;
                // The handle is ours now: it must be a file of the root's volume, at the path asked.
                let ok = sys::file_type(h.0) == windows_sys::Win32::Storage::FileSystem::FILE_TYPE_DISK
                    && win::final_path(&h, true).is_some_and(|fp| handle_matches(&fp, win::handle_ident(&h), &self.root_final, &self.root_ident, rel));
                if ok { Ok(h) } else { Err(Fail::Os(ERROR_INVALID_HANDLE)) }
            }
            Ok(Err(ERROR_BROKEN_PIPE)) => Err(self.gone()),
            Ok(Err(code)) => Err(Fail::Os(code)),
            Err(_) => {
                let gap = self.gap_ms.load(Ordering::SeqCst);
                if gap > 0 {
                    std::thread::sleep(Duration::from_millis(gap));
                }
                // Open hung. Its answer still to come is closed by the reader thread; one the
                // reader already took is on its way here, and is closed here (RESCUE-14).
                let waiting = self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                if waiting.is_none()
                    && let Ok(Ok(h)) = rx.recv()
                {
                    self.close_late(h);
                }
                if self.alive() { Err(Fail::Timeout) } else { Err(self.gone()) }
            }
        }
    }
}

/// The source layer's opener through a helper session (which the window can replace after the
/// helper ended and was asked again).
pub struct HelperOpener {
    pub session: Arc<Mutex<Option<Arc<Session>>>>,
}

impl crate::source::Opener for HelperOpener {
    fn touch(&self) {
        if let Some(s) = self.session.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            s.touch();
        }
    }

    fn hold(&self) -> crate::source::Hold {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or_else(crate::source::Hold::none, |s| s.hold())
    }

    fn open(&self, rel: &[u16], folder: bool, data_reparse: bool, limit: Duration, _g: &crate::source::Guard) -> Result<Handle, crate::source::Fail> {
        let s = self.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(s) = s else { return Err(crate::source::Fail::HelperGone) };
        let kind = if folder { OPEN_FOLDER } else if data_reparse { OPEN_DATA_REPARSE } else { OPEN_FILE };
        s.open(rel, kind, limit)
    }
}

/// Why a helper that connected ended before it answered, from its exit code (None: unknown).
/// The words for `EXIT_NO_REACH` show only when the helper still could not reach the app.
pub fn ended_words(code: Option<u32>) -> String {
    match code {
        Some(c) if c == EXIT_NO_REACH as u32 => "it ran as the administrator whose password was typed, and Windows did not let it check VibeRescue and hand it files, so nothing was read. Sign in to Windows as that administrator and run VibeRescue there, or use an account that is an administrator itself".into(),
        _ => "the helper ended before it answered".into(),
    }
}

/// The helper Windows started connected, but its exe could not be checked through the handle
/// the launch gave back.
pub fn unchecked_helper() -> String {
    "Windows started it, but VibeRescue could not check that it is VibeRescue, so it was closed and nothing was read".into()
}

/// The alarm for a process on the helper's pipe that is not the one VibeRescue started.
pub const STRANGER: &str = "something else connected to the helper's pipe: it was closed";

/// How long the app waits for a helper that broke off to end, to read why from its exit code.
/// Only a failure waits this long; a helper ending on its own takes far less, even on a busy PC.
const ENDED_WAIT: Duration = Duration::from_secs(5);

/// After the connect: the helper's hello (its pid must be the client's), the root, the reader
/// thread. `pid` is the process we started.
fn session(pipe: Handle, process: Option<Handle>, pid: u32, root: &[u16]) -> Start {
    let pipe = Arc::new(pipe);
    let stop = Arc::new(AtomicBool::new(false));
    let mut dec = Decoder::new(true);
    let mut buf = vec![0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut got: Vec<Msg> = Vec::new();
    // Hello, then the root's answer. A root that could not be sent waits for what the helper
    // says (it may have ended with an Error right after its Hello).
    let mut sent_root = false;
    let mut broke = false;
    loop {
        let n = match sys::read_some(pipe.0, &mut buf, &stop, Some(deadline)) {
            Ok(0) if broke => return Start::Failed("the helper's pipe broke".into()),
            Ok(0) => {
                // Its exit code says why (it writes nothing to a pipe whose server it could not prove).
                let code = process.as_ref().and_then(|p| sys::exit_code(p.0, ENDED_WAIT));
                return Start::NeverConnected(ended_words(code));
            }
            Ok(n) => n,
            Err(e) => return Start::Failed(format!("the helper did not answer ({})", crate::host::error_text(e))),
        };
        match dec.push(&buf[..n]) {
            Ok(m) => got.extend(m),
            Err(e) => return Start::Failed(e),
        }
        while !got.is_empty() {
            match got.remove(0) {
                Msg::Hello { pid: p } if p == pid => {
                    if !sent_root {
                        sent_root = true;
                        broke = !sys::write_all(pipe.0, &root_msg(root), Duration::from_secs(10));
                    }
                }
                Msg::Hello { .. } => return Start::Failed("the helper said it was another process".into()),
                Msg::Error { stage, code } => return Start::Failed(stage_words(stage, code)),
                Msg::RootOk => return finish_session(pipe, process, root, stop, dec),
                _ => return Start::Failed("the helper answered out of order".into()),
            }
        }
    }
}

fn finish_session(pipe: Arc<Handle>, process: Option<Handle>, root: &[u16], stop: Arc<AtomicBool>, mut dec: Decoder) -> Start {
    // What every handle is checked against: the root as the app built it (a GUID-form final
    // path), and its volume's serial (the volume's root is always readable; the root folder of
    // another user's profile may not be).
    let root_final = if root.len() > 49 && root.last() == Some(&win::BACKSLASH) { root[..root.len() - 1].to_vec() } else { root.to_vec() };
    let vol = &root[..49.min(root.len())];
    let serial = win::open_meta(vol).ok().and_then(|h| win::handle_ident(&h)).map_or(0, |i| i.serial);
    let root_ident = Ident { serial, id: [0; 16] };
    let s = Arc::new(Session {
        pipe: pipe.clone(),
        process,
        pending: Mutex::new(HashMap::new()),
        next: AtomicU32::new(1),
        alive: Arc::new(AtomicBool::new(true)),
        stop: stop.clone(),
        root: root.to_vec(),
        root_final,
        root_ident,
        touched: AtomicBool::new(false),
        busy: AtomicU32::new(0),
        ping_ms: AtomicU64::new(IDLE.as_millis() as u64 / 3),
        stuck: AtomicBool::new(false),
        late_closed: AtomicU32::new(0),
        gap_ms: AtomicU64::new(0),
    });
    // The keep-alive: while the app reads through the helper's handles, or is busy for the job
    // without reading (a hold), a ping now and then.
    let weak = Arc::downgrade(&s);
    let _ = std::thread::Builder::new().name("helper-ping".into()).stack_size(64 * 1024).spawn(move || {
        let mut last = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let Some(s) = weak.upgrade() else { return };
            if !s.alive() {
                return;
            }
            if last.elapsed().as_millis() as u64 >= s.ping_ms.load(Ordering::SeqCst) {
                last = Instant::now();
                let read = s.touched.swap(false, Ordering::Relaxed);
                if (read || s.busy.load(Ordering::SeqCst) > 0) && !sys::write_all(s.pipe.0, &ping_msg(), Duration::from_secs(10)) {
                    return;
                }
            }
        }
    });
    let weak = Arc::downgrade(&s);
    std::thread::Builder::new()
        .name("helper-pipe".into())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = match sys::read_some(pipe.0, &mut buf, &stop, None) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let Ok(msgs) = dec.push(&buf[..n]) else { break };
                let Some(s) = weak.upgrade() else { break };
                let mut stuck = false;
                for m in msgs {
                    let (id, r) = match m {
                        Msg::Opened { id, handle } => (id, Ok(handle)),
                        Msg::OpenFail { id, code } => (id, Err(code)),
                        Msg::Error { stage: stage::STUCK, .. } => {
                            s.stuck.store(true, Ordering::SeqCst);
                            stuck = true;
                            continue;
                        }
                        _ => continue,
                    };
                    let tx = s.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    match tx {
                        Some(tx) => {
                            if let Err(std::sync::mpsc::SendError(Ok(h))) = tx.send(r) {
                                s.close_late(h);
                            }
                        }
                        // An answer nobody waits for (a hung open given up on): its handle goes.
                        None => {
                            if let Ok(h) = r {
                                s.close_late(h);
                            }
                        }
                    }
                }
                if stuck {
                    break;
                }
            }
            if let Some(s) = weak.upgrade() {
                s.alive.store(false, Ordering::SeqCst);
                for (_, tx) in s.pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
                    let _ = tx.send(Err(ERROR_BROKEN_PIPE));
                }
            }
        })
        .ok();
    Start::Ready(s)
}

/// A handle value the helper put into this process that nobody wants.
fn close_foreign(h: u64) {
    if let Some(h) = Handle::valid(h as usize as HANDLE) {
        drop(h);
    }
}

/// Start the helper for `root` (a `\\?\Volume{…}\<folder>` path): the pipe, the relaunch (one
/// UAC prompt), the connect with both identity checks, the root. On the calling (worker) thread.
pub fn start(root: &[u16], hwnd: isize, stop: &AtomicBool) -> Start {
    start_with(root, stop, |name| {
        // The helper may run as another account's administrator (a password typed at the
        // prompt): let it check this process and hand it files. If that fails, the helper says
        // so by its exit code.
        let _ = sys::admit_admins();
        sys::relaunch(name, hwnd)
    })
}

/// `start` with the launch given (the tests launch a process of their own): listen on the pipe,
/// launch, wait for the connect, check the client, then the session.
fn start_with(root: &[u16], stop: &AtomicBool, launch: impl FnOnce(&str) -> Result<Handle, u32>) -> Start {
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, GetNamedPipeClientProcessId};
    let name = pipe_name(&win::random16());
    let server = match sys::create_server(&name) {
        Ok(h) => h,
        Err(e) => return Start::Failed(e),
    };
    // Listen before the launch: a helper that connects and ends at once (one that could not
    // reach the app) is still seen connecting, and its exit code says why.
    let ev = sys::event();
    let mut ov = sys::overlapped(&ev);
    // SAFETY: an overlapped connect on our pipe; `ov` and its event live until the connect is
    // done, or cancelled and finished (below, or in `sys::wait`).
    let r = unsafe { ConnectNamedPipe(server.0, &mut ov) };
    let err = win::last_error();
    let pending = if r != 0 || err == ERROR_PIPE_CONNECTED {
        false
    } else if err == ERROR_IO_PENDING {
        true
    } else {
        return Start::Failed(format!("the pipe did not wait ({})", crate::host::error_text(err)));
    };
    let process = match launch(&name) {
        Ok(p) => p,
        Err(e) => {
            if pending {
                // SAFETY: cancel our own connect, then wait for it to finish with `ov`.
                unsafe {
                    windows_sys::Win32::System::IO::CancelIoEx(server.0, &ov);
                    let mut n = 0u32;
                    windows_sys::Win32::System::IO::GetOverlappedResult(server.0, &ov, &mut n, 1);
                }
            }
            return if e == ERROR_CANCELLED { Start::Declined } else { Start::Failed(format!("the helper did not start ({})", crate::host::error_text(e))) };
        }
    };
    // SAFETY: the process we started.
    let pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(process.0) };
    if pending {
        match sys::wait(server.0, &mut ov, Some(Instant::now() + CONNECT_WAIT), stop, process.0) {
            sys::End::Done(_) => {}
            sys::End::Deadline => return Start::NeverConnected("the helper did not connect within 2 minutes".into()),
            sys::End::Stopped => return Start::Failed("stopped".into()),
            sys::End::ProcessGone => {
                return Start::NeverConnected(match sys::exit_code(process.0, ENDED_WAIT) {
                    Some(c) if c == EXIT_NO_REACH as u32 => ended_words(Some(c)),
                    _ => "the helper ended before it connected".into(),
                });
            }
            sys::End::Error(e) => return Start::Failed(format!("the pipe failed ({})", crate::host::error_text(e))),
        }
    }
    let mut client = 0u32;
    // SAFETY: a plain query on our pipe.
    let ok = unsafe { GetNamedPipeClientProcessId(server.0, &mut client) } != 0;
    // The client must be the process we launched (by id) running this very exe, asked through
    // the handle the launch gave back: a helper running as another account's administrator
    // refuses to be opened again by its id.
    let same = match (sys::own_exe(), sys::image_of_handle(process.0)) {
        (Some(a), Some(b)) => sys::same_file(&a, &b),
        _ => false,
    };
    if !(ok && pid != 0 && client == pid && same) {
        if ok && pid != 0 && client != pid {
            return Start::Failed(STRANGER.into());
        }
        // Our helper, or a client already gone: a helper that ended says why by its code.
        return match sys::exit_code(process.0, ENDED_WAIT) {
            Some(code) => Start::NeverConnected(ended_words(Some(code))),
            None if ok => Start::Failed(unchecked_helper()),
            None => Start::Failed(STRANGER.into()),
        };
    }
    session(server, Some(process), pid, root)
}

/// Tests: the app's end on a pipe a thread of this process plays the helper on.
#[doc(hidden)]
pub fn start_local(root: &[u16], helper: impl FnOnce(String) + Send + 'static) -> Start {
    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
    let name = pipe_name(&win::random16());
    let server = match sys::create_server(&name) {
        Ok(h) => h,
        Err(e) => return Start::Failed(e),
    };
    let n2 = name.clone();
    std::thread::spawn(move || helper(n2));
    let ev = sys::event();
    let mut ov = sys::overlapped(&ev);
    let never = AtomicBool::new(false);
    // SAFETY: an overlapped connect on our pipe.
    let r = unsafe { ConnectNamedPipe(server.0, &mut ov) };
    if r == 0 && win::last_error() == ERROR_IO_PENDING && !matches!(sys::wait(server.0, &mut ov, Some(Instant::now() + Duration::from_secs(10)), &never, std::ptr::null_mut()), sys::End::Done(_)) {
        return Start::NeverConnected("no test helper".into());
    }
    session(server, None, std::process::id(), root)
}

/// Tests: play the helper on this thread (connect, check the server, serve).
#[doc(hidden)]
pub fn play_helper(pipe: &str, privilege: Result<(), u32>, idle: Duration) -> i32 {
    play_helper_with(pipe, privilege, Tuning::new(idle))
}

#[doc(hidden)]
pub fn play_helper_with(pipe: &str, privilege: Result<(), u32>, tuning: Tuning) -> i32 {
    let (p, app) = match sys::connect(pipe) {
        Ok(x) => x,
        Err(code) => return code,
    };
    serve_helper_with(Arc::new(p), app, privilege, tuning)
}

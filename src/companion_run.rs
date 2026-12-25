//! VibeRescue-cli.exe's writer half (contract 2): `run <check id>`, `resume <job>` (and
//! both under `start`), and the saved pre-flights `check` makes. The table, `sources`, `check`,
//! `jobs`, `history` and the background plumbing are `companion.rs`'s; this module carries out a
//! rescue. A rescue only READS its source: nothing on the source is ever written, renamed or
//! deleted, and the destination only gets a NEW job folder made by this command line, inside
//! which nothing that is there is ever replaced.
//!
//! THE RUN IS THE WINDOW'S RUN. The copy is the engine's own (`engine::start`: the reader with its
//! watchdog and per-read limits, pass 1 and pass 2, the writer that writes each file to its part,
//! reads it back from the destination and renames it into place never over another name, the
//! skip log and the job's record `rescue-<id>.json/.files/.log` in the window's own formats): no
//! helper (`Patient::start_helper` is declined), no raw volume access; in a shell the person
//! already elevated, the token's backup privilege is on (`companion::admin_reads`) and the
//! source's by-handle opens (backup intent) read what the window's helper opens for the window.
//! What this shell cannot read is logged as the window logs it (`denied` per item) and counted
//! (`needs_admin`). The window can show and resume a job this command line started, and this
//! command line resumes a job the window started when its lock shows that nobody holds it; a job
//! started elevated (`helper`) only from an elevated shell (`window_admin` otherwise).
//!
//! END, FORGET, DELETE: `end <job>` is the window's Stop: the job prepared exactly as a resume
//! (everything proved again), the engine started on it and stopped at once (`ctl.stop`), so the
//! engine's own close deletes the parts of unfinished files through `HeldDest` (this job's
//! pattern, named by its record) and saves the job stopped, and its records go by handle.
//! `forget <job>` is the window's Forget it: the job file saved stopped by the data folder's
//! handle, its record files deleted by handle (`delete_plain`), nothing on any disk touched.
//! `delete-job <job>` is the window's Delete: the job's file and records, by handle, under the
//! job's lock (one still saying unfinished too, once nothing holds it: the crash case).
//! The source gets no read beyond the window's own run: no pre-hash, no second pass of its own,
//! no verify by reading the source again (the engine verifies by reading the DESTINATION back).
//!
//! A CHECK BINDS, THE RUN RE-JUDGES. `check` saves a pre-flight (`checks\<id>.json` in the app's
//! own folder held as itself, written no-replace) only when its verdict is ok: the walked source
//! path with its volume serial and root id, its kind, the walked destination folder with its
//! identity, and the size counted. `run <check id>` reads it capped, checks its shape and its age
//! (24 hours) and its PC, and trusts nothing else in it: the source and the destination are
//! walked again from their drives, every refusal of `check` is judged again (the same disk, a
//! cloud placeholder on the way, inside the source or holding it, the app's own folders, a source
//! on a network drive, the disk VibeRescue runs from, disks Windows cannot tell apart unless the
//! check bound `--disks-differ`), the free space measured again, and the source's and
//! destination's identities (and a network destination's share) compared with the check's
//! (`changed` otherwise). A check is used
//! once: its mark (`<id>.mark`, no-replace) says `claimed <job>` before anything is made and
//! `started <job>` once the job's record is on disk; a claim whose job never got a record (the
//! command was killed first) is proved so and armed again.
//!
//! THE DESTINATION, BY HANDLE. A local destination is walked by the guard (`guard::walk`); one on
//! a drive letter mapped to a share (or a share a window job saved) by `net_walk`: the share's
//! root opened, every folder below it opened relative to the one above, as itself (a link refused).
//! The job folder is made inside the walked destination folder by
//! that folder's handle (never through a link), held for the whole run with no delete sharing (it
//! cannot be renamed, removed or swapped meanwhile, nor can any folder above it), and made
//! non-empty at once (the job's marker is written first). Every folder, part, sidecar, rename and
//! delete of the engine goes through `HeldDest`: relative to the held job folder, one name at a
//! time, each opened as itself (a link of any kind met there is refused, never followed), the job
//! folder re-proved (its identity, its place, not being deleted) before every folder and file
//! made. Parts are named by the job's own pattern (`<name>.<6 hex of the job id>.vrpart` and
//! `.vrsums`); only such a name is ever deleted, and only when this run made it (by identity) or
//! the job's own record names it (a resumed job); a part of another job's pattern, or one the
//! record does not name, is never deleted (`temps_unlisted`). Names from the source are a
//! stranger's: the engine's rule decides (a name with a stream, `..` or a NUL, or one over the
//! length the engine takes, is not copied and logged; a reserved device name or a trailing dot or
//! space is taken literally, as the window's verbatim writes take it).
//!
//! THE SOURCE, BY HANDLE (`HeldSource`). The source root is held; every folder and file is opened
//! relative to it, one name at a time, never through a link (on every file system: the primary
//! defence). Then each opened file is proved to be the walked one, by the source volume's file
//! system (asked once of the held root): on NTFS with an id from the listing, by its identity
//! alone (volume serial and file id; size and last write come from the open handle, as the engine
//! takes them: a directory entry keeps a stale size and time for a file open at a dirty shutdown);
//! on NTFS without a listed id, and on FAT, FAT32, exFAT, ReFS, UDF or anything unknown (a
//! listing's id need not be the handle's there), by the size and last write the walk listed. A
//! file that is not as walked is not copied (code 1006); a link met on the way, code 4395.
//!
//! RESUME PROVES AGAIN. A resumed job is the window's resume (`prepare_resume`'s steps): the
//! job's lock taken (one held is `busy`), the source found again by its volume serial, root id
//! and label and walked again, the destination walked again and its job folder found by its name
//! and marker, every refusal judged again, the records replayed. A file the record says is done
//! is skipped only when the destination still holds that very file (its identity, size and time;
//! a file the window placed on its size, looked at as itself); otherwise it is copied again (never over another name). The source is
//! never read to decide.
//!
//! PRIVATE DATA (the customer's): results and run files carry counts, sizes and the job's label;
//! `status` shows the file being copied as a relative path while a run goes (cleared at its end);
//! a report (`--report`, written by the guard's no-replace writer) names the files not copied only
//! with `--private`.

// Core's `Failure` is the error of every step here, handed straight on to the document.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Failure, J};
use crate::cli_guard::{self as guard, Checked, Protected};
use crate::companion::{self as comp, Services, Strict};
use crate::controller::SrcFacts;
use crate::engine::{Event, Pause, Setup};
use crate::identity::{self, Place, Verdict};
use crate::job::{Kind as ItemKind, Outcome as ItemOutcome, Why};
use crate::profiles::Vol;
use crate::source::{Entry, Fail, Guard, Source};
use crate::state::{self, Meta, SourceKind, Status};
use crate::win;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT, FILE_NO_INTERMEDIATE_BUFFERING, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_THROUGH};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DEV_NOT_EXIST, ERROR_DIRECTORY, ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE};

/// An object, keys in the order given.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- limits ----------

/// The saved pre-flights' folder below the jobs folder.
pub const CHECKS: &str = "checks";
/// A pre-flight's format.
pub const CHECK_FORMAT: u32 = 1;
/// The largest pre-flight read.
pub const CHECK_CAP: u64 = 64 * 1024;
/// How long a pre-flight may be used: a failing disk changes, and so does the free space.
pub const CHECK_TTL_MS: u64 = 24 * 3600 * 1000;
/// Pre-flights and their marks are pruned this long after they were made.
const CHECK_KEEP: Duration = Duration::from_secs(30 * 86_400);
/// A foreground run's time limit by default and at most; a background one may run a day.
pub const FOREGROUND_DEFAULT: &str = "110s";
pub const FOREGROUND_MAX_MS: u64 = 3_600_000;
pub const BACKGROUND_MAX: Duration = Duration::from_secs(86_400);
/// The longest relative path a run's `current` holds (characters).
pub const CURRENT_CAP: usize = 1024;
/// How many entries of the job folder a resume looks at for parts its record does not name.
const TEMPS_SCAN_CAP: usize = 500_000;
/// A report's customer line, cleaned and cut as the window cuts it.
const CUSTOMER_CAP: usize = 120;
/// What a report says in place of a customer's file name without `--private`.
const WITHHELD_NAME: &str = "(name withheld)";

// ---------- the dev hooks: pause points for kill tests ----------

/// Live checks only (dev-hooks builds with VIBERESCUE_DEV_PAUSE set to this point's name, never
/// shipped): the run says it got here (`pause-<point>.reached` in the dev home) and waits five
/// minutes, so a test can kill it right here.
#[allow(unused_variables)]
pub(crate) fn pause_point(point: &str) {
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBERESCUE_DEV_PAUSE").as_deref() == Ok(point)
        && let Some(home) = std::env::var_os("VIBERESCUE_DEV_HOME")
    {
        let _ = std::fs::write(PathBuf::from(home).join(format!("pause-{point}.reached")), b"reached");
        std::thread::sleep(Duration::from_secs(300));
    }
}

// ---------- the saved pre-flight ----------

/// A pre-flight `check` saved (`checks\<id>.json`): what the run binds to. Every field is checked
/// again at the run; none is trusted as given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckFile {
    pub format: u32,
    pub id: String,
    pub made_ms: u64,
    /// This PC (MachineGuid); never output.
    pub pc: String,
    pub source: CheckSource,
    pub dest: CheckDest,
    pub size: CheckSize,
    /// The caller stated the disks differ where Windows could not tell (`check --disks-differ`,
    /// the window's Start anyway), and the check saw them unproven. A pre-flight from before this
    /// field: false.
    #[serde(default)]
    pub disks_differ: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSource {
    /// The walked path's UTF-16 units as hex (`\\?\X:\...`, the names the volume stores).
    pub path: String,
    /// folder, profile or volume.
    pub kind: String,
    /// The volume serial and the root folder's file id (hex).
    pub serial: u64,
    pub root_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckDest {
    /// The walked folder's units as hex.
    pub path: String,
    /// Its volume serial and file id (hex).
    pub serial: u64,
    pub id: String,
    /// A destination on a drive letter mapped to a share: the share it led to (its units as hex);
    /// "" for a local one. The run refuses `changed` when the letter leads elsewhere now.
    #[serde(default)]
    pub unc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSize {
    pub complete: bool,
    pub copy_bytes: u64,
    pub files: u64,
    pub denied_folders: u64,
}

/// A pre-flight's id: 16 lower-case hex digits.
pub fn is_check_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A job's id as the window makes them: 12 lower-case hex digits.
pub fn is_job_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn kind_word(k: SourceKind) -> &'static str {
    match k {
        SourceKind::Folder => "folder",
        SourceKind::Profile => "profile",
        SourceKind::Volume => "volume",
    }
}

fn kind_of_word(w: &str) -> Option<SourceKind> {
    Some(match w {
        "folder" => SourceKind::Folder,
        "profile" => SourceKind::Profile,
        "volume" => SourceKind::Volume,
        _ => return None,
    })
}

/// Saves a pre-flight under a new id in the jobs folder's `checks`, held as itself (no-replace;
/// pre-flights over 30 days old pruned first). The id and the SHA-256 of the exact bytes written
/// (what an elevated shell binds), or the guard's word for why not.
pub fn save_check(state_dir: &Path, mut f: CheckFile) -> Result<(String, String), &'static str> {
    let folder = guard::own_folder(state_dir, &[CHECKS], true).map_err(|r| r.word())?;
    // A check whose mark names a job that still has its job file is kept however old: it is the
    // record that this command line started the job (its placed record must then be there).
    let jobs = guard::own_folder(state_dir, &[], false).ok();
    let keep: HashSet<String> = list_checks(state_dir, usize::MAX)
        .map(|(l, _, _)| l)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(f, m)| match m {
            Mark::Started(j) | Mark::Claimed(j, _) if jobs.as_ref().is_some_and(|d| d.read_capped(&format!("rescue-{j}.json"), state::META_CAP).is_ok()) => Some(f.id),
            _ => None,
        })
        .collect();
    let _ = folder.prune(&|n: &OsStr| n.to_str().and_then(|n| n.strip_suffix(".json").or_else(|| n.strip_suffix(".mark"))).is_some_and(|id| is_check_id(id) && !keep.contains(id)), CHECK_KEEP);
    for _ in 0..4 {
        f.id = win::hex(&win::random16()[..8]);
        let body = serde_json::to_vec_pretty(&f).map_err(|_| "io")?;
        match folder.write(&format!("{}.json", f.id), &body, false) {
            Ok(()) => return Ok((f.id, win::hex(&crate::hash::sha256(&body)))),
            Err(guard::AtError::Exists) => continue,
            Err(e) => return Err(e.word()),
        }
    }
    Err("exists")
}

/// What a pre-flight's mark says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Not used.
    None,
    /// A run took it for this job and had not written the job's record yet; the job folder it
    /// made, once made.
    Claimed(String, Option<ClaimedFolder>),
    /// The job of this id was started from it.
    Started(String),
}

/// The job folder a claim made on the destination: its name, its marker's nonce, its identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedFolder {
    pub name: Vec<u16>,
    pub nonce: String,
    pub id: [u8; 16],
}

fn read_mark(folder: &guard::OwnFolder, id: &str) -> Result<Mark, &'static str> {
    match folder.read_capped(&format!("{id}.mark"), 256) {
        Ok(b) => {
            let t = std::str::from_utf8(&b).map_err(|_| "damaged")?.trim_end();
            let f: Vec<&str> = t.split(' ').collect();
            if f.len() < 2 || !is_job_id(f[1]) {
                return Err("damaged");
            }
            let job = f[1].to_string();
            match (f[0], f.len()) {
                ("claimed", 2) => Ok(Mark::Claimed(job, None)),
                ("claimed", 5) => {
                    let name = win::units_unhex(f[3]).filter(|n| one_name(n)).ok_or("damaged")?;
                    let id: [u8; 16] = win::unhex(f[4]).and_then(|v| v.try_into().ok()).ok_or("damaged")?;
                    if f[2].len() != 32 || win::unhex(f[2]).is_none() {
                        return Err("damaged");
                    }
                    Ok(Mark::Claimed(job, Some(ClaimedFolder { name, nonce: f[2].to_string(), id })))
                }
                ("started", 2) => Ok(Mark::Started(job)),
                _ => Err("damaged"),
            }
        }
        Err(guard::ReadRefusal::Missing) => Ok(Mark::None),
        Err(r) => Err(r.word()),
    }
}

/// The pre-flights listed (`list_checks`): each with its mark, how many there are, how many could
/// not be read.
pub type CheckList = (Vec<(CheckFile, Mark)>, usize, usize);

/// The pre-flights saved, newest first, at most `limit` (`history`), with their marks.
pub fn list_checks(state_dir: &Path, limit: usize) -> Result<CheckList, Failure> {
    let folder = match guard::own_folder(state_dir, &[CHECKS], false) {
        Ok(f) => f,
        Err(guard::WalkRefusal::Missing { .. }) => return Ok((Vec::new(), 0, 0)),
        Err(r) => return Err(Failure::refused("VibeRescue's folder of saved checks is not a plain folder of its own on this PC, so nothing was read.", r.word())),
    };
    let listing = folder.list(10_000).map_err(|e| Failure::new("io", "VibeRescue's folder of saved checks could not be listed.").with_detail(e.word().to_string()))?;
    let mut out = Vec::new();
    let mut skipped = 0;
    for e in listing.entries.iter().filter(|e| e.is_plain_file()) {
        let Some(id) = e.name.to_str().and_then(|n| n.strip_suffix(".json")).filter(|i| is_check_id(i)) else { continue };
        match folder.read_capped(&format!("{id}.json"), CHECK_CAP).ok().and_then(|b| serde_json::from_slice::<CheckFile>(&b).ok()).filter(|f| f.id == id) {
            Some(f) => {
                let m = read_mark(&folder, id).unwrap_or(Mark::None);
                out.push((f, m));
            }
            None => skipped += 1,
        }
    }
    out.sort_by_key(|(f, _)| std::cmp::Reverse(f.made_ms));
    let total = out.len();
    out.truncate(limit);
    Ok((out, total, skipped))
}

// ---------- by-handle operations on the destination ----------

/// ERROR_REPARSE_POINT_ENCOUNTERED: a link met where a plain folder or file of the job is needed.
const LINK_MET: u32 = 4395;
const SHARE_ALL: u32 = 7;
/// A held job folder's sharing: reading and writing, never deleting (it cannot be renamed,
/// removed or swapped while held).
const PIN_SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
/// A folder step's access: list, traverse, attributes, wait.
const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
/// Offline, recall on open, recall on data access: a cloud placeholder.
const PLACEHOLDER: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;

/// `name` (one name) opened or made relative to the folder `root` by its handle (`NtCreateFile`
/// with `RootDirectory`, case-blind as every Win32 open is): the handle and whether it was made,
/// or Windows' error code.
pub(crate) fn nt_open(root: HANDLE, name: &[u16], access: u32, share: u32, disposition: u32, options: u32) -> Result<(win::Handle, bool), u32> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if !one_name(name) {
        return Err(ERROR_INVALID_NAME);
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: root, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned by `Handle` below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), 0x80, share, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        return Err(unsafe { RtlNtStatusToDosError(status) });
    }
    Ok((win::Handle(h), io.Information == 2))
}

/// One name as the engine's rule takes it (`win::clean_rel` for one part, at most 255 units): not
/// empty, not `.` or `..`, no separator, colon (a stream), slash or NUL. A reserved device name and
/// a trailing dot or space are names like any other in a relative open, as in the window's
/// verbatim writes.
pub fn one_name(n: &[u16]) -> bool {
    !n.is_empty() && n.len() <= 255 && !n.contains(&win::BACKSLASH) && win::clean_rel(n, 255)
}

/// How a handle's attributes and reparse tag are asked (`tag_info`; a test hands in a file system
/// that does not know the question).
pub(crate) type TagQuery = fn(HANDLE) -> Result<(u32, u32), u32>;

/// Attributes and reparse tag through a handle (`FileAttributeTagInfo`), or Windows' error code.
pub(crate) fn tag_info(h: HANDLE) -> Result<(u32, u32), u32> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, GetFileInformationByHandleEx};
    // SAFETY: plain data.
    let mut t: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the open handle and a buffer of the size given (9: FileAttributeTagInfo).
    let ok = unsafe { GetFileInformationByHandleEx(h, 9, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0;
    if ok { Ok((t.FileAttributes, t.ReparseTag)) } else { Err(win::last_error()) }
}

/// Attributes and reparse tag through a handle.
pub(crate) fn attrs_of(h: &win::Handle) -> Option<(u32, u32)> {
    attrs_with(h, tag_info)
}

/// `attrs_of` with the tag question given. FAT and exFAT do not know `FileAttributeTagInfo`
/// (ERROR_INVALID_PARAMETER, or "not supported"): there the attributes come from the handle's basic
/// information (`win::handle_basics`) with no tag (those file systems keep no reparse points), and
/// only attributes that still carry the reparse bit answer None.
pub(crate) fn attrs_with(h: &win::Handle, tag: TagQuery) -> Option<(u32, u32)> {
    match tag(h.0) {
        Ok(x) => Some(x),
        Err(1 | 50 | 87) => win::handle_basics(h).map(|b| b.4).filter(|a| a & REPARSE == 0).map(|a| (a, 0)),
        Err(_) => None,
    }
}

/// Links (names) and whether it is being deleted, through a handle.
fn standard_of(h: HANDLE) -> Option<(u32, bool, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_STANDARD_INFO, GetFileInformationByHandleEx};
    // SAFETY: plain data.
    let mut s: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the open handle and a buffer of the size given (1: FileStandardInfo).
    let ok = unsafe { GetFileInformationByHandleEx(h, 1, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) } != 0;
    ok.then_some((s.NumberOfLinks, s.DeletePending != 0, s.EndOfFile.max(0) as u64))
}

/// An identity through a raw handle (volume serial and file id).
pub(crate) fn ident_of(h: HANDLE) -> Option<win::Ident> {
    let wh = win::Handle(h);
    let id = win::handle_ident(&wh);
    std::mem::forget(wh); // the caller's handle
    id
}

/// A plain folder: no reparse point of any kind, no placeholder.
fn plain_folder(h: &win::Handle) -> Result<(), u32> {
    match attrs_of(h) {
        None => Err(win::last_error()),
        Some((a, _)) if a & REPARSE != 0 => Err(LINK_MET),
        Some((a, _)) if a & DIRECTORY == 0 => Err(ERROR_DIRECTORY),
        Some((a, _)) if a & PLACEHOLDER != 0 => Err(ERROR_ACCESS_DENIED),
        Some(_) => Ok(()),
    }
}

/// A plain file of one name: no folder, no reparse point, no placeholder, not a hard link (another
/// name of a file that may be anywhere on the volume).
fn plain_file(h: &win::Handle) -> Result<(), u32> {
    match attrs_of(h) {
        None => return Err(win::last_error()),
        Some((a, _)) if a & REPARSE != 0 => return Err(LINK_MET),
        Some((a, _)) if a & DIRECTORY != 0 => return Err(ERROR_ACCESS_DENIED),
        Some((a, _)) if a & PLACEHOLDER != 0 => return Err(ERROR_ACCESS_DENIED),
        Some(_) => {}
    }
    match standard_of(h.0) {
        Some((1, false, _)) => Ok(()),
        Some(_) => Err(ERROR_ACCESS_DENIED),
        None => Err(win::last_error()),
    }
}

/// What the held destination keeps for the engine's calls.
struct Inner {
    /// The job folder itself, held: listing, traverse, attributes, adding; shared for reading and
    /// writing, never deleting.
    job: win::Handle,
    /// The job folder's verbatim path as the job's record has it (the engine joins its names on).
    job_path: Vec<u16>,
    ident: win::Ident,
    /// Where it was when it was held (GUID form; on a share, which has no volume GUID, the
    /// share's own form `\\?\UNC\server\share\...`).
    final_path: Vec<u16>,
    /// `final_path` is in GUID form (a local volume).
    guid_form: bool,
    id: String,
    /// `.<6 hex>.vrpart` and `.<6 hex>.vrsums`, upper-cased.
    part_ext: String,
    sums_ext: String,
    /// Parts and sidecars this run made (by relative path, upper-cased) and their identities.
    made: Mutex<HashMap<String, win::Ident>>,
    /// Parts and sidecars the job's own record names (a resumed job; upper-cased relative paths).
    listed: HashSet<String>,
    /// The job folder could not be proved (moved, being deleted, another folder): nothing more is
    /// made and the engine pauses (the destination's problem).
    lost: AtomicBool,
    /// Calls refused: a name outside the job, a link met, a part neither made nor listed.
    refused: AtomicU64,
    /// `rescue-<id>.placed`: each file put in place, with its identity.
    placed: Mutex<Option<std::fs::File>>,
    fs: String,
    sector: u32,
}

/// The destination as the engine writes it for the command line: everything relative to the
/// held job folder, one name at a time, as itself (see the module's head).
#[derive(Clone)]
pub struct HeldDest(Arc<Inner>);

impl HeldDest {
    fn new(job: win::Handle, job_path: Vec<u16>, meta: &Meta, listed: HashSet<String>, placed: std::fs::File) -> Result<HeldDest, u32> {
        plain_folder(&job)?;
        let ident = win::handle_ident(&job).filter(|i| i.known()).ok_or(ERROR_ACCESS_DENIED)?;
        // A share has no volume GUID: its own form is the place it is proved at.
        let guid_form = win::final_path(&job, true).is_some();
        let final_path = win::final_path(&job, guid_form).ok_or_else(win::last_error)?;
        let (fs, sector) = volume_facts(&job);
        let short = meta.short().to_ascii_uppercase();
        Ok(HeldDest(Arc::new(Inner {
            job,
            job_path,
            ident,
            final_path,
            guid_form,
            id: meta.id.clone(),
            part_ext: format!(".{short}.VRPART"),
            sums_ext: format!(".{short}.VRSUMS"),
            made: Mutex::default(),
            listed,
            lost: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            placed: Mutex::new(Some(placed)),
            fs,
            sector,
        })))
    }

    /// The job folder could not be proved at some point.
    pub fn lost(&self) -> bool {
        self.0.lost.load(Ordering::SeqCst)
    }

    /// Calls refused so far.
    pub fn refused(&self) -> u64 {
        self.0.refused.load(Ordering::SeqCst)
    }

    /// The held job folder's handle.
    pub fn job_handle(&self) -> HANDLE {
        self.0.job.0
    }
}

/// The file system's name and the sector size of the volume an open handle is on.
fn volume_facts(h: &win::Handle) -> (String, u32) {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    let mut name = [0u16; 64];
    // SAFETY: a buffer for the file system's name; the rest not asked for.
    let fs = if unsafe { GetVolumeInformationByHandleW(h.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32) } != 0 {
        win::lossy(&name[..name.iter().position(|&c| c == 0).unwrap_or(0)])
    } else {
        String::new()
    };
    let sector = win::sectors(h).map_or(4096, |(l, _)| l.max(512));
    (fs, sector)
}

fn upper(rel: &[Vec<u16>]) -> String {
    rel.iter().map(|p| win::lossy(p)).collect::<Vec<_>>().join("\\").to_uppercase()
}

impl Inner {
    fn refuse(&self, code: u32) -> u32 {
        self.refused.fetch_add(1, Ordering::SeqCst);
        code
    }

    /// `path`'s names below the job folder (each one name), or None for a path that is not inside
    /// it. The job folder itself is the empty list.
    fn rel(&self, path: &[u16]) -> Option<Vec<Vec<u16>>> {
        if path == self.job_path.as_slice() {
            return Some(Vec::new());
        }
        let rest = path.strip_prefix(self.job_path.as_slice())?.strip_prefix(&[win::BACKSLASH][..])?;
        let parts: Vec<Vec<u16>> = rest.split(|&c| c == win::BACKSLASH).map(<[u16]>::to_vec).collect();
        parts.iter().all(|p| one_name(p)).then_some(parts)
    }

    /// The job folder is still the one held: the same identity, at the same place, not being
    /// deleted. Asked before every folder and file is made; once it fails, nothing more is.
    fn prove(&self) -> Result<(), u32> {
        let ok = !self.lost.load(Ordering::SeqCst)
            && ident_of(self.job.0).is_some_and(|i| i == self.ident)
            && standard_of(self.job.0).is_some_and(|(_, deleting, _)| !deleting)
            && win::final_path(&self.job, self.guid_form).is_some_and(|p| p == self.final_path);
        if ok {
            Ok(())
        } else {
            self.lost.store(true, Ordering::SeqCst);
            Err(ERROR_DEV_NOT_EXIST)
        }
    }

    /// The folder at `parts` below the job folder, each step opened as itself from the one above
    /// (a link, a file or a placeholder on the way is refused); `make`: a missing step is made.
    /// None of `parts`: the job folder itself (a second handle on it).
    fn folder(&self, parts: &[Vec<u16>], make: bool) -> Result<Dir, u32> {
        let mut at: Option<win::Handle> = None;
        for p in parts {
            let root = at.as_ref().map_or(self.job.0, |h| h.0);
            let access = FOLDER_ACCESS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
            let disposition = if make { FILE_OPEN_IF } else { FILE_OPEN };
            if make {
                self.prove()?;
            }
            let (h, _) = nt_open(root, p, access, SHARE_ALL, disposition, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|e| if e == 267 { ERROR_DIRECTORY } else { e })?;
            plain_folder(&h).map_err(|e| if e == LINK_MET { self.refuse(e) } else { e })?;
            at = Some(h);
        }
        Ok(match at {
            Some(h) => Dir(h.0, Some(h)),
            None => Dir(self.job.0, None),
        })
    }

    /// A part's or sidecar's relative path, upper-cased, when its name is this job's own pattern.
    fn own_temp(&self, parts: &[Vec<u16>]) -> Option<String> {
        let u = upper(parts);
        (u.ends_with(&self.part_ext) || u.ends_with(&self.sums_ext)).then_some(u)
    }

    /// A part or sidecar this command may open to change or delete: this run made it (the same
    /// identity), or the job's record names it and it is a plain file of one name.
    fn may_touch(&self, key: &str, h: &win::Handle) -> Result<(), u32> {
        plain_file(h)?;
        let made = self.made.lock().unwrap_or_else(|e| e.into_inner()).get(key).copied();
        match made {
            Some(id) if win::handle_ident(h) == Some(id) => Ok(()),
            Some(_) => Err(self.refuse(ERROR_ACCESS_DENIED)),
            None if self.listed.contains(key) => Ok(()),
            None => Err(self.refuse(ERROR_ACCESS_DENIED)),
        }
    }

    fn remember(&self, key: String, h: &win::Handle) {
        if let Some(id) = win::handle_ident(h) {
            self.made.lock().unwrap_or_else(|e| e.into_inner()).insert(key, id);
        }
    }

    /// The marker's name in the job folder.
    fn marker(&self) -> Vec<u16> {
        win::w(&format!(".vibe-rescue-{}", self.id))
    }
}

/// A folder of the job for one call: the handle opened for it (closed on drop), or the held job
/// folder itself.
struct Dir(HANDLE, #[allow(dead_code)] Option<win::Handle>);

/// A whole small file read through its handle, at most `cap` bytes.
fn read_all(h: &win::Handle, cap: usize) -> Result<Vec<u8>, u32> {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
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
            return Err(windows_sys::Win32::Foundation::ERROR_FILE_TOO_LARGE);
        }
    }
}

/// An open file renamed to `name` inside the folder `dir`, both by handle
/// (`NtSetInformationFile`, FileRenameInformation with the folder as its root); never over another
/// name (`ERROR_ALREADY_EXISTS`).
fn rename_into(h: HANDLE, dir: HANDLE, name: &[u16]) -> Result<(), u32> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile};
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if !one_name(name) {
        return Err(ERROR_INVALID_NAME);
    }
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = header + (name.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
    // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL.
    unsafe {
        (*info).Anonymous.Flags = 0;
        (*info).RootDirectory = dir;
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
    }
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
    let status = unsafe { NtSetInformationFile(h, &mut io, info as *const _, size as u32, FileRenameInformation) };
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a plain conversion of a status code.
    let e = unsafe { RtlNtStatusToDosError(status) };
    Err(if e == 80 { ERROR_ALREADY_EXISTS } else { e })
}

impl crate::dest::Dest for HeldDest {
    fn mkdirs(&self, dir: &[u16]) -> Result<(), u32> {
        let parts = self.0.rel(dir).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        self.0.folder(&parts, true).map(|_| ())
    }

    fn mkdir(&self, dir: &[u16]) -> Result<(), u32> {
        let parts = self.0.rel(dir).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let Some((last, up)) = parts.split_last() else { return Ok(()) };
        let parent = self.0.folder(up, false).map_err(|e| if e == ERROR_FILE_NOT_FOUND { ERROR_PATH_NOT_FOUND } else { e })?;
        self.0.prove()?;
        let (h, _) = nt_open(parent.0, last, FOLDER_ACCESS, SHARE_ALL, FILE_OPEN_IF, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|e| if e == 267 { ERROR_DIRECTORY } else { e })?;
        plain_folder(&h)
    }

    fn create(&self, path: &[u16], sparse: bool) -> Result<Box<dyn crate::dest::Part>, u32> {
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let key = self.0.own_temp(&parts).filter(|k| k.ends_with(&self.0.part_ext)).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = self.0.folder(up, false).map_err(|e| if e == ERROR_FILE_NOT_FOUND { ERROR_PATH_NOT_FOUND } else { e })?;
        self.0.prove()?;
        let (h, _) = nt_open(dir.0, last, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, FILE_SHARE_READ, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_NO_INTERMEDIATE_BUFFERING | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|e| if e == 80 { ERROR_ALREADY_EXISTS } else { e })?;
        plain_file(&h)?;
        self.0.remember(key, &h);
        if sparse {
            use windows_sys::Win32::System::IO::DeviceIoControl;
            use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
            let mut n = 0u32;
            // SAFETY: a control code without buffers on our own handle (a file system without
            // sparse files says no: holes are then written as zeros).
            unsafe { DeviceIoControl(h.0, FSCTL_SET_SPARSE, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut()) };
        }
        Ok(Box::new(HeldPart { inner: crate::dest::RealPart::of(h), dest: self.clone() }))
    }

    fn open(&self, path: &[u16]) -> Result<Box<dyn crate::dest::Part>, u32> {
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let key = self.0.own_temp(&parts).filter(|k| k.ends_with(&self.0.part_ext)).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = self.0.folder(up, false)?;
        let (h, _) = nt_open(dir.0, last, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_NO_INTERMEDIATE_BUFFERING | FILE_SYNCHRONOUS_IO_NONALERT)?;
        self.0.may_touch(&key, &h)?;
        Ok(Box::new(HeldPart { inner: crate::dest::RealPart::of(h), dest: self.clone() }))
    }

    fn read_small(&self, path: &[u16], cap: usize) -> Result<Vec<u8>, u32> {
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        // Only the marker: whether the destination still answers as this job's.
        if parts.len() != 1 || parts[0] != self.0.marker() {
            return Err(self.0.refuse(ERROR_ACCESS_DENIED));
        }
        self.0.prove()?;
        let (h, _) = nt_open(self.0.job.0, &parts[0], GENERIC_READ | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT)?;
        plain_file(&h)?;
        read_all(&h, cap)
    }

    fn read_range(&self, path: &[u16], off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let key = self.0.own_temp(&parts).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = self.0.folder(up, false)?;
        let (h, _) = nt_open(dir.0, last, GENERIC_READ | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT)?;
        self.0.may_touch(&key, &h)?;
        let mut done = 0usize;
        while done < buf.len() {
            // SAFETY: all-zero is a valid OVERLAPPED.
            let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
            let at = off + done as u64;
            ov.Anonymous.Anonymous.Offset = at as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (at >> 32) as u32;
            let mut n = 0u32;
            let want = (buf.len() - done).min(1 << 30) as u32;
            // SAFETY: a synchronous read into the rest of `buf` at its offset.
            if unsafe { ReadFile(h.0, buf[done..].as_mut_ptr(), want, &mut n, &mut ov) } == 0 {
                let e = win::last_error();
                if e == windows_sys::Win32::Foundation::ERROR_HANDLE_EOF {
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
        use windows_sys::Win32::Storage::FileSystem::{FILE_END_OF_FILE_INFO, FileEndOfFileInfo, SetFileInformationByHandle};
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let key = self.0.own_temp(&parts).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = self.0.folder(up, false)?;
        let (h, _) = nt_open(dir.0, last, GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT)?;
        self.0.may_touch(&key, &h)?;
        let info = FILE_END_OF_FILE_INFO { EndOfFile: len as i64 };
        // SAFETY: a plain struct and its size.
        if unsafe { SetFileInformationByHandle(h.0, FileEndOfFileInfo, (&info as *const FILE_END_OF_FILE_INFO).cast(), size_of::<FILE_END_OF_FILE_INFO>() as u32) } == 0 {
            return Err(win::last_error());
        }
        Ok(())
    }

    fn append(&self, path: &[u16], line: &[u8]) -> Result<(), u32> {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let key = self.0.own_temp(&parts).filter(|k| k.ends_with(&self.0.sums_ext)).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = self.0.folder(up, false)?;
        self.0.prove()?;
        let (h, made) = nt_open(dir.0, last, FILE_APPEND_DATA | SYNCHRONIZE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT)?;
        if made {
            plain_file(&h)?;
            self.0.remember(key, &h);
        } else {
            self.0.may_touch(&key, &h)?;
        }
        let mut n = 0u32;
        // SAFETY: a synchronous write of `line`.
        if unsafe { WriteFile(h.0, line.as_ptr(), line.len() as u32, &mut n, std::ptr::null_mut()) } == 0 || n as usize != line.len() {
            return Err(win::last_error());
        }
        Ok(())
    }

    fn write_small(&self, _path: &[u16], _data: &[u8]) -> Result<(), u32> {
        // The engine's writer never replaces a small file; the marker is written once, by the
        // command line, when the job folder is made.
        Err(self.0.refuse(ERROR_ACCESS_DENIED))
    }

    fn delete(&self, path: &[u16]) -> Result<(), u32> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
        let parts = self.0.rel(path).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        // Only this job's own pattern, only by handle, only what this run made or the record names.
        let key = self.0.own_temp(&parts).ok_or_else(|| self.0.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = match self.0.folder(up, false) {
            Ok(d) => d,
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(()),
            Err(e) => return Err(e),
        };
        let h = match nt_open(dir.0, last, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) {
            Ok((h, _)) => h,
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(()),
            Err(e) => return Err(e),
        };
        self.0.may_touch(&key, &h)?;
        let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the open file (opened with DELETE access) and the struct of the size given (4).
        if unsafe { SetFileInformationByHandle(h.0, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
            return Err(win::last_error());
        }
        Ok(())
    }

    fn fs_name(&self) -> String {
        self.0.fs.clone()
    }

    fn sector(&self) -> u32 {
        self.0.sector
    }

    fn free(&self) -> Option<u64> {
        crate::dest::free_space(&self.0.job_path)
    }
}

/// A part the held destination opened: written, read back and cut as the engine's own parts
/// are; put in place by a rename by the target folder's handle (never over another name).
struct HeldPart {
    inner: crate::dest::RealPart,
    dest: HeldDest,
}

impl crate::dest::Part for HeldPart {
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<(), u32> {
        self.inner.write_at(off, data)
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, u32> {
        self.inner.read_at(off, buf)
    }
    fn set_len(&mut self, len: u64) -> Result<(), u32> {
        self.inner.set_len(len)
    }
    fn size(&self) -> Result<u64, u32> {
        self.inner.size()
    }
    fn data_range(&self, off: u64) -> Result<Option<(u64, u64)>, u32> {
        self.inner.data_range(off)
    }
    fn finish(&mut self, to: &[u16], times: (u64, u64, u64), attrs: u32) -> Result<bool, u32> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO, FileBasicInfo, SetFileInformationByHandle};
        let d = &self.dest.0;
        let parts = d.rel(to).ok_or_else(|| d.refuse(ERROR_ACCESS_DENIED))?;
        let (last, up) = parts.split_last().ok_or(ERROR_ACCESS_DENIED)?;
        let dir = d.folder(up, false)?;
        d.prove()?;
        let h = self.inner.handle().map(|h| h.0).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE)?;
        rename_into(h, dir.0, last)?;
        let keep = attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);
        let info = FILE_BASIC_INFO { CreationTime: times.0 as i64, LastAccessTime: times.1 as i64, LastWriteTime: times.2 as i64, ChangeTime: 0, FileAttributes: if keep == 0 { FILE_ATTRIBUTE_NORMAL } else { keep } };
        // SAFETY: a plain struct and its size; the times are set last, so closing changes nothing.
        let ok = unsafe { SetFileInformationByHandle(h, FileBasicInfo, (&info as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } != 0;
        // What was placed, kept for a resume: the very file, by identity, size and time.
        if let Some(wh) = self.inner.handle()
            && let (Some(id), Some((size, _, _, mtime, _))) = (win::handle_ident(wh), win::handle_basics(wh))
        {
            use std::io::Write;
            let line = format!("{} {} {} {size} {mtime}\n", placed_key(&parts), id.serial, win::hex(&id.id));
            if let Some(f) = d.placed.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                let _ = f.write_all(line.as_bytes()).and_then(|_| f.sync_data());
            }
        }
        self.inner.close();
        Ok(ok)
    }
    fn delete(self: Box<Self>) -> Result<(), u32> {
        Box::new(self.inner).delete()
    }
}

// ---------- the job folder ----------

/// The job folder made inside the walked destination folder by its handle: `name`, or `name (2)`,
/// `(3)` ... when taken (never one that is there), held with no delete sharing, the marker written
/// into it at once (so it is never empty). Its name and handle.
fn make_job_folder(dest: HANDLE, name: &str, id: &str, nonce: &str) -> Result<(String, win::Handle), u32> {
    for n in 1..1000 {
        let folder = if n == 1 { name.to_string() } else { format!("{name} ({n})") };
        let units = win::w(&folder);
        let access = FOLDER_ACCESS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
        match nt_open(dest, &units, access, PIN_SHARE, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) {
            Ok((h, true)) => {
                plain_folder(&h)?;
                write_marker(&h, id, nonce)?;
                return Ok((folder, h));
            }
            Ok((_, false)) | Err(ERROR_ALREADY_EXISTS) | Err(80) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(ERROR_ALREADY_EXISTS)
}

/// The job's marker made new inside the held job folder (`.vibe-rescue-<id>`, the window's body),
/// written through and closed.
fn write_marker(job: &win::Handle, id: &str, nonce: &str) -> Result<(), u32> {
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile};
    let (h, _) = nt_open(job.0, &win::w(&format!(".vibe-rescue-{id}")), GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 0, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT)?;
    let body = state::marker_body(nonce);
    let mut n = 0u32;
    // SAFETY: a synchronous write of `body` on our own new file.
    if unsafe { WriteFile(h.0, body.as_ptr(), body.len() as u32, &mut n, std::ptr::null_mut()) } == 0 || n as usize != body.len() {
        return Err(win::last_error());
    }
    // SAFETY: our own handle.
    unsafe { FlushFileBuffers(h.0) };
    Ok(())
}

/// An existing job folder opened inside the walked destination folder by its handle, as itself
/// (a link is refused), held with no delete sharing; its marker must hold the job's nonce.
fn open_job_folder(dest: HANDLE, name: &[u16], meta: &Meta) -> Result<win::Handle, &'static str> {
    let access = FOLDER_ACCESS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    let (h, _) = nt_open(dest, name, access, PIN_SHARE, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|e| match e {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => "not_same_dest",
        32 => "busy",
        _ => "dest_unknown",
    })?;
    plain_folder(&h).map_err(|e| if e == LINK_MET { "dest_link" } else { "not_same_dest" })?;
    let (m, _) = nt_open(h.0, &win::w(&format!(".vibe-rescue-{}", meta.id)), GENERIC_READ | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|_| "not_same_dest")?;
    plain_file(&m).map_err(|_| "not_same_dest")?;
    let body = read_all(&m, 4096).map_err(|_| "not_same_dest")?;
    if !state::marker_matches(&body, &meta.nonce) {
        return Err("not_same_dest");
    }
    Ok(h)
}

/// The job folder's entries below `parts`, as itself (listings by handle, nothing followed): for
/// a resume, the parts and sidecars of this job's pattern the record names (`listed`), and every
/// other part or sidecar name (`unlisted`, this job's or another's: never deleted).
fn scan_temps(d: &HeldDest) -> (u64, u64, bool) {
    let (mut listed, mut unlisted, mut seen) = (0u64, 0u64, 0usize);
    let mut stack: Vec<Vec<Vec<u16>>> = vec![Vec::new()];
    let g = Guard::new();
    while let Some(parts) = stack.pop() {
        let Ok(dir) = d.0.folder(&parts, false) else { continue };
        let borrowed = win::Handle(dir.0);
        let listing = crate::source::list_handle(&borrowed, Duration::from_secs(30), &g);
        std::mem::forget(borrowed); // the job's or the step's handle, closed by its owner
        let Ok(list) = listing else { continue };
        for e in list {
            seen += 1;
            if seen > TEMPS_SCAN_CAP {
                return (listed, unlisted, true);
            }
            let mut p = parts.clone();
            p.push(e.name.clone());
            if e.is_dir() && !e.is_link() {
                if one_name(&e.name) {
                    stack.push(p);
                }
                continue;
            }
            let u = upper(&p);
            if u.ends_with(".VRPART") || u.ends_with(".VRSUMS") {
                if d.0.listed.contains(&u) {
                    listed += 1;
                } else {
                    unlisted += 1;
                }
            }
        }
    }
    (listed, unlisted, false)
}

/// How the destination answers for a file the record says is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DoneProof {
    /// The very file this command line placed (identity, size and time as it recorded them).
    Proved,
    /// The window placed it and kept no identity: trusted on its size, as the window trusts it.
    BySize,
    /// The destination did not answer this time.
    Retry(u32),
    /// Not there as recorded: copied again (never over the file that is there).
    Not,
}

/// Whether the destination holds a file the record says is done: at its name, a plain file of one
/// name, looked at as itself; when this command line placed it, the very file it placed (volume
/// serial, file id, size and last write as `placed` recorded them); else of the recorded size.
/// Nothing on the source is read.
fn holds_done(d: &HeldDest, rel: &[u16], size: u64, placed: &HashMap<String, Placed>) -> DoneProof {
    let parts: Vec<Vec<u16>> = rel.split(|&c| c == win::BACKSLASH).map(<[u16]>::to_vec).collect();
    if !parts.iter().all(|p| one_name(p)) {
        return DoneProof::Not;
    }
    let Some((last, up)) = parts.split_last() else { return DoneProof::Not };
    let failed = |e| match e {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_DIRECTORY | LINK_MET => DoneProof::Not,
        _ => DoneProof::Retry(e),
    };
    let dir = match d.0.folder(up, false) {
        Ok(dir) => dir,
        Err(e) => return failed(e),
    };
    let (h, _) = match nt_open(dir.0, last, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    if let Err(e) = plain_file(&h) {
        // A hard link or placeholder is not a copy we trust.
        return if e == ERROR_ACCESS_DENIED { DoneProof::Not } else { failed(e) };
    }
    let Some((len, _, _, mtime, _)) = win::handle_basics(&h) else { return DoneProof::Retry(win::last_error()) };
    match placed.get(&placed_key(&parts)) {
        Some(p) => {
            let Some(i) = win::handle_ident(&h) else { return DoneProof::Retry(win::last_error()) };
            let same = i.serial == p.serial && i.id == p.id && len == p.size && mtime == p.mtime;
            if same { DoneProof::Proved } else { DoneProof::Not }
        }
        None if len == size => DoneProof::BySize,
        None => DoneProof::Not,
    }
}

// ---------- what this command line placed ----------

/// A file this command line put in place: its identity, size and last write right after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    serial: u64,
    id: [u8; 16],
    size: u64,
    mtime: u64,
}

/// The key of a placed file: the SHA-256 of its relative path's units (no name is kept).
fn placed_key(parts: &[Vec<u16>]) -> String {
    let mut b = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            b.extend_from_slice(&win::BACKSLASH.to_le_bytes());
        }
        b.extend(p.iter().flat_map(|c| c.to_le_bytes()));
    }
    win::hex(&crate::hash::sha256(&b))
}

/// `rescue-<id>.placed` read: one line per file placed (`<key> <serial> <id hex> <size> <mtime>`);
/// a line out of shape ends the read (what came before it stands).
fn read_placed(bytes: &[u8]) -> HashMap<String, Placed> {
    let mut out = HashMap::new();
    for l in String::from_utf8_lossy(bytes).lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let parsed = (|| {
            if f.len() != 5 || f[0].len() != 64 {
                return None;
            }
            let id: [u8; 16] = win::unhex(f[2])?.try_into().ok()?;
            Some((f[0].to_string(), Placed { serial: f[1].parse().ok()?, id, size: f[3].parse().ok()?, mtime: f[4].parse().ok()? }))
        })();
        match parsed {
            Some((k, p)) => {
                out.insert(k, p);
            }
            None => break,
        }
    }
    out
}

// ---------- the job's record files, by handle ----------

/// A handle made into a `File` that owns it.
fn into_file(h: win::Handle) -> std::fs::File {
    use std::os::windows::io::FromRawHandle;
    let raw = h.0;
    std::mem::forget(h);
    // SAFETY: a handle owned by nothing else from here.
    unsafe { std::fs::File::from_raw_handle(raw as _) }
}

fn held_raw(f: &guard::OwnFolder) -> HANDLE {
    std::os::windows::io::AsRawHandle::as_raw_handle(f.held()) as HANDLE
}

/// A record file made new in the held data folder by its handle (never one that is there: a name
/// someone put there in the meantime refuses the run), for writing, shared for reading only.
fn record_new(folder: &guard::OwnFolder, name: &str) -> Result<(std::fs::File, win::Ident), Failure> {
    let (h, _) = nt_open(held_raw(folder), &win::w(name), GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT)
        .map_err(|e| refused("A file of the job's record could not be made new in VibeRescue's data folder (something is at its name), so nothing was done.", "records").with_detail(crate::host::error_text(e)))?;
    let id = win::handle_ident(&h).unwrap_or_default();
    Ok((into_file(h), id))
}

/// A record file of a resumed job opened by the held data folder's handle, as itself: a plain file
/// with exactly one name and no reparse point (else `records`, nothing written), read whole up to
/// `cap`, and kept open for the engine to cut back and append to. None: not there.
fn record_open(folder: &guard::OwnFolder, name: &str, cap: u64) -> Result<Option<(std::fs::File, Vec<u8>, win::Ident)>, Failure> {
    use std::io::Read;
    let h = match nt_open(held_raw(folder), &win::w(name), GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT) {
        Ok((h, _)) => h,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(None),
        Err(e) => return Err(refused("A file of the job's record could not be opened as VibeRescue's own, so nothing was done.", "records").with_detail(crate::host::error_text(e))),
    };
    plain_file(&h).map_err(|_| refused("A file of the job's record is not a plain file with one name (a link or another name of a file elsewhere), so nothing was done.", "records"))?;
    let id = win::handle_ident(&h).unwrap_or_default();
    let mut f = into_file(h);
    let mut bytes = Vec::new();
    (&mut f).take(cap + 1).read_to_end(&mut bytes).map_err(|e| refused("A file of the job's record could not be read, so nothing was done.", "records").with_detail(core::os_words(&e)))?;
    if bytes.len() as u64 > cap {
        return Err(refused("The job's records are larger than any job's; it cannot be resumed.", "records"));
    }
    Ok(Some((f, bytes, id)))
}

/// A second handle on the held data folder (the record's deletes at the job's end use it).
fn dup_folder(folder: &guard::OwnFolder) -> Option<win::Handle> {
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: our own held handle duplicated into this process; owned by `Handle`.
    let ok = unsafe { DuplicateHandle(GetCurrentProcess(), held_raw(folder), GetCurrentProcess(), &mut h, 0, 0, DUPLICATE_SAME_ACCESS) } != 0;
    if ok { win::Handle::valid(h) } else { None }
}

/// The job's record files deleted by the data folder's handle at its end: each opened as itself, a
/// plain file with one name, and (for the files this run holds) the very file by identity; a
/// `.broken` copy of the window's, the same without identity. Anything else is left alone.
fn forget_by_handle(dir: &win::Handle, id: &str, known: &[(String, win::Ident)]) {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let mut names: Vec<(String, Option<win::Ident>)> = known.iter().map(|(n, i)| (n.clone(), Some(*i))).collect();
    names.push((format!("rescue-{id}.files.broken"), None));
    names.push((format!("rescue-{id}.log.broken"), None));
    for (name, ident) in names {
        let Ok((h, _)) = nt_open(dir.0, &win::w(&name), DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) else { continue };
        if plain_file(&h).is_err() || ident.is_some_and(|i| win::handle_ident(&h) != Some(i)) {
            continue;
        }
        let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the open file (opened with DELETE access) and the struct of the size given (4).
        unsafe { SetFileInformationByHandle(h.0, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) };
    }
}

// ---------- the source as the run reads it ----------

/// A link's print name and substitute name.
type LinkNames = (Vec<u16>, Vec<u16>);

/// ERROR_FILE_INVALID: what the run opened is not what its walk listed (another file, another
/// size or time): not read, answered as an unreadable file with this code.
const NOT_AS_WALKED: u32 = 1006;

/// One folder of the source for one call: the held root, a held followed link's target, or a step
/// opened for it (closed on drop).
enum Step {
    Root,
    Shared(Arc<win::Handle>),
    Own(win::Handle),
}

/// The source the engine reads for the command line, by handle: the source root held open (shared
/// every way: the customer's disk is only read), every folder and file opened RELATIVE to it one
/// name at a time, as itself (a link anywhere on the way is refused, never followed), each folder
/// and file proved to be the one the walk listed before a byte is read (the module head's rule:
/// on NTFS by its listed file id, elsewhere by the listed size and last write), every open under the engine's own limit and watchdog. A profile's own
/// folder that is a link is followed only by the companion's stricter rule (`may_follow`), its
/// target opened ONCE when the walk meets it and held. Every listing is watched for another user's
/// profile that refuses this account (`foreign_denied`). No extra read of any file's content.
pub struct HeldSource {
    root: win::Handle,
    root_path: Vec<u16>,
    real: crate::source::Real,
    letters: crate::source::Letters,
    /// The file id each listed entry had, by the hash of its relative path.
    walked: Mutex<HashMap<u64, u64>>,
    /// The folders (by the hash of their relative path) listed in this run, or asked once for a
    /// file's proof: a resumed job's walked tiers are not listed again, so the folder of a file
    /// with no listed id is listed once, here, and never a second time.
    listed_dirs: Mutex<std::collections::HashSet<u64>>,
    /// The source volume is NTFS (asked once of the held root): the one file system whose listing
    /// ids are the handles' ids and whose open handle is the truth for size and time.
    ntfs: bool,
    followed: Mutex<HashMap<Vec<u16>, Arc<win::Handle>>>,
    /// The layout's profiles, once the engine knows them (`Source::layout_known`): a resumed job
    /// does not walk a tier again, so a profile's own folder link the first run followed is met
    /// first on the way to a file, and judged there by the walk's rule.
    profiles: Mutex<Vec<Vec<u16>>>,
    profiles_seen: AtomicBool,
    pub foreign_denied: AtomicBool,
    /// `--skip-denied` given: files are read past another user's profile met. Without it, once
    /// `foreign_denied` is set, every open is held back (`Fail::Held`): no byte read after the flag.
    pub skip_denied: AtomicBool,
}

fn rel_hash(rel: &[u16]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    rel.hash(&mut h);
    h.finish()
}

impl HeldSource {
    /// The source at `root` (its final path, GUID form), its root opened once and proved to be the
    /// folder judged (`ident`).
    fn new(root: Vec<u16>, ident: win::Ident) -> Result<HeldSource, Failure> {
        Self::with_kind(root, ident, None)
    }

    /// `new`, the volume's kind given (tests: a FAT-like volume on an NTFS scratch), or asked of
    /// the held root (`GetVolumeInformationByHandleW`).
    fn with_kind(root: Vec<u16>, ident: win::Ident, ntfs: Option<bool>) -> Result<HeldSource, Failure> {
        let not = |e: u32| Failure::refused("The source does not answer, so nothing was copied.", "not_answering").with_detail(crate::host::error_text(e));
        let h = crate::source::create(&root, true, false).map_err(not)?;
        match attrs_of(&h) {
            Some((a, _)) if a & REPARSE == 0 && a & DIRECTORY != 0 => {}
            _ => return Err(refused("The source is not the folder that was judged, so nothing was copied.", "changed")),
        }
        if !win::handle_ident(&h).is_some_and(|i| i.same(&ident)) {
            return Err(refused("The source is not the folder that was judged, so nothing was copied.", "changed"));
        }
        let real = crate::source::Real::new(root.clone(), None).map_err(not)?;
        let letters = crate::source::letters_for(&root);
        let ntfs = ntfs.unwrap_or_else(|| volume_facts(&h).0.eq_ignore_ascii_case("NTFS"));
        Ok(HeldSource { root: h, root_path: root, real, letters, walked: Mutex::default(), listed_dirs: Mutex::default(), ntfs, followed: Mutex::default(), profiles: Mutex::default(), profiles_seen: AtomicBool::new(false), foreign_denied: AtomicBool::new(false), skip_denied: AtomicBool::new(false) })
    }

    fn raw(&self, s: &Step) -> HANDLE {
        match s {
            Step::Root => self.root.0,
            Step::Shared(h) => h.0,
            Step::Own(h) => h.0,
        }
    }

    /// One relative open under the engine's limit and watchdog (a cancelled one is a timeout).
    fn timed<T>(&self, limit: Duration, g: &Guard, f: impl FnOnce() -> Result<T, u32>) -> Result<T, Fail> {
        g.begin(limit, true);
        let r = f();
        let cancelled = g.was_cancelled();
        g.end();
        r.map_err(|e| if cancelled { Fail::Timeout } else { Fail::Os(e) })
    }

    /// The listed file id of `rel`, when its parent was listed in this run.
    fn listed_id(&self, rel: &[u16]) -> Option<u64> {
        self.walked.lock().unwrap_or_else(|e| e.into_inner()).get(&rel_hash(rel)).copied().filter(|&i| i != 0)
    }

    /// The folder at `rel` (empty: the root), each step opened as itself from the one above, a
    /// held followed link's target taken where the walk met it, each step proved by its listed id.
    fn folder_at(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Step, Fail> {
        let mut at = Step::Root;
        let mut prefix: Vec<u16> = Vec::new();
        for part in rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()) {
            prefix = win::join(&prefix, part);
            if let Some(t) = self.followed.lock().unwrap_or_else(|e| e.into_inner()).get(&prefix).cloned() {
                at = Step::Shared(t);
                continue;
            }
            let root = self.raw(&at);
            let (h, _) = self.timed(limit, g, || nt_open(root, part, crate::source::FOLDER_ACCESS, SHARE_ALL, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT))?;
            match attrs_of(&h) {
                // A profile's own top-level folder that is a link (a resumed job meets it here
                // first): judged once by the walk's rule (`link`, `may_follow`), and entered at
                // its held target when that follows it. A link where this run listed something
                // else, and any other link, is refused.
                Some((a, t)) if a & REPARSE != 0 && t & 0x2000_0000 != 0 && self.profiles.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|p| win::parent(&prefix) == p.as_slice()) => {
                    let as_listed = !(self.ntfs && self.listed_id(&prefix).is_some_and(|want| win::handle_ident(&h).is_none_or(|i| i.id64() != want)));
                    drop(h);
                    let held = if as_listed { self.link(&prefix, true, limit, g).filter(|k| k.follow).and_then(|_| self.followed.lock().unwrap_or_else(|e| e.into_inner()).get(&prefix).cloned()) } else { None };
                    match held {
                        Some(target) => {
                            at = Step::Shared(target);
                            continue;
                        }
                        None => return Err(Fail::Os(LINK_MET)),
                    }
                }
                Some((a, _)) if a & REPARSE != 0 => return Err(Fail::Os(LINK_MET)),
                Some((a, _)) if a & DIRECTORY == 0 => return Err(Fail::Os(ERROR_DIRECTORY)),
                Some(_) => {}
                None => return Err(Fail::Os(win::last_error())),
            }
            if self.ntfs
                && let Some(want) = self.listed_id(&prefix)
                && win::handle_ident(&h).is_some_and(|i| i.id64() != want)
            {
                return Err(Fail::Os(NOT_AS_WALKED));
            }
            at = Step::Own(h);
        }
        Ok(at)
    }

    /// A listing kept for the proofs (each entry's file id), and watched for another user's profile.
    fn listed(&self, rel: &[u16], r: Result<Vec<Entry>, Fail>) -> Result<Vec<Entry>, Fail> {
        match &r {
            Ok(list) => {
                self.listed_dirs.lock().unwrap_or_else(|e| e.into_inner()).insert(rel_hash(rel));
                let mut w = self.walked.lock().unwrap_or_else(|e| e.into_inner());
                for e in list {
                    w.insert(rel_hash(&win::join(rel, &e.name)), e.file_id);
                }
            }
            Err(Fail::Os(5)) => {
                let parts: Vec<&[u16]> = rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).collect();
                if parts.len() == 2 && crate::tiers::users_folder(&[parts[0].to_vec()]).is_some() && !self.profiles_seen.load(Ordering::SeqCst) {
                    self.foreign_denied.store(true, Ordering::SeqCst);
                }
            }
            Err(_) => {}
        }
        r
    }

    /// The link at `rel` read as itself (its parent reached by handle): (print, substitute), or
    /// None when it is no name surrogate; Err when its data cannot be read.
    fn read_link(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Option<LinkNames>, ()> {
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
        let parent = self.folder_at(win::parent(rel), limit, g).map_err(|_| ())?;
        let name = win::file_name(rel);
        let root = self.raw(&parent);
        let (h, _) = self.timed(limit, g, || nt_open(root, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT)).map_err(|_| ())?;
        if attrs_of(&h).is_some_and(|(a, t)| a & REPARSE == 0 || t & 0x2000_0000 == 0) {
            return Ok(None);
        }
        let mut buf = vec![0u64; 16 * 1024 / 8];
        let mut got = 0u32;
        // SAFETY: a read-only query into our 8-aligned buffer on our own handle.
        let ok = unsafe { DeviceIoControl(h.0, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
        if !ok {
            return Err(());
        }
        // SAFETY: the bytes the call wrote.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, got as usize) };
        crate::source::parse_reparse(bytes).map(|(_, p, s)| Some((p, s))).ok_or(())
    }
}

impl Source for HeldSource {
    fn list(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        let r = self.folder_at(rel, limit, g).and_then(|s| match s {
            Step::Root => crate::source::list_handle(&self.root, limit, g),
            Step::Shared(h) => crate::source::list_handle(&h, limit, g),
            Step::Own(h) => crate::source::list_handle(&h, limit, g),
        });
        self.listed(rel, r)
    }

    fn open(&self, _rel: &[u16], _data_reparse: bool, _limit: Duration, _g: &Guard) -> Result<Box<dyn crate::source::SourceFile>, Fail> {
        // Only a walked item is opened, and proved against its walk (`open_item`).
        Err(Fail::Os(ERROR_ACCESS_DENIED))
    }

    fn open_item(&self, item: &crate::job::Item, data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn crate::source::SourceFile>, Fail> {
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;
        // Another user's profile met and --skip-denied not given: held back before anything is
        // opened; the run ends needs_skip_denied (`drive`), so nothing is copied after the flag.
        if self.foreign_denied.load(Ordering::SeqCst) && !self.skip_denied.load(Ordering::SeqCst) {
            return Err(Fail::Held);
        }
        self.profiles_seen.store(true, Ordering::SeqCst);
        let rel = &item.rel;
        let parent = self.folder_at(win::parent(rel), limit, g)?;
        let name = win::file_name(rel);
        let root = self.raw(&parent);
        let options = FILE_NON_DIRECTORY_FILE | FILE_NO_INTERMEDIATE_BUFFERING | FILE_OPEN_FOR_BACKUP_INTENT;
        let h = if data_reparse {
            // A reparse point that holds data (dedup, a filter's file): looked at as itself first
            // (a name surrogate is refused), then opened so its filter hands over the real bytes,
            // and that open must be the same file.
            let (look, _) = self.timed(limit, g, || nt_open(root, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT))?;
            if attrs_of(&look).is_none_or(|(a, t)| a & REPARSE != 0 && t & 0x2000_0000 != 0) {
                return Err(Fail::Os(LINK_MET));
            }
            let (h, _) = self.timed(limit, g, || nt_open(root, name, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, options))?;
            if win::handle_ident(&h) != win::handle_ident(&look) {
                return Err(Fail::Os(NOT_AS_WALKED));
            }
            h
        } else {
            let (h, _) = self.timed(limit, g, || nt_open(root, name, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, options | FILE_OPEN_REPARSE_POINT))?;
            if attrs_of(&h).is_none_or(|(a, t)| a & REPARSE != 0 && t & 0x2000_0000 != 0) {
                return Err(Fail::Os(LINK_MET));
            }
            h
        };
        // The very file the walk listed, as it listed it: before a byte is read.
        // On NTFS with a listed id: the identity alone (a directory entry keeps a stale size and
        // time for a file open at a dirty shutdown; the handle's own are the truth, as the engine
        // takes them). Anywhere else (FAT, exFAT, ReFS, UDF, unknown: a listing's id need not be
        // the handle's), and on NTFS without a listed id: the size and last write the walk listed.
        // A resumed job has no listing of this run for a tier walked before, so on NTFS the
        // file's folder is listed first, once, and the file is proved by that id like any other.
        if self.ntfs && self.listed_id(rel).is_none() {
            let dir = win::parent(rel);
            if self.listed_dirs.lock().unwrap_or_else(|e| e.into_inner()).insert(rel_hash(dir)) {
                let held = self.followed.lock().unwrap_or_else(|e| e.into_inner()).contains_key(dir);
                let _ = if held { self.list_link(dir, limit, g) } else { self.list(dir, limit, g) };
            }
        }
        let proved = match (self.ntfs, self.listed_id(rel)) {
            (true, Some(want)) => win::handle_ident(&h).is_some_and(|i| i.id64() == want),
            _ => win::handle_basics(&h).is_some_and(|(size, _, _, mtime, _)| size == item.size && mtime == item.mtime),
        };
        if !proved {
            return Err(Fail::Os(NOT_AS_WALKED));
        }
        Ok(Box::new(crate::source::RealFile::of(h)?))
    }

    fn sectors(&self) -> (u32, u32) {
        self.real.sectors()
    }

    fn root_answers(&self, g: &Guard) -> crate::source::Answer {
        self.real.root_answers(g)
    }

    fn layout_known(&self, profiles: &[Vec<u16>]) {
        *self.profiles.lock().unwrap_or_else(|e| e.into_inner()) = profiles.to_vec();
    }

    fn link(&self, rel: &[u16], profile_folder: bool, limit: Duration, g: &Guard) -> Option<crate::source::Link> {
        let (print, subst) = match self.read_link(rel, limit, g) {
            Ok(Some(x)) => x,
            Ok(None) => return None,
            Err(()) => return Some(crate::source::Link { target: Vec::new(), inside: false, follow: false }),
        };
        let mut k = crate::source::decide_link(&print, &subst, &self.root_path, profile_folder, true, &self.letters, &comp::local_volume, &identity::disks_of);
        if !k.follow {
            return Some(k);
        }
        // Followed only by the companion's rule, and its target opened ONCE, here, and held.
        let own = crate::source::local_target(&subst, &self.letters, &comp::local_volume);
        let held = own.filter(|o| comp::may_follow(win::file_name(rel), Some(o), &self.root_path)).and_then(|o| {
            let h = self.timed(limit, g, || crate::source::create_target(&o)).ok()?;
            let up = |v: &[u16]| win::lossy(v).to_uppercase();
            let plain = attrs_of(&h).is_some_and(|(a, _)| a & REPARSE == 0 && a & DIRECTORY != 0);
            let fin = win::final_path(&h, true);
            let same_volume = fin.as_ref().and_then(|f| identity::guid_prefix(f)).is_some_and(|v| identity::guid_prefix(&o).is_some_and(|t| up(&t) == up(&v)));
            // Judged by where it REALLY leads too: a chained junction or an 8.3
            // spelling of a folder that holds the source, or of one inside it, is not followed.
            let overlaps = fin.as_ref().is_none_or(|f| identity::inside(&self.root_path, f) || identity::inside(f, &self.root_path));
            (plain && same_volume && !overlaps).then_some(h)
        });
        match held {
            Some(h) => {
                self.followed.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec(), Arc::new(h));
            }
            None => k = crate::source::Link { target: k.target, inside: false, follow: false },
        }
        Some(k)
    }

    fn list_link(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        let held = self.followed.lock().unwrap_or_else(|e| e.into_inner()).get(rel).cloned();
        let r = match held {
            Some(h) => crate::source::list_handle(&h, limit, g),
            None => Err(Fail::Os(windows_sys::Win32::Foundation::ERROR_NOT_A_REPARSE_POINT)),
        };
        self.listed(rel, r)
    }
}

// ---------- judging again ----------

/// The source walked again and judged as `check` judges it.
struct SourceNow {
    /// The walked path (`\\?\X:\...`, the stored names).
    path: Vec<u16>,
    vol: Vol,
    facts: SrcFacts,
    kind: SourceKind,
}

/// How the destination folder is held while the job folder is made or found in it.
enum DestHeld {
    /// A local folder, walked and held by the guard.
    Walk(guard::Walked),
    /// A folder on a share (or a share's drive letter), walked by handle (`net_walk`).
    Net(win::Handle),
}

/// The destination walked again and judged.
struct DestNow {
    held: DestHeld,
    /// Its walked path's units (`\\?\X:\...`, or `\\?\UNC\server\share\...` for a saved share).
    path: Vec<u16>,
    /// Where it lives: a local volume, or another machine's share (`companion::net_place`).
    place: Place,
    free: Option<u64>,
    disk: (String, String),
    /// The share it leads to (a network destination), else None.
    unc: Option<Vec<u16>>,
    /// Windows cannot tell the two disks apart and the caller said they differ.
    unproven: bool,
}

impl DestNow {
    /// The held destination folder's handle.
    fn handle(&self) -> Option<HANDLE> {
        match &self.held {
            DestHeld::Walk(w) => w.folder().map(|h| std::os::windows::io::AsRawHandle::as_raw_handle(h) as HANDLE),
            DestHeld::Net(h) => Some(h.0),
        }
    }

    /// The held destination folder's identity.
    fn ident(&self) -> Option<win::Ident> {
        self.handle().and_then(ident_of)
    }
}

fn refused(sentence: &'static str, state: &'static str) -> Failure {
    Failure::refused(sentence, state)
}

/// A checked verbatim drive path from units read from a file of the app's own (a pre-flight, a
/// job's record): the path rule again, as for any caller text.
fn checked_units(units: &[u16]) -> Option<Checked> {
    use std::os::windows::ffi::OsStringExt;
    let pre = win::w(r"\\?\");
    let ok = units.len() >= 7 && units[..4] == pre[..] && units[5] == u16::from(b':') && units[6] == win::BACKSLASH && (units[4] as u8 as char).is_ascii_alphabetic() && units[4] < 128;
    if !ok {
        return None;
    }
    guard::check_path(&PathBuf::from(OsString::from_wide(units)), Path::new(""), &Strict).ok()
}

/// The one server a job the window saved on a share may lead to (a place the person saved),
/// for the path rule; no session table is asked.
struct SavedShare(String);

impl guard::Places for SavedShare {
    fn remembered(&self) -> Vec<String> {
        vec![self.0.clone()]
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// A job's destination root as a checked path: a drive path as any other, or a share path
/// (`\\?\UNC\server\share\...`, the window saves a share the person picked so) by the path rule
/// with exactly that one server known: the job's own saved place, never a server from
/// anywhere else; device and server forms stay refused by the rule.
fn dest_root(units: &[u16]) -> Option<Checked> {
    use std::os::windows::ffi::OsStringExt;
    if let Some(c) = checked_units(units) {
        return Some(c);
    }
    let (server, _) = identity::unc_parts(units)?;
    guard::check_path(&PathBuf::from(OsString::from_wide(&win::plain(units))), Path::new(""), &SavedShare(server)).ok()
}

/// The destination found is the one the job started on, as the window's `check_dest_again` asks:
/// a local volume by its serial and GUID name (and no share saved), a share by its UNC path (and
/// no volume saved).
fn same_dest(meta: &Meta, now: &DestNow) -> bool {
    let d = &meta.dest;
    match &now.place {
        Place::Local(l) => {
            (d.unc.is_empty() && (d.serial == 0 || l.ident.serial == d.serial) && (d.guid.is_empty() || win::lossy(&l.guid).eq_ignore_ascii_case(&d.guid)))
                // A share saved as another machine's (its UNC path, no volume), as 0.2.5 saved a
                // share by a name that is not this PC's, now judged as one of this PC's volumes:
                // still the job's, proven by its marker after this; `judge_dest` has already
                // refused it on the source's disk.
                || (!d.unc.is_empty() && d.serial == 0 && d.guid.is_empty())
        }
        Place::Remote { unc, .. } => d.serial == 0 && d.guid.is_empty() && (d.unc.is_empty() || win::lossy(unc).eq_ignore_ascii_case(&d.unc)),
    }
}

/// The source at `path` (a checked verbatim drive path) walked from its drive, judged by the
/// window's own source check through the patient world, its kind derived again. Everything a
/// refusal; nothing of the caller's or a file's text is handed to the engine.
fn judge_source(s: &Services, src: &Checked, g: &Arc<Guard>) -> Result<(SourceNow, comp::DiskLock), Failure> {
    let disk = &*s.disk;
    let vols = (disk.volumes)();
    let vol = comp::listed(&vols, comp::letter_of(src), &*disk.drive_type, "source", &src.shown())?;
    let far = Instant::now() + Duration::from_secs(3600);
    let disks = {
        g.begin(disk.list_limit, true);
        let r = (disk.disks_of)(&vol.guid);
        g.end();
        r
    };
    s.folders.make_data_root()?;
    let lock = comp::take_locks(&s.folders.state, &comp::lock_names(disks.as_deref(), &vol.guid))?;
    let list = |p: &[u16]| (disk.list)(p, disk.list_limit, g);
    let units = comp::units(src);
    let walked = match comp::steps(&units, &list) {
        Ok(w) => w,
        Err(e) => return Err(comp::source_step_failure(e, &src.shown())),
    };
    let world = (disk.world)(g.clone(), far);
    let mut facts = match crate::controller::check_source(&*world, SourceKind::Folder, &walked.path) {
        Ok(f) => f,
        Err(text) => {
            let (code, sentence) = comp::source_refusal(&text);
            return Err(Failure::refused(sentence, code).with_path(&src.shown()));
        }
    };
    let listed_id = walked.entries.last().map_or(0, |e| e.file_id);
    if listed_id != 0 && facts.local.ident.id64() != 0 && listed_id != facts.local.ident.id64() {
        return Err(comp::source_step_failure(comp::StepFail::Link, &src.shown()));
    }
    if facts.denied {
        return Err(refused("The source belongs to another user: reading it needs administrator rights, which this shell does not have (the command line never asks for them), so nothing was copied.", "needs_admin").with_path(&src.shown()));
    }
    let kind = comp::kind_of(&walked.path, &facts);
    if kind == SourceKind::Profile {
        facts.settings = true;
    }
    facts.kind = kind;
    Ok((SourceNow { path: walked.path, vol, facts, kind }, lock))
}

/// The destination folder at `dst` walked again from its drive (a junction onto a local disk
/// judged by its target, a symbolic link refused) and judged as `check` judges it. The walk holds
/// the folder until the job folder is made in it. A destination on a share's drive letter (or a
/// share a window job saved) goes to `judge_net_dest`. `unproven_ok`: disks Windows cannot tell
/// apart pass (the caller's statement, bound in the check or the job).
fn judge_dest(s: &Services, call_protected: &Protected, dst: &Checked, src: &SourceNow, g: &Arc<Guard>, unproven_ok: bool) -> Result<DestNow, Failure> {
    use std::os::windows::ffi::OsStrExt;
    let disk = &*s.disk;
    if (disk.network)(&comp::units(dst)) {
        return judge_net_dest(s, dst, src, g, unproven_ok);
    }
    let vols = (disk.volumes)();
    // A local destination is on a drive of the window's fresh list (one that did not answer, or
    // is no fixed or removable disk, is refused).
    comp::listed(&vols, comp::letter_of(dst), &*disk.drive_type, "--to", &dst.shown())?;
    let walked = guard::walk(dst, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }).map_err(|r| dest_walk_refused(r, &dst.shown()))?;
    if !walked.is_folder() {
        return Err(refused("The destination is a file, not a folder, so nothing was copied.", "dest_not_folder").with_path(&dst.shown()));
    }
    let path: Vec<u16> = walked.as_path().as_os_str().encode_wide().collect();
    let found = guard::check_path(walked.as_path(), Path::new(""), &Strict).map_err(|_| refused("The destination could not be judged, so nothing was copied.", "dest_unknown"))?;
    // A cloud-synced folder (a sync root, Google Drive's own volume) and the Windows volume are
    // the window's to take: the check said them as warnings (`cloud_synced`, `system_volume`).
    let probe = |c: &Checked| (disk.probe)(c);
    if let Err(r) = guard::check_output_folder(&found, call_protected, &probe) {
        return Err(Failure::refused("The destination is a folder VibeRescue may not write a rescue into, so nothing was copied.", match r.word() {
            "own_folder" => "own_folder",
            "system_folder" => "system_folder",
            _ => "dest_unknown",
        })
        .with_path(&dst.shown()));
    }
    let far = Instant::now() + Duration::from_secs(3600);
    let world = (disk.world)(g.clone(), far);
    let place = match world.place(&path) {
        Ok(Place::Local(l)) => l,
        Err(t) if t.contains(comp::THROUGH_LINK) => return Err(refused("The destination path goes through a link, which is never followed, so nothing was copied.", "dest_link").with_path(&dst.shown())),
        _ => return Err(refused("The destination did not answer, so nothing was copied.", "dest_not_answering").with_path(&dst.shown())),
    };
    let held = walked.folder().and_then(|h| ident_of(std::os::windows::io::AsRawHandle::as_raw_handle(h) as HANDLE));
    if held.is_some_and(|h| h.known() && place.ident.known() && !h.same(&place.ident)) {
        return Err(refused("The destination path goes through a link, which is never followed, so nothing was copied.", "dest_link").with_path(&dst.shown()));
    }
    let lifted = comp::dev_any_disk(&[&path, &src.path]);
    if identity::inside(&path, &src.path) || identity::inside(&place.final_path, &src.facts.local.final_path) {
        return Err(refused("The destination is inside the source, so nothing was copied.", "inside_source").with_path(&dst.shown()));
    }
    if identity::inside(&src.path, &path) || identity::inside(&src.facts.local.final_path, &place.final_path) {
        return Err(refused("The destination holds the source, so nothing was copied.", "holds_source").with_path(&dst.shown()));
    }
    let unproven = if lifted { false } else { pair_judged(&(disk.pair)(&src.facts.local, &Place::Local(place.clone())), unproven_ok, &dst.shown())? };
    let free = world.free(&path);
    let disk_id = world.disk_info(&place.guid);
    Ok(DestNow { held: DestHeld::Walk(walked), path, place: Place::Local(place), free, disk: disk_id, unc: None, unproven })
}

/// A job folder's name as a job file gives it: one plain name, no device name. A name the guard
/// refuses only as a shell file is taken (`VibeRescue 2026-11-30 E Old.pif`: the window and a run
/// name the folder after the source's label, and the guard counts `.website` and `.pif` as shell
/// files since 2026-11-30): the job folder is a FOLDER, opened as itself and never made again on a
/// resume, so a name the shell would act on as a file means nothing for it; such a job resumes as
/// any other.
fn job_folder_name_ok(name: &[u16]) -> bool {
    one_name(name) && matches!(guard::check_new_name(&std::ffi::OsString::from(win::lossy(name))), Ok(()) | Err(guard::Refusal::ShellFile))
}

/// The guard's walk refusal for the destination, in `check`'s words: a step this account may not
/// open is `dest_denied` (`WalkRefusal::denied`), as `check`'s own walk says it.
fn dest_walk_refused(r: guard::WalkRefusal, shown: &Path) -> Failure {
    match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", "There is no folder at the destination path.").with_path(shown),
        guard::WalkRefusal::Link => refused("The destination path goes through a link that is not a junction onto this PC's own disk, which is never followed, so nothing was copied.", "dest_link").with_path(shown),
        guard::WalkRefusal::Placeholder => refused("The destination goes through a cloud folder whose contents are not on this disk (a placeholder, never opened), so nothing was copied.", "cloud_folder").with_path(shown),
        guard::WalkRefusal::NotAFolder => refused("The destination is a file, not a folder, so nothing was copied.", "dest_not_folder").with_path(shown),
        w if w.denied() => refused("The destination path goes through a folder this account may not open, so nothing was copied.", "dest_denied").with_path(shown),
        w => Failure::refused("The destination could not be walked to tell what is there, so nothing was copied.", w.word()).with_path(shown),
    }
}

/// The window's pair verdict at a run: a proven same disk refused; disks Windows cannot tell apart
/// refused unless the caller's statement stands (`unproven_ok`); Ok(true) when that statement was
/// needed (the job keeps it, as the window's meta keeps a Start anyway).
fn pair_judged(v: &Verdict, unproven_ok: bool, shown: &Path) -> Result<bool, Failure> {
    match v {
        Verdict::Refused(_) => Err(refused("The destination is on the same disk as the source, so nothing was copied.", "same_disk").with_path(shown)),
        Verdict::Unproven { .. } if !unproven_ok => Err(refused("Windows cannot tell the two disks apart, and nobody said they differ (--disks-differ), so nothing was copied.", "unproven").with_path(shown)),
        Verdict::Unproven { .. } => Ok(true),
        Verdict::Ok { .. } => Ok(false),
    }
}

/// The root of a network path and the folder names below it: `\\?\X:\` (a share's drive letter)
/// or `\\?\UNC\server\share\`, each name one plain name.
fn net_root(path: &[u16]) -> Option<(Vec<u16>, Vec<Vec<u16>>)> {
    let starts = |p: &str| path.len() >= p.len() && win::lossy(&path[..p.encode_utf16().count()]).eq_ignore_ascii_case(p);
    let root_len = if path.len() >= 7 && starts(r"\\?\") && path[5] == u16::from(b':') && path[6] == win::BACKSLASH && path[4] < 128 && (path[4] as u8).is_ascii_alphabetic() {
        7
    } else if starts(r"\\?\UNC\") {
        // `\\?\UNC\server\share\`: past the server's and the share's names.
        let mut seps = path.iter().enumerate().skip(8).filter(|(_, c)| **c == win::BACKSLASH).map(|(i, _)| i);
        let first = seps.next()?;
        match seps.next() {
            Some(second) if second > first + 1 => second + 1,
            None if path.len() > first + 1 => path.len(),
            _ => return None,
        }
    } else {
        return None;
    };
    let mut root = path[..root_len.min(path.len())].to_vec();
    if root.last() != Some(&win::BACKSLASH) {
        root.push(win::BACKSLASH);
    }
    let parts: Vec<Vec<u16>> = path.get(root_len..).unwrap_or(&[]).split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).map(<[u16]>::to_vec).collect();
    parts.iter().all(|p| one_name(p)).then_some((root, parts))
}

/// A network destination folder walked BY HANDLE: the share's root opened as a folder
/// (`Disk::open_root`), then every folder below it opened relative to the one above, one name at a
/// time, as itself (`FILE_OPEN_REPARSE_POINT`: a link of any kind the server shows is refused,
/// never followed), each a plain folder; the last one held with no delete sharing, as the guard's
/// walk holds a local one. Windows' code on a refusal (`LINK_MET` for a link).
fn net_walk(s: &Services, path: &[u16]) -> Result<win::Handle, u32> {
    let (root, parts) = net_root(path).ok_or(windows_sys::Win32::Foundation::ERROR_BAD_PATHNAME)?;
    let mut at = (s.disk.open_root)(&root)?;
    plain_folder(&at)?;
    for (i, p) in parts.iter().enumerate() {
        let share = if i + 1 == parts.len() { PIN_SHARE } else { SHARE_ALL };
        let (h, _) = nt_open(at.0, p, FOLDER_ACCESS, share, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|e| if e == 267 { ERROR_DIRECTORY } else { e })?;
        plain_folder(&h)?;
        at = h;
    }
    Ok(at)
}

/// A destination on a share's drive letter, or on a share a window job saved, walked by handle
/// (`net_walk`) and judged as far as a share can be: not inside VibeRescue's own folders (by the
/// share's text, `cli_guard::inside_by_share`); a share this PC serves judged as the local volume
/// it serves, so the source's own disk through a share is the same disk (`companion::net_place`);
/// the share it leads to kept for the binding. Nothing on the share is written here.
fn judge_net_dest(s: &Services, dst: &Checked, src: &SourceNow, g: &Arc<Guard>, unproven_ok: bool) -> Result<DestNow, Failure> {
    let disk = &*s.disk;
    let path = comp::units(dst);
    let shown = dst.shown();
    if guard::inside_by_share(dst.as_path(), &s.folders.own) {
        return Err(refused("The destination is a folder VibeRescue may not write a rescue into, so nothing was copied.", "own_folder").with_path(&shown));
    }
    let held = net_walk(s, &path).map_err(|e| match e {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Failure::new("not_found", "There is no folder at the destination path.").with_path(&shown),
        LINK_MET => refused("The destination path goes through a link, which is never followed, so nothing was copied.", "dest_link").with_path(&shown),
        ERROR_DIRECTORY => refused("The destination is a file, not a folder, so nothing was copied.", "dest_not_folder").with_path(&shown),
        e => refused("The destination did not answer, so nothing was copied.", "dest_not_answering").with_path(&shown).with_detail(crate::host::error_text(e)),
    })?;
    let ident = win::handle_ident(&held).unwrap_or_default();
    let fs = volume_facts(&held).0;
    let unc = (disk.unc_of)(&path);
    let place = comp::net_place(disk, ident, fs, unc.clone()).map_err(|w| refused("The destination share's volume cannot be told apart from this PC's own (no volume serial, or this PC's share whose disk is not found), so nothing was copied.", w).with_path(&shown))?;
    let unproven = if comp::dev_any_disk(&[&path, &src.path]) { false } else { pair_judged(&(disk.pair)(&src.facts.local, &place), unproven_ok, &shown)? };
    let world = (disk.world)(g.clone(), Instant::now() + Duration::from_secs(3600));
    let free = world.free(&path);
    let disk_id = match &place {
        Place::Local(l) => world.disk_info(&l.guid),
        Place::Remote { .. } => (String::new(), String::new()),
    };
    Ok(DestNow { held: DestHeld::Net(held), path, place, free, disk: disk_id, unc: Some(unc.unwrap_or_default()), unproven })
}

// ---------- the run itself ----------

/// What a run is asked to do beside its job.
pub struct Want {
    /// Go on without another user's profile this account may not list.
    pub skip_denied: bool,
    /// The report file (checked), the customer line, and whether names go in.
    pub report: Option<(Checked, String)>,
    pub private: bool,
    /// The foreground limit, or a day under `start`.
    pub max: Duration,
    /// `resume --disks-differ`: the window's Resume anyway (disks it cannot tell apart now, a
    /// destination disk under another hardware serial).
    pub disks_differ: bool,
    /// This run reads with the elevated shell's backup privilege (`companion::admin_reads`).
    pub admin: bool,
}

/// What a run tells its caller as it goes (the background copy's run file).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Now {
    pub job: Option<String>,
    pub label: Option<String>,
    pub pass: u8,
    pub tier: u8,
    pub walking: bool,
    pub files: u64,
    pub done: u64,
    pub partly: u64,
    pub deferred: u64,
    pub not_copied: u64,
    pub needs_admin: u64,
    /// Folders that could not be read (their files are unknown) and links not followed: neither
    /// is in `not_copied`, which counts files.
    pub folders_unread: u64,
    pub links: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub bytes_written: u64,
    pub health: Option<&'static str>,
    /// The file being copied, as a relative path below the source (cleared at the end).
    pub current: Option<String>,
}

/// The hooks of a run: whether to stop now (a background stop request), and progress.
pub struct Hooks<'a> {
    pub stop: &'a dyn Fn() -> bool,
    pub progress: &'a mut dyn FnMut(&Now),
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Every tier and both passes: the job is finished.
    Finished,
    /// The time limit came (resumable).
    TimeLimit,
    /// Asked to stop (resumable).
    Stopped,
    /// The engine paused for the source or the destination; nobody here presses Resume, so the
    /// run ends and the job stays resumable.
    Paused(&'static str),
    /// Another user's profile cannot be listed and `--skip-denied` was not given.
    Denied,
    /// The engine could not read the source, or another window has the job.
    Failed,
    /// The copy ended but the job's final record could not be written: never
    /// "finished" on record.
    NotSaved,
}

fn pause_word(p: Pause, dest: &HeldDest) -> &'static str {
    match p {
        Pause::SourceGone(_) => "source_gone",
        Pause::DestFull => "dest_full",
        Pause::DestGone(_) if dest.lost() => "dest_changed",
        Pause::DestGone(_) => "dest_gone",
        Pause::User => "stopped",
        Pause::HelperGone | Pause::HelperStuck => "needs_admin",
    }
}

/// The counts of a job's model now.
fn now_of(m: &crate::job::Model, job: &str, label: &str) -> Now {
    // A denied folder several tiers pass through has an item in each of them: counted once.
    let mut denied = std::collections::HashSet::new();
    let needs_admin = m.items.iter().zip(&m.out).filter(|(it, o)| matches!(o, Some(ItemOutcome::Not { why: Why::Denied, .. }) | Some(ItemOutcome::Deferred { why: Why::Denied, .. })) && (it.kind.is_file() || denied.insert(&it.rel))).count() as u64;
    let unseen = m.unseen();
    let current = m.current.and_then(|(id, _)| m.items.get(id as usize)).map(|it| win::lossy(&it.rel)).map(|s| s.chars().filter(|c| *c >= ' ').take(CURRENT_CAP).collect());
    Now {
        job: Some(job.to_string()),
        label: Some(crate::text::clean_max(label, 120)),
        pass: m.pass,
        tier: m.tier,
        walking: m.walking,
        files: m.files,
        done: m.done,
        partly: m.partly,
        deferred: m.deferred,
        not_copied: m.not,
        needs_admin,
        folders_unread: unseen.0,
        links: unseen.1,
        bytes_total: m.bytes_total,
        bytes_done: m.bytes_done,
        bytes_written: m.bytes_written,
        health: Some(match m.stats.verdict(win::now_ms()).health {
            crate::health::Health::Normal => "normal",
            crate::health::Health::Slow => "slow",
            crate::health::Health::Struggling => "struggling",
            crate::health::Health::Failing => "failing",
        }),
        current,
    }
}

/// Everything a started or resumed job needs from here on.
struct Job {
    meta: Meta,
    kind: SourceKind,
    source: Arc<HeldSource>,
    dest: HeldDest,
    state: guard::OwnFolder,
    lock: Arc<state::JobLock>,
    replay: Option<state::Replay>,
    /// The job's record files, opened by handle, for the engine.
    records: Option<crate::engine::Records>,
    /// Files the record says are done that a resume skipped without copying them again.
    kept: u64,
    /// Of `kept`, those trusted on their size alone (the window's record keeps no identity).
    by_size: u64,
    /// The check's folder and id, for the started mark.
    mark: Option<(guard::OwnFolder, String)>,
    _disk: comp::DiskLock,
    /// The destination folder's walk: held only until the job folder was made or found.
    resumed: Option<J>,
}

/// The run asked to end now, once, for `why`: the engine stops at its next checkpoint as a crash
/// would (nothing cleaned up, the job kept unfinished: the window's close).
fn ask(run: &crate::engine::Running, why: End, end: &mut Option<End>, asked: &mut bool) {
    if !*asked {
        *asked = true;
        *end = Some(why);
        run.ctl.crash();
    }
}

/// The engine run on `job` to its end, its time limit or a stop; the job's record is the window's.
fn drive(s: &Services, protected: &Protected, mut job: Job, want: &Want, hooks: Hooks) -> (End, Now, Job) {
    let label = job.meta.source.label.clone();
    let id = job.meta.id.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let setup = Setup {
        meta: job.meta.clone(),
        picked: job.kind,
        source: job.source.clone() as Arc<dyn Source>,
        dest: Arc::new(job.dest.clone()),
        state_dir: Some(job.state.path().to_path_buf()),
        timing: s.timing.clone(),
        replay: job.replay.take(),
        lock: Some(job.lock.clone()),
    };
    job.source.skip_denied.store(want.skip_denied, Ordering::SeqCst);
    let records = job.records.take().unwrap_or_else(|| crate::engine::Records { files: state::Appender::none(), log: state::Appender::none(), forget: Box::new(|| {}), save_meta: Box::new(|_: &Meta| false) });
    let mut run = crate::engine::start_records(setup, records, move |e| {
        let _ = tx.send(e);
    });
    let deadline = Instant::now() + want.max;
    let mut end: Option<End> = None;
    let mut asked = false;
    let mut last = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
    let mut paused_dev = false;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Event::Started) => {
                if let Some((folder, check)) = &job.mark {
                    let _ = folder.write(&format!("{check}.mark"), format!("started {id}\n").as_bytes(), true);
                }
            }
            // A pause for an open held back (another user's profile met): needs_skip_denied.
            Ok(Event::Paused(_)) if job.source.foreign_denied.load(Ordering::SeqCst) && !want.skip_denied => {
                ask(&run, End::Denied, &mut end, &mut asked);
            }
            Ok(Event::Paused(p)) => {
                let w = pause_word(p, &job.dest);
                ask(&run, End::Paused(w), &mut end, &mut asked);
            }
            Ok(Event::Ended { stopped }) => {
                if end.is_none() {
                    end = Some(if stopped { End::Failed } else { End::Finished });
                }
                break;
            }
            Ok(Event::Failed(_)) => {
                if end.is_none() {
                    end = Some(End::Failed);
                }
            }
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        // Another user's profile met by the run's own listings: without --skip-denied, stopped
        // (before the first file when the layout is where it shows, as it is); the source holds
        // every open back from the flag on, so this poll only ends the run sooner.
        if job.source.foreign_denied.load(Ordering::SeqCst) && !want.skip_denied {
            ask(&run, End::Denied, &mut end, &mut asked);
        }
        if (hooks.stop)() {
            ask(&run, End::Stopped, &mut end, &mut asked);
        }
        if Instant::now() >= deadline {
            ask(&run, End::TimeLimit, &mut end, &mut asked);
        }
        if last.elapsed() >= Duration::from_secs(1) {
            last = Instant::now();
            let n = now_of(&run.model.lock(), &id, &label);
            (hooks.progress)(&n);
        }
        // Live checks only: kill in the middle of a file (the run pauses there first).
        if !paused_dev && run.model.lock().current.is_some_and(|(_, off)| off > 0) && dev_pause_wanted("copying") {
            paused_dev = true;
            run.ctl.pause();
            pause_point("copying");
        }
    }
    run.join();
    let mut n = now_of(&run.model.lock(), &id, &label);
    n.current = None;
    let mut end = end.unwrap_or(End::Failed);
    // A finished job is finished only when its record says so (the final meta on disk).
    if end == End::Finished {
        let saved = job.state.read_capped(&format!("rescue-{id}.json"), state::META_CAP).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()).is_some_and(|m| m.id == id && m.status == Status::Finished);
        if !saved {
            end = End::NotSaved;
        }
    }
    // The report, from the model the run ended with.
    if let Some((file, customer)) = &want.report {
        let meta = job.state.read_capped(&format!("rescue-{id}.json"), state::META_CAP).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()).filter(|m| m.id == id).unwrap_or_else(|| job.meta.clone());
        let running = meta.status == Status::Running;
        let mut f = crate::report::facts(&run.model.lock(), &meta, running);
        // The run has ended (its thread is joined): an unfinished job is not "still running" here,
        // it waits for resume.
        f.waiting = running;
        f.customer = crate::text::clean_max(customer, CUSTOMER_CAP);
        if !want.private {
            withhold_names(&mut f);
        }
        let html = crate::report::html(&f);
        report_written(s, file, html.as_bytes(), protected);
    }
    (end, n, job)
}

/// The report's names of the customer's files and the disk's serial taken out (without
/// `--private`): each problem row keeps its size and reason.
pub fn withhold_names(f: &mut crate::report::Facts) {
    for r in &mut f.rows {
        r.rel = win::w(WITHHELD_NAME);
        r.target = r.target.as_ref().map(|_| win::w(WITHHELD_NAME).into_boxed_slice());
    }
    for c in &mut f.caches {
        *c = win::w(WITHHELD_NAME);
    }
    for (n, _) in &mut f.notes {
        *n = win::w(WITHHELD_NAME);
    }
    f.disk_serial = String::new();
}

static REPORT_RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

/// The report written by the guard's no-replace writer (`.html` only; a file there is never
/// replaced); its outcome kept for the result.
fn report_written(s: &Services, file: &Checked, body: &[u8], protected: &Protected) {
    let r = (s.write)(file, body, false, protected).map_err(|e| match e {
        guard::WriteError::Exists => "appeared".to_string(),
        guard::WriteError::Refused(r) => r.word().to_string(),
        guard::WriteError::Io(e) => core::os_words(&e),
    });
    *REPORT_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
}

fn take_report() -> Option<Result<(), String>> {
    REPORT_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Live checks only: whether VIBERESCUE_DEV_PAUSE names this point.
#[allow(unused_variables)]
fn dev_pause_wanted(point: &str) -> bool {
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBERESCUE_DEV_PAUSE").as_deref() == Ok(point) {
        return true;
    }
    false
}

/// "All saved" only when nothing was left unseen either: a folder that could not be read or a
/// link not followed is no file, so the file counts alone would say more than is known.
fn all_saved(n: &Now) -> bool {
    n.partly + n.not_copied + n.folders_unread + n.links == 0
}

/// A finished job's first sentences: all saved, or what was not, with what was never seen into.
fn finished_lead(id: &str, n: &Now, kept: u64) -> String {
    let count = crate::fmt::count;
    if all_saved(n) && kept == 0 {
        return format!("The rescue {id} finished: all {} files saved and verified.", count(n.files));
    }
    if all_saved(n) {
        return format!("The rescue {id} finished: all {} files saved; {} of them were skipped as already saved (by the job's record).", count(n.files), count(kept));
    }
    let mut lead = format!("The rescue {id} finished: {} of {} files saved, {} partly, {} not copied.", count(n.done), count(n.files), count(n.partly), count(n.not_copied));
    if n.folders_unread + n.links > 0 {
        lead.push(' ');
        lead.push_str(&crate::job::unseen_text(n.folders_unread, n.links));
    }
    lead
}

/// The answer of a run or a resume, from how it ended and what it did.
fn answer(end: End, n: &Now, job: &Job, check: Option<&str>, want: &Want, started: Instant) -> core::Outcome<J> {
    let report = want.report.as_ref().map(|(file, _)| {
        let r = take_report();
        let (p, lossy) = core::lossy_os(file.shown().as_os_str());
        let mut o = obj! { "file" => p, "written" => matches!(r, Some(Ok(()))), "names" => want.private };
        if let Some(Err(w)) = r {
            o.set("not_written", w);
        }
        if lossy {
            o.set("lossy", true);
        }
        o
    });
    let state = match end {
        End::Finished => "finished",
        End::TimeLimit | End::Stopped | End::Denied => "stopped",
        End::Paused(_) => "paused",
        End::Failed | End::NotSaved => "failed",
    };
    let pause_reason: Option<&'static str> = match end {
        End::Paused(w) => Some(w),
        End::TimeLimit => Some("time_limit"),
        End::Stopped => Some("stopped"),
        End::Denied => Some("needs_skip_denied"),
        _ => None,
    };
    let folder = win::lossy(&win::plain(&job.meta.dest_dir()));
    let job_o = obj! {
        "id" => job.meta.id.as_str(),
        "label" => crate::text::clean_max(&job.meta.source.label, 120),
        "kind" => kind_word(job.kind),
        "folder" => folder,
        "created" => i64::try_from(job.meta.created_ms).ok().and_then(core::rfc3339_ms),
        "resumable" => !matches!(end, End::Finished | End::Failed),
    };
    let totals = obj! {
        "files" => n.files,
        "done" => n.done,
        "partly" => n.partly,
        "deferred" => n.deferred,
        "not_copied" => n.not_copied,
        "needs_admin" => n.needs_admin,
        "folders_unread" => n.folders_unread,
        "links" => n.links,
        "bytes_total" => n.bytes_total,
        "bytes_done" => n.bytes_done,
        "bytes_written" => n.bytes_written,
    };
    let all = all_saved(n);
    let lead = match end {
        End::Finished => finished_lead(&job.meta.id, n, job.kept),
        End::TimeLimit => format!("The rescue {} stopped at its time limit after {} of {} files; resume carries on.", job.meta.id, crate::fmt::count(n.done), crate::fmt::count(n.files)),
        End::Stopped => format!("The rescue {} was stopped after {} of {} files; resume carries on.", job.meta.id, crate::fmt::count(n.done), crate::fmt::count(n.files)),
        End::Paused(_) => format!("The rescue {} paused after {} of {} files (see pause_reason) and ended here; resume carries on once the disk answers.", job.meta.id, crate::fmt::count(n.done), crate::fmt::count(n.files)),
        End::Denied => format!("The rescue {} stopped before its first file: another user's profile on the source cannot be read by this account; resume with --skip-denied goes on without it.", job.meta.id),
        End::Failed => format!("The rescue {} failed: the source could not be read, or another VibeRescue has the job.", job.meta.id),
        End::NotSaved => format!("The rescue {} copied what it could but its final record could not be written, so the job is not finished on record: {} of {} files saved.", job.meta.id, crate::fmt::count(n.done), crate::fmt::count(n.files)),
    };
    let mut summary = lead;
    if job.kept > 0 && !(matches!(end, End::Finished) && all) {
        summary.push_str(&format!(" {} skipped as already saved (by the job's record).", crate::fmt::count(job.kept)));
    }
    if job.by_size > 0 {
        summary.push_str(&format!(" {} skipped as already saved, trusted by size (the window's record).", crate::fmt::count(job.by_size)));
    }
    if n.needs_admin > 0 {
        summary.push_str(&format!(" {} items need administrator rights to read and were not copied.", crate::fmt::count(n.needs_admin)));
    }
    if want.admin {
        summary.push_str(" Read with this elevated shell's backup privilege.");
    }
    let mut fields = vec![
        ("state", J::from(state)),
        ("pause_reason", J::from(pause_reason)),
        ("job", job_o),
        ("check", J::from(check)),
        ("backup_privilege", J::Bool(want.admin)),
        ("totals", totals),
    ];
    if let Some(r) = &job.resumed {
        fields.push(("resumed", r.clone()));
    }
    fields.push(("refused_writes", J::from(job.dest.refused())));
    fields.push(("report", report.unwrap_or(J::Null)));
    fields.push(("settings", J::from(job.meta.settings)));
    fields.push(("elapsed_ms", J::from(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)));
    fields.push(("withheld", core::withheld(want.private, &["report.names"])));
    let result = J::result(summary, fields);
    let error = match end {
        End::Finished => None,
        End::TimeLimit => Some(Failure { code: "partial", message: "The rescue reached its time limit (--max); the job is kept and resume carries on.".into(), state: Some("time_limit"), ..Failure::default() }),
        End::Stopped => Some(Failure { code: "partial", message: "The rescue was stopped; the job is kept and resume carries on.".into(), state: Some("stopped"), ..Failure::default() }),
        End::Paused(w) => Some(Failure { code: "partial", message: "The rescue paused for its source or destination and ended here; the job is kept and resume carries on.".into(), state: Some(w), ..Failure::default() }),
        End::Denied => Some(Failure { code: "partial", message: "Another user's profile on the source cannot be read by this account; nothing was copied. resume with --skip-denied goes on without it.".into(), state: Some("needs_skip_denied"), ..Failure::default() }),
        End::Failed => Some(Failure::new("io", "The rescue could not read its source, or another VibeRescue has the job.")),
        End::NotSaved => Some(Failure::new("io", "The job's final record could not be written in VibeRescue's data folder; the job is not finished on record.").with_state("records")),
    };
    core::Outcome { result: Some(result), error }
}

// ---------- run <check id> ----------

/// `run <check id>`: the pre-flight read and every judgement made again, then the job started.
pub fn run(s: &Services, protected: &Protected, check_id: &str, want: &Want, hooks: Hooks) -> core::Outcome<J> {
    let started = Instant::now();
    match ready_run(s, protected, check_id, want) {
        Ok(job) => {
            let (end, n, job) = drive(s, protected, job, want, hooks);
            pause_point("ended");
            if end == End::Finished {
                forget_record(s, &job.meta.id);
            }
            answer(end, &n, &job, Some(check_id), want, started)
        }
        Err(f) => core::Outcome::fail(f),
    }
}

/// The checks before anything is made, then the job's lock, the check's claim, the job folder.
fn ready_run(s: &Services, protected: &Protected, check_id: &str, want: &Want) -> Result<Job, Failure> {
    if !is_check_id(check_id) {
        return Err(core::usage(&comp::APP, Some("run"), "run takes the check id a saved check answered (16 hex digits), for example: VibeRescue-cli.exe run 3f2a91c04b7e5d18.", None).into());
    }
    let checks = guard::own_folder(&s.folders.state, &[CHECKS], false).map_err(|r| match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", "No check of that id is saved on this PC."),
        r => Failure::refused("VibeRescue's folder of saved checks is not a plain folder of its own on this PC, so nothing was read.", r.word()),
    })?;
    let bytes = checks.read_capped(&format!("{check_id}.json"), CHECK_CAP).map_err(|r| match r {
        guard::ReadRefusal::Missing => Failure::new("not_found", "No check of that id is saved on this PC."),
        r => Failure::refused("The saved check could not be read as a file of VibeRescue's own, so nothing was done.", r.word()),
    })?;
    // The elevated-shell rule: in an elevated shell the check must be one this elevated shell made
    // and bound (its exact bytes' SHA-256 in the administrators-only record), so no unelevated
    // program can choose which source an elevated run reads or where it writes it.
    let elevated = comp::elevated_shell(s);
    let sha = win::hex(&crate::hash::sha256(&bytes));
    if elevated && let Err(w) = s.store.trusted() {
        return Err(refused("This shell is elevated and VibeRescue's administrators-only record is not admin-only (its owner or who may write it), so nothing was done.", w));
    }
    let bound_sha = |r: Option<String>| r.and_then(|r| r.split(' ').next().map(str::to_string));
    if elevated && bound_sha(s.store.get(&comp::check_record(check_id))).as_deref() != Some(sha.as_str()) {
        return Err(refused("This shell is elevated and that check is not one an elevated shell bound (made without administrator rights, or its file changed since), so nothing was done: check again from this elevated shell.", "check_unbound"));
    }
    let file: CheckFile = serde_json::from_slice(&bytes).map_err(|_| refused("The saved check is not in shape, so nothing was done.", "damaged"))?;
    if file.format != CHECK_FORMAT || file.id != check_id {
        return Err(refused("The saved check is not in shape, so nothing was done.", "damaged"));
    }
    if file.pc != s.pc || file.pc.is_empty() {
        return Err(refused("The saved check was made on another PC, so nothing was done.", "other_pc"));
    }
    let now = win::now_ms();
    if file.made_ms > now || now - file.made_ms > CHECK_TTL_MS {
        return Err(refused("The saved check is older than a day (a failing disk and its free space change), so nothing was done: check again.", "expired"));
    }
    let mut left_over: Option<(String, ClaimedFolder)> = None;
    match read_mark(&checks, check_id) {
        Ok(Mark::None) => {}
        Ok(Mark::Started(job)) => return Err(refused("That check started a rescue already; a check starts one rescue only (resume carries that job on).", "used").with_value(OsStr::new(&job))),
        // A claim whose job never got its record and that nobody holds: armed again (proved now);
        // the job folder it made, if it holds nothing but its marker, goes.
        Ok(Mark::Claimed(job, folder)) => {
            if claim_alive(s, &job) {
                return Err(refused("That check started a rescue already; a check starts one rescue only (resume carries that job on).", "used").with_value(OsStr::new(&job)));
            }
            left_over = folder.map(|f| (job, f));
        }
        Err(w) => return Err(refused("The saved check's mark could not be read, so nothing was done.", w)),
    }
    let kind_then = kind_of_word(&file.source.kind).ok_or_else(|| refused("The saved check is not in shape, so nothing was done.", "damaged"))?;
    let src_units = win::units_unhex(&file.source.path).ok_or_else(|| refused("The saved check is not in shape, so nothing was done.", "damaged"))?;
    let dst_units = win::units_unhex(&file.dest.path).ok_or_else(|| refused("The saved check is not in shape, so nothing was done.", "damaged"))?;
    let src = checked_units(&src_units).ok_or_else(|| refused("The saved check names a source path the path rule refuses, so nothing was done.", "damaged"))?;
    let dst = checked_units(&dst_units).ok_or_else(|| refused("The saved check names a destination path the path rule refuses, so nothing was done.", "damaged"))?;
    // Another user's profile possibly on the source: the caller says again it may be left out.
    // (An elevated shell's backup privilege reads them; the run's own listings still stop it before
    // its first file if one is refused anyway.)
    if (file.size.denied_folders > 0 || (!file.size.complete && kind_then == SourceKind::Volume)) && !want.skip_denied && !want.admin {
        return Err(refused("The check found folders on the source this account may not read (another user's, maybe); say --skip-denied to rescue the rest without them.", "needs_skip_denied"));
    }
    // The source and the destination, judged again from their drives.
    let g = Guard::new();
    g.bind_reader();
    crate::source::watchdog(g.clone());
    let r = (|| {
        let (src_now, disk_lock) = judge_source(s, &src, &g)?;
        if src_now.facts.local.ident.serial != file.source.serial || win::hex(&src_now.facts.local.ident.id) != file.source.root_id || src_now.kind != kind_then {
            return Err(refused("The source is not the folder the check judged (another disk at that letter, or it changed), so nothing was done: check again.", "changed"));
        }
        let dest_now = judge_dest(s, protected, &dst, &src_now, &g, file.disks_differ)?;
        let dest_id = dest_now.ident();
        if dest_id.is_none_or(|i| i.serial != file.dest.serial || win::hex(&i.id) != file.dest.id) {
            return Err(refused("The destination is not the folder the check judged (it was moved, swapped or remade), so nothing was done: check again.", "changed"));
        }
        // A share's drive letter must still lead to the share the check judged (and a local
        // destination must still be local).
        if dest_now.unc.as_deref().map(win::units_hex).unwrap_or_default() != file.dest.unc {
            return Err(refused("The destination's drive letter does not lead to the share the check judged, so nothing was done: check again.", "changed"));
        }
        if let Some(free) = dest_now.free
            && file.size.complete
            && free < file.size.copy_bytes
        {
            return Err(refused("The destination has less free space now than the rescue needs, so nothing was done.", "not_enough_space"));
        }
        Ok((src_now, disk_lock, dest_now))
    })();
    g.done.store(true, Ordering::SeqCst);
    let (src_now, disk_lock, dest_now) = r?;
    // The binding is used up once everything is judged again (a check starts one rescue).
    if elevated && bound_sha(s.store.take(&comp::check_record(check_id))).as_deref() != Some(sha.as_str()) {
        return Err(refused("This shell is elevated and that check's binding could not be used, so nothing was done: check again from this elevated shell.", "check_unbound"));
    }
    start_job(s, src_now, disk_lock, dest_now, checks, check_id, left_over)
}

/// The job record files nobody needs any more, deleted by the data folder's handle: a
/// `rescue-<id>.placed` whose job has no meta or has ended (the window finished or forgot it), and a
/// `rescue-<id>.files` / `.log` / `.placed` with no meta at all (a run killed before its meta) whose
/// lock nobody holds. Only these exact names, each a plain file with one name; anything else, a
/// running job's and a held one's, is left alone. Every command but help and version asks it.
pub fn prune_orphans(state_dir: &Path) {
    let Ok(folder) = guard::own_folder(state_dir, &[], false) else { return };
    let Ok(listing) = folder.list(20_000) else { return };
    let names: HashSet<String> = listing.entries.iter().filter_map(|e| e.name.to_str().map(str::to_string)).collect();
    let ids: HashSet<String> = names.iter().filter_map(|n| n.strip_prefix("rescue-").and_then(|r| r.split_once('.')).filter(|(id, ext)| is_job_id(id) && ["files", "log", "placed"].contains(ext)).map(|(id, _)| id.to_string())).collect();
    let Some(dir) = dup_folder(&folder) else { return };
    for id in ids {
        let has_meta = names.contains(&format!("rescue-{id}.json"));
        let ended = has_meta && folder.read_capped(&format!("rescue-{id}.json"), state::META_CAP).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()).is_some_and(|m| m.status != Status::Running);
        if has_meta && !ended {
            continue;
        }
        // Nobody may hold the job: its lock taken for this moment (a live run or window holds it).
        let _lock = if names.contains(&format!("rescue-{id}.lock")) {
            match folder.lock(&format!("rescue-{id}.lock")) {
                Ok(l) => Some(l),
                Err(_) => continue,
            }
        } else {
            None
        };
        let gone: Vec<&str> = if has_meta { vec!["placed"] } else { vec!["files", "log", "placed"] };
        for ext in gone {
            delete_plain(&dir, &format!("rescue-{id}.{ext}"));
        }
    }
}

/// `name` in the folder deleted by handle when it is a plain file with one name.
fn delete_plain(dir: &win::Handle, name: &str) {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let Ok((h, _)) = nt_open(dir.0, &win::w(name), DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) else { return };
    if plain_file(&h).is_err() {
        return;
    }
    let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the open file (opened with DELETE access) and the struct of the size given (4).
    unsafe { SetFileInformationByHandle(h.0, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) };
}

/// Whether a check of this command line's names the job (it started or claimed it).
fn started_here(s: &Services, job: &str) -> bool {
    list_checks(&s.folders.state, usize::MAX).is_ok_and(|(l, _, _)| l.iter().any(|(_, m)| matches!(m, Mark::Started(j) | Mark::Claimed(j, _) if j == job)))
}

/// A claim's job is alive or has its record: its meta is in the jobs folder, or its lock is held.
fn claim_alive(s: &Services, job: &str) -> bool {
    let Ok(st) = guard::own_folder(&s.folders.state, &[], false) else { return true };
    if !matches!(guard::stat_at(st.held(), OsStr::new(&format!("rescue-{job}.json"))), Err(guard::AtError::Missing)) {
        return true;
    }
    !matches!(guard::stat_at(st.held(), OsStr::new(&format!("rescue-{job}.lock"))), Err(guard::AtError::Missing)) && st.lock(&format!("rescue-{job}.lock")).is_err()
}

/// The new job: its lock first, the check claimed, the job folder made and held with its marker,
/// the source opened; the engine writes the job's meta once it knows the layout.
#[allow(clippy::too_many_arguments)]
fn start_job(s: &Services, src: SourceNow, disk_lock: comp::DiskLock, dest: DestNow, checks: guard::OwnFolder, check_id: &str, left_over: Option<(String, ClaimedFolder)>) -> Result<Job, Failure> {
    let state_folder = guard::own_folder(&s.folders.state, &[], true).map_err(|r| Failure::refused("VibeRescue's data folder is not a plain folder of its own on this PC, so nothing was done.", r.word()))?;
    // A fresh id whose record names are free.
    let id = loop {
        let id = Meta::new_id();
        let free = ["json", "files", "log", "lock", "placed"].iter().all(|ext| matches!(guard::stat_at(state_folder.held(), OsStr::new(&format!("rescue-{id}.{ext}"))), Err(guard::AtError::Missing)));
        if free {
            break id;
        }
    };
    let lock = state_folder.lock(&format!("rescue-{id}.lock")).map_err(|e| Failure::new("io", "The job's lock could not be taken, so nothing was done.").with_state("lock_failed").with_detail(e.word().to_string()))?;
    let lock = Arc::new(state::JobLock::kept(lock));
    pause_point("locked");
    // The record files made new by handle before anything else: a name taken
    // meanwhile refuses the run.
    let (files, files_id) = record_new(&state_folder, &format!("rescue-{id}.files"))?;
    let (log, log_id) = record_new(&state_folder, &format!("rescue-{id}.log"))?;
    let (placed, placed_id) = record_new(&state_folder, &format!("rescue-{id}.placed"))?;
    checks.write(&format!("{check_id}.mark"), format!("claimed {id}\n").as_bytes(), true).map_err(|e| Failure::new("io", "The check could not be marked as used, so nothing was done.").with_detail(e.word().to_string()))?;
    pause_point("claimed");
    // The label and the job folder's name, as the window makes them.
    let letter = src.vol.letter;
    let label = match src.kind {
        SourceKind::Profile => format!("{} ({letter}:)", crate::text::clean_max(&win::lossy(win::file_name(&src.path)), 60)),
        SourceKind::Volume => {
            if src.vol.label.is_empty() {
                format!("{letter}:")
            } else {
                format!("{letter}: {}", crate::text::clean_max(&src.vol.label, 40))
            }
        }
        SourceKind::Folder => win::lossy(&win::plain(&src.path)),
    };
    let short = if src.kind == SourceKind::Folder {
        let name = win::lossy(win::file_name(&win::plain(&src.path)));
        if name.is_empty() { format!("({letter})") } else { format!("{name} ({letter})") }
    } else {
        label.clone()
    };
    let name = crate::rescue::job_dir_name(&crate::rescue::today(), &short);
    let nonce = win::hex(&win::random16());
    let dest_root = dest.path.clone();
    let dest_handle = dest.handle().ok_or_else(|| Failure::new("io", "The destination folder is not held, so nothing was done."))?;
    if let Some((old_job, f)) = &left_over {
        clear_left_over(dest_handle, old_job, f);
    }
    let (folder_name, job_h) = make_job_folder(dest_handle, &name, &id, &nonce).map_err(|e| Failure::new("io", "The rescue's folder could not be made on the destination, so nothing was copied.").with_detail(crate::host::error_text(e)))?;
    let job_dir = win::join(&dest_root, &win::w(&folder_name));
    // The claim names the folder it made, so a run that takes the check again can clear it.
    let fid = win::handle_ident(&job_h);
    if let Some(fid) = fid {
        let _ = checks.write(&format!("{check_id}.mark"), format!("claimed {id} {nonce} {} {}\n", win::units_hex(&win::w(&folder_name)), win::hex(&fid.id)).as_bytes(), true);
    }
    // The elevated-shell rule: an elevated run keeps the job's source and job folder identities in
    // the administrators-only record, which an elevated resume or end proves both against (the job
    // file alone, writable by any program of the account, never decides them). Not kept: nothing
    // is copied, and the job folder (its marker alone) goes again by handle, as a claim clears it.
    if comp::elevated_shell(s) {
        let kept = fid.filter(win::Ident::known).and_then(|f| {
            let rec = format!("{} {} {} {} {}", src.facts.local.ident.serial, win::hex(&src.facts.local.ident.id), f.serial, win::hex(&f.id), win::now_ms());
            s.store.put(&comp::job_record(&id), &rec).err()
        });
        if fid.is_none_or(|f| !f.known()) || kept.is_some() {
            drop(job_h);
            if let Some(f) = fid {
                clear_left_over(dest_handle, &id, &ClaimedFolder { name: win::w(&folder_name), nonce: nonce.clone(), id: f.id });
            }
            return Err(Failure::new("io", "The job's record could not be kept in VibeRescue's administrators-only record, so nothing was copied (the job folder just made went again).").with_state("records").with_detail(kept.map(crate::host::error_text).unwrap_or_default()));
        }
    }
    pause_point("folder");
    let root = src.facts.local.final_path.clone();
    let rel = if !src.facts.vol_guid.is_empty() && root.starts_with(&src.facts.vol_guid) { root[src.facts.vol_guid.len()..].to_vec() } else { root.clone() };
    let sm = state::SourceMeta {
        label: label.clone(),
        volume_guid: win::lossy(&src.facts.vol_guid),
        rel: win::units_hex(&rel),
        serial: src.facts.local.ident.serial,
        root_id: win::hex(&src.facts.local.ident.id),
        volume_label: src.facts.volume_label.clone(),
        disk_model: src.facts.disk_model.clone(),
        disk_serial: src.facts.disk_serial.clone(),
        letter: String::new(),
    };
    // Elevated (or unknown): the job is saved as one that needs administrator rights, so the
    // window asks for them at a resume and this command line resumes it only from an elevated
    // shell (what it read with the backup privilege may need them again).
    let mut meta = crate::rescue::new_meta(src.kind, sm, &dest_root, &job_dir, id.clone(), nonce, s.elevated != Some(false));
    meta.pc = s.pc.clone();
    meta.settings = src.facts.settings;
    // The window's Start anyway, kept with the job (the check bound the caller's statement).
    meta.dest.unproven = dest.unproven;
    // The destination as the window's `prepare_start` keeps it: a local volume by its serial,
    // GUID name and disk; another machine's share by its UNC path.
    match &dest.place {
        Place::Local(l) => {
            meta.dest.serial = l.ident.serial;
            meta.dest.guid = win::lossy(&l.guid);
            meta.dest.disk_model = dest.disk.0.clone();
            meta.dest.disk_serial = dest.disk.1.clone();
        }
        Place::Remote { unc, .. } => meta.dest.unc = win::lossy(unc),
    }
    let held = HeldDest::new(job_h, job_dir, &meta, HashSet::new(), placed).map_err(|e| Failure::new("io", "The rescue's folder could not be held, so nothing was copied.").with_detail(crate::host::error_text(e)))?;
    // The job folder now pins the destination folder: the walk lets go of its own hold.
    drop(dest);
    let source = Arc::new(HeldSource::new(root, src.facts.local.ident)?);
    let records = records_of(&state_folder, &s.folders.state, &held, &id, (files, files_id), (log, log_id), placed_id, None);
    Ok(Job { meta, kind: src.kind, source, dest: held, state: state_folder, lock, replay: None, records: Some(records), kept: 0, by_size: 0, mark: Some((checks, check_id.to_string())), _disk: disk_lock, resumed: None })
}

/// The engine's record files: appended to by handle (cut back to the replay's ends
/// for a resume), and deleted by handle at the job's end, each the very file by identity.
#[allow(clippy::too_many_arguments)]
fn records_of(state_folder: &guard::OwnFolder, state_dir: &Path, held: &HeldDest, id: &str, files: (std::fs::File, win::Ident), log: (std::fs::File, win::Ident), placed_id: win::Ident, ends: Option<(u64, u64)>) -> crate::engine::Records {
    let known = vec![(format!("rescue-{id}.files"), files.1), (format!("rescue-{id}.log"), log.1), (format!("rescue-{id}.placed"), placed_id)];
    let (f, l) = match ends {
        Some((fe, le)) => (state::Appender::resume_file(files.0, fe), state::Appender::resume_file(log.0, le)),
        None => (state::Appender::from_file(files.0), state::Appender::from_file(log.0)),
    };
    let dir = dup_folder(state_folder);
    let id = id.to_string();
    crate::engine::Records {
        files: f,
        log: l,
        forget: {
            let (held, id) = (held.clone(), id.clone());
            Box::new(move || {
                // The placed record's own handle closed first (it shares reading only), so it
                // goes with the rest: a finished job leaves no record file.
                *held.0.placed.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if let Some(d) = dir {
                    forget_by_handle(&d, &id, &known);
                }
            })
        },
        save_meta: {
            let (dir, name) = (state_dir.to_path_buf(), format!("rescue-{id}.json"));
            // The meta written whole by the held data folder's handle (a temporary of the guard's
            // own random name, renamed into place by handle): never through a link.
            Box::new(move |m: &Meta| serde_json::to_vec_pretty(m).ok().is_some_and(|body| guard::own_folder(&dir, &[], false).is_ok_and(|f| f.write(&name, &body, true).is_ok())))
        },
    }
}

/// A job folder a killed run left on the destination, cleared when it holds exactly its marker
/// (its own name, the job's nonce) and nothing else, and is the folder the claim recorded (by
/// identity): deleted by handle, the marker first. Anything else is left as it is.
fn clear_left_over(dest: HANDLE, job: &str, f: &ClaimedFolder) {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let dispose = |h: &win::Handle| {
        let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: an open handle with DELETE access and the struct of the size given (4).
        unsafe { SetFileInformationByHandle(h.0, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) != 0 }
    };
    let Ok((folder, _)) = nt_open(dest, &f.name, FOLDER_ACCESS | DELETE, SHARE_ALL, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) else { return };
    if plain_folder(&folder).is_err() || win::handle_ident(&folder).is_none_or(|i| i.id != f.id) {
        return;
    }
    let marker = win::w(&format!(".vibe-rescue-{job}"));
    let Ok(list) = crate::source::list_handle(&folder, Duration::from_secs(30), &Guard::new()) else { return };
    if list.len() != 1 || list[0].name != marker {
        return;
    }
    {
        let Ok((m, _)) = nt_open(folder.0, &marker, GENERIC_READ | DELETE | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) else { return };
        if plain_file(&m).is_err() || !read_all(&m, 4096).is_ok_and(|b| state::marker_matches(&b, &f.nonce)) || !dispose(&m) {
            return;
        }
    }
    dispose(&folder);
}

// ---------- resume <job> ----------

/// `resume <job>`: a job this command line or the window started unelevated, carried on after the
/// window's own resume steps, everything proved again.
pub fn resume(s: &Services, protected: &Protected, job_id: &str, want: &Want, hooks: Hooks) -> core::Outcome<J> {
    let started = Instant::now();
    match ready_resume(s, protected, job_id, want.skip_denied, want.disks_differ, want.admin) {
        Ok(job) => {
            let (end, n, job) = drive(s, protected, job, want, hooks);
            pause_point("ended");
            if end == End::Finished {
                forget_record(s, &job.meta.id);
            }
            answer(end, &n, &job, None, want, started)
        }
        Err(f) => core::Outcome::fail(f),
    }
}

/// A job made ready to go on, the window's resume steps with everything proved again (`resume`,
/// and `end`, which stops it at once). `disks_differ`: the window's Resume anyway; `admin`: this
/// run reads with the elevated shell's backup privilege (a job started elevated needs it).
fn ready_resume(s: &Services, protected: &Protected, job_id: &str, skip_denied: bool, disks_differ: bool, admin: bool) -> Result<Job, Failure> {
    if !is_job_id(job_id) {
        return Err(core::usage(&comp::APP, Some("resume"), "resume takes a job's id as jobs lists it (12 hex digits), for example: VibeRescue-cli.exe resume 3f2a91c04b7e.", None).into());
    }
    let state_folder = guard::own_folder(&s.folders.state, &[], false).map_err(|r| match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", "No job of that id is saved on this PC."),
        r => Failure::refused("VibeRescue's data folder is not a plain folder of its own on this PC, so nothing was done.", r.word()),
    })?;
    let bytes = state_folder.read_capped(&format!("rescue-{job_id}.json"), state::META_CAP).map_err(|r| match r {
        guard::ReadRefusal::Missing => Failure::new("not_found", "No job of that id is saved on this PC."),
        r => Failure::refused("The job's file could not be read as a file of VibeRescue's own, so nothing was done.", r.word()),
    })?;
    let mut meta: Meta = serde_json::from_slice(&bytes).ok().filter(Meta::valid).ok_or_else(|| refused("The job's file is not in shape, so nothing was done.", "damaged"))?;
    if meta.id != job_id {
        return Err(refused("The job's file names another job, so nothing was done.", "damaged"));
    }
    if meta.status != Status::Running {
        return Err(refused("That job has ended; there is nothing to resume.", "ended"));
    }
    if meta.pc != s.pc || meta.pc.is_empty() {
        return Err(refused("That job was started on another PC.", "other_pc"));
    }
    // A job started with administrator rights goes on only with them: an elevated shell's backup
    // privilege (the window asks for its helper's one prompt). The command line never raises
    // itself to get them.
    if meta.helper && !admin {
        return Err(refused("That job reads its source with administrator rights, which this shell does not have: VibeRescue's window resumes it (with one administrator prompt), or this command line from an elevated shell.", "window_admin"));
    }
    // The elevated-shell rule: an elevated shell goes on only with a job an elevated run of this
    // command line started and recorded where no unelevated program can write (its source's and
    // job folder's identities, proved again below); never on the job file's word alone.
    let admin_record: Option<(u64, String, u64, String)> = if comp::elevated_shell(s) {
        if let Err(w) = s.store.trusted() {
            return Err(refused("This shell is elevated and VibeRescue's administrators-only record is not admin-only (its owner or who may write it), so nothing was done.", w));
        }
        let rec = s.store.get(&comp::job_record(job_id)).and_then(|r| {
            let f: Vec<&str> = r.split(' ').collect();
            match f.as_slice() {
                [a, b, c, d] | [a, b, c, d, _] => Some((a.parse().ok()?, b.to_string(), c.parse().ok()?, d.to_string())),
                _ => None,
            }
        });
        Some(rec.ok_or_else(|| refused("This shell is elevated and that job has no record of an elevated run of this command line (VibeRescue's administrators-only record), so nothing was done: resume it from a shell that is not elevated, or in VibeRescue's window.", "no_record"))?)
    } else {
        None
    };
    // The job's lock, taken the way the window takes it: one held is a window or another run.
    let lock = state_folder.lock(&format!("rescue-{job_id}.lock")).map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "That job is open in VibeRescue's window or in another command line right now.").with_state("open_in_window"),
        e => Failure::new("io", "The job's lock could not be taken, so nothing was done.").with_state("lock_failed").with_detail(e.word().to_string()),
    })?;
    let lock = Arc::new(state::JobLock::kept(lock));
    pause_point("locked");
    // Its records: kept aside once (damaged) is damaged for good; read capped, replayed.
    for ext in ["files.broken", "log.broken"] {
        if !matches!(guard::stat_at(state_folder.held(), OsStr::new(&format!("rescue-{job_id}.{ext}"))), Err(guard::AtError::Missing)) {
            return Err(refused("The job's records were kept aside as damaged; it cannot be resumed.", "records"));
        }
    }
    // Opened by handle as themselves: a plain file with ONE name each, or nothing is written
    //; a log not there is made new.
    let (files_file, files, files_id) = record_open(&state_folder, &format!("rescue-{job_id}.files"), state::FILES_CAP)?.ok_or_else(|| refused("The job's records are missing; it cannot be resumed.", "records"))?;
    let (log_file, log, log_id) = match record_open(&state_folder, &format!("rescue-{job_id}.log"), state::LOG_CAP)? {
        Some(x) => x,
        None => {
            let (f, i) = record_new(&state_folder, &format!("rescue-{job_id}.log"))?;
            (f, Vec::new(), i)
        }
    };
    let (placed_file, placed_map, placed_id) = match record_open(&state_folder, &format!("rescue-{job_id}.placed"), 256 << 20)? {
        Some((f, b, i)) => (f, read_placed(&b), i),
        // A job this command line started keeps its placed record from its first run: missing,
        // its done files cannot be proved.
        None if started_here(s, job_id) => return Err(refused("The job's record of the files it placed is missing; it cannot be resumed by the command line.", "records")),
        None => {
            let (f, i) = record_new(&state_folder, &format!("rescue-{job_id}.placed"))?;
            (f, HashMap::new(), i)
        }
    };
    let mut replay = state::replay(&files, &log).map_err(|_| refused("The job's records are damaged; it cannot be resumed.", "records"))?;
    // A job that met another user's profile it may not read goes on only with --skip-denied said
    // again: told by its own record (a `Users\<name>` folder denied).
    let foreign = replay.items.iter().zip(&replay.outcomes).any(|(it, o)| {
        let parts: Vec<&[u16]> = it.rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).collect();
        it.kind == ItemKind::Folder && parts.len() == 2 && crate::tiers::users_folder(&[parts[0].to_vec()]).is_some() && matches!(o, Some(ItemOutcome::Not { why: Why::Denied, .. }) | Some(ItemOutcome::Deferred { why: Why::Denied, .. }))
    });
    if foreign && !skip_denied {
        return Err(refused("This job met another user's profile this account may not read; say --skip-denied to go on without it.", "needs_skip_denied"));
    }
    // The source, found again by its volume serial, root id and label, walked from its drive.
    let rel = win::units_unhex(&meta.source.rel).ok_or_else(|| refused("The job's file is not in shape, so nothing was done.", "damaged"))?;
    if !(rel.is_empty() || (rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).all(one_name) && win::clean_rel(rel.strip_prefix(&[win::BACKSLASH][..]).unwrap_or(&rel), 32_000))) {
        return Err(refused("The job's file names a source path that is not in shape, so nothing was done.", "damaged"));
    }
    let vols = (s.disk.volumes)();
    let vol = vols
        .iter()
        .filter(|v| !v.silent)
        .find(|v| win::open_meta(&v.guid).ok().and_then(|h| win::handle_ident(&h)).is_some_and(|i| i.serial == meta.source.serial && meta.source.serial != 0))
        .cloned()
        .ok_or_else(|| refused("The source the rescue started from is not here (its volume serial differs): plug it in and resume again.", "source_gone"))?;
    let mut src_text = win::w(&format!(r"\\?\{}:\", vol.letter));
    let rel_parts: Vec<&[u16]> = rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).collect();
    for (i, p) in rel_parts.iter().enumerate() {
        if i > 0 {
            src_text.push(win::BACKSLASH);
        }
        src_text.extend_from_slice(p);
    }
    let src = checked_units(&src_text).ok_or_else(|| refused("The job's file names a source path the path rule refuses, so nothing was done.", "damaged"))?;
    let dst_units = win::units_unhex(&meta.dest.root).ok_or_else(|| refused("The job's file is not in shape, so nothing was done.", "damaged"))?;
    let dst = dest_root(&dst_units).ok_or_else(|| refused("The job's file names a destination the path rule refuses (a device or a server form), so nothing was done.", "damaged"))?;
    let dir_units = meta.dest_dir();
    let job_name = win::file_name(&dir_units).to_vec();
    if !job_folder_name_ok(&job_name) {
        return Err(refused("The job's file names a job folder that is not one plain name, so nothing was done.", "damaged"));
    }
    let g = Guard::new();
    g.bind_reader();
    crate::source::watchdog(g.clone());
    let r = (|| {
        let (src_now, disk_lock) = judge_source(s, &src, &g)?;
        if src_now.facts.local.ident.serial != meta.source.serial || win::hex(&src_now.facts.local.ident.id) != meta.source.root_id || src_now.facts.volume_label != meta.source.volume_label {
            return Err(refused("The source the rescue started from is not here (its root folder or label differ): plug it in and resume again.", "source_gone"));
        }
        if let Some((serial, root, _, _)) = &admin_record
            && (src_now.facts.local.ident.serial != *serial || win::hex(&src_now.facts.local.ident.id) != *root)
        {
            return Err(refused("The source is not the one the elevated run recorded, so nothing was done.", "changed"));
        }
        // Disks Windows cannot tell apart now pass when the job was started so (the window does
        // not ask again) or the caller says they differ now (the window's Resume anyway).
        let dest_now = judge_dest(s, protected, &dst, &src_now, &g, meta.dest.unproven || disks_differ)?;
        if !same_dest(&meta, &dest_now) {
            return Err(refused("This is not the same destination: its volume or share is not the one the rescue started on.", "not_same_dest"));
        }
        if state::serials_differ(&meta.dest.disk_serial, &dest_now.disk.1) && !disks_differ {
            return Err(refused("The destination's disk reports another hardware serial than at the start (a USB dock reports its own, a copy of the disk looks the same); --disks-differ says it is the disk the rescue started on.", "other_serial"));
        }
        if dest_now.free == Some(0) {
            return Err(refused("The destination is full.", "dest_full"));
        }
        Ok((src_now, disk_lock, dest_now))
    })();
    g.done.store(true, Ordering::SeqCst);
    let (src_now, disk_lock, dest_now) = r?;
    // What the caller said yes to stays with the job, as the window's meta keeps it: disks it
    // cannot tell apart, and the destination's disk under its serial now.
    if dest_now.unproven {
        meta.dest.unproven = true;
    }
    if state::serials_differ(&meta.dest.disk_serial, &dest_now.disk.1) {
        meta.dest.disk_model = dest_now.disk.0.clone();
        meta.dest.disk_serial = dest_now.disk.1.clone();
    }
    let dest_handle = dest_now.handle().ok_or_else(|| Failure::new("io", "The destination folder is not held, so nothing was done."))?;
    let job_h = open_job_folder(dest_handle, &job_name, &meta).map_err(|w| refused("This is not the same destination: the rescue's folder or its marker is not there, so nothing was done.", w))?;
    if let Some((_, _, serial, folder)) = &admin_record
        && win::handle_ident(&job_h).is_none_or(|i| i.serial != *serial || win::hex(&i.id) != *folder)
    {
        return Err(refused("The rescue's folder is not the one the elevated run recorded, so nothing was done.", "changed"));
    }
    let job_dir = win::join(&dest_now.path, &job_name);
    meta.dest.root = win::units_hex(&dest_now.path);
    meta.dest.dir = win::units_hex(&job_dir);
    // The parts and sidecars the job's own record names (its pattern, its items).
    let mut listed = HashSet::new();
    for (i, it) in replay.items.iter().enumerate() {
        if it.kind == ItemKind::File && crate::walk::rel_ok(&it.rel) {
            let (p, q) = crate::writer::part_paths(&[], &it.rel, i as u32, meta.short());
            for x in [p, q] {
                let parts: Vec<Vec<u16>> = x.split(|&c| c == win::BACKSLASH).filter(|s| !s.is_empty()).map(<[u16]>::to_vec).collect();
                listed.insert(upper(&parts));
            }
        }
    }
    let held = HeldDest::new(job_h, job_dir, &meta, listed, placed_file).map_err(|e| Failure::new("io", "The rescue's folder could not be held, so nothing was copied.").with_detail(crate::host::error_text(e)))?;
    drop(dest_now);
    let (temps_listed, temps_unlisted, temps_cut) = scan_temps(&held);
    // Done is done only when the destination holds it as recorded (the very file this command
    // line placed): else it is copied again.
    let (mut kept, mut by_size) = (0u64, 0u64);
    let redone = replay.recheck(|name, size| {
        match holds_done(&held, name, size, &placed_map) {
            DoneProof::Proved => {}
            DoneProof::BySize => by_size += 1,
            DoneProof::Not => return Ok(false),
            DoneProof::Retry(e) => return Err(e),
        }
        kept += 1;
        Ok(true)
    }).map_err(|e| Failure::new("io", "A saved file could not be checked. Try again once the destination answers.").with_detail(crate::host::error_text(e)))?;
    let root = src_now.facts.local.final_path.clone();
    let source = Arc::new(HeldSource::new(root, src_now.facts.local.ident)?);
    meta.source.volume_guid = win::lossy(&src_now.facts.vol_guid);
    let records = records_of(&state_folder, &s.folders.state, &held, &meta.id, (files_file, files_id), (log_file, log_id), placed_id, Some((replay.files_end, replay.log_end)));
    let resumed = obj! { "redone" => redone, "skipped_by_record" => kept, "trusted_by_size" => by_size, "temps_listed" => temps_listed, "temps_unlisted" => temps_unlisted, "temps_scan_cut" => temps_cut };
    Ok(Job { meta: meta.clone(), kind: meta.kind, source, dest: held, state: state_folder, lock, replay: Some(replay), records: Some(records), kept, by_size, mark: None, _disk: disk_lock, resumed: Some(resumed) })
}

// ---------- the administrators-only record: its prune ----------

/// A job's admin-side record dropped: an elevated command finished, ended, forgot or deleted the
/// job (its identities name nothing to resume any more).
fn forget_record(s: &Services, job: &str) {
    if comp::elevated_shell(s) && s.store.trusted().is_ok() {
        let _ = s.store.take(&comp::job_record(job));
    }
}

/// Every elevated command's prune of the administrators-only record: a check's
/// binding whose pre-flight is gone (or its id not a check's) or older than a check lives, and
/// past `STORE_CAP` records the oldest first (a record that tells no time counts as oldest). A
/// store that is not admin-only is left alone (nothing read from it is used either).
pub fn prune_store(s: &Services) {
    if s.store.trusted().is_err() {
        return;
    }
    let checks = guard::own_folder(&s.folders.state, &[CHECKS], false).ok();
    let now = win::now_ms();
    let mut aged: Vec<(u64, String)> = Vec::new();
    for name in s.store.names() {
        let Some(value) = s.store.get(&name) else { continue };
        let ms = value.split(' ').next_back().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
        if let Some(id) = name.strip_prefix("check-") {
            let gone = !is_check_id(id) || checks.as_ref().is_none_or(|f| matches!(f.read_capped(&format!("{id}.json"), CHECK_CAP), Err(guard::ReadRefusal::Missing)));
            if gone || now.saturating_sub(ms) > CHECK_TTL_MS {
                let _ = s.store.take(&name);
                continue;
            }
        }
        aged.push((ms, name));
    }
    if aged.len() > comp::STORE_CAP {
        aged.sort();
        let extra = aged.len() - comp::STORE_CAP;
        for (_, name) in aged.into_iter().take(extra) {
            let _ = s.store.take(&name);
        }
    }
}

// ---------- end, forget, delete-job: the window's Stop, Forget it and Delete ----------

/// `end <job>`: the window's Stop, for a job that waits. The job is made ready exactly as a resume
/// makes it (its lock, the source found and proved, the destination's job folder by its marker,
/// the record replayed), the engine started on it and stopped at once (`ctl.stop`, the window's
/// `stop_confirm`): the engine's own close deletes the parts of the files it had not finished
/// (through `HeldDest`: this job's pattern, named by its record, by handle) and saves the job
/// stopped, and its records go by handle (`records_of`). Copied files stay; nothing on the source
/// is opened for more than the engine's own stop needs.
pub fn end(s: &Services, protected: &Protected, job_id: &str, disks_differ: bool, admin: bool) -> core::Outcome<J> {
    let started = Instant::now();
    let mut job = match ready_resume(s, protected, job_id, true, disks_differ, admin) {
        Ok(j) => j,
        Err(f) => return core::Outcome::fail(f),
    };
    let (before, _, _) = scan_temps(&job.dest);
    let id = job.meta.id.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let setup = Setup {
        meta: job.meta.clone(),
        picked: job.kind,
        source: job.source.clone() as Arc<dyn Source>,
        dest: Arc::new(job.dest.clone()),
        state_dir: Some(job.state.path().to_path_buf()),
        timing: s.timing.clone(),
        replay: job.replay.take(),
        lock: Some(job.lock.clone()),
    };
    let records = job.records.take().unwrap_or_else(|| crate::engine::Records { files: state::Appender::none(), log: state::Appender::none(), forget: Box::new(|| {}), save_meta: Box::new(|_: &Meta| false) });
    let mut run = crate::engine::start_records(setup, records, move |e| {
        let _ = tx.send(e);
    });
    // The window's Stop: the job ends, its unfinished parts go (the engine's `close`).
    run.ctl.stop();
    let stopped = rx.iter().find_map(|e| if let Event::Ended { stopped } = e { Some(stopped) } else { None });
    run.join();
    let saved = job.state.read_capped(&format!("rescue-{id}.json"), state::META_CAP).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()).is_some_and(|m| m.id == id && m.status != Status::Running);
    let (after, unlisted, _) = scan_temps(&job.dest);
    let records_gone = ["files", "log"].iter().all(|ext| matches!(guard::stat_at(job.state.held(), OsStr::new(&format!("rescue-{id}.{ext}"))), Err(guard::AtError::Missing)));
    let removed = before.saturating_sub(after);
    let job_o = obj! {
        "id" => id.as_str(),
        "label" => crate::text::clean_max(&job.meta.source.label, 120),
        "kind" => kind_word(job.kind),
        "folder" => win::lossy(&win::plain(&job.meta.dest_dir())),
    };
    let ok = stopped.is_some() && saved;
    if ok {
        forget_record(s, &id);
    }
    let summary = if ok {
        format!("The rescue {id} was ended as the window's Stop ends it: {} unfinished part{} removed; what was copied stays.", crate::fmt::count(removed), if removed == 1 { "" } else { "s" })
    } else {
        format!("The rescue {id} could not be ended: its job file does not say it ended ({} unfinished parts removed).", crate::fmt::count(removed))
    };
    let result = J::result(
        summary,
        vec![
            ("state", J::from(if ok { "stopped" } else { "failed" })),
            ("job", job_o),
            ("backup_privilege", J::Bool(admin)),
            ("parts_removed", J::from(removed)),
            ("parts_left", J::from(after + unlisted)),
            ("records_deleted", J::Bool(records_gone)),
            ("elapsed_ms", J::from(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)),
        ],
    );
    let error = (!ok).then(|| Failure::new("io", "The job could not be ended: its job file in VibeRescue's data folder does not say it ended.").with_state("records"));
    core::Outcome { result: Some(result), error }
}

/// A job's file read, proved and held for a change of VibeRescue's own records (`forget`,
/// `delete-job`): the data folder held as itself, the job file read capped and in shape and of
/// this id and this PC, the job's lock taken as the window takes it (a window or a run holding it:
/// busy), and the job file read again under the lock (what is changed is what is there now).
fn job_held(s: &Services, job_id: &str) -> Result<(guard::OwnFolder, Meta, guard::Lock), Failure> {
    let folder = guard::own_folder(&s.folders.state, &[], false).map_err(|r| match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", "No job of that id is saved on this PC."),
        r => Failure::refused("VibeRescue's data folder is not a plain folder of its own on this PC, so nothing was done.", r.word()),
    })?;
    let read = |folder: &guard::OwnFolder| -> Result<Meta, Failure> {
        let bytes = folder.read_capped(&format!("rescue-{job_id}.json"), state::META_CAP).map_err(|r| match r {
            guard::ReadRefusal::Missing => Failure::new("not_found", "No job of that id is saved on this PC."),
            r => Failure::refused("The job's file could not be read as a file of VibeRescue's own, so nothing was done.", r.word()),
        })?;
        let meta: Meta = serde_json::from_slice(&bytes).ok().filter(Meta::valid).ok_or_else(|| refused("The job's file is not in shape, so nothing was done.", "damaged"))?;
        if meta.id != job_id {
            return Err(refused("The job's file names another job, so nothing was done.", "damaged"));
        }
        if meta.pc != s.pc || meta.pc.is_empty() {
            return Err(refused("That job was started on another PC.", "other_pc"));
        }
        Ok(meta)
    };
    read(&folder)?;
    let lock = folder.lock(&format!("rescue-{job_id}.lock")).map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "That job is open in VibeRescue's window or in another command line right now.").with_state("open_in_window"),
        e => Failure::new("io", "The job's lock could not be taken, so nothing was done.").with_state("lock_failed").with_detail(e.word().to_string()),
    })?;
    let meta = read(&folder)?;
    Ok((folder, meta, lock))
}

/// A job's record files deleted by the data folder's handle (`delete_plain`: each a plain file
/// with one name, never through a link): its file list, log, their kept-aside copies and the
/// command line's record of placed files, the names `state::forget_records` deletes and ours.
/// (how many went, how many are left: one that is not a plain file of one name stays).
fn drop_records(folder: &guard::OwnFolder, id: &str) -> (u64, u64) {
    let there = |name: &str| !matches!(guard::stat_at(folder.held(), OsStr::new(name)), Err(guard::AtError::Missing));
    let Some(dir) = dup_folder(folder) else { return (0, ["files", "log", "files.broken", "log.broken", "placed"].iter().filter(|e| there(&format!("rescue-{id}.{e}"))).count() as u64) };
    let (mut gone, mut left) = (0u64, 0u64);
    for ext in ["files", "log", "files.broken", "log.broken", "placed"] {
        let name = format!("rescue-{id}.{ext}");
        if !there(&name) {
            continue;
        }
        delete_plain(&dir, &name);
        if there(&name) {
            left += 1;
        } else {
            gone += 1;
        }
    }
    (gone, left)
}

/// `forget <job>`: the window's Forget it (`offer_forget`): an unfinished job's file saved as
/// stopped (by the data folder's handle, the guard's whole-file writer), then its record files
/// deleted by handle. Nothing on the source or the destination is touched.
pub fn forget(s: &Services, job_id: &str) -> core::Outcome<J> {
    let r = (|| -> Result<J, Failure> {
        let (folder, mut meta, _lock) = job_held(s, job_id)?;
        if meta.status != Status::Running {
            return Err(refused("That job has ended already; there is nothing to forget.", "ended"));
        }
        meta.status = Status::Stopped;
        let body = serde_json::to_vec_pretty(&meta).map_err(|_| Failure::new("io", "The job's file could not be written."))?;
        folder.write(&format!("rescue-{job_id}.json"), &body, true).map_err(|e| Failure::new("io", "The job's file could not be saved as stopped, so nothing was deleted.").with_state("records").with_detail(e.word().to_string()))?;
        let (gone, left) = drop_records(&folder, job_id);
        forget_record(s, job_id);
        let summary = if left == 0 {
            format!("The rescue {job_id} was forgotten: it is saved as stopped and {gone} of its record files went; nothing on the destination was touched.")
        } else {
            format!("The rescue {job_id} is saved as stopped; {gone} of its record files went and {left} could not be deleted (not a plain file of VibeRescue's own); nothing on the destination was touched.")
        };
        let job_o = obj! { "id" => job_id, "label" => crate::text::clean_max(&meta.source.label, 120), "kind" => kind_word(meta.kind) };
        Ok(J::result(summary, vec![("job", job_o), ("status", J::from("stopped")), ("records_deleted", J::from(gone)), ("records_left", J::from(left))]))
    })();
    match r {
        Ok(j) => {
            let left = j.get("records_left").and_then(|v| if let J::Uint(n) = v { Some(*n) } else { None }).unwrap_or(0);
            let error = (left > 0).then(|| Failure { code: "partial", message: "Some of the job's record files could not be deleted.".into(), state: Some("records"), ..Failure::default() });
            core::Outcome { result: Some(j), error }
        }
        Err(f) => core::Outcome::fail(f),
    }
}

/// `delete-job <job>`: the window's Delete (`end_delete`, `state::delete_job`'s order): the job's
/// file deleted first by the data folder's handle (records left behind then have no job file, and
/// the next command's prune takes them), then its record files. A job file that still says
/// unfinished is taken too once its lock is free (a crash left it so), as the window's Delete takes
/// it. Nothing copied is touched. Record files it could not delete are said (`records_left`,
/// `partial`, state `records`).
pub fn drop_job(s: &Services, job_id: &str) -> core::Outcome<J> {
    let r = (|| -> Result<(J, u64), Failure> {
        let (folder, meta, _lock) = job_held(s, job_id)?;
        let name = format!("rescue-{job_id}.json");
        let dir = dup_folder(&folder).ok_or_else(|| Failure::new("io", "VibeRescue's data folder could not be held, so nothing was deleted."))?;
        delete_plain(&dir, &name);
        if !matches!(guard::stat_at(folder.held(), OsStr::new(&name)), Err(guard::AtError::Missing)) {
            return Err(Failure::new("io", "The job's file could not be deleted (not a plain file of VibeRescue's own), so nothing was deleted.").with_state("records"));
        }
        let (gone, left) = drop_records(&folder, job_id);
        forget_record(s, job_id);
        let mut summary = format!("The rescue {job_id}'s job file was deleted{}; nothing copied was touched.", if gone == 0 { String::new() } else { format!(", with {gone} record file{}", if gone == 1 { "" } else { "s" }) });
        if left > 0 {
            summary.push_str(&format!(" {left} record file{} could not be deleted (not a plain file of VibeRescue's own).", if left == 1 { "" } else { "s" }));
        }
        let job_o = obj! { "id" => job_id, "label" => crate::text::clean_max(&meta.source.label, 120) };
        Ok((J::result(summary, vec![("job", job_o), ("deleted", J::Bool(true)), ("records_deleted", J::from(gone)), ("records_left", J::from(left))]), left))
    })();
    match r {
        Ok((j, left)) => {
            let error = (left > 0).then(|| Failure { code: "partial", message: "Some of the job's record files could not be deleted.".into(), state: Some("records"), ..Failure::default() });
            core::Outcome { result: Some(j), error }
        }
        Err(f) => core::Outcome::fail(f),
    }
}

//! Everything VibeRescue does to the source goes through `Source`: the real disk (`Real`), and
//! in the tests the same with faults injected where a healthy disk cannot make them (`Faulty`: a
//! bad sector at an offset, a read that never returns until cancelled, a cancel that takes 90 s,
//! an open that hangs, a listing that fails, a disk that vanishes and comes back, every read
//! slow).
//!
//! **Nothing is ever written to the source.** Folders are opened with `FILE_LIST_DIRECTORY |
//! FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, files with `FILE_READ_DATA |
//! FILE_READ_ATTRIBUTES | SYNCHRONIZE`, sharing read, write and delete, from the verbatim path;
//! no other access is ever asked for (`FOLDER_ACCESS`, `FILE_ACCESS`; tested by opening the
//! source under a deny-write ACL). Listings come from the folder handle
//! (`FileIdBothDirectoryInfo`), so no file is opened for its metadata. File reads are
//! overlapped and unbuffered into page-aligned memory, each with a timeout: on expiry
//! `CancelIoEx`, then a wait for the cancel to complete, however long it takes (the buffer must
//! outlive the read). The `Guard` tells the window how long Windows has been waiting.

use crate::win::{self, Handle, Ident};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::*;

/// The access a source folder is opened with: list it, pass through it, read its attributes.
pub const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// The access a source file is opened with: read its data and attributes. Nothing else, ever.
pub const FILE_ACCESS: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// Sharing: the source is never held against anyone (another program may have it open).
pub const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Error codes that mean the disk itself went away (unplugged, powered down, dropped off the bus).
pub fn disk_gone_code(code: u32) -> bool {
    matches!(code, ERROR_DEVICE_NOT_CONNECTED | ERROR_NOT_READY | ERROR_NO_SUCH_DEVICE | ERROR_DEV_NOT_EXIST | ERROR_DEVICE_REMOVED | ERROR_FILE_INVALID | ERROR_NO_MEDIA_IN_DRIVE | ERROR_DEVICE_DOOR_OPEN | ERROR_UNRECOGNIZED_VOLUME)
}

/// One entry of a folder listing, as the listing itself says it (no extra open).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u16>,
    pub attrs: u32,
    pub size: u64,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    /// The 64-bit file id (0 where the file system has none).
    pub file_id: u64,
    /// The reparse tag when `attrs` has FILE_ATTRIBUTE_REPARSE_POINT.
    pub tag: u32,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// A junction, symlink or mount point (a name surrogate): never followed, listed nowhere.
    pub fn is_link(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && self.tag & 0x2000_0000 != 0
    }

    /// Another reparse point (WOF compression, dedup, a hydrated cloud file): data like any file.
    pub fn is_data_reparse(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && !self.is_link()
    }

    /// Not on this disk: OneDrive (or another cloud) holds the bytes. Never opened (an open could
    /// start a download).
    pub fn online_only(&self) -> bool {
        self.attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE) != 0
    }

    /// A folder whose listing is not all on this disk (a cloud placeholder folder): listing it
    /// could make the cloud provider fill it in, writing to the source. Never listed.
    pub fn recall_on_open(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_RECALL_ON_OPEN != 0
    }

    pub fn encrypted(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_ENCRYPTED != 0
    }

    pub fn sparse(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_SPARSE_FILE != 0
    }
}

/// Why something on the source did not work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// It did not answer within its time and was cancelled.
    Timeout,
    /// Windows' error code.
    Os(u32),
    /// The administrator helper is gone (its pipe broke): opens through it cannot work now.
    HelperGone,
    /// The administrator helper gave up on the disk: too many of its opens hung (RESCUE-9).
    HelperStuck,
    /// The source holds this open back until it is answered (the command line's: another user's
    /// profile met without `--skip-denied`): nothing read, nothing recorded, the run pauses.
    Held,
}

impl Fail {
    pub fn code(&self) -> u32 {
        match self {
            Fail::Timeout => ERROR_TIMEOUT,
            Fail::Os(c) => *c,
            Fail::HelperGone => ERROR_BROKEN_PIPE,
            Fail::HelperStuck => ERROR_BUSY,
            Fail::Held => ERROR_ACCESS_DENIED,
        }
    }
}

/// How the root answers when asked again (after an error, and at Resume).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The same folder answers (or answers "access denied": the disk is there).
    Same,
    /// Something else is at that path now.
    Other,
    /// Nothing answers.
    Gone(u32),
}

// ---------- the guard: how long Windows has been waiting ----------

/// Shared between the reader thread, its watchdog and the window: the operation the reader is in
/// (since when, how long it may take) and whether it was cancelled. A synchronous operation (an
/// open, a listing) past its time is cancelled by the watchdog (`CancelSynchronousIo` on the
/// reader thread); an overlapped read cancels itself. When the cancel does not complete, the
/// window shows how long Windows has been waiting on the disk.
#[derive(Default)]
pub struct Guard {
    /// When the current operation started (ms since 1970), 0: none.
    started: AtomicU64,
    /// Its deadline (ms since 1970).
    deadline: AtomicU64,
    /// When it was cancelled, 0: not cancelled.
    cancelled: AtomicU64,
    /// The operation is synchronous (the watchdog cancels it).
    sync: AtomicBool,
    /// The watchdog asked the operation to stop (a fake listens to this).
    asked: AtomicBool,
    /// The reader thread, for `CancelSynchronousIo`.
    thread: Mutex<Option<Handle>>,
    /// The job is over: the watchdog ends.
    pub done: AtomicBool,
    /// Held by `begin`, `end` and the watchdog's look: a cancel decided for one operation never
    /// lands on the next one (RESCUE-13).
    gate: Mutex<()>,
    /// Tests: called by the watchdog between deciding to cancel and cancelling.
    #[doc(hidden)]
    pub tick_hook: Mutex<Option<Box<dyn Fn() + Send>>>,
}

/// What the window shows while Windows waits on the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// Since the operation started.
    pub for_ms: u64,
    /// Since it was cancelled.
    pub cancelled_ms: u64,
}

impl Guard {
    pub fn new() -> Arc<Guard> {
        Arc::new(Guard::default())
    }

    /// The calling thread is the reader: the watchdog may cancel its synchronous calls.
    pub fn bind_reader(&self) {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: a real handle to this thread from its pseudo handle; closed by `Handle`.
        let ok = unsafe { DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &mut h, 0, 0, DUPLICATE_SAME_ACCESS) } != 0;
        *self.thread.lock().unwrap_or_else(|e| e.into_inner()) = if ok { Handle::valid(h) } else { None };
    }

    pub fn begin(&self, limit: Duration, sync: bool) {
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let now = win::now_ms();
        self.cancelled.store(0, Ordering::SeqCst);
        self.asked.store(false, Ordering::SeqCst);
        self.sync.store(sync, Ordering::SeqCst);
        self.deadline.store(now + limit.as_millis() as u64, Ordering::SeqCst);
        self.started.store(now, Ordering::SeqCst);
    }

    pub fn end(&self) {
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.started.store(0, Ordering::SeqCst);
        self.cancelled.store(0, Ordering::SeqCst);
        self.asked.store(false, Ordering::SeqCst);
    }

    /// The operation was cancelled now (by itself or the watchdog).
    pub fn mark_cancelled(&self) {
        let _ = self.cancelled.compare_exchange(0, win::now_ms().max(1), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The watchdog asked the current synchronous operation to stop.
    pub fn asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }

    /// Whether the current operation was cancelled.
    pub fn was_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) != 0
    }

    /// The watchdog's look (every 50 ms): a synchronous operation past its deadline is cancelled.
    pub fn tick(&self) {
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let started = self.started.load(Ordering::SeqCst);
        if started == 0 || !self.sync.load(Ordering::SeqCst) || self.was_cancelled() {
            return;
        }
        if win::now_ms() >= self.deadline.load(Ordering::SeqCst) {
            if let Some(hook) = self.tick_hook.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                hook();
            }
            self.mark_cancelled();
            self.asked.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                use windows_sys::Win32::System::IO::CancelSynchronousIo;
                // SAFETY: the reader thread's handle; cancels its pending synchronous I/O only.
                unsafe { CancelSynchronousIo(t.0) };
            }
        }
    }

    /// Windows is still waiting on a cancelled operation: since when.
    pub fn waiting(&self) -> Option<Waiting> {
        let started = self.started.load(Ordering::SeqCst);
        let cancelled = self.cancelled.load(Ordering::SeqCst);
        if started == 0 || cancelled == 0 {
            return None;
        }
        let now = win::now_ms();
        Some(Waiting { for_ms: now.saturating_sub(started), cancelled_ms: now.saturating_sub(cancelled) })
    }
}

/// The watchdog thread of one job: looks at the guard every 50 ms until the job is done.
pub fn watchdog(g: Arc<Guard>) {
    let _ = std::thread::Builder::new().name("watchdog".into()).stack_size(64 * 1024).spawn(move || {
        while !g.done.load(Ordering::SeqCst) {
            g.tick();
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

// ---------- the trait ----------

/// Held while the app works for the job without reading the source (a part read back from the
/// destination, the writer catching up): the helper is kept alive meanwhile, as by reads
/// (R-RESCUE-2). Dropped: busy no more.
pub struct Hold(Option<Box<dyn Send>>);

impl Hold {
    pub fn none() -> Hold {
        Hold(None)
    }

    pub fn of(guard: Box<dyn Send>) -> Hold {
        Hold(Some(guard))
    }

    pub fn holds(&self) -> bool {
        self.0.is_some()
    }
}

/// The source as the reader sees it: list a folder, open a file, both by path below the root.
pub trait Source: Send + Sync {
    /// The folder `rel` below the root ("" is the root), every entry but `.` and `..`.
    fn list(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail>;
    /// The file `rel` for reading. `data_reparse`: it is a reparse point that holds data (opened
    /// so its filter hands over the real bytes).
    fn open(&self, rel: &[u16], data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn SourceFile>, Fail>;
    /// The volume's logical and physical sector sizes.
    fn sectors(&self) -> (u32, u32);
    /// Ask the root again: is it still there, and the same folder?
    fn root_answers(&self, g: &Guard) -> Answer;
    /// A read went through a handle this source opened (the helper's idle clock starts again).
    fn touch(&self) {}
    /// The job is busy without reading: the helper is kept alive until the hold is dropped.
    fn hold(&self) -> Hold {
        Hold::none()
    }
    /// The engine knows the source's layout (its profiles, as `walk::profile_folder` reads them):
    /// a link met on the way to a file of a resumed job is judged as the walk judges it.
    fn layout_known(&self, _profiles: &[Vec<u16>]) {}
    /// The name-surrogate reparse point at `rel` (None: `rel` is not one). `profile_folder`: it is
    /// a profile's own top-level folder (only such a link is ever followed). The link itself is
    /// opened (its reparse data read), with `limit` on the guard; a link the walk would follow has
    /// its target opened once more, to judge where it really leads, and let go at once.
    fn link(&self, _rel: &[u16], _profile_folder: bool, _limit: Duration, _g: &Guard) -> Option<Link> {
        None
    }
    /// The listing of the folder a followed link at `rel` points to.
    fn list_link(&self, _rel: &[u16], _limit: Duration, _g: &Guard) -> Result<Vec<Entry>, Fail> {
        Err(Fail::Os(ERROR_NOT_SUPPORTED))
    }
    /// The file of a walked item for reading (what the engine opens): `open` of its path. A
    /// source that proves what it opened against what its walk listed (the command line's, by
    /// handle) takes the item itself; every other source opens by `rel` as before.
    fn open_item(&self, item: &crate::job::Item, data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn SourceFile>, Fail> {
        self.open(&item.rel, data_reparse, limit, g)
    }
}

pub trait SourceFile: Send {
    /// Read `buf.len()` bytes (a multiple of the logical sector, page-aligned) at `offset`;
    /// fewer only at the end of the file. On a timeout the read is cancelled and waited for.
    fn read_at(&mut self, offset: u64, buf: &mut [u8], limit: Duration, g: &Guard) -> Result<usize, Fail>;
    /// Size and last-write time as the open handle says now (a file changing under the copy).
    fn now(&self) -> Option<(u64, u64)>;
}

// ---------- the real disk ----------

/// Opens through `CreateFileW` (the user's own rights), or through the elevated helper.
pub trait Opener: Send + Sync {
    fn open(&self, rel: &[u16], folder: bool, data_reparse: bool, limit: Duration, g: &Guard) -> Result<Handle, Fail>;
    /// A read went through a handle this opener gave.
    fn touch(&self) {}
    /// The job is busy without reading (see `Source::hold`).
    fn hold(&self) -> Hold {
        Hold::none()
    }
    /// It can open a link's target (the user's own opens can; the helper's are held under its
    /// root and cannot).
    fn follows(&self) -> bool {
        false
    }
    /// The folder a followed link points to, by its own local path (`\\?\Volume{…}\…`), itself
    /// (a link there is opened as the link, never followed on).
    fn open_target(&self, _target: &[u16], _limit: Duration, _g: &Guard) -> Result<Handle, Fail> {
        Err(Fail::Os(ERROR_NOT_SUPPORTED))
    }
}

/// `CreateFileW` from the verbatim path, minimal access.
pub struct Direct {
    pub root: Vec<u16>,
}

/// The flags of a source open (overlapped and unbuffered for files, reparse points not
/// followed; a data reparse point is followed by its own filter, never to another file).
pub fn open_flags(folder: bool, data_reparse: bool) -> u32 {
    if folder {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else if data_reparse {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING
    } else {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_OPEN_REPARSE_POINT
    }
}

/// The one place a source path is opened by this process.
pub fn create(path: &[u16], folder: bool, data_reparse: bool) -> Result<Handle, u32> {
    let p = win::z(path);
    let access = if folder { FOLDER_ACCESS } else { FILE_ACCESS };
    // SAFETY: a NUL-terminated path; read-only access; the handle is owned below.
    let h = unsafe { CreateFileW(p.as_ptr(), access, SHARE_ALL, std::ptr::null(), OPEN_EXISTING, open_flags(folder, data_reparse), std::ptr::null_mut()) };
    Handle::valid(h).ok_or_else(win::last_error)
}

impl Opener for Direct {
    fn follows(&self) -> bool {
        true
    }

    fn open_target(&self, target: &[u16], limit: Duration, g: &Guard) -> Result<Handle, Fail> {
        g.begin(limit, true);
        let r = create_target(target);
        let cancelled = g.was_cancelled();
        g.end();
        match r {
            Ok(h) => Ok(h),
            Err(_) if cancelled => Err(Fail::Timeout),
            Err(e) => Err(Fail::Os(e)),
        }
    }

    fn open(&self, rel: &[u16], folder: bool, data_reparse: bool, limit: Duration, g: &Guard) -> Result<Handle, Fail> {
        let path = win::join(&self.root, rel);
        g.begin(limit, true);
        let r = create(&path, folder, data_reparse);
        let cancelled = g.was_cancelled();
        g.end();
        match r {
            Ok(h) => Ok(h),
            Err(ERROR_OPERATION_ABORTED) if cancelled => Err(Fail::Timeout),
            Err(_) if cancelled => Err(Fail::Timeout),
            Err(e) => Err(Fail::Os(e)),
        }
    }
}

pub struct Real {
    pub root: Vec<u16>,
    /// The root's final path in GUID form (where links are checked to land).
    pub root_final: Vec<u16>,
    pub ident: Ident,
    sectors: (u32, u32),
    opener: Box<dyn Opener>,
    /// Link targets opened to be followed (tests: nothing else is ever opened outside the source).
    target_opens: AtomicU64,
    /// How its links' drive letters are read (FS6): found at the first link, under its guard.
    letters: std::sync::OnceLock<Letters>,
    /// Opened by this process itself (no helper): every folder and file is reached from the root
    /// one name at a time, relative to the folder above, as itself (`folder_at`), so a link on the
    /// way is never passed through by Windows; a followed profile link is entered at its judged
    /// target. (The helper proves each of its opens by the handle's final path.)
    direct: bool,
    /// Followed links' targets (their own local paths), by the link's relative path.
    followed: Mutex<std::collections::HashMap<Vec<u16>, Vec<u16>>>,
    /// The layout's profiles, once the engine knows them (`Source::layout_known`).
    profiles: Mutex<Option<Vec<Vec<u16>>>>,
    /// How a handle's attributes and reparse tag are asked (`companion_run::tag_info`; FAT and
    /// exFAT answer from the basic attributes: `attrs_with`). Tests hand in one that refuses.
    tags: crate::companion_run::TagQuery,
    /// What `link` judged for a profile's own top-level folder that is a link, by its relative path:
    /// asked again within the job (the walk asks at the entry and at its listing), the same answer
    /// without opening anything (review r4; only profile folders, so it stays small: r5).
    judged: Mutex<std::collections::HashMap<Vec<u16>, Link>>,
    /// A judging open of a followed link's target that failed (it did not answer, or another
    /// error): `list_link` answers it once without opening again, so a target that hangs costs one
    /// time limit per walk (review r5). No handle is ever kept between steps.
    failed: Mutex<std::collections::HashMap<Vec<u16>, Fail>>,
}

/// Why a followed link's target is not entered (`Real::judge_target`).
enum TargetNo {
    /// The open failed (Windows' code, or a timeout).
    Fail(Fail),
    /// It lies inside the source: copied at its own place.
    Inside,
    /// It is the source or holds it, is itself a link, or is not a folder of the volume it names.
    Off,
}

/// ERROR_REPARSE_POINT_ENCOUNTERED: a link met on the way to a folder or file, not followed.
pub const LINK_MET: u32 = 4395;

impl Real {
    /// The source at `root` (a verbatim path), opened directly or through `opener`.
    pub fn new(root: Vec<u16>, opener: Option<Box<dyn Opener>>) -> Result<Real, u32> {
        // Another user's root may refuse even its attributes: found through its parent then,
        // and the sector sizes asked of its volume.
        let (final_path, ident) = crate::identity::locate(&root)?;
        let vol = crate::identity::guid_prefix(&final_path);
        let sectors = win::open_meta(&root)
            .ok()
            .and_then(|h| win::sectors(&h))
            .or_else(|| vol.and_then(|g| win::open_meta(&g).ok()).and_then(|h| win::sectors(&h)))
            .unwrap_or((512, 4096));
        let direct = opener.is_none();
        let opener = opener.unwrap_or_else(|| Box::new(Direct { root: root.clone() }));
        Ok(Real { root, root_final: final_path, ident, sectors, opener, target_opens: AtomicU64::new(0), letters: std::sync::OnceLock::new(), direct, followed: Mutex::default(), profiles: Mutex::default(), tags: crate::companion_run::tag_info, judged: Mutex::default(), failed: Mutex::default() })
    }

    /// One open under the caller's limit and watchdog (a cancelled one is a timeout).
    fn timed<T>(limit: Duration, g: &Guard, f: impl FnOnce() -> Result<T, u32>) -> Result<T, Fail> {
        g.begin(limit, true);
        let r = f();
        let cancelled = g.was_cancelled();
        g.end();
        r.map_err(|e| if cancelled { Fail::Timeout } else { Fail::Os(e) })
    }

    /// The folder `rel` ("" the root), reached as the command line reaches it: the root opened
    /// by its path, then each name opened relative to the folder above as itself, each under the
    /// limit. A name surrogate on the way is entered only where the walk follows it (a profile's
    /// own folder, at its judged target: `through`); any other is refused (`LINK_MET`), never
    /// passed through. A data reparse folder (a cloud folder) is a folder like any other.
    fn folder_at(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Handle, Fail> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        let mut at = Self::timed(limit, g, || create(&self.root, true, false))?;
        // The root it was made for, read the same way as then (`identity::locate`): a junction
        // planted above it leads elsewhere and is answered as the source changed. An identity that
        // was not known then (an id of zero), or cannot be read now, refuses nothing.
        if self.ident.known() && win::handle_ident(&at).is_some_and(|i| i != self.ident) {
            return Err(Fail::Os(ERROR_FILE_INVALID));
        }
        let mut prefix: Vec<u16> = Vec::new();
        for part in rel.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()) {
            prefix = win::join(&prefix, part);
            let parent = at.0;
            let (h, _) = Self::timed(limit, g, || crate::companion_run::nt_open(parent, part, FOLDER_ACCESS, SHARE_ALL, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT))?;
            at = match crate::companion_run::attrs_with(&h, self.tags) {
                Some((a, t)) if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 && t & 0x2000_0000 != 0 => self.through(&prefix, &h, limit, g)?,
                Some(_) => h,
                // Attributes that carry the reparse bit, or that cannot be read: not passed.
                None => return Err(Fail::Os(LINK_MET)),
            };
        }
        Ok(at)
    }

    /// The folder a link met at `rel` (`link`, opened as itself) leads to, when the walk follows
    /// it: its target as judged when it was listed, or (a resumed job, nothing listed yet) judged
    /// now exactly as the walk judges it. Else `LINK_MET`.
    fn through(&self, rel: &[u16], link: &Handle, limit: Duration, g: &Guard) -> Result<Handle, Fail> {
        let known = self.followed.lock().unwrap_or_else(|e| e.into_inner()).get(rel).cloned();
        let fresh = known.is_none();
        let target = match known {
            Some(t) => t,
            None => {
                let profile_folder = self.profiles.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|ps| ps.iter().any(|p| win::parent(rel) == p.as_slice()));
                g.begin(limit, true);
                let data = read_link_handle(link);
                let _ = self.letters();
                g.end();
                let LinkData::Link(print, subst) = data else { return Err(Fail::Os(LINK_MET)) };
                if !profile_folder || !self.decide(&print, &subst, true).follow {
                    return Err(Fail::Os(LINK_MET));
                }
                let t = local_target(&subst, self.letters(), &drive_volume).ok_or(Fail::Os(LINK_MET))?;
                self.followed.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec(), t.clone());
                t
            }
        };
        // A target already judged and listed is opened again per file: not counted (review r4).
        self.open_followed(&target, limit, g, fresh)
    }

    /// A followed link's folder by its own local path (`judge_target`), every refusal one answer:
    /// ERROR_CANT_ACCESS_FILE. `count`: a judging open (`target_opens`).
    fn open_followed(&self, target: &[u16], limit: Duration, g: &Guard, count: bool) -> Result<Handle, Fail> {
        self.judge_target(target, limit, g, count).map_err(|n| match n {
            TargetNo::Fail(f) => f,
            TargetNo::Inside | TargetNo::Off => Fail::Os(ERROR_CANT_ACCESS_FILE),
        })
    }

    /// A followed link's target opened by its own local path: a plain folder of the volume it
    /// names, and (review r3) not one that lies inside the source (`Inside`) or holds it, nor a link
    /// or a folder of another volume (`Off`), by where it REALLY leads (its opened handle's final
    /// path: a chained junction or an 8.3 spelling slips past the text rule). `count`: a judging
    /// open, counted in `target_opens` (review r4).
    fn judge_target(&self, target: &[u16], limit: Duration, g: &Guard, count: bool) -> Result<Handle, TargetNo> {
        if count {
            self.target_opens.fetch_add(1, Ordering::SeqCst);
        }
        let h = self.opener.open_target(target, limit, g).map_err(TargetNo::Fail)?;
        let attrs = win::handle_basics(&h).map_or(0, |b| b.4);
        let up = |v: &[u16]| win::lossy(v).to_uppercase();
        let fin = win::final_path(&h, true);
        let same_volume = fin.as_ref().and_then(|f| crate::identity::guid_prefix(f)).is_some_and(|v| crate::identity::guid_prefix(target).is_some_and(|t| up(&t) == up(&v)));
        // Strictly inside: the source itself through another spelling is the whole source again.
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 && fin.as_ref().is_some_and(|f| crate::identity::inside(f, &self.root_final) && !crate::identity::inside(&self.root_final, f)) {
            return Err(TargetNo::Inside);
        }
        let holds = fin.as_ref().is_none_or(|f| crate::identity::inside(&self.root_final, f));
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs & FILE_ATTRIBUTE_DIRECTORY == 0 || !same_volume || holds {
            return Err(TargetNo::Off);
        }
        Ok(h)
    }

    /// What the walk does with a link of this data.
    fn decide(&self, print: &[u16], subst: &[u16], profile_folder: bool) -> Link {
        decide_link(print, subst, &self.root_final, profile_folder, self.opener.follows(), self.letters(), &drive_volume, &|g| crate::identity::disks_of(g))
    }

    /// The link at `rel` read as itself: by its path (the helper's source), or (`direct`) its
    /// folder reached by `folder_at` and the link opened relative to it.
    fn link_data(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<LinkData, Fail> {
        if !self.direct {
            let path = win::join(&self.root, rel);
            g.begin(limit, true);
            let r = read_link(&path);
            let _ = self.letters();
            let cancelled = g.was_cancelled();
            g.end();
            return if cancelled && !matches!(r, LinkData::Link(..)) { Err(Fail::Timeout) } else { Ok(r) };
        }
        use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        let parent = self.folder_at(win::parent(rel), limit, g)?;
        let name = win::file_name(rel);
        let (h, _) = Self::timed(limit, g, || crate::companion_run::nt_open(parent.0, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT))?;
        g.begin(limit, true);
        let r = read_link_handle(&h);
        let _ = self.letters();
        g.end();
        Ok(r)
    }

    /// The file `rel` opened relative to its folder (`folder_at`), as itself: a name surrogate is
    /// refused; a reparse point that holds data is looked at as itself first, then opened so its
    /// filter hands over the bytes, and must be the same file.
    fn open_direct(&self, rel: &[u16], data_reparse: bool, limit: Duration, g: &Guard) -> Result<Handle, Fail> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_NO_INTERMEDIATE_BUFFERING, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        let parent = self.folder_at(win::parent(rel), limit, g)?;
        let name = win::file_name(rel);
        let root = parent.0;
        let surrogate = |h: &Handle| crate::companion_run::attrs_with(h, self.tags).is_none_or(|(a, t)| a & FILE_ATTRIBUTE_REPARSE_POINT != 0 && t & 0x2000_0000 != 0);
        let options = FILE_NON_DIRECTORY_FILE | FILE_NO_INTERMEDIATE_BUFFERING | FILE_OPEN_FOR_BACKUP_INTENT;
        if data_reparse {
            let (look, _) = Self::timed(limit, g, || crate::companion_run::nt_open(root, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT))?;
            if surrogate(&look) {
                return Err(Fail::Os(LINK_MET));
            }
            let (h, _) = Self::timed(limit, g, || crate::companion_run::nt_open(root, name, FILE_ACCESS, SHARE_ALL, FILE_OPEN, options))?;
            if win::handle_ident(&h) != win::handle_ident(&look) {
                return Err(Fail::Os(LINK_MET));
            }
            return Ok(h);
        }
        let (h, _) = Self::timed(limit, g, || crate::companion_run::nt_open(root, name, FILE_ACCESS, SHARE_ALL, FILE_OPEN, options | FILE_OPEN_REPARSE_POINT))?;
        if surrogate(&h) {
            return Err(Fail::Os(LINK_MET));
        }
        Ok(h)
    }

    /// How this source's link letters are read (FS6; asked once, under the caller's guard).
    pub fn letters(&self) -> &Letters {
        self.letters.get_or_init(|| letters_for(&self.root_final))
    }

    /// Tests: how many link targets this source opened to follow them.
    #[doc(hidden)]
    pub fn target_opens(&self) -> u64 {
        self.target_opens.load(Ordering::SeqCst)
    }
}

/// The listing of an open folder handle, entry by entry (`FileIdBothDirectoryInfo`).
pub fn list_handle(h: &Handle, limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
    let h = h.0;
    const CAP: usize = 64 * 1024;
    let mut buf = vec![0u64; CAP / 8];
    let mut out = Vec::new();
    let mut first = true;
    loop {
        let class = if first { FileIdBothDirectoryRestartInfo } else { FileIdBothDirectoryInfo };
        first = false;
        g.begin(limit, true);
        // SAFETY: a buffer of CAP bytes, 8-aligned; `h` is an open folder handle.
        let ok = unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr().cast(), CAP as u32) } != 0;
        let err = if ok { 0 } else { win::last_error() };
        let cancelled = g.was_cancelled();
        g.end();
        if !ok {
            if err == ERROR_NO_MORE_FILES {
                return Ok(out);
            }
            return Err(if cancelled { Fail::Timeout } else { Fail::Os(err) });
        }
        // SAFETY: the buffer holds CAP bytes the call filled; parsed with bounds checks.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, CAP) };
        parse_listing(bytes, &mut out);
    }
}

/// FILE_ID_BOTH_DIR_INFO records, chained by NextEntryOffset; anything that does not fit the
/// buffer ends the parse (never a read past it).
pub fn parse_listing(b: &[u8], out: &mut Vec<Entry>) {
    use std::mem::offset_of;
    type I = FILE_ID_BOTH_DIR_INFO;
    let name_at = offset_of!(I, FileName);
    let u32_at = |o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    let u64_at = |o: usize| b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()));
    let mut o = 0usize;
    loop {
        let (Some(next), Some(nlen)) = (u32_at(o + offset_of!(I, NextEntryOffset)), u32_at(o + offset_of!(I, FileNameLength))) else { return };
        let nlen = nlen as usize;
        let Some(nb) = b.get(o + name_at..o + name_at + nlen) else { return };
        let name: Vec<u16> = nb.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let field = |off: usize| u64_at(o + off).unwrap_or(0);
        let attrs = u32_at(o + offset_of!(I, FileAttributes)).unwrap_or(0);
        let dot = name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16];
        if !name.is_empty() && !dot {
            out.push(Entry {
                name,
                attrs,
                size: field(offset_of!(I, EndOfFile)),
                ctime: field(offset_of!(I, CreationTime)),
                atime: field(offset_of!(I, LastAccessTime)),
                mtime: field(offset_of!(I, LastWriteTime)),
                file_id: field(offset_of!(I, FileId)),
                tag: if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 { u32_at(o + offset_of!(I, EaSize)).unwrap_or(0) } else { 0 },
            });
        }
        if next == 0 {
            return;
        }
        o += next as usize;
    }
}

impl Source for Real {
    fn list(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        let h = if self.direct { self.folder_at(rel, limit, g)? } else { self.opener.open(rel, true, false, limit, g)? };
        list_handle(&h, limit, g)
    }

    fn open(&self, rel: &[u16], data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn SourceFile>, Fail> {
        let h = if self.direct { self.open_direct(rel, data_reparse, limit, g)? } else { self.opener.open(rel, false, data_reparse, limit, g)? };
        // SAFETY: an unnamed manual-reset event for the overlapped reads.
        let ev = Handle::valid(unsafe { windows_sys::Win32::System::Threading::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }).ok_or(Fail::Os(win::last_error()))?;
        Ok(Box::new(RealFile { h, ev }))
    }

    fn sectors(&self) -> (u32, u32) {
        self.sectors
    }

    fn touch(&self) {
        self.opener.touch();
    }

    fn hold(&self) -> Hold {
        self.opener.hold()
    }

    fn layout_known(&self, profiles: &[Vec<u16>]) {
        *self.profiles.lock().unwrap_or_else(|e| e.into_inner()) = Some(profiles.to_vec());
        // A job (re)starts here: no judging failure of an earlier walk is answered (review r6).
        self.failed.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn link(&self, rel: &[u16], profile_folder: bool, limit: Duration, g: &Guard) -> Option<Link> {
        // Asked again within the job (the walk asks at the entry and at its listing): the same answer.
        if let Some(k) = self.judged.lock().unwrap_or_else(|e| e.into_inner()).get(rel) {
            return Some(k.clone());
        }
        // Only a name surrogate is a link (a data reparse point is a file like any other).
        let (print, subst) = match self.link_data(rel, limit, g).unwrap_or(LinkData::Unreadable) {
            LinkData::NotLink => return None,
            LinkData::Unreadable => return Some(Link { target: Vec::new(), inside: false, follow: false }),
            LinkData::Link(p, s) => (p, s),
        };
        let mut k = self.decide(&print, &subst, profile_folder);
        // Review r3: a link the text rule would follow is judged by where it really leads before
        // the walk takes it: a target inside the source says nothing (it is copied at its own
        // place, review r4); one that is the source or holds it, is itself a link, is not a folder
        // of the volume it names, or is not there (a dangling Documents link, review r4) is listed
        // as a link not followed, with where it points: never copied a second time, never an unread
        // folder. Only that target is opened to judge it, and let go at once: VibeRescue holds no
        // handle on the source between steps (review r5), so its listing opens it again. A target
        // that does not answer, or refuses this account, is left to the listing, which answers that
        // failure once without opening again (`failed`: one time limit per walk).
        if k.follow
            && let Some(t) = local_target(&subst, self.letters(), &drive_volume)
        {
            match self.judge_target(&t, limit, g, true) {
                Ok(h) => drop(h),
                Err(TargetNo::Inside) => k = Link { target: k.target, inside: true, follow: false },
                Err(TargetNo::Off | TargetNo::Fail(Fail::Os(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND))) => k = Link { target: k.target, inside: false, follow: false },
                // Remembered only for the disk's own answers (no answer, an error); review r6.
                Err(TargetNo::Fail(f @ (Fail::Timeout | Fail::Os(_)))) => {
                    self.failed.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec(), f);
                }
                Err(TargetNo::Fail(_)) => {}
            }
        }
        // Remembered for a profile's own folder only (the one kind of link ever followed).
        if profile_folder {
            self.judged.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec(), k.clone());
        }
        Some(k)
    }

    fn list_link(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        // A judging open that just failed is the listing's answer, once (review r5).
        if let Some(f) = self.failed.lock().unwrap_or_else(|e| e.into_inner()).remove(rel) {
            return Err(f);
        }
        // The link's own data again, judged again as `link` judged it for what is there NOW (a
        // link re-pointed since is judged on its new target), then its target opened itself and
        // judged by where it really leads: a link there is not followed on, and it must be a folder
        // of the volume it names. The files below it are opened at that target too (`folder_at`),
        // never through the link. The open is let go after the listing.
        let (print, subst) = match self.link_data(rel, limit, g)? {
            LinkData::Link(p, s) => (p, s),
            _ => return Err(Fail::Os(ERROR_NOT_A_REPARSE_POINT)),
        };
        if !self.decide(&print, &subst, true).follow {
            return Err(Fail::Os(LINK_MET));
        }
        let target = local_target(&subst, self.letters(), &drive_volume).ok_or(Fail::Os(ERROR_BAD_PATHNAME))?;
        let h = self.open_followed(&target, limit, g, false)?;
        self.followed.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec(), target);
        list_handle(&h, limit, g)
    }

    fn root_answers(&self, g: &Guard) -> Answer {
        // Asked after an error and at every Resume: a judging failure from before is no answer for
        // the walk that follows; it opens the target again (review r6).
        self.failed.lock().unwrap_or_else(|e| e.into_inner()).clear();
        g.begin(Duration::from_secs(10), true);
        let r = crate::identity::locate(&self.root);
        g.end();
        match r {
            Ok((_, id)) if id.same(&self.ident) => Answer::Same,
            Ok(_) => Answer::Other,
            // It answers, and says no: the disk is there.
            Err(ERROR_ACCESS_DENIED) => Answer::Same,
            Err(e) => Answer::Gone(e),
        }
    }
}

pub struct RealFile {
    h: Handle,
    ev: Handle,
}

impl RealFile {
    /// A file the command line opened itself (overlapped, unbuffered, by its folder's handle),
    /// read as every source file is.
    pub(crate) fn of(h: Handle) -> Result<RealFile, Fail> {
        // SAFETY: an unnamed manual-reset event for the overlapped reads.
        let ev = Handle::valid(unsafe { windows_sys::Win32::System::Threading::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }).ok_or(Fail::Os(win::last_error()))?;
        Ok(RealFile { h, ev })
    }
}

impl SourceFile for RealFile {
    fn read_at(&mut self, offset: u64, buf: &mut [u8], limit: Duration, g: &Guard) -> Result<usize, Fail> {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.Anonymous.Anonymous.Offset = offset as u32;
        ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        ov.hEvent = self.ev.0;
        // SAFETY: our event.
        unsafe { windows_sys::Win32::System::Threading::ResetEvent(self.ev.0) };
        g.begin(limit, false);
        let start = Instant::now();
        // SAFETY: an overlapped read into `buf`; this function does not return while it is
        // pending (every path below waits for it), so `buf` and `ov` outlive it.
        let r = unsafe { ReadFile(self.h.0, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ov) };
        let err = if r == 0 { win::last_error() } else { 0 };
        if r == 0 && err != ERROR_IO_PENDING {
            g.end();
            return if err == ERROR_HANDLE_EOF { Ok(0) } else { Err(Fail::Os(err)) };
        }
        let mut n = 0u32;
        loop {
            let left = limit.saturating_sub(start.elapsed());
            let step = left.min(Duration::from_millis(200)).as_millis().max(1) as u32;
            // SAFETY: the read started above with `ov`.
            if unsafe { GetOverlappedResultEx(self.h.0, &ov, &mut n, step, 0) } != 0 {
                g.end();
                return Ok(n as usize);
            }
            let e = win::last_error();
            if e == ERROR_HANDLE_EOF {
                g.end();
                return Ok(0);
            }
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                g.end();
                return Err(Fail::Os(e));
            }
            if start.elapsed() >= limit {
                break;
            }
        }
        // Past its time: cancel, then wait for the cancel however long Windows takes.
        // SAFETY: cancels our own read on our handle.
        unsafe { CancelIoEx(self.h.0, &ov) };
        g.mark_cancelled();
        loop {
            // SAFETY: as above.
            if unsafe { GetOverlappedResultEx(self.h.0, &ov, &mut n, 1000, 0) } != 0 {
                // It completed after all, just as it was cancelled: the bytes are good.
                g.end();
                return Ok(n as usize);
            }
            let e = win::last_error();
            if e == WAIT_TIMEOUT || e == WAIT_IO_COMPLETION || e == ERROR_IO_INCOMPLETE {
                continue;
            }
            g.end();
            return if e == ERROR_HANDLE_EOF { Ok(0) } else { Err(Fail::Timeout) };
        }
    }

    fn now(&self) -> Option<(u64, u64)> {
        win::handle_basics(&self.h).map(|(size, _, _, mtime, _)| (size, mtime))
    }
}

// ---------- links (junctions, symlinks, mount points) ----------

/// A name-surrogate reparse point inside the source: a junction, a symlink, a volume mount point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Where it points, for people (`D:\Dokumenter`); empty when that could not be read.
    pub target: Vec<u16>,
    /// It points inside the source itself (`My Documents` → `Documents`): what it points at is
    /// copied at its own place, so the link says nothing.
    pub inside: bool,
    /// Followed: a profile's own folder redirected elsewhere on the source's disk (it is copied
    /// from there, under the profile folder's name).
    pub follow: bool,
}

/// What a reparse point's data says: (tag, print name, substitute name).
pub fn parse_reparse(b: &[u8]) -> Option<(u32, Vec<u16>, Vec<u16>)> {
    const MOUNT_POINT: u32 = 0xA000_0003;
    const SYMLINK: u32 = 0xA000_000C;
    let u16_at = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize);
    let tag = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    let data_len = u16_at(4)?;
    let base = match tag {
        MOUNT_POINT => 16,
        SYMLINK => 20,
        _ => return None,
    };
    if 8 + data_len > b.len() || base > 8 + data_len {
        return None;
    }
    let (so, sl, po, pl) = (u16_at(8)?, u16_at(10)?, u16_at(12)?, u16_at(14)?);
    let name = |o: usize, l: usize| -> Option<Vec<u16>> {
        let s = b.get(base + o..base + o + l)?;
        if base + o + l > 8 + data_len {
            return None;
        }
        Some(s.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
    };
    Some((tag, name(po, pl)?, name(so, sl)?))
}

/// A link's target as people read it: its print name, or its substitute name without the NT
/// prefix (`\??\D:\x` → `D:\x`, `\??\UNC\s\x` → `\\s\x`).
pub fn shown_target(print: &[u16], subst: &[u16]) -> Vec<u16> {
    if !print.is_empty() {
        return print.to_vec();
    }
    let unc = win::w(r"\??\UNC\");
    if subst.len() > unc.len() && ascii_eq(&subst[..unc.len()], &unc) {
        let mut v = win::w(r"\\");
        v.extend_from_slice(&subst[unc.len()..]);
        return v;
    }
    let pre = win::w(r"\??\");
    if subst.starts_with(&pre) { subst[pre.len()..].to_vec() } else { subst.to_vec() }
}

/// The same units, ASCII letters in either case.
fn ascii_eq(a: &[u16], b: &[u16]) -> bool {
    let low = |c: u16| if (b'A' as u16..=b'Z' as u16).contains(&c) { c + 32 } else { c };
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| low(x) == low(y))
}

/// How the drive letters in a link's target are read (FS6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Letters {
    /// The source is on the running Windows' own volume: its links were made on this PC, so
    /// their letters are this PC's (the mount manager answers).
    ThisPc,
    /// The source is any other volume (the usual case: the customer's disk slaved on the bench):
    /// a letter in a link names a drive of the PC the link was made on, which this PC's letters
    /// say nothing about (the slaved Windows partition may well be `D:` here). When the source's
    /// volume (`windows`, `\\?\Volume{…}\`) holds a Windows install (`Windows` and `Users` at its
    /// root), `X:\Users\…` and `X:\ProgramData\…` are its own folders and are read there; any
    /// other letter is unknown: the link is listed with where it points, never silent.
    Customer { windows: Option<Vec<u16>> },
}

/// A link's own target as a local path in GUID form (`\??\D:\x` → `\\?\Volume{…}\x`;
/// `\??\Volume{…}\x` as it is), from its substitute name alone. None for anything else: a share
/// (`\??\UNC\…`), a relative symlink, a letter that is no local disk's (a mapped or subst
/// drive), a letter of another PC (`letters`, FS6). `volume_of` answers for a drive letter from
/// the mount manager: nothing on a disk or on the network is opened to decide (R-RESCUE-4).
pub fn local_target(subst: &[u16], letters: &Letters, volume_of: &dyn Fn(u16) -> Option<Vec<u16>>) -> Option<Vec<u16>> {
    let pre = win::w(r"\??\");
    let rest = subst.strip_prefix(pre.as_slice())?;
    let vol = win::w("Volume{");
    if rest.len() >= vol.len() && ascii_eq(&rest[..vol.len()], &vol) {
        let mut v = win::w(r"\\?\");
        v.extend_from_slice(rest);
        crate::identity::guid_prefix(&v)?;
        return Some(v);
    }
    let letter = *rest.first()?;
    let is_drive = letter < 128 && (letter as u8).is_ascii_alphabetic() && rest.get(1) == Some(&(b':' as u16)) && (rest.len() == 2 || rest[2] == win::BACKSLASH);
    if !is_drive {
        return None;
    }
    let mut v = match letters {
        Letters::ThisPc => volume_of(letter)?,
        Letters::Customer { windows } => {
            // Only the source's own Windows folders are known by name on another PC's disk.
            let tail = rest.get(3..).unwrap_or(&[]);
            let first = tail.split(|&c| c == win::BACKSLASH).next().unwrap_or(&[]);
            if !(ascii_eq(first, &win::w("Users")) || ascii_eq(first, &win::w("ProgramData"))) {
                return None;
            }
            windows.clone()?
        }
    };
    crate::identity::guid_prefix(&v)?;
    if rest.len() > 3 {
        v.extend_from_slice(&rest[3..]);
    }
    Some(v)
}

/// FS6: how the source's link letters are read, from where it is (`root_final`, GUID form).
/// Asks the mount manager for the running Windows' volume, and only on another volume whether
/// its root holds `Windows` and `Users` (two attribute reads of the source itself; no link
/// target is opened).
pub fn letters_for(root_final: &[u16]) -> Letters {
    let Some(src) = crate::identity::guid_prefix(root_final) else { return Letters::Customer { windows: None } };
    let system = crate::host::windows_dir(false).and_then(|w| {
        use std::os::windows::ffi::OsStrExt;
        let u: Vec<u16> = w.as_os_str().encode_wide().collect();
        (u.get(1) == Some(&(b':' as u16))).then(|| u[0]).and_then(drive_volume)
    });
    if system.is_some_and(|s| ascii_eq(&s, &src)) {
        return Letters::ThisPc;
    }
    let holds = |name: &str| {
        let p = win::z(&win::join(&src, &win::w(name)));
        // SAFETY: a NUL-terminated path; attributes only.
        let a = unsafe { GetFileAttributesW(p.as_ptr()) };
        a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_DIRECTORY != 0
    };
    Letters::Customer { windows: (holds("Windows") && holds("Users")).then_some(src) }
}

/// A local drive's volume GUID path (`\\?\Volume{…}\`); None for a letter that is not a local
/// fixed or removable disk (a mapped share, a subst, nothing).
fn drive_volume(letter: u16) -> Option<Vec<u16>> {
    let root = win::z(&[letter, b':' as u16, win::BACKSLASH]);
    // SAFETY: a NUL-terminated root; the drive's type from the mount manager.
    let t = unsafe { GetDriveTypeW(root.as_ptr()) };
    if t != 2 && t != 3 {
        return None; // DRIVE_REMOVABLE, DRIVE_FIXED only
    }
    let mut g = [0u16; 64];
    // SAFETY: a buffer of 64 units for the GUID path.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), g.as_mut_ptr(), g.len() as u32) } == 0 {
        return None;
    }
    Some(g[..g.iter().position(|&c| c == 0).unwrap_or(0)].to_vec())
}

/// What the walk does with a link, from its reparse data alone (pure: the tests hand in the
/// volumes and disks). Inside the source: by the link's own target (`My Documents` →
/// `Documents`, even when `Documents` itself leads elsewhere: that one is the link that counts).
/// Followed: a profile's own folder whose own target is local, outside the source, on the
/// source's disk(s), when the opener can follow at all. Anything else is listed, never opened.
#[allow(clippy::too_many_arguments)]
pub fn decide_link(print: &[u16], subst: &[u16], root_final: &[u16], profile_folder: bool, follows: bool, letters: &Letters, volume_of: &dyn Fn(u16) -> Option<Vec<u16>>, disks_of: &dyn Fn(&[u16]) -> Option<Vec<u32>>) -> Link {
    let target = shown_target(print, subst);
    let Some(own) = local_target(subst, letters, volume_of) else { return Link { target, inside: false, follow: false } };
    let inside = !root_final.is_empty() && crate::identity::inside(&own, root_final);
    if inside || !profile_folder || !follows {
        return Link { target, inside, follow: false };
    }
    let disks = |p: &[u16]| crate::identity::guid_prefix(p).and_then(|g| disks_of(&g)).filter(|d| !d.is_empty());
    let follow = match (disks(&own), disks(root_final)) {
        (Some(t), Some(s)) => t.iter().all(|d| s.contains(d)),
        _ => false,
    };
    Link { target, inside, follow: follow && target_may_follow(&own, root_final) }
}

/// Whether the window follows a profile folder's link to its own target (a local GUID path): not
/// when that target HOLDS THE SOURCE (the source itself, the profile, its parent, `Users`, the
/// source volume's root: everything would be copied again under the link's name). Anything else
/// the walk follows as it always did: another volume's root on the same disk (a data partition),
/// `Users\Public`, another or an old profile's folder. The command line's `may_follow` keeps its
/// stricter rule on top of this one.
pub fn target_may_follow(own: &[u16], root: &[u16]) -> bool {
    !crate::identity::inside(root, own)
}

/// What the entry at a path says of itself as a link.
enum LinkData {
    /// Not a reparse point (or one that holds data: a file like any other).
    NotLink,
    /// A link whose data could not be read.
    Unreadable,
    /// Its print name and substitute name.
    Link(Vec<u16>, Vec<u16>),
}

/// The reparse data of the link at `path`: the link itself is opened (attributes only,
/// `FILE_FLAG_OPEN_REPARSE_POINT`, synchronous so the watchdog can cancel it) and asked with
/// `FSCTL_GET_REPARSE_POINT`; what it points at is never opened.
fn read_link(path: &[u16]) -> LinkData {
    let p = win::z(path);
    // SAFETY: a NUL-terminated path; attributes only, the link itself, sharing everything.
    let Some(h) = Handle::valid(unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, SHARE_ALL, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) }) else { return LinkData::Unreadable };
    read_link_handle(&h)
}

/// The reparse data of a link opened as itself (`FSCTL_GET_REPARSE_POINT` on its handle).
fn read_link_handle(h: &Handle) -> LinkData {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
    if win::handle_basics(h).is_some_and(|b| b.4 & FILE_ATTRIBUTE_REPARSE_POINT == 0) {
        return LinkData::NotLink;
    }
    let mut buf = vec![0u64; 16 * 1024 / 8];
    let mut got = 0u32;
    // SAFETY: a read-only query into our 8-aligned buffer on our own handle.
    let ok = unsafe { DeviceIoControl(h.0, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
    if !ok {
        return LinkData::Unreadable;
    }
    // SAFETY: the bytes the call wrote.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, got as usize) };
    let tag = bytes.get(0..4).map_or(0, |t| u32::from_le_bytes([t[0], t[1], t[2], t[3]]));
    if tag & 0x2000_0000 == 0 {
        return LinkData::NotLink;
    }
    match parse_reparse(bytes) {
        Some((_, print, subst)) => LinkData::Link(print, subst),
        None => LinkData::Unreadable,
    }
}

/// Opens a followed link's folder by its own local path: read-only folder access, the thing at
/// that path itself (a link there is opened as the link, never followed on).
pub fn create_target(target: &[u16]) -> Result<Handle, u32> {
    let p = win::z(target);
    // SAFETY: a NUL-terminated path; read-only folder access; the handle is owned below.
    let h = unsafe { CreateFileW(p.as_ptr(), FOLDER_ACCESS, SHARE_ALL, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    Handle::valid(h).ok_or_else(win::last_error)
}

// ---------- faults, for the tests ----------

#[derive(Clone, Debug)]
pub enum Fault {
    /// Any read touching `[at, at + len)` fails with `code` (a bad area).
    Bad { at: u64, len: u64, code: u32 },
    /// A read touching `at` never returns until cancelled; the cancel then takes `cancel`.
    Stall { at: u64, cancel: Duration },
    /// Every read of this file takes this long (or never, past its limit).
    Slow(Duration),
    /// Opening it hangs until the watchdog cancels it.
    OpenHang,
    /// Opening it fails with this code.
    OpenFail(u32),
    /// Listing this folder fails with `code` the first `times` times.
    ListFail { code: u32, times: u32 },
    /// The disk vanishes when a read reaches `at` (every operation then fails as unplugged
    /// until `Faulty::back`).
    Vanish { at: u64 },
    /// Listings show this entry with these attributes added (an online-only placeholder, an
    /// EFS file, a cloud folder: states a test cannot make without touching the system).
    Attr(u32),
    /// Listings show this entry under this name instead (a damaged index's `..`, a name with a
    /// `:` or a NUL: names a test cannot make on NTFS).
    Name(Vec<u16>),
    /// Listings show this entry with this file id (a damaged index whose folder has the id of
    /// one it is in).
    Id(u64),
    /// After this many reads of one open, the file says it was written to (its last-write time
    /// moves): a file changing under the copy, without writing to the source.
    ChangedAfter(u32),
    /// Its opens cannot say their size and last-write time (`now` answers None).
    Untimed,
    /// (On "", the root.) Asking the root again hangs until the watchdog cancels it.
    RootHang,
}

/// A source with faults injected by path (relative, exact units).
pub struct Faulty {
    inner: Arc<dyn Source>,
    st: Arc<FaultState>,
}

/// What a `Faulty` and the files it opened share.
pub struct FaultState {
    rules: Mutex<Vec<(Vec<u16>, Fault)>>,
    gone: AtomicBool,
    /// Reads in flight now, and the most ever at once (one reader: never more than 1).
    pub in_flight: AtomicU64,
    pub max_in_flight: AtomicU64,
    /// Every read: (path, offset, length), in order.
    pub reads: Mutex<Vec<(Vec<u16>, u64, usize)>>,
    /// Listings that failed so far, by path.
    list_fails: Mutex<Vec<(Vec<u16>, u32)>>,
}

impl std::ops::Deref for Faulty {
    type Target = FaultState;
    fn deref(&self) -> &FaultState {
        &self.st
    }
}

impl Faulty {
    pub fn new(inner: Arc<dyn Source>) -> Arc<Faulty> {
        let st = FaultState { rules: Mutex::new(Vec::new()), gone: AtomicBool::new(false), in_flight: AtomicU64::new(0), max_in_flight: AtomicU64::new(0), reads: Mutex::new(Vec::new()), list_fails: Mutex::new(Vec::new()) };
        Arc::new(Faulty { inner, st: Arc::new(st) })
    }
}

impl FaultState {

    pub fn add(&self, rel: &str, f: Fault) {
        self.rules.lock().unwrap().push((win::w(rel), f));
    }

    pub fn clear(&self) {
        self.rules.lock().unwrap().clear();
    }

    /// The disk is plugged in again.
    pub fn back(&self) {
        self.gone.store(false, Ordering::SeqCst);
        self.rules.lock().unwrap().retain(|(_, f)| !matches!(f, Fault::Vanish { .. }));
    }

    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }

    fn faults(&self, rel: &[u16]) -> Vec<Fault> {
        self.rules.lock().unwrap().iter().filter(|(p, _)| p == rel).map(|(_, f)| f.clone()).collect()
    }

}

fn unplugged() -> Fail {
    Fail::Os(ERROR_DEVICE_NOT_CONNECTED)
}

/// Sleep until `limit` passes or the watchdog asks (a fake's way of not answering).
fn hang(limit: Duration, g: &Guard, watchdog: bool) {
    let t0 = Instant::now();
    loop {
        if (watchdog && g.asked()) || (!watchdog && t0.elapsed() >= limit) {
            return;
        }
        // Safety valve: a test whose watchdog is missing ends in time anyway.
        if t0.elapsed() > limit + Duration::from_secs(20) {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

impl Source for Faulty {
    fn list(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        if self.is_gone() {
            return Err(unplugged());
        }
        for f in self.faults(rel) {
            if let Fault::ListFail { code, times } = f {
                let mut fails = self.list_fails.lock().unwrap();
                let n = fails.iter().filter(|(p, _)| p == rel).count() as u32;
                if n < times {
                    fails.push((rel.to_vec(), code));
                    return Err(Fail::Os(code));
                }
            }
        }
        let mut list = self.inner.list(rel, limit, g)?;
        let rules = self.rules.lock().unwrap();
        for e in list.iter_mut() {
            let path = win::join(rel, &e.name);
            for (p, f) in rules.iter() {
                if let Fault::Attr(a) = f
                    && *p == path
                {
                    e.attrs |= a;
                }
            }
            for (p, f) in rules.iter() {
                match f {
                    Fault::Name(n) if *p == path => e.name = n.clone(),
                    Fault::Id(id) if *p == path => e.file_id = *id,
                    _ => {}
                }
            }
        }
        Ok(list)
    }

    fn open(&self, rel: &[u16], data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn SourceFile>, Fail> {
        if self.is_gone() {
            return Err(unplugged());
        }
        for f in self.faults(rel) {
            match f {
                Fault::OpenFail(c) => return Err(Fail::Os(c)),
                Fault::OpenHang => {
                    g.begin(limit, true);
                    hang(limit, g, true);
                    g.end();
                    return Err(Fail::Timeout);
                }
                _ => {}
            }
        }
        let inner = self.inner.open(rel, data_reparse, limit, g)?;
        Ok(Box::new(FaultyFile { inner, rel: rel.to_vec(), src: self.st.clone(), reads: 0 }))
    }

    fn sectors(&self) -> (u32, u32) {
        self.inner.sectors()
    }

    fn touch(&self) {
        self.inner.touch();
    }

    fn hold(&self) -> Hold {
        self.inner.hold()
    }

    fn layout_known(&self, profiles: &[Vec<u16>]) {
        self.inner.layout_known(profiles);
    }

    fn link(&self, rel: &[u16], profile_folder: bool, limit: Duration, g: &Guard) -> Option<Link> {
        if self.is_gone() { None } else { self.inner.link(rel, profile_folder, limit, g) }
    }

    fn list_link(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        if self.is_gone() {
            return Err(unplugged());
        }
        self.inner.list_link(rel, limit, g)
    }

    fn root_answers(&self, g: &Guard) -> Answer {
        if self.faults(&[]).iter().any(|f| matches!(f, Fault::RootHang)) {
            let limit = Duration::from_millis(300);
            g.begin(limit, true);
            hang(limit, g, true);
            let asked = g.asked();
            g.end();
            return if asked { Answer::Gone(ERROR_OPERATION_ABORTED) } else { Answer::Same };
        }
        if self.is_gone() { Answer::Gone(ERROR_DEVICE_NOT_CONNECTED) } else { self.inner.root_answers(g) }
    }
}

struct FaultyFile {
    inner: Box<dyn SourceFile>,
    rel: Vec<u16>,
    src: Arc<FaultState>,
    /// Reads through this open so far.
    reads: u32,
}

impl SourceFile for FaultyFile {
    fn read_at(&mut self, offset: u64, buf: &mut [u8], limit: Duration, g: &Guard) -> Result<usize, Fail> {
        self.reads += 1;
        let src = &*self.src;
        let now = src.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        src.max_in_flight.fetch_max(now, Ordering::SeqCst);
        src.reads.lock().unwrap().push((self.rel.clone(), offset, buf.len()));
        let r = (|| {
            if src.is_gone() {
                return Err(unplugged());
            }
            let end = offset + buf.len() as u64;
            for f in src.faults(&self.rel) {
                match f {
                    Fault::Bad { at, len, code } if offset < at + len && at < end => return Err(Fail::Os(code)),
                    Fault::Stall { at, cancel } if offset <= at && at < end => {
                        g.begin(limit, false);
                        hang(limit, g, false);
                        g.mark_cancelled();
                        std::thread::sleep(cancel);
                        g.end();
                        return Err(Fail::Timeout);
                    }
                    Fault::Slow(d) => {
                        g.begin(limit, false);
                        if d >= limit {
                            hang(limit, g, false);
                            g.mark_cancelled();
                            g.end();
                            return Err(Fail::Timeout);
                        }
                        std::thread::sleep(d);
                        g.end();
                    }
                    Fault::Vanish { at } if offset <= at && at < end => {
                        src.gone.store(true, Ordering::SeqCst);
                        return Err(unplugged());
                    }
                    _ => {}
                }
            }
            self.inner.read_at(offset, buf, limit, g)
        })();
        src.in_flight.fetch_sub(1, Ordering::SeqCst);
        r
    }

    fn now(&self) -> Option<(u64, u64)> {
        if self.src.faults(&self.rel).iter().any(|f| matches!(f, Fault::Untimed)) {
            return None;
        }
        let changed = self.src.faults(&self.rel).iter().any(|f| matches!(f, Fault::ChangedAfter(n) if self.reads >= *n));
        self.inner.now().map(|(size, mtime)| if changed { (size, mtime + 1) } else { (size, mtime) })
    }
}

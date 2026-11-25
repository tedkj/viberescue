//! The command line, for scripts and AI agents: `VibeRescue-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/viberescue-cli.rs hands over here). The window's own argument parser is `cli.rs`; this
//! module is the companion's (family rule F5). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, elevation, release-list check or prefs write, and no network.
//!
//! This round only reads: `sources` (the volumes and the user profiles on them, as the window's
//! first screen lists them, `profiles::volumes` and `profiles::profiles`), `check` (a planned
//! rescue judged before anything is copied: is the source readable by this account, how much is
//! there, does it fit, may the destination take it) and `jobs` (the window's saved rescue jobs,
//! read read-only). Starting, stopping and resuming a rescue write a customer's data: they stay in
//! the window until the file-writers round.
//!
//! The source is a stranger's disk that may be failing, so every read of it is patient and
//! bounded. `check` takes a lock per source disk first (`cli-check-disk<N>.lock` in the app's own
//! data folder, held open with no sharing and deleted when closed: a second check of the same disk
//! is `busy`), reads only what the window reads (its pick-time check, `controller::check_source`,
//! and the walk a Start makes first, `walk::layout` and `walk::walk`: listings only, no file is
//! ever opened, no read is tried twice), on one thread whose every call to the disk carries the
//! watchdog's limit (`Patient`, `Paced`: the source layer's own cancel), all under one deadline
//! (`--max`, then `partial`). It never asks for administrator rights and has no route to the
//! window's elevated helper (`start_helper` answers declined): what this account cannot read is
//! `needs_admin`.
//!
//! Paths: `<source>` and `--to` pass the family's path rule with no share taken at all (`Strict`),
//! then must be on a local fixed or removable volume of the app's own fresh list (a network drive
//! is refused by the drive's type before anything opens it), then are walked step by step from the
//! drive's root, each step found in its parent's listing and never followed (`steps`): a link
//! anywhere on the way is refused, and the engine is handed exactly the path that was walked
//! (`Checked::as_path`). The destination is never created, and refused (a verdict code, never
//! advice) when it is on the Windows volume, in a cloud-synced folder, inside the source or holding
//! it, inside VibeRescue's own folders, or on the source's disk.
//!
//! Private data (F10): profile names are the point of `sources` and are shown; no name of a file or
//! folder from inside a source is ever output (counts and sizes only); disk and volume serials only
//! with `--private`. Outside text (volume labels, profile folder names, job labels) goes into
//! values only, cleaned and capped; a summary holds counts and the caller's own arguments.
//!
//! The window's files are the window's (F16): `jobs` lists its state folder and reads each job's
//! files through the guard's capped reader, never opens a job's lock (whether a window holds a job
//! is told by the lock file's presence, or said to be unknown), and repairs, prunes or renames
//! nothing.

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Probe, Protected};
use crate::controller::SrcFacts;
use crate::identity::{self, Place, Verdict};
use crate::job::{Kind as ItemKind, Why};
use crate::profiles::{Profile, Vol};
use crate::source::{Entry, Fail, Guard, Source};
use crate::state::{Meta, SourceKind, Status};
use crate::walk::{self, Halt};
use crate::win;
use crate::world::World;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeRescue; this is a bug.";
/// `check`'s time limit unless `--max` says otherwise: under the two minutes a caller's command
/// often gets. Sizing a failing disk can take minutes.
const MAX_DEFAULT: &str = "110s";
const MAX_CEILING_MS: u64 = 3_600_000;
/// How long past its deadline `check` waits for its thread to come back (a read Windows does not
/// let go of at once); then it answers with what it has.
const GRACE: Duration = Duration::from_secs(5);
/// How long `sources` waits for the profile listing (each volume's `Users`, every listing with the
/// window's own 10 s limit; a failing disk's thread may hold longer).
pub const PROFILES_WAIT: Duration = Duration::from_secs(60);
/// Names from outside (labels, profile names, job labels), cleaned, at most this long.
const NAME_CAP: usize = 120;
/// A job's state files are read at most this big by `jobs` (the window allows 4 GB and 1 GB: a
/// listing of jobs does not hold that much in memory); larger, its progress is not counted.
const JOB_FILES_CAP: u64 = 256 << 20;
const JOB_LOG_CAP: u64 = 64 << 20;
/// Entries of the state folder looked at, as the window's `state::list` does.
const JOB_SCAN_CAP: usize = 10_000;

// ---------- the command table (what the parser takes and help says) ----------

const KIND_VALUES: &[&str] = &["folder", "profile", "volume"];
const VERDICT_VALUES: &[&str] = &["ok", "needs_admin", "unproven", "refused"];
const WHY_NOT_VALUES: &[&str] = &[
    "needs_admin",
    "dest_missing",
    "dest_not_folder",
    "dest_link",
    "dest_denied",
    "dest_not_answering",
    "dest_unknown",
    "ambiguous_name",
    "own_folder",
    "system_folder",
    "system_volume",
    "cloud_folder",
    "inside_source",
    "holds_source",
    "same_disk",
    "unproven",
];
const WARNING_VALUES: &[&str] = &["source_shaky", "fat32", "short_of_space", "free_unknown", "carries_sign_ins"];
const SIZE_STATE_VALUES: &[&str] = &["counted", "time_limit", "not_readable", "source_gone", "not_reached"];
const STATUS_VALUES: &[&str] = &["unfinished", "stopped", "finished"];
const PROGRESS_STATE_VALUES: &[&str] = &["counted", "ended", "no_records", "damaged", "too_big", "unreadable"];
const DAMAGE_VALUES: &[&str] = &["garbled", "other_id", "unreadable", "too_big", "link", "not_a_file", "device", "link_elsewhere"];
const IN_USE_VALUES: &[&str] = &["no", "unknown"];
const RESUME_BY_VALUES: &[&str] = &["window", "window_admin"];
const NOT_RESUMABLE_VALUES: &[&str] = &["ended", "other_pc", "records", "may_be_open"];
const START_BY_VALUES: &[&str] = &["window", "window_admin", "window_asks"];
/// A path read from a job file is cut at this many characters (`outside_path`).
const PATH_CAP: usize = 1024;

const SOURCES: Cmd = Cmd {
    name: "sources",
    purpose: "The local disks VibeRescue can rescue from and the user profiles found on them, as the window's first screen lists them.",
    options: &[
        core::limit(1, 1000, 100, "How many volumes, and how many profiles, are listed."),
        core::private("Also give each disk's serial number (withheld names it). Profile names are always given: they are how a source is chosen. Nothing from inside a profile is ever listed."),
    ],
    examples: &["sources", "sources --private", "sources --limit 10 --out sources.json"],
    result: "summary (counts only), volumes [ { letter, path (X:\\\\, the source argument for the whole volume), label, file_system, size_bytes, free_bytes, used_bytes, removable, answering (false: it did not say what it is within 10 s, as a failing disk may not: listed by its letter alone, every other field null), windows (it holds the Windows this PC runs), disk_model, disk_serial (with --private) } ], volumes_total, profiles [ { name, path (X:\\\\Users\\\\<name>, the source argument for the profile), letter, readable (false: another user's, which this account may not list: needs administrator rights, needs_admin) } ], profiles_total, profiles_read (false: the profiles did not answer within 60 s; profiles is then empty), more, withheld. Only local fixed and removable disks are listed (no network drive, no optical drive). Labels, models and names are cleaned of invisible characters and cut at 120 characters; path is exact (lossy true beside one that is not valid Unicode).",
    ..Cmd::EMPTY
};

const SOURCE_ARG: Arg = Arg {
    name: "source",
    ty: Type::Path,
    required: true,
    many: false,
    meaning: "What to rescue: a whole volume (X:\\), a user profile (X:\\Users\\<name>, as sources lists it) or any folder, on a local fixed or removable disk sources lists. A drive path only: a share, a device path (\\\\.\\..., \\\\?\\Volume{...}) or a network drive is refused before anything opens it, and so is a path that goes through a link (link_on_path).",
};

const CHECK: Cmd = Cmd {
    name: "check",
    purpose: "Judge a planned rescue without changing or creating anything: can this account read the source, how much is there (counted as the rescue's own walk counts it), does it fit, and may the destination take it.",
    args: &[SOURCE_ARG],
    options: &[
        Opt::value("--to", Type::Path, Def::None, "The destination folder (required): an existing folder on another local disk. Never created. A network drive is refused (network_drive); the Windows volume, a cloud-synced folder, the source itself or anything inside it, VibeRescue's own folders and the source's own disk are refused as verdict codes (why_not)."),
        Opt::value("--max", Type::Duration { min_ms: 1000, max_ms: MAX_CEILING_MS }, Def::Text(MAX_DEFAULT), "The check's time limit. A check still going then stops and answers with what it found: ok false, error.code partial, error.state time_limit, the result kept (exit 1). The default stays under the two minutes a caller's command often gets."),
        core::private("Also give the serial numbers of the source's and the destination's disks (withheld names them)."),
    ],
    examples: &["check E:\\Users\\Ola --to F:\\Rescue", "check E:\\ --to F:\\Rescue --max 5m", "check \"E:\\Old PC\\Photos\" --to F:\\Rescue --private --out check.json"],
    result: "summary (counts, sizes and the caller's own two paths; never a name from the disk), start_by (of start_by_values, or null when refused: window; window_admin, the window reads the source with administrator rights; window_asks, the window asks first whether the two disks differ), verdict (of verdict_values: ok, nothing stands in the way; needs_admin, the source needs administrator rights to read, which this command line never asks for; unproven, Windows cannot tell the two disks apart; refused, see why_not), why_not [ codes of why_not_values ], warnings [ codes of warning_values ], source { path, kind (of kind_values), letter, readable, needs_admin, volume_label, file_system, disk_model, disk_serial (with --private), settings (true: program settings go too, saved passwords and sign-ins included: the copy is as sensitive as the passwords) }, size (null when the source could not be read: { state (of size_state_values), complete, files, bytes, copy_bytes (what the rescue copies: files on this disk, not cloud-only or encrypted ones), online_only, encrypted, caches, online_folders (cloud folders not on this disk, never listed), folders_unread, denied_folders (folders this account may not list: needs_admin, each counted), links (links to places outside the source, not followed), bad_names, profile_links_not_followed (profile folders that are links the rescue's walk would follow and this count does not: see the notes; each is counted in links too), tiers [ { tier, name, files, bytes, copy_bytes } ] (in the rescue's order), cut_tier (the tier the time limit cut, or null), seen_so_far { folders, files, bytes } (what the cut tier's listings showed before the limit; null when nothing was cut) }), destination { path, letter, file_system, free_bytes (measured now), fits (true or false; null while unknown), disk_model, disk_serial (with --private) }, elapsed_ms, max_ms, withheld. Sizes are bytes; labels and models are cleaned and cut at 120 characters.",
    notes: &[
        "It walks the whole source, as the rescue's own first walk does: one listing of every folder in it, nothing else. On a weak disk that is real wear and time (every folder of a whole volume is read once, a busy profile can hold hundreds of thousands): run it once per source, not in a loop, and give --max to bound it. No file is opened, no read is tried twice, cloud placeholders are never opened or listed. Links are never followed, with one exception: a profile's own Desktop, Documents, Downloads, Pictures, Music, Videos, Favorites, Contacts, Links, Saved Games, Searches or 3D Objects that is a link to another folder of the same physical disk is followed, unless that folder is a volume's root, the source itself, inside it or holding it (each such link is counted in profile_links_not_followed). Another check of the same disk waits for nothing: it is refused busy (state checking).",
        "The source's and the destination's paths are walked from the drive's root, each part found in its parent's listing by Windows' own case-blind compare, never followed; a part that two entries answer to is refused (ambiguous_name). Everything after that opens the path made of the names the walk found, never the text given, and checks that what it opened is what the walk listed.",
        "To hold its lock a check makes VibeRescue's own data folder when it is not there yet (on a PC where the window never ran), and only that folder: inside the part of its path that is there, never through a link.",
        "A source that belongs to another user (a profile from another PC's disk) answers verdict needs_admin and exit 0: this command line never asks for administrator rights; VibeRescue's window does, at Start. From an elevated shell the same command reads what that token may read.",
    ],
    values: &[("start_by", START_BY_VALUES), ("verdict", VERDICT_VALUES), ("why_not", WHY_NOT_VALUES), ("warnings", WARNING_VALUES), ("kind", KIND_VALUES), ("state", SIZE_STATE_VALUES)],
    ..Cmd::EMPTY
};

const JOBS: Cmd = Cmd {
    name: "jobs",
    purpose: "The rescue jobs VibeRescue's window has saved on this PC and their state: unfinished (resumable in the window), stopped or finished. Read-only.",
    options: &[
        core::limit(1, 1000, 50, "How many jobs are listed, newest first."),
        core::private("Also give the disks' and volumes' serial numbers kept with each job (withheld names them)."),
    ],
    examples: &["jobs", "jobs --private --limit 5"],
    result: "summary (counts only), jobs [ { id, usable (false: the job's file could not be read as one: damage says why, detail Windows' words or a fixed phrase for why it is no job file, never its text; nothing else is given for it and nothing is repaired), status (of status_values), kind (of kind_values), label (what the window calls the source: a profile's or volume's name, or a folder's), created, ended, this_pc (the job was started on this PC), helper (started with administrator rights: resuming it needs them again; this command line will never resume such a job), settings (program settings, saved passwords included, are part of the copy), source { volume_label, disk_model, disk_serial and volume_serial (with --private) }, destination { display (the job's folder on the destination, as the job file has it: outside text, every control or invisible character written visibly as \\u{...}, cut at 1024 characters), display_escaped, display_cut, unproven (started although the disks could not be told apart), disk_model, disk_serial and volume_serial (with --private) }, records (true: the job's list of every file it walked and its log, the customer's file names, are in VibeRescue's data folder; they go when the job ends, or with the window's Stop or Forget), damaged_records, progress { files_walked, files_done } (an unfinished job's, from its records) or null, progress_state (of progress_state_values), in_use (of in_use_values: no, no window or copy has the job open; unknown, its lock file is there, held by a window or left by a power cut: the lock is never opened to tell), resumable (VibeRescue's window would offer to resume it and nothing may have it open now), not_resumable (of not_resumable_values, or null: ended; other_pc; records, its records are missing or damaged; may_be_open, its lock file is there), resume_by (of resume_by_values, or null: window, or window_admin with one administrator prompt) } ], jobs_total, more, withheld. Times are local RFC 3339 with the offset.",
    values: &[("status", STATUS_VALUES), ("kind", KIND_VALUES), ("progress_state", PROGRESS_STATE_VALUES), ("damage", DAMAGE_VALUES), ("in_use", IN_USE_VALUES), ("not_resumable", NOT_RESUMABLE_VALUES), ("resume_by", RESUME_BY_VALUES)],
    ..Cmd::EMPTY
};

/// VibeRescue's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "viberescue",
    title: "VibeRescue",
    exe: "VibeRescue-cli.exe",
    version: crate::VERSION,
    purpose: "Finds what can be rescued from a failing or foreign disk and judges a planned rescue: the disks and user profiles, whether the source can be read, how much is there, whether it fits and whether the destination may take it. Its command line copies nothing yet: the rescue itself runs in VibeRescue's window.",
    internal: INTERNAL,
    servers: "(VibeRescue's command line takes no share path, only drive letters)",
    commands: &[core::HELP, core::VERSION, SOURCES, CHECK, JOBS],
    states: &["needs_admin", "ambiguous_name", "not_local", "network_drive", "not_answering", "link_on_path", "placeholder", "exe_disk", "exe_disk_unknown", "checking", "lock_failed", "time_limit", PROFILE_OFF_PC],
    notes: &[
        "VibeRescue's command line only reads in this round: sources, check and jobs. A rescue is started, stopped, resumed, ended or forgotten in VibeRescue's window for now; nothing here writes to a source, a destination or the window's jobs.",
        "It never opens a window, a dialog or a UAC prompt, never asks for administrator rights, never changes the window's settings and sends nothing over the network (an --out file put on a mapped network drive is written there): a source or a destination on a network drive is refused by the drive's type before anything opens it, and a share path by its text. VibeRescue's own folders are named without Windows checking them, and a profile kept on a server is never opened: check and jobs then answer profile_off_pc, and an output into those folders is refused (own_folder) by its text alone. Not elevated, it reads what this account may read; another user's profile is needs_admin.",
        "A source may be a failing disk: check holds one lock per disk (a second check of it is busy), reads listings only, each with the window's own time limit and its cancel, never tries a read twice, and stops at --max. sources reads what the window's first screen reads (a disk that does not answer in 10 s is listed by its letter alone).",
        "Profile names are given (they are how a source is chosen); the name of a file or folder from inside a source never is: counts and sizes only. Disk and volume serial numbers only with --private (withheld names what was left out). Labels and names from the disk are cleaned and cut.",
        "The window's saved jobs are read read-only: a job's lock is never opened (in_use says unknown while a lock file is there), a damaged job file is reported usable false and never repaired, and nothing is pruned.",
    ],
    ..core::App::EMPTY
};

// ---------- the services ----------

/// An output file written whole or not at all (path, bytes, may replace, protected folders).
pub type WriteFn = Box<core::Writer>;

/// A folder's listing, with the limit and the reader's guard (`list_folder`; a fake in tests).
pub type ListFn = dyn Fn(&[u16], Duration, &Guard) -> Result<Vec<Entry>, Fail> + Send + Sync;
/// A folder's listing for the step walk (the limit and the guard already set).
pub type StepList<'a> = dyn Fn(&[u16]) -> Result<Vec<Entry>, Fail> + 'a;
/// The physical disks of a volume.
pub type DisksFn = dyn Fn(&[u16]) -> Option<Vec<u32>> + Send + Sync;
/// The profiles on these volumes, None when they did not answer in time.
pub type ProfilesFn = dyn Fn(&[Vol]) -> Option<Vec<Profile>>;

/// What `check` asks of the machine, on its own thread: Send and Sync, the real ones in `main`,
/// fakes in the tests.
pub struct Disk {
    /// The window's volume list (`profiles::volumes`: every local fixed or removable drive, one
    /// that does not answer in 10 s listed silent).
    pub volumes: Box<dyn Fn() -> Vec<Vol> + Send + Sync>,
    /// A drive letter's type (`GetDriveTypeW`: 4 a network drive), from Windows' table of drives:
    /// nothing is opened.
    pub drive_type: Box<dyn Fn(char) -> u32 + Send + Sync>,
    /// The physical disks a volume (`\\?\Volume{…}\`) lies on (`identity::disks_of`), for the lock.
    pub disks_of: Box<DisksFn>,
    /// A folder's listing, for the step-by-step walk of a path (`list_folder`).
    pub list: Box<ListFn>,
    /// The world `controller::check_source` and the walk read through, every call under the guard
    /// and the deadline it is given (`Patient`).
    pub world: Box<dyn Fn(Arc<Guard>, Instant) -> Arc<dyn World> + Send + Sync>,
    /// The volume Windows runs from (`\\?\Volume{…}\`), None when it cannot be told.
    pub windows_volume: Box<dyn Fn() -> Option<Vec<u16>> + Send + Sync>,
    /// The cloud-synced folders of this PC (`cloud_roots`).
    pub cloud_roots: Box<dyn Fn() -> Vec<PathBuf> + Send + Sync>,
    /// What is at a checked path (`cli_guard::probe`).
    pub probe: Box<dyn Fn(&Checked) -> Probe + Send + Sync>,
    /// The time a listing gets (the engine's `Timing::list`).
    pub list_limit: Duration,
}

/// VibeRescue's folders, as the window's `main` decides them.
#[derive(Clone, Debug)]
pub struct Folders {
    /// Every folder that is VibeRescue's own: the profile's (or a dev home's) and a portable copy's
    /// beside the exe. Nothing is written into them but `check`'s own lock files.
    pub own: Vec<PathBuf>,
    /// Where the window keeps its jobs (and where `check` keeps its locks).
    pub state: PathBuf,
}

/// What the commands read from the outside world.
pub struct Services {
    pub disk: Arc<Disk>,
    /// The profiles on these volumes (`profiles::profiles`), None when they did not answer within
    /// `PROFILES_WAIT`.
    pub profiles: Box<ProfilesFn>,
    pub folders: Folders,
    /// This PC (MachineGuid), compared with each job's; never output.
    pub pc: String,
    /// `--out`: the file written whole or not at all (`cli_guard::write_output`).
    pub write: WriteFn,
    /// Whether the token is elevated (`cli_guard::elevation`); None: unreadable.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are protected: unless the token
    /// clearly says it is not elevated.
    pub protect_system: bool,
}

impl Services {
    pub fn real() -> Services {
        let disk = Disk {
            volumes: Box::new(crate::profiles::volumes),
            drive_type: Box::new(drive_type),
            disks_of: Box::new(identity::disks_of),
            list: Box::new(list_folder),
            world: Box::new(|g, deadline| Arc::new(Patient { g, deadline, limit: crate::engine::Timing::real().list }) as Arc<dyn World>),
            windows_volume: Box::new(windows_volume),
            cloud_roots: Box::new(cloud_roots),
            probe: Box::new(guard::probe),
            list_limit: crate::engine::Timing::real().list,
        };
        Services {
            disk: Arc::new(disk),
            profiles: Box::new(|vols: &[Vol]| {
                let vols = vols.to_vec();
                within(PROFILES_WAIT, move || crate::profiles::profiles(&vols, crate::profiles::VOLUME_LIMIT))
            }),
            folders: folders(),
            pc: win::machine_guid(),
            write: Box::new(guard::write_output),
            elevated: guard::elevation(),
            protect_system: guard::elevation() != Some(false),
        }
    }
}

/// No share is taken at all (F13, strict for a file app where a planted path gains nothing): no
/// remembered places, and this logon session's connections are not even asked.
pub struct Strict;

impl Places for Strict {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// VibeRescue's folders as the window's `main` takes them: the profile's (`host::paths_unverified`:
/// named without Windows checking them, so a profile redirected to a share is never contacted to
/// find them; their text is judged where they are used, `protected_with`, `on_this_pc`), or a
/// dev home's in a dev-hooks build with VIBERESCUE_DEV_HOME set; a portable copy's beside the exe
/// (`portable::paths`) is VibeRescue's own too, and holds the jobs when the exe is portable (a
/// `portable` file beside it, or a removable disk), decided without `portable::detect`, which
/// writes a probe file there.
pub fn folders() -> Folders {
    #[allow(unused_mut)]
    let mut p = crate::host::paths_unverified();
    #[allow(unused_mut)]
    let mut dev = false;
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBERESCUE_DEV_HOME").map(PathBuf::from) {
        p = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
        dev = true;
    }
    let mut own = vec![p.config.clone(), p.local_data.clone()];
    let mut state = p.local_data;
    let exe = std::env::current_exe().unwrap_or_default();
    if let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) {
        let q = crate::portable::paths(dir);
        if !dev && (crate::portable::has_marker(dir) || crate::portable::on_removable(&exe)) {
            state = q.local_data.clone();
        }
        own.extend([q.config, q.local_data]);
    }
    Folders { own, state }
}

/// `f` on a thread of its own, waited for at most `wait`; None past it (the thread is left to end
/// by itself: the process ends once the document is out).
fn within<T: Send + 'static>(wait: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(wait).ok()
}

/// A drive letter's type from Windows' table of drives (`GetDriveTypeW`; nothing is opened, no
/// packet is sent for a network drive).
fn drive_type(letter: char) -> u32 {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let root = win::z(&win::w(&format!("{letter}:\\")));
    // SAFETY: a NUL-terminated root.
    unsafe { GetDriveTypeW(root.as_ptr()) }
}

/// A folder's listing by its own handle, the folder itself opened (never followed: it was found
/// in its parent's listing as no link), the open and every read under the guard's limit.
pub fn list_folder(path: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
    g.begin(limit, true);
    let h = crate::source::create(path, true, false);
    let cancelled = g.was_cancelled();
    g.end();
    let h = match h {
        Ok(h) => h,
        Err(_) if cancelled => return Err(Fail::Timeout),
        Err(e) => return Err(Fail::Os(e)),
    };
    crate::source::list_handle(&h, limit, g)
}

/// The volume Windows runs from, in GUID form, from Windows' own folder (never the environment).
fn windows_volume() -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
    let w = crate::host::windows_dir(false)?;
    let u: Vec<u16> = w.as_os_str().encode_wide().collect();
    if u.len() < 2 || u[1] != u16::from(b':') {
        return None;
    }
    let root = win::z(&[u[0], u16::from(b':'), win::BACKSLASH]);
    let mut g = [0u16; 64];
    // SAFETY: a NUL-terminated root and a buffer of 64 units.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), g.as_mut_ptr(), g.len() as u32) } == 0 {
        return None;
    }
    Some(g[..g.iter().position(|&c| c == 0).unwrap_or(0)].to_vec())
}

// ---------- the app's own folders, judged by their text ----------

/// Why a command that needs VibeRescue's own folders did nothing: one of them is not on this PC
/// (this user's profile is kept on a server, also through a drive letter mapped to it), and
/// nothing there is opened.
pub const PROFILE_OFF_PC: &str = "profile_off_pc";

/// Whether one of the app's own folders is on this PC, nothing contacted: its text by the path
/// rule with no server known, then the guard's walk from the drive down (a junction onto a folder
/// of a local drive is judged and passed, nothing followed). Not there at all is on this PC (the
/// window makes it there); every other answer of the walk (a share, a mapped drive, a symbolic
/// link, a junction onto anything else, Windows' own error) is not.
pub fn on_this_pc(p: &Path) -> bool {
    // No server known (`Strict`): one on a share is refused by its text, never contacted; a drive
    // letter mapped to a share passes the text and is refused by the walk (Windows' drive table).
    let Ok(c) = guard::check_path(p, Path::new(""), &Strict) else { return false };
    matches!(guard::walk(&c, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }), Ok(_) | Err(guard::WalkRefusal::Missing { .. }))
}

/// The folders no output may go into (`Protected`), and the app's own folders that are NOT on
/// this PC (`on_this_pc`). `Protected::new` opens the own folders as given when an output is
/// checked, so one not on this PC is left out of it and never contacted; an output inside it is
/// refused by its text alone instead (`off_pc_refusal`), so a session connected to that server
/// cannot replace the window's files through a share spelling. The system folders are the
/// guard's (fetched unverified, one off this PC kept as text).
fn protected_with(own: Vec<PathBuf>, protect_system: bool) -> (Protected, Vec<PathBuf>) {
    let (here, off): (Vec<PathBuf>, Vec<PathBuf>) = own.into_iter().partition(|p| on_this_pc(p));
    (Protected::new(here, protect_system), off)
}

/// What Windows' drive table says a drive letter is (`QueryDosDeviceW` on `X:`: the table of this
/// logon session, read locally; nothing is opened or contacted): its first target, as units.
fn dos_target(letter: u16) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name = [letter, u16::from(b':'), 0];
    let mut buf = vec![0u16; 1024];
    // SAFETY: a NUL-ended device name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(n);
    buf.truncate(end);
    Some(buf)
}

/// A path's text for comparing with a folder off this PC, nothing opened: absolute and verbatim
/// (`cli_guard::verbatim`, text), the verbatim prefix taken off (`\\?\UNC\srv` is `\\srv`), a drive
/// letter that `table` maps to a share written as that share (`\Device\LanmanRedirector\;Z:…\srv\
/// share`, the newer `\Device\Mup\;LanmanRedirector\;Z:…\srv\share`, `\??\UNC\srv\share` for a
/// `subst` onto one) and a `subst` onto a local path followed (at most four times), then lower
/// case with no trailing separator.
fn share_key(p: &Path, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> String {
    use std::os::windows::ffi::OsStrExt;
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let starts = |v: &[u16], pre: &str| v.len() >= pre.len() && String::from_utf16_lossy(&v[..pre.encode_utf16().count()]).eq_ignore_ascii_case(pre);
    let mut v: Vec<u16> = guard::verbatim(p, Path::new("")).as_os_str().encode_wide().collect();
    for _ in 0..4 {
        if starts(&v, r"\\?\UNC\") {
            v = [w(r"\\"), v[8..].to_vec()].concat();
        } else if starts(&v, r"\\?\") {
            v = v[4..].to_vec();
        }
        let letter = v.len() >= 2 && v[1] == u16::from(b':') && v[0] < 128 && (v[0] as u8).is_ascii_alphabetic();
        let Some(target) = letter.then(|| table(v[0])).flatten() else { break };
        let rest = v[2..].to_vec();
        if starts(&target, r"\??\UNC\") {
            v = [w(r"\\"), target[8..].to_vec(), rest].concat();
            break;
        }
        if starts(&target, r"\??\") {
            v = [target[4..].to_vec(), rest].concat();
            continue;
        }
        // A redirector's name for the drive: the share follows its `\;X:<id>` part.
        let t = String::from_utf16_lossy(&target);
        if let Some(at) = t.rfind(r"\;").and_then(|i| t[i + 2..].find('\\').map(|j| i + 2 + j + 1)) {
            v = [w(r"\\"), w(&t[at..]), rest].concat();
        }
        break;
    }
    String::from_utf16_lossy(&v).to_lowercase().trim_end_matches('\\').to_string()
}

/// `path` is one of `folders` or inside one, by text only (`share_key`, whole parts).
fn inside_by_share(path: &Path, folders: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
    let k = share_key(path, table);
    folders.iter().map(|f| share_key(f, table)).any(|f| !f.is_empty() && (k == f || k.strip_prefix(&f).is_some_and(|r| r.starts_with('\\'))))
}

/// The refusal of an output file inside an own folder that is not on this PC (`protected_with`'s
/// second value), by its text alone, in core's shape (`own_folder`), before core runs the command
/// and before anything is opened: `--out` first, then the command's other output files (options,
/// then positionals), as core judges them. A refused `--out` is not written; another refused
/// file's document goes to `--out` when core would write `--out` (its own checks pass), as core
/// does. None: core judges the line as always (a wrong line, a refused text and every other
/// refusal stay core's).
fn off_pc_refusal(args: &[OsString], s: &Services, protected: &Protected, off_pc: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> Option<(String, i32)> {
    let p = core::parse(&APP, args).ok()?;
    let cwd = std::env::current_dir().unwrap_or_default();
    let inside = |v: &std::ffi::OsStr| guard::check_path(Path::new(v), &cwd, &Strict).is_ok_and(|c| inside_by_share(c.as_path(), off_pc, table));
    // Core names a started command by what started it.
    let shown = p.via.map_or(p.name(), |w| w.name);
    let refusal = |option: &str, allowed: &[&str], v: &std::ffi::OsStr| core::render::<()>(&APP, s.elevated, Some(shown), None, Some(&core::file_refusal(&APP, option, allowed, Path::new(v), guard::Refusal::OwnFolder)));
    let opts: Vec<&Opt> = p.command.options.iter().chain(p.via.map_or(&[][..], |w| w.options)).collect();
    let has_out = opts.iter().any(|o| o.name == "--out") || (p.via.is_none() && !p.command.hidden);
    let out = if has_out { p.text("--out") } else { None };
    if let Some(v) = out
        && inside(v)
    {
        return Some((refusal("--out", &[".json"], v), 1));
    }
    let mut files: Vec<(&str, &[&str], &std::ffi::OsStr)> = opts.iter().filter_map(|o| if let (Type::File(a), false) = (o.ty, o.name == "--out") { p.text(o.name).map(|v| (o.name, a, v)) } else { None }).collect();
    files.extend(p.command.args.iter().zip(&p.args).filter_map(|(a, v)| if let Type::File(al) = a.ty { Some((a.name, al, v.as_os_str())) } else { None }));
    let (option, allowed, v) = files.into_iter().find(|f| inside(f.2))?;
    let doc = refusal(option, allowed, v);
    // A started command's `--out` is its run file's place, not this document's: nothing written.
    if let (Some(o), None) = (out, p.via) {
        // As core: `--out` is judged first; a refused `--out` is core's to answer.
        let overwrite = p.given("--overwrite");
        let c = guard::check_path(Path::new(o), &cwd, &Strict).ok()?;
        guard::check_output(&c, &[".json"], overwrite, protected, &*s.disk.probe).ok()?;
        let _ = (s.write)(&c, doc.as_bytes(), overwrite, protected);
    }
    Some((doc, 1))
}

// ---------- the cloud-synced folders ----------

/// The folders a sync client uploads, read from this PC's own records (nothing is opened in
/// them): every OneDrive account's folder and the SharePoint and Teams libraries it syncs
/// (`HKCU\Software\Microsoft\OneDrive\Accounts`, VibeKey's `onedrive_folders`), every sync root
/// Windows' cloud files layer knows (`HKLM\...\Explorer\SyncRootManager\*\UserSyncRoots`: OneDrive,
/// Dropbox, iCloud, Box, Google Drive's mirror), and Dropbox's folders from its own `info.json`.
pub fn cloud_roots() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    let mut out = Vec::new();
    if let Some(accounts) = Key::open(HKEY_CURRENT_USER, r"Software\Microsoft\OneDrive\Accounts") {
        for account in accounts.subkeys() {
            if let Some(k) = accounts.sub(&account) {
                out.extend(k.text("UserFolder").map(PathBuf::from));
                if let Some(tenants) = k.sub(&win::w("Tenants")) {
                    for t in tenants.subkeys() {
                        if let Some(tk) = tenants.sub(&t) {
                            // The value names are the libraries' local folders.
                            out.extend(tk.value_names().into_iter().map(|n| crate::host::path_from_wide(&n)));
                        }
                    }
                }
            }
        }
    }
    if let Some(roots) = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager") {
        for r in roots.subkeys() {
            if let Some(users) = roots.sub(&r).and_then(|k| k.sub(&win::w("UserSyncRoots"))) {
                for name in users.value_names() {
                    out.extend(users.text_units(&name).map(|u| crate::host::path_from_wide(&u)));
                }
            }
        }
    }
    // Named without Windows checking them (`host::known_folder_unverified`), and Dropbox's file
    // read only from one on this PC: a profile kept on a server is never contacted for it.
    for id in [&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData, &windows_sys::Win32::UI::Shell::FOLDERID_RoamingAppData] {
        if let Some(dir) = crate::host::known_folder_unverified(id).filter(|d| on_this_pc(d)) {
            out.extend(dropbox_folders(&dir.join("Dropbox").join("info.json")));
        }
    }
    out.retain(|p| p.is_absolute() && p.as_os_str().len() > 3);
    out
}

/// Dropbox's folders from its `info.json` (`{"personal": {"path": ...}, "business": ...}`), read
/// through the guard's capped reader (64 KiB at most, a regular file only).
fn dropbox_folders(info: &Path) -> Vec<PathBuf> {
    let Ok(c) = guard::check_path(info, Path::new(""), &Strict) else { return Vec::new() };
    let Ok(bytes) = guard::read_capped(&c, 64 * 1024) else { return Vec::new() };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return Vec::new() };
    let Some(o) = v.as_object() else { return Vec::new() };
    o.values().take(16).filter_map(|a| a.get("path").and_then(|p| p.as_str())).map(PathBuf::from).collect()
}

/// A registry key opened for reading, closed on drop.
struct Key(windows_sys::Win32::System::Registry::HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key this process opened, closed once.
        unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

impl Key {
    fn open(root: windows_sys::Win32::System::Registry::HKEY, path: &str) -> Option<Key> {
        Key::open_units(root, &win::w(path))
    }

    fn open_units(root: windows_sys::Win32::System::Registry::HKEY, path: &[u16]) -> Option<Key> {
        use windows_sys::Win32::System::Registry::{KEY_READ, RegOpenKeyExW};
        let mut hk = std::ptr::null_mut();
        let p = win::z(path);
        // SAFETY: open for reading; closed by `Key`.
        (unsafe { RegOpenKeyExW(root, p.as_ptr(), 0, KEY_READ, &mut hk) } == 0).then_some(Key(hk))
    }

    fn sub(&self, name: &[u16]) -> Option<Key> {
        Key::open_units(self.0, name)
    }

    /// Its subkeys' names (at most 256).
    fn subkeys(&self) -> Vec<Vec<u16>> {
        use windows_sys::Win32::System::Registry::RegEnumKeyExW;
        let mut out = Vec::new();
        for i in 0..256u32 {
            let mut name = [0u16; 256];
            let mut n = name.len() as u32;
            // SAFETY: a buffer and its length.
            if unsafe { RegEnumKeyExW(self.0, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
                break;
            }
            out.push(name[..n as usize].to_vec());
        }
        out
    }

    /// Its values' names (at most 256).
    fn value_names(&self) -> Vec<Vec<u16>> {
        use windows_sys::Win32::System::Registry::RegEnumValueW;
        let mut out = Vec::new();
        for i in 0..256u32 {
            let mut name = vec![0u16; 1024];
            let mut n = name.len() as u32;
            // SAFETY: a name buffer and its length; the data is not asked for.
            if unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
                break;
            }
            out.push(name[..n as usize].to_vec());
        }
        out
    }

    /// A REG_SZ value's units (at most 32 767).
    fn text_units(&self, name: &[u16]) -> Option<Vec<u16>> {
        use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegGetValueW};
        let n = win::z(name);
        let mut data = vec![0u16; 32_768];
        let mut size = (data.len() * 2) as u32;
        // SAFETY: a REG_SZ into a buffer of `size` bytes.
        if unsafe { RegGetValueW(self.0, std::ptr::null(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut size) } != 0 {
            return None;
        }
        let units = (size as usize / 2).saturating_sub(1).min(data.len());
        Some(data[..units].to_vec())
    }

    fn text(&self, name: &str) -> Option<std::ffi::OsString> {
        use std::os::windows::ffi::OsStringExt;
        self.text_units(&win::w(name)).map(|u| std::ffi::OsString::from_wide(&u))
    }
}

// ---------- the patient world: every call to a disk under the watchdog and the deadline ----------

/// The time an operation gets: its own limit, never past the deadline (at least 1 ms).
fn capped(limit: Duration, deadline: Instant) -> Duration {
    limit.min(deadline.saturating_duration_since(Instant::now())).max(Duration::from_millis(1))
}

/// The world `controller::check_source` reads through, for the command line: each call to a disk
/// on the reader thread under its guard (bound to that thread, its watchdog running), with the
/// time left to the deadline at most, so a disk that hangs is cancelled as the window's reader
/// cancels it. It has no route to the elevated helper (`start_helper` is declined without any
/// prompt), writes nothing (`dest` is `NoDest`), never asks a share (a destination is local: a
/// network drive was refused before) and never resolves a name.
pub struct Patient {
    pub g: Arc<Guard>,
    pub deadline: Instant,
    pub limit: Duration,
}

impl Patient {
    fn op<R>(&self, f: impl FnOnce() -> R) -> R {
        self.g.begin(capped(self.limit, self.deadline), true);
        let r = f();
        self.g.end();
        r
    }
}

/// The thing at `path` itself, opened without following (attributes only, `OPEN_REPARSE_POINT`):
/// its identity, or `ERROR_STOPPED_ON_SYMLINK` when it is a link (a name surrogate), or Windows'
/// error (access denied for another user's folder, which `identity::locate` then finds through
/// its parent's listing, following nothing).
pub fn itself(path: &[u16]) -> Result<Option<win::Ident>, u32> {
    use windows_sys::Win32::Foundation::ERROR_STOPPED_ON_SYMLINK;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileInformationByHandleEx, OPEN_EXISTING};
    let p = win::z(path);
    // SAFETY: a NUL-terminated path; attributes only, the thing itself; the handle is owned below.
    let h = win::Handle::valid(unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, crate::source::SHARE_ALL, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) }).ok_or_else(win::last_error)?;
    let mut t: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the open handle and a buffer of the size given (9: FileAttributeTagInfo).
    let ok = unsafe { GetFileInformationByHandleEx(h.0, 9, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0;
    if !ok {
        return Err(win::last_error());
    }
    if t.FileAttributes & 0x400 != 0 && t.ReparseTag & 0x2000_0000 != 0 {
        return Err(ERROR_STOPPED_ON_SYMLINK);
    }
    Ok(win::handle_ident(&h))
}

/// An open of the engine's that follows a link at the last step (`identity::local_place`, through
/// `win::open_meta`), made safe: the thing itself is looked at first (`itself`: a link is refused,
/// `THROUGH_LINK`), and what the following open reached must be that same thing (its volume serial
/// and file id), or it is refused the same way. A look this account is refused (access denied)
/// tells nothing of what is there, a link included: it is refused (`NOT_LOOKABLE`, needs_admin)
/// and the following open is never made (A-Rescue-1).
fn unfollowed<T>(path: &[u16], open: impl FnOnce() -> Result<T, String>, ident: impl Fn(&T) -> win::Ident) -> Result<T, String> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_STOPPED_ON_SYMLINK};
    let before = match itself(path) {
        Ok(id) => id,
        Err(ERROR_ACCESS_DENIED) => return Err(NOT_LOOKABLE.into()),
        Err(ERROR_STOPPED_ON_SYMLINK) => return Err(THROUGH_LINK.into()),
        Err(e) => return Err(crate::host::error_text(e)),
    };
    let got = open()?;
    let now = ident(&got);
    if let Some(b) = before
        && b.known()
        && now.known()
        && (b.serial != now.serial || b.id != now.id)
    {
        return Err(THROUGH_LINK.into());
    }
    Ok(got)
}

impl World for Patient {
    fn volumes(&self) -> Vec<Vol> {
        Vec::new()
    }

    fn profiles(&self, _vols: &[Vol]) -> Vec<Profile> {
        Vec::new()
    }

    fn local(&self, path: &[u16]) -> Result<identity::Local, String> {
        self.op(|| unfollowed(path, || identity::local_place(path).map_err(crate::host::error_text), |l| l.ident))
    }

    fn place(&self, path: &[u16]) -> Result<Place, String> {
        if self.is_network(path) {
            return Err("a network folder".into());
        }
        self.op(|| unfollowed(path, || identity::local_place(path).map_err(crate::host::error_text), |l| l.ident)).map(Place::Local)
    }

    fn exe_disks(&self) -> Option<Vec<u32>> {
        self.op(identity::exe_disks)
    }

    fn source(&self, root: &[u16], helper: Option<Arc<Mutex<Option<Arc<crate::helper::Session>>>>>) -> Result<Arc<dyn Source>, u32> {
        if helper.is_some() {
            return Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
        }
        let real = self
            .op(|| unfollowed(root, || crate::source::Real::new(root.to_vec(), None).map_err(crate::host::error_text), |r| r.ident))
            .map_err(|e| if e == NOT_LOOKABLE { windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED } else { windows_sys::Win32::Foundation::ERROR_STOPPED_ON_SYMLINK })?;
        Ok(Arc::new(Paced::new(Arc::new(real), self.g.clone(), self.deadline)))
    }

    fn dest(&self, _root: &[u16]) -> Arc<dyn crate::dest::Dest> {
        Arc::new(NoDest)
    }

    fn timing(&self) -> crate::engine::Timing {
        crate::engine::Timing::real()
    }

    fn start_helper(&self, _root: &[u16], _hwnd: isize, _stop: &std::sync::atomic::AtomicBool) -> crate::helper::Start {
        crate::helper::Start::Declined
    }

    fn disk_info(&self, guid: &[u16]) -> (String, String) {
        self.op(|| {
            let (m, s, _) = crate::profiles::disk_info(guid);
            (m, s)
        })
    }

    fn volume_label(&self, guid: &[u16]) -> String {
        self.op(|| <crate::world::RealWorld as World>::volume_label(&crate::world::RealWorld, guid))
    }

    fn free(&self, path: &[u16]) -> Option<u64> {
        self.op(|| crate::dest::free_space(path))
    }

    fn is_network(&self, path: &[u16]) -> bool {
        let p = win::plain(path);
        if p.len() >= 2 && p[0] == win::BACKSLASH && p[1] == win::BACKSLASH {
            return true;
        }
        p.len() >= 2 && p[1] == u16::from(b':') && char::from_u32(u32::from(p[0])).is_some_and(|c| drive_type(c) == 4)
    }

    fn find_source(&self, _serial: u64, _root_id: &str, _label: &str, _rel: &[u16]) -> Option<(Vec<u16>, Vec<u16>)> {
        None
    }
}

/// The destination of the command line's world: nothing, every call refused. `check` writes
/// nothing anywhere, so there is no route from it to a write on a destination.
pub struct NoDest;

impl crate::dest::Dest for NoDest {
    fn mkdirs(&self, _dir: &[u16]) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn mkdir(&self, _dir: &[u16]) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn create(&self, _path: &[u16], _sparse: bool) -> Result<Box<dyn crate::dest::Part>, u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn open(&self, _path: &[u16]) -> Result<Box<dyn crate::dest::Part>, u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn read_small(&self, _path: &[u16], _cap: usize) -> Result<Vec<u8>, u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn read_range(&self, _path: &[u16], _off: u64, _buf: &mut [u8]) -> Result<usize, u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn cut(&self, _path: &[u16], _len: u64) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn append(&self, _path: &[u16], _line: &[u8]) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn write_small(&self, _path: &[u16], _data: &[u8]) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn delete(&self, _path: &[u16]) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn fs_name(&self) -> String {
        String::new()
    }
    fn sector(&self) -> u32 {
        512
    }
    fn free(&self) -> Option<u64> {
        None
    }
}

/// What the listings of a walk showed so far (for a walk the time limit cut).
#[derive(Default)]
pub struct Seen {
    pub folders: AtomicU64,
    pub files: AtomicU64,
    pub bytes: AtomicU64,
}

/// The source as the command line reads it: every listing and link read with the command line's
/// own guard (bound to the reader thread, its watchdog running; `controller::check_source` hands
/// its source an unbound guard of its own, whose limit nothing would enforce) and at most the time
/// left to the deadline. No file is ever opened (`open` is refused): a walk sizes from listings.
pub struct Paced {
    inner: Arc<dyn Source>,
    g: Arc<Guard>,
    deadline: Instant,
    pub seen: Arc<Seen>,
}

impl Paced {
    pub fn new(inner: Arc<dyn Source>, g: Arc<Guard>, deadline: Instant) -> Paced {
        Paced { inner, g, deadline, seen: Arc::default() }
    }

    fn count(&self, r: &Result<Vec<Entry>, Fail>) {
        if let Ok(list) = r {
            self.seen.folders.fetch_add(1, Ordering::Relaxed);
            for e in list.iter().filter(|e| !e.is_dir() && !e.is_link()) {
                self.seen.files.fetch_add(1, Ordering::Relaxed);
                self.seen.bytes.fetch_add(e.size, Ordering::Relaxed);
            }
        }
    }
}

impl Source for Paced {
    fn list(&self, rel: &[u16], limit: Duration, _g: &Guard) -> Result<Vec<Entry>, Fail> {
        let r = self.inner.list(rel, capped(limit, self.deadline), &self.g);
        self.count(&r);
        r
    }

    fn open(&self, _rel: &[u16], _data_reparse: bool, _limit: Duration, _g: &Guard) -> Result<Box<dyn crate::source::SourceFile>, Fail> {
        Err(Fail::Os(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED))
    }

    fn sectors(&self) -> (u32, u32) {
        self.inner.sectors()
    }

    fn root_answers(&self, _g: &Guard) -> crate::source::Answer {
        self.inner.root_answers(&self.g)
    }

    fn link(&self, rel: &[u16], profile_folder: bool, limit: Duration, _g: &Guard) -> Option<crate::source::Link> {
        self.inner.link(rel, profile_folder, capped(limit, self.deadline), &self.g)
    }

    fn list_link(&self, rel: &[u16], limit: Duration, _g: &Guard) -> Result<Vec<Entry>, Fail> {
        let r = self.inner.list_link(rel, capped(limit, self.deadline), &self.g);
        self.count(&r);
        r
    }
}

// ---------- a path walked step by step ----------

/// Why a path's step-by-step walk stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepFail {
    /// A part is not there (not found in its parent's listing).
    Missing,
    /// A part is a link (junction, symbolic link, mount point): never followed.
    Link,
    /// A part is a cloud folder whose listing is not on this disk: never listed.
    Placeholder,
    /// A part is a file where a folder is needed.
    NotFolder,
    /// A parent may not be listed by this account.
    Denied,
    /// A listing did not answer in time (cancelled).
    Timeout,
    /// Another error (Windows' code): never taken as fine.
    Other(u32),
    /// More than one entry of a folder answers to the part's name without case (`ambiguous_name`):
    /// which one Windows would open is not told by the listing.
    Ambiguous,
}

/// A path walked step by step: each part's entry as its parent listed it, and the path made of
/// those listed names (`\\?\X:\...`): the path the engine is handed, never the caller's text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walked {
    pub entries: Vec<Entry>,
    pub path: Vec<u16>,
}

/// Two names are the same to Windows without case: its own ordinal, case-blind compare
/// (`CompareStringOrdinal`, the operating system's upper-case table), never Rust's Unicode rules.
pub fn same_name(a: &[u16], b: &[u16]) -> bool {
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    let (Ok(la), Ok(lb)) = (i32::try_from(a.len()), i32::try_from(b.len())) else { return false };
    // SAFETY: two buffers with their lengths in units; nothing is kept.
    unsafe { CompareStringOrdinal(a.as_ptr(), la, b.as_ptr(), lb, 1) == CSTR_EQUAL }
}

/// The entries of `path`'s parts, from its drive's root down: each part found in its parent's own
/// listing (`list`), the parent opened as itself, so no link on the way is ever followed, and a
/// link, a cloud placeholder or a file on the way stops the walk. `path` is a checked verbatim
/// drive path (`\\?\X:\...`); its root has no entry (a drive's root is no link). A part is the one
/// entry that answers to its name by Windows' own case-blind compare (`same_name`); when several
/// do (a decoy beside a link, RESCUE-N-1) the walk stops (`Ambiguous`). Any error but "not found"
/// stops it too (`Denied`, `Timeout`, `Other`): a step that cannot be told is never taken as fine.
/// The walked path is built from the listed names.
pub fn steps(path: &[u16], list: &StepList) -> Result<Walked, StepFail> {
    if path.len() < 7 {
        return Err(StepFail::Other(windows_sys::Win32::Foundation::ERROR_BAD_PATHNAME));
    }
    let root = &path[..7];
    let parts: Vec<&[u16]> = path[7..].split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).collect();
    let mut out: Vec<Entry> = Vec::new();
    let mut at = root.to_vec();
    for part in parts {
        let listing = list(&at).map_err(|f| match f {
            Fail::Os(5) => StepFail::Denied,
            Fail::Os(2 | 3) => StepFail::Missing,
            Fail::Timeout => StepFail::Timeout,
            f => StepFail::Other(f.code()),
        })?;
        let hits: Vec<&Entry> = listing.iter().filter(|e| e.name == part || same_name(&e.name, part)).collect();
        let e = match hits.as_slice() {
            [] => return Err(StepFail::Missing),
            [one] => *one,
            _ => return Err(StepFail::Ambiguous),
        };
        if e.is_link() {
            return Err(StepFail::Link);
        }
        if e.is_dir() && e.recall_on_open() {
            return Err(StepFail::Placeholder);
        }
        if !e.is_dir() {
            return Err(StepFail::NotFolder);
        }
        at = win::join(&at, &e.name);
        out.push(e.clone());
    }
    Ok(Walked { entries: out, path: at })
}

/// A folder's entry says it is part of a cloud-synced folder: a cloud placeholder's reparse tag
/// (`IO_REPARSE_TAG_CLOUD*`), or the pinned, unpinned or recall attributes the sync clients set.
pub fn cloud_entry(e: &Entry) -> bool {
    const PINNED: u32 = 0x0008_0000;
    const UNPINNED: u32 = 0x0010_0000;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA: u32 = 0x0040_0000;
    let tag = e.attrs & 0x400 != 0 && e.tag & 0xFFFF_0FFF == 0x9000_001A;
    tag || e.attrs & (PINNED | UNPINNED | RECALL_ON_OPEN | RECALL_ON_DATA) != 0
}

/// `path` (a drive path as text) is one of `roots` or inside one: compared part by part, without
/// case as Windows compares names, never by a string prefix ("OneDrive2" is not inside "OneDrive").
pub fn inside_any(path: &Path, roots: &[PathBuf]) -> bool {
    let norm = |p: &Path| -> Vec<String> {
        let s = p.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
        s.split(['\\', '/']).filter(|c| !c.is_empty()).map(str::to_lowercase).collect()
    };
    let p = norm(path);
    roots.iter().any(|r| {
        let r = norm(r);
        !r.is_empty() && p.len() >= r.len() && p[..r.len()] == r[..]
    })
}

// ---------- the command line, typed ----------

/// A command line that makes sense, as VibeRescue's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    Sources { private: bool },
    Check { source: OsString, to: OsString, max: Duration, private: bool },
    Jobs { private: bool },
    /// help and version, which `cli_core` answers itself.
    Other,
}

/// A parsed line as VibeRescue's own: `check`'s `--to` is required.
pub fn line(p: &core::Parsed) -> Result<Line, Usage> {
    Ok(match p.name() {
        "sources" => Line::Sources { private: p.flag("--private") },
        "jobs" => Line::Jobs { private: p.flag("--private") },
        "check" => {
            let Some(to) = p.text("--to") else {
                return Err(core::usage(&APP, Some(CHECK.name), &format!("check needs --to, the destination folder, for example: {} {}.", APP.exe, CHECK.examples[0]), None));
            };
            Line::Check { source: p.args[0].clone(), to: to.to_os_string(), max: p.duration("--max").unwrap_or(Duration::from_secs(110)), private: p.flag("--private") }
        }
        _ => Line::Other,
    })
}

/// The arguments after the exe's name: the table's parser, then `line`.
pub fn parse(args: &[OsString]) -> Result<Line, Usage> {
    line(&core::parse(&APP, args)?)
}

// ---------- running ----------

/// The whole run with the real stdout (`cli_core::run`: the panic hook first, then the services,
/// then the document printed once) and its exit code back, for `main`.
pub fn run(args: &[OsString], services: impl FnOnce() -> Services) -> i32 {
    let code = core::run(&APP, services, |s| execute(args, s));
    // Live checks only: stay a moment, so a late panic asked for (VIBERESCUE_DEV_PANIC=late)
    // comes while the process lives. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBERESCUE_DEV_PANIC").as_deref() == Ok("late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document a panic answers with (`cli_core::panic_doc`).
pub fn panic_doc(command: Option<&str>, at: Option<String>) -> String {
    core::panic_doc(&APP, command, at)
}

/// The document and the exit code for a command line (`cli_core::execute`): 0 did everything
/// asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], s: &Services) -> (String, i32) {
    let write: &core::Writer = &*s.write;
    let probe = |c: &Checked| (s.disk.probe)(c);
    // The own folders not on this PC are never opened; an output into one is refused by its text.
    let (protected, off_pc) = protected_with(s.folders.own.clone(), s.protect_system);
    if !off_pc.is_empty()
        && let Some(refused) = off_pc_refusal(args, s, &protected, &off_pc, &dos_target)
    {
        return refused;
    }
    // check keeps its locks and jobs reads the window's jobs, both in the jobs folder.
    let state_off_pc = !on_this_pc(&s.folders.state);
    let world = core::World { places: &Strict, probe: &probe, write, protected, elevated: s.elevated, cwd: std::env::current_dir().unwrap_or_default() };
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer. Never in a shipped build.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBERESCUE_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBERESCUE_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBERESCUE_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok(_) => panic!("a panic asked for by VIBERESCUE_DEV_PANIC"),
            Err(_) => {}
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| match l {
        Line::Check { .. } | Line::Jobs { .. } if state_off_pc => Outcome::fail(Failure::refused("VibeRescue's own folder is not on this PC (this user's profile is kept on a server), so nothing was read or written there.", PROFILE_OFF_PC)),
        Line::Sources { private } => sources(private, s, call),
        Line::Check { source, to, max, private } => check(&source, &to, max, private, s, call),
        Line::Jobs { private } => jobs(private, s, call),
        // `cli_core` answers help and version itself.
        Line::Other => Outcome { result: None, error: None },
    })
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

/// Outside text as a value: cleaned of invisible characters and cut (`clean_max`); None for none.
fn name(s: &str) -> J {
    let c = crate::text::clean_max(s, NAME_CAP);
    if c.is_empty() { J::Null } else { J::from(c) }
}

/// A path as text, exactly, with `lossy` beside it when it is not valid Unicode.
fn path_value(units: &[u16]) -> (J, bool) {
    let (s, lossy) = core::lossy(units);
    (J::from(s), lossy)
}

/// The volume that holds the Windows this PC runs: same GUID, case-blind.
fn same_guid(a: &[u16], b: &[u16]) -> bool {
    win::lossy(a).trim_end_matches('\\').eq_ignore_ascii_case(win::lossy(b).trim_end_matches('\\'))
}

// ---------- sources ----------

/// `sources`: the window's volume list and the profiles on it (each list cut at `--limit`).
fn sources(private: bool, s: &Services, call: &Call) -> Outcome<J> {
    let vols = (s.disk.volumes)();
    let windows = (s.disk.windows_volume)();
    let profiles = (s.profiles)(&vols);
    let silent = vols.iter().filter(|v| v.silent).count();
    let rows: Vec<J> = vols
        .iter()
        .map(|v| {
            let mut o = obj! { "letter" => format!("{}:", v.letter), "path" => format!("{}:\\", v.letter) };
            if v.silent {
                for k in ["label", "file_system", "size_bytes", "free_bytes", "used_bytes"] {
                    o.set(k, J::Null);
                }
                o.set("removable", v.removable);
                o.set("answering", false);
                o.set("windows", J::Null);
                o.set("disk_model", J::Null);
                if private {
                    o.set("disk_serial", J::Null);
                }
                return o;
            }
            o.set("label", name(&v.label));
            o.set("file_system", name(&v.fs));
            o.set("size_bytes", v.size);
            o.set("free_bytes", v.free);
            o.set("used_bytes", v.used());
            o.set("removable", v.removable);
            o.set("answering", true);
            o.set("windows", windows.as_ref().map(|w| same_guid(w, &v.guid)));
            o.set("disk_model", name(&v.model));
            if private {
                o.set("disk_serial", name(&v.serial));
            }
            o
        })
        .collect();
    let read = profiles.is_some();
    let profiles = profiles.unwrap_or_default();
    let others = profiles.iter().filter(|p| p.denied).count();
    let prows: Vec<J> = profiles
        .iter()
        .map(|p| {
            let (path, lossy) = path_value(&p.path);
            let mut o = obj! { "name" => name(&win::lossy(&p.name)), "path" => path, "letter" => format!("{}:", p.letter), "readable" => !p.denied };
            if lossy {
                o.set("lossy", true);
            }
            o
        })
        .collect();
    let plural = |n: usize, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
    let mut summary = plural(vols.len(), "volume", "volumes");
    if silent > 0 {
        summary.push_str(&format!(" ({silent} not answering yet)"));
    }
    summary.push_str(&if read { format!(", {} found on them", plural(profiles.len(), "user profile", "user profiles")) } else { ", and the profiles on them did not answer in time".to_string() });
    if others > 0 {
        summary.push_str(&format!(", {others} of them another user's (needs administrator rights to read)"));
    }
    summary.push('.');
    let mut result = J::result(summary, vec![]);
    core::put_list(&mut result, call.parsed(), "volumes", rows);
    core::put_list(&mut result, call.parsed(), "profiles", prows);
    result.set("profiles_read", read);
    result.set("withheld", core::withheld(private, &["volumes.disk_serial"]));
    Outcome::ok(result)
}

// ---------- check ----------

/// One tier's counts, as the window's model counts a walk (`job::Model::add`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TierSize {
    pub tier: u8,
    pub files: u64,
    pub bytes: u64,
    pub copy_bytes: u64,
    pub online_only: u64,
    pub encrypted: u64,
    pub caches: u64,
    pub online_folders: u64,
    pub folders_unread: u64,
    pub denied_folders: u64,
    pub links: u64,
    pub bad_names: u64,
}

impl TierSize {
    /// A walk's items into counts: every file the window counts (on this disk, cloud-only and
    /// encrypted alike), what the rescue copies (files on this disk), and the rest by kind.
    pub fn of(tier: u8, found: &walk::Found) -> TierSize {
        let mut t = TierSize { tier, ..TierSize::default() };
        for (it, first) in found.items.iter().zip(&found.first) {
            if it.kind.is_file() {
                t.files += 1;
                t.bytes += it.size;
            }
            match it.kind {
                ItemKind::File if matches!(first, Some((Why::NameRefused, _))) => t.bad_names += 1,
                ItemKind::File => t.copy_bytes += it.size,
                ItemKind::OnlineOnly => t.online_only += 1,
                ItemKind::Efs => t.encrypted += 1,
                ItemKind::Cache => t.caches += 1,
                ItemKind::OnlineFolder => t.online_folders += 1,
                ItemKind::Folder => {
                    t.folders_unread += 1;
                    if matches!(first, Some((Why::Denied, _))) {
                        t.denied_folders += 1;
                    }
                }
                ItemKind::Link => t.links += 1,
            }
        }
        t
    }

    fn add(&mut self, o: &TierSize) {
        self.files += o.files;
        self.bytes += o.bytes;
        self.copy_bytes += o.copy_bytes;
        self.online_only += o.online_only;
        self.encrypted += o.encrypted;
        self.caches += o.caches;
        self.online_folders += o.online_folders;
        self.folders_unread += o.folders_unread;
        self.denied_folders += o.denied_folders;
        self.links += o.links;
        self.bad_names += o.bad_names;
    }
}

/// The size of a source as its walk found it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub state: &'static str,
    pub tiers: Vec<TierSize>,
    pub cut_tier: Option<u8>,
    /// What the cut tier's listings showed (folders, files, bytes).
    pub seen: Option<(u64, u64, u64)>,
    /// Profile links the rescue's walk would follow and the command line does not (`may_follow`).
    pub links_not_followed: u64,
}

/// The destination as judged.
#[derive(Clone, Debug, Default)]
pub struct DestFacts {
    pub file_system: Option<String>,
    pub free: Option<u64>,
    pub disk: Option<(String, String)>,
    /// Judged as far as it went (false: the time ran out before).
    pub judged: bool,
}

/// What `check` found, filled in by its thread as it goes (a time limit answers with what is
/// there).
#[derive(Clone, Debug, Default)]
pub(crate) struct Gathered {
    /// The check could not go on: why (an error, the result left out).
    pub stop: Option<Failure>,
    pub source_vol: Option<Vol>,
    pub dest_vol: Option<Vol>,
    pub kind: Option<SourceKind>,
    /// A parent on the source's path may not be listed by this account.
    pub denied_on_path: bool,
    pub facts: Option<SrcFacts>,
    pub why_not: Vec<&'static str>,
    pub warnings: Vec<&'static str>,
    pub dest: DestFacts,
    pub size: Option<Size>,
    /// The time limit came before the check was done.
    pub cut: bool,
}

impl Gathered {
    fn refuse(&mut self, code: &'static str) {
        if !self.why_not.contains(&code) {
            self.why_not.push(code);
        }
    }
    fn warn(&mut self, code: &'static str) {
        if !self.warnings.contains(&code) {
            self.warnings.push(code);
        }
    }
}

/// `check <source> --to <dest>`: the texts judged first (the path rule, no share at all), then
/// everything else on one thread under the deadline; the answer from what it found.
fn check(source: &OsStr, to: &OsStr, max: Duration, private: bool, s: &Services, call: &Call) -> Outcome<J> {
    let started = Instant::now();
    let cwd = &call.world.cwd;
    let src = match guard::check_path(Path::new(source), cwd, &Strict) {
        Ok(c) => c,
        Err(r) => return Outcome::fail(core::path_refusal(&APP, "source", Path::new(source), r)),
    };
    let dst = match guard::check_path(Path::new(to), cwd, &Strict) {
        Ok(c) => c,
        Err(r) => return Outcome::fail(core::path_refusal(&APP, "--to", Path::new(to), r)),
    };
    let deadline = started + max;
    let shared: Arc<Mutex<Gathered>> = Arc::default();
    let (disk, folders, protected) = (s.disk.clone(), s.folders.clone(), call.world.protected.clone());
    let (src2, dst2, shared2) = (src.clone(), dst.clone(), shared.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("check".into()).spawn(move || {
        gather(&disk, &folders, &protected, &src2, &dst2, deadline, &shared2);
        let _ = tx.send(());
    });
    // Its thread comes back by itself soon after the deadline (each call to the disk is cancelled
    // there); one Windows does not let go of is left behind, and the answer is what it found.
    let finished = spawned.is_ok() && rx.recv_timeout(deadline.saturating_duration_since(Instant::now()) + GRACE).is_ok();
    if spawned.is_err() {
        return Outcome::fail(Failure::new("io", "The check could not start its reader, so nothing was read."));
    }
    let g = shared.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let cut = g.stop.is_none() && (g.cut || !finished);
    answer(&g, &src, &dst, private, started.elapsed(), max, cut, (source, to))
}

/// Put a step of `gather` into the shared answer.
fn put(shared: &Mutex<Gathered>, f: impl FnOnce(&mut Gathered)) {
    let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g);
}

/// The lock files of one live check per disk: in VibeRescue's data folder, held with no sharing
/// and deleted when closed (a killed check lets go by itself). Another holder: `busy`.
pub struct DiskLock {
    _files: Vec<guard::Lock>,
}

/// The lock names for the disks a volume lies on (`cli-check-disk<N>.lock`), or for the volume
/// itself when its disks cannot be told (its GUID's hex: an id Windows gives this volume on this
/// PC, never a serial).
pub fn lock_names(disks: Option<&[u32]>, guid: &[u16]) -> Vec<String> {
    match disks {
        Some(d) if !d.is_empty() => d.iter().map(|n| format!("cli-check-disk{n}.lock")).collect(),
        _ => {
            let g = win::lossy(guid);
            let inner: String = g.split(['{', '}']).nth(1).unwrap_or("").chars().filter(|c| c.is_ascii_hexdigit() || *c == '-').collect();
            vec![if inner.is_empty() { "cli-check-volume.lock".to_string() } else { format!("cli-check-volume-{}.lock", inner.to_ascii_lowercase()) }]
        }
    }
}

/// Takes every lock of `names` in VibeRescue's own data folder `dir`, or none, through the guard's
/// own-folder rule (`own_folder`, C-Rescue-1): the folder walked from the drive down, each step
/// opened relative to the one above it and never followed (above the data folder a junction onto
/// a local disk is judged by its target, a symbolic link refused; from the data folder down no
/// link at all), the data folder itself made by its parent's handle when it is not there yet (on
/// a PC where the window never ran: only it, never a missing folder above it), and held; each lock
/// file is taken inside it by its handle (`OwnFolder::lock`: opened as itself, a link, folder or
/// hard link refused, then held with no sharing and deleted when closed: a killed check lets go by
/// itself; another holder is `busy`).
// A failure is made at most once a run, so its size (some 180 bytes) costs nothing.
#[allow(clippy::result_large_err)]
pub fn take_locks(dir: &Path, names: &[String]) -> Result<DiskLock, Failure> {
    let failed = |detail: &str| Failure::new("io", "The command line could not keep its lock in VibeRescue's data folder, so the source was not read.").with_state("lock_failed").with_detail(detail.to_string());
    let folder = guard::own_folder(dir, &[], true).map_err(|r| failed(r.word()))?;
    let mut files = Vec::new();
    for n in names {
        match folder.lock(n) {
            Ok(l) => files.push(l),
            Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another VibeRescue command line is checking this disk right now, so it was not read twice.").with_state("checking")),
            Err(guard::AtError::Io(e)) => return Err(failed(&core::os_words(&e))),
            Err(e) => return Err(failed(e.word())),
        }
    }
    Ok(DiskLock { _files: files })
}

/// A checked path's UTF-16 units, exactly (`\\?\X:\...`): what the engine is handed.
fn units(c: &Checked) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    c.as_path().as_os_str().encode_wide().collect()
}

/// The drive letter of a checked drive path (`\\?\X:\...`).
fn letter_of(c: &Checked) -> Option<char> {
    let u = units(c);
    (u.len() >= 6 && u[5] == u16::from(b':')).then(|| char::from_u32(u32::from(u[4])).map(|c| c.to_ascii_uppercase())).flatten()
}

/// The volume a drive letter is in the window's fresh list, or the refusal for one that is not
/// there: a network drive (by its type), a drive that did not answer, any other drive (optical,
/// RAM disk, subst, none).
#[allow(clippy::result_large_err)]
fn listed(vols: &[Vol], letter: Option<char>, drive_type: &dyn Fn(char) -> u32, label: &str, shown: &Path) -> Result<Vol, Failure> {
    let refusal = |sentence: &str, state: &'static str| Failure::refused(sentence.replace("{}", label), state).with_path(shown);
    let Some(l) = letter else { return Err(refusal("The {} path is not on a drive letter VibeRescue lists, so nothing was read.", "not_local")) };
    match vols.iter().find(|v| v.letter == l) {
        Some(v) if v.silent => Err(refusal("The {} path is on a drive that did not answer in time, so nothing was read.", "not_answering")),
        Some(v) => Ok(v.clone()),
        None if drive_type(l) == 4 => Err(refusal("The {} path is on a network drive, which VibeRescue's command line never reads or writes, so nothing was read.", "network_drive")),
        None => Err(refusal("The {} path is not on a local fixed or removable disk VibeRescue lists, so nothing was read.", "not_local")),
    }
}

/// The source's kind as the window's pickers give it: the volume's root is a volume; a folder
/// `Users\<name>` that is a profile (it holds NTUSER.DAT, or is another user's and refuses its
/// listing, as `profiles::profiles` takes it) is a profile; anything else is a folder.
pub(crate) fn kind_of(path: &[u16], facts: &SrcFacts) -> SourceKind {
    if facts.kind == SourceKind::Volume {
        return SourceKind::Volume;
    }
    let rest = if path.len() > 7 { &path[7..] } else { &[][..] };
    let parts: Vec<&[u16]> = rest.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty()).collect();
    let shape = parts.len() == 2 && crate::tiers::users_folder(&[parts[0].to_vec()]).is_some() && crate::tiers::profile_candidate(parts[1]);
    if shape && (facts.denied || facts.settings) { SourceKind::Profile } else { SourceKind::Folder }
}

/// `check_source`'s sentence as a code (the window's own words, pinned by a test).
fn source_refusal(text: &str) -> (&'static str, &'static str) {
    if text.starts_with("This is the disk VibeRescue runs from") {
        ("exe_disk", "The source is on the disk VibeRescue runs from, which is never a source, so nothing more was read.")
    } else if text.starts_with("Cannot prove this is not the disk VibeRescue runs from") {
        ("exe_disk_unknown", "Windows does not say which disk VibeRescue runs from, so the source cannot be told apart from it and nothing more was read.")
    } else if text.contains(THROUGH_LINK) {
        ("link_on_path", "The source path goes through a link (a junction or symbolic link), which is never followed, so nothing more was read.")
    } else if text.contains(NOT_LOOKABLE) {
        ("needs_admin", "The source is something this account may not even look at, so it was not opened and nothing more was read.")
    } else if text.starts_with("A network folder") {
        ("network_drive", "The source path is on a network drive, which VibeRescue's command line never reads, so nothing was read.")
    } else {
        ("not_answering", "The source did not answer, so it could not be checked.")
    }
}

/// Why the source's path walk stopped, as the error (`Denied` is no error: the answer is
/// `needs_admin`, exit 0).
fn source_step_failure(e: StepFail, shown: &Path) -> Failure {
    let (code, sentence): (&'static str, &'static str) = match e {
        StepFail::Missing => return Failure::new("not_found", "There is no folder at the source path.").with_path(shown),
        StepFail::Denied => ("needs_admin", "The source path goes through a folder this account may not list, so nothing more was read."),
        StepFail::Link => ("link_on_path", "The source path goes through a link (a junction or symbolic link), which is never followed, so nothing more was read."),
        StepFail::Placeholder => ("placeholder", "The source path goes through a cloud folder whose contents are not on this disk, which is never listed, so nothing more was read."),
        StepFail::NotFolder => ("not_a_folder", "The source path is a file where a folder is needed, so nothing more was read."),
        StepFail::Timeout => ("not_answering", "The source did not answer in time, so it could not be checked."),
        StepFail::Other(_) => ("unknown_folder", "The source path could not be walked to tell what is there, so nothing more was read."),
        StepFail::Ambiguous => ("ambiguous_name", "More than one folder on the source path answers to the same name without case, so nothing more was read."),
    };
    let f = Failure::refused(sentence, code).with_path(shown);
    match e {
        StepFail::Other(c) => f.with_detail(crate::host::error_text(c)),
        _ => f,
    }
}

/// Everything of `check` that touches a disk, on its own thread: the volume list, the lock, the
/// source's path walked, the window's source check, the destination judged, the walk counted.
/// Each step's answer goes into `shared` as it comes; past the deadline it stops where it is.
fn gather(disk: &Disk, folders: &Folders, protected: &Protected, src: &Checked, dst: &Checked, deadline: Instant, shared: &Mutex<Gathered>) {
    let g = Guard::new();
    g.bind_reader();
    crate::source::watchdog(g.clone());
    gather_on(disk, folders, protected, src, dst, deadline, shared, &g);
    g.done.store(true, Ordering::SeqCst);
}

/// What a `Patient` world's open answers when the path's last part turned out to be a link: the
/// thing itself (opened without following) is a link, or the open that follows reached another
/// file than the thing itself (RESCUE-N-1).
pub const THROUGH_LINK: &str = "it leads through a link";

/// What a `Patient` world's open answers when this account may not even look at the thing itself
/// (its attributes refused): never opened, since only that look tells a link (A-Rescue-1).
pub const NOT_LOOKABLE: &str = "this account may not look at it";

/// The source as the destination is judged against it: its place (the window's facts, or, when a
/// folder on its way may not be listed, its volume and the disks the lock was taken for) and its
/// path as walked (or as given, past a folder that could not be listed).
struct SourceSide {
    local: identity::Local,
    path: Vec<u16>,
    /// The window's facts were read (its final path is the source's own, not its volume's).
    read: bool,
}

#[allow(clippy::too_many_arguments)]
fn gather_on(disk: &Disk, folders: &Folders, protected: &Protected, src: &Checked, dst: &Checked, deadline: Instant, shared: &Mutex<Gathered>, g: &Arc<Guard>) {
    let late = || Instant::now() >= deadline;
    let stop = |f: Failure| put(shared, |x| x.stop = Some(f));
    let cut = || put(shared, |x| x.cut = true);
    // 1. The window's fresh volume list: both drive letters must be in it (nothing else read yet).
    let vols = (disk.volumes)();
    let source_vol = match listed(&vols, letter_of(src), &*disk.drive_type, "source", &src.shown()) {
        Ok(v) => v,
        Err(f) => return stop(f),
    };
    let dest_vol = match listed(&vols, letter_of(dst), &*disk.drive_type, "--to", &dst.shown()) {
        Ok(v) => v,
        Err(f) => return stop(f),
    };
    put(shared, |x| {
        x.source_vol = Some(source_vol.clone());
        x.dest_vol = Some(dest_vol.clone());
    });
    if late() {
        return cut();
    }
    // 2. One live check per source disk.
    let disks = {
        let d = &*disk.disks_of;
        let guid = source_vol.guid.clone();
        g.begin(capped(disk.list_limit, deadline), true);
        let r = d(&guid);
        g.end();
        r
    };
    let _lock = match take_locks(&folders.state, &lock_names(disks.as_deref(), &source_vol.guid)) {
        Ok(l) => l,
        Err(f) => return stop(f),
    };
    // 3. The source's path, step by step from its drive's root, never followed.
    let list = |p: &[u16]| (disk.list)(p, capped(disk.list_limit, deadline), g);
    let src_units = units(src);
    let walked = match steps(&src_units, &list) {
        Ok(w) => Some(w),
        Err(StepFail::Denied) => {
            put(shared, |x| {
                x.denied_on_path = true;
                x.refuse("needs_admin");
            });
            None
        }
        Err(e) => return stop(source_step_failure(e, &src.shown())),
    };
    if late() {
        return cut();
    }
    // 4. The window's own source check, read through the patient world, on the path the walk
    //    found (its listed names), never the caller's text.
    let world = (disk.world)(g.clone(), deadline);
    let volume_side = identity::Local { guid: source_vol.guid.clone(), final_path: source_vol.guid.clone(), ident: win::Ident::default(), disks: disks.clone(), fs: String::new() };
    // Past a folder this account may not list there are no facts: the window's test of the disk
    // VibeRescue runs from is made on the disks the lock was taken for (RESCUE-N-2).
    let no_facts = || -> Option<Failure> {
        crate::controller::not_the_exe_disk(&*world, &volume_side).err().map(|text| {
            let (code, sentence) = source_refusal(&text);
            Failure::refused(sentence, code).with_path(&src.shown()).with_detail(crate::text::clean_max(&text, 300))
        })
    };
    let facts = match &walked {
        None => {
            if let Some(f) = no_facts() {
                return stop(f);
            }
            None
        }
        Some(w) => match crate::controller::check_source(&*world, SourceKind::Folder, &w.path) {
            Ok(mut f) => {
                // The thing the engine reached is the one the walk listed (by its file id).
                let listed_id = w.entries.last().map_or(0, |e| e.file_id);
                let reached = f.local.ident.id64();
                if listed_id != 0 && reached != 0 && listed_id != reached {
                    return stop(source_step_failure(StepFail::Link, &src.shown()));
                }
                let kind = kind_of(&w.path, &f);
                if kind == SourceKind::Profile {
                    // As the window's profile pick: a profile's program settings go too.
                    f.settings = true;
                }
                f.kind = kind;
                put(shared, |x| {
                    x.kind = Some(kind);
                    if f.denied {
                        x.refuse("needs_admin");
                    }
                    if f.shaky.is_some() {
                        x.warn("source_shaky");
                    }
                    if f.settings {
                        x.warn("carries_sign_ins");
                    }
                    x.facts = Some(f.clone());
                });
                Some(f)
            }
            // The source itself refused even a look (A-Rescue-1): never opened, and judged as a
            // source past a folder that cannot be listed (needs_admin, no facts).
            Err(text) if text.contains(NOT_LOOKABLE) => {
                put(shared, |x| {
                    x.denied_on_path = true;
                    x.refuse("needs_admin");
                });
                if let Some(f) = no_facts() {
                    return stop(f);
                }
                None
            }
            Err(text) => {
                let (code, sentence) = source_refusal(&text);
                return stop(Failure::refused(sentence, code).with_path(&src.shown()).with_detail(crate::text::clean_max(&text, 300)));
            }
        },
    };
    if late() {
        return cut();
    }
    // 5. The destination.
    let side = match (&facts, &walked) {
        (Some(f), Some(w)) => SourceSide { local: f.local.clone(), path: w.path.clone(), read: true },
        _ => SourceSide { local: volume_side, path: src_units.clone(), read: false },
    };
    judge_dest(disk, protected, dst, &dest_vol, &side, &world, deadline, shared, g);
    if late() {
        return cut();
    }
    // 6. How much is there: the rescue's own walk, counted. Only a source this account can list.
    let Some(f) = facts.filter(|f| !f.denied && f.shaky.is_none()) else {
        put(shared, |x| x.size = Some(Size { state: "not_readable", ..Size::default() }));
        return;
    };
    let size = size_of(&*world, &f, deadline, disk.list_limit, g);
    put(shared, |x| {
        if size.state == "time_limit" {
            x.cut = true;
        }
        x.size = Some(size);
    });
}

/// The destination judged: its path walked (never followed, never created), then everything else
/// on the path the walk found (its listed names); what it is, whose folder it is, which disk it is
/// on and how much room it has. Each refusal a code.
#[allow(clippy::too_many_arguments)]
fn judge_dest(disk: &Disk, protected: &Protected, dst: &Checked, vol: &Vol, side: &SourceSide, world: &Arc<dyn World>, deadline: Instant, shared: &Mutex<Gathered>, g: &Arc<Guard>) {
    use std::os::windows::ffi::OsStringExt;
    let list = |p: &[u16]| (disk.list)(p, capped(disk.list_limit, deadline), g);
    let refuse_done = |code: &'static str| {
        put(shared, |x| {
            x.refuse(code);
            x.dest.judged = true;
        })
    };
    let walked = match steps(&units(dst), &list) {
        Ok(w) => w,
        Err(e) => {
            return refuse_done(match e {
                StepFail::Missing => "dest_missing",
                StepFail::Link => "dest_link",
                StepFail::Placeholder => "cloud_folder",
                StepFail::NotFolder => "dest_not_folder",
                StepFail::Denied => "dest_denied",
                StepFail::Timeout => "dest_not_answering",
                StepFail::Ambiguous => "ambiguous_name",
                StepFail::Other(_) => "dest_unknown",
            });
        }
    };
    let path = walked.path.clone();
    let as_path = PathBuf::from(OsString::from_wide(&path));
    let Ok(found) = guard::check_path(&as_path, Path::new(""), &Strict) else { return refuse_done("dest_unknown") };
    // Cloud-synced: a folder on the way says so, or the path is in a sync root this PC knows, or
    // the volume is Google Drive's own.
    let roots = (disk.cloud_roots)();
    let cloud = walked.entries.iter().any(cloud_entry) || inside_any(&found.shown(), &roots) || vol.label.trim().eq_ignore_ascii_case("Google Drive");
    if cloud {
        put(shared, |x| x.refuse("cloud_folder"));
    }
    // VibeRescue's own folders (by identity), and Windows' when elevated: the family's rule for an
    // output folder.
    let probe = |c: &Checked| (disk.probe)(c);
    let r = {
        g.begin(capped(disk.list_limit, deadline), true);
        let r = guard::check_output_folder(&found, protected, &probe);
        g.end();
        r
    };
    if let Err(r) = r {
        let code = match r.word() {
            "own_folder" => "own_folder",
            "system_folder" => "system_folder",
            "link_elsewhere" => "dest_link",
            "not_a_folder" => "dest_not_folder",
            "no_folder" => "dest_missing",
            _ => "dest_unknown",
        };
        put(shared, |x| x.refuse(code));
    }
    let place = match world.place(&path) {
        Ok(Place::Local(l)) => l,
        Err(text) if text.contains(THROUGH_LINK) => return refuse_done("dest_link"),
        Err(text) if text.contains(NOT_LOOKABLE) => return refuse_done("dest_denied"),
        Ok(Place::Remote { .. }) | Err(_) => return refuse_done("dest_not_answering"),
    };
    // The folder the engine reached is the one the walk listed (by its file id).
    let listed_id = walked.entries.last().map_or(0, |e| e.file_id);
    if listed_id != 0 && place.ident.id64() != 0 && listed_id != place.ident.id64() {
        return refuse_done("dest_link");
    }
    if (disk.windows_volume)().is_some_and(|w| same_guid(&w, &place.guid)) {
        put(shared, |x| x.refuse("system_volume"));
    }
    // Inside the source or holding it: by the walked paths, and by the final paths where the
    // window's facts give the source's own.
    let inside = identity::inside(&path, &side.path) || (side.read && identity::inside(&place.final_path, &side.local.final_path));
    let holds = identity::inside(&side.path, &path) || (side.read && identity::inside(&side.local.final_path, &place.final_path));
    if inside {
        put(shared, |x| x.refuse("inside_source"));
    } else if holds {
        put(shared, |x| x.refuse("holds_source"));
    }
    // The disks: the window's pair check, on the source's own place or, past a folder that could
    // not be listed, on its volume and disks (RESCUE-N-2).
    match identity::check_pair(&side.local, &Place::Local(place.clone())) {
        Verdict::Refused(_) => put(shared, |x| {
            if !x.why_not.contains(&"inside_source") && !x.why_not.contains(&"holds_source") {
                x.refuse("same_disk");
            }
        }),
        Verdict::Unproven { warnings } => put(shared, |x| {
            x.refuse("unproven");
            if !warnings.is_empty() {
                x.warn("fat32");
            }
        }),
        Verdict::Ok { warnings } => put(shared, |x| {
            if !warnings.is_empty() {
                x.warn("fat32");
            }
        }),
    }
    let disk_id = world.disk_info(&place.guid);
    let free = world.free(&path);
    put(shared, |x| {
        x.dest = DestFacts { file_system: (!place.fs.is_empty()).then(|| place.fs.clone()), free, disk: Some(disk_id), judged: true };
        if free.is_none() {
            x.warn("free_unknown");
        }
    });
}

/// A profile's own folders the command line follows when they are links (the rescue's one kind
/// of followed link, kept to the folders Windows moves: RESCUE-N-3).
pub const FOLLOWED: [&str; 12] = ["Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "Favorites", "Contacts", "Links", "Saved Games", "Searches", "3D Objects"];

/// Whether the command line follows a profile folder's link the rescue's walk would follow: only
/// one of `FOLLOWED` by name, and never to a target that is a volume's root, the source itself, a
/// folder inside it or one that holds it (counted twice, or the whole volume again), nor to the
/// volume's `Users` folder itself (it holds every profile) or anything inside a `Users\<name>`
/// that is not the profile the source itself is in (another person's profile). `own` is the
/// link's own target as a local GUID path (`source::local_target`), `root` the source's.
pub fn may_follow(name: &[u16], own: Option<&[u16]>, root: &[u16]) -> bool {
    let named = FOLLOWED.iter().any(|f| name.len() == f.len() && name.iter().zip(f.bytes()).all(|(&c, b)| c < 128 && (c as u8).eq_ignore_ascii_case(&b)));
    let Some(own) = own else { return false };
    let trim = |v: &[u16]| v.strip_suffix(&[win::BACKSLASH]).unwrap_or(v).to_vec();
    let volume_root = identity::guid_prefix(own).is_some_and(|g| trim(&g) == trim(own));
    let foreign = match profile_part(own) {
        None => false,
        Some((_, false)) => true,
        Some((t, true)) => !profile_part(root).is_some_and(|(s, named)| named && identity::inside(&s, &t) && identity::inside(&t, &s)),
    };
    named && !volume_root && !foreign && !identity::inside(own, root) && !identity::inside(root, own)
}

/// Where a GUID path is under its volume's `Users` folder (Windows' name, any case): that folder's
/// path and false, or `Users\<name>`'s path and true for anything at or inside a profile; None for
/// a path elsewhere on the volume.
fn profile_part(path: &[u16]) -> Option<(Vec<u16>, bool)> {
    let g = identity::guid_prefix(path)?;
    let rest = path.get(g.len()..).unwrap_or(&[]);
    let mut parts = rest.split(|&c| c == win::BACKSLASH).filter(|p| !p.is_empty());
    let first = parts.next()?;
    crate::tiers::users_folder(&[first.to_vec()])?;
    let mut at = win::join(&g, first);
    let named = match parts.next() {
        Some(n) => {
            at = win::join(&at, n);
            true
        }
        None => false,
    };
    Some((at, named))
}

/// A local drive's volume (`\\?\Volume{…}\`), for a link's letter on this PC: a fixed or
/// removable drive only (the source layer's own rule).
fn local_volume(letter: u16) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeNameForVolumeMountPointW};
    let root = win::z(&[letter, u16::from(b':'), win::BACKSLASH]);
    // SAFETY: a NUL-terminated root.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
        return None;
    }
    let mut g = [0u16; 64];
    // SAFETY: a buffer of 64 units for the GUID path.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), g.as_mut_ptr(), g.len() as u32) } == 0 {
        return None;
    }
    Some(g[..g.iter().position(|&c| c == 0).unwrap_or(0)].to_vec())
}

/// A link's own substitute name, from its reparse data: the link itself opened (attributes only,
/// never followed) and asked with `FSCTL_GET_REPARSE_POINT`. None when it cannot be read.
fn link_subst(path: &[u16]) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
    let p = win::z(path);
    // SAFETY: a NUL-terminated path; attributes only, the link itself; the handle is owned below.
    let h = win::Handle::valid(unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, crate::source::SHARE_ALL, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) })?;
    let mut buf = vec![0u64; 16 * 1024 / 8];
    let mut got = 0u32;
    // SAFETY: a read-only query into our 8-aligned buffer on our own handle.
    if unsafe { DeviceIoControl(h.0, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut got, std::ptr::null_mut()) } == 0 {
        return None;
    }
    // SAFETY: the bytes the call wrote.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, got as usize) };
    crate::source::parse_reparse(bytes).map(|(_, _, subst)| subst)
}

/// The source as the command line counts it: the rescue's walk unchanged but for the profile
/// links it follows (`may_follow`); one it does not follow is counted as a link (the walker lists
/// it with where it points) and named once in `refused`.
struct Bounded<'a> {
    inner: &'a dyn Source,
    root: Vec<u16>,
    letters: crate::source::Letters,
    deadline: Instant,
    refused: Mutex<std::collections::HashSet<Vec<u16>>>,
}

impl Source for Bounded<'_> {
    fn list(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        self.inner.list(rel, limit, g)
    }
    fn open(&self, rel: &[u16], data_reparse: bool, limit: Duration, g: &Guard) -> Result<Box<dyn crate::source::SourceFile>, Fail> {
        self.inner.open(rel, data_reparse, limit, g)
    }
    fn sectors(&self) -> (u32, u32) {
        self.inner.sectors()
    }
    fn root_answers(&self, g: &Guard) -> crate::source::Answer {
        self.inner.root_answers(g)
    }
    fn link(&self, rel: &[u16], profile_folder: bool, limit: Duration, g: &Guard) -> Option<crate::source::Link> {
        let k = self.inner.link(rel, profile_folder, limit, g)?;
        if !k.follow {
            return Some(k);
        }
        g.begin(capped(limit, self.deadline), true);
        let subst = link_subst(&win::join(&self.root, rel));
        g.end();
        let own = subst.and_then(|s| crate::source::local_target(&s, &self.letters, &local_volume));
        if may_follow(win::file_name(rel), own.as_deref(), &self.root) {
            return Some(k);
        }
        self.refused.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.to_vec());
        Some(crate::source::Link { target: k.target, inside: false, follow: false })
    }
    fn list_link(&self, rel: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
        self.inner.list_link(rel, limit, g)
    }
}

/// The source counted as the rescue's own walk counts it (`walk::layout`, then `walk::walk` per
/// tier in the rescue's order, its cache shared as the engine shares it), through `Paced` and
/// `Bounded`, until the deadline.
fn size_of(world: &dyn World, f: &SrcFacts, deadline: Instant, limit: Duration, g: &Arc<Guard>) -> Size {
    let Ok(src) = world.source(&f.local.final_path, None) else { return Size { state: "not_readable", ..Size::default() } };
    let seen = Arc::new(Seen::default());
    let paced = Paced { inner: src, g: g.clone(), deadline, seen: seen.clone() };
    let letters = {
        g.begin(capped(limit, deadline), true);
        let l = crate::source::letters_for(&f.local.final_path);
        g.end();
        l
    };
    let bounded = Bounded { inner: &paced, root: f.local.final_path.clone(), letters, deadline, refused: Mutex::default() };
    let late = || Instant::now() >= deadline;
    let layout = match walk::layout(&bounded, f.kind, limit, g) {
        Ok(l) => l,
        Err((_, Some(Halt::SourceGone(_)))) => return Size { state: "source_gone", ..Size::default() },
        Err(_) if late() => return Size { state: "time_limit", seen: None, ..Size::default() },
        Err(_) => return Size { state: "not_readable", ..Size::default() },
    };
    let mut cache: HashMap<Vec<u16>, Vec<crate::source::Entry>> = HashMap::new();
    let mut out = Size { state: "counted", ..Size::default() };
    let not_followed = |b: &Bounded| b.refused.lock().unwrap_or_else(|e| e.into_inner()).len() as u64;
    for &t in crate::tiers::order(layout.kind) {
        let before = (seen.folders.load(Ordering::Relaxed), seen.files.load(Ordering::Relaxed), seen.bytes.load(Ordering::Relaxed));
        if late() {
            out.state = "time_limit";
            out.cut_tier = Some(t);
            out.seen = Some((0, 0, 0));
            out.links_not_followed = not_followed(&bounded);
            return out;
        }
        match walk::walk(&bounded, &layout, t, &[], limit, g, &mut cache, &late) {
            Ok(found) => out.tiers.push(TierSize::of(t, &found)),
            Err(Halt::Stop) => {
                out.state = "time_limit";
                out.cut_tier = Some(t);
                out.seen = Some((seen.folders.load(Ordering::Relaxed) - before.0, seen.files.load(Ordering::Relaxed) - before.1, seen.bytes.load(Ordering::Relaxed) - before.2));
                out.links_not_followed = not_followed(&bounded);
                return out;
            }
            Err(_) => {
                out.state = "source_gone";
                out.cut_tier = Some(t);
                out.links_not_followed = not_followed(&bounded);
                return out;
            }
        }
    }
    out.links_not_followed = not_followed(&bounded);
    out
}

fn kind_word(k: SourceKind) -> &'static str {
    match k {
        SourceKind::Folder => "folder",
        SourceKind::Profile => "profile",
        SourceKind::Volume => "volume",
    }
}

/// Who may start the rescue the verdict allows, as a code (F2: never a sentence that tells anyone
/// to elevate): `window`, `window_admin` (it reads the source with administrator rights),
/// `window_asks` (it asks first whether the disks differ), or None (refused, or not judged).
pub fn start_by(verdict: Option<&str>) -> Option<&'static str> {
    match verdict? {
        "ok" => Some("window"),
        "needs_admin" => Some("window_admin"),
        "unproven" => Some("window_asks"),
        _ => None,
    }
}

/// The check's verdict from its codes: refused before unproven before needs_admin.
pub fn verdict(why_not: &[&str]) -> &'static str {
    if why_not.iter().any(|w| *w != "needs_admin" && *w != "unproven") {
        "refused"
    } else if why_not.contains(&"unproven") {
        "unproven"
    } else if why_not.contains(&"needs_admin") {
        "needs_admin"
    } else {
        "ok"
    }
}

/// The document of a check from what it found. `cut`: the time limit came first (`partial`).
#[allow(clippy::too_many_arguments)]
fn answer(g: &Gathered, src: &Checked, dst: &Checked, private: bool, elapsed: Duration, max: Duration, cut: bool, (source, to): (&OsStr, &OsStr)) -> Outcome<J> {
    if let Some(f) = &g.stop {
        return Outcome::fail(f.clone());
    }
    let (src_path, src_lossy) = core::lossy_os(src.shown().as_os_str());
    let (dst_path, dst_lossy) = core::lossy_os(dst.shown().as_os_str());
    let f = g.facts.as_ref();
    let mut source_o = obj! {
        "path" => src_path,
        "kind" => g.kind.map(kind_word),
        "letter" => g.source_vol.as_ref().map(|v| format!("{}:", v.letter)),
        "readable" => f.map(|f| !f.denied && f.shaky.is_none()).or(g.denied_on_path.then_some(false)),
        "needs_admin" => g.why_not.contains(&"needs_admin"),
        "volume_label" => f.map_or(J::Null, |f| name(&f.volume_label)),
        "file_system" => f.map_or(J::Null, |f| name(&f.local.fs)),
        "disk_model" => f.map_or(J::Null, |f| name(&f.disk_model)),
    };
    if private {
        source_o.set("disk_serial", f.map_or(J::Null, |f| name(&f.disk_serial)));
    }
    source_o.set("settings", f.map(|f| f.settings));
    if src_lossy {
        source_o.set("lossy", true);
    }
    let mut why_not = g.why_not.clone();
    let mut warnings = g.warnings.clone();
    let total = g.size.as_ref().map(|z| {
        let mut t = TierSize::default();
        for x in &z.tiers {
            t.add(x);
        }
        t
    });
    let complete = g.size.as_ref().is_some_and(|z| z.state == "counted");
    let fits = match (&total, g.dest.free) {
        (Some(t), Some(free)) if complete => Some(free >= t.copy_bytes),
        (Some(t), Some(free)) if free < t.copy_bytes => Some(false),
        _ => None,
    };
    if fits == Some(false) {
        warnings.push("short_of_space");
    }
    let size_o = match (&g.size, &total) {
        (Some(z), Some(t)) if z.state != "not_readable" => {
            let tiers: Vec<J> = z.tiers.iter().map(|x| obj! { "tier" => u64::from(x.tier), "name" => crate::tiers::tier_name(x.tier), "files" => x.files, "bytes" => x.bytes, "copy_bytes" => x.copy_bytes }).collect();
            obj! {
                "state" => z.state,
                "complete" => complete,
                "files" => t.files,
                "bytes" => t.bytes,
                "copy_bytes" => t.copy_bytes,
                "online_only" => t.online_only,
                "encrypted" => t.encrypted,
                "caches" => t.caches,
                "online_folders" => t.online_folders,
                "folders_unread" => t.folders_unread,
                "denied_folders" => t.denied_folders,
                "links" => t.links,
                "bad_names" => t.bad_names,
                "profile_links_not_followed" => z.links_not_followed,
                "tiers" => tiers,
                "cut_tier" => z.cut_tier.map(u64::from),
                "seen_so_far" => z.seen.map_or(J::Null, |(a, b, c)| obj! { "folders" => a, "files" => b, "bytes" => c }),
            }
        }
        (None, _) if cut => obj! { "state" => "not_reached", "complete" => false },
        _ => J::Null,
    };
    let mut dest_o = obj! {
        "path" => dst_path,
        "letter" => g.dest_vol.as_ref().map(|v| format!("{}:", v.letter)),
        "file_system" => g.dest.file_system.as_deref().map_or(J::Null, name),
        "free_bytes" => g.dest.free,
        "fits" => fits,
        "disk_model" => g.dest.disk.as_ref().map_or(J::Null, |d| name(&d.0)),
    };
    if private {
        dest_o.set("disk_serial", g.dest.disk.as_ref().map_or(J::Null, |d| name(&d.1)));
    }
    if dst_lossy {
        dest_o.set("lossy", true);
    }
    why_not.dedup();
    warnings.dedup();
    let v = if cut && !g.dest.judged { J::Null } else { J::from(verdict(&why_not)) };
    let summary = check_summary(g, source, to, total.as_ref(), complete, fits, v.as_str(), cut);
    let result = J::result(
        summary,
        vec![
            ("start_by", J::from(start_by(v.as_str()))),
            ("verdict", v),
            ("why_not", J::Arr(why_not.iter().map(|w| J::from(*w)).collect())),
            ("warnings", J::Arr(warnings.iter().map(|w| J::from(*w)).collect())),
            ("source", source_o),
            ("size", size_o),
            ("destination", dest_o),
            ("elapsed_ms", J::from(elapsed.as_millis().min(u128::from(u64::MAX)) as u64)),
            ("max_ms", J::from(max.as_millis().min(u128::from(u64::MAX)) as u64)),
            ("withheld", core::withheld(private, &["source.disk_serial", "destination.disk_serial"])),
        ],
    );
    let error = cut.then(|| Failure { code: "partial", message: "The check reached its time limit (--max) and stopped, so the result covers only what it found by then.".into(), state: Some("time_limit"), ..Failure::default() });
    Outcome { result: Some(result), error }
}

/// The check in plain words: counts, sizes and the caller's own two arguments (cleaned and cut),
/// never a name read from the disk.
#[allow(clippy::too_many_arguments)]
fn check_summary(g: &Gathered, source: &OsStr, to: &OsStr, total: Option<&TierSize>, complete: bool, fits: Option<bool>, verdict: Option<&str>, cut: bool) -> String {
    let src = core::clean_name(&source.to_string_lossy(), 80);
    let dst = core::clean_name(&to.to_string_lossy(), 80);
    let mut out = Vec::new();
    let what = match g.kind {
        Some(SourceKind::Profile) => "a user profile",
        Some(SourceKind::Volume) => "a whole volume",
        Some(SourceKind::Folder) => "a folder",
        None => "the source",
    };
    if g.why_not.contains(&"needs_admin") {
        out.push(format!("{src} ({what}) belongs to another user: reading it needs administrator rights, which this command line never asks for."));
    } else if g.warnings.contains(&"source_shaky") {
        out.push(format!("{src} is {what} whose root could not be listed just now."));
    } else if g.facts.is_some() {
        out.push(format!("{src} is {what} this account can read."));
    }
    if cut {
        out.push("The check stopped at its time limit before it was done.".to_string());
    }
    if let Some(t) = total {
        if complete {
            out.push(format!("It holds {} files, {}; {} of it is copied (files on this disk).", crate::fmt::count(t.files), crate::fmt::bytes(t.bytes), crate::fmt::bytes(t.copy_bytes)));
        } else if t.files > 0 {
            out.push(format!("By then it had counted {} files, {}.", crate::fmt::count(t.files), crate::fmt::bytes(t.bytes)));
        }
        if t.denied_folders > 0 {
            out.push(format!("{} folders in it need administrator rights to read.", crate::fmt::count(t.denied_folders)));
        }
    }
    match (g.dest.free, fits) {
        (Some(free), Some(true)) => out.push(format!("{dst} has {} free: it fits.", crate::fmt::bytes(free))),
        (Some(free), Some(false)) => out.push(format!("{dst} has {} free: it does not fit.", crate::fmt::bytes(free))),
        (Some(free), None) => out.push(format!("{dst} has {} free.", crate::fmt::bytes(free))),
        _ => {}
    }
    match verdict {
        Some("ok") => out.push("Nothing stands in the way of the rescue (start_by window).".into()),
        Some("needs_admin") => out.push("Reading the source needs administrator rights (start_by window_admin).".into()),
        Some("unproven") => out.push("Windows cannot tell the two disks apart (start_by window_asks).".into()),
        Some(_) => {
            let n = g.why_not.iter().filter(|w| **w != "needs_admin").count();
            out.push(format!("The destination is refused ({n} {}: see why_not).", if n == 1 { "reason" } else { "reasons" }));
        }
        None => {}
    }
    out.join(" ")
}

// ---------- jobs ----------

/// What one job's files came to.
struct JobRow {
    created: u64,
    value: J,
    unfinished: bool,
    resumable: bool,
    usable: bool,
}

/// `jobs`: the window's state folder, read read-only.
fn jobs(private: bool, s: &Services, call: &Call) -> Outcome<J> {
    let dir = &s.folders.state;
    let failed = |detail: String| Failure::new("io", "VibeRescue's data folder could not be read.").with_detail(detail);
    let folder = match guard::check_path(dir, Path::new(""), &Strict) {
        Ok(c) => c,
        Err(r) => return Outcome::fail(failed(r.word().to_string())),
    };
    let rows: Vec<JobRow> = match (s.disk.probe)(&folder) {
        Probe::Missing => Vec::new(),
        Probe::Folder => match std::fs::read_dir(folder.as_path()) {
            Ok(rd) => {
                let names: Vec<String> = rd.flatten().take(JOB_SCAN_CAP).filter_map(|e| e.file_name().to_str().map(str::to_string)).collect();
                job_rows(&folder, &names, &s.pc, private)
            }
            Err(e) => return Outcome::fail(failed(core::os_words(&e))),
        },
        Probe::Unknown => return Outcome::fail(failed("unknown_folder".into()).with_state("unknown_folder")),
        Probe::Elsewhere => return Outcome::fail(failed("link_elsewhere".into()).with_state("link_elsewhere")),
        Probe::File | Probe::Device => return Outcome::fail(failed("not a folder".into())),
    };
    let mut rows = rows;
    rows.sort_by_key(|r| std::cmp::Reverse(r.created));
    let unfinished = rows.iter().filter(|r| r.unfinished).count();
    let resumable = rows.iter().filter(|r| r.resumable).count();
    let damaged = rows.iter().filter(|r| !r.usable).count();
    let n = rows.len();
    let mut summary = match n {
        0 => "No rescue job is saved on this PC.".to_string(),
        1 => "1 rescue job is saved".to_string(),
        n => format!("{n} rescue jobs are saved"),
    };
    if n > 0 {
        summary.push_str(&format!(": {unfinished} unfinished, {} ended", n - unfinished - damaged));
        if damaged > 0 {
            summary.push_str(&format!(", {damaged} that could not be read"));
        }
        summary.push_str(&format!(". {resumable} can be resumed in VibeRescue's window."));
    }
    let mut result = J::result(summary, vec![]);
    core::put_list(&mut result, call.parsed(), "jobs", rows.into_iter().map(|r| r.value).collect());
    result.set("withheld", core::withheld(private, &["jobs.source.disk_serial", "jobs.source.volume_serial", "jobs.destination.disk_serial", "jobs.destination.volume_serial"]));
    Outcome::ok(result)
}

/// A path read from a job file: outside text (RESCUE-N-5). Every control, direction-changing or
/// invisible character is written as visible text (`\u{202e}`, VibeServe's escape: nothing
/// dropped, never decoded back), and the whole is cut at `PATH_CAP` characters; whether either
/// happened beside it.
pub fn outside_path(s: &str) -> (String, bool, bool) {
    let mut out = String::with_capacity(s.len().min(PATH_CAP * 4));
    let (mut escaped, mut n) = (false, 0usize);
    for c in s.chars() {
        let piece = if crate::text::invisible(c) || matches!(c, '\u{200C}' | '\u{200D}' | '\u{034F}' | '\u{FFF9}'..='\u{FFFB}') {
            escaped = true;
            format!("\\u{{{:x}}}", c as u32)
        } else {
            c.to_string()
        };
        let len = piece.chars().count();
        if n + len > PATH_CAP {
            return (out, escaped, true);
        }
        out.push_str(&piece);
        n += len;
    }
    (out, escaped, false)
}

/// Why a job file is not one as a fixed word per class of the parser's error: never the parser's
/// own message, which quotes the file's text (a value it did not expect, a field name).
fn parse_word(e: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match e.classify() {
        Category::Syntax => "not valid JSON",
        Category::Eof => "it ends too soon",
        Category::Data => "its fields are not in shape",
        Category::Io => "it could not be read",
    }
}

/// A job's file name: `rescue-<12 hex>.<ext>` (the id lower-cased), as the window names them.
fn job_id(name: &str, ext: &str) -> Option<String> {
    let id = name.strip_prefix("rescue-")?.strip_suffix(ext)?;
    (id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_ascii_lowercase())
}

/// Each job file in the state folder, read through the guard (a regular file only, capped), parsed
/// read-only; what else is beside it told by the folder's own listing (`names`), nothing opened.
fn job_rows(folder: &Checked, names: &[String], pc: &str, private: bool) -> Vec<JobRow> {
    let lower: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
    let has = |n: &str| lower.iter().any(|x| x == &n.to_ascii_lowercase());
    let mut out = Vec::new();
    for n in names {
        let Some(id) = job_id(n, ".json") else { continue };
        let at = |file: &str| guard::check_path(&folder.as_path().join(file), Path::new(""), &Strict).ok();
        let damaged = |damage: &'static str, detail: Option<String>| {
            let mut v = obj! { "id" => id.as_str(), "usable" => false, "damage" => damage };
            if let Some(d) = detail {
                v.set("detail", crate::text::clean_max(&d, 300));
            }
            JobRow { created: 0, value: v, unfinished: false, resumable: false, usable: false }
        };
        let Some(c) = at(n) else {
            out.push(damaged("unreadable", None));
            continue;
        };
        let bytes = match guard::read_capped(&c, crate::state::META_CAP) {
            Ok(b) => b,
            Err(guard::ReadRefusal::Io(e)) => {
                out.push(damaged("unreadable", Some(core::os_words(&e))));
                continue;
            }
            Err(guard::ReadRefusal::Missing) => continue,
            Err(r) => {
                let w = r.word();
                out.push(damaged(DAMAGE_VALUES.iter().copied().find(|x| *x == w).unwrap_or("unreadable"), None));
                continue;
            }
        };
        let m: Meta = match serde_json::from_slice::<Meta>(&bytes) {
            Ok(m) if m.valid() => m,
            Ok(_) => {
                out.push(damaged("garbled", Some("its ids or paths are not in shape".into())));
                continue;
            }
            Err(e) => {
                out.push(damaged("garbled", Some(parse_word(&e).into())));
                continue;
            }
        };
        if !m.id.eq_ignore_ascii_case(&id) {
            out.push(damaged("other_id", None));
            continue;
        }
        let files_name = format!("rescue-{id}.files");
        let log_name = format!("rescue-{id}.log");
        let records = has(&files_name) || has(&log_name);
        let broken = has(&format!("{files_name}.broken")) || has(&format!("{log_name}.broken"));
        let in_use = if has(&format!("rescue-{id}.lock")) { "unknown" } else { "no" };
        let this_pc = !m.pc.is_empty() && m.pc == pc;
        let unfinished = m.status == Status::Running;
        let (progress, progress_state) = if !unfinished {
            (J::Null, "ended")
        } else if broken {
            (J::Null, "damaged")
        } else if !has(&files_name) {
            (J::Null, "no_records")
        } else {
            job_progress(at(&files_name), at(&log_name))
        };
        // The window would offer it, and nothing may have it open right now (RESCUE-N-4).
        let not_resumable = if !unfinished {
            Some("ended")
        } else if !this_pc {
            Some("other_pc")
        } else if broken || progress_state != "counted" {
            Some("records")
        } else if in_use != "no" {
            Some("may_be_open")
        } else {
            None
        };
        let resumable = not_resumable.is_none();
        let mut src = obj! { "volume_label" => name(&m.source.volume_label), "disk_model" => name(&m.source.disk_model) };
        let (display, escaped, cut) = outside_path(&m.dest.display);
        let mut dst = obj! { "display" => display, "display_escaped" => escaped, "display_cut" => cut, "unproven" => m.dest.unproven, "disk_model" => name(&m.dest.disk_model) };
        if private {
            src.set("disk_serial", name(&m.source.disk_serial));
            src.set("volume_serial", (m.source.serial != 0).then(|| format!("{:016X}", m.source.serial)));
            dst.set("disk_serial", name(&m.dest.disk_serial));
            dst.set("volume_serial", (m.dest.serial != 0).then(|| format!("{:016X}", m.dest.serial)));
        }
        let status = match m.status {
            Status::Running => "unfinished",
            Status::Stopped => "stopped",
            Status::Finished => "finished",
        };
        let v = obj! {
            "id" => m.id.as_str(),
            "usable" => true,
            "status" => status,
            "kind" => kind_word(m.kind),
            "label" => name(&m.source.label),
            "created" => i64::try_from(m.created_ms).ok().and_then(core::rfc3339_ms),
            "ended" => i64::try_from(m.ended_ms).ok().and_then(core::rfc3339_ms),
            "this_pc" => this_pc,
            "helper" => m.helper,
            "settings" => m.settings,
            "source" => src,
            "destination" => dst,
            "records" => records,
            "damaged_records" => broken,
            "progress" => progress,
            "progress_state" => progress_state,
            "in_use" => in_use,
            "resumable" => resumable,
            "not_resumable" => not_resumable,
            "resume_by" => resumable.then_some(if m.helper { "window_admin" } else { "window" }),
        };
        out.push(JobRow { created: m.created_ms, value: v, unfinished, resumable, usable: true });
    }
    out
}

/// An unfinished job's progress from its records, replayed as the window replays them
/// (`state::replay`, pure), each read through the guard and capped: the files it walked, and how
/// many of them have their final answer (the window's resume offer counts the same).
fn job_progress(files: Option<Checked>, log: Option<Checked>) -> (J, &'static str) {
    let read = |c: Option<Checked>, cap: u64| -> Result<Vec<u8>, &'static str> {
        let Some(c) = c else { return Err("unreadable") };
        match guard::read_capped(&c, cap) {
            Ok(b) => Ok(b),
            Err(guard::ReadRefusal::Missing) => Ok(Vec::new()),
            Err(guard::ReadRefusal::TooBig) => Err("too_big"),
            Err(_) => Err("unreadable"),
        }
    };
    let files = match read(files, JOB_FILES_CAP) {
        Ok(b) => b,
        Err(w) => return (J::Null, w),
    };
    let log = match read(log, JOB_LOG_CAP) {
        Ok(b) => b,
        Err(w) => return (J::Null, w),
    };
    match crate::state::replay(&files, &log) {
        Ok(r) => {
            let walked = r.items.iter().filter(|i| i.kind.is_file()).count() as u64;
            let done = r.items.iter().zip(&r.outcomes).filter(|(i, o)| i.kind.is_file() && o.as_ref().is_some_and(|o| o.is_final())).count() as u64;
            (obj! { "files_walked" => walked, "files_done" => done }, "counted")
        }
        Err(_) => (J::Null, "damaged"),
    }
}

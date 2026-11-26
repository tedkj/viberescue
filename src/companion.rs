//! The command line, for scripts and AI agents: `VibeRescue-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/viberescue-cli.rs hands over here). The window's own argument parser is `cli.rs`; this
//! module is the companion's (family rule F5). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, elevation, release-list check or prefs write; the network only for
//! a destination on a mapped drive.
//!
//! The readers: `sources` (the volumes and the user profiles on them, as the window's first
//! screen lists them, `profiles::volumes` and `profiles::profiles`), `check` (a planned rescue
//! judged before anything is copied: is the source readable by this account, how much is there,
//! does it fit, may the destination take it), `jobs` (the window's saved rescue jobs, read
//! read-only) and `history` (the checks this command line saved). The writers (the file-writers
//! round, `companion_run.rs`): `check` saves its pre-flight under an id when its verdict is ok,
//! `run <check id>` starts exactly that rescue with the window's own engine into a new job folder
//! made by handle; `resume <job>` carries a job on; `end <job>` (the window's Stop), `forget <job>`
//! (its Forget it) and `delete-job <job>` (its Delete at a job's end); `start run|resume`,
//! `status`, `stop` (= the window's close: the job stays resumable) and `runs` follow background
//! runs through the shared run module (`cli_runs`). Nothing on a source is ever written.
//!
//! Window parity (the owner's direction of 2026-11-25): what the person can do in the window, the
//! command line can do the window's way. In a shell the person already elevated it turns on that
//! token's backup privilege (`helper::enable_backup`, the helper's own first step) and so reads
//! another user's profile as the window's helper opens it for the window; it never raises itself
//! (no UAC prompt, no second copy of itself as administrator, no helper, no pipe), and unelevated
//! that is `needs_admin`. A destination
//! on a drive letter mapped to a share is written over the network, as the window writes a share
//! it was given; the Windows volume and a cloud-synced folder are warnings, not refusals; disks
//! Windows cannot tell apart pass on the caller's stated `--disks-differ`, bound in the check.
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
//! `needs_admin` (in an already elevated shell, the token's backup privilege reads it).
//!
//! Paths: `<source>` and `--to` pass the family's path rule with no share text taken at all
//! (`Strict`). The source must be on a local fixed or removable volume of the app's own fresh list
//! (a network drive is refused by the drive's type before anything opens it); the destination on
//! one too, or on a drive letter mapped to a share (`Disk::network`). Both are walked step by step
//! from the drive's root, each step found in its parent's listing and never followed (`steps`): a
//! link anywhere on the way is refused, and the engine is handed exactly the path that was walked
//! (`Checked::as_path`). The destination is never created, and refused (a verdict code, never
//! advice) when it is inside the source or holding it, inside VibeRescue's own folders, or on the
//! source's disk (a share this PC serves is judged as the local volume it serves).
//!
//! Private data (F10): profile names are the point of `sources` and are shown; no name of a file or
//! folder from inside a source is ever output (counts and sizes only); disk and volume serials only
//! with `--private`. Outside text (volume labels, profile folder names, job labels) goes into
//! values only, cleaned and capped; a summary holds counts and the caller's own arguments.
//!
//! The window's files are the window's (F16): `jobs` lists its state folder and reads each job's
//! files through the guard's capped reader, never opens a job's lock (whether a window holds a job
//! is told by the lock file's presence, or said to be unknown), and repairs or renames nothing.
//! Every command but help, version and sources first deletes the job record files nobody needs
//! any more (`companion_run::prune_orphans`: an ended or job-less job's `.placed`, and the
//! `.files`/`.log`/`.placed` of a job with no job file whose lock nobody holds). A run or resume takes the job's lock the way the window takes it (the same file, no
//! sharing, deleted when closed) for the run only, and writes the job's record in the window's
//! formats through the engine.
//!
//! Dev-hooks builds (live checks, never shipped): VIBERESCUE_DEV_HOME is required for every
//! command but help and version (`dev_home`); VIBERESCUE_DEV_ANY_DISK lifts the disk checks (the
//! same disk, the Windows volume) only for a source and a destination that both lie inside the
//! dev home's own parent folder; VIBERESCUE_DEV_PAUSE=<point> stops a run at that point for a
//! kill test (`companion_run::pause_point`).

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

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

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
    "cloud_folder",
    "inside_source",
    "holds_source",
    "same_disk",
    "unproven",
];
const WARNING_VALUES: &[&str] = &["source_shaky", "fat32", "short_of_space", "free_unknown", "carries_sign_ins", "system_volume", "cloud_synced", "disks_unproven", "network_share"];
const SIZE_STATE_VALUES: &[&str] = &["counted", "time_limit", "not_readable", "source_gone", "not_reached"];
const STATUS_VALUES: &[&str] = &["unfinished", "stopped", "finished"];
const PROGRESS_STATE_VALUES: &[&str] = &["counted", "ended", "no_records", "damaged", "too_big", "unreadable"];
const DAMAGE_VALUES: &[&str] = &["garbled", "other_id", "unreadable", "too_big", "link", "not_a_file", "device", "link_elsewhere"];
const IN_USE_VALUES: &[&str] = &["no", "unknown"];
const RESUME_BY_VALUES: &[&str] = &["window", "window_admin"];
const NOT_RESUMABLE_VALUES: &[&str] = &["ended", "other_pc", "records", "may_be_open"];
const START_BY_VALUES: &[&str] = &["window", "window_admin", "window_asks"];
const RUN_STATE_VALUES: &[&str] = &["finished", "stopped", "paused", "failed"];
const PAUSE_VALUES: &[&str] = &["time_limit", "stopped", "source_gone", "dest_full", "dest_gone", "dest_changed", "needs_skip_denied"];
const CHECK_STATE_VALUES: &[&str] = &["saved", "claimed", "started", "expired"];
const JOB_STATUS_VALUES: &[&str] = &["unfinished", "stopped", "finished", "gone", "unreadable"];
const RUN_FILE_STATES: &[&str] = &["waiting", "running", "done", "stopped", "failed", "paused", "interrupted"];
const HEALTH_VALUES: &[&str] = &["normal", "slow", "struggling", "failing"];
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
    purpose: "Judge a planned rescue without copying or creating anything there: can this account read the source, how much is there (counted as the rescue's own walk counts it), does it fit, and may the destination take it. With verdict ok it saves the pre-flight under an id (check_id) in VibeRescue's own folder, which run starts.",
    args: &[SOURCE_ARG],
    options: &[
        Opt::value("--to", Type::Path, Def::None, "The destination folder (required): an existing folder on another disk, a local one or a drive letter mapped to a share (a share's own \\\\server\\share text is refused: map a drive letter to it). Never created. The source itself or anything inside it, VibeRescue's own folders and the source's own disk are refused as verdict codes (why_not); the Windows volume, a cloud-synced folder and a share are allowed, as in the window, each said as a warning."),
        Opt::flag("--disks-differ", "You state that the destination is on another physical disk than the source, for disks Windows cannot tell apart (a USB bridge, a virtual disk, Storage Spaces): the window's Start anyway. The verdict is then ok with the warning disks_unproven, and the statement is kept with this check (and with its job) only. A destination Windows proves is on the source's disk stays refused."),
        Opt::value("--max", Type::Duration { min_ms: 1000, max_ms: MAX_CEILING_MS }, Def::Text(MAX_DEFAULT), "The check's time limit. A check still going then stops and answers with what it found: ok false, error.code partial, error.state time_limit, the result kept (exit 1). The default stays under the two minutes a caller's command often gets."),
        core::private("Also give the serial numbers of the source's and the destination's disks (withheld names them)."),
    ],
    examples: &["check E:\\Users\\Ola --to F:\\Rescue", "check E:\\ --to F:\\Rescue --max 5m", "check \"E:\\Old PC\\Photos\" --to F:\\Rescue --private --out check.json", "check E:\\ --to F:\\Rescue --disks-differ"],
    result: "summary (counts, sizes and the caller's own two paths; never a name from the disk), check_id (verdict ok: the pre-flight saved under this id, which run starts; else null), expires (when run stops taking it: a day after), not_saved (why a pre-flight with verdict ok could not be saved: the guard's word, or incomplete when the check could not tell the source's or the destination's identity; else null), bound (in an elevated shell: true, the pre-flight's SHA-256 is kept in VibeRescue's administrators-only record HKLM\\\\SOFTWARE\\\\VibeRescue\\\\CommandLine, which an elevated run requires and uses up; false, it could not be kept, and an elevated shell cannot run it; null when the shell is not elevated), backup_privilege (true: this shell is elevated and read with its backup privilege, as the window's helper reads), start_by (of start_by_values, or null when refused: window; window_admin, the window reads the source with administrator rights; window_asks, the window asks first whether the two disks differ), verdict (of verdict_values: ok, nothing stands in the way; needs_admin, the source needs administrator rights to read, which this shell does not have; unproven, Windows cannot tell the two disks apart: check again with --disks-differ when you know they differ; refused, see why_not), why_not [ codes of why_not_values ], warnings [ codes of warning_values: system_volume, the destination is on the volume Windows runs from (a rescue can fill it); cloud_synced, a sync client uploads what is copied there, sign-ins included; disks_unproven, --disks-differ stood in for Windows' proof; network_share, the copy goes over the network to a share ], source { path, kind (of kind_values), letter, readable, needs_admin, volume_label, file_system, disk_model, disk_serial (with --private), settings (true: program settings go too, saved passwords and sign-ins included: the copy is as sensitive as the passwords) }, size (null when the source could not be read: { state (of size_state_values), complete, files, bytes, copy_bytes (what the rescue copies: files on this disk, not cloud-only or encrypted ones), online_only, encrypted, caches, online_folders (cloud folders not on this disk, never listed), folders_unread, denied_folders (folders this account may not list: needs_admin, each counted), links (links to places outside the source, not followed), bad_names, profile_links_not_followed (profile folders that are links the rescue's walk would follow and this count does not: see the notes; each is counted in links too), tiers [ { tier, name, files, bytes, copy_bytes } ] (in the rescue's order), cut_tier (the tier the time limit cut, or null), seen_so_far { folders, files, bytes } (what the cut tier's listings showed before the limit; null when nothing was cut) }), destination { path, letter, network (a drive letter mapped to a share), file_system, free_bytes (measured now), fits (true or false; null while unknown), disk_model, disk_serial (with --private) }, elapsed_ms, max_ms, withheld. Sizes are bytes; labels and models are cleaned and cut at 120 characters.",
    notes: &[
        "It walks the whole source, as the rescue's own first walk does: one listing of every folder in it, nothing else. On a weak disk that is real wear and time (every folder of a whole volume is read once, a busy profile can hold hundreds of thousands): run it once per source, not in a loop, and give --max to bound it. No file is opened, no read is tried twice, cloud placeholders are never opened or listed. Links are never followed, with one exception: a profile's own Desktop, Documents, Downloads, Pictures, Music, Videos, Favorites, Contacts, Links, Saved Games, Searches or 3D Objects that is a link to another folder of the same physical disk is followed, unless that folder is a volume's root, the source itself, inside it or holding it (each such link is counted in profile_links_not_followed). Another check of the same disk waits for nothing: it is refused busy (state checking).",
        "The source's and the destination's paths are walked from the drive's root, each part found in its parent's listing by Windows' own case-blind compare, never followed; a part that two entries answer to is refused (ambiguous_name). Everything after that opens the path made of the names the walk found, never the text given, and checks that what it opened is what the walk listed.",
        "To hold its lock a check makes VibeRescue's own data folder when it is not there yet (on a PC where the window never ran), and only that folder: inside the part of its path that is there, never through a link. A pre-flight is saved there (checks\\<id>.json, never over another file; pre-flights go 30 days after they were made). It binds the source and the destination by identity; run judges everything again and takes it once, within a day.",
        "A source that belongs to another user (a profile from another PC's disk) answers verdict needs_admin and exit 0 and saves no pre-flight when this shell is not elevated: this command line never asks for administrator rights. In a shell the person already elevated it turns on that token's backup privilege first, as VibeRescue's window's helper does after its one prompt, and reads such a source like any other (backup_privilege true): the same risk as the window's, an agent in an elevated shell reads any profile on any disk without a prompt of its own.",
        "A destination on a drive letter mapped to a share is judged like a local one where it can be: walked by its names, never through a link, the share's folder identity (its server's file id) bound in the pre-flight with the share it leads to. A share this PC serves itself is judged as the local volume it serves (found by its volume serial, nothing resolved): the source's own disk through a share is refused (same_disk).",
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
    result: "summary (counts only), jobs [ { id, usable (false: the job's file could not be read as one: damage says why, detail Windows' words or a fixed phrase for why it is no job file, never its text; nothing else is given for it and nothing is repaired), status (of status_values), kind (of kind_values), label (what the window calls the source: a profile's or volume's name, or a folder's), created, ended, this_pc (the job was started on this PC), helper (started with administrator rights: resuming it needs them again; this command line resumes such a job only from an elevated shell), settings (program settings, saved passwords included, are part of the copy), source { volume_label, disk_model, disk_serial and volume_serial (with --private) }, destination { display (the job's folder on the destination, as the job file has it: outside text, every control or invisible character written visibly as \\u{...}, cut at 1024 characters), display_escaped, display_cut, unproven (started although the disks could not be told apart), disk_model, disk_serial and volume_serial (with --private) }, records (true: the job's list of every file it walked and its log, the customer's file names, are in VibeRescue's data folder; they go when the job ends, or with the window's Stop or Forget), damaged_records, progress { files_walked, files_done } (an unfinished job's, from its records) or null, progress_state (of progress_state_values), in_use (of in_use_values: no, no window or copy has the job open; unknown, its lock file is there, held by a window or left by a power cut: the lock is never opened to tell), resumable (VibeRescue's window would offer to resume it and nothing may have it open now), not_resumable (of not_resumable_values, or null: ended; other_pc; records, its records are missing or damaged; may_be_open, its lock file is there), resume_by (of resume_by_values, or null: window, or window_admin with one administrator prompt), command_line (true: this command line's resume, end and forget take it: unfinished, this PC's, its records there, and no administrator rights, or this shell elevated with its backup privilege on; in an elevated shell, only a job an elevated run of this command line recorded; it still answers busy while anyone holds it) } ], jobs_total, more, withheld. Times are local RFC 3339 with the offset.",
    values: &[("status", STATUS_VALUES), ("kind", KIND_VALUES), ("progress_state", PROGRESS_STATE_VALUES), ("damage", DAMAGE_VALUES), ("in_use", IN_USE_VALUES), ("not_resumable", NOT_RESUMABLE_VALUES), ("resume_by", RESUME_BY_VALUES)],
    ..Cmd::EMPTY
};

/// What `run` and `resume` answer (and a background run's file at its end).
const RUN_RESULT: &str = "summary (counts, sizes and the job's id; never a name from the disk), state (of state_values: finished, every tier and both passes done; stopped, at --max or by stop, the job kept: resume carries on; paused, the engine paused for its source or destination and the run ended there, the job kept; failed), pause_reason (of pause_reason_values, or null), job { id, label (what the window calls the source), kind, folder (the job folder made on the destination), created, resumable }, check (the check id it started from; null for resume), backup_privilege (true: this shell is elevated and read with its backup privilege), totals { files, done, partly, deferred (left for pass 2), not_copied, needs_admin (items this shell may not read, not copied: each counted, the window's report names them), bytes_total, bytes_done, bytes_written }, resumed (resume only: { redone (files the record said done that the destination does not hold as recorded: copied again), temps_listed (parts of the job's own record found), temps_unlisted (part or sidecar names its record does not name: left alone, never deleted), temps_scan_cut }), refused_writes (the engine's calls the destination refused: a name outside the job folder, a link met in it, a part the run did not make), report ({ file, written, names, not_written } or null), settings (program settings, saved passwords included, are part of the copy), elapsed_ms, withheld. error.code partial (state time_limit, stopped, a pause_reason, needs_skip_denied) when the job is kept unfinished.";

const RUN_OPTIONS: &[Opt] = &[
    Opt::flag("--skip-denied", "Go on without the folders of the source this account may not read (another user's profile on a volume): required when the check found such folders; without it a run that meets another user's profile stops before its first file."),
    Opt::value("--report", Type::File(&[".html"]), Def::None, "Write the window's customer report there when the run ends (finished, stopped or paused), never over a file that is there (--overwrite does not apply to it). The names of the files not copied, and the disk's serial, go in only with --private."),
    Opt::value("--customer", Type::Text("name"), Def::None, "The customer's name on the report (needs --report); it goes nowhere else."),
    Opt::value("--max", Type::Duration { min_ms: 1000, max_ms: 86_400_000 }, Def::None, "How long the run may go on. Then it stops at the engine's next checkpoint (between files, or between reads of a long file), the job kept: resume carries on (error.code partial, state time_limit)."),
    core::private("Also the names of the files not copied and the disk's serial in the report (withheld names what was left out)."),
];

/// The disks statement of `resume` and `end`: the window's Resume anyway.
const DISKS_DIFFER_RESUME: Opt = Opt::flag("--disks-differ", "You state that the destination is still on another physical disk than the source when Windows cannot tell them apart any more, and that a destination disk which reports another hardware serial now (a USB dock reports its own) is the disk the rescue started on: the window's Resume anyway. The job keeps the statement, as in the window. A destination Windows proves is on the source's disk stays refused.");

const RESUME_OPTIONS: &[Opt] = &[RUN_OPTIONS[0], RUN_OPTIONS[1], RUN_OPTIONS[2], RUN_OPTIONS[3], RUN_OPTIONS[4], DISKS_DIFFER_RESUME];

const RUN: Cmd = Cmd {
    name: "run",
    purpose: "Start the rescue a saved check judged: the source and the destination are walked and judged again, a new job folder is made in the destination, and VibeRescue's own copy runs (the window's engine; in an elevated shell with its backup privilege) until it is done, --max, or a pause for a disk. It only reads the source; nothing there is ever changed.",
    args: &[Arg { name: "check", ty: Type::Text("check id"), required: true, many: false, meaning: "The check_id a check answered (16 hex digits). It binds the source and the destination by identity, starts one rescue only, and is taken for a day after the check." }],
    options: RUN_OPTIONS,
    needs: &[("--customer", "--report")],
    examples: &["run 3f2a91c04b7e5d18", "run 3f2a91c04b7e5d18 --report F:\\Rescue\\ola.html --customer \"Ola Nordmann\""],
    result: RUN_RESULT,
    notes: &[
        "Everything check refuses is refused again here (state words): the same disk (same_disk), a cloud folder whose contents are not on this disk (cloud_folder), inside the source (inside_source) or holding it (holds_source), VibeRescue's own folders (own_folder), a source on a network drive (network_drive), the disk VibeRescue runs from (exe_disk), disks Windows cannot tell apart when the check was not given --disks-differ (unproven), less free space than the check counted (not_enough_space), another user's source in a shell that is not elevated (needs_admin); a source or destination that is not the one the check judged (another folder, or a drive letter that now leads to another share) is changed; a check older than a day is expired, made on another PC other_pc, used already used. In an elevated shell a check must be one an elevated shell made and bound (bound true): any other, or one whose file changed since, is check_unbound (any program of this account can write VibeRescue's data folder, so a check there alone never decides what an elevated run reads or where it writes); the binding is used up by the run; a record key that is not admin-only (its owner Administrators or SYSTEM, write rights for them and TrustedInstaller only) is store_untrusted. Every elevated command prunes that record: bindings of checks that are gone or expired, and the oldest past 500 records; a job's record goes when an elevated command finishes, ends, forgets or deletes the job.",
        "The job folder (VibeRescue <date> <label>, or with (2) when one is there) is made inside the destination by its handle and held for the whole run, so neither it nor any folder above it can be renamed or swapped meanwhile; every folder and file of the copy is made inside it by handle, never through a link, each file under its part name and renamed into place, never over another file. On a share the same calls go to the share's server, which keeps the hold and the names as Windows' own file server does. One rescue runs at a time (busy, state cap), and one per source disk (busy, checking).",
        "The job's record (rescue-<id>.json, .files and .log in VibeRescue's data folder) is the window's: VibeRescue's window shows and resumes the job, and its file list and log go when the job ends, as in the window. Started from an elevated shell, the job is saved as needing administrator rights (the window asks for them at a resume; this command line resumes it from an elevated shell).",
    ],
    values: &[("state", RUN_STATE_VALUES), ("pause_reason", PAUSE_VALUES)],
    startable: true,
    ends: true,
    default_notes: &[("--max", "110s; under start: 24h")],
    ..Cmd::EMPTY
};

const RESUME: Cmd = Cmd {
    name: "resume",
    purpose: "Carry on with an unfinished rescue job (jobs lists them; command_line true): one this command line started, or one VibeRescue's window started that nobody holds now (one started with administrator rights from an elevated shell). The window's own resume steps, everything proved again: the job's lock, the source found by its volume serial, root folder and label, the destination's volume or share and its job folder by its name and marker, the record replayed.",
    args: &[Arg { name: "job", ty: Type::Text("job id"), required: true, many: false, meaning: "The job's id as jobs lists it (12 hex digits)." }],
    options: RESUME_OPTIONS,
    needs: &[("--customer", "--report")],
    examples: &["resume 3f2a91c04b7e", "resume 3f2a91c04b7e --max 30m", "resume 3f2a91c04b7e --disks-differ"],
    result: RUN_RESULT,
    notes: &[
        "Refused (state words): window_admin (the job reads its source with administrator rights and this shell is not elevated), unproven (Windows cannot tell the two disks apart now, though it could at the start: --disks-differ says they differ), other_serial (the destination's disk reports another hardware serial than at the start: --disks-differ says it is that disk), open_in_window (busy: a window or another command line holds the job), ended, other_pc, records (its records are missing or damaged), source_gone (the source the job started from is not here), not_same_dest (another volume or share, or the job folder or its marker is not there), and every refusal run gives. A job started although the disks could not be told apart goes on without asking again, as in the window. In an elevated shell (resume and end alike) only a job an elevated run of this command line started goes on: its source's and job folder's identities, kept then in VibeRescue's administrators-only record (HKLM\\\\SOFTWARE\\\\VibeRescue\\\\CommandLine), are proved again (no_record when there is none, changed when they differ, store_untrusted when that record's key is not admin-only); any other job is resumed from a shell that is not elevated, or in the window. A job VibeRescue's window started with administrator rights has no such record (the window's helper keeps none), so an elevated shell answers no_record and the window resumes it.",
        "A file the record says is done is skipped only when the destination holds it at its recorded name with its recorded size; otherwise it is copied again, under a numbered name when its name is taken. The source is never read to decide. A part found in place goes on from what its sidecar proves (the destination is read back, never the source). Only parts of this job's own pattern that its record names are ever deleted or cut; any other part or sidecar name is left alone and counted (temps_unlisted).",
    ],
    values: &[("state", RUN_STATE_VALUES), ("pause_reason", PAUSE_VALUES)],
    startable: true,
    ends: true,
    default_notes: &[("--max", "110s; under start: 24h")],
    ..Cmd::EMPTY
};

/// A job's id, the one argument of `end`, `forget` and `delete-job`.
const JOB_ARG: Arg = Arg { name: "job", ty: Type::Text("job id"), required: true, many: false, meaning: "The job's id as jobs lists it (12 hex digits)." };

const END: Cmd = Cmd {
    name: "end",
    purpose: "End an unfinished rescue job as VibeRescue's window's Stop ends it: the job is resumed for a moment with everything proved again (as resume proves it: its lock, the source found, the destination's job folder by its marker) and stopped at once, so the engine deletes the parts of the files it had not finished (this job's own part names only) and saves the job as stopped; its file list and log then go, as at every job's end. What was copied stays.",
    args: &[JOB_ARG],
    options: &[DISKS_DIFFER_RESUME],
    examples: &["end 3f2a91c04b7e"],
    result: "summary, state (stopped: the job's file says it ended), job { id, label, kind, folder }, backup_privilege, parts_removed (parts and sidecars of unfinished files that went), parts_left (parts and sidecars of the job's pattern still in its folder: another job's or ones its record does not name, never deleted), records_deleted (true: its file list and log are gone), elapsed_ms. Refused as resume refuses (window_admin, unproven, other_serial, open_in_window, ended, other_pc, records, source_gone, not_same_dest); a job whose source is not here cannot be ended this way: forget lets it go instead.",
    notes: &["The window offers Stop only while a job runs, with its source and destination there; this is that Stop, for a job that waits. A part deleted is the unfinished copy of a file the rescue had not saved yet: the file itself was never saved, and resuming instead would carry on from it."],
    ..Cmd::EMPTY
};

const FORGET: Cmd = Cmd {
    name: "forget",
    purpose: "Let an unfinished rescue job go as VibeRescue's window's Forget it does: its job file is saved as stopped (so it is never offered or resumed again) and its file list and log are deleted. Nothing on the source or the destination is touched: what was copied and any unfinished parts stay in the job folder.",
    args: &[JOB_ARG],
    examples: &["forget 3f2a91c04b7e"],
    result: "summary, job { id, label, kind }, status (stopped), records_deleted (how many of the job's record files went: its file list, log, their kept-aside copies and the command line's record of placed files). Refused: ended, other_pc, damaged (its job file is not in shape: nothing is changed), open_in_window (busy: a window or a run holds it), records (a record file is not a plain file of VibeRescue's own: nothing deleted).",
    ..Cmd::EMPTY
};

const DELETE_JOB: Cmd = Cmd {
    name: "delete-job",
    purpose: "Delete a rescue job's file from VibeRescue's data folder, as the window's Delete does: the job file (the customer's name if one was typed, both disks, where it went) and any record files of it that are left. A job that still says unfinished but that nothing holds (a crash left it so) is deleted too, as the window deletes it, and can then never be resumed. Nothing copied is touched.",
    args: &[JOB_ARG],
    examples: &["delete-job 3f2a91c04b7e"],
    result: "summary, job { id, label }, deleted (true: the job file is gone), records_deleted (how many record files of it went too), records_left (record files that could not be deleted: not a plain file of VibeRescue's own; error.code partial, state records, when any). Refused: other_pc, damaged, open_in_window (busy: a window or a run holds it), not_found.",
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The pre-flights this command line's check saved, newest first: whether each started a rescue, and how that job stands now.",
    options: &[core::limit(1, 1000, 20, "How many checks are listed.")],
    examples: &["history", "history --limit 5"],
    result: "summary (counts only), checks [ { id, made, expires, state (of state_values: saved, ready for run; claimed, a run took it and was cut short before the job's record was written: run takes it again once nobody holds that job; started; expired), kind, source (the source path the check judged), destination, job (the job's id, or null), job_status (of job_status_values, or null: unfinished, stopped, finished, gone: its job file is not there any more, unreadable) } ], checks_total, skipped (files that could not be read as pre-flights), more.",
    values: &[("state", CHECK_STATE_VALUES), ("job_status", JOB_STATUS_VALUES)],
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    purpose: "Start run or resume in the background and answer at once with the run's id: a rescue takes hours. status, stop and runs follow it; the job's id is in its run file once it began.",
    result: "summary, run { id, file, pid, pid_started, command }. The run file (in VibeRescue's runs folder, or at start's --out; status reads it) says state waiting, running (progress: the job's counts and current, the file being copied as a path below the source), then done, stopped, paused, failed or interrupted, with the run's answer at the end. While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. The id's form is checked at once; the background copy judges everything (the check or the job, the source, the destination) before it makes anything, and its run file ends failed with the refusal when it refuses. A link at VibeRescue's own runs folder refuses background runs (error.state link).",
    ..core::START
};

const STATUS: Cmd = Cmd {
    purpose: "The state of a background run or resume, rebuilt from its run file.",
    result: "summary, state (of state_values), stale (true: a going run whose process is gone), quiet_ms, settled (true: this status found the run's process gone and marked its run file interrupted; the job stays unfinished: resume carries on), run { id, file, pid, pid_started, command, check, job }, progress { label, pass, tier, walking, files, done, partly, deferred, not_copied, needs_admin, bytes_total, bytes_done, bytes_written, health, current (the file being copied: a path below the source, data only; null once the run ended) }, end ({ state, pause_reason } at the end, else null), error { code, message, state } when the run did not finish its job. The job's own record (the window's) holds the customer's file list and log until the job ends; only the window's Stop or Forget removes them before.",
    values: &[("state", RUN_FILE_STATES), ("health", HEALTH_VALUES)],
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    purpose: "Ask a background run or resume to stop: it stops as VibeRescue's window does when it is closed (between files, or between reads of a long file), the job kept unfinished: resume, or the window's offer, carries on. Nothing is deleted and no process is ended.",
    result: "id, state (the state the run ended in: stopped; for a run that had ended already, that state), job. A run that does not answer within 10 seconds (a read Windows still waits on, on a failing disk) is left running: busy, state not_finished; it stops when that read ends.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    purpose: "List the background runs and resumes, newest first.",
    result: "summary, runs [ { id, file, state, stale, quiet_ms, command, job, progress { files, done, not_copied, bytes_done, bytes_total }, summary } ], runs_total, skipped (run files that could not be read), more. A run whose process is gone is marked interrupted as it is listed. Run files go 30 days after they were made.",
    ..core::RUNS
};

/// The background copy of `start run|resume`: `_detached <id> <file> <command> ...`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    hidden: true,
    starts: true,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    ..Cmd::EMPTY
};

/// The background copy's command word.
pub const CHILD: &str = "_detached";

/// Every `error.state` word VibeRescue's command line gives beyond core's.
const STATES: &[&str] = &[
    "needs_admin",
    "ambiguous_name",
    "not_local",
    "network_drive",
    "not_answering",
    "link_on_path",
    "placeholder",
    "exe_disk",
    "exe_disk_unknown",
    "checking",
    "lock_failed",
    "time_limit",
    PROFILE_OFF_PC,
    "dev_home",
    // the writers (run, resume)
    "unknown_folder",
    "not_a_folder",
    "damaged",
    "other_pc",
    "expired",
    "used",
    "changed",
    "needs_skip_denied",
    "dest_link",
    "dest_not_folder",
    "dest_not_answering",
    "dest_unknown",
    "cloud_folder",
    "inside_source",
    "holds_source",
    "same_disk",
    "unproven",
    "other_serial",
    "check_unbound",
    "no_record",
    "store_untrusted",
    "not_enough_space",
    "window_admin",
    "open_in_window",
    "ended",
    "records",
    "source_gone",
    "not_same_dest",
    "dest_full",
    "dest_gone",
    "dest_changed",
    "stopped",
    "busy",
    "exists",
    // the guard's walk words (the destination walked again, the own folders held)
    "network",
    "odd_name",
    "too_deep",
    "not_found",
    // the run module's (start, status, stop, runs)
    "paused",
    "interrupted",
    "cap",
    "moved",
    "record_broken",
    "bad_settle",
    "live_run",
    "lock_broken",
    "slot_broken",
    "not_begun",
    "ended_at_start",
    "not_prepared",
    "not_ours",
    "not_ended",
    "bad_config",
    "place_refused",
    "place_moved",
    "place_unpinned",
    "other_build",
    "bad_name",
    "pending",
    "bad_body",
    "relative_place",
    "not_run_file",
    "running",
    "gone",
    "not_finished",
    "own_name",
];

/// VibeRescue's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "viberescue",
    title: "VibeRescue",
    exe: "VibeRescue-cli.exe",
    version: crate::VERSION,
    purpose: "Gets a person's files off a failing or foreign disk: finds the disks and user profiles, judges a planned rescue (whether the source can be read, how much is there, whether it fits and whether the destination may take it) and runs it with VibeRescue's own patient copy into a new folder on another disk or a share, resumable, with a report of what could not be saved; ends, forgets and deletes jobs as the window does. It only ever reads the source.",
    internal: INTERNAL,
    servers: "(VibeRescue's command line takes no share path, only drive letters: a destination on a share through the drive letter mapped to it)",
    commands: &[core::HELP, core::VERSION, SOURCES, CHECK, RUN, RESUME, END, FORGET, DELETE_JOB, JOBS, HISTORY, START, STATUS, STOP, RUNS, DETACHED],
    states: STATES,
    // A run file named by its path is read as an input file.
    reads_files: true,
    notes: &[
        "It writes only a rescue: run and resume make one new job folder on the destination (by handle, never through a link, never over a file) and VibeRescue's own records; check saves its pre-flight; end deletes a job's unfinished parts in its own job folder as the window's Stop does; forget and delete-job change only VibeRescue's own records of a job; nothing on a source is ever written, renamed or deleted. It never opens a window, a dialog or a UAC prompt and never asks for administrator rights: no helper, no elevated copy of itself, no raw disk access. In a shell the person already elevated it turns on that token's backup privilege (the window's helper's own step) and reads what the window reads after its one prompt, another user's profile included; a job started so is saved as needing administrator rights, as the window saves one. An elevated shell also writes VibeRescue's administrators-only record, HKLM\\\\SOFTWARE\\\\VibeRescue\\\\CommandLine (made by it, Administrators and SYSTEM write, Users read): the checks it bound and the jobs it started, so that no unelevated program can steer an elevated run through VibeRescue's data folder. It never starts a program but its own background copy (start), and never changes the window's settings.",
        "The network: a destination on a drive letter mapped to a share is written there, as the window writes a share it was given (an --out or --report file put on a mapped network drive is written there too); a source on a network drive is refused by the drive's type before anything opens it, and a share path given as text (\\\\server\\share) by its text; a job the window started on a share is resumed on that same share. Nothing else goes over the network. VibeRescue's own folders are named without Windows checking them, and a profile kept on a server is never opened: every command but help, version and sources then answers profile_off_pc, and an output into those folders is refused (own_folder) by its text alone. Not elevated, it reads what this account may read; another user's profile is needs_admin.",
        "A source may be a failing disk: one rescue runs at a time, and one lock per source disk keeps a check and a rescue of the same disk apart (busy, checking). check reads listings only, each with the window's own time limit and its cancel, never tries a read twice, and stops at --max; a rescue reads what the window's rescue reads, with the window's per-read limits and watchdog, and nothing more (no pre-read, no second pass of its own, no verify by reading the source again: each copy is checked by reading the destination back).",
        "Source files are opened for reading only, by handle, each proved to be the file the rescue's walk listed (its file id, size and last write; another is not copied, code 1006; a link on the way, code 4395): Windows may update their last-access time; nothing else on the source is written. Every output (--out, --report, start's --out) that would land on the source's disk is refused (inside_source, same_disk).",
        "Profile names and job labels are given (they are how a source is chosen); the name of a file or folder from inside a source is not, except the file a background run copies right now (status: current; the run file holds that relative path while the run goes, and it is cleared when the run ends or is settled; a run whose process is gone shows none) and, with --private, in a report: counts and sizes only. Disk and volume serial numbers only with --private (withheld names what was left out). Labels and names from the disk are cleaned and cut.",
        "The window's saved jobs are read read-only by jobs: a job's lock is never opened while the job may be resumed (in_use says unknown while a lock file is there), and a damaged job file is reported usable false and never repaired. run and resume take a job's lock as the window does, for the run only. Every command but help, version and sources first deletes, by handle, the job record files nobody needs any more: a rescue-<id>.placed whose job has ended or has no job file, and a rescue-<id>.files, .log or .placed with no job file at all whose lock nobody holds (a run killed before its job file was written); nothing else.",
        "While a job is unfinished, no command writes an --out file onto its source's volume or disk (same_disk), wherever that job came from; a source that is not mounted now is not there to be written.",
    ],
    on_panic: Some(panic_marks_run),
    on_refused: Some(copy_refused),
    run_id: Some(crate::cli_runs::is_id),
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

/// Whether two volumes are, or share, one physical disk.
pub type OneDiskFn = dyn Fn(&[u16], &[u16]) -> bool + Send + Sync;
/// The window's pair check of a source and a destination.
pub type PairFn = dyn Fn(&identity::Local, &Place) -> Verdict + Send + Sync;
/// Whether a verbatim path is on the network.
pub type NetworkFn = dyn Fn(&[u16]) -> bool + Send + Sync;
/// A network folder looked at as itself: its identity and file system, or Windows' code.
pub type NetFolderFn = dyn Fn(&[u16]) -> Result<(win::Ident, String), u32> + Send + Sync;
/// The share a path leads to.
pub type UncFn = dyn Fn(&[u16]) -> Option<Vec<u16>> + Send + Sync;
/// The local volume of a volume serial.
pub type SerialFn = dyn Fn(u64) -> Option<Vec<u16>> + Send + Sync;
/// A root folder opened for a walk by handle.
pub type RootFn = dyn Fn(&[u16]) -> Result<win::Handle, u32> + Send + Sync;
/// A detached copy of this exe started with these arguments in this folder.
pub type SpawnFn = dyn Fn(&[OsString], &Path) -> Result<crate::cli_runs::Process, String> + Send + Sync;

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
    /// The window's pair check of a source and a destination (`identity::check_pair`).
    pub pair: Box<PairFn>,
    /// Whether two volumes (`\\?\Volume{...}\`) are, or share, one physical disk (the same
    /// volume, or disks in common, `identity::disks_of`): an output there is on the source's disk.
    pub one_disk: Box<OneDiskFn>,
    /// Whether a verbatim path is on the network: a drive letter Windows' table says is mapped to
    /// a share (`GetDriveTypeW`: nothing opened), or a share's own path (`on_network`).
    pub network: Box<NetworkFn>,
    /// A destination folder on a share looked at as itself (never followed): its identity (the
    /// server's volume serial and file id) and its file system's name, or Windows' code
    /// (`ERROR_STOPPED_ON_SYMLINK` for a link) (`net_folder`).
    pub net_folder: Box<NetFolderFn>,
    /// The share a mapped drive path leads to (`\\server\share\...`, `identity::mapped_unc`), or a
    /// share path's own plain form (`unc_of`).
    pub unc_of: Box<UncFn>,
    /// The local volume whose serial a share reports: a share this PC serves itself
    /// (`volume_of_serial`, the low 32 bits matching too; nothing resolved, nothing sent).
    pub volume_of_serial: Box<SerialFn>,
    /// The root of a share's drive letter (`\\?\X:\`) or of a share (`\\?\UNC\server\share\`)
    /// opened as a folder for the walk by handle (`source::create`, read-only folder access).
    pub open_root: Box<RootFn>,
}

/// Two volumes are one disk: the same volume, or physical disks in common.
pub fn one_disk(a: &[u16], b: &[u16]) -> bool {
    same_guid(a, b) || matches!((identity::disks_of(a), identity::disks_of(b)), (Some(x), Some(y)) if x.iter().any(|d| y.contains(d)))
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
    /// The token's backup privilege turned on (`helper::enable_backup`, the window's helper's own
    /// step), asked only when `elevated` is `Some(true)` (`admin_reads`); never a way to raise a
    /// process.
    pub backup: Box<dyn Fn() -> Result<(), u32> + Send + Sync>,
    /// The admin-only record store (`HklmStore`; a fake in tests): a check made in an elevated
    /// shell is bound there, a job an elevated run started is recorded there.
    pub store: Box<dyn AdminStore>,
    /// Whether Windows, Program Files and the Startup folders are protected: unless the token
    /// clearly says it is not elevated.
    pub protect_system: bool,
    /// The engine's times and sizes (`Timing::real`; the tests' clock is faster).
    pub timing: crate::engine::Timing,
    /// `start`: a detached copy of this exe (`cli_runs::spawn_detached`; a stand-in in tests).
    pub spawn: Box<SpawnFn>,
    /// Whether a process (pid, start) still runs (`cli_runs::process_alive`).
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// A dev-hooks build started without VIBERESCUE_DEV_HOME: every command but help and version
    /// is refused (`dev_home`), so live checks never touch the real profile's folders.
    pub dev_home_required: bool,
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
            pair: Box::new(identity::check_pair),
            one_disk: Box::new(one_disk),
            network: Box::new(on_network),
            net_folder: Box::new(net_folder),
            unc_of: Box::new(unc_of),
            volume_of_serial: Box::new(volume_of_serial),
            open_root: Box::new(|p: &[u16]| crate::source::create(p, true, false)),
        };
        let folders = folders();
        let state = folders.state.clone();
        Services {
            disk: Arc::new(disk),
            profiles: Box::new(|vols: &[Vol]| {
                let vols = vols.to_vec();
                within(PROFILES_WAIT, move || crate::profiles::profiles(&vols, crate::profiles::VOLUME_LIMIT))
            }),
            folders,
            pc: win::machine_guid(),
            write: Box::new(guard::write_output),
            elevated: guard::elevation(),
            backup: Box::new(crate::helper::enable_backup),
            store: real_store(&state),
            protect_system: guard::elevation() != Some(false),
            timing: crate::engine::Timing::real(),
            spawn: Box::new(crate::cli_runs::spawn_detached),
            alive: Box::new(crate::cli_runs::process_alive),
            dev_home_required: dev_home_missing(),
        }
    }
}

/// Live checks only: a dev-hooks build started without VIBERESCUE_DEV_HOME. Never in a shipped
/// build (always false there).
fn dev_home_missing() -> bool {
    #[cfg(feature = "dev-hooks")]
    {
        std::env::var_os("VIBERESCUE_DEV_HOME").is_none_or(|h| h.is_empty())
    }
    #[cfg(not(feature = "dev-hooks"))]
    {
        false
    }
}

/// Live checks only (dev-hooks builds with VIBERESCUE_DEV_ANY_DISK set, never shipped): the disk
/// checks (the same disk, the Windows volume) are lifted for these paths when every one of them
/// lies inside the folder that holds VIBERESCUE_DEV_HOME (a scratch "disk" and destination on the
/// one disk of a test PC). Anywhere else, and in every shipped build, they stay.
#[allow(unused_variables)]
pub(crate) fn dev_any_disk(paths: &[&[u16]]) -> bool {
    #[cfg(feature = "dev-hooks")]
    if std::env::var_os("VIBERESCUE_DEV_ANY_DISK").is_some()
        && let Some(home) = std::env::var_os("VIBERESCUE_DEV_HOME")
        && let Some(scratch) = PathBuf::from(home).parent().map(Path::to_path_buf)
        && let Ok(c) = guard::check_path(&scratch, Path::new(""), &Strict)
    {
        use std::os::windows::ffi::OsStrExt;
        let root: Vec<u16> = c.as_path().as_os_str().encode_wide().collect();
        return !paths.is_empty() && root.len() > 7 && paths.iter().all(|p| identity::inside(&win::verbatim(p), &root));
    }
    false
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

/// Whether this run reads with administrator rights: the shell the person started it in is
/// already elevated and the token's backup privilege is now on (`Services::backup`, the window's
/// helper's own step). Never asked of a token that is not clearly elevated; there is no route here
/// to raise one (F6: no UAC prompt, no elevated copy of itself, no helper).
pub fn admin_reads(s: &Services) -> bool {
    s.elevated == Some(true) && (s.backup)().is_ok()
}

/// A verbatim path on the network: a share's own path, or a drive letter Windows' table of drives
/// says is mapped to one (`GetDriveTypeW`: nothing is opened, nothing is sent).
pub fn on_network(path: &[u16]) -> bool {
    let p = win::plain(path);
    if p.len() >= 2 && p[0] == win::BACKSLASH && p[1] == win::BACKSLASH {
        return true;
    }
    p.len() >= 2 && p[1] == u16::from(b':') && char::from_u32(u32::from(p[0])).is_some_and(|c| c.is_ascii_alphabetic() && drive_type(c) == 4)
}

/// A destination folder on a share looked at as itself (`itself`: attributes only, never followed;
/// a link is `ERROR_STOPPED_ON_SYMLINK`): its identity and its file system's name.
pub fn net_folder(path: &[u16]) -> Result<(win::Ident, String), u32> {
    let (id, fs) = itself_fs(path)?;
    Ok((id.unwrap_or_default(), fs))
}

/// The share a path leads to: a mapped drive's (`identity::mapped_unc`, Windows' own answer from
/// its table of connections), or a share path's own plain form.
pub fn unc_of(path: &[u16]) -> Option<Vec<u16>> {
    identity::mapped_unc(path).or_else(|| {
        let p = win::plain(path);
        (p.len() > 2 && p[0] == win::BACKSLASH && p[1] == win::BACKSLASH).then_some(p)
    })
}

/// The local volume whose serial a share reports: a share this PC serves. Matched on the low 32
/// bits too (a server that does not answer `FileIdInfo` gives the 32-bit serial, which is the low
/// half of a local volume's 64-bit one): a near match counts as this PC (fail closed).
pub fn volume_of_serial(serial: u64) -> Option<Vec<u16>> {
    identity::volumes().into_iter().find(|g| win::open_meta(g).ok().and_then(|h| win::handle_ident(&h)).is_some_and(|id| id.serial != 0 && (id.serial == serial || id.serial as u32 == serial as u32)))
}

/// Where a destination folder on a share lives, as the window's `identity::place_of` tells it but
/// with nothing resolved: a share whose volume serial is one of this PC's own volumes (`volume_of_serial`)
/// is this PC serving that volume (judged as that local volume, so the source's own disk through
/// a share is the same disk); a share whose server Windows' connection table names as this PC
/// (its own names or a loopback literal, `identity::is_this_pc` with no lookup) is this PC too: an
/// admin share `X$` is that drive's volume, any other must be found by its serial; anything else is
/// another machine (`Place::Remote`). A serial of 0, or this PC by name with its volume not found,
/// cannot be judged: `Err("dest_unknown")` (the window refuses that case too).
pub fn net_place(disk: &Disk, ident: win::Ident, fs: String, unc: Option<Vec<u16>>) -> Result<Place, &'static str> {
    if ident.serial == 0 {
        return Err("dest_unknown");
    }
    let local = |guid: Vec<u16>| Place::Local(identity::Local { final_path: guid.clone(), disks: (disk.disks_of)(&guid), guid, ident, fs: fs.clone() });
    if let Some(guid) = (disk.volume_of_serial)(ident.serial) {
        return Ok(local(guid));
    }
    let unc = unc.unwrap_or_default();
    if let Some((server, share)) = identity::unc_parts(&unc)
        && identity::is_this_pc(&server, &identity::own_names(), &[], &[])
    {
        return match identity::admin_share(&share).and_then(|l| local_volume(l as u16)) {
            Some(guid) => Ok(local(guid)),
            None => Err("dest_unknown"),
        };
    }
    Ok(Place::Remote { unc, fs })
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
pub(crate) fn dos_target(letter: u16) -> Option<Vec<u16>> {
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
pub(crate) fn inside_by_share(path: &Path, folders: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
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

// ---------- the admin-only record store (the elevated-shell rule, 2026-11-26) ----------

/// Records an elevated command keeps where no unelevated program of the account can write: what
/// it bound (a check made in an elevated shell: its file's SHA-256) and what it started (a job run
/// with an elevated token: its source's and job folder's identities). VibeRescue's helper keeps no
/// store of its own (it is a pipe that opens files), so this is the smallest admin-only place:
/// `HKLM\SOFTWARE\VibeRescue\CommandLine`, made by the elevated command with a protected DACL
/// (Administrators and SYSTEM full, Users read). Unelevated, `put` fails and nothing asks it to. An
/// existing key is trusted only when its owner is Administrators or SYSTEM and nobody else but
/// TrustedInstaller may write to it (`sd_trusted`); else every call fails (`store_untrusted`). A
/// dev-hooks build keeps it in its dev home instead (`DevStore`): no dev exe writes HKLM.
pub trait AdminStore: Send + Sync {
    /// Whether the store may be trusted: Ok when it is not there yet (the first `put` makes it
    /// admin-only) or is admin-only; Err(`store_untrusted`) otherwise.
    fn trusted(&self) -> Result<(), &'static str>;
    /// Writes one record (`check-<id>`, `job-<id>`).
    fn put(&self, name: &str, value: &str) -> Result<(), u32>;
    /// Reads one record.
    fn get(&self, name: &str) -> Option<String>;
    /// Reads one record and deletes it (a binding is used once). None: not there, or it could not
    /// be deleted (then it is not used either).
    fn take(&self, name: &str) -> Option<String>;
    /// The records' names (at most `STORE_CAP` + some: for the prune).
    fn names(&self) -> Vec<String>;
}

/// The most records kept: past it the oldest go first (`companion_run::prune_store`).
pub const STORE_CAP: usize = 500;

/// Why the store is not used.
pub const STORE_UNTRUSTED: &str = "store_untrusted";

/// The store's key below HKLM.
pub const STORE_KEY: &str = r"SOFTWARE\VibeRescue\CommandLine";

/// The real store (`AdminStore`): the registry key `STORE_KEY`, its values REG_SZ. Not in a
/// dev-hooks build's services (`DevStore`).
#[cfg_attr(feature = "dev-hooks", allow(dead_code))]
pub struct HklmStore;

/// A record's text read from the store: at most this long.
const RECORD_CAP: usize = 512;

/// A protected DACL for the store's key: Administrators and SYSTEM full control, Users read; and
/// the descriptor that holds it (the buffers live as long as the value).
struct AdminOnly {
    _sids: Vec<[u64; 9]>,
    _acl: Vec<u64>,
    sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR>,
}

fn admin_only() -> Option<AdminOnly> {
    use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid};
    use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_READ};
    descriptor(&[(WinBuiltinAdministratorsSid, KEY_ALL_ACCESS), (WinLocalSystemSid, KEY_ALL_ACCESS), (WinBuiltinUsersSid, KEY_READ)], WinBuiltinAdministratorsSid)
}

/// A protected, absolute descriptor in memory: these well-known SIDs allowed these rights (each
/// inherited by subkeys), and this owner.
fn descriptor(aces: &[(windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE, u32)], owner: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Option<AdminOnly> {
    use windows_sys::Win32::Security::{ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CreateWellKnownSid, InitializeAcl, InitializeSecurityDescriptor, OBJECT_INHERIT_ACE, SE_DACL_PROTECTED, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner};
    let mut sids = vec![[0u64; 9]; aces.len() + 1];
    for (sid, kind) in sids.iter_mut().zip(aces.iter().map(|a| a.0).chain([owner])) {
        let mut n = 72u32;
        // SAFETY: a 72-byte buffer (any well-known SID fits in 68).
        if unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut n) } == 0 {
            return None;
        }
    }
    let mut acl = vec![0u64; 128];
    let pacl = acl.as_mut_ptr() as *mut ACL;
    let inherit = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    // SAFETY: a 1 KiB ACL buffer; one ACE per SID above.
    unsafe {
        if InitializeAcl(pacl, 1024, ACL_REVISION) == 0 {
            return None;
        }
        for (sid, rights) in sids.iter_mut().zip(aces.iter().map(|a| a.1)) {
            if AddAccessAllowedAceEx(pacl, ACL_REVISION, inherit, rights, sid.as_mut_ptr().cast()) == 0 {
                return None;
            }
        }
    }
    let mut sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
    let psd = (&mut *sd as *mut windows_sys::Win32::Security::SECURITY_DESCRIPTOR).cast();
    let owner_sid = sids.last_mut()?.as_mut_ptr().cast();
    // SAFETY: a descriptor in our memory with the DACL and owner above, protected from inheritance.
    unsafe {
        if InitializeSecurityDescriptor(psd, 1) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 || SetSecurityDescriptorOwner(psd, owner_sid, 0) == 0 || SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0 {
            return None;
        }
    }
    Some(AdminOnly { _sids: sids, _acl: acl, sd })
}

/// TrustedInstaller's SID (`S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`) as
/// its bytes.
fn trusted_installer() -> Vec<u8> {
    let mut b = vec![1u8, 6, 0, 0, 0, 0, 0, 5];
    for sub in [80u32, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464] {
        b.extend(sub.to_le_bytes());
    }
    b
}

/// Rights that let a holder change a key or its values: set and create, link, delete, change its
/// DACL or owner, and the generic write and all.
const KEY_WRITE_BITS: u32 = 0x2 | 0x4 | 0x20 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x4000_0000 | 0x1000_0000;

/// A security descriptor the store may trust: its owner is Administrators or SYSTEM, it has a DACL,
/// and every allow ACE that grants any write right names Administrators, SYSTEM or TrustedInstaller
/// (deny ACEs change nothing; any other kind of ACE is not understood here: refused).
///
/// # Safety
/// `psd` points at a valid security descriptor.
unsafe fn sd_trusted(psd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR) -> bool {
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetLengthSid, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsWellKnownSid, PSID, WinBuiltinAdministratorsSid, WinLocalSystemSid};
    let admin_or_system = |sid: PSID| unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0 };
    let ti = trusted_installer();
    let is_ti = |sid: PSID| unsafe { GetLengthSid(sid) as usize == ti.len() && std::slice::from_raw_parts(sid as *const u8, ti.len()) == ti.as_slice() };
    let (mut owner, mut defaulted): (PSID, i32) = (std::ptr::null_mut(), 0);
    // SAFETY: per the caller; out pointers into the descriptor.
    unsafe {
        if GetSecurityDescriptorOwner(psd, &mut owner, &mut defaulted) == 0 || owner.is_null() || !admin_or_system(owner) {
            return false;
        }
        let (mut present, mut dacl): (i32, *mut ACL) = (0, std::ptr::null_mut());
        if GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 || dacl.is_null() {
            return false; // no DACL: anyone may write
        }
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() {
                return false;
            }
            match (*(ace as *const ACE_HEADER)).AceType {
                0 => {
                    let a = ace as *const ACCESS_ALLOWED_ACE;
                    let sid = std::ptr::addr_of!((*a).SidStart) as PSID;
                    if (*a).Mask & KEY_WRITE_BITS != 0 && !admin_or_system(sid) && !is_ti(sid) {
                        return false;
                    }
                }
                1 => {}
                _ => return false,
            }
        }
    }
    true
}

/// Whether an open key may be trusted (`sd_trusted` on its owner and DACL, read by its handle).
fn key_trusted(hk: windows_sys::Win32::System::Registry::HKEY) -> bool {
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::System::Registry::RegGetKeySecurity;
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut need = 0u32;
    // SAFETY: a size query on our key.
    unsafe { RegGetKeySecurity(hk, info, std::ptr::null_mut(), &mut need) };
    if need == 0 || need > 64 * 1024 {
        return false;
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: an 8-aligned buffer of `need` bytes or more.
    if unsafe { RegGetKeySecurity(hk, info, buf.as_mut_ptr().cast(), &mut need) } != 0 {
        return false;
    }
    // SAFETY: the descriptor Windows wrote into our buffer.
    unsafe { sd_trusted(buf.as_mut_ptr().cast()) }
}

/// The store's key opened (with `access` beside reading) and trusted, or why not: None when it is
/// not there, Err when it is there and not admin-only.
fn store_key(access: u32) -> Result<Option<Key>, &'static str> {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegOpenKeyExW};
    let mut hk = std::ptr::null_mut();
    let path = win::z(&win::w(STORE_KEY));
    // SAFETY: an open of the store's key; closed by `Key`.
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ | access, &mut hk) } {
        0 => {
            let key = Key(hk);
            if key_trusted(key.0) { Ok(Some(key)) } else { Err(STORE_UNTRUSTED) }
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        _ => Err(STORE_UNTRUSTED),
    }
}

impl AdminStore for HklmStore {
    fn trusted(&self) -> Result<(), &'static str> {
        store_key(0).map(|_| ())
    }

    fn put(&self, name: &str, value: &str) -> Result<(), u32> {
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCreateKeyExW, RegSetValueExW};
        let sec = admin_only().ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_SECURITY_DESCR)?;
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let path = win::z(&win::w(STORE_KEY));
        let mut hk = std::ptr::null_mut();
        let mut disposition = 0u32;
        // SAFETY: a NUL-terminated path, the attributes above; the key is closed by `Key`.
        let r = unsafe { RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_SET_VALUE, &sa, &mut hk, &mut disposition) };
        if r != 0 {
            return Err(r);
        }
        let key = Key(hk);
        // The DACL above is applied only to a key made now: one that was there is written only
        // when it is admin-only (`sd_trusted`), and a new one is checked the same way.
        if !key_trusted(key.0) {
            return Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
        }
        let n = win::z(&win::w(name));
        let v = win::z(&win::w(value));
        // SAFETY: a NUL-terminated name and a REG_SZ of the given byte length on our key.
        let r = unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) };
        if r == 0 { Ok(()) } else { Err(r) }
    }

    fn get(&self, name: &str) -> Option<String> {
        let key = store_key(0).ok().flatten()?;
        key.text_units(&win::w(name)).map(|u| win::lossy(&u)).filter(|t| t.chars().count() <= RECORD_CAP)
    }

    fn take(&self, name: &str) -> Option<String> {
        use windows_sys::Win32::System::Registry::{KEY_SET_VALUE, RegDeleteValueW};
        let key = store_key(KEY_SET_VALUE).ok().flatten()?;
        let value = key.text_units(&win::w(name)).map(|u| win::lossy(&u)).filter(|t| t.chars().count() <= RECORD_CAP)?;
        let n = win::z(&win::w(name));
        // SAFETY: a NUL-terminated value name on our key.
        (unsafe { RegDeleteValueW(key.0, n.as_ptr()) } == 0).then_some(value)
    }

    fn names(&self) -> Vec<String> {
        store_key(0).ok().flatten().map(|k| k.value_names().into_iter().take(STORE_CAP + 64).map(|n| win::lossy(&n)).collect()).unwrap_or_default()
    }
}

/// A dev-hooks build's store (live checks only, never shipped): the same records in a file of the
/// dev home's own data folder, through the guard's own-folder writer. No dev exe has a route to
/// the real key (pe.rs: its import table holds none of the registry writes).
#[cfg(feature = "dev-hooks")]
pub struct DevStore(pub PathBuf);

#[cfg(feature = "dev-hooks")]
impl DevStore {
    const FILE: &'static str = "dev-admin-store.json";

    fn read(&self) -> std::collections::BTreeMap<String, String> {
        guard::own_folder(&self.0, &[], false).ok().and_then(|f| f.read_capped(Self::FILE, 1 << 20).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write(&self, m: &std::collections::BTreeMap<String, String>) -> Result<(), u32> {
        let body = serde_json::to_vec_pretty(m).map_err(|_| windows_sys::Win32::Foundation::ERROR_INVALID_DATA)?;
        let f = guard::own_folder(&self.0, &[], true).map_err(|_| windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)?;
        f.write(Self::FILE, &body, true).map_err(|_| windows_sys::Win32::Foundation::ERROR_WRITE_FAULT)
    }
}

#[cfg(feature = "dev-hooks")]
impl AdminStore for DevStore {
    fn trusted(&self) -> Result<(), &'static str> {
        Ok(())
    }
    fn put(&self, name: &str, value: &str) -> Result<(), u32> {
        let mut m = self.read();
        m.insert(name.into(), value.into());
        self.write(&m)
    }
    fn get(&self, name: &str) -> Option<String> {
        self.read().get(name).cloned()
    }
    fn take(&self, name: &str) -> Option<String> {
        let mut m = self.read();
        let v = m.remove(name)?;
        self.write(&m).ok().map(|_| v)
    }
    fn names(&self) -> Vec<String> {
        self.read().into_keys().collect()
    }
}

/// The store a build uses: the real key, or a dev-hooks build's dev home (`DevStore`).
fn real_store(state: &Path) -> Box<dyn AdminStore> {
    #[cfg(feature = "dev-hooks")]
    {
        Box::new(DevStore(state.to_path_buf()))
    }
    #[cfg(not(feature = "dev-hooks"))]
    {
        let _ = state;
        Box::new(HklmStore)
    }
}

/// The shell is elevated, or cannot tell (`cli_guard::elevation` unreadable): the elevated-shell
/// rule applies (fail closed). An elevated token reads other users' folders by itself (the
/// Administrators group), with the backup privilege more so.
pub fn elevated_shell(s: &Services) -> bool {
    s.elevated != Some(false)
}

/// A pre-flight's binding record: `<SHA-256 of the file's bytes, hex> <made, ms>`.
pub fn check_record(id: &str) -> String {
    format!("check-{id}")
}

/// A job's admin-side record: `<source serial> <source root id> <job folder serial> <job folder id>
/// <made, ms>`.
pub fn job_record(id: &str) -> String {
    format!("job-{id}")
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
    itself_fs(path).map(|(id, _)| id)
}

/// `itself`, and the file system's name of the volume or share it is on (from the same handle).
fn itself_fs(path: &[u16]) -> Result<(Option<win::Ident>, String), u32> {
    use windows_sys::Win32::Foundation::ERROR_STOPPED_ON_SYMLINK;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileInformationByHandleEx, GetVolumeInformationByHandleW, OPEN_EXISTING};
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
    let mut name = [0u16; 64];
    // SAFETY: the open handle and a buffer for the file system's name; the rest not asked for.
    let fs = if unsafe { GetVolumeInformationByHandleW(h.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32) } != 0 {
        win::lossy(&name[..name.iter().position(|&c| c == 0).unwrap_or(0)])
    } else {
        String::new()
    };
    Ok((win::handle_ident(&h), fs))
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
        on_network(path)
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
    Check { source: OsString, to: OsString, max: Duration, private: bool, disks_differ: bool },
    Jobs { private: bool },
    /// `run <check id>`, `resume <job>` (`check` is false), foreground, started or the copy.
    Rescue { id: String, check: bool, opts: RunLine },
    /// `end <job>`: the window's Stop.
    End { job: String, disks_differ: bool },
    /// `forget <job>`: the window's Forget it.
    Forget(String),
    /// `delete-job <job>`: the window's Delete at a job's end.
    DeleteJob(String),
    History { limit: usize },
    Status(OsString),
    Stop(String),
    Runs(usize),
    /// help and version, which `cli_core` answers itself.
    Other,
}

/// The options of `run` and `resume`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunLine {
    pub skip_denied: bool,
    pub customer: Option<String>,
    pub private: bool,
    pub max: Duration,
    /// `resume --disks-differ`: the window's Resume anyway (never on `run`: its check binds it).
    pub disks_differ: bool,
}

/// A parsed line as VibeRescue's own: `check`'s `--to` is required; a run's id is a check id, a
/// resume's a job id; `--max` is 110 s in the foreground and a day under `start`.
pub fn line(p: &core::Parsed) -> Result<Line, Usage> {
    Ok(match p.name() {
        "sources" => Line::Sources { private: p.flag("--private") },
        "jobs" => Line::Jobs { private: p.flag("--private") },
        "check" => {
            let Some(to) = p.text("--to") else {
                return Err(core::usage(&APP, Some(CHECK.name), &format!("check needs --to, the destination folder, for example: {} {}.", APP.exe, CHECK.examples[0]), None));
            };
            Line::Check { source: p.args[0].clone(), to: to.to_os_string(), max: p.duration("--max").unwrap_or(Duration::from_secs(110)), private: p.flag("--private"), disks_differ: p.flag("--disks-differ") }
        }
        name @ ("end" | "forget" | "delete-job") => {
            let id = p.args[0].to_str().map(str::to_string).unwrap_or_default();
            if !crate::companion_run::is_job_id(&id) {
                return Err(core::usage(&APP, Some(name), &format!("{name} takes a job's id as jobs lists it (12 lower-case hex digits), for example: {} {name} 3f2a91c04b7e.", APP.exe), Some(p.args[0].as_os_str())));
            }
            match name {
                "end" => Line::End { job: id, disks_differ: p.flag("--disks-differ") },
                "forget" => Line::Forget(id),
                _ => Line::DeleteJob(id),
            }
        }
        name @ ("run" | "resume") => {
            let check = name == "run";
            let id = p.args[0].to_str().map(str::to_string).unwrap_or_default();
            let fits = if check { crate::companion_run::is_check_id(&id) } else { crate::companion_run::is_job_id(&id) };
            if !fits {
                let (what, example) = if check { ("the check id a saved check answered (16 lower-case hex digits)", RUN.examples[0]) } else { ("a job's id as jobs lists it (12 lower-case hex digits)", RESUME.examples[0]) };
                return Err(core::usage(&APP, Some(name), &format!("{name} takes {what}, for example: {} {example}.", APP.exe), Some(p.args[0].as_os_str())));
            }
            let background = p.started_by().is_some();
            let max = p.duration("--max").unwrap_or(if background { crate::companion_run::BACKGROUND_MAX } else { Duration::from_secs(110) });
            if !background && max.as_millis() > u128::from(crate::companion_run::FOREGROUND_MAX_MS) {
                return Err(core::usage(&APP, Some(name), "--max in the foreground is at most 1h; start runs a rescue in the background for up to a day.", None));
            }
            let customer = p.text("--customer").map(|c| crate::text::clean_max(&c.to_string_lossy(), 120));
            Line::Rescue { id, check, opts: RunLine { skip_denied: p.flag("--skip-denied"), customer, private: p.flag("--private"), max, disks_differ: !check && p.flag("--disks-differ") } }
        }
        "history" => Line::History { limit: p.number("--limit").unwrap_or(20) as usize },
        "status" => Line::Status(p.args[0].clone()),
        "stop" => Line::Stop(p.args[0].to_string_lossy().into_owned()),
        "runs" => Line::Runs(p.number("--limit").unwrap_or(20) as usize),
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
    // No output ever lands on the source's disk (RESCUEW-N-3): judged before anything is written.
    if !s.dev_home_required
        && !state_off_pc
        && let Some(refused) = output_on_source(args, s)
    {
        return refused;
    }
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
    // The background machinery's hooks get no services: the runs folder for them.
    let _ = STATE_DIR.set(s.folders.state.clone());
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| {
        let by = call.parsed().started_by();
        // The commands that read a source (or end a job, which proves it again) read with the
        // elevated shell's backup privilege when there is one; `start` itself reads nothing (its
        // background copy turns it on in its own process).
        // (`jobs` asks too: whether an admin job's resume would read is whether the privilege is
        // really there.)
        let reads = matches!(l, Line::Sources { .. } | Line::Check { .. } | Line::End { .. } | Line::Jobs { .. }) || (matches!(l, Line::Rescue { .. }) && by != Some("start"));
        let admin = reads && !s.dev_home_required && !state_off_pc && admin_reads(s);
        // Every elevated command prunes the administrators' record (bindings of checks gone or
        // expired, the oldest past the cap).
        if !matches!(l, Line::Other) && !s.dev_home_required && !state_off_pc && elevated_shell(s) {
            crate::companion_run::prune_store(s);
        }
        match l {
            // Live checks only: a dev-hooks build never touches the real profile's folders.
            Line::Other => Outcome { result: None, error: None },
            _ if s.dev_home_required => Outcome::fail(Failure::refused("This build is for live checks only and needs its dev home, so nothing was read or written.", "dev_home")),
            _ if state_off_pc && !matches!(l, Line::Sources { .. }) => Outcome::fail(Failure::refused("VibeRescue's own folder is not on this PC (this user's profile is kept on a server), so nothing was read or written there.", PROFILE_OFF_PC)),
            Line::Sources { private } => sources(private, s, call),
            Line::Check { source, to, max, private, disks_differ } => {
                crate::companion_run::prune_orphans(&s.folders.state);
                check(&source, &to, CheckWant { max, private, disks_differ, admin }, s, call)
            }
            Line::End { job, disks_differ } => {
                crate::companion_run::prune_orphans(&s.folders.state);
                crate::companion_run::end(s, &call.world.protected, &job, disks_differ, admin)
            }
            Line::Forget(job) => {
                crate::companion_run::prune_orphans(&s.folders.state);
                crate::companion_run::forget(s, &job)
            }
            Line::DeleteJob(job) => {
                crate::companion_run::prune_orphans(&s.folders.state);
                crate::companion_run::drop_job(s, &job)
            }
            Line::Jobs { private } => {
                crate::companion_run::prune_orphans(&s.folders.state);
                jobs(private, s, call, admin)
            }
            Line::History { limit } => {
                crate::companion_run::prune_orphans(&s.folders.state);
                history(limit, s, call)
            }
            Line::Rescue { .. } if by == Some("start") => start_cmd(&l, call, s),
            Line::Rescue { .. } if by == Some(CHILD) => detached(&l, call, s, admin),
            Line::Rescue { id, check, opts } => {
                crate::companion_run::prune_orphans(&s.folders.state);
                foreground(&id, check, &opts, call, s, admin)
            }
            Line::Status(arg) => {
                crate::companion_run::prune_orphans(&s.folders.state);
                status_cmd(&arg, call, s)
            }
            Line::Stop(id) => {
                crate::companion_run::prune_orphans(&s.folders.state);
                stop_cmd(&id, call, s)
            }
            Line::Runs(limit) => {
                crate::companion_run::prune_orphans(&s.folders.state);
                runs_cmd(limit, call, s)
            }
        }
    })
}

// ---------- no output on the source's disk (RESCUEW-N-3) ----------

/// A drive path (`\\?\X:\...`) in GUID form (`\\?\Volume{...}\...`), from the mount manager
/// (nothing on the disk is read); None for a drive that is no local fixed or removable disk.
fn guid_form(units: &[u16]) -> Option<Vec<u16>> {
    if units.len() < 7 || units[5] != u16::from(b':') {
        return None;
    }
    let mut g = local_volume(units[4])?;
    g.extend_from_slice(&units[7..]);
    Some(g)
}

/// Where an output file would really land: its folder (as it exists now) opened as the writers
/// open it (a junction followed), its final path in GUID form, and the file's name after it.
fn output_place(units: &[u16]) -> Option<Vec<u16>> {
    let parent = win::parent(units);
    let h = win::open_meta(parent).ok()?;
    let f = win::final_path(&h, true)?;
    Some(win::join(&f, win::file_name(units)))
}

/// The refusal of an output file (`--out`, `--report`, start's `--out`, a background copy's run
/// file) of any command that would land inside the source of `check` or `run`, or of any
/// unfinished job (R-6), (by its text or where its
/// folder really is: `inside_source`) or anywhere on the source's physical disk (`same_disk`: a
/// rescue never writes to the failing disk), before core runs the command and before anything is
/// written; nothing is written then, `--out` included. None: core judges the line as always.
fn output_on_source(args: &[OsString], s: &Services) -> Option<(String, i32)> {
    use crate::companion_run::{CHECK_CAP, CHECKS, CheckFile};
    let p = core::parse(&APP, args).ok()?;
    let cwd = std::env::current_dir().unwrap_or_default();
    // The sources an output must keep off: the command's own (from the argument, the check or the
    // job: its drive path and its GUID form), and every unfinished job's (R-6).
    let mut sources: Vec<(Vec<u16>, Vec<u16>)> = Vec::new();
    match p.name() {
        "check" => {
            if let Some(u) = guard::check_path(Path::new(&p.args[0]), &cwd, &Strict).ok().map(|c| units(&c))
                && let Some(g) = guid_form(&u)
            {
                sources.push((u, g));
            }
        }
        "run" => {
            let f = p.args[0].to_str().and_then(|id| guard::own_folder(&s.folders.state, &[CHECKS], false).ok()?.read_capped(&format!("{id}.json"), CHECK_CAP).ok()).and_then(|b| serde_json::from_slice::<CheckFile>(&b).ok());
            if let Some(u) = f.and_then(|f| win::units_unhex(&f.source.path))
                && let Some(g) = guid_form(&u)
            {
                sources.push((u, g));
            }
        }
        _ => {}
    }
    sources.extend(unfinished_sources(s));
    if sources.is_empty() {
        return None;
    }
    let shown = p.via.map_or(p.name(), |w| w.name);
    let opts: Vec<&Opt> = p.command.options.iter().chain(p.via.map_or(&[][..], |w| w.options)).collect();
    let has_out = opts.iter().any(|o| o.name == "--out") || (p.via.is_none() && !p.command.hidden);
    let mut outs: Vec<(&str, OsString)> = Vec::new();
    if has_out && let Some(v) = p.text("--out") {
        outs.push(("--out", v.to_os_string()));
    }
    if opts.iter().any(|o| o.name == "--report")
        && let Some(v) = p.text("--report")
    {
        outs.push(("--report", v.to_os_string()));
    }
    if p.via.is_some_and(|v| v.name == CHILD)
        && let Some(f) = p.via_args.get(1)
    {
        outs.push(("run file", f.clone()));
    }
    for (option, v) in outs {
        let Ok(c) = guard::check_path(Path::new(&v), &cwd, &Strict) else { continue };
        let ou = units(&c);
        let place = output_place(&ou);
        for (src_text, src_guid) in &sources {
            let Some(src_vol) = identity::guid_prefix(src_guid) else { continue };
            let inside = identity::inside(&ou, src_text) || identity::inside(&ou, src_guid) || place.as_ref().is_some_and(|f| identity::inside(f, src_guid));
            let on_disk = place.as_ref().and_then(|f| identity::guid_prefix(f)).is_some_and(|v| (s.disk.one_disk)(&v, &src_vol));
            let state = if inside {
                "inside_source"
            } else if on_disk && !dev_any_disk(&[&ou, src_text]) {
                "same_disk"
            } else {
                continue;
            };
            let sentence = if inside { "That output file would be written inside the source, and a rescue never writes to the source, so nothing was done." } else { "That output file would be written on the source's disk, and a rescue never writes to the failing disk, so nothing was done." };
            let f = Failure::refused(sentence, state).with_path(&c.shown()).with_detail(option.to_string());
            return Some((core::render::<()>(&APP, s.elevated, Some(shown), None, Some(&f)), 1));
        }
    }
    None
}

/// The sources of the unfinished jobs saved on this PC whose volume is mounted now (R-6): each job's
/// drive path (its volume's letter now, from the mount manager) and GUID form. A job whose volume
/// is not mounted is skipped: that disk is not there to be written.
fn unfinished_sources(s: &Services) -> Vec<(Vec<u16>, Vec<u16>)> {
    let Ok(st) = guard::own_folder(&s.folders.state, &[], false) else { return Vec::new() };
    let Ok(listing) = st.list(10_000) else { return Vec::new() };
    let mut out = Vec::new();
    for e in listing.entries.iter().filter(|e| e.is_plain_file()) {
        let Some(name) = e.name.to_str().filter(|n| n.starts_with("rescue-") && n.ends_with(".json")) else { continue };
        let Some(m) = st.read_capped(name, crate::state::META_CAP).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()).filter(|m| m.valid() && m.status == Status::Running) else { continue };
        let Some(rel) = win::units_unhex(&m.source.rel) else { continue };
        let vol = win::w(&m.source.volume_guid);
        let Some(letter) = letter_of_volume(&vol) else { continue };
        let guid = win::join(&vol, &rel);
        out.push((letter.map_or_else(|| guid.clone(), |l| win::join(&win::w(&format!(r"\\?\{l}:\")), &rel)), guid));
    }
    out
}

/// The first drive letter a volume (`\\?\Volume{...}\`) is mounted at now, from the mount manager
/// (nothing on the disk is read). None: no such volume mounted; Some(None): mounted, at no letter.
fn letter_of_volume(guid: &[u16]) -> Option<Option<char>> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNamesForVolumeNameW;
    identity::guid_prefix(guid)?;
    let z = win::z(guid);
    let mut buf = vec![0u16; 1024];
    let mut n = 0u32;
    // SAFETY: a NUL-terminated volume name and a buffer of the size given.
    if unsafe { GetVolumePathNamesForVolumeNameW(z.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut n) } == 0 {
        return None;
    }
    Some(buf.split(|&c| c == 0).find_map(|p| (p.len() == 3 && p[1] == u16::from(b':') && p[0] < 128).then(|| (p[0] as u8 as char).to_ascii_uppercase())))
}

// ---------- run and resume in the foreground ----------

/// What a rescue line asks for, as the writer takes it (the report file core checked).
fn want_of(opts: &RunLine, call: &Call, admin: bool) -> crate::companion_run::Want {
    crate::companion_run::Want { skip_denied: opts.skip_denied, report: call.file("--report").map(|f| (f.path.clone(), opts.customer.clone().unwrap_or_default())), private: opts.private, max: opts.max, disks_differ: opts.disks_differ, admin }
}

/// `run <check id>` / `resume <job>` in the foreground: one rescue at a time (the cap's slot held
/// for the run), to its end or `--max`.
fn foreground(id: &str, check: bool, opts: &RunLine, call: &Call, s: &Services, admin: bool) -> Outcome<J> {
    let cfg = runs_config(&s.folders.state, s.elevated);
    let host = RunHost { s, call };
    let _slot = match crate::cli_runs::foreground_slot(&cfg) {
        Ok(f) => f,
        Err(r) => return Outcome::fail(crate::cli_runs::Host::refuse(&host, r)),
    };
    let want = want_of(opts, call, admin);
    let stop = || false;
    let mut sink = |_: &crate::companion_run::Now| {};
    let hooks = crate::companion_run::Hooks { stop: &stop, progress: &mut sink };
    if check { crate::companion_run::run(s, &call.world.protected, id, &want, hooks) } else { crate::companion_run::resume(s, &call.world.protected, id, &want, hooks) }
}

// ---------- history ----------

/// `history`: the pre-flights saved, newest first, with how their jobs stand.
fn history(limit: usize, s: &Services, call: &Call) -> Outcome<J> {
    use crate::companion_run::{CHECK_TTL_MS, Mark};
    let (list, total, skipped) = match crate::companion_run::list_checks(&s.folders.state, limit) {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let now = win::now_ms();
    let state_folder = guard::own_folder(&s.folders.state, &[], false).ok();
    let job_status = |job: &str| -> &'static str {
        let Some(f) = &state_folder else { return "gone" };
        match f.read_capped(&format!("rescue-{job}.json"), crate::state::META_CAP) {
            Ok(b) => match serde_json::from_slice::<Meta>(&b).ok().filter(|m| m.valid() && m.id == job) {
                Some(m) => match m.status {
                    Status::Running => "unfinished",
                    Status::Stopped => "stopped",
                    Status::Finished => "finished",
                },
                None => "unreadable",
            },
            Err(guard::ReadRefusal::Missing) => "gone",
            Err(_) => "unreadable",
        }
    };
    let (mut started, mut ready) = (0usize, 0usize);
    let rows: Vec<J> = list
        .iter()
        .map(|(f, m)| {
            let (state, job) = match m {
                Mark::Started(j) => ("started", Some(j.clone())),
                Mark::Claimed(j, _) => ("claimed", Some(j.clone())),
                Mark::None if now.saturating_sub(f.made_ms) > CHECK_TTL_MS => ("expired", None),
                Mark::None => ("saved", None),
            };
            if state == "started" {
                started += 1;
            }
            if state == "saved" {
                ready += 1;
            }
            let path = |hex: &str| win::units_unhex(hex).map(|u| core::lossy(&win::plain(&u)).0);
            let mut o = obj! {
                "id" => f.id.as_str(),
                "made" => i64::try_from(f.made_ms).ok().and_then(core::rfc3339_ms),
                "expires" => i64::try_from(f.made_ms + CHECK_TTL_MS).ok().and_then(core::rfc3339_ms),
                "state" => state,
                "kind" => f.source.kind.as_str(),
                "source" => path(&f.source.path),
                "destination" => path(&f.dest.path),
            };
            o.set("job", job.clone());
            o.set("job_status", job.as_deref().map(job_status));
            o
        })
        .collect();
    let summary = match total {
        0 => "No check is saved by this command line.".to_string(),
        1 => format!("1 check is saved: {started} started a rescue, {ready} can still be run."),
        n => format!("{n} checks are saved: {started} started a rescue, {ready} can still be run."),
    };
    let mut result = J::result(summary, vec![]);
    core::put_list(&mut result, call.parsed(), "checks", rows);
    result.set("checks_total", total);
    result.set("skipped", skipped);
    Outcome::ok(result)
}

// ---------- background runs: start run|resume, status, stop, runs ----------

/// The jobs folder, set once by `execute` (the hooks get no services).
static STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The run module's view of VibeRescue: its word, its runs folder (`<jobs folder>\runs`), ONE live
/// rescue at a time (a failing disk), a read cap above its biggest run file (counts and one
/// relative path), its own states (`paused`: the engine paused for a disk and the run ended,
/// `interrupted`: a run whose copy died; both kept: the job waits for resume), and whether the
/// companion is elevated (or cannot tell).
fn runs_config(state_dir: &Path, elevated: Option<bool>) -> crate::cli_runs::Config {
    let mut c = crate::cli_runs::Config::new(APP.name, state_dir.join("runs"), CHILD);
    c.cap = 1;
    c.read_cap = RUN_FILE_CAP;
    c.states = &["paused", "interrupted"];
    c.kept = &["paused", "interrupted"];
    c.elevated = elevated != Some(false);
    c
}

/// The most a run file holds: the envelope, counts, a label and one relative path of at most
/// `CURRENT_CAP` characters (each up to 6 bytes JSON-escaped): far below this.
const RUN_FILE_CAP: u64 = 1 << 20;
/// How often a running copy rewrites its run file for progress, and its heartbeat.
const RUN_SAVE_MS: u64 = 1000;
const RUN_BEAT_MS: u64 = 4000;
/// How often the copy looks for a stop request.
const STOP_LOOK_MS: u64 = 100;
/// Error codes a rebuilt run file may carry.
const RUN_ERRORS: [&str; 8] = ["partial", "io", "changed", "refused", "busy", "not_found", "usage", "internal"];

/// VibeRescue's sentence for a refusal of the run module, by its state word.
fn run_refusal_message(state: &str) -> Option<&'static str> {
    Some(match state {
        "cap" => "A rescue is going on already; VibeRescue runs one at a time (error.items names it).",
        "running" => "That background run is still going on.",
        "gone" => "That background run's process has ended without finishing its run file.",
        "not_run_file" => "That is not a VibeRescue run file.",
        "link" => "VibeRescue's runs folder leads elsewhere through a link, which background runs never follow.",
        "not_prepared" => "The background run takes over only a run file that start prepared.",
        "slot_broken" => "A slot file in VibeRescue's runs folder is not one it made, so nothing was started.",
        "lock_broken" => "The background run's lock file is not one VibeRescue made, so nothing was done.",
        "not_begun" => "The background run did not begin in time.",
        "ended_at_start" => "The background run ended before it began.",
        "place_refused" => "The background run's file may not go there, so nothing was started.",
        "live_run" => "That run file belongs to a background run that is still going on.",
        _ => return None,
    })
}

/// What the run module needs from VibeRescue: its error, the input reader for a run file, the
/// output rule for the file a copy writes, waits, the copy itself.
struct RunHost<'a, 'c> {
    s: &'a Services,
    call: &'a Call<'c>,
}

impl crate::cli_runs::Host for RunHost<'_, '_> {
    type Err = Failure;
    fn refuse(&self, r: crate::cli_runs::Refusal) -> Failure {
        let message = r.state.as_deref().and_then(run_refusal_message).unwrap_or(r.message);
        let mut f = Failure::new(r.code, message);
        f.state = r.state.as_deref().and_then(|s| core::declared_state(&APP, s));
        if let Some(p) = r.path {
            f = f.with_path(&p);
        }
        f.items = r.items.into_iter().map(J::from).collect();
        f.detail = r.detail;
        f
    }
    fn read(&self, path: &Path, cap: u64, _what: &'static str) -> Result<Vec<u8>, Failure> {
        self.call.read_input("run", path.as_os_str(), cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        let cfg = runs_config(&self.s.folders.state, self.s.elevated);
        let in_runs = path.parent() == Some(cfg.dir.as_path()) && path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(crate::cli_runs::is_id);
        if in_runs {
            return Ok(());
        }
        let refuse = |r: guard::Refusal| Failure::refused("The background run's file may not go there.", r.word()).with_path(path);
        let c = guard::check_path(path, &self.call.world.cwd, &Strict).map_err(refuse)?;
        guard::check_output(&c, &[".json"], true, &self.call.world.protected, &*self.s.disk.probe).map_err(refuse)
    }
    fn pause(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<crate::cli_runs::Process, String> {
        (self.s.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.s.alive)(pid, started)
    }
}

/// What a background run's file says: written by the copy (`run_doc`), rebuilt from typed,
/// re-validated fields by `status` and `runs` (`rebuild_run`), never reprinted.
#[derive(Clone, Debug, PartialEq)]
struct RunNow {
    id: String,
    pid: Option<u32>,
    pid_started: Option<i64>,
    command: &'static str,
    check: Option<String>,
    job: Option<String>,
    state: &'static str,
    progress: crate::companion_run::Now,
    /// At the end: the rescue's state and pause reason.
    end: Option<(&'static str, Option<&'static str>)>,
    error: Option<(&'static str, Option<&'static str>)>,
    ended: bool,
}

fn run_error_message(code: &str) -> &'static str {
    match code {
        "partial" => "The rescue did part of its work and its job is kept unfinished (end says why); resume carries on.",
        "io" => "The rescue could not be carried out.",
        "changed" => "The source or the destination is not what the check judged, so nothing was done.",
        "refused" => "The rescue was refused (error.state says why).",
        "busy" => "Another VibeRescue was working on the same disk or job.",
        "not_found" => "The check or job was not found.",
        "internal" => INTERNAL,
        _ => "The run did not finish.",
    }
}

/// A run's summary, from its numbers only: a run that stopped, paused, was settled or failed says
/// so first.
fn run_summary(r: &RunNow) -> String {
    let p = &r.progress;
    let files = format!("{} of {} files saved ({} of {})", crate::fmt::count(p.done), crate::fmt::count(p.files), crate::fmt::bytes(p.bytes_done), crate::fmt::bytes(p.bytes_total));
    let job = r.job.as_deref().unwrap_or("(not made yet)");
    match r.state {
        "waiting" => "The background rescue is starting.".into(),
        "running" => format!("The background rescue {job} is going on: {files} so far."),
        "done" => format!("The background rescue {job} finished: {files}, {} not copied.", crate::fmt::count(p.not_copied)),
        "stopped" => format!("The background rescue {job} was stopped after {files}; the job is kept: resume carries on."),
        "paused" => format!("The background rescue {job} paused for a disk after {files} and ended; the job is kept: resume carries on."),
        "interrupted" => format!("The background rescue {job} ended from outside after at least {files}; the job is kept: resume carries on."),
        _ => format!("The background rescue {job} failed; error says why."),
    }
}

fn now_j(p: &crate::companion_run::Now) -> J {
    obj! {
        "label" => p.label.clone(),
        "pass" => u64::from(p.pass),
        "tier" => u64::from(p.tier),
        "walking" => p.walking,
        "files" => p.files,
        "done" => p.done,
        "partly" => p.partly,
        "deferred" => p.deferred,
        "not_copied" => p.not_copied,
        "needs_admin" => p.needs_admin,
        "bytes_total" => p.bytes_total,
        "bytes_done" => p.bytes_done,
        "bytes_written" => p.bytes_written,
        "health" => p.health,
        "current" => p.current.clone(),
    }
}

fn run_obj(r: &RunNow, file: Option<&Path>) -> J {
    let mut o = obj! { "id" => r.id.as_str() };
    if let Some(f) = file {
        o.set("file", core::lossy_os(f.as_os_str()).0);
    }
    o.set("pid", r.pid);
    o.set("pid_started", r.pid_started.map_or(J::Null, J::Int));
    o.set("command", r.command);
    o.set("check", r.check.clone());
    o.set("job", r.job.clone());
    o
}

fn run_doc(r: &RunNow) -> Vec<u8> {
    let end = r.end.map_or(J::Null, |(s, p)| obj! { "state" => s, "pause_reason" => p });
    let result = J::result(run_summary(r), vec![("state", J::from(r.state)), ("run", run_obj(r, None)), ("progress", now_j(&r.progress)), ("end", end)]);
    let error = r.error.map(|(code, state)| Failure { state, ..Failure::new(code, run_error_message(code)) });
    core::render(&APP, guard::elevation(), Some("start"), Some(&result), error.as_ref()).into_bytes()
}

/// A text the run file may hold as a label or `current`: no control character, at most `cap`
/// characters (what the copy writes).
fn text_ok(s: &str, cap: usize) -> bool {
    s.chars().count() <= cap && !s.chars().any(|c| c < ' ')
}

fn rebuild_run(v: &serde_json::Value, cfg: &crate::cli_runs::Config) -> Option<RunNow> {
    use crate::companion_run::{CURRENT_CAP, Now, is_check_id, is_job_id};
    let r = v.get("result")?;
    let state = cfg.state(r.get("state")?.as_str()?)?.word();
    let run = r.get("run")?;
    let id = run.get("id")?.as_str().filter(|s| crate::cli_runs::is_id(s))?.to_string();
    let pid = run.get("pid").and_then(|p| p.as_u64()).and_then(|p| u32::try_from(p).ok());
    let pid_started = run.get("pid_started").and_then(|p| p.as_i64());
    let command = ["run", "resume"].into_iter().find(|c| run.get("command").and_then(|x| x.as_str()) == Some(*c))?;
    let opt_id = |k: &str, ok: fn(&str) -> bool| -> Option<Option<String>> {
        match run.get(k) {
            None | Some(serde_json::Value::Null) => Some(None),
            Some(x) => Some(Some(x.as_str().filter(|s| ok(s))?.to_string())),
        }
    };
    let check = opt_id("check", is_check_id)?;
    let job = opt_id("job", is_job_id)?;
    let p = r.get("progress")?;
    let n = |k: &str| p.get(k).and_then(|x| x.as_u64());
    let text = |k: &str, cap: usize| -> Option<Option<String>> {
        match p.get(k) {
            None | Some(serde_json::Value::Null) => Some(None),
            Some(x) => Some(Some(x.as_str().filter(|s| text_ok(s, cap))?.to_string())),
        }
    };
    let health = match p.get("health") {
        None | Some(serde_json::Value::Null) => None,
        Some(h) => Some(HEALTH_VALUES.iter().copied().find(|w| h.as_str() == Some(*w))?),
    };
    let progress = Now {
        job: job.clone(),
        label: text("label", 120)?,
        pass: u8::try_from(n("pass")?).ok()?,
        tier: u8::try_from(n("tier")?).ok()?,
        walking: p.get("walking")?.as_bool()?,
        files: n("files")?,
        done: n("done")?,
        partly: n("partly")?,
        deferred: n("deferred")?,
        not_copied: n("not_copied")?,
        needs_admin: n("needs_admin")?,
        bytes_total: n("bytes_total")?,
        bytes_done: n("bytes_done")?,
        bytes_written: n("bytes_written")?,
        health,
        current: text("current", CURRENT_CAP)?,
    };
    let end = match r.get("end") {
        None | Some(serde_json::Value::Null) => None,
        Some(e) => {
            let s = RUN_STATE_VALUES.iter().copied().find(|w| e.get("state").and_then(|x| x.as_str()) == Some(*w))?;
            let pr = match e.get("pause_reason") {
                None | Some(serde_json::Value::Null) => None,
                Some(x) => Some(PAUSE_VALUES.iter().copied().find(|w| x.as_str() == Some(*w))?),
            };
            Some((s, pr))
        }
    };
    let error = match v.get("error") {
        None => None,
        Some(e) => {
            let code = RUN_ERRORS.into_iter().find(|c| e.get("code").and_then(|x| x.as_str()) == Some(*c))?;
            let state = e.get("state").and_then(|s| s.as_str()).filter(|s| crate::cli_runs::word_ok(s)).and_then(|s| core::declared_state(&APP, s));
            Some((code, state))
        }
    };
    Some(RunNow { id, pid, pid_started, command, check, job, state, progress, end, error, ended: false })
}

/// The panic hook's last step (`App.on_panic`): a background run's file says failed, never running
/// for ever.
fn panic_marks_run(_at: Option<&str>) {
    if crate::cli_runs::live().is_some()
        && let Some(doc) = PANIC_DOC.lock().ok().and_then(|g| g.clone())
    {
        crate::cli_runs::panic_mark(&doc);
    }
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): the `start`
/// waiting for it hears so.
fn copy_refused(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(dir) = STATE_DIR.get() else { return };
    let Some(c) = args.get(1..).and_then(crate::cli_runs::child) else { return };
    let mut r = crate::cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    crate::cli_runs::refuse_start(&runs_config(dir, guard::elevation()), &c.id, &r);
}

static PANIC_DOC: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

fn run_save(file: &Path, r: &RunNow) {
    let _ = crate::cli_runs::save(file, &run_doc(r));
    let failed = RunNow { state: "failed", error: Some(("internal", None)), progress: crate::companion_run::Now { current: None, ..r.progress.clone() }, ..r.clone() };
    if let Ok(mut g) = PANIC_DOC.lock() {
        *g = Some(run_doc(&failed));
    }
}

fn lock_run(m: &std::sync::Mutex<RunNow>) -> std::sync::MutexGuard<'_, RunNow> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `start run <check id>` / `start resume <job>`: a detached copy started (`cli_runs::start`) with
/// the command's own line; the copy judges everything before anything is made. Answers at once.
fn start_cmd(l: &Line, call: &Call, s: &Services) -> Outcome<J> {
    let Line::Rescue { id, check, .. } = l else { return Outcome::fail(Failure::new("internal", INTERNAL)) };
    let command = if *check { "run" } else { "resume" };
    let cfg = runs_config(&s.folders.state, s.elevated);
    let host = RunHost { s, call };
    let place = call.file("--out").map(|f| f.path.as_path().to_path_buf());
    let (check_id, job_id) = if *check { (Some(id.clone()), None) } else { (None, Some(id.clone())) };
    let first = |rid: &str, _: &Path| run_doc(&RunNow { id: rid.into(), pid: None, pid_started: None, command, check: check_id.clone(), job: job_id.clone(), state: "waiting", progress: crate::companion_run::Now::default(), end: None, error: None, ended: false });
    let line = core::command_line(call.parsed(), &call.world.cwd);
    let args = |_: &str, _: &Path| line.clone();
    let stamp = run_stamp();
    match crate::cli_runs::start(&cfg, &host, crate::cli_runs::Detach { place: place.as_deref().map(|f| (f, call.overwrite)), stamp, first: &first, args: &args }) {
        Ok(st) => {
            let mut run = obj! { "id" => st.id.as_str(), "file" => core::lossy_os(st.file.as_os_str()).0 };
            run.set("pid", st.pid);
            run.set("pid_started", st.pid_started.map_or(J::Null, J::Int));
            run.set("command", command);
            Outcome::ok(J::result(format!("A background {command} has started as run {}.", st.id), vec![("run", run)]))
        }
        Err(f) => Outcome::fail(f),
    }
}

/// The run id's stamp (`YYYYMMDD-HHMMSS`, local time).
fn run_stamp() -> String {
    // SAFETY: a plain struct filled by the call.
    let t = unsafe {
        let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t
    };
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

/// The background copy: `_detached <id> <file> run <check id> ...` or `... resume <job> ...`. It
/// takes over only the file `start` prepared and holds the one slot and the run's lock, then runs
/// the rescue with progress in its run file, a heartbeat, and a stop looked for between the
/// engine's events: a stop ends it as the window's close does, the job kept unfinished. Its stdout
/// is nobody's: the run file is its answer.
fn detached(l: &Line, call: &Call, s: &Services, admin: bool) -> Outcome<J> {
    let Line::Rescue { id: what, check, opts } = l else { return Outcome::fail(Failure::new("internal", INTERNAL)) };
    let p = call.parsed();
    let bad = || Outcome::fail(core::usage(&APP, None, "The background run was started with arguments it cannot read.", None).into());
    let Some(id) = p.via_args.first().and_then(|x| x.to_str()).filter(|x| crate::cli_runs::is_id(x)).map(String::from) else { return bad() };
    let Some(file) = p.via_args.get(1).map(PathBuf::from) else { return bad() };
    let cfg = runs_config(&s.folders.state, s.elevated);
    let c = crate::cli_runs::Child { id: id.clone(), file: file.clone(), command: p.name().to_string(), rest: p.args.clone() };
    let host = RunHost { s, call };
    let taken = match crate::cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let command = if *check { "run" } else { "resume" };
    let now = Arc::new(Mutex::new(RunNow {
        id: id.clone(),
        // SAFETY: a plain query of this process's id.
        pid: Some(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }),
        pid_started: crate::cli_runs::own_start(),
        command,
        check: check.then(|| what.clone()),
        job: (!check).then(|| what.clone()),
        state: "running",
        progress: crate::companion_run::Now::default(),
        end: None,
        error: None,
        ended: false,
    }));
    run_save(&file, &lock_run(&now));
    let beat = {
        let (now, file) = (now.clone(), file.clone());
        std::thread::spawn(move || {
            let mut slept = 0;
            loop {
                std::thread::sleep(Duration::from_millis(STOP_LOOK_MS));
                slept += STOP_LOOK_MS;
                if Arc::strong_count(&now) == 1 {
                    return;
                }
                let g = now.lock().unwrap_or_else(|e| e.into_inner());
                if g.ended {
                    return;
                }
                if slept >= RUN_BEAT_MS {
                    slept = 0;
                    run_save(&file, &g);
                }
            }
        })
    };
    let last_look = std::cell::Cell::new(Instant::now());
    let stop_seen = std::cell::Cell::new(false);
    let stop = || {
        if stop_seen.get() {
            return true;
        }
        if last_look.get().elapsed() >= Duration::from_millis(STOP_LOOK_MS) {
            last_look.set(Instant::now());
            if crate::cli_runs::pending(&cfg, &id, "stop") {
                stop_seen.set(true);
            }
        }
        stop_seen.get()
    };
    let mut last_save = Instant::now().checked_sub(Duration::from_millis(RUN_SAVE_MS)).unwrap_or_else(Instant::now);
    let mut progress = |pr: &crate::companion_run::Now| {
        let mut g = lock_run(&now);
        g.progress = pr.clone();
        if g.job.is_none() {
            g.job = pr.job.clone();
        }
        if last_save.elapsed() >= Duration::from_millis(RUN_SAVE_MS) {
            last_save = Instant::now();
            run_save(&file, &g);
        }
    };
    let want = want_of(opts, call, admin);
    let hooks = crate::companion_run::Hooks { stop: &stop, progress: &mut progress };
    let out = if *check { crate::companion_run::run(s, &call.world.protected, what, &want, hooks) } else { crate::companion_run::resume(s, &call.world.protected, what, &want, hooks) };
    // The end: the rescue's state and totals into the run file, its last save.
    let rstate = out.result.as_ref().and_then(|r| r.get("state")).and_then(J::as_str).and_then(|w| RUN_STATE_VALUES.iter().copied().find(|x| *x == w));
    let reason = out.result.as_ref().and_then(|r| r.get("pause_reason")).and_then(J::as_str).and_then(|w| PAUSE_VALUES.iter().copied().find(|x| *x == w));
    let job = out.result.as_ref().and_then(|r| r.get("job")).and_then(|j| j.get("id")).and_then(J::as_str).map(str::to_string);
    let totals = out.result.as_ref().and_then(|r| r.get("totals")).cloned();
    let error = out.error.as_ref().map(|e| (RUN_ERRORS.into_iter().find(|c| *c == e.code).unwrap_or("io"), e.state));
    let state = match rstate {
        Some("finished") => crate::cli_runs::RunState::Done,
        Some("stopped") if stop_seen.get() => crate::cli_runs::RunState::Stopped,
        Some("stopped") => crate::cli_runs::RunState::Stopped,
        Some("paused") => crate::cli_runs::RunState::Other("paused"),
        _ => crate::cli_runs::RunState::Failed,
    };
    {
        let mut g = lock_run(&now);
        if let Some(j) = job {
            g.job = Some(j);
        }
        if let Some(t) = totals {
            let n = |k: &str| match t.get(k) {
                Some(J::Uint(n)) => *n,
                Some(J::Int(n)) => u64::try_from(*n).unwrap_or(0),
                _ => 0,
            };
            g.progress.files = n("files");
            g.progress.done = n("done");
            g.progress.partly = n("partly");
            g.progress.deferred = n("deferred");
            g.progress.not_copied = n("not_copied");
            g.progress.needs_admin = n("needs_admin");
            g.progress.bytes_total = n("bytes_total");
            g.progress.bytes_done = n("bytes_done");
            g.progress.bytes_written = n("bytes_written");
        }
        g.progress.current = None;
        g.end = rstate.map(|w| (w, reason));
        g.error = error;
        g.state = state.word();
        g.ended = true;
        run_save(&file, &g);
    }
    crate::cli_runs::finish(&cfg, &id, state);
    let _ = beat.join();
    drop(taken);
    out
}

/// A dead copy's run settled (F22, `cli_runs::settle`): the file rewritten `interrupted`; the job
/// waits unfinished (resume carries on).
fn settle_dead(cfg: &crate::cli_runs::Config, host: &RunHost, id: &str) -> Option<crate::cli_runs::Settle> {
    let rewrite = |rf: &crate::cli_runs::RunFile| -> crate::cli_runs::Settled {
        let mut r = rebuild_run(&rf.doc, cfg).filter(|r| r.id == id)?;
        r.state = "interrupted";
        r.progress.current = None;
        r.error = Some(("partial", Some("interrupted")));
        Some((crate::cli_runs::RunState::Other("interrupted"), run_doc(&r)))
    };
    crate::cli_runs::settle(cfg, host, id, &rewrite).ok()
}

/// `status <run id or file>`: the run file rebuilt from typed fields, its summary made again from
/// its numbers. A going run whose copy is gone is settled first.
fn status_cmd(arg: &OsStr, call: &Call, s: &Services) -> Outcome<J> {
    let cfg = runs_config(&s.folders.state, s.elevated);
    let host = RunHost { s, call };
    #[allow(clippy::result_large_err)] // core's Failure, handed straight on
    let r = (|| -> Result<J, Failure> {
        let mut st = crate::cli_runs::status(&cfg, &host, arg)?;
        let mut settled = false;
        if st.stale()
            && st.run.pid.is_some()
            && let crate::cli_runs::Source::Id(id) = &st.source
            && matches!(settle_dead(&cfg, &host, id), Some(crate::cli_runs::Settle::Rewritten(_)))
        {
            settled = true;
            st = crate::cli_runs::status(&cfg, &host, arg)?;
        }
        let r = rebuild_run(&st.run.doc, &cfg).ok_or_else(|| Failure::refused("That is not a VibeRescue run file.", "not_run_file").with_path(&st.file))?;
        let mut v = vec![
            ("state", J::from(r.state)),
            ("stale", J::Bool(st.stale())),
            ("quiet_ms", J::from(st.run.quiet_ms())),
            ("settled", J::Bool(settled)),
            ("run", run_obj(&r, Some(&st.file))),
            // A copy that is gone shows no file of the customer's (RESCUEW-N-10).
            ("progress", now_j(&crate::companion_run::Now { current: if st.stale() { None } else { r.progress.current.clone() }, ..r.progress.clone() })),
            ("end", r.end.map_or(J::Null, |(s, p)| obj! { "state" => s, "pause_reason" => p })),
        ];
        if let Some((code, state)) = r.error {
            v.push(("error", obj! { "code" => code, "message" => run_error_message(code), "state" => state }));
        }
        if st.source == crate::cli_runs::Source::File {
            v.push(("source", J::from("file")));
        }
        Ok(J::result(run_summary(&r), v))
    })();
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

/// `stop <run id>`: the run asked to stop (worked from the id alone); one that has ended answers its
/// state. One that does not answer within 10 seconds is left running (busy, not_finished).
fn stop_cmd(id: &str, call: &Call, s: &Services) -> Outcome<J> {
    let cfg = runs_config(&s.folders.state, s.elevated);
    let host = RunHost { s, call };
    let state = match crate::cli_runs::stop(&cfg, &host, id) {
        Ok(crate::cli_runs::Asked::Answer(st)) => st,
        Ok(crate::cli_runs::Asked::Ended(st)) => st.word().to_string(),
        Ok(crate::cli_runs::Asked::NoAnswer { .. }) => return Outcome::fail(Failure::new("busy", "The run was asked to stop and has not answered within 10 seconds (a read Windows still waits on); it stops when that read ends.").with_state("not_finished")),
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(crate::cli_runs::Settle::Rewritten(st) | crate::cli_runs::Settle::Ended(st)) => st.word().to_string(),
            _ => return Outcome::fail(f),
        },
        Err(f) => return Outcome::fail(f),
    };
    let job = crate::cli_runs::status(&cfg, &host, OsStr::new(id)).ok().and_then(|st| rebuild_run(&st.run.doc, &cfg)).and_then(|r| r.job);
    let summary = format!("The background rescue run ended {state}; its job is kept for resume unless it finished.");
    Outcome::ok(J::result(summary, vec![("id", J::from(id)), ("state", J::from(state.as_str())), ("job", J::from(job))]))
}

/// `runs`: the run files in the runs folder, newest first, each rebuilt; a going run whose copy is
/// gone is settled as it is listed. A runs folder that cannot be held as itself is refused.
fn runs_cmd(limit: usize, call: &Call, s: &Services) -> Outcome<J> {
    let cfg = runs_config(&s.folders.state, s.elevated);
    let host = RunHost { s, call };
    let listing = crate::cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(crate::cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { crate::cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(crate::cli_runs::held(&cfg, id));
        let r = rebuild_run(&run.doc, &cfg).filter(|r| r.id == id)?;
        Some(obj! {
            "id" => id,
            "file" => core::lossy_os(file.as_os_str()).0,
            "state" => r.state,
            "stale" => stale,
            "quiet_ms" => run.quiet_ms(),
            "command" => r.command,
            "job" => r.job.clone(),
            "progress" => obj! { "files" => r.progress.files, "done" => r.progress.done, "not_copied" => r.progress.not_copied, "bytes_done" => r.progress.bytes_done, "bytes_total" => r.progress.bytes_total },
            "summary" => run_summary(&r),
        })
    });
    match listing {
        Ok(l) => {
            let going = l.rows.iter().filter(|r| matches!(r.get("state").and_then(J::as_str), Some("waiting" | "running")) && r.get("stale") == Some(&J::Bool(false))).count();
            Outcome::ok(core::runs_result(&APP, l.total, l.skipped, going, l.more, l.rows))
        }
        Err(f) => Outcome::fail(f),
    }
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
pub(crate) fn same_guid(a: &[u16], b: &[u16]) -> bool {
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
    /// The source's path as walked (the stored names), for the pre-flight.
    pub src_walked: Option<Vec<u16>>,
    /// The destination's path as walked and its identity, for the pre-flight.
    pub dest_walked: Option<(Vec<u16>, win::Ident)>,
    /// The destination is on a drive letter mapped to a share.
    pub dest_net: bool,
    /// The share a network destination leads to, bound in the pre-flight.
    pub dest_unc: Option<Vec<u16>>,
    /// Windows could not tell the disks apart and `--disks-differ` said they differ.
    pub unproven_stated: bool,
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

/// What `check` is asked beside its two paths.
#[derive(Clone, Copy, Debug)]
pub struct CheckWant {
    pub max: Duration,
    pub private: bool,
    /// `--disks-differ`: the caller states the disks differ where Windows cannot tell.
    pub disks_differ: bool,
    /// The elevated shell's backup privilege is on (`admin_reads`).
    pub admin: bool,
}

/// `check <source> --to <dest>`: the texts judged first (the path rule, no share at all), then
/// everything else on one thread under the deadline; the answer from what it found.
fn check(source: &OsStr, to: &OsStr, w: CheckWant, s: &Services, call: &Call) -> Outcome<J> {
    let CheckWant { max, private, disks_differ, admin } = w;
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
        gather(&disk, &folders, &protected, &src2, &dst2, deadline, &shared2, disks_differ);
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
    let mut out = answer(&g, &src, &dst, private, started.elapsed(), max, cut, (source, to), admin);
    if let Some(J::Obj(fields)) = out.result.as_mut() {
        let ok = fields.iter().any(|(k, v)| k == "verdict" && v.as_str() == Some("ok"));
        let (mut id, mut expires, mut not_saved, mut bound) = (J::Null, J::Null, J::Null, J::Null);
        if ok {
            match pre_flight(&g, &s.pc) {
                Some(f) => {
                    let made = f.made_ms;
                    match crate::companion_run::save_check(&s.folders.state, f) {
                        Ok((i, sha)) => {
                            // The elevated-shell rule: a check made here is bound in the admin-only
                            // store, or an unelevated program could rewrite which source an
                            // elevated run reads and where it writes it.
                            let tied = elevated_shell(s).then(|| s.store.put(&check_record(&i), &format!("{sha} {}", win::now_ms())).is_ok());
                            if let Some((_, J::Str(sum))) = fields.iter_mut().find(|(k, _)| k == "summary") {
                                match tied {
                                    Some(false) => sum.push_str(&format!(" Saved as check {i}, but it could not be bound in VibeRescue's administrators' record (or that record is not admin-only), so this elevated shell cannot run it (check_unbound).")),
                                    _ => sum.push_str(&format!(" Saved as check {i}: run {i} starts this rescue (for a day).")),
                                }
                            }
                            bound = tied.map_or(J::Null, J::Bool);
                            id = J::from(i);
                            expires = J::from(i64::try_from(made + crate::companion_run::CHECK_TTL_MS).ok().and_then(core::rfc3339_ms));
                        }
                        Err(w) => not_saved = J::from(w),
                    }
                }
                None => not_saved = J::from("incomplete"),
            }
        }
        let at = fields.len().min(1);
        fields.insert(at, ("bound".to_string(), bound));
        fields.insert(at, ("not_saved".to_string(), not_saved));
        fields.insert(at, ("expires".to_string(), expires));
        fields.insert(at, ("check_id".to_string(), id));
    }
    out
}

/// The pre-flight of a check whose verdict is ok: the walked source with its identity and kind,
/// the walked destination with its identity, the size counted. None when a part is missing.
fn pre_flight(g: &Gathered, pc: &str) -> Option<crate::companion_run::CheckFile> {
    use crate::companion_run::{CHECK_FORMAT, CheckDest, CheckFile, CheckSize, CheckSource};
    let f = g.facts.as_ref()?;
    let src = g.src_walked.as_ref()?;
    let (dst, dst_id) = g.dest_walked.as_ref()?;
    if !f.local.ident.known() || !dst_id.known() || pc.is_empty() {
        return None;
    }
    let mut total = TierSize::default();
    if let Some(z) = &g.size {
        for x in &z.tiers {
            total.add(x);
        }
    }
    let complete = g.size.as_ref().is_some_and(|z| z.state == "counted");
    Some(CheckFile {
        format: CHECK_FORMAT,
        id: String::new(),
        made_ms: win::now_ms(),
        pc: pc.to_string(),
        source: CheckSource { path: win::units_hex(src), kind: crate::companion_run::kind_word(g.kind?).to_string(), serial: f.local.ident.serial, root_id: win::hex(&f.local.ident.id) },
        dest: CheckDest { path: win::units_hex(dst), serial: dst_id.serial, id: win::hex(&dst_id.id), unc: g.dest_unc.as_deref().map(win::units_hex).unwrap_or_default() },
        size: CheckSize { complete, copy_bytes: total.copy_bytes, files: total.files, denied_folders: total.denied_folders },
        disks_differ: g.unproven_stated,
    })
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
            Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another VibeRescue command line is checking or rescuing this disk right now, so it was not read twice.").with_state("checking")),
            Err(guard::AtError::Io(e)) => return Err(failed(&core::os_words(&e))),
            Err(e) => return Err(failed(e.word())),
        }
    }
    Ok(DiskLock { _files: files })
}

/// A checked path's UTF-16 units, exactly (`\\?\X:\...`): what the engine is handed.
pub(crate) fn units(c: &Checked) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    c.as_path().as_os_str().encode_wide().collect()
}

/// The drive letter of a checked drive path (`\\?\X:\...`).
pub(crate) fn letter_of(c: &Checked) -> Option<char> {
    let u = units(c);
    (u.len() >= 6 && u[5] == u16::from(b':')).then(|| char::from_u32(u32::from(u[4])).map(|c| c.to_ascii_uppercase())).flatten()
}

/// The volume a drive letter is in the window's fresh list, or the refusal for one that is not
/// there: a network drive (by its type), a drive that did not answer, any other drive (optical,
/// RAM disk, subst, none).
#[allow(clippy::result_large_err)]
pub(crate) fn listed(vols: &[Vol], letter: Option<char>, drive_type: &dyn Fn(char) -> u32, label: &str, shown: &Path) -> Result<Vol, Failure> {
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
pub(crate) fn source_refusal(text: &str) -> (&'static str, &'static str) {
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
pub(crate) fn source_step_failure(e: StepFail, shown: &Path) -> Failure {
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
#[allow(clippy::too_many_arguments)]
fn gather(disk: &Disk, folders: &Folders, protected: &Protected, src: &Checked, dst: &Checked, deadline: Instant, shared: &Mutex<Gathered>, disks_differ: bool) {
    let g = Guard::new();
    g.bind_reader();
    crate::source::watchdog(g.clone());
    gather_on(disk, folders, protected, src, dst, deadline, shared, &g, disks_differ);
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
fn gather_on(disk: &Disk, folders: &Folders, protected: &Protected, src: &Checked, dst: &Checked, deadline: Instant, shared: &Mutex<Gathered>, g: &Arc<Guard>, disks_differ: bool) {
    let late = || Instant::now() >= deadline;
    let stop = |f: Failure| put(shared, |x| x.stop = Some(f));
    let cut = || put(shared, |x| x.cut = true);
    // 1. The window's fresh volume list: the source's drive letter must be in it, and the
    //    destination's too unless it is a drive letter mapped to a share (nothing else read yet).
    let vols = (disk.volumes)();
    let source_vol = match listed(&vols, letter_of(src), &*disk.drive_type, "source", &src.shown()) {
        Ok(v) => v,
        Err(f) => return stop(f),
    };
    let dest_net = (disk.network)(&units(dst));
    let dest_vol = if dest_net {
        None
    } else {
        match listed(&vols, letter_of(dst), &*disk.drive_type, "--to", &dst.shown()) {
            Ok(v) => Some(v),
            Err(f) => return stop(f),
        }
    };
    put(shared, |x| {
        x.source_vol = Some(source_vol.clone());
        x.dest_vol = dest_vol.clone();
        x.dest_net = dest_net;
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
                    x.src_walked = Some(w.path.clone());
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
    match &dest_vol {
        Some(v) => judge_dest(disk, protected, dst, v, &side, &world, deadline, shared, g, disks_differ),
        None => judge_net_dest(disk, &folders.own, dst, &side, &world, deadline, shared, g, disks_differ),
    }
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
fn judge_dest(disk: &Disk, protected: &Protected, dst: &Checked, vol: &Vol, side: &SourceSide, world: &Arc<dyn World>, deadline: Instant, shared: &Mutex<Gathered>, g: &Arc<Guard>, disks_differ: bool) {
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
    // the volume is Google Drive's own. The window takes it; said as a warning (the sync client
    // uploads the customer's files and sign-ins).
    let roots = (disk.cloud_roots)();
    let cloud = walked.entries.iter().any(cloud_entry) || inside_any(&found.shown(), &roots) || vol.label.trim().eq_ignore_ascii_case("Google Drive");
    if cloud {
        put(shared, |x| x.warn("cloud_synced"));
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
    // Live checks only: a scratch source and destination on the test PC's one disk.
    let lifted = dev_any_disk(&[&path, &side.path]);
    // The Windows volume: the window takes it; said as a warning (a rescue can fill it).
    if (disk.windows_volume)().is_some_and(|w| same_guid(&w, &place.guid)) {
        put(shared, |x| x.warn("system_volume"));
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
    put(shared, |x| x.dest_walked = Some((path.clone(), place.ident)));
    // The disks: the window's pair check, on the source's own place or, past a folder that could
    // not be listed, on its volume and disks (RESCUE-N-2).
    let pair = if lifted { Verdict::Ok { warnings: Vec::new() } } else { (disk.pair)(&side.local, &Place::Local(place.clone())) };
    put_pair(shared, pair, disks_differ);
    let disk_id = world.disk_info(&place.guid);
    let free = world.free(&path);
    put(shared, |x| {
        x.dest = DestFacts { file_system: (!place.fs.is_empty()).then(|| place.fs.clone()), free, disk: Some(disk_id), judged: true };
        if free.is_none() {
            x.warn("free_unknown");
        }
    });
}

/// The window's pair verdict into the answer: a proven same disk refused, disks Windows cannot
/// tell apart refused unless the caller stated they differ (`--disks-differ`: then a warning, and
/// the statement kept with the pre-flight), a FAT32 destination a warning.
fn put_pair(shared: &Mutex<Gathered>, pair: Verdict, disks_differ: bool) {
    match pair {
        Verdict::Refused(_) => put(shared, |x| {
            if !x.why_not.contains(&"inside_source") && !x.why_not.contains(&"holds_source") {
                x.refuse("same_disk");
            }
        }),
        Verdict::Unproven { warnings } => put(shared, |x| {
            if disks_differ {
                x.warn("disks_unproven");
                x.unproven_stated = true;
            } else {
                x.refuse("unproven");
            }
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
}

/// A destination on a drive letter mapped to a share, judged as far as a share lets it be: its
/// path walked by the names its server lists (never followed, never created); VibeRescue's own
/// folders by their share's text (`inside_by_share`); the folder looked at as itself (a link is
/// refused) and proved to be the one the walk listed; the share it leads to bound for the
/// pre-flight; a share this PC serves judged as the local volume it serves (`net_place`), so the
/// source's own disk through a share is the same disk. Nothing on the share is written.
#[allow(clippy::too_many_arguments)]
fn judge_net_dest(disk: &Disk, own: &[PathBuf], dst: &Checked, side: &SourceSide, world: &Arc<dyn World>, deadline: Instant, shared: &Mutex<Gathered>, g: &Arc<Guard>, disks_differ: bool) {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_STOPPED_ON_SYMLINK};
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
    if inside_by_share(&PathBuf::from(OsString::from_wide(&path)), own, &dos_target) {
        put(shared, |x| x.refuse("own_folder"));
    }
    let looked = {
        g.begin(capped(disk.list_limit, deadline), true);
        let r = (disk.net_folder)(&path);
        g.end();
        r
    };
    let (ident, fs) = match looked {
        Ok(x) => x,
        Err(ERROR_STOPPED_ON_SYMLINK) => return refuse_done("dest_link"),
        Err(ERROR_ACCESS_DENIED) => return refuse_done("dest_denied"),
        Err(_) => return refuse_done("dest_not_answering"),
    };
    // The folder looked at is the one the walk listed (by its file id, where the server gives one).
    let listed_id = walked.entries.last().map_or(0, |e| e.file_id);
    if listed_id != 0 && ident.id64() != 0 && listed_id != ident.id64() {
        return refuse_done("dest_link");
    }
    let unc = (disk.unc_of)(&path);
    let place = match net_place(disk, ident, fs.clone(), unc.clone()) {
        Ok(p) => p,
        Err(code) => return refuse_done(code),
    };
    // A share this PC serves from the volume Windows runs from: as a local one there.
    if let Place::Local(l) = &place
        && (disk.windows_volume)().is_some_and(|w| same_guid(&w, &l.guid))
    {
        put(shared, |x| x.warn("system_volume"));
    }
    put(shared, |x| {
        x.dest_walked = Some((path.clone(), ident));
        x.dest_unc = Some(unc.clone().unwrap_or_default());
        x.warn("network_share");
    });
    let lifted = dev_any_disk(&[&path, &side.path]);
    let pair = if lifted { Verdict::Ok { warnings: Vec::new() } } else { (disk.pair)(&side.local, &place) };
    put_pair(shared, pair, disks_differ);
    let disk_id = match &place {
        Place::Local(l) => Some(world.disk_info(&l.guid)),
        Place::Remote { .. } => None,
    };
    let free = world.free(&path);
    put(shared, |x| {
        x.dest = DestFacts { file_system: (!fs.is_empty()).then(|| fs.clone()), free, disk: disk_id, judged: true };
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
        // The source's own profile only when the source IS that `Users\<name>` (RESCUEW-N-5): a
        // folder inside a profile is no profile, and a link out of it to its profile's folders is
        // not followed.
        Some((t, true)) => {
            let same = |a: &[u16], b: &[u16]| identity::inside(a, b) && identity::inside(b, a);
            !profile_part(root).is_some_and(|(s, named)| named && same(&s, root) && same(&s, &t))
        }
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
pub(crate) fn local_volume(letter: u16) -> Option<Vec<u16>> {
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
/// it with where it points) and named once in `refused`. (A rescue run reads its source by handle,
/// `companion_run::HeldSource`, which follows links by the same `may_follow`.)
pub(crate) struct Bounded {
    inner: Arc<dyn Source>,
    root: Vec<u16>,
    letters: crate::source::Letters,
    deadline: Instant,
    refused: Mutex<std::collections::HashSet<Vec<u16>>>,
}

impl Source for Bounded {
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
    let bounded = Bounded { inner: Arc::new(paced), root: f.local.final_path.clone(), letters, deadline, refused: Mutex::default() };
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
fn answer(g: &Gathered, src: &Checked, dst: &Checked, private: bool, elapsed: Duration, max: Duration, cut: bool, (source, to): (&OsStr, &OsStr), admin: bool) -> Outcome<J> {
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
        "letter" => g.dest_vol.as_ref().map(|v| v.letter).or_else(|| g.dest_net.then(|| letter_of(dst)).flatten()).map(|l| format!("{l}:")),
        "network" => g.dest_net,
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
    let mut summary = check_summary(g, source, to, total.as_ref(), complete, fits, v.as_str(), cut);
    if admin {
        summary.push_str(" Read with this elevated shell's backup privilege.");
    }
    // The window asks before a Start on disks it cannot tell apart; `--disks-differ` answered it.
    let by = if v.as_str() == Some("ok") && g.unproven_stated { Some("window_asks") } else { start_by(v.as_str()) };
    let result = J::result(
        summary,
        vec![
            ("backup_privilege", J::Bool(admin)),
            ("start_by", J::from(by)),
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
fn jobs(private: bool, s: &Services, call: &Call, admin: bool) -> Outcome<J> {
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
                job_rows(&folder, &names, &s.pc, private, admin, &|id: &str| !elevated_shell(s) || s.store.get(&job_record(id)).is_some())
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
fn job_rows(folder: &Checked, names: &[String], pc: &str, private: bool, elevated: bool, recorded: &dyn Fn(&str) -> bool) -> Vec<JobRow> {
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
            "command_line" => matches!(not_resumable, None | Some("may_be_open")) && (!m.helper || elevated) && recorded(&m.id),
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

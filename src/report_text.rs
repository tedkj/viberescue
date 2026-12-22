//! Every word of the "not copied" report in one place, and of the one dialog that asks to keep
//! or delete a customer's job file when a rescue ends. `{0}`, `{1}`… are filled in by the report
//! (numbers, dates and names).

// ---- the frame ----
pub const TITLE: &str = "File rescue";
pub const FILE_NAME: &str = "Rescue report {0}.html";
pub const CUSTOMER: &str = "Customer";
pub const SOURCE: &str = "Copied from";
pub const DEST: &str = "Copied to";
pub const STARTED: &str = "Started";
pub const ENDED: &str = "Finished";
pub const STOPPED_AT: &str = "Stopped";
pub const TECHNICIAN: &str = "Technician";
pub const PARTIAL: &str = "The rescue is still running. This is a partial report.";
pub const NOT_FINISHED_NOTE: &str = "The rescue is not finished: it ended before it got through and can be carried on later. This is a partial report.";
pub const STOPPED_NOTE: &str = "The rescue was stopped before it finished. The files not copied yet are listed below.";
pub const MADE_WITH: &str = "Made with VibeRescue {0}";

// ---- in plain words ----
pub const IN_PLAIN: &str = "In plain words";
pub const SAVED_OF: &str = "We saved {0} of {1} files ({2}).";
pub const NO_FILES: &str = "There were no files to save here.";
/// No file found, but a folder could not be read (a `FOLDERS_UNREAD_*` line follows).
pub const NO_FILES_FOUND: &str = "No files were found to save.";
/// After the headline when any folder could not be read: the count above may be short.
pub const UNREAD_HEAD_ONE: &str = "1 folder could not be read, so there may be more files than this, and they were not saved.";
pub const UNREAD_HEAD_N: &str = "{0} folders could not be read, so there may be more files than this, and they were not saved.";
/// On a tier's line; such a tier never reads "all saved".
pub const FOLDERS_UNREAD_ONE: &str = "1 folder could not be read: what was in it is unknown (see below).";
pub const FOLDERS_UNREAD_N: &str = "{0} folders could not be read: what was in them is unknown (see below).";
pub const TIER_ALL: &str = "{0}: all saved.";
pub const TIER_SOME: &str = "{0}: {1} of {2} files saved.";
pub const TIER_NONE_WALKED: &str = "{0}: not gone through yet.";
/// A tier gone through that held no files.
pub const TIER_NONE_FOUND: &str = "{0}: none found.";
pub const NOT_SAVED_ONE: &str = "1 file could not be saved.";
pub const NOT_SAVED_N: &str = "{0} files could not be saved.";
pub const PARTLY_ONE: &str = "1 file was partly saved: some parts of it could not be read. It is in the _partly-recovered folder.";
pub const PARTLY_N: &str = "{0} files were partly saved: some parts of them could not be read. They are in the _partly-recovered folder.";
pub const ONLINE_ONE: &str = "1 file is still in OneDrive, not on this disk: it is not lost.";
pub const ONLINE_N: &str = "{0} files are still in OneDrive, not on this disk: they are not lost.";
pub const NOT_COPIED: &str = "What was not copied";
/// Only when every tier was gone through and the job finished with nothing left out.
pub const NOTHING_MISSING: &str = "Everything was copied.";
/// The same for a source laid out as a whole drive, after `LEFT_OUT`.
pub const NOTHING_ELSE_MISSING: &str = "Everything else was copied.";
/// A source laid out as a whole drive: what the walk never goes into (`tiers::SYSTEM_FOLDERS`).
pub const LEFT_OUT: &str = "The Windows, Program Files, Program Files (x86) and Recovery folders and the recycle bin at the top of the source are never copied. If you kept files of your own there, they are not in the copy.";
/// The tiers no walk got through: none of their files is known, so none is listed.
pub const NOT_THROUGH: &str = "Parts not gone through, so nothing in them was copied: {0}.";
/// Nothing is listed as missing, but the job did not get to its end.
pub const NOT_DONE: &str = "The rescue had not finished when this report was made, so there may be more.";
pub const IN_FOLDER: &str = "{0} ({1})";
pub const TOP_FOLDER: &str = "(top level)";
pub const WHAT_NOW: &str = "What to do now";
pub const CREDENTIALS: &str = "Program settings include saved passwords and sign-ins too (the browsers' passwords and cookies, Windows Credential Manager and the keys that unlock them). Keep the copy as safe as the passwords themselves.";
pub const KEEP_DISK: &str = "Keep the old disk until you have checked the copy.";
pub const PARTLY_ADVICE: &str = "Open the files in _partly-recovered and see whether they are still of use: pictures and documents are often usable even with gaps.";

// ---- the tiers ----
pub const TIER_1: &str = "Documents, pictures and desktop";
pub const TIER_2: &str = "Other folders, mail and notes";
pub const TIER_3: &str = "The rest of the disk";
pub const TIER_4: &str = "Program settings (AppData)";
pub const TIER_0: &str = "Everything in the folder";

pub fn tier(t: u8) -> &'static str {
    match t {
        1 => TIER_1,
        2 => TIER_2,
        3 => TIER_3,
        4 => TIER_4,
        _ => TIER_0,
    }
}

// ---- reasons, in plain words ----
pub const R_UNREADABLE: &str = "the disk could not read it";
pub const R_NO_ANSWER: &str = "the disk did not answer";
pub const R_PARTLY: &str = "partly saved: some parts could not be read (in the _partly-recovered folder)";
pub const R_ONLINE: &str = "in OneDrive only";
pub const R_EFS: &str = "encrypted with EFS";
pub const R_TOO_BIG: &str = "too big for the destination";
pub const R_FOLDER: &str = "folder could not be read: what was in it is unknown";
pub const R_CACHE: &str = "skipped on purpose (cache)";
pub const R_GONE: &str = "no longer on the disk";
pub const R_CHANGED: &str = "it changed while it was read";
pub const R_NAME: &str = "the destination could not take its name";
pub const R_DEST: &str = "the destination refused it";
pub const R_DEST_BAD: &str = "the destination did not store it correctly";
pub const R_DENIED: &str = "access denied";
pub const R_NOT_YET: &str = "not copied yet";
/// A junction, symlink or mount point that leads out of the source.
pub const R_LINK: &str = "a link that was not followed: {0} -> {1}";
pub const LINKS_ONE: &str = "1 link to another place was not followed (see below).";
pub const LINKS_N: &str = "{0} links to other places were not followed (see below).";

// ---- the technician's details ----
pub const DETAILS: &str = "Details for the technician";
pub const FILES_HEAD: &str = "Files not copied or partly copied ({0})";
pub const COL_FILE: &str = "File";
pub const COL_SIZE: &str = "Size";
pub const COL_REASON: &str = "Reason";
pub const COL_CODE: &str = "Error code";
pub const COL_BAD: &str = "Bad ranges";
pub const COL_SKIPPED: &str = "Skipped";
pub const COL_PASS: &str = "Pass";
pub const STATS_HEAD: &str = "Read statistics";
pub const STATS_NONE: &str = "No reads in this session.";
pub const STATS_TOTAL: &str = "{0} reads, {1} slow (over 2 s), {2} timeouts, {3} errors.";
pub const STATS_SINCE: &str = "The numbers cover the time since the rescue was last started or resumed.";
pub const COL_MINUTE: &str = "Minute";
pub const COL_READS: &str = "Reads";
pub const COL_SLOW: &str = "Slow";
pub const COL_TIMEOUTS: &str = "Timeouts";
pub const COL_ERRORS: &str = "Errors";
pub const COL_MEDIAN: &str = "Median";
pub const NOTES_HEAD: &str = "Copied and verified, with a note ({0})";
pub const N_TIMES: &str = "its times and attributes could not be set on the copy";
pub const N_SIDECAR: &str = "a helper file (.vrsums) beside it could not be removed";
pub const SKIP_HEAD: &str = "Skipped on purpose";
pub const SKIP_RULE: &str = "Folders with these names in AppData are always skipped: {0}. So is AppData\\Local\\Temp.";
pub const SKIP_NONE: &str = "No folders were skipped.";
pub const DISK_HEAD: &str = "The disk and the job";
pub const MODEL: &str = "Model";
pub const SERIAL: &str = "Serial number";
pub const VOLUME: &str = "Volume";
pub const JOB: &str = "Job";
pub const DURATION: &str = "Duration";
pub const UNKNOWN: &str = "unknown";
pub const LAST_ACCESS: &str = "Last-access times";
pub const LAST_ACCESS_ON: &str = "NtfsDisableLastAccessUpdate = {0}: Windows updates a file's last-access time when it is read. VibeRescue never asks for write access, so it cannot prevent that.";
pub const LAST_ACCESS_OFF: &str = "NtfsDisableLastAccessUpdate = {0}: Windows does not update last-access times when files are read.";
pub const LAST_ACCESS_UNKNOWN: &str = "NtfsDisableLastAccessUpdate could not be read.";

// ---- the window: keep or delete the job file when a rescue ends (Ted, 2026-10-29) ----
// `{0}` the job's label, `{1}` its file name, `{2}` the folder it is in; in the results `{1}` is
// why not.
pub const END_TITLE: &str = "Keep the customer's job file?";
pub const END_TEXT: &str = "The rescue of {0} has ended. Its job file, {1} in {2}, holds the customer's name, the folder it was copied from, the names of the user accounts found there, the drive letter and volume label, both disks (model and serial), the volume and folder ids, the PC, the dates and where it was copied to.";
pub const END_CHOICE: &str = "Keep it, and the file stays in that folder as a record of the job. Delete it, and only this job's file, file list and log go: nothing else there is touched. What was copied stays either way.";
/// Its meta still says Running: the end was not written.
pub const END_RUNNING: &str = "Its end could not be saved: the job file still says it is running, so if you keep it, it comes back at the next start.";
pub const END_RECORDS_RUNNING: &str = "Its file list and log stay with it until it ends.";
pub const END_RECORDS: &str = "Its file list and log could not be deleted: they stay until the next start deletes them.";
pub const END_KEEP: &str = "Keep";
pub const END_DELETE: &str = "Delete job file";
pub const END_DELETED: &str = "{0} is deleted, with its file list and log. What was copied stays.";
pub const END_DELETED_PART: &str = "{0} is deleted, but its file list and log could not be deleted ({1}): the next start deletes them.";
pub const END_NOT_DELETED: &str = "{0} could not be deleted ({1}): nothing was deleted.";
pub const END_HELD: &str = "{0} was not deleted: that rescue is open in another VibeRescue window.";

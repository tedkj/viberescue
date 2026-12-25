//! A job's state in the app's local data: `rescue-<id>.json` (who, what,
//! where: the source's and destination's identities, the layout, the marker's nonce),
//! `rescue-<id>.files` (one line per walked item, written per tier when its walk ends, each batch
//! closed by a count line) and `rescue-<id>.log` (append-only, flushed per line: what became of
//! each item). Restart state = files + log replayed; a torn last line (no newline: a crash
//! mid-write) is ignored, a batch without its count line is walked again, and any other line
//! that does not parse makes the job "cannot be resumed" (never silently restarted): it ends
//! there, Stopped, and its files go like any ended job's (kept as `.broken` until that
//! Stopped is on disk and they can be deleted).
//!
//! Paths are kept as raw UTF-16 hex: a name with a lone surrogate comes back exactly.

use crate::job::{Item, Kind, Outcome, Range, Why};
use crate::tiers::Layout;
use crate::win;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    Folder,
    Profile,
    Volume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Running,
    Stopped,
    Finished,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SourceMeta {
    /// "Ola (E:)", "E: Data", "E:\Backup": what the window and the report call it.
    pub label: String,
    /// The volume's GUID path at the start (`\\?\Volume{…}\`); another PC gives another.
    pub volume_guid: String,
    /// The source root below the volume's root, raw UTF-16 hex ("" for the whole volume).
    pub rel: String,
    /// The volume's 64-bit serial (`FILE_ID_INFO`) and the root folder's file id (hex).
    pub serial: u64,
    pub root_id: String,
    pub volume_label: String,
    pub disk_model: String,
    pub disk_serial: String,
    /// The drive letter at the start ("E:"), for people.
    pub letter: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DestMeta {
    /// The folder picked, verbatim, raw UTF-16 hex.
    pub root: String,
    /// The job's folder inside it (`VibeRescue <date> <label>`), verbatim, raw UTF-16 hex.
    pub dir: String,
    /// The job's folder for people.
    pub display: String,
    /// What the destination was at Start, checked again at every Resume: a local volume's
    /// 64-bit serial and GUID name, or a share's UNC path.
    pub serial: u64,
    pub guid: String,
    pub unc: String,
    /// Started although the disks could not be told apart (the user said so at Start, or at a
    /// Resume).
    pub unproven: bool,
    /// The disk's model and hardware serial at Start (`IOCTL_STORAGE_QUERY_PROPERTY`), where
    /// Windows tells them: a byte clone of the destination has the volume's serial and GUID but
    /// not the disk's serial. Empty: not known (a share, a volume on several disks).
    pub disk_model: String,
    pub disk_serial: String,
}

/// Two hardware serials that prove different disks: both known (not empty, not all zeros) and
/// not the same. An unknown one proves nothing either way.
pub fn serials_differ(a: &str, b: &str) -> bool {
    let known = |s: &str| s.chars().any(|c| c != '0' && !c.is_whitespace());
    known(a) && known(b) && !a.trim().eq_ignore_ascii_case(b.trim())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub id: String,
    /// The PC (MachineGuid) the job runs on: a portable stick offers each PC its own jobs.
    pub pc: String,
    pub created_ms: u64,
    pub kind: SourceKind,
    pub source: SourceMeta,
    pub layout: Layout,
    pub dest: DestMeta,
    /// The marker's nonce (32 hex).
    pub nonce: String,
    /// The source needs the administrator helper.
    pub helper: bool,
    pub status: Status,
    #[serde(default)]
    pub ended_ms: u64,
    /// Program settings go too: the note before Start said so (a profile, a volume, or a folder
    /// holding NTUSER.DAT), and the report says so again. An older meta: not known.
    #[serde(default)]
    pub settings: bool,
}

impl Meta {
    /// The 6 hex the job's file names carry.
    pub fn short(&self) -> &str {
        &self.id[..6.min(self.id.len())]
    }

    pub fn dest_dir(&self) -> Vec<u16> {
        win::units_unhex(&self.dest.dir).unwrap_or_default()
    }

    /// A job id: 12 lower-case hex from the system's generator.
    pub fn new_id() -> String {
        win::hex(&win::random16()[..6])
    }

    /// The meta is in shape: ids and paths that are ids and paths.
    pub fn valid(&self) -> bool {
        self.id.len() == 12
            && self.id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && self.nonce.len() == 32
            && win::unhex(&self.nonce).is_some()
            && win::units_unhex(&self.dest.root).zip(win::units_unhex(&self.dest.dir)).is_some_and(|(root, dir)| one_below(&root, &dir))
            && win::units_unhex(&self.source.rel).is_some()
    }
}

/// `dir` is `root` and one clean name more, as `rescue::prepare` makes the job's folder:
/// a meta from a stick never names a folder elsewhere to resume into.
pub fn one_below(root: &[u16], dir: &[u16]) -> bool {
    if root.is_empty() || !dir.starts_with(root) {
        return false;
    }
    let rest = &dir[root.len()..];
    let name = if root.last() == Some(&win::BACKSLASH) { rest } else { rest.strip_prefix(&[win::BACKSLASH][..]).unwrap_or(&[]) };
    !name.contains(&win::BACKSLASH) && win::clean_rel(name, 255)
}

pub fn paths(dir: &Path, id: &str) -> (PathBuf, PathBuf, PathBuf) {
    (dir.join(format!("rescue-{id}.json")), dir.join(format!("rescue-{id}.files")), dir.join(format!("rescue-{id}.log")))
}

/// A job's records: its file list and log, and the `.broken` copies a damaged pair was kept as.
fn records(dir: &Path, id: &str) -> [PathBuf; 4] {
    let (_, files, log) = paths(dir, id);
    [crate::prefs::broken_path(&files), crate::prefs::broken_path(&log), files, log]
}

/// A job that ended keeps no list of the customer's files (Ted, 2026-10-28): its
/// `rescue-<id>.files` and `rescue-<id>.log` in `dir` go, and their `.broken` copies too
/// (gone already is fine). Nothing else is touched: not the meta (no file names in it),
/// not another job's, not what was copied.
pub fn forget_records(dir: &Path, id: &str) -> std::io::Result<()> {
    let mut first = Ok(());
    for p in records(dir, id) {
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && first.is_ok() => first = Err(e),
            _ => {}
        }
    }
    first
}

/// What of an ended job is still in `dir`, as the keep-or-delete dialog says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    /// Its file list, log or their `.broken` copies are there.
    pub records: bool,
    /// Its meta still says Running: the end was not written.
    pub running: bool,
}

/// The job's meta is in `dir` (None: not there, so nothing to keep or delete), and what else.
pub fn left(dir: &Path, id: &str) -> Option<Left> {
    let (json, _, _) = paths(dir, id);
    std::fs::symlink_metadata(&json).ok()?;
    Some(Left { records: records(dir, id).iter().any(|p| std::fs::symlink_metadata(p).is_ok()), running: read_meta(&json).is_ok_and(|m| m.status == Status::Running) })
}

/// Why a job file was not deleted (or only in part).
#[derive(Debug, PartialEq, Eq)]
pub enum DeleteError {
    /// Another window has the job: nothing deleted.
    Held,
    /// The meta could not be deleted: nothing deleted.
    Meta(String),
    /// The meta is gone; its records could not all be (an orphan's now: the next start).
    Records(String),
}

/// Ted's call at a job's end (2026-10-29): the customer's job file goes, with its records. Only
/// this id's, under its lock (this window's own engine may take up to `wait` to let it go):
/// `rescue-<id>.json` first, then its file list, log and their `.broken` copies. In that order,
/// records left behind have no meta, so the next start deletes them; a meta left without its
/// records would offer a running job as "0 of 0". Nothing else in `dir`, nothing copied.
pub fn delete_job(dir: &Path, id: &str, wait: std::time::Duration) -> Result<(), DeleteError> {
    let end = std::time::Instant::now() + wait;
    let _lock = loop {
        match lock_job(dir, id) {
            Ok(l) => break Some(l),
            Err(LockError::Held) if std::time::Instant::now() < end => std::thread::sleep(std::time::Duration::from_millis(25)),
            Err(LockError::Held) => return Err(DeleteError::Held),
            // A folder the lock cannot be made in: the deletes below say why.
            Err(LockError::Other(_)) => break None,
        }
    };
    let (json, _, _) = paths(dir, id);
    match std::fs::remove_file(&json) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(DeleteError::Meta(e.to_string())),
        _ => {}
    }
    forget_records(dir, id).map_err(|e| DeleteError::Records(e.to_string()))
}

/// A damaged pair was kept aside for this job (`.files.broken` or `.log.broken`): it can never
/// be resumed from them.
pub fn has_broken(dir: &Path, id: &str) -> bool {
    records(dir, id)[..2].iter().any(|p| std::fs::symlink_metadata(p).is_ok())
}

/// The ids whose records (`.files`, `.log` or their `.broken` copies) lie in `dir` with
/// no meta of their own at all (`rescue-<id>.json` not there: a garbled one was kept aside, or
/// none was ever written). No resume can reach them. A meta that is there but cannot be read
/// right now (a hiccup) keeps its id out of this. Only names the app makes, lower-case ids.
pub fn orphans(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten().take(10_000) {
        let name = e.file_name();
        let Some(n) = name.to_str() else { continue };
        let Some(rest) = n.strip_prefix("rescue-") else { continue };
        let rest = rest.strip_suffix(".broken").unwrap_or(rest);
        let Some(id) = rest.strip_suffix(".files").or_else(|| rest.strip_suffix(".log")) else { continue };
        if id.len() != 12 || !id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) || out.iter().any(|o| o == id) {
            continue;
        }
        let (json, _, _) = paths(dir, id);
        if std::fs::symlink_metadata(&json).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            out.push(id.to_string());
        }
    }
    out.sort();
    out
}

/// Why a state file could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bad {
    /// It is there but cannot be read right now (another program holds it, a stick's hiccup).
    Unreadable(String),
    /// It reads, but not as a job's: kept aside as `.broken`.
    Garbled(String),
}

pub fn write_meta(dir: &Path, m: &Meta) -> std::io::Result<()> {
    let (json, _, _) = paths(dir, &m.id);
    let body = serde_json::to_vec_pretty(m).map_err(std::io::Error::other)?;
    crate::prefs::write_atomic(&json, &body)
}

/// The most a job's meta, files list and log may hold: they travel on a
/// portable stick, so one is read only up to this, never whole whatever its size. A meta is a
/// few KB; the list takes about 360 bytes a file (4 GB: over ten million files), the log about
/// 30 a file and line.
pub const META_CAP: u64 = 1 << 20;
pub const FILES_CAP: u64 = 4 << 30;
pub const LOG_CAP: u64 = 1 << 30;

/// A state file's bytes, read in pieces of 1 MB up to `cap`. More than `cap`: garbled (no job
/// writes that much).
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, Bad> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| Bad::Unreadable(e.to_string()))?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Bad::Unreadable(e.to_string())),
        };
        if n == 0 {
            return Ok(out);
        }
        if out.len() as u64 + n as u64 > cap {
            return Err(Bad::Garbled(format!("it is larger than any job's ({} MB at most)", cap >> 20)));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// A job's file list or log for a replay: one that is not there is empty (nothing was written
/// yet). Any other failure to open or read it is `Bad::Unreadable`, never an empty file: a list
/// or log that only cannot be read right now (held by another program, a stick's hiccup) must
/// not be replayed as if the job had done nothing.
pub fn read_record(path: &Path, cap: u64) -> Result<Vec<u8>, Bad> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        _ => read_capped(path, cap),
    }
}

pub fn read_meta(path: &Path) -> Result<Meta, Bad> {
    let b = read_capped(path, META_CAP)?;
    match serde_json::from_slice::<Meta>(&b) {
        Ok(m) if m.valid() => Ok(m),
        Ok(_) => Err(Bad::Garbled("its ids or paths are not in shape".into())),
        // A fixed phrase per class, never the parser's message (it quotes the file's text).
        Err(e) => Err(Bad::Garbled(crate::companion::parse_word(&e).into())),
    }
}

/// The jobs in `dir` (their json files), each read or why not. Only names the app makes.
pub fn list(dir: &Path) -> Vec<(PathBuf, Result<Meta, Bad>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten().take(10_000) {
        let name = e.file_name();
        let Some(n) = name.to_str() else { continue };
        let Some(id) = n.strip_prefix("rescue-").and_then(|r| r.strip_suffix(".json")) else { continue };
        if id.len() != 12 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        // A meta names the job its file is named for, or it is no job's (a copied or
        // crafted one would act on another job's records).
        let r = read_meta(&e.path()).and_then(|m| if m.id.eq_ignore_ascii_case(id) { Ok(m) } else { Err(Bad::Garbled("it names another job than its file does".into())) });
        out.push((e.path(), r));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Keep a state file aside (`<name>.broken`, replacing an older one): never written over.
pub fn keep_aside(path: &Path) -> bool {
    let b = crate::prefs::broken_path(path);
    std::fs::rename(path, b).is_ok()
}

// ---------- the lines ----------

fn ranges(r: &[Range]) -> String {
    if r.is_empty() {
        return "-".into();
    }
    r.iter().map(|(o, l)| format!("{o:x}+{l:x}")).collect::<Vec<_>>().join(",")
}

fn parse_ranges(s: &str) -> Option<Vec<Range>> {
    if s == "-" {
        return Some(Vec::new());
    }
    s.split(',')
        .map(|p| {
            let (o, l) = p.split_once('+')?;
            Some((u64::from_str_radix(o, 16).ok()?, u64::from_str_radix(l, 16).ok()?))
        })
        .collect()
}

/// An item's line in the files list.
pub fn item_line(id: u32, it: &Item) -> String {
    format!("{id} {} {} {:x} {:x} {:x} {:x} {:x} {}\n", it.tier, it.kind.letter(), it.size, it.attrs, it.ctime, it.atime, it.mtime, win::units_hex(&it.rel))
}

// A walk or log can have millions of lines. Borrow one line's fields at a time,
// and reject an extra field instead of ignoring it when the array is full.
fn fields<'a, 'b>(line: &'a str, slots: &'b mut [&'a str]) -> Option<&'b [&'a str]> {
    let mut n = 0;
    for word in line.split(' ') {
        *slots.get_mut(n)? = word;
        n += 1;
    }
    Some(&slots[..n])
}

fn parse_item(l: &str) -> Option<(u32, Item)> {
    let mut slots = [""; 9];
    let f = fields(l, &mut slots)?;
    if f.len() != 9 {
        return None;
    }
    let hex = |s: &str| u64::from_str_radix(s, 16).ok();
    let mut k = f[2].chars();
    let kind = Kind::from_letter(k.next()?)?;
    if k.next().is_some() {
        return None;
    }
    let item = Item { tier: f[1].parse().ok()?, kind, size: hex(f[3])?, attrs: u32::from_str_radix(f[4], 16).ok()?, ctime: hex(f[5])?, atime: hex(f[6])?, mtime: hex(f[7])?, rel: win::units_unhex(f[8])? };
    Some((f[0].parse().ok()?, item))
}

/// The line that closes a batch: a tier's walk (`W <tier> <count>`) or a folder walked in pass
/// 2 (`D <tier> <count> <the folder's id>`: the folder was listed after all).
pub fn batch_end(tier: u8, count: usize, folder: Option<u32>) -> String {
    match folder {
        Some(id) => format!("D {tier} {count} {id}\n"),
        None => format!("W {tier} {count}\n"),
    }
}

/// An outcome's line in the log.
pub fn outcome_line(id: u32, o: &Outcome) -> String {
    outcome_line_sized(id, o, None)
}

pub(crate) fn outcome_line_sized(id: u32, o: &Outcome, length: Option<u64>) -> String {
    let size = length.map_or_else(String::new, |len| format!(" {len:x}"));
    match o {
        Outcome::Done { name } => format!("{id} done {}{size}\n", name.as_ref().map_or("-".into(), |n| win::units_hex(n))),
        Outcome::Partly(p) => format!("{id} partly {} {} {}{size}\n", win::units_hex(&p.name), ranges(&p.bad), ranges(&p.skipped)),
        Outcome::Deferred { have, why, code } => format!("{id} defer {} {code} {have:x}\n", why.word()),
        Outcome::Not { why, code, pass } => format!("{id} not {} {code} {pass}\n", why.word()),
        Outcome::Listed => format!("{id} listed\n"),
        Outcome::Link(t) => format!("{id} link {}\n", if t.is_empty() { "-".into() } else { win::units_hex(t) }),
    }
}

fn parse_outcome(l: &str) -> Option<(u32, Outcome, Option<u64>)> {
    let mut slots = [""; 6];
    let f = fields(l, &mut slots)?;
    let (f, size) = match (f.get(1).copied()?, f.len()) {
        ("done", 4) | ("partly", 6) => {
            let (last, rest) = f.split_last()?;
            (rest, Some(u64::from_str_radix(last, 16).ok()?))
        }
        _ => (f, None),
    };
    let id: u32 = f.first()?.parse().ok()?;
    let o = match (f.get(1).copied()?, f.len()) {
        ("done", 3) => Outcome::Done { name: if f[2] == "-" { None } else { Some(win::units_unhex(f[2]).filter(|n| !n.is_empty())?.into_boxed_slice()) } },
        ("partly", 5) => Outcome::Partly(Box::new(crate::job::Partly { name: win::units_unhex(f[2]).filter(|n| !n.is_empty())?, bad: parse_ranges(f[3])?, skipped: parse_ranges(f[4])? })),
        ("defer", 5) => Outcome::Deferred { why: Why::from_word(f[2])?, code: f[3].parse().ok()?, have: u64::from_str_radix(f[4], 16).ok()? },
        ("not", 5) => Outcome::Not { why: Why::from_word(f[2])?, code: f[3].parse().ok()?, pass: f[4].parse().ok().filter(|p| *p == 1 || *p == 2)? },
        ("listed", 2) => Outcome::Listed,
        ("link", 3) => Outcome::Link(if f[2] == "-" { Box::default() } else { win::units_unhex(f[2]).filter(|n| !n.is_empty())?.into_boxed_slice() }),
        _ => return None,
    };
    Some((id, o, size))
}

/// The second pass began (a log line of its own).
pub const PASS2: &str = "P 2\n";

/// What a replay gives back.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Replay {
    pub items: Vec<Item>,
    /// Tiers whose walk ended (a `W` line).
    pub walked: Vec<u8>,
    pub outcomes: Vec<Option<Outcome>>,
    /// Only copies whose length differed from the walk. A retry still needs the original listing.
    pub(crate) lengths: std::collections::HashMap<usize, u64>,
    pub pass2: bool,
    /// Where each file's good part ends: the files list after its last complete batch, the log
    /// after its last whole line. A resumed job cuts both back to these before it appends (a
    /// torn batch goes with its ids, a torn line goes), so any number of crashes and resumes
    /// leaves state that replays.
    pub files_end: u64,
    pub log_end: u64,
}

impl Replay {
    /// A completed copy can have a numbered name or be in the partly recovered folder.
    /// A missing or replaced copy needs another pass. A check that failed can be retried.
    pub(crate) fn recheck(&mut self, mut holds: impl FnMut(&[u16], u64) -> Result<bool, u32>) -> Result<u64, u32> {
        let mut redone = 0;
        for (i, (it, o)) in self.items.iter().zip(&mut self.outcomes).enumerate() {
            if it.kind != Kind::File {
                continue;
            }
            let name = match o.as_ref() {
                Some(Outcome::Done { name }) => name.as_deref().unwrap_or(&it.rel),
                Some(Outcome::Partly(p)) => &p.name,
                _ => continue,
            };
            if !win::clean_rel(name, 32_767) || !holds(name, self.lengths.get(&i).copied().unwrap_or(it.size))? {
                *o = None;
                redone += 1;
            }
        }
        Ok(redone)
    }
}

/// The complete lines of a file (a torn last line dropped), each with the byte offset after its
/// newline, or Err with the first that is not UTF-8.
fn lines(b: &[u8]) -> Result<impl Iterator<Item = (&str, usize)>, String> {
    let end = b.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1);
    let text = std::str::from_utf8(&b[..end]).map_err(|_| "a line that is not text".to_string())?;
    let mut at = 0;
    Ok(text.split_inclusive('\n').map(move |l| {
        at += l.len();
        (l.trim_end_matches('\n').trim_end_matches('\r'), at)
    }))
}

/// Files + log as they were written. Err: a line that is not torn and does not parse.
pub fn replay(files: &[u8], log: &[u8]) -> Result<Replay, String> {
    let mut r = Replay::default();
    let mut batch: Vec<Item> = Vec::new();
    let mut listed: Vec<u32> = Vec::new();
    for (l, end) in lines(files)? {
        if let Some(rest) = l.strip_prefix("W ").or_else(|| l.strip_prefix("D ")) {
            let mut slots = [""; 3];
            let f = fields(rest, &mut slots).ok_or("a batch line that is not in shape")?;
            let walk = l.starts_with('W');
            if f.len() != if walk { 2 } else { 3 } {
                return Err("a batch line that is not in shape".into());
            }
            let tier: u8 = f[0].parse().map_err(|_| "a batch's tier")?;
            let n: usize = f[1].parse().map_err(|_| "a batch's count")?;
            if n != batch.len() {
                return Err(format!("a batch of {} lines says {n}", batch.len()));
            }
            if !walk {
                let folder: u32 = f[2].parse().map_err(|_| "a batch's folder")?;
                if folder as usize >= r.items.len() {
                    return Err("a batch for a folder never walked".into());
                }
                listed.push(folder);
            }
            r.items.append(&mut batch);
            if walk && !r.walked.contains(&tier) {
                r.walked.push(tier);
            }
            r.files_end = end as u64;
            continue;
        }
        let (id, item) = parse_item(l).ok_or_else(|| format!("a line that is not an item: {}", l.chars().take(40).collect::<String>()))?;
        if id as usize != r.items.len() + batch.len() {
            return Err(format!("item {id} out of order"));
        }
        batch.push(item);
    }
    // A batch without its count line: the crash came mid-walk; that walk is done again.
    r.outcomes = vec![None; r.items.len()];
    for (l, end) in lines(log)? {
        r.log_end = end as u64;
        if l == PASS2.trim_end() {
            r.pass2 = true;
            continue;
        }
        let (id, o, size) = parse_outcome(l).ok_or_else(|| format!("a log line that is not in shape: {}", l.chars().take(40).collect::<String>()))?;
        if let Some(len) = size {
            r.lengths.insert(id as usize, len);
        } else {
            r.lengths.remove(&(id as usize));
        }
        match r.outcomes.get_mut(id as usize) {
            Some(slot) => *slot = Some(o),
            None => return Err(format!("a log line for item {id}, which was never walked")),
        }
    }
    // A folder whose pass-2 batch is in the files list was listed, whatever the log got to say.
    for id in listed {
        if matches!(r.outcomes[id as usize], None | Some(Outcome::Deferred { .. })) {
            r.outcomes[id as usize] = Some(Outcome::Listed);
        }
    }
    // Everything that is not a plain file gets its answer as its walk is kept, one log line each
    // after the batch is on disk. A hard end in between (the window closed, the power lost)
    // leaves such an item in the list with no answer, and nothing would ever give it one: a
    // folder the first listing could not read would never be listed again. So each gets the
    // answer its walk gave it: a folder is left for pass 2 to list.
    let pass = if r.pass2 { 2 } else { 1 };
    for (it, o) in r.items.iter().zip(r.outcomes.iter_mut()).filter(|(_, o)| o.is_none()) {
        *o = match it.kind {
            Kind::File => None,
            Kind::OnlineOnly | Kind::OnlineFolder => Some(Outcome::Not { why: Why::Online, code: 0, pass }),
            Kind::Efs => Some(Outcome::Not { why: Why::Efs, code: 0, pass }),
            Kind::Cache => Some(Outcome::Not { why: Why::Cache, code: 0, pass }),
            Kind::Link => Some(Outcome::Link(Box::default())),
            Kind::Folder => Some(Outcome::Deferred { have: 0, why: Why::FolderUnread, code: 0 }),
        };
    }
    // An item whose path the job never joins onto its folder (a files list on
    // a stick, damaged or edited: `..`, a stream, a NUL) is refused for its name, whatever the
    // log says: never written, never walked again.
    for (it, o) in r.items.iter().zip(r.outcomes.iter_mut()) {
        if !crate::walk::rel_ok(&it.rel) {
            *o = Some(Outcome::Not { why: Why::NameRefused, code: crate::walk::BAD_NAME, pass: 1 });
        }
    }
    Ok(r)
}

/// An append-only state file, flushed per write. Nothing is written once a write failed (the
/// job then cannot be resumed; the window is told once).
pub struct Appender {
    file: Option<std::fs::File>,
    pub failed: bool,
}

impl Appender {
    pub fn open(path: &Path) -> Appender {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path);
        Appender { failed: f.is_err(), file: f.ok() }
    }

    /// A resumed job's file, cut back to `len` (where its replay ended) before anything is
    /// appended: a torn last line or batch would otherwise run into the next.
    pub fn resume(path: &Path, len: u64) -> Appender {
        use std::io::{Seek, SeekFrom};
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(path).and_then(|mut f| {
            f.set_len(len)?;
            f.seek(SeekFrom::End(0))?;
            f.sync_data()?;
            Ok(f)
        });
        Appender { failed: f.is_err(), file: f.ok() }
    }

    /// A record file the command line opened itself, by its folder's handle (made new, or proved
    /// a plain file with one name): appended to as every record file is.
    pub(crate) fn from_file(f: std::fs::File) -> Appender {
        Appender { file: Some(f), failed: false }
    }

    /// `resume` on a record file the command line opened itself: cut back to `len`, then appended.
    pub(crate) fn resume_file(mut f: std::fs::File, len: u64) -> Appender {
        use std::io::{Seek, SeekFrom};
        let r = f.set_len(len).and_then(|_| f.seek(SeekFrom::End(0))).and_then(|_| f.sync_data());
        Appender { failed: r.is_err(), file: r.ok().map(|_| f) }
    }

    /// No file at all (portable and read-only, or the folder could not be written).
    pub fn none() -> Appender {
        Appender { file: None, failed: true }
    }

    pub fn write(&mut self, text: &str) {
        let Some(f) = self.file.as_mut() else { return };
        if f.write_all(text.as_bytes()).and_then(|_| f.sync_data()).is_err() {
            self.failed = true;
            self.file = None;
        }
    }
}

// ---------- one job, one window ----------

/// What a second window on a running job says.
pub const IN_ANOTHER_WINDOW: &str = "This job is open in another VibeRescue window.";

/// `rescue-<id>.lock`, held open with no sharing for as long as a window runs the job: a second
/// window cannot open it (a sharing violation) and leaves the job alone. Windows deletes it when
/// it is closed, the process's end included; one a power cut left behind is held by nobody and is
/// simply taken over.
pub struct JobLock {
    _file: Box<dyn Send + Sync>,
}

impl JobLock {
    /// A job's lock the command line took itself, through its own folder held as itself (the same
    /// file, opened with no sharing and deleted when closed, never through a link): the engine
    /// holds it for the run as it holds one of its own (`Setup::lock`).
    pub(crate) fn kept(hold: impl Send + Sync + 'static) -> JobLock {
        JobLock { _file: Box::new(hold) }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LockError {
    /// Another window has the job.
    Held,
    /// The lock could not be made (a folder that cannot be written: the state cannot be either).
    Other(String),
}

pub fn lock_job(dir: &Path, id: &str) -> Result<JobLock, LockError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_DELETE_ON_CLOSE};
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join(format!("rescue-{id}.lock"));
    let r = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).access_mode(GENERIC_READ | GENERIC_WRITE | DELETE).share_mode(0).custom_flags(FILE_FLAG_DELETE_ON_CLOSE).open(&path);
    match r {
        Ok(mut f) => {
            let _ = writeln!(f, "{}", std::process::id());
            Ok(JobLock { _file: Box::new(f) })
        }
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => Err(LockError::Held),
        Err(e) => Err(LockError::Other(e.to_string())),
    }
}

// ---------- the destination's marker ----------

/// `<job folder>\.vibe-rescue-<job id>`.
pub fn marker_path(job_dir: &[u16], id: &str) -> Vec<u16> {
    win::join(job_dir, &win::w(&format!(".vibe-rescue-{id}")))
}

pub fn marker_body(nonce: &str) -> Vec<u8> {
    format!("VibeRescue job marker\n{nonce}\n").into_bytes()
}

/// The marker read back holds this job's nonce.
pub fn marker_matches(body: &[u8], nonce: &str) -> bool {
    body == marker_body(nonce).as_slice()
}

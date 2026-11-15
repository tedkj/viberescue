//! The writer thread (SPEC section 4): one per job, fed by the reader through a bounded queue of
//! 8 chunks. Each chunk is written to the file's part (`<name>.<6 hex>.vrpart`, created new,
//! unbuffered and write-through), its hash appended to the sidecar, then the range is read back
//! unbuffered from the destination and compared: a mismatch rewrites it once from the buffer
//! still in hand, a second fails the file. Done: the part is renamed to its name (never over
//! another: a taken name gets " (2)", " (3)"), or under `_partly-recovered` when ranges were
//! zero-filled, its times and attributes set, the sidecar deleted.
//!
//! A destination that fills up or goes away is a problem for the whole job, not for the file:
//! the writer says so (`Status::problem`), keeps every part as it is, and drops what comes until
//! the reader resets it after Resume.

use crate::dest::{Dest, Part, dest_full_code, dest_gone_code};
use crate::job::{Item, Outcome, Range, Shared, Why};
use crate::state::Appender;
use crate::sums::{self, Rec};
use crate::win::{self, Aligned};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};

/// Chunks in the queue between the reader and the writer.
pub const QUEUE: usize = 8;
/// Buffers in circulation: the queue, one being read, one being written.
pub const BUFFERS: usize = QUEUE + 2;
pub const CHUNK: usize = 1 << 20;

pub struct Chunk {
    pub id: u32,
    pub off: u64,
    pub buf: Aligned,
    /// The data bytes in `buf` (the rest is padding).
    pub len: usize,
    pub hash: [u8; 32],
    pub bad: Vec<Range>,
    pub skipped: Vec<Range>,
}

/// How a file's reading ended, as the reader tells the writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Every byte was sent.
    Complete,
    /// Left for pass 2 (the part stays).
    Deferred(Why, u32),
    /// The file cannot be read on (its open failed for good): what its part holds verified
    /// stays, the rest is zero-filled and listed as skipped (`_partly-recovered`); nothing
    /// verified: not copied.
    Cut(Why, u32),
    /// Not copied (it changed while it was read): the part and its sidecar go.
    Fail(Why, u32),
    /// Paused (the source went away, or the user paused mid-file): the part stays, nothing said.
    Keep,
    /// Stopped: the part and its sidecar go.
    Abandon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The destination is full.
    Full,
    /// The destination stopped answering (a share that dropped, a disk pulled).
    Gone(u32),
}

pub enum Start {
    /// Read from this offset (a part's verified length, or 0), the version of this size and
    /// last-write time: the open's, or when it could not say, the one the part holds (RVC2-4).
    From(u64, (u64, u64)),
    /// The writer answered for this file already (the destination refused it): do not read.
    Skip,
    /// The destination has a problem: pause.
    Problem,
}

pub enum Msg {
    /// `src`: the source file's size and last-write time as this open reads them: a part is
    /// continued only when it holds that version (FEC1). None: they could not be read, which is
    /// no difference: a part goes on, on the version it holds (RVC2-4).
    Begin { id: u32, size: u64, src: Option<(u64, u64)>, pass: u8, reply: Sender<Start> },
    /// The file's open failed for good (gone, refused, hanging): answered from its part on the
    /// destination, never from the log (R-RESCUE-1). Nothing is made for it: no part, no folder.
    /// The reply is `Problem` when the job must pause, `Skip` otherwise.
    Settle { id: u32, why: Why, code: u32, pass: u8, reply: Sender<Start> },
    Chunk(Chunk),
    End { id: u32, how: End, pass: u8 },
    /// After a pause for a destination problem: the problem is over; no part is open.
    Reset,
    /// After any pause, before anything more is written: the destination must still hold this
    /// job's marker (a disk swapped at the same letter, a folder moved away: the job's problem).
    Verify,
    /// Every message before this is handled: say so (Stop waits for its parts to be gone).
    Sync(Sender<()>),
    Quit,
}

/// What the writer tells the reader without being asked.
#[derive(Default)]
pub struct Status {
    pub problem: Mutex<Option<Problem>>,
    /// The file the writer gave up on (the reader stops reading it), u32::MAX: none.
    pub abandoned: AtomicU32,
}

impl Status {
    pub fn problem(&self) -> Option<Problem> {
        *self.problem.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Outcomes go to the model and the log, in that order, under one lock each.
pub struct Recorder {
    pub model: Shared,
    pub log: Mutex<Appender>,
}

impl Recorder {
    pub fn record(&self, id: u32, o: Outcome) {
        let line = crate::state::outcome_line(id, &o);
        self.model.lock().set(id, o);
        self.log.lock().unwrap_or_else(|e| e.into_inner()).write(&line);
    }

    pub fn note(&self, line: &str) {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).write(line);
    }
}

/// The names a file's part and sidecar get: `<name>.<6 hex>.vrpart` beside where it will be
/// (a name too long to carry the suffix takes `~vr<id>` instead).
pub fn part_paths(job_dir: &[u16], rel: &[u16], id: u32, short: &str) -> (Vec<u16>, Vec<u16>) {
    let name = win::file_name(rel);
    let dir = win::join(job_dir, win::parent(rel));
    let base = if name.len() > 230 { win::w(&format!("~vr{id}")) } else { name.to_vec() };
    let mk = |ext: &str| {
        let mut n = base.clone();
        n.extend(win::w(&format!(".{short}.{ext}")));
        win::join(&dir, &n)
    };
    (mk("vrpart"), mk("vrsums"))
}

/// The folder for files that are complete in length but not in content.
pub const PARTLY: &str = "_partly-recovered";

/// `rel` with " (n)" before its extension: "a.txt" → "a (2).txt", "a" → "a (2)", ".rc" → ".rc (2)".
pub fn numbered(rel: &[u16], n: u32) -> Vec<u16> {
    let name = win::file_name(rel);
    let dot = name.iter().rposition(|&c| c == b'.' as u16).filter(|&i| i > 0);
    let (stem, ext) = match dot {
        Some(i) => (&name[..i], &name[i..]),
        None => (name, &[][..]),
    };
    let mut new = stem.to_vec();
    new.extend(win::w(&format!(" ({n})")));
    new.extend_from_slice(ext);
    let parent = win::parent(rel);
    if parent.is_empty() { new } else { win::join(parent, &new) }
}

/// All zeros (eight bytes at a time: a sparse file's holes are big).
pub fn is_zero(b: &[u8]) -> bool {
    // SAFETY: u64 has no invalid bit patterns; align_to splits off what is not aligned.
    let (head, mid, tail) = unsafe { b.align_to::<u64>() };
    head.iter().all(|&x| x == 0) && mid.iter().all(|&x| x == 0) && tail.iter().all(|&x| x == 0)
}

fn round_up(n: u64, unit: u64) -> u64 {
    n.div_ceil(unit) * unit
}

/// What the writer is doing to the current file.
struct Cur {
    id: u32,
    pass: u8,
    item: Item,
    size: u64,
    part: Box<dyn Part>,
    sums_path: Vec<u16>,
    verified: u64,
    bad: Vec<Range>,
    skipped: Vec<Range>,
    /// The last-write time of the version the part holds: the copy gets it (FEC1).
    mtime: u64,
    /// The sidecar's first line, still to be written with the first chunk's.
    head: Option<String>,
}

impl Cur {
    fn sparse(&self) -> bool {
        self.item.attrs & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SPARSE_FILE != 0
    }
}

pub struct Config {
    pub dest: Arc<dyn Dest>,
    pub job_dir: Vec<u16>,
    pub short: String,
    pub id: String,
    pub nonce: String,
    pub rec: Arc<Recorder>,
    pub status: Arc<Status>,
}

/// Start the writer: its queue, the buffer pool's return, and the thread.
pub fn spawn(cfg: Config) -> (SyncSender<Msg>, Receiver<Aligned>, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Msg>(QUEUE);
    let (pool_tx, pool_rx) = std::sync::mpsc::channel::<Aligned>();
    for _ in 0..BUFFERS {
        let _ = pool_tx.send(Aligned::new(CHUNK));
    }
    let h = std::thread::Builder::new().name("writer".into()).spawn(move || run(cfg, rx, pool_tx)).expect("the writer thread");
    (tx, pool_rx, h)
}

fn run(cfg: Config, rx: Receiver<Msg>, pool: Sender<Aligned>) {
    let mut w = W { sector: u64::from(cfg.dest.sector().max(512)), back: Aligned::new(CHUNK), cur: None, made: Vec::new(), cfg };
    while let Ok(m) = rx.recv() {
        match m {
            Msg::Begin { id, size, src, pass, reply } => {
                let s = w.begin(id, size, src, pass);
                let _ = reply.send(s);
            }
            Msg::Settle { id, why, code, pass, reply } => {
                let s = w.settle(id, why, code, pass);
                let _ = reply.send(s);
            }
            Msg::Chunk(mut c) => {
                w.chunk(&mut c);
                let _ = pool.send(c.buf);
            }
            Msg::End { id, how, pass: _ } => w.end(id, how),
            Msg::Reset => {
                *w.cfg.status.problem.lock().unwrap_or_else(|e| e.into_inner()) = None;
                w.cur = None;
            }
            Msg::Verify => {
                if !w.problem() && !w.answers() {
                    w.set_problem(Problem::Gone(windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND));
                }
            }
            Msg::Sync(done) => {
                let _ = done.send(());
            }
            Msg::Quit => break,
        }
    }
}

struct W {
    cfg: Config,
    sector: u64,
    /// The read-back buffer.
    back: Aligned,
    cur: Option<Cur>,
    /// Folders made (or found) on the destination lately.
    made: Vec<Vec<u16>>,
}

/// Why a part found in place could not be looked at.
enum Unseen {
    /// Its sidecar could not be read (R-RESCUE2-3).
    Sums(u32),
    /// The part itself, or a cut that failed.
    Dest(u32),
}

impl From<u32> for Unseen {
    fn from(e: u32) -> Unseen {
        Unseen::Dest(e)
    }
}

fn why_refused(code: u32) -> Why {
    use windows_sys::Win32::Foundation::*;
    if matches!(code, ERROR_INVALID_NAME | ERROR_FILENAME_EXCED_RANGE | ERROR_BAD_PATHNAME | ERROR_DIRECTORY) { Why::NameRefused } else { Why::DestRefused }
}

/// The written range read back unbuffered and compared with the source's hash. A hole of a
/// sparse part past its end reads as zeros without a read.
fn read_back(cur: &mut Cur, back: &mut Aligned, c: &Chunk, padded: usize, hole: bool) -> Result<bool, u32> {
    if hole && cur.part.size()? <= c.off {
        return Ok(true);
    }
    let b = &mut back.as_mut_slice()[..padded];
    let n = cur.part.read_at(c.off, b)?;
    Ok(n >= c.len && crate::hash::sha256(&b[..c.len]) == c.hash)
}

impl W {
    fn problem(&self) -> bool {
        self.cfg.status.problem().is_some()
    }

    /// A destination error: the whole job's problem (full, gone), or the file's (Ok back).
    fn classify(&self, code: u32) -> Result<u32, Problem> {
        if dest_full_code(code) {
            return Err(Problem::Full);
        }
        if dest_gone_code(code) || !self.answers() {
            return Err(Problem::Gone(code));
        }
        Ok(code)
    }

    /// The destination still answers as this job's (its marker is there with the nonce).
    fn answers(&self) -> bool {
        let m = crate::state::marker_path(&self.cfg.job_dir, &self.cfg.id);
        self.cfg.dest.read_small(&m, 4096).is_ok_and(|b| crate::state::marker_matches(&b, &self.cfg.nonce))
    }

    fn set_problem(&mut self, p: Problem) {
        *self.cfg.status.problem.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
        self.cur = None; // the part stays as it is on the disk
    }

    /// Folders under the job's folder, made as needed. The job's folder itself (and anything
    /// above it) is never made here: it was made with its marker at Start, and when it is missing
    /// now the destination is not this job's any more (the create then fails, and the marker
    /// check says so).
    fn mkdirs(&mut self, dir: &[u16]) -> Result<(), u32> {
        if self.made.iter().any(|d| d == dir) || dir == self.cfg.job_dir.as_slice() {
            return Ok(());
        }
        self.make_under(dir)?;
        if self.made.len() > 64 {
            self.made.remove(0);
        }
        self.made.push(dir.to_vec());
        Ok(())
    }

    fn make_under(&self, dir: &[u16]) -> Result<(), u32> {
        use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND};
        let root = &self.cfg.job_dir;
        if !(dir.len() > root.len() + 1 && dir[..root.len()] == root[..] && dir[root.len()] == win::BACKSLASH) {
            return Err(ERROR_INVALID_PARAMETER);
        }
        match self.cfg.dest.mkdir(dir) {
            Err(ERROR_PATH_NOT_FOUND) => {
                let parent = win::parent(dir);
                if parent.len() <= root.len() {
                    // The job's folder is gone.
                    return Err(ERROR_PATH_NOT_FOUND);
                }
                self.make_under(parent)?;
                self.cfg.dest.mkdir(dir)
            }
            r => r,
        }
    }

    /// The current file is not copied: its part and sidecar go (names of this job's only).
    fn fail_file(&mut self, why: Why, code: u32) {
        if let Some(c) = self.cur.take() {
            self.cfg.status.abandoned.store(c.id, Ordering::SeqCst);
            let (id, pass, sums) = (c.id, c.pass, c.sums_path.clone());
            let _ = c.part.delete();
            let _ = self.cfg.dest.delete(&sums);
            self.cfg.rec.record(id, Outcome::Not { why, code, pass });
        }
    }

    /// A destination error on the current file: the job's problem, or the file's end.
    fn failed(&mut self, code: u32) {
        match self.classify(code) {
            Err(p) => self.set_problem(p),
            Ok(c) => self.fail_file(why_refused(c), c),
        }
    }

    fn begin(&mut self, id: u32, size: u64, src: Option<(u64, u64)>, pass: u8) -> Start {
        self.begin_part(id, size, src, pass, false)
    }

    /// `over`: the old part was just deleted for a start-over. Its name can stay delete-pending
    /// a moment (a scanner holding it with delete sharing, on exFAT or FAT32), so an open or
    /// create that fails then answers through `later`, as the delete itself does (RVC2-5).
    fn begin_part(&mut self, id: u32, size: u64, src: Option<(u64, u64)>, pass: u8, over: bool) -> Start {
        self.cur = None;
        if self.problem() {
            return Start::Problem;
        }
        let item = { self.cfg.rec.model.lock().items.get(id as usize).cloned() };
        let Some(item) = item else { return Start::Skip };
        let (part_path, sums_path) = part_paths(&self.cfg.job_dir, &item.rel, id, &self.cfg.short);
        let dir = win::parent(&part_path).to_vec();
        if let Err(e) = self.mkdirs(&dir) {
            return self.refused(id, e, pass);
        }
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        let sparse = item.attrs & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SPARSE_FILE != 0;
        let walk = (item.size, item.mtime);
        let (part, verified, bad, skipped, head, (size, mtime)) = match self.cfg.dest.open(&part_path) {
            Ok(mut p) => match self.verify_part(p.as_mut(), &sums_path, sparse) {
                // Continued only when it holds the version of the file this open reads (FEC1):
                // its size and last-write time as at the open its first bytes came from. A part
                // longer than that version, or of another version, starts again. Only a known
                // difference throws verified bytes away (RVC1, RVC2-4): a sidecar from before
                // the line stands for the walk's version, and an open that cannot say its own
                // version is no difference: the part goes on, on the version it holds.
                Ok((v, b, s, origin)) => {
                    let held = origin.unwrap_or(walk);
                    let now = src.unwrap_or(held);
                    if v <= now.0 && held == now {
                        (p, v, b, s, None, now)
                    } else {
                        drop(p);
                        // A delete refused for a passing reason (a scanner holding the part) is
                        // tried again in pass 2, as an unreadable sidecar is (RVC2).
                        if let Err(e) = self.cfg.dest.delete(&part_path) {
                            return self.later(id, e, pass);
                        }
                        let _ = self.cfg.dest.delete(&sums_path);
                        return self.begin_part(id, size, src, pass, true);
                    }
                }
                Err(Unseen::Sums(e)) => return self.later(id, e, pass),
                Err(Unseen::Dest(e)) => return self.refused(id, e, pass),
            },
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
                // A sidecar without its part says nothing. A new part is of the version this
                // open reads, or the walk's when it cannot say.
                let _ = self.cfg.dest.delete(&sums_path);
                let mtime = src.map_or(item.mtime, |o| o.1);
                match self.cfg.dest.create(&part_path, sparse) {
                    Ok(p) => (p, 0, Vec::new(), Vec::new(), Some(sums::origin_line(size, mtime)), (size, mtime)),
                    Err(e) if over => return self.later(id, e, pass),
                    Err(e) => return self.refused(id, e, pass),
                }
            }
            Err(e) if over => return self.later(id, e, pass),
            Err(e) => return self.refused(id, e, pass),
        };
        self.cfg.status.abandoned.store(u32::MAX, Ordering::SeqCst);
        self.cur = Some(Cur { id, pass, item, size, part, sums_path, verified, bad, skipped, mtime, head });
        Start::From(verified, (size, mtime))
    }

    /// The file's open failed for good: what its part holds verified stays (partly recovered,
    /// the rest skipped), a file with nothing verified is not copied. Its part is looked at as it
    /// is on the destination, so bytes saved after the log's last word on the file (a crash mid
    /// file) count too (R-RESCUE-1). Never a part made, never a folder.
    fn settle(&mut self, id: u32, why: Why, code: u32, pass: u8) -> Start {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        self.cur = None;
        if self.problem() {
            return Start::Problem;
        }
        let item = { self.cfg.rec.model.lock().items.get(id as usize).cloned() };
        let Some(item) = item else { return Start::Skip };
        let (part_path, sums_path) = part_paths(&self.cfg.job_dir, &item.rel, id, &self.cfg.short);
        let sparse = item.attrs & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SPARSE_FILE != 0;
        match self.cfg.dest.open(&part_path) {
            Ok(mut p) => match self.verify_part(p.as_mut(), &sums_path, sparse) {
                Ok((verified, bad, skipped, origin)) => {
                    self.cfg.status.abandoned.store(u32::MAX, Ordering::SeqCst);
                    // The size and time of the version the part holds, where its sidecar says
                    // them (FEC1). The part is never cut below what it holds verified.
                    let (size, mtime) = origin.unwrap_or((item.size, item.mtime));
                    let size = size.max(verified);
                    self.cur = Some(Cur { id, pass, item, size, part: p, sums_path, verified, bad, skipped, mtime, head: None });
                    self.end(id, End::Cut(why, code));
                    if self.problem() { Start::Problem } else { Start::Skip }
                }
                Err(Unseen::Sums(e) | Unseen::Dest(e)) => self.left(id, e, why, code, pass),
            },
            Err(e @ (ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)) => {
                // No part: nothing was saved, unless the destination is not this job's now.
                if e == ERROR_PATH_NOT_FOUND && !self.answers() {
                    self.set_problem(Problem::Gone(e));
                    return Start::Problem;
                }
                self.cfg.rec.record(id, Outcome::Not { why, code, pass });
                Start::Skip
            }
            Err(e) => self.left(id, e, why, code, pass),
        }
    }

    /// A part that could not be looked at: the job's problem (it pauses), or the file's answer
    /// with its part left as it is.
    fn left(&mut self, id: u32, e: u32, why: Why, code: u32, pass: u8) -> Start {
        match self.classify(e) {
            Err(p) => {
                self.set_problem(p);
                Start::Problem
            }
            Ok(_) => {
                self.cfg.rec.record(id, Outcome::Not { why, code, pass });
                Start::Skip
            }
        }
    }

    /// The file's sidecar could not be read (a scanner holding it, a device error that may pass):
    /// the job's problem, or the file tried again later with its part and sidecar as they are
    /// (pass 1 defers it; in pass 2 it is not copied, its part kept). What the sidecar vouches
    /// for is never cut on a read that failed (R-RESCUE2-3).
    fn later(&mut self, id: u32, code: u32, pass: u8) -> Start {
        if pass == 1
            && let Ok(c) = self.classify(code)
        {
            self.cfg.rec.record(id, Outcome::Deferred { have: 0, why: Why::DestRefused, code: c });
            return Start::Skip;
        }
        self.refused(id, code, pass)
    }

    /// The destination said no at the start of a file: the job's problem, or this file's.
    fn refused(&mut self, id: u32, code: u32, pass: u8) -> Start {
        match self.classify(code) {
            Err(p) => {
                self.set_problem(p);
                Start::Problem
            }
            Ok(c) => {
                self.cfg.rec.record(id, Outcome::Not { why: why_refused(c), code: c, pass });
                Start::Skip
            }
        }
    }

    /// A part found in place: trusted up to the last chunk whose bytes read back match its
    /// sidecar line; the rest is cut off (the part and the sidecar both). The sidecar is read a
    /// block at a time, whatever its length (R-RESCUE-6: a 210 GB file read in 64 KiB chunks
    /// has 3.4 million lines, 280 MB), and only the running sums are kept. A hole of a sparse
    /// part is zeros by definition: its lines are checked against the hash of zeros, unread.
    /// Also the source's size and last-write time its first line names (None: no such line).
    #[allow(clippy::type_complexity)]
    fn verify_part(&mut self, p: &mut dyn Part, sums_path: &[u16], sparse: bool) -> Result<(u64, Vec<Range>, Vec<Range>, Option<(u64, u64)>), Unseen> {
        use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        const BLOCK: usize = 1 << 20;
        let len = p.size()?;
        let (mut verified, mut good_bytes) = (0u64, 0u64);
        let (mut bad, mut skipped): (Vec<Range>, Vec<Range>) = (Vec::new(), Vec::new());
        let (mut origin, mut first) = (None, true);
        // The sidecar's bytes not yet parsed (at most a block and a line), and where to read next.
        let mut carry: Vec<u8> = Vec::with_capacity(BLOCK + 4096);
        let mut pos = 0u64;
        let mut block = vec![0u8; BLOCK];
        // A sparse part's allocated range known from `data.0` on: (asked at, start, end).
        let mut data: Option<(u64, u64, u64)> = None;
        let mut zeros: Option<(u64, [u8; 32])> = None;
        let whole = 'read: loop {
            let n = match self.cfg.dest.read_range(sums_path, pos, &mut block) {
                Ok(n) => n,
                Err(ERROR_FILE_NOT_FOUND) if pos == 0 => 0,
                // A read that failed says nothing of the sidecar's lines: the part stays as it
                // is, nothing cut (R-RESCUE2-3). Only a line torn or wrong earns a cut.
                Err(e) => return Err(Unseen::Sums(e)),
            };
            pos += n as u64;
            carry.extend_from_slice(&block[..n]);
            let mut used = 0usize;
            while let Some(nl) = carry[used..].iter().position(|&b| b == b'\n') {
                if std::mem::take(&mut first)
                    && let Some(o) = sums::parse_origin(&carry[used..used + nl])
                {
                    origin = Some(o);
                    good_bytes += nl as u64 + 1;
                    used += nl + 1;
                    continue;
                }
                let Some(r) = sums::parse_next(&carry[used..used + nl], verified) else { break 'read false };
                if r.end() > len || r.len > CHUNK as u64 || !self.chunk_holds(p, &r, sparse, &mut data, &mut zeros)? {
                    break 'read false;
                }
                verified = r.end();
                good_bytes += nl as u64 + 1;
                bad.extend_from_slice(&r.bad);
                skipped.extend_from_slice(&r.skipped);
                used += nl + 1;
            }
            carry.drain(..used);
            if n == 0 {
                // The end: whole when no torn line is left over.
                break 'read carry.is_empty();
            }
            if carry.len() > 4096 {
                break 'read false; // no line is that long
            }
        };
        if verified != len {
            p.set_len(verified)?;
        }
        if !whole {
            if good_bytes == 0 {
                self.cfg.dest.delete(sums_path)?
            } else {
                self.cfg.dest.cut(sums_path, good_bytes)?
            }
        }
        Ok((verified, bad, skipped, origin))
    }

    /// One sidecar line's chunk reads back from the part as its hash says.
    fn chunk_holds(&mut self, p: &mut dyn Part, r: &Rec, sparse: bool, data: &mut Option<(u64, u64, u64)>, zeros: &mut Option<(u64, [u8; 32])>) -> Result<bool, u32> {
        if sparse {
            if !data.is_some_and(|(asked, _, end)| asked <= r.off && r.off < end) {
                // A part that cannot say where its holes are (exFAT and FAT32 have no
                // FSCTL_QUERY_ALLOCATED_RANGES, and no sparse files) knows no hole: every chunk
                // from here on is read back, as for any part (R-RESCUE2-1).
                let (s, e) = match p.data_range(r.off) {
                    Ok(d) => d.unwrap_or((u64::MAX, u64::MAX)),
                    Err(_) => (r.off, u64::MAX),
                };
                *data = Some((r.off, s, e));
            }
            if let Some((_, start, _)) = *data
                && r.end() <= start
            {
                // In a hole: zeros, unread.
                if !zeros.is_some_and(|(l, _)| l == r.len) {
                    let z = &mut self.back.as_mut_slice()[..r.len as usize];
                    z.fill(0);
                    *zeros = Some((r.len, crate::hash::sha256(z)));
                }
                return Ok(zeros.is_some_and(|(_, h)| h == r.hash));
            }
        }
        let padded = round_up(r.len, self.sector) as usize;
        let b = &mut self.back.as_mut_slice()[..padded];
        let n = p.read_at(r.off, b)?;
        Ok((n as u64) >= r.len && crate::hash::sha256(&b[..r.len as usize]) == r.hash)
    }

    /// One chunk: write, record its hash in the sidecar, read back and compare; a mismatch is
    /// written again once from the buffer still in hand, a second fails the file.
    fn chunk(&mut self, c: &mut Chunk) {
        if self.problem() {
            return;
        }
        let padded = round_up(c.len as u64, self.sector) as usize;
        let Some(cur) = self.cur.as_ref() else { return };
        if cur.id != c.id || c.off != cur.verified || padded > c.buf.capacity() || c.len == 0 {
            return;
        }
        // The padding after the data is zeros (the buffer held another chunk before).
        c.buf.as_mut_slice()[c.len..padded].fill(0);
        let hole = cur.sparse() && is_zero(&c.buf.as_slice()[..c.len]);
        let line = sums::line(&Rec { off: c.off, len: c.len as u64, hash: c.hash, bad: c.bad.clone(), skipped: c.skipped.clone() });
        for attempt in 0..2 {
            let cur = self.cur.as_mut().unwrap();
            if (!hole || attempt == 1)
                && let Err(e) = cur.part.write_at(c.off, &c.buf.as_slice()[..padded])
            {
                return self.failed(e);
            }
            if attempt == 0 {
                let sums = cur.sums_path.clone();
                // The first chunk's line comes after the sidecar's first line (FEC1).
                let text = cur.head.take().map_or_else(|| line.clone(), |h| h + &line);
                if let Err(e) = self.cfg.dest.append(&sums, text.as_bytes()) {
                    return self.failed(e);
                }
            }
            let cur = self.cur.as_mut().unwrap();
            match read_back(cur, &mut self.back, c, padded, hole) {
                Ok(true) => {
                    cur.verified = c.off + c.len as u64;
                    cur.bad.extend_from_slice(&c.bad);
                    cur.skipped.extend_from_slice(&c.skipped);
                    self.cfg.rec.model.lock().bytes_written += c.len as u64;
                    return;
                }
                Ok(false) => {}
                Err(e) => return self.failed(e),
            }
        }
        self.fail_file(Why::DestBad, 0);
    }

    fn end(&mut self, id: u32, how: End) {
        if self.problem() || self.cur.as_ref().is_none_or(|c| c.id != id) {
            return;
        }
        match how {
            End::Keep => self.cur = None,
            End::Fail(why, code) => self.fail_file(why, code),
            End::Abandon => {
                if let Some(c) = self.cur.take() {
                    let _ = c.part.delete();
                    let _ = self.cfg.dest.delete(&c.sums_path);
                }
            }
            End::Deferred(why, code) => {
                if let Some(c) = self.cur.take() {
                    // Bytes read while the file changed may be torn: pass 2 starts it over.
                    let have = if why == Why::Changed {
                        let _ = c.part.delete();
                        let _ = self.cfg.dest.delete(&c.sums_path);
                        0
                    } else {
                        c.verified
                    };
                    self.cfg.rec.record(id, Outcome::Deferred { have, why, code });
                }
            }
            End::Cut(why, code) => {
                let c = self.cur.as_mut().unwrap();
                if c.verified == 0 {
                    return self.fail_file(why, code);
                }
                if c.size > c.verified {
                    let tail = (c.verified, c.size - c.verified);
                    c.skipped.push(tail);
                }
                self.finish();
            }
            End::Complete => {
                if self.cur.as_ref().is_some_and(|c| c.verified != c.size) {
                    // Not every byte came: never "done".
                    return self.fail_file(Why::Unreadable, 0);
                }
                self.finish();
            }
        }
    }

    /// Into place: its own name, a numbered one when that is taken, or `_partly-recovered`.
    fn finish(&mut self) {
        let Some(c) = self.cur.as_mut() else { return };
        if let Err(e) = c.part.set_len(c.size) {
            return self.failed(e);
        }
        let partly = !c.bad.is_empty() || !c.skipped.is_empty();
        // Nothing of it could be read at all: not copied (a file of zeros is not "partly saved").
        let lost: u64 = crate::job::coalesce(c.bad.iter().chain(&c.skipped).copied().collect()).iter().map(|r| r.1).sum();
        if c.size > 0 && lost >= c.size {
            return self.fail_file(Why::Unreadable, 0);
        }
        let rel = if partly { win::join(&win::w(PARTLY), &c.item.rel) } else { c.item.rel.clone() };
        if partly {
            let dir = win::join(&self.cfg.job_dir, win::parent(&rel));
            if let Err(e) = self.mkdirs(&dir) {
                return self.failed(e);
            }
        }
        let c = self.cur.as_mut().unwrap();
        // The last-write time of the version the bytes came from, not the walk's (FEC1).
        let times = (c.item.ctime, c.item.atime, c.mtime);
        let attrs = c.item.attrs;
        let mut name = rel.clone();
        let mut n = 1u32;
        let timed = loop {
            let to = win::join(&self.cfg.job_dir, &name);
            match c.part.finish(&to, times, attrs) {
                Ok(t) => break t,
                Err(e) if (e == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS || e == windows_sys::Win32::Foundation::ERROR_FILE_EXISTS) && n < 999 => {
                    n += 1;
                    name = numbered(&rel, n);
                }
                Err(e) => return self.failed(e),
            }
        };
        let c = self.cur.take().unwrap();
        if !timed {
            self.cfg.rec.model.lock().notes.push((c.id, crate::job::Note::TimesNotSet));
        }
        if self.cfg.dest.delete(&c.sums_path).is_err() {
            self.cfg.rec.model.lock().notes.push((c.id, crate::job::Note::SidecarLeft));
        }
        let o = if partly { Outcome::Partly(Box::new(crate::job::Partly { bad: crate::job::coalesce(c.bad), skipped: crate::job::coalesce(c.skipped), name })) } else { Outcome::Done { name: (name != c.item.rel).then(|| name.into_boxed_slice()) } };
        self.cfg.rec.record(c.id, o);
    }
}

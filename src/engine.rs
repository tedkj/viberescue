//! A rescue job, run (SPEC sections 2-5): one reader thread for the source (this one: the walk
//! and every read), one writer thread for the destination, a bounded queue of 8 chunks between.
//!
//! Tier by tier, each tier is walked and then read in pass 1 (1 MiB reads, 5 s each; a read
//! that fails or times out, or a file slower than 256 KiB/s over 10 s, is deferred: its bytes
//! so far stay in its part). Then pass 2 lists the deferred folders again and reads every
//! deferred file from its part's verified length: 64 KiB reads with 30 s each, a failing one
//! retried sector by sector, an unreadable sector zero-filled and recorded, and after 8 bad
//! sectors in a row 1 MiB skipped (zero-filled, recorded as skipped).
//!
//! The source going away, the destination filling up or going away, and the helper ending are
//! not failures of a file: the job pauses, says why, and goes on from where it was after
//! Resume. Pause stops between reads; Stop ends the job (the parts of unfinished files go).

use crate::dest::Dest;
use crate::health::Read;
use crate::job::{Item, Kind, Model, Outcome, Shared, Why};
use crate::source::{Answer, Entry, Fail, Guard, Source, SourceFile, disk_gone_code};
use crate::state::{self, Appender, Meta, Replay, Status};
use crate::tiers::{self, Layout};
use crate::walk::{self, Found, Halt};
use crate::win::{self, Aligned};
use crate::writer::{self, Chunk, End, Recorder, Start};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Every time and size the reader works with (the tests run the same code faster).
#[derive(Clone, Debug)]
pub struct Timing {
    pub chunk1: usize,
    pub read1: Duration,
    /// Pass 1 defers a file reading slower than this (bytes per second) over `slow_window`.
    pub slow_rate: u64,
    pub slow_window: Duration,
    pub chunk2: usize,
    pub read2: Duration,
    pub sector: Duration,
    /// Bad sectors in a row before a skip, and the skip.
    pub bad_run: u32,
    pub skip: u64,
    pub open: Duration,
    pub list: Duration,
    /// A cancel not done after this: the window says Windows is waiting on the disk.
    pub hung: Duration,
    /// Waiting this long: the window says to unplug the disk and plug it in again.
    pub unplug: Duration,
    /// A Resume's checks of the source and the destination: past this they are given up on and
    /// the job stays paused, saying so (R-RESCUE-3).
    pub check: Duration,
}

impl Timing {
    pub fn real() -> Timing {
        Timing {
            chunk1: 1 << 20,
            read1: Duration::from_secs(5),
            slow_rate: 256 * 1024,
            slow_window: Duration::from_secs(10),
            chunk2: 64 * 1024,
            read2: Duration::from_secs(30),
            sector: Duration::from_secs(30),
            bad_run: 8,
            skip: 1 << 20,
            open: Duration::from_secs(30),
            list: Duration::from_secs(30),
            hung: Duration::from_secs(60),
            unplug: Duration::from_secs(180),
            check: Duration::from_secs(60),
        }
    }

    /// The same rules on a test's clock.
    pub fn fast() -> Timing {
        Timing { read1: Duration::from_millis(150), slow_window: Duration::from_millis(300), read2: Duration::from_millis(200), sector: Duration::from_millis(60), open: Duration::from_millis(200), list: Duration::from_millis(300), hung: Duration::from_millis(100), unplug: Duration::from_millis(400), check: Duration::from_millis(1500), ..Timing::real() }
    }
}

/// Why a job is paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pause {
    /// The user pressed Pause.
    User,
    /// The source stopped answering (unplugged, powered down).
    SourceGone(u32),
    /// The destination is full.
    DestFull,
    /// The destination stopped answering.
    DestGone(u32),
    /// The administrator helper ended (opens of another user's files fail now).
    HelperGone,
    /// The administrator helper gave up: the disk left too many of its opens hanging (RESCUE-9).
    HelperStuck,
}

#[derive(Default)]
struct CtlState {
    stop: bool,
    pause: Option<Pause>,
    /// Tests: end at once, as a crash would (nothing cleaned up, nothing more written).
    crash: bool,
    /// Tests: crash at the checkpoint after this many more.
    crash_in: Option<u32>,
    /// A checkpoint waited for Resume since this was last taken.
    waited: bool,
    /// The user said at a Resume to go on although the disks cannot be told apart (R-RESCUE-7):
    /// kept in the job's meta.
    dest_unproven: bool,
    /// The destination's disk model and serial a "Resume anyway" accepted (R-RESCUE2-2): kept
    /// in the job's meta.
    dest_disk: Option<(String, String)>,
}

/// The window's hand on a running job.
#[derive(Default)]
pub struct Control {
    st: Mutex<CtlState>,
    cv: Condvar,
}

impl Control {
    fn lock(&self) -> std::sync::MutexGuard<'_, CtlState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Pause between reads (the current chunk finishes or times out).
    pub fn pause(&self) {
        let mut s = self.lock();
        if s.pause.is_none() {
            s.pause = Some(Pause::User);
        }
    }

    pub fn resume(&self) {
        self.lock().pause = None;
        self.cv.notify_all();
    }

    pub fn stop(&self) {
        self.lock().stop = true;
        self.cv.notify_all();
    }

    pub fn paused(&self) -> Option<Pause> {
        self.lock().pause
    }

    /// The user said to go on although the disks cannot be told apart: the job's meta keeps it
    /// (the next Resume, or a resume after a crash, does not ask again).
    pub fn keep_unproven(&self) {
        self.lock().dest_unproven = true;
    }

    fn unproven(&self) -> bool {
        self.lock().dest_unproven
    }

    /// The user said the destination's disk, under another hardware serial now, is the one the
    /// rescue started on: the job's meta keeps its model and serial now.
    pub fn keep_disk(&self, model: String, serial: String) {
        self.lock().dest_disk = Some((model, serial));
    }

    fn disk(&self) -> Option<(String, String)> {
        self.lock().dest_disk.clone()
    }

    /// Tests: the process dies here (the job's files stay exactly as they are).
    #[doc(hidden)]
    pub fn crash(&self) {
        let mut s = self.lock();
        s.crash = true;
        s.stop = true;
        drop(s);
        self.cv.notify_all();
    }

    /// Tests: the process dies at the checkpoint after `n` more (between reads, between files,
    /// between walks: every place the job waits for Pause).
    #[doc(hidden)]
    pub fn crash_after(&self, n: u32) {
        self.lock().crash_in = Some(n);
    }

    /// Whether a checkpoint waited for Resume since the last time this was asked.
    fn take_waited(&self) -> bool {
        std::mem::take(&mut self.lock().waited)
    }

    fn crashed(&self) -> bool {
        self.lock().crash
    }

    pub fn stopping(&self) -> bool {
        self.lock().stop
    }

    fn pause_for(&self, p: Pause) {
        self.lock().pause = Some(p);
    }

    /// Between reads: wait while paused; false when the job is to stop.
    fn checkpoint(&self) -> bool {
        let mut s = self.lock();
        match s.crash_in {
            Some(0) => {
                s.crash = true;
                s.stop = true;
            }
            Some(n) => s.crash_in = Some(n - 1),
            None => {}
        }
        loop {
            if s.stop {
                return false;
            }
            if s.pause.is_none() {
                return true;
            }
            s.waited = true;
            s = self.cv.wait_timeout(s, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// What the job tells the window (each carries nothing of another job: the window's handler
/// is bound to this job's epoch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The layout is known and the tiers are set.
    Started,
    /// A tier's walk ended.
    Walked { tier: u8, files: u64, bytes: u64 },
    /// The destination's free space is short of what the tier still needs (a warning).
    Space { tier: u8, need: u64, free: u64 },
    /// The second pass began.
    Pass2,
    /// The job paused itself (or honoured the user's Pause).
    Paused(Pause),
    /// The job ended: every tier and both passes, or stopped.
    Ended { stopped: bool },
    /// The source could not be read at all.
    Failed(String),
    /// The job's state cannot be written: it cannot be resumed after a crash.
    StateLost,
}

/// What a job needs.
pub struct Setup {
    pub meta: Meta,
    pub picked: state::SourceKind,
    pub source: Arc<dyn Source>,
    pub dest: Arc<dyn Dest>,
    /// Where the state files go (None: portable and read-only; the job cannot be resumed).
    pub state_dir: Option<PathBuf>,
    pub timing: Timing,
    /// A job read back after a crash or a reboot: its layout is in the meta.
    pub replay: Option<Replay>,
    /// The job's lock, taken by the window before it read the job's state (R-RESCUE-5); None:
    /// the engine takes it.
    pub lock: Option<Arc<state::JobLock>>,
}

/// A job that runs.
pub struct Running {
    pub ctl: Arc<Control>,
    pub model: Shared,
    pub guard: Arc<Guard>,
    pub thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// Wait for the job's thread (tests; and the window at exit, after Stop).
    pub fn join(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn start(setup: Setup, events: impl Fn(Event) + Send + 'static) -> Running {
    start_with(setup, Arc::new(Control::default()), events)
}

/// Writes a job's meta whole; true when it is on disk (`Records::save_meta`).
pub type MetaSaver = Box<dyn Fn(&Meta) -> bool + Send>;

/// The job's record files as the command line hands them over: opened by handle in its own data
/// folder held as itself (never by path), and how they go at the job's end (by handle too). The
/// window never uses this: it opens and deletes its records by path (`state_dir`).
pub struct Records {
    pub files: Appender,
    pub log: Appender,
    /// Deletes the job's file list and log at its end (called once the ended meta is on disk).
    pub forget: Box<dyn FnOnce() + Send>,
    /// Writes the job's meta whole (the command line's: by its data folder's handle, never by a
    /// path); true when it is on disk. The window writes its meta by path (`state::write_meta`).
    pub save_meta: MetaSaver,
}

/// `start` with the record files already open (the command line's route: `Records`).
pub fn start_records(setup: Setup, records: Records, events: impl Fn(Event) + Send + 'static) -> Running {
    let ctl = Arc::new(Control::default());
    let model = Shared::new(Model::new(&[]));
    let guard = Guard::new();
    let (c, m, g) = (ctl.clone(), model.clone(), guard.clone());
    let thread = std::thread::Builder::new().name("reader".into()).spawn(move || run(setup, Some(records), c, m, g, Box::new(events))).expect("the reader thread");
    Running { ctl, model, guard, thread: Some(thread) }
}

/// Tests: a job on a control set up before it starts (a crash at a given step).
#[doc(hidden)]
pub fn start_with(setup: Setup, ctl: Arc<Control>, events: impl Fn(Event) + Send + 'static) -> Running {
    let model = Shared::new(Model::new(&[]));
    let guard = Guard::new();
    let (c, m, g) = (ctl.clone(), model.clone(), guard.clone());
    let thread = std::thread::Builder::new().name("reader".into()).spawn(move || run(setup, None, c, m, g, Box::new(events))).expect("the reader thread");
    Running { ctl, model, guard, thread: Some(thread) }
}

/// How one file's reading ended for the job.
enum Next {
    /// On to the next file.
    Go,
    /// The job stops.
    Stop,
    /// The job pauses (and the pass looks again from its start after Resume).
    Pause(Pause),
}

/// How a pass over a file stopped early.
enum Cut {
    Stop,
    Pause(Pause),
    /// Pass 1: left for pass 2.
    Defer(Why, u32),
    /// The file changed while it was read.
    Changed,
    /// The writer gave up on it (it said why).
    GaveUp,
}

struct Ctx {
    meta: Meta,
    src: Arc<dyn Source>,
    dest: Arc<dyn Dest>,
    t: Timing,
    g: Arc<Guard>,
    ctl: Arc<Control>,
    model: Shared,
    rec: Arc<Recorder>,
    wtx: SyncSender<writer::Msg>,
    pool: Receiver<Aligned>,
    spare: Vec<Aligned>,
    wstatus: Arc<writer::Status>,
    files: Appender,
    state_dir: Option<PathBuf>,
    /// The command line's meta writer (`Records::save_meta`); None: by path, as the window writes.
    meta_saver: Option<MetaSaver>,
    events: Box<dyn Fn(Event) + Send>,
    cache: HashMap<Vec<u16>, Vec<Entry>>,
    max_file: Option<u64>,
    logical: u64,
    physical: u64,
    told_lost: bool,
}

fn round_up(n: u64, unit: u64) -> u64 {
    n.div_ceil(unit.max(1)) * unit.max(1)
}

fn run(s: Setup, records: Option<Records>, ctl: Arc<Control>, model: Shared, g: Arc<Guard>, events: Box<dyn Fn(Event) + Send>) {
    g.bind_reader();
    // One window per job (RESCUE-2): the job's lock, held until this thread ends. Another
    // window has it: nothing of this job is touched here.
    let _lock = match (&s.lock, &s.state_dir) {
        (Some(l), _) => Some(l.clone()),
        (None, Some(d)) => match state::lock_job(d, &s.meta.id) {
            Ok(l) => Some(Arc::new(l)),
            Err(state::LockError::Held) => {
                g.done.store(true, std::sync::atomic::Ordering::SeqCst);
                events(Event::Failed(state::IN_ANOTHER_WINDOW.into()));
                return;
            }
            Err(state::LockError::Other(_)) => None,
        },
        (None, None) => None,
    };
    crate::source::watchdog(g.clone());
    let (files, log, forget, meta_saver) = match (records, &s.state_dir) {
        (Some(r), _) => (r.files, r.log, Some(r.forget), Some(r.save_meta)),
        (None, Some(d)) => {
            let _ = std::fs::create_dir_all(d);
            let (_, f, l) = state::paths(d, &s.meta.id);
            match &s.replay {
                Some(r) => (Appender::resume(&f, r.files_end), Appender::resume(&l, r.log_end), None, None),
                None => (Appender::open(&f), Appender::open(&l), None, None),
            }
        }
        (None, None) => (Appender::none(), Appender::none(), None, None),
    };
    let rec = Arc::new(Recorder { model: model.clone(), log: Mutex::new(log) });
    let wstatus = Arc::new(writer::Status::default());
    let job_dir = s.meta.dest_dir();
    let (wtx, pool, wthread) = writer::spawn(writer::Config { dest: s.dest.clone(), job_dir, short: s.meta.short().to_string(), id: s.meta.id.clone(), nonce: s.meta.nonce.clone(), rec: rec.clone(), status: wstatus.clone() });
    let fs = s.dest.fs_name().to_ascii_uppercase();
    let (logical, physical) = s.source.sectors();
    let mut c = Ctx {
        meta: s.meta,
        src: s.source,
        dest: s.dest,
        t: s.timing,
        g: g.clone(),
        ctl,
        model,
        rec,
        wtx,
        pool,
        spare: Vec::new(),
        wstatus,
        files,
        state_dir: s.state_dir,
        meta_saver,
        events,
        cache: HashMap::new(),
        max_file: (fs == "FAT32" || fs == "FAT").then_some(0xFFFF_FFFF),
        logical: u64::from(logical.max(512)),
        physical: u64::from(physical.max(logical).max(512)),
        told_lost: false,
    };
    let stopped = !c.job(s.picked, s.replay);
    if c.ctl.crashed() {
        let _ = c.wtx.send(writer::Msg::Quit);
        drop(c);
        let _ = wthread.join();
        g.done.store(true, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    let saved = c.close(stopped);
    let _ = c.wtx.send(writer::Msg::Quit);
    drop(c.wtx);
    let _ = wthread.join();
    // SEC-Rescue-1 (Ted, 2026-10-28): the job ended (finished or stopped: never resumed again),
    // so its list of the customer's files and its log go, closed first. Only those two files of
    // this job's; the meta and everything copied stay. Only once the ended status is on disk
    // (RIN3-4): a meta still saying Running resumes from them, and a crash in between is
    // finished by the next start.
    if saved
        && c.meta.status != Status::Running
        && let Some(d) = c.state_dir.clone()
    {
        c.files = Appender::none();
        *c.rec.log.lock().unwrap_or_else(|e| e.into_inner()) = Appender::none();
        match forget {
            Some(f) => f(),
            None => {
                let _ = state::forget_records(&d, &c.meta.id);
            }
        }
    }
    g.done.store(true, std::sync::atomic::Ordering::SeqCst);
    (c.events)(Event::Ended { stopped });
}

impl Ctx {
    fn model(&self) -> std::sync::MutexGuard<'_, Model> {
        self.model.lock()
    }

    fn say(&self, e: Event) {
        (self.events)(e)
    }

    /// The meta written (no state folder: nothing to write, so not written).
    fn save_meta(&self) -> bool {
        if let Some(d) = &self.state_dir {
            let mut m = self.meta.clone();
            m.dest.unproven |= self.ctl.unproven();
            if let Some((model, serial)) = self.ctl.disk() {
                m.dest.disk_model = model;
                m.dest.disk_serial = serial;
            }
            if let Some(save) = &self.meta_saver {
                return save(&m);
            }
            return state::write_meta(d, &m).is_ok();
        }
        false
    }

    /// After a wait for Resume: an answer given at that Resume is kept in the meta at once.
    fn resumed(&self) {
        if (self.ctl.unproven() && !self.meta.dest.unproven) || self.ctl.disk().is_some() {
            let _ = self.save_meta();
        }
    }

    /// The state could not be written: said once.
    fn check_state(&mut self) {
        let lost = self.state_dir.is_none() || self.files.failed || self.rec.log.lock().unwrap_or_else(|e| e.into_inner()).failed;
        if lost && !self.told_lost {
            self.told_lost = true;
            self.say(Event::StateLost);
        }
    }

    /// Between steps: wait while paused (false: stopped). After a pause, the writer checks the
    /// destination is still this job's before it writes anything more (RESCUE-1).
    fn checkpoint(&self) -> bool {
        if !self.ctl.checkpoint() {
            return false;
        }
        if self.ctl.take_waited() {
            self.resumed();
            let _ = self.wtx.send(writer::Msg::Verify);
        }
        true
    }

    /// Pause for `p` and wait for Resume (false: stopped meanwhile). After a destination
    /// problem the writer starts clean; after any pause it checks the destination first.
    fn wait(&mut self, p: Pause) -> bool {
        self.ctl.pause_for(p);
        self.say(Event::Paused(p));
        if !self.ctl.checkpoint() {
            return false;
        }
        self.ctl.take_waited();
        self.resumed();
        if matches!(p, Pause::DestFull | Pause::DestGone(_)) {
            let _ = self.wtx.send(writer::Msg::Reset);
        }
        let _ = self.wtx.send(writer::Msg::Verify);
        true
    }

    /// Every message to the writer so far is handled.
    fn sync_writer(&self) {
        let _busy = self.src.hold();
        let (tx, rx) = std::sync::mpsc::channel();
        if self.wtx.send(writer::Msg::Sync(tx)).is_ok() {
            let _ = rx.recv();
        }
    }

    /// The whole job; false when it was stopped.
    fn job(&mut self, picked: state::SourceKind, replay: Option<Replay>) -> bool {
        let layout = if replay.is_some() {
            self.meta.layout.clone()
        } else {
            loop {
                if !self.checkpoint() {
                    return false;
                }
                match walk::layout(&*self.src, picked, self.t.list, &self.g) {
                    Ok(l) => break l,
                    Err((_, Some(Halt::Stop))) => return false,
                    Err((_, Some(Halt::SourceGone(code)))) => {
                        if !self.wait(Pause::SourceGone(code)) {
                            return false;
                        }
                    }
                    Err((_, Some(h @ (Halt::HelperGone | Halt::HelperStuck)))) => {
                        if !self.wait(if h == Halt::HelperStuck { Pause::HelperStuck } else { Pause::HelperGone }) {
                            return false;
                        }
                    }
                    Err((f, None)) => {
                        let why = if f == Fail::Os(5) { "access denied".to_string() } else { format!("{} (error {})", walk::folder_why(f).0.text(), f.code()) };
                        self.say(Event::Failed(format!("The source could not be read: {why}.")));
                        self.meta.status = Status::Stopped;
                        return false;
                    }
                }
            }
        };
        self.meta.layout = layout.clone();
        self.src.layout_known(&layout.profiles);
        self.meta.status = Status::Running;
        let _ = self.save_meta();
        let order = tiers::order(layout.kind);
        let mut pass2 = false;
        {
            let mut m = self.model();
            *m = Model::new(order);
            if let Some(r) = &replay {
                m.add(r.items.clone());
                for (i, o) in r.outcomes.iter().enumerate() {
                    if let Some(o) = o {
                        m.set(i as u32, o.clone());
                    }
                }
                for t in &r.walked {
                    m.mark_walked(*t);
                }
                pass2 = r.pass2;
            }
        }
        self.say(Event::Started);
        self.check_state();
        // Pass 1, tier by tier: walk, then read.
        if !pass2 {
            for &t in order {
                self.model().tier = t;
                let walked = self.model().tier(t).is_some_and(|c| c.walked);
                if !walked && !self.walk_tier(&layout, t) {
                    return false;
                }
                self.model().pass = 1;
                if !self.pass(1, t) {
                    return false;
                }
            }
            self.rec.note(state::PASS2);
        }
        // Pass 2: the deferred folders, then the deferred files, tier by tier.
        self.model().pass = 2;
        self.say(Event::Pass2);
        loop {
            for &t in order {
                self.model().tier = t;
                if !self.folders_again(&layout, t) || !self.pass(2, t) {
                    return false;
                }
            }
            // Never finished with a destination problem unsaid: every file of the job has its
            // answer only once the writer is through without one (FEC2).
            self.sync_writer();
            match self.wstatus.problem() {
                None => break,
                Some(p) => {
                    if !self.wait(dest_pause(p)) {
                        return false;
                    }
                }
            }
        }
        self.meta.status = Status::Finished;
        true
    }

    /// Walk tier `t` (again after a pause), then keep its items.
    fn walk_tier(&mut self, layout: &Layout, t: u8) -> bool {
        loop {
            self.model().walking = true;
            let ctl = self.ctl.clone();
            let r = walk::walk(&*self.src, layout, t, &[], self.t.list, &self.g, &mut self.cache, &|| ctl.stopping());
            self.model().walking = false;
            match r {
                Ok(found) => {
                    self.keep(found, t, None);
                    self.model().mark_walked(t);
                    let (files, bytes) = self.model().tier(t).map_or((0, 0), |c| (c.files, c.bytes));
                    self.say(Event::Walked { tier: t, files, bytes });
                    self.space(t);
                    return true;
                }
                Err(Halt::Stop) => return false,
                Err(Halt::SourceGone(code)) => {
                    self.cache.clear();
                    if !self.wait(Pause::SourceGone(code)) {
                        return false;
                    }
                }
                Err(h @ (Halt::HelperGone | Halt::HelperStuck)) => {
                    self.cache.clear();
                    if !self.wait(if h == Halt::HelperStuck { Pause::HelperStuck } else { Pause::HelperGone }) {
                        return false;
                    }
                }
            }
        }
    }

    /// A walk's items, sorted (smallest first), into the model, the files list (one batch,
    /// closed by its count line) and the log (the outcomes they have at once).
    fn keep(&mut self, found: Found, t: u8, folder: Option<u32>) {
        type First = (Option<(Why, u32)>, Option<Vec<u16>>);
        let mut pairs: Vec<(Item, First)> = found.items.into_iter().zip(found.first.into_iter().zip(found.targets)).collect();
        // The same order as `job::sort_items`: what will not be read first, then by size and name.
        pairs.sort_by(|a, b| (a.0.kind == Kind::File, a.0.size, &a.0.rel).cmp(&(b.0.kind == Kind::File, b.0.size, &b.0.rel)));
        let (items, first): (Vec<Item>, Vec<First>) = pairs.into_iter().unzip();
        let n = items.len();
        let mut lines = String::new();
        let range = {
            let mut m = self.model();
            let base = m.items.len() as u32;
            for (i, it) in items.iter().enumerate() {
                lines.push_str(&state::item_line(base + i as u32, it));
            }
            m.add(items)
        };
        lines.push_str(&state::batch_end(t, n, folder));
        let busy = self.src.hold();
        self.files.write(&lines);
        drop(busy);
        let pass = if folder.is_some() { 2 } else { 1 };
        for (id, (f, target)) in range.zip(first) {
            if let Some(t) = target {
                self.rec.record(id, Outcome::Link(t.into_boxed_slice()));
            }
            if let Some((why, code)) = f {
                let kind = self.model().items[id as usize].kind;
                let o = if kind == Kind::Folder && pass == 1 && !walk::for_good(code) { Outcome::Deferred { have: 0, why, code } } else { Outcome::Not { why, code, pass } };
                self.rec.record(id, o);
            }
        }
        if let Some(fid) = folder {
            self.rec.record(fid, Outcome::Listed);
        }
        self.check_state();
    }

    /// Warn when the destination is short of what the tier still needs.
    fn space(&self, t: u8) {
        let need: u64 = {
            let m = self.model();
            m.items.iter().zip(&m.out).filter(|(it, o)| it.tier == t && it.kind == Kind::File && o.is_none()).map(|(it, _)| it.size).sum()
        };
        if let Some(free) = self.dest.free()
            && free < need
        {
            self.say(Event::Space { tier: t, need, free });
        }
    }

    /// The deferred folders of tier `t`, listed again and walked from there. They are collected
    /// once (a folder that fails in pass 2 is answered at once, never deferred again), and each is
    /// asked about again after a pause.
    fn folders_again(&mut self, layout: &Layout, t: u8) -> bool {
        let todo: Vec<u32> = {
            let m = self.model();
            m.items.iter().zip(&m.out).enumerate().filter(|(_, (it, o))| it.tier == t && it.kind == Kind::Folder && matches!(o, Some(Outcome::Deferred { .. }))).map(|(i, _)| i as u32).collect()
        };
        let mut todo = todo.into_iter().peekable();
        loop {
            let Some(&id) = todo.peek() else { return true };
            if !matches!(self.model().out[id as usize], Some(Outcome::Deferred { .. })) {
                todo.next();
                continue;
            }
            if !self.checkpoint() {
                return false;
            }
            let rel = self.model().items[id as usize].rel.clone();
            let ctl = self.ctl.clone();
            match walk::walk(&*self.src, layout, t, &rel, self.t.list, &self.g, &mut self.cache, &|| ctl.stopping()) {
                Ok(found) => {
                    let again = found.items.first().is_some_and(|i| i.kind == Kind::Folder && i.rel == rel);
                    if again {
                        let (why, code) = found.first[0].unwrap_or((Why::FolderUnread, 0));
                        self.rec.record(id, Outcome::Not { why, code, pass: 2 });
                    } else {
                        self.keep(found, t, Some(id));
                    }
                }
                Err(Halt::Stop) => return false,
                Err(Halt::SourceGone(code)) => {
                    if !self.wait(Pause::SourceGone(code)) {
                        return false;
                    }
                }
                Err(h @ (Halt::HelperGone | Halt::HelperStuck)) => {
                    if !self.wait(if h == Halt::HelperStuck { Pause::HelperStuck } else { Pause::HelperGone }) {
                        return false;
                    }
                }
            }
        }
    }

    /// One pass over tier `t`'s files: those without an answer (pass 1), or deferred or new
    /// (pass 2). After a pause it looks again from the start: what got its answer is skipped.
    fn pass(&mut self, pass: u8, t: u8) -> bool {
        'again: loop {
            self.sync_writer();
            let ids: Vec<u32> = {
                let m = self.model();
                (0..m.items.len())
                    .filter(|&i| {
                        let it = &m.items[i];
                        it.tier == t && it.kind == Kind::File && (m.out[i].is_none() || (pass == 2 && matches!(m.out[i], Some(Outcome::Deferred { .. }))))
                    })
                    .map(|i| i as u32)
                    .collect()
            };
            for id in ids {
                match self.read_file(id, pass) {
                    Next::Go => {}
                    Next::Stop => return false,
                    Next::Pause(p) => {
                        if !self.wait(p) {
                            return false;
                        }
                        continue 'again;
                    }
                }
                self.check_state();
            }
            // The last file's last chunks and its end may still be with the writer: a
            // destination problem there is the job's too, never left for a next file that may
            // not come (FEC2).
            self.sync_writer();
            if let Some(p) = self.wstatus.problem() {
                if !self.wait(dest_pause(p)) {
                    return false;
                }
                continue 'again;
            }
            return true;
        }
    }

    /// A buffer for the next read (waiting for the writer to give one back, the helper kept
    /// alive meanwhile).
    fn buffer(&mut self) -> Option<Aligned> {
        self.spare.pop().or_else(|| {
            let _busy = self.src.hold();
            self.pool.recv().ok()
        })
    }

    /// Between reads: Pause waits here, Stop and the writer's problems end the file.
    fn between(&self, id: u32) -> Result<(), Cut> {
        if !self.checkpoint() {
            return Err(Cut::Stop);
        }
        if let Some(p) = self.wstatus.problem() {
            return Err(Cut::Pause(dest_pause(p)));
        }
        if self.wstatus.abandoned.load(std::sync::atomic::Ordering::SeqCst) == id {
            return Err(Cut::GaveUp);
        }
        Ok(())
    }

    /// A failed read or open: the disk gone, the helper gone, or just this read.
    fn halted(&self, f: Fail) -> Option<Pause> {
        match f {
            Fail::HelperGone => Some(Pause::HelperGone),
            Fail::HelperStuck => Some(Pause::HelperStuck),
            // Held back by the source (the command line's): paused before a byte, the file left
            // as it was for whoever answers (the command line ends the run there).
            Fail::Held => Some(Pause::User),
            Fail::Os(c) if disk_gone_code(c) => match self.src.root_answers(&self.g) {
                Answer::Same => None,
                Answer::Gone(e) => Some(Pause::SourceGone(e)),
                Answer::Other => Some(Pause::SourceGone(c)),
            },
            _ => None,
        }
    }

    /// A read's numbers (and the helper is told the app is still reading: RESCUE-3).
    fn stat(&self, t0: Instant, r: Read) {
        self.src.touch();
        let mut m = self.model();
        m.stats.record(win::now_ms(), t0.elapsed().as_millis() as u64, r);
    }

    /// A file over the destination's limit (FAT32).
    fn too_big(&self, size: u64) -> bool {
        self.max_file.is_some_and(|max| round_up(size, u64::from(self.dest.sector().max(512))) > max)
    }

    fn read_file(&mut self, id: u32, pass: u8) -> Next {
        let item = self.model().items[id as usize].clone();
        self.model().current = Some((id, 0));
        if self.too_big(item.size) {
            self.rec.record(id, Outcome::Not { why: Why::TooBig, code: 0, pass });
            return Next::Go;
        }
        if !self.checkpoint() {
            return Next::Stop;
        }
        let data_reparse = item.attrs & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let t0 = Instant::now();
        let mut f = match self.src.open_item(&item, data_reparse, self.t.open, &self.g) {
            Ok(f) => f,
            Err(fail) => return self.open_failed(id, fail, pass, t0),
        };
        // The version this open reads (None: it cannot say). Not known is not a difference
        // (RVC1, RVC2-4): the writer then goes on from a part on the version its own sidecar
        // names, and only a new part takes the walk's.
        let now = f.now();
        let (size, _) = now.unwrap_or((item.size, item.mtime));
        if self.too_big(size) {
            self.rec.record(id, Outcome::Not { why: Why::TooBig, code: 0, pass });
            return Next::Go;
        }
        // The version read from here on: the open's, or the one the part holds.
        let (start, (size, mtime)) = match self.begin(id, size, now, pass) {
            Ok(s) => s,
            Err(n) => return n,
        };
        let r = if pass == 1 { self.pass1(id, &mut *f, start, size) } else { self.pass2(id, &mut *f, start, size) };
        let r = r.and_then(|()| if f.now().is_some_and(|(s, m)| s != size || m != mtime) { Err(Cut::Changed) } else { Ok(()) });
        let (how, next) = match r {
            Ok(()) => (Some(End::Complete), Next::Go),
            // A crash (tests) says nothing more to the writer: the part stays as it is.
            Err(Cut::Stop) if self.ctl.crashed() => (None, Next::Stop),
            Err(Cut::Stop) => (Some(End::Abandon), Next::Stop),
            Err(Cut::Pause(p)) => (Some(End::Keep), Next::Pause(p)),
            Err(Cut::Defer(why, code)) => (Some(End::Deferred(why, code)), Next::Go),
            Err(Cut::Changed) if pass == 1 => (Some(End::Deferred(Why::Changed, 0)), Next::Go),
            Err(Cut::Changed) => (Some(End::Fail(Why::Changed, 0)), Next::Go),
            Err(Cut::GaveUp) => (None, Next::Go),
        };
        if let Some(how) = how
            && self.wtx.send(writer::Msg::End { id, how, pass }).is_err()
        {
            return Next::Pause(Pause::DestGone(0));
        }
        self.model().current = None;
        next
    }

    /// Ask the writer for the file's start (its part's verified length, when the part holds the
    /// version `src` says: FEC1) and the size and time of the version to read. A part in place is
    /// read back first (minutes for a big one): the helper is kept alive meanwhile (R-RESCUE-2).
    fn begin(&mut self, id: u32, size: u64, src: Option<(u64, u64)>, pass: u8) -> Result<(u64, (u64, u64)), Next> {
        let _busy = self.src.hold();
        let (tx, rx) = std::sync::mpsc::channel();
        if self.wtx.send(writer::Msg::Begin { id, size, src, pass, reply: tx }).is_err() {
            return Err(Next::Pause(Pause::DestGone(0)));
        }
        match rx.recv() {
            Ok(Start::From(v, version)) => Ok((v, version)),
            Ok(Start::Skip) => Err(Next::Go),
            Ok(Start::Problem) => Err(Next::Pause(self.wstatus.problem().map_or(Pause::DestGone(0), dest_pause))),
            Err(_) => Err(Next::Pause(Pause::DestGone(0))),
        }
    }

    fn open_failed(&mut self, id: u32, f: Fail, pass: u8, t0: Instant) -> Next {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        if let Some(p) = self.halted(f) {
            return Next::Pause(p);
        }
        let (why, code) = match f {
            Fail::Os(c @ (ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)) => {
                // Gone from the disk, unless it is the disk that is gone.
                match self.src.root_answers(&self.g) {
                    Answer::Same => (Why::Gone, c),
                    _ => return Next::Pause(Pause::SourceGone(c)),
                }
            }
            Fail::Os(5) => (Why::Denied, 5),
            Fail::Timeout => {
                self.stat(t0, Read::Timeout);
                (Why::OpenHung, f.code())
            }
            _ => {
                self.stat(t0, Read::Error);
                (Why::Unreadable, f.code())
            }
        };
        if pass == 1 && !matches!(why, Why::Gone | Why::Denied) {
            // Left for pass 2 (its part stays as it is).
            let have = match self.model().out[id as usize] {
                Some(Outcome::Deferred { have, .. }) => have,
                _ => 0,
            };
            self.rec.record(id, Outcome::Deferred { have, why, code });
            return Next::Go;
        }
        // Not there or not this user's (pass 1), or whatever the open said (pass 2): the writer
        // answers from the part on the destination, never from the log, whose `have` misses what
        // was saved after it (a crash mid-file): what is verified stays, partly recovered with
        // the rest skipped; nothing verified: not copied. No part is ever deleted for an open
        // that failed (R-RESCUE-1).
        let _busy = self.src.hold();
        let (tx, rx) = std::sync::mpsc::channel();
        if self.wtx.send(writer::Msg::Settle { id, why, code, pass, reply: tx }).is_err() {
            return Next::Pause(Pause::DestGone(0));
        }
        match rx.recv() {
            Ok(Start::Problem) => Next::Pause(self.wstatus.problem().map_or(Pause::DestGone(0), dest_pause)),
            Ok(_) => Next::Go,
            Err(_) => Next::Pause(Pause::DestGone(0)),
        }
    }

    fn send(&mut self, c: Chunk) -> Result<(), Cut> {
        let n = c.len as u64;
        let busy = self.src.hold();
        self.wtx.send(writer::Msg::Chunk(c)).map_err(|_| Cut::Pause(Pause::DestGone(0)))?;
        drop(busy);
        self.model().bytes_read += n;
        Ok(())
    }

    /// Pass 1: 1 MiB reads, a short timeout each; anything wrong defers the file.
    fn pass1(&mut self, id: u32, f: &mut dyn SourceFile, start: u64, size: u64) -> Result<(), Cut> {
        let mut off = start;
        let mut window = (Instant::now(), 0u64);
        while off < size {
            self.between(id)?;
            let mut buf = self.buffer().ok_or(Cut::Pause(Pause::DestGone(0)))?;
            let left = size - off;
            let data = left.min(self.t.chunk1 as u64) as usize;
            let want = round_up(data as u64, self.logical) as usize;
            self.model().current = Some((id, off));
            let t0 = Instant::now();
            let r = f.read_at(off, &mut buf.as_mut_slice()[..want], self.t.read1, &self.g);
            match r {
                Ok(n) if n >= data => {
                    self.stat(t0, Read::Ok);
                    let hash = crate::hash::sha256(&buf.as_slice()[..data]);
                    self.send(Chunk { id, off, buf, len: data, hash, bad: Vec::new(), skipped: Vec::new() })?;
                    off += data as u64;
                    window.1 += data as u64;
                }
                Ok(_) => {
                    self.spare.push(buf);
                    return Err(Cut::Changed);
                }
                Err(fail) => {
                    self.spare.push(buf);
                    self.stat(t0, if fail == Fail::Timeout { Read::Timeout } else { Read::Error });
                    if let Some(p) = self.halted(fail) {
                        return Err(Cut::Pause(p));
                    }
                    let why = if fail == Fail::Timeout { Why::Timeout } else { Why::Unreadable };
                    return Err(Cut::Defer(why, fail.code()));
                }
            }
            let el = window.0.elapsed();
            if el >= self.t.slow_window && off < size {
                if (window.1 as u128) * 1000 < (self.t.slow_rate as u128) * el.as_millis() {
                    return Err(Cut::Defer(Why::Slow, 0));
                }
                window = (Instant::now(), 0);
            }
        }
        Ok(())
    }

    /// Pass 2: 64 KiB reads; a failing one sector by sector, unreadable sectors zero-filled and
    /// recorded, 1 MiB skipped after 8 bad ones in a row.
    fn pass2(&mut self, id: u32, f: &mut dyn SourceFile, start: u64, size: u64) -> Result<(), Cut> {
        let mut off = start;
        let mut run = 0u32;
        let mut skip_until = 0u64;
        while off < size {
            self.between(id)?;
            let mut buf = self.buffer().ok_or(Cut::Pause(Pause::DestGone(0)))?;
            let block = (size - off).min(self.t.chunk2 as u64) as usize;
            let mut bad: Vec<(u64, u64)> = Vec::new();
            let mut skipped: Vec<(u64, u64)> = Vec::new();
            self.model().current = Some((id, off));
            let whole_skip = off + block as u64 <= skip_until;
            let mut sectors = off < skip_until && !whole_skip;
            if whole_skip {
                buf.as_mut_slice()[..block].fill(0);
                skipped.push((off, block as u64));
            } else if !sectors {
                let want = round_up(block as u64, self.logical) as usize;
                let t0 = Instant::now();
                match f.read_at(off, &mut buf.as_mut_slice()[..want], self.t.read2, &self.g) {
                    Ok(n) if n >= block => {
                        self.stat(t0, Read::Ok);
                        run = 0;
                    }
                    Ok(_) => {
                        self.spare.push(buf);
                        return Err(Cut::Changed);
                    }
                    Err(fail) => {
                        self.stat(t0, if fail == Fail::Timeout { Read::Timeout } else { Read::Error });
                        if let Some(p) = self.halted(fail) {
                            self.spare.push(buf);
                            return Err(Cut::Pause(p));
                        }
                        sectors = true;
                    }
                }
            }
            if sectors {
                let end = off + block as u64;
                let mut pos = off;
                while pos < end {
                    let len = (end - pos).min(self.physical);
                    let at = (pos - off) as usize;
                    if pos < skip_until {
                        let n = (skip_until.min(end) - pos) as usize;
                        buf.as_mut_slice()[at..at + n].fill(0);
                        skipped.push((pos, n as u64));
                        pos += n as u64;
                        continue;
                    }
                    if let Err(e) = self.between(id) {
                        self.spare.push(buf);
                        return Err(e);
                    }
                    let want = round_up(len, self.logical) as usize;
                    let t0 = Instant::now();
                    let r = f.read_at(pos, &mut buf.as_mut_slice()[at..at + want], self.t.sector, &self.g);
                    match r {
                        Ok(n) if n as u64 >= len => {
                            self.stat(t0, Read::Ok);
                            run = 0;
                        }
                        Ok(_) => {
                            self.spare.push(buf);
                            return Err(Cut::Changed);
                        }
                        Err(fail) => {
                            self.stat(t0, if fail == Fail::Timeout { Read::Timeout } else { Read::Error });
                            if let Some(p) = self.halted(fail) {
                                self.spare.push(buf);
                                return Err(Cut::Pause(p));
                            }
                            buf.as_mut_slice()[at..at + len as usize].fill(0);
                            bad.push((pos, len));
                            run += 1;
                            if run >= self.t.bad_run {
                                run = 0;
                                skip_until = round_up(pos + len + self.t.skip, self.physical);
                            }
                        }
                    }
                    pos += len;
                }
            }
            let hash = crate::hash::sha256(&buf.as_slice()[..block]);
            self.send(Chunk { id, off, buf, len: block, hash, bad: crate::job::coalesce(bad), skipped: crate::job::coalesce(skipped) })?;
            off += block as u64;
        }
        Ok(())
    }

    /// The job's end: a stopped job's unfinished parts go (names of this job's only). True: the
    /// ended meta is on disk.
    fn close(&mut self, stopped: bool) -> bool {
        self.sync_writer();
        if stopped {
            let leftovers: Vec<(u32, Vec<u16>)> = {
                let m = self.model();
                m.items.iter().enumerate().filter(|(i, it)| it.kind == Kind::File && !m.out[*i].as_ref().is_some_and(Outcome::is_final)).map(|(i, it)| (i as u32, it.rel.clone())).collect()
            };
            let dir = self.meta.dest_dir();
            for (id, rel) in leftovers {
                let (part, sums) = writer::part_paths(&dir, &rel, id, self.meta.short());
                let _ = self.dest.delete(&part);
                let _ = self.dest.delete(&sums);
            }
            if self.meta.status == Status::Running {
                self.meta.status = Status::Stopped;
            }
        }
        self.meta.ended_ms = win::now_ms();
        let saved = self.save_meta();
        self.model().current = None;
        saved
    }
}

fn dest_pause(p: writer::Problem) -> Pause {
    match p {
        writer::Problem::Full => Pause::DestFull,
        writer::Problem::Gone(c) => Pause::DestGone(c),
    }
}

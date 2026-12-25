//! The window's brain. It lives on the UI thread: it keeps the prefs (in memory, saved on the
//! prefs thread), the toasts, the picks, the running job and its view. The .slint files lay out
//! what it hands them; every word and choice is made here. Everything that touches a disk, a
//! share or the helper runs on a worker; every answer carries the seq or epoch it belongs to,
//! and an answer for another one does nothing.

// `check::Local` by its path: `identity::Local` is the local disk here.
use crate::check::{self, Dot, Fetched, Release, Rows};
use crate::engine::{self, Event, Pause, Running, Setup, Timing};
use crate::fmt;
use crate::health::Health;
use crate::helper::{self, Session};
use crate::identity::{self, Local, Place, Verdict};
use crate::job::Shared;
use crate::prefs::{Change, Store};
use crate::profiles::{Profile, Vol};
use crate::report;
use crate::report_text as rt;
use crate::source::Guard;
use crate::state::{self, Meta, Replay, SourceKind, SourceMeta, Status};
use crate::text::clean_max;
use crate::win;
use crate::world::World;
use crate::{AppWindow, CheckDot, CheckRow, Count, Prefs, Theme, TierRow, ToastItem, ToastKind};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What a profile or a volume's program settings carry, said where the
/// destination is picked.
pub const CREDENTIALS_NOTE: &str = "Program settings go too, saved passwords and sign-ins included: keep the copy as safe as the passwords.";

type Picked = Box<dyn FnOnce(Option<Vec<u16>>) + Send>;
/// The folder picker: (owner, title, start folder, answer).
pub type PickFolder = Box<dyn Fn(isize, &str, Option<PathBuf>, Picked)>;
/// Save As: (owner, title, start folder, file name, answer).
pub type SaveFile = Box<dyn Fn(isize, &str, Option<PathBuf>, &str, Picked)>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer (a toast's "Show").
    pub reveal: Box<dyn Fn(&Path)>,
    /// The system's folder picker: (owner, title, start folder, answer).
    pub pick_folder: PickFolder,
    /// The system's Save As: (owner, title, start folder, file name, answer).
    pub save_file: SaveFile,
    /// A saved report opened in the default browser.
    pub open_page: Box<dyn Fn(Vec<u16>)>,
    pub world: Arc<dyn World>,
    /// Where jobs keep their state (None: portable and read-only: no resume after a crash).
    pub state_dir: Option<PathBuf>,
    /// Portable: the chip's tooltip.
    pub portable: Option<String>,
    /// Why nothing is kept when `state_dir` is None (`portable::read_only_note`), said at start.
    pub read_only_note: Option<String>,
    /// The window to own dialogs and the UAC prompt.
    pub hwnd: Box<dyn Fn() -> isize>,
    /// This PC (MachineGuid): only its own jobs are offered for resume.
    pub pc: String,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, check::Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `net::fetch_release_list`, and is the only place that names it.
    pub fn system(state_dir: Option<PathBuf>, portable: Option<String>, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            pick_folder: Box::new(crate::dialogs::pick_folder),
            save_file: Box::new(crate::dialogs::save_file),
            open_page: Box::new(|p| {
                std::thread::spawn(move || {
                    let _ = crate::host::open_html(&p);
                });
            }),
            world: Arc::new(crate::world::RealWorld),
            state_dir,
            portable,
            read_only_note: None,
            hwnd: Box::new(|| {
                // SAFETY: a plain query of this thread's active window.
                unsafe { windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow() as isize }
            }),
            pc: win::machine_guid(),
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

type PrefsChange = Change<Prefs>;

const PREFS_TELL_MS: u64 = 500;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, in order, so the last value of each setting wins). Once the
/// store is stopped (`finish_prefs_of` gave up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. When either wait gives up, the store is stopped
/// (`Store::stop`): after this returns, the only write that can still land is one already inside
/// `write_atomic` at that moment (whole or not at all; the folder made if missing, so a caller
/// that removes the folder waits for it first with `Store::settle`). Every later flush writes
/// nothing; the changes not written are lost, unsaid, as they would be when the process ends.
fn finish_prefs_of(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

/// How far a source or destination check got.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Check {
    Checking,
    Ok,
    /// Another user's: the helper reads it (one prompt).
    Denied,
    /// It answers, but its root could not be listed now (Start tries again).
    Shaky(String),
    Refused(String),
}

#[derive(Clone, Debug)]
pub(crate) struct SrcFacts {
    pub(crate) kind: SourceKind,
    pub(crate) local: Local,
    pub(crate) vol_guid: Vec<u16>,
    pub(crate) volume_label: String,
    pub(crate) disk_model: String,
    pub(crate) disk_serial: String,
    pub(crate) denied: bool,
    pub(crate) shaky: Option<String>,
    /// Its program settings (AppData) are copied, saved passwords with them.
    pub(crate) settings: bool,
}

struct SourcePick {
    seq: u64,
    kind: SourceKind,
    /// What the user picked, plain (`E:\Users\Ola`).
    path: Vec<u16>,
    title: String,
    /// What the job and the report call it ("Ola (E:)").
    label: String,
    /// Another user's profiles on a volume (the helper is asked; declining goes on without them).
    some_denied: bool,
    check: Check,
    facts: Option<SrcFacts>,
}

struct DestPick {
    seq: u64,
    path: Vec<u16>,
    check: Check,
    place: Option<Place>,
    warnings: Vec<String>,
    free: Option<u64>,
    /// The disks cannot be told apart: Start asks first.
    unproven: bool,
}

pub(crate) type Slot = Arc<Mutex<Option<Arc<Session>>>>;

/// What the start worker hands back.
pub(crate) struct Ready {
    pub(crate) meta: Meta,
    pub(crate) kind: SourceKind,
    /// The root the source is read from (what a helper asked again is given).
    pub(crate) src_root: Vec<u16>,
    pub(crate) source: Arc<dyn crate::source::Source>,
    pub(crate) dest: Arc<dyn crate::dest::Dest>,
    pub(crate) slot: Option<Slot>,
    pub(crate) replay: Option<Replay>,
    pub(crate) note: Option<String>,
    /// The job's lock, held since its state was read (a resume).
    pub(crate) lock: Option<Arc<state::JobLock>>,
    /// The lock on the source's disks (`disk_lock`), held until the job ends.
    pub(crate) disk: Option<crate::companion::DiskLock>,
    /// The physical disks the source lay on when it last answered (None: Windows did not tell).
    pub(crate) src_disks: Option<Vec<u32>>,
}

struct JobRun {
    epoch: u64,
    run: Running,
    meta: Meta,
    src_root: Vec<u16>,
    slot: Option<Slot>,
    source: Arc<dyn crate::source::Source>,
    dest: Arc<dyn crate::dest::Dest>,
    root: Vec<u16>,
    paused: Option<Pause>,
    ended: Option<bool>,
    /// Stop was asked; the engine has not ended yet.
    stopping: bool,
    /// A Resume's checks are running.
    resuming: bool,
    rate: (Instant, u64, f64),
    /// The lock on the source's disks, let go when the job ends.
    disk: Option<crate::companion::DiskLock>,
    /// The source's physical disks as of Start or the last Resume: what Save report judges a
    /// folder by when the source does not answer now.
    src_disks: Option<Vec<u32>>,
}

/// A job found at start that was running when the app last ended.
#[derive(Clone)]
struct Offer {
    meta: Meta,
    done: u64,
    files: u64,
    /// The job's lock, taken when it was found and held until it runs or is let go: no other
    /// window offers or runs it meanwhile, and its state cannot move under this window's
    /// replay.
    lock: Option<Arc<state::JobLock>>,
}

/// A job that ended, as its state folder holds it now: the keep-or-delete dialog asks about
/// it (Ted, 2026-10-29).
#[derive(Clone, Debug)]
struct EndAsk {
    id: String,
    label: String,
    left: state::Left,
}

/// The ended job's ask, if its meta is still in `dir`.
fn end_ask(dir: &Path, m: &Meta) -> Option<EndAsk> {
    state::left(dir, &m.id).map(|left| EndAsk { id: m.id.clone(), label: m.source.label.clone(), left })
}

/// What the "cannot prove these are different disks" dialog answers for.
enum Ask {
    Start,
    /// The paused job's Resume, and what its "Resume anyway" says yes to.
    Resume(Anyway),
    /// A rescue left running, offered at start.
    Offer(Box<Offer>, Anyway),
}

enum Msg {
    Lists { seq: u64, vols: Vec<Vol>, profiles: Vec<Profile> },
    /// A folder from the picker (or why it cannot be a source).
    Picked { seq: u64, r: Result<Vec<u16>, String> },
    Source { seq: u64, r: Result<SrcFacts, String> },
    Dest { seq: u64, r: Result<(Place, Option<Verdict>, Option<u64>), String> },
    LastDest { path: Vec<u16> },
    /// The last destination from prefs answered (taken only while none is set).
    Restored { path: Vec<u16> },
    Started { epoch: u64, r: Result<Box<Ready>, String> },
    Engine { epoch: u64, e: Event },
    /// A Resume's checks passed (the helper asked again, and whether a "resume anyway" is to be
    /// kept), or why not.
    Resumed { epoch: u64, r: Result<(Option<Arc<Session>>, Kept), String> },
    /// The disks cannot be told apart now, for a job started with proof, or the
    /// destination's disk reports another hardware serial: asked, in `text`.
    Unproven { epoch: u64, offer: Option<Box<Offer>>, text: String, anyway: Anyway },
    /// An offered rescue's resume was refused (a disk not there yet, say): said, and offered again
    /// (`offer`; None for a damaged state, which can never be resumed).
    Refused { epoch: u64, offer: Option<Box<Offer>>, e: String },
    Offers { offers: Vec<Offer>, notes: Vec<String>, ends: Vec<EndAsk> },
    /// Jobs that ended: each is asked about (keep or delete its job file).
    Ends(Vec<EndAsk>),
    /// A job file deleted, or why not.
    Deleted { id: String, r: Result<(), state::DeleteError> },
    Report { seq: u64, r: Result<Vec<u16>, String> },
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    toast_time: HashMap<i32, (u64, u64)>,
    vols: Vec<Vol>,
    profiles: Vec<Profile>,
    lists_seq: u64,
    lists_loading: bool,
    seq: u64,
    /// The folder picker's own number: the checks' `seq` moves on while it is open.
    pick_seq: u64,
    source: Option<SourcePick>,
    dest: Option<DestPick>,
    epoch: u64,
    starting: bool,
    job: Option<JobRun>,
    offers: Vec<Offer>,
    /// What the open "cannot prove" dialog is for.
    asking: Option<Ask>,
    report_seq: u64,
    report_busy: bool,
    told_lost: bool,
    /// Ended jobs to ask about, and the one asked now.
    ends: Vec<EndAsk>,
    end_open: Option<EndAsk>,
    /// About's install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    st: RefCell<State>,
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    toasts: Rc<VecModel<ToastItem>>,
    tiers: Rc<VecModel<TierRow>>,
    counts: Rc<VecModel<Count>>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    tick: Timer,
    me: RefCell<std::rc::Weak<App>>,
    timing: Timing,
    /// Resume checks given up on that Windows still holds (`watched`).
    waiting: Arc<AtomicUsize>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A path as the window shows it: plain, cleaned, cut at 400 characters.
fn shown(p: &[u16]) -> String {
    clean_max(&win::lossy(&win::plain(p)), 400)
}

impl App {
    /// Wire the controller to a window made by `crate::window`.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let timing = svc.world.timing();
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(State { prefs, ..State::default() }),
            prefs_tx,
            prefs_pending,
            toasts: Rc::new(VecModel::default()),
            tiers: Rc::new(VecModel::default()),
            counts: Rc::new(VecModel::default()),
            inbox: Arc::new(Mutex::new(Vec::new())),
            tick: Timer::default(),
            me: RefCell::new(std::rc::Weak::new()),
            timing,
            waiting: Arc::new(AtomicUsize::new(0)),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_tiers(ModelRc::from(app.tiers.clone()));
        ui.set_counts(ModelRc::from(app.counts.clone()));
        ui.set_portable(app.svc.portable.is_some());
        ui.set_portable_tip(s(app.svc.portable.clone().unwrap_or_default()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.portable.is_some() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        app.wire(ui);
        if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if app.svc.state_dir.is_none() {
            let note = app.svc.read_only_note.clone().unwrap_or_else(crate::portable::read_only_plain);
            app.toast(&note, ToastKind::Info, None);
        }
        app.lists();
        app.find_offers();
        app.restore_dest();
        app.refresh();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
        on!(on_pick_folder, |a| a.pick_folder());
        on!(on_profile_picked, |a, i| a.profile_picked(i));
        on!(on_volume_picked, |a, i| a.volume_picked(i));
        on!(on_lists_again, |a| a.lists());
        on!(on_pick_dest, |a| a.pick_dest());
        on!(on_start, |a| a.start());
        on!(on_pause, |a| a.pause());
        on!(on_resume, |a| a.resume());
        on!(on_stop, |a| a.stop());
        on!(on_stop_confirm, |a| a.stop_confirm());
        on!(on_save_report, |a| a.save_report());
        on!(on_report_confirm, |a| a.report_confirm());
        on!(on_resume_offer_accept, |a| a.offer_accept());
        on!(on_resume_offer_later, |a| a.offer_later());
        on!(on_resume_offer_forget, |a| a.offer_forget());
        on!(on_close_confirm, |a| a.close_confirm());
        on!(on_unproven_confirm, |a| a.unproven_confirm());
        on!(on_unproven_cancel, |a| a.unproven_cancel());
        on!(on_end_keep, |a| a.end_keep());
        on!(on_end_delete, |a| a.end_delete());
        let w = Rc::downgrade(self);
        ui.window().on_close_requested(move || match w.upgrade() {
            Some(a) => a.close_requested(),
            None => slint::CloseRequestResponse::HideWindow,
        });
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn me(&self) -> std::rc::Weak<App> {
        self.me.borrow().clone()
    }

    // ---------- workers ----------

    /// Run `work` off the UI thread; its message comes back through the inbox (the event loop
    /// is woken; the tests pump it).
    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        let inbox = self.inbox.clone();
        let _ = std::thread::Builder::new().name("worker".into()).stack_size(1024 * 1024).spawn(move || {
            let m = work();
            lock(&inbox).push(m);
            wake();
        });
    }

    /// Handle what the workers and the engine sent (the tests call this).
    pub fn pump(&self) {
        let msgs = std::mem::take(&mut *lock(&self.inbox));
        for m in msgs {
            self.handle(m);
        }
    }

    fn handle(&self, m: Msg) {
        match m {
            Msg::Lists { seq, vols, profiles } => self.lists_done(seq, vols, profiles),
            Msg::Picked { seq, r } => self.picked(seq, r),
            Msg::Source { seq, r } => self.source_done(seq, r),
            Msg::Dest { seq, r } => self.dest_done(seq, r),
            Msg::LastDest { path } => self.last_dest_done(path),
            Msg::Restored { path } => self.restored(path),
            Msg::Started { epoch, r } => self.started(epoch, r),
            Msg::Engine { epoch, e } => self.engine_event(epoch, e),
            Msg::Resumed { epoch, r } => self.resumed(epoch, r),
            Msg::Unproven { epoch, offer, text, anyway } => self.ask_unproven(epoch, offer, text, anyway),
            Msg::Refused { epoch, offer, e } => self.offer_refused(epoch, offer.map(|o| *o), e),
            Msg::Offers { offers, notes, ends } => self.offers_done(offers, notes, ends),
            Msg::Ends(ends) => self.end_found(ends),
            Msg::Deleted { id, r } => self.end_deleted(id, r),
            Msg::Report { seq, r } => self.report_done(seq, r),
        }
    }

    // ---------- prefs ----------

    pub fn prefs(&self) -> Prefs {
        self.st.borrow().prefs.clone()
    }

    pub fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here) before its wake; the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
    }

    /// At exit (and in tests): the prefs writer's last changes onto the file, two seconds at most
    /// for each wait; when one gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    /// At exit: the running job's helper is told to end (the job itself resumes next time).
    pub fn finish(&self) {
        self.finish_prefs();
        if let Some(j) = self.st.borrow().job.as_ref()
            && let Some(slot) = &j.slot
            && let Some(sess) = lock(slot).as_ref()
        {
            sess.close();
        }
    }

    /// Measurements (dev-hooks builds only): pick `src` and `dst` and start as soon as both are
    /// checked, without the pickers.
    #[cfg(feature = "dev-hooks")]
    pub fn dev_start(&self, src: Vec<u16>, dst: Vec<u16>) {
        let title = shown(&src);
        self.set_source(SourceKind::Folder, src, title.clone(), title, false);
        self.last_dest_done(dst);
        let w = self.me();
        let t = Box::leak(Box::new(Timer::default()));
        t.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            if let Some(a) = w.upgrade()
                && a.ready()
                && a.st.borrow().job.is_none()
            {
                a.start();
            }
        });
    }

    /// Tests: an engine event as if from the job `back` starts before the newest (0: this one).
    #[doc(hidden)]
    pub fn test_engine_event(&self, back: u64, e: Event) {
        let epoch = self.st.borrow().epoch.saturating_sub(back);
        lock(&self.inbox).push(Msg::Engine { epoch, e });
    }

    /// Tests: the app dies here, as in a crash or a power cut (the job's files stay as they are).
    #[doc(hidden)]
    pub fn crash_job(&self) {
        let job = self.st.borrow_mut().job.take();
        if let Some(mut j) = job {
            j.run.ctl.crash();
            j.run.join();
        }
    }

    /// Tests: a running rescue stopped, and its end waited for (the rig's folders go next).
    #[doc(hidden)]
    pub fn stop_and_wait(&self) {
        let job = self.st.borrow_mut().job.take();
        if let Some(mut j) = job {
            j.run.ctl.stop();
            j.run.join();
            if let Some(slot) = &j.slot
                && let Some(s) = lock(slot).take()
            {
                s.close();
            }
        }
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        let installed = self.svc.portable.is_none();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- toasts ----------

    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(clean_max(text, 600)), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    fn dialog_open(&self) -> bool {
        self.ui().is_some_and(|ui| ui.get_about_open() || ui.get_dialog() != 0)
    }

    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.dialog_open() {
                a.drop_toast(id);
            }
        });
    }

    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
        self.end_next();
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }

    pub fn toast_texts(&self) -> Vec<String> {
        self.toasts.iter().map(|t| t.text.to_string()).collect()
    }

    // ---------- the source ----------

    fn locked(&self) -> bool {
        let st = self.st.borrow();
        st.starting || st.job.as_ref().is_some_and(|j| j.ended.is_none())
    }

    /// The volumes and profiles, read again.
    fn lists(&self) {
        let seq = {
            let mut st = self.st.borrow_mut();
            st.lists_seq += 1;
            st.lists_loading = true;
            st.lists_seq
        };
        let world = self.svc.world.clone();
        self.bg(move || {
            let vols = world.volumes();
            let profiles = world.profiles(&vols);
            Msg::Lists { seq, vols, profiles }
        });
        self.refresh();
    }

    fn lists_done(&self, seq: u64, vols: Vec<Vol>, profiles: Vec<Profile>) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.lists_seq {
                return;
            }
            st.lists_loading = false;
            st.vols = vols;
            st.profiles = profiles;
        }
        self.refresh();
    }

    fn pick_folder(&self) {
        if self.locked() {
            return;
        }
        // Never on the source: the last local destination, or This PC.
        let start = self.st.borrow().dest.as_ref().map(|d| crate::host::path_from_wide(&d.path));
        let inbox = self.inbox.clone();
        let world = self.svc.world.clone();
        let seq = {
            let mut st = self.st.borrow_mut();
            st.pick_seq += 1;
            st.pick_seq
        };
        (self.svc.pick_folder)(
            (self.svc.hwnd)(),
            "Rescue from this folder",
            start,
            Box::new(move |p| {
                if let Some(p) = p {
                    // Whether it is a share is asked here, on the dialog's thread.
                    let r = if world.is_network(&p) { Err("A network folder: copy from a share with VibeCopy. VibeRescue reads local disks only.".to_string()) } else { Ok(p) };
                    lock(&inbox).push(Msg::Picked { seq, r });
                    wake();
                }
            }),
        );
    }

    fn next_seq(&self) -> u64 {
        let mut st = self.st.borrow_mut();
        st.seq += 1;
        st.seq
    }

    fn profile_picked(&self, i: i32) {
        let p = self.st.borrow().profiles.get(i as usize).cloned();
        let Some(p) = p else { return };
        let title = p.line();
        let label = format!("{} ({}:)", clean_max(&win::lossy(&p.name), 60), p.letter);
        self.set_source(SourceKind::Profile, p.path.clone(), title, label, false);
    }

    fn volume_picked(&self, i: i32) {
        let (v, some_denied) = {
            let st = self.st.borrow();
            let v = st.vols.get(i as usize).cloned();
            let denied = v.as_ref().is_some_and(|v| st.profiles.iter().any(|p| p.letter == v.letter && p.denied));
            (v, denied)
        };
        let Some(v) = v else { return };
        // A drive that did not answer in time has no facts and no profiles looked for (so no
        // admin prompt would be planned for another user's): it is not a source until Lists
        // has read it.
        if v.silent {
            self.toast(&format!("{}: has not answered yet, so it cannot be the source. Press Look again in the list once it does (a failing disk can take minutes).", v.letter), ToastKind::Info, None);
            return;
        }
        let label = if v.label.is_empty() { format!("{}:", v.letter) } else { format!("{}: {}", v.letter, clean_max(&v.label, 40)) };
        self.set_source(SourceKind::Volume, win::w(&format!("{}:\\", v.letter)), v.line(), label, some_denied);
    }

    /// A new source: checked on a worker (identity, disks, whether it answers or is another
    /// user's); the destination is checked again against it.
    fn set_source(&self, kind: SourceKind, path: Vec<u16>, title: String, label: String, some_denied: bool) {
        if self.locked() {
            return;
        }
        let seq = self.next_seq();
        self.st.borrow_mut().source = Some(SourcePick { seq, kind, path: path.clone(), title, label, some_denied, check: Check::Checking, facts: None });
        let world = self.svc.world.clone();
        self.bg(move || Msg::Source { seq, r: check_source(&*world, kind, &path) });
        self.recheck_dest();
        self.refresh();
    }

    /// The folder picker's answer: the newest pick only (by its own number: a check that ends
    /// while the dialog is open does not drop it).
    fn picked(&self, seq: u64, r: Result<Vec<u16>, String>) {
        if self.st.borrow().pick_seq != seq {
            return;
        }
        match r {
            Ok(path) => {
                let title = shown(&path);
                self.set_source(SourceKind::Folder, path, title.clone(), title, false);
            }
            Err(e) => self.toast(&e, ToastKind::Error, None),
        }
    }

    fn source_done(&self, seq: u64, r: Result<SrcFacts, String>) {
        {
            let mut st = self.st.borrow_mut();
            let Some(src) = st.source.as_mut() else { return };
            if src.seq != seq {
                return;
            }
            match r {
                Ok(f) => {
                    src.check = if f.denied {
                        Check::Denied
                    } else if let Some(t) = &f.shaky {
                        Check::Shaky(t.clone())
                    } else {
                        Check::Ok
                    };
                    if f.kind == SourceKind::Volume && src.kind == SourceKind::Folder {
                        src.kind = SourceKind::Volume;
                    }
                    src.facts = Some(f);
                }
                Err(e) => src.check = Check::Refused(e),
            }
        }
        self.recheck_dest();
        self.refresh();
    }

    // ---------- the destination ----------

    fn pick_dest(&self) {
        if self.locked() {
            return;
        }
        let start = self.st.borrow().dest.as_ref().map(|d| crate::host::path_from_wide(&d.path)).or_else(|| self.prefs().last_dest.as_deref().and_then(win::units_unhex).map(|u| crate::host::path_from_wide(&u)));
        let inbox = self.inbox.clone();
        (self.svc.pick_folder)(
            (self.svc.hwnd)(),
            "Copy the rescued files into this folder",
            start,
            Box::new(move |p| {
                if let Some(p) = p {
                    lock(&inbox).push(Msg::LastDest { path: p });
                    wake();
                }
            }),
        );
    }

    /// The last destination from prefs, if it still answers (asked on a worker).
    fn restore_dest(&self) {
        let Some(path) = self.prefs().last_dest.as_deref().and_then(win::units_unhex) else { return };
        let inbox = self.inbox.clone();
        let world = self.svc.world.clone();
        std::thread::spawn(move || {
            if world.place(&path).is_ok() && win::open_meta(&win::verbatim(&path)).is_ok() {
                lock(&inbox).push(Msg::Restored { path });
                wake();
            }
        });
    }

    /// The restored destination, unless one was picked while it was being asked (a sleeping
    /// disk or a slow NAS answers late; the user's pick stays).
    fn restored(&self, path: Vec<u16>) {
        if self.st.borrow().dest.is_some() {
            return;
        }
        self.last_dest_done(path);
    }

    fn last_dest_done(&self, path: Vec<u16>) {
        if self.locked() {
            return;
        }
        let seq = self.next_seq();
        self.st.borrow_mut().dest = Some(DestPick { seq, path: path.clone(), check: Check::Checking, place: None, warnings: Vec::new(), free: None, unproven: false });
        let hex = win::units_hex(&path);
        self.save_prefs(move |p| p.last_dest = Some(hex.clone()));
        self.recheck_dest();
    }

    /// The destination's place and its verdict against the source (a new seq each time).
    fn recheck_dest(&self) {
        let (path, src) = {
            let st = self.st.borrow();
            let Some(d) = st.dest.as_ref() else { return };
            (d.path.clone(), st.source.as_ref().and_then(|s| s.facts.as_ref().map(|f| f.local.clone())))
        };
        let seq = self.next_seq();
        if let Some(d) = self.st.borrow_mut().dest.as_mut() {
            d.seq = seq;
            d.check = Check::Checking;
        }
        let world = self.svc.world.clone();
        self.bg(move || {
            let r = world.place(&path).map(|place| {
                let verdict = src.as_ref().map(|s| pair(s, &place));
                let free = world.free(&win::verbatim(&path));
                (place, verdict, free)
            });
            Msg::Dest { seq, r }
        });
        self.refresh();
    }

    fn dest_done(&self, seq: u64, r: Result<(Place, Option<Verdict>, Option<u64>), String>) {
        {
            let mut st = self.st.borrow_mut();
            let Some(d) = st.dest.as_mut() else { return };
            if d.seq != seq {
                return;
            }
            match r {
                Ok((place, verdict, free)) => {
                    d.free = free;
                    d.warnings.clear();
                    d.unproven = matches!(verdict, Some(Verdict::Unproven { .. }));
                    d.check = match verdict {
                        None => Check::Checking,
                        Some(Verdict::Ok { warnings } | Verdict::Unproven { warnings }) => {
                            d.warnings = warnings;
                            Check::Ok
                        }
                        Some(Verdict::Refused(t)) => Check::Refused(t),
                    };
                    d.place = Some(place);
                }
                Err(e) => d.check = Check::Refused(format!("The folder does not answer: {e}.")),
            }
        }
        self.refresh();
    }

    // ---------- start ----------

    fn ready(&self) -> bool {
        let st = self.st.borrow();
        let src = st.source.as_ref().is_some_and(|s| matches!(s.check, Check::Ok | Check::Denied | Check::Shaky(_)) && s.facts.is_some());
        let dst = st.dest.as_ref().is_some_and(|d| d.check == Check::Ok);
        src && dst && !st.starting && st.job.as_ref().is_none_or(|j| j.ended.is_some())
    }

    fn start(&self) {
        if !self.ready() {
            return;
        }
        // The disks cannot be told apart: said, and asked.
        if self.st.borrow().dest.as_ref().is_some_and(|d| d.unproven) {
            self.ask(Ask::Start, identity::UNPROVEN_ASK.into());
            return;
        }
        self.start_now(false);
    }

    /// The "cannot prove these are different disks" dialog, for a Start, a Resume or an offer.
    fn ask(&self, what: Ask, text: String) {
        let (cancel, confirm) = match &what {
            Ask::Start => ("Pick another", "Start anyway"),
            Ask::Resume(_) => ("Keep paused", "Resume anyway"),
            Ask::Offer(..) => ("Not now", "Resume anyway"),
        };
        self.st.borrow_mut().asking = Some(what);
        if let Some(ui) = self.ui() {
            ui.set_unproven_text(s(text));
            ui.set_unproven_cancel_text(s(cancel));
            ui.set_unproven_confirm_text(s(confirm));
            ui.set_dialog(6);
        }
    }

    /// Start or resume anyway: the user knows the disks are different.
    fn unproven_confirm(&self) {
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        let what = self.st.borrow_mut().asking.take();
        match what {
            Some(Ask::Start) if self.ready() => self.start_now(true),
            Some(Ask::Resume(a)) => self.resume_with(a),
            Some(Ask::Offer(o, a)) => self.accept(*o, a),
            _ => {}
        }
    }

    /// Not now: nothing starts (an offer's job is let go: it is offered again next time).
    fn unproven_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        let what = self.st.borrow_mut().asking.take();
        drop(what);
        self.refresh();
    }

    fn start_now(&self, unproven_ok: bool) {
        let (kind, src_path, label, facts, dest_path, needs_helper, some_denied) = {
            let mut st = self.st.borrow_mut();
            st.starting = true;
            st.epoch += 1;
            let s = st.source.as_ref().unwrap();
            let f = s.facts.clone().unwrap();
            let d = st.dest.as_ref().unwrap();
            (s.kind, s.path.clone(), s.label.clone(), f.clone(), d.path.clone(), f.denied, s.some_denied)
        };
        let epoch = self.st.borrow().epoch;
        let world = self.svc.world.clone();
        let hwnd = (self.svc.hwnd)();
        let pc = self.svc.pc.clone();
        let state_dir = self.svc.state_dir.clone();
        self.bg(move || Msg::Started { epoch, r: prepare_start(&*world, kind, &src_path, &label, &facts, &dest_path, needs_helper, some_denied, hwnd, pc, unproven_ok, state_dir.as_deref()).map(Box::new) });
        self.refresh();
    }

    fn started(&self, epoch: u64, r: Result<Box<Ready>, String>) {
        if self.st.borrow().epoch != epoch {
            // An older start: its helper (if any) is not needed.
            if let Ok(r) = r
                && let Some(slot) = r.slot
                && let Some(s) = lock(&slot).as_ref()
            {
                s.close();
            }
            return;
        }
        self.st.borrow_mut().starting = false;
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                self.toast(&e, ToastKind::Error, None);
                self.refresh();
                return;
            }
        };
        if let Some(n) = &r.note {
            self.toast(n, ToastKind::Info, None);
        }
        let inbox = self.inbox.clone();
        let root = r.meta.dest_dir();
        let setup = Setup { meta: r.meta.clone(), picked: r.kind, source: r.source.clone(), dest: r.dest.clone(), state_dir: self.svc.state_dir.clone(), timing: self.timing.clone(), replay: r.replay, lock: r.lock };
        let run = engine::start(setup, move |e| {
            lock(&inbox).push(Msg::Engine { epoch, e });
            wake();
        });
        self.st.borrow_mut().job = Some(JobRun { epoch, run, meta: r.meta, src_root: r.src_root, slot: r.slot, source: r.source, dest: r.dest, root, paused: None, ended: None, stopping: false, resuming: false, rate: (Instant::now(), 0, 0.0), disk: r.disk, src_disks: r.src_disks });
        self.st.borrow_mut().told_lost = false;
        self.tiers.set_vec(Vec::new());
        let w = self.me();
        self.tick.start(TimerMode::Repeated, Duration::from_millis(250), move || {
            if let Some(a) = w.upgrade() {
                a.refresh();
            }
        });
        self.refresh();
    }

    fn engine_event(&self, epoch: u64, e: Event) {
        let mine = self.st.borrow().job.as_ref().is_some_and(|j| j.epoch == epoch);
        if !mine {
            return;
        }
        match e {
            Event::Started | Event::Walked { .. } | Event::Pass2 => {}
            Event::Space { tier, need, free } => self.toast(
                &format!("The destination has {} free; {} needs {}. Short is not a stop: the important files come first.", fmt::bytes(free), crate::tiers::tier_name(tier), fmt::bytes(need)),
                ToastKind::Info,
                None,
            ),
            Event::Paused(p) => {
                if let Some(j) = self.st.borrow_mut().job.as_mut() {
                    j.paused = Some(p);
                }
            }
            Event::Ended { stopped } => {
                let done = {
                    let mut st = self.st.borrow_mut();
                    let j = st.job.as_mut().unwrap();
                    j.ended = Some(stopped);
                    // The window's copy of the job's record is what Save report reads: it says
                    // how and when the rescue ended, as the engine's own copy on disk does.
                    j.meta.status = if stopped { state::Status::Stopped } else { state::Status::Finished };
                    j.meta.ended_ms = win::now_ms();
                    j.paused = None;
                    j.stopping = false;
                    // The source is read no more: its disks are free for a check or a rescue.
                    j.disk = None;
                    if let Some(slot) = &j.slot
                        && let Some(s) = lock(slot).take()
                    {
                        s.close();
                    }
                    let m = j.run.model.lock();
                    (m.done, m.files, m.partly, m.not, m.unseen())
                };
                self.tick.stop();
                // A folder that could not be read or a link not followed is no file: said here too,
                // never behind "all saved" or the count of a stopped rescue.
                let unseen = crate::job::unseen_text(done.4.0, done.4.1);
                let space = if unseen.is_empty() { "" } else { " " };
                let t = if stopped {
                    format!("Stopped: {} of {} files saved.{space}{unseen} Save report… lists what was not copied.", fmt::count(done.0), fmt::count(done.1))
                } else if done.2 + done.3 == 0 && done.4 == (0, 0) {
                    format!("Rescue finished: all {} files saved and verified.", fmt::count(done.1))
                } else {
                    format!("Rescue finished: {} of {} files saved, {} partly, {} not copied.{space}{unseen} Save report… says which and why.", fmt::count(done.0), fmt::count(done.1), fmt::count(done.2), fmt::count(done.3))
                };
                self.toast(&t, if stopped { ToastKind::Info } else { ToastKind::Ok }, None);
                // Ted, 2026-10-29: keep or delete the customer's job file, asked as it is on disk.
                let meta = self.st.borrow().job.as_ref().map(|j| j.meta.clone());
                if let (Some(dir), Some(m)) = (self.svc.state_dir.clone(), meta) {
                    self.bg(move || Msg::Ends(end_ask(&dir, &m).into_iter().collect()));
                }
            }
            Event::Failed(msg) => {
                {
                    let mut st = self.st.borrow_mut();
                    if let Some(j) = st.job.as_mut() {
                        j.ended = Some(true);
                        j.disk = None;
                    }
                }
                self.toast(&msg, ToastKind::Error, None);
            }
            Event::StateLost => {
                if !self.st.borrow().told_lost {
                    self.st.borrow_mut().told_lost = true;
                    if self.svc.state_dir.is_some() {
                        self.toast("This rescue's state could not be written: it runs, but cannot be resumed after a crash.", ToastKind::Error, None);
                    }
                }
            }
        }
        self.refresh();
    }

    // ---------- pause, resume, stop ----------

    fn pause(&self) {
        let mut st = self.st.borrow_mut();
        if let Some(j) = st.job.as_mut()
            && j.ended.is_none()
            && j.paused.is_none()
        {
            j.run.ctl.pause();
            j.paused = Some(Pause::User);
        }
        drop(st);
        self.refresh();
    }

    /// Resume: after the checks the pause's reason asks for (the source answers as the same
    /// disk; the destination holds this job's marker; a new helper), on a worker.
    fn resume(&self) {
        self.resume_with(Anyway::default());
    }

    /// Resume, `ok`: what the user said to go on despite (disks that cannot be told apart, the
    /// destination's disk under another hardware serial).
    fn resume_with(&self, ok: Anyway) {
        let (epoch, why, source, dest, meta, root_src) = {
            let mut st = self.st.borrow_mut();
            let Some(j) = st.job.as_mut() else { return };
            let Some(why) = j.paused else { return };
            if j.resuming || j.ended.is_some() {
                return;
            }
            j.resuming = true;
            (j.epoch, why, j.source.clone(), j.dest.clone(), j.meta.clone(), j.src_root.clone())
        };
        let world = self.svc.world.clone();
        let hwnd = (self.svc.hwnd)();
        let (check, waiting) = (self.timing.check, self.waiting.clone());
        self.bg(move || {
            let r = (|| -> Result<(Option<Arc<Session>>, Kept), Again> {
                // Whatever the pause was for: the source answers as the same folder of the same
                // disk, and the destination is checked as at Start, before the job
                // writes anything more. All of it under a watchdog: a disk that hangs leaves the
                // job paused, saying so.
                let (w2, r2) = (world.clone(), root_src.clone());
                let kept = watched(&waiting, check, move |w| -> Result<Kept, Again> {
                    match source.root_answers(&w.g) {
                        crate::source::Answer::Same => {}
                        crate::source::Answer::Other => return Err("This is not the same disk: plug in the disk the rescue started from.".into()),
                        crate::source::Answer::Gone(e) => return Err(format!("The source disk does not answer yet ({}). Plug it in and press Resume.", crate::host::error_text(e)).into()),
                    }
                    check_dest_again(&*w2, &meta, &*dest, &r2, w, &ok)
                })??;
                let sess = match why {
                    Pause::HelperGone | Pause::HelperStuck => match world.start_helper(&root_src, hwnd, &AtomicBool::new(false)) {
                        helper::Start::Ready(s) => Some(s),
                        helper::Start::Declined => return Err("Not done: administrator rights were declined.".into()),
                        helper::Start::NeverConnected(e) | helper::Start::Failed(e) => return Err(format!("The helper did not start: {e}.").into()),
                    },
                    _ => None,
                };
                Ok((sess, kept))
            })();
            match r {
                Err(Again::Ask { text, anyway }) => Msg::Unproven { epoch, offer: None, text, anyway },
                Err(Again::Refused(e) | Again::Damaged(e)) => Msg::Resumed { epoch, r: Err(e) },
                Ok(x) => Msg::Resumed { epoch, r: Ok(x) },
            }
        });
        self.refresh();
    }

    /// The disks cannot be told apart now, or the destination's disk has another serial: the
    /// paused job's Resume, or an offer, asks.
    fn ask_unproven(&self, epoch: u64, offer: Option<Box<Offer>>, text: String, anyway: Anyway) {
        {
            let mut st = self.st.borrow_mut();
            if st.epoch != epoch && offer.is_some() {
                return;
            }
            match &offer {
                Some(_) => st.starting = false,
                None => {
                    let Some(j) = st.job.as_mut().filter(|j| j.epoch == epoch && j.ended.is_none()) else { return };
                    j.resuming = false;
                }
            }
        }
        let what = match offer {
            Some(o) => Ask::Offer(o, anyway),
            None => Ask::Resume(anyway),
        };
        self.ask(what, text);
        self.refresh();
    }

    fn resumed(&self, epoch: u64, r: Result<(Option<Arc<Session>>, Kept), String>) {
        let err = {
            let mut st = self.st.borrow_mut();
            let Some(j) = st.job.as_mut().filter(|j| j.epoch == epoch) else {
                if let Ok((Some(s), _)) = r {
                    s.close();
                }
                return;
            };
            j.resuming = false;
            if j.ended.is_some() {
                // Stopped meanwhile: nothing to resume.
                if let Ok((Some(s), _)) = r {
                    s.close();
                }
                return;
            }
            match r {
                Ok((sess, kept)) => {
                    if let (Some(slot), Some(s)) = (&j.slot, sess) {
                        *lock(slot) = Some(s);
                    }
                    if kept.unproven && !j.meta.dest.unproven {
                        // "Resume anyway": kept with the job, as at Start.
                        j.meta.dest.unproven = true;
                        j.run.ctl.keep_unproven();
                    }
                    if let Some((model, serial)) = kept.disk {
                        // The disk the user said is this one, under its serial now.
                        j.meta.dest.disk_model.clone_from(&model);
                        j.meta.dest.disk_serial.clone_from(&serial);
                        j.run.ctl.keep_disk(model, serial);
                    }
                    // A disk plugged in again can come back under another number.
                    j.src_disks = kept.src_disks;
                    j.paused = None;
                    j.run.ctl.resume();
                    None
                }
                Err(e) => Some(e),
            }
        };
        if let Some(e) = err {
            self.toast(&e, ToastKind::Error, None);
        }
        self.refresh();
    }

    fn stop(&self) {
        if self.st.borrow().job.as_ref().is_some_and(|j| j.ended.is_none())
            && let Some(ui) = self.ui()
        {
            ui.set_dialog(3);
        }
    }

    fn stop_confirm(&self) {
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        let mut st = self.st.borrow_mut();
        if let Some(j) = st.job.as_mut()
            && j.ended.is_none()
        {
            j.stopping = true;
            j.run.ctl.stop();
        }
        drop(st);
        self.refresh();
    }

    // ---------- closing ----------

    /// The window's close button: a job file still to be asked about is asked first
    /// (none is kept unanswered), then a running rescue asks.
    pub fn close_requested(&self) -> slint::CloseRequestResponse {
        if self.end_unanswered() {
            self.end_next();
            return slint::CloseRequestResponse::KeepWindowShown;
        }
        let running = self.st.borrow().job.as_ref().is_some_and(|j| j.ended.is_none());
        if !running {
            return slint::CloseRequestResponse::HideWindow;
        }
        let hung = self.st.borrow().job.as_ref().and_then(|j| j.run.guard.waiting()).is_some_and(|w| w.cancelled_ms as u128 >= self.timing.hung.as_millis());
        let mut text = "Closing ends the rescue here; VibeRescue offers to resume it when it starts again (what is copied stays, and every part is checked before it is trusted).".to_string();
        if hung {
            text.push_str(" Windows is waiting on the disk: the process may stay until the disk answers or is unplugged.");
        }
        if let Some(ui) = self.ui() {
            ui.set_close_text(s(text));
            ui.set_dialog(5);
        }
        slint::CloseRequestResponse::KeepWindowShown
    }

    fn close_confirm(&self) {
        // A job that ended while the close dialog was open is asked about first.
        if self.end_unanswered() {
            if let Some(ui) = self.ui() {
                ui.set_dialog(0);
            }
            self.end_next();
            return;
        }
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
            let _ = ui.hide();
        }
        let _ = slint::quit_event_loop();
    }

    // ---------- the report ----------

    fn save_report(&self) {
        let has = self.st.borrow().job.is_some();
        if !has {
            return;
        }
        let tech = self.prefs().tech;
        if let Some(ui) = self.ui() {
            ui.set_report_tech(s(tech));
            ui.set_report_customer(s(""));
            ui.set_dialog(4);
        }
    }

    fn report_confirm(&self) {
        let Some(ui) = self.ui() else { return };
        if self.st.borrow().report_busy {
            return;
        }
        let customer = clean_max(ui.get_report_customer().as_str(), 120);
        let tech = clean_max(ui.get_report_tech().as_str(), 200);
        let t2 = tech.clone();
        self.save_prefs(move |p| p.tech = t2.clone());
        let (model, meta, running, dir, src_root, src_disks, dest) = {
            let st = self.st.borrow();
            let Some(j) = st.job.as_ref() else { return };
            (j.run.model.clone(), j.meta.clone(), j.ended.is_none(), j.root.clone(), j.src_root.clone(), j.src_disks.clone(), j.dest.clone())
        };
        let (world, check) = (self.svc.world.clone(), self.timing.check);
        let seq = {
            let mut st = self.st.borrow_mut();
            st.report_seq += 1;
            st.report_busy = true;
            st.report_seq
        };
        ui.set_report_busy(true);
        let name = report::file_name(&crate::rescue::today());
        let inbox = self.inbox.clone();
        let start = Some(crate::host::path_from_wide(&win::plain(&dir)));
        (self.svc.save_file)(
            (self.svc.hwnd)(),
            "Save the report",
            start,
            &name,
            Box::new(move |p| {
                let r = match p {
                    None => Err(String::new()),
                    Some(path) => report_off_source(world, check, &src_root, src_disks, &meta, dest, &path).and_then(|_| write_report(&model, &meta, running, customer, tech, &path)).map(|_| path),
                };
                lock(&inbox).push(Msg::Report { seq, r });
                wake();
            }),
        );
    }

    fn report_done(&self, seq: u64, r: Result<Vec<u16>, String>) {
        if self.st.borrow().report_seq != seq {
            return;
        }
        self.st.borrow_mut().report_busy = false;
        if let Some(ui) = self.ui() {
            ui.set_report_busy(false);
        }
        match r {
            Err(e) if e.is_empty() => {} // cancelled: the dialog stays
            Err(e) => self.toast(&format!("The report could not be saved: {e}"), ToastKind::Error, None),
            Ok(path) => {
                if let Some(ui) = self.ui() {
                    ui.set_dialog(0);
                }
                (self.svc.open_page)(path.clone());
                self.toast("Report saved and opened in the browser for printing.", ToastKind::Ok, Some(crate::host::path_from_wide(&path)));
            }
        }
    }

    // ---------- resume after a crash ----------

    /// This PC's jobs that were running when the app last ended (read on a worker).
    fn find_offers(&self) {
        let Some(dir) = self.svc.state_dir.clone() else { return };
        let pc = self.svc.pc.clone();
        self.bg(move || {
            let mut offers = Vec::new();
            let mut notes = Vec::new();
            let mut ends = Vec::new();
            // Records with no meta at all when this start began (one garbled before is
            // kept aside, so its records go at the start after the one that said so).
            let orphans = state::orphans(&dir);
            for (path, r) in state::list(&dir) {
                match r {
                    Ok(m) if m.pc == pc && m.status == Status::Running => {
                        // Running in another window right now: not offered here.
                        // Otherwise its lock is taken now and held with the offer, before its
                        // state is read: no lock file is made and dropped just to
                        // test it, under another window's start.
                        let lock = match state::lock_job(&dir, &m.id) {
                            Ok(l) => Some(Arc::new(l)),
                            Err(state::LockError::Held) => {
                                notes.push(format!("This job is open in another VibeRescue window: the rescue of {}.", clean_max(&m.source.label, 120)));
                                continue;
                            }
                            Err(state::LockError::Other(_)) => None,
                        };
                        let (_, f, l) = state::paths(&dir, &m.id);
                        // Each read up to its cap: one larger is damaged; one that is not there is
                        // empty; one that cannot be read right now (`None`) is no verdict on
                        // the job, which is left as it is. A pair kept aside as .broken before
                        // is damaged for good.
                        let read = |p: &Path, cap: u64| match state::read_record(p, cap) {
                            Err(state::Bad::Unreadable(_)) => Err(None),
                            Err(state::Bad::Garbled(e)) => Err(Some(e)),
                            Ok(b) => Ok(b),
                        };
                        let replayed = if state::has_broken(&dir, &m.id) {
                            Err(Some("kept aside".to_string()))
                        } else {
                            read(f.as_path(), state::FILES_CAP)
                                .and_then(|files| match read(l.as_path(), state::LOG_CAP) {
                                    Ok(log) => Ok((files, log)),
                                    // The log cannot be read right now: a list that does not
                                    // replay by itself is damaged all the same.
                                    Err(None) => Err(state::replay(&files, &[]).err()),
                                    Err(e) => Err(e),
                                })
                                .and_then(|(files, log)| state::replay(&files, &log).map_err(Some))
                        };
                        match replayed {
                            Err(None) => {
                                notes.push(format!("The file list or log of rescue {} cannot be read right now: the rescue is offered once they can be read (start VibeRescue again).", m.short()));
                            }
                            Ok(r) => {
                                let total = r.items.iter().filter(|i| i.kind.is_file()).count() as u64;
                                let done = r.items.iter().zip(&r.outcomes).filter(|(i, o)| i.kind.is_file() && o.as_ref().is_some_and(|o| o.is_final())).count() as u64;
                                offers.push(Offer { meta: m, done, files: total, lock });
                            }
                            Err(Some(_)) => {
                                // It can never be resumed, so it ends here; its records go
                                // once that is on disk, or are kept aside till then.
                                let short = m.short().to_string();
                                let mut m = m;
                                m.status = Status::Stopped;
                                if state::write_meta(&dir, &m).is_ok() && state::forget_records(&dir, &m.id).is_ok() {
                                    notes.push(format!("The state of rescue {short} is damaged: that rescue cannot be resumed, and its file list and log are deleted (what it copied stays)."));
                                } else {
                                    state::keep_aside(&f);
                                    state::keep_aside(&l);
                                    notes.push(format!("The state of rescue {short} is damaged: that rescue cannot be resumed. Its file list and log are kept as .broken until they can be deleted."));
                                }
                                ends.extend(end_ask(&dir, &m));
                            }
                        }
                    }
                    // A job that ended (on any PC) keeps no file list or log; one left
                    // by an older version, by a crash right at the end, or kept as .broken, goes now.
                    Ok(m) if m.status != Status::Running => {
                        let _ = state::forget_records(&dir, &m.id);
                    }
                    Ok(_) => {}
                    Err(state::Bad::Garbled(_)) => {
                        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        if state::keep_aside(&path) {
                            notes.push(format!("{name} could not be read: it is kept as {name}.broken, and that rescue cannot be resumed. Its file list and log are deleted at the next start."));
                        }
                    }
                    Err(state::Bad::Unreadable(_)) => {
                        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        notes.push(format!("{name} cannot be read right now: its rescue is offered once it can be read (start VibeRescue again)."));
                    }
                }
            }
            // Records no meta names go, unless a window holds that id right now.
            for id in orphans {
                if let Ok(_lock) = state::lock_job(&dir, &id) {
                    let _ = state::forget_records(&dir, &id);
                }
            }
            offers.sort_by_key(|o| std::cmp::Reverse(o.meta.created_ms));
            Msg::Offers { offers, notes, ends }
        });
    }

    fn offers_done(&self, offers: Vec<Offer>, notes: Vec<String>, ends: Vec<EndAsk>) {
        for n in notes {
            self.toast(&n, ToastKind::Error, None);
        }
        self.st.borrow_mut().offers = offers;
        self.st.borrow_mut().ends.extend(ends);
        self.offer_next();
    }

    fn offer_next(&self) {
        let first = self.st.borrow().offers.first().cloned();
        let Some(o) = first else {
            self.end_next();
            return;
        };
        if self.locked() {
            self.end_next();
            return;
        }
        let text = format!(
            "Resume the rescue of {} to {}: {} of {} files done?",
            clean_max(&o.meta.source.label, 120),
            clean_max(&o.meta.dest.display, 300),
            fmt::count(o.done),
            fmt::count(o.files)
        );
        let note = if o.meta.helper { "It reads another user's files: resuming asks for administrator rights (one prompt)." } else { "" };
        if let Some(ui) = self.ui() {
            ui.set_resume_text(s(text));
            ui.set_resume_note(s(note));
            ui.set_dialog(2);
        }
    }

    fn offer_accept(&self) {
        let o = {
            let mut st = self.st.borrow_mut();
            if st.offers.is_empty() {
                return;
            }
            st.offers.remove(0)
        };
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        self.accept(o, Anyway::default());
    }

    /// Resume an offered rescue (`ok`: what the user said to go on despite).
    fn accept(&self, o: Offer, ok: Anyway) {
        let Some(dir) = self.svc.state_dir.clone() else { return };
        let epoch = {
            let mut st = self.st.borrow_mut();
            st.epoch += 1;
            st.starting = true;
            st.epoch
        };
        let world = self.svc.world.clone();
        let hwnd = (self.svc.hwnd)();
        let (check, waiting) = (self.timing.check, self.waiting.clone());
        self.bg(move || {
            let kept = o.clone();
            match prepare_resume(world, o.meta, &dir, hwnd, o.lock, &waiting, check, &ok) {
                Ok(r) => Msg::Started { epoch, r: Ok(Box::new(r)) },
                Err(Again::Ask { text, anyway }) => Msg::Unproven { epoch, offer: Some(Box::new(kept)), text, anyway },
                Err(Again::Refused(e)) => Msg::Refused { epoch, offer: Some(Box::new(kept)), e },
                Err(Again::Damaged(e)) => Msg::Refused { epoch, offer: None, e },
            }
        });
        self.refresh();
    }

    /// An offer's resume that was refused: the reason is said and the offer comes back, so
    /// "press Resume" has a Resume to press once the disk is there (no job is loaded, and offers
    /// are otherwise only looked for when the app starts). A damaged state (`o` None) is not
    /// offered again: it can never be resumed.
    fn offer_refused(&self, epoch: u64, o: Option<Offer>, e: String) {
        if self.st.borrow().epoch != epoch {
            return;
        }
        {
            let mut st = self.st.borrow_mut();
            st.starting = false;
            if let Some(o) = o {
                st.offers.insert(0, o);
            }
        }
        self.toast(&e, ToastKind::Error, None);
        self.refresh();
        self.offer_next();
    }

    fn offer_later(&self) {
        let mut st = self.st.borrow_mut();
        if !st.offers.is_empty() {
            st.offers.remove(0);
        }
        drop(st);
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        self.offer_next();
    }

    fn offer_forget(&self) {
        let o = {
            let mut st = self.st.borrow_mut();
            if st.offers.is_empty() {
                return;
            }
            st.offers.remove(0)
        };
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        if let Some(dir) = self.svc.state_dir.clone() {
            let mut m = o.meta;
            m.status = Status::Stopped;
            self.bg(move || {
                // Not resumed: the job ended, so its file list and log go.
                if state::write_meta(&dir, &m).is_ok() {
                    let _ = state::forget_records(&dir, &m.id);
                }
                Msg::Ends(end_ask(&dir, &m).into_iter().collect())
            });
        }
        self.offer_next();
    }

    // ---------- a job's end: keep or delete its job file ----------

    /// A job file is on screen or waiting to be asked about.
    fn end_unanswered(&self) -> bool {
        let st = self.st.borrow();
        st.end_open.is_some() || !st.ends.is_empty()
    }

    fn end_found(&self, ends: Vec<EndAsk>) {
        self.st.borrow_mut().ends.extend(ends);
        self.end_next();
    }

    /// The next ended job is asked about once no other dialog is open (Ted, 2026-10-29): what
    /// its job file holds, what else of it stays, and what keeping or deleting it means.
    fn end_next(&self) {
        let Some(ui) = self.ui() else { return };
        let Some(dir) = self.svc.state_dir.clone() else { return };
        // An ask another dialog took the place of (a disk check, a late reply closing
        // it) was not answered: it goes back to the front, so it is asked again once that
        // dialog is closed. Only Keep and Delete answer it.
        if ui.get_dialog() != 7 {
            let mut st = self.st.borrow_mut();
            if let Some(a) = st.end_open.take() {
                st.ends.insert(0, a);
            }
        }
        if ui.get_dialog() != 0 || ui.get_about_open() {
            return;
        }
        let ask = {
            let mut st = self.st.borrow_mut();
            if st.ends.is_empty() {
                return;
            }
            st.ends.remove(0)
        };
        let file = format!("rescue-{}.json", ask.id);
        let mut note = Vec::new();
        if ask.left.running {
            note.push(rt::END_RUNNING);
        }
        if ask.left.records {
            note.push(if ask.left.running { rt::END_RECORDS_RUNNING } else { rt::END_RECORDS });
        }
        ui.set_end_title(s(rt::END_TITLE));
        let label = Some(clean_max(&ask.label, 120)).filter(|l| !l.is_empty()).unwrap_or_else(|| ask.id[..6.min(ask.id.len())].to_string());
        ui.set_end_text(s(report::fill(rt::END_TEXT, &[label, file, clean_max(&dir.display().to_string(), 300)])));
        ui.set_end_note(s(note.join(" ")));
        ui.set_end_choice(s(rt::END_CHOICE));
        ui.set_end_keep_text(s(rt::END_KEEP));
        ui.set_end_delete_text(s(rt::END_DELETE));
        self.st.borrow_mut().end_open = Some(ask);
        ui.set_dialog(7);
    }

    /// Keep (the default): nothing is touched.
    fn end_keep(&self) {
        self.st.borrow_mut().end_open = None;
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        self.end_next();
    }

    /// Delete: that job's own file and records, nothing else (`state::delete_job`), on a worker.
    fn end_delete(&self) {
        let ask = self.st.borrow_mut().end_open.take();
        if let Some(ui) = self.ui() {
            ui.set_dialog(0);
        }
        if let (Some(ask), Some(dir)) = (ask, self.svc.state_dir.clone()) {
            self.bg(move || {
                let r = state::delete_job(&dir, &ask.id, Duration::from_secs(2));
                Msg::Deleted { id: ask.id, r }
            });
        }
        self.end_next();
    }

    fn end_deleted(&self, id: String, r: Result<(), state::DeleteError>) {
        let file = format!("rescue-{id}.json");
        let (tpl, args, kind) = match r {
            Ok(()) => (rt::END_DELETED, vec![file], ToastKind::Ok),
            Err(state::DeleteError::Records(e)) => (rt::END_DELETED_PART, vec![file, e], ToastKind::Error),
            Err(state::DeleteError::Meta(e)) => (rt::END_NOT_DELETED, vec![file, e], ToastKind::Error),
            Err(state::DeleteError::Held) => (rt::END_HELD, vec![file], ToastKind::Error),
        };
        self.toast(&report::fill(tpl, &args), kind, None);
    }

    // ---------- the view ----------

    /// Everything the window shows, from the state (and the running job's model).
    pub fn refresh(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        let now = win::now_ms();
        // Lists.
        let profiles: Vec<SharedString> = st.profiles.iter().map(|p| s(p.line())).collect();
        let vols: Vec<SharedString> = st.vols.iter().map(|v| s(v.line())).collect();
        if ui.get_profiles().row_count() != profiles.len() || ui.get_profiles().iter().zip(&profiles).any(|(a, b)| a != *b) {
            ui.set_profiles(ModelRc::new(VecModel::from(profiles)));
        }
        if ui.get_volumes().row_count() != vols.len() || ui.get_volumes().iter().zip(&vols).any(|(a, b)| a != *b) {
            ui.set_volumes(ModelRc::new(VecModel::from(vols)));
        }
        ui.set_lists_note(s(if st.lists_loading { "Checking…" } else { "None on this PC" }));
        // Source.
        let (title, path, disk, state, check) = match &st.source {
            None => (String::new(), String::new(), String::new(), 0, String::new()),
            Some(p) => {
                let disk = p.facts.as_ref().map(|f| {
                    let mut parts = Vec::new();
                    if !f.disk_model.is_empty() {
                        parts.push(clean_max(&f.disk_model, 60));
                    }
                    if !f.disk_serial.is_empty() {
                        parts.push(format!("serial {}", clean_max(&f.disk_serial, 40)));
                    }
                    if !f.volume_label.is_empty() {
                        parts.push(format!("volume \u{201C}{}\u{201D}", clean_max(&f.volume_label, 40)));
                    }
                    parts.join(" · ")
                });
                let (state, check) = match &p.check {
                    Check::Checking => (0, "Checking…".to_string()),
                    Check::Ok if p.some_denied => (3, "Reads here. Another user's profile on it needs administrator rights (one prompt at Start; without them it is left out).".into()),
                    Check::Ok => (1, "Reads here.".into()),
                    Check::Denied => (3, "This belongs to another user. Reading it needs administrator rights (one prompt).".into()),
                    Check::Shaky(t) => (3, t.clone()),
                    Check::Refused(t) => (4, t.clone()),
                };
                let path = if p.kind == SourceKind::Folder { String::new() } else { shown(&p.path) };
                (clean_max(&p.title, 300), path, disk.unwrap_or_default(), state, check)
            }
        };
        ui.set_source_title(s(title));
        ui.set_source_path(s(path));
        ui.set_source_disk(s(disk));
        ui.set_source_state(state);
        ui.set_source_check(s(check));
        // Destination.
        match &st.dest {
            None => {
                ui.set_dest_path(s(""));
                ui.set_dest_free(s(""));
                ui.set_dest_state(0);
                ui.set_dest_check(s(""));
                ui.set_dest_warnings(ModelRc::default());
            }
            Some(d) => {
                ui.set_dest_path(s(shown(&d.path)));
                let fs = match &d.place {
                    Some(Place::Local(l)) => clean_max(&l.fs, 20),
                    Some(Place::Remote { fs, .. }) => format!("a share{}", if fs.is_empty() { String::new() } else { format!(", {}", clean_max(fs, 20)) }),
                    None => String::new(),
                };
                let free = match (d.free, fs.is_empty()) {
                    (Some(f), false) => format!("{} free · {fs}", fmt::bytes(f)),
                    (Some(f), true) => format!("{} free", fmt::bytes(f)),
                    (None, _) => fs,
                };
                ui.set_dest_free(s(free));
                let no_source = st.source.as_ref().is_none_or(|s| s.facts.is_none() && s.check != Check::Checking);
                let (state, check) = match (&d.check, &d.place) {
                    (Check::Checking, _) if no_source => (2, "Pick the source: the destination must be on another disk.".to_string()),
                    (Check::Checking, _) => (0, "Checking…".to_string()),
                    (Check::Ok, _) if d.unproven => (3, format!("{} Start asks first.", identity::UNPROVEN)),
                    (Check::Ok, Some(Place::Remote { .. })) => (1, "Another machine (a share).".into()),
                    (Check::Ok, Some(Place::Local(l))) => (1, format!("Another disk{}.", l.disks.as_ref().filter(|d| d.len() == 1).map_or(String::new(), |d| format!(" (disk {})", d[0])))),
                    (Check::Ok, None) => (1, "Another disk.".into()),
                    (Check::Refused(t), _) => (4, t.clone()),
                    (c, _) => (3, format!("{c:?}")),
                };
                ui.set_dest_state(state);
                ui.set_dest_check(s(check));
                let mut warnings: Vec<SharedString> = d.warnings.iter().map(s).collect();
                // A profile or a volume copies its program settings, and with them
                // its saved passwords: said before Start, where the destination is picked.
                if st.source.as_ref().is_some_and(|p| p.facts.as_ref().map_or(p.kind != SourceKind::Folder, |f| f.settings)) {
                    warnings.push(s(CREDENTIALS_NOTE));
                }
                ui.set_dest_warnings(ModelRc::new(VecModel::from(warnings)));
            }
        }
        // Progress.
        let ready = st.source.as_ref().is_some_and(|s| matches!(s.check, Check::Ok | Check::Denied | Check::Shaky(_)) && s.facts.is_some()) && st.dest.as_ref().is_some_and(|d| d.check == Check::Ok);
        let job = st.job.as_ref();
        let phase = if st.starting {
            2
        } else {
            match job {
                Some(j) if j.ended.is_none() && j.stopping => 6,
                Some(j) if j.ended.is_none() && j.paused.is_some() => 4,
                Some(j) if j.ended.is_none() => 3,
                Some(_) => 5,
                _ if ready => 1,
                _ => 0,
            }
        };
        ui.set_phase(phase);
        ui.set_can_start(ready);
        let needs = st.source.as_ref().is_some_and(|s| s.check == Check::Denied || s.some_denied);
        ui.set_start_shield(needs);
        // About's old blurb, where it matters: nothing is written to the source, and there is one
        // administrator prompt (a standard user can type an administrator's name and password there).
        ui.set_start_tip(s(if needs {
            "Start the rescue (one administrator prompt: another user's files). Nothing is ever written to the source."
        } else if ready {
            "Start the rescue: the important files first. Nothing is ever written to the source."
        } else {
            "Pick a source and a destination on another disk first"
        }));
        ui.set_report_enabled(job.is_some());
        let portable = if self.svc.portable.is_some() { "Portable · " } else { "" };
        match job {
            None => {
                ui.set_pass(s(if st.starting { "Starting…" } else if ready { "Ready." } else { "Pick a source and a destination on another disk." }));
                ui.set_bytes(s(""));
                ui.set_banner(s(""));
                ui.set_waiting(s(""));
                ui.set_current(s(""));
                ui.set_advice(s(""));
                ui.set_health_shown(false);
                ui.set_health_advice(s(""));
                if self.counts.row_count() > 0 {
                    self.counts.set_vec(Vec::new());
                }
                ui.set_status_left(s(format!("{portable}{}", if ready { "Ready" } else { "Pick a source and a destination" })));
                ui.set_status_right(s(""));
            }
            Some(_) => {
                drop(st);
                self.refresh_job(&ui, now, portable);
            }
        }
    }

    /// The running (or ended) job's view.
    fn refresh_job(&self, ui: &AppWindow, now: u64, portable: &str) {
        let mut st = self.st.borrow_mut();
        let starting = st.starting;
        let Some(j) = st.job.as_mut() else { return };
        let model: Shared = j.run.model.clone();
        let m = model.lock();
        // Rate: bytes read per second over the last refreshes.
        let el = j.rate.0.elapsed();
        if el >= Duration::from_millis(900) {
            let r = (m.bytes_read.saturating_sub(j.rate.1)) as f64 / el.as_secs_f64();
            j.rate = (Instant::now(), m.bytes_read, if j.paused.is_some() || j.ended.is_some() { 0.0 } else { r });
        }
        let tier_name = crate::tiers::tier_name(m.tier);
        let pass = match (j.ended, j.paused, m.pass, m.walking) {
            (Some(true), _, _, _) => "Stopped.".to_string(),
            (Some(false), _, _, _) => "Finished: both passes done.".to_string(),
            (None, Some(_), _, _) if j.stopping => "Stopping…".into(),
            (None, Some(_), _, _) => "Paused.".into(),
            (None, None, _, _) if j.stopping => "Stopping…".into(),
            (None, None, 0, _) => "Starting: reading the source's folders…".into(),
            (None, None, p, true) => format!("Pass {p} of 2: {} · walking: {tier_name}", if p == 1 { "fast" } else { "careful" }),
            (None, None, p, false) => format!("Pass {p} of 2: {} · {tier_name}", if p == 1 { "fast" } else { "careful" }),
        };
        ui.set_pass(s(if starting { "Starting…".to_string() } else { pass }));
        let rate = if j.ended.is_none() && j.paused.is_none() && j.rate.2 > 0.0 { format!(" · {}", fmt::rate(j.rate.2)) } else { String::new() };
        ui.set_bytes(s(format!("{} of {} saved{rate}", fmt::bytes(m.bytes_done), fmt::bytes(m.bytes_total))));
        // Tiers.
        let rows: Vec<TierRow> = m
            .tiers
            .iter()
            .map(|t| {
                let answered = t.done + t.partly + t.not;
                let mut line = if !t.walked {
                    if m.walking && m.tier == t.tier { "walking…".to_string() } else { "waiting".to_string() }
                } else if t.files == 0 {
                    "none found".to_string()
                } else {
                    format!("{} of {} file{}", fmt::count(t.done), fmt::count(t.files), if t.files == 1 { "" } else { "s" })
                };
                if t.deferred > 0 {
                    line.push_str(&format!(" · {} deferred", fmt::count(t.deferred)));
                }
                if t.partly > 0 {
                    line.push_str(&format!(" · {} partly", fmt::count(t.partly)));
                }
                if t.not > 0 {
                    line.push_str(&format!(" · {} not copied", fmt::count(t.not)));
                }
                if t.folders_unread > 0 {
                    line.push_str(&format!(" · {} folder{} not read", t.folders_unread, if t.folders_unread == 1 { "" } else { "s" }));
                }
                if t.folders_waiting > 0 {
                    line.push_str(&format!(" · {} folder{} not read yet", t.folders_waiting, if t.folders_waiting == 1 { "" } else { "s" }));
                }
                if t.links > 0 {
                    line.push_str(&format!(" · {} link{} not followed", t.links, if t.links == 1 { "" } else { "s" }));
                }
                // A tier gone through that held no files is never green: nothing in it was saved.
                let state = if t.finished() {
                    if t.partly + t.not + t.folders_unread + t.links > 0 {
                        3
                    } else if t.files == 0 {
                        2
                    } else {
                        1
                    }
                } else {
                    0
                };
                TierRow { name: s(crate::tiers::tier_name(t.tier)), line: s(line), progress: if t.files == 0 { if t.walked { 1.0 } else { 0.0 } } else { answered as f32 / t.files as f32 }, state, current: j.ended.is_none() && m.tier == t.tier }
            })
            .collect();
        if self.tiers.row_count() != rows.len() || self.tiers.iter().zip(&rows).any(|(a, b)| a != *b) {
            self.tiers.set_vec(rows);
        }
        let counts = vec![
            Count { label: s("Copied and verified"), value: s(fmt::count(m.done)), state: if m.done > 0 { 1 } else { 2 } },
            Count { label: s("Deferred"), value: s(fmt::count(m.deferred)), state: if m.deferred > 0 { 3 } else { 2 } },
            Count { label: s("Partly saved"), value: s(fmt::count(m.partly)), state: if m.partly > 0 { 3 } else { 2 } },
            Count { label: s("Not copied"), value: s(fmt::count(m.not)), state: if m.not > 0 { 4 } else { 2 } },
        ];
        if self.counts.row_count() != counts.len() || self.counts.iter().zip(&counts).any(|(a, b)| a != *b) {
            self.counts.set_vec(counts);
        }
        let current = match (j.ended, m.current) {
            (None, Some((id, off))) => m.items.get(id as usize).map_or(String::new(), |it| format!("Now: {} ({}, at {})", shown(&it.rel), fmt::bytes(it.size), fmt::bytes(off))),
            _ => String::new(),
        };
        ui.set_current(s(current));
        // Health, from the reader's numbers.
        let v = m.stats.verdict(now);
        let reading = m.stats.total_reads > 0;
        ui.set_health_shown(reading);
        ui.set_health_state(match v.health {
            Health::Normal => 1,
            Health::Slow | Health::Struggling => 3,
            Health::Failing => 4,
        });
        ui.set_health(s(format!("{} · {}", v.health.word(), v.numbers())));
        ui.set_health_advice(s(v.advice().unwrap_or_default()));
        let short = j.meta.short().to_string();
        let pass_n = m.pass;
        drop(m);
        // Paused: why, and what Resume needs.
        let (banner, bstate, label) = match (j.paused, j.ended) {
            (_, Some(_)) => (String::new(), 0, "Resume"),
            (Some(Pause::User), _) => ("Paused. Resume goes on from where it stopped.".to_string(), 3, "Resume"),
            // The source's path now leads to another folder than the one the rescue started on (a
            // disk swapped, or a link put above it): said as it is.
            (Some(Pause::SourceGone(windows_sys::Win32::Foundation::ERROR_FILE_INVALID)), _) => ("The source folder is not the one this rescue started on (another disk, or something put in its place). Put the same disk back and press Resume.".into(), 4, "Resume"),
            (Some(Pause::SourceGone(_)), _) => ("The source disk stopped answering. Plug it in again (the same disk) and press Resume.".into(), 4, "Resume"),
            (Some(Pause::DestFull), _) => ("The destination is full. Make room on it and press Resume.".into(), 4, "Resume"),
            (Some(Pause::DestGone(_)), _) => ("The destination stopped answering. Reconnect it (plug in the disk, reach the share again) and press Resume.".into(), 4, "Resume"),
            (Some(Pause::HelperGone), _) => ("The administrator helper ended, so another user's files cannot be opened. Ask again (one prompt) to go on.".into(), 4, "Ask again"),
            (Some(Pause::HelperStuck), _) => ("The disk left too many opens hanging, so the administrator helper gave up. Unplug the disk, wait 10 seconds, plug it in and ask again (one prompt).".into(), 4, "Ask again"),
            (None, None) => (String::new(), 0, "Resume"),
        };
        ui.set_banner(s(banner));
        ui.set_banner_state(bstate);
        ui.set_resume_label(s(label));
        ui.set_resume_enabled(!j.resuming);
        // Windows waiting on a cancelled read.
        let waiting = match (j.ended, j.run.guard.waiting()) {
            (None, Some(w)) if u128::from(w.cancelled_ms) >= self.timing.hung.as_millis() => {
                let mut t = format!("Windows is waiting on the disk: {}", fmt::clock(w.for_ms));
                if u128::from(w.for_ms) >= self.timing.unplug.as_millis() {
                    t.push_str(". The disk has stopped answering. Pause, unplug it, wait 10 seconds, plug it in and press Resume.");
                }
                t
            }
            _ => String::new(),
        };
        ui.set_waiting(s(waiting));
        ui.set_advice(s(if j.ended.is_none() { "If Windows offers to scan and fix this disk, say no. Don't open it in Explorer while the copy runs." } else { "" }));
        let clock = local_clock();
        let state_note = if j.ended.is_some() { "" } else if j.paused.is_some() { " · paused" } else { "" };
        ui.set_status_left(s(format!("{portable}Job {short} · pass {pass_n}{state_note} · {clock}")));
        ui.set_status_right(s(""));
    }
}

/// Measurements on a one-disk PC (dev-hooks builds with VIBERESCUE_DEV_ANY_DISK set, never
/// shipped): the disk checks are off, and only for places (GUID-form final paths) that all lie
/// inside the folder holding VIBERESCUE_DEV_HOME (a scratch "disk" and destination).
#[allow(unused_variables)]
fn dev_any_disk(paths: &[&[u16]]) -> bool {
    #[cfg(feature = "dev-hooks")]
    if std::env::var_os("VIBERESCUE_DEV_ANY_DISK").is_some()
        && let Some(home) = std::env::var_os("VIBERESCUE_DEV_HOME")
        && let Some(parent) = std::path::Path::new(&home).parent()
    {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = parent.as_os_str().encode_wide().collect();
        if let Ok((scratch, _)) = crate::identity::locate(&win::verbatim(&units)) {
            return !paths.is_empty() && scratch.len() > 49 && paths.iter().all(|p| crate::identity::inside(p, &scratch));
        }
    }
    false
}

/// Why a Resume's checks say no.
#[derive(Debug)]
pub(crate) enum Again {
    Refused(String),
    /// The job's state is damaged: it can never be resumed, so it is not offered again.
    Damaged(String),
    /// Asked first: the disks cannot be told apart now, or the destination's disk
    /// reports another hardware serial. `anyway`: what a yes covers.
    Ask { text: String, anyway: Anyway },
}

/// What a "Resume anyway" said yes to: disks that cannot be told apart, and the destination's
/// disk under this hardware serial.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Anyway {
    pub(crate) pair: bool,
    pub(crate) serial: Option<String>,
}

/// What a Resume that went through keeps with the job: a "Resume anyway" for disks that cannot
/// be told apart, and the destination's disk model and serial as they are now.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) unproven: bool,
    pub(crate) disk: Option<(String, String)>,
    /// The source's physical disks as they answered now.
    pub(crate) src_disks: Option<Vec<u32>>,
}

impl From<String> for Again {
    fn from(s: String) -> Again {
        Again::Refused(s)
    }
}

impl From<&str> for Again {
    fn from(s: &str) -> Again {
        Again::Refused(s.to_string())
    }
}

/// A worker's watchdog for the Resume's checks: every operation runs with the time left to the
/// checks' deadline on the guard, and the watchdog cancels what is still waiting past it.
pub(crate) struct Watch {
    pub(crate) g: Arc<Guard>,
    state: Arc<Mutex<WatchState>>,
}

struct WatchState {
    deadline: Instant,
    finished: bool,
    given_up: bool,
}

impl Watch {
    /// Each saved copy gets its own deadline. After a late answer, leave the rest alone.
    fn next_copy(&self, limit: Duration) -> Result<(), u32> {
        let mut state = lock(&self.state);
        if state.given_up {
            return Err(windows_sys::Win32::Foundation::ERROR_CANCELLED);
        }
        state.deadline = Instant::now() + limit;
        Ok(())
    }

    /// One operation on the disks (its synchronous I/O cancelled at the deadline).
    pub(crate) fn op<R>(&self, f: impl FnOnce() -> R) -> R {
        let deadline = lock(&self.state).deadline;
        self.g.begin(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)), true);
        let r = f();
        self.g.end();
        r
    }
}

pub const RESUME_HUNG: &str = "The source or the destination did not answer: Windows is waiting on a disk. Check that both disks are plugged in and press Resume again.";
pub const RESUME_STILL_WAITING: &str = "Windows is still waiting on a disk from the last Resume: unplug the disk that does not answer, plug it in again, and press Resume.";

/// `checks` on a worker of their own with the watchdog every job has (the reader's: its
/// synchronous I/O cancelled past `limit`), and not waited for past `limit` and a grace: a
/// Resume always comes back, and a hang leaves the job paused with the
/// reason.
/// `waiting` counts this window's checks given up on whose worker Windows still holds (a disk that
/// does not answer even a cancel): while one is, a new Resume says so instead of leaving another
/// thread there.
pub(crate) fn watched<T: Send + 'static>(waiting: &Arc<AtomicUsize>, limit: Duration, checks: impl FnOnce(&Watch) -> T + Send + 'static) -> Result<T, Again> {
    if waiting.load(Ordering::SeqCst) > 0 {
        return Err(RESUME_STILL_WAITING.into());
    }
    // Whoever comes second (finished or given up on) settles the count.
    let fate = Arc::new(Mutex::new(WatchState { deadline: Instant::now() + limit, finished: false, given_up: false }));
    let (tx, rx) = channel();
    let (f2, w2) = (fate.clone(), waiting.clone());
    let spawned = std::thread::Builder::new().name("resume-check".into()).stack_size(1024 * 1024).spawn(move || {
        let g = Guard::new();
        g.bind_reader();
        crate::source::watchdog(g.clone());
        let w = Watch { g: g.clone(), state: f2 };
        let r = checks(&w);
        g.done.store(true, Ordering::SeqCst);
        let mut f = lock(&w.state);
        f.finished = true;
        if f.given_up {
            w2.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let _ = tx.send(r);
    });
    if spawned.is_err() {
        return Err(RESUME_HUNG.into());
    }
    let grace = Duration::from_millis(500);
    let mut wait = limit + grace;
    loop {
        let err = match rx.recv_timeout(wait) {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        let mut f = lock(&fate);
        // A new lookup may have started while we waited. Only its remaining time counts.
        wait = (f.deadline + grace).saturating_duration_since(Instant::now());
        if err == RecvTimeoutError::Timeout && !wait.is_zero() {
            continue;
        }
        if !f.finished {
            f.given_up = true;
            waiting.fetch_add(1, Ordering::SeqCst);
        }
        drop(f);
        // It may have come in just now.
        return rx.try_recv().map_err(|_| RESUME_HUNG.into());
    }
}

/// The source is not the disk VibeRescue runs from: its disks and the exe's are disjoint. The
/// exe's disks unknown (and not a share) cannot prove it.
pub(crate) fn not_the_exe_disk(world: &dyn World, local: &Local) -> Result<(), String> {
    if dev_any_disk(&[&local.final_path]) {
        return Ok(());
    }
    match (world.exe_disks(), local.disks.as_ref()) {
        (Some(exe), Some(src)) if src.iter().any(|d| exe.contains(d)) => Err("This is the disk VibeRescue runs from: it cannot be the source.".into()),
        (None, _) => Err("Cannot prove this is not the disk VibeRescue runs from (Windows does not say which disk that is): run VibeRescue from another disk.".into()),
        _ => Ok(()),
    }
}

/// The pair's verdict (off for measurements only: `dev_any_disk`).
fn pair(src: &Local, dst: &Place) -> Verdict {
    let dst_path: &[u16] = match dst {
        Place::Local(l) => &l.final_path,
        Place::Remote { .. } => &[],
    };
    if dev_any_disk(&[&src.final_path, dst_path]) {
        return Verdict::Ok { warnings: vec!["Measurement build: the disk check is off.".into()] };
    }
    identity::check_pair(src, dst)
}

/// Wake the window's thread for its inbox.
fn wake() {
    let _ = slint::invoke_from_event_loop(|| {
        APP.with(|a| {
            if let Some(app) = a.borrow().upgrade() {
                app.pump();
                app.refresh();
            }
        })
    });
}

/// The local time of day, "14:02:11".
fn local_clock() -> String {
    // SAFETY: a plain struct filled by the call.
    let t = unsafe {
        let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t
    };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

/// A source's check (on a worker): a local disk, not the one the app runs from, its identity
/// and facts, and whether its root can be listed (or is another user's).
pub(crate) fn check_source(world: &dyn World, kind: SourceKind, path: &[u16]) -> Result<SrcFacts, String> {
    if world.is_network(path) {
        return Err("A network folder: copy from a share with VibeCopy. VibeRescue reads local disks only.".into());
    }
    let local = world.local(path).map_err(|e| format!("The source does not answer: {e}."))?;
    not_the_exe_disk(world, &local)?;
    let vol_guid = local.guid.clone();
    let (disk_model, disk_serial) = world.disk_info(&vol_guid);
    let volume_label = world.volume_label(&vol_guid);
    let mut kind = kind;
    let trimmed = |v: &[u16]| if v.last() == Some(&win::BACKSLASH) { v[..v.len() - 1].to_vec() } else { v.to_vec() };
    if kind == SourceKind::Folder && trimmed(&local.final_path) == trimmed(&vol_guid) {
        kind = SourceKind::Volume;
    }
    let (denied, hive, shaky) = match world.source(&local.final_path, None) {
        Err(e) => (false, false, Some(format!("The source could not be opened now ({}): Start tries again.", crate::host::error_text(e)))),
        Ok(src) => {
            let g = Guard::new();
            crate::source::watchdog(g.clone());
            let r = src.list(&[], Duration::from_secs(10), &g);
            g.done.store(true, Ordering::SeqCst);
            match r {
                Ok(l) => (false, crate::tiers::holds_hive(&l.into_iter().map(|e| e.name).collect::<Vec<_>>()), None),
                Err(crate::source::Fail::Os(5)) => (true, false, None),
                Err(f) => (false, false, Some(format!("Its folder could not be listed now ({}): Start tries again.", crate::host::error_text(f.code())))),
            }
        }
    };
    // A profile or a volume copies program settings; so does a folder that is a profile.
    let settings = kind != SourceKind::Folder || hive;
    Ok(SrcFacts { kind, local, vol_guid, volume_label, disk_model, disk_serial, denied, shaky, settings })
}

/// The pair checked again, the helper asked for (one prompt) when the source needs it, the
/// job's folder and marker made, the job's meta: everything a Start needs (on a worker).
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_start(world: &dyn World, kind: SourceKind, src_path: &[u16], label: &str, f: &SrcFacts, dest_path: &[u16], needs_helper: bool, some_denied: bool, hwnd: isize, pc: String, unproven_ok: bool, state_dir: Option<&Path>) -> Result<Ready, String> {
    // Identity again, at Start (a disk swapped since the pick is caught here).
    let local = world.local(src_path).map_err(|e| format!("The source does not answer: {e}."))?;
    if !local.ident.same(&f.local.ident) {
        return Err("The source changed since it was picked (another disk at that letter?): pick it again.".into());
    }
    let place = world.place(dest_path).map_err(|e| format!("The destination does not answer: {e}."))?;
    let unproven = match pair(&local, &place) {
        Verdict::Refused(t) => return Err(t),
        Verdict::Unproven { .. } if !unproven_ok => return Err(format!("{} Pick the destination again.", identity::UNPROVEN)),
        Verdict::Unproven { .. } => true,
        Verdict::Ok { .. } => false,
    };
    not_the_exe_disk(world, &local)?;
    let disk = disk_lock(state_dir, &local)?;
    let root = local.final_path.clone();
    let mut note = None;
    let slot: Option<Slot> = if needs_helper || some_denied {
        match world.start_helper(&root, hwnd, &AtomicBool::new(false)) {
            helper::Start::Ready(sess) => Some(Arc::new(Mutex::new(Some(sess)))),
            helper::Start::Declined if needs_helper => return Err("Not done: administrator rights were declined.".into()),
            helper::Start::Declined => {
                note = Some("Administrator rights were declined: the other user's profile is left out (listed as not read).".into());
                None
            }
            helper::Start::NeverConnected(e) | helper::Start::Failed(e) => return Err(format!("The helper did not start: {e}.")),
        }
    } else {
        None
    };
    let source = world.source(&root, slot.clone()).map_err(|e| format!("The source does not answer: {}.", crate::host::error_text(e)))?;
    let dest_root = win::verbatim(dest_path);
    let dest = world.dest(&dest_root);
    let id = Meta::new_id();
    let nonce = win::hex(&win::random16());
    // The job's folder is named after a folder source's own name and its drive ("Gammel PC
    // (E)"), or the profile or volume ("Ola (E)").
    let short = if kind == SourceKind::Folder {
        let p = win::plain(src_path);
        let name = win::lossy(win::file_name(&p));
        let letter = (p.len() >= 2 && p[1] == b':' as u16).then(|| char::from_u32(u32::from(p[0])).unwrap_or('?'));
        match letter {
            Some(l) if !name.is_empty() => format!("{name} ({l})"),
            _ => name,
        }
    } else {
        label.to_string()
    };
    let name = crate::rescue::job_dir_name(&crate::rescue::today(), &short);
    let job_dir = crate::rescue::prepare(&*dest, &dest_root, &name, &id, &nonce).map_err(|e| format!("The rescue's folder could not be made on the destination: {}.", crate::host::error_text(e)))?;
    // The root below its volume (a root that is not under its GUID path, as in the tests' fake
    // disks, is kept whole).
    let rel = if !f.vol_guid.is_empty() && root.starts_with(&f.vol_guid) { root[f.vol_guid.len()..].to_vec() } else { root.clone() };
    let letter = String::new();
    let sm = SourceMeta {
        label: label.to_string(),
        volume_guid: win::lossy(&f.vol_guid),
        rel: win::units_hex(&rel),
        serial: local.ident.serial,
        root_id: win::hex(&local.ident.id),
        volume_label: f.volume_label.clone(),
        disk_model: f.disk_model.clone(),
        disk_serial: f.disk_serial.clone(),
        letter,
    };
    let mut meta = crate::rescue::new_meta(kind, sm, &dest_root, &job_dir, id, nonce, slot.is_some());
    meta.pc = pc;
    meta.dest.unproven = unproven;
    meta.settings = f.settings;
    match &place {
        Place::Local(l) => {
            meta.dest.serial = l.ident.serial;
            meta.dest.guid = win::lossy(&l.guid);
            // The disk itself, where Windows tells (a clone has the volume's serial and GUID but
            // not the disk's serial).
            let (model, serial) = world.disk_info(&l.guid);
            meta.dest.disk_model = model;
            meta.dest.disk_serial = serial;
        }
        Place::Remote { unc, .. } => meta.dest.unc = win::lossy(unc),
    }
    Ok(Ready { meta, kind, src_root: root, source, dest, slot, replay: None, note, lock: None, disk, src_disks: local.disks })
}

/// Said when the source's disk is being read by another VibeRescue.
pub const DISK_BUSY: &str = "VibeRescue is already reading this disk (another window, or the command line's check or rescue), and a failing disk is never read twice at once. Try again when that has finished.";

/// One reader per source disk, the command line's and every window's alike: the lock files the
/// command line's check and rescue take (`companion::take_locks`, one per physical disk the
/// source's volume lies on), in the same data folder. Held by another: refused. No data folder
/// (portable and read-only), or a lock that could not be made: the rescue goes on without one, as
/// a rescue is never held back by VibeRescue's own folder.
fn disk_lock(state_dir: Option<&Path>, local: &identity::Local) -> Result<Option<crate::companion::DiskLock>, String> {
    let Some(dir) = state_dir else { return Ok(None) };
    // The folder the engine makes at its start, a moment earlier.
    let _ = std::fs::create_dir_all(dir);
    match crate::companion::take_locks(dir, &crate::companion::lock_names(local.disks.as_deref(), &local.guid)) {
        Ok(l) => Ok(Some(l)),
        Err(f) if f.code == "busy" => Err(DISK_BUSY.into()),
        Err(_) => Ok(None),
    }
}

pub(crate) const NOT_SAME_DEST: &str = "This is not the same destination: the rescue's folder or its marker is not there. Reconnect the destination the rescue started on and press Resume.";

/// The ask when the destination's disk reports another hardware serial than at Start:
/// both, and why the same disk may differ.
pub fn other_serial_ask(model_then: &str, then: &str, model_now: &str, now: &str) -> String {
    let disk = |m: &str, s: &str| if m.trim().is_empty() { format!("serial {}", clean_max(s, 40)) } else { format!("{}, serial {}", clean_max(m, 60), clean_max(s, 40)) };
    format!(
        "The destination's volume is the one this rescue started on, but its disk reports another hardware serial: then {}, now {}. The same disk on another cable can do that (a USB dock or enclosure often reports its own serial, or the drive's byte-swapped, where SATA reports the drive's). A copy of the rescue disk would look the same. Resume only if this is the disk the rescue started on.",
        disk(model_then, then),
        disk(model_now, now)
    )
}

/// The destination checked again before a resumed job writes anything (every Resume, and a
/// resume after a crash), as at Start: the same volume (its serial and GUID name, and its disk's
/// hardware serial where both are known) or the same share, still on another disk than the
/// source, and the job's folder with its marker. Each step under `w`'s watchdog.
/// What cannot be proven is asked, after everything that refuses flat (another volume, one disk
/// for both, no marker): the pair unproven now for a job started with proof, and a
/// disk that reports another hardware serial (the same disk behind another bridge,
/// or a copy). `ok` is what the user said yes to; `Kept` what the job keeps of it.
pub(crate) fn check_dest_again(world: &dyn World, meta: &Meta, dest: &dyn crate::dest::Dest, src_root: &[u16], w: &Watch, ok: &Anyway) -> Result<Kept, Again> {
    let root = win::units_unhex(&meta.dest.root).ok_or("the rescue's state is damaged")?;
    let place = w.op(|| world.place(&root)).map_err(|e| format!("The destination does not answer ({e}): reconnect it and press Resume."))?;
    let d = &meta.dest;
    let same = match &place {
        Place::Local(l) => {
            (d.unc.is_empty() && (d.serial == 0 || l.ident.serial == d.serial) && (d.guid.is_empty() || win::lossy(&l.guid).eq_ignore_ascii_case(&d.guid)))
                // A share saved as another machine's (its UNC path, no volume), as 0.2.5 saved a
                // share by a name that is not this PC's, now judged as one of this PC's volumes:
                // still the job's, proven by its marker below; the pair check still refuses one disk.
                || (!d.unc.is_empty() && d.serial == 0 && d.guid.is_empty())
        }
        Place::Remote { unc, .. } => d.serial == 0 && d.guid.is_empty() && (d.unc.is_empty() || win::lossy(unc).eq_ignore_ascii_case(&d.unc)),
    };
    if !same {
        return Err(NOT_SAME_DEST.into());
    }
    let (mut texts, mut need) = (Vec::new(), Anyway::default());
    let mut disk = None;
    if let Place::Local(l) = &place {
        let (model, serial) = w.op(|| world.disk_info(&l.guid));
        if state::serials_differ(&d.disk_serial, &serial) {
            if ok.serial.as_deref() != Some(serial.as_str()) {
                texts.push(other_serial_ask(&d.disk_model, &d.disk_serial, &model, &serial));
            }
            need.serial = Some(serial.clone());
            disk = Some((model, serial));
        }
    }
    let local = w.op(|| world.local(src_root)).map_err(|e| format!("The source does not answer: {e}."))?;
    match pair(&local, &place) {
        Verdict::Refused(t) => return Err(t.into()),
        // Started with proof: never on the quiet now; asked, as at Start.
        Verdict::Unproven { .. } if !meta.dest.unproven => {
            if !ok.pair {
                texts.push(identity::UNPROVEN_RESUME_ASK.to_string());
            }
            need.pair = true;
        }
        Verdict::Unproven { .. } | Verdict::Ok { .. } => {}
    }
    if !w.op(|| crate::rescue::dest_is_ours(dest, meta)) {
        return Err(NOT_SAME_DEST.into());
    }
    if !texts.is_empty() {
        // A yes covers everything asked now (what was said yes to before included).
        return Err(Again::Ask { text: texts.join("\n\n"), anyway: need });
    }
    Ok(Kept { unproven: need.pair, disk, src_disks: local.disks })
}

/// A job read back after a crash: its lock held first (taken with the offer, or now), then the
/// source found again by its volume serial, root file id and label (another PC gives the volume
/// another GUID), the destination checked as at every Resume (all under a watchdog), the state
/// replayed, the helper asked again when the job needs it (on a worker). The lock goes to the
/// engine, so the state cannot move between the replay and the run.
#[allow(clippy::too_many_arguments)]
fn prepare_resume(world: Arc<dyn World>, mut meta: Meta, dir: &Path, hwnd: isize, lock: Option<Arc<state::JobLock>>, waiting: &Arc<AtomicUsize>, check: Duration, ok: &Anyway) -> Result<Ready, Again> {
    let lock = match lock {
        Some(l) => Some(l),
        None => match state::lock_job(dir, &meta.id) {
            Ok(l) => Some(Arc::new(l)),
            Err(state::LockError::Held) => return Err(state::IN_ANOTHER_WINDOW.into()),
            Err(state::LockError::Other(_)) => None,
        },
    };
    let rel = win::units_unhex(&meta.source.rel).ok_or_else(|| Again::Damaged("the rescue's state is damaged".into()))?;
    let dest_root = win::units_unhex(&meta.dest.root).ok_or_else(|| Again::Damaged("the rescue's state is damaged".into()))?;
    let (w2, m2, ok) = (world.clone(), meta.clone(), ok.clone());
    let dir2 = dir.to_path_buf();
    let (vol, root, dest, kept, disk) = watched(waiting, check, move |w| -> Result<_, Again> {
        let Some((vol, root)) = w.op(|| w2.find_source(m2.source.serial, &m2.source.root_id, &m2.source.volume_label, &rel)) else { return Err("This is not the same disk: the source the rescue started from is not here (its volume serial, root folder or label differ). Plug it in and press Resume.".into()) };
        let dest = w.op(|| w2.dest(&dest_root));
        let kept = check_dest_again(&*w2, &m2, &*dest, &root, w, &ok)?;
        // One reader per source disk, as at Start (a disk that does not say where it lies is
        // refused by the checks above, or goes without the lock).
        let disk = match w.op(|| w2.local(&root)) {
            Ok(l) => disk_lock(Some(&dir2), &l)?,
            Err(_) => None,
        };
        Ok((vol, root, dest, kept, disk))
    })??;
    if kept.unproven {
        // "Resume anyway": kept with the job, as at Start.
        meta.dest.unproven = true;
    }
    if let Some((model, serial)) = kept.disk {
        // The disk the user said is this one, under its serial now.
        meta.dest.disk_model = model;
        meta.dest.disk_serial = serial;
    }
    let (_, files, log) = state::paths(dir, &meta.id);
    // Each read up to its cap: one larger is damaged.
    let capped = |p: &Path, cap: u64| state::read_capped(p, cap).map_err(|b| match b {
        state::Bad::Unreadable(e) => Again::Refused(e),
        state::Bad::Garbled(e) => Again::Damaged(format!("The rescue's state is damaged ({e}): it cannot be resumed.")),
    });
    // A log that is not there is empty. One that cannot be read right now is never taken for
    // empty: the job would start from nothing, with its log cut and every file copied again.
    let log_bytes = state::read_record(&log, state::LOG_CAP).map_err(|b| match b {
        state::Bad::Unreadable(e) => Again::Refused(format!("The rescue's log cannot be read right now ({e}), so it was not resumed and nothing was changed. Once it can be read, press Resume.")),
        state::Bad::Garbled(e) => Again::Damaged(format!("The rescue's state is damaged ({e}): it cannot be resumed.")),
    })?;
    let replay = state::replay(&capped(files.as_path(), state::FILES_CAP)?, &log_bytes).map_err(|e| Again::Damaged(format!("The rescue's state is damaged ({e}): it cannot be resumed.")))?;
    let job_dir = meta.dest_dir();
    let replay = recheck_saved(waiting, check, replay, move |name, size| crate::dest::holds_output(&win::join(&job_dir, name), size))?;
    let slot: Option<Slot> = if meta.helper {
        match world.start_helper(&root, hwnd, &AtomicBool::new(false)) {
            helper::Start::Ready(s) => Some(Arc::new(Mutex::new(Some(s)))),
            helper::Start::Declined => return Err("Not done: administrator rights were declined.".into()),
            helper::Start::NeverConnected(e) | helper::Start::Failed(e) => return Err(format!("The helper did not start: {e}.").into()),
        }
    } else {
        None
    };
    let source = world.source(&root, slot.clone()).map_err(|e| format!("The source does not answer: {}.", crate::host::error_text(e)))?;
    meta.source.volume_guid = win::lossy(&vol);
    let kind = meta.kind;
    Ok(Ready { meta, kind, src_root: root, source, dest, slot, replay: Some(replay), note: Some("Resumed: every part found on the destination is checked against its hashes before it is trusted.".into()), lock, disk, src_disks: kept.src_disks })
}

/// A share can keep its marker while losing copies. One worker checks the list so that
/// even a lookup that ignores cancellation cannot hold up the Resume offer.
fn recheck_saved(waiting: &Arc<AtomicUsize>, check: Duration, mut replay: Replay, mut holds: impl FnMut(&[u16], u64) -> Result<bool, u32> + Send + 'static) -> Result<Replay, Again> {
    watched(waiting, check, move |w| {
        replay.recheck(|name, size| {
            w.next_copy(check)?;
            w.op(|| holds(name, size))
        }).map_err(|e| Again::Refused(format!("A saved file on the destination could not be checked ({}). Once it can be read, press Resume.", crate::host::error_text(e))))?;
        Ok(replay)
    })?
}

/// What Save report answers for a folder on the source's disk.
pub const REPORT_ON_SOURCE: &str = "that folder is on the disk being rescued, and nothing is ever written there. Pick a folder on another disk.";

/// A report is never saved on the source's disk (on the dialog's thread, before anything is
/// written): the folder picked is judged against the source by the test the destination gets
/// (the same volume, inside each other, a physical disk in common). A source that does not answer
/// now, or not within `check`, is judged as it was at Start or the last Resume: its volume serial
/// and GUID, its root and its physical disks; once its volume is gone, a folder on one of those
/// disks is not proven rather than on the source (the disk can still be there, or its number can
/// be another disk's now). A source that answers without its disks is judged by those it had
/// then. Disks that cannot be told apart are refused, as the report asks nothing. The job's own destination volume, by the identity every
/// Resume checks it with, is always let through: the rescue writes every file there. A job saved
/// with a share (no serial or GUID) has its share looked up only to let through a folder whose
/// disks cannot be told apart, so a share that is off never holds up a save elsewhere.
fn report_off_source(world: Arc<dyn World>, check: Duration, src_root: &[u16], src_disks: Option<Vec<u32>>, meta: &Meta, dest: Arc<dyn crate::dest::Dest>, path: &[u16]) -> Result<(), String> {
    let mut folder = win::parent(path).to_vec();
    if folder.last() == Some(&u16::from(b':')) {
        folder.push(win::BACKSLASH);
    }
    // Every look under the Resume's watchdog, so a dying disk never keeps the save busy. A count
    // of its own: a save given up on never holds up a Resume. The folder's answer is kept apart,
    // for the serial comparison when the source is what hangs. The job's own destination
    // volume (one saved with a serial or GUID) never waits on the source.
    // The folder's place, and whether it is the job's own destination.
    type Placed = Option<(Result<Place, String>, bool)>;
    let placed: Arc<Mutex<Placed>> = Arc::default();
    let (p2, root, m2, w1) = (placed.clone(), src_root.to_vec(), meta.clone(), world.clone());
    let src = watched(&Arc::new(AtomicUsize::new(0)), check, move |w| {
        let place = w.op(|| w1.place(&folder));
        let own = place.as_ref().is_ok_and(|p| the_jobs_volume(&m2, p));
        let answered = place.is_ok() && !own;
        *lock(&p2) = Some((place, own));
        answered.then(|| {
            let local = w.op(|| w1.local(&root));
            // Asked only when the source does not answer; a GUID not known is taken as there.
            let there = local.is_ok() || m2.source.volume_guid.is_empty() || w.op(|| w1.volume_there(&win::w(&m2.source.volume_guid)));
            (local, there)
        })
    });
    let place = match lock(&placed).take() {
        Some((_, true)) => return Ok(()),
        Some((Ok(p), false)) => p,
        // A folder whose disk cannot be told is refused like one that does not answer: on a
        // failing source, reading its identity can fail while a file can still be made there.
        Some((Err(_), _)) => return Err(REPORT_NO_PLACE.into()),
        None => return Err(REPORT_NO_ANSWER.into()),
    };
    // The disks a source whose volume is gone was on: none of them is proof of the same disk now.
    let mut was_on = None;
    let src = match src {
        Ok(Some((Ok(mut src), _))) => {
            // A dying disk can stop describing itself while it still answers: its disks as last seen.
            if src.disks.is_none() {
                src.disks = src_disks;
            }
            src
        }
        // A failing disk often fails or hangs right here: judged as it was last seen, so another
        // partition of the same disk is still caught by its disks. A source whose volume is gone
        // (and one that hangs is still there) is judged by its serial, GUID and root first: its
        // old disk numbers may belong to another disk now. Known but none: the folder's disks must
        // still be told, so a place Windows cannot trace stays refused.
        r => {
            let gone = matches!(r, Ok(Some((_, false))));
            let disks = if gone {
                was_on.clone_from(&src_disks);
                src_disks.map(|_| Vec::new())
            } else {
                src_disks
            };
            Local { guid: win::w(&meta.source.volume_guid), final_path: src_root.to_vec(), ident: win::Ident { serial: meta.source.serial, ..Default::default() }, disks, fs: String::new() }
        }
    };
    // A volume that went away does not take its disk with it (a detached VHDX leaves the drive
    // its file is on; a disk whose partition is lost stays), and nothing Windows tells here shows
    // that another device has the number now: a folder on one of those disks is not proven.
    let reused = |p: &Place| matches!((p, &was_on), (Place::Local(l), Some(a)) if l.disks.as_ref().is_some_and(|b| a.iter().any(|x| b.contains(x))));
    let verdict = match pair(&src, &place) {
        Verdict::Ok { warnings } if reused(&place) => Verdict::Unproven { warnings },
        v => v,
    };
    match verdict {
        Verdict::Refused(_) => Err(REPORT_ON_SOURCE.into()),
        // The share's own lookup goes over the network: asked only here, after the folder has
        // answered, on a watchdog of its own. A share that does not answer in time is not proven.
        Verdict::Unproven { .. } => {
            let m2 = meta.clone();
            match watched(&Arc::new(AtomicUsize::new(0)), check, move |w| w.op(|| the_share_jobs_dest(&*world, &*dest, &m2, &place))) {
                Ok(true) => Ok(()),
                _ => Err(REPORT_UNPROVEN.into()),
            }
        }
        Verdict::Ok { .. } => Ok(()),
    }
}

/// The folder is on the job's own destination volume, by the identity every Resume checks it
/// with (`check_dest_again`): its volume serial and GUID name as saved. Nothing in it waits on a
/// disk or the network.
fn the_jobs_volume(meta: &Meta, place: &Place) -> bool {
    let Place::Local(l) = place else { return false };
    let d = &meta.dest;
    (d.serial != 0 || !d.guid.is_empty()) && d.unc.is_empty() && (d.serial == 0 || l.ident.serial == d.serial) && (d.guid.is_empty() || win::lossy(&l.guid).eq_ignore_ascii_case(&d.guid))
}

/// For a destination saved with neither a volume serial nor a GUID (a share saved by its UNC
/// path, now judged one of this PC's volumes): the folder is on the volume the job's folder is on
/// now, while that folder holds the job's marker.
fn the_share_jobs_dest(world: &dyn World, dest: &dyn crate::dest::Dest, meta: &Meta, place: &Place) -> bool {
    let Place::Local(l) = place else { return false };
    let d = &meta.dest;
    if d.serial != 0 || !d.guid.is_empty() {
        return false;
    }
    let Some(root) = win::units_unhex(&d.root) else { return false };
    matches!(world.place(&root), Ok(Place::Local(j)) if j.ident.serial != 0 && j.ident.serial == l.ident.serial && win::lossy(&j.guid).eq_ignore_ascii_case(&win::lossy(&l.guid))) && crate::rescue::dest_is_ours(dest, meta)
}

/// What Save report answers for a folder whose disks cannot be told apart from the source's.
pub const REPORT_UNPROVEN: &str = "Windows cannot tell whether that folder is on the disk being rescued, so nothing was written there. Save it in the rescue's folder on the destination, or on another disk.";

/// What Save report answers for a folder whose disk does not answer in time.
const REPORT_NO_ANSWER: &str = "that folder does not answer: Windows is waiting on its disk. Pick a folder on another disk.";

/// What Save report answers for a folder whose disk Windows cannot tell.
pub const REPORT_NO_PLACE: &str = "Windows cannot tell which disk that folder is on, so nothing was written there. Pick a folder on another disk.";

/// The report, built and written whole or not at all (on the dialog's thread).
fn write_report(model: &Shared, meta: &Meta, running: bool, customer: String, tech: String, path: &[u16]) -> Result<(), String> {
    let mut f = {
        let m = model.lock();
        report::facts(&m, meta, running)
    };
    f.customer = customer;
    f.tech = tech;
    let html = report::html(&f);
    crate::prefs::write_atomic(&crate::host::path_from_wide(path), html.as_bytes()).map_err(|e| e.to_string())
}

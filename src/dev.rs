//! Live checks (dev-hooks builds only, never shipped): `--dev-rescue <source> <dest> <out>` runs
//! a whole rescue without the window, through the real layers: the source check (another
//! user's folder answers access denied), the real helper (ShellExecuteEx runas, the pipe, both
//! identity checks, SeBackupPrivilege, handles duplicated into this process), a helper killed
//! mid-job and asked again, the engine, the report. Used inside Windows Sandbox, on a scratch
//! account's folder and a throwaway VHD; never on Ted's profiles.

use crate::controller::{check_source, prepare_start};
use crate::engine::{self, Event, Pause, Setup};
use crate::helper;
use crate::state::SourceKind;
use crate::win;
use crate::world::{RealWorld, World};
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

/// `--dev-disks <out> <path>…`: what the identity checks see of each path's disks (the raw
/// extents, each disk's bus, a virtual disk's host volumes, the resolved disks) and the pair's
/// verdict of the first path against each other one (RESCUE-8, checked in Windows Sandbox on
/// throwaway VHDs, elevated and not).
pub fn disks(args: &[String]) -> i32 {
    let [_, out, paths @ ..] = args else { return 2 };
    let mut log = match std::fs::File::create(out) {
        Ok(f) => f,
        Err(_) => return 3,
    };
    let mut say = |s: String| {
        let _ = writeln!(log, "{s}");
        let _ = log.flush();
    };
    say(format!("elevated (this process): {}", helper::elevated()));
    say(format!("exe disks: {:?}", crate::identity::exe_disks()));
    let mut locals = Vec::new();
    for p in paths {
        match crate::identity::local_place(&win::w(p)) {
            Ok(l) => {
                let raw = crate::identity::extents_of(&l.guid);
                say(format!("{p}: guid {} extents {raw:?} resolved {:?}", win::lossy(&l.guid), l.disks));
                for n in raw.unwrap_or_default() {
                    let hosts = crate::identity::hosts_of(n).map(|h| h.iter().map(|v| win::lossy(v)).collect::<Vec<_>>());
                    say(format!("  disk {n}: bus {:?} hosts {hosts:?}", crate::identity::bus_of(n)));
                }
                locals.push((p.clone(), l));
            }
            Err(e) => say(format!("{p}: {}", crate::host::error_text(e))),
        }
    }
    if let Some((first, src)) = locals.first() {
        for (p, d) in &locals[1..] {
            say(format!("pair {first} -> {p}: {:?}", crate::identity::check_pair(src, &crate::identity::Place::Local(d.clone()))));
        }
    }
    0
}

pub fn rescue(args: &[String]) -> i32 {
    let [_, src, dst, out] = args else { return 2 };
    let mut log = match std::fs::File::create(out) {
        Ok(f) => f,
        Err(_) => return 3,
    };
    let mut say = |s: String| {
        let _ = writeln!(log, "{s}");
        let _ = log.flush();
    };
    let world = RealWorld;
    say(format!("elevated (this process): {}", helper::elevated()));
    let src = win::w(src);
    let dst = win::w(dst);
    let facts = match check_source(&world, SourceKind::Profile, &src) {
        Ok(f) => f,
        Err(e) => {
            say(format!("source check: refused: {e}"));
            return 4;
        }
    };
    say(format!("source check: denied={} shaky={:?} disks={:?} model={:?}", facts.denied, facts.shaky, facts.local.disks, facts.disk_model));
    let place = world.place(&dst);
    say(format!("destination: {:?}", place.as_ref().map(|p| crate::identity::check_pair(&facts.local, p))));
    let started = std::time::Instant::now();
    let ready = match prepare_start(&world, SourceKind::Profile, &src, "Ola (sandbox)", &facts, &dst, facts.denied, false, 0, win::machine_guid(), false) {
        Ok(r) => r,
        Err(e) => {
            say(format!("start: {e}"));
            return 5;
        }
    };
    say(format!("start: ok in {} ms, helper={}, job folder {}", started.elapsed().as_millis(), ready.slot.is_some(), win::lossy(&ready.meta.dest_dir())));
    let state = std::env::temp_dir().join("viberescue-sandbox-state");
    let _ = std::fs::create_dir_all(&state);
    let (tx, rx) = mpsc::channel();
    let slot = ready.slot.clone();
    let meta = ready.meta.clone();
    let mut run = engine::start(
        Setup { meta: ready.meta, picked: ready.kind, source: ready.source, dest: ready.dest, state_dir: Some(state), timing: engine::Timing::real(), replay: None, lock: None },
        move |e| {
            let _ = tx.send(e);
        },
    );
    // Once two files are done, the helper is killed (as a crash or Task Manager would).
    let mut killed = false;
    loop {
        if !killed && run.model.lock().done >= 2
            && let Some(s) = slot.as_ref().and_then(|s| s.lock().unwrap().clone()) {
                s.kill();
                killed = true;
                say("helper: killed after 2 files".into());
            }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Event::Paused(Pause::HelperGone)) => {
                say("paused: the helper is gone; asking again".into());
                let root = ready.src_root.clone();
                match world.start_helper(&root, 0, &AtomicBool::new(false)) {
                    helper::Start::Ready(s) => {
                        if let Some(sl) = &slot {
                            *sl.lock().unwrap() = Some(s);
                        }
                        say("helper: asked again, ready".into());
                        run.ctl.resume();
                    }
                    o => {
                        say(format!("helper again: {o:?}"));
                        run.ctl.stop();
                    }
                }
            }
            Ok(Event::Paused(p)) => say(format!("paused: {p:?}")),
            Ok(Event::Ended { stopped }) => {
                say(format!("ended: stopped={stopped} in {} ms", started.elapsed().as_millis()));
                break;
            }
            Ok(Event::Failed(e)) => say(format!("failed: {e}")),
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    run.join();
    let m = run.model.lock();
    say(format!("files={} done={} partly={} deferred={} not={}", m.files, m.done, m.partly, m.deferred, m.not));
    for (it, o) in m.items.iter().zip(&m.out) {
        say(format!("item {:?} {} -> {:?}", it.kind, win::lossy(&it.rel), o));
    }
    let facts = crate::report::facts(&m, &meta, false);
    drop(m);
    let html = crate::report::html(&facts);
    let report = std::path::Path::new(out).with_extension("html");
    let _ = std::fs::write(&report, html);
    say(format!("report: {}", report.display()));
    if let Some(sl) = slot
        && let Some(s) = sl.lock().unwrap().take()
    {
        s.close();
    }
    0
}

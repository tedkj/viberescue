//! The command line (the family rule, VibeTemplate): `VibeRescue.exe` alone opens the window.
//! The only argument it takes is the elevated relaunch from helper.rs,
//! `--helper rescue-open <pipe>`, in exactly the shape `relaunch` sends (the pipe as the app
//! makes it); a dev-hooks build also takes its live-check commands (dev.rs). After those, files
//! or folders dropped on the exe (plain paths only) open the window with a toast that they were
//! left alone (launch.rs): a dropped folder is not taken as a source. Anything else is refused:
//! `main` ends with exit code 2 before any window, file or instance contact. Read from
//! `args_os`: an argument that is not Unicode never reaches the helper or a dev command and is
//! never a panic.

use std::ffi::OsString;

/// What a start was asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// No arguments: the window.
    Window,
    /// The admin helper, with its arguments as `helper::run_helper` takes them.
    Helper(Vec<String>),
    /// A dev-hooks build's live check, the flag first: `--dev-rescue <source> <dest> <out>` or
    /// `--dev-disks <out> <path>…`.
    Dev(Vec<String>),
    /// Files dropped on the exe: the window, and this toast. Nothing is read.
    Dropped(String),
}

/// The start the arguments (after the exe's own name) ask for, or None (exit code 2). `dev`:
/// this is a dev-hooks build, which also takes the live-check commands. The app's own lines
/// come first; only a line they refuse can be dropped files (`launch::start`).
pub fn start(args: &[OsString], dev: bool) -> Option<Start> {
    taken(args, dev).or_else(|| match crate::launch::start(args) {
        crate::launch::Start::Dropped(note) => Some(Start::Dropped(note)),
        crate::launch::Start::Window | crate::launch::Start::Refused => None,
    })
}

/// The lines the app takes itself (`start` before the dropped files).
fn taken(args: &[OsString], dev: bool) -> Option<Start> {
    if args.is_empty() {
        return Some(Start::Window);
    }
    let a = args.iter().map(|x| x.to_str().map(str::to_string)).collect::<Option<Vec<String>>>()?;
    match (a[0].as_str(), a.len()) {
        ("--helper", _) => crate::helper::parse_args(&a).map(|_| Start::Helper(a)),
        ("--dev-rescue", 4) if dev => Some(Start::Dev(a)),
        ("--dev-disks", n) if dev && n >= 2 => Some(Start::Dev(a)),
        _ => None,
    }
}

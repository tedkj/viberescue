// VibeRescue: one process, no browser engine, the software renderer.
#![windows_subsystem = "windows"]

use slint::ComponentHandle;

/// The real release-list fetcher (WinHTTP), the exe's alone: it is in no test build, not the
/// lib's, not the integration tests', not this exe's own unit tests', so no test can go online
/// (tests/pe.rs checks this line).
#[cfg(not(test))]
mod net;

/// The window's Win32 handle, for `host::fit_to_work_area`.
fn hwnd_of(w: &slint::winit_030::winit::window::Window) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

fn main() -> Result<(), slint::PlatformError> {
    // DLL hardening, first of all: every DLL loaded from here on comes from
    // System32, never from the exe's own folder (a USB stick's, or the per-user install folder:
    // the elevated helper is this exe). The static imports are covered by the link flag
    // /DEPENDENTLOADFLAG:0x800 (build.rs).
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: listing the volumes and profiles touches an empty card reader,
    // and the error comes back to the code instead.
    // SAFETY: a process-wide setting with a valid flag, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    }
    // The command line (cli.rs): `VibeRescue.exe`, the admin helper's exact
    // `--helper rescue-open <pipe>`, in dev-hooks builds the live checks, and files dropped on
    // the exe (the window, and a toast that they were left alone). Anything else ends the
    // process before any window, file or instance contact (exit code 2). args_os: an argument
    // that is not Unicode must not panic (panic = abort ends the app).
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let Some(start) = viberescue::cli::start(&args, cfg!(feature = "dev-hooks")) else { std::process::exit(2) };
    let dropped = match start {
        // The admin helper (relaunched elevated for another user's profile): no window, one
        // bounded job.
        viberescue::cli::Start::Helper(a) => std::process::exit(viberescue::helper::run_helper(&a)),
        // Live checks in Windows Sandbox (dev-hooks builds only): a whole rescue without the
        // window, or what the identity checks see of some disks.
        #[cfg(feature = "dev-hooks")]
        viberescue::cli::Start::Dev(a) => std::process::exit(if a[0] == "--dev-rescue" { viberescue::dev::rescue(&a) } else { viberescue::dev::disks(&a) }),
        #[cfg(not(feature = "dev-hooks"))]
        viberescue::cli::Start::Dev(_) => std::process::exit(2),
        viberescue::cli::Start::Dropped(note) => Some(note),
        viberescue::cli::Start::Window => None,
    };
    // Portable (a `portable` file beside the exe, or a removable disk) is decided before any
    // prefs are read, from the exe's final path (a junction or a subst drive to its folder resolved,
    // so the marker and the data folder are where the exe really is).
    use viberescue::portable::Mode;
    let exe = viberescue::portable::final_path(&std::env::current_exe().unwrap_or_default());
    #[allow(unused_mut)]
    let mut mode = viberescue::portable::detect(&exe);
    #[allow(unused_mut)]
    let mut paths = match &mode {
        Mode::Installed => viberescue::host::paths(),
        Mode::Portable { dir } | Mode::ReadOnly { dir } => viberescue::portable::paths(dir),
    };
    // Live checks and measurements only: the app's folders in a place of the developer's
    // choosing, so nothing touches the real profile. It wins over portable. Never shipped.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBERESCUE_DEV_HOME").map(std::path::PathBuf::from) {
        paths = viberescue::host::Paths { config: home.join("config"), local_data: home.join("local") };
        if matches!(mode, Mode::ReadOnly { .. }) {
            mode = Mode::Installed;
        }
    }
    // The probe hands back the value it was asked about, and `main` goes on with that one only: the
    // old binding is gone (`dev_probe`).
    #[cfg(feature = "dev-hooks")]
    let paths = dev_probe(paths);
    let read_only = matches!(mode, Mode::ReadOnly { .. });
    let prefs = if read_only { viberescue::prefs::Store::memory() } else { viberescue::prefs::Store::new(paths.config.join("prefs.json")) };
    let portable = match &mode {
        Mode::Installed => None,
        Mode::Portable { dir } | Mode::ReadOnly { dir } => Some(viberescue::portable::tip(&viberescue::portable::paths(dir).config.parent().unwrap_or(dir).display().to_string())),
    };
    let state_dir = (!read_only).then(|| paths.local_data.clone());
    let ui = viberescue::window(prefs.clone())?;
    // The one place that names the real release-list fetcher (tests/pe.rs checks it): every test
    // hands the controller a fake, so no test goes online. This exe's unit-test build has no
    // `net` and never runs `main`: it gets a stand-in that fetches nothing.
    #[cfg(not(test))]
    let fetch = std::sync::Arc::new(net::fetch_release_list);
    #[cfg(test)]
    let fetch = std::sync::Arc::new(|_: &str| viberescue::check::Fetched::Failed("a test build has no fetcher".into()));
    let mut services = viberescue::controller::Services::system(state_dir, portable, fetch);
    if let Mode::ReadOnly { dir } = &mode {
        services.read_only_note = Some(viberescue::portable::read_only_note(dir));
    }
    let app = viberescue::controller::App::attach(&ui, prefs, services);
    if let Some(note) = dropped {
        app.toast(&note, viberescue::ToastKind::Info, None);
    }
    // Measurements (dev-hooks only): a rescue started at once, "<source>|<destination>".
    #[cfg(feature = "dev-hooks")]
    if let Some(v) = std::env::var_os("VIBERESCUE_DEV_START").and_then(|v| v.into_string().ok())
        && let Some((s, d)) = v.split_once('|')
    {
        app.dev_start(s.encode_utf16().collect(), d.encode_utf16().collect());
    }
    // The window opens at its preferred size; on a small or highly scaled screen that runs past
    // the taskbar, so the first window event once it is on screen fits it into the monitor's work
    // area, once (a minimized start waits for the restore).
    let fitted = std::cell::Cell::new(false);
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor};
        ui.window().on_winit_window_event(move |window, _| {
            if !fitted.get() && window.with_winit_window(hwnd_of).flatten().and_then(viberescue::host::fit_to_work_area).is_some() {
                fitted.set(true);
            }
            EventResult::Propagate
        });
    }
    let ran = ui.run();
    app.finish(); // a change from the last moments still on its way to disk; the helper ends
    ran
}

/// Live checks only: with VIBERESCUE_DEV_PROBE set, `main` writes the
/// app's data folders, one a line on stdout, and ends (exit 0) right after the dev home, before
/// any of them is used and before any window. Else it hands back the value it was given,
/// unchanged, and `main` goes on with it (`let paths = dev_probe(paths);`), so the folders the
/// probe names are the ones `main` uses. tests/pe.rs asks this before it starts the exe for real
/// (`run_exe`): every folder must be inside the scratch dev home it gave, so an override that is
/// gone, compiled out or too late fails there, by what the exe does.
#[cfg(feature = "dev-hooks")]
fn dev_probe(paths: viberescue::host::Paths) -> viberescue::host::Paths {
    use std::io::Write;
    if std::env::var_os("VIBERESCUE_DEV_PROBE").is_some() {
        let mut out = std::io::stdout().lock();
        for f in [&paths.config, &paths.local_data] {
            let _ = writeln!(out, "{}", f.display());
        }
        let _ = out.flush();
        std::process::exit(0);
    }
    paths
}

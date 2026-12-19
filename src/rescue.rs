//! A rescue from the pick to the start, and back after a crash: the job's folder on the
//! destination (`VibeRescue <yyyy-mm-dd> <source label>`, never one that is there already), its
//! marker, the job's meta, and the checks a resumed job must pass (the destination's marker; the
//! source by serial, root file id and label).

use crate::dest::Dest;
use crate::state::{self, DestMeta, Meta, SourceKind, SourceMeta, Status};
use crate::win;

/// A label as a folder name: what Windows' names cannot hold becomes a space, runs of spaces
/// one, no trailing dot or space, at most 60 characters.
pub fn name_part(label: &str) -> String {
    let mut out = String::new();
    for c in crate::text::clean(label).chars() {
        if c == ':' {
            continue;
        }
        let c = if matches!(c, '\\' | '/' | '*' | '?' | '"' | '<' | '>' | '|') { ' ' } else { c };
        if c == ' ' && out.ends_with(' ') {
            continue;
        }
        out.push(c);
    }
    let mut out: String = out.trim().chars().take(60).collect();
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    out
}

/// `VibeRescue 2026-10-22 Ola (E)`.
pub fn job_dir_name(date: &str, label: &str) -> String {
    let l = name_part(label);
    if l.is_empty() { format!("VibeRescue {date}") } else { format!("VibeRescue {date} {l}") }
}

/// Make the job's folder in `root` (verbatim) and put the marker in it. A folder of that name
/// already there (an earlier rescue the same day) is never used: " (2)", " (3)" … instead.
pub fn prepare(dest: &dyn Dest, root: &[u16], name: &str, id: &str, nonce: &str) -> Result<Vec<u16>, u32> {
    dest.mkdirs(root)?;
    for n in 1..1000 {
        let folder = if n == 1 { name.to_string() } else { format!("{name} ({n})") };
        let dir = win::join(root, &win::w(&folder));
        let z = win::z(&dir);
        // SAFETY: a NUL-terminated verbatim path.
        if unsafe { windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(z.as_ptr(), std::ptr::null()) } != 0 {
            dest.write_small(&state::marker_path(&dir, id), &state::marker_body(nonce))?;
            return Ok(dir);
        }
        let e = win::last_error();
        if e != windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            return Err(e);
        }
    }
    Err(windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS)
}

/// A new job's meta (the layout is decided when it starts).
pub fn new_meta(kind: SourceKind, source: SourceMeta, dest_root: &[u16], job_dir: &[u16], id: String, nonce: String, helper: bool) -> Meta {
    Meta {
        id,
        pc: win::machine_guid(),
        created_ms: win::now_ms(),
        kind,
        source,
        layout: crate::tiers::Layout { kind: crate::tiers::Kind::Folder, profiles: Vec::new(), every_user: true },
        dest: DestMeta { root: win::units_hex(dest_root), dir: win::units_hex(job_dir), display: win::lossy(&win::plain(job_dir)), ..DestMeta::default() },
        nonce,
        helper,
        status: Status::Running,
        ended_ms: 0,
        settings: false,
    }
}

/// The destination answers as this job's: its folder holds the marker with the job's nonce.
pub fn dest_is_ours(dest: &dyn Dest, m: &Meta) -> bool {
    dest.read_small(&state::marker_path(&m.dest_dir(), &m.id), 4096).is_ok_and(|b| state::marker_matches(&b, &m.nonce))
}

/// Today as `yyyy-mm-dd` (local time).
pub fn today() -> String {
    // SAFETY: a plain struct filled by the call.
    let t = unsafe {
        let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t
    };
    format!("{:04}-{:02}-{:02}", t.wYear, t.wMonth, t.wDay)
}

//! Portable mode, for the field kit's USB stick. Decided at start, before any
//! prefs are read: VibeRescue is portable when a file named `portable` (exactly, any case, no
//! extension; a folder does not count) sits next to the exe, or the exe is on a stick or a card:
//! its volume is removable (`GetDriveTypeW` DRIVE_REMOVABLE, or its disk reports a USB, SD or MMC
//! bus through `IOCTL_STORAGE_QUERY_PROPERTY` on the volume opened with no access rights). The
//! PC's own disk is never a stick: when the exe's volume is the one that holds the Windows folder
//! or this user's Local AppData folder, the drive type and the bus are not even asked (a laptop
//! with eMMC storage, Windows started from a USB disk), and only the `portable` file makes such a
//! copy portable. A portable copy's settings live in `<exe folder>\VibeRescue-data\`, created on
//! the first write, and nothing goes to the PC's profile or registry. A folder it cannot write to
//! keeps the settings in memory.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Installed (or run from a fixed disk): the profile's folders.
    Installed,
    /// Portable, settings beside the exe.
    Portable { dir: PathBuf },
    /// Portable, but the exe's folder cannot be written: settings in memory only.
    ReadOnly { dir: PathBuf },
}

impl Mode {
    pub fn portable(&self) -> bool {
        !matches!(self, Mode::Installed)
    }
}

/// The marker's name: `portable`, any case, nothing more.
pub fn is_marker(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.eq_ignore_ascii_case("portable"))
}

/// A file (not a folder) named `portable` in `dir`.
pub fn has_marker(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    rd.flatten().take(10_000).any(|e| is_marker(&e.file_name()) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The bus types that make a disk a stick or a card.
pub fn removable_bus(bus: i32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{BusTypeMmc, BusTypeSd, BusTypeUsb};
    bus == BusTypeUsb || bus == BusTypeSd || bus == BusTypeMmc
}

/// The root of the volume a path is on (`GetVolumePathNameW`), NUL-terminated.
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
    let p = crate::host::wide_path(path);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated in, a buffer and its length out.
    (unsafe { GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } != 0).then_some(root)
}

/// A volume's GUID name (`\\?\Volume{...}\`,`GetVolumeNameForVolumeMountPointW`) from its root,
/// without the NUL. None when Windows gives none.
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
    let mut name = vec![0u16; 64];
    // SAFETY: the root (NUL-terminated), a buffer of 50+ units.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0).unwrap_or(0);
    name.truncate(n);
    (n > 0).then_some(name)
}

/// The GUID names of the PC's own volumes: the one with the Windows folder and the one with this
/// user's Local AppData folder. Only a folder on a drive letter is asked about (a profile
/// redirected to a share is never contacted, and a share has no such name anyway); one that
/// cannot be read is None.
fn pc_volumes() -> [Option<Vec<u16>>; 2] {
    use std::os::windows::ffi::OsStrExt;
    let name = |p: Option<PathBuf>| {
        let p = p?;
        let u: Vec<u16> = p.as_os_str().encode_wide().take(3).collect();
        let lettered = u.len() == 3 && u8::try_from(u[0]).is_ok_and(|c| c.is_ascii_alphabetic()) && u[1] == u16::from(b':') && u[2] == u16::from(b'\\');
        if !lettered {
            return None;
        }
        volume_name(&volume_root(&p)?)
    };
    [name(crate::host::windows_dir(false)), name(crate::host::known_folder_unverified(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData))]
}

/// Whether the exe's volume is one of the PC's own (the Windows folder's, Local AppData's), by
/// their GUID names, compared as Windows does (case-blind). A name that could not be read
/// matches nothing.
pub fn is_pc_volume(exe: Option<&[u16]>, own: &[Option<Vec<u16>>]) -> bool {
    let same = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))));
    exe.is_some_and(|e| !e.is_empty() && own.iter().flatten().any(|o| same(e, o)))
}

/// The exe is on a stick or a card: its volume is removable by drive type or by its disk's bus,
/// and it is not one of the PC's own volumes (`is_pc_volume`, asked first: the PC's own disk is
/// never a stick, whatever its drive type or bus says).
pub fn on_removable(exe: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let Some(root) = volume_root(exe) else { return false };
    let name = volume_name(&root);
    if is_pc_volume(name.as_deref(), &pc_volumes()) {
        return false;
    }
    // SAFETY: the root just read.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == 2 {
        return true; // DRIVE_REMOVABLE
    }
    let Some(name) = name else { return false };
    // `\\?\Volume{…}\` without its last backslash opens the volume itself.
    let mut dev = name[..name.len() - 1].to_vec();
    dev.push(0);
    // SAFETY: no access rights asked: a query of the device only; closed below.
    let h = unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: the query in, a 1 KiB aligned buffer out; the handle closed below.
    let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), 1024, &mut got, std::ptr::null_mut()) } != 0;
    unsafe { CloseHandle(h) };
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }
    // SAFETY: the buffer holds a descriptor of at least its own size, 8-aligned.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    removable_bus(d.BusType)
}

/// The folder can be written: a probe file of this process's own, made create-new and removed.
pub fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!("VibeRescue-write-test.{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The exe's final path: a junction, symbolic link or subst drive on the way resolved (the
/// `\\?\` prefix dropped again), so the marker and the data folder are where the exe really is.
/// The path as given when it cannot be resolved.
pub fn final_path(exe: &Path) -> PathBuf {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS};
    let w = crate::host::wide_path(exe);
    // SAFETY: a NUL-terminated path; no access rights asked; closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return exe.to_path_buf();
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a buffer of the length given; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(h) };
    if n == 0 || n >= buf.len() {
        return exe.to_path_buf();
    }
    strip_verbatim(&buf[..n])
}

/// `\\?\C:\x` as `C:\x`, `\\?\UNC\s\x` as `\\s\x`; other forms as they are.
pub fn strip_verbatim(units: &[u16]) -> PathBuf {
    let pre = |p: &str| p.encode_utf16().collect::<Vec<u16>>();
    if units.starts_with(&pre("\\\\?\\UNC\\")) {
        let mut v = pre("\\\\");
        v.extend_from_slice(&units[8..]);
        crate::host::path_from_wide(&v)
    } else if units.starts_with(&pre("\\\\?\\")) && units.get(5) == Some(&(b':' as u16)) {
        crate::host::path_from_wide(&units[4..])
    } else {
        crate::host::path_from_wide(units)
    }
}

/// The mode for an exe at `exe` (its final path). A `VibeRescue-data` that is a link, or whose
/// `config` or `local` folder is one, makes the copy read-only: settings stay in memory, no job
/// is kept, and nothing is read, written, renamed or deleted through the link.
pub fn detect(exe: &Path) -> Mode {
    let Some(dir) = exe.parent().map(Path::to_path_buf) else { return Mode::Installed };
    if !(has_marker(&dir) || on_removable(exe)) {
        return Mode::Installed;
    }
    if !data_root_is_link(&dir) && writable(&dir) { Mode::Portable { dir } } else { Mode::ReadOnly { dir } }
}

/// The data folder's name beside the exe.
pub const DATA: &str = "VibeRescue-data";

/// The settings and job folders of a portable copy: `<exe folder>\VibeRescue-data\config` and
/// `\local` (a job's state is keyed by PC inside: its MachineGuid is in the job's meta).
pub fn paths(dir: &Path) -> crate::host::Paths {
    let data = dir.join(DATA);
    crate::host::Paths { config: data.join("config"), local_data: data.join("local") }
}

/// Makes `<dir>\VibeRescue-data`, the one folder above the data folders, right before the command
/// line's first write: the shared library makes the data folder and the parts below it, but not
/// a missing folder above it. Only that one folder, never the exe's folder; one already there is
/// fine (`data_root_is_link` then says whether it may be used).
pub fn make_data_root(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir.join(DATA)) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// Whether `<dir>\VibeRescue-data`, or its `config` or `local` folder right below it, is a link
/// (a junction or a symbolic link). The shared library takes no link from the data folder down,
/// but `VibeRescue-data` sits above it, where the library goes through a junction to a local
/// disk (a profile moved by one works), and the window reads and writes its two folders by
/// path: so the window and the command line refuse such a link themselves, or anyone holding
/// the stick could send their reads, writes and deletes into another folder.
pub fn data_root_is_link(dir: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let data = dir.join(DATA);
    [data.join("config"), data.join("local"), data].iter().any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0))
}

/// What a read-only portable copy does without, whatever the reason.
const READ_ONLY_REST: &str = "a rescue runs, but cannot be resumed after a crash, and settings are not kept.";

/// The window's note when a portable copy keeps nothing and the reason is not known.
pub fn read_only_plain() -> String {
    format!("Portable, but the folder VibeRescue runs from cannot be written, so it cannot keep its {DATA} folder there: {READ_ONLY_REST}")
}

/// The window's note for a read-only portable copy in `dir`, with the reason `detect` had: the
/// data folder is a link (named, so it can be found and replaced), or the folder cannot be
/// written (a write-protected stick, or a folder on a fixed disk this user may not write to).
pub fn read_only_note(dir: &Path) -> String {
    if data_root_is_link(dir) {
        format!("Portable, but the {DATA} folder beside VibeRescue, or the config or local folder in it, is a link, and VibeRescue never writes through a link: {READ_ONLY_REST} Put a plain folder in its place to keep them.")
    } else {
        read_only_plain()
    }
}

/// What a customer's job file (`rescue-<id>.json`) holds, for people (all of it). The
/// tip and the keep-or-delete dialog say these words (About did until About v2).
pub const JOB_FILE_HOLDS: &str = "the customer's name, the folder it was copied from, the names of the user accounts found there, the drive letter and volume label, both disks (model and serial), the volume and folder ids, the PC, the dates and where it was copied to";

/// What Windows records of any program it runs (it was About's portable paragraph, with the job
/// file's words, which the tip already said).
pub const TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists).";

/// The Portable chip's tooltip (what stays on the stick, said plainly). `dir` is the
/// data folder, for people.
pub fn tip(dir: &str) -> String {
    format!(
        "Portable: settings stay in {}, and so does each customer's job file unless it is deleted when the rescue ends. The job file holds {JOB_FILE_HOLDS}. A rescue's file list and log are deleted when it ends; nothing it copies is kept there. {TRACE}",
        crate::text::clean_max(dir, 300)
    )
}

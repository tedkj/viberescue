//! What the Volume and Profile pickers offer (SPEC section 1): every local fixed or removable
//! volume with a letter (its label, size and its disk's model), and every `<volume>\Users\<name>`
//! that holds `NTUSER.DAT` or cannot be listed (another user's, the usual case on a slaved
//! disk). Read on a worker, through the same read-only source layer as a rescue (no shell, no
//! thumbnailers), each listing with a time limit.

use crate::source::{Guard, Real, Source};
use crate::win;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vol {
    pub letter: char,
    /// `\\?\Volume{…}\`
    pub guid: Vec<u16>,
    pub label: String,
    pub fs: String,
    pub size: u64,
    pub free: u64,
    pub removable: bool,
    pub model: String,
    pub serial: String,
    /// It did not say what it is in time (a failing disk retrying its sectors): listed by its
    /// letter alone, so the other drives are not held up by it (X15CON-2).
    pub silent: bool,
}

impl Vol {
    /// A drive that did not answer in time: its letter only.
    pub fn silent(letter: char, removable: bool) -> Vol {
        Vol { letter, guid: Vec::new(), label: String::new(), fs: String::new(), size: 0, free: 0, removable, model: String::new(), serial: String::new(), silent: true }
    }

    /// "E: Data · 931 GB · WD Elements 25A2"
    pub fn line(&self) -> String {
        if self.silent {
            return format!("{}: does not answer yet (a failing disk can take minutes; try Look again)", self.letter);
        }
        let mut s = format!("{}:", self.letter);
        if !self.label.is_empty() {
            s.push(' ');
            s.push_str(&crate::text::clean_max(&self.label, 40));
        }
        s.push_str(&format!(" · {}", crate::fmt::bytes(self.size)));
        if !self.model.is_empty() {
            s.push_str(&format!(" · {}", crate::text::clean_max(&self.model, 40)));
        }
        s
    }

    pub fn used(&self) -> u64 {
        self.size.saturating_sub(self.free)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub letter: char,
    /// The folder's name in `Users` (raw units).
    pub name: Vec<u16>,
    /// `E:\Users\Ola`
    pub path: Vec<u16>,
    /// Listing it was refused: another user's (the helper reads it).
    pub denied: bool,
    pub used: u64,
}

impl Profile {
    /// "Ola (E:, 312 GB used on the volume)"
    pub fn line(&self) -> String {
        let n = crate::text::clean_max(&win::lossy(&self.name), 60);
        format!("{n} ({}:, {} used on the volume)", self.letter, crate::fmt::bytes(self.used))
    }
}

/// The disk's model and serial for a volume (`IOCTL_STORAGE_QUERY_PROPERTY`, no access rights).
pub fn disk_info(guid: &[u16]) -> (String, String, i32) {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let dev = win::z(&crate::identity::volume_device(guid));
    // SAFETY: no access rights: a query only; the handle is owned below.
    let Some(h) = win::Handle::valid(unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) }) else {
        return (String::new(), String::new(), 0);
    };
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = vec![0u64; 512];
    let mut got = 0u32;
    // SAFETY: the query in, a 4 KiB aligned buffer out.
    let ok = unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), (out.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return (String::new(), String::new(), 0);
    }
    // SAFETY: at least the descriptor's own size, 8-aligned.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    // SAFETY: the bytes the call wrote.
    let bytes = unsafe { std::slice::from_raw_parts(out.as_ptr() as *const u8, got as usize) };
    let s = |off: u32| -> String {
        let o = off as usize;
        if off == 0 || o >= bytes.len() {
            return String::new();
        }
        let end = bytes[o..].iter().position(|&b| b == 0).map_or(bytes.len(), |n| o + n);
        crate::text::clean_max(&String::from_utf8_lossy(&bytes[o..end]), 60)
    };
    let model = [s(d.VendorIdOffset), s(d.ProductIdOffset)].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    (model, s(d.SerialNumberOffset), d.BusType)
}

/// How long a drive may take to say what it is before it is listed as not answering (X15CON-2):
/// the same limit each profile listing gets.
pub const VOLUME_LIMIT: Duration = Duration::from_secs(10);

/// A drive whose last read is still running (one per letter): asked again, it is listed as not
/// answering at once instead of adding another thread stuck on the same disk.
static ASKING: [AtomicBool; 26] = [const { AtomicBool::new(false) }; 26];

/// Every local fixed or removable volume with a letter. Each drive is read on its own thread
/// and all of them by one deadline: a failing disk that blocks in its volume calls is listed as
/// not answering, and the healthy ones are listed as usual (X15CON-2).
pub fn volumes() -> Vec<Vol> {
    // SAFETY: a plain call.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let z = win::z(&win::w(&format!("{letter}:\\")));
        // SAFETY: a NUL-terminated root.
        let t = unsafe { GetDriveTypeW(z.as_ptr()) };
        if t == 2 || t == 3 {
            drives.push((letter, t)); // DRIVE_REMOVABLE, DRIVE_FIXED only
        }
    }
    gather(&drives, VOLUME_LIMIT, &ASKING, volume)
}

/// `drives` (letter, drive type) read by `read`, each on its own thread, all within `limit`.
/// A drive still reading at the deadline, or still reading from an earlier call (`asking`), is
/// a silent row; `read`'s None (no medium, not formatted) is no row.
fn gather(drives: &[(char, u32)], limit: Duration, asking: &'static [AtomicBool; 26], read: fn(char, u32) -> Option<Vol>) -> Vec<Vol> {
    let deadline = Instant::now() + limit;
    let asked: Vec<_> = drives
        .iter()
        .map(|&(letter, t)| {
            let busy = &asking[(letter as u8 - b'A') as usize % 26];
            if busy.swap(true, Ordering::SeqCst) {
                return (letter, t, None);
            }
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(read(letter, t));
                busy.store(false, Ordering::SeqCst);
            });
            (letter, t, Some(rx))
        })
        .collect();
    let mut out = Vec::new();
    for (letter, t, rx) in asked {
        let got = rx.map(|rx| rx.recv_timeout(deadline.saturating_duration_since(Instant::now())));
        match got {
            Some(Ok(Some(v))) => out.push(v),
            Some(Ok(None)) => {}
            // The deadline passed, or an earlier read of it is still running.
            _ => out.push(Vol::silent(letter, t == 2)),
        }
    }
    out
}

/// One drive's volume, label, size and disk (may block for minutes on a failing disk).
fn volume(letter: char, t: u32) -> Option<Vol> {
    let root = win::w(&format!("{letter}:\\"));
    let z = win::z(&root);
    let mut guid = [0u16; 64];
    // SAFETY: a buffer of 50+ units.
    if unsafe { GetVolumeNameForVolumeMountPointW(z.as_ptr(), guid.as_mut_ptr(), guid.len() as u32) } == 0 {
        return None; // an empty card reader
    }
    let gn = guid.iter().position(|&c| c == 0).unwrap_or(0);
    let mut label = [0u16; 261];
    let mut fs = [0u16; 64];
    // SAFETY: buffers and their lengths.
    if unsafe { GetVolumeInformationW(z.as_ptr(), label.as_mut_ptr(), label.len() as u32, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32) } == 0 {
        return None; // no medium, or not formatted
    }
    let txt = |b: &[u16]| win::lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(0)]);
    let (mut free, mut size) = (0u64, 0u64);
    // SAFETY: out values.
    unsafe { GetDiskFreeSpaceExW(z.as_ptr(), std::ptr::null_mut(), &mut size, &mut free) };
    let g = guid[..gn].to_vec();
    let (model, serial, bus) = disk_info(&g);
    Some(Vol { letter, guid: g, label: txt(&label), fs: txt(&fs), size, free, removable: t == 2 || crate::portable::removable_bus(bus), model, serial, silent: false })
}

/// Every profile on these volumes (each listing given `limit`; a volume that does not answer in
/// time is passed over, and so is a drive that did not answer as a volume).
pub fn profiles(vols: &[Vol], limit: Duration) -> Vec<Profile> {
    let mut out = Vec::new();
    for v in vols.iter().filter(|v| !v.silent) {
        let root = win::w(&format!(r"\\?\{}:\", v.letter));
        let Ok(src) = Real::new(root, None) else { continue };
        let g = Guard::new();
        crate::source::watchdog(g.clone());
        let found = (|| {
            let top = src.list(&[], limit, &g).ok()?;
            let users = top.iter().find(|e| e.is_dir() && !e.is_link() && crate::tiers::users_folder(std::slice::from_ref(&e.name)).is_some())?;
            let list = src.list(&users.name, limit, &g).ok()?;
            let mut found = Vec::new();
            for e in list.iter().filter(|e| e.is_dir() && !e.is_link() && crate::tiers::profile_candidate(&e.name)) {
                let rel = win::join(&users.name, &e.name);
                let (yes, denied) = match src.list(&rel, limit, &g) {
                    Ok(inner) => (crate::tiers::holds_hive(&inner.iter().map(|x| x.name.clone()).collect::<Vec<_>>()), false),
                    Err(crate::source::Fail::Os(5)) => (true, true),
                    Err(_) => (false, false),
                };
                if yes {
                    found.push(Profile { letter: v.letter, name: e.name.clone(), path: win::join(&win::w(&format!("{}:\\", v.letter)), &rel), denied, used: v.used() });
                }
            }
            Some(found)
        })();
        g.done.store(true, std::sync::atomic::Ordering::SeqCst);
        out.extend(found.unwrap_or_default());
    }
    out
}

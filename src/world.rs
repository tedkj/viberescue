//! What the controller asks of the machine, on its workers: the volumes and profiles, where a
//! folder lives, the source and destination layers, the helper, the clock. The window tests
//! hand it a world of temp folders with faults; the app hands it the real one.

use crate::dest::{Dest, RealDest};
use crate::engine::Timing;
use crate::helper::{self, HelperOpener, Session};
use crate::identity::{self, Local, Place};
use crate::profiles::{self, Profile, Vol};
use crate::source::{Opener, Real, Source};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

pub trait World: Send + Sync {
    fn volumes(&self) -> Vec<Vol>;
    fn profiles(&self, vols: &[Vol]) -> Vec<Profile>;
    /// A local folder's volume, disks and identity.
    fn local(&self, path: &[u16]) -> Result<Local, String>;
    /// Where a destination folder lives (a share may be another machine, or this PC).
    fn place(&self, path: &[u16]) -> Result<Place, String>;
    /// The disks the running exe is on.
    fn exe_disks(&self) -> Option<Vec<u32>>;
    /// The source at `root` (a `\\?\Volume{…}\…` path), read directly or through the helper.
    fn source(&self, root: &[u16], helper: Option<Arc<Mutex<Option<Arc<Session>>>>>) -> Result<Arc<dyn Source>, u32>;
    fn dest(&self, root: &[u16]) -> Arc<dyn Dest>;
    fn timing(&self) -> Timing;
    /// The helper for `root`: one UAC prompt.
    fn start_helper(&self, root: &[u16], hwnd: isize, stop: &AtomicBool) -> helper::Start;
    /// The disk's model and serial for a volume.
    fn disk_info(&self, guid: &[u16]) -> (String, String);
    /// The volume's label.
    fn volume_label(&self, guid: &[u16]) -> String;
    fn free(&self, path: &[u16]) -> Option<u64>;
    /// A drive letter or path that is a network drive (a mapped share).
    fn is_network(&self, path: &[u16]) -> bool;
    /// A job's source found again after a crash: the volume whose serial matches, whose folder
    /// at `rel` has the root's file id, and whose label matches (the GUID may differ on another
    /// PC). Some((volume GUID path, root)).
    fn find_source(&self, serial: u64, root_id: &str, label: &str, rel: &[u16]) -> Option<(Vec<u16>, Vec<u16>)>;
    /// The volume (`\\?\Volume{…}\`) is still attached, as far as Windows tells: a disk that
    /// dropped off the bus gives up its number to the next disk plugged in. A world that cannot
    /// tell says it is there.
    fn volume_there(&self, _guid: &[u16]) -> bool {
        true
    }
}

/// The machine itself.
pub struct RealWorld;

impl World for RealWorld {
    fn volumes(&self) -> Vec<Vol> {
        profiles::volumes()
    }

    fn profiles(&self, vols: &[Vol]) -> Vec<Profile> {
        profiles::profiles(vols, std::time::Duration::from_secs(10))
    }

    fn local(&self, path: &[u16]) -> Result<Local, String> {
        identity::local_place(path).map_err(crate::host::error_text)
    }

    fn place(&self, path: &[u16]) -> Result<Place, String> {
        identity::place_of(path)
    }

    fn exe_disks(&self) -> Option<Vec<u32>> {
        identity::exe_disks()
    }

    fn source(&self, root: &[u16], helper: Option<Arc<Mutex<Option<Arc<Session>>>>>) -> Result<Arc<dyn Source>, u32> {
        let opener: Option<Box<dyn Opener>> = helper.map(|s| Box::new(HelperOpener { session: s }) as Box<dyn Opener>);
        Ok(Arc::new(Real::new(root.to_vec(), opener)?))
    }

    fn dest(&self, root: &[u16]) -> Arc<dyn Dest> {
        Arc::new(RealDest::new(root))
    }

    fn timing(&self) -> Timing {
        Timing::real()
    }

    fn start_helper(&self, root: &[u16], hwnd: isize, stop: &AtomicBool) -> helper::Start {
        helper::start(root, hwnd, stop)
    }

    fn disk_info(&self, guid: &[u16]) -> (String, String) {
        let (m, s, _) = profiles::disk_info(guid);
        (m, s)
    }

    fn volume_label(&self, guid: &[u16]) -> String {
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
        let z = crate::win::z(guid);
        let mut label = [0u16; 261];
        // SAFETY: a NUL-terminated volume path and a buffer.
        if unsafe { GetVolumeInformationW(z.as_ptr(), label.as_mut_ptr(), label.len() as u32, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0) } == 0 {
            return String::new();
        }
        crate::win::lossy(&label[..label.iter().position(|&c| c == 0).unwrap_or(0)])
    }

    fn free(&self, path: &[u16]) -> Option<u64> {
        crate::dest::free_space(path)
    }

    fn is_network(&self, path: &[u16]) -> bool {
        let p = crate::win::plain(path);
        if p.len() >= 2 && p[0] == crate::win::BACKSLASH && p[1] == crate::win::BACKSLASH {
            return true;
        }
        identity::mapped_unc(&p).is_some()
    }

    fn find_source(&self, serial: u64, root_id: &str, label: &str, rel: &[u16]) -> Option<(Vec<u16>, Vec<u16>)> {
        if serial == 0 {
            return None;
        }
        for g in identity::volumes() {
            let Ok(h) = crate::win::open_meta(&g) else { continue };
            if crate::win::handle_ident(&h).is_none_or(|id| id.serial != serial) {
                continue;
            }
            let candidate = crate::win::join(&g, rel);
            let same_root = identity::locate(&candidate).is_ok_and(|(_, r)| crate::win::hex(&r.id) == root_id);
            if same_root && self.volume_label(&g) == label {
                return Some((g, candidate));
            }
        }
        None
    }

    fn volume_there(&self, guid: &[u16]) -> bool {
        identity::volume_there(guid)
    }
}

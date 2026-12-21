//! Identity, not names: where a folder really lives. A local folder's volume comes
//! from its handle's final path (`VOLUME_NAME_GUID`: a mount point, a junction, a subst or mapped
//! drive all resolve), its disks from the volume's extents
//! (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on the volume opened with no access). A share is
//! another machine, unless it is this PC (`\\localhost`, this PC's names, an address of this PC):
//! then it is resolved to the local volume it serves (its volume serial through the share) and
//! checked as local.
//!
//! The source and destination must sit on disjoint sets of disks; extents that cannot be read
//! for either (Storage Spaces, a dynamic volume) mean "cannot prove these are different disks".

use crate::win::{self, Handle, Ident};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;

/// Where a folder lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Local(Local),
    /// A share on another machine (`\\server\share`, as the path has it).
    Remote { unc: Vec<u16>, fs: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    /// `\\?\Volume{…}\`
    pub guid: Vec<u16>,
    /// The folder's final path in GUID form (`\\?\Volume{…}\Users\Ola`).
    pub final_path: Vec<u16>,
    /// The folder's identity (its volume serial and file id).
    pub ident: Ident,
    /// The disks the volume lies on; None: they could not be read.
    pub disks: Option<Vec<u32>>,
    pub fs: String,
}

/// The physical disks a volume lies on (sorted), or None when that cannot be proven:
/// its extents' disks, each asked for its bus. A plain disk is itself; a disk backed by a file
/// (a mounted VHD or VHDX) is the disks of the volume that holds the file, as Windows tells
/// (`GetStorageDependencyInformation`); a Storage Spaces disk, or a disk whose bus or backing
/// cannot be read, cannot be proven.
pub fn disks_of(guid: &[u16]) -> Option<Vec<u32>> {
    disks_depth(guid, 0)
}

fn disks_depth(guid: &[u16], depth: u32) -> Option<Vec<u32>> {
    if depth > 4 {
        return None;
    }
    let extents = extents_of(guid)?;
    resolve_disks(&extents, &bus_of, &|n| {
        let hosts = hosts_of(n)?;
        let mut all = Vec::new();
        for h in hosts {
            all.extend(disks_depth(&h, depth + 1)?);
        }
        Some(all)
    })
}

/// The disks behind extents on `extents`, given each disk's bus and, for a disk backed by a
/// file, the disks behind that file (pure: the tests hand both in).
pub fn resolve_disks(extents: &[u32], bus: &dyn Fn(u32) -> Option<i32>, backing: &dyn Fn(u32) -> Option<Vec<u32>>) -> Option<Vec<u32>> {
    use windows_sys::Win32::Storage::FileSystem::{BusTypeFileBackedVirtual, BusTypeSpaces, BusTypeVirtual};
    let mut out = Vec::new();
    for &n in extents {
        match bus(n)? {
            b if b == BusTypeFileBackedVirtual || b == BusTypeVirtual => {
                let under = backing(n)?;
                if under.is_empty() {
                    return None;
                }
                out.extend(under);
            }
            b if b == BusTypeSpaces => return None,
            _ => out.push(n),
        }
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty()).then_some(out)
}

/// The disk numbers of the volume's extents (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on the
/// volume opened with no access).
pub fn extents_of(guid: &[u16]) -> Option<Vec<u32>> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_EXTENT, VOLUME_DISK_EXTENTS};
    let dev = volume_device(guid);
    let z = win::z(&dev);
    // SAFETY: no access rights: a query of the device only; the handle is owned below.
    let h = Handle::valid(unsafe { CreateFileW(z.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) })?;
    let mut buf = vec![0u64; 512];
    let mut got = 0u32;
    // SAFETY: an 4 KiB aligned out buffer; the handle is ours.
    let ok = unsafe { DeviceIoControl(h.0, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, std::ptr::null(), 0, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
    if !ok || (got as usize) < size_of::<VOLUME_DISK_EXTENTS>() {
        return None;
    }
    // SAFETY: the buffer holds the structure and `n` extents, as `got` bytes say.
    let v = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
    let n = v.NumberOfDiskExtents as usize;
    let room = (got as usize - std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents)) / size_of::<DISK_EXTENT>();
    if n == 0 || n > room {
        return None;
    }
    let first = v.Extents.as_ptr();
    let mut d: Vec<u32> = (0..n).map(|i| unsafe { (*first.add(i)).DiskNumber }).collect();
    d.sort_unstable();
    d.dedup();
    Some(d)
}

/// The volume is still attached: its device opens (no access, a query only). Only Windows saying
/// the device is not there counts as gone; any other failure is taken as still there.
pub fn volume_there(guid: &[u16]) -> bool {
    let z = win::z(&volume_device(guid));
    // SAFETY: no access rights: the device is only opened and closed; the handle is owned below.
    let h = unsafe { CreateFileW(z.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if Handle::valid(h).is_some() {
        return true;
    }
    // SAFETY: reads the calling thread's last error, set by the failed open just above.
    let e = unsafe { GetLastError() };
    !matches!(e, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NO_SUCH_DEVICE | ERROR_DEVICE_NOT_CONNECTED)
}

/// `\\.\PhysicalDrive<n>`, opened with no access (a query only).
fn open_disk(n: u32) -> Option<Handle> {
    let z = win::z(&win::w(&format!(r"\\.\PhysicalDrive{n}")));
    // SAFETY: no access rights: queries only; the handle is owned below.
    Handle::valid(unsafe { CreateFileW(z.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) })
}

/// A disk's bus (`IOCTL_STORAGE_QUERY_PROPERTY`, StorageDeviceProperty).
pub fn bus_of(n: u32) -> Option<i32> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let h = open_disk(n)?;
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = vec![0u64; 512];
    let mut got = 0u32;
    // SAFETY: the query in, a 4 KiB aligned buffer out.
    let ok = unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), (out.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    // SAFETY: at least the descriptor's own size, 8-aligned.
    Some(unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) }.BusType)
}

/// The volumes that hold a virtual disk's backing file (`GetStorageDependencyInformation` on the
/// disk, host volumes), as `\\?\Volume{…}\` paths.
pub fn hosts_of(n: u32) -> Option<Vec<Vec<u16>>> {
    use windows_sys::Win32::Storage::Vhd::*;
    let h = open_disk(n)?;
    let mut buf = vec![0u64; 8 * 1024];
    let mut used = 0u32;
    // SAFETY: the version is set in our 8-aligned buffer before the call; the call fills it.
    let info = buf.as_mut_ptr() as *mut STORAGE_DEPENDENCY_INFO;
    let r = unsafe {
        (*info).Version = STORAGE_DEPENDENCY_INFO_VERSION_2;
        GetStorageDependencyInformation(h.0, GET_STORAGE_DEPENDENCY_FLAG_HOST_VOLUMES | GET_STORAGE_DEPENDENCY_FLAG_DISK_HANDLE, (buf.len() * 8) as u32, info, &mut used)
    };
    if r != 0 {
        return None;
    }
    // SAFETY: the call wrote the header and `NumberEntries` version-2 entries into the buffer,
    // their strings inside it too.
    unsafe {
        let count = (*info).NumberEntries as usize;
        let first = std::ptr::addr_of!((*info).Anonymous.Version2Entries) as *const STORAGE_DEPENDENCY_INFO_TYPE_2;
        let room = (buf.len() * 8 - std::mem::offset_of!(STORAGE_DEPENDENCY_INFO, Anonymous)) / size_of::<STORAGE_DEPENDENCY_INFO_TYPE_2>();
        if count == 0 || count > room {
            return None;
        }
        let mut out = Vec::new();
        for i in 0..count {
            let p = (*first.add(i)).HostVolumeName;
            if p.is_null() {
                return None;
            }
            let len = (0..32_767).take_while(|&k| *p.add(k) != 0).count();
            let mut v = std::slice::from_raw_parts(p, len).to_vec();
            if v.last() != Some(&win::BACKSLASH) {
                v.push(win::BACKSLASH);
            }
            if guid_prefix(&v).is_none() {
                // A drive letter's form: its volume's GUID name.
                let z = win::z(&v);
                let mut g = [0u16; 64];
                if GetVolumeNameForVolumeMountPointW(z.as_ptr(), g.as_mut_ptr(), g.len() as u32) == 0 {
                    return None;
                }
                v = g[..g.iter().position(|&c| c == 0).unwrap_or(0)].to_vec();
                guid_prefix(&v)?;
            }
            out.push(v);
        }
        Some(out)
    }
}

/// `\\?\Volume{…}\` → `\\?\Volume{…}` (the device itself, for an IOCTL).
pub fn volume_device(guid: &[u16]) -> Vec<u16> {
    let mut d = guid.to_vec();
    if d.last() == Some(&win::BACKSLASH) {
        d.pop();
    }
    d
}

/// The GUID volume (`\\?\Volume{…}\`) a GUID-form final path starts with.
pub fn guid_prefix(final_path: &[u16]) -> Option<Vec<u16>> {
    let p = win::w(r"\\?\Volume{");
    if final_path.len() < p.len() + 38 || final_path[..p.len()] != p[..] {
        return None;
    }
    let close = final_path.iter().position(|&c| c == b'}' as u16)?;
    let mut g = final_path[..=close].to_vec();
    g.push(win::BACKSLASH);
    Some(g)
}

/// The file system's name of the volume holding an open handle.
fn fs_of(h: HANDLE) -> String {
    let mut name = [0u16; 64];
    // SAFETY: a buffer for the file system's name.
    if unsafe { GetVolumeInformationByHandleW(h, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return String::new();
    }
    let n = name.iter().position(|&c| c == 0).unwrap_or(0);
    win::lossy(&name[..n])
}

/// A folder's GUID-form final path and identity. A folder that refuses even its attributes
/// (another user's profile: measured in Windows Sandbox) is found through its parent instead:
/// the parent's final path and volume serial, and the folder's file id from the parent's
/// listing (the same id its own handle would give).
pub fn locate(path: &[u16]) -> Result<(Vec<u16>, Ident), u32> {
    let v = win::verbatim(path);
    match win::open_meta(&v) {
        Ok(h) => {
            let final_path = win::final_path(&h, true).ok_or_else(win::last_error)?;
            Ok((final_path, win::handle_ident(&h).unwrap_or_default()))
        }
        Err(ERROR_ACCESS_DENIED) => {
            let trimmed: &[u16] = if v.last() == Some(&win::BACKSLASH) { &v[..v.len() - 1] } else { &v };
            let name = win::file_name(trimmed).to_vec();
            let parent = win::parent(trimmed).to_vec();
            if name.is_empty() || parent.len() < 4 {
                return Err(ERROR_ACCESS_DENIED);
            }
            let ph = win::open_meta(&parent)?;
            let pfinal = win::final_path(&ph, true).ok_or_else(win::last_error)?;
            let serial = win::handle_ident(&ph).map_or(0, |i| i.serial);
            let dir = crate::source::create(&parent, true, false).map_err(|_| ERROR_ACCESS_DENIED)?;
            let list = crate::source::list_handle(&dir, std::time::Duration::from_secs(30), &crate::source::Guard::default()).map_err(|f| f.code())?;
            let up = |u: &[u16]| win::lossy(u).to_uppercase();
            let e = list.iter().find(|e| e.name == name).or_else(|| list.iter().find(|e| up(&e.name) == up(&name))).ok_or(ERROR_FILE_NOT_FOUND)?;
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&e.file_id.to_le_bytes());
            Ok((win::join(&pfinal, &e.name), Ident { serial, id }))
        }
        Err(e) => Err(e),
    }
}

/// A local folder's place, from its handle (verbatim or plain path), or its parent's.
pub fn local_place(path: &[u16]) -> Result<Local, u32> {
    let (final_path, ident) = locate(path)?;
    let guid = guid_prefix(&final_path).ok_or(ERROR_INVALID_DRIVE)?;
    let fs = win::open_meta(&guid).map(|h| fs_of(h.0)).unwrap_or_default();
    let disks = disks_of(&guid);
    Ok(Local { guid, final_path, ident, disks, fs })
}

/// `\\server\share\rest` → (server, share). A verbatim UNC path too.
pub fn unc_parts(path: &[u16]) -> Option<(String, String)> {
    let s = win::lossy(&win::plain(path));
    let rest = s.strip_prefix(r"\\")?;
    let mut it = rest.split('\\');
    let server = it.next().filter(|x| !x.is_empty())?;
    let share = it.next().filter(|x| !x.is_empty())?;
    Some((server.to_string(), share.to_string()))
}

/// An admin share's drive letter: `E$` → 'E'.
pub fn admin_share(share: &str) -> Option<char> {
    let b = share.as_bytes();
    (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'$').then(|| (b[0] as char).to_ascii_uppercase())
}

/// This PC's own names (NetBIOS, DNS host name, full DNS name), lower case.
pub fn own_names() -> Vec<String> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsFullyQualified, ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW};
    let mut out = vec!["localhost".to_string()];
    for kind in [ComputerNameNetBIOS, ComputerNameDnsHostname, ComputerNameDnsFullyQualified] {
        let mut buf = [0u16; 256];
        let mut n = buf.len() as u32;
        // SAFETY: a buffer and its length in units.
        if unsafe { GetComputerNameExW(kind, buf.as_mut_ptr(), &mut n) } != 0 && n > 0 {
            out.push(win::lossy(&buf[..n as usize]).to_ascii_lowercase());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// This PC's own unicast addresses.
pub fn own_addresses() -> Vec<std::net::IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut out = Vec::new();
    let mut size = 32 * 1024u32;
    let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
    for _ in 0..3 {
        // SAFETY: a buffer and its size; on overflow the size is updated and we try again.
        let r = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size) };
        if r == ERROR_BUFFER_OVERFLOW {
            buf = vec![0; (size as usize).div_ceil(8)];
            continue;
        }
        if r != 0 {
            return out;
        }
        let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: the list the call wrote into our buffer, followed by its own pointers.
        unsafe {
            while !a.is_null() {
                let mut u = (*a).FirstUnicastAddress;
                while !u.is_null() {
                    if let Some(ip) = sockaddr_ip((*u).Address.lpSockaddr) {
                        out.push(ip);
                    }
                    u = (*u).Next;
                }
                a = (*a).Next;
            }
        }
        break;
    }
    out
}

/// An address from a SOCKADDR (IPv4 or IPv6).
///
/// # Safety
/// `sa` is null or points at a SOCKADDR of its family's size.
unsafe fn sockaddr_ip(sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<std::net::IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    if sa.is_null() {
        return None;
    }
    // SAFETY: per the caller; the family says which struct it is.
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v = &*(sa as *const SOCKADDR_IN);
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(v.sin_addr.S_un.S_addr))))
            }
            AF_INET6 => {
                let v = &*(sa as *const SOCKADDR_IN6);
                Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(v.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// The addresses a server name resolves to (a name from the user's own path: the resolver is
/// asked, nothing is sent to the server).
pub fn resolve(server: &str) -> Vec<std::net::IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{ADDRINFOW, FreeAddrInfoW, GetAddrInfoW, WSADATA, WSAStartup};
    let mut out = Vec::new();
    let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: Winsock 2.2 for this process (balanced by process exit).
    if unsafe { WSAStartup(0x0202, &mut wsa) } != 0 {
        return out;
    }
    let name = win::z(&win::w(server));
    let mut res: *mut ADDRINFOW = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name, no hints; the list is freed below.
    if unsafe { GetAddrInfoW(name.as_ptr(), std::ptr::null(), std::ptr::null(), &mut res) } == 0 {
        let mut a = res;
        while !a.is_null() {
            // SAFETY: the list the call made.
            unsafe {
                if let Some(ip) = sockaddr_ip((*a).ai_addr) {
                    out.push(ip);
                }
                a = (*a).ai_next;
            }
        }
        unsafe { FreeAddrInfoW(res) };
    }
    out
}

/// A server name that is this PC: by name, loopback, or an address of this PC (pure: the names
/// and addresses handed in).
pub fn is_this_pc(server: &str, names: &[String], addrs: &[std::net::IpAddr], resolved: &[std::net::IpAddr]) -> bool {
    let s = server.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if names.contains(&s) {
        return true;
    }
    let lit: Option<std::net::IpAddr> = s.parse().ok().or_else(|| s.strip_suffix(".ipv6-literal.net").and_then(|x| x.replace('-', ":").parse().ok()));
    let mut candidates: Vec<std::net::IpAddr> = lit.into_iter().collect();
    candidates.extend_from_slice(resolved);
    candidates.iter().any(|ip| ip.is_loopback() || ip.is_unspecified() || addrs.contains(ip))
}

/// The local volume a share of this PC serves: the volume whose serial the share reports.
fn volume_by_serial(serial: u64) -> Option<Vec<u16>> {
    volumes().into_iter().find(|g| win::open_meta(g).ok().and_then(|h| win::handle_ident(&h)).is_some_and(|id| id.serial == serial && serial != 0))
}

/// Every local volume with its serial (0: it did not say).
fn volume_serials() -> Vec<(Vec<u16>, u64)> {
    volumes()
        .into_iter()
        .map(|g| {
            let serial = win::open_meta(&g).ok().and_then(|h| win::handle_ident(&h)).map_or(0, |id| id.serial);
            (g, serial)
        })
        .collect()
}

/// The local volume whose serial a share reports: a share this PC serves, whatever name led to
/// it. The low 32 bits count too (a server that gives only the 32-bit serial gives the low half
/// of a local volume's 64-bit one): a near match is taken for this PC, the safe side. A serial
/// of 0 says nothing.
pub fn served_volume(serial: u64, local: &[(Vec<u16>, u64)]) -> Option<Vec<u16>> {
    local.iter().find(|(_, s)| serial != 0 && *s != 0 && (*s == serial || *s as u32 == serial as u32)).map(|(g, _)| g.clone())
}

/// Every volume's GUID path (`\\?\Volume{…}\`).
pub fn volumes() -> Vec<Vec<u16>> {
    let mut out = Vec::new();
    let mut buf = [0u16; 64];
    // SAFETY: a buffer for one volume name at a time; the find handle is closed below.
    let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    if h == INVALID_HANDLE_VALUE {
        return out;
    }
    loop {
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        out.push(buf[..n].to_vec());
        // SAFETY: as above.
        if unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            break;
        }
    }
    unsafe { FindVolumeClose(h) };
    out
}

/// A drive letter's network path when it is a mapped drive (`Z:\x` → `\\srv\share\x`).
pub fn mapped_unc(path: &[u16]) -> Option<Vec<u16>> {
    use windows_sys::Win32::NetworkManagement::WNet::{UNIVERSAL_NAME_INFO_LEVEL, UNIVERSAL_NAME_INFOW, WNetGetUniversalNameW};
    let p = win::plain(path);
    if p.len() < 2 || p[1] != b':' as u16 {
        return None;
    }
    let root = win::z(&[p[0], b':' as u16, win::BACKSLASH]);
    // SAFETY: a NUL-terminated root.
    const DRIVE_REMOTE: u32 = 4;
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_REMOTE {
        return None;
    }
    let z = win::z(&p);
    let mut buf = vec![0u64; 4096];
    let mut size = (buf.len() * 8) as u32;
    // SAFETY: a buffer and its size in bytes.
    if unsafe { WNetGetUniversalNameW(z.as_ptr(), UNIVERSAL_NAME_INFO_LEVEL, buf.as_mut_ptr().cast(), &mut size) } != 0 {
        return None;
    }
    // SAFETY: the struct the call wrote, pointing into the same buffer.
    let name = unsafe { (*(buf.as_ptr() as *const UNIVERSAL_NAME_INFOW)).lpUniversalName };
    if name.is_null() {
        return None;
    }
    let n = (0..32_767).take_while(|&i| unsafe { *name.add(i) } != 0).count();
    Some(unsafe { std::slice::from_raw_parts(name, n) }.to_vec())
}

/// Where a destination folder lives (on a worker: a share may be slow to answer).
pub fn place_of(path: &[u16]) -> Result<Place, String> {
    let plain = mapped_unc(path).unwrap_or_else(|| win::plain(path));
    if let Some((server, share)) = unc_parts(&plain) {
        let resolved = resolve(&server);
        if is_this_pc(&server, &own_names(), &own_addresses(), &resolved) {
            // A share of this PC: the local volume it serves.
            if let Some(letter) = admin_share(&share) {
                let s = win::lossy(&plain);
                let after = s.splitn(5, '\\').nth(4).unwrap_or("");
                let local = format!("{letter}:\\{after}");
                return local_place(&win::w(&local)).map(Place::Local).map_err(|e| format!("this PC's share could not be read ({})", crate::host::error_text(e)));
            }
            let h = win::open_meta(&win::verbatim(&plain)).map_err(|e| format!("the share could not be read ({})", crate::host::error_text(e)))?;
            let id = win::handle_ident(&h).unwrap_or_default();
            let guid = volume_by_serial(id.serial).ok_or("this share is on this PC, and its disk could not be found: pick the folder on its disk instead")?;
            let disks = disks_of(&guid);
            return Ok(Place::Local(Local { final_path: guid.clone(), guid, ident: id, disks, fs: fs_of(h.0) }));
        }
        // A name that is not this PC's can still lead to a share this PC serves (a DFS
        // namespace, a name the lookup does not know): the share then reports the serial of one
        // of this PC's own volumes, and it is judged as that volume, so the source's own disk
        // reached that way is the same disk. The command line judges a share the same way.
        let h = win::open_meta(&win::verbatim(&plain));
        if let Ok(h) = &h
            && let Some(id) = win::handle_ident(h)
            && let Some(guid) = served_volume(id.serial, &volume_serials())
        {
            let disks = disks_of(&guid);
            return Ok(Place::Local(Local { final_path: guid.clone(), guid, ident: id, disks, fs: fs_of(h.0) }));
        }
        let fs = h.map(|h| fs_of(h.0)).unwrap_or_default();
        return Ok(Place::Remote { unc: plain, fs });
    }
    local_place(&plain).map(Place::Local).map_err(crate::host::error_text)
}

/// The verdict on a source and destination pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Another disk (or another machine); warnings that do not stop it.
    Ok { warnings: Vec<String> },
    /// Nothing says they are the same disk, but nothing proves they are not (a virtual disk
    /// Windows cannot trace, Storage Spaces): Start asks first.
    Unproven { warnings: Vec<String> },
    Refused(String),
}

/// `a` is `b` or inside it, component-wise without case.
pub fn inside(a: &[u16], b: &[u16]) -> bool {
    let up = |v: &[u16]| win::lossy(v).to_uppercase();
    let (a, b) = (up(a), up(b));
    let b = b.trim_end_matches('\\');
    a == b || a.starts_with(&format!("{b}\\"))
}

/// Source on `src`, destination on `dst`: disjoint disks, never one volume, never inside each
/// other; a FAT32 destination is a warning.
pub fn check_pair(src: &Local, dst: &Place) -> Verdict {
    let mut warnings = Vec::new();
    match dst {
        Place::Remote { fs, .. } => {
            if fs.eq_ignore_ascii_case("FAT32") || fs.eq_ignore_ascii_case("FAT") {
                warnings.push(FAT_WARNING.into());
            }
        }
        Place::Local(d) => {
            if src.ident.serial != 0 && src.ident.serial == d.ident.serial || src.guid == d.guid {
                return Verdict::Refused(SAME_DISK.into());
            }
            if inside(&d.final_path, &src.final_path) || inside(&src.final_path, &d.final_path) {
                return Verdict::Refused(SAME_DISK.into());
            }
            let unproven = match (&src.disks, &d.disks) {
                (Some(a), Some(b)) => {
                    if a.iter().any(|x| b.contains(x)) {
                        return Verdict::Refused(SAME_DISK.into());
                    }
                    false
                }
                _ => true,
            };
            if d.fs.eq_ignore_ascii_case("FAT32") || d.fs.eq_ignore_ascii_case("FAT") {
                warnings.push(FAT_WARNING.into());
            }
            if unproven {
                return Verdict::Unproven { warnings };
            }
        }
    }
    Verdict::Ok { warnings }
}

/// What the window says when the two disks cannot be told apart.
pub const UNPROVEN: &str = "Cannot prove these are different disks (a virtual disk Windows cannot trace, Storage Spaces, or a disk Windows does not describe).";
/// What Start asks then.
pub const UNPROVEN_ASK: &str = "Windows cannot tell which physical disks the source and the destination are on. If the destination is on the failing disk itself, every file copied goes back onto it and can destroy what is left. Start only if you know the destination is on another physical disk.";

/// What a Resume asks when the disks could be told apart at Start and cannot now.
pub const UNPROVEN_RESUME_ASK: &str = "Windows cannot tell any more which physical disks the source and the destination are on (it could when this rescue started: a disk that stopped describing itself, a dock reset). If the destination is on the failing disk itself, every file copied goes back onto it and can destroy what is left. Resume only if you know the destination is on another physical disk.";

pub const SAME_DISK: &str = "The destination is on the same disk as the source. Pick a folder on another disk.";
pub const FAT_WARNING: &str = "The destination is FAT32: files over 4 GB cannot be stored there.";

/// The disk numbers the running exe is on (the stick it runs from must never be the source); none
/// when it runs from a share (no local disk at all); None: they cannot be told.
pub fn exe_disks() -> Option<Vec<u32>> {
    let exe = std::env::current_exe().ok()?;
    use std::os::windows::ffi::OsStrExt;
    let p: Vec<u16> = exe.parent()?.as_os_str().encode_wide().collect();
    let plain = win::plain(&p);
    if plain.starts_with(&win::w(r"\\")) || mapped_unc(&plain).is_some() {
        return Some(Vec::new());
    }
    local_place(&p).ok()?.disks
}

//! The walk: the source's layout, decided once, then one tier at a time,
//! every listing through `Source` on the reader thread (a failing disk gets no parallel reads).
//! Sizes, times and attributes come from the listings; no file is opened for its metadata.
//! Junctions, symlinks and mount points are never followed (but a profile's own folder
//! redirected elsewhere on the source's disk); one that lands outside the source is listed with
//! where it points, one that lands inside says nothing. Online-only files, EFS files,
//! cache folders and cloud folders whose listing is not on the disk are listed with their
//! reason; a folder that cannot be listed becomes an item of its own, tried again in pass 2.

use crate::job::{Item, Kind, Why};
use crate::source::{Answer, Entry, Fail, Guard, Source, disk_gone_code};
use crate::tiers::{self, Class, Layout};
use crate::win;
use std::collections::HashMap;
use std::time::Duration;

/// How a walk (or the layout's reading) ended when it did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    /// The source stopped answering (unplugged): pause, and walk again after Resume.
    SourceGone(u32),
    /// The administrator helper is gone.
    HelperGone,
    /// The administrator helper is stuck on the disk.
    HelperStuck,
    /// The user stopped the job.
    Stop,
}

/// What the walk of a tier found: its items, and for each the outcome it has at once (online,
/// EFS, cache, a folder left for pass 2).
pub struct Found {
    pub items: Vec<Item>,
    pub first: Vec<Option<(Why, u32)>>,
    /// For each item that is a link not followed (`Kind::Link`), where it points.
    pub targets: Vec<Option<Vec<u16>>>,
}

/// The code of an item whose path is not one the job ever joins onto its folder:
/// ERROR_INVALID_NAME.
pub const BAD_NAME: u32 = 123;
/// The code of a folder that leads back to one it is in: ERROR_CANT_RESOLVE_FILENAME,
/// Windows' own for a loop of links.
pub const LOOP: u32 = 1921;

/// A path the job may join onto its folder: empty (the source's root, never written) or clean
/// (`win::clean_rel`: no empty, `.` or `..` name, no `:`, `/` or NUL, at most the helper's
/// MAX_REL units).
pub fn rel_ok(rel: &[u16]) -> bool {
    rel.is_empty() || win::clean_rel(rel, crate::helper::MAX_REL)
}

/// An outcome the walk gives for good: a folder refused for its name or as a loop is not tried
/// again in pass 2 (listing it again says the same).
pub fn for_good(code: u32) -> bool {
    code == BAD_NAME || code == LOOP
}

impl Found {
    /// An item, or (its path not one the job joins) the same item refused for its name, with
    /// nothing more of it.
    fn take(&mut self, it: Item, first: Option<(Why, u32)>, target: Option<Vec<u16>>) {
        if rel_ok(&it.rel) {
            self.push(it, first, target);
        } else {
            self.push(it, Some((Why::NameRefused, BAD_NAME)), None);
        }
    }

    fn push(&mut self, it: Item, first: Option<(Why, u32)>, target: Option<Vec<u16>>) {
        self.items.push(it);
        self.first.push(first);
        self.targets.push(target);
    }
}

/// A profile's own top-level folder (Documents, Pictures, Downloads…): the one kind of link that
/// is followed, when it lands elsewhere on the source's disk (a redirected folder).
pub fn profile_folder(l: &Layout, rel: &[u16]) -> bool {
    !rel.is_empty() && l.profiles.iter().any(|p| win::parent(rel) == p.as_slice())
}

/// A folder's listing; a profile folder that is a followed link is listed at its target. One
/// that could not be judged (nothing of it could be read) is listed as the folder it was found
/// as, never taken for an empty one: the listing opens it as itself, so a link is not passed
/// through, and what cannot be listed is an item with its reason.
fn list_dir(src: &dyn Source, l: &Layout, dir: &[u16], limit: Duration, g: &Guard) -> Result<Vec<Entry>, Fail> {
    if profile_folder(l, dir)
        && let Some(k) = src.link(dir, true, limit, g)
        && !k.unread()
    {
        return if k.follow { src.list_link(dir, limit, g) } else { Ok(Vec::new()) };
    }
    src.list(dir, limit, g)
}

/// After a failed listing: is it the disk that went away? "Not found" too may be the disk: each
/// listing opens the root by its path again, and Windows answers that once the volume is gone.
pub fn gone(src: &dyn Source, f: Fail, g: &Guard) -> Option<Halt> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    match f {
        Fail::HelperGone => Some(Halt::HelperGone),
        Fail::HelperStuck => Some(Halt::HelperStuck),
        Fail::Os(c) if disk_gone_code(c) || matches!(c, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => match src.root_answers(g) {
            Answer::Same => None,
            Answer::Gone(e) => Some(Halt::SourceGone(e)),
            Answer::Other => Some(Halt::SourceGone(c)),
        },
        _ => None,
    }
}

/// The layout of a source picked as `kind`: a folder that is a profile (it holds NTUSER.DAT) or
/// holds `Users\<name>` profiles walks as a profile or a volume would.
pub fn layout(src: &dyn Source, picked: crate::state::SourceKind, limit: Duration, g: &Guard) -> Result<Layout, (Fail, Option<Halt>)> {
    use crate::state::SourceKind;
    let root = src.list(&[], limit, g).map_err(|f| (f, gone(src, f, g)))?;
    let names: Vec<Vec<u16>> = root.iter().map(|e| e.name.clone()).collect();
    if picked == SourceKind::Profile || (picked == SourceKind::Folder && tiers::holds_hive(&names)) {
        return Ok(Layout { kind: tiers::Kind::Profile, profiles: vec![Vec::new()], every_user: true });
    }
    let users = root.iter().find(|e| e.is_dir() && !e.is_link() && tiers::users_folder(std::slice::from_ref(&e.name)).is_some());
    let mut profiles = Vec::new();
    if let Some(u) = users {
        match src.list(&u.name, limit, g) {
            Ok(list) => {
                for e in list.iter().filter(|e| e.is_dir() && !e.is_link() && tiers::profile_candidate(&e.name)) {
                    let rel = win::join(&u.name, &e.name);
                    match src.list(&rel, limit, g) {
                        Ok(inner) => {
                            if tiers::holds_hive(&inner.iter().map(|x| x.name.clone()).collect::<Vec<_>>()) {
                                profiles.push(rel);
                            }
                        }
                        // Someone's folder that cannot be listed now is taken as a profile: its
                        // tiers will try, and say what they could not read.
                        Err(f) => {
                            if let Some(h) = gone(src, f, g) {
                                return Err((f, Some(h)));
                            }
                            profiles.push(rel);
                        }
                    }
                }
            }
            Err(f) => {
                if let Some(h) = gone(src, f, g) {
                    return Err((f, Some(h)));
                }
            }
        }
    }
    let kind = if picked == SourceKind::Volume || !profiles.is_empty() { tiers::Kind::Volume } else { tiers::Kind::Folder };
    profiles.sort();
    // A `Users` that could not be listed leaves no profile found: every `Users\<name>` is still
    // ordered as a profile (`every_user`), so their documents come first all the same.
    Ok(Layout { kind, profiles, every_user: true })
}

fn item(tier: u8, kind: Kind, mut rel: Vec<u16>, e: Option<&Entry>) -> Item {
    // A job holds one per walked file: no spare capacity from the path's building.
    rel.shrink_to_fit();
    match e {
        Some(e) => Item { tier, kind, rel, size: if kind == Kind::File || kind == Kind::OnlineOnly || kind == Kind::Efs { e.size } else { 0 }, attrs: e.attrs, ctime: e.ctime, atime: e.atime, mtime: e.mtime },
        None => Item { tier, kind, rel, size: 0, attrs: 0, ctime: 0, atime: 0, mtime: 0 },
    }
}

/// Why a folder could not be listed.
pub fn folder_why(f: Fail) -> (Why, u32) {
    match f {
        Fail::Os(5) => (Why::Denied, 5),
        Fail::Timeout => (Why::Timeout, f.code()),
        _ => (Why::FolderUnread, f.code()),
    }
}

/// The lowest tier in a mask.
fn lowest(mask: u8) -> u8 {
    mask.trailing_zeros() as u8
}

/// Walk tier `tier` from the folder `from` ("" for the root). `cache` keeps the listings of
/// folders several tiers go through (the root, Users, the profiles, AppData's way to the mail
/// stores), so a failing disk lists them once. `stop` is asked between listings.
#[allow(clippy::too_many_arguments)]
pub fn walk(src: &dyn Source, l: &Layout, tier: u8, from: &[u16], limit: Duration, g: &Guard, cache: &mut HashMap<Vec<u16>, Vec<Entry>>, stop: &dyn Fn() -> bool) -> Result<Found, Halt> {
    let mut out = Found { items: Vec::new(), first: Vec::new(), targets: Vec::new() };
    // Each folder on the stack with its place in `up`, the folders it is in as
    // (file id, which volume: 0 the source's, then one number per link followed, whose target
    // may be another volume of the disk, its parent's place). A folder with the id of one it is
    // in, on the same volume, leads back up (a damaged index): it is refused, never listed.
    // The path's length (`rel_ok`) caps the rest, ids or not.
    let mut up: Vec<(u64, u32, usize)> = vec![(0, 0, usize::MAX)];
    let mut volumes = 0u32;
    let looped = |up: &[(u64, u32, usize)], at: usize, id: u64, vol: u32| {
        let mut i = at;
        while id != 0 && i != usize::MAX {
            if up[i].0 == id && up[i].1 == vol {
                return true;
            }
            i = up[i].2;
        }
        false
    };
    let mut stack: Vec<(Vec<u16>, usize)> = vec![(from.to_vec(), 0)];
    while let Some((dir, at)) = stack.pop() {
        if stop() {
            return Err(Halt::Stop);
        }
        let listing = match cache.get(&dir) {
            Some(l) => l.clone(),
            None => match list_dir(src, l, &dir, limit, g) {
                Ok(list) => {
                    if matches!(tiers::classify(l, &dir, true), Class::Descend(_)) && cache.len() < 4096 {
                        cache.insert(dir.clone(), list.clone());
                    }
                    list
                }
                Err(f) => {
                    if let Some(h) = gone(src, f, g) {
                        return Err(h);
                    }
                    out.push(item(tier, Kind::Folder, dir.clone(), None), Some(folder_why(f)), None);
                    continue;
                }
            },
        };
        for e in &listing {
            let rel = win::join(&dir, &e.name);
            let class = tiers::classify(l, &rel, e.is_dir());
            if e.is_link() {
                // Never followed, except a profile's own folder redirected elsewhere on this disk
                // (copied from there); one that lands inside the source says nothing (what it
                // points at is copied at its own place); any other is listed, once, in the first
                // tier that reaches it.
                let (in_tier, first) = match class {
                    Class::Take(t) => (t == tier, t == tier),
                    Class::Descend(mask) => (mask & tiers::bit(tier) != 0, lowest(mask) == tier),
                    Class::Cache | Class::Out => (false, false),
                };
                if !in_tier {
                    continue;
                }
                if !rel_ok(&rel) {
                    if first {
                        out.take(item(tier, Kind::Link, rel, Some(e)), None, None);
                    }
                    continue;
                }
                let k = src.link(&rel, e.is_dir() && profile_folder(l, &rel), limit, g).unwrap_or(crate::source::Link { target: Vec::new(), inside: false, follow: false });
                if k.follow {
                    volumes += 1;
                    up.push((0, volumes, at));
                    stack.push((rel, up.len() - 1));
                } else if !k.inside && first {
                    out.take(item(tier, Kind::Link, rel, Some(e)), None, Some(k.target));
                }
                continue;
            }
            if e.is_dir() {
                let here = match class {
                    Class::Take(t) => t == tier,
                    Class::Descend(mask) => mask & tiers::bit(tier) != 0,
                    Class::Cache => {
                        if tier == 4 {
                            out.take(item(tier, Kind::Cache, rel.clone(), Some(e)), Some((Why::Cache, 0)), None);
                        }
                        false
                    }
                    Class::Out => false,
                };
                if !here {
                    continue;
                }
                if e.recall_on_open() {
                    // Listing it could make the cloud fill it in (a write to the source): said once,
                    // in the first tier that reaches it.
                    let first = match class {
                        Class::Descend(mask) => lowest(mask) == tier,
                        _ => true,
                    };
                    if first {
                        out.take(item(tier, Kind::OnlineFolder, rel, Some(e)), Some((Why::Online, 0)), None);
                    }
                    continue;
                }
                let vol = up[at].1;
                if !rel_ok(&rel) {
                    out.take(item(tier, Kind::Folder, rel, Some(e)), None, None);
                } else if looped(&up, at, e.file_id, vol) {
                    out.push(item(tier, Kind::Folder, rel, Some(e)), Some((Why::FolderUnread, LOOP)), None);
                } else {
                    up.push((e.file_id, vol, at));
                    stack.push((rel, up.len() - 1));
                }
            } else if class == Class::Take(tier) {
                let (kind, first) = if e.online_only() {
                    (Kind::OnlineOnly, Some((Why::Online, 0)))
                } else if e.encrypted() {
                    (Kind::Efs, Some((Why::Efs, 0)))
                } else {
                    (Kind::File, None)
                };
                out.take(item(tier, kind, rel, Some(e)), first, None);
            }
        }
    }
    Ok(out)
}

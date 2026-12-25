//! A rescue job as the engine and the window share it: the walked items (files, and the folders
//! that matter to the report), what became of each, and the counts the window shows. The
//! engine's threads write it under one lock; the window reads counts from it on its clock. Counts
//! are kept as outcomes change, so a read is O(1) whatever the size of the job.

use crate::health::Stats;
use std::sync::{Arc, Mutex, MutexGuard};

/// An absolute range inside a file: (offset, length).
pub type Range = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A file to copy.
    File,
    /// A file whose bytes are in OneDrive (or another cloud), not on this disk.
    OnlineOnly,
    /// A file encrypted with Windows EFS.
    Efs,
    /// A cache folder, skipped on purpose.
    Cache,
    /// A cloud folder whose listing is not on this disk.
    OnlineFolder,
    /// A folder the first pass could not list (the second tries again).
    Folder,
    /// A junction, symlink or mount point that lands outside the source: not followed, listed
    /// with where it points.
    Link,
}

impl Kind {
    pub fn letter(self) -> char {
        match self {
            Kind::File => 'f',
            Kind::OnlineOnly => 'o',
            Kind::Efs => 'e',
            Kind::Cache => 'c',
            Kind::OnlineFolder => 'r',
            Kind::Folder => 'd',
            Kind::Link => 'l',
        }
    }

    pub fn from_letter(c: char) -> Option<Kind> {
        [Kind::File, Kind::OnlineOnly, Kind::Efs, Kind::Cache, Kind::OnlineFolder, Kind::Folder, Kind::Link].into_iter().find(|k| k.letter() == c)
    }

    /// A file the user would count (copied or not), as opposed to a folder.
    pub fn is_file(self) -> bool {
        matches!(self, Kind::File | Kind::OnlineOnly | Kind::Efs)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub tier: u8,
    pub kind: Kind,
    pub rel: Vec<u16>,
    pub size: u64,
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
}

/// Why something was not copied (or not yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The disk could not read it.
    Unreadable,
    /// Reads did not answer in time.
    Timeout,
    /// It read slower than 256 KiB/s (pass 1 only).
    Slow,
    /// Opening it did not answer in time.
    OpenHung,
    /// Not there any more (gone from the disk between the walk and the copy).
    Gone,
    /// It kept changing while it was read.
    Changed,
    /// Over 4 GB, for a FAT32 destination.
    TooBig,
    /// The destination's file system refused its name.
    NameRefused,
    /// The destination refused the file (another error).
    DestRefused,
    /// The read back from the destination did not match twice.
    DestBad,
    /// A folder that could not be listed: its contents are unknown.
    FolderUnread,
    /// In OneDrive only.
    Online,
    /// Encrypted with EFS.
    Efs,
    /// Skipped on purpose: a cache.
    Cache,
    /// Access denied.
    Denied,
}

impl Why {
    pub const ALL: [Why; 15] = [Why::Unreadable, Why::Timeout, Why::Slow, Why::OpenHung, Why::Gone, Why::Changed, Why::TooBig, Why::NameRefused, Why::DestRefused, Why::DestBad, Why::FolderUnread, Why::Online, Why::Efs, Why::Cache, Why::Denied];

    pub fn word(self) -> &'static str {
        match self {
            Why::Unreadable => "unreadable",
            Why::Timeout => "timeout",
            Why::Slow => "slow",
            Why::OpenHung => "openhung",
            Why::Gone => "gone",
            Why::Changed => "changed",
            Why::TooBig => "toobig",
            Why::NameRefused => "name",
            Why::DestRefused => "destrefused",
            Why::DestBad => "destbad",
            Why::FolderUnread => "folder",
            Why::Online => "online",
            Why::Efs => "efs",
            Why::Cache => "cache",
            Why::Denied => "denied",
        }
    }

    pub fn from_word(s: &str) -> Option<Why> {
        Why::ALL.into_iter().find(|w| w.word() == s)
    }

    /// In the window's and the technician's words.
    pub fn text(self) -> &'static str {
        match self {
            Why::Unreadable => "the disk could not read it",
            Why::Timeout => "the disk did not answer in time",
            Why::Slow => "read too slowly",
            Why::OpenHung => "open hung",
            Why::Gone => "not there any more",
            Why::Changed => "it kept changing while it was read",
            Why::TooBig => "too big for the destination",
            Why::NameRefused => "the destination refused its name",
            Why::DestRefused => "the destination refused it",
            Why::DestBad => "the destination did not store it correctly",
            Why::FolderUnread => "folder could not be read: what was in it is unknown",
            Why::Online => "in OneDrive, not on this disk",
            Why::Efs => "encrypted with Windows EFS: not copied in v1",
            Why::Cache => "skipped on purpose (cache)",
            Why::Denied => "access denied",
        }
    }
}

/// A file complete in length, not in content: in `_partly-recovered`, at `name`, with the
/// ranges that were zero-filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partly {
    pub bad: Vec<Range>,
    pub skipped: Vec<Range>,
    pub name: Vec<u16>,
}

/// What became of an item. Kept small (24 bytes, the rare variants boxed): a job holds one per
/// walked file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Copied and verified. `name`: the path it got when that is not its own (a numbered name).
    Done { name: Option<Box<[u16]>> },
    /// Complete in length, not in content.
    Partly(Box<Partly>),
    /// Left for pass 2, with `have` bytes verified in its part.
    Deferred { have: u64, why: Why, code: u32 },
    /// Not copied (in which pass).
    Not { why: Why, code: u32, pass: u8 },
    /// A folder pass 2 could list after all.
    Listed,
    /// A link not followed, and where it points (empty: that could not be read).
    Link(Box<[u16]>),
}

impl Outcome {
    /// A final answer: nothing more will happen to it.
    pub fn is_final(&self) -> bool {
        !matches!(self, Outcome::Deferred { .. })
    }
}

/// Something about a copy that is not a failure, for the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// In place and verified, but its times and attributes could not be set.
    TimesNotSet,
    /// In place and verified, but its sidecar (`.vrsums`) could not be removed.
    SidecarLeft,
}

/// Per tier, what the window counts (files the user would count; folders apart).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TierCount {
    pub tier: u8,
    pub walked: bool,
    pub files: u64,
    pub bytes: u64,
    pub done: u64,
    pub partly: u64,
    pub deferred: u64,
    pub not: u64,
    /// Folders that could not be read (after pass 2), cache folders skipped.
    pub folders_unread: u64,
    /// Folders that could not be listed in pass 1 and wait for pass 2.
    pub folders_waiting: u64,
    pub caches: u64,
    /// Links to places outside the source, not followed.
    pub links: u64,
}

impl TierCount {
    /// Every walked file has a final answer, and no folder waits to be listed.
    pub fn finished(&self) -> bool {
        self.walked && self.done + self.partly + self.not == self.files && self.folders_waiting == 0
    }
}

/// The job's shared state.
#[derive(Default)]
pub struct Model {
    pub items: Vec<Item>,
    pub out: Vec<Option<Outcome>>,
    pub tiers: Vec<TierCount>,
    /// 1 or 2 (0 before reading starts).
    pub pass: u8,
    /// The tier being walked or read now.
    pub tier: u8,
    pub walking: bool,
    /// The file being read now, and how far.
    pub current: Option<(u32, u64)>,
    /// Bytes read from the source and written so far (this session).
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub stats: Stats,
    /// Done, partly, deferred and not copied over every tier.
    pub done: u64,
    pub partly: u64,
    pub deferred: u64,
    pub not: u64,
    pub files: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    /// Copies with a note (times not set, a sidecar left behind).
    pub notes: Vec<(u32, Note)>,
}

impl Model {
    pub fn new(tiers: &[u8]) -> Model {
        Model { tiers: tiers.iter().map(|&t| TierCount { tier: t, ..TierCount::default() }).collect(), ..Model::default() }
    }

    fn tier_mut(&mut self, t: u8) -> Option<&mut TierCount> {
        self.tiers.iter_mut().find(|c| c.tier == t)
    }

    pub fn tier(&self, t: u8) -> Option<&TierCount> {
        self.tiers.iter().find(|c| c.tier == t)
    }

    /// What the job never saw into, over all tiers: (folders that could not be read, those that
    /// still wait for pass 2 included, links not followed). Neither is a file, so `not` does not
    /// count them; with either, "all saved" would say more than is known.
    ///
    /// A folder several tiers pass through (Users, a profile, AppData's way to the mail stores)
    /// has an item in each of them, so that each tier tries it again and none of them says "all
    /// saved"; here it is the one folder it is.
    pub fn unseen(&self) -> (u64, u64) {
        let mut seen = std::collections::HashSet::new();
        let folders = self.items.iter().zip(&self.out).filter(|(it, o)| !it.kind.is_file() && matches!(o, Some(Outcome::Not { why, .. } | Outcome::Deferred { why, .. }) if *why != Why::Cache) && seen.insert(&it.rel)).count() as u64;
        (folders, self.tiers.iter().map(|t| t.links).sum())
    }

    /// Items walked; their ids are their places in `items`.
    pub fn add(&mut self, items: Vec<Item>) -> std::ops::Range<u32> {
        let first = self.items.len() as u32;
        for it in &items {
            let file = it.kind.is_file();
            let (size, tier) = (it.size, it.tier);
            if let Some(c) = self.tier_mut(tier)
                && file {
                    c.files += 1;
                    c.bytes += size;
                }
            if file {
                self.files += 1;
                self.bytes_total += size;
            }
        }
        self.out.resize(self.out.len() + items.len(), None);
        self.items.extend(items);
        first..self.items.len() as u32
    }

    pub fn mark_walked(&mut self, t: u8) {
        if let Some(c) = self.tier_mut(t) {
            c.walked = true;
        }
    }

    /// What became of item `id` (replacing what was said before; counts follow).
    pub fn set(&mut self, id: u32, o: Outcome) {
        self.set_sized(id, o, None);
    }

    pub(crate) fn set_sized(&mut self, id: u32, o: Outcome, length: Option<u64>) {
        let i = id as usize;
        if i >= self.items.len() {
            return;
        }
        let (tier, kind, size) = (self.items[i].tier, self.items[i].kind, self.items[i].size);
        if let Some(old) = self.out[i].take() {
            self.count(tier, kind, size, &old, -1);
        }
        if let Some(len) = length && kind == Kind::File && matches!(o, Outcome::Done { .. } | Outcome::Partly(_)) {
            self.items[i].size = len;
            self.bytes_total = self.bytes_total - size + len;
            if let Some(c) = self.tier_mut(tier) {
                c.bytes = c.bytes - size + len;
            }
        }
        self.count(tier, kind, self.items[i].size, &o, 1);
        self.out[i] = Some(o);
    }

    fn count(&mut self, tier: u8, kind: Kind, size: u64, o: &Outcome, d: i64) {
        let add = |v: &mut u64| *v = (*v as i64 + d).max(0) as u64;
        let file = kind.is_file();
        let c = self.tiers.iter_mut().find(|c| c.tier == tier);
        match o {
            Outcome::Done { .. } if file => {
                add(&mut self.done);
                self.bytes_done = (self.bytes_done as i64 + d * size as i64).max(0) as u64;
                if let Some(c) = c {
                    add(&mut c.done);
                }
            }
            Outcome::Partly(_) if file => {
                add(&mut self.partly);
                if let Some(c) = c {
                    add(&mut c.partly);
                }
            }
            Outcome::Deferred { .. } if file => {
                add(&mut self.deferred);
                if let Some(c) = c {
                    add(&mut c.deferred);
                }
            }
            Outcome::Deferred { .. } => {
                if let Some(c) = c {
                    add(&mut c.folders_waiting);
                }
            }
            Outcome::Not { .. } if file => {
                add(&mut self.not);
                if let Some(c) = c {
                    add(&mut c.not);
                }
            }
            Outcome::Not { why: Why::Cache, .. } => {
                if let Some(c) = c {
                    add(&mut c.caches);
                }
            }
            Outcome::Not { .. } => {
                if let Some(c) = c {
                    add(&mut c.folders_unread);
                }
            }
            Outcome::Link(_) => {
                if let Some(c) = c {
                    add(&mut c.links);
                }
            }
            _ => {}
        }
    }

    /// Ids of `tier`'s items in copy order (their ids: a tier's items are added sorted).
    pub fn ids_of(&self, tier: u8) -> Vec<u32> {
        self.items.iter().enumerate().filter(|(_, it)| it.tier == tier).map(|(i, _)| i as u32).collect()
    }
}

/// What `Model::unseen` counted, for people: empty when both are 0, else one sentence, said
/// the same by the window's end toast and the command line's summaries.
pub fn unseen_text(folders: u64, links: u64) -> String {
    let n = |v: u64, one: &str, many: &str| format!("{} {}", crate::fmt::count(v), if v == 1 { one } else { many });
    match (folders, links) {
        (0, 0) => String::new(),
        (f, 0) => format!("{} could not be read, so there may be more files.", n(f, "folder", "folders")),
        (0, l) => format!("{} to other places {} not followed.", n(l, "link", "links"), if l == 1 { "was" } else { "were" }),
        (f, l) => format!("{} could not be read, so there may be more files, and {} to other places {} not followed.", n(f, "folder", "folders"), n(l, "link", "links"), if l == 1 { "was" } else { "were" }),
    }
}

/// The model behind its lock (a lock poisoned by a panic elsewhere is still read).
#[derive(Clone, Default)]
pub struct Shared(pub Arc<Mutex<Model>>);

impl Shared {
    pub fn new(m: Model) -> Shared {
        Shared(Arc::new(Mutex::new(m)))
    }

    pub fn lock(&self) -> MutexGuard<'_, Model> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Adjacent and overlapping ranges joined, in order.
pub fn coalesce(mut v: Vec<Range>) -> Vec<Range> {
    v.sort_unstable();
    let mut out: Vec<Range> = Vec::with_capacity(v.len());
    for (o, l) in v {
        match out.last_mut() {
            Some(last) if last.0 + last.1 >= o => last.1 = (o + l).max(last.0 + last.1) - last.0,
            _ => out.push((o, l)),
        }
    }
    out
}

/// Smallest first, then the raw name (UTF-16 units in order: a total order, the same as
/// `CompareStringOrdinal` without case folding). Items that will not be read (online-only, EFS,
/// folders) come before the files, so they are answered at once.
pub fn sort_items(items: &mut [Item]) {
    items.sort_by(|a, b| (a.kind == Kind::File, a.size, &a.rel).cmp(&(b.kind == Kind::File, b.size, &b.rel)));
}

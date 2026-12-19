//! What matters first, as a pure function of a path: which tier a file or folder
//! belongs to, given the source's layout (a plain folder, a profile, or a volume or folder that
//! holds `Users\<name>` profiles).
//!
//! - Tier 1: each profile's Desktop, Documents and Pictures, and under every `OneDrive*` folder
//!   its Desktop/Skrivebord, Documents/Dokumenter, Pictures/Bilder. On a volume every
//!   `Users\<name>` but Windows' own templates and Public is a profile here, NTUSER.DAT or not.
//! - Tier 2: the rest of each profile's top-level folders, `Users\Public`, and the mail and
//!   notes stores (Outlook's .pst/.ost, Thunderbird's profiles, Sticky Notes).
//! - Tier 3 (a volume): everything outside `\Users`, `\Windows`, the program folders and the
//!   system's own (recycle bin, restore points, recovery, the page and hibernation files).
//! - Tier 4: the rest of each profile (AppData and the files at its root) minus caches, which are
//!   listed as skipped on purpose.
//! - A plain folder is one tier, `TIER_ALL`.
//!
//! Names compare without case for ASCII letters (the folder names here are all ASCII); a name
//! with other letters must match exactly.

use serde::{Deserialize, Serialize};

pub const TIER_ALL: u8 = 0;

/// The tiers in the order they are copied.
pub fn order(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::Folder => &[TIER_ALL],
        Kind::Profile => &[1, 2, 4],
        Kind::Volume => &[1, 2, 3, 4],
    }
}

/// A tier in the window's words.
pub fn tier_name(t: u8) -> &'static str {
    match t {
        1 => "Documents, pictures, desktop",
        2 => "Other folders, mail and notes",
        3 => "The rest of the disk",
        4 => "Program settings (AppData)",
        _ => "Everything in the folder",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// Any folder: one tier, smallest files first.
    Folder,
    /// A profile (it holds NTUSER.DAT).
    Profile,
    /// A volume, or a folder that holds `Users\<name>` profiles.
    Volume,
}

/// The source's shape, decided once at the start of a job (and kept with it, so a resume walks
/// the same tiers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    pub kind: Kind,
    /// The profiles' folders below the root (raw UTF-16 units; "" for a profile source).
    pub profiles: Vec<Vec<u16>>,
    /// Every `Users\<name>` but Windows' templates and Public is ordered as a profile, listed
    /// at the start or not (a job made from this version on). A job saved before (no such field)
    /// keeps the order its walks were made by: a folder there not taken for a profile is copied
    /// whole in tier 2, so a resume copies nothing twice and leaves nothing out.
    #[serde(default)]
    pub every_user: bool,
}

/// What a walk does with a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// It belongs to this tier (a folder: walked in this tier).
    Take(u8),
    /// A folder that holds parts of these tiers (a bit per tier): walked in those, not taken.
    Descend(u8),
    /// A cache folder (tier 4): skipped on purpose, listed in the report.
    Cache,
    /// Not copied, not listed (Windows, program folders, page files, another profile's template).
    Out,
}

pub fn bit(t: u8) -> u8 {
    1 << t
}

const T124: u8 = (1 << 1) | (1 << 2) | (1 << 4);

fn eq(a: &[u16], b: &str) -> bool {
    let b = b.as_bytes();
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| x < 128 && (x as u8).eq_ignore_ascii_case(&y))
}

fn eq_any(a: &[u16], names: &[&str]) -> bool {
    names.iter().any(|n| eq(a, n))
}

fn starts(a: &[u16], prefix: &str) -> bool {
    a.len() >= prefix.len() && eq(&a[..prefix.len()], prefix)
}

fn ends(a: &[u16], suffix: &str) -> bool {
    a.len() >= suffix.len() && eq(&a[a.len() - suffix.len()..], suffix)
}

/// The components of a relative path.
pub fn parts(rel: &[u16]) -> Vec<&[u16]> {
    if rel.is_empty() { Vec::new() } else { rel.split(|&c| c == crate::win::BACKSLASH).collect() }
}

/// `a` starts with the components `b` (without case).
fn under(a: &[&[u16]], b: &[&[u16]]) -> bool {
    a.len() >= b.len() && a.iter().zip(b).all(|(x, y)| x.len() == y.len() && eq_units(x, y))
}

fn eq_units(a: &[u16], b: &[u16]) -> bool {
    a.iter().zip(b).all(|(&x, &y)| x == y || (x < 128 && y < 128 && (x as u8).eq_ignore_ascii_case(&(y as u8))))
}

const TIER1: [&str; 3] = ["Desktop", "Documents", "Pictures"];
const ONEDRIVE1: [&str; 6] = ["Desktop", "Skrivebord", "Documents", "Dokumenter", "Pictures", "Bilder"];
/// Folders named so are caches wherever they are in AppData (hardcoded).
pub const CACHES: [&str; 9] = ["Cache", "Code Cache", "GPUCache", "ShaderCache", "GrShaderCache", "DawnCache", "INetCache", "CrashDumps", "D3DSCache"];
/// A volume's folders that are never copied.
pub const SYSTEM_FOLDERS: [&str; 8] = ["Windows", "Program Files", "Program Files (x86)", "$Recycle.Bin", "System Volume Information", "Recovery", "$WinREAgent", "Users"];
const SYSTEM_FILES: [&str; 3] = ["pagefile.sys", "hiberfil.sys", "swapfile.sys"];
/// `Users\<name>` folders that are Windows' own templates, never copied.
const TEMPLATES: [&str; 3] = ["Default", "Default User", "All Users"];
/// `Users\<name>` folders that are not a person's profile.
pub const NOT_PROFILES: [&str; 4] = ["Default", "Default User", "All Users", "Public"];

/// The tier of `rel` (a file, or a folder when `dir`).
pub fn classify(l: &Layout, rel: &[u16], dir: bool) -> Class {
    let c = parts(rel);
    match l.kind {
        Kind::Folder => Class::Take(TIER_ALL),
        Kind::Profile => profile(&c, dir),
        Kind::Volume => {
            if c.is_empty() {
                return Class::Descend(T124 | bit(3));
            }
            for p in &l.profiles {
                let pc = parts(p);
                if under(&c, &pc) {
                    return profile(&c[pc.len()..], dir);
                }
                if dir && under(&pc, &c) {
                    // "Users" itself: profiles below it, and Public.
                    return Class::Descend(T124);
                }
            }
            if eq(c[0], "Users") {
                if c.len() == 1 {
                    return if !dir {
                        Class::Out
                    } else if l.every_user {
                        Class::Descend(T124)
                    } else {
                        Class::Descend(bit(2))
                    };
                }
                // A person's folder here, whether or not it was taken for a profile at the start
                // (no NTUSER.DAT in it, user folders moved to a data disk, a renamed old profile,
                // or `Users` could not be listed then): its documents first, its caches left out.
                if l.every_user && profile_candidate(c[1]) {
                    return if c.len() == 2 && !dir { Class::Out } else { profile(&c[2..], dir) };
                }
                // Public, and (a job saved before `every_user`) any folder here that was not
                // taken for a profile at the start: copied whole, never dropped unsaid. Only
                // Windows' own templates are left out, and the files right in `Users`.
                return if (dir || c.len() > 2) && !eq_any(c[1], &TEMPLATES) { Class::Take(2) } else { Class::Out };
            }
            if eq_any(c[0], &SYSTEM_FOLDERS) {
                return Class::Out;
            }
            if c.len() == 1 && !dir && (eq_any(c[0], &SYSTEM_FILES) || starts(c[0], "DumpStack.log")) {
                return Class::Out;
            }
            Class::Take(3)
        }
    }
}

/// Inside a profile (`c` relative to the profile's folder).
fn profile(c: &[&[u16]], dir: bool) -> Class {
    if c.is_empty() {
        return Class::Descend(T124);
    }
    if c.len() == 1 && !dir {
        return Class::Take(4); // NTUSER.DAT and the other files at the profile's root
    }
    if eq_any(c[0], &TIER1) {
        return Class::Take(1);
    }
    if starts(c[0], "OneDrive") {
        if c.len() == 1 {
            return Class::Descend(bit(1) | bit(2));
        }
        return if eq_any(c[1], &ONEDRIVE1) { Class::Take(1) } else { Class::Take(2) };
    }
    if eq(c[0], "AppData") {
        return appdata(&c[1..], dir);
    }
    Class::Take(2)
}

/// Inside AppData (`c` relative to it).
fn appdata(c: &[&[u16]], dir: bool) -> Class {
    let stores: [&[&str]; 2] = [&["Roaming", "Thunderbird", "Profiles"], &["Local", "Packages", "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe", "LocalState"]];
    let outlook: &[&str] = &["Local", "Microsoft", "Outlook"];
    let is = |c: &[&[u16]], names: &[&str]| c.len() >= names.len() && c.iter().zip(names).all(|(a, b)| eq(a, b));
    for s in stores {
        if is(c, s) {
            return Class::Take(2);
        }
    }
    if dir && (prefix_of(c, stores[0]) || prefix_of(c, stores[1]) || prefix_of(c, outlook)) {
        return Class::Descend(bit(2) | bit(4));
    }
    if !dir && c.len() == outlook.len() + 1 && is(c, outlook) && (ends(c[3], ".pst") || ends(c[3], ".ost")) {
        return Class::Take(2);
    }
    if dir && c.len() == 2 && eq(c[0], "Local") && eq(c[1], "Temp") {
        return Class::Cache;
    }
    if dir && c.last().is_some_and(|n| eq_any(n, &CACHES)) {
        return Class::Cache;
    }
    Class::Take(4)
}

/// `c` is a folder on the way to `names`, or `names` itself (AppData included; a store that is
/// a whole folder is taken before this is asked).
fn prefix_of(c: &[&[u16]], names: &[&str]) -> bool {
    c.len() <= names.len() && c.iter().zip(names).all(|(a, b)| eq(a, b))
}

/// The walk of tier `t` goes into this folder (or takes this file).
pub fn wants(class: Class, t: u8) -> bool {
    match class {
        Class::Take(n) => n == t,
        Class::Descend(mask) => mask & bit(t) != 0,
        _ => false,
    }
}

/// A folder `Users\<name>` that can be a person's profile.
pub fn profile_candidate(name: &[u16]) -> bool {
    !eq_any(name, &NOT_PROFILES)
}

/// The listing holds NTUSER.DAT.
pub fn holds_hive(names: &[Vec<u16>]) -> bool {
    names.iter().any(|n| eq(n, "NTUSER.DAT"))
}

/// The folder `Users` in a listing (its name as on disk).
pub fn users_folder(names: &[Vec<u16>]) -> Option<Vec<u16>> {
    names.iter().find(|n| eq(n, "Users")).cloned()
}

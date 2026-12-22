//! The "not copied" report: one self-contained HTML page (inline CSS, no script,
//! nothing loaded from anywhere, `@media print` for A4, readable in greyscale), in English. It
//! reads everything: no cap on any list. Names are cleaned of control, bidi and invisible
//! characters and HTML-escaped; every word comes from `report_text`.

use crate::health::Minute;
use crate::job::{Kind, Model, Outcome, Range, TierCount, Why};
use crate::report_text as rt;
use crate::state::Meta;
use crate::win;

/// Why a row is in the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowWhy {
    Not(Why),
    Partly,
    /// The job is still running or was stopped before it got there.
    NotYet,
    /// A link out of the source, not followed (`Row::target` says where it points).
    Link,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub rel: Vec<u16>,
    pub size: u64,
    pub folder: bool,
    pub why: RowWhy,
    pub code: u32,
    pub bad: Vec<Range>,
    pub skipped: Vec<Range>,
    pub pass: u8,
    /// A link's target (empty: it could not be read).
    pub target: Option<Box<[u16]>>,
}

/// Everything the report says, taken from the job in one go (the window's lock is held only
/// for this, never for the writing).
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub version: String,
    pub job: String,
    pub source: String,
    pub disk_model: String,
    pub disk_serial: String,
    pub volume_label: String,
    pub dest: String,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub running: bool,
    /// The job is unfinished (`running`) and nothing is copying it now: a command-line run that
    /// ended at its time limit, by stop or on a pause. It waits to be resumed.
    pub waiting: bool,
    pub stopped: bool,
    pub customer: String,
    pub tech: String,
    pub files: u64,
    pub done: u64,
    pub partly: u64,
    pub online: u64,
    pub tiers: Vec<TierCount>,
    /// Per tier, the folders that could not be read (not listed, access denied, in
    /// OneDrive only, still left for pass 2): what is in them is unknown, so that tier is never
    /// "all saved".
    pub folders_unread: std::collections::BTreeMap<u8, u64>,
    /// How many folders that is: one several tiers pass through (Users, a profile) is in each of
    /// their counts, and is one folder.
    pub folders_unread_all: u64,
    pub rows: Vec<Row>,
    pub caches: Vec<Vec<u16>>,
    /// Copies with a note (times not set, a sidecar left).
    pub notes: Vec<(Vec<u16>, crate::job::Note)>,
    pub minutes: Vec<Minute>,
    pub totals: (u64, u64, u64, u64),
    pub last_access: Option<u32>,
    /// The note before Start said program settings go too.
    pub settings: bool,
}

/// The report's facts from the job's model and meta.
pub fn facts(m: &Model, meta: &Meta, running: bool) -> Facts {
    let mut rows = Vec::new();
    let mut caches = Vec::new();
    let mut online = 0;
    let mut folders_unread = std::collections::BTreeMap::new();
    let mut unread_seen = std::collections::HashSet::new();
    for (it, o) in m.items.iter().zip(&m.out) {
        let folder = !it.kind.is_file();
        // A folder whose listing never came (whatever the reason, and while it waits for
        // pass 2): its files were never counted. Caches are skipped on purpose; links are said
        // on their own.
        if folder && !matches!(it.kind, Kind::Cache | Kind::Link) && !matches!(o, Some(Outcome::Listed) | Some(Outcome::Done { .. })) {
            *folders_unread.entry(it.tier).or_insert(0u64) += 1;
            // Each tier that passes through it counts it; the headline and the table name it once.
            if !unread_seen.insert(&it.rel) {
                continue;
            }
        }
        let row = |why: RowWhy, code: u32, bad: Vec<Range>, skipped: Vec<Range>, pass: u8| Row { rel: it.rel.clone(), size: it.size, folder, why, code, bad, skipped, pass, target: None };
        match o {
            Some(Outcome::Done { .. }) | Some(Outcome::Listed) => {}
            Some(Outcome::Link(t)) => rows.push(Row { target: Some(t.clone()), ..row(RowWhy::Link, 0, vec![], vec![], 1) }),
            Some(Outcome::Not { why: Why::Cache, .. }) => caches.push(it.rel.clone()),
            Some(Outcome::Not { why, code, pass }) => {
                if *why == Why::Online && it.kind == Kind::OnlineOnly {
                    online += 1;
                }
                rows.push(row(RowWhy::Not(*why), *code, vec![], vec![], *pass));
            }
            Some(Outcome::Partly(p)) => rows.push(row(RowWhy::Partly, 0, p.bad.clone(), p.skipped.clone(), 2)),
            Some(Outcome::Deferred { why, code, .. }) if !running && folder => rows.push(row(RowWhy::Not(if *why == Why::Denied { Why::Denied } else { Why::FolderUnread }), *code, vec![], vec![], 1)),
            Some(Outcome::Deferred { code, .. }) => rows.push(row(RowWhy::NotYet, *code, vec![], vec![], 1)),
            None if it.kind == Kind::File || folder => rows.push(row(RowWhy::NotYet, 0, vec![], vec![], 0)),
            None => rows.push(row(RowWhy::NotYet, 0, vec![], vec![], 0)),
        }
    }
    Facts {
        version: crate::VERSION.into(),
        job: meta.id.clone(),
        source: meta.source.label.clone(),
        disk_model: meta.source.disk_model.clone(),
        disk_serial: meta.source.disk_serial.clone(),
        volume_label: meta.source.volume_label.clone(),
        dest: meta.dest.display.clone(),
        started_ms: meta.created_ms,
        ended_ms: meta.ended_ms,
        running,
        waiting: false,
        stopped: meta.status == crate::state::Status::Stopped,
        customer: String::new(),
        tech: String::new(),
        files: m.files,
        done: m.done,
        partly: m.partly,
        online,
        tiers: m.tiers.clone(),
        folders_unread,
        folders_unread_all: unread_seen.len() as u64,
        rows,
        caches,
        notes: m.notes.iter().filter_map(|(id, n)| m.items.get(*id as usize).map(|it| (it.rel.clone(), *n))).collect(),
        minutes: m.stats.minutes.clone(),
        totals: (m.stats.total_reads, m.stats.total_slow, m.stats.total_timeouts, m.stats.total_errors),
        last_access: last_access_setting(),
        settings: meta.settings,
    }
}

/// `NtfsDisableLastAccessUpdate` (HKLM, readable unelevated).
pub fn last_access_setting() -> Option<u32> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
    let key = win::z(&win::w(r"SYSTEM\CurrentControlSet\Control\FileSystem"));
    let val = win::z(&win::w("NtfsDisableLastAccessUpdate"));
    let mut data = 0u32;
    let mut size = 4u32;
    // SAFETY: a DWORD and its size.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), val.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut data as *mut u32).cast(), &mut size) };
    (r == 0).then_some(data)
}

/// Updates are on when the low bit is clear (0, 2, 0x80000000, 0x80000002).
pub fn last_access_on(v: u32) -> bool {
    v & 1 == 0
}

// ---------- words ----------

/// `{0}`… replaced by the arguments; a placeholder without its argument stays as it is.
pub fn fill(tpl: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut chars = tpl.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{'
            && let Some(&d) = chars.peek()
            && let Some(i) = d.to_digit(10)
        {
            let mut look = chars.clone();
            look.next();
            if look.peek() == Some(&'}')
                && let Some(a) = args.get(i as usize)
            {
                chars.next();
                chars.next();
                out.push_str(a);
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// A whole number: "48,120".
pub fn int(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// "98.9%" (rounded down: never 100% until every file is saved).
pub fn percent(part: u64, whole: u64) -> String {
    let tenths = if whole == 0 { 1000 } else { (part as u128 * 1000 / whole as u128) as u64 };
    if tenths == 1000 { "100%".to_string() } else { format!("{}.{}%", tenths / 10, tenths % 10) }
}

/// Local date and time: "2026-10-22 14:02".
pub fn stamp(ms: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ticks = 116_444_736_000_000_000u64 + ms * 10_000;
    let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: plain structs filled by the calls.
    let t = unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&ft, &mut utc) == 0 || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
            return "?".into();
        }
        local
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute)
}

/// Text from outside, cleaned and HTML-escaped.
pub fn esc(s: &str) -> String {
    let s = crate::text::clean_max(s, 2000);
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A path for people: its units as text, cleaned and escaped.
fn path_text(rel: &[u16]) -> String {
    esc(&win::lossy(rel))
}

/// A row's reason as the page says it (escaped).
fn reason(r: &Row) -> String {
    match &r.target {
        Some(t) => {
            let to = if t.is_empty() { rt::UNKNOWN.to_string() } else { win::lossy(t) };
            esc(&fill(rt::R_LINK, &[win::lossy(&r.rel), to]))
        }
        None => esc(why_text(r.why, r.folder)),
    }
}

fn why_text(w: RowWhy, folder: bool) -> &'static str {
    match w {
        RowWhy::Partly => rt::R_PARTLY,
        RowWhy::Link => rt::R_LINK,
        RowWhy::NotYet => rt::R_NOT_YET,
        RowWhy::Not(why) => match why {
            Why::Unreadable => rt::R_UNREADABLE,
            Why::Timeout | Why::OpenHung | Why::Slow => rt::R_NO_ANSWER,
            Why::Gone => rt::R_GONE,
            Why::Changed => rt::R_CHANGED,
            Why::TooBig => rt::R_TOO_BIG,
            Why::NameRefused => rt::R_NAME,
            Why::DestRefused => rt::R_DEST,
            Why::DestBad => rt::R_DEST_BAD,
            Why::FolderUnread => rt::R_FOLDER,
            Why::Online if folder => rt::R_ONLINE,
            Why::Online => rt::R_ONLINE,
            Why::Efs => rt::R_EFS,
            Why::Cache => rt::R_CACHE,
            Why::Denied if folder => rt::R_FOLDER,
            Why::Denied => rt::R_DENIED,
        },
    }
}

fn ranges(r: &[Range]) -> String {
    if r.is_empty() {
        return "–".into();
    }
    r.iter().map(|(o, l)| format!("{o:#x}+{l:#x}")).collect::<Vec<_>>().join(", ")
}

const CSS: &str = "
:root{color-scheme:light}
body{font:14px/1.45 'Segoe UI',system-ui,sans-serif;color:#16191d;background:#fff;margin:32px auto;max-width:860px;padding:0 24px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px;border-bottom:1px solid #999;padding-bottom:4px}
h3{font-size:15px;margin:18px 0 6px}
table{border-collapse:collapse;width:100%;margin:6px 0}
th,td{text-align:left;vertical-align:top;padding:3px 8px 3px 0;border-bottom:1px solid #ddd}
th{font-weight:600}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.meta td:first-child{width:140px;color:#555}
.mono{font-family:Consolas,'Cascadia Mono',monospace;font-size:12px;word-break:break-all}
.lead{font-size:17px;font-weight:600;margin:12px 0}
.note{border-left:3px solid #555;padding:4px 10px;margin:10px 0}
details{margin:4px 0}summary{cursor:pointer;font-weight:600}
ul{margin:4px 0 8px 20px;padding:0}li{margin:1px 0}
.foot{margin-top:32px;color:#555;font-size:12px}
@media print{body{margin:0;max-width:none;padding:0}@page{size:A4;margin:16mm}h2{break-after:avoid}tr{break-inside:avoid}}
";

/// The page.
pub fn html(f: &Facts) -> String {
    let mut h = String::with_capacity(16 * 1024 + f.rows.len() * 160);
    h.push_str(&format!("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title><style>{CSS}</style></head><body>\n", esc(rt::TITLE)));
    h.push_str(&format!("<h1>{}</h1>\n", esc(rt::TITLE)));
    if f.running && f.waiting {
        h.push_str(&format!("<p class=\"note\">{}</p>\n", esc(rt::NOT_FINISHED_NOTE)));
    } else if f.running {
        h.push_str(&format!("<p class=\"note\">{}</p>\n", esc(rt::PARTIAL)));
    } else if f.stopped {
        h.push_str(&format!("<p class=\"note\">{}</p>\n", esc(rt::STOPPED_NOTE)));
    }
    // The frame.
    h.push_str("<table class=\"meta\">\n");
    let row = |h: &mut String, k: &str, v: &str| h.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>\n", esc(k), v));
    if !f.customer.trim().is_empty() {
        row(&mut h, rt::CUSTOMER, &esc(&f.customer));
    }
    let mut src = esc(&f.source);
    if !f.disk_model.is_empty() {
        src.push_str(&format!(" · {}", esc(&f.disk_model)));
    }
    row(&mut h, rt::SOURCE, &src);
    row(&mut h, rt::DEST, &format!("<span class=\"mono\">{}</span>", esc(&f.dest)));
    row(&mut h, rt::STARTED, &esc(&stamp(f.started_ms)));
    if !f.running && f.ended_ms > 0 {
        row(&mut h, if f.stopped { rt::STOPPED_AT } else { rt::ENDED }, &esc(&stamp(f.ended_ms)));
    }
    if !f.tech.trim().is_empty() {
        row(&mut h, rt::TECHNICIAN, &esc(&f.tech));
    }
    h.push_str("</table>\n");

    // In plain words.
    h.push_str(&format!("<h2>{}</h2>\n", esc(rt::IN_PLAIN)));
    // A folder that could not be read is never hidden behind "all saved" or a bare 100%.
    let unread = f.folders_unread_all;
    let mut lead = if f.files == 0 && unread > 0 {
        rt::NO_FILES_FOUND.to_string()
    } else if f.files == 0 {
        rt::NO_FILES.to_string()
    } else {
        fill(rt::SAVED_OF, &[int(f.done), int(f.files), percent(f.done, f.files)])
    };
    if unread > 0 {
        lead.push(' ');
        lead.push_str(&if unread == 1 { rt::UNREAD_HEAD_ONE.to_string() } else { fill(rt::UNREAD_HEAD_N, &[int(unread)]) });
    }
    h.push_str(&format!("<p class=\"lead\">{}</p>\n", esc(&lead)));
    h.push_str("<ul>\n");
    for t in &f.tiers {
        let name = rt::tier(t.tier);
        let unread = f.folders_unread.get(&t.tier).copied().unwrap_or(0);
        let mut line = if !t.walked {
            fill(rt::TIER_NONE_WALKED, &[name.into()])
        } else if t.files == 0 {
            // Nothing found is never "all saved": the documents may wait in a later tier.
            fill(rt::TIER_NONE_FOUND, &[name.into()])
        } else if t.done == t.files && t.links == 0 && unread == 0 {
            fill(rt::TIER_ALL, &[name.into()])
        } else {
            fill(rt::TIER_SOME, &[name.into(), int(t.done), int(t.files)])
        };
        if t.not > 0 {
            line.push(' ');
            line.push_str(&if t.not == 1 { rt::NOT_SAVED_ONE.to_string() } else { fill(rt::NOT_SAVED_N, &[int(t.not)]) });
        }
        if unread > 0 {
            line.push(' ');
            line.push_str(&if unread == 1 { rt::FOLDERS_UNREAD_ONE.to_string() } else { fill(rt::FOLDERS_UNREAD_N, &[int(unread)]) });
        }
        if t.links > 0 {
            line.push(' ');
            line.push_str(&if t.links == 1 { rt::LINKS_ONE.to_string() } else { fill(rt::LINKS_N, &[int(t.links)]) });
        }
        h.push_str(&format!("<li>{}</li>\n", esc(&line)));
    }
    h.push_str("</ul>\n");
    // Program settings carry the saved passwords; the copy holds them now. The
    // same fact as the note before Start: a folder that is a profile copies them too.
    if (f.settings && f.done > 0) || f.tiers.iter().any(|t| t.tier == 4 && t.done > 0) {
        h.push_str(&format!("<p>{}</p>\n", esc(rt::CREDENTIALS)));
    }
    if f.partly > 0 {
        let t = if f.partly == 1 { rt::PARTLY_ONE.to_string() } else { fill(rt::PARTLY_N, &[int(f.partly)]) };
        h.push_str(&format!("<p>{}</p>\n", esc(&t)));
    }
    if f.online > 0 {
        let t = if f.online == 1 { rt::ONLINE_ONE.to_string() } else { fill(rt::ONLINE_N, &[int(f.online)]) };
        h.push_str(&format!("<p>{}</p>\n", esc(&t)));
    }
    // What was not copied, by folder.
    h.push_str(&format!("<h3>{}</h3>\n", esc(rt::NOT_COPIED)));
    // Only a whole drive has a rest of the disk; its system folders are in no tier and no row.
    let drive = f.tiers.iter().any(|t| t.tier == 3);
    if drive {
        h.push_str(&format!("<p>{}</p>\n", esc(rt::LEFT_OUT)));
    }
    // A tier not gone through has no rows: its files are not known, so it is named instead.
    let not_through: Vec<&str> = f.tiers.iter().filter(|t| !t.walked).map(|t| rt::tier(t.tier)).collect();
    if !not_through.is_empty() {
        h.push_str(&format!("<p>{}</p>\n", esc(&fill(rt::NOT_THROUGH, &[not_through.join("; ")]))));
    }
    if f.rows.is_empty() {
        if not_through.is_empty() {
            // No tiers at all: it ended before the source's folders were read.
            let finished = !f.running && !f.stopped && !f.tiers.is_empty();
            let all = if drive { rt::NOTHING_ELSE_MISSING } else { rt::NOTHING_MISSING };
            h.push_str(&format!("<p>{}</p>\n", esc(if finished { all } else { rt::NOT_DONE })));
        }
    } else {
        let mut by: std::collections::BTreeMap<Vec<u16>, Vec<&Row>> = std::collections::BTreeMap::new();
        for r in &f.rows {
            by.entry(win::parent(&r.rel).to_vec()).or_default().push(r);
        }
        for (folder, rows) in &by {
            let name = if folder.is_empty() { esc(rt::TOP_FOLDER) } else { path_text(folder) };
            let open = if rows.len() <= 20 { " open" } else { "" };
            // The template holds no markup; its arguments are escaped already.
            h.push_str(&format!("<details{open}><summary>{}</summary><ul>\n", fill(rt::IN_FOLDER, &[name, int(rows.len() as u64)])));
            for r in rows {
                h.push_str(&format!("<li>{} — {}</li>\n", path_text(win::file_name(&r.rel)), reason(r)));
            }
            h.push_str("</ul></details>\n");
        }
    }
    h.push_str(&format!("<h3>{}</h3>\n<ul><li>{}</li>", esc(rt::WHAT_NOW), esc(rt::KEEP_DISK)));
    if f.partly > 0 {
        h.push_str(&format!("<li>{}</li>", esc(rt::PARTLY_ADVICE)));
    }
    h.push_str("</ul>\n");

    // For the technician.
    h.push_str(&format!("<h2>{}</h2>\n", esc(rt::DETAILS)));
    h.push_str(&format!("<details><summary>{}</summary>\n", esc(&fill(rt::FILES_HEAD, &[int(f.rows.len() as u64)]))));
    h.push_str(&format!(
        "<table><tr><th>{}</th><th class=\"n\">{}</th><th>{}</th><th class=\"n\">{}</th><th>{}</th><th>{}</th><th class=\"n\">{}</th></tr>\n",
        esc(rt::COL_FILE),
        esc(rt::COL_SIZE),
        esc(rt::COL_REASON),
        esc(rt::COL_CODE),
        esc(rt::COL_BAD),
        esc(rt::COL_SKIPPED),
        esc(rt::COL_PASS)
    ));
    for r in &f.rows {
        let code = if r.code == 0 { "–".to_string() } else { r.code.to_string() };
        let pass = if r.pass == 0 { "–".to_string() } else { r.pass.to_string() };
        h.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"n\">{}</td></tr>\n",
            path_text(&r.rel),
            if r.folder { "–".into() } else { esc(&crate::fmt::bytes(r.size)) },
            reason(r),
            code,
            ranges(&r.bad),
            ranges(&r.skipped),
            pass
        ));
    }
    h.push_str("</table></details>\n");
    // Read statistics.
    h.push_str(&format!("<h3>{}</h3>\n", esc(rt::STATS_HEAD)));
    let (reads, slow, timeouts, errors) = f.totals;
    if reads == 0 {
        h.push_str(&format!("<p>{}</p>\n", esc(rt::STATS_NONE)));
    } else {
        h.push_str(&format!("<p>{} {}</p>\n", esc(&fill(rt::STATS_TOTAL, &[int(reads), int(slow), int(timeouts), int(errors)])), esc(rt::STATS_SINCE)));
        h.push_str(&format!(
            "<details><summary>{}</summary><table><tr><th class=\"n\">{}</th><th class=\"n\">{}</th><th class=\"n\">{}</th><th class=\"n\">{}</th><th class=\"n\">{}</th><th class=\"n\">{}</th></tr>\n",
            esc(rt::STATS_HEAD),
            esc(rt::COL_MINUTE),
            esc(rt::COL_READS),
            esc(rt::COL_SLOW),
            esc(rt::COL_TIMEOUTS),
            esc(rt::COL_ERRORS),
            esc(rt::COL_MEDIAN)
        ));
        for (i, m) in f.minutes.iter().enumerate() {
            if m.reads == 0 {
                continue;
            }
            let med = m.median().map_or("–".to_string(), |v| format!("{} ms", int(v as u64)));
            h.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>\n", i + 1, int(m.reads as u64), m.slow, m.timeouts, m.errors, med));
        }
        h.push_str("</table></details>\n");
    }
    // Copies with a note.
    if !f.notes.is_empty() {
        h.push_str(&format!("<h3>{}</h3>\n<ul class=\"mono\">\n", esc(&fill(rt::NOTES_HEAD, &[int(f.notes.len() as u64)]))));
        for (rel, n) in &f.notes {
            let t = match n {
                crate::job::Note::TimesNotSet => rt::N_TIMES,
                crate::job::Note::SidecarLeft => rt::N_SIDECAR,
            };
            h.push_str(&format!("<li>{} — {}</li>\n", path_text(rel), esc(t)));
        }
        h.push_str("</ul>\n");
    }
    // The skip list.
    h.push_str(&format!("<h3>{}</h3>\n<p>{}</p>\n", esc(rt::SKIP_HEAD), esc(&fill(rt::SKIP_RULE, &[crate::tiers::CACHES.join(", ")]))));
    if f.caches.is_empty() {
        h.push_str(&format!("<p>{}</p>\n", esc(rt::SKIP_NONE)));
    } else {
        h.push_str(&format!("<details><summary>{}</summary><ul class=\"mono\">\n", esc(&fill(rt::IN_FOLDER, &[rt::SKIP_HEAD.into(), int(f.caches.len() as u64)]))));
        for c in &f.caches {
            h.push_str(&format!("<li>{}</li>\n", path_text(c)));
        }
        h.push_str("</ul></details>\n");
    }
    // The disk and the job.
    h.push_str(&format!("<h3>{}</h3>\n<table class=\"meta\">\n", esc(rt::DISK_HEAD)));
    let unknown = esc(rt::UNKNOWN);
    let or_unknown = |v: &str| if v.trim().is_empty() { unknown.clone() } else { esc(v) };
    row(&mut h, rt::MODEL, &or_unknown(&f.disk_model));
    row(&mut h, rt::SERIAL, &format!("<span class=\"mono\">{}</span>", or_unknown(&f.disk_serial)));
    row(&mut h, rt::VOLUME, &or_unknown(&f.volume_label));
    row(&mut h, rt::JOB, &format!("<span class=\"mono\">{}</span>", esc(&f.job)));
    if !f.running && f.ended_ms > f.started_ms {
        row(&mut h, rt::DURATION, &esc(&crate::fmt::clock(f.ended_ms - f.started_ms)));
    }
    let la = match f.last_access {
        Some(v) if last_access_on(v) => fill(rt::LAST_ACCESS_ON, &[format!("0x{v:08X}")]),
        Some(v) => fill(rt::LAST_ACCESS_OFF, &[format!("0x{v:08X}")]),
        None => rt::LAST_ACCESS_UNKNOWN.into(),
    };
    row(&mut h, rt::LAST_ACCESS, &esc(&la));
    h.push_str("</table>\n");
    h.push_str(&format!("<p class=\"foot\">{}</p>\n</body></html>\n", esc(&fill(rt::MADE_WITH, std::slice::from_ref(&f.version)))));
    h
}

/// The default file name: "Rescue report 2026-10-22.html".
pub fn file_name(date: &str) -> String {
    fill(rt::FILE_NAME, &[date.into()])
}

//! The sidecar next to a part (`<name>.<6 hex>.vrsums`): one line per chunk written, appended
//! and flushed after the chunk: its offset, length and the SHA-256 of the bytes as read from the
//! source, and the ranges inside it that are zero-filled (`b`: an unreadable sector, `s`: skipped
//! after a run of bad ones). A part is trusted only up to the last chunk whose bytes read back
//! from the destination match its line.
//!
//! `<offset hex> <length hex> <sha256 hex>[ b<offset hex>+<length hex>][ s…]\n`
//!
//! Reading stops at the first line that is torn (no newline: a crash mid-write) or not in shape,
//! and the chunks must follow each other from offset 0.
//!
//! The first line says which version of the source file the part holds (FEC1): its size and
//! last-write time as read at the open its first bytes came from, `src <size hex> <mtime hex>\n`.
//! A part is continued only from an open that reads the same; a sidecar without the line (one
//! written before it existed) still reads, but its part is started over.

/// One chunk's line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub off: u64,
    pub len: u64,
    pub hash: [u8; 32],
    /// Unreadable sectors inside the chunk (absolute offset, length), zero-filled.
    pub bad: Vec<(u64, u64)>,
    /// Ranges skipped after a run of bad sectors, zero-filled.
    pub skipped: Vec<(u64, u64)>,
}

impl Rec {
    pub fn end(&self) -> u64 {
        self.off + self.len
    }
}

/// The sidecar's first line: the source file's size and last-write time, newline included.
pub fn origin_line(size: u64, mtime: u64) -> String {
    format!("src {size:x} {mtime:x}\n")
}

/// The first line (no newline) as the source file's size and last-write time; None: not one.
pub fn parse_origin(l: &[u8]) -> Option<(u64, u64)> {
    let mut it = l.strip_prefix(b"src ")?.split(|&c| c == b' ');
    let o = (number(it.next()?)?, number(it.next()?)?);
    it.next().is_none().then_some(o)
}

/// A chunk's line, newline included.
pub fn line(r: &Rec) -> String {
    let mut s = format!("{:x} {:x} {}", r.off, r.len, crate::win::hex(&r.hash));
    for (o, l) in &r.bad {
        s.push_str(&format!(" b{o:x}+{l:x}"));
    }
    for (o, l) in &r.skipped {
        s.push_str(&format!(" s{o:x}+{l:x}"));
    }
    s.push('\n');
    s
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// A hex number of 1 to 16 digits, nothing else.
fn number(t: &[u8]) -> Option<u64> {
    if t.is_empty() || t.len() > 16 {
        return None;
    }
    t.iter().try_fold(0u64, |n, &c| Some(n << 4 | u64::from(digit(c)?)))
}

fn range(t: &[u8]) -> Option<(u64, u64)> {
    let plus = t.iter().position(|&c| c == b'+')?;
    Some((number(&t[..plus])?, number(&t[plus + 1..])?))
}

/// One line without its newline (bytes, read a block at a time: a sidecar of a 200 GB file has
/// millions of them).
fn parse_line(l: &[u8]) -> Option<Rec> {
    let mut it = l.split(|&c| c == b' ');
    let off = number(it.next()?)?;
    let len = number(it.next()?)?;
    let h = it.next()?;
    if h.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (i, p) in h.as_chunks::<2>().0.iter().enumerate() {
        hash[i] = digit(p[0])? << 4 | digit(p[1])?;
    }
    let end = off.checked_add(len)?;
    let mut r = Rec { off, len, hash, bad: Vec::new(), skipped: Vec::new() };
    for t in it {
        let (&kind, rest) = t.split_first()?;
        let (o, n) = range(rest)?;
        if n == 0 || o < off || o.checked_add(n)? > end {
            return None;
        }
        match kind {
            b'b' => r.bad.push((o, n)),
            b's' => r.skipped.push((o, n)),
            _ => return None,
        }
    }
    (len > 0).then_some(r)
}

/// The line `l` (no newline) as the chunk that follows `at`; None: torn, odd, or not next.
pub fn parse_next(l: &[u8], at: u64) -> Option<Rec> {
    parse_line(l).filter(|r| r.off == at)
}

/// The good lines of a sidecar, in order from offset 0, up to the first torn or odd one (its
/// first line, the source's version, skipped).
pub fn parse(text: &[u8]) -> Vec<Rec> {
    let mut out: Vec<Rec> = Vec::new();
    let mut at = 0u64;
    let mut rest = text;
    if let Some(nl) = rest.iter().position(|&b| b == b'\n')
        && parse_origin(&rest[..nl]).is_some()
    {
        rest = &rest[nl + 1..];
    }
    while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
        let Some(r) = parse_next(&rest[..nl], at) else { break };
        at = r.end();
        out.push(r);
        rest = &rest[nl + 1..];
    }
    out
}

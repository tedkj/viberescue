//! Numbers as the window says them: sizes in decimal units ("931 GB"), counts grouped by three
//! with a space ("48 210", as Ted's spec writes them), clocks ("1:42"), rates ("12.3 MB/s").

/// "931 GB", "73.4 GB", "1 TB", "512 bytes".
pub fn bytes(b: u64) -> String {
    if b < 1000 {
        return format!("{b} bytes");
    }
    let units = ["bytes", "KB", "MB", "GB", "TB", "PB"];
    let mut x = b as f64;
    let mut u = 0;
    while x >= 999.95 && u + 1 < units.len() {
        x /= 1000.0;
        u += 1;
    }
    if x >= 100.0 || (x - x.round()).abs() < 0.05 { format!("{} {}", x.round() as u64, units[u]) } else { format!("{x:.1} {}", units[u]) }
}

/// "48 210".
pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// "0:07", "1:42", "1:02:03".
pub fn clock(ms: u64) -> String {
    let s = ms / 1000;
    let (h, m, s) = (s / 3600, (s / 60) % 60, s % 60);
    if h > 0 { format!("{h}:{m:02}:{s:02}") } else { format!("{m}:{s:02}") }
}

/// "12.3 MB/s", "840 KB/s".
pub fn rate(bytes_per_s: f64) -> String {
    if !bytes_per_s.is_finite() || bytes_per_s < 0.0 {
        return "0 bytes/s".into();
    }
    format!("{}/s", bytes(bytes_per_s as u64))
}

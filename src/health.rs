//! The drive health indicator (SPEC section 3), from the reader's own numbers only: read latency
//! (the median of the last 20 reads against the first minute's), slow reads (over 2 s), timeouts
//! and errors in the last 5 minutes. Pure: the reader records, the window asks.

use std::collections::VecDeque;

pub const SLOW_MS: u64 = 2_000;
const WINDOW_MS: u64 = 5 * 60_000;
const BASELINE_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Ok,
    Timeout,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Health {
    Normal,
    Slow,
    Struggling,
    Failing,
}

impl Health {
    pub fn word(self) -> &'static str {
        match self {
            Health::Normal => "Reading normally",
            Health::Slow => "Slow",
            Health::Struggling => "Struggling",
            Health::Failing => "Failing",
        }
    }
}

/// One minute of reading, for the report's read statistics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Minute {
    pub reads: u32,
    pub slow: u32,
    pub timeouts: u32,
    pub errors: u32,
    /// Latencies in ms (at most 600 kept per minute: enough for a median).
    pub lat: Vec<u32>,
}

impl Minute {
    pub fn median(&self) -> Option<u32> {
        median(&self.lat)
    }
}

/// The reader's numbers.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// When reading started (ms since 1970), 0 before the first read.
    pub start: u64,
    /// (when, latency ms, outcome) for the last 5 minutes.
    recent: VecDeque<(u64, u32, Read)>,
    /// Latencies of the good reads in the first minute.
    first: Vec<u32>,
    last20: VecDeque<u32>,
    pub minutes: Vec<Minute>,
    pub total_reads: u64,
    pub total_errors: u64,
    pub total_timeouts: u64,
    pub total_slow: u64,
}

pub fn median(v: &[u32]) -> Option<u32> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort_unstable();
    Some(s[s.len() / 2])
}

/// What the indicator shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub health: Health,
    /// The median of the last 20 reads, and of the first minute's.
    pub median: Option<u32>,
    pub baseline: Option<u32>,
    pub slow: u32,
    pub timeouts: u32,
    pub errors: u32,
}

impl Verdict {
    /// "median 14 ms (first minute 9 ms) · 0 slow · 0 timeouts · 0 errors in 5 minutes"
    pub fn numbers(&self) -> String {
        let med = match (self.median, self.baseline) {
            (Some(m), Some(b)) => format!("median {m} ms (first minute {b} ms)"),
            (Some(m), None) => format!("median {m} ms"),
            _ => "no reads yet".into(),
        };
        format!("{med} · {} slow · {} timeouts · {} errors in 5 minutes", self.slow, self.timeouts, self.errors)
    }

    /// The sentence that goes with Failing.
    pub fn advice(&self) -> Option<String> {
        (self.health == Health::Failing).then(|| {
            let n = self.errors + self.timeouts;
            format!("{n} read errors in 5 minutes. Every read now may make it worse: if the files matter a lot, stop and have the disk imaged with ddrescue.")
        })
    }
}

impl Stats {
    /// One read: when it ended (ms since 1970), how long it took, how it ended.
    pub fn record(&mut self, now: u64, lat_ms: u64, r: Read) {
        if self.start == 0 {
            self.start = now.saturating_sub(lat_ms).max(1);
        }
        let lat = lat_ms.min(u32::MAX as u64) as u32;
        self.total_reads += 1;
        let slow = r == Read::Ok && lat_ms > SLOW_MS;
        match r {
            Read::Ok => {
                if now.saturating_sub(self.start) <= BASELINE_MS && self.first.len() < 10_000 {
                    self.first.push(lat);
                }
                self.last20.push_back(lat);
                if self.last20.len() > 20 {
                    self.last20.pop_front();
                }
            }
            Read::Timeout => self.total_timeouts += 1,
            Read::Error => self.total_errors += 1,
        }
        if slow {
            self.total_slow += 1;
        }
        self.recent.push_back((now, lat, r));
        while self.recent.front().is_some_and(|(t, _, _)| now.saturating_sub(*t) > WINDOW_MS) {
            self.recent.pop_front();
        }
        let m = (now.saturating_sub(self.start) / 60_000) as usize;
        if m < 100_000 {
            if self.minutes.len() <= m {
                self.minutes.resize(m + 1, Minute::default());
            }
            let b = &mut self.minutes[m];
            b.reads += 1;
            match r {
                Read::Ok if slow => b.slow += 1,
                Read::Timeout => b.timeouts += 1,
                Read::Error => b.errors += 1,
                _ => {}
            }
            if b.lat.len() < 600 {
                b.lat.push(lat);
            }
        }
    }

    /// The indicator at `now`.
    pub fn verdict(&self, now: u64) -> Verdict {
        let recent = self.recent.iter().filter(|(t, _, _)| now.saturating_sub(*t) <= WINDOW_MS);
        let (mut slow, mut timeouts, mut errors) = (0u32, 0u32, 0u32);
        for (_, lat, r) in recent {
            match r {
                Read::Ok if u64::from(*lat) > SLOW_MS => slow += 1,
                Read::Timeout => timeouts += 1,
                Read::Error => errors += 1,
                _ => {}
            }
        }
        let last: Vec<u32> = self.last20.iter().copied().collect();
        let median = median(&last);
        let baseline = if self.first.len() >= 5 { self::median(&self.first) } else { None };
        let bad = timeouts + errors;
        let health = if bad >= 10 {
            Health::Failing
        } else if bad >= 1 || slow >= 5 {
            Health::Struggling
        } else if slow >= 1 || matches!((median, baseline), (Some(m), Some(b)) if m >= 50 && u64::from(m) > 4 * u64::from(b.max(1))) {
            Health::Slow
        } else {
            Health::Normal
        };
        Verdict { health, median, baseline, slow, timeouts, errors }
    }
}

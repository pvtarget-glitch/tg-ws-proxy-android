//! Metadata only. No addresses, message bodies or keys.
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

static CONNECTING: AtomicUsize = AtomicUsize::new(0);
static PENDING: AtomicUsize = AtomicUsize::new(0);

pub fn connecting() -> usize { CONNECTING.load(Relaxed) }
pub fn pending() -> usize { PENDING.load(Relaxed) }
pub fn waiting() -> usize { WAITING.load(Relaxed) }

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static WAITING: AtomicUsize = AtomicUsize::new(0);

pub struct Gauge(&'static AtomicUsize);
impl Gauge {
    fn enter(n: &'static AtomicUsize) -> Self {
        n.fetch_add(1, Relaxed);
        Self(n)
    }
    pub fn connecting() -> Self { Self::enter(&CONNECTING) }
    pub fn active() -> Self { Self::enter(&ACTIVE) }
    pub fn waiting() -> Self { Self::enter(&WAITING) }
}
impl Drop for Gauge {
    fn drop(&mut self) { self.0.fetch_sub(1, Relaxed); }
}

struct History {
    start: Instant,
    // Count complete seconds only, plus the current bucket being filled.
    bytes: VecDeque<(u64, u64)>,
    failures: VecDeque<Instant>,
}
impl History {
    fn new() -> Self {
        Self { start: Instant::now(), bytes: VecDeque::new(), failures: VecDeque::new() }
    }
    fn add(&mut self, second: u64, n: u64) {
        if let Some((t, total)) = self.bytes.back_mut() {
            if *t == second {
                *total += n;
                return;
            }
        }
        if self.bytes.len() == 61 { self.bytes.pop_front(); }
        self.bytes.push_back((second, n));
    }
    fn rate(&self, now: u64, window: u64) -> u64 {
        let span = now.min(window);
        if span == 0 { return 0; }
        self.bytes.iter().filter(|(t, _)| *t >= now - span && *t < now)
            .map(|(_, n)| *n).sum::<u64>() / span
    }
    fn failure(&mut self, now: Instant) -> bool {
        while self.failures.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(2)) {
            self.failures.pop_front();
        }
        self.failures.push_back(now);
        // Emit once per cluster, with bounded memory.
        if self.failures.len() > 3 {
            self.failures.pop_front();
            return false;
        }
        self.failures.len() == 3
    }
}
static HISTORY: Lazy<Mutex<History>> = Lazy::new(|| Mutex::new(History::new()));

pub fn reset() { *HISTORY.lock() = History::new(); }
pub fn delivered(bytes: usize) {
    let mut h = HISTORY.lock();
    let t = h.start.elapsed().as_secs();
    h.add(t, bytes as u64);
}
pub fn failure_cluster() -> bool {
    let mut h = HISTORY.lock();
    h.failure(Instant::now())
}
pub fn snapshot() -> String {
    let h = HISTORY.lock();
    let now = h.start.elapsed().as_secs();
    format!("media_live={} media_wait={} media_connecting={} media_pending={} media_bps5={} media_bps15={} media_bps60={}",
        ACTIVE.load(Relaxed), waiting(), connecting(), pending(), h.rate(now, 5), h.rate(now, 15), h.rate(now, 60))
}

#[derive(Default)]
pub struct Progress {
    last_down: Option<u64>,
    pending: Option<u64>,
    pending_gauge: Option<Gauge>,
    warned: bool,
    max_gap: u64,
    replies: u64,
}
impl Progress {
    pub fn sent(&mut self, now: u64, generation: u64) {
        if self.replies == generation && self.pending.is_none() {
            self.pending = Some(now);
            self.pending_gauge = Some(Gauge::enter(&PENDING));
        }
    }
    pub fn generation(&self) -> u64 { self.replies }
    pub fn received(&mut self, now: u64) -> Option<u64> {
        self.replies += 1;
        let gap = self.gap(now);
        self.max_gap = self.max_gap.max(gap);
        self.last_down = Some(now);
        self.pending = None;
        self.pending_gauge = None;
        std::mem::take(&mut self.warned).then_some(gap)
    }
    pub fn pending_gap(&self, now: u64) -> Option<u64> {
        self.pending.map(|t| now.saturating_sub(t))
    }
    fn gap(&self, now: u64) -> u64 {
        self.pending.map_or(0, |t| now.saturating_sub(t))
    }
    pub fn phase(&self) -> &'static str {
        if self.pending.is_none() { "idle" }
        else if self.last_down.is_none() { "first_response" }
        else { "next_response" }
    }
    // A matched pong proves only WS connectivity. Partial data frames, on
    // the other hand, must extend the deadline even before reassembly.
    pub fn expired(&self, now: u64, payload_idle_ms: u64) -> Option<&'static str> {
        let since_request = self.pending_gap(now)?;
        let limit = if self.last_down.is_none() { 30_000 } else { 45_000 };
        (since_request.min(payload_idle_ms) >= limit).then(|| self.phase())
    }
    pub fn warning(&mut self, now: u64) -> Option<u64> {
        let gap = self.gap(now);
        if self.warned || gap < 5000 { return None; }
        self.warned = true;
        Some(gap)
    }
    pub fn summary(&self, now: u64) -> String {
        let last = self.last_down.map_or(-1, |t| t as i64);
        let age = self.last_down.map_or(-1, |t| now.saturating_sub(t) as i64);
        format!("last_down_ms={} down_idle_ms={} pending_ms={} max_pending_ms={} no_response={}",
            last, age, self.gap(now), self.max_gap.max(self.gap(now)),
            self.last_down.is_none() && self.pending.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_exclude_partial_second_and_decay() {
        let mut h = History::new();
        h.add(0, 100);
        h.add(0, 200);
        h.add(10, 600);
        assert_eq!(h.rate(0, 5), 0);
        assert_eq!(h.rate(1, 15), 300);
        assert_eq!(h.rate(10, 5), 0);
        assert_eq!([5,15,60].map(|w| h.rate(20, w)), [0,40,45]);
        assert_eq!(h.rate(71, 60), 0);
        for i in 72..200 { h.add(i, 100); }
        assert_eq!(h.bytes.len(), 61);
        assert_eq!(h.rate(199, 60), 100);
    }
    #[test]
    fn detects_burst_and_recovers() {
        let mut h = History::new();
        let start = h.start;
        assert_eq!([0,1,2,2,6,6,6].map(|s| h.failure(start + Duration::from_secs(s))),
            [false,false,true,false,false,false,true]);
    }
    #[test]
    fn pending_is_not_renewed_by_more_requests() {
        let mut p = Progress::default();
        assert_eq!(p.warning(7000), None);
        p.sent(8000, 0);
        p.sent(12000, 0);
        assert_eq!(p.warning(13000), Some(5000));
        assert_eq!(p.warning(14000), None);
        assert!(p.summary(15000).contains("no_response=true"));
        assert_eq!(p.received(16000), Some(8000));
        p.sent(16001, 0);
        assert_eq!(p.warning(30000), None);
        assert!(p.summary(30000).contains("down_idle_ms=14000"));
    }
}

#[test]
fn response_deadlines_ignore_idle_and_protect_slow_frames() {
    let mut p = Progress::default();
    assert_eq!(p.expired(90000, u64::MAX), None);
    p.sent(100000, 0);
    assert_eq!(p.expired(129999, u64::MAX), None);
    assert_eq!(p.expired(130000, 800), None);
    assert_eq!(p.expired(130000, u64::MAX), Some("first_response"));
    p.received(130001);
    assert_eq!(p.expired(230000, 99000), None);
    p.sent(230000, p.generation());
    assert_eq!(p.expired(253646, 23646), None);
    assert_eq!(p.expired(275000, 44999), None);
    assert_eq!(p.expired(275000, 45000), Some("next_response"));
    p.received(275001);
    assert_eq!(p.phase(), "idle");
}

#[test]
fn rc5_pending_tracks_sessions_and_ignores_late_write_completion() {
    let mut streams = [Progress::default(), Progress::default(), Progress::default()];
    for stream in &mut streams {
        stream.sent(1, 0);
        stream.sent(2, 0);
        assert_eq!(stream.pending, Some(1));
    }
    streams[1].received(5);
    streams[1].sent(6, 0);
    assert_eq!(streams.iter().filter(|s| s.pending_gauge.is_some()).count(), 2);
    streams[1].sent(7, 1);
    assert!(streams[1].pending_gauge.is_some());
}

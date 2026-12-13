//! Passive WS media measurements. Time zero is the first delivered byte.
//! The transfer path only updates integer counters. No payloads are retained.
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

#[derive(Default)]
struct Windows {
    start: Option<u64>,
    first: u64,
    next: u64,
    bytes: u64,
}
impl Windows {
    fn add(&mut self, now: u64, n: u64) -> u64 {
        let age = now.saturating_sub(*self.start.get_or_insert(now));
        self.bytes += n;
        match age {
            0..=4999 => self.first += n,
            5000..=64999 => self.next += n,
            _ => {}
        }
        age / 1000
    }

    fn rates(&self, now: u64) -> [Option<u64>; 2] {
        let age = self.start.map_or(0, |t| now.saturating_sub(t));
        [(age >= 5000).then_some(self.first / 5),
         (age >= 65000).then_some(self.next / 60)]
    }
}

#[derive(Default)]
struct Stream {
    dc: i32,
    totals: Windows,
    recent: VecDeque<(u64, u64)>,
    last_input: Option<u64>,
    partial: u64,
    expected: Option<u64>,
    completed: u64,
    max_gap: u64,
}

#[derive(Default)]
struct Bucket {
    second: u64,
    bytes: u64,
    senders: u64,
}

#[derive(Default)]
struct Dc {
    sessions: u64,
    bytes: u64,
    remote_errors: u64,
}

#[derive(Default)]
struct Report {
    totals: Windows,
    large_messages: u64,
    large_bytes: u64,
    interrupted: u64,
    interrupted_bytes: u64,
    stopped_bytes: u64,
    graph: VecDeque<Bucket>,
    live: BTreeMap<u64, Stream>,
    dc: BTreeMap<i32, Dc>,
    // Count and sum of request-to-next-data gaps by simultaneous open sessions.
    gaps: [[u64; 3]; 4],
}

fn band(count: u64) -> usize {
    match count { 0..=2 => 0, 3..=5 => 1, 6..=8 => 2, _ => 3 }
}

impl Report {
    fn open(&mut self, id: u64, dc: i32) {
        self.live.insert(id, Stream { dc, ..Default::default() });
        self.dc.entry(dc).or_default().sessions += 1;
    }

    fn add(&mut self, id: u64, now: u64, n: u64) {
        if n == 0 { return; }
        let Some(stream) = self.live.get_mut(&id) else { return };
        let sec = self.totals.add(now, n);
        self.dc.entry(stream.dc).or_default().bytes += n;
        stream.totals.add(now, n);
        if self.graph.back().map(|b| b.second) != Some(sec) {
            if self.graph.len() == 61 { self.graph.pop_front(); }
            self.graph.push_back(Bucket { second: sec, ..Default::default() });
        }
        let bucket = self.graph.back_mut().unwrap();
        bucket.bytes += n;
        if stream.recent.back().map(|v| v.0) != Some(sec) {
            bucket.senders += 1;
            if stream.recent.len() == 6 { stream.recent.pop_front(); }
            stream.recent.push_back((sec, 0));
        }
        stream.recent.back_mut().unwrap().1 += n;
    }

    fn message(&mut self, id: u64, now: u64, bytes: u64, expected: Option<u64>, complete: bool, input: bool) {
        let Some(s) = self.live.get_mut(&id) else { return };
        if input {
            if let Some(last) = s.last_input {
                s.max_gap = s.max_gap.max(now.saturating_sub(last));
            }
            s.last_input = Some(now);
        }
        if complete {
            if bytes >= 32 * 1024 {
                self.large_messages += 1;
                self.large_bytes += bytes;
            }
            s.completed += 1;
            s.partial = 0;
            s.expected = None;
        } else {
            s.partial = bytes;
            s.expected = expected;
        }
    }

    fn close(&mut self, id: u64, origin: &str) -> Option<Stream> {
        let s = self.live.remove(&id)?;
        if origin == "upstream" { self.dc.entry(s.dc).or_default().remote_errors += 1; }
        if s.partial > 0 {
            if origin == "service" {
                self.stopped_bytes += s.partial;
            } else {
                self.interrupted += 1;
                self.interrupted_bytes += s.partial;
            }
        }
        Some(s)
    }

    fn flowing(&self, now: u64) -> usize {
        self.live.values().filter(|s| s.last_input.is_some_and(|last|
            now.saturating_sub(last) < 3000)).count()
    }

    fn reply(&mut self, ms: u64) {
        let row = &mut self.gaps[band(self.live.len() as u64)];
        row[0] += 1;
        row[1] += ms;
        row[2] = row[2].max(ms);
    }

    fn snapshot(&self, now: u64) -> Value {
        let age = self.totals.start.map_or(0, |t| now.saturating_sub(t) / 1000);
        let begin = age.saturating_sub(60);
        let mut graph = vec![0u64; (age - begin) as usize];
        let mut bands = [[0u64; 2]; 4];
        let mut last_senders = 0;
        let mut peak_senders = 0;
        for b in &self.graph {
            if b.second < begin || b.second >= age { continue; }
            graph[(b.second - begin) as usize] = b.bytes;
            if b.second + 1 == age { last_senders = b.senders; }
            peak_senders = peak_senders.max(b.senders);
            let row = &mut bands[band(b.senders)];
            row[0] += 1;
            row[1] += b.bytes;
        }
        let live: Vec<_> = self.live.iter().map(|(id, s)| {
            let bytes: u64 = s.recent.iter()
                .filter(|(t,_)| *t < age && *t >= age.saturating_sub(5))
                .map(|(_,n)| *n).sum();
            json!([id, s.dc, bytes / age.clamp(1,5), s.totals.bytes,
                s.partial, s.expected, s.last_input.map(|t| now.saturating_sub(t)), s.completed])
        }).collect();
        let dc: Vec<_> = self.dc.iter().map(|(id, d)|
            json!([id, d.sessions, d.bytes, d.remote_errors])).collect();
        json!({"seconds":age, "rates":self.totals.rates(now), "graph":graph,
            "large_messages":self.large_messages, "large_bytes":self.large_bytes,
            "interrupted":self.interrupted, "interrupted_bytes":self.interrupted_bytes,
            "stopped_bytes":self.stopped_bytes,
            "oldest_ms":crate::mobile_scheduler::current().sessions.oldest_ms(),
            "sessions":crate::mobile_scheduler::current().sessions.stats(),
            "flowing":self.flowing(now),
            "dial_queue":crate::mobile_scheduler::current().queued(),
            "waiting":crate::media_metrics::waiting(), "connecting":crate::media_metrics::connecting(),
            "pending":crate::media_metrics::pending(), "sending":last_senders, "peak_sending":peak_senders, "bands":bands, "live":live, "dc":dc, "gaps":self.gaps})
    }
}

static CLOCK: Lazy<Instant> = Lazy::new(Instant::now);
static REPORT: Lazy<Mutex<Report>> = Lazy::new(Default::default);
fn ms() -> u64 { CLOCK.elapsed().as_millis() as u64 }

pub struct Session(u64);
impl Session {
    pub fn new(id: u64, dc: i32) -> Self {
        REPORT.lock().open(id, dc);
        Self(id)
    }
    pub fn finish(&self, origin: &str) {
        let mut report = REPORT.lock();
        if let Some(s) = report.close(self.0, origin) {
            let rates = s.totals.rates(ms());
            crate::linfo!("ARCH MEDIA event=message_end ws_id={} completed={} partial_bytes={} expected_bytes={} input_idle_ms={} max_gap_ms={}",
                self.0, s.completed, s.partial, s.expected.map_or(-1, |v| v as i64),
                s.last_input.map_or(-1, |t| ms().saturating_sub(t) as i64), s.max_gap);
            crate::linfo!("ARCH MEDIA event=stream_report ws_id={} dc={} bytes={} first5_Bps={} next60_Bps={}",
                self.0, s.dc, s.totals.bytes, rates[0].map_or(-1, |v| v as i64),
                rates[1].map_or(-1, |v| v as i64));
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) { REPORT.lock().live.remove(&self.0); }
}
pub fn flowing() -> usize { REPORT.lock().flowing(ms()) }
pub fn message(id: u64, bytes: u64, expected: Option<u64>, complete: bool, input: bool) {
    REPORT.lock().message(id, ms(), bytes, expected, complete, input);
}
pub fn delivered(id: u64, n: usize) { REPORT.lock().add(id, ms(), n as u64); }
pub fn reply(id: u64, gap: u64) {
    let mut r = REPORT.lock();
    if r.live.contains_key(&id) { r.reply(gap); }
}
pub fn snapshot() -> String { REPORT.lock().snapshot(ms()).to_string() }
pub fn reset(network_change: bool) {
    let mut r = REPORT.lock();
    let mut next = Report::default();
    if network_change {
        for (&id, s) in &r.live {
            next.open(id, s.dc);
            if let Some(stream) = next.live.get_mut(&id) {
                stream.partial = s.partial;
                stream.expected = s.expected;
            }
        }
    }
    if r.totals.bytes > 0 {
        crate::linfo!("ARCH MEDIA event=report network_change={} data={}", network_change, r.snapshot(ms()));
    }
    *r = next;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disjoint_windows_wait_for_complete_samples() {
        let mut w = Windows::default();
        w.add(30000, 500);
        w.add(34999, 500);
        assert_eq!(w.rates(34999), [None,None]);
        w.add(35000, 600);
        w.add(94999, 600);
        assert_eq!(w.rates(94999), [Some(200),None]);
        w.add(95000, 99999);
        assert_eq!(w.rates(95000), [Some(200),Some(20)]);
    }
    #[test]
    fn concurrent_senders_idle_seconds_and_partial_second() {
        let mut r = Report::default();
        for id in 1..=4 { r.open(id, 2); }
        r.add(1, 0, 90);
        r.add(1, 50, 10);
        r.add(2, 2000, 100);
        r.add(3, 2100, 200);
        r.add(4, 2200, 300);
        r.add(1, 3000, 800);
        r.reply(250);
        let v = r.snapshot(3500);
        assert_eq!(v["graph"], json!([100,0,600]));
        assert_eq!(v["sending"], 3);
        assert_eq!(v["peak_sending"], 3);
        assert_eq!(r.snapshot(5000)["sending"], 0);
        assert_eq!(r.snapshot(65000)["peak_sending"], 0);
        assert_eq!(v["bands"][0], json!([1,100]));
        assert_eq!(v["bands"][1], json!([1,600]));
        assert_eq!(v["live"][0][2], 33);
        assert_eq!(v["gaps"][1], json!([1,250,250]));
    }
    #[test]
    fn bounded_graph_and_dc_totals() {
        let mut r = Report::default();
        r.open(7, 4);
        for t in 0..200 { r.add(7, t*1000, 100); }
        r.add(8, 201000, 99);
        assert_eq!(r.graph.len(), 61);
        assert_eq!(r.live[&7].recent.len(), 6);
        let v = r.snapshot(260000);
        assert_eq!(v["graph"], json!(vec![0;60]));
        assert_eq!(v["dc"][0], json!([4,1,20000,0]));
        assert_eq!(v["live"][0][2], 0);
    }
}

#[test]
fn alpha3_partial_fragment_final_size_and_idle() {
    let mut r = Report::default();
    r.open(17, 2);
    r.message(17, 1000, 100, None, false, true);
    assert!(r.snapshot(1200)["live"][0][5].is_null());
    r.message(17, 1300, 125, Some(250), false, true);
    let snap = r.snapshot(3000);
    assert_eq!(snap["live"][0][4], 125);
    assert_eq!(snap["live"][0][5], 250);
    assert_eq!(snap["live"][0][6], 1700);
    assert_eq!(r.flowing(4299), 1);
    assert_eq!(r.flowing(4300), 0);
    r.message(17, 7000, 250, Some(250), true, true);
    assert_eq!(r.live[&17].max_gap, 5700);
    assert_eq!(r.live[&17].partial, 0);
    assert_eq!(r.live[&17].completed, 1);
}

#[test]
fn alpha4_large_messages_exclude_partial_and_separate_stop() {
    let mut r = Report::default();
    r.open(1, 2);
    r.message(1, 100, 32767, Some(32767), true, true);
    r.message(1, 200, 20000, Some(32768), false, true);
    r.message(1, 250, 32768, Some(32768), true, true);
    r.message(1, 300, 45000, None, false, true);
    r.close(1, "client_eof");
    r.open(2, 4);
    r.message(2, 400, 123, Some(524288), false, true);
    r.close(2, "service");
    let v = r.snapshot(500);
    assert_eq!(v["large_messages"], 1);
    assert_eq!(v["large_bytes"], 32768);
    assert_eq!(v["interrupted"], 1);
    assert_eq!(v["interrupted_bytes"], 45000);
    assert_eq!(v["stopped_bytes"], 123);
}

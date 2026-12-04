//! Experimental Cloudflare media retry guard.
//! Limits repeated unsuccessful media attempts without affecting ordinary CF.
//! A tiny, short-lived upstream session is only a heuristic for a failed route.

use once_cell::sync::Lazy;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::CancellationToken;

pub const MEDIA_CF_CONCURRENT_GLOBAL: usize = 6;
pub const PERSONAL_WORKER_MEDIA_CONCURRENT_GLOBAL: usize = 6;

pub fn media_concurrency_limit(personal_worker: bool) -> usize {
    if personal_worker { PERSONAL_WORKER_MEDIA_CONCURRENT_GLOBAL } else { MEDIA_CF_CONCURRENT_GLOBAL }
}
pub const MEDIA_CF_COOLDOWN_START_SECS: f64 = 10.0;
pub const MEDIA_CF_COOLDOWN_MAX_SECS: f64 = 15.0;
pub const PUBLIC_HTTP_COOLDOWN_SECS: f64 = 15.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateReject {
    Saturated,
}

#[derive(Default)]
struct Slot {
    routes: HashMap<String, RouteHealth>,
    public_h2_cooldown_until: f64,
}

#[derive(Default)]
struct RouteHealth {
    consecutive_failures: u32,
    cooldown_until: f64,
}

pub struct MediaCfGate {
    slots: Mutex<HashMap<i32, Slot>>,
    generation: AtomicU64,
    lanes: Semaphore,
    public_lanes: Semaphore,
}

impl Default for MediaCfGate {
    fn default() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            lanes: Semaphore::new(PERSONAL_WORKER_MEDIA_CONCURRENT_GLOBAL),
            public_lanes: Semaphore::new(MEDIA_CF_CONCURRENT_GLOBAL),
        }
    }
}

pub static MEDIA_CF_GATE: Lazy<MediaCfGate> = Lazy::new(MediaCfGate::default);

pub fn suspicious_media_cf_end(elapsed: f64, down_bytes: i64, close_reason: &str) -> bool {
    if !elapsed.is_finite() || elapsed < 0.0 || down_bytes < 0 {
        return false;
    }
    // A short and almost-empty session is suspicious even when its close is
    // reported as normal. Keep this existing conservative heuristic.
    let early_empty = elapsed < 5.0 && down_bytes < 1024 &&
        (close_reason.starts_with("upstream:") || close_reason == "normal");

    // On mobile, a CF media socket may remain open for 20-30 seconds, receive
    // only a MTProto header, then die with an EOF. Time alone must not mark it
    // healthy: the diagnostic trace showed 1291 bytes in 25 seconds before EOF.
    // A long *normal* idle close is not classified as failure here.
    let upstream_eof = close_reason.starts_with("upstream: io:UnexpectedEof") ||
        close_reason.starts_with("upstream: io:ConnectionReset");
    early_empty || (upstream_eof && down_bytes < 4096)
}

pub fn cooldown_seconds(failures: u32) -> f64 {
    let shift = failures.saturating_sub(1).min(8);
    (MEDIA_CF_COOLDOWN_START_SECS * 2_f64.powi(shift as i32))
        .min(MEDIA_CF_COOLDOWN_MAX_SECS)
}

impl MediaCfGate {
    fn permit<'a>(&'a self, dc: i32, lane: SemaphorePermit<'a>, public_lane: Option<SemaphorePermit<'a>>) -> MediaCfPermit<'a> {
        let _slots = self.slots.lock();
        MediaCfPermit {
            gate: self, dc,
            generation: self.generation.load(Ordering::SeqCst),
            _lane: lane,
            _public_lane: public_lane,
        }
    }

    /// FIFO admission, shared across every DC and both CF transports.
    /// No relay starts before a slot is held; cancellation releases waiters.
    pub async fn acquire_queued<'a>(&'a self, dc: i32, personal_worker: bool, cancel: &CancellationToken) -> Option<MediaCfPermit<'a>> {
        let public_lane = if personal_worker { None } else {
            Some(tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                result = self.public_lanes.acquire() => result.ok()?,
            })
        };
        let lane = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            result = self.lanes.acquire() => result.ok()?,
        };
        Some(self.permit(dc, lane, public_lane))
    }

    pub fn available_permits(&self, personal_worker: bool) -> usize {
        let total = self.lanes.available_permits();
        if personal_worker { total } else { total.min(self.public_lanes.available_permits()) }
    }

    #[cfg(test)]
    pub fn acquire(&self, dc: i32, _now: f64) -> Result<MediaCfPermit<'_>, (GateReject, u64)> {
        self.try_acquire(dc, false)
    }

    #[cfg(test)]
    fn try_acquire(&self, dc: i32, personal_worker: bool) -> Result<MediaCfPermit<'_>, (GateReject, u64)> {
        let public_lane = if personal_worker { None } else {
            Some(self.public_lanes.try_acquire().map_err(|_| (GateReject::Saturated, 0))?)
        };
        let lane = self.lanes.try_acquire().map_err(|_| (GateReject::Saturated, 0))?;
        Ok(self.permit(dc, lane, public_lane))
    }

    pub fn route_available(&self, dc: i32, route: &str, now: f64) -> bool {
        // Explicitly configured Workers (including custom worker: domains)
        // are never blocked by the public media payload heuristic.
        if route.strip_prefix("worker:").is_some_and(crate::config::is_personal_worker) {
            return true;
        }
        self.slots.lock().get(&dc)
            .and_then(|s| s.routes.get(route))
            .map_or(true, |r| now >= r.cooldown_until)
    }

    pub fn reset(&self) {
        let mut slots = self.slots.lock();
        self.generation.fetch_add(1, Ordering::SeqCst);
        slots.clear();
        // Keep the same semaphore: old active relays still occupy their lanes.
        crate::balancer::BALANCER.write().reset_network_health();
    }
}

pub struct MediaCfPermit<'a> {
    gate: &'a MediaCfGate,
    dc: i32,
    generation: u64,
    _lane: SemaphorePermit<'a>,
    _public_lane: Option<SemaphorePermit<'a>>,
}

impl MediaCfPermit<'_> {
    /// Public HTTP setup/relay health is independent of WS route penalties.
    pub(crate) fn public_h2_available(&self, now: f64) -> bool {
        let slots = self.gate.slots.lock();
        self.generation == self.gate.generation.load(Ordering::SeqCst)
            && slots.get(&self.dc).is_none_or(|s| now >= s.public_h2_cooldown_until)
    }

    pub(crate) fn public_h2_failed(&self, now: f64) {
        let mut slots = self.gate.slots.lock();
        if self.generation != self.gate.generation.load(Ordering::SeqCst) { return; }
        let slot = slots.entry(self.dc).or_default();
        slot.public_h2_cooldown_until = slot.public_h2_cooldown_until.max(now + PUBLIC_HTTP_COOLDOWN_SECS);
    }

    /// A failed payload exchange penalizes only this domain and transport.
    /// The permit still owns the DC concurrency slot until the relay ends.
    pub fn record_route(&self, route: &str, now: f64, failed: bool) -> f64 {
        let mut slots = self.gate.slots.lock();
        if self.generation != self.gate.generation.load(Ordering::SeqCst) {
            return 0.0;
        }
        // A personal Worker is not subject to the public media EOF heuristic.
        // Explicit upstream rate limits and connection-level failures remain respected.
        if route.strip_prefix("worker:").is_some_and(crate::config::is_personal_worker) {
            // Discard any legacy entry for this Worker rather than retaining
            // an obsolete penalty from an earlier configuration.
            if let Some(slot) = slots.get_mut(&self.dc) {
                slot.routes.remove(route);
            }
            return 0.0;
        }
        if let Some(domain) = route.strip_prefix("cf:") {
            crate::balancer::BALANCER.write().record_outcome(self.dc, true, domain, failed);
        }
        let state = slots.entry(self.dc).or_default().routes.entry(route.to_owned()).or_default();
        if failed {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let cooldown = cooldown_seconds(state.consecutive_failures);
            state.cooldown_until = state.cooldown_until.max(now + cooldown);
            cooldown
        } else {
            state.consecutive_failures = 0;
            state.cooldown_until = 0.0;
            0.0
        }
    }
}

// The semaphore permit is released by RAII even after a network reset.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_h2_cooldown_is_dc_scoped_and_reset_safe() {
        let gate = MediaCfGate::default();
        let a = gate.acquire(2, 0.0).unwrap();
        let b = gate.acquire(4, 0.0).unwrap();
        assert!(a.public_h2_available(1.0));
        a.public_h2_failed(1.0);
        assert!(!a.public_h2_available(15.999));
        assert!(a.public_h2_available(16.0));
        assert!(b.public_h2_available(2.0));
        assert!(gate.route_available(2, "cf:example.co.uk", 2.0));
        gate.reset();
        a.public_h2_failed(50.0);
        drop(a);
        let fresh = gate.acquire(2, 50.0).unwrap();
        assert!(fresh.public_h2_available(50.0));
    }

    #[test]
    fn failed_short_session_is_only_heuristic() {
        assert!(suspicious_media_cf_end(0.1, 24, "upstream: io:UnexpectedEof"));
        assert!(!suspicious_media_cf_end(0.3, 500000, "upstream: io:ConnectionReset"));
        assert!(suspicious_media_cf_end(10.0, 24, "upstream: io:UnexpectedEof"));
        assert!(suspicious_media_cf_end(25.5, 1291, "upstream: io:UnexpectedEof:os=None"));
        assert!(!suspicious_media_cf_end(26.0, 1532, "normal"));
        assert!(!suspicious_media_cf_end(25.5, 70000, "upstream: io:UnexpectedEof:os=None"));
        assert!(!suspicious_media_cf_end(f64::NAN, 0, "upstream: io:UnexpectedEof"));
    }

    #[test]
    fn cooldown_is_exponential_and_bounded() {
        assert_eq!(cooldown_seconds(1), 10.0);
        assert_eq!(cooldown_seconds(2), 15.0);
        assert_eq!(cooldown_seconds(3), 15.0);
        assert_eq!(cooldown_seconds(10), 15.0);
    }

    #[test]
    fn limits_simultaneous_media_attempts_globally() {
        let gate = MediaCfGate::default();
        let mut active = Vec::new();
        assert_eq!(media_concurrency_limit(false), 6);
        for dc in [2, 4, 5, 1, 2, 4] {
            active.push(gate.acquire(dc, 10.0).unwrap());
        }
        assert_eq!(gate.available_permits(false), 0);
        assert!(matches!(gate.acquire(5, 10.0), Err((GateReject::Saturated, 0))));
        gate.reset();
        assert!(matches!(gate.acquire(5, 11.0), Err((GateReject::Saturated, 0))));
        active.pop();
        let _replacement = gate.acquire(2, 11.0).unwrap();
        assert_eq!(gate.available_permits(false), 0);
    }

    #[test]
    fn public_and_personal_worker_share_six_total_lanes() {
        let gate = MediaCfGate::default();
        let mut active = Vec::new();
        assert_eq!(media_concurrency_limit(true), 6);
        for dc in [2, 4, 1] {
            active.push(gate.try_acquire(dc, false).unwrap());
        }
        for dc in [2, 4, 5] {
            active.push(gate.try_acquire(dc, true).unwrap());
        }
        assert_eq!(gate.available_permits(true), 0);
        assert_eq!(gate.available_permits(false), 0);
        assert!(gate.try_acquire(2, true).is_err());
        assert!(gate.try_acquire(2, false).is_err());
        gate.reset();
        assert!(gate.try_acquire(2, true).is_err());
        active.pop();
        assert!(gate.try_acquire(2, true).is_ok());
    }

    #[test]
    fn failure_cools_off_new_attempts_and_reset_clears_gate() {
        let gate = MediaCfGate::default();
        let permit = gate.acquire(2, 10.0).unwrap();
        assert_eq!(permit.record_route("cf:a.example", 11.0, true), 10.0);
        assert_eq!(permit.record_route("worker:own.account.workers.dev", 11.0, true), 0.0);
        assert!(gate.route_available(2, "worker:own.account.workers.dev", 11.0));
        drop(permit);
        assert!(!gate.route_available(2, "cf:a.example", 15.0));
        assert!(gate.route_available(2, "cf:b.example", 15.0));
        assert!(gate.route_available(2, "worker:a.example", 15.0));
        assert!(gate.acquire(2, 15.0).is_ok());
        gate.reset();
        assert!(gate.route_available(2, "cf:a.example", 15.0));
    }

    #[test]
    fn successful_attempt_resets_failure_history() {
        let gate = MediaCfGate::default();
        let p = gate.acquire(2, 0.0).unwrap();
        p.record_route("cf:a.example", 1.0, true);
        drop(p);
        let good = gate.acquire(2, 32.0).unwrap();
        good.record_route("cf:a.example", 33.0, false);
        drop(good);
        let bad = gate.acquire(2, 34.0).unwrap();
        assert_eq!(bad.record_route("cf:a.example", 35.0, true), 10.0);
    }
}

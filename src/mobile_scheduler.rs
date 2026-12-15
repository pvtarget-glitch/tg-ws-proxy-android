//! Separate mobile setup quotas and lifetime media admission.
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const MEDIA: usize = 4;
const RETRIES: usize = 2;
const CHAT: usize = 3;

pub struct Scheduler {
    pub direct_media: crate::telegram_media::Routes,
    pub stop: CancellationToken,
    pub sessions: Arc<crate::media_limit::Gate>,
    media: Semaphore,
    retry: Semaphore,
    chat: Semaphore,
    pool: Semaphore,
    next: Mutex<Option<Instant>>,
    failures: AtomicUsize,
    waiting: AtomicUsize,
}

struct Waiting<'a>(&'a AtomicUsize);
impl Drop for Waiting<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, Relaxed); }
}

pub struct Slot<'a> {
    _lane: SemaphorePermit<'a>,
    _retry: Option<SemaphorePermit<'a>>,
}

impl Scheduler {
    fn new() -> Self {
        Self {
            stop: CancellationToken::new(),
            direct_media: Default::default(),
            sessions: Arc::new(crate::media_limit::Gate::configured()),
            media: Semaphore::new(MEDIA),
            retry: Semaphore::new(RETRIES),
            chat: Semaphore::new(CHAT),
            pool: Semaphore::new(1),
            next: Mutex::new(None),
            failures: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
        }
    }

    pub async fn chat(&self, background: bool) -> Option<SemaphorePermit<'_>> {
        let lane = if background { &self.pool } else { &self.chat };
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => None,
            p = lane.acquire() => p.ok(),
        }
    }

    pub async fn media(&self, retry: bool) -> Option<Slot<'_>> {
        let start = Instant::now();
        self.waiting.fetch_add(1, Relaxed);
        let _waiting = Waiting(&self.waiting);
        let acquire = async {
            // Reserve retry capacity first so retries cannot occupy every media slot.
            let extra = if retry { Some(self.retry.acquire().await.ok()?) } else { None };
            // FIFO pacing. A cancelled waiter leaves no future reservation.
            let mut next = self.next.lock().await;
            if let Some(at) = *next { tokio::time::sleep_until(at).await; }
            // Do not occupy a network slot during a pacing sleep.
            let lane = self.media.acquire().await.ok()?;
            let delay = 120 + 30 * self.failures.load(Relaxed).min(4) as u64;
            *next = Some(Instant::now() + Duration::from_millis(delay));
            drop(next);
            crate::ldebug!("ARCH SCHED event=admit retry={} wait_ms={} spacing_ms={} used={}",
                retry, start.elapsed().as_millis(), delay, MEDIA - self.media.available_permits());
            Some(Slot { _lane: lane, _retry: extra })
        };
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => None,
            p = acquire => p,
        }
    }

    pub fn outcome(&self, ok: bool) {
        let _ = self.failures.fetch_update(Relaxed, Relaxed, |n|
            Some(if ok { n.saturating_sub(2) } else { (n + 1).min(4) }));
    }

    pub fn queued(&self) -> usize { self.waiting.load(Relaxed) }
}

static CURRENT: Lazy<RwLock<Arc<Scheduler>>> =
    Lazy::new(|| RwLock::new(Arc::new(Scheduler::new())));

pub fn current() -> Arc<Scheduler> { CURRENT.read().clone() }

pub fn network_changed() {
    // Drop old setup work, but keep counting surviving active mobile relays.
    let mut current = CURRENT.write();
    let mut fresh = Scheduler::new();
    fresh.sessions = current.sessions.clone();
    let old = std::mem::replace(&mut *current, Arc::new(fresh));
    drop(current);
    old.stop.cancel();
}

pub fn reset() {
    let old = std::mem::replace(&mut *CURRENT.write(), Arc::new(Scheduler::new()));
    old.stop.cancel();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alpha_eight_media_are_spaced_and_chat_is_independent() {
        let s = Arc::new(Scheduler::new());
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let scheduler = s.clone();
            jobs.spawn(async move {
                let _p = scheduler.media(false).await.unwrap();
                let start = Instant::now();
                tokio::time::sleep(Duration::from_secs(2)).await;
                start
            });
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(s.media.available_permits(), 0);
        assert_eq!(s.queued(), 4);
        let now = Instant::now();
        let _chat = s.chat(false).await.unwrap();
        assert_eq!(now, Instant::now());
        let mut times = Vec::new();
        while let Some(t) = jobs.join_next().await { times.push(t.unwrap()); }
        times.sort();
        assert_eq!(times.len(), 8);
        assert!(times.windows(2).all(|p| p[1] - p[0] >= Duration::from_millis(120)));
        assert_eq!(s.media.available_permits(), MEDIA);
        assert_eq!(s.queued(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn alpha_retry_limit_cancellation_and_network_reset() {
        let s = Scheduler::new();
        let _a = s.media(true).await.unwrap();
        let _b = s.media(true).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), s.media(true)).await.is_err());
        assert_eq!(s.queued(), 0);
        let _fresh = s.media(false).await.unwrap();
        s.stop.cancel();
        assert!(s.media(true).await.is_none());
        assert!(s.chat(false).await.is_none());
        assert_eq!(s.queued(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn alpha_admission_slows_after_failures_and_recovers() {
        let s = Scheduler::new();
        for _ in 0..10 { s.outcome(false); }
        drop(s.media(false).await.unwrap());
        let start = Instant::now();
        s.outcome(true);
        s.outcome(true);
        drop(s.media(false).await.unwrap());
        assert!(start.elapsed() >= Duration::from_millis(240));
        let next = Instant::now();
        drop(s.media(false).await.unwrap());
        assert!(next.elapsed() < Duration::from_millis(150));
    }
}


#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn alpha2_pacing_wait_does_not_reserve_an_idle_socket() {
    let scheduler = Scheduler::new();
    let _first = scheduler.media(false).await.unwrap();
    let next = scheduler.media(false);
    tokio::pin!(next);
    tokio::select! {
        _ = &mut next => panic!("missing pacing"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    assert_eq!(scheduler.media.available_permits(), MEDIA - 1);
    assert_eq!(scheduler.queued(), 1);
    let _second = next.await.unwrap();
    assert_eq!(scheduler.media.available_permits(), MEDIA - 2);
}

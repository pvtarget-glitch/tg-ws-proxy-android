//! Admission for the full lifetime of a mobile media relay, including setup.
//! Changing demand never revokes a permit from a live download.
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::sync::{Mutex, Notify};
use tokio::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

static MODE: AtomicUsize = AtomicUsize::new(1);

#[unsafe(no_mangle)]
pub extern "C" fn SetMediaSessionLimit(value: i32) {
    MODE.store(match value { 0 | 2 | 4 => value as usize, _ => 1 }, SeqCst);
}

pub struct Gate {
    mode: usize,
    used: AtomicUsize,
    waiting: AtomicUsize,
    fifo: Mutex<()>,
    changed: Notify,
}

pub struct Lease<'a>(&'a Gate);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, SeqCst);
        self.0.changed.notify_one();
    }
}

struct Queue<'a>(&'a Gate);
impl Drop for Queue<'_> {
    fn drop(&mut self) { self.0.waiting.fetch_sub(1, SeqCst); }
}

impl Gate {
    pub fn configured() -> Self { Self::new(MODE.load(SeqCst)) }
    fn new(mode: usize) -> Self {
        Self { mode, used: AtomicUsize::new(0), waiting: AtomicUsize::new(0),
            fifo: Mutex::new(()), changed: Notify::new() }
    }

    pub fn stats(&self) -> [usize; 3] {
        [self.mode, self.used.load(SeqCst), self.waiting.load(SeqCst)]
    }

    fn can_enter(&self, waited: Duration, flowing: usize) -> bool {
        let used = self.used.load(SeqCst);
        match self.mode {
            0 => true,
            1 => used < 3 || (used < 5 && flowing < 3 &&
                waited >= Duration::from_secs(if used == 3 { 2 } else { 4 })),
            limit => used < limit,
        }
    }

    pub async fn acquire(&self, stop: &CancellationToken) -> Option<Lease<'_>> {
        let start = Instant::now();
        self.waiting.fetch_add(1, SeqCst);
        let _queue = Queue(self);
        let wait = async {
            // Only the FIFO head can increment used. Drops can only decrease it.
            let _head = self.fifo.lock().await;
            loop {
                let elapsed = start.elapsed();
                let flowing = if self.mode == 1 && elapsed >= Duration::from_secs(2) {
                    crate::transfer_report::flowing()
                } else { 0 };
                if self.can_enter(elapsed, flowing) {
                    let used = self.used.fetch_add(1, SeqCst) + 1;
                    crate::linfo!("ARCH MEDIA event=lease mode={} used={} waited_ms={}",
                        self.mode, used, elapsed.as_millis());
                    return Lease(self);
                }
                tokio::select! {
                    _ = self.changed.notified() => (),
                    _ = tokio::time::sleep(Duration::from_millis(250)), if self.mode == 1 => (),
                }
            }
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => None,
            lease = wait => Some(lease),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn alpha3_limit_survives_setup_and_releases_on_drop() {
        let gate = Gate::new(2);
        let stop = CancellationToken::new();
        let a = gate.acquire(&stop).await.unwrap();
        let _b = gate.acquire(&stop).await.unwrap();
        let c = gate.acquire(&stop);
        tokio::pin!(c);
        assert!(tokio::time::timeout(Duration::from_secs(5), &mut c).await.is_err());
        assert_eq!(gate.stats(), [2,2,1]);
        drop(a);
        let _c = c.await.unwrap();
        assert_eq!(gate.stats(), [2,2,0]);
        stop.cancel();
        assert!(gate.acquire(&stop).await.is_none());
        assert_eq!(gate.stats(), [2,2,0]);
    }

    #[test]
    fn alpha3_adaptive_limit_uses_demand_and_never_exceeds_five() {
        let gate = Gate::new(1);
        gate.used.store(3, SeqCst);
        assert!(!gate.can_enter(Duration::from_secs(1), 0));
        assert!(!gate.can_enter(Duration::from_secs(5), 3));
        assert!(gate.can_enter(Duration::from_secs(2), 2));
        gate.used.store(4, SeqCst);
        assert!(!gate.can_enter(Duration::from_secs(3), 1));
        assert!(gate.can_enter(Duration::from_secs(4), 1));
        gate.used.store(5, SeqCst);
        assert!(!gate.can_enter(Duration::from_secs(60), 0));
        let unlimited = Gate::new(0);
        unlimited.used.store(12, SeqCst);
        assert!(unlimited.can_enter(Duration::ZERO, 12));
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn alpha3_wait_cancel_preserves_live_relays_and_chat() {
    let gate = Gate::new(2);
    let stop = CancellationToken::new();
    let a = gate.acquire(&stop).await.unwrap();
    let b = gate.acquire(&stop).await.unwrap();
    let wait = gate.acquire(&stop);
    tokio::pin!(wait);
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut wait).await.is_err());
    let scheduler = crate::mobile_scheduler::current();
    let now = Instant::now();
    let _chat = scheduler.chat(false).await.unwrap();
    assert_eq!(now, Instant::now());
    stop.cancel();
    assert!(wait.await.is_none());
    assert_eq!(gate.stats(), [2,2,0]);
    drop((a,b));
    assert_eq!(gate.stats(), [2,0,0]);
}

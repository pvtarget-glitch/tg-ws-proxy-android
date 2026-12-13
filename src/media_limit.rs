//! Mobile media admission. A lease is held from setup through the end
//! of the relay. Scheduling decisions never revoke a live lease.
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

static MODE: AtomicUsize = AtomicUsize::new(1);

#[unsafe(no_mangle)]
pub extern "C" fn SetMediaSessionLimit(value: i32) {
    MODE.store(match value { 0 | 2 | 4 => value as usize, _ => 1 }, SeqCst);
}

#[derive(Default)]
struct State {
    next: u64,
    live: BTreeMap<i32, usize>,
    queue: VecDeque<Request>,
}

struct Request {
    id: u64,
    dc: i32,
    start: Instant,
}

impl State {
    fn used(&self) -> usize { self.live.values().sum() }

    fn eligible(&self, mode: usize, now: Instant, flowing: usize) -> Option<u64> {
        let used = self.used();
        let first = self.queue.front()?;
        if mode != 1 {
            return (mode == 0 || used < mode).then_some(first.id);
        }
        if used >= 5 { return None; }
        // Give a DC without a session one turn, while keeping FIFO within
        // each DC and protecting older clients from repeated overtaking.
        let age = now.saturating_duration_since(first.start);
        let unserved = self.queue.iter().find(|q| !self.live.contains_key(&q.dc));
        let next = if age < Duration::from_secs(3) { unserved.unwrap_or(first) } else { first };
        if used < 3 { return Some(next.id); }
        if used == 3 {
            return (age >= Duration::from_millis(1500)).then_some(next.id);
        }
        // The fifth place can serve another DC even if the FIFO head is
        // ineligible. Otherwise only expand when some connections are quiet.
        if age >= Duration::from_secs(3) && flowing < 4 { return Some(first.id); }
        unserved.filter(|q| now.saturating_duration_since(q.start) >= Duration::from_millis(750))
            .map(|q| q.id)
    }
}

pub struct Gate {
    mode: usize,
    state: Mutex<State>,
    changed: Notify,
}

pub struct Lease<'a>(&'a Gate, i32);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        if let Some(n) = state.live.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 { state.live.remove(&self.1); }
        }
        drop(state);
        self.0.changed.notify_waiters();
    }
}

struct Queue<'a>(&'a Gate, u64);
impl Drop for Queue<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        if let Some(i) = state.queue.iter().position(|q| q.id == self.1) {
            state.queue.remove(i);
            drop(state);
            self.0.changed.notify_waiters();
        }
    }
}

impl Gate {
    pub fn configured() -> Self { Self::new(MODE.load(SeqCst)) }
    fn new(mode: usize) -> Self {
        Self { mode, state: Mutex::new(State::default()), changed: Notify::new() }
    }

    pub fn stats(&self) -> [usize; 3] {
        let state = self.state.lock();
        [self.mode, state.used(), state.queue.len()]
    }

    pub fn oldest_ms(&self) -> u64 {
        self.state.lock().queue.front().map_or(0, |q| q.start.elapsed().as_millis() as u64)
    }

    pub async fn acquire(&self, dc: i32, stop: &CancellationToken) -> Option<Lease<'_>> {
        let start = Instant::now();
        let id = {
            let mut s = self.state.lock();
            s.next += 1;
            let id = s.next;
            s.queue.push_back(Request { id, dc, start });
            id
        };
        let _queue = Queue(self, id);
        loop {
            if stop.is_cancelled() { return None; }
            // Register before inspecting the queue. Never lock the report
            // while holding the gate: the stats snapshot takes the reverse order.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let flowing = if self.mode == 1 { crate::transfer_report::flowing() } else { 0 };
            let admitted = {
                let mut s = self.state.lock();
                if s.eligible(self.mode, Instant::now(), flowing) == Some(id) {
                    s.queue.retain(|q| q.id != id);
                    *s.live.entry(dc).or_default() += 1;
                    Some(s.used())
                } else { None }
            };
            if let Some(used) = admitted {
                let lease = Lease(self, dc);
                self.changed.notify_waiters();
                crate::linfo!("ARCH MEDIA event=lease mode={} dc={} used={} waited_ms={} flowing={}",
                    self.mode, dc, used, start.elapsed().as_millis(), flowing);
                return Some(lease);
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => return None,
                _ = &mut changed => (),
                _ = tokio::time::sleep(Duration::from_millis(250)), if self.mode == 1 => (),
            }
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
        let a = gate.acquire(2, &stop).await.unwrap();
        let _b = gate.acquire(2, &stop).await.unwrap();
        let c = gate.acquire(2, &stop);
        tokio::pin!(c);
        assert!(tokio::time::timeout(Duration::from_secs(5), &mut c).await.is_err());
        assert_eq!(gate.stats(), [2,2,1]);
        drop(a);
        let _c = c.await.unwrap();
        assert_eq!(gate.stats(), [2,2,0]);
        stop.cancel();
        assert!(gate.acquire(2, &stop).await.is_none());
        assert_eq!(gate.stats(), [2,2,0]);
    }

    #[tokio::test(start_paused = true)]
    async fn alpha4_admit_fourth_without_retiring_active_relays() {
        let gate = Gate::new(1);
        let stop = CancellationToken::new();
        let mut leases = Vec::new();
        for _ in 0..3 { leases.push(gate.acquire(2, &stop).await.unwrap()); }
        let start = Instant::now();
        leases.push(gate.acquire(2, &stop).await.unwrap());
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
        assert_eq!(gate.stats(), [1,4,0]);
        leases.push(gate.acquire(4, &stop).await.unwrap());
        assert_eq!(gate.stats(), [1,5,0]);
        assert!(tokio::time::timeout(Duration::from_secs(8), gate.acquire(2, &stop)).await.is_err());
        assert_eq!(gate.stats(), [1,5,0]);
        drop(leases);
        assert_eq!(gate.stats(), [1,0,0]);
    }

    #[test]
    fn alpha4_fourth_starts_even_when_all_three_are_busy() {
        let start = Instant::now();
        let mut s = State::default();
        s.live.insert(2, 3);
        s.queue.push_back(Request {id: 1, dc: 2, start});
        assert_eq!(s.eligible(1, start + Duration::from_secs(1), 3), None);
        assert_eq!(s.eligible(1, start + Duration::from_millis(1500), 3), Some(1));
        s.live.insert(2, 4);
        assert_eq!(s.eligible(1, start + Duration::from_secs(3), 4), None);
        assert_eq!(s.eligible(1, start + Duration::from_secs(3), 3), Some(1));
        s.live.insert(2, 5);
        assert_eq!(s.eligible(1, start + Duration::from_secs(60), 0), None);
        assert_eq!(s.eligible(0, start, 0), Some(1));
    }

    #[test]
    fn alpha4_fifth_place_for_unserved_dc_and_fifo_for_fixed_modes() {
        let start = Instant::now();
        let mut s = State::default();
        s.live.insert(2, 4);
        for (id, dc) in [(1,2), (2,4), (3,4)] {
            s.queue.push_back(Request {id,dc,start});
        }
        let now = start + Duration::from_secs(1);
        assert_eq!(s.eligible(1, now, 4), Some(2));
        assert_eq!(s.eligible(4, now, 4), None);
        s.live.insert(2, 1);
        assert_eq!(s.eligible(4, now, 1), Some(1));
        assert_eq!(s.eligible(1, now, 1), Some(2));
        assert_eq!(s.eligible(1, start + Duration::from_secs(3), 1), Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn alpha4_cancelled_head_cannot_block_next_waiter() {
        let gate = Gate::new(2);
        let stop = CancellationToken::new();
        let first = gate.acquire(2, &stop).await.unwrap();
        let _second = gate.acquire(2, &stop).await.unwrap();
        let cancel = CancellationToken::new();
        let head = gate.acquire(4, &cancel);
        let tail = gate.acquire(2, &stop);
        tokio::pin!(head, tail);
        for task in [&mut head, &mut tail] {
            assert!(tokio::time::timeout(Duration::from_millis(10), task).await.is_err());
        }
        assert_eq!(gate.stats(), [2,2,2]);
        cancel.cancel();
        assert!(head.await.is_none());
        drop(first);
        let _new = tokio::time::timeout(Duration::from_millis(10), tail).await.unwrap().unwrap();
        assert_eq!(gate.stats(), [2,2,0]);
    }

}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn alpha3_wait_cancel_preserves_live_relays_and_chat() {
    let gate = Gate::new(2);
    let stop = CancellationToken::new();
    let a = gate.acquire(2, &stop).await.unwrap();
    let b = gate.acquire(2, &stop).await.unwrap();
    let wait = gate.acquire(2, &stop);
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

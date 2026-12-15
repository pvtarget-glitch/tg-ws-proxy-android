use crate::cfproxy::*;
use crate::config::*;
use crate::crypto::*;
use crate::faketls;
use crate::ws::*;
use crate::media_cf::{suspicious_media_cf_end, MediaCfPermit, MEDIA_CF_GATE};
use crate::pool_policy::{
    early_upstream_close, idle_reuse_max_secs, pool_entry_reusable,
    refill_backoff_secs, refill_batch_size, target_cooldown_remaining_secs,
};
use crate::transport_policy::DirectFailure;
use crate::{ldebug, linfo, lwarn};
use byteorder::{ByteOrder, LittleEndian};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Fronting flag — proxy/pool.py::_WsPool.try_fronting_first (начинается true)
// ---------------------------------------------------------------------------

static TRY_FRONTING_FIRST: AtomicBool = AtomicBool::new(true);

pub fn ws_pool_fronting_first() -> bool {
    TRY_FRONTING_FIRST.load(Ordering::Relaxed)
}

pub fn set_ws_pool_fronting_first(v: bool) {
    TRY_FRONTING_FIRST.store(v, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

pub fn resolve_configured_target(dc: i32, is_media: bool) -> Option<String> {
    let map = DC_OPT.read();
    if is_media {
        if let Some(t) = map.get(&(-dc)) {
            if !t.is_empty() {
                return Some(t.clone());
            }
        }
    }
    if let Some(t) = map.get(&dc) {
        if !t.is_empty() {
            return Some(t.clone());
        }
    }
    None
}

pub fn resolve_fallback_target(dc: i32, _is_media: bool, is_test: bool) -> String {
    if is_test {
        DC_TEST_IPS
            .get(&dc)
            .map(|s| s.to_string())
            .unwrap_or_default()
    } else {
        DC_DEFAULT_IPS
            .get(&dc)
            .map(|s| s.to_string())
            .unwrap_or_default()
    }
}

pub fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let mut effective_dc = dc;
    if let Some(o) = DC_OVERRIDES.get(&dc) {
        effective_dc = *o;
    }
    if is_media {
        vec![
            format!("kws{}-1.web.telegram.org", effective_dc),
            format!("kws{}.web.telegram.org", effective_dc),
        ]
    } else {
        vec![
            format!("kws{}.web.telegram.org", effective_dc),
            format!("kws{}-1.web.telegram.org", effective_dc),
        ]
    }
}

/// The legacy Worker WebSocket route is used for chats; personal media
/// uses cf_h2 instead. Keep the existing validated DC query format.
pub fn worker_ws_path(dc: i32, _is_media: bool, fallback_dst: &str) -> Option<String> {
    let expected = *DC_DEFAULT_IPS.get(&dc)?;
    if fallback_dst != expected {
        return None;
    }
    Some(format!("/apiws?dst={}&dc={}", expected, dc))
}

#[cfg(test)]
mod worker_tcp_path_tests {
    use super::*;

    #[test]
    fn chat_and_media_use_same_validated_dc_endpoint() {
        for dc in [1, 2, 3, 4, 5, 203] {
            let dst = DC_DEFAULT_IPS[&dc];
            let expected = format!("/apiws?dst={}&dc={}", dst, dc);
            assert_eq!(worker_ws_path(dc, false, dst), Some(expected.clone()));
            assert_eq!(worker_ws_path(dc, true, dst), Some(expected));
        }
        assert!(worker_ws_path(2, true, "").is_none());
        assert!(worker_ws_path(2, false, "127.0.0.1").is_none());
        assert!(worker_ws_path(2, true, DC_DEFAULT_IPS[&4]).is_none());
        assert!(worker_ws_path(9, true, "149.154.167.51").is_none());
    }
}

pub fn ws_path_for(is_test: bool) -> &'static str {
    if is_test {
        WS_PATH_TEST
    } else {
        WS_PATH
    }
}

pub fn media_tag(is_media: bool) -> &'static str {
    if is_media {
        " media"
    } else {
        ""
    }
}

pub fn is_media_int(b: bool) -> i32 {
    if b {
        1
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// WsPool — порт proxy/pool.py::_WsPool
// refilling-backoff (1s..3600s), rotation протухших, fronting-first.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DcSlot {
    pub dc: i32,
    pub is_media: i32,
}

pub struct PoolEntry {
    pub ws: RawWebSocket,
    pub created: f64, // monotonic, как time.monotonic() в оригинале
}

struct SlotState {
    queue: Mutex<VecDeque<PoolEntry>>,
    refilling: AtomicI32,
}

pub struct WsPool {
    slots: Mutex<HashMap<DcSlot, Arc<SlotState>>>,
    rotating: Mutex<HashSet<DcSlot>>,
    refill_failures: Mutex<HashMap<DcSlot, (u32, f64)>>,
    generation: AtomicU64,
    cancel_token: CancellationToken,
}

fn background_direct_pool_allowed() -> bool {
    !(MOBILE_NETWORK.load(Ordering::Relaxed)
        && CFPROXY_ENABLED.load(Ordering::Relaxed)
        && !MANUAL_DIRECT_SELECTED.load(Ordering::Relaxed))
}

impl WsPool {
    pub fn new(cancel_token: CancellationToken) -> WsPool {
        WsPool {
            slots: Mutex::new(HashMap::new()),
            rotating: Mutex::new(HashSet::new()),
            refill_failures: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            cancel_token,
        }
    }

    async fn get_slot(&self, slot: DcSlot) -> Arc<SlotState> {
        let mut map = self.slots.lock().await;
        map.entry(slot)
            .or_insert_with(|| {
                Arc::new(SlotState {
                    queue: Mutex::new(VecDeque::with_capacity(16)),
                    refilling: AtomicI32::new(0),
                })
            })
            .clone()
    }

    pub async fn get(
        self: &Arc<Self>,
        dc: i32,
        is_media: bool,
        target_ip: String,
        domains: Vec<String>,
    ) -> Option<RawWebSocket> {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let state = self.get_slot(slot).await;
        let now = now_monotonic();

        let mut ws: Option<RawWebSocket> = None;
        {
            let mut q = state.queue.lock().await;
            while let Some(entry) = q.pop_front() {
                let age = now - entry.created;
                if !pool_entry_reusable(age, is_media, entry.ws.is_closed()) {
                    ldebug!("ARCH POOL event=discard dc={} media={} ws_id={} age_ms={} limit_ms={} reason={}",
                        dc, is_media, entry.ws.diagnostic_id(), (age.max(0.0) * 1000.0) as u64,
                        (idle_reuse_max_secs(is_media) * 1000.0) as u64,
                        if entry.ws.is_closed() { "locally_closed" } else { "idle_age_limit" });
                    let e = entry;
                    tokio::spawn(async move {
                        e.ws.close().await;
                    });
                    continue;
                }
                STATS.pool_hits.fetch_add(1, Ordering::Relaxed);
                ldebug!(
                    "RC3 POOL event=checkout ws_id={} DC{}{} (age={:.1}s, left={})",
                    entry.ws.diagnostic_id(),
                    dc,
                    if is_media { "m" } else { "" },
                    age,
                    q.len()
                );
                ws = Some(entry.ws);
                break;
            }
            if ws.is_none() {
                STATS.pool_misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        if ws.is_some() {
            self.report_success(dc, is_media).await;
        }
        self.schedule_refill(slot, target_ip, domains).await;
        ws
    }

    async fn schedule_refill(
        self: &Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
    ) {
        if !background_direct_pool_allowed() {
            ldebug!("ARCH POOL event=refill_skip dc={} media={} reason=mobile_cf", slot.dc, slot.is_media != 0);
            return;
        }
        // Selected upstream sessions never use speculative direct sockets.
        if (slot.is_media != 0 && personal_worker_configured())
            || upstream_for(slot.is_media != 0).is_some() || builtin_direct_mode().is_some() { return; }
        // A confirmed TCP/WS network timeout for this target has already
        // caused a remote cooldown. Do not spend background slots probing
        // the same unavailable path while client sessions need capacity.
        let remaining = target_cooldown_remaining_secs(
            now_monotonic(), IP_FAIL_UNTIL.read().get(&target_ip).copied()
        );
        if remaining > 0.0 {
            ldebug!("ARCH POOL event=defer_target_cooldown dc={} media={} remaining_ms={}",
                slot.dc, slot.is_media != 0, (remaining * 1000.0) as u64);
            return;
        }
        // Backoff как в оригинале: не раньше _refill_after.
        {
            let failures = self.refill_failures.lock().await;
            if let Some((_, after)) = failures.get(&slot) {
                if now_monotonic() < *after {
                    return;
                }
            }
        }
        let state = self.get_slot(slot).await;
        if state
            .refilling
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        // pool_size <= 0 — преконнект отключён (как pool_size=0 в оригинале).
        if POOL_SIZE.load(Ordering::Relaxed) <= 0 {
            state.refilling.store(0, Ordering::SeqCst);
            return;
        }
        let pool = self.clone();
        spawn_refill_task(pool, slot, state, target_ip, domains);
    }

    async fn refill(
        self: Arc<Self>,
        slot: DcSlot,
        state: Arc<SlotState>,
        target_ip: String,
        domains: Vec<String>,
    ) {
        let _guard = RefillGuard {
            state: state.clone(),
        };
        if !background_direct_pool_allowed() { return; }
        let cur_len = state.queue.lock().await.len();
        let pool_sz = POOL_SIZE.load(Ordering::Relaxed).max(0) as usize;
        if cur_len >= pool_sz || pool_sz == 0 {
            return;
        }
        let needed = pool_sz - cur_len;
        let planned = refill_batch_size(needed);
        let generation = self.generation.load(Ordering::SeqCst);
        ldebug!("ARCH POOL event=refill_batch dc={} media={} needed={} scheduled={} generation={}",
            slot.dc, slot.is_media != 0, needed, planned, generation);

        // No spawn-per-missing-connection storm. At most two sequential dials
        // per DC slot; failures stop the batch and trigger a measured backoff.
        // Other slots remain concurrent, bounded by the global dial scheduler.
        let mut connected = 0;
        let mut attempted = 0;
        for _ in 0..planned {
            if self.cancel_token.is_cancelled()
                || !background_direct_pool_allowed()
                || (slot.is_media != 0 && personal_worker_configured())
                || upstream_for(slot.is_media != 0).is_some()
                || builtin_direct_mode().is_some()
                || generation != self.generation.load(Ordering::SeqCst)
            {
                break;
            }
            let remaining = target_cooldown_remaining_secs(
                now_monotonic(), IP_FAIL_UNTIL.read().get(&target_ip).copied()
            );
            if remaining > 0.0 {
                ldebug!("ARCH POOL event=stop_batch_target_cooldown dc={} media={} remaining_ms={}",
                    slot.dc, slot.is_media != 0, (remaining * 1000.0) as u64);
                break;
            }
            attempted += 1;
            let result = tokio::select! {
                _ = self.cancel_token.cancelled() => None,
                r = connect_one_ws(&target_ip, &domains) => r,
            };
            let ws = match result {
                Some(ws) => ws,
                None => break, // Do not fill the queue with speculative retries.
            };
            let mut q = state.queue.lock().await;
            if generation != self.generation.load(Ordering::SeqCst) {
                drop(q);
                ws.close().await;
                break; // Network changed during dial; discard the old path.
            }
            if q.len() < pool_sz {
                ldebug!("RC3 POOL event=insert dc={} media={} ws_id={}",
                    slot.dc, slot.is_media != 0, ws.diagnostic_id());
                q.push_back(PoolEntry { ws, created: now_monotonic() });
                connected += 1;
            } else {
                drop(q);
                ws.close().await;
            }
        }
        ldebug!("ARCH POOL event=batch_done dc={} media={} attempted={} connected={}",
            slot.dc, slot.is_media != 0, attempted, connected);
        // A stale or disabled background attempt should not score a
        // network failure, including when CF mode was selected mid-batch.
        if generation != self.generation.load(Ordering::SeqCst) || !background_direct_pool_allowed() {
            return;
        }

        if connected > 0 {
            self.report_success(slot.dc, slot.is_media != 0).await;
            // WS до этого DC реально работает: снимаем блэклист и cooldown,
            // поставленные по одиночному таймауту/редиректу (было: до
            // перезапуска / на час).
            let key = DcKey::new(slot.dc, slot.is_media != 0, false);
            let unblocked = WS_BLACKLIST.write().remove(&key).is_some();
            let uncooled = IP_FAIL_UNTIL.write().remove(&target_ip).is_some();
            DC_FAIL_UNTIL.write().remove(&key);
            if unblocked || uncooled {
                linfo!(
                    "WS pool DC{}{}: WS снова работает, блокировка снята",
                    slot.dc,
                    if slot.is_media != 0 { "m" } else { "" }
                );
            }
            self.schedule_rotation(slot, target_ip, domains).await;
        } else {
            // Slow/failed networks get an increasing, capped refill pause.
            let mut failures = self.refill_failures.lock().await;
            let count = failures.get(&slot).map(|(c, _)| *c).unwrap_or(0) + 1;
            let delay = refill_backoff_secs(count, ws_pool_refill_backoff_max());
            failures.insert(slot, (count, now_monotonic() + delay));
            drop(failures);
            linfo!(
                "WS pool refill failed for DC{}{}, retry in {:.0}s",
                slot.dc,
                if slot.is_media != 0 { "m" } else { "" },
                delay
            );
        }
        ldebug!(
            "WS pool refilled DC{}{}: {} ready",
            slot.dc,
            if slot.is_media != 0 { "m" } else { "" },
            state.queue.lock().await.len()
        );
    }

    /// Сбросить пул слота: соединение из него оказалось закрытым (обычно после
    /// обрыва связи сервер закрывает разом и те, что лежат в пуле). Без сброса
    /// каждое следующее подключение брало ещё одно мёртвое соединение и теряло
    /// на нём до 2 с.
    pub async fn drain(&self, dc: i32, is_media: bool) {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let state = self.get_slot(slot).await;
        let dead: Vec<_> = state.queue.lock().await.drain(..).collect();
        if !dead.is_empty() {
            ldebug!("RC3 POOL event=drain dc={} media={} remaining_ids={:?}",
                dc, is_media, dead.iter().map(|e| e.ws.diagnostic_id()).collect::<Vec<_>>());
            linfo!(
                "WS pool DC{}{}: соединение из пула оказалось закрытым, сбрасываю ещё {}",
                dc,
                if is_media { "m" } else { "" },
                dead.len()
            );
            tokio::spawn(async move {
                for e in dead {
                    e.ws.close().await;
                }
            });
        }
    }

    pub async fn report_success(&self, dc: i32, is_media: bool) {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        self.refill_failures.lock().await.remove(&slot);
    }

    async fn schedule_rotation(
        self: &Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
    ) {
        {
            let mut rotating = self.rotating.lock().await;
            if rotating.contains(&slot) {
                return;
            }
            rotating.insert(slot);
        }
        let pool = self.clone();
        let cancel = self.cancel_token.clone();
        spawn_rotate_task(pool, slot, target_ip, domains, cancel);
    }

    async fn rotate(
        self: Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
        cancel: CancellationToken,
    ) {
        loop {
            // Спим до ближайшего протухания, но не реже CHECK_INTERVAL.
            let sleep_dur = {
                let map = self.slots.lock().await;
                match map.get(&slot) {
                    Some(state) => {
                        let q = state.queue.lock().await;
                        if q.is_empty() {
                            None
                        } else {
                            let now = now_monotonic();
                            let min_expires = q
                                .iter()
                                .map(|e| e.created + idle_reuse_max_secs(slot.is_media != 0))
                                .fold(f64::INFINITY, f64::min);
                            Some((min_expires - now).clamp(0.0, WS_POOL_CHECK_INTERVAL))
                        }
                    }
                    None => None,
                }
            };
            let sleep_dur = match sleep_dur {
                Some(d) => d,
                None => break,
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs_f64(sleep_dur)) => {}
            }

            let now = now_monotonic();
            let expired_count: usize;
            let ready_count: usize;
            {
                let map = self.slots.lock().await;
                let state = match map.get(&slot) {
                    Some(s) => s.clone(),
                    None => break,
                };
                let mut q = state.queue.lock().await;
                let mut ready = VecDeque::with_capacity(q.len());
                let mut expired = Vec::new();
                while let Some(e) = q.pop_front() {
                    if !pool_entry_reusable(now - e.created, slot.is_media != 0, e.ws.is_closed()) {
                        expired.push(e.ws);
                    } else {
                        ready.push_back(e);
                    }
                }
                expired_count = expired.len();
                *q = ready;
                ready_count = q.len();
                for ws in expired {
                    tokio::spawn(async move {
                        ws.close().await;
                    });
                }
            }
            if expired_count > 0 {
                ldebug!(
                    "WS pool rotated DC{}{}: {} stale, {} ready",
                    slot.dc,
                    if slot.is_media != 0 { "m" } else { "" },
                    expired_count,
                    ready_count
                );
            }
            let pool_sz = POOL_SIZE.load(Ordering::Relaxed).max(0) as usize;
            if ready_count == 0 {
                break;
            }
            if ready_count < pool_sz {
                self.schedule_refill(slot, target_ip.clone(), domains.clone())
                    .await;
            }
        }
        self.rotating.lock().await.remove(&slot);
    }

    pub async fn warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        if !background_direct_pool_allowed() {
            linfo!("ARCH POOL event=warmup_skip reason=mobile_cf");
            return;
        }
        let mut ndcs = 0;
        for (dc, target_ip) in dc_opt_map {
            if target_ip.is_empty() {
                continue;
            }
            ndcs += 1;
            for is_media in [false, true] {
                let domains = ws_domains(*dc, is_media);
                let slot = DcSlot {
                    dc: *dc,
                    is_media: is_media_int(is_media),
                };
                self.schedule_refill(slot, target_ip.clone(), domains).await;
            }
        }
        linfo!("WS pool warmup started for {} DC(s)", ndcs);
    }

    pub async fn idle_count(&self) -> usize {
        let map = self.slots.lock().await;
        let mut count = 0;
        for s in map.values() {
            count += s.queue.lock().await.len();
        }
        count
    }

    pub async fn close_all(&self) {
        let map = self.slots.lock().await;
        for s in map.values() {
            let mut q = s.queue.lock().await;
            for e in q.drain(..) {
                tokio::spawn(async move {
                    e.ws.close().await;
                });
            }
        }
    }

    // Keep active sessions alive, but discard idle sockets created under the
    // old Android default network. A generation protects against stale dials
    // completing after the callback.
    pub async fn network_changed(self: &Arc<Self>) {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.close_all().await;
        self.refill_failures.lock().await.clear();
        set_ws_pool_fronting_first(true);
        linfo!("ARCH POOL event=network_changed generation={} idle_drained=true", generation);
        // Existing refill jobs release their own in-flight guards when done.
        // Follow-up warmup retries allow them to finish without racing resets.
        let pool = self.clone();
        let cancel = self.cancel_token.clone();
        let dc_map = DC_OPT.read().clone();
        tokio::spawn(async move {
            for wait in [2, 12, 20] {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
                }
                if generation != pool.generation.load(Ordering::SeqCst) {
                    return; // A newer network change owns warmup.
                }
                pool.warmup(&dc_map).await;
            }
        });
    }

    pub async fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.close_all().await;
        self.slots.lock().await.clear();
        self.rotating.lock().await.clear();
        self.refill_failures.lock().await.clear();
        set_ws_pool_fronting_first(true);
    }
}

// RefillGuard снимает флаг refilling при выходе (аналог finally: discard).
struct RefillGuard {
    state: Arc<SlotState>,
}
impl Drop for RefillGuard {
    fn drop(&mut self) {
        self.state.refilling.store(0, Ordering::SeqCst);
    }
}

// Синхронные спавн-хелперы: разрывают цикл типов async-future
// (schedule_refill → refill → schedule_rotation → rotate → schedule_refill),
// о который спотыкается rustc (E0391). Sync-fn не вкладывает future одной
// async-функции в другую — внутри только JoinHandle.
fn spawn_refill_task(
    pool: Arc<WsPool>,
    slot: DcSlot,
    state: Arc<SlotState>,
    target_ip: String,
    domains: Vec<String>,
) {
    tokio::spawn(async move {
        pool.refill(slot, state, target_ip, domains).await;
    });
}

fn spawn_rotate_task(
    pool: Arc<WsPool>,
    slot: DcSlot,
    target_ip: String,
    domains: Vec<String>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        pool.rotate(slot, target_ip, domains, cancel).await;
    });
}

// ---------------------------------------------------------------------------
// CfWorkerPool — порт proxy/pool.py::_CfWorkerPool
// ---------------------------------------------------------------------------

pub struct CfWorkerEntry {
    pub ws: RawWebSocket,
    pub created: f64,
    pub worker_domain: String,
}

pub struct CfWorkerPool {
    idle: Mutex<HashMap<i32, VecDeque<CfWorkerEntry>>>,
    refilling: Mutex<HashSet<i32>>,
    exhausted_until: Mutex<HashMap<String, f64>>,
    cancel_token: CancellationToken,
}

impl CfWorkerPool {
    pub fn new(cancel_token: CancellationToken) -> CfWorkerPool {
        CfWorkerPool {
            idle: Mutex::new(HashMap::new()),
            refilling: Mutex::new(HashSet::new()),
            exhausted_until: Mutex::new(HashMap::new()),
            cancel_token,
        }
    }

    pub async fn get(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) -> Option<(RawWebSocket, String)> {
        let now = now_monotonic();
        let entry = {
            let mut map = self.idle.lock().await;
            let bucket = map.entry(dc).or_insert_with(VecDeque::new);
            let mut hit = None;
            while let Some(e) = bucket.pop_front() {
                if now - e.created > CF_WORKER_POOL_MAX_AGE || e.ws.is_closed()
                    || !worker_domains.contains(&e.worker_domain)
                    || !crate::cfproxy::personal_worker_available(&e.worker_domain)
                    || (!e.ws.secure && is_personal_worker(&e.worker_domain)
                        && !crate::cfproxy::personal_worker_plain_allowed()) {
                    let ws = e.ws;
                    tokio::spawn(async move {
                        ws.close().await;
                    });
                    continue;
                }
                hit = Some(e);
                break;
            }
            hit
        };
        match entry {
            Some(e) => {
                STATS.cf_pool_hits.fetch_add(1, Ordering::Relaxed);
                ldebug!(
                    "CF worker pool hit DC{} via {} (age={:.1}s)",
                    dc,
                    e.worker_domain,
                    now - e.created
                );
                self.schedule_refill(dc, fallback_dst, worker_domains).await;
                Some((e.ws, e.worker_domain))
            }
            None => {
                STATS.cf_pool_misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    // Flowseal upstream parity: a pool hit must schedule a real refill.
    // refill_now() owns the in-flight guard and clears it when the task finishes.
    async fn schedule_refill(self: &Arc<Self>, dc: i32, fallback_dst: String, worker_domains: Vec<String>) {
        self.refill_now(dc, fallback_dst, worker_domains).await;
    }

    pub async fn refill_now(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) {
        // No destinations means no refill job and no stuck in-flight flag.
        if worker_domains.is_empty() {
            return;
        }
        let should = {
            let mut r = self.refilling.lock().await;
            if r.contains(&dc) {
                false
            } else {
                r.insert(dc);
                true
            }
        };
        if !should {
            return;
        }
        let pool = self.clone();
        let cancel = self.cancel_token.clone();
        tokio::spawn(async move {
            if cancel.is_cancelled() { return; }
            {
                let map = pool.idle.lock().await;
                let cur = map.get(&dc).map(|b| b.len()).unwrap_or(0);
                if cur >= CF_WORKER_PER_DC_LIMIT.min(POOL_SIZE.load(Ordering::Relaxed).max(0) as usize) {
                    pool.refilling.lock().await.remove(&dc);
                    return;
                }
            }
            let connected = tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                result = pool.connect_one(worker_domains.clone(), fallback_dst.clone(), dc) => result,
            };
            if let Some((ws, domain)) = connected {
                let mut map = pool.idle.lock().await;
                map.entry(dc)
                    .or_insert_with(VecDeque::new)
                    .push_back(CfWorkerEntry {
                        ws,
                        created: now_monotonic(),
                        worker_domain: domain,
                    });
                ldebug!("CF worker pool refilled DC{}: ready", dc);
            }
            pool.refilling.lock().await.remove(&dc);
        });
    }

    async fn connect_one(
        &self,
        worker_domains: Vec<String>,
        fallback_dst: String,
        dc: i32,
    ) -> Option<(RawWebSocket, String)> {
        let path = worker_ws_path(dc, false, &fallback_dst)?;
        let targets: Vec<crate::cf_routes::Target> = self
            .available_domains(worker_domains)
            .await
            .into_iter()
            .map(|d| crate::cf_routes::Target { key: d.clone(), host: d })
            .collect();
        let what = format!("DC{} CF worker pool", dc);
        let flight = format!("worker:{}", path);
        crate::cf_routes::connect(&flight, &targets, &path, crate::cf_routes::GROUP_WORKER, "pool", &what, true)
            .await
            .map(|(ws, target, _)| (ws, target.key))
    }

    pub async fn available_domains(&self, worker_domains: Vec<String>) -> Vec<String> {
        let now = now_unix_f64();
        let mut exhausted = self.exhausted_until.lock().await;
        let mut domains = Vec::new();
        let mut seen = HashSet::new();
        for domain in worker_domains {
            if !seen.insert(domain.clone()) || !crate::cfproxy::personal_worker_available(&domain) {
                continue;
            }
            if let Some(until) = exhausted.get(&domain) {
                if *until > now {
                    continue;
                }
            }
            exhausted.remove(&domain);
            domains.push(domain);
        }
        drop(exhausted);
        // random.shuffle как в оригинале.
        {
            use rand::seq::SliceRandom;
            let mut rng = rand::thread_rng();
            domains.shuffle(&mut rng);
        }
        domains
    }

    pub async fn report_failure(&self, _worker_domain: &str, _exc: &WsError) {
        // TODO: picks up 429/daily-limit handling — как в оригинале пока no-op.
        return;
    }

    pub async fn warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        if upstream_mode() == 2 { return; }
        let worker_domains = CF_WORKER_DOMAINS.read().clone();
        if worker_domains.is_empty() {
            return;
        }
        // CF worker греем только для DC, которых НЕТ в прямых редиректах.
        let fallbacks: Vec<(i32, String)> = DC_DEFAULT_IPS
            .iter()
            .filter(|(dc, _)| !dc_opt_map.contains_key(dc))
            .map(|(dc, ip)| (*dc, ip.to_string()))
            .collect();
        if fallbacks.is_empty() {
            return;
        }
        for (dc, fallback_dst) in &fallbacks {
            self.refill_now(*dc, fallback_dst.clone(), worker_domains.clone())
                .await;
        }
        linfo!("CF worker pool warmup started for {} DC(s)", fallbacks.len());
    }

    pub async fn close_all(&self) {
        let mut map = self.idle.lock().await;
        for bucket in map.values_mut() {
            for e in bucket.drain(..) {
                tokio::spawn(async move {
                    e.ws.close().await;
                });
            }
        }
    }

    pub async fn reset(&self) {
        self.close_all().await;
        self.idle.lock().await.clear();
        self.refilling.lock().await.clear();
        self.exhausted_until.lock().await.clear();
    }
}

// ---------------------------------------------------------------------------
// Shared pools (WS + CF worker) — один Arc на соединение.
// ---------------------------------------------------------------------------

pub struct ProxyPools {
    pub ws: Arc<WsPool>,
    pub cf_worker: Arc<CfWorkerPool>,
}

impl ProxyPools {
    pub fn new(cancel_token: CancellationToken) -> Self {
        ProxyPools {
            ws: Arc::new(WsPool::new(cancel_token.clone())),
            cf_worker: Arc::new(CfWorkerPool::new(cancel_token)),
        }
    }

    pub async fn warmup(&self, dc_opt_map: &HashMap<i32, String>) {
        self.ws.warmup(dc_opt_map).await;
        self.cf_worker.warmup(dc_opt_map).await;
    }

    pub async fn close_all(&self) {
        self.ws.close_all().await;
        self.cf_worker.close_all().await;
    }

    pub async fn reset(&self) {
        self.ws.reset().await;
        self.cf_worker.reset().await;
    }
}

// ---------------------------------------------------------------------------
// HTTP transport detection
// ---------------------------------------------------------------------------

pub fn is_http_transport(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    &data[..4] == b"POST"
        || &data[..3] == b"GET"
        || &data[..4] == b"HEAD"
        || (data.len() >= 7 && &data[..7] == b"OPTIONS")
}

// ---------------------------------------------------------------------------
// Bridge WS — generic core + TcpStream wrapper.
// Сессионная статистика как в bridge_ws_reencrypt оригинала.
// ---------------------------------------------------------------------------

/// Metadata only: no decrypted Telegram content or protocol keys.
pub struct BridgeOutcome {
    pub elapsed: f64,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub close_reason: String,
}

impl BridgeOutcome {
    fn inconclusive_media(&self) -> bool {
        self.close_reason == "upstream: media_response_timeout" ||
            self.close_reason.starts_with("service:") ||
            self.close_reason.starts_with("client:") ||
            (self.down_bytes == 0 && !self.close_reason.starts_with("upstream:"))
    }
}

#[test]
fn unanswered_local_close_is_neither_success_nor_remote_failure() {
    let mut result = BridgeOutcome {
        elapsed: 7.342, up_bytes: 11676, down_bytes: 0, close_reason: "normal".into(),
    };
    assert!(result.inconclusive_media());
    result.close_reason = "upstream: io:UnexpectedEof".into();
    assert!(!result.inconclusive_media());
    result.close_reason = "upstream: media_response_timeout".into();
    assert!(result.inconclusive_media());
    result.close_reason = "service: stop".into();
    assert!(result.inconclusive_media());
    result.down_bytes = 64000;
    result.close_reason = "normal".into();
    assert!(!result.inconclusive_media());
}

// Track the most recent successful upload awaiting upstream data.
// A new successful upload renews the deadline; a downstream message
// clears it and invalidates any concurrent send's stale generation.
const CHAT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(25);
#[derive(Default)]
struct ChatResponseWatch {
    generation: u64,
    pending_since: Option<std::time::Instant>,
}
impl ChatResponseWatch {
    fn sent(&mut self, generation: u64, now: std::time::Instant) {
        if self.generation == generation {
            self.pending_since = Some(now);
        }
    }
    fn received(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.pending_since = None;
    }
    fn expired(&self, now: std::time::Instant) -> bool {
        self.pending_since.is_some_and(|since| now.saturating_duration_since(since) >= CHAT_RESPONSE_TIMEOUT)
    }
}
#[cfg(test)]
mod chat_response_watch_tests {
    use super::*;
    #[test]
    fn outstanding_upload_deadline_renews_on_successful_send_and_clears_on_receive() {
        let start = std::time::Instant::now();
        let mut w = ChatResponseWatch::default();
        assert!(!w.expired(start + Duration::from_secs(60)));
        w.sent(w.generation, start);
        assert!(!w.expired(start + Duration::from_millis(24_999)));
        assert!(w.expired(start + Duration::from_secs(25)));
        w.sent(w.generation, start + Duration::from_secs(20));
        assert!(!w.expired(start + Duration::from_secs(25)));
        assert!(!w.expired(start + Duration::from_millis(44_999)));
        assert!(w.expired(start + Duration::from_secs(45)));
        let old = w.generation;
        w.received();
        w.sent(old, start + Duration::from_secs(46));
        assert!(!w.expired(start + Duration::from_secs(120)));
        w.sent(w.generation, start + Duration::from_secs(46));
        assert!(!w.expired(start + Duration::from_millis(70_999)));
        assert!(w.expired(start + Duration::from_secs(71)));
    }
}

// A quiet client may still be receiving a large download. Recheck the
// shared deadline on wake without interrupting an in-progress frame read.
async fn wait_for_bridge_idle(activity: &Mutex<tokio::time::Instant>) {
    loop {
        let deadline = *activity.lock().await + BRIDGE_READ_TIMEOUT;
        if deadline <= tokio::time::Instant::now() {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

pub async fn bridge_ws<R, W>(
    conn_read: R,
    conn_write: W,
    ws: RawWebSocket,
    label: String,
    dc: i32,
    is_media: bool,
    mut splitter: Option<MsgSplitter>,
    mut clt_dec: TrackedStream,
    mut clt_enc: TrackedStream,
    mut tg_enc: TrackedStream,
    mut tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) -> BridgeOutcome
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let dc_tag = format!("DC{}{}", dc, if is_media { "m" } else { "" });
    if is_media {
        STATS.ws_media_sessions.fetch_add(1, Ordering::Relaxed);
    } else {
        STATS.ws_regular_sessions.fetch_add(1, Ordering::Relaxed);
    }
    let measurement = is_media.then(|| crate::transfer_report::Session::new(ws.diagnostic_id(), dc));
    let _active = is_media.then(crate::media_metrics::Gauge::active);
    let progress = Arc::new(parking_lot::Mutex::new(crate::media_metrics::Progress::default()));
    let clock = std::time::Instant::now();
    let elapsed_ms = move || clock.elapsed().as_millis() as u64;
    let ws = Arc::new(ws);
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    // Sticky cancellation: unlike Notify, an event cannot be lost while
    // the peer task is in a write or between reads.
    let cancel = CancellationToken::new();
    let pending_chat = Arc::new(Mutex::new(ChatResponseWatch::default()));
    let stalled = Arc::new(AtomicBool::new(false));
    let watch_chat = !is_media;
    let start = now_monotonic();
    let first_up_ms = Arc::new(AtomicU64::new(0));
    let first_down_ms = Arc::new(AtomicU64::new(0));

    let mut conn_read = conn_read;
    let mut conn_write = conn_write;

    // Watch only chat sessions with successfully sent bytes outstanding.
    // An idle connection with no upload never triggers this heuristic.
    let watch_pending = pending_chat.clone();
    let watch_cancel = cancel.clone();
    let watch_stalled = stalled.clone();
    let media_watch = progress.clone();
    let watch_ws = ws.clone();
    let mut relay_tasks = tokio::task::JoinSet::new();
    relay_tasks.spawn(async move {
        if !watch_chat {
            loop {
                tokio::select! {
                    _ = watch_cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                let state = media_watch.lock();
                let now = elapsed_ms();
                if let Some(phase) = state.expired(now, watch_ws.payload_idle_ms()) {
                    linfo!("ARCH MEDIA event=response_timeout ws_id={} phase={} pending_ms={}",
                        watch_ws.diagnostic_id(), phase, state.pending_gap(now).unwrap_or_default());
                    watch_stalled.store(true, Ordering::Relaxed);
                    watch_cancel.cancel();
                    return;
                }
            }
        }
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = watch_cancel.cancelled() => return,
                _ = tick.tick() => {
                    let state = watch_pending.lock().await;
                    if state.expired(std::time::Instant::now()) {
                        watch_stalled.store(true, Ordering::Relaxed);
                        watch_cancel.cancel();
                        return;
                    }
                }
            }
        }
    });

    // ping keepalive (мобильное улучшение поверх оригинала).
    let ws_ping = ws.clone();
    let monitor = progress.clone();
    let ping_failed = Arc::new(AtomicBool::new(false));
    let ping_error = ping_failed.clone();
    let la_ping = last_activity.clone();
    let cancel_ping = cancel.clone();
    let cancel_token_ping = cancel_token.clone();
    // Было: тик раз в 30 с и ping только при простое > 30 с, то есть первый
    // ping уходил примерно на 60-й секунде — когда сервер уже закрывал
    // простаивающее соединение (upstream: ws_close на 60 с). Теперь проверка
    // раз в BRIDGE_PING_CHECK, ping при простое от BRIDGE_PING_IDLE.
    relay_tasks.spawn(async move {
        let mut interval = tokio::time::interval(BRIDGE_PING_CHECK);
        interval.tick().await;
        let mut last_ping = tokio::time::Instant::now();
        loop {
            tokio::select! {
                _ = cancel_token_ping.cancelled() => return,
                _ = cancel_ping.cancelled() => return,
                _ = interval.tick() => {
                    if is_media {
                        let mut state = monitor.lock();
                        if let Some(ms) = state.warning(elapsed_ms()) {
                            linfo!("ARCH MEDIA event=reply_pending ws_id={} pending_ms={} phase={}",
                                ws_ping.diagnostic_id(), ms, state.phase());
                        }
                        // Media has its own data-progress watchdog. Some peers
                        // closed the connection immediately after idle pings.
                        // Continue to answer inbound pings in the WS reader.
                        continue;
                    }
                    let idle = la_ping.lock().await.elapsed();
                    if idle >= BRIDGE_PING_IDLE && last_ping.elapsed() >= BRIDGE_PING_IDLE {
                        last_ping = tokio::time::Instant::now();
                        if ws_ping.send_measured_ping().await.is_err() {
                            ping_error.store(true, Ordering::Relaxed);
                            cancel_ping.cancel();
                            return;
                        }
                    }
                }
            }
        }
    });

    // up: client -> ws
    let ws_up = ws.clone();
    let la_up = last_activity.clone();
    let cancel_up = cancel.clone();
    let cancel_token_up = cancel_token.clone();
    let up_bytes = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let up_packets = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let up_bytes_c = up_bytes.clone();
    let up_packets_c = up_packets.clone();
    let first_up_c = first_up_ms.clone();
    let close_reason_up = Arc::new(Mutex::new(String::new()));
    let close_reason_up_c = close_reason_up.clone();
    let pending_up = pending_chat.clone();
    let media_up = progress.clone();
    let client_eof = Arc::new(AtomicBool::new(false));
    let eof = client_eof.clone();
    relay_tasks.spawn(async move {
        let mut buf = vec![0u8; WS_BRIDGE_CHUNK_SIZE];
        loop {
            let read_res = tokio::select! {
                _ = cancel_token_up.cancelled() => break,
                _ = cancel_up.cancelled() => break,
                r = conn_read.read(&mut buf) => r,
            };
            let n = match read_res {
                Ok(0) => {
                    eof.store(true, Ordering::Relaxed);
                    // EOF: flush splitter tail
                    if let Some(sp) = splitter.as_mut() {
                        let tail = sp.flush();
                        if !tail.is_empty() {
                            let r = if tail.len() > 1 {
                                ws_up.send_batch(&tail).await
                            } else {
                                ws_up.send(&tail[0]).await
                            };
                            if r.is_err() {
                                *close_reason_up_c.lock().await =
                                    "upstream: send_failed".to_string();
                                break;
                            }
                        }
                    }
                    break;
                }
                Ok(n) => n,
                Err(e) => {
                    *close_reason_up_c.lock().await =
                        format!("client: {}", e.kind());
                    break;
                }
            };

            first_up_c.compare_exchange(0, ((now_monotonic() - start) * 1000.0).max(1.0) as u64,
                Ordering::Relaxed, Ordering::Relaxed).ok();
            let chunk = &mut buf[..n];
            STATS.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            up_bytes_c.fetch_add(n as i64, Ordering::Relaxed);
            up_packets_c.fetch_add(1, Ordering::Relaxed);
            *la_up.lock().await = tokio::time::Instant::now();

            clt_dec.xor(chunk);
            tg_enc.xor(chunk);

            let generation = if watch_chat { pending_up.lock().await.generation } else { media_up.lock().generation() };
            let send_start = elapsed_ms();
            let (send_err, sent) = if let Some(sp) = splitter.as_mut() {
                // TCP read boundaries are not MTProto packet boundaries.
                // Keep one complete MTProto packet per WS message.
                let parts = sp.split(chunk);
                if parts.len() > 1 {
                    (ws_up.send_batch(&parts).await.is_err(), true)
                } else if parts.len() == 1 {
                    (ws_up.send(&parts[0]).await.is_err(), true)
                } else {
                    (false, false)
                }
            } else {
                (ws_up.send(chunk).await.is_err(), true)
            };
            if send_err {
                *close_reason_up_c.lock().await = "upstream: send_failed".to_string();
                break;
            }
            if is_media && sent {
                media_up.lock().sent(send_start, generation);
            }
            if watch_chat && sent {
                pending_up.lock().await.sent(generation, std::time::Instant::now());
            }
        }
        cancel_up.cancel();
    });

    // down: ws -> client
    let ws_down = ws.clone();
    let la_down = last_activity.clone();
    let cancel_down = cancel.clone();
    let cancel_token_down = cancel_token.clone();
    let down_bytes = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let down_packets = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let complete_bytes = Arc::new(AtomicU64::new(0));
    let complete_bytes_c = complete_bytes.clone();
    let client_bytes = Arc::new(AtomicU64::new(0));
    let client_bytes_c = client_bytes.clone();
    let down_bytes_c = down_bytes.clone();
    let down_packets_c = down_packets.clone();
    let first_down_c = first_down_ms.clone();
    let close_reason_down = Arc::new(Mutex::new(String::new()));
    let close_reason_down_c = close_reason_down.clone();
    let pending_down = pending_chat.clone();
    let media_down = progress.clone();
    relay_tasks.spawn(async move {
        let mut cursor = is_media.then(MediaCursor::default);
        let mut unfinished = 0u64;
        loop {
            let recv_res = tokio::select! {
                _ = cancel_token_down.cancelled() => break,
                _ = cancel_down.cancelled() => break,
                r = ws_down.recv_relay(
                    if unfinished > 0 { Duration::from_secs(45) } else { BRIDGE_READ_TIMEOUT },
                    cursor.as_mut(),
                ) => r,
            };
            let mut data = match recv_res {
                Ok(d) => d,
                Err(WsError::Timeout) => {
                    *close_reason_down_c.lock().await =
                        "upstream: timeout".to_string();
                    break;
                }
                Err(e) => {
                    let cur = close_reason_down_c.lock().await.clone();
                    if cur.is_empty() {
                        let class = match &e {
                            WsError::Io(io) => format!("io:{:?}:os={:?}", io.kind(), io.raw_os_error()),
                            WsError::Handshake(h) => format!("http:{}", h.status_code),
                            WsError::Canceled => "canceled".to_string(),
                            WsError::Timeout => "timeout".to_string(),
                            WsError::Other(_) => "other".to_string(),
                            WsError::RemoteClose { code, reason_len } =>
                                format!("remote_close:code={:?}:reason_len={}", code, reason_len),
                            WsError::Busy => "direct_dial_busy".to_string(),
                        };
                        *close_reason_down_c.lock().await = format!("upstream: {}", class);
                    }
                    break;
                }
            };
            unfinished += data.len() as u64;
            if let Some(c) = cursor.as_ref() {
                crate::transfer_report::message(ws_down.diagnostic_id(), unfinished,
                    c.expected(), c.complete, !data.is_empty());
            }
            if cursor.as_ref().map_or(true, |c| c.complete) {
                down_packets_c.fetch_add(1, Ordering::Relaxed);
                complete_bytes_c.fetch_add(unfinished, Ordering::Relaxed);
                unfinished = 0;
            }
            if is_media && data.is_empty() { continue; }
            if watch_chat {
                pending_down.lock().await.received();
            }
            first_down_c.compare_exchange(0, ((now_monotonic() - start) * 1000.0).max(1.0) as u64,
                Ordering::Relaxed, Ordering::Relaxed).ok();
            let n = data.len();
            STATS.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
            down_bytes_c.fetch_add(n as i64, Ordering::Relaxed);
            if is_media {
                if n > 0 {
                    let now = elapsed_ms();
                    let mut state = media_down.lock();
                    if let Some(gap) = state.pending_gap(now) {
                        crate::transfer_report::reply(ws_down.diagnostic_id(), gap);
                    }
                    if let Some(ms) = state.received(now) {
                        linfo!("ARCH MEDIA event=reply_resumed ws_id={} pending_ms={}", ws_down.diagnostic_id(), ms);
                    }
                }
                STATS.ws_media_down_bytes.fetch_add(n as i64, Ordering::Relaxed);
            } else {
                STATS.ws_regular_down_bytes.fetch_add(n as i64, Ordering::Relaxed);
            }
            *la_down.lock().await = tokio::time::Instant::now();

            tg_dec.xor(&mut data);
            clt_enc.xor(&mut data);
            if conn_write.write_all(&data).await.is_err() {
                *close_reason_down_c.lock().await = "client: write_failed".to_string();
                break;
            }
            if is_media {
                client_bytes_c.fetch_add(n as u64, Ordering::Relaxed);
                crate::media_metrics::delivered(n);
                crate::transfer_report::delivered(ws_down.diagnostic_id(), n);
            }
        }
        cancel_down.cancel();
    });

    // A stalled write cannot keep the opposite half alive. Drop both
    // local halves before closing upstream so the client sees disconnect.
    let idle = tokio::select! {
        _ = cancel.cancelled() => false,
        _ = cancel_token.cancelled() => false,
        _ = wait_for_bridge_idle(&last_activity) => true,
    };
    cancel.cancel();
    relay_tasks.shutdown().await;

    let close_reason = {
        let up_r = close_reason_up.lock().await.clone();
        let down_r = close_reason_down.lock().await.clone();
        if cancel_token.is_cancelled() {
            "service: stop".to_string()
        } else if ping_failed.load(Ordering::Relaxed) {
            "upstream: ping_failed".to_string()
        } else if stalled.load(Ordering::Relaxed) && is_media {
            "upstream: media_response_timeout".to_string()
        } else if stalled.load(Ordering::Relaxed) {
            "upstream: chat_response_timeout_25s".to_string()
        } else if idle {
            "session: idle_timeout".to_string()
        } else if !down_r.is_empty() {
            down_r
        } else if !up_r.is_empty() {
            up_r
        } else {
            "normal".to_string()
        }
    };
    if let Some(age) = ws.unanswered_ping_ms() {
        linfo!("ARCH WS event=close_with_pending_ping ws_id={} media={} age_ms={} cause={}",
            ws.diagnostic_id(), is_media, age, close_reason);
    }
    if is_media {
        let origin = if close_reason.starts_with("service:") { "service" }
            else if close_reason.starts_with("upstream:") { "upstream" }
            else if close_reason.starts_with("client:") { "client_io" }
            else if client_eof.load(Ordering::Relaxed) { "client_eof" }
            else if idle { "idle" } else { "unknown" };
        linfo!("ARCH MEDIA event=delivery ws_id={} payload_bytes={} assembled_bytes={} client_bytes={} payload_idle_ms={} streaming=true",
            ws.diagnostic_id(), ws.payload_bytes(), complete_bytes.load(Ordering::Relaxed),
            client_bytes.load(Ordering::Relaxed), ws.payload_idle_ms());
        linfo!("ARCH MEDIA event=transfer_end ws_id={} dc={} origin={} {}",
            ws.diagnostic_id(), dc, origin, progress.lock().summary(elapsed_ms()));
        if let Some(session) = measurement.as_ref() {
            session.finish(origin);
        }
        if origin == "upstream" && crate::media_metrics::failure_cluster() {
            linfo!("ARCH MEDIA event=close_cluster window_ms=2000 min_sessions=3");
        }
    }
    let elapsed = now_monotonic() - start;
    let early_close = early_upstream_close(elapsed, down_bytes.load(Ordering::Relaxed), &close_reason);
    if early_close {
        if is_media {
            STATS.ws_media_early_close.fetch_add(1, Ordering::Relaxed);
        } else {
            STATS.ws_regular_early_close.fetch_add(1, Ordering::Relaxed);
        }
        linfo!("ARCH SESSION event=early_upstream_close ws_id={} dc={} media={} duration_ms={} up_bytes={} down_bytes={} cause={} classification=heuristic",
            ws.diagnostic_id(), dc, is_media, (elapsed.max(0.0) * 1000.0) as u64,
            up_bytes.load(Ordering::Relaxed), down_bytes.load(Ordering::Relaxed), close_reason);
    }
    linfo!(
        "[{}] {} WS session closed ({}): ^{}{} ({} pkts) v{}{} ({} pkts) in {:.1}s",
        label,
        dc_tag,
        close_reason,
        human_bytes(up_bytes.load(Ordering::Relaxed)),
        "",
        up_packets.load(Ordering::Relaxed),
        human_bytes(down_bytes.load(Ordering::Relaxed)),
        "",
        down_packets.load(Ordering::Relaxed),
        elapsed
    );

    linfo!("RC3 TRANSFER session={} ws_id={} dc={} media={} first_up_ms={} first_down_ms={} up_bytes={} down_bytes={} up_pkts={} down_pkts={} avg_down_Bps={:.1}",
        label, ws.diagnostic_id(), dc, is_media,
        first_up_ms.load(Ordering::Relaxed), first_down_ms.load(Ordering::Relaxed),
        up_bytes.load(Ordering::Relaxed), down_bytes.load(Ordering::Relaxed),
        up_packets.load(Ordering::Relaxed), down_packets.load(Ordering::Relaxed),
        down_bytes.load(Ordering::Relaxed) as f64 / elapsed.max(0.001));
    let _ = tokio::time::timeout(Duration::from_millis(250), ws.close()).await;
    BridgeOutcome {
        elapsed,
        up_bytes: up_bytes.load(Ordering::Relaxed),
        down_bytes: down_bytes.load(Ordering::Relaxed),
        close_reason,
    }
}

/// Совместимость: bridge по TcpStream (разрезаем внутри).
pub async fn bridge_ws_stream(
    conn: TcpStream,
    ws: RawWebSocket,
    label: String,
    dc: i32,
    is_media: bool,
    splitter: Option<MsgSplitter>,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) {
    let (conn_read, conn_write) = tokio::io::split(conn);
    bridge_ws(
        conn_read,
        conn_write,
        ws,
        label,
        dc,
        is_media,
        splitter,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Bridge TCP — generic core + wrapper.
// ---------------------------------------------------------------------------

pub async fn bridge_tcp<CR, CW>(
    mut c_read: CR,
    mut c_write: CW,
    mut remote: TcpStream,
    mut clt_dec: TrackedStream,
    mut clt_enc: TrackedStream,
    mut tg_enc: TrackedStream,
    mut tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) where
    CR: AsyncReadExt + Unpin + Send + 'static,
    CW: AsyncWriteExt + Unpin + Send + 'static,
{
    let (mut r_read, mut r_write) = remote.split();

    let activity = Mutex::new(tokio::time::Instant::now());
    let up = async {
        let mut buf = vec![0u8; 131072];
        while let Ok(n) = c_read.read(&mut buf).await {
            if n == 0 { break; }
            let chunk = &mut buf[..n];
            clt_dec.xor(chunk);
            tg_enc.xor(chunk);
            if r_write.write_all(chunk).await.is_err() { break; }
            *activity.lock().await = tokio::time::Instant::now();
            STATS.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
        }
    };
    let down = async {
        let mut buf = vec![0u8; 131072];
        while let Ok(n) = r_read.read(&mut buf).await {
            if n == 0 { break; }
            let chunk = &mut buf[..n];
            tg_dec.xor(chunk);
            clt_enc.xor(chunk);
            if c_write.write_all(chunk).await.is_err() { break; }
            *activity.lock().await = tokio::time::Instant::now();
            STATS.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
        }
    };

    // End the entire session on first EOF/error, even if the other
    // direction is blocked in write_all. Neither half is ever reused.
    tokio::select! {
        _ = cancel_token.cancelled() => {},
        _ = wait_for_bridge_idle(&activity) => {},
        _ = up => {},
        _ = down => {},
    }
}

pub async fn bridge_tcp_stream(
    client: TcpStream,
    remote: TcpStream,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) {
    let (c_read, c_write) = tokio::io::split(client);
    bridge_tcp(
        c_read,
        c_write,
        remote,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
}

// ---------------------------------------------------------------------------
// TCP fallback — порт bridge._tcp_fallback
// ---------------------------------------------------------------------------

// Telegram принимает MTProto и на 443, и на 80. Раньше Android ходил только
// на один порт (80 при DISABLE_SECURE), и там, где режут именно его, прямой
// путь пропадал. Теперь пробуем оба лесенкой и запоминаем рабочий для адреса.
static TCP_PORT_PREF: once_cell::sync::Lazy<parking_lot::Mutex<std::collections::HashMap<String, u16>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

// A failed dual-port dial should not spawn dozens of identical 10-second
// probes while Telegram retries media sockets. State is reset on network
// changes, and does not affect already-established TCP connections.
static TCP_FAIL_UNTIL: once_cell::sync::Lazy<parking_lot::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
static TCP_DIAL_LANES: once_cell::sync::Lazy<parking_lot::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Semaphore>>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
const TCP_FAILURE_BACKOFF: Duration = Duration::from_secs(15);
const TCP_ADMISSION_WAIT: Duration = Duration::from_millis(700);

pub const TCP_FALLBACK_PORTS: [u16; 2] = [443, 80];

#[cfg(not(test))]
const TCP_SECOND_PORT_DELAY: Duration = Duration::from_millis(1000);
#[cfg(test)]
const TCP_SECOND_PORT_DELAY: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(600);

#[cfg(test)]
pub static TCP_TEST_PORT_MAP: once_cell::sync::Lazy<parking_lot::Mutex<std::collections::HashMap<u16, u16>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

fn tcp_real_port(port: u16) -> u16 {
    #[cfg(test)]
    {
        if let Some(p) = TCP_TEST_PORT_MAP.lock().get(&port) {
            return *p;
        }
    }
    port
}

pub fn reset_tcp_port_pref() {
    let mut lanes = TCP_DIAL_LANES.lock();
    for (_, lane) in lanes.drain() {
        lane.close(); // wake queued requests from the old network
    }
    TCP_PORT_PREF.lock().clear();
    TCP_FAIL_UNTIL.lock().clear();
}

// A dial started on Wi-Fi may finish after Android switches to cellular.
// Serialize both the identity check and the cache update with reset.
fn update_tcp_cache<T>(
    dst: &str,
    lane: &Arc<tokio::sync::Semaphore>,
    update: impl FnOnce() -> T,
) -> Option<T> {
    let lanes = TCP_DIAL_LANES.lock();
    if Arc::ptr_eq(lanes.get(dst)?, lane) {
        Some(update())
    } else {
        None
    }
}

pub async fn tcp_connect_any_port(dst: &str, preferred: u16, label: &str) -> Option<TcpStream> {
    // Before entering the dial queue, cheaply skip a destination whose two
    // ports just timed out. All of this is per-destination, not global.
    if let Some(until) = TCP_FAIL_UNTIL.lock().get(dst).copied() {
        if std::time::Instant::now() < until {
            ldebug!("ARCH TCP event=backoff_skip dst={} retry_ms={}",
                dst, until.saturating_duration_since(std::time::Instant::now()).as_millis());
            return None;
        }
    }
    // One concurrent dual-port attempt per target is enough; queue briefly
    // rather than stampeding the same blocked address from 10+ media sockets.
    let lane = {
        TCP_DIAL_LANES.lock().entry(dst.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(1))).clone()
    };
    let _admission = match tokio::time::timeout(TCP_ADMISSION_WAIT, lane.acquire()).await {
        Ok(Ok(permit)) => permit,
        _ => {
            ldebug!("ARCH TCP event=local_capacity dst={} queue_wait_ms={}",
                dst, TCP_ADMISSION_WAIT.as_millis());
            return None;
        }
    };
    // The previous holder may have established a failure backoff while we
    // waited; don't make another identical attempt in that case.
    if let Some(until) = TCP_FAIL_UNTIL.lock().get(dst).copied() {
        if std::time::Instant::now() < until {
            ldebug!("ARCH TCP event=backoff_skip dst={} retry_ms={}",
                dst, until.saturating_duration_since(std::time::Instant::now()).as_millis());
            return None;
        }
    }
    let first = TCP_PORT_PREF.lock().get(dst).copied().unwrap_or(preferred);
    let mut order: Vec<u16> = vec![first];
    for p in TCP_FALLBACK_PORTS.iter().copied().chain(std::iter::once(preferred)) {
        if !order.contains(&p) {
            order.push(p);
        }
    }

    let mut set: tokio::task::JoinSet<(u16, std::io::Result<TcpStream>)> = tokio::task::JoinSet::new();
    let mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let connect_timeout = if mobile { TCP_CONNECT_TIMEOUT.min(MOBILE_DIAL_TIMEOUT) } else { TCP_CONNECT_TIMEOUT };
    let second_delay = if mobile { TCP_SECOND_PORT_DELAY.min(Duration::from_millis(300)) } else { TCP_SECOND_PORT_DELAY };
    let deadline = tokio::time::Instant::now() + connect_timeout + second_delay;
    let mut pending = order.into_iter();
    let spawn = |set: &mut tokio::task::JoinSet<(u16, std::io::Result<TcpStream>)>, port: u16| {
        let host = dst.to_owned();
        let actual_port = tcp_real_port(port);
        set.spawn(async move {
            let r = match tokio::time::timeout(connect_timeout, connect_tcp_ipv4_preferred(&host, actual_port)).await {
                Ok(r) => r,
                Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
            };
            (port, r)
        });
    };
    let order_first = pending.next();
    if let Some(p) = order_first {
        spawn(&mut set, p);
    }
    let mut next_at = tokio::time::Instant::now() + second_delay;
    let mut errors: Vec<String> = Vec::new();
    let mut started: Vec<u16> = Vec::new();
    if let Some(p) = order_first {
        started.push(p);
    }

    loop {
        let has_more = pending.len() > 0;
        if set.is_empty() && !has_more {
            break;
        }
        let wake = if has_more { next_at.min(deadline) } else { deadline };
        if set.is_empty() {
            tokio::time::sleep_until(wake).await;
        }
        tokio::select! {
            joined = set.join_next(), if !set.is_empty() => {
                let Some(Ok((port, r))) = joined else { continue };
                match r {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        let changed = update_tcp_cache(dst, &lane, || {
                            TCP_FAIL_UNTIL.lock().remove(dst);
                            TCP_PORT_PREF.lock().insert(dst.to_string(), port) != Some(port)
                        });
                        if port != preferred && changed == Some(true) {
                            linfo!("[{}] TCP fallback: {}:{} отвечает, порт {} — нет", label, dst, port, preferred);
                        }
                        set.abort_all();
                        return Some(stream);
                    }
                    Err(e) => {
                        errors.push(format!("{}: {}", port, if e.kind() == std::io::ErrorKind::TimedOut { "timeout".to_string() } else { e.to_string() }));
                        // отказ — следующий порт сразу
                        next_at = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(wake) => {}
        }
        if tokio::time::Instant::now() >= next_at {
            if let Some(p) = pending.next() {
                spawn(&mut set, p);
                started.push(p);
                next_at = tokio::time::Instant::now() + second_delay;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }
    set.abort_all();
    for p in &started {
        if !errors.iter().any(|e| e.starts_with(&format!("{}:", p))) {
            errors.push(format!("{}: timeout", p));
        }
    }
    if update_tcp_cache(dst, &lane, || {
        TCP_FAIL_UNTIL.lock().insert(
            dst.to_string(), std::time::Instant::now() + TCP_FAILURE_BACKOFF
        );
    }).is_none() {
        ldebug!("ARCH TCP event=stale_failure_ignored dst={}", dst);
        return None;
    }
    lwarn!("[{}] TCP fallback to {} failed: {} (backoff {}s)",
        label, dst, errors.join(", "), TCP_FAILURE_BACKOFF.as_secs());
    None
}

const FAILED_ROUTE_CLOSE_DELAY: Duration = Duration::from_millis(600);

async fn defer_failed_route_close(cancel: &CancellationToken) {
    // Delay before dropping the local stream halves. Sleeping after
    // do_fallback returns would already have closed the client socket.
    tokio::select! {
        _ = cancel.cancelled() => {},
        _ = tokio::time::sleep(FAILED_ROUTE_CLOSE_DELAY) => {},
    }
}

pub async fn tcp_fallback<R, W>(
    conn_read: R,
    conn_write: W,
    dst: &str,
    port: u16,
    init: &[u8],
    label: String,
    ctx_streams: (TrackedStream, TrackedStream, TrackedStream, TrackedStream),
    cancel_token: CancellationToken,
) -> bool
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let dial = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => return false,
        result = tcp_connect_any_port(dst, port, &label) => result,
    };
    let mut remote = match dial {
        Some(r) => r,
        None => {
            defer_failed_route_close(&cancel_token).await;
            return false;
        }
    };
    let _ = remote.set_nodelay(true);

    STATS.connections_tcp_fallback.fetch_add(1, Ordering::Relaxed);
    let initialized = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => return false,
        result = remote.write_all(init) => result,
    };
    if initialized.is_err() {
        defer_failed_route_close(&cancel_token).await;
        return false;
    }
    let (clt_dec, clt_enc, tg_enc, tg_dec) = ctx_streams;
    bridge_tcp(
        conn_read,
        conn_write,
        remote,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
    true
}

// ---------------------------------------------------------------------------
// Cfproxy fallback: выбор маршрута в cf_routes::race (лесенка доменов и
// режимов 80/443, память отказов, общий бюджет).
// ---------------------------------------------------------------------------

// Только устанавливает WS-соединение через CF, НЕ трогая conn.
async fn cfproxy_acquire_ws(
    dc: i32,
    is_media: bool,
    ws_path: &str,
    label: &str,
) -> Option<(RawWebSocket, String)> {
    let (enabled, has_domains) = {
        let cfg = CFPROXY.read();
        (CFPROXY_ENABLED.load(Ordering::Relaxed), !cfg.domains.is_empty())
    };
    if !enabled || !has_domains {
        return None;
    }

    let targets: Vec<crate::cf_routes::Target> = ordered_cf_domains(dc, is_media)
        .into_iter()
        .filter(|d| !is_media || MEDIA_CF_GATE.route_available(dc, &format!("cf:{}", d), now_monotonic()))
        .map(|d| crate::cf_routes::Target { host: format!("kws{}.{}", dc, d), key: d })
        .collect();
    if targets.is_empty() {
        return None;
    }

    let m_tag = if is_media { " media" } else { "" };
    ldebug!(" CF fallback DC{}{}: {} домен(ов)", dc, m_tag, targets.len());
    let what = format!("DC{}{} CF proxy", dc, m_tag);
    let group = if is_media { crate::cf_routes::GROUP_CF_MEDIA } else { crate::cf_routes::GROUP_CF };
    let (ws, target, _secure) =
        crate::cf_routes::connect(&format!("cf:{}:{}:{}", dc, is_media, ws_path), &targets, ws_path, group, label, &what, false)
            .await?;
    clear_cfproxy_429_cooldown(&target.key);
    if !is_media && crate::balancer::BALANCER.write().update_domain_for_dc(dc, &target.key) {
        linfo!("Switched active CF domain dc={} domain={}", dc, target.key);
    }
    Some((ws, target.key))
}

// ---------------------------------------------------------------------------
// doFallback — порт bridge.do_fallback: cf_worker -> cf -> tcp.
// CF не "съедает" conn при провале: тот же conn уходит в TCP fallback.
// halves передаются дальше только в успешную ветвь: worker-ws и cf-ws
// добываются БЕЗ halves, затем halves уходят в bridge/tcp.
// ---------------------------------------------------------------------------

fn record_media_cf_outcome(
    permit: &mut Option<MediaCfPermit<'_>>,
    dc: i32,
    route: &str,
    outcome: &BridgeOutcome,
) {
    if let Some(p) = permit.as_mut() {
        // A local shutdown or unanswered client disconnect gives no proof
        // of route health. Neither reward nor penalize that destination.
        if outcome.inconclusive_media() {
            linfo!("ARCH MEDIA_CF event=session_end dc={} route={} duration_ms={} down_bytes={} close={} classification=inconclusive",
                dc, route, (outcome.elapsed.max(0.0) * 1000.0) as u64,
                outcome.down_bytes, outcome.close_reason);
            return;
        }
        let suspicious = suspicious_media_cf_end(
            outcome.elapsed, outcome.down_bytes, &outcome.close_reason
        );
        let cooldown = p.record_route(route, now_monotonic(), suspicious);
        if suspicious {
            STATS.cf_media_short_fail.fetch_add(1, Ordering::Relaxed);
        } else {
            STATS.cf_media_healthy.fetch_add(1, Ordering::Relaxed);
        }
        linfo!("ARCH MEDIA_CF event=session_end dc={} route={} duration_ms={} down_bytes={} suspicious={} cooldown_secs={:.0} close={} classification=heuristic",
            dc, route, (outcome.elapsed.max(0.0) * 1000.0) as u64,
            outcome.down_bytes, suspicious, cooldown, outcome.close_reason);
    }
}

// Telegram may close a local media socket while its upstream is still
// being established. Keep a bounded prefix for the original reader and
// abandon obsolete dials. Never consume a byte twice or retry sent data.
async fn setup_while_connected<R, F>(
    reader: &mut R, prefix: &mut Vec<u8>, cancel: &CancellationToken, setup: F,
) -> std::io::Result<F::Output>
where
    R: AsyncReadExt + Unpin,
    F: std::future::Future,
{
    const LIMIT: usize = 32768;
    tokio::pin!(setup);
    let mut buf = vec![0u8; 4096];
    loop {
        let size = (LIMIT - prefix.len()).min(buf.len());
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
            result = reader.read(&mut buf[..size]), if size != 0 => {
                let n = result?;
                if n == 0 { return Err(std::io::ErrorKind::UnexpectedEof.into()); }
                prefix.extend_from_slice(&buf[..n]);
            }
            result = &mut setup => return Ok(result),
        }
    }
}

async fn bounded_media_setup<T>(
    deadline: Option<tokio::time::Instant>,
    setup: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    let Some(end) = deadline else { return setup.await; };
    if tokio::time::Instant::now() >= end {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(end) => Err(std::io::ErrorKind::TimedOut.into()),
        value = setup => value,
    }
}

pub async fn do_fallback<R, W>(
    pools: &ProxyPools,
    mut conn_read: R,
    conn_write: W,
    relay_init: &[u8],
    label: String,
    dc: i32,
    is_test: bool,
    is_media: bool,
    proto: u32,
    splitter: Option<MsgSplitter>,
    clt_dec: &TrackedStream,
    clt_enc: &TrackedStream,
    tg_enc: &TrackedStream,
    tg_dec: &TrackedStream,
    cancel_token: CancellationToken,
) -> bool
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let started = tokio::time::Instant::now();
    let deadline = (is_media && MOBILE_NETWORK.load(Ordering::Relaxed))
        .then(|| started + Duration::from_millis(8000 + rand::random::<u64>() % 1501));
    let mut prefix = Vec::<u8>::new();
    macro_rules! setup {
        ($future:expr) => {{
            if is_media {
                match bounded_media_setup(deadline,
                    setup_while_connected(&mut conn_read, &mut prefix, &cancel_token, $future)).await {
                    Ok(value) => value,
                    Err(e) => {
                        linfo!("ARCH MEDIA event=setup_cancelled dc={} reason={:?} buffered={} setup_ms={} [{}]",
                            dc, e.kind(), prefix.len(), started.elapsed().as_millis(), label);
                        return false;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => return false,
                    result = $future => result,
                }
            }
        }};
    }
    let m_tag = if is_media { " media" } else { "" };
    let fallback_dst = resolve_fallback_target(dc, is_media, is_test);
    let mut worker_domains = CF_WORKER_DOMAINS.read().clone();
    let personal_worker = !worker_domains.is_empty();
    let worker_first_media = is_media && !is_test && personal_worker;
    worker_domains.retain(|d| crate::cfproxy::personal_worker_available(d));
    if personal_worker && worker_domains.is_empty() && !is_test {
        ldebug!("ARCH CF_WORKER event=cooldown_skip dc={} media={} fallback=public_if_enabled", dc, is_media);
    }
    let worker_lane = worker_first_media && !worker_domains.is_empty();
    let skip_cf = is_media && !media_cf_enabled_for(CF_MEDIA.load(Ordering::Relaxed), personal_worker)
        && BUILTIN_DPI_PREFERENCE.load(Ordering::Relaxed) != 3;
    let media_cf_requested = is_media && !is_test
        && (worker_first_media || (!skip_cf && CFPROXY_ENABLED.load(Ordering::Relaxed)));
    if worker_first_media {
        linfo!("ARCH MEDIA_CF event=worker_preferred dc={} configured_workers={} public_media_flag={}",
            dc, worker_domains.len(), CF_MEDIA.load(Ordering::Relaxed));
    }
    // Separate lifetime lease and handshake permits. Keep the former across
    // Worker/public fallback and relay, including all early return paths.
    let scheduler = crate::mobile_scheduler::current();
    let _session = if media_cf_requested && deadline.is_some() {
        let lease = match bounded_media_setup(deadline, setup_while_connected(
            &mut conn_read, &mut prefix, &cancel_token, scheduler.sessions.acquire(dc, &scheduler.stop),
        )).await {
            Ok(Some(lease)) => lease,
            Ok(None) => return false,
            Err(e) => {
                linfo!("ARCH MEDIA event=lease_cancelled dc={} reason={:?} wait_ms={} [{}]",
                    dc, e.kind(), started.elapsed().as_millis(), label);
                return false;
            }
        };
        Some(lease)
    } else { None };
    // Keep at least six seconds for the existing mobile fallback. Trial
    // uses DNS and the same Telegram hostname for TLS and HTTP. Never
    // retry after handing the encrypted client stream to the bridge.
    if media_cf_requested && TELEGRAM_MEDIA_TRIAL.load(Ordering::Relaxed)
        && !DISABLE_SECURE.load(Ordering::Relaxed)
        && deadline.is_some_and(|end| end > tokio::time::Instant::now() + Duration::from_millis(7800))
    {
        if let Some(trial) = scheduler.direct_media.try_start(dc) {
            let budget = Duration::from_millis(1800);
            let host = trial.host.as_str();
            let connect = async {
                let ws = ws_connect_explicit(host, host, WS_PATH, budget, None, true, false).await?;
                ws.send(relay_init).await.map_err(|_| WsError::Other("init".into()))?;
                Ok::<_, WsError>(ws)
            };
            let result = setup!(async {
                tokio::select! {
                    biased;
                    _ = scheduler.stop.cancelled() => None,
                    r = tokio::time::timeout(budget, connect) => Some(r.unwrap_or(Err(WsError::Timeout))),
                }
            });
            match result {
                None => return false,
                Some(Ok(ws)) => {
                    linfo!("ARCH TG_DIRECT event=ready dc={} host={} ws_id={} setup_ms={}",
                        dc, host, ws.diagnostic_id(), started.elapsed().as_millis());
                    let outcome = bridge_ws(
                        std::io::Cursor::new(prefix).chain(conn_read), conn_write, ws, label, dc, true,
                        splitter.or_else(|| MsgSplitter::new(relay_init, proto)),
                        clt_dec.clone_state(), clt_enc.clone_state(),
                        tg_enc.clone_state(), tg_dec.clone_state(), cancel_token,
                    ).await;
                    let failed = outcome.down_bytes == 0 &&
                        (outcome.up_bytes > 0 || outcome.close_reason.starts_with("upstream:"));
                    if failed { trial.failed(); }
                    linfo!("ARCH TG_DIRECT event=end dc={} down_bytes={} cooldown={}", dc, outcome.down_bytes, failed);
                    return true;
                }
                Some(Err(err)) => {
                    trial.failed();
                    linfo!("ARCH TG_DIRECT event=fallback dc={} host={} reason={} cooldown_secs=90", dc, host, err.compact());
                }
            }
        }
    }
    // Handshake permits are released as soon as the relay starts.
    // A saturated setup queue is not an upstream failure.
    let mut media_cf_permit = if media_cf_requested {
        let queued_at = std::time::Instant::now();
        if MEDIA_CF_GATE.available_permits(worker_lane) == 0 {
            linfo!("ARCH MEDIA_CF event=queued dc={} max_global={}", dc,
                crate::media_cf::media_concurrency_limit(worker_lane));
        }
        let Some(permit) = setup!(MEDIA_CF_GATE.acquire_queued(dc, worker_lane, &cancel_token)) else {
            return false;
        };
        STATS.cf_media_started.fetch_add(1, Ordering::Relaxed);
        linfo!("ARCH MEDIA_CF event=trial_start dc={} max_global={} queued_ms={}", dc,
            crate::media_cf::media_concurrency_limit(worker_lane), queued_at.elapsed().as_millis());
        Some(permit)
    } else { None };
    if is_media {
        worker_domains.retain(|d| MEDIA_CF_GATE.route_available(dc, &format!("worker:{}", d), now_monotonic()));
    }
    let media_cf_allowed = !media_cf_requested || media_cf_permit.is_some();
    let use_cf = CFPROXY_ENABLED.load(Ordering::Relaxed) && !is_test && !skip_cf && media_cf_allowed;
    let ws_path = ws_path_for(is_test);
    let secure_port = if DISABLE_SECURE.load(Ordering::Relaxed) { 80 } else { 443 };
    // An explicitly selected CF strategy means the CF proxy, not the
    // worker path. Preserve the worker-first behavior in automatic mode.
    let use_worker = (personal_worker || (!(FORCE_CF_REGULAR.load(Ordering::Relaxed) && !is_media)
        && !(MANUAL_DIRECT_SELECTED.load(Ordering::Relaxed) && !is_media)))
        && !worker_domains.is_empty() && !fallback_dst.is_empty()
        && !is_test && (!skip_cf || personal_worker) && media_cf_allowed;
    if skip_cf
        && !is_test
        && (CFPROXY_ENABLED.load(Ordering::Relaxed) || !worker_domains.is_empty())
    {
        linfo!(
            "[{}] DC{}{} -> CF пропущен (медиа через CF не проходят)",
            label, dc, m_tag
        );
    }

    // Шаг 1: worker-ws (без halves) — порт _cfproxy_worker_fallback.
    if use_worker {
        let port_generation = crate::cfproxy::personal_port_generation();
        // A media relay uses a fresh Worker socket: the regular pool is keyed
        // by DC, not by media payload outcome or destination.
        let pooled = if is_media { None } else {
            pools.cf_worker.get(dc, fallback_dst.clone(), worker_domains.clone()).await
        };
        let worker_ws = if let Some((ws, worker_domain)) = pooled {
            linfo!(
                "[{}] DC{}{} -> CF worker pool hit via {} for {}",
                label, dc, m_tag, worker_domain, fallback_dst
            );
            Some((ws, worker_domain))
        } else if let Some(path) = worker_ws_path(dc, is_media, &fallback_dst) {
            ldebug!("ARCH CF_WORKER event=route dc={} media={} path={}", dc, is_media,
                "/apiws");
            let mut candidates = pools.cf_worker.available_domains(worker_domains.clone()).await;
            candidates.sort_by_key(|d| !is_personal_worker(d));
            linfo!(
                "[{}] DC{}{} -> trying CF worker ({} domain(s)) for {}",
                label, dc, m_tag, candidates.len(), fallback_dst
            );
            let targets: Vec<crate::cf_routes::Target> = candidates
                .into_iter()
                .map(|d| crate::cf_routes::Target { key: d.clone(), host: d })
                .collect();
            let what = format!("DC{}{} CF worker", dc, m_tag);
            let worker_key = format!("worker:{}:{}", is_media, path);
            setup!(crate::cf_routes::connect(
                &worker_key,
                &targets,
                &path,
                if is_media { crate::cf_routes::GROUP_WORKER_MEDIA } else { crate::cf_routes::GROUP_WORKER },
                &label,
                &what,
                false,
            ))
            .map(|(ws, target, _)| (ws, target.key))
        } else {
            lwarn!("ARCH CF_WORKER event=unsupported_dc dc={} media={}", dc, is_media);
            None
        };
        if let Some((ws, worker_domain)) = worker_ws {
            let secure = ws.secure;
            let personal = is_personal_worker(&worker_domain);
            let route = format!("worker:{}", worker_domain);
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            if (!personal || (crate::cfproxy::personal_worker_available(&worker_domain)
                    && (secure || crate::cfproxy::personal_worker_plain_allowed())))
                && setup!(ws.send(relay_init)).is_ok() {
                if let Some(p) = media_cf_permit.as_mut() {
                    p.release_setup_lanes();
                    linfo!("ARCH MEDIA event=ready dc={} ws_id={} setup_ms={} [{}]",
                        dc, ws.diagnostic_id(), started.elapsed().as_millis(), label);
                }
                let outcome = bridge_ws(
                    std::io::Cursor::new(prefix).chain(conn_read),
                    conn_write,
                    ws,
                    label,
                    dc,
                    is_media,
                    None, // оригинал: splitter=None для worker
                    clt_dec.clone_state(),
                    clt_enc.clone_state(),
                    tg_enc.clone_state(),
                    tg_dec.clone_state(),
                    cancel_token.clone(),
                )
                .await;
                if personal && !cancel_token.is_cancelled()
                    && (!is_media || !outcome.inconclusive_media())
                    && outcome.up_bytes > 500 && outcome.down_bytes == 0 {
                    if crate::cfproxy::mark_personal_worker_unresponsive(port_generation, &worker_domain) {
                        linfo!("ARCH CF_WORKER event=payload_failure dc={} media={} up_bytes={} down_bytes={} cooldown_secs=60 classification=heuristic",
                            dc, is_media, outcome.up_bytes, outcome.down_bytes);
                    }
                    if crate::cfproxy::record_personal_worker_outcome(
                        port_generation, secure, outcome.up_bytes, outcome.down_bytes) {
                        linfo!("ARCH CF_WORKER event=plain_payload_failure dc={} media={} cooldown_secs=120 preferred_port=443", dc, is_media);
                    }
                }
                record_media_cf_outcome(&mut media_cf_permit, dc, &route, &outcome);
                return true;
            }
            if let Some(p) = media_cf_permit.as_ref() {
                p.record_route(&route, now_monotonic(), true);
            }
            let _ = setup!(ws.close());
            // No client bytes have been consumed; continue to the next transport.
        }
    }

    // Release the Worker lane before waiting for a public lane, so a
    // group of Worker failures cannot deadlock the shared admission gate.
    if worker_lane && use_cf {
        drop(media_cf_permit.take());
        linfo!("ARCH MEDIA_CF event=worker_setup_failed dc={} fallback=public_ws", dc);
        let Some(permit) = setup!(MEDIA_CF_GATE.acquire_queued(dc, false, &cancel_token)) else {
            return false;
        };
        media_cf_permit = Some(permit);
    }

    // HTTP_MEDIA is deliberately inactive: the public relay uses WebSocket only.

    // Try a second fresh CF candidate only if sending the initialization
    // failed before the client relay started. Once bridge_ws consumes the
    // stream, the Telegram client must retry; never replay encrypted data.
    if use_cf {
        let attempts = if is_media { 2 } else { 1 };
        for _ in 0..attempts {
            linfo!("[{}] DC{}{} -> trying CF proxy", label, dc, m_tag);
            let Some((ws, chosen_domain)) = setup!(cfproxy_acquire_ws(dc, is_media, ws_path, &label)) else { break; };
            let route = format!("cf:{}", chosen_domain);
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            linfo!(" DC{}{} подключен через CF {}", dc, m_tag, chosen_domain);
            if setup!(ws.send(relay_init)).is_ok() {
                if let Some(p) = media_cf_permit.as_mut() {
                    p.release_setup_lanes();
                    linfo!("ARCH MEDIA event=ready dc={} ws_id={} setup_ms={} [{}]",
                        dc, ws.diagnostic_id(), started.elapsed().as_millis(), label);
                }
                let outcome = bridge_ws(
                    std::io::Cursor::new(prefix).chain(conn_read), conn_write, ws, label, dc, is_media,
                    splitter.or_else(|| MsgSplitter::new(relay_init, proto)),
                    clt_dec.clone_state(), clt_enc.clone_state(),
                    tg_enc.clone_state(), tg_dec.clone_state(), cancel_token,
                ).await;
                record_media_cf_outcome(&mut media_cf_permit, dc, &route, &outcome);
                if !is_media {
                    let failed = early_upstream_close(outcome.elapsed, outcome.down_bytes, &outcome.close_reason);
                    if failed || outcome.down_bytes >= 64 {
                        crate::balancer::BALANCER.write().record_outcome(dc, false, &chosen_domain, failed);
                    }
                }
                return true;
            }
            if !is_media {
                crate::balancer::BALANCER.write().record_outcome(dc, false, &chosen_domain, true);
            }
            if let Some(p) = media_cf_permit.as_ref() {
                let cooldown = p.record_route(&route, now_monotonic(), true);
                linfo!("ARCH MEDIA_CF event=init_failed dc={} route={} cooldown_secs={:.0}", dc, route, cooldown);
            }
            let _ = setup!(ws.close());
        }
    }

    if media_cf_permit.is_some() {
        STATS.cf_media_short_fail.fetch_add(1, Ordering::Relaxed);
        linfo!("ARCH MEDIA_CF event=connect_failed dc={} scope=individual_routes", dc);
    }
    drop(media_cf_permit);

    // If both permitted WS setups failed, do not replay payload or
    // force a direct TCP connection for configured Worker media.
    if worker_first_media || (media_cf_requested && MOBILE_NETWORK.load(Ordering::Relaxed)) {
        linfo!("ARCH MEDIA_CF event=ws_routes_unavailable dc={} action=retry_client_no_direct_tcp", dc);
        defer_failed_route_close(&cancel_token).await;
        return false;
    }

    // Do not repeatedly enter the same failed direct path during a mobile
    // media retry. WS cooldown is a reachability heuristic, not proof that
    // every TCP service at the address is unavailable. Respect existing
    // cooldown expiry and retain direct fallback outside this situation.
    if media_cf_requested {
        let now = now_monotonic();
        let configured = resolve_configured_target(dc, true);
        let dc_key = DcKey::new(dc, true, is_test);
        let ip_on_cooldown = {
            let failures = IP_FAIL_UNTIL.read();
            failures.get(&fallback_dst).is_some_and(|until| *until > now)
                || configured.as_ref().and_then(|ip| failures.get(ip)).is_some_and(|until| *until > now)
        };
        let dc_on_cooldown = DC_FAIL_UNTIL.read().get(&dc_key).is_some_and(|until| *until > now);
        let tcp_on_cooldown = TCP_FAIL_UNTIL.lock().get(&fallback_dst)
            .is_some_and(|until| *until > std::time::Instant::now());
        if ip_on_cooldown || dc_on_cooldown || tcp_on_cooldown {
            linfo!("ARCH MEDIA_CF event=tcp_deferred dc={} ip_cooldown={} dc_cooldown={} tcp_cooldown={}",
                dc, ip_on_cooldown, dc_on_cooldown, tcp_on_cooldown);
            defer_failed_route_close(&cancel_token).await;
            return false;
        }
    }

    // Шаг 3: tcp.
    if !fallback_dst.is_empty() {
        linfo!(
            "[{}] DC{}{} -> TCP fallback to {}:{}",
            label, dc, m_tag, fallback_dst, secure_port
        );
        return tcp_fallback(
            std::io::Cursor::new(prefix).chain(conn_read),
            conn_write,
            &fallback_dst,
            secure_port,
            relay_init,
            label,
            (
                clt_dec.clone_state(),
                clt_enc.clone_state(),
                tg_enc.clone_state(),
                tg_dec.clone_state(),
            ),
            cancel_token,
        )
        .await;
    }

    defer_failed_route_close(&cancel_token).await;
    false
}

// ---------------------------------------------------------------------------
// Client serving — порт tg_ws_proxy._handle_client (dd + ee/FakeTLS).
// ---------------------------------------------------------------------------

async fn read_proxy_protocol_line(conn: &mut TcpStream) -> Option<String> {
    let mut line = Vec::with_capacity(108);
    let mut byte = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = conn.read(&mut byte).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if line.len() > 108 {
                break;
            }
        }
        Ok::<(), ()>(())
    })
    .await;
    match res {
        Ok(Ok(())) => Some(String::from_utf8_lossy(&line).to_string()),
        _ => None,
    }
}

pub async fn handle_client(
    pools: Arc<ProxyPools>,
    mut conn: TcpStream,
    cancel_token: CancellationToken,
) {
    STATS.connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.connections_active.fetch_add(1, Ordering::Relaxed);
    let sid = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    struct ActiveGuard { sid: u64 }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            ldebug!("RC3 SESSION id={} event=finished", self.sid);
            if STATS.connections_active.load(Ordering::Relaxed) > 0 {
                STATS.connections_active.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    let _guard = ActiveGuard { sid };

    let peer = conn
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut label = format!("s{} {}", sid, peer);
    ldebug!("RC3 SESSION id={} event=accepted", sid);

    let _ = conn.set_nodelay(true);

    let current_secret = PROXY_SECRET.read().clone();
    let secret_bytes = hex::decode(&current_secret).unwrap_or_default();

    // PROXY protocol (proxy_config.proxy_protocol в оригинале).
    if PROXY_PROTOCOL.load(Ordering::Relaxed) {
        match read_proxy_protocol_line(&mut conn).await {
            Some(line) => {
                let text = line.trim().to_string();
                if text.starts_with("PROXY ") {
                    let parts: Vec<&str> = text.split_whitespace().collect();
                    if parts.len() >= 6 {
                        label = format!("s{} {}:{}", sid, parts[2], parts[4]);
                    }
                    ldebug!("[{}] PROXY protocol: {}", label, text);
                } else {
                    ldebug!("[{}] expected PROXY header, got: {:?}", label, &text[..text.len().min(60)]);
                }
            }
            None => {
                ldebug!("[{}] disconnected during PROXY header", label);
                return;
            }
        }
    }

    // FakeTLS (ee-secret): первый байт решает всё — как _read_client_init.
    let masking = FAKE_TLS_DOMAIN.read().clone();
    if !masking.is_empty() {
        let mut first = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut first)).await
        {
            Ok(Ok(_)) => {}
            _ => {
                ldebug!("[{}] client disconnected before handshake", label);
                return;
            }
        }
        if first[0] == faketls::TLS_RECORD_HANDSHAKE {
            match faketls::server_handshake(conn, first[0], &secret_bytes, &masking, &label).await
            {
                Some(plain) => {
                    serve_core(
                        &pools,
                        plain.read,
                        plain.write,
                        label,
                        secret_bytes,
                        cancel_token,
                    )
                    .await;
                }
                None => {}
            }
            return;
        } else {
            ldebug!("[{}] non-TLS byte 0x{:02X} -> HTTP redirect", label, first[0]);
            let redirect = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                masking
            );
            let _ = conn.write_all(redirect.as_bytes()).await;
            return;
        }
    }

    let (conn_read, conn_write) = tokio::io::split(conn);
    serve_core(
        &pools,
        conn_read,
        conn_write,
        label,
        secret_bytes,
        cancel_token,
    )
    .await;
}

/// Ядро обслуживания соединения: 64-байтный handshake → маршрут → bridge.
/// Generic над транспортом (TcpStream-halves или FakeTLS-duplex-halves).
async fn serve_core<R, W>(
    pools: &ProxyPools,
    mut conn_read: R,
    mut conn_write: W,
    label: String,
    secret_bytes: Vec<u8>,
    cancel_token: CancellationToken,
) where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // 64-байтный handshake
    let mut handshake = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(10), conn_read.read_exact(&mut handshake)).await
    {
        Ok(Ok(_)) => {}
        _ => {
            ldebug!("[{}] client disconnected before handshake", label);
            return;
        }
    }

    if is_http_transport(&handshake) {
        STATS.connections_http_reject.fetch_add(1, Ordering::Relaxed);
        let _ = conn_write
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        let _ = conn_write.shutdown().await;
        return;
    }

    // _try_handshake: key = SHA256(prekey + secret).
    let clt_dec_prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let clt_dec_iv = &handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let mut hash_dec = Sha256::new();
    hash_dec.update(clt_dec_prekey);
    hash_dec.update(&secret_bytes);
    let mut clt_decryptor = new_aes_ctr(&hash_dec.finalize(), clt_dec_iv);

    let mut decrypted = handshake;
    clt_decryptor.xor(&mut decrypted);

    let proto_tag = &decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4];
    let proto = LittleEndian::read_u32(proto_tag);
    if !valid_proto(proto) {
        STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
        note_bad_handshake(&label);
        // Клиент с чужим секретом переподключается без паузы (сотни раз в
        // секунду) и забивает лог и процессор. Держим отказ 2 с — это
        // замедляет его цикл в десятки раз и ничего не стоит.
        tokio::time::sleep(Duration::from_secs(2)).await;
        return;
    }

    let dc_raw = LittleEndian::read_i16(&decrypted[DC_IDX_POS..DC_IDX_POS + 2]);
    let (dc, is_media, encoded_test) = decode_mtproxy_dc(dc_raw);
    let is_test_dc = FORCE_TEST_DC.load(Ordering::Relaxed) || encoded_test;
    let Some(dc_idx) = relay_dc_index(dc, is_media) else {
        STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
        lwarn!("ARCH HANDSHAKE event=invalid_dc raw_dc={}", dc_raw);
        return;
    };
    let m_tag = if is_media { " media" } else { "" };
    let proto_int = proto;
    // No payload, key material or credentials in this diagnostic.
    ldebug!("ARCH HANDSHAKE event=dc_mapping raw_dc={} upstream_dc={} media={} test={}",
        dc_raw, dc_idx, is_media, is_test_dc);

    ldebug!(
        "[{}] handshake ok: DC{}{} proto=0x{:08X}{}",
        label,
        dc,
        m_tag,
        proto_int,
        if is_test_dc { " test" } else { "" }
    );

    // relayInit генерация (1-в-1 c Go + RESERVED из utils.py).
    let mut relay_init = [0u8; 64];
    loop {
        rand::thread_rng().fill_bytes(&mut relay_init);
        if relay_init[0] == RESERVED_FIRST_BYTE {
            continue;
        }
        if is_reserved_start(&relay_init[..4]) {
            continue;
        }
        if relay_init[4] == 0 && relay_init[5] == 0 && relay_init[6] == 0 && relay_init[7] == 0 {
            continue;
        }
        break;
    }

    let mut tg_dec_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        tg_dec_prekey_and_iv[i] = relay_init[8 + 47 - i];
    }

    let mut tg_encryptor = new_aes_ctr(&relay_init[8..40], &relay_init[40..56]);
    let tg_decryptor = new_aes_ctr(&tg_dec_prekey_and_iv[..32], &tg_dec_prekey_and_iv[32..]);

    let mut tail_random = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut tail_random);
    seal_relay_header(&mut relay_init, proto, dc_idx, tail_random, &mut tg_encryptor);

    // clt_encryptor: prekey/iv = reverse(client_dec_prekey_iv), key=SHA256+secret.
    let mut clt_enc_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        clt_enc_prekey_and_iv[i] = handshake[8 + 47 - i];
    }
    let mut hash_enc = Sha256::new();
    hash_enc.update(&clt_enc_prekey_and_iv[..32]);
    hash_enc.update(&secret_bytes);
    let clt_encryptor = new_aes_ctr(&hash_enc.finalize(), &clt_enc_prekey_and_iv[32..]);

    let dc_key = DcKey::new(dc, is_media, is_test_dc);
    let now = now_monotonic();
    let ws_path = ws_path_for(is_test_dc);

    // A configured Worker uses the existing WebSocket bridge for both
    // session types. Never consume a media packet for an HTTP preflight.
    if !is_test_dc && (personal_worker_configured()
        || (is_media && MOBILE_NETWORK.load(Ordering::Relaxed)
            && CFPROXY_ENABLED.load(Ordering::Relaxed) && CF_MEDIA.load(Ordering::Relaxed))) {
        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        do_fallback(
            pools, conn_read, conn_write, &relay_init, label, dc, is_test_dc,
            is_media, proto_int, splitter_fb, &clt_decryptor, &clt_encryptor,
            &tg_encryptor, &tg_decryptor, cancel_token,
        ).await;
        return;
    }

    // Explicit upstream is tried before CF or direct paths. Only continue
    // to another route before consuming client payload; never replay a relay.
    if let Some(upstream) = upstream_for(is_media) {
        let dst = resolve_fallback_target(dc, is_media, is_test_dc);
        static DIALS: once_cell::sync::Lazy<tokio::sync::Semaphore> =
            once_cell::sync::Lazy::new(|| tokio::sync::Semaphore::new(8));
        let admission = tokio::select! {
            _ = cancel_token.cancelled() => return,
            result = tokio::time::timeout(Duration::from_millis(500), DIALS.acquire()) => result,
        };
        let mut selected = None;
        if let Ok(Ok(lane)) = admission {
            if !dst.is_empty() {
                let result = tokio::select! {
                    _ = cancel_token.cancelled() => return,
                    result = tokio::time::timeout(MOBILE_DIAL_TIMEOUT, connect_upstream_socks5(&upstream, &dst, 443)) => result,
                };
                match result {
                    Ok(Ok(stream)) => selected = Some(stream),
                    Ok(Err(err)) => lwarn!("ARCH SOCKS5 event=connect_failed dc={} media={} kind={:?}", dc, is_media, err.kind()),
                    Err(_) => lwarn!("ARCH SOCKS5 event=timeout dc={} media={}", dc, is_media),
                }
            }
            drop(lane);
        }
        if let Some(mut remote) = selected {
            let sent = tokio::select! {
                _ = cancel_token.cancelled() => return,
                result = tokio::time::timeout(MOBILE_DIAL_TIMEOUT, remote.write_all(&relay_init)) => result,
            };
            if matches!(sent, Ok(Ok(()))) {
                linfo!("ARCH SOCKS5 event=relay dc={} media={}", dc, is_media);
                STATS.connections_tcp_fallback.fetch_add(1, Ordering::Relaxed);
                bridge_tcp(
                    conn_read, conn_write, remote,
                    clt_decryptor, clt_encryptor, tg_encryptor, tg_decryptor, cancel_token,
                ).await;
                return;
            }
        }
        linfo!("ARCH SOCKS5 event=fallback dc={} media={}", dc, is_media);
        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        do_fallback(
            pools, conn_read, conn_write, &relay_init, label, dc, is_test_dc,
            is_media, proto_int, splitter_fb, &clt_decryptor, &clt_encryptor,
            &tg_encryptor, &tg_decryptor, cancel_token,
        ).await;
        return;
    }

    // Builtin profiles use fresh direct sockets, including media-specific
    // domains; never consume stale idle sockets left by another route.
    if let Some(mode) = builtin_direct_mode() {
        static DIALS: once_cell::sync::Lazy<tokio::sync::Semaphore> =
            once_cell::sync::Lazy::new(|| tokio::sync::Semaphore::new(8));
        let admission = tokio::select! {
            _ = cancel_token.cancelled() => return,
            result = tokio::time::timeout(Duration::from_secs(2), DIALS.acquire()) => result,
        };
        let mut connected = None;
        if let Ok(Ok(lane)) = admission {
            let target = resolve_configured_target(dc, is_media)
                .unwrap_or_else(|| resolve_fallback_target(dc, is_media, is_test_dc));
            if let Some(domain) = ws_domains(dc, is_media).into_iter().next() {
                let dial_addr = if target.is_empty() { domain.as_str() } else { target.as_str() };
                let result = tokio::select! {
                    _ = cancel_token.cancelled() => return,
                    result = ws_connect_builtin_any(dial_addr, &domain, ws_path, MOBILE_DIAL_TIMEOUT, mode) => result,
                };
                match result {
                    Ok(ws) => connected = Some(ws),
                    Err(e) => ldebug!("ARCH BUILTIN_DPI event=connect_failed dc={} media={} mode={} error={}", dc, is_media, mode, e.compact()),
                }
            }
            drop(lane);
        }
        if let Some(ws) = connected {
            if ws.send(&relay_init).await.is_ok() {
                linfo!("ARCH BUILTIN_DPI event=relay dc={} media={} mode={} secure={}", dc, is_media, mode, ws.secure);
                let splitter = MsgSplitter::new(&relay_init, proto_int);
                bridge_ws(conn_read, conn_write, ws, label, dc, is_media, splitter,
                    clt_decryptor, clt_encryptor, tg_encryptor, tg_decryptor, cancel_token).await;
                return;
            }
            ws.close().await;
        }
        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        do_fallback(
            pools, conn_read, conn_write, &relay_init, label, dc, is_test_dc,
            is_media, proto_int, splitter_fb, &clt_decryptor, &clt_encryptor,
            &tg_encryptor, &tg_decryptor, cancel_token,
        ).await;
        return;
    }

    // A configured personal Worker is preferred for both session types
    // unless a direct builtin profile or explicit upstream is selected.
    if !is_test_dc && (personal_worker_configured() ||
        BUILTIN_DPI_PREFERENCE.load(Ordering::Relaxed) == 3) {
        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        do_fallback(
            pools, conn_read, conn_write, &relay_init, label, dc, is_test_dc,
            is_media, proto_int, splitter_fb, &clt_decryptor, &clt_encryptor,
            &tg_encryptor, &tg_decryptor, cancel_token,
        ).await;
        return;
    }

    // Manual CF mode must actually route regular Telegram sessions through
    // CF, instead of merely setting CFPROXY_ENABLED while direct WS still wins.
    // Media remains on the original direct path unless Media CF is explicitly
    // enabled by the existing settings.
    if (FORCE_CF_REGULAR.load(Ordering::Relaxed) || upstream_mode() == 1)
        && CFPROXY_ENABLED.load(Ordering::Relaxed)
        && !is_media && !is_test_dc
    {
        linfo!("ARCH STRATEGY event=force_cf dc={} media=false", dc);
        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        do_fallback(
            pools, conn_read, conn_write, &relay_init, label, dc, is_test_dc,
            is_media, proto_int, splitter_fb, &clt_decryptor, &clt_encryptor,
            &tg_encryptor, &tg_decryptor, cancel_token,
        ).await;
        return;
    }

    let target_opt = resolve_configured_target(dc, is_media);
    let dc_configured = target_opt.is_some();
    let target = target_opt.unwrap_or_default();

    let blacklisted = WS_BLACKLIST.read().get(&dc_key).copied().unwrap_or(false);
    let ip_cooldown_active = if target.is_empty() {
        false
    } else {
        IP_FAIL_UNTIL.read().get(&target).map(|until| now < *until).unwrap_or(false)
    };
    let is_any_cf_fallback =
        CFPROXY_ENABLED.load(Ordering::Relaxed) || !CF_WORKER_DOMAINS.read().is_empty();
    // Медиа через CF не ходят — значит, и уводить их с прямого пути из-за
    // чёрного списка / cooldown некуда: пробуем прямой путь всегда.
    let media_direct_only = media_skips_cf(is_media) && is_any_cf_fallback;

    // Fallback если DC нет в конфиге, WS в чёрном списке или IP на cooldown —
    // порт ветки из _handle_client оригинала.
    let mut pooled_ws: Option<RawWebSocket> = None;
    let mut use_pooled_direct = false;
    if !dc_configured
        || (blacklisted && !media_direct_only)
        || (ip_cooldown_active && is_any_cf_fallback && !media_direct_only)
    {
        if !dc_configured {
            linfo!("[{}] DC{} not in config -> fallback", label, dc);
        } else {
            // Шанс пулу: и при таймауте, и при чёрном списке. Раньше при
            // blacklisted пул не спрашивали вовсе, и DC уходил в фолбэк, хотя
            // в пуле лежали готовые рабочие WS (WS pool refilled DC2: 4 ready).
            if !is_test_dc {
                let domains = ws_domains(dc, is_media);
                pooled_ws = pools
                    .ws
                    .get(dc, is_media, target.clone(), domains)
                    .await;
            }
            let why = if blacklisted { "blacklisted" } else { "timed out" };
            if pooled_ws.is_none() {
                linfo!(
                    "[{}] DC{}{} WS {} ({}) -> fallback",
                    label, dc, m_tag, why, target
                );
            } else {
                linfo!(
                    "[{}] DC{}{} WS {} ({}), but pool hit -> using WS",
                    label, dc, m_tag, why, target
                );
                use_pooled_direct = true;
            }
        }

        if !use_pooled_direct {
            let splitter = MsgSplitter::new(&relay_init, proto_int);
            let ok = do_fallback(
                pools,
                conn_read,
                conn_write,
                &relay_init,
                label.clone(),
                dc,
                is_test_dc,
                is_media,
                proto_int,
                splitter,
                &clt_decryptor,
                &clt_encryptor,
                &tg_encryptor,
                &tg_decryptor,
                cancel_token,
            )
            .await;
            if !ok {
                lwarn!("[{}] DC{}{} no fallback available", label, dc, m_tag);
            }
            return;
        }
    }

    let fail_until = DC_FAIL_UNTIL.read().get(&dc_key).copied().unwrap_or(0.0);
    let ws_timeout = if now < fail_until {
        WS_FAIL_TIMEOUT
    } else {
        WS_DIRECT_TIMEOUT
    };
    let ws_timeout = if !background_direct_pool_allowed() && !is_test_dc && !media_direct_only {
        ws_timeout.min(WS_MOBILE_DIRECT_TIMEOUT)
    } else {
        ws_timeout
    };

    let domains = ws_domains(dc, is_media);
    // pooled_ws уже может держать WS из cooldown-ветки.
    let mut ws_opt = pooled_ws;
    let mut ws_failed_redirect = false;
    let mut ws_timed_out = false;
    let mut ws_busy = false;
    let mut all_redirects = true;

    if ws_opt.is_none() && !is_test_dc {
        ws_opt = pools
            .ws
            .get(dc, is_media, target.clone(), domains.clone())
            .await;
        if ws_opt.is_some() {
            linfo!("[{}] DC{}{} -> pool hit via {}", label, dc, m_tag, target);
        }
    }

    if ws_opt.is_none() {
        for domain in &domains {
            let url = format!("wss://{}{} via {}", domain, ws_path, target);
            linfo!("[{}] DC{}{} -> {}", label, dc, m_tag, url);
            match ws_connect_direct_limited(&target, domain, ws_path, ws_timeout, None).await {
                Ok(ws) => {
                    all_redirects = false;
                    ws_opt = Some(ws);
                    break;
                }
                Err(WsError::Handshake(h)) if h.is_redirect() => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    ws_failed_redirect = true;
                    lwarn!(
                        "[{}] DC{}{} got {} from {} -> {}",
                        label,
                        dc,
                        m_tag,
                        h.status_code,
                        domain,
                        if h.location.is_empty() { "?" } else { &h.location }
                    );
                    continue;
                }
                Err(WsError::Handshake(h)) => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    all_redirects = false;
                    lwarn!(
                        "[{}] DC{}{} WS handshake: {}",
                        label, dc, m_tag, h.status_line
                    );
                    continue;
                }
                Err(WsError::Busy) => {
                    ldebug!("ARCH DIRECT event=local_capacity dc={} media={} action=fallback", dc, is_media);
                    ws_busy = true;
                    all_redirects = false;
                    break;
                }
                Err(WsError::Timeout) => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    ws_timed_out = true;
                    lwarn!(
                        "[{}] DC{}{} WS connect timed out via {}",
                        label, dc, m_tag, domain
                    );
                    break;
                }
                Err(exc) => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    all_redirects = false;
                    lwarn!(
                        "[{}] DC{}{} WS connect failed: {}",
                        label, dc, m_tag, exc.compact()
                    );
                    continue;
                }
            }
        }
    } else {
        all_redirects = false;
    }

    // The failure policy is independent of the transport and pool.
    // A full local admission queue must never blacklist/penalize a remote DC.
    if ws_opt.is_none() {
        let failure = DirectFailure::classify(
            ws_busy, ws_timed_out, ws_failed_redirect, all_redirects
        );
        ldebug!("ARCH POLICY event=direct_failed dc={} media={} kind={:?}",
            dc, is_media, failure);
        if failure.penalize_ip() && !target.is_empty() {
            IP_FAIL_UNTIL
                .write()
                .insert(target.clone(), now + ip_fail_cooldown());
            linfo!(
                "[{}] DC{}{} WS connect to {} timed out, cooldown for {}s",
                label, dc, m_tag, target, ip_fail_cooldown() as i64
            );
        }

        if failure.blacklist_for_redirect() {
            WS_BLACKLIST.write().insert(dc_key, true);
            lwarn!("[{}] DC{}{} blacklisted for WS (all 302)", label, dc, m_tag);
        } else if failure.penalize_dc() {
            DC_FAIL_UNTIL.write().insert(dc_key, now + DC_FAIL_COOLDOWN);
            linfo!(
                "[{}] DC{}{} WS failed for {}s",
                label, dc, m_tag, DC_FAIL_COOLDOWN as i64
            );
        } else {
            ldebug!("ARCH POLICY event=skip_remote_penalty dc={} media={}",
                dc, is_media);
        }

        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        let ok = do_fallback(
            pools,
            conn_read,
            conn_write,
            &relay_init,
            label.clone(),
            dc,
            is_test_dc,
            is_media,
            proto_int,
            splitter_fb,
            &clt_decryptor,
            &clt_encryptor,
            &tg_encryptor,
            &tg_decryptor,
            cancel_token,
        )
        .await;
        if ok {
            linfo!("[{}] DC{}{} fallback closed", label, dc, m_tag);
        }
        return;
    }

    if !target.is_empty() {
        IP_FAIL_UNTIL.write().remove(&target);
    }
    pools.ws.report_success(dc, is_media).await;
    STATS.connections_ws.fetch_add(1, Ordering::Relaxed);

    let splitter = MsgSplitter::new(&relay_init, proto_int);
    if splitter.is_some() {
        ldebug!(
            "[{}] MsgSplitter activated for proto 0x{:08X}",
            label, proto_int
        );
    }

    // send direct init (с retry на свежий WS как мобильное улучшение).
    let mut ws = ws_opt.take().unwrap();
    let mut send_ok = ws.send(&relay_init).await.is_ok();
    if send_ok {
        ldebug!(" direct relayInit sent DC{}{}", dc, m_tag);
    } else {
        lwarn!(" direct relayInit write fail DC{}{}: closed", dc, m_tag);
        ws.close().await;
        pools.ws.drain(dc, is_media).await;

        DC_FAIL_UNTIL.write().insert(dc_key, now + DC_FAIL_COOLDOWN);

        lwarn!(" direct retry fresh ws DC{}{}", dc, m_tag);
        let (retry_ws, retry_failed_redirect, retry_all_redirects) =
            connect_direct_ws(&target, &domains, ws_timeout, ws_path).await;
        match retry_ws {
            None => {
                if retry_failed_redirect && retry_all_redirects {
                    WS_BLACKLIST.write().insert(dc_key, true);
                    lwarn!(" DC{}{} заблокирован (302)", dc, m_tag);
                }
                lwarn!(" direct fallback DC{}{}", dc, m_tag);
                let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
                do_fallback(
                    pools,
                    conn_read,
                    conn_write,
                    &relay_init,
                    label,
                    dc,
                    is_test_dc,
                    is_media,
                    proto_int,
                    splitter_fb,
                    &clt_decryptor,
                    &clt_encryptor,
                    &tg_encryptor,
                    &tg_decryptor,
                    cancel_token,
                )
                .await;
                return;
            }
            Some(rws) => {
                if rws.send(&relay_init).await.is_err() {
                    lwarn!(" direct relayInit write fail DC{}{}: closed", dc, m_tag);
                    rws.close().await;
                    lwarn!(" direct fallback DC{}{}", dc, m_tag);
                    let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
                    do_fallback(
                        pools,
                        conn_read,
                        conn_write,
                        &relay_init,
                        label,
                        dc,
                        is_test_dc,
                        is_media,
                        proto_int,
                        splitter_fb,
                        &clt_decryptor,
                        &clt_encryptor,
                        &tg_encryptor,
                        &tg_decryptor,
                        cancel_token,
                    )
                    .await;
                    return;
                }
                ws = rws;
                send_ok = true;
            }
        }
    }
    let _ = send_ok;

    DC_FAIL_UNTIL.write().remove(&dc_key);
    bridge_ws(
        conn_read,
        conn_write,
        ws,
        label,
        dc,
        is_media,
        splitter,
        clt_decryptor,
        clt_encryptor,
        tg_encryptor,
        tg_decryptor,
        cancel_token,
    )
    .await;
}

// connectDirectWS — прямой перебор доменов (тихий, для retry-пути).
pub async fn connect_direct_ws(
    target: &str,
    domains: &[String],
    timeout: f64,
    ws_path: &str,
) -> (Option<RawWebSocket>, bool, bool) {
    if domains.is_empty() {
        return (None, false, false);
    }
    let mut ws_failed_redirect = false;
    let mut all_redirects = true;

    for dom in domains {
        match ws_connect_direct_limited(target, dom, ws_path, timeout, None).await {
            Ok(ws) => return (Some(ws), ws_failed_redirect, false),
            Err(WsError::Handshake(h)) => {
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                if h.is_redirect() {
                    ws_failed_redirect = true;
                } else {
                    all_redirects = false;
                }
            }
            Err(WsError::Busy) => {
                ldebug!("RC4 DIRECT event=busy action=retry_fallback");
                all_redirects = false;
                break;
            }
            Err(WsError::Timeout) => {
                // Timeout is not an HTTP redirect and must not blacklist the route.
                all_redirects = false;
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                break;
            }
            Err(_) => {
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                all_redirects = false;
            }
        }
    }
    (None, ws_failed_redirect, all_redirects)
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub async fn run_proxy(
    pools: Arc<ProxyPools>,
    host: String,
    port: u16,
    dc_opt_map: HashMap<i32, String>,
    cancel_root: CancellationToken,
    listener: TcpListener,
) -> std::io::Result<()> {
    let (dc_opt_map, auto_direct) =
        auto_dc_defaults(dc_opt_map, CFPROXY_ENABLED.load(Ordering::Relaxed));
    AUTO_DIRECT_ACTIVE.store(auto_direct, Ordering::Relaxed);
    {
        let mut m = DC_OPT.write();
        *m = dc_opt_map.clone();
    }

    let mut tasks = tokio::task::JoinSet::new();
    let refresh_stop = cancel_root.clone();
    tasks.spawn(async move {
        tokio::select! {
            biased;
            _ = refresh_stop.cancelled() => (),
            _ = start_cfproxy_refresh() => (),
        }
    });

    {
        let p = pools.clone();
        let map = dc_opt_map.clone();
        tasks.spawn(async move {
            p.warmup(&map).await;
        });
    }

    linfo!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    linfo!("  TG WS Proxy запущен");
    linfo!("  Адрес: {}:{}", host, port);
    linfo!("  Target DC IPs:");
    let mut dcs: Vec<i32> = dc_opt_map.keys().copied().collect();
    dcs.sort();
    for dc in dcs {
        if let Some(ip) = dc_opt_map.get(&dc) {
            linfo!("    DC{}: {}", dc, ip);
        }
    }
    if CFPROXY_ENABLED.load(Ordering::Relaxed) {
        linfo!("  CF proxy:      enabled");
    }
    if auto_direct {
        linfo!("  Авто-режим:    сначала прямой путь DC2/DC4, при отказе — CF");
    }
    if !CF_WORKER_DOMAINS.read().is_empty() {
        linfo!(
            "  CF worker:     enabled ({})",
            CF_WORKER_DOMAINS.read().join(", ")
        );
    }
    linfo!(
        "  CF режим:      {}{}",
        if DISABLE_SECURE.load(Ordering::Relaxed) { "порт 80" } else { "TLS 443" },
        if CF_AUTO_MODE.load(Ordering::Relaxed) { ", при отказе пробуется второй порт" } else { "" }
    );
    linfo!("  CF transport:  standard WebSocket (OpenSSL TLS on 443), HTTP_MEDIA=off");
    if !FAKE_TLS_DOMAIN.read().is_empty() {
        linfo!("  Fake TLS:      {}", FAKE_TLS_DOMAIN.read().clone());
    }

    let cancel_stats = cancel_root.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel_stats.cancelled() => return,
                _ = interval.tick() => {
                    linfo!(" {}", STATS.summary_ru());
                }
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = cancel_root.cancelled() => {
                break;
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = result { lwarn!("ARCH SERVICE task_error={}", e); }
            }
            accept = listener.accept() => {
                match accept {
                    Ok((conn, _)) => {
                        let p = pools.clone();
                        let cancel = cancel_root.child_token();
                        tasks.spawn(async move {
                            handle_client(p, conn, cancel).await;
                        });
                    }
                    Err(_) => {
                        continue;
                    }
                }
            }
        }
    }

    drop(listener);
    cancel_root.cancel();
    finish_service_tasks(&mut tasks).await;
    linfo!("ARCH SERVICE event=tasks_drained");
    pools.close_all().await;
    Ok(())
}

async fn finish_service_tasks(tasks: &mut tokio::task::JoinSet<()>) {
    // Let relays record their final counters, then abort incomplete handshakes.
    if tokio::time::timeout(Duration::from_millis(250), async {
        while tasks.join_next().await.is_some() {}
    }).await.is_err() {
        linfo!("ARCH SERVICE event=abort_pending count={}", tasks.len());
        tasks.shutdown().await;
    }
}

pub fn parse_cidr_pool(cidrs_str: &str) -> HashMap<i32, String> {
    let mut result = HashMap::new();
    if cidrs_str.trim().is_empty() {
        return result;
    }
    for pair in cidrs_str.split(',') {
        let parts: Vec<&str> = pair.split(':').collect();
        if parts.len() == 2 {
            let dc_raw = parts[0].trim();
            let ip_raw = parts[1].trim();
            if let Ok(dc) = dc_raw.parse::<i32>() {
                if !ip_raw.is_empty() {
                    if let Ok(ip) = ip_raw.parse::<std::net::IpAddr>() {
                        result.insert(dc, ip.to_string());
                    }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tcp_port_tests {
    use super::*;
    use tokio::net::TcpListener;

    static SERIAL: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));

    async fn listener() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (l, p)
    }

    #[tokio::test(start_paused = true)]
    async fn downstream_progress_extends_idle_deadline() {
        let activity = Mutex::new(tokio::time::Instant::now());
        let idle = wait_for_bridge_idle(&activity);
        tokio::pin!(idle);
        for _ in 0..3 {
            tokio::select! {
                _ = &mut idle => panic!("active download expired"),
                _ = tokio::time::sleep(BRIDGE_READ_TIMEOUT * 3 / 4) => {},
            }
            *activity.lock().await = tokio::time::Instant::now();
        }
        let last = *activity.lock().await;
        idle.await;
        assert!(last.elapsed() >= BRIDGE_READ_TIMEOUT);
        assert!(last.elapsed() < BRIDGE_READ_TIMEOUT + Duration::from_secs(1));
    }

    async fn check_blocked_download(cancel_service: bool) {
        let (server, port) = listener().await;
        let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (remote, _) = server.accept().await.unwrap();
        let (mut client, local) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(local);
        let cipher = || TrackedStream::new(&[0; 32], &[0; 16]);
        let token = CancellationToken::new();
        let task = tokio::spawn(bridge_tcp(
            reader, writer, remote, cipher(), cipher(), cipher(), cipher(), token.clone(),
        ));
        peer.write_all(b"download").await.unwrap();
        // One byte of capacity guarantees the rest cannot be delivered.
        assert_eq!(client.read_u8().await.unwrap(), b'd');
        if cancel_service {
            token.cancel();
        } else {
            client.shutdown().await.unwrap();
        }
        task.await.unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn client_eof_interrupts_blocked_download() {
        tokio::time::timeout(Duration::from_secs(3), check_blocked_download(false)).await.unwrap();
    }

    #[tokio::test]
    async fn service_stop_interrupts_blocked_download() {
        tokio::time::timeout(Duration::from_secs(3), check_blocked_download(true)).await.unwrap();
    }

    async fn closed_port() -> u16 {
        let (l, p) = listener().await;
        drop(l);
        p
    }

    fn map(p443: u16, p80: u16) {
        let mut m = TCP_TEST_PORT_MAP.lock();
        m.clear();
        m.insert(443, p443);
        m.insert(80, p80);
        reset_tcp_port_pref();
    }

    #[tokio::test]
    async fn old_dial_cannot_overwrite_new_network_cache() {
        let _guard = SERIAL.lock().await;
        let dst = "127.0.0.1";
        let old = Arc::new(tokio::sync::Semaphore::new(1));
        TCP_DIAL_LANES.lock().insert(dst.into(), old.clone());
        let _permit = old.acquire().await.unwrap();
        reset_tcp_port_pref();
        assert!(old.is_closed());
        let new = Arc::new(tokio::sync::Semaphore::new(1));
        TCP_DIAL_LANES.lock().insert(dst.into(), new.clone());
        assert_eq!(update_tcp_cache(dst, &new, || {
            TCP_PORT_PREF.lock().insert(dst.into(), 443);
        }), Some(()));
        assert_eq!(update_tcp_cache(dst, &old, || {
            TCP_PORT_PREF.lock().insert(dst.into(), 80);
            TCP_FAIL_UNTIL.lock().insert(dst.into(), std::time::Instant::now());
        }), None);
        assert_eq!(TCP_PORT_PREF.lock().get(dst).copied(), Some(443));
        assert!(!TCP_FAIL_UNTIL.lock().contains_key(dst));
        reset_tcp_port_pref();
    }

    #[tokio::test]
    async fn closed_443_moves_to_80_immediately_and_remembers_it() {
        let _g = SERIAL.lock().await;
        let (l80, p80) = listener().await;
        map(closed_port().await, p80);
        let t0 = tokio::time::Instant::now();
        let s = tcp_connect_any_port("127.0.0.1", 443, "t").await.expect("порт 80 должен ответить");
        assert_eq!(s.peer_addr().unwrap().port(), p80);
        assert!(t0.elapsed() < TCP_SECOND_PORT_DELAY, "{:?}", t0.elapsed());
        assert_eq!(TCP_PORT_PREF.lock().get("127.0.0.1").copied(), Some(80));
        drop(l80);
    }

    #[tokio::test]
    async fn open_443_is_used_and_80_is_not_touched() {
        let _g = SERIAL.lock().await;
        let (l443, p443) = listener().await;
        let (l80, p80) = listener().await;
        map(p443, p80);
        let s = tcp_connect_any_port("127.0.0.1", 443, "t").await.unwrap();
        assert_eq!(s.peer_addr().unwrap().port(), p443);
        let touched = tokio::time::timeout(Duration::from_millis(250), l80.accept()).await;
        assert!(touched.is_err(), "к порту 80 не должны были подключаться");
        drop(l443);
    }

    #[tokio::test]
    async fn remembered_port_goes_first() {
        let _g = SERIAL.lock().await;
        let (l443, p443) = listener().await;
        let (_l80, p80) = listener().await;
        map(p443, p80);
        TCP_PORT_PREF.lock().insert("127.0.0.1".into(), 80);
        let s = tcp_connect_any_port("127.0.0.1", 443, "t").await.unwrap();
        assert_eq!(s.peer_addr().unwrap().port(), p80);
        let touched = tokio::time::timeout(Duration::from_millis(250), l443.accept()).await;
        assert!(touched.is_err(), "к 443 не должны были подключаться");
    }

    #[tokio::test]
    async fn both_closed_fails_fast() {
        let _g = SERIAL.lock().await;
        map(closed_port().await, closed_port().await);
        let t0 = tokio::time::Instant::now();
        assert!(tcp_connect_any_port("127.0.0.1", 80, "t").await.is_none());
        assert!(t0.elapsed() < TCP_SECOND_PORT_DELAY, "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn failed_dual_port_probe_is_cached_but_network_reset_clears_it() {
        let _g = SERIAL.lock().await;
        map(closed_port().await, closed_port().await);
        assert!(tcp_connect_any_port("127.0.0.1", 443, "test").await.is_none());
        assert!(TCP_FAIL_UNTIL.lock().contains_key("127.0.0.1"));
        let t0 = tokio::time::Instant::now();
        assert!(tcp_connect_any_port("127.0.0.1", 443, "test").await.is_none());
        assert!(t0.elapsed() < Duration::from_millis(100));
        reset_tcp_port_pref();
        assert!(TCP_FAIL_UNTIL.lock().is_empty());
        assert!(TCP_DIAL_LANES.lock().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Отказы из-за неверного секрета: первая строка сразу, дальше сводка раз в 10 с.
// ---------------------------------------------------------------------------

static BAD_HS_LOG: once_cell::sync::Lazy<parking_lot::Mutex<(Option<std::time::Instant>, u64)>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new((None, 0)));

fn note_bad_handshake(label: &str) {
    let now = std::time::Instant::now();
    let mut g = BAD_HS_LOG.lock();
    match g.0 {
        None => {
            g.0 = Some(now);
            g.1 = 0;
            lwarn!(
                "[{}] bad handshake (wrong secret or proto) — скорее всего, в Telegram \
                 выбран прокси с другим секретом; удалите старые записи прокси и \
                 добавьте заново по ссылке из приложения",
                label
            );
        }
        Some(since) => {
            g.1 += 1;
            if now.duration_since(since) >= Duration::from_secs(10) {
                lwarn!(
                    "bad handshake: ещё {} подключений с неверным секретом за {} с",
                    g.1,
                    now.duration_since(since).as_secs()
                );
                g.0 = Some(now);
                g.1 = 0;
            }
        }
    }
}


#[cfg(test)]
mod cf_worker_refill_regression {
    use super::*;

    #[tokio::test]
    async fn empty_worker_list_does_not_leave_refill_marked_running() {
        let pool = Arc::new(CfWorkerPool::new(CancellationToken::new()));
        pool.schedule_refill(2, "192.0.2.1".to_string(), vec![]).await;
        assert!(!pool.refilling.lock().await.contains(&2));
    }
}

#[cfg(test)]
mod rc2_pool_regression {
    use super::*;

    #[tokio::test]
    async fn confirmed_remote_cooldown_suppresses_speculative_pool_refill() {
        let cancel = CancellationToken::new();
        let pool = Arc::new(WsPool::new(cancel.clone()));
        let slot = DcSlot { dc: 2, is_media: 1 };
        let target = "192.0.2.243".to_string();
        IP_FAIL_UNTIL.write().insert(target.clone(), now_monotonic() + 40.0);

        pool.schedule_refill(slot, target.clone(), ws_domains(2, true)).await;

        // Rejected before spawning a task or consuming any background permit.
        assert_eq!(pool.get_slot(slot).await.refilling.load(Ordering::SeqCst), 0);
        assert_eq!(pool.idle_count().await, 0);
        IP_FAIL_UNTIL.write().remove(&target);
        cancel.cancel();
    }

    #[tokio::test]
    async fn network_change_invalidates_pool_generation_and_failure_backoff() {
        let cancel = CancellationToken::new();
        let pool = Arc::new(WsPool::new(cancel.clone()));
        let slot = DcSlot { dc: 2, is_media: 0 };
        pool.refill_failures.lock().await.insert(slot, (5, now_monotonic() + 90.0));

        pool.network_changed().await;

        assert_eq!(pool.generation.load(Ordering::SeqCst), 1);
        assert!(pool.refill_failures.lock().await.is_empty());
        cancel.cancel();
    }
}

#[cfg(test)]
mod rc4_setup_tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_interrupts_pending_setup() {
        let (mut client, mut reader) = tokio::io::duplex(16);
        let token = CancellationToken::new();
        client.write_all(b"abc").await.unwrap();
        client.shutdown().await.unwrap();
        let mut prefix = vec![];
        let err = setup_while_connected(&mut reader, &mut prefix, &token, std::future::pending::<()>())
            .await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(prefix, b"abc");
        token.cancel();
        let err = setup_while_connected(&mut reader, &mut prefix, &token, std::future::ready(()))
            .await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[tokio::test]
    async fn setup_prefix_is_bounded_and_delivered_once_in_order() {
        let (mut client, mut reader) = tokio::io::duplex(65536);
        let token = CancellationToken::new();
        let data: Vec<u8> = (0..40000).map(|i| (i % 251) as u8).collect();
        client.write_all(&data).await.unwrap();
        let mut prefix = vec![];
        for _ in 0..2 {
            setup_while_connected(&mut reader, &mut prefix, &token, std::future::ready(())).await.unwrap();
        }
        assert_eq!(prefix.len(), 32768);
        client.shutdown().await.unwrap();
        let mut received = vec![];
        std::io::Cursor::new(prefix).chain(reader).read_to_end(&mut received).await.unwrap();
        assert_eq!(received, data);
    }
}

#[cfg(test)]
mod rc5_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn rc5_stop_drops_stuck_clients() {
        let mut tasks = tokio::task::JoinSet::new();
        let marker = Arc::new(());
        for _ in 0..3 {
            let held = marker.clone();
            tasks.spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            });
        }
        finish_service_tasks(&mut tasks).await;
        assert!(tasks.is_empty());
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn rc5_setup_deadline_is_shared() {
        let start = tokio::time::Instant::now();
        let end = Some(start + Duration::from_secs(8));
        bounded_media_setup(end, async {
            tokio::time::sleep(Duration::from_secs(6)).await;
            Ok(())
        }).await.unwrap();
        let result = bounded_media_setup::<()>(end, std::future::pending()).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(8));
        assert!(bounded_media_setup(end, async { Ok(()) }).await.is_err());
    }
}

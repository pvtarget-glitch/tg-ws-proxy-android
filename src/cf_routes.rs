//! Выбор рабочего маршрута до Cloudflare (CF-прокси и CF-worker).
//!
//! Было: первый домен пробовался отдельно, остальные по 2 параллельно, цикл
//! дожидался ВСЕХ попыток (даже после успеха), отказы кроме 429 не
//! запоминались, а режим был один (порт 80 на Android). Когда встроенные
//! домены заблокировали (16.11.2026), каждое соединение Telegram ждало
//! перебора всех 20 доменов (~100 с) и только потом уходило в TCP.
//!
//! Стало:
//!   * кандидаты стартуют «лесенкой»: следующий сразу после отказа
//!     предыдущего или через STAGGER, если тот молчит; первый успех
//!     побеждает, остальные попытки отменяются;
//!   * у всего перебора общий бюджет;
//!   * отказавший маршрут (домен + режим) уходит в паузу 20→300 с;
//!     HTTP-ответ означает проблему самого домена, и тогда в паузу уходят
//!     оба режима;
//!   * если основной режим молчит, через SECOND_MODE_DELAY пробуется второй
//!     (80 ↔ 443), победивший режим запоминается для группы;
//!   * если все маршруты недавно отказали, CF пропускается сразу, без ожидания;
//!   * домен, который недавно отвечал, получает фору STICKY_GRACE: на медленном
//!     канале иначе выигрывал случайный быстрый домен и активный домен «прыгал»;
//!   * одновременные соединения к одному DC ждут общего перебора и подключаются
//!     к победителю, а не запускают каждое свой (Telegram открывает по 3-4
//!     соединения разом, и параллельные переборы забивали узкий канал).

use crate::config::*;
use crate::ws::{ws_connect_cf, RawWebSocket, WsError};
use crate::{ldebug, linfo, lwarn};
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

pub const GROUP_CF: &str = "cf";
pub const GROUP_WORKER: &str = "worker";
pub const GROUP_CF_MEDIA: &str = "cf_media";
pub const GROUP_WORKER_MEDIA: &str = "worker_media";

fn is_media_group(group: &str) -> bool {
    group == GROUP_CF_MEDIA || group == GROUP_WORKER_MEDIA
}

fn is_worker_group(group: &str) -> bool {
    group == GROUP_WORKER || group == GROUP_WORKER_MEDIA
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Ключ учёта отказов: базовый домен CF-прокси или домен воркера.
    pub key: String,
    /// Куда подключаемся (kwsN.<домен> или домен воркера).
    pub host: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub stagger: Duration,
    pub attempt: Duration,
    pub budget: Duration,
    pub second_mode_delay: Duration,
    pub max_parallel: usize,
    pub cooldown_initial: Duration,
    pub cooldown_max: Duration,
    pub sticky_grace: Duration,
    pub sticky_window: Duration,
}

impl Timing {
    pub const DEFAULT: Timing = Timing {
        stagger: Duration::from_millis(700),
        attempt: Duration::from_secs(4),
        budget: Duration::from_secs(10),
        second_mode_delay: Duration::from_millis(1500),
        max_parallel: 3,
        cooldown_initial: Duration::from_secs(20),
        cooldown_max: Duration::from_secs(300),
        sticky_grace: Duration::from_millis(2500),
        sticky_window: Duration::from_secs(120),
    };
}

pub static TIMING: Lazy<RwLock<Timing>> = Lazy::new(|| RwLock::new(Timing::DEFAULT));
const PUBLIC_TIMING_DEFAULT: Timing = Timing {
    attempt: Duration::from_millis(3500),
    budget: Duration::from_secs(16),
    ..Timing::DEFAULT
};
static PUBLIC_TIMING: Lazy<RwLock<Timing>> = Lazy::new(|| RwLock::new(PUBLIC_TIMING_DEFAULT));
const PUBLIC_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);

fn network_timing(group: &str) -> Timing {
    let public = !is_worker_group(group);
    let mut t = if public { *PUBLIC_TIMING.read() } else { *TIMING.read() };
    if MOBILE_NETWORK.load(Ordering::Relaxed) {
        t.attempt = t.attempt.min(MOBILE_DIAL_TIMEOUT);
        if !public { t.budget = t.budget.min(Duration::from_secs(6)); }
        t.second_mode_delay = t.second_mode_delay.min(Duration::from_millis(300));
        t.stagger = t.stagger.min(Duration::from_millis(300));
        t.max_parallel = t.max_parallel.min(2);
        t.sticky_grace = t.sticky_grace.min(Duration::from_millis(500));
    }
    t
}

#[derive(Default)]
struct Health {
    // Transport group is part of the key: media failures cannot poison chat.
    fails: HashMap<(&'static str, String, bool), (u32, Instant)>,
    public_timeouts: HashMap<(&'static str, String, bool), Instant>,
    // группа -> режим, который отвечал последним (true = TLS 443)
    preferred: HashMap<&'static str, bool>,
    // (группа, ключ) -> когда маршрут последний раз ответил
    last_ok: HashMap<(&'static str, String), Instant>,
}

static HEALTH: Lazy<Mutex<Health>> = Lazy::new(|| Mutex::new(Health::default()));

pub fn reset() {
    crate::cfproxy::reset_personal_chat_port();
    let mut h = HEALTH.lock();
    h.fails.clear();
    h.public_timeouts.clear();
    h.preferred.clear();
    h.last_ok.clear();
    FLIGHTS.lock().clear();
    LAST_PROBE.lock().clear();
}

fn default_secure() -> bool {
    !DISABLE_SECURE.load(Ordering::Relaxed)
}

pub fn preferred_secure(group: &'static str) -> bool {
    // Public media fallback follows the selected plain CF profile, not
    // the Worker port policy or a previously successful public TLS route.
    if group == GROUP_CF_MEDIA && DISABLE_SECURE.load(Ordering::Relaxed) {
        return false;
    }
    if is_worker_group(group) && personal_worker_configured() {
        if !crate::cfproxy::personal_worker_plain_allowed() {
            return true;
        }
        // A selected TLS profile takes precedence over an old cached
        // plaintext handshake; preserve the Worker port-80 cooldown.
        let selected = ACTIVE_STRATEGY_ID.read();
        if matches!(selected.as_str(), "cf_tls" | "auto:cf_tls") {
            return true;
        }
        if matches!(selected.as_str(), "cf_plain_80" | "auto:cf_plain_80") {
            return false;
        }
        if let Some(secure) = crate::cfproxy::personal_chat_secure() {
            return secure;
        }
        return true;
    }
    HEALTH
        .lock()
        .preferred
        .get(group)
        .copied()
        .unwrap_or_else(default_secure)
}

fn public_timeout_active(h: &Health, group: &'static str, key: &str, secure: bool, now: Instant) -> bool {
    h.public_timeouts.get(&(group, key.to_owned(), secure)).is_some_and(|until| now < *until)
}

pub(crate) fn public_domain_penalized(group: &'static str, key: &str) -> bool {
    let h = HEALTH.lock();
    let now = Instant::now();
    public_timeout_active(&h, group, key, true, now)
        || public_timeout_active(&h, group, key, false, now)
}

fn usable(h: &Health, group: &'static str, key: &str, secure: bool, now: Instant) -> bool {
    if public_timeout_active(h, group, key, secure, now) { return false; }
    match h.fails.get(&(group, key.to_string(), secure)) {
        Some((_, until)) => now >= *until,
        None => true,
    }
}

/// Как часто можно пробовать маршрут, когда все в паузе (на группу).
const PROBE_EVERY: Duration = Duration::from_secs(3);

static LAST_PROBE: once_cell::sync::Lazy<parking_lot::Mutex<HashMap<&'static str, Instant>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(HashMap::new()));

/// Маршрут (домен + режим), пауза которого кончается раньше всех, если с
/// прошлой пробы в этой группе прошло не меньше PROBE_EVERY.
fn probe_candidate(
    targets: &[Target],
    group: &'static str,
    primary: bool,
    auto: bool,
) -> Option<(Target, bool)> {
    let now = Instant::now();
    {
        let mut lp = LAST_PROBE.lock();
        if let Some(t) = lp.get(group) {
            if now.duration_since(*t) < PROBE_EVERY {
                return None;
            }
        }
        lp.insert(group, now);
    }
    let h = HEALTH.lock();
    let modes: &[bool] = if auto { &[true, false] } else { &[true] };
    let mut best: Option<(Instant, Target, bool)> = None;
    for x in targets {
        for &m in modes {
            let secure = if auto { m } else { primary };
            if public_timeout_active(&h, group, &x.key, secure, now) { continue; }
            let until = h
                .fails
                .get(&(group, x.key.clone(), secure))
                .map(|(_, u)| *u)
                .unwrap_or(now);
            // При равенстве предпочитаем основной режим.
            let better = match &best {
                None => true,
                Some((bu, _, bs)) => until < *bu || (until == *bu && secure == primary && *bs != primary),
            };
            if better {
                best = Some((until, x.clone(), secure));
            }
        }
    }
    best.map(|(_, t, s)| (t, s))
}

fn mark_failed(group: &'static str, key: &str, secure: bool, err: &WsError) {
    let t = network_timing(group);
    let now = Instant::now();
    let mut h = HEALTH.lock();
    if !is_worker_group(group) && matches!(err, WsError::Timeout) {
        // A timeout on one transport is not proof the other port is down.
        // Never bypass this fixed pause through the all-cooled probe path.
        h.public_timeouts.insert((group, key.to_owned(), secure), now + PUBLIC_TIMEOUT_COOLDOWN);
        h.last_ok.remove(&(group, key.to_owned()));
        ldebug!("ARCH CF_ROUTE event=public_timeout group={} domain={} tls={} cooldown_secs=30", group, key, secure);
        return;
    }
    let mut modes = vec![secure];
    if let Some(h) = err.handshake() {
        // До Cloudflare дошли, но домен ответил ошибкой (404/403/429...):
        // другой порт вернёт то же самое. Исключение — редирект (обычно
        // 80 -> https при «Always Use HTTPS»): это проблема только порта 80.
        if !h.is_redirect() && !(300..400).contains(&h.status_code) {
            modes.push(!secure);
        }
    }
    for m in modes {
        let entry = h.fails.entry((group, key.to_string(), m)).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        let mut delay = t.cooldown_initial;
        for _ in 1..entry.0.min(8) {
            delay = delay.saturating_mul(2);
        }
        entry.1 = now + delay.min(t.cooldown_max);
    }
}

fn mark_ok(group: &'static str, key: &str, secure: bool) {
    let mut h = HEALTH.lock();
    h.fails.remove(&(group, key.to_string(), secure));
    // Do not clear an active timeout imposed by a concurrent attempt.
    h.last_ok.insert((group, key.to_string()), Instant::now());
}

fn recently_ok(group: &'static str, key: &str, window: Duration) -> bool {
    HEALTH
        .lock()
        .last_ok
        .get(&(group, key.to_string()))
        .map(|t| t.elapsed() < window)
        .unwrap_or(false)
}

fn note_winner(group: &'static str, secure: bool, label: &str) {
    let prev = preferred_secure(group);
    if group == GROUP_WORKER && personal_worker_configured() {
        crate::cfproxy::remember_personal_chat_port(secure);
    }
    HEALTH.lock().preferred.insert(group, secure);
    if prev != secure {
        linfo!(
            "[{}] CF {}: основной режим не отвечает, перешёл на {}",
            label,
            group,
            if secure { "TLS (443)" } else { "порт 80" }
        );
    }
}

async fn attempt(host: String, path: String, secure: bool, per_try: Duration) -> Result<RawWebSocket, WsError> {
    match ws_connect_cf(&host, &host, &path, per_try, secure).await {
        Ok(ws) => Ok(ws),
        Err(e) => {
            // HTTP-ответ: до CF дошли, другой IP не поможет.
            if e.handshake().is_some() || host.parse::<std::net::IpAddr>().is_ok() {
                return Err(e);
            }
            // Системный DNS мог вернуть заглушку — пробуем адрес из DoH.
            match crate::cfproxy::resolve_doh(&host).await {
                Some(ip) if !ip.is_empty() && ip != host => {
                    ldebug!(" CF DNS {} -> {}", host, ip);
                    ws_connect_cf(&ip, &host, &path, per_try, secure).await
                }
                _ => Err(e),
            }
        }
    }
}

// Only count concurrent handshakes. Established downloads never occupy a slot here.
static MEDIA_DIALS: Lazy<Mutex<HashMap<String, usize>>> = Lazy::new(Default::default);
struct MediaDial(String);
impl MediaDial {
    fn begin(key: &str) -> Self {
        *MEDIA_DIALS.lock().entry(key.to_owned()).or_default() += 1;
        Self(key.to_owned())
    }
    fn prefer_idle(targets: &mut [&Target]) {
        let counts = MEDIA_DIALS.lock();
        targets.sort_by_key(|t| counts.get(&t.key).copied().unwrap_or(0));
    }
}
impl Drop for MediaDial {
    fn drop(&mut self) {
        let mut counts = MEDIA_DIALS.lock();
        if let Some(n) = counts.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 { counts.remove(&self.0); }
        }
    }
}

/// Media callers already hold a global relay lane. Dial only one upstream
/// socket at a time; do not race speculative media connections or retry 429s.
async fn race_media(
    targets: &[Target], path: &str, group: &'static str, label: &str,
) -> Option<(RawWebSocket, Target, bool)> {
    let t = network_timing(group);
    let deadline = tokio::time::Instant::now() + t.budget;
    let primary = preferred_secure(group);
    let personal = is_worker_group(group) && personal_worker_configured();
    let worker_generation = crate::cfproxy::personal_port_generation();
    let auto = CF_AUTO_MODE.load(Ordering::Relaxed);
    let public_media = group == GROUP_CF_MEDIA;
    let scheduler = (is_media_group(group) && MOBILE_NETWORK.load(Ordering::Relaxed))
        .then(crate::mobile_scheduler::current);
    let mut attempts = 0usize;
    let mut tls_timed_out = false;
    let modes = if personal && !crate::cfproxy::personal_worker_plain_allowed() {
        vec![true]
    } else if personal {
        vec![primary, !primary]
    } else if auto || (public_media && primary) {
        vec![primary, !primary]
    } else { vec![primary] };
    for secure in modes {
        // A public media TLS timeout permits the requested plain fallback
        // even when an explicit TLS profile disabled general port racing.
        if public_media && primary && !secure && !auto && !tls_timed_out {
            break;
        }
        let spread = public_media && MOBILE_NETWORK.load(Ordering::Relaxed);
        let mut candidates: Vec<_> = targets.iter().collect();
        if spread { MediaDial::prefer_idle(&mut candidates); }
        for target in candidates {
            if personal && !crate::cfproxy::personal_worker_available(&target.key) { continue; }
            // Recheck because another session can fail while this one dials.
            if personal && !secure && !crate::cfproxy::personal_worker_plain_allowed() {
                continue;
            }
            if crate::cfproxy::cfproxy_429_cooldown_remaining(&target.key) > Duration::ZERO {
                continue;
            }
            if !usable(&HEALTH.lock(), group, &target.key, secure, Instant::now()) {
                continue;
            }
            let _slot = if let Some(s) = &scheduler {
                if attempts >= 3 { return None; }
                let permit = tokio::time::timeout_at(deadline, s.media(attempts > 0)).await.ok()??;
                // A peer may have invalidated this target during the FIFO wait.
                if !usable(&HEALTH.lock(), group, &target.key, secure, Instant::now())
                    || !crate::cfproxy::cfproxy_429_cooldown_remaining(&target.key).is_zero()
                    || (personal && (!crate::cfproxy::personal_worker_available(&target.key)
                        || (!secure && !crate::cfproxy::personal_worker_plain_allowed()))) {
                    continue;
                }
                attempts += 1;
                Some(permit)
            } else { None };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() { return None; }
            // Reserve part of the total budget for the fallback port.
            let attempt_budget = if personal && secure == primary
                && crate::cfproxy::personal_worker_plain_allowed() {
                remaining.min(t.attempt).min(t.budget / 2)
            } else if !is_worker_group(group) { remaining.min(t.attempt) }
            else { remaining.min(t.attempt * 2) };
            let _dial = spread.then(|| MediaDial::begin(&target.key));
            let result = tokio::time::timeout(
                attempt_budget,
                attempt(target.host.clone(), path.to_owned(), secure, t.attempt),
            ).await.unwrap_or(Err(WsError::Timeout));
            if let Some(s) = &scheduler { s.outcome(result.is_ok()); }
            drop(_slot);
            match result {
                Ok(ws) => {
                    if personal && (!crate::cfproxy::personal_worker_available(&target.key)
                        || (!secure && !crate::cfproxy::personal_worker_plain_allowed())) {
                        let _ = tokio::time::timeout(Duration::from_millis(250), ws.close()).await;
                        continue;
                    }
                    mark_ok(group, &target.key, secure);
                    note_winner(group, secure, label);
                    return Some((ws, target.clone(), secure));
                }
                Err(e) => {
                    if personal && matches!(&e, WsError::Timeout) {
                        if crate::cfproxy::mark_personal_worker_unresponsive(worker_generation, &target.key) {
                            linfo!("ARCH CF_WORKER event=setup_timeout domain={} cooldown_secs=60", target.key);
                        }
                    } else {
                        mark_failed(group, &target.key, secure, &e);
                    }
                    if crate::ws::is_http_status_error(&e, 429) {
                        crate::cfproxy::mark_cfproxy_429_cooldown(&target.key, &e);
                    }
                    ldebug!("ARCH MEDIA_CF event=route_dial_failed group={} domain={} error={}",
                        group, target.key, e.compact());
                    if public_media && secure && matches!(&e, WsError::Timeout) {
                        // Do not spend the remaining budget serially probing
                        // TLS on every public domain. The other port has its
                        // own health and rate-limit checks.
                        tls_timed_out = true;
                        HEALTH.lock().preferred.insert(GROUP_CF_MEDIA, false);
                        linfo!("ARCH CF_ROUTE event=public_media_port_switch from=443 to=80 reason=tls_timeout domain={}", target.key);
                        break;
                    }
                }
            }
        }
    }
    None
}

/// Возвращает (ws, target, secure) первого ответившего маршрута либо None.
pub async fn race(
    targets: &[Target],
    path: &str,
    group: &'static str,
    label: &str,
    what: &str,
    quiet: bool,
) -> Option<(RawWebSocket, Target, bool)> {
    if is_media_group(group) || (is_worker_group(group) && personal_worker_configured()) {
        // For a personal Worker, exhaust the selected primary mode first.
        // Media and unselected chat routes still prefer TLS.
        return race_media(targets, path, group, label).await;
    }
    let t = network_timing(group);
    let primary = preferred_secure(group);
    let auto = CF_AUTO_MODE.load(Ordering::Relaxed);

    let (mut q1, mut q2): (VecDeque<Target>, VecDeque<Target>) = {
        let now = Instant::now();
        let h = HEALTH.lock();
        let mut seen = std::collections::HashSet::new();
        let uniq: Vec<&Target> = targets.iter().filter(|x| seen.insert(x.key.clone())).collect();
        let q1 = uniq.iter().filter(|x| usable(&h, group, &x.key, primary, now)).map(|x| (*x).clone()).collect();
        let q2 = if auto {
            uniq.iter().filter(|x| usable(&h, group, &x.key, !primary, now)).map(|x| (*x).clone()).collect()
        } else {
            VecDeque::new()
        };
        (q1, q2)
    };

    if q1.is_empty() && q2.is_empty() {
        if targets.is_empty() {
            return None;
        }
        // Все маршруты в паузе. Если доменов мало (свой домен — обычно один),
        // одна неудача на мобильной сети выключала CF целиком на 20+ с, и все
        // соединения сразу уходили в TCP fallback. Теперь не чаще раза в
        // PROBE_EVERY пробуем маршрут, пауза которого кончается раньше всех.
        match probe_candidate(targets, group, primary, auto) {
            Some((target, secure)) => {
                ldebug!(
                    "[{}] {}: все маршруты в паузе, пробую {} ({})",
                    label, what, target.key, if secure { "TLS" } else { "порт 80" }
                );
                if secure == primary {
                    q1.push_back(target);
                } else {
                    q2.push_back(target);
                }
            }
            None => {
                ldebug!("[{}] {}: все маршруты недавно отказали, пропускаю", label, what);
                return None;
            }
        }
    }

    let start = Instant::now();
    let deadline = start + t.budget;
    let second_at = if q1.is_empty() { start } else { start + t.second_mode_delay };
    let mut next_start = start;
    let mut set: JoinSet<(Target, bool, Result<RawWebSocket, WsError>)> = JoinSet::new();
    let mut running_primary = 0usize;
    let mut winner: Option<(RawWebSocket, Target, bool)> = None;

    while winner.is_none() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        while set.len() < t.max_parallel && now >= next_start {
            let pick_second =
                !q2.is_empty() && (now >= second_at || (q1.is_empty() && running_primary == 0));
            let (target, secure) = if pick_second {
                (q2.pop_front().unwrap(), !primary)
            } else if let Some(x) = q1.pop_front() {
                (x, primary)
            } else {
                break;
            };
            // A queued candidate may have timed out in another session
            // since these queues were constructed.
            if crate::cfproxy::cfproxy_429_cooldown_remaining(&target.key) > Duration::ZERO
                || public_timeout_active(&HEALTH.lock(), group, &target.key, secure, Instant::now()) {
                continue;
            }
            if secure == primary {
                running_primary += 1;
            }
            // Недавно работавшему маршруту даём фору, прежде чем пробовать другие.
            let grace = if recently_ok(group, &target.key, t.sticky_window) {
                t.sticky_grace.max(t.stagger)
            } else {
                t.stagger
            };
            let path = path.to_string();
            let per_try = t.attempt;
            let attempt_budget = if is_worker_group(group) { per_try * 2 } else { per_try };
            set.spawn(async move {
                let host = target.host.clone();
                // Общий предел попытки: подключение по имени + повтор по DoH-адресу.
                let r = match tokio::time::timeout(attempt_budget, attempt(host, path, secure, per_try)).await {
                    Ok(r) => r,
                    Err(_) => Err(WsError::Timeout),
                };
                (target, secure, r)
            });
            next_start = now + grace;
        }

        let queued = !q1.is_empty() || !q2.is_empty();
        if set.is_empty() && !queued {
            break;
        }

        let mut wake = deadline;
        if queued && set.len() < t.max_parallel {
            let mut gate = next_start;
            if q1.is_empty() && running_primary > 0 {
                gate = gate.max(second_at);
            }
            wake = wake.min(gate);
        }

        if set.is_empty() {
            tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
            continue;
        }

        tokio::select! {
            joined = set.join_next() => {
                let Some(joined) = joined else { continue };
                let Ok((target, secure, result)) = joined else { continue };
                if secure == primary {
                    running_primary = running_primary.saturating_sub(1);
                }
                match result {
                    Ok(ws) => {
                        mark_ok(group, &target.key, secure);
                        winner = Some((ws, target, secure));
                    }
                    Err(e) => {
                        mark_failed(group, &target.key, secure, &e);
                        if crate::ws::is_http_status_error(&e, 429) {
                            crate::cfproxy::mark_cfproxy_429_cooldown(&target.key, &e);
                        }
                        let msg = format!(
                            "[{}] {} не ответил через {} ({}): {}",
                            label, what, target.host,
                            if secure { "tls" } else { "порт 80" },
                            e.compact()
                        );
                        if quiet { ldebug!("{}", msg) } else { lwarn!("{}", msg) }
                        next_start = Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {}
        }
    }

    // Отменяем незавершённые попытки; уже открытые лишние сокеты закроются при drop.
    set.abort_all();
    while set.join_next().await.is_some() {}

    match winner {
        Some(w) => {
            note_winner(group, w.2, label);
            Some(w)
        }
        None => {
            let msg = format!(
                "[{}] {}: ни один маршрут не ответил за {:.0} с",
                label,
                what,
                start.elapsed().as_secs_f64()
            );
            if quiet { ldebug!("{}", msg) } else { lwarn!("{}", msg) }
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Общий перебор для одновременных соединений к одному DC
// ---------------------------------------------------------------------------

type FlightResult = Option<(Target, bool)>;

static FLIGHTS: Lazy<Mutex<HashMap<String, (u64, tokio::sync::watch::Receiver<Option<FlightResult>>)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static FLIGHT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct FlightGuard {
    key: String,
    id: u64,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut f = FLIGHTS.lock();
        if f.get(&self.key).map(|(id, _)| *id) == Some(self.id) {
            f.remove(&self.key);
        }
    }
}

/// Как `race`, но одновременные вызовы с одним `flight` не перебирают
/// маршруты каждый сам: первый перебирает, остальные ждут его результата и
/// подключаются к победителю одной попыткой.
pub async fn connect(
    flight: &str,
    targets: &[Target],
    path: &str,
    group: &'static str,
    label: &str,
    what: &str,
    quiet: bool,
) -> Option<(RawWebSocket, Target, bool)> {
    if !MOBILE_NETWORK.load(Ordering::Relaxed) {
        return connect_inner(flight, targets, path, group, label, what, quiet).await;
    }
    let scheduler = crate::mobile_scheduler::current();
    tokio::select! {
        biased;
        _ = scheduler.stop.cancelled() => None,
        result = async {
            // Chat admission covers the entire shared lookup. Media admission
            // covers each dial so queued first attempts can pass retries.
            let _chat = if is_media_group(group) { None } else {
                Some(tokio::time::timeout(Duration::from_secs(3), scheduler.chat(quiet)).await.ok()??)
            };
            connect_inner(flight, targets, path, group, label, what, quiet).await
        } => result,
    }
}

async fn connect_inner(
    flight: &str,
    targets: &[Target],
    path: &str,
    group: &'static str,
    label: &str,
    what: &str,
    quiet: bool,
) -> Option<(RawWebSocket, Target, bool)> {
    if is_media_group(group) || (is_worker_group(group) && personal_worker_configured()) {
        // For a personal Worker, exhaust available TLS attempts before 80.
        // Never race plaintext against a still-pending TLS attempt.
        return race_media(targets, path, group, label).await;
    }
    enum Role {
        Leader(tokio::sync::watch::Sender<Option<FlightResult>>, FlightGuard),
        Follower(tokio::sync::watch::Receiver<Option<FlightResult>>),
    }
    let role = {
        let mut f = FLIGHTS.lock();
        match f.get(flight) {
            Some((_, rx)) => Role::Follower(rx.clone()),
            None => {
                let (tx, rx) = tokio::sync::watch::channel(None);
                let id = FLIGHT_SEQ.fetch_add(1, Ordering::Relaxed);
                f.insert(flight.to_string(), (id, rx));
                Role::Leader(tx, FlightGuard { key: flight.to_string(), id })
            }
        }
    };

    match role {
        Role::Leader(tx, guard) => {
            let res = race(targets, path, group, label, what, quiet).await;
            let _ = tx.send(Some(res.as_ref().map(|(_, t, s)| (t.clone(), *s))));
            drop(guard);
            res
        }
        Role::Follower(mut rx) => {
            let t = network_timing(group);
            let deadline = tokio::time::Instant::now() + t.budget;
            let waited = tokio::time::timeout_at(deadline, async {
                loop {
                    if let Some(r) = rx.borrow().clone() {
                        return Some(r);
                    }
                    if rx.changed().await.is_err() {
                        return rx.borrow().clone();
                    }
                }
            })
            .await;
            match waited {
                Ok(Some(Some((target, secure)))) => {
                    let attempt_budget = if is_worker_group(group) { t.attempt * 2 } else { t.attempt };
                    let r = tokio::time::timeout(
                        attempt_budget.min(deadline.saturating_duration_since(tokio::time::Instant::now())),
                        attempt(target.host.clone(), path.to_string(), secure, t.attempt),
                    )
                    .await
                    .unwrap_or(Err(WsError::Timeout));
                    match r {
                        Ok(ws) => {
                            mark_ok(group, &target.key, secure);
                            return Some((ws, target, secure));
                        }
                        Err(e) => {
                            mark_failed(group, &target.key, secure, &e);
                            ldebug!("[{}] {}: победитель общего перебора не ответил: {}", label, what, e.compact());
                        }
                    }
                }
                // Общий перебор только что ничего не нашёл: свой будет тем же.
                Ok(Some(None)) => return None,
                // Ведущий отменён или завис — перебираем сами.
                _ => {}
            }
            tokio::time::timeout_at(deadline, race(targets, path, group, label, what, quiet))
                .await.unwrap_or(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Разбор поля «свой CF-домен»: домены CF-прокси и CF-worker в одном поле.
// ---------------------------------------------------------------------------

/// Чистит ввод пользователя: схема, путь, порт, регистр, точка в конце.
pub fn clean_domain(raw: &str) -> String {
    let mut d = raw.trim();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if d.len() >= scheme.len() && d[..scheme.len()].eq_ignore_ascii_case(scheme) {
            d = &d[scheme.len()..];
        }
    }
    let d = d.split(['/', '?', '#']).next().unwrap_or("");
    let d = d.split(':').next().unwrap_or("");
    d.trim().trim_end_matches('.').to_lowercase()
}

/// Делит список на (домены CF-прокси, домены CF-worker).
/// Воркер: домен *.workers.dev или запись с префиксом `worker:`.
pub fn split_user_domains(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut proxies = Vec::new();
    let mut workers = Vec::new();
    for item in coerce_domain_list_str(raw) {
        let lower = item.trim().to_lowercase();
        let (is_worker, rest) = if let Some(r) = lower.strip_prefix("worker:") {
            (true, r.to_string())
        } else {
            (false, lower.clone())
        };
        let d = clean_domain(&rest);
        if !is_valid_domain(&d) {
            continue;
        }
        let list = if is_worker || d.ends_with(".workers.dev") {
            &mut workers
        } else {
            &mut proxies
        };
        if !list.contains(&d) {
            list.push(d);
        }
    }
    (proxies, workers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws::{split_http_request, split_tls_record};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Тесты меняют глобальные порты/тайминги — гоняем их по одному.
    static SERIAL: Lazy<tokio::sync::Mutex<()>> = Lazy::new(|| tokio::sync::Mutex::new(()));

    fn fast_timing() -> Timing {
        Timing {
            stagger: Duration::from_millis(40),
            attempt: Duration::from_millis(300),
            budget: Duration::from_millis(1200),
            second_mode_delay: Duration::from_millis(120),
            max_parallel: 3,
            cooldown_initial: Duration::from_secs(20),
            cooldown_max: Duration::from_secs(300),
            sticky_grace: Duration::from_millis(1000),
            sticky_window: Duration::from_secs(120),
        }
    }

    /// Сервер на порту 80 по всем 127.0.0.x: поведение задаётся по адресу,
    /// на который пришло соединение (None = молчит, Some(d) = 101 через d).
    async fn per_ip_plain(
        behaviour: HashMap<String, Option<Duration>>,
    ) -> Arc<Mutex<HashMap<String, usize>>> {
        let l = TcpListener::bind("0.0.0.0:0").await.unwrap();
        TEST_PORT_PLAIN.store(l.local_addr().unwrap().port(), Ordering::SeqCst);
        // TLS-порт закрыт: второй режим сразу получает отказ.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        TEST_PORT_TLS.store(closed.local_addr().unwrap().port(), Ordering::SeqCst);
        drop(closed);
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let h2 = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let ip = s.local_addr().unwrap().ip().to_string();
                *h2.lock().entry(ip.clone()).or_insert(0) += 1;
                let b = behaviour.get(&ip).cloned().flatten();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    match b {
                        None => tokio::time::sleep(Duration::from_secs(30)).await,
                        Some(d) => {
                            tokio::time::sleep(d).await;
                            let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });
        hits
    }

    fn ip_targets(ips: &[&str]) -> Vec<Target> {
        ips.iter()
            .map(|ip| Target { key: format!("{}.example", ip.replace('.', "-")), host: ip.to_string() })
            .collect()
    }

    #[tokio::test]
    async fn concurrent_connections_share_one_race() {
        let _g = SERIAL.lock().await;
        setup(true);
        CF_AUTO_MODE.store(false, Ordering::SeqCst);
        let ips = ["127.0.0.11", "127.0.0.12", "127.0.0.13", "127.0.0.14", "127.0.0.15"];
        let mut b = HashMap::new();
        for ip in &ips[..4] { b.insert(ip.to_string(), None); }
        b.insert(ips[4].to_string(), Some(Duration::from_millis(10)));
        let hits = per_ip_plain(b).await;
        let tg = ip_targets(&ips);
        let mut tasks = Vec::new();
        for i in 0..4 {
            let tg = tg.clone();
            tasks.push(tokio::spawn(async move {
                connect("cf:2:/apiws", &tg, "/apiws", GROUP_CF, &format!("c{}", i), "CF", true).await
                    .map(|(_, t, _)| t.key)
            }));
        }
        let mut keys = Vec::new();
        for t in tasks { keys.push(t.await.unwrap().expect("все должны подключиться")); }
        assert!(keys.iter().all(|k| k == &tg[4].key), "{:?}", keys);
        let h = hits.lock().clone();
        let dead: usize = ips[..4].iter().map(|ip| h.get(*ip).copied().unwrap_or(0)).sum();
        // Один общий перебор трогает каждый мёртвый домен не больше раза;
        // четыре отдельных перебора дали бы до 16 попыток.
        assert!(dead <= 4, "попыток к мёртвым доменам: {}", dead);
        assert_eq!(h.get(ips[4]).copied().unwrap_or(0), 4);
        CF_AUTO_MODE.store(true, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn recently_good_domain_gets_head_start() {
        let _g = SERIAL.lock().await;
        setup(true);
        CF_AUTO_MODE.store(false, Ordering::SeqCst);
        {
            let mut t = PUBLIC_TIMING.write();
            t.attempt = Duration::from_millis(900);
        }
        let ips = ["127.0.0.21", "127.0.0.22"];
        let mut b = HashMap::new();
        b.insert(ips[0].to_string(), Some(Duration::from_millis(400))); // рабочий, но медленный
        b.insert(ips[1].to_string(), Some(Duration::from_millis(5)));   // быстрый
        let _hits = per_ip_plain(b).await;
        let tg = ip_targets(&ips);

        // Без истории побеждает быстрый.
        let r = race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.unwrap();
        assert_eq!(r.1.key, tg[1].key);

        // Медленный недавно работал: он получает фору и остаётся активным.
        reset();
        *PUBLIC_TIMING.write() = Timing { attempt: Duration::from_millis(900), ..fast_timing() };
        mark_ok(GROUP_CF, &tg[0].key, false);
        let r = race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.unwrap();
        assert_eq!(r.1.key, tg[0].key);
        CF_AUTO_MODE.store(true, Ordering::SeqCst);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Ws,       // отвечает 101
        Hang,     // принимает соединение и молчит
        Http404,  // отвечает 404
        Redirect, // отвечает 301 на https (Always Use HTTPS)
    }

    struct Net {
        tls_port: u16,
        plain_port: u16,
        hits: Arc<Mutex<Vec<(String, bool)>>>,
        tls_handshakes: Arc<AtomicUsize>,
    }

    async fn ws_reply(
        mut s: tokio::net::TcpStream,
        mode: Mode,
        hits: Arc<Mutex<Vec<(String, bool)>>>,
    ) -> Option<String> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            let n = s.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req = String::from_utf8_lossy(&buf).to_string();
        let host = req
            .lines()
            .find(|l| l.to_lowercase().starts_with("host:"))
            .map(|l| l[5..].trim().to_string())
            .unwrap_or_default();
        hits.lock().push((host.clone(), false));
        match mode {
            Mode::Hang => {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            Mode::Http404 => {
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
            }
            Mode::Redirect => {
                let _ = s.write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://x/apiws\r\nContent-Length: 0\r\n\r\n").await;
            }
            Mode::Ws => {
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
        Some(host)
    }

    fn self_signed() -> (Vec<rustls_pki_types::CertificateDer<'static>>, rustls_pki_types::PrivateKeyDer<'static>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
        (vec![cert], key)
    }

    async fn start_net(tls_mode: Mode, plain_mode: Mode) -> Net {
        let tls_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let net = Net {
            tls_port: tls_l.local_addr().unwrap().port(),
            plain_port: plain_l.local_addr().unwrap().port(),
            hits: Arc::new(Mutex::new(Vec::new())),
            tls_handshakes: Arc::new(AtomicUsize::new(0)),
        };
        let (certs, key) = self_signed();
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let hits = net.hits.clone();
        let hs = net.tls_handshakes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = tls_l.accept().await else { return };
                let acceptor = acceptor.clone();
                let hits = hits.clone();
                let hs = hs.clone();
                tokio::spawn(async move {
                    if tls_mode == Mode::Hang {
                        // «DPI»: TCP принят, ClientHello съеден, ответа нет.
                        let mut s = s;
                        let mut b = [0u8; 4096];
                        while let Ok(n) = s.read(&mut b).await {
                            if n == 0 { break; }
                        }
                        return;
                    }
                    let Ok(mut tls) = acceptor.accept(s).await else { return };
                    hs.fetch_add(1, Ordering::SeqCst);
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = tls.read(&mut tmp).await else { return };
                        if n == 0 { return; }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let host = req.lines().find(|l| l.to_lowercase().starts_with("host:"))
                        .map(|l| l[5..].trim().to_string()).unwrap_or_default();
                    hits.lock().push((host, true));
                    match tls_mode {
                        Mode::Http404 => { let _ = tls.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await; }
                        _ => {
                            let _ = tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });
        let hits = net.hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = plain_l.accept().await else { return };
                let hits = hits.clone();
                tokio::spawn(async move {
                    let _ = ws_reply(s, plain_mode, hits).await;
                });
            }
        });
        TEST_PORT_TLS.store(net.tls_port, Ordering::SeqCst);
        TEST_PORT_PLAIN.store(net.plain_port, Ordering::SeqCst);
        net
    }

    fn targets(n: usize) -> Vec<Target> {
        (0..n)
            .map(|i| Target { key: format!("d{}.example", i), host: "127.0.0.1".to_string() })
            .collect()
    }

    fn setup(disable_secure: bool) {
        reset();
        *TIMING.write() = fast_timing();
        *PUBLIC_TIMING.write() = fast_timing();
        DISABLE_SECURE.store(disable_secure, Ordering::SeqCst);
        CF_AUTO_MODE.store(true, Ordering::SeqCst);
        CF_DPI_SPLIT.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn public_media_first_tls_timeout_switches_ports_and_remembers() {
        let _g = SERIAL.lock().await;
        setup(false);
        let net = start_net(Mode::Hang, Mode::Ws).await;
        let candidates = targets(5);
        let (_, target, secure) = race_media(&candidates, "/apiws", GROUP_CF_MEDIA, "test").await
            .expect("public media should fall back to port 80");
        assert!(!secure);
        assert_eq!(target.key, candidates[0].key);
        assert!(!preferred_secure(GROUP_CF_MEDIA));
        {
            let health = HEALTH.lock();
            let now = Instant::now();
            assert!(public_timeout_active(&health, GROUP_CF_MEDIA, &candidates[0].key, true, now));
            assert!(!public_timeout_active(&health, GROUP_CF_MEDIA, &candidates[1].key, true, now));
        }
        let (_, _, secure) = race_media(&candidates, "/apiws", GROUP_CF_MEDIA, "test").await
            .expect("next public media session should start on port 80");
        assert!(!secure);
        assert_eq!(net.hits.lock().len(), 2);
        reset();
    }

    #[tokio::test]
    async fn public_media_plain_selection_overrides_cached_tls() {
        let _g = SERIAL.lock().await;
        setup(true);
        HEALTH.lock().preferred.insert(GROUP_CF_MEDIA, true);
        let net = start_net(Mode::Ws, Mode::Ws).await;
        assert!(!preferred_secure(GROUP_CF_MEDIA));
        let (_, _, secure) = race_media(&targets(1), "/apiws", GROUP_CF_MEDIA, "test").await
            .expect("public media should use the selected plain port");
        assert!(!secure);
        assert_eq!(net.tls_handshakes.load(Ordering::SeqCst), 0);
        reset();
    }

    #[tokio::test]
    async fn plain_ok_wins_immediately() {
        let _g = SERIAL.lock().await;
        setup(true);
        let net = start_net(Mode::Ws, Mode::Ws).await;
        let t0 = Instant::now();
        let r = race(&targets(5), "/apiws", GROUP_CF, "t", "CF", true).await;
        let (_, target, secure) = r.expect("должен подключиться");
        assert!(!secure);
        assert_eq!(target.key, "d0.example");
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert_eq!(net.hits.lock().len(), 1);
    }

    #[tokio::test]
    async fn plain_blocked_falls_back_to_tls_and_remembers() {
        // Сценарий Android: порт 80 режется, TLS живой.
        let _g = SERIAL.lock().await;
        setup(true);
        let net = start_net(Mode::Ws, Mode::Hang).await;
        let r = race(&targets(5), "/apiws", GROUP_CF, "t", "CF", true).await;
        let (_, _, secure) = r.expect("должен уйти на TLS");
        assert!(secure);
        assert!(preferred_secure(GROUP_CF));
        // Standard OpenSSL TLS was accepted by the independent TLS server.
        assert!(net.tls_handshakes.load(Ordering::SeqCst) >= 1);

        // Следующее соединение сразу идёт по TLS.
        let t0 = Instant::now();
        let r2 = race(&targets(5), "/apiws", GROUP_CF, "t", "CF", true).await;
        assert!(r2.unwrap().2);
        assert!(t0.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn tls_blocked_falls_back_to_plain() {
        let _g = SERIAL.lock().await;
        setup(false);
        let _net = start_net(Mode::Hang, Mode::Ws).await;
        let r = race(&targets(5), "/apiws", GROUP_CF, "t", "CF", true).await;
        assert!(!r.expect("должен уйти на порт 80").2);
        assert!(!preferred_secure(GROUP_CF));
    }

    #[tokio::test]
    async fn everything_blocked_gives_up_in_budget_then_skips_instantly() {
        let _g = SERIAL.lock().await;
        setup(true);
        let _net = start_net(Mode::Hang, Mode::Hang).await;
        let tg = targets(20);
        let t0 = Instant::now();
        assert!(race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.is_none());
        let first = t0.elapsed();
        assert!(first <= fast_timing().budget + Duration::from_millis(300), "{:?}", first);

        // Без патча каждое следующее соединение снова ждало бы перебор.
        // Теперь те, что успели отказать, в паузе; оставшиеся — не больше бюджета.
        let t1 = Instant::now();
        let _ = race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await;
        assert!(t1.elapsed() <= fast_timing().budget + Duration::from_millis(300));
        for _ in 0..4 {
            let _ = race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await;
        }
        // Все в паузе: одна проба (не дольше одной попытки) ...
        let t2 = Instant::now();
        assert!(race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.is_none());
        assert!(
            t2.elapsed() <= fast_timing().attempt + Duration::from_millis(300),
            "{:?}",
            t2.elapsed()
        );
        // ... а следующая сразу за ней — мгновенный отказ (проба не чаще PROBE_EVERY).
        let t3 = Instant::now();
        assert!(race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.is_none());
        assert!(t3.elapsed() < Duration::from_millis(50), "{:?}", t3.elapsed());
    }

    #[tokio::test]
    async fn public_timeout_cooldown_is_not_bypassed_by_probe() {
        let _g = SERIAL.lock().await;
        setup(true);
        let _net = start_net(Mode::Ws, Mode::Ws).await;
        let tg = targets(1);
        // Свой домен один и «отказал» (моргнула мобильная сеть) в обоих режимах.
        let err = WsError::Timeout;
        mark_failed(GROUP_CF, &tg[0].key, true, &err);
        mark_failed(GROUP_CF, &tg[0].key, false, &err);
        assert!(public_domain_penalized(GROUP_CF, &tg[0].key));
        let r = race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await;
        assert!(r.is_none());
        {
            let mut health = HEALTH.lock();
            let now = Instant::now();
            health.public_timeouts.insert((GROUP_CF, tg[0].key.clone(), true), now);
            health.public_timeouts.insert((GROUP_CF, tg[0].key.clone(), false), now);
        }
        assert!(!public_domain_penalized(GROUP_CF, &tg[0].key));
        assert!(race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.is_some());
    }

    #[tokio::test]
    async fn http_error_cools_down_both_modes() {
        let _g = SERIAL.lock().await;
        setup(true);
        let _net = start_net(Mode::Http404, Mode::Http404).await;
        assert!(race(&targets(1), "/apiws", GROUP_CF, "t", "CF", true).await.is_none());
        let now = Instant::now();
        let h = HEALTH.lock();
        assert!(!usable(&h, GROUP_CF, "d0.example", false, now));
        assert!(!usable(&h, GROUP_CF, "d0.example", true, now));
    }

    #[tokio::test]
    async fn redirect_on_port_80_still_tries_tls() {
        // workers.dev / свой домен с Always Use HTTPS: порт 80 отдаёт 301.
        let _g = SERIAL.lock().await;
        setup(true);
        let _net = start_net(Mode::Ws, Mode::Redirect).await;
        let r = race(&targets(1), "/apiws", GROUP_WORKER, "t", "worker", true).await;
        assert!(r.expect("TLS должен сработать после 301").2);
    }

    #[tokio::test]
    async fn auto_mode_off_keeps_single_mode() {
        let _g = SERIAL.lock().await;
        setup(true);
        CF_AUTO_MODE.store(false, Ordering::SeqCst);
        let net = start_net(Mode::Ws, Mode::Hang).await;
        assert!(race(&targets(2), "/apiws", GROUP_CF, "t", "CF", true).await.is_none());
        assert!(net.hits.lock().iter().all(|(_, secure)| !secure));
        CF_AUTO_MODE.store(true, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn standard_plain_request_host_arrives_intact() {
        let _g = SERIAL.lock().await;
        setup(true);
        let net = start_net(Mode::Hang, Mode::Ws).await;
        let tg = vec![Target { key: "mytgproxy.com".into(), host: "127.0.0.1".into() }];
        assert!(race(&tg, "/apiws", GROUP_CF, "t", "CF", true).await.is_some());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(net.hits.lock()[0].0, "127.0.0.1");
    }

    #[tokio::test]
    async fn client_hello_goes_out_split_on_the_wire() {
        let _g = SERIAL.lock().await;
        setup(true);
        // «DPI»: сырой TCP-сервер, который записывает всё, что пришло.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        TEST_PORT_TLS.store(l.local_addr().unwrap().port(), Ordering::SeqCst);
        // Await the capture itself: a detached reader may not be scheduled
        // before native-tls returns an error or the handshake times out.
        let capture = async {
            let (mut s, _) = tokio::time::timeout(Duration::from_secs(2), l.accept())
                .await.expect("loopback accept timed out").expect("loopback accept failed");
            let mut all = Vec::new();
            let mut b = [0u8; 8192];
            loop {
                match tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => all.extend_from_slice(&b[..n]),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Ok(Err(e)) => panic!("loopback read failed: {e}"),
                    Err(_) => panic!("loopback read timed out after {} bytes", all.len()),
                }
            }
            all
        };
        let sni = "kws2.mytgproxy.com";
        let (all, result) = tokio::join!(
            capture,
            crate::ws::ws_connect_explicit("127.0.0.1", sni, "/apiws", Duration::from_millis(500), None, true, true),
        );
        let client_error = result.as_ref().err().map(|e| e.compact());
        // Разбираем TLS-рекорды: должно быть минимум два handshake-рекорда,
        // и ни один не содержит имя целиком.
        let mut recs = Vec::new();
        let mut i = 0;
        while i + 5 <= all.len() {
            let l = ((all[i + 3] as usize) << 8) | all[i + 4] as usize;
            if i + 5 + l > all.len() { break; }
            recs.push((all[i], all[i + 5..i + 5 + l].to_vec()));
            i += 5 + l;
        }
        assert!(recs.len() >= 2, "рекордов: {}; bytes: {}; client error: {:?}", recs.len(), all.len(), client_error);
        assert!(recs[0].0 == 0x16 && recs[1].0 == 0x16);
        assert!(recs.iter().all(|(_, p)| !p.windows(sni.len()).any(|w| w == sni.as_bytes())));
        let joined: Vec<u8> = recs[0].1.iter().chain(recs[1].1.iter()).copied().collect();
        assert!(joined.windows(sni.len()).any(|w| w == sni.as_bytes()), "SNI должен собраться из двух рекордов");
        // Сегменты на loopback склеиваются при чтении, поэтому их число здесь не проверяем.
    }

    #[tokio::test]
    async fn own_domain_and_worker_reach_the_core_unchanged() {
        let _g = SERIAL.lock().await;
        let raw = std::ffi::CString::new("MyTgProxy.com, https://pavel-tg.workers.dev/").unwrap();
        unsafe { crate::SetCfProxyConfig(1, 0, raw.as_ptr()) };
        crate::cfproxy::init_cfproxy_domains();
        let mut doms = crate::balancer::BALANCER.read().get_domains_for_dc(2);
        doms.sort();
        assert_eq!(doms, vec!["mytgproxy.com"]);
        assert_eq!(CF_WORKER_DOMAINS.read().clone(), vec!["pavel-tg.workers.dev"]);
        // Без своего домена — встроенный пул, воркеры очищаются.
        let empty = std::ffi::CString::new("").unwrap();
        unsafe { crate::SetCfProxyConfig(1, 0, empty.as_ptr()) };
        crate::cfproxy::init_cfproxy_domains();
        assert!(CF_WORKER_DOMAINS.read().is_empty());
        assert!(crate::balancer::BALANCER.read().get_domains_for_dc(2).len() >= 20);
    }

    #[test]
    fn tls_record_split_is_valid() {
        let sni = b"kws2.example.co.uk";
        let mut payload = vec![0x01, 0x00, 0x00, 0x40];
        payload.extend_from_slice(&[0xAA; 20]);
        payload.extend_from_slice(sni);
        payload.extend_from_slice(&[0xBB; 30]);
        let mut rec = vec![0x16, 0x03, 0x01, (payload.len() >> 8) as u8, payload.len() as u8];
        rec.extend_from_slice(&payload);
        rec.extend_from_slice(b"TAIL");
        let parts = split_tls_record(&rec, sni).unwrap();
        assert_eq!(parts.len(), 3);
        let mut joined = Vec::new();
        for p in &parts[..2] {
            assert_eq!(&p[..3], &[0x16, 0x03, 0x01]);
            let l = ((p[3] as usize) << 8) | p[4] as usize;
            assert_eq!(l, p.len() - 5);
            joined.extend_from_slice(&p[5..]);
        }
        assert_eq!(joined, payload);
        assert_eq!(parts[2], b"TAIL");
        // Имя хоста не попадает целиком ни в один рекорд.
        assert!(!parts[0].windows(sni.len()).any(|w| w == sni));
        assert!(!parts[1].windows(sni.len()).any(|w| w == sni));
        assert!(split_tls_record(b"GET / HTTP/1.1\r\n", sni).is_none());
    }

    #[test]
    fn http_split_point_is_inside_host() {
        let req = b"GET /apiws HTTP/1.1\r\nHost: kws2.example.co.uk\r\nUpgrade: websocket\r\n\r\n";
        let (cut, ok) = split_http_request(req);
        assert!(ok);
        let head = String::from_utf8_lossy(&req[..cut]);
        assert!(head.ends_with("Host: kw"));
    }

    #[test]
    fn user_domains_are_split_into_proxy_and_worker() {
        let (p, w) = split_user_domains(
            "MyTgProxy.com, https://pavel-tg.workers.dev/, worker:tg.example.net; example.ru. bad_domain",
        );
        assert_eq!(p, vec!["mytgproxy.com", "example.ru"]);
        assert_eq!(w, vec!["pavel-tg.workers.dev", "tg.example.net"]);
    }
}

#[test]
fn rc5_concurrent_media_prefer_idle_then_restore_order() {
    let a = Target { key: "rc5-a".into(), host: String::new() };
    let b = Target { key: "rc5-b".into(), host: String::new() };
    let c = Target { key: "rc5-c".into(), host: String::new() };
    let first = MediaDial::begin(&a.key);
    let second = MediaDial::begin(&b.key);
    let mut order = [&a, &b, &c];
    MediaDial::prefer_idle(&mut order);
    assert_eq!(order[0].key, c.key);
    drop((first, second));
    let mut order = [&a, &b, &c];
    MediaDial::prefer_idle(&mut order);
    assert_eq!(order[0].key, a.key);
}

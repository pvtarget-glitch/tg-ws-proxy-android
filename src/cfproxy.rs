use crate::config::*;
use crate::ws::{is_http_status_error, ws_connect_once, RawWebSocket, WsError};
use crate::{ldebug, lerror, linfo, lwarn};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use once_cell::sync::Lazy;
static CFPROXY_SEM: Lazy<Semaphore> = Lazy::new(|| Semaphore::new(CFPROXY_GLOBAL_PARALLEL));

// ---------------------------------------------------------------------------
// Domain decoding
// ---------------------------------------------------------------------------

// Worker port preference and payload-failure cooldown are scoped to a
// network/configuration generation, shared by chat and media.
const PERSONAL_PLAIN_COOLDOWN: Duration = Duration::from_secs(120);
const WORKER_FAILURE_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Default)]
struct PersonalPortHealth {
    preferred: Option<bool>,
    plain_until: Option<Instant>,
    worker_until: std::collections::HashMap<String, Instant>,
    generation: u64,
}

impl PersonalPortHealth {
    fn plain_allowed(&self, now: Instant) -> bool {
        self.plain_until.is_none_or(|until| now >= until)
    }

    fn remember(&mut self, secure: bool, now: Instant) {
        if secure || self.plain_allowed(now) {
            self.preferred = Some(secure);
        }
    }

    fn observe(&mut self, generation: u64, secure: bool, up: i64, down: i64, now: Instant) -> bool {
        if generation != self.generation || secure || up <= 500 || down != 0 {
            return false;
        }
        let until = now + PERSONAL_PLAIN_COOLDOWN;
        self.plain_until = Some(self.plain_until.map_or(until, |old| old.max(until)));
        self.preferred = Some(true);
        true
    }

    fn worker_available(&self, domain: &str, now: Instant) -> bool {
        self.worker_until.get(domain).is_none_or(|until| now >= *until)
    }

    fn worker_failed(&mut self, generation: u64, domain: &str, now: Instant) -> bool {
        if generation != self.generation { return false; }
        let until = now + WORKER_FAILURE_COOLDOWN;
        let entry = self.worker_until.entry(domain.to_owned()).or_insert(until);
        *entry = (*entry).max(until);
        true
    }

    fn reset(&mut self) {
        self.preferred = None;
        self.plain_until = None;
        self.worker_until.clear();
        self.generation = self.generation.wrapping_add(1);
    }
}

static PERSONAL_PORT: Lazy<parking_lot::Mutex<PersonalPortHealth>> =
    Lazy::new(|| parking_lot::Mutex::new(PersonalPortHealth::default()));

pub fn personal_chat_secure() -> Option<bool> {
    let state = PERSONAL_PORT.lock();
    if !state.plain_allowed(Instant::now()) { Some(true) } else { state.preferred }
}

pub fn personal_worker_plain_allowed() -> bool {
    PERSONAL_PORT.lock().plain_allowed(Instant::now())
}

pub fn personal_worker_available(domain: &str) -> bool {
    PERSONAL_PORT.lock().worker_available(domain, Instant::now())
}

pub fn mark_personal_worker_unresponsive(generation: u64, domain: &str) -> bool {
    PERSONAL_PORT.lock().worker_failed(generation, domain, Instant::now())
}

pub fn personal_port_generation() -> u64 {
    PERSONAL_PORT.lock().generation
}

pub fn remember_personal_chat_port(secure: bool) {
    PERSONAL_PORT.lock().remember(secure, Instant::now());
}

pub fn record_personal_worker_outcome(generation: u64, secure: bool, up: i64, down: i64) -> bool {
    PERSONAL_PORT.lock().observe(generation, secure, up, down, Instant::now())
}

pub fn reset_personal_chat_port() {
    PERSONAL_PORT.lock().reset();
}

#[cfg(test)]
mod personal_port_tests {
    use super::*;

    #[test]
    fn worker_cooldown_is_domain_scoped_and_expires() {
        let now = Instant::now();
        let mut health = PersonalPortHealth::default();
        assert!(health.worker_failed(0, "a.example", now));
        assert!(!health.worker_available("a.example", now + Duration::from_secs(59)));
        assert!(health.worker_available("a.example", now + Duration::from_secs(60)));
        assert!(health.worker_available("b.example", now));
        health.reset();
        assert!(health.worker_available("a.example", now));
        assert!(!health.worker_failed(0, "a.example", now));
    }

    #[test]
    fn zero_download_on_plain_marks_tls_preferred_for_120_seconds() {
        let now = Instant::now();
        let mut health = PersonalPortHealth::default();
        health.remember(false, now);
        assert!(!health.observe(0, false, 500, 0, now));
        assert!(!health.observe(0, true, 501, 0, now));
        assert!(!health.observe(0, false, 501, 1, now));
        assert!(health.observe(0, false, 501, 0, now));
        assert!(!health.plain_allowed(now + Duration::from_secs(119)));
        health.remember(false, now + Duration::from_secs(1));
        assert_eq!(health.preferred, Some(true));
        assert!(health.plain_allowed(now + Duration::from_secs(120)));
        health.reset();
        assert!(health.plain_allowed(now));
        assert!(!health.observe(0, false, 501, 0, now));
        assert_eq!(health.preferred, None);
    }
}

pub fn personal_worker_probe_host() -> Option<String> {
    CF_WORKER_DOMAINS.read().first().cloned()
}

pub fn decode_cf_domain(s: &str) -> String {
    if !s.ends_with(".com") {
        return s.to_string();
    }
    let suffix = ".co.uk";
    let p = &s[..s.len() - 4];
    let mut n = 0i32;
    for c in p.chars() {
        if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
            n += 1;
        }
    }
    let mut result: Vec<u8> = Vec::new();
    for &c in p.as_bytes() {
        if c >= b'a' && c <= b'z' {
            let v = (((c - b'a') as i32 - n % 26 + 26) % 26) as u8 + b'a';
            result.push(v);
        } else if c >= b'A' && c <= b'Z' {
            let v = (((c - b'A') as i32 - n % 26 + 26) % 26) as u8 + b'A';
            result.push(v);
        } else {
            result.push(c);
        }
    }
    let mut out = String::from_utf8_lossy(&result).to_string();
    out.push_str(suffix);
    out
}

/// Ключ уже готового домена из пула (встроенные домены к этому моменту
/// расшифрованы). Пользовательские домены НЕ прогоняются через
/// normalize_cf_domain: та превращала любой *.com в *.co.uk, а остальные
/// зоны выбрасывала, и свой CF-домен на Android не работал вовсе.
pub fn cf_domain_key(s: &str) -> String {
    crate::cf_routes::clean_domain(s)
}

pub fn normalize_cf_domain(s: &str) -> String {
    let mut decoded = decode_cf_domain(s.trim()).trim().to_lowercase();
    while decoded.ends_with('.') {
        decoded.pop();
    }
    if decoded.is_empty() || !decoded.ends_with(".co.uk") {
        return String::new();
    }
    decoded
}

pub fn default_cfproxy_domains() -> Vec<String> {
    let mut domains = Vec::with_capacity(CFPROXY_ENC.len());
    for enc in CFPROXY_ENC {
        let d = normalize_cf_domain(enc);
        if !d.is_empty() {
            domains.push(d);
        }
    }
    domains
}

pub fn merge_cfproxy_domains(lists: &[Vec<String>]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut merged = Vec::new();
    for list in lists {
        for raw in list {
            let d = normalize_cf_domain(raw);
            if d.is_empty() || seen.contains(&d) {
                continue;
            }
            // Дополнительно валидируем как в _normalize_domain_pool оригинала.
            if !crate::config::is_valid_domain(&d) {
                continue;
            }
            seen.insert(d.clone());
            merged.push(d);
        }
    }
    merged
}

// ---------------------------------------------------------------------------
// 429 cooldown logic
// ---------------------------------------------------------------------------

pub fn clear_cfproxy_429_cooldowns() {
    CFPROXY_429.write().clear();
}

pub fn clear_cfproxy_429_cooldown(domain: &str) {
    let d = cf_domain_key(domain);
    if d.is_empty() {
        return;
    }
    CFPROXY_429.write().remove(&d);
}

pub fn retry_after_delay(err: &WsError) -> Duration {
    let h = match err.handshake() {
        Some(h) => h,
        None => return Duration::ZERO,
    };
    let retry_after = h.headers.get("retry-after").map(|s| s.trim()).unwrap_or("");
    if retry_after.is_empty() {
        return Duration::ZERO;
    }
    if let Ok(seconds) = retry_after.parse::<i64>() {
        if seconds > 0 {
            return Duration::from_secs(seconds as u64);
        }
    }
    // http date parse (best-effort): пропускаем, как маловероятный кейс
    Duration::ZERO
}

pub fn next_cfproxy_429_cooldown_delay(prev: &Cfproxy429State, retry_after: Duration) -> Duration {
    if retry_after > Duration::ZERO {
        if retry_after > CFPROXY_429_MAX_COOLDOWN {
            return CFPROXY_429_MAX_COOLDOWN;
        }
        return retry_after;
    }
    let mut strikes = prev.strikes;
    let expired = match prev.until {
        None => true,
        Some(u) => u.elapsed() > CFPROXY_429_MAX_COOLDOWN,
    };
    if expired {
        strikes = 0;
    }
    let mut delay = CFPROXY_429_COOLDOWN;
    for _ in 0..strikes {
        delay *= 2;
        if delay >= CFPROXY_429_MAX_COOLDOWN {
            return CFPROXY_429_MAX_COOLDOWN;
        }
    }
    if delay > CFPROXY_429_MAX_COOLDOWN {
        return CFPROXY_429_MAX_COOLDOWN;
    }
    delay
}

pub fn mark_cfproxy_429_cooldown(domain: &str, err: &WsError) {
    let d = cf_domain_key(domain);
    if d.is_empty() {
        return;
    }
    let retry_after = retry_after_delay(err);
    let mut map = CFPROXY_429.write();
    let prev = map.get(&d).cloned().unwrap_or_default();
    let delay = next_cfproxy_429_cooldown_delay(&prev, retry_after);
    let mut strikes = prev.strikes + 1;
    let expired = match prev.until {
        None => true,
        Some(u) => u.elapsed() > CFPROXY_429_MAX_COOLDOWN,
    };
    if expired {
        strikes = 1;
    }
    map.insert(
        d.clone(),
        Cfproxy429State {
            until: Some(Instant::now() + delay),
            strikes,
        },
    );
    drop(map);
    ldebug!(" CF cooldown {}: {:.0}s after 429", d, delay.as_secs_f64().ceil());
}

pub fn cfproxy_429_cooldown_remaining(domain: &str) -> Duration {
    let d = cf_domain_key(domain);
    if d.is_empty() {
        return Duration::ZERO;
    }
    let map = CFPROXY_429.read();
    let state = match map.get(&d) {
        Some(s) => s.clone(),
        None => return Duration::ZERO,
    };
    drop(map);
    let until = match state.until {
        Some(u) => u,
        None => return Duration::ZERO,
    };
    let now = Instant::now();
    if until <= now {
        CFPROXY_429.write().remove(&d);
        return Duration::ZERO;
    }
    until - now
}

pub async fn acquire_cfproxy_attempt_slot() -> Option<tokio::sync::SemaphorePermit<'static>> {
    CFPROXY_SEM.acquire().await.ok()
}

// ---------------------------------------------------------------------------
// Cache files
// ---------------------------------------------------------------------------

fn cfproxy_cache_path() -> Option<PathBuf> {
    let dir = CFPROXY.read().cache_dir.trim().to_string();
    if dir.is_empty() {
        return None;
    }
    Some(PathBuf::from(dir).join(CFPROXY_CACHE_FILE_NAME))
}

// Активный домен больше не сохраняется в отдельный файл. Балансер работает в памяти.

fn load_cfproxy_domains_from_cache() -> Vec<String> {
    let path = match cfproxy_cache_path() {
        Some(p) => p,
        None => return Vec::new(),
    };
    let data = match std::fs::read_to_string(&path) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };
    let list: Vec<String> = data.split('\n').map(|s| s.to_string()).collect();
    merge_cfproxy_domains(&[list])
}



fn save_cfproxy_domains_to_cache(domains: &[String]) {
    let path = match cfproxy_cache_path() {
        Some(p) => p,
        None => return,
    };
    if domains.is_empty() {
        return;
    }
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            ldebug!(" CF: кеш создать не удалось: {}", e);
            return;
        }
    }
    let data = domains.join("\n");
    if let Err(e) = std::fs::write(&path, data) {
        ldebug!(" CF: кеш сохранить не удалось: {}", e);
    }
}



fn should_refresh_cfproxy_domains() -> bool {
    let path = match cfproxy_cache_path() {
        Some(p) => p,
        None => return true,
    };
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(_) => return true,
    };
    let modified = match meta.modified() {
        Ok(t) => t,
        Err(_) => return true,
    };
    match modified.elapsed() {
        Ok(elapsed) => elapsed >= CFPROXY_REFRESH_INTERVAL,
        Err(_) => true,
    }
}



/// Ordered, deduplicated route candidates. Explicit HTTP 429 backoff
/// remains shared because the upstream's rate limit must be respected.
pub fn ordered_cf_domains(dc: i32, media: bool) -> Vec<String> {
    let ordered = if media {
        crate::balancer::BALANCER.write().next_media_domains(dc)
    } else {
        crate::balancer::BALANCER.read().get_domains_for_dc(dc)
    };
    let mut seen = std::collections::HashSet::new();
    let mut candidates: Vec<String> = ordered.into_iter().map(|d| cf_domain_key(&d))
        .filter(|d| !d.is_empty() && seen.insert(d.clone()))
        .filter(|d| cfproxy_429_cooldown_remaining(d) == Duration::ZERO)
        .collect();
    // Keep an alternate port eligible, but prefer a domain without a
    // recent timeout over a formerly sticky, currently penalized domain.
    let group = if media { crate::cf_routes::GROUP_CF_MEDIA } else { crate::cf_routes::GROUP_CF };
    candidates.sort_by_key(|d| crate::cf_routes::public_domain_penalized(group, d));
    candidates
}

pub fn init_cfproxy_domains() {
    let defaults = default_cfproxy_domains();
    let cached = load_cfproxy_domains_from_cache();

    let mut cfg = CFPROXY.write();
    if !cfg.user_domain.is_empty() {
        let (user, _) = crate::cf_routes::split_user_domains(&cfg.user_domain);
        if !user.is_empty() {
            cfg.domains = user;
            crate::balancer::BALANCER.write().update_domains_list(&cfg.domains);
            return;
        }
    }

    if !cached.is_empty() {
        let n = cached.len();
        cfg.domains = merge_cfproxy_domains(&[cached, defaults]);
        crate::balancer::BALANCER.write().update_domains_list(&cfg.domains);
        drop(cfg);
        linfo!(" CF: кеш доменов загружен ({} шт.)", n);
    } else {
        cfg.domains = defaults;
        crate::balancer::BALANCER.write().update_domains_list(&cfg.domains);
    }
}

pub fn start_cfproxy_refresh() {
    // Порт proxy/config.py::start_cfproxy_domain_refresh: сначала пробуем
    // обновить сразу (до 3 попыток), затем раз в час фоновым таском.
    // На мобиле уважаем свежесть дискового кеша для первой попытки.
    if !should_refresh_cfproxy_domains() {
        ldebug!(" CF: кеш свежий, откладываю обновление списка на час");
    }
    tokio::spawn(async move {
        if should_refresh_cfproxy_domains() {
            for _ in 0..3 {
                if try_refresh_cfproxy_domains().await {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            if CFPROXY.read().domains.is_empty() {
                ldebug!(" CF: обновить список доменов не удалось, остаюсь на кеше/встроенном списке");
            }
        }
        loop {
            tokio::time::sleep(CFPROXY_REFRESH_INTERVAL).await;
            try_refresh_cfproxy_domains().await;
        }
    });
}

pub async fn try_refresh_cfproxy_domains() -> bool {
    let has_user = !CFPROXY.read().user_domain.is_empty();
    if has_user {
        return true;
    }

    let client = match crate::tls::http_client_builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    // Cache-buster как в оригинале ("?" + 7 случайных букв), UA tg-ws-proxy.
    let nonce: String = {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        (0..7)
            .map(|_| rng.gen_range(b'a'..=b'z') as char)
            .collect()
    };
    let url = format!("{}?{}", CFPROXY_DOMAINS_URL, nonce);
    let resp = match client
        .get(&url)
        .header("User-Agent", "tg-ws-proxy")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            ldebug!(" CF: GitHub недоступен: {}", e);
            return false;
        }
    };
    if resp.status().as_u16() != 200 {
        ldebug!(" CF: GitHub вернул {}", resp.status().as_u16());
        return false;
    }
    let body = match resp.text().await {
        Ok(b) => b,
        Err(e) => {
            ldebug!(" CF: список доменов прочитать не удалось: {}", e);
            return false;
        }
    };

    let mut fetched_raw = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        fetched_raw.push(line.to_string());
    }

    // Валидация пула как в оригинале: минимум CFPROXY_MIN_VALID_DOMAINS
    // валидных доменов, иначе игнорируем payload и остаёмся на текущем пуле.
    let decoded: Vec<String> = fetched_raw.iter().map(|d| normalize_cf_domain(d)).collect();
    let pool = normalize_domain_pool(&decoded);
    if pool.len() >= CFPROXY_MIN_VALID_DOMAINS {
        let merged = merge_cfproxy_domains(&[pool.clone(), default_cfproxy_domains()]);
        {
            let mut cfg = CFPROXY.write();
            if !cfg.user_domain.is_empty() {
                return true;
            }
            cfg.domains = merged.clone();
        }
        crate::balancer::BALANCER.write().update_domains_list(&merged);
        save_cfproxy_domains_to_cache(&merged);
        linfo!(" CF: список доменов обновлен ({} шт.)", pool.len());
        return true;
    }

    if !fetched_raw.is_empty() {
        lwarn!(
            " CF: игнорирую список доменов (total={}, valid={}, need>={}); остаюсь на текущем пуле",
            fetched_raw.len(),
            pool.len(),
            CFPROXY_MIN_VALID_DOMAINS
        );
    } else {
        ldebug!(" CF: обновить список доменов не удалось (пустой ответ), остаюсь на кеше/встроенном списке");
    }
    false
}

// ---------------------------------------------------------------------------
// DNS over HTTPS (DoH) resolve
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "data")]
    data: String,
    #[serde(rename = "type")]
    type_: i32,
}
#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

static DOH_CACHE: Lazy<parking_lot::RwLock<std::collections::HashMap<String, (String, Instant)>>> =
    Lazy::new(|| parking_lot::RwLock::new(std::collections::HashMap::new()));

static DOH_GENERATION: AtomicU64 = AtomicU64::new(0);

// DNS results are tied to the active Android network. An address cached on
// Wi-Fi must not be trusted blindly after switching to cellular (or back).
pub fn clear_doh_cache() {
    let mut cache = DOH_CACHE.write();
    let count = cache.len();
    DOH_GENERATION.fetch_add(1, Ordering::SeqCst);
    cache.clear();
    ldebug!("ARCH DNS event=cache_reset entries={}", count);
}

pub fn cached_doh_ip(domain: &str) -> Option<String> {
    DOH_CACHE.read().get(domain)
        .and_then(|(ip, expires)| (Instant::now() < *expires && ip.parse::<std::net::Ipv4Addr>().is_ok()).then(|| ip.clone()))
}

fn pick_preferred_ip(candidates: &[String]) -> String {
    candidates.iter().find_map(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
        .map(|ip| ip.to_string()).unwrap_or_default()
}

pub async fn resolve_doh(domain: &str) -> Option<String> {
    let generation = DOH_GENERATION.load(Ordering::SeqCst);
    if let Some(ip) = cached_doh_ip(domain) { return Some(ip); }

    let endpoints = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net/dns-query",
        "https://dns.adguard-dns.com/dns-query",
    ];
    let client = crate::tls::http_client_builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        .timeout(Duration::from_millis(1500))
        .build().ok()?;
    // Dropping JoinSet aborts its outstanding tasks, including when a caller
    // is canceled because the network or route changed.
    let mut tasks = tokio::task::JoinSet::new();
    for endpoint in endpoints {
        let client = client.clone();
        let domain = domain.to_owned();
        tasks.spawn(async move {
            let response = client.get(endpoint)
                .query(&[("name", domain.as_str()), ("type", "A")])
                .header("Accept", "application/dns-json").send().await.ok()?;
            if !response.status().is_success() { return None; }
            let response = response.json::<DohResponse>().await.ok()?;
            response.answer.into_iter().filter(|a| a.type_ == 1)
                .find_map(|a| a.data.parse::<std::net::Ipv4Addr>().ok())
                .map(|ip| ip.to_string())
        });
    }
    let host = domain.to_owned();
    tasks.spawn(async move {
        let addrs = tokio::net::lookup_host((host.as_str(), 443)).await.ok()?;
        let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
        let ip = pick_preferred_ip(&ips);
        (!ip.is_empty()).then_some(ip)
    });
    let result = tokio::time::timeout(Duration::from_millis(1500), async {
        while let Some(join) = tasks.join_next().await {
            if let Ok(Some(ip)) = join { return Some(ip); }
        }
        None
    }).await.ok().flatten();
    tasks.abort_all();

    let ip = result?;
    let mut cache = DOH_CACHE.write();
    if generation != DOH_GENERATION.load(Ordering::SeqCst) {
        return None; // Never publish an answer obtained on a previous network.
    }
    cache.insert(domain.to_owned(), (ip.clone(), Instant::now() + Duration::from_secs(300)));
    Some(ip)
}

// ---------------------------------------------------------------------------
// cfConnectDomain
// ---------------------------------------------------------------------------

fn new_timed_attempt_timeout(base: Duration, phase: Duration) -> Duration {
    let mut eff = base;
    if eff <= Duration::ZERO {
        eff = Duration::from_secs(5);
    }
    if eff > phase {
        eff = phase;
    }
    eff
}

pub async fn cf_connect_domain(
    domain: &str,
    path: &str,
    timeout: f64,
) -> (Option<RawWebSocket>, String, Option<WsError>) {
    let path = if path.is_empty() { "/apiws" } else { path };

    let attempt_timeout = crate::ws::ws_connect_timeout(timeout);
    let mut phase_timeout = attempt_timeout;
    if phase_timeout > CFPROXY_DIAL_PHASE_TIMEOUT {
        phase_timeout = CFPROXY_DIAL_PHASE_TIMEOUT;
    }

    let host_timeout = new_timed_attempt_timeout(phase_timeout, phase_timeout);
    match ws_connect_once(domain, domain, path, host_timeout).await {
        Ok(ws) => return (Some(ws), String::new(), None),
        Err(host_err) => {
            if is_http_status_error(&host_err, 429) {
                return (None, String::new(), Some(host_err));
            }
            let resolved_ip = resolve_doh(domain).await.unwrap_or_default();
            if resolved_ip.is_empty() {
                ldebug!(" CF DNS {} -> no result", domain);
                return (None, String::new(), Some(host_err));
            }
            ldebug!(" CF DNS {} -> {}", domain, resolved_ip);
            let ip_timeout = new_timed_attempt_timeout(phase_timeout, phase_timeout);
            match ws_connect_once(&resolved_ip, domain, path, ip_timeout).await {
                Ok(ws) => (Some(ws), resolved_ip, None),
                Err(e) => (None, resolved_ip, Some(e)),
            }
        }
    }
}

pub fn log_cf_conn_error(msg: &str, err: &WsError) {
    if let WsError::Io(e) = err {
        if e.kind() == std::io::ErrorKind::ConnectionReset {
            return;
        }
    }
    if is_http_status_error(err, 429) {
        lwarn!("{}", msg);
    } else {
        lerror!("{}", msg);
    }
}

// активный домен set/save
pub fn set_active_domain_and_save(_chosen: &str) {
    // Больше не используется для файлов. Балансер обновляется внутри proxy.rs
}
mod media_limit;
mod mobile_scheduler;
mod media_metrics;
mod transfer_report;
mod tls;
pub mod cfproxy;
pub mod cf_h2;
pub mod config;
pub mod crypto;
pub mod faketls;
pub mod proxy;
mod telegram_media;
pub mod ws;
pub mod balancer;
pub mod cf_routes;
pub mod connection_manager;
pub mod transport_policy;
pub mod pool_policy;
pub mod media_cf;
pub mod route_diagnostics;
pub mod strategy_benchmark;

use config::*;
use once_cell::sync::OnceCell;
use parking_lot::Mutex;
use proxy::{parse_cidr_pool, run_proxy, ProxyPools};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

// Глобальный рантайм — никогда не дропается
static RUNTIME: OnceCell<Runtime> = OnceCell::new();

struct ProxyState {
    pools: Arc<ProxyPools>,
    handle: tokio::task::JoinHandle<()>,
    cancel_tasks: CancellationToken,
}

static STATE: OnceCell<Mutex<Option<ProxyState>>> = OnceCell::new();
static NETWORK_EPOCH: AtomicU64 = AtomicU64::new(0);
static MOBILE_PROBE_RUNNING: AtomicBool = AtomicBool::new(false);

struct MobileProbeGuard;
impl Drop for MobileProbeGuard {
    fn drop(&mut self) { MOBILE_PROBE_RUNNING.store(false, Ordering::Release); }
}

fn state_cell() -> &'static Mutex<Option<ProxyState>> {
    STATE.get_or_init(|| Mutex::new(None))
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        // Многопоточный рантайм, кол-во воркеров адекватно мобиле
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("tgwsproxy-rt")
            .enable_all()
            .build()
            .expect("failed to build global tokio runtime")
    })
}

fn cstr_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() }
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

/// # Safety
/// Указатели должны быть валидными C-строками (или null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn StartProxy(
    c_host: *const c_char,
    port: c_int,
    c_dc_ips: *const c_char,
    c_secret: *const c_char,
    verbose: c_int,
) -> c_int {
    let cell = state_cell();
    let mut guard = cell.lock();

    if guard.is_some() {
        return -1;
    }

    let host = cstr_to_string(c_host);
    let go_port = port as u16;
    // Refuse the common accidental self-proxy configuration before binding.
    if UPSTREAM_SOCKS5.read().as_ref().is_some_and(|cfg|
        cfg.port == go_port && (cfg.host == "localhost" || cfg.host == "127.0.0.1" || cfg.host == "::1" || cfg.host == host)
    ) { return -1; }
    let dc_ips_str = cstr_to_string(c_dc_ips);
    let secret_str = cstr_to_string(c_secret);
    let is_verbose = verbose != 0;

    init_logging(is_verbose);
    linfo!("Rust diagnostics build: 1.4.0-alpha1");
    NETWORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    strategy_benchmark::reset_mobile_auto();
    DIRECT_STRATEGY_MODE.store(0, Ordering::Relaxed);
    FORCE_CF_REGULAR.store(false, Ordering::Relaxed);
    MANUAL_DIRECT_SELECTED.store(false, Ordering::Relaxed);
    CF_AUTO_MODE.store(true, Ordering::Relaxed);
    *ACTIVE_STRATEGY_ID.write() = "automatic".to_string();
    cfproxy::clear_cfproxy_429_cooldowns();
    mobile_scheduler::reset();
    cf_routes::reset();
    proxy::reset_tcp_port_pref();
    cfproxy::clear_doh_cache();
    media_cf::MEDIA_CF_GATE.reset();
    linfo!("ARCH MEDIA_CF event=start enabled={} personal_worker={} public_media_flag={} max_global={} cooldown_start_secs={}",
        media_cf_enabled(), personal_worker_configured(), CF_MEDIA.load(Ordering::Relaxed),
        media_cf::media_concurrency_limit(personal_worker_configured()), media_cf::MEDIA_CF_COOLDOWN_START_SECS);

    if secret_str.len() == 32 {
        if hex::decode(&secret_str).is_ok() {
            *PROXY_SECRET.write() = secret_str.clone();
        }
    }

    cfproxy::init_cfproxy_domains();

    let dc_opt_map: HashMap<i32, String> = parse_cidr_pool(&dc_ips_str);

    let rt = runtime();
    let cancel_tasks = CancellationToken::new();
    let pools = Arc::new(ProxyPools::new(cancel_tasks.clone()));

    // Канал готовности: ждём успешного bind перед возвратом
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();

    let pools_task = pools.clone();
    let host_task = host.clone();
    let map_task = dc_opt_map.clone();
    let cancel_root = cancel_tasks.clone();

    let handle = rt.spawn(async move {
        // Предварительный bind для сигнала готовности
        let addr = format!("{}:{}", host_task, go_port);
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(listener) => {
                let _ = tx.send(Ok(()));
                if let Err(e) =
                    run_proxy(pools_task, host_task, go_port, map_task, cancel_root, listener).await
                {
                    lerror!("listen on {}: {}", addr, e);
                }
            }
            Err(e) => {
                let _ = tx.send(Err(format!("listen on {}: {}", addr, e)));
            }
        }
    });

    // Ждём результат bind
    match rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            handle.abort();
            return -3;
        }
        Err(_) => {
            handle.abort();
            return -3;
        }
    }

    *guard = Some(ProxyState {
        pools,
        handle,
        cancel_tasks,
    });

    0
}

#[unsafe(no_mangle)]
pub extern "C" fn StopProxy() -> c_int {
    let cell = state_cell();
    let mut guard = cell.lock();

    let state = match guard.take() {
        Some(s) => s,
        None => return -1,
    };

    // graceful shutdown — НЕ дропаем рантайм
    linfo!("StopProxy: cancelling all tasks");
    NETWORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    state.cancel_tasks.cancel();

    let rt = runtime();
    let pools = state.pools.clone();
    let mut handle = state.handle;
    rt.block_on(async move {
        linfo!("StopProxy: waiting for proxy tasks to finish (max 2s)");
        if tokio::time::timeout(std::time::Duration::from_secs(2), &mut handle).await.is_err() {
            linfo!("StopProxy: aborting overdue service task");
            handle.abort();
            let _ = handle.await;
        }
        linfo!("StopProxy: closing pool connections");
        pools.close_all().await;
        pools.reset().await;
        linfo!("StopProxy: done");
    });

    STATS.reset();
    media_metrics::reset();
    transfer_report::reset(false);
    WS_BLACKLIST.write().clear();
    DC_FAIL_UNTIL.write().clear();
    IP_FAIL_UNTIL.write().clear();
    cfproxy::clear_cfproxy_429_cooldowns();
    media_cf::MEDIA_CF_GATE.reset();
    CF_MEDIA.store(true, Ordering::Relaxed);
    *UPSTREAM_SOCKS5.write() = None;
    BUILTIN_DPI_PREFERENCE.store(0, Ordering::Relaxed);
    strategy_benchmark::reset_mobile_auto();
    proxy::set_ws_pool_fronting_first(true);
    DIRECT_STRATEGY_MODE.store(0, Ordering::Relaxed);
    FORCE_CF_REGULAR.store(false, Ordering::Relaxed);
    MANUAL_DIRECT_SELECTED.store(false, Ordering::Relaxed);
    CF_AUTO_MODE.store(true, Ordering::Relaxed);
    *ACTIVE_STRATEGY_ID.write() = "automatic".to_string();

    linfo!("StopProxy: exit");
    0
}

/// Invalidate network-scoped state synchronously before returning to Android.
fn reset_network_failures() {
    IP_FAIL_UNTIL.write().clear();
    DC_FAIL_UNTIL.write().clear();
    WS_BLACKLIST.write().clear();
    proxy::reset_tcp_port_pref();
    cfproxy::clear_doh_cache();
    cfproxy::clear_cfproxy_429_cooldowns();
    mobile_scheduler::network_changed();
    cf_routes::reset();
    media_cf::MEDIA_CF_GATE.reset();
}

fn refresh_idle_pools(pools: Arc<ProxyPools>, cancel: CancellationToken) {
    runtime().spawn(async move {
        if cancel.is_cancelled() { return; }
        pools.ws.network_changed().await;
        pools.cf_worker.close_all().await;
        linfo!("ARCH NETWORK event=idle_refresh result=ok active_sessions=preserved");
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn NetworkChanged() -> c_int {
    let guard = state_cell().lock();
    NETWORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    let Some(state) = guard.as_ref() else { return -1; };
    reset_network_failures();
    media_metrics::reset();
    transfer_report::reset(true);
    linfo!("ARCH NETWORK event=native_change action=clear_failures_sync");
    refresh_idle_pools(state.pools.clone(), state.cancel_tasks.clone());
    0
}

/// Read-only, bounded WebSocket diagnostics. Call off the Android UI thread.
/// The returned string must be released through FreeString.
#[unsafe(no_mangle)]
pub extern "C" fn ProbeRoutesJSON() -> *mut c_char {
    let report = runtime().block_on(route_diagnostics::run_route_diagnostics());
    CString::new(report).expect("JSON report unexpectedly contained NUL").into_raw()
}

/// Probe the exact Worker endpoint, even when the local proxy is stopped.
/// Safety: c_domain must be a valid NUL-terminated string or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ProbeCfWorkerJSON(c_domain: *const c_char) -> *mut c_char {
    let domain = cstr_to_string(c_domain);
    let report = runtime().block_on(route_diagnostics::probe_cf_worker(&domain));
    CString::new(report).unwrap_or_default().into_raw()
}

/// User-initiated test of eight transport strategies. This never changes the
/// active transport or attempts to infer media delivery from an HTTP upgrade.
#[unsafe(no_mangle)]
pub extern "C" fn AutoDetectStrategy() -> *mut c_char {
    if state_cell().lock().is_none() {
        return CString::new("{\"error\":\"proxy_not_running\"}")
            .expect("static JSON").into_raw();
    }
    let report = runtime().block_on(strategy_benchmark::benchmark());
    CString::new(report).expect("JSON report unexpectedly contained NUL").into_raw()
}

/// Apply a user-selected, known profile. Returns 1 on success, 0 on invalid
/// ID and -1 if proxy is stopped. Existing active sessions are preserved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ApplyStrategy(c_id: *const c_char) -> c_int {
    let guard = state_cell().lock();
    if guard.is_none() { return -1; }
    let id = cstr_to_string(c_id);
    NETWORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    if !strategy_benchmark::apply_strategy(&id) { return 0; }
    BUILTIN_DPI_PREFERENCE.store(0, Ordering::Relaxed);
    if let Some(state) = guard.as_ref() {
        refresh_idle_pools(state.pools.clone(), state.cancel_tasks.clone());
    }
    1
}


#[unsafe(no_mangle)]
pub extern "C" fn SetMobileNetwork(v: c_int) {
    let _guard = state_cell().lock();
    NETWORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    MOBILE_NETWORK.store(v != 0, Ordering::SeqCst);
    strategy_benchmark::reset_mobile_auto();
    reset_network_failures();
}

#[unsafe(no_mangle)]
pub extern "C" fn AutoSelectMobileStrategy() -> *mut c_char {
    fn status(s: &str) -> *mut c_char { CString::new(s).unwrap_or_default().into_raw() }
    if !MOBILE_NETWORK.load(Ordering::SeqCst) { return status("not_mobile"); }
    if !strategy_benchmark::mobile_auto_available() { return status("manual_profile"); }
    if MOBILE_PROBE_RUNNING.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return status("busy");
    }
    let _probe_guard = MobileProbeGuard;
    let (cancel, epoch) = {
        let state = state_cell().lock();
        let Some(state) = state.as_ref() else { return status("not_running"); };
        (state.cancel_tasks.clone(), NETWORK_EPOCH.load(Ordering::SeqCst))
    };
    // Give real traffic the first opportunity to establish a session.
    let scheduler = mobile_scheduler::current();
    let report = runtime().block_on(async {
        tokio::select! {
            biased;
            _ = scheduler.stop.cancelled() => None,
            _ = cancel.cancelled() => None,
            result = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                while media_metrics::connecting() > 0 || media_metrics::waiting() > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                strategy_benchmark::mobile_benchmark().await
            }) => result.ok(),
        }
    });
    let Some(report) = report else { return status("probe_canceled"); };
    let state = state_cell().lock();
    if state.is_none() || cancel.is_cancelled() || NETWORK_EPOCH.load(Ordering::SeqCst) != epoch
        || !MOBILE_NETWORK.load(Ordering::SeqCst) {
        return status("stale_network");
    }
    if !strategy_benchmark::mobile_auto_available() { return status("manual_profile"); }
    let Some(id) = strategy_benchmark::mobile_candidate(&report) else { return status("no_candidate"); };
    if !strategy_benchmark::apply_mobile_strategy(&id) { return status("no_candidate"); }
    if let Some(active) = state.as_ref() {
        refresh_idle_pools(active.pools.clone(), active.cancel_tasks.clone());
    }
    status(&format!("selected:{}", id))
}

/// Backward-compatible name for the existing idle-pool reset and refresh.
#[unsafe(no_mangle)]
pub extern "C" fn ResetNetworkPools() -> c_int {
    NetworkChanged()
}

#[unsafe(no_mangle)]
pub extern "C" fn SetPoolSize(size: c_int) {
    // Оригинал: pool_size = max(0, N); 0 отключает преконнект пула.
    let mut n = size;
    if n < 0 {
        n = 0;
    }
    if n > 16 {
        n = 16;
    }
    POOL_SIZE.store(n, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn SetBufferSizeKb(kb: c_int) {
    // proxy --buf-kb: размер SO_RCVBUF/SO_SNDBUF, минимум 4KB.
    let mut n = kb;
    if n < 4 {
        n = 4;
    }
    if n > 4096 {
        n = 4096;
    }
    BUFFER_SIZE.store(n * 1024, Ordering::Relaxed);
    RECV_BUF.store(n * 1024, Ordering::Relaxed);
    SEND_BUF.store(n * 1024, Ordering::Relaxed);
}

/// # Safety
/// `c_cache_dir` — валидная C-строка или null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetCfProxyCacheDir(c_cache_dir: *const c_char) {
    let dir = cstr_to_string(c_cache_dir);
    CFPROXY.write().cache_dir = dir.trim().to_string();
}

/// # Safety
/// `c_user_domain` — валидная C-строка или null (можно списком через , ; пробел).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetCfProxyConfig(
    enabled: c_int,
    _priority: c_int,
    c_user_domain: *const c_char,
) {
    CFPROXY_ENABLED.store(enabled != 0, Ordering::Relaxed);
    let user_domain = cstr_to_string(c_user_domain);
    // В одном поле: свои домены CF-прокси и домены CF-worker
    // (*.workers.dev или с префиксом worker:). UI отдельного поля для
    // воркера не имеет, а SetCfWorkerDomains из приложения не вызывается.
    let (list, workers) = cf_routes::split_user_domains(&user_domain);
    {
        let mut current = CF_WORKER_DOMAINS.write();
        if *current != workers {
            cfproxy::reset_personal_chat_port();
        }
        *current = workers;
    }
    let mut cfg = CFPROXY.write();
    cfg.user_domain = list.join(",");
    if !list.is_empty() {
        cfg.domains = list.clone();
        cfg.active = list[0].clone();
        crate::balancer::BALANCER
            .write()
            .update_domains_list(&cfg.domains);
    }
}

/// Select the saved builtin transport preference before starting the proxy.
#[unsafe(no_mangle)]
pub extern "C" fn SetBuiltinDpiMode(mode: c_int) -> c_int {
    let guard = state_cell().lock();
    if guard.is_some() || !(0..=3).contains(&mode) { return 0; }
    BUILTIN_DPI_PREFERENCE.store(mode, Ordering::Relaxed);
    1
}

/// Set upstream routing while stopped. 0=off, 1=media, 2=all relay sessions.
/// Returns 1 on success, 0 for invalid input and -1 while running.
/// Safety: addr is a valid NUL-terminated string or null. Do not log it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetUpstreamSocks5(addr: *const c_char, mode: c_int) -> c_int {
    let guard = state_cell().lock();
    if guard.is_some() { return -1; }
    let next = if mode == 0 {
        None
    } else {
        let Some(cfg) = UpstreamSocks5::parse(&cstr_to_string(addr), mode) else { return 0; };
        Some(cfg)
    };
    *UPSTREAM_SOCKS5.write() = next;
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn SetTelegramMediaTrial(enabled: c_int) {
    TELEGRAM_MEDIA_TRIAL.store(enabled != 0, Ordering::Relaxed);
}

/// Experimental media CF fallback. Must be configured before StartProxy.
#[unsafe(no_mangle)]
pub extern "C" fn SetCfMediaEnabled(enabled: c_int) {
    CF_MEDIA.store(enabled != 0, Ordering::Relaxed);
    media_cf::MEDIA_CF_GATE.reset();
}

/// # Safety
/// `c_domains` — валидная C-строка или null (--cfproxy-worker-domain, repeatable).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetCfWorkerDomains(c_domains: *const c_char) {
    let raw = cstr_to_string(c_domains);
    let workers = coerce_domain_list_str(&raw);
    let mut current = CF_WORKER_DOMAINS.write();
    if *current != workers {
        cfproxy::reset_personal_chat_port();
    }
    *current = workers;
}

/// # Safety
/// `c_domain` — валидная C-строка или null (--fake-tls-domain, ee-secret).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetFakeTlsDomain(c_domain: *const c_char) {
    let d = cstr_to_string(c_domain);
    *FAKE_TLS_DOMAIN.write() = d.trim().to_string();
}

#[unsafe(no_mangle)]
pub extern "C" fn SetDisableSecure(v: c_int) {
    // --no-secure: порт 80 для CF proxy/worker.
    DISABLE_SECURE.store(v != 0, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn SetForceTestDc(v: c_int) {
    // --force-test-dc: весь трафик на тестовые DC.
    FORCE_TEST_DC.store(v != 0, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn SetProxyProtocol(v: c_int) {
    // --proxy-protocol: принимать PROXY protocol v1.
    PROXY_PROTOCOL.store(v != 0, Ordering::Relaxed);
}

/// # Safety
/// `c_secret` — валидная C-строка или null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SetSecret(c_secret: *const c_char) {
    let s = cstr_to_string(c_secret);
    if s.len() != 32 {
        return;
    }
    if hex::decode(&s).is_err() {
        return;
    }
    *PROXY_SECRET.write() = s;
}

#[unsafe(no_mangle)]
pub extern "C" fn GetStats() -> *mut c_char {
    let s = format!("{} {} media_report={}", STATS.summary(), media_metrics::snapshot(), transfer_report::snapshot());
    CString::new(s).unwrap_or_default().into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn GetSecretWithPrefix() -> *mut c_char {
    // ee-secret при включённом FakeTLS: ee{secret}{domain_hex} — как в оригинале.
    let sec = PROXY_SECRET.read().clone();
    let ftls = FAKE_TLS_DOMAIN.read().clone();
    let full = if ftls.is_empty() {
        format!("dd{}", sec)
    } else {
        format!("ee{}{}", sec, ftls.as_bytes().iter().map(|b| format!("{:02x}", b)).collect::<String>())
    };
    CString::new(full).unwrap_or_default().into_raw()
}

/// # Safety
/// `p` должен быть указателем, ранее возвращённым из этой библиотеки.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FreeString(p: *mut c_char) {
    if p.is_null() {
        return;
    }
    unsafe {
        let _ = CString::from_raw(p);
    }
}

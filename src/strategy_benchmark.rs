//! On-demand WebSocket reachability benchmark. HTTP 101 confirms only
//! the upgrade, not Telegram MTProto authentication or media delivery.
//! Independent options: never mutate global network flags during probes.
use crate::config::*;
use crate::proxy::{resolve_configured_target, resolve_fallback_target, ws_domains};
use crate::ws::{ws_connect_builtin_any, ws_connect_explicit, RawWebSocket, WsError};
use crate::{linfo, lwarn};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const DIAL_TIMEOUT: Duration = MOBILE_DIAL_TIMEOUT;
const PROBE_CONCURRENCY: usize = 2;

#[derive(Clone, Debug)]
struct Candidate {
    id: &'static str,
    name: &'static str,
    host: String,
    dial_ip: String,
    secure: bool,
    dpi_split: bool,
    sni: Option<&'static str>,
    cf: bool,
    path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct StrategyResult {
    pub id: &'static str,
    pub name: &'static str,
    pub ok: bool,
    pub handshake: bool,
    pub latency_ms: u64,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Serialize)]
pub struct BenchmarkReport {
    pub schema: &'static str,
    pub scope: &'static str,
    pub recommended_id: String,
    pub applied_id: String,
    pub full_media_download_verified: bool,
    pub automatically_applied: bool,
    pub results: Vec<StrategyResult>,
}

fn cf_domain() -> Option<String> {
    let preferred = crate::balancer::BALANCER.read().get_domains_for_dc(2).into_iter().next();
    let conf = CFPROXY.read();
    let (users, _) = crate::cf_routes::split_user_domains(&conf.user_domain);
    preferred.filter(|domain| conf.domains.contains(domain))
        .or_else(|| users.into_iter().next())
        .or_else(|| (!conf.active.is_empty()).then(|| conf.active.clone()))
        .or_else(|| conf.domains.first().cloned())
}

fn candidates() -> Vec<Candidate> {
    let ip = resolve_configured_target(2, false)
        .unwrap_or_else(|| resolve_fallback_target(2, false, false));
    let host = ws_domains(2, false).into_iter().next().unwrap_or_default();
    let worker = crate::cfproxy::personal_worker_probe_host();
    let cf = worker.clone().or_else(|| cf_domain().map(|domain| format!("kws2.{}", domain))).unwrap_or_default();
    let cf_path = if worker.is_some() {
        let dst = resolve_fallback_target(2, false, false);
        crate::proxy::worker_ws_path(2, false, &dst).unwrap_or_default()
    } else { WS_PATH.to_string() };
    let make_direct = |id, name, secure, dpi_split, sni| Candidate {
        id, name, host: host.clone(), dial_ip: ip.clone(),
        secure, dpi_split, sni, cf: false, path: WS_PATH.into()
    };
    vec![
        make_direct("direct_wss_443", "Direct WSS 443", true, false, None),
        make_direct("direct_wss_split", "Direct WSS TLS split", true, true, None),
        make_direct("direct_ws_80", "Direct WS 80", false, true, None),
        make_direct("fronting_443", "SNI fronting 443", true, false, Some(FRONTING_SNI)),
        make_direct("direct_dpi_multisplit", "Direct Multi-Split 443/80", true, true, None),
        make_direct("direct_dpi_oob", "Direct Multi-Split + OOB 443/80", true, true, None),
        Candidate {
            id: "cf_tls_split", name: "Cloudflare TLS 443",
            host: cf.clone(), dial_ip: cf.clone(), secure: true,
            dpi_split: true, sni: None, cf: true, path: cf_path.clone()
        },
        Candidate {
            id: "cf_plain_80", name: "Cloudflare HTTP 80",
            host: cf.clone(), dial_ip: cf, secure: false,
            dpi_split: true, sni: None, cf: true, path: cf_path.clone()
        },
    ]
}

async fn dial_once(c: &Candidate, ip: &str) -> Result<RawWebSocket, WsError> {
    let builtin = match c.id {
        "direct_dpi_multisplit" => 2,
        "direct_dpi_oob" => 3,
        _ => 0,
    };
    if builtin != 0 {
        return ws_connect_builtin_any(ip, &c.host, &c.path, DIAL_TIMEOUT, builtin).await;
    }
    match tokio::time::timeout(
        DIAL_TIMEOUT,
        ws_connect_explicit(
            ip, &c.host, &c.path, DIAL_TIMEOUT, c.sni,
            c.secure, c.dpi_split
        )
    ).await {
        Ok(result) => result,
        Err(_) => Err(WsError::Timeout),
    }
}

async fn probe(c: Candidate) -> StrategyResult {
    let began = Instant::now();
    if c.host.is_empty() || c.dial_ip.is_empty() {
        return StrategyResult {
            id: c.id, name: c.name, ok: false, handshake: false,
            latency_ms: 0, status: "unconfigured",
            detail: "No destination available".into(),
        };
    }
    let socket = match dial_once(&c, &c.dial_ip).await {
        Ok(ws) => Ok(ws),
        Err(first_err) if c.cf && first_err.handshake().is_none() => {
            // When system DNS is filtered, retry through DoH. No global
            // resolver or transport configuration is modified by this test.
            match crate::cfproxy::resolve_doh(&c.host).await {
                Some(ip) if ip != c.dial_ip =>
                    dial_once(&c, &ip).await,
                _ => Err(first_err),
            }
        },
        Err(err) => Err(err),
    };
    match socket {
        Err(err) => StrategyResult {
            id: c.id, name: c.name, ok: false, handshake: false,
            latency_ms: began.elapsed().as_millis() as u64,
            status: "failed", detail: err.compact(),
        },
        Ok(ws) => {
            // Some Telegram relay endpoints wait for MTProto initialization
            // and never answer an unsolicited PING. Do not mark a 101 as failed.
            let latency_ms = began.elapsed().as_millis() as u64;
            let _ = tokio::time::timeout(Duration::from_millis(250), ws.close()).await;
            StrategyResult {
                id: c.id, name: c.name, ok: true, handshake: true,
                latency_ms, status: "handshake_only",
                detail: "HTTP 101; MTProto and media not verified".into(),
            }
        }
    }
}

fn best_id(results: &[StrategyResult]) -> String {
    results.iter().filter(|r| r.ok)
        .min_by_key(|r| r.latency_ms)
        .map(|r| r.id.to_string())
        .unwrap_or_default()
}

pub async fn benchmark() -> String {
    let lanes = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for (index, c) in candidates().into_iter().enumerate() {
        let lanes = lanes.clone();
        tasks.spawn(async move {
            let _slot = lanes.acquire_owned().await.expect("benchmark semaphore");
            (index, probe(c).await)
        });
    }
    let mut complete = Vec::new();
    while let Some(join) = tasks.join_next().await {
        if let Ok(result) = join { complete.push(result); }
    }
    complete.sort_by_key(|(index, _)| *index);
    let mut results: Vec<StrategyResult> =
        complete.into_iter().map(|(_, result)| result).collect();
    let recommended_id = best_id(&results);
    // Keep successful routes at the top without claiming media is verified.
    results.sort_by(|a, b| b.ok.cmp(&a.ok)
        .then_with(|| a.latency_ms.cmp(&b.latency_ms)));
    linfo!("ARCH STRATEGY event=benchmark_complete handshake_ok={} total={} recommended={}",
        results.iter().filter(|r| r.ok).count(), results.len(),
        if recommended_id.is_empty() { "none" } else { &recommended_id });
    serde_json::to_string(&BenchmarkReport {
        schema: "tgwsproxy.strategy_benchmark.v1",
        scope: "websocket_handshake_only",
        recommended_id,
        applied_id: ACTIVE_STRATEGY_ID.read().clone(),
        full_media_download_verified: false,
        automatically_applied: false,
        results,
    }).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Profile {
    direct_mode: i32,
    cf_enabled: bool,
    cf_secure: bool,
    cf_split: bool,
    force_cf: bool,
    direct_only: bool,
}

fn profile(id: &str) -> Option<Profile> {
    let direct = |direct_mode| Profile {
        direct_mode, cf_enabled: false, cf_secure: true,
        cf_split: false, force_cf: false, direct_only: true
    };
    let cf = |cf_secure| Profile {
        direct_mode: 0, cf_enabled: true, cf_secure,
        cf_split: true, force_cf: true, direct_only: false
    };
    match id {
        "direct_wss_443" => Some(direct(0)),
        "direct_wss_split" => Some(direct(1)),
        "direct_ws_80" => Some(direct(2)),
        "fronting_443" => Some(direct(3)),
        "direct_dpi_multisplit" => Some(direct(4)),
        "direct_dpi_oob" => Some(direct(5)),
        "cf_tls_split" => Some(cf(true)),
        "cf_plain_80" => Some(cf(false)),
        _ => None,
    }
}

/// Apply only a valid, user-selected profile. Never auto-apply a benchmark
/// winner or a failed fallback. This only influences future connections.
pub fn apply_strategy(id: &str) -> bool {
    let Some(p) = profile(id) else { return false; };
    if p.cf_enabled && !personal_worker_configured() && cf_domain().is_none() {
        lwarn!("ARCH STRATEGY event=apply_rejected reason=cf_not_configured");
        return false;
    }
    reset_mobile_auto();
    DIRECT_STRATEGY_MODE.store(p.direct_mode, Ordering::Relaxed);
    CFPROXY_ENABLED.store(p.cf_enabled, Ordering::Relaxed);
    DISABLE_SECURE.store(!p.cf_secure, Ordering::Relaxed);
    CF_DPI_SPLIT.store(p.cf_split, Ordering::Relaxed);
    CF_AUTO_MODE.store(false, Ordering::Relaxed);
    FORCE_CF_REGULAR.store(p.force_cf, Ordering::Relaxed);
    MANUAL_DIRECT_SELECTED.store(p.direct_only, Ordering::Relaxed);
    *ACTIVE_STRATEGY_ID.write() = id.to_string();

    WS_BLACKLIST.write().clear();
    IP_FAIL_UNTIL.write().clear();
    DC_FAIL_UNTIL.write().clear();
    crate::cfproxy::clear_cfproxy_429_cooldowns();
    crate::cf_routes::reset();
    linfo!("ARCH STRATEGY event=manual_apply id={} direct_mode={} force_cf={}",
        id, p.direct_mode, p.force_cf);
    true
}

static MOBILE_BASELINE: once_cell::sync::Lazy<parking_lot::Mutex<Option<(bool, bool)>>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(None));

pub fn mobile_auto_available() -> bool {
    if BUILTIN_DPI_PREFERENCE.load(Ordering::Relaxed) != 0 { return false; }
    let current = ACTIVE_STRATEGY_ID.read();
    current.as_str() == "automatic" || current.starts_with("auto:")
}

pub fn reset_mobile_auto() {
    if let Some((disable_secure, cf_split)) = MOBILE_BASELINE.lock().take() {
        DISABLE_SECURE.store(disable_secure, Ordering::Relaxed);
        CF_DPI_SPLIT.store(cf_split, Ordering::Relaxed);
        DIRECT_STRATEGY_MODE.store(0, Ordering::Relaxed);
        FORCE_CF_REGULAR.store(false, Ordering::Relaxed);
        MANUAL_DIRECT_SELECTED.store(false, Ordering::Relaxed);
        CF_AUTO_MODE.store(true, Ordering::Relaxed);
        *ACTIVE_STRATEGY_ID.write() = "automatic".into();
    }
}

pub fn mobile_candidate(report: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_str(report).ok()?;
    let current = ACTIVE_STRATEGY_ID.read().clone();
    let current = current.strip_prefix("auto:").unwrap_or("direct_wss_443");
    let personal = personal_worker_configured();
    let cf_enabled = personal || CFPROXY_ENABLED.load(Ordering::Relaxed);
    json.get("results")?.as_array()?.iter().filter_map(|row| {
        if row.get("ok")?.as_bool()? != true { return None; }
        let id = row.get("id")?.as_str()?;
        let p = profile(id)?;
        if p.force_cf && !cf_enabled { return None; }
        Some((row.get("latency_ms")?.as_u64()?, id))
    }).min_by_key(|(latency, _)| *latency)
        .and_then(|(_, id)| (id != current).then(|| id.to_owned()))
}

pub fn apply_mobile_strategy(id: &str) -> bool {
    let Some(p) = profile(id) else { return false; };
    if !MOBILE_NETWORK.load(Ordering::Relaxed) || !mobile_auto_available() {
        return false;
    }
    if p.force_cf && !personal_worker_configured() && (!CFPROXY_ENABLED.load(Ordering::Relaxed) || cf_domain().is_none()) {
        return false;
    }
    let baseline = *MOBILE_BASELINE.lock().get_or_insert_with(|| (
        DISABLE_SECURE.load(Ordering::Relaxed),
        CF_DPI_SPLIT.load(Ordering::Relaxed)
    ));
    DIRECT_STRATEGY_MODE.store(p.direct_mode, Ordering::Relaxed);
    DISABLE_SECURE.store(if p.force_cf { !p.cf_secure } else { baseline.0 }, Ordering::Relaxed);
    CF_DPI_SPLIT.store(if p.force_cf { p.cf_split } else { baseline.1 }, Ordering::Relaxed);
    FORCE_CF_REGULAR.store(p.force_cf, Ordering::Relaxed);
    // Keep configured fallbacks enabled; never enable CF against user settings.
    CF_AUTO_MODE.store(true, Ordering::Relaxed);
    MANUAL_DIRECT_SELECTED.store(false, Ordering::Relaxed);
    *ACTIVE_STRATEGY_ID.write() = format!("auto:{}", id);
    WS_BLACKLIST.write().clear();
    IP_FAIL_UNTIL.write().clear();
    DC_FAIL_UNTIL.write().clear();
    crate::cfproxy::clear_cfproxy_429_cooldowns();
    crate::cf_routes::reset();
    linfo!("ARCH STRATEGY event=mobile_auto_apply id={} scope=websocket_handshake_only", id);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn benchmark_lists_exactly_eight_distinct_real_modes() {
        let modes = candidates();
        assert_eq!(modes.len(), 8);
        let ids: std::collections::HashSet<&str> =
            modes.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), 8);
        assert!(modes.iter().any(|c| c.id == "direct_ws_80" && !c.secure));
        assert!(modes.iter().any(|c| c.id == "direct_wss_split" && c.dpi_split));
        assert!(modes.iter().any(|c| c.id == "cf_tls_split" && c.cf));
    }

    #[test]
    fn lowest_successful_latency_wins_without_transport_bias() {
        let row = |id, ok, latency_ms| StrategyResult {
            id, name: "test", ok, handshake: ok, latency_ms,
            status: "test", detail: String::new(),
        };
        let results = vec![row("cf_tls_split", true, 140),
            row("cf_plain_80", true, 75), row("direct_dpi_multisplit", true, 90),
            row("direct_wss_443", false, 1)];
        assert_eq!(best_id(&results), "cf_plain_80");
    }

    #[test]
    fn no_response_does_not_invent_a_winner() {
        let results = vec![StrategyResult {
            id: "direct_wss_443", name: "Direct",
            ok: false, handshake: false, latency_ms: 12,
            status: "failed", detail: "".into()
        }];
        assert!(best_id(&results).is_empty());
    }

    #[test]
    fn profile_selection_is_explicit_and_unknown_ids_rejected() {
        assert_eq!(profile("direct_ws_80").unwrap().direct_mode, 2);
        assert!(profile("cf_tls_split").unwrap().force_cf);
        assert!(!profile("direct_wss_split").unwrap().cf_enabled);
        assert!(profile("nonsense").is_none());
    }
}

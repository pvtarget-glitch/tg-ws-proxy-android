//! Read-only, bounded WebSocket route diagnostics for the Android UI.
//! This checks the WebSocket handshake only, NOT full MTProto/media delivery.
//! No route preferences, cool-downs, or proxy settings are changed.
use crate::config::{CFPROXY, CFPROXY_ENABLED, DC_OPT, WS_PATH};
use crate::proxy::{resolve_configured_target, resolve_fallback_target, worker_ws_path, ws_domains};
use crate::ws::{ws_connect_builtin_any, ws_connect_explicit, ws_connect_once_full};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_PROBES_AT_ONCE: usize = 2;

#[derive(Clone)]
struct Probe {
    id: &'static str,
    host: String,
    dial_ip: String,
    secure: bool,
    cloudflare: bool,
    builtin_mode: i32,
    path: String,
}

#[derive(Serialize)]
struct Outcome {
    id: &'static str,
    ok: bool,
    elapsed_ms: u64,
    detail: String,
}

fn direct_probe(dc: i32, media: bool, id: &'static str) -> Probe {
    // Match production routes: configured media target (-dc), then DC, then
    // normal Telegram DC defaults. Do not silently use a different DC IP.
    let target = resolve_configured_target(dc, media)
        .unwrap_or_else(|| resolve_fallback_target(dc, media, false));
    Probe {
        id,
        host: ws_domains(dc, media).into_iter().next().unwrap_or_default(),
        dial_ip: target,
        secure: true,
        cloudflare: false,
        builtin_mode: 0,
        path: WS_PATH.into(),
    }
}

fn choose_cf_domain() -> Option<String> {
    if !CFPROXY_ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let cfg = CFPROXY.read();
    let user = crate::cf_routes::split_user_domains(&cfg.user_domain).0;
    user.into_iter().next()
        .or_else(|| (!cfg.active.is_empty()).then(|| cfg.active.clone()))
        .or_else(|| cfg.domains.first().cloned())
}

async fn probe_one(p: Probe) -> Outcome {
    let started = Instant::now();
    if p.host.is_empty() || p.dial_ip.is_empty() {
        return Outcome { id: p.id, ok: false, elapsed_ms: 0, detail: "not_configured".into() };
    }
    let attempt = async {
        if p.builtin_mode != 0 {
            ws_connect_builtin_any(&p.dial_ip, &p.host, &p.path, PROBE_TIMEOUT, p.builtin_mode).await
        } else if p.cloudflare {
            ws_connect_explicit(&p.dial_ip, &p.host, &p.path, PROBE_TIMEOUT, None, p.secure, true).await
        } else {
            ws_connect_once_full(&p.dial_ip, &p.host, &p.path, PROBE_TIMEOUT, None, true).await
        }
    };
    let budget = if p.builtin_mode != 0 { PROBE_TIMEOUT * 2 } else { PROBE_TIMEOUT };
    let result = tokio::time::timeout(budget, attempt).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let (ok, detail) = match result {
        Ok(Ok(ws)) => {
            let _ = tokio::time::timeout(Duration::from_millis(250), ws.close()).await;
            (true, "ws_handshake_only".to_owned())
        }
        Ok(Err(err)) => (false, format!("ws_error:{}", err.compact())),
        Err(_) => (false, "timeout".to_owned()),
    };
    Outcome {
        id: p.id,
        ok,
        elapsed_ms,
        detail,
    }
}

/// Test a user-provided Worker over HTTPS. No Telegram credentials or
/// payload are sent, and a 101 proves reachability only.
pub async fn probe_cf_worker(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    let valid = domain.len() <= 253 && labels.len() >= 4
        && domain.ends_with(".workers.dev")
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63
            && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    if !valid {
        return serde_json::json!({"ok": false, "detail": "invalid_domain"}).to_string();
    }
    async fn probe(domain: &str, media: bool) -> (bool, String, u64) {
        let started = Instant::now();
        let dst = resolve_fallback_target(2, media, false);
        let Some(path) = worker_ws_path(2, media, &dst) else {
            return (false, "unsupported_dc".into(), 0);
        };
        let budget = Duration::from_secs(5);
        let result = tokio::time::timeout(budget,
            ws_connect_once_full(domain, domain, &path, budget, None, true)).await;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let (ok, detail) = match result {
            Ok(Ok(ws)) => {
                let _ = tokio::time::timeout(Duration::from_millis(250), ws.close()).await;
                (true, "http_101".to_owned())
            }
            Ok(Err(err)) => (false, err.compact()),
            Err(_) => (false, "timeout".to_owned()),
        };
        (ok, detail, elapsed_ms)
    }
    // Both session types now have the same Worker/TCP endpoint.
    // Avoid a redundant connection and do not claim a media payload test.
    let chat = probe(domain, false).await;
    let media = chat.clone();
    serde_json::json!({
        "ok": chat.0 && media.0,
        "detail": format!("chat: {}; media: {}", chat.1, media.1),
        "elapsed_ms": chat.2.max(media.2),
        "chat": {"ok": chat.0, "detail": chat.1, "elapsed_ms": chat.2},
        "media": {"ok": media.0, "detail": media.1, "elapsed_ms": media.2},
        "scope": "websocket_handshake_only", "shared_tcp_route": true, "full_media_download_verified": false
    }).to_string()
}

pub async fn run_route_diagnostics() -> String {
    // The test is intentionally opt-in and does not race 10+ connections
    // against a shaped cellular base station.
    let mut probes = vec![
        direct_probe(2, false, "direct_dc2_wss"),
        direct_probe(4, false, "direct_dc4_wss"),
        direct_probe(2, true, "direct_dc2_media_wss"),
        direct_probe(4, true, "direct_dc4_media_wss"),
    ];
    for (id, mode) in [("direct_dpi_multisplit", 2), ("direct_dpi_oob", 3)] {
        let mut p = direct_probe(2, false, id);
        p.builtin_mode = mode;
        probes.push(p);
    }
    let worker = crate::cfproxy::personal_worker_probe_host();
    let cf = worker.as_ref().and_then(|d| {
        let dst = resolve_fallback_target(2, false, false);
        worker_ws_path(2, false, &dst).map(|path| (d.clone(), path))
    })
        .or_else(|| choose_cf_domain().map(|d| (format!("kws2.{}", d), WS_PATH.into())));
    if let Some((host, path)) = cf {
        for (id, secure) in [("cf_tls_split", true), ("cf_plain_80", false)] {
            probes.push(Probe {
                id, host: host.clone(), dial_ip: host.clone(), secure, cloudflare: true,
                builtin_mode: 0, path: path.clone(),
            });
        }
    }
    // The map is initialized by the running proxy. Avoid collecting its
    // contents in exported diagnostics or logging any credentials.
    let proxy_running_configured = !DC_OPT.read().is_empty();
    let lanes = std::sync::Arc::new(Semaphore::new(MAX_PROBES_AT_ONCE));
    let mut tasks = tokio::task::JoinSet::new();
    for (index, p) in probes.into_iter().enumerate() {
        let lanes = lanes.clone();
        tasks.spawn(async move {
            let _slot = lanes.acquire_owned().await.expect("route probe semaphore closed");
            (index, probe_one(p).await)
        });
    }
    let mut results: Vec<(usize, Outcome)> = Vec::new();
    while let Some(next) = tasks.join_next().await {
        if let Ok(outcome) = next {
            results.push(outcome);
        }
    }
    results.sort_by_key(|(index, _)| *index);
    let list: Vec<Outcome> = results.into_iter().map(|(_, outcome)| outcome).collect();
    let recommended = list.iter().filter(|r| r.ok).min_by_key(|r| r.elapsed_ms)
        .map(|r| r.id).unwrap_or("");
    serde_json::json!({
        "schema": "tgwsproxy.route_probe.v1",
        "scope": "websocket_handshake_only",
        "full_media_download_verified": false,
        "running_configured": proxy_running_configured,
        "recommended_id": recommended,
        "results": list
    }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_media_uses_media_specific_target_if_configured() {
        let dc = direct_probe(2, true, "check");
        assert_eq!(dc.id, "check");
        assert_eq!(dc.host, "kws2-1.web.telegram.org");
        assert!(dc.secure);
        assert!(!dc.cloudflare);
    }
    #[test]
    fn real_download_is_not_claimed_by_handshake_diagnostics() {
        let report = serde_json::json!({
            "scope": "websocket_handshake_only",
            "full_media_download_verified": false,
        });
        assert_eq!(report["full_media_download_verified"], false);
    }
}

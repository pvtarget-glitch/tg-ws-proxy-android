//! Experimental packet-oriented HTTP media transport. Inspired by the
//! Flowseal cf_h2 transport design, with a shared HTTP client.
//! Public endpoints negotiate HTTP/1.1 or HTTP/2 on the selected port.
//! Only retry connection establishment failures, never ambiguous POST timeouts.
//! The Worker-to-Telegram fetch remains a separate upstream hop.
//! Public CF selects an endpoint without a network preflight; the unused
//! legacy Worker HTTP path retains its own diagnostic HEAD contract.
use crate::config::{DC_OVERRIDES, PROTO_TAG_ABRIDGED, PROTO_TAG_SECURE, STATS};
use crate::crypto::TrackedStream;
use crate::{ldebug, linfo};
use once_cell::sync::Lazy;
use std::io;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore, OwnedSemaphorePermit};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const MAX_PACKET: usize = 4 * 1024 * 1024;
const MAX_PENDING: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const PUBLIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PUBLIC_CONNECT_RETRIES: usize = 2;
static REQUEST_LANES: Lazy<Arc<Semaphore>> = Lazy::new(|| Arc::new(Semaphore::new(12)));
static CLIENT: Lazy<Option<reqwest::Client>> = Lazy::new(|| {
    crate::tls::http_client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(REQUEST_TIMEOUT)
        .pool_max_idle_per_host(1)
        .build().ok()
});

fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid MTProto frame") }

fn endpoint(domain: &str, dc: i32, secure: bool) -> Option<reqwest::Url> {
    let dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
    if !(1..=5).contains(&dc) || domain.is_empty() || domain.len() > 253
        || !domain.split('.').all(|l| !l.is_empty() && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
        return None;
    }
    let scheme = if secure { "https" } else { "http" };
    let url = reqwest::Url::parse(&format!("{scheme}://{domain}/apiw1?dc={dc}&media=1")).ok()?;
    (url.host_str() == Some(domain)).then_some(url)
}

fn public_endpoint(domain: &str, dc: i32, secure: bool) -> Option<reqwest::Url> {
    if !crate::config::DC_DEFAULT_IPS.contains_key(&dc)
        || domain.is_empty() || domain.len() > 245
        || !domain.split('.').all(|l| !l.is_empty() && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
        return None;
    }
    let host = format!("kws{dc}.{domain}");
    let scheme = if secure { "https" } else { "http" };
    let url = reqwest::Url::parse(&format!("{scheme}://{host}/api")).ok()?;
    (url.host_str() == Some(host.as_str())).then_some(url)
}

// Retain TLS-only behavior for the separate, legacy Worker HTTP path.
fn preferred_ports() -> [bool; 1] { [true] }

fn public_ports(disable_secure: bool, auto: bool) -> Vec<bool> {
    if disable_secure { vec![false, true] }
    else if auto { vec![true, false] }
    else { vec![true] }
}

fn accepts_preflight(status: u16) -> bool {
    (200..300).contains(&status) || matches!(status, 405 | 501)
}

fn transport_error_body(status: u16) -> Option<Vec<u8>> {
    matches!(status, 403 | 404 | 429 | 444)
        .then(|| (-(i32::from(status))).to_le_bytes().to_vec())
}

fn mark_429(domain: &str, response: &reqwest::Response) {
    let mut headers = std::collections::HashMap::new();
    if let Some(retry) = response.headers().get("retry-after").and_then(|v| v.to_str().ok()) {
        headers.insert("retry-after".to_string(), retry.to_string());
    }
    let err = crate::ws::WsError::Handshake(crate::ws::WsHandshakeError {
        status_code: 429, status_line: "HTTP 429".into(), headers, location: String::new(),
    });
    crate::cfproxy::mark_cfproxy_429_cooldown(domain, &err);
}

async fn probe_url(client: &reqwest::Client, domain: &str, url: &reqwest::Url, worker: bool)
    -> Result<(), String> {
    let response = client.head(url.clone()).timeout(Duration::from_secs(5))
        .send().await.map_err(|e| if e.is_timeout() { "head_timeout" } else { "head_connect" }.to_string())?;
    let status = response.status().as_u16();
    if status == 429 { mark_429(domain, &response); }
    if !worker {
        return if accepts_preflight(status) { Ok(()) } else { Err(format!("head_status_{status}_source_cf")) };
    }
    let marker = response.headers().get("x-worker-media-transport")
        .and_then(|v| v.to_str().ok());
    let source = response.headers().get("x-worker-result-source")
        .and_then(|v| v.to_str().ok());
    let upstream = response.headers().get("x-worker-upstream-status")
        .and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u16>().ok());
    if marker != Some("http-post-v4") || source != Some("telegram") || upstream != Some(status) {
        return Err(format!("head_unverified_status_{status}"));
    }
    if !accepts_preflight(status) { return Err(format!("head_status_{status}_source_telegram")); }
    Ok(())
}

async fn select_url(client: &reqwest::Client, domain: &str, dc: i32)
    -> Result<reqwest::Url, String> {
    let mut last = "invalid_endpoint".to_string();
    for secure in preferred_ports() {
        if crate::cfproxy::cfproxy_429_cooldown_remaining(domain) > Duration::ZERO {
            return Err("http_429_cooldown".into());
        }
        let Some(url) = endpoint(domain, dc, secure) else { continue; };
        match probe_url(client, domain, &url, true).await {
            Ok(()) => return Ok(url),
            Err(e) => {
                ldebug!("ARCH HTTP_MEDIA event=probe_failed dc={} port={} reason={}", dc,
                    if secure { 443 } else { 80 }, e);
                last = e;
            }
        }
    }
    Err(last)
}

/// HEAD checks the actual upstream HTTP status, not media delivery.
pub async fn probe(domain: &str, dc: i32) -> (bool, String, u64) {
    let started = std::time::Instant::now();
    let result = match CLIENT.as_ref() {
        Some(client) => select_url(client, domain, dc).await,
        None => Err("client_unavailable".into()),
    };
    let ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(url) => (true, format!("upstream_head_accepted_port_{}", url.port_or_known_default().unwrap_or(0)), ms),
        Err(s) => (false, s, ms),
    }
}

pub(crate) struct PreparedMedia {
    client: reqwest::Client,
    domain: String,
    url: reqwest::Url,
}

fn eligible_public_endpoint(domain: &str, dc: i32, secure: bool) -> Option<reqwest::Url> {
    if crate::config::is_personal_worker(domain)
        || crate::cfproxy::cfproxy_429_cooldown_remaining(domain) > Duration::ZERO {
        return None;
    }
    public_endpoint(domain, dc, secure)
}

/// Select locally. The first actual network operation is the POST itself.
/// HTTP 429 remains authoritative; no health claim is made by URL selection.
pub(crate) async fn prepare_public(dc: i32, domains: Vec<String>) -> Result<PreparedMedia, String> {
    let client = CLIENT.as_ref().cloned().ok_or_else(|| "client_unavailable".to_string())?;
    let ports = public_ports(
        crate::config::DISABLE_SECURE.load(Ordering::Relaxed),
        crate::config::CF_AUTO_MODE.load(Ordering::Relaxed),
    );
    for secure in ports {
        for domain in &domains {
            if let Some(url) = eligible_public_endpoint(domain, dc, secure) {
                return Ok(PreparedMedia { client, domain: domain.clone(), url });
            }
        }
    }
    Err("no_public_endpoint".to_string())
}

type MediaRoute = Arc<parking_lot::Mutex<(String, reqwest::Url)>>;

/// Only retry a connection-establishment failure, without any HEAD probe.
/// A TLS connection timeout may try an alternate explicitly permitted port.
/// Other TLS errors (including certificate failures) do not downgrade.
fn next_public_retry(
    dc: i32, current_domain: &str, secure: bool, connect_timeout: bool,
    tried: &mut std::collections::HashSet<(String, bool)>,
) -> Result<(String, reqwest::Url), String> {
    let ports = public_ports(
        crate::config::DISABLE_SECURE.load(Ordering::Relaxed),
        crate::config::CF_AUTO_MODE.load(Ordering::Relaxed),
    );
    if connect_timeout && ports.contains(&!secure)
        && tried.insert((current_domain.to_owned(), !secure)) {
        if let Some(url) = eligible_public_endpoint(current_domain, dc, !secure) {
            return Ok((current_domain.to_owned(), url));
        }
    }
    for domain in crate::cfproxy::ordered_cf_domains(dc, true) {
        if !tried.insert((domain.clone(), secure)) { continue; }
        if let Some(url) = eligible_public_endpoint(&domain, dc, secure) {
            return Ok((domain, url));
        }
    }
    Err("http_connect_retry_unavailable".to_string())
}

pub(crate) async fn bridge_public<R, W>(
    reader: R, writer: W, clt_dec: TrackedStream, clt_enc: TrackedStream,
    proto: u32, dc: i32, prepared: PreparedMedia, cancel: CancellationToken,
) -> Result<(), String>
where R: AsyncReadExt + Unpin + Send + 'static,
      W: AsyncWriteExt + Unpin + Send + 'static {
    bridge_selected(reader, writer, clt_dec, clt_enc, proto, dc, prepared,
        None, PUBLIC_REQUEST_TIMEOUT, "public_cf", cancel).await
}

pub(crate) fn public_relay_failure(reason: &str) -> bool {
    reason.starts_with("http_") || reason.starts_with("upstream_transport_error_")
        || matches!(reason, "unexpected_html" | "response_too_large" |
            "response_length_mismatch" | "response_alignment" | "invalid_response_frame")
}

async fn read_clear<R: AsyncReadExt + Unpin>(
    reader: &mut R, crypto: &mut TrackedStream, count: usize
) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; count];
    reader.read_exact(&mut bytes).await?;
    crypto.xor(&mut bytes);
    Ok(bytes)
}

async fn read_packet<R: AsyncReadExt + Unpin>(
    reader: &mut R, crypto: &mut TrackedStream, proto: u32
) -> io::Result<(Vec<u8>, bool)> {
    let (length, quick) = if proto == PROTO_TAG_ABRIDGED {
        let first = read_clear(reader, crypto, 1).await?[0];
        let words = if first & 127 == 127 {
            let b = read_clear(reader, crypto, 3).await?;
            u32::from_le_bytes([b[0], b[1], b[2], 0])
        } else { u32::from(first & 127) };
        (words as usize * 4, first & 128 != 0)
    } else {
        let b = read_clear(reader, crypto, 4).await?;
        let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        ((n & 0x7fff_ffff) as usize, n & 0x8000_0000 != 0)
    };
    let padding_limit = if proto == PROTO_TAG_SECURE { 256 } else { 0 };
    if length < 24 || length > MAX_PACKET + padding_limit { return Err(invalid()); }
    let mut packet = read_clear(reader, crypto, length).await?;
    if proto == PROTO_TAG_SECURE {
        let unencrypted = packet[..8].iter().all(|b| *b == 0);
        let (actual, max_pad) = if unencrypted {
            let size = u32::from_le_bytes(packet[16..20].try_into().map_err(|_| invalid())?) as usize;
            (20usize.checked_add(size).ok_or_else(invalid)?, 256)
        } else { (24 + (length - 24) / 16 * 16, 15) };
        if actual < 24 || actual > length || length - actual > max_pad { return Err(invalid()); }
        packet.truncate(actual);
    }
    if packet.len() > MAX_PACKET || packet.len() % 4 != 0 { return Err(invalid()); }
    Ok((packet, quick))
}

fn frame_reply(body: &[u8], proto: u32) -> io::Result<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_PACKET || body.len() % 4 != 0 {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    if proto == PROTO_TAG_ABRIDGED {
        let words = (body.len() / 4) as u32;
        if words < 127 { out.push(words as u8); }
        else { out.push(127); out.extend_from_slice(&words.to_le_bytes()[..3]); }
    } else {
        let padding = if proto == PROTO_TAG_SECURE { (rand::random::<u8>() % 4) as usize } else { 0 };
        out.extend_from_slice(&((body.len() + padding) as u32).to_le_bytes());
        out.extend_from_slice(body);
        out.extend((0..padding).map(|_| rand::random::<u8>()));
        return Ok(out);
    }
    out.extend_from_slice(body);
    Ok(out)
}

async fn post(client: reqwest::Client, route: MediaRoute, dc: i32,
    body: Vec<u8>, request_timeout: Duration) -> Result<Vec<u8>, String> {
    let initial = route.lock().clone();
    let (mut domain, mut url) = initial.clone();
    let public = url.path() == "/api";
    let max_retries = if public { PUBLIC_CONNECT_RETRIES } else { 1 };
    let mut tried = std::collections::HashSet::from([(domain.clone(), url.scheme() == "https")]);
    // One deadline includes connection-only retries and reading the response.
    // Never replay a possibly accepted POST.
    let deadline = tokio::time::Instant::now() + request_timeout;
    let mut attempt = 0;
    let mut response = loop {
        if crate::cfproxy::cfproxy_429_cooldown_remaining(&domain) > Duration::ZERO {
            return Err("http_429_cooldown".into());
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() { return Err("http_timeout".into()); }
        let request = client.post(url.clone())
            .header("Content-Type", "application/octet-stream")
            .header("Accept-Encoding", "identity")
            .timeout(remaining)
            .body(body.clone());
        match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => break response,
            Ok(Err(e)) if e.is_connect() && attempt < max_retries => {
                // is_connect identifies a connection-establishment failure;
                // a generic timeout/reset after writing is ambiguous.
                if public {
                    let (next_domain, next_url) =
                        next_public_retry(dc, &domain, url.scheme() == "https", e.is_timeout(), &mut tried)?;
                    domain = next_domain;
                    url = next_url;
                }
                attempt += 1;
                ldebug!("ARCH HTTP_MEDIA event=retry_connect dc={} port={} attempt={} max_retries={}",
                    dc, url.port_or_known_default().unwrap_or(0), attempt, max_retries);
            }
            Ok(Err(e)) => return Err(if e.is_timeout() { "http_timeout" } else { "http_connect_or_write" }.into()),
            Err(_) => return Err("http_timeout".into()),
        }
    };
    let version = response.version();
    let status = response.status().as_u16();
    if status == 429 { mark_429(&domain, &response); }
    let source = match response.headers().get("x-worker-result-source").and_then(|v| v.to_str().ok()) {
        Some("telegram") => "telegram",
        Some("worker") => "worker",
        _ if url.path() == "/api" => "cf_proxy",
        _ => "unknown",
    };
    ldebug!("ARCH HTTP_MEDIA event=http_status status={} source={} version={:?}", status, source, version);
    if status != 200 {
        // Match upstream's native transport-error delivery; never treat
        // an HTTP failure as a successful media payload.
        if let Some(body) = transport_error_body(status) { return Ok(body); }
        return Err(format!("http_status_{status}_source_{source}"));
    }
    if response.headers().get("content-type").and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("text/html")) {
        return Err("unexpected_html".into());
    }
    let declared = response.content_length();
    if declared.is_some_and(|n| n > MAX_PACKET as u64) {
        return Err("response_too_large".into());
    }
    let mut out = Vec::new();
    while let Some(chunk) = tokio::time::timeout_at(deadline, response.chunk())
        .await.map_err(|_| "http_timeout".to_string())?
        .map_err(|e| if e.is_timeout() { "http_timeout".to_string() } else { "http_read".to_string() })? {
        if chunk.len() > MAX_PACKET - out.len() { return Err("response_too_large".into()); }
        out.extend_from_slice(&chunk);
    }
    if declared.is_some_and(|n| n != out.len() as u64) {
        return Err("response_length_mismatch".into());
    }
    if out.len() % 4 != 0 { return Err("response_alignment".into()); }
    // Subsequent requests on the same session reuse a successful alternative.
    // A concurrent request from an older route must not overwrite a newer choice.
    if public && !out.is_empty() && !(out.len() == 4 && i32::from_le_bytes(out[..4].try_into().unwrap()) < 0) {
        let mut selected = route.lock();
        if *selected == initial {
            *selected = (domain, url);
        }
    }
    Ok(out)
}

struct Reply {
    result: Result<Vec<u8>, String>,
    _session: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

/// Only called on authenticated production media sessions. The local CTR
/// decoder has already consumed the 64-byte client handshake. HTTP uses the
/// native packet body, not the obfuscated upstream WS initialization.
pub async fn bridge<R, W>(
    mut reader: R, writer: W, mut clt_dec: TrackedStream, clt_enc: TrackedStream,
    proto: u32, dc: i32, domains: Vec<String>, cancel: CancellationToken,
) where R: AsyncReadExt + Unpin + Send + 'static,
        W: AsyncWriteExt + Unpin + Send + 'static {
    // Do not probe a Worker for a local session that never sends a packet.
    // The packet is buffered once and used only on the chosen route.
    let first = tokio::select! {
        _ = cancel.cancelled() => return,
        r = tokio::time::timeout(crate::config::BRIDGE_READ_TIMEOUT,
            read_packet(&mut reader, &mut clt_dec, proto)) => match r {
            Ok(Ok(packet)) => packet,
            _ => return,
        },
    };
    let Some(_media_lane) = crate::media_cf::MEDIA_CF_GATE.acquire_queued(dc, true, &cancel).await else { return; };
    let Some(client) = CLIENT.as_ref().cloned() else { return; };
    let mut selected = None;
    let mut failure = "no_worker".to_string();
    for domain in domains {
        let result = tokio::select! {
            _ = cancel.cancelled() => return,
            r = select_url(&client, &domain, dc) => r,
        };
        match result {
            Ok(url) => { selected = Some((domain, url)); break; }
            Err(e) => failure = e,
        }
    }
    let Some((domain, url)) = selected else {
        ldebug!("ARCH HTTP_MEDIA event=route_unavailable dc={} reason={}", dc, failure);
        return;
    };
    let _ = bridge_selected(reader, writer, clt_dec, clt_enc, proto, dc,
        PreparedMedia { client, domain, url }, Some(first), REQUEST_TIMEOUT, "personal_worker", cancel).await;
}

async fn bridge_selected<R, W>(
    mut reader: R, mut writer: W, mut clt_dec: TrackedStream, mut clt_enc: TrackedStream,
    proto: u32, dc: i32, prepared: PreparedMedia, first: Option<(Vec<u8>, bool)>,
    request_timeout: Duration, route: &'static str, cancel: CancellationToken,
) -> Result<(), String>
where R: AsyncReadExt + Unpin + Send + 'static,
      W: AsyncWriteExt + Unpin + Send + 'static {
    let PreparedMedia { client, domain, url } = prepared;
    linfo!("ARCH HTTP_MEDIA event=start dc={} route={} transport={} port={} version=negotiated max_pending={}", dc,
        route, url.scheme(), url.port_or_known_default().unwrap_or(0), MAX_PENDING);
    STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
    let selected_route = Arc::new(parking_lot::Mutex::new((domain, url)));
    let per_session = Arc::new(Semaphore::new(MAX_PENDING));
    let (tx, mut rx) = mpsc::channel::<Reply>(MAX_PENDING);
    let upload = async move {
        let mut requests = JoinSet::new();
        let mut first = first;
        loop {
            let (body, quick) = match first.take() {
                Some(packet) => packet,
                None => tokio::time::timeout(crate::config::BRIDGE_READ_TIMEOUT,
                    read_packet(&mut reader, &mut clt_dec, proto))
                    .await.map_err(|_| "client_read_timeout".to_string())?
                    .map_err(|e| format!("client_read_{:?}", e.kind()))?,
            };
            let session = per_session.clone().acquire_owned().await.map_err(|_| "session_closed".to_string())?;
            let global = REQUEST_LANES.clone().acquire_owned().await.map_err(|_| "global_closed".to_string())?;
            let size = body.len();
            STATS.bytes_up.fetch_add(size as i64, Ordering::Relaxed);
            let tx = tx.clone();
            let client = client.clone();
            let selected_route = selected_route.clone();
            requests.spawn(async move {
                let started = std::time::Instant::now();
                let result = post(client, selected_route, dc, body, request_timeout).await;
                linfo!("ARCH HTTP_MEDIA event=response dc={} up={} down={} quick={} elapsed_ms={} status={}",
                    dc, size, result.as_ref().map(|b| b.len()).unwrap_or(0), quick,
                    started.elapsed().as_millis(), match result.as_ref() {
                        Ok(b) if b.len() == 4 && i32::from_le_bytes(b[..4].try_into().unwrap()) < 0 => "transport_error",
                        Ok(_) => "ok",
                        Err(_) => "error",
                    });
                let _ = tx.send(Reply { result, _session: session, _global: global }).await;
            });
            while requests.try_join_next().is_some() {}
        }
        #[allow(unreachable_code)]
        Ok::<(), String>(())
    };
    let download = async {
        while let Some(reply) = rx.recv().await {
            let body = reply.result.as_ref().map_err(Clone::clone)?;
            if body.is_empty() { continue; }
            let mut framed = frame_reply(body, proto).map_err(|_| "invalid_response_frame".to_string())?;
            clt_enc.xor(&mut framed);
            tokio::time::timeout(Duration::from_secs(10), writer.write_all(&framed))
                .await.map_err(|_| "client_write_timeout".to_string())?
                .map_err(|_| "client_write_failed".to_string())?;
            STATS.bytes_down.fetch_add(body.len() as i64, Ordering::Relaxed);
            if body.len() == 4 && i32::from_le_bytes(body[..4].try_into().unwrap()) < 0 {
                return Err(format!("upstream_transport_error_{}", i32::from_le_bytes(body[..4].try_into().unwrap())));
            }
        }
        Ok::<(), String>(())
    };
    let result = tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        r = upload => r,
        r = download => r,
    };
    linfo!("ARCH HTTP_MEDIA event=end dc={} route={} reason={}", dc, route,
        result.as_ref().err().map(String::as_str).unwrap_or("closed"));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::new_aes_ctr;
    use crate::config::PROTO_TAG_INTERMEDIATE;
    #[test]
    fn media_http_prefers_tls() {
        assert_eq!(preferred_ports(), [true]);
    }

    #[test]
    fn canonical_endpoint_and_ports() {
        let tls = endpoint("test.example.workers.dev", 2, true).unwrap();
        assert_eq!(tls.as_str(), "https://test.example.workers.dev/apiw1?dc=2&media=1");
        assert_eq!(tls.port_or_known_default(), Some(443));
        let plain = endpoint("test.example.workers.dev", 203, false).unwrap();
        assert_eq!(plain.as_str(), "http://test.example.workers.dev/apiw1?dc=2&media=1");
        assert_eq!(plain.port_or_known_default(), Some(80));
        assert!(endpoint("test.example/path", 2, true).is_none());
        assert!(endpoint("test.example", 9, true).is_none());
    }
    #[test]
    fn public_endpoint_uses_selected_port_and_api_without_worker_query() {
        let url = public_endpoint("example.co.uk", 2, true).unwrap();
        assert_eq!(url.as_str(), "https://kws2.example.co.uk/api");
        assert_eq!(url.port_or_known_default(), Some(443));
        let plain = public_endpoint("example.co.uk", 2, false).unwrap();
        assert_eq!(plain.as_str(), "http://kws2.example.co.uk/api");
        assert_eq!(plain.port_or_known_default(), Some(80));
        assert!(public_endpoint("example.co.uk/path", 2, false).is_none());
        assert!(public_endpoint("example.co.uk", 99, true).is_none());
        assert!(public_relay_failure("http_timeout"));
        assert!(public_relay_failure("upstream_transport_error_-404"));
        assert!(!public_relay_failure("client_read_UnexpectedEof"));
    }

    #[test]
    fn public_port_order_respects_plain_selection_and_manual_tls() {
        assert_eq!(public_ports(true, true), vec![false, true]);
        assert_eq!(public_ports(true, false), vec![false, true]);
        assert_eq!(public_ports(false, true), vec![true, false]);
        assert_eq!(public_ports(false, false), vec![true]);
    }

    #[tokio::test]
    async fn public_post_sends_no_preliminary_head() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            let end = loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
                if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            assert!(request.starts_with(b"POST /api HTTP/1.1"));
            while request.len() < end + 24 {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            assert_eq!(&request[end..end + 24], &[7u8; 24]);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 24\r\nConnection: close\r\n\r\n").await.unwrap();
            stream.write_all(&[9u8; 24]).await.unwrap();
        });
        let client = CLIENT.as_ref().unwrap().clone();
        let url = reqwest::Url::parse(&format!("http://{addr}/api")).unwrap();
        let route = Arc::new(parking_lot::Mutex::new(("example.invalid".to_string(), url)));
        let reply = post(client, route, 2, vec![7; 24], Duration::from_secs(3)).await.unwrap();
        assert_eq!(reply, vec![9; 24]);
        server.await.unwrap();
    }

    #[test]
    fn response_prefixes_and_bounds() {
        let body = vec![1; 508];
        let framed = frame_reply(&body, PROTO_TAG_ABRIDGED).unwrap();
        assert_eq!(&framed[..4], &[127,127,0,0]);
        assert_eq!(&framed[4..], &body);
        let secure = frame_reply(&[0;24], PROTO_TAG_SECURE).unwrap();
        let size = u32::from_le_bytes(secure[..4].try_into().unwrap()) as usize;
        assert!((24..=27).contains(&size));
        assert_eq!(size + 4, secure.len());
        assert_eq!(&secure[4..28], &[0;24]);
        assert!(frame_reply(&[1;3], PROTO_TAG_INTERMEDIATE).is_err());
    }
    #[test]
    fn preflight_and_native_transport_error() {
        assert!(accepts_preflight(200));
        assert!(accepts_preflight(405));
        assert!(accepts_preflight(501));
        assert!(!accepts_preflight(404));
        assert!(!accepts_preflight(429));
        let code = transport_error_body(404).unwrap();
        assert_eq!(code, (-404i32).to_le_bytes().to_vec());
        assert_eq!(frame_reply(&code, PROTO_TAG_ABRIDGED).unwrap()[0], 1);
        assert!(transport_error_body(500).is_none());
    }

    #[tokio::test]
    async fn encrypted_padded_packet_is_read_without_transport_padding() {
        let mut body = vec![1; 40];
        body.extend_from_slice(&[7; 5]);
        let mut framed = (body.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&body);
        let key = [5u8;32]; let iv = [8u8;16];
        new_aes_ctr(&key, &iv).xor(&mut framed);
        let mut dec = new_aes_ctr(&key, &iv);
        let mut input = framed.as_slice();
        let (read, quick) = read_packet(&mut input, &mut dec, PROTO_TAG_SECURE).await.unwrap();
        assert_eq!(read, vec![1;40]); assert!(!quick);
    }
}

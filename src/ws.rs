use crate::config::*;
use crate::crypto::xor_mask_in_place;
use crate::{ldebug};
use base64::Engine;
use byteorder::{BigEndian, ByteOrder};
use rand::RngCore;
use std::collections::HashMap;
use crate::connection_manager::{
    AdmissionError, DialPurpose, BACKGROUND_QUEUE_TIMEOUT, CLIENT_QUEUE_TIMEOUT,
    DIRECT_SCHEDULER, MAX_PARALLEL_DIRECT_WS,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// Diagnostic IDs, never logged together with protocol payloads or keys.
static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DIAL_ID: AtomicU64 = AtomicU64::new(1);

fn error_class(err: &WsError) -> String {
    match err {
        WsError::Io(e) => format!("io:{:?}:os={:?}", e.kind(), e.raw_os_error()),
        WsError::Handshake(h) => format!("http:{}", h.status_code),
        WsError::Timeout => "timeout".to_string(),
        WsError::Canceled => "canceled".to_string(),
        WsError::Other(_) => "other".to_string(),
        WsError::RemoteClose { code, reason_len } => format!("remote_close:code={:?}:reason_len={}", code, reason_len),
        WsError::Busy => "direct_dial_busy".to_string(),
    }
}
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_native_tls::{TlsConnector, TlsStream};

// ---------------------------------------------------------------------------
// WS opcodes — proxy/raw_websocket.py
// ---------------------------------------------------------------------------

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const MAX_MESSAGE_LEN: u64 = 16 * 1024 * 1024;
const MAX_FRAME_PAYLOAD: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// TLS config: native TLS with certificate and hostname verification.
// The TLS identity is the actual SNI endpoint, not the later HTTP Host.
// ---------------------------------------------------------------------------

use once_cell::sync::Lazy;

static TLS_CONNECTOR: Lazy<Result<native_tls::TlsConnector, native_tls::Error>> =
    Lazy::new(|| crate::tls::ws_connector_builder().build());

fn ws_tls_connector(dial_addr: &str, port: u16) -> Result<TlsConnector, WsError> {
    // Self-signed loopback fixtures are never trusted in production.
    #[cfg(test)]
    if port != 443 && dial_addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        let mut builder = crate::tls::ws_connector_builder();
        builder.danger_accept_invalid_certs(true);
        builder.danger_accept_invalid_hostnames(true);
        return builder.build().map(TlsConnector::from)
            .map_err(|e| WsError::Other(format!("test TLS connector: {e}")));
    }
    let _ = (dial_addr, port);
    TLS_CONNECTOR.as_ref().map(|connector| TlsConnector::from(connector.clone()))
        .map_err(|e| WsError::Other(format!("TLS connector: {e}")))
}

// ---------------------------------------------------------------------------
// DpiStream: TCP-поток, который режет первый TLS-рекорд (ClientHello) на два
// рекорда посередине SNI и отправляет их отдельными сегментами. Обычный DPI
// разбирает только первый рекорд/сегмент и не видит имя целиком. Для сервера
// это штатная фрагментация TLS (RFC 8446 §5.1), Cloudflare её принимает.
// Включается только для CF-маршрутов; прямые соединения к Telegram не трогаем.
// ---------------------------------------------------------------------------

pub struct BuiltinDpiStream {
    inner: TcpStream,
    split_sni: Option<Vec<u8>>,
    mode: i32,
    first_chunk_sent: bool,
    urgent_pending: bool,
    skip_split_delay: bool,
    queue: std::collections::VecDeque<(Vec<u8>, usize)>,
    inter_chunk_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    pending_write: Option<Vec<u8>>,
}

// Preserve the internal TLS stream type used by the existing WS implementation.
pub type DpiStream = BuiltinDpiStream;

fn multi_split(buf: &[u8], name: &[u8]) -> Vec<Vec<u8>> {
    if buf.len() < 3 { return vec![buf.to_vec()]; }
    let middle = if name.is_empty() { None } else {
        buf.windows(name.len()).position(|w| w == name).map(|pos| pos + name.len()/2)
    }.unwrap_or(buf.len()/2);
    let mut cuts = vec![1, 2, middle.clamp(2, buf.len()-1), buf.len()];
    cuts.sort_unstable();
    cuts.dedup();
    let mut start = 0;
    cuts.into_iter().map(|end| {
        let part = buf[start..end].to_vec();
        start = end;
        part
    }).collect()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_urgent_byte(stream: &TcpStream) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let byte = [0u8];
    // One TCP urgent byte; no raw sockets, root or VPN service.
    // The peer may reject it or handle it inline; failure is a failed route.
    let sent = unsafe {
        libc::send(stream.as_raw_fd(), byte.as_ptr().cast(), byte.len(),
            libc::MSG_OOB | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
    };
    if sent == 1 { Ok(()) }
    else if sent < 0 { Err(std::io::Error::last_os_error()) }
    else { Err(std::io::ErrorKind::WriteZero.into()) }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send_urgent_byte(_stream: &TcpStream) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "TCP urgent mode unsupported on this platform"))
}

impl BuiltinDpiStream {
    pub fn new(inner: TcpStream, split_sni: Option<&str>) -> Self {
        Self::with_mode(inner, split_sni, if split_sni.is_some() { 1 } else { 0 })
    }

    pub fn with_mode(inner: TcpStream, name: Option<&str>, mode: i32) -> Self {
        let _ = inner.set_nodelay(true);
        Self {
            inner,
            split_sni: (mode != 0).then(|| name.unwrap_or("").as_bytes().to_vec()),
            mode,
            first_chunk_sent: false,
            urgent_pending: mode == 3,
            skip_split_delay: name.is_some_and(|host| host.ends_with(".workers.dev")),
            queue: std::collections::VecDeque::new(),
            inter_chunk_delay: None,
            pending_write: None,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        loop {
            if let Some(delay) = self.inter_chunk_delay.as_mut() {
                if std::future::Future::poll(delay.as_mut(), cx).is_pending() {
                    return Poll::Pending;
                }
                self.inter_chunk_delay = None;
            }
            if self.queue.is_empty() { return Poll::Ready(Ok(())); }
            if self.urgent_pending && self.first_chunk_sent {
                match self.inner.poll_write_ready(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
                match self.inner.try_io(tokio::io::Interest::WRITABLE, || send_urgent_byte(&self.inner)) {
                    Ok(()) => self.urgent_pending = false,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            let (chunk, off) = self.queue.front_mut().expect("nonempty write queue");
            while *off < chunk.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &chunk[*off..]) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => *off += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            self.queue.pop_front();
            self.first_chunk_sent = true;
            if !self.queue.is_empty() && !self.skip_split_delay {
                // Separate writes; TCP segmentation itself remains under OS control.
                self.inter_chunk_delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(if self.mode >= 2 { 3 } else { 5 }))));
            }
        }
    }
}

/// Делит первый TLS handshake-рекорд из `buf` на два рекорда.
/// Возвращает None, если в начале буфера нет целого handshake-рекорда.
pub fn split_tls_record(buf: &[u8], sni: &[u8]) -> Option<Vec<Vec<u8>>> {
    if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let len = ((buf[3] as usize) << 8) | buf[4] as usize;
    if len < 2 || buf.len() < 5 + len {
        return None;
    }
    let payload = &buf[5..5 + len];
    let at = if sni.is_empty() {
        None
    } else {
        payload.windows(sni.len()).position(|w| w == sni)
    };
    let k = match at {
        Some(pos) => pos + 1 + sni.len() / 2,
        None => 1,
    }
    .clamp(1, len - 1);
    let rec = |part: &[u8]| {
        let mut v = Vec::with_capacity(5 + part.len());
        v.extend_from_slice(&[buf[0], buf[1], buf[2], (part.len() >> 8) as u8, part.len() as u8]);
        v.extend_from_slice(part);
        v
    };
    let mut out = vec![rec(&payload[..k]), rec(&payload[k..])];
    if buf.len() > 5 + len {
        out.push(buf[5 + len..].to_vec());
    }
    Some(out)
}

impl AsyncRead for BuiltinDpiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Хвост ClientHello должен уйти раньше, чем мы начнём ждать ответ.
        if !this.queue.is_empty() {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BuiltinDpiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // A buffered write must finish before reporting success to the TLS BIO.
        // OpenSSL may immediately call flush, where a WouldBlock from the
        // native-tls adapter can be interpreted as a fatal handshake error.
        if let Some(pending) = this.pending_write.as_ref() {
            if pending.as_slice() != buf {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput, "buffer changed while write was pending",
                )));
            }
            return match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {
                    let n = this.pending_write.take().expect("pending write").len();
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if let Some(sni) = this.split_sni.take() {
            let parts = if this.mode >= 2 {
                Some(multi_split(buf, &sni))
            } else if buf.starts_with(b"GET ") {
                let (cut, split) = split_http_request(buf);
                (split && cut > 0 && cut < buf.len())
                    .then(|| vec![buf[..cut].to_vec(), buf[cut..].to_vec()])
            } else {
                split_tls_record(buf, &sni)
            };
            if let Some(parts) = parts {
                for part in parts {
                    this.queue.push_back((part, 0));
                }
                this.pending_write = Some(buf.to_vec());
                return match this.poll_drain(cx) {
                    Poll::Ready(Ok(())) => {
                        this.pending_write = None;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                };
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Делит HTTP-запрос на два куска посередине значения Host.
pub fn split_http_request(req: &[u8]) -> (usize, bool) {
    let needle = b"\r\nHost: ";
    match req.windows(needle.len()).position(|w| w == needle) {
        Some(pos) => (pos + needle.len() + 2, true),
        None => (0, false),
    }
}

// ---------------------------------------------------------------------------
// WsHandshakeError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WsHandshakeError {
    pub status_code: i32,
    pub status_line: String,
    pub headers: HashMap<String, String>,
    pub location: String,
}

impl WsHandshakeError {
    pub fn is_redirect(&self) -> bool {
        matches!(self.status_code, 301 | 302 | 303 | 307 | 308)
    }
}

#[derive(Debug)]
pub enum WsError {
    Io(std::io::Error),
    Handshake(WsHandshakeError),
    Timeout,
    Canceled,
    RemoteClose { code: Option<u16>, reason_len: usize },
    Busy,
    Other(String),
}

impl WsError {
    pub fn compact(&self) -> String {
        match self {
            WsError::Canceled => "canceled".to_string(),
            WsError::Timeout => "timeout".to_string(),
            WsError::Handshake(h) => format!("http {}", h.status_code),
            WsError::Io(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    "timeout".to_string()
                } else {
                    e.to_string()
                }
            }
            WsError::Other(s) => s.clone(),
            WsError::RemoteClose { code, reason_len } => format!("remote close code={:?} reason_len={}", code, reason_len),
            WsError::Busy => "direct dial queue saturated".to_string(),
        }
    }
    pub fn handshake_status(&self) -> Option<i32> {
        if let WsError::Handshake(h) = self {
            Some(h.status_code)
        } else {
            None
        }
    }
    pub fn handshake(&self) -> Option<&WsHandshakeError> {
        if let WsError::Handshake(h) = self {
            Some(h)
        } else {
            None
        }
    }
}

pub fn is_http_status_error(err: &WsError, code: i32) -> bool {
    err.handshake_status() == Some(code)
}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        WsError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// RawWebSocket — порт proxy/raw_websocket.py
// Поддерживает TLS (443) и plain (80, disable_secure), SNI-fronting,
// фрагментацию (CONT/TEXT/BINARY reassembly), close reasons.
// ---------------------------------------------------------------------------

enum WsReader {
    Tls(BufReader<tokio::io::ReadHalf<TlsStream<DpiStream>>>),
    Plain(BufReader<tokio::io::ReadHalf<BuiltinDpiStream>>),
}

enum WsWriter {
    Tls(tokio::io::WriteHalf<TlsStream<DpiStream>>),
    Plain(tokio::io::WriteHalf<BuiltinDpiStream>),
}

pub struct RawWebSocket {
    id: u64,
    reader: tokio::sync::Mutex<WsReader>,
    writer: tokio::sync::Mutex<WsWriter>,
    frag: tokio::sync::Mutex<Vec<u8>>,
    payload_at: parking_lot::Mutex<(Option<tokio::time::Instant>, u64)>,
    measured_ping: parking_lot::Mutex<Option<([u8; 8], std::time::Instant)>>,
    pub closed: AtomicBool,
    pub secure: bool,
}

impl RawWebSocket {
    pub fn diagnostic_id(&self) -> u64 {
        self.id
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Совместимость: закрыт ли транспорт (аналог writer.transport.is_closing()).
    pub fn transport_closing(&self) -> bool {
        self.is_closed()
    }

    pub async fn send(&self, data: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let frame = build_frame(OP_BINARY, data, true);
        self.write_frame(&frame, WS_WRITE_TIMEOUT).await
    }

    pub async fn send_batch(&self, parts: &[Vec<u8>]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let mut writer = self.writer.lock().await;
        for part in parts {
            let frame = build_frame(OP_BINARY, part, true);
            let res = tokio::time::timeout(WS_WRITE_TIMEOUT, write_all_match(&mut writer, &frame)).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    ldebug!("RC3 WS id={} event=batch_write_error kind={:?} os={:?}", self.id, e.kind(), e.raw_os_error());
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsError::Io(e));
                }
                Err(_) => {
                    ldebug!("RC3 WS id={} event=batch_write_timeout", self.id);
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsError::Timeout);
                }
            }
        }
        Ok(())
    }

    // Only instrument the existing idle keepalive. Never send extra probes.
    pub async fn send_measured_ping(&self) -> Result<(), WsError> {
        if self.is_closed() { return Err(WsError::Canceled); }
        let nonce = rand::random::<[u8; 8]>();
        let previous = self.measured_ping.lock().replace((nonce, std::time::Instant::now()));
        let frame = build_frame(OP_PING, &nonce, true);
        let result = self.write_frame(&frame, WS_CONTROL_TIMEOUT).await;
        crate::linfo!("ARCH WS event=keepalive_ping ws_id={} previous_unanswered={} sent={}",
            self.id, previous.is_some(), result.is_ok());
        result
    }

    pub fn payload_bytes(&self) -> u64 { self.payload_at.lock().1 }

    pub fn payload_idle_ms(&self) -> u64 {
        self.payload_at.lock().0.map_or(u64::MAX, |t| t.elapsed().as_millis() as u64)
    }

    pub fn unanswered_ping_ms(&self) -> Option<u64> {
        self.measured_ping.lock().map(|(_, t)| t.elapsed().as_millis() as u64)
    }

    fn observe_pong(&self, payload: &[u8]) {
        let mut ping = self.measured_ping.lock();
        if let Some((token, start)) = *ping {
            if token.as_slice() == payload {
                *ping = None;
                crate::linfo!("ARCH WS event=keepalive_pong ws_id={} elapsed_ms={}",
                    self.id, start.elapsed().as_millis());
                return;
            }
        }
        crate::linfo!("ARCH WS event=unmatched_pong ws_id={} length={} pending={}",
            self.id, payload.len(), ping.is_some());
    }

    pub async fn send_ping(&self) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let frame = build_frame(OP_PING, &[], true);
        self.write_frame(&frame, WS_CONTROL_TIMEOUT).await
    }

    /// Probe-only PING/PONG check on a brand new socket. Unlike send_ping(),
    /// this verifies a reply frame came back. A PONG still does not verify
    /// MTProto authentication or media transfer through the upstream.
    pub async fn probe_ping_pong(&self, timeout: Duration) -> Result<bool, WsError> {
        self.send_ping().await?;
        let read_loop = async {
            loop {
                let (opcode, payload, _fin) = self.read_frame().await?;
                match opcode {
                    OP_PONG => return Ok(true),
                    OP_CLOSE => return Ok(false),
                    OP_PING => {
                        let pong = build_frame(OP_PONG, &payload, true);
                        self.write_frame(&pong, WS_CONTROL_TIMEOUT).await?;
                    },
                    _ => {}
                }
            }
        };
        match tokio::time::timeout(timeout, read_loop).await {
            Ok(result) => result,
            Err(_) => Ok(false),
        }
    }

    async fn write_frame(&self, frame: &[u8], timeout: Duration) -> Result<(), WsError> {
        let mut writer = self.writer.lock().await;
        let res = if timeout > Duration::ZERO {
            tokio::time::timeout(timeout, write_all_match(&mut writer, frame)).await
        } else {
            Ok(write_all_match(&mut writer, frame).await)
        };
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                ldebug!("RC3 WS id={} event=write_error kind={:?} os={:?}", self.id, e.kind(), e.raw_os_error());
                self.closed.store(true, Ordering::Relaxed);
                Err(WsError::Io(e))
            }
            Err(_) => {
                ldebug!("RC3 WS id={} event=write_timeout", self.id);
                self.closed.store(true, Ordering::Relaxed);
                Err(WsError::Timeout)
            }
        }
    }

    // Recv с реассемблированием фрагментов (как Go/Python Recv).
    pub async fn recv(&self) -> Result<Vec<u8>, WsError> {
        loop {
            if self.is_closed() {
                return Err(WsError::Canceled);
            }
            let (opcode, payload, fin) = match self.read_frame().await {
                Ok(v) => v,
                Err(e) => {
                    ldebug!("RC3 WS id={} event=read_error class={}", self.id, error_class(&e));
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(e);
                }
            };
            match opcode {
                OP_CLOSE => {
                    self.closed.store(true, Ordering::Relaxed);
                    let (code, _) = parse_close(&payload);
                    let reason_len = payload.len().saturating_sub(2);
                    ldebug!("RC3 WS id={} event=remote_close code={:?} reason_len={}", self.id, code, reason_len);
                    let mut close_payload = payload;
                    if close_payload.len() > 2 {
                        close_payload.truncate(2);
                    }
                    let reply = build_frame(OP_CLOSE, &close_payload, true);
                    let _ = self.write_frame(&reply, WS_CONTROL_TIMEOUT).await;
                    return Err(WsError::RemoteClose { code, reason_len });
                }
                OP_PING => {
                    let pong = build_frame(OP_PONG, &payload, true);
                    let _ = self.write_frame(&pong, WS_CONTROL_TIMEOUT).await;
                    continue;
                }
                OP_PONG => { self.observe_pong(&payload); continue; },
                OP_CONT | OP_TEXT | OP_BINARY => {
                    let mut frag = self.frag.lock().await;
                    if fin && frag.is_empty() {
                        return Ok(payload);
                    }
                    if frag.len() + payload.len() > MAX_MESSAGE_LEN as usize {
                        frag.clear();
                        return Err(WsError::Other(format!(
                            "WS message too large: {} bytes",
                            frag.len() + payload.len()
                        )));
                    }
                    frag.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    let msg = std::mem::take(&mut *frag);
                    return Ok(msg);
                }
                _ => continue,
            }
        }
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            ldebug!("RC3 WS id={} event=close_already_marked", self.id);
            return;
        }
        ldebug!("RC3 WS id={} event=local_close", self.id);
        // Best-effort close frame + shutdown транспорта.
        let frame = build_frame(OP_CLOSE, &[], true);
        let _ = self.write_frame(&frame, WS_CONTROL_TIMEOUT).await;
        let mut writer = self.writer.lock().await;
        let _ = shutdown_match(&mut writer).await;
    }

    pub async fn recv_with_timeout(&self, dur: Duration) -> Result<Vec<u8>, WsError> {
        self.recv_relay(dur, None).await
    }

    pub(crate) async fn recv_relay(&self, dur: Duration, mut media: Option<&mut MediaCursor>) -> Result<Vec<u8>, WsError> {
        loop {
            if self.is_closed() {
                return Err(WsError::Canceled);
            }
            let frame = {
                let mut reader = self.reader.lock().await;
                let read = async {
                    match media.as_deref_mut() {
                        Some(cursor) => match &mut *reader {
                            WsReader::Tls(r) => cursor.read(r, &self.payload_at).await,
                            WsReader::Plain(r) => cursor.read(r, &self.payload_at).await,
                        },
                        None => read_frame_match(&mut reader, &self.payload_at).await,
                    }
                };
                match tokio::time::timeout(dur, read).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        ldebug!("RC4 WS id={} event=frame_read_error class={}", self.id, error_class(&e));
                        self.closed.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                    Err(_) => {
                        ldebug!("RC4 WS id={} event=frame_read_timeout", self.id);
                        return Err(WsError::Timeout);
                    },
                }
            };
            let (opcode, payload, fin) = frame;
            match opcode {
                OP_CLOSE => {
                    self.closed.store(true, Ordering::Relaxed);
                    let (code, _) = parse_close(&payload);
                    let reason_len = payload.len().saturating_sub(2);
                    ldebug!("RC4 WS id={} event=remote_close code={:?} reason_len={}", self.id, code, reason_len);
                    let mut close_payload = payload;
                    if close_payload.len() > 2 {
                        close_payload.truncate(2);
                    }
                    let reply = build_frame(OP_CLOSE, &close_payload, true);
                    let _ = self.write_frame(&reply, WS_CONTROL_TIMEOUT).await;
                    return Err(WsError::RemoteClose { code, reason_len });
                }
                OP_PING => {
                    let pong = build_frame(OP_PONG, &payload, true);
                    let _ = self.write_frame(&pong, WS_CONTROL_TIMEOUT).await;
                    continue;
                }
                OP_PONG => { self.observe_pong(&payload); continue; },
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if media.is_some() { return Ok(payload); }
                    let mut frag = self.frag.lock().await;
                    if fin && frag.is_empty() {
                        return Ok(payload);
                    }
                    if frag.len() + payload.len() > MAX_MESSAGE_LEN as usize {
                        frag.clear();
                        return Err(WsError::Other("WS message too large".to_string()));
                    }
                    frag.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    let msg = std::mem::take(&mut *frag);
                    return Ok(msg);
                }
                _ => continue,
            }
        }
    }

    async fn read_frame(&self) -> Result<(u8, Vec<u8>, bool), WsError> {
        let mut reader = self.reader.lock().await;
        read_frame_match(&mut reader, &self.payload_at).await
    }
}

async fn write_all_match(writer: &mut WsWriter, frame: &[u8]) -> std::io::Result<()> {
    match writer {
        WsWriter::Tls(w) => w.write_all(frame).await,
        WsWriter::Plain(w) => w.write_all(frame).await,
    }
}

async fn shutdown_match(writer: &mut WsWriter) -> std::io::Result<()> {
    match writer {
        WsWriter::Tls(w) => w.shutdown().await,
        WsWriter::Plain(w) => w.shutdown().await,
    }
}

async fn read_frame_match(reader: &mut WsReader, progress: &parking_lot::Mutex<(Option<tokio::time::Instant>, u64)>) -> Result<(u8, Vec<u8>, bool), WsError> {
    match reader {
        WsReader::Tls(r) => read_frame_generic(r, progress).await,
        WsReader::Plain(r) => read_frame_generic(r, progress).await,
    }
}

type PayloadProgress = parking_lot::Mutex<(Option<tokio::time::Instant>, u64)>;

struct Header {
    opcode: u8,
    fin: bool,
    length: u64,
    mask: Option<[u8; 4]>,
    reserved: bool,
}

// Only the downstream media relay owns this cursor. Abandon the entire
// connection on cancellation or read error, never resume a partial header.
#[derive(Default)]
pub(crate) struct MediaCursor {
    frame: Option<Header>,
    offset: usize,
    fragmented: bool,
    message_bytes: u64,
    pub(crate) complete: bool,
}

impl MediaCursor {
    // A non-final fragment gives no reliable size for the entire message.
    pub(crate) fn expected(&self) -> Option<u64> {
        (!self.fragmented).then_some(self.message_bytes)
    }

    async fn read<R: AsyncRead + Unpin>(
        &mut self, reader: &mut BufReader<R>, progress: &PayloadProgress,
    ) -> Result<(u8, Vec<u8>, bool), WsError> {
        if self.frame.is_none() {
            let h = read_header(reader).await?;
            if h.reserved { return Err(WsError::Other("unexpected WS extension".into())); }
            match h.opcode {
                OP_CLOSE | OP_PING | OP_PONG => {
                    if !h.fin || h.length > 125 || (h.opcode == OP_CLOSE && h.length == 1) {
                        return Err(WsError::Other("invalid WS control frame".into()));
                    }
                    let mut data = vec![0; h.length as usize];
                    reader.read_exact(&mut data).await?;
                    if let Some(key) = h.mask { xor_mask_in_place(&mut data, &key); }
                    return Ok((h.opcode, data, true));
                }
                OP_BINARY | OP_TEXT if !self.fragmented => self.message_bytes = 0,
                OP_CONT if self.fragmented => {}
                _ => return Err(WsError::Other("invalid WS fragment sequence".into())),
            }
            self.message_bytes += h.length;
            if self.message_bytes > MAX_MESSAGE_LEN {
                return Err(WsError::Other("WS message too large".into()));
            }
            self.fragmented = !h.fin;
            self.offset = 0;
            self.frame = Some(h);
        }
        let h = self.frame.as_ref().unwrap();
        let remaining = h.length as usize - self.offset;
        // A single read returns available bytes even if most of the frame
        // is still in flight. Backpressure comes from the local socket.
        let mut data = vec![0; remaining.min(16 * 1024)];
        if remaining > 0 {
            let n = reader.read(&mut data).await?;
            if n == 0 { return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()); }
            data.truncate(n);
            if let Some(mut key) = h.mask {
                key.rotate_left(self.offset % 4);
                xor_mask_in_place(&mut data, &key);
            }
            self.offset += n;
            let mut state = progress.lock();
            state.0 = Some(tokio::time::Instant::now());
            state.1 += n as u64;
        }
        let opcode = h.opcode;
        let end = self.offset == h.length as usize;
        self.complete = end && h.fin;
        if end { self.frame = None; }
        Ok((opcode, data, self.complete))
    }
}

async fn read_header<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Result<Header, WsError> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;

    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let mut length = (hdr[1] & 0x7F) as u64;

    if length == 126 {
        let mut buf = [0u8; 2];
        reader.read_exact(&mut buf).await?;
        length = BigEndian::read_u16(&buf) as u64;
    } else if length == 127 {
        let mut buf = [0u8; 8];
        reader.read_exact(&mut buf).await?;
        length = BigEndian::read_u64(&buf);
    }

    let has_mask = (hdr[1] & 0x80) != 0;
    let mut mask_key = [0u8; 4];
    if has_mask {
        reader.read_exact(&mut mask_key).await?;
    }

    if length > MAX_FRAME_PAYLOAD {
        return Err(WsError::Other(format!("frame too large: {} bytes", length)));
    }
    Ok(Header { opcode, fin, length, mask: has_mask.then_some(mask_key), reserved: hdr[0] & 0x70 != 0 })
}

// Чтение одного фрейма (generic над TLS/plain reader).
async fn read_frame_generic<R>(reader: &mut BufReader<R>, progress: &parking_lot::Mutex<(Option<tokio::time::Instant>, u64)>) -> Result<(u8, Vec<u8>, bool), WsError>
where
    R: AsyncReadExt + Unpin,
{
    let Header { opcode, fin, length, mask, .. } = read_header(reader).await?;
    let mut payload = vec![0u8; length as usize];
    // Slow data frames can take many seconds. Control traffic never
    // counts as a response to an application request.
    let mut offset = 0;
    while offset < payload.len() {
        let n = reader.read(&mut payload[offset..]).await?;
        if n == 0 { return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()); }
        offset += n;
        if matches!(opcode, OP_CONT | OP_TEXT | OP_BINARY) {
            let mut state = progress.lock();
            state.0 = Some(tokio::time::Instant::now());
            state.1 += n as u64;
        }
    }
    if let Some(mask_key) = mask {
        xor_mask_in_place(&mut payload, &mask_key);
    }
    Ok((opcode, payload, fin))
}

fn parse_close(payload: &[u8]) -> (Option<u16>, String) {
    if payload.len() < 2 {
        return (None, String::new());
    }
    let code = BigEndian::read_u16(&payload[..2]);
    let text = String::from_utf8_lossy(&payload[2..]).to_string();
    let name = match code {
        1000 => "normal",
        1001 => "going_away",
        1002 => "protocol_error",
        1003 => "unsupported_data",
        1006 => "abnormal",
        1007 => "bad_data",
        1008 => "policy_violation",
        1009 => "too_big",
        1010 => "missing_extension",
        1011 => "internal_error",
        _ => "",
    };
    if name.is_empty() {
        (Some(code), text)
    } else if text.is_empty() {
        (Some(code), name.to_string())
    } else {
        (Some(code), format!("{} ({})", text, name))
    }
}

// ---------------------------------------------------------------------------
// Frame builder (mask=true всегда для клиента)
// ---------------------------------------------------------------------------

pub fn build_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let length = data.len();
    let fb = 0x80 | opcode;

    let mut header_size = 2;
    if mask {
        header_size += 4;
    }
    if length >= 126 && length < 65536 {
        header_size += 2;
    } else if length >= 65536 {
        header_size += 8;
    }

    let total_size = header_size + length;
    let mut result = vec![0u8; total_size];

    let mut pos = 0;
    result[pos] = fb;
    pos += 1;

    let mut mask_key = [0u8; 4];
    if mask {
        rand::thread_rng().fill_bytes(&mut mask_key);
    }

    if length < 126 {
        let mut lb = length as u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
    } else if length < 65536 {
        let mut lb = 126u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
        BigEndian::write_u16(&mut result[pos..], length as u16);
        pos += 2;
    } else {
        let mut lb = 127u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
        BigEndian::write_u64(&mut result[pos..], length as u64);
        pos += 8;
    }

    if mask {
        result[pos..pos + 4].copy_from_slice(&mask_key);
        pos += 4;
        result[pos..pos + length].copy_from_slice(data);
        xor_mask_in_place(&mut result[pos..pos + length], &mask_key);
    } else {
        result[pos..pos + length].copy_from_slice(data);
    }
    result
}

// ---------------------------------------------------------------------------
// Connection helpers — порт RawWebSocket.connect(host, domain, timeout,
// path, sni, secure) из proxy/raw_websocket.py
// ---------------------------------------------------------------------------

fn set_sock_opts(stream: &TcpStream) {
    if TCP_NODELAY {
        let _ = stream.set_nodelay(true);
    }
    // Аналог Go/Python: keepalive 30s — детект мёртвых соединений на мобиле.
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30));
    let _ = sock.set_tcp_keepalive(&ka);
    // proxy/raw_websocket.py::set_sock_opts — buffer_size из конфига.
    let buf = BUFFER_SIZE.load(std::sync::atomic::Ordering::Relaxed);
    if buf > 0 {
        let b = buf as usize;
        let _ = sock.set_recv_buffer_size(b);
        let _ = sock.set_send_buffer_size(b);
    }
}

pub fn ws_connect_timeout(timeout: f64) -> Duration {
    if timeout <= 0.0 {
        Duration::from_secs(5)
    } else {
        Duration::from_secs_f64(timeout)
    }
}

pub fn ws_handshake_timeout(total: Duration) -> Duration {
    if total <= Duration::ZERO {
        Duration::from_secs(3)
    } else if total > Duration::from_secs(3) {
        Duration::from_secs(3)
    } else {
        total
    }
}

// Типизированный handshake: возвращает готовый RawWebSocket без type-erasure.
async fn handshake_tls(
    read_half: tokio::io::ReadHalf<TlsStream<DpiStream>>,
    mut write_half: tokio::io::WriteHalf<TlsStream<DpiStream>>,
    domain: &str,
    path: &str,
    timeout: Duration,
) -> Result<RawWebSocket, WsError> {
    let mut ws_key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ws_key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(ws_key_bytes);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n",
        path, domain, ws_key
    );
    match tokio::time::timeout(timeout, write_half.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(WsError::Io(e)),
        Err(_) => return Err(WsError::Timeout),
    }
    let mut bufreader = BufReader::with_capacity(4096, read_half);
    let (status_code, first_line, headers) =
        read_http_response(&mut bufreader, timeout).await?;
    if status_code == 101 {
        return Ok(RawWebSocket {
            id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
            reader: tokio::sync::Mutex::new(WsReader::Tls(bufreader)),
            writer: tokio::sync::Mutex::new(WsWriter::Tls(write_half)),
            frag: tokio::sync::Mutex::new(Vec::new()),
            payload_at: parking_lot::Mutex::new((None, 0)),
            measured_ping: parking_lot::Mutex::new(None),
            closed: AtomicBool::new(false),
            secure: true,
        });
    }
    let location = headers.get("location").cloned().unwrap_or_default();
    Err(WsError::Handshake(WsHandshakeError {
        status_code,
        status_line: first_line,
        headers,
        location,
    }))
}

async fn handshake_plain(
    read_half: tokio::io::ReadHalf<BuiltinDpiStream>,
    mut write_half: tokio::io::WriteHalf<BuiltinDpiStream>,
    domain: &str,
    path: &str,
    timeout: Duration,
) -> Result<RawWebSocket, WsError> {
    let mut ws_key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ws_key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(ws_key_bytes);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n",
        path, domain, ws_key
    );
    let write = async {
        write_half.write_all(req.as_bytes()).await?;
        write_half.flush().await
    };
    match tokio::time::timeout(timeout, write).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(WsError::Io(e)),
        Err(_) => return Err(WsError::Timeout),
    }
    let mut bufreader = BufReader::with_capacity(4096, read_half);
    let (status_code, first_line, headers) =
        read_http_response(&mut bufreader, timeout).await?;
    if status_code == 101 {
        return Ok(RawWebSocket {
            id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
            reader: tokio::sync::Mutex::new(WsReader::Plain(bufreader)),
            writer: tokio::sync::Mutex::new(WsWriter::Plain(write_half)),
            frag: tokio::sync::Mutex::new(Vec::new()),
            payload_at: parking_lot::Mutex::new((None, 0)),
            measured_ping: parking_lot::Mutex::new(None),
            closed: AtomicBool::new(false),
            secure: false,
        });
    }
    let location = headers.get("location").cloned().unwrap_or_default();
    Err(WsError::Handshake(WsHandshakeError {
        status_code,
        status_line: first_line,
        headers,
        location,
    }))
}

async fn read_http_response<R: AsyncReadExt + Unpin>(
    bufreader: &mut BufReader<R>,
    timeout: Duration,
) -> Result<(i32, String, HashMap<String, String>), WsError> {
    let mut response_lines: Vec<String> = Vec::new();
    let read_result = tokio::time::timeout(timeout, async {
        loop {
            let line = read_line(bufreader).await?;
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.is_empty() {
                break;
            }
            response_lines.push(line);
            if response_lines.len() > 100 {
                return Err(WsError::Other("too many HTTP headers".to_string()));
            }
        }
        Ok::<(), WsError>(())
    })
    .await;
    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(WsError::Timeout),
    }
    if response_lines.is_empty() {
        return Err(WsError::Handshake(WsHandshakeError {
            status_code: 0,
            status_line: "empty response".to_string(),
            headers: HashMap::new(),
            location: String::new(),
        }));
    }
    let first_line = response_lines[0].clone();
    let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
    let mut status_code = 0;
    if parts.len() >= 2 {
        status_code = parts[1].parse::<i32>().unwrap_or(0);
    }
    let mut headers = HashMap::new();
    for hl in &response_lines[1..] {
        if let Some(idx) = hl.find(':') {
            headers.insert(
                hl[..idx].trim().to_lowercase(),
                hl[idx + 1..].trim().to_string(),
            );
        }
    }
    Ok((status_code, first_line, headers))
}

async fn read_line<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<String, WsError> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(WsError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF",
            )));
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() > 16384 {
            return Err(WsError::Other("header line too long".to_string()));
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

// wsConnectOnce — заголовки 1-в-1 как в Python raw_websocket.py (без User-Agent).
pub async fn ws_connect_once(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
) -> Result<RawWebSocket, WsError> {
    let secure = !DISABLE_SECURE.load(Ordering::Relaxed);
    ws_connect_once_full(dial_addr, domain, path, timeout, None, secure).await
}

pub async fn ws_connect_once_full(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
    sni: Option<&str>,
    secure: bool,
) -> Result<RawWebSocket, WsError> {
    ws_connect_explicit(dial_addr, domain, path, timeout, sni, secure, false).await
}

/// Probes each candidate with explicit settings, never changing global TLS,
/// Cloudflare, or proxy flags while parallel tests are running.
pub async fn ws_connect_explicit(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
    sni: Option<&str>,
    secure: bool,
    dpi_split: bool,
) -> Result<RawWebSocket, WsError> {
    ws_connect_transport(dial_addr, domain, path, timeout, sni, secure, if dpi_split { 1 } else { 0 }).await
}

async fn ws_connect_transport(
    dial_addr: &str, domain: &str, path: &str, timeout: Duration,
    sni: Option<&str>, secure: bool, mode: i32,
) -> Result<RawWebSocket, WsError> {
    if MOBILE_NETWORK.load(Ordering::Relaxed) {
        let budget = timeout.min(MOBILE_DIAL_TIMEOUT);
        return tokio::time::timeout(
            budget, ws_connect_inner(dial_addr, domain, path, budget, sni, secure, mode)
        ).await.unwrap_or(Err(WsError::Timeout));
    }
    ws_connect_inner(dial_addr, domain, path, timeout, sni, secure, mode).await
}

/// A fresh direct WebSocket trial, trying 443 then 80 with independent bounds.
/// No global flags are mutated; HTTP 101 alone is not proof of media delivery.
pub async fn ws_connect_builtin_any(
    dial_addr: &str, domain: &str, path: &str, per_port: Duration, mode: i32,
) -> Result<RawWebSocket, WsError> {
    if !matches!(mode, 2 | 3) { return Err(WsError::Other("invalid builtin transport".into())); }
    let mut last = WsError::Timeout;
    for secure in [true, false] {
        let result = tokio::time::timeout(per_port,
            ws_connect_transport(dial_addr, domain, path, per_port, None, secure, mode)
        ).await.unwrap_or(Err(WsError::Timeout));
        match result {
            Ok(ws) => return Ok(ws),
            Err(e) if is_http_status_error(&e, 429) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Standard CF proxy / Worker WebSocket on TLS 443 or HTTP 80; no split.
pub async fn ws_connect_cf(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
    secure: bool,
) -> Result<RawWebSocket, WsError> {
    // Both CF transports use the ordinary, unmodified byte stream.
    ws_connect_explicit(dial_addr, domain, path, timeout, None, secure, false).await
}

// Use IPv4 sockets only. On a network without IPv4/CLAT this deliberately
// returns a connection error rather than silently opening an IPv6 socket.
#[cfg(test)]
fn partition_address_families(addrs: impl IntoIterator<Item = SocketAddr>)
    -> (Vec<SocketAddr>, Vec<SocketAddr>)
{
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        if addr.is_ipv4() { v4.push(addr); } else { v6.push(addr); }
    }
    (v4, v6)
}

pub(crate) async fn connect_tcp_ipv4_preferred(host: &str, port: u16) -> std::io::Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(_) => TcpStream::connect(SocketAddr::new(ip, port)).await,
            IpAddr::V6(_) => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "IPv6 disabled")),
        };
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?
        .filter(SocketAddr::is_ipv4).collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "DNS returned no IPv4 addresses"));
    }
    TcpStream::connect(addrs.as_slice()).await
}

/// RFC 1928 CONNECT and optional RFC 1929 authentication over a single TCP
/// socket. The caller bounds the entire connect/handshake and owns routing.
pub(crate) async fn connect_upstream_socks5(
    cfg: &UpstreamSocks5, target: &str, port: u16,
) -> std::io::Result<TcpStream> {
    use std::io::{Error, ErrorKind};
    let invalid = || Error::new(ErrorKind::InvalidData, "invalid SOCKS5 response");
    let mut stream = TcpStream::connect((cfg.host.as_str(), cfg.port)).await?;
    stream.set_nodelay(true)?;
    let method = if cfg.auth.is_some() { 2u8 } else { 0u8 };
    stream.write_all(&[5, 1, method]).await?;
    let mut selected = [0u8; 2];
    stream.read_exact(&mut selected).await?;
    if selected != [5, method] {
        return Err(Error::new(ErrorKind::PermissionDenied, "SOCKS5 authentication method refused"));
    }
    if let Some((user, pass)) = cfg.auth.as_ref() {
        let mut auth = Vec::with_capacity(user.len() + pass.len() + 3);
        auth.extend_from_slice(&[1, user.len() as u8]);
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        let sent = stream.write_all(&auth).await;
        auth.fill(0);
        sent?;
        let mut response = [0u8; 2];
        stream.read_exact(&mut response).await?;
        if response != [1, 0] {
            return Err(Error::new(ErrorKind::PermissionDenied, "SOCKS5 authentication failed"));
        }
    }

    let mut request = vec![5, 1, 0];
    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => { request.push(1); request.extend_from_slice(&ip.octets()); }
        Ok(IpAddr::V6(ip)) => { request.push(4); request.extend_from_slice(&ip.octets()); }
        Err(_) => {
            if target.is_empty() || target.len() > 255 || !target.is_ascii() {
                return Err(Error::new(ErrorKind::InvalidInput, "invalid SOCKS5 destination"));
            }
            request.extend_from_slice(&[3, target.len() as u8]);
            request.extend_from_slice(target.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 { return Err(invalid()); }
    if head[1] != 0 {
        return Err(Error::new(ErrorKind::ConnectionRefused, format!("SOCKS5 CONNECT reply {}", head[1])));
    }
    let bound_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let len = stream.read_u8().await? as usize;
            if len == 0 { return Err(invalid()); }
            len
        }
        _ => return Err(invalid()),
    };
    let mut bound = vec![0u8; bound_len + 2];
    stream.read_exact(&mut bound).await?;
    Ok(stream)
}

async fn ws_connect_inner(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
    sni: Option<&str>,
    secure: bool,
    dpi: i32,
) -> Result<RawWebSocket, WsError> {
    if dial_addr.is_empty() {
        return Err(WsError::Other("empty dial address".to_string()));
    }
    let path = if path.is_empty() { WS_PATH } else { path };
    let port = ws_port(secure);

    let dial_id = NEXT_DIAL_ID.fetch_add(1, Ordering::Relaxed);
    ldebug!("RC3 DIAL id={} event=start transport={} timeout_ms={}", dial_id,
        if secure { "tls" } else { "plain" }, timeout.as_millis());
    let started = std::time::Instant::now();
    let raw_conn = match tokio::time::timeout(timeout, connect_tcp_ipv4_preferred(dial_addr, port)).await {
        Ok(Ok(c)) => {
            ldebug!("RC3 DIAL id={} stage=tcp result=ok elapsed_ms={}", dial_id, started.elapsed().as_millis());
            c
        }
        Ok(Err(e)) => {
            ldebug!("RC3 DIAL id={} stage=tcp result=io_error elapsed_ms={} kind={:?} os={:?}", dial_id, started.elapsed().as_millis(), e.kind(), e.raw_os_error());
            return Err(WsError::Io(e));
        }
        Err(_) => {
            ldebug!("RC3 DIAL id={} stage=tcp result=timeout elapsed_ms={}", dial_id, started.elapsed().as_millis());
            return Err(WsError::Timeout);
        }
    };
    set_sock_opts(&raw_conn);

    if !secure {
        let raw_conn = BuiltinDpiStream::with_mode(raw_conn, Some(domain), dpi);
        let (read_half, write_half) = tokio::io::split(raw_conn);
        let started = std::time::Instant::now();
        let result = handshake_plain(read_half, write_half, domain, path, timeout).await;
        ldebug!("RC3 DIAL id={} stage=ws result={} elapsed_ms={} ws_id={:?} error={:?}", dial_id, if result.is_ok() { "ok" } else { "error" }, started.elapsed().as_millis(), result.as_ref().ok().map(|w| w.diagnostic_id()), result.as_ref().err().map(error_class));
        return result;
    }

    let sni_name = sni.unwrap_or(domain);
    let connector = ws_tls_connector(dial_addr, port)?;
    let raw_conn = BuiltinDpiStream::with_mode(raw_conn, Some(sni_name), dpi);

    let handshake_timeout = ws_handshake_timeout(timeout);
    let started = std::time::Instant::now();
    let tls_conn =
        match tokio::time::timeout(handshake_timeout, connector.connect(sni_name, raw_conn)).await {
            Ok(Ok(c)) => {
                ldebug!("RC3 DIAL id={} stage=tls result=ok elapsed_ms={} backend=native_tls", dial_id, started.elapsed().as_millis());
                c
            }
            Ok(Err(e)) => {
                ldebug!("RC3 DIAL id={} stage=tls result=tls_error elapsed_ms={} backend=native_tls", dial_id, started.elapsed().as_millis());
                ldebug!(" ws tls fail {} via {}: {}", domain, dial_addr, e);
                return Err(WsError::Io(std::io::Error::other(e)));
            }
            Err(_) => {
                ldebug!("RC3 DIAL id={} stage=tls result=timeout elapsed_ms={}", dial_id, started.elapsed().as_millis());
                ldebug!(" ws tls fail {} via {}: timeout", domain, dial_addr);
                return Err(WsError::Timeout);
            }
        };

    let (read_half, write_half) = tokio::io::split(tls_conn);
    let started = std::time::Instant::now();
    let result = handshake_tls(read_half, write_half, domain, path, timeout).await;
    ldebug!("RC3 DIAL id={} stage=ws result={} elapsed_ms={} ws_id={:?} error={:?}", dial_id, if result.is_ok() { "ok" } else { "error" }, started.elapsed().as_millis(), result.as_ref().ok().map(|w| w.diagnostic_id()), result.as_ref().err().map(error_class));
    result
}

// Client-facing connections and background warmup have different admission
// budgets, but share the same global direct connection scheduler.
pub async fn ws_connect_direct_limited(
    ip: &str, domain: &str, path: &str, timeout: f64, sni: Option<&str>,
) -> Result<RawWebSocket, WsError> {
    ws_connect_direct_scheduled(ip, domain, path, timeout, sni, DialPurpose::Client).await
}

async fn ws_connect_direct_background(
    ip: &str, domain: &str, path: &str, timeout: f64, sni: Option<&str>,
) -> Result<RawWebSocket, WsError> {
    ws_connect_direct_scheduled(ip, domain, path, timeout, sni, DialPurpose::BackgroundPool).await
}

async fn ws_connect_direct_scheduled(
    ip: &str, domain: &str, path: &str, timeout: f64, sni: Option<&str>,
    purpose: DialPurpose,
) -> Result<RawWebSocket, WsError> {
    let queued_at = std::time::Instant::now();
    let max_wait = match purpose {
        DialPurpose::Client => CLIENT_QUEUE_TIMEOUT,
        DialPurpose::BackgroundPool => BACKGROUND_QUEUE_TIMEOUT,
    };
    // Background pool warmup may occupy at most half the slots.
    // Local congestion is not evidence of Telegram server unavailability.
    let _permit = match DIRECT_SCHEDULER.acquire(purpose, max_wait).await {
        Ok(p) => p,
        Err(AdmissionError::Busy) => {
            ldebug!("ARCH SCHED event=busy class={} queued_ms={} free_global={}",
                purpose.label(), queued_at.elapsed().as_millis(), DIRECT_SCHEDULER.available_global());
            return Err(WsError::Busy);
        }
        Err(AdmissionError::Closed) => return Err(WsError::Canceled),
    };
    ldebug!("ARCH SCHED event=admitted class={} queued_ms={} free_global={}",
        purpose.label(), queued_at.elapsed().as_millis(), DIRECT_SCHEDULER.available_global());
    let mode = DIRECT_STRATEGY_MODE.load(Ordering::Relaxed);
    let (secure, split, chosen_sni) = direct_route_options(mode, sni);
    let result = ws_connect_full_mode_opts(ip, domain, path, timeout, chosen_sni, secure, split).await;
    if MOBILE_NETWORK.load(Ordering::Relaxed)
        && matches!(purpose, DialPurpose::Client)
        && crate::strategy_benchmark::mobile_auto_available()
        && sni.is_none()
        && matches!(&result, Err(WsError::Timeout) | Err(WsError::Io(_)))
    {
        for alternate in [2, 3] {
            if alternate == mode { continue; }
            let (alt_secure, alt_split, alt_sni) = direct_route_options(alternate, None);
            ldebug!("ARCH DIRECT event=alternate mode={} previous={}", alternate, mode);
            match ws_connect_full_mode_opts(ip, domain, path, timeout, alt_sni, alt_secure, alt_split).await {
                Ok(ws) => return Ok(ws),
                Err(err) if is_http_status_error(&err, 429) => return Err(err),
                Err(_) => {}
            }
        }
    }
    result
}

// wsConnect: пытается ip, при необходимости резолвит DoH
pub async fn ws_connect(
    ip: &str,
    domain: &str,
    path: &str,
    timeout: f64,
) -> Result<RawWebSocket, WsError> {
    ws_connect_full_opts(ip, domain, path, timeout, None, None).await
}

fn direct_route_options(mode: i32, requested_sni: Option<&str>) -> (bool, bool, Option<&str>) {
    match mode {
        1 => (true, true, requested_sni), // TLS split
        2 => (false, true, None),          // plain WS 80, same settings as benchmark
        3 => (true, false, Some(FRONTING_SNI)), // SNI fronting
        _ => (true, false, requested_sni),
    }
}

pub async fn ws_connect_full_opts(
    ip: &str,
    domain: &str,
    path: &str,
    timeout: f64,
    sni: Option<&str>,
    secure_opt: Option<bool>,
) -> Result<RawWebSocket, WsError> {
    let secure = secure_opt.unwrap_or(!DISABLE_SECURE.load(Ordering::Relaxed));
    ws_connect_full_mode_opts(ip, domain, path, timeout, sni, secure, false).await
}

async fn ws_connect_full_mode_opts(
    ip: &str,
    domain: &str,
    path: &str,
    timeout: f64,
    sni: Option<&str>,
    secure: bool,
    dpi_split: bool,
) -> Result<RawWebSocket, WsError> {
    let path = if path.is_empty() { WS_PATH } else { path };
    let attempt_timeout = ws_connect_timeout(timeout);

    let primary_addr = if ip.trim().is_empty() {
        domain.to_string()
    } else {
        ip.trim().to_string()
    };

    match ws_connect_explicit(&primary_addr, domain, path, attempt_timeout, sni, secure, dpi_split).await {
        Ok(ws) => return Ok(ws),
        Err(e) => {
            if primary_addr == domain && primary_addr.parse::<IpAddr>().is_err() {
                if let Some(resolved) = crate::cfproxy::resolve_doh(domain).await {
                    if !resolved.is_empty() && resolved != primary_addr {
                        return ws_connect_explicit(
                            &resolved,
                            domain,
                            path,
                            attempt_timeout,
                            sni,
                            secure,
                            dpi_split,
                        )
                        .await;
                    }
                }
            }
            Err(e)
        }
    }
}

// connectOneWS: перебор доменов (pool refill path, fronting-first как в оригинале)
pub async fn connect_one_ws(ip: &str, domains: &[String]) -> Option<RawWebSocket> {
    connect_one_ws_full(ip, domains, WS_PATH, WS_POOL_CONNECT_TIMEOUT).await
}

pub async fn connect_one_ws_full(
    ip: &str,
    domains: &[String],
    path: &str,
    timeout: f64,
) -> Option<RawWebSocket> {
    // Поведение pool._connect_one: сначала fronting (sni=sprinthost.ru),
    // затем обычное соединение; Timeout/Reset → fronting fallback.
    if MOBILE_NETWORK.load(Ordering::Relaxed)
        || MANUAL_DIRECT_SELECTED.load(Ordering::Relaxed)
        || DIRECT_STRATEGY_MODE.load(Ordering::Relaxed) != 0
    {
        // Pool entries must use the active profile, not a stale fronting-first preference.
        for d in domains {
            match ws_connect_direct_background(ip, d, path, timeout, None).await {
                Ok(ws) => return Some(ws),
                Err(WsError::Handshake(h)) if h.is_redirect() => continue,
                Err(_) => return None,
            }
        }
        return None;
    }
    let fronting_first = crate::proxy::ws_pool_fronting_first();
    for d in domains {
        if fronting_first {
            if let Some(ws) = connect_fronted(ip, d, path).await {
                return Some(ws);
            }
        }
        match ws_connect_direct_background(ip, d, path, timeout, None).await {
            Ok(ws) => {
                crate::proxy::set_ws_pool_fronting_first(false);
                return Some(ws);
            }
            Err(WsError::Timeout) | Err(WsError::Io(_)) => {
                if fronting_first {
                    // как в оригинале: при fronting-first таймаут → сразу fronted
                    return connect_fronted(ip, d, path).await;
                }
                if let Some(ws) = connect_fronted(ip, d, path).await {
                    return Some(ws);
                }
            }
            Err(WsError::Handshake(h)) => {
                if h.is_redirect() {
                    continue;
                }
                return None;
            }
            Err(_) => return None,
        }
    }
    None
}

pub async fn connect_fronted(ip: &str, domain: &str, path: &str) -> Option<RawWebSocket> {
    let path = if path.is_empty() { WS_PATH } else { path };
    match ws_connect_direct_background(ip, domain, path, WS_POOL_FRONTING_TIMEOUT, Some(FRONTING_SNI)).await {
        Ok(ws) => {
            STATS.connections_fronting.fetch_add(1, Ordering::Relaxed);
            crate::proxy::set_ws_pool_fronting_first(true);
            Some(ws)
        }
        Err(_) => None,
    }
}


#[cfg(test)]
mod rc4_diagnostics_tests {
    use super::*;

    #[test]
    fn remote_close_is_distinct_from_transport_eof() {
        let close = WsError::RemoteClose { code: Some(1000), reason_len: 0 };
        let eof = WsError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        assert_eq!(error_class(&close), "remote_close:code=Some(1000):reason_len=0");
        assert!(error_class(&eof).starts_with("io:UnexpectedEof:"));
    }

    #[test]
    fn direct_backpressure_has_own_error_class() {
        assert_eq!(error_class(&WsError::Busy), "direct_dial_busy");
        assert_eq!(MAX_PARALLEL_DIRECT_WS, 12);
    }
}

#[cfg(test)]
mod ipv4_preferred_tests {
    use super::*;
    #[test]
    fn address_families_preserve_order_within_each_family() {
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        let v4a: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v4b: SocketAddr = "127.0.0.2:443".parse().unwrap();
        let (a, b) = partition_address_families([v6, v4a, v4b]);
        assert_eq!(a, vec![v4a, v4b]);
        assert_eq!(b, vec![v6]);
    }
    #[tokio::test]
    async fn literal_ipv4_connects_without_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = tokio::time::timeout(
            Duration::from_secs(2), connect_tcp_ipv4_preferred("127.0.0.1", port)
        ).await.unwrap().unwrap();
        assert!(stream.peer_addr().unwrap().is_ipv4());
    }
    #[tokio::test]
    async fn localhost_works_with_available_address_family() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let result = tokio::time::timeout(
            Duration::from_secs(2), connect_tcp_ipv4_preferred("localhost", port)
        ).await.unwrap().unwrap();
        assert!(result.peer_addr().unwrap().is_ipv4());
    }
}

#[cfg(test)]
mod explicit_route_mode_tests {
    use super::*;
    #[test]
    fn direct_route_flags_affect_actual_dial_settings() {
        let (tls, split, _) = direct_route_options(0, None);
        assert!(tls && !split);
        let (tls, split, _) = direct_route_options(1, None);
        assert!(tls && split);
        let (tls, split, sni) = direct_route_options(2, Some("ignored.example"));
        assert!(!tls && split && sni.is_none());
        let (tls, split, sni) = direct_route_options(3, None);
        assert!(tls && !split && sni == Some(FRONTING_SNI));
    }
}

#[cfg(test)]
mod rc4_keepalive {
    use super::*;

    #[tokio::test]
    async fn matched_pong_does_not_consume_data_or_clear_on_wrong_token() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (r, w) = tokio::io::split(BuiltinDpiStream::new(client, None));
            let ws = RawWebSocket {
                id: 0, reader: tokio::sync::Mutex::new(WsReader::Plain(BufReader::new(r))),
                writer: tokio::sync::Mutex::new(WsWriter::Plain(w)),
                frag: tokio::sync::Mutex::new(Vec::new()),
                payload_at: parking_lot::Mutex::new((None, 0)),
                measured_ping: parking_lot::Mutex::new(None),
                closed: AtomicBool::new(false), secure: false,
            };
            ws.send_measured_ping().await.unwrap();
            let received = parking_lot::Mutex::new((None, 0));
            let (op, nonce, _) = read_frame_generic(&mut BufReader::new(&mut peer), &received).await.unwrap();
            assert_eq!(op, OP_PING);
            assert_eq!(nonce.len(), 8);
            assert!(received.lock().0.is_none());
            assert_eq!(received.lock().1, 0);
            ws.observe_pong(b"");
            assert!(ws.unanswered_ping_ms().is_some());
            peer.write_all(&build_frame(OP_PONG, &nonce, false)).await.unwrap();
            peer.write_all(&build_frame(OP_BINARY, b"data", false)).await.unwrap();
            assert_eq!(ws.recv_with_timeout(Duration::from_secs(1)).await.unwrap(), b"data");
            assert!(ws.unanswered_ping_ms().is_none());
            assert!(ws.payload_idle_ms() < u64::MAX);
        }).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn partial_payload_updates_before_frame_completion() {
        let (mut tx, rx) = tokio::io::duplex(16);
        let mut reader = BufReader::new(rx);
        let progress = parking_lot::Mutex::new((None, 0));
        tx.write_all(&[0x82, 4, 1, 2]).await.unwrap();
        let frame = read_frame_generic(&mut reader, &progress);
        tokio::pin!(frame);
        tokio::select! {
            _ = &mut frame => panic!("incomplete frame"),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        assert!(progress.lock().0.is_some());
        assert_eq!(progress.lock().1, 2);
        tx.write_all(&[3,4]).await.unwrap();
        assert_eq!(frame.await.unwrap().1, vec![1,2,3,4]);
    }
}

#[cfg(test)]
mod alpha_slow_link {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn alpha_partial_progress_at_200_kbit() {
        let (mut tx, rx) = tokio::io::duplex(8192);
        let mut reader = BufReader::new(rx);
        let progress = parking_lot::Mutex::new((None, 0));
        let send = tokio::spawn(async move {
            tx.write_all(&[0x82, 126, 0xc3, 0x50]).await.unwrap(); // 50,000 bytes
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                tx.write_all(&[7; 2500]).await.unwrap();
            }
        });
        let frame = read_frame_generic(&mut reader, &progress);
        tokio::pin!(frame);
        tokio::select! {
            _ = &mut frame => panic!("message delivered too early"),
            _ = tokio::time::sleep(Duration::from_millis(1050)) => {}
        }
        assert_eq!(progress.lock().1, 25_000);
        let (_, data, fin) = frame.await.unwrap();
        send.await.unwrap();
        assert!(fin);
        assert_eq!(data, vec![7; 50_000]);
        assert_eq!(progress.lock().1, 50_000);
    }
}

#[cfg(test)]
mod alpha2_stream {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alpha2_progress_during_30_second_frame() {
        let (mut tx, rx) = tokio::io::duplex(8192);
        let mut reader = BufReader::new(rx);
        let progress = PayloadProgress::default();
        let mut cursor = MediaCursor::default();
        let start = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            tx.write_all(&[0x82, 127]).await.unwrap();
            tx.write_all(&750000u64.to_be_bytes()).await.unwrap();
            for _ in 0..300 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                tx.write_all(&[17; 2500]).await.unwrap();
            }
        });
        for i in 1..=300 {
            let (_, part, done) = cursor.read(&mut reader, &progress).await.unwrap();
            assert_eq!(part, vec![17; 2500]);
            assert_eq!(done, i == 300);
            if i == 1 { assert!(start.elapsed() < Duration::from_secs(1)); }
            if i == 250 { assert_eq!(progress.lock().1, 625000); }
        }
        task.await.unwrap();
        assert_eq!(progress.lock().1, 750000);
        assert!(start.elapsed() >= Duration::from_secs(30));
    }

    #[tokio::test]
    async fn alpha2_truncated_payload_is_not_replayed() {
        let mut reader = BufReader::new(&[0x82u8, 8, 1, 2, 3][..]);
        let mut c = MediaCursor::default();
        let p = PayloadProgress::default();
        assert_eq!(c.read(&mut reader, &p).await.unwrap(), (OP_BINARY, vec![1,2,3], false));
        assert!(matches!(c.read(&mut reader, &p).await, Err(WsError::Io(e))
            if e.kind() == std::io::ErrorKind::UnexpectedEof));
        assert_eq!(p.lock().1, 3);
    }

    #[tokio::test]
    async fn alpha2_reject_invalid_sequences_and_size() {
        for bytes in [vec![0x80, 0], vec![0x09, 0], vec![0x82,127,0,0,0,0,1,0,0,1],
                      vec![0x89,126,0,126], vec![0xc2,0]] {
            let mut reader = BufReader::new(bytes.as_slice());
            let mut c = MediaCursor::default();
            let p = PayloadProgress::default();
            assert!(matches!(c.read(&mut reader, &p).await, Err(WsError::Other(_))));
            assert_eq!(p.lock().1, 0);
        }
    }

    #[tokio::test]
    async fn alpha2_bridge_delivers_before_fin_and_preserves_ctr_across_ping() {
        use crate::crypto::new_aes_ctr;
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (r, w) = tokio::io::split(BuiltinDpiStream::new(client, None));
            let ws = RawWebSocket {
                id: 987654, reader: tokio::sync::Mutex::new(WsReader::Plain(BufReader::new(r))),
                writer: tokio::sync::Mutex::new(WsWriter::Plain(w)),
                frag: tokio::sync::Mutex::new(Vec::new()),
                payload_at: PayloadProgress::default(),
                measured_ping: parking_lot::Mutex::new(None),
                closed: AtomicBool::new(false), secure: false,
            };
            let (mut local, relay) = tokio::io::duplex(512);
            let (rx, tx) = tokio::io::split(relay);
            let cipher = |n: u8| new_aes_ctr(&[n;32], &[1;16]);
            let stop = tokio_util::sync::CancellationToken::new();
            let task = tokio::spawn(crate::proxy::bridge_ws(
                rx, tx, ws, "test".into(), 2, true, None,
                cipher(1), cipher(2), cipher(3), cipher(4), stop.clone(),
            ));
            let mut expected = (0..107).collect::<Vec<u8>>();
            let mut first = build_frame(OP_BINARY, &expected[..67], true);
            first[0] &= 0x7f;
            let last = build_frame(OP_CONT, &expected[67..], false);
            cipher(4).xor(&mut expected);
            cipher(2).xor(&mut expected);
            // Six bytes of header + three bytes of masked payload.
            peer.write_all(&first[..9]).await.unwrap();
            let mut got = vec![0; 107];
            local.read_exact(&mut got[..3]).await.unwrap();
            assert_eq!(got[..3], expected[..3]);
            peer.write_all(&first[9..]).await.unwrap();
            peer.write_all(&build_frame(OP_PING, b"check", false)).await.unwrap();
            let mut peer = BufReader::new(peer);
            let pong = read_frame_generic(&mut peer, &PayloadProgress::default()).await.unwrap();
            assert_eq!(pong, (OP_PONG, b"check".to_vec(), true));
            peer.get_mut().write_all(&last).await.unwrap();
            local.read_exact(&mut got[3..]).await.unwrap();
            assert_eq!(got, expected);
            stop.cancel();
            assert_eq!(task.await.unwrap().down_bytes, 107);
        }).await.unwrap();
    }
}

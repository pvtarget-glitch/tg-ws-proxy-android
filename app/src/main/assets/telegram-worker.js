// Telegram-only raw TCP relay. Deploy only through an eligible account administrator.
// The public URL is not authentication; account quotas still apply.
// No arbitrary destinations, ports, credentials or message logging.
import { connect } from "cloudflare:sockets";

const DC_IP = Object.freeze({
  "1": "149.154.175.50",
  "2": "149.154.167.51",
  "3": "149.154.175.100",
  "4": "149.154.167.91",
  "5": "149.154.171.5",
  "203": "91.105.192.100"
});
const MAX_QUEUED_BYTES = 4 * 1024 * 1024;
const MAX_FRAME_BYTES = 1024 * 1024;

function tcpDestination(url) {
  let dc;
  if (url.pathname === "/apiws") {
    if (url.searchParams.getAll("dc").length !== 1) return null;
    dc = url.searchParams.get("dc");
  } else {
    // Older APKs sent explicit media aliases with no dst.
    const alias = /^\/(?:kws([1-5])(?:-1)?|dc([1-5])m?)$/.exec(url.pathname);
    if (!alias || url.searchParams.has("dc")) return null;
    dc = alias[1] || alias[2];
  }
  if (!Object.hasOwn(DC_IP, dc)) return null;
  const destinations = url.searchParams.getAll("dst");
  if (destinations.length > 1 || (destinations.length === 1 && destinations[0] !== DC_IP[dc]))
    return null;
  return DC_IP[dc];
}

// Existing HTTP compatibility endpoint, separate from the TCP relay.
function httpTarget(url, header) {
  if (!["/api", "/apiw1"].includes(url.pathname)) return null;
  const raw = url.searchParams.get("dc");
  let host = null;
  if (raw !== null) {
    const m = /^(203|[1-5])(m)?$/.exec(raw);
    if (!m) return null;
    const id = m[1] === "203" ? "2" : m[1];
    const media = m[2] || ["1", "true"].includes(url.searchParams.get("media"));
    host = "kws" + id + (media ? "-1" : "") + ".web.telegram.org";
  }
  if (header !== null) {
    const supplied = header.trim().toLowerCase();
    if (!/^kws[1-5](?:-1)?\.web\.telegram\.org$/.test(supplied) || (host && supplied !== host))
      return null;
    host = supplied;
  }
  return host;
}

async function relayTcp(request, destination) {
  let socket;
  let timer;
  try {
    socket = connect({ hostname: destination, port: 443 }, { secureTransport: "off" });
    // Observe rejection even if opening times out.
    socket.closed.catch(() => {});
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("TCP open timeout")), 5000);
      })
    ]);
  } catch {
    if (socket) { try { await socket.close(); } catch {} }
    return new Response("Telegram TCP unavailable", { status: 502 });
  } finally { clearTimeout(timer); }

  const [client, server] = Object.values(new WebSocketPair());
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  server.binaryType = "arraybuffer";
  server.accept();
  let stopped = false;
  let queuedBytes = 0;
  let writes = Promise.resolve();

  function stop(code, reason) {
    if (stopped) return;
    stopped = true;
    try { server.close(code, reason); } catch {}
    // Close both directions; catch errors from outstanding reads and writes.
    void Promise.allSettled([reader.cancel(), writer.abort(), socket.close()]);
  }

  server.addEventListener("message", event => {
    if (stopped) return;
    if (!(event.data instanceof ArrayBuffer)) {
      stop(1003, "Binary messages required");
      return;
    }
    const bytes = new Uint8Array(event.data);
    if (bytes.byteLength > MAX_FRAME_BYTES || queuedBytes + bytes.byteLength > MAX_QUEUED_BYTES) {
      stop(1009, "Upload queue limit");
      return;
    }
    queuedBytes += bytes.byteLength;
    // Serialize writes in arrival order, including the 64-byte MTProto init.
    writes = writes.then(async () => {
      if (!stopped) await writer.write(bytes);
    }).catch(() => {
      stop(1011, "TCP write failed");
    }).finally(() => { queuedBytes -= bytes.byteLength; });
  });
  server.addEventListener("close", () => stop(1000, "Client closed"));
  server.addEventListener("error", () => stop(1011, "WebSocket error"));

  // No per-message HTTP conversion, framing inspection or payload rewriting.
  void (async () => {
    try {
      while (!stopped) {
        const { value, done } = await reader.read();
        if (stopped) break;
        if (done) { stop(1000, "TCP EOF"); break; }
        if (value && value.byteLength) {
          if (server.readyState !== 1) { stop(1000, "Client closed"); break; }
          server.send(value);
        }
      }
    } catch { stop(1011, "TCP read failed"); }
  })();
  const headers = new Headers();
  const protocols = request.headers.get("Sec-WebSocket-Protocol") || "";
  if (protocols.split(",").some(p => p.trim() === "binary"))
    headers.set("Sec-WebSocket-Protocol", "binary");
  return new Response(null, { status: 101, webSocket: client, headers });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST") {
      const targetHost = httpTarget(url, request.headers.get("X-Target-Host"));
      if (!targetHost) return new Response("Invalid Telegram route", { status: 400 });
      const limit = 8 * 1024 * 1024;
      const length = request.headers.get("Content-Length");
      if (length !== null && (!/^\d+$/.test(length) || Number(length) > limit))
        return new Response("Payload too large", { status: 413 });
      if (!request.body) return new Response("Body required", { status: 400 });
      const reader = request.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > limit) {
            await reader.cancel();
            return new Response("Payload too large", { status: 413 });
          }
          chunks.push(value);
        }
        const body = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
        const upstream = await fetch("https://" + targetHost + url.pathname, {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream", Origin: "https://web.telegram.org" },
          body,
          redirect: "manual"
        });
        if (upstream.status >= 300 && upstream.status < 400)
          return new Response("Upstream redirect refused", { status: 502 });
        const headers = new Headers({ "Content-Type": "application/octet-stream", "Cache-Control": "no-store" });
        const retry = upstream.headers.get("Retry-After");
        if (retry && upstream.status === 429) headers.set("Retry-After", retry);
        return new Response(upstream.body, { status: upstream.status, headers });
      } catch {
        return new Response("Upstream unavailable", { status: 502 });
      }

    }
    if (request.method !== "GET")
      return new Response("Method not allowed", { status: 405 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket")
      return new Response("WebSocket required", { status: 426 });
    const destination = tcpDestination(url);
    if (!destination) return new Response("Invalid Telegram DC", { status: 400 });
    return relayTcp(request, destination);
  }
};

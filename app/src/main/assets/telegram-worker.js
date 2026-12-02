// Telegram-only Worker; no arbitrary upstream host, IP, or port.
// Deploy through an eligible Cloudflare account administrator.
const LIMIT = 4 * 1024 * 1024;

function route(url, media) {
  let dc;
  const alias = media
    ? /^\/kws([1-5])-1\/apiw1$/.exec(url.pathname)
    : /^\/kws([1-5])(?:-1)?$/.exec(url.pathname);
  const ids = url.searchParams.getAll("dc");
  if (ids.length > 1) return null;
  const queryDc = ids[0] === "203" ? "2" : ids[0];
  if (alias) {
    dc = alias[1];
    if (ids.length && queryDc !== dc) return null;
  } else {
    // POST aliases may differ, but a valid DC is always mandatory.
    if ((!media && url.pathname !== "/apiws") || ids.length !== 1)
      return null;
    dc = queryDc;
  }
  if (!/^[1-5]$/.test(dc)) return null;
  return "kws" + dc + ".web.telegram.org";
}

async function boundedBody(message) {
  const size = message.headers.get("Content-Length");
  if (size !== null && (!/^\d+$/.test(size) || Number(size) > LIMIT))
    throw new RangeError("Body too large");
  if (!message.body) return new Uint8Array();
  const reader = message.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > LIMIT) {
        await reader.cancel();
        throw new RangeError("Body too large");
      }
      chunks.push(value);
    }
    const result = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return result;
  } finally { reader.releaseLock(); }
}

function retryHeaders(response) {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "X-Worker-Result-Source": "telegram",
    "X-Worker-Upstream-Status": String(response.status),
    "X-Worker-Media-Transport": "http-post-v4"
  });
  const retry = response.headers.get("Retry-After");
  if (retry && response.status === 429) headers.set("Retry-After", retry);
  return headers;
}

async function mediaPost(request, host) {
  try {
    const body = await boundedBody(request);
    if (!body.length || body.length % 4)
      return new Response("Invalid packet", { status: 400,
        headers: { "X-Worker-Result-Source": "worker" } });
    const resp = await fetch("https://" + host + "/apiw1", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "Accept-Encoding": "identity",
        Origin: "https://web.telegram.org"
      },
      body,
      redirect: "manual"
    });
    const headers = retryHeaders(resp);
    if (resp.status !== 200) {
      if (resp.body) await resp.body.cancel();
      return new Response(null, {
        status: resp.status >= 400 && resp.status <= 599 ? resp.status : 502,
        headers
      });
    }
    if ((resp.headers.get("Content-Type") || "").toLowerCase().includes("text/html")) {
      if (resp.body) await resp.body.cancel();
      return new Response("Unexpected upstream content", { status: 502, headers });
    }
    const result = await boundedBody(resp);
    headers.set("Content-Type", "application/octet-stream");
    // boundedBody returns the exact binary response, with a 4 MiB limit.
    return new Response(result.buffer, { status: 200, headers });
  } catch (error) {
    return new Response(null, { status: error instanceof RangeError ? 413 : 502,
      headers: { "X-Worker-Result-Source": "worker" } });
  }
}

async function chatSocket(host) {
  let resp;
  try {
    resp = await fetch("https://" + host + "/apiws", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "binary",
        Origin: "https://web.telegram.org"
      },
      redirect: "manual"
    });
  } catch { return new Response("Upstream unavailable", { status: 502 }); }
  if (resp.status !== 101 || !resp.webSocket)
    return new Response("Upstream refused WebSocket", {
      status: resp.status === 429 ? 429 : 502, headers: retryHeaders(resp)
    });
  const upstream = resp.webSocket;
  const [client, server] = Object.values(new WebSocketPair());
  upstream.binaryType = "arraybuffer";
  server.binaryType = "arraybuffer";
  let closed = false;
  function closeBoth(code) {
    if (closed) return;
    closed = true;
    for (const ws of [server, upstream]) {
      try { ws.close(code); } catch {}
    }
  }
  function forward(from, to) {
    from.addEventListener("message", event => {
      if (closed) return;
      if (!(event.data instanceof ArrayBuffer) || to.readyState !== 1) {
        closeBoth(1003);
        return;
      }
      try { to.send(event.data); } catch { closeBoth(1011); }
    });
    from.addEventListener("close", event => closeBoth(event.code === 1000 ? 1000 : 1011));
    from.addEventListener("error", () => closeBoth(1011));
  }
  forward(server, upstream);
  forward(upstream, server);
  upstream.accept();
  server.accept();
  return new Response(null, {
    status: 101, webSocket: client,
    headers: { "Sec-WebSocket-Protocol": "binary" }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "HEAD" || request.method === "POST") {
      const host = route(url, true);
      if (!host) return new Response("Invalid media route", { status: 400,
        headers: { "X-Worker-Result-Source": "worker" } });
      if (request.method === "HEAD") {
        // Do not advertise a synthetic success. The experimental upstream
        // must respond; a HEAD is still not proof of working MTProto POST.
        try {
          const resp = await fetch("https://" + host + "/apiw1", {
            method: "HEAD",
            headers: {
              "Accept-Encoding": "identity",
              Origin: "https://web.telegram.org"
            },
            redirect: "manual"
          });
          return new Response(null, {
            status: resp.status >= 200 && resp.status <= 599 ? resp.status : 502,
            headers: retryHeaders(resp)
          });
        } catch {
          return new Response(null, { status: 502, headers: {
            "X-Worker-Result-Source": "worker",
            "X-Worker-Media-Transport": "http-post-v4",
            "Cache-Control": "no-store"
          }});
        }
      }
      return mediaPost(request, host);
    }
    if (request.method !== "GET")
      return new Response("Method not allowed", { status: 405 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket")
      return new Response("WebSocket required", { status: 426 });
    const host = route(url, false);
    if (!host) return new Response("Invalid chat route", { status: 400 });
    return chatSocket(host);
  }
};

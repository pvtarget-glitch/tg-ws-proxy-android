// Fixed-destination WebSocket relay for an eligible account administrator.
// Does not forward a user-provided destination, cookies or credentials.
// Runtime API: https://developers.cloudflare.com/workers/runtime-apis/websockets/
// Only these Telegram hostnames are permitted, regardless of request input.
function selectTarget(url, header) {
  let target = null;
  const path = url.pathname;
  const kws = /^\/kws([1-5])(-1)?$/.exec(path);
  const dcPath = /^\/dc([1-5])(m)?$/.exec(path);
  if (kws || dcPath) {
    const m = kws || dcPath;
    target = "kws" + m[1] + (m[2] ? "-1" : "") + ".web.telegram.org";
  } else if (["/apiws", "/api", "/apiw1"].includes(path)) {
    // Compatibility with older Android chat clients. dst is never trusted.
    const raw = url.searchParams.get("dc");
    if (raw !== null) {
      const match = /^(203|[1-5])(m)?$/.exec(raw);
      if (!match) return null;
      const id = match[1] === "203" ? "2" : match[1];
      const media = match[2] || ["1", "true"].includes(url.searchParams.get("media"));
      target = "kws" + id + (media ? "-1" : "") + ".web.telegram.org";
    }
  } else {
    return null;
  }
  if (header !== null) {
    const host = header.trim().toLowerCase();
    if (!/^kws[1-5](?:-1)?\.web\.telegram\.org$/.test(host)) return null;
    if (target !== null && target !== host) return null;
    target = host;
  }
  return target;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const targetHost = selectTarget(url, request.headers.get("X-Target-Host"));
    if (!targetHost)
      return new Response("Invalid Telegram route", { status: 400 });

    // POST is limited to the two fixed Telegram endpoints. No arbitrary
    // destinations, redirects, cookies or HTTP authentication are forwarded.
    if (request.method === "POST") {
      if (!["/api", "/apiw1"].includes(url.pathname))
        return new Response("Not found", { status: 404 });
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
    if (["/api", "/apiw1"].includes(url.pathname))
      return new Response("Method not allowed", { status: 405 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket")
      return new Response("WebSocket required", { status: 426 });

    let response;
    try {
      response = await fetch("https://" + targetHost + "/apiws", {
        headers: {
          Upgrade: "websocket",
          "Sec-WebSocket-Protocol": "binary",
          Origin: "https://web.telegram.org"
        },
        redirect: "manual"
      });
    } catch {
      return new Response("Upstream unavailable", { status: 502 });
    }
    if (response.status !== 101 || !response.webSocket) {
      const headers = new Headers();
      const retry = response.headers.get("Retry-After");
      if (retry && response.status === 429) headers.set("Retry-After", retry);
      return new Response("Upstream refused WebSocket", { status: response.status === 429 ? 429 : 502, headers });
    }

    const upstream = response.webSocket;
    const [client, server] = Object.values(new WebSocketPair());
    upstream.binaryType = "arraybuffer";
    server.binaryType = "arraybuffer";
    upstream.accept();
    server.accept();
    let closed = false;
    const closeBoth = (code = 1000) => {
      if (closed) return;
      closed = true;
      for (const ws of [server, upstream]) {
        try { ws.close(code); } catch { try { ws.close(); } catch {} }
      }
    };
    const forward = (from, to) => {
      from.addEventListener("message", event => {
        if (closed) return;
        try {
          if (typeof event.data === "string" || to.readyState !== 1) {
            closeBoth(1003);
            return;
          }
          to.send(event.data);
        } catch { closeBoth(1011); }
      });
      from.addEventListener("close", event => {
        closeBoth(event.code === 1000 ? 1000 : 1011);
      });
      from.addEventListener("error", () => closeBoth(1011));
    };
    forward(server, upstream);
    forward(upstream, server);
    return new Response(null, {
      status: 101, webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "binary" }
    });
  }
};

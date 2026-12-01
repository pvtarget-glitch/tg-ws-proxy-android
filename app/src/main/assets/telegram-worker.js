// Fixed-destination WebSocket relay for an eligible account administrator.
// Does not forward a user-provided destination, cookies or credentials.
// Runtime API: https://developers.cloudflare.com/workers/runtime-apis/websockets/
export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "GET" || url.pathname !== "/apiws")
      return new Response("Not found", { status: 404 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket")
      return new Response("WebSocket required", { status: 426 });
    const dc = url.searchParams.get("dc");
    const id = dc === "203" ? "2" : dc;
    if (!/^[1-5]$/.test(id || ""))
      return new Response("Invalid DC", { status: 400 });

    // The existing Android client includes dst for legacy workers.
    // Ignore it: the upstream is restricted to fixed Telegram hosts.
    let response;
    try {
      response = await fetch("https://kws" + id + ".web.telegram.org/apiws", {
        headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "binary" },
        redirect: "manual"
      });
    } catch {
      return new Response("Upstream unavailable", { status: 502 });
    }
    if (response.status !== 101 || !response.webSocket)
      return new Response("Upstream refused WebSocket", { status: response.status === 429 ? 429 : 502 });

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

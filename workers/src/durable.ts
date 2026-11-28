/**
 * Durable Object for real-time WebSocket broadcasts, per-IP rate limiting,
 * and atomic command delivery coordination.
 */
export class AgentCoordinatorDO {
  private state: DurableObjectState;
  private rateCounters: Map<string, { windowStart: number; count: number }> = new Map();

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // 1. WebSocket upgrade for live dashboard telemetry
    if (url.pathname === "/ws" && request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }

    // 2. Broadcast telemetry/job updates to connected WebSocket clients
    if (url.pathname === "/broadcast" && request.method === "POST") {
      const payload = await request.text();
      for (const ws of this.state.getWebSockets()) {
        try {
          ws.send(payload);
        } catch {
          try {
            ws.close(1011, "Send failed");
          } catch {
            // ignore
          }
        }
      }
      return Response.json({ ok: true, clients: this.state.getWebSockets().length });
    }

    // 3. Sliding-window rate limit check
    if (url.pathname === "/ratelimit" && request.method === "POST") {
      const { key, limit } = (await request.json()) as { key: string; limit: number };
      const now = Math.floor(Date.now() / 1000);
      const entry = this.rateCounters.get(key);
      if (!entry || now - entry.windowStart >= 60) {
        this.rateCounters.set(key, { windowStart: now, count: 1 });
        return Response.json({ allowed: true, remaining: Math.max(0, limit - 1) });
      }
      entry.count += 1;
      const allowed = entry.count <= limit;
      return Response.json({ allowed, remaining: Math.max(0, limit - entry.count) });
    }

    return new Response("Not found", { status: 404 });
  }
}

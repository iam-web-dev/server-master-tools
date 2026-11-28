import { constantTimeEquals, verifyHmacSignature } from "./crypto";
import { Env, JobRecord } from "./types";

export { AgentCoordinatorDO } from "./durable";

const LEVEL_3_RESTRICTED = new Set([
  "format_disk",
  "destructive_delete",
  "remove_backups",
  "disable_auth",
  "disable_security",
  "unrestricted_root_shell",
  "lockout_firewall",
]);

function corsHeaders(env: Env, origin: string | null): Record<string, string> {
  const allowed = env.ALLOWED_ORIGIN || "*";
  const allowOrigin = allowed === "*" ? "*" : origin && origin === allowed ? origin : allowed;
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Dashboard-Token, Cf-Access-Jwt-Assertion",
  };
}

function json(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

async function checkRateLimit(env: Env, clientIp: string): Promise<boolean> {
  try {
    const limit = Number.parseInt(env.RATE_LIMIT_RPM || "120", 10);
    const id = env.AGENT_COORDINATOR.idFromName("global-coordinator");
    const stub = env.AGENT_COORDINATOR.get(id);
    const res = await stub.fetch("https://coordinator/ratelimit", {
      method: "POST",
      body: JSON.stringify({ key: clientIp, limit }),
    });
    const body = (await res.json()) as { allowed: boolean };
    return body.allowed;
  } catch {
    return true;
  }
}

async function authenticateDashboard(request: Request, env: Env): Promise<{ ok: boolean; actor: string }> {
  // Prefer Cloudflare Access headers when protected by Zero Trust Access
  const cfEmail = request.headers.get("Cf-Access-Authenticated-User-Email");
  const cfJwt = request.headers.get("Cf-Access-Jwt-Assertion");
  if (cfEmail && cfJwt) {
    return { ok: true, actor: `cf:${cfEmail}` };
  }

  const expected = env.DASHBOARD_AUTH_TOKEN || "";
  if (!expected) return { ok: false, actor: "" };

  const auth = request.headers.get("Authorization") || "";
  const token = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice(7).trim()
    : (request.headers.get("X-Dashboard-Token") || "").trim();

  if (token && constantTimeEquals(token, expected)) {
    return { ok: true, actor: "dashboard:token" };
  }
  return { ok: false, actor: "" };
}

async function authenticateAgent(
  request: Request,
  env: Env,
  path: string,
  rawBody: Uint8Array
): Promise<{ ok: boolean; agentId: string; reason?: string }> {
  const agentId = request.headers.get("X-Agent-Id") || "";
  const ts = request.headers.get("X-Agent-Timestamp") || "";
  const nonce = request.headers.get("X-Agent-Nonce") || "";
  const sig = request.headers.get("X-Agent-Signature") || "";
  const maxSkew = Number.parseInt(env.AGENT_MAX_SKEW_SECONDS || "180", 10);

  if (!agentId) return { ok: false, agentId: "", reason: "Missing X-Agent-Id" };
  const verified = await verifyHmacSignature(
    env.AGENT_SHARED_SECRET,
    request.method,
    path,
    ts,
    nonce,
    rawBody,
    sig,
    maxSkew
  );
  if (!verified.ok) return { ok: false, agentId, reason: verified.reason };

  // Nonce replay protection in D1
  const nowSec = Math.floor(Date.now() / 1000);
  await env.DB.prepare("DELETE FROM replay_nonces WHERE expires_at < ?").bind(nowSec).run();
  const existing = await env.DB.prepare("SELECT nonce FROM replay_nonces WHERE nonce = ?").bind(nonce).first();
  if (existing) {
    return { ok: false, agentId, reason: "Replay nonce detected" };
  }
  await env.DB.prepare("INSERT INTO replay_nonces(nonce, expires_at) VALUES (?, ?)")
    .bind(nonce, nowSec + maxSkew + 60)
    .run();

  return { ok: true, agentId };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");
    const cors = corsHeaders(env, origin);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!(await checkRateLimit(env, clientIp))) {
      return json({ error: "Rate limit exceeded" }, 429, cors);
    }

    if (url.pathname === "/health") {
      return json({ status: "ok", service: "server-master-workers-api", ts: Math.floor(Date.now() / 1000) }, 200, cors);
    }

    // WebSocket live feed (authenticated)
    if (url.pathname === "/api/ws") {
      const auth = await authenticateDashboard(request, env);
      if (!auth.ok) return json({ error: "Unauthorized" }, 401, cors);
      const id = env.AGENT_COORDINATOR.idFromName("global-coordinator");
      return env.AGENT_COORDINATOR.get(id).fetch("https://coordinator/ws", request);
    }

    // === AGENT-ONLY SIGNED ENDPOINTS (outbound from Debian server) ===
    if (url.pathname.startsWith("/api/agent/")) {
      const rawBody = new Uint8Array(await request.arrayBuffer());
      const auth = await authenticateAgent(request, env, url.pathname, rawBody);
      if (!auth.ok) {
        return json({ error: "Agent authentication failed", reason: auth.reason }, 401, cors);
      }
      const payload = rawBody.length ? JSON.parse(new TextDecoder().decode(rawBody)) : {};
      const nowSec = Math.floor(Date.now() / 1000);

      if (url.pathname === "/api/agent/heartbeat" && request.method === "POST") {
        const hostname = String(payload?.health?.system?.hostname || "");
        await env.DB.prepare(
          `INSERT INTO agents(agent_id, hostname, status, last_seen_at, snapshot_json)
           VALUES (?, ?, 'online', ?, ?)
           ON CONFLICT(agent_id) DO UPDATE SET
             hostname = excluded.hostname,
             status = 'online',
             last_seen_at = excluded.last_seen_at,
             snapshot_json = excluded.snapshot_json`
        )
          .bind(auth.agentId, hostname, nowSec, JSON.stringify(payload))
          .run();

        // Broadcast update to WebSocket dashboard clients
        const id = env.AGENT_COORDINATOR.idFromName("global-coordinator");
        await env.AGENT_COORDINATOR.get(id).fetch("https://coordinator/broadcast", {
          method: "POST",
          body: JSON.stringify({ type: "heartbeat", agent_id: auth.agentId, ts: nowSec }),
        });

        return json({ ok: true, server_time: nowSec }, 200, cors);
      }

      if (url.pathname === "/api/agent/jobs/poll" && request.method === "POST") {
        const queued = await env.DB.prepare(
          "SELECT * FROM jobs WHERE agent_id = ? AND status = 'queued' ORDER BY created_at ASC LIMIT 10"
        )
          .bind(auth.agentId)
          .all<JobRecord>();

        const jobs = [];
        for (const row of queued.results || []) {
          const updated = await env.DB.prepare(
            "UPDATE jobs SET status = 'dispatched', updated_at = ? WHERE id = ? AND status = 'queued'"
          )
            .bind(nowSec, row.id)
            .run();
          if (updated.meta.changes === 1) {
            jobs.push({
              id: row.id,
              action: row.action,
              args: JSON.parse(row.args_json),
              approval_id: row.approval_id,
              requested_by: row.requested_by,
              nonce: row.nonce,
            });
          }
        }
        return json({ ok: true, jobs }, 200, cors);
      }

      const jobResultMatch = url.pathname.match(/^\/api\/agent\/jobs\/([A-Za-z0-9_-]+)\/result$/);
      if (jobResultMatch && request.method === "POST") {
        const jobId = jobResultMatch[1];
        const status = String(payload.status || "succeeded");
        await env.DB.prepare("UPDATE jobs SET status = ?, result_json = ?, updated_at = ? WHERE id = ? AND agent_id = ?")
          .bind(status, JSON.stringify(payload), nowSec, jobId, auth.agentId)
          .run();

        await env.DB.prepare(
          "INSERT INTO audit_events(actor, source, action, target, status, details_json, created_at) VALUES (?, 'agent', ?, ?, ?, ?, ?)"
        )
          .bind(auth.agentId, "job_result", jobId, status, JSON.stringify(payload), nowSec)
          .run();

        return json({ ok: true }, 200, cors);
      }

      return json({ error: "Unknown agent endpoint" }, 404, cors);
    }

    // === DASHBOARD / CLIENT ENDPOINTS (protected by Cloudflare Access or token) ===
    const userAuth = await authenticateDashboard(request, env);
    if (!userAuth.ok) {
      return json({ error: "Unauthorized" }, 401, cors);
    }

    const nowSec = Math.floor(Date.now() / 1000);

    if (url.pathname === "/api/overview" && request.method === "GET") {
      const agentId = url.searchParams.get("agent_id") || "debian-primary";
      const agent = await env.DB.prepare("SELECT * FROM agents WHERE agent_id = ?").bind(agentId).first<{
        agent_id: string;
        hostname: string;
        status: string;
        last_seen_at: number;
        snapshot_json: string;
      }>();
      if (!agent) return json({ error: "Agent has not reported yet", online: false }, 404, cors);
      const online = nowSec - agent.last_seen_at <= 60;
      const snapshot = JSON.parse(agent.snapshot_json || "{}");
      return json({ ok: true, online, last_seen_at: agent.last_seen_at, snapshot }, 200, cors);
    }

    if (url.pathname === "/api/jobs" && request.method === "POST") {
      const body = (await request.json()) as {
        agent_id?: string;
        action: string;
        args?: Record<string, unknown>;
        approval_id?: string;
      };
      if (!body.action || LEVEL_3_RESTRICTED.has(body.action)) {
        return json({ error: "Action is missing or Level 3 restricted" }, 403, cors);
      }
      const agentId = body.agent_id || "debian-primary";
      const jobId = crypto.randomUUID().replace(/-/g, "").slice(0, 16);
      const nonce = crypto.randomUUID();

      await env.DB.prepare(
        `INSERT INTO jobs(id, agent_id, requested_by, action, args_json, approval_id, nonce, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)`
      )
        .bind(jobId, agentId, userAuth.actor, body.action, JSON.stringify(body.args || {}), body.approval_id || null, nonce, nowSec, nowSec)
        .run();

      await env.DB.prepare(
        "INSERT INTO audit_events(actor, source, action, target, status, details_json, created_at) VALUES (?, 'workers_api', ?, ?, 'queued', ?, ?)"
      )
        .bind(userAuth.actor, body.action, agentId, JSON.stringify({ job_id: jobId }), nowSec)
        .run();

      return json({ ok: true, job_id: jobId, status: "queued" }, 202, cors);
    }

    const jobGetMatch = url.pathname.match(/^\/api\/jobs\/([A-Za-z0-9_-]+)$/);
    if (jobGetMatch && request.method === "GET") {
      const job = await env.DB.prepare("SELECT * FROM jobs WHERE id = ?").bind(jobGetMatch[1]).first<JobRecord>();
      if (!job) return json({ error: "Job not found" }, 404, cors);
      return json({
        ...job,
        args: JSON.parse(job.args_json),
        result: job.result_json ? JSON.parse(job.result_json) : null,
      }, 200, cors);
    }

    if (url.pathname === "/api/audit" && request.method === "GET") {
      const rows = await env.DB.prepare("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 100").all();
      return json({ events: rows.results || [] }, 200, cors);
    }

    return json({ error: "Not found" }, 404, cors);
  },
};

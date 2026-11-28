"""Local loopback HTTP API (127.0.0.1) and outbound Cloudflare Workers sync client."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from typing import Any

import aiohttp
from aiohttp import web

import config
import docker_manager
import network_manager
import server_monitor
from core import security_audit
from core.ai_engine import AIEngine
from core.database import Database, get_database
from core.incident_manager import IncidentManager
from core.permissions import PermissionEngine
from core.security import constant_time_equals, redact_secrets, sign_hmac_request

logger = logging.getLogger(__name__)
ACTOR_KEY = web.RequestKey("actor", str)


class LocalAgentServer:
    """
    Lightweight aiohttp HTTP server bound exclusively to 127.0.0.1 (never exposed publicly).
    Served locally or through Cloudflare Tunnel + Access.
    """

    def __init__(
        self,
        db: Database | None = None,
        ai_engine: AIEngine | None = None,
        incident_manager: IncidentManager | None = None,
    ):
        self.db = db or get_database()
        self.permissions = PermissionEngine(db=self.db, default_approval_ttl=getattr(config, "APPROVAL_TTL_SECONDS", 300))
        self.ai_engine = ai_engine or AIEngine(db=self.db)
        self.tools = self.ai_engine.registry
        self.incidents = incident_manager or IncidentManager(db=self.db, permission_engine=self.permissions)
        self.app = self._build_app()
        self._runner: web.AppRunner | None = None

    def _is_authorized(self, request: web.Request) -> tuple[bool, str]:
        # 1. Cloudflare Access authenticated user header (when proxied behind Cloudflare Tunnel + Access)
        cf_email = request.headers.get("Cf-Access-Authenticated-User-Email", "").strip()
        if cf_email and request.headers.get("Cf-Access-Jwt-Assertion"):
            return True, f"cf:{cf_email}"

        # 2. Bearer / Dashboard token
        expected = getattr(config, "DASHBOARD_AUTH_TOKEN", "")
        if not expected:
            return False, ""
        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        elif request.headers.get("X-Dashboard-Token"):
            token = request.headers.get("X-Dashboard-Token", "").strip()
        if token and constant_time_equals(token, expected):
            return True, "dashboard:token"
        return False, ""

    @web.middleware
    async def _auth_and_cors_middleware(self, request: web.Request, handler):
        origin = request.headers.get("Origin", "")
        allowed_origins = set(getattr(config, "DASHBOARD_CORS_ORIGINS", []))
        cors_headers: dict[str, str] = {}
        if origin and (origin in allowed_origins or "*" in allowed_origins):
            cors_headers = {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Dashboard-Token",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            }

        if request.method == "OPTIONS":
            return web.Response(status=204, headers=cors_headers)

        if request.path != "/health":
            ok, actor = self._is_authorized(request)
            if not ok:
                return web.json_response({"error": "Unauthorized"}, status=401, headers=cors_headers)
            request[ACTOR_KEY] = actor

        resp = await handler(request)
        resp.headers.update(cors_headers)
        return resp

    def _build_app(self) -> web.Application:
        app = web.Application(middlewares=[self._auth_and_cors_middleware])
        app.router.add_get("/health", self.handle_health)
        app.router.add_get("/api/overview", self.handle_overview)
        app.router.add_get("/api/docker", self.handle_docker_list)
        app.router.add_get("/api/docker/{container_id}/logs", self.handle_docker_logs)
        app.router.add_post("/api/docker/{container_id}/{action}", self.handle_docker_action)
        app.router.add_get("/api/services", self.handle_services_list)
        app.router.add_get("/api/services/{service_name}/logs", self.handle_service_logs)
        app.router.add_post("/api/services/{service_name}/{action}", self.handle_service_action)
        app.router.add_get("/api/processes", self.handle_processes)
        app.router.add_get("/api/network", self.handle_network)
        app.router.add_get("/api/security", self.handle_security)
        app.router.add_get("/api/incidents", self.handle_incidents)
        app.router.add_post("/api/incidents/{incident_id}/resolve", self.handle_incident_resolve)
        app.router.add_get("/api/approvals", self.handle_approvals)
        app.router.add_post("/api/approvals/{approval_id}/decide", self.handle_approval_decide)
        app.router.add_get("/api/audit", self.handle_audit)
        app.router.add_get("/api/ai/history", self.handle_ai_history)
        app.router.add_post("/api/ai/chat", self.handle_ai_chat)
        return app

    async def handle_health(self, _: web.Request) -> web.Response:
        return web.json_response({
            "status": "ok",
            "agent_id": getattr(config, "AGENT_ID", "debian-primary"),
            "timestamp": time.time(),
        })

    async def handle_overview(self, request: web.Request) -> web.Response:
        res = await self.tools.execute_tool("get_system_health", {}, actor=request[ACTOR_KEY], channel="dashboard")
        history = self.db.get_metrics_history(limit=120)
        return web.json_response({"health": res.get("result", {}), "history": history})

    async def handle_docker_list(self, request: web.Request) -> web.Response:
        res = await self.tools.execute_tool("list_containers", {}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", {}))

    async def handle_docker_logs(self, request: web.Request) -> web.Response:
        cid = request.match_info["container_id"]
        tail = int(request.query.get("tail", "60"))
        res = await self.tools.execute_tool("get_container_logs", {"container_id": cid, "tail": tail}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", res))

    async def handle_docker_action(self, request: web.Request) -> web.Response:
        cid = request.match_info["container_id"]
        action = request.match_info["action"]
        if action not in ("start", "stop", "restart"):
            return web.json_response({"error": "Invalid container action"}, status=400)
        body = await request.json() if request.can_read_body else {}
        approval_id = (body or {}).get("approval_id")
        res = await self.tools.execute_tool(
            f"{action}_container",
            {"container_id": cid, "reason": (body or {}).get("reason", f"Dashboard {action} request")},
            actor=request[ACTOR_KEY],
            channel="dashboard",
            approval_id=approval_id,
        )
        return web.json_response(res)

    async def handle_services_list(self, request: web.Request) -> web.Response:
        res = await self.tools.execute_tool("list_services", {}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", {}))

    async def handle_service_logs(self, request: web.Request) -> web.Response:
        svc = request.match_info["service_name"]
        lines = int(request.query.get("lines", "50"))
        res = await self.tools.execute_tool("get_service_logs", {"service_name": svc, "lines": lines}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", res))

    async def handle_service_action(self, request: web.Request) -> web.Response:
        svc = request.match_info["service_name"]
        action = request.match_info["action"]
        if action not in ("start", "stop", "restart"):
            return web.json_response({"error": "Invalid service action"}, status=400)
        body = await request.json() if request.can_read_body else {}
        approval_id = (body or {}).get("approval_id")
        res = await self.tools.execute_tool(
            f"{action}_service",
            {"service_name": svc, "reason": (body or {}).get("reason", f"Dashboard {action} request")},
            actor=request[ACTOR_KEY],
            channel="dashboard",
            approval_id=approval_id,
        )
        return web.json_response(res)

    async def handle_processes(self, request: web.Request) -> web.Response:
        limit = int(request.query.get("limit", "15"))
        res = await self.tools.execute_tool("get_top_processes", {"limit": limit}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", {}))

    async def handle_network(self, request: web.Request) -> web.Response:
        res = await self.tools.execute_tool("get_network_status", {}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", {}))

    async def handle_security(self, request: web.Request) -> web.Response:
        res = await self.tools.execute_tool("run_security_audit", {}, actor=request[ACTOR_KEY], channel="dashboard")
        return web.json_response(res.get("result", {}))

    async def handle_incidents(self, _: web.Request) -> web.Response:
        return web.json_response({"incidents": self.incidents.list_incidents(limit=50)})

    async def handle_incident_resolve(self, request: web.Request) -> web.Response:
        inc_id = request.match_info["incident_id"]
        ok = self.incidents.resolve_incident_by_id(inc_id)
        if ok:
            self.db.record_audit_log(request[ACTOR_KEY], "dashboard", "resolve_incident", inc_id, 1, "resolved")
        return web.json_response({"ok": ok})

    async def handle_approvals(self, _: web.Request) -> web.Response:
        return web.json_response({"approvals": self.permissions.list_pending_approvals()})

    async def handle_approval_decide(self, request: web.Request) -> web.Response:
        aid = request.match_info["approval_id"]
        body = await request.json()
        approve = bool(body.get("approve", False))
        ok, msg, item = self.permissions.decide_approval(aid, actor=request[ACTOR_KEY], approve=approve)
        if not ok or not item:
            return web.json_response({"ok": False, "error": msg}, status=400)
        if not approve:
            return web.json_response({"ok": True, "approval": item, "executed": False})
        exec_res = await self.tools.execute_tool(
            item["action"],
            item["args"],
            actor=request[ACTOR_KEY],
            channel="dashboard",
            approval_id=aid,
        )
        return web.json_response({"ok": True, "approval": self.permissions.get_approval(aid), "executed": True, "execution": exec_res})

    async def handle_audit(self, request: web.Request) -> web.Response:
        limit = int(request.query.get("limit", "100"))
        return web.json_response({"logs": self.db.list_audit_logs(limit=limit)})

    async def handle_ai_history(self, request: web.Request) -> web.Response:
        user_ref = request.query.get("user_ref", "owner")
        return web.json_response({"history": self.db.get_conversation_history("dashboard", user_ref, limit=30)})

    async def handle_ai_chat(self, request: web.Request) -> web.Response:
        body = await request.json()
        prompt = str(body.get("message", "")).strip()
        user_ref = str(body.get("user_ref", "owner"))
        if not prompt:
            return web.json_response({"error": "Message is required"}, status=400)
        resp = await self.ai_engine.ask(prompt, user_ref=user_ref, channel="dashboard")
        return web.json_response({
            "reply": resp.reply,
            "plan": resp.plan,
            "tool_events": resp.tool_events,
            "pending_approvals": resp.pending_approvals,
            "provider": resp.provider,
        })

    async def start(self, host: str | None = None, port: int | None = None) -> None:
        bind_host = host or getattr(config, "LOCAL_API_HOST", "127.0.0.1")
        if bind_host not in ("127.0.0.1", "localhost", "::1"):
            logger.warning("Refusing non-loopback bind '%s'; forcing 127.0.0.1 for security.", bind_host)
            bind_host = "127.0.0.1"
        bind_port = port if port is not None else getattr(config, "LOCAL_API_PORT", 8787)
        self._runner = web.AppRunner(self.app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, bind_host, bind_port)
        await site.start()
        logger.info("Local Agent API listening on http://%s:%d", bind_host, bind_port)

    async def stop(self) -> None:
        if self._runner:
            await self._runner.cleanup()
            self._runner = None


class CloudflareAgentClient:
    """
    Outbound-only HTTPS sync client communicating with Cloudflare Workers API.
    Signs every request with HMAC-SHA256 + timestamp + nonce and deduplicates pulled jobs.
    """

    def __init__(self, db: Database | None = None, ai_engine: AIEngine | None = None, incident_manager: IncidentManager | None = None):
        self.db = db or get_database()
        self.ai_engine = ai_engine or AIEngine(db=self.db)
        self.tools = self.ai_engine.registry
        self.incidents = incident_manager or IncidentManager(db=self.db, permission_engine=self.tools.permissions)

    @property
    def is_configured(self) -> bool:
        return bool(getattr(config, "CLOUDFLARE_API_URL", "") and getattr(config, "AGENT_SHARED_SECRET", ""))

    async def _signed_post(self, session: aiohttp.ClientSession, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        base_url = config.CLOUDFLARE_API_URL.rstrip("/")
        secret = config.AGENT_SHARED_SECRET
        agent_id = getattr(config, "AGENT_ID", "debian-primary")
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = str(int(time.time()))
        nonce = uuid.uuid4().hex
        sig = sign_hmac_request(secret, "POST", path, ts, nonce, body)
        headers = {
            "Content-Type": "application/json",
            "X-Agent-Id": agent_id,
            "X-Agent-Timestamp": ts,
            "X-Agent-Nonce": nonce,
            "X-Agent-Signature": sig,
        }
        async with session.post(f"{base_url}{path}", data=body, headers=headers) as resp:
            try:
                data = await resp.json(content_type=None)
            except Exception:
                data = {"raw": await resp.text()}
            return resp.status, data if isinstance(data, dict) else {"data": data}

    async def sync_once(self, session: aiohttp.ClientSession | None = None) -> dict[str, Any]:
        if not self.is_configured:
            return {"skipped": True, "reason": "Cloudflare gateway not configured"}

        own_session = session is None
        if own_session:
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))

        try:
            health_res = await self.tools.execute_tool("get_system_health", {}, actor="agent:sync", channel="cloudflare")
            containers_res = await self.tools.execute_tool("list_containers", {}, actor="agent:sync", channel="cloudflare")
            services_res = await self.tools.execute_tool("list_services", {}, actor="agent:sync", channel="cloudflare")

            heartbeat_payload = {
                "agent_id": getattr(config, "AGENT_ID", "debian-primary"),
                "timestamp": int(time.time()),
                "health": health_res.get("result", {}),
                "containers": containers_res.get("result", {}).get("containers", []),
                "services": services_res.get("result", {}).get("monitored_services", []),
                "open_incidents": self.incidents.list_incidents(limit=20, include_resolved=False),
                "pending_approvals": self.tools.permissions.list_pending_approvals(),
            }
            hb_status, hb_data = await self._signed_post(session, "/api/agent/heartbeat", heartbeat_payload)

            poll_status, poll_data = await self._signed_post(session, "/api/agent/jobs/poll", {"agent_id": heartbeat_payload["agent_id"]})
            jobs_processed = 0
            if poll_status == 200:
                for job in poll_data.get("jobs", []):
                    job_id = str(job.get("id", ""))
                    nonce = str(job.get("nonce") or job_id)
                    if not job_id or not self.db.consume_nonce(f"cfjob:{nonce}", ttl_seconds=3600):
                        continue
                    action = str(job.get("action", ""))
                    args = job.get("args") if isinstance(job.get("args"), dict) else {}
                    approval_id = job.get("approval_id")
                    requested_by = str(job.get("requested_by", "cloudflare"))

                    if action == "ai_chat":
                        ai_resp = await self.ai_engine.ask(str(args.get("message", "")), user_ref=requested_by, channel="cloudflare")
                        result_payload = {
                            "status": "succeeded",
                            "result": {
                                "reply": ai_resp.reply,
                                "plan": ai_resp.plan,
                                "tool_events": ai_resp.tool_events,
                                "pending_approvals": ai_resp.pending_approvals,
                            },
                        }
                    else:
                        result_payload = await self.tools.execute_tool(
                            action,
                            args,
                            actor=requested_by,
                            channel="cloudflare",
                            approval_id=approval_id,
                        )
                    await self._signed_post(session, f"/api/agent/jobs/{job_id}/result", result_payload)
                    jobs_processed += 1

            return {"ok": hb_status < 400, "heartbeat_status": hb_status, "jobs_processed": jobs_processed, "hb": hb_data}
        except Exception as e:
            logger.warning("Cloudflare sync error: %s", redact_secrets(str(e)))
            return {"ok": False, "error": redact_secrets(str(e))}
        finally:
            if own_session and session:
                await session.close()

    async def run_loop(self) -> None:
        if not self.is_configured:
            logger.info("Cloudflare outbound agent sync disabled (CLOUDFLARE_API_URL or AGENT_SHARED_SECRET not set).")
            return
        backoff = getattr(config, "AGENT_POLL_INTERVAL", 5)
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as session:
            while True:
                try:
                    res = await self.sync_once(session=session)
                    if res.get("ok"):
                        backoff = getattr(config, "AGENT_POLL_INTERVAL", 5)
                    else:
                        backoff = min(60, backoff * 2)
                    await asyncio.sleep(backoff)
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error("Unexpected error in Cloudflare sync loop: %s", redact_secrets(str(e)))
                    await asyncio.sleep(min(60, backoff))

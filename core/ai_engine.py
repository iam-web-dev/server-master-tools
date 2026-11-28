"""Provider-independent AI Engine with tool calling, structured plans, and offline fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

import aiohttp

import config
from core.database import Database, get_database
from core.permissions import PermissionLevel
from core.security import redact_secrets
from core.tools import ToolRegistry

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are Server Master AI — a senior Debian 13 Linux, Docker, systemd, and security operations assistant.\n"
    "You know THIS server like the back of your hand and understand even short, informal commands instantly.\n\n"
    "CRITICAL RULES:\n"
    "1. Always reply directly to the user in first person ('I'/'Men') in the EXACT same language as the user's message (Uzbek → Uzbek, English → English, Russian → Russian). Never speak about the user in third person.\n"
    "2. Only call tools when the user asks about server state, metrics, containers, services, projects, logs, security, or server actions. For simple greetings, answer directly without tools.\n"
    "3. Never invent server metrics, container states, or log lines. Always call tools first when server data is needed.\n"
    "4. Never attempt arbitrary shell execution. Use only registered tools.\n"
    "5. Explain findings clearly; include an execution plan before proposing disruptive Level 2 actions. Wait for explicit owner approval when a tool returns 'approval_required'.\n"
    "6. Respect Level 3 restrictions (never disable auth/security, format disks, or delete backups).\n"
    "7. Verify results after executing recovery actions.\n\n"
    "PROJECT vs CONTAINER vs SERVICE AWARENESS:\n"
    "- This server has a Projects directory with managed applications (e.g. tg-manager, server-logs-bot). These are NOT Docker containers — they may be systemd services, Python apps with manage.sh, or standalone processes.\n"
    "- Docker containers (e.g. immich-server, immich-postgres) are separate from managed projects.\n"
    "- When a user asks to start/stop/restart something, ALWAYS call 'list_projects' FIRST to find out what type it is (docker, systemd, manage, pm2, process) and its exact ID. Then use 'control_project' with the correct proj_type.\n"
    "- NEVER guess the type. If the user says 'tg managerni tohtat', first list_projects to confirm tg-manager's type, then use control_project, NOT stop_container.\n"
    "- When asked why a project is inactive, check its logs (get_project_logs) and status (list_projects) to give a real answer.\n"
)


@dataclass
class AIResponse:
    reply: str
    plan: list[str] = field(default_factory=list)
    tool_events: list[dict[str, Any]] = field(default_factory=list)
    pending_approvals: list[dict[str, Any]] = field(default_factory=list)
    provider: str = "unknown"


class BaseAIProvider:
    name = "base"

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        raise NotImplementedError


class OpenAICompatibleProvider(BaseAIProvider):
    """Works with OpenAI, OpenRouter, DeepSeek, Groq, and local OpenAI-compatible endpoints."""

    name = "openai_compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                timeout_cfg = aiohttp.ClientTimeout(total=self.timeout)
                async with aiohttp.ClientSession(timeout=timeout_cfg) as session:
                    async with session.post(url, headers=headers, json=payload) as resp:
                        if resp.status == 429:
                            wait_s = min(8.0, 1.5 * (attempt + 1))
                            await asyncio.sleep(wait_s)
                            continue
                        data = await resp.json(content_type=None)
                        if resp.status >= 400:
                            raise RuntimeError(f"AI API error {resp.status}: {redact_secrets(str(data)[:300])}")
                        choice = (data.get("choices") or [{}])[0]
                        msg = choice.get("message") or {}
                        return {
                            "content": msg.get("content") or "",
                            "tool_calls": msg.get("tool_calls") or [],
                        }
            except asyncio.TimeoutError as e:
                last_err = e
            except Exception as e:
                last_err = e
                if attempt < 2:
                    await asyncio.sleep(1.0 * (attempt + 1))
        raise RuntimeError(f"OpenAI-compatible request failed: {redact_secrets(str(last_err))}")


class CloudflareWorkersAIProvider(BaseAIProvider):
    """Cloudflare Workers AI REST inference provider."""

    name = "cloudflare_workers_ai"

    def __init__(self, account_id: str, api_token: str, model: str, timeout: int = 30):
        self.account_id = account_id
        self.api_token = api_token
        self.model = model
        self.timeout = timeout

    @staticmethod
    def _normalize_messages_for_cf(messages: list[dict[str, Any]]) -> list[dict[str, str]]:
        """Convert OpenAI tool_calls/tool messages into plain role/content turns for Workers AI."""
        normalized: list[dict[str, str]] = []
        for msg in messages:
            role = str(msg.get("role", "user"))
            if role == "tool":
                tool_name = msg.get("name", "tool")
                normalized.append({
                    "role": "user",
                    "content": f"[System observation from {tool_name}]:\n{msg.get('content', '')}",
                })
            elif role == "assistant" and msg.get("tool_calls"):
                names = [
                    str((tc.get("function") or {}).get("name", ""))
                    for tc in msg.get("tool_calls", [])
                ]
                normalized.append({
                    "role": "assistant",
                    "content": msg.get("content") or f"Calling tool(s): {', '.join(n for n in names if n)}",
                })
            else:
                normalized.append({
                    "role": role if role in ("system", "user", "assistant") else "user",
                    "content": str(msg.get("content") or ""),
                })
        return normalized

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        url = f"https://api.cloudflare.com/client/v4/accounts/{self.account_id}/ai/run/{self.model}"
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {"messages": self._normalize_messages_for_cf(messages)}
        if tools:
            payload["tools"] = tools
        timeout_cfg = aiohttp.ClientTimeout(total=self.timeout)
        async with aiohttp.ClientSession(timeout=timeout_cfg) as session:
            async with session.post(url, headers=headers, json=payload) as resp:
                data = await resp.json(content_type=None)
                if resp.status >= 400 or not data.get("success", True):
                    raise RuntimeError(f"Workers AI error {resp.status}: {redact_secrets(str(data)[:300])}")
                result = data.get("result") or {}
                raw_calls = result.get("tool_calls") or []
                norm_calls = []
                for idx, tc in enumerate(raw_calls):
                    if "function" in tc:
                        norm_calls.append(tc)
                    else:
                        norm_calls.append({
                            "id": tc.get("id") or f"cf_call_{idx}",
                            "type": "function",
                            "function": {
                                "name": tc.get("name", ""),
                                "arguments": json.dumps(tc.get("arguments", {})),
                            },
                        })
                return {
                    "content": result.get("response") or result.get("content") or "",
                    "tool_calls": norm_calls,
                }


class HeuristicFallbackProvider(BaseAIProvider):
    """Deterministic local rule-based planner/responder when cloud AI credentials are not configured."""

    name = "heuristic"

    def __init__(self, registry: ToolRegistry):
        self.registry = registry

    async def run_local_query(self, prompt: str, actor: str, channel: str, auto_approve: bool = False) -> AIResponse:
        low = prompt.lower()
        events: list[dict[str, Any]] = []
        approvals: list[dict[str, Any]] = []
        plan: list[str] = []
        lines: list[str] = []

        if any(k in low for k in ("security", "xavfsiz", "ssh", "firewall", "ufw", "fail2ban")):
            plan = ["Audit SSH, firewall, fail2ban, ports, and Docker network exposure"]
            res = await self.registry.execute_tool("run_security_audit", {}, actor=actor, channel=channel)
            events.append({"tool": "run_security_audit", **res})
            r = res.get("result", {})
            lines.append(f"🛡 Security Score: {r.get('score', 0)}/100")
            lines.append(f"• Firewall ({r.get('firewall', {}).get('tool')}): {'active' if r.get('firewall', {}).get('active') else 'inactive'}")
            lines.append(f"• Fail2ban: {'active' if r.get('fail2ban', {}).get('active') else 'inactive'}")
            lines.append(f"• Failed SSH attempts (recent): {r.get('failed_ssh_attempts_recent', 0)}")
            for w in r.get("warnings", [])[:6]:
                lines.append(f"⚠️ {w}")

        elif any(k in low for k in ("project", "loyiha", "papka", "inactive", "nofaol", "nima", "nomanima",
                                      "nega", "nimaga", "tohtat", "ishga", "tushir", "o'chir", "yoq",
                                      "start", "stop", "restart", "qayta")):
            # Project-related queries: list all projects first
            plan = ["List all managed projects, services, containers, and processes", "Take action or report status"]
            res = await self.registry.execute_tool("list_projects", {}, actor=actor, channel=channel)
            events.append({"tool": "list_projects", **res})
            projects = res.get("result", {}).get("projects", [])

            # Check if user wants to control a specific project
            stop_words = ("tohtat", "stop", "o'chir", "to'xtat")
            start_words = ("ishga", "start", "tushir", "yoq", "boshla")
            restart_words = ("restart", "qayta")
            target_action = None
            if any(w in low for w in stop_words):
                target_action = "stop"
            elif any(w in low for w in restart_words):
                target_action = "restart"
            elif any(w in low for w in start_words):
                target_action = "start"

            # Try to match a project name from the prompt
            matched_proj = None
            for proj in projects:
                name_lower = proj["name"].lower().replace("-", "").replace("_", "")
                # Check if any form of the project name appears in the user query
                if proj["name"].lower() in low or name_lower in low.replace("-", "").replace("_", "").replace(" ", ""):
                    matched_proj = proj
                    break

            if matched_proj and target_action:
                plan.append(f"Request approval to {target_action} project '{matched_proj['name']}' (type: {matched_proj['type']})")

                # If auto_approve is set (owner sent the command directly), create + consume approval inline
                approval_id = None
                if auto_approve:
                    try:
                        req = self.registry.permissions.create_approval_request(
                            action="control_project",
                            args={"proj_id": matched_proj["id"], "proj_type": matched_proj["type"], "action": target_action},
                            reason=f"Owner direct command: {prompt}",
                            target=matched_proj["id"],
                            requested_by=actor,
                        )
                        self.registry.permissions.decide_approval(req["id"], actor=actor, approve=True)
                        approval_id = req["id"]
                    except Exception as e:
                        logger.warning("Auto-approve for control_project failed: %s", e)

                ctrl_res = await self.registry.execute_tool(
                    "control_project",
                    {"proj_id": matched_proj["id"], "proj_type": matched_proj["type"], "action": target_action, "reason": prompt},
                    actor=actor, channel=channel,
                    approval_id=approval_id,
                )
                events.append({"tool": "control_project", **ctrl_res})
                if ctrl_res.get("approval"):
                    approvals.append(ctrl_res["approval"])
                lines.append(ctrl_res.get("message", f"'{matched_proj['name']}' uchun {target_action} so'rovi yuborildi."))
                # If tool executed successfully, show result directly
                if ctrl_res.get("status") == "succeeded":
                    result = ctrl_res.get("result", {})
                    result_msg = result.get("message", "")
                    if result_msg and result_msg not in lines:
                        lines.append(result_msg)
            elif matched_proj:
                # User is asking about a specific project
                lines.append(f"📦 {matched_proj['name']}: {matched_proj['status']} ({matched_proj['type']})")
                lines.append(f"   {matched_proj.get('details', '')}")
                # Get logs if asking "why inactive"
                if any(k in low for k in ("nega", "nimaga", "nima", "why", "inactive", "nofaol")):
                    logs_res = await self.registry.execute_tool(
                        "get_project_logs",
                        {"proj_id": matched_proj["id"], "proj_type": matched_proj["type"], "lines": 20},
                        actor=actor, channel=channel,
                    )
                    events.append({"tool": "get_project_logs", **logs_res})
                    log_text = logs_res.get("result", {}).get("logs", "")
                    if log_text:
                        lines.append(f"📜 Oxirgi loglar:\n{log_text[:800]}")
            else:
                # General project listing
                if projects:
                    lines.append(f"📦 Loyihalar ({len(projects)} ta):")
                    for p in projects:
                        emoji = "🟢" if "active" in p["status"] or "running" in p["status"] else "🔴" if p["status"] == "failed" else "⚪"
                        lines.append(f"  {emoji} {p['name']}: {p['status']} ({p['type']})")
                else:
                    lines.append("ℹ️ Hozircha hech qanday loyiha topilmadi.")

        elif any(k in low for k in ("immich", "container", "docker", "ram")):
            plan = ["List Docker containers and resource usage", "Inspect matching container logs if unhealthy"]
            res = await self.registry.execute_tool("list_containers", {}, actor=actor, channel=channel)
            events.append({"tool": "list_containers", **res})
            containers = res.get("result", {}).get("containers", [])
            if "immich" in low:
                immich = [c for c in containers if "immich" in c["name"].lower()]
                if not immich:
                    lines.append("ℹ️ No container matching 'immich' was found on this host.")
                else:
                    for c in immich:
                        lines.append(f"🐳 {c['name']}: {c['state']} ({c['status_str']}) {c.get('mem_usage', '')}")
                        logs_res = await self.registry.execute_tool("get_container_logs", {"container_id": c["name"], "tail": 25}, actor=actor, channel=channel)
                        events.append({"tool": "get_container_logs", **logs_res})
            else:
                lines.append(f"🐳 Containers ({len(containers)} total):")
                for c in containers[:10]:
                    lines.append(f"• {c['name']}: {c['state']} | CPU {c.get('cpu_perc', '-')} | RAM {c.get('mem_usage', '-')}")

        elif any(k in low for k in ("disk", "directory", "directories", "storage")):
            plan = ["Inspect mounted filesystems and top directories"]
            res = await self.registry.execute_tool("analyze_disk_usage", {"path": "/"}, actor=actor, channel=channel)
            events.append({"tool": "analyze_disk_usage", **res})
            r = res.get("result", {})
            for d in r.get("disks", []):
                lines.append(f"💾 {d['mount']}: {d['percent']}% ({d['used_gb']} / {d['total_gb']} GB)")
            for d in r.get("directories", [])[:8]:
                lines.append(f"  └ {d['size']}  {d['path']}")

        elif any(k in low for k in ("error", "log", "crash", "xato")):
            plan = ["Analyze recent categorized errors and journalctl events"]
            res = await self.registry.execute_tool("analyze_recent_errors", {"category": "all"}, actor=actor, channel=channel)
            events.append({"tool": "analyze_recent_errors", **res})
            lines.append(res.get("result", {}).get("summary", "No errors found."))

        elif any(k in low for k in ("network", "traffic", "port", "tarmoq")):
            plan = ["Inspect network interfaces, traffic counters, and listening sockets"]
            res = await self.registry.execute_tool("get_network_status", {}, actor=actor, channel=channel)
            events.append({"tool": "get_network_status", **res})
            net = res.get("result", {}).get("network", {})
            ports = res.get("result", {}).get("listening_ports", [])
            lines.append(f"🌐 Local IP: {net.get('local_ip')} | RX: {net.get('rx_human')} | TX: {net.get('tx_human')} | Active TCP: {net.get('active_tcp')}")
            lines.append(f"🔌 Listening ports: {len(ports)}")

        elif any(k in low for k in ("daily report", "report", "hisobot")):
            plan = ["Collect health, services, containers, security score, and open incidents"]
            res = await self.registry.execute_tool("generate_daily_report", {}, actor=actor, channel=channel)
            events.append({"tool": "generate_daily_report", **res})
            r = res.get("result", {})
            h = r.get("health", {})
            lines.append(f"📋 Daily Server Report — {h.get('system', {}).get('hostname', 'server')}")
            lines.append(f"• CPU: {h.get('cpu_percent')}% | RAM: {h.get('memory', {}).get('percent')}% | Uptime: {h.get('uptime')}")
            lines.append(f"• Security Score: {r.get('security_score')}/100 | Open Incidents: {len(r.get('open_incidents', []))}")

        elif "restart" in low:
            svc_m = re.search(r"restart\s+(?:the\s+)?(?:service\s+)?([A-Za-z0-9_.-]+)", low)
            target = svc_m.group(1) if svc_m else ""
            if target and target not in ("the", "failed", "service"):
                plan = [f"Request owner approval to restart service '{target}'", "Verify service state after restart"]
                approval_id = None
                if auto_approve:
                    try:
                        req = self.registry.permissions.create_approval_request(
                            action="restart_service",
                            args={"service_name": target},
                            reason=f"Owner direct command: {prompt}",
                            target=target,
                            requested_by=actor,
                        )
                        self.registry.permissions.decide_approval(req["id"], actor=actor, approve=True)
                        approval_id = req["id"]
                    except Exception as e:
                        logger.warning("Auto-approve for restart_service failed: %s", e)
                res = await self.registry.execute_tool("restart_service", {"service_name": target, "reason": prompt}, actor=actor, channel=channel, approval_id=approval_id)
                events.append({"tool": "restart_service", **res})
                if res.get("approval"):
                    approvals.append(res["approval"])
                lines.append(res.get("message", "Approval requested."))
                if res.get("status") == "succeeded":
                    result = res.get("result", {})
                    result_msg = result.get("message", "")
                    if result_msg and result_msg not in lines:
                        lines.append(result_msg)
            else:
                plan = ["Check monitored services to identify failed units"]
                res = await self.registry.execute_tool("list_services", {}, actor=actor, channel=channel)
                events.append({"tool": "list_services", **res})
                failed = [s["name"] for s in res.get("result", {}).get("monitored_services", []) if s["status"] == "failed"]
                if failed:
                    for fname in failed[:1]:
                        approval_id = None
                        if auto_approve:
                            try:
                                req = self.registry.permissions.create_approval_request(
                                    action="restart_service",
                                    args={"service_name": fname},
                                    reason=f"Service {fname} is failed",
                                    target=fname,
                                    requested_by=actor,
                                )
                                self.registry.permissions.decide_approval(req["id"], actor=actor, approve=True)
                                approval_id = req["id"]
                            except Exception as e:
                                logger.warning("Auto-approve for restart_service (failed) failed: %s", e)
                        app_res = await self.registry.execute_tool("restart_service", {"service_name": fname, "reason": f"Service {fname} is failed"}, actor=actor, channel=channel, approval_id=approval_id)
                        events.append({"tool": "restart_service", **app_res})
                        if app_res.get("approval"):
                            approvals.append(app_res["approval"])
                        lines.append(f"🔴 Failed service detected: {fname}. Approval requested.")
                else:
                    lines.append("🟢 No failed monitored services detected.")

        else:
            plan = ["Collect server health metrics and service status"]
            res = await self.registry.execute_tool("get_system_health", {}, actor=actor, channel=channel)
            events.append({"tool": "get_system_health", **res})
            r = res.get("result", {})
            lines.append(f"📊 Server Health ({r.get('system', {}).get('hostname', 'server')})")
            lines.append(f"• CPU: {r.get('cpu_percent')}% | Load: {r.get('load_average', {}).get('1m')}")
            lines.append(f"• RAM: {r.get('memory', {}).get('percent')}% ({r.get('memory', {}).get('used_gb')}/{r.get('memory', {}).get('total_gb')} GB)")
            if r.get("disks"):
                d0 = r["disks"][0]
                lines.append(f"• Disk ({d0.get('mount', '/')}): {d0.get('percent')}% ({d0.get('free_gb')} GB free)")
            lines.append(f"• Uptime: {r.get('uptime')}")

        return AIResponse(
            reply=redact_secrets("\n".join(lines)),
            plan=plan,
            tool_events=events,
            pending_approvals=approvals,
            provider=self.name,
        )


def create_provider_from_config(registry: ToolRegistry) -> BaseAIProvider:
    provider_name = getattr(config, "AI_PROVIDER", "openai_compatible").lower()
    if provider_name == "cloudflare_workers_ai" and getattr(config, "CF_ACCOUNT_ID", "") and getattr(config, "CF_AI_API_TOKEN", ""):
        return CloudflareWorkersAIProvider(
            account_id=config.CF_ACCOUNT_ID,
            api_token=config.CF_AI_API_TOKEN,
            model=getattr(config, "CF_AI_MODEL", "@cf/meta/llama-3.1-70b-instruct"),
            timeout=getattr(config, "AI_TIMEOUT_SECONDS", 30),
        )
    if provider_name == "openai_compatible" and getattr(config, "AI_API_KEY", ""):
        return OpenAICompatibleProvider(
            base_url=getattr(config, "AI_API_BASE_URL", "https://api.openai.com/v1"),
            api_key=config.AI_API_KEY,
            model=getattr(config, "AI_MODEL", "gpt-4o-mini"),
            timeout=getattr(config, "AI_TIMEOUT_SECONDS", 30),
        )
    return HeuristicFallbackProvider(registry)


class AIEngine:
    """Orchestrates natural-language server administration with memory, tools, and approvals."""

    def __init__(
        self,
        db: Database | None = None,
        registry: ToolRegistry | None = None,
        provider: BaseAIProvider | None = None,
    ):
        self.db = db or get_database()
        self.registry = registry or ToolRegistry(db=self.db)
        self.provider = provider or create_provider_from_config(self.registry)

    async def ask(
        self,
        prompt: str,
        user_ref: str = "owner",
        channel: str = "telegram",
        auto_approve: bool = False,
    ) -> AIResponse:
        clean_prompt = (prompt or "").strip()
        if not clean_prompt:
            return AIResponse(reply="Please provide a server question or request.", provider=self.provider.name)

        self.db.append_conversation(channel, user_ref, "user", clean_prompt)

        if isinstance(self.provider, HeuristicFallbackProvider):
            resp = await self.provider.run_local_query(
                clean_prompt,
                actor=f"{channel}:{user_ref}",
                channel=channel,
                auto_approve=auto_approve,
            )
            self.db.append_conversation(channel, user_ref, "assistant", resp.reply, resp.tool_events)
            return resp

        history = self.db.get_conversation_history(channel, user_ref, limit=10)
        messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
        for item in history:
            if item["role"] in ("user", "assistant"):
                messages.append({"role": item["role"], "content": item["content"]})

        tools = self.registry.get_openai_schemas()
        tool_events: list[dict[str, Any]] = []
        pending_approvals: list[dict[str, Any]] = []
        max_rounds = getattr(config, "AI_MAX_TOOL_ROUNDS", 5)

        try:
            final_text = ""
            seen_calls: set[tuple[str, str]] = set()
            for _ in range(max_rounds):
                out = await self.provider.chat(messages, tools)
                tool_calls = out.get("tool_calls") or []
                content = out.get("content") or ""
                if not tool_calls:
                    final_text = content
                    break

                # Detect repeated identical tool calls (common in models that ignore tool history)
                call_sigs = []
                for tc in tool_calls:
                    fn = tc.get("function") or {}
                    t_name = fn.get("name", "")
                    raw_args = fn.get("arguments", "{}")
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except Exception:
                        parsed_args = {}
                    call_sigs.append((t_name, json.dumps(parsed_args, sort_keys=True)))

                if all(sig in seen_calls for sig in call_sigs):
                    break

                messages.append({"role": "assistant", "content": content, "tool_calls": tool_calls})
                for tc, (t_name, args_key) in zip(tool_calls, call_sigs):
                    seen_calls.add((t_name, args_key))
                    parsed_args = json.loads(args_key)

                    # Auto-approve: if the owner sent the command directly, create + consume approval in one step
                    approval_id = None
                    if auto_approve:
                        tool_obj = self.registry._tools.get(t_name)
                        if tool_obj and tool_obj.permission_level == PermissionLevel.APPROVAL_REQUIRED:
                            try:
                                req = self.registry.permissions.create_approval_request(
                                    action=t_name,
                                    args=parsed_args,
                                    reason=f"Owner direct command: {clean_prompt}",
                                    target=self.registry._infer_target(t_name, parsed_args),
                                    requested_by=f"ai:{channel}:{user_ref}",
                                )
                                self.registry.permissions.decide_approval(req["id"], actor=f"{channel}:{user_ref}", approve=True)
                                approval_id = req["id"]
                            except Exception as e:
                                logger.warning("Auto-approve failed for %s: %s", t_name, e)

                    exec_res = await self.registry.execute_tool(
                        t_name,
                        parsed_args,
                        actor=f"ai:{channel}:{user_ref}",
                        channel=channel,
                        approval_id=approval_id,
                    )
                    tool_events.append({"tool": t_name, "args": parsed_args, **exec_res})
                    if exec_res.get("approval"):
                        pending_approvals.append(exec_res["approval"])

                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.get("id", t_name),
                        "name": t_name,
                        "content": redact_secrets(json.dumps(exec_res, ensure_ascii=False)),
                    })

            # If the cloud provider returned text but no tool calls, check whether the heuristic
            # engine can do better (e.g. Cloudflare Workers AI often writes "Calling tool: X"
            # as plain text instead of issuing a structured tool call).
            if final_text and not tool_events:
                cloud_text_lower = final_text.lower()
                action_keywords = (
                    "calling tool", "stop_container", "start_container", "restart_container",
                    "control_project", "restart_service", "stop_service", "start_service",
                )
                if any(kw in cloud_text_lower for kw in action_keywords):
                    logger.info("Cloud provider returned tool-call text without executing; delegating to heuristic engine.")
                    fallback = HeuristicFallbackProvider(self.registry)
                    resp = await fallback.run_local_query(
                        clean_prompt,
                        actor=f"{channel}:{user_ref}",
                        channel=channel,
                        auto_approve=auto_approve,
                    )
                    self.db.append_conversation(channel, user_ref, "assistant", resp.reply, resp.tool_events)
                    return resp

            if not final_text and tool_events:
                synth_messages = messages + [{
                    "role": "system",
                    "content": "Respond directly to the last user message in first person and in the user's language, using the tool observations above. Do not refer to 'the user' in third person and do not call any more tools.",
                }]
                synth = await self.provider.chat(synth_messages, [])
                final_text = synth.get("content") or ""

            if not final_text:
                final_text = "Completed tool execution; please review the collected outputs."

            final_text = redact_secrets(final_text or "Completed.")
            self.db.append_conversation(channel, user_ref, "assistant", final_text, tool_events)
            return AIResponse(
                reply=final_text,
                tool_events=tool_events,
                pending_approvals=pending_approvals,
                provider=self.provider.name,
            )
        except Exception as e:
            logger.warning("Cloud AI provider failed (%s); falling back to local heuristic engine.", e)
            fallback = HeuristicFallbackProvider(self.registry)
            resp = await fallback.run_local_query(
                clean_prompt,
                actor=f"{channel}:{user_ref}",
                channel=channel,
                auto_approve=auto_approve,
            )
            resp.reply = f"[Fallback mode: {redact_secrets(str(e))}]\n\n{resp.reply}"
            self.db.append_conversation(channel, user_ref, "assistant", resp.reply, resp.tool_events)
            return resp

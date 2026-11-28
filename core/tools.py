"""Registered, permission-controlled AI tool registry (no arbitrary shell execution)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import config
import docker_manager
import file_manager
import network_manager
import project_manager
import server_monitor
from core import attack_detector, health_checker, security_audit
from core.database import Database, get_database
from core.permissions import PermissionEngine, PermissionLevel
from core.security import redact_secrets, run_safe_command, validate_identifier, validate_package_name

logger = logging.getLogger(__name__)


@dataclass
class RegisteredTool:
    name: str
    description: str
    parameters: dict[str, Any]
    permission_level: PermissionLevel
    handler: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


class ToolRegistry:
    """Executes registered tools under PermissionEngine policies with audit logging and verification."""

    def __init__(self, db: Database | None = None, permission_engine: PermissionEngine | None = None):
        self.db = db or get_database()
        self.permissions = permission_engine or PermissionEngine(
            db=self.db,
            default_approval_ttl=getattr(config, "APPROVAL_TTL_SECONDS", 300),
        )
        self._tools: dict[str, RegisteredTool] = {}
        self._register_builtin_tools()

    def _register_builtin_tools(self) -> None:
        tools = [
            RegisteredTool(
                name="get_system_health",
                description="Get CPU %, load average, RAM/Swap usage, disk usage, temperatures, uptime, and network details.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_system_health,
            ),
            RegisteredTool(
                name="list_containers",
                description="List all Docker containers with status, image, ports, and live CPU/RAM stats if available.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_list_containers,
            ),
            RegisteredTool(
                name="inspect_container",
                description="Inspect a specific Docker container (state, OOMKilled, restart count, exit code, health).",
                parameters={
                    "type": "object",
                    "properties": {"container_id": {"type": "string", "description": "Docker container name or ID"}},
                    "required": ["container_id"],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_inspect_container,
            ),
            RegisteredTool(
                name="get_container_logs",
                description="Read recent logs from a Docker container.",
                parameters={
                    "type": "object",
                    "properties": {
                        "container_id": {"type": "string", "description": "Docker container name or ID"},
                        "tail": {"type": "integer", "description": "Number of lines (default 50, max 200)"},
                    },
                    "required": ["container_id"],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_container_logs,
            ),
            RegisteredTool(
                name="list_services",
                description="Check status of monitored systemd services and managed projects.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_list_services,
            ),
            RegisteredTool(
                name="get_service_logs",
                description="Read recent journalctl logs for a specific systemd service.",
                parameters={
                    "type": "object",
                    "properties": {
                        "service_name": {"type": "string", "description": "systemd unit name"},
                        "lines": {"type": "integer", "description": "Number of lines (default 40)"},
                    },
                    "required": ["service_name"],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_service_logs,
            ),
            RegisteredTool(
                name="get_top_processes",
                description="List top processes sorted by CPU and memory consumption.",
                parameters={
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "description": "Number of processes (default 10)"}},
                    "required": [],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_top_processes,
            ),
            RegisteredTool(
                name="get_network_status",
                description="Inspect network interfaces, RX/TX traffic, active TCP connections, and listening ports.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_network_status,
            ),
            RegisteredTool(
                name="analyze_disk_usage",
                description="Check mounted filesystem disk usage and identify largest directories under a path.",
                parameters={
                    "type": "object",
                    "properties": {"path": {"type": "string", "description": "Absolute directory path (default '/')"}},
                    "required": [],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_analyze_disk,
            ),
            RegisteredTool(
                name="analyze_recent_errors",
                description="Analyze recent error, security, and system crash events from watched logs and journalctl.",
                parameters={
                    "type": "object",
                    "properties": {"category": {"type": "string", "description": "all, security, system, error, service"}},
                    "required": [],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_analyze_errors,
            ),
            RegisteredTool(
                name="run_security_audit",
                description="Audit SSH config, firewall, fail2ban, failed logins, listening ports, Docker exposure, Tailscale, and Cloudflared.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_security_audit,
            ),
            RegisteredTool(
                name="generate_daily_report",
                description="Generate a comprehensive server health, container, service, incident, and security summary.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_daily_report,
            ),
            RegisteredTool(
                name="list_incidents",
                description="List recent and active monitoring incidents.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_list_incidents,
            ),
            RegisteredTool(
                name="check_attacks",
                description="Scan for active DDoS, brute-force attempts, and suspicious network activity.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_check_attacks,
            ),
            RegisteredTool(
                name="comprehensive_health_check",
                description="Deep system scan for zombie processes, large logs, broken symlinks, entropy, and pending security updates.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_health_check,
            ),
            # Level 2 — Approval required
            RegisteredTool(
                name="restart_service",
                description="Restart a systemd service (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {
                        "service_name": {"type": "string", "description": "systemd service name"},
                        "reason": {"type": "string", "description": "Why this restart is needed"},
                    },
                    "required": ["service_name"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_restart_service,
            ),
            RegisteredTool(
                name="start_service",
                description="Start a stopped systemd service (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"service_name": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["service_name"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_start_service,
            ),
            RegisteredTool(
                name="stop_service",
                description="Stop a running systemd service (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"service_name": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["service_name"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_stop_service,
            ),
            RegisteredTool(
                name="restart_container",
                description="Restart a Docker container (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"container_id": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["container_id"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_restart_container,
            ),
            RegisteredTool(
                name="start_container",
                description="Start a Docker container (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"container_id": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["container_id"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_start_container,
            ),
            RegisteredTool(
                name="stop_container",
                description="Stop a Docker container (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"container_id": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["container_id"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_stop_container,
            ),
            RegisteredTool(
                name="clean_system_cache",
                description="Clean journalctl (>2d), apt cache, and unused Docker objects (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"reason": {"type": "string"}},
                    "required": [],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_clean_cache,
            ),
            RegisteredTool(
                name="kill_process",
                description="Terminate a non-system process by PID (requires explicit owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"pid": {"type": "integer"}, "reason": {"type": "string"}},
                    "required": ["pid"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_kill_process,
            ),
            RegisteredTool(
                name="install_package",
                description="Install a Debian apt package safely without shell concatenation (requires owner approval).",
                parameters={
                    "type": "object",
                    "properties": {"package_name": {"type": "string"}, "reason": {"type": "string"}},
                    "required": ["package_name"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_install_package,
            ),
            # --- Project Management tools ---
            RegisteredTool(
                name="list_projects",
                description="List all managed projects from the Projects directory, systemd custom services, PM2 apps, Docker containers, and standalone processes. Use this FIRST to identify the correct type (docker, systemd, manage, pm2, process, app) and name of a project before performing any action on it.",
                parameters={"type": "object", "properties": {}, "required": []},
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_list_projects,
            ),
            RegisteredTool(
                name="get_project_logs",
                description="Read recent logs for a managed project (by project type and ID).",
                parameters={
                    "type": "object",
                    "properties": {
                        "proj_id": {"type": "string", "description": "Project name or ID"},
                        "proj_type": {"type": "string", "description": "Project type: manage, systemd, pm2, docker, process, app"},
                        "lines": {"type": "integer", "description": "Number of log lines (default 35)"},
                    },
                    "required": ["proj_id"],
                },
                permission_level=PermissionLevel.AUTOMATIC,
                handler=self._tool_get_project_logs,
            ),
            RegisteredTool(
                name="control_project",
                description="Start, stop, or restart a managed project. Supports manage.sh scripts, systemd services, PM2 apps, Docker containers, and standalone processes. ALWAYS call list_projects first to determine the correct proj_type and proj_id. Requires explicit owner approval.",
                parameters={
                    "type": "object",
                    "properties": {
                        "proj_id": {"type": "string", "description": "Project name or ID"},
                        "proj_type": {"type": "string", "description": "Project type: manage, systemd, pm2, docker, process, app"},
                        "action": {"type": "string", "description": "Action to perform: start, stop, restart, status"},
                        "reason": {"type": "string", "description": "Why this action is needed"},
                    },
                    "required": ["proj_id", "proj_type", "action"],
                },
                permission_level=PermissionLevel.APPROVAL_REQUIRED,
                handler=self._tool_control_project,
            ),
        ]
        for tool in tools:
            self._tools[tool.name] = tool

    def get_openai_schemas(self) -> list[dict[str, Any]]:
        """Return OpenAI-compatible function/tool definitions."""
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in self._tools.values()
        ]

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "permission_level": int(t.permission_level),
            }
            for t in self._tools.values()
        ]

    @staticmethod
    def _strip_meta_args(args: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in (args or {}).items() if k != "reason"}

    @staticmethod
    def _infer_target(action: str, args: dict[str, Any]) -> str:
        for key in ("service_name", "container_id", "proj_id", "package_name", "pid", "path"):
            if key in args and args[key] not in (None, ""):
                return str(args[key])
        return action

    async def execute_tool(
        self,
        name: str,
        args: dict[str, Any] | None = None,
        actor: str = "system",
        channel: str = "ai",
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        raw_args = dict(args or {})
        reason = str(raw_args.get("reason") or f"Requested by {actor}")
        action_args = self._strip_meta_args(raw_args)
        target = self._infer_target(name, action_args)

        if name not in self._tools:
            self.db.record_audit_log(actor, channel, name, target, int(PermissionLevel.RESTRICTED), "rejected", {"error": "Unknown or restricted tool"})
            return {"status": "rejected", "error": f"Tool '{name}' is not registered or is Level 3 restricted."}

        tool = self._tools[name]
        level, eval_msg = self.permissions.evaluate(name, action_args)
        if level == PermissionLevel.RESTRICTED:
            self.db.record_audit_log(actor, channel, name, target, int(PermissionLevel.RESTRICTED), "blocked", {"reason": eval_msg})
            return {"status": "blocked", "permission_level": 3, "error": eval_msg}

        if level == PermissionLevel.APPROVAL_REQUIRED:
            if not approval_id:
                req = self.permissions.create_approval_request(
                    action=name,
                    args=action_args,
                    reason=reason,
                    target=target,
                    requested_by=actor,
                    plan=[
                        f"Validate target '{target}'",
                        f"Execute {name} via safe subprocess/API",
                        "Verify post-execution health state",
                    ],
                )
                return {
                    "status": "approval_required",
                    "permission_level": 2,
                    "approval": req,
                    "message": f"Action '{name}' on '{target}' requires explicit owner approval (ID: {req['id']}).",
                }
            ok_consume, consume_msg = self.permissions.consume_approval(approval_id, name, action_args)
            if not ok_consume:
                self.db.record_audit_log(actor, channel, name, target, int(level), "denied", {"approval_id": approval_id, "error": consume_msg})
                return {"status": "denied", "error": consume_msg}

        job_id = uuid.uuid4().hex[:12]
        now = time.time()
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO execution_jobs(id, source, requested_by, action, args_json, permission_level, status, approval_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?)
                """,
                (job_id, channel, actor, name, json.dumps(action_args, sort_keys=True), int(level), approval_id, now, now),
            )

        try:
            result = await tool.handler(action_args)
            status = "succeeded" if result.get("ok", True) else "failed"
            with self.db.connection() as conn:
                conn.execute(
                    "UPDATE execution_jobs SET status = ?, result_json = ?, updated_at = ? WHERE id = ?",
                    (status, json.dumps(result, ensure_ascii=False), time.time(), job_id),
                )
            self.db.record_audit_log(actor, channel, name, target, int(level), status, {"job_id": job_id, "approval_id": approval_id})
            return {"status": status, "job_id": job_id, "permission_level": int(level), "result": result}
        except Exception as e:
            err_msg = redact_secrets(str(e))
            with self.db.connection() as conn:
                conn.execute(
                    "UPDATE execution_jobs SET status = 'failed', error_text = ?, updated_at = ? WHERE id = ?",
                    (err_msg, time.time(), job_id),
                )
            self.db.record_audit_log(actor, channel, name, target, int(level), "failed", {"job_id": job_id, "error": err_msg})
            return {"status": "failed", "job_id": job_id, "error": err_msg}

    # --- Tool Implementations ---
    async def _tool_system_health(self, _: dict[str, Any]) -> dict[str, Any]:
        sys_info = server_monitor.get_system_info()
        hw_info = server_monitor.get_system_hardware_info()
        cpu_specs = server_monitor.get_cpu_specs()
        cpu_pct = await asyncio.to_thread(server_monitor.get_cpu_percent, 0.2)
        load1, load5, load15 = server_monitor.get_load_average()
        mem = server_monitor.get_memory_usage()
        disks = server_monitor.get_all_disks_usage()
        temps = server_monitor.get_temperatures()
        uptime = server_monitor.get_uptime()
        net = server_monitor.get_network_details()
        return {
            "ok": True,
            "system": sys_info,
            "hardware": hw_info,
            "cpu_specs": cpu_specs,
            "cpu_percent": cpu_pct,
            "load_average": {"1m": load1, "5m": load5, "15m": load15},
            "memory": mem,
            "disks": disks,
            "temperatures": temps,
            "uptime": uptime,
            "network": net,
        }

    async def _tool_list_containers(self, _: dict[str, Any]) -> dict[str, Any]:
        containers = await docker_manager.get_containers_summary()
        stats = await docker_manager.get_container_stats()
        stats_by_name = {s["name"]: s for s in stats}
        enriched = []
        for c in containers:
            st = stats_by_name.get(c["name"], {})
            enriched.append({**c, "cpu_perc": st.get("cpu_perc", ""), "mem_usage": st.get("mem_usage", ""), "mem_perc": st.get("mem_perc", "")})
        return {"ok": True, "docker_installed": docker_manager.is_docker_installed(), "count": len(enriched), "containers": enriched}

    async def _tool_inspect_container(self, args: dict[str, Any]) -> dict[str, Any]:
        info = await docker_manager.inspect_container(str(args["container_id"]))
        return {"ok": "error" not in info, **info}

    async def _tool_container_logs(self, args: dict[str, Any]) -> dict[str, Any]:
        tail = min(max(1, int(args.get("tail", 50))), 200)
        logs = await docker_manager.get_container_logs(str(args["container_id"]), tail=tail)
        return {"ok": True, "container_id": args["container_id"], "logs": logs}

    async def _tool_list_services(self, _: dict[str, Any]) -> dict[str, Any]:
        services = await asyncio.to_thread(server_monitor.check_all_services, config.MONITORED_SERVICES)
        projects = await asyncio.to_thread(project_manager.scan_all_projects)
        return {"ok": True, "monitored_services": services, "systemd_custom": projects.get("systemd", []), "apps": projects.get("apps", [])}

    async def _tool_service_logs(self, args: dict[str, Any]) -> dict[str, Any]:
        svc = str(args["service_name"])
        lines = min(max(1, int(args.get("lines", 40))), 200)
        rc, out, err = await run_safe_command("journalctl", ["-u", svc, "-n", str(lines), "--no-pager"], timeout=5.0)
        return {"ok": rc == 0, "service_name": svc, "logs": out or err or "(no logs)"}

    async def _tool_top_processes(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = min(max(1, int(args.get("limit", 10))), 30)
        procs = await asyncio.to_thread(server_monitor.get_top_processes, limit)
        return {"ok": True, "processes": procs}

    async def _tool_network_status(self, _: dict[str, Any]) -> dict[str, Any]:
        details = await asyncio.to_thread(server_monitor.get_network_details)
        ports = await asyncio.to_thread(network_manager.get_listening_ports)
        return {"ok": True, "network": details, "listening_ports": ports}

    async def _tool_analyze_disk(self, args: dict[str, Any]) -> dict[str, Any]:
        path = str(args.get("path", "/")).strip() or "/"
        disks = server_monitor.get_all_disks_usage()
        large_dirs: list[dict[str, str]] = []
        if os.path.exists(path) and shutil.which("du"):
            rc, out, _ = await run_safe_command("du", ["-hx", "--max-depth=1", path], timeout=8.0)
            if out:
                lines = [l.split("\t", 1) for l in out.strip().splitlines() if "\t" in l]
                for size_str, dir_path in lines[-15:]:
                    large_dirs.append({"size": size_str, "path": dir_path})
        return {"ok": True, "disks": disks, "target_path": path, "directories": large_dirs}

    async def _tool_analyze_errors(self, args: dict[str, Any]) -> dict[str, Any]:
        cat = str(args.get("category", "all"))
        logs = await asyncio.to_thread(server_monitor.get_recent_categorized_logs, cat, 15)
        return {"ok": True, "category": cat, "summary": logs}

    async def _tool_security_audit(self, _: dict[str, Any]) -> dict[str, Any]:
        report = await asyncio.to_thread(security_audit.run_security_audit)
        return {"ok": True, **report}

    async def _tool_daily_report(self, _: dict[str, Any]) -> dict[str, Any]:
        health = await self._tool_system_health({})
        services = server_monitor.check_all_services(config.MONITORED_SERVICES)
        containers = await self._tool_list_containers({})
        sec = await self._tool_security_audit({})
        incidents = await self._tool_list_incidents({})
        return {
            "ok": True,
            "health": health,
            "services": services,
            "containers_summary": {"count": containers["count"], "running": sum(1 for c in containers["containers"] if c["is_running"])},
            "security_score": sec["score"],
            "security_warnings": sec["warnings"],
            "open_incidents": [i for i in incidents["incidents"] if i["status"] != "resolved"],
        }

    async def _tool_list_incidents(self, _: dict[str, Any]) -> dict[str, Any]:
        with self.db.connection() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC LIMIT 30").fetchall()
            return {"ok": True, "incidents": [dict(r) for r in rows]}

    async def _tool_check_attacks(self, _: dict[str, Any]) -> dict[str, Any]:
        detector = attack_detector.AttackDetector()
        conn_stats = detector.get_connection_stats()
        brute_force = await detector.detect_brute_force()
        return {"ok": True, "connection_stats": conn_stats, "brute_force_incidents": brute_force}

    async def _tool_health_check(self, _: dict[str, Any]) -> dict[str, Any]:
        checker = health_checker.HealthChecker()
        res = {
            "zombies": checker.check_zombie_processes(),
            "large_logs": checker.check_large_logs(),
            "broken_symlinks": checker.check_broken_symlinks(),
            "entropy": checker.check_system_entropy(),
            "updates": checker.check_security_updates(),
        }
        return {"ok": True, **res}

    async def _systemctl_control(self, service_name: str, action: str) -> dict[str, Any]:
        ok, clean = validate_identifier(service_name, "service_name")
        if not ok:
            return {"ok": False, "error": clean}
        unit = clean if clean.endswith(".service") else f"{clean}.service"
        rc, out, err = await run_safe_command("systemctl", [action, unit], timeout=20.0)
        verified = server_monitor.check_service_status(clean)
        return {"ok": rc == 0, "action": action, "service_name": clean, "output": out or err, "verified_state": verified}

    async def _tool_restart_service(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._systemctl_control(str(args["service_name"]), "restart")

    async def _tool_start_service(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._systemctl_control(str(args["service_name"]), "start")

    async def _tool_stop_service(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._systemctl_control(str(args["service_name"]), "stop")

    async def _container_control(self, container_id: str, action: str) -> dict[str, Any]:
        ok, msg = await docker_manager.control_container(container_id, action)
        inspected = await docker_manager.inspect_container(container_id)
        return {"ok": ok, "action": action, "container_id": container_id, "message": msg, "verified_state": inspected}

    async def _tool_restart_container(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._container_control(str(args["container_id"]), "restart")

    async def _tool_start_container(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._container_control(str(args["container_id"]), "start")

    async def _tool_stop_container(self, args: dict[str, Any]) -> dict[str, Any]:
        return await self._container_control(str(args["container_id"]), "stop")

    async def _tool_clean_cache(self, _: dict[str, Any]) -> dict[str, Any]:
        res = await file_manager.clean_system_cache()
        return {"ok": res.get("status") == "success", **res}

    async def _tool_kill_process(self, args: dict[str, Any]) -> dict[str, Any]:
        pid = int(args["pid"])
        ok, msg = await project_manager.kill_process_by_pid(pid)
        return {"ok": ok, "pid": pid, "message": msg}

    async def _tool_install_package(self, args: dict[str, Any]) -> dict[str, Any]:
        ok, pkg = validate_package_name(str(args["package_name"]))
        if not ok:
            return {"ok": False, "error": pkg}
        rc, out, err = await run_safe_command("apt-get", ["install", "-y", pkg], timeout=120.0)
        return {"ok": rc == 0, "package_name": pkg, "output": out or err}

    # --- Project Management Tool Implementations ---

    async def _tool_list_projects(self, _: dict[str, Any]) -> dict[str, Any]:
        all_projects = await asyncio.to_thread(project_manager.scan_all_projects)
        # Flatten into a unified list with clear type labels
        unified: list[dict[str, Any]] = []
        for category, items in all_projects.items():
            for item in items:
                unified.append({
                    "id": item.get("id", ""),
                    "name": item.get("name", ""),
                    "type": item.get("type", category),
                    "status": item.get("status", "unknown"),
                    "details": item.get("details", ""),
                    "path": item.get("path", ""),
                })
        return {"ok": True, "count": len(unified), "projects": unified}

    async def _tool_get_project_logs(self, args: dict[str, Any]) -> dict[str, Any]:
        proj_id = str(args["proj_id"])
        proj_type = str(args.get("proj_type", "app"))
        lines = min(max(1, int(args.get("lines", 35))), 200)
        logs = await project_manager.get_project_logs(proj_type, proj_id, lines=lines)
        return {"ok": True, "proj_id": proj_id, "proj_type": proj_type, "logs": logs}

    async def _tool_control_project(self, args: dict[str, Any]) -> dict[str, Any]:
        proj_id = str(args["proj_id"])
        proj_type = str(args.get("proj_type", "app"))
        action = str(args["action"])
        ok, msg = await project_manager.control_project(proj_type, proj_id, action)
        return {"ok": ok, "proj_id": proj_id, "proj_type": proj_type, "action": action, "message": msg}

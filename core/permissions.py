"""Centralized permission engine with Level 1/2/3 enforcement, TTL approvals, and replay protection."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from core.database import Database, get_database
from core.security import validate_identifier, validate_package_name


class PermissionLevel(IntEnum):
    AUTOMATIC = 1          # Read-only, low-risk inspections & reports
    APPROVAL_REQUIRED = 2  # Potentially disruptive service/container/config changes
    RESTRICTED = 3         # Forbidden to AI/automated execution


@dataclass(frozen=True)
class ActionPolicy:
    action: str
    level: PermissionLevel
    description: str
    impact: str


ACTION_POLICIES: dict[str, ActionPolicy] = {
    # Level 1 — Automatic
    "get_system_health": ActionPolicy("get_system_health", PermissionLevel.AUTOMATIC, "Read system metrics, CPU, RAM, disk, temps, uptime", "Read-only"),
    "list_containers": ActionPolicy("list_containers", PermissionLevel.AUTOMATIC, "List Docker containers and status", "Read-only"),
    "inspect_container": ActionPolicy("inspect_container", PermissionLevel.AUTOMATIC, "Inspect Docker container details and resource usage", "Read-only"),
    "get_container_logs": ActionPolicy("get_container_logs", PermissionLevel.AUTOMATIC, "Read recent Docker container logs", "Read-only"),
    "list_services": ActionPolicy("list_services", PermissionLevel.AUTOMATIC, "Check systemd services status", "Read-only"),
    "get_service_logs": ActionPolicy("get_service_logs", PermissionLevel.AUTOMATIC, "Read recent journalctl logs for a service", "Read-only"),
    "get_top_processes": ActionPolicy("get_top_processes", PermissionLevel.AUTOMATIC, "Inspect top CPU/RAM processes", "Read-only"),
    "get_network_status": ActionPolicy("get_network_status", PermissionLevel.AUTOMATIC, "Inspect network interfaces, listening ports, and traffic", "Read-only"),
    "analyze_disk_usage": ActionPolicy("analyze_disk_usage", PermissionLevel.AUTOMATIC, "Inspect filesystem usage and largest directories", "Read-only"),
    "analyze_recent_errors": ActionPolicy("analyze_recent_errors", PermissionLevel.AUTOMATIC, "Analyze recent error and system logs", "Read-only"),
    "run_security_audit": ActionPolicy("run_security_audit", PermissionLevel.AUTOMATIC, "Evaluate SSH, firewall, fail2ban, ports, failed logins, Docker exposure", "Read-only"),
    "list_projects": ActionPolicy("list_projects", PermissionLevel.AUTOMATIC, "List managed projects on server", "Read-only"),
    "get_project_logs": ActionPolicy("get_project_logs", PermissionLevel.AUTOMATIC, "Read recent logs for a managed project", "Read-only"),
    "generate_daily_report": ActionPolicy("generate_daily_report", PermissionLevel.AUTOMATIC, "Generate comprehensive server health & security report", "Read-only"),
    "list_incidents": ActionPolicy("list_incidents", PermissionLevel.AUTOMATIC, "List active and recent monitoring incidents", "Read-only"),
    "get_audit_logs": ActionPolicy("get_audit_logs", PermissionLevel.AUTOMATIC, "Read audit log entries", "Read-only"),

    # Level 2 — Approval required
    "restart_service": ActionPolicy("restart_service", PermissionLevel.APPROVAL_REQUIRED, "Restart a systemd service", "Brief service interruption during restart"),
    "start_service": ActionPolicy("start_service", PermissionLevel.APPROVAL_REQUIRED, "Start a systemd service", "Starts service process and binds configured ports"),
    "stop_service": ActionPolicy("stop_service", PermissionLevel.APPROVAL_REQUIRED, "Stop a systemd service", "Service will become unavailable until started again"),
    "restart_container": ActionPolicy("restart_container", PermissionLevel.APPROVAL_REQUIRED, "Restart a Docker container", "Brief container downtime during restart"),
    "start_container": ActionPolicy("start_container", PermissionLevel.APPROVAL_REQUIRED, "Start a Docker container", "Starts container workload"),
    "stop_container": ActionPolicy("stop_container", PermissionLevel.APPROVAL_REQUIRED, "Stop a Docker container", "Container workload stops until started"),
    "control_project": ActionPolicy("control_project", PermissionLevel.APPROVAL_REQUIRED, "Start/stop/restart a managed project", "Target application state changes"),
    "clean_system_cache": ActionPolicy("clean_system_cache", PermissionLevel.APPROVAL_REQUIRED, "Clean journalctl vacuum, apt cache, unused docker data", "Removes old logs, package archives, and dangling Docker objects"),
    "kill_process": ActionPolicy("kill_process", PermissionLevel.APPROVAL_REQUIRED, "Terminate a running process by PID", "Process terminates immediately; unsaved work may be lost"),
    "install_package": ActionPolicy("install_package", PermissionLevel.APPROVAL_REQUIRED, "Install an apt package", "Modifies installed system packages"),
    "modify_config": ActionPolicy("modify_config", PermissionLevel.APPROVAL_REQUIRED, "Modify an application or service configuration", "Changes server configuration"),
    "change_firewall": ActionPolicy("change_firewall", PermissionLevel.APPROVAL_REQUIRED, "Modify non-lockout firewall rule", "Changes network filtering policy"),
    "deploy_application": ActionPolicy("deploy_application", PermissionLevel.APPROVAL_REQUIRED, "Deploy or update an application", "Updates running application code/containers"),

    # Level 3 — Restricted (never allowed for AI/autonomous execution)
    "format_disk": ActionPolicy("format_disk", PermissionLevel.RESTRICTED, "Disk formatting or partitioning", "Catastrophic data loss"),
    "destructive_delete": ActionPolicy("destructive_delete", PermissionLevel.RESTRICTED, "Recursive/bulk data deletion", "Irreversible data loss"),
    "remove_backups": ActionPolicy("remove_backups", PermissionLevel.RESTRICTED, "Delete backups or snapshots", "Loss of disaster recovery capability"),
    "disable_auth": ActionPolicy("disable_auth", PermissionLevel.RESTRICTED, "Disable authentication or SSH security", "Unauthorized server takeover risk"),
    "disable_security": ActionPolicy("disable_security", PermissionLevel.RESTRICTED, "Disable firewall, fail2ban, or security controls", "Leaves host exposed"),
    "unrestricted_root_shell": ActionPolicy("unrestricted_root_shell", PermissionLevel.RESTRICTED, "Arbitrary shell execution by AI", "Unbounded root compromise risk"),
    "lockout_firewall": ActionPolicy("lockout_firewall", PermissionLevel.RESTRICTED, "Drop SSH/Tailscale or flush all firewall rules", "Permanent administrator lockout"),
}

RESTRICTED_TERMINAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|parted|gdisk|sfdisk)\b", re.I), "Disk formatting/partitioning is Level 3 restricted"),
    (re.compile(r"\bdd\b.*\bof=/dev/", re.I), "Raw block device overwrite via dd is Level 3 restricted"),
    (re.compile(r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force)\s+(/|/\*|\.\.|/etc|/var|/home|/boot|/usr)\b", re.I), "Destructive recursive delete on critical paths is Level 3 restricted"),
    (re.compile(r"\b(ufw\s+disable|ufw\s+reset|iptables\s+-F|nft\s+flush\s+ruleset|systemctl\s+(stop|disable)\s+(ssh|sshd|tailscaled|fail2ban))\b", re.I), "Disabling core security/access services is Level 3 restricted"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "Fork bomb pattern is Level 3 restricted"),
]


def canonical_args_hash(action: str, args: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash binding an approval to exact action and parameters."""
    payload = json.dumps({"action": action, "args": args or {}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def check_terminal_command_safety(command: str) -> tuple[PermissionLevel, str]:
    """Classify raw admin terminal commands; blocks Level 3 catastrophic commands."""
    cmd = (command or "").strip()
    for pattern, reason in RESTRICTED_TERMINAL_PATTERNS:
        if pattern.search(cmd):
            return PermissionLevel.RESTRICTED, reason
    return PermissionLevel.APPROVAL_REQUIRED, "Interactive admin shell command"


class PermissionEngine:
    """Centralized permission & approval manager backed by SQLite."""

    def __init__(self, db: Database | None = None, default_approval_ttl: int = 300):
        self.db = db or get_database()
        self.default_approval_ttl = max(30, default_approval_ttl)

    def get_policy(self, action: str) -> ActionPolicy:
        if action in ACTION_POLICIES:
            return ACTION_POLICIES[action]
        # Unknown actions default to RESTRICTED (fail-closed)
        return ActionPolicy(
            action=action,
            level=PermissionLevel.RESTRICTED,
            description="Unregistered action (fail-closed)",
            impact="Unknown impact — blocked by default",
        )

    def validate_action_args(self, action: str, args: dict[str, Any]) -> tuple[bool, str]:
        """Validate action arguments before allowing execution or approval creation."""
        if not isinstance(args, dict):
            return False, "Arguments must be an object"

        if action in ("restart_service", "start_service", "stop_service", "get_service_logs"):
            ok, msg = validate_identifier(str(args.get("service_name", "")), "service_name")
            if not ok:
                return False, msg

        if action in ("restart_container", "start_container", "stop_container", "inspect_container", "get_container_logs"):
            ok, msg = validate_identifier(str(args.get("container_id", "")), "container_id")
            if not ok:
                return False, msg

        if action == "control_project":
            ok, msg = validate_identifier(str(args.get("proj_id", "")), "proj_id")
            if not ok:
                return False, msg
            if args.get("action") not in ("start", "stop", "restart", "status"):
                return False, "Invalid project control action"

        if action == "get_project_logs":
            ok, msg = validate_identifier(str(args.get("proj_id", "")), "proj_id")
            if not ok:
                return False, msg

        if action == "kill_process":
            try:
                pid = int(args.get("pid", 0))
            except (TypeError, ValueError):
                return False, "PID must be an integer"
            if pid <= 1:
                return False, "PID <= 1 cannot be terminated"

        if action == "install_package":
            ok, msg = validate_package_name(str(args.get("package_name", "")))
            if not ok:
                return False, msg

        if action == "analyze_disk_usage":
            path = str(args.get("path", "/")).strip()
            if not path.startswith("/") or ".." in path:
                return False, "Path must be an absolute path without '..'"

        return True, "ok"

    def evaluate(self, action: str, args: dict[str, Any] | None = None) -> tuple[PermissionLevel, str]:
        args = args or {}
        policy = self.get_policy(action)
        if policy.level == PermissionLevel.RESTRICTED:
            return PermissionLevel.RESTRICTED, f"Action '{action}' is Level 3 RESTRICTED: {policy.impact}"
        valid, msg = self.validate_action_args(action, args)
        if not valid:
            return PermissionLevel.RESTRICTED, f"Argument validation failed: {msg}"
        return policy.level, policy.description

    def create_approval_request(
        self,
        action: str,
        args: dict[str, Any],
        reason: str,
        target: str,
        requested_by: str,
        plan: list[str] | None = None,
        impact: str | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        policy = self.get_policy(action)
        level, eval_msg = self.evaluate(action, args)
        if level == PermissionLevel.RESTRICTED:
            raise PermissionError(eval_msg)

        now = time.time()
        ttl = ttl_seconds or self.default_approval_ttl
        approval_id = uuid.uuid4().hex[:12]
        args_hash = canonical_args_hash(action, args)
        expires_at = now + ttl
        plan_list = plan or [f"Execute {action} on {target}", "Verify post-execution health"]
        impact_text = impact or policy.impact

        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO approval_requests(
                    id, action, args_json, args_hash, reason, target, impact, plan_json,
                    requested_by, status, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    approval_id,
                    action,
                    json.dumps(args, sort_keys=True, ensure_ascii=False),
                    args_hash,
                    reason,
                    target,
                    impact_text,
                    json.dumps(plan_list, ensure_ascii=False),
                    requested_by,
                    expires_at,
                    now,
                ),
            )

        self.db.record_audit_log(
            actor=requested_by,
            channel="permission_engine",
            action=f"approval_requested:{action}",
            target=target,
            permission_level=int(policy.level),
            status="pending",
            details={"approval_id": approval_id, "args_hash": args_hash, "expires_at": expires_at},
        )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            if item["status"] in ("pending", "approved") and time.time() > float(item["expires_at"]):
                conn.execute("UPDATE approval_requests SET status = 'expired' WHERE id = ?", (approval_id,))
                item["status"] = "expired"
            item["args"] = json.loads(item["args_json"])
            item["plan"] = json.loads(item["plan_json"])
            return item

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE approval_requests SET status = 'expired' WHERE status IN ('pending', 'approved') AND expires_at < ?",
                (now,),
            )
            rows = conn.execute(
                "SELECT * FROM approval_requests WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
            out = []
            for row in rows:
                item = dict(row)
                item["args"] = json.loads(item["args_json"])
                item["plan"] = json.loads(item["plan_json"])
                out.append(item)
            return out

    def decide_approval(self, approval_id: str, actor: str, approve: bool) -> tuple[bool, str, dict[str, Any] | None]:
        now = time.time()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                return False, "Approval request not found", None
            item = dict(row)
            if now > float(item["expires_at"]):
                conn.execute("UPDATE approval_requests SET status = 'expired' WHERE id = ?", (approval_id,))
                return False, "Approval request has expired", None
            if item["status"] != "pending":
                return False, f"Approval request is already '{item['status']}'", None

            new_status = "approved" if approve else "rejected"
            conn.execute(
                "UPDATE approval_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                (new_status, actor, now, approval_id),
            )

        updated = self.get_approval(approval_id)
        self.db.record_audit_log(
            actor=actor,
            channel="approval",
            action=f"approval_{new_status}:{item['action']}",
            target=item["target"],
            permission_level=int(PermissionLevel.APPROVAL_REQUIRED),
            status=new_status,
            details={"approval_id": approval_id},
        )
        return True, f"Approval {new_status}", updated

    def consume_approval(self, approval_id: str, action: str, args: dict[str, Any]) -> tuple[bool, str]:
        """Atomically verify and consume an approved request bound to exact (action, args)."""
        expected_hash = canonical_args_hash(action, args)
        now = time.time()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                return False, "Approval request not found"
            item = dict(row)
            if now > float(item["expires_at"]):
                conn.execute("UPDATE approval_requests SET status = 'expired' WHERE id = ?", (approval_id,))
                return False, "Approval expired before execution"
            if item["status"] == "consumed":
                return False, "Approval already consumed (replay blocked)"
            if item["status"] != "approved":
                return False, f"Approval is not approved (status={item['status']})"
            if item["action"] != action or item["args_hash"] != expected_hash:
                return False, "Approval parameter mismatch (tampering blocked)"

            cur = conn.execute(
                "UPDATE approval_requests SET status = 'consumed' WHERE id = ? AND status = 'approved'",
                (approval_id,),
            )
            if cur.rowcount != 1:
                return False, "Approval could not be consumed atomically"
        return True, "ok"

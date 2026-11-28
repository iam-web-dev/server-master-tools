"""Incident lifecycle, diagnostic collection, anti-flap recovery, and verification."""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

import config
import docker_manager
import server_monitor
from core.database import Database, get_database
from core.permissions import PermissionEngine
from core.security import redact_secrets

logger = logging.getLogger(__name__)


class IncidentManager:
    """Tracks server incidents, prevents alert/restart loops, and coordinates Level 2 recovery approvals."""

    def __init__(self, db: Database | None = None, permission_engine: PermissionEngine | None = None):
        self.db = db or get_database()
        self.permissions = permission_engine or PermissionEngine(
            db=self.db,
            default_approval_ttl=getattr(config, "APPROVAL_TTL_SECONDS", 300),
        )
        self.cooldown_seconds = getattr(config, "INCIDENT_COOLDOWN_SECONDS", 300)
        self.max_restarts_per_hour = getattr(config, "RECOVERY_MAX_RESTARTS_PER_HOUR", 3)
        self._recovery_history: dict[str, list[float]] = {}

    def can_recommend_restart(self, target_key: str) -> tuple[bool, int]:
        now = time.time()
        cutoff = now - 3600
        recent = [ts for ts in self._recovery_history.get(target_key, []) if ts >= cutoff]
        self._recovery_history[target_key] = recent
        return len(recent) < self.max_restarts_per_hour, len(recent)

    def record_recovery_attempt(self, target_key: str) -> None:
        now = time.time()
        cutoff = now - 3600
        recent = [ts for ts in self._recovery_history.get(target_key, []) if ts >= cutoff]
        recent.append(now)
        self._recovery_history[target_key] = recent

    def open_or_update_incident(
        self,
        dedup_key: str,
        category: str,
        severity: str,
        title: str,
        diagnosis: str,
        recommended_action: str,
        evidence: dict[str, Any] | None = None,
        create_approval_action: str | None = None,
        create_approval_args: dict[str, Any] | None = None,
        target: str = "",
    ) -> tuple[dict[str, Any], bool, dict[str, Any] | None]:
        """
        Create an incident if none is open for dedup_key, or update occurrence timestamp.
        Returns: (incident_dict, is_newly_created, optional_approval_request)
        """
        now = time.time()
        evidence_clean = redact_secrets(json.dumps(evidence or {}, ensure_ascii=False))
        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT * FROM incidents WHERE dedup_key = ? AND status != 'resolved' ORDER BY created_at DESC LIMIT 1",
                (dedup_key,),
            ).fetchone()
            if existing:
                item = dict(existing)
                conn.execute(
                    "UPDATE incidents SET last_occurrence_at = ?, diagnosis = ?, evidence_json = ? WHERE id = ?",
                    (now, diagnosis, evidence_clean, item["id"]),
                )
                return self.get_incident(item["id"]) or item, False, None

            inc_id = uuid.uuid4().hex[:12]
            status = "awaiting_approval" if create_approval_action else "open"
            conn.execute(
                """
                INSERT INTO incidents(
                    id, dedup_key, category, severity, title, diagnosis, recommended_action,
                    status, evidence_json, recovery_attempts, last_occurrence_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    inc_id,
                    dedup_key,
                    category,
                    severity,
                    title,
                    diagnosis,
                    recommended_action,
                    status,
                    evidence_clean,
                    now,
                    now,
                ),
            )

        approval: dict[str, Any] | None = None
        if create_approval_action and create_approval_args is not None:
            can_restart, recent_count = self.can_recommend_restart(dedup_key)
            if can_restart:
                try:
                    approval = self.permissions.create_approval_request(
                        action=create_approval_action,
                        args=create_approval_args,
                        reason=f"Incident {inc_id}: {diagnosis}",
                        target=target or dedup_key,
                        requested_by="incident_engine",
                        plan=[
                            f"Diagnosed issue: {diagnosis}",
                            f"Execute {create_approval_action} on {target or dedup_key}",
                            "Verify service/container health and resolve incident",
                        ],
                    )
                except Exception as e:
                    logger.warning("Failed to create recovery approval for %s: %s", dedup_key, e)
            else:
                with self.db.connection() as conn:
                    conn.execute(
                        "UPDATE incidents SET diagnosis = ?, status = 'open' WHERE id = ?",
                        (f"{diagnosis} (Auto-recovery paused: {recent_count} restarts in last hour)", inc_id),
                    )

        return self.get_incident(inc_id) or {}, True, approval

    def resolve_incident_by_key(self, dedup_key: str) -> bool:
        now = time.time()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE dedup_key = ? AND status != 'resolved'",
                (now, dedup_key),
            )
            return cur.rowcount > 0

    def resolve_incident_by_id(self, incident_id: str) -> bool:
        now = time.time()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE id = ? AND status != 'resolved'",
                (now, incident_id),
            )
            return cur.rowcount > 0

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            try:
                item["evidence"] = json.loads(item["evidence_json"])
            except Exception:
                item["evidence"] = {}
            return item

    def list_incidents(self, limit: int = 50, include_resolved: bool = True) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self.db.connection() as conn:
            if include_resolved:
                rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (safe_limit,)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status != 'resolved' ORDER BY created_at DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
            out = []
            for row in rows:
                item = dict(row)
                try:
                    item["evidence"] = json.loads(item["evidence_json"])
                except Exception:
                    item["evidence"] = {}
                out.append(item)
            return out

    async def evaluate_system_incidents(self) -> list[dict[str, Any]]:
        """Inspect monitored services, Docker containers, and thresholds to open/resolve incidents."""
        newly_opened: list[dict[str, Any]] = []

        # 1. Monitored systemd services
        for svc_name in getattr(config, "MONITORED_SERVICES", []):
            info = server_monitor.check_service_status(svc_name)
            dedup = f"service:{svc_name}"
            if info["status"] == "failed":
                inc, created, approval = self.open_or_update_incident(
                    dedup_key=dedup,
                    category="service",
                    severity="HIGH",
                    title=f"Service '{svc_name}' failed",
                    diagnosis=info.get("details") or f"systemd unit {svc_name} entered failed state",
                    recommended_action=f"Review logs and approve restart_service for {svc_name}",
                    evidence={"service": info},
                    create_approval_action="restart_service" if info.get("type") == "systemd" else None,
                    create_approval_args={"service_name": svc_name} if info.get("type") == "systemd" else None,
                    target=svc_name,
                )
                if created:
                    newly_opened.append({"incident": inc, "approval": approval})
            elif info["status"] == "active":
                self.resolve_incident_by_key(dedup)

        # 2. Unhealthy or exited-with-error Docker containers
        if docker_manager.is_docker_installed():
            containers = await docker_manager.get_containers_summary()
            for c in containers:
                cname = c["name"]
                dedup = f"container:{cname}"
                state_low = c["state"].lower()
                if state_low in ("restarting", "dead") or "unhealthy" in c["status_str"].lower():
                    logs = await docker_manager.get_container_logs(cname, tail=20)
                    inc, created, approval = self.open_or_update_incident(
                        dedup_key=dedup,
                        category="docker",
                        severity="HIGH",
                        title=f"Container '{cname}' unhealthy ({c['state']})",
                        diagnosis=f"Docker container {cname} is in state '{c['state']}' ({c['status_str']}).",
                        recommended_action=f"Inspect logs and approve restart_container for {cname}",
                        evidence={"container": c, "recent_logs": logs[:1000]},
                        create_approval_action="restart_container",
                        create_approval_args={"container_id": cname},
                        target=cname,
                    )
                    if created:
                        newly_opened.append({"incident": inc, "approval": approval})
                elif c["is_running"]:
                    self.resolve_incident_by_key(dedup)

        return newly_opened

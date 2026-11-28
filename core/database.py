"""SQLite persistence layer with versioned migrations and backup/restore."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "server_master.db")

MIGRATIONS: list[tuple[int, str, str]] = [
    (
        1,
        "initial_platform_schema",
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            telegram_id INTEGER UNIQUE,
            username TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL,
            last_login_at REAL
        );

        CREATE TABLE IF NOT EXISTS server_metadata (
            server_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            os_info TEXT NOT NULL,
            cpu_model TEXT NOT NULL,
            ram_gb REAL NOT NULL DEFAULT 0,
            tailscale_ip TEXT DEFAULT '',
            updated_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ai_conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel TEXT NOT NULL,
            user_ref TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            tool_calls_json TEXT DEFAULT '',
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ai_conv_user ON ai_conversations(channel, user_ref, id);

        CREATE TABLE IF NOT EXISTS approval_requests (
            id TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            args_json TEXT NOT NULL,
            args_hash TEXT NOT NULL,
            reason TEXT NOT NULL,
            target TEXT NOT NULL,
            impact TEXT NOT NULL,
            plan_json TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            expires_at REAL NOT NULL,
            decided_by TEXT,
            decided_at REAL,
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status, expires_at);

        CREATE TABLE IF NOT EXISTS execution_jobs (
            id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            action TEXT NOT NULL,
            args_json TEXT NOT NULL,
            permission_level INTEGER NOT NULL,
            status TEXT NOT NULL,
            approval_id TEXT,
            result_json TEXT,
            error_text TEXT,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_jobs_status ON execution_jobs(status, created_at);

        CREATE TABLE IF NOT EXISTS monitoring_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cpu_pct REAL NOT NULL,
            ram_pct REAL NOT NULL,
            disk_pct REAL NOT NULL,
            max_temp_c REAL,
            load1 REAL NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            active_tcp INTEGER NOT NULL DEFAULT 0,
            recorded_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_mon_recorded_at ON monitoring_history(recorded_at);

        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            dedup_key TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            diagnosis TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            evidence_json TEXT NOT NULL,
            recovery_attempts INTEGER NOT NULL DEFAULT 0,
            last_occurrence_at REAL NOT NULL,
            resolved_at REAL,
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_dedup ON incidents(dedup_key, status);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            channel TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            permission_level INTEGER NOT NULL,
            status TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

        CREATE TABLE IF NOT EXISTS replay_nonces (
            nonce TEXT PRIMARY KEY,
            expires_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS config_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        """,
    ),
]


class Database:
    """Thread-safe SQLite storage manager for Server Master Tools."""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or DEFAULT_DB_PATH
        self._lock = threading.RLock()
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self._apply_migrations()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _apply_migrations(self) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at REAL NOT NULL
                )
                """
            )
            rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
            applied = {int(r["version"]) for r in rows}
            for version, name, sql in MIGRATIONS:
                if version not in applied:
                    conn.executescript(sql)
                    conn.execute(
                        "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                        (version, name, time.time()),
                    )
                    logger.info("Applied DB migration v%d (%s)", version, name)

    def get_schema_version(self) -> int:
        with self.connection() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"] or 0) if row else 0

    def record_audit_log(
        self,
        actor: str,
        channel: str,
        action: str,
        target: str,
        permission_level: int,
        status: str,
        details: dict[str, Any] | None = None,
    ) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs(actor, channel, action, target, permission_level, status, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    actor,
                    channel,
                    action,
                    target,
                    permission_level,
                    status,
                    json.dumps(details or {}, ensure_ascii=False),
                    time.time(),
                ),
            )
            return int(cur.lastrowid)

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_metrics(
        self,
        cpu_pct: float,
        ram_pct: float,
        disk_pct: float,
        max_temp_c: float | None,
        load1: float,
        rx_bytes: int,
        tx_bytes: int,
        active_tcp: int,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO monitoring_history(
                    cpu_pct, ram_pct, disk_pct, max_temp_c, load1, rx_bytes, tx_bytes, active_tcp, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cpu_pct, ram_pct, disk_pct, max_temp_c, load1, rx_bytes, tx_bytes, active_tcp, time.time()),
            )
            # Prune records older than 14 days to keep SQLite lightweight
            cutoff = time.time() - (14 * 86400)
            conn.execute("DELETE FROM monitoring_history WHERE recorded_at < ?", (cutoff,))

    def get_metrics_history(self, limit: int = 120) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 2000))
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM monitoring_history ORDER BY recorded_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    def append_conversation(
        self,
        channel: str,
        user_ref: str,
        role: str,
        content: str,
        tool_calls: list[dict[str, Any]] | None = None,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO ai_conversations(channel, user_ref, role, content, tool_calls_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    channel,
                    str(user_ref),
                    role,
                    content,
                    json.dumps(tool_calls, ensure_ascii=False) if tool_calls else "",
                    time.time(),
                ),
            )

    def get_conversation_history(self, channel: str, user_ref: str, limit: int = 16) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT role, content, tool_calls_json, created_at
                FROM ai_conversations
                WHERE channel = ? AND user_ref = ?
                ORDER BY id DESC LIMIT ?
                """,
                (channel, str(user_ref), safe_limit),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    def upsert_user(self, telegram_id: int | None, username: str, role: str = "admin") -> None:
        now = time.time()
        with self.connection() as conn:
            if telegram_id is not None:
                existing = conn.execute(
                    "SELECT id FROM users WHERE telegram_id = ?", (telegram_id,)
                ).fetchone()
                if existing:
                    conn.execute(
                        "UPDATE users SET username = ?, role = ?, is_active = 1, last_login_at = ? WHERE telegram_id = ?",
                        (username, role, now, telegram_id),
                    )
                    return
            conn.execute(
                "INSERT INTO users(telegram_id, username, role, is_active, created_at, last_login_at) VALUES (?, ?, ?, 1, ?, ?)",
                (telegram_id, username, role, now, now),
            )

    def consume_nonce(self, nonce: str, ttl_seconds: int = 300) -> bool:
        """Atomically record a nonce; returns False if already used and not expired."""
        now = time.time()
        with self.connection() as conn:
            conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
            existing = conn.execute("SELECT nonce FROM replay_nonces WHERE nonce = ?", (nonce,)).fetchone()
            if existing:
                return False
            conn.execute(
                "INSERT INTO replay_nonces(nonce, expires_at) VALUES (?, ?)",
                (nonce, now + ttl_seconds),
            )
            return True

    def backup_to(self, dest_path: str) -> str:
        """Consistent online SQLite backup using sqlite3 backup API."""
        dest_dir = os.path.dirname(os.path.abspath(dest_path))
        if dest_dir:
            os.makedirs(dest_dir, exist_ok=True)
        with self._lock:
            src = self._connect()
            dst = sqlite3.connect(dest_path)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
        return dest_path

    def restore_from(self, src_path: str) -> None:
        """Restore database from a SQLite backup file."""
        if not os.path.isfile(src_path):
            raise FileNotFoundError(f"Backup file not found: {src_path}")
        with self._lock:
            src = sqlite3.connect(src_path)
            dst = self._connect()
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
        self._apply_migrations()


_default_db: Database | None = None


def get_database(db_path: str | None = None) -> Database:
    global _default_db
    if db_path:
        return Database(db_path)
    if _default_db is None:
        try:
            import config
            path = getattr(config, "DB_PATH", DEFAULT_DB_PATH)
        except Exception:
            path = DEFAULT_DB_PATH
        _default_db = Database(path)
    return _default_db

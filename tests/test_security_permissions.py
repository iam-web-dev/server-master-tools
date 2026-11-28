import os
import tempfile
import time
import unittest
from unittest.mock import patch

from core.database import Database
from core.permissions import (
    PermissionEngine,
    PermissionLevel,
    canonical_args_hash,
    check_terminal_command_safety,
)
from core.security import (
    LoginRateLimiter,
    is_path_within,
    is_sensitive_path,
    redact_secrets,
    sign_hmac_request,
    validate_identifier,
    verify_hmac_request,
)


class TestSecurityAndPermissions(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test.db")
        self.db = Database(self.db_path)
        self.engine = PermissionEngine(db=self.db, default_approval_ttl=120)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_database_migrations_and_backup_restore(self):
        self.assertGreaterEqual(self.db.get_schema_version(), 1)
        row_id = self.db.record_audit_log("tg:1", "telegram", "test_action", "nginx", 1, "success", {"ok": True})
        self.assertGreater(row_id, 0)
        logs = self.db.list_audit_logs(limit=10)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["action"], "test_action")

        backup_path = os.path.join(self.tmp_dir.name, "backup.db")
        self.db.backup_to(backup_path)
        self.assertTrue(os.path.exists(backup_path))

        self.db.record_audit_log("tg:1", "telegram", "second_action", "docker", 1, "success")
        self.assertEqual(len(self.db.list_audit_logs(10)), 2)

        self.db.restore_from(backup_path)
        self.assertEqual(len(self.db.list_audit_logs(10)), 1)

    def test_replay_nonce_protection(self):
        self.assertTrue(self.db.consume_nonce("nonce-1", ttl_seconds=60))
        self.assertFalse(self.db.consume_nonce("nonce-1", ttl_seconds=60))

    def test_identifier_and_path_validation(self):
        self.assertTrue(validate_identifier("immich_server", "container")[0])
        self.assertTrue(validate_identifier("nginx.service", "service")[0])
        self.assertFalse(validate_identifier("../etc/passwd", "proj")[0])
        self.assertFalse(validate_identifier("--privileged", "container")[0])
        self.assertFalse(validate_identifier("nginx;rm -rf /", "service")[0])

        self.assertTrue(is_sensitive_path("/etc/shadow"))
        self.assertTrue(is_sensitive_path("/home/server/Projects/server-logs-bot/.env"))
        self.assertTrue(is_sensitive_path("/home/user/.ssh/id_ed25519"))
        self.assertFalse(is_sensitive_path("/var/log/nginx/error.log"))

        self.assertTrue(is_path_within("/tmp/projects/app1", "/tmp/projects"))
        self.assertFalse(is_path_within("/tmp/projects/../etc", "/tmp/projects"))

    def test_secret_redaction(self):
        raw = "token=123456789:ABCDefghIJKLmnopQRSTuvwxyz12345 Authorization: Bearer supersecret_token_value_123"
        redacted = redact_secrets(raw)
        self.assertNotIn("ABCDefghIJKLmnopQRSTuvwxyz12345", redacted)
        self.assertNotIn("supersecret_token_value_123", redacted)

    def test_hmac_signing_and_replay_window(self):
        secret = "test_shared_secret_123456"
        ts = str(int(time.time()))
        nonce = "abc-123"
        body = b'{"hello":"world"}'
        sig = sign_hmac_request(secret, "POST", "/api/heartbeat", ts, nonce, body)
        ok, _ = verify_hmac_request(secret, sig, "POST", "/api/heartbeat", ts, nonce, body)
        self.assertTrue(ok)

        bad_ok, _ = verify_hmac_request(secret, sig, "POST", "/api/heartbeat", ts, nonce, b'{"hello":"tampered"}')
        self.assertFalse(bad_ok)

        old_ts = str(int(time.time()) - 999)
        old_sig = sign_hmac_request(secret, "POST", "/api/heartbeat", old_ts, nonce, body)
        exp_ok, _ = verify_hmac_request(secret, old_sig, "POST", "/api/heartbeat", old_ts, nonce, body)
        self.assertFalse(exp_ok)

    def test_permission_levels_and_terminal_safety(self):
        lvl1, _ = self.engine.evaluate("get_system_health", {})
        self.assertEqual(lvl1, PermissionLevel.AUTOMATIC)

        lvl2, _ = self.engine.evaluate("restart_service", {"service_name": "nginx"})
        self.assertEqual(lvl2, PermissionLevel.APPROVAL_REQUIRED)

        lvl3, _ = self.engine.evaluate("format_disk", {})
        self.assertEqual(lvl3, PermissionLevel.RESTRICTED)

        unknown_lvl, _ = self.engine.evaluate("arbitrary_unknown_tool", {})
        self.assertEqual(unknown_lvl, PermissionLevel.RESTRICTED)

        term_lvl, _ = check_terminal_command_safety("mkfs.ext4 /dev/sda1")
        self.assertEqual(term_lvl, PermissionLevel.RESTRICTED)

        term_lvl2, _ = check_terminal_command_safety("rm -rf /etc")
        self.assertEqual(term_lvl2, PermissionLevel.RESTRICTED)

    def test_approval_lifecycle_binding_and_expiration(self):
        req = self.engine.create_approval_request(
            action="restart_service",
            args={"service_name": "nginx"},
            reason="Nginx worker failed",
            target="nginx",
            requested_by="ai:tg:1",
            ttl_seconds=60,
        )
        aid = req["id"]
        self.assertEqual(req["status"], "pending")

        # Cannot consume before approval
        ok, _ = self.engine.consume_approval(aid, "restart_service", {"service_name": "nginx"})
        self.assertFalse(ok)

        # Approve
        decided, _, updated = self.engine.decide_approval(aid, actor="tg:1", approve=True)
        self.assertTrue(decided)
        self.assertEqual(updated["status"], "approved")

        # Parameter tampering rejected
        tamper_ok, _ = self.engine.consume_approval(aid, "restart_service", {"service_name": "ssh"})
        self.assertFalse(tamper_ok)

        # Exact match succeeds once, replay blocked
        ok1, _ = self.engine.consume_approval(aid, "restart_service", {"service_name": "nginx"})
        self.assertTrue(ok1)
        ok2, msg2 = self.engine.consume_approval(aid, "restart_service", {"service_name": "nginx"})
        self.assertFalse(ok2)
        self.assertIn("replay", msg2.lower())

        # Expired approval rejected
        req2 = self.engine.create_approval_request(
            action="restart_container",
            args={"container_id": "immich_server"},
            reason="Container unhealthy",
            target="immich_server",
            requested_by="ai",
            ttl_seconds=1,
        )
        with self.db.connection() as conn:
            conn.execute("UPDATE approval_requests SET expires_at = ? WHERE id = ?", (time.time() - 10, req2["id"]))
        ok_exp, _, exp_item = self.engine.decide_approval(req2["id"], actor="tg:1", approve=True)
        self.assertFalse(ok_exp)
        self.assertIsNone(exp_item)
        self.assertEqual(self.engine.get_approval(req2["id"])["status"], "expired")

    def test_login_rate_limiter_and_telegram_allowlist(self):
        limiter = LoginRateLimiter(max_attempts=2, lockout_seconds=60)
        self.assertFalse(limiter.is_locked("u1")[0])
        locked1, _ = limiter.record_failure("u1")
        self.assertFalse(locked1)
        locked2, _ = limiter.record_failure("u1")
        self.assertTrue(locked2)
        self.assertTrue(limiter.is_locked("u1")[0])
        limiter.record_success("u1")
        self.assertFalse(limiter.is_locked("u1")[0])

        import auth_manager
        with patch("config.ALLOWED_TELEGRAM_IDS", {111222}):
            self.assertTrue(auth_manager.is_telegram_user_allowed(111222))
            self.assertFalse(auth_manager.is_telegram_user_allowed(999999))


if __name__ == "__main__":
    unittest.main()

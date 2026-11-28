import json
import os
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp.test_utils import TestClient, TestServer

import config
from core.agent_api import CloudflareAgentClient, LocalAgentServer
from core.ai_engine import AIEngine, HeuristicFallbackProvider, OpenAICompatibleProvider
from core.database import Database
from core.incident_manager import IncidentManager
from core.permissions import PermissionEngine, PermissionLevel
from core.security_audit import run_security_audit
from core.tools import ToolRegistry


class TestPlatformIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "platform_test.db")
        self.db = Database(self.db_path)
        self.permissions = PermissionEngine(db=self.db, default_approval_ttl=120)
        self.registry = ToolRegistry(db=self.db, permission_engine=self.permissions)
        self.ai_engine = AIEngine(
            db=self.db,
            registry=self.registry,
            provider=HeuristicFallbackProvider(self.registry),
        )
        self.incidents = IncidentManager(db=self.db, permission_engine=self.permissions)

    async def asyncTearDown(self):
        self.tmp_dir.cleanup()

    async def test_level1_tool_executes_automatically_and_audits(self):
        res = await self.registry.execute_tool("get_system_health", {}, actor="test_user", channel="test")
        self.assertEqual(res["status"], "succeeded")
        self.assertIn("cpu_percent", res["result"])
        logs = self.db.list_audit_logs(10)
        self.assertTrue(any(l["action"] == "get_system_health" and l["status"] == "succeeded" for l in logs))

    async def test_level2_tool_requires_approval_and_executes_with_verification(self):
        # Without approval -> approval_required
        req_res = await self.registry.execute_tool(
            "restart_service",
            {"service_name": "nginx", "reason": "Test restart"},
            actor="ai:tg:1",
            channel="telegram",
        )
        self.assertEqual(req_res["status"], "approval_required")
        aid = req_res["approval"]["id"]

        # Approve
        ok, _, _ = self.permissions.decide_approval(aid, actor="tg:1", approve=True)
        self.assertTrue(ok)

        # Execute with approval_id (mocked subprocess)
        with patch("core.tools.run_safe_command", new=AsyncMock(return_value=(0, "ok", ""))), \
             patch("server_monitor.check_service_status", return_value={"name": "nginx", "status": "active", "type": "systemd", "details": "ok"}):
            exec_res = await self.registry.execute_tool(
                "restart_service",
                {"service_name": "nginx"},
                actor="tg:1",
                channel="telegram",
                approval_id=aid,
            )
            self.assertEqual(exec_res["status"], "succeeded")
            self.assertEqual(exec_res["result"]["verified_state"]["status"], "active")

        # Replay of same approval must be denied
        replay = await self.registry.execute_tool(
            "restart_service",
            {"service_name": "nginx"},
            actor="tg:1",
            channel="telegram",
            approval_id=aid,
        )
        self.assertEqual(replay["status"], "denied")

    async def test_level3_and_unknown_tools_blocked(self):
        res = await self.registry.execute_tool("format_disk", {"device": "/dev/sda"}, actor="ai", channel="ai")
        self.assertEqual(res["status"], "rejected")

    async def test_ai_engine_heuristic_and_mocked_openai_tool_calling(self):
        # Offline heuristic
        resp = await self.ai_engine.ask("Check my server health", user_ref="42", channel="telegram")
        self.assertIn("Server Health", resp.reply)
        history = self.db.get_conversation_history("telegram", "42", limit=10)
        self.assertEqual(len(history), 2)

        # Mocked OpenAI provider performing tool call -> Level 2 approval
        mock_provider = MagicMock(spec=OpenAICompatibleProvider)
        mock_provider.name = "openai_compatible"
        mock_provider.chat = AsyncMock(side_effect=[
            {
                "content": "",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "restart_container", "arguments": json.dumps({"container_id": "immich_server", "reason": "Unhealthy"})},
                }],
            },
            {"content": "I have prepared a plan and requested approval to restart immich_server.", "tool_calls": []},
        ])
        ai_cloud = AIEngine(db=self.db, registry=self.registry, provider=mock_provider)
        cloud_resp = await ai_cloud.ask("Restart immich_server", user_ref="42", channel="dashboard")
        self.assertEqual(len(cloud_resp.pending_approvals), 1)
        self.assertEqual(cloud_resp.pending_approvals[0]["target"], "immich_server")

    async def test_local_agent_api_auth_endpoints_and_approvals(self):
        server = LocalAgentServer(db=self.db, ai_engine=self.ai_engine, incident_manager=self.incidents)
        with patch.object(config, "DASHBOARD_AUTH_TOKEN", "secret_dash_token_123"):
            async with TestClient(TestServer(server.app)) as client:
                # /health is open
                r_health = await client.get("/health")
                self.assertEqual(r_health.status, 200)

                # Unauthenticated /api/overview rejected
                r_unauth = await client.get("/api/overview")
                self.assertEqual(r_unauth.status, 401)

                headers = {"Authorization": "Bearer secret_dash_token_123"}
                r_ov = await client.get("/api/overview", headers=headers)
                self.assertEqual(r_ov.status, 200)
                ov_data = await r_ov.json()
                self.assertIn("health", ov_data)

                # Security endpoint
                r_sec = await client.get("/api/security", headers=headers)
                self.assertEqual(r_sec.status, 200)

                # AI chat endpoint
                r_chat = await client.post("/api/ai/chat", headers=headers, json={"message": "Check my server security"})
                self.assertEqual(r_chat.status, 200)
                chat_data = await r_chat.json()
                self.assertIn("Security Score", chat_data["reply"])

                # Trigger Level 2 container restart -> approve via API
                r_act = await client.post("/api/docker/immich_server/restart", headers=headers, json={"reason": "test"})
                self.assertEqual(r_act.status, 200)
                act_data = await r_act.json()
                self.assertEqual(act_data["status"], "approval_required")
                aid = act_data["approval"]["id"]

                with patch("docker_manager.control_container", new=AsyncMock(return_value=(True, "ok"))), \
                     patch("docker_manager.inspect_container", new=AsyncMock(return_value={"running": True, "status": "running"})):
                    r_dec = await client.post(f"/api/approvals/{aid}/decide", headers=headers, json={"approve": True})
                    self.assertEqual(r_dec.status, 200)
                    dec_data = await r_dec.json()
                    self.assertTrue(dec_data["executed"])
                    self.assertEqual(dec_data["execution"]["status"], "succeeded")

    async def test_cloudflare_outbound_sync_and_job_dedup(self):
        client = CloudflareAgentClient(db=self.db, ai_engine=self.ai_engine, incident_manager=self.incidents)
        fake_resp_hb = MagicMock()
        fake_resp_hb.status = 200
        fake_resp_hb.json = AsyncMock(return_value={"ok": True})
        fake_resp_hb.__aenter__ = AsyncMock(return_value=fake_resp_hb)
        fake_resp_hb.__aexit__ = AsyncMock(return_value=None)

        fake_resp_poll = MagicMock()
        fake_resp_poll.status = 200
        fake_resp_poll.json = AsyncMock(return_value={
            "ok": True,
            "jobs": [
                {"id": "job1", "nonce": "n1", "action": "get_network_status", "args": {}, "requested_by": "cf:owner"},
                {"id": "job1", "nonce": "n1", "action": "get_network_status", "args": {}, "requested_by": "cf:owner"},
            ],
        })
        fake_resp_poll.__aenter__ = AsyncMock(return_value=fake_resp_poll)
        fake_resp_poll.__aexit__ = AsyncMock(return_value=None)

        fake_resp_res = MagicMock()
        fake_resp_res.status = 200
        fake_resp_res.json = AsyncMock(return_value={"ok": True})
        fake_resp_res.__aenter__ = AsyncMock(return_value=fake_resp_res)
        fake_resp_res.__aexit__ = AsyncMock(return_value=None)

        fake_session = MagicMock()
        fake_session.post = MagicMock(side_effect=[fake_resp_hb, fake_resp_poll, fake_resp_res])

        with patch.object(config, "CLOUDFLARE_API_URL", "https://api.example.workers.dev"), \
             patch.object(config, "AGENT_SHARED_SECRET", "cf_shared_secret_123"):
            out = await client.sync_once(session=fake_session)
            self.assertTrue(out["ok"])
            # Duplicate nonce job1 must execute only once
            self.assertEqual(out["jobs_processed"], 1)

    async def test_incident_deduplication_anti_flap_and_resolution(self):
        with patch("config.MONITORED_SERVICES", ["nginx"]), \
             patch("docker_manager.is_docker_installed", return_value=False), \
             patch("server_monitor.check_service_status", return_value={"name": "nginx", "status": "failed", "type": "systemd", "details": "exit code 1"}):
            opened1 = await self.incidents.evaluate_system_incidents()
            self.assertEqual(len(opened1), 1)
            self.assertIsNotNone(opened1[0]["approval"])

            # Second check should NOT create a duplicate incident
            opened2 = await self.incidents.evaluate_system_incidents()
            self.assertEqual(len(opened2), 0)

        # Anti-flap restart limit
        for _ in range(self.incidents.max_restarts_per_hour):
            self.incidents.record_recovery_attempt("service:nginx")
        can_restart, count = self.incidents.can_recommend_restart("service:nginx")
        self.assertFalse(can_restart)
        self.assertEqual(count, self.incidents.max_restarts_per_hour)

        # Recovery resolves incident
        with patch("config.MONITORED_SERVICES", ["nginx"]), \
             patch("docker_manager.is_docker_installed", return_value=False), \
             patch("server_monitor.check_service_status", return_value={"name": "nginx", "status": "active", "type": "systemd", "details": "ok"}):
            await self.incidents.evaluate_system_incidents()
            open_list = self.incidents.list_incidents(include_resolved=False)
            self.assertEqual(len(open_list), 0)

    def test_security_audit_structure(self):
        report = run_security_audit()
        self.assertIn("score", report)
        self.assertIn("ssh", report)
        self.assertIn("firewall", report)
        self.assertIn("fail2ban", report)
        self.assertIn("remote_access", report)
        self.assertIn("notes", report)


if __name__ == "__main__":
    unittest.main()

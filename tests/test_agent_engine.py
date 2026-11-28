import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import agent_engine


class TestAgentEngine(unittest.IsolatedAsyncioTestCase):
    @patch("project_manager.scan_all_projects")
    async def test_agent_tool_list_projects(self, mock_scan):
        mock_scan.return_value = {
            "docker": [{"id": "c1", "name": "tg-manager", "status": "running"}],
            "pm2": [],
            "systemd": [],
            "processes": [],
        }
        res = await agent_engine.agent_tool_list_projects()
        self.assertEqual(res["total_projects"], 1)
        self.assertIn("tg-manager", res["details_text"])

    @patch("project_manager.scan_all_projects")
    @patch("project_manager.control_project", new_callable=AsyncMock)
    async def test_agent_tool_stop_project(self, mock_control, mock_scan):
        mock_scan.return_value = {
            "docker": [{"id": "c1", "name": "tg-manager", "status": "running"}],
            "pm2": [],
            "systemd": [],
            "processes": [],
        }
        mock_control.return_value = (True, "Stopped successfully")

        res = await agent_engine.agent_tool_stop_project("tg-manager")
        self.assertTrue(res["success"])
        mock_control.assert_called_once_with("docker", "c1", "stop")

    @patch("server_monitor.get_cpu_percent", return_value=12.5)
    @patch("server_monitor.get_memory_usage", return_value={"percent": 45.0, "used_mb": 1800, "total_mb": 4000})
    @patch("server_monitor.get_disk_usage", return_value={"percent": 30.0, "used_gb": 15, "total_gb": 50})
    @patch("server_monitor.get_load_average", return_value=(0.1, 0.2, 0.3))
    @patch("server_monitor.get_uptime", return_value="5 days")
    async def test_agent_tool_get_stats(self, *args):
        stats = await agent_engine.agent_tool_get_stats()
        self.assertEqual(stats["cpu_percent"], 12.5)
        self.assertEqual(stats["uptime"], "5 days")

    async def test_process_user_query_list(self):
        with patch("agent_engine.agent_tool_list_projects", new_callable=AsyncMock) as mock_list:
            mock_list.return_value = {
                "total_projects": 2,
                "details_text": "• tg-manager (running)\n• recasaos (running)",
            }
            reply = await agent_engine.ServerMasterAgent.process_user_query("qanday projectlar run bolyapti")
            self.assertIn("Jami aniqlangan loyihalar:</b> 2 ta", reply)
            self.assertIn("tg-manager", reply)

    async def test_process_user_query_stop(self):
        with patch("agent_engine.agent_tool_stop_project", new_callable=AsyncMock) as mock_stop:
            mock_stop.return_value = {"success": True, "message": "Stopped tg-manager"}
            reply = await agent_engine.ServerMasterAgent.process_user_query("tg-manager ni stop qil")
            self.assertEqual(reply, "Stopped tg-manager")


if __name__ == "__main__":
    unittest.main()

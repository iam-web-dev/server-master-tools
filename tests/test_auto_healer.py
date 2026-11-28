import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import auto_healer


class TestAutoHealer(unittest.IsolatedAsyncioTestCase):
    async def test_auto_heal_crashed_project(self):
        bot_mock = MagicMock()
        bot_mock.send_message = AsyncMock()

        mock_initial_projects = {
            "docker": [{"id": "c1", "name": "tg-manager", "type": "docker", "status": "running"}],
            "pm2": [],
            "systemd": [],
            "processes": [],
        }

        mock_crashed_projects = {
            "docker": [{"id": "c1", "name": "tg-manager", "type": "docker", "status": "exited"}],
            "pm2": [],
            "systemd": [],
            "processes": [],
        }

        mock_healed_projects = {
            "docker": [{"id": "c1", "name": "tg-manager", "type": "docker", "status": "running"}],
            "pm2": [],
            "systemd": [],
            "processes": [],
        }

        with patch("auth_manager.get_authenticated_user_ids", return_value=[12345]):
            with patch("project_manager.scan_all_projects", side_effect=[mock_initial_projects, mock_crashed_projects, mock_healed_projects]):
                with patch("project_manager.control_project", new_callable=AsyncMock) as mock_control:
                    mock_control.return_value = (True, "Restarted")
                    with patch("project_manager.get_project_logs", new_callable=AsyncMock) as mock_logs:
                        mock_logs.return_value = "Error: database socket lost"

                        # First run: registers running status
                        await auto_healer.check_all_projects_and_auto_heal(bot_mock)

                        # Second run: detects exited status and auto-heals
                        await auto_healer.check_all_projects_and_auto_heal(bot_mock)

                        mock_control.assert_called_with("docker", "c1", "restart")
                        bot_mock.send_message.assert_called()
                        called_args = bot_mock.send_message.call_args[1]["text"]
                        self.assertIn("AUTO-HEALING HISOBOTI", called_args)
                        self.assertIn("AUTONOMOUSLY HEALED", called_args)
                        self.assertIn("tg-manager", called_args)


if __name__ == "__main__":
    unittest.main()

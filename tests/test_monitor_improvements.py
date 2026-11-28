import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch


class TestLogNoiseFiltering(unittest.TestCase):
    def test_user_systemd_shutdown_target_does_not_trigger_server_shutdown(self):
        import server_monitor

        # Exact false-positive log from user session exit
        self.assertIsNone(
            server_monitor.classify_log_entry(
                "systemd[3991]: Reached target shutdown.target - Shutdown.",
                source="journalctl",
            )
        )
        # Even without PID in journalctl, unverified systemd: Reached target shutdown.target must not trigger
        self.assertIsNone(
            server_monitor.classify_log_entry(
                "systemd: Reached target shutdown.target - Shutdown.",
                source="journalctl",
            )
        )

    def test_real_pid1_shutdown_still_triggers(self):
        import server_monitor

        res = server_monitor.classify_log_entry(
            "systemd[1]: Reached target reboot.target - Reboot.",
            source="journalctl",
        )
        self.assertIsNotNone(res)
        self.assertEqual(res["category"], "system")
        self.assertEqual(res["severity"], "CRITICAL")

    def test_fetch_journalctl_filters_user_session_and_bot_logs(self):
        import server_monitor

        fake_lines = "\n".join([
            json.dumps({
                "__CURSOR": "c1",
                "SYSLOG_IDENTIFIER": "systemd",
                "_PID": "3991",
                "_UID": "1000",
                "_SYSTEMD_USER_UNIT": "exit.target",
                "MESSAGE": "Reached target shutdown.target - Shutdown.",
            }),
            json.dumps({
                "__CURSOR": "c2",
                "SYSLOG_IDENTIFIER": "python",
                "_SYSTEMD_UNIT": "server-master-bot.service",
                "_PID": "902",
                "_UID": "0",
                "MESSAGE": "[ERROR] simulated bot log",
            }),
            json.dumps({
                "__CURSOR": "c3",
                "SYSLOG_IDENTIFIER": "sshd",
                "_PID": "1234",
                "_UID": "0",
                "MESSAGE": "Failed password for invalid user admin from 10.0.0.5 port 22 ssh2",
            }),
        ])
        mock_res = MagicMock(returncode=0, stdout=fake_lines)
        with patch("config.ENABLE_JOURNALCTL", True), patch("subprocess.run", return_value=mock_res):
            events, cursor = server_monitor.fetch_journalctl_events_after("c0")

        self.assertEqual(cursor, "c3")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["category"], "security")
        self.assertIn("admin", events[0]["summary"])
        self.assertIn("10.0.0.5", events[0]["summary"])

    def test_journalctl_ignores_random_daemon_warnings_and_custom_keywords(self):
        import server_monitor

        with patch("config.CUSTOM_LOG_KEYWORDS", ["fail", "restart"]):
            self.assertIsNone(
                server_monitor.classify_log_entry(
                    "NetworkManager: <warn> [1234] something failed temporarily",
                    source="journalctl",
                )
            )
            self.assertIsNone(
                server_monitor.classify_log_entry(
                    "systemd[1]: Started apt-daily.service",
                    source="journalctl",
                )
            )

    def test_severity_order_includes_error(self):
        import background_tasks

        self.assertIn("ERROR", background_tasks.SEVERITY_ORDER)
        self.assertTrue(background_tasks.is_alert_allowed({"severity": "ERROR"}))


class TestSpecsAndTemperatures(unittest.TestCase):
    def test_format_bytes(self):
        import server_monitor

        self.assertEqual(server_monitor.format_bytes(512), "512 B")
        self.assertEqual(server_monitor.format_bytes(2048), "2 KB")
        self.assertEqual(server_monitor.format_bytes(1024 * 1024 * 1.5), "1.50 MB")
        self.assertEqual(server_monitor.format_bytes(1024**3 * 2.5), "2.50 GB")

    def test_temperatures_parses_hwmon_and_k10temp_quirk_and_thermal_zone(self):
        import server_monitor

        with tempfile.TemporaryDirectory() as tmp:
            hw_dir = os.path.join(tmp, "hwmon")
            tz_dir = os.path.join(tmp, "thermal")
            os.makedirs(os.path.join(hw_dir, "hwmon0"))
            os.makedirs(os.path.join(hw_dir, "hwmon1"))
            os.makedirs(os.path.join(tz_dir, "thermal_zone0"))

            with open(os.path.join(hw_dir, "hwmon0", "name"), "w") as f:
                f.write("k10temp\n")
            with open(os.path.join(hw_dir, "hwmon0", "temp1_input"), "w") as f:
                f.write("6125\n")
            with open(os.path.join(hw_dir, "hwmon0", "temp1_max"), "w") as f:
                f.write("70000\n")

            with open(os.path.join(hw_dir, "hwmon1", "name"), "w") as f:
                f.write("coretemp\n")
            with open(os.path.join(hw_dir, "hwmon1", "temp1_input"), "w") as f:
                f.write("46500\n")
            with open(os.path.join(hw_dir, "hwmon1", "temp1_label"), "w") as f:
                f.write("Package id 0\n")
            with open(os.path.join(hw_dir, "hwmon1", "fan1_input"), "w") as f:
                f.write("1450\n")

            with open(os.path.join(tz_dir, "thermal_zone0", "type"), "w") as f:
                f.write("acpitz\n")
            with open(os.path.join(tz_dir, "thermal_zone0", "temp"), "w") as f:
                f.write("39000\n")

            with patch("server_monitor._get_disk_smart_temperatures", return_value=[]):
                with patch("shutil.which", return_value=None):
                    temps = server_monitor.get_temperatures(hwmon_root=hw_dir, thermal_root=tz_dir)

            self.assertEqual(len(temps["cpu_temps"]), 2)
            self.assertTrue(temps["cpu_temps"][0]["is_tctl_idle"])
            self.assertEqual(temps["cpu_temps"][1]["temp_c"], 46.5)
            self.assertEqual(temps["other_temps"][0]["temp_c"], 39.0)
            self.assertEqual(temps["fans"][0]["rpm"], 1450)
            self.assertEqual(temps["max_temp_c"], 46.5)

            summary = "\n".join(server_monitor.format_temp_summary(temps))
            self.assertIn("Normal / Salqin", summary)
            self.assertIn("46.5°C", summary)
            self.assertIn("1450 RPM", summary)

    def test_format_server_stats_and_detailed_specs(self):
        import main

        stats = main.format_server_stats()
        self.assertIn("SERVER STATISTIKASI VA HOLATI", stats)
        self.assertIn("CPU:", stats)
        self.assertIn("Haroratlar", stats)
        self.assertIn("GB", stats)

        specs = main.format_detailed_specs()
        self.assertIn("SERVER TEXNIK XUSUSIYATLARI", specs)
        self.assertIn("Protsessor (CPU)", specs)
        self.assertIn("Fizik Disklar", specs)


if __name__ == "__main__":
    unittest.main()

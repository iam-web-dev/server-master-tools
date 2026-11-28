import unittest
from unittest.mock import patch, MagicMock
import os
import sys

# Add current directory to path
sys.path.append(os.getcwd())

from core.attack_detector import AttackDetector
from core.health_checker import HealthChecker

class TestDefenseModules(unittest.TestCase):
    def test_connection_stats_mock(self):
        detector = AttackDetector(connection_threshold=2)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                stdout="ESTAB 0 0 127.0.0.1:80 192.168.1.1:12345\nESTAB 0 0 127.0.0.1:80 192.168.1.1:12346\nESTAB 0 0 127.0.0.1:80 1.1.1.1:54321",
                returncode=0
            )
            stats = detector.get_connection_stats()
            self.assertEqual(stats["unique_ips"], 2)
            self.assertIn("192.168.1.1", stats["suspicious_ips"])
            self.assertEqual(stats["suspicious_ips"]["192.168.1.1"], 2)

    def test_zombie_check_mock(self):
        checker = HealthChecker()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                stdout="PID PPID STAT COMM\n123 1 Z defunct\n456 1 S python",
                returncode=0
            )
            zombies = checker.check_zombie_processes()
            self.assertEqual(len(zombies), 1)
            self.assertEqual(zombies[0]["pid"], "123")

    def test_entropy_check(self):
        checker = HealthChecker()
        with patch("builtins.open") as mock_open:
            mock_open.side_effect = [
                MagicMock(__enter__=MagicMock(return_value=MagicMock(read=MagicMock(return_value="256")))),
                MagicMock(__enter__=MagicMock(return_value=MagicMock(read=MagicMock(return_value="4096"))))
            ]
            entropy = checker.check_system_entropy()
            self.assertEqual(entropy["available"], 256)
            self.assertEqual(entropy["percent"], 6.2)

if __name__ == "__main__":
    unittest.main()

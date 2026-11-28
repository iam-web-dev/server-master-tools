"""
Attack detection module for detecting DDoS, brute-force, and other malicious activities.
"""

import logging
import subprocess
import re
import time
from collections import Counter
from typing import Any

logger = logging.getLogger(__name__)

class AttackDetector:
    def __init__(self, connection_threshold: int = 100, brute_force_threshold: int = 10):
        self.connection_threshold = connection_threshold
        self.brute_force_threshold = brute_force_threshold

    def get_connection_stats(self) -> dict[str, Any]:
        """
        Analyzes current TCP connections to find potential DDoS or port scanning.
        Returns IP addresses with high connection counts.
        """
        try:
            # Get all established and waiting connections
            # -n: numeric, -t: tcp, -u: udp, -a: all
            res = subprocess.run(["ss", "-ntu", "-H"], capture_output=True, text=True, timeout=5)
            lines = res.stdout.strip().split("\n")

            ip_counts = Counter()
            ip_ports = {} # To detect port scanning: {ip: set(ports)}
            for line in lines:
                parts = line.split()
                if len(parts) >= 5:
                    # Remote address is usually parts[5] or parts[4] depending on state
                    peer_addr = parts[4] if len(parts) == 5 else parts[5]
                    ip, _, port = peer_addr.rpartition(":")
                    ip = ip.strip("[]")
                    if ip and ip not in ("127.0.0.1", "::1", "0.0.0.0", "*"):
                        ip_counts[ip] += 1
                        if ip not in ip_ports:
                            ip_ports[ip] = set()
                        ip_ports[ip].add(port)

            suspicious_ips = {ip: count for ip, count in ip_counts.items() if count >= self.connection_threshold}

            # Detect port scanning: one IP connecting to more than 20 different ports
            port_scanners = {ip: len(ports) for ip, ports in ip_ports.items() if len(ports) > 20}

            return {
                "total_active_connections": len(lines),
                "unique_ips": len(ip_counts),
                "suspicious_ips": suspicious_ips,
                "port_scanners": port_scanners,
                "top_ips": dict(ip_counts.most_common(10))
            }
        except Exception as e:
            logger.error(f"Error in get_connection_stats: {e}")
            return {"error": str(e)}

    async def detect_brute_force(self) -> list[dict[str, Any]]:
        """
        Analyzes recent logs for brute-force patterns across multiple services.
        """
        incidents = []
        # Check SSH brute force via journalctl
        try:
            # Look for failed logins in the last 10 minutes
            cmd = ["journalctl", "_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service",
                   "--since", "10 minutes ago", "--no-pager"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)

            failed_logins = re.findall(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)", res.stdout)
            ip_counts = Counter(failed_logins)

            for ip, count in ip_counts.items():
                if count >= self.brute_force_threshold:
                    incidents.append({
                        "type": "brute_force",
                        "service": "ssh",
                        "ip": ip,
                        "count": count,
                        "severity": "HIGH" if count > 20 else "MEDIUM"
                    })
        except Exception as e:
            logger.error(f"Error detecting SSH brute force: {e}")

        return incidents

    def check_volumetric_anomaly(self, rx_bytes_delta: int, tx_bytes_delta: int, duration: float) -> dict[str, Any]:
        """
        Checks if network throughput is abnormally high.
        """
        if duration <= 0:
            return {"anomaly": False}

        rx_mbps = (rx_bytes_delta * 8) / (1024 * 1024 * duration)
        tx_mbps = (tx_bytes_delta * 8) / (1024 * 1024 * duration)

        # Thresholds could be configurable, e.g., 500 Mbps
        threshold = 500.0

        is_anomaly = rx_mbps > threshold or tx_mbps > threshold

        return {
            "anomaly": is_anomaly,
            "rx_mbps": round(rx_mbps, 2),
            "tx_mbps": round(tx_mbps, 2),
            "threshold_mbps": threshold
        }

def run_attack_check() -> dict[str, Any]:
    detector = AttackDetector()
    conn_stats = detector.get_connection_stats()

    # Simple sync check for now
    findings = []
    if conn_stats.get("suspicious_ips"):
        for ip, count in conn_stats["suspicious_ips"].items():
            findings.append(f"High connection count from {ip}: {count} connections")

    return {
        "conn_stats": conn_stats,
        "findings": findings,
        "timestamp": time.time()
    }

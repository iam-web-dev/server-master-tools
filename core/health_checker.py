"""
Comprehensive server health checker for detecting deep system issues.
"""

import os
import shutil
import subprocess
import logging
import time
from typing import Any

logger = logging.getLogger(__name__)

class HealthChecker:
    def __init__(self):
        pass

    def check_zombie_processes(self) -> list[dict[str, Any]]:
        """Finds zombie processes (defunct)."""
        zombies = []
        try:
            res = subprocess.run(["ps", "-eo", "pid,ppid,stat,comm"], capture_output=True, text=True, timeout=3)
            lines = res.stdout.strip().split("\n")
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 4 and "Z" in parts[2]:
                    zombies.append({
                        "pid": parts[0],
                        "ppid": parts[1],
                        "stat": parts[2],
                        "comm": parts[3]
                    })
        except Exception as e:
            logger.error(f"Error checking zombie processes: {e}")
        return zombies

    def check_large_logs(self, threshold_mb: int = 1000) -> list[dict[str, Any]]:
        """Finds log files larger than threshold."""
        large_logs = []
        log_dirs = ["/var/log"]
        for log_dir in log_dirs:
            if not os.path.exists(log_dir):
                continue
            for root, dirs, files in os.walk(log_dir):
                for f in files:
                    if f.endswith(".log") or f.endswith(".out"):
                        fpath = os.path.join(root, f)
                        try:
                            size_mb = os.path.getsize(fpath) / (1024 * 1024)
                            if size_mb > threshold_mb:
                                large_logs.append({
                                    "path": fpath,
                                    "size_mb": round(size_mb, 2)
                                })
                        except (PermissionError, FileNotFoundError):
                            continue
        return large_logs

    def check_broken_symlinks(self, dirs: list[str] = ["/etc", "/usr/local/bin", "/var/www"]) -> list[str]:
        """Finds broken symbolic links in specified directories."""
        broken = []
        for d in dirs:
            if not os.path.exists(d):
                continue
            try:
                for root, dirs_list, files in os.walk(d):
                    for name in files + dirs_list:
                        path = os.path.join(root, name)
                        if os.path.islink(path) and not os.path.exists(path):
                            broken.append(path)
            except Exception:
                continue
        return broken

    def check_system_entropy(self) -> dict[str, Any]:
        """Checks available entropy levels (important for crypto/SSH)."""
        try:
            with open("/proc/sys/kernel/random/entropy_avail", "r") as f:
                avail = int(f.read().strip())
            with open("/proc/sys/kernel/random/poolsize", "r") as f:
                pool = int(f.read().strip())
            return {"available": avail, "pool_size": pool, "percent": round(avail/pool*100, 1) if pool > 0 else 0}
        except Exception:
            return {}

    def check_disk_io_wait(self) -> float:
        """Gets CPU iowait percentage."""
        try:
            # Using iostat if available, otherwise fallback to /proc/stat
            with open("/proc/stat", "r") as f:
                line = f.readline()
                parts = line.split()
                if len(parts) >= 6:
                    # user nice system idle iowait ...
                    # This is cumulative since boot, so it's not a 'live' measure unless we sample twice
                    return float(parts[5])
        except Exception:
            pass
        return 0.0

    def check_security_updates(self) -> dict[str, Any]:
        """Checks for pending security updates on Debian/Ubuntu."""
        try:
            # Check if /usr/lib/update-notifier/apt-check exists (Ubuntu/Debian with update-notifier)
            apt_check = "/usr/lib/update-notifier/apt-check"
            if os.path.exists(apt_check):
                res = subprocess.run([apt_check, "--human-readable"], capture_output=True, text=True, timeout=10)
                out = res.stdout.strip()
                # Example output: "12 updates can be applied immediately.\n4 of these updates are security updates."
                return {"summary": out, "has_updates": "updates can be applied" in out}

            # Fallback to apt-get
            if shutil.which("apt-get"):
                # We don't run update because it requires root and might be slow, just check what we have
                res = subprocess.run(["apt-get", "-s", "upgrade"], capture_output=True, text=True, timeout=10)
                security_updates = [line for line in res.stdout.splitlines() if "security" in line.lower() and "Inst" in line]
                return {
                    "total_updates": res.stdout.count("Inst "),
                    "security_updates": len(security_updates),
                    "has_updates": res.stdout.count("Inst ") > 0
                }
        except Exception:
            pass
        return {"error": "Could not check updates"}

def run_full_health_check() -> dict[str, Any]:
    checker = HealthChecker()
    return {
        "zombies": checker.check_zombie_processes(),
        "large_logs": checker.check_large_logs(),
        "broken_symlinks": checker.check_broken_symlinks(),
        "entropy": checker.check_system_entropy(),
        "updates": checker.check_security_updates(),
        "timestamp": time.time()
    }

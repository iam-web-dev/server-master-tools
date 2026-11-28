import asyncio
import html
import json
import logging
import shutil
import subprocess

from core.security import redact_secrets, validate_identifier

logger = logging.getLogger(__name__)


def is_docker_installed() -> bool:
    """Serverda Docker o'rnatilganmi tekshirish."""
    return shutil.which("docker") is not None


def _parse_docker_ps_lines(raw_stdout: str) -> list[dict]:
    containers = []
    for line in raw_stdout.strip().split("\n"):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            c_id = item.get("ID", "")
            c_name = item.get("Names", c_id)
            status_raw = item.get("Status", "")
            state = item.get("State", "unknown")
            image = item.get("Image", "")

            is_running = state.lower() == "running" or "up" in status_raw.lower()
            containers.append({
                "id": c_id,
                "name": c_name,
                "image": image,
                "state": state,
                "status_str": status_raw,
                "is_running": is_running,
                "ports": item.get("Ports", ""),
            })
        except Exception:
            continue
    return containers


def get_containers_summary_sync() -> list[dict]:
    """Sinxron tarzda Docker konteynerlari holatini olish."""
    if not is_docker_installed():
        return []
    try:
        res = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        if res.returncode == 0 and res.stdout.strip():
            return _parse_docker_ps_lines(res.stdout)
    except Exception as e:
        logger.debug(f"Docker konteynerlarini olishda xato: {e}")
    return []


async def get_containers_summary() -> list[dict]:
    """Barcha Docker konteynerlari holatini olish."""
    if not is_docker_installed():
        return []

    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "ps", "-a", "--format", "{{json .}}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        if proc.returncode != 0:
            return []
        return _parse_docker_ps_lines(stdout.decode("utf-8", errors="replace"))
    except Exception as e:
        logger.debug(f"Docker konteynerlarini olishda xato: {e}")
        return []


async def get_container_stats() -> list[dict]:
    """Docker konteynerlarining CPU, RAM va tarmoq resurs sarfini olish."""
    if not is_docker_installed():
        return []
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "stats", "--no-stream", "--format", "{{json .}}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=6.0)
        if proc.returncode != 0:
            return []
        stats = []
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                stats.append({
                    "id": obj.get("ID", ""),
                    "name": obj.get("Name", ""),
                    "cpu_perc": obj.get("CPUPerc", "0%"),
                    "mem_usage": obj.get("MemUsage", ""),
                    "mem_perc": obj.get("MemPerc", "0%"),
                    "net_io": obj.get("NetIO", ""),
                    "block_io": obj.get("BlockIO", ""),
                    "pids": obj.get("PIDs", "0"),
                })
            except Exception:
                continue
        return stats
    except Exception as e:
        logger.debug(f"Docker stats olishda xato: {e}")
        return []


async def inspect_container(container_id: str) -> dict:
    """Bitta konteyner haqida batafsil ma'lumot (state, restart count, health, mounts, ports)."""
    ok, clean_id = validate_identifier(container_id, "container_id")
    if not ok:
        return {"error": clean_id}
    if not is_docker_installed():
        return {"error": "Docker is not installed"}
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "inspect", clean_id,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        if proc.returncode != 0:
            return {"error": stderr.decode("utf-8", errors="replace").strip() or "Inspect failed"}
        arr = json.loads(stdout.decode("utf-8", errors="replace"))
        if not arr:
            return {"error": "Container not found"}
        info = arr[0]
        state = info.get("State", {})
        return {
            "id": info.get("Id", "")[:12],
            "name": info.get("Name", "").lstrip("/"),
            "image": info.get("Config", {}).get("Image", ""),
            "status": state.get("Status", "unknown"),
            "running": bool(state.get("Running", False)),
            "oom_killed": bool(state.get("OOMKilled", False)),
            "exit_code": state.get("ExitCode", 0),
            "restart_count": info.get("RestartCount", 0),
            "health": (state.get("Health") or {}).get("Status", "none"),
            "started_at": state.get("StartedAt", ""),
            "ports": info.get("NetworkSettings", {}).get("Ports", {}),
        }
    except Exception as e:
        return {"error": str(e)}


async def get_container_logs(container_id: str, tail: int = 50) -> str:
    """Konteynerning oxirgi loglarini olish."""
    ok, clean_id = validate_identifier(container_id, "container_id")
    if not ok:
        return f"⚠️ {clean_id}"
    if not is_docker_installed():
        return "⚠️ Docker o'rnatilmagan."

    safe_tail = min(max(1, int(tail)), 300)
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "logs", "--tail", str(safe_tail), clean_id,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=6.0)
        out = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace").strip()
        res = redact_secrets(out or err or "(Loglar bo'sh)")
        if len(res) > 3500:
            res = res[-3500:] + "\n... [qisqartirildi]"
        return res
    except Exception as e:
        return f"❌ Loglarni olishda xatolik: {e}"


async def control_container(container_id: str, action: str) -> tuple[bool, str]:
    """Docker konteynerini boshqarish (restart, stop, start)."""
    ok, clean_id = validate_identifier(container_id, "container_id")
    if not ok:
        return False, f"⚠️ {clean_id}"
    if not is_docker_installed():
        return False, "⚠️ Docker o'rnatilmagan."

    if action not in ("restart", "stop", "start"):
        return False, f"⚠️ Noto'g'ri amal: {action}"

    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", action, clean_id,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        if proc.returncode == 0:
            return True, f"✅ Konteyner <code>{html.escape(clean_id)}</code> muvaffaqiyatli <b>{action}</b> qilindi."
        else:
            err = redact_secrets(stderr.decode("utf-8", errors="replace").strip() or stdout.decode("utf-8", errors="replace").strip())
            return False, f"❌ Xatolik ({action}):\n<code>{html.escape(err)}</code>"
    except Exception as e:
        return False, f"❌ Xatolik: {html.escape(str(e))}"

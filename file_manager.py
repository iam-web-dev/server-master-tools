import asyncio
import html
import logging
import os
import shutil
import subprocess

import server_monitor
from core.security import is_sensitive_path, redact_secrets

logger = logging.getLogger(__name__)


def tail_file(filepath: str, lines: int = 40) -> tuple[bool, str]:
    """Read the last lines of a file safely without filling memory."""
    clean_path = os.path.realpath(os.path.abspath(filepath.strip()))
    if is_sensitive_path(clean_path):
        return False, f"⛔️ Security policy: reading private files is prohibited: <code>{html.escape(clean_path)}</code>"

    if not os.path.exists(clean_path):
        return False, f"⚠️ File not found: <code>{html.escape(clean_path)}</code>"

    if os.path.isdir(clean_path):
        return False, f"⚠️ This is a directory, not a file: <code>{html.escape(clean_path)}</code>"

    safe_lines = min(max(1, int(lines)), 500)

    # 1. If the tail command is available on the system (fastest and safest on Linux)
    if shutil.which("tail"):
        try:
            res = subprocess.run(
                ["tail", "-n", str(safe_lines), clean_path],
                capture_output=True,
                text=True,
                timeout=3,
                errors="replace",
            )
            out = redact_secrets(res.stdout)
            if not out.strip():
                out = "(File is empty)"
            return True, out
        except Exception:
            pass

    # 2. Python fallback: only read the last 128KB block (prevents OOM)
    try:
        buffer_size = 128 * 1024
        file_size = os.path.getsize(clean_path)
        with open(clean_path, "r", encoding="utf-8", errors="replace") as f:
            if file_size > buffer_size:
                f.seek(file_size - buffer_size)
            all_lines = f.readlines()
            tail_lines = all_lines[-safe_lines:] if file_size <= buffer_size else all_lines[1:][-safe_lines:]
            content = redact_secrets("".join(tail_lines))
            if not content.strip():
                content = "(File is empty)"
            return True, content
    except Exception as e:
        return False, f"❌ Reading file error: {html.escape(str(e))}"


def prepare_file_for_download(filepath: str, max_size_mb: int = 45) -> tuple[bool, str, bytes | None, str]:
    """
    Prepare a file for download via Telegram.
    Returns: (ok, message, file_bytes, filename)
    """
    clean_path = os.path.realpath(os.path.abspath(filepath.strip()))
    filename = os.path.basename(clean_path)

    if is_sensitive_path(clean_path):
        return False, f"⛔️ Security policy: downloading private files is prohibited: <code>{html.escape(clean_path)}</code>", None, filename

    if not os.path.exists(clean_path):
        return False, f"⚠️ File not found: <code>{html.escape(clean_path)}</code>", None, filename

    if os.path.isdir(clean_path):
        return False, f"⚠️ This is a directory: <code>{html.escape(clean_path)}</code>. Only files can be downloaded.", None, filename

    try:
        size_bytes = os.path.getsize(clean_path)
        size_mb = size_bytes / (1024 * 1024)
        if size_mb > max_size_mb:
            return (
                False,
                f"⚠️ File is too large (<code>{round(size_mb, 1)} MB</code>). Telegram bot limit: {max_size_mb} MB.",
                None,
                filename,
            )

        with open(clean_path, "rb") as f:
            data = f.read()

        return True, "✅ File ready.", data, filename
    except PermissionError:
        return False, f"⛔️ Insufficient permissions to read file: <code>{clean_path}</code>", None, filename
    except Exception as e:
        return False, f"❌ Error: {str(e)}", None, filename


async def clean_system_cache() -> dict[str, str]:
    """
    Clean server cache (journalctl vacuum, apt clean, docker system prune).
    """
    before_disk = server_monitor.get_disk_usage()
    actions_done = []

    # 1. Journalctl vacuum
    if shutil.which("journalctl"):
        try:
            proc = await asyncio.create_subprocess_exec(
                "journalctl", "--vacuum-time=2d",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            actions_done.append("• Journalctl logs older than 2 days cleaned.")
        except Exception:
            pass

    # 2. Apt clean
    if shutil.which("apt-get"):
        try:
            proc = await asyncio.create_subprocess_exec(
                "apt-get", "clean",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.communicate()
            actions_done.append("• APT package cache in /var/cache/apt/archives cleaned.")
        except Exception:
            pass

    # 3. Docker system prune
    if shutil.which("docker"):
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "system", "prune", "-f",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            actions_done.append("• Docker unused resources cleaned.")
        except Exception:
            pass

    after_disk = server_monitor.get_disk_usage()
    freed_gb = max(0.0, round(after_disk["free_gb"] - before_disk["free_gb"], 2))

    summary = (
        f"🧹 <b>SERV ER CACHE AND UNUSED FILES CLEANED!</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\\n"
        + "\\n".join(actions_done or ["• No cleanup actions available."]) +
        f"\\n━━━━━━━━━━━━━━━━━━━━\\n"
        f"💾 <b>Current free disk space:</b> <code>{after_disk['free_gb']} GB</code> ({after_disk['percent']}% used)\\n"
        f"🎉 <i>Freed space: approximately {freed_gb} GB</i>"
    )

    return {
        "status": "success",
        "details": summary,
        "freed_gb": str(freed_gb),
    }
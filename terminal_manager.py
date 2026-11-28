import asyncio
import html
import logging
import os
import re
import shlex

import config
from core.permissions import PermissionLevel, check_terminal_command_safety
from core.security import redact_secrets

logger = logging.getLogger(__name__)

# Current working directory for each user
_user_cwds: dict[int, str] = {}
DEFAULT_TIMEOUT = 60
OUTPUT_LIMIT_CHARS = 3800


def get_user_cwd(user_id: int | None = None) -> str:
    """Get the current working directory of a user."""
    if user_id and user_id in _user_cwds:
        cwd = _user_cwds[user_id]
        if os.path.exists(cwd) and os.path.isdir(cwd):
            return cwd
    return os.getcwd()


def reset_user_cwd(user_id: int):
    """Reset a user's working directory to the initial state."""
    if user_id in _user_cwds:
        del _user_cwds[user_id]


async def execute_command(
    command: str,
    user_id: int | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[str, bytes | None, str]:
    """
    Execute a Linux command with root privileges asynchronously.

    Returns:
        (formatted_text, file_bytes_if_large, current_cwd)
    """
    clean_cmd = command.strip()
    cwd = get_user_cwd(user_id)

    if not getattr(config, "TERMINAL_ENABLED", True):
        return ("⛔️ Terminal module is disabled via configuration (TERMINAL_ENABLED=false).", None, cwd)

    if not clean_cmd:
        return ("⚠️ Empty command provided.", None, cwd)

    perm_level, safety_reason = check_terminal_command_safety(clean_cmd)
    if perm_level == PermissionLevel.RESTRICTED:
        try:
            from core.database import get_database
            get_database().record_audit_log(
                actor=f"tg:{user_id or 'unknown'}",
                channel="terminal",
                action="terminal_blocked",
                target=clean_cmd[:120],
                permission_level=int(PermissionLevel.RESTRICTED),
                status="blocked",
                details={"reason": safety_reason},
            )
        except Exception:
            pass
        return (f"⛔️ <b>Security restriction (Level 3):</b> {html.escape(safety_reason)}", None, cwd)

    # Wrap the command in a bash script to check and track the cd command
    # Determine the current directory after command completion using a marker
    cwd_marker = "__MASTER_BOT_CWD_MARKER__"
    wrapped_cmd = f"{clean_cmd}\n__RET=$?\necho '{cwd_marker}'\npwd\nexit $__RET"

    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["PATH"] = env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")

    proc = None
    try:
        proc = await asyncio.create_subprocess_shell(
            wrapped_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.DEVNULL,
            cwd=cwd,
            env=env,
        )

        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        if proc:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return (
            f"⏱ <b>Error: Command timeout (Timeout: {timeout}s)!</b>\n"
            "Command was not executed or hung.",
            None,
            cwd,
        )
    except Exception as e:
        return (f"❌ <b>Error executing command:</b>\n<code>{html.escape(str(e))}</code>", None, cwd)

    raw_stdout = stdout_bytes.decode("utf-8", errors="replace")
    raw_stderr = stderr_bytes.decode("utf-8", errors="replace")
    return_code = proc.returncode if proc else 0

    # Check the CWD marker and get the new directory
    new_cwd = cwd
    actual_stdout = raw_stdout
    if cwd_marker in raw_stdout:
        parts = raw_stdout.split(cwd_marker)
        actual_stdout = parts[0].rstrip("\r\n")
        after_marker = parts[1].strip().split("\n")
        if after_marker and os.path.exists(after_marker[0].strip()):
            new_cwd = after_marker[0].strip()
            if user_id:
                _user_cwds[user_id] = new_cwd

    full_output = ""
    if actual_stdout:
        full_output += actual_stdout
    if raw_stderr:
        if full_output:
            full_output += "\n"
        full_output += f"[STDERR]\n{raw_stderr}"
    full_output = redact_secrets(full_output)

    try:
        from core.database import get_database
        get_database().record_audit_log(
            actor=f"tg:{user_id or 'unknown'}",
            channel="terminal",
            action="terminal_exec",
            target=clean_cmd[:120],
            permission_level=int(PermissionLevel.APPROVAL_REQUIRED),
            status="success" if return_code == 0 else f"exit_{return_code}",
            details={"cwd": new_cwd, "return_code": return_code},
        )
    except Exception:
        pass

    status_icon = "✅" if return_code == 0 else f"❌ (Exit code: {return_code})"

    # Check for large output
    if len(full_output) > OUTPUT_LIMIT_CHARS:
        file_bytes = full_output.encode("utf-8")
        preview = full_output[:1200]
        text = (
            f"💻 <b>COMMAND RESULT ({status_icon})</b>\n"
            f"📁 <b>Directory:</b> <code>{new_cwd}</code>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"<pre>{html.escape(preview)}\n... [Output exceeds limit ({len(full_output)} characters)]</pre>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"📎 <i>Full result attached as .txt file.</i>"
        )
        return (text, file_bytes, new_cwd)
    else:
        content = full_output if full_output.strip() else "(No output / No result)"
        text = (
            f"💻 <b>COMMAND RESULT ({status_icon})</b>\n"
            f"📁 <b>Directory:</b> <code>{new_cwd}</code>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"<pre>{html.escape(content)}</pre>"
        )
        return (text, None, new_cwd)
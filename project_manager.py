import asyncio
import glob
import html
import json
import logging
import os
import shutil
import signal
import subprocess

import config
import docker_manager
from core.security import is_path_within, redact_secrets, validate_identifier

logger = logging.getLogger(__name__)


def _is_tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def get_directory_projects() -> list[dict]:
    """
    Independent projects (frontend, backend, bots) in the projects directory (e.g., /home/server/Projects/).
    Checks for each project whether it has manage.sh, systemd, docker, or an individual process.
    """
    projects_dir = getattr(config, "PROJECTS_DIR", "/home/server/Projects")
    if not os.path.exists(projects_dir):
        return []

    local_apps = []
    try:
        entries = sorted(os.listdir(projects_dir))
        for item in entries:
            proj_path = os.path.join(projects_dir, item)
            if not os.path.isdir(proj_path) or item.startswith("."):
                continue

            manage_sh = os.path.join(proj_path, "manage.sh")
            has_manage = os.path.isfile(manage_sh) and os.access(manage_sh, os.X_OK)
            service_file = f"{item}.service"
            has_systemd = os.path.isfile(f"/etc/systemd/system/{service_file}") or os.path.isfile(os.path.join(proj_path, service_file))
            has_package_json = os.path.isfile(os.path.join(proj_path, "package.json"))

            # Determine current project status
            status = "inactive"
            active_pids = []

            # 1. Check status via systemctl
            if has_systemd or has_manage:
                try:
                    res = subprocess.run(
                        ["systemctl", "is-active", item],
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    svc_status = res.stdout.strip()
                    if svc_status in ("active", "activating"):
                        status = "active"
                    elif svc_status in ("failed", "deactivating"):
                        status = "failed"
                except Exception:
                    pass

            # 2. If systemd is inactive, search within processes
            if status != "active":
                if os.path.abspath(__file__).startswith(os.path.abspath(proj_path) + os.sep):
                    status = f"active (self, PID: {os.getpid()})"
                else:
                    try:
                        # Search for processes running in this project directory
                        pgrep = subprocess.run(
                            ["pgrep", "-f", proj_path],
                            capture_output=True,
                            text=True,
                            timeout=2,
                        )
                        if pgrep.returncode == 0 and pgrep.stdout.strip():
                            pids = pgrep.stdout.strip().split()
                            active_pids = [p for p in pids if int(p) != os.getpid()]
                            if active_pids:
                                status = f"running (PID: {','.join(active_pids[:2])})"
                    except Exception:
                        pass

            # Type and details
            if has_manage:
                proj_type = "manage"
                details = f"Script: manage.sh | Path: {proj_path}"
            elif has_systemd:
                proj_type = "systemd"
                details = f"Systemd: {service_file} | Path: {proj_path}"
            elif has_package_json:
                proj_type = "node"
                details = f"Node/Frontend App | Path: {proj_path}"
            else:
                proj_type = "app"
                details = f"Project directory: {proj_path}"

            local_apps.append({
                "id": item,
                "name": item,
                "type": proj_type,
                "status": status,
                "path": proj_path,
                "has_manage": has_manage,
                "has_systemd": has_systemd,
                "details": details,
            })
    except Exception as e:
        logger.warning(f"Error scanning projects directory: {e}")

    return local_apps


def get_systemd_custom_services() -> list[dict]:
    """/etc/systemd/system/ directory with custom project services."""
    services = []
    service_dir = "/etc/systemd/system"
    if not os.path.exists(service_dir):
        return services

    # Ignored system services that shouldn't clutter the project list
    ignored_prefixes = ("multi-user.target", "getty", "systemd", "snap", "cloud", "ssh", "network")

    try:
        for fname in os.listdir(service_dir):
            if fname.endswith(".service") and not fname.startswith("."):
                if any(fname.startswith(p) for p in ignored_prefixes):
                    continue

                svc_name = fname.replace(".service", "")
                try:
                    res = subprocess.run(
                        ["systemctl", "is-active", fname],
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    status = res.stdout.strip() or "inactive"
                except Exception:
                    status = "unknown"

                services.append({
                    "id": fname,
                    "name": svc_name,
                    "type": "systemd",
                    "status": status,
                    "details": f"Systemd Service ({fname})",
                })
    except Exception as e:
        logger.warning(f"Error reading systemd services: {e}")

    return services


def get_pm2_projects() -> list[dict]:
    """Node/Python projects managed by PM2."""
    if not _is_tool_available("pm2"):
        return []

    try:
        res = subprocess.run(["pm2", "jlist"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            apps = []
            for item in data:
                status = item.get("pm2_env", {}).get("status", "unknown")
                pid = item.get("pid", 0)
                mem = item.get("monit", {}).get("memory", 0) / (1024 * 1024)
                cpu = item.get("monit", {}).get("cpu", 0)
                apps.append({
                    "id": item.get("name", str(item.get("pm_id"))),
                    "name": item.get("name", "pm2_app"),
                    "type": "pm2",
                    "status": status,
                    "pid": pid,
                    "details": f"CPU: {cpu}% | RAM: {round(mem, 1)} MB",
                })
            return apps
    except Exception as e:
        logger.debug(f"Error getting PM2 info: {e}")
    return []


def get_docker_containers() -> list[dict]:
    """Docker containers list (via docker_manager)."""
    containers = []
    for c in docker_manager.get_containers_summary_sync():
        name = c["name"] or c["id"]
        containers.append({
            "id": name,
            "name": name,
            "type": "docker",
            "status": c["state"],
            "details": f"Image: {c['image'][:20]} | Status: {c['status_str']}",
        })
    return containers


def get_standalone_processes() -> list[dict]:
    """
    Background running backend/frontend/bot processes
    (python, node, uvicorn, gunicorn, etc.)
    """
    processes = []
    own_pid = os.getpid()

    try:
        res = subprocess.run(
            ["ps", "-eo", "pid,user,%cpu,%mem,comm,args", "--sort=-%mem"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0 and res.stdout.strip():
            lines = res.stdout.strip().split("\n")[1:]
            for line in lines:
                parts = line.split(maxsplit=5)
                if len(parts) >= 6:
                    pid_str, user, cpu, mem, comm, args = parts
                    try:
                        pid = int(pid_str)
                    except ValueError:
                        continue

                    if pid in (1, own_pid):
                        continue

                    args_lower = args.lower()
                    comm_lower = comm.lower()

                    # Interesting app keywords
                    is_app = any(kw in args_lower or kw in comm_lower for kw in [
                        "python", "node", "uvicorn", "gunicorn", "celery",
                        "fastapi", "django", "flask", "bot", "npm", "yarn", "vite", "next"
                    ])

                    # Filter out the bot itself
                    if "server-master-bot" in args_lower or ("main.py" in args_lower and "server-logs-bot" in args_lower):
                        continue

                    if is_app:
                        processes.append({
                            "id": str(pid),
                            "name": f"{comm} ({pid})",
                            "type": "process",
                            "status": "running",
                            "pid": pid,
                            "user": user,
                            "cpu": cpu,
                            "mem": mem,
                            "details": f"CPU: {cpu}% | RAM: {mem}% | CMD: {args[:55]}",
                        })
    except Exception as e:
        logger.warning(f"Error reading standalone processes: {e}")

    return processes[:12]


def scan_all_projects() -> dict[str, list[dict]]:
    """Classify and identify all projects and processes on the server."""
    return {
        "apps": get_directory_projects(),
        "systemd": get_systemd_custom_services(),
        "pm2": get_pm2_projects(),
        "docker": get_docker_containers(),
        "processes": get_standalone_processes(),
    }


async def control_project(proj_type: str, proj_id: str, action: str) -> tuple[bool, str]:
    """
    Project management (start, stop, restart, status).
    Works with manage.sh, systemd, pm2, docker, or processes.
    """
    allowed_actions = ("start", "stop", "restart", "status")
    if action not in allowed_actions:
        return False, f"⚠️ Invalid action: \"{html.escape(action)}\". Allowed: {', '.join(allowed_actions)}"

    ok_id, clean_id = validate_identifier(proj_id, "proj_id")
    if not ok_id:
        return False, f"⚠️ {html.escape(clean_id)}"
    proj_id = clean_id

    projects_dir = getattr(config, "PROJECTS_DIR", "/home/server/Projects")
    proj_path = os.path.join(projects_dir, proj_id)
    if not is_path_within(proj_path, projects_dir):
        return False, "⛔️ Invalid project path (path traversal is prohibited)."
    manage_sh = os.path.join(proj_path, "manage.sh")

    # 1. If the project has manage.sh
    if proj_type in ("manage", "apps", "app") and os.path.isfile(manage_sh):
        cmd = ["bash", manage_sh, action]
        cwd = proj_path
    # 2. If systemd
    elif proj_type == "systemd" or os.path.isfile(f"/etc/systemd/system/{proj_id}.service") or os.path.isfile(f"/etc/systemd/system/{proj_id}"):
        svc_name = proj_id if proj_id.endswith(".service") else f"{proj_id}.service"
        systemctl_bin = shutil.which("systemctl") or "/bin/systemctl"
        cmd = [systemctl_bin, action, svc_name] if os.geteuid() == 0 else ["sudo", systemctl_bin, action, svc_name]
        cwd = None
    # 3. PM2
    elif proj_type == "pm2":
        cmd = ["pm2", action, proj_id]
        cwd = None
    # 4. Docker
    elif proj_type == "docker":
        cmd = ["docker", action, proj_id]
        cwd = None
    # 5. Process (PID)
    elif proj_type == "process":
        try:
            pid = int(proj_id)
            if action in ("stop", "kill"):
                return await kill_process_by_pid(pid)
            elif action == "status":
                res = subprocess.run(["ps", "-p", str(pid), "-o", "pid,user,%cpu,%mem,stat,time,args"], capture_output=True, text=True)
                return True, f"📊 <b>PID {pid} status:</b>\n<pre>{html.escape(res.stdout)}</pre>"
            else:
                return False, f"ℹ️ Only \"Stop\" and \"Status\" are supported for simple process (PID {pid})."
        except ValueError:
            return False, "❌ Invalid PID number."
    else:
        # Last attempt: systemctl
        cmd = ["sudo", "systemctl", action, proj_id]
        cwd = None

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return False, f"⚠️ <code>{' '.join(cmd)}</code> command did not complete within the specified time (20s)."

        out = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace").strip()

        combined_output = out or err or f"Action completed (Exit code: {proc.returncode})"
        if len(combined_output) > 1500:
            combined_output = combined_output[:1500] + "... [truncated]"

        if proc.returncode == 0:
            return True, f"✅ <b>{proj_id}</b> was successfully <code>{action}</code>ed!\n\n📋 <b>Result:</b>\n<pre>{html.escape(combined_output)}</pre>"
        else:
            return False, f"⚠️ <b>{proj_id}</b> was <code>{action}</code>ed but exit code {proc.returncode}:\n<pre>{html.escape(combined_output)}</pre>"
    except Exception as e:
        return False, f"❌ An error occurred: {str(e)}"


async def get_project_logs(proj_type: str, proj_id: str, lines: int = 35) -> str:
    """Get the latest logs of a project."""
    projects_dir = getattr(config, "PROJECTS_DIR", "/home/server/Projects")
    proj_path = os.path.join(projects_dir, proj_id)

    # 1. If project is inside Projects directory
    if proj_type in ("manage", "apps", "app") or os.path.isdir(proj_path):
        # A) Check via Systemd
        svc_name = proj_id.replace(".service", "")
        if os.path.isfile(f"/etc/systemd/system/{svc_name}.service"):
            cmd = ["journalctl", "-u", f"{svc_name}.service", "-n", str(lines), "--no-pager"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
            except Exception:
                pass

        # B) Search for *.log files in the directory
        log_files = glob.glob(os.path.join(proj_path, "*.log"))
        if log_files:
            latest_log = max(log_files, key=os.path.getmtime)
            try:
                res = subprocess.run(["tail", f"-n{lines}", latest_log], capture_output=True, text=True, timeout=3)
                if res.returncode == 0 and res.stdout.strip():
                    return f"Source: {os.path.basename(latest_log)}\n" + res.stdout.strip()
            except Exception:
                pass

    # 2. Systemd
    if proj_type == "systemd" or proj_id.endswith(".service"):
        cmd = ["journalctl", "-u", proj_id, "-n", str(lines), "--no-pager"]
    # 3. PM2
    elif proj_type == "pm2":
        cmd = ["pm2", "logs", proj_id, "--lines", str(lines), "--nostream"]
    # 4. Docker
    elif proj_type == "docker":
        cmd = ["docker", "logs", "--tail", str(lines), proj_id]
    # 5. Process
    elif proj_type == "process":
        try:
            pid = int(proj_id)
            cwd_link = f"/proc/{pid}/cwd"
            if os.path.exists(cwd_link):
                real_cwd = os.path.realpath(cwd_link)
                logs = glob.glob(os.path.join(real_cwd, "*.log"))
                if logs:
                    res = subprocess.run(["tail", f"-n{lines}", logs[0]], capture_output=True, text=True, timeout=3)
                    return f"Source: {logs[0]}\n" + res.stdout.strip()
            return f"ℹ️ Log file not found for PID {pid} process."
        except Exception as e:
            return f"❌ Error finding logs: {e}"
    else:
        cmd = ["journalctl", "-u", proj_id, "-n", str(lines), "--no-pager"]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=6.0)
        except asyncio.TimeoutError:
            proc.kill()
            return "⏳ Retrieving logs timed out (Timeout)."

        out = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace").strip()
        result = out or err or "(Logs are empty)"
        if len(result) > 3500:
            result = result[-3500:] + "\n... [truncated]"
        return result
    except Exception as e:
        return f"❌ Error retrieving logs: {e}"


async def kill_process_by_pid(pid: int, sig: int = signal.SIGTERM) -> tuple[bool, str]:
    """Terminate a dangerous or resource-intensive process (Kill)."""
    own_pid = os.getpid()

    if pid <= 1:
        return False, "⛔️ It is forbidden to stop the system's init process (PID 1)!"

    if pid == own_pid:
        return False, "⛔️ It is forbidden to stop the bot's own process!"

    try:
        os.kill(pid, sig)
        await asyncio.sleep(0.5)
        try:
            os.kill(pid, 0)
            if sig != signal.SIGKILL:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        return True, f"✅ Process (PID: <code>{pid}</code>) was terminated."
    except ProcessLookupError:
        return True, f"ℹ️ Process (PID: <code>{pid}</code>) no longer exists."
    except PermissionError:
        return False, f"⛔️ Insufficient permissions to terminate process (PID: <code>{pid}</code>)."
    except Exception as e:
        return False, f"❌ Error: {str(e)}"
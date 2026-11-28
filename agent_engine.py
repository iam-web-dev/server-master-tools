import asyncio
import logging
import os
import re
import subprocess
import html

import config
import docker_manager
import network_manager
import project_manager
import server_monitor
import terminal_manager

logger = logging.getLogger(__name__)


async def agent_tool_list_projects() -> dict:
    """Get list of all projects and processes on the server."""
    projects = project_manager.scan_all_projects()
    total = sum(len(v) for v in projects.values())

    details = []
    for cat, items in projects.items():
        if items:
            details.append(f"<b>--- {cat.upper()} ({len(items)}) ---</b>")
            for item in items:
                name = item.get("name") or item.get("id") or "unknown"
                status = item.get("status") or item.get("state") or "active"
                details.append(f"• <code>{name}</code> ({status})")

    return {
        "total_projects": total,
        "projects": projects,
        "details_text": "\n".join(details) if details else "Projects not found.",
    }


async def agent_tool_stop_project(proj_name_query: str) -> dict:
    """Stop a project or container."""
    projects = project_manager.scan_all_projects()
    matched = _find_best_project_match(proj_name_query, projects)
    if not matched:
        return {"success": False, "message": f"❌ '{proj_name_query}': no such project found."}

    ptype, pid, pname = matched
    ok, msg = await project_manager.control_project(ptype, pid, "stop")
    return {"success": ok, "message": msg, "project": pname}


async def agent_tool_start_project(proj_name_query: str) -> dict:
    """Start a project or container."""
    projects = project_manager.scan_all_projects()
    matched = _find_best_project_match(proj_name_query, projects)
    if not matched:
        return {"success": False, "message": f"❌ '{proj_name_query}': no such project found."}

    ptype, pid, pname = matched
    ok, msg = await project_manager.control_project(ptype, pid, "start")
    return {"success": ok, "message": msg, "project": pname}


async def agent_tool_restart_project(proj_name_query: str) -> dict:
    """Restart a project or container."""
    projects = project_manager.scan_all_projects()
    matched = _find_best_project_match(proj_name_query, projects)
    if not matched:
        return {"success": False, "message": f"❌ '{proj_name_query}': no such project found."}

    ptype, pid, pname = matched
    ok, msg = await project_manager.control_project(ptype, pid, "restart")
    return {"success": ok, "message": msg, "project": pname}


async def agent_tool_get_stats() -> dict:
    """Get server resource status (CPU, RAM, Disk, Uptime)."""
    cpu = server_monitor.get_cpu_percent(sample_duration=0.1)
    ram = server_monitor.get_memory_usage()
    disk = server_monitor.get_disk_usage()
    load = server_monitor.get_load_average()
    uptime = getattr(server_monitor, "get_uptime_formatted", getattr(server_monitor, "get_uptime", lambda: "unknown"))()
    hostname = os.uname().nodename
    os_info = getattr(server_monitor, "get_os_info", lambda: "Linux")()

    return {
        "hostname": hostname,
        "os": os_info,
        "uptime": uptime,
        "cpu_percent": cpu,
        "load_avg": load,
        "ram": ram,
        "disk": disk,
    }


async def agent_tool_get_top_processes() -> dict:
    """Get processes using the most resources."""
    procs = project_manager.get_standalone_processes()
    return {"processes": procs[:10]}


async def agent_tool_get_network_ports() -> dict:
    """Get open ports on the server."""
    ports = network_manager.get_listening_ports_sync()
    details = network_manager.format_ports_table(ports)
    return {"ports": ports, "details": details}


async def agent_tool_execute_shell(command: str, user_id: int = 0) -> dict:
    """Execute any command via root shell."""
    res = await terminal_manager.run_shell_command(command, user_id=user_id)
    out_text = res.get("output", "")
    if len(out_text) > 3500:
        out_text = out_text[:3500] + "\n... [result truncated]"
    return {
        "exit_code": res.get("exit_code", -1),
        "output": out_text,
        "output_text": f"💻 <code>{html.escape(command)}</code>\n\n<pre>{html.escape(out_text)}</pre>",
    }


async def agent_tool_clean_cache() -> dict:
    """Clean system cache and logs."""
    cmd = "sync && echo 3 > /proc/sys/vm/drop_caches"
    res = await terminal_manager.run_shell_command(cmd)
    return {
        "success": res.get("exit_code") == 0,
        "details": "🧹 System RAM cache successfully cleared (drop_caches).",
    }


def _find_best_project_match(query: str, projects: dict) -> tuple[str, str, str] | None:
    """Find the best matching project by query (type, id, name)."""
    q_clean = query.lower().strip()
    q_clean = re.sub(r"[\s\-_]", "", q_clean)

    # Collect all projects
    candidates = []
    for cat, items in projects.items():
        for item in items:
            pid = str(item.get("id") or item.get("name") or "")
            pname = str(item.get("name") or pid)
            candidates.append((cat, pid, pname))

    # 1. Exact match
    for cat, pid, pname in candidates:
        if q_clean == pid.lower() or q_clean == pname.lower() or q_clean == re.sub(r"[\s\-_]", "", pid.lower()) or q_clean == re.sub(r"[\s\-_]", "", pname.lower()):
            return (cat, pid, pname)

    # 2. Substring match
    for cat, pid, pname in candidates:
        pid_clean = re.sub(r"[\s\-_]", "", pid.lower())
        pname_clean = re.sub(r"[\s\-_]", "", pname.lower())
        if q_clean in pid_clean or q_clean in pname_clean or pid_clean in q_clean or pname_clean in q_clean:
            return (cat, pid, pname)

    return None


class ServerMasterAgent:
    """
    The natural language heart of the server — Server Master Agent.
    Accepts user queries, parses them, and executes the appropriate tools.
    """

    @staticmethod
    async def process_user_query(query: str, user_id: int = 0) -> str:
        q = query.lower().strip()

        # 1. STOP COMMANDS (STOP / HALT / SHUTDOWN)
        if any(kw in q for kw in ["stop", "halt", "shutdown", "kill", "off"]):
            clean_target = q
            for noise in ["stop", "halt", "shutdown", "kill", "off", "the", "container"]:
                clean_target = re.sub(rf"\b{re.escape(noise)}\b", "", clean_target, flags=re.IGNORECASE)

            clean_target = clean_target.strip(" :,-_\"'")
            if not clean_target:
                return "⚠️ Which project do you want to stop? Example: <code>tg-manager stop</code>"

            res = await agent_tool_stop_project(clean_target)
            return res.get("message", "Action completed.")

        # 2. START COMMANDS (START / LAUNCH / RUN)
        elif any(kw in q for kw in ["start", "launch", "run", "boot", "begin"]):
            clean_target = q
            for noise in ["start", "launch", "run", "boot", "begin", "the", "container"]:
                clean_target = re.sub(rf"\b{re.escape(noise)}\b", "", clean_target, flags=re.IGNORECASE)

            clean_target = clean_target.strip(" :,-_\"'")
            if not clean_target:
                return "⚠️ Which project do you want to start? Example: <code>tg-manager start</code>"

            res = await agent_tool_start_project(clean_target)
            return res.get("message", "Action completed.")

        # 3. RESTART COMMANDS (RESTART / REBOOT / RELOAD)
        elif any(kw in q for kw in ["restart", "reboot", "reload"]):
            clean_target = q
            for noise in ["restart", "reboot", "reload", "the", "container"]:
                clean_target = re.sub(rf"\b{re.escape(noise)}\b", "", clean_target, flags=re.IGNORECASE)

            clean_target = clean_target.strip(" :,-_\"'")
            if not clean_target:
                return "⚠️ Which project do you want to restart?"

            res = await agent_tool_restart_project(clean_target)
            return res.get("message", "Action completed.")

        # 4. LIST PROJECTS / RUNNING APPS
        elif any(kw in q for kw in ["projects", "list", "what is running", "running", "apps", "services"]):
            res = await agent_tool_list_projects()
            text = (
                f"🤖 <b>SERVER MASTER AGENT</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"📊 <b>Total projects found:</b> {res['total_projects']}\n\n"
                f"{res['details_text']}\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"<i>To stop or start a project, for example: <code>tg-manager stop</code></i>"
            )
            return text

        # 5. SERVER STATS (RAM / CPU / DISK / STATS)
        elif any(kw in q for kw in ["stats", "status", "ram", "cpu", "disk", "server status", "health"]):
            res = await agent_tool_get_stats()
            text = (
                f"📊 <b>SERVER STATUS AND METRICS:</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"🖥 <b>Host:</b> <code>{res['hostname']}</code> ({res['os']})\n"
                f"⏱ <b>Uptime:</b> <code>{res['uptime']}</code>\n"
                f"🔥 <b>CPU:</b> <code>{res['cpu_percent']}%</code> (Load: {res['load_avg'][0]}, {res['load_avg'][1]}, {res['load_avg'][2]})\n"
                f"🧠 <b>RAM:</b> <code>{res['ram']['percent']}%</code> ({res['ram']['used_mb']} MB / {res['ram']['total_mb']} MB)\n"
                f"💾 <b>Disk:</b> <code>{res['disk']['percent']}%</code> ({res['disk']['used_gb']} GB / {res['disk']['total_gb']} GB)\n"
            )
            return text

        # 6. TOP PROCESSES
        elif any(kw in q for kw in ["top", "processes", "process"]):
            res = await agent_tool_get_top_processes()
            procs = res.get("processes", [])
            lines = ["⚡️ <b>TOP RESOURCE-CONSUMING PROCESSES:</b>", "<code>PID    CPU%   MEM%   COMMAND</code>"]
            for p in procs:
                lines.append(f"<code>{p['pid']:<6} {p['cpu']:<6} {p['mem']:<6} {p['comm'][:15]}</code>")
            return "\n".join(lines)

        # 7. PORTS / NETWORK
        elif any(kw in q for kw in ["ports", "open ports", "network", "connections"]):
            res = await agent_tool_get_network_ports()
            return res.get("details", "Port information not found.")

        # 8. CLEAN CACHE
        elif any(kw in q for kw in ["clean", "cache", "clear"]):
            res = await agent_tool_clean_cache()
            return res.get("details", "Cache cleared.")

        # 9. DIRECT SHELL EXECUTION FALLBACK
        else:
            res = await agent_tool_execute_shell(query, user_id=user_id)
            return res.get("output_text", "Result obtained.")

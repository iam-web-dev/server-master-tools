import asyncio
import html
import logging
import os
import sys
from datetime import datetime
from zoneinfo import ZoneInfo

from aiogram import Bot, Dispatcher, F, types
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandStart, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BufferedInputFile, InlineKeyboardButton, InlineKeyboardMarkup

import auth_manager
import background_tasks
import boot_notifier
import config
import docker_manager
import file_manager
import keyboards
import network_manager
import project_manager
import server_monitor
import terminal_manager
from core import security_audit
from core.agent_api import CloudflareAgentClient, LocalAgentServer
from core.ai_engine import AIEngine
from core.database import get_database
from core.incident_manager import IncidentManager
from core.permissions import PermissionEngine
from core.security import redact_secrets

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(name)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


# FSM States
class LoginStates(StatesGroup):
    waiting_for_username = State()
    waiting_for_password = State()


class TerminalStates(StatesGroup):
    in_terminal = State()


class AIStates(StatesGroup):
    in_ai_chat = State()


_ai_engine: AIEngine | None = None


def get_ai_engine() -> AIEngine:
    global _ai_engine
    if _ai_engine is None:
        _ai_engine = AIEngine(db=get_database())
    return _ai_engine


def format_security_audit_html() -> str:
    report = security_audit.run_security_audit()
    fw = report.get("firewall", {})
    f2b = report.get("fail2ban", {})
    ra = report.get("remote_access", {})
    ts = ra.get("tailscale", {})
    cf = ra.get("cloudflared", {})
    warnings = report.get("warnings", [])

    lines = [
        f"🛡 <b>SECURITY STATUS (Score: <code>{report['score']}/100</code>)</b>",
        "━━━━━━━━━━━━━━━━━━━━",
        f"🔥 <b>Firewall ({html.escape(str(fw.get('tool', 'none')))}):</b> <code>{'ACTIVE' if fw.get('active') else 'INACTIVE'}</code>",
        f"🚫 <b>Fail2ban:</b> <code>{'ACTIVE' if f2b.get('active') else 'OFF'}</code>",
        f"🔑 <b>Recent failed SSH attempts:</b> <code>{report.get('failed_ssh_attempts_recent', 0)}</code>",
        f"🌐 <b>Open ports:</b> <code>{report.get('listening_ports_total', 0)}</code> | 🐳 <b>Docker 0.0.0.0:</b> <code>{len(report.get('docker_exposed_ports', []))}</code>",
        f"🔒 <b>Tailscale (Private):</b> <code>{'ONLINE ' + html.escape(ts.get('ip', '')) if ts.get('running') else 'OFF'}</code>",
        f"☁️ <b>Cloudflared (Public Tunnel):</b> <code>{'ACTIVE' if cf.get('running') else 'OFF'}</code>",
        "━━━━━━━━━━━━━━━━━━━━",
    ]
    if warnings:
        lines.append("⚠️ <b>Warnings:</b>")
        for w in warnings[:6]:
            lines.append(f"• {html.escape(str(w))}")
    else:
        lines.append("✅ No critical security warnings detected.")
    return "\n".join(lines)


async def send_ai_response_to_message(message: types.Message, prompt: str, user_id: int) -> None:
    wait_msg = await message.answer("🤖 <i>AI is analyzing...</i>", parse_mode=ParseMode.HTML)
    try:
        resp = await get_ai_engine().ask(prompt, user_ref=str(user_id), channel="telegram", auto_approve=True)
    finally:
        try:
            await wait_msg.delete()
        except Exception:
            pass

    plan_block = ""
    if resp.plan:
        plan_lines = "\n".join(f"• {html.escape(step)}" for step in resp.plan[:5])
        plan_block = f"\n\n🧭 <b>Plan:</b>\n{plan_lines}"

    text = f"🤖 <b>Server Master AI</b> (<code>{html.escape(resp.provider)}</code>)\n━━━━━━━━━━━━━━━━━━━━\n{html.escape(resp.reply[:3200])}{plan_block}"
    await message.answer(text, parse_mode=ParseMode.HTML)

    for app in resp.pending_approvals:
        plan_text = "\n".join(f"• {html.escape(str(s))}" for s in app.get("plan", []))
        app_msg = (
            f"🔐 <b>APPROVAL REQUIRED (Level 2)</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"⚙️ <b>Action:</b> <code>{html.escape(str(app['action']))}</code>\n"
            f"🎯 <b>Target:</b> <code>{html.escape(str(app['target']))}</code>\n"
            f"📝 <b>Reason:</b> {html.escape(str(app['reason']))}\n"
            f"⚠️ <b>Impact:</b> {html.escape(str(app['impact']))}\n"
            f"🧭 <b>Plan:</b>\n{plan_text}\n"
            f"🆔 <b>Approval ID:</b> <code>{html.escape(str(app['id']))}</code>"
        )
        await message.answer(
            app_msg,
            reply_markup=keyboards.get_approval_inline_keyboard(app["id"]),
            parse_mode=ParseMode.HTML,
        )


dp = Dispatcher(storage=MemoryStorage())


# ==========================================
# HELPER TEXT FORMATTING FUNCTIONS
# ==========================================
def format_server_stats() -> str:
    """Format server metrics, technical specifications, and temperatures into human-readable HTML."""
    sys_info = server_monitor.get_system_info()
    hw_info = server_monitor.get_system_hardware_info()
    cpu_specs = server_monitor.get_cpu_specs()
    cpu_pct = server_monitor.get_cpu_percent(sample_duration=0.2)
    load1, load5, load15 = server_monitor.get_load_average()
    load_status = server_monitor.get_load_status(load1, cpu_specs["threads"])
    mem = server_monitor.get_memory_usage()
    disks = server_monitor.get_all_disks_usage()
    temps = server_monitor.get_temperatures()
    uptime = server_monitor.get_uptime()
    net = server_monitor.get_network_details()
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")

    cpu_icon = "🟢" if cpu_pct < 60 else ("🟡" if cpu_pct < 85 else "🔴")
    ram_icon = "🟢" if mem["percent"] < 70 else ("🟡" if mem["percent"] < 90 else "🔴")

    freq_str = f"{cpu_specs['cur_ghz']} GHz" if cpu_specs["cur_ghz"] else "-"
    if cpu_specs["max_ghz"]:
        freq_str = f"{cpu_specs['cur_ghz']} / {cpu_specs['max_ghz']} GHz"

    temp_lines = "\n".join(server_monitor.format_temp_summary(temps))

    disk_lines = []
    for d in disks[:4]:
        d_pct = d["percent"]
        d_icon = "🟢" if d_pct < 75 else ("🟡" if d_pct < 90 else "🔴")
        disk_lines.append(
            f"{d_icon} <b>Disk (<code>{html.escape(d['mount'])}</code>):</b> <code>{d_pct}%</code>\n"
            f"   └ Used: <code>{d['used_gb']} GB</code> / <code>{d['total_gb']} GB</code> (Free: <code>{d['free_gb']} GB</code>)"
        )
    disks_block = "\n".join(disk_lines)

    swap_line = ""
    if mem.get("swap_total_gb", 0) > 0:
        swap_line = f"\n   └ Swap: <code>{mem['swap_used_gb']} GB / {mem['swap_total_gb']} GB ({mem['swap_percent']}%)</code>"

    iface_note = f" ({net['primary_iface']})" if net.get("primary_iface") else ""

    text = (
        f"📊 <b>SERVER STATISTICS AND STATUS</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🖥 <b>Host / Model:</b> <code>{html.escape(sys_info['hostname'])}</code> | <code>{html.escape(hw_info['machine_model'])}</code>\n"
        f"🧩 <b>CPU:</b> <code>{html.escape(cpu_specs['model'])}</code>\n"
        f"   └ Cores: <code>{cpu_specs['threads']}</code> | Frequency: <code>{freq_str}</code>\n"
        f"🐧 <b>OS:</b> <code>{html.escape(sys_info['os'])}</code> (<code>{sys_info['arch']}</code>)\n"
        f"⏱ <b>Uptime:</b> <code>{uptime}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🌡 <b>Temperatures (Sensors):</b>\n"
        f"{temp_lines}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"{cpu_icon} <b>CPU Usage:</b> <code>{cpu_pct}%</code>\n"
        f"📈 <b>Load Average:</b> <code>{load1}, {load5}, {load15}</code> — {load_status}\n\n"
        f"{ram_icon} <b>RAM (Random Access Memory):</b> <code>{mem['percent']}%</code>\n"
        f"   └ Used: <code>{mem['used_gb']} GB</code> / <code>{mem['total_gb']} GB</code>\n"
        f"   └ Free / Available: <code>{mem['avail_gb']} GB</code>{swap_line}\n\n"
        f"{disks_block}\n\n"
        f"🌐 <b>Network ({html.escape(net['local_ip'])}{html.escape(iface_note)}):</b>\n"
        f"   └ Receive (RX): <code>{net['rx_human']}</code> | Transmit (TX): <code>{net['tx_human']}</code>\n"
        f"   └ Active TCP connections: <code>{net['active_tcp']}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🕒 <i>Updated at: {now_str}</i>"
    )
    return text


def format_detailed_specs() -> str:
    """Full server hardware specifications (Specs), disks, and all temperature sensors."""
    sys_info = server_monitor.get_system_info()
    hw_info = server_monitor.get_system_hardware_info()
    cpu_specs = server_monitor.get_cpu_specs()
    mem = server_monitor.get_memory_usage()
    phys_disks = server_monitor.get_physical_disks()
    temps = server_monitor.get_temperatures()
    net = server_monitor.get_network_details()
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")

    temp_by_dev = {d["device"]: d for d in temps.get("disk_temps", [])}
    disk_lines = []
    for d in phys_disks:
        t_info = temp_by_dev.get(d["name"])
        t_str = f" | {t_info['status_icon']} <code>{t_info['temp_c']}°C</code>" if t_info else ""
        disk_lines.append(
            f"   • <code>{html.escape(d['name'])}</code> [{html.escape(d['type'])}]: "
            f"<b>{html.escape(d['model'])}</b> — <code>{d['size_gb']} GB</code>{t_str}"
        )
    phys_disks_block = "\n".join(disk_lines) if disk_lines else "   • <i>Physical disks not detected</i>"
    temp_lines = "\n".join(server_monitor.format_temp_summary(temps))

    gpu_line = f"\n🎮 <b>GPU:</b> <code>{html.escape(hw_info['gpu'])}</code>" if hw_info.get("gpu") else ""
    cache_line = f" | Cache: <code>{html.escape(cpu_specs['cache'])}</code>" if cpu_specs.get("cache") else ""
    freq_line = (
        f"<code>{cpu_specs['cur_mhz']:.0f} MHz</code> (Max: <code>{cpu_specs['max_mhz']:.0f} MHz</code>)"
        if cpu_specs.get("max_mhz")
        else f"<code>{cpu_specs['cur_mhz']:.0f} MHz</code>"
    )

    text = (
        f"🖥 <b>SERVER TECHNICAL SPECIFICATIONS (SPECS) & TEMPERATURE</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🏷 <b>Device:</b> <code>{html.escape(hw_info['machine_model'])}</code>\n"
        f"🖥 <b>Hostname:</b> <code>{html.escape(sys_info['hostname'])}</code>\n"
        f"🐧 <b>OS:</b> <code>{html.escape(sys_info['os'])}</code>\n"
        f"⚙️ <b>Kernel / Arch:</b> <code>{html.escape(sys_info['kernel'])} ({sys_info['arch']})</code>{gpu_line}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🧩 <b>Processor (CPU):</b>\n"
        f"   └ Model: <code>{html.escape(cpu_specs['model'])}</code>\n"
        f"   └ Cores / Threads: <code>{cpu_specs['physical_cores']} / {cpu_specs['threads']}</code>{cache_line}\n"
        f"   └ Frequency: {freq_line}\n\n"
        f"🧠 <b>Memory (RAM & Swap):</b>\n"
        f"   └ RAM: <code>{mem['used_gb']} GB / {mem['total_gb']} GB ({mem['percent']}%)</code>\n"
        f"   └ Swap: <code>{mem['swap_used_gb']} GB / {mem['swap_total_gb']} GB ({mem['swap_percent']}%)</code>\n\n"
        f"💾 <b>Physical Disks and SMART Temperature:</b>\n"
        f"{phys_disks_block}\n\n"
        f"🌡 <b>All Temperature Sensors:</b>\n"
        f"{temp_lines}\n\n"
        f"🌐 <b>Network:</b> <code>{html.escape(net['local_ip'])}</code> | Active TCP: <code>{net['active_tcp']}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🕒 <i>Updated at: {now_str}</i>"
    )
    return text


def format_top_processes() -> str:
    """Format processes using the most resources."""
    procs = server_monitor.get_top_processes(n=7)
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S")

    if not procs:
        return "⚠️ Could not retrieve information about active processes."

    lines = ["⚡️ <b>TOP RESOURCE CONSUMING PROCESSES:</b>", "━━━━━━━━━━━━━━━━━━━━"]
    lines.append("<code> PID    CPU%   MEM%   COMMAND/NAME</code>")
    lines.append("<code>-----------------------------------</code>")

    for p in procs:
        cmd = p["comm"][:14]
        lines.append(f"<code>{p['pid']:<6} {p['cpu']:<6} {p['mem']:<6} {cmd}</code>")

    lines.append("━━━━━━━━━━━━━━━━━━━━")
    lines.append(f"🕒 <i>Updated at: {now_str}</i>")
    return "\n".join(lines)


def format_projects_summary(projects: dict) -> str:
    """List projects on the server (Projects folder, PM2, Docker, Systemd, Processes)."""
    lines = [
        "🚀 <b>ACTIVE PROJECTS AND PROCESSES ON SERVER:</b>",
        "━━━━━━━━━━━━━━━━━━━━",
    ]

    has_any = False

    # Projects in Projects folder (tg-manager, frontend, backend...)
    apps_list = projects.get("apps", [])
    if apps_list:
        has_any = True
        lines.append("📁 <b>Projects in Projects Folder:</b>")
        for a in apps_list:
            st = a.get("status", "").lower()
            s_icon = "🟢" if "active" in st or "running" in st else ("🔴" if "failed" in st else "⚪️")
            lines.append(f"  {s_icon} <b>{a['name']}</b>: <code>{a['status']}</code>")
            lines.append(f"     <i>{a.get('details', '')}</i>")
        lines.append("")

    # PM2
    pm2_list = projects.get("pm2", [])
    if pm2_list:
        has_any = True
        lines.append("⚡️ <b>PM2 Applications:</b>")
        for p in pm2_list:
            s_icon = "🟢" if p.get("status") == "online" else "🔴"
            lines.append(f"  {s_icon} <b>{p['name']}</b>: <code>{p['status']}</code> ({p.get('details', '')})")
        lines.append("")

    # Docker
    docker_list = projects.get("docker", [])
    if docker_list:
        has_any = True
        lines.append("🐳 <b>Docker Containers:</b>")
        for d in docker_list:
            d_icon = "🟢" if "running" in d.get("status", "").lower() or "up" in d.get("status", "").lower() else "⚪️"
            lines.append(f"  {d_icon} <b>{d['name']}</b>: <code>{d['status']}</code>")
        lines.append("")

    # Systemd app services
    systemd_list = projects.get("systemd", [])
    if systemd_list:
        has_any = True
        lines.append("⚙️ <b>Systemd Custom Services:</b>")
        for s in systemd_list:
            s_icon = "🟢" if s.get("status") == "active" else "🔴"
            lines.append(f"  {s_icon} <b>{s['name']}</b>: <code>{s['status']}</code>")
        lines.append("")

    # Standalone processes
    proc_list = projects.get("processes", [])
    if proc_list:
        has_any = True
        lines.append("⚡️ <b>Active App Processes (Python/Node/Bot):</b>")
        for pr in proc_list[:6]:
            lines.append(f"  • PID <code>{pr['pid']}</code>: <b>{pr['name']}</b> ({pr.get('details', '')})")
        lines.append("")

    if not has_any:
        lines.append("ℹ️ No specific projects found on the server yet.")

    lines.append("━━━━━━━━━━━━━━━━━━━━")
    lines.append("<i>Use buttons to manage (Restart/Stop/Logs) or terminate a process:</i>")
    return "\n".join(lines)


def format_services_status() -> str:
    """Format the status of all monitored services."""
    services = server_monitor.check_all_services(config.MONITORED_SERVICES)
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S")

    lines = ["⚙️ <b>STATUS OF MONITORED SERVICES:</b>", "━━━━━━━━━━━━━━━━━━━━"]

    active_count = 0
    for s in services:
        name = s["name"]
        status = s["status"]
        if status == "active":
            active_count += 1
            lines.append(f"🟢 <b>{name}</b>: <code>ACTIVE</code>")
        elif status == "inactive":
            lines.append(f"⚪️ <b>{name}</b>: <code>INACTIVE</code>")
        elif status == "failed":
            lines.append(f"🔴 <b>{name}</b>: <code>FAILED</code>\n   └ <i>{s['details'][:60]}</i>")
        else:
            lines.append(f"⚠️ <b>{name}</b>: <code>UNKNOWN ({status})</code>")

    lines.append("━━━━━━━━━━━━━━━━━━━━")
    lines.append(f"📊 Total: <b>{len(services)}</b> | Running: <b>{active_count}</b>")
    lines.append(f"🕒 <i>Updated at: {now_str}</i>")
    return "\n".join(lines)


def format_monitoring_status() -> str:
    """Report about the monitoring system itself."""
    admins = auth_manager.get_all_admins()
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")

    admin_lines = []
    for a in admins:
        tg_info = f"(@{a['tg_username']})" if a.get("tg_username") else ""
        admin_lines.append(f"• <code>{a['user_id']}</code> - {a.get('full_name', '')} {tg_info}")

    admins_str = "\n".join(admin_lines) if admin_lines else "<i>No active admins yet.</i>"
    services_str = ", ".join([f"<code>{s}</code>" for s in config.MONITORED_SERVICES])
    logs_str = "\n".join([f"• <code>{f}</code>" for f in config.WATCH_LOG_FILES])
    categories_str = ", ".join([f"<code>{c}</code>" for c in config.WATCH_LOG_CATEGORIES])

    text = (
        f"🔔 <b>MONITORING AND MASTER SYSTEM STATUS</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🟢 <b>Monitoring status:</b> <code>ACTIVE (Running)</code>\n"
        f"⏱ <b>Check frequency:</b> every <code>{config.CHECK_INTERVAL}</code> seconds\n"
        f"🔍 <b>Journalctl monitoring:</b> <code>{'Enabled' if config.ENABLE_JOURNALCTL else 'Disabled'}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🚨 <b>Monitored categories:</b>\n{categories_str}\n\n"
        f"⚙️ <b>Monitored services ({len(config.MONITORED_SERVICES)}):</b>\n{services_str}\n\n"
        f"📜 <b>Monitored log files:</b>\n{logs_str}\n\n"
        f"📈 <b>Alert thresholds:</b>\n"
        f"   └ CPU: <code>{config.CPU_THRESHOLD}%</code> | RAM: <code>{config.RAM_THRESHOLD}%</code> | Disk: <code>{config.DISK_THRESHOLD}%</code> | Temperature: <code>{config.TEMP_THRESHOLD}°C</code>\n"
        f"🛡 <b>Minimum alert level:</b> <code>{config.MIN_ALERT_SEVERITY}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"👥 <b>Active admins receiving alerts ({len(admins)}):</b>\n{admins_str}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🕒 <i>Current time: {now_str}</i>"
    )
    return text


# ==========================================
# START AND AUTHENTICATION HANDLERS
# ==========================================
@dp.message(CommandStart())
async def command_start_handler(message: types.Message, state: FSMContext):
    user_id = message.from_user.id
    full_name = message.from_user.full_name

    if auth_manager.is_authenticated(user_id):
        text = (
            f"Hello, <b>{full_name}</b>!\n\n"
            f"👑 You are in control of the <b>Server SysAdmin & DevOps Master Tool</b>.\n"
            f"You can manage server status, projects, terminal, ports, and system actions:"
        )
        await message.answer(text, reply_markup=keyboards.admin_main_keyboard, parse_mode=ParseMode.HTML)
    else:
        if not auth_manager.is_telegram_user_allowed(user_id):
            await message.answer("⛔️ Your Telegram ID is not in the allowed list to manage this server.")
            return

        locked, rem = auth_manager.is_login_locked(user_id)
        if locked:
            await message.answer(f"⏳ Too many incorrect attempts! Please try again after {rem} seconds.")
            return

        text = (
            f"Hello, <b>{html.escape(full_name)}</b>!\n\n"
            f"🔒 <b>System protected!</b>\n"
            f"This bot is a special Master Tool for server monitoring and full management.\n\n"
            f"To enter, please enter your <b>Admin Login</b>:"
        )
        await state.set_state(LoginStates.waiting_for_username)
        await message.answer(text, reply_markup=keyboards.cancel_keyboard, parse_mode=ParseMode.HTML)


@dp.message(F.text == "❌ Cancel")
@dp.message(Command("cancel"))
async def cancel_handler(message: types.Message, state: FSMContext):
    await state.clear()
    user_id = message.from_user.id
    if auth_manager.is_authenticated(user_id):
        await message.answer("Action cancelled.", reply_markup=keyboards.admin_main_keyboard)
    else:
        await message.answer(
            "Action cancelled. Click «🔑 Login» to try again.",
            reply_markup=keyboards.login_keyboard,
        )


@dp.message(F.text == "🔑 Login")
@dp.message(Command("login"))
async def login_command_handler(message: types.Message, state: FSMContext):
    user_id = message.from_user.id
    if auth_manager.is_authenticated(user_id):
        await message.answer(
            "✅ You are already logged in!",
            reply_markup=keyboards.admin_main_keyboard,
        )
        return

    if not auth_manager.is_telegram_user_allowed(user_id):
        await message.answer("⛔️ Your Telegram ID is not in the allowed list to manage this server.")
        return

    locked, rem = auth_manager.is_login_locked(user_id)
    if locked:
        await message.answer(f"⏳ Too many incorrect attempts! Please try again after {rem} seconds.")
        return

    await state.set_state(LoginStates.waiting_for_username)
    await message.answer(
        "🔑 Please enter your <b>Admin Login</b>:",
        reply_markup=keyboards.cancel_keyboard,
        parse_mode=ParseMode.HTML,
    )


@dp.message(StateFilter(LoginStates.waiting_for_username))
async def process_username(message: types.Message, state: FSMContext):
    username_input = message.text.strip()
    await state.update_data(username=username_input)
    await state.set_state(LoginStates.waiting_for_password)
    await message.answer(
        "🔒 Now enter your <b>Admin Password</b>:",
        reply_markup=keyboards.cancel_keyboard,
        parse_mode=ParseMode.HTML,
    )


@dp.message(StateFilter(LoginStates.waiting_for_password))
async def process_password(message: types.Message, state: FSMContext):
    password_input = message.text.strip()
    user_data = await state.get_data()
    username_input = user_data.get("username", "")

    user_id = message.from_user.id
    tg_username = message.from_user.username or ""
    full_name = message.from_user.full_name or ""

    is_ok = auth_manager.authenticate(
        user_id=user_id,
        username=username_input,
        password=password_input,
        tg_username=tg_username,
        full_name=full_name,
    )

    await state.clear()

    if is_ok:
        text = (
            f"🎉 <b>Login successful!</b>\n\n"
            f"Welcome, <b>{html.escape(full_name)}</b>. You have been verified as a server administrator.\n\n"
            f"Now you can perform any action on the server via the bot:\n"
            f"• 🤖 <b>AI Assistant:</b> Manage the server via <code>/ai &lt;query&gt;</code> or simple text;\n"
            f"• 💻 <b>Root Terminal:</b> Control via <code>/sh &lt;command&gt;</code>;\n"
            f"• 🚀 <b>Project Hub:</b> Manage PM2, Docker, and Systemd projects;\n"
            f"• 🛡 <b>Security & Incidents:</b> <code>/security</code>, <code>/approvals</code>, <code>/report</code>;\n"
            f"• 🌐 <b>Network & Ports:</b> View all listening open ports."
        )
        await message.answer(text, reply_markup=keyboards.admin_main_keyboard, parse_mode=ParseMode.HTML)
    else:
        text = (
            f"❌ <b>Error: Incorrect login or password!</b>\n\n"
            f"Please try again.\n"
            f"To login: /login"
        )
        await message.answer(text, reply_markup=keyboards.login_keyboard, parse_mode=ParseMode.HTML)


@dp.message(F.text == "🚪 Logout")
@dp.message(Command("logout"))
async def logout_handler(message: types.Message, state: FSMContext):
    await state.clear()
    user_id = message.from_user.id
    if auth_manager.is_authenticated(user_id):
        auth_manager.logout(user_id)
        await message.answer(
            "🚪 <b>You have logged out.</b>\n"
            "Server information and alert notifications will no longer be sent to you.",
            reply_markup=keyboards.login_keyboard,
            parse_mode=ParseMode.HTML,
        )
    else:
        await message.answer("You are not logged in.", reply_markup=keyboards.login_keyboard)


# ==========================================
# TERMINAL AND ROOT COMMANDS (TERMINAL & SHELL)
# ==========================================
@dp.message(F.text == "💻 Terminal & Shell")
@dp.message(Command("terminal"))
async def terminal_menu_handler(message: types.Message, state: FSMContext):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    cwd = terminal_manager.get_user_cwd(user_id)
    await state.set_state(TerminalStates.in_terminal)

    text = (
        f"💻 <b>INTERACTIVE TERMINAL MODE (Root Shell)</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📁 <b>Current directory:</b> <code>{cwd}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"Send any command directly (e.g., <code>ls -la</code>, <code>docker ps</code>, <code>apt update</code>).\n\n"
        f"<i>Click one of the buttons below for quick commands:</i>\n"
        f"To exit: <code>/exit</code> or use the menu below."
    )
    await message.answer(text, reply_markup=keyboards.get_terminal_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(Command("sh", "cmd", "exec"))
async def terminal_command_handler(message: types.Message, state: FSMContext | None = None):
    """Execute command directly via /sh <command>."""
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    # Extract command
    text_content = message.text or ""
    parts = text_content.split(maxsplit=1)
    if len(parts) < 2:
        cwd = terminal_manager.get_user_cwd(user_id)
        await message.answer(
            f"ℹ️ <b>No command entered!</b>\n"
            f"Usage: <code>/sh &lt;command&gt;</code>\n"
            f"Example: <code>/sh uptime</code> or <code>/sh cd /var/www && ls</code>\n"
            f"Current directory: <code>{cwd}</code>",
            parse_mode=ParseMode.HTML,
            reply_markup=keyboards.get_terminal_inline_keyboard(),
        )
        return

    cmd = parts[1]
    wait_msg = await message.answer("⏳ <i>Executing command...</i>", parse_mode=ParseMode.HTML)

    resp_text, file_bytes, new_cwd = await terminal_manager.execute_command(cmd, user_id=user_id)

    try:
        await wait_msg.delete()
    except Exception:
        pass

    if file_bytes:
        doc = BufferedInputFile(file_bytes, filename=f"output_{int(datetime.now().timestamp())}.txt")
        await message.answer_document(doc, caption=resp_text, parse_mode=ParseMode.HTML)
    else:
        await message.answer(resp_text, parse_mode=ParseMode.HTML)


@dp.message(StateFilter(TerminalStates.in_terminal))
async def process_terminal_input(message: types.Message, state: FSMContext):
    """Execute every message sent in terminal mode as a command."""
    user_id = message.from_user.id
    cmd = (message.text or "").strip()

    if cmd.lower() in ("/exit", "exit", "quit", "/cancel", "❌ cancel"):
        await state.clear()
        await message.answer("🚪 Terminal mode exited.", reply_markup=keyboards.admin_main_keyboard)
        return

    # If one of the main menu buttons is pressed
    if cmd in ("📊 Server Stats", "⚡️ Top Processes", "🚀 Projects & Sites", "⚙️ Services & Docker", "🌐 Network & Ports", "📜 Logs & Cleanup", "🔔 System Status", "🤖 AI Assistant", "🛡 Security & Incidents", "🚪 Logout"):
        await state.clear()
        # Route
        if cmd == "📊 Server Stats":
            await server_stats_handler(message)
        elif cmd == "⚡️ Top Processes":
            await top_processes_handler(message)
        elif cmd == "🚀 Projects & Sites":
            await projects_menu_handler(message)
        elif cmd == "⚙️ Services & Docker":
            await services_status_handler(message)
        elif cmd == "🌐 Network & Ports":
            await network_ports_handler(message)
        elif cmd == "📜 Logs & Cleanup":
            await logs_handler(message)
        elif cmd == "🔔 System Status":
            await status_handler(message)
        elif cmd == "🤖 AI Assistant":
            await ai_menu_handler(message, state)
        elif cmd == "🛡 Security & Incidents":
            await security_handler(message)
        elif cmd == "🚪 Logout":
            await logout_handler(message, state)
        return

    resp_text, file_bytes, new_cwd = await terminal_manager.execute_command(cmd, user_id=user_id)

    if file_bytes:
        doc = BufferedInputFile(file_bytes, filename=f"output_{int(datetime.now().timestamp())}.txt")
        await message.answer_document(doc, caption=resp_text, parse_mode=ParseMode.HTML)
    else:
        await message.answer(resp_text, parse_mode=ParseMode.HTML)


# ==========================================
# PROJECTS AND PROCESSES (PROJECTS HUB)
# ==========================================
@dp.message(F.text == "🚀 Projects & Sites")
@dp.message(Command("projects", "apps"))
async def projects_menu_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    projects = project_manager.scan_all_projects()
    text = format_projects_summary(projects)
    await message.answer(
        text,
        reply_markup=keyboards.get_projects_inline_keyboard(projects),
        parse_mode=ParseMode.HTML,
    )


# ==========================================
# NETWORK AND OPEN PORTS (NETWORK & PORTS)
# ==========================================
@dp.message(F.text == "🌐 Network & Ports")
@dp.message(Command("ports", "network"))
async def network_ports_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    text = network_manager.format_listening_ports()
    await message.answer(text, reply_markup=keyboards.get_network_inline_keyboard(), parse_mode=ParseMode.HTML)


# ==========================================
# FILE DOWNLOAD AND TAIL
# ==========================================
@dp.message(Command("getfile"))
async def getfile_command_handler(message: types.Message):
    """Download any file from the server via Telegram: /getfile <path>"""
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied!")
        return

    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer(
            "ℹ️ <b>Usage:</b> <code>/getfile &lt;file_path&gt;</code>\n"
            "Example: <code>/getfile /var/log/nginx/error.log</code>",
            parse_mode=ParseMode.HTML,
        )
        return

    fpath = parts[1].strip()
    ok, msg, data, filename = file_manager.prepare_file_for_download(fpath)

    if not ok:
        await message.answer(msg, parse_mode=ParseMode.HTML)
        return

    doc = BufferedInputFile(data, filename=filename)
    await message.answer_document(doc, caption=f"📄 File: <code>{fpath}</code>", parse_mode=ParseMode.HTML)


@dp.message(Command("tail"))
async def tail_command_handler(message: types.Message):
    """Read the last lines of a file: /tail <path> [lines]"""
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied!")
        return

    parts = (message.text or "").split()
    if len(parts) < 2:
        await message.answer(
            "ℹ️ <b>Usage:</b> <code>/tail &lt;file_path&gt; [line_count]</code>\n"
            "Example: <code>/tail /var/log/syslog 50</code>",
            parse_mode=ParseMode.HTML,
        )
        return

    fpath = parts[1]
    lines_count = 40
    if len(parts) >= 3 and parts[2].isdigit():
        lines_count = min(max(1, int(parts[2])), 200)

    ok, content = file_manager.tail_file(fpath, lines=lines_count)
    if not ok:
        await message.answer(content, parse_mode=ParseMode.HTML)
        return

    if len(content) > 3800:
        content = content[-3800:]

    escaped_content = html.escape(content)
    text = (
        f"📜 <b>FILE LOGS:</b> <code>{html.escape(fpath)}</code> (last {lines_count} lines)\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"<pre>{escaped_content}</pre>"
    )
    await message.answer(text, parse_mode=ParseMode.HTML)


# ==========================================
# MAIN MONITORING AND STATISTICS HANDLERS
# ==========================================
@dp.message(F.text == "📊 Server Stats")
@dp.message(Command("stats"))
async def server_stats_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer(
            "⛔️ <b>Permission denied!</b>\nPlease /login first to see server information.",
            parse_mode=ParseMode.HTML,
            reply_markup=keyboards.login_keyboard,
        )
        return

    text = format_server_stats()
    await message.answer(text, reply_markup=keyboards.get_stats_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(Command("specs", "temp"))
async def server_specs_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    text = format_detailed_specs()
    await message.answer(text, reply_markup=keyboards.get_specs_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(F.text == "⚡️ Top Processes")
@dp.message(Command("top"))
async def top_processes_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    text = format_top_processes()
    await message.answer(text, reply_markup=keyboards.get_top_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(F.text == "⚙️ Services & Docker")
@dp.message(Command("services"))
async def services_status_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    text = format_services_status()
    await message.answer(text, reply_markup=keyboards.get_services_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(F.text.in_(["📜 Important Logs", "📜 Recent Logs", "📜 Logs & Cleanup"]))
@dp.message(Command("logs"))
async def logs_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    categorized_logs = server_monitor.get_recent_categorized_logs(category="all", limit=10)
    text = (
        f"📜 <b>RECENT IMPORTANT SERVER ACTIONS AND LOGS:</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n\n"
        f"{categorized_logs}\n\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"<i>Use buttons to filter by category or clear cache:</i>"
    )
    await message.answer(text, reply_markup=keyboards.get_logs_inline_keyboard(active_cat="all"), parse_mode=ParseMode.HTML)


@dp.message(F.text == "🔔 System Status")
@dp.message(Command("status"))
async def status_handler(message: types.Message):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    text = format_monitoring_status()
    await message.answer(text, parse_mode=ParseMode.HTML)


@dp.message(Command("test_alert"))
async def test_alert_command(message: types.Message):
    """Test message menu for admin to check the alert system."""
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied!")
        return

    await message.answer(
        "🧪 <b>What kind of server action do you want to test?</b>\n\n"
        "Select one of the buttons below. The bot will generate a test event, and the background check will immediately detect it and send you an ALERT:",
        reply_markup=keyboards.get_test_actions_keyboard(),
        parse_mode=ParseMode.HTML,
    )


# ==========================================
# INLINE CALLBACK HANDLERS
# ==========================================
@dp.callback_query(F.data == "refresh_stats")
async def callback_refresh_stats(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    new_text = format_server_stats()
    try:
        await callback.message.edit_text(
            new_text,
            reply_markup=keyboards.get_stats_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer("ℹ️ No changes.")


@dp.callback_query(F.data == "show_stats")
async def callback_show_stats(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = format_server_stats()
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_stats_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer()
    except Exception:
        await callback.answer()


@dp.callback_query(F.data == "show_specs")
async def callback_show_specs(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = format_detailed_specs()
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_specs_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


@dp.callback_query(F.data.in_(["refresh_top", "show_top"]))
async def callback_top(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = format_top_processes()
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_top_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


@dp.callback_query(F.data.in_(["refresh_services", "show_services"]))
async def callback_services(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = format_services_status()
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_services_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


# Project callbacks
@dp.callback_query(F.data == "menu_projects")
async def callback_menu_projects(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    projects = project_manager.scan_all_projects()
    text = format_projects_summary(projects)
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_projects_inline_keyboard(projects),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Projects updated!")
    except Exception:
        await callback.answer()


@dp.callback_query(F.data.startswith("proj_menu:"))
async def callback_proj_menu(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    parts = callback.data.split(":")
    if len(parts) >= 3:
        proj_type = parts[1]
        proj_id = parts[2]
        text = (
            f"🚀 <b>PROJECT MANAGEMENT:</b> <code>{proj_id}</code>\n"
            f"⚙️ <b>Type:</b> <code>{proj_type.upper()}</code>\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"Select an action:"
        )
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_project_action_keyboard(proj_type, proj_id),
            parse_mode=ParseMode.HTML,
        )
    await callback.answer()


@dp.callback_query(F.data.startswith("p_act:"))
async def callback_proj_act(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    parts = callback.data.split(":")
    if len(parts) >= 4:
        action = parts[1]
        proj_type = parts[2]
        proj_id = parts[3]

        await callback.answer(f"⏳ {action.upper()} in progress...")
        ok, res_msg = await project_manager.control_project(proj_type, proj_id, action)

        text = (
            f"{res_msg}\n\n"
            f"🚀 <b>Project:</b> <code>{proj_id}</code> ({proj_type.upper()})"
        )
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_project_action_keyboard(proj_type, proj_id),
            parse_mode=ParseMode.HTML,
        )


@dp.callback_query(F.data.startswith("p_logs:"))
async def callback_proj_logs(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    parts = callback.data.split(":")
    if len(parts) >= 3:
        proj_type = parts[1]
        proj_id = parts[2]

        await callback.answer("⏳ Retrieving logs...")
        logs = await project_manager.get_project_logs(proj_type, proj_id, lines=30)
        escaped_logs = html.escape(logs)
        text = (
            f"📜 <b>RECENT LOGS:</b> <code>{html.escape(proj_id)}</code>\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"<pre>{escaped_logs}</pre>"
        )
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_project_action_keyboard(proj_type, proj_id),
            parse_mode=ParseMode.HTML,
        )


@dp.callback_query(F.data.startswith("proc_info:"))
async def callback_proc_info(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    pid_str = callback.data.split(":")[1]
    text = (
        f"⚡️ <b>PROCESS INFO:</b> PID <code>{pid_str}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"Do you want to force stop (Kill) this process?"
    )
    await callback.message.edit_text(
        text,
        reply_markup=keyboards.get_process_action_keyboard(pid_str),
        parse_mode=ParseMode.HTML,
    )
    await callback.answer()


@dp.callback_query(F.data.startswith("kill_pid:"))
async def callback_kill_pid(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    pid_str = callback.data.split(":")[1]
    try:
        pid = int(pid_str)
        ok, msg = await project_manager.kill_process_by_pid(pid)
        await callback.answer("✅ Completed!", show_alert=True)
        await callback.message.edit_text(
            f"{msg}\n\nClick button to return to projects list:",
            reply_markup=keyboards.get_projects_inline_keyboard(project_manager.scan_all_projects()),
            parse_mode=ParseMode.HTML,
        )
    except Exception as e:
        await callback.answer(f"Error: {e}", show_alert=True)


# Terminal quick commands
@dp.callback_query(F.data.startswith("t_run:"))
async def callback_terminal_quick_run(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    cmd = callback.data.replace("t_run:", "")
    await callback.answer(f"⏳ Running «{cmd}»...")

    resp_text, file_bytes, new_cwd = await terminal_manager.execute_command(cmd, user_id=callback.from_user.id)

    if file_bytes:
        doc = BufferedInputFile(file_bytes, filename=f"output_{int(datetime.now().timestamp())}.txt")
        await callback.message.answer_document(doc, caption=resp_text, parse_mode=ParseMode.HTML)
    else:
        await callback.message.answer(
            resp_text,
            reply_markup=keyboards.get_terminal_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )


@dp.callback_query(F.data == "t_reset_cwd")
async def callback_reset_cwd(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    terminal_manager.reset_user_cwd(callback.from_user.id)
    await callback.answer("✅ Working directory reset to default!", show_alert=True)


@dp.callback_query(F.data == "menu_network")
async def callback_menu_network(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = network_manager.format_listening_ports()
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_network_inline_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


@dp.callback_query(F.data == "menu_clean_cache")
async def callback_menu_clean_cache(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = (
        f"🧹 <b>CLEAR SERVER CACHE</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"Following actions will be performed:\n"
        f"• <code>journalctl --vacuum-time=2d</code> (Delete logs older than 2 days);\n"
        f"• <code>apt-get clean</code> (Clear downloaded package cache);\n"
        f"• <code>docker system prune -f</code> (Clear unused Docker cache);\n\n"
        f"<b>Do you confirm to proceed?</b>"
    )
    await callback.message.edit_text(
        text,
        reply_markup=keyboards.get_clean_confirm_keyboard(),
        parse_mode=ParseMode.HTML,
    )
    await callback.answer()


@dp.callback_query(F.data == "confirm_clean_cache")
async def callback_confirm_clean_cache(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    await callback.answer("⏳ Cleaning up...")
    res = await file_manager.clean_system_cache()
    await callback.message.edit_text(
        res["details"],
        reply_markup=keyboards.get_logs_inline_keyboard(active_cat="all"),
        parse_mode=ParseMode.HTML,
    )


# Docker menu
@dp.callback_query(F.data == "menu_docker")
async def callback_menu_docker(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    containers = await docker_manager.get_containers_summary()
    if not containers:
        await callback.answer("No Docker containers found or Docker is not installed.", show_alert=True)
        return

    lines = ["🐳 <b>DOCKER CONTAINERS STATUS:</b>", "━━━━━━━━━━━━━━━━━━━━"]
    buttons = []
    for c in containers:
        c_icon = "🟢" if c["is_running"] else "⚪️"
        lines.append(f"{c_icon} <b>{c['name']}</b>: <code>{c['state']}</code> ({c['image'][:20]})")
        buttons.append([
            InlineKeyboardButton(text=f"🔄 {c['name'][:15]}", callback_data=f"p_act:restart:docker:{c['name']}"),
            InlineKeyboardButton(text="📜 Log", callback_data=f"p_logs:docker:{c['name']}"),
        ])

    buttons.append([InlineKeyboardButton(text="⬅️ Back to Services", callback_data="show_services")])

    await callback.message.edit_text(
        "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=buttons),
        parse_mode=ParseMode.HTML,
    )
    await callback.answer()


# Log filtering (by category)
@dp.callback_query(F.data.startswith("log_filter_"))
async def callback_log_filter(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    category = callback.data.replace("log_filter_", "")
    cat_names = {
        "all": "All Important Actions",
        "security": "Security & Logins",
        "system": "System (Shutdown / OOM / Kernel)",
        "service": "Service Actions",
        "error": "Errors",
        "warning": "Warnings",
        "action": "Critical Operations",
    }
    cat_title = cat_names.get(category, category.upper())

    categorized_logs = server_monitor.get_recent_categorized_logs(category=category, limit=10)
    text = (
        f"📜 <b>LOGS: {cat_title.upper()}</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n\n"
        f"{categorized_logs}\n\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"<i>Select by category:</i>"
    )

    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_logs_inline_keyboard(active_cat=category),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


# Test actions menu
@dp.callback_query(F.data == "menu_test_actions")
async def callback_menu_test_actions(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    text = (
        "🧪 <b>SELECT TEST ACTIONS:</b>\n\n"
        "Which event do you want to test? Clicking the button will write a synthetic test action, and the bot will immediately detect it and send an ALERT:"
    )
    try:
        await callback.message.edit_text(
            text,
            reply_markup=keyboards.get_test_actions_keyboard(),
            parse_mode=ParseMode.HTML,
        )
        await callback.answer()
    except Exception:
        await callback.answer()


# Each type of test event
@dp.callback_query(F.data.startswith("test_act_"))
async def callback_trigger_test_act(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    act_type = callback.data.replace("test_act_", "")
    user_name = callback.from_user.full_name

    custom_msgs = {
        "security": f"sshd[7712]: Failed password for root from 192.168.1.199 port 54312 ssh2 (Test: {user_name})",
        "ssh_ok": f"sshd[7715]: Accepted publickey for admin from 192.168.1.50 port 51234 ssh2 (Test: {user_name})",
        "sudo": f"sudo: {user_name} : TTY=pts/1 ; COMMAND=/usr/bin/systemctl restart nginx",
        "service": f"systemd[1]: Started Nginx HTTP and reverse proxy server. (Test by {user_name})",
        "error": f"[ERROR] [BackendApp] DatabaseConnectionError: Failed to connect to MySQL database socket. (Test: {user_name})",
        "action": f"[DEPLOY] Version v4.0.0 successfully deployed by admin ({user_name}).",
    }

    msg = custom_msgs.get(act_type, f"Test action: {act_type} by {user_name}")
    server_monitor.append_test_activity_log(category=act_type, custom_message=msg)

    await callback.answer(f"🧪 Test event recorded! ALERT will arrive in few seconds.", show_alert=True)


# ==========================================
# AI ASSISTANT, SECURITY, INCIDENTS AND APPROVALS
# ==========================================
@dp.message(F.text == "🤖 AI Assistant")
@dp.message(Command("ai"))
async def ai_menu_handler(message: types.Message, state: FSMContext):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return

    parts = (message.text or "").split(maxsplit=1)
    if (message.text or "").startswith("/ai") and len(parts) > 1 and parts[1].strip():
        await send_ai_response_to_message(message, parts[1].strip(), user_id)
        return

    await state.set_state(AIStates.in_ai_chat)
    await message.answer(
        "🤖 <b>SERVER MASTER AI ASSISTANT</b>\n"
        "━━━━━━━━━━━━━━━━━━━━\n"
        "Ask any question about your server in plain language.\n"
        "Example:\n"
        "• <i>Check my server health</i>\n"
        "• <i>Find containers consuming the most RAM</i>\n"
        "• <i>Why is Immich not working?</i>\n"
        "• <i>Check my server security</i>\n\n"
        "To exit: <code>/exit</code>",
        reply_markup=keyboards.get_ai_inline_keyboard(),
        parse_mode=ParseMode.HTML,
    )


@dp.message(F.text == "🛡 Security & Incidents")
@dp.message(Command("security"))
async def security_handler(message: types.Message):
    if not auth_manager.is_authenticated(message.from_user.id):
        await message.answer("⛔️ Permission denied! Please /login first.", reply_markup=keyboards.login_keyboard)
        return
    text = format_security_audit_html()
    await message.answer(text, reply_markup=keyboards.get_security_inline_keyboard(), parse_mode=ParseMode.HTML)


@dp.message(Command("incidents"))
async def incidents_handler(message: types.Message):
    if not auth_manager.is_authenticated(message.from_user.id):
        await message.answer("⛔️ Permission denied!")
        return
    incs = IncidentManager(db=get_database()).list_incidents(limit=10)
    if not incs:
        await message.answer("✅ No incidents recorded yet.")
        return
    lines = ["🚨 <b>RECENT INCIDENTS:</b>", "━━━━━━━━━━━━━━━━━━━━"]
    for inc in incs:
        lines.append(
            f"• <code>{html.escape(inc['id'])}</code> [{html.escape(inc['status'].upper())}] "
            f"<b>{html.escape(inc['title'])}</b>\n  └ {html.escape(inc['diagnosis'][:120])}"
        )
    await message.answer("\n".join(lines), parse_mode=ParseMode.HTML)


@dp.message(Command("approvals"))
async def approvals_handler(message: types.Message):
    if not auth_manager.is_authenticated(message.from_user.id):
        await message.answer("⛔️ Permission denied!")
        return
    pending = PermissionEngine(db=get_database()).list_pending_approvals()
    if not pending:
        await message.answer("✅ No pending approval requests.")
        return
    for app in pending[:5]:
        text = (
            f"🔐 <b>APPROVAL REQUEST:</b> <code>{html.escape(app['id'])}</code>\n"
            f"⚙️ <b>Action:</b> <code>{html.escape(app['action'])}</code> | 🎯 <b>Target:</b> <code>{html.escape(app['target'])}</code>\n"
            f"📝 <b>Reason:</b> {html.escape(app['reason'])}"
        )
        await message.answer(text, reply_markup=keyboards.get_approval_inline_keyboard(app["id"]), parse_mode=ParseMode.HTML)


@dp.message(Command("report"))
async def report_handler(message: types.Message):
    if not auth_manager.is_authenticated(message.from_user.id):
        await message.answer("⛔️ Permission denied!")
        return
    await send_ai_response_to_message(message, "Generate a daily server report", message.from_user.id)


@dp.callback_query(F.data.startswith("ai_q:"))
async def callback_ai_quick(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return
    prompt = callback.data.split(":", 1)[1]
    await callback.answer("🤖 AI is working...")
    await send_ai_response_to_message(callback.message, prompt, callback.from_user.id)


@dp.callback_query(F.data == "refresh_security")
async def callback_refresh_security(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return
    text = format_security_audit_html()
    try:
        await callback.message.edit_text(text, reply_markup=keyboards.get_security_inline_keyboard(), parse_mode=ParseMode.HTML)
        await callback.answer("✅ Updated!")
    except Exception:
        await callback.answer()


@dp.callback_query(F.data == "show_incidents")
async def callback_show_incidents(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return
    await callback.answer()
    incs = IncidentManager(db=get_database()).list_incidents(limit=10)
    if not incs:
        await callback.message.answer("✅ No incidents yet.")
        return
    lines = ["🚨 <b>RECENT INCIDENTS:</b>", "━━━━━━━━━━━━━━━━━━━━"]
    for inc in incs:
        lines.append(f"• <code>{html.escape(inc['id'])}</code> [{html.escape(inc['status'])}] <b>{html.escape(inc['title'])}</b>")
    await callback.message.answer("\n".join(lines), parse_mode=ParseMode.HTML)


@dp.callback_query(F.data == "show_approvals")
async def callback_show_approvals(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return
    await callback.answer()
    pending = PermissionEngine(db=get_database()).list_pending_approvals()
    if not pending:
        await callback.message.answer("✅ No pending permission requests.")
        return
    for app in pending[:5]:
        await callback.message.answer(
            f"🔐 <b>{html.escape(app['action'])}</b> → <code>{html.escape(app['target'])}</code>",
            reply_markup=keyboards.get_approval_inline_keyboard(app["id"]),
            parse_mode=ParseMode.HTML,
        )


@dp.callback_query(F.data == "show_daily_report")
async def callback_show_daily_report(callback: types.CallbackQuery):
    if not auth_manager.is_authenticated(callback.from_user.id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return
    await callback.answer("📋 Preparing report...")
    await send_ai_response_to_message(callback.message, "Generate a daily server report", callback.from_user.id)


@dp.callback_query(F.data.startswith("app_yes:") | F.data.startswith("app_no:"))
async def callback_approval_decision(callback: types.CallbackQuery):
    user_id = callback.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await callback.answer("⛔️ No permission!", show_alert=True)
        return

    approve = callback.data.startswith("app_yes:")
    aid = callback.data.split(":", 1)[1]
    engine = get_ai_engine()
    ok, msg, item = engine.registry.permissions.decide_approval(aid, actor=f"tg:{user_id}", approve=approve)
    if not ok or not item:
        await callback.answer(f"⚠️ {msg}", show_alert=True)
        return

    if not approve:
        await callback.message.edit_text(
            f"❌ <b>Action rejected:</b> <code>{html.escape(item['action'])}</code> ({html.escape(item['target'])})",
            parse_mode=ParseMode.HTML,
        )
        await callback.answer("Rejected")
        return

    await callback.answer("⏳ Approved! Executing...")
    exec_res = await engine.registry.execute_tool(
        item["action"],
        item["args"],
        actor=f"tg:{user_id}",
        channel="telegram",
        approval_id=aid,
    )
    status = exec_res.get("status", "unknown")
    summary_json = html.escape(redact_secrets(str(exec_res.get("result") or exec_res.get("error") or "")))[:1800]
    await callback.message.edit_text(
        f"✅ <b>APPROVED AND EXECUTED ({html.escape(status.upper())})</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"⚙️ <b>Action:</b> <code>{html.escape(item['action'])}</code>\n"
        f"🎯 <b>Target:</b> <code>{html.escape(item['target'])}</code>\n"
        f"<pre>{summary_json}</pre>",
        parse_mode=ParseMode.HTML,
    )


@dp.message(StateFilter(AIStates.in_ai_chat))
async def process_ai_chat_input(message: types.Message, state: FSMContext):
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        await state.clear()
        return
    txt = (message.text or "").strip()
    if txt.lower() in ("/exit", "exit", "quit", "/cancel", "❌ cancel"):
        await state.clear()
        await message.answer("🚪 AI mode exited.", reply_markup=keyboards.admin_main_keyboard)
        return
    if txt in ("📊 Server Stats", "⚡️ Top Processes", "🚀 Projects & Sites", "💻 Terminal & Shell", "⚙️ Services & Docker", "🌐 Network & Ports", "📜 Logs & Cleanup", "🔔 System Status", "🛡 Security & Incidents", "🚪 Logout"):
        await state.clear()
        if txt == "📊 Server Stats":
            await server_stats_handler(message)
        elif txt == "⚡️ Top Processes":
            await top_processes_handler(message)
        elif txt == "🚀 Projects & Sites":
            await projects_menu_handler(message)
        elif txt == "💻 Terminal & Shell":
            await terminal_menu_handler(message, state)
        elif txt == "⚙️ Services & Docker":
            await services_status_handler(message)
        elif txt == "🌐 Network & Ports":
            await network_ports_handler(message)
        elif txt == "📜 Logs & Cleanup":
            await logs_handler(message)
        elif txt == "🔔 System Status":
            await status_handler(message)
        elif txt == "🛡 Security & Incidents":
            await security_handler(message)
        elif txt == "🚪 Logout":
            await logout_handler(message, state)
        return
    await send_ai_response_to_message(message, txt, user_id)


@dp.message(StateFilter(None), F.text & ~F.text.startswith("/"))
async def natural_language_fallback_handler(message: types.Message):
    """Route authorized admin's plain text messages to AI Assistant."""
    user_id = message.from_user.id
    if not auth_manager.is_authenticated(user_id):
        return
    txt = (message.text or "").strip()
    if not txt:
        return
    await send_ai_response_to_message(message, txt, user_id)


# ==========================================
# MAIN ENTRY POINT
# ==========================================
async def main():
    if not config.BOT_TOKEN:
        logger.error("BOT_TOKEN not specified! Please enter your bot token in .env file.")
        print("\n[ERROR] BOT_TOKEN not found! Enter BOT_TOKEN=... in .env file.\n")
        return

    db = get_database()
    bot = Bot(token=config.BOT_TOKEN)

    local_api: LocalAgentServer | None = None
    if getattr(config, "LOCAL_API_ENABLED", True):
        local_api = LocalAgentServer(db=db, ai_engine=get_ai_engine())
        await local_api.start()

    cf_client = CloudflareAgentClient(db=db, ai_engine=get_ai_engine())

    # Server monitoring and Cloudflare outbound sync background tasks
    monitor_task = asyncio.create_task(background_tasks.start_server_monitoring(bot))
    cf_task = asyncio.create_task(cf_client.run_loop())

    try:
        logger.info("SysAdmin & DevOps Master Tool Bot is starting...")
        await dp.start_polling(bot)
    finally:
        monitor_task.cancel()
        cf_task.cancel()
        if local_api:
            await local_api.stop()
        await bot.session.close()
        logger.info("Bot stopped.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Bot stopped.")

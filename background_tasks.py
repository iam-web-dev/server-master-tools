import asyncio
import html
import logging
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from aiogram import Bot
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter

import auth_manager
import boot_notifier
import config
import keyboards
import server_monitor
from core import attack_detector, health_checker

logger = logging.getLogger(__name__)

_last_daily_report_date: str = ""

# Cache the last known states of services
last_service_states: dict[str, str] = {}

# Cooldown to prevent spamming resource alerts (in seconds)
RESOURCE_COOLDOWN = 600  # 10 minutes
last_resource_alerts: dict[str, float] = {
    "cpu": 0.0,
    "ram": 0.0,
    "disk": 0.0,
    "temp": 0.0,
}

# Last read byte offset of monitored log files
log_file_offsets: dict[str, int] = {}

# Last read cursor for Systemd journalctl
journalctl_cursor: str | None = None

# Throttle memory to prevent spam from identical logs
# Key: (category, signature) -> Value: (last_timestamp, repeat_count)
recent_log_throttles: dict[str, list] = {}

SEVERITY_ORDER = {"CRITICAL": 4, "ERROR": 3, "HIGH": 3, "WARNING": 2, "NOTICE": 1, "INFO": 0, "LOW": 0}


def is_alert_allowed(item: dict) -> bool:
    """
    Check if the event severity meets the minimum threshold for admin push alerts.
    Filters out minor warnings or trivial errors to reduce spam.
    """
    min_sev = getattr(config, "MIN_ALERT_SEVERITY", "HIGH").upper()
    min_level = SEVERITY_ORDER.get(min_sev, 3)
    item_sev = item.get("severity", "INFO").upper()
    return SEVERITY_ORDER.get(item_sev, 0) >= min_level


async def broadcast_alert(bot: Bot, text: str, reply_markup=None):
    """
    Send an alert message to all authenticated admins.
    """
    admin_ids = auth_manager.get_authenticated_user_ids()
    if not admin_ids:
        logger.debug("No authenticated admins found to send alert.")
        return

    for chat_id in admin_ids:
        try:
            await bot.send_message(
                chat_id=chat_id,
                text=text,
                parse_mode=ParseMode.HTML,
                disable_web_page_preview=True,
                reply_markup=reply_markup,
            )
        except TelegramForbiddenError:
            logger.warning(f"Admin {chat_id} has blocked the bot. Logging out.")
            auth_manager.logout(chat_id)
        except TelegramRetryAfter as e:
            logger.warning(f"Telegram flood limit: waiting {e.retry_after} seconds.")
            await asyncio.sleep(e.retry_after)
        except TelegramBadRequest as e:
            logger.warning(f"Failed to send message to admin {chat_id}: {e.message}")
        except Exception as e:
            logger.error(f"Unexpected error sending message (ID: {chat_id}): {e}")


def _should_throttle(item: dict) -> bool:
    """
    Check if the log should be throttled to prevent spamming the admin.
    """
    signature = f"{item['category']}_{item['title']}_{item['text'][:40]}"
    now = time.time()

    if signature in recent_log_throttles:
        last_time, count = recent_log_throttles[signature]
        if now - last_time < config.LOG_THROTTLE_SECONDS:
            # Throttling repeated logs within the interval
            recent_log_throttles[signature] = [last_time, count + 1]
            return True
        else:
            # New interval started
            recent_log_throttles[signature] = [now, 0]
            return False
    else:
        recent_log_throttles[signature] = [now, 0]
        # Clean up old entries to prevent memory growth
        if len(recent_log_throttles) > 200:
            for k in list(recent_log_throttles.keys())[:50]:
                del recent_log_throttles[k]
        return False


def _init_log_offsets():
    """Initialize the last read position for existing logs."""
    global journalctl_cursor
    for log_path in config.WATCH_LOG_FILES:
        if os.path.exists(log_path):
            try:
                log_file_offsets[log_path] = os.path.getsize(log_path)
            except Exception:
                log_file_offsets[log_path] = 0
        else:
            log_file_offsets[log_path] = 0

    # Initialize journalctl cursor
    if config.ENABLE_JOURNALCTL:
        journalctl_cursor = server_monitor.get_journalctl_cursor()


async def check_services_and_alert(bot: Bot, is_initial: bool = False):
    """
    Check the status of services or processes.
    Alert if the status changes (e.g., active -> inactive/failed).
    """
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")

    for service_name in config.MONITORED_SERVICES:
        info = server_monitor.check_service_status(service_name)
        current_status = info["status"]
        prev_status = last_service_states.get(service_name)

        if is_initial:
            last_service_states[service_name] = current_status
            continue

        if prev_status is not None and prev_status != current_status:
            # Status changed!
            if current_status in ("inactive", "failed"):
                alert_text = (
                    f"🚨 <b>ATTENTION: SERVICE DOWN OR CHANGED!</b>\n\n"
                    f"⚙️ <b>Service:</b> <code>{service_name}</code>\n"
                    f"🔴 <b>New status:</b> <code>{current_status.upper()}</code>\n"
                    f"⚪️ <b>Previous:</b> <code>{prev_status}</code>\n"
                    f"🕒 <b>Time:</b> <code>{now_str}</code>\n"
                    f"📋 <b>Details:</b> {info['details']}\n\n"
                    f"<i>Please check the server status!</i>"
                )
                await broadcast_alert(bot, alert_text)
            elif current_status == "active":
                alert_text = (
                    f"✅ <b>SERVICE RECOVERED:</b>\n\n"
                    f"⚙️ <b>Service:</b> <code>{service_name}</code>\n"
                    f"🟢 <b>New status:</b> <code>ACTIVE</code>\n"
                    f"🕒 <b>Time:</b> <code>{now_str}</code>\n"
                    f"📋 <b>Details:</b> {info['details']}"
                )
                await broadcast_alert(bot, alert_text)

            last_service_states[service_name] = current_status
        elif prev_status is None:
            last_service_states[service_name] = current_status


async def check_resources_and_alert(bot: Bot):
    """
    Monitor CPU, RAM, and Disk metrics and alert on high load.
    """
    current_time = time.time()
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")

    # 1. CPU
    cpu_pct = server_monitor.get_cpu_percent(sample_duration=0.2)
    if cpu_pct >= config.CPU_THRESHOLD:
        if current_time - last_resource_alerts["cpu"] >= RESOURCE_COOLDOWN:
            last_resource_alerts["cpu"] = current_time
            load1, load5, load15 = server_monitor.get_load_average()
            alert_text = (
                f"⚠️ <b>WARNING: HIGH CPU LOAD!</b>\n\n"
                f"🔥 <b>CPU Usage:</b> <code>{cpu_pct}%</code> (Threshold: {config.CPU_THRESHOLD}%)\n"
                f"📊 <b>Load Average:</b> <code>{load1}, {load5}, {load15}</code>\n"
                f"🕒 <b>Time:</b> <code>{now_str}</code>\n\n"
                f"<i>Use «⚡️ Top Processes» to inspect active tasks.</i>"
            )
            await broadcast_alert(bot, alert_text)

    # 2. RAM
    mem = server_monitor.get_memory_usage()
    if mem["percent"] >= config.RAM_THRESHOLD:
        if current_time - last_resource_alerts["ram"] >= RESOURCE_COOLDOWN:
            last_resource_alerts["ram"] = current_time
            alert_text = (
                f"⚠️ <b>WARNING: MEMORY (RAM) RUNNING LOW!</b>\n\n"
                f"🧠 <b>RAM Usage:</b> <code>{mem['percent']}%</code>\n"
                f"📦 <b>Used / Total:</b> <code>{mem['used_gb']} GB / {mem['total_gb']} GB</code>\n"
                f"🆓 <b>Available:</b> <code>{mem['avail_gb']} GB</code>\n"
                f"🕒 <b>Time:</b> <code>{now_str}</code>"
            )
            await broadcast_alert(bot, alert_text)

    # 3. Disk
    disk = server_monitor.get_disk_usage()
    if disk["percent"] >= config.DISK_THRESHOLD:
        if current_time - last_resource_alerts["disk"] >= (RESOURCE_COOLDOWN * 2):
            last_resource_alerts["disk"] = current_time
            alert_text = (
                f"🚨 <b>ATTENTION: DISK SPACE RUNNING OUT!</b>\n\n"
                f"💾 <b>Disk Usage:</b> <code>{disk['percent']}%</code>\n"
                f"📦 <b>Used / Total:</b> <code>{disk['used_gb']} GB / {disk['total_gb']} GB</code>\n"
                f"🆓 <b>Free space:</b> <code>{disk['free_gb']} GB</code>\n"
                f"🕒 <b>Time:</b> <code>{now_str}</code>"
            )
            await broadcast_alert(bot, alert_text)

    # 4. Temperature
    temp_threshold = getattr(config, "TEMP_THRESHOLD", 80.0)
    temps = server_monitor.get_temperatures()
    max_temp = temps.get("max_temp_c")
    if max_temp is not None and max_temp >= temp_threshold:
        if current_time - last_resource_alerts["temp"] >= RESOURCE_COOLDOWN:
            last_resource_alerts["temp"] = current_time
            temp_lines = "\n".join(server_monitor.format_temp_summary(temps))
            alert_text = (
                f"🌡 <b>ATTENTION: SERVER TEMPERATURE INCREASED!</b>\n\n"
                f"🔥 <b>Max Temp:</b> <code>{max_temp}°C</code> (Threshold: {temp_threshold}°C)\n"
                f"{temp_lines}\n"
                f"🕒 <b>Time:</b> <code>{now_str}</code>"
            )
            await broadcast_alert(bot, alert_text)


def _format_event_alert(item: dict, source_label: str, now_str: str) -> str:
    """Format event alerts for a readable and concise display."""
    snippet = item["text"]
    if len(snippet) > 500:
        snippet = snippet[:500] + "... [truncated]"

    summary = item.get("summary")
    summary_block = f"💬 <b>Summary:</b> {html.escape(summary)}\n" if summary else ""
    escaped_snippet = html.escape(snippet)
    return (
        f"{item['emoji']} <b>IMPORTANT SERVER EVENT:</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📌 <b>Event:</b> <b>{html.escape(item['title'])}</b>\n"
        f"{summary_block}"
        f"⚙️ <b>Source:</b> <code>{html.escape(source_label)}</code>\n"
        f"🕒 <b>Time:</b> <code>{now_str}</code>\n"
        f"📋 <b>Details:</b>\n"
        f"<pre>{escaped_snippet}</pre>"
    )


async def check_log_events_and_alert(bot: Bot):
    """
    Scan files and journalctl for server events and logs.
    """
    global journalctl_cursor
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S")

    # 1. Scan monitored log files
    for log_path in config.WATCH_LOG_FILES:
        if not os.path.exists(log_path):
            continue

        try:
            curr_size = os.path.getsize(log_path)
            prev_offset = log_file_offsets.get(log_path, curr_size)

            if curr_size < prev_offset:
                prev_offset = 0

            if curr_size > prev_offset:
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(prev_offset)
                    new_lines = f.readlines()
                    log_file_offsets[log_path] = f.tell()

                for raw_line in new_lines:
                    classified = server_monitor.classify_log_entry(raw_line, source=os.path.basename(log_path))
                    if classified:
                        if not is_alert_allowed(classified):
                            continue
                        if _should_throttle(classified):
                            continue

                        alert_text = _format_event_alert(classified, classified["source"], now_str)
                        await broadcast_alert(bot, alert_text)
            else:
                log_file_offsets[log_path] = curr_size
        except Exception as e:
            logger.warning(f"Error checking log file ({log_path}): {e}")

    # 2. Check Systemd journalctl for events
    if config.ENABLE_JOURNALCTL and journalctl_cursor:
        try:
            events, new_cursor = server_monitor.fetch_journalctl_events_after(journalctl_cursor, max_entries=30)
            if new_cursor:
                journalctl_cursor = new_cursor

            for ev in events:
                if not is_alert_allowed(ev):
                    continue
                if _should_throttle(ev):
                    continue

                alert_text = _format_event_alert(ev, "journalctl (system)", now_str)
                await broadcast_alert(bot, alert_text)
        except Exception as e:
            logger.debug(f"Error checking journalctl events: {e}")


async def record_metrics_and_check_incidents(bot: Bot):
    """Record metrics to SQLite and evaluate incidents."""
    try:
        from core.database import get_database
        from core.incident_manager import IncidentManager

        db = get_database()
        cpu_pct = await asyncio.to_thread(server_monitor.get_cpu_percent, 0.1)
        load1, _, _ = server_monitor.get_load_average()
        mem = server_monitor.get_memory_usage()
        disk = server_monitor.get_disk_usage()
        temps = server_monitor.get_temperatures()
        net = server_monitor.get_network_details()
        io = server_monitor.get_network_io()
        db.record_metrics(
            cpu_pct=cpu_pct,
            ram_pct=mem["percent"],
            disk_pct=disk["percent"],
            max_temp_c=temps.get("max_temp_c"),
            load1=load1,
            rx_bytes=int(io.get("rx_bytes", 0)),
            tx_bytes=int(io.get("tx_bytes", 0)),
            active_tcp=int(net.get("active_tcp", 0)),
        )

        inc_mgr = IncidentManager(db=db)
        opened = await inc_mgr.evaluate_system_incidents()
        for entry in opened:
            inc = entry.get("incident") or {}
            approval = entry.get("approval")
            msg = (
                f"🚨 <b>NEW INCIDENT: {html.escape(str(inc.get('title', 'Incident')))}</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"📌 <b>Severity:</b> <code>{html.escape(str(inc.get('severity', 'HIGH')))}</code>\n"
                f"🔍 <b>Diagnosis:</b> {html.escape(str(inc.get('diagnosis', ''))[:400])}\n"
                f"💡 <b>Recommendation:</b> {html.escape(str(inc.get('recommended_action', '')))}"
            )
            markup = None
            if approval:
                msg += (
                    f"\n\n🔐 <b>Approval required (Level 2):</b>\n"
                    f"• Action: <code>{html.escape(approval['action'])}</code>\n"
                    f"• Target: <code>{html.escape(approval['target'])}</code>\n"
                    f"• Impact: {html.escape(approval['impact'])}"
                )
                markup = keyboards.get_approval_inline_keyboard(approval["id"])
            await broadcast_alert(bot, msg, reply_markup=markup)
    except Exception as e:
        logger.debug(f"Metrics/Incident cycle error: {e}")


async def maybe_send_daily_report(bot: Bot):
    """Send a daily server report at a specified hour."""
    global _last_daily_report_date
    if not getattr(config, "DAILY_REPORT_ENABLED", False):
        return
    now = datetime.now(ZoneInfo(config.TIMEZONE))
    today_str = now.strftime("%Y-%m-%d")
    if now.hour == getattr(config, "DAILY_REPORT_HOUR", 9) and _last_daily_report_date != today_str:
        _last_daily_report_date = today_str
        try:
            from core.tools import ToolRegistry
            res = await ToolRegistry().execute_tool("generate_daily_report", {}, actor="scheduler", channel="background")
            rep = res.get("result", {})
            h = rep.get("health", {})
            text = (
                f"📋 <b>DAILY SERVER REPORT ({today_str})</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"🖥 <b>Host:</b> <code>{html.escape(str(h.get('system', {}).get('hostname', 'server')))}</code>\n"
                f"🔥 <b>CPU:</b> <code>{h.get('cpu_percent')}%</code> | 🧠 <b>RAM:</b> <code>{h.get('memory', {}).get('percent')}%</code>\n"
                f"🐳 <b>Docker:</b> <code>{rep.get('containers_summary', {}).get('running', 0)}/{rep.get('containers_summary', {}).get('count', 0)}</code>\n"
                f"🛡 <b>Security score:</b> <code>{rep.get('security_score', 0)}/100</code>\n"
                f"🚨 <b>Open incidents:</b> <code>{len(rep.get('open_incidents', []))}</code>"
            )
            await broadcast_alert(bot, text)
        except Exception as e:
            logger.warning(f"Daily report error: {e}")


async def check_security_attacks(bot: Bot):
    """Scan for active attacks and alert if detected."""
    try:
        detector = attack_detector.AttackDetector()
        conn_stats = detector.get_connection_stats()

        if conn_stats.get("suspicious_ips") or conn_stats.get("port_scanners"):
            now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S")
            alert_parts = []
            if conn_stats.get("suspicious_ips"):
                ips_text = "\n".join([f"• <code>{ip}</code>: {count} connections" for ip, count in conn_stats["suspicious_ips"].items()])
                alert_parts.append(f"⚠️ <b>DDoS suspected:</b>\n{ips_text}")

            if conn_stats.get("port_scanners"):
                scanners_text = "\n".join([f"• <code>{ip}</code>: {count} ports" for ip, count in conn_stats["port_scanners"].items()])
                alert_parts.append(f"🔍 <b>Port Scan suspected:</b>\n{scanners_text}")

            alert_text = (
                f"🛡 <b>ATTENTION: SUSPICIOUS NETWORK ACTIVITY!</b>\n\n" +
                "\n\n".join(alert_parts) +
                f"\n\n🕒 <b>Time:</b> <code>{now_str}</code>\n\n"
                f"<i>Check the «🛡 Security» menu for details.</i>"
            )
            await broadcast_alert(bot, alert_text)

        brute_force = await detector.detect_brute_force()
        for incident in brute_force:
            alert_text = (
                f"🔐 <b>SECURITY: BRUTE-FORCE DETECTED!</b>\n\n"
                f"📌 <b>Service:</b> <code>{incident['service'].upper()}</code>\n"
                f"🌐 <b>IP:</b> <code>{incident['ip']}</code>\n"
                f"📉 <b>Attempts:</b> <code>{incident['count']}</code> (in last 10 mins)\n"
                f"🔴 <b>Severity:</b> <code>{incident['severity']}</code>"
            )
            await broadcast_alert(bot, alert_text)

    except Exception as e:
        logger.debug(f"Attack detection error: {e}")


async def check_system_deep_health(bot: Bot):
    """Perform deeper system health checks (zombies, large logs, etc.)."""
    try:
        checker = health_checker.HealthChecker()

        # 1. Zombie processes
        zombies = checker.check_zombie_processes()
        if zombies:
            z_text = "\n".join([f"• {z['comm']} (PID: {z['pid']})" for z in zombies[:5]])
            await broadcast_alert(bot, f"🧟 <b>SYSTEM: ZOMBIE PROCESSES DETECTED!</b>\n\n{z_text}")

        # 2. Large logs
        large_logs = checker.check_large_logs(threshold_mb=2000) # 2GB
        if large_logs:
            l_text = "\n".join([f"• <code>{os.path.basename(l['path'])}</code>: {l['size_mb']} MB" for l in large_logs[:3]])
            await broadcast_alert(bot, f"📂 <b>SYSTEM: LARGE LOG FILES DETECTED!</b>\n\n{l_text}")

    except Exception as e:
        logger.debug(f"Deep health check error: {e}")


async def start_server_monitoring(bot: Bot):
    """
    Main background server monitoring task.
    """
    logger.info("Multi-function server monitoring and log watcher started.")
    _init_log_offsets()

    # Get initial service status
    await check_services_and_alert(bot, is_initial=True)

    # If the server rebooted, alert admins immediately
    try:
        await boot_notifier.check_boot_and_notify(bot)
    except Exception as e:
        logger.warning(f"Error checking boot: {e}")

    while True:
        try:
            await asyncio.sleep(config.CHECK_INTERVAL)

            # 1. Check service status
            await check_services_and_alert(bot, is_initial=False)

            # 2. Monitor and auto-heal projects (Docker, PM2, Systemd)
            try:
                await auto_healer.check_all_projects_and_auto_heal(bot)
            except Exception as e:
                logger.warning(f"Auto-Healer monitoring error: {e}")

            # 3. Check resource usage (CPU, RAM, Disk)
            await check_resources_and_alert(bot)

            # 3. Monitor server events and logs
            await check_log_events_and_alert(bot)

            # 4. Record metrics and evaluate incidents
            await record_metrics_and_check_incidents(bot)

            # 5. Daily report
            await maybe_send_daily_report(bot)

            # 6. Defense checks (every 60 seconds)
            if int(time.time()) % 60 == 0:
                await check_security_attacks(bot)
                await check_system_deep_health(bot)

        except asyncio.CancelledError:
            logger.info("Server monitoring task stopped.")
            break
        except Exception as e:
            logger.error(f"Unexpected error in monitoring task: {e}")
            await asyncio.sleep(5)

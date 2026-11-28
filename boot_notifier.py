import json
import logging
import os
import platform
import subprocess
import urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo

import auth_manager
import config
import server_monitor

logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
STATE_FILE = os.path.join(DATA_DIR, "system_state.json")


def _ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def get_current_boot_id() -> str:
    """Get Linux kernel random boot ID."""
    boot_id_file = "/proc/sys/kernel/random/boot_id"
    if os.path.exists(boot_id_file):
        try:
            with open(boot_id_file, "r") as f:
                return f.read().strip()
        except Exception:
            pass

    # Fallback via uptime
    try:
        with open("/proc/uptime", "r") as f:
            up = f.readline().split()[0]
            return f"uptime_{up}"
    except Exception:
        return "default_boot_id"


def get_network_ips() -> dict[str, str]:
    """Get the server's local and public IP addresses."""
    local_ip = "127.0.0.1"
    try:
        res = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0 and res.stdout.strip():
            local_ip = res.stdout.strip().split()[0]
    except Exception:
        pass

    public_ip = "Unknown"
    for url in ["https://api.ipify.org", "https://ifconfig.me/ip"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/7.68.0"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                public_ip = resp.read().decode("utf-8").strip()
                if public_ip:
                    break
        except Exception:
            continue

    return {"local": local_ip, "public": public_ip}


def _load_state() -> dict:
    _ensure_data_dir()
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Error reading system state file: {e}")
    return {}


def _save_state(state: dict):
    _ensure_data_dir()
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Error saving system state file: {e}")


def is_new_boot() -> bool:
    """Check if the server has been rebooted or newly started."""
    current_boot_id = get_current_boot_id()
    state = _load_state()
    last_boot_id = state.get("last_boot_id")
    return current_boot_id != last_boot_id


def mark_boot_notified(boot_id: str):
    """Save the boot ID for which a notification has been sent."""
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%Y-%m-%d %H:%M:%S")
    state = _load_state()
    state["last_boot_id"] = boot_id
    state["last_boot_alert_at"] = now_str
    _save_state(state)


def format_boot_alert() -> str:
    """Alert message sent when the server starts up."""
    sys_info = server_monitor.get_system_info()
    hw_info = server_monitor.get_system_hardware_info()
    cpu_specs = server_monitor.get_cpu_specs()
    temps = server_monitor.get_temperatures()
    uptime = server_monitor.get_uptime()
    ips = get_network_ips()
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")
    mem = server_monitor.get_memory_usage()
    disk = server_monitor.get_disk_usage()
    temp_lines = "\n".join(server_monitor.format_temp_summary(temps))

    text = (
        f"🟢 <b>SERVER STARTED / REBOOTED!</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🖥 <b>Host / Model:</b> <code>{sys_info['hostname']}</code> ({hw_info['machine_model']})\n"
        f"🧩 <b>CPU:</b> <code>{cpu_specs['model']}</code> ({cpu_specs['threads']} cores)\n"
        f"🐧 <b>OS:</b> <code>{sys_info['os']}</code> ({sys_info['arch']})\n"
        f"⏱ <b>Uptime:</b> <code>{uptime}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🌐 <b>IP Addresses:</b>\n"
        f"   └ Public IP: <code>{ips['public']}</code>\n"
        f"   └ Local IP:  <code>{ips['local']}</code>\n\n"
        f"🌡 <b>Temperatures:</b>\n"
        f"{temp_lines}\n\n"
        f"📊 <b>Initial Status:</b>\n"
        f"   └ RAM: <code>{mem['used_gb']} GB / {mem['total_gb']} GB ({mem['percent']}%)</code>\n"
        f"   └ Disk: <code>{disk['used_gb']} GB / {disk['total_gb']} GB ({disk['percent']}%)</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🕒 <b>Time:</b> <code>{now_str}</code>\n"
        f"✅ <i>Server Master Bot is fully active and in monitoring mode!</i>"
    )
    return text


async def check_boot_and_notify(bot) -> bool:
    """
    Send an alert to all admins if a new boot is detected.
    """
    if not is_new_boot():
        logger.info("No new boot detected on the server.")
        return False

    current_boot_id = get_current_boot_id()
    alert_text = format_boot_alert()
    logger.info(f"New server boot detected (ID: {current_boot_id}). Sending alert...")

    # Send via broadcast in background_tasks
    from background_tasks import broadcast_alert
    await broadcast_alert(bot, alert_text)

    mark_boot_notified(current_boot_id)
    return True

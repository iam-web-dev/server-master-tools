import asyncio
import html
import logging
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from aiogram import Bot
from aiogram.enums import ParseMode

import auth_manager
import config
import docker_manager
import file_manager
import project_manager
import server_monitor
import terminal_manager

logger = logging.getLogger(__name__)

# Har bir loyiha va servis uchun so'nggi holat va tiklash tarixi
# Structure: {project_id: {"status": str, "attempts": list[float], "in_cooldown": bool}}
_project_states: dict[str, dict] = {}
MAX_HEAL_ATTEMPTS = 3
HEAL_COOLDOWN_PERIOD = 600  # 10 daqiqa ichida maksimal 3 marta auto-heal


async def broadcast_healing_report(bot: Bot, text: str):
    """Adminlarga Self-Healing hisobotini yuborish."""
    admin_ids = auth_manager.get_authenticated_user_ids()
    if not admin_ids:
        return

    for chat_id in admin_ids:
        try:
            await bot.send_message(
                chat_id=chat_id,
                text=text,
                parse_mode=ParseMode.HTML,
                disable_web_page_preview=True,
            )
        except Exception as e:
            logger.warning(f"Self-healing hisobotini admin ({chat_id}) ga yuborishda xato: {e}")


def _clean_old_attempts(attempts: list[float], period: int = HEAL_COOLDOWN_PERIOD) -> list[float]:
    """Eski auto-heal urinishlarini tozalash."""
    now = time.time()
    return [t for t in attempts if now - t < period]


async def diagnose_and_auto_heal_project(
    bot: Bot,
    proj_type: str,
    proj_id: str,
    proj_name: str,
    current_status: str,
    prev_status: str | None,
):
    """
    Down bo'lgan yoki crash bo'lgan loyihani avtonom diagnostika qilish,
    xatosini aniqlash va o'zi avtomatik tiklash (Auto-Recovery).
    """
    key = f"{proj_type}:{proj_id}"
    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%H:%M:%S (%d.%m.%Y)")
    now_ts = time.time()

    state = _project_states.get(key, {"status": current_status, "attempts": [], "in_cooldown": False})
    attempts = _clean_old_attempts(state.get("attempts", []))

    is_crash = False
    if prev_status in ("active", "running", "online", "up"):
        if current_status in ("failed", "exited", "inactive", "stopped", "dead", "crashed"):
            is_crash = True
    elif prev_status is None and current_status in ("failed", "crashed"):
        is_crash = True

    if not is_crash:
        state["status"] = current_status
        _project_states[key] = state
        return

    if len(attempts) >= MAX_HEAL_ATTEMPTS:
        if not state.get("in_cooldown"):
            state["in_cooldown"] = True
            _project_states[key] = state
            report = (
                f"⚠️ <b>AUTONOMOUS AGENT ALERT (MAX RETRIES EXCEEDED):</b>\n\n"
                f"🚀 <b>Loyiha:</b> <code>{html.escape(proj_name)}</code> ({proj_type.upper()})\n"
                f"🔴 <b>Holati:</b> <code>{current_status.upper()}</code>\n"
                f"⏱ <b>Agent harakati:</b> So'nggi 10 daqiqa ichida {MAX_HEAL_ATTEMPTS} marta avto-tiklandi, lekin yana to'xtadi.\n"
                f"🛑 <i>Takroriy avto-restart cheklandi. Xatolikni bartaraf etish uchun administrator aralashuvi talab etiladi!</i>"
            )
            await broadcast_healing_report(bot, report)
        return

    # 1. DIAGNOSE PHASE
    logger.info(f"Auto-Healer: Diagnosing crashed project {proj_name} ({proj_type})...")
    logs_snippet = await project_manager.get_project_logs(proj_type, proj_id, lines=25)
    escaped_logs = html.escape(logs_snippet[:600])

    # 2. ACTION & RECOVERY PHASE
    attempts.append(now_ts)
    state["attempts"] = attempts
    state["in_cooldown"] = False
    _project_states[key] = state

    attempt_num = len(attempts)
    heal_success = False
    action_log = []

    action_log.append(f"🔍 1. Loglar o'qildi va crash aniqlandi.")
    action_log.append(f"🔄 2. Loyihani avto-restart qilish bajarilmoqda (Urinish: {attempt_num}/{MAX_HEAL_ATTEMPTS})...")

    ok, act_msg = await project_manager.control_project(proj_type, proj_id, "restart")

    if not ok:
        action_log.append(f"⚠️ Oddiy restart muvaffaqiyatsiz ({act_msg}). Fallback: Stop va Start bajarilmoqda...")
        await project_manager.control_project(proj_type, proj_id, "stop")
        await asyncio.sleep(1)
        ok, act_msg = await project_manager.control_project(proj_type, proj_id, "start")

    # 3. VERIFICATION PHASE
    await asyncio.sleep(2)
    verify_projects = project_manager.scan_all_projects()
    new_status = "unknown"

    category_key = proj_type if proj_type in verify_projects else ("docker" if proj_type == "docker" else "systemd")
    for item in verify_projects.get(category_key, []):
        if (item.get("name") or item.get("id")) == proj_id or item.get("name") == proj_name:
            new_status = str(item.get("status", "")).lower()
            break

    if new_status in ("running", "active", "online", "up"):
        heal_success = True
        action_log.append(f"🟢 3. Verification Tasdiqlandi: Loyiha holati <code>{new_status.upper()}</code> ga qaytdi!")
    else:
        action_log.append(f"🔴 3. Verification Xatosi: Loyiha hali ham <code>{new_status.upper()}</code> holatida.")

    # 4. REPORTING PHASE
    status_icon = "🟢 AUTONOMOUSLY HEALED" if heal_success else "🔴 HEALING FAILED"
    report_text = (
        f"🤖 <b>SERVER MASTER AGENT — AUTO-HEALING HISOBOTI</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📌 <b>Holat:</b> <b>{status_icon}</b>\n"
        f"🚀 <b>Loyiha:</b> <code>{html.escape(proj_name)}</code> ({proj_type.upper()})\n"
        f"🔴 <b>Eski holat:</b> <code>{prev_status} ➔ {current_status}</code>\n"
        f"🕒 <b>Vaqt:</b> <code>{now_str}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🛠 <b>Agent Diagnostikasi & Bajarilgan Choralar:</b>\n" +
        "\n".join(action_log) +
        f"\n\n📜 <b>Crash oldidagi oxirgi loglar:</b>\n<pre>{escaped_logs}</pre>"
    )

    state["status"] = new_status if heal_success else current_status
    _project_states[key] = state

    await broadcast_healing_report(bot, report_text)


async def check_all_projects_and_auto_heal(bot: Bot):
    """
    Serverdagi barcha loyihalarni (Docker, PM2, Systemd) skan qilish va down bo'lganlarini auto-heal qilish.
    """
    all_projects = project_manager.scan_all_projects()

    for category, p_list in all_projects.items():
        for item in p_list:
            proj_id = item.get("id") or item.get("name")
            proj_name = item.get("name") or proj_id
            proj_type = item.get("type", category)
            current_status = str(item.get("status", "")).lower()

            key = f"{proj_type}:{proj_id}"
            prev_state = _project_states.get(key)
            prev_status = prev_state["status"] if prev_state else None

            if prev_status is not None and prev_status != current_status:
                await diagnose_and_auto_heal_project(
                    bot=bot,
                    proj_type=proj_type,
                    proj_id=proj_id,
                    proj_name=proj_name,
                    current_status=current_status,
                    prev_status=prev_status,
                )
            elif prev_status is None:
                _project_states[key] = {"status": current_status, "attempts": [], "in_cooldown": False}

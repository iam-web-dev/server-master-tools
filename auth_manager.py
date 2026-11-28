import json
import logging
import os
from datetime import datetime
from zoneinfo import ZoneInfo

import config
from core.security import LoginRateLimiter, constant_time_equals

logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
ADMINS_FILE = os.path.join(DATA_DIR, "admins.json")

_rate_limiter = LoginRateLimiter(
    max_attempts=getattr(config, "LOGIN_MAX_ATTEMPTS", 5),
    lockout_seconds=getattr(config, "LOGIN_LOCKOUT_SECONDS", 300),
)


def _ensure_data_dir():
    """Ma'lumotlar papkasi va faylini mavjudligini ta'minlash."""
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(ADMINS_FILE):
        with open(ADMINS_FILE, "w", encoding="utf-8") as f:
            json.dump({}, f, indent=2, ensure_ascii=False)


def _load_admins() -> dict:
    _ensure_data_dir()
    try:
        with open(ADMINS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Admins faylini o'qishda xatolik: {e}")
        return {}


def _save_admins(data: dict):
    _ensure_data_dir()
    try:
        with open(ADMINS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Admins faylini saqlashda xatolik: {e}")


def is_telegram_user_allowed(user_id: int) -> bool:
    """Agar ALLOWED_TELEGRAM_IDS belgilangan bo'lsa, faqat o'sha ID larga ruxsat berish."""
    allowed = getattr(config, "ALLOWED_TELEGRAM_IDS", set())
    if not allowed:
        return True
    return int(user_id) in allowed


def is_login_locked(user_id: int) -> tuple[bool, int]:
    """Brute-force himoyasi: foydalanuvchi vaqtincha bloklanganmi."""
    return _rate_limiter.is_locked(str(user_id))


def is_authenticated(user_id: int) -> bool:
    """Foydalanuvchi tizimga admin sifatida kirganmi va ruxsat etilgan ID mi."""
    if not is_telegram_user_allowed(user_id):
        return False
    admins = _load_admins()
    return str(user_id) in admins


def authenticate(user_id: int, username: str, password: str, tg_username: str = "", full_name: str = "") -> bool:
    """
    Kiritilgan login va parolni doimiy vaqt (constant-time) usulida tekshirish,
    Telegram ID allowlist va rate limitni qo'llash.
    """
    if not is_telegram_user_allowed(user_id):
        logger.warning(f"Ruxsat etilmagan Telegram ID {user_id} kirishga urindi.")
        return False

    locked, remaining = _rate_limiter.is_locked(str(user_id))
    if locked:
        logger.warning(f"User {user_id} login lockout active ({remaining}s remaining).")
        return False

    user_ok = constant_time_equals(username.strip(), config.ADMIN_USERNAME)
    pass_ok = constant_time_equals(password.strip(), config.ADMIN_PASSWORD)

    if user_ok and pass_ok:
        _rate_limiter.record_success(str(user_id))
        admins = _load_admins()
        now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%Y-%m-%d %H:%M:%S")
        admins[str(user_id)] = {
            "user_id": user_id,
            "username": username.strip(),
            "tg_username": tg_username or "",
            "full_name": full_name or "",
            "role": "owner",
            "authenticated_at": now_str,
        }
        _save_admins(admins)
        try:
            from core.database import get_database
            db = get_database()
            db.upsert_user(user_id, username.strip(), role="owner")
            db.record_audit_log(
                actor=f"tg:{user_id}",
                channel="telegram",
                action="auth_login",
                target="telegram_bot",
                permission_level=1,
                status="success",
                details={"tg_username": tg_username},
            )
        except Exception:
            pass
        logger.info(f"Foydalanuvchi {user_id} ({full_name}) admin sifatida muvaffaqiyatli tizimga kirdi.")
        return True

    _rate_limiter.record_failure(str(user_id))
    try:
        from core.database import get_database
        get_database().record_audit_log(
            actor=f"tg:{user_id}",
            channel="telegram",
            action="auth_login_failed",
            target="telegram_bot",
            permission_level=1,
            status="denied",
            details={"tg_username": tg_username},
        )
    except Exception:
        pass
    return False


def logout(user_id: int) -> bool:
    """Foydalanuvchini tizimdan chiqarish."""
    admins = _load_admins()
    uid_str = str(user_id)
    if uid_str in admins:
        del admins[uid_str]
        _save_admins(admins)
        logger.info(f"Foydalanuvchi {user_id} tizimdan chiqdi.")
        return True
    return False


def get_authenticated_user_ids() -> list[int]:
    """Barcha faol adminlarning Telegram chat ID larini olish."""
    admins = _load_admins()
    return [int(uid) for uid in admins.keys() if is_telegram_user_allowed(int(uid))]


def get_all_admins() -> list[dict]:
    """Barcha adminlar ro'yxatini olish."""
    admins = _load_admins()
    return [v for v in admins.values() if is_telegram_user_allowed(int(v.get("user_id", 0)))]

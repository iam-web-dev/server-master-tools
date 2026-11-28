import os
from dotenv import load_dotenv

# Load .env file
load_dotenv()

# Telegram Bot Token
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()

# Login and Password for Admin Authentication
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123").strip()

# List of monitored services or processes (comma-separated)
# Example: nginx,docker,postgresql,mysql,redis,ssh,tg-manager,server-master-bot
raw_services = os.getenv("MONITORED_SERVICES", "tg-manager,server-master-bot,nginx,docker,postgresql,mysql,redis,ssh")
MONITORED_SERVICES = [s.strip() for s in raw_services.split(",") if s.strip()]

# Monitoring interval (in seconds, default: 20 seconds)
CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL", "20"))

# Resource threshold alerts (percentage / °C)
CPU_THRESHOLD = float(os.getenv("CPU_THRESHOLD", "90.0"))
RAM_THRESHOLD = float(os.getenv("RAM_THRESHOLD", "92.0"))
DISK_THRESHOLD = float(os.getenv("DISK_THRESHOLD", "92.0"))
TEMP_THRESHOLD = float(os.getenv("TEMP_THRESHOLD", "80.0"))

# Monitored log files (comma-separated)
raw_logs = os.getenv("WATCH_LOG_FILES", "logs/server_activity.log,logs/server_errors.log")
WATCH_LOG_FILES = [f.strip() for f in raw_logs.split(",") if f.strip()]

# Monitored log categories (security, system, error)
# Default minor warnings and info actions are disabled to prevent spam
raw_categories = os.getenv(
    "WATCH_LOG_CATEGORIES", "security,system,error"
)
WATCH_LOG_CATEGORIES = set(c.strip().lower() for c in raw_categories.split(",") if c.strip())

# Minimum alert severity level: CRITICAL, HIGH, WARNING, INFO
# Only messages at this level or higher will be sent as push notifications to the admin
MIN_ALERT_SEVERITY = os.getenv("MIN_ALERT_SEVERITY", "HIGH").strip().upper()

# Disable push alerts for minor warnings and notifications (True / False)
SILENCE_MINOR_WARNINGS = os.getenv("SILENCE_MINOR_WARNINGS", "true").strip().lower() in ("true", "1", "yes")

# Custom user keywords (additional words to be monitored)
raw_custom_kw = os.getenv("CUSTOM_LOG_KEYWORDS", "")
CUSTOM_LOG_KEYWORDS = [k.strip().lower() for k in raw_custom_kw.split(",") if k.strip()]

# Monitor system-wide events via systemd journalctl (True / False)
ENABLE_JOURNALCTL = os.getenv("ENABLE_JOURNALCTL", "true").strip().lower() in ("true", "1", "yes")

# Throttling limit for repeating logs to prevent spam (seconds)
LOG_THROTTLE_SECONDS = int(os.getenv("LOG_THROTTLE_SECONDS", "180"))

# Main directory where projects are located
PROJECTS_DIR = os.getenv("PROJECTS_DIR", "/home/server/Projects").strip()

# List of ignorable (spam) log patterns
IGNORE_LOG_PATTERNS = [
    # Usual system and background events
    "session opened for user",
    "session closed for user",
    "new session ",
    "removed session ",
    "pam_unix(cron:session)",
    "pam_unix(systemd-user:session)",
    "pam_unix(sudo:session)",
    "starting systemd-user-runtime-dir",
    "user-runtime-dir",
    "cleanup of temporary directories",
    "apt-daily",
    "apt-daily-upgrade",
    "systemd-tmpfiles-clean",
    "snapd",
    "polkit",
    "dbus-daemon",
    "dbus.socket",
    # User systemd session noise (--user)
    "exit.target",
    "exit the session",
    "main user target",
    "user application slice",
    "app.slice",
    "gpg-agent",
    "dirmngr",
    "keyboxd",
    "ssh-agent.socket",
    "startup finished in",
    "queued start job",
    "reached target paths.target",
    "reached target timers.target",
    "reached target sockets.target",
    "reached target basic.target",
    "reached target default.target",
    "stopped target ",
    "systemd-exit.service",
    # System background services (usual noise)
    "rtkit-daemon",
    "wpa_supplicant",
    "avahi-daemon",
    "systemd-resolved",
    "systemd-udevd",
    "systemd-journald",
    "packagekit",
    "fwupd",
    "colord",
    "udisksd",
    "accounts-daemon",
    "modemmanager",
    "server-master-bot",
    # Python & library warnings
    "deprecationwarning",
    "userwarning",
    "futurewarning",
    "syntaxwarning",
    "urllib3",
    "greenlet",
    "greenlet_spawn",
    # Telegram bot temporary network retries
    "telegramretryafter",
    "telegramnetworkerror",
    "clientoserror: [errno 104]",
    "sleep for 1.000000 seconds and try again",
    "connection established (tryings =",
    "failed to fetch updates",
    "conflict: terminated by other getupdates",
    "request timeout error",
    # Minor errors / noise
    "temporary failure in name resolution",
    "no matching distribution found",
    "getpeername: transport endpoint is not connected",
    "could not find a version that satisfies",
]

# Timezone
TIMEZONE = os.getenv("TIMEZONE", "UTC")

# ==========================================
# SECURITY & AUTH
# ==========================================
_raw_allowed_ids = os.getenv("ALLOWED_TELEGRAM_IDS", "").strip()
ALLOWED_TELEGRAM_IDS: set[int] = set()
for _tok in _raw_allowed_ids.split(","):
    _tok = _tok.strip()
    if _tok.isdigit():
        ALLOWED_TELEGRAM_IDS.add(int(_tok))

LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "5"))
LOGIN_LOCKOUT_SECONDS = int(os.getenv("LOGIN_LOCKOUT_SECONDS", "300"))
APPROVAL_TTL_SECONDS = int(os.getenv("APPROVAL_TTL_SECONDS", "300"))
TERMINAL_ENABLED = os.getenv("TERMINAL_ENABLED", "true").strip().lower() in ("true", "1", "yes")

# ==========================================
# DATABASE AND AGENT GATEWAY
# ==========================================
DB_PATH = os.getenv("DB_PATH", os.path.join(os.path.dirname(__file__), "data", "server_master.db")).strip()

AGENT_ID = os.getenv("AGENT_ID", "debian-primary").strip()
AGENT_SHARED_SECRET = os.getenv("AGENT_SHARED_SECRET", "").strip()
CLOUDFLARE_API_URL = os.getenv("CLOUDFLARE_API_URL", "").strip().rstrip("/")
AGENT_POLL_INTERVAL = int(os.getenv("AGENT_POLL_INTERVAL", "5"))

LOCAL_API_ENABLED = os.getenv("LOCAL_API_ENABLED", "true").strip().lower() in ("true", "1", "yes")
LOCAL_API_HOST = os.getenv("LOCAL_API_HOST", "127.0.0.1").strip()
LOCAL_API_PORT = int(os.getenv("LOCAL_API_PORT", "8787"))
DASHBOARD_AUTH_TOKEN = os.getenv("DASHBOARD_AUTH_TOKEN", "").strip()
DASHBOARD_CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("DASHBOARD_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173").split(",")
    if o.strip()
]

# ==========================================
# AI ENGINE CONFIGURATION
# ==========================================
AI_PROVIDER = os.getenv("AI_PROVIDER", "openai_compatible").strip().lower()
AI_API_BASE_URL = os.getenv("AI_API_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
AI_API_KEY = os.getenv("AI_API_KEY", "").strip()
AI_MODEL = os.getenv("AI_MODEL", "gpt-4o-mini").strip()
AI_TIMEOUT_SECONDS = int(os.getenv("AI_TIMEOUT_SECONDS", "30"))
AI_MAX_TOOL_ROUNDS = int(os.getenv("AI_MAX_TOOL_ROUNDS", "5"))

CF_ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID", "").strip()
CF_AI_API_TOKEN = os.getenv("CF_AI_API_TOKEN", "").strip()
CF_AI_MODEL = os.getenv("CF_AI_MODEL", "@cf/meta/llama-3.1-70b-instruct").strip()

# ==========================================
# INCIDENTS & RECOVERY
# ==========================================
INCIDENT_COOLDOWN_SECONDS = int(os.getenv("INCIDENT_COOLDOWN_SECONDS", "300"))
RECOVERY_MAX_RESTARTS_PER_HOUR = int(os.getenv("RECOVERY_MAX_RESTARTS_PER_HOUR", "3"))
DAILY_REPORT_HOUR = int(os.getenv("DAILY_REPORT_HOUR", "9"))
DAILY_REPORT_ENABLED = os.getenv("DAILY_REPORT_ENABLED", "false").strip().lower() in ("true", "1", "yes")
TAILSCALE_INTERFACE = os.getenv("TAILSCALE_INTERFACE", "tailscale0").strip()

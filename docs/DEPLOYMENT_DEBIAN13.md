# Debian 13 (Trixie) Deployment & Operations Guide

## Target Hardware & OS
- Tested for Debian 13 (Trixie) with systemd and Docker (e.g., AMD A8-5500B / 14.84 GiB RAM).
- Lightweight Python agent (`aiohttp` + `aiogram` + `sqlite3` WAL) with minimal memory footprint.

## 1. Python Agent Installation
```bash
cd /home/server/Projects/server-logs-bot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Generate strong secrets (never reuse defaults):
```bash
openssl rand -hex 32   # Use for AGENT_SHARED_SECRET
openssl rand -hex 32   # Use for DASHBOARD_AUTH_TOKEN
```

Configure `.env`:
- Set `BOT_TOKEN`
- Set `ADMIN_USERNAME` and strong `ADMIN_PASSWORD`
- Set `ALLOWED_TELEGRAM_IDS` (comma-separated owner Telegram user IDs)
- Set `LOCAL_API_HOST=127.0.0.1` and `LOCAL_API_PORT=8787`
- Set `DASHBOARD_AUTH_TOKEN`
- Set `AI_PROVIDER` (`openai_compatible` or `cloudflare_workers_ai`) and corresponding API key

## 2. Systemd Service (Autostart & Recovery)
```bash
sudo chmod +x install_service.sh
sudo ./install_service.sh
systemctl status server-master-bot
journalctl -u server-master-bot -f
```
The unit uses `Restart=always` and `RestartSec=5` for automatic recovery after unexpected failures and handles `SIGTERM` gracefully.

## 3. SQLite Database Backup & Restore
Database file: `data/server_master.db` (schema migrations run automatically on startup).

Backup (safe online SQLite backup):
```bash
.venv/bin/python -c "from core.database import get_database; print(get_database().backup_to('backups/server_master_$(date +%F).db'))"
```

Restore:
```bash
sudo systemctl stop server-master-bot
.venv/bin/python -c "from core.database import get_database; get_database().restore_from('backups/server_master_YYYY-MM-DD.db')"
sudo systemctl start server-master-bot
```

## 4. Web Dashboard Build (on build host or server with Node.js 20+)
```bash
cd dashboard
npm ci
npm run build
```
Serve `dashboard/dist/` via Cloudflare Pages or Nginx bound to `127.0.0.1` behind Cloudflare Tunnel + Access.

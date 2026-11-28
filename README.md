# 👑 Server SysAdmin & DevOps Master Tool Telegram Bot (aiogram 3)

This bot is a professional **All-in-One Master Tool** for full management and monitoring of **Linux (Debian 13 Minimal / Ubuntu / CentOS)** servers, allowing you to perform any action as a root administrator.

---

## 🌟 Main Master Tool Capabilities

### 1. 💻 Root Terminal & Shell Management
- **Execute any command:** `/sh <command>` (e.g., `/sh docker ps`, `/sh apt update`, `/sh git status`).
- **Interactive Terminal Mode:** Directly enter the terminal session in the "💻 Terminal & Shell" section and send commands continuously via messages.
- **Smart CWD (Current Working Directory):** If you run `cd /var/www`, the bot remembers the working directory, and all subsequent commands are executed in that folder (`/sh pwd && ls`).
- **Automatic Result Formatting:** If the output exceeds 3800 characters, the bot will not error out; instead, it sends the result as a full `.txt` document.
- **Quick Commands:** Execute `df -h`, `free -m`, `uptime`, `whoami`, `docker ps`, `pm2 status`, `ss -tulpn` with one click using buttons.

### 2. 🚀 Project Hub (Project Manager)
Automatically identifies all independent programs running on the server:
- **PM2 Apps:** Node.js, Frontend, and Python processes (CPU, RAM, Status).
- **Docker Containers:** All active and stopped containers (Image, State).
- **Systemd Projects:** Custom application services in `/etc/systemd/system/`.
- **Active App Processes:** Python, Uvicorn, Gunicorn, Celery, Node, and Telegram bots.
- **Control Buttons:**
  - `[ 🔄 Restart ]` — Restart the project;
  - `[ ⏹ Stop ]` — Stop the project;
  - `[ ▶️ Start ]` — Start the project;
  - `[ 📜 Recent Logs ]` — View the last 30-40 log lines of the project;
  - `[ 💀 Kill PID ]` — Force-stop high-resource or hung processes.

### 3. 🟢 Debian 13 Minimal Autostart & Boot Alert
- **Boot Notification:** As soon as the server reboots or powers up (identified via `/proc/sys/kernel/random/boot_id`), the bot immediately alerts admins:
  - 🖥 Hostname and OS version (Debian 13 Trixie);
  - 🌐 Public and Local IP addresses;
  - ⏱ Uptime and kernel version;
  - 📊 Initial RAM and Disk status.
- **Level 1 Systemd Installation:** The `./install_service.sh` script installs a `systemd` service on Debian 13 minimal in one command, ensuring automatic startup (`Restart=always`).

### 4. 🌐 Network & Open Ports
- View all ports listening on the server (`ss -tulpn` / `netstat`) in a convenient table via `/ports` or the "🌐 Network & Ports" section:
  - Port number (e.g., 80, 443, 8000, 3000, 5432, 22);
  - Protocol (TCP / UDP);
  - The process (PID and Name) binding the port.

### 5. 📁 File Downloads & Cache Cleaning
- **Download Files:** `/getfile <path>` (e.g., `/getfile /var/log/nginx/error.log` or `/getfile /etc/hosts`).
- **View Log Files:** `/tail <path> [lines]` (e.g., `/tail /var/log/syslog 50`).
- **Cache & Disk Cleaning:** In the "📜 Logs & Cleaning" section:
  - `journalctl --vacuum-time=2d` (clean old system logs);
  - `apt-get clean` (clean package cache);
  - `docker system prune -f` (clean unused Docker resources);
  - Report on freed disk space.

### 6. 📊 Real-time Monitoring & Alerts
- CPU (usage and Load Average: 1m, 5m, 15m).
- RAM (Used / Total MB, percentage).
- Disk (Free space and usage GB / %).
- Uptime and Network traffic (RX / TX).
- Automatic security and system alerts:
  - SSH logins and failed attempts (Brute-force);
  - `sudo` administrator commands;
  - Resource exhaustion (CPU/RAM/Disk threshold) and OOM-Killer.

---

## 🛠 Installation & Startup

### 1. Install Packages
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure `.env`
Set your Telegram bot token and admin credentials in the `.env` file:
```env
BOT_TOKEN=1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin123
TIMEZONE=Asia/Tashkent
```

### 3. Autostart on Debian 13 Minimal (Recommended)
To ensure the bot starts automatically upon server boot and sends notifications:
```bash
sudo chmod +x install_service.sh
sudo ./install_service.sh
```
Check status:
```bash
systemctl status server-master-bot
```

### 4. Manual Startup
```bash
python3 main.py
```

---

## 🧪 Running Tests (Unit & E2E)
Check all 29 tests (terminal, projects, boot alert, network, files, keyboards):
```bash
.venv/bin/python -m unittest discover tests
```

---

## 📁 Updated Project Structure

```
Bots/
├── main.py                   # Main bot handlers and FSM routing
├── terminal_manager.py       # Root terminal commands, CWD tracking, output formatting
├── project_manager.py        # Backend, frontend, bots (PM2, Docker, Systemd) management
├── boot_notifier.py          # Detect server reboot (boot_id) and send instant alert
├── docker_manager.py         # Docker container management
├── network_manager.py        # Open ports (ss -tulpn) table
├── file_manager.py           # File download (/getfile) and system cache cleaning
├── server_monitor.py         # CPU, RAM, Disk, Uptime and log event analysis
├── background_tasks.py       # Continuous monitoring and event worker
├── auth_manager.py           # Admin authentication and sessions
├── keyboards.py              # Reply and all interactive Inline keyboards
├── install_service.sh        # Debian 13 minimal autostart installer
├── server-master-bot.service # Systemd unit configuration
├── tests/                    # Unit and integration tests
└── docs/                     # Documentation: Architecture, Debian 13, Cloudflare, Tailscale
```

---

## 🤖 AI Platform, Web Dashboard & Cloudflare Gateway (v2.0)

The project has been expanded into a full AI management platform:
- **AI Engine & Safe Tools (`core/ai_engine.py`, `core/tools.py`)**: Natural language management via `/ai <query>` or "🤖 AI Assistant" (OpenAI-compatible / Cloudflare Workers AI / local fallback).
- **Permission Engine (`core/permissions.py`)**: Level 1 (auto-read), Level 2 (TTL + parameter-bound owner approval), Level 3 (restricted dangerous actions).
- **Cloudflare Workers API (`workers/`)**: D1 + Durable Objects + HMAC-SHA256 + replay protection.
- **Web Dashboard (`dashboard/`)**: React + TypeScript + Vite + Tailwind CSS + TanStack Query + Recharts.
- **Documentation**:
  - [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
  - [docs/DEPLOYMENT_DEBIAN13.md](docs/DEPLOYMENT_DEBIAN13.md)
  - [docs/CLOUDFLARE_AND_TAILSCALE.md](docs/CLOUDFLARE_AND_TAILSCALE.md)

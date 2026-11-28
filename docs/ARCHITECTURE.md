# Server Master Tools — Architecture & Audit Report

## 1. Repository Audit Summary (Phase 1)

### Existing Modules Preserved & Reused
- `main.py` — aiogram 3 Telegram bot entry point, FSM states, command & callback handlers.
- `server_monitor.py` — `/proc` & `sysfs` metrics (CPU, load average, RAM/Swap, disks, hardware specs, temperatures, SMART, network I/O, systemd/process checks, journalctl & file log classification).
- `background_tasks.py` — periodic monitoring loop, resource/service alerts, log throttling, boot check.
- `boot_notifier.py` — `/proc/sys/kernel/random/boot_id` persistence & boot notification formatting.
- `docker_manager.py` — async Docker container inspection, logs, and lifecycle controls.
- `project_manager.py` — project discovery (`PROJECTS_DIR`, systemd, PM2, Docker, standalone processes).
- `network_manager.py` — listening socket inspection (`ss -tulpn` / `netstat`).
- `file_manager.py` — memory-safe `tail_file`, download preparation, cache cleanup.
- `terminal_manager.py` — interactive shell runner with per-user CWD tracking.
- `auth_manager.py` — admin session storage (`data/admins.json`).
- `keyboards.py` — Reply and Inline keyboards.

### Identified Gaps & Vulnerabilities (Addressed in Phases 2–9)
1. **Authentication & Authorization**: No Telegram user ID allowlist (`ALLOWED_TELEGRAM_IDS`), non-constant-time credential check, no login rate limiting, default weak fallback password.
2. **Unrestricted Shell & Path Traversal**: `terminal_manager` runs arbitrary shell commands as `root`; `file_manager` can read `.env` or `/etc/shadow`; `project_manager` and `docker_manager` lack strict target identifier validation and path containment.
3. **No Permission Engine**: No Level 1 (Automatic) / Level 2 (Approval-required with TTL & parameter hash binding) / Level 3 (Restricted) separation.
4. **No Persistence Layer**: No SQLite persistence for audit logs, approvals, execution jobs, incidents, metrics history, or AI conversations.
5. **No AI Engine or Remote Gateway**: No provider-independent LLM tool-calling engine, no outbound-only Cloudflare Workers API gateway, and no React Web Dashboard.
6. **No Incident Lifecycle / Recovery Engine**: Alerts lack incident deduplication, diagnostic collection, restart-loop protection, and controlled recovery workflows.

---

## 2. Target Platform Architecture

```
+-----------------------------+        HTTPS / WSS         +----------------------------------+
|   Owner (Telegram / Web)    | <------------------------> |     Cloudflare Edge Platform     |
+-----------------------------+                            | - Cloudflare Access / WAF        |
       |                |                                  | - Workers API (TypeScript)       |
       | Telegram Bot   | HTTPS (Cloudflare Access)        | - D1 (relational state & audit)  |
       | (aiogram 3)    |                                  | - Durable Objects (WS / locks)   |
       v                v                                  | - Workers AI (optional LLM)      |
+------------------------------------------------------------------+ <---+
|                     Server Master Agent (Python)                 |     | Outbound HTTPS
|  - Telegram Bot + Local Loopback HTTP API (127.0.0.1 only)       | ----+ Poll / Heartbeat /
|  - Outbound Cloudflare Worker Sync Client (HMAC + Nonce Replay)  |       Signed Telemetry
|  - AI Engine (OpenAI-compatible / Workers AI) + Safe Tool Registry
|  - Centralized Permission Engine (Level 1 / 2 / 3 + TTL Approvals)
|  - Security Auditor (SSH, UFW/nftables, Fail2ban, Docker, Ports) |
|  - Incident & Controlled Recovery Engine (anti-flap)             |
|  - SQLite Persistence (`data/server_master.db` + migrations)     |
|  - Existing Monitors & Managers (reused)                         |
+------------------------------------------------------------------+
       ^
       | Private Emergency Admin Access Only
+-----------------------------+
|   Tailscale Mesh Network    |
+-----------------------------+
```

### Design Principles
- **Zero Public Inbound Management Port**: The Python agent binds only to `127.0.0.1` (for local dashboard/Cloudflare Tunnel if used) and communicates outbound to Cloudflare Workers over HTTPS with HMAC-SHA256 request signing, timestamps, and nonce replay protection.
- **Controlled Autonomy**: AI tools are registered with explicit schemas and permission levels. Level 2 actions pause and emit an approval token bound to `(action, canonical_args_hash)` with configurable TTL. Level 3 actions are blocked from AI/automated execution.
- **Dual Remote Access**: Tailscale for private SSH/emergency admin; Cloudflare Tunnel + Access for the Web Dashboard and Workers API.

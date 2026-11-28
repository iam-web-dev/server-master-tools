from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, KeyboardButton, ReplyKeyboardMarkup, ReplyKeyboardRemove

# Main admin control panel (Reply Keyboard)
admin_main_keyboard = ReplyKeyboardMarkup(
    keyboard=[
        [KeyboardButton(text="📊 Server Stats"), KeyboardButton(text="⚡️ Top Processes")],
        [KeyboardButton(text="🚀 Projects & Sites"), KeyboardButton(text="💻 Terminal & Shell")],
        [KeyboardButton(text="⚙️ Services & Docker"), KeyboardButton(text="🌐 Network & Ports")],
        [KeyboardButton(text="📜 Logs & Cleaning"), KeyboardButton(text="🔔 System Health")],
        [KeyboardButton(text="🤖 AI Assistant"), KeyboardButton(text="🛡 Security & Incidents")],
        [KeyboardButton(text="🚪 Exit")],
    ],
    resize_keyboard=True,
    is_persistent=True,
)

# Login and cancel keyboards
login_keyboard = ReplyKeyboardMarkup(
    keyboard=[[KeyboardButton(text="🔑 System Login")]],
    resize_keyboard=True,
)

cancel_keyboard = ReplyKeyboardMarkup(
    keyboard=[[KeyboardButton(text="❌ Cancel")]],
    resize_keyboard=True,
)

remove_keyboard = ReplyKeyboardRemove()


# Inline keyboards (for dynamic updates)
def get_stats_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data="refresh_stats"),
                InlineKeyboardButton(text="🌡 Specs & Temp", callback_data="show_specs"),
            ],
            [
                InlineKeyboardButton(text="⚡️ Top Processes", callback_data="show_top"),
                InlineKeyboardButton(text="🚀 Projects", callback_data="menu_projects"),
            ],
            [
                InlineKeyboardButton(text="💻 Terminal", callback_data="menu_terminal"),
                InlineKeyboardButton(text="🌐 Ports", callback_data="menu_network"),
            ],
            [
                InlineKeyboardButton(text="📜 Important Logs", callback_data="log_filter_all"),
            ],
        ]
    )


def get_specs_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data="show_specs"),
                InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
            ]
        ]
    )


def get_services_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Re-check", callback_data="refresh_services"),
                InlineKeyboardButton(text="🐳 Docker Containers", callback_data="menu_docker"),
            ],
            [
                InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
            ],
        ]
    )


def get_top_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data="refresh_top"),
                InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
            ]
        ]
    )


def get_logs_inline_keyboard(active_cat: str = "all") -> InlineKeyboardMarkup:
    """Logs keyboard with filtering options by category."""
    mark = lambda cat, label: f"✅ {label}" if active_cat == cat else label

    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text=mark("all", "🔘 All"), callback_data="log_filter_all"),
                InlineKeyboardButton(text=mark("security", "🔐 Security"), callback_data="log_filter_security"),
            ],
            [
                InlineKeyboardButton(text=mark("system", "⚠️ System"), callback_data="log_filter_system"),
                InlineKeyboardButton(text=mark("error", "🔴 Errors"), callback_data="log_filter_error"),
            ],
            [
                InlineKeyboardButton(text=mark("service", "⚙️ Services"), callback_data="log_filter_service"),
                InlineKeyboardButton(text=mark("action", "📦 Actions"), callback_data="log_filter_action"),
            ],
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"log_filter_{active_cat}"),
                InlineKeyboardButton(text="🧹 System Cleanup", callback_data="menu_clean_cache"),
            ],
            [
                InlineKeyboardButton(text="🧪 Test Action", callback_data="menu_test_actions"),
                InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
            ],
        ]
    )


def get_test_actions_keyboard() -> InlineKeyboardMarkup:
    """Buttons for testing various server actions."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🚨 Test: Failed Login", callback_data="test_act_security"),
                InlineKeyboardButton(text="🔐 Test: SSH Access", callback_data="test_act_ssh_ok"),
            ],
            [
                InlineKeyboardButton(text="👤 Test: Sudo Command", callback_data="test_act_sudo"),
                InlineKeyboardButton(text="🟢 Test: Service Started", callback_data="test_act_service"),
            ],
            [
                InlineKeyboardButton(text="🔴 Test: App Error", callback_data="test_act_error"),
                InlineKeyboardButton(text="📦 Test: Deploy / Action", callback_data="test_act_action"),
            ],
            [
                InlineKeyboardButton(text="⬅️ Back to Logs", callback_data="log_filter_all"),
            ],
        ]
    )


def get_projects_inline_keyboard(projects: dict) -> InlineKeyboardMarkup:
    """Interactive buttons for all projects on the server (Projects folder, Systemd, PM2, Docker, Processes)."""
    buttons = []

    # 1. Main projects in the Projects folder (tg-manager, frontend, backend, etc.)
    for item in projects.get("apps", []):
        st = item.get("status", "").lower()
        status_icon = "🟢" if "active" in st or "running" in st else ("🔴" if "failed" in st else "⚪️")
        proj_type = item.get("type", "manage")
        buttons.append([
            InlineKeyboardButton(
                text=f"{status_icon} 🚀 {item['name']} ({item['type'].upper()})",
                callback_data=f"proj_menu:{proj_type}:{item['id']}",
            )
        ])

    # 2. PM2 applications
    for item in projects.get("pm2", [])[:4]:
        status_icon = "🟢" if item.get("status") == "online" else "🔴"
        buttons.append([
            InlineKeyboardButton(
                text=f"{status_icon} [PM2] {item['name'][:18]}",
                callback_data=f"proj_menu:pm2:{item['id']}",
            )
        ])

    # 3. Docker containers
    for item in projects.get("docker", [])[:4]:
        status_icon = "🟢" if "running" in item.get("status", "").lower() or "up" in item.get("status", "").lower() else "⚪️"
        buttons.append([
            InlineKeyboardButton(
                text=f"{status_icon} [Docker] {item['name'][:18]}",
                callback_data=f"proj_menu:docker:{item['id']}",
            )
        ])

    # 4. Custom systemd services
    for item in projects.get("systemd", [])[:4]:
        # If this service is already in the apps list, do not duplicate
        if any(app['name'] == item['name'] for app in projects.get("apps", [])):
            continue
        status_icon = "🟢" if item.get("status") == "active" else "🔴"
        buttons.append([
            InlineKeyboardButton(
                text=f"{status_icon} [Systemd] {item['name'][:18]}",
                callback_data=f"proj_menu:systemd:{item['id']}",
            )
        ])

    # 5. Standalone processes (backend, frontend, worker)
    for item in projects.get("processes", [])[:4]:
        buttons.append([
            InlineKeyboardButton(
                text=f"⚡️ {item['name'][:22]}",
                callback_data=f"proc_info:{item['id']}",
            )
        ])

    # Control buttons
    buttons.append([
        InlineKeyboardButton(text="🔄 Re-scan", callback_data="menu_projects"),
        InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
    ])

    return InlineKeyboardMarkup(inline_keyboard=buttons)


def get_project_action_keyboard(proj_type: str, proj_id: str) -> InlineKeyboardMarkup:
    """Start/Stop/Restart/Status/Logs actions for selected project."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Restart", callback_data=f"p_act:restart:{proj_type}:{proj_id}"),
                InlineKeyboardButton(text="⏹ Stop", callback_data=f"p_act:stop:{proj_type}:{proj_id}"),
                InlineKeyboardButton(text="▶️ Start", callback_data=f"p_act:start:{proj_type}:{proj_id}"),
            ],
            [
                InlineKeyboardButton(text="📊 Status", callback_data=f"p_act:status:{proj_type}:{proj_id}"),
                InlineKeyboardButton(text="📜 Recent Logs", callback_data=f"p_logs:{proj_type}:{proj_id}"),
            ],
            [
                InlineKeyboardButton(text="⬅️ Project List", callback_data="menu_projects"),
            ],
        ]
    )


def get_process_action_keyboard(pid: str) -> InlineKeyboardMarkup:
    """Kill button for standalone process."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="💀 Kill Process", callback_data=f"kill_pid:{pid}"),
                InlineKeyboardButton(text="⬅️ Back", callback_data="menu_projects"),
            ]
        ]
    )


def get_terminal_inline_keyboard() -> InlineKeyboardMarkup:
    """Quick convenient command buttons for Terminal."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="💾 df -h", callback_data="t_run:df -h"),
                InlineKeyboardButton(text="🧠 free -m", callback_data="t_run:free -m"),
                InlineKeyboardButton(text="⏱ uptime", callback_data="t_run:uptime"),
            ],
            [
                InlineKeyboardButton(text="🐳 docker ps", callback_data="t_run:docker ps"),
                InlineKeyboardButton(text="🚀 pm2 status", callback_data="t_run:pm2 status"),
                InlineKeyboardButton(text="🌐 ss -tulpn", callback_data="t_run:ss -tulpn"),
            ],
            [
                InlineKeyboardButton(text="👤 whoami & id", callback_data="t_run:whoami && id"),
                InlineKeyboardButton(text="📁 pwd & ls", callback_data="t_run:pwd && ls -la"),
            ],
            [
                InlineKeyboardButton(text="🔄 Reset Folder (~)", callback_data="t_reset_cwd"),
                InlineKeyboardButton(text="❌ Exit", callback_data="show_stats"),
            ],
        ]
    )


def get_network_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data="menu_network"),
                InlineKeyboardButton(text="📊 Server Stats", callback_data="show_stats"),
            ]
        ]
    )


def get_clean_confirm_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🧹 Confirm Cleanup", callback_data="confirm_clean_cache"),
                InlineKeyboardButton(text="❌ Cancel", callback_data="log_filter_all"),
            ]
        ]
    )


def get_approval_inline_keyboard(approval_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="✅ Approve", callback_data=f"app_yes:{approval_id}"),
                InlineKeyboardButton(text="❌ Reject", callback_data=f"app_no:{approval_id}"),
            ]
        ]
    )


def get_security_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Re-check", callback_data="refresh_security"),
                InlineKeyboardButton(text="🚨 Incidents", callback_data="show_incidents"),
            ],
            [
                InlineKeyboardButton(text="⏳ Pending Approvals", callback_data="show_approvals"),
                InlineKeyboardButton(text="📋 Daily Report", callback_data="show_daily_report"),
            ],
        ]
    )


def get_ai_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🏥 Server health", callback_data="ai_q:Check my server health"),
                InlineKeyboardButton(text="🐳 Docker RAM", callback_data="ai_q:Find containers consuming the most RAM"),
            ],
            [
                InlineKeyboardButton(text="🛡 Security audit", callback_data="ai_q:Check my server security"),
                InlineKeyboardButton(text="📋 Daily report", callback_data="ai_q:Generate a daily server report"),
            ],
        ]
    )

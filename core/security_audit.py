"""Defensive security posture auditor for Debian 13 + Docker + Tailscale + Cloudflare."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from typing import Any

import docker_manager
import network_manager
import server_monitor

logger = logging.getLogger(__name__)


def _check_ssh_config(sshd_config_path: str = "/etc/ssh/sshd_config") -> dict[str, Any]:
    findings: list[str] = []
    settings: dict[str, str] = {}
    if not os.path.exists(sshd_config_path):
        return {"present": False, "settings": {}, "findings": ["sshd_config not found"]}
    try:
        with open(sshd_config_path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    settings[parts[0].lower()] = parts[1].strip()
    except PermissionError:
        return {"present": True, "settings": {}, "findings": ["Permission denied reading sshd_config"]}
    except Exception as e:
        return {"present": True, "settings": {}, "findings": [str(e)]}

    if settings.get("permitrootlogin", "prohibit-password").lower() == "yes":
        findings.append("PermitRootLogin is 'yes' (recommend 'no' or 'prohibit-password')")
    if settings.get("passwordauthentication", "yes").lower() == "yes":
        findings.append("PasswordAuthentication is 'yes' (recommend 'no' with SSH keys + Tailscale)")
    if settings.get("pubkeyauthentication", "yes").lower() == "no":
        findings.append("PubkeyAuthentication is disabled")
    return {"present": True, "settings": settings, "findings": findings}


def _check_firewall_status() -> dict[str, Any]:
    ufw_bin = shutil.which("ufw")
    if ufw_bin:
        try:
            res = subprocess.run([ufw_bin, "status"], capture_output=True, text=True, timeout=3)
            out = (res.stdout or res.stderr).strip()
            active = "status: active" in out.lower()
            return {"tool": "ufw", "active": active, "summary": out[:600]}
        except Exception as e:
            return {"tool": "ufw", "active": False, "summary": str(e)}

    nft_bin = shutil.which("nft")
    if nft_bin:
        try:
            res = subprocess.run([nft_bin, "list", "ruleset"], capture_output=True, text=True, timeout=3)
            out = res.stdout.strip()
            return {"tool": "nftables", "active": bool(out), "summary": out[:600] or "Empty nftables ruleset"}
        except Exception as e:
            return {"tool": "nftables", "active": False, "summary": str(e)}

    return {"tool": "none", "active": False, "summary": "Neither ufw nor nftables detected"}


def _check_fail2ban_status() -> dict[str, Any]:
    f2b = shutil.which("fail2ban-client")
    if not f2b:
        return {"installed": False, "active": False, "jails": []}
    try:
        res = subprocess.run([f2b, "status"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            jails = []
            m = re.search(r"Jail list:\s*(.+)", res.stdout)
            if m:
                jails = [j.strip() for j in m.group(1).split(",") if j.strip()]
            return {"installed": True, "active": True, "jails": jails}
        return {"installed": True, "active": False, "jails": [], "error": res.stderr.strip()}
    except Exception as e:
        return {"installed": True, "active": False, "jails": [], "error": str(e)}


def _check_tailscale_and_tunnel() -> dict[str, Any]:
    ts_status = {"installed": shutil.which("tailscale") is not None, "running": False, "ip": ""}
    if ts_status["installed"]:
        try:
            res = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip():
                ts_status["running"] = True
                ts_status["ip"] = res.stdout.strip().splitlines()[0]
        except Exception:
            pass

    cf_installed = shutil.which("cloudflared") is not None
    cf_running = False
    if cf_installed:
        st = server_monitor.check_service_status("cloudflared")
        cf_running = st.get("status") == "active"

    return {
        "tailscale": ts_status,
        "cloudflared": {"installed": cf_installed, "running": cf_running},
    }


def run_security_audit() -> dict[str, Any]:
    """Run non-destructive defensive security posture audit across host, Docker, network, and remote access."""
    ssh = _check_ssh_config()
    firewall = _check_firewall_status()
    fail2ban = _check_fail2ban_status()
    remote_access = _check_tailscale_and_tunnel()
    ports = network_manager.get_listening_ports()
    containers = docker_manager.get_containers_summary_sync()

    public_ports = [
        p for p in ports
        if p.get("ip") in ("0.0.0.0", "*", "::", "[::]")
    ]
    docker_exposed = [
        {"name": c["name"], "ports": c["ports"]}
        for c in containers
        if c.get("is_running") and ("0.0.0.0:" in (c.get("ports") or "") or ":::" in (c.get("ports") or ""))
    ]

    # Recent failed SSH logins from journalctl or watched logs
    failed_ssh_count = 0
    recent_failed_samples: list[str] = []
    if shutil.which("journalctl"):
        try:
            res = subprocess.run(
                ["journalctl", "-u", "ssh", "-u", "sshd", "-n", "120", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    low = line.lower()
                    if "failed password" in low or "invalid user" in low or "authentication failure" in low:
                        failed_ssh_count += 1
                        if len(recent_failed_samples) < 5:
                            recent_failed_samples.append(line[:180])
        except Exception:
            pass

    warnings: list[str] = list(ssh.get("findings", []))
    if not firewall.get("active"):
        warnings.append("Local host firewall (UFW/nftables) is inactive or missing")
    if not fail2ban.get("active"):
        warnings.append("Fail2ban is not active")
    if failed_ssh_count >= 10:
        warnings.append(f"High number of recent failed SSH login attempts detected ({failed_ssh_count})")
    if docker_exposed:
        warnings.append(f"{len(docker_exposed)} Docker container(s) bind directly to 0.0.0.0 (Docker bypasses UFW)")
    for p in public_ports:
        if p["port"] in (22, 3306, 5432, 6379, 27017, 8787):
            warnings.append(f"Sensitive port {p['port']}/{p['proto']} ({p['proc']}) listening on {p['ip']}")

    score = max(0, 100 - (len(warnings) * 12))
    return {
        "score": score,
        "ssh": ssh,
        "firewall": firewall,
        "fail2ban": fail2ban,
        "remote_access": remote_access,
        "listening_ports_total": len(ports),
        "public_listening_ports": public_ports[:20],
        "docker_exposed_ports": docker_exposed,
        "failed_ssh_attempts_recent": failed_ssh_count,
        "failed_ssh_samples": recent_failed_samples,
        "warnings": warnings,
        "notes": [
            "Cloudflare Tunnel/Access/WAF should protect public-facing endpoints; local firewall rules alone cannot absorb volumetric DDoS.",
            "Tailscale should remain the private administrative plane for SSH and emergency recovery.",
        ],
    }

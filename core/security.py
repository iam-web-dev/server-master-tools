"""Security utilities: auth hardening, validation, secret redaction, HMAC signing, safe subprocess."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import shutil
import time
from typing import Iterable

logger = logging.getLogger(__name__)

# Valid identifiers for systemd units, docker containers, project names, package names
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_@.:-]{0,127}$")
PACKAGE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")

SENSITIVE_PATH_FRAGMENTS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/.ssh/id_",
    "/.env",
    "/admins.json",
    "server_master.db",
)

SENSITIVE_BASENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "shadow",
    "gshadow",
    "admins.json",
    "server_master.db",
}

SENSITIVE_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".kdbx")


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time to prevent timing attacks."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def validate_identifier(value: str, kind: str = "target") -> tuple[bool, str]:
    """Validate service/container/project identifiers against shell/flag injection and path traversal."""
    cleaned = (value or "").strip()
    if not cleaned:
        return False, f"Invalid {kind}: empty value"
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or cleaned.startswith("-"):
        return False, f"Invalid {kind}: disallowed path or flag characters"
    if not IDENTIFIER_PATTERN.match(cleaned):
        return False, f"Invalid {kind}: contains unsupported characters"
    return True, cleaned


def validate_package_name(value: str) -> tuple[bool, str]:
    cleaned = (value or "").strip()
    if not cleaned or not PACKAGE_PATTERN.match(cleaned):
        return False, "Invalid Debian package name"
    return True, cleaned


def is_sensitive_path(filepath: str) -> bool:
    """Check whether a file path targets credentials, private keys, or internal secrets."""
    raw = (filepath or "").strip()
    if not raw:
        return True
    real = os.path.realpath(os.path.abspath(raw)).lower()
    base = os.path.basename(real)
    if base in SENSITIVE_BASENAMES or base.startswith(".env."):
        return True
    if any(real.endswith(ext) for ext in SENSITIVE_EXTENSIONS):
        return True
    if any(frag in real for frag in SENSITIVE_PATH_FRAGMENTS):
        return True
    return False


def is_path_within(child: str, parent: str) -> bool:
    """Verify child path resolves inside parent directory (blocks symlink/.. traversal)."""
    parent_real = os.path.realpath(os.path.abspath(parent))
    child_real = os.path.realpath(os.path.abspath(child))
    return child_real == parent_real or child_real.startswith(parent_real + os.sep)


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Mask known secrets and common token patterns before logging or returning to UI/LLM."""
    if not text:
        return text
    masked = text
    secrets_to_mask = list(extra_secrets)
    try:
        import config
        for attr in (
            "BOT_TOKEN",
            "ADMIN_PASSWORD",
            "AI_API_KEY",
            "CF_AI_API_TOKEN",
            "AGENT_SHARED_SECRET",
            "DASHBOARD_AUTH_TOKEN",
        ):
            val = getattr(config, attr, "")
            if val and len(val) >= 6:
                secrets_to_mask.append(val)
    except Exception:
        pass

    for secret in secrets_to_mask:
        if secret and secret in masked:
            masked = masked.replace(secret, "[REDACTED]")

    # Mask generic bearer tokens / API keys
    masked = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}", r"\1[REDACTED]", masked)
    masked = re.sub(r"\b(sk-[A-Za-z0-9_\-]{12,})\b", "[REDACTED]", masked)
    masked = re.sub(r"\b(\d{8,12}:[A-Za-z0-9_-]{25,})\b", "[REDACTED_BOT_TOKEN]", masked)
    return masked


class LoginRateLimiter:
    """In-memory per-user brute-force protection for authentication attempts."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 300):
        self.max_attempts = max(1, max_attempts)
        self.lockout_seconds = max(10, lockout_seconds)
        self._attempts: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def is_locked(self, subject: str) -> tuple[bool, int]:
        now = time.time()
        until = self._locked_until.get(subject, 0.0)
        if until > now:
            return True, int(until - now)
        if subject in self._locked_until:
            del self._locked_until[subject]
        return False, 0

    def record_failure(self, subject: str) -> tuple[bool, int]:
        now = time.time()
        window_start = now - self.lockout_seconds
        recent = [ts for ts in self._attempts.get(subject, []) if ts >= window_start]
        recent.append(now)
        self._attempts[subject] = recent
        if len(recent) >= self.max_attempts:
            self._locked_until[subject] = now + self.lockout_seconds
            return True, self.lockout_seconds
        return False, max(0, self.max_attempts - len(recent))

    def record_success(self, subject: str) -> None:
        self._attempts.pop(subject, None)
        self._locked_until.pop(subject, None)


def sign_hmac_request(
    secret: str,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes = b"",
) -> str:
    """Compute HMAC-SHA256 signature for outbound/inbound agent-gateway requests."""
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def verify_hmac_request(
    secret: str,
    signature: str,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes = b"",
    max_skew_seconds: int = 180,
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 signature and timestamp freshness."""
    if not secret:
        return False, "Missing shared secret"
    if not signature or not timestamp or not nonce:
        return False, "Missing signature headers"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "Invalid timestamp"
    if abs(int(time.time()) - ts_int) > max_skew_seconds:
        return False, "Timestamp outside allowed skew window"

    expected = sign_hmac_request(secret, method, path, timestamp, nonce, body)
    if not hmac.compare_digest(expected, signature.strip().lower()):
        return False, "Invalid HMAC signature"
    return True, "ok"


async def run_safe_command(
    executable: str,
    args: list[str],
    timeout: float = 15.0,
    max_output_chars: int = 16000,
    cwd: str | None = None,
) -> tuple[int, str, str]:
    """
    Execute a command using fixed executable resolution and argument arrays (never shell=True).
    Enforces strict timeout and output length caps.
    """
    resolved = executable if os.path.isabs(executable) and os.path.exists(executable) else shutil.which(executable)
    if not resolved:
        return 127, "", f"Executable not found: {executable}"

    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "DEBIAN_FRONTEND": "noninteractive",
        "LANG": "C.UTF-8",
    }

    proc = await asyncio.create_subprocess_exec(
        resolved,
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL,
        cwd=cwd,
        env=env,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        return 124, "", f"Command timed out after {timeout}s"

    out = stdout_b.decode("utf-8", errors="replace")
    err = stderr_b.decode("utf-8", errors="replace")
    if len(out) > max_output_chars:
        out = out[:max_output_chars] + "\n... [output truncated]"
    if len(err) > max_output_chars:
        err = err[:max_output_chars] + "\n... [stderr truncated]"
    return int(proc.returncode or 0), redact_secrets(out), redact_secrets(err)

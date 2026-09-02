from __future__ import annotations

import time
from typing import Iterable

from werkzeug.security import check_password_hash, generate_password_hash


LOCKOUT_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_TIMEOUT_SECONDS = 30 * 60

PERMISSIONS: dict[str, set[str]] = {
    "Admin": {
        "admin",
        "security",
        "security_restore",
        "students",
        "tests",
        "imports",
        "reports",
        "marks",
        "exports",
        "lockdown",
        "live_takers",
        "ai_privacy",
    },
    "Teacher": {"tests", "imports", "reports", "marks", "exports", "lockdown", "live_takers"},
    "Student": {"student", "own_data", "ai_privacy"},
    "Viewer/Parent": {"viewer", "reports"},
}


def normalize_role(value: object) -> str:
    raw = str(value or "Student").strip().lower()
    if raw in ("admin", "administrator", "main admin", "student admin"):
        return "Admin"
    if raw in ("teacher", "faculty", "staff"):
        return "Teacher"
    if raw in ("viewer", "parent", "viewer/parent", "guardian"):
        return "Viewer/Parent"
    return "Student"


def role_has(role: str, permission: str) -> bool:
    role = normalize_role(role)
    return permission in PERMISSIONS.get(role, set()) or "admin" in PERMISSIONS.get(role, set())


def permission_matrix() -> list[dict]:
    labels = {
        "Admin": "Full control: security, users, tests, imports, reports, backups, restore, lockdown, exports.",
        "Teacher": "Tests, imports, marks, reports, live takers, exports, and lockdown review. No security restore.",
        "Student": "Own tests, own marks, own AI memory, own reminders, and own automation.",
        "Viewer/Parent": "Read-only reports and progress views only.",
    }
    return [
        {"role": role, "permissions": labels[role], "keys": sorted(keys)}
        for role, keys in PERMISSIONS.items()
    ]


def password_is_hash(value: object) -> bool:
    text = str(value or "")
    return text.startswith(("scrypt:", "pbkdf2:", "argon2:"))


def hash_password(password: str) -> str:
    return generate_password_hash(str(password or ""))


def check_password(stored: object, supplied: str) -> bool:
    stored_text = str(stored or "")
    supplied = str(supplied or "")
    if password_is_hash(stored_text):
        try:
            return check_password_hash(stored_text, supplied)
        except Exception:
            return False
    return supplied == stored_text


def password_strength(password: str) -> tuple[bool, str]:
    password = str(password or "")
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if not any(c.islower() for c in password):
        return False, "Password must include a lowercase letter."
    if not any(c.isupper() for c in password):
        return False, "Password must include an uppercase letter."
    if not any(c.isdigit() for c in password):
        return False, "Password must include a number."
    if not any(not c.isalnum() for c in password):
        return False, "Password must include a special character."
    return True, "Strong password."


def current_lockout(attempts: Iterable[dict], kind: str, identity: str, now: int | None = None) -> dict | None:
    now = int(now or time.time())
    key_kind = str(kind or "")
    key_identity = str(identity or "")
    failures = []
    for item in reversed(list(attempts)[-300:]):
        if str(item.get("kind", "")) != key_kind or str(item.get("identity", "")) != key_identity:
            continue
        item_time = int(item.get("time", 0) or 0)
        if item.get("success"):
            break
        if now - item_time <= LOCKOUT_SECONDS:
            failures.append(item)
        if len(failures) >= LOCKOUT_FAILURES:
            retry_at = item_time + LOCKOUT_SECONDS
            if retry_at > now:
                return {
                    "locked": True,
                    "until": retry_at,
                    "remaining_seconds": retry_at - now,
                    "failures": len(failures),
                }
            return None
    return None


def public_account_row(row: dict) -> dict:
    safe = dict(row)
    password = str(safe.get("Password", "") or "")
    safe["Password"] = password if not password_is_hash(password) else "Reset required"
    safe["ForcePasswordChange"] = str(safe.get("ForcePasswordChange", "") or "").lower() in ("1", "true", "yes", "on")
    safe["Role"] = normalize_role(safe.get("Role", "Student"))
    safe["Birthdate"] = str(safe.get("Birthdate", "") or "")
    return safe

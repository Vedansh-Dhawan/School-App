"""
mcq_web_app.py - Browser app for MCQ-School Program.

Run:
    python mcq_web_app.py

Then open:
    http://127.0.0.1:5000
"""

from __future__ import annotations

import csv
import hashlib
import json
import html
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, request, send_file, session
from werkzeug.utils import secure_filename

import runner_v14_extended as runner
from backend import MCQBackend
from secure_web_runtime import SecureVault, ensure_https_context, load_or_create_secret, secure_browser_url, sync_secure_runtime_file
from mcq_feature_runtime import (
    append_event,
    build_report,
    create_backup,
    encryption_status,
    export_plain_data_zip,
    import_previous_data,
    latest_backup,
    lockdown_summary,
    offline_package,
    read_json,
    restore_zip_bytes,
    role_matrix,
)
from mcq_security_runtime import (
    LOCKOUT_FAILURES,
    LOCKOUT_SECONDS,
    SESSION_TIMEOUT_SECONDS,
    check_password,
    current_lockout,
    hash_password,
    normalize_role,
    password_is_hash,
    password_strength,
    permission_matrix,
    public_account_row,
    role_has,
)


APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
VAULT = SecureVault(APP_DIR)
runner.APP_DIR = APP_DIR
runner.MARKS_CSV_FILE = str(VAULT.active_file("mcq_marks.csv"))
runner.STUDENTS_CSV_FILE = str(VAULT.active_file("mcq_students.csv"))
if "Role" not in runner.STUDENT_BASE_FIELDS:
    runner.STUDENT_BASE_FIELDS.append("Role")
if "Class" not in runner.STUDENT_BASE_FIELDS:
    runner.STUDENT_BASE_FIELDS.append("Class")
if "ForcePasswordChange" not in runner.STUDENT_BASE_FIELDS:
    runner.STUDENT_BASE_FIELDS.append("ForcePasswordChange")
_base_write_students_csv = runner._write_students_csv


def _write_students_csv_with_account_fields(rows: list[dict]) -> None:
    fixed_rows = []
    for row in rows:
        fixed = dict(row)
        if not str(fixed.get("Role", "")).strip():
            fixed["Role"] = "Student"
        fixed.setdefault("Class", "")
        fixed.setdefault("ForcePasswordChange", "")
        fixed_rows.append(fixed)
    _base_write_students_csv(fixed_rows)


runner._write_students_csv = _write_students_csv_with_account_fields


def save_students_now(rows: list[dict]) -> None:
    runner._write_students_csv(rows)
    VAULT.sync_all()
    sync_secure_runtime_file(Path(runner.STUDENTS_CSV_FILE), APP_DIR.parent / "Student AI App Code", "mcq_students.csv")


runner.ADMIN_CONFIG_FILE = str(VAULT.active_file("mcq_admin_config.json"))
runner.TEST_SETTINGS_FILE = str(VAULT.active_file("mcq_test_settings.json"))
runner.SESSION_DIR = str(VAULT.active_dir("mcq_sessions"))
TEST_CLASSES_FILE = VAULT.active_file("mcq_test_classes.json")
LOCKDOWN_EVENTS_FILE = VAULT.active_file("mcq_lockdown_events.json")
LOGIN_ATTEMPTS_FILE = VAULT.active_file("mcq_login_attempts.json")
AUDIT_LOG_FILE = VAULT.active_file("mcq_audit_log.json")
SECURITY_SETTINGS_FILE = VAULT.active_file("mcq_security_settings.json")
REPORTS_METADATA_FILE = VAULT.active_file("mcq_reports_metadata.json")
MYSQL_CONFIG_FILE = VAULT.active_file("mcq_mysql_config.json")
OFFLINE_SYNC_FILE = VAULT.active_file("mcq_offline_sync.json")
GOOGLE_FILE = VAULT.active_file("mcq_google_login.json")
CLOUD_TOOLS_DIR = APP_DIR / "cloud_tools"
CLOUD_LOG_DIR = APP_DIR / "cloud_tunnel_logs"
CLOUD_URL_FILE = APP_DIR / "school_cloud_url.txt"
CLOUDFLARED_URL = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
PINGGY_HOST = "free.pinggy.io"
PINGGY_SSH_USER = "qr"
PINGGY_KEY_FILE = CLOUD_TOOLS_DIR / "ssh_keys" / "pinggy_school_ed25519"
LOCALHOST_RUN_HOST = "localhost.run"
LOCALHOST_RUN_SSH_USER = "nokey"
CURRENT_RUN_HOST = os.environ.get("MCQ_HOST", "127.0.0.1")
CURRENT_RUN_PORT = int(os.environ.get("MCQ_PORT", "5000"))
CURRENT_RUN_SCHEME = os.environ.get("MCQ_SCHEME", "https")
CLOUD_TUNNEL_PROCESS = None
CLOUD_TUNNEL_URL = ""
CLOUD_TUNNEL_LOCK = threading.Lock()
CLOUD_TUNNEL_PROVIDER = ""
CLOUD_TUNNEL_API_PORT = None
UPLOAD_DIR = APP_DIR / "mcq_web_uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
GOOGLE_SCOPES = ["openid", "email", "profile"]

app = Flask(__name__)
app.secret_key = os.environ.get("MCQ_WEB_SECRET", load_or_create_secret(APP_DIR))
app.config.update(
    SESSION_COOKIE_NAME="mcq_school_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("MCQ_HTTPS", "0") == "1",
    SESSION_REFRESH_EACH_REQUEST=True,
    MAX_CONTENT_LENGTH=80 * 1024 * 1024,
)
AUTH_SESSION_DAYS = int(os.environ.get("MCQ_AUTH_DAYS", "30") or "30")
app.permanent_session_lifetime = timedelta(days=AUTH_SESSION_DAYS)
AUTH_SESSION_TIMEOUT_SECONDS = AUTH_SESSION_DAYS * 24 * 3600
PWA_NAME = "School Test App"
PWA_SHORT_NAME = "School Test"
PWA_THEME = "#2563eb"


@app.after_request
def add_security_headers(response):
    VAULT.sync_all()
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), payment=()")
    response.headers.setdefault("Cache-Control", "no-store")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.before_request
def enforce_session_security():
    now = int(time.time())
    last_seen = int(session.get("last_seen", now) or now)
    auth_active = bool(session.get("admin_ok") or session.get("student_id"))
    durable_session = auth_active or bool(session.get("mysql_connected")) or bool(session.permanent)
    timeout_seconds = AUTH_SESSION_TIMEOUT_SECONDS if durable_session else SESSION_TIMEOUT_SECONDS
    if durable_session:
        session.permanent = True
    if session and not auth_active and now - last_seen > timeout_seconds:
        if session.get("mysql_connected"):
            save_mysql_config({
                "host": session.get("mysql_host", "localhost"),
                "user": session.get("mysql_user", "root"),
                "database": session.get("mysql_database", "mcq_db"),
                "password": session.get("mysql_password", ""),
                "mode": session.get("mysql_mode", "local"),
                "updated": now,
            })
        session.clear()
        restore_mysql_session()
        if request.path.startswith("/api/") and request.path not in ("/api/status",):
            return fail("Session timed out. Please login again.", 401)
    elif not session.get("mysql_connected"):
        restore_mysql_session()
    session["last_seen"] = now


@app.get("/manifest.webmanifest")
def pwa_manifest():
    return jsonify(
        {
            "name": PWA_NAME,
            "short_name": PWA_SHORT_NAME,
            "description": "Android application for the School Test MCQ app.",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "orientation": "portrait-primary",
            "background_color": "#f5f7fb",
            "theme_color": PWA_THEME,
            "icons": [
                {"src": "/android-icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}
            ],
        }
    )


@app.get("/android-icon.svg")
def android_icon():
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect width="512" height="512" rx="96" fill="{PWA_THEME}"/>
<rect x="86" y="92" width="340" height="328" rx="42" fill="#ffffff"/>
<path d="M144 170h224M144 236h224M144 302h140" stroke="{PWA_THEME}" stroke-width="28" stroke-linecap="round"/>
<circle cx="350" cy="322" r="42" fill="#19c37d"/>
<path d="M332 322l14 14 30-38" fill="none" stroke="#ffffff" stroke-width="18" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""
    return Response(svg, mimetype="image/svg+xml")


@app.get("/sw.js")
def service_worker():
    js = """const CACHE='school-test-app-v1';
self.addEventListener('install',event=>{event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(['/','/manifest.webmanifest','/android-icon.svg'])));self.skipWaiting();});
self.addEventListener('activate',event=>{event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))));self.clients.claim();});
self.addEventListener('fetch',event=>{if(event.request.method!=='GET')return;event.respondWith(fetch(event.request).catch(()=>caches.match(event.request).then(r=>r||caches.match('/'))));});"""
    return Response(js, mimetype="application/javascript")


def ok(**payload):
    return jsonify({"ok": True, **payload})


def fail(message: str, status: int = 400, **payload):
    return jsonify({"ok": False, "error": message, **payload}), status


def db() -> MCQBackend:
    if not session.get("mysql_connected"):
        restore_mysql_session()
    password = session.get("mysql_password", "")
    return MCQBackend(
        host=session.get("mysql_host", "localhost"),
        user=session.get("mysql_user", "root"),
        password=password,
        database=session.get("mysql_database", "mcq_db"),
    )


def require_db():
    if not session.get("mysql_connected"):
        restore_mysql_session()
    if not session.get("mysql_connected"):
        return fail("Connect to MySQL first.", 401)
    return None


def saved_mysql_config() -> dict:
    data = read_json(MYSQL_CONFIG_FILE, {})
    return data if isinstance(data, dict) else {}


def save_mysql_config(config: dict) -> None:
    MYSQL_CONFIG_FILE.write_text(json.dumps(config, indent=2), encoding="utf-8")


def restore_mysql_session() -> bool:
    if session.get("mysql_connected"):
        return True
    cfg = saved_mysql_config()
    if not cfg:
        cfg = {"host": "localhost", "user": "root", "password": "", "database": "mcq_db", "mode": "local"}
    candidate = MCQBackend(
        host=cfg.get("host", "localhost"),
        user=cfg.get("user", "root"),
        password=cfg.get("password", ""),
        database=cfg.get("database", "mcq_db"),
    )
    if not candidate.test_connection():
        return False
    session["mysql_host"] = cfg.get("host", "localhost")
    session["mysql_user"] = cfg.get("user", "root")
    session["mysql_database"] = cfg.get("database", "mcq_db")
    session["mysql_password"] = cfg.get("password", "")
    session["mysql_mode"] = cfg.get("mode", "local")
    session["mysql_connected"] = True
    if not saved_mysql_config():
        save_mysql_config({**cfg, "updated": int(time.time())})
    return True


def require_admin():
    err = require_permission("admin")
    if err:
        return err
    if not session.get("admin_ok"):
        return fail("Admin login required.", 403)
    return None


def request_is_local() -> bool:
    return (request.remote_addr or "") in ("127.0.0.1", "::1", "localhost")


def require_local_or_admin():
    if request_is_local() or session.get("admin_ok"):
        return None
    return fail("Admin login required from remote devices.", 403)


def cloudflared_exe() -> Path:
    CLOUD_TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    exe = CLOUD_TOOLS_DIR / "cloudflared.exe"
    if exe.exists():
        return exe
    urllib.request.urlretrieve(CLOUDFLARED_URL, exe)
    return exe


def normalize_cloud_provider(provider: str = "") -> str:
    provider = (provider or "").strip().lower()
    if provider in ("cloudflare", "cloudflared", "cf"):
        return "cloudflare"
    if provider in ("pinggy", "pinggyssh"):
        return "pinggy"
    if provider in ("localhostrun", "localhost.run", "lhr", "localhost"):
        return "localhostrun"
    if provider in ("localtunnel", "local-tunnel", "lt", "loca.lt"):
        return "localtunnel"
    return "localtunnel"


def cloud_provider_label(provider: str = "") -> str:
    provider = normalize_cloud_provider(provider)
    if provider == "cloudflare":
        return "Cloudflare"
    if provider == "pinggy":
        return "Pinggy"
    if provider == "localhostrun":
        return "Localhost.run"
    return "LocalTunnel"


def ssh_exe() -> str:
    found = shutil.which("ssh")
    if found:
        return found
    candidate = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
    if candidate.exists():
        return str(candidate)
    raise RuntimeError("OpenSSH client was not found. Install Windows OpenSSH Client or choose Cloudflare backup.")


def ensure_pinggy_key() -> Path:
    PINGGY_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if PINGGY_KEY_FILE.exists():
        return PINGGY_KEY_FILE
    keygen = shutil.which("ssh-keygen")
    if not keygen:
        raise RuntimeError("ssh-keygen was not found. Install Windows OpenSSH Client or choose Cloudflare backup.")
    result = subprocess.run(
        [keygen, "-t", "ed25519", "-N", "", "-f", str(PINGGY_KEY_FILE)],
        capture_output=True,
        text=True,
        timeout=45,
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Could not create Pinggy SSH key.").strip())
    return PINGGY_KEY_FILE


def free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def cloud_process_running() -> bool:
    global CLOUD_TUNNEL_PROCESS
    return CLOUD_TUNNEL_PROCESS is not None and CLOUD_TUNNEL_PROCESS.poll() is None


def read_pinggy_url_from_api(seconds: int = 1) -> str:
    global CLOUD_TUNNEL_URL
    if not CLOUD_TUNNEL_API_PORT:
        return ""
    deadline = time.time() + seconds
    while time.time() <= deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{CLOUD_TUNNEL_API_PORT}/urls", timeout=2) as response:
                payload = json.loads(response.read().decode("utf-8", errors="ignore"))
            urls = payload.get("urls") if isinstance(payload, dict) else []
            if isinstance(urls, list) and urls:
                https = [url for url in urls if isinstance(url, str) and url.startswith("https://")]
                CLOUD_TUNNEL_URL = (https or urls)[0]
                CLOUD_URL_FILE.write_text(CLOUD_TUNNEL_URL, encoding="utf-8")
                return CLOUD_TUNNEL_URL
        except Exception:
            pass
        if seconds <= 1:
            break
        time.sleep(1)
    return ""


def read_cloud_url_from_logs(seconds: int = 1, files=None) -> str:
    global CLOUD_TUNNEL_URL
    if files is None:
        files = []
        for pattern_name in (
            "school_cloud*.out.log",
            "school_cloud*.err.log",
            "school_pinggy*.out.log",
            "school_pinggy*.err.log",
            "school_localhostrun*.out.log",
            "school_localhostrun*.err.log",
            "school_localtunnel*.out.log",
            "school_localtunnel*.err.log",
        ):
            files.extend(CLOUD_LOG_DIR.glob(pattern_name))
        files = sorted(files, key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    else:
        files = [Path(path) for path in files]
    pattern = re.compile(r"https://[a-zA-Z0-9.-]+(?:trycloudflare\.com|pinggy(?:-[a-z]+)?\.link|lhr\.life|loca\.lt)")
    deadline = time.time() + seconds
    while time.time() <= deadline:
        for path in files:
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            matches = pattern.findall(text)
            if matches:
                CLOUD_TUNNEL_URL = matches[-1]
                CLOUD_URL_FILE.write_text(CLOUD_TUNNEL_URL, encoding="utf-8")
                return CLOUD_TUNNEL_URL
        if seconds <= 1:
            break
        time.sleep(1)
    if CLOUD_URL_FILE.exists():
        CLOUD_TUNNEL_URL = CLOUD_URL_FILE.read_text(encoding="utf-8", errors="ignore").strip()
    return CLOUD_TUNNEL_URL


def stop_cloud_tunnel_locked() -> None:
    global CLOUD_TUNNEL_PROCESS, CLOUD_TUNNEL_URL, CLOUD_TUNNEL_PROVIDER, CLOUD_TUNNEL_API_PORT
    if cloud_process_running():
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(CLOUD_TUNNEL_PROCESS.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=0x08000000,
            )
        else:
            CLOUD_TUNNEL_PROCESS.terminate()
            time.sleep(1)
            if CLOUD_TUNNEL_PROCESS.poll() is None:
                CLOUD_TUNNEL_PROCESS.kill()
    CLOUD_TUNNEL_PROCESS = None
    CLOUD_TUNNEL_URL = ""
    CLOUD_TUNNEL_PROVIDER = ""
    CLOUD_TUNNEL_API_PORT = None
    try:
        CLOUD_URL_FILE.unlink()
    except FileNotFoundError:
        pass


def start_cloudflare_tunnel_locked() -> str:
    global CLOUD_TUNNEL_PROCESS, CLOUD_TUNNEL_URL, CLOUD_TUNNEL_PROVIDER, CLOUD_TUNNEL_API_PORT
    CLOUD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = f"{int(time.time())}_{os.getpid()}"
    out = CLOUD_LOG_DIR / f"school_cloud_{stamp}.out.log"
    err = CLOUD_LOG_DIR / f"school_cloud_{stamp}.err.log"
    try:
        CLOUD_URL_FILE.unlink()
    except FileNotFoundError:
        pass
    exe = cloudflared_exe()
    port = int(CURRENT_RUN_PORT or os.environ.get("MCQ_PORT", "5000"))
    scheme = CURRENT_RUN_SCHEME or "https"
    args = [str(exe), "tunnel", "--no-autoupdate", "--url", f"{scheme}://127.0.0.1:{port}"]
    if scheme == "https":
        args.append("--no-tls-verify")
    CLOUD_TUNNEL_URL = ""
    CLOUD_TUNNEL_PROVIDER = "cloudflare"
    CLOUD_TUNNEL_API_PORT = None
    CLOUD_TUNNEL_PROCESS = subprocess.Popen(
        args,
        stdout=out.open("w", encoding="utf-8"),
        stderr=err.open("w", encoding="utf-8"),
        cwd=str(APP_DIR),
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    return read_cloud_url_from_logs(60, files=[out, err])


def start_pinggy_tunnel_locked() -> str:
    global CLOUD_TUNNEL_PROCESS, CLOUD_TUNNEL_URL, CLOUD_TUNNEL_PROVIDER, CLOUD_TUNNEL_API_PORT
    CLOUD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = f"{int(time.time())}_{os.getpid()}"
    out = CLOUD_LOG_DIR / f"school_pinggy_{stamp}.out.log"
    err = CLOUD_LOG_DIR / f"school_pinggy_{stamp}.err.log"
    try:
        CLOUD_URL_FILE.unlink()
    except FileNotFoundError:
        pass
    api_port = free_local_port()
    port = int(CURRENT_RUN_PORT or os.environ.get("MCQ_PORT", "5000"))
    key = ensure_pinggy_key()
    args = [
        ssh_exe(),
        "-i", str(key),
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=NUL",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-p", "443",
        "-R", f"0:127.0.0.1:{port}",
        "-L", f"{api_port}:127.0.0.1:4300",
        f"{PINGGY_SSH_USER}@{PINGGY_HOST}",
    ]
    CLOUD_TUNNEL_URL = ""
    CLOUD_TUNNEL_PROVIDER = "pinggy"
    CLOUD_TUNNEL_API_PORT = api_port
    CLOUD_TUNNEL_PROCESS = subprocess.Popen(
        args,
        stdout=out.open("w", encoding="utf-8"),
        stderr=err.open("w", encoding="utf-8"),
        stdin=subprocess.DEVNULL,
        cwd=str(APP_DIR),
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    return read_pinggy_url_from_api(60) or read_cloud_url_from_logs(3, files=[out, err])


def start_localhostrun_tunnel_locked() -> str:
    global CLOUD_TUNNEL_PROCESS, CLOUD_TUNNEL_URL, CLOUD_TUNNEL_PROVIDER, CLOUD_TUNNEL_API_PORT
    CLOUD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = f"{int(time.time())}_{os.getpid()}"
    out = CLOUD_LOG_DIR / f"school_localhostrun_{stamp}.out.log"
    err = CLOUD_LOG_DIR / f"school_localhostrun_{stamp}.err.log"
    try:
        CLOUD_URL_FILE.unlink()
    except FileNotFoundError:
        pass
    port = int(CURRENT_RUN_PORT or os.environ.get("MCQ_PORT", "5000"))
    args = [
        ssh_exe(),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=NUL",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-R", f"80:127.0.0.1:{port}",
        f"{LOCALHOST_RUN_SSH_USER}@{LOCALHOST_RUN_HOST}",
    ]
    CLOUD_TUNNEL_URL = ""
    CLOUD_TUNNEL_PROVIDER = "localhostrun"
    CLOUD_TUNNEL_API_PORT = None
    CLOUD_TUNNEL_PROCESS = subprocess.Popen(
        args,
        stdout=out.open("w", encoding="utf-8"),
        stderr=err.open("w", encoding="utf-8"),
        stdin=subprocess.DEVNULL,
        cwd=str(APP_DIR),
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    return read_cloud_url_from_logs(60, files=[out, err])


def start_localtunnel_tunnel_locked() -> str:
    global CLOUD_TUNNEL_PROCESS, CLOUD_TUNNEL_URL, CLOUD_TUNNEL_PROVIDER, CLOUD_TUNNEL_API_PORT
    CLOUD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = f"{int(time.time())}_{os.getpid()}"
    out = CLOUD_LOG_DIR / f"school_localtunnel_{stamp}.out.log"
    err = CLOUD_LOG_DIR / f"school_localtunnel_{stamp}.err.log"
    try:
        CLOUD_URL_FILE.unlink()
    except FileNotFoundError:
        pass
    npx = shutil.which("npx") or shutil.which("npx.cmd")
    if not npx:
        raise RuntimeError("Node.js npx was not found. Install Node.js or choose Localhost.run/Pinggy backup.")
    port = int(CURRENT_RUN_PORT or os.environ.get("MCQ_PORT", "5000"))
    args = [npx, "--yes", "localtunnel", "--port", str(port)]
    CLOUD_TUNNEL_URL = ""
    CLOUD_TUNNEL_PROVIDER = "localtunnel"
    CLOUD_TUNNEL_API_PORT = None
    CLOUD_TUNNEL_PROCESS = subprocess.Popen(
        args,
        stdout=out.open("w", encoding="utf-8"),
        stderr=err.open("w", encoding="utf-8"),
        stdin=subprocess.DEVNULL,
        cwd=str(APP_DIR),
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    return read_cloud_url_from_logs(90, files=[out, err])


def start_school_cloud_tunnel(provider: str = "localtunnel") -> str:
    global CLOUD_TUNNEL_PROVIDER
    provider = normalize_cloud_provider(provider)
    with CLOUD_TUNNEL_LOCK:
        if cloud_process_running():
            if normalize_cloud_provider(CLOUD_TUNNEL_PROVIDER) == provider:
                return read_pinggy_url_from_api(2) if provider == "pinggy" else read_cloud_url_from_logs(2)
            stop_cloud_tunnel_locked()
        if provider == "cloudflare":
            return start_cloudflare_tunnel_locked()
        if provider == "pinggy":
            return start_pinggy_tunnel_locked()
        if provider == "localhostrun":
            return start_localhostrun_tunnel_locked()
        return start_localtunnel_tunnel_locked()


@app.get("/api/cloud/status")
def cloud_status():
    running = cloud_process_running()
    provider = normalize_cloud_provider(CLOUD_TUNNEL_PROVIDER)
    url = ""
    if running:
        url = read_pinggy_url_from_api(1) if provider == "pinggy" else read_cloud_url_from_logs(1)
    return ok(
        running=running,
        url=url,
        provider=provider,
        provider_label=cloud_provider_label(provider),
        providers=[
            {"id": "localtunnel", "label": "LocalTunnel"},
            {"id": "localhostrun", "label": "Localhost.run backup"},
            {"id": "pinggy", "label": "Pinggy SSH backup"},
            {"id": "cloudflare", "label": "Cloudflare backup"},
        ],
        port=CURRENT_RUN_PORT,
        host=CURRENT_RUN_HOST,
        scheme=CURRENT_RUN_SCHEME,
        log_dir=str(CLOUD_LOG_DIR),
    )


@app.post("/api/cloud/start")
def cloud_start():
    err = require_local_or_admin()
    if err:
        return err
    payload = request.get_json(silent=True) or {}
    provider = normalize_cloud_provider(payload.get("provider") or request.args.get("provider") or "localtunnel")
    try:
        url = start_school_cloud_tunnel(provider)
        if not url:
            return ok(message=f"{cloud_provider_label(provider)} tunnel started. Refresh Cloud Host in a few seconds if the URL is not visible yet.", running=True, url="", provider=provider)
        return ok(message=f"School Test cloud host started with {cloud_provider_label(provider)}.", url=url, running=True, provider=provider)
    except Exception as exc:
        return fail(f"Cloud host failed: {exc}", 500)


@app.post("/api/cloud/stop")
def cloud_stop():
    err = require_local_or_admin()
    if err:
        return err
    with CLOUD_TUNNEL_LOCK:
        stop_cloud_tunnel_locked()
    return ok(message="School Test cloud host stopped.", running=False, url="")


def require_account_manager():
    db_error = require_db()
    if db_error:
        return db_error
    if session.get("admin_ok") and session.get("role") == "Admin":
        return None
    return fail("Main admin login required to add or delete account records.", 403)


def require_student():
    db_error = require_db()
    if db_error:
        return db_error
    if not session.get("student_id"):
        return fail("Student login required.", 403)
    if session.get("force_password_change") and request.path not in ("/api/account/change-password", "/api/student/password", "/api/logout"):
        return fail("Password change required before continuing.", 403)
    return None


def account_role(row: dict | None) -> str:
    return normalize_role((row or {}).get("Role", "Student"))


def json_body() -> dict:
    return request.get_json(silent=True) or {}


def google_store() -> dict:
    data = read_json(GOOGLE_FILE, {})
    if not isinstance(data, dict):
        data = {}
    data.setdefault("accounts", {})
    return data


def save_google_store(data: dict) -> None:
    if not isinstance(data, dict):
        data = {}
    data.setdefault("accounts", {})
    GOOGLE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    VAULT.sync_all()


def normalize_google_client_config(raw) -> dict:
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            return {}
        raw = json.loads(raw)
    if not isinstance(raw, dict):
        return {}
    block = raw.get("web") or raw.get("installed") or raw
    client_id = str(block.get("client_id", "")).strip()
    client_secret = str(block.get("client_secret", "")).strip()
    if not client_id or not client_secret:
        return {}
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uris": block.get("redirect_uris", []),
    }


def google_client_config() -> dict:
    env_json = os.environ.get("MCQ_GOOGLE_OAUTH_CLIENT_JSON", "").strip()
    if env_json:
        try:
            cfg = normalize_google_client_config(env_json)
            if cfg:
                return cfg
        except Exception:
            pass
    env_path = os.environ.get("MCQ_GOOGLE_OAUTH_CLIENT_FILE", "").strip()
    if env_path:
        try:
            cfg = normalize_google_client_config(Path(env_path).read_text(encoding="utf-8"))
            if cfg:
                return cfg
        except Exception:
            pass
    return google_store().get("client", {})


def google_identity() -> str:
    if session.get("admin_ok"):
        return f"admin:{session.get('role', 'Admin')}"
    if session.get("student_id"):
        return f"student:{session.get('student_id')}"
    return ""


def google_signed_in_error():
    if google_identity():
        return None
    return fail("Sign in as admin or student first.", 403)


def google_redirect_uri() -> str:
    return request.host_url.rstrip("/") + "/api/google/callback"


def google_token_for(identity: str) -> dict:
    return google_store().get("accounts", {}).get(str(identity), {})


def save_google_token(identity: str, token: dict) -> None:
    data = google_store()
    accounts = data.setdefault("accounts", {})
    existing = accounts.get(str(identity), {})
    accounts[str(identity)] = {**existing, **token, "updated": int(time.time())}
    save_google_store(data)


def valid_google_email(value: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", str(value or "").strip()))


def google_form_post(url: str, payload: dict) -> dict:
    data = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def google_json_request(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def google_auth_url_for_current_user() -> str:
    cfg = google_client_config()
    if not cfg:
        raise ValueError("Add Google OAuth client JSON first.")
    identity = google_identity()
    if not identity:
        raise ValueError("Sign in as admin or student first.")
    oauth_state = secrets.token_urlsafe(24)
    session["google_oauth_state"] = oauth_state
    session["google_oauth_identity"] = identity
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": google_redirect_uri(),
        "response_type": "code",
        "scope": " ".join(GOOGLE_SCOPES),
        "access_type": "offline",
        "include_granted_scopes": "true",
        "prompt": "consent",
        "state": oauth_state,
    }
    token = google_token_for(identity)
    if token.get("email"):
        params["login_hint"] = token.get("email")
    return GOOGLE_AUTH_URL + "?" + urllib.parse.urlencode(params)


@app.get("/api/google/status")
def google_status():
    err = google_signed_in_error()
    if err:
        return err
    identity = google_identity()
    cfg = google_client_config()
    token = google_token_for(identity)
    return ok(
        configured=bool(cfg.get("client_id") and cfg.get("client_secret")),
        connected=bool(token.get("refresh_token") or token.get("access_token")),
        email=token.get("email", ""),
        name=token.get("name", ""),
        simple_login=bool(token.get("simple_login")),
        redirect_uri=google_redirect_uri(),
        scopes=GOOGLE_SCOPES,
        identity=identity,
    )


@app.post("/api/google/simple-login")
def google_simple_login():
    err = google_signed_in_error()
    if err:
        return err
    body = json_body()
    email = str(body.get("email") or body.get("gmail") or "").strip().lower()
    if not valid_google_email(email):
        return fail("Enter a valid Google email address.")
    save_google_token(google_identity(), {"email": email, "simple_login": True, "password_saved": False})
    return ok(
        message="Google email saved. Gmail passwords are not stored; use Connect Google Account for secure sign-in.",
        email=email,
        password_saved=False,
    )


@app.post("/api/google/config")
def google_config_save():
    if not session.get("admin_ok"):
        return fail("Admin login required to save Google OAuth setup.", 403)
    body = json_body()
    raw = body.get("client_json") or body.get("client") or body
    try:
        cfg = normalize_google_client_config(raw)
    except Exception as exc:
        return fail(f"Google OAuth JSON could not be read: {exc}")
    if not cfg:
        return fail("Paste a valid Google OAuth client JSON with client_id and client_secret.")
    data = google_store()
    data["client"] = cfg
    save_google_store(data)
    return ok(message="Google OAuth client saved.", redirect_uri=google_redirect_uri())


@app.post("/api/google/login")
def google_login():
    err = google_signed_in_error()
    if err:
        return err
    try:
        auth_url = google_auth_url_for_current_user()
    except ValueError as exc:
        return fail(str(exc))
    return ok(auth_url=auth_url, redirect_uri=google_redirect_uri())


@app.get("/api/google/login-page")
def google_login_page():
    if not google_identity():
        return Response(
            """<!doctype html><meta charset="utf-8"><title>Google login</title>
            <body style="font-family:Segoe UI,Arial,sans-serif;background:#101418;color:#f3f7fb;padding:28px;line-height:1.5">
            <h2>School app login required</h2>
            <p>Log in to the School app as admin or student, then open Google Login again.</p>
            </body>""",
            mimetype="text/html",
            status=403,
        )
    try:
        auth_url = google_auth_url_for_current_user()
    except ValueError:
        redirect_uri = html.escape(google_redirect_uri())
        return Response(
            f"""<!doctype html><meta charset="utf-8"><title>Google setup needed</title>
            <body style="font-family:Segoe UI,Arial,sans-serif;background:#101418;color:#f3f7fb;padding:28px;line-height:1.5;max-width:920px">
            <h2>Google login setup</h2>
            <section style="border:1px solid #2b3a46;border-radius:14px;padding:18px;margin:16px 0;background:#151b21">
              <h3>Simple Gmail ID</h3>
              <p>Save your Gmail ID in the School app Google Login panel. The app never asks for or stores your Gmail password.</p>
            </section>
            <section style="border:1px solid #2b3a46;border-radius:14px;padding:18px;margin:16px 0;background:#151b21">
              <h3>Secure Google sign-in</h3>
              <ol>
                <li>Open Google Cloud Console and create/select a project.</li>
                <li>Create an OAuth Client ID and choose Web application.</li>
                <li>Add this redirect URI:</li>
              </ol>
              <code style="display:block;max-width:820px;padding:12px;border:1px solid #4ea3ff;border-radius:10px;background:#0b0f14;color:#dff2ff;white-space:normal">{redirect_uri}</code>
              <ol start="4">
                <li>Download or copy the OAuth client JSON.</li>
                <li>Paste it in School App &gt; Google Login &gt; Advanced OAuth setup.</li>
                <li>Press Save Google Setup, then Connect Google Account.</li>
              </ol>
            </section>
            </body>""",
            mimetype="text/html",
        )
    return redirect(auth_url)


@app.get("/api/google/callback")
def google_callback():
    if request.args.get("error"):
        return Response(f"<h2>Google login failed</h2><p>{html.escape(request.args.get('error', 'Unknown error'))}</p>", mimetype="text/html")
    if request.args.get("state") != session.get("google_oauth_state"):
        return Response("<h2>Google login failed</h2><p>The login state did not match. Open the School app and try Connect Google again.</p>", mimetype="text/html", status=400)
    identity = str(session.get("google_oauth_identity") or google_identity())
    if not identity:
        return Response("<h2>Google login failed</h2><p>App login expired. Log in to the School app first.</p>", mimetype="text/html", status=403)
    cfg = google_client_config()
    code = request.args.get("code", "")
    try:
        token = google_form_post(
            GOOGLE_TOKEN_URL,
            {
                "code": code,
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "redirect_uri": google_redirect_uri(),
                "grant_type": "authorization_code",
            },
        )
        if token.get("expires_in"):
            token["expires_at"] = int(time.time()) + int(token.get("expires_in", 3600))
        access = token.get("access_token", "")
        if access:
            try:
                profile = google_json_request(GOOGLE_USERINFO_URL, access)
                token["email"] = profile.get("email", "")
                token["name"] = profile.get("name", "")
                token["picture"] = profile.get("picture", "")
            except Exception:
                pass
        save_google_token(identity, token)
    except Exception as exc:
        return Response(f"<h2>Google login failed</h2><p>{html.escape(str(exc))}</p>", mimetype="text/html", status=400)
    return Response(
        """<!doctype html><meta charset="utf-8"><title>Google connected</title>
<body style="font-family:Segoe UI,Arial,sans-serif;background:#101418;color:#f3f7fb;padding:28px">
<h2>Google account connected</h2>
<p>You can close this tab and return to the School app.</p>
<script>try{if(window.opener){window.opener.postMessage({type:'mcq-school-google-connected'},location.origin)}}catch(e){}</script>
</body>""",
        mimetype="text/html",
    )


@app.post("/api/google/disconnect")
def google_disconnect():
    err = google_signed_in_error()
    if err:
        return err
    data = google_store()
    data.setdefault("accounts", {}).pop(google_identity(), None)
    save_google_store(data)
    return ok(message="Google account disconnected.")


def read_uploaded_file(field: str) -> Path | None:
    uploaded = request.files.get(field)
    if not uploaded or not uploaded.filename:
        return None
    name = secure_filename(uploaded.filename) or f"upload_{int(time.time())}"
    path = UPLOAD_DIR / name
    uploaded.save(path)
    return path


def load_lockdown_events() -> list[dict]:
    if not LOCKDOWN_EVENTS_FILE.exists():
        return []
    try:
        data = json.loads(LOCKDOWN_EVENTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_lockdown_events(events: list[dict]) -> None:
    LOCKDOWN_EVENTS_FILE.write_text(json.dumps(events[-1000:], indent=2), encoding="utf-8")


def client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or ""


def log_login_attempt(kind: str, identity: str, success: bool, reason: str = "") -> None:
    append_event(
        LOGIN_ATTEMPTS_FILE,
        {
            "kind": kind,
            "identity": str(identity or ""),
            "success": bool(success),
            "status": "Allowed" if success else "Blocked",
            "reason": reason or ("Login successful" if success else "Login failed"),
            "ip": client_ip(),
            "user_agent": request.headers.get("User-Agent", "")[:160],
        },
    )


def login_attempt_summary(attempts: list[dict]) -> list[dict]:
    grouped: dict[str, dict] = {}
    for item in attempts:
        key = f"{item.get('kind', '')}:{item.get('identity', '')}"
        row = grouped.setdefault(
            key,
            {
                "kind": item.get("kind", ""),
                "identity": item.get("identity", ""),
                "total": 0,
                "failed": 0,
                "last_status": "",
                "last_reason": "",
                "last_time": 0,
            },
        )
        row["total"] += 1
        if not item.get("success"):
            row["failed"] += 1
        row["last_status"] = item.get("status", "Allowed" if item.get("success") else "Blocked")
        row["last_reason"] = item.get("reason", "")
        row["last_time"] = item.get("time", 0)
    return sorted(grouped.values(), key=lambda x: x.get("last_time", 0), reverse=True)


def db_security_status() -> dict:
    host = str(session.get("mysql_host", ""))
    connected = bool(session.get("mysql_connected"))
    local = host in ("", "localhost", "127.0.0.1")
    return {
        "connected": connected,
        "host": host or "not connected",
        "mode": session.get("mysql_mode", "local"),
        "local_connection": local,
        "password_stored_in_session": bool(session.get("mysql_password")),
        "risk": "low" if connected and local else ("medium" if connected else "not connected"),
    }


def request_value(name: str, default: str = "") -> str:
    if request.is_json:
        return str(json_body().get(name, default))
    return str(request.form.get(name, default))


def truthy_request(name: str, default: bool = True) -> bool:
    raw = request_value(name, "yes" if default else "no").strip().lower()
    return raw not in ("0", "false", "n", "no", "off")


def class_label(value: object) -> str:
    return str(value or "").strip()


def valid_birthdate(value: object) -> tuple[str, str | None]:
    """Normalize a birthday and reject impossible, future, or implausibly old dates."""
    birthdate = runner.normalize_birthdate(value)
    if not birthdate:
        return "", None
    try:
        parsed = datetime.strptime(birthdate, "%d-%m-%Y").date()
    except ValueError:
        return "", "Choose a valid birthdate from the calendar."
    today = datetime.now().date()
    if parsed > today:
        return "", "Birthdate cannot be in the future."
    if parsed.year < 1900:
        return "", "Birthdate must be on or after 01-01-1900."
    return parsed.strftime("%d-%m-%Y"), None


def class_key(value: object) -> str:
    text = class_label(value).lower()
    text = re.sub(r"\b(\d+)(st|nd|rd|th)\b", r"\1", text)
    for word in ("standard", "grade", "class", "std"):
        text = text.replace(word, "")
    return re.sub(r"[^a-z0-9]+", "", text)


def load_test_classes() -> dict[str, str]:
    if not TEST_CLASSES_FILE.exists():
        return {}
    try:
        data = json.loads(TEST_CLASSES_FILE.read_text(encoding="utf-8"))
        return {str(k): class_label(v) for k, v in data.items() if class_label(v)} if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_test_classes(data: dict[str, str]) -> None:
    TEST_CLASSES_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def get_test_class(test_id) -> str:
    return load_test_classes().get(str(test_id), "")


def set_test_class(test_id, value: object) -> None:
    data = load_test_classes()
    label = class_label(value)
    if label:
        data[str(test_id)] = label
    else:
        data.pop(str(test_id), None)
    save_test_classes(data)


def current_student_class() -> str:
    if not session.get("student_id"):
        return ""
    row = runner._find_student(str(session.get("student_id")))
    return class_label((row or {}).get("Class"))


def can_current_user_access_test(test_id) -> bool:
    test_class = get_test_class(test_id)
    if not test_class:
        return True
    if session.get("role") in ("Admin", "Teacher"):
        return True
    return bool(session.get("student_id")) and class_key(current_student_class()) == class_key(test_class)


def visible_test_rows(rows: list[dict]) -> list[dict]:
    if session.get("role") in ("Admin", "Teacher"):
        return rows
    if not session.get("student_id"):
        return rows
    return [row for row in rows if can_current_user_access_test(row.get("test_id"))]


def apply_import_options(result: runner.ImportResult) -> runner.ImportResult:
    test_name = request_value("test_name", "").strip()
    test_id_str = request_value("test_id_str", "").strip()
    test_password = request_value("test_password", "")
    answers_text = request_value("answers", "").strip()

    if test_name:
        result.test_name = test_name
    if test_id_str:
        result.test_id_str = test_id_str
    if test_password:
        result.password_hash = hashlib.sha256(test_password.encode()).hexdigest()
    if answers_text:
        result.answers = runner._apply_answers_to_questions(
            result.questions,
            runner._answers_from_text(answers_text),
        )
    runner.infer_numerical_question_types(result.questions)
    result.marking = runner._normalize_marking({
        "correct": request_value("correct", result.marking.get("correct", 4.0)),
        "incorrect": request_value("incorrect", result.marking.get("incorrect", -1.0)),
        "skipped": request_value("skipped", result.marking.get("skipped", 0.0)),
    })
    return result


def answers_from_file(path: Path, kind: str) -> list[dict]:
    kind = (kind or path.suffix.lstrip(".") or "written").lower()
    if kind == "pdf":
        if not runner._PDF_IMPORT_AVAILABLE:
            raise ValueError("PDF answer key needs PyMuPDF or pdfplumber installed.")
        pages = []
        if runner._FITZ_AVAILABLE:
            try:
                pages = runner._extract_text_fitz(str(path))
            except Exception:
                pages = []
        if not pages and runner._PLUMBER_AVAILABLE:
            pages = runner._extract_text_plumber(str(path))
        return runner._answers_from_text("\n".join(pages))
    if kind == "json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            if isinstance(data.get("answers"), dict):
                return [{"question_number": k, "correct_option": v} for k, v in data["answers"].items()]
            if isinstance(data.get("answers"), list):
                return data["answers"]
            if isinstance(data.get("questions"), list):
                return [{
                    "question_id": q.get("question_id") or q.get("q_num"),
                    "question_number": q.get("question_number") or q.get("q_num"),
                    "correct_option": q.get("correct_option"),
                } for q in data["questions"] if q.get("correct_option") is not None]
        return data if isinstance(data, list) else []
    if kind == "csv":
        rows = []
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            for i, row in enumerate(csv.DictReader(f), start=1):
                q_num = row.get("question_number") or row.get("q_num") or row.get("question_id") or row.get("Question") or row.get("Q") or i
                opt = row.get("correct_option") or row.get("answer") or row.get("Answer") or row.get("correct") or row.get("Correct")
                if opt:
                    rows.append({"question_number": q_num, "correct_option": opt})
        return rows
    return runner._answers_from_text(path.read_text(encoding="utf-8", errors="ignore"))


def answers_from_uploaded_key(prefix: str = "") -> list[dict]:
    key_type = request_value(f"{prefix}answer_key_type", request_value("answer_key_type", "written")).strip().lower()
    written = request_value(f"{prefix}answers", request_value("answers", "")).strip()
    uploaded = read_uploaded_file(f"{prefix}answer_key_file")
    if uploaded:
        return answers_from_file(uploaded, key_type)
    if written:
        return runner._answers_from_text(written)
    return []


def questions_from_csv(path: Path) -> tuple[list[dict], list[dict]]:
    rows = []
    inline_answers = []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, start=1):
            text = (row.get("question_text") or row.get("question")
                    or row.get("Question") or row.get("text") or "").strip()
            if not text:
                continue
            option_lines = []
            for n in ("1", "2", "3", "4"):
                opt = row.get(f"option_{n}") or row.get(f"Option {n}") or row.get(f"option{n}") or row.get(n)
                if opt:
                    option_lines.append(f"{n}) {str(opt).strip()}")
            q_num = runner._question_number_from_value(row.get("original_q_number") or row.get("q_num") or row.get("question_id"), i)
            answer = row.get("correct_option") or row.get("answer")
            question_type = (row.get("question_type") or row.get("type") or "mcq").strip().lower()
            tolerance = row.get("numeric_tolerance") or row.get("tolerance") or 0
            rows.append({
                "question_id": row.get("question_id") or f"Q{q_num:04d}",
                "question_text": text if not option_lines else text + "\n" + "\n".join(option_lines),
                "page_number": int(row.get("page_number") or row.get("page") or 0),
                "original_q_number": q_num,
                "correct_option": answer,
                "question_type": question_type,
                "numeric_tolerance": float(tolerance or 0),
            })
            if answer:
                inline_answers.append({"question_number": q_num, "correct_option": answer})
    return rows, inline_answers


def import_result_from_question_file(path: Path, kind: str, name: str = "") -> runner.ImportResult:
    kind = (kind or path.suffix.lstrip(".") or "pdf").lower()
    if kind == "json":
        return runner.ImportResult(json.loads(path.read_text(encoding="utf-8")))
    if kind == "csv":
        questions, answers = questions_from_csv(path)
        return runner.ImportResult({"questions": questions, "answers": answers, "test_name": name or path.stem.replace("_", " ").title()})
    if kind == "pdf":
        if not runner._PDF_IMPORT_AVAILABLE:
            raise ValueError("PDF import needs PyMuPDF or pdfplumber installed.")
        pages = []
        engine = ""
        if runner._FITZ_AVAILABLE:
            try:
                pages = runner._extract_text_fitz(str(path))
                engine = "PyMuPDF"
            except Exception:
                pages = []
        if not pages and runner._PLUMBER_AVAILABLE:
            pages = runner._extract_text_plumber(str(path))
            engine = "pdfplumber"
        questions = runner._parse_questions_from_pages(pages)
        image_folder = ""
        if runner._FITZ_AVAILABLE and request_value("save_images", "yes") != "no":
            base_slug = runner._slugify(name or path.stem)
            image_folder = os.path.join(runner.IMAGES_ROOT, base_slug)
            runner._save_page_images_fitz(str(path), image_folder)
        return runner.ImportResult({"questions": questions, "test_name": name or path.stem.replace("_", " ").title(), "image_folder": image_folder, "extra": {"engine": engine}})
    text = path.read_text(encoding="utf-8", errors="ignore")
    return runner.ImportResult({"questions": runner._parse_questions_from_pages([text]), "test_name": name or path.stem.replace("_", " ").title()})


def merged_import_result(parts: list[runner.ImportResult], test_name: str) -> runner.ImportResult:
    questions = []
    answers = []
    for part in parts:
        part_answers = runner._apply_answers_to_questions(part.questions, part.answers)
        by_old_id = {str(a.get("question_id")): a for a in part_answers}
        by_old_num = {runner._question_number_from_value(a.get("question_number") or a.get("question_id"), i): a for i, a in enumerate(part_answers, start=1)}
        for local_i, q in enumerate(part.questions, start=1):
            new_i = len(questions) + 1
            old_id = str(q.get("question_id", ""))
            old_num = runner._question_number_from_value(q.get("original_q_number") or q.get("q_num") or q.get("question_id"), local_i)
            new_q = dict(q)
            new_q["question_id"] = f"Q{new_i:04d}"
            new_q["original_q_number"] = new_i
            ans = by_old_id.get(old_id) or by_old_num.get(old_num)
            if ans:
                opt = runner._norm_option_label(str(ans.get("correct_option", "")))
                new_q["correct_option"] = opt
                answers.append({"question_id": new_q["question_id"], "question_number": new_i, "correct_option": opt})
            questions.append(new_q)
    return runner.ImportResult({"questions": questions, "answers": answers, "test_name": test_name or "Merged Mock Test"})


def score_session(data: dict) -> tuple[float, int]:
    marking = runner._normalize_marking(data.get("marking"))
    score = 0.0
    for q in data.get("questions", []):
        ua = q.get("user_answer")
        co = q.get("correct_option")
        if ua in (None, ""):
            score += marking["skipped"]
        elif str(q.get("question_type", "mcq")).lower() in ("numerical", "numeric", "integer"):
            try:
                expected = float(str(co).strip())
                actual = float(str(ua).strip())
                tolerance = float(q.get("numeric_tolerance", 0) or 0)
                score += marking["correct"] if abs(actual - expected) <= tolerance else marking["incorrect"]
            except (TypeError, ValueError):
                score += marking["incorrect"]
        elif co is not None and str(ua) == str(co):
            score += marking["correct"]
        else:
            score += marking["incorrect"]
    return round(score, 2), len(data.get("questions", []))


def _test_settings(test_id) -> dict:
    settings = runner._load_test_settings()
    item = settings.get(runner._test_setting_key(test_id), {})
    return item if isinstance(item, dict) else {}


def get_test_time_limit_minutes(test_id) -> int:
    try:
        return max(0, int(float(_test_settings(test_id).get("time_limit_minutes", 0) or 0)))
    except Exception:
        return 0


def set_test_time_limit_minutes(test_id, minutes) -> None:
    try:
        minutes = max(0, int(float(minutes or 0)))
    except Exception:
        minutes = 0
    settings = runner._load_test_settings()
    key = runner._test_setting_key(test_id)
    item = settings.get(key, {})
    if not isinstance(item, dict):
        item = {}
    item["time_limit_minutes"] = minutes
    settings[key] = item
    runner._save_test_settings(settings)


def parse_schedule_time(value) -> int:
    if value in (None, "", 0, "0"):
        return 0
    try:
        if isinstance(value, (int, float)):
            return max(0, int(value))
        text = str(value).strip()
        if not text:
            return 0
        if text.replace(".", "", 1).isdigit():
            return max(0, int(float(text)))
        return max(0, int(datetime.fromisoformat(text).timestamp()))
    except Exception:
        return 0


def get_test_availability(test_id) -> dict:
    item = _test_settings(test_id)
    return {
        "enabled": item.get("enabled", True) is not False,
        "start_at": parse_schedule_time(item.get("start_at", 0)),
        "end_at": parse_schedule_time(item.get("end_at", 0)),
    }


def set_test_availability(test_id, enabled=None, start_at=None, end_at=None) -> dict:
    settings = runner._load_test_settings()
    key = runner._test_setting_key(test_id)
    item = settings.get(key, {})
    if not isinstance(item, dict):
        item = {}
    if enabled is not None:
        item["enabled"] = bool(enabled)
    if start_at is not None:
        item["start_at"] = parse_schedule_time(start_at)
    if end_at is not None:
        item["end_at"] = parse_schedule_time(end_at)
    settings[key] = item
    runner._save_test_settings(settings)
    return get_test_availability(test_id)


def availability_status(test_id) -> str:
    info = get_test_availability(test_id)
    now = int(time.time())
    if not info["enabled"]:
        return "Disabled"
    if info["start_at"] and now < info["start_at"]:
        return "Scheduled"
    if info["end_at"] and now > info["end_at"]:
        return "Closed"
    return "Open"


def local_time_label(ts: int) -> str:
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M") if ts else ""


def test_start_block_reason(test_id, test_mode: str) -> str:
    if test_mode == "viewing":
        return ""
    info = get_test_availability(test_id)
    now = int(time.time())
    if not info["enabled"]:
        return "This test is disabled by admin."
    if test_mode == "practice":
        return ""
    if info["start_at"] and now < info["start_at"]:
        return f"This test starts at {local_time_label(info['start_at'])}."
    if info["end_at"] and now > info["end_at"]:
        return "This test has ended."
    return ""


def add_timer_to_session(data: dict, test_id) -> dict:
    if data.get("test_mode") in ("practice", "viewing"):
        data["time_limit_minutes"] = 0
        data.pop("deadline_at", None)
        return data
    minutes = get_test_time_limit_minutes(test_id)
    availability = get_test_availability(test_id)
    data["time_limit_minutes"] = minutes
    if minutes > 0:
        started = int(data.get("started_at") or time.time())
        data["started_at"] = started
        data["deadline_at"] = started + minutes * 60
    else:
        data.pop("deadline_at", None)
    if availability["end_at"]:
        current_deadline = int(data.get("deadline_at") or availability["end_at"])
        data["deadline_at"] = min(current_deadline, availability["end_at"])
    return data


def timer_payload(data: dict) -> dict:
    deadline = int(data.get("deadline_at") or 0)
    remaining = max(0, deadline - int(time.time())) if deadline else None
    return {
        "time_limit_minutes": int(data.get("time_limit_minutes") or 0),
        "started_at": int(data.get("started_at") or 0),
        "deadline_at": deadline,
        "remaining_seconds": remaining,
    }


def submit_session_data(data: dict, sm: runner.SessionManager) -> tuple[float, int]:
    if data.get("submitted"):
        return data.get("final_score", data.get("score", 0)), len(data.get("questions", []))
    score, total = score_session(data)
    data["submitted"] = True
    data["final_score"] = score
    sm.save(data)
    if data.get("test_mode") == "practice":
        return score, total
    db().save_user_score(data["test_id"], score, total)
    runner.save_mark_to_gradebook(
        data.get("student_id", ""),
        data.get("student_name", ""),
        data["test_id"],
        data.get("test_name", ""),
        score,
        total,
        data.get("marking", {}),
    )
    return score, total


def submit_if_expired(data: dict, sm: runner.SessionManager) -> bool:
    deadline = int(data.get("deadline_at") or 0)
    if deadline and not data.get("submitted") and int(time.time()) >= deadline:
        submit_session_data(data, sm)
        return True
    return False


def live_taker_rows() -> list[dict]:
    sm = runner.SessionManager()
    now = int(time.time())
    rows = []
    for item in sm.list_all_incomplete():
        try:
            data = sm.load(item.get("filename", ""))
        except Exception:
            continue
        if data.get("submitted") or data.get("test_mode", "exam") == "practice":
            continue
        last_saved = int(data.get("last_saved") or item.get("last_saved") or 0)
        total = len(data.get("questions", []))
        answered = sum(1 for q in data.get("questions", []) if q.get("user_answer"))
        rows.append({
            "student_id": data.get("student_id", ""),
            "student_name": data.get("student_name", ""),
            "test_id": data.get("test_id", ""),
            "test_name": data.get("test_name", ""),
            "filename": data.get("filename", item.get("filename", "")),
            "answered": answered,
            "total": total,
            "started_at": int(data.get("started_at") or 0),
            "last_saved": last_saved,
            "last_seen_seconds": max(0, now - last_saved) if last_saved else None,
            "live": bool(last_saved and now - last_saved <= 120),
        })
    return sorted(rows, key=lambda r: (not r["live"], -(r["last_saved"] or 0)))


def public_question(q: dict, reveal: bool = False) -> dict:
    stem, options = runner.parse_options(q.get("question_text", ""))
    payload = {
        "question_id": q.get("question_id"),
        "stem": stem,
        "options": options,
        "page_number": q.get("page_number", 0),
        "user_answer": q.get("user_answer"),
        "topic": q.get("topic") or q.get("chapter") or q.get("subject") or "",
        "question_type": q.get("question_type", "mcq"),
        "numeric_tolerance": q.get("numeric_tolerance", 0),
    }
    if reveal:
        payload["correct_option"] = q.get("correct_option")
    return payload


def test_rows(search: str = "") -> list[dict]:
    rows = []
    for test_id, name, id_str, created in db().list_all_tests(search):
        availability = get_test_availability(test_id)
        rows.append({
            "test_id": int(test_id),
            "name": str(name),
            "id_str": str(id_str or ""),
            "class": get_test_class(test_id),
            "created": str(created or ""),
            "randomized": runner.get_test_randomization(test_id, True),
            "time_limit_minutes": get_test_time_limit_minutes(test_id),
            "enabled": availability["enabled"],
            "start_at": availability["start_at"],
            "end_at": availability["end_at"],
            "availability_status": availability_status(test_id),
        })
    return rows


CLEAN_UI_LAYER = r"""
<style>
body.clean-ui{--contentWidth:1500px;--shadowDepth:.55;--bgGlow:.35;background:var(--bg)!important}
body.clean-ui .main{max-width:min(1500px,calc(100vw - 36px));padding:16px 18px 28px}
body.clean-ui .top{box-shadow:none;border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--top) 96%,var(--bg))}
body.clean-ui .brand{font-size:18px}
body.clean-ui nav{gap:5px;padding:12px}
body.clean-ui nav button{min-height:38px;padding:8px 10px;border-radius:7px}
body.clean-ui .panel{border-radius:10px;border-color:color-mix(in srgb,var(--line) 92%,transparent);box-shadow:0 8px 22px color-mix(in srgb,#000 12%,transparent);background:color-mix(in srgb,var(--panel) 98%,var(--bg));animation:none}
body.clean-ui .panel:before,body.clean-ui .mini-rings{display:none!important}
body.clean-ui .panel:hover{transform:none;box-shadow:0 10px 26px color-mix(in srgb,#000 14%,transparent)}
body.clean-ui .hero,body.clean-ui .dash-hero{min-height:auto;padding:20px 22px;background:color-mix(in srgb,var(--panel) 98%,var(--bg))}
body.clean-ui h1,body.clean-ui h2,body.clean-ui h3{line-height:1.12;margin-top:0}
body.clean-ui h2{font-size:clamp(22px,2vw,30px)}
body.clean-ui .grid{grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}
body.clean-ui .split{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px}
body.clean-ui .row,body.clean-ui .actions{gap:8px}
body.clean-ui input,body.clean-ui select,body.clean-ui textarea,body.clean-ui button{border-radius:7px}
body.clean-ui button:hover{transform:none}
body.clean-ui .custom-panel-upgraded{grid-template-columns:1fr;gap:14px}
body.clean-ui .custom-panel-upgraded .control-grid,body.clean-ui .theme-advanced .control-grid{grid-template-columns:repeat(4,minmax(150px,1fr))}
body.clean-ui .theme-card-grid{grid-template-columns:repeat(auto-fit,minmax(145px,1fr))}
body.clean-ui .color-palette-grid{grid-template-columns:repeat(4,minmax(170px,1fr))}
body.clean-ui .heading-form-grid{grid-template-columns:repeat(4,minmax(190px,1fr))}
body.clean-ui .heading-range-grid{grid-template-columns:repeat(3,minmax(220px,1fr))}
body.clean-ui details{border-radius:9px}
@media(max-width:980px){body.clean-ui .split,body.clean-ui .custom-panel-upgraded .control-grid,body.clean-ui .theme-advanced .control-grid,body.clean-ui .color-palette-grid,body.clean-ui .heading-form-grid,body.clean-ui .heading-range-grid{grid-template-columns:1fr 1fr}}
@media(max-width:680px){body.clean-ui .split,body.clean-ui .custom-panel-upgraded .control-grid,body.clean-ui .theme-advanced .control-grid,body.clean-ui .color-palette-grid,body.clean-ui .heading-form-grid,body.clean-ui .heading-range-grid{grid-template-columns:1fr}}
</style>
<script>
window.MCQ_CLEAN_URL=true;
window.addEventListener('DOMContentLoaded',()=>document.body.classList.add('clean-ui'));
</script>
"""


def index_response(clean: bool = False):
    html = INDEX_HTML
    if clean:
        html = html.replace("<body>", '<body class="clean-ui">', 1)
        html = html.replace("</head>", CLEAN_UI_LAYER + "\n</head>", 1)
    return Response(
        html,
        mimetype="text/html",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


def load_login_attempts() -> list[dict]:
    data = read_json(LOGIN_ATTEMPTS_FILE, [])
    return data if isinstance(data, list) else []


def audit(action: str, target: str = "", meta: dict | None = None) -> None:
    append_event(
        AUDIT_LOG_FILE,
        {
            "action": action,
            "target": str(target or ""),
            "actor_id": session.get("student_id") or ("admin" if session.get("admin_ok") else ""),
            "actor_role": session.get("role", "Viewer/Parent"),
            "ip": client_ip(),
            "user_agent": request.headers.get("User-Agent", "")[:160],
            "meta": meta or {},
        },
    )


def security_settings() -> dict:
    data = read_json(SECURITY_SETTINGS_FILE, {})
    if not isinstance(data, dict):
        data = {}
    data.setdefault("lockout_failures", LOCKOUT_FAILURES)
    data.setdefault("lockout_minutes", LOCKOUT_SECONDS // 60)
    data.setdefault("session_timeout_minutes", SESSION_TIMEOUT_SECONDS // 60)
    data.setdefault("strong_passwords", True)
    data.setdefault("backup_password_protection", True)
    return data


def save_security_settings(data: dict) -> None:
    SECURITY_SETTINGS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def login_blocked(kind: str, identity: str):
    lock = current_lockout(load_login_attempts(), kind, identity)
    if lock:
        return fail(f"Account temporarily locked. Try again in {max(1, lock['remaining_seconds'] // 60)} minute(s).", 423)
    return None


def migrate_password_if_needed(row: dict, supplied: str, admin: bool = False) -> bool:
    stored = row.get("Password", "")
    if not check_password(stored, supplied):
        return False
    return True


def validate_new_password(password: str) -> str | None:
    if not security_settings().get("strong_passwords", True):
        return None
    ok_pw, message = password_strength(password)
    if ok_pw:
        return None
    return f"{message} Password must be 8+ characters with uppercase, lowercase, number, and special character. Example: Student@123"


def require_permission(permission: str):
    db_error = require_db()
    if db_error:
        return db_error
    if not role_has(session.get("role", "Viewer/Parent"), permission):
        return fail("You do not have permission for this action.", 403)
    if session.get("force_password_change") and request.path not in ("/api/account/change-password", "/api/student/password", "/api/logout"):
        return fail("Password change required before continuing.", 403)
    return None


@app.get("/")
def index():
    return index_response(False)


@app.get("/clean")
def clean_index():
    return index_response(True)


@app.get("/api/status")
def status():
    return ok(
        mysql_connected=bool(session.get("mysql_connected")),
        admin_ok=bool(session.get("admin_ok")),
        role=session.get("role", "Viewer/Parent"),
        student={
            "id": session.get("student_id", ""),
            "name": session.get("student_name", ""),
            "role": session.get("role", "Student"),
            "class": current_student_class(),
        } if session.get("student_id") else None,
        app_dir=str(APP_DIR),
        marks_csv=runner.MARKS_CSV_FILE,
        students_csv=runner.STUDENTS_CSV_FILE,
        mysql_config={
            "mode": session.get("mysql_mode", "local"),
            "host": session.get("mysql_host", "localhost"),
            "user": session.get("mysql_user", "root"),
            "database": session.get("mysql_database", "mcq_db"),
        },
    )


@app.post("/api/connect")
def connect_mysql():
    body = json_body()
    auth_snapshot = {key: session.get(key) for key in (
        "admin_ok",
        "role",
        "main_admin",
        "student_id",
        "student_name",
        "force_password_change",
    ) if key in session}
    host = str(body.get("host") or "localhost").strip()
    user = str(body.get("user") or "root").strip()
    database = str(body.get("database") or "mcq_db").strip()
    password = body.get("password", "")
    mode = str(body.get("mode") or ("cloud" if host not in ("localhost", "127.0.0.1") else "local"))
    candidate = MCQBackend(host=host, user=user, password=password, database=database)
    if not candidate.test_connection():
        return fail("MySQL connection failed. Check host, MySQL/XAMPP or cloud database, database name, user, and password.")
    session["mysql_host"] = host
    session.permanent = True
    session["mysql_user"] = user
    session["mysql_database"] = database
    session["mysql_password"] = password
    session["mysql_mode"] = mode
    session["mysql_connected"] = True
    for key, value in auth_snapshot.items():
        session[key] = value
    save_mysql_config({"host": host, "user": user, "database": database, "password": password, "mode": mode, "updated": int(time.time())})
    return ok(message=f"Connected to {'cloud computer' if mode == 'cloud' else 'local computer'} MySQL.")


@app.post("/api/logout")
def logout():
    if session.get("mysql_connected"):
        save_mysql_config({
            "host": session.get("mysql_host", "localhost"),
            "user": session.get("mysql_user", "root"),
            "database": session.get("mysql_database", "mcq_db"),
            "password": session.get("mysql_password", ""),
            "mode": session.get("mysql_mode", "local"),
            "updated": int(time.time()),
        })
    session.clear()
    restore_mysql_session()
    return ok(message="Logged out.")


@app.post("/api/admin/login")
def admin_login():
    err = require_db()
    if err:
        return err
    blocked = login_blocked("admin", "admin")
    if blocked:
        audit("Login locked", "admin")
        return blocked
    supplied = json_body().get("password", "")
    if not migrate_password_if_needed({"Password": runner._load_admin_password()}, supplied, admin=True):
        log_login_attempt("admin", "admin", False, "Wrong admin password")
        audit("Failed login", "admin", {"kind": "admin"})
        return fail("Wrong admin password.", 403)
    session.permanent = True
    session["admin_ok"] = True
    session["role"] = "Admin"
    session["main_admin"] = True
    session.pop("force_password_change", None)
    log_login_attempt("admin", "admin", True, "Admin access granted")
    audit("Admin login", "admin")
    return ok(message="Admin access granted.")


@app.post("/api/admin/password")
def change_admin_password():
    err = require_admin()
    if err:
        return err
    if session.get("role") != "Admin":
        return fail("Only the main admin can change the admin password.", 403)
    body = json_body()
    if not check_password(runner._load_admin_password(), body.get("current", "")):
        return fail("Current admin password is wrong.", 403)
    new_password = body.get("new", "")
    strength_error = validate_new_password(new_password)
    if strength_error:
        return fail(strength_error)
    create_backup(APP_DIR, "pre_admin_password_change")
    runner._save_admin_password(hash_password(new_password))
    audit("Password changed", "admin")
    return ok(message="Admin password changed.")


@app.get("/api/tests")
def list_tests():
    err = require_db()
    if err:
        return err
    return ok(tests=visible_test_rows(test_rows(request.args.get("search", ""))))


@app.get("/api/dashboard")
def dashboard_data():
    local_sessions = runner.SessionManager().list_all_incomplete()
    live_takers = live_taker_rows()
    students_count = len(runner._load_students_csv())
    marks_fields, marks_rows = runner._load_marks_csv_rows()
    payload = {
        "connected": bool(session.get("mysql_connected")),
        "students": students_count,
        "marks_rows": len(marks_rows),
        "marks_tests": max(0, len([f for f in marks_fields if f not in runner.MARKS_BASE_FIELDS])),
        "incomplete_sessions": len(local_sessions),
        "recent_sessions": local_sessions[:5],
        "live_takers": len(live_takers),
        "live_taker_rows": live_takers[:8],
        "tests": 0,
        "randomized": 0,
        "sequential": 0,
        "attempts": 0,
        "recent_attempts": [],
    }
    if not session.get("mysql_connected"):
        return ok(dashboard=payload)

    tests = test_rows()
    payload["tests"] = len(tests)
    payload["randomized"] = sum(1 for t in tests if t["randomized"])
    payload["sequential"] = sum(1 for t in tests if not t["randomized"])
    recent = []
    attempts = 0
    for test in tests:
        rows = db().get_score_history_rows(test["test_id"])
        attempts += len(rows)
        for row in rows[:3]:
            recent.append({**row, "test_name": test["name"]})
    payload["attempts"] = attempts
    payload["recent_attempts"] = sorted(
        recent,
        key=lambda r: str(r.get("attempted_at", "")),
        reverse=True,
    )[:8]
    return ok(dashboard=payload)


@app.delete("/api/tests/<int:test_id>")
def delete_test(test_id: int):
    err = require_admin()
    if err:
        return err
    create_backup(APP_DIR, "pre_test_delete")
    if not db().delete_test(test_id):
        return fail("Could not delete the test.")
    set_test_class(test_id, "")
    audit("Test deleted", str(test_id))
    return ok(message="Test deleted.")


@app.post("/api/tests/<int:test_id>/randomization")
def set_randomization(test_id: int):
    err = require_admin()
    if err:
        return err
    enabled = bool(json_body().get("enabled", True))
    runner.set_test_randomization(test_id, enabled)
    audit("Security setting changed", f"test_randomization:{test_id}", {"enabled": enabled})
    return ok(message="Randomization updated.", enabled=enabled)


@app.get("/api/tests/<int:test_id>/history")
def score_history(test_id: int):
    err = require_db()
    if err:
        return err
    return ok(rows=db().get_score_history_rows(test_id))


@app.post("/api/tests/<int:test_id>/timer")
def set_test_timer(test_id: int):
    err = require_admin()
    if err:
        return err
    minutes = json_body().get("minutes", 0)
    set_test_time_limit_minutes(test_id, minutes)
    audit("Security setting changed", f"test_timer:{test_id}", {"minutes": minutes})
    return ok(message="Timer updated.", time_limit_minutes=get_test_time_limit_minutes(test_id))


@app.post("/api/tests/<int:test_id>/availability")
def set_test_availability_route(test_id: int):
    err = require_admin()
    if err:
        return err
    body = json_body()
    enabled = body.get("enabled") if "enabled" in body else None
    start_at = body.get("start_at") if "start_at" in body else None
    end_at = body.get("end_at") if "end_at" in body else None
    availability = set_test_availability(test_id, enabled=enabled, start_at=start_at, end_at=end_at)
    audit("Test scheduled" if start_at is not None or end_at is not None else "Test enabled", str(test_id), availability)
    return ok(message="Test availability updated.", availability={**availability, "status": availability_status(test_id)})


@app.get("/api/live/takers")
def live_takers():
    err = require_admin()
    if err:
        return err
    return ok(takers=live_taker_rows())


@app.get("/api/tests/<int:test_id>/history/export.<fmt>")
def export_score_history(test_id: int, fmt: str):
    err = require_db()
    if err:
        return err
    rows = db().get_score_history_rows(test_id)
    audit("Data exported", f"score_history_{test_id}.{fmt}")
    if fmt == "json":
        return Response(
            json.dumps(rows, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=score_history_{test_id}.json"},
        )
    if fmt == "csv":
        if not rows:
            return Response("", mimetype="text/csv")
        fieldnames = list(rows[0].keys())
        lines = []
        writer = csv.DictWriter(_CsvList(lines), fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            "".join(lines),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=score_history_{test_id}.csv"},
        )
    return fail("Use export.csv or export.json.")


class _CsvList:
    def __init__(self, lines: list[str]):
        self.lines = lines

    def write(self, value: str):
        self.lines.append(value)


@app.post("/api/import/json")
def import_json():
    err = require_admin()
    if err:
        return err
    path = read_uploaded_file("file")
    if not path:
        return fail("Choose a JSON file.")
    try:
        result = apply_import_options(import_result_from_question_file(path, "json"))
        key_answers = answers_from_uploaded_key()
        if key_answers:
            result.answers = runner._apply_answers_to_questions(result.questions, key_answers)
    except Exception as exc:
        return fail(f"JSON import failed: {exc}")
    return save_import_result(result)


@app.post("/api/import/csv")
def import_csv():
    err = require_admin()
    if err:
        return err
    path = read_uploaded_file("file")
    if not path:
        return fail("Choose a CSV file.")
    try:
        result = import_result_from_question_file(path, "csv")
        key_answers = answers_from_uploaded_key()
        if key_answers:
            result.answers = runner._apply_answers_to_questions(result.questions, key_answers)
    except Exception as exc:
        return fail(f"CSV import failed: {exc}")
    if not result.questions:
        return fail("No questions found in the CSV.")
    form = request.form
    result.test_name = form.get("test_name") or path.stem.replace("_", " ").title()
    result.marking = runner._normalize_marking({
        "correct": float(form.get("correct") or 4),
        "incorrect": float(form.get("incorrect") or -1),
        "skipped": float(form.get("skipped") or 0),
    })
    return save_import_result(apply_import_options(result))


@app.post("/api/import/manual")
def import_manual():
    err = require_admin()
    if err:
        return err
    body = json_body()
    try:
        result = apply_import_options(runner.ImportResult(body))
        key_answers = runner._answers_from_text(str(body.get("answers", "")))
        if key_answers:
            result.answers = runner._apply_answers_to_questions(result.questions, key_answers)
    except Exception as exc:
        return fail(f"Manual import failed: {exc}")
    return save_import_result(result)


@app.post("/api/import/pdf")
def import_pdf():
    err = require_admin()
    if err:
        return err
    path = read_uploaded_file("file")
    if not path:
        return fail("Choose a PDF file.")
    if not runner._PDF_IMPORT_AVAILABLE:
        return fail("PDF import needs PyMuPDF or pdfplumber installed.")
    try:
        result = import_result_from_question_file(path, "pdf", request.form.get("test_name", ""))
        key_answers = answers_from_uploaded_key()
        if key_answers:
            result.answers = runner._apply_answers_to_questions(result.questions, key_answers)
        result.marking = runner._normalize_marking({
            "correct": float(request.form.get("correct") or 4),
            "incorrect": float(request.form.get("incorrect") or -1),
            "skipped": float(request.form.get("skipped") or 0),
        })
    except Exception as exc:
        return fail(f"PDF import failed: {exc}")
    if not result.questions:
        return fail("No MCQ questions detected in the PDF.")
    return save_import_result(apply_import_options(result))


@app.post("/api/import/auto")
def import_auto():
    err = require_admin()
    if err:
        return err
    path = read_uploaded_file("file")
    if not path:
        return fail("Choose a question file.")
    kind = path.suffix.lstrip(".").lower() or request_value("question_type", "pdf").lower()
    if kind not in {"json", "csv", "pdf", "txt"}:
        return fail("Use a JSON, CSV, PDF, or TXT question file.")
    if kind == "pdf" and not runner._PDF_IMPORT_AVAILABLE:
        return fail("PDF import needs PyMuPDF or pdfplumber installed.")
    try:
        result = import_result_from_question_file(path, kind, request.form.get("test_name", ""))
        key_answers = answers_from_uploaded_key()
        if key_answers:
            result.answers = runner._apply_answers_to_questions(result.questions, key_answers)
        result = apply_import_options(result)
    except Exception as exc:
        return fail(f"Import failed: {exc}")
    if not result.questions:
        return fail(f"No questions found in the {kind.upper()} file.")
    return save_import_result(result)


@app.post("/api/import/batch")
def import_batch():
    err = require_admin()
    if err:
        return err
    try:
        meta = json.loads(request.form.get("parts", "[]"))
        parts = []
        for i, item in enumerate(meta):
            q_path = read_uploaded_file(f"qfile_{i}")
            if not q_path:
                continue
            result = import_result_from_question_file(q_path, item.get("question_type", ""), item.get("subject", ""))
            a_path = read_uploaded_file(f"afile_{i}")
            answers = answers_from_file(a_path, item.get("answer_type", "")) if a_path else runner._answers_from_text(item.get("answers", ""))
            if answers:
                result.answers = runner._apply_answers_to_questions(result.questions, answers)
            parts.append(result)
        if not parts:
            return fail("Add at least one question file.")
        result = merged_import_result(parts, request.form.get("test_name", "Merged Mock Test"))
        result = apply_import_options(result)
    except Exception as exc:
        return fail(f"Multi-test import failed: {exc}")
    return save_import_result(result)


def save_import_result(result: runner.ImportResult):
    if not result.questions:
        return fail("No questions found.")
    create_backup(APP_DIR, "pre_test_import")
    test_id = db().create_new_test(result.test_name, result.test_id_str, result.password_hash, result.image_folder)
    if not test_id:
        return fail("Could not create test in database.")
    inserted = db().bulk_insert_questions(test_id, result.questions)
    if not inserted:
        db().delete_test(test_id)
        return fail("No questions inserted.")
    if result.answers:
        db().bulk_insert_answers(test_id, result.answers)
    db().save_marking_scheme(test_id, result.marking)
    test_class = request_value("test_class", "").strip()
    if not test_class and session.get("student_id") and session.get("role") not in ("Admin", "Teacher"):
        test_class = current_student_class()
    set_test_class(test_id, test_class)
    runner.set_test_randomization(test_id, truthy_request("randomize", True))
    set_test_time_limit_minutes(test_id, request_value("time_limit_minutes", "0"))
    availability = set_test_availability(
        test_id,
        enabled=truthy_request("schedule_enabled", True),
        start_at=request_value("schedule_start", "").strip(),
        end_at=request_value("schedule_end", "").strip(),
    )
    audit("CSV imported", result.test_name, {
        "test_id": test_id,
        "questions": inserted,
        "timer_minutes": get_test_time_limit_minutes(test_id),
        "availability": availability,
    })
    return ok(
        message="Test imported.",
        test_id=test_id,
        questions=inserted,
        answers=len(result.answers),
        test_class=test_class,
        time_limit_minutes=get_test_time_limit_minutes(test_id),
        availability={**availability, "status": availability_status(test_id)},
    )


@app.post("/api/tools/parse-answers")
def parse_answers():
    err = require_admin()
    if err:
        return err
    answers = runner._answers_from_text(json_body().get("text", ""))
    return ok(answers=answers, count=len(answers))


@app.get("/api/students")
def students():
    err = require_account_manager()
    if err:
        return err
    return ok(students=[public_account_row(row) for row in runner._load_students_csv()])


@app.post("/api/students")
def save_student():
    err = require_account_manager()
    if err:
        return err
    body = json_body()
    stud_id = str(body.get("stud_id", "")).strip()
    if not stud_id:
        return fail("Stud ID is required.")
    rows = runner._load_students_csv()
    row = next((r for r in rows if runner._student_id_from_row(r) == stud_id), None)
    is_new = row is None
    if row is None:
        row = {"Stud ID": stud_id}
        rows.append(row)
    name = str(body.get("name", "")).strip()
    birthdate, birthdate_error = valid_birthdate(body.get("birthdate", ""))
    if birthdate_error:
        return fail(birthdate_error)
    generated_password = ""
    supplied_password = str(body.get("password", "") or "")
    if supplied_password:
        strength_error = validate_new_password(supplied_password)
        if strength_error:
            return fail(strength_error)
        row["Password"] = supplied_password
    elif is_new:
        generated_password = runner.generate_student_password(name, birthdate)
        if not generated_password:
            return fail("Enter a valid birthdate to auto-generate the password, or provide a password.")
        row["Password"] = generated_password
    row["Stud ID"] = stud_id
    row["Name"] = name
    row["Birthdate"] = birthdate
    row["Role"] = account_role({"Role": body.get("role", "Student")})
    row["Class"] = class_label(body.get("class", ""))
    row["ForcePasswordChange"] = "1" if body.get("force_password_change") else row.get("ForcePasswordChange", "")
    create_backup(APP_DIR, "pre_account_change")
    save_students_now(rows)
    audit("Student added" if is_new else "Student updated", stud_id, {"role": row["Role"]})
    return ok(message="Account saved.", generated_password=generated_password)


@app.delete("/api/students/<stud_id>")
def delete_student(stud_id: str):
    err = require_account_manager()
    if err:
        return err
    create_backup(APP_DIR, "pre_account_delete")
    rows = [r for r in runner._load_students_csv() if runner._student_id_from_row(r) != stud_id]
    save_students_now(rows)
    audit("Student deleted", stud_id)
    return ok(message="Student deleted.")


@app.get("/api/marks")
def marks():
    err = require_admin()
    if err:
        return err
    fields, rows = runner._load_marks_csv_rows()
    return ok(fieldnames=fields, rows=rows)


@app.get("/api/marks/download")
def download_marks():
    err = require_admin()
    if err:
        return err
    path = Path(runner.MARKS_CSV_FILE)
    if not path.exists():
        runner._write_marks_csv_rows(runner.MARKS_BASE_FIELDS, [])
    audit("Data exported", "marks_csv")
    return send_file(path, as_attachment=True, download_name="mcq_marks.csv")


@app.get("/api/students/download")
def download_students():
    err = require_admin()
    if err:
        return err
    role_filter = request.args.get("role", "").strip()
    audit("Data exported", f"students_csv:{role_filter or 'all'}")
    rows = runner._load_students_csv()
    if role_filter:
        rows = [row for row in rows if account_role(row).lower() == role_filter.lower()]
    fields = ["Stud ID", "Name", "Birthdate", "Password", "Role", "Class", "ForcePasswordChange"]
    import io
    out = io.StringIO(newline="")
    out.write("\ufeff")
    writer = csv.DictWriter(out, fieldnames=fields, lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        stored = str(row.get("Password", "") or "").strip()
        password_status = stored if stored and not password_is_hash(stored) else ("Reset required" if stored else "")
        writer.writerow({
            "Stud ID": row.get("Stud ID", ""),
            "Name": row.get("Name", ""),
            "Birthdate": runner.normalize_birthdate(row.get("Birthdate", "")),
            "Password": password_status,
            "Role": account_role(row),
            "Class": row.get("Class", ""),
            "ForcePasswordChange": row.get("ForcePasswordChange", ""),
        })
    suffix = role_filter.lower().replace("/", "_") if role_filter else "all"
    filename = f"mcq_{suffix}_accounts.csv"
    return Response(out.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={filename}"})


@app.post("/api/marks")
def save_marks():
    err = require_admin()
    if err:
        return err
    body = json_body()
    runner._write_marks_csv_rows(body.get("fieldnames", runner.MARKS_BASE_FIELDS), body.get("rows", []))
    return ok(message="Marks CSV saved.")


@app.get("/api/marks/graph")
def marks_graph():
    err = require_admin()
    if err:
        return err
    rows, columns = runner._load_marks_gradebook()
    data = []
    for row in rows:
        data.append({
            "student": runner._student_label(row),
            "scores": {c: runner._parse_mark_value(row.get(c)) for c in columns},
        })
    return ok(columns=columns, rows=data)


@app.get("/api/lockdown/events")
def lockdown_events():
    err = require_admin()
    if err:
        return err
    limit = max(1, min(250, int(request.args.get("limit", 60) or 60)))
    events = load_lockdown_events()
    active_only = request.args.get("active", "1") != "0"
    if active_only:
        events = [event for event in events if not event.get("acknowledged")]
    return ok(events=events[-limit:])


@app.post("/api/lockdown/events")
def lockdown_event():
    err = require_student()
    if err:
        return err
    body = json_body()
    events = load_lockdown_events()
    reason = str(body.get("reason", "Screen changed during test"))
    tab_switch_count = int(body.get("tab_switch_count") or 1)
    away_seconds = int(body.get("away_seconds") or 0)
    severe_reasons = ("fullscreen", "print", "reload", "close", "inspect", "copy", "paste")
    severity = "High" if away_seconds >= 15 or tab_switch_count >= 3 or any(x in reason.lower() for x in severe_reasons) else "Medium"
    events.append({
        "time": int(time.time()),
        "event_id": secrets.token_hex(8),
        "stud_id": session.get("student_id", ""),
        "name": session.get("student_name", ""),
        "test": body.get("test", ""),
        "reason": reason,
        "severity": severity,
        "tab_switch_count": tab_switch_count,
        "away_seconds": away_seconds,
        "question_index": int(body.get("question_index") or 0),
        "session_file": body.get("session_file", ""),
        "lockdown_active": bool(body.get("lockdown_active", False)),
        "screenshot_warning": bool(body.get("screenshot_warning", False)),
        "acknowledged": False,
        "ip": client_ip(),
        "user_agent": request.headers.get("User-Agent", "")[:160],
    })
    save_lockdown_events(events)
    return ok(message="Admin notified.")


@app.delete("/api/lockdown/events")
def clear_lockdown_events():
    err = require_admin()
    if err:
        return err
    events = load_lockdown_events()
    now = int(time.time())
    for event in events:
        event["acknowledged"] = True
        event["acknowledged_at"] = now
    save_lockdown_events(events)
    return ok(message="Active alerts acknowledged. History is still saved.")


@app.get("/api/security/dashboard")
def security_dashboard():
    err = require_admin()
    if err:
        return err
    attempts = read_json(LOGIN_ATTEMPTS_FILE, [])
    events = load_lockdown_events()
    active_events = [event for event in events if not event.get("acknowledged")]
    return ok(
        security={
            "encryption": encryption_status(APP_DIR),
            "last_backup": latest_backup(APP_DIR),
            "settings": security_settings(),
            "permissions": permission_matrix(),
            "audit": read_json(AUDIT_LOG_FILE, [])[-100:],
            "login_attempts": attempts[-100:],
            "login_attempt_count": len(attempts),
            "failed_login_count": len([a for a in attempts if not a.get("success")]),
            "login_attempt_summary": login_attempt_summary(attempts)[:50],
            "lockdown_alert_count": len(events),
            "active_lockdown_alert_count": len(active_events),
            "lockdown_events": events[-100:],
            "lockdown_summary": lockdown_summary(events),
            "database": db_security_status(),
        }
    )


@app.post("/api/security/backup")
def security_backup():
    err = require_admin()
    if err:
        return err
    backup = create_backup(APP_DIR, "mcq_web_secure_backup")
    audit("Backup created", backup.name)
    return ok(message="Secure backup created.", backup=str(backup), name=backup.name)


@app.post("/api/security/restore")
def security_restore():
    err = require_admin()
    if err:
        return err
    file = request.files.get("file")
    if not file:
        return fail("Choose a backup ZIP file.")
    create_backup(APP_DIR, "pre_restore_point")
    restored = restore_zip_bytes(APP_DIR, file.read())
    audit("Backup restored", file.filename, {"restored": restored})
    return ok(message=f"Restored {len(restored)} file(s). Restart the app after restore.", restored=restored)


@app.get("/api/security/export-plain.zip")
def security_export_plain():
    err = require_admin()
    if err:
        return err
    data = export_plain_data_zip(APP_DIR, runner.MARKS_CSV_FILE, runner.STUDENTS_CSV_FILE)
    audit("Data exported", "plain_csv_zip")
    return Response(
        data,
        mimetype="application/zip",
        headers={"Content-Disposition": "attachment; filename=mcq_plain_data.zip"},
    )


@app.post("/api/security/import-previous")
def security_import_previous():
    err = require_admin()
    if err:
        return err
    file = request.files.get("file")
    if not file:
        return fail("Choose a previous data file.")
    try:
        create_backup(APP_DIR, "pre_import_previous")
        message = import_previous_data(APP_DIR, file.filename, file.read(), runner.MARKS_CSV_FILE, runner.STUDENTS_CSV_FILE)
    except ValueError as exc:
        return fail(str(exc))
    audit("CSV imported", file.filename)
    return ok(message=message)


@app.get("/api/security/audit")
def security_audit():
    err = require_admin()
    if err:
        return err
    return ok(audit=read_json(AUDIT_LOG_FILE, [])[-250:])


@app.get("/api/security/permissions")
def security_permissions():
    err = require_admin()
    if err:
        return err
    return ok(roles=permission_matrix(), active_role=session.get("role", "Viewer/Parent"))


@app.post("/api/security/settings")
def security_settings_save():
    err = require_admin()
    if err:
        return err
    data = security_settings()
    body = json_body()
    for key in ("strong_passwords", "backup_password_protection"):
        if key in body:
            data[key] = bool(body.get(key))
    create_backup(APP_DIR, "pre_security_settings")
    save_security_settings(data)
    audit("Security setting changed", "security", data)
    return ok(message="Security settings saved.", settings=data)


@app.post("/api/security/force-password-change")
def force_password_change():
    err = require_admin()
    if err:
        return err
    stud_id = str(json_body().get("stud_id", "")).strip()
    rows = runner._load_students_csv()
    found = False
    for row in rows:
        if runner._student_id_from_row(row) == stud_id:
            row["ForcePasswordChange"] = "1"
            found = True
            break
    if not found:
        return fail("Student not found.", 404)
    create_backup(APP_DIR, "pre_force_password_change")
    save_students_now(rows)
    audit("Force password change toggled", stud_id)
    return ok(message="Force password change enabled.")


@app.post("/api/security/unlock-account")
def unlock_account():
    err = require_admin()
    if err:
        return err
    body = json_body()
    kind = str(body.get("kind", "student") or "student")
    identity = str(body.get("identity", "") or "")
    log_login_attempt(kind, identity, True, "Unlocked by admin")
    audit("Account unlocked", identity, {"kind": kind})
    return ok(message="Account unlocked.")


@app.post("/api/account/change-password")
def account_change_password():
    return student_password()


@app.post("/api/account/clear-my-data")
def account_clear_my_data():
    err = require_student()
    if err:
        return err
    sid = str(session.get("student_id", ""))
    sm = runner.SessionManager()
    cleared = 0
    for item in sm.list_all_incomplete():
        data = sm.load(item["filename"])
        if str(data.get("student_id", "")) == sid:
            sm.delete(item["filename"])
            cleared += 1
    audit("Student data cleared", sid, {"sessions": cleared})
    return ok(message="Your saved sessions were cleared.", cleared=cleared)


@app.get("/api/roles")
def roles():
    return ok(active_role=session.get("role", "Viewer/Parent"), roles=role_matrix())


@app.get("/api/lockdown/report")
def lockdown_report():
    err = require_admin()
    if err:
        return err
    return ok(report=lockdown_summary(load_lockdown_events()))


@app.get("/api/reports/<kind>.pdf")
def report_pdf(kind: str):
    err = require_admin()
    if err:
        return err
    if kind not in {"student", "test", "weak", "leaderboard"}:
        return fail("Use student, test, weak, or leaderboard report.")
    data = build_report(kind, "MCQ School App", runner.MARKS_CSV_FILE, runner.STUDENTS_CSV_FILE, load_lockdown_events())
    return Response(
        data,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=mcq_{kind}_report.pdf"},
    )


@app.get("/api/offline/export.json")
def offline_export():
    err = require_student()
    if err:
        return err
    tests = visible_test_rows(test_rows())
    sm = runner.SessionManager()
    sessions = [s for s in sm.list_all_incomplete() if str(sm.load(s["filename"]).get("student_id", "")) == str(session["student_id"])]
    return ok(offline=offline_package(tests, sessions, {"id": session.get("student_id"), "name": session.get("student_name")}))


@app.post("/api/offline/sync")
def offline_sync():
    err = require_student()
    if err:
        return err
    body = json_body()
    append_event(OFFLINE_SYNC_FILE, {"student_id": session.get("student_id"), "payload": body})
    return ok(message="Offline data saved for admin review.", synced=True)


@app.post("/api/student/login")
def student_login():
    err = require_db()
    if err:
        return err
    body = json_body()
    stud_id = str(body.get("stud_id", "")).strip()
    row = runner._find_student(stud_id)
    if row is None:
        log_login_attempt("student", stud_id, False, "Student ID not found")
        audit("Failed login", stud_id, {"kind": "student", "reason": "not found"})
        return fail("Student not found.", 403)
    blocked = login_blocked("student", stud_id)
    if blocked:
        audit("Login locked", stud_id)
        return blocked
    if not migrate_password_if_needed(row, body.get("password", "")):
        log_login_attempt("student", stud_id, False, "Wrong student password")
        audit("Failed login", stud_id, {"kind": "student", "reason": "wrong password"})
        return fail("Wrong student password.", 403)
    role = account_role(row)
    requested_role = str(body.get("role", role) or role).strip()
    if requested_role in ("Student", "Teacher") and role != requested_role:
        log_login_attempt("student", stud_id, False, f"Role mismatch: saved as {role}, requested {requested_role}")
        return fail(f"This account is saved as {role}. Choose {role} on the login toggle.", 403)
    session.permanent = True
    session["student_id"] = row["Stud ID"]
    session["student_name"] = row.get("Name", "")
    session["role"] = role
    session["force_password_change"] = str(row.get("ForcePasswordChange", "")).lower() in ("1", "true", "yes", "on")
    if role == "Teacher":
        session["admin_ok"] = True
    log_login_attempt("student", row["Stud ID"], True, f"{role} login successful")
    audit("Student login", row["Stud ID"], {"role": role})
    return ok(message=f"{role} login successful.", student={"id": row["Stud ID"], "name": row.get("Name", ""), "role": role})


@app.post("/api/student/password")
def student_password():
    err = require_student()
    if err:
        return err
    body = json_body()
    row = runner._find_student(session["student_id"])
    if row is None or not check_password(row.get("Password", runner.STUDENT_PASSWORD_DEFAULT), body.get("current", "")):
        return fail("Current password is wrong.", 403)
    strength_error = validate_new_password(body.get("new", ""))
    if strength_error:
        return fail(strength_error)
    rows = runner._load_students_csv()
    for item in rows:
        if runner._student_id_from_row(item) == session["student_id"]:
            item["Password"] = str(body.get("new", ""))
            item["ForcePasswordChange"] = ""
            break
    save_students_now(rows)
    session.pop("force_password_change", None)
    audit("Password changed", session["student_id"])
    return ok(message="Password changed.")


@app.get("/api/sessions")
def sessions():
    err = require_student()
    if err:
        return err
    sm = runner.SessionManager()
    mine = [s for s in sm.list_all_incomplete()
            if str(sm.load(s["filename"]).get("student_id", "")) == str(session["student_id"])]
    return ok(sessions=mine)


@app.delete("/api/sessions/<filename>")
def delete_session(filename: str):
    err = require_student()
    if err:
        return err
    safe = secure_filename(filename)
    sm = runner.SessionManager()
    data = sm.load(safe)
    if str(data.get("student_id")) != str(session["student_id"]):
        return fail("This session belongs to another student.", 403)
    sm.delete(safe)
    return ok(message="Session deleted.")


@app.post("/api/test/start")
def start_test():
    err = require_student()
    if err:
        return err
    body = json_body()
    test_id = int(body.get("test_id") or 0)
    if not can_current_user_access_test(test_id):
        return fail("This test is for another class.", 403)
    requested_mode = str(body.get("test_mode", "exam")).lower()
    test_mode = requested_mode if requested_mode in ("exam", "practice", "viewing") else "exam"
    block_reason = test_start_block_reason(test_id, test_mode)
    if block_reason:
        return fail(block_reason, 403)
    stored_hash = str(db().get_password_hash(test_id) or "").strip()
    if stored_hash.lower() in ("none", "null", "nan"):
        stored_hash = ""
    if stored_hash:
        pw = str(body.get("test_password", "") or "")
        if hashlib.sha256(pw.encode()).hexdigest() != stored_hash:
            return fail("Wrong test password.", 403)
    questions = db().get_randomized_test(test_id) if runner.get_test_randomization(test_id, True) else db().get_sequential_test(test_id)
    if not questions:
        return fail("No questions found for this test.")
    sm = runner.SessionManager()
    data = sm.new_session(
        test_id,
        db().get_test_name(test_id),
        db().get_test_id_str(test_id),
        db().get_image_folder(test_id),
        questions,
        db().get_marking_scheme(test_id),
        session["student_id"],
        session.get("student_name", ""),
    )
    data["test_mode"] = test_mode
    add_timer_to_session(data, test_id)
    sm.save(data)
    return ok(session_file=data["filename"])


@app.get("/api/test/session/<filename>")
def get_test_session(filename: str):
    err = require_student()
    if err:
        return err
    sm = runner.SessionManager()
    data = sm.load(secure_filename(filename))
    if str(data.get("student_id")) != str(session["student_id"]):
        return fail("This session belongs to another student.", 403)
    submit_if_expired(data, sm)
    qs = data.get("questions", [])
    total = len(qs)
    answered = sum(1 for q in qs if q.get("user_answer"))
    return ok(
        session={
            "filename": data["filename"],
            "test_id": data["test_id"],
            "test_name": data["test_name"],
            "current_index": data.get("current_index", 0),
            "answered": answered,
            "total": total,
            "submitted": data.get("submitted", False),
            "test_mode": data.get("test_mode", "exam"),
            "questions": [public_question(q, bool(data.get("submitted")) or data.get("test_mode") in ("practice", "viewing")) for q in qs],
            "score": data.get("final_score"),
            "marking": data.get("marking", {}),
            **timer_payload(data),
        }
    )


@app.post("/api/test/session/<filename>/answer")
def answer_question(filename: str):
    err = require_student()
    if err:
        return err
    body = json_body()
    sm = runner.SessionManager()
    data = sm.load(secure_filename(filename))
    if str(data.get("student_id")) != str(session["student_id"]):
        return fail("This session belongs to another student.", 403)
    if data.get("test_mode") == "viewing":
        return fail("Viewing-only mode does not accept answers.", 403)
    if data.get("test_mode", "exam") != "practice" and not get_test_availability(data.get("test_id"))["enabled"]:
        return fail("This test has been disabled by admin.", 403)
    if submit_if_expired(data, sm):
        return fail("Time is over. The test was automatically submitted.", 409)
    index = int(body.get("index", 0))
    answer = body.get("answer")
    question = data["questions"][index]
    is_numeric = str(question.get("question_type", "mcq")).lower() in ("numerical", "numeric", "integer")
    if is_numeric:
        if answer not in (None, ""):
            try:
                float(str(answer).strip())
            except ValueError:
                return fail("Numerical answer must be a valid number.")
    elif answer not in ("1", "2", "3", "4", None, ""):
        return fail("Answer must be 1, 2, 3, 4, or blank.")
    question["user_answer"] = str(answer).strip() if answer not in (None, "") else None
    data["current_index"] = index
    sm.save(data)
    return ok(message="Answer saved.")


@app.post("/api/test/session/<filename>/submit")
def submit_test(filename: str):
    err = require_student()
    if err:
        return err
    sm = runner.SessionManager()
    data = sm.load(secure_filename(filename))
    if str(data.get("student_id")) != str(session["student_id"]):
        return fail("This session belongs to another student.", 403)
    if data.get("test_mode") == "viewing":
        return fail("Viewing-only mode cannot be submitted.", 403)
    score, total = submit_session_data(data, sm)
    return ok(message="Submitted.", score=score, total=total, max_score=round(total * float(data.get("marking", {}).get("correct", 4.0)), 2))


@app.get("/api/image/<filename>/<int:index>")
def image_for_question(filename: str, index: int):
    err = require_student()
    if err:
        return err
    data = runner.SessionManager().load(secure_filename(filename))
    q = data["questions"][index]
    path = runner.get_page_image_path(data.get("test_id_str", ""), int(q.get("page_number", -1)), data.get("image_folder", ""))
    if not path:
        return fail("No image for this question.", 404)
    real = Path(path).resolve()
    if not str(real).lower().startswith(str(APP_DIR.resolve()).lower()):
        return fail("Image path is outside the app folder.", 403)
    return send_file(real)


INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCQ-School Program</title>
<meta name="theme-color" content="#2563eb">
<meta name="mobile-web-app-capable" content="yes">
<meta name="application-name" content="School Test App">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/android-icon.svg" type="image/svg+xml">
<style>
:root{--bg:#111315;--panel:#191d22;--line:#2b3139;--text:#eff3f6;--muted:#9aa5af;--green:#19c37d;--blue:#4ea1ff;--red:#f05d5e;--amber:#f2b84b;--button:#232932;--field:#0f1215;--nav:#15191e;--top:#171b20;--appFont:Segoe UI,Arial,sans-serif;--fontScale:1;--density:1;--cardRadius:8px}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,color-mix(in srgb,var(--blue) 18%,transparent),transparent 34%),var(--bg);color:var(--text);font:14px/1.45 Segoe UI,Arial,sans-serif;transition:background .25s,color .25s}button,input,select,textarea{font:inherit}button{border:1px solid var(--line);background:var(--button);color:var(--text);padding:8px 11px;border-radius:6px;cursor:pointer;transition:transform .16s,box-shadow .16s,border-color .16s,background .2s}button:hover{transform:translateY(-1px);box-shadow:0 8px 20px #0002;border-color:var(--blue)}button.primary{background:var(--green);border-color:var(--green);color:#06130d;font-weight:700}button.danger{background:color-mix(in srgb,var(--red) 24%,var(--panel));border-color:var(--red);color:#fff}input,textarea,select{background:var(--field);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:9px;width:100%;transition:border-color .16s,box-shadow .16s}input:focus,textarea:focus,select:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px color-mix(in srgb,var(--blue) 20%,transparent)}textarea{min-height:120px}.top{min-height:56px;display:flex;align-items:center;gap:14px;padding:8px 18px;border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--top) 82%,transparent);backdrop-filter:blur(16px);position:sticky;top:0;z-index:5}.brand{font-weight:800}.tag{color:var(--muted);font-size:12px}.themebar{margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap}.themebar select{width:auto;min-width:92px;padding:6px}.swatch{width:34px;height:30px;padding:0;border-radius:6px}.wrap{display:grid;grid-template-columns:230px 1fr;min-height:calc(100vh - 56px)}nav{border-right:1px solid var(--line);padding:14px;background:color-mix(in srgb,var(--nav) 88%,transparent)}nav button{display:block;width:100%;text-align:left;margin-bottom:8px}.main{padding:20px;max-width:1380px;width:100%;animation:fadeUp .28s ease}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}.panel{background:color-mix(in srgb,var(--panel) 92%,transparent);border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:14px;animation:fadeUp .28s ease;transition:transform .18s,box-shadow .18s,border-color .18s}.panel:hover{transform:translateY(-2px);box-shadow:0 16px 36px #0002;border-color:color-mix(in srgb,var(--blue) 45%,var(--line))}.hero{padding:18px;background:linear-gradient(135deg,color-mix(in srgb,var(--blue) 18%,var(--panel)),color-mix(in srgb,var(--green) 12%,var(--panel)));overflow:hidden;position:relative}.hero:after{content:"";position:absolute;inset:auto -40px -55px auto;width:160px;height:160px;border:1px solid color-mix(in srgb,var(--blue) 40%,transparent);border-radius:50%;animation:pulse 3s infinite}.stat h1{font-size:38px;margin:0}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row>*{flex:1}.row .shrink,.actions>*{flex:0 0 auto}.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.muted{color:var(--muted)}.ok{color:var(--green)}.bad{color:var(--red)}.pill{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 8px;color:var(--muted);font-size:12px}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}th{color:color-mix(in srgb,var(--text) 82%,var(--muted))}.hidden{display:none!important}.qbtn{min-width:42px}.qbtn.on{background:var(--blue);border-color:var(--blue);color:#06101d}.option{display:block;border:1px solid var(--line);border-radius:7px;padding:10px;margin:8px 0;background:color-mix(in srgb,var(--panel) 72%,var(--bg));transition:transform .16s,border-color .16s,background .16s}.option:hover{transform:translateX(3px)}.option.on{border-color:var(--blue);background:color-mix(in srgb,var(--blue) 18%,var(--panel))}.option.correct{border-color:var(--green)}.option.wrong{border-color:var(--red)}.lock{border-color:var(--amber);box-shadow:0 0 0 3px color-mix(in srgb,var(--amber) 14%,transparent)}.alertrow{border-left:4px solid var(--red);padding:9px 11px;margin:8px 0;background:color-mix(in srgb,var(--red) 10%,var(--panel));animation:fadeUp .25s ease}.chart{display:flex;align-items:end;gap:14px;min-height:430px;border-left:1px solid var(--line);border-bottom:1px solid var(--line);padding:42px 12px 12px;overflow:auto}.bar{min-width:56px;background:linear-gradient(180deg,var(--blue),var(--green));border-radius:7px 7px 0 0;position:relative;animation:growBar .55s ease both}.bar span{position:absolute;bottom:calc(100% + 6px);left:0;font-size:12px;color:var(--muted);white-space:nowrap}.notice{padding:9px 11px;border:1px solid var(--line);border-radius:7px;margin:10px 0;background:color-mix(in srgb,var(--panel) 72%,var(--bg))}.split{display:grid;grid-template-columns:1.3fr .7fr;gap:14px}.graph-panel{min-height:520px}.codebox summary{cursor:pointer;margin-bottom:10px;color:var(--blue);font-weight:700}.codebox textarea{min-height:260px;font-family:Consolas,monospace}@keyframes fadeUp{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}@keyframes growBar{from{height:0;opacity:.45}to{opacity:1}}@keyframes pulse{50%{transform:scale(1.08);opacity:.35}}@media(max-width:760px){.wrap{grid-template-columns:1fr}nav{border-right:0;border-bottom:1px solid var(--line)}.split{grid-template-columns:1fr}.themebar{margin-left:0}.chart{min-height:340px}.top{align-items:flex-start;flex-direction:column}.main{padding:14px}}
.login-stage{min-height:calc(100vh - 118px);display:grid;grid-template-columns:minmax(280px,1fr) minmax(280px,.75fr);gap:18px;align-items:stretch}.login-art{position:relative;overflow:hidden;border-radius:8px;border:1px solid var(--line);background:linear-gradient(135deg,color-mix(in srgb,var(--blue) 22%,var(--panel)),color-mix(in srgb,var(--green) 16%,var(--panel)));padding:24px;min-height:420px}.login-art:before{content:"";position:absolute;inset:18px;border:1px solid color-mix(in srgb,var(--text) 12%,transparent);border-radius:8px}.login-art h1{font-size:36px;margin:0 0 8px}.orbit{position:absolute;border-radius:50%;border:1px solid color-mix(in srgb,var(--text) 20%,transparent);animation:floaty 7s ease-in-out infinite}.orbit.one{width:210px;height:210px;right:8%;bottom:12%}.orbit.two{width:120px;height:120px;right:34%;bottom:35%;animation-delay:-2s}.sparkline{position:absolute;left:28px;right:28px;bottom:34px;height:90px;display:flex;gap:10px;align-items:end}.sparkline i{display:block;flex:1;min-width:10px;border-radius:7px 7px 0 0;background:linear-gradient(180deg,var(--green),var(--blue));animation:meter 1.4s ease-in-out infinite alternate}.sparkline i:nth-child(2){height:54%;animation-delay:.12s}.sparkline i:nth-child(3){height:76%;animation-delay:.24s}.sparkline i:nth-child(4){height:38%;animation-delay:.36s}.sparkline i:nth-child(5){height:88%;animation-delay:.48s}.sparkline i:nth-child(6){height:58%;animation-delay:.6s}.login-card{align-self:center;background:color-mix(in srgb,var(--panel) 96%,transparent);border:1px solid color-mix(in srgb,var(--blue) 25%,var(--line));border-radius:8px;padding:22px;box-shadow:0 22px 60px #0003;animation:popIn .35s ease}.login-card h2{margin-top:0}.login-card input{font-size:15px;padding:12px}.role-badge{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:999px;padding:5px 10px;color:var(--muted);font-weight:700}.dash-hero{display:grid;grid-template-columns:1fr auto;gap:18px;align-items:center}.mini-rings{width:130px;height:130px;border-radius:50%;background:conic-gradient(var(--green),var(--blue),var(--amber),var(--green));animation:spin 7s linear infinite;position:relative}.mini-rings:after{content:"";position:absolute;inset:12px;border-radius:50%;background:var(--panel);border:1px solid var(--line)}.quick-card{position:relative;overflow:hidden}.quick-card:after{content:"";position:absolute;inset:auto -28px -38px auto;width:112px;height:112px;border-radius:50%;background:color-mix(in srgb,var(--blue) 20%,transparent);animation:pulse 3s infinite}.student-hero{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:center}.progress-ring{width:96px;height:96px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--green) var(--progress,0%),color-mix(in srgb,var(--line) 80%,transparent) 0);font-weight:800}.progress-ring:after{content:attr(data-label);width:72px;height:72px;border-radius:50%;display:grid;place-items:center;background:var(--panel);border:1px solid var(--line)}.alert-banner{border:1px solid var(--red);background:linear-gradient(135deg,color-mix(in srgb,var(--red) 22%,var(--panel)),color-mix(in srgb,var(--amber) 12%,var(--panel)));box-shadow:0 0 0 3px color-mix(in srgb,var(--red) 14%,transparent);animation:warnPulse 1.1s ease-in-out infinite}.alertrow.hot{animation:shake .45s ease,fadeUp .25s ease}.toast{position:fixed;right:18px;top:74px;z-index:20;max-width:360px;border:1px solid var(--red);background:color-mix(in srgb,var(--red) 18%,var(--panel));box-shadow:0 18px 50px #0005;border-radius:8px;padding:14px;animation:slideIn .25s ease}.lock-status{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.lock-dot{width:10px;height:10px;border-radius:50%;background:var(--amber);box-shadow:0 0 0 0 color-mix(in srgb,var(--amber) 40%,transparent);animation:beacon 1s infinite}.test-shell{display:grid;grid-template-columns:minmax(220px,.34fr) 1fr;gap:14px}.question-map{display:flex;gap:7px;flex-wrap:wrap}.question-card{min-height:360px}.lock.flash{animation:warnPulse .85s ease-in-out infinite}.empty-state{border:1px dashed var(--line);border-radius:8px;padding:18px;text-align:center;color:var(--muted);background:color-mix(in srgb,var(--panel) 68%,transparent)}@keyframes floaty{50%{transform:translateY(-18px) rotate(12deg)}}@keyframes meter{from{height:25%}to{height:92%}}@keyframes popIn{from{opacity:0;transform:scale(.97) translateY(10px)}to{opacity:1;transform:none}}@keyframes spin{to{transform:rotate(360deg)}}@keyframes warnPulse{50%{box-shadow:0 0 0 6px color-mix(in srgb,var(--red) 16%,transparent);border-color:var(--amber)}}@keyframes shake{20%,60%{transform:translateX(-3px)}40%,80%{transform:translateX(3px)}}@keyframes slideIn{from{opacity:0;transform:translateX(24px)}to{opacity:1;transform:none}}@keyframes beacon{70%{box-shadow:0 0 0 12px transparent}}@media(max-width:900px){.login-stage,.test-shell{grid-template-columns:1fr}.login-art{min-height:300px}.dash-hero,.student-hero{grid-template-columns:1fr}.mini-rings{display:none}}
body{font-family:var(--appFont);font-size:calc(14px * var(--fontScale));background:radial-gradient(circle at 12% 10%,color-mix(in srgb,var(--green) 10%,transparent),transparent 28%),radial-gradient(circle at 88% 6%,color-mix(in srgb,var(--blue) 16%,transparent),transparent 32%),var(--bg)}h1,h2,h3{letter-spacing:0}.top{display:grid;grid-template-columns:auto auto 1fr auto;align-items:center}.wrap{grid-template-columns:220px minmax(0,1fr)}nav{display:flex;flex-direction:column;gap:8px}nav button{margin:0;text-align:center}.main{margin:0 auto;max-width:1240px}.panel{border-radius:var(--cardRadius);padding:calc(16px * var(--density))}.hero{padding:calc(20px * var(--density))}.grid{grid-template-columns:repeat(4,minmax(180px,1fr));align-items:stretch}.split{grid-template-columns:repeat(2,minmax(0,1fr));align-items:start}.login-stage{grid-template-columns:repeat(2,minmax(280px,1fr));align-items:center;max-width:1040px;margin:0 auto}.login-art,.login-card{min-height:430px}.login-card{display:flex;flex-direction:column;justify-content:center}.dash-hero,.student-hero{min-height:156px}.stat{min-height:142px}.custom-panel{display:grid;grid-template-columns:repeat(2,minmax(260px,1fr));gap:14px}.control-grid{display:grid;grid-template-columns:repeat(2,minmax(150px,1fr));gap:10px}.control-grid label{display:grid;gap:6px;color:var(--muted);font-size:12px}.control-grid input[type=color]{height:42px;padding:3px}.preset-row{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:10px}.preset-btn{text-align:center}.preview-strip{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.preview-strip div{min-height:84px;border:1px solid var(--line);border-radius:var(--cardRadius);padding:12px;background:var(--panel)}@media(max-width:1100px){.grid{grid-template-columns:repeat(2,minmax(180px,1fr))}.custom-panel,.preset-row{grid-template-columns:repeat(2,minmax(180px,1fr))}}@media(max-width:760px){.top{grid-template-columns:1fr;gap:8px}.wrap{grid-template-columns:1fr}.grid,.split,.custom-panel,.control-grid,.preset-row,.preview-strip{grid-template-columns:1fr}.login-stage{grid-template-columns:1fr}.login-art,.login-card{min-height:auto}}
</style>
</head>
<body>
<div class="top"><div class="brand" id="appBrand">MCQ-School Program</div><span id="conn" class="pill bad">MySQL not connected</span><span class="tag hidden" id="appTag"></span><div class="themebar"><button onclick="view('customize')">Customise UI</button></div></div>
<div class="wrap">
<nav>
<button onclick="view('dashboard')">Dashboard</button>
<button onclick="view('home')">MySQL</button>
<button onclick="view('admin')">Admin</button>
<button onclick="view('workspace')">Workspace</button>
<button onclick="view('customize')">Customise</button>
<button onclick="help()">Help</button>
<button onclick="logout()">Logout</button>
</nav>
<main class="main" id="app"></main>
</div>
<script>
let state={status:null,tests:[],session:null,current:0,importParts:[],allowImageUntil:0,lastLockAlert:0};
const $=s=>document.querySelector(s);
const themePresets={dark:{'--bg':'#111315','--panel':'#191d22','--line':'#2b3139','--text':'#eff3f6','--muted':'#9aa5af','--green':'#19c37d','--blue':'#4ea1ff','--red':'#f05d5e','--button':'#232932','--field':'#0f1215','--nav':'#15191e','--top':'#171b20'},light:{'--bg':'#f5f7fb','--panel':'#ffffff','--line':'#d9e1ea','--text':'#17202a','--muted':'#657384','--green':'#0f9f6e','--blue':'#2563eb','--red':'#dc3545','--button':'#eef3f8','--field':'#ffffff','--nav':'#edf2f7','--top':'#ffffff'}};
function applyTheme(){let saved=JSON.parse(localStorage.getItem('mcq_theme')||'{}'),mode=saved.mode||'dark',colors={...themePresets[mode],...(saved.colors||{})};Object.entries(colors).forEach(([k,v])=>document.documentElement.style.setProperty(k,v));$('#themeMode').value=mode;[['cBg','--bg'],['cPanel','--panel'],['cText','--text'],['cAccent','--blue'],['cSuccess','--green']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=colors[key]})}
function saveTheme(mode,colors){localStorage.setItem('mcq_theme',JSON.stringify({mode,colors}))}
function setThemeMode(mode){saveTheme(mode,{});applyTheme()}
function setThemeColor(key,value){let saved=JSON.parse(localStorage.getItem('mcq_theme')||'{}');let colors=saved.colors||{};colors[key]=value;saveTheme(saved.mode||'dark',colors);applyTheme()}
async function api(path,opts={}){let r=await fetch(path,{credentials:'same-origin',headers:opts.body&&!(opts.body instanceof FormData)?{'Content-Type':'application/json'}:{},...opts}),raw=await r.text(),j;try{j=raw?JSON.parse(raw):{}}catch(e){throw Error(`Server error ${r.status||'unknown'} while loading ${path}. Restart this app and try again.`)}if(!r.ok||!j.ok)throw Error(j.error||`Request failed (${r.status})`);return j}
function msg(t,cls='notice'){return `<div class="${cls}">${esc(t)}</div>`}
function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}
async function refresh(){state.status=await api('/api/status');$('#conn').textContent=state.status.mysql_connected?'MySQL connected':'MySQL not connected';$('#conn').className='pill '+(state.status.mysql_connected?'ok':'bad')}
async function logout(){await api('/api/logout',{method:'POST'});await refresh();view('home')}
async function view(name){clearTimeout(state.dashTimer);await refresh();({dashboard,home,admin,student,test,marks})[name]()}
async function dashboard(){let d=(await api('/api/dashboard')).dashboard;let recent=d.recent_attempts||[];let sess=d.recent_sessions||[],alerts=state.status.admin_ok?await alertPane():'';app.innerHTML=`<section class="panel hero"><h2>Dynamic Dashboard</h2><p class="muted">Live counts, student activity, and lockdown alerts.</p></section>${alerts}<div class="grid"><section class="panel stat"><h3>Tests</h3><h1>${d.tests}</h1><p>${d.randomized} randomized, ${d.sequential} sequential</p></section><section class="panel stat"><h3>Students</h3><h1>${d.students}</h1><p>${d.marks_rows} marks row(s)</p></section><section class="panel stat"><h3>Attempts</h3><h1>${d.attempts}</h1><p>${d.incomplete_sessions} incomplete session(s)</p></section><section class="panel stat"><h3>Marks Tests</h3><h1>${d.marks_tests}</h1><p>${d.connected?'MySQL connected':'Connect MySQL for live DB counts'}</p></section></div><div class="split"><section class="panel"><h2>Recent Attempts</h2>${recent.length?table(recent):'<p class="muted">No attempts yet.</p>'}</section><section class="panel"><h2>Saved Sessions</h2>${sess.map(s=>`<p>${esc(s.test_name)} ${s.answered}/${s.total}<br><span class="muted">${esc(s.filename)}</span></p>`).join('')||'<p class="muted">No saved sessions.</p>'}</section></div>`;clearTimeout(state.dashTimer);state.dashTimer=setTimeout(()=>dashboard(),10000)}
function home(){let c=state.status.mysql_config||{};app.innerHTML=`<div class="grid"><section class="panel"><h2>Connect MySQL</h2><p class="muted">Local computer uses XAMPP/MySQL on this PC. Cloud computer uses a remote/cloud MySQL host.</p><div class="row"><select id="mysqlMode"><option value="local" ${c.mode!=='cloud'?'selected':''}>Local computer</option><option value="cloud" ${c.mode==='cloud'?'selected':''}>Cloud computer</option></select><input id="mysqlHost" value="${esc(c.host||'localhost')}" placeholder="Host, e.g. localhost or cloud-db.example.com"></div><div class="row"><input id="mysqlUser" value="${esc(c.user||'root')}" placeholder="MySQL user"><input id="mysqlDb" value="${esc(c.database||'mcq_db')}" placeholder="Database name"></div><div class="row"><input id="mysqlPw" type="password" placeholder="MySQL password"><button class="primary shrink" onclick="connect()">Connect</button></div></section><section class="panel"><h2>Status</h2><p>Project folder<br><span class="muted">${esc(state.status.app_dir)}</span></p><p>Marks CSV<br><span class="muted">${esc(state.status.marks_csv)}</span></p><p>Students CSV<br><span class="muted">${esc(state.status.students_csv)}</span></p></section></div>`}
async function connect(){try{let j=await api('/api/connect',{method:'POST',body:JSON.stringify({mode:$('#mysqlMode').value,host:$('#mysqlHost').value,user:$('#mysqlUser').value,database:$('#mysqlDb').value,password:$('#mysqlPw').value})});await refresh();home();app.insertAdjacentHTML('afterbegin',msg(j.message,'notice ok'))}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function loadTests(){state.tests=(await api('/api/tests')).tests}
async function admin(){let login=`<section class="panel"><h2>Admin Login</h2><div class="row"><input id="adminPw" type="password" placeholder="Admin password"><button class="primary shrink" onclick="adminLogin()">Login</button></div></section>`;if(!state.status.admin_ok){app.innerHTML=login;return}await loadTests();app.innerHTML=`<div class="split"><section class="panel"><h2>Tests</h2>${testsTable(true)}</section><section class="panel"><h2>Import Test</h2><p class="muted">Use one file, or add multiple question+answer parts for JEE/NEET style mocks.</p><div class="row"><input id="impName" placeholder="Test name"><input id="impId" placeholder="Custom test ID"></div><div class="row"><input id="correct" value="4" title="Correct marks"><input id="incorrect" value="-1" title="Incorrect marks"><input id="skipped" value="0" title="Skipped marks"></div><div class="row"><input id="testPw" type="password" placeholder="Optional test password"><select id="randomize"><option value="yes">Randomize for students</option><option value="no">Sequential for students</option></select></div><details open><summary>Single question file</summary><div class="row"><input id="file" type="file"><select id="answerKeyType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><div class="row"><input id="answerKeyFile" type="file" accept=".pdf,.csv,.json,.txt"><button onclick="parseAnswers()">Check Written Answers</button></div><textarea id="answersText" placeholder="Written answer key: 2,4,1,3 or Q1:2 Q2:4"></textarea><div class="row"><button onclick="upload('json')">Import JSON</button><button onclick="upload('csv')">Import CSV</button><button onclick="upload('pdf')">Import PDF</button></div></details><details open><summary>Multi-subject / merged mock test</summary><div class="row"><input id="partSubject" placeholder="Subject / part name, e.g. Physics"><select id="partQuestionType"><option value="pdf">Question PDF</option><option value="csv">Question CSV</option><option value="json">Question JSON</option><option value="txt">Written/Text</option></select></div><div class="row"><input id="partQuestionFile" type="file"><select id="partAnswerType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><input id="partAnswerFile" type="file" accept=".pdf,.csv,.json,.txt"><textarea id="partAnswers" placeholder="Written answer key for this part"></textarea><div class="row"><button onclick="addImportPart()">Add this question + answer file</button><button class="primary" onclick="batchImport()">Import Final Merged Test</button></div><div id="partsList" class="notice muted">No parts added yet.</div></details><h3>Written / Manual JSON</h3><textarea id="manual" placeholder='{"test_name":"Demo","questions":[{"question_text":"2+2?\\n1) 3\\n2) 4","correct_option":"2"}]}'></textarea><button onclick="manualImport()">Import Manual</button></section></div><section class="panel"><h2>Students</h2><div class="row"><input id="sid" placeholder="Stud ID"><input id="sname" placeholder="Name"><input id="spw" placeholder="Password"><button onclick="saveStudent()">Save Student</button></div><div id="students"></div></section><section class="panel"><h2>Admin Password</h2><div class="row"><input id="oldAdmin" type="password" placeholder="Current"><input id="newAdmin" type="password" placeholder="New"><button onclick="changeAdmin()">Change</button></div></section>`;renderImportParts();loadStudents()}
async function adminLogin(){try{await api('/api/admin/login',{method:'POST',body:JSON.stringify({password:$('#adminPw').value})});view('admin')}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
function testsTable(adminMode=false){return `<table><tr><th>ID</th><th>Name</th><th>Custom ID</th><th>Order</th><th></th></tr>${state.tests.map(t=>`<tr><td>${t.test_id}</td><td>${esc(t.name)}</td><td>${esc(t.id_str)}</td><td>${t.randomized?'Random':'Sequential'}</td><td>${adminMode?`<button onclick="toggleRand(${t.test_id},${!t.randomized})">Order</button> <button onclick="hist(${t.test_id})">History</button> <a href="/api/tests/${t.test_id}/history/export.csv">CSV</a> <a href="/api/tests/${t.test_id}/history/export.json">JSON</a> <button class="danger" onclick="delTest(${t.test_id})">Delete</button>`:`<button onclick="start(${t.test_id})">Start</button>`}</td></tr>`).join('')}</table><div id="hist"></div>`}
async function toggleRand(id,en){await api(`/api/tests/${id}/randomization`,{method:'POST',body:JSON.stringify({enabled:en})});admin()}
async function delTest(id){if(confirm('Delete this test?')){await api(`/api/tests/${id}`,{method:'DELETE'});admin()}}
async function hist(id){let rows=(await api(`/api/tests/${id}/history`)).rows;$('#hist').innerHTML='<h3>History</h3>'+table(rows)}
function table(rows){if(!rows.length)return '<p class="muted">No rows.</p>';let keys=Object.keys(rows[0]);return `<div class="table-scroll"><table><tr>${keys.map(k=>`<th>${esc(k)}</th>`).join('')}</tr>${rows.map(r=>`<tr>${keys.map(k=>`<td>${esc(r[k])}</td>`).join('')}</tr>`).join('')}</table></div>`}
function when(ts){return new Date((ts||0)*1000).toLocaleString()}
async function alertPane(){try{let e=(await api('/api/lockdown/events')).events||[];return `<section class="panel"><div class="row"><h2>Lockdown Update Pane</h2><button class="danger shrink" onclick="clearAlerts()">Clear</button></div>${e.length?e.slice().reverse().map(x=>`<div class="alertrow"><b>${esc(x.stud_id)}</b> ${esc(x.name)}<br><span>${esc(x.reason)} in ${esc(x.test)}</span><br><span class="muted">${when(x.time)}</span></div>`).join(''):'<p class="muted">No lockdown alerts.</p>'}</section>`}catch(e){return ''}}
async function clearAlerts(){await api('/api/lockdown/events',{method:'DELETE'});dashboard()}
function help(){app.innerHTML=`<section class="panel hero"><h2>Help</h2><p class="muted">Quick guide for import, testing, lockdown, marks, and themes.</p></section><div class="grid"><section class="panel"><h3>Admin</h3><p>Connect MySQL, login as admin, import tests, manage students, and watch the Lockdown Update Pane.</p></section><section class="panel"><h3>Imports</h3><p>Use a single PDF/CSV/JSON, or add multiple subject parts and then import one merged mock.</p></section><section class="panel"><h3>Students</h3><p>Students login with Stud ID and password, start/resume tests, and submit for marks.</p></section><section class="panel"><h3>Lockdown</h3><p>During a test, switching away from the test window sends an admin alert. Opening question images is allowed.</p></section></div>`}
function importOptions(fd){fd.append('test_name',$('#impName').value);fd.append('test_id_str',$('#impId').value);fd.append('correct',$('#correct').value);fd.append('incorrect',$('#incorrect').value);fd.append('skipped',$('#skipped').value);fd.append('test_password',$('#testPw').value);fd.append('randomize',$('#randomize').value);fd.append('answer_key_type',$('#answerKeyType')?.value||'written');fd.append('answers',$('#answersText')?.value||'');let ak=$('#answerKeyFile')?.files?.[0];if(ak)fd.append('answer_key_file',ak);return fd}
async function upload(kind){let fd=importOptions(new FormData()),file=$('#file').files[0];if(!file){app.insertAdjacentHTML('afterbegin',msg('Choose a question file first.','notice bad'));return}fd.append('file',file);try{let j=await api('/api/import/'+kind,{method:'POST',body:fd});app.insertAdjacentHTML('afterbegin',msg(`${j.message} ${j.questions} question(s), ${j.answers} answer(s).`));admin()}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function manualImport(){try{let data=JSON.parse($('#manual').value);Object.assign(data,{test_name:$('#impName').value||data.test_name,test_id_str:$('#impId').value,correct:$('#correct').value,incorrect:$('#incorrect').value,skipped:$('#skipped').value,test_password:$('#testPw').value,randomize:$('#randomize').value,answers:$('#answersText').value});let j=await api('/api/import/manual',{method:'POST',body:JSON.stringify(data)});app.insertAdjacentHTML('afterbegin',msg(j.message));admin()}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
function renderImportParts(){let box=$('#partsList');if(!box)return;box.innerHTML=state.importParts.length?state.importParts.map((p,i)=>`<p><b>${i+1}. ${esc(p.subject||'Part')}</b> ${esc(p.qfile.name)} + ${p.afile?esc(p.afile.name):'written key'} <button class="danger" onclick="removeImportPart(${i})">Remove</button></p>`).join(''):'No parts added yet.'}
function addImportPart(){let q=$('#partQuestionFile').files[0];if(!q){app.insertAdjacentHTML('afterbegin',msg('Choose the question file for this part.','notice bad'));return}state.importParts.push({subject:$('#partSubject').value,question_type:$('#partQuestionType').value,answer_type:$('#partAnswerType').value,qfile:q,afile:$('#partAnswerFile').files[0]||null,answers:$('#partAnswers').value});$('#partSubject').value='';$('#partQuestionFile').value='';$('#partAnswerFile').value='';$('#partAnswers').value='';renderImportParts()}
function removeImportPart(i){state.importParts.splice(i,1);renderImportParts()}
async function batchImport(){if(!state.importParts.length){app.insertAdjacentHTML('afterbegin',msg('Add at least one part first.','notice bad'));return}let fd=importOptions(new FormData());fd.append('parts',JSON.stringify(state.importParts.map(p=>({subject:p.subject,question_type:p.question_type,answer_type:p.answer_type,answers:p.answers}))));state.importParts.forEach((p,i)=>{fd.append('qfile_'+i,p.qfile);if(p.afile)fd.append('afile_'+i,p.afile)});try{let j=await api('/api/import/batch',{method:'POST',body:fd});state.importParts=[];app.insertAdjacentHTML('afterbegin',msg(`${j.message} Merged ${j.questions} question(s), ${j.answers} answer(s).`));admin()}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function parseAnswers(){try{let j=await api('/api/tools/parse-answers',{method:'POST',body:JSON.stringify({text:$('#answersText').value})});alert(`Found ${j.count} answer(s)`)}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function loadStudents(){if(!$('#sbirthdate')&&$('#spw'))$('#spw').insertAdjacentHTML('beforebegin','<input id="sbirthdate" type="date" title="Birthdate">');let rows=(await api('/api/students')).students;$('#students').innerHTML=`<div class="table-scroll"><table><tr><th>User ID</th><th>Name</th><th>Birthdate</th><th>Role</th><th>Password</th><th></th></tr>${rows.map(r=>`<tr><td>${esc(r['Stud ID'])}</td><td>${esc(r.Name)}</td><td>${esc(r.Birthdate||'')}</td><td><span class="pill">${esc(r.Role||'Student')}</span></td><td>${r.Password===' '?'(space)':'*'.repeat((r.Password||'').length)}</td><td><button onclick="delStudent('${encodeURIComponent(r['Stud ID'])}')">Delete</button></td></tr>`).join('')}</table></div>`}
async function saveStudent(){let j=await api('/api/students',{method:'POST',body:JSON.stringify({stud_id:$('#sid').value,name:$('#sname').value,birthdate:$('#sbirthdate')?.value||'',password:$('#spw').value,role:$('#srole')?.value||'Student'})});if(j.generated_password)alert('Account saved. Auto-generated password: '+j.generated_password);loadStudents()}
async function delStudent(id){await api('/api/students/'+id,{method:'DELETE'});loadStudents()}
async function changeAdmin(){await api('/api/admin/password',{method:'POST',body:JSON.stringify({current:$('#oldAdmin').value,new:$('#newAdmin').value})});alert('Admin password changed')}
async function student(){if(!state.status.student){app.innerHTML=`<section class="panel"><h2>Student Login</h2><div class="row"><input id="studId" placeholder="Stud ID"><input id="studPw" type="password" placeholder="Password"><button class="primary shrink" onclick="studentLogin()">Login</button></div></section>`;return}await loadTests();let sessions=(await api('/api/sessions')).sessions;app.innerHTML=`<section class="panel"><h2>Student</h2><p>Logged in as <b>${esc(state.status.student.name)}</b> <span class="muted">${esc(state.status.student.id)}</span></p></section><section class="panel"><h2>Available Tests</h2>${testsTable(false)}</section><section class="panel"><h2>Resume / Edit Saved Sessions</h2>${sessions.map(s=>`<p>${esc(s.test_name)} ${s.answered}/${s.total} <button onclick="openSession('${s.filename}')">Resume</button> <button class="danger" onclick="deleteSavedSession('${s.filename}')">Delete</button></p>`).join('')||'<p class="muted">No saved sessions.</p>'}</section><section class="panel"><h2>Change Password</h2><div class="row"><input id="curPw" type="password" placeholder="Current"><input id="newPw" type="password" placeholder="New"><button onclick="changeStudentPw()">Change</button></div></section>`}
async function studentLogin(){try{await api('/api/student/login',{method:'POST',body:JSON.stringify({stud_id:$('#studId').value,password:$('#studPw').value,role:$('#loginRole')?.value||'Student'})});view('workspace')}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function changeStudentPw(){await api('/api/student/password',{method:'POST',body:JSON.stringify({current:$('#curPw').value,new:$('#newPw').value})});alert('Password changed')}
async function start(id){let pw=prompt('Test password if required, otherwise leave blank')||'';try{let j=await api('/api/test/start',{method:'POST',body:JSON.stringify({test_id:id,test_password:pw})});openSession(j.session_file)}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function deleteSavedSession(file){if(confirm('Delete this saved session?')){await api('/api/sessions/'+encodeURIComponent(file),{method:'DELETE'});student()}}
async function openSession(file){let j=await api('/api/test/session/'+encodeURIComponent(file));state.session=j.session;state.current=state.session.current_index||0;test()}
function test(){if(!state.session){app.innerHTML='<section class="panel"><h2>Test</h2><p class="muted">Start or resume a test from the Student page.</p></section>';return}let s=state.session,q=s.questions[state.current];let reveal=s.submitted;let options=Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${reveal&&q.correct_option===k?'correct':''} ${reveal&&q.user_answer===k&&q.correct_option!==k?'wrong':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${reveal?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):[1,2,3,4].map(n=>`<button class="qbtn ${q.user_answer==String(n)?'on':''}" ${reveal?'disabled':''} onclick="answer('${n}')">${n}</button>`).join('');app.innerHTML=`<section class="panel lock"><div class="row"><h2>${esc(s.test_name)}</h2><span class="pill shrink">${s.answered}/${s.total}</span>${s.submitted?`<span class="pill ok shrink">Score ${s.score}</span>`:'<button class="primary shrink" onclick="lockdown()">Lockdown Mode</button>'}</div><p class="muted">Stay on this test screen. Switching apps/tabs notifies admin. Images are allowed.</p><div>${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel"><h3>Question ${state.current+1}</h3><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}<div class="row"><button onclick="answer(null)">Clear</button><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':''}</div></section>`}
async function answer(a){let file=state.session.filename;await api(`/api/test/session/${encodeURIComponent(file)}/answer`,{method:'POST',body:JSON.stringify({index:state.current,answer:a})});await openSession(file)}
async function submit(){if(confirm('Submit test now?')){let j=await api(`/api/test/session/${encodeURIComponent(state.session.filename)}/submit`,{method:'POST'});alert(`Score: ${j.score} / ${j.max_score}`);await openSession(state.session.filename)}}
function lockdown(){document.documentElement.requestFullscreen?.();app.insertAdjacentHTML('afterbegin',msg('Lockdown mode active. Stay on this screen.','notice ok'))}
async function reportLock(reason){if(!state.session||state.session.submitted||Date.now()<state.allowImageUntil||Date.now()-state.lastLockAlert<5000)return;state.lastLockAlert=Date.now();try{await api('/api/lockdown/events',{method:'POST',body:JSON.stringify({test:state.session.test_name,reason})})}catch(e){}}
function showImage(){state.allowImageUntil=Date.now()+4000;window.open(`/api/image/${encodeURIComponent(state.session.filename)}/${state.current}`,'_blank')}
async function marks(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.');return}let m=await api('/api/marks');let g=await api('/api/marks/graph').catch(()=>({columns:[],rows:[]}));app.innerHTML=`<section class="panel"><div class="row"><h2>Marks CSV</h2><div class="actions"><button class="primary" onclick="location.href='/api/marks/download'">Download Marks CSV</button><button onclick="location.href='/api/students/download'">Download Students CSV</button><button onclick="saveMarks()">Save JSON To CSV</button></div></div><details class="codebox"><summary>View / edit CSV code</summary><textarea id="marksJson">${esc(JSON.stringify(m,null,2))}</textarea></details></section><section class="panel graph-panel"><h2>Graph</h2>${chart(g)}</section>`}
function chart(g){let vals=[];(g.rows||[]).forEach(r=>Object.entries(r.scores||{}).forEach(([t,v])=>{if(v!==null)vals.push({label:r.student+' '+t,v})}));let max=Math.max(1,...vals.map(x=>Math.abs(x.v)));return vals.length?`<div class="chart">${vals.map(x=>`<div class="bar" title="${esc(x.label)}: ${x.v}" style="height:${Math.max(12,Math.abs(x.v)/max*360)}px"><span>${esc(x.label)} ${x.v}</span></div>`).join('')}</div>`:'<p class="muted">No graph data yet.</p>'}
async function saveMarks(){let m=JSON.parse($('#marksJson').value);await api('/api/marks',{method:'POST',body:JSON.stringify(m)});alert('Saved')}
function loginArt(title,copy){return `<section class="login-art"><span class="role-badge">Secure panel</span><h1>${title}</h1><p class="muted">${copy}</p><div class="orbit one"></div><div class="orbit two"></div><div class="sparkline"><i style="height:44%"></i><i></i><i></i><i></i><i></i><i></i></div></section>`}
function loginShell(role,copy,fields,button){return `<div class="login-stage">${loginArt(role,copy)}<section class="login-card"><span class="role-badge">${role}</span><h2>Login</h2><p class="muted">${copy}</p>${fields}<button class="primary" style="width:100%;margin-top:12px" onclick="${button}">Login</button></section></div>`}
function emptyState(text){return `<div class="empty-state">${esc(text)}</div>`}
function savedSessionRows(sessions){return sessions.map(s=>`<div class="notice"><b>${esc(s.test_name)}</b><br><span class="muted">${s.answered}/${s.total} answered</span><div class="actions" style="margin-top:8px"><button onclick="openSession('${s.filename}')">Resume</button><button class="danger" onclick="deleteSavedSession('${s.filename}')">Delete</button></div></div>`).join('')||emptyState('No saved sessions yet.')}
function showAdminToast(event){let old=$('.toast');if(old)old.remove();let box=document.createElement('div');box.className='toast';box.innerHTML=`<b>Lockdown alert</b><br>${esc(event.stud_id)} ${esc(event.name)}<br><span class="muted">${esc(event.reason)} in ${esc(event.test)}</span>`;document.body.appendChild(box);setTimeout(()=>box.remove(),7000);try{let ctx=new (window.AudioContext||window.webkitAudioContext)(),osc=ctx.createOscillator(),gain=ctx.createGain();osc.frequency.value=740;gain.gain.value=.05;osc.connect(gain);gain.connect(ctx.destination);osc.start();setTimeout(()=>{osc.stop();ctx.close()},180)}catch(e){}}
async function checkAdminAlerts(silent=false){if(!state.status?.admin_ok)return;try{let events=(await api('/api/lockdown/events')).events||[];let latest=events[events.length-1];if(!latest)return;let key=[latest.time,latest.stud_id,latest.reason,latest.test].join('|');if(!state.lastAdminAlertKey){state.lastAdminAlertKey=key;return}if(key!==state.lastAdminAlertKey){state.lastAdminAlertKey=key;if(!silent)showAdminToast(latest);if(location.hash!=='#dashboard')document.title='Lockdown Alert - MCQ-School Program'}}catch(e){}}
async function dashboard(){let d=(await api('/api/dashboard')).dashboard;let recent=d.recent_attempts||[];let sess=d.recent_sessions||[],alerts=state.status.admin_ok?await alertPane():'';app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Dynamic Dashboard</h2><p class="muted">Live counts, student activity, and lockdown alerts.</p></div><div class="mini-rings"></div></section>${alerts}<div class="grid"><section class="panel stat quick-card"><h3>Tests</h3><h1>${d.tests}</h1><p>${d.randomized} randomized, ${d.sequential} sequential</p></section><section class="panel stat quick-card"><h3>Students</h3><h1>${d.students}</h1><p>${d.marks_rows} marks row(s)</p></section><section class="panel stat quick-card"><h3>Attempts</h3><h1>${d.attempts}</h1><p>${d.incomplete_sessions} incomplete session(s)</p></section><section class="panel stat quick-card"><h3>Marks Tests</h3><h1>${d.marks_tests}</h1><p>${d.connected?'MySQL connected':'Connect MySQL for live DB counts'}</p></section></div><div class="split"><section class="panel"><h2>Recent Attempts</h2>${recent.length?table(recent):emptyState('No attempts yet.')}</section><section class="panel"><h2>Saved Sessions</h2>${sess.map(s=>`<p>${esc(s.test_name)} ${s.answered}/${s.total}<br><span class="muted">${esc(s.filename)}</span></p>`).join('')||emptyState('No saved sessions.')}</section></div>`;document.title='MCQ-School Program';clearTimeout(state.dashTimer);state.dashTimer=setTimeout(()=>dashboard(),10000)}
async function alertPane(){try{let e=(await api('/api/lockdown/events')).events||[];let newest=e[e.length-1];return `<section class="panel ${newest?'alert-banner':''}"><div class="row"><div><h2>Lockdown Notification Center</h2><p class="muted">This updates when a student leaves the test tab or opens another window.</p></div><button class="danger shrink" onclick="clearAlerts()">Clear</button></div>${e.length?e.slice().reverse().map((x,i)=>`<div class="alertrow ${i===0?'hot':''}"><b>${esc(x.stud_id)}</b> ${esc(x.name)}<br><span>${esc(x.reason)} in ${esc(x.test)}</span><br><span class="muted">${when(x.time)}</span></div>`).join(''):emptyState('No lockdown alerts.')}</section>`}catch(e){return ''}}
async function admin(){let login=loginShell('Admin Panel','Manage tests, students, imports, marks, and lockdown alerts from one animated control room.',`<input id="adminPw" type="password" placeholder="Admin password" onkeydown="if(event.key==='Enter')adminLogin()">`,'adminLogin()');if(!state.status.admin_ok){app.innerHTML=login;return}await loadTests();let alerts=await alertPane();app.innerHTML=`${alerts}<div class="split"><section class="panel quick-card"><h2>Tests</h2>${testsTable(true)}</section><section class="panel quick-card"><h2>Import Test</h2><p class="muted">Use one file, or add multiple question+answer parts for JEE/NEET style mocks.</p><div class="row"><input id="impName" placeholder="Test name"><input id="impId" placeholder="Custom test ID"></div><div class="row"><input id="correct" value="4" title="Correct marks"><input id="incorrect" value="-1" title="Incorrect marks"><input id="skipped" value="0" title="Skipped marks"></div><div class="row"><input id="testPw" type="password" placeholder="Optional test password"><select id="randomize"><option value="yes">Randomize for students</option><option value="no">Sequential for students</option></select></div><details open><summary>Single question file</summary><div class="row"><input id="file" type="file"><select id="answerKeyType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><div class="row"><input id="answerKeyFile" type="file" accept=".pdf,.csv,.json,.txt"><button onclick="parseAnswers()">Check Written Answers</button></div><textarea id="answersText" placeholder="Written answer key: 2,4,1,3 or Q1:2 Q2:4"></textarea><div class="row"><button onclick="upload('json')">Import JSON</button><button onclick="upload('csv')">Import CSV</button><button onclick="upload('pdf')">Import PDF</button></div></details><details open><summary>Multi-subject / merged mock test</summary><div class="row"><input id="partSubject" placeholder="Subject / part name, e.g. Physics"><select id="partQuestionType"><option value="pdf">Question PDF</option><option value="csv">Question CSV</option><option value="json">Question JSON</option><option value="txt">Written/Text</option></select></div><div class="row"><input id="partQuestionFile" type="file"><select id="partAnswerType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><input id="partAnswerFile" type="file" accept=".pdf,.csv,.json,.txt"><textarea id="partAnswers" placeholder="Written answer key for this part"></textarea><div class="row"><button onclick="addImportPart()">Add this question + answer file</button><button class="primary" onclick="batchImport()">Import Final Merged Test</button></div><div id="partsList" class="notice muted">No parts added yet.</div></details><h3>Written / Manual JSON</h3><textarea id="manual" placeholder='{"test_name":"Demo","questions":[{"question_text":"2+2?\\n1) 3\\n2) 4","correct_option":"2"}]}'></textarea><button onclick="manualImport()">Import Manual</button></section></div><section class="panel"><h2>Students</h2><div class="row"><input id="sid" placeholder="Stud ID"><input id="sname" placeholder="Name"><input id="spw" placeholder="Password"><button onclick="saveStudent()">Save Student</button></div><div id="students"></div></section><section class="panel"><h2>Admin Password</h2><div class="row"><input id="oldAdmin" type="password" placeholder="Current"><input id="newAdmin" type="password" placeholder="New"><button onclick="changeAdmin()">Change</button></div></section>`;renderImportParts();loadStudents()}
async function student(){return workspace()}
function test(){if(!state.session){app.innerHTML='<section class="panel"><h2>Test</h2><p class="muted">Start or resume a test from the Student page.</p></section>';return}let s=state.session,q=s.questions[state.current];let reveal=s.submitted;let pct=Math.round((s.answered||0)/Math.max(1,s.total||1)*100);let options=Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${reveal&&q.correct_option===k?'correct':''} ${reveal&&q.user_answer===k&&q.correct_option!==k?'wrong':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${reveal?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):[1,2,3,4].map(n=>`<button class="qbtn ${q.user_answer==String(n)?'on':''}" ${reveal?'disabled':''} onclick="answer('${n}')">${n}</button>`).join('');app.innerHTML=`<div class="test-shell"><section class="panel lock ${state.lockdownActive&&!s.submitted?'flash':''}"><div class="lock-status"><span class="lock-dot"></span><h2>${esc(s.test_name)}</h2></div><p class="muted">${s.submitted?'Submitted':'Lockdown watches tab/window switches and notifies admin.'}</p><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div><p><span class="pill">${s.answered}/${s.total} answered</span> ${s.submitted?`<span class="pill ok">Score ${s.score}</span>`:''}</p>${!s.submitted?'<button class="primary" onclick="lockdown()">Start Lockdown Mode</button>':''}<div class="question-map" style="margin-top:14px">${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel question-card"><h3>Question ${state.current+1}</h3><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}<div class="row"><button onclick="answer(null)">Clear</button><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':''}</div></section></div>`}
function lockdown(){state.lockdownActive=true;document.documentElement.requestFullscreen?.();app.insertAdjacentHTML('afterbegin',msg('Lockdown mode active. Admin will be notified if this window loses focus.','notice ok'));test()}
async function reportLock(reason){if(!state.session||state.session.submitted||Date.now()<state.allowImageUntil||Date.now()-state.lastLockAlert<5000)return;state.lastLockAlert=Date.now();try{await api('/api/lockdown/events',{method:'POST',body:JSON.stringify({test:state.session.test_name,reason})});app?.insertAdjacentHTML('afterbegin',msg('Admin has been notified: '+reason,'notice bad'))}catch(e){}}
Object.assign(themePresets,{
  midnight:{'--bg':'#0e1117','--panel':'#171b24','--line':'#303848','--text':'#f3f7fb','--muted':'#9faabc','--green':'#3ddc97','--blue':'#7aa7ff','--red':'#ff6470','--amber':'#f5c15d','--button':'#222838','--field':'#111722','--nav':'#121722','--top':'#151a24'},
  emerald:{'--bg':'#101613','--panel':'#f7fbf7','--line':'#cddbd1','--text':'#142019','--muted':'#607368','--green':'#168a5b','--blue':'#236f8e','--red':'#c83f4e','--amber':'#b7791f','--button':'#e8f1eb','--field':'#ffffff','--nav':'#e7f0ea','--top':'#fbfffc'},
  graphite:{'--bg':'#151515','--panel':'#222222','--line':'#3a3a3a','--text':'#f2f2f2','--muted':'#aaaaaa','--green':'#9fd356','--blue':'#65b8ff','--red':'#ff6b6b','--amber':'#ffd166','--button':'#2d2d2d','--field':'#181818','--nav':'#1d1d1d','--top':'#202020'}
});
function ui(){return JSON.parse(localStorage.getItem('mcq_ui_custom')||'{}')}
function saveUi(next){localStorage.setItem('mcq_ui_custom',JSON.stringify({...ui(),...next}));applyTheme()}
function currentTheme(){let saved=JSON.parse(localStorage.getItem('mcq_theme')||'{}');return {mode:saved.mode||'dark',colors:saved.colors||{}}}
function applyTheme(){let theme=currentTheme(),custom=ui(),colors={...themePresets[theme.mode],...theme.colors};Object.entries(colors).forEach(([k,v])=>document.documentElement.style.setProperty(k,v));document.documentElement.style.setProperty('--appFont',custom.font||'Segoe UI, Arial, sans-serif');document.documentElement.style.setProperty('--fontScale',custom.fontScale||1);document.documentElement.style.setProperty('--density',custom.density||1);document.documentElement.style.setProperty('--cardRadius',(custom.cardRadius||8)+'px');let brand=$('#appBrand');if(brand)brand.textContent=custom.appTitle||'MCQ-School Program';let tag=$('#appTag');if(tag)tag.textContent=custom.subtitle||'';let mode=$('#themeMode');if(mode)mode.value=theme.mode;[['cBg','--bg'],['cPanel','--panel'],['cText','--text'],['cAccent','--blue'],['cSuccess','--green'],['cNav','--nav'],['cLine','--line']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=colors[key]});[['appTitle','appTitle'],['subtitle','subtitle'],['dashTitle','dashTitle'],['adminTitle','adminTitle'],['studentTitle','studentTitle']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||''});[['fontScale','fontScale'],['density','density'],['cardRadius','cardRadius']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||({fontScale:1,density:1,cardRadius:8}[key])});let font=$('#fontFamily');if(font)font.value=custom.font||'Segoe UI, Arial, sans-serif'}
function saveTheme(mode,colors){localStorage.setItem('mcq_theme',JSON.stringify({mode,colors}))}
function setThemeMode(mode){saveTheme(mode,{});applyTheme()}
function setThemeColor(key,value){let theme=currentTheme();theme.colors[key]=value;saveTheme(theme.mode,theme.colors);applyTheme()}
function setPreset(mode){saveTheme(mode,{});customize()}
function resetCustomize(){localStorage.removeItem('mcq_theme');localStorage.removeItem('mcq_ui_custom');applyTheme();customize()}
function uiText(key,fallback){return ui()[key]||fallback}
async function view(name){clearTimeout(state.dashTimer);await refresh();({dashboard,home,admin,student,test,marks,customize})[name]()}
async function dashboard(){let d=(await api('/api/dashboard')).dashboard;let recent=d.recent_attempts||[];let sess=d.recent_sessions||[],alerts=state.status.admin_ok?await alertPane():'';app.innerHTML=`<section class="panel hero dash-hero"><div><h2>${esc(uiText('dashTitle','Dynamic Dashboard'))}</h2><p class="muted">Live counts, student activity, and lockdown alerts.</p></div><div class="mini-rings"></div></section>${alerts}<div class="grid"><section class="panel stat quick-card"><h3>Tests</h3><h1>${d.tests}</h1><p>${d.randomized} randomized, ${d.sequential} sequential</p></section><section class="panel stat quick-card"><h3>Students</h3><h1>${d.students}</h1><p>${d.marks_rows} marks row(s)</p></section><section class="panel stat quick-card"><h3>Attempts</h3><h1>${d.attempts}</h1><p>${d.incomplete_sessions} incomplete session(s)</p></section><section class="panel stat quick-card"><h3>Marks Tests</h3><h1>${d.marks_tests}</h1><p>${d.connected?'MySQL connected':'Connect MySQL for live DB counts'}</p></section></div><div class="split"><section class="panel"><h2>Recent Attempts</h2>${recent.length?table(recent):emptyState('No attempts yet.')}</section><section class="panel"><h2>Saved Sessions</h2>${sess.map(s=>`<p>${esc(s.test_name)} ${s.answered}/${s.total}<br><span class="muted">${esc(s.filename)}</span></p>`).join('')||emptyState('No saved sessions.')}</section></div>`;document.title='MCQ-School Program';clearTimeout(state.dashTimer);state.dashTimer=setTimeout(()=>dashboard(),10000)}
function customize(){let theme=currentTheme(),custom=ui();app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Customisation Panel</h2><p class="muted">Change the look, headings, fonts, spacing, and colour system for this app.</p></div><div class="mini-rings"></div></section><section class="custom-panel"><div class="panel"><h2>Themes</h2><div class="preset-row"><button class="preset-btn" onclick="setPreset('dark')">Dark</button><button class="preset-btn" onclick="setPreset('light')">Light</button><button class="preset-btn" onclick="setPreset('midnight')">Midnight</button><button class="preset-btn" onclick="setPreset('emerald')">Emerald</button><button class="preset-btn" onclick="setPreset('graphite')">Graphite</button></div><div class="control-grid" style="margin-top:12px"><label>Theme mode<select id="themeMode" onchange="setThemeMode(this.value)"><option value="dark">Dark</option><option value="light">Light</option><option value="midnight">Midnight</option><option value="emerald">Emerald</option><option value="graphite">Graphite</option></select></label><label>Font<select id="fontFamily" onchange="saveUi({font:this.value})"><option value="Segoe UI, Arial, sans-serif">Segoe UI</option><option value="Trebuchet MS, Arial, sans-serif">Trebuchet</option><option value="Verdana, Arial, sans-serif">Verdana</option><option value="Georgia, serif">Georgia</option><option value="Consolas, monospace">Consolas</option></select></label></div></div><div class="panel"><h2>Headings</h2><div class="control-grid"><label>App heading<input id="appTitle" placeholder="MCQ-School Program" oninput="saveUi({appTitle:this.value})"></label><label>Top subtitle<input id="subtitle" placeholder="" oninput="saveUi({subtitle:this.value})"></label><label>Dashboard heading<input id="dashTitle" placeholder="Dynamic Dashboard" oninput="saveUi({dashTitle:this.value})"></label><label>Admin login heading<input id="adminTitle" placeholder="Admin Panel" oninput="saveUi({adminTitle:this.value})"></label><label>Student login heading<input id="studentTitle" placeholder="Student Panel" oninput="saveUi({studentTitle:this.value})"></label></div></div><div class="panel"><h2>Colours</h2><div class="control-grid"><label>Background<input id="cBg" type="color" onchange="setThemeColor('--bg',this.value)"></label><label>Panels<input id="cPanel" type="color" onchange="setThemeColor('--panel',this.value)"></label><label>Text<input id="cText" type="color" onchange="setThemeColor('--text',this.value)"></label><label>Accent<input id="cAccent" type="color" onchange="setThemeColor('--blue',this.value)"></label><label>Buttons<input id="cSuccess" type="color" onchange="setThemeColor('--green',this.value)"></label><label>Navigation<input id="cNav" type="color" onchange="setThemeColor('--nav',this.value)"></label><label>Lines<input id="cLine" type="color" onchange="setThemeColor('--line',this.value)"></label></div></div><div class="panel"><h2>Layout</h2><div class="control-grid"><label>Font size<input id="fontScale" type="range" min=".85" max="1.25" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".85" max="1.35" step=".05" oninput="saveUi({density:this.value})"></label><label>Card roundness<input id="cardRadius" type="range" min="4" max="22" step="1" oninput="saveUi({cardRadius:this.value})"></label></div><div class="preview-strip" style="margin-top:14px"><div><b>Preview</b><p class="muted">Balanced cards and panels.</p></div><div><b>Accent</b><p class="ok">Active colour</p></div><div><b>Control</b><button class="primary">Button</button></div></div><button class="danger" style="margin-top:12px" onclick="resetCustomize()">Reset customisation</button></div></section>`;applyTheme()}
function loginShell(role,copy,fields,button){let title=role==='Admin Panel'?uiText('adminTitle',role):role==='Student Panel'?uiText('studentTitle',role):role;return `<div class="login-stage">${loginArt(title,copy)}<section class="login-card"><span class="role-badge">${esc(title)}</span><h2>Login</h2><p class="muted">${copy}</p>${fields}<button class="primary" style="width:100%;margin-top:12px" onclick="${button}">Login</button></section></div>`}
const APP_TITLE='MCQ-School Program';
function appTagline(){return ''}
function graphicBars(){return '<div class="sparkline front-bars"><i style="height:52%"></i><i></i><i></i><i></i><i></i><i></i></div>'}
function frontGraphic(title,copy,kind='tests'){return `<section class="panel front-hero ${kind}"><div><span class="role-badge">${kind==='marks'?'Marks':'Tests'}</span><h1>${esc(title)}</h1><p class="muted">${esc(copy)}</p></div><div class="front-orbit"><span></span><span></span>${graphicBars()}</div></section>`}
function cleanAppTitle(t){return !t||/pdf|mysql|v14/i.test(t)?APP_TITLE:t}
function applyTheme(){let theme=currentTheme(),custom=ui(),colors={...themePresets[theme.mode],...theme.colors},cleanTitle=cleanAppTitle(custom.appTitle);if(custom.appTitle&&custom.appTitle!==cleanTitle)saveUi({appTitle:cleanTitle});Object.entries(colors).forEach(([k,v])=>document.documentElement.style.setProperty(k,v));document.documentElement.style.setProperty('--appFont',custom.font||'Segoe UI, Arial, sans-serif');document.documentElement.style.setProperty('--fontScale',custom.fontScale||1);document.documentElement.style.setProperty('--density',custom.density||1);document.documentElement.style.setProperty('--cardRadius',(custom.cardRadius||8)+'px');let brand=$('#appBrand');if(brand)brand.textContent=cleanTitle;let tag=$('#appTag');if(tag){tag.textContent='';tag.classList.add('hidden')}let mode=$('#themeMode');if(mode)mode.value=theme.mode;[['cBg','--bg'],['cPanel','--panel'],['cText','--text'],['cAccent','--blue'],['cSuccess','--green'],['cNav','--nav'],['cLine','--line']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=colors[key]});[['appTitle','appTitle'],['dashTitle','dashTitle'],['adminTitle','adminTitle'],['studentTitle','studentTitle']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=key==='appTitle'?cleanTitle:(custom[key]||'')});[['fontScale','fontScale'],['density','density'],['cardRadius','cardRadius']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||({fontScale:1,density:1,cardRadius:8}[key])});let font=$('#fontFamily');if(font)font.value=custom.font||'Segoe UI, Arial, sans-serif'}
async function refresh(){state.status=await api('/api/status');let connected=!!state.status.mysql_connected;let conn=$('#conn');if(conn){conn.textContent=connected?'MySQL connected':'MySQL not connected';conn.className='pill '+(connected?'ok connected':'bad disconnected')}}
function loginShell(role,copy,fields,button){let title=role==='Admin Panel'?uiText('adminTitle',role):role==='Student Panel'?uiText('studentTitle',role):role;return `<div class="login-stage formal-login">${loginArt(title,copy)}<section class="login-card"><span class="role-badge">${esc(title)}</span><h2>Login</h2><p class="muted">${copy}</p><div class="login-fields">${fields}</div><button class="primary login-cta" onclick="${button}">Login</button></section></div>`}
function home(){let c=state.status.mysql_config||{};app.innerHTML=`${frontGraphic('Connect and prepare tests','Set up local or cloud MySQL, then move into admin or student workflows with a cleaner dashboard.','tests')}<div class="split home-grid"><section class="panel tall-card"><h2>Connect MySQL</h2><p class="muted">Local computer uses XAMPP/MySQL on this PC. Cloud computer uses a remote/cloud MySQL host.</p><div class="row"><select id="mysqlMode"><option value="local" ${c.mode!=='cloud'?'selected':''}>Local computer</option><option value="cloud" ${c.mode==='cloud'?'selected':''}>Cloud computer</option></select><input id="mysqlHost" value="${esc(c.host||'localhost')}" placeholder="Host, e.g. localhost or cloud-db.example.com"></div><div class="row"><input id="mysqlUser" value="${esc(c.user||'root')}" placeholder="MySQL user"><input id="mysqlDb" value="${esc(c.database||'mcq_db')}" placeholder="Database name"></div><div class="row"><input id="mysqlPw" type="password" placeholder="MySQL password"><button class="primary shrink" onclick="connect()">Connect</button></div></section><section class="panel tall-card"><h2>Status</h2><div class="status-list"><p>Project folder<br><span class="muted">${esc(state.status.app_dir)}</span></p><p>Marks CSV<br><span class="muted">${esc(state.status.marks_csv)}</span></p><p>Students CSV<br><span class="muted">${esc(state.status.students_csv)}</span></p></div></section></div>`}
function test(){if(!state.session){app.innerHTML=`${frontGraphic('Test Desk','Students can log in, start a test, resume work, and run lockdown mode from here.','tests')}<section class="panel front-card"><h2>Start from Student Login</h2><p class="muted">Open the Student panel, sign in with Stud ID and password, then choose a test.</p><button class="primary" onclick="view('student')">Go to Student Panel</button></section>`;return}let s=state.session,q=s.questions[state.current];let reveal=s.submitted;let pct=Math.round((s.answered||0)/Math.max(1,s.total||1)*100);let options=Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${reveal&&q.correct_option===k?'correct':''} ${reveal&&q.user_answer===k&&q.correct_option!==k?'wrong':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${reveal?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):[1,2,3,4].map(n=>`<button class="qbtn ${q.user_answer==String(n)?'on':''}" ${reveal?'disabled':''} onclick="answer('${n}')">${n}</button>`).join('');app.innerHTML=`<div class="test-shell"><section class="panel lock ${state.lockdownActive&&!s.submitted?'flash':''}"><div class="lock-status"><span class="lock-dot"></span><h2>${esc(s.test_name)}</h2></div><p class="muted">${s.submitted?'Submitted':'Lockdown watches tab/window switches and notifies admin.'}</p><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div><p><span class="pill">${s.answered}/${s.total} answered</span> ${s.submitted?`<span class="pill ok">Score ${s.score}</span>`:''}</p>${!s.submitted?'<button class="primary" onclick="lockdown()">Start Lockdown Mode</button>':''}<div class="question-map" style="margin-top:14px">${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel question-card"><h3>Question ${state.current+1}</h3><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}<div class="row"><button onclick="answer(null)">Clear</button><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':''}</div></section></div>`}
async function marks(){if(!state.status.admin_ok){app.innerHTML=`${frontGraphic('Marks Studio','View graphs, download CSV files, and manage marks after admin login.','marks')}<section class="panel front-card"><h2>Admin Login Required</h2><p class="muted">Marks are protected. Log in as admin to view, edit, and export records.</p><button class="primary" onclick="view('admin')">Go to Admin Panel</button></section>`;return}let m=await api('/api/marks');let g=await api('/api/marks/graph').catch(()=>({columns:[],rows:[]}));app.innerHTML=`${adminTabs()}<section class="panel"><div class="row"><h2>Marks CSV</h2><div class="actions"><button class="primary" onclick="location.href='/api/marks/download'">Download Marks CSV</button><button onclick="location.href='/api/students/download'">Download Students CSV</button><button onclick="saveMarks()">Save JSON To CSV</button></div></div><details class="codebox"><summary>View / edit CSV code</summary><textarea id="marksJson">${esc(JSON.stringify(m,null,2))}</textarea></details></section><section class="panel graph-panel"><h2>Graph</h2>${chart(g)}</section>`}
async function dashboard(){let d=(await api('/api/dashboard')).dashboard;let recent=d.recent_attempts||[];let sess=d.recent_sessions||[],alerts=state.status.admin_ok?await alertPane():'';app.innerHTML=`<section class="panel hero dash-hero"><div><h2>${esc(uiText('dashTitle','Dynamic Dashboard'))}</h2><p class="muted">Live counts, student activity, and lockdown alerts.</p></div><div class="mini-rings"></div></section>${alerts}<div class="grid"><section class="panel stat quick-card"><h3>Tests</h3><h1>${d.tests}</h1><p>${d.randomized} randomized, ${d.sequential} sequential</p></section><section class="panel stat quick-card"><h3>Students</h3><h1>${d.students}</h1><p>${d.marks_rows} marks row(s)</p></section><section class="panel stat quick-card"><h3>Attempts</h3><h1>${d.attempts}</h1><p>${d.incomplete_sessions} incomplete session(s)</p></section><section class="panel stat quick-card"><h3>Marks Tests</h3><h1>${d.marks_tests}</h1><p>${d.connected?'MySQL connected':'Connect MySQL for live DB counts'}</p></section></div><div class="split"><section class="panel"><h2>Recent Attempts</h2>${recent.length?table(recent):emptyState('No attempts yet.')}</section><section class="panel"><h2>Saved Sessions</h2>${sess.map(s=>`<p>${esc(s.test_name)} ${s.answered}/${s.total}<br><span class="muted">${esc(s.filename)}</span></p>`).join('')||emptyState('No saved sessions.')}</section></div>`;document.title=APP_TITLE;clearTimeout(state.dashTimer);state.dashTimer=setTimeout(()=>dashboard(),10000)}
function customize(){let theme=currentTheme(),custom=ui();app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Customisation Panel</h2><p class="muted">Change the look, headings, fonts, spacing, and colour system for this app.</p></div><div class="mini-rings"></div></section><section class="custom-panel"><div class="panel"><h2>Themes</h2><div class="preset-row"><button class="preset-btn" onclick="setPreset('dark')">Dark</button><button class="preset-btn" onclick="setPreset('light')">Light</button><button class="preset-btn" onclick="setPreset('midnight')">Midnight</button><button class="preset-btn" onclick="setPreset('emerald')">Emerald</button><button class="preset-btn" onclick="setPreset('graphite')">Graphite</button></div><div class="control-grid" style="margin-top:12px"><label>Theme mode<select id="themeMode" onchange="setThemeMode(this.value)"><option value="dark">Dark</option><option value="light">Light</option><option value="midnight">Midnight</option><option value="emerald">Emerald</option><option value="graphite">Graphite</option></select></label><label>Font<select id="fontFamily" onchange="saveUi({font:this.value})"><option value="Segoe UI, Arial, sans-serif">Segoe UI</option><option value="Trebuchet MS, Arial, sans-serif">Trebuchet</option><option value="Verdana, Arial, sans-serif">Verdana</option><option value="Georgia, serif">Georgia</option><option value="Consolas, monospace">Consolas</option></select></label></div></div><div class="panel"><h2>Headings</h2><div class="control-grid"><label>App heading<input id="appTitle" placeholder="${APP_TITLE}" oninput="saveUi({appTitle:this.value})"></label><label>Dashboard heading<input id="dashTitle" placeholder="Dynamic Dashboard" oninput="saveUi({dashTitle:this.value})"></label><label>Admin login heading<input id="adminTitle" placeholder="Admin Panel" oninput="saveUi({adminTitle:this.value})"></label><label>Student login heading<input id="studentTitle" placeholder="Student Panel" oninput="saveUi({studentTitle:this.value})"></label></div></div><div class="panel"><h2>Colours</h2><div class="control-grid"><label>Background<input id="cBg" type="color" onchange="setThemeColor('--bg',this.value)"></label><label>Panels<input id="cPanel" type="color" onchange="setThemeColor('--panel',this.value)"></label><label>Text<input id="cText" type="color" onchange="setThemeColor('--text',this.value)"></label><label>Accent<input id="cAccent" type="color" onchange="setThemeColor('--blue',this.value)"></label><label>Buttons<input id="cSuccess" type="color" onchange="setThemeColor('--green',this.value)"></label><label>Navigation<input id="cNav" type="color" onchange="setThemeColor('--nav',this.value)"></label><label>Lines<input id="cLine" type="color" onchange="setThemeColor('--line',this.value)"></label></div></div><div class="panel"><h2>Layout</h2><div class="control-grid"><label>Font size<input id="fontScale" type="range" min=".85" max="1.25" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".85" max="1.35" step=".05" oninput="saveUi({density:this.value})"></label><label>Card roundness<input id="cardRadius" type="range" min="4" max="22" step="1" oninput="saveUi({cardRadius:this.value})"></label></div><div class="preview-strip" style="margin-top:14px"><div><b>Preview</b><p class="muted">Balanced cards and panels.</p></div><div><b>Accent</b><p class="ok">Active colour</p></div><div class="control-preview"><b>Control</b><button class="primary">Button</button></div></div><button class="danger" style="margin-top:12px" onclick="resetCustomize()">Reset customisation</button></div></section>`;applyTheme()}
let testTimerInterval=null,testTimerSubmitting=false;
function timerText(seconds){if(seconds===null||seconds===undefined)return 'No limit';seconds=Math.max(0,Math.floor(seconds));let m=Math.floor(seconds/60),s=seconds%60;return `${m}:${String(s).padStart(2,'0')}`}
function timerBadge(s){return s.time_limit_minutes?`<span class="pill timer-pill">Time ${timerText(s.remaining_seconds)}</span>`:`<span class="pill">No timer</span>`}
function stopTestTimer(){if(testTimerInterval)clearInterval(testTimerInterval);testTimerInterval=null;testTimerSubmitting=false}
function startTestTimer(){stopTestTimer();if(!state.session||state.session.submitted||state.session.remaining_seconds===null||state.session.remaining_seconds===undefined)return;let end=Date.now()+Number(state.session.remaining_seconds||0)*1000;let tick=()=>{let left=Math.max(0,Math.ceil((end-Date.now())/1000)),el=$('#timerLive');if(el)el.textContent=timerText(left);if(left<=0&&!testTimerSubmitting){testTimerSubmitting=true;clearInterval(testTimerInterval);autoSubmitTimer()}};tick();testTimerInterval=setInterval(tick,1000)}
async function autoSubmitTimer(){try{let j=await api(`/api/test/session/${encodeURIComponent(state.session.filename)}/submit`,{method:'POST'});alert(`Time is over. Test auto-submitted. Score: ${j.score} / ${j.max_score}`);await openSession(state.session.filename)}catch(e){alert('Time is over. The test was submitted or locked by the server.');await openSession(state.session.filename)}}
async function setTestTimer(id,current=0){let raw=prompt('Set test time limit in minutes. Use 0 for no limit.',current||0);if(raw===null)return;let minutes=Math.max(0,parseInt(raw||'0',10)||0);await api(`/api/tests/${id}/timer`,{method:'POST',body:JSON.stringify({minutes})});await loadTests();admin()}
function testsTable(adminMode=false){return `<table><tr><th>ID</th><th>Name</th><th>Custom ID</th><th>Order</th><th>Timer</th><th></th></tr>${state.tests.map(t=>`<tr><td>${t.test_id}</td><td>${esc(t.name)}</td><td>${esc(t.id_str)}</td><td>${t.randomized?'Random':'Sequential'}</td><td>${t.time_limit_minutes?`${t.time_limit_minutes} min`:'No limit'}</td><td>${adminMode?`<button onclick="toggleRand(${t.test_id},${!t.randomized})">Order</button> <button onclick="setTestTimer(${t.test_id},${t.time_limit_minutes||0})">Timer</button> <button onclick="hist(${t.test_id})">History</button> <a href="/api/tests/${t.test_id}/history/export.csv">CSV</a> <a href="/api/tests/${t.test_id}/history/export.json">JSON</a> <button class="danger" onclick="delTest(${t.test_id})">Delete</button>`:`<button onclick="start(${t.test_id})">Start</button>`}</td></tr>`).join('')}</table><div id="hist"></div>`}
async function openSession(file){let j=await api('/api/test/session/'+encodeURIComponent(file));state.session=j.session;state.current=state.session.current_index||0;test()}
function test(){if(!state.session){stopTestTimer();app.innerHTML='<section class="panel"><h2>Test</h2><p class="muted">Start or resume a test from the Student page.</p></section>';return}let s=state.session,q=s.questions[state.current];let reveal=s.submitted,pct=Math.round((s.answered||0)/Math.max(1,s.total||1)*100);let options=Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${reveal&&q.correct_option===k?'correct':''} ${reveal&&q.user_answer===k&&q.correct_option!==k?'wrong':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${reveal?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):[1,2,3,4].map(n=>`<button class="qbtn ${q.user_answer==String(n)?'on':''}" ${reveal?'disabled':''} onclick="answer('${n}')">${n}</button>`).join('');let timer=s.submitted?timerBadge(s):(s.time_limit_minutes?`<span class="pill timer-pill">Time left <b id="timerLive">${timerText(s.remaining_seconds)}</b></span>`:timerBadge(s));app.innerHTML=`<section class="panel lock ${state.lockdownActive&&!s.submitted?'flash':''}"><div class="row"><h2>${esc(s.test_name)}</h2><span class="pill shrink">${s.answered}/${s.total}</span>${timer}${s.submitted?`<span class="pill ok shrink">Score ${s.score}</span>`:'<button class="primary shrink" onclick="lockdown()">Lockdown Mode</button>'}</div><p class="muted">${s.submitted?'Submitted':'Stay on this test screen. If the timer reaches zero, the test submits automatically.'}</p><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div><div>${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel question-card"><h3>Question ${state.current+1}</h3><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}<div class="row"><button onclick="answer(null)">Clear</button><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':''}</div></section>`;startTestTimer()}
async function answer(a){let file=state.session.filename;try{await api(`/api/test/session/${encodeURIComponent(file)}/answer`,{method:'POST',body:JSON.stringify({index:state.current,answer:a})})}catch(e){if(String(e.message).includes('Time is over'))alert(e.message)}await openSession(file)}
async function submit(){if(confirm('Submit test now?')){let j=await api(`/api/test/session/${encodeURIComponent(state.session.filename)}/submit`,{method:'POST'});alert(`Score: ${j.score} / ${j.max_score}`);await openSession(state.session.filename)}}
const styleFix=document.createElement('style');styleFix.textContent=`
.brand{font-size:18px;letter-spacing:0;font-weight:900}.tag.hidden{display:none!important}.timer-pill{border-color:var(--amber);background:color-mix(in srgb,var(--amber) 18%,var(--panel));color:var(--amber);font-weight:900}.pill.connected{border-color:var(--green);background:color-mix(in srgb,var(--green) 18%,var(--panel));color:var(--green);font-weight:800}.pill.disconnected{border-color:var(--red);background:color-mix(in srgb,var(--red) 18%,var(--panel));color:var(--red);font-weight:800}.top{grid-template-columns:auto auto 1fr auto;gap:16px}
.wrap{grid-template-columns:76px minmax(0,1fr);transition:grid-template-columns .24s ease}.main{transition:opacity .18s ease,transform .22s ease}.main.swap{opacity:.35;transform:translateY(8px) scale(.995)}nav{position:sticky;top:56px;align-self:start;height:calc(100vh - 56px);width:76px;z-index:12;gap:8px;padding:12px;background:linear-gradient(180deg,color-mix(in srgb,var(--nav) 94%,var(--blue)),var(--nav));box-shadow:inset -1px 0 0 var(--line),12px 0 32px #0000;overflow:hidden;transition:width .24s ease,box-shadow .24s ease,padding .24s ease}nav:hover,nav:focus-within,body.nav-pinned nav{width:238px;box-shadow:inset -1px 0 0 var(--line),18px 0 42px #0004}.side-pin{display:grid!important;grid-template-columns:38px 1fr!important;align-items:center;margin-bottom:4px!important}.side-pin .snav-icon{font-size:15px}nav:before{content:"MCQ";display:grid;place-items:center;width:52px;height:56px;border:1px solid color-mix(in srgb,var(--blue) 35%,var(--line));border-radius:var(--cardRadius);margin:2px 0 8px 0;font-size:18px;font-weight:900;color:var(--text);background:linear-gradient(135deg,color-mix(in srgb,var(--blue) 18%,var(--panel)),color-mix(in srgb,var(--green) 14%,var(--panel)));animation:navGlow 3.2s ease-in-out infinite;transition:width .24s ease,font-size .24s ease}nav:hover:before,nav:focus-within:before,body.nav-pinned nav:before{width:100%;font-size:24px}.side-rail{position:absolute;left:0;top:106px;bottom:12px;width:3px;background:linear-gradient(180deg,var(--blue),var(--green));opacity:.85;animation:railFlow 2.8s linear infinite}.side-pulse{position:absolute;right:12px;top:26px;width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 0 0 color-mix(in srgb,var(--green) 55%,transparent);animation:pulseDot 2s infinite}nav button{position:relative;display:grid!important;grid-template-columns:38px 1fr;align-items:center;gap:10px;min-height:42px;text-align:left;padding:7px 10px!important;font-weight:800;border-color:color-mix(in srgb,var(--line) 85%,var(--blue));background:color-mix(in srgb,var(--button) 92%,var(--panel));overflow:hidden;white-space:nowrap}nav button:hover{transform:translateX(3px);box-shadow:0 10px 24px #0002}.snav-icon{width:30px;height:30px;display:grid;place-items:center;border-radius:7px;background:color-mix(in srgb,var(--blue) 18%,var(--panel));border:1px solid color-mix(in srgb,var(--blue) 32%,var(--line));font-weight:900}.snav-label{opacity:0;transform:translateX(-8px);transition:opacity .18s ease,transform .2s ease}.snav-sub{display:block;font-size:10px;color:var(--muted);font-weight:700}.nav-badge{margin-left:auto;font-size:10px;color:var(--muted)}nav:hover .snav-label,nav:focus-within .snav-label,body.nav-pinned .snav-label{opacity:1;transform:none}nav button.is-active{border-color:var(--blue);background:linear-gradient(135deg,color-mix(in srgb,var(--blue) 22%,var(--button)),color-mix(in srgb,var(--green) 10%,var(--button)))}nav button.is-active .snav-icon{background:var(--blue);color:#07111f;box-shadow:0 0 0 3px color-mix(in srgb,var(--blue) 18%,transparent)}@keyframes navGlow{50%{box-shadow:0 0 24px color-mix(in srgb,var(--blue) 28%,transparent)}}@keyframes railFlow{from{filter:hue-rotate(0deg)}to{filter:hue-rotate(55deg)}}@keyframes pulseDot{70%{box-shadow:0 0 0 10px transparent}}@media(max-width:760px){.wrap{grid-template-columns:1fr}nav{position:relative;top:auto;width:100%;height:auto;display:grid;grid-template-columns:repeat(4,minmax(54px,1fr));padding:10px}nav:hover,nav:focus-within,body.nav-pinned nav{width:100%}nav:before,.side-rail,.side-pulse,.side-pin{display:none!important}nav button{grid-template-columns:1fr!important;justify-items:center;text-align:center}.snav-label{display:none}}
.login-stage.formal-login{max-width:1300px;gap:24px;align-items:stretch}.formal-login .login-art,.formal-login .login-card{min-height:540px}.formal-login .login-card{justify-content:flex-start;padding:28px;background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 98%,var(--green)),var(--panel));border-color:color-mix(in srgb,var(--green) 35%,var(--line))}.formal-login .login-card .role-badge{width:100%;justify-content:flex-start;margin-bottom:8px}.formal-login .login-card h2{font-size:34px;margin:0 0 18px}.formal-login .login-fields{margin-top:8px}.formal-login .login-card input{min-height:58px;font-size:18px}.login-cta{min-height:58px;font-size:18px;margin-top:16px!important;background:linear-gradient(135deg,var(--green),color-mix(in srgb,var(--blue) 28%,var(--green)))!important}.login-art h1{font-size:46px}.login-art p{font-size:18px;max-width:580px}
.panel{min-width:0;overflow:hidden}.split{grid-template-columns:minmax(0,1.35fr) minmax(280px,.65fr)}.table-scroll{max-width:100%;overflow-x:auto;overflow-y:hidden;padding-bottom:6px}.table-scroll table{min-width:760px;width:max-content}.table-scroll th,.table-scroll td{white-space:nowrap}.table-scroll td:nth-child(6),.table-scroll td:nth-child(7){white-space:normal;min-width:110px;max-width:160px}.table-scroll::-webkit-scrollbar{height:8px}.table-scroll::-webkit-scrollbar-thumb{background:color-mix(in srgb,var(--blue) 35%,var(--line));border-radius:999px}
.front-hero{min-height:260px;display:grid;grid-template-columns:1fr 340px;gap:20px;align-items:center;overflow:hidden}.front-hero h1{font-size:44px;margin:12px 0}.front-orbit{position:relative;min-height:220px}.front-orbit span{position:absolute;border:1px solid color-mix(in srgb,var(--blue) 30%,var(--line));border-radius:50%;animation:floaty 7s ease-in-out infinite}.front-orbit span:first-child{width:180px;height:180px;right:72px;top:10px}.front-orbit span:nth-child(2){width:110px;height:110px;right:8px;top:70px;animation-delay:-2s}.front-bars{left:0;right:0;bottom:0}.front-card{min-height:210px;display:grid;align-content:center;justify-items:start}
.home-grid .tall-card{min-height:360px}.status-list span{overflow-wrap:anywhere}.preview-strip .control-preview{display:flex;flex-direction:column;align-items:flex-start;gap:12px}.preview-strip .control-preview button{position:static;margin:0;align-self:flex-start}.custom-panel .panel{min-height:260px}
@media(max-width:900px){.front-hero{grid-template-columns:1fr}.front-orbit{min-height:160px}.formal-login .login-art,.formal-login .login-card{min-height:auto}.login-art h1,.front-hero h1{font-size:34px}}
.wrap{grid-template-columns:66px minmax(0,1fr)!important}.main{padding:22px 26px}.main.swap{opacity:.55;transform:translateY(4px)}nav{top:56px!important;width:66px!important;height:calc(100vh - 56px)!important;padding:10px 8px!important;gap:6px!important;background:linear-gradient(180deg,color-mix(in srgb,var(--nav) 96%,#000),color-mix(in srgb,var(--bg) 94%,var(--nav)))!important;border-right:1px solid color-mix(in srgb,var(--blue) 22%,var(--line))!important;box-shadow:inset -1px 0 0 color-mix(in srgb,var(--text) 4%,transparent)!important}nav:hover,nav:focus-within,body.nav-pinned nav{width:198px!important;box-shadow:14px 0 34px #0005!important}nav:before{width:48px!important;height:46px!important;margin:0 0 12px!important;border-radius:8px!important;font-size:14px!important;letter-spacing:.08em;background:linear-gradient(145deg,color-mix(in srgb,var(--blue) 18%,var(--nav)),color-mix(in srgb,var(--green) 10%,var(--nav)))!important;animation:none!important}nav:hover:before,nav:focus-within:before,body.nav-pinned nav:before{width:100%!important;font-size:15px!important}.side-pulse{right:8px!important;top:18px!important;width:7px!important;height:7px!important}.side-rail{top:72px!important;bottom:14px!important;width:2px!important;opacity:.65!important}nav button{min-height:40px!important;border:0!important;border-radius:8px!important;padding:6px 8px!important;grid-template-columns:34px 1fr!important;gap:9px!important;background:transparent!important;box-shadow:none!important;font-weight:650!important;letter-spacing:0!important;color:color-mix(in srgb,var(--text) 88%,var(--muted))!important}nav button:hover{background:color-mix(in srgb,var(--blue) 11%,transparent)!important;transform:translateX(2px)!important;box-shadow:none!important}.side-pin{order:20;margin-top:auto!important;border-top:1px solid var(--line)!important;padding-top:10px!important}.snav-icon{width:30px!important;height:30px!important;border-radius:8px!important;background:color-mix(in srgb,var(--panel) 88%,var(--nav))!important;border:1px solid color-mix(in srgb,var(--blue) 22%,var(--line))!important;font-size:12px!important}.snav-label{font-size:14px!important;font-weight:700!important;line-height:1.05!important}.snav-sub{font-size:10px!important;font-weight:600!important;margin-top:3px!important;color:color-mix(in srgb,var(--muted) 84%,var(--text))!important}nav button.is-active{background:linear-gradient(90deg,color-mix(in srgb,var(--blue) 18%,transparent),transparent)!important;color:var(--text)!important}nav button.is-active:before{content:"";position:absolute;left:0;top:9px;bottom:9px;width:3px;border-radius:99px;background:var(--blue)}nav button.is-active .snav-icon{background:color-mix(in srgb,var(--blue) 24%,var(--panel))!important;color:var(--text)!important;box-shadow:none!important}.admin-tabs{background:color-mix(in srgb,var(--panel) 96%,var(--nav));position:sticky;top:64px;z-index:4}.admin-tabs .actions{gap:8px}.admin-tabs button{min-height:34px;padding:7px 10px}@media(max-width:760px){.wrap{grid-template-columns:1fr!important}.main{padding:14px}nav{width:100%!important;height:auto!important;grid-template-columns:repeat(3,minmax(60px,1fr))!important}.side-pin{display:none!important}nav button{grid-template-columns:1fr!important}.snav-label{display:none!important}}
`;document.head.appendChild(styleFix);
setInterval(()=>checkAdminAlerts(),6000);
document.addEventListener('visibilitychange',()=>{if(document.hidden)reportLock('Student left the test tab')});
window.addEventListener('blur',()=>reportLock('Student opened another screen'));
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
let mcqAwayStarted=0,mcqSwitchCount=0;
async function security(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.','notice bad');return}let s=(await api('/api/security/dashboard')).security;app.innerHTML=`${adminTabs()}<section class="panel hero"><h2>Admin Security Dashboard</h2><p class="muted">Encryption, backups, login attempts, lockdown, and database security.</p></section><div class="grid"><section class="panel stat"><h3>Encryption</h3><h1>${s.encryption.enabled?'ON':'OFF'}</h1><p>${s.encryption.encrypted_files} encrypted file(s), ${s.encryption.bad_encrypted_files} bad file(s)</p></section><section class="panel stat"><h3>Last Backup</h3><h1>${s.last_backup.exists?'YES':'NO'}</h1><p>${s.last_backup.name||'No backup yet'}</p></section><section class="panel stat"><h3>Login Attempts</h3><h1>${s.login_attempt_count}</h1><p>${s.failed_login_count} failed</p></section><section class="panel stat"><h3>Database</h3><h1>${s.database.connected?'ON':'OFF'}</h1><p>${esc(s.database.host)} - ${esc(s.database.risk)}</p></section></div><section class="panel"><h2>Backup and Restore</h2><div class="actions"><button class="primary" onclick="createSecureBackup()">Create Secure Backup</button><button onclick="location.href='/api/security/export-plain.zip'">Export Plain CSV</button><label class="shrink"><input id="restoreFile" type="file" accept=".zip"> Restore Backup</label><button onclick="restoreSecureBackup()">Restore Backup</button><label class="shrink"><input id="importPrevFile" type="file" accept=".zip,.csv,.json"> Import Previous Data</label><button onclick="importPreviousData()">Import Previous Data</button></div></section><section class="panel"><h2>Login Attempts</h2>${table(s.login_attempts||[])}</section><section class="panel"><h2>Lockdown Report Per Student</h2>${table(s.lockdown_summary||[])}</section>`}
async function createSecureBackup(){let j=await api('/api/security/backup',{method:'POST'});alert(j.message+'\\n'+j.name);security()}
async function restoreSecureBackup(){let f=$('#restoreFile')?.files?.[0];if(!f){alert('Choose a backup ZIP first');return}let fd=new FormData();fd.append('file',f);let j=await api('/api/security/restore',{method:'POST',body:fd});alert(j.message)}
async function importPreviousData(){let f=$('#importPrevFile')?.files?.[0];if(!f){alert('Choose a ZIP, CSV, or JSON first');return}let fd=new FormData();fd.append('file',f);let j=await api('/api/security/import-previous',{method:'POST',body:fd});alert(j.message)}
async function roles(){let r=await api('/api/roles');app.innerHTML=`${adminTabs()}<section class="panel hero"><h2>Role Permissions</h2><p class="muted">Active role: ${esc(r.active_role)}</p></section><section class="panel">${table(r.roles)}</section>`}
function reports(){app.innerHTML=`${state.status?.admin_ok?adminTabs():''}<section class="panel hero"><h2>Reports</h2><p class="muted">Generate PDF reports for students, tests, weak topics, and leaderboard.</p></section><section class="panel"><div class="actions"><button class="primary" onclick="location.href='/api/reports/student.pdf'">Student Report Card</button><button onclick="location.href='/api/reports/test.pdf'">Test-wise Analysis</button><button onclick="location.href='/api/reports/weak.pdf'">Weak Topics</button><button onclick="location.href='/api/reports/leaderboard.pdf'">Class Leaderboard</button></div></section>`}
const offlinePolishStyle=document.createElement('style');offlinePolishStyle.textContent=`
.offline-panel{border-color:color-mix(in srgb,var(--blue) 35%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}.offline-flow{display:grid;grid-template-columns:repeat(2,minmax(260px,1fr));gap:14px;margin-top:14px}.offline-card{border:1px solid var(--line);border-radius:8px;padding:16px;background:color-mix(in srgb,var(--button) 62%,var(--panel));display:grid;gap:10px}.offline-card h3{margin:0}.offline-card p{margin:0}.offline-file{display:flex;align-items:center;justify-content:space-between;gap:10px;border:1px dashed color-mix(in srgb,var(--blue) 45%,var(--line));border-radius:8px;padding:10px;background:color-mix(in srgb,var(--field) 86%,transparent);min-height:48px}.offline-file input{display:none}.offline-file-name{color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.offline-status{margin-top:14px;min-height:52px;white-space:pre-wrap;border-style:dashed}.offline-card button{width:100%;min-height:44px}@media(max-width:820px){.offline-flow{grid-template-columns:1fr}}
`;document.head.appendChild(offlinePolishStyle);
function setOfflineFileName(){let f=$('#offlineSyncFile')?.files?.[0],el=$('#offlineFileName');if(el)el.textContent=f?f.name:'No JSON selected'}
function offlineSyncPanel(){return `<section class="panel offline-panel"><div><span class="role-badge">Offline Sync</span><h2>Offline Mode</h2><p class="muted">Download a package before going offline, then upload the saved JSON here when you return.</p></div><div class="offline-flow"><div class="offline-card"><h3>1. Download Package</h3><p class="muted">Creates a JSON package for offline test work.</p><button class="primary" onclick="downloadOfflinePackage()">Download Offline Package</button></div><div class="offline-card"><h3>2. Sync Saved Work</h3><p class="muted">Choose the offline JSON file and sync it back into this app.</p><label class="offline-file"><span>Choose JSON</span><span id="offlineFileName" class="offline-file-name">No JSON selected</span><input id="offlineSyncFile" type="file" accept=".json" onchange="setOfflineFileName()"></label><button onclick="syncOfflinePackage()">Sync Offline Data</button></div></div><pre id="offlineOut" class="notice offline-status">Waiting for an offline JSON file.</pre></section>`}
function offline(){app.innerHTML=`${state.status?.admin_ok?adminTabs():''}${offlineSyncPanel()}${state.status?.admin_ok?importTestPanel():'<section class="panel"><h2>Import Tests</h2><p class="muted">Admin login is required to import JSON, CSV, PDF, or answer-key files into the school app.</p><button class="primary" onclick="admin()">Go to Admin Login</button></section>'}`;if(state.status?.admin_ok)renderImportParts()}
async function downloadOfflinePackage(){let j=await api('/api/offline/export.json');let blob=new Blob([JSON.stringify(j.offline,null,2)],{type:'application/json'}),a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='mcq_offline_package.json';a.click();URL.revokeObjectURL(a.href)}
async function syncOfflinePackage(){let f=$('#offlineSyncFile')?.files?.[0];if(!f){alert('Choose offline JSON first');return}let txt=await f.text();let j=await api('/api/offline/sync',{method:'POST',body:txt});$('#offlineOut').textContent=j.message}
function adminTabs(){return `<section class="panel admin-tabs"><div class="actions"><button class="primary" onclick="admin()">Tests and Imports</button><button onclick="roleAdmin()">Accounts and Roles</button><button onclick="marks()">Marks</button><button onclick="security()">Security</button><button onclick="reports()">Reports</button><button onclick="offline()">Offline Sync</button></div></section>`}
function importTestPanel(){return `<section class="panel quick-card"><h2>Import Test</h2><p class="muted">Use JSON, CSV, PDF, or written questions, then attach the answer key as written text, PDF, CSV, or JSON.</p><div class="row"><input id="impName" placeholder="Test name"><input id="impId" placeholder="Custom test ID"></div><div class="row"><input id="correct" value="4" title="Correct marks"><input id="incorrect" value="-1" title="Incorrect marks"><input id="skipped" value="0" title="Skipped marks"></div><div class="row"><input id="testPw" type="password" placeholder="Optional test password"><select id="randomize"><option value="yes">Randomize for students</option><option value="no">Sequential for students</option></select></div><details open><summary>Single question file</summary><div class="row"><input id="file" type="file" accept=".json,.csv,.pdf,.txt"><select id="answerKeyType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><div class="row"><input id="answerKeyFile" type="file" accept=".pdf,.csv,.json,.txt"><button onclick="parseAnswers()">Check Written Answers</button></div><textarea id="answersText" placeholder="Written answer key: 2,4,1,3 or Q1:2 Q2:4"></textarea><div class="actions"><button onclick="upload('json')">Import JSON</button><button onclick="upload('csv')">Import CSV</button><button onclick="upload('pdf')">Import PDF</button></div></details><details><summary>Multi-subject / merged mock test</summary><div class="row"><input id="partSubject" placeholder="Subject / part name, e.g. Physics"><select id="partQuestionType"><option value="pdf">Question PDF</option><option value="csv">Question CSV</option><option value="json">Question JSON</option><option value="txt">Written/Text</option></select></div><div class="row"><input id="partQuestionFile" type="file" accept=".pdf,.csv,.json,.txt"><select id="partAnswerType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><input id="partAnswerFile" type="file" accept=".pdf,.csv,.json,.txt"><textarea id="partAnswers" placeholder="Written answer key for this part"></textarea><div class="actions"><button onclick="addImportPart()">Add this question + answer file</button><button class="primary" onclick="batchImport()">Import Final Merged Test</button></div><div id="partsList" class="notice muted">No parts added yet.</div></details><details><summary>Written / Manual JSON</summary><textarea id="manual" placeholder='{"test_name":"Demo","questions":[{"question_text":"2+2?\\n1) 3\\n2) 4","correct_option":"2"}]}'></textarea><button onclick="manualImport()">Import Manual</button></details></section>`}
function accountQuickPanel(){return `<section class="panel"><h2>Add Student / Teacher Record</h2><p class="muted">Admin can add CSV-backed users here; full role table stays in Accounts and Roles.</p><div class="row"><input id="sid" placeholder="User ID"><input id="sname" placeholder="Name"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary" onclick="saveStudent()">Save Account</button></div><div class="actions"><button onclick="roleAdmin()">Open Full Account CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button></div><div id="students"></div></section>`}
function adminPasswordPanel(){return `<section class="panel"><h2>Admin Password</h2><div class="row"><input id="oldAdmin" type="password" placeholder="Current"><input id="newAdmin" type="password" placeholder="New"><button onclick="changeAdmin()">Change</button></div></section>`}
async function roleAdmin(){if(!state.status.admin_ok||state.status.role!=='Admin'){app.innerHTML=msg('Only admin can assign account roles.','notice bad');return}app.innerHTML=`${adminTabs()}<section class="panel hero"><h2>Accounts and Roles</h2><p class="muted">Admin controls the CSV accounts here. Add user ID, password, and assign Student, Teacher, or Viewer/Parent.</p></section><section class="panel"><div class="row"><input id="sid" placeholder="User ID"><input id="sname" placeholder="Name"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary" onclick="saveStudent()">Save Account</button></div><div class="actions"><button onclick="location.href='/api/students/download'">All Accounts CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button><button onclick="location.href='/api/students/download?role=Viewer/Parent'">Viewer/Parent CSV</button><button onclick="roles()">Permission Matrix</button></div><div id="students"></div></section>`;loadStudents()}
async function workspace(){if(!state.status.student){app.innerHTML=loginShell('Workspace','Choose Student or Teacher, then log in with user ID and password.',`<select id="loginRole"><option>Student</option><option>Teacher</option></select><input id="studId" placeholder="User ID" style="margin-top:10px" onkeydown="if(event.key==='Enter')studentLogin()"><input id="studPw" type="password" placeholder="Password" style="margin-top:10px" onkeydown="if(event.key==='Enter')studentLogin()">`,'studentLogin()');return}let role=state.status.student.role||state.status.role||'Student';if(role==='Teacher')return teacherWorkspace();if(role==='Viewer/Parent')return viewerWorkspace();return studentWorkspace()}
async function teacherWorkspace(){await loadTests();app.innerHTML=`<section class="panel hero dash-hero"><div><span class="role-badge">Teacher Workspace</span><h2>Welcome, ${esc(state.status.student.name)}</h2><p class="muted">Teacher role can input tests directly here, review marks, and open reports.</p></div><div class="mini-rings"></div></section><section class="panel"><h2>Teacher Tools</h2><div class="actions"><button class="primary" onclick="workspace()">Tests and Imports</button><button onclick="marks()">Marks and Graphs</button><button onclick="reports()">PDF Reports</button><button onclick="offline()">Offline Sync</button></div></section><section class="panel"><h2>Tests</h2>${testsTable(true)}</section>${importTestPanel()}`;renderImportParts()}
async function viewerWorkspace(){app.innerHTML=`<section class="panel hero"><h2>Viewer / Parent Workspace</h2><p class="muted">This role is for viewing reports shared by the school. Test editing and student test-taking stay locked.</p></section><section class="panel"><div class="actions"><button onclick="reports()">Reports</button><button onclick="logout()">Logout</button></div></section>`}
async function studentWorkspace(){await loadTests();let sessions=(await api('/api/sessions')).sessions;let done=sessions.reduce((a,s)=>a+(s.answered||0),0),total=Math.max(1,sessions.reduce((a,s)=>a+(s.total||0),0)),pct=Math.round(done/total*100);app.innerHTML=`<section class="panel hero student-hero"><div><span class="role-badge">Student Workspace</span><h2>Welcome, ${esc(state.status.student.name)}</h2><p class="muted">Start tests, resume saved work, and manage your password.</p></div><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div></section><div class="split"><section class="panel quick-card"><h2>Available Tests</h2>${testsTable(false)}</section><section class="panel quick-card"><h2>Resume Sessions</h2>${savedSessionRows(sessions)}</section></div><section class="panel"><h2>Change Password</h2><div class="row"><input id="curPw" type="password" placeholder="Current"><input id="newPw" type="password" placeholder="New"><button onclick="changeStudentPw()">Change</button></div></section>`}
let adminBase=admin;admin=async function(){let login=loginShell('Admin Panel','Manage tests, imports, records, marks, security, and reports from one formal control room.',`<input id="adminPw" type="password" placeholder="Admin password" onkeydown="if(event.key==='Enter')adminLogin()">`,'adminLogin()');if(!state.status.admin_ok){app.innerHTML=login;return}await loadTests();let alerts=await alertPane();app.innerHTML=`${adminTabs()}${alerts}<section class="panel hero dash-hero"><div><span class="role-badge">Admin Control</span><h2>Tests and Imports</h2><p class="muted">Tests are full-width first. Import tools sit directly beneath, with account and password controls below.</p></div><div class="mini-rings"></div></section><section class="panel quick-card"><h2>Tests</h2>${testsTable(true)}</section>${importTestPanel()}<div class="split account-admin-grid">${accountQuickPanel()}${adminPasswordPanel()}</div>`;renderImportParts();loadStudents()}
// Main sidebar is intentionally small. Admin tools live inside Admin as subtabs.
function navMeta(label,view){let map={Dashboard:['D','Live overview'],MySQL:['DB','Connection'],Admin:['A','Admin tabs'],Workspace:['W','Login portal'],Customise:['C','Theme tools'],Help:['?','Guide'],Logout:['X','Sign out'],Home:['DB','Connection'],Student:['S','Old student'],Test:['T','Exam screen'],'Marks CSV':['M','Marks data'],Security:['SEC','Admin subtab'],Roles:['R','Admin subtab'],Reports:['PDF','Admin subtab'],Offline:['OFF','Admin subtab']};return map[label]||[(label||view||'?').slice(0,3).toUpperCase(),'']}
function enhanceSidebar(){let nav=document.querySelector('nav');if(!nav||nav.dataset.ready)return;nav.dataset.ready='1';nav.insertAdjacentHTML('afterbegin',`<span class="side-rail"></span><span class="side-pulse"></span><button class="side-pin" type="button" onclick="toggleSidebarPin()" title="Pin sidebar"><span class="snav-icon">PIN</span><span class="snav-label">Pin Menu<span class="snav-sub">Keep open</span></span></button>`);nav.querySelectorAll('button').forEach(btn=>{if(btn.classList.contains('side-pin'))return;let label=btn.textContent.trim(),onclick=btn.getAttribute('onclick')||'',m=onclick.match(/view\\('([^']+)'\\)/),view=m?m[1]:'';let meta=navMeta(label,view);btn.dataset.view=view;btn.title=label;btn.innerHTML=`<span class="snav-icon">${esc(meta[0])}</span><span class="snav-label">${esc(label)}<span class="snav-sub">${esc(meta[1])}</span></span>`})}
function toggleSidebarPin(){document.body.classList.toggle('nav-pinned')}
function markActiveNav(name){enhanceSidebar();localStorage.removeItem('mcq_sidebar_pinned');document.querySelectorAll('nav button').forEach(btn=>btn.classList.toggle('is-active',btn.dataset.view===name));let app=document.getElementById('app');if(app){app.classList.add('swap');setTimeout(()=>app.classList.remove('swap'),160)}}
let oldView=view;view=async function(name){markActiveNav(name);clearTimeout(state.dashTimer);await refresh();let extra={workspace,roleAdmin,security,roles,reports,offline};if(extra[name])return extra[name]();return oldView(name)}
function securityRows(rows){return (rows||[]).slice().reverse().map(x=>({time:when(x.time),kind:x.kind||'',identity:x.identity||'',status:x.status||(x.success?'Allowed':'Blocked'),reason:x.reason||'',ip:x.ip||''}))}
function lockdownRows(rows){return (rows||[]).slice().reverse().map(x=>({time:when(x.time),student:x.stud_id||'',name:x.name||'',test:x.test||'',severity:x.severity||'',reason:x.reason||'',switches:x.tab_switch_count||0,away_seconds:x.away_seconds||0,question:x.question_index||'',status:x.acknowledged?'Acknowledged':'Active'}))}
const backupPolishStyle=document.createElement('style');backupPolishStyle.textContent=`
.backup-panel{border-color:color-mix(in srgb,var(--green) 35%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--green)),var(--panel))}.backup-grid{display:grid;grid-template-columns:repeat(3,minmax(220px,1fr));gap:14px;margin-top:14px}.backup-card{border:1px solid var(--line);border-radius:8px;padding:14px;background:color-mix(in srgb,var(--button) 62%,var(--panel));display:grid;gap:10px;align-content:start}.backup-card h3{margin:0}.backup-card p{margin:0}.file-pick{display:flex;align-items:center;justify-content:space-between;gap:10px;border:1px dashed color-mix(in srgb,var(--blue) 45%,var(--line));border-radius:8px;padding:10px;background:color-mix(in srgb,var(--field) 86%,transparent);min-height:46px}.file-pick input{display:none}.file-name{color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.backup-card .primary,.backup-card button{width:100%}.backup-meta{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}@media(max-width:900px){.backup-grid{grid-template-columns:1fr}}
`;document.head.appendChild(backupPolishStyle);
function setPickedFile(inputId,labelId){let f=document.getElementById(inputId)?.files?.[0];let label=document.getElementById(labelId);if(label)label.textContent=f?f.name:'No file selected'}
function backupRestorePanel(s={}){let last=s.last_backup||{};return `<section class="panel backup-panel"><div class="row"><div><span class="role-badge">Data Safety</span><h2>Backup and Restore</h2><p class="muted">Create a full secure backup, export plain CSV data, or restore/import from a previous file.</p><div class="backup-meta"><span class="pill ${last.exists?'ok':''}">Last backup: ${esc(last.name||'None')}</span></div></div></div><div class="backup-grid"><div class="backup-card"><h3>Create Backup</h3><p class="muted">Save encrypted app data before big changes.</p><button class="primary" onclick="createSecureBackup()">Create Secure Backup</button><button onclick="location.href='/api/security/export-plain.zip'">Export Plain CSV ZIP</button></div><div class="backup-card"><h3>Restore Backup</h3><p class="muted">Use a secure backup ZIP made by this app.</p><label class="file-pick"><span>Choose ZIP</span><span id="restoreFileName" class="file-name">No file selected</span><input id="restoreFile" type="file" accept=".zip" onchange="setPickedFile('restoreFile','restoreFileName')"></label><button onclick="restoreSecureBackup()">Restore Selected Backup</button></div><div class="backup-card"><h3>Import Previous Data</h3><p class="muted">Bring in older ZIP, CSV, or JSON data.</p><label class="file-pick"><span>Choose File</span><span id="importPrevFileName" class="file-name">No file selected</span><input id="importPrevFile" type="file" accept=".zip,.csv,.json" onchange="setPickedFile('importPrevFile','importPrevFileName')"></label><button onclick="importPreviousData()">Import Selected Data</button></div></div></section>`}
security=async function(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.','notice bad');return}let s=(await api('/api/security/dashboard')).security;app.innerHTML=`${adminTabs()}<section class="panel hero"><h2>Admin Security Dashboard</h2><p class="muted">Lockdown alerts, notification history, and login tracking are saved for admin review.</p></section><div class="grid"><section class="panel stat"><h3>Active Alerts</h3><h1>${s.active_lockdown_alert_count||0}</h1><p>${s.lockdown_alert_count||0} total lockdown record(s)</p></section><section class="panel stat"><h3>Login Attempts</h3><h1>${s.login_attempt_count||0}</h1><p>${s.failed_login_count||0} failed or blocked</p></section><section class="panel stat"><h3>Encryption</h3><h1>${s.encryption.enabled?'ON':'OFF'}</h1><p>${s.encryption.encrypted_files} encrypted file(s), ${s.encryption.bad_encrypted_files} bad file(s)</p></section><section class="panel stat"><h3>Database</h3><h1>${s.database.connected?'ON':'OFF'}</h1><p>${esc(s.database.host)} - ${esc(s.database.risk)}</p></section></div><section class="panel"><h2>Admin Notification History</h2><div class="actions"><button class="danger" onclick="clearAlerts()">Acknowledge Active Alerts</button><button onclick="security()">Refresh</button></div>${table(lockdownRows(s.lockdown_events||[]))}</section><section class="panel"><h2>Login Attempt Tracking</h2>${table(securityRows(s.login_attempts||[]))}</section><section class="panel"><h2>Account Risk Summary</h2>${table(s.login_attempt_summary||[])}</section><section class="panel"><h2>Lockdown Report Per Student</h2>${table(s.lockdown_summary||[])}</section>${backupRestorePanel(s)}`}
alertPane=async function(){try{let e=(await api('/api/lockdown/events?active=1&limit=20')).events||[],newest=e[e.length-1];return `<section class="panel ${newest?'alert-banner':''}"><div class="row"><div><h2>Lockdown Notification Center</h2><p class="muted">Active alerts show here. Full history stays in Admin > Security.</p></div><button class="danger shrink" onclick="clearAlerts()">Acknowledge</button></div>${e.length?e.slice().reverse().map((x,i)=>`<div class="alertrow ${i===0?'hot':''}"><b>${esc(x.stud_id)}</b> ${esc(x.name)} <span class="pill">${esc(x.severity||'Medium')}</span><br><span>${esc(x.reason)} in ${esc(x.test)}</span><br><span class="muted">${when(x.time)} - switches ${esc(x.tab_switch_count||0)}, away ${esc(x.away_seconds||0)}s</span></div>`).join(''):emptyState('No active lockdown alerts.')}</section>`}catch(e){return ''}}
clearAlerts=async function(){await api('/api/lockdown/events',{method:'DELETE'});if(typeof security==='function'&&document.body.textContent.includes('Admin Security Dashboard'))security();else dashboard()}
function lockdownPayload(reason){if(document.hidden||!document.hasFocus()){mcqSwitchCount++;if(!mcqAwayStarted)mcqAwayStarted=Date.now()}let away=mcqAwayStarted?Math.round((Date.now()-mcqAwayStarted)/1000):0;return {test:state.session?.test_name||'',reason,tab_switch_count:mcqSwitchCount,away_seconds:away,screenshot_warning:true,question_index:(state.current||0)+1,session_file:state.session?.filename||'',lockdown_active:!!state.lockdownActive}}
let oldReportLock=reportLock;reportLock=async function(reason){if(!state.session||state.session.submitted||Date.now()<state.allowImageUntil||Date.now()-state.lastLockAlert<5000)return;state.lastLockAlert=Date.now();try{await api('/api/lockdown/events',{method:'POST',body:JSON.stringify(lockdownPayload(reason))});app?.insertAdjacentHTML('afterbegin',msg('Admin notified: '+reason+' Switches: '+mcqSwitchCount,'notice bad'))}catch(e){}}
function lockdownGuard(reason,event){if(!state.session||state.session.submitted)return;if(event)event.preventDefault();reportLock(reason)}
lockdown=function(){state.lockdownActive=true;mcqSwitchCount=0;mcqAwayStarted=0;document.documentElement.requestFullscreen?.();app.insertAdjacentHTML('afterbegin',msg('Strong lockdown active. Fullscreen, tab switch, copy/paste, right click, print, and reload attempts are reported.','notice ok'));test()}
document.addEventListener('visibilitychange',()=>{if(document.hidden){mcqAwayStarted=Date.now();reportLock('Student left the test tab')}else{mcqAwayStarted=0}});
window.addEventListener('blur',()=>reportLock('Student opened another screen'));
document.addEventListener('fullscreenchange',()=>{if(state.lockdownActive&&state.session&&!state.session.submitted&&!document.fullscreenElement)reportLock('Student exited fullscreen lockdown')});
document.addEventListener('contextmenu',e=>lockdownGuard('Right click attempted during test',e));
document.addEventListener('copy',e=>lockdownGuard('Copy attempted during test',e));
document.addEventListener('cut',e=>lockdownGuard('Cut attempted during test',e));
document.addEventListener('paste',e=>lockdownGuard('Paste attempted during test',e));
window.addEventListener('beforeprint',()=>reportLock('Print attempted during test'));
window.addEventListener('beforeunload',e=>{if(state.session&&!state.session.submitted){reportLock('Reload or close attempted during test');e.preventDefault();e.returnValue=''}});
document.addEventListener('keydown',e=>{let k=(e.key||'').toLowerCase();if(!state.session||state.session.submitted)return;if((e.ctrlKey&&['p','s','u','r','w','t','n'].includes(k))||k==='f12'||(e.ctrlKey&&e.shiftKey&&['i','j','c'].includes(k)))lockdownGuard('Restricted keyboard shortcut attempted: '+(e.key||''),e)},true);
Object.assign(themePresets,{
  ocean:{'--bg':'#071418','--panel':'#10242b','--line':'#24505c','--text':'#eef9fb','--muted':'#9bc2cb','--green':'#35d0a2','--blue':'#48bfe3','--red':'#ff6b7a','--amber':'#ffd166','--button':'#17333b','--field':'#0a1d23','--nav':'#0b1b21','--top':'#0d2027'},
  plum:{'--bg':'#17111a','--panel':'#241b28','--line':'#46324d','--text':'#fbf5ff','--muted':'#beaac9','--green':'#5ee0a0','--blue':'#d08cff','--red':'#ff6f91','--amber':'#f7c76d','--button':'#302238','--field':'#1a1320','--nav':'#1c1422','--top':'#211727'},
  sunrise:{'--bg':'#fff8f1','--panel':'#ffffff','--line':'#ead8c7','--text':'#2b2118','--muted':'#796a5e','--green':'#2f9e73','--blue':'#4f7cff','--red':'#d64550','--amber':'#d4872c','--button':'#f4eadf','--field':'#fffdf9','--nav':'#f7eee5','--top':'#ffffff'},
  contrast:{'--bg':'#050505','--panel':'#111111','--line':'#4a4a4a','--text':'#ffffff','--muted':'#d0d0d0','--green':'#00e676','--blue':'#40c4ff','--red':'#ff5252','--amber':'#ffd740','--button':'#1e1e1e','--field':'#070707','--nav':'#0d0d0d','--top':'#0f0f0f'}
});
const polishStyle=document.createElement('style');polishStyle.textContent=`
:root{--motionSpeed:1;--glass:0;--controlSize:1}body{background:linear-gradient(180deg,color-mix(in srgb,var(--top) 16%,transparent),transparent 260px),var(--bg);scroll-behavior:smooth}.panel,.notice,.review-card,.weak-item,.login-card,input,select,textarea,button{transition-duration:calc(.18s * var(--motionSpeed))}.panel{box-shadow:0 1px 0 color-mix(in srgb,var(--text) 4%,transparent),0 18px 42px color-mix(in srgb,#000 14%,transparent)}.panel:hover{transform:translateY(calc(-2px * var(--motionSpeed)))}button:active{transform:translateY(1px) scale(.99)}.qbtn.on,.pill.ok,.practice-chip,.exam-chip{animation:softPop calc(.24s * var(--motionSpeed)) ease}.settings-shell{display:grid;grid-template-columns:minmax(210px,.26fr) minmax(0,1fr);gap:14px}.settings-menu{position:sticky;top:78px;align-self:start}.settings-menu button{width:100%;margin-bottom:8px}.settings-section{display:grid;gap:14px}.setting-band{display:grid;grid-template-columns:repeat(2,minmax(220px,1fr));gap:14px}.setting-band section.panel:has(input[type=checkbox]){display:grid;align-content:start;gap:10px}.setting-band section.panel:has(input[type=checkbox]) label{display:flex;align-items:center;justify-content:space-between;gap:14px;margin:0;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--button) 58%,transparent);color:var(--text);font-weight:700}.setting-band section.panel:has(input[type=checkbox]) label:hover{border-color:color-mix(in srgb,var(--blue) 46%,var(--line));background:color-mix(in srgb,var(--blue) 10%,var(--button))}.setting-band input[type=checkbox]{appearance:none!important;width:44px!important;height:24px!important;min-height:24px!important;flex:0 0 44px;padding:0!important;border-radius:999px!important;border:1px solid color-mix(in srgb,var(--muted) 65%,var(--line))!important;background:color-mix(in srgb,var(--field) 86%,#000)!important;position:relative;box-shadow:none!important;cursor:pointer}.setting-band input[type=checkbox]:before{content:"";position:absolute;width:18px;height:18px;left:2px;top:2px;border-radius:50%;background:var(--muted);transition:transform .18s,background .18s}.setting-band input[type=checkbox]:checked{border-color:var(--green)!important;background:color-mix(in srgb,var(--green) 34%,var(--field))!important}.setting-band input[type=checkbox]:checked:before{transform:translateX(20px);background:var(--green)}.theme-tile{min-height:68px;text-align:left;border-left:5px solid var(--blue)}.theme-tile b{display:block}.color-row{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:10px}.color-row label{display:grid;gap:6px;color:var(--muted);font-size:12px}.color-row input{height:42px;padding:3px}.top,.panel,.login-card{backdrop-filter:blur(calc(10px * var(--glass)))}button,input,select,textarea{min-height:calc(38px * var(--controlSize))}.reduce-motion *,body.reduce-motion *{animation:none!important;transition:none!important}.compact-mode .panel{padding:10px}.focus-mode nav,.focus-mode .themebar{opacity:.22}.focus-mode nav:hover,.focus-mode .themebar:hover{opacity:1}@keyframes softPop{from{transform:scale(.98);opacity:.65}to{transform:none;opacity:1}}@media(max-width:980px){.settings-shell{grid-template-columns:1fr}.settings-menu{position:relative;top:auto;display:grid;grid-template-columns:repeat(3,minmax(110px,1fr));gap:8px}.settings-menu button{margin:0}.setting-band,.color-row{grid-template-columns:repeat(2,minmax(150px,1fr))}.main{padding:16px!important}.test-clean,.test-shell{grid-template-columns:1fr!important}.grid{grid-template-columns:repeat(2,minmax(160px,1fr))!important}}@media(max-width:620px){.top{position:relative!important;grid-template-columns:1fr!important}.themebar{width:100%;display:grid!important;grid-template-columns:1fr 1fr}.themebar button{width:100%}.main{padding:10px!important}.grid,.split,.setting-band,.color-row,.settings-menu,.review-grid{grid-template-columns:1fr!important}.panel{margin-bottom:10px}.actions,.row{gap:7px}.actions>*{flex:1 1 130px}table{font-size:12px}.question-map{max-height:156px;overflow:auto}.login-art{display:none}}`;
document.head.appendChild(polishStyle);
function setUiFlag(key,val){let next={};next[key]=val;saveUi(next);applyTheme()}
function applyPolishFlags(){let custom=ui();document.documentElement.style.setProperty('--motionSpeed',custom.motion==='reduced'?0:custom.motion==='lively'?1.35:1);document.documentElement.style.setProperty('--glass',custom.glass?1:0);document.documentElement.style.setProperty('--controlSize',custom.controlSize||1);document.documentElement.style.setProperty('--hoverLift',(custom.hoverLift??2)+'px');document.documentElement.style.setProperty('--shadowDepth',custom.shadowDepth||1);document.documentElement.style.setProperty('--bgGlow',custom.bgGlow||1);document.documentElement.style.setProperty('--headingScale',custom.headingScale||1);document.body.classList.toggle('reduce-motion',custom.motion==='reduced');document.body.classList.toggle('compact-mode',custom.densityMode==='compact');document.body.classList.toggle('focus-mode',!!custom.focusMode);document.body.classList.toggle('no-panel-hover',custom.panelHover==='off');document.body.classList.toggle('no-button-bounce',custom.buttonBounce==='off');document.body.classList.toggle('table-compact',custom.tableDensity==='compact');document.body.classList.toggle('sticky-topbar',custom.stickyTopbar==='yes')}
let oldApplyThemeForSettings=applyTheme;applyTheme=function(){oldApplyThemeForSettings();applyPolishFlags()}
function themeButtons(){return ['dark','light','midnight','emerald','graphite','ocean','plum','sunrise','contrast'].map(x=>`<button class="theme-tile" onclick="setPreset('${x}')"><b>${x[0].toUpperCase()+x.slice(1)}</b><span class="muted">Apply preset</span></button>`).join('')}
function settingsPage(){let custom=ui(),theme=currentTheme();app.innerHTML=`<section class="panel hero dash-hero"><div><span class="role-badge">Settings</span><h2>App Settings</h2><p class="muted">Themes, animation, colours, layout, and mobile comfort live here.</p></div><div class="mini-rings"></div></section><section class="settings-section settings-main">${themeStudioPanel(custom,true)}${customizationMotionPanel(custom)}${colorStudioPanel()}<div class="setting-band"><section class="panel"><h2>Layout</h2><div class="control-grid"><label>Font<select id="fontFamily" onchange="saveUi({font:this.value})"><option value="Segoe UI, Arial, sans-serif">Segoe UI</option><option value="Trebuchet MS, Arial, sans-serif">Trebuchet</option><option value="Verdana, Arial, sans-serif">Verdana</option><option value="Georgia, serif">Georgia</option><option value="Consolas, monospace">Consolas</option></select></label><label>Font size<input id="fontScale" type="range" min=".85" max="1.3" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".8" max="1.4" step=".05" oninput="saveUi({density:this.value})"></label><label>Control size<input id="controlSize" type="range" min=".9" max="1.25" step=".05" oninput="saveUi({controlSize:this.value})"></label><label>Card radius<input id="cardRadius" type="range" min="4" max="22" step="1" oninput="saveUi({cardRadius:this.value})"></label></div></section><section class="panel"><h2>Mobile / Tablet</h2><label><input type="checkbox" ${custom.densityMode==='compact'?'checked':''} onchange="setUiFlag('densityMode',this.checked?'compact':'normal')"> Compact panels</label><label><input type="checkbox" ${custom.focusMode?'checked':''} onchange="setUiFlag('focusMode',this.checked)"> Focus mode</label><label><input type="checkbox" ${custom.glass?'checked':''} onchange="setUiFlag('glass',this.checked)"> Soft glass panels</label><p class="muted">These settings are saved per user/browser on this computer.</p></section></div></section>`;applyTheme();fillCustomizeValues(custom,theme);syncColorHexes()}
function motionButtons(custom){return `<div class="motion-segment custom-motion"><button class="${custom.motion==='normal'||!custom.motion?'is-active':''}" onclick="saveUi({motion:'normal'});customize()">Normal</button><button class="${custom.motion==='lively'?'is-active':''}" onclick="saveUi({motion:'lively'});customize()">Better</button><button class="${custom.motion==='reduced'?'is-active':''}" onclick="saveUi({motion:'reduced'});customize()">Reduce</button></div>`}
function customizationMotionPanel(custom){return `<div class="panel custom-motion-panel custom-wide"><div class="custom-panel-head"><div><span class="settings-menu-kicker">Animation</span><h2>Animation and Motion</h2><p class="muted">Choose how lively the app feels before adjusting colours and layout.</p></div><span class="pill">${custom.motion==='lively'?'Better animations':custom.motion==='reduced'?'Reduced motion':'Normal motion'}</span></div>${motionButtons(custom)}<div class="control-grid motion-options" style="margin-top:12px"><label>Hover lift<input id="hoverLift" type="range" min="0" max="6" step="1" oninput="saveUi({hoverLift:this.value})"></label><label>Panel hover<select id="panelHover" onchange="setUiFlag('panelHover',this.value)"><option value="on">On</option><option value="off">Off</option></select></label><label>Button press<select id="buttonBounce" onchange="setUiFlag('buttonBounce',this.value)"><option value="on">Soft press</option><option value="off">Static</option></select></label><label>Background glow<input id="bgGlow" type="range" min="0" max="1.8" step=".1" oninput="saveUi({bgGlow:this.value})"></label></div></div>`}
function fillCustomizeValues(custom,theme){let colors={...themePresets[theme.mode],...theme.colors};[['cBg','--bg'],['cPanel','--panel'],['cText','--text'],['cMuted','--muted'],['cAccent','--blue'],['cSuccess','--green'],['cAmber','--amber'],['cRed','--red'],['cNav','--nav'],['cTop','--top'],['cLine','--line'],['cField','--field']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=colors[key]});[['fontScale','fontScale'],['density','density'],['cardRadius','cardRadius'],['controlSize','controlSize'],['hoverLift','hoverLift'],['bgGlow','bgGlow'],['shadowDepth','shadowDepth'],['headingScale','headingScale']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||({fontScale:1,density:1,cardRadius:8,controlSize:1,hoverLift:2,bgGlow:1,shadowDepth:1,headingScale:1}[key])});[['appTitle','appTitle'],['dashTitle','dashTitle'],['adminTitle','adminTitle'],['studentTitle','studentTitle']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||''});let font=$('#fontFamily');if(font)font.value=custom.font||'Segoe UI, Arial, sans-serif';[['themeMode',theme.mode||'dark'],['glassMode',custom.glass?'yes':'no'],['densityMode',custom.densityMode||'normal'],['focusMode',custom.focusMode?'yes':'no'],['panelHover',custom.panelHover||'on'],['buttonBounce',custom.buttonBounce||'on'],['tableDensity',custom.tableDensity||'comfortable'],['stickyTopbar',custom.stickyTopbar||'no']].forEach(([id,val])=>{let el=$('#'+id);if(el)el.value=val})}
customize=function(){let theme=currentTheme(),custom=ui();app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Customisation Panel</h2><p class="muted">Themes, animation, colours, typography, spacing, and page comfort for this app.</p></div><div class="mini-rings"></div></section><section class="custom-panel custom-panel-upgraded"><div class="panel custom-wide"><h2>Themes</h2><div class="preset-row">${themeButtons()}</div><div class="control-grid" style="margin-top:12px"><label>Theme mode<select id="themeMode" onchange="setThemeMode(this.value);customize()"><option value="dark">Dark</option><option value="light">Light</option><option value="midnight">Midnight</option><option value="emerald">Emerald</option><option value="graphite">Graphite</option><option value="ocean">Ocean</option><option value="plum">Plum</option><option value="sunrise">Sunrise</option><option value="contrast">Contrast</option></select></label><label>Font<select id="fontFamily" onchange="saveUi({font:this.value})"><option value="Segoe UI, Arial, sans-serif">Segoe UI</option><option value="Inter, Segoe UI, Arial, sans-serif">Inter style</option><option value="Trebuchet MS, Arial, sans-serif">Trebuchet</option><option value="Verdana, Arial, sans-serif">Verdana</option><option value="Georgia, serif">Georgia</option><option value="Consolas, monospace">Consolas</option></select></label></div></div>${customizationMotionPanel(custom)}${headingStudioPanel()}${colorStudioPanel()}<div class="panel custom-wide"><h2>Layout and Comfort</h2><div class="control-grid"><label>Font size<input id="fontScale" type="range" min=".85" max="1.35" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".8" max="1.45" step=".05" oninput="saveUi({density:this.value})"></label><label>Card roundness<input id="cardRadius" type="range" min="4" max="24" step="1" oninput="saveUi({cardRadius:this.value})"></label><label>Control size<input id="controlSize" type="range" min=".9" max="1.3" step=".05" oninput="saveUi({controlSize:this.value})"></label><label>Shadow depth<input id="shadowDepth" type="range" min="0" max="1.8" step=".1" oninput="saveUi({shadowDepth:this.value})"></label><label>Panel glass<select id="glassMode" onchange="setUiFlag('glass',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Panel density<select id="densityMode" onchange="setUiFlag('densityMode',this.value)"><option value="normal">Comfortable</option><option value="compact">Compact</option></select></label><label>Focus mode<select id="focusMode" onchange="setUiFlag('focusMode',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Table density<select id="tableDensity" onchange="setUiFlag('tableDensity',this.value)"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></label><label>Sticky top bar<select id="stickyTopbar" onchange="setUiFlag('stickyTopbar',this.value)"><option value="no">Normal</option><option value="yes">Sticky</option></select></label></div><div class="preview-strip" style="margin-top:14px"><div><b>Preview</b><p class="muted">Cards, lines, and text update live.</p></div><div><b>Accent</b><p class="ok">Active colour</p></div><div class="control-preview"><b>Control</b><button class="primary">Button</button></div></div><button class="danger" style="margin-top:12px" onclick="resetCustomize()">Reset customisation</button></div></section>`;applyTheme();fillCustomizeValues(custom,theme);syncColorHexes()}
customize=settingsPage;
setTimeout(()=>{let b=document.querySelector('.themebar button');if(b)b.textContent='Settings'},0);
const studentUxStyle=document.createElement('style');studentUxStyle.textContent=`
.mode-choice{display:grid;grid-template-columns:repeat(2,minmax(130px,1fr));gap:10px}.mode-choice button{min-height:42px}.exam-chip{border-color:var(--amber);background:color-mix(in srgb,var(--amber) 15%,var(--panel));color:var(--amber);font-weight:800}.practice-chip{border-color:var(--green);background:color-mix(in srgb,var(--green) 15%,var(--panel));color:var(--green);font-weight:800}.test-clean{display:grid;grid-template-columns:minmax(220px,.36fr) minmax(0,1fr);gap:14px}.test-tools{display:flex;gap:8px;flex-wrap:wrap}.timer-warn{border-color:var(--amber)!important;box-shadow:0 0 0 4px color-mix(in srgb,var(--amber) 18%,transparent)}.timer-danger{border-color:var(--red)!important;box-shadow:0 0 0 5px color-mix(in srgb,var(--red) 20%,transparent);animation:warnPulse .9s ease-in-out infinite}.review-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.review-card{border:1px solid var(--line);border-radius:8px;padding:12px;background:color-mix(in srgb,var(--button) 72%,var(--panel))}.review-card.good{border-color:var(--green)}.review-card.bad{border-color:var(--red)}.review-card.skip{border-color:var(--amber)}.weak-list{display:grid;gap:8px}.weak-item{display:grid;grid-template-columns:1fr auto;gap:8px;align-items:center;border:1px solid var(--line);border-radius:8px;padding:10px;background:color-mix(in srgb,var(--panel) 76%,var(--bg))}.feedback-ok{color:var(--green);font-weight:800}.feedback-bad{color:var(--red);font-weight:800}@media(max-width:850px){.test-clean{grid-template-columns:1fr}.mode-choice{grid-template-columns:1fr}}
`;document.head.appendChild(studentUxStyle);
function modeLabel(s=state.session){return (s?.test_mode||'exam')==='practice'?'Practice':'Exam'}
function isPractice(s=state.session){return (s?.test_mode||'exam')==='practice'}
function topicOf(q,i){let direct=(q.topic||'').trim();if(direct)return direct;let text=(q.stem||'').toLowerCase();let groups=[['Physics',['force','motion','velocity','current','circuit','light','lens','magnetic','energy','work','power']],['Chemistry',['atom','mole','acid','base','salt','reaction','bond','periodic','carbon','solution']],['Mathematics',['equation','function','matrix','vector','probability','integral','derivative','triangle','circle','coordinate']],['Biology',['cell','tissue','plant','animal','blood','heart','genetics','enzyme','hormone','organism']]];for(let [name,words] of groups){if(words.some(w=>text.includes(w)))return name}return 'Mixed Topic '+(Math.floor(i/5)+1)}
function answerState(q){if(!q.user_answer)return 'Skipped';return q.user_answer===q.correct_option?'Correct':'Wrong'}
function weakTopicRows(s=state.session){let map={};(s?.questions||[]).forEach((q,i)=>{let status=answerState(q),topic=topicOf(q,i);if(!map[topic])map[topic]={topic,total:0,wrong:0,skipped:0,correct:0};map[topic].total++;if(status==='Correct')map[topic].correct++;else if(status==='Skipped'){map[topic].skipped++;map[topic].wrong++}else map[topic].wrong++});return Object.values(map).filter(x=>x.wrong>0).sort((a,b)=>b.wrong-a.wrong)}
function reviewCards(s=state.session){return (s.questions||[]).map((q,i)=>{let st=answerState(q),cls=st==='Correct'?'good':st==='Skipped'?'skip':'bad';return `<div class="review-card ${cls}"><b>Q${i+1}. ${st}</b><p class="muted">${esc(topicOf(q,i))}</p><p>Your answer: <b>${esc(q.user_answer||'Blank')}</b><br>Correct: <b>${esc(q.correct_option||'')}</b></p><button onclick="state.reviewMode='questions';state.current=${i};test()">Review</button></div>`}).join('')}
function reviewScreen(){let s=state.session;if(!s)return test();stopTestTimer?.();let correct=(s.questions||[]).filter(q=>q.user_answer&&q.user_answer===q.correct_option).length,wrong=(s.questions||[]).filter(q=>q.user_answer&&q.user_answer!==q.correct_option).length,skipped=(s.questions||[]).filter(q=>!q.user_answer).length,weak=weakTopicRows(s);app.innerHTML=`<section class="panel hero dash-hero"><div><span class="role-badge">${modeLabel(s)} Review</span><h2>Submission Review</h2><p class="muted">Score ${esc(s.score??'')} | Correct ${correct}, Wrong ${wrong}, Skipped ${skipped}</p></div><div class="progress-ring" style="--progress:${Math.round(correct/Math.max(1,s.total||s.questions.length)*100)}%" data-label="${Math.round(correct/Math.max(1,s.total||s.questions.length)*100)}%"></div></section><div class="split"><section class="panel"><h2>Weak-topic Analysis</h2>${weak.length?`<div class="weak-list">${weak.map(x=>`<div class="weak-item"><span><b>${esc(x.topic)}</b><br><span class="muted">${x.wrong} need review out of ${x.total}</span></span><button onclick="state.reviewMode='questions';state.current=${Math.max(0,(s.questions||[]).findIndex((q,i)=>topicOf(q,i)===x.topic&&answerState(q)!=='Correct'))};test()">Practice</button></div>`).join('')}</div>`:emptyState('No weak topic found. Clean work.')}</section><section class="panel"><h2>Next Step</h2><p class="muted">Practice mode does not save marks to the gradebook. Exam mode keeps the formal score.</p><div class="actions"><button class="primary" onclick="state.reviewMode='questions';state.current=0;test()">Review Questions</button><button onclick="view('workspace')">Back to Workspace</button></div></section></div><section class="panel"><h2>Question Review</h2><div class="review-grid">${reviewCards(s)}</div></section>`}
function showReviewSummary(){state.reviewMode='summary';reviewScreen()}
function modeButtons(id){return `<div class="mode-choice"><button class="primary" onclick="start(${id},'exam')">Exam Mode</button><button onclick="start(${id},'practice')">Practice Mode</button><button onclick="start(${id},'viewing')">Viewing Only / Question Paper</button></div>`}
testsTable=function(adminMode=false){return `<table><tr><th>ID</th><th>Name</th><th>Custom ID</th><th>Order</th><th>Timer</th><th></th></tr>${state.tests.map(t=>`<tr><td>${t.test_id}</td><td>${esc(t.name)}</td><td>${esc(t.id_str)}</td><td>${t.randomized?'Random':'Sequential'}</td><td>${t.time_limit_minutes?`${t.time_limit_minutes} min`:'No limit'}</td><td>${adminMode?`<button onclick="toggleRand(${t.test_id},${!t.randomized})">Order</button> <button onclick="setTestTimer(${t.test_id},${t.time_limit_minutes||0})">Timer</button> <button onclick="hist(${t.test_id})">History</button> <a href="/api/tests/${t.test_id}/history/export.csv">CSV</a> <a href="/api/tests/${t.test_id}/history/export.json">JSON</a> <button class="danger" onclick="delTest(${t.test_id})">Delete</button>`:modeButtons(t.test_id)}</td></tr>`).join('')}</table><div id="hist"></div>`}
start=async function(id,mode='exam'){let payload={test_id:id,test_mode:mode},open=async pw=>{payload.test_password=pw;return api('/api/test/start',{method:'POST',body:JSON.stringify(payload)})};try{let j=await open('');state.reviewMode='';openSession(j.session_file)}catch(e){if(!/wrong test password/i.test(e.message||'')){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'));return}let pw=prompt(`${mode==='practice'?'Practice':'Exam'} mode requires a test password. Enter it, or press Cancel to stop.`);if(pw===null)return;try{let j=await open(pw);state.reviewMode='';openSession(j.session_file)}catch(e2){app.insertAdjacentHTML('afterbegin',msg(e2.message,'notice bad'))}}}
function testTimerClass(left){return left<=60?'timer-danger':left<=300?'timer-warn':''}
startTestTimer=function(){stopTestTimer();state.timerWarned={};if(!state.session||state.session.submitted||state.session.remaining_seconds===null||state.session.remaining_seconds===undefined)return;let end=Date.now()+Number(state.session.remaining_seconds||0)*1000;let tick=()=>{let left=Math.max(0,Math.ceil((end-Date.now())/1000)),el=$('#timerLive'),panel=$('.lock');if(el)el.textContent=timerText(left);if(panel){panel.classList.toggle('timer-warn',left<=300&&left>60);panel.classList.toggle('timer-danger',left<=60)}if(left<=300&&!state.timerWarned.five){state.timerWarned.five=true;app.insertAdjacentHTML('afterbegin',msg('Timer warning: 5 minutes left.','notice bad'))}if(left<=60&&!state.timerWarned.one){state.timerWarned.one=true;app.insertAdjacentHTML('afterbegin',msg('Final warning: 1 minute left.','notice bad'))}if(left<=0&&!testTimerSubmitting){testTimerSubmitting=true;clearInterval(testTimerInterval);autoSubmitTimer()}};tick();testTimerInterval=setInterval(tick,1000)}
test=function(){if(!state.session){stopTestTimer();app.innerHTML='<section class="panel"><h2>Test</h2><p class="muted">Start or resume a test from the Workspace page.</p></section>';return}let s=state.session;if(s.submitted&&state.reviewMode!=='questions')return reviewScreen();let q=s.questions[state.current],practice=isPractice(s),showFeedback=s.submitted||(practice&&q.user_answer),pct=Math.round((s.answered||0)/Math.max(1,s.total||1)*100);let options=Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${showFeedback&&q.correct_option===k?'correct':''} ${showFeedback&&q.user_answer===k&&q.correct_option!==k?'wrong':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${s.submitted?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):[1,2,3,4].map(n=>`<button class="qbtn ${q.user_answer==String(n)?'on':''}" ${s.submitted?'disabled':''} onclick="answer('${n}')">${n}</button>`).join('');let timer=s.submitted?timerBadge(s):(s.time_limit_minutes?`<span class="pill timer-pill">Time left <b id="timerLive">${timerText(s.remaining_seconds)}</b></span>`:timerBadge(s));let feedback=showFeedback?`<div class="notice ${q.user_answer===q.correct_option?'feedback-ok':'feedback-bad'}">${q.user_answer===q.correct_option?'Correct':'Correct answer: '+esc(q.correct_option||'')}</div>`:'';app.innerHTML=`<div class="test-clean"><section class="panel lock ${state.lockdownActive&&!s.submitted?'flash':''}"><div class="lock-status"><span class="lock-dot"></span><h2>${esc(s.test_name)}</h2></div><p><span class="pill ${practice?'practice-chip':'exam-chip'}">${modeLabel(s)} Mode</span> <span class="pill">${s.answered}/${s.total} answered</span> ${timer} ${s.submitted?`<span class="pill ok">Score ${s.score}</span>`:''}</p><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div><p class="muted">${practice?'Practice mode shows feedback and does not save marks to gradebook.':'Exam mode keeps timer, lockdown, and formal submission.'}</p><div class="test-tools">${!s.submitted&&!practice?'<button class="primary" onclick="lockdown()">Lockdown Mode</button>':''}${s.submitted?'<button class="primary" onclick="showReviewSummary()">Review Summary</button>':''}</div><div class="question-map" style="margin-top:14px">${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel question-card"><div class="row"><h3>Question ${state.current+1}</h3><span class="pill shrink">${esc(topicOf(q,state.current))}</span></div><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}${feedback}<div class="row"><button onclick="answer(null)" ${s.submitted?'disabled':''}>Clear</button><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':'<button class="primary" onclick="showReviewSummary()">Review Screen</button>'}</div></section></div>`;startTestTimer()}
submit=async function(){if(confirm('Submit test now?')){let j=await api(`/api/test/session/${encodeURIComponent(state.session.filename)}/submit`,{method:'POST'});await openSession(state.session.filename);state.reviewMode='summary';reviewScreen()}}
autoSubmitTimer=async function(){try{let j=await api(`/api/test/session/${encodeURIComponent(state.session.filename)}/submit`,{method:'POST'});await openSession(state.session.filename);state.reviewMode='summary';reviewScreen()}catch(e){alert('Time is over. The test was submitted or locked by the server.');await openSession(state.session.filename)}}
function currentUserClass(){return state.status?.student?.class||''}
async function uploadAuto(){let file=$('#file')?.files?.[0];if(!file){app.insertAdjacentHTML('afterbegin',msg('Choose a question file first.','notice bad'));return}let ext=(file.name.split('.').pop()||'').toLowerCase(),kind=['json','csv','pdf'].includes(ext)?ext:'auto';return upload(kind)}
let renderImportPartsBase=renderImportParts;renderImportParts=function(){renderImportPartsBase();let file=$('#file');if(file&&!$('#autoImportBtn')){let actions=file.closest('details')?.querySelector('.actions');actions?.insertAdjacentHTML('afterbegin','<button id="autoImportBtn" class="primary" onclick="uploadAuto()">Import Selected File</button>')}}
function classBadge(value){return value?`<span class="pill">${esc(value)}</span>`:'<span class="muted">All classes</span>'}
let importOptionsBase=importOptions;importOptions=function(fd){fd=importOptionsBase(fd);fd.append('test_class',$('#impClass')?.value||currentUserClass());fd.append('time_limit_minutes',$('#timeLimitMinutes')?.value||'0');fd.append('schedule_start',$('#scheduleStartImport')?.value||'');fd.append('schedule_end',$('#scheduleEndImport')?.value||'');fd.append('schedule_enabled',$('#scheduleEnabledImport')?.checked===false?'no':'yes');return fd}
let manualImportBase=manualImport;manualImport=async function(){try{let data=JSON.parse($('#manual').value);Object.assign(data,{test_name:$('#impName').value||data.test_name,test_id_str:$('#impId').value,correct:$('#correct').value,incorrect:$('#incorrect').value,skipped:$('#skipped').value,test_password:$('#testPw').value,randomize:$('#randomize').value,answers:$('#answersText').value,test_class:$('#impClass')?.value||currentUserClass(),time_limit_minutes:$('#timeLimitMinutes')?.value||'0',schedule_start:$('#scheduleStartImport')?.value||'',schedule_end:$('#scheduleEndImport')?.value||'',schedule_enabled:$('#scheduleEnabledImport')?.checked===false?'no':'yes'});let j=await api('/api/import/manual',{method:'POST',body:JSON.stringify(data)});app.insertAdjacentHTML('afterbegin',msg(j.message));admin()}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
let saveStudentBase=saveStudent;saveStudent=async function(){try{let r=await api('/api/students',{method:'POST',body:JSON.stringify({stud_id:$('#sid').value,name:$('#sname').value,password:$('#spw').value,role:$('#srole')?.value||'Student',class:$('#sclass')?.value||''})});app.insertAdjacentHTML('afterbegin',msg(r.message||'Account saved.','notice ok'));loadStudents()}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
loadStudents=async function(){let rows=(await api('/api/students')).students;$('#students').innerHTML=`<div class="table-scroll"><table><tr><th>User ID</th><th>Name</th><th>Birthdate</th><th>Class</th><th>Role</th><th>Password</th><th></th></tr>${rows.map(r=>`<tr><td>${esc(r['Stud ID'])}</td><td>${esc(r.Name)}</td><td>${esc(r.Birthdate||'')}</td><td>${esc(r.Class||'')}</td><td><span class="pill">${esc(r.Role||'Student')}</span></td><td>${esc(r.Password||'')}</td><td><button onclick="delStudent('${encodeURIComponent(r['Stud ID'])}')">Delete</button></td></tr>`).join('')}</table></div>`}
function two(n){return String(n).padStart(2,'0')}
function dtInput(ts){if(!ts)return '';let d=new Date(Number(ts)*1000);return `${d.getFullYear()}-${two(d.getMonth()+1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}`}
function shortDate(ts){if(!ts)return 'Any time';let d=new Date(Number(ts)*1000);return `${two(d.getDate())}/${two(d.getMonth()+1)} ${two(d.getHours())}:${two(d.getMinutes())}`}
function availabilityPill(t){let s=t.availability_status||(t.enabled===false?'Disabled':'Open'),cls=s==='Open'?'ok':s==='Disabled'?'bad':'';return `<span class="pill ${cls}">${esc(s)}</span>`}
function scheduleText(t){return `${shortDate(t.start_at)} - ${shortDate(t.end_at)}`}
async function toggleTestEnabled(id,enabled){await api(`/api/tests/${id}/availability`,{method:'POST',body:JSON.stringify({enabled})});await loadTests();admin()}
function closeScheduleBox(){document.getElementById('scheduleBox')?.remove()}
async function saveScheduleBox(id){let start=$('#scheduleStart')?.value||'',end=$('#scheduleEnd')?.value||'';await api(`/api/tests/${id}/availability`,{method:'POST',body:JSON.stringify({start_at:start,end_at:end})});closeScheduleBox();await loadTests();admin()}
function scheduleTest(id,startAt=0,endAt=0){closeScheduleBox();document.body.insertAdjacentHTML('beforeend',`<div id="scheduleBox" class="modal-backdrop" style="position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.55);display:grid;place-items:center;padding:18px"><section class="panel" style="width:min(560px,96vw);box-shadow:0 24px 80px #0008"><div class="row"><div><span class="role-badge">Exam Mode Schedule</span><h2>Set test window</h2><p class="muted">Students can start Exam Mode only inside this time window. Practice Mode is not affected.</p></div><button class="shrink" onclick="closeScheduleBox()">Close</button></div><div class="control-grid"><label>Start time<input id="scheduleStart" type="datetime-local" value="${dtInput(startAt)}"></label><label>End time<input id="scheduleEnd" type="datetime-local" value="${dtInput(endAt)}"></label></div><div class="actions" style="margin-top:14px"><button class="primary" onclick="saveScheduleBox(${id})">Save Schedule</button><button onclick="document.getElementById('scheduleStart').value='';document.getElementById('scheduleEnd').value=''">No time limit</button><button onclick="closeScheduleBox()">Cancel</button></div></section></div>`)}
async function clearSchedule(id){await api(`/api/tests/${id}/availability`,{method:'POST',body:JSON.stringify({start_at:'',end_at:''})});await loadTests();admin()}
async function liveTakers(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.','notice bad');return}let rows=(await api('/api/live/takers')).takers||[];let mapped=rows.map(r=>({status:r.live?'Live':'Idle',student_id:r.student_id,name:r.student_name,test:r.test_name,answered:`${r.answered}/${r.total}`,last_seen:r.last_seen_seconds===null?'Unknown':`${r.last_seen_seconds}s ago`,started:shortDate(r.started_at)}));app.innerHTML=`${typeof adminTabs==='function'?adminTabs():''}<section class="panel hero dash-hero"><div><span class="role-badge">Live Exam Monitor</span><h2>Who is currently taking test</h2><p class="muted">Practice mode is not counted here. A student is live if the session saved within the last 120 seconds.</p></div><div class="mini-rings"></div></section><section class="panel"><div class="row"><h2>Current Exam Takers</h2><button class="primary shrink" onclick="liveTakers()">Refresh</button></div>${mapped.length?table(mapped):emptyState('No students are taking an exam right now.')}</section>`}
if(typeof adminTabs==='function'){adminTabs=function(){return `<section class="panel admin-tabs"><div class="actions"><button class="primary" onclick="admin()">Tests and Imports</button><button onclick="liveTakers()">Live Takers</button><button onclick="roleAdmin()">Accounts and Roles</button><button onclick="marks()">Marks</button><button onclick="security()">Security</button><button onclick="reports()">Reports</button><button onclick="offline()">Offline Sync</button></div></section>`}}
testsTable=function(adminMode=false){return `<div class="table-scroll"><table><tr><th>ID</th><th>Name</th><th>Class</th><th>Status</th><th>Window</th><th>Custom ID</th><th>Order</th><th>Timer</th><th></th></tr>${state.tests.map(t=>`<tr><td>${t.test_id}</td><td>${esc(t.name)}</td><td>${classBadge(t.class)}</td><td>${availabilityPill(t)}</td><td>${esc(scheduleText(t))}</td><td>${esc(t.id_str)}</td><td>${t.randomized?'Random':'Sequential'}</td><td>${t.time_limit_minutes?`${t.time_limit_minutes} min`:'No limit'}</td><td>${adminMode?`<button onclick="toggleTestEnabled(${t.test_id},${t.enabled===false})">${t.enabled===false?'Enable':'Disable'}</button> <button onclick="scheduleTest(${t.test_id},${t.start_at||0},${t.end_at||0})">Schedule</button> <button onclick="clearSchedule(${t.test_id})">Clear</button> <button onclick="toggleRand(${t.test_id},${!t.randomized})">Order</button> <button onclick="setTestTimer(${t.test_id},${t.time_limit_minutes||0})">Timer</button> <button onclick="hist(${t.test_id})">History</button> <a href="/api/tests/${t.test_id}/history/export.csv">CSV</a> <a href="/api/tests/${t.test_id}/history/export.json">JSON</a> <button class="danger" onclick="delTest(${t.test_id})">Delete</button>`:modeButtons(t.test_id)}</td></tr>`).join('')}</table></div>${adminMode?'<div class="actions" style="margin-top:10px"><button class="primary" onclick="liveTakers()">See Live Takers</button></div>':''}<div id="hist"></div>`}
const importPolishStyle=document.createElement('style');importPolishStyle.textContent=`
.import-panel{border-color:color-mix(in srgb,var(--blue) 34%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel));padding:20px}.import-head{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;margin-bottom:16px}.import-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.import-settings{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-top:12px}.import-box{border:1px solid var(--line);border-radius:8px;padding:14px;margin-top:14px;background:color-mix(in srgb,var(--button) 46%,transparent)}.import-box h3{margin:0 0 10px}.import-two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.import-panel textarea{min-height:78px}.import-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}.import-actions button{min-width:130px}.import-panel details{border:1px solid var(--line);border-radius:8px;padding:12px;margin-top:12px;background:color-mix(in srgb,var(--button) 34%,transparent)}.import-panel summary{font-weight:800;cursor:pointer}@media(max-width:900px){.import-grid,.import-settings,.import-two{grid-template-columns:1fr}.import-head{display:grid}}
.single-import-card{padding:16px;border-color:color-mix(in srgb,var(--blue) 32%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--button) 56%,transparent),color-mix(in srgb,var(--panel) 74%,transparent))}.single-import-head{display:flex;justify-content:space-between;gap:12px;align-items:start;margin-bottom:12px}.single-import-head p{margin:4px 0 0}.file-zone{display:grid;gap:8px;border:1px dashed color-mix(in srgb,var(--blue) 38%,var(--line));border-radius:8px;padding:12px;background:color-mix(in srgb,var(--field) 58%,transparent);min-height:86px}.file-zone b{font-size:13px}.file-zone small{color:var(--muted)}.file-zone input[type=file]{padding:8px;background:color-mix(in srgb,var(--bg) 28%,var(--field));border-style:solid}.answer-key-tools{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}.answer-key-tools button{align-self:end;min-height:48px}.answer-text{margin-top:12px}.answer-text textarea{min-height:96px}.import-actions.primary-row{padding-top:12px;border-top:1px solid var(--line);align-items:center}.import-actions.primary-row .primary{min-width:190px}.import-actions.primary-row button:not(.primary){min-width:120px}@media(max-width:900px){.single-import-head,.answer-key-tools{grid-template-columns:1fr;display:grid}.import-actions.primary-row button{width:100%}}
`;document.head.appendChild(importPolishStyle);
function importTestPanel(){return `<section class="panel import-panel"><div class="import-head"><div><span class="role-badge">Import Center</span><h2>Import Test</h2><p class="muted">Add test details first, then choose the question file and answer-key source.</p></div><span class="pill">JSON / CSV / PDF / Written</span></div><div class="import-grid"><input id="impName" placeholder="Test name"><input id="impId" placeholder="Custom test ID"><input id="impClass" placeholder="Class, e.g. Class 6" value="${esc(currentUserClass())}"></div><div class="import-settings"><input id="correct" value="4" title="Correct marks" placeholder="Correct"><input id="incorrect" value="-1" title="Incorrect marks" placeholder="Incorrect"><input id="skipped" value="0" title="Skipped marks" placeholder="Skipped"><input id="testPw" type="password" placeholder="Optional test password"><select id="randomize"><option value="yes">Randomize for students</option><option value="no">Sequential for students</option></select></div><div class="import-box single-import-card"><div class="single-import-head"><div><h3>Single Question File</h3><p class="muted">Upload one question source and optionally attach a separate answer key.</p></div><span class="pill">Recommended</span></div><div class="import-two"><label class="file-zone"><b>Question file</b><small>PDF, CSV, JSON, or TXT questions</small><input id="file" type="file" accept=".json,.csv,.pdf,.txt"></label><label><b>Answer key type</b><select id="answerKeyType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></label></div><div class="answer-key-tools"><label class="file-zone"><b>Answer key file</b><small>Optional PDF, CSV, JSON, or TXT key</small><input id="answerKeyFile" type="file" accept=".pdf,.csv,.json,.txt"></label><button onclick="parseAnswers()">Check Written Answers</button></div><div class="answer-text"><textarea id="answersText" placeholder="Written answer key: 2,4,1,3 or Q1:2 Q2:4"></textarea></div><div class="actions import-actions primary-row"><button class="primary" onclick="uploadAuto()">Import Selected File</button><button onclick="upload('json')">JSON</button><button onclick="upload('csv')">CSV</button><button onclick="upload('pdf')">PDF</button></div></div><details><summary>Multi-subject / merged mock test</summary><div class="import-two"><input id="partSubject" placeholder="Subject / part name, e.g. Physics"><select id="partQuestionType"><option value="pdf">Question PDF</option><option value="csv">Question CSV</option><option value="json">Question JSON</option><option value="txt">Written/Text</option></select></div><div class="import-two"><input id="partQuestionFile" type="file" accept=".pdf,.csv,.json,.txt"><select id="partAnswerType"><option value="written">Written answer key</option><option value="pdf">Answer key PDF</option><option value="csv">Answer key CSV</option><option value="json">Answer key JSON</option></select></div><input id="partAnswerFile" type="file" accept=".pdf,.csv,.json,.txt"><textarea id="partAnswers" placeholder="Written answer key for this part"></textarea><div class="actions import-actions"><button onclick="addImportPart()">Add Part</button><button class="primary" onclick="batchImport()">Import Merged Test</button></div><div id="partsList" class="notice muted">No parts added yet.</div></details><details><summary>Written / Manual JSON</summary><textarea id="manual" placeholder='{"test_name":"Demo","questions":[{"question_text":"2+2?\\n1) 3\\n2) 4","correct_option":"2"}]}'></textarea><button onclick="manualImport()">Import Manual JSON</button></details></section>`}
const accountPolishStyle=document.createElement('style');accountPolishStyle.textContent=`
.account-admin-grid{grid-template-columns:minmax(520px,1fr) minmax(320px,.46fr);align-items:start}.account-panel,.password-panel{border-color:color-mix(in srgb,var(--blue) 36%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}.account-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:16px}.account-form-grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;align-items:end}.account-form-grid input,.account-form-grid select{width:100%;min-width:0}.account-form-grid .wide{grid-column:span 2}.account-form-grid .save{grid-column:span 1}.account-actions{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 10px}.account-actions button{min-width:132px}.account-table-box{border:1px solid var(--line);border-radius:8px;overflow:hidden;background:color-mix(in srgb,var(--bg) 35%,transparent)}.account-table-box .table-scroll{padding:0}.account-table-box table{width:100%;min-width:760px}.account-table-box th{background:color-mix(in srgb,var(--button) 70%,var(--panel));font-size:13px;text-transform:uppercase;color:var(--muted)}.account-table-box td,.account-table-box th{padding:12px 10px}.password-stack{display:grid;gap:12px}.password-fields{display:grid;grid-template-columns:1fr 1fr;gap:10px}.password-panel .primary{width:100%;min-height:46px}.danger-note{font-size:12px;color:var(--muted);margin-top:8px}@media(max-width:900px){.account-admin-grid,.account-form-grid,.password-fields{grid-template-columns:1fr}.account-form-grid .wide,.account-form-grid .save{grid-column:auto}}
`;document.head.appendChild(accountPolishStyle);
const accountFullStyle=document.createElement('style');accountFullStyle.textContent=`
.account-full{padding:20px}.account-full .account-head{padding-bottom:14px;border-bottom:1px solid var(--line)}.account-form-grid.full{grid-template-columns:1.2fr 1.2fr .9fr .9fr .9fr .8fr;margin-top:16px}.export-strip{padding:12px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--button) 50%,transparent)}.export-strip button:last-child{border-color:var(--blue);background:color-mix(in srgb,var(--blue) 12%,var(--button))}.table-title{display:flex;justify-content:space-between;gap:12px;padding:12px 14px;border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--button) 60%,var(--panel))}.account-table-box td:last-child{text-align:right}.account-table-box button.danger,.account-table-box td button{min-width:82px}@media(max-width:980px){.account-form-grid.full{grid-template-columns:1fr 1fr}.table-title{display:grid}}@media(max-width:620px){.account-form-grid.full{grid-template-columns:1fr}}
`;document.head.appendChild(accountFullStyle);
accountQuickPanel=function(){return `<section class="panel account-panel"><div class="account-head"><div><span class="role-badge">Accounts</span><h2>Add Student / Teacher Record</h2><p class="muted">Class decides which test list the student can see.</p></div><button class="shrink" onclick="roleAdmin()">Full CSV</button></div><div class="account-form-grid"><input class="wide" id="sid" placeholder="User ID"><input class="wide" id="sname" placeholder="Full name"><input id="sclass" placeholder="Class"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary save" onclick="saveStudent()">Save</button></div><div class="account-actions"><button onclick="location.href='/api/students/download'">All Accounts CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button></div><div class="account-table-box"><div id="students"></div></div></section>`}
adminPasswordPanel=function(){return `<section class="panel password-panel"><div class="account-head"><div><span class="role-badge">Security</span><h2>Admin Password</h2><p class="muted">Change the admin password used for protected panels.</p></div></div><div class="password-stack"><div class="password-fields"><input id="oldAdmin" type="password" placeholder="Current password"><input id="newAdmin" type="password" placeholder="New password"></div><button class="primary" onclick="changeAdmin()">Change Password</button><p class="danger-note">Use a password you can remember. It applies to this app's admin login.</p></div></section>`}
function accountFullPanel(){return `<section class="panel account-panel account-full"><div class="account-head"><div><span class="role-badge">Account CSV</span><h2>Accounts and Roles</h2><p class="muted">Add users, assign class visibility, export role CSV files, and review the current account list.</p></div><button class="shrink" onclick="admin()">Back to Admin</button></div><div class="account-form-grid full"><input class="wide" id="sid" placeholder="User ID"><input class="wide" id="sname" placeholder="Full name"><input id="sclass" placeholder="Class"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary save" onclick="saveStudent()">Save Account</button></div><div class="account-actions export-strip"><button onclick="location.href='/api/students/download'">All Accounts CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button><button onclick="location.href='/api/students/download?role=Viewer/Parent'">Viewer/Parent CSV</button><button onclick="roles()">Permission Matrix</button></div><div class="account-table-box"><div class="table-title"><b>Current Users</b><span class="muted">Delete removes the row from the CSV account file.</span></div><div id="students"></div></div></section>`}
roleAdmin=async function(){if(!state.status.admin_ok||state.status.role!=='Admin'){app.innerHTML=msg('Only admin can assign account roles.','notice bad');return}app.innerHTML=`${adminTabs()}${accountFullPanel()}`;loadStudents()}
roleAdmin=async function(){if(!state.status.admin_ok||state.status.role!=='Admin'){app.innerHTML=msg('Only admin can assign account roles.','notice bad');return}app.innerHTML=`${adminTabs()}${accountFullPanel()}`;loadStudents()}
const settingsNavPolishStyle=document.createElement('style');settingsNavPolishStyle.textContent=`
.settings-menu{padding:14px!important;border-color:color-mix(in srgb,var(--blue) 28%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}
.settings-menu-title{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.settings-menu-title b{font-size:18px;letter-spacing:0}.settings-menu-title small{display:block;margin-top:2px}
.settings-menu-kicker{font-size:11px;font-weight:900;color:var(--green);text-transform:uppercase;letter-spacing:.08em}
.settings-nav-btn{width:100%!important;margin:0!important;border-radius:8px!important;text-align:left!important;font-weight:900!important}
.settings-home{display:flex!important;justify-content:space-between!important;align-items:center!important;padding:11px 12px!important;margin-bottom:12px!important}
.settings-home:after{content:"â€º";font-size:22px;line-height:1}
.motion-group{display:grid;grid-template-columns:1fr;gap:8px;margin:8px 0 12px}
.motion-label{display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:12px;font-weight:800}
.motion-segment{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;padding:5px;border:1px solid var(--line);border-radius:10px;background:color-mix(in srgb,var(--field) 74%,transparent)}
.motion-segment button{min-height:36px!important;padding:7px 8px!important;margin:0!important;border-radius:7px!important;background:transparent!important;border:0!important;color:var(--muted)!important}
.motion-segment button.is-active{background:var(--button)!important;color:var(--text)!important;box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--blue) 38%,var(--line))}
.settings-reset{width:100%!important;margin:0!important;padding:10px 12px!important;border-radius:8px!important;background:color-mix(in srgb,var(--button) 70%,transparent)!important;color:var(--muted)!important;border-color:var(--line)!important}
.settings-reset:hover{color:var(--text)!important;border-color:color-mix(in srgb,var(--amber) 55%,var(--line))!important}
@media(max-width:980px){.settings-menu{display:block!important}.motion-segment{grid-template-columns:repeat(3,minmax(78px,1fr))}}
`;document.head.appendChild(settingsNavPolishStyle);
const customisationUpgradeStyle=document.createElement('style');customisationUpgradeStyle.textContent=`
.custom-panel-upgraded{grid-template-columns:repeat(2,minmax(280px,1fr));align-items:start}
.custom-panel-upgraded .custom-wide{grid-column:1/-1;min-height:auto}
.custom-panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:12px}
.custom-panel-head h2{margin:2px 0 4px}.custom-panel-head p{margin:0}
.custom-motion-panel{border-color:color-mix(in srgb,var(--green) 34%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--green)),var(--panel))}
.custom-motion{grid-template-columns:repeat(3,minmax(90px,1fr));max-width:520px}
.motion-options label{align-content:start}
.custom-panel-upgraded .preset-row{grid-template-columns:repeat(5,minmax(120px,1fr))}
.custom-panel-upgraded .control-grid{grid-template-columns:repeat(4,minmax(140px,1fr))}
.custom-panel-upgraded .panel{min-height:auto}
.custom-panel-upgraded input[type=range]{accent-color:var(--green)}
.custom-panel-upgraded input[type=color]{border-radius:8px}
body{background:radial-gradient(circle at 12% 10%,color-mix(in srgb,var(--green) calc(10% * var(--bgGlow)),transparent),transparent 28%),radial-gradient(circle at 88% 6%,color-mix(in srgb,var(--blue) calc(16% * var(--bgGlow)),transparent),transparent 32%),var(--bg)}
.panel{box-shadow:0 1px 0 color-mix(in srgb,var(--text) 4%,transparent),0 calc(18px * var(--shadowDepth)) calc(42px * var(--shadowDepth)) color-mix(in srgb,#000 14%,transparent)}
.panel:hover{transform:translateY(calc(-1 * var(--hoverLift) * var(--motionSpeed)))}
.no-panel-hover .panel:hover{transform:none}.no-button-bounce button:active{transform:none}
h1{font-size:calc(2em * var(--headingScale))}h2{font-size:calc(1.5em * var(--headingScale))}h3{font-size:calc(1.17em * var(--headingScale))}
.table-compact td,.table-compact th{padding:6px 8px!important}.sticky-topbar .top{position:sticky;top:0;z-index:20}
@media(max-width:1100px){.custom-panel-upgraded .preset-row,.custom-panel-upgraded .control-grid{grid-template-columns:repeat(2,minmax(160px,1fr))}}
@media(max-width:760px){.custom-panel-upgraded{grid-template-columns:1fr}.custom-panel-upgraded .preset-row,.custom-panel-upgraded .control-grid,.custom-motion{grid-template-columns:1fr}.custom-panel-head{display:grid}}
`;document.head.appendChild(customisationUpgradeStyle);
const formalBeautyStyle=document.createElement('style');formalBeautyStyle.textContent=`
:root{--elevated:0 18px 44px color-mix(in srgb,#000 24%,transparent);--softBorder:color-mix(in srgb,var(--blue) 24%,var(--line));--gold:#d7b56d}
body{background:radial-gradient(circle at 16% -8%,color-mix(in srgb,var(--blue) 14%,transparent),transparent 34%),radial-gradient(circle at 94% 4%,color-mix(in srgb,var(--green) 10%,transparent),transparent 30%),linear-gradient(180deg,color-mix(in srgb,var(--top) 92%,#000),var(--bg) 420px);letter-spacing:0;color:var(--text)}
.top{box-shadow:0 10px 34px color-mix(in srgb,#000 20%,transparent);border-bottom-color:color-mix(in srgb,var(--blue) 20%,var(--line))}
.brand{font-size:19px;font-weight:900}.main{animation:formalPageIn .32s cubic-bezier(.2,.8,.2,1)}
.panel{position:relative;border-color:var(--softBorder);box-shadow:0 1px 0 color-mix(in srgb,var(--text) 4%,transparent),0 14px 34px color-mix(in srgb,#000 18%,transparent);animation:formalPanelIn .34s cubic-bezier(.2,.8,.2,1) both}
.panel:before{content:"";position:absolute;inset:0 0 auto 0;height:1px;background:linear-gradient(90deg,transparent,color-mix(in srgb,var(--blue) 45%,transparent),color-mix(in srgb,var(--green) 28%,transparent),transparent);opacity:.72;pointer-events:none}
.panel:hover{box-shadow:var(--elevated);border-color:color-mix(in srgb,var(--blue) 50%,var(--line))}
.hero,.dash-hero,.learner-hero{background:linear-gradient(135deg,color-mix(in srgb,var(--panel) 88%,var(--blue)),color-mix(in srgb,var(--panel) 92%,var(--green)));box-shadow:var(--elevated)}
h1,h2,h3{font-weight:900;line-height:1.15}h2{font-size:clamp(22px,2.2vw,30px)}h3{font-size:17px}.muted{color:color-mix(in srgb,var(--muted) 88%,var(--text))}
button{font-weight:750;letter-spacing:0;border-radius:8px;box-shadow:inset 0 1px 0 color-mix(in srgb,var(--text) 5%,transparent)}
button:hover{transform:translateY(-2px);box-shadow:0 12px 28px color-mix(in srgb,#000 24%,transparent)}
button.primary{background:linear-gradient(135deg,var(--green),color-mix(in srgb,var(--green) 76%,var(--blue)));color:#06130d;border-color:color-mix(in srgb,var(--green) 84%,#fff)}
input,select,textarea{border-radius:8px;background:color-mix(in srgb,var(--field) 92%,#000);box-shadow:inset 0 1px 0 color-mix(in srgb,var(--text) 4%,transparent)}
input:focus,select:focus,textarea:focus{box-shadow:0 0 0 3px color-mix(in srgb,var(--blue) 22%,transparent),0 10px 24px color-mix(in srgb,#000 18%,transparent)}
table{border-collapse:separate;border-spacing:0}.table-scroll{border-radius:8px}th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;background:color-mix(in srgb,var(--button) 58%,transparent);color:color-mix(in srgb,var(--text) 72%,var(--muted))}td{transition:background .18s}tr:hover td{background:color-mix(in srgb,var(--blue) 7%,transparent)}
.pill,.role-badge{border-color:color-mix(in srgb,var(--blue) 28%,var(--line));background:color-mix(in srgb,var(--button) 38%,transparent)}
.stat h1{background:linear-gradient(135deg,var(--text),color-mix(in srgb,var(--blue) 62%,var(--green)));-webkit-background-clip:text;background-clip:text;color:transparent}
.notice{border-color:color-mix(in srgb,var(--blue) 22%,var(--line));box-shadow:0 10px 24px color-mix(in srgb,#000 12%,transparent)}
details[open]{animation:formalPanelIn .24s ease both}summary{transition:color .18s}summary:hover{color:var(--blue)}
.qbtn,.option,.review-card,.backup-card,.offline-card,.import-box{transition:transform .18s,box-shadow .18s,border-color .18s}.qbtn:hover,.option:hover,.review-card:hover,.backup-card:hover,.offline-card:hover,.import-box:hover{transform:translateY(-2px);box-shadow:0 12px 28px color-mix(in srgb,#000 18%,transparent)}
nav button.is-active{box-shadow:inset 3px 0 0 var(--blue),0 8px 22px color-mix(in srgb,#000 16%,transparent)}
.progress-ring,.mini-rings{filter:drop-shadow(0 14px 24px color-mix(in srgb,#000 24%,transparent))}
.admin-tabs{position:relative!important;top:auto!important;z-index:1!important;margin:0 0 18px!important;overflow:visible!important}
.admin-tabs + .panel{margin-top:0!important}
.admin-tabs .actions{align-items:center;gap:10px}
.admin-tabs button{min-height:44px;padding:10px 14px}
@keyframes formalPageIn{from{opacity:.35;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes formalPanelIn{from{opacity:0;transform:translateY(12px) scale(.992)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}
`;document.head.appendChild(formalBeautyStyle);
const deepCustomizationStyle=document.createElement('style');deepCustomizationStyle.textContent=`
:root{--hoverScale:1;--panelOpacity:1;--borderStrength:1;--navWidth:220px;--contentWidth:1240px;--lineHeight:1.45;--buttonRoundness:8px;--fieldRoundness:8px;--formGap:10px;--blurStrength:10px;--accentGlow:0;--pageFade:.18s;--letterSpace:0px}
body{line-height:var(--lineHeight);letter-spacing:var(--letterSpace)}
.wrap{grid-template-columns:var(--navWidth) minmax(0,1fr)}
.main{max-width:var(--contentWidth)}
.panel{opacity:var(--panelOpacity);border-color:color-mix(in srgb,var(--line) calc(100% * var(--borderStrength)),transparent)}
button{border-radius:var(--buttonRoundness)}
input,select,textarea{border-radius:var(--fieldRoundness)}
.control-grid,.row,.actions{gap:var(--formGap)}
.top,.panel,.login-card,.assistant-panel{backdrop-filter:blur(calc(var(--blurStrength) * var(--glass)))}
.panel:hover{transform:translateY(calc(-1 * var(--hoverLift) * var(--motionSpeed))) scale(var(--hoverScale))}
.custom-panel-upgraded{animation:fadeUp var(--pageFade) ease}
.animated-bg body,.animated-bg{background-size:160% 160%;animation:bgDrift calc(16s / max(var(--motionSpeed),.25)) ease-in-out infinite}
.card-shine .panel{position:relative;overflow:hidden}.card-shine .panel:before{content:"";position:absolute;inset:0;background:linear-gradient(120deg,transparent 0 42%,color-mix(in srgb,var(--text) 8%,transparent) 50%,transparent 58%);transform:translateX(-120%);pointer-events:none}.card-shine .panel:hover:before{animation:shine calc(.9s * var(--motionSpeed)) ease}
.accent-glow button.primary,.accent-glow .pill.ok{box-shadow:0 0 calc(18px * var(--accentGlow)) color-mix(in srgb,var(--green) 45%,transparent)}
.nav-compact{--navWidth:88px}.nav-compact nav button{font-size:12px;padding:9px 6px}
.wide-content{--contentWidth:1480px}.narrow-content{--contentWidth:980px}
.soft-fields input,.soft-fields select,.soft-fields textarea{background:color-mix(in srgb,var(--field) 78%,var(--panel))}
.outline-buttons button:not(.primary){background:transparent!important}
.striped-tables tr:nth-child(even) td{background:color-mix(in srgb,var(--button) 28%,transparent)}
.row-hover tr:hover td{background:color-mix(in srgb,var(--blue) 9%,transparent)}
.dense-forms{--formGap:6px}.large-forms{--formGap:16px}
.high-contrast-lines{--borderStrength:1.8}.soft-lines{--borderStrength:.55}
.square-controls{--buttonRoundness:4px;--fieldRoundness:4px}.pill-controls{--buttonRoundness:999px;--fieldRoundness:999px}
.monochrome{filter:saturate(.28)}.vivid-colors{filter:saturate(1.18)}
@keyframes bgDrift{0%,100%{background-position:0% 0%}50%{background-position:100% 20%}}
@keyframes shine{to{transform:translateX(120%)}}
`;document.head.appendChild(deepCustomizationStyle);

const headingStudioStyle=document.createElement('style');headingStudioStyle.textContent=`
.heading-studio{grid-column:1/-1;border-color:color-mix(in srgb,var(--blue) 34%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}
.heading-studio-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:16px;padding-bottom:14px;border-bottom:1px solid color-mix(in srgb,var(--line) 72%,transparent)}
.heading-studio-head h2{margin:2px 0 4px;font-size:clamp(25px,2.4vw,34px)}
.heading-form-grid{display:grid;grid-template-columns:repeat(4,minmax(190px,1fr));gap:14px;align-items:end}
.heading-form-grid label,.heading-range-grid label{min-width:0;font-weight:850;color:var(--muted)}
.heading-form-grid input{width:100%;min-width:0;height:50px;font-weight:800;color:var(--text)}
.heading-range-grid{display:grid;grid-template-columns:repeat(3,minmax(220px,1fr));gap:18px;margin-top:16px;padding-top:14px;border-top:1px solid color-mix(in srgb,var(--line) 70%,transparent)}
.heading-range-grid input[type=range]{width:100%;accent-color:var(--green)}
.heading-preview{display:grid;grid-template-columns:1fr auto;gap:12px;align-items:center;margin-top:14px;padding:12px;border:1px solid color-mix(in srgb,var(--line) 76%,transparent);border-radius:10px;background:color-mix(in srgb,var(--field) 54%,transparent)}
.heading-preview b{font-size:calc(18px * var(--headingScale));line-height:1.2}.heading-preview span{font-size:12px;color:var(--muted);font-weight:800}
@media(max-width:1100px){.heading-form-grid{grid-template-columns:repeat(2,minmax(190px,1fr))}.heading-range-grid{grid-template-columns:1fr 1fr}}
@media(max-width:720px){.heading-studio-head,.heading-preview{display:grid}.heading-form-grid,.heading-range-grid{grid-template-columns:1fr}}
`;document.head.appendChild(headingStudioStyle);
function headingStudioPanel(){return `<div class="panel heading-studio"><div class="heading-studio-head"><div><span class="settings-menu-kicker">Typography</span><h2>Headings and Text</h2><p class="muted">Rename the main screens and tune the heading scale, line spacing, and text rhythm.</p></div><span class="pill">Live text controls</span></div><div class="heading-form-grid"><label>App heading<input id="appTitle" placeholder="${APP_TITLE}" oninput="saveUi({appTitle:this.value})"></label><label>Dashboard heading<input id="dashTitle" placeholder="Dynamic Dashboard" oninput="saveUi({dashTitle:this.value})"></label><label>Admin login heading<input id="adminTitle" placeholder="Admin Panel" oninput="saveUi({adminTitle:this.value})"></label><label>Student login heading<input id="studentTitle" placeholder="Student Panel" oninput="saveUi({studentTitle:this.value})"></label></div><div class="heading-range-grid"><label>Heading size<input id="headingScale" type="range" min=".85" max="1.35" step=".05" oninput="saveUi({headingScale:this.value})"></label><label>Line height<input id="lineHeight" type="range" min="1.1" max="1.9" step=".05" oninput="saveUi({lineHeight:this.value})"></label><label>Letter spacing<input id="letterSpace" type="range" min="0" max="1.2" step=".1" oninput="saveUi({letterSpace:this.value})"></label></div><div class="heading-preview"><div><b>${esc(ui().dashTitle||'Dynamic Dashboard')}</b><br><span>Preview follows your size and spacing settings.</span></div><button onclick="saveUi({appTitle:'',dashTitle:'',adminTitle:'',studentTitle:''});customize()">Reset text</button></div></div>`}
const colorStudioStyle=document.createElement('style');colorStudioStyle.textContent=`
.color-studio{border-color:color-mix(in srgb,var(--blue) 36%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),color-mix(in srgb,var(--panel) 98%,var(--green)))}
.color-studio-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:16px;padding-bottom:14px;border-bottom:1px solid color-mix(in srgb,var(--line) 70%,transparent)}
.color-studio-head h2{margin:2px 0 4px;font-size:clamp(24px,2.4vw,34px)}
.color-palette-grid{display:grid;grid-template-columns:repeat(4,minmax(160px,1fr));gap:12px}
.color-tile{display:grid!important;grid-template-columns:auto 1fr;gap:10px;align-items:center;min-height:76px;padding:12px!important;border:1px solid color-mix(in srgb,var(--line) 86%,transparent);border-radius:10px;background:color-mix(in srgb,var(--field) 76%,transparent);box-shadow:inset 0 1px 0 color-mix(in srgb,var(--text) 4%,transparent);transition:transform .18s,box-shadow .18s,border-color .18s}
.color-tile:hover{transform:translateY(-2px);border-color:color-mix(in srgb,var(--blue) 50%,var(--line));box-shadow:0 14px 30px color-mix(in srgb,#000 18%,transparent)}
.color-tile input[type=color]{grid-row:1/3;width:54px!important;height:54px!important;padding:4px!important;border-radius:10px!important;border:1px solid color-mix(in srgb,var(--line) 88%,transparent)!important;background:color-mix(in srgb,var(--bg) 60%,transparent)!important;cursor:pointer;box-shadow:0 8px 18px color-mix(in srgb,#000 20%,transparent)}
.color-tile input[type=color]::-webkit-color-swatch-wrapper{padding:0}.color-tile input[type=color]::-webkit-color-swatch{border:0;border-radius:7px}.color-tile input[type=color]::-moz-color-swatch{border:0;border-radius:7px}
.color-meta{display:grid;gap:4px;min-width:0}.color-name{font-weight:900;color:var(--text);font-size:14px}.color-use{font-size:12px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.color-hex{align-self:end;width:max-content;max-width:100%;font:800 12px/1 Consolas,monospace;color:color-mix(in srgb,var(--text) 80%,var(--muted));padding:5px 8px;border-radius:999px;background:color-mix(in srgb,var(--button) 55%,transparent);border:1px solid color-mix(in srgb,var(--line) 70%,transparent)}
.palette-actions{display:flex;gap:8px;flex-wrap:wrap}.palette-actions button{min-height:38px;padding:8px 12px}.palette-strip{display:grid;grid-template-columns:repeat(12,1fr);gap:0;margin-top:14px;border:1px solid var(--line);border-radius:10px;overflow:hidden;height:18px}.palette-strip span{min-width:0}
@media(max-width:1100px){.color-palette-grid{grid-template-columns:repeat(3,minmax(150px,1fr))}}
@media(max-width:760px){.color-studio-head{display:grid}.color-palette-grid{grid-template-columns:1fr}.color-tile{grid-template-columns:auto 1fr auto}.color-hex{align-self:center}.palette-strip{grid-template-columns:repeat(6,1fr);height:28px}}
`;document.head.appendChild(colorStudioStyle);
const colorStudioItems=[['cBg','Background','--bg','Page background'],['cTop','Top bar','--top','Header area'],['cPanel','Panels','--panel','Cards and sections'],['cField','Fields','--field','Inputs and boxes'],['cText','Text','--text','Main reading text'],['cMuted','Muted text','--muted','Secondary labels'],['cAccent','Accent','--blue','Links and highlights'],['cSuccess','Buttons','--green','Primary actions'],['cAmber','Warning','--amber','Caution states'],['cRed','Danger','--red','Errors and delete'],['cNav','Navigation','--nav','Sidebar surface'],['cLine','Lines','--line','Borders and dividers']];

const themeStudioStyle=document.createElement('style');themeStudioStyle.textContent=`
.theme-studio{border-color:color-mix(in srgb,var(--green) 30%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--green)),var(--panel))}
.theme-studio-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:14px}
.theme-studio-head h2{margin:2px 0 4px}.theme-now{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}.theme-now .pill{font-weight:900}
.theme-card-grid{display:grid;grid-template-columns:repeat(6,minmax(120px,1fr));gap:10px}.theme-card{display:grid;gap:8px;text-align:left!important;min-height:92px;padding:12px!important;border-radius:10px!important;background:color-mix(in srgb,var(--button) 62%,var(--panel))!important;border:1px solid color-mix(in srgb,var(--line) 84%,transparent)!important}.theme-card:hover{border-color:color-mix(in srgb,var(--green) 52%,var(--line))!important}.theme-card.is-active{border-color:var(--green)!important;box-shadow:0 0 0 3px color-mix(in srgb,var(--green) 16%,transparent)}
.theme-swatch-row{display:grid;grid-template-columns:1.1fr 1fr 1fr 1fr;height:18px;border-radius:999px;overflow:hidden;border:1px solid color-mix(in srgb,var(--line) 75%,transparent)}.theme-card b{font-size:15px}.theme-card small{color:var(--muted);font-weight:800}.theme-card.dark .theme-swatch-row span:nth-child(1){background:#0e1117}.theme-card.dark .theme-swatch-row span:nth-child(2){background:#151a21}.theme-card.dark .theme-swatch-row span:nth-child(3){background:#4ea1ff}.theme-card.dark .theme-swatch-row span:nth-child(4){background:#16c784}.theme-card.light .theme-swatch-row span:nth-child(1){background:#f5f7fb}.theme-card.light .theme-swatch-row span:nth-child(2){background:#ffffff}.theme-card.light .theme-swatch-row span:nth-child(3){background:#2563eb}.theme-card.light .theme-swatch-row span:nth-child(4){background:#059669}.theme-card.midnight .theme-swatch-row span:nth-child(1){background:#080c18}.theme-card.midnight .theme-swatch-row span:nth-child(2){background:#11182b}.theme-card.midnight .theme-swatch-row span:nth-child(3){background:#7aa2ff}.theme-card.midnight .theme-swatch-row span:nth-child(4){background:#28d7a4}.theme-card.emerald .theme-swatch-row span:nth-child(1){background:#07130f}.theme-card.emerald .theme-swatch-row span:nth-child(2){background:#10221c}.theme-card.emerald .theme-swatch-row span:nth-child(3){background:#38bdf8}.theme-card.emerald .theme-swatch-row span:nth-child(4){background:#20d39b}.theme-card.graphite .theme-swatch-row span:nth-child(1){background:#111111}.theme-card.graphite .theme-swatch-row span:nth-child(2){background:#1d1d1d}.theme-card.graphite .theme-swatch-row span:nth-child(3){background:#a3a3a3}.theme-card.graphite .theme-swatch-row span:nth-child(4){background:#22c55e}.theme-card.ocean .theme-swatch-row span:nth-child(1){background:#061620}.theme-card.ocean .theme-swatch-row span:nth-child(2){background:#102a3a}.theme-card.ocean .theme-swatch-row span:nth-child(3){background:#38bdf8}.theme-card.ocean .theme-swatch-row span:nth-child(4){background:#2dd4bf}.theme-card.plum .theme-swatch-row span:nth-child(1){background:#160f1d}.theme-card.plum .theme-swatch-row span:nth-child(2){background:#24172e}.theme-card.plum .theme-swatch-row span:nth-child(3){background:#c084fc}.theme-card.plum .theme-swatch-row span:nth-child(4){background:#34d399}.theme-card.sunrise .theme-swatch-row span:nth-child(1){background:#1b1410}.theme-card.sunrise .theme-swatch-row span:nth-child(2){background:#2b2119}.theme-card.sunrise .theme-swatch-row span:nth-child(3){background:#f59e0b}.theme-card.sunrise .theme-swatch-row span:nth-child(4){background:#10b981}.theme-card.contrast .theme-swatch-row span:nth-child(1){background:#000}.theme-card.contrast .theme-swatch-row span:nth-child(2){background:#111}.theme-card.contrast .theme-swatch-row span:nth-child(3){background:#fff}.theme-card.contrast .theme-swatch-row span:nth-child(4){background:#22c55e}
.theme-advanced{margin-top:14px;border:1px solid color-mix(in srgb,var(--line) 80%,transparent);border-radius:10px;background:color-mix(in srgb,var(--field) 55%,transparent);overflow:hidden}.theme-advanced summary{cursor:pointer;list-style:none;padding:13px 14px;font-weight:950;display:flex;align-items:center;justify-content:space-between}.theme-advanced summary:after{content:'+';font-size:22px;color:var(--green)}.theme-advanced[open] summary:after{content:'-'}.theme-advanced-body{padding:0 14px 14px}.theme-advanced .control-grid{grid-template-columns:repeat(4,minmax(150px,1fr))}.theme-stream-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.theme-stream-actions button{min-height:38px}
@media(max-width:1100px){.theme-card-grid{grid-template-columns:repeat(3,minmax(130px,1fr))}.theme-advanced .control-grid{grid-template-columns:repeat(2,minmax(150px,1fr))}}
@media(max-width:720px){.theme-studio-head{display:grid}.theme-now{justify-content:flex-start}.theme-card-grid,.theme-advanced .control-grid{grid-template-columns:1fr}}
`;document.head.appendChild(themeStudioStyle);
const themeStudioNames={dark:'Dark',light:'Light',midnight:'Midnight',emerald:'Emerald',graphite:'Graphite',ocean:'Ocean',plum:'Plum',sunrise:'Sunrise',contrast:'Contrast'};
function themeStudioPanel(custom=ui(),compact=false){let theme=currentTheme(),m=theme.mode||'dark';let cards=Object.keys(themeStudioNames).map(x=>`<button class="theme-card ${x} ${m===x?'is-active':''}" onclick="setPreset('${x}');customize()"><span class="theme-swatch-row"><span></span><span></span><span></span><span></span></span><b>${themeStudioNames[x]}</b><small>${m===x?'Current theme':'Apply theme'}</small></button>`).join('');return `<div class="panel theme-studio custom-wide"><div class="theme-studio-head"><div><span class="settings-menu-kicker">Themes</span><h2>Theme Studio</h2><p class="muted">Choose a clean preset first. Open Advanced only when you want deeper theme tuning.</p></div><div class="theme-now"><span class="pill">${themeStudioNames[m]||m}</span><span class="pill">${custom.colorMode==='vivid'?'Vivid':custom.colorMode==='mono'?'Muted':'Balanced'}</span></div></div><div class="theme-card-grid">${cards}</div><details class="theme-advanced"><summary>Advanced Theme Options</summary><div class="theme-advanced-body"><div class="control-grid"><label>Theme mode<select id="themeMode" onchange="setThemeMode(this.value);customize()"><option value="dark">Dark</option><option value="light">Light</option><option value="midnight">Midnight</option><option value="emerald">Emerald</option><option value="graphite">Graphite</option><option value="ocean">Ocean</option><option value="plum">Plum</option><option value="sunrise">Sunrise</option><option value="contrast">Contrast</option></select></label><label>Font<select id="fontFamily" onchange="saveUi({font:this.value})"><option value="Segoe UI, Arial, sans-serif">Segoe UI</option><option value="Inter, Segoe UI, Arial, sans-serif">Inter style</option><option value="Trebuchet MS, Arial, sans-serif">Trebuchet</option><option value="Verdana, Arial, sans-serif">Verdana</option><option value="Georgia, serif">Georgia</option><option value="Consolas, monospace">Consolas</option></select></label><label>Content width<input id="contentWidth" type="range" min="900" max="1600" step="20" oninput="saveUi({contentWidth:this.value})"></label><label>Content preset<select id="contentMode" onchange="setUiFlag('contentMode',this.value)"><option value="normal">Normal</option><option value="wide">Wide</option><option value="narrow">Narrow</option></select></label><label>Colour intensity<select id="colorMode" onchange="setUiFlag('colorMode',this.value)"><option value="normal">Balanced</option><option value="vivid">Vivid</option><option value="mono">Muted</option></select></label><label>Surface glass<select id="glassMode" onchange="setUiFlag('glass',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Background glow<input id="bgGlow" type="range" min="0" max="2.4" step=".1" oninput="saveUi({bgGlow:this.value})"></label><label>Animated background<select id="animatedBg" onchange="setUiFlag('animatedBg',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Panel opacity<input id="panelOpacity" type="range" min=".72" max="1" step=".02" oninput="saveUi({panelOpacity:this.value})"></label><label>Border strength<input id="borderStrength" type="range" min=".25" max="2.2" step=".05" oninput="saveUi({borderStrength:this.value})"></label><label>Shadow depth<input id="shadowDepth" type="range" min="0" max="2.4" step=".1" oninput="saveUi({shadowDepth:this.value})"></label><label>Navigation width<input id="navWidth" type="range" min="80" max="320" step="10" oninput="saveUi({navWidth:this.value})"></label></div><div class="theme-stream-actions"><button onclick="setPreset(currentTheme().mode);customize()">Reset current preset</button><button onclick="saveUi({glass:true,bgGlow:1.4,shadowDepth:1.6,borderStrength:1.25});applyTheme();customize()">Formal glass</button><button onclick="saveUi({colorMode:'vivid',animatedBg:'yes',bgGlow:1.8,accentGlowMode:'yes',accentGlow:1.1});applyTheme();customize()">Vivid animated</button><button onclick="saveUi({colorMode:'mono',animatedBg:'no',bgGlow:.4,shadowDepth:.6,borderStrength:.7});applyTheme();customize()">Calm focus</button></div></div></details></div>`}
function colorTile([id,name,key,use]){return `<label class="color-tile"><input id="${id}" type="color" data-hex="${id}Hex" onchange="setThemeColor('${key}',this.value);syncColorHexes()"><span class="color-meta"><span class="color-name">${name}</span><span class="color-use">${use}</span></span><span id="${id}Hex" class="color-hex">---</span></label>`}
function colorStudioPanel(){return `<div class="panel color-studio custom-wide"><div class="color-studio-head"><div><span class="settings-menu-kicker">Palette</span><h2>Colours</h2><p class="muted">Tune every important surface with clean swatches and live preview values.</p></div><div class="palette-actions"><button onclick="setPreset(currentTheme().mode);customize()">Reset preset colours</button><button class="primary" onclick="saveUi({colorMode:'vivid'});applyTheme();customize()">Vivid colour</button><button onclick="saveUi({colorMode:'mono'});applyTheme();customize()">Muted colour</button></div></div><div class="color-palette-grid">${colorStudioItems.map(colorTile).join('')}</div><div class="palette-strip">${colorStudioItems.map(x=>`<span style="background:var(${x[2]})"></span>`).join('')}</div></div>`}
function syncColorHexes(){colorStudioItems.forEach(([id])=>{let el=document.getElementById(id),hex=document.getElementById(id+'Hex');if(el&&hex)hex.textContent=(el.value||'').toUpperCase()})}

const baseApplyPolishFlags=applyPolishFlags;
applyPolishFlags=function(){let c=ui();baseApplyPolishFlags();let r=document.documentElement;r.style.setProperty('--hoverScale',c.hoverScale||1);r.style.setProperty('--panelOpacity',c.panelOpacity||1);r.style.setProperty('--borderStrength',c.borderStrength||1);r.style.setProperty('--navWidth',(c.navWidth||220)+'px');r.style.setProperty('--contentWidth',(c.contentWidth||1240)+'px');r.style.setProperty('--lineHeight',c.lineHeight||1.45);r.style.setProperty('--buttonRoundness',(c.buttonRoundness||8)+'px');r.style.setProperty('--fieldRoundness',(c.fieldRoundness||8)+'px');r.style.setProperty('--formGap',(c.formGap||10)+'px');r.style.setProperty('--blurStrength',(c.blurStrength||10)+'px');r.style.setProperty('--accentGlow',c.accentGlow||0);r.style.setProperty('--pageFade',(c.pageFade||.18)+'s');r.style.setProperty('--letterSpace',(c.letterSpace||0)+'px');['animated-bg','card-shine','accent-glow','nav-compact','wide-content','narrow-content','soft-fields','outline-buttons','striped-tables','row-hover','dense-forms','large-forms','high-contrast-lines','soft-lines','square-controls','pill-controls','monochrome','vivid-colors'].forEach(cls=>document.body.classList.remove(cls));['animatedBg','cardShine','accentGlowMode','navCompact','contentMode','fieldStyle','buttonStyle','tableStripe','rowHover','formDensity','lineStyle','controlShape','colorMode'].forEach(k=>{});if(c.animatedBg==='yes')document.body.classList.add('animated-bg');if(c.cardShine==='yes')document.body.classList.add('card-shine');if(c.accentGlowMode==='yes')document.body.classList.add('accent-glow');if(c.navCompact==='yes')document.body.classList.add('nav-compact');if(c.contentMode==='wide')document.body.classList.add('wide-content');if(c.contentMode==='narrow')document.body.classList.add('narrow-content');if(c.fieldStyle==='soft')document.body.classList.add('soft-fields');if(c.buttonStyle==='outline')document.body.classList.add('outline-buttons');if(c.tableStripe==='yes')document.body.classList.add('striped-tables');if(c.rowHover==='yes')document.body.classList.add('row-hover');if(c.formDensity==='compact')document.body.classList.add('dense-forms');if(c.formDensity==='large')document.body.classList.add('large-forms');if(c.lineStyle==='strong')document.body.classList.add('high-contrast-lines');if(c.lineStyle==='soft')document.body.classList.add('soft-lines');if(c.controlShape==='square')document.body.classList.add('square-controls');if(c.controlShape==='pill')document.body.classList.add('pill-controls');if(c.colorMode==='mono')document.body.classList.add('monochrome');if(c.colorMode==='vivid')document.body.classList.add('vivid-colors')};
customizationMotionPanel=function(custom){return `<div class="panel custom-motion-panel custom-wide"><div class="custom-panel-head"><div><span class="settings-menu-kicker">Animation</span><h2>Animation and Motion</h2><p class="muted">Fine tune motion, hover, page entrance, background movement, and visual feedback.</p></div><span class="pill">${custom.motion==='lively'?'Better animations':custom.motion==='reduced'?'Reduced motion':'Normal motion'}</span></div>${motionButtons(custom)}<div class="control-grid motion-options" style="margin-top:12px"><label>Hover lift<input id="hoverLift" type="range" min="0" max="8" step="1" oninput="saveUi({hoverLift:this.value})"></label><label>Hover scale<input id="hoverScale" type="range" min="1" max="1.03" step=".005" oninput="saveUi({hoverScale:this.value})"></label><label>Page fade speed<input id="pageFade" type="range" min="0" max=".8" step=".05" oninput="saveUi({pageFade:this.value})"></label><label>Background glow<input id="bgGlow" type="range" min="0" max="2.4" step=".1" oninput="saveUi({bgGlow:this.value})"></label><label>Animated background<select id="animatedBg" onchange="setUiFlag('animatedBg',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Panel shine<select id="cardShine" onchange="setUiFlag('cardShine',this.value)"><option value="no">Off</option><option value="yes">On hover</option></select></label><label>Panel hover<select id="panelHover" onchange="setUiFlag('panelHover',this.value)"><option value="on">On</option><option value="off">Off</option></select></label><label>Button press<select id="buttonBounce" onchange="setUiFlag('buttonBounce',this.value)"><option value="on">Soft press</option><option value="off">Static</option></select></label><label>Accent glow<select id="accentGlowMode" onchange="setUiFlag('accentGlowMode',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Glow strength<input id="accentGlow" type="range" min="0" max="2" step=".1" oninput="saveUi({accentGlow:this.value})"></label><label>Table row hover<select id="rowHover" onchange="setUiFlag('rowHover',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Color intensity<select id="colorMode" onchange="setUiFlag('colorMode',this.value)"><option value="normal">Normal</option><option value="vivid">Vivid</option><option value="mono">Muted</option></select></label></div></div>`};
fillCustomizeValues=function(custom,theme){let colors={...themePresets[theme.mode],...theme.colors};[['cBg','--bg'],['cPanel','--panel'],['cText','--text'],['cMuted','--muted'],['cAccent','--blue'],['cSuccess','--green'],['cAmber','--amber'],['cRed','--red'],['cNav','--nav'],['cTop','--top'],['cLine','--line'],['cField','--field']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=colors[key]});[['fontScale','fontScale'],['density','density'],['cardRadius','cardRadius'],['controlSize','controlSize'],['hoverLift','hoverLift'],['bgGlow','bgGlow'],['shadowDepth','shadowDepth'],['headingScale','headingScale'],['hoverScale','hoverScale'],['pageFade','pageFade'],['accentGlow','accentGlow'],['panelOpacity','panelOpacity'],['borderStrength','borderStrength'],['navWidth','navWidth'],['contentWidth','contentWidth'],['lineHeight','lineHeight'],['buttonRoundness','buttonRoundness'],['fieldRoundness','fieldRoundness'],['formGap','formGap'],['blurStrength','blurStrength'],['letterSpace','letterSpace']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||({fontScale:1,density:1,cardRadius:8,controlSize:1,hoverLift:2,bgGlow:1,shadowDepth:1,headingScale:1,hoverScale:1,pageFade:.18,accentGlow:0,panelOpacity:1,borderStrength:1,navWidth:220,contentWidth:1240,lineHeight:1.45,buttonRoundness:8,fieldRoundness:8,formGap:10,blurStrength:10,letterSpace:0}[key])});[['appTitle','appTitle'],['dashTitle','dashTitle'],['adminTitle','adminTitle'],['studentTitle','studentTitle']].forEach(([id,key])=>{let el=$('#'+id);if(el)el.value=custom[key]||''});let font=$('#fontFamily');if(font)font.value=custom.font||'Segoe UI, Arial, sans-serif';[['themeMode',theme.mode||'dark'],['glassMode',custom.glass?'yes':'no'],['densityMode',custom.densityMode||'normal'],['focusMode',custom.focusMode?'yes':'no'],['panelHover',custom.panelHover||'on'],['buttonBounce',custom.buttonBounce||'on'],['tableDensity',custom.tableDensity||'comfortable'],['stickyTopbar',custom.stickyTopbar||'no'],['animatedBg',custom.animatedBg||'no'],['cardShine',custom.cardShine||'no'],['accentGlowMode',custom.accentGlowMode||'no'],['rowHover',custom.rowHover||'no'],['colorMode',custom.colorMode||'normal'],['navCompact',custom.navCompact||'no'],['contentMode',custom.contentMode||'normal'],['fieldStyle',custom.fieldStyle||'standard'],['buttonStyle',custom.buttonStyle||'filled'],['tableStripe',custom.tableStripe||'no'],['formDensity',custom.formDensity||'normal'],['lineStyle',custom.lineStyle||'normal'],['controlShape',custom.controlShape||'normal']].forEach(([id,val])=>{let el=$('#'+id);if(el)el.value=val})};
customize=function(){let theme=currentTheme(),custom=ui();app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Customisation Panel</h2><p class="muted">Full visual, animation, layout, typography, table, and control customization for this app.</p></div><div class="mini-rings"></div></section><section class="custom-panel custom-panel-upgraded">${themeStudioPanel(custom,false)}${customizationMotionPanel(custom)}${headingStudioPanel()}${colorStudioPanel()}<div class="panel custom-wide"><h2>Layout, Controls, and Tables</h2><div class="control-grid"><label>Font size<input id="fontScale" type="range" min=".8" max="1.4" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".75" max="1.55" step=".05" oninput="saveUi({density:this.value})"></label><label>Card roundness<input id="cardRadius" type="range" min="0" max="28" step="1" oninput="saveUi({cardRadius:this.value})"></label><label>Control size<input id="controlSize" type="range" min=".85" max="1.4" step=".05" oninput="saveUi({controlSize:this.value})"></label><label>Shadow depth<input id="shadowDepth" type="range" min="0" max="2.4" step=".1" oninput="saveUi({shadowDepth:this.value})"></label><label>Panel opacity<input id="panelOpacity" type="range" min=".72" max="1" step=".02" oninput="saveUi({panelOpacity:this.value})"></label><label>Border strength<input id="borderStrength" type="range" min=".25" max="2.2" step=".05" oninput="saveUi({borderStrength:this.value})"></label><label>Navigation width<input id="navWidth" type="range" min="80" max="320" step="10" oninput="saveUi({navWidth:this.value})"></label><label>Button roundness<input id="buttonRoundness" type="range" min="0" max="28" step="1" oninput="saveUi({buttonRoundness:this.value})"></label><label>Field roundness<input id="fieldRoundness" type="range" min="0" max="28" step="1" oninput="saveUi({fieldRoundness:this.value})"></label><label>Form gap<input id="formGap" type="range" min="4" max="22" step="1" oninput="saveUi({formGap:this.value})"></label><label>Blur strength<input id="blurStrength" type="range" min="0" max="22" step="1" oninput="saveUi({blurStrength:this.value})"></label><label>Panel glass<select id="glassMode" onchange="setUiFlag('glass',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Panel density<select id="densityMode" onchange="setUiFlag('densityMode',this.value)"><option value="normal">Comfortable</option><option value="compact">Compact</option></select></label><label>Focus mode<select id="focusMode" onchange="setUiFlag('focusMode',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Compact navigation<select id="navCompact" onchange="setUiFlag('navCompact',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Field style<select id="fieldStyle" onchange="setUiFlag('fieldStyle',this.value)"><option value="standard">Standard</option><option value="soft">Soft</option></select></label><label>Button style<select id="buttonStyle" onchange="setUiFlag('buttonStyle',this.value)"><option value="filled">Filled</option><option value="outline">Outline</option></select></label><label>Control shape<select id="controlShape" onchange="setUiFlag('controlShape',this.value)"><option value="normal">Normal</option><option value="square">Square</option><option value="pill">Pill</option></select></label><label>Table density<select id="tableDensity" onchange="setUiFlag('tableDensity',this.value)"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></label><label>Table stripes<select id="tableStripe" onchange="setUiFlag('tableStripe',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Sticky top bar<select id="stickyTopbar" onchange="setUiFlag('stickyTopbar',this.value)"><option value="no">Normal</option><option value="yes">Sticky</option></select></label><label>Form density<select id="formDensity" onchange="setUiFlag('formDensity',this.value)"><option value="normal">Normal</option><option value="compact">Compact</option><option value="large">Large</option></select></label><label>Line style<select id="lineStyle" onchange="setUiFlag('lineStyle',this.value)"><option value="normal">Normal</option><option value="soft">Soft</option><option value="strong">Strong</option></select></label></div><div class="preview-strip" style="margin-top:14px"><div><b>Preview</b><p class="muted">Cards, lines, and text update live.</p></div><div><b>Accent</b><p class="ok">Active colour</p></div><div class="control-preview"><b>Control</b><button class="primary">Button</button></div></div><button class="danger" style="margin-top:12px" onclick="resetCustomize()">Reset customisation</button></div></section>`;applyTheme();fillCustomizeValues(custom,theme);syncColorHexes()}
const layoutCleanStyle=document.createElement('style');layoutCleanStyle.textContent=`
.layout-studio{display:grid;gap:14px}
.layout-studio-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:2px}
.layout-studio-head h2{margin:0;font-size:clamp(24px,2vw,34px)}
.layout-studio-head p{margin:6px 0 0;max-width:680px}
.layout-groups{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.layout-group{border:1px solid color-mix(in srgb,var(--line) 88%,transparent);background:color-mix(in srgb,var(--field) 38%,transparent);border-radius:12px;padding:14px;display:grid;gap:12px}
.layout-group h3{margin:0;font-size:15px}
.layout-group .control-grid{grid-template-columns:repeat(2,minmax(170px,1fr));gap:12px}
.layout-group label{background:color-mix(in srgb,var(--panel) 72%,transparent);border:1px solid color-mix(in srgb,var(--line) 70%,transparent);border-radius:10px;padding:10px;min-height:72px}
.layout-group input[type=range]{margin-top:8px}
.layout-preview{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.layout-preview>div{border:1px solid var(--line);border-radius:12px;padding:14px;background:color-mix(in srgb,var(--field) 55%,transparent);min-height:94px}
.layout-actions{display:flex;justify-content:flex-end;gap:10px}
@media(max-width:900px){.layout-groups,.layout-preview{grid-template-columns:1fr}.layout-group .control-grid{grid-template-columns:1fr}.layout-studio-head{display:block}}
`;document.head.appendChild(layoutCleanStyle);
function layoutControlsPanel(){return `<div class="panel custom-wide layout-studio"><div class="layout-studio-head"><div><span class="settings-menu-kicker">Layout</span><h2>Layout, Controls, and Tables</h2><p class="muted">The same controls are grouped so the page is easier to scan and adjust.</p></div><span class="pill">24 options</span></div><div class="layout-groups"><section class="layout-group"><h3>Core layout</h3><div class="control-grid"><label>Font size<input id="fontScale" type="range" min=".8" max="1.4" step=".05" oninput="saveUi({fontScale:this.value})"></label><label>Spacing<input id="density" type="range" min=".75" max="1.55" step=".05" oninput="saveUi({density:this.value})"></label><label>Card roundness<input id="cardRadius" type="range" min="0" max="28" step="1" oninput="saveUi({cardRadius:this.value})"></label><label>Content width<input id="contentWidth" type="range" min="980" max="1680" step="20" oninput="saveUi({contentWidth:this.value})"></label></div></section><section class="layout-group"><h3>Surface style</h3><div class="control-grid"><label>Shadow depth<input id="shadowDepth" type="range" min="0" max="2.4" step=".1" oninput="saveUi({shadowDepth:this.value})"></label><label>Panel opacity<input id="panelOpacity" type="range" min=".72" max="1" step=".02" oninput="saveUi({panelOpacity:this.value})"></label><label>Border strength<input id="borderStrength" type="range" min=".25" max="2.2" step=".05" oninput="saveUi({borderStrength:this.value})"></label><label>Blur strength<input id="blurStrength" type="range" min="0" max="22" step="1" oninput="saveUi({blurStrength:this.value})"></label><label>Panel glass<select id="glassMode" onchange="setUiFlag('glass',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Line style<select id="lineStyle" onchange="setUiFlag('lineStyle',this.value)"><option value="normal">Normal</option><option value="soft">Soft</option><option value="strong">Strong</option></select></label></div></section><section class="layout-group"><h3>Controls and forms</h3><div class="control-grid"><label>Control size<input id="controlSize" type="range" min=".85" max="1.4" step=".05" oninput="saveUi({controlSize:this.value})"></label><label>Button roundness<input id="buttonRoundness" type="range" min="0" max="28" step="1" oninput="saveUi({buttonRoundness:this.value})"></label><label>Field roundness<input id="fieldRoundness" type="range" min="0" max="28" step="1" oninput="saveUi({fieldRoundness:this.value})"></label><label>Form gap<input id="formGap" type="range" min="4" max="22" step="1" oninput="saveUi({formGap:this.value})"></label><label>Field style<select id="fieldStyle" onchange="setUiFlag('fieldStyle',this.value)"><option value="standard">Standard</option><option value="soft">Soft</option></select></label><label>Button style<select id="buttonStyle" onchange="setUiFlag('buttonStyle',this.value)"><option value="filled">Filled</option><option value="outline">Outline</option></select></label><label>Control shape<select id="controlShape" onchange="setUiFlag('controlShape',this.value)"><option value="normal">Normal</option><option value="square">Square</option><option value="pill">Pill</option></select></label><label>Form density<select id="formDensity" onchange="setUiFlag('formDensity',this.value)"><option value="normal">Normal</option><option value="compact">Compact</option><option value="large">Large</option></select></label></div></section><section class="layout-group"><h3>Navigation and tables</h3><div class="control-grid"><label>Navigation width<input id="navWidth" type="range" min="80" max="320" step="10" oninput="saveUi({navWidth:this.value})"></label><label>Panel density<select id="densityMode" onchange="setUiFlag('densityMode',this.value)"><option value="normal">Comfortable</option><option value="compact">Compact</option></select></label><label>Focus mode<select id="focusMode" onchange="setUiFlag('focusMode',this.value==='yes')"><option value="no">Off</option><option value="yes">On</option></select></label><label>Compact navigation<select id="navCompact" onchange="setUiFlag('navCompact',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Table density<select id="tableDensity" onchange="setUiFlag('tableDensity',this.value)"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></label><label>Table stripes<select id="tableStripe" onchange="setUiFlag('tableStripe',this.value)"><option value="no">Off</option><option value="yes">On</option></select></label><label>Sticky top bar<select id="stickyTopbar" onchange="setUiFlag('stickyTopbar',this.value)"><option value="no">Normal</option><option value="yes">Sticky</option></select></label></div></section></div><div class="layout-preview"><div><b>Preview</b><p class="muted">Cards, lines, and text update live.</p></div><div><b>Accent</b><p class="ok">Active colour</p></div><div class="control-preview"><b>Control</b><button class="primary">Button</button></div></div><div class="layout-actions"><button class="danger" onclick="resetCustomize()">Reset customisation</button></div></div>`}
const controlPreviewStyle=document.createElement('style');controlPreviewStyle.textContent=`
.control-preview{display:grid;gap:12px;align-content:start}
.control-preview b{font-size:14px}
.control-preview .preview-control-stack{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.control-preview .preview-secondary{background:var(--button);color:var(--text);border:1px solid var(--line);box-shadow:none}
.control-preview .preview-field{min-width:150px;max-width:220px;height:42px;margin:0}
`;document.head.appendChild(controlPreviewStyle);
const originalLayoutControlsPanel=layoutControlsPanel;
layoutControlsPanel=function(){return originalLayoutControlsPanel().replace(`<div class="control-preview"><b>Control</b><button class="primary">Button</button></div>`,`<div class="control-preview"><b>Control preview</b><div class="preview-control-stack"><button class="primary">Primary</button><button class="preview-secondary">Secondary</button><input class="preview-field" placeholder="Field preview" value=""></div></div>`)};
customize=function(){let theme=currentTheme(),custom=ui();app.innerHTML=`<section class="panel hero dash-hero"><div><h2>Customisation Panel</h2><p class="muted">Full visual, animation, layout, typography, table, and control customization for this app.</p></div><div class="mini-rings"></div></section><section class="custom-panel custom-panel-upgraded">${themeStudioPanel(custom,false)}${customizationMotionPanel(custom)}${headingStudioPanel()}${colorStudioPanel()}${layoutControlsPanel()}</section>`;applyTheme();fillCustomizeValues(custom,theme);syncColorHexes()}
const securityCenterStyle=document.createElement('style');securityCenterStyle.textContent=`.security-center-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:14px}.security-card{border-color:color-mix(in srgb,var(--blue) 30%,var(--line));background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}.security-list{display:grid;gap:8px;max-height:360px;overflow:auto}.security-row{border:1px solid var(--line);border-radius:8px;padding:10px;background:color-mix(in srgb,var(--field) 55%,transparent)}.security-row b{display:block}.security-row small{color:var(--muted)}.security-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.security-actions input{max-width:220px}`;document.head.appendChild(securityCenterStyle);
function secRows(rows){return (rows||[]).slice().reverse().slice(0,60).map(x=>`<div class="security-row"><b>${esc(x.action||x.kind||x.role||'Security')}</b><small>${when(x.time)} ${esc(x.actor_role||x.identity||'')} ${esc(x.status||'')}</small><p class="muted">${esc(x.target||x.reason||x.permissions||'')}</p></div>`).join('')||emptyState('No rows yet.')}
security=async function(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.','notice bad');return}let s=(await api('/api/security/dashboard')).security||{};app.innerHTML=`${adminTabs()}<section class="panel hero dash-hero"><div><span class="role-badge">Security Center</span><h2>Security Center</h2><p class="muted">Passwords, lockouts, permissions, audit logs, lockdown alerts, backups, and exports.</p></div><div class="mini-rings"></div></section><div class="grid"><section class="panel stat"><h3>Encryption</h3><h1>${s.encryption?.enabled?'ON':'OFF'}</h1><p>${s.encryption?.encrypted_files||0} encrypted file(s)</p></section><section class="panel stat"><h3>Failed Logins</h3><h1>${s.failed_login_count||0}</h1><p>${s.login_attempt_count||0} total attempts</p></section><section class="panel stat"><h3>Lockdown Alerts</h3><h1>${s.lockdown_alert_count||0}</h1><p>${s.active_lockdown_alert_count||0} active</p></section><section class="panel stat"><h3>Last Backup</h3><h1>${s.last_backup?.exists?'YES':'NO'}</h1><p>${esc(s.last_backup?.name||'None')}</p></section></div><div class="security-center-grid"><section class="panel security-card"><h2>Account Security</h2><p class="muted">Strong passwords are enforced. Legacy plain passwords migrate to hashes after successful login.</p><div class="security-actions"><input id="forceSid" placeholder="User ID"><button onclick="forcePasswordChange()">Force password change</button><input id="unlockId" placeholder="Unlock ID"><button onclick="unlockAccount()">Unlock</button></div></section><section class="panel security-card"><h2>Permission Matrix</h2><div class="security-list">${secRows(s.permissions||[])}</div></section><section class="panel security-card"><h2>Login Attempts and Lockouts</h2><div class="security-list">${secRows(s.login_attempts||[])}</div></section><section class="panel security-card"><h2>Audit Logs</h2><div class="security-list">${secRows(s.audit||[])}</div></section><section class="panel security-card"><h2>Lockdown / Suspicious Activity</h2><div class="security-list">${secRows(s.lockdown_events||s.lockdown_summary||[])}</div></section><section class="panel security-card"><h2>Backups and Restore Points</h2>${backupRestorePanel(s)}</section></div>`}
async function forcePasswordChange(){let id=$('#forceSid')?.value||'';let j=await api('/api/security/force-password-change',{method:'POST',body:JSON.stringify({stud_id:id})});alert(j.message);security()}
async function unlockAccount(){let id=$('#unlockId')?.value||'';let j=await api('/api/security/unlock-account',{method:'POST',body:JSON.stringify({kind:'student',identity:id})});alert(j.message);security()}
document.addEventListener('copy',e=>{if(state.session&&!state.session.submitted){e.preventDefault();reportLock('copy blocked')}});document.addEventListener('paste',e=>{if(state.session&&!state.session.submitted){e.preventDefault();reportLock('paste blocked')}});document.addEventListener('keydown',e=>{if(state.session&&!state.session.submitted&&((e.ctrlKey||e.metaKey)&&['p','s','c','v'].includes(e.key.toLowerCase()))){e.preventDefault();reportLock('shortcut '+e.key+' blocked')}});document.addEventListener('fullscreenchange',()=>{if(state.session&&!document.fullscreenElement)reportLock('fullscreen exited')});
const securityCleanStyle=document.createElement('style');securityCleanStyle.textContent=`
.security-summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}.security-mini{padding:14px!important;min-height:96px}.security-mini h3{margin:0 0 8px;font-size:13px;color:var(--muted);text-transform:uppercase}.security-mini b{font-size:28px;display:block}.security-mini p{margin:4px 0 0;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.security-clean-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.security-wide{grid-column:1/-1}.security-clean-card h2{font-size:24px;margin:0 0 10px}.security-clean-list{display:grid;gap:8px;max-height:260px;overflow:auto}.security-clean-row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:start;border:1px solid var(--line);border-radius:8px;padding:10px;background:color-mix(in srgb,var(--field) 48%,transparent)}.security-clean-row b{font-size:15px}.security-clean-row span{color:var(--muted);font-size:12px}.security-clean-row p{grid-column:1/-1;margin:0;color:var(--muted);font-size:13px}.security-control-row{display:grid;grid-template-columns:1fr auto;gap:10px;margin-top:10px}.security-backup-actions{display:flex;gap:10px;flex-wrap:wrap}.security-backup-actions button{min-width:170px}.security-file-row{display:grid;grid-template-columns:1fr auto;gap:10px;margin-top:10px}.security-file-row input{min-height:46px}@media(max-width:1000px){.security-summary,.security-clean-grid{grid-template-columns:1fr 1fr}}@media(max-width:650px){.security-summary,.security-clean-grid,.security-control-row,.security-file-row{grid-template-columns:1fr}}
`;document.head.appendChild(securityCleanStyle);
function cleanTime(x){return x?when(x):''}
function cleanRows(rows,empty='No records yet.'){return (rows||[]).slice().reverse().slice(0,8).map(x=>`<div class="security-clean-row"><div><b>${esc(x.action||x.kind||x.role||x.identity||'Security')}</b><span>${cleanTime(x.time)} ${esc(x.actor_role||x.status||'')}</span></div><span class="pill">${esc(x.success===false?'Blocked':x.success===true?'Allowed':x.role?'Role':'Log')}</span><p>${esc(x.target||x.reason||x.permissions||'')}</p></div>`).join('')||emptyState(empty)}
function compactBackupPanel(s){let last=s.last_backup||{};return `<section class="panel security-clean-card security-wide"><h2>Backups and Restore Points</h2><p class="muted">Last backup: ${esc(last.name||'None')}</p><div class="security-backup-actions"><button class="primary" onclick="createSecureBackup()">Create Secure Backup</button><button onclick="location.href='/api/security/export-plain.zip'">Export Plain CSV ZIP</button></div><div class="security-file-row"><input id="restoreFile" type="file" accept=".zip"><button onclick="restoreSecureBackup()">Restore Backup</button></div><div class="security-file-row"><input id="importPrevFile" type="file" accept=".zip,.csv,.json"><button onclick="importPreviousData()">Import Previous Data</button></div></section>`}
security=async function(){if(!state.status.admin_ok){app.innerHTML=msg('Admin login required.','notice bad');return}let s=(await api('/api/security/dashboard')).security||{};app.innerHTML=`${adminTabs()}<section class="panel hero dash-hero"><div><span class="role-badge">Security Center</span><h2>Security Center</h2><p class="muted">Clean security controls for accounts, permissions, activity, and backups.</p></div><div class="mini-rings"></div></section><div class="security-summary"><section class="panel security-mini"><h3>Encryption</h3><b>${s.encryption?.enabled?'On':'Off'}</b><p>${s.encryption?.encrypted_files||0} files protected</p></section><section class="panel security-mini"><h3>Failed Logins</h3><b>${s.failed_login_count||0}</b><p>${s.login_attempt_count||0} total attempts</p></section><section class="panel security-mini"><h3>Lockdown</h3><b>${s.lockdown_alert_count||0}</b><p>${s.active_lockdown_alert_count||0} active alerts</p></section><section class="panel security-mini"><h3>Backup</h3><b>${s.last_backup?.exists?'Ready':'None'}</b><p>${esc(s.last_backup?.name||'Create one now')}</p></section></div><div class="security-clean-grid"><section class="panel security-clean-card"><h2>Account Security</h2><p class="muted">Force a password reset or unlock an account after verifying the user.</p><div class="security-control-row"><input id="forceSid" placeholder="User ID"><button onclick="forcePasswordChange()">Force reset</button></div><div class="security-control-row"><input id="unlockId" placeholder="Unlock ID"><button onclick="unlockAccount()">Unlock</button></div></section><section class="panel security-clean-card"><h2>Permission Matrix</h2><div class="security-clean-list">${cleanRows(s.permissions||[],'No roles yet.')}</div></section><section class="panel security-clean-card"><h2>Recent Login Activity</h2><div class="security-clean-list">${cleanRows(s.login_attempts||[],'No login attempts yet.')}</div></section><section class="panel security-clean-card"><h2>Audit Logs</h2><div class="security-clean-list">${cleanRows(s.audit||[],'No audit logs yet.')}</div></section><section class="panel security-clean-card security-wide"><h2>Lockdown / Suspicious Activity</h2><div class="security-clean-list">${cleanRows(s.lockdown_events||s.lockdown_summary||[],'No suspicious activity yet.')}</div></section>${compactBackupPanel(s)}</div>`}
const passwordGuide='Password must be 8+ characters with uppercase, lowercase, number, and special character. Example: Student@123';
function passwordHint(){return `<p class="password-help">Password rule: ${passwordGuide}</p><div id="passwordError" class="notice bad password-error" style="display:none"></div>`}
function showPasswordError(text){let box=document.getElementById('passwordError');if(box){box.textContent=text||passwordGuide;box.style.display='block'}else{app.insertAdjacentHTML('afterbegin',msg(text||passwordGuide,'notice bad'))}}
function clientPasswordIssue(value){let p=String(value||'');if(p.length<8)return passwordGuide;if(!/[a-z]/.test(p))return passwordGuide;if(!/[A-Z]/.test(p))return passwordGuide;if(!/[0-9]/.test(p))return passwordGuide;if(!/[^A-Za-z0-9]/.test(p))return passwordGuide;return ''}
const oldSaveStudentWithGuide=saveStudent;
function validBirthdateInput(){let el=$('#sbirthdate'),value=el?.value||'';if(!value){alert('Select a valid birthdate from the calendar.');el?.focus();return false}let match=value.match(/^(\d{4})-(\d{2})-(\d{2})$/),today=new Date();if(!match){alert('Select a valid birthdate from the calendar.');el?.focus();return false}let date=new Date(`${value}T00:00:00`),valid=date.getFullYear()===Number(match[1])&&date.getMonth()+1===Number(match[2])&&date.getDate()===Number(match[3]);if(!valid||date>new Date(today.getFullYear(),today.getMonth(),today.getDate())||date.getFullYear()<1900){alert('Birthdate must be a real calendar date from 01-01-1900 to today.');el?.focus();return false}return true}
saveStudent=async function(){if(!validBirthdateInput())return;let pw=$('#spw')?.value||'';if(pw){let issue=clientPasswordIssue(pw);if(issue){showPasswordError(issue);return}}try{let r=await api('/api/students',{method:'POST',body:JSON.stringify({stud_id:$('#sid').value,name:$('#sname').value,birthdate:$('#sbirthdate')?.value||'',password:pw,role:$('#srole')?.value||'Student',class:$('#sclass')?.value||''})});let note=r.generated_password?`Account saved. Auto-generated password: ${r.generated_password}`:(r.message||'Account saved.');app.insertAdjacentHTML('afterbegin',msg(note,'notice ok'));loadStudents()}catch(e){showPasswordError(e.message)}}
changeAdmin=async function(){let issue=clientPasswordIssue($('#newAdmin')?.value||'');if(issue){showPasswordError(issue);return}try{await api('/api/admin/password',{method:'POST',body:JSON.stringify({current:$('#oldAdmin').value,new:$('#newAdmin').value})});alert('Admin password changed')}catch(e){showPasswordError(e.message)}}
changeStudentPw=async function(){let issue=clientPasswordIssue($('#newPw')?.value||'');if(issue){showPasswordError(issue);return}try{await api('/api/student/password',{method:'POST',body:JSON.stringify({current:$('#curPw').value,new:$('#newPw').value})});alert('Password changed')}catch(e){showPasswordError(e.message)}}
accountQuickPanel=function(){return `<section class="panel account-panel"><div class="account-head"><div><span class="role-badge">Accounts</span><h2>Add Student / Teacher Record</h2><p class="muted">Class decides which test list the student can see.</p></div><button class="shrink" onclick="roleAdmin()">Full CSV</button></div><div class="account-form-grid"><input class="wide" id="sid" placeholder="User ID"><input class="wide" id="sname" placeholder="Full name"><input id="sclass" placeholder="Class"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary save" onclick="saveStudent()">Save</button></div>${passwordHint()}<div class="account-actions"><button onclick="location.href='/api/students/download'">All Accounts CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button></div><div class="account-table-box"><div id="students"></div></div></section>`}
function accountFullPanel(){return `<section class="panel account-panel account-full"><div class="account-head"><div><span class="role-badge">Account CSV</span><h2>Accounts and Roles</h2><p class="muted">Add users, assign class visibility, export role CSV files, and review the current account list.</p></div><button class="shrink" onclick="admin()">Back to Admin</button></div><div class="account-form-grid full"><input class="wide" id="sid" placeholder="User ID"><input class="wide" id="sname" placeholder="Full name"><input id="sclass" placeholder="Class"><input id="spw" placeholder="Password"><select id="srole"><option>Student</option><option>Teacher</option><option>Viewer/Parent</option></select><button class="primary save" onclick="saveStudent()">Save Account</button></div>${passwordHint()}<div class="account-actions export-strip"><button onclick="location.href='/api/students/download'">All Accounts CSV</button><button onclick="location.href='/api/students/download?role=Student'">Students CSV</button><button onclick="location.href='/api/students/download?role=Teacher'">Teachers CSV</button><button onclick="location.href='/api/students/download?role=Viewer/Parent'">Viewer/Parent CSV</button><button onclick="roles()">Permission Matrix</button></div><div class="account-table-box"><div class="table-title"><b>Current Users</b><span class="muted">Delete removes the row from the CSV account file.</span></div><div id="students"></div></div></section>`}
adminPasswordPanel=function(){return `<section class="panel password-panel"><div class="account-head"><div><span class="role-badge">Security</span><h2>Admin Password</h2><p class="muted">Change the admin password used for protected panels.</p></div></div><div class="password-stack"><div class="password-fields"><input id="oldAdmin" type="password" placeholder="Current password"><input id="newAdmin" type="password" placeholder="New password"></div><button class="primary" onclick="changeAdmin()">Change Password</button>${passwordHint()}</div></section>`}
studentWorkspace=async function(){await loadTests();let sessions=(await api('/api/sessions')).sessions;let done=sessions.reduce((a,s)=>a+(s.answered||0),0),total=Math.max(1,sessions.reduce((a,s)=>a+(s.total||0),0)),pct=Math.round(done/total*100);app.innerHTML=`<section class="panel hero student-hero"><div><span class="role-badge">Student Workspace</span><h2>Welcome, ${esc(state.status.student.name)}</h2><p class="muted">Start tests, resume saved work, and manage your password.</p></div><div class="progress-ring" style="--progress:${pct}%" data-label="${pct}%"></div></section><div class="split"><section class="panel quick-card"><h2>Available Tests</h2>${testsTable(false)}</section><section class="panel quick-card"><h2>Resume Sessions</h2>${savedSessionRows(sessions)}</section></div><section class="panel"><h2>Change Password</h2><div class="row"><input id="curPw" type="password" placeholder="Current"><input id="newPw" type="password" placeholder="New"><button onclick="changeStudentPw()">Change</button></div>${passwordHint()}</section>`}
student=async function(){if(!state.status.student){app.innerHTML=`<section class="panel"><h2>Student Login</h2><div class="row"><input id="studId" placeholder="Stud ID"><input id="studPw" type="password" placeholder="Password"><button class="primary shrink" onclick="studentLogin()">Login</button></div></section>`;return}studentWorkspace()}
const mysqlSessionStyle=document.createElement('style');mysqlSessionStyle.textContent=`
.mysql-session-card{display:grid;gap:12px;border-color:color-mix(in srgb,var(--green) 42%,var(--line))}
.mysql-session-card .session-pill{display:inline-flex;width:max-content;align-items:center;gap:8px;padding:7px 12px;border-radius:999px;border:1px solid color-mix(in srgb,var(--green) 55%,var(--line));background:color-mix(in srgb,var(--green) 14%,transparent);color:var(--text);font-weight:800}
.mysql-session-card .session-dot{width:9px;height:9px;border-radius:50%;background:var(--green);box-shadow:0 0 16px color-mix(in srgb,var(--green) 70%,transparent)}
.mysql-session-card .session-actions{display:flex;gap:10px;flex-wrap:wrap}
.mysql-session-card .session-actions button{min-width:150px}
`;document.head.appendChild(mysqlSessionStyle);
function mysqlSessionCard(){let admin=!!state.status?.admin_ok,student=state.status?.student,role=state.status?.role||'Admin';let title=admin?`Signed in as ${esc(role)}`:student?`Signed in as ${esc(student.name||student.id)}`:'No account signed in';let copy=admin?'Your admin session is active. Opening or reconnecting MySQL will not log you out.':student?'Your student session is active. You can return to tests after checking MySQL.':'Connect MySQL, then open Admin or Student login.';let actions=admin?`<button class="primary" onclick="view('admin')">Back to Admin</button><button onclick="view('dashboard')">Dashboard</button><button onclick="security()">Security</button>`:student?`<button class="primary" onclick="view('student')">Back to Student</button><button onclick="view('test')">Tests</button>`:`<button class="primary" onclick="view('admin')">Admin Login</button><button onclick="view('student')">Student Login</button>`;return `<section class="panel mysql-session-card"><span class="session-pill"><i class="session-dot"></i>${title}</span><p class="muted">${copy}</p><div class="session-actions">${actions}</div></section>`}
home=function(){let c=state.status.mysql_config||{};let connected=!!state.status.mysql_connected;app.innerHTML=`${frontGraphic('Database Connection','Local or cloud MySQL can be checked here without ending the current login session.','tests')}<div class="split home-grid"><section class="panel tall-card"><h2>Connect MySQL</h2><p class="muted">Your account session is kept separate from the database connection.</p><div class="row"><select id="mysqlMode"><option value="local" ${c.mode!=='cloud'?'selected':''}>Local computer</option><option value="cloud" ${c.mode==='cloud'?'selected':''}>Cloud computer</option></select><input id="mysqlHost" value="${esc(c.host||'localhost')}" placeholder="Host, e.g. localhost or cloud-db.example.com"></div><div class="row"><input id="mysqlUser" value="${esc(c.user||'root')}" placeholder="MySQL user"><input id="mysqlDb" value="${esc(c.database||'mcq_db')}" placeholder="Database name"></div><div class="row"><input id="mysqlPw" type="password" placeholder="MySQL password"><button class="primary shrink" onclick="connect()">Connect / Refresh</button></div><p class="pill ${connected?'ok':'bad'}">${connected?'MySQL connected':'MySQL not connected'}</p></section><section class="panel tall-card"><h2>Status</h2><div class="status-list"><p>Project folder<br><span class="muted">${esc(state.status.app_dir)}</span></p><p>Marks CSV<br><span class="muted">${esc(state.status.marks_csv)}</span></p><p>Students CSV<br><span class="muted">${esc(state.status.students_csv)}</span></p></div></section></div>${mysqlSessionCard()}`}
connect=async function(){try{let j=await api('/api/connect',{method:'POST',body:JSON.stringify({mode:$('#mysqlMode').value,host:$('#mysqlHost').value,user:$('#mysqlUser').value,database:$('#mysqlDb').value,password:$('#mysqlPw').value})});await refresh();home();app.insertAdjacentHTML('afterbegin',msg((j.message||'Connected.')+' Login stayed active.','notice ok'))}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
const importScheduleStyle=document.createElement('style');importScheduleStyle.textContent=`
.import-schedule-card{border:1px solid color-mix(in srgb,var(--amber) 42%,var(--line));border-radius:8px;padding:14px;margin-top:12px;background:linear-gradient(180deg,color-mix(in srgb,var(--amber) 10%,var(--panel)),color-mix(in srgb,var(--button) 44%,transparent))}
.import-schedule-card h3{margin:0 0 8px}.import-schedule-grid{display:grid;grid-template-columns:1fr 1fr 1fr auto;gap:12px;align-items:end}.import-schedule-grid label{display:grid;gap:6px;color:var(--muted);font-size:12px}.import-schedule-grid input{min-height:42px}.import-enable-label{min-height:42px;display:flex!important;align-items:center;gap:8px;color:var(--text)!important;font-weight:800!important}.import-enable-label input{width:auto;min-height:auto}@media(max-width:900px){.import-schedule-grid{grid-template-columns:1fr}.import-enable-label{justify-content:flex-start}}
`;document.head.appendChild(importScheduleStyle);
function importScheduleFields(){return `<div class="import-schedule-card"><h3>Timer and Schedule</h3><p class="muted">These settings are saved with the test during import. Use 0 minutes for no timer, and leave dates empty for always open.</p><div class="import-schedule-grid"><label>Timer minutes<input id="timeLimitMinutes" type="number" min="0" step="1" value="0" placeholder="0"></label><label>Start schedule<input id="scheduleStartImport" type="datetime-local"></label><label>End schedule<input id="scheduleEndImport" type="datetime-local"></label><label class="import-enable-label"><input id="scheduleEnabledImport" type="checkbox" checked> Open after import</label></div></div>`}
const importTestPanelBeforeSchedule=importTestPanel;
importTestPanel=function(){let html=importTestPanelBeforeSchedule();if(html.includes('timeLimitMinutes'))return html;let marker='</div><div class="import-box single-import-card">';if(html.includes(marker))return html.replace(marker,`</div>${importScheduleFields()}<div class="import-box single-import-card">`);let fallback='</div><details open><summary>Single question file</summary>';return html.replace(fallback,`</div>${importScheduleFields()}<details open><summary>Single question file</summary>`)}
const googleSchoolStyle=document.createElement('style');googleSchoolStyle.textContent=`
.school-google-panel{border-color:color-mix(in srgb,var(--blue) 38%,var(--line));display:grid;gap:14px;background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 96%,var(--blue)),var(--panel))}
.school-google-status{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;align-items:center}.school-google-card{border:1px solid var(--line);border-radius:8px;padding:12px;background:color-mix(in srgb,var(--field) 76%,transparent);display:grid;gap:4px;text-decoration:none;color:var(--text)}
.school-google-simple{border:1px solid color-mix(in srgb,var(--green) 34%,var(--line));border-radius:8px;padding:12px;background:color-mix(in srgb,var(--green) 8%,var(--field));display:grid;gap:10px}.school-google-grid{display:grid;grid-template-columns:minmax(220px,1fr) minmax(190px,.8fr) auto;gap:10px}.school-google-grid input[disabled]{opacity:.72;cursor:not-allowed}
.school-google-oauth{border:1px solid color-mix(in srgb,var(--blue) 34%,var(--line));border-radius:8px;padding:12px;background:color-mix(in srgb,var(--blue) 7%,var(--field))}.school-google-oauth summary{cursor:pointer;font-weight:900}.school-google-oauth textarea{min-height:104px;font-family:Consolas,monospace;font-size:12px}.school-google-uri{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;margin:10px 0}.school-google-uri code{display:block;border:1px solid var(--line);border-radius:8px;padding:10px;background:var(--field);overflow:auto;color:var(--text)}
@media(max-width:900px){.school-google-status,.school-google-grid,.school-google-uri{grid-template-columns:1fr}.school-google-grid button{width:100%}}
`;document.head.appendChild(googleSchoolStyle);
async function loadSchoolGoogleStatus(){try{return await api('/api/google/status')}catch(e){return {configured:false,connected:false,error:e.message||String(e),redirect_uri:location.origin+'/api/google/callback'}}}
function schoolGooglePanel(g={},includeAdminSetup=false){let connected=!!g.connected,email=esc(g.email||''),href='/api/google/login-page';return `<section class="panel school-google-panel"><div class="memory-card-head"><div><span class="role-badge">Google Login</span><h2>Google Account Login</h2><p class="muted">Save the Gmail ID for easy account selection. Secure Google sign-in opens in Google's own page, so no Gmail password is stored in this app.</p></div><span class="pill ${connected?'ok':''}">${connected?'Google connected':(g.simple_login?'Gmail saved':'Setup needed')}</span></div><div class="school-google-simple"><b>Simple Gmail ID</b><div class="school-google-grid"><input id="schoolGoogleEmail" type="email" value="${email}" placeholder="yourname@gmail.com"><input type="password" disabled placeholder="Password not needed / not stored"><button onclick="saveSchoolGoogleSimple()">Save Gmail ID</button></div></div><div class="school-google-status"><a class="school-google-card" href="${href}" target="_blank" rel="noopener"><b>${connected?esc(g.email||g.name||'Google account connected'):(g.email?esc(g.email):'Open Google sign-in')}</b><span class="muted">${connected?'This app is connected to your Google account.':'Click to open setup or secure Google sign-in.'}</span></a><div class="actions"><button class="primary" onclick="connectSchoolGoogle()">${connected?'Reconnect Google':'Connect Google Account'}</button>${connected?'<button onclick="disconnectSchoolGoogle()">Disconnect</button>':''}</div></div>${includeAdminSetup?schoolGoogleOAuthPanel(g,connected):`<p class="muted">Admins can save OAuth setup from Admin &gt; Google Login. Students can still save their Gmail ID here.</p>`}</section>`}
function schoolGoogleOAuthPanel(g={},connected=false){return `<details class="school-google-oauth" ${connected?'':'open'}><summary>Advanced OAuth setup</summary><p class="muted">Use this once if you want the proper Google sign-in button to work.</p><div class="school-google-uri"><code>${esc(g.redirect_uri||location.origin+'/api/google/callback')}</code><button onclick="copySchoolGoogleRedirect()">Copy</button></div><textarea id="schoolGoogleOauthJson" placeholder='Paste OAuth client JSON here, e.g. {"web":{"client_id":"...","client_secret":"..."}}'></textarea><div class="actions"><button onclick="saveSchoolGoogleCredentials()">Save Google Setup</button></div></details>`}
function googleNotice(text,bad=false){let html=msg(text,bad?'notice bad':'notice ok');app.insertAdjacentHTML('afterbegin',html)}
async function saveSchoolGoogleSimple(){let email=$('#schoolGoogleEmail')?.value||'';try{let j=await api('/api/google/simple-login',{method:'POST',body:JSON.stringify({email})});googleNotice(j.message||'Gmail ID saved.');setTimeout(googleLoginPage,450)}catch(e){googleNotice(e.message,true)}}
async function saveSchoolGoogleCredentials(){let raw=$('#schoolGoogleOauthJson')?.value?.trim()||'';if(!raw){googleNotice('Paste the OAuth client JSON first.',true);return}try{let j=await api('/api/google/config',{method:'POST',body:JSON.stringify({client_json:raw})});googleNotice(j.message||'Google setup saved.');setTimeout(googleLoginPage,450)}catch(e){googleNotice(e.message,true)}}
async function connectSchoolGoogle(){let g=await loadSchoolGoogleStatus();if(!g.configured){googleNotice('Save Google OAuth setup first, or use the simple Gmail ID option.',true);let box=$('#schoolGoogleOauthJson');if(box)box.focus();return}try{let j=await api('/api/google/login',{method:'POST',body:JSON.stringify({})});window.open(j.auth_url,'_blank','noopener,width=620,height=760');googleNotice('Google sign-in opened. Approve access, then return here.')}catch(e){googleNotice(e.message,true)}}
async function disconnectSchoolGoogle(){try{let j=await api('/api/google/disconnect',{method:'POST',body:JSON.stringify({})});googleNotice(j.message||'Google disconnected.');setTimeout(googleLoginPage,450)}catch(e){googleNotice(e.message,true)}}
function copySchoolGoogleRedirect(){let text=$('.school-google-uri code')?.textContent||location.origin+'/api/google/callback';navigator.clipboard?.writeText(text);googleNotice('Redirect URI copied.')}
async function googleLoginPage(){let g=await loadSchoolGoogleStatus();app.innerHTML=`${state.status?.admin_ok?adminTabs():''}<section class="panel hero dash-hero"><div><span class="role-badge">Google Login</span><h2>Easy Google Login</h2><p class="muted">One clear place for Gmail ID, secure Google sign-in, and OAuth setup.</p></div><div class="mini-rings"></div></section>${schoolGooglePanel(g,!!state.status?.admin_ok)}`}
window.addEventListener('message',e=>{if(e.origin===location.origin&&e.data?.type==='mcq-school-google-connected'){googleNotice('Google account connected.');setTimeout(googleLoginPage,650)}});
const adminTabsBeforeGoogle=adminTabs;
adminTabs=function(){let html=adminTabsBeforeGoogle();if(html.includes('googleLoginPage'))return html;return html.replace('</div></section>','<button onclick="googleLoginPage()">Google Login</button></div></section>')}
const studentWorkspaceBeforeGoogle=studentWorkspace;
studentWorkspace=async function(){await studentWorkspaceBeforeGoogle();let g=await loadSchoolGoogleStatus();app.insertAdjacentHTML('beforeend',schoolGooglePanel(g,false))}
function isLocalMysqlHost(host){let h=(host||'').trim().toLowerCase();return !h||h==='localhost'||h==='127.0.0.1'||h==='::1'}
function mysqlModeNote(mode,host){return mode==='cloud'&&isLocalMysqlHost(host)?'Cloud computer is using this laptop as the host. MySQL stays on localhost; the app creates an HTTPS cloud link for school devices.':mode==='cloud'?'Remote cloud database mode. Enter the real cloud MySQL host, user, database, and password.':'Local computer mode uses MySQL/XAMPP on this PC only.'}
function cloudProviderOptions(active='localtunnel'){return `<select id="cloudProvider"><option value="localtunnel" ${active!=='localhostrun'&&active!=='pinggy'&&active!=='cloudflare'?'selected':''}>LocalTunnel</option><option value="localhostrun" ${active==='localhostrun'?'selected':''}>Localhost.run backup</option><option value="pinggy" ${active==='pinggy'?'selected':''}>Pinggy SSH backup</option><option value="cloudflare" ${active==='cloudflare'?'selected':''}>Cloudflare backup</option></select>`}
function cloudProviderLabel(provider){return provider==='cloudflare'?'Cloudflare backup':provider==='pinggy'?'Pinggy SSH backup':provider==='localhostrun'?'Localhost.run backup':'LocalTunnel'}
function mysqlCloudBoxHtml(s={}){let running=!!s.running,url=s.url||'',provider=s.provider||'localtunnel',label=s.provider_label||cloudProviderLabel(provider);return `<div class="notice"><b>School Test App Cloud Link</b><br><span class="pill ${running?'ok':'bad'}">${running?'Running':'Stopped'}</span> <span class="pill">${esc(label)}</span> <span class="pill">Local port ${esc(s.port||'5000')}</span><div class="row">${cloudProviderOptions(provider)}<button class="primary shrink" onclick="startMysqlCloudHost()">Start Selected Host</button></div><p class="muted">${url?'Give this link to school devices.':'No cloud link yet. LocalTunnel is the main option; Localhost.run, Pinggy, and Cloudflare are backups.'}</p><p id="mysqlCloudUrlText">${esc(url||'Not started yet')}</p><div class="actions"><button onclick="refreshMysqlCloudBox()">Refresh Link</button><button onclick="copyMysqlCloudUrl()">Copy Link</button><button class="danger" onclick="stopMysqlCloudHost()">Stop Cloud Host</button></div></div>`}
function scheduleMysqlCloudRefresh(delay=3000){clearTimeout(state.cloudTimer);state.cloudTimer=setTimeout(()=>{if($('#mysqlCloudBox'))refreshMysqlCloudBox()},delay)}
async function refreshMysqlCloudBox(){let box=$('#mysqlCloudBox');if(!box)return;try{let s=await api('/api/cloud/status');box.innerHTML=mysqlCloudBoxHtml(s);if(s.running&&!s.url)scheduleMysqlCloudRefresh(3000)}catch(e){box.innerHTML=`<div class="notice bad">${esc(e.message)}</div>`}}
async function startMysqlCloudHost(){clearTimeout(state.cloudTimer);let provider=$('#cloudProvider')?.value||'localtunnel',box=$('#mysqlCloudBox');if(box)box.innerHTML=`<div class="notice">Starting ${cloudProviderLabel(provider)} host and waiting for the link...</div>`;try{let j=await api('/api/cloud/start',{method:'POST',timeout:90000,body:JSON.stringify({provider})});await refreshMysqlCloudBox();if(!j.url)scheduleMysqlCloudRefresh(2000);app.insertAdjacentHTML('afterbegin',msg(j.url?'Cloud URL ready: '+j.url:(j.message||'Cloud host is starting. Refresh will update the link automatically.'),'notice ok'))}catch(e){await refreshMysqlCloudBox();app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function stopMysqlCloudHost(){clearTimeout(state.cloudTimer);try{let j=await api('/api/cloud/stop',{method:'POST'});await refreshMysqlCloudBox();app.insertAdjacentHTML('afterbegin',msg(j.message||'Cloud host stopped.','notice ok'))}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
async function copyMysqlCloudUrl(){let text=($('#mysqlCloudUrlText')?.textContent||'').trim();if(!text||text==='Not started yet')return alert('Start Cloud Host first.');await navigator.clipboard.writeText(text);alert('Cloud link copied.')}
function mysqlModeChanged(){let mode=$('#mysqlMode')?.value||'local',host=$('#mysqlHost');if(mode==='cloud'&&host&&!host.value.trim())host.value='localhost';let note=$('#mysqlModeNote');if(note)note.textContent=mysqlModeNote(mode,host?.value||'localhost')}
home=function(){let c=state.status.mysql_config||{},mode=c.mode||'local',host=c.host||'localhost',connected=!!state.status.mysql_connected,sessionCard=typeof mysqlSessionCard==='function'?mysqlSessionCard():'';app.innerHTML=`${frontGraphic('Database Connection','Connect MySQL, then create a cloud link from this laptop without ending the current login session.','tests')}<div class="split home-grid"><section class="panel tall-card"><h2>Connect MySQL</h2><p class="muted">Use Cloud computer with Host localhost when this laptop is the host. Use a real remote host only for a separate cloud MySQL database.</p><div class="row"><select id="mysqlMode" onchange="mysqlModeChanged()"><option value="local" ${mode!=='cloud'?'selected':''}>Local computer</option><option value="cloud" ${mode==='cloud'?'selected':''}>Cloud computer</option></select><input id="mysqlHost" value="${esc(host)}" placeholder="localhost for this laptop host, or remote cloud DB host" oninput="mysqlModeChanged()"></div><div class="row"><input id="mysqlUser" value="${esc(c.user||'root')}" placeholder="MySQL user"><input id="mysqlDb" value="${esc(c.database||'mcq_db')}" placeholder="Database name"></div><div class="row"><input id="mysqlPw" type="password" placeholder="MySQL password"><button class="primary shrink" onclick="connect()">Connect / Start Cloud</button></div><p id="mysqlModeNote" class="muted">${esc(mysqlModeNote(mode,host))}</p><p class="pill ${connected?'ok':'bad'}">${connected?'MySQL connected':'MySQL not connected'}</p></section><section class="panel tall-card"><h2>Status</h2><div class="status-list"><p>Project folder<br><span class="muted">${esc(state.status.app_dir)}</span></p><p>Marks CSV<br><span class="muted">${esc(state.status.marks_csv)}</span></p><p>Students CSV<br><span class="muted">${esc(state.status.students_csv)}</span></p></div></section></div><section class="panel"><h2>Cloud Host</h2><div id="mysqlCloudBox"><div class="notice">Checking cloud host...</div></div><p class="muted">The school devices use the HTTPS cloud link. MySQL remains private on your laptop unless you enter a real remote cloud database host.</p></section>${sessionCard}`;setTimeout(()=>{mysqlModeChanged();refreshMysqlCloudBox()},0)}
connect=async function(){let mode=$('#mysqlMode')?.value||'local',host=($('#mysqlHost')?.value||'').trim()||'localhost',user=$('#mysqlUser')?.value||'root',database=$('#mysqlDb')?.value||'mcq_db',password=$('#mysqlPw')?.value||'',provider=$('#cloudProvider')?.value||'localtunnel',notices=[];try{let j=await api('/api/connect',{method:'POST',body:JSON.stringify({mode,host,user,database,password})});notices.push((j.message||'Connected.')+' Login stayed active.');if(mode==='cloud'&&isLocalMysqlHost(host)){try{let cloud=await api('/api/cloud/start',{method:'POST',timeout:90000,body:JSON.stringify({provider})});notices.push(cloud.url?'Cloud URL ready: '+cloud.url:(cloud.message||'Cloud host is starting. Refresh the cloud link in a few seconds.'))}catch(e){notices.push('MySQL connected, but cloud host failed: '+e.message)}}await refresh();home();notices.forEach(t=>app.insertAdjacentHTML('afterbegin',msg(t,'notice ok')))}catch(e){app.insertAdjacentHTML('afterbegin',msg(e.message,'notice bad'))}}
function isViewingSession(s=state.session){return (s?.test_mode||'exam')==='viewing'}
test=function(){if(!state.session){stopTestTimer();app.innerHTML='<section class="panel"><h2>Test</h2><p class="muted">Start or resume a test from the Student page.</p></section>';return}let s=state.session,q=s.questions[state.current],viewing=isViewingSession(s),numeric=['numerical','numeric','integer'].includes(String(q.question_type||'mcq').toLowerCase()),reveal=s.submitted||viewing;let options=numeric?`<div class="numeric-answer"><label>Numerical answer<input type="number" step="any" value="${esc(q.user_answer||'')}" ${viewing||s.submitted?'disabled':''} onchange="answer(this.value)"></label></div>`:Object.keys(q.options).length?Object.entries(q.options).map(([k,v])=>`<label class="option ${q.user_answer===k?'on':''} ${reveal&&q.correct_option===k?'correct':''}"><input type="radio" name="ans" ${q.user_answer===k?'checked':''} ${viewing||s.submitted?'disabled':''} onchange="answer('${k}')"> (${k}) ${esc(v)}</label>`).join(''):'<p class="muted">No answer controls. This question is displayed in viewing-only mode.</p>';let mode=viewing?'Viewing Only':(s.test_mode==='practice'?'Practice':'Exam');app.innerHTML=`<div class="test-clean"><section class="panel lock"><h2>${esc(s.test_name)}</h2><p><span class="pill ${viewing?'practice-chip':'exam-chip'}">${mode} Mode</span> <span class="pill">${s.total} question(s)</span></p>${viewing?'<p class="muted">Read-only question paper display. Answers and submission are disabled.</p>':'<p class="muted">Select an answer or enter a numerical response, then navigate between questions.</p>'}<div class="question-map">${s.questions.map((x,i)=>`<button class="qbtn ${i===state.current?'on':''}" onclick="state.current=${i};test()">${i+1}</button>`).join('')}</div></section><section class="panel question-card"><h3>Question ${state.current+1}</h3><p>${esc(q.stem).replaceAll('\\n','<br>')}</p>${options}<div class="row"><button onclick="state.current=Math.max(0,state.current-1);test()">Back</button><button onclick="state.current=Math.min(state.session.total-1,state.current+1);test()">Next</button><button onclick="showImage()">Image</button>${!viewing&&!s.submitted?'<button class="primary" onclick="submit()">Submit</button>':''}</div></section></div>`;startTestTimer()}
function addBirthdateToAccountForm(html){if(html.includes('id="sbirthdate"'))return html;let max=new Date().toISOString().slice(0,10);return html.replace('<input id="sclass" placeholder="Class">',`<input id="sclass" placeholder="Class"><label class="birthdate-field" title="Select the date from the calendar. Valid dates are from 01-01-1900 through today. The saved CSV format is DD-MM-YYYY."><span>Birthdate</span><input id="sbirthdate" type="date" min="1900-01-01" max="${max}" required title="Select a real birthdate from the calendar."></label>`)}
const _accountQuickPanelBirthdate=accountQuickPanel;
const _accountFullPanelBirthdate=accountFullPanel;
accountQuickPanel=function(){return addBirthdateToAccountForm(_accountQuickPanelBirthdate())}
accountFullPanel=function(){return addBirthdateToAccountForm(_accountFullPanelBirthdate())}
const accountPolishStyleFinal=document.createElement('style');accountPolishStyleFinal.textContent=`
.account-form-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;padding:20px;border:1px solid color-mix(in srgb,var(--blue) 24%,var(--line));border-radius:14px;background:color-mix(in srgb,var(--field) 38%,var(--panel));align-items:end}
.account-form-grid input,.account-form-grid select{min-height:46px;padding:11px 12px}
.account-form-grid .wide{grid-column:span 1}.account-form-grid .save{grid-column:span 1;min-height:46px;font-weight:800;box-shadow:0 8px 18px color-mix(in srgb,var(--green) 22%,transparent)}
.birthdate-field{display:grid;grid-column:span 1;gap:6px;color:var(--muted);font-size:12px;font-weight:800;letter-spacing:.02em}.birthdate-field input{width:100%;color:var(--text)}
.account-panel .account-head h2{margin-bottom:6px}.account-panel .account-head .muted{max-width:620px}.account-panel .account-actions{margin-top:16px}
@media(max-width:1100px){.account-form-grid{grid-template-columns:repeat(2,minmax(180px,1fr))}.account-form-grid .wide{grid-column:span 1}.birthdate-field{grid-column:span 1}}
@media(max-width:760px){.account-form-grid,.account-form-grid.full{grid-template-columns:1fr}.account-form-grid .wide,.account-form-grid .save{grid-column:auto}.birthdate-field{font-size:13px}}
`;document.head.appendChild(accountPolishStyleFinal);
const fieldErrorStyle=document.createElement('style');fieldErrorStyle.textContent=`.field-invalid{border-color:var(--red)!important;box-shadow:0 0 0 3px color-mix(in srgb,var(--red) 18%,transparent)!important}.field-error{color:var(--red);font-size:12px;font-weight:700;margin-top:5px}`;document.head.appendChild(fieldErrorStyle);
function showFieldError(field,message){let el=typeof field==='string'?document.getElementById(field):field;if(!el)return;clearFieldError(el);el.classList.add('field-invalid');el.setAttribute('aria-invalid','true');let note=document.createElement('div');note.className='field-error';note.id=`${el.id}-field-error`;note.textContent=message;el.insertAdjacentElement('afterend',note);el.focus()}
function clearFieldError(field){let el=typeof field==='string'?document.getElementById(field):field;if(!el)return;el.classList.remove('field-invalid');el.removeAttribute('aria-invalid');document.getElementById(`${el.id}-field-error`)?.remove()}
const answerCountStyle=document.createElement('style');answerCountStyle.textContent=`.answer-count{margin-top:7px;font-weight:800;color:var(--green);font-size:13px}.answer-count.zero{color:var(--muted)}`;document.head.appendChild(answerCountStyle);
function answerCountBox(){let field=$('#answersText');if(!field)return null;let box=$('#answersCount');if(!box){box=document.createElement('div');box.id='answersCount';box.className='answer-count zero';box.textContent='Answers added: 0';field.insertAdjacentElement('afterend',box)}return box}
function showAnswerCount(count){let box=answerCountBox();if(!box)return;box.textContent=`Answers added: ${count}`;box.classList.toggle('zero',!count)}
let answerCountTimer=null;async function refreshAnswerCount(){let field=$('#answersText');if(!field)return;try{let j=await api('/api/tools/parse-answers',{method:'POST',body:JSON.stringify({text:field.value})});showAnswerCount(j.count)}catch(e){let box=answerCountBox();if(box){box.textContent='Could not count answers';box.classList.add('zero')}}}
document.addEventListener('input',e=>{if(e.target?.id!=='answersText')return;clearTimeout(answerCountTimer);answerCountTimer=setTimeout(refreshAnswerCount,250)});
parseAnswers=async function(){let field=$('#answersText');if(!field?.value.trim()){showFieldError(field,'Enter answer values, for example: 12, 7, -3.5, 4.');showAnswerCount(0);return}clearFieldError(field);await refreshAnswerCount()}
const uploadAutoBeforeFieldValidation=uploadAuto;uploadAuto=async function(){let field=$('#file');if(!field?.files?.length){showFieldError(field,'Choose a question file before importing.');return}clearFieldError(field);return uploadAutoBeforeFieldValidation()}
applyTheme();enhanceSidebar();markActiveNav('dashboard');refresh().then(dashboard);
</script>
</body>
</html>"""


if __name__ == "__main__":
    host = os.environ.get("MCQ_HOST", "127.0.0.1")
    port = int(os.environ.get("MCQ_PORT", "5000"))
    ssl_context = ensure_https_context(APP_DIR)
    CURRENT_RUN_HOST = host
    CURRENT_RUN_PORT = port
    CURRENT_RUN_SCHEME = "https" if ssl_context else "http"
    app.config["SESSION_COOKIE_SECURE"] = ssl_context is not None
    if os.environ.get("MCQ_OPEN_BROWSER", "1") != "0":
        scheme = "https" if ssl_context else "http"
        start_path = os.environ.get("MCQ_START_PATH", "/clean?fresh=clean-ui-bat-20260520")
        if not start_path.startswith("/"):
            start_path = "/" + start_path
        threading.Timer(1.0, lambda: webbrowser.open(f"{scheme}://127.0.0.1:{port}{start_path}")).start()
    app.run(host=host, port=port, debug=False, ssl_context=ssl_context)



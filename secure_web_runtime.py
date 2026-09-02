from __future__ import annotations

import atexit
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import ipaddress
import os
import secrets
import shutil
import site
import sys
import time
from pathlib import Path
from datetime import datetime, timedelta, timezone

user_site = site.getusersitepackages()
if user_site and user_site not in sys.path:
    sys.path.append(user_site)
for dep_name in ("_secure_deps", "_secure_deps2"):
    local_deps = Path(__file__).resolve().parent / dep_name
    if local_deps.exists() and str(local_deps) not in sys.path:
        sys.path.insert(0, str(local_deps))

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
except Exception:
    x509 = None
    hashes = None
    serialization = None
    rsa = None
    NameOID = None


SECURE_DIR_NAME = ".mcq_secure"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


crypt32 = ctypes.windll.crypt32
kernel32 = ctypes.windll.kernel32
CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _restricted_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_or_create_secret(app_dir: Path, name: str = "flask_secret.key") -> str:
    secure_dir = app_dir / SECURE_DIR_NAME
    path = secure_dir / name
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    secret = secrets.token_hex(48)
    _restricted_write(path, secret.encode("utf-8"))
    return secret


def _blob_from_bytes(data: bytes) -> DATA_BLOB:
    buf = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob._buffer = buf
    return blob


def _bytes_from_blob(blob: DATA_BLOB) -> bytes:
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        if blob.pbData:
            kernel32.LocalFree(blob.pbData)


def protect_bytes(data: bytes) -> bytes:
    in_blob = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "MCQ local encrypted data",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()
    return _bytes_from_blob(out_blob)


def unprotect_bytes(data: bytes) -> bytes:
    in_blob = _blob_from_bytes(data)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()
    return _bytes_from_blob(out_blob)


def default_plaintext(relative_name: str) -> bytes:
    if relative_name.endswith(".csv"):
        if "students" in relative_name:
            return b"Stud ID,Name,Password\r\n"
        if "marks" in relative_name:
            return b"Student ID,Name\r\n"
        return b""
    if relative_name.endswith(".json"):
        return b"[]"
    return b""


class SecureVault:
    def __init__(self, app_dir: Path):
        self.app_dir = Path(app_dir)
        self.secure_dir = self.app_dir / SECURE_DIR_NAME
        self.vault_dir = self.secure_dir / "encrypted"
        self.runtime_dir = self.secure_dir / "runtime"
        self._files: list[str] = []
        self._file_hashes: dict[str, str] = {}
        self._session_dirs: list[str] = []
        self.secure_dir.mkdir(exist_ok=True)
        self.vault_dir.mkdir(exist_ok=True)
        self.runtime_dir.mkdir(exist_ok=True)
        atexit.register(self.sync_all)

    def _enc_path(self, relative_name: str) -> Path:
        return self.vault_dir / f"{relative_name}.enc"

    def _quarantine_bad_encrypted_file(self, enc: Path) -> None:
        if not enc.exists():
            return
        bad_dir = self.secure_dir / "bad_encrypted"
        bad_dir.mkdir(exist_ok=True)
        target = bad_dir / f"{enc.name}.{int(time.time())}.bad"
        try:
            enc.replace(target)
        except OSError:
            shutil.copy2(enc, target)
            enc.unlink(missing_ok=True)

    def active_file(self, relative_name: str) -> Path:
        if relative_name not in self._files:
            self._files.append(relative_name)
        active = self.runtime_dir / relative_name
        enc = self._enc_path(relative_name)
        legacy = self.app_dir / relative_name
        active.parent.mkdir(parents=True, exist_ok=True)
        if enc.exists():
            active_is_newer = False
            if active.exists():
                try:
                    active_is_newer = active.stat().st_mtime >= enc.stat().st_mtime
                except OSError:
                    active_is_newer = False
            if active_is_newer:
                try:
                    _restricted_write(enc, protect_bytes(active.read_bytes()))
                except OSError:
                    pass
            else:
                try:
                    active.write_bytes(unprotect_bytes(enc.read_bytes()))
                except OSError:
                    self._quarantine_bad_encrypted_file(enc)
        use_legacy = legacy.exists() and not enc.exists()
        if use_legacy:
            data = legacy.read_bytes()
            _restricted_write(enc, protect_bytes(data))
            active.write_bytes(data)
            if os.environ.get("MCQ_REMOVE_PLAINTEXT", "0") == "1":
                legacy.unlink()
        elif not active.exists():
            data = default_plaintext(relative_name)
            _restricted_write(enc, protect_bytes(data))
            active.write_bytes(data)
        try:
            self._file_hashes[relative_name] = hashlib.sha256(active.read_bytes()).hexdigest()
        except OSError:
            self._file_hashes[relative_name] = ""
        return active

    def active_dir(self, relative_name: str) -> Path:
        if relative_name not in self._session_dirs:
            self._session_dirs.append(relative_name)
        active = self.runtime_dir / relative_name
        legacy = self.app_dir / relative_name
        active.mkdir(parents=True, exist_ok=True)
        enc_dir = self.vault_dir / relative_name
        enc_dir.mkdir(parents=True, exist_ok=True)
        for enc in enc_dir.glob("*.enc"):
            target = active / enc.stem
            try:
                target.write_bytes(unprotect_bytes(enc.read_bytes()))
            except OSError:
                self._quarantine_bad_encrypted_file(enc)
        if legacy.exists():
            for src in legacy.glob("*.json"):
                data = src.read_bytes()
                _restricted_write(enc_dir / f"{src.name}.enc", protect_bytes(data))
                (active / src.name).write_bytes(data)
                if os.environ.get("MCQ_REMOVE_PLAINTEXT", "0") == "1":
                    src.unlink()
        return active

    def sync_all(self) -> None:
        for relative_name in self._files:
            active = self.runtime_dir / relative_name
            if active.exists():
                try:
                    data = active.read_bytes()
                    current_hash = hashlib.sha256(data).hexdigest()
                except OSError:
                    continue
                loaded_hash = self._file_hashes.get(relative_name, "")
                enc = self._enc_path(relative_name)
                if enc.exists():
                    try:
                        if current_hash == loaded_hash and active.stat().st_mtime + 0.05 < enc.stat().st_mtime:
                            continue
                    except OSError:
                        pass
                _restricted_write(enc, protect_bytes(data))
                self._file_hashes[relative_name] = current_hash
        for relative_name in self._session_dirs:
            active_dir = self.runtime_dir / relative_name
            enc_dir = self.vault_dir / relative_name
            enc_dir.mkdir(parents=True, exist_ok=True)
            if active_dir.exists():
                for src in active_dir.glob("*.json"):
                    _restricted_write(enc_dir / f"{src.name}.enc", protect_bytes(src.read_bytes()))


def ensure_https_context(app_dir: Path):
    if os.environ.get("MCQ_HTTPS", "0") != "1":
        return None
    secure_dir = Path(app_dir) / SECURE_DIR_NAME
    cert_file = secure_dir / "localhost.crt"
    key_file = secure_dir / "localhost.key"
    if cert_file.exists() and key_file.exists():
        return str(cert_file), str(key_file)
    if not all([x509, hashes, serialization, rsa, NameOID]):
        return None

    secure_dir.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MCQ School Local"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    _restricted_write(cert_file, cert.public_bytes(serialization.Encoding.PEM))
    _restricted_write(
        key_file,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    return str(cert_file), str(key_file)


def secure_browser_url(port: int) -> str:
    scheme = "https" if os.environ.get("MCQ_HTTPS", "0") == "1" else "http"
    return f"{scheme}://127.0.0.1:{port}"


def sync_secure_runtime_file(source_file: Path, target_app_dir: Path, relative_name: str) -> None:
    """Mirror one active runtime file and its encrypted vault copy to another app."""
    source = Path(source_file)
    if not source.exists():
        return
    secure_dir = Path(target_app_dir) / SECURE_DIR_NAME
    runtime_dir = secure_dir / "runtime"
    encrypted_dir = secure_dir / "encrypted"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    encrypted_dir.mkdir(parents=True, exist_ok=True)
    data = source.read_bytes()
    target_runtime = runtime_dir / relative_name
    target_runtime.parent.mkdir(parents=True, exist_ok=True)
    _restricted_write(target_runtime, data)
    _restricted_write(encrypted_dir / f"{relative_name}.enc", protect_bytes(data))


def backup_plaintext_runtime(app_dir: Path) -> Path:
    src = Path(app_dir) / SECURE_DIR_NAME / "runtime"
    dst = Path(app_dir) / f"mcq_plaintext_backup_{int(time.time())}"
    if src.exists():
        shutil.copytree(src, dst)
    return dst

from __future__ import annotations

import csv
import io
import json
import os
import time
import zipfile
from pathlib import Path


def now_stamp() -> str:
    return time.strftime("%Y%m%d_%H%M%S")


def read_json(path: Path, default):
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def append_event(path: Path, event: dict, limit: int = 500) -> None:
    rows = read_json(path, [])
    if not isinstance(rows, list):
        rows = []
    rows.append({"time": int(time.time()), **event})
    write_json(path, rows[-limit:])


def latest_backup(app_dir: Path) -> dict:
    backup_dir = app_dir / "mcq_secure_backups"
    files = sorted(backup_dir.glob("*.zip"), key=lambda p: p.stat().st_mtime, reverse=True) if backup_dir.exists() else []
    if not files:
        return {"exists": False}
    f = files[0]
    return {"exists": True, "name": f.name, "path": str(f), "time": int(f.stat().st_mtime), "size": f.stat().st_size}


def encryption_status(app_dir: Path) -> dict:
    secure = app_dir / ".mcq_secure"
    encrypted = secure / "encrypted"
    runtime = secure / "runtime"
    encrypted_files = list(encrypted.rglob("*.enc")) if encrypted.exists() else []
    bad_files = list((secure / "bad_encrypted").glob("*.bad")) if (secure / "bad_encrypted").exists() else []
    return {
        "enabled": encrypted.exists(),
        "encrypted_files": len(encrypted_files),
        "runtime_ready": runtime.exists(),
        "bad_encrypted_files": len(bad_files),
        "vault": str(encrypted),
    }


def create_backup(app_dir: Path, label: str = "secure_backup") -> Path:
    backup_dir = app_dir / "mcq_secure_backups"
    backup_dir.mkdir(exist_ok=True)
    out = backup_dir / f"{label}_{now_stamp()}.zip"
    include = [
        app_dir / ".mcq_secure",
        app_dir / "mcq_marks.csv",
        app_dir / "mcq_students.csv",
        app_dir / "mcq_test_settings.json",
        app_dir / "mcq_lockdown_events.json",
        app_dir / "mcq_sessions",
    ]
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in include:
            if item.is_file():
                zf.write(item, item.relative_to(app_dir))
            elif item.is_dir():
                for child in item.rglob("*"):
                    if child.is_file():
                        zf.write(child, child.relative_to(app_dir))
    return out


def export_plain_data_zip(app_dir: Path, marks_csv: str, students_csv: str) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in [Path(marks_csv), Path(students_csv), app_dir / "mcq_test_settings.json", app_dir / "mcq_lockdown_events.json"]:
            if path.exists():
                zf.write(path, path.name)
    return bio.getvalue()


def restore_zip_bytes(app_dir: Path, data: bytes) -> list[str]:
    restored: list[str] = []
    allowed_roots = {".mcq_secure", "mcq_sessions"}
    allowed_files = {"mcq_marks.csv", "mcq_students.csv", "mcq_test_settings.json", "mcq_lockdown_events.json"}
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/").lstrip("/")
            parts = [p for p in name.split("/") if p and p not in (".", "..")]
            if not parts:
                continue
            if parts[0] not in allowed_roots and parts[0] not in allowed_files:
                continue
            target = (app_dir / Path(*parts)).resolve()
            if not str(target).lower().startswith(str(app_dir.resolve()).lower()):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            restored.append(str(Path(*parts)))
    return restored


def import_previous_data(app_dir: Path, filename: str, data: bytes, marks_csv: str, students_csv: str) -> str:
    low = filename.lower()
    if low.endswith(".zip"):
        restored = restore_zip_bytes(app_dir, data)
        return f"Restored {len(restored)} file(s) from backup."
    if "student" in low and low.endswith(".csv"):
        Path(students_csv).write_bytes(data)
        return "Imported students CSV."
    if low.endswith(".csv"):
        Path(marks_csv).write_bytes(data)
        return "Imported marks CSV."
    if low.endswith(".json"):
        (app_dir / "mcq_test_settings.json").write_bytes(data)
        return "Imported settings JSON."
    raise ValueError("Use .zip, .csv, or .json")


def read_marks(marks_csv: str) -> tuple[list[str], list[dict]]:
    path = Path(marks_csv)
    if not path.exists():
        return [], []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        return list(reader.fieldnames or []), list(reader)


def read_students(students_csv: str) -> list[dict]:
    path = Path(students_csv)
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def lockdown_summary(events: list[dict]) -> list[dict]:
    by_student: dict[str, dict] = {}
    for event in events:
        sid = str(event.get("stud_id") or "unknown")
        row = by_student.setdefault(
            sid,
            {"stud_id": sid, "name": event.get("name", ""), "alerts": 0, "tab_switches": 0, "time_away_seconds": 0, "latest": 0},
        )
        row["alerts"] += 1
        reason = str(event.get("reason", "")).lower()
        if "tab" in reason or "screen" in reason or "blur" in reason or "left" in reason:
            row["tab_switches"] += 1
        row["time_away_seconds"] += int(event.get("away_seconds") or 0)
        row["latest"] = max(int(row["latest"]), int(event.get("time") or 0))
        if event.get("name"):
            row["name"] = event.get("name")
    return sorted(by_student.values(), key=lambda r: (r["alerts"], r["latest"]), reverse=True)


def role_matrix() -> list[dict]:
    return [
        {"role": "Admin", "permissions": "Full control: security, backups, imports, students, tests, reports, lockdown."},
        {"role": "Teacher", "permissions": "Create tests, view reports, review lockdown, export marks. No security reset."},
        {"role": "Student", "permissions": "Take tests, resume offline work, view own report, use AI help where available."},
        {"role": "Viewer/Parent", "permissions": "Read-only student report and progress summary. No edits."},
    ]


class MiniPDF:
    def __init__(self):
        self.lines: list[str] = []

    def add(self, text: str = "") -> None:
        self.lines.append(str(text))

    def render(self, title: str) -> bytes:
        content = ["BT", "/F1 18 Tf", "50 790 Td", f"({pdf_escape(title)}) Tj", "/F1 10 Tf", "0 -26 Td"]
        for line in self.lines[:48]:
            content.append(f"({pdf_escape(line[:110])}) Tj")
            content.append("0 -15 Td")
        content.append("ET")
        stream = "\n".join(content).encode("latin-1", errors="replace")
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        ]
        out = io.BytesIO()
        out.write(b"%PDF-1.4\n")
        offsets = [0]
        for i, obj in enumerate(objects, start=1):
            offsets.append(out.tell())
            out.write(f"{i} 0 obj\n".encode())
            out.write(obj)
            out.write(b"\nendobj\n")
        xref = out.tell()
        out.write(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
        for off in offsets[1:]:
            out.write(f"{off:010d} 00000 n \n".encode())
        out.write(f"trailer << /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode())
        return out.getvalue()


def pdf_escape(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_report(kind: str, app_name: str, marks_csv: str, students_csv: str, lockdown_events: list[dict]) -> bytes:
    fields, marks = read_marks(marks_csv)
    students = read_students(students_csv)
    pdf = MiniPDF()
    pdf.add(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    pdf.add(f"Students: {len(students)}")
    pdf.add(f"Marks rows: {len(marks)}")
    pdf.add("")
    if kind == "student":
        pdf.add("Student Report Cards")
        for row in marks[:30]:
            scores = [f"{k}: {v}" for k, v in row.items() if k not in ("Student ID", "Stud ID", "Name", "Password") and str(v).strip()]
            pdf.add(f"{row.get('Student ID') or row.get('Stud ID','')} {row.get('Name','')} | " + ", ".join(scores[:8]))
    elif kind == "test":
        pdf.add("Test-wise Analysis")
        for field in fields:
            if field not in ("Student ID", "Stud ID", "Name", "Password"):
                vals = [safe_float(r.get(field)) for r in marks]
                vals = [v for v in vals if v is not None]
                if vals:
                    pdf.add(f"{field}: attempts={len(vals)}, avg={sum(vals)/len(vals):.2f}, max={max(vals):.2f}")
    elif kind == "weak":
        pdf.add("Weak Topics")
        for field in fields:
            vals = [safe_float(r.get(field)) for r in marks]
            vals = [v for v in vals if v is not None]
            if vals and (sum(vals) / len(vals)) < 50:
                pdf.add(f"{field}: class average {sum(vals)/len(vals):.2f}")
        if lockdown_events:
            pdf.add("")
            pdf.add("Attention alerts:")
            for row in lockdown_summary(lockdown_events)[:12]:
                pdf.add(f"{row['stud_id']} {row['name']}: {row['alerts']} alert(s), {row['tab_switches']} switch(es)")
    else:
        pdf.add("Class Leaderboard")
        ranked = []
        for row in marks:
            vals = [safe_float(v) for k, v in row.items() if k not in ("Student ID", "Stud ID", "Name", "Password")]
            vals = [v for v in vals if v is not None]
            ranked.append((sum(vals), row))
        for rank, (total, row) in enumerate(sorted(ranked, reverse=True, key=lambda x: x[0])[:30], start=1):
            pdf.add(f"{rank}. {row.get('Name','')} ({row.get('Student ID') or row.get('Stud ID','')}): {total:.2f}")
    return pdf.render(f"{app_name} - {kind.title()} Report")


def safe_float(value):
    try:
        if value in (None, ""):
            return None
        return float(value)
    except Exception:
        return None


def offline_package(tests: list[dict], sessions: list[dict], student: dict | None) -> dict:
    return {"created": int(time.time()), "student": student or {}, "tests": tests, "sessions": sessions}

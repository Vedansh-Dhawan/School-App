"""
runner_v14_extended.py  -  PDF MCQ System  v14.0 Extended
------------------------------------------------------------------
Single-file terminal interface for the MCQ Database System.
Merges the v7 self-contained runner with legacy base.py OCR import
compatibility while preserving the older files unchanged.

Controls during a test:
  [1-4]      Answer question (saved instantly, auto-advance)
  [n / Enter]   Next question
  [b]        Back one question
  [g <N>]   Jump to question N  (e.g.  g 15)
  [v]        View the page image for this question (popup window)
  [r]        Show answer overview grid + progress bar
  [c]        Clear current answer
  [x]        Submit test
------------------------------------------------------------------
"""

import os
import re
import sys
import json
import csv
import time
import getpass
import hashlib
from datetime import datetime
import shutil
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from decimal import Decimal
from pathlib import Path

try:
    import msvcrt
except ImportError:
    msvcrt = None

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

try:
    from PIL import Image, ImageTk
    _PIL_AVAILABLE = True
except ImportError:
    Image = ImageTk = None
    _PIL_AVAILABLE = False

from backend import MCQBackend

# -- Optional template importer for CSV/JSON/XLSX etc. ------------
try:
    from template_importer import import_from_file, SUPPORTED_IMPORT_TYPES
    _TEMPLATE_IMPORT_AVAILABLE = True
except ImportError:
    _TEMPLATE_IMPORT_AVAILABLE = False
    SUPPORTED_IMPORT_TYPES = []

# -- PyMuPDF (primary PDF engine) ---------------------------------
try:
    import fitz  # PyMuPDF
    _FITZ_AVAILABLE = True
except ImportError:
    _FITZ_AVAILABLE = False

# -- pdfplumber (fallback for text-based PDFs) --------------------
try:
    import pdfplumber
    _PLUMBER_AVAILABLE = True
except ImportError:
    _PLUMBER_AVAILABLE = False

_PDF_IMPORT_AVAILABLE = _FITZ_AVAILABLE or _PLUMBER_AVAILABLE

# -- pytesseract (optional OCR fallback for scanned PDFs) ---------
try:
    import pytesseract
    _TESSERACT_AVAILABLE = True
except ImportError:
    pytesseract = None
    _TESSERACT_AVAILABLE = False


# ==================================================================
#  CONSTANTS
# ==================================================================

APP_DIR = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd()
SESSION_DIR  = "mcq_sessions"
IMAGES_ROOT  = "mcq_images"
TEST_SETTINGS_FILE = "mcq_test_settings.json"
MARKS_CSV_FILE = str(APP_DIR / "mcq_marks.csv")
STUDENTS_CSV_FILE = str(APP_DIR / "mcq_students.csv")
ADMIN_CONFIG_FILE = str(APP_DIR / "mcq_admin_config.json")
ADMIN_PASSWORD = "Admin123"
STUDENT_PASSWORD_DEFAULT = " "
MARKS_PASSWORD_DEFAULT = " "
MARKS_BASE_FIELDS = ["Student ID", "Name", "Password"]
STUDENT_BASE_FIELDS = ["Stud ID", "Name", "Birthdate", "Password"]
DIVIDER      = "-" * 56
THICK        = "=" * 56

# Regex patterns for MCQ extraction
_Q_NUMBER_RE  = re.compile(r'^\s*(\d+)[.)]\s+(.+)', re.DOTALL)
_OPT_RE       = re.compile(
    r'^[ \t]*[\(\[]?([1-4AaBbCcDd])[\)\]\.][ \t]+(.+)$', re.MULTILINE
)
_CORRECT_RE   = re.compile(r'(?:answer|ans|key)\s*[:\-]?\s*([1-4AaBbCcDd])',
                            re.IGNORECASE)


def _is_idle_shell() -> bool:
    stream_modules = {
        getattr(getattr(sys, name, None).__class__, "__module__", "")
        for name in ("stdin", "stdout", "stderr")
    }
    return (
        "idlelib" in sys.modules
        or any(module.startswith("idlelib") for module in stream_modules)
    )


def _password_popup(prompt: str) -> str:
    result = {"value": ""}
    win = tk.Tk()
    win.title("Password")
    win.resizable(False, False)
    try:
        win.attributes("-topmost", True)
    except Exception:
        pass

    ttk.Label(win, text=prompt.strip()).pack(anchor="w", padx=14, pady=(14, 6))
    value = tk.StringVar()
    entry = ttk.Entry(win, textvariable=value, show="*", width=34)
    entry.pack(fill=tk.X, padx=14, pady=(0, 10))

    buttons = ttk.Frame(win)
    buttons.pack(fill=tk.X, padx=14, pady=(0, 14))

    def submit(_event=None):
        result["value"] = value.get()
        win.destroy()

    def cancel():
        result["value"] = ""
        win.destroy()

    ttk.Button(buttons, text="OK", command=submit).pack(side=tk.RIGHT, padx=(6, 0))
    ttk.Button(buttons, text="Cancel", command=cancel).pack(side=tk.RIGHT)
    win.bind("<Return>", submit)
    win.protocol("WM_DELETE_WINDOW", cancel)

    win.update_idletasks()
    width = max(360, win.winfo_reqwidth())
    height = max(135, win.winfo_reqheight())
    x = (win.winfo_screenwidth() - width) // 2
    y = (win.winfo_screenheight() - height) // 3
    win.geometry(f"{width}x{height}+{x}+{y}")
    win.after(100, lambda: (win.lift(), entry.focus_force()))
    win.mainloop()
    return result["value"]


def masked_password_input(prompt: str = "Password: ") -> str:
    """Read a password while showing one asterisk per typed character."""
    running_in_console = (
        getattr(sys.stdin, "isatty", lambda: False)()
        and getattr(sys.stdout, "isatty", lambda: False)()
    )

    if _is_idle_shell() or not running_in_console:
        return _password_popup(prompt)

    if msvcrt is None:
        return getpass.getpass(prompt)

    sys.stdout.write(prompt)
    sys.stdout.flush()
    chars: list[str] = []

    while True:
        ch = msvcrt.getch()
        if ch in (b"\r", b"\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            return "".join(chars)
        if ch == b"\x03":
            raise KeyboardInterrupt
        if ch in (b"\x08", b"\x7f"):
            if chars:
                chars.pop()
                sys.stdout.write("\b \b")
                sys.stdout.flush()
            continue
        if ch in (b"\x00", b"\xe0"):
            msvcrt.getch()
            continue

        text = ch.decode(errors="ignore")
        if text:
            chars.append(text)
            sys.stdout.write("*")
            sys.stdout.flush()


# ==================================================================
#  BASE  -  PDF OCR + IMAGE EXTRACTION
# ==================================================================

def _norm_option_label(lbl: str) -> str:
    """Convert A/B/C/D or a/b/c/d to 1/2/3/4."""
    return {"A": "1", "B": "2", "C": "3", "D": "4",
            "a": "1", "b": "2", "c": "3", "d": "4"}.get(lbl.strip(), lbl.strip())


def _extract_text_fitz(pdf_path: str) -> list[str]:
    """Extract per-page text using PyMuPDF."""
    doc   = fitz.open(pdf_path)
    pages = []
    for page in doc:
        text = page.get_text("text")
        pages.append(text)
    doc.close()
    return pages


def _extract_text_plumber(pdf_path: str) -> list[str]:
    """Extract per-page text using pdfplumber (fallback)."""
    pages = []
    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:
            text = page.extract_text() or ""
            pages.append(text)
    return pages


def _save_page_images_fitz(pdf_path: str, out_dir: str, dpi: int = 150) -> list[str]:
    """
    Render each PDF page as a PNG using PyMuPDF.
    Returns list of saved image paths (one per page).
    """
    os.makedirs(out_dir, exist_ok=True)
    doc   = fitz.open(pdf_path)
    paths = []
    mat   = fitz.Matrix(dpi / 72, dpi / 72)   # scale factor
    for i, page in enumerate(doc):
        pix      = page.get_pixmap(matrix=mat, alpha=False)
        img_path = os.path.join(out_dir, f"page_{i:04d}.png")
        pix.save(img_path)
        paths.append(img_path)
    doc.close()
    return paths


def _parse_questions_from_pages(pages: list[str]) -> list[dict]:
    """
    Heuristic MCQ parser that works on raw page-text.

    Strategy:
      1. Concatenate all page text, keeping track of which page each
         character belongs to (for page_number assignment).
      2. Split on question-number boundaries  (e.g.  "1." / "1)")
      3. Parse each block for stem + options + embedded answer key.
    """
    # Build (page_index, text) pairs
    page_blocks: list[tuple[int, str]] = []
    for pg_idx, text in enumerate(pages):
        if text.strip():
            page_blocks.append((pg_idx, text))

    # Join into one big string; record page boundaries
    full_text = "\n".join(t for _, t in page_blocks)

    # Split on question numbers  1. ... 2. ... etc.
    raw_blocks = re.split(r'(?m)(?=^\s*\d+[.)]\s)', full_text)

    questions: list[dict] = []
    q_idx = 0

    for block in raw_blocks:
        block = block.strip()
        if not block:
            continue
        m = _Q_NUMBER_RE.match(block)
        if not m:
            continue

        q_num = int(m.group(1))
        body  = m.group(2).strip()

        # Determine which page this question first appears on
        # (simple approach: find where its number first occurs)
        pg_num = 0
        search = f"{q_num}."
        for pg_idx, text in page_blocks:
            if search in text or f"{q_num})" in text:
                pg_num = pg_idx
                break

        # Extract options
        opt_matches = _OPT_RE.findall(body)
        options_dict: dict[str, str] = {}
        stem = body
        if len(opt_matches) >= 2:
            first_opt = _OPT_RE.search(body)
            stem = body[: first_opt.start()].strip() if first_opt else body.strip()
            for lbl, content in opt_matches[:4]:
                key = _norm_option_label(lbl)
                options_dict[key] = content.strip()

        # Rebuild question_text with normalised option labels
        q_text = stem
        if options_dict:
            q_text += "\n"
            for k in ["1", "2", "3", "4"]:
                if k in options_dict:
                    q_text += f"\n{k}) {options_dict[k]}"

        # Look for inline answer key
        correct_option = None
        key_m = _CORRECT_RE.search(body)
        if key_m:
            correct_option = _norm_option_label(key_m.group(1))

        questions.append({
            "question_id":    f"Q{q_num:04d}",
            "question_text":  q_text.strip(),
            "page_number":    pg_num,
            "correct_option": correct_option,
        })
        q_idx += 1

    # Deduplicate by question_id (keep last occurrence)
    seen: dict[str, dict] = {}
    for q in questions:
        seen[q["question_id"]] = q
    return list(seen.values())


def _ask_answer_key(questions: list[dict]) -> list[dict]:
    """
    Interactively ask the user for an answer key if none was detected.
    The user can paste a comma-separated string like:  2,4,1,3,2,...
    or enter them one by one, or skip (leave blank).
    """
    print(f"\n  {DIVIDER[:52]}")
    print("  ANSWER KEY ENTRY")
    print(f"  {DIVIDER[:52]}")
    print(f"  {len(questions)} question(s) parsed.")
    print("  Paste answers as comma-separated list  (e.g. 2,4,1,3,2...)")
    print("  Or press Enter to skip (test will be scoreless).")
    raw = input("  Answer key: ").strip()

    if not raw:
        return []

    parts  = re.split(r'[,\s]+', raw.strip())
    answers = []
    for i, p in enumerate(parts):
        norm = _norm_option_label(p)
        if norm in ("1", "2", "3", "4") and i < len(questions):
            answers.append({
                "question_id":    questions[i]["question_id"],
                "correct_option": norm,
            })
            questions[i]["correct_option"] = norm
    return answers


def _apply_answers_to_questions(questions: list[dict], answers) -> list[dict]:
    rows = _normalize_answers(answers)
    by_num = {
        _question_number_from_value(row.get("question_number") or row.get("question_id"), i): row
        for i, row in enumerate(rows, start=1)
    }
    final = []
    for i, q in enumerate(questions, start=1):
        q_num = _question_number_from_value(
            q.get("original_q_number") or q.get("q_num") or q.get("question_id"), i
        )
        row = by_num.get(q_num)
        if not row:
            continue
        opt = _norm_option_label(str(row["correct_option"]))
        q["correct_option"] = opt
        final.append({
            "question_id": q.get("question_id", f"Q{q_num:04d}"),
            "question_number": q_num,
            "correct_option": opt,
        })
    infer_numerical_question_types(questions)
    return final


_NUMERICAL_ANSWER_RE = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)")


def infer_numerical_question_types(questions: list[dict]) -> None:
    """Make optionless questions with a numerical key fill-in-the-blank items."""
    for question in questions:
        _, options = parse_options(str(question.get("question_text", "")))
        answer = str(question.get("correct_option", "")).strip()
        kind = str(question.get("question_type", "")).strip().lower()
        if not options and (kind in {"numerical", "numeric", "integer"} or _NUMERICAL_ANSWER_RE.fullmatch(answer)):
            question["question_type"] = "numerical"
            question.setdefault("numeric_tolerance", 0)


def _answers_from_text(text: str) -> list[dict]:
    # A key may contain any number of answers.  Accept common numbered forms
    # such as Q1: A, Answer 1 - 12, and 1) A without truncating the list.
    numbered: dict[int, str] = {}
    value = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)|[AaBbCcDd])"
    patterns = (
        rf"(?:A|Ans(?:wer)?|Q(?:uestion)?)\s*(\d+)\s*[\).:\-]\s*\(?{value}\)?",
        rf"(?<!\w)(\d+)\s*[\).:\-]\s*(?:Ans(?:wer)?\s*[:\-]?\s*)?\(?{value}\)?",
        rf"(?m)^\s*(\d+)\s+\(?{value}\)?\s*$",
    )
    for pattern in patterns:
        for qno, ans in re.findall(pattern, text, flags=re.I):
            numbered[int(qno)] = _norm_option_label(ans)
    if numbered:
        return [
            {"question_number": qno, "question_id": f"Q{qno:04d}", "correct_option": answer}
            for qno, answer in sorted(numbered.items())
        ]

    answers = []
    parts = re.split(r"[,\s]+", text.strip())
    for i, part in enumerate(parts, start=1):
        opt = _norm_option_label(part)
        if re.fullmatch(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)", opt) or opt in ("1", "2", "3", "4"):
            answers.append({
                "question_number": i,
                "question_id": f"Q{i:04d}",
                "correct_option": opt,
            })
    return answers


def _answer_key_from_pdf() -> list[dict]:
    path = _select_pdf_file("Select ANSWER KEY PDF")
    if not path:
        return []
    pages = []
    if _FITZ_AVAILABLE:
        try:
            pages = _extract_text_fitz(path)
        except Exception as e:
            print(f"  WARNING  PyMuPDF answer-key extraction failed: {e}")
    if not pages and _PLUMBER_AVAILABLE:
        try:
            pages = _extract_text_plumber(path)
        except Exception as e:
            print(f"  WARNING  pdfplumber answer-key extraction failed: {e}")
    if not pages:
        print("  ERROR  Could not extract text from answer-key PDF.")
        return []
    return _answers_from_text("\n".join(pages))


def _answer_key_from_json() -> list[dict]:
    path = input("  Answer-key JSON file path: ").strip().strip('"').strip("'")
    if not os.path.exists(path):
        print(f"  ERROR  File not found: {path}")
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"  ERROR  JSON parse error: {e}")
        return []

    if isinstance(data, dict):
        if isinstance(data.get("answers"), dict):
            return [
                {"question_number": k, "correct_option": v}
                for k, v in data["answers"].items()
            ]
        if isinstance(data.get("answers"), list):
            return data["answers"]
        if isinstance(data.get("questions"), list):
            return [
                {
                    "question_id": q.get("question_id") or q.get("q_num"),
                    "question_number": q.get("question_number") or q.get("q_num"),
                    "correct_option": q.get("correct_option"),
                }
                for q in data["questions"] if q.get("correct_option") is not None
            ]
    if isinstance(data, list):
        return data
    return []


def _answer_key_from_csv() -> list[dict]:
    path = input("  Answer-key CSV file path: ").strip().strip('"').strip("'")
    if not os.path.exists(path):
        print(f"  ERROR  File not found: {path}")
        return []
    rows = []
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader, start=1):
                q_num = (row.get("question_number") or row.get("q_num")
                         or row.get("question_id") or row.get("Question")
                         or row.get("Q") or i)
                opt = (row.get("correct_option") or row.get("answer")
                       or row.get("Answer") or row.get("correct")
                       or row.get("Correct"))
                if opt:
                    rows.append({"question_number": q_num, "correct_option": opt})
    except Exception as e:
        print(f"  ERROR  CSV parse error: {e}")
        return []
    return rows


def collect_answer_key(questions: list[dict], existing_answers=None,
                       source_label: str = "test") -> list[dict]:
    existing = _apply_answers_to_questions(questions, existing_answers or [])
    if existing:
        print(f"  INFO  Found answer keys for {len(existing)}/{len(questions)} question(s).")
        if input("  Keep these answer keys? (y/n, default y): ").strip().lower() != "n":
            return existing

    print(f"\n  {DIVIDER[:52]}")
    print(f"  ANSWER KEY SOURCE  ({source_label})")
    print(f"  {DIVIDER[:52]}")
    print("  1. Answer-key PDF")
    print("  2. Answer-key JSON")
    print("  3. Answer-key CSV")
    print("  4. Written / pasted answers")
    print("  5. Skip answer key")
    choice = input("  Choice [4]: ").strip() or "4"

    if choice == "1":
        raw_answers = _answer_key_from_pdf()
    elif choice == "2":
        raw_answers = _answer_key_from_json()
    elif choice == "3":
        raw_answers = _answer_key_from_csv()
    elif choice == "5":
        return []
    else:
        raw_answers = _ask_answer_key(questions)

    answers = _apply_answers_to_questions(questions, raw_answers)
    print(f"  OK  Loaded {len(answers)} answer(s).")
    return answers


def _slugify(name: str, max_len: int = 32) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return s[:max_len] or "test"


def _question_number_from_value(value, default: int) -> int:
    if isinstance(value, int):
        return value
    if value is None:
        return default
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else default


def normalize_birthdate(value: object) -> str:
    """Return a student birthdate as DD-MM-YYYY while accepting common inputs."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    for fmt in ("%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d", "%d-%m-%y", "%d/%m/%y"):
        try:
            return datetime.strptime(raw, fmt).strftime("%d-%m-%Y")
        except ValueError:
            pass
    return raw


def generate_student_password(name: object, birthdate: object) -> str:
    """Generate the requested FirstTwoLetters_DDMMYY account password."""
    letters = "".join(ch for ch in str(name or "").strip() if ch.isalpha())
    prefix = letters[:2].title()
    date = normalize_birthdate(birthdate)
    digits = "".join(ch for ch in date if ch.isdigit())
    if len(digits) == 8:
        digits = digits[:4] + digits[-2:]
    return f"{prefix}_{digits}" if prefix and len(digits) == 6 else ""


def _normalize_questions(questions: list[dict]) -> list[dict]:
    normalized = []
    for i, q in enumerate(questions or [], start=1):
        if not isinstance(q, dict):
            continue

        q_num = _question_number_from_value(
            q.get("original_q_number") or q.get("q_num") or q.get("question_id"), i
        )
        question_id = str(q.get("question_id") or f"Q{q_num:04d}")
        if question_id.isdigit():
            question_id = f"Q{int(question_id):04d}"

        text = q.get("question_text")
        if text is None:
            text = q.get("text", "")

        page = q.get("page_number")
        if page is None:
            page = q.get("page", 0)

        normalized.append({
            **q,
            "question_id": question_id,
            "question_text": str(text).strip(),
            "page_number": int(page or 0),
            "original_q_number": q_num,
            "correct_option": (
                str(_norm_option_label(str(q.get("correct_option"))))
                if q.get("correct_option") is not None else None
            ),
        })
    return [q for q in normalized if q["question_text"]]


def _normalize_answers(answers) -> list[dict]:
    rows = []
    if isinstance(answers, dict):
        iterable = [
            {"question_number": q_num, "correct_option": opt}
            for q_num, opt in answers.items()
        ]
    else:
        iterable = answers or []

    for i, item in enumerate(iterable, start=1):
        if not isinstance(item, dict):
            continue
        q_num = _question_number_from_value(
            item.get("question_number") or item.get("q_num") or item.get("question_id"), i
        )
        opt = item.get("correct_option")
        if opt is None:
            continue
        rows.append({
            "question_id": f"Q{q_num:04d}",
            "question_number": q_num,
            "correct_option": _norm_option_label(str(opt)),
        })
    return rows


def _normalize_marking(marking) -> dict:
    marking = marking or {}
    return {
        "correct": float(marking.get("correct", 4.0)),
        "incorrect": float(marking.get("incorrect", -1.0)),
        "skipped": float(marking.get("skipped", 0.0)),
    }


def _json_default(value):
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError(f"Object of type {value.__class__.__name__} is not JSON serializable")


def _load_test_settings() -> dict:
    if not os.path.exists(TEST_SETTINGS_FILE):
        return {}
    try:
        with open(TEST_SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_test_settings(settings: dict) -> None:
    with open(TEST_SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2, ensure_ascii=False, default=_json_default)


def _test_setting_key(test_id) -> str:
    return str(test_id).strip()


def get_test_randomization(test_id, default: bool = True) -> bool:
    settings = _load_test_settings()
    test_settings = settings.get(_test_setting_key(test_id), {})
    if not isinstance(test_settings, dict):
        return default
    return bool(test_settings.get("randomize_questions", default))


def set_test_randomization(test_id, enabled: bool) -> None:
    settings = _load_test_settings()
    key = _test_setting_key(test_id)
    test_settings = settings.get(key, {})
    if not isinstance(test_settings, dict):
        test_settings = {}
    test_settings["randomize_questions"] = bool(enabled)
    settings[key] = test_settings
    _save_test_settings(settings)


def get_page_image_path(test_id_str: str, page_number: int,
                        image_folder: str = "") -> "str | None":
    """Return a PNG/JPG page image path from new or legacy imports."""
    if page_number < 0:
        return None

    folders = []
    if image_folder:
        folders.append(image_folder)
    if test_id_str:
        folders.append(os.path.join(IMAGES_ROOT, test_id_str))

    names = [
        f"page_{page_number:04d}.png",
        f"page_{page_number:03d}.jpg",
        f"page_{page_number:04d}.jpg",
        f"page_{page_number:03d}.png",
    ]

    for folder in dict.fromkeys(folders):
        for name in names:
            candidate = os.path.join(folder, name)
            if os.path.exists(candidate):
                return candidate
    return None


def verify_test_password(stored_hash: str) -> bool:
    """
    Simple SHA-256 password verification.
    Returns True if correct password entered, False otherwise.
    Tries up to 3 times.
    """
    for attempt in range(3):
        pw = masked_password_input(f"  Password (attempt {attempt+1}/3): ").strip()
        if hashlib.sha256(pw.encode()).hexdigest() == stored_hash:
            print("  OK  Access granted.")
            return True
        print("  X  Wrong password.")
    print("  ERROR  Access denied after 3 attempts.")
    return False


def run_import_pipeline(existing_ids: list[str]) -> dict:
    """
    Full PDF import pipeline:
      1. Open a tkinter file-picker popup to select the PDF
      2. Extract text with fitz (primary) or pdfplumber (fallback)
      3. Save page images with fitz
      4. Parse questions heuristically
      5. Optionally ask for answer key
      6. Ask for test name, optional password
      7. Return normalised dict for ImportResult
    """
    if not _PDF_IMPORT_AVAILABLE:
        print("  ERROR  No PDF library available.")
        print("       Install PyMuPDF:    pip install pymupdf")
        print("       or pdfplumber:      pip install pdfplumber")
        return {}

    # -- File selection (popup dialog) -----------------------------
    print("\n  Opening file picker...")
    path_input = ""
    try:
        root = tk.Tk()
        root.withdraw()
        root.lift()
        root.attributes("-topmost", True)
        path_input = filedialog.askopenfilename(
            parent=root,
            title="Select MCQ PDF",
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
        )
        root.destroy()
    except Exception as e:
        print(f"  WARNING  File dialog failed: {e}")

    if not path_input:
        print("  WARNING  No file selected - import cancelled.")
        return {}

    if not os.path.exists(path_input):
        print(f"  ERROR  File not found: {path_input}")
        return {}

    pdf_path = path_input
    print(f"  File : {pdf_path}")

    # -- Text extraction -------------------------------------------
    pages: list[str] = []
    engine_used = ""

    if _FITZ_AVAILABLE:
        print("  Extracting text via PyMuPDF (fitz)...", end="", flush=True)
        try:
            pages = _extract_text_fitz(pdf_path)
            engine_used = "PyMuPDF"
            print(f"  OK  {len(pages)} pages")
        except Exception as e:
            print(f"\n  WARNING  fitz failed: {e}")

    if not pages and _PLUMBER_AVAILABLE:
        print("  Fallback: extracting text via pdfplumber...", end="", flush=True)
        try:
            pages = _extract_text_plumber(pdf_path)
            engine_used = "pdfplumber"
            print(f"  OK  {len(pages)} pages")
        except Exception as e:
            print(f"\n  ERROR  pdfplumber also failed: {e}")
            return {}

    if not pages:
        print("  ERROR  Could not extract any text from the PDF.")
        return {}

    # -- Parse questions -------------------------------------------
    print("  Parsing questions...", end="", flush=True)
    questions = _parse_questions_from_pages(pages)
    print(f"  OK  {len(questions)} question(s) found")

    if not questions:
        print("  ERROR  No MCQ questions detected in PDF.")
        print("  Tip: Make sure questions are numbered  1. / 1)  etc.")
        return {}

    # -- Answer key ------------------------------------------------
    inline_answers = [
        {"question_id": q["question_id"], "correct_option": q["correct_option"]}
        for q in questions if q.get("correct_option")
    ]
    answers = collect_answer_key(questions, inline_answers, "PDF import")

    # -- Test name -------------------------------------------------
    default_name = Path(pdf_path).stem.replace("_", " ").replace("-", " ").title()
    print(f"\n  Test name  [{default_name}]: ", end="", flush=True)
    test_name = input().strip() or default_name

    # -- Slug / test_id_str ----------------------------------------
    base_slug = _slugify(test_name)
    test_id_str = base_slug
    counter = 1
    while test_id_str in existing_ids:
        test_id_str = f"{base_slug}_{counter}"
        counter += 1

    # -- Page images -----------------------------------------------
    image_folder = ""
    if _FITZ_AVAILABLE:
        save_imgs = input("  Save page images for in-test viewing? (y/n, default y): ").strip().lower()
        if save_imgs != "n":
            img_dir = os.path.join(IMAGES_ROOT, test_id_str)
            print(f"  Rendering page images -> {img_dir}/ ...", end="", flush=True)
            try:
                saved = _save_page_images_fitz(pdf_path, img_dir)
                image_folder = img_dir
                print(f"  OK  {len(saved)} images saved")
            except Exception as e:
                print(f"\n  WARNING  Image rendering failed: {e}")
    else:
        print("  WARNING  PyMuPDF not available - page images will not be saved.")

    # -- Optional password -----------------------------------------
    password_hash = None
    if input("  Password-protect this test? (y/n): ").strip().lower() == "y":
        pw = masked_password_input("  Set password: ").strip()
        if pw:
            password_hash = hashlib.sha256(pw.encode()).hexdigest()
            print("  OK  Password set.")

    # -- Marking scheme --------------------------------------------
    print("\n  Marking scheme  (press Enter to accept defaults  +4 / -1 / 0):")
    try:
        c_raw = input("    Correct   [+4]: ").strip();  correct   = float(c_raw)  if c_raw  else 4.0
        i_raw = input("    Incorrect [-1]: ").strip();  incorrect = float(i_raw)  if i_raw  else -1.0
        s_raw = input("    Skipped   [ 0]: ").strip();  skipped   = float(s_raw)  if s_raw  else 0.0
    except ValueError:
        print("  WARNING  Invalid input - using defaults.")
        correct, incorrect, skipped = 4.0, -1.0, 0.0

    marking = {"correct": correct, "incorrect": incorrect, "skipped": skipped}

    print(f"\n  Engine      : {engine_used}")
    print(f"  Questions   : {len(questions)}")
    print(f"  Answers     : {len(answers)}")
    print(f"  Images      : {image_folder or '(none)'}")

    return {
        "questions":     questions,
        "answers":       answers,
        "test_name":     test_name,
        "marking":       marking,
        "test_id_str":   test_id_str,
        "password_hash": password_hash,
        "image_folder":  image_folder,
    }


def _select_pdf_file(title: str) -> str:
    print(f"\n  {title}")
    path = ""
    try:
        root = tk.Tk()
        root.withdraw()
        root.lift()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            parent=root,
            title=title,
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
        )
        root.destroy()
    except Exception as e:
        print(f"  WARNING  File dialog failed: {e}")
    return path or ""


def _ask_legacy_test_id(default_name: str, existing_ids: list[str]) -> str:
    existing = {str(x).lower() for x in (existing_ids or [])}
    default_id = _slugify(default_name).upper()
    counter = 1
    candidate = default_id
    while candidate.lower() in existing:
        candidate = f"{default_id}_{counter}"
        counter += 1

    print(f"\n  Test ID [{candidate}]: ", end="", flush=True)
    raw = input().strip() or candidate
    raw = re.sub(r"[^A-Za-z0-9_\-]+", "_", raw).strip("_")[:50] or candidate

    base = raw
    counter = 1
    while raw.lower() in existing:
        raw = f"{base}_{counter}"
        counter += 1
    return raw


def _extract_pages_with_optional_ocr(pdf_path: str) -> list[dict]:
    if not _FITZ_AVAILABLE:
        print("  ERROR  Legacy OCR import needs PyMuPDF. Run: pip install pymupdf")
        return []

    doc = fitz.open(pdf_path)
    pages = []
    for idx, page in enumerate(doc):
        text = (page.get_text("text") or "").strip()
        pix = page.get_pixmap(dpi=220, alpha=False)
        pil_img = None

        if _PIL_AVAILABLE:
            pil_img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)

        if not text and pil_img is not None and _TESSERACT_AVAILABLE:
            try:
                text = pytesseract.image_to_string(pil_img).strip()
            except Exception as e:
                print(f"  WARNING  OCR failed on page {idx + 1}: {e}")
        elif not text and not _TESSERACT_AVAILABLE:
            print(f"  WARNING  Page {idx + 1} has no text; install pytesseract + Tesseract for OCR.")

        pages.append({"text": text, "image": pil_img, "pix": pix})
    doc.close()
    return pages


def _save_legacy_page_images(test_id_str: str, pages: list[dict]) -> str:
    folder = os.path.join(IMAGES_ROOT, test_id_str)
    os.makedirs(folder, exist_ok=True)

    for idx, page in enumerate(pages):
        jpg_path = os.path.join(folder, f"page_{idx:03d}.jpg")
        png_path = os.path.join(folder, f"page_{idx:04d}.png")
        img = page.get("image")
        pix = page.get("pix")
        try:
            if img is not None:
                img.save(jpg_path, "JPEG", quality=88)
            elif pix is not None:
                pix.save(png_path)
        except Exception as e:
            print(f"  WARNING  Could not save page image {idx + 1}: {e}")

    return folder


def _extract_legacy_questions(pages: list[dict]) -> list[dict]:
    questions = []
    q_counter = 1
    for page_index, page in enumerate(pages):
        text = page.get("text", "")
        blocks = re.findall(r"(Q\s*\d+\..*?)(?=Q\s*\d+\.|$)", text, flags=re.S | re.I)
        for block in blocks:
            clean = re.sub(r"\s+\n", "\n", block.strip())
            questions.append({
                "question_id": f"Q{q_counter:04d}",
                "question_text": clean,
                "page_number": page_index,
                "original_q_number": q_counter,
            })
            q_counter += 1
    return questions


def _extract_legacy_answers(pages: list[dict]) -> list[dict]:
    full_text = "\n".join(page.get("text", "") for page in pages)
    answers = []
    for qno, ans in re.findall(r"A\s*(\d+)\s*\.\s*\(?([1-4AaBbCcDd])\)?", full_text):
        answers.append({
            "question_number": int(qno),
            "question_id": f"Q{int(qno):04d}",
            "correct_option": _norm_option_label(ans),
        })
    return answers


def _legacy_ocr_import_handler(existing_ids: list[str]) -> dict:
    if not _FITZ_AVAILABLE:
        print("  ERROR  Legacy OCR import unavailable: install pymupdf.")
        return {}

    print("\n  Step 1 of 2 - select the QUESTION PDF")
    q_pdf = _select_pdf_file("Select QUESTION PDF")
    if not q_pdf:
        print("  Cancelled.")
        return {}

    print("\n  Step 2 of 2 - select the ANSWER KEY PDF")
    a_pdf = _select_pdf_file("Select ANSWER KEY PDF")
    if not a_pdf:
        print("  Cancelled.")
        return {}

    default_name = Path(q_pdf).stem.replace("_", " ").replace("-", " ").title()
    print(f"\n  Test name [{default_name}]: ", end="", flush=True)
    test_name = input().strip() or default_name
    test_id_str = _ask_legacy_test_id(test_name, existing_ids)

    print("\n  Extracting question PDF text/images...")
    q_pages = _extract_pages_with_optional_ocr(q_pdf)
    print("  Extracting answer-key PDF text...")
    a_pages = _extract_pages_with_optional_ocr(a_pdf)

    questions = _extract_legacy_questions(q_pages)
    if not questions:
        print("  ERROR  No legacy-format questions found. Expected blocks like Q1. ... Q2. ...")
        return {}
    answers = collect_answer_key(questions, _extract_legacy_answers(a_pages), "legacy two-PDF import")

    image_folder = ""
    save_imgs = input("  Save legacy JPG page images? (y/n, default y): ").strip().lower()
    if save_imgs != "n":
        image_folder = _save_legacy_page_images(test_id_str, q_pages)
        print(f"  OK  Images saved in {image_folder}/")

    password_hash = None
    if input("  Password-protect this test? (y/n): ").strip().lower() == "y":
        pw = masked_password_input("  Set password: ").strip()
        if pw:
            password_hash = hashlib.sha256(pw.encode()).hexdigest()

    print("\n  Marking scheme  (press Enter to accept defaults  +4 / -1 / 0):")
    try:
        c_raw = input("    Correct   [+4]: ").strip(); correct = float(c_raw) if c_raw else 4.0
        i_raw = input("    Incorrect [-1]: ").strip(); incorrect = float(i_raw) if i_raw else -1.0
        s_raw = input("    Skipped   [ 0]: ").strip(); skipped = float(s_raw) if s_raw else 0.0
    except ValueError:
        print("  WARNING  Invalid input - using defaults.")
        correct, incorrect, skipped = 4.0, -1.0, 0.0

    print(f"\n  Questions   : {len(questions)}")
    print(f"  Answers     : {len(answers)}")
    print(f"  OCR         : {'available' if _TESSERACT_AVAILABLE else 'not installed'}")

    return {
        "questions": questions,
        "answers": answers,
        "test_name": test_name,
        "marking": {"correct": correct, "incorrect": incorrect, "skipped": skipped},
        "test_id_str": test_id_str,
        "password_hash": password_hash,
        "image_folder": image_folder,
        "question_pdf_path": q_pdf,
        "answer_pdf_path": a_pdf,
    }


# ==================================================================
#  FLEXIBLE IMPORT RESULT  (replaces rigid 7-tuple)
# ==================================================================

class ImportResult:
    """
    Wraps whatever an importer returns into a normalised object.

    Mandatory fields (every importer must produce these):
        questions   - list of question dicts  (question_id, question_text, ...)
        test_name   - human-readable name for the test

    Optional fields (defaults applied when missing):
        answers       - list / dict of answer dicts   (default: [])
        marking       - scoring scheme dict           (default: +4 / -1 / 0)
        test_id_str   - short slug identifier         (default: auto-generated)
        password_hash - bcrypt / sha hash or None     (default: None)
        image_folder  - path to page images           (default: "")

    Legacy 7-tuples and 9-tuples from older runners/base.py are accepted.
    Any additional keys an importer provides are stored in `.extra`.
    """

    _DEFAULTS = {
        "answers":       [],
        "marking":       {"correct": 4.0, "incorrect": -1.0, "skipped": 0.0},
        "test_id_str":   None,
        "password_hash": None,
        "image_folder":  "",
    }

    def __init__(self, raw):
        if isinstance(raw, ImportResult):
            self.__dict__.update(raw.__dict__)
            return

        if isinstance(raw, (list, tuple)):
            keys = ["questions", "answers", "test_name", "marking",
                    "test_id_str", "password_hash", "image_folder",
                    "question_pdf_path", "answer_pdf_path"]
            raw = dict(zip(keys, raw))

        if not isinstance(raw, dict):
            raise TypeError(f"ImportResult: unsupported raw type {type(raw)}")

        self.questions = _normalize_questions(raw.get("questions") or [])
        self.test_name = raw.get("test_name") or raw.get("name") or "Unnamed Test"

        for key, default in self._DEFAULTS.items():
            setattr(self, key, raw.get(key, default))
        self.answers = _normalize_answers(self.answers)
        self.marking = _normalize_marking(self.marking)

        if not self.test_id_str:
            slug = _slugify(self.test_name, 24)
            self.test_id_str = f"{slug}_{int(time.time()) % 100000}"

        known = {"questions", "test_name", "name", "answers", "marking",
                 "test_id_str", "password_hash", "image_folder",
                 "question_pdf_path", "answer_pdf_path"}
        self.extra = {k: v for k, v in raw.items() if k not in known}

    def __bool__(self):
        return bool(self.questions)

    def summary(self) -> str:
        return (f"  Name        : {self.test_name}\n"
                f"  Questions   : {len(self.questions)}\n"
                f"  Images      : {self.image_folder or '(none)'}")


# ==================================================================
#  FLEXIBLE IMPORT DISPATCHER
# ==================================================================

_IMPORT_HANDLERS: dict[str, dict] = {}


def register_import_handler(key: str, label: str, handler, description: str = ""):
    _IMPORT_HANDLERS[key] = {"label": label, "handler": handler, "description": description}


def _build_default_handlers():
    """Populate the handler registry from available modules."""
    if _PDF_IMPORT_AVAILABLE:
        engines = []
        if _FITZ_AVAILABLE:    engines.append("PyMuPDF")
        if _PLUMBER_AVAILABLE: engines.append("pdfplumber")
        engine_str = " + ".join(engines)
        register_import_handler(
            key="pdf",
            label=f"PDF  ({engine_str})",
            handler=run_import_pipeline,
            description="Extracts questions from a PDF; saves page images for in-test viewing.",
        )

    if _FITZ_AVAILABLE:
        ocr_note = "OCR fallback enabled" if _TESSERACT_AVAILABLE else "OCR fallback disabled"
        register_import_handler(
            key="legacy_ocr",
            label=f"Legacy two-PDF OCR import  ({ocr_note})",
            handler=_legacy_ocr_import_handler,
            description="Uses QUESTION PDF + ANSWER KEY PDF; parses Q1. blocks and A1.(3) keys.",
        )

    if _TEMPLATE_IMPORT_AVAILABLE:
        for t in SUPPORTED_IMPORT_TYPES:
            key  = t.get("key",  t)              if isinstance(t, dict) else str(t)
            lbl  = t.get("label", key.upper())   if isinstance(t, dict) else key.upper()
            desc = t.get("description", "")      if isinstance(t, dict) else ""
            register_import_handler(
                key=key,
                label=lbl,
                handler=lambda eids, _k=key: import_from_file(_k, eids),
                description=desc,
            )

    register_import_handler(
        key="json",
        label="JSON  (structured question file)",
        handler=_json_import_handler,
        description="Import from a hand-crafted or exported JSON file.",
    )

    register_import_handler(
        key="csv",
        label="CSV  (structured question file)",
        handler=_csv_import_handler,
        description="Import questions from CSV columns like question_text, option_1..option_4, correct_option.",
    )


def _json_import_handler(existing_ids: list[str]) -> dict:
    """
    Built-in JSON importer.

    Minimal JSON schema:
    {
        "test_name": "My Test",
        "questions": [
            {
                "question_id":   "Q1",
                "question_text": "What is 2+2?\\n1) 3\\n2) 4\\n3) 5\\n4) 6",
                "correct_option": 2,
                "page_number":   0
            }
        ],
        "marking": {"correct": 4, "incorrect": -1, "skipped": 0}
    }
    """
    path = input("  JSON file path: ").strip().strip('"').strip("'")
    if not os.path.exists(path):
        print(f"  ERROR  File not found: {path}")
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"  ERROR  JSON parse error: {e}")
        return {}

    questions = data.get("questions", [])
    if not questions:
        print("  ERROR  No questions found in JSON.")
        return {}

    for i, q in enumerate(questions, start=1):
        q.setdefault("question_id", f"Q{i:04d}")

    answers = []
    for q in questions:
        co = q.get("correct_option")
        if co is not None:
            answers.append({"question_id": q["question_id"],
                            "correct_option": str(co)})
    if data.get("answers"):
        answers = data.get("answers")
    answers = collect_answer_key(questions, answers, "JSON import")

    return {
        "questions":    questions,
        "answers":      answers,
        "test_name":    data.get("test_name", os.path.basename(path)),
        "marking":      data.get("marking", {}),
        "test_id_str":  data.get("test_id_str", ""),
        "image_folder": data.get("image_folder", ""),
    }


def _csv_import_handler(existing_ids: list[str]) -> dict:
    path = input("  CSV question file path: ").strip().strip('"').strip("'")
    if not os.path.exists(path):
        print(f"  ERROR  File not found: {path}")
        return {}

    rows = []
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader, start=1):
                text = (row.get("question_text") or row.get("question")
                        or row.get("Question") or row.get("text") or "").strip()
                if not text:
                    continue
                option_lines = []
                for n in ("1", "2", "3", "4"):
                    opt = (row.get(f"option_{n}") or row.get(f"Option {n}")
                           or row.get(f"option{n}") or row.get(n))
                    if opt:
                        option_lines.append(f"{n}) {opt.strip()}")
                q_text = text if not option_lines else text + "\n" + "\n".join(option_lines)
                q_num = _question_number_from_value(
                    row.get("original_q_number") or row.get("q_num")
                    or row.get("question_id"), i
                )
                rows.append({
                    "question_id": row.get("question_id") or f"Q{q_num:04d}",
                    "question_text": q_text,
                    "page_number": int(row.get("page_number") or row.get("page") or 0),
                    "original_q_number": q_num,
                    "correct_option": row.get("correct_option") or row.get("answer"),
                })
    except Exception as e:
        print(f"  ERROR  CSV parse error: {e}")
        return {}

    if not rows:
        print("  ERROR  No questions found in CSV.")
        return {}

    default_name = Path(path).stem.replace("_", " ").replace("-", " ").title()
    answers = [
        {"question_id": q["question_id"], "correct_option": q["correct_option"]}
        for q in rows if q.get("correct_option")
    ]
    answers = collect_answer_key(rows, answers, "CSV import")

    print(f"\n  Test name [{default_name}]: ", end="", flush=True)
    test_name = input().strip() or default_name

    base_slug = _slugify(test_name)
    test_id_str = base_slug
    counter = 1
    while test_id_str in existing_ids:
        test_id_str = f"{base_slug}_{counter}"
        counter += 1

    print("\n  Marking scheme  (press Enter to accept defaults  +4 / -1 / 0):")
    try:
        c_raw = input("    Correct   [+4]: ").strip(); correct = float(c_raw) if c_raw else 4.0
        i_raw = input("    Incorrect [-1]: ").strip(); incorrect = float(i_raw) if i_raw else -1.0
        s_raw = input("    Skipped   [ 0]: ").strip(); skipped = float(s_raw) if s_raw else 0.0
    except ValueError:
        print("  WARNING  Invalid input - using defaults.")
        correct, incorrect, skipped = 4.0, -1.0, 0.0

    return {
        "questions": rows,
        "answers": answers,
        "test_name": test_name,
        "marking": {"correct": correct, "incorrect": incorrect, "skipped": skipped},
        "test_id_str": test_id_str,
        "image_folder": "",
    }


def run_flexible_import(existing_ids: list[str]) -> "ImportResult | None":
    """Prompt user to choose import type, dispatch, return ImportResult or None."""
    if not _IMPORT_HANDLERS:
        print("  ERROR  No import handlers registered.")
        return None

    handlers = list(_IMPORT_HANDLERS.items())

    print(f"\n{DIVIDER}")
    print("  SELECT IMPORT TYPE")
    print(DIVIDER)
    for i, (key, info) in enumerate(handlers, start=1):
        desc = f"\n      {info['description']}" if info["description"] else ""
        print(f"  {i}. {info['label']}{desc}")
    print(f"\n  0. Cancel")
    print(DIVIDER)

    raw = input("  Choice: ").strip()
    if raw == "0" or not raw.isdigit():
        return None

    idx = int(raw) - 1
    if not (0 <= idx < len(handlers)):
        print("  Invalid choice.")
        return None

    key, info = handlers[idx]
    print(f"\n  Importing via: {info['label']}")
    print(DIVIDER)

    try:
        raw_result = info["handler"](existing_ids)
    except Exception as e:
        print(f"  ERROR  Import handler raised an error: {e}")
        return None

    if not raw_result:
        print("  WARNING  Import returned no data.")
        return None

    try:
        result = ImportResult(raw_result)
    except Exception as e:
        print(f"  ERROR  Could not parse import result: {e}")
        return None

    if not result.questions:
        print("  WARNING  No questions found after import.")
        return None

    return result


# ==================================================================
#  IMAGE VIEWER  (tkinter popup)
# ==================================================================

def show_image_popup(image_path: str, title: str = "Question Image") -> None:
    if not image_path or not os.path.exists(image_path):
        print("  WARNING  No image available for this question.")
        return
    if not _PIL_AVAILABLE:
        print("  WARNING  Pillow is not installed, so the image popup cannot open.")
        print("     Run: pip install pillow")
        print(f"     Image path: {image_path}")
        return

    def _run():
        win = tk.Tk()
        win.title(title)
        win.resizable(True, True)

        pil_img  = Image.open(image_path)
        screen_w = win.winfo_screenwidth()
        screen_h = win.winfo_screenheight()
        max_w    = int(screen_w * 0.90)
        max_h    = int(screen_h * 0.90)

        ratio    = min(max_w / pil_img.width, max_h / pil_img.height, 1.0)
        disp_w   = int(pil_img.width  * ratio)
        disp_h   = int(pil_img.height * ratio)
        pil_img  = pil_img.resize((disp_w, disp_h), Image.LANCZOS)
        tk_img   = ImageTk.PhotoImage(pil_img)

        frame    = tk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True)

        canvas   = tk.Canvas(frame, width=disp_w, height=min(disp_h, max_h))
        v_scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL,   command=canvas.yview)
        h_scroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=canvas.xview)
        canvas.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        v_scroll.pack(side=tk.RIGHT,  fill=tk.Y)
        h_scroll.pack(side=tk.BOTTOM, fill=tk.X)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        canvas.create_image(0, 0, anchor=tk.NW, image=tk_img)
        canvas.configure(scrollregion=canvas.bbox(tk.ALL))

        btn = tk.Button(win, text="Close  [Ã—]", command=win.destroy,
                        bg="#e74c3c", fg="white", font=("Arial", 11, "bold"),
                        padx=10, pady=4)
        btn.pack(pady=6)
        win.mainloop()

    _run()


# ==================================================================
#  OPTION PARSER  &  QUESTION FORMATTER
# ==================================================================

def parse_options(text: str) -> tuple[str, dict]:
    opt_line_re = re.compile(
        r'^[ \t]*[\(\[]?([1-4AaBbCcDd])[\)\]\.][ \t]+(.+)$', re.MULTILINE
    )
    matches = opt_line_re.findall(text)
    if len(matches) < 2:
        return text.strip(), {}

    _norm = {"A": "1", "B": "2", "C": "3", "D": "4",
             "a": "1", "b": "2", "c": "3", "d": "4"}
    options: dict[str, str] = {}
    for lbl, content in matches[:4]:
        key = _norm.get(lbl.strip(), lbl.strip())
        options[key] = content.strip()

    first = opt_line_re.search(text)
    stem  = text[: first.start()].strip() if first else text.strip()
    return stem, options


def format_question(text: str, current_ans: "str | None",
                    correct_ans: "str | None" = None,
                    reveal: bool = False) -> str:
    stem, options = parse_options(text)
    lines = [f"\n  {stem}"]

    if options:
        lines.append("")
        for num in ["1", "2", "3", "4"]:
            content = options.get(num)
            if not content:
                continue

            is_correct = reveal and correct_ans is not None and str(correct_ans) == num
            is_user    = (current_ans == num)

            marker = "  *" if is_correct else ("  >" if is_user else "   ")

            suffix = ""
            if reveal:
                if is_correct and is_user: suffix = "  <- OK  your answer  (correct)"
                elif is_correct:           suffix = "  <- OK  correct answer"
                elif is_user:              suffix = "  <- X  your answer"

            lines.append(f"{marker} ({num}) {content}{suffix}")
    else:
        if not reveal and current_ans:
            lines.append(f"\n  [ Currently selected: ({current_ans}) ]")
        if reveal:
            if correct_ans:
                lines.append(f"\n  [ Correct answer: ({correct_ans}) ]")
            if current_ans:
                label = "OK" if current_ans == str(correct_ans or "") else "X"
                lines.append(f"  [ Your answer:    ({current_ans}) {label} ]")
            elif correct_ans:
                lines.append(f"  [ You skipped this question ]")

    return "\n".join(lines)


# ==================================================================
#  HELPERS
# ==================================================================

def _fmt_time(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "?"


def _print_progress(session: dict) -> None:
    qs       = session["questions"]
    total    = len(qs)
    answered = sum(1 for q in qs if q["user_answer"] is not None)
    pct      = int(answered / total * 100) if total else 0
    filled   = int(32 * answered / total)  if total else 0
    bar      = "#" * filled + "." * (32 - filled)
    print(f"\n  Progress : [{bar}] {answered}/{total} ({pct}%)")
    print(f"  Saved at : {_fmt_time(session['last_saved'])}")


def _show_overview(session: dict) -> None:
    qs = session["questions"]
    print(f"\n{DIVIDER}")
    print("  ANSWER OVERVIEW   # answered   Â· skipped")
    print(DIVIDER)
    row = ""
    for i, q in enumerate(qs, start=1):
        mark = "#" if q["user_answer"] else "Â·"
        row += f"  Q{i:>3}[{mark}]"
        if i % 5 == 0:
            print(row); row = ""
    if row:
        print(row)
    print()


def _filter_tests(tests: list[tuple]) -> list[tuple]:
    term = input("  Search tests (blank = all): ").strip().lower()
    if not term:
        return tests
    return [
        t for t in tests
        if term in str(t[0]).lower()
        or term in str(t[1]).lower()
        or term in str(t[2] or "").lower()
    ]


def _print_tests_table(tests: list[tuple]) -> None:
    print(f"\n  {'#':>4}  {'Custom ID':<22}  {'Name':<28}  Created")
    print(f"  {'-'*72}")
    for num_id, name, cid, created in tests:
        print(f"  {num_id:>4}  {(cid or '-'):<22}  {name:<28}  {created}")


def _history_rows_for_export(history: list[tuple], marking: dict) -> list[dict]:
    rows = []
    for i, row in enumerate(history, start=1):
        result_id, score, total, attempted_at = row
        correct_mark = float(marking.get("correct", 4.0))
        max_score = float(total) * correct_mark
        pct = round(float(score) / max_score * 100, 2) if max_score else 0.0
        rows.append({
            "index": i,
            "result_id": result_id,
            "score": float(score),
            "total_questions": int(total),
            "percentage": pct,
            "attempted_at": str(attempted_at),
        })
    return rows


def _print_score_history(history: list[tuple], marking: dict) -> None:
    print(f"\n  {'#':>3}  {'Score':>8}  {'Qs':>4}  {'%':>7}  Attempted at")
    print(f"  {'-'*56}")
    for row in _history_rows_for_export(history, marking):
        print(f"  {row['index']:>3}  {row['score']:>+8.2f}  "
              f"{row['total_questions']:>4}  {row['percentage']:>6.2f}%  "
              f"{row['attempted_at']}")


def _maybe_export_score_history(test_id: int, test_name: str,
                                history: list[tuple], marking: dict) -> None:
    if not history:
        return
    choice = input("\n  Export history? [j] JSON  [c] CSV  [Enter] skip: ").strip().lower()
    if choice not in ("j", "c"):
        return

    export_dir = "mcq_exports"
    os.makedirs(export_dir, exist_ok=True)
    safe_name = _slugify(test_name or f"test_{test_id}")
    rows = _history_rows_for_export(history, marking)

    if choice == "j":
        path = os.path.join(export_dir, f"score_history_{test_id}_{safe_name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2, ensure_ascii=False)
    else:
        path = os.path.join(export_dir, f"score_history_{test_id}_{safe_name}.csv")
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    print(f"  OK  Exported score history to {path}")


def _show_score_history_for_test(db: "MCQBackend", test_id_raw: str) -> None:
    if not test_id_raw.isdigit():
        print("  WARNING  Enter a numeric Test ID.")
        return
    test_id = int(test_id_raw)
    history = db.get_score_history(test_id)
    marking = db.get_marking_scheme(test_id)
    if not history:
        print("  No results found.")
        return
    _print_score_history(history, marking)
    _maybe_export_score_history(test_id, db.get_test_name(test_id), history, marking)


def _show_randomization_status(db: "MCQBackend", tests: list[tuple]) -> None:
    if not tests:
        print("  No tests in database.")
        return
    _print_tests_table(_filter_tests(tests))
    t_id = input("\n  Numeric Test ID: ").strip()
    if not t_id.isdigit():
        print("  WARNING  Enter a numeric Test ID.")
        return

    current = get_test_randomization(t_id, default=True)
    print(f"  Current setting for '{db.get_test_name(int(t_id))}': "
          f"{'Randomized' if current else 'Sequential'}")
    raw = input("  Randomize question order for students? (y/n): ").strip().lower()
    if raw not in ("y", "n"):
        print("  Setting unchanged.")
        return
    set_test_randomization(t_id, raw == "y")
    print(f"  OK  Students will receive this test in "
          f"{'randomized' if raw == 'y' else 'sequential'} order.")


def _ask_student_identity(existing: dict | None = None) -> tuple[str, str]:
    existing = existing or {}
    sid = str(existing.get("student_id") or "").strip()
    name = str(existing.get("student_name") or "").strip()

    while not sid:
        sid = input("  Student ID: ").strip()
        if not sid:
            print("  WARNING  Student ID is required for marks CSV.")
    while not name:
        name = input("  Student name: ").strip()
        if not name:
            print("  WARNING  Student name is required for marks CSV.")
    return sid, name


def _load_admin_password() -> str:
    if not os.path.exists(ADMIN_CONFIG_FILE):
        return ADMIN_PASSWORD
    try:
        with open(ADMIN_CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return str(data.get("admin_password") or ADMIN_PASSWORD)
    except Exception:
        return ADMIN_PASSWORD


def _save_admin_password(password: str) -> None:
    with open(ADMIN_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump({"admin_password": password}, f, indent=2)


def change_admin_password() -> None:
    print("\n  CHANGE ADMIN PASSWORD")
    current = masked_password_input("  Current admin password: ").strip()
    if current != _load_admin_password():
        print("  X  Wrong admin password.")
        return
    new_pw = masked_password_input("  New admin password: ")
    confirm = masked_password_input("  Confirm new password: ")
    if not new_pw:
        print("  WARNING  Password cannot be empty.")
        return
    if new_pw != confirm:
        print("  WARNING  Passwords do not match.")
        return
    _save_admin_password(new_pw)
    print("  OK  Admin password changed.")


def _student_id_from_row(row: dict) -> str:
    return str(
        row.get("Stud ID")
        or row.get("Student ID")
        or row.get("stud_id")
        or ""
    ).strip()


def _normalize_student_rows(rows: list[dict]) -> list[dict]:
    by_id: dict[str, dict] = {}
    for raw in rows or []:
        row = dict(raw or {})
        sid = _student_id_from_row(row)
        if not sid:
            continue
        row["Stud ID"] = sid
        row.setdefault("Name", row.get("Student Name", ""))
        row["Birthdate"] = normalize_birthdate(row.get("Birthdate") or row.get("DOB") or row.get("Date of Birth"))
        row.setdefault("Password", STUDENT_PASSWORD_DEFAULT)
        if not row.get("Password") and row.get("Birthdate"):
            row["Password"] = generate_student_password(row.get("Name"), row.get("Birthdate"))
        if sid not in by_id:
            by_id[sid] = {key: row.get(key, "") for key in STUDENT_BASE_FIELDS}
            continue
        target = by_id[sid]
        for key in STUDENT_BASE_FIELDS:
            if row.get(key, "") != "":
                target[key] = row.get(key, "")
    return list(by_id.values())


def _load_students_csv() -> list[dict]:
    if not os.path.exists(STUDENTS_CSV_FILE):
        return []
    with open(STUDENTS_CSV_FILE, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        return _normalize_student_rows(list(reader))


def _write_students_csv(rows: list[dict]) -> None:
    clean_rows = _normalize_student_rows(rows)
    with open(STUDENTS_CSV_FILE, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=STUDENT_BASE_FIELDS)
        writer.writeheader()
        for row in clean_rows:
            writer.writerow({key: row.get(key, "") for key in STUDENT_BASE_FIELDS})


def _find_student(stud_id: str) -> dict | None:
    target = str(stud_id).strip()
    for row in _load_students_csv():
        if _student_id_from_row(row) == target:
            return row
    return None


def student_login() -> tuple[str, str] | None:
    print("\n  STUDENT LOGIN")
    stud_id = input("  Stud ID: ").strip()
    if not stud_id:
        print("  WARNING  Stud ID is required.")
        return None
    row = _find_student(stud_id)
    if row is None:
        print("  X  Student not found. Ask admin to add this Stud ID.")
        return None
    pw = masked_password_input("  Password: ")
    if pw != row.get("Password", STUDENT_PASSWORD_DEFAULT):
        print("  X  Wrong student password.")
        return None
    return row["Stud ID"], row.get("Name", "")


def change_student_password() -> None:
    login = student_login()
    if not login:
        return
    stud_id, _name = login
    new_pw = masked_password_input("  New password: ")
    confirm = masked_password_input("  Confirm new password: ")
    if not new_pw:
        print("  WARNING  Password cannot be empty.")
        return
    if new_pw != confirm:
        print("  WARNING  Passwords do not match.")
        return
    rows = _load_students_csv()
    for row in rows:
        if _student_id_from_row(row) == stud_id:
            row["Password"] = new_pw
            break
    _write_students_csv(rows)
    print("  OK  Student password changed.")


def admin_student_accounts_panel() -> None:
    while True:
        rows = _load_students_csv()
        print(f"\n{DIVIDER}")
        print("  STUDENT ACCOUNTS")
        print(DIVIDER)
        print(f"  CSV: {STUDENTS_CSV_FILE}")
        print("  A. Add / Update Student")
        print("  B. List Students")
        print("  C. Change Student Password")
        print("  D. Delete Student")
        print("  X. Back")
        choice = input("  Choice: ").strip().upper()

        if choice == "A":
            stud_id = input("  Stud ID: ").strip()
            if not stud_id:
                print("  WARNING  Stud ID is required.")
                continue
            name = input("  Name: ").strip()
            birthdate = input("  Birthdate (DD-MM-YYYY): ").strip()
            password = masked_password_input("  Password (Enter to auto-generate): ")
            if password == "":
                password = generate_student_password(name, birthdate) or STUDENT_PASSWORD_DEFAULT
            found = False
            for row in rows:
                if _student_id_from_row(row) == stud_id:
                    row["Stud ID"] = stud_id
                    row["Name"] = name
                    row["Birthdate"] = normalize_birthdate(birthdate)
                    row["Password"] = password
                    found = True
                    break
            if not found:
                rows.append({"Stud ID": stud_id, "Name": name, "Birthdate": normalize_birthdate(birthdate), "Password": password})
            _write_students_csv(rows)
            print("  OK  Student saved.")

        elif choice == "B":
            if not rows:
                print("  No students yet.")
                continue
            print(f"\n  {'Stud ID':<18} {'Name':<28} Password")
            print(f"  {DIVIDER}")
            for row in rows:
                pw = row.get("Password", "")
                display_pw = "(space)" if pw == " " else "*" * len(pw)
                print(f"  {row.get('Stud ID',''):<18} {row.get('Name',''):<28} {display_pw}")

        elif choice == "C":
            stud_id = input("  Stud ID: ").strip()
            row = next((r for r in rows if _student_id_from_row(r) == stud_id), None)
            if row is None:
                print("  X  Student not found.")
                continue
            new_pw = masked_password_input("  New password: ")
            row["Password"] = new_pw if new_pw != "" else STUDENT_PASSWORD_DEFAULT
            _write_students_csv(rows)
            print("  OK  Password changed.")

        elif choice == "D":
            stud_id = input("  Stud ID to delete: ").strip()
            kept = [r for r in rows if _student_id_from_row(r) != stud_id]
            if len(kept) == len(rows):
                print("  X  Student not found.")
                continue
            if input(f"  Delete student {stud_id}? (y/n): ").strip().lower() == "y":
                _write_students_csv(kept)
                print("  OK  Student deleted.")

        elif choice == "X":
            break


def _marks_column_for_test(test_id, test_name: str = "") -> str:
    try:
        return f"Test {int(test_id):02d}"
    except Exception:
        return f"Test {test_id or test_name or 'Unknown'}"


def _marks_student_id(row: dict) -> str:
    return str(
        row.get("Student ID")
        or row.get("Stud ID")
        or row.get("stud_id")
        or ""
    ).strip()


def _normalize_marks_rows(rows: list[dict]) -> list[dict]:
    """Keep Student ID unique in mcq_marks.csv and add the temporary Password column."""
    by_student_id: dict[str, dict] = {}
    loose_rows: list[dict] = []

    for raw in rows or []:
        row = dict(raw or {})
        if row.get("Stud ID") and not row.get("Student ID"):
            row["Student ID"] = row["Stud ID"]
        if row.get("stud_id") and not row.get("Student ID"):
            row["Student ID"] = row["stud_id"]

        row.setdefault("Password", MARKS_PASSWORD_DEFAULT)
        student_id = _marks_student_id(row)

        if not student_id:
            loose_rows.append(row)
            continue

        row["Student ID"] = student_id
        if student_id not in by_student_id:
            by_student_id[student_id] = row
            continue

        target = by_student_id[student_id]
        for key, value in row.items():
            if value != "":
                target[key] = value

    return [*by_student_id.values(), *loose_rows]


def _normalize_marks_fieldnames(fieldnames: list[str]) -> list[str]:
    clean = []
    seen = set()

    for required in MARKS_BASE_FIELDS:
        clean.append(required)
        seen.add(required)

    for name in fieldnames or []:
        column = str(name or "").strip()
        if column and column not in seen:
            clean.append(column)
            seen.add(column)

    return clean


def save_mark_to_gradebook(student_id: str, student_name: str, test_id,
                           test_name: str, score: float, total: int,
                           marking: dict) -> None:
    column = _marks_column_for_test(test_id, test_name)
    correct_mark = float(marking.get("correct", 4.0))
    max_score = round(total * correct_mark, 2)
    value = f"{score:.2f}/{max_score:.2f}"

    rows = []
    fieldnames = list(MARKS_BASE_FIELDS)
    if os.path.exists(MARKS_CSV_FILE):
        try:
            with open(MARKS_CSV_FILE, "r", encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                fieldnames = list(reader.fieldnames or fieldnames)
                rows = list(reader)
        except Exception as e:
            print(f"  WARNING  Could not read marks CSV, recreating it: {e}")
            rows = []

    rows = _normalize_marks_rows(rows)
    fieldnames = _normalize_marks_fieldnames(fieldnames)

    for required in (*MARKS_BASE_FIELDS, column):
        if required not in fieldnames:
            fieldnames.append(required)

    target = None
    for row in rows:
        if _marks_student_id(row) == str(student_id).strip():
            target = row
            break
    if target is None:
        target = {"Student ID": student_id, "Name": student_name,
                  "Password": MARKS_PASSWORD_DEFAULT}
        rows.append(target)

    target["Student ID"] = str(student_id).strip()
    target["Name"] = student_name
    target.setdefault("Password", MARKS_PASSWORD_DEFAULT)
    target[column] = value
    rows = _normalize_marks_rows(rows)

    with open(MARKS_CSV_FILE, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fieldnames})

    print(f"  Marks CSV updated: {MARKS_CSV_FILE}  ({column} = {value})")


def _show_marks_csv_info() -> None:
    path = os.path.abspath(MARKS_CSV_FILE)
    if os.path.exists(MARKS_CSV_FILE):
        print(f"  Marks CSV: {path}")
        if input("  Open marks CSV editor? (y/n): ").strip().lower() == "y":
            show_marks_csv_popup()
    else:
        print(f"  Marks CSV will be created after the first submitted test: {path}")
        if input("  Create/open a blank marks CSV editor now? (y/n): ").strip().lower() == "y":
            show_marks_csv_popup()


def _load_marks_csv_rows() -> tuple[list[str], list[dict]]:
    if not os.path.exists(MARKS_CSV_FILE):
        return list(MARKS_BASE_FIELDS), []

    with open(MARKS_CSV_FILE, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    fieldnames = _normalize_marks_fieldnames(fieldnames)
    rows = _normalize_marks_rows(rows)
    return fieldnames, rows


def _write_marks_csv_rows(fieldnames: list[str], rows: list[dict]) -> None:
    clean_fieldnames = _normalize_marks_fieldnames(fieldnames)
    clean_rows = _normalize_marks_rows(rows)

    with open(MARKS_CSV_FILE, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=clean_fieldnames)
        writer.writeheader()
        for row in clean_rows:
            writer.writerow({key: row.get(key, "") for key in clean_fieldnames})


def show_marks_csv_popup() -> None:
    path = os.path.abspath(MARKS_CSV_FILE)
    try:
        fieldnames, rows = _load_marks_csv_rows()
    except Exception as e:
        print(f"  Could not read marks CSV: {e}")
        return

    def _run():
        nonlocal fieldnames, rows
        dirty = False

        win = tk.Tk()
        win.title("Marks CSV Editor")
        win.resizable(True, True)
        win.geometry("1120x620")
        try:
            win.lift()
            win.attributes("-topmost", True)
            win.after(600, lambda: win.attributes("-topmost", False))
            win.focus_force()
        except Exception:
            pass

        title = ttk.Label(win, text=f"Marks CSV editor: {path}")
        title.pack(anchor="w", padx=10, pady=(10, 4))

        frame = ttk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)

        tree = ttk.Treeview(frame, show="headings", selectmode="extended")
        v_scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        h_scroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        status = ttk.Label(win)
        status.pack(anchor="w", padx=10, pady=(0, 4))

        buttons = ttk.Frame(win)
        buttons.pack(fill=tk.X, padx=10, pady=(0, 10))

        def update_status(message: str = "") -> None:
            marker = "unsaved changes" if dirty else "saved"
            base = f"{len(rows)} row(s), {len(fieldnames)} column(s) - {marker}"
            status.configure(text=f"{base}. {message}" if message else base)

        def mark_dirty(message: str = "") -> None:
            nonlocal dirty
            dirty = True
            update_status(message)

        def refresh_tree(select_iid: str | None = None) -> None:
            existing_items = tree.get_children()
            if existing_items:
                tree.delete(*existing_items)
            tree.configure(columns=fieldnames)
            for column in fieldnames:
                tree.heading(column, text=column)
                tree.column(column, width=max(110, min(240, len(column) * 13)),
                            anchor="center", stretch=True)
            for index, row in enumerate(rows):
                tree.insert("", tk.END, iid=str(index),
                            values=[row.get(column, "") for column in fieldnames])
            if select_iid and tree.exists(select_iid):
                tree.selection_set(select_iid)
                tree.focus(select_iid)
            update_status()

        def selected_indexes() -> list[int]:
            indexes = []
            for iid in tree.selection():
                try:
                    indexes.append(int(iid))
                except ValueError:
                    continue
            return sorted(indexes)

        def open_row_dialog(title_text: str, initial: dict | None, on_save) -> None:
            dialog = tk.Toplevel(win)
            dialog.title(title_text)
            dialog.transient(win)
            dialog.grab_set()
            dialog.resizable(True, True)

            canvas = tk.Canvas(dialog, highlightthickness=0)
            form = ttk.Frame(canvas)
            scroll = ttk.Scrollbar(dialog, orient=tk.VERTICAL, command=canvas.yview)
            canvas.configure(yscrollcommand=scroll.set)
            canvas.grid(row=0, column=0, sticky="nsew")
            scroll.grid(row=0, column=1, sticky="ns")
            dialog.rowconfigure(0, weight=1)
            dialog.columnconfigure(0, weight=1)
            canvas.create_window((0, 0), window=form, anchor="nw")

            entries = {}
            initial = initial or {}
            for idx, column in enumerate(fieldnames):
                ttk.Label(form, text=column).grid(row=idx, column=0, sticky="w",
                                                  padx=10, pady=4)
                entry = ttk.Entry(form, width=46)
                entry.insert(0, str(initial.get(column, "")))
                entry.grid(row=idx, column=1, sticky="ew", padx=10, pady=4)
                entries[column] = entry
            form.columnconfigure(1, weight=1)

            def _sync_scroll(_event=None) -> None:
                canvas.configure(scrollregion=canvas.bbox("all"))

            form.bind("<Configure>", _sync_scroll)

            actions = ttk.Frame(dialog)
            actions.grid(row=1, column=0, columnspan=2, sticky="e", padx=10, pady=10)

            def save_and_close() -> None:
                data = {column: entries[column].get() for column in fieldnames}
                on_save(data)
                dialog.destroy()

            ttk.Button(actions, text="Save", command=save_and_close).pack(side=tk.RIGHT, padx=(6, 0))
            ttk.Button(actions, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
            dialog.update_idletasks()
            dialog.geometry(f"{min(620, max(420, dialog.winfo_reqwidth()))}x"
                            f"{min(520, max(220, dialog.winfo_reqheight()))}")
            first = next(iter(entries.values()), None)
            if first:
                first.focus_set()

        def add_row() -> None:
            def _save(data: dict) -> None:
                rows.append(data)
                refresh_tree(str(len(rows) - 1))
                mark_dirty("Row added.")
            open_row_dialog("Add CSV Row", {}, _save)

        def edit_row() -> None:
            indexes = selected_indexes()
            if not indexes:
                messagebox.showwarning("No row selected", "Select a row to edit.")
                return
            index = indexes[0]
            def _save(data: dict) -> None:
                rows[index] = data
                refresh_tree(str(index))
                mark_dirty("Row edited.")
            open_row_dialog("Edit CSV Row", rows[index], _save)

        def edit_cell(event=None) -> None:
            if event is None:
                edit_row()
                return
            iid = tree.identify_row(event.y)
            column_id = tree.identify_column(event.x)
            if not iid or not column_id:
                return
            try:
                row_index = int(iid)
                column_index = int(column_id.replace("#", "")) - 1
            except ValueError:
                return
            if column_index < 0 or column_index >= len(fieldnames):
                return
            column = fieldnames[column_index]
            value = simpledialog.askstring(
                "Edit Cell",
                f"{column}:",
                initialvalue=str(rows[row_index].get(column, "")),
                parent=win,
            )
            if value is None:
                return
            rows[row_index][column] = value
            refresh_tree(str(row_index))
            mark_dirty("Cell edited.")

        def delete_rows() -> None:
            indexes = selected_indexes()
            if not indexes:
                messagebox.showwarning("No row selected", "Select one or more rows to delete.")
                return
            if not messagebox.askyesno("Delete rows",
                                       f"Delete {len(indexes)} selected row(s)?",
                                       parent=win):
                return
            for index in sorted(indexes, reverse=True):
                if 0 <= index < len(rows):
                    rows.pop(index)
            refresh_tree()
            mark_dirty("Row(s) deleted.")

        def add_column() -> None:
            name = simpledialog.askstring("Add Column", "New column name:", parent=win)
            if name is None:
                return
            name = name.strip()
            if not name:
                messagebox.showwarning("Blank column", "Column name cannot be blank.")
                return
            if name in fieldnames:
                messagebox.showwarning("Duplicate column", f"'{name}' already exists.")
                return
            fieldnames.append(name)
            for row in rows:
                row[name] = ""
            refresh_tree()
            mark_dirty("Column added.")

        def choose_column(title_text: str) -> str | None:
            if not fieldnames:
                messagebox.showwarning("No columns", "There are no columns to choose.")
                return None
            dialog = tk.Toplevel(win)
            dialog.title(title_text)
            dialog.transient(win)
            dialog.grab_set()
            ttk.Label(dialog, text="Column:").grid(row=0, column=0, padx=10, pady=10)
            choice = tk.StringVar(value=fieldnames[0])
            combo = ttk.Combobox(dialog, textvariable=choice, values=fieldnames,
                                 state="readonly", width=36)
            combo.grid(row=0, column=1, padx=10, pady=10)
            selected = {"value": None}

            def ok() -> None:
                selected["value"] = choice.get()
                dialog.destroy()

            actions = ttk.Frame(dialog)
            actions.grid(row=1, column=0, columnspan=2, sticky="e", padx=10, pady=(0, 10))
            ttk.Button(actions, text="OK", command=ok).pack(side=tk.RIGHT, padx=(6, 0))
            ttk.Button(actions, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
            combo.focus_set()
            win.wait_window(dialog)
            return selected["value"]

        def delete_column() -> None:
            column = choose_column("Delete Column")
            if not column:
                return
            if not messagebox.askyesno("Delete column",
                                       f"Delete column '{column}' from the CSV?",
                                       parent=win):
                return
            fieldnames.remove(column)
            if not fieldnames:
                fieldnames.extend(MARKS_BASE_FIELDS)
            for row in rows:
                row.pop(column, None)
            refresh_tree()
            mark_dirty("Column deleted.")

        def save_csv() -> None:
            nonlocal dirty
            try:
                _write_marks_csv_rows(fieldnames, rows)
                dirty = False
                update_status("Saved to disk.")
                messagebox.showinfo("Saved", f"Marks CSV saved:\n{path}", parent=win)
            except Exception as e:
                messagebox.showerror("Save failed", str(e), parent=win)

        def reload_csv() -> None:
            nonlocal fieldnames, rows, dirty
            if dirty and not messagebox.askyesno("Discard changes",
                                                 "Reload from disk and discard unsaved changes?",
                                                 parent=win):
                return
            try:
                fieldnames, rows = _load_marks_csv_rows()
                dirty = False
                refresh_tree()
                update_status("Reloaded from disk.")
            except Exception as e:
                messagebox.showerror("Reload failed", str(e), parent=win)

        def close_window() -> None:
            if dirty:
                answer = messagebox.askyesnocancel("Unsaved changes",
                                                   "Save changes before closing?",
                                                   parent=win)
                if answer is None:
                    return
                if answer:
                    save_csv()
                    if dirty:
                        return
            win.destroy()

        ttk.Button(buttons, text="Add Row", command=add_row).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(buttons, text="Edit Row", command=edit_row).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(buttons, text="Delete Row", command=delete_rows).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Button(buttons, text="Add Column", command=add_column).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(buttons, text="Delete Column", command=delete_column).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Button(buttons, text="Reload", command=reload_csv).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(buttons, text="Save CSV", command=save_csv).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(buttons, text="Close", command=close_window).pack(side=tk.RIGHT)

        tree.bind("<Double-1>", edit_cell)
        win.protocol("WM_DELETE_WINDOW", close_window)
        refresh_tree()
        win.mainloop()

    try:
        _run()
    except Exception as e:
        print(f"  Could not open marks CSV popup: {e}")


def _parse_mark_value(value) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    score_text = text.split("/", 1)[0].strip()
    try:
        return float(score_text)
    except ValueError:
        match = re.search(r"[-+]?\d+(?:\.\d+)?", score_text)
        return float(match.group(0)) if match else None


def _student_label(row: dict) -> str:
    sid = str(row.get("Student ID", "")).strip()
    name = str(row.get("Name", "")).strip()
    if sid and name:
        return f"{name} ({sid})"
    return name or sid or "Unknown"


def _load_marks_gradebook() -> tuple[list[dict], list[str]]:
    if not os.path.exists(MARKS_CSV_FILE):
        print("  No marks CSV found yet. Submit at least one test first.")
        return [], []

    try:
        with open(MARKS_CSV_FILE, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            fieldnames = list(reader.fieldnames or [])
    except Exception as e:
        print(f"  Could not read marks CSV: {e}")
        return [], []

    rows = _normalize_marks_rows(rows)
    fieldnames = _normalize_marks_fieldnames(fieldnames)
    test_columns = [c for c in fieldnames if c not in MARKS_BASE_FIELDS]
    if not rows or not test_columns:
        print("  Marks CSV does not have student/test marks to graph yet.")
        return [], []
    return rows, test_columns


def _ask_marks_chart_type() -> str | None:
    print("\n  Chart type")
    print("  1. Bar chart")
    print("  2. Histogram")
    choice = input("  Choice: ").strip()
    if choice == "1":
        return "bar"
    if choice == "2":
        return "hist"
    print("  Invalid chart type.")
    return None


def _choose_marks_test(test_columns: list[str]) -> str | None:
    print("\n  Available tests")
    for i, column in enumerate(test_columns, start=1):
        print(f"  {i}. {column}")
    raw = input("  Test number: ").strip()
    if not raw.isdigit():
        print("  Enter a test number.")
        return None
    idx = int(raw)
    if not (1 <= idx <= len(test_columns)):
        print("  Test number out of range.")
        return None
    return test_columns[idx - 1]


def _plot_marks_all_tests(rows: list[dict], test_columns: list[str],
                          chart_type: str) -> None:
    import matplotlib.pyplot as plt

    if chart_type == "bar":
        x_positions = list(range(len(test_columns)))
        student_count = max(1, len(rows))
        width = min(0.8 / student_count, 0.18)
        fig_width = max(9, len(test_columns) * 1.4)
        fig, ax = plt.subplots(figsize=(fig_width, 6))

        for student_index, row in enumerate(rows):
            scores = [_parse_mark_value(row.get(column)) or 0.0
                      for column in test_columns]
            offset = (student_index - (student_count - 1) / 2) * width
            xs = [x + offset for x in x_positions]
            ax.bar(xs, scores, width=width, label=_student_label(row))

        ax.set_title("Marks of each student with respect to each test")
        ax.set_xlabel("Tests")
        ax.set_ylabel("Marks")
        ax.set_xticks(x_positions)
        ax.set_xticklabels(test_columns, rotation=30, ha="right")
        if len(rows) <= 12:
            ax.legend()
        else:
            print("  Legend hidden because there are more than 12 students.")
        fig.tight_layout()
        plt.show()
        return

    values_by_test = []
    labels = []
    for column in test_columns:
        values = [_parse_mark_value(row.get(column)) for row in rows]
        values = [value for value in values if value is not None]
        if values:
            values_by_test.append(values)
            labels.append(column)

    if not values_by_test:
        print("  No numeric marks found to plot.")
        return

    fig, ax = plt.subplots(figsize=(9, 6))
    ax.hist(values_by_test, bins="auto", label=labels, alpha=0.75)
    ax.set_title("Marks distribution for all tests")
    ax.set_xlabel("Marks")
    ax.set_ylabel("Number of students")
    ax.legend()
    fig.tight_layout()
    plt.show()


def _plot_marks_one_test(rows: list[dict], test_column: str,
                         chart_type: str) -> None:
    import matplotlib.pyplot as plt

    entries = []
    for row in rows:
        score = _parse_mark_value(row.get(test_column))
        if score is not None:
            entries.append((_student_label(row), score))

    if not entries:
        print("  No numeric marks found for this test.")
        return

    labels = [label for label, _ in entries]
    scores = [score for _, score in entries]

    if chart_type == "bar":
        fig_width = max(9, len(labels) * 0.8)
        fig, ax = plt.subplots(figsize=(fig_width, 6))
        ax.bar(labels, scores)
        ax.set_title(f"All students with respect to {test_column}")
        ax.set_xlabel("Students")
        ax.set_ylabel("Marks")
        ax.tick_params(axis="x", rotation=30)
        for tick in ax.get_xticklabels():
            tick.set_ha("right")
    else:
        fig, ax = plt.subplots(figsize=(9, 6))
        ax.hist(scores, bins=min(10, max(1, len(scores))), edgecolor="black")
        ax.set_title(f"Marks distribution for {test_column}")
        ax.set_xlabel("Marks")
        ax.set_ylabel("Number of students")

    fig.tight_layout()
    plt.show()


def graph_marks_with_matplotlib() -> None:
    try:
        import matplotlib  # noqa: F401
    except ImportError:
        print("  Matplotlib is not installed. Install it with: pip install matplotlib")
        return

    rows, test_columns = _load_marks_gradebook()
    if not rows or not test_columns:
        return

    print("\n  MARKS GRAPHING")
    print("  1. Plot every student with respect to every test")
    print("  2. Plot all students with respect to one test")
    mode = input("  Choice: ").strip()
    if mode not in ("1", "2"):
        print("  Invalid graph option.")
        return

    chart_type = _ask_marks_chart_type()
    if not chart_type:
        return

    if mode == "1":
        _plot_marks_all_tests(rows, test_columns, chart_type)
    else:
        test_column = _choose_marks_test(test_columns)
        if test_column:
            _plot_marks_one_test(rows, test_column, chart_type)


def verify_admin_password() -> bool:
    for attempt in range(1, 4):
        pw = masked_password_input(f"  Admin password (attempt {attempt}/3): ").strip()
        if pw == _load_admin_password():
            print("  OK  Admin access granted.")
            return True
        print("  X  Wrong admin password.")
    print("  ERROR  Admin access denied.")
    return False


# ==================================================================
#  SOLUTION REVIEW
# ==================================================================

def show_solution(qs: list[dict], marking: dict, test_name: str,
                  score: float, total: int) -> None:
    correct_mark   = marking.get("correct",   4.0)
    incorrect_mark = marking.get("incorrect", -1.0)
    skipped_mark   = marking.get("skipped",   0.0)
    max_score      = round(total * correct_mark, 2)
    pct            = int(score / max_score * 100) if max_score else 0

    print(f"\n{THICK}")
    print(f"  SOLUTION REVIEW  -  {test_name}")
    print(f"  Final Score : {score:+.2f}  /  {max_score}  ({pct}%)")
    print(THICK)

    correct_count = incorrect_count = skipped_count = 0

    for i, q in enumerate(qs, start=1):
        ua     = q.get("user_answer")
        co     = q.get("correct_option")
        co_str = str(co) if co is not None else None

        if ua is None:
            result_label = "- SKIPPED"; mark_earned = skipped_mark;   skipped_count   += 1
        elif co_str and ua == co_str:
            result_label = "OK CORRECT"; mark_earned = correct_mark;   correct_count   += 1
        else:
            result_label = "X WRONG  "; mark_earned = incorrect_mark; incorrect_count += 1

        print(f"\n  Q{i}.  {result_label}   ({mark_earned:+.1f})")
        print(f"  {DIVIDER[:52]}")
        print(format_question(q["question_text"], current_ans=ua,
                               correct_ans=co_str, reveal=True))

    print(f"\n{THICK}")
    print(f"  SUMMARY")
    print(f"  {'Correct  :':14} {correct_count:>4}   Ã— {correct_mark:+.1f} ="
          f"  {round(correct_count   * correct_mark,   2):>+8.2f}")
    print(f"  {'Wrong    :':14} {incorrect_count:>4}   Ã— {incorrect_mark:+.1f} ="
          f"  {round(incorrect_count * incorrect_mark, 2):>+8.2f}")
    print(f"  {'Skipped  :':14} {skipped_count:>4}   Ã— {skipped_mark:+.1f} ="
          f"  {round(skipped_count   * skipped_mark,   2):>+8.2f}")
    print(f"  {'-'*42}")
    print(f"  {'Total    :':14} {total:>4}        = {score:>+8.2f}  /  {max_score}")
    print(THICK)


# ==================================================================
#  SESSION MANAGER
# ==================================================================

class SessionManager:
    def __init__(self):
        os.makedirs(SESSION_DIR, exist_ok=True)

    def _path(self, filename):
        return os.path.join(SESSION_DIR, filename)

    def _write(self, session):
        with open(self._path(session["filename"]), "w", encoding="utf-8") as f:
            json.dump(session, f, indent=2, ensure_ascii=False, default=_json_default)

    def save(self, session):
        session["last_saved"] = int(time.time())
        self._write(session)

    def load(self, filename):
        with open(self._path(filename), "r", encoding="utf-8") as f:
            return json.load(f)

    def delete(self, filename):
        p = self._path(filename)
        if os.path.exists(p):
            os.remove(p)

    def new_session(self, test_id, test_name: str, test_id_str: str,
                    image_folder: str, questions: list[dict], marking: dict,
                    student_id: str = "", student_name: str = "") -> dict:
        ts       = int(time.time())
        filename = f"session_{test_id}_{ts}.json"
        marking  = _normalize_marking(marking)
        session  = {
            "filename":      filename,
            "test_id":       test_id,
            "test_name":     test_name,
            "test_id_str":   test_id_str,
            "image_folder":  image_folder,
            "student_id":    student_id,
            "student_name":  student_name,
            "started_at":    ts,
            "last_saved":    ts,
            "current_index": 0,
            "submitted":     False,
            "marking":       marking,
            "questions": [
                {
                    "question_id":    q["question_id"],
                    "question_text":  q["question_text"],
                    "page_number":    q.get("page_number", 0),
                    "correct_option": q.get("correct_option"),
                    "user_answer":    None,
                }
                for q in questions
            ],
        }
        self._write(session)
        return session

    def find_for_test(self, test_id) -> list[dict]:
        results = []
        for fname in os.listdir(SESSION_DIR):
            if f"session_{test_id}_" not in fname or not fname.endswith(".json"):
                continue
            try:
                data     = self.load(fname)
                if data.get("submitted"):
                    continue
                answered = sum(1 for q in data["questions"] if q["user_answer"] is not None)
                results.append({
                    "filename":   fname,
                    "test_name":  data.get("test_name", "?"),
                    "answered":   answered,
                    "total":      len(data["questions"]),
                    "last_saved": data.get("last_saved"),
                })
            except Exception:
                pass
        return results

    def list_all_incomplete(self) -> list[dict]:
        results = []
        try:
            files = [f for f in os.listdir(SESSION_DIR)
                     if f.startswith("session_") and f.endswith(".json")]
        except Exception:
            return []
        for fname in files:
            try:
                data = self.load(fname)
                if data.get("submitted"):
                    continue
                answered = sum(1 for q in data["questions"] if q["user_answer"] is not None)
                results.append({
                    "filename":   fname,
                    "test_id":    data["test_id"],
                    "test_name":  data.get("test_name", "?"),
                    "answered":   answered,
                    "total":      len(data["questions"]),
                    "last_saved": data.get("last_saved"),
                })
            except Exception:
                pass
        return sorted(results, key=lambda x: x["last_saved"], reverse=True)


# ==================================================================
#  NAVIGABLE TEST RUNNER
# ==================================================================

def run_navigable_test(session: dict, sm: SessionManager) -> tuple[float, int]:
    qs          = session["questions"]
    total       = len(qs)
    idx         = session.get("current_index", 0)
    test_id_str = session.get("test_id_str", "")
    image_folder = session.get("image_folder", "")
    marking     = session.get("marking", {"correct": 4.0, "incorrect": -1.0, "skipped": 0.0})

    print(f"\n{THICK}")
    print(f"  TEST : {session['test_name']}   ({total} questions)")
    print(THICK)
    print("  Controls:")
    print("    [1] [2] [3] [4]  - Answer  (saves instantly & moves forward)")
    print("    [n] or Enter     - Next question")
    print("    [b]              - Back one question")
    print("    [g N]            - Jump to question N  (e.g.  g 15)")
    print("    [v]              - View page image for this question")
    print("    [r]              - Review answered / skipped overview")
    print("    [c]              - Clear current answer")
    print("    [x]              - Submit test")
    print(THICK)

    while True:
        q           = qs[idx]
        current_ans = q["user_answer"]
        img_path    = get_page_image_path(test_id_str, q.get("page_number", -1), image_folder)
        img_hint    = "  [v] view image" if img_path else ""
        status      = f"[Answered: ({current_ans})]" if current_ans else "[Not answered]"

        print(f"\n{DIVIDER}")
        print(f"  Question {idx + 1} of {total}     {status}{img_hint}")
        print(DIVIDER)
        print(format_question(q["question_text"], current_ans))
        print()

        raw = input("  > ").strip().lower()

        if raw in ("1", "2", "3", "4"):
            q["user_answer"]         = raw
            session["current_index"] = idx
            sm.save(session)
            print(f"  OK  Option ({raw}) saved.")
            idx = min(idx + 1, total - 1)

        elif raw in ("n", ""):
            idx = min(idx + 1, total - 1)

        elif raw == "b":
            idx = max(idx - 1, 0)

        elif raw.startswith("g "):
            try:
                dest = int(raw.split()[1]) - 1
                if 0 <= dest < total:
                    idx = dest
                else:
                    print(f"  WARNING  Enter a number between 1 and {total}.")
            except (ValueError, IndexError):
                print("  WARNING  Usage:  g 15")

        elif raw == "v":
            page_num   = q.get("page_number", -1)
            image_path = get_page_image_path(test_id_str, page_num, image_folder)
            if image_path:
                print(f"  Opening page {page_num + 1} image...  (close window to continue)")
                show_image_popup(
                    image_path,
                    title=f"Q{idx + 1} - Page {page_num + 1} | {session['test_name']}"
                )
            else:
                print("  WARNING  No image saved for this question's page.")
                base = image_folder or os.path.join(IMAGES_ROOT, test_id_str)
                print(f"      Expected e.g. {base}/page_{page_num:04d}.png or page_{page_num:03d}.jpg")

        elif raw == "r":
            _show_overview(session)
            _print_progress(session)

        elif raw == "c":
            if current_ans:
                q["user_answer"]         = None
                session["current_index"] = idx
                sm.save(session)
                print("  OK  Answer cleared.")
            else:
                print("  (No answer to clear.)")

        elif raw == "x":
            unanswered = sum(1 for q in qs if q["user_answer"] is None)
            if unanswered:
                print(f"\n  WARNING  {unanswered} question(s) still unanswered.")
                if input("  Submit anyway? (y/n): ").strip().lower() != "y":
                    continue
            print("\n  OK  Submitting...")
            break

        else:
            print("  Commands: 1-4 Â· n Â· b Â· g N Â· v Â· r Â· c Â· x")

    # -- Score calculation -----------------------------------------
    score = 0.0
    for q in qs:
        ua = q["user_answer"]
        co = q.get("correct_option")
        if ua is None:
            score += marking["skipped"]
        elif co is not None and ua == str(co):
            score += marking["correct"]
        else:
            score += marking["incorrect"]
    score = round(score, 2)

    session["submitted"]   = True
    session["final_score"] = score
    sm.save(session)

    print("\n  Show full solution review? (y/n): ", end="", flush=True)
    if input().strip().lower() != "n":
        show_solution(qs, marking, session.get("test_name", ""), score, total)

    return score, total


# ==================================================================
#  ADMIN PANEL
# ==================================================================

def _do_import(db: "MCQBackend") -> None:
    result = run_flexible_import(db.get_all_test_id_strings())
    if not result:
        return

    print(f"\n  Import preview:\n{result.summary()}")
    if input("\n  Proceed? (y/n): ").strip().lower() != "y":
        print("  Import cancelled.")
        return

    print("\n  Saving to database...")
    test_id = db.create_new_test(
        result.test_name,
        result.test_id_str,
        result.password_hash,
        result.image_folder,
    )
    if not test_id:
        print("  ERROR  Failed to create test row.")
        return

    inserted_q = db.bulk_insert_questions(test_id, result.questions)
    if inserted_q == 0:
        print("  ERROR  No questions inserted.")
        return

    if result.answers:
        db.bulk_insert_answers(test_id, result.answers)
    else:
        print("  WARNING  No answers provided - test will be scoreless.")

    db.save_marking_scheme(test_id, result.marking)
    randomize_raw = input("  Randomize question order for students? (y/n, default y): ").strip().lower()
    set_test_randomization(test_id, randomize_raw != "n")

    print(f"\n  {'='*42}")
    print(f"  OK  Import complete!")
    print(f"     Name        : {result.test_name}")
    print(f"     Custom ID   : {result.test_id_str}")
    print(f"     Numeric ID  : {test_id}  <- use to start test")
    print(f"     Questions   : {inserted_q}")
    print(f"     Answers     : {len(result.answers)}")
    print(f"     Order       : {'Randomized' if get_test_randomization(test_id) else 'Sequential'}")
    if result.image_folder:
        print(f"     Images      : {result.image_folder}/")
    if result.extra:
        print(f"     Extra data  : {list(result.extra.keys())}")
    print(f"  {'='*42}")


def admin_panel(db: "MCQBackend", sm: SessionManager) -> None:
    while True:
        tests = db.list_all_tests()
        print(f"\n{DIVIDER}")
        print("  ADMIN PANEL")
        print(DIVIDER)
        print("  A. Import Test  (PDF / JSON / CSV / ...)")
        print("  B. List All Tests")
        print("  C. Score History")
        print("  D. Delete a Test")
        print("  E. Set Test Randomization")
        print("  F. Marks CSV Info / View")
        print("  G. Graph Marks")
        print("  H. Student Accounts CSV")
        print("  I. Change Admin Password")
        print("  X. Back to main menu")
        print(DIVIDER)
        choice = input("  Choice: ").strip().upper()

        if choice == "A":
            _do_import(db)

        elif choice == "B":
            if not tests:
                print("  No tests in database.")
                continue
            _print_tests_table(_filter_tests(tests))

        elif choice == "C":
            if not tests:
                print("  No tests in database."); continue
            _print_tests_table(_filter_tests(tests))
            t_id = input("\n  Numeric Test ID: ").strip()
            _show_score_history_for_test(db, t_id)

        elif choice == "D":
            if not tests:
                print("  No tests in database."); continue
            _print_tests_table(_filter_tests(tests))
            t_id = input("  Numeric Test ID to delete: ").strip()
            if not t_id.isdigit():
                print("  WARNING  Enter a numeric Test ID.")
                continue
            name = db.get_test_name(int(t_id)) if t_id.isdigit() else "?"
            print(f"  Delete '{name}' (ID {t_id})? This cannot be undone.")
            if input("  Type DELETE to confirm: ").strip() == "DELETE":
                try:
                    db.delete_test(int(t_id))
                    print("  OK  Test deleted.")
                except Exception as e:
                    print(f"  ERROR  {e}")
            else:
                print("  Delete cancelled.")

        elif choice == "E":
            _show_randomization_status(db, tests)

        elif choice == "F":
            _show_marks_csv_info()

        elif choice == "G":
            graph_marks_with_matplotlib()

        elif choice == "H":
            admin_student_accounts_panel()

        elif choice == "I":
            change_admin_password()

        elif choice == "X":
            break


# ==================================================================
#  STUDENT PANEL
# ==================================================================

def student_panel(db: "MCQBackend", sm: SessionManager) -> None:

    while True:
        incomplete = sm.list_all_incomplete()
        print(f"\n{DIVIDER}")
        print("  STUDENT PANEL")
        print(DIVIDER)
        print("  1. Take a new test")
        print(f"  2. Resume interrupted session  ({len(incomplete)} available)")
        print("  3. View / edit saved session")
        print("  4. Score history")
        print("  5. Change my password")
        print("  X. Back to main menu")
        print(DIVIDER)
        choice = input("  Choice: ").strip()

        # -- 1: NEW TEST -------------------------------------------
        if choice == "1":
            tests = db.list_all_tests()
            if not tests:
                print("  No tests available. Ask admin to import one.")
                continue

            _print_tests_table(_filter_tests(tests))

            t_id = input("\n  Enter numeric Test ID: ").strip()
            if not t_id.isdigit():
                continue

            existing = sm.find_for_test(t_id)
            if existing:
                print(f"\n  WARNING  {len(existing)} incomplete session(s) already exist for this test.")
                if input("  Start fresh anyway? (y/n): ").strip().lower() != "y":
                    continue

            randomize = get_test_randomization(t_id, default=True)
            questions = (db.get_randomized_test(t_id) if randomize
                         else db.get_sequential_test(t_id))
            print(f"  Question order: {'randomized' if randomize else 'sequential'}")

            if not questions:
                print("  No questions found for this test.")
                continue

            test_name    = db.get_test_name(int(t_id))
            test_id_str  = db.get_test_id_str(int(t_id))
            image_folder = db.get_image_folder(int(t_id))
            marking      = db.get_marking_scheme(int(t_id))

            stored_hash = db.get_password_hash(int(t_id))
            if stored_hash:
                print(f"\n  ðŸ”’  This test is password-protected.")
                if not verify_test_password(stored_hash):
                    continue

            login = student_login()
            if not login:
                continue
            student_id, student_name = login
            session      = sm.new_session(t_id, test_name, test_id_str,
                                          image_folder, questions, marking,
                                          student_id, student_name)
            score, total = run_navigable_test(session, sm)

            max_score = round(total * marking["correct"], 2)
            print(f"\n{THICK}")
            print(f"  FINAL SCORE : {score:+.2f}  (max {max_score})")
            print(THICK)
            db.save_user_score(t_id, score, total)
            print("  Score saved to database.")
            save_mark_to_gradebook(student_id, student_name, t_id, test_name, score, total, marking)

        # -- 2: RESUME ---------------------------------------------
        elif choice == "2":
            if not incomplete:
                print("  No incomplete sessions found.")
                continue

            print("\n  Incomplete Sessions:")
            for i, s in enumerate(incomplete, start=1):
                print(f"    {i}. [{s['test_name']}]  "
                      f"{s['answered']}/{s['total']} answered  |  "
                      f"last saved {_fmt_time(s['last_saved'])}")

            try:
                pick = int(input("\n  Enter number to resume: ").strip()) - 1
                assert 0 <= pick < len(incomplete)
            except (ValueError, AssertionError):
                print("  Invalid selection."); continue

            session      = sm.load(incomplete[pick]["filename"])
            login = student_login()
            if not login:
                continue
            login_sid, login_name = login
            if session.get("student_id") and str(session.get("student_id")) != str(login_sid):
                print("  X  This saved session belongs to another student.")
                continue
            if not session.get("student_id") or not session.get("student_name"):
                session["student_id"] = login_sid
                session["student_name"] = login_name
                sm.save(session)
            score, total = run_navigable_test(session, sm)

            marking   = session.get("marking", {"correct": 4.0})
            max_score = round(total * marking["correct"], 2)
            print(f"\n{THICK}")
            print(f"  FINAL SCORE : {score:+.2f}  (max {max_score})")
            print(THICK)
            db.save_user_score(session["test_id"], score, total)
            print("  Score saved to database.")
            save_mark_to_gradebook(
                session.get("student_id", ""),
                session.get("student_name", ""),
                session["test_id"],
                session.get("test_name", ""),
                score,
                total,
                marking,
            )

        # -- 3: VIEW / EDIT SESSION --------------------------------
        elif choice == "3":
            all_sessions = sm.list_all_incomplete()
            if not all_sessions:
                print("  No saved sessions.")
                continue

            print("\n  Saved Sessions:")
            for i, s in enumerate(all_sessions, start=1):
                print(f"    {i}. [{s['test_name']}]  "
                      f"{s['answered']}/{s['total']} answered  |  "
                      f"last saved {_fmt_time(s['last_saved'])}")

            try:
                pick = int(input("\n  Enter number to inspect: ").strip()) - 1
                assert 0 <= pick < len(all_sessions)
            except (ValueError, AssertionError):
                print("  Invalid selection."); continue

            session = sm.load(all_sessions[pick]["filename"])
            _show_overview(session)
            _print_progress(session)

            print("\n  Options:  [e] edit answer  |  [d] delete session  |  [Enter] back")
            action = input("  > ").strip().lower()

            if action == "e":
                try:
                    q_num = int(input("  Question number to edit: ").strip()) - 1
                    assert 0 <= q_num < len(session["questions"])
                    q = session["questions"][q_num]
                    print(f"\n{format_question(q['question_text'], q['user_answer'])}")
                    print(f"\n  Current answer: {q['user_answer'] or 'None'}")
                    new_ans = input("  New answer (1-4, or Enter to clear): ").strip()
                    q["user_answer"] = new_ans if new_ans in ("1", "2", "3", "4") else None
                    sm.save(session)
                    print("  OK  Updated and saved.")
                except (ValueError, AssertionError):
                    print("  Invalid question number.")

            elif action == "d":
                if input(f"  Delete session for '{session['test_name']}'? (y/n): "
                         ).strip().lower() == "y":
                    sm.delete(session["filename"])
                    print("  OK  Session deleted.")

        # -- 4: SCORE HISTORY --------------------------------------
        elif choice == "4":
            tests = db.list_all_tests()
            if not tests:
                print("  No tests in database."); continue

            _print_tests_table(_filter_tests(tests))

            t_id = input("\n  Enter numeric Test ID: ").strip()
            _show_score_history_for_test(db, t_id)

        elif choice == "5":
            change_student_password()

        elif choice.upper() == "X":
            break


# ==================================================================
#  MAIN ENTRY
# ==================================================================

def main():
    print(f"\n{THICK}")
    print("   PDF MCQ SYSTEM  v14.0 Extended")
    print("   backend.py Â· runner_v14_extended.py")

    # Show available PDF engines
    engines = []
    if _FITZ_AVAILABLE:    engines.append("PyMuPDF OK")
    if _PLUMBER_AVAILABLE: engines.append("pdfplumber OK")
    if not engines:
        engines.append("WARNING no PDF engine - install pymupdf or pdfplumber")
    print(f"   PDF engines  : {' | '.join(engines)}")
    print(f"   Pillow       : {'available OK' if _PIL_AVAILABLE else 'missing - pip install pillow'}")
    print(f"   OCR          : {'pytesseract available OK' if _TESSERACT_AVAILABLE else 'optional missing - pip install pytesseract'}")
    print("   MySQL driver : checked by backend.py (install mysql-connector-python if needed)")
    print(THICK)

    _build_default_handlers()

    print("\n--- MySQL Connection Setup ---")
    db = None
    while db is None:
        pwd = masked_password_input("  Enter MySQL root password: ")
        db = MCQBackend(password=pwd)

        print("\n  Checking database connection...")
        if db.test_connection():
            break

        db = None
        retry = input("  Try MySQL password again? (y/n): ").strip().lower()
        if retry != "y":
            print("\n  Cannot start until MySQL connects. Start MySQL/XAMPP, check the password, then run again.")
            return


    sm = SessionManager()

    while True:
        incomplete = sm.list_all_incomplete()
        if incomplete:
            print(f"\n  NOTICE  {len(incomplete)} interrupted session(s) - log in as Student -> Resume.")

        print(f"\n{DIVIDER}")
        print("  1. Admin   (import tests, manage DB)")
        print("  2. Student (take / resume tests, view scores)")
        print("  3. Exit")
        print(DIVIDER)

        role = input("  Role: ").strip()

        if role == "1":
            if verify_admin_password():
                admin_panel(db, sm)
        elif role == "2":
            student_panel(db, sm)
        elif role == "3":
            print("\n  Goodbye!\n")
            break
        else:
            print("  Please enter 1, 2, or 3.")


# ==================================================================
if __name__ == "__main__":
    main()

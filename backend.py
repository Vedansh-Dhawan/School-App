"""
backend.py - PDF MCQ System v10 Extended
──────────────────────────────────────────────────────────────────
Fixed and extended to match runner.py v6 expectations:
  • __init__ prompts for password if none is passed
  • test_connection() prints ✔ OK or ✘ FAILED with a reason
  • list_all_tests()        → 4-tuple  (id, name, id_str, created_at)
  • bulk_insert_questions() → returns int (count inserted)
  • bulk_insert_answers()   → accepts list[dict] OR dict[int,str]
  • get_sequential_test()   → includes question_id field
  • get_randomized_test()   → new method
  • get_password_hash()     → new method
  • get_score_history()     → new method
  • delete_test()           → new method (cascades via FK or manual)
  • import_test_bundle()    → legacy base.py compatibility
  • resolve_test_id()       → accepts numeric ID or custom test_id_str
"""

from __future__ import annotations
import os
import random
import getpass
from typing import Any, List, Dict, Optional

BACKEND_VERSION = "v14-extended-schema-compatible"

if os.getenv("MCQ_BACKEND_DEBUG"):
    print(f"  [backend.py {BACKEND_VERSION} loaded]")

try:
    import mysql.connector as mysql
    from mysql.connector import Error
except ImportError:
    mysql = None
    class Error(Exception): pass


def _digits_or_default(value: Any, default: int) -> int:
    if isinstance(value, int):
        return value
    if value is None:
        return default
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else default


def _norm_option(value: Any) -> str:
    text = str(value).strip()
    return {
        "A": "1", "B": "2", "C": "3", "D": "4",
        "a": "1", "b": "2", "c": "3", "d": "4",
    }.get(text, text)


def _normalise_marking(marking: Optional[dict]) -> dict:
    marking = marking or {}
    return {
        "correct": float(marking.get("correct", 4.0)),
        "incorrect": float(marking.get("incorrect", -1.0)),
        "skipped": float(marking.get("skipped", 0.0)),
    }


class MCQBackend:
    def __init__(self, host: str = "localhost", user: str = "root",
                 password: str | None = None, database: str = "mcq_db"):
        """
        Password priority:
          1. Passed in directly as `password=` kwarg  (runner.py does this)
          2. If None, prompt securely via getpass right now
        """
        if password is None:
            password = getpass.getpass("  Enter MySQL password: ")

        self.config = {
            "host":     host,
            "user":     user,
            "password": password,
            "database": database,
            "connection_timeout": 5,
        }

    # ── CONNECTION ───────────────────────────────────────────────

    def get_connection(self):
        if mysql is None:
            print("  [DB ERROR] mysql-connector-python is not installed.")
            print("             Run:  pip install mysql-connector-python")
            return None
        try:
            return mysql.connect(**self.config)
        except Error as e:
            print(f"  [DB ERROR] {e}")
            return None

    def test_connection(self) -> bool:
        """
        Try to open a connection and immediately close it.
        Prints a clear  ✔ OK  or  ✘ FAILED <reason>  line.
        Returns True on success, False otherwise.
        """
        if mysql is None:
            print("  ✘  mysql-connector-python not installed.")
            print("     Run:  pip install mysql-connector-python")
            return False
        try:
            conn = mysql.connect(**self.config)
            conn.close()
            print("  ✔  Connected to MySQL successfully.")
            return True
        except Error as e:
            code = getattr(e, "errno", None)
            if code == 1045:
                print("  ✘  Connection FAILED — wrong username or password.")
            elif code == 1049:
                print(f"  ✘  Connection FAILED — database '{self.config['database']}' does not exist.")
                print("     Run schema.sql first:  mysql -u root -p < schema.sql")
            elif code == 2003:
                print(f"  ✘  Connection FAILED — cannot reach MySQL at {self.config['host']}.")
                print("     Is MySQL / XAMPP running?")
            else:
                print(f"  ✘  Connection FAILED — {e}")
            return False

    # ── TEST MANAGEMENT ──────────────────────────────────────────

    def _table_columns(self, cursor, table: str) -> set[str]:
        try:
            cursor.execute(f"SHOW COLUMNS FROM {table}")
            rows = cursor.fetchall()
            return {
                str(row.get("Field", "")) if isinstance(row, dict) else str(row[0])
                for row in rows
            } - {""}
        except Error:
            return set()

    def _ensure_test_metadata_columns(self, cursor) -> set[str]:
        columns = self._table_columns(cursor, "tests")
        additions = {
            "test_id_str": "ALTER TABLE tests ADD COLUMN test_id_str VARCHAR(255) NULL",
            "password_hash": "ALTER TABLE tests ADD COLUMN password_hash VARCHAR(255) NULL",
            "image_folder": "ALTER TABLE tests ADD COLUMN image_folder VARCHAR(500) NULL",
        }
        for name, ddl in additions.items():
            if name in columns:
                continue
            try:
                cursor.execute(ddl)
                columns.add(name)
            except Error:
                pass
        return columns

    def _ensure_question_metadata_columns(self, cursor) -> set[str]:
        columns = self._table_columns(cursor, "questions")
        additions = {
            "page_number": "ALTER TABLE questions ADD COLUMN page_number INT NULL",
            "original_q_number": "ALTER TABLE questions ADD COLUMN original_q_number INT NULL",
            "question_type": "ALTER TABLE questions ADD COLUMN question_type VARCHAR(20) NOT NULL DEFAULT 'mcq'",
            "numeric_tolerance": "ALTER TABLE questions ADD COLUMN numeric_tolerance DECIMAL(12,6) NOT NULL DEFAULT 0",
        }
        for name, ddl in additions.items():
            if name in columns:
                continue
            try:
                cursor.execute(ddl)
                columns.add(name)
            except Error:
                pass
        try:
            cursor.execute("ALTER TABLE correct_answers MODIFY COLUMN correct_option VARCHAR(64) NOT NULL")
        except Error:
            pass
        return columns

    def create_new_test(self, name: str, id_str: str,
                        pw_hash: str = None, img_f: str = "",
                        password_hash: str = None,
                        image_folder: str = None) -> int:
        """Insert a new test row. Returns the new numeric test_id, or 0 on failure."""
        if password_hash is not None:
            pw_hash = password_hash
        if image_folder is not None:
            img_f = image_folder

        conn = self.get_connection()
        if not conn:
            return 0
        cursor = conn.cursor()
        try:
            columns = self._ensure_test_metadata_columns(cursor)
            insert_cols = ["test_name"]
            values = [name]
            for col, value in {
                "test_id_str": id_str,
                "password_hash": pw_hash,
                "image_folder": img_f,
            }.items():
                if col in columns:
                    insert_cols.append(col)
                    values.append(value)
            placeholders = ", ".join(["%s"] * len(insert_cols))
            cursor.execute(
                f"INSERT INTO tests ({', '.join(insert_cols)}) VALUES ({placeholders})",
                tuple(values),
            )
            conn.commit()
            return cursor.lastrowid
        except Error as e:
            print(f"  [DB ERROR] create_new_test: {e}")
            return 0
        finally:
            cursor.close()
            conn.close()

    def delete_test(self, test_id: int) -> bool:
        """
        Delete a test and all related rows.
        Deletes child rows first so it works even without CASCADE FKs.
        """
        conn = self.get_connection()
        if not conn:
            return False
        cursor = conn.cursor()
        try:
            for table in ("user_results", "marking_schemes",
                          "correct_answers", "questions"):
                cursor.execute(f"DELETE FROM {table} WHERE test_id = %s", (test_id,))
            cursor.execute("DELETE FROM tests WHERE test_id = %s", (test_id,))
            conn.commit()
            return True
        except Error as e:
            print(f"  [DB ERROR] delete_test: {e}")
            conn.rollback()
            return False
        finally:
            cursor.close()
            conn.close()

    def list_all_tests(self, search: str = "") -> list[tuple]:
        """Returns list of (test_id, test_name, test_id_str, created_at)."""
        conn = self.get_connection()
        if not conn:
            return []
        cursor = conn.cursor()
        try:
            cursor.execute("SHOW COLUMNS FROM tests")
            columns = {row[0] for row in cursor.fetchall()}
            id_str_expr = "test_id_str" if "test_id_str" in columns else "CAST(test_id AS CHAR)"
            created_expr = "created_at" if "created_at" in columns else "NULL"
            order_expr = "created_at DESC" if "created_at" in columns else "test_id DESC"
            if search:
                like = f"%{search}%"
                search_parts = ["CAST(test_id AS CHAR) LIKE %s", "test_name LIKE %s"]
                params = [like, like]
                if "test_id_str" in columns:
                    search_parts.append("test_id_str LIKE %s")
                    params.append(like)
                cursor.execute(
                    f"SELECT test_id, test_name, {id_str_expr}, {created_expr} "
                    "FROM tests "
                    f"WHERE {' OR '.join(search_parts)} "
                    f"ORDER BY {order_expr}",
                    tuple(params),
                )
            else:
                cursor.execute(
                    f"SELECT test_id, test_name, {id_str_expr}, {created_expr} "
                    f"FROM tests ORDER BY {order_expr}"
                )
            return cursor.fetchall()
        except Error as e:
            print(f"  [DB ERROR] list_all_tests: {e}")
            return []
        finally:
            cursor.close()
            conn.close()

    def get_all_test_id_strings(self) -> list[str]:
        conn = self.get_connection()
        if not conn:
            return []
        cursor = conn.cursor()
        try:
            columns = self._table_columns(cursor, "tests")
            if "test_id_str" in columns:
                cursor.execute("SELECT test_id_str FROM tests")
            else:
                cursor.execute("SELECT CAST(test_id AS CHAR) FROM tests")
            return [r[0] for r in cursor.fetchall() if r[0]]
        except Error as e:
            print(f"  [DB ERROR] get_all_test_id_strings: {e}")
            return []
        finally:
            cursor.close()
            conn.close()

    def resolve_test_id(self, identifier) -> int | None:
        """Resolve a numeric test_id or custom test_id_str into a numeric test_id."""
        if identifier is None:
            return None
        raw = str(identifier).strip()
        if raw.isdigit():
            return int(raw)
        conn = self.get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        try:
            columns = self._table_columns(cursor, "tests")
            if "test_id_str" not in columns:
                return None
            cursor.execute(
                "SELECT test_id FROM tests WHERE test_id_str = %s",
                (raw,),
            )
            row = cursor.fetchone()
            return int(row[0]) if row else None
        except Error as e:
            print(f"  [DB ERROR] resolve_test_id: {e}")
            return None
        finally:
            cursor.close()
            conn.close()

    # ── QUESTION / ANSWER INSERTION ──────────────────────────────

    def bulk_insert_questions(self, test_id: int,
                              questions: list[dict]) -> int:
        """
        Insert questions. Returns count inserted.

        Accepts these key aliases:
            question_text | text
            page_number   | page
            original_q_number | q_num | question_id
        """
        if not questions:
            return 0
        conn = self.get_connection()
        if not conn:
            return 0
        cursor = conn.cursor()

        rows = []
        for i, q in enumerate(questions, start=1):
            if not isinstance(q, dict):
                continue
            text  = q.get("question_text") or q.get("text", "")
            if not str(text).strip():
                continue
            page = q.get("page_number")
            if page is None:
                page = q.get("page", 0)
            q_num = _digits_or_default(
                q.get("original_q_number") or q.get("q_num")
                or q.get("question_id"), i
            )
            q_type = str(q.get("question_type") or q.get("type") or "mcq").strip().lower()
            try:
                tolerance = float(q.get("numeric_tolerance") or q.get("tolerance") or 0)
            except (TypeError, ValueError):
                tolerance = 0.0
            rows.append((test_id, text, int(page), int(q_num), q_type, tolerance))

        if not rows:
            print("  ⚠  bulk_insert_questions: no valid rows to insert.")
            return 0

        try:
            columns = self._ensure_question_metadata_columns(cursor)
            insert_cols = ["test_id", "question_text"]
            if "page_number" in columns:
                insert_cols.append("page_number")
            if "original_q_number" in columns:
                insert_cols.append("original_q_number")
            if "question_type" in columns:
                insert_cols.append("question_type")
            if "numeric_tolerance" in columns:
                insert_cols.append("numeric_tolerance")
            values = []
            for test_id_value, text, page, q_num, q_type, tolerance in rows:
                item = [test_id_value, text]
                if "page_number" in columns:
                    item.append(page)
                if "original_q_number" in columns:
                    item.append(q_num)
                if "question_type" in columns:
                    item.append(q_type)
                if "numeric_tolerance" in columns:
                    item.append(tolerance)
                values.append(tuple(item))
            placeholders = ", ".join(["%s"] * len(insert_cols))
            cursor.executemany(
                f"INSERT INTO questions ({', '.join(insert_cols)}) VALUES ({placeholders})",
                values,
            )
            conn.commit()
            return cursor.rowcount
        except Error as e:
            print(f"  [DB ERROR] bulk_insert_questions: {e}")
            return 0
        finally:
            cursor.close()
            conn.close()

    def bulk_insert_answers(self, test_id: int, answers) -> None:
        """
        Flexible answer insertion. `answers` may be:
          • list[dict]  — keys: question_id / q_num / question_number + correct_option
          • dict        — {question_number: correct_option, …}
        """
        if not answers:
            return
        conn = self.get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        rows: list[tuple] = []

        if isinstance(answers, dict):
            for q_num, opt in answers.items():
                rows.append((test_id, _digits_or_default(q_num, 0), _norm_option(opt)))
        elif isinstance(answers, list):
            for i, item in enumerate(answers, start=1):
                if not isinstance(item, dict):
                    continue
                q_num = (item.get("question_number") or item.get("q_num")
                         or item.get("question_id"))
                opt   = item.get("correct_option")
                if q_num is None or opt is None:
                    continue
                q_num = _digits_or_default(q_num, i)
                if q_num is not None:
                    rows.append((test_id, int(q_num), _norm_option(opt)))

        rows = [row for row in rows if row[1] > 0 and row[2]]

        if not rows:
            print("  ⚠  bulk_insert_answers: no valid rows to insert.")
            return

        try:
            cursor.execute("ALTER TABLE correct_answers MODIFY COLUMN correct_option VARCHAR(64) NOT NULL")
            cursor.executemany(
                "INSERT INTO correct_answers "
                "(test_id, question_number, correct_option) "
                "VALUES (%s, %s, %s) "
                "ON DUPLICATE KEY UPDATE correct_option = VALUES(correct_option)",
                rows,
            )
            conn.commit()
        except Error as e:
            print(f"  [DB ERROR] bulk_insert_answers: {e}")
        finally:
            cursor.close()
            conn.close()

    def save_marking_scheme(self, test_id: int, marking: dict) -> None:
        conn = self.get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        try:
            marking = _normalise_marking(marking)
            c = marking["correct"]
            i = marking["incorrect"]
            s = marking["skipped"]
            cursor.execute(
                "INSERT INTO marking_schemes "
                "(test_id, correct_mark, incorrect_mark, skipped_mark) "
                "VALUES (%s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE "
                "correct_mark=%s, incorrect_mark=%s, skipped_mark=%s",
                (test_id, c, i, s, c, i, s),
            )
            conn.commit()
        except Error as e:
            print(f"  [DB ERROR] save_marking_scheme: {e}")
        finally:
            cursor.close()
            conn.close()

    def import_test_bundle(self, test_name: str, test_id_str: str,
                           password_hash: str = None, image_folder: str = "",
                           question_pdf_path: str = "", answer_pdf_path: str = "",
                           questions_list: list[dict] = None,
                           answers_dict=None, marking: dict = None) -> int | None:
        """
        Save a full imported test in one transaction.

        The PDF path arguments are accepted for legacy base.py compatibility.
        The current schema has no metadata table for them, so they are not stored.
        """
        questions_list = questions_list or []
        marking = _normalise_marking(marking)

        question_rows = []
        for i, q in enumerate(questions_list, start=1):
            if not isinstance(q, dict):
                continue
            text = q.get("question_text") or q.get("text", "")
            if not str(text).strip():
                continue
            page = q.get("page_number")
            if page is None:
                page = q.get("page", 0)
            q_num = _digits_or_default(
                q.get("original_q_number") or q.get("q_num")
                or q.get("question_id"), i
            )
            question_rows.append((text, int(page or 0), int(q_num)))

        if not question_rows:
            print("  [DB ERROR] import_test_bundle: no valid questions.")
            return None

        answer_rows = []
        if isinstance(answers_dict, dict):
            for q_num, opt in answers_dict.items():
                answer_rows.append((_digits_or_default(q_num, 0), _norm_option(opt)))
        elif isinstance(answers_dict, list):
            for i, item in enumerate(answers_dict, start=1):
                if not isinstance(item, dict):
                    continue
                q_num = item.get("question_number") or item.get("q_num") or item.get("question_id")
                opt = item.get("correct_option")
                if q_num is not None and opt is not None:
                    answer_rows.append((_digits_or_default(q_num, i), _norm_option(opt)))
        answer_rows = [row for row in answer_rows if row[0] > 0 and row[1]]

        conn = self.get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        try:
            columns = self._ensure_test_metadata_columns(cursor)
            insert_cols = ["test_name"]
            values = [test_name]
            for col, value in {
                "test_id_str": test_id_str,
                "password_hash": password_hash,
                "image_folder": image_folder,
            }.items():
                if col in columns:
                    insert_cols.append(col)
                    values.append(value)
            placeholders = ", ".join(["%s"] * len(insert_cols))
            cursor.execute(
                f"INSERT INTO tests ({', '.join(insert_cols)}) VALUES ({placeholders})",
                tuple(values),
            )
            test_id = int(cursor.lastrowid)

            q_columns = self._ensure_question_metadata_columns(cursor)
            q_insert_cols = ["test_id", "question_text"]
            if "page_number" in q_columns:
                q_insert_cols.append("page_number")
            if "original_q_number" in q_columns:
                q_insert_cols.append("original_q_number")
            q_values = []
            for text, page, q_num in question_rows:
                item = [test_id, text]
                if "page_number" in q_columns:
                    item.append(page)
                if "original_q_number" in q_columns:
                    item.append(q_num)
                q_values.append(tuple(item))
            q_placeholders = ", ".join(["%s"] * len(q_insert_cols))
            cursor.executemany(
                f"INSERT INTO questions ({', '.join(q_insert_cols)}) VALUES ({q_placeholders})",
                q_values,
            )

            if answer_rows:
                cursor.executemany(
                    "INSERT INTO correct_answers "
                    "(test_id, question_number, correct_option) "
                    "VALUES (%s, %s, %s) "
                    "ON DUPLICATE KEY UPDATE correct_option = VALUES(correct_option)",
                    [(test_id, q_num, opt) for q_num, opt in answer_rows],
                )

            cursor.execute(
                "INSERT INTO marking_schemes "
                "(test_id, correct_mark, incorrect_mark, skipped_mark) "
                "VALUES (%s, %s, %s, %s)",
                (
                    test_id,
                    marking["correct"],
                    marking["incorrect"],
                    marking["skipped"],
                ),
            )

            conn.commit()
            return test_id
        except Error as e:
            print(f"  [DB ERROR] import_test_bundle: {e}")
            conn.rollback()
            return None
        finally:
            cursor.close()
            conn.close()

    # ── TEST RETRIEVAL ───────────────────────────────────────────

    def _fetch_questions(self, test_id: int, order_clause: str) -> list[dict]:
        conn = self.get_connection()
        if not conn:
            return []
        cursor = conn.cursor(dictionary=True)
        self._ensure_question_metadata_columns(cursor)
        query = f"""
            SELECT
                q.question_id,
                q.question_text,
                q.page_number,
                q.original_q_number,
                q.question_type,
                q.numeric_tolerance,
                a.correct_option
            FROM questions q
            LEFT JOIN correct_answers a
                   ON q.test_id = a.test_id
                  AND q.original_q_number = a.question_number
            WHERE q.test_id = %s
            {order_clause}
        """
        try:
            cursor.execute(query, (test_id,))
            return cursor.fetchall()
        except Error as e:
            print(f"  [DB ERROR] _fetch_questions: {e}")
            return []
        finally:
            cursor.close()
            conn.close()

    def get_sequential_test(self, test_id) -> list[dict]:
        return self._fetch_questions(int(test_id), "ORDER BY q.original_q_number ASC")

    def get_randomized_test(self, test_id) -> list[dict]:
        rows = self._fetch_questions(int(test_id), "")
        random.shuffle(rows)
        return rows

    # ── SCALAR HELPERS ───────────────────────────────────────────

    def get_test_name(self, tid) -> str:
        return self._fetch_scalar(
            "SELECT test_name FROM tests WHERE test_id=%s", (int(tid),), "Unknown")

    def get_test_id_str(self, tid) -> str:
        conn = self.get_connection()
        if not conn:
            return str(tid)
        cursor = conn.cursor()
        try:
            columns = self._table_columns(cursor, "tests")
            if "test_id_str" not in columns:
                return str(tid)
            cursor.execute("SELECT test_id_str FROM tests WHERE test_id=%s", (int(tid),))
            row = cursor.fetchone()
            return row[0] if row and row[0] else str(tid)
        except Error:
            return str(tid)
        finally:
            cursor.close()
            conn.close()

    def get_image_folder(self, tid) -> str:
        conn = self.get_connection()
        if not conn:
            return ""
        cursor = conn.cursor()
        try:
            columns = self._table_columns(cursor, "tests")
            if "image_folder" not in columns:
                return ""
            cursor.execute("SELECT image_folder FROM tests WHERE test_id=%s", (int(tid),))
            row = cursor.fetchone()
            return row[0] if row and row[0] else ""
        except Error:
            return ""
        finally:
            cursor.close()
            conn.close()

    def get_password_hash(self, tid) -> str | None:
        conn = self.get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        try:
            columns = self._table_columns(cursor, "tests")
            if "password_hash" not in columns:
                return None
            cursor.execute("SELECT password_hash FROM tests WHERE test_id=%s", (int(tid),))
            row = cursor.fetchone()
            return row[0] if row else None
        except Error:
            return None
        finally:
            cursor.close()
            conn.close()

    def get_marking_scheme(self, test_id) -> dict:
        conn = self.get_connection()
        if not conn:
            return {"correct": 4.0, "incorrect": -1.0, "skipped": 0.0}
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(
                "SELECT correct_mark AS correct, incorrect_mark AS incorrect, "
                "skipped_mark AS skipped FROM marking_schemes WHERE test_id=%s",
                (int(test_id),),
            )
            row = cursor.fetchone()
            return _normalise_marking(row) if row else {"correct": 4.0, "incorrect": -1.0, "skipped": 0.0}
        except Error:
            return {"correct": 4.0, "incorrect": -1.0, "skipped": 0.0}
        finally:
            cursor.close()
            conn.close()

    # ── SCORES ───────────────────────────────────────────────────

    def save_user_score(self, test_id, score: float, total: int) -> None:
        conn = self.get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        try:
            cursor.execute("SHOW COLUMNS FROM user_results LIKE 'score'")
            score_column = cursor.fetchone()
            score_type = str(score_column[1]).lower() if score_column else ""
            if any(t in score_type for t in ("decimal", "float", "double", "real")):
                score_value = float(score)
            else:
                score_value = int(round(float(score)))
            cursor.execute(
                "INSERT INTO user_results (test_id, score, total_questions) "
                "VALUES (%s, %s, %s)",
                (int(test_id), score_value, int(total)),
            )
            conn.commit()
        except Error as e:
            print(f"  [DB ERROR] save_user_score: {e}")
        finally:
            cursor.close()
            conn.close()

    def get_score_history(self, test_id: int) -> list[tuple]:
        """Returns list of (result_id, score, total_questions, attempted_at), newest first."""
        conn = self.get_connection()
        if not conn:
            return []
        cursor = conn.cursor()
        try:
            cursor.execute("SHOW COLUMNS FROM user_results")
            columns = {row[0] for row in cursor.fetchall()}
            if "attempted_at" in columns:
                date_expr = "attempted_at"
                order_expr = "attempted_at DESC, result_id DESC"
            elif "created_at" in columns:
                date_expr = "created_at"
                order_expr = "created_at DESC, result_id DESC"
            elif "submitted_at" in columns:
                date_expr = "submitted_at"
                order_expr = "submitted_at DESC, result_id DESC"
            else:
                date_expr = "NULL"
                order_expr = "result_id DESC"
            cursor.execute(
                f"SELECT result_id, score, total_questions, {date_expr} "
                f"FROM user_results WHERE test_id=%s ORDER BY {order_expr}",
                (test_id,),
            )
            return cursor.fetchall()
        except Error as e:
            print(f"  [DB ERROR] get_score_history: {e}")
            return []
        finally:
            cursor.close()
            conn.close()

    def get_score_history_rows(self, test_id: int) -> list[dict]:
        """Score history as dictionaries with percentage/max score for exports/UI."""
        history = self.get_score_history(test_id)
        marking = self.get_marking_scheme(test_id)
        correct_mark = float(marking.get("correct", 4.0))
        rows = []
        for result_id, score, total, attempted_at in history:
            score_f = float(score)
            total_i = int(total)
            max_score = total_i * correct_mark
            percentage = round(score_f / max_score * 100, 2) if max_score else 0.0
            rows.append({
                "result_id": result_id,
                "test_id": int(test_id),
                "score": score_f,
                "total_questions": total_i,
                "max_score": round(max_score, 2),
                "percentage": percentage,
                "attempted_at": str(attempted_at),
            })
        return rows

    # ── INTERNAL ─────────────────────────────────────────────────

    def _fetch_scalar(self, query: str, params: tuple, default):
        conn = self.get_connection()
        if not conn:
            return default
        cursor = conn.cursor()
        try:
            cursor.execute(query, params)
            row = cursor.fetchone()
            return row[0] if row else default
        except Error:
            return default
        finally:
            cursor.close()
            conn.close()

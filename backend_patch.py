"""
backend_patch.py
════════════════════════════════════════════════════════════════════
PATCH FILE  —  Do NOT use this file standalone.

Copy the two methods below into your existing MCQBackend class
inside  backend.py.  They handle the new  test_attachments  table
created by  test_attachments.sql.

Also update your existing import call (wherever you call
run_import_pipeline) to unpack the two new return values and call
save_test_attachment() for each.  Example shown at the bottom.
════════════════════════════════════════════════════════════════════
"""

# ─────────────────────────────────────────────────────────────────
#  Paste these two methods into class MCQBackend:
# ─────────────────────────────────────────────────────────────────

    # ── NEW: persist a PDF attachment record ──────────────────────
def save_test_attachment(self,
                             test_id:       int,
                             file_label:    str,   # 'question_pdf' or 'answer_pdf'
                             original_name: str,
                             stored_path:   str,
                             file_size_kb:  int,
                             page_count:    int) -> bool:
        """
        Insert (or replace on duplicate test_id+file_label) a row in
        test_attachments.  Returns True on success.
        """
        sql = """
            INSERT INTO test_attachments
                (test_id, file_label, original_name,
                 stored_path, file_size_kb, page_count)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                original_name = VALUES(original_name),
                stored_path   = VALUES(stored_path),
                file_size_kb  = VALUES(file_size_kb),
                page_count    = VALUES(page_count)
        """
        try:
            with self.conn.cursor() as cur:
                cur.execute(sql, (test_id, file_label, original_name,
                                  stored_path, file_size_kb, page_count))
            self.conn.commit()
            return True
        except Exception as exc:
            print(f"  [DB ERROR] save_test_attachment: {exc}")
            return False

    # ── NEW: fetch all attachments for a test ────────────────────
def get_test_attachments(self, test_id: int) -> list[dict]:
        """
        Returns a list of attachment dicts for the given test_id:
            [{ 'file_label', 'original_name', 'stored_path',
               'file_size_kb', 'page_count', 'created_at' }, …]
        Empty list if none found.
        """
        sql = """
            SELECT file_label, original_name, stored_path,
                   file_size_kb, page_count, created_at
            FROM test_attachments
            WHERE test_id = %s
            ORDER BY file_label
        """
        try:
            with self.conn.cursor() as cur:
                cur.execute(sql, (test_id,))
                rows = cur.fetchall()
            return [
                {
                    "file_label":    r[0],
                    "original_name": r[1],
                    "stored_path":   r[2],
                    "file_size_kb":  r[3],
                    "page_count":    r[4],
                    "created_at":    str(r[5]),
                }
                for r in rows
            ]
        except Exception as exc:
            print(f"  [DB ERROR] get_test_attachments: {exc}")
            return []


# ═════════════════════════════════════════════════════════════════
#  HOW TO UPDATE YOUR IMPORTER  (wherever you call
#  run_import_pipeline, typically in a separate import script
#  or in the operator section of runner.py)
# ═════════════════════════════════════════════════════════════════

# BEFORE (old 7-tuple return):
#   qs, ans, name, marking, tid, phash, img_folder = run_import_pipeline(...)

# AFTER (new 9-tuple return):
#
#   from base import run_import_pipeline
#
#   result = run_import_pipeline(existing_ids=db.list_test_id_strs())
#   (qs, ans, name, marking,
#    test_id_str, password_hash, image_folder,
#    q_pdf_meta, a_pdf_meta) = result
#
#   if qs:
#       # … your existing save_test / save_questions calls …
#       new_test_id = db.save_test(...)
#
#       # Save question-PDF attachment
#       if q_pdf_meta:
#           db.save_test_attachment(
#               test_id       = new_test_id,
#               file_label    = "question_pdf",
#               original_name = q_pdf_meta["original_name"],
#               stored_path   = q_pdf_meta["stored_path"],
#               file_size_kb  = q_pdf_meta["file_size_kb"],
#               page_count    = q_pdf_meta["page_count"],
#           )
#
#       # Save answer-key PDF attachment
#       if a_pdf_meta:
#           db.save_test_attachment(
#               test_id       = new_test_id,
#               file_label    = "answer_pdf",
#               original_name = a_pdf_meta["original_name"],
#               stored_path   = a_pdf_meta["stored_path"],
#               file_size_kb  = a_pdf_meta["file_size_kb"],
#               page_count    = a_pdf_meta["page_count"],
#           )

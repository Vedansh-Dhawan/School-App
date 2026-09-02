-- ══════════════════════════════════════════════════════════════════
--  MCQ DATABASE SCHEMA
--  Run this file once to set up the full database.
--  Command:  mysql -u root -p < schema.sql
-- ══════════════════════════════════════════════════════════════════

-- ── 1. Create & select the database ─────────────────────────────
CREATE DATABASE IF NOT EXISTS mcq_db
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

USE mcq_db;

-- ── 2. tests ─────────────────────────────────────────────────────
--  One row per imported PDF test.
CREATE TABLE IF NOT EXISTS tests (
    test_id    INT          NOT NULL AUTO_INCREMENT,
    test_name  VARCHAR(255) NOT NULL,
    created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (test_id)
);

-- ── 3. questions ─────────────────────────────────────────────────
--  One row per question extracted from the question PDF.
CREATE TABLE IF NOT EXISTS questions (
    question_id       INT     NOT NULL AUTO_INCREMENT,
    test_id           INT     NOT NULL,
    question_text     TEXT    NOT NULL,
    page_number       INT              DEFAULT NULL,   -- 0-based page index in the PDF
    original_q_number INT              DEFAULT NULL,   -- Q-number as printed (Q1, Q2 …)
    question_type     VARCHAR(20) NOT NULL DEFAULT 'mcq',
    numeric_tolerance DECIMAL(12,6) NOT NULL DEFAULT 0,
    is_broken_text    TINYINT(1)       DEFAULT 0,      -- 1 = OCR quality was poor

    PRIMARY KEY (question_id),
    FOREIGN KEY (test_id) REFERENCES tests (test_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,

    INDEX idx_questions_test   (test_id),
    INDEX idx_questions_q_num  (test_id, original_q_number)
);

-- ── 4. correct_answers ───────────────────────────────────────────
--  One row per answer extracted from the answer-key PDF.
CREATE TABLE IF NOT EXISTS correct_answers (
    answer_id       INT        NOT NULL AUTO_INCREMENT,
    test_id         INT        NOT NULL,
    question_number INT        NOT NULL,   -- matches questions.original_q_number
    correct_option  VARCHAR(64) NOT NULL,  -- 1-4 for MCQ, or numeric answer text

    PRIMARY KEY (answer_id),
    FOREIGN KEY (test_id) REFERENCES tests (test_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,

    UNIQUE INDEX uq_answer (test_id, question_number),   -- one answer per Q per test
    INDEX idx_answers_test (test_id)
);

-- ── 5. marking_schemes ──────────────────────────────────────────
--  One row per test — stores the correct / incorrect / skipped marks
--  set by the operator at import time.
CREATE TABLE IF NOT EXISTS marking_schemes (
    scheme_id      INT           NOT NULL AUTO_INCREMENT,
    test_id        INT           NOT NULL UNIQUE,   -- one scheme per test
    correct_mark   DECIMAL(6,2)  NOT NULL DEFAULT  4.00,
    incorrect_mark DECIMAL(6,2)  NOT NULL DEFAULT -1.00,
    skipped_mark   DECIMAL(6,2)  NOT NULL DEFAULT  0.00,

    PRIMARY KEY (scheme_id),
    FOREIGN KEY (test_id) REFERENCES tests (test_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE
);

-- ── 6. user_results ──────────────────────────────────────────────
--  One row per completed test attempt.
CREATE TABLE IF NOT EXISTS user_results (
    result_id       INT       NOT NULL AUTO_INCREMENT,
    test_id         INT       NOT NULL,
    score           INT       NOT NULL,   -- +4 correct, -1 wrong, 0 skipped
    total_questions INT       NOT NULL,
    attempted_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (result_id),
    FOREIGN KEY (test_id) REFERENCES tests (test_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,

    INDEX idx_results_test (test_id)
);

-- ══════════════════════════════════════════════════════════════════
--  VERIFICATION  –  shows all created tables
-- ══════════════════════════════════════════════════════════════════
SELECT
    table_name                              AS `Table`,
    table_rows                              AS `Rows (approx)`,
    ROUND(data_length / 1024, 1)            AS `Data KB`,
    table_comment                           AS `Comment`
FROM information_schema.tables
WHERE table_schema = 'mcq_db'
ORDER BY table_name;

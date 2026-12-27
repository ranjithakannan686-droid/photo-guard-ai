import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from flask import g
from config import Config

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def format_file_size(size_bytes: int) -> str:
    if size_bytes is None:
        return "0 B"
    val = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{size_bytes} B"


# =============================================================================
# PostgreSQL Compatibility Wrapper (matches sqlite3.Row / execute API cleanly)
# =============================================================================
class _DualRow(dict):
    """Dict-like row supporting both row['col'] and row[0] integer indexing."""

    def __init__(self, data: dict):
        super().__init__(data)
        self._values = tuple(data.values())

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._values[key]
        return super().__getitem__(key)


def _translate_sql_for_pg(sql: str) -> tuple[str, bool]:
    """
    Translates parameterized SQLite queries in this codebase to PostgreSQL syntax:
      - ? placeholders -> %s (outside single-quoted string literals)
      - INSERT OR IGNORE INTO -> INSERT INTO ... ON CONFLICT DO NOTHING
      - LIKE -> ILIKE (case-insensitive search parity with SQLite)
      - Appends RETURNING id for INSERT statements so cur.lastrowid matches SQLite
    """
    # Escape literal % outside single quotes before replacing ? with %s
    out = []
    in_quote = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_quote and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_quote = not in_quote
        elif ch == "%" and not in_quote:
            out.append("%%")
        elif ch == "?" and not in_quote:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    translated = "".join(out).strip()

    # Case-insensitive LIKE parity
    translated = re.sub(r"\bLIKE\b", "ILIKE", translated)

    is_insert = bool(re.match(r"^INSERT\b", translated, re.IGNORECASE))
    is_or_ignore = bool(re.match(r"^INSERT\s+OR\s+IGNORE\s+INTO\b", translated, re.IGNORECASE))
    if is_or_ignore:
        translated = re.sub(
            r"^INSERT\s+OR\s+IGNORE\s+INTO\b",
            "INSERT INTO",
            translated,
            count=1,
            flags=re.IGNORECASE,
        )

    want_returning_id = False
    if is_insert:
        clean_no_semi = translated.rstrip(";").rstrip()
        if is_or_ignore and "ON CONFLICT" not in clean_no_semi.upper():
            clean_no_semi += " ON CONFLICT DO NOTHING"
        if "RETURNING" not in clean_no_semi.upper():
            clean_no_semi += " RETURNING id"
            want_returning_id = True
        translated = clean_no_semi

    return translated, want_returning_id


class _PgCompatCursor:
    def __init__(self, pg_cursor, want_returning_id: bool = False):
        self._cur = pg_cursor
        self.lastrowid = None
        self.rowcount = 0
        self._cached_one = None
        self._used_returning = want_returning_id

        if want_returning_id:
            row = pg_cursor.fetchone()
            if row is not None:
                self.lastrowid = row["id"] if isinstance(row, dict) else row[0]
                self.rowcount = 1
            else:
                self.lastrowid = None
                self.rowcount = 0
        else:
            self.rowcount = pg_cursor.rowcount if pg_cursor.rowcount is not None else 0

    def fetchone(self):
        if self._used_returning:
            return None
        row = self._cur.fetchone()
        return _DualRow(row) if row is not None else None

    def fetchall(self):
        if self._used_returning:
            return []
        return [_DualRow(r) for r in self._cur.fetchall()]


class _PgCompatConnection:
    is_postgres = True

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql: str, params=()):
        translated, want_returning_id = _translate_sql_for_pg(sql)
        cur = self._conn.cursor()
        if params:
            cur.execute(translated, tuple(params))
        else:
            cur.execute(translated)
        return _PgCompatCursor(cur, want_returning_id=want_returning_id)

    def executescript(self, script: str):
        with self._conn.cursor() as cur:
            cur.execute(script)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def _configure_sqlite_connection(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


def get_standalone_db(db_path: Optional[Path] = None):
    if db_path is None and Config.using_postgres():
        if psycopg is None:
            raise RuntimeError(
                "DATABASE_URL is configured for PostgreSQL, but 'psycopg' is not installed. "
                "Install dependencies from requirements.txt."
            )
        conn = psycopg.connect(Config.DATABASE_URL, row_factory=dict_row, connect_timeout=15)
        return _PgCompatConnection(conn)

    path = Path(db_path or Config.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=20.0, check_same_thread=False)
    return _configure_sqlite_connection(conn)


def get_db():
    if "db" not in g:
        g.db = get_standalone_db()
    return g.db


def close_db(e=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        if e is not None and getattr(db, "is_postgres", False):
            try:
                db.rollback()
            except Exception:
                pass
        db.close()


# =============================================================================
# SQLite Schema (Local Development)
# =============================================================================
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    organization TEXT DEFAULT '',
    bio TEXT DEFAULT '',
    avatar_color TEXT DEFAULT '#3b82f6',
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    email_notifications INTEGER NOT NULL DEFAULT 0,
    alert_threshold REAL NOT NULL DEFAULT 50.0,
    notify_high_only INTEGER NOT NULL DEFAULT 0,
    monitoring_enabled INTEGER NOT NULL DEFAULT 0,
    monitoring_frequency_minutes INTEGER NOT NULL DEFAULT 60,
    privacy_blur_previews INTEGER NOT NULL DEFAULT 0,
    privacy_retain_days INTEGER NOT NULL DEFAULT 90,
    smtp_recipient_email TEXT DEFAULT '',
    last_monitored_at TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reference_images (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    category TEXT DEFAULT 'Personal',
    tags TEXT DEFAULT '',
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    phash TEXT NOT NULL,
    dhash TEXT NOT NULL,
    orb_keypoint_count INTEGER NOT NULL DEFAULT 0,
    is_protected INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS uploaded_images (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    phash TEXT NOT NULL,
    dhash TEXT NOT NULL,
    orb_keypoint_count INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT '',
    source_label TEXT DEFAULT 'Manual Upload',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS detection_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    reference_image_id INTEGER,
    uploaded_image_id INTEGER,
    source_type TEXT NOT NULL DEFAULT 'manual_upload',
    source_name TEXT NOT NULL DEFAULT 'Manual Upload Comparison',
    source_url TEXT DEFAULT '',
    discovered_image_path TEXT DEFAULT '',
    reference_title_snapshot TEXT NOT NULL,
    uploaded_filename_snapshot TEXT NOT NULL,
    phash_distance INTEGER NOT NULL DEFAULT 64,
    phash_score REAL NOT NULL DEFAULT 0.0,
    dhash_distance INTEGER NOT NULL DEFAULT 64,
    dhash_score REAL NOT NULL DEFAULT 0.0,
    orb_good_matches INTEGER NOT NULL DEFAULT 0,
    orb_inliers INTEGER NOT NULL DEFAULT 0,
    orb_total_kp_ref INTEGER NOT NULL DEFAULT 0,
    orb_total_kp_test INTEGER NOT NULL DEFAULT 0,
    orb_score REAL NOT NULL DEFAULT 0.0,
    histogram_score REAL NOT NULL DEFAULT 0.0,
    similarity_score REAL NOT NULL DEFAULT 0.0,
    classification TEXT NOT NULL,
    match_visualization_path TEXT DEFAULT '',
    algorithm_details_json TEXT DEFAULT '{}',
    observation TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (reference_image_id) REFERENCES reference_images (id) ON DELETE SET NULL,
    FOREIGN KEY (uploaded_image_id) REFERENCES uploaded_images (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS detection_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    detection_result_id INTEGER NOT NULL,
    scan_uid TEXT NOT NULL,
    uploaded_image_label TEXT NOT NULL,
    reference_image_label TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'manual_upload',
    source_name TEXT NOT NULL,
    source_url TEXT DEFAULT '',
    similarity_score REAL NOT NULL DEFAULT 0.0,
    classification TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'Unreviewed',
    reviewer_notes TEXT DEFAULT '',
    scanned_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (detection_result_id) REFERENCES detection_results (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    detection_result_id INTEGER,
    reference_image_id INTEGER,
    dedup_key TEXT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    alert_type TEXT NOT NULL DEFAULT 'match',
    severity TEXT NOT NULL DEFAULT 'info',
    similarity_score REAL,
    platform_name TEXT DEFAULT 'AI Detection Engine',
    source_url TEXT DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'New Alert',
    reviewer_notes TEXT DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    email_sent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (detection_result_id) REFERENCES detection_results (id) ON DELETE SET NULL,
    FOREIGN KEY (reference_image_id) REFERENCES reference_images (id) ON DELETE SET NULL,
    UNIQUE (user_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS monitoring_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    target_url TEXT DEFAULT '',
    api_endpoint TEXT DEFAULT '',
    api_key_encrypted TEXT DEFAULT '',
    search_engine_id TEXT DEFAULT '',
    key_hint TEXT DEFAULT '',
    is_enabled INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Not Configured',
    status_message TEXT DEFAULT '',
    respect_robots_txt INTEGER NOT NULL DEFAULT 1,
    last_checked_at TEXT,
    last_match_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS platform_integrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    platform TEXT NOT NULL,
    display_name TEXT NOT NULL,
    api_base_url TEXT DEFAULT '',
    app_id TEXT DEFAULT '',
    api_key_encrypted TEXT DEFAULT '',
    access_token_encrypted TEXT DEFAULT '',
    webhook_url TEXT DEFAULT '',
    account_handle TEXT DEFAULT '',
    key_hint TEXT DEFAULT '',
    is_enabled INTEGER NOT NULL DEFAULT 0,
    connection_status TEXT NOT NULL DEFAULT 'Integration Not Configured',
    status_detail TEXT DEFAULT '',
    permissions_note TEXT DEFAULT '',
    last_sync_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    UNIQUE (user_id, platform)
);

CREATE TABLE IF NOT EXISTS monitoring_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    run_type TEXT NOT NULL DEFAULT 'manual',
    source_category TEXT NOT NULL DEFAULT 'scheduler',
    source_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'skipped',
    items_checked INTEGER NOT NULL DEFAULT 0,
    matches_found INTEGER NOT NULL DEFAULT 0,
    alerts_created INTEGER NOT NULL DEFAULT 0,
    message TEXT DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    detection_result_id INTEGER,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    download_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (detection_result_id) REFERENCES detection_results (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ref_user ON reference_images(user_id);
CREATE INDEX IF NOT EXISTS idx_up_user ON uploaded_images(user_id);
CREATE INDEX IF NOT EXISTS idx_det_user_created ON detection_results(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hist_user_scanned ON detection_history(user_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_notif_user_created ON notifications(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notif_user_unread ON notifications(user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_mon_src_user ON monitoring_sources(user_id);
CREATE INDEX IF NOT EXISTS idx_plat_int_user ON platform_integrations(user_id);
CREATE INDEX IF NOT EXISTS idx_mon_logs_user ON monitoring_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rep_user ON generated_reports(user_id, created_at DESC);
"""


# =============================================================================
# PostgreSQL Schema (Permanent Cloud Persistence — Supabase / Neon)
# =============================================================================
PG_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    organization TEXT DEFAULT '',
    bio TEXT DEFAULT '',
    avatar_color TEXT DEFAULT '#3b82f6',
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    email_notifications INTEGER NOT NULL DEFAULT 0,
    alert_threshold DOUBLE PRECISION NOT NULL DEFAULT 50.0,
    notify_high_only INTEGER NOT NULL DEFAULT 0,
    monitoring_enabled INTEGER NOT NULL DEFAULT 0,
    monitoring_frequency_minutes INTEGER NOT NULL DEFAULT 60,
    privacy_blur_previews INTEGER NOT NULL DEFAULT 0,
    privacy_retain_days INTEGER NOT NULL DEFAULT 90,
    smtp_recipient_email TEXT DEFAULT '',
    last_monitored_at TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (lower(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (lower(email));

CREATE TABLE IF NOT EXISTS reference_images (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    category TEXT DEFAULT 'Personal',
    tags TEXT DEFAULT '',
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    phash TEXT NOT NULL,
    dhash TEXT NOT NULL,
    orb_keypoint_count INTEGER NOT NULL DEFAULT 0,
    is_protected INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS uploaded_images (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    phash TEXT NOT NULL,
    dhash TEXT NOT NULL,
    orb_keypoint_count INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT '',
    source_label TEXT DEFAULT 'Manual Upload',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detection_results (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    scan_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    reference_image_id INTEGER REFERENCES reference_images (id) ON DELETE SET NULL,
    uploaded_image_id INTEGER REFERENCES uploaded_images (id) ON DELETE SET NULL,
    source_type TEXT NOT NULL DEFAULT 'manual_upload',
    source_name TEXT NOT NULL DEFAULT 'Manual Upload Comparison',
    source_url TEXT DEFAULT '',
    discovered_image_path TEXT DEFAULT '',
    reference_title_snapshot TEXT NOT NULL,
    uploaded_filename_snapshot TEXT NOT NULL,
    phash_distance INTEGER NOT NULL DEFAULT 64,
    phash_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    dhash_distance INTEGER NOT NULL DEFAULT 64,
    dhash_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    orb_good_matches INTEGER NOT NULL DEFAULT 0,
    orb_inliers INTEGER NOT NULL DEFAULT 0,
    orb_total_kp_ref INTEGER NOT NULL DEFAULT 0,
    orb_total_kp_test INTEGER NOT NULL DEFAULT 0,
    orb_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    histogram_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    similarity_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    classification TEXT NOT NULL,
    match_visualization_path TEXT DEFAULT '',
    algorithm_details_json TEXT DEFAULT '{}',
    observation TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detection_history (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    detection_result_id INTEGER NOT NULL REFERENCES detection_results (id) ON DELETE CASCADE,
    scan_uid TEXT NOT NULL,
    uploaded_image_label TEXT NOT NULL,
    reference_image_label TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'manual_upload',
    source_name TEXT NOT NULL,
    source_url TEXT DEFAULT '',
    similarity_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    classification TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'Unreviewed',
    reviewer_notes TEXT DEFAULT '',
    scanned_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    alert_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    detection_result_id INTEGER REFERENCES detection_results (id) ON DELETE SET NULL,
    reference_image_id INTEGER REFERENCES reference_images (id) ON DELETE SET NULL,
    dedup_key TEXT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    alert_type TEXT NOT NULL DEFAULT 'match',
    severity TEXT NOT NULL DEFAULT 'info',
    similarity_score DOUBLE PRECISION,
    platform_name TEXT DEFAULT 'AI Detection Engine',
    source_url TEXT DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'New Alert',
    reviewer_notes TEXT DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    email_sent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (user_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS monitoring_sources (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    target_url TEXT DEFAULT '',
    api_endpoint TEXT DEFAULT '',
    api_key_encrypted TEXT DEFAULT '',
    search_engine_id TEXT DEFAULT '',
    key_hint TEXT DEFAULT '',
    is_enabled INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Not Configured',
    status_message TEXT DEFAULT '',
    respect_robots_txt INTEGER NOT NULL DEFAULT 1,
    last_checked_at TEXT,
    last_match_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS platform_integrations (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    display_name TEXT NOT NULL,
    api_base_url TEXT DEFAULT '',
    app_id TEXT DEFAULT '',
    api_key_encrypted TEXT DEFAULT '',
    access_token_encrypted TEXT DEFAULT '',
    webhook_url TEXT DEFAULT '',
    account_handle TEXT DEFAULT '',
    key_hint TEXT DEFAULT '',
    is_enabled INTEGER NOT NULL DEFAULT 0,
    connection_status TEXT NOT NULL DEFAULT 'Integration Not Configured',
    status_detail TEXT DEFAULT '',
    permissions_note TEXT DEFAULT '',
    last_sync_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (user_id, platform)
);

CREATE TABLE IF NOT EXISTS monitoring_logs (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    run_type TEXT NOT NULL DEFAULT 'manual',
    source_category TEXT NOT NULL DEFAULT 'scheduler',
    source_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'skipped',
    items_checked INTEGER NOT NULL DEFAULT 0,
    matches_found INTEGER NOT NULL DEFAULT 0,
    alerts_created INTEGER NOT NULL DEFAULT 0,
    message TEXT DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    report_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    detection_result_id INTEGER REFERENCES detection_results (id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    download_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ref_user ON reference_images(user_id);
CREATE INDEX IF NOT EXISTS idx_up_user ON uploaded_images(user_id);
CREATE INDEX IF NOT EXISTS idx_det_user_created ON detection_results(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hist_user_scanned ON detection_history(user_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_notif_user_created ON notifications(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notif_user_unread ON notifications(user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_mon_src_user ON monitoring_sources(user_id);
CREATE INDEX IF NOT EXISTS idx_plat_int_user ON platform_integrations(user_id);
CREATE INDEX IF NOT EXISTS idx_mon_logs_user ON monitoring_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rep_user ON generated_reports(user_id, created_at DESC);
"""


DEFAULT_PLATFORMS = [
    (
        "instagram",
        "Instagram",
        "https://graph.facebook.com/v21.0",
        "Integration Not Configured",
        "Requires Meta Graph API credentials and an authorized Instagram Business or Creator account linked to a Facebook Page.",
        "Permitted scopes: instagram_basic, pages_show_list (cannot scrape private or unauthorized profiles).",
    ),
    (
        "facebook",
        "Facebook",
        "https://graph.facebook.com/v21.0",
        "Integration Not Configured",
        "Requires a Meta Developer App ID and Page Access Token for authorized Facebook Pages only.",
        "Permitted scopes: pages_read_engagement, pages_show_list (personal profiles are restricted by Meta).",
    ),
    (
        "youtube",
        "YouTube",
        "https://www.googleapis.com/youtube/v3",
        "Integration Not Configured",
        "Requires a Google Cloud YouTube Data API v3 key to search public video thumbnails within API quota limits.",
        "Public Data API v3 search queries return thumbnail URLs for perceptual comparison.",
    ),
    (
        "pinterest",
        "Pinterest",
        "https://api.pinterest.com/v5",
        "Integration Not Configured",
        "Requires Pinterest API v5 OAuth 2.0 access token approved for authorized board/pin reading.",
        "Access restricted to authorized accounts and API-approved apps.",
    ),
    (
        "x_twitter",
        "X (Twitter)",
        "https://api.x.com/2",
        "Integration Not Configured",
        "Requires X API v2 Bearer Token on a plan tier that permits recent media search.",
        "Free API tiers typically do not grant full media search access; status will reflect Access Unavailable.",
    ),
    (
        "custom_webhook",
        "Authorized Platform Feed / Webhook",
        "",
        "Integration Not Configured",
        "Connect an approved JSON media feed or partner monitoring endpoint that returns authorized image URLs.",
        "Must respond with permitted HTTP(S) image entries respecting access controls.",
    ),
]


def ensure_default_integrations(conn, user_id: int) -> None:
    now = utc_now_iso()
    for platform, display_name, base_url, status, detail, note in DEFAULT_PLATFORMS:
        conn.execute(
            """
            INSERT OR IGNORE INTO platform_integrations
            (user_id, platform, display_name, api_base_url, connection_status, status_detail, permissions_note, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, platform, display_name, base_url, status, detail, note, now, now),
        )


def init_db(db_path: Optional[Path] = None) -> None:
    conn = get_standalone_db(db_path)
    try:
        if getattr(conn, "is_postgres", False):
            conn.executescript(PG_SCHEMA_SQL)
        else:
            conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def safe_resolve_under(base_dir: Path, relative_path: str) -> Optional[Path]:
    if not relative_path:
        return None
    try:
        base_resolved = base_dir.resolve()
        candidate = (base_resolved / relative_path).resolve()
        candidate.relative_to(base_resolved)
        return candidate
    except (ValueError, OSError):
        return None


def safe_unlink(base_dir: Path, relative_path: str) -> bool:
    target = safe_resolve_under(base_dir, relative_path)
    if target and target.is_file():
        try:
            target.unlink()
            return True
        except OSError:
            return False
    return False

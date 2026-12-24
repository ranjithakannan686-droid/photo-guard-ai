import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from flask import g
from config import Config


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


def _configure_connection(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


def get_standalone_db(db_path: Optional[Path] = None) -> sqlite3.Connection:
    path = Path(db_path or Config.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=20.0, check_same_thread=False)
    return _configure_connection(conn)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = get_standalone_db(Config.DATABASE_PATH)
    return g.db


def close_db(e=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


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


def ensure_default_integrations(conn: sqlite3.Connection, user_id: int) -> None:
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

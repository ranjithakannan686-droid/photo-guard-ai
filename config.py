import os
import secrets
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DATABASE_DIR = BASE_DIR / "database"
UPLOAD_FOLDER = BASE_DIR / "uploads"
REFERENCE_FOLDER = BASE_DIR / "reference_images"
REPORTS_FOLDER = BASE_DIR / "reports"
STATIC_IMAGES_FOLDER = BASE_DIR / "static" / "images"

for _folder in (DATABASE_DIR, UPLOAD_FOLDER, REFERENCE_FOLDER, REPORTS_FOLDER, STATIC_IMAGES_FOLDER):
    _folder.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret(filename: str = ".secret_key", env_var: str = "SECRET_KEY") -> str:
    env_val = os.getenv(env_var, "").strip()
    if env_val:
        return env_val
    key_path = DATABASE_DIR / filename
    if key_path.exists():
        stored = key_path.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    try:
        key_path.write_text(generated, encoding="utf-8")
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return generated


class Config:
    APP_NAME = "PHOTO GUARD AI"
    APP_TAGLINE = "Unauthorized Photo Usage Detection & Intelligent Monitoring System"
    VERSION = "1.0.0"

    SECRET_KEY = _load_or_create_secret(".secret_key", "SECRET_KEY")
    ENCRYPTION_SECRET = _load_or_create_secret(".encryption_key", "PHOTO_GUARD_ENCRYPTION_KEY")

    # Database (SQLite locally, or permanent Supabase PostgreSQL when DATABASE_URL is set)
    DATABASE_PATH = Path(os.getenv("DATABASE_PATH", str(DATABASE_DIR / "photo_guard_ai.db")))
    DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://") :]

    # File Storage (local folders by default, or permanent private Supabase Storage bucket)
    UPLOAD_FOLDER = UPLOAD_FOLDER
    REFERENCE_FOLDER = REFERENCE_FOLDER
    REPORTS_FOLDER = REPORTS_FOLDER
    SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    SUPABASE_STORAGE_BUCKET = os.getenv("SUPABASE_STORAGE_BUCKET", "photo-guard-private").strip() or "photo-guard-private"

    ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
    ALLOWED_MIME_FORMATS = {"JPEG", "PNG"}
    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB per image
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB total batch upload
    MAX_IMAGE_PIXELS = 36_000_000  # Decompression-bomb guard

    # Session & CSRF security (persistent 30-day login for mobile/PWA usability)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("HTTPS_ENABLED", "0") == "1"
    SESSION_REFRESH_EACH_REQUEST = True
    PERMANENT_SESSION_LIFETIME = timedelta(days=30)
    REMEMBER_COOKIE_DURATION = timedelta(days=30)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    WTF_CSRF_TIME_LIMIT = 60 * 60 * 6  # 6 hours

    # AI Matching Thresholds
    HIGH_SIMILARITY_THRESHOLD = 75.0
    POSSIBLE_MATCH_THRESHOLD = 45.0

    # Optional SMTP Email Alerts (disabled cleanly if unset)
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587") or 587)
    SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "1") == "1"
    SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", "").strip() or SMTP_USERNAME

    # Monitoring / Safe Fetch
    MONITORING_USER_AGENT = "PhotoGuardAI-AuthorizedMonitor/1.0 (+https://example.invalid/authorized-monitor)"
    HTTP_TIMEOUT_SECONDS = 10
    MAX_REMOTE_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB max downloaded candidate image
    SCHEDULER_ENABLED = os.getenv("ENABLE_SCHEDULER", "1") == "1"
    SCHEDULER_TICK_SECONDS = 60  # Checks which users are due for their configured frequency
    PORT = int(os.getenv("PORT", "5000") or 5000)
    DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

    @classmethod
    def smtp_configured(cls) -> bool:
        return bool(cls.SMTP_HOST and cls.SMTP_FROM_EMAIL)

    @classmethod
    def using_postgres(cls) -> bool:
        return cls.DATABASE_URL.startswith("postgresql://")

    @classmethod
    def using_supabase_storage(cls) -> bool:
        return bool(cls.SUPABASE_URL and cls.SUPABASE_SERVICE_ROLE_KEY)

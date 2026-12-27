import base64
import hashlib
import re
import shutil
from pathlib import Path
from urllib.parse import urljoin, urlparse
from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import ensure_default_integrations, get_db, utc_now_iso

auth_bp = Blueprint("auth", __name__)
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access your Photo Guard AI workspace."
login_manager.login_message_category = "info"

AVATAR_PALETTE = [
    "#3b82f6",
    "#06b6d4",
    "#7c3aed",
    "#a855f7",
    "#10b981",
    "#6366f1",
]

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")


def _get_fernet() -> Fernet:
    digest = hashlib.sha256(Config.ENCRYPTION_SECRET.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    try:
        return _get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return ""


def mask_secret(plaintext: str) -> str:
    clean = (plaintext or "").strip()
    if not clean:
        return ""
    if len(clean) <= 4:
        return "•" * len(clean)
    return f"••••{clean[-4:]}"


def is_safe_redirect(target: str) -> bool:
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


def ensure_user_dirs(user_id: int) -> dict:
    sub = f"user_{int(user_id)}"
    dirs = {
        "reference": Config.REFERENCE_FOLDER / sub,
        "uploads": Config.UPLOAD_FOLDER / sub,
        "reports": Config.REPORTS_FOLDER / sub,
        "matches": Config.REPORTS_FOLDER / sub / "matches",
        "discovered": Config.REPORTS_FOLDER / sub / "discovered",
        "pdfs": Config.REPORTS_FOLDER / sub / "pdfs",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def validate_password_strength(password: str) -> str | None:
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include at least one number."
    return None


class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.full_name = row["full_name"]
        self.username = row["username"]
        self.email = row["email"]
        self.organization = row["organization"] or ""
        self.bio = row["bio"] or ""
        self.avatar_color = row["avatar_color"] or "#3b82f6"
        self.role = row["role"]
        self._is_active = bool(row["is_active"])
        self.email_notifications = bool(row["email_notifications"])
        self.alert_threshold = float(row["alert_threshold"] if row["alert_threshold"] is not None else 50.0)
        self.notify_high_only = bool(row["notify_high_only"])
        self.monitoring_enabled = bool(row["monitoring_enabled"])
        self.monitoring_frequency_minutes = int(row["monitoring_frequency_minutes"] or 60)
        self.privacy_blur_previews = bool(row["privacy_blur_previews"])
        self.privacy_retain_days = int(row["privacy_retain_days"] or 90)
        self.smtp_recipient_email = row["smtp_recipient_email"] or ""
        self.last_monitored_at = row["last_monitored_at"]
        self.last_login_at = row["last_login_at"]
        self.created_at = row["created_at"]
        self.updated_at = row["updated_at"]

    @property
    def is_active(self) -> bool:
        return self._is_active

    @property
    def initials(self) -> str:
        parts = [p for p in self.full_name.strip().split() if p]
        if len(parts) >= 2:
            return (parts[0][0] + parts[-1][0]).upper()
        if parts:
            return parts[0][:2].upper()
        return self.username[:2].upper()


@login_manager.user_loader
def load_user(user_id: str):
    if not user_id or not user_id.isdigit():
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ? AND is_active = 1", (int(user_id),)).fetchone()
    return User(row) if row else None


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        organization = (request.form.get("organization") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        accept_terms = request.form.get("accept_terms") == "on"

        errors = []
        if len(full_name) < 2 or len(full_name) > 80:
            errors.append("Full name must be between 2 and 80 characters.")
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3–32 characters (letters, numbers, _, ., -).")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        pw_err = validate_password_strength(password)
        if pw_err:
            errors.append(pw_err)
        if password != confirm_password:
            errors.append("Passwords do not match.")
        if not accept_terms:
            errors.append("Please accept the privacy and responsible monitoring agreement.")

        db = get_db()
        if not errors:
            existing = db.execute(
                "SELECT id, username, email FROM users WHERE lower(email) = lower(?) OR lower(username) = lower(?)",
                (email, username),
            ).fetchone()
            if existing:
                if existing["email"].lower() == email.lower():
                    errors.append("An account with that email address already exists.")
                else:
                    errors.append("That username is already taken.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "register.html",
                form_data={"full_name": full_name, "username": username, "email": email, "organization": organization},
            ), 400

        now = utc_now_iso()
        password_hash = generate_password_hash(password)
        avatar_color = AVATAR_PALETTE[sum(ord(c) for c in username) % len(AVATAR_PALETTE)]

        cur = db.execute(
            """
            INSERT INTO users
            (full_name, username, email, password_hash, organization, avatar_color, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (full_name, username, email, password_hash, organization, avatar_color, now, now),
        )
        user_id = cur.lastrowid
        ensure_default_integrations(db, user_id)
        ensure_user_dirs(user_id)

        # Create welcoming onboarding notification
        import secrets
        alert_uid = f"SYS-{secrets.token_hex(3).upper()}"
        db.execute(
            """
            INSERT INTO notifications
            (alert_uid, user_id, title, message, alert_type, severity, platform_name, verification_status, is_read, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'system', 'info', 'PHOTO GUARD AI', 'Resolved', 0, ?, ?)
            """,
            (
                alert_uid,
                user_id,
                "Welcome to PHOTO GUARD AI",
                "Your isolated vault is ready. Upload original reference photos to begin AI-assisted similarity detection.",
                now,
                now,
            ),
        )
        db.commit()

        row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        session.permanent = True
        login_user(User(row), remember=True, duration=Config.REMEMBER_COOKIE_DURATION)
        db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))
        db.commit()

        flash("Account created successfully. Welcome to your private security workspace!", "success")
        return redirect(url_for("dashboard"))

    return render_template("register.html", form_data={})


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        remember = request.form.get("remember") == "on"

        if not identifier or not password:
            flash("Please enter your email/username and password.", "danger")
            return render_template("login.html", identifier=identifier), 400

        db = get_db()
        row = db.execute(
            "SELECT * FROM users WHERE lower(email) = lower(?) OR lower(username) = lower(?)",
            (identifier, identifier),
        ).fetchone()

        if not row or not check_password_hash(row["password_hash"], password):
            flash("Invalid credentials. Please verify your email/username and password.", "danger")
            return render_template("login.html", identifier=identifier), 401

        if not row["is_active"]:
            flash("This account has been deactivated. Contact support for assistance.", "warning")
            return render_template("login.html", identifier=identifier), 403

        now = utc_now_iso()
        db.execute("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?", (now, now, row["id"]))
        db.commit()

        ensure_user_dirs(row["id"])
        ensure_default_integrations(db, row["id"])
        db.commit()

        session.permanent = True
        login_user(User(row), remember=remember, duration=Config.REMEMBER_COOKIE_DURATION if remember else None)
        flash(f"Welcome back, {row['full_name'].split()[0]}!", "success")

        next_page = request.args.get("next", "")
        if next_page and is_safe_redirect(next_page):
            return redirect(next_page)
        return redirect(url_for("dashboard"))

    return render_template("login.html", identifier="")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    logout_user()
    flash("You have been securely signed out.", "info")
    resp = redirect(url_for("landing"))
    resp.delete_cookie("remember_token", path="/", samesite="Lax", secure=Config.REMEMBER_COOKIE_SECURE)
    return resp


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action", "update_profile")

        if action == "update_profile":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            organization = (request.form.get("organization") or "").strip()[:120]
            bio = (request.form.get("bio") or "").strip()[:400]
            avatar_color = request.form.get("avatar_color", current_user.avatar_color)
            if avatar_color not in AVATAR_PALETTE:
                avatar_color = current_user.avatar_color

            if len(full_name) < 2 or len(full_name) > 80:
                flash("Full name must be between 2 and 80 characters.", "danger")
                return redirect(url_for("auth.profile"))
            if not EMAIL_RE.match(email):
                flash("Please provide a valid email address.", "danger")
                return redirect(url_for("auth.profile"))

            conflict = db.execute(
                "SELECT id FROM users WHERE lower(email) = lower(?) AND id != ?",
                (email, current_user.id),
            ).fetchone()
            if conflict:
                flash("That email address is already registered to another account.", "danger")
                return redirect(url_for("auth.profile"))

            db.execute(
                """
                UPDATE users
                SET full_name = ?, email = ?, organization = ?, bio = ?, avatar_color = ?, updated_at = ?
                WHERE id = ?
                """,
                (full_name, email, organization, bio, avatar_color, utc_now_iso(), current_user.id),
            )
            db.commit()
            flash("Profile details updated successfully.", "success")
            return redirect(url_for("auth.profile"))

        if action == "change_password":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            row = db.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,)).fetchone()
            if not row or not check_password_hash(row["password_hash"], current_pw):
                flash("Current password is incorrect.", "danger")
                return redirect(url_for("auth.profile"))

            pw_err = validate_password_strength(new_pw)
            if pw_err:
                flash(pw_err, "danger")
                return redirect(url_for("auth.profile"))

            if new_pw != confirm_pw:
                flash("New passwords do not match.", "danger")
                return redirect(url_for("auth.profile"))

            db.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (generate_password_hash(new_pw), utc_now_iso(), current_user.id),
            )
            db.commit()
            flash("Password changed successfully. Your session remains secure.", "success")
            return redirect(url_for("auth.profile"))

    stats = {
        "references": db.execute("SELECT COUNT(*) FROM reference_images WHERE user_id = ?", (current_user.id,)).fetchone()[0],
        "uploads": db.execute("SELECT COUNT(*) FROM uploaded_images WHERE user_id = ?", (current_user.id,)).fetchone()[0],
        "scans": db.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ?", (current_user.id,)).fetchone()[0],
        "reports": db.execute("SELECT COUNT(*) FROM generated_reports WHERE user_id = ?", (current_user.id,)).fetchone()[0],
    }
    return render_template("profile.html", stats=stats, palette=AVATAR_PALETTE)


@auth_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action", "save_preferences")

        if action == "save_preferences":
            email_notifications = 1 if request.form.get("email_notifications") == "on" else 0
            notify_high_only = 1 if request.form.get("notify_high_only") == "on" else 0
            monitoring_enabled = 1 if request.form.get("monitoring_enabled") == "on" else 0
            privacy_blur = 1 if request.form.get("privacy_blur_previews") == "on" else 0
            smtp_recipient = (request.form.get("smtp_recipient_email") or "").strip().lower()
            if smtp_recipient and not EMAIL_RE.match(smtp_recipient):
                flash("Notification recipient email is invalid.", "danger")
                return redirect(url_for("auth.settings"))

            try:
                threshold = float(request.form.get("alert_threshold", 50.0))
                threshold = max(25.0, min(95.0, threshold))
            except ValueError:
                threshold = 50.0

            try:
                freq = int(request.form.get("monitoring_frequency_minutes", 60))
                if freq not in (15, 30, 60, 180, 360, 720, 1440):
                    freq = 60
            except ValueError:
                freq = 60

            try:
                retain_days = int(request.form.get("privacy_retain_days", 90))
                retain_days = max(7, min(365, retain_days))
            except ValueError:
                retain_days = 90

            db.execute(
                """
                UPDATE users
                SET email_notifications = ?,
                    notify_high_only = ?,
                    alert_threshold = ?,
                    monitoring_enabled = ?,
                    monitoring_frequency_minutes = ?,
                    privacy_blur_previews = ?,
                    privacy_retain_days = ?,
                    smtp_recipient_email = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    email_notifications,
                    notify_high_only,
                    threshold,
                    monitoring_enabled,
                    freq,
                    privacy_blur,
                    retain_days,
                    smtp_recipient,
                    utc_now_iso(),
                    current_user.id,
                ),
            )
            db.commit()
            flash("Workspace settings and monitoring preferences saved.", "success")
            return redirect(url_for("auth.settings"))

        if action == "purge_history":
            db.execute("DELETE FROM detection_results WHERE user_id = ?", (current_user.id,))
            db.commit()
            flash("Detection history records cleared. Reference photos remain protected.", "info")
            return redirect(url_for("auth.settings"))

        if action == "delete_account":
            confirm_pw = request.form.get("confirm_password") or ""
            row = db.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,)).fetchone()
            if not row or not check_password_hash(row["password_hash"], confirm_pw):
                flash("Account deletion cancelled: password verification failed.", "danger")
                return redirect(url_for("auth.settings"))

            uid = current_user.id
            logout_user()
            db.execute("DELETE FROM users WHERE id = ?", (uid,))
            db.commit()
            from storage import delete_user_storage
            delete_user_storage(uid)
            session.clear()
            flash("Your account and all isolated files have been permanently removed.", "info")
            return redirect(url_for("landing"))

    return render_template("settings.html", smtp_configured=Config.smtp_configured())

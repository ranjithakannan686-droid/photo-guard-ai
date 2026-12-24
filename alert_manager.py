import hashlib
import secrets
import smtplib
from email.message import EmailMessage
from typing import Optional

from config import Config
from database import utc_now_iso

VALID_ALERT_STATUSES = [
    "New Alert",
    "Under Review",
    "Verified Match",
    "False Positive",
    "Resolved",
]


def _make_dedup_key(user_id: int, ref_id: Optional[int], source_url: str, detection_id: int, source_type: str) -> str:
    if source_type in ("website_monitor", "social_monitor") and source_url:
        raw = f"online|{user_id}|{ref_id or 0}|{source_url.strip().lower()}"
    else:
        raw = f"manual|{user_id}|{detection_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def send_email_alert(recipient: str, subject: str, body_text: str) -> bool:
    if not Config.smtp_configured() or not recipient:
        return False
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = Config.SMTP_FROM_EMAIL
        msg["To"] = recipient
        msg.set_content(body_text)

        with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=10) as server:
            if Config.SMTP_USE_TLS:
                server.starttls()
            if Config.SMTP_USERNAME and Config.SMTP_PASSWORD:
                server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception:
        return False


def create_match_alert(
    conn,
    user_row,
    detection_result_id: int,
    reference_image_id: Optional[int],
    similarity_score: float,
    classification: str,
    platform_name: str,
    source_url: str,
    source_type: str,
    ref_title: str,
    uploaded_label: str,
) -> Optional[int]:
    """
    Creates a deduplicated alert when a comparison meets the user's alert threshold.
    Never labels a match as confirmed unauthorized use — requires manual verification.
    """
    threshold = float(user_row["alert_threshold"] if user_row["alert_threshold"] is not None else 50.0)
    notify_high_only = bool(user_row["notify_high_only"])

    if classification == "No Strong Match" or similarity_score < threshold:
        return None
    if notify_high_only and classification != "High Similarity":
        return None

    user_id = int(user_row["id"])
    dedup_key = _make_dedup_key(user_id, reference_image_id, source_url, detection_result_id, source_type)

    existing = conn.execute(
        "SELECT id FROM notifications WHERE user_id = ? AND dedup_key = ?",
        (user_id, dedup_key),
    ).fetchone()
    if existing:
        return None

    severity = "high" if similarity_score >= Config.HIGH_SIMILARITY_THRESHOLD else "medium"
    alert_uid = f"ALT-{secrets.token_hex(3).upper()}"
    now = utc_now_iso()

    title = f"{classification}: {ref_title}"
    source_desc = f" on {platform_name}" if platform_name else ""
    message = (
        f"Possible matching image detected{source_desc} ({similarity_score:.1f}% algorithmic estimate) "
        f"comparing '{uploaded_label}' against reference '{ref_title}'. Manual verification is required."
    )

    cur = conn.execute(
        """
        INSERT OR IGNORE INTO notifications
        (alert_uid, user_id, detection_result_id, reference_image_id, dedup_key, title, message,
         alert_type, severity, similarity_score, platform_name, source_url, verification_status,
         is_read, email_sent, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'match', ?, ?, ?, ?, 'New Alert', 0, 0, ?, ?)
        """,
        (
            alert_uid,
            user_id,
            detection_result_id,
            reference_image_id,
            dedup_key,
            title,
            message,
            severity,
            round(float(similarity_score), 2),
            platform_name or "AI Detection Engine",
            source_url or "",
            now,
            now,
        ),
    )

    if cur.rowcount == 0:
        return None

    alert_id = cur.lastrowid

    # Sync detection history verification status to 'New Alert'
    conn.execute(
        "UPDATE detection_history SET verification_status = 'New Alert' WHERE detection_result_id = ? AND user_id = ?",
        (detection_result_id, user_id),
    )

    # Optional SMTP notification
    if user_row["email_notifications"] and Config.smtp_configured():
        recipient = (user_row["smtp_recipient_email"] or user_row["email"] or "").strip()
        email_body = (
            f"PHOTO GUARD AI Alert ({alert_uid})\n"
            f"-----------------------------------\n"
            f"Classification: {classification}\n"
            f"Similarity Estimate: {similarity_score:.1f}%\n"
            f"Reference Image: {ref_title}\n"
            f"Compared Source: {uploaded_label}\n"
            f"Platform / Source: {platform_name}\n"
            f"Source URL: {source_url or 'Local Upload'}\n"
            f"Detected At (UTC): {now}\n\n"
            f"Important: Similarity scores are algorithmic estimates and not proof of unauthorized usage.\n"
            f"Please sign in to PHOTO GUARD AI to review and verify this alert."
        )
        sent = send_email_alert(recipient, f"[PHOTO GUARD AI] {classification} ({similarity_score:.1f}%)", email_body)
        if sent:
            conn.execute("UPDATE notifications SET email_sent = 1 WHERE id = ?", (alert_id,))

    conn.commit()
    return alert_id


def create_system_notification(
    conn,
    user_id: int,
    title: str,
    message: str,
    severity: str = "info",
    platform_name: str = "System Monitor",
    alert_type: str = "monitoring",
) -> int:
    now = utc_now_iso()
    alert_uid = f"SYS-{secrets.token_hex(3).upper()}"
    cur = conn.execute(
        """
        INSERT INTO notifications
        (alert_uid, user_id, title, message, alert_type, severity, platform_name, verification_status,
         is_read, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'Resolved', 0, ?, ?)
        """,
        (alert_uid, user_id, title, message, alert_type, severity, platform_name, now, now),
    )
    conn.commit()
    return cur.lastrowid


def update_alert_status(conn, user_id: int, alert_id: int, new_status: str, reviewer_notes: str = "") -> bool:
    if new_status not in VALID_ALERT_STATUSES:
        return False
    row = conn.execute(
        "SELECT id, detection_result_id FROM notifications WHERE id = ? AND user_id = ?",
        (alert_id, user_id),
    ).fetchone()
    if not row:
        return False

    now = utc_now_iso()
    conn.execute(
        """
        UPDATE notifications
        SET verification_status = ?, reviewer_notes = ?, is_read = 1, updated_at = ?
        WHERE id = ? AND user_id = ?
        """,
        (new_status, reviewer_notes[:1000], now, alert_id, user_id),
    )
    if row["detection_result_id"]:
        conn.execute(
            """
            UPDATE detection_history
            SET verification_status = ?, reviewer_notes = ?
            WHERE detection_result_id = ? AND user_id = ?
            """,
            (new_status, reviewer_notes[:1000], row["detection_result_id"], user_id),
        )
    conn.commit()
    return True

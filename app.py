import csv
import io
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from alert_manager import VALID_ALERT_STATUSES, create_match_alert, update_alert_status
from auth import auth_bp, encrypt_secret, ensure_user_dirs, login_manager, mask_secret
from config import Config
from database import (
    close_db,
    ensure_default_integrations,
    format_file_size,
    get_db,
    init_db,
    utc_now_iso,
)
from image_matching import ImageValidationError, compare_images, validate_and_inspect_bytes
from storage import delete_file, get_local_path, store_bytes, store_local_file
from report_generator import generate_scan_report_pdf, generate_summary_report_pdf
from scheduler import get_user_scheduler_status, is_scheduler_running, run_user_monitoring_cycle, start_scheduler
from social_monitoring import PLATFORM_GUIDES, run_social_scan, test_platform_connection
from website_monitoring import SOURCE_CATALOG, SOURCE_CATALOG_MAP, run_source_scan, validate_public_http_url

csrf = CSRFProtect()


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    # Trust X-Forwarded-Proto/Host headers behind cloud HTTPS proxies (Render, Railway, etc.)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    init_db()
    csrf.init_app(app)
    login_manager.init_app(app)
    app.register_blueprint(auth_bp)
    app.teardown_appcontext(close_db)

    # Start background monitoring scheduler safely (avoid duplicate starts under Werkzeug reloader)
    if Config.SCHEDULER_ENABLED and (not app.debug or os.environ.get("WERKZEUG_RUN_MAIN") == "true"):
        start_scheduler()

    # Security response headers
    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    # Template filters
    @app.template_filter("filesize")
    def _filter_filesize(value):
        return format_file_size(value)

    @app.template_filter("classification_badge")
    def _filter_cls_badge(value):
        if value == "High Similarity":
            return "badge-high"
        if value == "Possible Match":
            return "badge-possible"
        return "badge-low"

    @app.template_filter("status_badge")
    def _filter_status_badge(value):
        mapping = {
            "New Alert": "status-new",
            "Under Review": "status-review",
            "Verified Match": "status-verified",
            "False Positive": "status-false",
            "Resolved": "status-resolved",
            "Unreviewed": "status-muted",
            "Connected": "status-verified",
            "Active": "status-verified",
            "Ready": "status-review",
            "Configured - Pending Verification": "status-review",
            "Access Unavailable": "status-new",
            "Error": "status-new",
            "Not Configured": "status-muted",
            "Integration Not Configured": "status-muted",
        }
        return mapping.get(value, "status-muted")

    @app.template_filter("short_url")
    def _filter_short_url(url: str, max_len: int = 44):
        if not url:
            return "—"
        return url if len(url) <= max_len else url[: max_len - 3] + "..."

    @app.context_processor
    def inject_globals():
        unread = 0
        mon_status = {"configured_sources_count": 0, "monitoring_enabled": False}
        if current_user.is_authenticated:
            db = get_db()
            unread = db.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0",
                (current_user.id,),
            ).fetchone()[0]
            web_c = db.execute(
                "SELECT COUNT(*) FROM monitoring_sources WHERE user_id = ? AND is_enabled = 1 AND status != 'Not Configured'",
                (current_user.id,),
            ).fetchone()[0]
            soc_c = db.execute(
                "SELECT COUNT(*) FROM platform_integrations WHERE user_id = ? AND is_enabled = 1 AND connection_status = 'Connected'",
                (current_user.id,),
            ).fetchone()[0]
            mon_status = {
                "configured_sources_count": int(web_c) + int(soc_c),
                "monitoring_enabled": current_user.monitoring_enabled,
            }
        return {
            "app_name": Config.APP_NAME,
            "current_year": datetime.now().year,
            "unread_alerts_count": unread,
            "nav_mon_status": mon_status,
            "scheduler_alive": is_scheduler_running(),
        }

    # Error handlers
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Security token expired or missing. Please refresh the page."}), 400
        flash("Your security token expired. Please try again.", "warning")
        return redirect(request.referrer or url_for("dashboard" if current_user.is_authenticated else "auth.login"))

    @app.errorhandler(403)
    def forbidden(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Forbidden"}), 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def too_large(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Upload exceeds maximum allowed batch size (50 MB)."}), 413
        return render_template("errors/413.html"), 413

    @app.errorhandler(500)
    def server_error(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("errors/500.html"), 500

    # =========================================================================
    # Public Landing & PWA Shell Endpoints
    # =========================================================================
    @app.route("/")
    def landing():
        return render_template("landing.html")

    @app.route("/offline")
    def pwa_offline():
        return render_template("offline.html")

    @app.route("/manifest.json")
    def pwa_manifest():
        manifest_path = os.path.join(app.static_folder, "manifest.json")
        return send_file(manifest_path, mimetype="application/manifest+json")

    @app.route("/sw.js")
    def pwa_service_worker():
        sw_path = os.path.join(app.static_folder, "sw.js")
        resp = send_file(sw_path, mimetype="application/javascript")
        resp.headers["Service-Worker-Allowed"] = "/"
        resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return resp

    # =========================================================================
    # Protected Media Routes (Strict User Isolation)
    # =========================================================================
    @app.route("/media/reference/<int:image_id>")
    @login_required
    def media_reference(image_id: int):
        db = get_db()
        row = db.execute(
            "SELECT file_path, mime_type FROM reference_images WHERE id = ? AND user_id = ?",
            (image_id, current_user.id),
        ).fetchone()
        if not row:
            abort(404)
        full_path = get_local_path("reference", row["file_path"])
        if not full_path or not full_path.is_file():
            abort(404)
        return send_file(str(full_path), mimetype=row["mime_type"], conditional=True)

    @app.route("/media/upload/<int:image_id>")
    @login_required
    def media_upload(image_id: int):
        db = get_db()
        row = db.execute(
            "SELECT file_path, mime_type FROM uploaded_images WHERE id = ? AND user_id = ?",
            (image_id, current_user.id),
        ).fetchone()
        if not row:
            abort(404)
        full_path = get_local_path("uploads", row["file_path"])
        if not full_path or not full_path.is_file():
            abort(404)
        return send_file(str(full_path), mimetype=row["mime_type"], conditional=True)

    @app.route("/media/match/<int:result_id>")
    @login_required
    def media_match(result_id: int):
        db = get_db()
        row = db.execute(
            "SELECT match_visualization_path FROM detection_results WHERE id = ? AND user_id = ?",
            (result_id, current_user.id),
        ).fetchone()
        if not row or not row["match_visualization_path"]:
            abort(404)
        full_path = get_local_path("reports", row["match_visualization_path"])
        if not full_path or not full_path.is_file():
            abort(404)
        return send_file(str(full_path), mimetype="image/png", conditional=True)

    @app.route("/media/discovered/<int:result_id>")
    @login_required
    def media_discovered(result_id: int):
        db = get_db()
        row = db.execute(
            "SELECT discovered_image_path FROM detection_results WHERE id = ? AND user_id = ?",
            (result_id, current_user.id),
        ).fetchone()
        if not row or not row["discovered_image_path"]:
            abort(404)
        full_path = get_local_path("reports", row["discovered_image_path"])
        if not full_path or not full_path.is_file():
            abort(404)
        mime = "image/png" if full_path.suffix.lower() == ".png" else "image/jpeg"
        return send_file(str(full_path), mimetype=mime, conditional=True)

    # =========================================================================
    # Dashboard & Live Analytics API
    # =========================================================================
    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        uid = current_user.id
        stats = {
            "total_references": db.execute("SELECT COUNT(*) FROM reference_images WHERE user_id = ?", (uid,)).fetchone()[0],
            "total_uploads": db.execute("SELECT COUNT(*) FROM uploaded_images WHERE user_id = ?", (uid,)).fetchone()[0],
            "total_scans": db.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ?", (uid,)).fetchone()[0],
            "possible_matches": db.execute(
                "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification IN ('High Similarity', 'Possible Match')",
                (uid,),
            ).fetchone()[0],
            "high_similarity": db.execute(
                "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification = 'High Similarity'",
                (uid,),
            ).fetchone()[0],
            "unread_alerts": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (uid,)).fetchone()[0],
            "total_reports": db.execute("SELECT COUNT(*) FROM generated_reports WHERE user_id = ?", (uid,)).fetchone()[0],
        }
        sched = get_user_scheduler_status(db, uid)
        recent_history = db.execute(
            """
            SELECT h.*, r.reference_image_id, r.uploaded_image_id, r.discovered_image_path
            FROM detection_history h
            JOIN detection_results r ON r.id = h.detection_result_id
            WHERE h.user_id = ?
            ORDER BY h.scanned_at DESC
            LIMIT 6
            """,
            (uid,),
        ).fetchall()
        latest_alerts = db.execute(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 5",
            (uid,),
        ).fetchall()
        return render_template(
            "dashboard.html",
            stats=stats,
            sched=sched,
            recent_history=recent_history,
            latest_alerts=latest_alerts,
        )

    @app.route("/api/dashboard/stats")
    @login_required
    def api_dashboard_stats():
        db = get_db()
        uid = current_user.id

        # Classification counts
        high_c = db.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification = 'High Similarity'", (uid,)).fetchone()[0]
        poss_c = db.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification = 'Possible Match'", (uid,)).fetchone()[0]
        low_c = db.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification = 'No Strong Match'", (uid,)).fetchone()[0]

        # Weekly scan activity (last 7 UTC days)
        today = datetime.now(timezone.utc).date()
        week_labels = []
        week_scans = []
        week_matches = []
        for offset in range(6, -1, -1):
            day = today - timedelta(days=offset)
            day_str = day.strftime("%Y-%m-%d")
            week_labels.append(day.strftime("%b %d"))
            sc = db.execute(
                "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND substr(created_at, 1, 10) = ?",
                (uid, day_str),
            ).fetchone()[0]
            mc = db.execute(
                "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND substr(created_at, 1, 10) = ? AND classification IN ('High Similarity', 'Possible Match')",
                (uid, day_str),
            ).fetchone()[0]
            week_scans.append(int(sc))
            week_matches.append(int(mc))

        # Similarity distribution histogram buckets
        buckets = [
            ("0–20%", 0, 20),
            ("21–44%", 20.001, 44.999),
            ("45–64%", 45, 64.999),
            ("65–74%", 65, 74.999),
            ("75–89%", 75, 89.999),
            ("90–100%", 90, 100.01),
        ]
        dist_labels = []
        dist_counts = []
        for label, lo, hi in buckets:
            dist_labels.append(label)
            cnt = db.execute(
                "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND similarity_score >= ? AND similarity_score <= ?",
                (uid, lo, hi),
            ).fetchone()[0]
            dist_counts.append(int(cnt))

        # Alert status counts
        alert_status_labels = VALID_ALERT_STATUSES
        alert_status_counts = [
            int(
                db.execute(
                    "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND alert_type = 'match' AND verification_status = ?",
                    (uid, st),
                ).fetchone()[0]
            )
            for st in alert_status_labels
        ]

        return jsonify(
            {
                "classification": {
                    "labels": ["High Similarity", "Possible Match", "No Strong Match"],
                    "data": [int(high_c), int(poss_c), int(low_c)],
                },
                "weekly": {
                    "labels": week_labels,
                    "scans": week_scans,
                    "matches": week_matches,
                },
                "distribution": {
                    "labels": dist_labels,
                    "data": dist_counts,
                },
                "alert_statuses": {
                    "labels": alert_status_labels,
                    "data": alert_status_counts,
                },
            }
        )

    @app.route("/api/notifications/summary")
    @login_required
    def api_notifications_summary():
        db = get_db()
        uid = current_user.id
        unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (uid,)).fetchone()[0]
        items = db.execute(
            "SELECT id, alert_uid, title, severity, similarity_score, platform_name, is_read, created_at FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 6",
            (uid,),
        ).fetchall()
        return jsonify({"unread_count": int(unread), "items": [dict(r) for r in items]})

    # =========================================================================
    # Reference Photo Management
    # =========================================================================
    @app.route("/reference-images", methods=["GET", "POST"])
    @login_required
    def reference_images():
        db = get_db()
        uid = current_user.id
        dirs = ensure_user_dirs(uid)

        if request.method == "POST":
            files = request.files.getlist("images")
            title_input = (request.form.get("title") or "").strip()[:120]
            description = (request.form.get("description") or "").strip()[:500]
            category = (request.form.get("category") or "Personal").strip()[:50]
            tags = (request.form.get("tags") or "").strip()[:200]

            if not files or not any(f.filename for f in files):
                flash("Please choose at least one JPG or PNG reference photograph.", "warning")
                return redirect(url_for("reference_images"))

            added = 0
            errors = []
            now = utc_now_iso()
            for idx, f in enumerate(files):
                if not f or not f.filename:
                    continue
                orig_name = secure_filename(f.filename) or "reference.jpg"
                raw = f.read()
                try:
                    meta = validate_and_inspect_bytes(raw, f.filename)
                except ImageValidationError as exc:
                    errors.append(f"{f.filename}: {exc}")
                    continue

                rel_path = f"user_{uid}/{meta['stored_filename']}"
                store_bytes("reference", rel_path, raw, meta["mime_type"])
                final_title = title_input if (title_input and len(files) == 1) else (
                    f"{title_input} #{idx + 1}" if title_input else Path_stem(orig_name)
                )
                db.execute(
                    """
                    INSERT INTO reference_images
                    (user_id, title, description, category, tags, original_filename, stored_filename, file_path,
                     file_size, width, height, mime_type, sha256_hash, phash, dhash, orb_keypoint_count, is_protected, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        uid,
                        final_title[:120],
                        description,
                        category,
                        tags,
                        orig_name,
                        meta["stored_filename"],
                        rel_path,
                        meta["file_size"],
                        meta["width"],
                        meta["height"],
                        meta["mime_type"],
                        meta["sha256_hash"],
                        meta["phash"],
                        meta["dhash"],
                        meta["orb_keypoint_count"],
                        now,
                    ),
                )
                added += 1

            db.commit()
            if added:
                flash(f"Successfully registered {added} reference photograph(s) with pHash, dHash & ORB fingerprints.", "success")
            for err in errors:
                flash(err, "danger")
            return redirect(url_for("reference_images"))

        category_filter = (request.args.get("category") or "").strip()
        search = (request.args.get("q") or "").strip()
        query = "SELECT * FROM reference_images WHERE user_id = ?"
        params = [uid]
        if category_filter:
            query += " AND category = ?"
            params.append(category_filter)
        if search:
            query += " AND (title LIKE ? OR description LIKE ? OR tags LIKE ?)"
            like = f"%{search}%"
            params.extend([like, like, like])
        query += " ORDER BY created_at DESC"
        images = db.execute(query, params).fetchall()
        categories = [
            r[0]
            for r in db.execute(
                "SELECT DISTINCT category FROM reference_images WHERE user_id = ? ORDER BY category",
                (uid,),
            ).fetchall()
        ]
        return render_template(
            "reference_images.html",
            images=images,
            categories=categories,
            active_category=category_filter,
            search=search,
        )

    @app.route("/reference-images/<int:image_id>/edit", methods=["POST"])
    @login_required
    def edit_reference_image(image_id: int):
        db = get_db()
        row = db.execute("SELECT id FROM reference_images WHERE id = ? AND user_id = ?", (image_id, current_user.id)).fetchone()
        if not row:
            abort(404)
        title = (request.form.get("title") or "").strip()[:120]
        description = (request.form.get("description") or "").strip()[:500]
        category = (request.form.get("category") or "Personal").strip()[:50]
        tags = (request.form.get("tags") or "").strip()[:200]
        is_protected = 1 if request.form.get("is_protected") == "on" else 0
        if not title:
            flash("Reference image title cannot be empty.", "danger")
            return redirect(url_for("reference_images"))
        db.execute(
            """
            UPDATE reference_images
            SET title = ?, description = ?, category = ?, tags = ?, is_protected = ?
            WHERE id = ? AND user_id = ?
            """,
            (title, description, category, tags, is_protected, image_id, current_user.id),
        )
        db.commit()
        flash("Reference photograph details updated.", "success")
        return redirect(url_for("reference_images"))

    @app.route("/reference-images/<int:image_id>/delete", methods=["POST"])
    @login_required
    def delete_reference_image(image_id: int):
        db = get_db()
        row = db.execute("SELECT file_path, title FROM reference_images WHERE id = ? AND user_id = ?", (image_id, current_user.id)).fetchone()
        if not row:
            abort(404)
        delete_file("reference", row["file_path"])
        db.execute("DELETE FROM reference_images WHERE id = ? AND user_id = ?", (image_id, current_user.id))
        db.commit()
        flash(f"Reference photo '{row['title']}' deleted securely.", "info")
        return redirect(url_for("reference_images"))

    # =========================================================================
    # Uploaded Photos Module (Drag & Drop + XHR Progress)
    # =========================================================================
    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload_photos():
        db = get_db()
        uid = current_user.id
        dirs = ensure_user_dirs(uid)

        if request.method == "POST":
            is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or "application/json" in request.headers.get("Accept", "")
            files = request.files.getlist("images")
            notes = (request.form.get("notes") or "").strip()[:300]
            source_label = (request.form.get("source_label") or "Manual Upload").strip()[:80]

            if not files or not any(f.filename for f in files):
                msg = "Please select at least one JPG, JPEG, or PNG image to upload."
                if is_ajax:
                    return jsonify({"ok": False, "error": msg, "uploaded": [], "errors": [msg]}), 400
                flash(msg, "warning")
                return redirect(url_for("upload_photos"))

            uploaded_items = []
            errors = []
            now = utc_now_iso()
            for f in files:
                if not f or not f.filename:
                    continue
                orig_name = secure_filename(f.filename) or "upload.jpg"
                raw = f.read()
                try:
                    meta = validate_and_inspect_bytes(raw, f.filename)
                except ImageValidationError as exc:
                    errors.append(f"{f.filename}: {exc}")
                    continue

                rel_path = f"user_{uid}/{meta['stored_filename']}"
                store_bytes("uploads", rel_path, raw, meta["mime_type"])
                cur = db.execute(
                    """
                    INSERT INTO uploaded_images
                    (user_id, original_filename, stored_filename, file_path, file_size, width, height,
                     mime_type, sha256_hash, phash, dhash, orb_keypoint_count, notes, source_label, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uid,
                        orig_name,
                        meta["stored_filename"],
                        rel_path,
                        meta["file_size"],
                        meta["width"],
                        meta["height"],
                        meta["mime_type"],
                        meta["sha256_hash"],
                        meta["phash"],
                        meta["dhash"],
                        meta["orb_keypoint_count"],
                        notes,
                        source_label,
                        now,
                    ),
                )
                uploaded_items.append(
                    {
                        "id": cur.lastrowid,
                        "filename": orig_name,
                        "size": format_file_size(meta["file_size"]),
                        "dimensions": f"{meta['width']}×{meta['height']}",
                        "phash": meta["phash"],
                        "preview_url": url_for("media_upload", image_id=cur.lastrowid),
                    }
                )
            db.commit()

            if is_ajax:
                return jsonify(
                    {
                        "ok": len(uploaded_items) > 0,
                        "uploaded": uploaded_items,
                        "errors": errors,
                        "message": f"Uploaded {len(uploaded_items)} image(s) successfully.",
                    }
                ), (200 if uploaded_items else 400)

            if uploaded_items:
                flash(f"Uploaded {len(uploaded_items)} image(s) securely. Ready for AI similarity detection.", "success")
            for err in errors:
                flash(err, "danger")
            return redirect(url_for("upload_photos"))

        uploads = db.execute(
            "SELECT * FROM uploaded_images WHERE user_id = ? ORDER BY created_at DESC",
            (uid,),
        ).fetchall()
        ref_count = db.execute("SELECT COUNT(*) FROM reference_images WHERE user_id = ?", (uid,)).fetchone()[0]
        return render_template("upload.html", uploads=uploads, ref_count=ref_count)

    @app.route("/upload/<int:image_id>/delete", methods=["POST"])
    @login_required
    def delete_uploaded_image(image_id: int):
        db = get_db()
        row = db.execute("SELECT file_path, original_filename FROM uploaded_images WHERE id = ? AND user_id = ?", (image_id, current_user.id)).fetchone()
        if not row:
            abort(404)
        delete_file("uploads", row["file_path"])
        db.execute("DELETE FROM uploaded_images WHERE id = ? AND user_id = ?", (image_id, current_user.id))
        db.commit()
        flash(f"Uploaded image '{row['original_filename']}' removed.", "info")
        return redirect(url_for("upload_photos"))

    # =========================================================================
    # AI Image Detection Engine & Results
    # =========================================================================
    @app.route("/detection")
    @login_required
    def detection():
        db = get_db()
        uid = current_user.id
        references = db.execute("SELECT * FROM reference_images WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
        uploads = db.execute("SELECT * FROM uploaded_images WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
        recent_results = db.execute(
            """
            SELECT r.*, h.verification_status
            FROM detection_results r
            LEFT JOIN detection_history h ON h.detection_result_id = r.id
            WHERE r.user_id = ?
            ORDER BY r.created_at DESC
            LIMIT 12
            """,
            (uid,),
        ).fetchall()
        preselect_upload = request.args.get("upload_id", type=int)
        preselect_ref = request.args.get("ref_id", type=int)
        return render_template(
            "detection.html",
            references=references,
            uploads=uploads,
            recent_results=recent_results,
            preselect_upload=preselect_upload,
            preselect_ref=preselect_ref,
        )

    @app.route("/api/detection/run", methods=["POST"])
    @login_required
    def api_detection_run():
        db = get_db()
        uid = current_user.id
        data = request.get_json(silent=True) or {}
        ref_ids = data.get("reference_ids") or []
        upload_ids = data.get("upload_ids") or []

        # Validate integer ID lists safely
        ref_ids = [int(i) for i in ref_ids if str(i).isdigit()]
        upload_ids = [int(i) for i in upload_ids if str(i).isdigit()]

        if not upload_ids:
            return jsonify({"ok": False, "error": "Please select at least one uploaded photo to scan."}), 400

        if ref_ids:
            placeholders = ",".join("?" for _ in ref_ids)
            ref_rows = db.execute(
                f"SELECT * FROM reference_images WHERE user_id = ? AND id IN ({placeholders})",
                [uid, *ref_ids],
            ).fetchall()
        else:
            ref_rows = db.execute("SELECT * FROM reference_images WHERE user_id = ?", (uid,)).fetchall()

        up_placeholders = ",".join("?" for _ in upload_ids)
        up_rows = db.execute(
            f"SELECT * FROM uploaded_images WHERE user_id = ? AND id IN ({up_placeholders})",
            [uid, *upload_ids],
        ).fetchall()

        if not ref_rows:
            return jsonify({"ok": False, "error": "Upload at least one reference photograph before running AI detection."}), 400
        if not up_rows:
            return jsonify({"ok": False, "error": "No valid uploaded images found for your account."}), 400

        user_row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        dirs = ensure_user_dirs(uid)
        now = utc_now_iso()
        output_results = []
        alerts_created = 0

        for up in up_rows:
            up_abs = get_local_path("uploads", up["file_path"])
            if not up_abs or not up_abs.is_file():
                continue

            for ref in ref_rows:
                ref_abs = get_local_path("reference", ref["file_path"])
                if not ref_abs or not ref_abs.is_file():
                    continue

                scan_uid = f"PG-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
                viz_filename = f"{scan_uid}.png"
                viz_abs = dirs["matches"] / viz_filename

                metrics = compare_images(ref_abs, up_abs, save_viz_path=viz_abs)
                rel_viz = f"user_{uid}/matches/{viz_filename}" if metrics["viz_saved"] else ""
                if rel_viz:
                    store_local_file("reports", rel_viz, viz_abs, "image/png")

                cur = db.execute(
                    """
                    INSERT INTO detection_results
                    (scan_uid, user_id, reference_image_id, uploaded_image_id, source_type, source_name, source_url,
                     discovered_image_path, reference_title_snapshot, uploaded_filename_snapshot,
                     phash_distance, phash_score, dhash_distance, dhash_score,
                     orb_good_matches, orb_inliers, orb_total_kp_ref, orb_total_kp_test, orb_score,
                     histogram_score, similarity_score, classification, match_visualization_path,
                     algorithm_details_json, observation, created_at)
                    VALUES (?, ?, ?, ?, 'manual_upload', ?, '', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_uid,
                        uid,
                        ref["id"],
                        up["id"],
                        up["source_label"] or "Manual Upload Comparison",
                        ref["title"],
                        up["original_filename"],
                        metrics["phash_distance"],
                        metrics["phash_score"],
                        metrics["dhash_distance"],
                        metrics["dhash_score"],
                        metrics["orb_good_matches"],
                        metrics["orb_inliers"],
                        metrics["orb_total_kp_ref"],
                        metrics["orb_total_kp_test"],
                        metrics["orb_score"],
                        metrics["histogram_score"],
                        metrics["similarity_score"],
                        metrics["classification"],
                        rel_viz,
                        metrics["algorithm_details_json"],
                        metrics["observation"],
                        now,
                    ),
                )
                det_id = cur.lastrowid

                db.execute(
                    """
                    INSERT INTO detection_history
                    (user_id, detection_result_id, scan_uid, uploaded_image_label, reference_image_label,
                     source_type, source_name, source_url, similarity_score, classification, verification_status, scanned_at)
                    VALUES (?, ?, ?, ?, ?, 'manual_upload', ?, '', ?, ?, 'Unreviewed', ?)
                    """,
                    (
                        uid,
                        det_id,
                        scan_uid,
                        up["original_filename"],
                        ref["title"],
                        up["source_label"] or "Manual Upload Comparison",
                        metrics["similarity_score"],
                        metrics["classification"],
                        now,
                    ),
                )

                alert_id = create_match_alert(
                    db,
                    user_row,
                    det_id,
                    ref["id"],
                    metrics["similarity_score"],
                    metrics["classification"],
                    up["source_label"] or "Manual Upload Comparison",
                    "",
                    "manual_upload",
                    ref["title"],
                    up["original_filename"],
                )
                if alert_id:
                    alerts_created += 1

                output_results.append(
                    {
                        "id": det_id,
                        "scan_uid": scan_uid,
                        "reference_title": ref["title"],
                        "uploaded_filename": up["original_filename"],
                        "ref_url": url_for("media_reference", image_id=ref["id"]),
                        "upload_url": url_for("media_upload", image_id=up["id"]),
                        "viz_url": url_for("media_match", result_id=det_id) if rel_viz else "",
                        "detail_url": url_for("view_result", result_id=det_id),
                        "similarity_score": metrics["similarity_score"],
                        "classification": metrics["classification"],
                        "phash_score": metrics["phash_score"],
                        "phash_distance": metrics["phash_distance"],
                        "dhash_score": metrics["dhash_score"],
                        "dhash_distance": metrics["dhash_distance"],
                        "orb_score": metrics["orb_score"],
                        "orb_good_matches": metrics["orb_good_matches"],
                        "orb_inliers": metrics["orb_inliers"],
                        "histogram_score": metrics["histogram_score"],
                        "alert_created": bool(alert_id),
                        "observation": metrics["observation"],
                    }
                )
        db.commit()
        output_results.sort(key=lambda x: x["similarity_score"], reverse=True)
        return jsonify(
            {
                "ok": True,
                "comparisons": len(output_results),
                "alerts_created": alerts_created,
                "results": output_results,
            }
        )

    @app.route("/results/<int:result_id>", methods=["GET", "POST"])
    @login_required
    def view_result(result_id: int):
        db = get_db()
        uid = current_user.id
        result = db.execute("SELECT * FROM detection_results WHERE id = ? AND user_id = ?", (result_id, uid)).fetchone()
        if not result:
            abort(404)

        if request.method == "POST":
            new_status = request.form.get("verification_status", "Under Review")
            notes = (request.form.get("reviewer_notes") or "").strip()[:1000]
            if new_status not in (*VALID_ALERT_STATUSES, "Unreviewed"):
                flash("Invalid verification status selected.", "danger")
                return redirect(url_for("view_result", result_id=result_id))

            db.execute(
                "UPDATE detection_history SET verification_status = ?, reviewer_notes = ? WHERE detection_result_id = ? AND user_id = ?",
                (new_status, notes, result_id, uid),
            )
            notif = db.execute(
                "SELECT id FROM notifications WHERE detection_result_id = ? AND user_id = ?",
                (result_id, uid),
            ).fetchone()
            if notif and new_status in VALID_ALERT_STATUSES:
                update_alert_status(db, uid, notif["id"], new_status, notes)
            db.commit()
            flash(f"Manual verification updated to '{new_status}'.", "success")
            return redirect(url_for("view_result", result_id=result_id))

        hist = db.execute(
            "SELECT * FROM detection_history WHERE detection_result_id = ? AND user_id = ?",
            (result_id, uid),
        ).fetchone()
        alert = db.execute(
            "SELECT * FROM notifications WHERE detection_result_id = ? AND user_id = ?",
            (result_id, uid),
        ).fetchone()
        try:
            details = json.loads(result["algorithm_details_json"] or "{}")
        except ValueError:
            details = {}

        return render_template(
            "results.html",
            result=result,
            hist=hist,
            alert=alert,
            details=details,
            valid_statuses=VALID_ALERT_STATUSES,
        )

    # =========================================================================
    # Website Photo Monitoring (Authorized Sources Only)
    # =========================================================================
    @app.route("/website-monitoring", methods=["GET", "POST"])
    @login_required
    def website_monitoring():
        db = get_db()
        uid = current_user.id

        if request.method == "POST":
            action = request.form.get("action", "add_source")
            if action == "add_source":
                name = (request.form.get("name") or "").strip()[:100]
                source_type = (request.form.get("source_type") or "").strip()
                target_url = (request.form.get("target_url") or "").strip()[:400]
                api_key = (request.form.get("api_key") or "").strip()
                cx = (request.form.get("search_engine_id") or "").strip()[:120]
                respect_robots = 1 if request.form.get("respect_robots_txt", "on") == "on" else 0

                spec = SOURCE_CATALOG_MAP.get(source_type)
                if not name or not spec:
                    flash("Please provide a source name and select a valid connector type.", "danger")
                    return redirect(url_for("website_monitoring"))

                status = "Ready"
                status_msg = "Authorized source configured and ready to scan."
                is_enabled = 1

                if spec["requires_target_url"]:
                    ok, reason = validate_public_http_url(target_url)
                    if not ok:
                        flash(f"Invalid target URL: {reason}", "danger")
                        return redirect(url_for("website_monitoring"))
                if spec["requires_key"] and not api_key:
                    status = "Not Configured"
                    status_msg = "API key not provided yet. Add credentials to enable scanning."
                    is_enabled = 0
                elif spec["requires_cx"] and not cx:
                    status = "Not Configured"
                    status_msg = "Search Engine ID (cx) not provided yet. Add credentials to enable scanning."
                    is_enabled = 0

                now = utc_now_iso()
                db.execute(
                    """
                    INSERT INTO monitoring_sources
                    (user_id, name, source_type, target_url, api_key_encrypted, search_engine_id, key_hint,
                     is_enabled, status, status_message, respect_robots_txt, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uid,
                        name,
                        source_type,
                        target_url,
                        encrypt_secret(api_key),
                        cx,
                        mask_secret(api_key),
                        is_enabled,
                        status,
                        status_msg,
                        respect_robots,
                        now,
                        now,
                    ),
                )
                db.commit()
                flash(f"Monitoring source '{name}' saved ({status}).", "success")
                return redirect(url_for("website_monitoring"))

        sources = db.execute("SELECT * FROM monitoring_sources WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
        logs = db.execute(
            "SELECT * FROM monitoring_logs WHERE user_id = ? AND source_category IN ('website', 'scheduler') ORDER BY created_at DESC LIMIT 15",
            (uid,),
        ).fetchall()
        web_results = db.execute(
            """
            SELECT r.*, h.verification_status
            FROM detection_results r
            LEFT JOIN detection_history h ON h.detection_result_id = r.id
            WHERE r.user_id = ? AND r.source_type = 'website_monitor'
            ORDER BY r.created_at DESC
            LIMIT 12
            """,
            (uid,),
        ).fetchall()
        sched = get_user_scheduler_status(db, uid)
        return render_template(
            "website_monitoring.html",
            catalog=SOURCE_CATALOG,
            sources=sources,
            logs=logs,
            web_results=web_results,
            sched=sched,
        )

    @app.route("/website-monitoring/<int:source_id>/scan", methods=["POST"])
    @login_required
    def scan_website_source(source_id: int):
        db = get_db()
        uid = current_user.id
        src = db.execute("SELECT * FROM monitoring_sources WHERE id = ? AND user_id = ?", (source_id, uid)).fetchone()
        if not src:
            abort(404)
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        res = run_source_scan(db, user_row, src, run_type="manual")
        category = "success" if res["status"] == "completed" else ("warning" if res["status"] == "warning" else "info")
        flash(f"[{src['name']}] {res['message']}", category)
        return redirect(url_for("website_monitoring"))

    @app.route("/website-monitoring/<int:source_id>/toggle", methods=["POST"])
    @login_required
    def toggle_website_source(source_id: int):
        db = get_db()
        src = db.execute("SELECT id, is_enabled, name FROM monitoring_sources WHERE id = ? AND user_id = ?", (source_id, current_user.id)).fetchone()
        if not src:
            abort(404)
        new_val = 0 if src["is_enabled"] else 1
        db.execute("UPDATE monitoring_sources SET is_enabled = ?, updated_at = ? WHERE id = ? AND user_id = ?", (new_val, utc_now_iso(), source_id, current_user.id))
        db.commit()
        flash(f"Source '{src['name']}' {'enabled' if new_val else 'paused'}.", "info")
        return redirect(url_for("website_monitoring"))

    @app.route("/website-monitoring/<int:source_id>/delete", methods=["POST"])
    @login_required
    def delete_website_source(source_id: int):
        db = get_db()
        src = db.execute("SELECT name FROM monitoring_sources WHERE id = ? AND user_id = ?", (source_id, current_user.id)).fetchone()
        if not src:
            abort(404)
        db.execute("DELETE FROM monitoring_sources WHERE id = ? AND user_id = ?", (source_id, current_user.id))
        db.commit()
        flash(f"Monitoring source '{src['name']}' removed.", "info")
        return redirect(url_for("website_monitoring"))

    # =========================================================================
    # Social Media Monitoring (Official Permitted APIs Only)
    # =========================================================================
    @app.route("/social-monitoring")
    @login_required
    def social_monitoring():
        db = get_db()
        uid = current_user.id
        ensure_default_integrations(db, uid)
        db.commit()

        integrations = db.execute(
            "SELECT * FROM platform_integrations WHERE user_id = ? ORDER BY id ASC",
            (uid,),
        ).fetchall()
        social_results = db.execute(
            """
            SELECT r.*, h.verification_status
            FROM detection_results r
            LEFT JOIN detection_history h ON h.detection_result_id = r.id
            WHERE r.user_id = ? AND r.source_type = 'social_monitor'
            ORDER BY r.created_at DESC
            LIMIT 12
            """,
            (uid,),
        ).fetchall()
        logs = db.execute(
            "SELECT * FROM monitoring_logs WHERE user_id = ? AND source_category = 'social' ORDER BY created_at DESC LIMIT 12",
            (uid,),
        ).fetchall()
        return render_template(
            "social_monitoring.html",
            integrations=integrations,
            guides=PLATFORM_GUIDES,
            social_results=social_results,
            logs=logs,
        )

    @app.route("/social-monitoring/<int:integration_id>/configure", methods=["POST"])
    @login_required
    def configure_social_platform(integration_id: int):
        db = get_db()
        uid = current_user.id
        row = db.execute("SELECT * FROM platform_integrations WHERE id = ? AND user_id = ?", (integration_id, uid)).fetchone()
        if not row:
            abort(404)

        app_id = (request.form.get("app_id") or "").strip()[:120]
        account_handle = (request.form.get("account_handle") or "").strip()[:120]
        webhook_url = (request.form.get("webhook_url") or "").strip()[:400]
        new_api_key = (request.form.get("api_key") or "").strip()
        new_token = (request.form.get("access_token") or "").strip()
        is_enabled = 1 if request.form.get("is_enabled") == "on" else 0
        clear_creds = request.form.get("clear_credentials") == "1"

        if clear_creds:
            db.execute(
                """
                UPDATE platform_integrations
                SET app_id = '', api_key_encrypted = '', access_token_encrypted = '', webhook_url = '',
                    account_handle = '', key_hint = '', is_enabled = 0,
                    connection_status = 'Integration Not Configured',
                    status_detail = 'Credentials cleared. Integration is not configured.', updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (utc_now_iso(), integration_id, uid),
            )
            db.commit()
            flash(f"Cleared stored credentials for {row['display_name']}.", "info")
            return redirect(url_for("social_monitoring"))

        if webhook_url:
            ok, reason = validate_public_http_url(webhook_url)
            if not ok:
                flash(f"Invalid webhook URL: {reason}", "danger")
                return redirect(url_for("social_monitoring"))

        api_key_enc = encrypt_secret(new_api_key) if new_api_key else row["api_key_encrypted"]
        token_enc = encrypt_secret(new_token) if new_token else row["access_token_encrypted"]
        hint = mask_secret(new_token or new_api_key) if (new_token or new_api_key) else row["key_hint"]

        has_creds = bool(api_key_enc or token_enc or webhook_url)
        conn_status = "Configured - Pending Verification" if has_creds else "Integration Not Configured"
        detail = (
            "Credentials stored encrypted at rest. Click 'Test Connection' to verify official API access."
            if has_creds
            else "Required API credentials have not been provided."
        )

        db.execute(
            """
            UPDATE platform_integrations
            SET app_id = ?, account_handle = ?, webhook_url = ?, api_key_encrypted = ?, access_token_encrypted = ?,
                key_hint = ?, is_enabled = ?, connection_status = ?, status_detail = ?, updated_at = ?
            WHERE id = ? AND user_id = ?
            """,
            (app_id, account_handle, webhook_url, api_key_enc, token_enc, hint, is_enabled if has_creds else 0, conn_status, detail, utc_now_iso(), integration_id, uid),
        )
        db.commit()
        flash(f"{row['display_name']} integration configuration saved ({conn_status}).", "success")
        return redirect(url_for("social_monitoring"))

    @app.route("/social-monitoring/<int:integration_id>/test", methods=["POST"])
    @login_required
    def test_social_platform(integration_id: int):
        db = get_db()
        uid = current_user.id
        row = db.execute("SELECT * FROM platform_integrations WHERE id = ? AND user_id = ?", (integration_id, uid)).fetchone()
        if not row:
            abort(404)
        status, message = test_platform_connection(row)
        db.execute(
            "UPDATE platform_integrations SET connection_status = ?, status_detail = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (status, message, utc_now_iso(), integration_id, uid),
        )
        db.commit()
        flash(f"[{row['display_name']}] {status}: {message}", "success" if status == "Connected" else "warning")
        return redirect(url_for("social_monitoring"))

    @app.route("/social-monitoring/<int:integration_id>/scan", methods=["POST"])
    @login_required
    def scan_social_platform(integration_id: int):
        db = get_db()
        uid = current_user.id
        row = db.execute("SELECT * FROM platform_integrations WHERE id = ? AND user_id = ?", (integration_id, uid)).fetchone()
        if not row:
            abort(404)
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        res = run_social_scan(db, user_row, row, run_type="manual")
        category = "success" if res["status"] == "completed" else "info"
        flash(f"[{row['display_name']}] {res['message']}", category)
        return redirect(url_for("social_monitoring"))

    # =========================================================================
    # Automatic Monitoring Scheduler Controls
    # =========================================================================
    @app.route("/monitoring/scheduler", methods=["POST"])
    @login_required
    def update_scheduler():
        db = get_db()
        uid = current_user.id
        action = request.form.get("action", "save")

        if action == "run_now":
            user_row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            res = run_user_monitoring_cycle(db, user_row, run_type="manual")
            flash(res["message"], "success" if res["status"] == "completed" else "info")
            return redirect(request.referrer or url_for("website_monitoring"))

        enabled = 1 if request.form.get("monitoring_enabled") == "on" else 0
        try:
            freq = int(request.form.get("monitoring_frequency_minutes", 60))
            if freq not in (15, 30, 60, 180, 360, 720, 1440):
                freq = 60
        except ValueError:
            freq = 60

        db.execute(
            "UPDATE users SET monitoring_enabled = ?, monitoring_frequency_minutes = ?, updated_at = ? WHERE id = ?",
            (enabled, freq, utc_now_iso(), uid),
        )
        db.commit()
        flash(
            f"Automatic background monitoring {'enabled' if enabled else 'disabled'} (every {freq} min).",
            "success" if enabled else "info",
        )
        return redirect(request.referrer or url_for("website_monitoring"))

    # =========================================================================
    # Alerts & Notifications
    # =========================================================================
    @app.route("/alerts")
    @login_required
    def alerts():
        db = get_db()
        uid = current_user.id
        status_filter = (request.args.get("status") or "").strip()
        type_filter = (request.args.get("type") or "").strip()

        query = """
            SELECT n.*,
                   r.reference_image_id AS det_ref_id,
                   r.uploaded_image_id AS det_up_id,
                   r.discovered_image_path AS det_disc_path,
                   r.reference_title_snapshot,
                   r.uploaded_filename_snapshot,
                   r.classification
            FROM notifications n
            LEFT JOIN detection_results r ON r.id = n.detection_result_id
            WHERE n.user_id = ?
        """
        params = [uid]
        if status_filter:
            query += " AND n.verification_status = ?"
            params.append(status_filter)
        if type_filter:
            query += " AND n.alert_type = ?"
            params.append(type_filter)
        query += " ORDER BY n.created_at DESC"

        alert_rows = db.execute(query, params).fetchall()
        counts = {
            "total": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ?", (uid,)).fetchone()[0],
            "unread": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (uid,)).fetchone()[0],
            "new": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND verification_status = 'New Alert'", (uid,)).fetchone()[0],
            "review": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND verification_status = 'Under Review'", (uid,)).fetchone()[0],
            "verified": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND verification_status = 'Verified Match'", (uid,)).fetchone()[0],
        }
        return render_template(
            "alerts.html",
            alerts=alert_rows,
            counts=counts,
            valid_statuses=VALID_ALERT_STATUSES,
            status_filter=status_filter,
            type_filter=type_filter,
        )

    @app.route("/alerts/<int:alert_id>/status", methods=["POST"])
    @login_required
    def change_alert_status(alert_id: int):
        db = get_db()
        new_status = request.form.get("verification_status", "Under Review")
        notes = (request.form.get("reviewer_notes") or "").strip()[:1000]
        if update_alert_status(db, current_user.id, alert_id, new_status, notes):
            flash(f"Alert updated to '{new_status}'.", "success")
        else:
            flash("Could not update alert status.", "danger")
        return redirect(request.referrer or url_for("alerts"))

    @app.route("/alerts/mark-all-read", methods=["POST"])
    @login_required
    def mark_all_alerts_read():
        db = get_db()
        db.execute("UPDATE notifications SET is_read = 1, updated_at = ? WHERE user_id = ?", (utc_now_iso(), current_user.id))
        db.commit()
        flash("All notifications marked as read.", "info")
        return redirect(request.referrer or url_for("alerts"))

    @app.route("/alerts/<int:alert_id>/delete", methods=["POST"])
    @login_required
    def delete_alert(alert_id: int):
        db = get_db()
        db.execute("DELETE FROM notifications WHERE id = ? AND user_id = ?", (alert_id, current_user.id))
        db.commit()
        flash("Notification deleted.", "info")
        return redirect(request.referrer or url_for("alerts"))

    # =========================================================================
    # Detection History (Search, Filter, Sort, Pagination, CSV Export)
    # =========================================================================
    @app.route("/history")
    @login_required
    def history():
        db = get_db()
        uid = current_user.id
        search = (request.args.get("q") or "").strip()
        classification = (request.args.get("classification") or "").strip()
        status = (request.args.get("status") or "").strip()
        source_type = (request.args.get("source_type") or "").strip()
        sort_by = request.args.get("sort", "newest")
        page = max(1, request.args.get("page", 1, type=int))
        per_page = 10

        where_clauses = ["h.user_id = ?"]
        params = [uid]
        if search:
            where_clauses.append("(h.scan_uid LIKE ? OR h.reference_image_label LIKE ? OR h.uploaded_image_label LIKE ? OR h.source_name LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        if classification:
            where_clauses.append("h.classification = ?")
            params.append(classification)
        if status:
            where_clauses.append("h.verification_status = ?")
            params.append(status)
        if source_type:
            where_clauses.append("h.source_type = ?")
            params.append(source_type)

        where_sql = " AND ".join(where_clauses)
        order_map = {
            "newest": "h.scanned_at DESC",
            "oldest": "h.scanned_at ASC",
            "score_high": "h.similarity_score DESC",
            "score_low": "h.similarity_score ASC",
        }
        order_sql = order_map.get(sort_by, "h.scanned_at DESC")

        total = db.execute(f"SELECT COUNT(*) FROM detection_history h WHERE {where_sql}", params).fetchone()[0]
        total_pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, total_pages)
        offset = (page - 1) * per_page

        rows = db.execute(
            f"""
            SELECT h.*, r.reference_image_id, r.uploaded_image_id, r.discovered_image_path
            FROM detection_history h
            JOIN detection_results r ON r.id = h.detection_result_id
            WHERE {where_sql}
            ORDER BY {order_sql}
            LIMIT ? OFFSET ?
            """,
            [*params, per_page, offset],
        ).fetchall()

        return render_template(
            "history.html",
            records=rows,
            total=total,
            page=page,
            total_pages=total_pages,
            search=search,
            classification=classification,
            status=status,
            source_type=source_type,
            sort_by=sort_by,
            valid_statuses=["Unreviewed", *VALID_ALERT_STATUSES],
        )

    @app.route("/history/export-csv")
    @login_required
    def export_history_csv():
        db = get_db()
        rows = db.execute(
            """
            SELECT scan_uid, reference_image_label, uploaded_image_label, source_name,
                   source_url, similarity_score, classification, verification_status, scanned_at
            FROM detection_history
            WHERE user_id = ?
            ORDER BY scanned_at DESC
            """,
            (current_user.id,),
        ).fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Scan ID", "Reference Image", "Compared Image", "Source", "Source URL", "Similarity %", "Classification", "Verification Status", "Scanned At (UTC)"])
        for r in rows:
            writer.writerow(list(r))
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=photo_guard_detection_history.csv"},
        )

    @app.route("/history/<int:detection_result_id>/delete", methods=["POST"])
    @login_required
    def delete_history_record(detection_result_id: int):
        db = get_db()
        row = db.execute(
            "SELECT match_visualization_path, discovered_image_path, scan_uid FROM detection_results WHERE id = ? AND user_id = ?",
            (detection_result_id, current_user.id),
        ).fetchone()
        if not row:
            abort(404)
        delete_file("reports", row["match_visualization_path"])
        delete_file("reports", row["discovered_image_path"])
        db.execute("DELETE FROM detection_results WHERE id = ? AND user_id = ?", (detection_result_id, current_user.id))
        db.commit()
        flash(f"Detection record {row['scan_uid']} deleted.", "info")
        return redirect(request.referrer or url_for("history"))

    # =========================================================================
    # PDF Report Generation & Downloads
    # =========================================================================
    @app.route("/reports")
    @login_required
    def reports():
        db = get_db()
        uid = current_user.id
        generated = db.execute(
            """
            SELECT g.*, r.scan_uid, r.similarity_score, r.classification
            FROM generated_reports g
            LEFT JOIN detection_results r ON r.id = g.detection_result_id
            WHERE g.user_id = ?
            ORDER BY g.created_at DESC
            """,
            (uid,),
        ).fetchall()
        available_scans = db.execute(
            """
            SELECT r.id, r.scan_uid, r.reference_title_snapshot, r.uploaded_filename_snapshot,
                   r.similarity_score, r.classification, r.created_at
            FROM detection_results r
            WHERE r.user_id = ?
            ORDER BY r.created_at DESC
            LIMIT 40
            """,
            (uid,),
        ).fetchall()
        return render_template("reports.html", reports=generated, available_scans=available_scans)

    @app.route("/reports/generate/<int:result_id>", methods=["POST"])
    @login_required
    def generate_pdf(result_id: int):
        db = get_db()
        uid = current_user.id
        det = db.execute("SELECT * FROM detection_results WHERE id = ? AND user_id = ?", (result_id, uid)).fetchone()
        if not det:
            abort(404)
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        info = generate_scan_report_pdf(db, user_row, det)
        flash(f"PDF report {info['report_uid']} generated successfully!", "success")
        return redirect(url_for("reports"))

    @app.route("/reports/generate-summary", methods=["POST"])
    @login_required
    def generate_summary_pdf():
        db = get_db()
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
        info = generate_summary_report_pdf(db, user_row)
        flash(f"Executive summary report {info['report_uid']} is ready for download.", "success")
        return redirect(url_for("reports"))

    @app.route("/reports/download/<int:report_id>")
    @login_required
    def download_pdf(report_id: int):
        db = get_db()
        row = db.execute(
            "SELECT filename, file_path FROM generated_reports WHERE id = ? AND user_id = ?",
            (report_id, current_user.id),
        ).fetchone()
        if not row:
            abort(404)
        full_path = get_local_path("reports", row["file_path"])
        if not full_path or not full_path.is_file():
            flash("Report PDF file could not be found in storage.", "danger")
            return redirect(url_for("reports"))
        db.execute("UPDATE generated_reports SET download_count = download_count + 1 WHERE id = ?", (report_id,))
        db.commit()
        return send_file(str(full_path), as_attachment=True, download_name=row["filename"], mimetype="application/pdf")

    @app.route("/reports/<int:report_id>/delete", methods=["POST"])
    @login_required
    def delete_pdf(report_id: int):
        db = get_db()
        row = db.execute("SELECT file_path, report_uid FROM generated_reports WHERE id = ? AND user_id = ?", (report_id, current_user.id)).fetchone()
        if not row:
            abort(404)
        delete_file("reports", row["file_path"])
        db.execute("DELETE FROM generated_reports WHERE id = ? AND user_id = ?", (report_id, current_user.id))
        db.commit()
        flash(f"Report {row['report_uid']} removed.", "info")
        return redirect(url_for("reports"))

    return app


def Path_stem(filename: str) -> str:
    base = filename.rsplit(".", 1)[0] if "." in filename else filename
    return base.replace("_", " ").replace("-", " ").strip().title() or "Reference Photo"


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=Config.PORT, debug=Config.DEBUG, use_reloader=Config.DEBUG)

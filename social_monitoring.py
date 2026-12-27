import secrets
import time
import requests

from alert_manager import create_match_alert
from auth import decrypt_secret, ensure_user_dirs
from config import Config
from database import utc_now_iso
from storage import get_local_path, store_local_file
from image_matching import ImageValidationError, compare_images, save_validated_image, validate_and_inspect_bytes
from website_monitoring import safe_download_image, validate_public_http_url


PLATFORM_GUIDES = {
    "instagram": {
        "icon": "bi-instagram",
        "color": "#e1306c",
        "api_name": "Meta Graph API (Instagram)",
        "docs_url": "https://developers.facebook.com/docs/instagram-api/",
        "requires_app_id": True,
        "requires_api_key": False,
        "requires_token": True,
        "requires_webhook": False,
        "steps": [
            "Register a developer app at developers.facebook.com and add the Instagram Graph API product.",
            "Link an authorized Instagram Business or Creator account to a Facebook Page you manage.",
            "Generate a long-lived User or Page Access Token with scopes: instagram_basic, pages_show_list.",
            "Enter the App ID, Access Token, and authorized account handle below.",
        ],
        "limitation": "Only monitors media accessible via the authorized Instagram Business/Creator API account. Private accounts and unauthorized scraping are strictly unsupported.",
    },
    "facebook": {
        "icon": "bi-facebook",
        "color": "#1877f2",
        "api_name": "Meta Graph API (Facebook Pages)",
        "docs_url": "https://developers.facebook.com/docs/graph-api/",
        "requires_app_id": True,
        "requires_api_key": False,
        "requires_token": True,
        "requires_webhook": False,
        "steps": [
            "Create a Meta Developer App and request pages_read_engagement and pages_show_list permissions.",
            "Generate a Page Access Token for the authorized Page you wish to monitor.",
            "Configure the App ID and token below and run Test Connection.",
        ],
        "limitation": "Personal Facebook profiles are restricted by Meta platform policies and cannot be automatically monitored.",
    },
    "youtube": {
        "icon": "bi-youtube",
        "color": "#ff3b5c",
        "api_name": "YouTube Data API v3",
        "docs_url": "https://developers.google.com/youtube/v3",
        "requires_app_id": False,
        "requires_api_key": True,
        "requires_token": False,
        "requires_webhook": False,
        "steps": [
            "Open Google Cloud Console and enable YouTube Data API v3.",
            "Create an API key restricted to YouTube Data API v3.",
            "Paste the API key below. When active, searches public video thumbnails matching your reference titles/tags.",
        ],
        "limitation": "Subject to Google daily quota limits. Compares video thumbnails rather than full video frames.",
    },
    "pinterest": {
        "icon": "bi-pinterest",
        "color": "#e60023",
        "api_name": "Pinterest API v5",
        "docs_url": "https://developers.pinterest.com/",
        "requires_app_id": True,
        "requires_api_key": False,
        "requires_token": True,
        "requires_webhook": False,
        "steps": [
            "Register an app in the Pinterest Developer Portal and request API v5 access.",
            "Generate an OAuth 2.0 access token with pins:read and boards:read scopes.",
            "Save the credentials below and run Test Connection.",
        ],
        "limitation": "Access is limited to approved developer apps and authorized boards/pins.",
    },
    "x_twitter": {
        "icon": "bi-twitter-x",
        "color": "#cbd5e1",
        "api_name": "X API v2",
        "docs_url": "https://developer.x.com/en/docs/x-api",
        "requires_app_id": False,
        "requires_api_key": False,
        "requires_token": True,
        "requires_webhook": False,
        "steps": [
            "Open the X Developer Portal and create a Project with an eligible access tier.",
            "Generate a Bearer Token and enter it below.",
            "If your tier lacks recent search permissions, status will display Access Unavailable.",
        ],
        "limitation": "Free API tiers restrict media search endpoints; requires an eligible paid tier for automated media discovery.",
    },
    "custom_webhook": {
        "icon": "bi-plug",
        "color": "#00d4ff",
        "api_name": "Authorized JSON Media Feed / Webhook",
        "docs_url": "",
        "requires_app_id": False,
        "requires_api_key": True,
        "requires_token": False,
        "requires_webhook": True,
        "steps": [
            "Provide an HTTPS endpoint returning JSON: {\"images\": [{\"url\": \"...\", \"source_url\": \"...\", \"title\": \"...\"}]}.",
            "Optionally supply an API key sent via Authorization: Bearer header.",
            "Click Test Connection to verify the endpoint responds cleanly.",
        ],
        "limitation": "Only connects to endpoints you own or have explicit authorization to query.",
    },
}


def test_platform_connection(integration_row) -> tuple[str, str]:
    """Tests credentials against the real official API endpoint. Never fakes success."""
    platform = integration_row["platform"]
    api_key = decrypt_secret(integration_row["api_key_encrypted"])
    access_token = decrypt_secret(integration_row["access_token_encrypted"])
    webhook_url = (integration_row["webhook_url"] or "").strip()

    try:
        if platform == "youtube":
            if not api_key:
                return "Integration Not Configured", "YouTube Data API v3 key is not configured."
            r = requests.get(
                "https://www.googleapis.com/youtube/v3/search",
                params={"part": "snippet", "type": "video", "maxResults": 1, "q": "photography", "key": api_key},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code == 200:
                return "Connected", "Verified connection to YouTube Data API v3."
            if r.status_code in (401, 403):
                return "Access Unavailable", f"YouTube API denied access (HTTP {r.status_code}). Check key restrictions or quota."
            return "Error", f"YouTube API returned HTTP {r.status_code}."

        if platform in ("instagram", "facebook"):
            if not access_token:
                return "Integration Not Configured", "Meta Graph API access token is not configured."
            r = requests.get(
                "https://graph.facebook.com/v21.0/me",
                params={"fields": "id,name", "access_token": access_token},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code == 200:
                data = r.json()
                return "Connected", f"Authenticated via Meta Graph API as '{data.get('name', 'Authorized Account')}'."
            if r.status_code in (400, 401, 403):
                return "Access Unavailable", f"Meta Graph API rejected token or permissions (HTTP {r.status_code})."
            return "Error", f"Meta Graph API returned HTTP {r.status_code}."

        if platform == "pinterest":
            if not access_token:
                return "Integration Not Configured", "Pinterest API v5 OAuth token is not configured."
            r = requests.get(
                "https://api.pinterest.com/v5/user_account",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code == 200:
                return "Connected", "Authenticated with Pinterest API v5."
            if r.status_code in (401, 403):
                return "Access Unavailable", f"Pinterest API denied access (HTTP {r.status_code})."
            return "Error", f"Pinterest API returned HTTP {r.status_code}."

        if platform == "x_twitter":
            if not access_token:
                return "Integration Not Configured", "X API v2 Bearer Token is not configured."
            r = requests.get(
                "https://api.x.com/2/tweets/search/recent",
                params={"query": "photo", "max_results": 10},
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code == 200:
                return "Connected", "Verified X API v2 search access."
            if r.status_code in (401, 403):
                return "Access Unavailable", f"X API v2 search access unavailable on current tier (HTTP {r.status_code})."
            return "Error", f"X API returned HTTP {r.status_code}."

        if platform == "custom_webhook":
            if not webhook_url:
                return "Integration Not Configured", "No authorized webhook/feed URL configured."
            ok, reason = validate_public_http_url(webhook_url)
            if not ok:
                return "Error", reason
            headers = {"User-Agent": Config.MONITORING_USER_AGENT}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            r = requests.get(webhook_url, headers=headers, timeout=Config.HTTP_TIMEOUT_SECONDS)
            if r.status_code == 200:
                try:
                    _ = r.json()
                    return "Connected", "Authorized JSON feed responded successfully (HTTP 200)."
                except ValueError:
                    return "Error", "Endpoint responded HTTP 200 but did not return valid JSON."
            if r.status_code in (401, 403):
                return "Access Unavailable", f"Webhook rejected authentication (HTTP {r.status_code})."
            return "Error", f"Webhook returned HTTP {r.status_code}."

        return "Integration Not Configured", "Platform connector unavailable."
    except requests.RequestException as exc:
        return "Access Unavailable", f"Unable to reach official API endpoint: {exc}"


def _fetch_social_candidates(integration_row, ref_rows) -> tuple[str, list[dict], str]:
    platform = integration_row["platform"]
    api_key = decrypt_secret(integration_row["api_key_encrypted"])
    access_token = decrypt_secret(integration_row["access_token_encrypted"])
    webhook_url = (integration_row["webhook_url"] or "").strip()

    try:
        if platform == "youtube":
            if not api_key:
                return "Integration Not Configured", [], "YouTube Data API v3 key is missing."
            candidates = []
            for ref in ref_rows[:3]:
                q = (ref["tags"] or ref["title"] or "").strip()[:80]
                if not q:
                    continue
                r = requests.get(
                    "https://www.googleapis.com/youtube/v3/search",
                    params={"part": "snippet", "type": "video", "maxResults": 5, "q": q, "key": api_key},
                    timeout=Config.HTTP_TIMEOUT_SECONDS,
                )
                if r.status_code in (401, 403):
                    return "Access Unavailable", [], f"YouTube API access denied (HTTP {r.status_code})."
                if r.status_code != 200:
                    return "Error", [], f"YouTube API returned HTTP {r.status_code}."
                for item in r.json().get("items", []):
                    vid = (item.get("id") or {}).get("videoId")
                    snip = item.get("snippet") or {}
                    thumbs = snip.get("thumbnails") or {}
                    thumb = (thumbs.get("high") or thumbs.get("medium") or thumbs.get("default") or {}).get("url")
                    if thumb and vid:
                        candidates.append(
                            {
                                "url": thumb,
                                "source_url": f"https://www.youtube.com/watch?v={vid}",
                                "label": snip.get("title") or f"YouTube Video {vid}",
                            }
                        )
            return "Connected", candidates, f"Fetched {len(candidates)} public YouTube thumbnail(s)."

        if platform == "instagram":
            if not access_token:
                return "Integration Not Configured", [], "Meta Graph API access token is missing."
            r = requests.get(
                "https://graph.facebook.com/v21.0/me/media",
                params={"fields": "id,caption,media_type,media_url,permalink", "limit": 15, "access_token": access_token},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code in (400, 401, 403):
                return "Access Unavailable", [], f"Instagram Graph API access unavailable (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Instagram API returned HTTP {r.status_code}."
            candidates = []
            for item in r.json().get("data", []):
                if item.get("media_type") in ("IMAGE", "CAROUSEL_ALBUM") and item.get("media_url"):
                    candidates.append(
                        {
                            "url": item["media_url"],
                            "source_url": item.get("permalink") or "https://www.instagram.com/",
                            "label": (item.get("caption") or "Instagram Post")[:120],
                        }
                    )
            return "Connected", candidates, f"Fetched {len(candidates)} authorized Instagram image(s)."

        if platform == "facebook":
            if not access_token:
                return "Integration Not Configured", [], "Meta Page Access Token is missing."
            r = requests.get(
                "https://graph.facebook.com/v21.0/me/photos",
                params={"fields": "id,name,link,images", "type": "uploaded", "limit": 15, "access_token": access_token},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code in (400, 401, 403):
                return "Access Unavailable", [], f"Facebook Graph API access unavailable (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Facebook API returned HTTP {r.status_code}."
            candidates = []
            for item in r.json().get("data", []):
                imgs = item.get("images") or []
                if imgs and imgs[0].get("source"):
                    candidates.append(
                        {
                            "url": imgs[0]["source"],
                            "source_url": item.get("link") or "https://www.facebook.com/",
                            "label": (item.get("name") or "Facebook Page Photo")[:120],
                        }
                    )
            return "Connected", candidates, f"Fetched {len(candidates)} authorized Facebook photo(s)."

        if platform == "pinterest":
            if not access_token:
                return "Integration Not Configured", [], "Pinterest API v5 token is missing."
            r = requests.get(
                "https://api.pinterest.com/v5/pins",
                params={"page_size": 15},
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=Config.HTTP_TIMEOUT_SECONDS,
            )
            if r.status_code in (401, 403):
                return "Access Unavailable", [], f"Pinterest API access denied (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Pinterest API returned HTTP {r.status_code}."
            candidates = []
            for item in r.json().get("items", []):
                images = (item.get("media") or {}).get("images") or {}
                orig = (images.get("600x") or images.get("1200x") or {}).get("url")
                if orig:
                    candidates.append(
                        {
                            "url": orig,
                            "source_url": item.get("link") or f"https://www.pinterest.com/pin/{item.get('id', '')}/",
                            "label": (item.get("title") or "Pinterest Pin")[:120],
                        }
                    )
            return "Connected", candidates, f"Fetched {len(candidates)} authorized Pinterest pin image(s)."

        if platform == "x_twitter":
            if not access_token:
                return "Integration Not Configured", [], "X API v2 Bearer Token is missing."
            return "Access Unavailable", [], "Automated media matching requires an X API v2 tier with expansions=attachments.media_keys enabled."

        if platform == "custom_webhook":
            if not webhook_url:
                return "Integration Not Configured", [], "Webhook/feed URL is missing."
            ok, reason = validate_public_http_url(webhook_url)
            if not ok:
                return "Error", [], reason
            headers = {"User-Agent": Config.MONITORING_USER_AGENT}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            r = requests.get(webhook_url, headers=headers, timeout=Config.HTTP_TIMEOUT_SECONDS)
            if r.status_code in (401, 403):
                return "Access Unavailable", [], f"Authorized webhook rejected request (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Authorized webhook returned HTTP {r.status_code}."
            payload = r.json()
            entries = payload.get("images", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
            candidates = [
                {
                    "url": str(item["url"]),
                    "source_url": str(item.get("source_url") or webhook_url),
                    "label": str(item.get("title") or item["url"])[:120],
                }
                for item in entries[:15]
                if isinstance(item, dict) and item.get("url")
            ]
            return "Connected", candidates, f"Fetched {len(candidates)} image(s) from authorized webhook feed."

        return "Integration Not Configured", [], "Integration not configured."
    except (requests.RequestException, ValueError) as exc:
        return "Access Unavailable", [], f"API request failed: {exc}"


def run_social_scan(conn, user_row, integration_row, run_type: str = "manual") -> dict:
    t0 = time.perf_counter()
    user_id = int(user_row["id"])
    now = utc_now_iso()
    pname = integration_row["display_name"]

    ref_rows = conn.execute(
        "SELECT * FROM reference_images WHERE user_id = ? AND is_protected = 1 ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()
    if not ref_rows:
        msg = "Skipped: Upload at least one reference photo before running social media monitoring."
        duration_ms = int((time.perf_counter() - t0) * 1000)
        conn.execute(
            """
            INSERT INTO monitoring_logs
            (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
            VALUES (?, ?, 'social', ?, 'skipped', 0, 0, 0, ?, ?, ?)
            """,
            (user_id, run_type, pname, msg, duration_ms, now),
        )
        conn.commit()
        return {"status": "skipped", "items_checked": 0, "matches_found": 0, "alerts_created": 0, "message": msg}

    new_status, candidates, fetch_msg = _fetch_social_candidates(integration_row, ref_rows)
    if new_status != "Connected":
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_status = "skipped" if new_status == "Integration Not Configured" else "warning"
        conn.execute(
            "UPDATE platform_integrations SET connection_status = ?, status_detail = ?, last_sync_at = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (new_status, fetch_msg, now, now, integration_row["id"], user_id),
        )
        conn.execute(
            """
            INSERT INTO monitoring_logs
            (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
            VALUES (?, ?, 'social', ?, ?, 0, 0, 0, ?, ?, ?)
            """,
            (user_id, run_type, pname, log_status, fetch_msg, duration_ms, now),
        )
        conn.commit()
        return {"status": log_status, "items_checked": 0, "matches_found": 0, "alerts_created": 0, "message": fetch_msg}

    dirs = ensure_user_dirs(user_id)
    items_checked = 0
    matches_found = 0
    alerts_created = 0

    for cand in candidates:
        raw, fname, _ = safe_download_image(cand["url"])
        if not raw:
            continue
        try:
            meta = validate_and_inspect_bytes(raw, fname or "social.jpg")
        except ImageValidationError:
            continue

        items_checked += 1
        disc_path = save_validated_image(raw, dirs["discovered"], meta["stored_filename"])
        rel_disc_path = f"user_{user_id}/discovered/{meta['stored_filename']}"
        keep_discovered = False

        for ref in ref_rows:
            ref_abs = get_local_path("reference", ref["file_path"])
            if not ref_abs or not ref_abs.is_file():
                continue
            scan_uid = f"SOC-{secrets.token_hex(3).upper()}"
            viz_filename = f"{scan_uid}.png"
            viz_abs = dirs["matches"] / viz_filename
            metrics = compare_images(ref_abs, disc_path, save_viz_path=viz_abs)
            if metrics["classification"] == "No Strong Match":
                if viz_abs.exists():
                    viz_abs.unlink(missing_ok=True)
                continue

            keep_discovered = True
            matches_found += 1
            rel_viz = f"user_{user_id}/matches/{viz_filename}" if metrics["viz_saved"] else ""
            if rel_viz:
                store_local_file("reports", rel_viz, viz_abs, "image/png")

            cur = conn.execute(
                """
                INSERT INTO detection_results
                (scan_uid, user_id, reference_image_id, uploaded_image_id, source_type, source_name, source_url,
                 discovered_image_path, reference_title_snapshot, uploaded_filename_snapshot,
                 phash_distance, phash_score, dhash_distance, dhash_score,
                 orb_good_matches, orb_inliers, orb_total_kp_ref, orb_total_kp_test, orb_score,
                 histogram_score, similarity_score, classification, match_visualization_path,
                 algorithm_details_json, observation, created_at)
                VALUES (?, ?, ?, NULL, 'social_monitor', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_uid,
                    user_id,
                    ref["id"],
                    pname,
                    cand["source_url"],
                    rel_disc_path,
                    ref["title"],
                    cand["label"][:180],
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
            conn.execute(
                """
                INSERT INTO detection_history
                (user_id, detection_result_id, scan_uid, uploaded_image_label, reference_image_label,
                 source_type, source_name, source_url, similarity_score, classification, verification_status, scanned_at)
                VALUES (?, ?, ?, ?, ?, 'social_monitor', ?, ?, ?, ?, 'Unreviewed', ?)
                """,
                (
                    user_id,
                    det_id,
                    scan_uid,
                    cand["label"][:180],
                    ref["title"],
                    pname,
                    cand["source_url"],
                    metrics["similarity_score"],
                    metrics["classification"],
                    now,
                ),
            )
            if create_match_alert(
                conn,
                user_row,
                det_id,
                ref["id"],
                metrics["similarity_score"],
                metrics["classification"],
                pname,
                cand["source_url"],
                "social_monitor",
                ref["title"],
                cand["label"][:120],
            ):
                alerts_created += 1

        if keep_discovered:
            store_local_file("reports", rel_disc_path, disc_path, meta["mime_type"])
        elif disc_path.exists():
            disc_path.unlink(missing_ok=True)

    duration_ms = int((time.perf_counter() - t0) * 1000)
    summary = (
        f"Checked {items_checked} authorized {pname} image(s); "
        f"found {matches_found} possible match(es), created {alerts_created} new alert(s)."
    )
    conn.execute(
        "UPDATE platform_integrations SET connection_status = 'Connected', status_detail = ?, last_sync_at = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        (summary, now, now, integration_row["id"], user_id),
    )
    conn.execute(
        """
        INSERT INTO monitoring_logs
        (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
        VALUES (?, ?, 'social', ?, 'completed', ?, ?, ?, ?, ?, ?)
        """,
        (user_id, run_type, pname, items_checked, matches_found, alerts_created, summary, duration_ms, now),
    )
    conn.commit()
    return {
        "status": "completed",
        "items_checked": items_checked,
        "matches_found": matches_found,
        "alerts_created": alerts_created,
        "message": summary,
    }

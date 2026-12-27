import ipaddress
import secrets
import socket
import time
import urllib.robotparser
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests

from alert_manager import create_match_alert
from auth import decrypt_secret, ensure_user_dirs
from config import Config
from database import utc_now_iso
from storage import get_local_path, store_local_file
from image_matching import ImageValidationError, compare_images, save_validated_image, validate_and_inspect_bytes


SOURCE_CATALOG = [
    {
        "type": "google_cse",
        "name": "Google Custom Search JSON API",
        "requires_key": True,
        "requires_cx": True,
        "requires_target_url": False,
        "description": "Searches indexed public images matching your reference titles/tags via Google's official Custom Search API.",
        "setup_guide": [
            "Open Google Cloud Console and enable the Custom Search API.",
            "Create an API key restricted to the Custom Search API.",
            "Create a Programmable Search Engine (cse.google.com), enable Image Search, and copy the Search Engine ID (cx).",
            "Paste both credentials below — keys are encrypted at rest and never exposed in plain text.",
        ],
    },
    {
        "type": "bing_visual",
        "name": "Bing Image Search API v7",
        "requires_key": True,
        "requires_cx": False,
        "requires_target_url": False,
        "description": "Queries Microsoft Bing's authorized Image Search API for public images matching reference metadata.",
        "setup_guide": [
            "Create a Bing Search v7 resource in Azure Portal.",
            "Copy one of the generated subscription keys (Ocp-Apim-Subscription-Key).",
            "Add the key below. Free/expired keys will honestly display Access Unavailable.",
        ],
    },
    {
        "type": "serpapi",
        "name": "SerpApi Reverse Image Search",
        "requires_key": True,
        "requires_cx": False,
        "requires_target_url": False,
        "description": "Connector for SerpApi's authorized Google Images / Lens search endpoint within your API quota.",
        "setup_guide": [
            "Create a SerpApi account and copy your private API key.",
            "Enter the API key below to query public image results matching your registered photo descriptors.",
        ],
    },
    {
        "type": "custom_public_url",
        "name": "Permitted Public Webpage Monitor",
        "requires_key": False,
        "requires_cx": False,
        "requires_target_url": True,
        "description": "Checks a specific publicly accessible webpage you own or have permission to monitor (respects robots.txt).",
        "setup_guide": [
            "Enter a single public HTTP(S) webpage URL (private/internal IP addresses are blocked for security).",
            "The monitor checks robots.txt before reading public <img> and OpenGraph image tags.",
            "Permitted candidate images are downloaded safely and compared via pHash, dHash, and ORB.",
        ],
    },
    {
        "type": "authorized_feed",
        "name": "Authorized JSON Image Feed",
        "requires_key": False,
        "requires_cx": False,
        "requires_target_url": True,
        "description": "Reads an approved JSON feed containing public image URLs (format: {\"images\": [{\"url\": \"...\", \"source_url\": \"...\"}]}).",
        "setup_guide": [
            "Provide the HTTPS URL of your authorized partner or internal monitoring feed.",
            "Optionally supply a Bearer API key if the endpoint requires token authentication.",
        ],
    },
]

SOURCE_CATALOG_MAP = {item["type"]: item for item in SOURCE_CATALOG}


class _ImageTagParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.candidates = []
        self._seen = set()

    def _add(self, raw_url: str, label: str = ""):
        if not raw_url or raw_url.startswith("data:"):
            return
        full_url = urljoin(self.base_url, raw_url.strip())
        if full_url not in self._seen and full_url.startswith(("http://", "https://")):
            self._seen.add(full_url)
            self.candidates.append({"url": full_url, "source_url": self.base_url, "label": label or full_url})

    def handle_starttag(self, tag, attrs):
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "img":
            src = attr_map.get("src") or attr_map.get("data-src") or ""
            if src:
                self._add(src, attr_map.get("alt", ""))
        elif tag.lower() == "meta":
            prop = (attr_map.get("property") or attr_map.get("name") or "").lower()
            if prop in ("og:image", "twitter:image"):
                self._add(attr_map.get("content", ""), f"OpenGraph image ({prop})")


def validate_public_http_url(url: str) -> tuple[bool, str]:
    """Blocks non-HTTP(S) schemes and private/loopback/reserved IP ranges (SSRF guard)."""
    clean = (url or "").strip()
    if not clean:
        return False, "URL is required."
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https"):
        return False, "Only http:// and https:// URLs are permitted."
    hostname = parsed.hostname
    if not hostname:
        return False, "URL must contain a valid hostname."
    if hostname.lower() in ("localhost", "localhost.localdomain"):
        return False, "Localhost and internal addresses are blocked for security."

    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False, f"Hostname '{hostname}' could not be resolved."

    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, "Invalid resolved IP address."
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False, "Private, loopback, or reserved network addresses are blocked."
    return True, ""


def check_robots_allowed(url: str) -> tuple[bool, str]:
    try:
        parsed = urlparse(url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        resp = requests.get(
            robots_url,
            timeout=5,
            headers={"User-Agent": Config.MONITORING_USER_AGENT},
            allow_redirects=False,
        )
        if resp.status_code in (404, 410):
            return True, "No robots.txt restrictions found."
        if resp.status_code != 200:
            return True, f"robots.txt returned HTTP {resp.status_code}; proceeding conservatively."
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(resp.text.splitlines())
        allowed = rp.can_fetch(Config.MONITORING_USER_AGENT, url) and rp.can_fetch("*", url)
        if not allowed:
            return False, "Access disallowed by site robots.txt policy."
        return True, "Permitted by robots.txt."
    except Exception:
        return True, "robots.txt check unreachable; single permitted page request only."


def safe_download_image(url: str) -> tuple[Optional[bytes], Optional[str], str]:
    ok, reason = validate_public_http_url(url)
    if not ok:
        return None, None, reason

    try:
        with requests.get(
            url,
            timeout=Config.HTTP_TIMEOUT_SECONDS,
            headers={"User-Agent": Config.MONITORING_USER_AGENT},
            stream=True,
            allow_redirects=True,
        ) as resp:
            final_ok, final_reason = validate_public_http_url(resp.url)
            if not final_ok:
                return None, None, f"Redirect blocked: {final_reason}"
            if resp.status_code != 200:
                return None, None, f"HTTP {resp.status_code}"
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if ctype and not any(t in ctype for t in ("image/jpeg", "image/jpg", "image/png", "octet-stream")):
                return None, None, f"Unsupported Content-Type ({ctype})"

            chunks = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                total += len(chunk)
                if total > Config.MAX_REMOTE_IMAGE_BYTES:
                    return None, None, "Image exceeds remote download size limit (5 MB)."
                chunks.append(chunk)
            raw = b"".join(chunks)
            ext = "png" if "png" in ctype or url.lower().split("?")[0].endswith(".png") else "jpg"
            return raw, f"remote_image.{ext}", ""
    except requests.RequestException as exc:
        return None, None, f"Download error: {exc}"


def _fetch_candidates_for_source(source_row, ref_rows) -> tuple[str, list[dict], str]:
    """
    Returns (status_label, candidates_list, message).
    Honest: never fabricates results when credentials are missing or API denies access.
    """
    stype = source_row["source_type"]
    api_key = decrypt_secret(source_row["api_key_encrypted"])
    target_url = (source_row["target_url"] or "").strip()
    cx = (source_row["search_engine_id"] or "").strip()

    if stype == "google_cse":
        if not api_key or not cx:
            return "Not Configured", [], "Google Custom Search requires both an API Key and Search Engine ID (cx)."
        candidates = []
        for ref in ref_rows[:3]:
            query = (ref["tags"] or ref["title"] or "").strip()[:80]
            if not query:
                continue
            try:
                r = requests.get(
                    "https://www.googleapis.com/customsearch/v1",
                    params={"key": api_key, "cx": cx, "q": query, "searchType": "image", "num": 5},
                    timeout=Config.HTTP_TIMEOUT_SECONDS,
                )
                if r.status_code in (401, 403):
                    return "Access Unavailable", [], f"Google Custom Search rejected credentials (HTTP {r.status_code}). Check API key, billing, and quota."
                if r.status_code != 200:
                    return "Error", [], f"Google Custom Search returned HTTP {r.status_code}."
                data = r.json()
                for item in data.get("items", [])[:5]:
                    link = item.get("link") or ""
                    ctx = (item.get("image") or {}).get("contextLink") or link
                    if link:
                        candidates.append({"url": link, "source_url": ctx, "label": item.get("title") or link})
            except requests.RequestException as exc:
                return "Error", [], f"Network error contacting Google Custom Search: {exc}"
        return "Active", candidates, f"Retrieved {len(candidates)} candidate image link(s) from Google Custom Search."

    if stype == "bing_visual":
        if not api_key:
            return "Not Configured", [], "Bing Image Search API v7 requires an Azure subscription key."
        candidates = []
        for ref in ref_rows[:3]:
            query = (ref["tags"] or ref["title"] or "").strip()[:80]
            if not query:
                continue
            try:
                r = requests.get(
                    "https://api.bing.microsoft.com/v7.0/images/search",
                    params={"q": query, "count": 5},
                    headers={"Ocp-Apim-Subscription-Key": api_key},
                    timeout=Config.HTTP_TIMEOUT_SECONDS,
                )
                if r.status_code in (401, 403):
                    return "Access Unavailable", [], f"Bing API rejected subscription key (HTTP {r.status_code})."
                if r.status_code != 200:
                    return "Error", [], f"Bing Image Search returned HTTP {r.status_code}."
                for item in r.json().get("value", [])[:5]:
                    img_url = item.get("contentUrl") or item.get("thumbnailUrl") or ""
                    page_url = item.get("hostPageUrl") or img_url
                    if img_url:
                        candidates.append({"url": img_url, "source_url": page_url, "label": item.get("name") or img_url})
            except requests.RequestException as exc:
                return "Error", [], f"Network error contacting Bing API: {exc}"
        return "Active", candidates, f"Retrieved {len(candidates)} candidate image link(s) from Bing Image Search."

    if stype == "serpapi":
        if not api_key:
            return "Not Configured", [], "SerpApi connector requires a valid SerpApi API key."
        candidates = []
        for ref in ref_rows[:2]:
            query = (ref["tags"] or ref["title"] or "").strip()[:80]
            if not query:
                continue
            try:
                r = requests.get(
                    "https://serpapi.com/search.json",
                    params={"engine": "google_images", "q": query, "api_key": api_key, "num": 5},
                    timeout=Config.HTTP_TIMEOUT_SECONDS,
                )
                if r.status_code in (401, 403):
                    return "Access Unavailable", [], f"SerpApi denied access (HTTP {r.status_code})."
                if r.status_code != 200:
                    return "Error", [], f"SerpApi returned HTTP {r.status_code}."
                for item in r.json().get("images_results", [])[:5]:
                    img_url = item.get("original") or item.get("thumbnail") or ""
                    page_url = item.get("link") or img_url
                    if img_url:
                        candidates.append({"url": img_url, "source_url": page_url, "label": item.get("title") or img_url})
            except requests.RequestException as exc:
                return "Error", [], f"Network error contacting SerpApi: {exc}"
        return "Active", candidates, f"Retrieved {len(candidates)} candidate image link(s) from SerpApi."

    if stype == "custom_public_url":
        ok, reason = validate_public_http_url(target_url)
        if not ok:
            return "Error", [], reason
        if source_row["respect_robots_txt"]:
            allowed, r_msg = check_robots_allowed(target_url)
            if not allowed:
                return "Access Unavailable", [], r_msg
        try:
            r = requests.get(
                target_url,
                timeout=Config.HTTP_TIMEOUT_SECONDS,
                headers={"User-Agent": Config.MONITORING_USER_AGENT},
            )
            if r.status_code in (401, 403):
                return "Access Unavailable", [], f"Target webpage denied public access (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Target webpage returned HTTP {r.status_code}."
            parser = _ImageTagParser(r.url)
            parser.feed(r.text[:400_000])
            return "Active", parser.candidates[:12], f"Parsed {len(parser.candidates[:12])} public image URL(s) from permitted page."
        except requests.RequestException as exc:
            return "Error", [], f"Unable to reach webpage: {exc}"

    if stype == "authorized_feed":
        ok, reason = validate_public_http_url(target_url)
        if not ok:
            return "Error", [], reason
        headers = {"User-Agent": Config.MONITORING_USER_AGENT}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        try:
            r = requests.get(target_url, headers=headers, timeout=Config.HTTP_TIMEOUT_SECONDS)
            if r.status_code in (401, 403):
                return "Access Unavailable", [], f"Authorized feed rejected access (HTTP {r.status_code})."
            if r.status_code != 200:
                return "Error", [], f"Authorized feed returned HTTP {r.status_code}."
            payload = r.json()
            entries = payload.get("images", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
            candidates = []
            for item in entries[:15]:
                if isinstance(item, dict) and item.get("url"):
                    candidates.append(
                        {
                            "url": str(item["url"]),
                            "source_url": str(item.get("source_url") or target_url),
                            "label": str(item.get("title") or item["url"]),
                        }
                    )
            return "Active", candidates, f"Loaded {len(candidates)} candidate image(s) from authorized feed."
        except (requests.RequestException, ValueError) as exc:
            return "Error", [], f"Feed parsing or network error: {exc}"

    return "Not Configured", [], f"Unknown source type '{stype}'."


def run_source_scan(conn, user_row, source_row, run_type: str = "manual") -> dict:
    """Executes an authorized website source scan and compares discovered images against reference photos."""
    t0 = time.perf_counter()
    user_id = int(user_row["id"])
    now = utc_now_iso()

    ref_rows = conn.execute(
        "SELECT * FROM reference_images WHERE user_id = ? AND is_protected = 1 ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()

    if not ref_rows:
        msg = "Skipped: Upload at least one reference photo before scanning monitoring sources."
        duration_ms = int((time.perf_counter() - t0) * 1000)
        conn.execute(
            """
            INSERT INTO monitoring_logs
            (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
            VALUES (?, ?, 'website', ?, 'skipped', 0, 0, 0, ?, ?, ?)
            """,
            (user_id, run_type, source_row["name"], msg, duration_ms, now),
        )
        conn.commit()
        return {"status": "skipped", "items_checked": 0, "matches_found": 0, "alerts_created": 0, "message": msg}

    new_status, candidates, fetch_msg = _fetch_candidates_for_source(source_row, ref_rows)
    if new_status != "Active":
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_status = "skipped" if new_status == "Not Configured" else "warning"
        conn.execute(
            "UPDATE monitoring_sources SET status = ?, status_message = ?, last_checked_at = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (new_status, fetch_msg, now, now, source_row["id"], user_id),
        )
        conn.execute(
            """
            INSERT INTO monitoring_logs
            (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
            VALUES (?, ?, 'website', ?, ?, 0, 0, 0, ?, ?, ?)
            """,
            (user_id, run_type, source_row["name"], log_status, fetch_msg, duration_ms, now),
        )
        conn.commit()
        return {"status": log_status, "items_checked": 0, "matches_found": 0, "alerts_created": 0, "message": fetch_msg}

    dirs = ensure_user_dirs(user_id)
    items_checked = 0
    matches_found = 0
    alerts_created = 0

    for cand in candidates:
        raw, fname, err = safe_download_image(cand["url"])
        if not raw:
            continue
        try:
            meta = validate_and_inspect_bytes(raw, fname or "remote.jpg")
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

            scan_uid = f"WEB-{secrets.token_hex(3).upper()}"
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
                VALUES (?, ?, ?, NULL, 'website_monitor', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_uid,
                    user_id,
                    ref["id"],
                    source_row["name"],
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
                VALUES (?, ?, ?, ?, ?, 'website_monitor', ?, ?, ?, ?, 'Unreviewed', ?)
                """,
                (
                    user_id,
                    det_id,
                    scan_uid,
                    cand["label"][:180],
                    ref["title"],
                    source_row["name"],
                    cand["source_url"],
                    metrics["similarity_score"],
                    metrics["classification"],
                    now,
                ),
            )
            alert_id = create_match_alert(
                conn,
                user_row,
                det_id,
                ref["id"],
                metrics["similarity_score"],
                metrics["classification"],
                source_row["name"],
                cand["source_url"],
                "website_monitor",
                ref["title"],
                cand["label"][:120],
            )
            if alert_id:
                alerts_created += 1

        if keep_discovered:
            store_local_file("reports", rel_disc_path, disc_path, meta["mime_type"])
        elif disc_path.exists():
            disc_path.unlink(missing_ok=True)

    duration_ms = int((time.perf_counter() - t0) * 1000)
    summary = (
        f"Checked {items_checked} permitted candidate image(s); "
        f"found {matches_found} possible match(es), created {alerts_created} new alert(s)."
    )
    conn.execute(
        """
        UPDATE monitoring_sources
        SET status = 'Active', status_message = ?, last_checked_at = ?, last_match_count = ?, updated_at = ?
        WHERE id = ? AND user_id = ?
        """,
        (summary, now, matches_found, now, source_row["id"], user_id),
    )
    conn.execute(
        """
        INSERT INTO monitoring_logs
        (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
        VALUES (?, ?, 'website', ?, 'completed', ?, ?, ?, ?, ?, ?)
        """,
        (user_id, run_type, source_row["name"], items_checked, matches_found, alerts_created, summary, duration_ms, now),
    )
    conn.commit()
    return {
        "status": "completed",
        "items_checked": items_checked,
        "matches_found": matches_found,
        "alerts_created": alerts_created,
        "message": summary,
    }

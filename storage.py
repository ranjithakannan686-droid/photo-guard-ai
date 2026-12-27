"""
PHOTO GUARD AI — Unified Local Disk & Supabase Private Storage Adapter.

When SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set:
  - Uploads images, match visualizations, and PDF reports to a PRIVATE Supabase Storage bucket.
  - Transparently caches downloaded files locally for OpenCV, ReportLab, and Flask send_file().
  - Files survive Render free-tier sleeps, restarts, and redeploys permanently.

When unset (local development):
  - Stores and serves strictly from local reference_images/, uploads/, and reports/ folders.
"""

import logging
import shutil
from pathlib import Path
from typing import Optional

import requests

from config import Config
from database import safe_resolve_under, safe_unlink

logger = logging.getLogger("photo_guard.storage")

_bucket_ready = False


def _base_dir(category: str) -> Path:
    if category == "reference":
        return Config.REFERENCE_FOLDER
    if category == "uploads":
        return Config.UPLOAD_FOLDER
    if category == "reports":
        return Config.REPORTS_FOLDER
    raise ValueError(f"Unknown storage category: {category}")


def _object_key(category: str, relative_path: str) -> str:
    clean = relative_path.replace("\\", "/").lstrip("/")
    return f"{category}/{clean}"


def _auth_headers(extra: Optional[dict] = None) -> dict:
    headers = {
        "apikey": Config.SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {Config.SUPABASE_SERVICE_ROLE_KEY}",
    }
    if extra:
        headers.update(extra)
    return headers


def ensure_bucket_exists() -> bool:
    """Creates the private Supabase Storage bucket once if it does not already exist."""
    global _bucket_ready
    if not Config.using_supabase_storage():
        return False
    if _bucket_ready:
        return True
    try:
        resp = requests.post(
            f"{Config.SUPABASE_URL}/storage/v1/bucket",
            json={
                "id": Config.SUPABASE_STORAGE_BUCKET,
                "name": Config.SUPABASE_STORAGE_BUCKET,
                "public": False,
            },
            headers=_auth_headers({"Content-Type": "application/json"}),
            timeout=10,
        )
        # 200/201 created, 409 already exists, 400 Duplicate
        if resp.status_code in (200, 201, 409) or "already exists" in resp.text.lower() or "duplicate" in resp.text.lower():
            _bucket_ready = True
            return True
        logger.warning("Supabase bucket check returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except requests.RequestException as exc:
        logger.warning("Supabase bucket check failed: %s", exc)
        return False


def store_bytes(category: str, relative_path: str, raw_bytes: bytes, content_type: str = "application/octet-stream") -> Optional[Path]:
    """Saves bytes locally (cache/dev) and mirrors permanently to Supabase Storage when enabled."""
    target = safe_resolve_under(_base_dir(category), relative_path)
    if target is None:
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw_bytes)

    if Config.using_supabase_storage():
        ensure_bucket_exists()
        key = _object_key(category, relative_path)
        try:
            resp = requests.post(
                f"{Config.SUPABASE_URL}/storage/v1/object/{Config.SUPABASE_STORAGE_BUCKET}/{key}",
                data=raw_bytes,
                headers=_auth_headers({"Content-Type": content_type, "x-upsert": "true"}),
                timeout=20,
            )
            if resp.status_code not in (200, 201):
                logger.warning("Supabase upload failed (%s) for %s: %s", resp.status_code, key, resp.text[:200])
        except requests.RequestException as exc:
            logger.warning("Supabase upload network error for %s: %s", key, exc)
    return target


def store_local_file(category: str, relative_path: str, local_path: Path, content_type: str = "application/octet-stream") -> bool:
    """Uploads an already-written local file (e.g. OpenCV PNG / ReportLab PDF) to Supabase Storage."""
    if not local_path or not local_path.is_file():
        return False
    if not Config.using_supabase_storage():
        return True
    ensure_bucket_exists()
    key = _object_key(category, relative_path)
    try:
        raw = local_path.read_bytes()
        resp = requests.post(
            f"{Config.SUPABASE_URL}/storage/v1/object/{Config.SUPABASE_STORAGE_BUCKET}/{key}",
            data=raw,
            headers=_auth_headers({"Content-Type": content_type, "x-upsert": "true"}),
            timeout=25,
        )
        if resp.status_code in (200, 201):
            return True
        logger.warning("Supabase file mirror failed (%s) for %s: %s", resp.status_code, key, resp.text[:200])
        return False
    except requests.RequestException as exc:
        logger.warning("Supabase file mirror error for %s: %s", key, exc)
        return False


def get_local_path(category: str, relative_path: str) -> Optional[Path]:
    """
    Returns a safe local Path. In cloud mode, if Render restarted and local cache is gone,
    automatically fetches the file back from the private Supabase Storage bucket.
    """
    if not relative_path:
        return None
    target = safe_resolve_under(_base_dir(category), relative_path)
    if target is None:
        return None
    if target.is_file():
        return target
    if not Config.using_supabase_storage():
        return None

    key = _object_key(category, relative_path)
    try:
        resp = requests.get(
            f"{Config.SUPABASE_URL}/storage/v1/object/authenticated/{Config.SUPABASE_STORAGE_BUCKET}/{key}",
            headers=_auth_headers(),
            timeout=20,
        )
        if resp.status_code != 200:
            return None
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(resp.content)
        return target
    except requests.RequestException as exc:
        logger.warning("Supabase download failed for %s: %s", key, exc)
        return None


def delete_file(category: str, relative_path: str) -> bool:
    """Deletes a file from local cache and from Supabase Storage when configured."""
    if not relative_path:
        return False
    removed = safe_unlink(_base_dir(category), relative_path)
    if Config.using_supabase_storage():
        key = _object_key(category, relative_path)
        try:
            resp = requests.delete(
                f"{Config.SUPABASE_URL}/storage/v1/object/{Config.SUPABASE_STORAGE_BUCKET}",
                json={"prefixes": [key]},
                headers=_auth_headers({"Content-Type": "application/json"}),
                timeout=15,
            )
            if resp.status_code in (200, 204):
                removed = True
        except requests.RequestException as exc:
            logger.warning("Supabase delete error for %s: %s", key, exc)
    return removed


def _delete_cloud_prefix(prefix: str) -> None:
    try:
        list_resp = requests.post(
            f"{Config.SUPABASE_URL}/storage/v1/object/list/{Config.SUPABASE_STORAGE_BUCKET}",
            json={"prefix": prefix, "limit": 200},
            headers=_auth_headers({"Content-Type": "application/json"}),
            timeout=15,
        )
        if list_resp.status_code != 200:
            return
        entries = list_resp.json() or []
        keys_to_delete = []
        for entry in entries:
            name = entry.get("name")
            if not name:
                continue
            sub_prefix = f"{prefix.rstrip('/')}/{name}"
            # Subfolders have id=None in Supabase list API
            if entry.get("id") is None:
                _delete_cloud_prefix(sub_prefix)
            else:
                keys_to_delete.append(sub_prefix)
        if keys_to_delete:
            requests.delete(
                f"{Config.SUPABASE_URL}/storage/v1/object/{Config.SUPABASE_STORAGE_BUCKET}",
                json={"prefixes": keys_to_delete},
                headers=_auth_headers({"Content-Type": "application/json"}),
                timeout=15,
            )
    except requests.RequestException as exc:
        logger.warning("Supabase prefix cleanup failed for %s: %s", prefix, exc)


def delete_user_storage(user_id: int) -> None:
    """Removes all local and Supabase Storage objects belonging to a deleted account."""
    uid = int(user_id)
    for root in (Config.REFERENCE_FOLDER, Config.UPLOAD_FOLDER, Config.REPORTS_FOLDER):
        user_dir = Path(root) / f"user_{uid}"
        if user_dir.exists():
            shutil.rmtree(user_dir, ignore_errors=True)
    if Config.using_supabase_storage():
        for cat in ("reference", "uploads", "reports"):
            _delete_cloud_prefix(f"{cat}/user_{uid}")

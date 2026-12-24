import atexit
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler

from config import Config
from database import get_standalone_db, utc_now_iso
from social_monitoring import run_social_scan
from website_monitoring import run_source_scan

logger = logging.getLogger("photo_guard.scheduler")

_scheduler: Optional[BackgroundScheduler] = None


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def run_user_monitoring_cycle(conn, user_row, run_type: str = "scheduled") -> dict:
    """
    Runs monitoring only for enabled, configured authorized website sources and social integrations.
    Never fabricates scans or alerts when no authorized integration is configured.
    """
    user_id = int(user_row["id"])
    now = utc_now_iso()

    web_sources = conn.execute(
        """
        SELECT * FROM monitoring_sources
        WHERE user_id = ? AND is_enabled = 1 AND status != 'Not Configured'
        """,
        (user_id,),
    ).fetchall()

    social_sources = conn.execute(
        """
        SELECT * FROM platform_integrations
        WHERE user_id = ? AND is_enabled = 1 AND connection_status IN ('Connected', 'Configured - Pending Verification')
        """,
        (user_id,),
    ).fetchall()

    if not web_sources and not social_sources:
        msg = "Skipped: No enabled, configured authorized website or social media integrations found."
        conn.execute(
            """
            INSERT INTO monitoring_logs
            (user_id, run_type, source_category, source_name, status, items_checked, matches_found, alerts_created, message, duration_ms, created_at)
            VALUES (?, ?, 'scheduler', 'Background Scheduler', 'skipped', 0, 0, 0, ?, 0, ?)
            """,
            (user_id, run_type, msg, now),
        )
        conn.execute("UPDATE users SET last_monitored_at = ?, updated_at = ? WHERE id = ?", (now, now, user_id))
        conn.commit()
        return {"status": "skipped", "sources_scanned": 0, "matches_found": 0, "alerts_created": 0, "message": msg}

    total_matches = 0
    total_alerts = 0
    sources_scanned = 0

    for src in web_sources:
        res = run_source_scan(conn, user_row, src, run_type=run_type)
        sources_scanned += 1
        total_matches += int(res.get("matches_found", 0))
        total_alerts += int(res.get("alerts_created", 0))

    for plat in social_sources:
        res = run_social_scan(conn, user_row, plat, run_type=run_type)
        sources_scanned += 1
        total_matches += int(res.get("matches_found", 0))
        total_alerts += int(res.get("alerts_created", 0))

    conn.execute("UPDATE users SET last_monitored_at = ?, updated_at = ? WHERE id = ?", (now, now, user_id))
    conn.commit()
    return {
        "status": "completed",
        "sources_scanned": sources_scanned,
        "matches_found": total_matches,
        "alerts_created": total_alerts,
        "message": f"Monitored {sources_scanned} authorized source(s): {total_matches} match(es), {total_alerts} new alert(s).",
    }


def _scheduled_tick() -> None:
    conn = None
    try:
        conn = get_standalone_db(Config.DATABASE_PATH)
        users = conn.execute(
            "SELECT * FROM users WHERE is_active = 1 AND monitoring_enabled = 1"
        ).fetchall()
        now_dt = datetime.now(timezone.utc)
        for user_row in users:
            freq_min = max(15, int(user_row["monitoring_frequency_minutes"] or 60))
            last_dt = _parse_iso(user_row["last_monitored_at"])
            if last_dt is not None and (now_dt - last_dt) < timedelta(minutes=freq_min):
                continue
            try:
                run_user_monitoring_cycle(conn, user_row, run_type="scheduled")
            except Exception as exc:
                logger.exception("Scheduled monitoring error for user %s: %s", user_row["id"], exc)
    except Exception as exc:
        logger.exception("Scheduler tick error: %s", exc)
    finally:
        if conn is not None:
            conn.close()


def start_scheduler() -> Optional[BackgroundScheduler]:
    global _scheduler
    if not Config.SCHEDULER_ENABLED:
        return None
    if _scheduler is not None and _scheduler.running:
        return _scheduler

    scheduler = BackgroundScheduler(timezone="UTC", daemon=True)
    scheduler.add_job(
        _scheduled_tick,
        "interval",
        seconds=Config.SCHEDULER_TICK_SECONDS,
        id="photo_guard_monitor_tick",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    _scheduler = scheduler

    def _shutdown():
        try:
            if _scheduler and _scheduler.running:
                _scheduler.shutdown(wait=False)
        except Exception:
            pass

    atexit.register(_shutdown)
    return scheduler


def is_scheduler_running() -> bool:
    return bool(_scheduler is not None and _scheduler.running)


def get_user_scheduler_status(conn, user_id: int) -> dict:
    user_row = conn.execute(
        "SELECT monitoring_enabled, monitoring_frequency_minutes, last_monitored_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    enabled = bool(user_row["monitoring_enabled"]) if user_row else False
    freq_min = int(user_row["monitoring_frequency_minutes"] or 60) if user_row else 60
    last_scan = user_row["last_monitored_at"] if user_row else None

    next_scan = None
    if enabled:
        last_dt = _parse_iso(last_scan)
        if last_dt is not None:
            next_scan = (last_dt + timedelta(minutes=freq_min)).strftime("%Y-%m-%d %H:%M:%S")
        else:
            next_scan = (datetime.now(timezone.utc) + timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")

    web_configured = conn.execute(
        "SELECT COUNT(*) FROM monitoring_sources WHERE user_id = ? AND is_enabled = 1 AND status != 'Not Configured'",
        (user_id,),
    ).fetchone()[0]
    social_configured = conn.execute(
        "SELECT COUNT(*) FROM platform_integrations WHERE user_id = ? AND is_enabled = 1 AND connection_status IN ('Connected', 'Configured - Pending Verification')",
        (user_id,),
    ).fetchone()[0]

    return {
        "scheduler_running": is_scheduler_running(),
        "monitoring_enabled": enabled,
        "frequency_minutes": freq_min,
        "last_scan_at": last_scan,
        "next_scan_at": next_scan,
        "configured_sources_count": int(web_configured) + int(social_configured),
        "web_configured_count": int(web_configured),
        "social_configured_count": int(social_configured),
    }

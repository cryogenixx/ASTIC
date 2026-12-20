from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone

from .alerts import evaluate_alert_rules
from .config import settings
from .database import Database, utc_now_iso
from .ingestion import ingest_sources
from .models import DueSourceInfo, IngestResult, SchedulerStatusOut, SourceOut

logger = logging.getLogger(__name__)


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def compute_due_sources(db: Database, *, now: datetime | None = None) -> list[DueSourceInfo]:
    """Compute polling schedule status for all enabled sources based on poll_interval_minutes."""
    ref = now or datetime.now(timezone.utc)
    sources = db.list_sources(enabled_only=True)
    result: list[DueSourceInfo] = []
    for s in sources:
        last_dt = _parse_iso(s.last_fetched_at)
        if last_dt is None:
            due_now = True
            mins_left = 0
        else:
            elapsed_mins = (ref - last_dt).total_seconds() / 60.0
            remaining = s.poll_interval_minutes - elapsed_mins
            due_now = remaining <= 0
            mins_left = max(0, int(round(remaining)))
        result.append(
            DueSourceInfo(
                source_id=s.id,
                source_name=s.name,
                poll_interval_minutes=s.poll_interval_minutes,
                last_fetched_at=s.last_fetched_at,
                due_now=due_now,
                minutes_until_due=mins_left,
            )
        )
    result.sort(key=lambda d: (not d.due_now, d.minutes_until_due, d.source_name))
    return result


def poll_due_sources(
    db: Database,
    *,
    force: bool = False,
    enrich: bool = True,
    notify_alerts: bool = True,
) -> tuple[IngestResult | None, int]:
    """
    Poll only enabled sources whose poll_interval_minutes has elapsed (or all if force=True),
    then evaluate watchlist alerting rules. Returns (ingest_result_or_none, new_alert_count).
    """
    due_info = compute_due_sources(db)
    target_ids = [d.source_id for d in due_info if (force or d.due_now)]
    if not target_ids:
        eval_res = evaluate_alert_rules(db, notify=notify_alerts)
        return None, eval_res.new_alerts

    ingest_res = ingest_sources(db, source_ids=target_ids, enrich=enrich, recluster=True)
    eval_res = evaluate_alert_rules(db, notify=notify_alerts)
    return ingest_res, eval_res.new_alerts


class PollingScheduler:
    """Lightweight background polling daemon honoring per-source poll_interval_minutes."""

    def __init__(self, db: Database, *, check_interval_seconds: int | None = None) -> None:
        self.db = db
        self.check_interval_seconds = max(
            15, check_interval_seconds or settings.polling_check_interval_seconds
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._enabled = settings.polling_enabled
        self._total_runs = 0
        self._last_tick_at: str | None = None
        self._last_poll_at: str | None = None
        self._last_poll_summary: str | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def start(self) -> None:
        with self._lock:
            if self.is_running:
                return
            self._enabled = True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="astic-poller",
                daemon=True,
            )
            self._thread.start()
            logger.info("Background polling scheduler started (tick=%ss)", self.check_interval_seconds)

    def stop(self) -> None:
        with self._lock:
            self._enabled = False
            self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        logger.info("Background polling scheduler stopped.")

    def _loop(self) -> None:
        # Wait one check interval before first automatic poll so server startup stays snappy
        while not self._stop_event.wait(self.check_interval_seconds):
            self.run_once(force=False)

    def run_once(self, *, force: bool = False, notify_alerts: bool = True) -> dict[str, object]:
        now_iso = utc_now_iso()
        self._last_tick_at = now_iso
        try:
            ingest_res, new_alerts = poll_due_sources(
                self.db,
                force=force,
                enrich=True,
                notify_alerts=notify_alerts,
            )
            if ingest_res is not None:
                self._total_runs += 1
                self._last_poll_at = utc_now_iso()
                self._last_poll_summary = (
                    f"{ingest_res.sources_succeeded}/{ingest_res.sources_processed} feeds ok, "
                    f"{ingest_res.new_articles} new items, {ingest_res.clusters_built} clusters, "
                    f"{new_alerts} new alert(s)"
                )
                return {
                    "ran": True,
                    "summary": self._last_poll_summary,
                    "new_articles": ingest_res.new_articles,
                    "sources_processed": ingest_res.sources_processed,
                    "sources_succeeded": ingest_res.sources_succeeded,
                    "sources_failed": ingest_res.sources_failed,
                    "new_alerts": new_alerts,
                }
            return {
                "ran": False,
                "summary": f"No feeds due yet ({new_alerts} new alert(s) from rules check).",
                "new_articles": 0,
                "sources_processed": 0,
                "sources_succeeded": 0,
                "sources_failed": 0,
                "new_alerts": new_alerts,
            }
        except Exception as exc:
            self._last_poll_summary = f"Polling error: {exc}"
            logger.warning("Scheduled polling tick failed: %s", exc)
            return {"ran": False, "summary": self._last_poll_summary, "error": str(exc)}

    def status(self) -> SchedulerStatusOut:
        due_list = compute_due_sources(self.db)
        return SchedulerStatusOut(
            running=self.is_running,
            enabled=self._enabled,
            check_interval_seconds=self.check_interval_seconds,
            total_runs=self._total_runs,
            last_tick_at=self._last_tick_at,
            last_poll_at=self._last_poll_at or self.db.get_meta("last_ingest_at"),
            last_poll_summary=self._last_poll_summary,
            due_source_count=sum(1 for d in due_list if d.due_now),
            upcoming_sources=due_list[:10],
        )

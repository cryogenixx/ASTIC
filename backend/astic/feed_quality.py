from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .models import SourceQualityOut

if TYPE_CHECKING:
    from .database import Database

IOC_ONLY_FEED_TYPES: frozenset[str] = frozenset(
    {
        "ipsum_text",
        "honeylabs_json",
        "text_ip_list",
        "text_domain_list",
        "text_url_list",
        "feodo_json",
        "sslbl_csv",
        "dshield_blocklist",
        "spamhaus_drop_json",
        "threatfox_json",
        "urlhaus_json",
        "malwarebazaar_json",
        "malwarebazaar_csv",
    }
)


def _parse_ts(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _grade_from_score(score: float) -> str:
    if score >= 85.0:
        return "A"
    if score >= 70.0:
        return "B"
    if score >= 55.0:
        return "C"
    if score >= 40.0:
        return "D"
    return "F"


def compute_source_quality_from_stats(
    *,
    feed_type: str,
    enabled: bool,
    poll_interval_minutes: int,
    last_fetched_at: str | None,
    last_status: str | None,
    last_new_item_at: str | None,
    fetch_successes: int,
    fetch_failures: int,
    consecutive_failures: int,
    raw_items_seen: int,
    strict_gate_dropped: int,
    corroborated_items: int,
    unique_only_items: int,
    now_dt: datetime | None = None,
) -> SourceQualityOut:
    """Compute advisory TIQ-test inspired A-F quality telemetry for a single intelligence source."""
    now = now_dt or datetime.now(timezone.utc)
    notes: list[str] = []

    total_attempts = max(0, fetch_successes) + max(0, fetch_failures)
    if total_attempts > 0:
        reliability_pct = round((fetch_successes / total_attempts) * 100.0, 1)
    elif last_status == "ok":
        reliability_pct = 100.0
    elif last_status == "error":
        reliability_pct = 0.0
    else:
        reliability_pct = 100.0

    total_items_eval = max(0, corroborated_items) + max(0, unique_only_items)
    corroboration_rate = round(corroborated_items / total_items_eval, 3) if total_items_eval > 0 else 0.0
    noise_ratio = round(strict_gate_dropped / raw_items_seen, 3) if raw_items_seen > 0 else 0.0

    # Freshness classification
    fetched_dt = _parse_ts(last_fetched_at)
    new_item_dt = _parse_ts(last_new_item_at)
    if not fetched_dt:
        freshness_status = "never_fetched"
    elif consecutive_failures >= 1 and last_status == "error":
        freshness_status = "failing"
    elif feed_type == "feodo_json" and last_status == "ok" and total_items_eval == 0:
        freshness_status = "quiet"
        notes.append("Dataset currently quiet (0 active botnet C2s)")
    else:
        fetch_age_hours = (now - fetched_dt).total_seconds() / 3600.0
        item_age_days = (now - new_item_dt).total_seconds() / 86400.0 if new_item_dt else None
        overdue_hours = max(24.0, (poll_interval_minutes / 60.0) * 4.0)
        if fetch_age_hours > overdue_hours:
            freshness_status = "aging"
            notes.append(f"Last fetch {int(fetch_age_hours)}h ago")
        elif item_age_days is not None and item_age_days >= 14.0:
            freshness_status = "stale"
            notes.append(f"No new items in {int(item_age_days)}d")
        elif item_age_days is not None and item_age_days >= 7.0:
            freshness_status = "aging"
            notes.append(f"No new items in {int(item_age_days)}d")
        else:
            freshness_status = "fresh"

    # Advisory composite score (0-100): Reliability (40) + Freshness (25) + Corroboration (20) + Signal-to-Noise (15)
    rel_pts = (reliability_pct / 100.0) * 40.0
    fresh_pts_map = {
        "fresh": 25.0,
        "quiet": 22.0,
        "never_fetched": 18.0,
        "aging": 14.0,
        "stale": 6.0,
        "failing": 0.0,
    }
    fresh_pts = fresh_pts_map.get(freshness_status, 15.0)
    # Give neutral credit when a source has not accumulated items yet
    corr_pts = (12.0 if total_items_eval == 0 else min(20.0, 6.0 + corroboration_rate * 22.0))
    snr_pts = (15.0 if raw_items_seen == 0 else max(0.0, (1.0 - min(1.0, noise_ratio)) * 15.0))

    score = round(min(100.0, max(0.0, rel_pts + fresh_pts + corr_pts + snr_pts)), 1)

    if consecutive_failures >= 3:
        score = min(score, 39.0)
        notes.insert(0, f"{consecutive_failures} consecutive fetch failures")
    elif last_status == "error" and fetch_successes == 0:
        score = min(score, 35.0)
        notes.insert(0, "Failing since first fetch")
    elif not enabled:
        notes.append("Source disabled")

    if total_items_eval > 0:
        notes.append(f"{round(corroboration_rate * 100)}% corroborated across multiple feeds")
    if raw_items_seen > 0 and strict_gate_dropped > 0:
        notes.append(f"{round(noise_ratio * 100)}% noise dropped by strict gate ({strict_gate_dropped}/{raw_items_seen})")

    grade = _grade_from_score(score)
    return SourceQualityOut(
        grade=grade,  # type: ignore[arg-type]
        score=score,
        freshness_status=freshness_status,
        reliability_pct=reliability_pct,
        consecutive_failures=consecutive_failures,
        corroboration_rate=corroboration_rate,
        corroborated_items=corroborated_items,
        unique_only_items=unique_only_items,
        noise_ratio=noise_ratio,
        raw_items_seen=raw_items_seen,
        strict_gate_dropped=strict_gate_dropped,
        last_new_item_at=last_new_item_at,
        notes=notes[:4],
    )


def compute_all_source_qualities(db: Database) -> dict[int, SourceQualityOut]:
    """Batch-compute advisory quality telemetry for every source without N+1 queries."""
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        src_rows = conn.execute("SELECT * FROM sources").fetchall()
        if not src_rows:
            return {}

        # Article corroboration counts per source_id via cluster_articles + clusters.source_count
        art_stats: dict[int, tuple[int, int]] = {}
        for row in conn.execute(
            """
            SELECT a.source_id,
                   SUM(CASE WHEN COALESCE(c.source_count, 1) >= 2 THEN 1 ELSE 0 END) AS corr,
                   SUM(CASE WHEN COALESCE(c.source_count, 1) < 2 THEN 1 ELSE 0 END) AS uniq
            FROM articles a
            LEFT JOIN cluster_articles ca ON ca.article_id = a.id
            LEFT JOIN clusters c ON c.id = ca.cluster_id
            GROUP BY a.source_id
            """
        ).fetchall():
            art_stats[int(row["source_id"])] = (int(row["corr"] or 0), int(row["uniq"] or 0))

        # Active IOC corroboration counts mapped by source_name
        ioc_stats_by_name: dict[str, tuple[int, int]] = {}
        for row in conn.execute(
            "SELECT source_name, corroborating_sources_json, cluster_id FROM iocs WHERE status = 'active'"
        ).fetchall():
            sname = str(row["source_name"] or "")
            if not sname:
                continue
            try:
                corr_list = json.loads(row["corroborating_sources_json"] or "[]")
            except Exception:
                corr_list = []
            is_corr = len(set(corr_list)) >= 2 or row["cluster_id"] is not None
            prev_c, prev_u = ioc_stats_by_name.get(sname, (0, 0))
            ioc_stats_by_name[sname] = (prev_c + (1 if is_corr else 0), prev_u + (0 if is_corr else 1))

    qualities: dict[int, SourceQualityOut] = {}
    for r in src_rows:
        keys = set(r.keys())
        sid = int(r["id"])
        sname = str(r["name"])
        ft = str(r["feed_type"])
        corr_art, uniq_art = art_stats.get(sid, (0, 0))
        corr_ioc, uniq_ioc = ioc_stats_by_name.get(sname, (0, 0))
        # Also include blog-extracted IOCs for this source
        b_corr, b_uniq = ioc_stats_by_name.get(f"Blog IOCs: {sname}", (0, 0))

        if ft in IOC_ONLY_FEED_TYPES:
            corr_total = corr_ioc
            uniq_total = uniq_ioc
        else:
            corr_total = corr_art + b_corr
            uniq_total = uniq_art + b_uniq

        qualities[sid] = compute_source_quality_from_stats(
            feed_type=ft,
            enabled=bool(r["enabled"]),
            poll_interval_minutes=int(r["poll_interval_minutes"] or 60),
            last_fetched_at=r["last_fetched_at"],
            last_status=r["last_status"],
            last_new_item_at=r["last_new_item_at"] if "last_new_item_at" in keys else None,
            fetch_successes=int(r["fetch_successes"] or 0) if "fetch_successes" in keys else 0,
            fetch_failures=int(r["fetch_failures"] or 0) if "fetch_failures" in keys else 0,
            consecutive_failures=int(r["consecutive_failures"] or 0) if "consecutive_failures" in keys else 0,
            raw_items_seen=int(r["raw_items_seen"] or 0) if "raw_items_seen" in keys else 0,
            strict_gate_dropped=int(r["strict_gate_dropped"] or 0) if "strict_gate_dropped" in keys else 0,
            corroborated_items=corr_total,
            unique_only_items=uniq_total,
            now_dt=now,
        )
    return qualities


def get_digest_feed_health_watch(db: Database) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return compact (unhealthy_sources, stale_sources) lists for inclusion in digests."""
    sources = db.list_sources(enabled_only=True)
    unhealthy: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    for src in sources:
        q = src.quality
        if not q:
            continue
        if q.grade in ("D", "F") or q.freshness_status == "failing":
            unhealthy.append(
                {
                    "id": src.id,
                    "name": src.name,
                    "grade": q.grade,
                    "score": q.score,
                    "freshness": q.freshness_status,
                    "consecutive_failures": q.consecutive_failures,
                    "error": src.last_error or "",
                }
            )
        elif q.freshness_status == "stale":
            stale.append(
                {
                    "id": src.id,
                    "name": src.name,
                    "grade": q.grade,
                    "freshness": q.freshness_status,
                    "last_new_item_at": q.last_new_item_at,
                }
            )
    unhealthy.sort(key=lambda x: (x["score"], -x["consecutive_failures"]))
    stale.sort(key=lambda x: str(x.get("last_new_item_at") or ""))
    return unhealthy[:12], stale[:12]

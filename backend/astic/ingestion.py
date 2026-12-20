from __future__ import annotations

import hashlib
import json
import logging
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import urllib3

from .clustering import rebuild_clusters
from .config import settings
from .database import Database, utc_now_iso
from .enrichment import enrich_cves
from .extraction import clean_html, extract_entities
from .models import FeedTestResponse, IngestResult, IngestSourceResult, SourceOut

logger = logging.getLogger(__name__)


def _http_pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(
        maxsize=16,
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        retries=urllib3.Retry(total=1, backoff_factor=0.3, status_forcelist=[429, 500, 502, 503, 504]),
        headers={
            "User-Agent": settings.user_agent,
            "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/xml;q=0.9, */*;q=0.8",
        },
    )


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _parse_datetime(raw: str | None) -> str:
    if not raw or not raw.strip():
        return utc_now_iso()
    value = raw.strip()
    # Try ISO 8601 first
    try:
        iso_val = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass
    # Try RFC 2822 (standard RSS pubDate)
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except Exception:
        pass
    # Try simple YYYY-MM-DD
    try:
        dt = datetime.strptime(value[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    except Exception:
        return utc_now_iso()


def parse_xml_feed(xml_bytes: bytes, max_items: int | None = None) -> tuple[str | None, list[dict[str, str]]]:
    """Parse RSS 2.0, Atom 1.0, or RDF/RSS 1.0 XML into normalized entries."""
    limit = max_items or settings.max_items_per_feed
    root = ET.fromstring(xml_bytes)
    root_name = _local_name(root.tag)

    feed_title: str | None = None
    entries: list[dict[str, str]] = []

    if root_name == "feed":
        # Atom 1.0
        for child in root:
            if _local_name(child.tag) == "title" and child.text:
                feed_title = clean_html(child.text)
                break
        for entry in root:
            if _local_name(entry.tag) != "entry":
                continue
            title = ""
            link = ""
            summary = ""
            published = ""
            ext_id = ""
            for child in entry:
                cname = _local_name(child.tag)
                if cname == "title":
                    title = clean_html("".join(child.itertext()))
                elif cname == "link":
                    href = child.attrib.get("href", "")
                    rel = child.attrib.get("rel", "alternate")
                    if href and (not link or rel == "alternate"):
                        link = href.strip()
                elif cname in ("summary", "content") and not summary:
                    summary = clean_html("".join(child.itertext()))
                elif cname in ("published", "updated") and not published:
                    published = (child.text or "").strip()
                elif cname == "id" and child.text:
                    ext_id = child.text.strip()
            if title or link:
                entries.append(
                    {
                        "external_id": ext_id or link or hashlib.sha256(title.encode()).hexdigest()[:24],
                        "title": title or link,
                        "url": link,
                        "summary": summary[:1600],
                        "published_at": _parse_datetime(published),
                    }
                )
            if len(entries) >= limit:
                break
    else:
        # RSS 2.0 or RDF/RSS 1.0
        channel = None
        for child in root:
            if _local_name(child.tag) == "channel":
                channel = child
                break
        if channel is not None:
            for child in channel:
                if _local_name(child.tag) == "title" and child.text:
                    feed_title = clean_html(child.text)
                    break

        items = [el for el in root.iter() if _local_name(el.tag) == "item"]
        for item in items[:limit]:
            title = ""
            link = ""
            summary = ""
            published = ""
            ext_id = ""
            for child in item:
                cname = _local_name(child.tag)
                text = "".join(child.itertext()).strip()
                if cname == "title" and not title:
                    title = clean_html(text)
                elif cname == "link" and not link:
                    link = text
                elif cname in ("description", "encoded", "summary") and not summary:
                    summary = clean_html(text)
                elif cname in ("pubdate", "date", "published", "updated") and not published:
                    published = text
                elif cname in ("guid", "id") and not ext_id:
                    ext_id = text
            if title or link:
                entries.append(
                    {
                        "external_id": ext_id or link or hashlib.sha256(title.encode()).hexdigest()[:24],
                        "title": title or link,
                        "url": link,
                        "summary": summary[:1600],
                        "published_at": _parse_datetime(published),
                    }
                )

    return feed_title, entries


def parse_cisa_kev_json(
    raw_bytes: bytes,
    max_items: int | None = None,
) -> tuple[str, list[dict[str, str]], dict[str, dict[str, Any]]]:
    """Parse CISA KEV JSON catalog into normalized articles + full KEV lookup map."""
    limit = max_items or settings.max_items_per_feed
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    vulns = payload.get("vulnerabilities", [])
    kev_map: dict[str, dict[str, Any]] = {}
    for v in vulns:
        if isinstance(v, dict) and v.get("cveID"):
            kev_map[str(v["cveID"]).upper()] = v

    sorted_vulns = sorted(vulns, key=lambda v: str(v.get("dateAdded", "")), reverse=True)
    entries: list[dict[str, str]] = []
    for v in sorted_vulns[:limit]:
        cve_id = str(v.get("cveID", "")).upper()
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        vuln_name = v.get("vulnerabilityName", "")
        short_desc = v.get("shortDescription", "")
        action = v.get("requiredAction", "")
        due = v.get("dueDate", "")
        ransomware = v.get("knownRansomwareCampaignUse", "Unknown")
        title = f"CISA KEV: {cve_id} — {vendor} {product} {vuln_name}".strip()
        summary = (
            f"{short_desc} Required action: {action} "
            f"(Due: {due}; Ransomware use: {ransomware}). Actively exploited in the wild."
        ).strip()
        entries.append(
            {
                "external_id": f"cisa-kev:{cve_id}",
                "title": title,
                "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
                "summary": summary[:1600],
                "published_at": _parse_datetime(v.get("dateAdded")),
            }
        )
    return str(payload.get("title") or "CISA Known Exploited Vulnerabilities"), entries, kev_map


def test_feed(url: str, feed_type: str = "rss") -> FeedTestResponse:
    """Fetch and parse a candidate feed URL to verify validity before saving."""
    pool = _http_pool()
    try:
        resp = pool.request("GET", url)
        if resp.status >= 400:
            return FeedTestResponse(ok=False, error=f"HTTP {resp.status} while fetching feed")
        if feed_type == "cisa_kev_json":
            title, entries, _ = parse_cisa_kev_json(resp.data, max_items=5)
        else:
            title, entries = parse_xml_feed(resp.data, max_items=5)
        return FeedTestResponse(
            ok=True,
            title=title,
            entry_count=len(entries),
            sample_titles=[e["title"] for e in entries[:4]],
        )
    except Exception as exc:
        return FeedTestResponse(ok=False, error=str(exc))


def _fetch_single_source(
    source: SourceOut,
    pool: urllib3.PoolManager,
) -> tuple[SourceOut, list[dict[str, str]], dict[str, dict[str, Any]] | None, str | None]:
    try:
        resp = pool.request("GET", source.url)
        if resp.status >= 400:
            return source, [], None, f"HTTP {resp.status}"
        if source.feed_type == "cisa_kev_json":
            _, entries, kev_map = parse_cisa_kev_json(resp.data)
            return source, entries, kev_map, None
        _, entries = parse_xml_feed(resp.data)
        return source, entries, None, None
    except Exception as exc:
        return source, [], None, str(exc)


def ingest_sources(
    db: Database,
    *,
    source_ids: list[int] | None = None,
    enrich: bool = True,
    recluster: bool = True,
) -> IngestResult:
    """Fetch enabled RSS/JSON sources concurrently, extract entities, enrich CVEs, and re-cluster."""
    started = time.monotonic()
    sources = db.list_sources(enabled_only=source_ids is None)
    if source_ids is not None:
        id_set = set(source_ids)
        sources = [s for s in sources if s.id in id_set]

    pool = _http_pool()
    details: list[IngestSourceResult] = []
    new_articles_total = 0
    succeeded = 0
    failed = 0
    discovered_cves: set[str] = set()
    signals_by_cve: dict[str, list[str]] = {}
    kev_catalog: dict[str, dict[str, Any]] | None = None

    with ThreadPoolExecutor(max_workers=min(settings.max_concurrent_fetches, max(1, len(sources)))) as executor:
        futures = [executor.submit(_fetch_single_source, s, pool) for s in sources]
        for fut in as_completed(futures):
            src, entries, maybe_kev, err = fut.result()
            if maybe_kev:
                kev_catalog = maybe_kev
            if err:
                failed += 1
                db.update_source_fetch_status(src.id, status="error", error=err[:300])
                details.append(
                    IngestSourceResult(
                        source_id=src.id,
                        source_name=src.name,
                        status="error",
                        new_articles=0,
                        error=err[:300],
                    )
                )
                continue

            succeeded += 1
            src_new = 0
            for entry in entries:
                entities = extract_entities(
                    entry["title"],
                    entry["summary"],
                    entry["url"],
                    source_category=src.category,
                )
                for cid in entities.cves:
                    discovered_cves.add(cid)
                    if entities.exploit_signals:
                        signals_by_cve.setdefault(cid, []).extend(entities.exploit_signals)

                _, is_new = db.upsert_article(
                    {
                        "source_id": src.id,
                        "external_id": entry["external_id"],
                        "title": entry["title"],
                        "url": entry["url"] or src.url,
                        "summary": entry["summary"],
                        "published_at": entry["published_at"],
                        "cves": entities.cves,
                        "mitre_techniques": entities.mitre_techniques,
                        "attack_vectors": entities.attack_vectors,
                        "threat_actors": entities.threat_actors,
                        "vendors": entities.vendors,
                        "exploit_signals": entities.exploit_signals,
                    }
                )
                if is_new:
                    src_new += 1

            new_articles_total += src_new
            db.update_source_fetch_status(src.id, status="ok", error=None)
            details.append(
                IngestSourceResult(
                    source_id=src.id,
                    source_name=src.name,
                    status="ok",
                    new_articles=src_new,
                )
            )

    cves_enriched = 0
    if enrich and discovered_cves:
        cves_enriched = enrich_cves(
            db,
            list(discovered_cves),
            kev_catalog=kev_catalog,
            signals_by_cve=signals_by_cve,
        )

    clusters_built = 0
    if recluster:
        clusters_built = rebuild_clusters(db)

    db.set_meta("last_ingest_at", utc_now_iso())
    duration = round(time.monotonic() - started, 2)
    return IngestResult(
        sources_processed=len(sources),
        sources_succeeded=succeeded,
        sources_failed=failed,
        new_articles=new_articles_total,
        cves_enriched=cves_enriched,
        clusters_built=clusters_built,
        duration_seconds=duration,
        details=sorted(details, key=lambda d: d.source_name),
    )

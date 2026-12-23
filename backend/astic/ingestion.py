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
from .intel_feeds import (
    parse_dshield_blocklist,
    parse_feodo_json,
    parse_honeylabs_json,
    parse_ipsum_text,
    parse_loldrivers_json,
    parse_lolrmm_json,
    parse_malwarebazaar_csv,
    parse_malwarebazaar_json,
    parse_ransomware_live_json,
    parse_spamhaus_drop_json,
    parse_sslbl_csv,
    parse_text_domain_list,
    parse_text_ip_list,
    parse_text_url_list,
    parse_threatfox_json,
    parse_urlhaus_json,
)
from .models import (
    FeedTestResponse,
    IOCCreate,
    IngestResult,
    IngestSourceResult,
    RansomwareVictimCreate,
    SourceOut,
)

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
    # Try simple YYYY-MM-DD or common human-readable dates (e.g. '21 Dec, 2026', 'Dec 21, 2026')
    for fmt in ("%Y-%m-%d", "%d %b, %Y", "%d %b %Y", "%b %d, %Y", "%B %d, %Y", "%d %B %Y"):
        try:
            dt = datetime.strptime(value[:32].strip(), fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except Exception:
            continue
    return utc_now_iso()


def parse_html_research_feed(
    html_bytes: bytes,
    *,
    base_url: str = "",
    max_items: int | None = None,
) -> tuple[str | None, list[dict[str, str]]]:
    """Fallback HTML extractor for security research index pages (e.g. research.jfrog.com/post/)."""
    import re
    from urllib.parse import urljoin

    limit = max_items or settings.max_items_per_feed
    text = html_bytes.decode("utf-8", errors="replace")

    title_m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    feed_title = clean_html(title_m.group(1)) if title_m else None

    date_re = re.compile(
        r"\b(\d{4}-\d{2}-\d{2}|\d{1,2}\s+[A-Z][a-z]{2,8},?\s+\d{4}|[A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4})\b"
    )
    entries: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    # Pass 1: Look for <article>...</article> blocks or card containers with post links
    blocks = re.findall(r"<article\b[^>]*>(.*?)</article>", text, re.IGNORECASE | re.DOTALL)
    if not blocks:
        # Generic link+context fallback for static sites like research.jfrog.com/post/
        for m in re.finditer(
            r'<a\b[^>]*href=["\']([^"\']+/post/[^"\'#?]+/?)["\'][^>]*>(.*?)</a>',
            text,
            re.IGNORECASE | re.DOTALL,
        ):
            href, inner = m.group(1).strip(), m.group(2)
            if "/post/page/" in href or href.rstrip("/").endswith("/post"):
                continue
            full_url = urljoin(base_url, href) if base_url else href
            if full_url in seen_urls:
                continue
            window = text[m.start() : min(len(text), m.end() + 700)]
            h_m = re.search(r"<h[1-4][^>]*>(.*?)</h[1-4]>", inner + window[:350], re.IGNORECASE | re.DOTALL)
            item_title = clean_html(h_m.group(1)) if h_m else clean_html(inner)
            if len(item_title) < 12:
                continue
            p_m = re.search(r"<p[^>]*>(.*?)</p>", window, re.IGNORECASE | re.DOTALL)
            summary = clean_html(p_m.group(1)) if p_m else ""
            d_m = date_re.search(clean_html(window))
            pub_iso = _parse_datetime(d_m.group(1)) if d_m else utc_now_iso()
            seen_urls.add(full_url)
            entries.append(
                {
                    "external_id": full_url,
                    "title": item_title[:240],
                    "url": full_url,
                    "summary": summary[:1600],
                    "published_at": pub_iso,
                }
            )
            if len(entries) >= limit:
                break
        return feed_title, entries

    for block in blocks:
        link_m = re.search(r'<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', block, re.IGNORECASE | re.DOTALL)
        if not link_m:
            continue
        href = link_m.group(1).strip()
        if "/page/" in href:
            continue
        full_url = urljoin(base_url, href) if base_url else href
        if full_url in seen_urls:
            continue
        h_m = re.search(r"<h[1-4][^>]*>(.*?)</h[1-4]>", block, re.IGNORECASE | re.DOTALL)
        item_title = clean_html(h_m.group(1)) if h_m else clean_html(link_m.group(2))
        if len(item_title) < 8:
            continue
        p_m = re.search(r"<p[^>]*>(.*?)</p>", block, re.IGNORECASE | re.DOTALL)
        summary = clean_html(p_m.group(1)) if p_m else clean_html(block)
        t_m = re.search(r'datetime=["\']([^"\']+)["\']', block, re.IGNORECASE)
        d_m = date_re.search(clean_html(block))
        pub_raw = t_m.group(1) if t_m else (d_m.group(1) if d_m else "")
        seen_urls.add(full_url)
        entries.append(
            {
                "external_id": full_url,
                "title": item_title[:240],
                "url": full_url,
                "summary": summary[:1600],
                "published_at": _parse_datetime(pub_raw),
            }
        )
        if len(entries) >= limit:
            break

    return feed_title, entries


def parse_xml_feed(
    xml_bytes: bytes,
    max_items: int | None = None,
    *,
    base_url: str = "",
) -> tuple[str | None, list[dict[str, str]]]:
    """Parse RSS 2.0, Atom 1.0, or RDF/RSS 1.0 XML (with HTML research-index fallback) into normalized entries."""
    limit = max_items or settings.max_items_per_feed
    head = xml_bytes[:400].lstrip().lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
        return parse_html_research_feed(xml_bytes, base_url=base_url, max_items=limit)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        if b"<html" in xml_bytes[:2000].lower() or b"<article" in xml_bytes[:8000].lower():
            return parse_html_research_feed(xml_bytes, base_url=base_url, max_items=limit)
        raise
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
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        vuln_name = str(v.get("vulnerabilityName", "")).strip()
        short_desc = v.get("shortDescription", "")
        action = v.get("requiredAction", "")
        due = v.get("dueDate", "")
        ransomware = v.get("knownRansomwareCampaignUse", "Unknown")
        if vuln_name and (
            (product and product.lower() in vuln_name.lower())
            or (vendor and vuln_name.lower().startswith(vendor.lower()))
        ):
            name_part = vuln_name
        else:
            prefix = f"{vendor} {product}".strip() if vendor and vendor.lower() not in product.lower() else product
            name_part = f"{prefix} {vuln_name}".strip()
        title = f"CISA KEV: {cve_id} — {name_part}".strip(" —")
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


def parse_k8s_cve_json(
    json_bytes: bytes,
    max_items: int | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Parse Kubernetes Official CVE JSON Feed (https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json)."""
    limit = max_items or settings.max_items_per_feed
    payload = json.loads(json_bytes.decode("utf-8", errors="replace"))
    items = payload.get("items", []) if isinstance(payload, dict) else []
    entries: list[dict[str, str]] = []
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("id") or "").strip()
        title = clean_html(str(item.get("title") or cve_id))
        summary = clean_html(str(item.get("summary") or item.get("content_text") or title))
        url = str(item.get("url") or item.get("external_url") or "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/").strip()
        pub = _parse_datetime(item.get("date_published") or item.get("date_modified"))
        if cve_id and cve_id.upper() not in title.upper():
            title = f"Kubernetes {cve_id} — {title}"
        elif "kubernetes" not in title.lower():
            title = f"Kubernetes: {title}"
        entries.append(
            {
                "external_id": cve_id or url,
                "title": title[:240],
                "url": url,
                "summary": summary[:1600],
                "published_at": pub,
            }
        )
    return str(payload.get("title") or "Kubernetes Official CVE Feed"), entries


def parse_apple_security_html(
    html_bytes: bytes,
    *,
    base_url: str = "https://support.apple.com/en-us/100100",
    max_items: int | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Parse Apple Security Releases HTML table, skipping non-CVE releases."""
    import re
    from urllib.parse import urljoin

    limit = max_items or settings.max_items_per_feed
    text = html_bytes.decode("utf-8", errors="replace")
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for row_html in re.findall(r"<tr\b[^>]*>(.*?)</tr>", text, re.IGNORECASE | re.DOTALL):
        cells = re.findall(r"<td\b[^>]*>(.*?)</td>", row_html, re.IGNORECASE | re.DOTALL)
        if len(cells) < 3:
            continue
        c0_raw, c1_raw, c2_raw = cells[0], cells[1], cells[2]
        c0_text = clean_html(c0_raw)
        if not c0_text or "no published cve" in c0_text.lower():
            continue
        link_m = re.search(r'<a\b[^>]*href=["\']([^"\']+)["\']', c0_raw, re.IGNORECASE)
        href = link_m.group(1).strip() if link_m else ""
        full_url = urljoin(base_url, href) if href else base_url
        if full_url in seen and href:
            continue
        seen.add(full_url)
        avail = clean_html(c1_raw)
        rel_date = clean_html(c2_raw)
        title = f"Apple Security Release: {c0_text}"
        summary = f"Apple published security content for {c0_text} (available for: {avail or 'Apple platforms'}, released {rel_date})."
        entries.append(
            {
                "external_id": full_url if href else f"apple:{c0_text}:{rel_date}",
                "title": title[:240],
                "url": full_url,
                "summary": summary[:1600],
                "published_at": _parse_datetime(rel_date),
            }
        )
        if len(entries) >= limit:
            break
    return "Apple Security Releases", entries


def parse_broadcom_vmsa_json(
    json_bytes: bytes,
    max_items: int | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Parse VMware by Broadcom Support Portal security advisory JSON API response."""
    limit = max_items or settings.max_items_per_feed
    payload = json.loads(json_bytes.decode("utf-8", errors="replace"))
    data = payload.get("data", {}) if isinstance(payload, dict) else {}
    rows = data.get("list", []) if isinstance(data, dict) else (payload if isinstance(payload, list) else [])
    entries: list[dict[str, str]] = []
    for item in rows[:limit]:
        if not isinstance(item, dict):
            continue
        title = clean_html(str(item.get("title") or item.get("documentId") or ""))
        if not title:
            continue
        doc_id = str(item.get("documentId") or item.get("notificationId") or title).strip()
        sev = str(item.get("severity") or "").strip()
        cves = str(item.get("affectedCve") or item.get("cve") or "").strip()
        url = str(item.get("notificationUrl") or item.get("url") or "https://support.broadcom.com/web/ecx/security-advisory?segment=VC").strip()
        if url.startswith("/"):
            url = f"https://support.broadcom.com{url}"
        pub_raw = str(item.get("published") or item.get("updated") or item.get("publishedDate") or "")
        summary_parts = [f"Broadcom VMware Security Advisory ({doc_id})."]
        if sev:
            summary_parts.append(f"Severity: {sev}.")
        if cves:
            summary_parts.append(f"CVEs: {cves}.")
        entries.append(
            {
                "external_id": f"broadcom-vmsa:{doc_id}",
                "title": f"VMware {title}" if "vmware" not in title.lower() and "vmsa" not in title.lower() else title[:240],
                "url": url,
                "summary": " ".join(summary_parts)[:1600],
                "published_at": _parse_datetime(pub_raw),
            }
        )
    return "VMware by Broadcom Security Advisories (VMSA)", entries


def parse_redhat_cvrf_json(
    json_bytes: bytes,
    max_items: int | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Parse Red Hat Security Data API (cvrf.json) into high/critical RHSA entries."""
    limit = max_items or settings.max_items_per_feed
    payload = json.loads(json_bytes.decode("utf-8", errors="replace"))
    rows = payload if isinstance(payload, list) else []
    entries: list[dict[str, str]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        sev = str(item.get("severity") or "").strip().lower()
        # Noise filter: skip low-severity routine package rebuilds
        if sev and sev not in ("critical", "important", "high"):
            continue
        rhsa = str(item.get("RHSA") or "").strip()
        cves = [str(c).upper() for c in (item.get("CVEs") or []) if c]
        packages = [str(p) for p in (item.get("released_packages") or [])[:4]]
        url = f"https://access.redhat.com/errata/{rhsa}" if rhsa else str(item.get("resource_url") or "https://access.redhat.com/security/security-updates/")
        cve_label = f" ({', '.join(cves[:3])})" if cves else ""
        title = f"Red Hat {sev.title() or 'Security'} Advisory {rhsa}{cve_label}"
        summary = (
            f"Red Hat Security Advisory {rhsa} ({sev or 'security'}) addressing {', '.join(cves[:6]) or 'multiple flaws'}. "
            + (f"Packages: {', '.join(packages)}." if packages else "")
        ).strip()
        entries.append(
            {
                "external_id": rhsa or url,
                "title": title[:240],
                "url": url,
                "summary": summary[:1600],
                "published_at": _parse_datetime(item.get("released_on")),
            }
        )
        if len(entries) >= limit:
            break
    return "Red Hat Security Advisories (RHSA)", entries


SECURITY_SIGNAL_RE = None


def _should_keep_entry(source: SourceOut, entry: dict[str, str]) -> bool:
    """Filter out routine non-security maintenance/beta announcements for chatty feeds."""
    import re

    tags = {t.lower() for t in (source.tags or [])}
    if "security-only-filter" not in tags:
        return True
    blob = f"{entry.get('title', '')} {entry.get('summary', '')}".lower()
    if re.search(r"cve-\d{4}-\d{4,7}", blob):
        return True
    # Drop obvious Chrome/GitLab dev/beta/canary/maintenance noise without security keywords
    if any(noise in blob for noise in ("chrome dev ", "chrome beta ", "canary channel", "stability and performance improvements")):
        if not any(k in blob for k in ("security fix", "vulnerability", "zero-day", "0-day", "exploited", "critical", "high severity")):
            return False
    security_terms = (
        "security",
        "vulnerability",
        "vulnerabilities",
        "zero-day",
        "0-day",
        "exploit",
        "critical",
        "high severity",
        "privilege escalation",
        "remote code execution",
        "arbitrary code",
        "use after free",
        "type confusion",
        "sandbox escape",
        "buffer overflow",
        "authentication bypass",
        "patch release",
    )
    return any(term in blob for term in security_terms)


def _resolve_abusech_auth_key(db: Database | None = None) -> str | None:
    if db is not None:
        from .integrations import get_integration_key

        key = get_integration_key(db, "abusech")
        if key:
            return key
    import os
    return (
        os.environ.get("ASTIC_ABUSECH_AUTH_KEY")
        or os.environ.get("ABUSECH_AUTH_KEY")
        or settings.abusech_auth_key
        or None
    )


def _request_feed(
    pool: urllib3.PoolManager,
    url: str,
    feed_type: str,
    *,
    db: Database | None = None,
) -> tuple[urllib3.BaseHTTPResponse | None, str | None]:
    """Fetch a feed URL, applying abuse.ch Community API v1 Auth-Key headers and POST payloads when required."""
    lower_url = url.lower()
    is_abusech_api = any(
        host in lower_url
        for host in ("threatfox-api.abuse.ch", "urlhaus-api.abuse.ch", "mb-api.abuse.ch")
    )
    is_legacy_abusech_export = any(
        legacy in lower_url
        for legacy in (
            "threatfox.abuse.ch/export/",
            "urlhaus.abuse.ch/downloads/",
            "bazaar.abuse.ch/export/",
        )
    )
    if is_legacy_abusech_export:
        return None, (
            "Legacy keyless abuse.ch file export was retired (HTTP 410). "
            "Switch to the Community API v1 endpoint and add your free Auth-Key in Integrations (https://auth.abuse.ch/)."
        )

    headers: dict[str, str] = {}
    if is_abusech_api:
        auth_key = _resolve_abusech_auth_key(db)
        if not auth_key:
            return None, (
                "Requires free abuse.ch Auth-Key (add in Integrations panel or set ASTIC_ABUSECH_AUTH_KEY from https://auth.abuse.ch/)"
            )
        headers["Auth-Key"] = auth_key

    if feed_type == "threatfox_json" and "threatfox-api.abuse.ch" in lower_url:
        headers["Content-Type"] = "application/json"
        body = json.dumps({"query": "get_iocs", "days": 3}).encode("utf-8")
        resp = pool.request("POST", url, body=body, headers=headers)
    elif feed_type in ("malwarebazaar_json", "malwarebazaar_csv") and "mb-api.abuse.ch" in lower_url:
        resp = pool.request(
            "POST",
            url,
            fields={"query": "get_recent", "selector": "100"},
            encode_multipart=False,
            headers=headers,
        )
    elif feed_type == "broadcom_vmsa_json":
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        body = json.dumps(
            {
                "pageNumber": 0,
                "pageSize": 25,
                "searchVal": "",
                "segment": "VC",
                "sortInfo": {"column": "", "order": ""},
            }
        ).encode("utf-8")
        resp = pool.request("POST", url, body=body, headers=headers)
    else:
        resp = pool.request("GET", url, headers=headers or None)

    if resp.status == 401 and is_abusech_api:
        return None, "HTTP 401 Unauthorized from abuse.ch API — verify your Auth-Key in Integrations (https://auth.abuse.ch/)"
    if resp.status >= 400:
        return None, f"HTTP {resp.status}"
    return resp, None


def test_feed(
    url: str,
    feed_type: str = "rss",
    *,
    db: Database | None = None,
    taxii_collection_id: str | None = None,
    auth_header_name: str | None = None,
    auth_secret: str | None = None,
) -> FeedTestResponse:
    """Fetch and parse a candidate feed URL to verify validity before saving."""
    from .allowlist import get_allowlist
    from .stix_taxii import discover_taxii2_collections, fetch_taxii2_feed, parse_stix2_bundle

    pool = _http_pool()
    al = get_allowlist(db, auto_sync=False)
    try:
        if feed_type == "taxii2":
            api_root, cols, terr = discover_taxii2_collections(
                url,
                auth_header_name=auth_header_name,
                auth_secret=auth_secret,
                http=pool,
            )
            if not terr and cols and "/objects" not in url.lower():
                samples = [f"{c.get('title') or c.get('id')} ({c.get('id')})" for c in cols[:5]]
                return FeedTestResponse(
                    ok=True,
                    title=f"TAXII 2.1 ({api_root})",
                    entry_count=len(cols),
                    sample_titles=samples,
                )
            title, entries, iocs, err = fetch_taxii2_feed(
                url,
                collection_id=taxii_collection_id,
                auth_header_name=auth_header_name,
                auth_secret=auth_secret,
                allowlist=al,
                http=pool,
                max_objects=15,
            )
            if err:
                return FeedTestResponse(ok=False, error=err)
            samples = [f"[{i.ioc_type}] {i.value}" for i in iocs[:4]] or [e["title"] for e in entries[:4]]
            return FeedTestResponse(ok=True, title=title, entry_count=len(iocs) + len(entries), sample_titles=samples)

        resp, req_err = _request_feed(pool, url, feed_type, db=db)
        if req_err or resp is None:
            return FeedTestResponse(ok=False, error=req_err or "Failed to fetch feed")
        if feed_type == "cisa_kev_json":
            title, entries, _ = parse_cisa_kev_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "k8s_cve_json":
            title, entries = parse_k8s_cve_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "apple_security_html":
            title, entries = parse_apple_security_html(resp.data, base_url=url, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "broadcom_vmsa_json":
            title, entries = parse_broadcom_vmsa_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "redhat_cvrf_json":
            title, entries = parse_redhat_cvrf_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "ransomware_live_json":
            title, entries, victims = parse_ransomware_live_json(resp.data, max_items=10)
            samples = [f"[{v.group_name}] {v.victim_name} ({v.sector})" for v in victims[:4]]
            count = len(victims)
        elif feed_type == "loldrivers_json":
            title, entries, _ = parse_loldrivers_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "lolrmm_json":
            title, entries = parse_lolrmm_json(resp.data, max_items=5)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        elif feed_type == "threatfox_json":
            title, _, iocs = parse_threatfox_json(resp.data, max_items=10)
            samples = [f"[{i.ioc_type}] {i.value} ({i.malware_family or 'C2'})" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "urlhaus_json":
            title, _, iocs = parse_urlhaus_json(resp.data, max_items=10)
            samples = [f"[url] {i.value[:70]}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "malwarebazaar_json":
            title, _, iocs = parse_malwarebazaar_json(resp.data, max_items=10)
            samples = [f"[sha256] {i.value[:20]}... ({i.malware_family or 'Malware'})" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "malwarebazaar_csv":
            title, _, iocs = parse_malwarebazaar_csv(resp.data, max_items=10)
            samples = [f"[sha256] {i.value[:20]}... ({i.malware_family or 'Malware'})" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "text_ip_list":
            title, _, iocs = parse_text_ip_list(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[ip] {i.value}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "text_domain_list":
            title, _, iocs = parse_text_domain_list(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[domain] {i.value}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "text_url_list":
            title, _, iocs = parse_text_url_list(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[url] {i.value[:70]}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "ipsum_text":
            title, _, iocs = parse_ipsum_text(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[ip] {i.value} (conf {i.confidence}%)" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "honeylabs_json":
            title, _, iocs = parse_honeylabs_json(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[{i.ioc_type}] {i.value}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "feodo_json":
            title, _, iocs = parse_feodo_json(resp.data, max_items=10, allowlist=al)
            samples = [f"[ip] {i.value} ({i.malware_family})" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "sslbl_csv":
            title, _, iocs = parse_sslbl_csv(resp.data, max_items=10, allowlist=al)
            samples = [f"[{i.ioc_type}] {i.value}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "dshield_blocklist":
            title, _, iocs = parse_dshield_blocklist(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[cidr] {i.value}" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "spamhaus_drop_json":
            title, _, iocs = parse_spamhaus_drop_json(resp.data, source_url=url, max_items=10, allowlist=al)
            samples = [f"[cidr] {i.value} ({i.malware_family})" for i in iocs[:4]]
            count = len(iocs)
        elif feed_type == "stix2_json":
            title, entries, iocs = parse_stix2_bundle(resp.data, source_url=url, allowlist=al, max_items=15)
            samples = [f"[{i.ioc_type}] {i.value}" for i in iocs[:4]] or [e["title"] for e in entries[:4]]
            count = len(iocs) + len(entries)
        else:
            title, entries = parse_xml_feed(resp.data, max_items=5, base_url=url)
            samples = [e["title"] for e in entries[:4]]
            count = len(entries)
        return FeedTestResponse(
            ok=True,
            title=title,
            entry_count=count,
            sample_titles=samples,
        )
    except Exception as exc:
        return FeedTestResponse(ok=False, error=str(exc))


def _fetch_single_source(
    source: SourceOut,
    pool: urllib3.PoolManager,
    *,
    db: Database | None = None,
    allowlist: Any = None,
) -> tuple[
    SourceOut,
    list[dict[str, str]],
    dict[str, dict[str, Any]] | None,
    list[IOCCreate],
    list[RansomwareVictimCreate],
    str | None,
    dict[str, int],
]:
    stats: dict[str, int] = {"raw_seen": 0, "dropped": 0}
    try:
        ft = source.feed_type
        if ft == "taxii2":
            from .stix_taxii import fetch_taxii2_feed

            hname, secret = db.get_source_auth(source.id) if db is not None else (source.auth_header_name, None)
            _, entries, iocs, terr = fetch_taxii2_feed(
                source.url,
                collection_id=source.taxii_collection_id,
                auth_header_name=hname or source.auth_header_name,
                auth_secret=secret,
                source_name=source.name,
                allowlist=allowlist,
                http=pool,
                max_objects=150,
                stats_out=stats,
            )
            return source, entries, None, iocs, [], terr, stats

        resp, req_err = _request_feed(pool, source.url, ft, db=db)
        if req_err or resp is None:
            return source, [], None, [], [], req_err or "Failed to fetch feed", stats
        if ft == "cisa_kev_json":
            _, entries, kev_map = parse_cisa_kev_json(resp.data)
            stats["raw_seen"] = len(entries)
            return source, entries, kev_map, [], [], None, stats
        if ft == "k8s_cve_json":
            _, entries = parse_k8s_cve_json(resp.data)
            stats["raw_seen"] = len(entries)
            return source, entries, None, [], [], None, stats
        if ft == "apple_security_html":
            _, entries = parse_apple_security_html(resp.data, base_url=source.url)
            stats["raw_seen"] = len(entries)
            return source, entries, None, [], [], None, stats
        if ft == "broadcom_vmsa_json":
            _, entries = parse_broadcom_vmsa_json(resp.data)
            stats["raw_seen"] = len(entries)
            return source, entries, None, [], [], None, stats
        if ft == "redhat_cvrf_json":
            _, entries = parse_redhat_cvrf_json(resp.data)
            stats["raw_seen"] = len(entries)
            return source, entries, None, [], [], None, stats
        if ft == "ransomware_live_json":
            _, entries, victims = parse_ransomware_live_json(resp.data)
            stats["raw_seen"] = len(victims)
            return source, entries, None, [], victims, None, stats
        if ft == "loldrivers_json":
            _, entries, iocs = parse_loldrivers_json(resp.data)
            stats["raw_seen"] = len(entries) + len(iocs)
            return source, entries, None, iocs, [], None, stats
        if ft == "lolrmm_json":
            _, entries = parse_lolrmm_json(resp.data)
            stats["raw_seen"] = len(entries)
            return source, entries, None, [], [], None, stats
        if ft == "threatfox_json":
            _, entries, iocs = parse_threatfox_json(resp.data)
            stats["raw_seen"] = len(iocs)
            return source, entries, None, iocs, [], None, stats
        if ft == "urlhaus_json":
            _, entries, iocs = parse_urlhaus_json(resp.data)
            stats["raw_seen"] = len(iocs)
            return source, entries, None, iocs, [], None, stats
        if ft == "malwarebazaar_json":
            _, entries, iocs = parse_malwarebazaar_json(resp.data)
            stats["raw_seen"] = len(iocs)
            return source, entries, None, iocs, [], None, stats
        if ft == "malwarebazaar_csv":
            _, entries, iocs = parse_malwarebazaar_csv(resp.data)
            stats["raw_seen"] = len(iocs)
            return source, entries, None, iocs, [], None, stats
        if ft == "text_ip_list":
            _, entries, iocs = parse_text_ip_list(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "text_domain_list":
            _, entries, iocs = parse_text_domain_list(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "text_url_list":
            _, entries, iocs = parse_text_url_list(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "ipsum_text":
            _, entries, iocs = parse_ipsum_text(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "honeylabs_json":
            _, entries, iocs = parse_honeylabs_json(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "feodo_json":
            _, entries, iocs = parse_feodo_json(
                resp.data, source_name=source.name, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "sslbl_csv":
            _, entries, iocs = parse_sslbl_csv(
                resp.data, source_name=source.name, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "dshield_blocklist":
            _, entries, iocs = parse_dshield_blocklist(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "spamhaus_drop_json":
            _, entries, iocs = parse_spamhaus_drop_json(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats
        if ft == "stix2_json":
            from .stix_taxii import parse_stix2_bundle

            _, entries, iocs = parse_stix2_bundle(
                resp.data, source_name=source.name, source_url=source.url, allowlist=allowlist, stats_out=stats
            )
            return source, entries, None, iocs, [], None, stats

        _, raw_entries = parse_xml_feed(resp.data, base_url=source.url)
        entries = [e for e in raw_entries if _should_keep_entry(source, e)]
        stats["raw_seen"] = len(raw_entries)
        stats["dropped"] = max(0, len(raw_entries) - len(entries))
        return source, entries, None, [], [], None, stats
    except Exception as exc:
        return source, [], None, [], [], str(exc), stats


def ingest_sources(
    db: Database,
    *,
    source_ids: list[int] | None = None,
    enrich: bool = True,
    recluster: bool = True,
) -> IngestResult:
    """Fetch enabled feeds, auto-extract blog IOCs, gate via Tranco allowlist, sync ETDA/Malpedia, re-cluster, link IOCs & priority-enrich."""
    from .allowlist import get_allowlist
    from .ioc_extractor import MAX_BLOG_HTML_FETCHES_PER_RUN, fetch_and_extract_blog_iocs

    started = time.monotonic()
    db.expire_stale_iocs()
    sources = db.list_sources(enabled_only=source_ids is None)
    if source_ids is not None:
        id_set = set(source_ids)
        sources = [s for s in sources if s.id in id_set]

    pool = _http_pool()
    allowlist = get_allowlist(db, auto_sync=enrich, http=pool)

    details: list[IngestSourceResult] = []
    new_articles_total = 0
    succeeded = 0
    failed = 0
    discovered_cves: set[str] = set()
    signals_by_cve: dict[str, list[str]] = {}
    kev_catalog: dict[str, dict[str, Any]] | None = None
    blog_html_budget = MAX_BLOG_HTML_FETCHES_PER_RUN

    with ThreadPoolExecutor(max_workers=min(settings.max_concurrent_fetches, max(1, len(sources)))) as executor:
        futures = [
            executor.submit(_fetch_single_source, s, pool, db=db, allowlist=allowlist)
            for s in sources
        ]
        for fut in as_completed(futures):
            src, entries, maybe_kev, parsed_iocs, parsed_victims, err, stats = fut.result()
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
            entries_with_entities: list[tuple[dict[str, str], Any, bool]] = []
            for entry in entries:
                pub_year = int(entry["published_at"][:4]) if entry.get("published_at", "")[:4].isdigit() else None
                entities = extract_entities(
                    entry["title"],
                    entry["summary"],
                    entry["url"],
                    source_category=src.category,
                    reference_year=pub_year,
                    max_cve_year_gap=settings.cve_cluster_year_gap,
                    max_cve_age_years=settings.cve_max_age_years,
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
                        "malware_families": entities.malware_families or [],
                        "vendors": entities.vendors,
                        "exploit_signals": entities.exploit_signals,
                    }
                )
                if is_new:
                    src_new += 1
                entries_with_entities.append((entry, entities, is_new))

            # Auto-extract defanged IOCs from eligible high-trust research/DFIR/supply-chain blogs
            blog_dropped = 0
            if entries_with_entities and blog_html_budget >= 0:
                blog_iocs, blog_dropped, used_fetches = fetch_and_extract_blog_iocs(
                    src.name,
                    src.category,
                    src.feed_type,
                    src.tags,
                    entries_with_entities,
                    allowlist=allowlist,
                    http=pool,
                    remaining_html_budget=blog_html_budget,
                )
                blog_html_budget = max(0, blog_html_budget - used_fetches)
                if blog_iocs:
                    parsed_iocs = [*parsed_iocs, *blog_iocs]

            for ioc_payload in parsed_iocs:
                db.upsert_ioc(ioc_payload)
            for victim_payload in parsed_victims:
                db.upsert_ransomware_victim(victim_payload)

            new_count = src_new + len(parsed_iocs) + len(parsed_victims)
            new_articles_total += src_new
            db.update_source_fetch_status(
                src.id,
                status="ok",
                error=None,
                new_items=new_count,
                raw_seen=stats.get("raw_seen", 0) + blog_dropped,
                dropped=stats.get("dropped", 0) + blog_dropped,
            )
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

    if enrich:
        from .malware_families import sync_malpedia_families
        from .threat_actors import sync_etda_threat_actors

        last_etda = db.get_meta("etda_last_sync_at")
        should_sync_etda = True
        if last_etda:
            try:
                last_dt = datetime.fromisoformat(last_etda.replace("Z", "+00:00"))
                if (datetime.now(timezone.utc) - last_dt).total_seconds() < 86400:
                    should_sync_etda = False
            except Exception:
                pass
        if should_sync_etda:
            sync_etda_threat_actors(db, http=pool)

        sync_malpedia_families(db, http=pool)

    clusters_built = 0
    if recluster:
        clusters_built = rebuild_clusters(db)

    # Link blog-extracted & CVE-tagged IOCs directly to parent clusters BEFORE spending IP enrichment quotas
    db.link_iocs_to_clusters()

    if enrich:
        from .enrichment import enrich_iocs

        enrich_iocs(
            db,
            http=pool,
            max_lookups=40,
            max_greynoise_lookups=5,
            max_abuseipdb_lookups=40,
            max_crowdsec_lookups=10,
        )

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

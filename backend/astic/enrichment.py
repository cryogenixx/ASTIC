from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import urllib3

from .config import settings
from .database import Database, utc_now_iso
from .models import CveEnrichment, ExploitMaturity

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"

POC_URL_HINTS = (
    "exploit-db.com",
    "packetstormsecurity",
    "metasploit",
    "nuclei-templates",
    "/poc",
    "poc-",
    "-poc",
    "exploit",
)


def _http_pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(
        maxsize=16,
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        retries=urllib3.Retry(total=1, backoff_factor=0.3, status_forcelist=[429, 500, 502, 503, 504]),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
    )


def compute_exploit_maturity(
    *,
    in_kev: bool = False,
    epss_score: float | None = None,
    poc_references: list[str] | None = None,
    article_signals: list[str] | None = None,
    has_cvss: bool = False,
) -> ExploitMaturity:
    signals = set(article_signals or [])
    pocs = poc_references or []

    if in_kev:
        return "weaponized_kev"
    if "active_exploitation" in signals or (epss_score is not None and epss_score >= 0.70):
        return "active_exploitation"
    if pocs or "poc_available" in signals or (epss_score is not None and epss_score >= 0.25):
        return "poc_available"
    if has_cvss or epss_score is not None:
        return "unproven"
    return "unknown"


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def fetch_cisa_kev_catalog(http: urllib3.PoolManager | None = None) -> dict[str, dict[str, Any]]:
    """Fetch CISA KEV JSON and return mapping of CVE ID -> entry metadata."""
    pool = http or _http_pool()
    try:
        resp = pool.request("GET", CISA_KEV_URL)
        if resp.status != 200:
            logger.warning("CISA KEV fetch returned HTTP %s", resp.status)
            return {}
        payload = json.loads(resp.data.decode("utf-8", errors="replace"))
        vulns = payload.get("vulnerabilities", [])
        return {
            str(v["cveID"]).upper(): v
            for v in vulns
            if isinstance(v, dict) and v.get("cveID")
        }
    except Exception as exc:
        logger.info("CISA KEV fetch unavailable: %s", exc)
        return {}


def fetch_epss_batch(
    cve_ids: list[str],
    http: urllib3.PoolManager | None = None,
) -> dict[str, tuple[float, float]]:
    """Query FIRST.org EPSS API in batches of 40 CVEs."""
    if not cve_ids:
        return {}
    pool = http or _http_pool()
    results: dict[str, tuple[float, float]] = {}
    batch_size = 40
    for i in range(0, len(cve_ids), batch_size):
        chunk = cve_ids[i : i + batch_size]
        url = f"{FIRST_EPSS_URL}?cve={','.join(chunk)}"
        try:
            resp = pool.request("GET", url)
            if resp.status != 200:
                continue
            payload = json.loads(resp.data.decode("utf-8", errors="replace"))
            for item in payload.get("data", []):
                cid = str(item.get("cve", "")).upper()
                if cid:
                    epss = float(item.get("epss", 0.0))
                    pct = float(item.get("percentile", 0.0))
                    results[cid] = (epss, pct)
        except Exception as exc:
            logger.info("EPSS batch fetch unavailable: %s", exc)
            break
    return results


def _parse_cve_org_record(cve_id: str, data: dict[str, Any]) -> dict[str, Any]:
    containers = data.get("containers", {})
    cna = containers.get("cna", {})
    adps = containers.get("adp", []) or []

    # Collect metrics from CNA and ADP (CISA ADP often adds CVSS when CNA omits it)
    metrics_list: list[dict[str, Any]] = []
    if isinstance(cna.get("metrics"), list):
        metrics_list.extend(cna["metrics"])
    for adp in adps:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            metrics_list.extend(adp["metrics"])

    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_severity: str | None = None
    cvss_vector: str | None = None
    attack_vector: str | None = None

    for key, ver in (
        ("cvssV4_0", "4.0"),
        ("cvssV3_1", "3.1"),
        ("cvssV3_0", "3.0"),
        ("cvssV2_0", "2.0"),
    ):
        for m in metrics_list:
            if isinstance(m, dict) and key in m and isinstance(m[key], dict):
                blk = m[key]
                score = blk.get("baseScore")
                if score is not None:
                    cvss_score = float(score)
                    cvss_version = str(blk.get("version") or ver)
                    cvss_severity = str(blk.get("baseSeverity") or severity_from_cvss(cvss_score) or "").upper()
                    cvss_vector = blk.get("vectorString")
                    attack_vector = blk.get("attackVector")
                    break
        if cvss_score is not None:
            break

    # Description
    description: str | None = None
    for desc in cna.get("descriptions", []) or []:
        if isinstance(desc, dict) and desc.get("lang", "").startswith("en"):
            description = desc.get("value")
            break

    # CWE IDs
    cwe_ids: list[str] = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            cwe_id = d.get("cweId")
            if cwe_id and cwe_id not in cwe_ids:
                cwe_ids.append(str(cwe_id))

    # PoC / Exploit references
    poc_refs: list[str] = []
    refs = list(cna.get("references", []) or [])
    for adp in adps:
        if isinstance(adp, dict):
            refs.extend(adp.get("references", []) or [])
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "")
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags or any(h in url.lower() for h in POC_URL_HINTS):
            if url and url not in poc_refs:
                poc_refs.append(url)

    # Official CNA title (e.g. "Windows HTTP.sys Remote Code Execution Vulnerability")
    vuln_name = str(cna.get("title") or "").strip() or None
    if not vuln_name:
        affected = cna.get("affected") or []
        if isinstance(affected, list) and affected and isinstance(affected[0], dict):
            ven = str(affected[0].get("vendor") or "").strip()
            prod = str(affected[0].get("product") or "").strip()
            if prod and prod.lower() not in ("n/a", "unknown"):
                vuln_name = f"{ven} {prod}".strip() if ven and ven.lower() not in prod.lower() and ven.lower() != "n/a" else prod

    return {
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "attack_vector": attack_vector,
        "vuln_name": vuln_name,
        "description": description,
        "cwe_ids": cwe_ids[:5],
        "poc_references": poc_refs[:5],
    }


def fetch_cve_metadata(cve_id: str, http: urllib3.PoolManager | None = None) -> dict[str, Any] | None:
    """Fetch CVE CVSS/CWE/description from CVE.org (no API key), falling back to NVD if configured."""
    pool = http or _http_pool()
    try:
        resp = pool.request("GET", CVE_ORG_URL.format(cve_id=cve_id))
        if resp.status == 200:
            data = json.loads(resp.data.decode("utf-8", errors="replace"))
            return _parse_cve_org_record(cve_id, data)
    except Exception as exc:
        logger.debug("CVE.org lookup failed for %s: %s", cve_id, exc)

    if settings.nvd_api_key:
        try:
            headers = {"apiKey": settings.nvd_api_key}
            resp = pool.request("GET", NVD_API_URL.format(cve_id=cve_id), headers=headers)
            if resp.status == 200:
                payload = json.loads(resp.data.decode("utf-8", errors="replace"))
                vulns = payload.get("vulnerabilities", [])
                if vulns:
                    cve_obj = vulns[0].get("cve", {})
                    metrics = cve_obj.get("metrics", {})
                    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
                        if metrics.get(key):
                            cvss_data = metrics[key][0].get("cvssData", {})
                            score = cvss_data.get("baseScore")
                            return {
                                "cve_id": cve_id,
                                "cvss_score": float(score) if score is not None else None,
                                "cvss_version": str(cvss_data.get("version") or ver),
                                "cvss_severity": str(cvss_data.get("baseSeverity") or severity_from_cvss(score) or "").upper(),
                                "cvss_vector": cvss_data.get("vectorString"),
                                "attack_vector": cvss_data.get("attackVector"),
                                "description": next(
                                    (d.get("value") for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"),
                                    None,
                                ),
                                "cwe_ids": [],
                                "poc_references": [],
                            }
        except Exception as exc:
            logger.debug("NVD lookup failed for %s: %s", cve_id, exc)
    return None


def enrich_cves(
    db: Database,
    cve_ids: list[str],
    *,
    kev_catalog: dict[str, dict[str, Any]] | None = None,
    signals_by_cve: dict[str, list[str]] | None = None,
    max_live_lookups: int = 35,
) -> int:
    """Enrich extracted CVEs with CISA KEV, FIRST EPSS, CVE.org CVSS, and exploit maturity."""
    unique_cves = sorted({c.upper() for c in cve_ids if c})
    if not unique_cves:
        return 0

    existing_map = db.get_cves_map(unique_cves)
    http = _http_pool()

    kev_map = kev_catalog if kev_catalog is not None else fetch_cisa_kev_catalog(http)
    epss_map = fetch_epss_batch(unique_cves, http)

    # Fetch CVE.org metadata for CVEs missing CVSS scores or official vulnerability titles (capped per run for speed)
    need_cvss = [
        cid for cid in unique_cves
        if cid not in existing_map or existing_map[cid].cvss_score is None or not existing_map[cid].vuln_name
    ][:max_live_lookups]

    cve_meta_map: dict[str, dict[str, Any]] = {}
    if need_cvss:
        with ThreadPoolExecutor(max_workers=min(6, len(need_cvss))) as executor:
            futs = {executor.submit(fetch_cve_metadata, cid, http): cid for cid in need_cvss}
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    meta = fut.result()
                    if meta:
                        cve_meta_map[cid] = meta
                except Exception:
                    continue

    enriched_count = 0
    now = utc_now_iso()
    for cid in unique_cves:
        prev = existing_map.get(cid)
        meta = cve_meta_map.get(cid, {})
        kev = kev_map.get(cid)
        epss_tuple = epss_map.get(cid)

        in_kev = bool(kev) or (prev.in_kev if prev else False)
        cvss_score = meta.get("cvss_score") if meta.get("cvss_score") is not None else (prev.cvss_score if prev else None)
        epss_score = epss_tuple[0] if epss_tuple else (prev.epss_score if prev else None)
        epss_pct = epss_tuple[1] if epss_tuple else (prev.epss_percentile if prev else None)
        poc_refs = meta.get("poc_references") or (prev.poc_references if prev else [])
        article_signals = (signals_by_cve or {}).get(cid, [])

        maturity = compute_exploit_maturity(
            in_kev=in_kev,
            epss_score=epss_score,
            poc_references=poc_refs,
            article_signals=article_signals,
            has_cvss=cvss_score is not None,
        )

        kev_vuln_name = str(kev.get("vulnerabilityName") or "").strip() if kev else ""
        if kev_vuln_name and kev:
            kev_vendor = str(kev.get("vendorProject") or "").strip()
            kev_prod = str(kev.get("product") or "").strip()
            if kev_prod and kev_prod.lower() not in kev_vuln_name.lower():
                prefix = f"{kev_vendor} {kev_prod}".strip() if kev_vendor and kev_vendor.lower() not in kev_prod.lower() else kev_prod
                kev_vuln_name = f"{prefix} — {kev_vuln_name}"

        record = CveEnrichment(
            cve_id=cid,
            cvss_score=cvss_score,
            cvss_version=meta.get("cvss_version") or (prev.cvss_version if prev else None),
            cvss_severity=meta.get("cvss_severity") or (prev.cvss_severity if prev else severity_from_cvss(cvss_score)),
            cvss_vector=meta.get("cvss_vector") or (prev.cvss_vector if prev else None),
            epss_score=epss_score,
            epss_percentile=epss_pct,
            in_kev=in_kev,
            kev_date_added=(kev.get("dateAdded") if kev else None) or (prev.kev_date_added if prev else None),
            kev_due_date=(kev.get("dueDate") if kev else None) or (prev.kev_due_date if prev else None),
            kev_ransomware_use=(kev.get("knownRansomwareCampaignUse") if kev else None)
            or (prev.kev_ransomware_use if prev else None),
            exploit_maturity=maturity,
            cwe_ids=meta.get("cwe_ids") or (prev.cwe_ids if prev else []),
            attack_vector=meta.get("attack_vector") or (prev.attack_vector if prev else None),
            vuln_name=kev_vuln_name or meta.get("vuln_name") or (prev.vuln_name if prev else None),
            description=meta.get("description")
            or (kev.get("shortDescription") if kev else None)
            or (prev.description if prev else None),
            poc_references=poc_refs,
            updated_at=now,
        )
        db.upsert_cve(record)
        enriched_count += 1

    return enriched_count

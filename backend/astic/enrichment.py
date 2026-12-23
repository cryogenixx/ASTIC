from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import urllib3

from .config import settings
from .database import Database, utc_now_iso
from .integrations import get_integration_key
from .models import CveEnrichment, ExploitMaturity

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
VULNCHECK_KEV_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev?cve={cve_id}"
NUCLEI_CVES_INDEX_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
OTX_INDICATOR_URL = "https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
CROWDSEC_SMOKE_URL = "https://cti.api.crowdsec.net/v2/smoke/{ip}"

POC_URL_HINTS = (
    "exploit-db.com",
    "packetstormsecurity",
    "metasploit",
    "nuclei-templates",
    "poc-in-github",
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
    in_vulncheck_kev: bool = False,
    ssvc_exploitation: str | None = None,
    epss_score: float | None = None,
    poc_references: list[str] | None = None,
    has_nuclei_template: bool = False,
    vulncheck_xdb_count: int = 0,
    article_signals: list[str] | None = None,
    has_cvss: bool = False,
) -> ExploitMaturity:
    signals = set(article_signals or [])
    pocs = poc_references or []
    ssvc_low = (ssvc_exploitation or "").strip().lower()

    if in_kev or in_vulncheck_kev:
        return "weaponized_kev"
    if (
        "active_exploitation" in signals
        or ssvc_low == "active"
        or (epss_score is not None and epss_score >= 0.70)
    ):
        return "active_exploitation"
    if (
        pocs
        or has_nuclei_template
        or vulncheck_xdb_count > 0
        or ssvc_low == "poc"
        or "poc_available" in signals
        or (epss_score is not None and epss_score >= 0.25)
    ):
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


def _human_product_from_cpe(cpe: str) -> str | None:
    parts = cpe.split(":")
    if len(parts) < 5 or not cpe.startswith("cpe:2.3:"):
        return None
    vendor = parts[3].replace("_", " ").strip()
    product = parts[4].replace("_", " ").strip()
    if not product or product in ("*", "-"):
        return None
    if vendor and vendor not in ("*", "-") and vendor.lower() not in product.lower():
        return f"{vendor} {product}"
    return product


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


def fetch_nuclei_cve_index(
    db: Database | None = None,
    http: urllib3.PoolManager | None = None,
    *,
    cache_ttl_seconds: int = 43200,
) -> dict[str, str]:
    """Fetch keyless ProjectDiscovery Nuclei CVE template index (CVE-ID -> GitHub template URL)."""
    if db is not None:
        last_sync = db.get_meta("nuclei_cve_index_sync_at")
        cached = db.get_meta("nuclei_cve_index_json")
        if last_sync and cached:
            try:
                last_dt = datetime.fromisoformat(last_sync.replace("Z", "+00:00"))
                if (datetime.now(timezone.utc) - last_dt).total_seconds() < cache_ttl_seconds:
                    parsed = json.loads(cached)
                    if isinstance(parsed, dict):
                        return parsed
            except Exception:
                pass

    pool = http or _http_pool()
    mapping: dict[str, str] = {}
    try:
        resp = pool.request("GET", NUCLEI_CVES_INDEX_URL)
        if resp.status != 200:
            return {}
        raw = resp.data.decode("utf-8", errors="replace").strip()
        if not raw:
            return {}
        # Nuclei cves.json is newline-delimited JSON (NDJSON) or a JSON array
        if raw.startswith("["):
            items = json.loads(raw)
        else:
            items = []
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except Exception:
                    continue
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("ID") or item.get("id") or "").upper().strip()
            fpath = str(item.get("file_path") or item.get("path") or "").strip().lstrip("/")
            if cid.startswith("CVE-") and fpath:
                mapping[cid] = f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{fpath}"
        if db is not None and mapping:
            db.set_meta("nuclei_cve_index_json", json.dumps(mapping))
            db.set_meta("nuclei_cve_index_sync_at", utc_now_iso())
    except Exception as exc:
        logger.debug("Nuclei CVE index fetch unavailable: %s", exc)
    return mapping


def _parse_ssvc_from_adps(adps: list[Any]) -> tuple[str | None, str | None, str | None]:
    """Extract CISA SSVC (Exploitation, Automatable, Technical Impact) from CVE.org ADP containers."""
    exploitation: str | None = None
    automatable: str | None = None
    tech_impact: str | None = None
    for adp in adps:
        if not isinstance(adp, dict):
            continue
        for metric in adp.get("metrics") or []:
            if not isinstance(metric, dict):
                continue
            other = metric.get("other")
            if not isinstance(other, dict):
                continue
            if str(other.get("type") or "").lower() != "ssvc":
                continue
            content = other.get("content") or {}
            options = content.get("options") if isinstance(content, dict) else []
            if not isinstance(options, list):
                continue
            for opt in options:
                if not isinstance(opt, dict):
                    continue
                for k, v in opt.items():
                    kl = str(k).strip().lower()
                    vs = str(v).strip().lower()
                    if not vs:
                        continue
                    if kl == "exploitation":
                        exploitation = vs
                    elif kl == "automatable":
                        automatable = vs
                    elif kl in ("technical impact", "technical_impact"):
                        tech_impact = vs
    return exploitation, automatable, tech_impact


def _parse_cve_org_record(cve_id: str, data: dict[str, Any]) -> dict[str, Any]:
    containers = data.get("containers", {})
    cna = containers.get("cna", {})
    adps = containers.get("adp", []) or []

    # Collect metrics from CNA and ADP (CISA ADP often adds CVSS + SSVC when CNA omits them)
    metrics_list: list[dict[str, Any]] = []
    if isinstance(cna.get("metrics"), list):
        metrics_list.extend(cna["metrics"])
    for adp in adps:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            metrics_list.extend(adp["metrics"])

    ssvc_exploitation, ssvc_automatable, ssvc_technical_impact = _parse_ssvc_from_adps(adps)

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
    for container in [cna, *adps]:
        if not isinstance(container, dict):
            continue
        for pt in container.get("problemTypes", []) or []:
            for d in pt.get("descriptions", []) or []:
                cwe_id = d.get("cweId")
                if cwe_id and str(cwe_id) not in cwe_ids:
                    cwe_ids.append(str(cwe_id))

    # Affected products & CPEs from CNA + ADP
    cpes: list[str] = []
    affected_products: list[str] = []
    for container in [cna, *adps]:
        if not isinstance(container, dict):
            continue
        for aff in container.get("affected", []) or []:
            if not isinstance(aff, dict):
                continue
            ven = str(aff.get("vendor") or "").strip()
            prod = str(aff.get("product") or "").strip()
            if prod and prod.lower() not in ("n/a", "unknown", "unspecified"):
                label = (
                    f"{ven} {prod}".strip()
                    if ven and ven.lower() not in ("n/a", "unknown", "unspecified") and ven.lower() not in prod.lower()
                    else prod
                )
                if label not in affected_products:
                    affected_products.append(label)
            for raw_cpe in aff.get("cpes", []) or []:
                cpe_s = str(raw_cpe or "").strip()
                if cpe_s and cpe_s not in cpes:
                    cpes.append(cpe_s)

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
    vuln_name = str(cna.get("title") or "").strip() or (affected_products[0] if affected_products else None)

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
        "ssvc_exploitation": ssvc_exploitation,
        "ssvc_automatable": ssvc_automatable,
        "ssvc_technical_impact": ssvc_technical_impact,
        "cpes": cpes[:12],
        "affected_products": affected_products[:10],
    }


def _parse_nvd_cve_record(cve_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    vulns = payload.get("vulnerabilities", [])
    if not vulns:
        return None
    cve_obj = vulns[0].get("cve", {})
    metrics = cve_obj.get("metrics", {})
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_severity: str | None = None
    cvss_vector: str | None = None
    attack_vector: str | None = None

    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        if metrics.get(key):
            cvss_data = metrics[key][0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is not None:
                cvss_score = float(score)
                cvss_version = str(cvss_data.get("version") or ver)
                cvss_severity = str(cvss_data.get("baseSeverity") or severity_from_cvss(score) or "").upper()
                cvss_vector = cvss_data.get("vectorString")
                attack_vector = cvss_data.get("attackVector")
                break

    cpes: list[str] = []
    affected_products: list[str] = []
    for cfg in cve_obj.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for cm in node.get("cpeMatch", []) or []:
                crit = str(cm.get("criteria") or "").strip()
                if crit and crit not in cpes:
                    cpes.append(crit)
                    prod = _human_product_from_cpe(crit)
                    if prod and prod not in affected_products:
                        affected_products.append(prod)
                if len(cpes) >= 12:
                    break

    cwe_ids: list[str] = []
    for wk in cve_obj.get("weaknesses", []) or []:
        for d in wk.get("description", []) or []:
            val = str(d.get("value") or "")
            if val.startswith("CWE-") and val not in cwe_ids:
                cwe_ids.append(val)

    poc_refs: list[str] = []
    for ref in cve_obj.get("references", []) or []:
        url = str(ref.get("url") or "")
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags or any(h in url.lower() for h in POC_URL_HINTS):
            if url and url not in poc_refs:
                poc_refs.append(url)

    desc = next(
        (d.get("value") for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"),
        None,
    )
    return {
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "attack_vector": attack_vector,
        "description": desc,
        "cwe_ids": cwe_ids[:5],
        "poc_references": poc_refs[:5],
        "cpes": cpes[:12],
        "affected_products": affected_products[:10],
    }


def fetch_cve_metadata(
    cve_id: str,
    http: urllib3.PoolManager | None = None,
    *,
    nvd_api_key: str | None = None,
) -> dict[str, Any] | None:
    """Fetch CVE CVSS/CWE/SSVC/CPEs from CVE.org (keyless), enriched with NIST NVD API v2 when key is set."""
    pool = http or _http_pool()
    meta: dict[str, Any] | None = None
    try:
        resp = pool.request("GET", CVE_ORG_URL.format(cve_id=cve_id))
        if resp.status == 200:
            data = json.loads(resp.data.decode("utf-8", errors="replace"))
            meta = _parse_cve_org_record(cve_id, data)
    except Exception as exc:
        logger.debug("CVE.org lookup failed for %s: %s", cve_id, exc)

    effective_nvd_key = nvd_api_key or settings.nvd_api_key
    need_nvd = effective_nvd_key and (
        meta is None or meta.get("cvss_score") is None or not meta.get("cpes")
    )
    if need_nvd:
        try:
            headers = {"apiKey": str(effective_nvd_key)}
            resp = pool.request("GET", NVD_API_URL.format(cve_id=cve_id), headers=headers)
            if resp.status == 200:
                payload = json.loads(resp.data.decode("utf-8", errors="replace"))
                nvd_meta = _parse_nvd_cve_record(cve_id, payload)
                if nvd_meta:
                    if meta is None:
                        meta = nvd_meta
                    else:
                        if meta.get("cvss_score") is None and nvd_meta.get("cvss_score") is not None:
                            for k in ("cvss_score", "cvss_version", "cvss_severity", "cvss_vector", "attack_vector"):
                                meta[k] = nvd_meta.get(k)
                        if not meta.get("description") and nvd_meta.get("description"):
                            meta["description"] = nvd_meta["description"]
                        meta["cpes"] = list(dict.fromkeys([*(meta.get("cpes") or []), *(nvd_meta.get("cpes") or [])]))[:12]
                        meta["affected_products"] = list(
                            dict.fromkeys([*(meta.get("affected_products") or []), *(nvd_meta.get("affected_products") or [])])
                        )[:10]
                        meta["cwe_ids"] = list(dict.fromkeys([*(meta.get("cwe_ids") or []), *(nvd_meta.get("cwe_ids") or [])]))[:5]
                        meta["poc_references"] = list(
                            dict.fromkeys([*(meta.get("poc_references") or []), *(nvd_meta.get("poc_references") or [])])
                        )[:6]
        except Exception as exc:
            logger.debug("NVD lookup failed for %s: %s", cve_id, exc)
    return meta


def fetch_vulncheck_kev_record(
    cve_id: str,
    api_key: str,
    http: urllib3.PoolManager | None = None,
) -> dict[str, Any] | None:
    """Query VulnCheck Community KEV index for a single CVE."""
    pool = http or _http_pool()
    try:
        resp = pool.request(
            "GET",
            VULNCHECK_KEV_URL.format(cve_id=cve_id),
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
        )
        if resp.status != 200:
            return None
        payload = json.loads(resp.data.decode("utf-8", errors="replace"))
        rows = payload.get("data", []) if isinstance(payload, dict) else []
        if not rows:
            return None
        rec = rows[0] if isinstance(rows[0], dict) else {}
        xdb = rec.get("vulncheck_xdb") or []
        poc_urls: list[str] = []
        for entry in xdb:
            if isinstance(entry, dict) and entry.get("clone_ssh_url"):
                u = str(entry["clone_ssh_url"])
                if u.startswith("http"):
                    poc_urls.append(u)
            elif isinstance(entry, dict) and entry.get("url"):
                poc_urls.append(str(entry["url"]))
        for rep in rec.get("vulncheck_reported_exploitation") or []:
            if isinstance(rep, dict) and rep.get("url"):
                poc_urls.append(str(rep["url"]))
        return {
            "in_vulncheck_kev": True,
            "vulncheck_xdb_count": len(xdb) if isinstance(xdb, list) else 0,
            "poc_references": list(dict.fromkeys(poc_urls))[:5],
            "ransomware_use": rec.get("knownRansomwareCampaignUse"),
        }
    except Exception as exc:
        logger.debug("VulnCheck KEV lookup failed for %s: %s", cve_id, exc)
        return None


def enrich_cves(
    db: Database,
    cve_ids: list[str],
    *,
    kev_catalog: dict[str, dict[str, Any]] | None = None,
    signals_by_cve: dict[str, list[str]] | None = None,
    max_live_lookups: int = 35,
) -> int:
    """Enrich CVEs with CISA KEV, SSVC, FIRST EPSS, CVE.org, optional NVD CPEs, VulnCheck KEV, and Nuclei map."""
    unique_cves = sorted({c.upper() for c in cve_ids if c})
    if not unique_cves:
        return 0

    existing_map = db.get_cves_map(unique_cves)
    http = _http_pool()

    nvd_key = get_integration_key(db, "nvd")
    vulncheck_key = get_integration_key(db, "vulncheck")

    kev_map = kev_catalog if kev_catalog is not None else fetch_cisa_kev_catalog(http)
    epss_map = fetch_epss_batch(unique_cves, http)
    nuclei_map = fetch_nuclei_cve_index(db, http)

    # Fetch CVE.org (+ optional NVD CPEs) for CVEs missing CVSS, title, SSVC, or CPEs
    need_cvss = [
        cid
        for cid in unique_cves
        if cid not in existing_map
        or existing_map[cid].cvss_score is None
        or not existing_map[cid].vuln_name
        or (nvd_key and not existing_map[cid].cpes)
    ][:max_live_lookups]

    cve_meta_map: dict[str, dict[str, Any]] = {}
    if need_cvss:
        with ThreadPoolExecutor(max_workers=min(6, len(need_cvss))) as executor:
            futs = {
                executor.submit(fetch_cve_metadata, cid, http, nvd_api_key=nvd_key): cid
                for cid in need_cvss
            }
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    meta = fut.result()
                    if meta:
                        cve_meta_map[cid] = meta
                except Exception:
                    continue

    # Optional VulnCheck Community KEV lookup (when user configured a free VulnCheck key)
    vc_map: dict[str, dict[str, Any]] = {}
    if vulncheck_key:
        need_vc = [
            cid
            for cid in unique_cves
            if cid not in existing_map or not existing_map[cid].in_vulncheck_kev
        ][: min(20, max_live_lookups)]
        if need_vc:
            with ThreadPoolExecutor(max_workers=min(4, len(need_vc))) as executor:
                futs = {
                    executor.submit(fetch_vulncheck_kev_record, cid, vulncheck_key, http): cid
                    for cid in need_vc
                }
                for fut in as_completed(futs):
                    cid = futs[fut]
                    try:
                        rec = fut.result()
                        if rec:
                            vc_map[cid] = rec
                    except Exception:
                        continue

    enriched_count = 0
    now = utc_now_iso()
    for cid in unique_cves:
        prev = existing_map.get(cid)
        meta = cve_meta_map.get(cid, {})
        kev = kev_map.get(cid)
        vc = vc_map.get(cid, {})
        epss_tuple = epss_map.get(cid)
        nuclei_url = nuclei_map.get(cid) or (prev.nuclei_template_url if prev else None)
        has_nuclei = bool(nuclei_url) or (prev.has_nuclei_template if prev else False)

        in_kev = bool(kev) or (prev.in_kev if prev else False)
        in_vc_kev = bool(vc.get("in_vulncheck_kev")) or (prev.in_vulncheck_kev if prev else False)
        vc_xdb_count = max(int(vc.get("vulncheck_xdb_count") or 0), prev.vulncheck_xdb_count if prev else 0)
        cvss_score = meta.get("cvss_score") if meta.get("cvss_score") is not None else (prev.cvss_score if prev else None)
        epss_score = epss_tuple[0] if epss_tuple else (prev.epss_score if prev else None)
        epss_pct = epss_tuple[1] if epss_tuple else (prev.epss_percentile if prev else None)
        poc_refs = list(
            dict.fromkeys(
                [
                    *(meta.get("poc_references") or []),
                    *(vc.get("poc_references") or []),
                    *(prev.poc_references if prev else []),
                ]
            )
        )[:8]
        ssvc_exp = meta.get("ssvc_exploitation") or (prev.ssvc_exploitation if prev else None)
        ssvc_auto = meta.get("ssvc_automatable") or (prev.ssvc_automatable if prev else None)
        ssvc_imp = meta.get("ssvc_technical_impact") or (prev.ssvc_technical_impact if prev else None)
        cpes = meta.get("cpes") or (prev.cpes if prev else [])
        affected_products = meta.get("affected_products") or (prev.affected_products if prev else [])
        article_signals = (signals_by_cve or {}).get(cid, [])

        maturity = compute_exploit_maturity(
            in_kev=in_kev,
            in_vulncheck_kev=in_vc_kev,
            ssvc_exploitation=ssvc_exp,
            epss_score=epss_score,
            poc_references=poc_refs,
            has_nuclei_template=has_nuclei,
            vulncheck_xdb_count=vc_xdb_count,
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
            if kev_prod and kev_prod not in affected_products:
                affected_products = [f"{kev_vendor} {kev_prod}".strip() if kev_vendor else kev_prod, *affected_products][:10]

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
            or vc.get("ransomware_use")
            or (prev.kev_ransomware_use if prev else None),
            exploit_maturity=maturity,
            cwe_ids=meta.get("cwe_ids") or (prev.cwe_ids if prev else []),
            attack_vector=meta.get("attack_vector") or (prev.attack_vector if prev else None),
            vuln_name=kev_vuln_name or meta.get("vuln_name") or (prev.vuln_name if prev else None),
            description=meta.get("description")
            or (kev.get("shortDescription") if kev else None)
            or (prev.description if prev else None),
            poc_references=poc_refs,
            ssvc_exploitation=ssvc_exp,
            ssvc_automatable=ssvc_auto,
            ssvc_technical_impact=ssvc_imp,
            in_vulncheck_kev=in_vc_kev,
            vulncheck_xdb_count=vc_xdb_count,
            has_nuclei_template=has_nuclei,
            nuclei_template_url=nuclei_url,
            cpes=cpes,
            affected_products=affected_products,
            updated_at=now,
        )
        db.upsert_cve(record)
        enriched_count += 1

    return enriched_count


# ---- Passive IOC Context Enrichment (Shodan InternetDB, GreyNoise Community, AlienVault OTX) ----


def fetch_shodan_internetdb(ip: str, http: urllib3.PoolManager | None = None) -> dict[str, Any] | None:
    """Keyless Shodan InternetDB lookup for open ports, hostnames, CPEs, and known host CVEs."""
    pool = http or _http_pool()
    try:
        resp = pool.request("GET", SHODAN_INTERNETDB_URL.format(ip=ip))
        if resp.status != 200:
            return None
        data = json.loads(resp.data.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        return {
            "ports": (data.get("ports") or [])[:12],
            "hostnames": (data.get("hostnames") or [])[:5],
            "cpes": (data.get("cpes") or [])[:6],
            "vulns": (data.get("vulns") or [])[:8],
            "tags": (data.get("tags") or [])[:6],
            "checked_at": utc_now_iso(),
        }
    except Exception as exc:
        logger.debug("Shodan InternetDB lookup failed for %s: %s", ip, exc)
        return None


def fetch_greynoise_community(
    ip: str,
    api_key: str,
    http: urllib3.PoolManager | None = None,
) -> dict[str, Any] | None:
    """GreyNoise Community API lookup separating RIOT benign services & noise scanners from targeted attacks."""
    pool = http or _http_pool()
    try:
        resp = pool.request(
            "GET",
            GREYNOISE_COMMUNITY_URL.format(ip=ip),
            headers={"key": api_key, "Accept": "application/json"},
        )
        if resp.status not in (200, 404):
            return None
        data = json.loads(resp.data.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        return {
            "noise": bool(data.get("noise")),
            "riot": bool(data.get("riot")),
            "classification": data.get("classification") or "unknown",
            "name": data.get("name"),
            "link": data.get("link") or f"https://viz.greynoise.io/ip/{ip}",
            "last_seen": data.get("last_seen"),
            "checked_at": utc_now_iso(),
        }
    except Exception as exc:
        logger.debug("GreyNoise lookup failed for %s: %s", ip, exc)
        return None


def fetch_otx_indicator(
    ioc_type: str,
    value: str,
    api_key: str,
    http: urllib3.PoolManager | None = None,
) -> dict[str, Any] | None:
    """AlienVault OTX DirectConnect lookup for pulse sightings and community threat tags."""
    section_map = {
        "ip": "IPv4",
        "domain": "domain",
        "sha256": "file",
        "sha1": "file",
        "md5": "file",
    }
    section = section_map.get(ioc_type)
    if not section:
        return None
    pool = http or _http_pool()
    try:
        resp = pool.request(
            "GET",
            OTX_INDICATOR_URL.format(section=section, value=value),
            headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
        )
        if resp.status != 200:
            return None
        data = json.loads(resp.data.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        tags: list[str] = []
        for p in pulses[:8]:
            if isinstance(p, dict):
                for t in p.get("tags") or []:
                    ts = str(t).strip()
                    if ts and ts not in tags:
                        tags.append(ts)
        return {
            "pulse_count": int(pulse_info.get("count") or len(pulses)),
            "tags": tags[:8],
            "country": data.get("country_code") or data.get("country_name"),
            "asn": data.get("asn"),
            "checked_at": utc_now_iso(),
        }
    except Exception as exc:
        logger.debug("OTX lookup failed for %s %s: %s", ioc_type, value, exc)
        return None


def fetch_abuseipdb(
    ip: str,
    api_key: str,
    http: urllib3.PoolManager | None = None,
) -> dict[str, Any] | None:
    """AbuseIPDB API v2 lookup (1,000 free checks/day) for abuse confidence, reports, ISP & usage type."""
    pool = http or _http_pool()
    try:
        resp = pool.request(
            "GET",
            ABUSEIPDB_CHECK_URL.format(ip=ip),
            headers={"Key": api_key, "Accept": "application/json"},
        )
        if resp.status != 200:
            return None
        payload = json.loads(resp.data.decode("utf-8", errors="replace"))
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            return None
        return {
            "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
            "total_reports": int(data.get("totalReports") or 0),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "is_whitelisted": bool(data.get("isWhitelisted")),
            "is_tor": bool(data.get("isTor")),
            "last_reported_at": data.get("lastReportedAt"),
            "checked_at": utc_now_iso(),
        }
    except Exception as exc:
        logger.debug("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None


def fetch_crowdsec_cti(
    ip: str,
    api_key: str,
    http: urllib3.PoolManager | None = None,
) -> dict[str, Any] | None:
    """CrowdSec CTI Smoke API lookup (~50 free/day) for behaviors, ATT&CK techniques, and exploited CVEs."""
    pool = http or _http_pool()
    try:
        resp = pool.request(
            "GET",
            CROWDSEC_SMOKE_URL.format(ip=ip),
            headers={"x-api-key": api_key, "Accept": "application/json"},
        )
        if resp.status == 404:
            # Cache miss so we don't spend daily quota re-checking unknown IPs
            return {"reputation": "unknown", "behaviors": [], "cves": [], "mitre_techniques": [], "checked_at": utc_now_iso()}
        if resp.status != 200:
            return None
        data = json.loads(resp.data.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        behaviors: list[str] = []
        for b in data.get("behaviors") or []:
            name = b.get("name") if isinstance(b, dict) else b
            if name and str(name) not in behaviors:
                behaviors.append(str(name))
        mitre: list[str] = []
        for t in data.get("mitre_techniques") or []:
            tid = t.get("name") if isinstance(t, dict) else t
            if tid and str(tid).upper() not in mitre:
                mitre.append(str(tid).upper())
        cves: list[str] = []
        for c in data.get("cves") or []:
            cid = str(c).upper().strip()
            if cid and cid not in cves:
                cves.append(cid)
        cls_raw = (data.get("classifications") or {}).get("classifications") or []
        classifications = [
            str(item.get("name") if isinstance(item, dict) else item)
            for item in cls_raw[:6]
            if item
        ]
        loc = data.get("location") if isinstance(data.get("location"), dict) else {}
        return {
            "reputation": data.get("reputation") or "unknown",
            "background_noise": data.get("background_noise"),
            "background_noise_score": data.get("background_noise_score"),
            "ip_range_24_reputation": data.get("ip_range_24_reputation"),
            "behaviors": behaviors[:8],
            "cves": cves[:8],
            "mitre_techniques": mitre[:8],
            "classifications": classifications,
            "as_name": data.get("as_name"),
            "location_country": loc.get("country"),
            "checked_at": utc_now_iso(),
        }
    except Exception as exc:
        logger.debug("CrowdSec CTI lookup failed for %s: %s", ip, exc)
        return None


def enrich_iocs(
    db: Database,
    *,
    http: urllib3.PoolManager | None = None,
    max_lookups: int = 40,
    max_greynoise_lookups: int = 5,
    max_abuseipdb_lookups: int = 40,
    max_crowdsec_lookups: int = 10,
) -> int:
    """Priority-budgeted IOC enrichment: cluster-linked & corroborated IPs first, with 24h/72h caching."""
    iocs = db.list_iocs(include_expired=False, limit=250)
    if not iocs:
        return 0

    # Spend limited community quotas on highest-value indicators first:
    # 1. cluster-linked, 2. multi-source corroborated, 3. confidence, 4. recency
    iocs.sort(
        key=lambda i: (
            1 if i.cluster_id is not None else 0,
            1 if getattr(i, "corroboration_count", 1) >= 2 else 0,
            getattr(i, "corroboration_count", 1),
            i.confidence,
            i.last_seen_at or "",
        ),
        reverse=True,
    )

    pool = http or _http_pool()
    gn_key = get_integration_key(db, "greynoise")
    otx_key = get_integration_key(db, "otx")
    abuseipdb_key = get_integration_key(db, "abuseipdb")
    crowdsec_key = get_integration_key(db, "crowdsec")
    now_dt = datetime.now(timezone.utc)

    def _stale(block: Any, ttl_seconds: int = 86_400) -> bool:
        if not isinstance(block, dict) or not block.get("checked_at"):
            return True
        try:
            ts = datetime.fromisoformat(str(block["checked_at"]).replace("Z", "+00:00"))
            return (now_dt - ts).total_seconds() >= ttl_seconds
        except Exception:
            return True

    enriched = 0
    gn_used = 0
    abuse_used = 0
    cs_used = 0
    for ioc in iocs:
        if enriched >= max_lookups:
            break
        curr = ioc.enrichment or {}
        updates: dict[str, Any] = {}
        new_tags: list[str] = []
        new_mitre: list[str] = []

        if ioc.ioc_type == "ip":
            if _stale(curr.get("shodan"), 86_400):
                shodan_res = fetch_shodan_internetdb(ioc.value, pool)
                if shodan_res:
                    updates["shodan"] = shodan_res
                    if shodan_res.get("vulns"):
                        new_tags.append("shodan-vulns")
            if abuseipdb_key and abuse_used < max_abuseipdb_lookups and _stale(curr.get("abuseipdb"), 86_400):
                ab_res = fetch_abuseipdb(ioc.value, abuseipdb_key, pool)
                if ab_res:
                    abuse_used += 1
                    updates["abuseipdb"] = ab_res
                    if ab_res.get("abuse_confidence_score", 0) >= 75:
                        new_tags.append("abuseipdb-high")
                    if ab_res.get("is_tor"):
                        new_tags.append("tor-exit")
            if crowdsec_key and cs_used < max_crowdsec_lookups and _stale(curr.get("crowdsec"), 259_200):
                cs_res = fetch_crowdsec_cti(ioc.value, crowdsec_key, pool)
                if cs_res:
                    cs_used += 1
                    updates["crowdsec"] = cs_res
                    if cs_res.get("reputation") == "malicious":
                        new_tags.append("crowdsec-malicious")
                    if cs_res.get("cves"):
                        new_tags.append("crowdsec-cve")
                    if cs_res.get("mitre_techniques"):
                        new_mitre.extend(cs_res["mitre_techniques"])
            if gn_key and gn_used < max_greynoise_lookups and _stale(curr.get("greynoise"), 259_200):
                gn_res = fetch_greynoise_community(ioc.value, gn_key, pool)
                if gn_res:
                    gn_used += 1
                    updates["greynoise"] = gn_res
                    if gn_res.get("riot"):
                        new_tags.append("greynoise-riot")
                    elif gn_res.get("noise"):
                        new_tags.append("greynoise-noise")
                    if gn_res.get("classification") == "malicious":
                        new_tags.append("greynoise-malicious")

        if otx_key and ioc.ioc_type in ("ip", "domain", "sha256", "sha1", "md5") and _stale(curr.get("otx"), 86_400):
            otx_res = fetch_otx_indicator(ioc.ioc_type, ioc.value, otx_key, pool)
            if otx_res:
                updates["otx"] = otx_res
                if (otx_res.get("pulse_count") or 0) > 0:
                    new_tags.append("otx-pulses")

        if updates:
            db.update_ioc_enrichment(
                ioc.id,
                updates,
                add_tags=new_tags or None,
                add_mitre=new_mitre or None,
            )
            enriched += 1

    return enriched

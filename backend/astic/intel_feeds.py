from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

import urllib3

from .config import settings
from .database import Database, utc_now_iso
from .models import (
    ExposureMentionCreate,
    IOCCreate,
    IOC_DEFAULT_TTL_DAYS,
    RansomwareVictimCreate,
)

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$")


def _norm_ts(raw: str | None) -> str:
    if not raw:
        return utc_now_iso()
    cleaned = str(raw).strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S UTC",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except Exception:
            continue
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except Exception:
        return utc_now_iso()


def _normalize_threatfox_ioc(raw_type: str, raw_val: str) -> tuple[str | None, str]:
    val = str(raw_val or "").strip()
    t = str(raw_type or "").lower()
    if t == "ip:port" or t == "ip":
        m = IPV4_PORT_RE.match(val)
        return ("ip", m.group(1)) if m else (None, val)
    if t == "domain":
        return "domain", val.lower().rstrip(".")
    if t == "url":
        return "url", val
    if t == "sha256_hash" or SHA256_RE.match(val):
        return "sha256", val.lower()
    if t == "sha1_hash" or SHA1_RE.match(val):
        return "sha1", val.lower()
    if t == "md5_hash" or MD5_RE.match(val):
        return "md5", val.lower()
    return None, val


def parse_ransomware_live_json(
    raw_bytes: bytes,
    *,
    max_items: int = 80,
) -> tuple[str, list[dict[str, str]], list[RansomwareVictimCreate]]:
    """Parse ransomware.live v2 recentvictims JSON into structured victims + sector summary articles."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    rows = payload if isinstance(payload, list) else payload.get("victims", [])
    victims: list[RansomwareVictimCreate] = []
    sector_groups: dict[str, list[RansomwareVictimCreate]] = {}

    for item in rows[:max_items]:
        if not isinstance(item, dict):
            continue
        victim_name = str(item.get("victim") or item.get("post_title") or "").strip()
        group_name = str(item.get("group") or item.get("group_name") or "Unknown").strip()
        if not victim_name:
            continue
        sector = str(item.get("activity") or item.get("sector") or "Unknown").strip() or "Unknown"
        if sector.lower() in ("not found", "n/a", "none", ""):
            sector = "Unknown"
        v = RansomwareVictimCreate(
            victim_name=victim_name,
            group_name=group_name,
            sector=sector,
            country=str(item.get("country") or "").strip() or None,
            website=str(item.get("website") or "").strip() or None,
            post_title=str(item.get("post_title") or victim_name).strip(),
            discovered_at=_norm_ts(item.get("discovered") or item.get("attackdate")),
            published_at=_norm_ts(item.get("published")) if item.get("published") else None,
            source_url=str(item.get("permalink") or item.get("post_url") or "https://www.ransomware.live/").strip(),
            description=str(item.get("description") or "").strip()[:800],
            tags=["ransomware-leak", group_name.lower(), sector.lower()],
        )
        victims.append(v)
        sector_groups.setdefault(group_name, []).append(v)

    # Emit compact group-level trend entries so ransomware waves surface in clusters without flooding the feed
    entries: list[dict[str, str]] = []
    for grp, grp_victims in sorted(sector_groups.items(), key=lambda kv: -len(kv[1]))[:6]:
        sectors = sorted({v.sector for v in grp_victims if v.sector != "Unknown"})[:5]
        sector_str = ", ".join(sectors) if sectors else "Multiple Sectors"
        latest = grp_victims[0]
        entries.append(
            {
                "external_id": f"ransomware-live:{grp.lower()}:{latest.discovered_at[:10]}",
                "title": f"Ransomware Leak-Site Wave: {grp} Listed {len(grp_victims)} Recent Victim(s) ({sector_str})",
                "url": latest.source_url or "https://www.ransomware.live/",
                "summary": (
                    f"{grp} ransomware group posted {len(grp_victims)} victim listing(s) affecting sectors: {sector_str}. "
                    f"Recent listings include: {', '.join(v.victim_name for v in grp_victims[:4])}."
                ),
                "published_at": latest.discovered_at,
            }
        )
    return "Ransomware.live Leak-Site Tracker", entries, victims


def parse_loldrivers_json(
    raw_bytes: bytes,
    *,
    max_items: int = 20,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse LOLDrivers JSON into BYOVD tradecraft entries + long-lived SHA256 driver IOCs."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    drivers = payload if isinstance(payload, list) else []
    # Sort newest Created first
    drivers_sorted = sorted(
        [d for d in drivers if isinstance(d, dict)],
        key=lambda d: str(d.get("Created") or ""),
        reverse=True,
    )
    entries: list[dict[str, str]] = []
    iocs: list[IOCCreate] = []
    for drv in drivers_sorted[:max_items]:
        drv_id = str(drv.get("Id") or drv.get("id") or "").strip()
        category = str(drv.get("Category") or "vulnerable driver").strip()
        cves = drv.get("CVE") or []
        if isinstance(cves, str):
            cves = [cves]
        samples = drv.get("KnownVulnerableSamples") or []
        filenames = sorted({str(s.get("Filename") or "").strip() for s in samples if isinstance(s, dict) and s.get("Filename")})
        primary_file = filenames[0] if filenames else (drv_id[:16] or "driver.sys")
        desc = ""
        commands = drv.get("Commands")
        if isinstance(commands, dict):
            desc = str(commands.get("Description") or "").strip()
        if not desc:
            desc = f"LOLDrivers cataloged {category} ({primary_file}) abused in BYOVD EDR-bypass and kernel privilege escalation attacks."
        cve_text = f" ({', '.join(cves[:3])})" if cves else ""
        created_ts = _norm_ts(drv.get("Created"))
        ref_url = f"https://www.loldrivers.io/drivers/{drv_id}/" if drv_id else "https://www.loldrivers.io/"

        entries.append(
            {
                "external_id": f"loldrivers:{drv_id or primary_file}",
                "title": f"LOLDrivers BYOVD Catalog: {primary_file} — {category.title()}{cve_text}",
                "url": ref_url,
                "summary": f"{desc} MITRE T1068, T1562.001. Vulnerable driver files: {', '.join(filenames[:4]) or primary_file}.",
                "published_at": created_ts,
            }
        )

        for s in samples[:3]:
            if not isinstance(s, dict):
                continue
            sha256 = str(s.get("SHA256") or "").strip().lower()
            if sha256 and SHA256_RE.match(sha256):
                iocs.append(
                    IOCCreate(
                        ioc_type="sha256",
                        value=sha256,
                        confidence=90,
                        malware_family=f"BYOVD:{s.get('Filename') or primary_file}",
                        attack_vector="BYOVD & LOLBins Abuse",
                        mitre_techniques=["T1068", "T1562.001"],
                        source_name="LOLDrivers Vulnerable BYOVD Drivers",
                        reference_url=ref_url,
                        tags=["byovd", "loldrivers", *(c.lower() for c in cves[:2])],
                        first_seen_at=created_ts,
                        ttl_days=180,
                    )
                )
    return "LOLDrivers Vulnerable BYOVD Drivers", entries, iocs


def parse_lolrmm_json(
    raw_bytes: bytes,
    *,
    max_items: int = 12,
) -> tuple[str, list[dict[str, str]]]:
    """Parse LOLRMM JSON into RMM tool abuse tracking entries."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    tools = payload if isinstance(payload, list) else []
    tools_sorted = sorted(
        [t for t in tools if isinstance(t, dict)],
        key=lambda t: str(t.get("LastModified") or t.get("Created") or ""),
        reverse=True,
    )
    entries: list[dict[str, str]] = []
    for t in tools_sorted[:max_items]:
        name = str(t.get("Name") or "").strip()
        if not name:
            continue
        desc = str(t.get("Description") or f"RMM tool {name} cataloged by LOLRMM for legitimate-tool abuse monitoring.").strip()
        artifacts = t.get("Artifacts") or {}
        domains: list[str] = []
        if isinstance(artifacts, dict):
            for net in artifacts.get("Network") or []:
                if isinstance(net, dict):
                    domains.extend(str(d) for d in (net.get("Domains") or [])[:3])
        dom_note = f" Network domains: {', '.join(domains[:4])}." if domains else ""
        ts = _norm_ts(t.get("LastModified") or t.get("Created"))
        entries.append(
            {
                "external_id": f"lolrmm:{name.lower()}",
                "title": f"LOLRMM Tradecraft Watch: {name} Remote Management Tool Abuse (T1219)",
                "url": "https://lolrmm.io/",
                "summary": f"{desc}{dom_note} MITRE T1219 (Remote Access Software).",
                "published_at": ts,
            }
        )
    return "LOLRMM Abused RMM Tools List", entries


def _check_abusech_query_status(payload: Any, service_name: str) -> None:
    if isinstance(payload, dict):
        qs = str(payload.get("query_status") or "").strip().lower()
        if qs and qs not in ("ok", "no_result", "no_results"):
            if qs in ("no_api_key", "unauthorized", "invalid_api_key", "user_blacklisted"):
                raise ValueError(
                    f"{service_name} rejected request ({qs}): set ASTIC_ABUSECH_AUTH_KEY from https://auth.abuse.ch/"
                )
            raise ValueError(f"{service_name} API error: {qs}")


def parse_threatfox_json(
    raw_bytes: bytes,
    *,
    max_items: int = 100,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch ThreatFox API v1 or recent JSON export into short-lived expiring IOCs."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    _check_abusech_query_status(payload, "abuse.ch ThreatFox")
    items: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        for val in payload.values():
            if isinstance(val, list):
                items.extend(x for x in val if isinstance(x, dict))
            elif isinstance(val, dict):
                items.append(val)
    elif isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]

    iocs: list[IOCCreate] = []
    for item in items[:max_items]:
        ioc_type, norm_val = _normalize_threatfox_ioc(item.get("ioc_type", ""), item.get("ioc_value") or item.get("ioc", ""))
        if not ioc_type or not norm_val:
            continue
        confidence = int(item.get("confidence_level") or 75)
        malware = str(item.get("malware_printable") or item.get("malware") or "").strip() or None
        raw_tags = item.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]
        first_seen = _norm_ts(item.get("first_seen_utc") or item.get("first_seen"))
        iocs.append(
            IOCCreate(
                ioc_type=ioc_type,  # type: ignore[arg-type]
                value=norm_val,
                confidence=max(0, min(100, confidence)),
                malware_family=malware,
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1071"],
                source_name="abuse.ch ThreatFox",
                reference_url=str(item.get("reference") or "https://threatfox.abuse.ch/").strip(),
                tags=sorted(set(["threatfox", "abuse-ch", *tags])),
                first_seen_at=first_seen,
                ttl_days=IOC_DEFAULT_TTL_DAYS.get(ioc_type, 14),
            )
        )
    return "abuse.ch ThreatFox Recent IOCs", [], iocs


def parse_urlhaus_json(
    raw_bytes: bytes,
    *,
    max_items: int = 80,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch URLhaus API v1 or recent JSON export into 14-day expiring URL IOCs."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    _check_abusech_query_status(payload, "abuse.ch URLhaus")
    items: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        for val in payload.values():
            if isinstance(val, list):
                items.extend(x for x in val if isinstance(x, dict))
    elif isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]

    iocs: list[IOCCreate] = []
    for item in items[:max_items]:
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        status = str(item.get("url_status") or "").lower()
        conf = 85 if status == "online" else 55
        tags = [str(t).strip().lower() for t in (item.get("tags") or []) if str(t).strip()]
        malware = tags[0].title() if tags else str(item.get("threat") or "Malware Download")
        first_seen = _norm_ts(item.get("date_added") or item.get("dateadded"))
        iocs.append(
            IOCCreate(
                ioc_type="url",
                value=url,
                confidence=conf,
                malware_family=malware,
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1105"],
                source_name="abuse.ch URLhaus",
                reference_url=str(item.get("urlhaus_reference") or item.get("urlhaus_link") or "https://urlhaus.abuse.ch/").strip(),
                tags=sorted(set(["urlhaus", "abuse-ch", *tags])),
                first_seen_at=first_seen,
                ttl_days=14,
            )
        )
    return "abuse.ch URLhaus Malicious URLs", [], iocs


def parse_malwarebazaar_csv(
    raw_bytes: bytes,
    *,
    max_items: int = 80,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch MalwareBazaar recent CSV export into 30-day expiring SHA256 IOCs."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines)))
    iocs: list[IOCCreate] = []
    for row in reader:
        if len(row) < 9:
            continue
        first_seen_raw = row[0].strip().strip('"')
        sha256 = row[1].strip().strip('"').lower()
        signature = row[8].strip().strip('"')
        if not SHA256_RE.match(sha256):
            continue
        malware = None if signature.lower() in ("n/a", "none", "") else signature
        iocs.append(
            IOCCreate(
                ioc_type="sha256",
                value=sha256,
                confidence=80 if malware else 65,
                malware_family=malware or "Malware Sample",
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1204"],
                source_name="abuse.ch MalwareBazaar",
                reference_url=f"https://bazaar.abuse.ch/sample/{sha256}/",
                tags=["malwarebazaar", "abuse-ch", *((malware.lower(),) if malware else ())],
                first_seen_at=_norm_ts(first_seen_raw),
                ttl_days=30,
            )
        )
        if len(iocs) >= max_items:
            break
    return "abuse.ch MalwareBazaar Recent Hashes", [], iocs


def parse_malwarebazaar_json(
    raw_bytes: bytes,
    *,
    max_items: int = 80,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch MalwareBazaar Community API v1 JSON (or fall back to CSV) into 30-day SHA256 IOCs."""
    text = raw_bytes.decode("utf-8", errors="replace").lstrip()
    if not text.startswith("{") and not text.startswith("["):
        return parse_malwarebazaar_csv(raw_bytes, max_items=max_items)
    payload = json.loads(text)
    _check_abusech_query_status(payload, "abuse.ch MalwareBazaar")
    rows = payload.get("data", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
    iocs: list[IOCCreate] = []
    for item in rows[:max_items]:
        if not isinstance(item, dict):
            continue
        sha256 = str(item.get("sha256_hash") or "").strip().lower()
        if not SHA256_RE.match(sha256):
            continue
        sig = str(item.get("signature") or "").strip()
        malware = None if sig.lower() in ("n/a", "none", "") else sig
        raw_tags = item.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]
        iocs.append(
            IOCCreate(
                ioc_type="sha256",
                value=sha256,
                confidence=80 if malware else 68,
                malware_family=malware or str(item.get("file_type_mime") or "Malware Sample"),
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1204"],
                source_name="abuse.ch MalwareBazaar",
                reference_url=f"https://bazaar.abuse.ch/sample/{sha256}/",
                tags=sorted(set(["malwarebazaar", "abuse-ch", *tags, *((malware.lower(),) if malware else ())])),
                first_seen_at=_norm_ts(item.get("first_seen")),
                ttl_days=30,
            )
        )
    return "abuse.ch MalwareBazaar Recent Hashes", [], iocs


def parse_text_ip_list(
    raw_bytes: bytes,
    *,
    source_name: str = "Open IP Blocklist",
    source_url: str = "",
    max_items: int = 80,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse newline-delimited IPv4 threat lists (e.g. Emerging Threats, DigitalSide) into 7-day expiring IOCs."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    seen: set[str] = set()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        token = cleaned.split()[0].strip()
        m = IPV4_PORT_RE.match(token)
        if not m:
            continue
        ip = m.group(1)
        octets = ip.split(".")
        if any(int(o) > 255 for o in octets) or ip in seen:
            continue
        seen.add(ip)
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("ip", ip)
            if is_drop:
                dropped += 1
                continue
        iocs.append(
            IOCCreate(
                ioc_type="ip",
                value=ip,
                confidence=72,
                malware_family="Compromised / Malicious Host",
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1071"],
                source_name=source_name,
                reference_url=source_url or None,
                tags=["ip-blocklist", "open-ioc"],
                first_seen_at=now,
                ttl_days=7,
            )
        )
        if len(iocs) >= max_items:
            break
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_text_domain_list(
    raw_bytes: bytes,
    *,
    source_name: str = "Open Domain Threat Feed",
    source_url: str = "",
    max_items: int = 100,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse newline-delimited malicious domain lists (e.g. DigitalSide) with strict allowlist gating."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    seen: set[str] = set()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    dom_re = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        token = cleaned.split()[-1].strip().lower().rstrip(".")
        if token in seen or not dom_re.match(token):
            continue
        seen.add(token)
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("domain", token)
            if is_drop:
                dropped += 1
                continue
        iocs.append(
            IOCCreate(
                ioc_type="domain",
                value=token,
                confidence=74,
                malware_family="Malicious Domain",
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1071.001"],
                source_name=source_name,
                reference_url=source_url or None,
                tags=["domain-blocklist", "open-ioc"],
                first_seen_at=now,
                ttl_days=14,
            )
        )
        if len(iocs) >= max_items:
            break
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_text_url_list(
    raw_bytes: bytes,
    *,
    source_name: str = "Open URL Threat Feed",
    source_url: str = "",
    max_items: int = 80,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse newline-delimited malicious/phishing URL feeds (e.g. OpenPhish) into 14-day expiring IOCs."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    seen: set[str] = set()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    is_phish = "phish" in source_name.lower() or "openphish" in source_url.lower()
    for line in text.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            continue
        if cleaned in seen:
            continue
        seen.add(cleaned)
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("url", cleaned, vetted_url_feed=True)
            if is_drop:
                dropped += 1
                continue
        iocs.append(
            IOCCreate(
                ioc_type="url",
                value=cleaned,
                confidence=80 if is_phish else 72,
                malware_family="Phishing Lure" if is_phish else "Malicious URL",
                attack_vector="Phishing & Identity / AiTM" if is_phish else "C2 & Malware Tradecraft",
                mitre_techniques=["T1566.002"] if is_phish else ["T1105"],
                source_name=source_name,
                reference_url=source_url or None,
                tags=["openphish", "phishing", "open-ioc"] if is_phish else ["url-feed", "open-ioc"],
                first_seen_at=now,
                ttl_days=14,
            )
        )
        if len(iocs) >= max_items:
            break
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_ipsum_text(
    raw_bytes: bytes,
    *,
    source_name: str = "IPsum Consensus Blocklist (≥3 Lists)",
    source_url: str = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    min_lists: int = 3,
    max_items: int = 100,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse stamparm/ipsum tab-delimited IP + hit count list with strict >= min_lists corroboration gate."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    seen: set[str] = set()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        if len(parts) < 2:
            continue
        ip = parts[0].strip()
        try:
            count = int(parts[1].strip())
        except ValueError:
            continue
        m = IPV4_PORT_RE.match(ip)
        if not m or ip in seen:
            continue
        seen.add(ip)
        raw_seen += 1
        if count < min_lists:
            dropped += 1
            continue
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("ip", ip)
            if is_drop:
                dropped += 1
                continue
        if len(iocs) < max_items:
            iocs.append(
                IOCCreate(
                    ioc_type="ip",
                    value=ip,
                    confidence=min(95, 65 + count * 4),
                    malware_family="Multi-List Consensus Bad IP",
                    attack_vector="C2 & Malware Tradecraft",
                    mitre_techniques=["T1595"],
                    source_name=source_name,
                    reference_url=source_url,
                    tags=["ipsum", "consensus-blocklist", f"lists-{count}"],
                    first_seen_at=now,
                    ttl_days=7,
                )
            )
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_honeylabs_json(
    raw_bytes: bytes,
    *,
    source_name: str = "HoneyLabs",
    source_url: str = "",
    max_items: int = 100,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse HoneyLabs anonymous JSON feeds (exploiters + malware-infrastructure) and STIX items."""
    from .malware_families import canonicalize_malware_name

    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    rows = payload.get("objects", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    cve_re = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

    for item in rows:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "indicator" and item.get("pattern"):
            from .stix_taxii import _extract_iocs_from_pattern

            raw_pat_iocs = _extract_iocs_from_pattern(str(item["pattern"]))
            for itype, ival in raw_pat_iocs:
                raw_seen += 1
                if allowlist is not None:
                    is_drop, _ = allowlist.should_drop_ioc(itype, ival, vetted_url_feed=(itype == "url"))
                    if is_drop:
                        dropped += 1
                        continue
                if len(iocs) >= max_items:
                    break
                labels = [str(lb).lower() for lb in (item.get("labels") or [])]
                mitre = [lb.split(":", 1)[1].upper() for lb in labels if lb.startswith("mitre-attack:")]
                fam_raw = next((lb.split(":", 1)[1] for lb in labels if lb.startswith("malware:")), None)
                iocs.append(
                    IOCCreate(
                        ioc_type=itype,  # type: ignore[arg-type]
                        value=ival,
                        confidence=int(item.get("confidence") or 80),
                        malware_family=canonicalize_malware_name(fam_raw),
                        attack_vector="C2 & Malware Tradecraft",
                        mitre_techniques=mitre[:6],
                        source_name=source_name,
                        reference_url=f"https://honeylabs.net/lookup/{ival}" if itype == "ip" else source_url or "https://honeylabs.net/",
                        tags=sorted(set(["honeylabs", *labels[:6]])),
                        first_seen_at=_norm_ts(item.get("valid_from") or item.get("created")),
                        ttl_days=7 if itype == "ip" else 14,
                    )
                )
            continue

        ip = str(item.get("ip") or "").strip()
        url_val = str(item.get("url") or "").strip()
        if ip:
            raw_seen += 1
            if allowlist is not None:
                is_drop, _ = allowlist.should_drop_ioc("ip", ip)
                if is_drop:
                    dropped += 1
                    continue
            if len(iocs) >= max_items:
                continue
            events = int(item.get("events") or item.get("sightings") or 1)
            asn = str(item.get("asn") or "").strip()
            country = str(item.get("country") or "").strip()
            mitre = [str(t).upper() for t in (item.get("attack_techniques") or item.get("mitre_techniques") or []) if t]
            fam = canonicalize_malware_name(str(item.get("malware_family") or "").strip() or None)
            tags = ["honeylabs", "active-exploiter", "honeypot"]
            if item.get("tor_exit"):
                tags.append("tor-exit")
            if asn and asn != "0":
                tags.append(f"asn:as{asn.lstrip('ASas')}")
            if country:
                tags.append(f"country:{country.lower()}")
            for c in cve_re.findall(json.dumps(item.get("cves") or [])):
                tags.append(c.lower())
            iocs.append(
                IOCCreate(
                    ioc_type="ip",
                    value=ip,
                    confidence=90 if events >= 20 else 85,
                    malware_family=fam or "Active Honeypot Exploiter",
                    attack_vector="Remote Code Execution" if mitre else "C2 & Malware Tradecraft",
                    mitre_techniques=mitre[:6] or ["T1190"],
                    source_name=source_name,
                    reference_url=f"https://honeylabs.net/lookup/{ip}",
                    tags=sorted(set(tags)),
                    first_seen_at=_norm_ts(item.get("first_seen") or item.get("last_seen")),
                    ttl_days=7,
                )
            )
        elif url_val and url_val.startswith(("http://", "https://")):
            raw_seen += 1
            if allowlist is not None:
                is_drop, _ = allowlist.should_drop_ioc("url", url_val, vetted_url_feed=True)
                if is_drop:
                    dropped += 1
                    continue
            if len(iocs) >= max_items:
                continue
            mozi = bool(item.get("mozi_peer"))
            fam = canonicalize_malware_name(str(item.get("malware_family") or ("Mozi" if mozi else "")).strip() or None)
            tags = ["honeylabs", "malware-infra", "honeypot"]
            if mozi:
                tags.append("mozi-peer")
            iocs.append(
                IOCCreate(
                    ioc_type="url",
                    value=url_val,
                    confidence=55 if mozi else 82,
                    malware_family=fam or "Payload Delivery URL",
                    attack_vector="C2 & Malware Tradecraft",
                    mitre_techniques=["T1105"],
                    source_name=source_name,
                    reference_url=f"https://honeylabs.net/lookup/{item.get('host')}" if item.get("host") else (source_url or "https://honeylabs.net/"),
                    tags=sorted(set(tags)),
                    first_seen_at=_norm_ts(item.get("first_seen") or item.get("last_seen")),
                    ttl_days=14,
                )
            )

    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_feodo_json(
    raw_bytes: bytes,
    *,
    source_name: str = "abuse.ch Feodo Tracker Botnet C2s",
    max_items: int = 100,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch Feodo Tracker recommended JSON blocklist (handles empty [] gracefully as ok/quiet)."""
    from .malware_families import canonicalize_malware_name

    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text or text == "[]":
        if stats_out is not None:
            stats_out["raw_seen"] = 0
            stats_out["dropped"] = 0
        return source_name, [], []
    payload = json.loads(text)
    rows = payload if isinstance(payload, list) else payload.get("data", [])
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for item in rows:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip_address") or item.get("ip") or "").strip()
        if not ip:
            continue
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("ip", ip)
            if is_drop:
                dropped += 1
                continue
        if len(iocs) >= max_items:
            continue
        status = str(item.get("status") or "").strip().lower()
        malware = canonicalize_malware_name(str(item.get("malware") or "Botnet C2").strip())
        port = item.get("port")
        tags = ["abuse-ch", "feodo-tracker", "botnet-c2"]
        if malware:
            tags.append(malware.lower().replace(" ", "-"))
        if port:
            tags.append(f"port-{port}")
        if status:
            tags.append(status)
        iocs.append(
            IOCCreate(
                ioc_type="ip",
                value=ip,
                confidence=90 if status == "online" else 72,
                malware_family=malware,
                attack_vector="C2 & Malware Tradecraft",
                mitre_techniques=["T1071"],
                source_name=source_name,
                reference_url=f"https://feodotracker.abuse.ch/browse/host/{ip}/",
                tags=sorted(set(tags)),
                first_seen_at=_norm_ts(item.get("first_seen") or item.get("last_online")),
                ttl_days=7,
            )
        )
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_sslbl_csv(
    raw_bytes: bytes,
    *,
    source_name: str = "abuse.ch SSLBL Botnet C2 IPs",
    max_items: int = 100,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse abuse.ch SSLBL CSV feeds (sslipblacklist.csv, sslblacklist.csv SHA1 certs, or JA3 fingerprints)."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines)))
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for row in reader:
        if len(row) < 3:
            continue
        c0, c1, c2 = row[0].strip().strip('"'), row[1].strip().strip('"'), row[2].strip().strip('"')
        if c0.lower() in ("firstseen", "listingdate", "ja3_md5"):
            continue
        raw_seen += 1
        if IPV4_PORT_RE.match(c1):
            ip = IPV4_PORT_RE.match(c1).group(1)  # type: ignore[union-attr]
            if allowlist is not None:
                is_drop, _ = allowlist.should_drop_ioc("ip", ip)
                if is_drop:
                    dropped += 1
                    continue
            if len(iocs) < max_items:
                iocs.append(
                    IOCCreate(
                        ioc_type="ip",
                        value=ip,
                        confidence=85,
                        malware_family="SSLBL Botnet C2",
                        attack_vector="C2 & Malware Tradecraft",
                        mitre_techniques=["T1573.002"],
                        source_name=source_name,
                        reference_url="https://sslbl.abuse.ch/blacklist/",
                        tags=["abuse-ch", "sslbl", "botnet-c2", f"port-{c2}" if c2.isdigit() else "ssl"],
                        first_seen_at=_norm_ts(c0),
                        ttl_days=7,
                    )
                )
        elif SHA1_RE.match(c1):
            cert_sha1 = c1.lower()
            if allowlist is not None:
                is_drop, _ = allowlist.should_drop_ioc("sha1", cert_sha1)
                if is_drop:
                    dropped += 1
                    continue
            if len(iocs) < max_items:
                iocs.append(
                    IOCCreate(
                        ioc_type="sha1",
                        value=cert_sha1,
                        confidence=86,
                        malware_family=c2 or "Malicious SSL Certificate",
                        attack_vector="C2 & Malware Tradecraft",
                        mitre_techniques=["T1587.003"],
                        source_name=source_name,
                        reference_url="https://sslbl.abuse.ch/ssl-certificates/",
                        tags=["abuse-ch", "sslbl", "ssl-cert"],
                        first_seen_at=_norm_ts(c0),
                        ttl_days=30,
                    )
                )
        elif MD5_RE.match(c0):
            ja3 = c0.lower()
            reason = row[3].strip().strip('"') if len(row) > 3 else "Malware JA3"
            if len(iocs) < max_items:
                iocs.append(
                    IOCCreate(
                        ioc_type="ja3",
                        value=ja3,
                        confidence=78,
                        malware_family=reason,
                        attack_vector="C2 & Malware Tradecraft",
                        mitre_techniques=["T1071.001"],
                        source_name=source_name,
                        reference_url="https://sslbl.abuse.ch/ja3-fingerprints/",
                        tags=["abuse-ch", "sslbl", "ja3-fingerprint"],
                        first_seen_at=_norm_ts(c1),
                        ttl_days=30,
                    )
                )
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_dshield_blocklist(
    raw_bytes: bytes,
    *,
    source_name: str = "SANS ISC DShield Recommended Blocklist",
    source_url: str = "https://feeds.dshield.org/block.txt",
    max_items: int = 50,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse SANS ISC DShield tab-delimited top-attacking /24 block.txt into CIDR IOCs."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned or cleaned.lower().startswith("start"):
            continue
        parts = cleaned.split("\t")
        if len(parts) < 3:
            parts = cleaned.split()
        if len(parts) < 3:
            continue
        start_ip, mask = parts[0].strip(), parts[2].strip()
        if not IPV4_PORT_RE.match(start_ip) or not mask.isdigit():
            continue
        cidr = f"{start_ip}/{mask}"
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("cidr", cidr)
            if is_drop:
                dropped += 1
                continue
        if len(iocs) < max_items:
            name = parts[4].strip() if len(parts) > 4 else "Top Attacking Subnet"
            country = parts[5].strip().lower() if len(parts) > 5 else ""
            tags = ["dshield", "sans-isc", "top-attackers"]
            if country:
                tags.append(f"country:{country}")
            iocs.append(
                IOCCreate(
                    ioc_type="cidr",
                    value=cidr,
                    confidence=80,
                    malware_family=name[:80],
                    attack_vector="C2 & Malware Tradecraft",
                    mitre_techniques=["T1595"],
                    source_name=source_name,
                    reference_url=source_url,
                    tags=tags,
                    first_seen_at=now,
                    ttl_days=7,
                )
            )
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def parse_spamhaus_drop_json(
    raw_bytes: bytes,
    *,
    source_name: str = "Spamhaus DROP Hijacked Netblocks",
    source_url: str = "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
    max_items: int = 80,
    allowlist: Any = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse Spamhaus DROP v4 NDJSON into high-confidence 14-day CIDR IOCs (with Spamhaus attribution)."""
    text = raw_bytes.decode("utf-8", errors="replace")
    now = utc_now_iso()
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    for line in text.splitlines():
        ln = line.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        if not isinstance(obj, dict) or obj.get("type") == "metadata":
            continue
        cidr = str(obj.get("cidr") or "").strip()
        if not cidr:
            continue
        raw_seen += 1
        if allowlist is not None:
            is_drop, _ = allowlist.should_drop_ioc("cidr", cidr)
            if is_drop:
                dropped += 1
                continue
        if len(iocs) < max_items:
            sblid = str(obj.get("sblid") or "DROP").strip()
            tags = ["spamhaus-drop", "hijacked-netblock", sblid.lower()]
            iocs.append(
                IOCCreate(
                    ioc_type="cidr",
                    value=cidr,
                    confidence=92,
                    malware_family=f"Spamhaus {sblid}",
                    attack_vector="C2 & Malware Tradecraft",
                    mitre_techniques=["T1583.003"],
                    source_name=source_name,
                    reference_url=source_url,
                    tags=tags,
                    first_seen_at=now,
                    ttl_days=14,
                )
            )
    if stats_out is not None:
        stats_out["raw_seen"] = raw_seen
        stats_out["dropped"] = dropped
    return source_name, [], iocs


def check_hudson_rock_domain(db: Database, domain: str) -> dict[str, Any]:
    """Query Hudson Rock Cavalier free OSINT API for infostealer log mentions of an org domain."""
    clean_domain = domain.strip().lower()
    if not clean_domain or "." not in clean_domain:
        return {"ok": False, "domain": clean_domain, "error": "Enter a valid domain (e.g. company.com)"}
    pool = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=12.0),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
    )
    url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={clean_domain}"
    try:
        resp = pool.request("GET", url)
        if resp.status >= 400:
            return {"ok": False, "domain": clean_domain, "error": f"Hudson Rock API returned HTTP {resp.status}"}
        payload = json.loads(resp.data.decode("utf-8", errors="replace"))
        emp = int(payload.get("employees") or 0)
        users = int(payload.get("users") or 0)
        total = int(payload.get("total") or (emp + users))
        stealers = payload.get("stealers") or []
        top_stealers = [str(s.get("name") or s) for s in stealers[:3]] if isinstance(stealers, list) else []
        created_id: int | None = None
        if total > 0:
            mention = db.create_exposure_mention(
                ExposureMentionCreate(
                    mention_type="infostealer_log",
                    matched_domain=clean_domain,
                    source_name="Hudson Rock Cavalier OSINT",
                    actor_or_stealer=", ".join(top_stealers) or "Infostealer Logs",
                    access_type=f"{emp} employee / {users} user compromised credentials",
                    severity="critical" if emp > 0 else "high",
                    confidence=85,
                    summary=f"Hudson Rock reported {total} infostealer-compromised credential record(s) mentioning {clean_domain} ({emp} employee, {users} user).",
                    reference_url=f"https://www.hudsonrock.com/free-tools",
                    tags=["hudsonrock", "infostealer", clean_domain],
                )
            )
            created_id = mention.id
        return {
            "ok": True,
            "domain": clean_domain,
            "employees": emp,
            "users": users,
            "total": total,
            "mention_id": created_id,
        }
    except Exception as exc:
        return {"ok": False, "domain": clean_domain, "error": str(exc)}

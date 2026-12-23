from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urljoin

import urllib3

from .allowlist import BenignAllowlist
from .config import settings
from .models import (
    ClusterOut,
    EXPLOIT_MATURITY_LABELS,
    IOC_DEFAULT_TTL_DAYS,
    IOCCreate,
    IOCOut,
)

logger = logging.getLogger(__name__)

ASTIC_STIX_NAMESPACE = uuid.UUID("5e232a36-1d8a-4e2f-9464-5f55e8c28e11")

# Official OASIS STIX 2.1 TLP marking-definition UUIDs (TLP 2.0 / 1.0 compatible)
TLP_MARKING_DEFINITIONS: dict[str, dict[str, Any]] = {
    "tlp:clear": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:CLEAR",
        "definition": {"tlp": "clear"},
    },
    "tlp:white": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:CLEAR",
        "definition": {"tlp": "clear"},
    },
    "tlp:green": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:GREEN",
        "definition": {"tlp": "green"},
    },
    "tlp:amber": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
    },
    "tlp:red": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:RED",
        "definition": {"tlp": "red"},
    },
}

STIX_PATTERN_EXTRACTORS: list[tuple[str, re.Pattern[str]]] = [
    ("ip", re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("domain", re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("url", re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("sha256", re.compile(r"file:hashes\.(?:'SHA-256'|\"SHA-256\"|SHA256|SHA-256)\s*=\s*'([a-fA-F0-9]{64})'", re.IGNORECASE)),
    ("sha1", re.compile(r"file:hashes\.(?:'SHA-1'|\"SHA-1\"|SHA1|SHA-1)\s*=\s*'([a-fA-F0-9]{40})'", re.IGNORECASE)),
    ("md5", re.compile(r"file:hashes\.(?:'MD5'|\"MD5\"|MD5)\s*=\s*'([a-fA-F0-9]{32})'", re.IGNORECASE)),
    ("ja3", re.compile(r"ja3\s*=\s*'([a-fA-F0-9]{32})'", re.IGNORECASE)),
]

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(ASTIC_STIX_NAMESPACE, f'{stix_type}:{seed}')}"


def _norm_stix_ts(raw: str | None) -> str:
    if raw:
        try:
            dt = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        except Exception:
            pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _escape_pattern_val(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("'", "\\'")


def _ioc_to_stix_pattern(ioc_type: str, value: str) -> str:
    esc = _escape_pattern_val(value)
    if ioc_type in ("ip", "cidr"):
        return f"[ipv4-addr:value = '{esc}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{esc}']"
    if ioc_type == "url":
        return f"[url:value = '{esc}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{value.lower()}']"
    if ioc_type == "sha1":
        return f"[file:hashes.'SHA-1' = '{value.lower()}']"
    if ioc_type == "md5":
        return f"[file:hashes.MD5 = '{value.lower()}']"
    if ioc_type == "ja3":
        return f"[network-traffic:extensions.'tls-ext'.ja3 = '{value.lower()}']"
    return f"[artifact:payload_bin = '{esc}']"


def _astic_identity() -> dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": _stix_id("identity", "ASTIC-CTI-Aggregator"),
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "ASTIC Threat Intelligence Aggregator",
        "identity_class": "system",
        "description": "Automated cybersecurity intelligence, CVE/KEV/EPSS scoring, Malpedia/ETDA enrichment, and IOC correlation.",
    }


def _indicator_sdo(
    ioc: IOCOut,
    *,
    creator_id: str,
    marking_id: str,
) -> dict[str, Any]:
    labels = sorted(set(["malicious-activity", ioc.ioc_type, *(t for t in ioc.tags[:8])]))
    ext_refs: list[dict[str, str]] = []
    if ioc.reference_url:
        ext_refs.append({"source_name": ioc.source_name, "url": ioc.reference_url})
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _stix_id("indicator", f"{ioc.ioc_type}:{ioc.value}"),
        "created_by_ref": creator_id,
        "created": _norm_stix_ts(ioc.first_seen_at),
        "modified": _norm_stix_ts(ioc.last_seen_at),
        "name": f"{ioc.ioc_type.upper()}: {ioc.value[:120]}",
        "description": (
            f"Observed by {ioc.source_name}"
            + (f" ({ioc.malware_family})" if ioc.malware_family else "")
            + (f" | Corroborated by {ioc.corroboration_count} source(s)" if getattr(ioc, "corroboration_count", 1) > 1 else "")
        ),
        "indicator_types": ["malicious-activity"],
        "pattern": _ioc_to_stix_pattern(ioc.ioc_type, ioc.value),
        "pattern_type": "stix",
        "valid_from": _norm_stix_ts(ioc.first_seen_at),
        "valid_until": _norm_stix_ts(ioc.expires_at),
        "confidence": max(0, min(100, int(ioc.confidence))),
        "labels": labels,
        "object_marking_refs": [marking_id],
        **({"external_references": ext_refs} if ext_refs else {}),
        "x_astic_pyramid_level": ioc.pyramid_level,
        "x_astic_corroboration_count": getattr(ioc, "corroboration_count", 1),
    }


def export_iocs_to_stix2(
    iocs: list[IOCOut],
    *,
    tlp: str = "tlp:clear",
) -> dict[str, Any]:
    """Export active IOCs as a valid STIX 2.1 JSON Bundle."""
    marking = TLP_MARKING_DEFINITIONS.get(tlp.lower(), TLP_MARKING_DEFINITIONS["tlp:clear"])
    identity = _astic_identity()
    objs: dict[str, dict[str, Any]] = {
        identity["id"]: identity,
        marking["id"]: marking,
    }
    for ioc in iocs:
        sdo = _indicator_sdo(ioc, creator_id=identity["id"], marking_id=marking["id"])
        objs[sdo["id"]] = sdo

    bundle_seed = "|".join(sorted(objs.keys())[:20])
    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"iocs:{bundle_seed}"),
        "objects": list(objs.values()),
    }


def export_clusters_to_stix2(
    clusters: list[ClusterOut],
    *,
    iocs_by_cluster: dict[int, list[IOCOut]] | None = None,
    tlp: str = "tlp:clear",
    report_name: str | None = None,
) -> dict[str, Any]:
    """Export ASTIC clusters, vulnerabilities, actors, Malpedia malware, ATT&CK techniques & IOCs as STIX 2.1."""
    marking = TLP_MARKING_DEFINITIONS.get(tlp.lower(), TLP_MARKING_DEFINITIONS["tlp:clear"])
    identity = _astic_identity()
    objs: dict[str, dict[str, Any]] = {
        identity["id"]: identity,
        marking["id"]: marking,
    }

    def _add(obj: dict[str, Any]) -> str:
        objs.setdefault(obj["id"], obj)
        return obj["id"]

    def _rel(src_id: str, rel_type: str, dst_id: str, ts: str) -> str:
        rid = _stix_id("relationship", f"{src_id}|{rel_type}|{dst_id}")
        return _add(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": rid,
                "created_by_ref": identity["id"],
                "created": ts,
                "modified": ts,
                "relationship_type": rel_type,
                "source_ref": src_id,
                "target_ref": dst_id,
                "object_marking_refs": [marking["id"]],
            }
        )

    for cluster in clusters:
        ts_created = _norm_stix_ts(cluster.first_seen)
        ts_mod = _norm_stix_ts(cluster.last_seen)
        report_refs: list[str] = []

        # Vulnerabilities
        vuln_ids: list[str] = []
        detail_map = {d.cve_id: d for d in cluster.cve_details}
        for cve_id in cluster.cves:
            detail = detail_map.get(cve_id)
            vid = _stix_id("vulnerability", cve_id.upper())
            vuln_obj: dict[str, Any] = {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": vid,
                "created_by_ref": identity["id"],
                "created": ts_created,
                "modified": _norm_stix_ts(detail.updated_at if detail else cluster.last_seen),
                "name": cve_id.upper(),
                "description": (detail.description if detail and detail.description else cluster.summary)[:1200],
                "external_references": [
                    {
                        "source_name": "cve",
                        "external_id": cve_id.upper(),
                        "url": f"https://www.cve.org/CVERecord?id={cve_id.upper()}",
                    },
                    {
                        "source_name": "nvd",
                        "external_id": cve_id.upper(),
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id.upper()}",
                    },
                ],
                "object_marking_refs": [marking["id"]],
            }
            if detail:
                if detail.cvss_score is not None:
                    vuln_obj["x_astic_cvss"] = detail.cvss_score
                if detail.epss_score is not None:
                    vuln_obj["x_astic_epss"] = detail.epss_score
                vuln_obj["x_astic_kev"] = bool(detail.in_kev)
                vuln_obj["x_astic_exploit_maturity"] = detail.exploit_maturity
                if detail.ssvc_exploitation:
                    vuln_obj["x_astic_ssvc"] = {
                        "exploitation": detail.ssvc_exploitation,
                        "automatable": detail.ssvc_automatable,
                        "technical_impact": detail.ssvc_technical_impact,
                    }
            vuln_ids.append(_add(vuln_obj))
            report_refs.append(vid)

        # MITRE ATT&CK attack-patterns
        ap_ids: list[str] = []
        mitre_detail_map = {m.id: m for m in cluster.mitre_details}
        for tid in cluster.mitre_techniques:
            md = mitre_detail_map.get(tid)
            apid = _stix_id("attack-pattern", tid.upper())
            ap_url = md.url if md else f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
            ap_obj = {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": apid,
                "created_by_ref": identity["id"],
                "created": ts_created,
                "modified": ts_mod,
                "name": md.name if md else tid.upper(),
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tid.upper(),
                        "url": ap_url,
                    }
                ],
                "object_marking_refs": [marking["id"]],
            }
            ap_ids.append(_add(ap_obj))
            report_refs.append(apid)

        # Threat Actors (ETDA enriched)
        actor_ids: list[str] = []
        actor_prof_map = {p.name.lower(): p for p in cluster.actor_profiles}
        for actor_name in cluster.threat_actors:
            prof = actor_prof_map.get(actor_name.lower())
            aid = _stix_id("threat-actor", actor_name.lower())
            actor_obj: dict[str, Any] = {
                "type": "threat-actor",
                "spec_version": "2.1",
                "id": aid,
                "created_by_ref": identity["id"],
                "created": ts_created,
                "modified": ts_mod,
                "name": actor_name,
                "threat_actor_types": ["unknown"],
                "object_marking_refs": [marking["id"]],
            }
            if prof:
                if prof.aliases:
                    actor_obj["aliases"] = prof.aliases[:12]
                if prof.description:
                    actor_obj["description"] = prof.description[:800]
                if prof.motivation:
                    actor_obj["primary_motivation"] = prof.motivation.lower()[:64]
                if prof.etda_url:
                    actor_obj["external_references"] = [
                        {"source_name": "ETDA Threat Group Cards", "url": prof.etda_url}
                    ]
            actor_ids.append(_add(actor_obj))
            report_refs.append(aid)

        # Malware Families (Malpedia enriched)
        malware_ids: list[str] = []
        mal_profiles = getattr(cluster, "malware_profiles", []) or []
        mal_prof_map = {p.common_name.lower(): p for p in mal_profiles}
        for fam_name in getattr(cluster, "malware_families", []) or []:
            mp = mal_prof_map.get(fam_name.lower())
            mid = _stix_id("malware", (mp.name if mp else fam_name).lower())
            mal_obj: dict[str, Any] = {
                "type": "malware",
                "spec_version": "2.1",
                "id": mid,
                "created_by_ref": identity["id"],
                "created": ts_created,
                "modified": ts_mod,
                "name": fam_name,
                "is_family": True,
                "object_marking_refs": [marking["id"]],
            }
            if mp:
                if mp.aliases:
                    mal_obj["aliases"] = mp.aliases[:12]
                if mp.description:
                    mal_obj["description"] = mp.description[:800]
                if mp.malpedia_url:
                    mal_obj["external_references"] = [
                        {"source_name": "Malpedia", "url": mp.malpedia_url}
                    ]
            malware_ids.append(_add(mal_obj))
            report_refs.append(mid)

        # Relationships between actors / malware / ATT&CK / CVEs
        for aid in actor_ids:
            for vid in vuln_ids:
                report_refs.append(_rel(aid, "exploits", vid, ts_mod))
            for apid in ap_ids:
                report_refs.append(_rel(aid, "uses", apid, ts_mod))
            for mid in malware_ids:
                report_refs.append(_rel(aid, "uses", mid, ts_mod))
        for mid in malware_ids:
            for apid in ap_ids:
                report_refs.append(_rel(mid, "uses", apid, ts_mod))

        # Linked active IOCs
        for ioc in (iocs_by_cluster or {}).get(cluster.id, []):
            if getattr(ioc, "is_expired", False) or getattr(ioc, "status", "active") != "active":
                continue
            ind = _indicator_sdo(ioc, creator_id=identity["id"], marking_id=marking["id"])
            ind_id = _add(ind)
            report_refs.append(ind_id)
            for mid in malware_ids[:2]:
                report_refs.append(_rel(ind_id, "indicates", mid, ts_mod))
            for aid in actor_ids[:2]:
                report_refs.append(_rel(ind_id, "indicates", aid, ts_mod))

        # Cluster Report SDO
        ext_refs = [
            {
                "source_name": art.source_name,
                "description": art.title,
                "url": art.url,
            }
            for art in cluster.articles[:10]
        ]
        # Ensure report has at least identity ref per STIX 2.1 spec
        unique_refs = list(dict.fromkeys(report_refs or [identity["id"]]))
        rep_id = _stix_id("report", cluster.cluster_key)
        _add(
            {
                "type": "report",
                "spec_version": "2.1",
                "id": rep_id,
                "created_by_ref": identity["id"],
                "created": ts_created,
                "modified": ts_mod,
                "name": report_name or f"[ASTIC] {cluster.title}",
                "description": (
                    f"{cluster.summary}\n\n"
                    f"Priority: {cluster.priority_score:.1f}/100 ({cluster.severity_tier.upper()}) | "
                    f"Attack Vector: {cluster.primary_attack_vector} | "
                    f"Exploit Maturity: {EXPLOIT_MATURITY_LABELS.get(cluster.exploit_maturity, cluster.exploit_maturity)}"
                ),
                "report_types": ["threat-report", "vulnerability"],
                "published": ts_created,
                "object_refs": unique_refs,
                "labels": sorted(
                    set(
                        [
                            cluster.severity_tier,
                            cluster.exploit_maturity,
                            *(["cisa-kev"] if cluster.has_kev else []),
                            *cluster.categories,
                        ]
                    )
                ),
                "object_marking_refs": [marking["id"]],
                **({"external_references": ext_refs} if ext_refs else {}),
                "x_astic_priority_score": round(cluster.priority_score, 1),
            }
        )

    seed = report_name or "|".join(c.cluster_key for c in clusters[:12])
    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"clusters:{seed}"),
        "objects": list(objs.values()),
    }


def _extract_iocs_from_pattern(pattern: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for ioc_type, regex in STIX_PATTERN_EXTRACTORS:
        for m in regex.finditer(pattern):
            val = m.group(1).strip()
            if ioc_type == "ip" and "/" in val:
                found.append(("cidr", val))
            else:
                found.append((ioc_type, val))
    return found


def parse_stix2_bundle(
    raw_bytes: bytes,
    *,
    source_name: str = "STIX 2.1 Import",
    source_url: str = "",
    allowlist: BenignAllowlist | None = None,
    max_items: int = 250,
    stats_out: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate]]:
    """Parse a STIX 2.1 bundle or TAXII 2.1 objects envelope into ASTIC entries + strict-gated IOCs."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    objects = payload.get("objects", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
    al = allowlist or BenignAllowlist()

    malware_by_id: dict[str, str] = {}
    actor_by_id: dict[str, str] = {}
    cves_linked: set[str] = set()
    rel_targets: dict[str, list[str]] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = obj.get("type")
        oid = str(obj.get("id") or "")
        if otype == "malware" and obj.get("name"):
            malware_by_id[oid] = str(obj["name"]).strip()
        elif otype == "threat-actor" and obj.get("name"):
            actor_by_id[oid] = str(obj["name"]).strip()
        elif otype == "vulnerability":
            for m in CVE_RE.findall(f"{obj.get('name', '')} {json.dumps(obj.get('external_references', []))}"):
                cves_linked.add(m.upper())
        elif otype == "relationship" and obj.get("source_ref") and obj.get("target_ref"):
            rel_targets.setdefault(str(obj["source_ref"]), []).append(str(obj["target_ref"]))

    entries: list[dict[str, str]] = []
    iocs: list[IOCCreate] = []
    raw_seen = 0
    dropped = 0
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = obj.get("type")
        if otype == "report":
            rep_name = str(obj.get("name") or "").strip()
            if not rep_name:
                continue
            ext_url = ""
            for ref in obj.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("url"):
                    ext_url = str(ref["url"]).strip()
                    break
            entries.append(
                {
                    "external_id": str(obj.get("id") or hashlib.sha256(rep_name.encode()).hexdigest()[:24]),
                    "title": rep_name[:240],
                    "url": ext_url or source_url or "https://oasis-open.github.io/cti-documentation/",
                    "summary": str(obj.get("description") or rep_name)[:1600],
                    "published_at": _norm_stix_ts(obj.get("published") or obj.get("created")),
                }
            )
        elif otype == "indicator":
            if len(iocs) >= max_items:
                continue
            pattern = str(obj.get("pattern") or "")
            if not pattern:
                continue
            oid = str(obj.get("id") or "")
            labels = [str(lb).strip().lower() for lb in (obj.get("labels") or []) if str(lb).strip()]
            mitre = sorted(
                {
                    m.upper()
                    for m in MITRE_RE.findall(f"{' '.join(labels)} {obj.get('description', '')}")
                }
            )
            linked_targets = rel_targets.get(oid, [])
            fam = next((malware_by_id[t] for t in linked_targets if t in malware_by_id), None)
            if not fam:
                for lb in labels:
                    if lb.startswith("malware:"):
                        fam = lb.split(":", 1)[1].strip() or None
                        break
            actor = next((actor_by_id[t] for t in linked_targets if t in actor_by_id), None)
            ref_url = source_url or None
            for ref in obj.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("url"):
                    ref_url = str(ref["url"]).strip()
                    break
            conf = int(obj.get("confidence")) if obj.get("confidence") is not None else 75
            first_seen = _norm_stix_ts(obj.get("valid_from") or obj.get("created") or now_iso)
            valid_until = obj.get("valid_until")
            expires_at = _norm_stix_ts(valid_until) if valid_until else None

            for ioc_type, val in _extract_iocs_from_pattern(pattern):
                raw_seen += 1
                is_drop, _ = al.should_drop_ioc(ioc_type, val, vetted_url_feed=False)
                if is_drop:
                    dropped += 1
                    continue
                iocs.append(
                    IOCCreate(
                        ioc_type=ioc_type,  # type: ignore[arg-type]
                        value=val,
                        confidence=max(0, min(100, conf)),
                        malware_family=fam,
                        threat_actor=actor,
                        attack_vector="C2 & Malware Tradecraft",
                        mitre_techniques=mitre[:6],
                        source_name=source_name,
                        reference_url=ref_url,
                        tags=sorted(set(["stix2", *labels[:6]])),
                        first_seen_at=first_seen,
                        ttl_days=IOC_DEFAULT_TTL_DAYS.get(ioc_type, 14),
                        expires_at=expires_at,
                    )
                )
                if len(iocs) >= max_items:
                    break

    if stats_out is not None:
        stats_out.update(
            {
                "objects_parsed": len(objects),
                "raw_seen": raw_seen,
                "dropped": dropped,
                "actors_count": len(actor_by_id),
                "malware_count": len(malware_by_id),
                "cves_linked": sorted(cves_linked),
            }
        )
    return source_name, entries, iocs


def _build_taxii_headers(auth_header_name: str | None = None, auth_secret: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/taxii+json;version=2.1",
        "User-Agent": settings.user_agent,
    }
    if auth_secret and auth_secret.strip():
        secret = auth_secret.strip()
        hname = (auth_header_name or "Authorization").strip() or "Authorization"
        if hname.lower() == "authorization":
            if not secret.lower().startswith(("basic ", "bearer ", "token ", "apitoken ")):
                if ":" in secret:
                    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
                    secret = f"Basic {b64}"
                else:
                    secret = f"Bearer {secret}"
        headers[hname] = secret
    return headers


def discover_taxii2_collections(
    discovery_or_root_url: str,
    *,
    auth_header_name: str | None = None,
    auth_secret: str | None = None,
    http: urllib3.PoolManager | None = None,
) -> tuple[str | None, list[dict[str, Any]], str | None]:
    """Discover API root and readable collections from a TAXII 2.1 server."""
    pool = http or urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        retries=False,
    )
    headers = _build_taxii_headers(auth_header_name, auth_secret)
    base = discovery_or_root_url.strip()
    try:
        resp = pool.request("GET", base, headers=headers)
        if resp.status >= 400:
            return None, [], f"TAXII HTTP {resp.status}"
        data = json.loads(resp.data.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None, [], "Invalid TAXII JSON response"

        # Case 1: Already a collections endpoint
        if isinstance(data.get("collections"), list):
            api_root = base.rsplit("/collections", 1)[0].rstrip("/") + "/"
            return api_root, data["collections"], None

        # Case 2: TAXII discovery response with api_roots / default
        api_root_url = data.get("default")
        if not api_root_url and isinstance(data.get("api_roots"), list) and data["api_roots"]:
            api_root_url = data["api_roots"][0]
        if not api_root_url:
            return None, [], "TAXII server returned no api_roots or collections"
        if not str(api_root_url).startswith("http"):
            api_root_url = urljoin(base, str(api_root_url))
        api_root_url = str(api_root_url).rstrip("/") + "/"

        col_resp = pool.request("GET", f"{api_root_url}collections/", headers=headers)
        if col_resp.status >= 400:
            return api_root_url, [], f"TAXII collections HTTP {col_resp.status}"
        col_data = json.loads(col_resp.data.decode("utf-8", errors="replace"))
        cols = col_data.get("collections", []) if isinstance(col_data, dict) else []
        return api_root_url, cols, None
    except Exception as exc:
        return None, [], str(exc)


def fetch_taxii2_feed(
    url: str,
    *,
    collection_id: str | None = None,
    auth_header_name: str | None = None,
    auth_secret: str | None = None,
    source_name: str = "TAXII 2.1 Feed",
    allowlist: BenignAllowlist | None = None,
    http: urllib3.PoolManager | None = None,
    max_objects: int = 200,
    stats_out: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, str]], list[IOCCreate], str | None]:
    """Fetch STIX 2.1 objects from a TAXII 2.1 objects endpoint or discovery URL."""
    pool = http or urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        retries=False,
    )
    headers = _build_taxii_headers(auth_header_name, auth_secret)
    clean_url = url.strip()

    if "/objects" in clean_url.lower():
        objects_url = clean_url
    else:
        api_root, cols, err = discover_taxii2_collections(
            clean_url,
            auth_header_name=auth_header_name,
            auth_secret=auth_secret,
            http=pool,
        )
        if err or not api_root:
            return source_name, [], [], err or "Failed to discover TAXII API root"
        chosen = None
        if collection_id:
            chosen = next((c for c in cols if str(c.get("id")) == str(collection_id)), None)
            if not chosen:
                chosen = {"id": collection_id, "title": source_name}
        else:
            readable = [c for c in cols if c.get("can_read", True)]
            chosen = readable[0] if readable else None
        if not chosen or not chosen.get("id"):
            return source_name, [], [], "No readable TAXII 2.1 collection found"
        objects_url = f"{api_root}collections/{chosen['id']}/objects/"

    collected: list[dict[str, Any]] = []
    next_cursor: str | None = None
    for _page in range(3):
        sep = "&" if "?" in objects_url else "?"
        page_url = f"{objects_url}{sep}limit={min(200, max_objects)}"
        if next_cursor:
            page_url += f"&next={next_cursor}"
        try:
            resp = pool.request("GET", page_url, headers=headers)
            if resp.status >= 400:
                return source_name, [], [], f"TAXII objects HTTP {resp.status}"
            data = json.loads(resp.data.decode("utf-8", errors="replace"))
            page_objs = data.get("objects", []) if isinstance(data, dict) else []
            collected.extend(o for o in page_objs if isinstance(o, dict))
            if len(collected) >= max_objects or not data.get("more") or not data.get("next"):
                break
            next_cursor = str(data["next"])
        except Exception as exc:
            return source_name, [], [], str(exc)

    bundle_bytes = json.dumps({"type": "bundle", "objects": collected[:max_objects]}).encode("utf-8")
    title, entries, iocs = parse_stix2_bundle(
        bundle_bytes,
        source_name=source_name,
        source_url=objects_url,
        allowlist=allowlist,
        max_items=max_objects,
        stats_out=stats_out,
    )
    return title, entries, iocs, None

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

import urllib3

from .config import settings
from .models import ClusterOut, CveEnrichment, EXPLOIT_MATURITY_LABELS, MispPushResult


ASTIC_NAMESPACE = uuid.UUID("5e232a36-1d8a-4e2f-9464-5f55e8c28e11")

THREAT_LEVEL_MAP = {
    "critical": "1",  # High
    "high": "1",      # High
    "medium": "2",    # Medium
    "low": "3",       # Low
    "info": "4",      # Undefined
}


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(ASTIC_NAMESPACE, seed))


def _iso_to_unix(iso_str: str | None) -> str:
    if not iso_str:
        return str(int(datetime.now(timezone.utc).timestamp()))
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return str(int(dt.timestamp()))
    except Exception:
        return str(int(datetime.now(timezone.utc).timestamp()))


def _build_vulnerability_object(cluster: ClusterOut, cve_id: str, detail: CveEnrichment | None) -> dict[str, Any]:
    obj_uuid = _det_uuid(f"obj:vuln:{cluster.cluster_key}:{cve_id}")
    ts = _iso_to_unix(detail.updated_at if detail else cluster.last_seen)

    attrs: list[dict[str, Any]] = [
        {
            "uuid": _det_uuid(f"attr:vuln-id:{cluster.cluster_key}:{cve_id}"),
            "object_relation": "id",
            "category": "External analysis",
            "type": "vulnerability",
            "value": cve_id,
            "to_ids": False,
            "timestamp": ts,
            "comment": f"Exploit maturity: {EXPLOIT_MATURITY_LABELS.get(detail.exploit_maturity, detail.exploit_maturity)}"
            if detail
            else "",
        },
        {
            "uuid": _det_uuid(f"attr:vuln-state:{cluster.cluster_key}:{cve_id}"),
            "object_relation": "state",
            "category": "Other",
            "type": "text",
            "value": "Published",
            "to_ids": False,
            "timestamp": ts,
        },
    ]

    if detail:
        if detail.cvss_score is not None:
            attrs.append(
                {
                    "uuid": _det_uuid(f"attr:cvss-score:{cluster.cluster_key}:{cve_id}"),
                    "object_relation": "cvss-score",
                    "category": "Other",
                    "type": "float",
                    "value": f"{detail.cvss_score:.1f}",
                    "to_ids": False,
                    "timestamp": ts,
                }
            )
        if detail.cvss_vector:
            attrs.append(
                {
                    "uuid": _det_uuid(f"attr:cvss-vec:{cluster.cluster_key}:{cve_id}"),
                    "object_relation": "cvss-string",
                    "category": "Other",
                    "type": "text",
                    "value": detail.cvss_vector,
                    "to_ids": False,
                    "timestamp": ts,
                }
            )
        if detail.description:
            attrs.append(
                {
                    "uuid": _det_uuid(f"attr:vuln-summary:{cluster.cluster_key}:{cve_id}"),
                    "object_relation": "summary",
                    "category": "External analysis",
                    "type": "text",
                    "value": detail.description[:1000],
                    "to_ids": False,
                    "timestamp": ts,
                }
            )
        if detail.epss_score is not None:
            pct = f" (percentile {detail.epss_percentile * 100:.1f}%)" if detail.epss_percentile is not None else ""
            attrs.append(
                {
                    "uuid": _det_uuid(f"attr:epss:{cluster.cluster_key}:{cve_id}"),
                    "object_relation": "credit",
                    "category": "Other",
                    "type": "text",
                    "value": f"EPSS {detail.epss_score * 100:.2f}%{pct}",
                    "to_ids": False,
                    "timestamp": ts,
                    "comment": "FIRST.org EPSS exploitation probability",
                }
            )
        for ref_idx, ref_url in enumerate(detail.poc_references[:3]):
            attrs.append(
                {
                    "uuid": _det_uuid(f"attr:poc:{cluster.cluster_key}:{cve_id}:{ref_idx}"),
                    "object_relation": "references",
                    "category": "External analysis",
                    "type": "link",
                    "value": ref_url,
                    "to_ids": False,
                    "timestamp": ts,
                    "comment": "Observed PoC / Exploit reference",
                }
            )

    return {
        "name": "vulnerability",
        "meta-category": "vulnerability",
        "description": "Vulnerability telemetry enriched by ASTIC (CVSS, EPSS, KEV, Exploit Maturity).",
        "template_uuid": "81c7424a-5555-43f7-85a8-680237d2b577",
        "template_version": "5",
        "uuid": obj_uuid,
        "timestamp": ts,
        "distribution": "5",
        "sharing_group_id": "0",
        "Attribute": attrs,
    }


IOC_TO_MISP_TYPE: dict[str, tuple[str, str]] = {
    "sha256": ("Payload delivery", "sha256"),
    "sha1": ("Payload delivery", "sha1"),
    "md5": ("Payload delivery", "md5"),
    "ip": ("Network activity", "ip-dst"),
    "domain": ("Network activity", "domain"),
    "url": ("Network activity", "url"),
}


def cluster_to_misp_event(
    cluster: ClusterOut,
    *,
    tlp: str = "tlp:clear",
    org_name: str = "ASTIC",
    active_iocs: list[Any] | None = None,
) -> dict[str, Any]:
    """Convert a ASTIC cluster into a MISP 2.4+ Core Format Event object."""
    event_uuid = _det_uuid(f"event:{cluster.cluster_key}")
    ts = _iso_to_unix(cluster.last_seen)
    date_str = (cluster.last_seen or datetime.now(timezone.utc).isoformat())[:10]

    # Tags & Galaxy mappings
    tags: list[dict[str, str]] = [
        {"name": tlp},
        {"name": "source:ASTIC"},
        {"name": f'astic:attack-vector="{cluster.primary_attack_vector}"'},
        {"name": f'astic:exploit-maturity="{cluster.exploit_maturity}"'},
        {"name": f'astic:severity="{cluster.severity_tier}"'},
    ]
    if cluster.has_kev:
        tags.append({"name": 'cisa:kev="true"'})
    for tech in cluster.mitre_techniques:
        tags.append({"name": f'misp-galaxy:mitre-attack-pattern="{tech}"'})
    for actor in cluster.threat_actors:
        tags.append({"name": f'misp-galaxy:threat-actor="{actor}"'})
    for vendor in cluster.vendors:
        tags.append({"name": f'astic:vendor="{vendor}"'})
    for cat in cluster.categories:
        tags.append({"name": f'astic:category="{cat}"'})

    # Attributes
    attributes: list[dict[str, Any]] = [
        {
            "uuid": _det_uuid(f"attr:summary:{cluster.cluster_key}"),
            "category": "External analysis",
            "type": "comment",
            "value": cluster.summary,
            "to_ids": False,
            "timestamp": ts,
            "comment": (
                f"Priority {cluster.priority_score:.1f}/100 | "
                f"CVSS {cluster.max_cvss if cluster.max_cvss is not None else 'N/A'} | "
                f"EPSS {f'{cluster.max_epss * 100:.1f}%' if cluster.max_epss is not None else 'N/A'} | "
                f"Maturity: {EXPLOIT_MATURITY_LABELS.get(cluster.exploit_maturity, cluster.exploit_maturity)}"
            ),
        }
    ]

    for idx, art in enumerate(cluster.articles):
        attributes.append(
            {
                "uuid": _det_uuid(f"attr:link:{cluster.cluster_key}:{idx}:{art.url}"),
                "category": "External analysis",
                "type": "link",
                "value": art.url,
                "to_ids": False,
                "timestamp": _iso_to_unix(art.published_at),
                "comment": f"[{art.source_name}] {art.title}",
            }
        )

    for ioc in (active_iocs or []):
        if getattr(ioc, "is_expired", False) or getattr(ioc, "status", "active") != "active":
            continue
        misp_cat, misp_type = IOC_TO_MISP_TYPE.get(ioc.ioc_type, ("External analysis", "text"))
        attributes.append(
            {
                "uuid": _det_uuid(f"attr:ioc:{cluster.cluster_key}:{ioc.ioc_type}:{ioc.value}"),
                "category": misp_cat,
                "type": misp_type,
                "value": ioc.value,
                "to_ids": bool(ioc.confidence >= 70),
                "timestamp": _iso_to_unix(ioc.first_seen_at),
                "comment": (
                    f"[{ioc.source_name}] {ioc.malware_family or ioc.ioc_type} | "
                    f"Confidence {ioc.confidence}% | Expires {ioc.expires_at}"
                ),
            }
        )

    # Vulnerability Objects per CVE
    detail_map = {d.cve_id: d for d in cluster.cve_details}
    objects = [
        _build_vulnerability_object(cluster, cid, detail_map.get(cid))
        for cid in cluster.cves
    ]

    return {
        "Event": {
            "uuid": event_uuid,
            "info": f"[ASTIC] {cluster.title}",
            "date": date_str,
            "timestamp": ts,
            "publish_timestamp": ts,
            "threat_level_id": THREAT_LEVEL_MAP.get(cluster.severity_tier, "3"),
            "analysis": "2" if (cluster.has_kev or cluster.source_count >= 2) else "1",
            "distribution": "0",
            "published": False,
            "Orgc": {
                "name": org_name,
                "uuid": _det_uuid(f"org:{org_name}"),
            },
            "Tag": tags,
            "Attribute": attributes,
            "Object": objects,
        }
    }


def export_clusters_to_misp(
    clusters: list[ClusterOut],
    *,
    tlp: str = "tlp:clear",
    single_event: bool = False,
    iocs_by_cluster: dict[int, list[Any]] | None = None,
) -> dict[str, Any]:
    """Export one cluster (single MISP Event) or a collection of clusters (MISP feed/bundle)."""
    if single_event and len(clusters) == 1:
        c = clusters[0]
        return cluster_to_misp_event(c, tlp=tlp, active_iocs=(iocs_by_cluster or {}).get(c.id))
    events = [
        cluster_to_misp_event(c, tlp=tlp, active_iocs=(iocs_by_cluster or {}).get(c.id))
        for c in clusters
    ]
    return {
        "generator": "ASTIC MISP Exporter",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "event_count": len(events),
        "response": events,
    }


def push_clusters_to_misp(
    clusters: list[ClusterOut],
    *,
    tlp: str = "tlp:clear",
    misp_url: str | None = None,
    misp_api_key: str | None = None,
) -> MispPushResult:
    """Push ASTIC clusters directly to a MISP instance via POST /events/add."""
    base_url = (misp_url or settings.misp_url or "").rstrip("/")
    api_key = misp_api_key or settings.misp_api_key
    if not base_url or not api_key:
        return MispPushResult(
            ok=False,
            events_exported=len(clusters),
            events_pushed=0,
            message=(
                "MISP server not configured. Set ASTIC_MISP_URL and ASTIC_MISP_API_KEY "
                "(or pass misp_url and misp_api_key explicitly)."
            ),
        )

    pool = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        cert_reqs="CERT_REQUIRED" if settings.misp_verify_ssl else "CERT_NONE",
    )
    headers = {
        "Authorization": api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": settings.user_agent,
    }

    pushed = 0
    errors: list[str] = []
    for cluster in clusters:
        payload = cluster_to_misp_event(cluster, tlp=tlp)
        try:
            resp = pool.request(
                "POST",
                f"{base_url}/events/add",
                body=json.dumps(payload).encode("utf-8"),
                headers=headers,
            )
            if 200 <= resp.status < 300:
                pushed += 1
            else:
                snippet = resp.data.decode("utf-8", errors="replace")[:180]
                errors.append(f"Cluster {cluster.id}: HTTP {resp.status} ({snippet})")
        except Exception as exc:
            errors.append(f"Cluster {cluster.id}: {exc}")

    ok = pushed == len(clusters) and not errors
    return MispPushResult(
        ok=ok,
        events_exported=len(clusters),
        events_pushed=pushed,
        message=f"Pushed {pushed}/{len(clusters)} MISP event(s) to {base_url}.",
        errors=errors,
    )

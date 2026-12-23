from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .alerts import evaluate_alert_rules
from .briefing import generate_briefing
from .database import Database, utc_now_iso
from .demo_data import seed_demo_data
from .hunt_cql import generate_cql_hunt_for_cluster
from .misp_export import export_clusters_to_misp
from .models import BriefingRequest
from .stix_taxii import export_clusters_to_stix2, export_iocs_to_stix2

STATIC_SRC_DIR = Path(__file__).resolve().parent / "static"


def export_static_site(
    db: Database,
    out_dir: Path,
    *,
    fallback_demo: bool = True,
    max_clusters: int = 150,
    source_mode: str = "live",
) -> dict[str, Any]:
    """Export a self-contained offline static bundle of the ASTIC web UI + live JSON snapshots."""
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Ensure we have populated intelligence (optionally seed sample dataset if DB is empty)
    clusters = db.list_clusters(sort="priority", limit=max_clusters)
    effective_mode = source_mode
    if not clusters and fallback_demo:
        seed_demo_data(db)
        clusters = db.list_clusters(sort="priority", limit=max_clusters)
        effective_mode = "demo"

    # Evaluate watchlist rules & expire stale IOCs
    evaluate_alert_rules(db, notify=False)
    db.expire_stale_iocs()

    stats = db.get_stats()
    sources = db.list_sources()
    alert_rules = db.list_alert_rules()
    alert_events = db.list_alert_events(limit=100)
    all_iocs = db.list_iocs(include_expired=True, limit=300)
    active_iocs = [i for i in all_iocs if not i.is_expired and i.status == "active"]
    org_profile = db.get_org_watch_profile()
    ransomware_victims = db.list_ransomware_victims(limit=120)
    exposures = db.list_exposure_mentions(limit=100)

    digests: dict[str, Any] = {}
    for cadence in ("daily", "trend_3d", "weekly"):
        b = generate_briefing(
            db,
            BriefingRequest(cadence=cadence, format="markdown", limit=25),  # type: ignore[arg-type]
        )
        digests[cadence] = b.model_dump()

    iocs_by_cluster = {c.id: db.list_active_iocs_for_cluster(c) for c in clusters[:60]}
    misp_by_cluster: dict[str, Any] = {}
    hunts_by_cluster: dict[str, Any] = {}
    stix_by_cluster: dict[str, Any] = {}
    for c in clusters[:60]:
        misp_by_cluster[str(c.id)] = export_clusters_to_misp(
            [c],
            tlp="tlp:clear",
            single_event=True,
            iocs_by_cluster=iocs_by_cluster,
        )
        hunts_by_cluster[str(c.id)] = generate_cql_hunt_for_cluster(db, c, allow_llm=False).model_dump()
    for c in clusters[:40]:
        stix_by_cluster[str(c.id)] = export_clusters_to_stix2(
            [c],
            iocs_by_cluster=iocs_by_cluster,
            tlp="tlp:clear",
        )
    misp_bundle = export_clusters_to_misp(
        clusters[:50],
        tlp="tlp:clear",
        single_event=False,
        iocs_by_cluster=iocs_by_cluster,
    )
    stix_bundle = export_clusters_to_stix2(
        clusters[:40],
        iocs_by_cluster=iocs_by_cluster,
        tlp="tlp:clear",
    )
    stix_iocs_bundle = export_iocs_to_stix2(active_iocs[:250], tlp="tlp:clear")

    # Build Malpedia malware family list enriched with cluster & IOC counts
    cluster_fam_counts: dict[str, int] = {}
    for c in clusters:
        for fam in getattr(c, "malware_families", []) or []:
            key = fam.strip().lower()
            if key:
                cluster_fam_counts[key] = cluster_fam_counts.get(key, 0) + 1
    ioc_fam_counts: dict[str, int] = {}
    for i in active_iocs:
        if i.malware_family:
            key = i.malware_family.strip().lower()
            ioc_fam_counts[key] = ioc_fam_counts.get(key, 0) + 1
    malware_list: list[dict[str, Any]] = []
    for f in db.list_malware_families(limit=400):
        keys = {f.name.lower(), f.common_name.lower(), *(a.lower() for a in f.aliases)}
        c_cnt = sum(cluster_fam_counts.get(k, 0) for k in keys)
        i_cnt = sum(ioc_fam_counts.get(k, 0) for k in keys)
        malware_list.append({**f.model_dump(), "cluster_count": c_cnt, "ioc_count": i_cnt})
    malware_list.sort(key=lambda m: (-(m["cluster_count"] + m["ioc_count"]), m["common_name"].lower()))
    malware_list = malware_list[:300]

    generated_at = utc_now_iso()
    meta = {
        "generated_at": generated_at,
        "source_mode": effective_mode,
        "cluster_count": len(clusters),
        "source_count": len(sources),
        "alert_count": len(alert_events),
        "active_ioc_count": stats.active_iocs_count,
        "ransomware_count": len(ransomware_victims),
    }

    # 1. Copy static assets (CSS, JS, logo, favicon)
    static_out = out_dir / "static"
    static_out.mkdir(parents=True, exist_ok=True)
    for asset_name in ("styles.css", "app.js", "astic-logo.png", "astic-favicon.png"):
        src_file = STATIC_SRC_DIR / asset_name
        if src_file.exists():
            shutil.copy2(src_file, static_out / asset_name)

    # 2. Rewrite index.html with relative paths + Static Pages Mode bootstrap
    raw_html = (STATIC_SRC_DIR / "index.html").read_text(encoding="utf-8")
    static_html = raw_html.replace('href="/static/', 'href="./static/').replace('src="/static/', 'src="./static/')
    bootstrap_script = (
        "    <script>\n"
        "      window.ASTIC_STATIC_MODE = true;\n"
        f"      window.ASTIC_SITE_META = {json.dumps(meta)};\n"
        "    </script>\n"
    )
    target_tag = '<script type="module" src="./static/app.js"></script>'
    if target_tag in static_html:
        static_html = static_html.replace(target_tag, f"{bootstrap_script}    {target_tag}")
    else:
        static_html = static_html.replace("</body>", f"{bootstrap_script}  </body>")
    (out_dir / "index.html").write_text(static_html, encoding="utf-8")

    # 3. Write static JSON API snapshots
    api_dir = out_dir / "api-data"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (api_dir / "stats.json").write_text(json.dumps(stats.model_dump(), indent=2), encoding="utf-8")
    (api_dir / "clusters.json").write_text(
        json.dumps([c.model_dump() for c in clusters], indent=2),
        encoding="utf-8",
    )
    (api_dir / "sources.json").write_text(
        json.dumps([s.model_dump() for s in sources], indent=2),
        encoding="utf-8",
    )
    (api_dir / "digests.json").write_text(json.dumps(digests, indent=2), encoding="utf-8")
    (api_dir / "alerts.json").write_text(
        json.dumps(
            {
                "rules": [r.model_dump() for r in alert_rules],
                "events": [e.model_dump() for e in alert_events],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (api_dir / "misp.json").write_text(
        json.dumps({"by_cluster": misp_by_cluster, "bundle": misp_bundle}, separators=(",", ":")),
        encoding="utf-8",
    )
    (api_dir / "stix.json").write_text(
        json.dumps(
            {
                "by_cluster": stix_by_cluster,
                "bundle": stix_bundle,
                "iocs_bundle": stix_iocs_bundle,
            },
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    (api_dir / "cluster-iocs.json").write_text(
        json.dumps(
            {str(cid): [i.model_dump() for i in iocs] for cid, iocs in iocs_by_cluster.items() if iocs},
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    (api_dir / "malware.json").write_text(
        json.dumps(malware_list, separators=(",", ":")),
        encoding="utf-8",
    )
    (api_dir / "iocs.json").write_text(
        json.dumps([i.model_dump() for i in all_iocs], indent=2),
        encoding="utf-8",
    )
    (api_dir / "adversary.json").write_text(
        json.dumps(
            {
                "profile": org_profile.model_dump(),
                "ransomware": [v.model_dump() for v in ransomware_victims],
                "exposures": [e.model_dump() for e in exposures],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (api_dir / "hunts.json").write_text(json.dumps(hunts_by_cluster, indent=2), encoding="utf-8")
    kev_catalog = db.get_kev_catalog(sort="recent", limit=200)
    (api_dir / "kev.json").write_text(json.dumps(kev_catalog, indent=2), encoding="utf-8")
    from .integrations import list_public_integrations_metadata

    (api_dir / "integrations.json").write_text(
        json.dumps(list_public_integrations_metadata(), indent=2),
        encoding="utf-8",
    )

    # 4. Write direct downloadable Markdown / HTML / MISP / STIX files
    digests_dir = out_dir / "digests"
    digests_dir.mkdir(parents=True, exist_ok=True)
    for cadence, payload in digests.items():
        (digests_dir / f"{cadence}.md").write_text(payload.get("content", ""), encoding="utf-8")
        if payload.get("html_content"):
            (digests_dir / f"{cadence}.html").write_text(payload["html_content"], encoding="utf-8")
    (digests_dir / "misp-bundle.json").write_text(json.dumps(misp_bundle, indent=2), encoding="utf-8")
    (digests_dir / "stix-bundle.json").write_text(json.dumps(stix_bundle, indent=2), encoding="utf-8")

    # 5. Disable Jekyll on GitHub Pages
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")

    return {
        "out_dir": str(out_dir),
        "generated_at": generated_at,
        "source_mode": effective_mode,
        "clusters": len(clusters),
        "sources": len(sources),
        "alerts": len(alert_events),
    }

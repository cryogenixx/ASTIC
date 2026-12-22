from __future__ import annotations

import re
from typing import Iterable

from .models import ClientProfileOut, ClusterOut, ClusterRelevanceOut


def _clean_terms(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        term = str(raw or "").strip()
        if not term:
            continue
        low = term.lower()
        if low not in seen:
            seen.add(low)
            out.append(term)
    return out


def _term_in_text(term: str, haystack_lower: str) -> bool:
    low = term.lower().strip()
    if not low:
        return False
    if len(low) <= 3:
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(low)}(?![a-z0-9])", haystack_lower))
    return low in haystack_lower


def score_cluster_relevance(
    cluster: ClusterOut,
    profile: ClientProfileOut,
) -> ClusterRelevanceOut:
    """Compute a 0-100 'Relevance to Us' score & match reasons without altering global priority."""
    reasons: list[str] = []
    score = 0.0

    # Assemble searchable surfaces
    cluster_vendors_lower = {v.lower() for v in (cluster.vendors or [])}
    cve_cpes: list[str] = []
    cve_products: list[str] = []
    for cd in cluster.cve_details or []:
        cve_cpes.extend(cd.cpes or [])
        cve_products.extend(cd.affected_products or [])

    cpes_blob = " ".join(cve_cpes).lower()
    products_blob = " ".join(cve_products).lower()
    text_parts = [
        cluster.title or "",
        cluster.summary or "",
        cluster.primary_attack_vector or "",
        " ".join(cluster.vendors or []),
        " ".join(cluster.cves or []),
        " ".join(cluster.threat_actors or []),
        products_blob,
        cpes_blob,
    ]
    for art in (cluster.articles or [])[:12]:
        text_parts.append(art.title or "")
        text_parts.append((art.summary or "")[:400])
    full_text_lower = " ".join(text_parts).lower()

    # 1. Exact CPE / Affected Product matches (strongest signal: up to 45 pts)
    product_hits: list[str] = []
    for prod in _clean_terms(profile.products):
        low = prod.lower()
        cpe_token = re.sub(r"[^a-z0-9._-]+", "_", low)
        if (low in cpes_blob or cpe_token in cpes_blob) or _term_in_text(prod, products_blob):
            product_hits.append(f"CPE/Product: {prod}")
        elif _term_in_text(prod, full_text_lower):
            product_hits.append(f"Product: {prod}")
    if product_hits:
        score += min(45.0, 28.0 + (len(product_hits) - 1) * 9.0)
        reasons.extend(product_hits[:3])

    # 2. Tech-Stack Vendor matches (up to 35 pts)
    vendor_hits: list[str] = []
    for ven in _clean_terms(profile.vendors):
        low = ven.lower()
        if low in cluster_vendors_lower or f":{low}:" in cpes_blob or _term_in_text(ven, full_text_lower):
            vendor_hits.append(f"Stack: {ven}")
    if vendor_hits:
        score += min(35.0, 22.0 + (len(vendor_hits) - 1) * 7.0)
        reasons.extend(vendor_hits[:3])

    # 3. Domain / Brand matches (up to 30 pts)
    domain_hits: list[str] = []
    for dom in _clean_terms(profile.domains):
        if dom.lower() in full_text_lower:
            domain_hits.append(f"Domain: {dom}")
    if domain_hits:
        score += min(30.0, 25.0 + (len(domain_hits) - 1) * 5.0)
        reasons.extend(domain_hits[:2])

    # 4. Sector matches (against cluster text & ETDA actor target_sectors: up to 20 pts)
    actor_sectors_blob = " ".join(
        s for prof in (cluster.actor_profiles or []) for s in (prof.target_sectors or [])
    ).lower()
    actor_countries_blob = " ".join(
        c for prof in (cluster.actor_profiles or []) for c in (prof.target_countries or [])
    ).lower()

    sector_hits: list[str] = []
    for sec in _clean_terms(profile.sectors):
        if _term_in_text(sec, actor_sectors_blob) or _term_in_text(sec, full_text_lower):
            sector_hits.append(f"Sector: {sec}")
    if sector_hits:
        score += min(20.0, 14.0 + (len(sector_hits) - 1) * 6.0)
        reasons.extend(sector_hits[:2])

    # 5. Country / Geography matches (up to 12 pts)
    geo_hits: list[str] = []
    for geo in _clean_terms(profile.countries):
        if _term_in_text(geo, actor_countries_blob) or _term_in_text(geo, full_text_lower):
            geo_hits.append(f"Region: {geo}")
    if geo_hits:
        score += min(12.0, 10.0 + (len(geo_hits) - 1) * 2.0)
        reasons.extend(geo_hits[:2])

    # 6. Custom keywords (up to 20 pts)
    kw_hits: list[str] = []
    for kw in _clean_terms(profile.keywords):
        if _term_in_text(kw, full_text_lower):
            kw_hits.append(f"Keyword: {kw}")
    if kw_hits:
        score += min(20.0, 12.0 + (len(kw_hits) - 1) * 4.0)
        reasons.extend(kw_hits[:2])

    # Small urgency amplifier ONLY when we already matched the profile
    if score > 0:
        if cluster.has_kev or any(cd.in_vulncheck_kev for cd in (cluster.cve_details or [])):
            score += 10.0
        elif cluster.exploit_maturity in ("active_exploitation", "weaponized_kev"):
            score += 6.0
        elif (cluster.max_cvss or 0.0) >= 8.5:
            score += 4.0

    final_score = round(min(100.0, score), 1)
    return ClusterRelevanceOut(
        profile_id=profile.id,
        profile_name=profile.name,
        score=final_score,
        matched_reasons=reasons[:6],
    )

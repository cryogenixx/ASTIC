from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

import urllib3

from .config import settings
from .database import Database
from .enrichment import compute_exploit_maturity
from .extraction import extract_entities, extract_named_vulnerabilities
from .models import (
    ArticleOut,
    CveEnrichment,
    EXPLOIT_MATURITY_RANK,
    ExploitMaturity,
    SeverityTier,
)

logger = logging.getLogger(__name__)

TOKEN_PATTERN = re.compile(r"[a-z0-9][a-z0-9\-_]{1,}")

STOPWORDS = {
    "the", "and", "for", "that", "with", "this", "from", "are", "was", "were", "has", "have",
    "had", "been", "into", "over", "after", "about", "more", "than", "their", "they", "them",
    "its", "your", "our", "will", "would", "could", "should", "can", "may", "might", "also",
    "new", "now", "how", "why", "what", "when", "where", "who", "which", "using", "used",
    "use", "via", "under", "between", "through", "during", "before", "against", "without",
    "within", "all", "any", "some", "most", "other", "such", "only", "very", "just", "not",
    "but", "out", "off", "one", "two", "three", "first", "last", "security", "cybersecurity",
    "advisory", "alert", "report", "blog", "update", "updates", "vulnerability", "vulnerabilities",
    "flaw", "flaws", "issue", "issues", "release", "releases", "version", "versions", "affected",
    "users", "organizations", "systems", "patch", "patches", "patched", "fix", "fixed", "warns",
    "warn", "warning", "urges", "says", "details", "analysis", "overview", "summary", "read",
}

GENERIC_VECTORS = {"General Threat Intelligence", "Vulnerability Advisory"}


class _UnionFind:
    def __init__(
        self,
        n: int,
        focused_cves: list[set[str]] | None = None,
        is_roundup: list[bool] | None = None,
    ) -> None:
        self.parent = list(range(n))
        self.reasons: dict[int, set[str]] = {i: set() for i in range(n)}
        self.focused_cves: dict[int, set[str]] = {
            i: set(focused_cves[i]) if focused_cves else set() for i in range(n)
        }
        self.is_roundup: dict[int, bool] = {
            i: bool(is_roundup[i]) if is_roundup else False for i in range(n)
        }

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def can_union(self, a: int, b: int) -> bool:
        """Guard against transitive over-grouping across unrelated CVEs or multi-CVE roundups."""
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return True
        # Never merge a multi-CVE roundup/digest article with a focused single/dual-CVE cluster
        if self.is_roundup[ra] != self.is_roundup[rb]:
            return False
        ca, cb = self.focused_cves[ra], self.focused_cves[rb]
        # Never bridge two components that already represent disjoint focused CVEs
        if ca and cb and ca.isdisjoint(cb):
            return False
        # Prevent snowball chaining across >3 distinct focused CVEs in a single non-roundup cluster
        if not self.is_roundup[ra] and len(ca | cb) > 3:
            return False
        return True

    def union(self, a: int, b: int, reason: str) -> bool:
        if not self.can_union(a, b):
            return False
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            self.reasons[ra].add(reason)
            return True
        if ra > rb:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.reasons[ra].update(self.reasons[rb])
        self.reasons[ra].add(reason)
        self.focused_cves[ra].update(self.focused_cves[rb])
        self.is_roundup[ra] = self.is_roundup[ra] or self.is_roundup[rb]
        return True


def _parse_iso(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def _tokenize(article: ArticleOut) -> list[str]:
    # Weight title tokens 2x and entity tokens 2x to keep TF-IDF focused on the attack vector & subject
    raw = " ".join(
        [
            article.title,
            article.title,
            article.summary[:600],
            " ".join(article.vendors) * 1,
            " ".join(article.threat_actors) * 1,
        ]
    ).lower()
    tokens = [t for t in TOKEN_PATTERN.findall(raw) if t not in STOPWORDS and len(t) > 2]
    return tokens


def _build_tfidf_vectors(articles: list[ArticleOut]) -> list[dict[str, float]]:
    docs = [_tokenize(a) for a in articles]
    n_docs = len(docs)
    if n_docs == 0:
        return []

    df: Counter[str] = Counter()
    for tokens in docs:
        for tok in set(tokens):
            df[tok] += 1

    vectors: list[dict[str, float]] = []
    for tokens in docs:
        if not tokens:
            vectors.append({})
            continue
        tf = Counter(tokens)
        vec: dict[str, float] = {}
        norm_sq = 0.0
        for tok, count in tf.items():
            idf = math.log((n_docs + 1) / (df[tok] + 1)) + 1.0
            weight = (1.0 + math.log(count)) * idf
            vec[tok] = weight
            norm_sq += weight * weight
        norm = math.sqrt(norm_sq) or 1.0
        vectors.append({k: v / norm for k, v in vec.items()})
    return vectors


def _cosine(v1: dict[str, float], v2: dict[str, float]) -> float:
    if not v1 or not v2:
        return 0.0
    if len(v1) > len(v2):
        v1, v2 = v2, v1
    return sum(val * v2.get(tok, 0.0) for tok, val in v1.items())


def _specific_vectors(article: ArticleOut) -> set[str]:
    return {v for v in article.attack_vectors if v not in GENERIC_VECTORS}


def _compute_priority_score(
    *,
    max_cvss: float | None,
    max_epss: float | None,
    has_kev: bool,
    exploit_maturity: ExploitMaturity,
    source_count: int,
    avg_trust: float,
    categories: list[str],
    threat_actors: list[str],
    attack_vectors: list[str],
    last_seen: datetime,
) -> tuple[float, SeverityTier]:
    score = 0.0

    # 1. CVSS base score (0..30)
    if max_cvss is not None:
        score += (max(0.0, min(10.0, max_cvss)) / 10.0) * 30.0

    # 2. EPSS likelihood score (0..25), curved so 0.10-0.50 already carries significant weight
    if max_epss is not None:
        clamped = max(0.0, min(1.0, max_epss))
        score += (clamped ** 0.55) * 25.0

    # 3. KEV & Exploit Maturity (0..25)
    maturity_points = {
        "weaponized_kev": 25.0,
        "active_exploitation": 20.0,
        "poc_available": 12.0,
        "unproven": 3.0,
        "unknown": 0.0,
    }
    score += maturity_points.get(exploit_maturity, 0.0)

    # 4. Non-CVE operational & Pyramid-of-Pain behavioral signal (TTPs/tools weighted above ephemeral IOCs)
    if max_cvss is None and max_epss is None:
        if (
            "Ransomware & Extortion" in attack_vectors
            or "Supply Chain Compromise" in attack_vectors
            or "BYOVD & LOLBins Abuse" in attack_vectors
            or "RMM Tool Abuse" in attack_vectors
        ):
            score += 26.0
        elif "adversary_campaign" in categories or threat_actors:
            score += 24.0
        elif "gov_bulletin" in categories or "vendor_advisory" in categories:
            score += 18.0
        elif "detection_content" in categories or "tradecraft" in categories:
            score += 16.0
        else:
            score += 12.0

    # 5. Multi-source corroboration & source trust (0..14)
    corroboration = min(10.0, max(0, source_count - 1) * 3.5)
    trust_bonus = min(4.0, max(0.0, (avg_trust - 1.0) * 6.0))
    score += corroboration + trust_bonus

    # 6. Recency boost (0..6)
    age_hours = max(0.0, (datetime.now(timezone.utc) - last_seen).total_seconds() / 3600.0)
    if age_hours <= 24:
        score += 6.0
    elif age_hours <= 72:
        score += 4.0
    elif age_hours <= 168:
        score += 2.0

    final_score = round(min(100.0, max(1.0, score)), 1)

    if final_score >= 75.0 or (has_kev and (max_cvss or 0.0) >= 8.0):
        tier: SeverityTier = "critical"
    elif final_score >= 55.0 or has_kev:
        tier = "high"
    elif final_score >= 35.0:
        tier = "medium"
    elif final_score >= 18.0:
        tier = "low"
    else:
        tier = "info"

    return final_score, tier


def _maybe_llm_synthesize(
    articles: list[ArticleOut],
    primary_vector: str,
    cves: list[str],
) -> tuple[str | None, str | None]:
    """Optional Stage-3 LLM refinement for multi-article clusters when ASTIC_LLM_API_KEY is set."""
    if not settings.llm_api_key or len(articles) < 2:
        return None, None
    try:
        pool = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5.0, read=12.0))
        snippets = "\n".join(
            f"- [{a.source_name}] {a.title}: {a.summary[:220]}"
            for a in articles[:6]
        )
        prompt = (
            "You are a senior cyber threat intelligence analyst. "
            "Given these correlated stories, return strict JSON with keys 'title' (<= 110 chars, crisp) "
            "and 'summary' (2 concise sentences explaining the attack vector, impact, and recommended action).\n"
            f"Primary Attack Vector: {primary_vector}\n"
            f"CVEs: {', '.join(cves) or 'None'}\n"
            f"Sources:\n{snippets}"
        )
        body = json.dumps(
            {
                "model": settings.llm_model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        resp = pool.request(
            "POST",
            f"{settings.llm_base_url.rstrip('/')}/chat/completions",
            body=body,
            headers={
                "Authorization": f"Bearer {settings.llm_api_key}",
                "Content-Type": "application/json",
            },
        )
        if resp.status == 200:
            data = json.loads(resp.data.decode("utf-8", errors="replace"))
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return parsed.get("title"), parsed.get("summary")
    except Exception as exc:
        logger.debug("Optional LLM synthesis skipped: %s", exc)
    return None, None


def _pick_primary_cve(
    cves: list[str],
    cves_map: dict[str, CveEnrichment],
    articles: list[ArticleOut],
) -> str | None:
    if not cves:
        return None
    mention_counts: Counter[str] = Counter(c for a in articles for c in a.cves)

    def _rank(cid: str) -> tuple[int, float, float, int, str]:
        enr = cves_map.get(cid)
        return (
            1 if (enr and enr.in_kev) else 0,
            enr.cvss_score if (enr and enr.cvss_score is not None) else -1.0,
            enr.epss_score if (enr and enr.epss_score is not None) else -1.0,
            mention_counts.get(cid, 0),
            cid,
        )

    return max(cves, key=_rank)


def _resolve_vulnerability_names(
    articles: list[ArticleOut],
    primary_cve: str | None,
    cves_map: dict[str, CveEnrichment],
) -> tuple[str | None, str | None]:
    """Return (codename, official_vuln_name) for a cluster if available."""
    codename_counts: Counter[str] = Counter()
    canonical_case: dict[str, str] = {}
    for art in articles:
        for name in extract_named_vulnerabilities(art.title, art.summary):
            low = name.lower()
            codename_counts[low] += 2 if name.lower() in art.title.lower() else 1
            canonical_case.setdefault(low, name)
    codename: str | None = None
    if codename_counts:
        top_low, _ = codename_counts.most_common(1)[0]
        codename = canonical_case[top_low]

    official_name: str | None = None
    if primary_cve and primary_cve in cves_map and cves_map[primary_cve].vuln_name:
        official_name = cves_map[primary_cve].vuln_name
    else:
        for cid, enr in cves_map.items():
            if enr.vuln_name and any(cid in a.cves for a in articles):
                official_name = enr.vuln_name
                break
    return codename, official_name


def _is_generic_release_title(title: str) -> bool:
    t = title.strip()
    if len(t) < 12:
        return True
    if re.match(r"^(?:dev-)?v?\d+(?:\.\d+)+(?:[-+][\w.]+)?$", t, re.IGNORECASE):
        return True
    return False


def _synthesize_title_and_summary(
    articles: list[ArticleOut],
    trust_map: dict[int, float],
    primary_vector: str,
    cves: list[str],
    cves_map: dict[str, CveEnrichment],
    vendors: list[str],
    actors: list[str],
    has_kev: bool,
    max_cvss: float | None,
    max_epss: float | None,
) -> tuple[str, str]:
    primary_cve = _pick_primary_cve(cves, cves_map, articles)
    codename, official_name = _resolve_vulnerability_names(articles, primary_cve, cves_map)

    # Pick lead article preferring descriptive headlines that mention the codename or primary CVE, then trust & recency
    def _lead_rank(a: ArticleOut) -> tuple[int, int, int, float, str]:
        t_low = a.title.lower()
        has_codename = 1 if (codename and codename.lower() in t_low) else 0
        has_primary_cve = 1 if (primary_cve and primary_cve.lower() in t_low) else 0
        not_generic = 0 if _is_generic_release_title(a.title) else 1
        return (not_generic, has_codename, has_primary_cve, trust_map.get(a.source_id, 1.0), a.published_at)

    lead = max(articles, key=_lead_rank)

    llm_title, llm_summary = _maybe_llm_synthesize(articles, primary_vector, cves)
    if llm_title and llm_summary:
        if codename and codename.lower() not in llm_title.lower():
            llm_title = f"{codename}: {llm_title}"
        return llm_title[:160], llm_summary[:500]

    # Deterministic analyst synthesis — ALWAYS preserve vulnerability codename / official name & lead title
    lead_clean = lead.title.strip()
    if codename and primary_cve:
        has_code = codename.lower() in lead_clean.lower()
        has_cve = primary_cve.lower() in lead_clean.lower()
        if has_code and has_cve:
            title = lead_clean
        elif has_code:
            title = f"{primary_cve} — {lead_clean}"
        elif has_cve:
            title = f"{codename}: {lead_clean}"
        elif official_name:
            title = f"{codename} ({primary_cve}) — {official_name}"
        else:
            title = f"{codename} ({primary_cve}) — {lead_clean}"
    elif codename:
        title = lead_clean if codename.lower() in lead_clean.lower() else f"{codename} — {lead_clean}"
    elif primary_cve:
        if primary_cve.lower() in lead_clean.lower() and not _is_generic_release_title(lead_clean):
            title = lead_clean
        elif official_name:
            title = f"{primary_cve} — {official_name}"
        elif not _is_generic_release_title(lead_clean):
            title = f"{primary_cve} — {lead_clean}"
        elif vendors:
            title = f"{primary_cve} — {vendors[0]} {primary_vector}"
        else:
            title = f"{primary_cve} — {primary_vector}"
    elif actors:
        title = lead_clean if actors[0].lower() in lead_clean.lower() else f"{actors[0]}: {lead_clean}"
    else:
        title = lead_clean

    # Summary: ensure named vulnerability / official name is explicitly visible + lead description + corroboration context
    base_summary = lead.summary.strip()
    if len(base_summary) > 320:
        base_summary = base_summary[:317].rsplit(" ", 1)[0] + "..."

    vuln_label = None
    if codename and official_name and codename.lower() not in official_name.lower():
        vuln_label = f"{codename} ({official_name})"
    elif codename:
        vuln_label = codename
    elif official_name:
        vuln_label = official_name

    if vuln_label and vuln_label.lower() not in base_summary.lower():
        if not (codename and codename.lower() in base_summary.lower()):
            base_summary = f"Vulnerability: {vuln_label}. {base_summary}".strip()

    notes: list[str] = []
    source_names = sorted({a.source_name for a in articles})
    if len(source_names) > 1:
        notes.append(f"Corroborated across {len(source_names)} sources ({', '.join(source_names[:4])}).")
    if has_kev:
        notes.append("Listed in CISA KEV (confirmed active exploitation).")
    if max_cvss is not None or max_epss is not None:
        parts = []
        if max_cvss is not None:
            parts.append(f"CVSS {max_cvss:.1f}")
        if max_epss is not None:
            parts.append(f"EPSS {max_epss * 100:.1f}%")
        notes.append("Peak telemetry: " + ", ".join(parts) + ".")

    summary = f"{base_summary} {' '.join(notes)}".strip() if base_summary else " ".join(notes)
    return title[:180], summary[:650]


def rebuild_clusters(db: Database, *, window_days: int | None = None) -> int:
    """Cluster recent articles via hybrid CVE + vuln-name + attack-vector/entity + TF-IDF correlation."""
    days = window_days if window_days is not None else settings.cluster_window_days
    since_dt = datetime.now(timezone.utc) - timedelta(days=days)
    since_iso = since_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    articles = db.list_articles(limit=600, since_iso=since_iso)
    if not articles:
        # Fall back to all articles if everything is older than the window
        articles = db.list_articles(limit=600)
    if not articles:
        return db.replace_clusters([])

    sources = db.list_sources()
    trust_map = {s.id: s.trust_weight for s in sources}

    all_cve_ids = sorted({c for a in articles for c in a.cves})
    cves_map: dict[str, CveEnrichment] = db.get_cves_map(all_cve_ids)

    n = len(articles)
    # Distinguish focused CVE articles (1-2 CVEs) from multi-CVE roundups/Patch Tuesday/release notes (>=3 CVEs)
    is_roundup = [len(a.cves) >= 3 for a in articles]
    focused_cves = [set(a.cves) if 1 <= len(a.cves) <= 2 else set() for a in articles]
    named_vulns = [{v.lower() for v in extract_named_vulnerabilities(a.title, a.summary)} for a in articles]
    # Re-extract clean vendors from title+summary (strips publisher attribution like "Cisco Talos" on cached articles)
    clean_vendors = [
        extract_entities(a.title, a.summary, "", source_category=a.source_category).vendors
        for a in articles
    ]

    uf = _UnionFind(n, focused_cves=focused_cves, is_roundup=is_roundup)
    pub_times = [_parse_iso(a.published_at) for a in articles]
    tfidf_vecs = _build_tfidf_vectors(articles)

    # Stage 1A: Deterministic CVE correlation (focused articles only — prevents multi-CVE roundups from bridging unrelated CVEs)
    cve_index: dict[str, list[int]] = {}
    for idx, art in enumerate(articles):
        if is_roundup[idx]:
            continue
        for cid in art.cves:
            cve_index.setdefault(cid, []).append(idx)
    for cid, indices in cve_index.items():
        if len(indices) > 1:
            base = indices[0]
            for other in indices[1:]:
                uf.union(base, other, "cve_match")

    # Stage 1B & Stage 2: Named-Vuln + Attack-Vector + Entity + TF-IDF Cosine Semantic Correlation
    sim_threshold = settings.tfidf_similarity_threshold
    for i in range(n):
        vec_i = _specific_vectors(articles[i])
        actors_i = set(articles[i].threat_actors)
        vendors_i = set(clean_vendors[i])
        cves_i = set(articles[i].cves)
        names_i = named_vulns[i]

        for j in range(i + 1, n):
            if not uf.can_union(i, j):
                continue

            cves_j = set(articles[j].cves)
            # If both articles reference distinct, non-overlapping CVEs, keep them separate
            if cves_i and cves_j and cves_i.isdisjoint(cves_j):
                continue

            names_j = named_vulns[j]
            # If both articles name distinct vulnerability codenames and share no CVE, keep separate
            if names_i and names_j and names_i.isdisjoint(names_j) and not (cves_i & cves_j):
                continue

            delta_days = abs((pub_times[i] - pub_times[j]).total_seconds()) / 86400.0
            if delta_days > 8.0:
                continue

            # Exact named vulnerability codename match (e.g. both cover "NemesIIS")
            if names_i and names_j and (names_i & names_j):
                uf.union(i, j, "vuln_name_match")
                continue

            # If one article is CVE-specific and the other has no CVE, require strong lexical similarity
            mixed_cve_specificity = bool(cves_i) != bool(cves_j)
            cos = _cosine(tfidf_vecs[i], tfidf_vecs[j])
            vec_j = _specific_vectors(articles[j])
            shared_vectors = vec_i & vec_j
            shared_actors = actors_i & set(articles[j].threat_actors)
            shared_vendors = vendors_i & set(clean_vendors[j])

            # Same threat actor + same attack vector within 7 days
            if shared_actors and shared_vectors and cos >= (0.34 if mixed_cve_specificity else 0.14):
                uf.union(i, j, "actor_vector_match")
                continue

            # Same vendor + same specific attack vector + lexical overlap
            if shared_vendors and shared_vectors and cos >= (0.38 if mixed_cve_specificity else 0.22):
                uf.union(i, j, "vendor_vector_match")
                continue

            # Same specific attack vector + semantic TF-IDF similarity
            if shared_vectors and cos >= (0.42 if mixed_cve_specificity else max(0.24, sim_threshold - 0.04)):
                uf.union(i, j, "vector_semantic_match")
                continue

            # Pure strong semantic similarity within 5 days
            if delta_days <= 5.0 and cos >= (0.46 if mixed_cve_specificity else max(0.34, sim_threshold + 0.06)):
                uf.union(i, j, "tfidf_semantic_match")

    # Materialize groups
    groups: dict[int, list[int]] = {}
    for idx in range(n):
        root = uf.find(idx)
        groups.setdefault(root, []).append(idx)

    cluster_records: list[dict[str, Any]] = []
    for root, member_indices in groups.items():
        members = [articles[idx] for idx in member_indices]
        members.sort(key=lambda a: a.published_at, reverse=True)

        # Aggregate entities (using publisher-stripped clean_vendors)
        cves = sorted({c for m in members for c in m.cves})
        mitre = sorted({t for m in members for t in m.mitre_techniques})
        actors = sorted({ac for m in members for ac in m.threat_actors})
        vendors = sorted({v for idx in member_indices for v in clean_vendors[idx]})
        categories = sorted({m.source_category for m in members})

        vec_counts: Counter[str] = Counter()
        for m in members:
            for v in m.attack_vectors:
                weight = 2 if v not in GENERIC_VECTORS else 1
                vec_counts[v] += weight
        ordered_vectors = [v for v, _ in vec_counts.most_common()]
        primary_vector = ordered_vectors[0] if ordered_vectors else "General Threat Intelligence"

        # Aggregate CVE telemetry & Exploit Maturity
        cvss_vals: list[float] = []
        epss_vals: list[float] = []
        has_kev = False
        best_maturity: ExploitMaturity = "unknown"

        all_signals = [sig for m in members for sig in m.exploit_signals]
        for cid in cves:
            enr = cves_map.get(cid)
            if not enr:
                continue
            if enr.cvss_score is not None:
                cvss_vals.append(enr.cvss_score)
            if enr.epss_score is not None:
                epss_vals.append(enr.epss_score)
            if enr.in_kev:
                has_kev = True
            if EXPLOIT_MATURITY_RANK.get(enr.exploit_maturity, 0) > EXPLOIT_MATURITY_RANK.get(best_maturity, 0):
                best_maturity = enr.exploit_maturity

        # Also evaluate article-level exploit signals (even when no CVE or unenriched)
        signal_maturity = compute_exploit_maturity(
            in_kev=has_kev,
            epss_score=max(epss_vals) if epss_vals else None,
            article_signals=all_signals,
            has_cvss=bool(cvss_vals),
        )
        if EXPLOIT_MATURITY_RANK.get(signal_maturity, 0) > EXPLOIT_MATURITY_RANK.get(best_maturity, 0):
            best_maturity = signal_maturity

        max_cvss = max(cvss_vals) if cvss_vals else None
        max_epss = max(epss_vals) if epss_vals else None

        unique_sources = {m.source_id for m in members}
        avg_trust = sum(trust_map.get(sid, 1.0) for sid in unique_sources) / max(1, len(unique_sources))
        first_seen = min(m.published_at for m in members)
        last_seen = max(m.published_at for m in members)

        priority_score, severity_tier = _compute_priority_score(
            max_cvss=max_cvss,
            max_epss=max_epss,
            has_kev=has_kev,
            exploit_maturity=best_maturity,
            source_count=len(unique_sources),
            avg_trust=avg_trust,
            categories=categories,
            threat_actors=actors,
            attack_vectors=ordered_vectors,
            last_seen=_parse_iso(last_seen),
        )

        title, summary = _synthesize_title_and_summary(
            articles=members,
            trust_map=trust_map,
            primary_vector=primary_vector,
            cves=cves,
            cves_map=cves_map,
            vendors=vendors,
            actors=actors,
            has_kev=has_kev,
            max_cvss=max_cvss,
            max_epss=max_epss,
        )

        reasons = sorted(uf.reasons.get(root, set()))
        if not reasons:
            method = "single_source"
        elif len(reasons) == 1:
            method = reasons[0]
        else:
            method = "hybrid:" + "+".join(reasons[:2])

        key_seed = "|".join(cves[:3]) if cves else f"{primary_vector}|{members[0].id}|{title[:60]}"
        cluster_key = hashlib.sha256(key_seed.encode("utf-8")).hexdigest()[:20]

        cluster_records.append(
            {
                "cluster_key": cluster_key,
                "title": title,
                "summary": summary,
                "primary_attack_vector": primary_vector,
                "attack_vectors": ordered_vectors[:5],
                "categories": categories,
                "cves": cves,
                "mitre_techniques": mitre,
                "threat_actors": actors,
                "vendors": vendors,
                "max_cvss": max_cvss,
                "max_epss": max_epss,
                "has_kev": has_kev,
                "exploit_maturity": best_maturity,
                "priority_score": priority_score,
                "severity_tier": severity_tier,
                "article_count": len(members),
                "source_count": len(unique_sources),
                "clustering_method": method,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "article_ids": [m.id for m in members],
            }
        )

    cluster_records.sort(key=lambda r: (r["priority_score"], r["last_seen"]), reverse=True)
    return db.replace_clusters(cluster_records)

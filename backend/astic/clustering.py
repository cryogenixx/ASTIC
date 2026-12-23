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
from .extraction import (
    CVE_PATTERN,
    cve_year,
    extract_entities,
    extract_named_vulnerabilities,
    filter_stale_cves,
    sort_cves_newest_first,
)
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

GENERIC_VECTORS = {
    "General Threat Intelligence",
    "Vulnerability Advisory",
    "C2 & Malware Tradecraft",
    "Detection Rules & Signatures",
}


class _UnionFind:
    def __init__(
        self,
        n: int,
        focused_cves: list[set[str]] | None = None,
        is_multi_cve: list[bool] | None = None,
        cve_years: list[set[int]] | None = None,
        max_cve_year_gap: int = 1,
        stale_cve_cutoff_year: int | None = None,
    ) -> None:
        self.parent = list(range(n))
        self.size: dict[int, int] = {i: 1 for i in range(n)}
        self.reasons: dict[int, set[str]] = {i: set() for i in range(n)}
        self.focused_cves: dict[int, set[str]] = {
            i: set(focused_cves[i]) if focused_cves else set() for i in range(n)
        }
        self.is_multi_cve: dict[int, bool] = {
            i: bool(is_multi_cve[i]) if is_multi_cve else False for i in range(n)
        }
        self.cve_years: dict[int, set[int]] = {
            i: set(cve_years[i]) if cve_years else set() for i in range(n)
        }
        self.max_cve_year_gap = max(0, max_cve_year_gap)
        self.stale_cve_cutoff_year = stale_cve_cutoff_year

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def can_union(self, a: int, b: int, *, exact_cve: bool = False) -> bool:
        """Guard against transitive over-grouping across unrelated CVEs, stale CVE eras, multi-CVE posts, or runaway chains."""
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return True
        # Never merge a multi-CVE post/roundup with a single-CVE or zero-CVE cluster
        if self.is_multi_cve[ra] != self.is_multi_cve[rb]:
            return False
        ca, cb = self.focused_cves[ra], self.focused_cves[rb]
        # Never bridge two components that already represent distinct single CVEs
        if ca and cb and ca != cb:
            return False
        # Never combine CVEs spanning more than max_cve_year_gap calendar years (e.g. 2022 + 2026)
        ya, yb = self.cve_years[ra], self.cve_years[rb]
        if ya and yb:
            combined_years = ya | yb
            if (max(combined_years) - min(combined_years)) > self.max_cve_year_gap:
                return False
        # Never merge a fresh zero-CVE story into an isolated stale-CVE component via heuristic matching
        if not exact_cve and self.stale_cve_cutoff_year is not None and bool(ya) != bool(yb):
            present_years = ya or yb
            if max(present_years) < self.stale_cve_cutoff_year:
                return False
        # Cap non-exact-CVE heuristic clusters to prevent snowball chaining across unrelated items
        if not exact_cve and (self.size[ra] + self.size[rb]) > 8:
            return False
        return True

    def union(self, a: int, b: int, reason: str, *, exact_cve: bool = False) -> bool:
        if not self.can_union(a, b, exact_cve=exact_cve):
            return False
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            self.reasons[ra].add(reason)
            return True
        if ra > rb:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]
        self.reasons[ra].update(self.reasons[rb])
        self.reasons[ra].add(reason)
        self.focused_cves[ra].update(self.focused_cves[rb])
        self.cve_years[ra].update(self.cve_years[rb])
        self.is_multi_cve[ra] = self.is_multi_cve[ra] or self.is_multi_cve[rb]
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
    return codename, (_dedupe_repeated_prefix(official_name) if official_name else None)


PROMO_TITLE_RE = re.compile(
    r"^(?:how\s+(?:the\s+)?[\w\s-]+?(?:defends?|protects?|detects?|stops?|helps?)|protecting\s+against|defending\s+against)\b",
    re.IGNORECASE,
)


def _dedupe_repeated_prefix(title: str) -> str:
    """Clean legacy CISA KEV duplicated prefixes like 'Fortinet FortiWeb Fortinet FortiWeb Path Traversal'."""
    t = re.sub(r"\s+", " ", title or "").strip()
    # Collapse repeated consecutive 1-to-5 word spans (case-insensitive)
    for span in (5, 4, 3, 2):
        t = re.sub(
            rf"\b((?:[A-Za-z0-9./-]+\s+){{{span - 1}}}[A-Za-z0-9./-]+)\s+\1\b",
            r"\1",
            t,
            flags=re.IGNORECASE,
        )
    return t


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
    is_multi_cve_cluster = len(cves) >= 2
    primary_cve = _pick_primary_cve(cves, cves_map, articles) if len(cves) == 1 else None
    codename, official_name = (
        _resolve_vulnerability_names(articles, primary_cve, cves_map)
        if not is_multi_cve_cluster
        else (None, None)
    )

    # Pick lead article preferring descriptive, non-promotional headlines, then codename/CVE match, then trust & recency
    def _lead_rank(a: ArticleOut) -> tuple[int, int, int, int, float, str]:
        t_clean = _dedupe_repeated_prefix(a.title)
        t_low = t_clean.lower()
        not_generic = 0 if _is_generic_release_title(t_clean) else 1
        not_promo = 0 if PROMO_TITLE_RE.match(t_clean) else 1
        has_codename = 1 if (codename and codename.lower() in t_low) else 0
        has_primary_cve = 1 if (primary_cve and primary_cve.lower() in t_low) else 0
        return (not_generic, not_promo, has_primary_cve, has_codename, trust_map.get(a.source_id, 1.0), a.published_at)

    lead = max(articles, key=_lead_rank)
    lead_clean = _dedupe_repeated_prefix(lead.title)

    llm_title, llm_summary = _maybe_llm_synthesize(articles, primary_vector, cves)
    if llm_title and llm_summary:
        if codename and codename.lower() not in llm_title.lower():
            llm_title = f"{codename}: {llm_title}"
        return llm_title[:160], llm_summary[:500]

    # Deterministic analyst synthesis
    if is_multi_cve_cluster:
        # Multi-CVE roundups / combined advisories: ALWAYS keep their own headline untouched!
        title = lead_clean
    elif codename and primary_cve:
        if official_name and codename.lower() not in official_name.lower():
            title = f"{codename} ({primary_cve}) — {official_name}"
        elif codename.lower() in lead_clean.lower() and primary_cve.lower() in lead_clean.lower() and not PROMO_TITLE_RE.match(lead_clean):
            title = lead_clean
        elif codename.lower() in lead_clean.lower() and not PROMO_TITLE_RE.match(lead_clean):
            title = f"{primary_cve} — {lead_clean}"
        elif not _is_generic_release_title(lead_clean) and not PROMO_TITLE_RE.match(lead_clean):
            title = f"{codename} ({primary_cve}) — {lead_clean}"
        else:
            title = f"{codename} ({primary_cve}) — {official_name or primary_vector}"
    elif codename:
        title = lead_clean if codename.lower() in lead_clean.lower() else f"{codename} — {lead_clean}"
    elif primary_cve:
        if official_name:
            # Prefer clean, authoritative CVE — Vulnerability Name (zero CISA KEV double-prefix clutter)
            title = f"{primary_cve} — {_dedupe_repeated_prefix(official_name)}"
        elif primary_cve.lower() in lead_clean.lower() and not _is_generic_release_title(lead_clean):
            title = lead_clean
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

    # Summary: lead description + only prepend short codename if missing (avoid redundant full-name duplication)
    base_summary = _dedupe_repeated_prefix(lead.summary)
    if len(base_summary) > 320:
        base_summary = base_summary[:317].rsplit(" ", 1)[0] + "..."

    if codename and codename.lower() not in base_summary.lower():
        base_summary = f"Named vulnerability: {codename}. {base_summary}".strip()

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


CISA_KEV_BATCH_RE = re.compile(
    r"^cisa\s+adds\s+.+?\b(?:known\s+exploited\s+vulnerabilit|vulnerabilit.+?known\s+exploited)",
    re.IGNORECASE,
)


def _cisa_kev_batch_cves(art: ArticleOut) -> set[str]:
    """Return full raw CVE set if article is a multi-CVE 'CISA Adds ... KEV to Catalog' batch announcement."""
    if not CISA_KEV_BATCH_RE.match((art.title or "").strip()):
        return set()
    raw = {c.upper() for c in art.cves}
    raw.update(m.upper() for m in CVE_PATTERN.findall(f"{art.title} {art.summary} {art.url}"))
    return raw if len(raw) >= 2 else set()


def rebuild_clusters(db: Database, *, window_days: int | None = None) -> int:
    """Cluster recent articles via hybrid single-CVE + vuln-name + attack-vector/entity + TF-IDF correlation."""
    # Collapse any pre-existing duplicate rows (e.g. rotating RSS GUIDs) before clustering
    db.dedupe_articles()

    days = window_days if window_days is not None else settings.cluster_window_days
    since_dt = datetime.now(timezone.utc) - timedelta(days=days)
    since_iso = since_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    all_articles = db.list_articles(limit=600, since_iso=since_iso)
    if not all_articles:
        # Fall back to all articles if everything is older than the window
        all_articles = db.list_articles(limit=600)
    if not all_articles:
        return db.replace_clusters([])

    # Pull out multi-CVE CISA KEV batch announcements ('CISA Adds X Known Exploited Vulnerabilities...')
    # so they never create a noisy mega-cluster or bridge unrelated CVEs via Union-Find; instead we
    # attach them non-transitively to every matching CVE cluster after clustering finishes.
    kev_batch_bulletins: list[tuple[ArticleOut, set[str]]] = []
    articles: list[ArticleOut] = []
    for art in all_articles:
        batch_cves = _cisa_kev_batch_cves(art)
        if batch_cves:
            kev_batch_bulletins.append((art, batch_cves))
        else:
            articles.append(art)

    if not articles and kev_batch_bulletins:
        # Edge case: only batch bulletins exist in DB — fall back to clustering them normally
        articles = [art for art, _ in kev_batch_bulletins]
        kev_batch_bulletins = []

    sources = db.list_sources()
    trust_map = {s.id: s.trust_weight for s in sources}

    n = len(articles)
    pub_times = [_parse_iso(a.published_at) for a in articles]
    ref_year = max((dt.year for dt in pub_times), default=datetime.now(timezone.utc).year)
    max_year_gap = settings.cve_cluster_year_gap
    max_age_years = settings.cve_max_age_years
    stale_cutoff_year = ref_year - max_age_years

    # Filter out stale historical background CVEs (e.g. 2022 CVEs cited inside a 2026 advisory/roundup)
    # on both freshly ingested and legacy cached articles.
    effective_cves = [
        filter_stale_cves(
            a.cves,
            title=a.title,
            url=a.url,
            reference_year=pub_times[idx].year,
            max_year_gap=max_year_gap,
            max_age_years=max_age_years,
        )
        for idx, a in enumerate(articles)
    ]

    all_cve_ids = sorted({c for c_list in effective_cves for c in c_list})
    cves_map: dict[str, CveEnrichment] = db.get_cves_map(all_cve_ids)

    # Load ETDA Threat Group Cards catalog for actor alias resolution & TTP cross-enrichment
    from .mitre_attack import infer_mitre_techniques
    from .threat_actors import build_actor_matcher, match_etda_actors_in_text

    stored_actors = [p.model_dump() for p in db.list_threat_actors(limit=1000)]
    actor_matcher = build_actor_matcher(stored_actors)
    actor_profile_by_name = {p["name"]: p for p in stored_actors}

    # Strict single-CVE anchoring: any post mentioning >=2 CVEs is treated as a multi-CVE roundup/combined advisory
    # so it never glues separate single-CVE clusters together (e.g. NemesIIS vs IIS2Bleed vs HTTP.sys).
    is_multi_cve = [len(c_list) >= 2 for c_list in effective_cves]
    focused_cves = [set(c_list) if len(c_list) == 1 else set() for c_list in effective_cves]
    cve_years = [{y for cid in c_list if (y := cve_year(cid)) is not None} for c_list in effective_cves]
    named_vulns = [{v.lower() for v in extract_named_vulnerabilities(a.title, a.summary)} for a in articles]

    # Re-extract clean vendors, behavioral MITRE ATT&CK TTPs, and ETDA threat actors (cleans cached legacy rows too)
    clean_vendors: list[list[str]] = []
    enriched_actors: list[list[str]] = []
    enriched_mitre: list[list[str]] = []
    for a in articles:
        ent = extract_entities(a.title, a.summary, "", source_category=a.source_category)
        clean_vendors.append(ent.vendors)

        # Merge stored actors + newly matched ETDA canonical actors (resolving aliases)
        etda_hits = match_etda_actors_in_text(f"{a.title} {a.summary}", actor_matcher, limit=5)
        actor_names = list(dict.fromkeys([*a.threat_actors, *ent.threat_actors, *(h["name"] for h in etda_hits)]))
        enriched_actors.append(actor_names[:5])

        # Merge explicit + behavioral MITRE ATT&CK techniques
        exp_t, inf_t = infer_mitre_techniques(a.title, a.summary, a.attack_vectors or ent.attack_vectors, max_inferred=4)
        mitre_ids = list(dict.fromkeys([*a.mitre_techniques, *exp_t, *inf_t]))
        enriched_mitre.append(mitre_ids[:6])

    uf = _UnionFind(
        n,
        focused_cves=focused_cves,
        is_multi_cve=is_multi_cve,
        cve_years=cve_years,
        max_cve_year_gap=max_year_gap,
        stale_cve_cutoff_year=stale_cutoff_year,
    )
    tfidf_vecs = _build_tfidf_vectors(articles)

    # Stage 1A: Deterministic single-CVE correlation (only 1-CVE articles share an exact CVE cluster)
    cve_index: dict[str, list[int]] = {}
    for idx, c_list in enumerate(effective_cves):
        if len(c_list) != 1:
            continue
        cve_index.setdefault(c_list[0], []).append(idx)
    for cid, indices in cve_index.items():
        if len(indices) > 1:
            base = indices[0]
            for other in indices[1:]:
                uf.union(base, other, "cve_match", exact_cve=True)

    # Stage 1B & Stage 2: Named-Vuln + Attack-Vector + Entity + TF-IDF Cosine Semantic Correlation
    sim_threshold = settings.tfidf_similarity_threshold
    for i in range(n):
        vec_i = _specific_vectors(articles[i])
        actors_i = set(enriched_actors[i])
        vendors_i = set(clean_vendors[i])
        cves_i = set(effective_cves[i])
        names_i = named_vulns[i]

        for j in range(i + 1, n):
            if not uf.can_union(i, j):
                continue

            delta_days = abs((pub_times[i] - pub_times[j]).total_seconds()) / 86400.0
            if delta_days > 8.0:
                continue

            cves_j = set(effective_cves[j])
            names_j = named_vulns[j]

            # Multi-CVE posts only merge with other multi-CVE posts covering substantially the same CVE set
            if is_multi_cve[i] and is_multi_cve[j]:
                overlap = len(cves_i & cves_j)
                union_sz = len(cves_i | cves_j)
                if union_sz > 0 and (overlap / union_sz) >= 0.67:
                    uf.union(i, j, "cve_match")
                continue

            # Disjoint CVEs never merge
            if cves_i and cves_j and cves_i != cves_j:
                continue

            # Distinct vulnerability codenames never merge without exact same CVE
            if names_i and names_j and names_i.isdisjoint(names_j) and not (cves_i and cves_i == cves_j):
                continue

            # Mixed CVE specificity (one has 1 CVE, the other has 0 CVEs):
            # Only merge on exact single-codename match or very high lexical similarity — NEVER generic vendor/vector!
            mixed_cve_specificity = bool(cves_i) != bool(cves_j)
            if mixed_cve_specificity:
                # Require unambiguous codename match (avoid merging multi-codename posts into 1-CVE cluster)
                if len(names_i) == 1 and len(names_j) == 1 and names_i == names_j:
                    uf.union(i, j, "vuln_name_match")
                    continue
                # Never pull a fresh zero-CVE story into an older CVE (> max_year_gap old) via loose TF-IDF
                present_years = cve_years[i] or cve_years[j]
                if present_years and max(present_years) < (ref_year - max_year_gap):
                    continue
                if delta_days <= 4.0 and _cosine(tfidf_vecs[i], tfidf_vecs[j]) >= 0.55:
                    uf.union(i, j, "tfidf_semantic_match")
                continue

            # From here, both articles have 0 CVEs (tradecraft, threat actor campaigns, supply chain, detection rules)
            if len(names_i) == 1 and len(names_j) == 1 and names_i == names_j:
                uf.union(i, j, "vuln_name_match")
                continue

            cos = _cosine(tfidf_vecs[i], tfidf_vecs[j])
            vec_j = _specific_vectors(articles[j])
            shared_vectors = vec_i & vec_j
            shared_actors = actors_i & set(enriched_actors[j])
            shared_vendors = vendors_i & set(clean_vendors[j])

            # Same threat actor + same specific attack vector within 7 days
            if shared_actors and shared_vectors and cos >= 0.16:
                uf.union(i, j, "actor_vector_match")
                continue

            # Same vendor + same specific attack vector + lexical overlap
            if shared_vendors and shared_vectors and cos >= 0.24:
                uf.union(i, j, "vendor_vector_match")
                continue

            # Same specific attack vector + semantic TF-IDF similarity
            if shared_vectors and cos >= max(0.26, sim_threshold - 0.02):
                uf.union(i, j, "vector_semantic_match")
                continue

            # Pure strong semantic similarity within 5 days
            if delta_days <= 5.0 and cos >= max(0.36, sim_threshold + 0.08):
                uf.union(i, j, "tfidf_semantic_match")

    # Materialize groups
    groups: dict[int, list[int]] = {}
    for idx in range(n):
        root = uf.find(idx)
        groups.setdefault(root, []).append(idx)

    cluster_records: list[dict[str, Any]] = []
    cluster_source_sets: list[set[int]] = []

    def _build_record(
        members: list[ArticleOut],
        member_cves: list[str],
        member_vendors: list[str],
        member_actors: list[str],
        member_mitre: list[str],
        reasons_set: set[str],
    ) -> tuple[dict[str, Any], set[int]]:
        members.sort(key=lambda a: a.published_at, reverse=True)
        cves = sort_cves_newest_first(member_cves)
        actors = sorted(set(member_actors))
        vendors = sorted(set(member_vendors))
        categories = sorted({m.source_category for m in members})
        malware_families = sorted({mf for m in members for mf in (getattr(m, "malware_families", None) or []) if mf})

        # Deduplicate ATT&CK techniques and cross-enrich from ETDA actor profiles when sparse
        mitre_list = list(dict.fromkeys(member_mitre))
        if actors and len(mitre_list) < 4:
            for ac_name in actors:
                prof = actor_profile_by_name.get(ac_name)
                if not prof:
                    continue
                for tid in prof.get("mitre_techniques", []):
                    if tid not in mitre_list:
                        mitre_list.append(tid)
                    if len(mitre_list) >= 6:
                        break
                if len(mitre_list) >= 6:
                    break
        mitre = mitre_list[:8]

        vec_counts: Counter[str] = Counter()
        for m in members:
            for v in m.attack_vectors:
                weight = 2 if v not in GENERIC_VECTORS else 1
                vec_counts[v] += weight
        ordered_vectors = [v for v, _ in vec_counts.most_common()]
        primary_vector = ordered_vectors[0] if ordered_vectors else "General Threat Intelligence"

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

        reasons = sorted(reasons_set)
        if not reasons:
            method = "single_source"
        elif len(reasons) == 1:
            method = reasons[0]
        else:
            method = "hybrid:" + "+".join(reasons[:2])

        key_seed = "|".join(cves[:3]) if cves else f"{primary_vector}|{members[0].id}|{title[:60]}"
        cluster_key = hashlib.sha256(key_seed.encode("utf-8")).hexdigest()[:20]

        rec = {
            "cluster_key": cluster_key,
            "title": title,
            "summary": summary,
            "primary_attack_vector": primary_vector,
            "attack_vectors": ordered_vectors[:5],
            "categories": categories,
            "cves": cves,
            "mitre_techniques": mitre,
            "threat_actors": actors,
            "malware_families": malware_families,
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
        return rec, unique_sources

    for root, member_indices in groups.items():
        members = [articles[idx] for idx in member_indices]
        member_cves = [c for idx in member_indices for c in effective_cves[idx]]
        member_vendors = [v for idx in member_indices for v in clean_vendors[idx]]
        member_actors = [ac for idx in member_indices for ac in enriched_actors[idx]]
        member_mitre = [t for idx in member_indices for t in enriched_mitre[idx]]
        rec, src_set = _build_record(
            members, member_cves, member_vendors, member_actors, member_mitre, uf.reasons.get(root, set())
        )
        cluster_records.append(rec)
        cluster_source_sets.append(src_set)

    # Non-transitive fan-out: attach multi-CVE CISA KEV batch bulletins to every matching CVE cluster
    # WITHOUT merging those clusters together or leaking the bulletin's other CVEs/vendors into them.
    for batch_art, batch_cves in kev_batch_bulletins:
        matched_any = False
        for idx, rec in enumerate(cluster_records):
            rec_cves = set(rec["cves"])
            if not rec_cves or not (rec_cves & batch_cves):
                continue
            # Attach to focused single-CVE clusters (or multi-CVE clusters whose CVEs are all covered by the batch)
            if len(rec_cves) == 1 or rec_cves.issubset(batch_cves):
                if batch_art.id not in rec["article_ids"]:
                    rec["article_ids"].append(batch_art.id)
                    rec["article_count"] = len(rec["article_ids"])
                cluster_source_sets[idx].add(batch_art.source_id)
                rec["source_count"] = len(cluster_source_sets[idx])
                if batch_art.source_category not in rec["categories"]:
                    rec["categories"] = sorted({*rec["categories"], batch_art.source_category})
                rec["has_kev"] = True
                if EXPLOIT_MATURITY_RANK.get("weaponized_kev", 0) > EXPLOIT_MATURITY_RANK.get(rec["exploit_maturity"], 0):
                    rec["exploit_maturity"] = "weaponized_kev"
                if batch_art.published_at > rec["last_seen"]:
                    rec["last_seen"] = batch_art.published_at
                if batch_art.published_at < rec["first_seen"]:
                    rec["first_seen"] = batch_art.published_at
                matched_any = True

        if not matched_any:
            # Fallback: if no individual CVE cluster existed yet, preserve the bulletin standalone
            batch_filtered = filter_stale_cves(
                batch_cves,
                title=batch_art.title,
                url=batch_art.url,
                reference_year=_parse_iso(batch_art.published_at).year,
                max_year_gap=max_year_gap,
                max_age_years=max_age_years,
            )
            batch_ent = extract_entities(
                batch_art.title, batch_art.summary, "", source_category=batch_art.source_category
            )
            rec, src_set = _build_record(
                [batch_art],
                batch_filtered,
                batch_ent.vendors,
                batch_ent.threat_actors,
                batch_ent.mitre_techniques,
                set(),
            )
            cluster_records.append(rec)
            cluster_source_sets.append(src_set)

    cluster_records.sort(key=lambda r: (r["priority_score"], r["last_seen"]), reverse=True)
    return db.replace_clusters(cluster_records)

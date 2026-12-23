from __future__ import annotations

import html
import ipaddress
import logging
import re
from typing import Any

import urllib3

from .allowlist import BenignAllowlist, get_allowlist
from .config import settings
from .models import IOC_DEFAULT_TTL_DAYS, IOCCreate

logger = logging.getLogger(__name__)

MAX_BLOG_HTML_FETCHES_PER_RUN = 12
MAX_ARTICLE_BYTES = 600_000
ARTICLE_FETCH_TIMEOUT = 8.0

# High-trust blog categories eligible for full-article HTML IOC extraction
IOC_EXTRACT_CATEGORIES: frozenset[str] = frozenset(
    {"adversary_campaign", "tradecraft", "supply_chain"}
)

# Section heading regexes pointing to curated IOC tables/lists inside threat research blogs
IOC_SECTION_HEADING_RE = re.compile(
    r"(?:^|\n)\s*(?:#{1,4}\s*)?"
    r"(?:indicators?\s+of\s+compromise|iocs?(?:\s+list|\s+table)?|observables?|"
    r"network\s+indicators?|host\s+indicators?|file\s+hashes?|malware\s+hashes?|"
    r"c2\s+infrastructure|command\s+and\s+control\s+infrastructure|atomic\s+indicators?)"
    r"\s*:?\s*(?:\n|$)",
    re.IGNORECASE,
)

# Stop slicing an IOC section at the next major unrelated section heading
NEXT_MAJOR_HEADING_RE = re.compile(
    r"\n\s*(?:##?\s+|(?:MITRE\s+ATT&CK|Detections?|Sigma\s+Rules?|YARA\s+Rules?|"
    r"Hunting\s+Queries?|References?|Citations?|Appendix|Conclusion|Mitigations?|"
    r"Recommendations?|Remediation|About\s+the\s+Author|Related\s+Posts?|Share\s+This)\s*:?\s*\n)",
    re.IGNORECASE,
)

# Defang patterns (checked BEFORE refanging so we know whether a token was explicitly defanged)
DEFANGED_URL_RE = re.compile(
    r"\b(?:hxxps?|hXXps?|hxxp|hXXp)\s*(?:\[:\]|:)(?://|\[//\]|\\/\\/|\[\.\]|/)"
    r"(?:\[\.\]|\[//\]|\[:\]|\(\.\)|[^\s<>\"'`\)\]]){4,320}",
    re.IGNORECASE,
)
NORMAL_URL_RE = re.compile(r"\bhttps?://[^\s<>\"'`\)\]]{6,320}", re.IGNORECASE)

DEFANGED_IP_RE = re.compile(
    r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))){3}\d{1,3}\b",
    re.IGNORECASE,
)
NORMAL_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

DEFANGED_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)))+"
    r"[a-zA-Z]{2,24}\b",
    re.IGNORECASE,
)
NORMAL_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)

SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
JA3_LABEL_RE = re.compile(
    r"\bja3s?\b[^\n\r]{0,30}?\b([a-fA-F0-9]{32})\b",
    re.IGNORECASE,
)

# Preserve heading/row boundaries when flattening article HTML to plain text
_SCRIPT_STYLE_RE = re.compile(r"<(script|style|noscript|svg|nav|footer|header)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_BLOCK_BREAK_RE = re.compile(r"</?(?:p|div|li|tr|br|h[1-6]|pre|code|section|article|table|thead|tbody)\b[^>]*>", re.IGNORECASE)
_HEADING_TAG_RE = re.compile(r"<h([1-6])\b[^>]*>(.*?)</h\1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def refang(text: str) -> str:
    """Restore defanged URLs, IPs, and domains to canonical form."""
    if not text:
        return ""
    s = text
    s = re.sub(r"\bhxxps\b", "https", s, flags=re.IGNORECASE)
    s = re.sub(r"\bhxxp\b", "http", s, flags=re.IGNORECASE)
    s = s.replace("[:/]", ":/").replace("[://]", "://").replace("(://)", "://")
    s = s.replace("[:]", ":").replace("[@]", "@").replace("[//]", "//")
    s = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\s+dot\s+", ".", s, flags=re.IGNORECASE)
    # Collapse accidental whitespace around refanged dots in hostnames or IPs
    s = s.replace(" . ", ".").replace(" .", ".").replace(". ", ".")
    s = s.rstrip(".,;:)]}'\"")
    return s


def _clean_refanged_url(raw: str) -> str:
    u = raw.strip()
    u = re.sub(r"^hxxps", "https", u, flags=re.IGNORECASE)
    u = re.sub(r"^hxxp", "http", u, flags=re.IGNORECASE)
    u = u.replace("[://]", "://").replace("(://)", "://").replace("[:]", ":").replace("[//]", "//")
    u = u.replace("\\/\\/", "//")
    u = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", u, flags=re.IGNORECASE)
    u = u.replace("[/]", "/")
    return u.rstrip(".,;:)]}'\"<>")


def _strip_html_preserving_sections(raw_html: str) -> str:
    """Convert article HTML into line-oriented plain text preserving Markdown-style headings."""
    cleaned = _SCRIPT_STYLE_RE.sub("\n", raw_html)

    def _heading_repl(m: re.Match[str]) -> str:
        level = int(m.group(1))
        inner = _TAG_RE.sub(" ", m.group(2))
        inner = html.unescape(re.sub(r"\s+", " ", inner)).strip()
        return f"\n{'#' * min(4, level)} {inner}\n"

    cleaned = _HEADING_TAG_RE.sub(_heading_repl, cleaned)
    cleaned = _BLOCK_BREAK_RE.sub("\n", cleaned)
    cleaned = _TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def slice_ioc_sections(text: str) -> list[str]:
    """Extract dedicated 'Indicators of Compromise' / 'IOCs' sections from blog text."""
    if not text:
        return []
    slices: list[str] = []
    for match in IOC_SECTION_HEADING_RE.finditer(text):
        start = match.end()
        tail = text[start : start + 25_000]
        stop_m = NEXT_MAJOR_HEADING_RE.search(tail)
        section = tail[: stop_m.start()] if stop_m else tail
        section = section.strip()
        if section:
            slices.append(section)
    return slices


def _is_valid_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return isinstance(addr, ipaddress.IPv4Address)
    except ValueError:
        return False


def _add_candidate(
    out: dict[tuple[str, str], tuple[int, list[str]]],
    allowlist: BenignAllowlist,
    stats: dict[str, int],
    ioc_type: str,
    value: str,
    confidence: int,
    extra_tags: list[str],
) -> None:
    norm_val = value.strip()
    if ioc_type in ("sha256", "sha1", "md5", "ja3", "domain"):
        norm_val = norm_val.lower().rstrip(".")
    stats["raw_seen"] += 1
    drop, _ = allowlist.should_drop_ioc(ioc_type, norm_val, vetted_url_feed=False)
    if drop:
        stats["dropped"] += 1
        return
    key = (ioc_type, norm_val)
    prev = out.get(key)
    if prev:
        prev_conf, prev_tags = prev
        out[key] = (max(prev_conf, confidence), sorted(set([*prev_tags, *extra_tags])))
    else:
        out[key] = (confidence, sorted(set(extra_tags)))


def extract_iocs_from_text(
    text: str,
    *,
    source_name: str,
    reference_url: str | None = None,
    allowlist: BenignAllowlist | None = None,
    mitre_techniques: list[str] | None = None,
    threat_actor: str | None = None,
    malware_family: str | None = None,
    attack_vector: str | None = None,
    base_tags: list[str] | None = None,
    max_iocs: int = 80,
) -> tuple[list[IOCCreate], int]:
    """Strictly extract defanged & IOC-section indicators from unstructured blog/advisory text.

    Returns (kept_iocs, dropped_count).
    Gating rule:
      - Inside dedicated IOC / Indicators of Compromise sections: extract URLs, IPs, domains,
        SHA256/SHA1/MD5 hashes, and JA3 fingerprints (confidence 82-88).
      - Outside IOC sections: ONLY promote explicitly defanged indicators (`hxxp://`, `[.]`,
        `[dot]`), labeled JA3 hashes, or SHA256 hashes (strict anti-FP policy).
    """
    if not text:
        return [], 0

    al = allowlist or BenignAllowlist()
    stats = {"raw_seen": 0, "dropped": 0}
    candidates: dict[tuple[str, str], tuple[int, list[str]]] = {}

    # 1. Dedicated IOC sections (high precision)
    ioc_sections = slice_ioc_sections(text)
    for sec in ioc_sections:
        ja3_vals: set[str] = set()
        for m in JA3_LABEL_RE.finditer(sec):
            val = m.group(1).lower()
            ja3_vals.add(val)
            _add_candidate(candidates, al, stats, "ja3", val, 84, ["ioc-section", "ja3"])

        for m in DEFANGED_URL_RE.finditer(sec):
            u = _clean_refanged_url(m.group(0))
            _add_candidate(candidates, al, stats, "url", u, 88, ["ioc-section", "defanged"])
        for m in NORMAL_URL_RE.finditer(sec):
            _add_candidate(candidates, al, stats, "url", m.group(0).rstrip(".,;:)]}'\""), 82, ["ioc-section"])

        for m in DEFANGED_IP_RE.finditer(sec):
            ip = refang(m.group(0))
            if _is_valid_ipv4(ip):
                _add_candidate(candidates, al, stats, "ip", ip, 88, ["ioc-section", "defanged"])
        for m in NORMAL_IP_RE.finditer(sec):
            ip = m.group(0)
            if _is_valid_ipv4(ip):
                _add_candidate(candidates, al, stats, "ip", ip, 82, ["ioc-section"])

        for m in DEFANGED_DOMAIN_RE.finditer(sec):
            dom = refang(m.group(0))
            _add_candidate(candidates, al, stats, "domain", dom, 86, ["ioc-section", "defanged"])
        for m in NORMAL_DOMAIN_RE.finditer(sec):
            _add_candidate(candidates, al, stats, "domain", m.group(0), 80, ["ioc-section"])

        sha256_found: set[str] = set()
        for m in SHA256_RE.finditer(sec):
            h = m.group(0).lower()
            sha256_found.add(h)
            _add_candidate(candidates, al, stats, "sha256", h, 88, ["ioc-section"])
        sha1_found: set[str] = set()
        for m in SHA1_RE.finditer(sec):
            h = m.group(0).lower()
            if any(h in s for s in sha256_found):
                continue
            sha1_found.add(h)
            _add_candidate(candidates, al, stats, "sha1", h, 84, ["ioc-section"])
        for m in MD5_RE.finditer(sec):
            h = m.group(0).lower()
            if h in ja3_vals or any(h in s for s in sha256_found) or any(h in s for s in sha1_found):
                continue
            _add_candidate(candidates, al, stats, "md5", h, 80, ["ioc-section"])

    # 2. Full text: strictly ONLY explicitly defanged indicators, labeled JA3, and SHA256 hashes
    for m in JA3_LABEL_RE.finditer(text):
        _add_candidate(candidates, al, stats, "ja3", m.group(1).lower(), 82, ["blog-extracted", "ja3"])
    for m in DEFANGED_URL_RE.finditer(text):
        u = _clean_refanged_url(m.group(0))
        _add_candidate(candidates, al, stats, "url", u, 84, ["blog-extracted", "defanged"])
    for m in DEFANGED_IP_RE.finditer(text):
        ip = refang(m.group(0))
        if _is_valid_ipv4(ip):
            _add_candidate(candidates, al, stats, "ip", ip, 84, ["blog-extracted", "defanged"])
    for m in DEFANGED_DOMAIN_RE.finditer(text):
        dom = refang(m.group(0))
        _add_candidate(candidates, al, stats, "domain", dom, 82, ["blog-extracted", "defanged"])
    for m in SHA256_RE.finditer(text):
        _add_candidate(candidates, al, stats, "sha256", m.group(0).lower(), 84, ["blog-extracted"])

    # Rank highest-confidence / highest-signal IOCs first and cap to max_iocs
    ordered = sorted(candidates.items(), key=lambda kv: (-kv[1][0], kv[0][0], kv[0][1]))[:max_iocs]
    common_tags = ["blog-extracted", *(t.lower().strip() for t in (base_tags or []) if t.strip())]

    kept: list[IOCCreate] = []
    for (ioc_type, val), (conf, extra_tags) in ordered:
        kept.append(
            IOCCreate(
                ioc_type=ioc_type,  # type: ignore[arg-type]
                value=val,
                confidence=conf,
                malware_family=malware_family,
                threat_actor=threat_actor,
                attack_vector=attack_vector or "C2 & Malware Tradecraft",
                mitre_techniques=list(mitre_techniques or [])[:6],
                source_name=f"Blog IOCs: {source_name}",
                reference_url=reference_url,
                tags=sorted(set([*common_tags, *extra_tags])),
                ttl_days=IOC_DEFAULT_TTL_DAYS.get(ioc_type, 14),
            )
        )
    return kept, stats["dropped"]


def fetch_article_html_text(
    url: str,
    http: urllib3.PoolManager | None = None,
) -> str:
    """Download a blog article HTML page (capped at 600KB) and extract section-preserving plain text."""
    if not url or not url.lower().startswith(("http://", "https://")):
        return ""
    pool = http or urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=5.0, read=ARTICLE_FETCH_TIMEOUT),
        retries=False,
        headers={
            "User-Agent": settings.user_agent,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        },
    )
    try:
        resp = pool.request("GET", url, timeout=urllib3.Timeout(connect=5.0, read=ARTICLE_FETCH_TIMEOUT))
        if resp.status != 200 or not resp.data:
            return ""
        ctype = str(resp.headers.get("Content-Type") or "").lower()
        if ctype and not any(tok in ctype for tok in ("text/html", "text/plain", "xhtml")):
            return ""
        raw_bytes = resp.data[:MAX_ARTICLE_BYTES]
        decoded = raw_bytes.decode("utf-8", errors="replace")
        return _strip_html_preserving_sections(decoded)
    except Exception as exc:
        logger.debug("Blog HTML fetch skipped for %s: %s", url, exc)
        return ""


def source_supports_blog_ioc_extraction(source_category: str, source_feed_type: str, source_tags: list[str] | None) -> bool:
    if source_feed_type != "rss":
        return False
    tags = {t.lower() for t in (source_tags or [])}
    if "extract-iocs" in tags:
        return True
    return source_category in IOC_EXTRACT_CATEGORIES


def fetch_and_extract_blog_iocs(
    source_name: str,
    source_category: str,
    source_feed_type: str,
    source_tags: list[str] | None,
    entries_with_entities: list[tuple[dict[str, str], Any, bool]],
    *,
    allowlist: BenignAllowlist | None = None,
    http: urllib3.PoolManager | None = None,
    remaining_html_budget: int = MAX_BLOG_HTML_FETCHES_PER_RUN,
) -> tuple[list[IOCCreate], int, int]:
    """Extract IOCs from RSS summaries + capped full-article HTML fetches for eligible high-trust blogs.

    Returns (extracted_iocs, total_dropped_by_allowlist, html_fetches_used).
    """
    if not source_supports_blog_ioc_extraction(source_category, source_feed_type, source_tags):
        return [], 0, 0

    al = allowlist or get_allowlist()
    slug = re.sub(r"[^a-z0-9]+", "-", source_name.lower()).strip("-")[:32] or "research"
    all_iocs: list[IOCCreate] = []
    total_dropped = 0
    fetches_used = 0
    has_explicit_tag = "extract-iocs" in {t.lower() for t in (source_tags or [])}

    for entry, entities, is_new in entries_with_entities:
        text_parts = [entry.get("title", ""), entry.get("summary", "")]
        url = entry.get("url", "")
        if is_new and has_explicit_tag and url and fetches_used < remaining_html_budget:
            html_text = fetch_article_html_text(url, http=http)
            if html_text:
                text_parts.append(html_text)
                fetches_used += 1
        combined = "\n".join(p for p in text_parts if p)
        iocs, dropped = extract_iocs_from_text(
            combined,
            source_name=source_name,
            reference_url=url or None,
            allowlist=al,
            mitre_techniques=getattr(entities, "mitre_techniques", []),
            threat_actor=(getattr(entities, "threat_actors", []) or [None])[0],
            malware_family=(getattr(entities, "malware_families", []) or [None])[0],
            attack_vector=(getattr(entities, "attack_vectors", []) or [None])[0],
            base_tags=[slug],
        )
        all_iocs.extend(iocs)
        total_dropped += dropped

    return all_iocs, total_dropped, fetches_used
